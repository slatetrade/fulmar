//! Minimal HTTP/0.9 (`hq-interop`) protocol core for `quic-interop-runner`.
//!
//! Hidden behind the `__interop` feature so `Engine` and `Conn` run the exact same QUIC, pump,
//! scheduling, and driver paths over HTTP/0.9 when TLS negotiates ALPN `hq-interop`.

use crate::engine::stream::CoreDataStart;
use core::mem;
use h3_proto::{
  DataItem, Error as H3ProtoError, Event as H3Event, Frame, H3Error, Headers, PriorityTarget,
  Provided, StreamId as H3StreamId, StreamKind, StreamRole, Transmit as H3Transmit,
  qpack::{decode_field_section_into, encode_field_section_from},
};
use http_semantics::priority::Priority;
use std::collections::{HashMap, VecDeque};

/// TLS ALPN identifier for QUIC interop HTTP/0.9 transfers.
pub(crate) const ALPN: &[u8] = b"hq-interop";

/// Maximum request line length in octets (`GET <path>\r\n`), inclusive of CRLF.
const MAX_REQUEST_LINE: usize = 4_096;

/// Synthetic `:authority` value for decoded HTTP/0.9 requests.
const AUTHORITY: &[u8] = b"localhost";

/// Inbound state of one bidirectional HTTP/0.9 stream.
enum HqRx {
  /// Server: buffering `GET <path>\r\n` until CRLF arrives.
  RequestLine(Vec<u8>),
  /// Server: request line decoded; any further byte before FIN is an error.
  ///
  /// `Frame::Request` is emitted on CRLF because `Core::handle_stream_fin` cannot yield frames
  /// without changing `Conn::pump_in`; trailing bytes in the same read are rejected immediately,
  /// and split trailing bytes are rejected when the request stream is read to FIN.
  RequestDone,
  /// Client: waiting for the first response byte or FIN to synthesize `200 OK`.
  AwaitHead,
  /// Client: `200 OK` head emitted; all remaining bytes are raw response body.
  Body,
  /// Inbound half closed cleanly.
  Closed,
}

struct HqStream {
  rx: HqRx,
  tx_open: bool,
  tx_done: bool,
}

impl HqStream {
  fn is_done(&self) -> bool {
    self.tx_done && matches!(self.rx, HqRx::Closed)
  }
}

/// Lending frame iterator yielded by [`Hq::handle_stream`], matching `h3_proto::Frames`.
pub(crate) struct HqFrames<'a> {
  encoded_head: Option<(&'a [u8], bool)>,
  scratch: &'a mut [u8],
  data: Option<DataItem<'a>>,
  taken: usize,
}

impl<'a> HqFrames<'a> {
  fn empty(scratch: &'a mut [u8], taken: usize) -> Self {
    Self {
      encoded_head: None,
      scratch,
      data: None,
      taken,
    }
  }

  fn head(
    encoded: &'a [u8],
    is_request: bool,
    scratch: &'a mut [u8],
    data: Option<DataItem<'a>>,
    taken: usize,
  ) -> Self {
    Self {
      encoded_head: Some((encoded, is_request)),
      scratch,
      data,
      taken,
    }
  }

  fn data(scratch: &'a mut [u8], data: Option<DataItem<'a>>, taken: usize) -> Self {
    Self {
      encoded_head: None,
      scratch,
      data,
      taken,
    }
  }

  pub(crate) fn next(&mut self) -> Result<Option<Frame<'_>>, H3Error> {
    if let Some((qpack_bytes, is_request)) = self.encoded_head.take() {
      let lines =
        decode_field_section_into(qpack_bytes, self.scratch).map_err(|_| H3Error::InternalError)?;
      return Ok(Some(if is_request {
        Frame::Request(lines)
      } else {
        Frame::Response {
          interim: false,
          headers: lines,
        }
      }));
    }
    if let Some(item) = self.data.take() {
      return Ok(Some(Frame::Data(item)));
    }
    Ok(None)
  }

  pub(crate) const fn taken(&self) -> usize {
    self.taken
  }
}

/// Validates an HTTP/0.9 request target path: non-empty, starting with `/`, visible ASCII only.
fn is_valid_path(path: &[u8]) -> bool {
  !path.is_empty()
    && path.first() == Some(&b'/')
    && path.iter().all(|&b| (0x21..=0x7e).contains(&b))
}

/// Sans-I/O HTTP/0.9 (`hq-interop`) connection core implementing the `H3Core` call surface.
pub(crate) struct Hq {
  is_client: bool,
  highest_req_id: Option<u64>,
  goaway_cutoff: Option<u64>,
  streams: HashMap<u64, HqStream>,
  transmits: VecDeque<StreamKind>,
  encoded: Vec<u8>,
}

impl Hq {
  pub(crate) fn new_client() -> Self {
    Self {
      is_client: true,
      highest_req_id: None,
      goaway_cutoff: None,
      streams: HashMap::new(),
      transmits: VecDeque::new(),
      encoded: Vec::new(),
    }
  }

  pub(crate) fn new_server() -> Self {
    Self {
      is_client: false,
      highest_req_id: None,
      goaway_cutoff: None,
      streams: HashMap::new(),
      transmits: VecDeque::new(),
      encoded: Vec::new(),
    }
  }

  fn encode_into<H: Headers + ?Sized>(
    &mut self,
    headers: &H,
    needed_hint: usize,
  ) -> Result<(), H3ProtoError> {
    let needed = needed_hint.saturating_add(128);
    if self.encoded.len() < needed {
      self.encoded.resize(needed, 0);
    }
    let (written, _) = encode_field_section_from(headers, &mut self.encoded, None)
      .map_err(|_| H3ProtoError::Protocol(H3Error::InternalError))?;
    self.encoded.truncate(written);
    Ok(())
  }

  fn abort_stream(&mut self, id: H3StreamId, stop_recv: bool) -> H3ProtoError {
    let send_open = self.streams.remove(&id.get()).is_none_or(|st| !st.tx_done);
    let code = H3Error::MessageError.code();
    if send_open {
      self
        .transmits
        .push_back(StreamKind::ResetStream { id, code });
    }
    if stop_recv {
      self
        .transmits
        .push_back(StreamKind::StopSending { id, code });
    }
    H3ProtoError::Protocol(H3Error::MessageError)
  }

  #[cfg(test)]
  pub(crate) fn stream_count(&self) -> usize {
    self.streams.len()
  }

  fn prune_if_done(&mut self, id: u64) {
    if self.streams.get(&id).is_some_and(HqStream::is_done) {
      let _ = self.streams.remove(&id);
    }
  }

  pub(crate) fn start(&mut self) -> Result<(), H3ProtoError> {
    Ok(())
  }

  pub(crate) fn provide_stream(&mut self, role: StreamRole, id: H3StreamId) -> Provided {
    if !self.is_client && role == StreamRole::Request {
      let raw_id = id.get();
      if self.goaway_cutoff.is_some_and(|cut| raw_id >= cut) {
        return Provided::Rejected;
      }
      self.highest_req_id = Some(self.highest_req_id.map_or(raw_id, |prev| prev.max(raw_id)));
      let _ = self.streams.entry(raw_id).or_insert_with(|| HqStream {
        rx: HqRx::RequestLine(Vec::new()),
        tx_open: false,
        tx_done: false,
      });
    }
    Provided::Registered
  }

  pub(crate) fn handle_stream<'a>(
    &'a mut self,
    id: H3StreamId,
    bytes: &'a [u8],
    scratch: &'a mut [u8],
  ) -> Result<HqFrames<'a>, H3ProtoError> {
    let key = id.get();
    if self.is_client {
      if bytes.is_empty() {
        return Ok(HqFrames::empty(scratch, 0));
      }
      let need_head = match self.streams.get_mut(&key) {
        Some(st) => match st.rx {
          HqRx::AwaitHead => {
            st.rx = HqRx::Body;
            true
          }
          HqRx::Body => false,
          HqRx::Closed | HqRx::RequestLine(_) | HqRx::RequestDone => {
            return Ok(HqFrames::empty(scratch, bytes.len()));
          }
        },
        None => return Ok(HqFrames::empty(scratch, bytes.len())),
      };
      let data = Some(DataItem::new(bytes, 0));
      if need_head {
        let fields: [(&str, &[u8]); 1] = [(":status", b"200")];
        if self.encode_into(&fields, 16).is_err() || self.encoded.len() > scratch.len() {
          return Err(self.abort_stream(id, true));
        }
        return Ok(HqFrames::head(
          &self.encoded,
          false,
          scratch,
          data,
          bytes.len(),
        ));
      }
      return Ok(HqFrames::data(scratch, data, bytes.len()));
    }

    // Server side: parse one `GET <path>\r\n` request line of at most 4 KiB.
    let parsed_line = {
      let Some(st) = self.streams.get_mut(&key) else {
        return Ok(HqFrames::empty(scratch, bytes.len()));
      };
      match &mut st.rx {
        HqRx::RequestLine(buf) => {
          if buf.len().saturating_add(bytes.len()) > MAX_REQUEST_LINE {
            None
          } else {
            buf.extend_from_slice(bytes);
            match buf.iter().position(|&b| b == b'\n') {
              None => {
                if buf.len() >= MAX_REQUEST_LINE {
                  None
                } else {
                  return Ok(HqFrames::empty(scratch, bytes.len()));
                }
              }
              Some(lf_pos) => {
                if lf_pos.saturating_add(1) != buf.len() {
                  None
                } else {
                  let raw = mem::take(buf);
                  st.rx = HqRx::RequestDone;
                  Some((raw, lf_pos))
                }
              }
            }
          }
        }
        HqRx::RequestDone => {
          if bytes.is_empty() {
            return Ok(HqFrames::empty(scratch, 0));
          }
          None
        }
        HqRx::Closed | HqRx::AwaitHead | HqRx::Body => {
          return Ok(HqFrames::empty(scratch, bytes.len()));
        }
      }
    };

    let Some((raw, lf_pos)) = parsed_line else {
      return Err(self.abort_stream(id, true));
    };
    let Some(path) = raw
      .get(..lf_pos)
      .and_then(|s| s.strip_suffix(b"\r"))
      .and_then(|s| s.strip_prefix(b"GET "))
      .filter(|p| is_valid_path(p))
    else {
      return Err(self.abort_stream(id, true));
    };

    let fields: [(&str, &[u8]); 4] = [
      (":method", b"GET"),
      (":scheme", b"https"),
      (":authority", AUTHORITY),
      (":path", path),
    ];
    let hint = path.len().saturating_add(AUTHORITY.len());
    if self.encode_into(&fields, hint).is_err() || self.encoded.len() > scratch.len() {
      return Err(self.abort_stream(id, true));
    }

    Ok(HqFrames::head(
      &self.encoded,
      true,
      scratch,
      None,
      bytes.len(),
    ))
  }

  pub(crate) const fn is_failed(&self) -> bool {
    false
  }

  pub(crate) const fn is_stream_blocked(&self, _id: H3StreamId) -> bool {
    false
  }

  pub(crate) fn handle_stream_fin(&mut self, id: H3StreamId) -> Result<(), H3ProtoError> {
    let key = id.get();
    let res = match self.streams.get_mut(&key) {
      None => Ok(()),
      Some(st) => {
        if self.is_client {
          match st.rx {
            HqRx::Body | HqRx::Closed => {
              st.rx = HqRx::Closed;
              Ok(())
            }
            HqRx::AwaitHead | HqRx::RequestLine(_) | HqRx::RequestDone => {
              Err(H3Error::MessageError)
            }
          }
        } else {
          match st.rx {
            HqRx::RequestDone => {
              st.rx = HqRx::Closed;
              Ok(())
            }
            HqRx::Closed => Ok(()),
            HqRx::RequestLine(_) | HqRx::AwaitHead | HqRx::Body => Err(H3Error::MessageError),
          }
        }
      }
    };
    if res.is_err() {
      return Err(self.abort_stream(id, false));
    }
    self.prune_if_done(key);
    Ok(())
  }

  pub(crate) fn handle_stream_reset(&mut self, id: H3StreamId, code: u64) {
    let key = id.get();
    let Some(st) = self.streams.get_mut(&key) else {
      return;
    };
    if !self.is_client && code == H3Error::NoError.code() && !matches!(st.rx, HqRx::RequestLine(_))
    {
      st.rx = HqRx::Closed;
      self.prune_if_done(key);
      return;
    }
    let send_open = !st.tx_done;
    let _ = self.streams.remove(&key);
    if send_open {
      self.transmits.push_back(StreamKind::ResetStream {
        id,
        code: H3Error::RequestCancelled.code(),
      });
    }
  }

  pub(crate) fn handle_stop_sending(&mut self, id: H3StreamId) {
    let key = id.get();
    if let Some(st) = self.streams.get_mut(&key) {
      st.tx_done = true;
    }
    self.prune_if_done(key);
  }

  pub(crate) fn stop_receiving(&mut self, id: H3StreamId, _code: u64) {
    let key = id.get();
    if let Some(st) = self.streams.get_mut(&key) {
      st.rx = HqRx::Closed;
    }
    self.prune_if_done(key);
  }

  pub(crate) fn open_request_into<H: Headers + ?Sized>(
    &mut self,
    id: H3StreamId,
    headers: &H,
    out: &mut Vec<u8>,
  ) -> Result<(), H3ProtoError> {
    if !self.is_client {
      return Err(H3ProtoError::Closed);
    }
    let mut is_get = false;
    let mut path: Option<Vec<u8>> = None;
    headers.for_each(&mut |field| match field.name() {
      ":method" => is_get = field.value() == b"GET",
      ":path" => path = Some(field.value().to_vec()),
      _ => {}
    })?;
    let Some(path) = path.filter(|p| is_valid_path(p)) else {
      return Err(H3ProtoError::Protocol(H3Error::MessageError));
    };
    if !is_get || path.len().saturating_add(6) > MAX_REQUEST_LINE {
      return Err(H3ProtoError::Protocol(H3Error::MessageError));
    }
    out.extend_from_slice(b"GET ");
    out.extend_from_slice(&path);
    out.extend_from_slice(b"\r\n");
    let _ = self.streams.insert(
      id.get(),
      HqStream {
        rx: HqRx::AwaitHead,
        tx_open: true,
        tx_done: false,
      },
    );
    Ok(())
  }

  pub(crate) fn send_response_into<H: Headers + ?Sized>(
    &mut self,
    id: H3StreamId,
    _headers: &H,
    last: bool,
    _out: &mut Vec<u8>,
  ) -> Result<(), H3ProtoError> {
    if self.is_client || !last {
      return Err(H3ProtoError::Protocol(H3Error::MessageError));
    }
    let Some(st) = self.streams.get_mut(&id.get()) else {
      return Err(H3ProtoError::Closed);
    };
    if st.tx_open || st.tx_done {
      return Err(H3ProtoError::Protocol(H3Error::MessageError));
    }
    st.tx_open = true;
    Ok(())
  }

  pub(crate) fn send_trailers_into<H: Headers + ?Sized>(
    &mut self,
    _id: H3StreamId,
    _headers: &H,
    _out: &mut Vec<u8>,
  ) -> Result<(), H3ProtoError> {
    Ok(())
  }

  pub(crate) fn start_data(
    &mut self,
    id: H3StreamId,
    len: usize,
    end_stream: bool,
  ) -> Result<CoreDataStart, H3ProtoError> {
    let key = id.get();
    let Some(st) = self.streams.get_mut(&key) else {
      return Err(H3ProtoError::Closed);
    };
    if !st.tx_open || st.tx_done {
      return Err(H3ProtoError::Closed);
    }
    if self.is_client && len > 0 {
      return Err(H3ProtoError::Protocol(H3Error::MessageError));
    }
    if end_stream {
      st.tx_done = true;
      self.prune_if_done(key);
    }
    Ok(CoreDataStart::Empty)
  }

  pub(crate) fn reset_stream(&mut self, id: H3StreamId, _code: u64) {
    let _ = self.streams.remove(&id.get());
  }

  pub(crate) const fn stream_priority(&self, _id: H3StreamId) -> Option<Priority> {
    None
  }

  pub(crate) const fn send_priority_update(
    &mut self,
    _target: PriorityTarget,
    _priority: Priority,
  ) -> Result<(), H3ProtoError> {
    Ok(())
  }

  pub(crate) fn poll_transmit(&mut self) -> Option<H3Transmit<'_>> {
    self
      .transmits
      .front()
      .map(|&kind| H3Transmit::new(kind, &[], false))
  }

  pub(crate) fn consume_transmit(&mut self, _n: usize) {
    let _ = self.transmits.pop_front();
  }

  pub(crate) const fn poll_event(&mut self) -> Option<H3Event> {
    None
  }

  pub(crate) const fn announce_goaway(&mut self) -> Result<(), H3ProtoError> {
    Ok(())
  }

  pub(crate) fn goaway(&mut self) -> Result<Option<u64>, H3ProtoError> {
    if self.is_client {
      return Ok(None);
    }
    let cutoff = *self
      .goaway_cutoff
      .get_or_insert_with(|| self.highest_req_id.map_or(0, |id| id.saturating_add(4)));
    Ok(Some(cutoff))
  }
}
