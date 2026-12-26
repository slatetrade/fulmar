//! Scripted HTTP/2 peer built directly over bare `h2-proto` and one [`End`].
//!
//! Supports both client and server roles without depending on `fulmar-h2`. All
//! outbound `DATA` payloads are framed through `Connection::start_data` and the
//! peer's own byte slices.

use crate::End;
use futures_util::{AsyncRead, AsyncWrite};
use h2_proto::{
  Client, Connection, Event, H2Error, HeaderField, Headers, InboundItem, Limits, Priority, Role,
  Server, SettingsUpdate, StreamId,
};
use std::{
  collections::{BTreeMap, VecDeque},
  fmt,
  future::poll_fn,
  io,
  pin::Pin,
  task::{Context, Poll},
};

/// Default soft cap on queued outbound bytes in `tx_buf` before pausing `start_data` pumping.
const DEFAULT_MAX_TX_BUF: usize = 64 * 1024;

/// Maximum `DATA` payload bytes requested from `start_data` in one frame.
const MAX_DATA_CHUNK: usize = 16_384;

/// A single decoded HPACK header or trailer field received by [`H2Peer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedField {
  /// Header field name bytes (lowercase on valid HTTP/2 wire input).
  pub name: Vec<u8>,
  /// Header field value bytes.
  pub value: Vec<u8>,
  /// Whether the sender encoded this field as never-indexed (sensitive).
  pub never_index: bool,
}

/// Complete inbound record for one HTTP/2 stream observed by [`H2Peer`].
#[derive(Clone, Debug, Default)]
pub struct ReceivedStream {
  /// Decoded informational `1xx` header blocks received before the final response headers.
  pub interims: Vec<Vec<DecodedField>>,
  /// Decoded initial header block (pseudo-headers and regular headers).
  pub headers: Vec<DecodedField>,
  /// Whether the initial header block arrived completely.
  pub headers_complete: bool,
  /// Whether `END_STREAM` was set on the initial `HEADERS` frame.
  pub headers_end_stream: bool,
  /// Concatenated `DATA` payload bytes received on this stream.
  pub data: Vec<u8>,
  /// Decoded trailing header block, if any.
  pub trailers: Vec<DecodedField>,
  /// Whether a trailing header block arrived completely.
  pub trailers_complete: bool,
  /// Whether `END_STREAM` has been received on this stream.
  pub end_stream: bool,
  /// Error code from a received `RST_STREAM`, if any.
  pub reset_code: Option<H2Error>,
  /// RFC 9218 `PRIORITY_UPDATE` values received for this stream.
  pub priorities: Vec<Priority>,
}

impl ReceivedStream {
  /// Returns the value of the first header matching `name` (ASCII case-insensitive).
  pub fn header(&self, name: &str) -> Option<&[u8]> {
    self
      .headers
      .iter()
      .find(|f| f.name.eq_ignore_ascii_case(name.as_bytes()))
      .map(|f| f.value.as_slice())
  }

  /// Returns the value of the first trailer matching `name` (ASCII case-insensitive).
  pub fn trailer(&self, name: &str) -> Option<&[u8]> {
    self
      .trailers
      .iter()
      .find(|f| f.name.eq_ignore_ascii_case(name.as_bytes()))
      .map(|f| f.value.as_slice())
  }

  /// Returns the `:method` pseudo-header as UTF-8, if present.
  pub fn method(&self) -> Option<&str> {
    std::str::from_utf8(self.header(":method")?).ok()
  }

  /// Returns the `:path` pseudo-header as UTF-8, if present.
  pub fn path(&self) -> Option<&str> {
    std::str::from_utf8(self.header(":path")?).ok()
  }

  /// Returns the `:authority` pseudo-header as UTF-8, if present.
  pub fn authority(&self) -> Option<&str> {
    std::str::from_utf8(self.header(":authority")?).ok()
  }

  /// Returns the `:scheme` pseudo-header as UTF-8, if present.
  pub fn scheme(&self) -> Option<&str> {
    std::str::from_utf8(self.header(":scheme")?).ok()
  }

  /// Returns the `:protocol` pseudo-header as UTF-8, if present.
  pub fn protocol(&self) -> Option<&str> {
    std::str::from_utf8(self.header(":protocol")?).ok()
  }

  /// Returns the `:status` pseudo-header as UTF-8, if present.
  pub fn status(&self) -> Option<&str> {
    std::str::from_utf8(self.header(":status")?).ok()
  }
}

/// High-level event delivered to a script callback by [`H2Peer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerEvent {
  /// Peer's `SETTINGS` frame arrived and was applied.
  PeerSettings,
  /// Peer acknowledged our `SETTINGS` frame.
  SettingsAck,
  /// A header block (initial headers or trailers) completed on `stream_id`.
  Headers {
    /// Stream identifier.
    stream_id: StreamId,
    /// Whether `END_STREAM` was set on the header block.
    end_stream: bool,
    /// Whether this header block carried trailers.
    is_trailers: bool,
  },
  /// A `DATA` piece arrived on `stream_id`.
  Data {
    /// Stream identifier.
    stream_id: StreamId,
    /// Length of this piece in bytes.
    len: usize,
    /// Total `DATA` bytes received on this stream so far.
    total: usize,
    /// Whether `END_STREAM` arrived with this piece.
    end_stream: bool,
  },
  /// The peer ended its sending half of `stream_id` (via `HEADERS`, `DATA`, or trailers).
  StreamEnded(StreamId),
  /// Peer reset `stream_id` with `code`.
  Reset {
    /// Stream identifier.
    stream_id: StreamId,
    /// HTTP/2 error code.
    code: H2Error,
  },
  /// Peer sent a `PING` or `PING ACK`.
  Ping {
    /// 8-byte opaque payload.
    opaque: [u8; 8],
    /// Whether the `ACK` flag was set.
    ack: bool,
  },
  /// Peer sent a `GOAWAY` frame.
  GoAway {
    /// Highest stream ID the peer may have processed.
    last_stream_id: StreamId,
    /// HTTP/2 error code.
    code: H2Error,
  },
  /// Peer sent a `WINDOW_UPDATE` frame.
  WindowUpdate {
    /// `StreamId::ZERO` for connection-level update, or a stream identifier.
    stream_id: StreamId,
  },
  /// Peer sent an RFC 9218 `PRIORITY_UPDATE` frame.
  PriorityUpdate {
    /// Stream identifier.
    stream_id: StreamId,
    /// Decoded priority value.
    priority: Priority,
  },
  /// Connection-level protocol error reported by `h2-proto`.
  ConnError(H2Error),
  /// Underlying [`End`] reached EOF or a transport read error.
  Eof,
}

/// Flow-control decision returned by a script callback in [`H2Peer::run_script`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScriptControl {
  /// Continue driving reads and writes.
  Continue,
  /// Flush all queued outbound frames and bodies, close our write half, and finish.
  FlushAndClose,
  /// Stop driving immediately without flushing or closing further.
  Stop,
}

/// Summary of everything an [`H2Peer`] observed on the connection.
#[derive(Clone, Debug)]
pub struct PeerReport {
  /// All streams observed on the connection, keyed by stream ID.
  pub streams: BTreeMap<StreamId, ReceivedStream>,
  /// All `PING` frames received: `(opaque_data, is_ack)`.
  pub pings: Vec<([u8; 8], bool)>,
  /// All `GOAWAY` frames received: `(last_stream_id, error_code)`.
  pub goaways: Vec<(StreamId, H2Error)>,
  /// Connection error observed by `h2-proto`, if any.
  pub conn_error: Option<H2Error>,
  /// Number of streams still open in `h2-proto` when the report was taken.
  pub open_streams: u32,
  /// Total bytes read from the underlying [`End`].
  pub total_rx: usize,
  /// Total bytes written to the underlying [`End`].
  pub total_tx: usize,
}

/// Queued outbound body pieces and optional trailers for one stream.
struct OutBody {
  chunks: VecDeque<Vec<u8>>,
  pos: usize,
  trailers: Option<Vec<(Vec<u8>, Vec<u8>)>>,
  end_stream: bool,
}

impl OutBody {
  fn new(body: Vec<u8>, trailers: Option<Vec<(Vec<u8>, Vec<u8>)>>, end_stream: bool) -> Self {
    let mut chunks = VecDeque::new();
    if !body.is_empty() {
      chunks.push_back(body);
    }
    Self {
      chunks,
      pos: 0,
      trailers,
      end_stream,
    }
  }
}

/// Owned header list implementing `h2_proto::Headers`.
struct OwnedHeaders(Vec<(Vec<u8>, Vec<u8>)>);

impl Headers for OwnedHeaders {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h2_proto::Error> {
    for (name, value) in &self.0 {
      f(HeaderField::new(name, value));
    }
    Ok(())
  }
}

/// Bare `h2-proto` server peer over one [`End`].
pub type H2Server = H2Peer<Server>;

/// Bare `h2-proto` client peer over one [`End`].
pub type H2Client = H2Peer<Client>;

/// An HTTP/2 peer made directly of `h2_proto::Connection<Ro>` over one [`End`].
pub struct H2Peer<Ro: Role> {
  end: End,
  conn: Connection<Ro>,
  streams: BTreeMap<StreamId, ReceivedStream>,
  in_headers: BTreeMap<StreamId, Vec<DecodedField>>,
  out_bodies: BTreeMap<StreamId, OutBody>,
  pings: Vec<([u8; 8], bool)>,
  goaways: Vec<(StreamId, H2Error)>,
  conn_error: Option<H2Error>,
  tx_buf: VecDeque<u8>,
  pending_events: VecDeque<PeerEvent>,
  auto_release: bool,
  stop_reading: bool,
  max_tx_buf: usize,
  cut_after_tx: Option<usize>,
  cut_after_rx: Option<usize>,
  total_rx: usize,
  total_tx: usize,
  read_done: bool,
  write_done: bool,
  closing: bool,
  stopped: bool,
}

impl<Ro: Role> fmt::Debug for H2Peer<Ro> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("H2Peer")
      .field("is_client", &Ro::IS_CLIENT)
      .field("streams", &self.streams.len())
      .field("out_bodies", &self.out_bodies.len())
      .field("tx_buf_len", &self.tx_buf.len())
      .field("total_rx", &self.total_rx)
      .field("total_tx", &self.total_tx)
      .field("stop_reading", &self.stop_reading)
      .field("read_done", &self.read_done)
      .field("write_done", &self.write_done)
      .finish()
  }
}

impl<Ro: Role> H2Peer<Ro> {
  /// Creates a peer with default `h2-proto` limits for its role.
  pub fn new(end: End) -> Self {
    let limits = if Ro::IS_CLIENT {
      Limits::for_client()
    } else {
      Limits::for_server()
    };
    Self::with_limits(end, limits)
  }

  /// Creates a peer with explicit `h2-proto` limits and queues the initial preface/settings.
  pub fn with_limits(end: End, limits: Limits) -> Self {
    let mut conn = Connection::<Ro>::new(limits);
    conn.start().expect("h2-proto start");
    let mut peer = Self {
      end,
      conn,
      streams: BTreeMap::new(),
      in_headers: BTreeMap::new(),
      out_bodies: BTreeMap::new(),
      pings: Vec::new(),
      goaways: Vec::new(),
      conn_error: None,
      tx_buf: VecDeque::new(),
      pending_events: VecDeque::new(),
      auto_release: true,
      stop_reading: false,
      max_tx_buf: DEFAULT_MAX_TX_BUF,
      cut_after_tx: None,
      cut_after_rx: None,
      total_rx: 0,
      total_tx: 0,
      read_done: false,
      write_done: false,
      closing: false,
      stopped: false,
    };
    peer.drain_tx();
    peer
  }

  /// Enables or disables reading from the underlying [`End`].
  pub fn set_stop_reading(&mut self, stop: bool) {
    self.stop_reading = stop;
  }

  /// Enables or disables automatic flow-control `release_data` on received `DATA`.
  pub fn set_auto_release(&mut self, on: bool) {
    self.auto_release = on;
  }

  /// Sets a byte count after which outbound writes stop and the peer exits.
  pub fn set_cut_after_tx(&mut self, octets: Option<usize>) {
    self.cut_after_tx = octets;
  }

  /// Sets a byte count after which inbound reads stop.
  pub fn set_cut_after_rx(&mut self, octets: Option<usize>) {
    self.cut_after_rx = octets;
  }

  /// Sets the soft cap on queued `tx_buf` bytes when pumping `start_data` frames.
  pub fn set_max_tx_buf(&mut self, bytes: usize) {
    self.max_tx_buf = bytes.max(1);
  }

  /// Sends a `SETTINGS` update frame.
  pub fn send_settings(&mut self, update: SettingsUpdate) -> Result<(), h2_proto::Error> {
    self.retry_on_would_block(|conn| conn.update_settings(update))
  }

  /// Sends a `PING` frame with `opaque` payload.
  pub fn send_ping(&mut self, opaque: [u8; 8]) -> Result<(), h2_proto::Error> {
    self.retry_on_would_block(|conn| conn.send_ping(opaque))
  }

  /// Sends a `GOAWAY` frame with `code` and `debug_data`.
  pub fn send_goaway(&mut self, code: H2Error, debug_data: &[u8]) -> Result<(), h2_proto::Error> {
    self.retry_on_would_block(|conn| conn.go_away(code, debug_data))
  }

  /// Appends raw wire bytes directly behind any currently drained outbound frames.
  pub fn send_raw(&mut self, bytes: &[u8]) {
    self.drain_tx();
    self.tx_buf.extend(bytes.iter().copied());
  }

  /// Sends a `RST_STREAM` frame on `sid` and drops any queued outbound body for it.
  pub fn reset_stream(&mut self, sid: StreamId, code: H2Error) -> Result<(), h2_proto::Error> {
    self.out_bodies.remove(&sid);
    self.retry_on_would_block(|conn| conn.reset_stream(sid, code))
  }

  /// Releases flow-control credit for `bytes` received on `sid`.
  pub fn release_data(&mut self, sid: StreamId, bytes: u32) -> Result<(), h2_proto::Error> {
    self.retry_on_would_block(|conn| conn.release_data(sid, bytes))
  }

  /// Grants `increment` extra bytes to the connection receive window.
  pub fn grant_connection_window(&mut self, increment: u32) -> Result<(), h2_proto::Error> {
    self.retry_on_would_block(|conn| conn.grant_connection_window(increment))
  }

  /// Grants `increment` extra bytes to `sid`'s receive window.
  pub fn grant_stream_window(
    &mut self,
    sid: StreamId,
    increment: u32,
  ) -> Result<(), h2_proto::Error> {
    self.retry_on_would_block(|conn| conn.grant_stream_window(sid, increment))
  }

  /// Appends an outbound body chunk to an already-opened stream `sid`.
  pub fn push_data(&mut self, sid: StreamId, data: Vec<u8>, end_stream: bool) {
    let entry = self
      .out_bodies
      .entry(sid)
      .or_insert_with(|| OutBody::new(Vec::new(), None, false));
    if !data.is_empty() {
      entry.chunks.push_back(data);
    }
    if end_stream {
      entry.end_stream = true;
    }
    self.pump_bodies();
  }

  /// Attaches trailing headers to an already-opened stream `sid` and ends its body.
  pub fn push_trailers(&mut self, sid: StreamId, trailers: Vec<(String, String)>) {
    let encoded: Vec<(Vec<u8>, Vec<u8>)> = trailers
      .into_iter()
      .map(|(k, v)| (k.into_bytes(), v.into_bytes()))
      .collect();
    let entry = self
      .out_bodies
      .entry(sid)
      .or_insert_with(|| OutBody::new(Vec::new(), None, true));
    entry.trailers = Some(encoded);
    entry.end_stream = true;
    self.pump_bodies();
  }

  /// All streams observed so far.
  pub fn streams(&self) -> &BTreeMap<StreamId, ReceivedStream> {
    &self.streams
  }

  /// Observed state of one stream, if any frames arrived on it.
  pub fn stream(&self, sid: StreamId) -> Option<&ReceivedStream> {
    self.streams.get(&sid)
  }

  /// Takes and clears accumulated inbound `DATA` bytes for `sid` so large streaming tests
  /// can verify payloads incrementally without retaining the whole stream in memory.
  pub fn take_stream_data(&mut self, sid: StreamId) -> Vec<u8> {
    self
      .streams
      .get_mut(&sid)
      .map(|st| std::mem::take(&mut st.data))
      .unwrap_or_default()
  }

  /// Number of outbound body bytes currently queued for `sid` ahead of `start_data`.
  pub fn queued_out_bytes(&self, sid: StreamId) -> usize {
    self.out_bodies.get(&sid).map_or(0, |body| {
      body
        .chunks
        .iter()
        .map(Vec::len)
        .sum::<usize>()
        .saturating_sub(body.pos)
    })
  }

  /// All received `PING` frames as `(opaque, is_ack)`.
  pub fn pings(&self) -> &[([u8; 8], bool)] {
    &self.pings
  }

  /// All received `GOAWAY` frames as `(last_stream_id, error_code)`.
  pub fn goaways(&self) -> &[(StreamId, H2Error)] {
    &self.goaways
  }

  /// Connection-level error observed by `h2-proto`, if any.
  pub fn conn_error(&self) -> Option<H2Error> {
    self.conn_error
  }

  /// Number of streams currently active inside `h2-proto`.
  pub fn open_stream_count(&self) -> u32 {
    self
      .conn
      .active_local_streams()
      .saturating_add(self.conn.active_peer_streams())
  }

  /// Total bytes read from [`End`].
  pub fn total_rx(&self) -> usize {
    self.total_rx
  }

  /// Total bytes written to [`End`].
  pub fn total_tx(&self) -> usize {
    self.total_tx
  }

  /// Borrows the underlying `h2_proto::Connection`.
  pub fn conn(&self) -> &Connection<Ro> {
    &self.conn
  }

  /// Mutably borrows the underlying `h2_proto::Connection`.
  pub fn conn_mut(&mut self) -> &mut Connection<Ro> {
    &mut self.conn
  }

  /// Returns a snapshot [`PeerReport`].
  pub fn report(&self) -> PeerReport {
    PeerReport {
      streams: self.streams.clone(),
      pings: self.pings.clone(),
      goaways: self.goaways.clone(),
      conn_error: self.conn_error,
      open_streams: self.open_stream_count(),
      total_rx: self.total_rx,
      total_tx: self.total_tx,
    }
  }

  /// Consumes this peer and returns its final [`PeerReport`].
  pub fn into_report(self) -> PeerReport {
    self.report()
  }

  /// Consumes this peer and returns its underlying [`End`].
  pub fn into_end(self) -> End {
    self.end
  }

  /// Runs the peer interactively with `on_event` until EOF, a cut, `FlushAndClose`, or `Stop`.
  pub async fn run_script(
    &mut self,
    mut on_event: impl FnMut(&mut Self, PeerEvent) -> ScriptControl,
  ) {
    self.stopped = false;
    poll_fn(|cx| self.poll_drive(cx, &mut on_event)).await;
  }

  /// Drives I/O until at least one [`PeerEvent`] arrives (or EOF/cut), returning all new events.
  pub async fn next_events(&mut self) -> Vec<PeerEvent> {
    let mut out = Vec::new();
    poll_fn(|cx| {
      loop {
        if !self.pending_events.is_empty() {
          out.extend(self.pending_events.drain(..));
          return Poll::Ready(());
        }
        let progressed = self.poll_io_step(cx);
        if !self.pending_events.is_empty() {
          out.extend(self.pending_events.drain(..));
          return Poll::Ready(());
        }
        if self.stopped || (self.read_done && (self.write_done || self.tx_buf.is_empty())) {
          return Poll::Ready(());
        }
        if !progressed {
          return Poll::Pending;
        }
      }
    })
    .await;
    out
  }

  /// Flushes all currently queued bytes in `tx_buf` to the [`End`] (without closing).
  pub async fn flush(&mut self) -> io::Result<()> {
    self.pump_bodies();
    self.drain_tx();
    poll_fn(|cx| {
      while !self.tx_buf.is_empty() {
        let (front, _) = self.tx_buf.as_slices();
        let limit = self.remaining_tx_budget(front.len());
        if limit == 0 {
          self.write_done = true;
          return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.end).poll_write(cx, &front[..limit]) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(Ok(0)) => {
            self.write_done = true;
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
          }
          Poll::Ready(Ok(n)) => {
            self.tx_buf.drain(..n);
            self.total_tx += n;
            if self.cut_after_tx.is_some_and(|cap| self.total_tx >= cap) {
              self.write_done = true;
              return Poll::Ready(Ok(()));
            }
          }
          Poll::Ready(Err(err)) => {
            self.write_done = true;
            return Poll::Ready(Err(err));
          }
        }
      }
      Pin::new(&mut self.end).poll_flush(cx)
    })
    .await
  }

  /// Flushes all queued bytes and closes our write side of the [`End`].
  pub async fn close(&mut self) -> io::Result<()> {
    let _ = self.flush().await;
    poll_fn(|cx| Pin::new(&mut self.end).poll_close(cx)).await
  }

  fn retry_on_would_block<T>(
    &mut self,
    mut call: impl FnMut(&mut Connection<Ro>) -> Result<T, h2_proto::Error>,
  ) -> Result<T, h2_proto::Error> {
    match call(&mut self.conn) {
      Err(h2_proto::Error::WouldBlock) => {
        self.drain_tx();
        let res = call(&mut self.conn);
        self.drain_tx();
        res
      }
      other => {
        self.drain_tx();
        other
      }
    }
  }

  fn remaining_tx_budget(&self, want: usize) -> usize {
    match self.cut_after_tx {
      Some(cap) => want.min(cap.saturating_sub(self.total_tx)),
      None => want,
    }
  }

  fn remaining_rx_budget(&self, want: usize) -> usize {
    match self.cut_after_rx {
      Some(cap) => want.min(cap.saturating_sub(self.total_rx)),
      None => want,
    }
  }

  fn drain_tx(&mut self) {
    while let Some(tx) = self.conn.poll_transmit() {
      let bytes = tx.bytes();
      let len = bytes.len();
      self.tx_buf.extend(bytes.iter().copied());
      let _ = self.conn.consume_transmit(len);
    }
  }

  fn pump_bodies(&mut self) {
    self.drain_tx();
    if self.tx_buf.len() >= self.max_tx_buf {
      return;
    }
    let sids: Vec<StreamId> = self.out_bodies.keys().copied().collect();
    for sid in sids {
      while self.tx_buf.len() < self.max_tx_buf {
        self.drain_tx();
        let state = {
          let Some(body) = self.out_bodies.get_mut(&sid) else {
            break;
          };
          while body.chunks.front().is_some_and(|c| body.pos >= c.len()) {
            body.chunks.pop_front();
            body.pos = 0;
          }
          if body.chunks.is_empty() {
            (true, body.trailers.clone(), body.end_stream, 0usize, true)
          } else {
            let front_len = body.chunks.front().map_or(0, Vec::len);
            let rem = front_len.saturating_sub(body.pos);
            let is_single = body.chunks.len() == 1;
            (false, None, body.end_stream, rem, is_single)
          }
        };
        let (is_empty, trailers, end_stream, rem, is_single) = state;
        if is_empty {
          if let Some(trailers) = trailers {
            match self.conn.send_trailers(sid, &OwnedHeaders(trailers)) {
              Ok(()) => {
                self.out_bodies.remove(&sid);
                self.drain_tx();
              }
              Err(h2_proto::Error::WouldBlock) => {
                self.drain_tx();
                break;
              }
              Err(_) => {
                self.out_bodies.remove(&sid);
              }
            }
          } else if end_stream {
            match self.conn.start_data(sid, 0, true) {
              Ok(start) => {
                self.tx_buf.extend(start.header().iter().copied());
                self.out_bodies.remove(&sid);
              }
              Err(h2_proto::Error::WouldBlock) => {
                self.drain_tx();
                break;
              }
              Err(_) => {
                self.out_bodies.remove(&sid);
              }
            }
          }
          break;
        }

        let has_trailers = self
          .out_bodies
          .get(&sid)
          .is_some_and(|body| body.trailers.is_some());
        let max_frame = usize::try_from(self.conn.peer_settings().max_frame_size())
          .unwrap_or(MAX_DATA_CHUNK)
          .min(MAX_DATA_CHUNK);
        let want = rem.min(max_frame);
        let is_last_bytes = is_single && want == rem;
        let end_here = end_stream && !has_trailers && is_last_bytes;

        match self.conn.start_data(sid, want, end_here) {
          Ok(start) => {
            let n = start.len();
            self.tx_buf.extend(start.header().iter().copied());
            if let Some(body) = self.out_bodies.get_mut(&sid) {
              if let Some(front) = body.chunks.front() {
                self
                  .tx_buf
                  .extend(front[body.pos..body.pos + n].iter().copied());
              }
              body.pos += n;
              if body.chunks.front().is_some_and(|c| body.pos >= c.len()) {
                body.chunks.pop_front();
                body.pos = 0;
              }
            }
            if start.end_stream() {
              self.out_bodies.remove(&sid);
              break;
            }
            if n == 0 {
              break;
            }
          }
          Err(h2_proto::Error::FlowControlBlocked) => break,
          Err(h2_proto::Error::WouldBlock) => {
            self.drain_tx();
            break;
          }
          Err(_) => {
            self.out_bodies.remove(&sid);
            break;
          }
        }
      }
    }
  }

  fn feed_bytes(&mut self, input: &[u8]) {
    let mut pos = 0usize;
    while pos < input.len() {
      let mut to_release: Vec<(StreamId, u32)> = Vec::new();
      let res = self.conn.handle_bytes(&input[pos..], |item| match item {
        InboundItem::HeaderField(hf) => {
          let f = hf.field();
          self
            .in_headers
            .entry(hf.stream_id())
            .or_default()
            .push(DecodedField {
              name: f.name().to_vec(),
              value: f.value().to_vec(),
              never_index: f.never_index(),
            });
        }
        InboundItem::HeadersComplete(hc) => {
          let sid = hc.stream_id();
          let fields = self.in_headers.remove(&sid).unwrap_or_default();
          let st = self.streams.entry(sid).or_default();
          let is_trailers = hc.is_trailers();
          let end_stream = hc.end_stream() || is_trailers;
          let is_interim = Ro::IS_CLIENT
            && !is_trailers
            && fields
              .iter()
              .any(|f| f.name == b":status" && f.value.len() == 3 && f.value[0] == b'1');
          if is_trailers {
            st.trailers = fields;
            st.trailers_complete = true;
            st.end_stream = true;
          } else if is_interim {
            st.interims.push(fields);
          } else {
            st.headers = fields;
            st.headers_complete = true;
            st.headers_end_stream = hc.end_stream();
            if hc.end_stream() {
              st.end_stream = true;
            }
          }
          self.pending_events.push_back(PeerEvent::Headers {
            stream_id: sid,
            end_stream,
            is_trailers,
          });
          if end_stream {
            self.pending_events.push_back(PeerEvent::StreamEnded(sid));
          }
        }
        InboundItem::HeadersRejected(ev) => {
          self.in_headers.remove(&ev.stream_id());
        }
        InboundItem::HeadersTooLarge(ev) => {
          self.in_headers.remove(&ev.stream_id());
        }
        InboundItem::Data(d) => {
          let sid = d.stream_id();
          let payload = d.payload();
          let st = self.streams.entry(sid).or_default();
          st.data.extend_from_slice(payload);
          let total = st.data.len();
          let end_stream = d.end_stream();
          if end_stream {
            st.end_stream = true;
          }
          if !payload.is_empty() {
            to_release.push((sid, payload.len() as u32));
          }
          self.pending_events.push_back(PeerEvent::Data {
            stream_id: sid,
            len: payload.len(),
            total,
            end_stream,
          });
          if end_stream {
            self.pending_events.push_back(PeerEvent::StreamEnded(sid));
          }
        }
        InboundItem::GoAway(ga) => {
          self.goaways.push((ga.last_stream_id(), ga.error_code()));
        }
        _ => {}
      });

      if self.auto_release {
        for (sid, len) in to_release {
          let _ = self.release_data(sid, len);
        }
      }

      let mut took_events = 0usize;
      while let Some(ev) = self.conn.poll_event() {
        took_events += 1;
        match ev {
          Event::PeerSettings(_) => {
            self.pending_events.push_back(PeerEvent::PeerSettings);
          }
          Event::SettingsAck => {
            self.pending_events.push_back(PeerEvent::SettingsAck);
          }
          Event::RstStream(r) => {
            let sid = r.stream_id();
            let code = r.error_code();
            self.streams.entry(sid).or_default().reset_code = Some(code);
            self.out_bodies.remove(&sid);
            self.pending_events.push_back(PeerEvent::Reset {
              stream_id: sid,
              code,
            });
          }
          Event::PriorityUpdate(pu) => {
            let sid = pu.stream_id();
            let priority = pu.priority();
            self
              .streams
              .entry(sid)
              .or_default()
              .priorities
              .push(priority);
            self.pending_events.push_back(PeerEvent::PriorityUpdate {
              stream_id: sid,
              priority,
            });
          }
          Event::Ping(p) => {
            let opaque = *p.opaque_data();
            let ack = p.is_ack();
            self.pings.push((opaque, ack));
            self
              .pending_events
              .push_back(PeerEvent::Ping { opaque, ack });
          }
          Event::GoAway(ga) => {
            let last_stream_id = ga.last_stream_id();
            let code = ga.error_code();
            self.pending_events.push_back(PeerEvent::GoAway {
              last_stream_id,
              code,
            });
          }
          Event::WindowUpdate(wu) => {
            self.pending_events.push_back(PeerEvent::WindowUpdate {
              stream_id: wu.stream_id(),
            });
          }
          Event::ConnError(ce) => {
            let code = ce.error_code();
            self.conn_error = Some(code);
            self.pending_events.push_back(PeerEvent::ConnError(code));
          }
          _ => {}
        }
      }

      self.drain_tx();
      match res {
        Ok(n) => {
          pos += n;
          if n == 0 && took_events == 0 {
            break;
          }
        }
        Err(h2_proto::Error::Protocol(code)) => {
          self.conn_error = Some(code);
          self.pending_events.push_back(PeerEvent::ConnError(code));
          break;
        }
        Err(_) => break,
      }
    }
    self.pump_bodies();
  }

  fn poll_io_step(&mut self, cx: &mut Context<'_>) -> bool {
    let mut progressed = false;
    self.pump_bodies();
    self.drain_tx();

    // 1. Write queued bytes to `End`.
    if !self.write_done && !self.tx_buf.is_empty() {
      loop {
        let (front, _) = self.tx_buf.as_slices();
        if front.is_empty() {
          break;
        }
        let limit = self.remaining_tx_budget(front.len());
        if limit == 0 {
          self.write_done = true;
          self.stopped = true;
          progressed = true;
          break;
        }
        match Pin::new(&mut self.end).poll_write(cx, &front[..limit]) {
          Poll::Pending => break,
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            self.write_done = true;
            self.tx_buf.clear();
            self.out_bodies.clear();
            progressed = true;
            break;
          }
          Poll::Ready(Ok(n)) => {
            self.tx_buf.drain(..n);
            self.total_tx += n;
            progressed = true;
            if self.cut_after_tx.is_some_and(|cap| self.total_tx >= cap) {
              self.write_done = true;
              self.stopped = true;
              break;
            }
            self.pump_bodies();
          }
        }
      }
    }

    if self.stopped {
      return progressed;
    }

    // 2. Read incoming bytes from `End` unless paused or finished.
    if !self.read_done && !self.stop_reading {
      let mut scratch = [0u8; 16 * 1024];
      let limit = self.remaining_rx_budget(scratch.len());
      if limit == 0 {
        self.read_done = true;
        progressed = true;
      } else {
        match Pin::new(&mut self.end).poll_read(cx, &mut scratch[..limit]) {
          Poll::Pending => {}
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
            self.read_done = true;
            let _ = self.conn.handle_eof();
            self.pending_events.push_back(PeerEvent::Eof);
            progressed = true;
          }
          Poll::Ready(Ok(n)) => {
            self.total_rx += n;
            self.feed_bytes(&scratch[..n]);
            progressed = true;
            if self.cut_after_rx.is_some_and(|cap| self.total_rx >= cap) {
              self.read_done = true;
            }
          }
        }
      }
    }

    progressed
  }

  fn poll_drive(
    &mut self,
    cx: &mut Context<'_>,
    on_event: &mut impl FnMut(&mut Self, PeerEvent) -> ScriptControl,
  ) -> Poll<()> {
    loop {
      while let Some(ev) = self.pending_events.pop_front() {
        match on_event(self, ev) {
          ScriptControl::Continue => {}
          ScriptControl::FlushAndClose => {
            self.closing = true;
          }
          ScriptControl::Stop => {
            self.stopped = true;
            return Poll::Ready(());
          }
        }
      }

      if self.stopped {
        return Poll::Ready(());
      }

      let progressed = self.poll_io_step(cx);

      if !self.pending_events.is_empty() {
        continue;
      }

      if self.stopped {
        return Poll::Ready(());
      }

      if self.closing && (self.write_done || (self.tx_buf.is_empty() && self.out_bodies.is_empty()))
      {
        if self.write_done {
          return Poll::Ready(());
        }
        match Pin::new(&mut self.end).poll_close(cx) {
          Poll::Ready(_) => return Poll::Ready(()),
          Poll::Pending => return Poll::Pending,
        }
      }

      if self.read_done
        && (self.write_done || (self.tx_buf.is_empty() && self.out_bodies.is_empty()))
      {
        return Poll::Ready(());
      }

      if !progressed {
        return Poll::Pending;
      }
    }
  }
}

impl H2Peer<Server> {
  /// Sends an informational `1xx` response head on `sid`.
  pub fn send_interim(
    &mut self,
    sid: StreamId,
    status: u16,
    headers: &[(&str, &str)],
  ) -> Result<(), h2_proto::Error> {
    let mut hdrs = Vec::with_capacity(1 + headers.len());
    hdrs.push((b":status".to_vec(), status.to_string().into_bytes()));
    for (k, v) in headers {
      hdrs.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    let owned = OwnedHeaders(hdrs);
    self.retry_on_would_block(|conn| conn.send_response(sid, &owned, false))
  }

  /// Sends a final response head on `sid` without queueing any body yet.
  pub fn send_response_head(
    &mut self,
    sid: StreamId,
    status: u16,
    headers: &[(&str, &str)],
    end_stream: bool,
  ) -> Result<(), h2_proto::Error> {
    let mut hdrs = Vec::with_capacity(1 + headers.len());
    hdrs.push((b":status".to_vec(), status.to_string().into_bytes()));
    for (k, v) in headers {
      hdrs.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    let owned = OwnedHeaders(hdrs);
    self.retry_on_would_block(|conn| conn.send_response(sid, &owned, end_stream))
  }

  /// Sends a final response head, body (framed via `start_data`), and optional trailers on `sid`.
  pub fn send_response(
    &mut self,
    sid: StreamId,
    status: u16,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    trailers: Option<Vec<(String, String)>>,
  ) -> Result<(), h2_proto::Error> {
    let end_head = body.is_empty() && trailers.is_none();
    self.send_response_head(sid, status, headers, end_head)?;
    if !end_head {
      let encoded_trailers = trailers.map(|t| {
        t.into_iter()
          .map(|(k, v)| (k.into_bytes(), v.into_bytes()))
          .collect()
      });
      self
        .out_bodies
        .insert(sid, OutBody::new(body, encoded_trailers, true));
      self.pump_bodies();
    }
    Ok(())
  }
}

impl H2Peer<Client> {
  /// Sends a plain `CONNECT` request head (`:method` `CONNECT`, `:authority`, and extra headers)
  /// without ending the stream, returning the new stream ID.
  pub fn send_connect(
    &mut self,
    authority: &str,
    headers: &[(&str, &str)],
  ) -> Result<StreamId, h2_proto::Error> {
    let mut hdrs = Vec::with_capacity(2 + headers.len());
    hdrs.push((b":method".to_vec(), b"CONNECT".to_vec()));
    hdrs.push((b":authority".to_vec(), authority.as_bytes().to_vec()));
    for (k, v) in headers {
      hdrs.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    let owned = OwnedHeaders(hdrs);
    self.retry_on_would_block(|conn| conn.send_request(&owned, false))
  }

  /// Sends an RFC 8441 Extended `CONNECT` request head (`:method` `CONNECT`, `:protocol`,
  /// `:scheme`, `:authority`, `:path`, and extra headers) without ending the stream.
  pub fn send_extended_connect(
    &mut self,
    scheme: &str,
    authority: &str,
    path: &str,
    protocol: &str,
    headers: &[(&str, &str)],
  ) -> Result<StreamId, h2_proto::Error> {
    let mut hdrs = Vec::with_capacity(5 + headers.len());
    hdrs.push((b":method".to_vec(), b"CONNECT".to_vec()));
    hdrs.push((b":protocol".to_vec(), protocol.as_bytes().to_vec()));
    hdrs.push((b":scheme".to_vec(), scheme.as_bytes().to_vec()));
    hdrs.push((b":authority".to_vec(), authority.as_bytes().to_vec()));
    hdrs.push((b":path".to_vec(), path.as_bytes().to_vec()));
    for (k, v) in headers {
      hdrs.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    let owned = OwnedHeaders(hdrs);
    self.retry_on_would_block(|conn| conn.send_request(&owned, false))
  }

  /// Sends a request head without queueing any body yet, returning the new stream ID.
  pub fn send_request_head(
    &mut self,
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &[(&str, &str)],
    end_stream: bool,
  ) -> Result<StreamId, h2_proto::Error> {
    let mut hdrs = Vec::with_capacity(4 + headers.len());
    hdrs.push((b":method".to_vec(), method.as_bytes().to_vec()));
    hdrs.push((b":scheme".to_vec(), scheme.as_bytes().to_vec()));
    hdrs.push((b":authority".to_vec(), authority.as_bytes().to_vec()));
    hdrs.push((b":path".to_vec(), path.as_bytes().to_vec()));
    for (k, v) in headers {
      hdrs.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
    }
    let owned = OwnedHeaders(hdrs);
    self.retry_on_would_block(|conn| conn.send_request(&owned, end_stream))
  }

  /// Sends a request head, body (framed via `start_data`), and optional trailers, returning the new stream ID.
  #[allow(clippy::too_many_arguments)]
  pub fn send_request(
    &mut self,
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    trailers: Option<Vec<(String, String)>>,
  ) -> Result<StreamId, h2_proto::Error> {
    let end_head = body.is_empty() && trailers.is_none();
    let sid = self.send_request_head(method, scheme, authority, path, headers, end_head)?;
    if !end_head {
      let encoded_trailers = trailers.map(|t| {
        t.into_iter()
          .map(|(k, v)| (k.into_bytes(), v.into_bytes()))
          .collect()
      });
      self
        .out_bodies
        .insert(sid, OutBody::new(body, encoded_trailers, true));
      self.pump_bodies();
    }
    Ok(sid)
  }
}

/// Encodes a raw HTTP/2 `GOAWAY` frame with an explicit `last_stream_id` and error code.
pub fn raw_goaway(last_stream_id: StreamId, code: H2Error) -> Vec<u8> {
  let mut buf = [0u8; 32];
  let n = h2_proto::frame::encode_goaway(last_stream_id, code, &[], &mut buf).expect("goaway");
  buf[..n].to_vec()
}
