//! RFC 9298 proxying UDP in HTTP/3 ([`UdpTunnel`] and `connect_udp` request construction).

use crate::{
  driver::tunnel::Tunnel,
  engine::{self, Code},
};
use core::{
  fmt,
  future::poll_fn,
  pin::Pin,
  task::{Context, Poll},
};
use fulmar_proto::{Bytes, Error, ErrorKind, Fields, Method, Request, RequestHead, RetryClass};
use futures_util::AsyncRead as _;
use h3_proto::{
  CapsuleDecoder, CapsuleItem, H3Error,
  connect_udp::{
    MAX_UDP_PAYLOAD_LEN, PROTOCOL, decode_udp_payload, encode_udp_payload,
    parse_well_known_masque_udp_path,
  },
};
use std::collections::VecDeque;

const CAPSULE_CAP: usize = 65_536;
const STACK_READ_BUF: usize = 1_024;
const MAX_STREAM_BYTES_PER_POLL: usize = 64 * 1024;
const MAX_DATAGRAMS_PER_POLL: usize = 64;
const MAX_CONSECUTIVE_DATAGRAMS: u8 = 16;

#[inline]
fn invalid_unprocessed() -> Error {
  Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed)
}

#[inline]
fn closed_err() -> Error {
  Error::new(ErrorKind::Closed, RetryClass::Unknown)
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
    b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
    b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
    _ => None,
  }
}

/// Decodes `%XX` escapes in a validated `{target_host}` URI path segment into a plain host string.
pub(crate) fn percent_decode_host(raw: &str) -> Option<String> {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0usize;
  while let Some(&b) = bytes.get(i) {
    if b == b'%' {
      let hi = bytes.get(i.saturating_add(1)).copied().and_then(hex_val)?;
      let lo = bytes.get(i.saturating_add(2)).copied().and_then(hex_val)?;
      out.push(hi.wrapping_shl(4) | lo);
      i = i.saturating_add(3);
    } else {
      out.push(b);
      i = i.saturating_add(1);
    }
  }
  String::from_utf8(out).ok()
}

/// Builds and validates a `connect-udp` Extended `CONNECT` request for the default RFC 9298 §2
/// URI template (`/.well-known/masque/udp/{host}/{port}/`).
pub(crate) fn build_connect_udp_request(
  authority: &str,
  host: &str,
  port: u16,
  fields: Fields,
) -> Result<Request, Error> {
  if !http_semantics::grammar::is_valid_authority(authority)
    || fields
      .iter()
      .any(|f| f.name().eq_ignore_ascii_case("capsule-protocol"))
  {
    return Err(invalid_unprocessed());
  }

  let mut encoded_host = String::with_capacity(host.len());
  for ch in host.chars() {
    if ch == ':' {
      encoded_host.push_str("%3A");
    } else {
      encoded_host.push(ch);
    }
  }
  let path = format!("/.well-known/masque/udp/{encoded_host}/{port}/");
  let (parsed_host, parsed_port) =
    parse_well_known_masque_udp_path(&path).map_err(|_| invalid_unprocessed())?;
  if parsed_port != port || percent_decode_host(parsed_host).as_deref() != Some(host) {
    return Err(invalid_unprocessed());
  }

  let uri = format!("https://{authority}{path}");
  let mut req = Request::get(&uri)
    .map_err(|_| invalid_unprocessed())?
    .with_upgrade(PROTOCOL)
    .map_err(|_| invalid_unprocessed())?
    .with_field("capsule-protocol", "?1")
    .map_err(|_| invalid_unprocessed())?;
  for field in fields.iter() {
    req
      .head_mut()
      .fields_mut()
      .append(field.name(), field.value())
      .map_err(|_| invalid_unprocessed())?;
    if field.is_sensitive() {
      let _ = req.head_mut().fields_mut().mark_sensitive(field.name());
    }
  }
  Ok(req)
}

/// UDP through a proxy (RFC 9298): a [`Tunnel`] that speaks `connect-udp`, on either side.
///
/// There is no separate sending handle because [`send`](Self::send) never waits; a single task can
/// await [`recv`](Self::recv) while sending in a `select!`.
///
/// # Notes
///
/// - Datagrams share congestion control with streams on the same connection; place heavy UDP
///   tunnels on a dedicated connection when you want them isolated from ordinary requests.
/// - Carrying QUIC inside a UDP tunnel requires at least 1,200 octets for Initial packets; poll
///   [`max_payload`](Self::max_payload) again until it reports at least 1,200 octets once path MTU
///   discovery has run.
/// - Even a caller that only sends must still poll [`recv`](Self::recv) so incoming capsules on the
///   underlying stream do not stall flow control.
/// - Dropping a `UdpTunnel` without calling [`close`](Self::close) resets the underlying stream.
pub struct UdpTunnel {
  tunnel: Tunnel,
  decoder: CapsuleDecoder<'static>,
  pending: VecDeque<Bytes>,
  datagram_run: u8,
  datagrams_ended: bool,
  stream_end: Option<Error>,
  ended: bool,
}

impl UdpTunnel {
  /// Wraps a [`Tunnel`] whose request was a `connect-udp` (on a server, the tunnel returned by
  /// [`Responder::upgrade`](crate::Responder::upgrade)).
  pub const fn new(tunnel: Tunnel) -> Self {
    Self {
      tunnel,
      decoder: CapsuleDecoder::new(CAPSULE_CAP),
      pending: VecDeque::new(),
      datagram_run: 0,
      datagrams_ended: false,
      stream_end: None,
      ended: false,
    }
  }

  /// Extracts `(host, port)` from a `connect-udp` request using the default RFC 9298 §2 URI
  /// template (`/.well-known/masque/udp/{target_host}/{target_port}/`).
  ///
  /// Returns `None` if the request is not `CONNECT` with `:protocol` `connect-udp` or does not
  /// match the default template. Any `%`-escaped colons in an IPv6 target host are decoded.
  /// Custom templates are parsed by the application directly.
  pub fn target(head: &RequestHead) -> Option<(String, u16)> {
    if head.method() != &Method::CONNECT
      || !head
        .protocol()
        .is_some_and(|p| p.eq_ignore_ascii_case(PROTOCOL))
    {
      return None;
    }
    let (raw_host, port) = parse_well_known_masque_udp_path(head.path_and_query()).ok()?;
    let host = percent_decode_host(raw_host)?;
    Some((host, port))
  }

  /// Encodes `payload` with RFC 9298 Context ID `0` and queues it as an HTTP datagram without
  /// waiting.
  ///
  /// # Errors
  ///
  /// Returns [`engine::DatagramError::Unsupported`] if datagrams are not supported,
  /// [`engine::DatagramError::Closed`] if the tunnel is closed or has failed, or
  /// [`engine::DatagramError::TooLarge`] if `payload` exceeds [`max_payload`](Self::max_payload)
  /// or the RFC 9298 65,527-octet UDP payload limit.
  pub fn send(&self, payload: &[u8]) -> Result<(), engine::DatagramError> {
    let encoded_len = payload.len().saturating_add(1);
    self.tunnel.preflight_datagram(encoded_len)?;
    if payload.len() > MAX_UDP_PAYLOAD_LEN {
      return Err(engine::DatagramError::TooLarge);
    }
    let mut buf = vec![0u8; encoded_len];
    let n = encode_udp_payload(payload, &mut buf).map_err(|_| engine::DatagramError::TooLarge)?;
    buf.truncate(n);
    self.tunnel.send_datagram(Bytes::from(buf))
  }

  /// Receives the next proxied UDP payload from either HTTP datagrams or `DATAGRAM` capsules on
  /// the underlying stream (RFC 9298 §5). Safe to cancel.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] once the tunnel has ended cleanly or the connection is over,
  /// whoever closed it (carrying the peer's application error code on [`Error::code`] when
  /// present), [`ErrorKind::Reset`] if the peer reset the stream, [`ErrorKind::Timeout`] if a time
  /// limit such as shutdown drain elapsed, or [`ErrorKind::Protocol`] if the peer sent a malformed
  /// datagram context, an oversized Context ID `0` `DATAGRAM` capsule, a truncated capsule, or
  /// broke the transport protocol.
  pub async fn recv(&mut self) -> Result<Bytes, Error> {
    poll_fn(|cx| self.poll_recv(cx)).await
  }

  /// Polls one chunk from the underlying tunnel stream, decoding capsules into `self.pending`.
  /// Returns `Some(poll)` when `poll_recv` should return immediately, or `None` to keep looping.
  fn poll_stream_once(
    &mut self,
    cx: &mut Context<'_>,
    stream_bytes: &mut usize,
    fall_through_on_pending: bool,
  ) -> Option<Poll<Result<Bytes, Error>>> {
    let mut stack = [0u8; STACK_READ_BUF];
    match Pin::new(&mut self.tunnel).poll_read(cx, &mut stack) {
      Poll::Ready(Ok(0)) => {
        if self.decoder.fin().is_err() {
          self.ended = true;
          self.tunnel.reset_in_place(Code::MESSAGE_ERROR);
          return Some(Poll::Ready(Err(Error::new(
            ErrorKind::Protocol,
            RetryClass::Unknown,
          ))));
        }
        self.stream_end = Some(closed_err());
        if self.datagrams_ended {
          self.ended = true;
          return Some(Poll::Ready(Err(closed_err())));
        }
        None
      }
      Poll::Ready(Ok(n)) => {
        let chunk = stack.get(..n).unwrap_or(&[]);
        let mut items = self.decoder.feed(chunk);
        let mut protocol_err: Option<Code> = None;
        loop {
          match items.next() {
            Ok(Some(CapsuleItem::Capsule(cap))) if cap.is_datagram() => {
              match decode_udp_payload(cap.payload()) {
                Ok(decoded) if decoded.is_udp_packet() => {
                  self
                    .pending
                    .push_back(Bytes::from(decoded.payload().to_vec()));
                }
                Ok(_) => {}
                Err(_) => {
                  protocol_err = Some(Code::new(H3Error::DatagramError.code()));
                  break;
                }
              }
            }
            Ok(Some(CapsuleItem::OversizedDatagram {
              context: Some(0) | None,
              ..
            })) => {
              protocol_err = Some(Code::new(H3Error::DatagramError.code()));
              break;
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
              protocol_err = Some(Code::MESSAGE_ERROR);
              break;
            }
          }
        }
        drop(items);
        if let Some(code) = protocol_err {
          self.pending.clear();
          self.ended = true;
          self.tunnel.reset_in_place(code);
          return Some(Poll::Ready(Err(Error::new(
            ErrorKind::Protocol,
            RetryClass::Unknown,
          ))));
        }
        *stream_bytes = stream_bytes.saturating_add(n);
        if let Some(pkt) = self.pending.pop_front() {
          return Some(Poll::Ready(Ok(pkt)));
        }
        if *stream_bytes >= MAX_STREAM_BYTES_PER_POLL {
          cx.waker().wake_by_ref();
          return Some(Poll::Pending);
        }
        None
      }
      Poll::Ready(Err(_)) => {
        let err = self.tunnel.read_error().unwrap_or_else(closed_err);
        self.stream_end = Some(err.clone());
        if self.datagrams_ended {
          self.ended = true;
          return Some(Poll::Ready(Err(err)));
        }
        None
      }
      Poll::Pending => (!fall_through_on_pending).then_some(Poll::Pending),
    }
  }

  /// Single-poll form of [`recv`](Self::recv).
  ///
  /// # Errors
  ///
  /// As [`recv`](Self::recv).
  pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, Error>> {
    // `UdpTunnel` reads the stream as well as the datagrams. Capsules come there, and if nobody
    // reads them the window fills. After 16 consecutive datagrams handed out, ask the stream first.
    let mut stream_bytes = 0usize;
    let mut skipped_datagrams = 0usize;
    loop {
      if let Some(pkt) = self.pending.pop_front() {
        return Poll::Ready(Ok(pkt));
      }
      if self.ended {
        return Poll::Ready(Err(closed_err()));
      }

      if self.datagram_run >= MAX_CONSECUTIVE_DATAGRAMS && self.stream_end.is_none() {
        self.datagram_run = 0;
        if let Some(poll) = self.poll_stream_once(cx, &mut stream_bytes, true) {
          return poll;
        }
      }

      if !self.datagrams_ended {
        match self.tunnel.poll_recv_datagram(cx) {
          Poll::Ready(Ok(mut raw)) => {
            self.datagram_run = self.datagram_run.saturating_add(1);
            match decode_udp_payload(&raw) {
              Ok(decoded) if decoded.is_udp_packet() => {
                let offset = raw.len().saturating_sub(decoded.payload().len());
                raw.advance(offset);
                return Poll::Ready(Ok(raw));
              }
              Ok(_) => {
                skipped_datagrams = skipped_datagrams.saturating_add(1);
                if skipped_datagrams >= MAX_DATAGRAMS_PER_POLL {
                  cx.waker().wake_by_ref();
                  return Poll::Pending;
                }
                continue;
              }
              Err(_) => {
                self.ended = true;
                self
                  .tunnel
                  .reset_in_place(Code::new(H3Error::DatagramError.code()));
                return Poll::Ready(Err(Error::new(ErrorKind::Protocol, RetryClass::Unknown)));
              }
            }
          }
          Poll::Ready(Err(_)) => {
            self.datagrams_ended = true;
            self.datagram_run = 0;
          }
          Poll::Pending => {
            self.datagram_run = 0;
          }
        }
      }

      if let Some(err) = self.stream_end.as_ref() {
        if self.datagrams_ended {
          self.ended = true;
          return Poll::Ready(Err(err.clone()));
        }
        return Poll::Pending;
      }

      if let Some(poll) = self.poll_stream_once(cx, &mut stream_bytes, false) {
        return poll;
      }
    }
  }

  /// Current maximum UDP payload length in octets (one octet less than [`Tunnel::max_datagram`]
  /// for the leading Context ID `0` byte), or `None` when not supported or not yet known.
  pub fn max_payload(&self) -> Option<usize> {
    self.tunnel.max_datagram()?.checked_sub(1)
  }

  /// Ends our half of the tunnel in good order. Dropping without calling `close` resets the
  /// stream.
  pub fn close(self) {
    self.tunnel.close_clean();
  }
}

impl fmt::Debug for UdpTunnel {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UdpTunnel")
      .field("tunnel", &self.tunnel)
      .field("pending", &self.pending.len())
      .field("ended", &self.ended)
      .finish()
  }
}
