//! Per-stream state, outbound scheduling lists, critical stream queues, and client request queue.

use crate::{
  Limits,
  engine::{
    datagrams::{StreamDatagrams, is_datagram_protocol},
    facts::{End, Facts},
    types::{Code, InboundRequest, InboundResponse, RequestSettings},
  },
  quic::{QuicBytes, StreamId},
};
use core::time::Duration;
use fulmar_proto::{
  BodyLength, Bytes, Error, Fields, Method, RequestHead, Timeouts, Wait, pool::Lane,
};
use h3_proto::{
  Client, Connection as H3Connection, DataStart, DatagramStart, Error as H3ProtoError,
  Event as H3Event, Frame, Frames, General, H3Error, Headers, HttpDatagram, Limits as H3Limits,
  PriorityTarget, Provided, Server, StreamId as H3StreamId, StreamRole, Transmit as H3Transmit,
};
use http_semantics::priority::{Priority, PriorityOverride};
use std::{
  collections::{HashMap, VecDeque},
  time::Instant,
};

/// Role-erased wrapper around `h3_proto::Connection<Client|Server, General>` so `Engine<Ro: Role>`
/// keeps its exact public `Ro: Role` bound while invoking role-specific `h3-proto` methods.
pub(crate) enum H3Core {
  Client(Box<H3Connection<Client, General>>),
  Server(Box<H3Connection<Server, General>>),
}

/// Active protocol core inside `Conn`: HTTP/3, or HTTP/0.9 (`hq-interop`) when `__interop` is
/// enabled and negotiated by ALPN.
#[cfg(feature = "__interop")]
pub(crate) enum Core {
  H3(H3Core),
  Hq(Box<crate::engine::hq::Hq>),
}

#[cfg(not(feature = "__interop"))]
pub(crate) type Core = H3Core;

pub(crate) enum CoreDataStart {
  H3(DataStart),
  #[cfg(feature = "__interop")]
  Empty,
}

impl CoreDataStart {
  pub(crate) fn header(&self) -> &[u8] {
    match self {
      Self::H3(d) => d.header(),
      #[cfg(feature = "__interop")]
      Self::Empty => &[],
    }
  }
}

pub(crate) enum CoreFrames<'a> {
  Client(Frames<'a, Client>),
  Server(Frames<'a, Server>),
  #[cfg(feature = "__interop")]
  Hq(crate::engine::hq::HqFrames<'a>),
}

impl CoreFrames<'_> {
  pub(crate) fn next(&mut self) -> Result<Option<Frame<'_>>, H3Error> {
    match self {
      Self::Client(f) => f.next(),
      Self::Server(f) => f.next(),
      #[cfg(feature = "__interop")]
      Self::Hq(f) => f.next(),
    }
  }

  pub(crate) fn taken(&self) -> usize {
    match self {
      Self::Client(f) => f.taken(),
      Self::Server(f) => f.taken(),
      #[cfg(feature = "__interop")]
      Self::Hq(f) => f.taken(),
    }
  }
}

impl H3Core {
  pub(crate) fn new_client(limits: H3Limits, datagrams: bool) -> Self {
    let mut conn = Box::new(H3Connection::<Client, General>::new(limits));
    conn.set_ignore_origin(true);
    if datagrams {
      let _ = conn.enable_h3_datagram(65_535);
    }
    Self::Client(conn)
  }

  pub(crate) fn new_server(limits: H3Limits, extended_connect: bool, datagrams: bool) -> Self {
    let mut conn = Box::new(H3Connection::<Server, General>::new(limits));
    let _ = conn.set_extended_connect(extended_connect);
    if datagrams {
      let _ = conn.enable_h3_datagram(65_535);
    }
    Self::Server(conn)
  }

  pub(crate) const fn critical_streams(&self) -> usize {
    3
  }

  pub(crate) fn start(&mut self) -> Result<(), H3ProtoError> {
    match self {
      Self::Client(c) => c.start(),
      Self::Server(c) => c.start(),
    }
  }

  pub(crate) fn provide_stream(&mut self, role: StreamRole, id: H3StreamId) -> Provided {
    match self {
      Self::Client(c) => c.provide_stream(role, id),
      Self::Server(c) => c.provide_stream(role, id),
    }
  }

  pub(crate) fn handle_stream<'a>(
    &'a mut self,
    id: H3StreamId,
    bytes: &'a [u8],
    scratch: &'a mut [u8],
  ) -> Result<CoreFrames<'a>, H3ProtoError> {
    match self {
      Self::Client(c) => c.handle_stream(id, bytes, scratch).map(CoreFrames::Client),
      Self::Server(c) => c.handle_stream(id, bytes, scratch).map(CoreFrames::Server),
    }
  }

  pub(crate) fn is_failed(&self) -> bool {
    match self {
      Self::Client(c) => c.is_failed(),
      Self::Server(c) => c.is_failed(),
    }
  }

  pub(crate) fn is_stream_blocked(&self, id: H3StreamId) -> bool {
    match self {
      Self::Client(c) => c.is_stream_blocked(id),
      Self::Server(c) => c.is_stream_blocked(id),
    }
  }

  pub(crate) fn handle_stream_fin(&mut self, id: H3StreamId) -> Result<(), H3ProtoError> {
    match self {
      Self::Client(c) => c.handle_stream_fin(id),
      Self::Server(c) => c.handle_stream_fin(id),
    }
  }

  pub(crate) fn handle_stream_reset(&mut self, id: H3StreamId, code: u64) {
    match self {
      Self::Client(c) => c.handle_stream_reset(id, code),
      Self::Server(c) => c.handle_stream_reset(id, code),
    }
  }

  pub(crate) fn handle_stop_sending(&mut self, id: H3StreamId) {
    match self {
      Self::Client(c) => c.handle_stop_sending(id),
      Self::Server(c) => c.handle_stop_sending(id),
    }
  }

  pub(crate) fn stop_receiving(&mut self, id: H3StreamId, code: u64) {
    match self {
      Self::Client(c) => c.stop_receiving(id, code),
      Self::Server(c) => c.stop_receiving(id, code),
    }
  }

  pub(crate) fn open_request_into<H: Headers + ?Sized>(
    &mut self,
    id: H3StreamId,
    headers: &H,
    out: &mut Vec<u8>,
  ) -> Result<(), H3ProtoError> {
    match self {
      Self::Client(c) => c.open_request_into(id, headers, out),
      Self::Server(_) => Err(H3ProtoError::Closed),
    }
  }

  pub(crate) fn send_response_into<H: Headers + ?Sized>(
    &mut self,
    id: H3StreamId,
    headers: &H,
    last: bool,
    out: &mut Vec<u8>,
  ) -> Result<(), H3ProtoError> {
    match self {
      Self::Server(c) => c.send_response_into(id, headers, last, out),
      Self::Client(_) => Err(H3ProtoError::Closed),
    }
  }

  pub(crate) fn send_trailers_into<H: Headers + ?Sized>(
    &mut self,
    id: H3StreamId,
    headers: &H,
    out: &mut Vec<u8>,
  ) -> Result<(), H3ProtoError> {
    match self {
      Self::Client(c) => c.send_trailers_into(id, headers, out),
      Self::Server(c) => c.send_trailers_into(id, headers, out),
    }
  }

  pub(crate) fn start_data(
    &mut self,
    id: H3StreamId,
    len: usize,
    end_stream: bool,
  ) -> Result<CoreDataStart, H3ProtoError> {
    match self {
      Self::Client(c) => c.start_data(id, len, end_stream).map(CoreDataStart::H3),
      Self::Server(c) => c.start_data(id, len, end_stream).map(CoreDataStart::H3),
    }
  }

  pub(crate) fn reset_stream(&mut self, id: H3StreamId, code: u64) {
    match self {
      Self::Client(c) => c.reset_stream(id, code),
      Self::Server(c) => c.reset_stream(id, code),
    }
  }

  pub(crate) fn stream_priority(&self, id: H3StreamId) -> Option<Priority> {
    match self {
      Self::Client(c) => c.stream_priority(id),
      Self::Server(c) => c.stream_priority(id),
    }
  }

  pub(crate) fn send_priority_update(
    &mut self,
    target: PriorityTarget,
    priority: Priority,
  ) -> Result<(), H3ProtoError> {
    match self {
      Self::Client(c) => c.send_priority_update(target, priority),
      Self::Server(_) => Ok(()),
    }
  }

  pub(crate) fn poll_transmit(&mut self) -> Option<H3Transmit<'_>> {
    match self {
      Self::Client(c) => c.poll_transmit(),
      Self::Server(c) => c.poll_transmit(),
    }
  }

  pub(crate) fn consume_transmit(&mut self, n: usize) {
    match self {
      Self::Client(c) => c.consume_transmit(n),
      Self::Server(c) => c.consume_transmit(n),
    }
  }

  pub(crate) fn poll_event(&mut self) -> Option<H3Event> {
    match self {
      Self::Client(c) => c.poll_event(),
      Self::Server(c) => c.poll_event(),
    }
  }

  pub(crate) fn announce_goaway(&mut self) -> Result<(), H3ProtoError> {
    match self {
      Self::Client(c) => c.announce_goaway(),
      Self::Server(c) => c.announce_goaway(),
    }
  }

  pub(crate) fn goaway(&mut self) -> Result<Option<u64>, H3ProtoError> {
    match self {
      Self::Client(c) => c.goaway(),
      Self::Server(c) => c.goaway(),
    }
  }

  pub(crate) fn set_peer_max_datagram_size(&mut self, max_size: Option<usize>) {
    match self {
      Self::Client(c) => c.set_peer_max_datagram_size(max_size),
      Self::Server(c) => c.set_peer_max_datagram_size(max_size),
    }
  }

  pub(crate) fn can_send_datagrams(&self) -> bool {
    match self {
      Self::Client(c) => c.can_send_datagrams(),
      Self::Server(c) => c.can_send_datagrams(),
    }
  }

  pub(crate) fn max_datagram_payload_size(&self, id: H3StreamId) -> Option<usize> {
    match self {
      Self::Client(c) => c.max_datagram_payload_size(id),
      Self::Server(c) => c.max_datagram_payload_size(id),
    }
  }

  pub(crate) fn start_datagram(
    &self,
    id: H3StreamId,
    len: usize,
  ) -> Result<DatagramStart, H3ProtoError> {
    match self {
      Self::Client(c) => c.start_datagram(id, len),
      Self::Server(c) => c.start_datagram(id, len),
    }
  }

  pub(crate) fn handle_datagram<'a>(
    &mut self,
    datagram: &'a [u8],
  ) -> Result<Option<HttpDatagram<'a>>, H3Error> {
    match self {
      Self::Client(c) => c.handle_datagram(datagram),
      Self::Server(c) => c.handle_datagram(datagram),
    }
  }

  pub(crate) fn peer_settings_received(&self) -> bool {
    match self {
      Self::Client(c) => c.peer_settings().is_some(),
      Self::Server(c) => c.peer_settings().is_some(),
    }
  }
}

#[cfg(feature = "__interop")]
impl Core {
  pub(crate) fn new_client(limits: H3Limits, datagrams: bool) -> Self {
    Self::H3(H3Core::new_client(limits, datagrams))
  }

  pub(crate) fn new_server(limits: H3Limits, extended_connect: bool, datagrams: bool) -> Self {
    Self::H3(H3Core::new_server(limits, extended_connect, datagrams))
  }

  pub(crate) fn new_hq_client() -> Self {
    Self::Hq(Box::new(crate::engine::hq::Hq::new_client()))
  }

  pub(crate) fn new_hq_server() -> Self {
    Self::Hq(Box::new(crate::engine::hq::Hq::new_server()))
  }

  pub(crate) const fn critical_streams(&self) -> usize {
    match self {
      Self::H3(c) => c.critical_streams(),
      Self::Hq(_) => 0,
    }
  }

  #[cfg(test)]
  pub(crate) fn hq_stream_count(&self) -> usize {
    match self {
      Self::H3(_) => 0,
      Self::Hq(c) => c.stream_count(),
    }
  }

  pub(crate) fn peer_settings_received(&self) -> bool {
    match self {
      Self::H3(c) => c.peer_settings_received(),
      Self::Hq(_) => false,
    }
  }

  pub(crate) fn start(&mut self) -> Result<(), H3ProtoError> {
    match self {
      Self::H3(c) => c.start(),
      Self::Hq(c) => c.start(),
    }
  }

  pub(crate) fn provide_stream(&mut self, role: StreamRole, id: H3StreamId) -> Provided {
    match self {
      Self::H3(c) => c.provide_stream(role, id),
      Self::Hq(c) => c.provide_stream(role, id),
    }
  }

  pub(crate) fn handle_stream<'a>(
    &'a mut self,
    id: H3StreamId,
    bytes: &'a [u8],
    scratch: &'a mut [u8],
  ) -> Result<CoreFrames<'a>, H3ProtoError> {
    match self {
      Self::H3(c) => c.handle_stream(id, bytes, scratch),
      Self::Hq(c) => c.handle_stream(id, bytes, scratch).map(CoreFrames::Hq),
    }
  }

  pub(crate) fn is_failed(&self) -> bool {
    match self {
      Self::H3(c) => c.is_failed(),
      Self::Hq(c) => c.is_failed(),
    }
  }

  pub(crate) fn is_stream_blocked(&self, id: H3StreamId) -> bool {
    match self {
      Self::H3(c) => c.is_stream_blocked(id),
      Self::Hq(c) => c.is_stream_blocked(id),
    }
  }

  pub(crate) fn handle_stream_fin(&mut self, id: H3StreamId) -> Result<(), H3ProtoError> {
    match self {
      Self::H3(c) => c.handle_stream_fin(id),
      Self::Hq(c) => c.handle_stream_fin(id),
    }
  }

  pub(crate) fn handle_stream_reset(&mut self, id: H3StreamId, code: u64) {
    match self {
      Self::H3(c) => c.handle_stream_reset(id, code),
      Self::Hq(c) => c.handle_stream_reset(id, code),
    }
  }

  pub(crate) fn handle_stop_sending(&mut self, id: H3StreamId) {
    match self {
      Self::H3(c) => c.handle_stop_sending(id),
      Self::Hq(c) => c.handle_stop_sending(id),
    }
  }

  pub(crate) fn stop_receiving(&mut self, id: H3StreamId, code: u64) {
    match self {
      Self::H3(c) => c.stop_receiving(id, code),
      Self::Hq(c) => c.stop_receiving(id, code),
    }
  }

  pub(crate) fn open_request_into<H: Headers + ?Sized>(
    &mut self,
    id: H3StreamId,
    headers: &H,
    out: &mut Vec<u8>,
  ) -> Result<(), H3ProtoError> {
    match self {
      Self::H3(c) => c.open_request_into(id, headers, out),
      Self::Hq(c) => c.open_request_into(id, headers, out),
    }
  }

  pub(crate) fn send_response_into<H: Headers + ?Sized>(
    &mut self,
    id: H3StreamId,
    headers: &H,
    last: bool,
    out: &mut Vec<u8>,
  ) -> Result<(), H3ProtoError> {
    match self {
      Self::H3(c) => c.send_response_into(id, headers, last, out),
      Self::Hq(c) => c.send_response_into(id, headers, last, out),
    }
  }

  pub(crate) fn send_trailers_into<H: Headers + ?Sized>(
    &mut self,
    id: H3StreamId,
    headers: &H,
    out: &mut Vec<u8>,
  ) -> Result<(), H3ProtoError> {
    match self {
      Self::H3(c) => c.send_trailers_into(id, headers, out),
      Self::Hq(c) => c.send_trailers_into(id, headers, out),
    }
  }

  pub(crate) fn start_data(
    &mut self,
    id: H3StreamId,
    len: usize,
    end_stream: bool,
  ) -> Result<CoreDataStart, H3ProtoError> {
    match self {
      Self::H3(c) => c.start_data(id, len, end_stream),
      Self::Hq(c) => c.start_data(id, len, end_stream),
    }
  }

  pub(crate) fn reset_stream(&mut self, id: H3StreamId, code: u64) {
    match self {
      Self::H3(c) => c.reset_stream(id, code),
      Self::Hq(c) => c.reset_stream(id, code),
    }
  }

  pub(crate) fn stream_priority(&self, id: H3StreamId) -> Option<Priority> {
    match self {
      Self::H3(c) => c.stream_priority(id),
      Self::Hq(c) => c.stream_priority(id),
    }
  }

  pub(crate) fn send_priority_update(
    &mut self,
    target: PriorityTarget,
    priority: Priority,
  ) -> Result<(), H3ProtoError> {
    match self {
      Self::H3(c) => c.send_priority_update(target, priority),
      Self::Hq(c) => c.send_priority_update(target, priority),
    }
  }

  pub(crate) fn poll_transmit(&mut self) -> Option<H3Transmit<'_>> {
    match self {
      Self::H3(c) => c.poll_transmit(),
      Self::Hq(c) => c.poll_transmit(),
    }
  }

  pub(crate) fn consume_transmit(&mut self, n: usize) {
    match self {
      Self::H3(c) => c.consume_transmit(n),
      Self::Hq(c) => c.consume_transmit(n),
    }
  }

  pub(crate) fn poll_event(&mut self) -> Option<H3Event> {
    match self {
      Self::H3(c) => c.poll_event(),
      Self::Hq(c) => c.poll_event(),
    }
  }

  pub(crate) fn announce_goaway(&mut self) -> Result<(), H3ProtoError> {
    match self {
      Self::H3(c) => c.announce_goaway(),
      Self::Hq(c) => c.announce_goaway(),
    }
  }

  pub(crate) fn goaway(&mut self) -> Result<Option<u64>, H3ProtoError> {
    match self {
      Self::H3(c) => c.goaway(),
      Self::Hq(c) => c.goaway(),
    }
  }

  pub(crate) fn set_peer_max_datagram_size(&mut self, max_size: Option<usize>) {
    if let Self::H3(c) = self {
      c.set_peer_max_datagram_size(max_size);
    }
  }

  pub(crate) fn can_send_datagrams(&self) -> bool {
    match self {
      Self::H3(c) => c.can_send_datagrams(),
      Self::Hq(_) => false,
    }
  }

  pub(crate) fn max_datagram_payload_size(&self, id: H3StreamId) -> Option<usize> {
    match self {
      Self::H3(c) => c.max_datagram_payload_size(id),
      Self::Hq(_) => None,
    }
  }

  pub(crate) fn start_datagram(
    &self,
    id: H3StreamId,
    len: usize,
  ) -> Result<DatagramStart, H3ProtoError> {
    match self {
      Self::H3(c) => c.start_datagram(id, len),
      Self::Hq(_) => Err(H3ProtoError::DatagramUnsupported),
    }
  }

  pub(crate) fn handle_datagram<'a>(
    &mut self,
    datagram: &'a [u8],
  ) -> Result<Option<HttpDatagram<'a>>, H3Error> {
    match self {
      Self::H3(c) => c.handle_datagram(datagram),
      Self::Hq(_) => Ok(None),
    }
  }
}

/// Maximum body chunk size returned or coalesced in one step (16 KiB).
pub(crate) const STREAM_CHUNK_LIMIT: usize = 16 * 1024;
/// Maximum piece length that may be appended into the tail owned buffer (1 KiB).
pub(crate) const COALESCE_LIMIT: usize = 1_024;
/// Outbound per-stream high-water threshold (32 KiB).
pub(crate) const SEND_HIGH_WATER: usize = 32 * 1024;
/// Maximum pre-opened bidirectional QUIC stream IDs held by a client connection.
pub(crate) const MAX_PREOPENED_IDS: usize = 128;
/// Maximum queued outbound octets allowed on any one critical unidirectional stream (64 KiB).
pub(crate) const CRITICAL_LIMIT: usize = 64 * 1024;
/// Octets QUIC must take before a stream or connection `write` clock restarts (1 KiB).
pub(crate) const WRITE_PROGRESS_THRESHOLD: usize = 1_024;
/// Silence duration before a connection counts as idle for failure facts (1 s).
pub(crate) const IDLE_THRESHOLD: Duration = Duration::from_secs(1);
/// Grace period a peer has to send its own FIN behind our FIN on a cleanly released tunnel (5 s).
pub(crate) const TUNNEL_END_TIMEOUT: Duration = Duration::from_secs(5);

// Stream event bitmask in exact `Event` enum order:
// Head -> Readable -> Writable -> Sent -> Stopped -> BodyLate -> Datagram -> Failed.
pub(crate) const EV_HEAD: u8 = 1 << 0;
pub(crate) const EV_READABLE: u8 = 1 << 1;
pub(crate) const EV_WRITABLE: u8 = 1 << 2;
pub(crate) const EV_SENT: u8 = 1 << 3;
pub(crate) const EV_STOPPED: u8 = 1 << 4;
pub(crate) const EV_BODY_LATE: u8 = 1 << 5;
pub(crate) const EV_FAILED: u8 = 1 << 6;
pub(crate) const EV_DATAGRAM: u8 = 1 << 7;

/// Two-step server GOAWAY shutdown progression (RFC 9114 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GoAwayStep {
  /// No local GOAWAY shutdown has started.
  None,
  /// Announcement GOAWAY (`2^62 - 4`) sent; waiting one `last_call`.
  Announced,
  /// Final GOAWAY sent; waiting one `last_call` before the connection may close.
  Final,
  /// Second `last_call` elapsed; connection may close once exchanges and QUIC acks finish.
  ReadyToClose,
}

/// Receiving-half state of an HTTP/3 request stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RxState {
  /// No final head has been decoded yet.
  Head,
  /// Final head decoded; DATA and optional trailers follow.
  Body,
  /// FIN observed and accepted by `h3-proto`.
  End,
  /// Receiving half stopped, reset, or failed.
  Over,
}

/// Sending-half state of an HTTP/3 request stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxState {
  /// Client request queued before acquiring a QUIC stream ID.
  Waiting,
  /// Server stream before `respond` is called.
  Idle,
  /// Final head queued; body chunks may follow.
  Open,
  /// `finish` called; queued bytes or FIN still pending write to QUIC.
  Ending,
  /// QUIC accepted all bytes and FIN; awaiting peer acknowledgement (`Finished`).
  Sent,
  /// Server reset deferred until the application calls `release`.
  Held(Code),
  /// Acknowledged or reset.
  Done,
}

/// One queued outbound frame or chunk piece on a request stream.
pub(crate) enum Piece {
  /// Owned byte buffer (frame header, head, trailers, or coalesced small pieces).
  Owned {
    buf: Vec<u8>,
    pos: usize,
    is_head: bool,
  },
  /// Zero-copy shared bytes slice (already converted to [`QuicBytes`]).
  Shared { bytes: QuicBytes, is_head: bool },
}

impl Piece {
  pub(crate) fn from_owned(buf: Vec<u8>, is_head: bool) -> Self {
    Self::Owned {
      buf,
      pos: 0,
      is_head,
    }
  }

  pub(crate) const fn from_shared(bytes: QuicBytes, is_head: bool) -> Self {
    Self::Shared { bytes, is_head }
  }

  pub(crate) const fn is_head(&self) -> bool {
    match self {
      Self::Owned { is_head, .. } | Self::Shared { is_head, .. } => *is_head,
    }
  }

  pub(crate) fn len(&self) -> usize {
    match self {
      Self::Owned { buf, pos, .. } => buf.len().saturating_sub(*pos),
      Self::Shared { bytes, .. } => bytes.len(),
    }
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// Freezes an `Owned` piece into a `Shared` [`QuicBytes`] so `offer` can hand it to
  /// `write_chunks` without copying again and without letting `queue` append behind it.
  pub(crate) fn freeze(&mut self) -> QuicBytes {
    match self {
      Self::Shared { bytes, .. } => bytes.clone(),
      Self::Owned { buf, pos, is_head } => {
        let mut owned = core::mem::take(buf);
        let start = *pos;
        if start > 0 {
          owned.drain(..start.min(owned.len()));
        }
        let shared = QuicBytes::from(owned);
        let head = *is_head;
        *self = Self::Shared {
          bytes: shared.clone(),
          is_head: head,
        };
        shared
      }
    }
  }

  pub(crate) fn advance(&mut self, n: usize) {
    match self {
      Self::Owned { pos, buf, .. } => {
        *pos = pos.saturating_add(n).min(buf.len());
      }
      Self::Shared { bytes, .. } => {
        let take = n.min(bytes.len());
        let _ = bytes.split_to(take);
      }
    }
  }
}

/// Queued outbound data for one of our three critical unidirectional streams.
pub(crate) struct CriticalOut {
  pub(crate) role: StreamRole,
  pub(crate) id: Option<StreamId>,
  pub(crate) queue: VecDeque<QuicBytes>,
  pub(crate) queued: usize,
  pub(crate) sent_bytes: u64,
}

impl CriticalOut {
  pub(crate) const fn new(role: StreamRole) -> Self {
    Self {
      role,
      id: None,
      queue: VecDeque::new(),
      queued: 0,
      sent_bytes: 0,
    }
  }

  pub(crate) fn push(&mut self, bytes: &[u8]) {
    if bytes.is_empty() {
      return;
    }
    self.queued = self.queued.saturating_add(bytes.len());
    self.queue.push_back(QuicBytes::copy_from_slice(bytes));
  }

  pub(crate) fn clear(&mut self) {
    self.queue.clear();
    self.queued = 0;
  }
}

/// Which scheduling list (ring or sequence) a stream currently occupies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchedPlace {
  None,
  Ring(u8),
  Seq(u8),
}

/// Unopened or held-back body chunks on a client stream (`Waiting` or `held_back`).
#[derive(Default)]
pub(crate) struct RawBody {
  pub(crate) chunks: VecDeque<Bytes>,
  pub(crate) end: bool,
  pub(crate) trailers: Option<Fields>,
}

/// Per-stream state stored inside `Conn::streams`.
pub(crate) struct Stream {
  /// Underlying QUIC stream ID (`None` while `TxState::Waiting` on a client).
  pub(crate) id: Option<StreamId>,
  pub(crate) slot_index: u32,
  pub(crate) generation: u32,
  pub(crate) rx: RxState,
  pub(crate) tx: TxState,
  /// Client: true once `BodyRead::End` or an `is_end` final response head has been handed out.
  pub(crate) end_given: bool,
  pub(crate) blocked: bool,
  pub(crate) waits: bool,
  /// On a server: true after `take_request` handed the request out. On a client: true from
  /// `request` until `release`.
  pub(crate) handed: bool,
  pub(crate) released: bool,
  /// Whether this slot is currently queued in `Conn::told`.
  pub(crate) on_told: bool,
  pub(crate) events: u8,
  /// Body bytes that arrived with the head before `read_body` (at most 16 KiB).
  pub(crate) kept: VecDeque<Bytes>,
  pub(crate) kept_bytes: usize,
  /// Tail of the one read piece that `h3-proto` did not consume while blocked (at most 16 KiB).
  pub(crate) rest: QuicBytes,
  pub(crate) body_received: u64,
  pub(crate) max_body: Option<u64>,
  /// Per-exchange timeout limits (initialized from `Timeouts` + `RequestSettings`).
  pub(crate) limit_response_head: Option<Duration>,
  pub(crate) limit_body: Option<Duration>,
  pub(crate) limit_write: Option<Duration>,
  /// Per-exchange clocks (start instants, except `total_deadline` which is an end instant).
  pub(crate) total_deadline: Option<Instant>,
  pub(crate) clk_pool_wait: Option<Instant>,
  pub(crate) clk_request_head: Option<Instant>,
  pub(crate) clk_continue_wait: Option<Instant>,
  pub(crate) clk_response_head: Option<Instant>,
  pub(crate) clk_body: Option<Instant>,
  pub(crate) clk_write: Option<Instant>,
  /// Start instant of the 5 s peer-FIN grace period after a tunnel is cleanly released and our
  /// FIN is with QUIC.
  pub(crate) tunnel_end: Option<Instant>,
  /// Deadline until which `STREAM(FIN)` waits for queued datagrams to leave.
  pub(crate) ending_until: Option<Instant>,
  pub(crate) write_progress_bytes: usize,
  /// Last pass in which a refused or held stream was excused because the connection moved without
  /// showing free connection credit. The `write` clock never resets a stream that may be waiting
  /// for the connection and resets one whenever a pass shows room; because `quinn-proto` reports a
  /// single `Blocked` for both stream and connection limits, `total` bounds the rest.
  pub(crate) excused_at: Option<Instant>,
  pub(crate) body_late_sent: bool,
  pub(crate) rx_error: Option<Error>,
  pub(crate) trailers: Option<Fields>,
  /// Decoded inbound request awaiting `take_request` (server).
  pub(crate) inbound_req: Option<InboundRequest>,
  /// Whether the inbound request was `HEAD` (server: determines `BodyRule::Omit` and CL rule).
  pub(crate) req_is_head: bool,
  /// Whether the request method is `CONNECT` (set on both client and server).
  pub(crate) connect: bool,
  /// Whether this is a `CONNECT` whose `:protocol` is `connect-udp` or `connect-ip`. The end of its
  /// receiving half is told with `EV_DATAGRAM` too, whether it has become a tunnel or not: who
  /// reads its datagrams waits for nothing else.
  pub(crate) takes_datagrams: bool,
  /// Whether this stream has become a tunnel (a `2xx` to a `CONNECT`, set by the engine alone).
  pub(crate) tunnel: bool,
  /// Lazily allocated inbound and outbound HTTP datagram queues for this stream.
  pub(crate) datagrams: Option<Box<StreamDatagrams>>,
  /// Decoded inbound interim/final responses awaiting `take_response` (client).
  pub(crate) inbound_resps: VecDeque<InboundResponse>,
  pub(crate) interim_received: u32,
  pub(crate) interim_sent: u32,
  /// Client request head kept until final response arrives (returned via `failure()`).
  pub(crate) head: Option<RequestHead>,
  /// Client request framing metadata needed when `open_queued` encodes the request.
  pub(crate) req_length: BodyLength,
  pub(crate) req_end: bool,
  pub(crate) req_settings: RequestSettings,
  /// Client request body waiting for stream open (`Waiting`) or for `100 Continue` (`held_back`).
  pub(crate) raw: RawBody,
  pub(crate) held_back: bool,
  /// Client: true after final answer arrived while `held_back`, so `send`/`finish` return `Gone`.
  pub(crate) never_send: bool,
  /// Server: whether `respond` decided `BodyRule::Omit`.
  pub(crate) omit_body: bool,
  /// Queued outbound pieces awaiting `serve` -> `offer`.
  pub(crate) queue: VecDeque<Piece>,
  pub(crate) queued: usize,
  pub(crate) refused: bool,
  pub(crate) sched: SchedPlace,
  pub(crate) priority: Priority,
  /// Priority derived from the request's `priority` header lines over defaults.
  pub(crate) req_priority: Priority,
  /// Priority from `PRIORITY_UPDATE` frame (wins over request lines).
  pub(crate) frame_priority: Option<Priority>,
  /// Priority override from the server's response `priority` header line.
  pub(crate) resp_priority: Option<PriorityOverride>,
  /// Explicit priority set locally through `Engine::set_priority`.
  pub(crate) local_priority: Option<Priority>,
  /// Client: pending `PRIORITY_UPDATE` set while queued before a stream ID was bound.
  pub(crate) pending_priority_update: Option<Priority>,
  /// Highest QUIC rank given so far at the current urgency (raised once, never lowered unless
  /// urgency changes).
  pub(crate) quic_rank: Option<(u8, i32)>,
  /// Server/client: whether `H3_REQUEST_REJECTED` was received (prevents `one_may_go` on client).
  pub(crate) server_rejected: bool,
  /// Client: whether this stream is currently in `Conn::wait_queue`.
  pub(crate) in_wait_queue: bool,
  /// Server: QUIC has taken our last octet and the end; never taken back.
  pub(crate) given: bool,
  /// Server: whether this stream is currently counted in `Conn::kept`.
  pub(crate) counted_kept: bool,
  /// Pending failure awaiting `Engine::failure(key)`.
  pub(crate) failure: Option<Error>,
  /// Failure facts recorded when a client exchange fails.
  pub(crate) facts: Option<Facts>,
  /// First recorded failure end reason for this exchange.
  pub(crate) end_reason: Option<End>,
  /// Whether `Event::Failed` was already queued for this stream.
  pub(crate) failed_marked: bool,
  /// Whether QUIC has taken at least one octet of this stream (`offer` only).
  pub(crate) to_quic: bool,
  /// Client: whether a response header section (including interim/refused/blocked) arrived.
  pub(crate) answered: bool,
  /// Client: whether no other request was open and nothing was heard for 1 s at first octet.
  pub(crate) was_idle: bool,
  /// Client: `frame_rx` sum (excluding `connection_close`) when QUIC took the first octet.
  pub(crate) heard_at_first_octet: u64,
  #[cfg(test)]
  pub(crate) panic_at_give: bool,
  #[cfg(test)]
  pub(crate) panic_at_serve: bool,
}

impl Stream {
  pub(crate) fn new_server(
    id: StreamId,
    slot_index: u32,
    generation: u32,
    limits: Limits,
    timeouts: Timeouts,
  ) -> Self {
    Self {
      id: Some(id),
      slot_index,
      generation,
      rx: RxState::Head,
      tx: TxState::Idle,
      end_given: false,
      blocked: false,
      waits: false,
      handed: false,
      released: false,
      on_told: false,
      events: 0,
      kept: VecDeque::new(),
      kept_bytes: 0,
      rest: QuicBytes::new(),
      body_received: 0,
      max_body: limits.common().max_body_bytes(),
      limit_response_head: None,
      limit_body: timeouts.body(),
      limit_write: timeouts.write(),
      total_deadline: None,
      clk_pool_wait: None,
      clk_request_head: None,
      clk_continue_wait: None,
      clk_response_head: None,
      clk_body: None,
      clk_write: None,
      tunnel_end: None,
      ending_until: None,
      write_progress_bytes: 0,
      excused_at: None,
      body_late_sent: false,
      rx_error: None,
      trailers: None,
      inbound_req: None,
      req_is_head: false,
      connect: false,
      takes_datagrams: false,
      tunnel: false,
      datagrams: None,
      inbound_resps: VecDeque::new(),
      interim_received: 0,
      interim_sent: 0,
      head: None,
      req_length: BodyLength::Unknown,
      req_end: false,
      req_settings: RequestSettings::default(),
      raw: RawBody::default(),
      held_back: false,
      never_send: false,
      omit_body: false,
      queue: VecDeque::new(),
      queued: 0,
      refused: false,
      sched: SchedPlace::None,
      priority: Priority::DEFAULT,
      req_priority: Priority::DEFAULT,
      frame_priority: None,
      resp_priority: None,
      local_priority: None,
      pending_priority_update: None,
      quic_rank: None,
      server_rejected: false,
      in_wait_queue: false,
      given: false,
      counted_kept: false,
      failure: None,
      facts: None,
      end_reason: None,
      failed_marked: false,
      to_quic: false,
      answered: false,
      was_idle: false,
      heard_at_first_octet: 0,
      #[cfg(test)]
      panic_at_give: false,
      #[cfg(test)]
      panic_at_serve: false,
    }
  }

  pub(crate) fn new_client(
    slot: (u32, u32),
    head: RequestHead,
    length: BodyLength,
    end: bool,
    settings: RequestSettings,
    limits: Limits,
    timeouts: Timeouts,
  ) -> Self {
    let (slot_index, generation) = slot;
    let default_urgency = if settings.lane() == Lane::Urgent {
      1
    } else {
      3
    };
    let priority = settings
      .priority()
      .unwrap_or_else(|| Priority::new(default_urgency, false).unwrap_or(Priority::DEFAULT));
    let max_body = settings
      .max_body()
      .unwrap_or_else(|| limits.common().max_body_bytes());
    let limit_response_head = settings
      .limit_for(Wait::ResponseHead)
      .unwrap_or_else(|| timeouts.response_head());
    let limit_body = settings
      .limit_for(Wait::Body)
      .unwrap_or_else(|| timeouts.body());
    let limit_write = settings
      .limit_for(Wait::Write)
      .unwrap_or_else(|| timeouts.write());
    let total_deadline = settings.deadline();
    let connect = head.method() == &Method::CONNECT;
    let takes_datagrams = connect && is_datagram_protocol(head.protocol());
    Self {
      id: None,
      slot_index,
      generation,
      rx: RxState::Head,
      tx: TxState::Waiting,
      end_given: false,
      blocked: false,
      waits: false,
      handed: true,
      released: false,
      on_told: false,
      events: 0,
      kept: VecDeque::new(),
      kept_bytes: 0,
      rest: QuicBytes::new(),
      body_received: 0,
      max_body,
      limit_response_head,
      limit_body,
      limit_write,
      total_deadline,
      clk_pool_wait: None,
      clk_request_head: None,
      clk_continue_wait: None,
      clk_response_head: None,
      clk_body: None,
      clk_write: None,
      tunnel_end: None,
      ending_until: None,
      write_progress_bytes: 0,
      excused_at: None,
      body_late_sent: false,
      rx_error: None,
      trailers: None,
      inbound_req: None,
      req_is_head: false,
      connect,
      takes_datagrams,
      tunnel: false,
      datagrams: None,
      inbound_resps: VecDeque::new(),
      interim_received: 0,
      interim_sent: 0,
      head: Some(head),
      req_length: length,
      req_end: end,
      req_settings: settings,
      raw: RawBody {
        chunks: VecDeque::new(),
        end,
        trailers: None,
      },
      held_back: false,
      never_send: false,
      omit_body: false,
      queue: VecDeque::new(),
      queued: 0,
      refused: false,
      sched: SchedPlace::None,
      priority,
      req_priority: priority,
      frame_priority: None,
      resp_priority: None,
      local_priority: None,
      pending_priority_update: None,
      quic_rank: None,
      server_rejected: false,
      in_wait_queue: false,
      given: false,
      counted_kept: false,
      failure: None,
      facts: None,
      end_reason: None,
      failed_marked: false,
      to_quic: false,
      answered: false,
      was_idle: false,
      heard_at_first_octet: 0,
      #[cfg(test)]
      panic_at_give: false,
      #[cfg(test)]
      panic_at_serve: false,
    }
  }

  /// Whether the application currently holds a handle to this stream.
  pub(crate) const fn holds(&self) -> bool {
    self.handed && !self.released
  }

  /// Whether both halves of the exchange have ended for the `total` deadline (`Sent` or `Done`
  /// on the send side and `End` or `Over` on the receive side).
  pub(crate) const fn total_ended(&self) -> bool {
    matches!(self.rx, RxState::End | RxState::Over)
      && matches!(self.tx, TxState::Sent | TxState::Done)
  }

  /// Current deadline of the per-stream `write` clock (`max(clk_write, excused_at) + limit_write`).
  pub(crate) fn write_deadline(&self) -> Option<Instant> {
    let start = self.clk_write?;
    let lim = self.limit_write?;
    let base = match self.excused_at {
      Some(ex) => start.max(ex),
      None => start,
    };
    base.checked_add(lim)
  }

  /// Current deadline of the per-stream `body` clock (suppressed while bytes wait to be read).
  pub(crate) fn body_deadline(&self) -> Option<Instant> {
    if self.rx != RxState::Body || !self.holds() || self.waits || !self.kept.is_empty() {
      return None;
    }
    self.clk_body?.checked_add(self.limit_body?)
  }

  /// Current deadline of the post-release peer-FIN grace period on a tunnel (`5 s`).
  pub(crate) fn tunnel_end_deadline(&self) -> Option<Instant> {
    self.tunnel_end?.checked_add(TUNNEL_END_TIMEOUT)
  }

  /// Clears the body clock, one-shot latch, and any pending `BodyLate` event.
  pub(crate) fn clear_body_clock(&mut self) {
    self.clk_body = None;
    self.body_late_sent = false;
    self.events &= !EV_BODY_LATE;
  }

  /// Whether the slot is completely finished and ready to be reclaimed.
  pub(crate) const fn can_free(&self) -> bool {
    matches!(self.rx, RxState::End | RxState::Over)
      && matches!(self.tx, TxState::Done)
      && !self.holds()
  }

  /// Drops queued outbound pieces and clears the byte counter.
  pub(crate) fn clear_queue(&mut self) {
    self.queue.clear();
    self.queued = 0;
  }

  /// Returns total outbound waiting bytes (including raw chunks while `Waiting` or `held_back`).
  pub(crate) fn waiting_bytes(&self) -> usize {
    let raw_bytes: usize = self.raw.chunks.iter().map(Bytes::len).sum();
    self.queued.saturating_add(raw_bytes)
  }

  /// Computes the QUIC stream priority rank for urgency `u` and whether this stream is a top-tier
  /// sender (ring or head of sequence).
  pub(crate) const fn rank_for(urgency: u8, high: bool) -> i32 {
    let base = 2i32.saturating_mul(7i32.saturating_sub(urgency as i32));
    if high { base.saturating_add(1) } else { base }
  }
}

/// Generational slab of [`Stream`] slots inside one connection.
pub(crate) struct StreamSlab {
  slots: Vec<(u32, Option<Box<Stream>>)>,
  free_list: Vec<u32>,
  by_id: HashMap<u64, u32>,
  live: usize,
}

impl StreamSlab {
  pub(crate) fn new() -> Self {
    Self {
      slots: Vec::new(),
      free_list: Vec::new(),
      by_id: HashMap::new(),
      live: 0,
    }
  }

  pub(crate) const fn live(&self) -> usize {
    self.live
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.live == 0
  }

  pub(crate) fn alloc_index(&mut self) -> (u32, u32) {
    if let Some(idx) = self.free_list.pop() {
      let gen_num = self
        .slots
        .get(idx as usize)
        .map_or(0, |(generation, _)| *generation);
      (idx, gen_num)
    } else {
      let idx = self.slots.len() as u32;
      self.slots.push((0, None));
      (idx, 0)
    }
  }

  pub(crate) fn insert(&mut self, stream: Stream) -> (u32, u32) {
    let idx = stream.slot_index;
    let gen_num = stream.generation;
    if let Some(id) = stream.id {
      self.by_id.insert(u64::from(id), idx);
    }
    if let Some((slot_gen, entry)) = self.slots.get_mut(idx as usize) {
      *slot_gen = gen_num;
      *entry = Some(Box::new(stream));
      self.live = self.live.saturating_add(1);
    }
    (idx, gen_num)
  }

  pub(crate) fn bind_id(&mut self, slot_index: u32, id: StreamId) {
    self.by_id.insert(u64::from(id), slot_index);
  }

  pub(crate) fn slot_of_id(&self, id: u64) -> Option<u32> {
    self.by_id.get(&id).copied()
  }

  pub(crate) fn get(&self, slot_index: u32) -> Option<&Stream> {
    self
      .slots
      .get(slot_index as usize)
      .and_then(|(_, s)| s.as_deref())
  }

  pub(crate) fn get_mut(&mut self, slot_index: u32) -> Option<&mut Stream> {
    self
      .slots
      .get_mut(slot_index as usize)
      .and_then(|(_, s)| s.as_deref_mut())
  }

  pub(crate) fn get_checked(&self, slot_index: u32, generation: u32) -> Option<&Stream> {
    self
      .slots
      .get(slot_index as usize)
      .filter(|(g, _)| *g == generation)
      .and_then(|(_, s)| s.as_deref())
      .filter(|s| !s.released)
  }

  pub(crate) fn get_checked_mut(
    &mut self,
    slot_index: u32,
    generation: u32,
  ) -> Option<&mut Stream> {
    self
      .slots
      .get_mut(slot_index as usize)
      .filter(|(g, _)| *g == generation)
      .and_then(|(_, s)| s.as_deref_mut())
      .filter(|s| !s.released)
  }

  pub(crate) fn remove(&mut self, slot_index: u32) -> Option<Box<Stream>> {
    let (gen_ref, entry) = self.slots.get_mut(slot_index as usize)?;
    let stream = entry.take()?;
    *gen_ref = gen_ref.wrapping_add(1);
    if let Some(id) = stream.id {
      self.by_id.remove(&u64::from(id));
    }
    self.live = self.live.saturating_sub(1);
    self.free_list.push(slot_index);
    // tables that grew beyond 8 places may shrink back to 8 when empty, never below.
    if self.live == 0 {
      if self.by_id.capacity() > 8 {
        self.by_id.shrink_to(8);
      }
      if self.free_list.capacity() > 8 {
        self.free_list.shrink_to(8);
      }
    }
    Some(stream)
  }

  pub(crate) fn all_indices(&self) -> Vec<u32> {
    let mut out = Vec::with_capacity(self.live);
    for (idx, (_, entry)) in self.slots.iter().enumerate() {
      if entry.is_some() {
        out.push(idx as u32);
      }
    }
    out
  }

  pub(crate) fn iter(&self) -> impl Iterator<Item = &Stream> {
    self.slots.iter().filter_map(|(_, entry)| entry.as_deref())
  }
}

/// Participant in one urgency level's persistent round-robin schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchedMember {
  /// One incremental (or unprioritized) stream.
  Stream(u32),
  /// Aggregate participant representing the lowest-ID stream of `seq[u]`.
  Seq,
}

/// Outbound per-urgency scheduling lists (`ring` and `seq`) for one connection.
pub(crate) struct SchedLists {
  pub(crate) ring: [VecDeque<SchedMember>; 8],
  pub(crate) seq: [VecDeque<u32>; 8],
}

impl SchedLists {
  pub(crate) fn new() -> Self {
    Self {
      ring: core::array::from_fn(|_| VecDeque::new()),
      seq: core::array::from_fn(|_| VecDeque::new()),
    }
  }

  pub(crate) fn remove(&mut self, slot: u32, place: SchedPlace) {
    match place {
      SchedPlace::None => {}
      SchedPlace::Ring(u) => {
        if let Some(list) = self.ring.get_mut(u as usize)
          && let Some(pos) = list.iter().position(|&x| x == SchedMember::Stream(slot))
        {
          let _ = list.remove(pos);
        }
      }
      SchedPlace::Seq(u) => {
        let mut seq_now_empty = false;
        if let Some(list) = self.seq.get_mut(u as usize) {
          if let Some(pos) = list.iter().position(|&x| x == slot) {
            let _ = list.remove(pos);
          }
          seq_now_empty = list.is_empty();
        }
        if seq_now_empty
          && let Some(ring) = self.ring.get_mut(u as usize)
          && let Some(pos) = ring.iter().position(|&x| x == SchedMember::Seq)
        {
          let _ = ring.remove(pos);
        }
      }
    }
  }

  pub(crate) fn add_ring(&mut self, u: u8, slot: u32) {
    if let Some(list) = self.ring.get_mut(u as usize) {
      list.push_back(SchedMember::Stream(slot));
    }
  }

  /// Inserts `slot` into `seq[u]` ordered by ascending stream ID (lowest stream ID first).
  pub(crate) fn add_seq(&mut self, u: u8, slot: u32, stream_id: u64, streams: &StreamSlab) {
    if let Some(list) = self.seq.get_mut(u as usize) {
      let pos = list
        .iter()
        .position(|&existing| {
          streams
            .get(existing)
            .and_then(|s| s.id)
            .is_some_and(|id| u64::from(id) > stream_id)
        })
        .unwrap_or(list.len());
      list.insert(pos, slot);
    }
    if let Some(ring) = self.ring.get_mut(u as usize)
      && !ring.contains(&SchedMember::Seq)
    {
      ring.push_back(SchedMember::Seq);
    }
  }

  pub(crate) fn rotate_member_to_back(&mut self, u: u8, member: SchedMember) {
    if let Some(ring) = self.ring.get_mut(u as usize)
      && let Some(pos) = ring.iter().position(|&x| x == member)
    {
      let _ = ring.remove(pos);
      ring.push_back(member);
    }
  }
}

/// Entry in a client connection's queued requests waiting for a bidirectional stream ID.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WaitEntry {
  pub(crate) slot: u32,
  /// Non-zero when promoted to the front by `one_may_go`; smaller positive value goes first.
  pub(crate) front: u64,
  pub(crate) lane: u8,
  pub(crate) urgency: u8,
  pub(crate) seq: u64,
  pub(crate) after_refusal: bool,
  pub(crate) deadline: Option<Instant>,
}

impl WaitEntry {
  pub(crate) const fn sort_key(&self) -> (u8, u64, u8, u8, u64) {
    let front_tier = if self.front > 0 { 0 } else { 1 };
    (front_tier, self.front, self.lane, self.urgency, self.seq)
  }
}

/// Client connection's queue of requests waiting for a stream ID.
pub(crate) struct WaitQueue {
  entries: Vec<WaitEntry>,
  after_refusal_count: usize,
  next_seq: u64,
  next_front: u64,
}

impl WaitQueue {
  pub(crate) const fn new() -> Self {
    Self {
      entries: Vec::new(),
      after_refusal_count: 0,
      next_seq: 0,
      next_front: 0,
    }
  }

  pub(crate) fn len(&self) -> usize {
    self.entries.len()
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  pub(crate) const fn after_refusal_count(&self) -> usize {
    self.after_refusal_count
  }

  pub(crate) fn push(
    &mut self,
    slot: u32,
    lane: Lane,
    urgency: u8,
    after_refusal: bool,
    deadline: Option<Instant>,
  ) {
    let seq = self.next_seq;
    self.next_seq = self.next_seq.saturating_add(1);
    let lane_rank = match lane {
      Lane::Urgent => 0,
      Lane::Normal => 1,
      _ => 2,
    };
    let entry = WaitEntry {
      slot,
      front: 0,
      lane: lane_rank,
      urgency,
      seq,
      after_refusal,
      deadline,
    };
    if after_refusal {
      self.after_refusal_count = self.after_refusal_count.saturating_add(1);
    }
    let key = entry.sort_key();
    let pos = self
      .entries
      .iter()
      .position(|existing| existing.sort_key() > key)
      .unwrap_or(self.entries.len());
    self.entries.insert(pos, entry);
  }

  pub(crate) fn remove_slot(&mut self, slot: u32) -> bool {
    if let Some(pos) = self.entries.iter().position(|entry| entry.slot == slot) {
      let removed = self.entries.remove(pos);
      if removed.after_refusal {
        self.after_refusal_count = self.after_refusal_count.saturating_sub(1);
      }
      if self.entries.is_empty() && self.entries.capacity() > 8 {
        self.entries.shrink_to(8);
      }
      true
    } else {
      false
    }
  }

  /// Promotes the oldest waiting request marked `after_refusal` to the front and clears its mark.
  pub(crate) fn promote_one_after_refusal(&mut self) -> bool {
    if self.after_refusal_count == 0 {
      return false;
    }
    let oldest = self
      .entries
      .iter()
      .enumerate()
      .filter(|(_, e)| e.after_refusal)
      .min_by_key(|(_, e)| e.seq)
      .map(|(idx, _)| idx);
    let Some(idx) = oldest else {
      return false;
    };
    let mut entry = self.entries.remove(idx);
    entry.after_refusal = false;
    self.after_refusal_count = self.after_refusal_count.saturating_sub(1);
    self.next_front = self.next_front.saturating_add(1);
    entry.front = self.next_front;
    let key = entry.sort_key();
    let pos = self
      .entries
      .iter()
      .position(|existing| existing.sort_key() > key)
      .unwrap_or(self.entries.len());
    self.entries.insert(pos, entry);
    true
  }

  pub(crate) fn update_urgency(&mut self, slot: u32, urgency: u8) {
    let Some(pos) = self.entries.iter().position(|entry| entry.slot == slot) else {
      return;
    };
    let mut entry = self.entries.remove(pos);
    entry.urgency = urgency;
    let key = entry.sort_key();
    let new_pos = self
      .entries
      .iter()
      .position(|existing| existing.sort_key() > key)
      .unwrap_or(self.entries.len());
    self.entries.insert(new_pos, entry);
  }

  pub(crate) fn entries(&self) -> &[WaitEntry] {
    &self.entries
  }

  pub(crate) fn drain_all(&mut self) -> Vec<u32> {
    self.after_refusal_count = 0;
    let slots: Vec<u32> = self.entries.drain(..).map(|e| e.slot).collect();
    if self.entries.capacity() > 8 {
      self.entries.shrink_to(8);
    }
    slots
  }
}

/// Test-only switches for the 15 planted mistakes (`each_rule_is_needed`).
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct PlantedMistakes {
  /// 1. Forget what the core did not take (`s.rest` dropped).
  pub(crate) drop_rest: bool,
  /// 2. After `StreamUnblocked`, read QUIC before giving `s.rest`.
  pub(crate) rest_last: bool,
  /// 3. Keep reading a stream that waits (`blocked`).
  pub(crate) read_on_blocked: bool,
  /// 4. On the control stream, re-feed tail without polling `core_events()`.
  pub(crate) control_no_events: bool,
  /// 5. On `lost`, fail every stream at once instead of letting buffered bodies finish.
  pub(crate) lost_fail_at_once: bool,
  /// 6. On `lost`, `pump_in` does not fail on `Nothing` (`Blocked`), leaving reader waiting.
  pub(crate) lost_pump_waits: bool,
  /// 7. On `lost`, skip `core_events()` before judging blocked streams.
  pub(crate) lost_skip_core_events: bool,
  /// 8. On `gone`, discard streams with the connection instead of moving to `leaving`.
  pub(crate) gone_drop_streams: bool,
  /// 9. Answer `STOP_SENDING` with immediate `RESET_STREAM` even while server holds request.
  pub(crate) stop_sending_resets_immediately: bool,
  /// 10. Remove a head held behind the encoder stream from the scheduling list.
  pub(crate) drop_held_head_from_list: bool,
  /// 11. Request that ends before being handed out keeps its receiving half.
  pub(crate) early_end_keeps_rx: bool,
  /// 12. Treat every QUIC FIN as `RxState::End` even when core refuses it.
  pub(crate) fin_blind: bool,
  /// 13. On a client, `STOP_SENDING` kills both halves, or `release` mishandles `Ending`.
  pub(crate) client_stop_kills_both: bool,
  pub(crate) client_release_noop: bool,
  pub(crate) client_release_keeps_over_ending: bool,
  pub(crate) client_release_cancels_end_ending: bool,
  /// 14. Queue bugs: drop unused ID / refused stream calls `one_may_go` / ignore `after_refusal`.
  pub(crate) drop_unused_id: bool,
  pub(crate) refused_triggers_one_may_go: bool,
  pub(crate) ignore_after_refusal: bool,
  /// 15. Open a queued request whose deadline has passed.
  pub(crate) open_expired_request: bool,
  /// 16. Excuse a refused stream in spite of `room` in `serve`.
  pub(crate) write_excuse_despite_room: bool,
  /// 17. Never excuse a refused stream in `serve`.
  pub(crate) write_never_excuse: bool,
  /// 18. Do not count critical streams as givers in `serve`.
  pub(crate) write_ignore_critical_givers: bool,
  /// 19. Skip closing the connection in `flush` when the core has failed.
  pub(crate) skip_flush_core_over: bool,
  /// 20. Flush `handle_stream_fin` only after matching its error in `Read::End`.
  pub(crate) fin_flush_after_match: bool,
}
