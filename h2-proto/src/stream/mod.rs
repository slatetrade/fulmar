//! RFC 9113 §5.1 HTTP/2 stream state machine, §5.1.1 stream-ID monotonicity,
//! §5.1.2 concurrency accounting, and §8.1 / §8.5 per-stream message framing.
//!
//! All transitions validate state, message-phase, `Content-Length`, and
//! flow-control invariants before mutating stream state so a rejected frame
//! never leaves a [`StreamEntry`] half-updated.

use derive_more::{IsVariant, TryUnwrap};

use crate::{
  error::{ErrorScope, H2Error},
  flow::{FlowError, MAX_WINDOW_SIZE, RecvWindow, SendWindow},
  stream_id::StreamId,
  validate::ValidatedMeta,
};

#[cfg(test)]
mod tests;

/// Why a stream entered the terminal [`StreamState::Closed`] state
/// (RFC 9113 §5.1).
///
/// Preserved so the connection layer can distinguish frames legitimately
/// racing in flight after our own `END_STREAM` or `RST_STREAM` from protocol
/// violations on already-closed or implicitly skipped streams.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
pub enum ClosedReason {
  /// Both endpoints sent `END_STREAM`.
  EndStream,
  /// Local endpoint sent `RST_STREAM` while the peer half was still able to
  /// transmit (`Open`, `HalfClosedLocal`, or `ReservedRemote`); racing peer
  /// frames MUST be minimally processed and ignored (RFC 9113 §5.1).
  ResetLocalWhileOpen,
  /// Local endpoint sent `RST_STREAM` after the peer half had already ended
  /// (`HalfClosedRemote` or `ReservedLocal`); only `WINDOW_UPDATE`,
  /// `RST_STREAM`, and `PRIORITY` may legally race.
  ResetLocalAfterRemoteEnd,
  /// Peer sent `RST_STREAM`.
  ResetRemote,
  /// Idle stream was skipped when a higher stream identifier opened
  /// (RFC 9113 §5.1.1).
  Implicit,
}

/// The seven RFC 9113 §5.1 HTTP/2 stream lifecycle states.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap)]
#[try_unwrap(ref, ref_mut)]
pub enum StreamState {
  /// Stream has not yet been opened or reserved.
  Idle,
  /// Stream reserved by local `PUSH_PROMISE` (server only).
  ReservedLocal,
  /// Stream reserved by peer `PUSH_PROMISE` (client only).
  ReservedRemote,
  /// Both endpoints may transmit frames.
  Open,
  /// Local endpoint sent `END_STREAM`; peer may still send.
  HalfClosedLocal,
  /// Peer sent `END_STREAM`; local endpoint may still send.
  HalfClosedRemote,
  /// Terminal state recording how the stream closed.
  Closed(ClosedReason),
}

impl StreamState {
  /// Returns `true` when this stream counts toward
  /// `SETTINGS_MAX_CONCURRENT_STREAMS` (`Open`, `HalfClosedLocal`, or
  /// `HalfClosedRemote` per RFC 9113 §5.1.2; `Reserved*` and `Closed` do not).
  #[inline]
  pub const fn counts_toward_concurrency(self) -> bool {
    matches!(
      self,
      Self::Open | Self::HalfClosedLocal | Self::HalfClosedRemote
    )
  }

  /// Returns `true` when `SETTINGS_INITIAL_WINDOW_SIZE` deltas apply to this
  /// stream's outbound flow-control window (`Open`, `HalfClosedRemote`, or
  /// `ReservedLocal` per RFC 9113 §5.1 / §6.9.2).
  #[inline]
  pub const fn has_active_send_window(self) -> bool {
    matches!(
      self,
      Self::Open | Self::HalfClosedRemote | Self::ReservedLocal
    )
  }

  /// Returns `true` when this stream's inbound receive window tracks active
  /// peer `DATA` (`Open`, `HalfClosedLocal`, or `ReservedRemote`).
  #[inline]
  pub const fn has_active_recv_window(self) -> bool {
    matches!(
      self,
      Self::Open | Self::HalfClosedLocal | Self::ReservedRemote
    )
  }

  /// Returns `true` when the local endpoint may send `DATA` frames on this
  /// stream.
  #[inline]
  pub const fn can_send_data(self) -> bool {
    matches!(self, Self::Open | Self::HalfClosedRemote)
  }

  /// Returns `true` when the peer may send `DATA` frames on this stream.
  #[inline]
  pub const fn can_recv_data(self) -> bool {
    matches!(self, Self::Open | Self::HalfClosedLocal)
  }
}

/// Disposition for an inbound frame processed by a stream in [`StreamState`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
pub enum RecvDisposition {
  /// Normal active frame; deliver to the application / driver.
  Process,
  /// Racing frame on a closed stream that MUST be ignored (RFC 9113 §5.1).
  Ignore,
}

/// Classification of a [`StreamId`] not present in the active stream store
/// (RFC 9113 §5.1.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
pub enum AbsentStreamState {
  /// Stream identifier `0` (connection-level control stream).
  Connection,
  /// Unopened idle stream of peer-initiating parity (`id > last_peer_id`).
  PeerIdle,
  /// Unopened idle stream of local-initiating parity (`id > last_local_id`).
  LocalIdle,
  /// Previously closed or implicitly skipped stream (`id <= last_*_id`).
  Closed,
}

/// Errors from stream state transitions, ID tracking, concurrency caps, and
/// per-stream HTTP/2 message framing.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap, thiserror::Error)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum StreamError {
  /// Connection-scoped `PROTOCOL_ERROR` (RFC 9113 §5.1 / §5.1.1 / §6.4).
  #[error("stream protocol error (connection-scoped)")]
  ProtocolError,
  /// Connection-scoped `STREAM_CLOSED` for an illegal frame on a closed stream
  /// (RFC 9113 §5.1).
  #[error("frame received on closed stream (connection-scoped)")]
  StreamClosedConnection,
  /// Stream-scoped `STREAM_CLOSED` for a frame received on a
  /// `HalfClosedRemote` stream (RFC 9113 §5.1).
  #[error("frame received on half-closed (remote) stream")]
  StreamClosed,
  /// Stream-scoped `PROTOCOL_ERROR` for a malformed HTTP message sequence
  /// (RFC 9113 §8.1 / §8.1.1 / §8.5).
  #[error("malformed HTTP/2 message frame sequence")]
  MalformedMessage,
  /// Stream-scoped `REFUSED_STREAM` when a peer-opened stream would exceed
  /// local `SETTINGS_MAX_CONCURRENT_STREAMS` (RFC 9113 §5.1.2).
  #[error("peer exceeded SETTINGS_MAX_CONCURRENT_STREAMS")]
  RefusedStream,
  /// Local open would exceed the peer's `SETTINGS_MAX_CONCURRENT_STREAMS`.
  #[error("local concurrent streams limit reached")]
  MaxConcurrentStreams,
  /// Local 31-bit stream identifier space is exhausted; open a new connection.
  #[error("HTTP/2 stream identifiers exhausted")]
  StreamIdsExhausted,
  /// Caller attempted a local send action invalid in the current stream state.
  #[error("invalid local stream action: {0}")]
  InvalidLocalAction(&'static str),
  /// Connection-scoped `FLOW_CONTROL_ERROR` caused by a peer
  /// `SETTINGS_INITIAL_WINDOW_SIZE` adjustment overflowing `2^31 - 1` or
  /// carrying an out-of-range initial window (RFC 9113 §6.5.2 / §6.9.2).
  #[error("peer SETTINGS_INITIAL_WINDOW_SIZE flow-control error (connection-scoped)")]
  ConnectionFlowControlError,
  /// Underlying stream-scoped flow-control error.
  #[error(transparent)]
  Flow(FlowError),
}

impl StreamError {
  /// Explicitly converts a connection-level flow-control error into a
  /// connection-scoped (or local-only) [`StreamError`], preventing connection
  /// flow errors from ever being mis-projected onto a stream scope.
  #[inline]
  pub const fn from_connection_flow(err: FlowError) -> Self {
    match err {
      FlowError::ZeroIncrement => Self::ProtocolError,
      FlowError::Overflow
      | FlowError::SettingsWindowOverflow
      | FlowError::Underflow
      | FlowError::InvalidInitialWindowSize => Self::ConnectionFlowControlError,
      FlowError::InsufficientSendWindow
      | FlowError::ExcessiveRelease
      | FlowError::InvalidLocalUpdate => Self::InvalidLocalAction("local flow-control error"),
    }
  }

  /// Explicitly converts a stream-level flow-control error into a [`StreamError`],
  /// preserving connection scope for [`FlowError::InvalidInitialWindowSize`] and
  /// [`FlowError::SettingsWindowOverflow`].
  #[inline]
  pub const fn from_stream_flow(err: FlowError) -> Self {
    match err {
      FlowError::InvalidInitialWindowSize | FlowError::SettingsWindowOverflow => {
        Self::ConnectionFlowControlError
      }
      other => Self::Flow(other),
    }
  }

  /// Returns the RFC 9113 `(ErrorScope, H2Error)` for wire-triggered errors on
  /// `stream_id`, or `None` for purely local caller-side errors.
  ///
  /// Passing `StreamId::ZERO` never produces `ErrorScope::Stream(StreamId::ZERO)`
  /// (RFC 9113 §6.4 forbids `RST_STREAM` on stream `0`); any wire error on
  /// stream `0` escalates to [`ErrorScope::Connection`].
  #[inline]
  pub const fn wire_error(self, stream_id: StreamId) -> Option<(ErrorScope, H2Error)> {
    let scope = if stream_id.is_zero() {
      ErrorScope::Connection
    } else {
      ErrorScope::Stream(stream_id)
    };
    match self {
      Self::ProtocolError => Some((ErrorScope::Connection, H2Error::ProtocolError)),
      Self::StreamClosedConnection => Some((ErrorScope::Connection, H2Error::StreamClosed)),
      Self::ConnectionFlowControlError
      | Self::Flow(FlowError::InvalidInitialWindowSize | FlowError::SettingsWindowOverflow) => {
        Some((ErrorScope::Connection, H2Error::FlowControlError))
      }
      Self::StreamClosed => Some((scope, H2Error::StreamClosed)),
      Self::MalformedMessage => Some((scope, H2Error::ProtocolError)),
      Self::RefusedStream => Some((scope, H2Error::RefusedStream)),
      Self::Flow(fe) => match fe.to_h2() {
        Some(code) => Some((scope, code)),
        None => None,
      },
      Self::MaxConcurrentStreams | Self::StreamIdsExhausted | Self::InvalidLocalAction(_) => None,
    }
  }
}

/// Tracks client-odd / server-even stream-ID parity, strict monotonicity,
/// implicit closure of skipped streams, and 31-bit exhaustion (RFC 9113 §5.1.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct StreamIdTracker {
  is_client: bool,
  next_local_id: Option<StreamId>,
  last_local_id: StreamId,
  last_peer_id: StreamId,
}

impl StreamIdTracker {
  /// Creates a tracker for a client (`is_client = true`, local odd / peer even)
  /// or server (`is_client = false`, local even / peer odd).
  #[inline]
  pub const fn new(is_client: bool) -> Self {
    let first_local = if is_client { 1 } else { 2 };
    Self {
      is_client,
      next_local_id: Some(StreamId::from_wire(first_local)),
      last_local_id: StreamId::ZERO,
      last_peer_id: StreamId::ZERO,
    }
  }

  /// Returns `true` if this tracker is configured for the client role.
  #[inline]
  pub const fn is_client(&self) -> bool {
    self.is_client
  }

  /// Returns the highest locally initiated stream identifier opened or
  /// reserved on the wire so far (`StreamId::ZERO` if none).
  #[inline]
  pub const fn last_local_id(&self) -> StreamId {
    self.last_local_id
  }

  /// Returns the highest peer-initiated stream identifier accepted so far
  /// (`StreamId::ZERO` if none).
  #[inline]
  pub const fn last_peer_id(&self) -> StreamId {
    self.last_peer_id
  }

  /// Returns the next local stream identifier that will be allocated, or `None`
  /// if the 31-bit stream-ID space is exhausted.
  #[inline]
  pub const fn peek_next_local(&self) -> Option<StreamId> {
    self.next_local_id
  }

  /// Reserves the next strictly increasing local stream identifier without
  /// yet marking it opened on the wire.
  ///
  /// Call [`StreamIdTracker::commit_local_open`] when the opening `HEADERS` or
  /// `PUSH_PROMISE` is actually committed for transmission so canceled queued
  /// requests do not prematurely mark lower idle stream identifiers closed
  /// (RFC 9113 §5.1.1). For immediate non-queued opens, use
  /// [`StreamIdTracker::open_local`].
  #[inline]
  pub const fn allocate_local(&mut self) -> Result<StreamId, StreamError> {
    let Some(id) = self.next_local_id else {
      return Err(StreamError::StreamIdsExhausted);
    };
    self.next_local_id = id.next();
    Ok(id)
  }

  /// Records that a locally initiated stream `id` has been opened or reserved
  /// on the wire, enforcing local parity and strict monotonicity
  /// (`id > last_local_id`, implicitly closing any skipped lower idle local
  /// streams per RFC 9113 §5.1.1).
  #[inline]
  pub const fn commit_local_open(&mut self, id: StreamId) -> Result<(), StreamError> {
    if !self.is_local_parity(id) || id.get() <= self.last_local_id.get() {
      return Err(StreamError::InvalidLocalAction(
        "local stream identifier is stale or has wrong parity",
      ));
    }
    self.last_local_id = id;
    if let Some(next) = self.next_local_id
      && next.get() <= id.get()
    {
      self.next_local_id = id.next();
    }
    Ok(())
  }

  /// Allocates and immediately commits the next strictly increasing local
  /// stream identifier.
  #[inline]
  pub const fn open_local(&mut self) -> Result<StreamId, StreamError> {
    let Some(id) = self.next_local_id else {
      return Err(StreamError::StreamIdsExhausted);
    };
    self.last_local_id = id;
    self.next_local_id = id.next();
    Ok(id)
  }

  /// Validates and records a newly opened or reserved peer stream identifier,
  /// enforcing parity (odd from client, even non-zero from server) and strict
  /// monotonicity (`id > last_peer_id`, implicitly closing any skipped lower
  /// idle streams per RFC 9113 §5.1.1).
  #[inline]
  pub const fn accept_peer_open(&mut self, id: StreamId) -> Result<(), StreamError> {
    if !self.is_peer_parity(id) || id.get() <= self.last_peer_id.get() {
      return Err(StreamError::ProtocolError);
    }
    self.last_peer_id = id;
    Ok(())
  }

  /// Classifies a stream identifier not present in the active stream store.
  #[inline]
  pub const fn classify_absent(&self, id: StreamId) -> AbsentStreamState {
    if id.is_zero() {
      return AbsentStreamState::Connection;
    }
    if self.is_peer_parity(id) {
      if id.get() <= self.last_peer_id.get() {
        AbsentStreamState::Closed
      } else {
        AbsentStreamState::PeerIdle
      }
    } else if id.get() <= self.last_local_id.get() {
      AbsentStreamState::Closed
    } else {
      AbsentStreamState::LocalIdle
    }
  }

  #[inline]
  const fn is_local_parity(&self, id: StreamId) -> bool {
    if self.is_client {
      id.is_client_initiated()
    } else {
      id.is_server_initiated()
    }
  }

  #[inline]
  const fn is_peer_parity(&self, id: StreamId) -> bool {
    if self.is_client {
      id.is_server_initiated()
    } else {
      id.is_client_initiated()
    }
  }
}

/// Tracks active local-initiated and peer-initiated stream counts against
/// `SETTINGS_MAX_CONCURRENT_STREAMS` (RFC 9113 §5.1.2).
///
/// Only streams in `Open`, `HalfClosedLocal`, or `HalfClosedRemote` count;
/// `ReservedLocal`, `ReservedRemote`, and `Closed` streams do not.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ConcurrencyTracker {
  local_active: u32,
  peer_active: u32,
  local_max_from_peer: u32,
  peer_max_from_local: u32,
}

impl ConcurrencyTracker {
  /// Creates a concurrency tracker with `peer_max_from_local` (our advertised
  /// `SETTINGS_MAX_CONCURRENT_STREAMS`) and `local_max_from_peer` (peer's
  /// advertised `SETTINGS_MAX_CONCURRENT_STREAMS`, initially `u32::MAX` per
  /// RFC 9113 §6.5.2).
  #[inline]
  pub const fn new(peer_max_from_local: u32, local_max_from_peer: u32) -> Self {
    Self {
      local_active: 0,
      peer_active: 0,
      local_max_from_peer,
      peer_max_from_local,
    }
  }

  /// Returns active locally initiated streams (`Open` / `HalfClosed*`).
  #[inline]
  pub const fn local_active(&self) -> u32 {
    self.local_active
  }

  /// Returns active peer-initiated streams (`Open` / `HalfClosed*`).
  #[inline]
  pub const fn peer_active(&self) -> u32 {
    self.peer_active
  }

  /// Returns the peer's advertised `SETTINGS_MAX_CONCURRENT_STREAMS` limit on
  /// streams we open.
  #[inline]
  pub const fn local_max_from_peer(&self) -> u32 {
    self.local_max_from_peer
  }

  /// Returns our advertised `SETTINGS_MAX_CONCURRENT_STREAMS` limit on streams
  /// the peer opens.
  #[inline]
  pub const fn peer_max_from_local(&self) -> u32 {
    self.peer_max_from_local
  }

  /// Updates the peer's advertised `SETTINGS_MAX_CONCURRENT_STREAMS`.
  #[inline]
  pub const fn set_local_max_from_peer(&mut self, max: u32) {
    self.local_max_from_peer = max;
  }

  /// Updates our advertised `SETTINGS_MAX_CONCURRENT_STREAMS`.
  #[inline]
  pub const fn set_peer_max_from_local(&mut self, max: u32) {
    self.peer_max_from_local = max;
  }

  /// Checks whether the local endpoint may activate another stream.
  #[inline]
  pub const fn check_local_open(&self) -> Result<(), StreamError> {
    if self.local_active >= self.local_max_from_peer {
      return Err(StreamError::MaxConcurrentStreams);
    }
    Ok(())
  }

  /// Checks whether the peer may activate another stream (`REFUSED_STREAM` on
  /// violation per RFC 9113 §5.1.2).
  #[inline]
  pub const fn check_peer_open(&self) -> Result<(), StreamError> {
    if self.peer_active >= self.peer_max_from_local {
      return Err(StreamError::RefusedStream);
    }
    Ok(())
  }

  /// Updates active counts across a stream state transition `before -> after`.
  #[inline]
  pub const fn record_transition(
    &mut self,
    initiated_by_peer: bool,
    before: StreamState,
    after: StreamState,
  ) {
    let was = before.counts_toward_concurrency();
    let now = after.counts_toward_concurrency();
    if !was && now {
      if initiated_by_peer {
        self.peer_active = self.peer_active.saturating_add(1);
      } else {
        self.local_active = self.local_active.saturating_add(1);
      }
    } else if was && !now {
      if initiated_by_peer {
        self.peer_active = self.peer_active.saturating_sub(1);
      } else {
        self.local_active = self.local_active.saturating_sub(1);
      }
    }
  }
}

/// Request-direction HTTP/2 message phase (RFC 9113 §8.1 / §8.1.1 / §8.5).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
pub enum RequestPhase {
  /// Waiting for the initial request `HEADERS` block.
  AwaitingHeaders,
  /// Receiving/sending request body `DATA` (and optional trailing `HEADERS`),
  /// enforcing optional `Content-Length`.
  Body(BodyProgress),
  /// Active `CONNECT` / Extended `CONNECT` tunnel stream (`DATA` only; no
  /// trailing `HEADERS`, RFC 9113 §8.5).
  Tunnel,
  /// A `CONNECT` / Extended `CONNECT` request whose final response was non-2xx
  /// (no tunnel was formed, RFC 9110 §9.3.6): local client sends reject further
  /// non-empty `DATA` while still permitting empty `DATA(END_STREAM)` or
  /// `RST_STREAM`, and inbound server handling still absorbs optimistic
  /// in-flight client `DATA`.
  TunnelRefused,
  /// Request direction finished (`END_STREAM` sent/received).
  Done,
}

/// Response-direction HTTP/2 message phase (RFC 9113 §8.1 / §8.1.1 / §8.5).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
pub enum ResponsePhase {
  /// Waiting for zero or more interim `1xx` `HEADERS` followed by the final
  /// `2xx..=5xx` `HEADERS` block.
  AwaitingHeaders,
  /// Receiving/sending response body `DATA` (and optional trailing `HEADERS`),
  /// enforcing optional `Content-Length`.
  Body(BodyProgress),
  /// Final response to a `HEAD` request with a status other than `204`/`304`
  /// (RFC 9113 §8.1.1): non-empty `DATA` is malformed; 0-length
  /// `DATA(END_STREAM)` or trailers `HEADERS(END_STREAM)` may close the stream.
  BodilessBody,
  /// Final `204 No Content` or `304 Not Modified` response without `END_STREAM`
  /// (RFC 9110 §15.3.5 / §15.4.5): both non-empty `DATA` and trailing `HEADERS`
  /// are forbidden; only 0-length `DATA(END_STREAM)` may close the stream.
  NoContentNoTrailers,
  /// Active `2xx` `CONNECT` / Extended `CONNECT` tunnel stream (`DATA` only; no
  /// trailing `HEADERS`, RFC 9113 §8.5).
  Tunnel,
  /// Response direction finished (`END_STREAM` sent/received).
  Done,
}

/// Byte progress for a body-bearing HTTP/2 message with optional `Content-Length`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct BodyProgress {
  expected_content_length: Option<u64>,
  transferred: u64,
}

impl BodyProgress {
  /// Creates a fresh body progress tracker.
  #[inline]
  pub const fn new(expected_content_length: Option<u64>) -> Self {
    Self {
      expected_content_length,
      transferred: 0,
    }
  }

  /// Returns the declared `Content-Length`, if any.
  #[inline]
  pub const fn expected_content_length(&self) -> Option<u64> {
    self.expected_content_length
  }

  /// Returns the total `DATA` payload octets transferred so far.
  #[inline]
  pub const fn transferred(&self) -> u64 {
    self.transferred
  }

  const fn advance_data(&self, payload_len: u32, end_stream: bool) -> Result<Self, StreamError> {
    let Some(next) = self.transferred.checked_add(payload_len as u64) else {
      return Err(StreamError::MalformedMessage);
    };
    if let Some(expected) = self.expected_content_length {
      if next > expected {
        return Err(StreamError::MalformedMessage);
      }
      if end_stream && next != expected {
        return Err(StreamError::MalformedMessage);
      }
    }
    Ok(Self {
      expected_content_length: self.expected_content_length,
      transferred: next,
    })
  }

  const fn check_complete(&self) -> Result<(), StreamError> {
    if let Some(expected) = self.expected_content_length
      && self.transferred != expected
    {
      return Err(StreamError::MalformedMessage);
    }
    Ok(())
  }
}

/// Complete per-stream state stored in a [`StreamStore`](crate::stream_store::StreamStore):
/// RFC 9113 §5.1 lifecycle state, request/response message phases, and
/// send/receive flow-control windows.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct StreamEntry {
  state: StreamState,
  initiated_by_peer: bool,
  req_method_head: bool,
  req_connect: bool,
  req_extended_connect: bool,
  req_phase: RequestPhase,
  resp_phase: ResponsePhase,
  send_window: SendWindow,
  recv_window: RecvWindow,
}

impl StreamEntry {
  /// Constructs a stream entry in `Idle` ready to open on initial `HEADERS`.
  #[inline]
  pub const fn new_idle(
    initiated_by_peer: bool,
    peer_initial_window: u32,
    local_initial_window: u32,
  ) -> Result<Self, FlowError> {
    let send_window = match SendWindow::new(peer_initial_window) {
      Ok(w) => w,
      Err(e) => return Err(e),
    };
    let recv_window = match RecvWindow::new(local_initial_window) {
      Ok(w) => w,
      Err(e) => return Err(e),
    };
    Ok(Self {
      state: StreamState::Idle,
      initiated_by_peer,
      req_method_head: false,
      req_connect: false,
      req_extended_connect: false,
      req_phase: RequestPhase::AwaitingHeaders,
      resp_phase: ResponsePhase::AwaitingHeaders,
      send_window,
      recv_window,
    })
  }

  /// Constructs a server-reserved (`ReservedLocal`) stream entry created by
  /// sending a `PUSH_PROMISE` with validated request metadata `req_meta`.
  #[inline]
  pub const fn new_reserved_local(
    req_meta: ValidatedMeta,
    peer_initial_window: u32,
    local_initial_window: u32,
  ) -> Result<Self, FlowError> {
    let mut entry = match Self::new_idle(false, peer_initial_window, local_initial_window) {
      Ok(e) => e,
      Err(e) => return Err(e),
    };
    entry.state = StreamState::ReservedLocal;
    entry.req_method_head = req_meta.method_head();
    entry.req_phase = RequestPhase::Done;
    Ok(entry)
  }

  /// Constructs a client-reserved (`ReservedRemote`) stream entry created by
  /// receiving a `PUSH_PROMISE` with validated request metadata `req_meta`.
  #[inline]
  pub const fn new_reserved_remote(
    req_meta: ValidatedMeta,
    peer_initial_window: u32,
    local_initial_window: u32,
  ) -> Result<Self, FlowError> {
    let mut entry = match Self::new_idle(true, peer_initial_window, local_initial_window) {
      Ok(e) => e,
      Err(e) => return Err(e),
    };
    entry.state = StreamState::ReservedRemote;
    entry.req_method_head = req_meta.method_head();
    entry.req_phase = RequestPhase::Done;
    Ok(entry)
  }

  /// Returns the current RFC 9113 §5.1 stream state.
  #[inline]
  pub const fn state(&self) -> StreamState {
    self.state
  }

  /// Returns `true` when this stream was opened or reserved by the remote peer.
  #[inline]
  pub const fn initiated_by_peer(&self) -> bool {
    self.initiated_by_peer
  }

  /// Returns `true` if the stream's request method was `HEAD`.
  #[inline]
  pub const fn req_method_head(&self) -> bool {
    self.req_method_head
  }

  /// Returns `true` if the stream's request was a plain RFC 9113 §8.5 `CONNECT`.
  #[inline]
  pub const fn req_connect(&self) -> bool {
    self.req_connect
  }

  /// Returns `true` if the stream's request was an RFC 8441 Extended `CONNECT`.
  #[inline]
  pub const fn req_extended_connect(&self) -> bool {
    self.req_extended_connect
  }

  /// Returns `true` if the stream's request was plain or Extended `CONNECT`.
  #[inline]
  pub const fn req_any_connect(&self) -> bool {
    self.req_connect || self.req_extended_connect
  }

  /// Returns the request-direction message phase.
  #[inline]
  pub const fn req_phase(&self) -> RequestPhase {
    self.req_phase
  }

  /// Returns the response-direction message phase.
  #[inline]
  pub const fn resp_phase(&self) -> ResponsePhase {
    self.resp_phase
  }

  /// Returns a shared reference to the stream's outbound flow-control window.
  #[inline]
  pub const fn send_window(&self) -> &SendWindow {
    &self.send_window
  }

  /// Returns a mutable reference to the stream's outbound flow-control window.
  #[inline]
  pub const fn send_window_mut(&mut self) -> &mut SendWindow {
    &mut self.send_window
  }

  /// Returns a shared reference to the stream's inbound flow-control window.
  #[inline]
  pub const fn recv_window(&self) -> &RecvWindow {
    &self.recv_window
  }

  /// Returns a mutable reference to the stream's inbound flow-control window.
  #[inline]
  pub const fn recv_window_mut(&mut self) -> &mut RecvWindow {
    &mut self.recv_window
  }

  /// Transitions the stream on sending a validated `HEADERS` block (request or
  /// request trailers for a client; interim, final response, or response
  /// trailers for a server).
  pub const fn on_send_headers(
    &mut self,
    is_client: bool,
    meta: ValidatedMeta,
    end_stream: bool,
  ) -> Result<StreamState, StreamError> {
    if is_client {
      self.on_send_client_headers(meta, end_stream)
    } else {
      self.on_send_server_headers(meta, end_stream)
    }
  }

  const fn on_send_client_headers(
    &mut self,
    meta: ValidatedMeta,
    end_stream: bool,
  ) -> Result<StreamState, StreamError> {
    match self.state {
      StreamState::Idle => {
        if self.initiated_by_peer {
          return Err(StreamError::InvalidLocalAction(
            "cannot open a peer-initiated idle stream locally",
          ));
        }
        if !matches!(self.req_phase, RequestPhase::AwaitingHeaders) {
          return Err(StreamError::InvalidLocalAction(
            "initial request headers already sent",
          ));
        }
        let next_phase = match start_request_phase(meta, end_stream) {
          Ok(p) => p,
          Err(_) => {
            return Err(StreamError::InvalidLocalAction(
              "invalid outbound request headers or Content-Length",
            ));
          }
        };
        let next_state = if end_stream {
          StreamState::HalfClosedLocal
        } else {
          StreamState::Open
        };
        self.req_method_head = meta.method_head();
        self.req_connect = meta.is_connect();
        self.req_extended_connect = meta.is_extended_connect();
        self.req_phase = next_phase;
        self.state = next_state;
        Ok(next_state)
      }
      StreamState::Open | StreamState::HalfClosedRemote => {
        let next_phase = match advance_request_trailers(self.req_phase, meta, end_stream) {
          Ok(p) => p,
          Err(_) => {
            return Err(StreamError::InvalidLocalAction(
              "invalid outbound request trailers",
            ));
          }
        };
        let next_state = close_local_half(self.state);
        self.req_phase = next_phase;
        self.state = next_state;
        Ok(next_state)
      }
      StreamState::ReservedLocal
      | StreamState::ReservedRemote
      | StreamState::HalfClosedLocal
      | StreamState::Closed(_) => Err(StreamError::InvalidLocalAction(
        "cannot send client HEADERS in current stream state",
      )),
    }
  }

  const fn on_send_server_headers(
    &mut self,
    meta: ValidatedMeta,
    end_stream: bool,
  ) -> Result<StreamState, StreamError> {
    match self.state {
      StreamState::ReservedLocal => {
        let next_phase = match advance_response_headers(
          self.resp_phase,
          meta,
          end_stream,
          self.req_method_head,
          self.req_any_connect(),
        ) {
          Ok(p) => p,
          Err(_) => {
            return Err(StreamError::InvalidLocalAction(
              "invalid outbound response headers",
            ));
          }
        };
        let next_state = if end_stream {
          StreamState::Closed(ClosedReason::EndStream)
        } else {
          StreamState::HalfClosedRemote
        };
        self.resp_phase = next_phase;
        self.state = next_state;
        Ok(next_state)
      }
      StreamState::Open | StreamState::HalfClosedRemote => {
        let next_phase = match advance_response_headers(
          self.resp_phase,
          meta,
          end_stream,
          self.req_method_head,
          self.req_any_connect(),
        ) {
          Ok(p) => p,
          Err(_) => {
            return Err(StreamError::InvalidLocalAction(
              "invalid outbound response headers or trailers",
            ));
          }
        };
        let next_state = if end_stream {
          close_local_half(self.state)
        } else {
          self.state
        };
        if matches!(self.resp_phase, ResponsePhase::AwaitingHeaders)
          && self.req_any_connect()
          && !meta.is_interim()
          && !meta.is_2xx()
          && matches!(self.req_phase, RequestPhase::Tunnel)
        {
          self.req_phase = RequestPhase::TunnelRefused;
        }
        self.resp_phase = next_phase;
        self.state = next_state;
        Ok(next_state)
      }
      StreamState::Idle
      | StreamState::ReservedRemote
      | StreamState::HalfClosedLocal
      | StreamState::Closed(_) => Err(StreamError::InvalidLocalAction(
        "cannot send server HEADERS in current stream state",
      )),
    }
  }

  /// Transitions the stream on receiving a validated `HEADERS` block.
  pub const fn on_recv_headers(
    &mut self,
    is_client: bool,
    meta: ValidatedMeta,
    end_stream: bool,
  ) -> Result<RecvDisposition, StreamError> {
    if is_client {
      self.on_recv_client_headers(meta, end_stream)
    } else {
      self.on_recv_server_headers(meta, end_stream)
    }
  }

  const fn on_recv_server_headers(
    &mut self,
    meta: ValidatedMeta,
    end_stream: bool,
  ) -> Result<RecvDisposition, StreamError> {
    match self.state {
      StreamState::Idle => {
        if !self.initiated_by_peer {
          return Err(StreamError::ProtocolError);
        }
        let next_phase = match start_request_phase(meta, end_stream) {
          Ok(p) => p,
          Err(e) => return Err(e),
        };
        self.req_method_head = meta.method_head();
        self.req_connect = meta.is_connect();
        self.req_extended_connect = meta.is_extended_connect();
        self.req_phase = next_phase;
        self.state = if end_stream {
          StreamState::HalfClosedRemote
        } else {
          StreamState::Open
        };
        Ok(RecvDisposition::Process)
      }
      StreamState::Open | StreamState::HalfClosedLocal => {
        let next_phase = match advance_request_trailers(self.req_phase, meta, end_stream) {
          Ok(p) => p,
          Err(e) => return Err(e),
        };
        self.req_phase = next_phase;
        self.state = close_remote_half(self.state);
        Ok(RecvDisposition::Process)
      }
      StreamState::HalfClosedRemote => Err(StreamError::StreamClosed),
      StreamState::ReservedLocal | StreamState::ReservedRemote => Err(StreamError::ProtocolError),
      StreamState::Closed(ClosedReason::ResetLocalWhileOpen) => Ok(RecvDisposition::Ignore),
      StreamState::Closed(_) => Err(StreamError::StreamClosedConnection),
    }
  }

  const fn on_recv_client_headers(
    &mut self,
    meta: ValidatedMeta,
    end_stream: bool,
  ) -> Result<RecvDisposition, StreamError> {
    match self.state {
      StreamState::ReservedRemote => {
        let next_phase = match advance_response_headers(
          self.resp_phase,
          meta,
          end_stream,
          self.req_method_head,
          self.req_any_connect(),
        ) {
          Ok(p) => p,
          Err(e) => return Err(e),
        };
        self.resp_phase = next_phase;
        self.state = if end_stream {
          StreamState::Closed(ClosedReason::EndStream)
        } else {
          StreamState::HalfClosedLocal
        };
        Ok(RecvDisposition::Process)
      }
      StreamState::Open | StreamState::HalfClosedLocal => {
        let next_phase = match advance_response_headers(
          self.resp_phase,
          meta,
          end_stream,
          self.req_method_head,
          self.req_any_connect(),
        ) {
          Ok(p) => p,
          Err(e) => return Err(e),
        };
        if matches!(self.resp_phase, ResponsePhase::AwaitingHeaders)
          && self.req_any_connect()
          && !meta.is_interim()
          && !meta.is_2xx()
          && matches!(self.req_phase, RequestPhase::Tunnel)
        {
          self.req_phase = RequestPhase::TunnelRefused;
        }
        self.resp_phase = next_phase;
        if end_stream {
          self.state = close_remote_half(self.state);
        }
        Ok(RecvDisposition::Process)
      }
      StreamState::Idle | StreamState::ReservedLocal => Err(StreamError::ProtocolError),
      StreamState::HalfClosedRemote => Err(StreamError::StreamClosed),
      StreamState::Closed(ClosedReason::ResetLocalWhileOpen) => Ok(RecvDisposition::Ignore),
      StreamState::Closed(_) => Err(StreamError::StreamClosedConnection),
    }
  }

  /// Transitions the stream on sending a `DATA` frame carrying `payload_len`
  /// unpadded application octets and `flow_controlled_len` wire octets
  /// (including `Pad Length` and `Padding` per RFC 9113 §6.1 / §6.9.1),
  /// validating message-phase / `Content-Length` invariants against
  /// `payload_len` and consuming `flow_controlled_len` from the send window
  /// atomically before mutating state.
  pub const fn on_send_data(
    &mut self,
    is_client: bool,
    payload_len: u32,
    flow_controlled_len: u32,
    end_stream: bool,
  ) -> Result<StreamState, StreamError> {
    if flow_controlled_len < payload_len {
      return Err(StreamError::InvalidLocalAction(
        "flow-controlled DATA length cannot be smaller than payload length",
      ));
    }
    if !self.state.can_send_data() {
      return Err(StreamError::InvalidLocalAction(
        "cannot send DATA in current stream state",
      ));
    }
    let next_req = if is_client {
      match advance_request_data(self.req_phase, payload_len, end_stream, true) {
        Ok(p) => p,
        Err(_) => {
          return Err(StreamError::InvalidLocalAction(
            "outbound request DATA violates message framing or Content-Length",
          ));
        }
      }
    } else {
      self.req_phase
    };
    let next_resp = if !is_client {
      match advance_response_data(self.resp_phase, payload_len, end_stream) {
        Ok(p) => p,
        Err(_) => {
          return Err(StreamError::InvalidLocalAction(
            "outbound response DATA violates message framing or Content-Length",
          ));
        }
      }
    } else {
      self.resp_phase
    };
    if let Err(fe) = self
      .send_window
      .consume_data(flow_controlled_len, end_stream)
    {
      return Err(StreamError::Flow(fe));
    }
    self.req_phase = next_req;
    self.resp_phase = next_resp;
    if end_stream {
      self.state = close_local_half(self.state);
    }
    Ok(self.state)
  }

  /// Transitions the stream on receiving a `DATA` frame carrying `payload_len`
  /// unpadded application octets and `flow_controlled_len` wire octets
  /// (including padding per RFC 9113 §6.9.1).
  pub const fn on_recv_data(
    &mut self,
    is_client: bool,
    payload_len: u32,
    flow_controlled_len: u32,
    end_stream: bool,
  ) -> Result<RecvDisposition, StreamError> {
    if flow_controlled_len < payload_len {
      return Err(StreamError::ProtocolError);
    }
    match self.state {
      StreamState::Open | StreamState::HalfClosedLocal => {
        if !(flow_controlled_len == 0 && end_stream)
          && (flow_controlled_len as i64) > self.recv_window.available()
        {
          return Err(StreamError::Flow(FlowError::Underflow));
        }
        let next_resp = if is_client {
          match advance_response_data(self.resp_phase, payload_len, end_stream) {
            Ok(p) => p,
            Err(e) => return Err(e),
          }
        } else {
          self.resp_phase
        };
        let next_req = if !is_client {
          match advance_request_data(self.req_phase, payload_len, end_stream, false) {
            Ok(p) => p,
            Err(e) => return Err(e),
          }
        } else {
          self.req_phase
        };
        if let Err(fe) = self
          .recv_window
          .receive_data(flow_controlled_len, end_stream)
        {
          return Err(StreamError::Flow(fe));
        }
        self.resp_phase = next_resp;
        self.req_phase = next_req;
        if end_stream {
          self.state = close_remote_half(self.state);
        }
        Ok(RecvDisposition::Process)
      }
      StreamState::Idle | StreamState::ReservedLocal | StreamState::ReservedRemote => {
        Err(StreamError::ProtocolError)
      }
      StreamState::HalfClosedRemote => Err(StreamError::StreamClosed),
      StreamState::Closed(ClosedReason::ResetLocalWhileOpen) => Ok(RecvDisposition::Ignore),
      StreamState::Closed(_) => Err(StreamError::StreamClosedConnection),
    }
  }

  /// Transitions the stream on sending `RST_STREAM` (RFC 9113 §5.1 / §6.4).
  pub const fn on_send_rst(&mut self) -> Result<StreamState, StreamError> {
    let reason = match self.state {
      StreamState::Open | StreamState::HalfClosedLocal | StreamState::ReservedRemote => {
        ClosedReason::ResetLocalWhileOpen
      }
      StreamState::HalfClosedRemote | StreamState::ReservedLocal => {
        ClosedReason::ResetLocalAfterRemoteEnd
      }
      StreamState::Idle | StreamState::Closed(_) => {
        return Err(StreamError::InvalidLocalAction(
          "cannot send RST_STREAM in idle or closed state",
        ));
      }
    };
    self.state = StreamState::Closed(reason);
    Ok(self.state)
  }

  /// Records a local `RST_STREAM` sent to reject an invalid or refused peer
  /// opening `HEADERS` frame on an `Idle` peer-initiated stream
  /// (RFC 9113 §5.1 / §8.1.1).
  ///
  /// Transitions atomically from `Idle` to `Closed` while keeping
  /// [`StreamEntry::on_send_rst`] forbidden on genuinely idle streams:
  /// - `peer_end_stream == true`: [`ClosedReason::ResetLocalAfterRemoteEnd`]
  /// - `peer_end_stream == false`: [`ClosedReason::ResetLocalWhileOpen`]
  pub const fn on_reject_peer_opening(
    &mut self,
    peer_end_stream: bool,
  ) -> Result<StreamState, StreamError> {
    if !matches!(self.state, StreamState::Idle) || !self.initiated_by_peer {
      return Err(StreamError::InvalidLocalAction(
        "can only reject a peer opening on an idle peer-initiated stream",
      ));
    }
    let reason = if peer_end_stream {
      ClosedReason::ResetLocalAfterRemoteEnd
    } else {
      ClosedReason::ResetLocalWhileOpen
    };
    self.state = StreamState::Closed(reason);
    Ok(self.state)
  }

  /// Transitions the stream on receiving `RST_STREAM` (RFC 9113 §5.1 / §6.4).
  pub const fn on_recv_rst(&mut self) -> Result<RecvDisposition, StreamError> {
    match self.state {
      StreamState::Idle => Err(StreamError::ProtocolError),
      StreamState::ReservedLocal
      | StreamState::ReservedRemote
      | StreamState::Open
      | StreamState::HalfClosedLocal
      | StreamState::HalfClosedRemote => {
        self.state = StreamState::Closed(ClosedReason::ResetRemote);
        Ok(RecvDisposition::Process)
      }
      StreamState::Closed(
        ClosedReason::EndStream
        | ClosedReason::ResetLocalWhileOpen
        | ClosedReason::ResetLocalAfterRemoteEnd,
      ) => Ok(RecvDisposition::Ignore),
      StreamState::Closed(ClosedReason::ResetRemote | ClosedReason::Implicit) => {
        Err(StreamError::StreamClosedConnection)
      }
    }
  }

  /// Applies an inbound stream-level `WINDOW_UPDATE` increment (RFC 9113 §5.1 / §6.9).
  pub const fn on_recv_window_update(
    &mut self,
    increment: u32,
  ) -> Result<RecvDisposition, StreamError> {
    match self.state {
      StreamState::Idle | StreamState::ReservedRemote => Err(StreamError::ProtocolError),
      StreamState::ReservedLocal | StreamState::Open | StreamState::HalfClosedRemote => {
        if let Err(fe) = self.send_window.apply_window_update(increment) {
          return Err(StreamError::Flow(fe));
        }
        Ok(RecvDisposition::Process)
      }
      StreamState::HalfClosedLocal
      | StreamState::Closed(
        ClosedReason::EndStream
        | ClosedReason::ResetLocalWhileOpen
        | ClosedReason::ResetLocalAfterRemoteEnd,
      ) => {
        if increment == 0 {
          return Err(StreamError::Flow(FlowError::ZeroIncrement));
        }
        if increment > MAX_WINDOW_SIZE {
          return Err(StreamError::Flow(FlowError::Overflow));
        }
        Ok(RecvDisposition::Ignore)
      }
      StreamState::Closed(ClosedReason::ResetRemote | ClosedReason::Implicit) => {
        Err(StreamError::StreamClosedConnection)
      }
    }
  }

  /// Applies a peer `SETTINGS_INITIAL_WINDOW_SIZE` delta when this stream has
  /// an active send window, and refreshes queued `Idle` entries to
  /// `new_initial` (RFC 9113 §6.9.2).
  ///
  /// Any out-of-range initial window or `2^31 - 1` overflow returns
  /// [`StreamError::ConnectionFlowControlError`] (connection-scoped
  /// `FLOW_CONTROL_ERROR`).
  #[inline]
  pub const fn apply_peer_initial_window_delta(
    &mut self,
    old_initial: u32,
    new_initial: u32,
  ) -> Result<(), StreamError> {
    if old_initial > MAX_WINDOW_SIZE || new_initial > MAX_WINDOW_SIZE {
      return Err(StreamError::ConnectionFlowControlError);
    }
    if matches!(self.state, StreamState::Idle) {
      match SendWindow::new(new_initial) {
        Ok(w) => {
          self.send_window = w;
          return Ok(());
        }
        Err(_) => return Err(StreamError::ConnectionFlowControlError),
      }
    }
    if !self.state.has_active_send_window() {
      return Ok(());
    }
    match self
      .send_window
      .apply_settings_delta(old_initial, new_initial)
    {
      Ok(()) => Ok(()),
      Err(_) => Err(StreamError::ConnectionFlowControlError),
    }
  }

  /// Applies an acknowledged local `SETTINGS_INITIAL_WINDOW_SIZE` delta when
  /// this stream has an active receive window, and refreshes queued `Idle`
  /// entries to `new_initial` (RFC 9113 §6.9.2 / §6.9.3).
  #[inline]
  pub const fn apply_local_initial_window_delta(
    &mut self,
    old_initial: u32,
    new_initial: u32,
  ) -> Result<(), FlowError> {
    if old_initial > MAX_WINDOW_SIZE || new_initial > MAX_WINDOW_SIZE {
      return Err(FlowError::InvalidLocalUpdate);
    }
    if matches!(self.state, StreamState::Idle) {
      let w = match RecvWindow::new(new_initial) {
        Ok(w) => w,
        Err(_) => return Err(FlowError::InvalidLocalUpdate),
      };
      self.recv_window = w;
      return Ok(());
    }
    if !self.state.has_active_recv_window() {
      return Ok(());
    }
    self
      .recv_window
      .apply_local_settings_delta(old_initial, new_initial)
  }
}

#[inline]
const fn close_local_half(state: StreamState) -> StreamState {
  match state {
    StreamState::Open => StreamState::HalfClosedLocal,
    StreamState::HalfClosedRemote => StreamState::Closed(ClosedReason::EndStream),
    other => other,
  }
}

#[inline]
const fn close_remote_half(state: StreamState) -> StreamState {
  match state {
    StreamState::Open => StreamState::HalfClosedRemote,
    StreamState::HalfClosedLocal => StreamState::Closed(ClosedReason::EndStream),
    other => other,
  }
}

const fn start_request_phase(
  meta: ValidatedMeta,
  end_stream: bool,
) -> Result<RequestPhase, StreamError> {
  if meta.status_code().is_some() {
    return Err(StreamError::MalformedMessage);
  }
  if meta.is_any_connect() {
    return Ok(if end_stream {
      RequestPhase::Done
    } else {
      RequestPhase::Tunnel
    });
  }
  let progress = BodyProgress::new(meta.content_length());
  if end_stream {
    if let Err(e) = progress.check_complete() {
      return Err(e);
    }
    Ok(RequestPhase::Done)
  } else {
    Ok(RequestPhase::Body(progress))
  }
}

const fn advance_request_data(
  phase: RequestPhase,
  payload_len: u32,
  end_stream: bool,
  is_outbound: bool,
) -> Result<RequestPhase, StreamError> {
  match phase {
    RequestPhase::Body(progress) => {
      let next = match progress.advance_data(payload_len, end_stream) {
        Ok(p) => p,
        Err(e) => return Err(e),
      };
      Ok(if end_stream {
        RequestPhase::Done
      } else {
        RequestPhase::Body(next)
      })
    }
    RequestPhase::Tunnel => Ok(if end_stream {
      RequestPhase::Done
    } else {
      RequestPhase::Tunnel
    }),
    RequestPhase::TunnelRefused => {
      if is_outbound {
        if payload_len == 0 && end_stream {
          Ok(RequestPhase::Done)
        } else {
          Err(StreamError::MalformedMessage)
        }
      } else {
        Ok(if end_stream {
          RequestPhase::Done
        } else {
          RequestPhase::TunnelRefused
        })
      }
    }
    RequestPhase::AwaitingHeaders | RequestPhase::Done => Err(StreamError::MalformedMessage),
  }
}

const fn advance_request_trailers(
  phase: RequestPhase,
  meta: ValidatedMeta,
  end_stream: bool,
) -> Result<RequestPhase, StreamError> {
  if !end_stream || meta.status_code().is_some() || meta.is_any_connect() || meta.method_head() {
    return Err(StreamError::MalformedMessage);
  }
  match phase {
    RequestPhase::Body(progress) => {
      if let Err(e) = progress.check_complete() {
        return Err(e);
      }
      Ok(RequestPhase::Done)
    }
    RequestPhase::AwaitingHeaders
    | RequestPhase::Tunnel
    | RequestPhase::TunnelRefused
    | RequestPhase::Done => Err(StreamError::MalformedMessage),
  }
}

const fn advance_response_headers(
  phase: ResponsePhase,
  meta: ValidatedMeta,
  end_stream: bool,
  req_method_head: bool,
  req_any_connect: bool,
) -> Result<ResponsePhase, StreamError> {
  match phase {
    ResponsePhase::AwaitingHeaders => {
      if meta.status_code().is_none() {
        return Err(StreamError::MalformedMessage);
      }
      if meta.is_interim() {
        // RFC 9113 §8.1: a HEADERS frame with END_STREAM carrying an
        // informational status code is malformed.
        if end_stream {
          return Err(StreamError::MalformedMessage);
        }
        return Ok(ResponsePhase::AwaitingHeaders);
      }
      if req_any_connect && meta.is_2xx() {
        return Ok(if end_stream {
          ResponsePhase::Done
        } else {
          ResponsePhase::Tunnel
        });
      }
      if matches!(meta.status_code(), Some(204 | 304)) {
        return Ok(if end_stream {
          ResponsePhase::Done
        } else {
          ResponsePhase::NoContentNoTrailers
        });
      }
      if meta.is_bodiless_response(req_method_head) {
        return Ok(if end_stream {
          ResponsePhase::Done
        } else {
          ResponsePhase::BodilessBody
        });
      }
      let progress = BodyProgress::new(meta.content_length());
      if end_stream {
        if let Err(e) = progress.check_complete() {
          return Err(e);
        }
        Ok(ResponsePhase::Done)
      } else {
        Ok(ResponsePhase::Body(progress))
      }
    }
    ResponsePhase::Body(progress) => {
      if !end_stream || meta.status_code().is_some() || meta.is_any_connect() || meta.method_head()
      {
        return Err(StreamError::MalformedMessage);
      }
      if let Err(e) = progress.check_complete() {
        return Err(e);
      }
      Ok(ResponsePhase::Done)
    }
    ResponsePhase::BodilessBody => {
      if !end_stream || meta.status_code().is_some() || meta.is_any_connect() || meta.method_head()
      {
        return Err(StreamError::MalformedMessage);
      }
      Ok(ResponsePhase::Done)
    }
    ResponsePhase::NoContentNoTrailers | ResponsePhase::Tunnel | ResponsePhase::Done => {
      Err(StreamError::MalformedMessage)
    }
  }
}

const fn advance_response_data(
  phase: ResponsePhase,
  payload_len: u32,
  end_stream: bool,
) -> Result<ResponsePhase, StreamError> {
  match phase {
    ResponsePhase::Body(progress) => {
      let next = match progress.advance_data(payload_len, end_stream) {
        Ok(p) => p,
        Err(e) => return Err(e),
      };
      Ok(if end_stream {
        ResponsePhase::Done
      } else {
        ResponsePhase::Body(next)
      })
    }
    ResponsePhase::BodilessBody | ResponsePhase::NoContentNoTrailers => {
      if payload_len > 0 {
        return Err(StreamError::MalformedMessage);
      }
      Ok(if end_stream {
        ResponsePhase::Done
      } else {
        phase
      })
    }
    ResponsePhase::Tunnel => Ok(if end_stream {
      ResponsePhase::Done
    } else {
      ResponsePhase::Tunnel
    }),
    ResponsePhase::AwaitingHeaders | ResponsePhase::Done => Err(StreamError::MalformedMessage),
  }
}
