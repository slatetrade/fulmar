//! Top-level Sans-I/O HTTP/2 connection state machine (RFC 9113, RFC 7541,
//! RFC 8441, RFC 9218).
//!
//! [`Connection`] owns no sockets, clocks, or async runtime. A transport driver:
//! 1. Calls [`Connection::start`] to enqueue the 24-octet client connection
//!    preface (client role) and initial `SETTINGS` frame (both roles).
//! 2. Drains outbound wire slices via [`Connection::poll_transmit`] +
//!    [`Connection::consume_transmit`] (supporting partial writes down to 1
//!    octet and zero-copy vectored `DATA` transmits).
//! 3. Feeds inbound transport bytes (arbitrary chunking, including 1-octet
//!    reads) via [`Connection::handle_bytes`], receiving borrowed headers,
//!    `DATA` chunks, and `GOAWAY` debug payloads through the callback and
//!    draining lifecycle notices via [`Connection::poll_event`].
//!
//! Needs a heap: the module is there with `std`, `alloc` or `no-atomic`.
//!
//! # Driver Integration Notes
//!
//! - **Drain transmits after fatal errors:** a fatal protocol error queues a
//!   terminal `GOAWAY` frame before marking the connection closed; keep
//!   draining [`Connection::poll_transmit`] / [`Connection::consume_transmit`]
//!   until [`Connection::is_shutdown_complete`] returns `true` before closing
//!   the underlying transport.
//! - **Flow-control wakeups:** [`Error::FlowControlBlocked`] clears upon
//!   [`Event::WindowUpdate`] (for stream `0` or the blocked stream) **or**
//!   [`Event::PeerSettings`] when the peer raises
//!   `SETTINGS_INITIAL_WINDOW_SIZE`.
//! - **Drain [`Connection::poll_event`] continuously:** the event queue grows
//!   until drained. Taking [`Event::RstStream`] or [`Event::StreamError`] frees
//!   that stream's concurrency slot and returns any unread bytes on it to the
//!   connection receive window.
//! - **[`Connection::handle_bytes`] may take less than it was given:** take the
//!   events, and call again with the rest. Never drop the rest.
//! - **[`Error::WouldBlock`] from a call that sends** means that nothing was
//!   queued and nothing has changed: send what [`Connection::poll_transmit`]
//!   offers, and call again.
//! - **A payload that is not copied:** [`Connection::start_data`] gives the header
//!   of a `DATA` frame, and the caller sends header and payload together.
//! - **A body that nobody will read:** [`Connection::discard_data`] in place of
//!   [`Connection::release_data`], so that the peer runs into the stream's window
//!   and stops, and the other streams lose nothing.
//! - **A request head over the limit** is reported as
//!   [`InboundItem::HeadersTooLarge`], and its stream waits for a 431.
//! - **Callback vs. event queue ordering:** [`InboundItem`] callbacks invoked
//!   during [`Connection::handle_bytes`] and [`Event`] values drained via
//!   [`Connection::poll_event`] have no cross-channel total order. A rejected
//!   header block is reported on both ([`InboundItem::HeadersRejected`] and
//!   [`Event::StreamError`]), whereas a malformed body (`DATA` violating
//!   `Content-Length` or arriving after `END_STREAM`) is reported only via
//!   [`Event::StreamError`], never through the callback.
//! - **Bodies arrive in pieces:** an [`InboundItem::Data`] is what one input holds
//!   of a `DATA` frame, and the connection keeps none of it. `end_stream` comes
//!   with the last octet of the frame, if need be on an empty piece.
//! - **Idle stream priorities:** buffer [`Event::PriorityUpdate`] for idle
//!   streams until those streams open, and discard buffered entries for lower
//!   stream identifiers implicitly skipped when a higher stream opens
//!   (RFC 9113 §5.1.1 / RFC 9218 §7.1).
//! - **Transport EOF and graceful shutdown:** call [`Connection::handle_eof`]
//!   when the transport reaches EOF, and poll
//!   [`Connection::is_shutdown_complete`] to know when graceful shutdown or a
//!   terminal `GOAWAY` has fully drained.
//! - **Closed vs. invalid streams:** operations on a stream closed or reset by
//!   the peer return [`Error::Closed`], while local state misuse on an active
//!   or unknown idle stream returns [`Error::InvalidState`].

mod tx;

#[cfg(test)]
mod tests;

use core::{
  fmt,
  marker::PhantomData,
  ops::{Bound, RangeBounds},
};

use tx::{TxEngine, build_data_header, framed_header_block_len};

use crate::{
  CLIENT_CONNECTION_PREFACE, DEFAULT_HEADER_TABLE_SIZE, DEFAULT_INITIAL_WINDOW_SIZE,
  FRAME_HEADER_LEN,
  backend::DataBuf,
  continuation::{AssembledBlock, AssemblyOutput, ContinuationAssembler, HeadersKind},
  error::{BufferTooSmallDetail, Error, ErrorScope, FrameError, H2Error},
  event::{
    ConnErrorEvent, DataItem, Event, GoAwayEvent, GoAwayItem, HeaderFieldItem, HeadersCompleteItem,
    HeadersTooLargeItem, InboundItem, PingEvent, PriorityUpdateEvent, RstStreamEvent,
    SettingsEvent, StreamErrorEvent, StreamGoAwayEvent, Transmit, WindowUpdateEvent,
  },
  flow::{FlowError, RecvWindow, SendWindow},
  frame::{
    Flags, FrameHeader, FrameType, GoAwayFrame, PING_PAYLOAD_LEN, PingFrame, RawFrame,
    RstStreamFrame, SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_ENABLE_PUSH,
    SETTING_HEADER_TABLE_SIZE, SETTING_INITIAL_WINDOW_SIZE, SETTING_MAX_CONCURRENT_STREAMS,
    SETTING_MAX_FRAME_SIZE, SETTING_MAX_HEADER_LIST_SIZE, Setting, Settings, SettingsFrame,
    SettingsUpdate, decode_header, decode_payload, encode_goaway, encode_header, encode_ping,
    encode_priority_update, encode_rst_stream, encode_settings, encode_settings_ack,
    encode_settings_params, encode_window_update,
  },
  headers::Headers,
  hpack::{
    DecodeStatus, Decoder as HpackDecoder, ENTRY_OVERHEAD, Encoder as HpackEncoder, HeaderField,
    HpackError, IndexingPolicy, int as hpack_int,
  },
  limits::{DEFAULT_CONNECTION_WINDOW_SIZE, Limits},
  priority::{MAX_ENCODED_LEN as MAX_PRIORITY_LEN, Priority},
  stream::{
    AbsentStreamState, ClosedReason, ConcurrencyTracker, RecvDisposition, ResponsePhase,
    StreamEntry, StreamError, StreamIdTracker, StreamState,
  },
  stream_id::{MAX_STREAM_ID, StreamId},
  stream_store::SlabStore,
  validate::{HeaderValidator, MessageKind, ValidatedMeta, ValidationConfig},
};

#[cfg(feature = "std")]
type IdleStreamSet = std::collections::HashSet<StreamId>;
#[cfg(not(feature = "std"))]
type IdleStreamSet = hashbrown::HashSet<StreamId>;

/// Number of recent closed streams remembered inline for RFC 9113 §5.1 racing
/// frame classification.
const CLOSED_HISTORY_CAP: usize = 64;

/// Maximum in-flight unacknowledged local `SETTINGS` frames tracked per
/// connection (RFC 9113 §6.5.3).
const PENDING_SETTINGS_CAP: usize = 8;

mod sealed {
  pub trait Sealed {}
}

/// Compile-time HTTP/2 endpoint role marker. Sealed: only [`Client`] and
/// [`Server`] implement it.
pub trait Role: sealed::Sealed {
  /// `true` for [`Client`], `false` for [`Server`].
  const IS_CLIENT: bool;
}

/// Client role type-state marker (opens odd stream identifiers, sends the
/// 24-octet client connection preface, sends requests and `PRIORITY_UPDATE`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Client;

/// Server role type-state marker (validates the 24-octet client connection
/// preface, accepts odd stream identifiers, sends responses).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Server;

impl sealed::Sealed for Client {}
impl sealed::Sealed for Server {}

impl Role for Client {
  const IS_CLIENT: bool = true;
}

impl Role for Server {
  const IS_CLIENT: bool = false;
}

/// Read-only snapshot of an active HTTP/2 stream's lifecycle state and
/// flow-control windows, returned by [`Connection::stream`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct StreamView {
  state: StreamState,
  initiated_by_peer: bool,
  send_window: i64,
  send_window_available: u32,
  recv_window_available: i64,
  recv_window_unconsumed: u64,
  recv_window_pending_update: u64,
}

impl StreamView {
  #[inline]
  const fn from_entry(entry: &StreamEntry) -> Self {
    Self {
      state: entry.state(),
      initiated_by_peer: entry.initiated_by_peer(),
      send_window: entry.send_window().size(),
      send_window_available: entry.send_window().available(),
      recv_window_available: entry.recv_window().available(),
      recv_window_unconsumed: entry.recv_window().unconsumed(),
      recv_window_pending_update: entry.recv_window().pending_update(),
    }
  }

  /// Returns the current RFC 9113 §5.1 stream lifecycle state.
  #[inline]
  pub const fn state(&self) -> StreamState {
    self.state
  }

  /// Returns `true` when this stream was opened by the remote peer.
  #[inline]
  pub const fn initiated_by_peer(&self) -> bool {
    self.initiated_by_peer
  }

  /// Returns the exact signed outbound send window (may be negative after a
  /// peer reduces `SETTINGS_INITIAL_WINDOW_SIZE`).
  #[inline]
  pub const fn send_window(&self) -> i64 {
    self.send_window
  }

  /// Returns the non-negative outbound octets currently sendable (`0` when the
  /// signed send window is zero or negative).
  #[inline]
  pub const fn send_window_available(&self) -> u32 {
    self.send_window_available
  }

  /// Returns the signed inbound receive window currently advertised to the
  /// peer.
  #[inline]
  pub const fn recv_window_available(&self) -> i64 {
    self.recv_window_available
  }

  /// Returns received octets not yet released via [`Connection::release_data`].
  #[inline]
  pub const fn recv_window_unconsumed(&self) -> u64 {
    self.recv_window_unconsumed
  }

  /// Returns released octets awaiting transmission in a stream `WINDOW_UPDATE`.
  #[inline]
  pub const fn recv_window_pending_update(&self) -> u64 {
    self.recv_window_pending_update
  }
}

/// A `DATA` frame that [`Connection::start_data`] has begun, and whose payload
/// the caller sends itself.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct DataStart {
  header: [u8; FRAME_HEADER_LEN],
  stream_id: StreamId,
  len: usize,
  end_stream: bool,
}

impl fmt::Debug for DataStart {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DataStart")
      .field("stream_id", &self.stream_id)
      .field("len", &self.len)
      .field("end_stream", &self.end_stream)
      .finish_non_exhaustive()
  }
}

impl DataStart {
  /// Returns the frame header, nine octets that go out in front of the payload.
  #[inline]
  pub const fn header(&self) -> &[u8] {
    &self.header
  }

  /// Returns how many octets of payload the caller owes behind the header. It
  /// can be fewer than were asked for.
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }

  /// Returns `true` when the frame has no payload.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }

  /// Returns `true` when the frame ends the stream's sending half.
  #[inline]
  pub const fn end_stream(&self) -> bool {
    self.end_stream
  }
}

/// Where a connection's input stands, as [`Connection::inbound_state`] says.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum InboundState {
  /// Between two frames, and in no header block: the input may end here.
  Boundary,
  /// A frame header or a payload is half received, or on a server a part of the
  /// client's preface.
  ///
  /// If the frame is `DATA`, the octets that did arrive are out already, as pieces
  /// without `end_stream`. When the input ends here, that body was cut.
  InFrame,
  /// A header block of this stream has begun, and the `CONTINUATION` frame that
  /// ends it has not arrived.
  InFieldBlock(StreamId),
}

/// The payload of a frame that arrives in several reads.
struct RxPayloadBuf(std::vec::Vec<u8>);

impl RxPayloadBuf {
  /// Copies `src` to `offset` of the payload of one frame of `total` octets.
  /// The first chunk of a frame reserves room for all `total` octets, so a frame
  /// that arrives in several reads costs at most one allocation.
  fn write_slice(&mut self, offset: usize, src: &[u8], total: usize) -> Result<(), Error> {
    let Self(vec) = self;
    let end = offset
      .checked_add(src.len())
      .ok_or(Error::Protocol(H2Error::FrameSizeError))?;
    if offset == 0 {
      vec.clear();
      let want = total.max(src.len());
      if want > vec.capacity() {
        let cap = vec.capacity();
        vec
          .try_reserve_exact(want)
          .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(want, cap)))?;
      }
    } else if vec.len() != offset {
      vec.truncate(offset);
    }
    if !src.is_empty() {
      let cap = vec.capacity();
      if vec.try_reserve(src.len()).is_err() {
        vec
          .try_reserve_exact(src.len())
          .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(end, cap)))?;
      }
      vec.extend_from_slice(src);
    }
    Ok(())
  }

  fn prefix(&self, len: usize) -> &[u8] {
    self.0.get(..len).unwrap_or(&[])
  }

  /// Empties the buffer after a split frame was dispatched, and shrinks it to the
  /// idle size. A frame that is longer than that is a header block or a `GOAWAY`,
  /// and seldom has another one behind it.
  fn clear(&mut self) {
    let Self(vec) = self;
    vec.clear();
    if vec.capacity() > crate::hpack::IDLE_BUF_SHRINK_THRESHOLD {
      crate::hpack::try_shrink_exact(vec, crate::hpack::IDLE_BUF_SHRINK_THRESHOLD);
    }
  }
}

/// A `DATA` frame whose header has been checked, and whose octets go out as they
/// arrive.
#[derive(Debug, Copy, Clone)]
struct DataRx {
  stream_id: StreamId,
  end_stream: bool,
  /// The next octet is the length of the padding.
  pad_length_due: bool,
  /// Octets of the payload that have not arrived. While `pad_length_due` is set,
  /// the padding is among them.
  payload_left: u32,
  padding_left: u32,
  /// Octets of the frame that nobody is given. Their credit goes back once, when
  /// the frame has ended.
  not_lent: u32,
  /// The stream takes the payload. Without it, the rest is passed over.
  lent: bool,
}

impl DataRx {
  #[inline]
  const fn has_ended(&self) -> bool {
    !self.pad_length_due && self.payload_left == 0 && self.padding_left == 0
  }
}

/// Splits `octets` behind the first `most` of them, or behind the last.
#[inline]
fn split_up_to(octets: &[u8], most: u32) -> (&[u8], &[u8]) {
  let at = usize::try_from(most).unwrap_or(usize::MAX);
  octets.split_at_checked(at).unwrap_or((octets, &[]))
}

/// Deferred concurrency-slot and unread-byte accounting attached to a queued
/// [`Event::RstStream`] or [`Event::StreamError`] until [`Connection::poll_event`]
/// hands the event out to the driver.
#[derive(Debug, Copy, Clone)]
struct PendingResetRelease {
  stream_id: StreamId,
  initiated_by_peer: bool,
  holds_concurrency_slot: bool,
  unread_bytes: u64,
}

#[derive(Debug, Copy, Clone)]
struct QueuedEvent {
  event: Event,
  reset_release: Option<PendingResetRelease>,
}

#[derive(Debug)]
struct EventQueue {
  queued: std::collections::VecDeque<QueuedEvent>,
  terminal_error: Option<ConnErrorEvent>,
}

impl EventQueue {
  #[inline]
  const fn new() -> Self {
    Self {
      queued: std::collections::VecDeque::new(),
      terminal_error: None,
    }
  }

  fn push(&mut self, event: Event) {
    let _ = self.push_queued(QueuedEvent {
      event,
      reset_release: None,
    });
  }

  fn push_with_reset_release(&mut self, event: Event, release: PendingResetRelease) -> bool {
    self.push_queued(QueuedEvent {
      event,
      reset_release: Some(release),
    })
  }

  /// Records the terminal [`ConnErrorEvent`] in its own dedicated slot, so that
  /// it is never dropped and comes after every queued event.
  #[inline]
  fn push_terminal_error(&mut self, err: ConnErrorEvent) {
    if self.terminal_error.is_none() {
      self.terminal_error = Some(err);
    }
  }

  /// Appends `ev`, returning `false` if the queue could not grow.
  fn push_queued(&mut self, ev: QueuedEvent) -> bool {
    if self.queued.try_reserve(1).is_ok() {
      self.queued.push_back(ev);
      return true;
    }
    false
  }

  fn pop_queued(&mut self) -> Option<QueuedEvent> {
    let popped = self.queued.pop_front();
    if popped.is_some() {
      return popped;
    }
    self.terminal_error.take().map(|err| QueuedEvent {
      event: Event::ConnError(err),
      reset_release: None,
    })
  }

  /// Credits up to `bytes` from a reset stream whose event has not yet been
  /// drained by `poll_event`, returning `Some(taken)` if `stream_id` has a
  /// pending reset release in the queue.
  fn release_pending_reset_bytes(&mut self, stream_id: StreamId, bytes: u32) -> Option<u64> {
    let want = u64::from(bytes);
    for entry in self.queued.iter_mut() {
      if let Some(ref mut rel) = entry.reset_release
        && rel.stream_id == stream_id
      {
        let take = want.min(rel.unread_bytes);
        rel.unread_bytes = rel.unread_bytes.saturating_sub(take);
        return Some(take);
      }
    }
    None
  }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum PriorityTrackResult {
  AlreadyTracked,
  Inserted,
  OverConfiguredLimit,
  OverAckedLimit,
}

/// Tracks distinct prioritized idle request streams for RFC 9218 §7.1
/// concurrency accounting (`active_streams + prioritized_idle <= max`).
#[derive(Debug)]
struct PrioritizedIdleSet(IdleStreamSet);

impl PrioritizedIdleSet {
  #[inline]
  fn new() -> Self {
    Self(IdleStreamSet::default())
  }

  #[inline]
  fn len_u32(&self) -> u32 {
    u32::try_from(self.0.len()).unwrap_or(u32::MAX)
  }

  fn contains(&self, id: StreamId) -> bool {
    self.0.contains(&id)
  }

  /// Counts distinct prioritized idle streams strictly greater than `id`
  /// (i.e. those that would remain idle after opening `id`).
  fn count_above(&self, id: StreamId) -> u32 {
    let cutoff = id.get();
    let mut count = 0u32;
    for &entry in &self.0 {
      if entry.get() > cutoff {
        count = count.saturating_add(1);
      }
    }
    count
  }

  /// Finds the smallest tracked idle stream identifier `>= min_id` whose open
  /// fits within `max_conc` (`local_active + count_above(cand) < max_conc`).
  fn smallest_openable(
    &self,
    min_id: StreamId,
    local_active: u32,
    max_conc: u32,
  ) -> Option<StreamId> {
    let mut best: Option<StreamId> = None;
    let mut consider = |cand: StreamId| {
      if cand.get() < min_id.get() {
        return;
      }
      if local_active.saturating_add(self.count_above(cand)) < max_conc {
        best = Some(match best {
          Some(prev) if prev.get() < cand.get() => prev,
          _ => cand,
        });
      }
    };
    for &cand in &self.0 {
      consider(cand);
    }
    best
  }

  /// Performs a single membership lookup and, when `id` is new, inserts it if
  /// `acked_active + len + 1` stays within `acked_max` and `active + len + 1`
  /// within `configured_max`.
  ///
  /// `acked_active` leaves out places held for reset streams whose event the
  /// driver has not taken yet: RFC 9218 §7.1 counts only open and half-closed
  /// streams against the acknowledged limit.
  fn track_if_within(
    &mut self,
    id: StreamId,
    active: u32,
    acked_active: u32,
    configured_max: u32,
    acked_max: u32,
  ) -> PriorityTrackResult {
    let Self(set) = self;
    if set.contains(&id) {
      return PriorityTrackResult::AlreadyTracked;
    }
    let idle = u32::try_from(set.len()).unwrap_or(u32::MAX);
    if acked_active.saturating_add(idle).saturating_add(1) > acked_max {
      return PriorityTrackResult::OverAckedLimit;
    }
    if active.saturating_add(idle).saturating_add(1) > configured_max {
      return PriorityTrackResult::OverConfiguredLimit;
    }
    if set.try_reserve(1).is_err() {
      return PriorityTrackResult::OverConfiguredLimit;
    }
    set.insert(id);
    PriorityTrackResult::Inserted
  }

  /// Inserts an id already verified absent by the caller.
  fn insert_new(&mut self, id: StreamId) -> bool {
    let Self(set) = self;
    if set.try_reserve(1).is_err() {
      return false;
    }
    set.insert(id);
    true
  }

  /// Retires `id` and every lower stream identifier implicitly closed by
  /// opening `id` (RFC 9113 §5.1.1 / RFC 9218 §7.1).
  fn retire_up_to(&mut self, max_id: StreamId) {
    let limit = max_id.get();
    self.0.retain(|id| id.get() > limit);
  }

  /// Retires every prioritized idle stream identifier strictly greater than
  /// `max_id` (used when entering phase-2 `GOAWAY` or receiving a peer
  /// `GOAWAY`, RFC 9113 §6.8).
  fn retire_above(&mut self, max_id: StreamId) {
    let limit = max_id.get();
    self.0.retain(|id| id.get() <= limit);
  }
}

/// Bounded closed-stream classification history preserving `ResetLocalWhileOpen`,
/// `GoAwayExcluded`, and `EndStream` streams with unread bytes preferentially,
/// and recording per-initiator eviction watermarks so more than 64 closes never
/// trigger false fatal `STREAM_CLOSED` errors on racing frames permitted by
/// RFC 9113 §5.1 / §6.9 without masking idle streams of the opposite parity.
///
/// [`ClosedHistory::record`] returns the unread octets of an evicted
/// `EndStream` record, so the connection can keep owing them to its receive
/// window.
#[derive(Debug, Copy, Clone)]
struct ClosedHistory {
  entries: [Option<(StreamId, ClosedReason, u64)>; CLOSED_HISTORY_CAP],
  cursor: usize,
  evicted_client_reset_max_id: StreamId,
  evicted_server_reset_max_id: StreamId,
  evicted_client_any_close_max_id: StreamId,
  evicted_server_any_close_max_id: StreamId,
}

impl ClosedHistory {
  #[inline]
  const fn new() -> Self {
    Self {
      entries: [None; CLOSED_HISTORY_CAP],
      cursor: 0,
      evicted_client_reset_max_id: StreamId::ZERO,
      evicted_server_reset_max_id: StreamId::ZERO,
      evicted_client_any_close_max_id: StreamId::ZERO,
      evicted_server_any_close_max_id: StreamId::ZERO,
    }
  }

  /// Records that `id` closed for `reason` with `unread` octets not yet
  /// released, and returns the unread octets of an `EndStream` record that had
  /// to be evicted to make room (`0` when none).
  #[must_use]
  fn record(&mut self, id: StreamId, reason: ClosedReason, unread: u64) -> u64 {
    for entry in &mut self.entries {
      if let Some((sid, existing_reason, existing_unread)) = entry
        && *sid == id
      {
        *existing_reason = reason;
        *existing_unread = unread;
        return 0;
      }
    }
    // Prefer an empty slot, then a slot without protected racing/unread state,
    // before evicting a ResetLocalWhileOpen / GoAwayExcluded / unread EndStream
    // entry.
    let mut target = self.cursor;
    let mut found_preferred = false;
    for offset in 0..CLOSED_HISTORY_CAP {
      let sum = self.cursor.saturating_add(offset);
      let idx = if sum >= CLOSED_HISTORY_CAP {
        sum.saturating_sub(CLOSED_HISTORY_CAP)
      } else {
        sum
      };
      match self.entries.get(idx).copied().flatten() {
        None => {
          target = idx;
          break;
        }
        Some((_, r, u))
          if !matches!(
            r,
            ClosedReason::ResetLocalWhileOpen | ClosedReason::GoAwayExcluded
          ) && !(matches!(r, ClosedReason::EndStream) && u > 0) =>
        {
          if !found_preferred {
            target = idx;
            found_preferred = true;
          }
        }
        Some(_) => {}
      }
    }
    let mut evicted_unread = 0u64;
    if let Some(Some((evicted_id, evicted_reason, unread_of_evicted))) =
      self.entries.get(target).copied()
    {
      let is_client_id = evicted_id.is_client_initiated();
      let any_close_wm = if is_client_id {
        &mut self.evicted_client_any_close_max_id
      } else {
        &mut self.evicted_server_any_close_max_id
      };
      if evicted_id.get() > any_close_wm.get() {
        *any_close_wm = evicted_id;
      }
      match evicted_reason {
        ClosedReason::ResetLocalWhileOpen | ClosedReason::GoAwayExcluded => {
          let reset_wm = if is_client_id {
            &mut self.evicted_client_reset_max_id
          } else {
            &mut self.evicted_server_reset_max_id
          };
          if evicted_id.get() > reset_wm.get() {
            *reset_wm = evicted_id;
          }
        }
        ClosedReason::ResetLocalAfterRemoteEnd | ClosedReason::ResetRemote => {}
        ClosedReason::EndStream => evicted_unread = unread_of_evicted,
      }
    }
    if let Some(slot) = self.entries.get_mut(target) {
      *slot = Some((id, reason, unread));
    }
    let next = target.saturating_add(1);
    self.cursor = if next >= CLOSED_HISTORY_CAP { 0 } else { next };
    evicted_unread
  }

  fn get(&self, id: StreamId) -> Option<ClosedReason> {
    for entry in &self.entries {
      if let Some((sid, reason, _)) = entry
        && *sid == id
      {
        return Some(*reason);
      }
    }
    None
  }

  fn consume_end_stream_unread(&mut self, id: StreamId, bytes: u32) -> Option<Result<(), Error>> {
    for entry in &mut self.entries {
      if let Some((sid, reason, unread)) = entry
        && *sid == id
        && matches!(*reason, ClosedReason::EndStream)
      {
        let n = u64::from(bytes);
        if n > *unread {
          return Some(Err(Error::InvalidState(
            "released byte count exceeds stream unconsumed data",
          )));
        }
        *unread = unread.saturating_sub(n);
        return Some(Ok(()));
      }
    }
    None
  }

  /// Returns `true` when `id` may correspond to an earlier locally reset
  /// (`ResetLocalWhileOpen`) or GOAWAY-excluded (`GoAwayExcluded`) stream of
  /// the same initiator parity evicted after more than 64 closes, requiring
  /// conservative RFC 9113 §5.1 minimal processing.
  #[inline]
  const fn may_be_evicted_local_reset(&self, id: StreamId) -> bool {
    if id.is_client_initiated() {
      id.get() <= self.evicted_client_reset_max_id.get()
    } else if id.is_server_initiated() {
      id.get() <= self.evicted_server_reset_max_id.get()
    } else {
      false
    }
  }

  /// Returns `true` when `id` may correspond to any earlier opened-and-closed
  /// stream evicted from the 64-entry closed history (as opposed to an
  /// implicitly skipped stream identifier that was never opened).
  #[inline]
  const fn may_be_evicted_any_close(&self, id: StreamId) -> bool {
    if id.is_client_initiated() {
      id.get() <= self.evicted_client_any_close_max_id.get()
    } else if id.is_server_initiated() {
      id.get() <= self.evicted_server_any_close_max_id.get()
    } else {
      false
    }
  }
}

/// Tracks unacknowledged locally sent `PING` payloads exactly so
/// `begin_graceful_shutdown` never confuses an earlier `send_ping` ACK with
/// phase-1 completion and never suffers false overflow matches.
#[derive(Debug)]
struct PendingLocalPings(std::vec::Vec<[u8; PING_PAYLOAD_LEN]>);

impl PendingLocalPings {
  #[inline]
  const fn new() -> Self {
    Self(std::vec::Vec::new())
  }

  fn record_sent(&mut self, opaque: [u8; PING_PAYLOAD_LEN]) -> Result<(), Error> {
    let Self(sent) = self;
    if sent.try_reserve(1).is_err() {
      return Err(Error::WouldBlock);
    }
    sent.push(opaque);
    Ok(())
  }

  fn count_matching(&self, opaque: [u8; PING_PAYLOAD_LEN]) -> u32 {
    let mut count = 0u32;
    for &item in &self.0 {
      if item == opaque {
        count = count.saturating_add(1);
      }
    }
    count
  }

  fn acknowledge(&mut self, opaque: [u8; PING_PAYLOAD_LEN]) {
    let Self(sent) = self;
    if let Some(pos) = sent.iter().position(|&item| item == opaque) {
      let _ = sent.swap_remove(pos);
    }
  }
}

#[derive(Debug, Copy, Clone)]
struct PendingSettingsQueue {
  entries: [Option<Settings>; PENDING_SETTINGS_CAP],
  head: usize,
  len: usize,
}

impl PendingSettingsQueue {
  #[inline]
  const fn new() -> Self {
    Self {
      entries: [None; PENDING_SETTINGS_CAP],
      head: 0,
      len: 0,
    }
  }

  fn push(&mut self, settings: Settings) -> Result<(), Error> {
    if self.len >= PENDING_SETTINGS_CAP {
      return Err(Error::WouldBlock);
    }
    let sum = self.head.saturating_add(self.len);
    let idx = if sum >= PENDING_SETTINGS_CAP {
      sum.saturating_sub(PENDING_SETTINGS_CAP)
    } else {
      sum
    };
    if let Some(slot) = self.entries.get_mut(idx) {
      *slot = Some(settings);
      self.len = self.len.saturating_add(1);
    }
    Ok(())
  }

  fn pop_front(&mut self) -> Option<Settings> {
    if self.len == 0 {
      return None;
    }
    let val = self.entries.get_mut(self.head).and_then(Option::take)?;
    let next = self.head.saturating_add(1);
    self.head = if next >= PENDING_SETTINGS_CAP {
      0
    } else {
      next
    };
    self.len = self.len.saturating_sub(1);
    Some(val)
  }

  fn pop_back(&mut self) {
    if self.len == 0 {
      return;
    }
    self.len = self.len.saturating_sub(1);
    let sum = self.head.saturating_add(self.len);
    let idx = if sum >= PENDING_SETTINGS_CAP {
      sum.saturating_sub(PENDING_SETTINGS_CAP)
    } else {
      sum
    };
    if let Some(slot) = self.entries.get_mut(idx) {
      *slot = None;
    }
  }

  fn latest(&self, active: Settings) -> Settings {
    if self.len == 0 {
      return active;
    }
    let sum = self.head.saturating_add(self.len.saturating_sub(1));
    let idx = if sum >= PENDING_SETTINGS_CAP {
      sum.saturating_sub(PENDING_SETTINGS_CAP)
    } else {
      sum
    };
    self.entries.get(idx).copied().flatten().unwrap_or(active)
  }

  fn max_frame_size(&self, active: u32) -> u32 {
    let mut best = active;
    for entry in self.entries.iter().flatten() {
      if entry.max_frame_size() > best {
        best = entry.max_frame_size();
      }
    }
    best
  }

  fn any_connect_protocol_enabled(&self) -> bool {
    for entry in self.entries.iter().flatten() {
      if entry.enable_connect_protocol() {
        return true;
      }
    }
    false
  }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum ShutdownState {
  Active,
  DrainingPhase1 {
    ping_opaque: [u8; PING_PAYLOAD_LEN],
    prior_matching: u32,
  },
  DrainingPhase2 {
    last_peer_stream_id: StreamId,
  },
}

#[derive(Debug, Copy, Clone)]
struct PreparedDataSend {
  chunk_len: usize,
  chunk_end_stream: bool,
  before: StreamState,
  after: StreamState,
  initiated_by_peer: bool,
  updated: StreamEntry,
}

/// Core protocol state separated from `rx_payload` and `continuation` so
/// zero-copy frame payloads and reassembled `CONTINUATION` blocks borrow their
/// storage disjointly from `&mut Core`.
struct Core<Ro: Role> {
  _role: PhantomData<Ro>,
  limits: Limits,
  started: bool,
  preface_pos: usize,
  peer_settings_received: bool,
  closed: bool,
  fatal_error: Option<H2Error>,
  shutdown: ShutdownState,
  local_goaway_last_id: Option<StreamId>,
  peer_goaway_last_id: Option<StreamId>,
  pending_local_pings: PendingLocalPings,

  active_local_settings: Settings,
  pending_local_settings: PendingSettingsQueue,
  peer_settings: Settings,

  id_tracker: StreamIdTracker,
  concurrency: ConcurrencyTracker,
  acked_peer_max_streams: u32,
  prioritized_idle: PrioritizedIdleSet,
  streams: SlabStore<StreamEntry>,
  closed_history: ClosedHistory,

  conn_send_window: SendWindow,
  conn_recv_window: RecvWindow,
  deferred_conn_wu: bool,
  deferred_stream_wu: bool,
  forced_wu_flush: bool,

  hpack_decoder: HpackDecoder<'static>,
  hpack_encoder: HpackEncoder<'static>,
  hpack_tx_scratch: std::vec::Vec<u8>,

  tx: TxEngine,
  events: EventQueue,

  // Lifetime count of stream errors caused by bad peer frames.
  peer_stream_errors: u32,
  // Concurrency places of peer streams held by a queued reset event until
  // `poll_event` hands it out; still counted in `concurrency.peer_active()`.
  peer_held_reset_slots: u32,
  // Unread octets of `EndStream` records evicted from `closed_history`, owed
  // back to the connection window when the driver releases them.
  evicted_unread: u64,

  #[cfg(test)]
  settings_window_walks: u64,
}

/// Top-level Sans-I/O HTTP/2 connection state machine parameterized by endpoint
/// [`Role`] ([`Client`] or [`Server`]).
pub struct Connection<Ro: Role> {
  core: Core<Ro>,
  rx_header: [u8; FRAME_HEADER_LEN],
  rx_header_pos: usize,
  /// The `DATA` frame that is arriving.
  rx_data: Option<DataRx>,
  /// The header of any other frame that is arriving. Its payload is collected in
  /// `rx_payload`.
  rx_active_header: Option<FrameHeader>,
  rx_payload: RxPayloadBuf,
  rx_payload_pos: usize,
  continuation: ContinuationAssembler<'static>,
}

impl<Ro: Role> fmt::Debug for Connection<Ro> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Connection")
      .field("is_client", &Ro::IS_CLIENT)
      .field("started", &self.core.started)
      .field("peer_settings_received", &self.core.peer_settings_received)
      .field("closed", &self.core.closed)
      .field("fatal_error", &self.core.fatal_error)
      .field(
        "active_local_streams",
        &self.core.concurrency.local_active(),
      )
      .field("active_peer_streams", &self.core.concurrency.peer_active())
      .field(
        "last_local_stream_id",
        &self.core.id_tracker.last_local_id(),
      )
      .field("last_peer_stream_id", &self.core.id_tracker.last_peer_id())
      .field("conn_send_window", &self.core.conn_send_window.size())
      .field(
        "conn_recv_window_available",
        &self.core.conn_recv_window.available(),
      )
      .field(
        "continuation_in_progress",
        &self.continuation.is_in_progress(),
      )
      .finish_non_exhaustive()
  }
}

impl<Ro: Role> Connection<Ro> {
  /// Constructs an HTTP/2 connection configured with `limits`.
  pub fn new(limits: Limits) -> Self {
    let decoder = HpackDecoder::new(DEFAULT_HEADER_TABLE_SIZE)
      .with_max_header_list_size(Some(limits.max_header_list_size() as usize));
    let encoder = HpackEncoder::new(limits.encoder_table_size());
    let (block_cap, cont_cap) = limits.continuation_caps_for(Some(limits.max_header_list_size()));
    let continuation = ContinuationAssembler::new()
      .with_max_header_block_bytes(block_cap)
      .with_max_continuation_frames(cont_cap);
    Self {
      core: Core {
        _role: PhantomData,
        limits,
        started: false,
        preface_pos: if Ro::IS_CLIENT {
          CLIENT_CONNECTION_PREFACE.len()
        } else {
          0
        },
        peer_settings_received: false,
        closed: false,
        fatal_error: None,
        shutdown: ShutdownState::Active,
        local_goaway_last_id: None,
        peer_goaway_last_id: None,
        pending_local_pings: PendingLocalPings::new(),
        active_local_settings: Settings::new(),
        pending_local_settings: PendingSettingsQueue::new(),
        peer_settings: Settings::new(),
        id_tracker: StreamIdTracker::new(Ro::IS_CLIENT),
        // Enforce our configured stream limit from the first stream (with
        // REFUSED_STREAM); keep the acknowledged limit separately for RFC 9218
        // PRIORITY_UPDATE PROTOCOL_ERROR checks.
        concurrency: ConcurrencyTracker::new(limits.max_concurrent_streams(), u32::MAX),
        acked_peer_max_streams: u32::MAX,
        prioritized_idle: PrioritizedIdleSet::new(),
        streams: SlabStore::new(),
        closed_history: ClosedHistory::new(),
        conn_send_window: SendWindow::default_initial(),
        conn_recv_window: RecvWindow::default_initial(),
        deferred_conn_wu: false,
        deferred_stream_wu: false,
        forced_wu_flush: false,
        hpack_decoder: decoder,
        hpack_encoder: encoder,
        hpack_tx_scratch: std::vec::Vec::new(),
        tx: TxEngine::new(
          limits.max_outbound_frames(),
          limits.max_pending_control_frames(),
        ),
        events: EventQueue::new(),
        peer_stream_errors: 0,
        peer_held_reset_slots: 0,
        evicted_unread: 0,
        #[cfg(test)]
        settings_window_walks: 0,
      },
      rx_header: [0; FRAME_HEADER_LEN],
      rx_header_pos: 0,
      rx_data: None,
      rx_active_header: None,
      rx_payload: RxPayloadBuf(std::vec::Vec::new()),
      rx_payload_pos: 0,
      continuation,
    }
  }

  /// Starts the HTTP/2 connection handshake (RFC 9113 §3.4):
  /// - Client: queues the 24-octet `CLIENT_CONNECTION_PREFACE` followed by our
  ///   initial `SETTINGS` frame.
  /// - Server: queues our initial `SETTINGS` frame.
  ///
  /// Must be called before [`Connection::handle_bytes`] or any send method.
  pub fn start(&mut self) -> Result<(), Error> {
    self.core.start()
  }

  /// Returns `true` after [`Connection::start`] succeeded.
  #[inline]
  pub const fn is_started(&self) -> bool {
    self.core.started
  }

  /// Returns `true` after the peer's mandatory initial `SETTINGS` frame has
  /// been received and applied.
  #[inline]
  pub const fn peer_settings_received(&self) -> bool {
    self.core.peer_settings_received
  }

  /// Returns `true` when the connection has terminated due to a fatal protocol
  /// error or [`Connection::handle_eof`].
  #[inline]
  pub const fn is_closed(&self) -> bool {
    self.core.closed
  }

  /// Returns `true` once a fatal closure or graceful shutdown (local phase-2
  /// `GOAWAY` or peer `GOAWAY`) has drained every active stream and queued
  /// outbound frame.
  #[inline]
  pub fn is_shutdown_complete(&self) -> bool {
    if self.core.closed {
      return self.core.tx.is_empty();
    }
    let draining = matches!(self.core.shutdown, ShutdownState::DrainingPhase2 { .. })
      || self.core.peer_goaway_last_id.is_some();
    draining && self.core.streams.is_empty() && self.core.tx.is_empty()
  }

  /// Notifies the connection that the underlying transport reached EOF.
  ///
  /// Marks the connection closed and returns `Ok(())` on a clean frame
  /// boundary (including when already closed), or fails the connection with
  /// [`H2Error::ProtocolError`] if the transport ended mid-preface, mid-frame,
  /// or mid-`CONTINUATION` header block.
  pub fn handle_eof(&mut self) -> Result<(), Error> {
    if self.core.closed {
      return Ok(());
    }
    if !matches!(self.inbound_state(), InboundState::Boundary) {
      return self.core.fail_connection(H2Error::ProtocolError);
    }
    self.core.closed = true;
    Ok(())
  }

  /// Returns whether the input so far ended between two frames, inside a frame,
  /// or inside a header block.
  ///
  /// [`Connection::handle_eof`] fails exactly when this is not
  /// [`InboundState::Boundary`]. A closed connection reads no input, and what
  /// this says of one means nothing.
  #[inline]
  pub const fn inbound_state(&self) -> InboundState {
    if let Some(stream_id) = self.continuation.active_stream_id() {
      return InboundState::InFieldBlock(stream_id);
    }
    let in_preface = !Ro::IS_CLIENT
      && self.core.preface_pos > 0
      && self.core.preface_pos < CLIENT_CONNECTION_PREFACE.len();
    if in_preface
      || self.rx_header_pos > 0
      || self.rx_data.is_some()
      || self.rx_active_header.is_some()
    {
      InboundState::InFrame
    } else {
      InboundState::Boundary
    }
  }

  #[cfg(test)]
  pub(crate) fn heap_rx_payload_capacity(&self) -> usize {
    self.rx_payload.0.capacity()
  }

  #[cfg(test)]
  pub(crate) fn heap_continuation_capacity(&self) -> usize {
    self.continuation.buffer_capacity_for_test()
  }

  #[cfg(test)]
  pub(crate) fn heap_tx_scratch_capacity(&self) -> usize {
    self.core.hpack_tx_scratch.capacity()
  }

  /// Returns the terminal connection error code, if closed by error.
  #[inline]
  pub const fn fatal_error(&self) -> Option<H2Error> {
    self.core.fatal_error
  }

  /// Returns `true` when either endpoint has initiated `GOAWAY` shutdown.
  #[inline]
  pub const fn is_going_away(&self) -> bool {
    !matches!(self.core.shutdown, ShutdownState::Active) || self.core.peer_goaway_last_id.is_some()
  }

  /// Returns the peer's `GOAWAY` `last_stream_id`, if received.
  #[inline]
  pub const fn peer_goaway_last_stream_id(&self) -> Option<StreamId> {
    self.core.peer_goaway_last_id
  }

  /// Returns the configured [`Limits`].
  #[inline]
  pub const fn limits(&self) -> &Limits {
    &self.core.limits
  }

  /// Returns the currently acknowledged local [`Settings`].
  #[inline]
  pub const fn local_settings(&self) -> &Settings {
    &self.core.active_local_settings
  }

  /// Returns the peer's latest effective [`Settings`].
  #[inline]
  pub const fn peer_settings(&self) -> &Settings {
    &self.core.peer_settings
  }

  /// Returns `true` if the peer has advertised RFC 8441 Extended `CONNECT`
  /// (`SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`).
  #[inline]
  pub const fn peer_supports_connect_protocol(&self) -> bool {
    self.core.peer_settings_received && self.core.peer_settings.enable_connect_protocol()
  }

  /// Returns the exact signed connection-level outbound flow-control window.
  #[inline]
  pub const fn conn_send_window(&self) -> i64 {
    self.core.conn_send_window.size()
  }

  /// Returns the non-negative connection-level outbound octets currently
  /// sendable.
  #[inline]
  pub const fn conn_send_window_available(&self) -> u32 {
    self.core.conn_send_window.available()
  }

  /// Returns the signed connection-level inbound receive window currently
  /// advertised to the peer.
  #[inline]
  pub const fn conn_recv_window_available(&self) -> i64 {
    self.core.conn_recv_window.available()
  }

  /// Returns received connection-level octets not yet released via
  /// [`Connection::release_data`]. Of a `DATA` frame that is arriving, those that
  /// are out count, while the window has shrunk by all of them.
  #[inline]
  pub const fn conn_recv_window_unconsumed(&self) -> u64 {
    self.core.conn_recv_window.unconsumed()
  }

  /// Returns released connection-level octets awaiting transmission in a
  /// `WINDOW_UPDATE` frame.
  #[inline]
  pub const fn conn_recv_window_pending_update(&self) -> u64 {
    self.core.conn_recv_window.pending_update()
  }

  /// Looks up a read-only [`StreamView`] snapshot of an active stream.
  #[inline]
  pub fn stream(&self, id: StreamId) -> Option<StreamView> {
    self.core.streams.get(id).map(StreamView::from_entry)
  }

  /// Returns the count of active locally initiated streams.
  #[inline]
  pub const fn active_local_streams(&self) -> u32 {
    self.core.concurrency.local_active()
  }

  /// Returns the count of active peer-initiated streams.
  #[inline]
  pub const fn active_peer_streams(&self) -> u32 {
    self.core.concurrency.peer_active()
  }

  /// Returns the highest peer-initiated stream identifier accepted so far.
  #[inline]
  pub const fn last_peer_stream_id(&self) -> StreamId {
    self.core.id_tracker.last_peer_id()
  }

  /// Returns the highest locally initiated stream identifier committed so far.
  #[inline]
  pub const fn last_local_stream_id(&self) -> StreamId {
    self.core.id_tracker.last_local_id()
  }

  /// Returns the next vectored wire [`Transmit`] to write onto the transport,
  /// locking the offered head entry until [`Connection::consume_transmit`]
  /// finishes advancing past it.
  #[inline]
  pub fn poll_transmit(&mut self) -> Option<Transmit<'_>> {
    self.core.tx.poll_transmit()
  }

  /// Advances the currently offered transmit by `written` bytes, flushing
  /// deferred receive-window updates when transmit space frees up.
  #[inline]
  pub fn consume_transmit(&mut self, written: usize) -> Result<(), Error> {
    self.core.tx.consume_transmit(written)?;
    if self.core.has_deferred_window_updates() {
      self.core.try_flush_pending_window_updates(false);
    }
    Ok(())
  }

  /// Pops the next queued lifecycle [`Event`], if any.
  ///
  /// Taking [`Event::RstStream`] or [`Event::StreamError`] frees the reset
  /// stream's concurrency slot and returns any unread `DATA` bytes on that
  /// stream to the connection receive window; subsequent calls to
  /// [`Connection::release_data`] for that stream are no-ops.
  #[inline]
  pub fn poll_event(&mut self) -> Option<Event> {
    self.core.poll_event()
  }

  /// Flushes all pending connection and active-stream `WINDOW_UPDATE` credits
  /// (including sub-threshold released credit) into the transmit queue.
  ///
  /// While 64 of our `WINDOW_UPDATE` frames already wait, remembers the
  /// forced-flush intent and drains the remaining updates automatically as
  /// [`Connection::consume_transmit`] frees space.
  pub fn flush_window_updates(&mut self) -> Result<(), Error> {
    self.core.ensure_writable()?;
    self.core.forced_wu_flush = true;
    self.core.try_flush_pending_window_updates(true);
    Ok(())
  }

  /// Queues a `PING` frame carrying 8 octets of `opaque_data` (RFC 9113 §6.7).
  ///
  /// On [`Error::WouldBlock`] nothing was queued: send what waits, and call
  /// again.
  pub fn send_ping(&mut self, opaque_data: [u8; PING_PAYLOAD_LEN]) -> Result<(), Error> {
    self.core.send_ping(opaque_data)
  }

  /// Sends a new local `SETTINGS` frame containing the parameter changes
  /// requested in `update` (leaving unnamed parameters at their latest queued
  /// or active value) and activates the composed snapshot upon peer
  /// `SETTINGS ACK` (RFC 9113 §6.5.3).
  ///
  /// It may refuse to raise a value above that of the connection's [`Limits`].
  pub fn update_settings(&mut self, update: SettingsUpdate) -> Result<(), Error> {
    self.core.update_settings(update)
  }

  /// Begins RFC 9113 §6.8 two-phase graceful shutdown by sending
  /// `GOAWAY(MAX_STREAM_ID, NO_ERROR)` followed by `PING(ping_opaque)`.
  pub fn begin_graceful_shutdown(
    &mut self,
    ping_opaque: [u8; PING_PAYLOAD_LEN],
  ) -> Result<(), Error> {
    self.core.begin_graceful_shutdown(ping_opaque)
  }

  /// Completes RFC 9113 §6.8 phase 2 graceful shutdown immediately by sending
  /// `GOAWAY(last_peer_stream_id, NO_ERROR)`.
  pub fn finish_graceful_shutdown(&mut self) -> Result<(), Error> {
    self.core.finish_graceful_shutdown()
  }

  /// Immediately sends `GOAWAY(last_peer_stream_id, code, debug_data)`.
  ///
  /// On [`Error::WouldBlock`] nothing was queued: send what waits, and call
  /// again.
  pub fn go_away(&mut self, code: H2Error, debug_data: &[u8]) -> Result<(), Error> {
    self.core.go_away(code, debug_data)
  }

  /// Explicitly grants `increment` additional bytes to the connection-level
  /// receive window and queues a connection `WINDOW_UPDATE` atomically.
  ///
  /// Returns [`Error::WouldBlock`] without changing the window while 64 of our
  /// `WINDOW_UPDATE` frames already wait; retry after
  /// [`Connection::consume_transmit`].
  pub fn grant_connection_window(&mut self, increment: u32) -> Result<(), Error> {
    self.core.grant_connection_window(increment)
  }

  /// Raises the receive window of one stream by `increment` octets with a
  /// `WINDOW_UPDATE` frame of its own, as [`Connection::grant_connection_window`]
  /// does for the connection.
  ///
  /// The frame goes out ahead of what waits, but behind the `HEADERS` of a request
  /// of ours that opens the stream. Returns [`Error::Closed`] for a stream that is
  /// closed, [`Error::InvalidState`] for one that the peer has ended or that is not
  /// open yet, and for an `increment` of `0` or one that takes the window past
  /// `2^31 - 1`, and [`Error::WouldBlock`] while 64 of our `WINDOW_UPDATE` frames
  /// already wait. An error changes nothing.
  pub fn grant_stream_window(&mut self, stream_id: StreamId, increment: u32) -> Result<(), Error> {
    self.core.grant_stream_window(stream_id, increment)
  }

  /// Releases `bytes` of application-consumed `DATA` for `stream_id` and
  /// queues connection and/or stream `WINDOW_UPDATE` frames once pending
  /// released credit reaches [`Limits::connection_update_threshold`] or
  /// [`Limits::stream_update_threshold`] without ever dropping credit if transmit
  /// space is temporarily full.
  ///
  /// For a stream ended by reset, unread bytes are returned to the connection
  /// window automatically (immediately on [`Connection::reset_stream`], or when
  /// [`Connection::poll_event`] hands out [`Event::RstStream`] or
  /// [`Event::StreamError`]), and subsequent `release_data` calls for that
  /// stream are no-ops.
  pub fn release_data(&mut self, stream_id: StreamId, bytes: u32) -> Result<(), Error> {
    self.core.take_back_data(stream_id, bytes, true)
  }

  /// Gives `bytes` of a body that nobody will read back to the connection's
  /// receive window, and nothing to the stream's.
  ///
  /// The twin of [`Connection::release_data`], with its cases and its errors. The
  /// other streams get the whole connection window back, and a peer that goes on
  /// sending what nobody reads runs into the stream's window and stops. Credit
  /// that was released for the stream before is not touched.
  pub fn discard_data(&mut self, stream_id: StreamId, bytes: u32) -> Result<(), Error> {
    self.core.take_back_data(stream_id, bytes, false)
  }

  /// Resets an active stream with `RST_STREAM(stream_id, code)` (RFC 9113 §6.4),
  /// suppressing any unsent queued `DATA` frames for `stream_id` and refunding
  /// their unused connection send-window credit while keeping any unsent
  /// opening `HEADERS` frame ahead of `RST_STREAM`.
  ///
  /// On [`Error::WouldBlock`] the stream is as it was: send what waits, and call
  /// again.
  pub fn reset_stream(&mut self, stream_id: StreamId, code: H2Error) -> Result<(), Error> {
    self.core.reset_stream(stream_id, code)
  }

  /// Sends trailing `HEADERS` (`END_STREAM = true`) on an active stream.
  pub fn send_trailers<H: Headers>(
    &mut self,
    stream_id: StreamId,
    trailers: &H,
  ) -> Result<(), Error> {
    self.core.send_trailers(stream_id, trailers)
  }

  /// Sends up to `data.len()` bytes of `DATA` on `stream_id`, clamping to
  /// `min(peer_max_frame_size, conn_send_window, stream_send_window)` and
  /// setting `END_STREAM` only if the entire slice was sent.
  ///
  /// Returns [`Error::FlowControlBlocked`] when no send window is available
  /// (retry after [`Event::WindowUpdate`] or [`Event::PeerSettings`] increases
  /// send credit) and [`Error::Closed`] if `stream_id` was closed or reset.
  pub fn send_data(
    &mut self,
    stream_id: StreamId,
    data: &[u8],
    end_stream: bool,
  ) -> Result<usize, Error> {
    self.core.send_data(stream_id, data, end_stream)
  }

  /// Begins a `DATA` frame whose payload the caller sends itself, and returns
  /// its header.
  ///
  /// The frame takes as many of `len` octets as the peer's largest frame and both
  /// send windows allow, and `END_STREAM` is set only if it takes all of them. The
  /// credit is taken and the stream moves on, as [`Connection::send_data`] has it.
  ///
  /// **The caller owes the transport the header and [`DataStart::len`] octets of
  /// payload, and nothing may come between them.** [`Connection::poll_transmit`]
  /// has nothing to offer when this returns, and whatever is queued later goes out
  /// behind the payload. A [`Connection::reset_stream`] that follows does not take
  /// the frame back: the caller still sends all of it. Neither does
  /// [`Connection::is_shutdown_complete`] know of octets that are still owed.
  ///
  /// Have the octets in hand before the call. If they cannot be sent after it,
  /// close the transport: nothing else brings the two ends back in step.
  ///
  /// Returns [`Error::WouldBlock`] while anything waits for transmission: send
  /// that, and call again. A `len` of `0` without `end_stream` is
  /// [`Error::InvalidState`], because there is no such frame to begin. The other
  /// errors are those of [`Connection::send_data`]. An error changes nothing.
  pub fn start_data(
    &mut self,
    stream_id: StreamId,
    len: usize,
    end_stream: bool,
  ) -> Result<DataStart, Error> {
    self.core.start_data(stream_id, len, end_stream)
  }

  /// Zero-copy vectored twin of [`Connection::send_data`], sending a slice
  /// selected by `range` out of `buf` without copying payload bytes.
  ///
  /// Returns the number of payload bytes queued (`<= range` length, clamped to
  /// `min(peer_max_frame_size, conn_send_window, stream_send_window)`) and sets
  /// `END_STREAM` only if the entire selected range was sent.
  pub fn send_data_buf<R: RangeBounds<usize>>(
    &mut self,
    stream_id: StreamId,
    buf: DataBuf,
    range: R,
    end_stream: bool,
  ) -> Result<usize, Error> {
    self.core.send_data_buf(stream_id, buf, range, end_stream)
  }

  /// Feeds inbound transport bytes into the HTTP/2 connection state machine and
  /// returns how many it took.
  ///
  /// **It may take less than it was given, even nothing.** Then take the events
  /// with [`Connection::poll_event`], and call again with the rest: what was not
  /// taken has had no effect, and the connection does not keep it.
  ///
  /// Bodies are not collected: each [`InboundItem::Data`] is a place in `input`.
  /// Between two pieces of a frame the driver can release, discard and send as
  /// always. After a [`Connection::reset_stream`] the rest of the frame is passed
  /// over.
  ///
  /// Requires [`Connection::start`] to have been called first so outbound
  /// control responses can never precede the local connection preface.
  pub fn handle_bytes<F>(&mut self, input: &[u8], mut on_item: F) -> Result<usize, Error>
  where
    F: FnMut(InboundItem<'_>),
  {
    if self.core.closed {
      return Err(Error::Closed);
    }
    if !self.core.started {
      return Err(Error::InvalidState(
        "call start() before feeding inbound bytes",
      ));
    }
    let mut offset = 0usize;

    // 1. Server validates the 24-octet client connection preface (RFC 9113 §3.4).
    if !Ro::IS_CLIENT && self.core.preface_pos < CLIENT_CONNECTION_PREFACE.len() {
      let remaining = input.get(offset..).unwrap_or(&[]);
      let need = CLIENT_CONNECTION_PREFACE
        .len()
        .saturating_sub(self.core.preface_pos);
      let take = remaining.len().min(need);
      let actual = remaining.get(..take).unwrap_or(&[]);
      let expected = CLIENT_CONNECTION_PREFACE
        .get(self.core.preface_pos..self.core.preface_pos.saturating_add(take))
        .unwrap_or(&[]);
      if actual != expected {
        return self.core.fail_connection(H2Error::ProtocolError);
      }
      self.core.preface_pos = self.core.preface_pos.saturating_add(take);
      offset = offset.saturating_add(take);
      if self.core.preface_pos < CLIENT_CONNECTION_PREFACE.len() {
        return Ok(offset);
      }
    }

    // 2. Incrementally parse and dispatch frames.
    while offset < input.len() {
      if self.core.closed {
        return Err(Error::Closed);
      }

      // 2a. Collect 9-octet frame header.
      if self.rx_data.is_none() && self.rx_active_header.is_none() {
        let remaining = input.get(offset..).unwrap_or(&[]);
        if self.rx_header_pos == 0 && remaining.len() >= FRAME_HEADER_LEN {
          let hdr_slice = remaining.get(..FRAME_HEADER_LEN).unwrap_or(&[]);
          let header = match decode_header(hdr_slice) {
            Ok(h) => h,
            Err(fe) => {
              return self
                .core
                .fail_connection(fe.to_h2().unwrap_or(H2Error::ProtocolError));
            }
          };
          offset = offset.saturating_add(FRAME_HEADER_LEN);
          self.begin_frame(header)?;
        } else {
          let need = FRAME_HEADER_LEN.saturating_sub(self.rx_header_pos);
          let take = remaining.len().min(need);
          if take < need {
            if let Some(dst) = self
              .rx_header
              .get_mut(self.rx_header_pos..self.rx_header_pos.saturating_add(take))
              && let Some(src) = remaining.get(..take)
            {
              dst.copy_from_slice(src);
            }
            self.rx_header_pos = self.rx_header_pos.saturating_add(take);
            offset = offset.saturating_add(take);
            break;
          }
          if let Some(dst) = self.rx_header.get_mut(self.rx_header_pos..FRAME_HEADER_LEN)
            && let Some(src) = remaining.get(..need)
          {
            dst.copy_from_slice(src);
          }
          let header = match decode_header(&self.rx_header) {
            Ok(h) => h,
            Err(fe) => {
              return self
                .core
                .fail_connection(fe.to_h2().unwrap_or(H2Error::ProtocolError));
            }
          };
          self.rx_header_pos = 0;
          offset = offset.saturating_add(need);
          self.begin_frame(header)?;
        }
      }

      // 2b. `DATA` goes out as it arrives.
      if let Some(data) = &mut self.rx_data {
        let remaining = input.get(offset..).unwrap_or(&[]);
        let taken = self
          .core
          .handle_data(data, remaining, offset, &mut on_item)?;
        offset = offset.saturating_add(taken);
        if data.has_ended() {
          self.rx_data = None;
        }
        continue;
      }

      // 2c. Any other frame is dispatched as a whole, out of `input` when all of
      // it is there, and out of `rx_payload` when it was split across reads.
      let Some(header) = self.rx_active_header else {
        break;
      };
      let payload_len = match usize::try_from(header.length()) {
        Ok(n) => n,
        Err(_) => return self.core.fail_connection(H2Error::FrameSizeError),
      };
      let remaining = input.get(offset..).unwrap_or(&[]);
      if self.rx_payload_pos == 0 && remaining.len() >= payload_len {
        let payload = remaining.get(..payload_len).unwrap_or(&[]);
        offset = offset.saturating_add(payload_len);
        self.rx_active_header = None;
        dispatch_payload(
          &mut self.core,
          &mut self.continuation,
          header,
          payload,
          &mut on_item,
        )?;
      } else {
        let need = payload_len.saturating_sub(self.rx_payload_pos);
        let take = remaining.len().min(need);
        if take > 0 {
          let chunk = remaining.get(..take).unwrap_or(&[]);
          if self
            .rx_payload
            .write_slice(self.rx_payload_pos, chunk, payload_len)
            .is_err()
          {
            return self.core.fail_connection(H2Error::InternalError);
          }
          self.rx_payload_pos = self.rx_payload_pos.saturating_add(take);
          offset = offset.saturating_add(take);
        }
        if self.rx_payload_pos < payload_len {
          break;
        }
        self.rx_active_header = None;
        self.rx_payload_pos = 0;
        let res = dispatch_payload(
          &mut self.core,
          &mut self.continuation,
          header,
          self.rx_payload.prefix(payload_len),
          &mut on_item,
        );
        self.rx_payload.clear();
        res?;
      }
    }

    Ok(offset)
  }

  /// Checks the header of a frame, and turns to what follows it.
  fn begin_frame(&mut self, header: FrameHeader) -> Result<(), Error> {
    self.validate_incoming_header(header)?;
    if header.frame_type().is_data() {
      self.rx_data = Some(self.core.begin_data(header)?);
    } else {
      self.rx_active_header = Some(header);
      self.rx_payload_pos = 0;
    }
    Ok(())
  }

  fn validate_incoming_header(&mut self, header: FrameHeader) -> Result<(), Error> {
    if !self.core.peer_settings_received
      && (!header.frame_type().is_settings()
        || !header.stream_id().is_zero()
        || header.flags().contains(Flags::ACK))
    {
      return self.core.fail_connection(H2Error::ProtocolError);
    }
    if header.length() > self.core.effective_max_recv_frame_size() {
      return self.core.fail_connection(H2Error::FrameSizeError);
    }
    if let Some(active_sid) = self.continuation.active_stream_id()
      && (!header.frame_type().is_continuation() || header.stream_id() != active_sid)
    {
      return self.core.fail_connection(H2Error::ProtocolError);
    }
    Ok(())
  }
}

impl Connection<Client> {
  /// Opens a new odd client request stream and queues its validated `HEADERS`
  /// (plus any `CONTINUATION` splits) atomically.
  ///
  /// Returns [`Error::MaxConcurrentStreams`] at the peer's limit, or at a limit of
  /// our own, and [`Error::WouldBlock`] while the queue has no room for the head.
  /// Neither changes anything: call again once a stream has ended, or once what
  /// waits is sent.
  pub fn send_request<H: Headers>(
    &mut self,
    headers: &H,
    end_stream: bool,
  ) -> Result<StreamId, Error> {
    self.core.send_request(headers, end_stream)
  }

  /// Sends an RFC 9218 §7.1 `PRIORITY_UPDATE` frame (`0x10`) for an open or
  /// idle client request stream (`stream_id` must be odd and non-zero).
  ///
  /// Returns [`Error::Closed`] for already-closed streams and
  /// [`Error::InvalidState`] after peer `SETTINGS` have been received without
  /// `SETTINGS_NO_RFC7540_PRIORITIES = 1` (RFC 9218 §2.1.1). On
  /// [`Error::WouldBlock`] nothing was queued: send what waits, and call again.
  pub fn send_priority_update(
    &mut self,
    stream_id: StreamId,
    priority: Priority,
  ) -> Result<(), Error> {
    self.core.send_priority_update(stream_id, priority)
  }
}

impl Connection<Server> {
  /// Sends an interim (`1xx`) or final (`2xx..=5xx`) response `HEADERS` block
  /// (plus any `CONTINUATION` splits) on an open client request stream.
  pub fn send_response<H: Headers>(
    &mut self,
    stream_id: StreamId,
    headers: &H,
    end_stream: bool,
  ) -> Result<(), Error> {
    self.core.send_response(stream_id, headers, end_stream)
  }
}

/// Decodes and dispatches one complete frame payload with `core` and
/// `continuation` borrowed disjointly from `payload`.
fn dispatch_payload<Ro: Role, F>(
  core: &mut Core<Ro>,
  continuation: &mut ContinuationAssembler<'_>,
  header: FrameHeader,
  payload: &[u8],
  on_item: &mut F,
) -> Result<(), Error>
where
  F: FnMut(InboundItem<'_>),
{
  let raw = match decode_payload(header, payload) {
    Ok(frame) => frame,
    Err(fe) => return core.handle_frame_decode_error(header, fe),
  };
  match raw {
    RawFrame::Settings(sf) => {
      let is_ack = sf.is_ack();
      core.handle_settings(sf)?;
      if is_ack {
        let (max_block, max_cont) = core
          .limits
          .continuation_caps_for(core.active_local_settings.max_header_list_size());
        continuation.set_max_header_block_bytes(max_block);
        continuation.set_max_continuation_frames(max_cont);
      }
      Ok(())
    }
    RawFrame::Ping(pf) => core.handle_ping(pf),
    RawFrame::RstStream(rf) => core.handle_rst_stream(rf),
    RawFrame::WindowUpdate(wu) => core.handle_window_update(wu.stream_id(), wu.increment()),
    RawFrame::Priority(_) => core.handle_priority_valid(),
    RawFrame::PriorityUpdate(pu) => {
      let prio = Priority::parse(pu.priority_field_value()).ok();
      core.handle_priority_update(pu.prioritized_element_id(), prio)
    }
    RawFrame::Unknown(_) => core.handle_unknown_frame(),
    RawFrame::GoAway(ga) => core.handle_goaway(ga, on_item),
    // `handle_bytes` gives out `DATA` as it arrives, and never sends it here.
    RawFrame::Data(_) => core.fail_connection(H2Error::InternalError),
    RawFrame::Headers(_) | RawFrame::PushPromise(_) | RawFrame::Continuation(_) => {
      let res = match continuation.push_frame(&raw) {
        Ok(AssemblyOutput::Complete(block)) => core.handle_assembled_block(block, on_item),
        Ok(AssemblyOutput::InProgress | AssemblyOutput::NotHeaderFrame) => return Ok(()),
        Err(ce) => core.fail_connection(ce.to_h2()),
      };
      continuation.shrink_idle_buffer();
      res
    }
  }
}

impl<Ro: Role> Core<Ro> {
  fn start(&mut self) -> Result<(), Error> {
    if self.closed {
      return Err(Error::Closed);
    }
    if self.started {
      return Err(Error::InvalidState("connection already started"));
    }
    let initial = self.limits.to_settings(Ro::IS_CLIENT);
    let mut settings_buf = [0u8; FRAME_HEADER_LEN + 64];
    let settings_len = encode_settings(&initial, &mut settings_buf)
      .map_err(|_| Error::InvalidState("initial SETTINGS encoding failed"))?;
    let settings_slice = settings_buf
      .get(..settings_len)
      .ok_or(Error::InvalidState("initial SETTINGS slice out of bounds"))?;

    let target_conn_win = self
      .limits
      .connection_window_size()
      .unwrap_or(DEFAULT_CONNECTION_WINDOW_SIZE);
    let delta = target_conn_win.saturating_sub(DEFAULT_INITIAL_WINDOW_SIZE);
    let mut wu_buf = [0u8; FRAME_HEADER_LEN + 4];
    let mut wu_len = 0usize;
    let mut conn_win_copy = self.conn_recv_window;
    if delta > 0 {
      let granted = conn_win_copy
        .grant(delta)
        .map_err(|_| Error::InvalidState("invalid initial connection window size"))?;
      wu_len = encode_window_update(StreamId::ZERO, granted, &mut wu_buf)
        .map_err(|_| Error::InvalidState("initial WINDOW_UPDATE encoding failed"))?;
    }
    let wu_slice = wu_buf.get(..wu_len).ok_or(Error::InvalidState(
      "initial WINDOW_UPDATE slice out of bounds",
    ))?;

    if Ro::IS_CLIENT {
      let mut preface_and_settings = [0u8; 24 + FRAME_HEADER_LEN + 64];
      let total = CLIENT_CONNECTION_PREFACE.len().saturating_add(settings_len);
      if let Some((pre, rest)) =
        preface_and_settings.split_at_mut_checked(CLIENT_CONNECTION_PREFACE.len())
        && let Some((set_dst, _)) = rest.split_at_mut_checked(settings_len)
      {
        pre.copy_from_slice(CLIENT_CONNECTION_PREFACE);
        set_dst.copy_from_slice(settings_slice);
      }
      let out = preface_and_settings
        .get(..total)
        .ok_or(Error::InvalidState("preface slice out of bounds"))?;
      self.tx.queue_start(out, wu_slice)?;
    } else {
      self.tx.queue_start(settings_slice, wu_slice)?;
    }
    self.conn_recv_window = conn_win_copy;
    self.pending_local_settings.push(initial)?;
    self.started = true;
    Ok(())
  }

  #[inline]
  fn ensure_writable(&self) -> Result<(), Error> {
    if self.closed {
      return Err(Error::Closed);
    }
    if !self.started {
      return Err(Error::InvalidState("call start() before sending frames"));
    }
    Ok(())
  }

  #[inline]
  fn effective_max_recv_frame_size(&self) -> u32 {
    self
      .pending_local_settings
      .max_frame_size(self.active_local_settings.max_frame_size())
  }

  fn send_ping(&mut self, opaque_data: [u8; PING_PAYLOAD_LEN]) -> Result<(), Error> {
    self.ensure_writable()?;
    let mut buf = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
    let n = encode_ping(&opaque_data, false, &mut buf)
      .map_err(|_| Error::InvalidState("PING encoding failed"))?;
    let slice = buf
      .get(..n)
      .ok_or(Error::InvalidState("PING slice out of bounds"))?;
    self.tx.queue_control_local(slice)?;
    let _ = self.pending_local_pings.record_sent(opaque_data);
    Ok(())
  }

  fn update_settings(&mut self, update: SettingsUpdate) -> Result<(), Error> {
    self.ensure_writable()?;
    let prev = self
      .pending_local_settings
      .latest(self.active_local_settings);
    let desired = update.apply_to(prev);
    let already_connect = self.active_local_settings.enable_connect_protocol()
      || self.pending_local_settings.any_connect_protocol_enabled();
    if already_connect && !desired.enable_connect_protocol() {
      return Err(Error::InvalidState(
        "cannot disable SETTINGS_ENABLE_CONNECT_PROTOCOL once enabled",
      ));
    }
    if !Ro::IS_CLIENT && !prev.enable_push() && desired.enable_push() {
      return Err(Error::InvalidState(
        "server cannot advertise SETTINGS_ENABLE_PUSH=1",
      ));
    }

    // Emit explicit wire delta parameters against `prev` and derive the exact
    // effective snapshot by applying only the emitted parameters onto `prev`.
    let mut params = [Setting::new(0, 0); 7];
    let mut count = 0usize;
    let mut push_param = |id: u16, value: u32| {
      if let Some(slot) = params.get_mut(count) {
        *slot = Setting::new(id, value);
        count = count.saturating_add(1);
      }
    };

    if desired.header_table_size() != prev.header_table_size() {
      push_param(SETTING_HEADER_TABLE_SIZE, desired.header_table_size());
    }
    if desired.enable_push() != prev.enable_push() {
      push_param(SETTING_ENABLE_PUSH, u32::from(desired.enable_push()));
    }
    if desired.max_concurrent_streams() != prev.max_concurrent_streams() {
      let wire_val = desired.max_concurrent_streams().unwrap_or(u32::MAX);
      push_param(SETTING_MAX_CONCURRENT_STREAMS, wire_val);
    }
    if desired.initial_window_size() != prev.initial_window_size() {
      push_param(SETTING_INITIAL_WINDOW_SIZE, desired.initial_window_size());
    }
    if desired.max_frame_size() != prev.max_frame_size() {
      push_param(SETTING_MAX_FRAME_SIZE, desired.max_frame_size());
    }
    if desired.max_header_list_size() != prev.max_header_list_size() {
      let wire_val = desired.max_header_list_size().unwrap_or(u32::MAX);
      push_param(SETTING_MAX_HEADER_LIST_SIZE, wire_val);
    }
    if desired.enable_connect_protocol() != prev.enable_connect_protocol() {
      push_param(
        SETTING_ENABLE_CONNECT_PROTOCOL,
        u32::from(desired.enable_connect_protocol()),
      );
    }

    let emitted = params.get(..count).unwrap_or(&[]);
    let mut effective_next = prev;
    for &p in emitted {
      effective_next
        .apply_setting(p)
        .map_err(|_| Error::InvalidState("invalid SETTINGS parameter"))?;
    }

    let mut buf = [0u8; FRAME_HEADER_LEN + 64];
    let n = encode_settings_params(emitted, &mut buf)
      .map_err(|_| Error::InvalidState("SETTINGS encoding failed"))?;
    let slice = buf
      .get(..n)
      .ok_or(Error::InvalidState("SETTINGS slice out of bounds"))?;
    self.pending_local_settings.push(effective_next)?;
    if let Err(err) = self.tx.queue_control_local(slice) {
      self.pending_local_settings.pop_back();
      return Err(err);
    }
    Ok(())
  }

  #[inline]
  fn next_local_goaway_last_id(&self) -> StreamId {
    let cur = self.id_tracker.last_peer_id();
    match self.local_goaway_last_id {
      Some(prev) if prev.get() < cur.get() => prev,
      _ => cur,
    }
  }

  fn begin_graceful_shutdown(&mut self, ping_opaque: [u8; PING_PAYLOAD_LEN]) -> Result<(), Error> {
    self.ensure_writable()?;
    if !matches!(self.shutdown, ShutdownState::Active) {
      return Err(Error::InvalidState("shutdown already in progress"));
    }
    let phase1_last_id = match self.local_goaway_last_id {
      Some(prev) => prev,
      None => StreamId::from_wire(MAX_STREAM_ID),
    };
    let mut goaway = [0u8; FRAME_HEADER_LEN + 8];
    let g_len = encode_goaway(phase1_last_id, H2Error::NoError, &[], &mut goaway)
      .map_err(|_| Error::InvalidState("GOAWAY encoding failed"))?;
    let mut ping = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
    let p_len = encode_ping(&ping_opaque, false, &mut ping)
      .map_err(|_| Error::InvalidState("PING encoding failed"))?;
    let g_src = goaway
      .get(..g_len)
      .ok_or(Error::InvalidState("GOAWAY slice out of bounds"))?;
    let p_src = ping
      .get(..p_len)
      .ok_or(Error::InvalidState("PING slice out of bounds"))?;
    let prior_matching = self.pending_local_pings.count_matching(ping_opaque);
    self.tx.queue_shutdown_phase1(g_src, p_src)?;
    self.local_goaway_last_id = Some(phase1_last_id);
    self.shutdown = ShutdownState::DrainingPhase1 {
      ping_opaque,
      prior_matching,
    };
    Ok(())
  }

  fn finish_graceful_shutdown(&mut self) -> Result<(), Error> {
    self.ensure_writable()?;
    let last_id = self.next_local_goaway_last_id();
    let mut buf = [0u8; FRAME_HEADER_LEN + 8];
    let n = encode_goaway(last_id, H2Error::NoError, &[], &mut buf)
      .map_err(|_| Error::InvalidState("GOAWAY encoding failed"))?;
    let slice = buf
      .get(..n)
      .ok_or(Error::InvalidState("GOAWAY slice out of bounds"))?;
    self.tx.queue_control_local(slice)?;
    self.local_goaway_last_id = Some(last_id);
    self.shutdown = ShutdownState::DrainingPhase2 {
      last_peer_stream_id: last_id,
    };
    if !Ro::IS_CLIENT {
      self.prioritized_idle.retire_above(last_id);
    }
    Ok(())
  }

  fn go_away(&mut self, code: H2Error, debug_data: &[u8]) -> Result<(), Error> {
    self.ensure_writable()?;
    let last_id = self.next_local_goaway_last_id();
    let max_debug = usize::try_from(self.peer_settings.max_frame_size())
      .unwrap_or(16_384)
      .saturating_sub(8);
    if debug_data.len() > max_debug {
      return Err(Error::InvalidState(
        "GOAWAY debug data exceeds peer max_frame_size",
      ));
    }
    let payload_len = 8usize
      .checked_add(debug_data.len())
      .ok_or(Error::InvalidState("GOAWAY payload length overflow"))?;
    let payload_u32 =
      u32::try_from(payload_len).map_err(|_| Error::InvalidState("GOAWAY payload too large"))?;
    let hdr = FrameHeader::new(payload_u32, FrameType::GoAway, Flags::EMPTY, StreamId::ZERO)
      .map_err(|_| Error::InvalidState("invalid GOAWAY header"))?;
    let mut header_and_fixed = [0u8; FRAME_HEADER_LEN + 8];
    let _ = encode_header(hdr, &mut header_and_fixed)
      .map_err(|_| Error::InvalidState("GOAWAY header encode failed"))?;
    if let Some(fixed) = header_and_fixed.get_mut(FRAME_HEADER_LEN..FRAME_HEADER_LEN + 8) {
      let [s0, s1, s2, s3] = last_id.get().to_be_bytes();
      let [e0, e1, e2, e3] = code.code().to_be_bytes();
      fixed.copy_from_slice(&[s0, s1, s2, s3, e0, e1, e2, e3]);
    }
    self
      .tx
      .queue_control_local_pair(&header_and_fixed, debug_data)?;
    self.local_goaway_last_id = Some(last_id);
    self.shutdown = ShutdownState::DrainingPhase2 {
      last_peer_stream_id: last_id,
    };
    if !Ro::IS_CLIENT {
      self.prioritized_idle.retire_above(last_id);
    }
    Ok(())
  }

  fn grant_connection_window(&mut self, increment: u32) -> Result<(), Error> {
    self.ensure_writable()?;
    if !self.tx.can_enqueue_window_update() {
      return Err(Error::WouldBlock);
    }
    // Dry-run grant on a copy and enqueue WINDOW_UPDATE before committing so
    // an enqueue failure can never mutate `conn_recv_window`.
    let mut copy = self.conn_recv_window;
    let granted = copy
      .grant(increment)
      .map_err(|_| Error::InvalidState("invalid connection window grant"))?;
    self.queue_window_update_local(StreamId::ZERO, granted)?;
    self.conn_recv_window = copy;
    Ok(())
  }

  fn grant_stream_window(&mut self, stream_id: StreamId, increment: u32) -> Result<(), Error> {
    self.ensure_writable()?;
    let Some(entry) = self.streams.get(stream_id) else {
      return Err(self.missing_stream_error(
        stream_id,
        "cannot raise the window of an unknown or idle stream",
      ));
    };
    if !entry.state().can_recv_data() {
      return Err(Error::InvalidState(
        "cannot raise the window of a stream that the peer has ended",
      ));
    }
    if !self.tx.can_enqueue_window_update() {
      return Err(Error::WouldBlock);
    }
    // As in `grant_connection_window`: a copy first, so that a frame that cannot
    // be queued leaves the window as it is.
    let mut copy = *entry.recv_window();
    let granted = copy
      .grant(increment)
      .map_err(|_| Error::InvalidState("invalid stream window grant"))?;
    self.queue_window_update_local(stream_id, granted)?;
    if let Some(entry) = self.streams.get_mut(stream_id) {
      *entry.recv_window_mut() = copy;
    }
    Ok(())
  }

  #[inline]
  const fn has_deferred_window_updates(&self) -> bool {
    self.deferred_conn_wu || self.deferred_stream_wu || self.forced_wu_flush
  }

  fn poll_event(&mut self) -> Option<Event> {
    let queued = self.events.pop_queued()?;
    if let Some(rel) = queued.reset_release {
      if rel.holds_concurrency_slot {
        self.concurrency.release_slot(rel.initiated_by_peer);
        if rel.initiated_by_peer {
          self.peer_held_reset_slots = self.peer_held_reset_slots.saturating_sub(1);
        }
      }
      if rel.unread_bytes > 0 {
        let _ = self.conn_recv_window.release_u64(rel.unread_bytes);
        self.try_flush_conn_window_update(false);
      }
    }
    Some(queued.event)
  }

  /// Returns `true` when the closed history records `stream_id` as ended by a
  /// reset or excluded by `GOAWAY`; its unread octets were returned to the
  /// connection window when it closed (or when its event was taken).
  fn was_stream_reset(&self, stream_id: StreamId) -> bool {
    matches!(
      self.closed_history.get(stream_id),
      Some(
        ClosedReason::ResetRemote
          | ClosedReason::ResetLocalWhileOpen
          | ClosedReason::ResetLocalAfterRemoteEnd
          | ClosedReason::GoAwayExcluded
      )
    )
  }

  /// Takes back `bytes` of `DATA` that the driver is done with. The connection's
  /// window always gets them, and the stream's only with `credit_stream`.
  fn take_back_data(
    &mut self,
    stream_id: StreamId,
    bytes: u32,
    credit_stream: bool,
  ) -> Result<(), Error> {
    if self.closed {
      return Err(Error::Closed);
    }
    if bytes == 0 {
      return Ok(());
    }
    if let Some(entry) = self.streams.get(stream_id) {
      if u64::from(bytes) > entry.recv_window().unconsumed() {
        return Err(Error::InvalidState(
          "released byte count exceeds stream unconsumed data",
        ));
      }
      self.conn_recv_window.release(bytes).map_err(|_| {
        Error::InvalidState("released byte count exceeds connection unconsumed data")
      })?;
      if let Some(entry) = self.streams.get_mut(stream_id) {
        let window = entry.recv_window_mut();
        let _ = if credit_stream {
          window.release(bytes)
        } else {
          window.discard(bytes)
        };
      }
      self.try_flush_conn_window_update(false);
      if credit_stream {
        self.try_flush_stream_window_update(stream_id, false);
      }
      return Ok(());
    }
    if let Some(taken) = self.events.release_pending_reset_bytes(stream_id, bytes) {
      if taken > 0 {
        let _ = self.conn_recv_window.release_u64(taken);
        self.try_flush_conn_window_update(false);
      }
      return Ok(());
    }
    if self.was_stream_reset(stream_id) {
      return Ok(());
    }
    if let Some(res) = self
      .closed_history
      .consume_end_stream_unread(stream_id, bytes)
    {
      res?;
      self.conn_recv_window.release(bytes).map_err(|_| {
        Error::InvalidState("released byte count exceeds connection unconsumed data")
      })?;
      self.try_flush_conn_window_update(false);
      return Ok(());
    }
    if !self.id_tracker.classify_absent(stream_id).is_closed() {
      return Err(Error::InvalidState(
        "released byte count for unknown or idle stream",
      ));
    }
    // A closed stream the history no longer knows: its unread octets, if any,
    // were added to `evicted_unread` when its `EndStream` record was evicted.
    let give = u64::from(bytes).min(self.evicted_unread);
    if give > 0 {
      self.evicted_unread = self.evicted_unread.saturating_sub(give);
      let _ = self.conn_recv_window.release_u64(give);
      self.try_flush_conn_window_update(false);
    }
    Ok(())
  }

  fn try_flush_pending_window_updates(&mut self, force_all: bool) {
    if self.closed || !self.started {
      return;
    }
    let force = force_all || self.forced_wu_flush;
    if force || self.deferred_conn_wu {
      self.try_flush_conn_window_update(force);
    }
    if force || self.deferred_stream_wu {
      let configured = self.limits.stream_update_threshold();
      let tx = &mut self.tx;
      let mut still_deferred = false;
      for (sid, entry) in self.streams.iter_mut() {
        if !entry.state().can_recv_data() {
          continue;
        }
        let win = entry.recv_window();
        let threshold = effective_window_threshold(win, configured, force);
        if win.pending_update() < u64::from(threshold) {
          continue;
        }
        if !tx.can_enqueue_window_update() {
          still_deferred = true;
          break;
        }
        let mut win_copy = *win;
        if let Some(inc) = win_copy.take_window_update(threshold) {
          let mut buf = [0u8; FRAME_HEADER_LEN + 4];
          if let Ok(n) = encode_window_update(sid, inc, &mut buf)
            && let Some(slice) = buf.get(..n)
            && tx.queue_window_update(sid, slice).is_ok()
          {
            *entry.recv_window_mut() = win_copy;
            if entry.recv_window().pending_update() > 0 {
              still_deferred = true;
            }
          } else {
            still_deferred = true;
            break;
          }
        }
      }
      self.deferred_stream_wu = still_deferred;
    }
    if !self.deferred_conn_wu && !self.deferred_stream_wu {
      self.forced_wu_flush = false;
    }
  }

  fn try_flush_conn_window_update(&mut self, force_all: bool) {
    let threshold = effective_window_threshold(
      &self.conn_recv_window,
      self.limits.connection_update_threshold(),
      force_all,
    );
    if self.conn_recv_window.pending_update() < u64::from(threshold) {
      self.deferred_conn_wu = false;
      return;
    }
    if !self.tx.can_enqueue_window_update() {
      self.deferred_conn_wu = true;
      return;
    }
    let mut win_copy = self.conn_recv_window;
    if let Some(inc) = win_copy.take_window_update(threshold) {
      if self.queue_window_update_local(StreamId::ZERO, inc).is_ok() {
        self.conn_recv_window = win_copy;
      } else {
        self.deferred_conn_wu = true;
        return;
      }
    }
    self.deferred_conn_wu = self.conn_recv_window.pending_update() >= u64::from(threshold);
  }

  fn try_flush_stream_window_update(&mut self, sid: StreamId, force_all: bool) {
    let configured = self.limits.stream_update_threshold();
    let Some(entry) = self.streams.get(sid) else {
      return;
    };
    if !entry.state().can_recv_data() {
      return;
    }
    let threshold = effective_window_threshold(entry.recv_window(), configured, force_all);
    if entry.recv_window().pending_update() < u64::from(threshold) {
      return;
    }
    if !self.tx.can_enqueue_window_update() {
      self.deferred_stream_wu = true;
      return;
    }
    let mut win_copy = *entry.recv_window();
    if let Some(inc) = win_copy.take_window_update(threshold) {
      if self.queue_window_update_local(sid, inc).is_ok() {
        if let Some(e) = self.streams.get_mut(sid) {
          *e.recv_window_mut() = win_copy;
        }
      } else {
        self.deferred_stream_wu = true;
        return;
      }
    }
    if let Some(entry) = self.streams.get(sid)
      && entry.recv_window().pending_update() >= u64::from(threshold)
    {
      self.deferred_stream_wu = true;
    }
  }

  fn suppress_stream_unsent_data(&mut self, stream_id: StreamId) {
    let refunded = self.tx.suppress_unsent_data(stream_id);
    if refunded > 0 {
      self.conn_send_window.restore_unsent(refunded);
    }
  }

  #[inline]
  fn missing_stream_error(&self, stream_id: StreamId, invalid_msg: &'static str) -> Error {
    if self.closed
      || self.closed_history.get(stream_id).is_some()
      || self.id_tracker.classify_absent(stream_id).is_closed()
    {
      Error::Closed
    } else {
      Error::InvalidState(invalid_msg)
    }
  }

  fn reset_stream(&mut self, stream_id: StreamId, code: H2Error) -> Result<(), Error> {
    self.ensure_writable()?;
    let Some(existing) = self.streams.get(stream_id).copied() else {
      return Err(self.missing_stream_error(stream_id, "cannot reset unknown or idle stream"));
    };
    let before = existing.state();
    let initiated_by_peer = existing.initiated_by_peer();
    let unread = existing.recv_window().unconsumed();
    let mut copy = existing;
    let after = copy
      .on_send_rst()
      .map_err(|_| Error::InvalidState("cannot send RST_STREAM in current stream state"))?;
    // RFC 9113 §8.1: when our local half has already ended (complete response
    // queued) and we send RST_STREAM(NO_ERROR) to stop the peer's upload, keep
    // all queued DATA intact ahead of RST_STREAM. Otherwise suppress untouched
    // queued DATA frames and refund their unused connection send-window credit.
    if !(code == H2Error::NoError && matches!(before, StreamState::HalfClosedLocal)) {
      self.suppress_stream_unsent_data(stream_id);
    }
    self.queue_rst_stream_local(stream_id, code)?;
    if let Some(slot) = self.streams.get_mut(stream_id) {
      *slot = copy;
    }
    self
      .concurrency
      .record_transition(initiated_by_peer, before, after);
    self.retire_if_closed(stream_id, after, 0);
    if unread > 0 {
      let _ = self.conn_recv_window.release_u64(unread);
      self.try_flush_conn_window_update(false);
    }
    Ok(())
  }

  fn send_trailers<H: Headers>(&mut self, stream_id: StreamId, trailers: &H) -> Result<(), Error> {
    self.ensure_writable()?;
    let cfg = ValidationConfig::outbound();
    let scan = scan_outbound_headers(trailers, MessageKind::Trailers, cfg)?;
    self.check_peer_header_list_limit(scan.list_size)?;

    let Some(existing) = self.streams.get(stream_id).copied() else {
      return Err(
        self.missing_stream_error(stream_id, "cannot send trailers on unknown or idle stream"),
      );
    };
    let before = existing.state();
    let initiated_by_peer = existing.initiated_by_peer();
    let unread = existing.recv_window().unconsumed();
    let mut updated = existing;
    let after = updated
      .on_send_headers(Ro::IS_CLIENT, scan.meta, true)
      .map_err(|_| Error::InvalidState("cannot send trailers in current stream phase"))?;

    self.encode_and_queue_header_block(
      stream_id,
      trailers,
      false,
      true,
      scan.encoded_upper,
      scan.digest,
    )?;

    if let Some(slot) = self.streams.get_mut(stream_id) {
      *slot = updated;
    }
    self
      .concurrency
      .record_transition(initiated_by_peer, before, after);
    self.retire_if_closed(stream_id, after, unread);
    Ok(())
  }

  fn send_data(
    &mut self,
    stream_id: StreamId,
    data: &[u8],
    end_stream: bool,
  ) -> Result<usize, Error> {
    self.ensure_writable()?;
    let prep = self.prepare_send_data(stream_id, data.len(), end_stream)?;
    if prep.chunk_len == 0 && !prep.chunk_end_stream {
      return Ok(0);
    }
    let slice = data
      .get(..prep.chunk_len)
      .ok_or(Error::InvalidState("DATA chunk out of bounds"))?;
    self
      .tx
      .queue_data_slice(stream_id, slice, prep.chunk_end_stream)?;
    self.commit_send_data(stream_id, prep);
    Ok(prep.chunk_len)
  }

  fn start_data(
    &mut self,
    stream_id: StreamId,
    len: usize,
    end_stream: bool,
  ) -> Result<DataStart, Error> {
    self.ensure_writable()?;
    if !self.tx.is_empty() {
      return Err(Error::WouldBlock);
    }
    if len == 0 && !end_stream {
      return Err(Error::InvalidState(
        "a DATA frame needs a payload or END_STREAM",
      ));
    }
    let prep = self.prepare_send_data(stream_id, len, end_stream)?;
    let header = build_data_header(stream_id, prep.chunk_len, prep.chunk_end_stream)?;
    self.commit_send_data(stream_id, prep);
    Ok(DataStart {
      header,
      stream_id,
      len: prep.chunk_len,
      end_stream: prep.chunk_end_stream,
    })
  }

  fn send_data_buf<R: RangeBounds<usize>>(
    &mut self,
    stream_id: StreamId,
    buf: DataBuf,
    range: R,
    end_stream: bool,
  ) -> Result<usize, Error> {
    self.ensure_writable()?;
    let (offset, len) = resolve_buf_range(buf.as_ref().len(), range)?;
    let prep = self.prepare_send_data(stream_id, len, end_stream)?;
    if prep.chunk_len == 0 && !prep.chunk_end_stream {
      return Ok(0);
    }
    self.tx.queue_data_buf(
      stream_id,
      buf,
      offset,
      prep.chunk_len,
      prep.chunk_end_stream,
    )?;
    self.commit_send_data(stream_id, prep);
    Ok(prep.chunk_len)
  }

  fn handle_frame_decode_error(
    &mut self,
    header: FrameHeader,
    err: FrameError,
  ) -> Result<(), Error> {
    if header.frame_type().is_window_update()
      && header.length() == 4
      && !header.stream_id().is_zero()
      && matches!(err, FrameError::ProtocolError)
    {
      return self.handle_window_update(header.stream_id(), 0);
    }
    if header.frame_type().is_priority()
      && !header.stream_id().is_zero()
      && matches!(err, FrameError::FrameSizeError)
    {
      if self.streams.get(header.stream_id()).is_some() {
        return self.reset_active_stream_on_wire_error(header.stream_id(), H2Error::FrameSizeError);
      }
      return self.fail_connection(H2Error::FrameSizeError);
    }
    self.fail_connection(err.to_h2().unwrap_or(H2Error::ProtocolError))
  }

  fn handle_settings(&mut self, frame: SettingsFrame<'_>) -> Result<(), Error> {
    if frame.is_ack() {
      return self.handle_settings_ack();
    }
    if frame.param_count() > (self.limits.max_settings_params_per_frame() as usize) {
      return self.fail_connection(H2Error::EnhanceYourCalm);
    }
    // Check peer-response budget before mutating peer settings or HPACK.
    if self.tx.peer_triggered_pending() >= self.limits.max_pending_control_frames() {
      return self.fail_connection(H2Error::EnhanceYourCalm);
    }

    let mut connect_enabled = self.peer_settings.enable_connect_protocol();
    for s in frame.params() {
      if let Err(fe) = s.validate() {
        return self.fail_connection(fe.to_h2().unwrap_or(H2Error::ProtocolError));
      }
      if Ro::IS_CLIENT && s.id() == SETTING_ENABLE_PUSH && s.value() == 1 {
        return self.fail_connection(H2Error::ProtocolError);
      }
      // RFC 8441 §3: ENABLE_CONNECT_PROTOCOL 1->0 is prohibited from servers
      // to clients; receipt by a server has no impact beyond value validation.
      if Ro::IS_CLIENT && s.id() == SETTING_ENABLE_CONNECT_PROTOCOL {
        if connect_enabled && s.value() == 0 {
          return self.fail_connection(H2Error::ProtocolError);
        }
        if s.value() == 1 {
          connect_enabled = true;
        }
      }
    }
    let old_initial = self.peer_settings.initial_window_size();
    let mut max_initial: Option<u32> = None;
    let mut final_initial: Option<u32> = None;
    for s in frame.params() {
      if s.id() == SETTING_INITIAL_WINDOW_SIZE {
        let v = s.value();
        max_initial = Some(max_initial.map_or(v, |prev| prev.max(v)));
        final_initial = Some(v);
        if let Err(fe) = self.peer_settings.apply_setting(s) {
          return self.fail_connection(fe.to_h2().unwrap_or(H2Error::ProtocolError));
        }
      } else {
        self.apply_one_peer_setting(s)?;
      }
    }
    if let (Some(max_init), Some(final_init)) = (max_initial, final_initial) {
      let mut overflow = false;
      for (_, entry) in self.streams.iter_mut() {
        #[cfg(test)]
        {
          self.settings_window_walks = self.settings_window_walks.saturating_add(1);
        }
        let mut peak_check = *entry;
        if peak_check
          .apply_peer_initial_window_delta(old_initial, max_init)
          .is_err()
        {
          overflow = true;
          break;
        }
        if entry
          .apply_peer_initial_window_delta(old_initial, final_init)
          .is_err()
        {
          overflow = true;
          break;
        }
      }
      if overflow {
        return self.fail_connection(H2Error::FlowControlError);
      }
    }
    self.finish_peer_settings()
  }

  fn apply_one_peer_setting(&mut self, setting: Setting) -> Result<(), Error> {
    if !Ro::IS_CLIENT && setting.id() == SETTING_ENABLE_CONNECT_PROTOCOL {
      return Ok(());
    }
    if let Err(fe) = self.peer_settings.apply_setting(setting) {
      return self.fail_connection(fe.to_h2().unwrap_or(H2Error::ProtocolError));
    }
    match setting.id() {
      SETTING_HEADER_TABLE_SIZE => {
        if self
          .hpack_encoder
          .set_peer_max_table_size(setting.value())
          .is_err()
        {
          return self.fail_connection(H2Error::InternalError);
        }
      }
      SETTING_MAX_CONCURRENT_STREAMS => {
        self.concurrency.set_local_max_from_peer(setting.value());
      }
      _ => {}
    }
    Ok(())
  }

  fn finish_peer_settings(&mut self) -> Result<(), Error> {
    let is_initial = !self.peer_settings_received;
    let mut ack = [0u8; FRAME_HEADER_LEN];
    let _ = encode_settings_ack(&mut ack);
    match self.tx.queue_control_peer_response(&ack) {
      Ok(()) => {}
      Err(Error::Protocol(code)) => return self.fail_connection(code),
      Err(_) => return self.fail_connection(H2Error::InternalError),
    }
    self.peer_settings_received = true;
    self.events.push(Event::PeerSettings(SettingsEvent::new(
      self.peer_settings,
      is_initial,
    )));
    Ok(())
  }

  fn handle_settings_ack(&mut self) -> Result<(), Error> {
    let Some(acked) = self.pending_local_settings.pop_front() else {
      return self.fail_connection(H2Error::ProtocolError);
    };
    let old_initial = self.active_local_settings.initial_window_size();
    let new_initial = acked.initial_window_size();
    if old_initial != new_initial {
      let mut any_pending_after_delta = false;
      for (_, entry) in self.streams.iter_mut() {
        let _ = entry.apply_local_initial_window_delta(old_initial, new_initial);
        if entry.state().can_recv_data() && entry.recv_window().pending_update() > 0 {
          any_pending_after_delta = true;
        }
      }
      if any_pending_after_delta {
        self.deferred_stream_wu = true;
        self.try_flush_pending_window_updates(false);
      }
    }
    if acked.header_table_size() != self.active_local_settings.header_table_size()
      && self
        .hpack_decoder
        .set_protocol_max_size(acked.header_table_size())
        .is_err()
    {
      return self.fail_connection(H2Error::InternalError);
    }
    self
      .hpack_decoder
      .set_max_header_list_size(acked.max_header_list_size().map(|v| v as usize));
    let acked_conc = acked.max_concurrent_streams().unwrap_or(u32::MAX);
    self.acked_peer_max_streams = acked_conc;
    self.concurrency.set_peer_max_from_local(acked_conc);
    self.active_local_settings = acked;
    self.events.push(Event::SettingsAck);
    Ok(())
  }

  fn handle_ping(&mut self, frame: PingFrame) -> Result<(), Error> {
    let opaque = *frame.opaque_data();
    if frame.is_ack() {
      let mut triggered_phase2 = false;
      if let ShutdownState::DrainingPhase1 {
        ping_opaque,
        prior_matching,
      } = &mut self.shutdown
        && *ping_opaque == opaque
      {
        if *prior_matching > 0 {
          *prior_matching = prior_matching.saturating_sub(1);
        } else if self.tx.shutdown_ping_transmitted() {
          triggered_phase2 = true;
        }
      }
      if triggered_phase2 {
        let last_id = self.next_local_goaway_last_id();
        let mut buf = [0u8; FRAME_HEADER_LEN + 8];
        let n = encode_goaway(last_id, H2Error::NoError, &[], &mut buf)
          .map_err(|_| Error::Protocol(H2Error::InternalError))?;
        let slice = buf
          .get(..n)
          .ok_or(Error::Protocol(H2Error::InternalError))?;
        if self.tx.queue_control_local(slice).is_err() {
          return self.fail_connection(H2Error::InternalError);
        }
        self.local_goaway_last_id = Some(last_id);
        self.shutdown = ShutdownState::DrainingPhase2 {
          last_peer_stream_id: last_id,
        };
        if !Ro::IS_CLIENT {
          self.prioritized_idle.retire_above(last_id);
        }
      } else {
        self.pending_local_pings.acknowledge(opaque);
      }
      self.events.push(Event::Ping(PingEvent::new(opaque, true)));
      return Ok(());
    }
    if self.tx.peer_triggered_pending() >= self.limits.max_pending_control_frames() {
      return self.fail_connection(H2Error::EnhanceYourCalm);
    }
    let mut ack = [0u8; FRAME_HEADER_LEN + PING_PAYLOAD_LEN];
    let _ = encode_ping(&opaque, true, &mut ack);
    match self.tx.queue_ping_ack_peer_response(&ack) {
      Ok(()) => {}
      Err(Error::Protocol(code)) => return self.fail_connection(code),
      Err(_) => return self.fail_connection(H2Error::InternalError),
    }
    self.events.push(Event::Ping(PingEvent::new(opaque, false)));
    Ok(())
  }

  fn handle_priority_valid(&mut self) -> Result<(), Error> {
    Ok(())
  }

  fn handle_unknown_frame(&mut self) -> Result<(), Error> {
    Ok(())
  }

  fn handle_priority_update(
    &mut self,
    element_id: StreamId,
    priority: Option<Priority>,
  ) -> Result<(), Error> {
    // RFC 9218 §7.1: request-stream PRIORITY_UPDATE (0x10) is client-to-server
    // only and MUST target an odd (client-initiated) stream identifier.
    if Ro::IS_CLIENT || !element_id.is_client_initiated() {
      return self.fail_connection(H2Error::ProtocolError);
    }
    // RFC 8941 §4.2 / RFC 9218 §7: ignore malformed priority field values
    // without resetting any previously recorded priority or emitting an event.
    let Some(priority) = priority else {
      return Ok(());
    };
    // RFC 9113 §6.8: ignore PRIORITY_UPDATE for streams above the final local
    // GOAWAY cutoff without tracking or failing surviving streams.
    if self.is_post_local_goaway_peer_stream(element_id) {
      return Ok(());
    }
    // RFC 9218 §7.2: ignore PRIORITY_UPDATE for already-closed streams.
    if self.streams.get(element_id).is_none()
      && (self.closed_history.get(element_id).is_some()
        || self.id_tracker.classify_absent(element_id).is_closed())
    {
      return Ok(());
    }
    // RFC 9218 §7.1: cap distinct prioritized idle streams at our configured
    // limit from the start (dropping above cap before ACK, failing with
    // PROTOCOL_ERROR after ACK) using a single lookup per frame.
    if self.streams.get(element_id).is_none() {
      let active = self.concurrency.peer_active();
      match self.prioritized_idle.track_if_within(
        element_id,
        active,
        active.saturating_sub(self.peer_held_reset_slots),
        self.concurrency.peer_max_from_local(),
        self.acked_peer_max_streams,
      ) {
        PriorityTrackResult::AlreadyTracked | PriorityTrackResult::Inserted => {}
        PriorityTrackResult::OverConfiguredLimit => return Ok(()),
        PriorityTrackResult::OverAckedLimit => {
          return self.fail_connection(H2Error::ProtocolError);
        }
      }
    }
    self
      .events
      .push(Event::PriorityUpdate(PriorityUpdateEvent::new(
        element_id, priority,
      )));
    Ok(())
  }

  fn handle_goaway<F>(&mut self, frame: GoAwayFrame<'_>, on_item: &mut F) -> Result<(), Error>
  where
    F: FnMut(InboundItem<'_>),
  {
    let last_id = frame.last_stream_id();
    if let Some(prev) = self.peer_goaway_last_id
      && last_id.get() > prev.get()
    {
      return self.fail_connection(H2Error::ProtocolError);
    }
    self.peer_goaway_last_id = Some(last_id);

    // RFC 9113 §6.8: peer will never process locally initiated streams above
    // `last_id`; retire excluded active local streams in one pass, emit one
    // `Event::StreamGoAway` per removed stream, return any unread bytes to the
    // connection window, and refund suppressible untouched DATA while
    // preserving committed HPACK blocks and locked transmits.
    let err_code = frame.error_code();
    let streams = &mut self.streams;
    let concurrency = &mut self.concurrency;
    let closed_history = &mut self.closed_history;
    let tx = &mut self.tx;
    let conn_send_window = &mut self.conn_send_window;
    let events = &mut self.events;
    let mut returned_unread: u64 = 0;
    let mut evicted_unread: u64 = 0;
    streams.drain_where(
      |sid, entry| !entry.initiated_by_peer() && sid.get() > last_id.get(),
      |sid, entry| {
        let before = entry.state();
        let unread = entry.recv_window().unconsumed();
        let after = StreamState::Closed(ClosedReason::GoAwayExcluded);
        concurrency.record_transition(false, before, after);
        evicted_unread = evicted_unread.saturating_add(closed_history.record(
          sid,
          ClosedReason::GoAwayExcluded,
          0,
        ));
        let refunded = tx.suppress_unsent_data(sid);
        if refunded > 0 {
          conn_send_window.restore_unsent(refunded);
        }
        returned_unread = returned_unread.saturating_add(unread);
        events.push(Event::StreamGoAway(StreamGoAwayEvent::new(sid, err_code)));
      },
    );
    self.evicted_unread = self.evicted_unread.saturating_add(evicted_unread);
    if returned_unread > 0 {
      let _ = self.conn_recv_window.release_u64(returned_unread);
      self.try_flush_conn_window_update(false);
    }
    if Ro::IS_CLIENT {
      self.prioritized_idle.retire_above(last_id);
    }

    self.events.push(Event::GoAway(GoAwayEvent::new(
      last_id,
      frame.error_code(),
      frame.debug_data().len(),
    )));
    on_item(InboundItem::GoAway(GoAwayItem::new(
      last_id,
      frame.error_code(),
      frame.debug_data(),
    )));
    Ok(())
  }

  fn handle_rst_stream(&mut self, frame: RstStreamFrame) -> Result<(), Error> {
    let sid = frame.stream_id();
    if let Some(entry) = self.streams.get_mut(sid) {
      let before = entry.state();
      let initiated_by_peer = entry.initiated_by_peer();
      let unread = entry.recv_window().unconsumed();
      match entry.on_recv_rst() {
        Ok(RecvDisposition::Process) => {
          let _ = self.streams.remove(sid);
          self.record_closed(sid, ClosedReason::ResetRemote, 0);
          self.suppress_stream_unsent_data(sid);
          // Keep concurrency slot and unread connection-window bytes held until
          // `poll_event` hands out `Event::RstStream` to the driver.
          self.push_reset_event(
            Event::RstStream(RstStreamEvent::new(sid, frame.error_code())),
            PendingResetRelease {
              stream_id: sid,
              initiated_by_peer,
              holds_concurrency_slot: before.counts_toward_concurrency(),
              unread_bytes: unread,
            },
          );
          return Ok(());
        }
        Ok(RecvDisposition::Ignore) => {
          self.suppress_stream_unsent_data(sid);
          return Ok(());
        }
        Err(se) => return self.handle_stream_error(sid, se),
      }
    }
    if self.closed_history.get(sid).is_some() || self.is_post_local_goaway_peer_stream(sid) {
      self.suppress_stream_unsent_data(sid);
      return Ok(());
    }
    match self.id_tracker.classify_absent(sid) {
      AbsentStreamState::Connection
      | AbsentStreamState::PeerIdle
      | AbsentStreamState::LocalIdle => self.fail_connection(H2Error::ProtocolError),
      AbsentStreamState::Closed => {
        self.suppress_stream_unsent_data(sid);
        Ok(())
      }
    }
  }

  fn handle_window_update(&mut self, sid: StreamId, increment: u32) -> Result<(), Error> {
    if sid.is_zero() {
      match self.conn_send_window.apply_window_update(increment) {
        Ok(()) => {
          self
            .events
            .push(Event::WindowUpdate(WindowUpdateEvent::new(sid, increment)));
          return Ok(());
        }
        Err(fe) => {
          let code = fe.to_h2().unwrap_or(H2Error::ProtocolError);
          return self.fail_connection(code);
        }
      }
    }

    if let Some(entry) = self.streams.get_mut(sid) {
      match entry.on_recv_window_update(increment) {
        Ok(RecvDisposition::Process) => {
          self
            .events
            .push(Event::WindowUpdate(WindowUpdateEvent::new(sid, increment)));
          return Ok(());
        }
        Ok(RecvDisposition::Ignore) => return Ok(()),
        Err(se) => return self.handle_stream_error(sid, se),
      }
    }

    if increment == 0 {
      return self.fail_connection(H2Error::ProtocolError);
    }
    if self.closed_history.get(sid).is_some() || self.is_post_local_goaway_peer_stream(sid) {
      return Ok(());
    }
    match self.id_tracker.classify_absent(sid) {
      AbsentStreamState::Connection
      | AbsentStreamState::PeerIdle
      | AbsentStreamState::LocalIdle => self.fail_connection(H2Error::ProtocolError),
      AbsentStreamState::Closed => Ok(()),
    }
  }

  /// Checks a `DATA` frame as soon as its header is there, and takes its whole
  /// length out of the windows (RFC 9113 §6.9.1). Only the length of the padding
  /// is left to check, and with it `Content-Length` for a frame that has padding.
  fn begin_data(&mut self, header: FrameHeader) -> Result<DataRx, Error> {
    let sid = header.stream_id();
    let len = header.length();
    let end_stream = header.flags().contains(Flags::END_STREAM);
    let padded = header.flags().contains(Flags::PADDED);
    if sid.is_zero() {
      return self.fail_connection(H2Error::ProtocolError);
    }
    if padded && len == 0 {
      return self.fail_connection(H2Error::FrameSizeError);
    }

    let mut lent = false;
    if let Some(entry) = self.streams.get_mut(sid) {
      if self.conn_recv_window.charge(len, end_stream).is_err() {
        return self.fail_connection(H2Error::FlowControlError);
      }
      let checked = match entry.on_data_header(len, end_stream) {
        Ok(RecvDisposition::Process) if !padded => entry
          .on_data_length(Ro::IS_CLIENT, len, end_stream)
          .map(|()| RecvDisposition::Process),
        other => other,
      };
      match checked {
        Ok(RecvDisposition::Process) => lent = true,
        Ok(RecvDisposition::Ignore) => {}
        Err(se) => self.handle_stream_error(sid, se)?,
      }
    } else {
      self.check_data_without_stream(sid)?;
      if self.conn_recv_window.charge(len, end_stream).is_err() {
        return self.fail_connection(H2Error::FlowControlError);
      }
    }
    Ok(DataRx {
      stream_id: sid,
      end_stream,
      pad_length_due: padded,
      payload_left: len.saturating_sub(u32::from(padded)),
      padding_left: 0,
      not_lent: if lent { 0 } else { len },
      lent,
    })
  }

  /// Fails the connection unless `DATA` for the absent stream `sid` is one that a
  /// peer may still send, which is counted and passed over (RFC 9113 §5.1).
  fn check_data_without_stream(&mut self, sid: StreamId) -> Result<(), Error> {
    if let Some(reason) = self.closed_history.get(sid) {
      return match reason {
        ClosedReason::ResetLocalWhileOpen | ClosedReason::GoAwayExcluded => Ok(()),
        ClosedReason::EndStream
        | ClosedReason::ResetLocalAfterRemoteEnd
        | ClosedReason::ResetRemote => self.fail_connection(H2Error::StreamClosed),
      };
    }
    if self.is_evicted_local_reset(sid) || self.is_post_local_goaway_peer_stream(sid) {
      return Ok(());
    }
    match self.id_tracker.classify_absent(sid) {
      AbsentStreamState::Connection
      | AbsentStreamState::PeerIdle
      | AbsentStreamState::LocalIdle => self.fail_connection(H2Error::ProtocolError),
      AbsentStreamState::Closed => self.fail_connection(H2Error::StreamClosed),
    }
  }

  /// Takes what `input` holds of the frame `data`, lends the payload that is in
  /// it, and returns how many octets that took. `offset` is where `input` begins
  /// in the input of the caller.
  fn handle_data<F>(
    &mut self,
    data: &mut DataRx,
    input: &[u8],
    offset: usize,
    on_item: &mut F,
  ) -> Result<usize, Error>
  where
    F: FnMut(InboundItem<'_>),
  {
    let sid = data.stream_id;
    let mut rest = input;
    if data.pad_length_due {
      let Some((&pad, behind)) = rest.split_first() else {
        return Ok(0);
      };
      let pad = u32::from(pad);
      let Some(payload_len) = data.payload_left.checked_sub(pad) else {
        return self.fail_connection(H2Error::ProtocolError);
      };
      rest = behind;
      data.pad_length_due = false;
      data.payload_left = payload_len;
      data.padding_left = pad;
      if data.lent {
        data.not_lent = pad.saturating_add(1);
        if let Some(entry) = self.streams.get_mut(sid)
          && let Err(se) = entry.on_data_length(Ro::IS_CLIENT, payload_len, data.end_stream)
        {
          self.handle_stream_error(sid, se)?;
        }
      }
    }

    let payload_offset = offset.saturating_add(input.len().saturating_sub(rest.len()));
    let payload_due = data.payload_left;
    let (payload, rest) = split_up_to(rest, payload_due);
    let (padding, rest) = split_up_to(rest, data.padding_left);
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let pad = u32::try_from(padding.len()).unwrap_or(u32::MAX);
    data.payload_left = payload_due.saturating_sub(len);
    // `split_up_to` reaches the padding only behind the whole payload.
    data.padding_left = data.padding_left.saturating_sub(pad);
    let taken = input.len().saturating_sub(rest.len());
    let has_ended = data.has_ended();

    let entry = if data.lent {
      self.streams.get_mut(sid)
    } else {
      None
    };
    let Some(entry) = entry else {
      if data.lent {
        // The stream was reset since the last piece.
        data.lent = false;
        data.not_lent = data.not_lent.saturating_add(payload_due);
      }
      if has_ended && data.not_lent > 0 {
        self.conn_recv_window.pass_over(data.not_lent);
        self.try_flush_conn_window_update(false);
      }
      return Ok(taken);
    };

    entry.recv_window_mut().lend(len);
    self.conn_recv_window.lend(len);
    if has_ended {
      let padding = data.not_lent;
      entry.recv_window_mut().pass_over(padding);
      self.conn_recv_window.pass_over(padding);
      let initiated_by_peer = entry.initiated_by_peer();
      let before = entry.state();
      let after = if data.end_stream {
        entry.on_data_end()
      } else {
        before
      };
      let unread = entry.recv_window().unconsumed();
      let stream_exhausted_with_pending = !after.is_closed()
        && entry.recv_window().available() <= 0
        && entry.recv_window().pending_update() > 0;
      self
        .concurrency
        .record_transition(initiated_by_peer, before, after);
      self.retire_if_closed(sid, after, unread);
      if padding > 0
        || (self.conn_recv_window.available() <= 0 && self.conn_recv_window.pending_update() > 0)
      {
        self.try_flush_conn_window_update(false);
      }
      if padding > 0 || stream_exhausted_with_pending {
        self.try_flush_stream_window_update(sid, false);
      }
    }
    let end_stream = has_ended && data.end_stream;
    if len > 0 || end_stream {
      on_item(InboundItem::Data(DataItem::new(
        sid,
        payload,
        payload_offset,
        end_stream,
      )));
    }
    Ok(taken)
  }

  fn handle_assembled_block<F>(
    &mut self,
    block: AssembledBlock<'_>,
    on_item: &mut F,
  ) -> Result<(), Error>
  where
    F: FnMut(InboundItem<'_>),
  {
    let sid = block.stream_id();
    let kind = block.kind();
    let end_stream = block.end_stream();
    let plan = self.plan_header_block(sid, kind, end_stream)?;
    let outcome =
      decode_and_validate_block(&mut self.hpack_decoder, block.block(), sid, plan, on_item);
    self.commit_header_block_outcome(sid, end_stream, plan, outcome, on_item)
  }

  fn plan_header_block(
    &mut self,
    sid: StreamId,
    kind: HeadersKind,
    end_stream: bool,
  ) -> Result<HeaderPlan, Error> {
    match kind {
      HeadersKind::PushPromise(promised) => {
        if !Ro::IS_CLIENT || !self.active_local_settings.enable_push() {
          return self.fail_connection::<HeaderPlan>(H2Error::ProtocolError);
        }
        if !promised.is_server_initiated() {
          return self.fail_connection::<HeaderPlan>(H2Error::ProtocolError);
        }
        let assoc_ok = if let Some(entry) = self.streams.get(sid) {
          matches!(
            entry.state(),
            StreamState::Open | StreamState::HalfClosedLocal
          )
        } else {
          matches!(
            self.closed_history.get(sid),
            Some(ClosedReason::ResetLocalWhileOpen | ClosedReason::GoAwayExcluded)
          ) || self.is_evicted_local_reset(sid)
        };
        if !assoc_ok {
          return self.fail_connection::<HeaderPlan>(H2Error::ProtocolError);
        }
        if self.is_post_local_goaway_peer_stream(promised) {
          return Ok(HeaderPlan::Discard);
        }
        if self.id_tracker.accept_peer_open(promised).is_err() {
          return self.fail_connection::<HeaderPlan>(H2Error::ProtocolError);
        }
        Ok(HeaderPlan::RefusePush(promised))
      }
      HeadersKind::Headers => {
        if self.streams.get(sid).is_none() && self.is_post_local_goaway_peer_stream(sid) {
          return Ok(HeaderPlan::Discard);
        }

        if let Some(entry) = self.streams.get(sid) {
          return match (Ro::IS_CLIENT, entry.state()) {
            (false, StreamState::Open | StreamState::HalfClosedLocal) => Ok(HeaderPlan::Existing {
              msg_kind: MessageKind::Trailers,
              is_trailers: true,
              response_to_connect: false,
            }),
            (
              true,
              StreamState::ReservedRemote | StreamState::Open | StreamState::HalfClosedLocal,
            ) => {
              let awaiting = matches!(entry.resp_phase(), ResponsePhase::AwaitingHeaders);
              Ok(HeaderPlan::Existing {
                msg_kind: if awaiting {
                  MessageKind::ResponseAny
                } else {
                  MessageKind::Trailers
                },
                is_trailers: !awaiting,
                response_to_connect: entry.req_any_connect(),
              })
            }
            (_, StreamState::HalfClosedRemote) => Ok(HeaderPlan::DecodeThenResetStream {
              code: H2Error::StreamClosed,
              already_in_store: true,
              peer_end_stream: end_stream,
            }),
            (
              _,
              StreamState::Closed(ClosedReason::ResetLocalWhileOpen | ClosedReason::GoAwayExcluded),
            ) => Ok(HeaderPlan::Discard),
            (_, StreamState::Closed(_)) => {
              self.fail_connection::<HeaderPlan>(H2Error::StreamClosed)
            }
            _ => self.fail_connection::<HeaderPlan>(H2Error::ProtocolError),
          };
        }

        if let Some(reason) = self.closed_history.get(sid) {
          return match reason {
            ClosedReason::ResetLocalWhileOpen | ClosedReason::GoAwayExcluded => {
              Ok(HeaderPlan::Discard)
            }
            ClosedReason::EndStream
            | ClosedReason::ResetLocalAfterRemoteEnd
            | ClosedReason::ResetRemote => {
              self.fail_connection::<HeaderPlan>(H2Error::StreamClosed)
            }
          };
        }

        if self.is_evicted_local_reset(sid) {
          return Ok(HeaderPlan::Discard);
        }

        match self.id_tracker.classify_absent(sid) {
          AbsentStreamState::PeerIdle => {
            if Ro::IS_CLIENT {
              return self.fail_connection::<HeaderPlan>(H2Error::ProtocolError);
            }
            if self.id_tracker.accept_peer_open(sid).is_err() {
              return self.fail_connection::<HeaderPlan>(H2Error::ProtocolError);
            }
            // Retire `sid` and any implicitly skipped lower idle streams from
            // RFC 9218 prioritized-idle tracking before checking combined cap.
            self.prioritized_idle.retire_up_to(sid);
            let combined_active = self
              .concurrency
              .peer_active()
              .saturating_add(self.prioritized_idle.len_u32());
            if combined_active >= self.concurrency.peer_max_from_local() {
              return Ok(HeaderPlan::DecodeThenResetStream {
                code: H2Error::RefusedStream,
                already_in_store: false,
                peer_end_stream: end_stream,
              });
            }
            Ok(HeaderPlan::NewPeerRequest {
              enable_connect: self.active_local_settings.enable_connect_protocol()
                || self.pending_local_settings.any_connect_protocol_enabled(),
            })
          }
          AbsentStreamState::LocalIdle | AbsentStreamState::Connection => {
            self.fail_connection::<HeaderPlan>(H2Error::ProtocolError)
          }
          AbsentStreamState::Closed => {
            if !self.closed_history.may_be_evicted_any_close(sid) {
              self.fail_connection::<HeaderPlan>(H2Error::ProtocolError)
            } else {
              self.fail_connection::<HeaderPlan>(H2Error::StreamClosed)
            }
          }
        }
      }
    }
  }

  fn commit_header_block_outcome<F>(
    &mut self,
    sid: StreamId,
    end_stream: bool,
    plan: HeaderPlan,
    outcome: HeaderDecodeOutcome,
    on_item: &mut F,
  ) -> Result<(), Error>
  where
    F: FnMut(InboundItem<'_>),
  {
    match outcome {
      HeaderDecodeOutcome::HpackErr(he) => return self.fail_connection(he.to_h2()),
      HeaderDecodeOutcome::Discarded => {
        match plan {
          HeaderPlan::Discard => {}
          HeaderPlan::RefusePush(promised) => {
            self.record_closed(promised, ClosedReason::ResetLocalWhileOpen, 0);
            self.queue_rst_stream_peer_response(promised, H2Error::RefusedStream)?;
            self.events.push(Event::StreamError(StreamErrorEvent::new(
              promised,
              H2Error::RefusedStream,
            )));
          }
          HeaderPlan::DecodeThenResetStream {
            code,
            already_in_store,
            peer_end_stream,
          } => {
            if already_in_store {
              self.reset_active_stream_on_wire_error(sid, code)?;
            } else {
              let reason = if peer_end_stream {
                ClosedReason::ResetLocalAfterRemoteEnd
              } else {
                ClosedReason::ResetLocalWhileOpen
              };
              self.record_closed(sid, reason, 0);
              self.queue_rst_stream_peer_response(sid, code)?;
              self
                .events
                .push(Event::StreamError(StreamErrorEvent::new(sid, code)));
            }
          }
          HeaderPlan::NewPeerRequest { .. } | HeaderPlan::Existing { .. } => {}
        }
        return Ok(());
      }
      HeaderDecodeOutcome::HeaderListTooLarge => {
        // RFC 9113 §10.5.1 calls SETTINGS_MAX_HEADER_LIST_SIZE advisory, so an
        // honest peer may exceed it: a request can be answered, and any other
        // block ends its stream, but neither counts as a stream error caused by
        // the peer.
        let code = H2Error::EnhanceYourCalm;
        match plan {
          HeaderPlan::NewPeerRequest { .. } => {
            // The block was decoded to its end, so HPACK is in step. The stream
            // opens for the 431 that the driver owes.
            let mut entry = self.new_peer_entry()?;
            let before = entry.state();
            let opened = entry.on_recv_headers(false, ValidatedMeta::unread_request(), end_stream);
            if opened.is_err() || self.streams.insert(sid, entry).is_err() {
              return self.reject_new_request(sid, end_stream, H2Error::RefusedStream, on_item);
            }
            self
              .concurrency
              .record_transition(true, before, entry.state());
            on_item(InboundItem::HeadersTooLarge(HeadersTooLargeItem::new(
              sid, end_stream,
            )));
          }
          HeaderPlan::Existing { .. } => {
            self.reset_active_stream(sid, code)?;
            on_item(InboundItem::HeadersRejected(StreamErrorEvent::new(
              sid, code,
            )));
          }
          _ => {}
        }
        return Ok(());
      }
      HeaderDecodeOutcome::ValidationFailed => {
        let code = H2Error::ProtocolError;
        match plan {
          HeaderPlan::NewPeerRequest { .. } => {
            self.record_peer_stream_error()?;
            self.reject_new_request(sid, end_stream, code, on_item)?;
          }
          HeaderPlan::Existing { .. } => {
            self.reset_active_stream_on_wire_error(sid, code)?;
            on_item(InboundItem::HeadersRejected(StreamErrorEvent::new(
              sid, code,
            )));
          }
          _ => {}
        }
        return Ok(());
      }
      HeaderDecodeOutcome::Valid(meta) => match plan {
        HeaderPlan::NewPeerRequest { .. } => {
          let mut entry = self.new_peer_entry()?;
          let before = entry.state();
          match entry.on_recv_headers(false, meta, end_stream) {
            Ok(RecvDisposition::Process) => {
              let after = entry.state();
              if self.streams.insert(sid, entry).is_err() {
                return self.reject_new_request(sid, end_stream, H2Error::RefusedStream, on_item);
              }
              self.concurrency.record_transition(true, before, after);
              self.retire_if_closed(sid, after, 0);
              on_item(InboundItem::HeadersComplete(HeadersCompleteItem::new(
                sid, meta, end_stream, false,
              )));
              return Ok(());
            }
            Ok(RecvDisposition::Ignore) => return Ok(()),
            Err(se) => {
              self.record_peer_stream_error()?;
              let _ = entry.on_reject_peer_opening(end_stream);
              let reason = match entry.state() {
                StreamState::Closed(r) => r,
                _ => ClosedReason::ResetLocalWhileOpen,
              };
              self.record_closed(sid, reason, 0);
              let code = se
                .wire_error(sid)
                .map_or(H2Error::ProtocolError, |(_, c)| c);
              self.queue_rst_stream_peer_response(sid, code)?;
              let ev = StreamErrorEvent::new(sid, code);
              self.events.push(Event::StreamError(ev));
              on_item(InboundItem::HeadersRejected(ev));
              return Ok(());
            }
          }
        }
        HeaderPlan::Existing { is_trailers, .. } => {
          let Some(entry) = self.streams.get_mut(sid) else {
            return Ok(());
          };
          let before = entry.state();
          let initiated_by_peer = entry.initiated_by_peer();
          match entry.on_recv_headers(Ro::IS_CLIENT, meta, end_stream) {
            Ok(RecvDisposition::Process) => {
              let after = entry.state();
              let unread = entry.recv_window().unconsumed();
              self
                .concurrency
                .record_transition(initiated_by_peer, before, after);
              self.retire_if_closed(sid, after, unread);
              on_item(InboundItem::HeadersComplete(HeadersCompleteItem::new(
                sid,
                meta,
                end_stream,
                is_trailers,
              )));
              return Ok(());
            }
            Ok(RecvDisposition::Ignore) => return Ok(()),
            Err(se) => {
              let code = match se.wire_error(sid) {
                Some((ErrorScope::Connection, c)) => return self.fail_connection(c),
                Some((ErrorScope::Stream(_), c)) => c,
                None => H2Error::ProtocolError,
              };
              self.reset_active_stream_on_wire_error(sid, code)?;
              on_item(InboundItem::HeadersRejected(StreamErrorEvent::new(
                sid, code,
              )));
              return Ok(());
            }
          }
        }
        _ => {}
      },
    }
    Ok(())
  }

  /// The entry of a stream that the peer is about to open.
  fn new_peer_entry(&self) -> Result<StreamEntry, Error> {
    StreamEntry::new_idle(
      true,
      self.peer_settings.initial_window_size(),
      self.active_local_settings.initial_window_size(),
    )
    .map_err(|_| Error::Protocol(H2Error::InternalError))
  }

  /// Refuses a request that never got a stream of its own: `RST_STREAM(code)`,
  /// [`Event::StreamError`] and [`InboundItem::HeadersRejected`].
  fn reject_new_request<F>(
    &mut self,
    sid: StreamId,
    end_stream: bool,
    code: H2Error,
    on_item: &mut F,
  ) -> Result<(), Error>
  where
    F: FnMut(InboundItem<'_>),
  {
    let reason = if end_stream {
      ClosedReason::ResetLocalAfterRemoteEnd
    } else {
      ClosedReason::ResetLocalWhileOpen
    };
    self.record_closed(sid, reason, 0);
    self.queue_rst_stream_peer_response(sid, code)?;
    let ev = StreamErrorEvent::new(sid, code);
    self.events.push(Event::StreamError(ev));
    on_item(InboundItem::HeadersRejected(ev));
    Ok(())
  }

  fn prepare_send_data(
    &self,
    stream_id: StreamId,
    data_len: usize,
    end_stream: bool,
  ) -> Result<PreparedDataSend, Error> {
    let Some(existing) = self.streams.get(stream_id).copied() else {
      return Err(
        self.missing_stream_error(stream_id, "cannot send DATA on unknown or idle stream"),
      );
    };
    let before = existing.state();
    if !before.can_send_data() {
      return Err(Error::InvalidState(
        "cannot send DATA in current stream state",
      ));
    }
    let initiated_by_peer = existing.initiated_by_peer();
    let max_frame = self.peer_settings.max_frame_size();
    let conn_avail = self.conn_send_window.available();
    let stream_avail = existing.send_window().available();
    let flow_max = max_frame.min(conn_avail).min(stream_avail) as usize;
    if data_len > 0 && flow_max == 0 {
      return Err(Error::FlowControlBlocked);
    }

    let (chunk_len, chunk_end_stream) = if data_len == 0 {
      (0usize, end_stream)
    } else {
      let take = data_len.min(flow_max);
      (take, end_stream && take == data_len)
    };

    let chunk_u32 =
      u32::try_from(chunk_len).map_err(|_| Error::Protocol(H2Error::FrameSizeError))?;
    let mut updated = existing;
    let after = match updated.on_send_data(Ro::IS_CLIENT, chunk_u32, chunk_u32, chunk_end_stream) {
      Ok(s) => s,
      Err(StreamError::Flow(FlowError::InsufficientSendWindow)) => {
        return Err(Error::FlowControlBlocked);
      }
      Err(_) => {
        return Err(Error::InvalidState(
          "outbound DATA violates message framing or Content-Length",
        ));
      }
    };
    let mut conn_win_copy = self.conn_send_window;
    if conn_win_copy
      .consume_data(chunk_u32, chunk_end_stream)
      .is_err()
    {
      return Err(Error::FlowControlBlocked);
    }

    if (chunk_len > 0 || chunk_end_stream) && !self.tx.can_enqueue_stream() {
      return Err(Error::WouldBlock);
    }

    Ok(PreparedDataSend {
      chunk_len,
      chunk_end_stream,
      before,
      after,
      initiated_by_peer,
      updated,
    })
  }

  fn commit_send_data(&mut self, stream_id: StreamId, prep: PreparedDataSend) {
    let chunk_u32 = u32::try_from(prep.chunk_len).unwrap_or(u32::MAX);
    let _ = self
      .conn_send_window
      .consume_data(chunk_u32, prep.chunk_end_stream);
    let unread = prep.updated.recv_window().unconsumed();
    if let Some(slot) = self.streams.get_mut(stream_id) {
      *slot = prep.updated;
    }
    self
      .concurrency
      .record_transition(prep.initiated_by_peer, prep.before, prep.after);
    self.retire_if_closed(stream_id, prep.after, unread);
  }

  fn check_peer_header_list_limit(&self, list_size: usize) -> Result<(), Error> {
    if let Some(max) = self.peer_settings.max_header_list_size()
      && list_size > (max as usize)
    {
      return Err(Error::HeaderListTooLarge);
    }
    Ok(())
  }

  fn encode_and_queue_header_block<H: Headers>(
    &mut self,
    stream_id: StreamId,
    headers: &H,
    opens_stream: bool,
    end_stream: bool,
    encoded_upper: usize,
    expected_digest: FieldDigest,
  ) -> Result<(), Error> {
    let peer_max_frame = self.peer_settings.max_frame_size();
    let max_frag = usize::try_from(peer_max_frame).unwrap_or(16_384).max(1);
    let max_tx_bytes = framed_header_block_len(encoded_upper, max_frag)?;
    if !self.tx.can_enqueue_stream() {
      return Err(Error::WouldBlock);
    }

    let vec = &mut self.hpack_tx_scratch;
    // Pre-reserve BOTH the final framed transmit buffer and the scratch
    // buffer BEFORE mutating `hpack_encoder` so framing cannot fail after
    // dynamic table changes!
    let mut prealloc_framed = std::vec::Vec::new();
    prealloc_framed
      .try_reserve_exact(max_tx_bytes)
      .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(max_tx_bytes, 0)))?;
    vec.clear();
    let mut enc_err: Option<HpackError> = None;
    let mut seen_digest = FieldDigest::new();
    let mut count_exceeded = false;
    let iter_res = headers.for_each(&mut |field| {
      if enc_err.is_some() || count_exceeded {
        return;
      }
      seen_digest.observe(field);
      if seen_digest.count > expected_digest.count {
        count_exceeded = true;
        return;
      }
      let policy = outbound_indexing_policy(field);
      if let Err(e) = self
        .hpack_encoder
        .encode_field_vec(field.name(), field.value(), policy, vec)
      {
        enc_err = Some(e);
      }
    });
    if iter_res.is_err() || enc_err.is_some() {
      let had_bytes = !vec.is_empty();
      shrink_tx_scratch(vec);
      if had_bytes || self.hpack_encoder.is_invalidated() {
        self.hpack_encoder.invalidate();
        return self.fail_connection(H2Error::InternalError);
      }
      iter_res?;
      if let Some(e) = enc_err {
        return Err(hpack_encode_err(e));
      }
    }
    if count_exceeded || seen_digest != expected_digest {
      let had_bytes = !vec.is_empty();
      shrink_tx_scratch(vec);
      if had_bytes || self.hpack_encoder.is_invalidated() {
        self.hpack_encoder.invalidate();
        return self.fail_connection(H2Error::InternalError);
      }
      return Err(Error::InvalidState(
        "Headers::for_each yielded different fields between passes",
      ));
    }
    if vec.is_empty() {
      let mut upd_buf = [0u8; 16];
      match self.hpack_encoder.flush_table_size_updates(&mut upd_buf) {
        Ok(written) => {
          if let Some(slice) = upd_buf.get(..written)
            && !slice.is_empty()
          {
            vec.extend_from_slice(slice);
          }
        }
        Err(e) => {
          shrink_tx_scratch(vec);
          return Err(hpack_encode_err(e));
        }
      }
    }
    let had_bytes = !vec.is_empty();
    let queue_res = self.tx.queue_header_block_preallocated(
      stream_id,
      vec.as_slice(),
      opens_stream,
      end_stream,
      peer_max_frame,
      prealloc_framed,
    );
    shrink_tx_scratch(vec);
    if let Err(err) = queue_res {
      if had_bytes {
        self.hpack_encoder.invalidate();
        return self.fail_connection(H2Error::InternalError);
      }
      return Err(err);
    }
    Ok(())
  }

  fn handle_stream_error(&mut self, sid: StreamId, err: StreamError) -> Result<(), Error> {
    match err.wire_error(sid) {
      Some((ErrorScope::Connection, code)) => self.fail_connection(code),
      Some((ErrorScope::Stream(target), code)) => {
        self.reset_active_stream_on_wire_error(target, code)
      }
      None => Ok(()),
    }
  }

  fn record_peer_stream_error(&mut self) -> Result<(), Error> {
    self.peer_stream_errors = self.peer_stream_errors.saturating_add(1);
    if self.peer_stream_errors > self.limits.max_peer_stream_errors() {
      return self.fail_connection(H2Error::EnhanceYourCalm);
    }
    Ok(())
  }

  /// Resets `sid` for a stream error the peer caused with a bad frame,
  /// counting it against [`Limits::max_peer_stream_errors`].
  fn reset_active_stream_on_wire_error(
    &mut self,
    sid: StreamId,
    code: H2Error,
  ) -> Result<(), Error> {
    self.record_peer_stream_error()?;
    self.reset_active_stream(sid, code)
  }

  /// Resets `sid` with a peer-response `RST_STREAM(code)` and queues
  /// [`Event::StreamError`], holding its place and unread octets until the
  /// event is taken.
  fn reset_active_stream(&mut self, sid: StreamId, code: H2Error) -> Result<(), Error> {
    let mut pending_release: Option<PendingResetRelease> = None;
    if let Some(entry) = self.streams.get_mut(sid) {
      let before = entry.state();
      let initiated_by_peer = entry.initiated_by_peer();
      let unread = entry.recv_window().unconsumed();
      let _ = entry.on_send_rst();
      let after = entry.state();
      let _ = self.streams.remove(sid);
      if let StreamState::Closed(reason) = after {
        self.record_closed(sid, reason, 0);
      }
      pending_release = Some(PendingResetRelease {
        stream_id: sid,
        initiated_by_peer,
        holds_concurrency_slot: before.counts_toward_concurrency(),
        unread_bytes: unread,
      });
    }
    self.suppress_stream_unsent_data(sid);
    self.queue_rst_stream_peer_response(sid, code)?;
    let ev = Event::StreamError(StreamErrorEvent::new(sid, code));
    if let Some(rel) = pending_release {
      self.push_reset_event(ev, rel);
    } else {
      self.events.push(ev);
    }
    Ok(())
  }

  /// Records a closed stream in the history, keeping the unread octets of any
  /// `EndStream` record it evicts in `evicted_unread`.
  fn record_closed(&mut self, sid: StreamId, reason: ClosedReason, unread: u64) {
    let evicted = self.closed_history.record(sid, reason, unread);
    self.evicted_unread = self.evicted_unread.saturating_add(evicted);
  }

  /// Queues a reset event whose stream keeps its concurrency place and unread
  /// octets until `poll_event` hands it out, counting held places of peer
  /// streams in `peer_held_reset_slots`.
  fn push_reset_event(&mut self, event: Event, release: PendingResetRelease) {
    let holds_peer_slot = release.holds_concurrency_slot && release.initiated_by_peer;
    if self.events.push_with_reset_release(event, release) && holds_peer_slot {
      self.peer_held_reset_slots = self.peer_held_reset_slots.saturating_add(1);
    }
  }

  fn retire_if_closed(&mut self, sid: StreamId, state: StreamState, unread: u64) {
    if let StreamState::Closed(reason) = state {
      let _ = self.streams.remove(sid);
      self.record_closed(sid, reason, unread);
    }
  }

  #[inline]
  fn is_evicted_local_reset(&self, sid: StreamId) -> bool {
    self.closed_history.may_be_evicted_local_reset(sid)
      && self.id_tracker.classify_absent(sid).is_closed()
  }

  fn is_post_local_goaway_peer_stream(&self, sid: StreamId) -> bool {
    let is_peer = if Ro::IS_CLIENT {
      sid.is_server_initiated()
    } else {
      sid.is_client_initiated()
    };
    if !is_peer {
      return false;
    }
    matches!(
      self.shutdown,
      ShutdownState::DrainingPhase2 { last_peer_stream_id }
        if sid.get() > last_peer_stream_id.get()
    )
  }

  fn queue_window_update_local(&mut self, sid: StreamId, increment: u32) -> Result<(), Error> {
    let mut buf = [0u8; FRAME_HEADER_LEN + 4];
    let n = encode_window_update(sid, increment, &mut buf)
      .map_err(|_| Error::InvalidState("WINDOW_UPDATE encoding failed"))?;
    let slice = buf
      .get(..n)
      .ok_or(Error::InvalidState("WINDOW_UPDATE slice out of bounds"))?;
    self.tx.queue_window_update(sid, slice)
  }

  fn queue_rst_stream_local(&mut self, sid: StreamId, code: H2Error) -> Result<(), Error> {
    let mut buf = [0u8; FRAME_HEADER_LEN + 4];
    let n = encode_rst_stream(sid, code, &mut buf)
      .map_err(|_| Error::InvalidState("RST_STREAM encoding failed"))?;
    let slice = buf
      .get(..n)
      .ok_or(Error::InvalidState("RST_STREAM slice out of bounds"))?;
    self.tx.queue_rst_stream_local(sid, slice)
  }

  fn queue_rst_stream_peer_response(&mut self, sid: StreamId, code: H2Error) -> Result<(), Error> {
    if self.tx.peer_triggered_pending() >= self.limits.max_pending_control_frames() {
      return self.fail_connection(H2Error::EnhanceYourCalm);
    }
    let mut buf = [0u8; FRAME_HEADER_LEN + 4];
    let n = encode_rst_stream(sid, code, &mut buf)
      .map_err(|_| Error::InvalidState("RST_STREAM encoding failed"))?;
    let slice = buf
      .get(..n)
      .ok_or(Error::InvalidState("RST_STREAM slice out of bounds"))?;
    match self.tx.queue_rst_stream_peer_response(sid, slice) {
      Ok(()) => Ok(()),
      Err(Error::Protocol(c)) => self.fail_connection(c),
      Err(_) => self.fail_connection(H2Error::InternalError),
    }
  }

  fn fail_connection<T>(&mut self, code: H2Error) -> Result<T, Error> {
    if !self.closed {
      self.closed = true;
      self.fatal_error = Some(code);
      let last_id = self.next_local_goaway_last_id();
      let mut buf = [0u8; FRAME_HEADER_LEN + 8];
      if let Ok(n) = encode_goaway(last_id, code, &[], &mut buf)
        && let Some(slice) = buf.get(..n)
      {
        let _ = self.tx.queue_control_local(slice);
        self.local_goaway_last_id = Some(last_id);
      }
      self.events.push_terminal_error(ConnErrorEvent::new(code));
    }
    Err(Error::Protocol(code))
  }
}

impl Core<Client> {
  fn send_request<H: Headers>(&mut self, headers: &H, end_stream: bool) -> Result<StreamId, Error> {
    self.ensure_writable()?;
    if self.peer_goaway_last_id.is_some() || !matches!(self.shutdown, ShutdownState::Active) {
      return Err(Error::GoingAway);
    }
    let Some(next_id) = self.id_tracker.peek_next_local() else {
      return Err(Error::GoingAway);
    };
    if self.concurrency.check_local_open().is_err() {
      return Err(Error::MaxConcurrentStreams);
    }
    let local_active = self.concurrency.local_active();
    let peer_max = self.concurrency.local_max_from_peer();
    let target_id =
      if local_active.saturating_add(self.prioritized_idle.count_above(next_id)) < peer_max {
        next_id
      } else if let Some(cand) =
        self
          .prioritized_idle
          .smallest_openable(next_id, local_active, peer_max)
      {
        cand
      } else {
        return Err(Error::MaxConcurrentStreams);
      };

    let cfg = ValidationConfig::outbound().with_enable_connect_protocol(true);
    let scan = scan_outbound_headers(headers, MessageKind::Request, cfg)?;
    if scan.meta.is_extended_connect() {
      if !self.peer_settings_received {
        return Err(Error::WouldBlock);
      }
      if !self.peer_settings.enable_connect_protocol() {
        return Err(Error::ExtendedConnectUnsupported);
      }
    }
    self.check_peer_header_list_limit(scan.list_size)?;

    let mut entry = StreamEntry::new_idle(
      false,
      self.peer_settings.initial_window_size(),
      self.active_local_settings.initial_window_size(),
    )
    .map_err(|_| Error::InvalidState("invalid initial window size"))?;
    let before = entry.state();
    let after = entry
      .on_send_headers(true, scan.meta, end_stream)
      .map_err(|_| Error::InvalidState("outbound request violates message framing"))?;

    self.encode_and_queue_header_block(
      target_id,
      headers,
      true,
      end_stream,
      scan.encoded_upper,
      scan.digest,
    )?;

    self
      .id_tracker
      .commit_local_open(target_id)
      .map_err(|_| Error::GoingAway)?;
    self.prioritized_idle.retire_up_to(target_id);
    if !after.is_closed() && self.streams.insert(target_id, entry).is_err() {
      return Err(Error::MaxConcurrentStreams);
    }
    self.concurrency.record_transition(false, before, after);
    self.retire_if_closed(target_id, after, 0);
    Ok(target_id)
  }

  fn send_priority_update(&mut self, stream_id: StreamId, priority: Priority) -> Result<(), Error> {
    self.ensure_writable()?;
    if !stream_id.is_client_initiated() {
      return Err(Error::InvalidState(
        "PRIORITY_UPDATE requires an odd client request stream identifier",
      ));
    }
    if self.streams.get(stream_id).is_none()
      && (self.closed_history.get(stream_id).is_some()
        || self.id_tracker.classify_absent(stream_id).is_closed())
    {
      return Err(Error::Closed);
    }
    if self.peer_settings_received && !self.peer_settings.no_rfc7540_priorities() {
      return Err(Error::InvalidState(
        "peer did not advertise SETTINGS_NO_RFC7540_PRIORITIES",
      ));
    }
    // RFC 9218 §7.1: a prioritized idle request stream counts toward the
    // peer's present `MAX_CONCURRENT_STREAMS` together with active streams.
    // Check it on every update for an idle stream, also one prioritized before
    // a lower limit arrived.
    let is_idle = self.streams.get(stream_id).is_none()
      && self.closed_history.get(stream_id).is_none()
      && matches!(
        self.id_tracker.classify_absent(stream_id),
        AbsentStreamState::LocalIdle
      );
    let already_tracked = is_idle && self.prioritized_idle.contains(stream_id);
    if is_idle {
      let other_idle = self
        .prioritized_idle
        .len_u32()
        .saturating_sub(u32::from(already_tracked));
      let combined = self.concurrency.local_active().saturating_add(other_idle);
      if combined >= self.concurrency.local_max_from_peer() {
        return Err(Error::MaxConcurrentStreams);
      }
    }
    let track_idle = is_idle && !already_tracked;
    let mut val_buf = [0u8; MAX_PRIORITY_LEN];
    let val_len = priority
      .format_into(&mut val_buf)
      .map_err(|_| Error::InvalidState("priority formatting failed"))?;
    let val_slice = val_buf
      .get(..val_len)
      .ok_or(Error::InvalidState("priority slice out of bounds"))?;
    let mut frame_buf = [0u8; FRAME_HEADER_LEN + 4 + MAX_PRIORITY_LEN];
    let frame_len = encode_priority_update(stream_id, val_slice, &mut frame_buf)
      .map_err(|_| Error::InvalidState("PRIORITY_UPDATE encoding failed"))?;
    let slice = frame_buf
      .get(..frame_len)
      .ok_or(Error::InvalidState("PRIORITY_UPDATE slice out of bounds"))?;
    self.tx.queue_control_local(slice)?;
    if track_idle {
      let _ = self.prioritized_idle.insert_new(stream_id);
    }
    Ok(())
  }
}

impl Core<Server> {
  fn send_response<H: Headers>(
    &mut self,
    stream_id: StreamId,
    headers: &H,
    end_stream: bool,
  ) -> Result<(), Error> {
    self.ensure_writable()?;
    let Some(existing) = self.streams.get(stream_id).copied() else {
      return Err(
        self.missing_stream_error(stream_id, "cannot send response on unknown or idle stream"),
      );
    };
    let before = existing.state();
    let initiated_by_peer = existing.initiated_by_peer();
    let unread = existing.recv_window().unconsumed();
    let cfg = ValidationConfig::outbound().with_response_to_connect(existing.req_any_connect());
    let scan = scan_outbound_headers(headers, MessageKind::ResponseAny, cfg)?;
    self.check_peer_header_list_limit(scan.list_size)?;

    let mut updated = existing;
    let after = updated
      .on_send_headers(false, scan.meta, end_stream)
      .map_err(|_| Error::InvalidState("cannot send response headers in current stream phase"))?;

    self.encode_and_queue_header_block(
      stream_id,
      headers,
      false,
      end_stream,
      scan.encoded_upper,
      scan.digest,
    )?;

    if let Some(slot) = self.streams.get_mut(stream_id) {
      *slot = updated;
    }
    self
      .concurrency
      .record_transition(initiated_by_peer, before, after);
    self.retire_if_closed(stream_id, after, unread);
    Ok(())
  }
}

#[derive(Debug, Copy, Clone)]
enum HeaderPlan {
  Discard,
  RefusePush(StreamId),
  DecodeThenResetStream {
    code: H2Error,
    already_in_store: bool,
    peer_end_stream: bool,
  },
  NewPeerRequest {
    enable_connect: bool,
  },
  Existing {
    msg_kind: MessageKind,
    is_trailers: bool,
    response_to_connect: bool,
  },
}

#[derive(Debug, Copy, Clone)]
enum HeaderDecodeOutcome {
  HpackErr(HpackError),
  HeaderListTooLarge,
  Discarded,
  ValidationFailed,
  Valid(ValidatedMeta),
}

fn decode_and_validate_block<F>(
  decoder: &mut HpackDecoder<'_>,
  block: &[u8],
  sid: StreamId,
  plan: HeaderPlan,
  on_item: &mut F,
) -> HeaderDecodeOutcome
where
  F: FnMut(InboundItem<'_>),
{
  match plan {
    HeaderPlan::Discard | HeaderPlan::RefusePush(_) | HeaderPlan::DecodeThenResetStream { .. } => {
      let res = decoder.decode(block, |_| {});
      match res {
        Ok(DecodeStatus::Complete | DecodeStatus::HeaderListTooLarge(_)) => {
          HeaderDecodeOutcome::Discarded
        }
        Err(he) => HeaderDecodeOutcome::HpackErr(he),
      }
    }
    HeaderPlan::NewPeerRequest { enable_connect } => {
      let cfg = ValidationConfig::inbound().with_enable_connect_protocol(enable_connect);
      let mut validator = HeaderValidator::new(MessageKind::Request, cfg);
      let res = decoder.decode(block, |field| {
        validator.observe(field.name(), field.value());
        on_item(InboundItem::HeaderField(HeaderFieldItem::new(sid, field)));
      });
      match res {
        Ok(DecodeStatus::Complete) => {}
        Ok(DecodeStatus::HeaderListTooLarge(_)) => {
          return HeaderDecodeOutcome::HeaderListTooLarge;
        }
        Err(he) => return HeaderDecodeOutcome::HpackErr(he),
      }
      match validator.finish() {
        Ok(meta) => HeaderDecodeOutcome::Valid(meta),
        Err(_) => HeaderDecodeOutcome::ValidationFailed,
      }
    }
    HeaderPlan::Existing {
      msg_kind,
      response_to_connect,
      ..
    } => {
      let cfg = ValidationConfig::inbound().with_response_to_connect(response_to_connect);
      let mut validator = HeaderValidator::new(msg_kind, cfg);
      let res = decoder.decode(block, |field| {
        validator.observe(field.name(), field.value());
        on_item(InboundItem::HeaderField(HeaderFieldItem::new(sid, field)));
      });
      match res {
        Ok(DecodeStatus::Complete) => {}
        Ok(DecodeStatus::HeaderListTooLarge(_)) => {
          return HeaderDecodeOutcome::HeaderListTooLarge;
        }
        Err(he) => return HeaderDecodeOutcome::HpackErr(he),
      }
      match validator.finish() {
        Ok(meta) => HeaderDecodeOutcome::Valid(meta),
        Err(_) => HeaderDecodeOutcome::ValidationFailed,
      }
    }
  }
}

/// Computes the effective automatic `WINDOW_UPDATE` threshold for `win`,
/// guaranteeing released receive credit is never stranded behind a threshold
/// larger than the window's half-capacity or when the peer's advertised credit
/// reaches zero.
#[inline]
fn effective_window_threshold(win: &RecvWindow, configured: u32, force_all: bool) -> u32 {
  if force_all || win.available() <= 0 {
    return 1;
  }
  let avail_u64 = u64::try_from(win.available()).unwrap_or(0);
  let total_cap = avail_u64
    .saturating_add(win.unconsumed())
    .saturating_add(win.pending_update());
  let half_cap = u32::try_from(total_cap >> 1).unwrap_or(u32::MAX).max(1);
  configured.min(half_cap).max(1)
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct FieldDigest {
  count: usize,
  h1: u64,
  h2: u64,
}

impl FieldDigest {
  #[inline]
  const fn new() -> Self {
    Self {
      count: 0,
      h1: 0xcbf2_9ce4_8422_2325,
      h2: 0x8422_2325_cbf2_9ce4,
    }
  }

  #[inline]
  fn mix_byte(&mut self, b: u8) {
    self.h1 ^= u64::from(b);
    self.h1 = self.h1.wrapping_mul(0x0000_0100_0000_01b3);
    self.h2 = self.h2.rotate_left(7) ^ u64::from(b);
    self.h2 = self.h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
  }

  #[inline]
  fn mix_u64(&mut self, v: u64) {
    for b in v.to_le_bytes() {
      self.mix_byte(b);
    }
  }

  #[inline]
  fn observe(&mut self, field: HeaderField<'_>) {
    self.count = self.count.saturating_add(1);
    self.mix_byte(u8::from(field.never_index()));
    self.mix_u64(field.name().len() as u64);
    for &b in field.name() {
      self.mix_byte(b);
    }
    self.mix_u64(field.value().len() as u64);
    for &b in field.value() {
      self.mix_byte(b);
    }
  }
}

#[derive(Debug, Copy, Clone)]
struct OutboundHeaderScan {
  meta: ValidatedMeta,
  list_size: usize,
  encoded_upper: usize,
  digest: FieldDigest,
}

/// Outbound header validator, size estimator, and repeatability digest (computes
/// the RFC 9113 §6.5.2 `SETTINGS_MAX_HEADER_LIST_SIZE` byte total, a tight sound
/// upper bound on HPACK wire encoding length, and a count+digest over the first
/// walk so the encoding pass can verify identical repeatability).
fn scan_outbound_headers<H: Headers>(
  headers: &H,
  kind: MessageKind,
  cfg: ValidationConfig,
) -> Result<OutboundHeaderScan, Error> {
  let mut validator = HeaderValidator::new(kind, cfg);
  let mut list_size = 0usize;
  let mut encoded_upper = 12usize;
  let mut overflow = false;
  let mut digest = FieldDigest::new();

  headers.for_each(&mut |field| {
    let name = field.name();
    let value = field.value();
    digest.observe(field);
    validator.observe(name, value);
    match name
      .len()
      .checked_add(value.len())
      .and_then(|s| s.checked_add(ENTRY_OVERHEAD))
      .and_then(|entry| list_size.checked_add(entry))
    {
      Some(next) => list_size = next,
      None => overflow = true,
    }
    let name_int = hpack_int::encoded_len(name.len() as u64, 7).unwrap_or(10);
    let val_int = hpack_int::encoded_len(value.len() as u64, 7).unwrap_or(10);
    let raw_bound = 1usize
      .checked_add(name_int)
      .and_then(|s| s.checked_add(name.len()))
      .and_then(|s| s.checked_add(val_int))
      .and_then(|s| s.checked_add(value.len()));
    let idx_bound = 6usize
      .checked_add(val_int)
      .and_then(|s| s.checked_add(value.len()));
    let field_bound = match (raw_bound, idx_bound) {
      (Some(a), Some(b)) => Some(a.max(b)),
      _ => None,
    };
    match field_bound.and_then(|f| encoded_upper.checked_add(f)) {
      Some(next) => encoded_upper = next,
      None => overflow = true,
    }
  })?;

  if overflow {
    return Err(Error::HeaderListTooLarge);
  }
  let meta = validator.finish().map_err(Error::InvalidHeaders)?;
  Ok(OutboundHeaderScan {
    meta,
    list_size,
    encoded_upper,
    digest,
  })
}

#[inline]
fn outbound_indexing_policy(field: HeaderField<'_>) -> IndexingPolicy {
  if field.never_index() || matches!(field.name(), b"authorization" | b"proxy-authorization") {
    IndexingPolicy::NeverIndex
  } else {
    IndexingPolicy::Index
  }
}

fn resolve_buf_range<R: RangeBounds<usize>>(
  buf_len: usize,
  range: R,
) -> Result<(usize, usize), Error> {
  let start = match range.start_bound() {
    Bound::Included(&s) => s,
    Bound::Excluded(&s) => s
      .checked_add(1)
      .ok_or(Error::InvalidState("DATA buffer range start overflow"))?,
    Bound::Unbounded => 0,
  };
  let end = match range.end_bound() {
    Bound::Included(&e) => e
      .checked_add(1)
      .ok_or(Error::InvalidState("DATA buffer range end overflow"))?,
    Bound::Excluded(&e) => e,
    Bound::Unbounded => buf_len,
  };
  if start > end || end > buf_len {
    return Err(Error::InvalidState("DATA buffer range out of bounds"));
  }
  Ok((start, end.saturating_sub(start)))
}

#[inline]
fn shrink_tx_scratch(vec: &mut std::vec::Vec<u8>) {
  vec.clear();
  if vec.capacity() > crate::hpack::IDLE_BUF_SHRINK_THRESHOLD {
    crate::hpack::try_shrink_exact(vec, crate::hpack::IDLE_BUF_SHRINK_THRESHOLD);
  }
}

#[inline]
fn hpack_encode_err(err: HpackError) -> Error {
  match err {
    HpackError::Buffer(detail) => Error::BufferTooSmall(detail),
    other => Error::Protocol(other.to_h2()),
  }
}
