//! Top-level Sans-I/O HTTP/2 connection state machine (RFC 9113, RFC 7541,
//! RFC 8441, RFC 9218).
//!
//! [`Connection`] owns no sockets, clocks, or async runtime. A transport driver:
//! 1. Calls [`Connection::start`] to enqueue the 24-octet client connection
//!    preface (client role) and initial `SETTINGS` frame (both roles).
//! 2. Drains outbound wire slices via [`Connection::poll_transmit`] +
//!    [`Connection::consume_transmit`] (supporting partial writes down to 1
//!    octet and zero-copy vectored `DATA` transmits on heap tiers).
//! 3. Feeds inbound transport bytes (arbitrary chunking, including 1-octet
//!    reads) via [`Connection::handle_bytes`], receiving borrowed headers,
//!    `DATA` chunks, and `GOAWAY` debug payloads through the callback and
//!    draining lifecycle notices via [`Connection::poll_event`].
//!
//! Works across all four capability tiers (`std`, `alloc`, `no-atomic`, and
//! bare zero-alloc `no_std` via [`Connection::with_buffers`] + [`BareBuffers`]).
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
//! - **Drain [`Connection::poll_event`] continuously:** on heap tiers the event
//!   queue grows until drained; on bare `no_std`, [`Connection::handle_bytes`]
//!   stops at a frame boundary returning `Ok(consumed)` (or
//!   `Err(Error::WouldBlock)`) when the event ring is full. Taking
//!   [`Event::RstStream`] or [`Event::StreamError`] frees that stream's
//!   concurrency slot and returns any unread bytes on it to the connection
//!   receive window.
//! - **Callback vs. event queue ordering:** [`InboundItem`] callbacks invoked
//!   during [`Connection::handle_bytes`] and [`Event`] values drained via
//!   [`Connection::poll_event`] have no cross-channel total order. A rejected
//!   header block is reported on both ([`InboundItem::HeadersRejected`] and
//!   [`Event::StreamError`]), whereas a malformed body (`DATA` violating
//!   `Content-Length` or arriving after `END_STREAM`) is reported only via
//!   [`Event::StreamError`], never through the callback.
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

use core::{fmt, marker::PhantomData, ops::ControlFlow};

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
use core::ops::{Bound, RangeBounds};

use tx::{MIN_BARE_TX_BUF_LEN, TxEngine, framed_header_block_len};

use crate::{
  CLIENT_CONNECTION_PREFACE, DEFAULT_HEADER_TABLE_SIZE, DEFAULT_INITIAL_WINDOW_SIZE,
  DEFAULT_MAX_FRAME_SIZE, FRAME_HEADER_LEN,
  continuation::{AssembledBlock, AssemblyOutput, ContinuationAssembler, HeadersKind},
  error::{BufferTooSmallDetail, Error, ErrorScope, FrameError, H2Error},
  event::{
    ConnErrorEvent, DataItem, Event, GoAwayEvent, GoAwayItem, HeaderFieldItem, HeadersCompleteItem,
    InboundItem, PingEvent, PriorityUpdateEvent, RstStreamEvent, SettingsEvent, StreamErrorEvent,
    StreamGoAwayEvent, Transmit, WindowUpdateEvent,
  },
  flow::{FlowError, RecvWindow, SendWindow},
  frame::{
    DataFrame, Flags, FrameHeader, FrameType, GoAwayFrame, PING_PAYLOAD_LEN, PingFrame, RawFrame,
    RstStreamFrame, SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_ENABLE_PUSH,
    SETTING_HEADER_TABLE_SIZE, SETTING_INITIAL_WINDOW_SIZE, SETTING_MAX_CONCURRENT_STREAMS,
    SETTING_MAX_FRAME_SIZE, SETTING_MAX_HEADER_LIST_SIZE, Setting, Settings, SettingsFrame,
    SettingsUpdate, decode_header, decode_payload, encode_goaway, encode_header, encode_ping,
    encode_priority_update, encode_rst_stream, encode_settings, encode_settings_ack,
    encode_settings_params, encode_window_update,
  },
  headers::Headers,
  hpack::{
    DecodeStatus, Decoder as HpackDecoder, ENTRY_OVERHEAD, Encoder as HpackEncoder, EntryMeta,
    HeaderField, HpackError, IndexingPolicy, int as hpack_int, max_entries_for_size,
  },
  limits::Limits,
  priority::{MAX_ENCODED_LEN as MAX_PRIORITY_LEN, Priority},
  stream::{
    AbsentStreamState, ClosedReason, ConcurrencyTracker, RecvDisposition, ResponsePhase,
    StreamEntry, StreamError, StreamIdTracker, StreamState,
  },
  stream_id::{MAX_STREAM_ID, StreamId},
  stream_store::ArraySlot,
  validate::{HeaderValidator, MessageKind, ValidatedMeta, ValidationConfig},
};

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
use crate::{backend::DataBuf, stream_store::SlabStore};

#[cfg(feature = "std")]
type IdleStreamSet = std::collections::HashSet<StreamId>;
#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
type IdleStreamSet = hashbrown::HashSet<StreamId>;

/// Number of recent closed streams remembered inline for RFC 9113 §5.1 racing
/// frame classification.
const CLOSED_HISTORY_CAP: usize = 64;

/// Maximum in-flight unacknowledged local `SETTINGS` frames tracked per
/// connection (RFC 9113 §6.5.3).
const PENDING_SETTINGS_CAP: usize = 8;

/// Inline event ring capacity for bare `no_std` connections.
const BARE_EVENT_CAP: usize = 64;

/// Maximum deferred peer-triggered `RST_STREAM` frames remembered inline on
/// bare `no_std` when the transmit buffer is temporarily full.
const BARE_OWED_RST_CAP: usize = 64;

/// Maximum distinct prioritized-idle request streams tracked on bare `no_std`
/// connections (matches `DEFAULT_MAX_CONCURRENT_STREAMS`).
const BARE_PRIORITIZED_IDLE_CAP: usize = 128;

/// Maximum in-flight local `PING` payloads tracked individually on bare `no_std`
/// for graceful shutdown correlation.
const PENDING_PINGS_CAP: usize = 16;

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

/// Convenience alias for a heap-backed HTTP/2 connection (`std`, `alloc`, and
/// `no-atomic` tiers).
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
pub type HeapConnection<Ro> = Connection<'static, Ro>;

/// Convenience alias for a zero-allocation bare `no_std` HTTP/2 connection.
pub type BareConnection<'a, Ro> = Connection<'a, Ro>;

/// Opaque per-stream storage slot for caller-owned bare `no_std`
/// [`BareBuffers`] slices.
///
/// Initialize a backing array with `[StreamSlot::EMPTY; N]`.
#[derive(Copy, Clone)]
pub struct StreamSlot(ArraySlot<StreamEntry>);

impl StreamSlot {
  /// An empty stream slot for initializing bare `no_std` backing slices.
  pub const EMPTY: Self = Self(ArraySlot::EMPTY);
}

impl Default for StreamSlot {
  #[inline]
  fn default() -> Self {
    Self::EMPTY
  }
}

impl fmt::Debug for StreamSlot {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("StreamSlot")
      .field("occupied", &self.0.is_occupied())
      .finish_non_exhaustive()
  }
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

/// Caller-owned inbound backing slices for a bare `no_std` [`Connection`].
pub struct BareRxBuffers<'a> {
  rx_frame: &'a mut [u8],
  continuation: &'a mut [u8],
  hpack_rx_scratch: &'a mut [u8],
}

impl fmt::Debug for BareRxBuffers<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BareRxBuffers")
      .field("rx_frame_len", &self.rx_frame.len())
      .field("continuation_len", &self.continuation.len())
      .field("hpack_rx_scratch_len", &self.hpack_rx_scratch.len())
      .finish_non_exhaustive()
  }
}

impl<'a> BareRxBuffers<'a> {
  /// Constructs inbound buffers for split frame assembly, `CONTINUATION`
  /// reassembly, and HPACK string decoding scratch.
  pub fn new(
    rx_frame: &'a mut [u8],
    continuation: &'a mut [u8],
    hpack_rx_scratch: &'a mut [u8],
  ) -> Self {
    Self {
      rx_frame,
      continuation,
      hpack_rx_scratch,
    }
  }
}

/// Caller-owned outbound backing slices for a bare `no_std` [`Connection`].
pub struct BareTxBuffers<'a> {
  tx_buf: &'a mut [u8],
  tx_hpack_scratch: &'a mut [u8],
}

impl fmt::Debug for BareTxBuffers<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BareTxBuffers")
      .field("tx_buf_len", &self.tx_buf.len())
      .field("tx_hpack_scratch_len", &self.tx_hpack_scratch.len())
      .finish_non_exhaustive()
  }
}

impl<'a> BareTxBuffers<'a> {
  /// Constructs outbound buffers for unified ordered frame transmission
  /// (`tx_buf.len() >= 128`) and temporary HPACK header-block encoding.
  pub fn new(tx_buf: &'a mut [u8], tx_hpack_scratch: &'a mut [u8]) -> Self {
    Self {
      tx_buf,
      tx_hpack_scratch,
    }
  }
}

/// Caller-owned HPACK dynamic table slices for a bare `no_std` [`Connection`].
pub struct BareHpackBuffers<'a> {
  dec_bytes: &'a mut [u8],
  dec_meta: &'a mut [EntryMeta],
  enc_bytes: &'a mut [u8],
  enc_meta: &'a mut [EntryMeta],
  encoder_disabled: bool,
}

impl fmt::Debug for BareHpackBuffers<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BareHpackBuffers")
      .field("dec_bytes_len", &self.dec_bytes.len())
      .field("dec_meta_len", &self.dec_meta.len())
      .field("enc_bytes_len", &self.enc_bytes.len())
      .field("enc_meta_len", &self.enc_meta.len())
      .field("encoder_disabled", &self.encoder_disabled)
      .finish_non_exhaustive()
  }
}

impl<'a> BareHpackBuffers<'a> {
  /// Constructs bare HPACK dynamic-table backing storage for both decoder and
  /// encoder.
  ///
  /// Per RFC 9113 §3.4 / §6.5.2, the decoder MUST provision at least
  /// `max(4096, limits.header_table_size())` bytes and
  /// `max_entries_for_size(max(4096, limits.header_table_size()))` metadata
  /// slots to decode pipelined pre-ACK peer headers even if
  /// `limits.header_table_size() == 0`. Encoder backing slices must cover
  /// `limits.encoder_table_size()` bytes and its metadata slots.
  pub fn new(
    dec_bytes: &'a mut [u8],
    dec_meta: &'a mut [EntryMeta],
    enc_bytes: &'a mut [u8],
    enc_meta: &'a mut [EntryMeta],
  ) -> Self {
    Self {
      dec_bytes,
      dec_meta,
      enc_bytes,
      enc_meta,
      encoder_disabled: false,
    }
  }

  /// Constructs bare HPACK storage with the mandatory pre-ACK decoder table
  /// (`>= 4096` bytes / `128` entries) and a zero-memory disabled outbound
  /// encoder (`0` encoder dynamic-table bytes; emits `0x20` on the first block).
  pub fn decoder_only(dec_bytes: &'a mut [u8], dec_meta: &'a mut [EntryMeta]) -> Self {
    Self {
      dec_bytes,
      dec_meta,
      enc_bytes: &mut [],
      enc_meta: &mut [],
      encoder_disabled: true,
    }
  }
}

/// Complete caller-owned backing storage for a zero-allocation bare `no_std`
/// [`Connection::with_buffers`].
pub struct BareBuffers<'a> {
  rx: BareRxBuffers<'a>,
  tx: BareTxBuffers<'a>,
  hpack: BareHpackBuffers<'a>,
  streams: &'a mut [StreamSlot],
}

impl fmt::Debug for BareBuffers<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BareBuffers")
      .field("rx", &self.rx)
      .field("tx", &self.tx)
      .field("hpack", &self.hpack)
      .field("streams_len", &self.streams.len())
      .finish_non_exhaustive()
  }
}

impl<'a> BareBuffers<'a> {
  /// Combines inbound, outbound, HPACK table, and stream-slot buffers.
  pub fn new(
    rx: BareRxBuffers<'a>,
    tx: BareTxBuffers<'a>,
    hpack: BareHpackBuffers<'a>,
    streams: &'a mut [StreamSlot],
  ) -> Self {
    Self {
      rx,
      tx,
      hpack,
      streams,
    }
  }
}

enum ConnStreamStore<'a> {
  Bare {
    slots: &'a mut [StreamSlot],
    len: usize,
  },
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap(SlabStore<StreamEntry>),
}

impl<'a> ConnStreamStore<'a> {
  fn bare(slots: &'a mut [StreamSlot]) -> Self {
    for slot in slots.iter_mut() {
      slot.0.clear();
    }
    Self::Bare { slots, len: 0 }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  fn heap() -> Self {
    Self::Heap(SlabStore::new())
  }

  fn get(&self, id: StreamId) -> Option<&StreamEntry> {
    match self {
      Self::Bare { slots, .. } => slots.iter().find_map(|s| match s.0.entry_ref() {
        Some((sid, v)) if sid == id => Some(v),
        _ => None,
      }),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(store) => store.get(id),
    }
  }

  fn get_mut(&mut self, id: StreamId) -> Option<&mut StreamEntry> {
    match self {
      Self::Bare { slots, .. } => slots.iter_mut().find_map(|s| match s.0.entry_mut() {
        Some((sid, v)) if sid == id => Some(v),
        _ => None,
      }),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(store) => store.get_mut(id),
    }
  }

  fn insert(&mut self, id: StreamId, entry: StreamEntry) -> Result<(), StreamEntry> {
    match self {
      Self::Bare { slots, len } => {
        if let Some(slot) = slots
          .iter_mut()
          .find(|slot| matches!(slot.0.entry_ref(), Some((sid, _)) if sid == id))
        {
          slot.0.set(id, entry);
          return Ok(());
        }
        match slots.iter_mut().find(|slot| !slot.0.is_occupied()) {
          Some(slot) => {
            slot.0.set(id, entry);
            *len = len.saturating_add(1);
            Ok(())
          }
          None => Err(entry),
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(store) => store.insert(id, entry),
    }
  }

  fn remove(&mut self, id: StreamId) -> Option<StreamEntry> {
    match self {
      Self::Bare { slots, len } => {
        let slot = slots
          .iter_mut()
          .find(|slot| matches!(slot.0.entry_ref(), Some((sid, _)) if sid == id))?;
        let (_, v) = slot.0.take()?;
        *len = len.saturating_sub(1);
        Some(v)
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(store) => store.remove(id),
    }
  }

  fn for_each_mut(&mut self, mut f: impl FnMut(StreamId, &mut StreamEntry) -> ControlFlow<()>) {
    match self {
      Self::Bare { slots, .. } => {
        for slot in slots.iter_mut() {
          if let Some((sid, entry)) = slot.0.entry_mut()
            && f(sid, entry).is_break()
          {
            break;
          }
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(store) => {
        for (sid, entry) in store.iter_mut() {
          if f(sid, entry).is_break() {
            break;
          }
        }
      }
    }
  }

  fn drain_where<P, F>(&mut self, mut predicate: P, mut on_removed: F)
  where
    P: FnMut(StreamId, &StreamEntry) -> bool,
    F: FnMut(StreamId, StreamEntry),
  {
    match self {
      Self::Bare { slots, len } => {
        for slot in slots.iter_mut() {
          if let Some((sid, entry)) = slot.0.entry_ref()
            && predicate(sid, entry)
            && let Some((removed_id, removed_entry)) = slot.0.take()
          {
            *len = len.saturating_sub(1);
            on_removed(removed_id, removed_entry);
          }
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(store) => {
        store.drain_where(predicate, on_removed);
      }
    }
  }

  #[inline]
  fn capacity(&self) -> Option<usize> {
    match self {
      Self::Bare { slots, .. } => Some(slots.len()),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(_) => None,
    }
  }

  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Bare { len, .. } => *len,
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(store) => store.len(),
    }
  }
}

enum RxPayloadBuf<'a> {
  Bare(&'a mut [u8]),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap(std::vec::Vec<u8>),
}

impl RxPayloadBuf<'_> {
  /// Copies `src` to `offset` of the payload of one frame of `total` octets.
  /// The first chunk of a frame reserves room for all `total` octets, so a frame
  /// that arrives in several reads costs at most one allocation, and none once
  /// the buffer has grown to the frame size.
  fn write_slice(&mut self, offset: usize, src: &[u8], total: usize) -> Result<(), Error> {
    let end = offset
      .checked_add(src.len())
      .ok_or(Error::Protocol(H2Error::FrameSizeError))?;
    match self {
      Self::Bare(buf) => {
        let have = buf.len();
        if total > have {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            total, have,
          )));
        }
        let Some(rest) = buf.get_mut(offset..) else {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(end, have)));
        };
        let Some((dst, _)) = rest.split_at_mut_checked(src.len()) else {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(end, have)));
        };
        dst.copy_from_slice(src);
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(vec) => {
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
    }
  }

  fn prefix(&self, len: usize) -> &[u8] {
    match self {
      Self::Bare(buf) => buf.get(..len).unwrap_or(&[]),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(vec) => vec.get(..len).unwrap_or(&[]),
    }
  }

  /// Empties the buffer after a split frame was dispatched. On heap tiers the
  /// capacity is kept while `keep_capacity` is set (some stream is open, so
  /// more split frames are likely), and shrinks to the idle size otherwise.
  fn clear(&mut self, keep_capacity: bool) {
    match self {
      Self::Bare(_) => {
        let _ = keep_capacity;
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(vec) => {
        vec.clear();
        if !keep_capacity && vec.capacity() > crate::hpack::IDLE_BUF_SHRINK_THRESHOLD {
          crate::hpack::try_shrink_exact(vec, crate::hpack::IDLE_BUF_SHRINK_THRESHOLD);
        }
      }
    }
  }
}

enum HpackRxScratch<'a> {
  Bare(&'a mut [u8]),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap,
}

enum HpackTxScratch<'a> {
  Bare(&'a mut [u8]),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap(std::vec::Vec<u8>),
}

impl HpackTxScratch<'_> {
  fn check_capacity(&self, needed: usize) -> Result<(), Error> {
    match self {
      Self::Bare(buf) => {
        if buf.len() < needed {
          Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            needed,
            buf.len(),
          )))
        } else {
          Ok(())
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(_) => Ok(()),
    }
  }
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
struct BareEventRing {
  slots: [Option<QueuedEvent>; BARE_EVENT_CAP],
  head: usize,
  len: usize,
}

#[derive(Debug)]
enum EventQueueInner {
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Bare(std::boxed::Box<BareEventRing>),
  #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  Bare(BareEventRing),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap(std::collections::VecDeque<QueuedEvent>),
}

#[derive(Debug)]
struct EventQueue {
  inner: EventQueueInner,
  terminal_error: Option<ConnErrorEvent>,
}

impl EventQueue {
  #[inline]
  fn bare() -> Self {
    let ring = BareEventRing {
      slots: [None; BARE_EVENT_CAP],
      head: 0,
      len: 0,
    };
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    let inner = EventQueueInner::Bare(std::boxed::Box::new(ring));
    #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
    let inner = EventQueueInner::Bare(ring);
    Self {
      inner,
      terminal_error: None,
    }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  const fn heap() -> Self {
    Self {
      inner: EventQueueInner::Heap(std::collections::VecDeque::new()),
      terminal_error: None,
    }
  }

  #[inline]
  fn has_space(&self) -> bool {
    self.free_slots() > 0
  }

  #[inline]
  fn free_slots(&self) -> usize {
    match &self.inner {
      EventQueueInner::Bare(ring) => BARE_EVENT_CAP.saturating_sub(ring.len),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      EventQueueInner::Heap(_) => usize::MAX,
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

  /// Records the terminal [`ConnErrorEvent`] in its own dedicated slot so it
  /// is never dropped even if the bare event ring is full.
  #[inline]
  fn push_terminal_error(&mut self, err: ConnErrorEvent) {
    if self.terminal_error.is_none() {
      self.terminal_error = Some(err);
    }
  }

  /// Appends `ev`, returning `false` if it could not be stored (bare ring full
  /// or heap allocation failure).
  fn push_queued(&mut self, ev: QueuedEvent) -> bool {
    match &mut self.inner {
      EventQueueInner::Bare(ring) => {
        let r: &mut BareEventRing = ring;
        if r.len < BARE_EVENT_CAP {
          let sum = r.head.saturating_add(r.len);
          let idx = if sum >= BARE_EVENT_CAP {
            sum.saturating_sub(BARE_EVENT_CAP)
          } else {
            sum
          };
          if let Some(slot) = r.slots.get_mut(idx) {
            *slot = Some(ev);
            r.len = r.len.saturating_add(1);
            return true;
          }
        }
        false
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      EventQueueInner::Heap(q) => {
        if q.try_reserve(1).is_ok() {
          q.push_back(ev);
          return true;
        }
        false
      }
    }
  }

  fn pop_queued(&mut self) -> Option<QueuedEvent> {
    let popped = match &mut self.inner {
      EventQueueInner::Bare(ring) => {
        let r: &mut BareEventRing = ring;
        if r.len == 0 {
          None
        } else {
          let ev = r.slots.get_mut(r.head).and_then(Option::take);
          if ev.is_some() {
            let next = r.head.saturating_add(1);
            r.head = if next >= BARE_EVENT_CAP { 0 } else { next };
            r.len = r.len.saturating_sub(1);
          }
          ev
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      EventQueueInner::Heap(q) => q.pop_front(),
    };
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
    match &mut self.inner {
      EventQueueInner::Bare(ring) => {
        let r: &mut BareEventRing = ring;
        for offset in 0..r.len {
          let sum = r.head.saturating_add(offset);
          let idx = if sum >= BARE_EVENT_CAP {
            sum.saturating_sub(BARE_EVENT_CAP)
          } else {
            sum
          };
          if let Some(Some(entry)) = r.slots.get_mut(idx)
            && let Some(ref mut rel) = entry.reset_release
            && rel.stream_id == stream_id
          {
            let take = want.min(rel.unread_bytes);
            rel.unread_bytes = rel.unread_bytes.saturating_sub(take);
            return Some(take);
          }
        }
        None
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      EventQueueInner::Heap(q) => {
        for entry in q.iter_mut() {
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
  }
}

#[derive(Debug)]
struct BareOwedRstRing {
  slots: [(StreamId, H2Error); BARE_OWED_RST_CAP],
  head: usize,
  len: usize,
}

#[derive(Debug)]
enum OwedRstQueue {
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Bare(std::boxed::Box<BareOwedRstRing>),
  #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  Bare(BareOwedRstRing),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap(std::collections::VecDeque<(StreamId, H2Error)>),
}

impl OwedRstQueue {
  #[inline]
  fn bare() -> Self {
    let ring = BareOwedRstRing {
      slots: [(StreamId::ZERO, H2Error::NoError); BARE_OWED_RST_CAP],
      head: 0,
      len: 0,
    };
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    {
      Self::Bare(std::boxed::Box::new(ring))
    }
    #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
    {
      Self::Bare(ring)
    }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  const fn heap() -> Self {
    Self::Heap(std::collections::VecDeque::new())
  }

  #[inline]
  fn len_u32(&self) -> u32 {
    match self {
      Self::Bare(r) => u32::try_from(r.len).unwrap_or(u32::MAX),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(q) => u32::try_from(q.len()).unwrap_or(u32::MAX),
    }
  }

  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Bare(r) => r.len == 0,
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(q) => q.is_empty(),
    }
  }

  fn push(&mut self, sid: StreamId, code: H2Error) -> bool {
    match self {
      Self::Bare(r) => {
        let ring: &mut BareOwedRstRing = r;
        if ring.len >= BARE_OWED_RST_CAP {
          return false;
        }
        let sum = ring.head.saturating_add(ring.len);
        let idx = if sum >= BARE_OWED_RST_CAP {
          sum.saturating_sub(BARE_OWED_RST_CAP)
        } else {
          sum
        };
        if let Some(slot) = ring.slots.get_mut(idx) {
          *slot = (sid, code);
          ring.len = ring.len.saturating_add(1);
          return true;
        }
        false
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(q) => {
        if q.try_reserve(1).is_err() {
          return false;
        }
        q.push_back((sid, code));
        true
      }
    }
  }

  fn peek(&self) -> Option<(StreamId, H2Error)> {
    match self {
      Self::Bare(r) => {
        if r.len == 0 {
          None
        } else {
          r.slots.get(r.head).copied()
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(q) => q.front().copied(),
    }
  }

  fn pop(&mut self) -> Option<(StreamId, H2Error)> {
    match self {
      Self::Bare(r) => {
        let ring: &mut BareOwedRstRing = r;
        if ring.len == 0 {
          return None;
        }
        let val = ring.slots.get(ring.head).copied();
        let next = ring.head.saturating_add(1);
        ring.head = if next >= BARE_OWED_RST_CAP { 0 } else { next };
        ring.len = ring.len.saturating_sub(1);
        val
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(q) => q.pop_front(),
    }
  }
}

#[derive(Debug)]
struct BarePrioritizedIdle {
  ids: [StreamId; BARE_PRIORITIZED_IDLE_CAP],
  len: usize,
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
enum PrioritizedIdleSet {
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Bare(std::boxed::Box<BarePrioritizedIdle>),
  #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  Bare(BarePrioritizedIdle),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap(IdleStreamSet),
}

impl PrioritizedIdleSet {
  #[inline]
  fn bare() -> Self {
    let inner = BarePrioritizedIdle {
      ids: [StreamId::ZERO; BARE_PRIORITIZED_IDLE_CAP],
      len: 0,
    };
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    {
      Self::Bare(std::boxed::Box::new(inner))
    }
    #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
    {
      Self::Bare(inner)
    }
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  fn heap() -> Self {
    Self::Heap(IdleStreamSet::default())
  }

  #[inline]
  fn len_u32(&self) -> u32 {
    match self {
      Self::Bare(b) => u32::try_from(b.len).unwrap_or(u32::MAX),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(set) => u32::try_from(set.len()).unwrap_or(u32::MAX),
    }
  }

  #[inline]
  fn has_capacity(&self) -> bool {
    match self {
      Self::Bare(b) => b.len < BARE_PRIORITIZED_IDLE_CAP,
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(_) => true,
    }
  }

  fn contains(&self, id: StreamId) -> bool {
    match self {
      Self::Bare(b) => b.ids.get(..b.len).unwrap_or(&[]).contains(&id),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(set) => set.contains(&id),
    }
  }

  /// Counts distinct prioritized idle streams strictly greater than `id`
  /// (i.e. those that would remain idle after opening `id`).
  fn count_above(&self, id: StreamId) -> u32 {
    let cutoff = id.get();
    let mut count = 0u32;
    match self {
      Self::Bare(b) => {
        for &entry in b.ids.get(..b.len).unwrap_or(&[]) {
          if entry.get() > cutoff {
            count = count.saturating_add(1);
          }
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(set) => {
        for &entry in set {
          if entry.get() > cutoff {
            count = count.saturating_add(1);
          }
        }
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
    match self {
      Self::Bare(b) => {
        for &cand in b.ids.get(..b.len).unwrap_or(&[]) {
          consider(cand);
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(set) => {
        for &cand in set {
          consider(cand);
        }
      }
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
    match self {
      Self::Bare(b) => {
        let s: &mut BarePrioritizedIdle = b;
        if s.ids.get(..s.len).unwrap_or(&[]).contains(&id) {
          return PriorityTrackResult::AlreadyTracked;
        }
        let idle = u32::try_from(s.len).unwrap_or(u32::MAX);
        if acked_active.saturating_add(idle).saturating_add(1) > acked_max {
          return PriorityTrackResult::OverAckedLimit;
        }
        if active.saturating_add(idle).saturating_add(1) > configured_max {
          return PriorityTrackResult::OverConfiguredLimit;
        }
        let Some(slot) = s.ids.get_mut(s.len) else {
          return PriorityTrackResult::OverConfiguredLimit;
        };
        *slot = id;
        s.len = s.len.saturating_add(1);
        PriorityTrackResult::Inserted
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(set) => {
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
    }
  }

  /// Inserts an id already verified absent by the caller.
  fn insert_new(&mut self, id: StreamId) -> bool {
    match self {
      Self::Bare(b) => {
        let s: &mut BarePrioritizedIdle = b;
        let Some(slot) = s.ids.get_mut(s.len) else {
          return false;
        };
        *slot = id;
        s.len = s.len.saturating_add(1);
        true
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(set) => {
        if set.try_reserve(1).is_err() {
          return false;
        }
        set.insert(id);
        true
      }
    }
  }

  /// Retires `id` and every lower stream identifier implicitly closed by
  /// opening `id` (RFC 9113 §5.1.1 / RFC 9218 §7.1).
  fn retire_up_to(&mut self, max_id: StreamId) {
    let limit = max_id.get();
    match self {
      Self::Bare(b) => {
        let s: &mut BarePrioritizedIdle = b;
        let mut write = 0usize;
        for read in 0..s.len {
          let cur = s.ids.get(read).copied().unwrap_or(StreamId::ZERO);
          if cur.get() > limit {
            if let Some(dst) = s.ids.get_mut(write) {
              *dst = cur;
            }
            write = write.saturating_add(1);
          }
        }
        s.len = write;
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(set) => {
        set.retain(|id| id.get() > limit);
      }
    }
  }

  /// Retires every prioritized idle stream identifier strictly greater than
  /// `max_id` (used when entering phase-2 `GOAWAY` or receiving a peer
  /// `GOAWAY`, RFC 9113 §6.8).
  fn retire_above(&mut self, max_id: StreamId) {
    let limit = max_id.get();
    match self {
      Self::Bare(b) => {
        let s: &mut BarePrioritizedIdle = b;
        let mut write = 0usize;
        for read in 0..s.len {
          let cur = s.ids.get(read).copied().unwrap_or(StreamId::ZERO);
          if cur.get() <= limit {
            if let Some(dst) = s.ids.get_mut(write) {
              *dst = cur;
            }
            write = write.saturating_add(1);
          }
        }
        s.len = write;
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(set) => {
        set.retain(|id| id.get() <= limit);
      }
    }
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
enum PendingLocalPings {
  Bare([Option<[u8; PING_PAYLOAD_LEN]>; PENDING_PINGS_CAP]),
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  Heap(std::vec::Vec<[u8; PING_PAYLOAD_LEN]>),
}

impl PendingLocalPings {
  #[inline]
  const fn bare() -> Self {
    Self::Bare([None; PENDING_PINGS_CAP])
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  const fn heap() -> Self {
    Self::Heap(std::vec::Vec::new())
  }

  fn has_capacity(&self) -> bool {
    match self {
      Self::Bare(slots) => slots.iter().any(Option::is_none),
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(_) => true,
    }
  }

  fn record_sent(&mut self, opaque: [u8; PING_PAYLOAD_LEN]) -> Result<(), Error> {
    match self {
      Self::Bare(slots) => {
        for slot in slots {
          if slot.is_none() {
            *slot = Some(opaque);
            return Ok(());
          }
        }
        Err(Error::WouldBlock)
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(v) => {
        if v.try_reserve(1).is_err() {
          return Err(Error::WouldBlock);
        }
        v.push(opaque);
        Ok(())
      }
    }
  }

  fn count_matching(&self, opaque: [u8; PING_PAYLOAD_LEN]) -> u32 {
    let mut count = 0u32;
    match self {
      Self::Bare(slots) => {
        for slot in slots {
          if *slot == Some(opaque) {
            count = count.saturating_add(1);
          }
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(v) => {
        for &item in v {
          if item == opaque {
            count = count.saturating_add(1);
          }
        }
      }
    }
    count
  }

  fn acknowledge(&mut self, opaque: [u8; PING_PAYLOAD_LEN]) {
    match self {
      Self::Bare(slots) => {
        for slot in slots {
          if *slot == Some(opaque) {
            *slot = None;
            return;
          }
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      Self::Heap(v) => {
        if let Some(pos) = v.iter().position(|&item| item == opaque) {
          let _ = v.swap_remove(pos);
        }
      }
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
struct Core<'a, Ro: Role> {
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
  bare_rx_frame_cap: Option<usize>,
  bare_continuation_cap: Option<usize>,

  active_local_settings: Settings,
  pending_local_settings: PendingSettingsQueue,
  peer_settings: Settings,

  id_tracker: StreamIdTracker,
  concurrency: ConcurrencyTracker,
  acked_peer_max_streams: u32,
  prioritized_idle: PrioritizedIdleSet,
  streams: ConnStreamStore<'a>,
  closed_history: ClosedHistory,

  conn_send_window: SendWindow,
  conn_recv_window: RecvWindow,
  deferred_conn_wu: bool,
  deferred_stream_wu: bool,
  forced_wu_flush: bool,

  hpack_decoder: HpackDecoder<'a>,
  hpack_rx_scratch: HpackRxScratch<'a>,
  hpack_encoder: HpackEncoder<'a>,
  hpack_tx_scratch: HpackTxScratch<'a>,

  tx: TxEngine<'a>,
  owed_rsts: OwedRstQueue,
  events: EventQueue,

  // Lifetime count of stream errors caused by bad peer frames.
  peer_stream_errors: u32,
  // Concurrency places of peer streams held by a queued reset event until
  // `poll_event` hands it out; still counted in `concurrency.peer_active()`.
  peer_held_reset_slots: u32,
  // Unread octets of `EndStream` records evicted from `closed_history`, owed
  // back to the connection window when the driver releases them.
  evicted_unread: u64,

  #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  settings_window_walks: u64,
}

/// Top-level Sans-I/O HTTP/2 connection state machine parameterized by endpoint
/// [`Role`] ([`Client`] or [`Server`]).
pub struct Connection<'a, Ro: Role> {
  core: Core<'a, Ro>,
  rx_header: [u8; FRAME_HEADER_LEN],
  rx_header_pos: usize,
  rx_active_header: Option<FrameHeader>,
  rx_payload: RxPayloadBuf<'a>,
  rx_payload_pos: usize,
  continuation: ContinuationAssembler<'a>,
}

impl<Ro: Role> fmt::Debug for Connection<'_, Ro> {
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

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
impl<Ro: Role> Connection<'static, Ro> {
  /// Constructs a heap-backed HTTP/2 connection configured with `limits`.
  #[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
  )]
  pub fn new(limits: Limits) -> Self {
    let decoder = HpackDecoder::new(DEFAULT_HEADER_TABLE_SIZE)
      .with_max_header_list_size(Some(limits.max_header_list_size() as usize));
    let encoder = HpackEncoder::new(limits.encoder_table_size());
    let (block_cap, cont_cap) =
      limits.continuation_caps_for(Some(limits.max_header_list_size()), None);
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
        pending_local_pings: PendingLocalPings::heap(),
        bare_rx_frame_cap: None,
        bare_continuation_cap: None,
        active_local_settings: Settings::new(),
        pending_local_settings: PendingSettingsQueue::new(),
        peer_settings: Settings::new(),
        id_tracker: StreamIdTracker::new(Ro::IS_CLIENT),
        // Enforce our configured stream limit from the first stream (with
        // REFUSED_STREAM); keep the acknowledged limit separately for RFC 9218
        // PRIORITY_UPDATE PROTOCOL_ERROR checks.
        concurrency: ConcurrencyTracker::new(limits.max_concurrent_streams(), u32::MAX),
        acked_peer_max_streams: u32::MAX,
        prioritized_idle: PrioritizedIdleSet::heap(),
        streams: ConnStreamStore::heap(),
        closed_history: ClosedHistory::new(),
        conn_send_window: SendWindow::default_initial(),
        conn_recv_window: RecvWindow::default_initial(),
        deferred_conn_wu: false,
        deferred_stream_wu: false,
        forced_wu_flush: false,
        hpack_decoder: decoder,
        hpack_rx_scratch: HpackRxScratch::Heap,
        hpack_encoder: encoder,
        hpack_tx_scratch: HpackTxScratch::Heap(std::vec::Vec::new()),
        tx: TxEngine::heap(
          limits.max_outbound_frames(),
          limits.max_pending_control_frames(),
        ),
        owed_rsts: OwedRstQueue::heap(),
        events: EventQueue::heap(),
        peer_stream_errors: 0,
        peer_held_reset_slots: 0,
        evicted_unread: 0,
        #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
        settings_window_walks: 0,
      },
      rx_header: [0; FRAME_HEADER_LEN],
      rx_header_pos: 0,
      rx_active_header: None,
      rx_payload: RxPayloadBuf::Heap(std::vec::Vec::new()),
      rx_payload_pos: 0,
      continuation,
    }
  }
}

impl<'a, Ro: Role> Connection<'a, Ro> {
  /// Constructs a zero-allocation bare `no_std` HTTP/2 connection using
  /// caller-supplied [`BareBuffers`].
  ///
  /// Requires:
  /// - `tx_buf.len() >= 128`;
  /// - `rx_frame.len() >= max(16_384, limits.max_frame_size())` (RFC 9113 §4.2);
  /// - `hpack_rx_scratch.len() + 32 >= max(limits.max_header_list_size(),
  ///   limits.header_table_size(), 4_096)`, so every header field accepted
  ///   under `SETTINGS_MAX_HEADER_LIST_SIZE` decodes, and every field over that
  ///   limit that still fits the dynamic table can be inserted;
  /// - `continuation.len() >= limits.max_header_list_size()`, or the explicit
  ///   [`Limits::with_max_header_block_bytes`] cap when one is set; the buffer
  ///   length is the cap of a compressed header block;
  /// - `streams.len() >= limits.max_concurrent_streams()`;
  /// - decoder dynamic-table storage covering at least
  ///   `max(4_096, limits.header_table_size())` bytes and its entry metadata
  ///   slots so pipelined pre-ACK peer headers decode cleanly even when
  ///   `limits.header_table_size() == 0`;
  /// - encoder dynamic-table storage covering `limits.encoder_table_size()`
  ///   bytes and its metadata slots unless [`BareHpackBuffers::decoder_only`]
  ///   or `limits.encoder_table_size() == 0` is used;
  /// - for [`Server`], `limits.max_concurrent_streams() <= 128` (matching bare
  ///   RFC 9218 prioritized-idle tracking capacity).
  pub fn with_buffers(limits: Limits, buffers: BareBuffers<'a>) -> Result<Self, Error> {
    if buffers.tx.tx_buf.len() < MIN_BARE_TX_BUF_LEN {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        MIN_BARE_TX_BUF_LEN,
        buffers.tx.tx_buf.len(),
      )));
    }
    let min_rx_frame = usize::try_from(DEFAULT_MAX_FRAME_SIZE.max(limits.max_frame_size()))
      .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(usize::MAX, 0)))?;
    if buffers.rx.rx_frame.len() < min_rx_frame {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        min_rx_frame,
        buffers.rx.rx_frame.len(),
      )));
    }
    let min_rx_scratch = bare_min_rx_scratch(
      Some(limits.max_header_list_size()),
      limits.header_table_size(),
    );
    if buffers.rx.hpack_rx_scratch.len() < min_rx_scratch {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        min_rx_scratch,
        buffers.rx.hpack_rx_scratch.len(),
      )));
    }
    let min_cont = limits.bare_min_header_block_bytes();
    if buffers.rx.continuation.len() < min_cont {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        min_cont,
        buffers.rx.continuation.len(),
      )));
    }
    let max_conc = usize::try_from(limits.max_concurrent_streams()).unwrap_or(usize::MAX);
    if buffers.streams.len() < max_conc {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        max_conc,
        buffers.streams.len(),
      )));
    }
    if !Ro::IS_CLIENT && max_conc > BARE_PRIORITIZED_IDLE_CAP {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        max_conc,
        BARE_PRIORITIZED_IDLE_CAP,
      )));
    }
    let rx_frame_cap = buffers.rx.rx_frame.len();
    let continuation_cap = buffers.rx.continuation.len();
    // Always provision the initial 4096-octet pre-ACK HPACK decoder table per
    // RFC 9113 §3.4 / §6.5.2 (and enough backing storage for
    // `limits.header_table_size()` once acknowledged). Active `protocol_max_size`
    // starts at 4096 and updates upon peer `SETTINGS ACK`.
    let dec_cap = DEFAULT_HEADER_TABLE_SIZE.max(limits.header_table_size());
    let dec_cap_usize = usize::try_from(dec_cap)
      .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(usize::MAX, 0)))?;
    if buffers.hpack.dec_bytes.len() < dec_cap_usize {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        dec_cap_usize,
        buffers.hpack.dec_bytes.len(),
      )));
    }
    let need_meta = max_entries_for_size(dec_cap_usize);
    if buffers.hpack.dec_meta.len() < need_meta {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        need_meta,
        buffers.hpack.dec_meta.len(),
      )));
    }
    let decoder = HpackDecoder::from_buffers(
      DEFAULT_HEADER_TABLE_SIZE,
      buffers.hpack.dec_bytes,
      buffers.hpack.dec_meta,
    )
    .map_err(hpack_init_err)?
    .with_max_header_list_size(Some(limits.max_header_list_size() as usize));

    let encoder = if buffers.hpack.encoder_disabled || limits.encoder_table_size() == 0 {
      HpackEncoder::disabled()
    } else {
      let enc_cap = usize::try_from(limits.encoder_table_size())
        .map_err(|_| Error::BufferTooSmall(BufferTooSmallDetail::new(usize::MAX, 0)))?;
      if buffers.hpack.enc_bytes.len() < enc_cap {
        return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
          enc_cap,
          buffers.hpack.enc_bytes.len(),
        )));
      }
      let need_enc_meta = max_entries_for_size(enc_cap);
      if buffers.hpack.enc_meta.len() < need_enc_meta {
        return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
          need_enc_meta,
          buffers.hpack.enc_meta.len(),
        )));
      }
      HpackEncoder::from_buffers(
        limits.encoder_table_size(),
        buffers.hpack.enc_bytes,
        buffers.hpack.enc_meta,
      )
      .map_err(hpack_init_err)?
    };

    let (block_cap, cont_cap) =
      limits.continuation_caps_for(Some(limits.max_header_list_size()), Some(continuation_cap));
    let continuation = ContinuationAssembler::from_buffer(buffers.rx.continuation)
      .with_max_header_block_bytes(block_cap)
      .with_max_continuation_frames(cont_cap);

    Ok(Self {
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
        pending_local_pings: PendingLocalPings::bare(),
        bare_rx_frame_cap: Some(rx_frame_cap),
        bare_continuation_cap: Some(continuation_cap),
        active_local_settings: Settings::new(),
        pending_local_settings: PendingSettingsQueue::new(),
        peer_settings: Settings::new(),
        id_tracker: StreamIdTracker::new(Ro::IS_CLIENT),
        // Enforce our configured stream limit from the first stream (with
        // REFUSED_STREAM); keep the acknowledged limit separately for RFC 9218
        // PRIORITY_UPDATE PROTOCOL_ERROR checks.
        concurrency: ConcurrencyTracker::new(limits.max_concurrent_streams(), u32::MAX),
        acked_peer_max_streams: u32::MAX,
        prioritized_idle: PrioritizedIdleSet::bare(),
        streams: ConnStreamStore::bare(buffers.streams),
        closed_history: ClosedHistory::new(),
        conn_send_window: SendWindow::default_initial(),
        conn_recv_window: RecvWindow::default_initial(),
        deferred_conn_wu: false,
        deferred_stream_wu: false,
        forced_wu_flush: false,
        hpack_decoder: decoder,
        hpack_rx_scratch: HpackRxScratch::Bare(buffers.rx.hpack_rx_scratch),
        hpack_encoder: encoder,
        hpack_tx_scratch: HpackTxScratch::Bare(buffers.tx.tx_hpack_scratch),
        tx: TxEngine::bare(buffers.tx.tx_buf, limits.max_pending_control_frames()),
        owed_rsts: OwedRstQueue::bare(),
        events: EventQueue::bare(),
        peer_stream_errors: 0,
        peer_held_reset_slots: 0,
        evicted_unread: 0,
        #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
        settings_window_walks: 0,
      },
      rx_header: [0; FRAME_HEADER_LEN],
      rx_header_pos: 0,
      rx_active_header: None,
      rx_payload: RxPayloadBuf::Bare(buffers.rx.rx_frame),
      rx_payload_pos: 0,
      continuation,
    })
  }
}

impl<Ro: Role> Connection<'_, Ro> {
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
  /// `GOAWAY` or peer `GOAWAY`) has drained every active stream, queued
  /// outbound frame, and deferred `RST_STREAM` reply.
  #[inline]
  pub fn is_shutdown_complete(&self) -> bool {
    if self.core.closed {
      return self.core.tx.is_empty();
    }
    let draining = matches!(self.core.shutdown, ShutdownState::DrainingPhase2 { .. })
      || self.core.peer_goaway_last_id.is_some();
    draining
      && self.core.streams.len() == 0
      && self.core.tx.is_empty()
      && self.core.owed_rsts.is_empty()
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
    let mid_preface = !Ro::IS_CLIENT
      && self.core.preface_pos > 0
      && self.core.preface_pos < CLIENT_CONNECTION_PREFACE.len();
    if mid_preface
      || self.rx_header_pos > 0
      || self.rx_active_header.is_some()
      || self.continuation.is_in_progress()
    {
      return self.core.fail_connection(H2Error::ProtocolError);
    }
    self.core.closed = true;
    Ok(())
  }

  #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  pub(crate) fn heap_rx_payload_capacity(&self) -> usize {
    match &self.rx_payload {
      RxPayloadBuf::Heap(v) => v.capacity(),
      RxPayloadBuf::Bare(b) => b.len(),
    }
  }

  #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  pub(crate) fn heap_continuation_capacity(&self) -> usize {
    self.continuation.buffer_capacity_for_test()
  }

  #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  pub(crate) fn heap_tx_scratch_capacity(&self) -> usize {
    match &self.core.hpack_tx_scratch {
      HpackTxScratch::Heap(v) => v.capacity(),
      HpackTxScratch::Bare(b) => b.len(),
    }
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
  /// [`Connection::release_data`].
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

  /// Advances the currently offered transmit by `written` bytes, flushing any
  /// owed `RST_STREAM` frames and deferred receive-window updates when transmit
  /// space frees up.
  #[inline]
  pub fn consume_transmit(&mut self, written: usize) -> Result<(), Error> {
    self.core.tx.consume_transmit(written)?;
    self.core.try_flush_owed_rsts();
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
  /// If transmit capacity is temporarily exhausted on bare `no_std`, remembers
  /// the forced-flush intent and drains the remaining updates automatically as
  /// [`Connection::consume_transmit`] frees space.
  pub fn flush_window_updates(&mut self) -> Result<(), Error> {
    self.core.ensure_writable()?;
    self.core.forced_wu_flush = true;
    self.core.try_flush_pending_window_updates(true);
    Ok(())
  }

  /// Queues a `PING` frame carrying 8 octets of `opaque_data` (RFC 9113 §6.7).
  pub fn send_ping(&mut self, opaque_data: [u8; PING_PAYLOAD_LEN]) -> Result<(), Error> {
    self.core.send_ping(opaque_data)
  }

  /// Sends a new local `SETTINGS` frame containing the parameter changes
  /// requested in `update` (leaving unnamed parameters at their latest queued
  /// or active value) and activates the composed snapshot upon peer
  /// `SETTINGS ACK` (RFC 9113 §6.5.3).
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
  pub fn go_away(&mut self, code: H2Error, debug_data: &[u8]) -> Result<(), Error> {
    self.core.go_away(code, debug_data)
  }

  /// Explicitly grants `increment` additional bytes to the connection-level
  /// receive window and queues a connection `WINDOW_UPDATE` atomically.
  ///
  /// Returns [`Error::WouldBlock`] without changing the window while the
  /// transmit queue cannot take another `WINDOW_UPDATE` (bare buffer full, or
  /// 64 of our `WINDOW_UPDATE` frames already waiting on heap tiers); retry
  /// after [`Connection::consume_transmit`].
  pub fn grant_connection_window(&mut self, increment: u32) -> Result<(), Error> {
    self.core.grant_connection_window(increment)
  }

  /// Releases `bytes` of application-consumed `DATA` for `stream_id` and
  /// queues connection and/or stream `WINDOW_UPDATE` frames once pending
  /// released credit reaches [`Limits::auto_window_update_threshold`] without
  /// ever dropping credit if transmit space is temporarily full.
  ///
  /// For a stream ended by reset, unread bytes are returned to the connection
  /// window automatically (immediately on [`Connection::reset_stream`], or when
  /// [`Connection::poll_event`] hands out [`Event::RstStream`] or
  /// [`Event::StreamError`]), and subsequent `release_data` calls for that
  /// stream are no-ops.
  pub fn release_data(&mut self, stream_id: StreamId, bytes: u32) -> Result<(), Error> {
    self.core.release_data(stream_id, bytes)
  }

  /// Resets an active stream with `RST_STREAM(stream_id, code)` (RFC 9113 §6.4),
  /// suppressing any unsent queued `DATA` frames for `stream_id` and refunding
  /// their unused connection send-window credit while keeping any unsent
  /// opening `HEADERS` frame ahead of `RST_STREAM`.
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

  /// Zero-copy vectored twin of [`Connection::send_data`] for heap tiers,
  /// sending a slice selected by `range` out of `buf` without copying payload
  /// bytes on `std`, `alloc`, or `no-atomic`.
  ///
  /// Returns the number of payload bytes queued (`<= range` length, clamped to
  /// `min(peer_max_frame_size, conn_send_window, stream_send_window)`) and sets
  /// `END_STREAM` only if the entire selected range was sent.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
  )]
  pub fn send_data_buf<R: RangeBounds<usize>>(
    &mut self,
    stream_id: StreamId,
    buf: DataBuf,
    range: R,
    end_stream: bool,
  ) -> Result<usize, Error> {
    self.core.send_data_buf(stream_id, buf, range, end_stream)
  }

  /// Feeds inbound transport bytes into the HTTP/2 connection state machine.
  ///
  /// Requires [`Connection::start`] to have been called first so outbound
  /// control responses can never precede the local connection preface. On bare
  /// `no_std`, stops cleanly at a frame boundary returning `Ok(consumed)` (or
  /// `Err(Error::WouldBlock)` when `consumed == 0`) if event or mandatory
  /// control-response buffer capacity is temporarily full so no event or
  /// mandatory reply is ever silently lost.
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

    // 2. Incrementally parse and dispatch frames, checking per-frame event and
    // mandatory-reply capacity BEFORE consuming completing bytes so backpressure
    // never blocks unrelated frames (e.g. WINDOW_UPDATE / RST_STREAM / DATA) on
    // a saturated bare TX buffer and always leaves unconsumed input for retry.
    while offset < input.len() {
      if self.core.closed {
        return Err(Error::Closed);
      }

      // 2a. Collect 9-octet frame header.
      if self.rx_active_header.is_none() {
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
          let payload_len = match usize::try_from(header.length()) {
            Ok(n) => n,
            Err(_) => return self.core.fail_connection(H2Error::FrameSizeError),
          };
          let frame_total = FRAME_HEADER_LEN.saturating_add(payload_len);
          if remaining.len() >= frame_total && !self.can_dispatch_frame(header) {
            return if offset > 0 {
              Ok(offset)
            } else {
              Err(Error::WouldBlock)
            };
          }
          offset = offset.saturating_add(FRAME_HEADER_LEN);
          self.validate_incoming_header(header)?;
          self.rx_active_header = Some(header);
          self.rx_payload_pos = 0;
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
          let mut cand = self.rx_header;
          if let Some(dst) = cand.get_mut(self.rx_header_pos..FRAME_HEADER_LEN)
            && let Some(src) = remaining.get(..need)
          {
            dst.copy_from_slice(src);
          }
          let header = match decode_header(&cand) {
            Ok(h) => h,
            Err(fe) => {
              return self
                .core
                .fail_connection(fe.to_h2().unwrap_or(H2Error::ProtocolError));
            }
          };
          if header.length() == 0 && !self.can_dispatch_frame(header) {
            return if offset > 0 {
              Ok(offset)
            } else {
              Err(Error::WouldBlock)
            };
          }
          self.rx_header = cand;
          self.rx_header_pos = 0;
          offset = offset.saturating_add(need);
          self.validate_incoming_header(header)?;
          self.rx_active_header = Some(header);
          self.rx_payload_pos = 0;
        }
      }

      // 2b. Obtain full payload (zero-copy from `input` when contiguous, or
      // buffered into `rx_payload` when split across reads).
      let Some(header) = self.rx_active_header else {
        break;
      };
      let payload_len = match usize::try_from(header.length()) {
        Ok(n) => n,
        Err(_) => return self.core.fail_connection(H2Error::FrameSizeError),
      };
      let remaining = input.get(offset..).unwrap_or(&[]);
      if self.rx_payload_pos == 0 && remaining.len() >= payload_len {
        if !self.can_dispatch_frame(header) {
          return if offset > 0 {
            Ok(offset)
          } else {
            Err(Error::WouldBlock)
          };
        }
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
        if remaining.len() >= need && !self.can_dispatch_frame(header) {
          return if offset > 0 {
            Ok(offset)
          } else {
            Err(Error::WouldBlock)
          };
        }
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
        self.rx_payload.clear(self.core.streams.len() > 0);
        res?;
      }
    }

    Ok(offset)
  }

  fn mandatory_tx_reserve(&self, header: FrameHeader) -> usize {
    match header.frame_type() {
      // HEADERS, PUSH_PROMISE, CONTINUATION, and DATA never wait on TX space:
      // any owed peer-response RST_STREAM is queued in `owed_rsts` and flushed
      // as soon as `consume_transmit` frees room.
      FrameType::WindowUpdate
      | FrameType::RstStream
      | FrameType::GoAway
      | FrameType::Priority
      | FrameType::PriorityUpdate
      | FrameType::Unknown(_)
      | FrameType::Data
      | FrameType::Headers
      | FrameType::PushPromise
      | FrameType::Continuation => 0,
      FrameType::Settings => {
        if header.flags().contains(Flags::ACK) {
          0
        } else {
          FRAME_HEADER_LEN
        }
      }
      FrameType::Ping => {
        if header.flags().contains(Flags::ACK) {
          if matches!(self.core.shutdown, ShutdownState::DrainingPhase1 { .. }) {
            FRAME_HEADER_LEN + 8
          } else {
            0
          }
        } else {
          FRAME_HEADER_LEN + PING_PAYLOAD_LEN
        }
      }
    }
  }

  fn needs_event_slot(&self, header: FrameHeader) -> bool {
    match header.frame_type() {
      FrameType::Unknown(_) => false,
      FrameType::Priority => header.length() != 5,
      FrameType::Headers | FrameType::PushPromise | FrameType::Continuation => {
        header.flags().contains(Flags::END_HEADERS)
      }
      FrameType::Data
      | FrameType::Settings
      | FrameType::Ping
      | FrameType::RstStream
      | FrameType::WindowUpdate
      | FrameType::GoAway
      | FrameType::PriorityUpdate => true,
    }
  }

  fn can_dispatch_frame(&self, header: FrameHeader) -> bool {
    if header.frame_type().is_go_away() {
      let needed = 1usize
        .saturating_add(usize::try_from(self.core.concurrency.local_active()).unwrap_or(0))
        .min(BARE_EVENT_CAP);
      if self.core.events.free_slots() < needed {
        return false;
      }
    } else if self.needs_event_slot(header) && !self.core.events.has_space() {
      return false;
    }
    let reserve = self.mandatory_tx_reserve(header);
    reserve == 0 || self.core.tx.can_enqueue_control(reserve)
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

impl Connection<'_, Client> {
  /// Opens a new odd client request stream and queues its validated `HEADERS`
  /// (plus any `CONTINUATION` splits) atomically.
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
  /// `SETTINGS_NO_RFC7540_PRIORITIES = 1` (RFC 9218 §2.1.1).
  pub fn send_priority_update(
    &mut self,
    stream_id: StreamId,
    priority: Priority,
  ) -> Result<(), Error> {
    self.core.send_priority_update(stream_id, priority)
  }
}

impl Connection<'_, Server> {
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
  core: &mut Core<'_, Ro>,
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
        let (max_block, max_cont) = core.limits.continuation_caps_for(
          core.active_local_settings.max_header_list_size(),
          core.bare_continuation_cap,
        );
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
    RawFrame::Data(df) => core.handle_data(df, on_item),
    RawFrame::Headers(_) | RawFrame::PushPromise(_) | RawFrame::Continuation(_) => {
      let res = match continuation.push_frame(&raw) {
        Ok(AssemblyOutput::Complete(block)) => core.handle_assembled_block(block, on_item),
        Ok(AssemblyOutput::InProgress | AssemblyOutput::NotHeaderFrame) => return Ok(()),
        Err(ce) => core.fail_connection(ce.to_h2()),
      };
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      continuation.shrink_idle_buffer();
      res
    }
  }
}

impl<Ro: Role> Core<'_, Ro> {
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
      .effective_connection_window_size(self.bare_rx_frame_cap.is_none());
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
    if !self.pending_local_pings.has_capacity() {
      return Err(Error::WouldBlock);
    }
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
    if let Some(limit) = self.hpack_decoder.dynamic_table().max_capacity_limit()
      && desired.header_table_size() > limit
    {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        usize::try_from(desired.header_table_size()).unwrap_or(usize::MAX),
        usize::try_from(limit).unwrap_or(usize::MAX),
      )));
    }
    if let Some(rx_cap) = self.bare_rx_frame_cap {
      let desired_max_frame = usize::try_from(desired.max_frame_size()).unwrap_or(usize::MAX);
      if desired_max_frame > rx_cap {
        return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
          desired_max_frame,
          rx_cap,
        )));
      }
      if !Ro::IS_CLIENT {
        let desired_conc = desired
          .max_concurrent_streams()
          .map_or(usize::MAX, |v| usize::try_from(v).unwrap_or(usize::MAX));
        if desired_conc > BARE_PRIORITIZED_IDLE_CAP {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            desired_conc,
            BARE_PRIORITIZED_IDLE_CAP,
          )));
        }
      }
    }
    if let Some(stream_cap) = self.streams.capacity() {
      let desired_conc = desired
        .max_concurrent_streams()
        .map_or(usize::MAX, |v| usize::try_from(v).unwrap_or(usize::MAX));
      if desired_conc > stream_cap {
        return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
          desired_conc,
          stream_cap,
        )));
      }
    }
    let desired_list = desired
      .max_header_list_size()
      .map_or(usize::MAX, |v| usize::try_from(v).unwrap_or(usize::MAX));
    match &self.hpack_rx_scratch {
      HpackRxScratch::Bare(buf) => {
        let min_scratch =
          bare_min_rx_scratch(desired.max_header_list_size(), desired.header_table_size());
        if buf.len() < min_scratch {
          return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
            min_scratch,
            buf.len(),
          )));
        }
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      HpackRxScratch::Heap => {}
    }
    if let Some(cont_cap) = self.bare_continuation_cap
      && desired_list > cont_cap
    {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        desired_list,
        cont_cap,
      )));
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

  fn release_data(&mut self, stream_id: StreamId, bytes: u32) -> Result<(), Error> {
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
        let _ = entry.recv_window_mut().release(bytes);
      }
      self.try_flush_conn_window_update(false);
      self.try_flush_stream_window_update(stream_id, false);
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

  fn try_flush_owed_rsts(&mut self) {
    if self.closed || !self.started || self.owed_rsts.is_empty() {
      return;
    }
    while let Some((sid, code)) = self.owed_rsts.peek() {
      if !self.tx.can_enqueue_control(FRAME_HEADER_LEN + 4) {
        break;
      }
      let mut buf = [0u8; FRAME_HEADER_LEN + 4];
      let Ok(n) = encode_rst_stream(sid, code, &mut buf) else {
        let _ = self.owed_rsts.pop();
        continue;
      };
      let Some(slice) = buf.get(..n) else {
        let _ = self.owed_rsts.pop();
        continue;
      };
      match self.tx.queue_rst_stream_peer_response(sid, slice) {
        Ok(()) => {
          let _ = self.owed_rsts.pop();
        }
        Err(Error::WouldBlock) => break,
        Err(_) => {
          let _ = self.owed_rsts.pop();
        }
      }
    }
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
      let configured = self.limits.auto_window_update_threshold();
      let tx = &mut self.tx;
      let mut still_deferred = false;
      self.streams.for_each_mut(|sid, entry| {
        if !entry.state().can_recv_data() {
          return ControlFlow::Continue(());
        }
        let win = entry.recv_window();
        let threshold = effective_window_threshold(win, configured, force);
        if win.pending_update() < u64::from(threshold) {
          return ControlFlow::Continue(());
        }
        if !tx.can_enqueue_window_update() {
          still_deferred = true;
          return ControlFlow::Break(());
        }
        let mut win_copy = *win;
        if let Some(inc) = win_copy.take_window_update(threshold) {
          let mut buf = [0u8; FRAME_HEADER_LEN + 4];
          if let Ok(n) = encode_window_update(sid, inc, &mut buf)
            && let Some(slice) = buf.get(..n)
            && tx.queue_window_update(slice).is_ok()
          {
            *entry.recv_window_mut() = win_copy;
            if entry.recv_window().pending_update() > 0 {
              still_deferred = true;
            }
          } else {
            still_deferred = true;
            return ControlFlow::Break(());
          }
        }
        ControlFlow::Continue(())
      });
      self.deferred_stream_wu = still_deferred;
    }
    if !self.deferred_conn_wu && !self.deferred_stream_wu {
      self.forced_wu_flush = false;
    }
  }

  fn try_flush_conn_window_update(&mut self, force_all: bool) {
    let threshold = effective_window_threshold(
      &self.conn_recv_window,
      self.limits.auto_window_update_threshold(),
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
    let configured = self.limits.auto_window_update_threshold();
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
    if !self.tx.can_enqueue_control(FRAME_HEADER_LEN + 4) {
      return Err(Error::WouldBlock);
    }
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

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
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
    if self
      .tx
      .peer_triggered_pending()
      .saturating_add(self.owed_rsts.len_u32())
      >= self.limits.max_pending_control_frames()
    {
      return self.fail_connection(H2Error::EnhanceYourCalm);
    }
    match self.tx.check_peer_response_capacity(FRAME_HEADER_LEN) {
      Ok(true) => {}
      Ok(false) => return self.fail_connection(H2Error::InternalError),
      Err(code) => return self.fail_connection(code),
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
      #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
      let mut walks = 0u64;
      self.streams.for_each_mut(|_, entry| {
        #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
        {
          walks = walks.saturating_add(1);
        }
        let mut peak_check = *entry;
        if peak_check
          .apply_peer_initial_window_delta(old_initial, max_init)
          .is_err()
        {
          overflow = true;
          return ControlFlow::Break(());
        }
        if entry
          .apply_peer_initial_window_delta(old_initial, final_init)
          .is_err()
        {
          overflow = true;
          return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
      });
      #[cfg(all(test, any(feature = "alloc", feature = "std", feature = "no-atomic")))]
      {
        self.settings_window_walks = self.settings_window_walks.saturating_add(walks);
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
      self.streams.for_each_mut(|_, entry| {
        let _ = entry.apply_local_initial_window_delta(old_initial, new_initial);
        if entry.state().can_recv_data() && entry.recv_window().pending_update() > 0 {
          any_pending_after_delta = true;
        }
        ControlFlow::Continue(())
      });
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
    if self
      .tx
      .peer_triggered_pending()
      .saturating_add(self.owed_rsts.len_u32())
      >= self.limits.max_pending_control_frames()
    {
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

  fn handle_data<F>(&mut self, frame: DataFrame<'_>, on_item: &mut F) -> Result<(), Error>
  where
    F: FnMut(InboundItem<'_>),
  {
    let sid = frame.stream_id();
    let payload_len = u32::try_from(frame.payload().len()).unwrap_or(u32::MAX);
    let flow_controlled_len = frame.flow_controlled_len();
    let end_stream = frame.end_stream();

    if self.streams.get(sid).is_some() {
      if self
        .conn_recv_window
        .receive_data(flow_controlled_len, end_stream)
        .is_err()
      {
        return self.fail_connection(H2Error::FlowControlError);
      }
      let Some(entry) = self.streams.get_mut(sid) else {
        return Ok(());
      };
      let before = entry.state();
      let initiated_by_peer = entry.initiated_by_peer();
      match entry.on_recv_data(Ro::IS_CLIENT, payload_len, flow_controlled_len, end_stream) {
        Ok(RecvDisposition::Process) => {
          let after = entry.state();
          let pad_bytes = flow_controlled_len.saturating_sub(payload_len);
          if pad_bytes > 0 {
            let _ = entry.recv_window_mut().release(pad_bytes);
            let _ = self.conn_recv_window.release(pad_bytes);
          }
          let unread = entry.recv_window().unconsumed();
          self
            .concurrency
            .record_transition(initiated_by_peer, before, after);
          let stream_exhausted_with_pending = !after.is_closed()
            && entry.recv_window().available() <= 0
            && entry.recv_window().pending_update() > 0;
          self.retire_if_closed(sid, after, unread);
          if pad_bytes > 0
            || (self.conn_recv_window.available() <= 0
              && self.conn_recv_window.pending_update() > 0)
          {
            self.try_flush_conn_window_update(false);
          }
          if pad_bytes > 0 || stream_exhausted_with_pending {
            self.try_flush_stream_window_update(sid, false);
          }
          if payload_len > 0 || end_stream {
            on_item(InboundItem::Data(DataItem::new(
              sid,
              frame.payload(),
              end_stream,
            )));
          }
          return Ok(());
        }
        Ok(RecvDisposition::Ignore) => {
          self.release_and_try_replenish_conn_window(flow_controlled_len);
          return Ok(());
        }
        Err(se) => {
          // Emit mandatory RST_STREAM first, then opportunistically replenish
          // connection window (retaining pending_update if TX is full).
          let res = self.handle_stream_error(sid, se);
          self.release_and_try_replenish_conn_window(flow_controlled_len);
          return res;
        }
      }
    }

    if let Some(reason) = self.closed_history.get(sid) {
      return match reason {
        ClosedReason::ResetLocalWhileOpen | ClosedReason::GoAwayExcluded => {
          if self
            .conn_recv_window
            .receive_data(flow_controlled_len, end_stream)
            .is_err()
          {
            return self.fail_connection(H2Error::FlowControlError);
          }
          self.release_and_try_replenish_conn_window(flow_controlled_len);
          Ok(())
        }
        ClosedReason::EndStream
        | ClosedReason::ResetLocalAfterRemoteEnd
        | ClosedReason::ResetRemote => self.fail_connection(H2Error::StreamClosed),
      };
    }

    if self.is_evicted_local_reset(sid) || self.is_post_local_goaway_peer_stream(sid) {
      if self
        .conn_recv_window
        .receive_data(flow_controlled_len, end_stream)
        .is_err()
      {
        return self.fail_connection(H2Error::FlowControlError);
      }
      self.release_and_try_replenish_conn_window(flow_controlled_len);
      return Ok(());
    }

    match self.id_tracker.classify_absent(sid) {
      AbsentStreamState::Connection
      | AbsentStreamState::PeerIdle
      | AbsentStreamState::LocalIdle => self.fail_connection(H2Error::ProtocolError),
      AbsentStreamState::Closed => self.fail_connection(H2Error::StreamClosed),
    }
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
    let outcome = decode_and_validate_block(
      &mut self.hpack_decoder,
      &mut self.hpack_rx_scratch,
      block.block(),
      sid,
      plan,
      on_item,
    );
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
            let store_full = self
              .streams
              .capacity()
              .is_some_and(|cap| self.streams.len() >= cap);
            if combined_active >= self.concurrency.peer_max_from_local() || store_full {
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
        // honest peer may exceed it: the stream ends, but this does not count
        // as a stream error caused by the peer.
        let code = H2Error::EnhanceYourCalm;
        match plan {
          HeaderPlan::NewPeerRequest { .. } => {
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
          let mut entry = StreamEntry::new_idle(
            true,
            self.peer_settings.initial_window_size(),
            self.active_local_settings.initial_window_size(),
          )
          .map_err(|_| Error::Protocol(H2Error::InternalError))?;
          let before = entry.state();
          match entry.on_recv_headers(false, meta, end_stream) {
            Ok(RecvDisposition::Process) => {
              let after = entry.state();
              if self.streams.insert(sid, entry).is_err() {
                let reason = if end_stream {
                  ClosedReason::ResetLocalAfterRemoteEnd
                } else {
                  ClosedReason::ResetLocalWhileOpen
                };
                self.record_closed(sid, reason, 0);
                self.queue_rst_stream_peer_response(sid, H2Error::RefusedStream)?;
                let ev = StreamErrorEvent::new(sid, H2Error::RefusedStream);
                self.events.push(Event::StreamError(ev));
                on_item(InboundItem::HeadersRejected(ev));
                return Ok(());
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

  fn prepare_send_data(
    &mut self,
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
    let mut max_sendable = flow_max;
    if let Some(free_stream) = self.tx.bare_free_stream_bytes() {
      if data_len == 0 {
        if end_stream && free_stream < FRAME_HEADER_LEN {
          return Err(Error::WouldBlock);
        }
      } else if free_stream <= FRAME_HEADER_LEN {
        return Err(Error::WouldBlock);
      } else {
        max_sendable = max_sendable.min(free_stream.saturating_sub(FRAME_HEADER_LEN));
      }
    }

    let (chunk_len, chunk_end_stream) = if data_len == 0 {
      (0usize, end_stream)
    } else {
      let take = data_len.min(max_sendable);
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

    if chunk_len > 0 || chunk_end_stream {
      let wire_len = FRAME_HEADER_LEN.saturating_add(chunk_len);
      if !self.tx.can_enqueue_stream(wire_len) {
        return Err(Error::WouldBlock);
      }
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
    end_stream: bool,
    encoded_upper: usize,
    expected_digest: FieldDigest,
  ) -> Result<(), Error> {
    let peer_max_frame = self.peer_settings.max_frame_size();
    let max_frag = usize::try_from(peer_max_frame).unwrap_or(16_384).max(1);
    let max_tx_bytes = framed_header_block_len(encoded_upper, max_frag)?;
    if let Some(tx_cap) = self.tx.bare_max_stream_bytes()
      && max_tx_bytes > tx_cap
    {
      return Err(Error::BufferTooSmall(BufferTooSmallDetail::new(
        max_tx_bytes,
        tx_cap,
      )));
    }
    if !self.tx.can_enqueue_stream(max_tx_bytes) {
      return Err(Error::WouldBlock);
    }
    self.hpack_tx_scratch.check_capacity(encoded_upper)?;

    match &mut self.hpack_tx_scratch {
      HpackTxScratch::Bare(buf) => {
        let mut at = 0usize;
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
          let Some(dst) = buf.get_mut(at..) else {
            enc_err = Some(HpackError::Buffer(BufferTooSmallDetail::new(
              at.saturating_add(1),
              buf.len(),
            )));
            return;
          };
          match self
            .hpack_encoder
            .encode_field(field.name(), field.value(), policy, dst)
          {
            Ok(written) => at = at.saturating_add(written),
            Err(e) => enc_err = Some(e),
          }
        });
        if iter_res.is_err() || enc_err.is_some() {
          if at > 0 || self.hpack_encoder.is_invalidated() {
            self.hpack_encoder.invalidate();
            return self.fail_connection(H2Error::InternalError);
          }
          iter_res?;
          if let Some(e) = enc_err {
            return Err(hpack_encode_err(e));
          }
        }
        if count_exceeded || seen_digest != expected_digest {
          if at > 0 || self.hpack_encoder.is_invalidated() {
            self.hpack_encoder.invalidate();
            return self.fail_connection(H2Error::InternalError);
          }
          return Err(Error::InvalidState(
            "Headers::for_each yielded different fields between passes",
          ));
        }
        if at == 0 {
          match self.hpack_encoder.flush_table_size_updates(buf) {
            Ok(written) => at = written,
            Err(e) => return Err(hpack_encode_err(e)),
          }
        }
        let encoded = buf
          .get(..at)
          .ok_or(Error::InvalidState("HPACK scratch slice out of bounds"))?;
        if let Err(err) =
          self
            .tx
            .queue_header_block_bare(stream_id, encoded, end_stream, peer_max_frame)
        {
          if at > 0 {
            self.hpack_encoder.invalidate();
            return self.fail_connection(H2Error::InternalError);
          }
          return Err(err);
        }
        Ok(())
      }
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      HpackTxScratch::Heap(vec) => {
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
          if let Err(e) =
            self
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
    }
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

  fn release_and_try_replenish_conn_window(&mut self, bytes: u32) {
    if bytes == 0 {
      return;
    }
    let _ = self.conn_recv_window.release(bytes);
    self.try_flush_conn_window_update(false);
  }

  fn queue_window_update_local(&mut self, sid: StreamId, increment: u32) -> Result<(), Error> {
    let mut buf = [0u8; FRAME_HEADER_LEN + 4];
    let n = encode_window_update(sid, increment, &mut buf)
      .map_err(|_| Error::InvalidState("WINDOW_UPDATE encoding failed"))?;
    let slice = buf
      .get(..n)
      .ok_or(Error::InvalidState("WINDOW_UPDATE slice out of bounds"))?;
    self.tx.queue_window_update(slice)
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
    self.try_flush_owed_rsts();
    let total_pending = self
      .tx
      .peer_triggered_pending()
      .saturating_add(self.owed_rsts.len_u32());
    if total_pending >= self.limits.max_pending_control_frames() {
      return self.fail_connection(H2Error::EnhanceYourCalm);
    }
    if !self.owed_rsts.is_empty() {
      if self.owed_rsts.push(sid, code) {
        return Ok(());
      }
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
      Err(Error::WouldBlock) => {
        if self.owed_rsts.push(sid, code) {
          Ok(())
        } else {
          self.fail_connection(H2Error::EnhanceYourCalm)
        }
      }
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

impl Core<'_, Client> {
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
    if self
      .streams
      .capacity()
      .is_some_and(|cap| self.streams.len() >= cap)
    {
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
      if combined >= self.concurrency.local_max_from_peer()
        || (!already_tracked && !self.prioritized_idle.has_capacity())
      {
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

impl Core<'_, Server> {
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
  scratch: &mut HpackRxScratch<'_>,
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
      let res = run_hpack_decode(decoder, scratch, block, |_| {});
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
      let res = run_hpack_decode(decoder, scratch, block, |field| {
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
      let res = run_hpack_decode(decoder, scratch, block, |field| {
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

fn run_hpack_decode<F>(
  decoder: &mut HpackDecoder<'_>,
  scratch: &mut HpackRxScratch<'_>,
  block: &[u8],
  on_field: F,
) -> Result<DecodeStatus, HpackError>
where
  F: FnMut(HeaderField<'_>),
{
  match scratch {
    HpackRxScratch::Bare(buf) => decoder.decode_into(block, buf, on_field),
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    HpackRxScratch::Heap => decoder.decode(block, on_field),
  }
}

/// Returns the smallest bare HPACK decode scratch for a header list limit of
/// `list_size` (`None` is unlimited) and a decoder table of `table_size`
/// octets: `max(list_size, table_size, 4_096) - 32`.
///
/// A field within the list limit must decode, and a field over it that still
/// fits the dynamic table must be inserted to keep the table in step with the
/// peer; the decoder table is `4_096` octets until our first `SETTINGS` is
/// acknowledged (RFC 9113 §6.5.2).
fn bare_min_rx_scratch(list_size: Option<u32>, table_size: u32) -> usize {
  let list = list_size.map_or(usize::MAX, |v| usize::try_from(v).unwrap_or(usize::MAX));
  let table = usize::try_from(table_size.max(DEFAULT_HEADER_TABLE_SIZE)).unwrap_or(usize::MAX);
  list.max(table).saturating_sub(ENTRY_OVERHEAD)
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

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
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

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[inline]
fn shrink_tx_scratch(vec: &mut std::vec::Vec<u8>) {
  vec.clear();
  if vec.capacity() > crate::hpack::IDLE_BUF_SHRINK_THRESHOLD {
    crate::hpack::try_shrink_exact(vec, crate::hpack::IDLE_BUF_SHRINK_THRESHOLD);
  }
}

#[inline]
fn hpack_init_err(err: HpackError) -> Error {
  match err {
    HpackError::Buffer(detail) => Error::BufferTooSmall(detail),
    _ => Error::InvalidState("HPACK dynamic table initialization failed"),
  }
}

#[inline]
fn hpack_encode_err(err: HpackError) -> Error {
  match err {
    HpackError::Buffer(detail) => Error::BufferTooSmall(detail),
    other => Error::Protocol(other.to_h2()),
  }
}
