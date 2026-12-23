//! The top-level connection state machine: the Sans-I/O core a driver wraps to
//! run one HTTP/3 Extended-CONNECT tunnel (RFC 9114/9204/9220).
//!
//! The connection owns no I/O. It produces [`Transmit`]s (bytes the driver
//! writes on QUIC streams) and [`Event`]s (lifecycle signals), and it consumes
//! inbound stream bytes via [`handle_stream`](Connection::handle_stream). The
//! driver opens the QUIC streams the core asks for and reports their ids back
//! via [`provide_stream`](Connection::provide_stream); the core never mints
//! stream ids.
//!
//! # Role
//!
//! Both roles begin with [`start`](Connection::start), which enqueues the control
//! stream (carrying our SETTINGS) and the pair of idle QPACK streams (the dynamic
//! table is disabled). The client then sends its CONNECT request with
//! [`open_with`](Connection::open_with) — but only *after* the peer's SETTINGS
//! have arrived, so the RFC 8441 opt-in and the peer's
//! `MAX_FIELD_SECTION_SIZE` can be checked synchronously at send time. The server
//! accepts the request with [`accept_with`](Connection::accept_with). The
//! bidirectional request stream then carries the CONNECT HEADERS exchange
//! followed by the DATA tunnel.
//!
//! # Client flow
//!
//! 1. [`start`](Connection::start), then pump [`poll_transmit`](Connection::poll_transmit)
//!    to open the control + QPACK streams.
//! 2. Feed inbound bytes via [`handle_stream`](Connection::handle_stream) until
//!    [`peer_settings`](Connection::peer_settings) is `Some` (the peer's
//!    control-stream SETTINGS were decoded — there is no separate event for this).
//! 3. [`open_with`](Connection::open_with) the CONNECT request. It returns
//!    [`Error::WouldBlock`] if the peer's SETTINGS have not arrived yet (pump more
//!    and retry), [`Error::ExtendedConnectUnsupported`] if the peer did not opt in
//!    to Extended CONNECT, or [`Error::FieldSectionTooLarge`] if the request
//!    exceeds the peer's advertised `MAX_FIELD_SECTION_SIZE`; otherwise it enqueues
//!    the request HEADERS.
//!
//! # Scope
//!
//! The core stays HTTP-status- and WebSocket-agnostic: it reports the peer's
//! HEADERS as a [`Frame::Request`] / [`Frame::Response`] and lets the driver
//! validate the `:status` / `:protocol`. "Established" here means the CONNECT
//! HEADERS exchange completed, not that any particular status was seen.

mod queue;

use core::marker::PhantomData;

use derive_more::IsVariant;
use queue::{BoundedQueue, GoAwayTx, PendingResets, TX_CAP, TxError, TxRing};

use crate::{
  Error, HeaderSet,
  error::H3Error,
  event::{
    Event, OriginInfo, PriorityTarget, PriorityUpdate, ROLE_COUNT, StreamId, StreamKind,
    StreamRole, Transmit,
  },
  frame::{self, FrameType},
  headers::Headers,
  origin::{self, OriginValidator, PeerOrigins},
  qpack,
  settings::Settings,
  stream::{AdvanceError, Advanced, BodyPhase, HeadersKind, ReqBufAlloc, Stream},
  stream_store::{StreamStore, sealed::StoreToken},
  validate::{self, MessageKind},
  varint,
};
use http_semantics::priority::Priority;

#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
use crate::stream_store::{ArraySlot, ArrayStore};

pub use crate::stream::DefaultReqBuf;
pub use queue::{DefaultEventBuf, DefaultTxBuf};

mod sealed {
  pub trait Sealed {}
  pub trait SealedMode {}
}

/// Marker for the connection role (client or server). Sealed: only [`Client`]
/// and [`Server`] implement it.
pub trait Role: sealed::Sealed {
  /// True for the client role.
  const IS_CLIENT: bool;
}

/// Client role marker.
pub struct Client;

/// Server role marker.
pub struct Server;

impl sealed::Sealed for Client {}
impl sealed::Sealed for Server {}
impl Role for Client {
  const IS_CLIENT: bool = true;
}
impl Role for Server {
  const IS_CLIENT: bool = false;
}

/// Compile-time marker for whether a [`Connection`] is a single CONNECT tunnel
/// ([`Tunnel`]) or a general HTTP/3 endpoint ([`General`]). Sibling to [`Role`]:
/// it is a type-state parameter (`Mo`) of [`Connection`], not a runtime value, so
/// mixing the tunnel and general APIs is a COMPILE error. Sealed: only [`Tunnel`]
/// and [`General`] implement it.
///
/// `IS_TUNNEL` is the single source of truth for the connection's two per-stream
/// identity splits:
///
/// - **error scope** (RFC 9114 §4.1.2): a protocol violation on a [`Tunnel`]
///   connection is connection-fatal (one tunnel = one connection); on a
///   [`General`] connection it is a stream-scoped `RESET_STREAM`.
/// - **establishment**: on a [`Tunnel`] connection the tunnel stream's valid final
///   response derives the connection-level [`Event::Established`] + `Phase::Open`;
///   on a [`General`] connection establishment is purely per-stream (it gates
///   `Frame::Data` and emits no connection event).
pub trait Mode: sealed::SealedMode {
  /// True for the CONNECT-tunnel marker ([`Tunnel`]); false for [`General`].
  const IS_TUNNEL: bool;
}

/// Connection marker: a single CONNECT tunnel. The default `Mo` of
/// [`Connection`] (so `Connection<'…, Client>` is the shipped tunnel). A protocol
/// violation is connection-fatal and the tunnel's final response establishes the
/// whole connection. See [`Mode`].
pub struct Tunnel;

/// Connection marker: a general HTTP/3 endpoint (the multi-stream
/// request/response API). A per-stream protocol violation resets just that stream
/// (RFC 9114 §4.1.2) and establishment is per-stream (no connection event). See
/// [`Mode`].
pub struct General;

impl sealed::SealedMode for Tunnel {}
impl sealed::SealedMode for General {}
impl Mode for Tunnel {
  const IS_TUNNEL: bool = true;
}
impl Mode for General {
  const IS_TUNNEL: bool = false;
}

/// The uni-stream type byte for the HTTP/3 control stream (RFC 9114 §6.2.1).
const STREAM_TYPE_CONTROL: u64 = 0x00;
/// The uni-stream type byte for an HTTP/3 push stream (RFC 9114 §6.2.2). We never
/// enable server push, so receiving one is `H3_ID_ERROR`.
const STREAM_TYPE_PUSH: u64 = 0x01;
/// The uni-stream type byte for the QPACK encoder stream (RFC 9204 §4.2).
const STREAM_TYPE_QPACK_ENC: u64 = 0x02;
/// The uni-stream type byte for the QPACK decoder stream (RFC 9204 §4.2).
const STREAM_TYPE_QPACK_DEC: u64 = 0x03;

/// Whether a client's unsolicited `RESET_STREAM` error code on an observed `General`
/// request stream is a valid client-side stream-abort code (RFC 9114 §§4.1.1, 8–8.1).
///
/// Only stream-applicable codes that a client may initiate on a non-CONNECT request
/// stream match here: `H3_GENERAL_PROTOCOL_ERROR`, `H3_INTERNAL_ERROR`,
/// `H3_EXCESSIVE_LOAD`, `H3_REQUEST_CANCELLED`, and `H3_MESSAGE_ERROR`.
///
/// `H3_NO_ERROR` (`0x0100`), reserved/GREASE codes (`0x1f * N + 0x21`), unknown codes,
/// server-only codes (`H3_REQUEST_REJECTED`, `H3_REQUEST_INCOMPLETE`,
/// `H3_VERSION_FALLBACK`), CONNECT-only (`H3_CONNECT_ERROR`), and connection-only
/// framing / control / QPACK codes (`0x0103..=0x0106`, `0x0108..=0x010a`,
/// `0x0200..=0x0202`) are treated as equivalent to `H3_NO_ERROR` per RFC 9114 §8 so a
/// server delivering an early response preserves its queued response DATA and FIN.
const fn is_client_request_abort_code(code: u64) -> bool {
  matches!(
    code,
    0x0033 // H3_DATAGRAM_ERROR (RFC 9297 §2)
      | 0x0101 // H3_GENERAL_PROTOCOL_ERROR
      | 0x0102 // H3_INTERNAL_ERROR
      | 0x0107 // H3_EXCESSIVE_LOAD
      | 0x010c // H3_REQUEST_CANCELLED
      | 0x010e // H3_MESSAGE_ERROR
  )
}

/// Heap-backed FIFO queue of outbound framed RFC 9297 HTTP Datagrams, wrapped
/// in a dedicated struct so `Option<Box<DatagramTxQueue>>` stays 8 bytes inline
/// on `Connection` without tripping `clippy::box_collection`.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
struct DatagramTxQueue(std::collections::VecDeque<(StreamId, crate::backend::DataBuf)>);

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl DatagramTxQueue {
  fn new() -> Self {
    Self(std::collections::VecDeque::new())
  }

  fn len(&self) -> usize {
    self.0.len()
  }

  fn clear(&mut self) {
    self.0.clear();
  }

  fn retain(&mut self, f: impl FnMut(&(StreamId, crate::backend::DataBuf)) -> bool) {
    self.0.retain(f);
  }

  fn push_back(&mut self, item: (StreamId, crate::backend::DataBuf)) {
    self.0.push_back(item);
  }

  fn pop_front(&mut self) -> Option<(StreamId, crate::backend::DataBuf)> {
    self.0.pop_front()
  }
}

/// Lazily allocated heap-tier extension state for optional HTTP/3 extensions
/// (outbound HTTP/3 Datagram FIFO queue, RFC 9114 Server Push tracker, client
/// push header-buffer factory, and RFC 9204 QPACK dynamic table pair), grouped
/// behind one `Option<Box<HeapExtras<ReqBuf>>>` so `Connection` pays only 8
/// inline bytes (zero on bare `no_std`) and zero heap allocation unless an
/// extension is used.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
struct HeapExtras<ReqBuf> {
  dgram_tx: DatagramTxQueue,
  push: Option<std::boxed::Box<crate::push::PushTracker>>,
  /// Installed by `set_max_push_id` so `open_inbound_push_stream` can allocate
  /// fresh `HDR_CAP` header buffers without adding crate-private `ReqBufAlloc`
  /// to the public `handle_stream` signature.
  push_buf_factory: Option<fn() -> ReqBuf>,
  /// Optional RFC 9204 QPACK dynamic table encoder/decoder bundle.
  qpack: Option<std::boxed::Box<qpack::DynamicQpack>>,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl<ReqBuf> HeapExtras<ReqBuf> {
  fn new() -> Self {
    Self {
      dgram_tx: DatagramTxQueue::new(),
      push: None,
      push_buf_factory: None,
      qpack: None,
    }
  }

  fn push_ref(&self) -> Option<&crate::push::PushTracker> {
    self.push.as_deref()
  }

  fn push_mut(&mut self) -> &mut crate::push::PushTracker {
    self
      .push
      .get_or_insert_with(|| std::boxed::Box::new(crate::push::PushTracker::new()))
  }

  fn qpack_ref(&self) -> Option<&qpack::DynamicQpack> {
    self.qpack.as_deref()
  }

  fn qpack_mut(&mut self) -> Option<&mut qpack::DynamicQpack> {
    self.qpack.as_deref_mut()
  }
}

/// Capacity for accumulating the peer control stream's SETTINGS frame *payload*.
///
/// Generous on purpose: a conforming peer may carry many settings plus
/// unknown/GREASE extension settings (RFC 9114 §7.2.4.1 / §9), so a tighter bound
/// would reject legal payloads and break interop. A SETTINGS payload that *still*
/// exceeds this bound is treated as implausibly large and rejected with
/// [`H3Error::ExcessiveLoad`] (an excessive-load policy — "this SETTINGS frame is
/// too big"), never [`H3Error::FrameError`] (which would mean "malformed") and
/// never a panic. Decoding still uses [`Settings::decode_payload`] over the
/// buffered payload.
pub const CTRL_CAP: usize = 1024;

/// Bytes available to one queued transmit.
///
/// The public alias of the internal `queue::TX_CAP`.
pub const TX_SLOT_CAP: usize = queue::TX_CAP;

/// Total byte storage needed by the default transmit ring.
pub const TX_BYTES_CAP: usize = queue::TX_BYTES_CAP;

/// Maximum number of outbound RFC 9297 HTTP Datagrams buffered on heap tiers
/// before `Connection::send_datagram` returns [`Error::WouldBlock`].
///
/// Named in plain code rather than linked on `no_std` bare builds where
/// `send_datagram` does not exist (bare callers use
/// [`Connection::encode_datagram`] directly).
pub const MAX_QUEUED_DATAGRAMS: usize = 64;

/// Lifecycle-event queue slots needed by the default connection.
///
/// The public alias of the internal `queue::EVENT_CAP`.
pub const EVENT_QUEUE_CAP: usize = queue::EVENT_CAP;

/// Default control-stream SETTINGS payload storage.
///
/// With `std` or `alloc`, the default connection stores this in a heap-backed
/// `Vec<u8>` so the default owned `Connection` stays small.
#[cfg(any(feature = "std", feature = "alloc"))]
pub type DefaultCtrlBuf<'a> = std::vec::Vec<u8>;

/// Default control-stream SETTINGS payload storage.
///
/// With no allocator available, the default is borrowed caller-owned storage so
/// borrowed connections stay small. Construct it with
/// [`Connection::with_buffers`].
#[cfg(not(any(feature = "std", feature = "alloc")))]
pub type DefaultCtrlBuf<'a> = &'a mut [u8];

#[cfg(any(feature = "std", feature = "alloc"))]
fn default_ctrl_buf() -> DefaultCtrlBuf<'static> {
  std::vec![0u8; CTRL_CAP]
}

/// The largest a frame header (type varint + length varint) can be: two 8-byte
/// QUIC varints. Mirrors the request FSM's bound.
const CTRL_HDR_CAP: usize = 16;

/// Payload of [`Frame::PushPromise`]: the promised Push ID and the validated
/// promised request field section (RFC 9114 §7.2.5).
pub struct PushPromise<'a> {
  push_id: u64,
  headers: HeaderSet<'a>,
}

impl<'a> PushPromise<'a> {
  /// The promised Push ID.
  #[inline]
  pub const fn push_id(&self) -> u64 {
    self.push_id
  }

  /// Borrows the validated promised request field section.
  #[inline]
  pub const fn headers(&self) -> &HeaderSet<'a> {
    &self.headers
  }

  /// Mutably borrows the validated promised request field section for iteration.
  #[inline]
  pub const fn headers_mut(&mut self) -> &mut HeaderSet<'a> {
    &mut self.headers
  }

  /// Consumes this payload and returns the validated promised request field
  /// section.
  #[inline]
  pub fn into_headers(self) -> HeaderSet<'a> {
    self.headers
  }
}

impl core::fmt::Debug for PushPromise<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("PushPromise")
      .field("push_id", &self.push_id)
      .finish_non_exhaustive()
  }
}

/// A decoded frame yielded by [`Frames`]: the peer's request/response HEADERS, a
/// trailing HEADERS section (trailers), or a chunk of DATA. Borrows the
/// `handle_stream` scratch/input and is invalidated by the next [`Frames::next`].
//
// `Unwrap`/`TryUnwrap` are NOT derived: `derive_more` cannot generate them for a
// struct variant (`Response { .. }`) — it panics at derive time (exactly what bit
// `StreamItem`). `IsVariant` (unit-of-work predicates) handles every variant; the
// driver `match`es to bind the payload.
#[derive(IsVariant)]
#[non_exhaustive]
pub enum Frame<'a> {
  /// The peer's request HEADERS (server side): the leading field section.
  Request(HeaderSet<'a>),
  /// The peer's response HEADERS (client side): a leading field section.
  Response {
    /// Whether this is an interim (1xx informational) response, decided by the
    /// `:status` pseudo-header. `true` means more responses follow (one or more
    /// interim 1xx then exactly one final); `false` is the final response.
    interim: bool,
    /// The decoded response field section.
    headers: HeaderSet<'a>,
  },
  /// A trailing HEADERS section (trailers) after the body, in either direction.
  Trailers(HeaderSet<'a>),
  /// A server-sent RFC 9114 §7.2.5 `PUSH_PROMISE` frame on a client
  /// [`General`] request stream carrying the promised Push ID and the
  /// validated promised request field section.
  ///
  /// Promises whose Push ID was already cancelled or sits at or above the
  /// client's `GOAWAY` push ID are validated and skipped rather than surfaced.
  /// Duplicate promises for an active Push ID are compared by an order-sensitive
  /// 128-bit digest to detect accidental differences (RFC 9114 §7.2.5).
  PushPromise(PushPromise<'a>),
  /// A chunk of DATA-frame payload (body / tunnel bytes). Yielded ONLY once the
  /// stream is established (the final response sent/seen; the CONNECT exchange
  /// completed). EVERY DATA-frame occurrence —
  /// including a zero-length one — passes the establishment gate, on BOTH the yield
  /// path ([`Frames::next`]) and the drop-drain (a dropped [`Frames`] cannot smuggle
  /// premature DATA past the gate): premature DATA — on the server before
  /// [`accept_with`](Connection::accept_with) sent the 2xx, or on any
  /// request stream whose tunnel was never established — is a malformed message
  /// ([`H3Error::MessageError`], RFC 9114 §4.4 / §4.1.2), terminal, and fails the
  /// connection instead of surfacing here or being silently discarded. An ESTABLISHED
  /// zero-length DATA frame is a real occurrence that is consumed but NOT surfaced as
  /// an empty `Frame::Data` (it carries no tunnel bytes). A post-`Open` half-close
  /// still delivers peer DATA.
  Data(&'a [u8]),
}

/// The per-stream LOCAL send half-FSM: the single source of truth for what the
/// local endpoint may legally enqueue NEXT on a stream, so no public-call sequence
/// can put protocol-invalid frame ordering on the wire (RFC 9114 §4.1 / §4.1.2).
/// Every send guard validates against it and every successful send transitions it.
/// It is orthogonal to the inbound recv FSM and to the PEER's half-close
/// (`peer_closed`).
///
/// The legal sequence is role-shaped (the role is `Ro::IS_CLIENT`, so one enum
/// covers both; a server entry never holds [`RequestSent`](Self::RequestSent) and a
/// client entry never holds [`Idle`](Self::Idle) / [`FinalSent`](Self::FinalSent)):
///
/// - **Server response side:** [`Idle`](Self::Idle) (no leading section yet, or only
///   interim 1xx leading sections — both reject body / trailers / FIN) → a FINAL
///   response (a 2xx–5xx [`send_response`](Connection::send_response), or the tunnel
///   [`accept_with`](Connection::accept_with) 2xx) moves to
///   [`FinalSent`](Self::FinalSent), after which body / trailers may flow; interim 1xx
///   responses are allowed only while [`Idle`](Self::Idle) (none after the final).
/// - **Client request side:** [`RequestSent`](Self::RequestSent) (set at registration —
///   the request HEADERS are already enqueued) allows request body BEFORE any response,
///   with NO server-style final-response gate.
/// - **Both roles:** a trailing section ([`send_trailers`](Connection::send_trailers))
///   moves to [`TrailersSent`](Self::TrailersSent), which rejects any further body /
///   trailers (RFC 9114: at most one trailing section, nothing after it but the FIN);
///   [`finish`](Connection::finish) moves to [`Closed`](Self::Closed), after which
///   nothing may follow the FIN.
#[derive(Clone, Copy, Eq, PartialEq)]
enum SendState {
  /// SERVER, no FINAL response sent yet (the start state, and the state across zero or
  /// more interim 1xx responses). Body / trailers / FIN are rejected here (premature
  /// DATA / a FIN before the response — RFC 9114 §4.1); only another
  /// [`send_response`](Connection::send_response) (interim or the one final) /
  /// [`accept_with`](Connection::accept_with) is legal. Never held by a client entry.
  Idle,
  /// CLIENT, request HEADERS enqueued (set at stream registration). Request body /
  /// trailers / FIN are all legal here, BEFORE any response — the client has no
  /// final-response gate. Never held by a server entry.
  RequestSent,
  /// SERVER, the FINAL response leading section has been sent (a 2xx–5xx
  /// [`send_response`](Connection::send_response) or the tunnel
  /// [`accept_with`](Connection::accept_with) 2xx). Body / trailers / FIN may now flow;
  /// a further [`send_response`](Connection::send_response) (interim OR final) is
  /// rejected (at most one final, none after it). Never held by a client entry.
  FinalSent,
  /// A trailing HEADERS section has been sent (either role). Only
  /// [`finish`](Connection::finish) is legal now — further body / trailers are rejected
  /// (at most one trailing section, and nothing follows it but the FIN).
  TrailersSent,
  /// [`finish`](Connection::finish) enqueued the terminating FIN (either role). The
  /// terminal state: every further local send is rejected (nothing follows the FIN).
  Closed,
}

impl SendState {
  /// Whether body / trailers may be enqueued in this state: the CLIENT request body
  /// window ([`RequestSent`](Self::RequestSent)) or the SERVER post-final-response
  /// window ([`FinalSent`](Self::FinalSent)). [`Idle`](Self::Idle) (server pre-final),
  /// [`TrailersSent`](Self::TrailersSent), and [`Closed`](Self::Closed) reject them.
  const fn can_send_body(self) -> bool {
    matches!(self, Self::RequestSent | Self::FinalSent)
  }
}

/// Which general per-stream send a [`guard_send_on`](Connection::guard_send_on) call is
/// validating against the [`SendState`], so the one guard can apply the right transition
/// rule: a DATA body, a trailing HEADERS section, or the terminating FIN.
#[derive(Clone, Copy, Eq, PartialEq)]
enum SendOp {
  /// A DATA-frame body chunk ([`send_data_on`](Connection::send_data_on)).
  Body,
  /// A trailing HEADERS section ([`send_trailers`](Connection::send_trailers)).
  Trailers,
  /// The terminating empty FIN ([`finish`](Connection::finish)).
  Finish,
}

/// Per-slot recv-FSM wrapper for [`StreamEntry`], shared across all storage tiers.
///
/// A live request stream holds its [`Stream`] recv FSM. When a peer `RESET_STREAM`
/// aborts a `General` stream whose local send half has not yet finished on the wire,
/// the slot transitions in place to `CancelPending`: any HEADERS accumulator buffer is
/// immediately recycled (`req_seed`) or dropped (heap unseeded), the slot remains
/// counted in `streams` until `poll_transmit` emits `RESET_STREAM(H3_REQUEST_CANCELLED)`
/// (matching RFC 9000 §4.6 stream accounting with no secondary heap queue), and slots
/// link into an O(1) FIFO intrusive list by stable 1-based slot index
/// (`Connection::cancel_head`..`cancel_tail`).
enum StreamSlotFsm<'req, ReqBuf> {
  Live(Stream<'req, ReqBuf>),
  CancelPending {
    next: Option<core::num::NonZeroUsize>,
  },
}

impl<'req, ReqBuf> StreamSlotFsm<'req, ReqBuf> {
  const fn live(fsm: Stream<'req, ReqBuf>) -> Self {
    Self::Live(fsm)
  }

  const fn is_cancel_pending(&self) -> bool {
    matches!(self, Self::CancelPending { .. })
  }

  const fn as_ref(&self) -> Option<&Stream<'req, ReqBuf>> {
    match self {
      Self::Live(fsm) => Some(fsm),
      Self::CancelPending { .. } => None,
    }
  }

  fn as_mut(&mut self) -> Option<&mut Stream<'req, ReqBuf>> {
    match self {
      Self::Live(fsm) => Some(fsm),
      Self::CancelPending { .. } => None,
    }
  }

  fn into_buffer(self) -> Option<ReqBuf> {
    match self {
      Self::Live(fsm) => Some(fsm.into_buffer()),
      Self::CancelPending { .. } => None,
    }
  }

  fn replace_with_cancel(&mut self, next: Option<core::num::NonZeroUsize>) -> Option<ReqBuf> {
    match core::mem::replace(self, Self::CancelPending { next }) {
      Self::Live(fsm) => Some(fsm.into_buffer()),
      Self::CancelPending { .. } => None,
    }
  }

  const fn next_cancel(&self) -> Option<core::num::NonZeroUsize> {
    match self {
      Self::CancelPending { next } => *next,
      Self::Live(_) => None,
    }
  }

  fn set_next_cancel(&mut self, next: Option<core::num::NonZeroUsize>) {
    if let Self::CancelPending { next: slot } = self {
      *slot = next;
    }
  }
}

/// Per-stream connection-side state: the inbound recv FSM, the local send half-FSM
/// (`SendState`), plus the per-stream lifecycle markers (one set PER stream, held
/// in the [`StreamStore`]). The CONNECT tunnel uses exactly one entry, keyed by the
/// tunnel's `tunnel_id`.
///
/// Its fields are private connection bookkeeping; the type is `pub` only so the
/// bare-tier caller can name `StreamSlot` when allocating
/// [`with_buffers`](Connection::with_buffers) storage (the same way [`UniSlot`]
/// is a public opaque handle around private parser state).
pub struct StreamEntry<'req, ReqBuf> {
  /// The inbound recv FSM for this stream (the read side of the request/response
  /// exchange), or `CancelPending`: a peer-reset stream parked until its local
  /// `RESET_STREAM` is sent, on every storage tier.
  fsm: StreamSlotFsm<'req, ReqBuf>,
  /// The first HEADERS was OBSERVED (yielded to the driver via [`Frames::next`]),
  /// not merely decoded. Server: gates [`accept_with`](Connection::accept_with).
  observed: bool,
  /// The message exchange reached "established"/open for this stream (CONNECT 2xx
  /// seen/sent). Gates yielding [`Frame::Data`]; stays `true` across a later
  /// `Closing`.
  established: bool,
  /// Client-only PLACEMENT state: a FINAL (non-interim) response leading section was
  /// accepted on this stream. Distinct from `established` (the readiness / DATA-gate
  /// transition, set only on the LIVE yield): this is set inside the SHARED
  /// [`accept_headers_section`](RequestFrames::accept_headers_section) on BOTH the live
  /// and drop-drain paths, so a later `Initial` HEADERS after the final response is
  /// rejected identically on both ([`Frames::next`] / drain parity — RFC 9114 §4.1.2:
  /// at most one final response). Interim (1xx) leading sections do NOT set it (several
  /// are allowed before the final response). Unused on the server (a request has exactly
  /// one leading section, gated by `first_headers_seen`).
  final_response_seen: bool,
  /// The peer FIN'd its send half on this stream and the clean half-close already
  /// surfaced [`Event::PeerClosed`] (de-dups a second clean FIN).
  peer_closed: bool,
  /// A clean pre-establishment peer FIN, deferred until establish so
  /// [`Event::PeerClosed`] never precedes [`Event::Established`].
  peer_fin_pending: bool,
  /// The stream was abandoned: its first HEADERS was decoded by the drop-drain
  /// UNOBSERVED, so the stream is permanently inert to the driver (validated, but
  /// never surfaces tunnel data / grants readiness).
  abandoned: bool,
  /// Whether this entry owns the connection's seeded HEADERS accumulator buffer
  /// (`Connection::req_seed`) rather than `ReqBuf::fresh()`. When `true`, removing
  /// the entry recycles its buffer back into `req_seed` so a borrowed-buffer
  /// connection can reuse it for the next sequential request stream.
  seeded: bool,
  /// Whether this stream carries a `CONNECT` request (always `true` in [`Tunnel`]
  /// mode, or when `:method` is `CONNECT` on a [`General`] stream).
  is_connect: bool,
  /// Whether this stream's request (or promised request for a push stream)
  /// carried `:method: HEAD`, making its final response bodiless regardless of
  /// `Content-Length` (RFC 9110 §9.3.2 / RFC 9114 §4.1.2).
  req_method_head: bool,
  /// Whether a `CONNECT` tunnel has been established on this stream (`2xx`
  /// response sent/accepted), gating RFC 9114 §4.4 tunnel frame restrictions
  /// (forbidding known non-DATA frames such as `ORIGIN`).
  connect_open: bool,
  /// Inbound message body framing phase and `Content-Length` progress
  /// (RFC 9114 §4.1.2 / RFC 9110 §8.6).
  recv_body: BodyPhase,
  /// Outbound message body framing phase and `Content-Length` progress
  /// (RFC 9114 §4.1.2 / RFC 9110 §8.6).
  send_body: BodyPhase,
  /// Per-stream RFC 9297 HTTP Datagram eligibility state: starts [`DatagramState::Disabled`],
  /// becomes [`DatagramState::EnabledProtocol`] for recognized datagram Extended CONNECT
  /// protocols (`"connect-udp"` / `"connect-ip"`) or [`DatagramState::EnabledExplicit`] via
  /// [`Connection::enable_stream_datagrams`], and transitions terminally to a rejected
  /// state on any non-2xx final response.
  datagrams: DatagramState,
  /// Whether this entry tracks an RFC 9114 server-initiated unidirectional
  /// push stream (`0x01`, [`General`] mode only) rather than a client-initiated
  /// bidirectional request stream.
  is_push: bool,
  /// Whether the peer has sent QPACK `StreamCancellation` for this stream
  /// (RFC 9204 §2.2.2.2), disabling subsequent dynamic-table references on it
  /// so references cannot remain permanently pinned if cancellation arrived
  /// before the QUIC abort. Fits in existing trailing padding (0 extra bytes).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  qpack_peer_cancelled: bool,
  /// Latest RFC 9218 priority recorded for this stream from an inbound
  /// `PRIORITY_UPDATE` frame, preserved even if a burst overflows the bounded
  /// event queue.
  priority: Option<Priority>,
  /// The per-stream LOCAL send half-FSM: the single source of truth for what may be
  /// enqueued NEXT on this stream's send half. Every send guard validates against it
  /// and every successful send transitions it, so no public-call sequence can produce
  /// protocol-invalid frame ordering (RFC 9114 §4.1 / §4.1.2). See [`SendState`] for
  /// the full role-shaped transition table; it is orthogonal to the inbound recv FSM
  /// and to `peer_closed` (the PEER's half-close).
  send: SendState,
}

/// Per-stream RFC 9297 HTTP Datagram eligibility state (1 byte inline).
#[derive(Clone, Copy, Eq, PartialEq)]
enum DatagramState {
  /// Stream has not established HTTP Datagram semantics.
  Disabled,
  /// Stream carries an Extended CONNECT request with a `:protocol` token
  /// unknown to the core (neither `"connect-udp"`, `"connect-ip"`, nor
  /// `"websocket"`). Inbound datagrams are dropped silently until the final
  /// response is sent/received unless the driver opts in via
  /// [`Connection::enable_stream_datagrams`].
  PendingUnknownProtocol,
  /// Stream supports RFC 9297 HTTP Datagrams via a recognized Extended CONNECT
  /// datagram protocol (`"connect-udp"` / `"connect-ip"`), which also permits
  /// optimistic client capsule `DATA` on server [`Tunnel`] streams once request
  /// headers complete (RFC 9298 §5 / RFC 9484 §7.1 / RFC 9297 §3.5).
  EnabledProtocol,
  /// Stream supports RFC 9297 HTTP Datagrams via explicit caller opt-in
  /// ([`Connection::enable_stream_datagrams`]).
  EnabledExplicit,
  /// Stream was datagram-enabled and then received or sent a non-2xx final
  /// response: permanently ineligible (cannot be re-enabled). On a server,
  /// late in-flight optimistic client datagrams are discarded silently without
  /// resetting our own rejection response; on a client, peer datagrams abort
  /// with `H3_DATAGRAM_ERROR`.
  RejectedAfterEnabled,
  /// Stream was not datagram-enabled and received or sent a non-2xx final
  /// response: permanently ineligible (cannot be enabled), and peer datagrams
  /// abort with `H3_DATAGRAM_ERROR`.
  RejectedClosed,
}

impl DatagramState {
  /// Returns `true` iff this stream currently permits HTTP Datagrams.
  const fn is_enabled(self) -> bool {
    matches!(self, Self::EnabledProtocol | Self::EnabledExplicit)
  }

  /// Returns `true` iff this stream carries a recognized Extended CONNECT
  /// datagram protocol (`"connect-udp"` / `"connect-ip"`).
  const fn is_datagram_protocol(self) -> bool {
    matches!(self, Self::EnabledProtocol)
  }

  /// Returns `true` iff a non-2xx final response permanently closed datagram
  /// eligibility for this stream.
  const fn is_rejected(self) -> bool {
    matches!(self, Self::RejectedAfterEnabled | Self::RejectedClosed)
  }

  /// Transitions on a `2xx` final response: an unknown `:protocol` whose driver
  /// did not opt into datagrams transitions to `Disabled` so subsequent
  /// datagrams abort with `H3_DATAGRAM_ERROR`.
  const fn finalize_2xx(self) -> Self {
    match self {
      Self::PendingUnknownProtocol => Self::Disabled,
      other => other,
    }
  }

  /// Transitions this stream into its terminal non-2xx rejected state.
  const fn reject(self) -> Self {
    match self {
      Self::EnabledProtocol | Self::EnabledExplicit | Self::RejectedAfterEnabled => {
        Self::RejectedAfterEnabled
      }
      Self::Disabled | Self::PendingUnknownProtocol | Self::RejectedClosed => Self::RejectedClosed,
    }
  }
}

impl<'req, ReqBuf> StreamEntry<'req, ReqBuf> {
  /// A fresh entry wrapping the recv FSM `fsm`, with every recv-side lifecycle marker
  /// clear and the send half-FSM seeded to `send`. `send` is the role-shaped start
  /// state: [`SendState::RequestSent`] for a CLIENT-opened stream (its request HEADERS
  /// are already enqueued, so request body may follow) or [`SendState::Idle`] for an
  /// inbound SERVER request stream (no response sent yet).
  ///
  /// The CONNECT-tunnel-vs-general identity is NOT stored per entry: it derives from
  /// the connection's [`Mode`] marker (`Mo::IS_TUNNEL`), the single source of truth for
  /// the error-scope and establish splits.
  fn new(fsm: Stream<'req, ReqBuf>, send: SendState, seeded: bool, is_connect: bool) -> Self {
    Self {
      fsm: StreamSlotFsm::live(fsm),
      observed: false,
      established: false,
      final_response_seen: false,
      peer_closed: false,
      peer_fin_pending: false,
      abandoned: false,
      seeded,
      is_connect,
      req_method_head: false,
      connect_open: false,
      recv_body: BodyPhase::AwaitingHeaders,
      send_body: if is_connect {
        BodyPhase::Tunnel
      } else {
        BodyPhase::AwaitingHeaders
      },
      datagrams: DatagramState::Disabled,
      is_push: false,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      qpack_peer_cancelled: false,
      priority: None,
      send,
    }
  }

  /// A fresh entry for an RFC 9114 server-initiated unidirectional push stream
  /// (`0x01`, [`General`] mode only).
  ///
  /// - **Server (`!is_client`):** outbound-only push stream; there is no
  ///   inbound request (pre-observed and peer-closed), and response
  ///   HEADERS start in `SendState::Idle`.
  /// - **Client (`is_client`):** inbound-only push stream; there is no local
  ///   send half (`SendState::Closed`), while the server's sending half
  ///   remains open.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn new_push(fsm: Stream<'req, ReqBuf>, is_client: bool, seeded: bool, method_head: bool) -> Self {
    Self {
      fsm: StreamSlotFsm::live(fsm),
      observed: !is_client,
      established: false,
      final_response_seen: false,
      peer_closed: !is_client,
      peer_fin_pending: false,
      abandoned: false,
      seeded,
      is_connect: false,
      req_method_head: method_head,
      connect_open: false,
      recv_body: if is_client {
        BodyPhase::AwaitingHeaders
      } else {
        BodyPhase::Done
      },
      send_body: if is_client {
        BodyPhase::Done
      } else {
        BodyPhase::AwaitingHeaders
      },
      datagrams: DatagramState::Disabled,
      is_push: true,
      qpack_peer_cancelled: false,
      priority: None,
      send: if is_client {
        SendState::Closed
      } else {
        SendState::Idle
      },
    }
  }

  /// Whether this slot holds a parked peer-reset cancellation awaiting emission by
  /// [`Connection::poll_transmit`].
  const fn is_cancel_pending(&self) -> bool {
    self.fsm.is_cancel_pending()
  }
}

/// Summary returned by [`Connection::remove_stream`] after recycling any seeded
/// HEADERS accumulator buffer back into `req_seed`.
struct RemovedStream {
  /// Whether the peer's sending half was still open (`!peer_closed && !peer_fin_pending`).
  peer_open: bool,
  /// Whether the removed entry was an RFC 9114 unidirectional push stream (`0x01`).
  is_push: bool,
}

/// The default per-tier [`StreamStore`] the [`Connection`] holds.
///
/// On the heap tiers (`std` / `alloc` / `no-atomic`) it is the dynamically
/// growing [`SlabStore`](crate::stream_store::SlabStore); `Connection::new`
/// builds it internally.
///
/// That constructor is named in plain code rather than linked: it exists only
/// under `alloc`/`std`, while this alias also exists under `no-atomic`, and an
/// intra-doc link to a gated item is a rustdoc error in every build without it.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
pub type DefaultStreamStore<'req, ReqBuf> =
  crate::stream_store::SlabStore<StreamEntry<'req, ReqBuf>>;

/// The default per-tier [`StreamStore`] the [`Connection`] holds.
///
/// On the bare `no_std` tier it is a zero-allocation [`ArrayStore`] over
/// caller-provided slots (pass them to
/// [`with_buffers`](Connection::with_buffers) as `stream_slots`). The slot
/// storage shares the `'req` lifetime of the per-stream recv FSMs it holds, so
/// the connection keeps the same five storage lifetimes on every tier.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
pub type DefaultStreamStore<'req, ReqBuf> = ArrayStore<'req, StreamEntry<'req, ReqBuf>, 0>;

/// One caller-provided storage slot for a bare-tier [`Connection`]'s stream
/// table — a [`StreamStore`] entry slot. Initialize borrowed storage with
/// [`ArraySlot::EMPTY`] and pass `&mut [StreamSlot<'_, _>]` to
/// [`with_buffers`](Connection::with_buffers) as `stream_slots`.
#[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
pub type StreamSlot<'req, ReqBuf> = ArraySlot<StreamEntry<'req, ReqBuf>>;

/// A lending iterator over the [`Frame`]s a single
/// [`handle_stream`](Connection::handle_stream) call produced.
///
/// Only the request stream yields frames; for all other streams this is empty.
/// Each [`Frame`] borrows the call's input/scratch and is invalidated by the
/// next [`next`](Frames::next).
///
/// The iterator is inert once the connection is `Failed`: if a `next()` hits a lazy
/// fatal request-FSM error (a second HEADERS, premature DATA, malformed QPACK, …) it
/// routes that through the centralized fail transition and returns the `Err`, after
/// which EVERY further `next()` returns `Ok(None)` — no `Frame::Data` / `Frame::Request`
/// / `Frame::Response` can surface past the terminal error (terminal-priority; the
/// [`Event::ConnError`] is delivered by [`poll_event`](Connection::poll_event)). This
/// is the yield-path twin of the drop path's `drain_for_errors` `is_failed()` top guard
/// (next/drain parity).
pub struct Frames<
  'a,
  'req,
  'event,
  ReqBuf = DefaultReqBuf<'req>,
  EventBuf = DefaultEventBuf<'event>,
> {
  inner: Option<RequestFrames<'a, 'req, 'event, ReqBuf, EventBuf>>,
}

/// Per-call mode flags passed into `Connection::build_request_frames`.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[derive(Clone, Copy)]
struct ReplayArgs {
  use_replay: bool,
  replay_prefix: Option<qpack::DynamicPrefix>,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl ReplayArgs {
  const NONE: Self = Self {
    use_replay: false,
    replay_prefix: None,
  };
}

#[derive(Clone, Copy)]
struct RequestFrameFlags {
  establish_on_response: bool,
  needs_request: bool,
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  replay: ReplayArgs,
}

/// The request-stream branch of [`Frames`]: wraps the inbound [`Stream`]
/// item iterator and tags each item as a request or response per our role.
///
/// It carries disjoint borrows of the connection's `phase`, event queue,
/// `close_pending` flag, and `conn_error` slot (all separate fields from the
/// request FSM the iterator drives) so that the connection-level side effects of
/// the FSM's progress can run from inside the lending iterator, where `&mut self`
/// is unavailable:
///
/// - the handshake-readiness transition the moment [`Frames::next`] YIELDS the
///   first HEADERS to the driver — the client's `Handshaking → Open` establish
///   ([`Phase::establish_into`]) / the server's `request_received` — via
///   [`on_headers_decoded`] (gated on OBSERVATION, not decoding), and
/// - the `{anything but Failed} → Failed` fail on ANY fatal request-FSM error
///   ([`Phase::fail_into`], recording the terminal error in the non-droppable
///   `conn_error` slot), so a lazily-surfaced protocol violation (a second
///   HEADERS, DATA before HEADERS, malformed QPACK, …) makes the connection
///   terminal — exactly as the eager `handle_stream` errors do.
///
/// Those same borrows back the drain-on-drop ([`Drop`]): a driver that pulls only
/// the FIRST yielded frame and stops (or none at all) would otherwise leave any
/// forbidden frame later in the SAME `handle_stream` input (a second HEADERS,
/// PUSH_PROMISE, DATA before HEADERS, …) unvalidated, so the connection would stay
/// non-terminal and `send_data` / `accept_with` would keep working. To keep the
/// fatal-path invariant true for ALL supplied bytes — not just fully-drained
/// iterators — `Drop` drives the request FSM over any remaining unconsumed input
/// purely to detect such an error, discarding the items, and routes the first error
/// through the same [`Phase::fail_into`]. The drop path validates (structurally
/// decodes the first HEADERS, so a malformed section is still fatal) but grants NO
/// readiness, and is a no-op when the connection is already terminal so a post-error
/// FSM is never re-driven. See the observation-gating section on [`Connection`] for
/// the full validation-vs-observation invariant.
///
/// [`on_headers_decoded`]: RequestFrames::on_headers_decoded
struct RequestFrames<'a, 'req, 'event, ReqBuf, EventBuf> {
  drain_on_drop: fn(&mut RequestFrames<'a, 'req, 'event, ReqBuf, EventBuf>),
  items: crate::stream::Items<'a, 'req, ReqBuf>,
  /// The id of the request stream this carrier drives. Names the stream to free +
  /// `RESET_STREAM` when a NON-tunnel stream error is recorded into the
  /// `pending_resets` channel (see [`fail_or_reset`](Self::fail_or_reset)); on the
  /// tunnel it is unused (a tunnel error fails the connection instead).
  id: StreamId,
  /// A disjoint borrow of the connection's lifecycle phase (see the struct docs).
  phase: &'a mut Phase,
  /// A disjoint borrow of the connection's event queue (see the struct docs).
  events: &'a mut BoundedQueue<'event, Event, EventBuf>,
  /// A disjoint borrow of the connection's `close_pending` flag. The fail
  /// transition clears it so a `Failed` connection never flushes a deferred
  /// graceful FIN — the same invariant that [`Connection::fail`] maintains on
  /// the eager path. `phase`, `events`, and `close_pending` are all distinct
  /// `Connection` fields, so holding `&mut` to all three is a disjoint borrow.
  close_pending: &'a mut bool,
  /// A disjoint borrow of the connection's dedicated terminal-error slot. A lazy
  /// request-FSM error routes through [`Phase::fail_into`], which records the
  /// fatal code here (not the bounded event queue), so it reaches the SAME
  /// non-droppable slot the eager fail paths use. Another distinct `Connection`
  /// field, so the borrow stays disjoint from `phase` / `events` / `close_pending`.
  conn_error: &'a mut Option<H3Error>,
  /// A disjoint borrow of the connection's `pending_resets` channel — the stream-scoped
  /// twin of `conn_error`. On a NON-tunnel stream a request-FSM / validator error is
  /// a STREAM error (RFC 9114 §4.1.2): it resets only this stream, leaving the
  /// connection live. The carrier holds per-entry borrows, not `streams` / `tx`, so it
  /// cannot do the reset's slot bookkeeping / DATA purge in place; it only RECORDS the
  /// abort `(id, code)` here, and the next `&mut self` API entry reconciles it (frees the
  /// slot, purges the stream's DATA) while `poll_transmit` emits the `RESET_STREAM`
  /// directly from the channel. Yet another distinct `Connection` field, so the borrow
  /// stays disjoint from `phase` / `events` / `close_pending` / `conn_error` /
  /// `request_abandoned`. See [`fail_or_reset`](Self::fail_or_reset).
  pending_resets: &'a mut PendingResets,
  /// A disjoint borrow of the connection's `request_abandoned` flag. The drop-drain
  /// ([`drain_for_errors`](Self::drain_for_errors)) sets it when it decodes the first
  /// HEADERS UNOBSERVED (the driver dropped [`Frames`] before any `next()` yielded
  /// it): that decode advanced the inbound FSM into its tunnel phase as a side effect,
  /// but the consumed HEADERS bytes are gone, so the stream can never be observed and
  /// is permanently inert. Yet another distinct `Connection` field, so the borrow
  /// stays disjoint from `phase` / `events` / `close_pending` / `conn_error`. Backs
  /// the drop glue exactly like `conn_error`.
  request_abandoned: &'a mut bool,
  is_client: bool,
  /// Client-only: arm the establish on the FIRST FINAL (non-interim) response the
  /// moment [`Frames::next`] YIELDS it to the driver (the observation point — NOT
  /// merely when the FSM decodes it, so a dropped-unobserved iterator does not
  /// establish). Armed for EVERY client request stream INDEPENDENT of the connection
  /// phase (per-stream establishment is decoupled from connection-level establishment);
  /// cleared by the consuming `take` after it fires. Always `false` on the server (it
  /// establishes in `accept_with` / `send_response`).
  ///
  /// The establish split rides [`is_tunnel`](Self::is_tunnel): consuming this on the
  /// final response runs the connection-scoped [`Phase::establish_into`] (phase →
  /// `Open` + [`Event::Established`] + `established`) for the tunnel — gated INTERNALLY on
  /// `Handshaking`, so a response yielded after a close / failure does not re-establish —
  /// or sets the per-stream `established` ONLY (in ANY phase) for a general stream. The
  /// per-stream flag is therefore set on every client final response regardless of phase,
  /// so a general stream opened AFTER a CONNECT tunnel reached `Open` still establishes
  /// per-stream (gating `Frame::Data`). An interim 1xx response establishes NEITHER — it
  /// leaves this armed and yields `Frame::Response { interim: true, .. }` — so the consume
  /// happens in [`Frames::next`]'s yield tail AFTER the `:status` interim classification,
  /// not in [`on_headers_decoded`](Self::on_headers_decoded) (which would fire on a
  /// leading interim, before `interim` is known).
  establish_on_response: bool,
  /// Whether the connection this carrier drives is a CONNECT tunnel (a copy of the
  /// connection marker's `Mo::IS_TUNNEL` const — NOT a per-entry guess). Read in
  /// [`Frames::next`]'s client final-response yield tail to pick the establish:
  /// connection-scoped ([`Phase::establish_into`]) for the tunnel, per-stream
  /// (`established` only) for a general connection; and in
  /// [`fail_or_reset`](Self::fail_or_reset) to pick the error scope (connection-fatal
  /// for the tunnel, a stream-scoped reset for general).
  is_tunnel: bool,
  /// Server-only: a disjoint borrow of `request_received`, flipped to `true`
  /// exactly when [`Frames::next`] YIELDS the first request HEADERS to the driver
  /// (the [`Frame::Request`] yield is itself the signal — there is no event; a
  /// dropped-unobserved iterator does NOT flip it). This gates
  /// [`accept_with`](Connection::accept_with): the server must not respond before it
  /// has SURFACED the peer's CONNECT request to the driver, even though the request
  /// stream id is registered (via [`provide_stream`](Connection::provide_stream)) the
  /// moment the QUIC stream opens — before any HEADERS arrive. `None` on the client
  /// and once flipped.
  on_first_request: Option<&'a mut bool>,
  /// A disjoint borrow of the connection's `tunnel_established` flag. Read by
  /// [`Frames::next`] to gate yielding [`Frame::Data`] (tunnel DATA is delivered
  /// only once the tunnel reached `Open`, RFC 9114 §4.4), and written by the
  /// client's establish carrier ([`on_headers_decoded`](Self::on_headers_decoded) →
  /// [`Phase::establish_into`]) when the response is observed. Yet another distinct
  /// `Connection` field, so the borrow stays disjoint from `phase` / `events` /
  /// `close_pending` / `conn_error` / `request_abandoned` / `request_received`.
  tunnel_established: &'a mut bool,
  /// A disjoint borrow of the [`StreamEntry`]'s `final_response_seen` PLACEMENT flag
  /// (client only). Read by [`accept_headers_section`](Self::accept_headers_section) to
  /// reject a later `Initial` HEADERS after the final response, and SET there (on BOTH
  /// the live and drop paths) when a non-interim response is classified — so the
  /// second-`Initial`-after-final reject fires identically on next and drain (parity).
  /// Distinct from `tunnel_established` (the readiness transition, set only on the live
  /// yield): placement state must be path-shared, establishment must stay live-only.
  /// Yet another distinct entry-field borrow, disjoint from the rest.
  final_response_seen: &'a mut bool,
  /// Disjoint borrow of the stream's `is_connect` flag (set on server CONNECT
  /// request validation, or pre-set for client CONNECT / `Tunnel` streams).
  is_connect: &'a mut bool,
  /// Disjoint borrow of the stream's `req_method_head` flag.
  req_method_head: &'a mut bool,
  /// Disjoint borrow of the stream's `connect_open` flag (set on a `2xx` final
  /// response for a CONNECT stream, enforcing RFC 9114 §4.4 tunnel restrictions
  /// on both live iteration and drop-draining).
  connect_open: &'a mut bool,
  /// Disjoint borrow of the stream's inbound `Content-Length` / body phase.
  recv_body: &'a mut BodyPhase,
  /// Disjoint borrow of the stream's `datagrams` eligibility state (enabled on
  /// recognized datagram Extended CONNECT requests and terminally rejected on
  /// non-2xx client final responses).
  datagrams: &'a mut DatagramState,
  /// Disjoint borrow of the outbound datagram queue (heap tiers) so a non-2xx
  /// final response immediately purges queued optimistic client datagrams for
  /// `self.id`.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  dgram_tx: Option<&'a mut DatagramTxQueue>,
  /// Whether this carrier drives an inbound RFC 9114 unidirectional push stream
  /// (`0x01`), where `PUSH_PROMISE` is `H3_FRAME_UNEXPECTED` and stream-scoped
  /// client aborts emit `STOP_SENDING` only (never `RESET_STREAM`).
  is_push: bool,
  /// Snapshot of the connection's `local_goaway` identifier (used on clients to
  /// ignore in-flight `PUSH_PROMISE` frames at or above the client's GOAWAY
  /// push ID per RFC 9114 §5.2).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  local_goaway: OptGoAwayId,
  /// Disjoint borrow of the connection's optional Server Push tracker (`General`
  /// heap tiers only) so inbound `PUSH_PROMISE` frames validate Push IDs and
  /// duplicate consistency inline.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  push: Option<&'a mut crate::push::PushTracker>,
  /// Whether `TxRing`'s in-flight front holds an unconsumed polled client
  /// `MAX_PUSH_ID` transmit, consulted provisionally without mutating
  /// `local_max_push_id`.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  provisional_max_push_id: bool,
  /// Disjoint borrow of the connection's optional RFC 9204 QPACK dynamic
  /// decoder (heap tiers only).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  qpack_dec: Option<&'a mut qpack::QpackDecoder>,
  /// Disjoint borrow of the transient decoded-lines buffer for dynamic QPACK
  /// field sections (heap tiers only).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  qpack_decoded: Option<&'a mut std::vec::Vec<qpack::OwnedHeaderField>>,
  /// Disjoint borrow of `peer_closed` on this stream's `StreamEntry`, so a
  /// stream-scoped abort of a client push stream whose peer already ended it is
  /// retired without a `STOP_SENDING` (heap tiers only).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  peer_closed: &'a mut bool,
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  replay_prefix: Option<qpack::DynamicPrefix>,
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  blocked_now: bool,
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  retired_now: bool,
  /// Whether a HEADERS section already completed on this stream (initialized from
  /// the recv FSM's [`headers_seen`](crate::stream::Stream::headers_seen) at build
  /// time, then set `true` the moment this carrier first observes / abandons a
  /// HEADERS). On the SERVER a HEADERS that arrives once this is set is a second
  /// request leading section — a frame-placement violation
  /// ([`H3Error::FrameUnexpected`]). The CLIENT instead gates its
  /// second-`Initial`-after-final reject on `final_response_seen` (several interim
  /// leading sections are legal before the final response, so "any second Initial" is
  /// too strict there). The general recv FSM allows repeated leading (interim 1xx)
  /// HEADERS and a trailing section, so this placement guard lives here in the
  /// connection, not in the FSM.
  first_headers_seen: bool,
}

impl<ReqBuf, EventBuf> Frames<'_, '_, '_, ReqBuf, EventBuf> {
  /// An empty frame iterator (non-request streams produce no frames).
  #[inline]
  const fn empty() -> Self {
    Self { inner: None }
  }
}

impl<ReqBuf, EventBuf> Frames<'_, '_, '_, ReqBuf, EventBuf>
where
  ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
  EventBuf: AsMut<[Option<Event>]>,
{
  /// The next decoded frame, or `Ok(None)` when the fed bytes are exhausted.
  ///
  /// The returned [`Frame`] borrows the `handle_stream` input (`Data`) or its
  /// scratch (`Request` / `Response`) and is invalidated by the next call.
  ///
  /// Fused after a fatal error: once the connection is `Failed` this returns
  /// `Ok(None)` without driving the FSM. A lazy fatal request-FSM error makes the
  /// FIRST `next()` route through the centralized fail transition and return its `Err`;
  /// every subsequent `next()` then yields `Ok(None)`, so no `Frame` can surface after
  /// the terminal error (terminal-priority, parity with the drop path's
  /// `drain_for_errors`).
  // A lending iterator (each `Frame` borrows `self`), so `Iterator` cannot be
  // implemented; mirrors `qpack::FieldLines` and `stream::Items`.
  #[allow(clippy::should_implement_trait)]
  pub fn next(&mut self) -> Result<Option<Frame<'_>>, H3Error> {
    let Some(rf) = self.inner.as_mut() else {
      return Ok(None);
    };
    // Terminal-priority: once the connection is Failed (e.g. a prior poll of THIS
    // iterator hit a lazy fatal request-FSM error and routed through fail_into), the
    // iterator is inert — yield nothing more, so no Frame::Data/Headers can surface
    // after the terminal ConnError. poll_event delivers the ConnError from its
    // dedicated slot. Mirrors drain_for_errors' is_failed() top guard (next/drain parity).
    if rf.phase.is_failed() {
      return Ok(None);
    }
    // Stream-scoped twin of the `is_failed()` fuse above: once THIS carrier recorded a
    // stream reset for its (non-tunnel) stream, it is inert — yield nothing more, so no
    // `Frame` surfaces on a stream that has been aborted. The connection stays live; the
    // reset materializes (slot freed + `RESET_STREAM` enqueued) at the next `&mut self`
    // API entry. Mirrors `drain_for_errors`' top guard (next/drain parity).
    if rf.stream_reset_recorded() {
      return Ok(None);
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if rf.blocked_now {
      return Ok(None);
    }
    // Drive the request FSM via the borrow-free `advance` (it reports each item as
    // owned offsets / a section length, not a borrow), looping ONLY to skip an
    // established-but-empty DATA frame; for a yieldable item the borrow is re-derived
    // by a SINGLE-shot tail call after the loop. EVERY DATA frame passes the
    // establishment gate here — including a zero-length one (the FSM yields it as one
    // empty occurrence). Looping over `advance` (owned offsets) rather than the
    // borrowing `Items::next` is what lets the skip compile on stable NLL: no returned
    // borrow crosses the loop back-edge.
    let next_buffered = loop {
      // A lazily-surfaced request-FSM error (a second HEADERS, DATA before HEADERS,
      // malformed QPACK, PUSH_PROMISE → IdError, malformed framing, …) is routed by
      // SCOPE via `fail_or_reset` BEFORE returning it: connection-fatal on the CONNECT
      // tunnel (phase → `Failed`, one `ConnError`, so a later `send_data` reports
      // `Closed`), or a stream-scoped reset on a general request stream (RFC 9114
      // §4.1.2 — the connection stays live; only this stream is aborted). Still returns
      // the `Err` so the driver learns the code.
      let advanced = match rf.advance_next_item() {
        Ok(advanced) => advanced,
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        Err(AdvanceError::Blocked(ric)) => {
          rf.handle_blocked(ric)?;
          return Ok(None);
        }
        Err(e) => return Err(rf.route_advance_error(e)),
      };
      match advanced {
        None => return Ok(None),
        // A HEADERS section. The FSM classified it by placement ([`HeadersKind`]: an
        // `Initial` leading section — request / interim / final response — or a `Trailers`
        // section, after the body OR a bodyless leading message). The role-based placement
        // policy, validation, and `interim` classification all live in the shared
        // `accept_headers_section` routine the drop-drain runs too (next/drain parity);
        // break out so it (and the readiness side effect + the borrowing yield) run once,
        // outside the skip loop.
        Some(Advanced::Headers { acc_end, kind }) => {
          break NextBuffered::Headers {
            src: SectionSource::Buffered(acc_end),
            kind,
          };
        }
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        Some(Advanced::DynamicHeaders { kind }) => {
          break NextBuffered::Headers {
            src: SectionSource::Dynamic,
            kind,
          };
        }
        Some(Advanced::PushPromise {
          push_id,
          section_start,
          acc_end,
        }) => {
          let src = SectionSource::BufferedSlice(section_start, acc_end);
          if rf.accept_push_promise(push_id, src)? {
            break NextBuffered::PushPromise { push_id, src };
          }
          continue;
        }
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        Some(Advanced::DynamicPushPromise { push_id }) => {
          let src = SectionSource::Dynamic;
          if rf.accept_push_promise(push_id, src)? {
            break NextBuffered::PushPromise { push_id, src };
          }
          continue;
        }
        Some(Advanced::DataHeader(frame_len)) => {
          // Enforce premature-DATA and `Content-Length` from the DATA frame
          // header BEFORE handing out any payload octets of this frame
          // (RFC 9114 §4.1.2 / §4.4).
          if rf.fail_if_premature_data() {
            return Err(H3Error::MessageError);
          }
          if let Err(e) = rf.recv_body.advance_data(frame_len) {
            rf.fail_or_reset(e);
            return Err(e);
          }
          continue;
        }
        Some(Advanced::Data { start, end }) => {
          // Frame header already passed premature-DATA and `Content-Length`
          // checks above; skip empty chunks and yield non-empty payload slices.
          if start == end {
            continue;
          }
          let chunk = rf
            .items
            .input()
            .get(start..end)
            .ok_or(H3Error::FrameError)?;
          return Ok(Some(Frame::Data(chunk)));
        }
      }
    };
    let (src, kind) = match next_buffered {
      NextBuffered::Headers { src, kind } => (src, kind),
      NextBuffered::PushPromise { push_id, src } => {
        let headers = rf.decode_source(src)?;
        return Ok(Some(Frame::PushPromise(PushPromise { push_id, headers })));
      }
    };
    // Validate + classify the accepted section through the ONE routine the drop-drain
    // runs too (next/drain parity): placement reject, role-aware semantic validation,
    // and `:status` interim classification, with EVERY decode / validate error routed
    // by scope through `fail_or_reset` BEFORE it is returned. Only after it returns Ok
    // do the observation side effects + the borrowing yield run — so a section that
    // fails validation never marks the request observed nor establishes.
    let outcome = rf.accept_headers_section(kind, src)?;
    // A trailing section is just `Frame::Trailers` (either role): it carries no handshake
    // readiness (the leading section already granted it). Re-decode the now-validated
    // buffered section and yield it.
    if let HeadersAccept::Trailers = outcome {
      let hs = rf.decode_source(src)?;
      return Ok(Some(Frame::Trailers(hs)));
    }
    // A leading (`Initial`) section that PASSED validation is current. We are about to
    // YIELD it to the driver — the observation point. The SERVER's readiness side effect
    // (flip `observed`) runs here over the disjoint field borrows, at most once (consumed
    // by `take`), and ONLY now that the section is valid: a malformed request is never
    // marked observed, so a condemned (pending-reset) general stream can never be picked
    // up by `guard_send_response`. This is also the ONLY place readiness fires: the
    // drop-drain (`drain_for_errors`) validates the same section but does NOT run this, so
    // an iterator dropped before any `next()` never advances the handshake on a request
    // the driver never observed.
    RequestFrames::<ReqBuf, EventBuf>::on_headers_decoded(&mut rf.on_first_request);
    if let HeadersAccept::Response { interim } = outcome {
      // Establish on the FIRST FINAL response (the observation point). An interim 1xx
      // establishes NOTHING — it leaves the carrier armed so a later final response still
      // establishes. Armed for EVERY client request stream (see `establish_on_response`);
      // consumed exactly once via `take`. The split keeps per-stream establishment SEPARATE
      // from connection-level establishment (events are connection-scoped only,
      // RFC 9114 §2):
      //
      // - the CONNECT TUNNEL establishes connection-wide via `Phase::establish_into` (phase
      //   → `Open`, one `Event::Established`, `established` set), gated INTERNALLY on
      //   `Handshaking` (a no-op in any other phase). This connection-level transition fires
      //   ONLY for the tunnel (`is_tunnel`) AND only from `Handshaking`.
      // - a GENERAL stream sets ONLY its per-stream `established` (gating `Frame::Data`) — in
      //   ANY connection phase — and emits NO connection `Event::Established` and NO
      //   `Phase::Open` transition. This is what lets a general stream opened via
      //   `open_request` AFTER a CONNECT tunnel reached `Open` still establish per-stream;
      //   without it the next valid response DATA would be (wrongly) premature and reset it.
      //
      // `*rf.tunnel_established` (the entry's `established`) thus becomes true on the
      // final response on BOTH paths, so the second-`Initial`-after-final reject in
      // `accept_headers_section` fires identically for tunnel and general clients.
      if !interim && core::mem::take(&mut rf.establish_on_response) {
        if rf.is_tunnel {
          Phase::establish_into(rf.phase, rf.events, rf.tunnel_established);
        } else {
          *rf.tunnel_established = true;
        }
      }
      let hs = rf.decode_source(src)?;
      Ok(Some(Frame::Response {
        interim,
        headers: hs,
      }))
    } else {
      // A server request leading section (the only remaining `HeadersAccept`).
      let hs = rf.decode_source(src)?;
      Ok(Some(Frame::Request(hs)))
    }
  }
}

/// Where a completed HEADERS / `PUSH_PROMISE` section's decoded lines come from.
#[derive(Clone, Copy)]
enum SectionSource {
  /// Static-only section stored in `fsm.hdr_acc[..acc_end]`.
  Buffered(usize),
  /// Static-only `PUSH_PROMISE` section stored in `fsm.hdr_acc[start..end]`.
  BufferedSlice(usize, usize),
  /// Dynamically decoded UTF-8 lines stored in `qpack_decoded`.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  Dynamic,
}

/// Borrow-free item descriptor yielded out of [`Frames::next`]'s skip loop so
/// the final borrowing decode (`decode_source`) happens outside the loop on
/// stable NLL.
enum NextBuffered {
  Headers {
    src: SectionSource,
    kind: HeadersKind,
  },
  PushPromise {
    push_id: u64,
    src: SectionSource,
  },
}

/// The role-aware classification of an accepted leading / trailing HEADERS section,
/// returned by [`RequestFrames::accept_headers_section`] so the live yield path
/// ([`Frames::next`]) can build the matching [`Frame`] AFTER the shared validation +
/// error routing has run. The drop-drain ([`RequestFrames::drain_for_errors`])
/// discards it — it only needs the shared routine to have validated and routed any
/// error by scope.
enum HeadersAccept {
  /// A server request leading section (validated as [`MessageKind::Request`]).
  Request,
  /// A client response leading section, with its `:status`-decided `interim` flag
  /// (validated as [`MessageKind::Interim`] or [`MessageKind::Response`]).
  Response {
    /// Whether `:status` is a 1xx informational (interim) response.
    interim: bool,
  },
  /// A trailing section, either direction (validated as [`MessageKind::Trailers`]).
  Trailers,
}

/// The outcome of [`provide_request_stream`](Connection::provide_request_stream):
/// whether the request stream's [`StreamEntry`] is now tracked or was rejected at
/// store capacity. A caller that also enqueues request HEADERS
/// ([`open_request`](Connection::open_request)) keys on this so it never writes on a
/// rejected (untracked, already-reset) id.
#[derive(Clone, Copy, Eq, PartialEq)]
enum RequestRegister {
  /// The entry is tracked: freshly inserted, or already present (an idempotent
  /// re-provide). The caller may enqueue HEADERS on `id`.
  Inserted,
  /// The stream is NOT tracked and the caller must NOT enqueue HEADERS on `id`,
  /// for one of three non-fatal reasons: the store was at capacity (the overflow stream
  /// was aborted with `H3_REQUEST_REJECTED` / `H3_REQUEST_CANCELLED`), the stream was
  /// rejected after our GOAWAY, or `id`'s own abort is still pending (recorded but not
  /// yet polled). The connection remains live.
  Rejected,
  /// Recording the capacity abort overflowed the reset channel (`RESET_CAP` undrained
  /// required aborts) and failed the connection
  /// (`Event::ConnError(H3Error::ExcessiveLoad)`). The connection is now terminal and no
  /// stream abort will be emitted.
  Failed,
}

/// Whether an HTTP/3 request-stream error is connection-fatal even in [`General`]
/// mode: frame-placement violations (`H3_FRAME_UNEXPECTED`, RFC 9114 §4.1 /
/// §7.2.3–§7.2.8), frame-layout / truncation errors (`H3_FRAME_ERROR`, RFC 9114
/// §7.1), invalid push IDs (`H3_ID_ERROR`, RFC 9114 §7.2.5 / §8.1), and peer QPACK
/// decompression failures (`QPACK_DECOMPRESSION_FAILED`, RFC 9204 §3.1 / §4.5.1 /
/// §7.4). Local resource limits (`H3_EXCESSIVE_LOAD`) and message-semantic errors
/// (`H3_MESSAGE_ERROR`, `H3_REQUEST_INCOMPLETE`) remain stream-scoped in `General`.
const fn is_connection_error(error: H3Error) -> bool {
  matches!(
    error,
    H3Error::FrameUnexpected
      | H3Error::FrameError
      | H3Error::IdError
      | H3Error::QpackDecompressionFailed
  )
}

impl<ReqBuf, EventBuf> RequestFrames<'_, '_, '_, ReqBuf, EventBuf> {
  /// Fails the connection terminally with `error` unconditionally (used for
  /// connection-scoped push violations such as inconsistent duplicate
  /// `PUSH_PROMISE` per RFC 9114 §7.2.5 or push-tracker saturation).
  fn fail_connection(&mut self, error: H3Error)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    Phase::fail_into(
      self.phase,
      self.close_pending,
      self.events,
      self.conn_error,
      error,
    );
  }

  /// Retires an inbound client push stream whose peer already sent FIN
  /// (cancelling QPACK decoding and scheduling `uni`-slot release without
  /// emitting a redundant `STOP_SENDING`, RFC 9000 §3.5).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn retire_closed_client_push(&mut self)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.retired_now = true;
    let mut cancel_err = None;
    if let Some(decoder) = self.qpack_dec.as_deref_mut() {
      if let Err(h3) = decoder.on_stream_cancelled(self.id) {
        cancel_err = Some(h3);
      } else {
        decoder.deferred_retire.push((self.id, true));
      }
    }
    if let Some(h3) = cancel_err {
      self.fail_connection(h3);
    }
  }

  /// Routes a request-FSM / validator / placement error by SCOPE — the single
  /// decision point shared by [`Frames::next`] and
  /// [`drain_for_errors`](Self::drain_for_errors) so the two paths cannot drift:
  ///
  /// - the CONNECT **tunnel** stream (`is_tunnel`), OR a connection-level framing /
  ///   placement / push-ID violation ([`is_connection_error`]): the error is
  ///   connection-fatal in both modes, routed through [`Phase::fail_into`] — phase →
  ///   `Failed`, `close_pending` cleared, the stale event queue cleared, exactly one
  ///   terminal `ConnError` recorded.
  /// - any other error on a **general** (non-tunnel) request stream: a STREAM error
  ///   (RFC 9114 §4.1.2 — a malformed message / validator violation / premature DATA
  ///   on one request stream). It resets ONLY that stream, leaving the connection and
  ///   every other stream live. The carrier holds per-entry borrows, not `streams` /
  ///   `tx`, so it records the abort `(id, code)` into the `pending_resets` channel
  ///   (the stream-scoped twin of `conn_error`); the next `&mut self` API entry
  ///   reconciles it (frees the slot, purges the stream's queued DATA), and
  ///   [`poll_transmit`](Connection::poll_transmit) sends the abort from the channel.
  ///   The connection `phase` is UNCHANGED, unless the channel is full of required
  ///   aborts: recording one more fails the connection with `H3_EXCESSIVE_LOAD`.
  ///
  /// The caller still returns the `Err(error)` so the driver learns the code; only
  /// the connection-level effect differs by scope. Operates on `&mut self` (no `items`
  /// borrow is live at any call site).
  fn fail_or_reset(&mut self, error: H3Error)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    if self.is_tunnel || is_connection_error(error) {
      self.fail_connection(error);
    } else {
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      if self.is_push && self.is_client && *self.peer_closed {
        self.retire_closed_client_push();
        return;
      }
      // Record the abort into the dedicated reset channel (deduped by id, FIRST code
      // wins — a later error on the same already-condemned stream neither overwrites
      // the code nor adds a duplicate). Inbound server-initiated push streams carry no
      // local send half, so a client emits `STOP_SENDING` only (RFC 9000 §3.5).
      let recorded = if self.is_push && self.is_client {
        self.pending_resets.record_stop(self.id, error.code())
      } else {
        self.pending_resets.record(self.id, error.code())
      };
      if !recorded {
        self.fail_connection(H3Error::ExcessiveLoad);
      } else {
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        if let Some(decoder) = self.qpack_dec.as_deref_mut()
          && let Err(h3) = decoder.on_stream_cancelled(self.id)
        {
          self.fail_connection(h3);
        }
      }
    }
  }

  /// Whether this client push stream's response needs no body because of its
  /// promise: no `DATA` octet has arrived, and the promise says `HEAD` or is not here
  /// yet (RFC 9114 §4.6). Asked again at the trailers, since the head may overtake
  /// the promise.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn pushed_head_without_body(&self) -> bool {
    self.is_client
      && self.is_push
      && self.recv_body.body_without_octets()
      && self
        .push
        .as_deref()
        .is_some_and(|p| p.may_answer_head(self.id))
  }

  /// Whether inbound `PUSH_PROMISE` frames are permitted on this stream
  /// (client `General` request stream with server push enabled, never on a push
  /// stream or established CONNECT tunnel).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn allow_push_promise(&self) -> bool {
    !self.is_tunnel
      && self.is_client
      && !self.is_push
      && self.push.as_ref().is_some_and(|p| {
        p.provisional_local_max_push_id(self.provisional_max_push_id)
          .is_some()
      })
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  const fn allow_push_promise(&self) -> bool {
    false
  }

  /// Advances the underlying stream FSM, passing optional dynamic QPACK context
  /// on heap tiers when dynamic QPACK is enabled.
  fn advance_next_item(&mut self) -> Result<Option<Advanced>, AdvanceError>
  where
    ReqBuf: AsMut<[u8]>,
  {
    let allow_push = self.allow_push_promise();
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    {
      let second_initial_illegal = if self.is_client {
        *self.final_response_seen
      } else {
        self.first_headers_seen
      };
      let ctx = match (
        self.qpack_dec.as_deref_mut(),
        self.qpack_decoded.as_deref_mut(),
      ) {
        (Some(decoder), Some(decoded)) => Some(crate::stream::DynamicDecodeCtx {
          stream_id: self.id,
          decoder,
          decoded,
          replay_prefix: &mut self.replay_prefix,
          second_initial_illegal,
        }),
        _ => None,
      };
      self
        .items
        .advance_with_qpack(*self.connect_open, allow_push, ctx)
    }
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    {
      self.items.advance_with(*self.connect_open, allow_push)
    }
  }

  /// Parks this stream when a dynamic QPACK field section requires entries not
  /// yet received on the peer's encoder stream (`ric > insert_count`), storing
  /// any unconsumed tail bytes.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn handle_blocked(&mut self, ric: u64) -> Result<(), H3Error>
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    let Some(decoder) = self.qpack_dec.as_deref_mut() else {
      self.fail_or_reset(H3Error::QpackDecompressionFailed);
      return Err(H3Error::QpackDecompressionFailed);
    };
    let (tail_head, tail_next) = self.items.remaining_inputs();
    if let Err(h3) = decoder.park_blocked_parts(self.id, ric, tail_head, tail_next) {
      self.fail_or_reset(h3);
      return Err(h3);
    }
    self.blocked_now = true;
    self.items.consume_all_input();
    Ok(())
  }

  /// Yields a [`HeaderSet`] from either the buffered static accumulator or the
  /// dynamically decoded QPACK lines buffer.
  fn decode_source(&mut self, src: SectionSource) -> Result<HeaderSet<'_>, H3Error>
  where
    ReqBuf: AsRef<[u8]>,
  {
    match src {
      SectionSource::Buffered(acc_end) => self.items.decode_buffered_headers(acc_end),
      SectionSource::BufferedSlice(start, end) => self.items.decode_buffered_slice(start, end),
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      SectionSource::Dynamic => {
        let lines = self
          .qpack_decoded
          .as_deref()
          .map_or(&[][..], std::vec::Vec::as_slice);
        Ok(qpack::field_lines_from_dynamic(lines))
      }
    }
  }

  /// Records `push_id` as refused/cancelled on this client, queues
  /// `CANCEL_PUSH(push_id)`, and refuses any already-open push stream bound to
  /// `push_id` (`STOP_SENDING` + deferred removal from `Connection::streams`).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn refuse_client_push_id(&mut self, push_id: u64, max_push_id: u64) {
    if self
      .local_goaway
      .get()
      .is_some_and(|limit| push_id >= limit)
    {
      return;
    }
    let Some(push) = self.push.as_deref_mut() else {
      return;
    };
    if let Ok(outcome) =
      push.mark_cancelled_with_provisional(true, push_id, false, false, Some(max_push_id), None)
    {
      push.queue_cancel_push(push_id);
      if let Some(bound_sid) = outcome.bound_stream {
        push.record_ignored_push_stream(bound_sid);
        push.queue_abort(bound_sid, true);
        push.defer_remove_stream(bound_sid);
      }
    }
  }

  /// Validates and records one inbound `PUSH_PROMISE` frame (`0x05`, RFC 9114
  /// §7.2.5), shared by [`Frames::next`] and
  /// [`drain_for_errors`](Self::drain_for_errors) for parity.
  /// Returns `Ok(true)` if the promise should be surfaced as
  /// [`Frame::PushPromise`], or `Ok(false)` if it was unpushable, already
  /// cancelled, or falls at or above the client's `GOAWAY` push ID.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn accept_push_promise(&mut self, push_id: u64, src: SectionSource) -> Result<bool, H3Error>
  where
    ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    let Some(max_push_id) = self
      .push
      .as_ref()
      .and_then(|p| p.provisional_local_max_push_id(self.provisional_max_push_id))
    else {
      self.fail_connection(H3Error::IdError);
      return Err(H3Error::IdError);
    };
    if push_id > max_push_id {
      self.fail_connection(H3Error::IdError);
      return Err(H3Error::IdError);
    }
    let mut hs = match self.decode_source(src) {
      Ok(hs) => hs,
      Err(e) => {
        if !is_connection_error(e) {
          self.refuse_client_push_id(push_id, max_push_id);
        }
        self.fail_or_reset(e);
        return Err(e);
      }
    };
    let (fp, method_head) = match validate::validate_push_promise_connection(&mut hs) {
      Ok(validate::PromiseValidation::Valid {
        fingerprint,
        method_head,
      }) => (fingerprint, method_head),
      Ok(validate::PromiseValidation::Unpushable) => {
        // RFC 9114 §4.6: cancel the unpushable push ID, queue CANCEL_PUSH,
        // refuse its push stream, and keep the client's request stream open.
        self.refuse_client_push_id(push_id, max_push_id);
        return Ok(false);
      }
      Err(e) => {
        // Missing mandatory pseudo-header / malformed request stays a stream
        // error, while still refusing the push ID so its stream is rejected.
        if !is_connection_error(e) {
          self.refuse_client_push_id(push_id, max_push_id);
        }
        self.fail_or_reset(e);
        return Err(e);
      }
    };
    if self
      .local_goaway
      .get()
      .is_some_and(|limit| push_id >= limit)
    {
      return Ok(false);
    }
    let Some(push) = self.push.as_deref_mut() else {
      self.fail_connection(H3Error::IdError);
      return Err(H3Error::IdError);
    };
    match push.record_client_promise_with_limit(push_id, fp, method_head, max_push_id) {
      Ok(crate::push::PromiseOutcome::Accepted) => Ok(true),
      Ok(crate::push::PromiseOutcome::AlreadyCancelled) => Ok(false),
      Err(e) => {
        // RFC 9114 §7.2.5: duplicate PUSH_PROMISE with differing headers is
        // connection-fatal H3_GENERAL_PROTOCOL_ERROR; Push ID out of range is
        // H3_ID_ERROR; push-tracker saturation is connection-fatal.
        self.fail_connection(e);
        Err(e)
      }
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn accept_push_promise(&mut self, _push_id: u64, _src: SectionSource) -> Result<bool, H3Error>
  where
    ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.fail_connection(H3Error::IdError);
    Err(H3Error::IdError)
  }

  /// Maps an [`AdvanceError`] onto [`H3Error`] and routes it through
  /// [`fail_or_reset`](Self::fail_or_reset): local HEADERS accumulator or scratch-buffer
  /// exhaustion becomes [`H3Error::ExcessiveLoad`] (stream-scoped in `General` mode,
  /// RFC 9114 §4.2.2), `PUSH_PROMISE` resolves by receiving role and stream type
  /// (RFC 9114 §7.2.5 / §4.4: `FrameUnexpected` on a server, push stream, or
  /// established CONNECT tunnel; `IdError` on a client with server push disabled),
  /// and malformed wire framing or peer QPACK decoding violations stay connection-fatal.
  fn route_advance_error(&mut self, error: AdvanceError) -> H3Error
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    let h3 = match error {
      AdvanceError::Protocol(e) => e,
      AdvanceError::PushPromise => {
        if !self.is_client || self.is_push || *self.connect_open {
          H3Error::FrameUnexpected
        } else {
          H3Error::IdError
        }
      }
      AdvanceError::HeaderBufferFull | AdvanceError::LocalQpackLimit => H3Error::ExcessiveLoad,
      AdvanceError::InvalidFieldName => H3Error::MessageError,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      AdvanceError::Blocked(_) => H3Error::QpackDecompressionFailed,
    };
    self.fail_or_reset(h3);
    h3
  }

  /// Whether this carrier already recorded a stream-scoped reset for its
  /// (non-tunnel) stream. Once set, the carrier stops yielding / scanning — the
  /// stream-scoped twin of the `phase.is_failed()` fuse the tunnel path uses, keeping
  /// [`Frames::next`] and [`drain_for_errors`](Self::drain_for_errors) at parity.
  fn stream_reset_recorded(&self) -> bool {
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if self.retired_now {
      return true;
    }
    self.pending_resets.contains(self.id)
  }

  /// Runs the semantic validator over the just-completed HEADERS section (a fresh,
  /// dedicated decode pass over the buffered bytes), routing a violation by SCOPE via
  /// [`fail_or_reset`](Self::fail_or_reset) — connection-fatal on the tunnel, a
  /// stream-scoped reset on a general request stream (RFC 9114 §4.1.2) — before
  /// returning it. The decode pass is independent of the yield decode the caller
  /// performs next (each
  /// [`decode_buffered_headers`](crate::stream::Items::decode_buffered_headers) is a
  /// fresh, idempotent decode over the same owned bytes).
  ///
  /// The QPACK DECODE itself is routed too: the recv FSM eager-validates only the
  /// FIRST section (see [`Items::advance`](crate::stream::Items::advance)), so for a
  /// NON-first accepted section (an interim 1xx or a trailing HEADERS) this is where a
  /// malformed QPACK section first surfaces. Funnelling the decode error through
  /// [`fail_or_reset`](Self::fail_or_reset) (not a bare `?`) is what makes a malformed
  /// interim/trailers section a ConnError on a tunnel stream and a RESET_STREAM on a
  /// general one, instead of a silent `Err` that leaves the stream live.
  fn validate_section(
    &mut self,
    kind: MessageKind,
    src: SectionSource,
  ) -> Result<validate::ValidatedSection, H3Error>
  where
    ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    let capsule_rules =
      matches!(kind, MessageKind::Response) && self.datagrams.is_datagram_protocol();
    let response_to_connect = matches!(kind, MessageKind::Response) && *self.is_connect;
    let mut hs = match self.decode_source(src) {
      Ok(hs) => hs,
      Err(e) => {
        self.fail_or_reset(e);
        return Err(e);
      }
    };
    match validate::validate_connection(kind, &mut hs, capsule_rules, response_to_connect) {
      Ok(summary) => Ok(summary),
      Err(e) => {
        self.fail_or_reset(e);
        Err(e)
      }
    }
  }

  /// Validates and classifies ONE accepted HEADERS section, the single routine
  /// [`Frames::next`] and [`drain_for_errors`](Self::drain_for_errors) BOTH run so the
  /// two paths cannot drift (the historically worst bug class in this crate). It owns
  /// the full "accept this section" decision:
  ///
  /// 1. **Placement** — a second `Initial` is a frame-placement violation routed
  ///    through [`fail_or_reset`](Self::fail_or_reset) (`FrameUnexpected`), gated on
  ///    placement state BOTH paths maintain identically: the server's
  ///    `first_headers_seen` (any second request leading section) and the client's
  ///    `final_response_seen` (a leading section after the FINAL response — interim 1xx
  ///    leadings are legal and do not arm it). This is the next/drain parity invariant:
  ///    every accept/reject decision here depends only on path-shared state, never on
  ///    the establish flag set in [`Frames::next`]'s yield tail.
  /// 2. **Validation** — the role-aware semantic validator runs under the
  ///    [`MessageKind`] the section's role + (for a client leading section) `:status`
  ///    class selects: `Request` (server), `Interim`/`Response` (client), `Trailers`
  ///    (either). EVERY decode / [`response_is_interim`](validate::response_is_interim)
  ///    / validate error is funnelled through [`fail_or_reset`](Self::fail_or_reset)
  ///    BEFORE it is returned (no bare `?` that would leave a condemned stream live).
  /// 3. **Bookkeeping** — `first_headers_seen` is set for an accepted `Initial`, and
  ///    `final_response_seen` (client) when that `Initial` is the final response (a
  ///    `Trailers` section re-arms neither). Both are committed BEFORE the semantic
  ///    validate, so placement is identical on both paths even if validation then fails.
  /// 4. **Leading-complete signal** — when the accepted `Initial` is the SERVER's request
  ///    or the CLIENT's FINAL (non-interim) response, the recv FSM is signalled via
  ///    `Items::complete_leading` (NOT for an interim 1xx), so its next HEADERS section is
  ///    classified as the trailing section even with NO intervening DATA (bodyless
  ///    trailers, RFC 9114 §4.1). Because the FSM cannot decode `:status`, this connection
  ///    signal is the only thing that distinguishes "the final response, then trailers"
  ///    from "another interim leading section". It runs here in the shared routine, so the
  ///    FSM transitions identically on the live and drop paths (next/drain parity).
  ///
  /// Returns the [`HeadersAccept`] classification so each caller can run its OWN tail
  /// (the live path yields the matching [`Frame`] after re-deciding the same `interim`;
  /// the drain marks abandonment and keeps scanning) — but the validation + error
  /// routing live HERE, once, for both. Operates on `&mut self` (no `items` borrow is
  /// live at any call site).
  fn accept_headers_section(
    &mut self,
    kind: HeadersKind,
    src: SectionSource,
  ) -> Result<HeadersAccept, H3Error>
  where
    ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    // A trailing section is never a placement violation (the FSM enforces
    // at-most-one / nothing-after) and never re-arms `first_headers_seen`.
    // Validate the trailing field section first so any QPACK wire error takes
    // precedence over stream-scoped `Content-Length` / `204`/`304` checks.
    if kind.is_trailers() {
      self.validate_section(MessageKind::Trailers, src)?;
      // A pushed answer whose promise said `HEAD`, or has not arrived yet, needed no
      // body: with no `DATA` octet received, its `Content-Length` is not enforced.
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      if self.pushed_head_without_body() {
        *self.recv_body = BodyPhase::Done;
        return Ok(HeadersAccept::Trailers);
      }
      if let Err(e) = self.recv_body.on_trailers() {
        self.fail_or_reset(e);
        return Err(e);
      }
      return Ok(HeadersAccept::Trailers);
    }
    // A leading (`Initial`) section. The role-based placement reject both paths apply,
    // gated on PLACEMENT state both paths maintain identically (next / drain parity):
    //
    // - SERVER: a second request leading section is illegal (`first_headers_seen`, set
    //   in this shared routine on the first accepted `Initial`).
    // - CLIENT: an `Initial` after the FINAL response is illegal (`final_response_seen`,
    //   set in this shared routine when a non-interim response is classified below).
    //   Interim (1xx) leading sections are legal and do NOT arm it, so this is NOT
    //   `first_headers_seen` (too strict) — and it is NOT `tunnel_established` (the
    //   readiness flag, set only on the LIVE yield), which on the drop path stays clear
    //   and would let a second leading section slip through unvalidated. THIS is the
    //   parity fix.
    let second_initial_illegal = if self.is_client {
      *self.final_response_seen
    } else {
      self.first_headers_seen
    };
    if second_initial_illegal {
      self.fail_or_reset(H3Error::FrameUnexpected);
      return Err(H3Error::FrameUnexpected);
    }
    // An accepted leading section: record it (gates the next second-`Initial` reject,
    // across `handle_stream` calls too) before validating, so the placement state is
    // committed identically on both paths even if validation then fails.
    self.first_headers_seen = true;
    if self.is_client {
      // A response: decide interim vs final by `:status` (a dedicated decode pass),
      // routing the decode AND the missing-`:status` malformed-message error through
      // the scope splitter, then validate under the kind the `:status` class selects.
      let interim = match self.classify_response(src)? {
        Some(interim) => interim,
        None => {
          self.fail_or_reset(H3Error::MessageError);
          return Err(H3Error::MessageError);
        }
      };
      let kind = if interim {
        MessageKind::Interim
      } else {
        // The FINAL response: arm the placement flag (BOTH paths) so a later `Initial`
        // on this stream is rejected identically on next and drain. Set BEFORE the
        // semantic validate so placement is committed even if validation then fails
        // (mirrors `first_headers_seen`). Establishment (the DATA gate / `Established`
        // event) is SEPARATE and stays live-only in `Frames::next`'s yield tail.
        *self.final_response_seen = true;
        MessageKind::Response
      };
      let summary = self.validate_section(kind, src)?;
      if !interim {
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        if self.is_push
          && !*self.req_method_head
          && self
            .push
            .as_deref()
            .is_some_and(|p| p.is_stream_head(self.id))
        {
          *self.req_method_head = true;
        }
        *self.recv_body = BodyPhase::for_response(
          summary.status_code.unwrap_or(200),
          *self.req_method_head,
          *self.is_connect,
          summary.content_length,
        );
        if summary.is_2xx {
          if self.is_tunnel || *self.is_connect {
            *self.connect_open = true;
          }
          *self.datagrams = self.datagrams.finalize_2xx();
        } else {
          // A non-2xx final response permanently terminates HTTP Datagram
          // eligibility on this request stream (RFC 9297 §2) and immediately
          // purges any queued optimistic client datagrams.
          *self.datagrams = self.datagrams.reject();
          #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
          if let Some(q) = self.dgram_tx.as_mut() {
            let sid = self.id;
            q.retain(|(s, _)| *s != sid);
          }
        }
        // The leading message is complete on the FINAL (non-interim) response: signal the
        // recv FSM so the NEXT HEADERS section is classified as the trailing section even
        // with NO intervening DATA (bodyless trailers, RFC 9114 §4.1). An interim 1xx does
        // NOT complete the leading message — leaving the FSM in its leading phase keeps a
        // subsequent interim / the final classified `Initial`. This runs on BOTH the live
        // (`Frames::next`) and drop-drain paths because it lives in this shared routine
        // (next/drain parity): the FSM transitions to its post-leading phase identically,
        // so bodyless trailers are recognised whether or not the driver pulled the
        // response. (After the final response `final_response_seen` is set, so a later
        // `Initial` is impossible — every subsequent HEADERS is now trailers, validated
        // under `MessageKind::Trailers`; a pseudo-header-bearing section is rejected there.)
        self.items.complete_leading();
      }
      Ok(HeadersAccept::Response { interim })
    } else {
      // A request: validate under `Request` (pseudo-header presence/ordering, CONNECT
      // / Extended-CONNECT shape, field rules).
      let summary = self.validate_section(MessageKind::Request, src)?;
      if summary.is_connect {
        *self.is_connect = true;
      }
      if summary.is_head {
        *self.req_method_head = true;
      }
      *self.recv_body =
        BodyPhase::for_request(summary.is_connect || self.is_tunnel, summary.content_length);
      if !self.datagrams.is_rejected() {
        if summary.is_datagram_protocol {
          *self.datagrams = DatagramState::EnabledProtocol;
        } else if summary.is_unknown_protocol && !self.datagrams.is_enabled() {
          *self.datagrams = DatagramState::PendingUnknownProtocol;
        }
      }
      // The server's single request IS the whole leading message: signal the recv FSM so
      // the next HEADERS section is trailers even with no DATA in between (bodyless
      // trailers). Shared routine ⇒ runs on the live and drop paths identically.
      self.items.complete_leading();
      Ok(HeadersAccept::Request)
    }
  }

  /// The `:status`-class scan a client leading section needs to tag itself interim
  /// (`Some(true)`) / final (`Some(false)`) / `None` (no `:status` — a malformed
  /// message). A dedicated decode pass whose decode error is routed through
  /// [`fail_or_reset`](Self::fail_or_reset) before being returned, so a malformed
  /// QPACK interim section (the FSM defers its validation) is not a silent `Err`.
  fn classify_response(&mut self, src: SectionSource) -> Result<Option<bool>, H3Error>
  where
    ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    let mut hs = match self.decode_source(src) {
      Ok(hs) => hs,
      Err(e) => {
        self.fail_or_reset(e);
        return Err(e);
      }
    };
    match validate::response_is_interim_connection(&mut hs) {
      Ok(interim) => Ok(interim),
      Err(e) => {
        self.fail_or_reset(e);
        Err(e)
      }
    }
  }

  /// The SERVER's handshake-READINESS side effect of the driver OBSERVING the first
  /// request HEADERS, run the moment [`Frames::next`] YIELDS the first
  /// [`Frame::Request`] to the driver — and ONLY then. This is deliberately NOT run
  /// from the drop-drain ([`drain_for_errors`](Self::drain_for_errors)): it is the SOLE
  /// place this readiness is granted, so this method is what makes it gate on
  /// observation, not decoding. See the observation-gating section on [`Connection`].
  ///
  /// Flips `request_received` (the gate [`accept_with`](Connection::accept_with) /
  /// [`send_response`](Connection::send_response) wait on — the [`Frame::Request`] yield
  /// is itself the signal, there is no event), exactly once: the carrier `take`s
  /// `on_first_request`, so a later HEADERS (itself a protocol error the FSM rejects)
  /// cannot re-trigger it. `None` on the client.
  ///
  /// The CLIENT's establish is intentionally NOT here: it must fire only on the FINAL
  /// (non-interim) response, which is known only after the `:status` classification, so
  /// [`Frames::next`] runs it in its yield tail (see
  /// [`establish_on_response`](Self::establish_on_response)). Operates on a disjoint
  /// field borrow rather than `&mut self` so [`Frames::next`] can call it while the
  /// yielded `HeaderSet` still borrows `items`.
  fn on_headers_decoded(on_first_request: &mut Option<&mut bool>) {
    // The server records the request as received at the first *yielded* request
    // HEADERS (this runs only from the `Frames::next` yield — not when the stream id
    // is registered, and not from the drop-drain), so a split / partial request cannot
    // let `accept_with` respond a round early and a dropped-unobserved request is never
    // accepted.
    if let Some(flag) = on_first_request.take() {
      *flag = true;
    }
  }

  /// The premature-DATA decision, shared by [`Frames::next`] and
  /// [`drain_for_errors`](Self::drain_for_errors) so the two DATA gates cannot drift:
  /// the yield path, the drop-drain, and a zero-length DATA frame all resolve through
  /// this single check (next/drain parity). It is ROLE/MODE-aware — the gate that opens
  /// the recv body differs by which message the body FOLLOWS:
  ///
  /// - **SERVER + `General`** — a normal request body follows the request HEADERS BEFORE
  ///   the server responds (RFC 9114 §4.1: `HEADERS DATA*`). The gate is the recv FSM's
  ///   LEADING section having completed
  ///   ([`Items::leading_complete`](crate::stream::Items::leading_complete) — the FSM
  ///   left `Phase::Headers` via `complete_leading` on the request), NOT `established`
  ///   (which the server only sets in `send_response`). An interim-only state never
  ///   reaches this arm (the server is the request RECEIVER), and the FSM still rejects
  ///   DATA before any HEADERS, so a leading-complete request body is legitimate, not
  ///   premature.
  /// - **SERVER + `Tunnel`** — no tunnel DATA before the 2xx (`accept_with` commits it):
  ///   gate on `established` (set on the single establish transition). A peer that
  ///   coalesces the CONNECT request HEADERS and DATA in one read is premature (RFC 9114
  ///   §4.4) — `accept_with` cannot run while this borrow is held.
  /// - **CLIENT (any mode)** — the response body follows the FINAL response (the tunnel
  ///   2xx or the general final), so gate on `established`, set only on the first FINAL
  ///   (non-interim) response. An interim 1xx does NOT open the body gate.
  ///
  /// DATA that fails the role/mode gate — empty or not — is a malformed message and routes
  /// through [`fail_or_reset`](Self::fail_or_reset): connection-fatal `MessageError` on the
  /// tunnel, a stream-scoped reset on a general request stream. Returns whether the DATA
  /// was premature (so the caller can `Err`/`return`):
  ///
  /// - `true`  → premature: the tunnel was `fail`ed, or the general stream's reset was
  ///   recorded, both with `MessageError`;
  /// - `false` → the gate is open: the caller handles the (possibly empty) DATA chunk.
  ///
  /// Called on `&mut self` at a point where no `items` borrow is live (the DATA chunk
  /// is re-sliced only after this returns `false`).
  fn fail_if_premature_data(&mut self) -> bool
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    // A `General` stream keys on its completed leading section (`final_response_seen`
    // on a client, `leading_complete` on a server) so drop-drain can discard legal body
    // DATA and still reach trailing HEADERS, while application readiness stays gated on
    // observation in `Frames::next`. A `Tunnel` connection keys on `tunnel_established`.
    let gate_open = if !self.is_tunnel {
      if self.is_client {
        *self.final_response_seen
      } else {
        self.items.leading_complete()
      }
    } else if !self.is_client && self.datagrams.is_datagram_protocol() {
      // RFC 9298 §5 / RFC 9484 §7.1 / RFC 9297 §3.5: recognized CONNECT-UDP /
      // CONNECT-IP requests allow optimistic client capsule DATA after request
      // HEADERS complete, before the server's 2xx response. Other Tunnel
      // protocols (such as WebSocket) and client responses keep the strict
      // establishment gate.
      self.items.leading_complete()
    } else {
      *self.tunnel_established
    };
    if gate_open {
      return false;
    }
    self.fail_or_reset(H3Error::MessageError);
    true
  }
}

impl<ReqBuf, EventBuf> RequestFrames<'_, '_, '_, ReqBuf, EventBuf>
where
  ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
  EventBuf: AsMut<[Option<Event>]>,
{
  /// Drives the request FSM over any input the driver did not consume, purely to
  /// detect a protocol violation, and routes the first one through the centralized
  /// fail transition. The yielded items are discarded (the driver chose not to read
  /// them, so any unread ESTABLISHED tunnel DATA in this call is abandoned); only an
  /// error matters. A DATA frame still passes the SAME establishment gate as
  /// [`Frames::next`] (the shared [`fail_if_premature_data`](Self::fail_if_premature_data)),
  /// so PREMATURE DATA — a peer §4.4 violation — is fatal on the drop path too, not
  /// silently discarded. A no-op once the connection is terminal — a drained-to-error
  /// FSM (its error already `fail`ed the connection) or one closed/reset out of band
  /// must not be re-driven.
  ///
  /// This path does the STRUCTURAL half of consuming the stream and nothing more, but it
  /// runs the FULL acceptance check on EVERY HEADERS section via the shared
  /// [`accept_headers_section`](Self::accept_headers_section) the live path uses
  /// (next/drain parity): placement, role-aware SEMANTIC validation, and the QPACK decode
  /// of a non-first section, with any error routed by scope through
  /// [`fail_or_reset`](Self::fail_or_reset). So a driver that DROPS [`Frames`] before
  /// consuming an invalid section still has it classified identically to the `next` path
  /// (a Tunnel violation fails the connection, a General one resets the stream), and a
  /// trailing forbidden/fatal frame is still caught — the whole reason the drop drain
  /// exists. It does NOT run the handshake-READINESS side effects
  /// ([`on_headers_decoded`](Self::on_headers_decoded)): validating bytes is not observing
  /// them, so a dropped-before-pull iterator grants no readiness. See the
  /// observation-gating section on [`Connection`].
  ///
  /// This is sync + infallible from the caller's view: it swallows the items and
  /// stops at the first error after calling [`Phase::fail_into`] (idempotent). It is
  /// the body [`Drop`] calls so the drain logic owns the `&mut` borrows directly
  /// rather than fighting the borrow checker across the drop glue.
  ///
  /// [`Items::next`]: crate::stream::Items::next
  fn drain_for_errors(&mut self) {
    // Already in the truly-terminal Failed state: the FSM error already routed
    // through `fail_into` (either eagerly by `Frames::next` or by an earlier drain),
    // so re-driving a post-error FSM would be wrong. Do not re-drive.
    //
    // Closing is NOT skipped here: a fatal request-stream frame received while
    // gracefully closing must still supersede the close — exactly the
    // `fail_supersedes_closing` semantics. Driving the FSM from Closing (or Open /
    // Handshaking) and finding NO error is a no-op (the state stays Closing); finding
    // an error calls `fail_into`, which transitions Closing → Failed, clears
    // `close_pending`, and records exactly one terminal ConnError.
    if self.phase.is_failed() {
      return;
    }
    // Stream-scoped twin of the `is_failed()` guard (next/drain parity): this carrier
    // already recorded a stream reset for its (non-tunnel) stream, so the stream is
    // being aborted — stop scanning. The connection stays live.
    if self.stream_reset_recorded() {
      return;
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if self.blocked_now {
      return;
    }
    loop {
      match self.advance_next_item() {
        // No protocol error in the remaining bytes: every supplied byte is now
        // validated. Discarding the items is intentional (the driver abandoned them).
        Ok(None) => return,
        Ok(Some(Advanced::PushPromise {
          push_id,
          section_start,
          acc_end,
        })) => {
          if self
            .accept_push_promise(
              push_id,
              SectionSource::BufferedSlice(section_start, acc_end),
            )
            .is_err()
          {
            return;
          }
        }
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        Ok(Some(Advanced::DynamicPushPromise { push_id })) => {
          if self
            .accept_push_promise(push_id, SectionSource::Dynamic)
            .is_err()
          {
            return;
          }
        }
        // A HEADERS section. It runs through the SAME `accept_headers_section` routine the
        // live path (`Frames::next`) uses (next/drain parity), so the role-based placement
        // reject, the role-aware SEMANTIC validation, and the QPACK DECODE of a non-first
        // section all happen identically here — and any error is routed by scope through
        // `fail_or_reset` (connection-fatal on the tunnel, a stream reset on a general
        // stream) before it returns. The routine also sets `first_headers_seen`; the drop
        // path adds only the UNOBSERVED-first-HEADERS abandonment bookkeeping below.
        Ok(Some(Advanced::Headers { acc_end, kind })) => {
          match self.accept_headers_section(kind, SectionSource::Buffered(acc_end)) {
            Ok(HeadersAccept::Request | HeadersAccept::Response { interim: false }) => {
              *self.request_abandoned = true;
            }
            Ok(HeadersAccept::Response { interim: true } | HeadersAccept::Trailers) => {}
            Err(_) => return,
          }
        }
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        Ok(Some(Advanced::DynamicHeaders { kind })) => {
          match self.accept_headers_section(kind, SectionSource::Dynamic) {
            Ok(HeadersAccept::Request | HeadersAccept::Response { interim: false }) => {
              *self.request_abandoned = true;
            }
            Ok(HeadersAccept::Response { interim: true } | HeadersAccept::Trailers) => {}
            Err(_) => return,
          }
        }
        // A DATA frame on the drop path passes the SAME establishment gate as
        // `Frames::next` (via the shared `fail_if_premature_data`), so premature DATA
        // is fatal on EVERY path — not just a drained iterator. A peer that coalesces
        // request HEADERS + DATA in one read and whose iterator the driver drops
        // (pulling only `Frame::Request`, or nothing) would otherwise have the
        // premature DATA silently discarded here while `request_received` stayed set,
        // letting a later `accept_with` establish on a stream that already smuggled
        // pre-accept bytes (RFC 9114 §4.4). This supersedes mere abandonment: a §4.4
        // violation by the peer fails the connection exactly as a trailing forbidden
        // frame already does, even after an UNOBSERVED first HEADERS set
        // `request_abandoned` above. Both empty and non-empty DATA items reach this
        // gate (the FSM yields empty occurrences too). Established DATA is discarded
        // (the driver abandoned it) and the scan continues.
        Ok(Some(Advanced::DataHeader(frame_len))) => {
          if self.fail_if_premature_data() {
            return;
          }
          if let Err(e) = self.recv_body.advance_data(frame_len) {
            self.fail_or_reset(e);
            return;
          }
        }
        Ok(Some(Advanced::Data { .. })) => {}
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        Err(AdvanceError::Blocked(ric)) => {
          let _ = self.handle_blocked(ric);
          return;
        }
        Err(e) => {
          // The same scope split the live path uses (`route_advance_error` →
          // `fail_or_reset`): connection-fatal on the tunnel or connection-level
          // framing/placement violations, a stream reset on a general stream (including
          // local HEADERS buffer exhaustion). Stop.
          let _ = self.route_advance_error(e);
          return;
        }
      }
    }
  }
}

impl<ReqBuf, EventBuf> Drop for RequestFrames<'_, '_, '_, ReqBuf, EventBuf> {
  /// Validates every byte handed to [`handle_stream`](Connection::handle_stream)
  /// for the request stream even when the returned iterator is not fully drained:
  /// an early-stopping driver still gets the remaining input checked for protocol
  /// errors (which become terminal via [`Phase::fail_into`]). Infallible — it never
  /// panics; the drain just discards items and `fail`s on the first error. A normal
  /// full drain leaves nothing here, so this is a no-op on the common path.
  fn drop(&mut self) {
    (self.drain_on_drop)(self);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if let Some(decoded) = self.qpack_decoded.as_deref_mut() {
      decoded.clear();
      if decoded.capacity() > 64 {
        decoded.shrink_to(64);
      }
    }
  }
}

/// The role of an inbound (peer-opened) unidirectional stream, as classified by
/// its leading type varint (RFC 9114 §6.2 / RFC 9204 §4.2).
#[derive(Clone, Copy, Eq, PartialEq)]
enum UniRole {
  /// The peer's control stream (type 0x00): carries its SETTINGS.
  ControlIn,
  /// The peer's QPACK encoder stream (type 0x02): idle while the dynamic table is
  /// disabled.
  QpackEncIn,
  /// The peer's QPACK decoder stream (type 0x03): idle.
  QpackDecIn,
  /// A GREASE / unknown stream type: its bytes are discarded (RFC 9114 §9).
  Ignored,
}

impl UniRole {
  /// The peer-side [`StreamRole`] for a *critical* uni role, or `None` for
  /// [`Ignored`](Self::Ignored). Used to register critical inbound streams and
  /// to route their bytes.
  const fn stream_role(self) -> Option<StreamRole> {
    Some(match self {
      Self::ControlIn => StreamRole::ControlIn,
      Self::QpackEncIn => StreamRole::QpackEncIn,
      Self::QpackDecIn => StreamRole::QpackDecIn,
      Self::Ignored => return None,
    })
  }
}

/// The state of one tracked inbound uni stream: either its leading type varint
/// (or a push stream's leading Push ID varint) is still mid-parse, or it has
/// been classified into a [`UniRole`].
#[derive(Clone, Copy)]
enum UniState {
  /// The leading type varint has not yet completed; `buf[..len]` holds the
  /// partial varint bytes seen so far (a QUIC varint is at most 8 bytes).
  Pending { buf: [u8; 8], len: usize },
  /// Stream type `0x01` (push stream) was decoded on a client with server push
  /// enabled; `buf[..len]` holds the partial Push ID varint bytes seen so far.
  PushIdPending { buf: [u8; 8], len: usize },
  /// The stream header completed and selected this role.
  Classified(UniRole),
}

/// Result of advancing an inbound unidirectional stream's header varint(s).
enum UniAdvance {
  /// More bytes are needed to finish the type varint or Push ID varint.
  More,
  /// Classified as a non-push uni role; remaining bytes start at `offset`.
  Classified { role: UniRole, offset: usize },
  /// Client push stream (`0x01`) completed its Push ID varint; HTTP/3 frames
  /// start at `offset`.
  PushOpened { push_id: u64, offset: usize },
}

/// One tracked inbound uni stream: its id and its current [`UniState`]. A
/// not-yet-classified stream occupies a slot too (as [`UniState::Pending`]), so
/// the same bounded table covers both phases.
#[derive(Clone, Copy)]
struct UniEntry {
  id: StreamId,
  state: UniState,
}

/// The capacity of the inbound-uni tracking table. Every inbound uni stream the
/// peer opens (its control + 2 QPACK streams, plus any GREASE / unknown streams)
/// occupies one slot — from the moment its first byte arrives (while its type
/// varint is still mid-parse) through classification. Exceeding this when
/// reserving a slot for a NEW id is [`H3Error::ExcessiveLoad`] rather than a
/// silent drop, so a flood of partial / GREASE streams cannot hide a later
/// critical stream.
const UNI_CAP: usize = 16;

/// Slots needed by the default inbound unidirectional-stream tracking table.
pub const UNI_TRACKING_CAP: usize = UNI_CAP;

/// One caller-provided storage slot for inbound unidirectional-stream tracking.
///
/// The contents are intentionally opaque: the connection stores private parser
/// state here while classifying peer-opened unidirectional streams. Use
/// [`UniSlot::EMPTY`] to initialize borrowed storage for
/// [`Connection::with_buffers`].
#[derive(Clone, Copy)]
pub struct UniSlot {
  entry: Option<UniEntry>,
}

impl UniSlot {
  /// An empty inbound-uni tracking slot.
  pub const EMPTY: Self = Self { entry: None };
}

/// Default inbound-uni tracking storage.
///
/// With `std` or `alloc`, the default connection stores this in a heap-backed
/// `Vec` so the default owned `Connection` stays small.
#[cfg(any(feature = "std", feature = "alloc"))]
pub type DefaultUniBuf<'a> = std::vec::Vec<UniSlot>;

/// Default inbound-uni tracking storage.
///
/// With no allocator available, the default is borrowed caller-owned storage so
/// borrowed connections stay small. Construct it with
/// [`Connection::with_buffers`].
#[cfg(not(any(feature = "std", feature = "alloc")))]
pub type DefaultUniBuf<'a> = &'a mut [UniSlot];

#[cfg(any(feature = "std", feature = "alloc"))]
fn default_uni_buf() -> DefaultUniBuf<'static> {
  std::vec![UniSlot::EMPTY; UNI_CAP]
}

/// Sub-state while streaming one RFC 9412 `Origin-Entry` on the client peer
/// control stream.
#[derive(Clone, Copy)]
enum OriginPhase {
  /// Reading the high byte of the 16-bit big-endian `Origin-Len`.
  LenHi,
  /// Reading the low byte of the 16-bit big-endian `Origin-Len`.
  LenLo,
  /// Streaming the `ASCII-Origin` bytes (`entry_pos < entry_len`).
  Body,
  /// Skipping the remainder of an `ORIGIN` frame past 1,024 payload bytes.
  SkipRest,
}

/// Which single-varint control frame is currently accumulating in
/// [`CtrlCur::SingleVarint`].
#[derive(Clone, Copy, Eq, PartialEq)]
enum SingleVarintKind {
  /// `GOAWAY` (`0x07`, RFC 9114 §7.2.6).
  GoAway,
  /// `MAX_PUSH_ID` (`0x0d`, RFC 9114 §7.2.7).
  MaxPushId,
  /// `CANCEL_PUSH` (`0x03`, RFC 9114 §7.2.3).
  CancelPush,
}

/// The frame currently being consumed on the peer control stream (after its
/// header has been parsed).
enum CtrlCur {
  /// At a frame boundary; the next bytes begin a frame header.
  None,
  /// Accumulating the first SETTINGS frame's payload into `payload[..acc]`.
  Settings { remaining: u64, acc: usize },
  /// Accumulating a single-varint control frame (`GOAWAY`, `MAX_PUSH_ID`, or
  /// `CANCEL_PUSH` — at most [`frame::GOAWAY_PAYLOAD_CAP`] = 8 bytes) into
  /// `buf[..acc]`, with `remaining` bytes still to come.
  SingleVarint {
    kind: SingleVarintKind,
    buf: [u8; frame::GOAWAY_PAYLOAD_CAP],
    acc: u8,
    remaining: u8,
  },
  /// Streaming an RFC 9412 `ORIGIN` frame entry-by-entry on the client's peer
  /// control stream. Each entry that fits is staged once in `payload[pending_len + 2..]`
  /// and compared once against `payload[..pending_len]` on completion; entries
  /// that do not fit or lie past 1,024 payload bytes are skipped without closing
  /// the connection, and `incomplete` records that something was left out.
  Origin {
    frame_remaining: u64,
    frame_consumed: u16,
    pending_len: u16,
    entry_len: u16,
    entry_pos: u16,
    frame_encoded_len: u16,
    validator: OriginValidator,
    pending_count: u8,
    frame_count: u8,
    len_hi: u8,
    phase: OriginPhase,
    staging: bool,
    incomplete: bool,
  },
  /// Accumulating an RFC 9218 `PRIORITY_UPDATE` frame's payload into
  /// `payload[..acc]` (server peer control stream only).
  PriorityUpdate {
    push: bool,
    acc: u16,
    remaining: u64,
  },
  /// Discarding a skipped payload: a server-side MAX_PUSH_ID, or a GREASE /
  /// unknown frame. (CANCEL_PUSH and a client-side MAX_PUSH_ID are rejected, not
  /// skipped — see [`ControlState::begin_frame`].)
  Skip { remaining: u64 },
}

/// Incremental parser for the peer's QPACK decoder stream (RFC 9204 §4.4) on a
/// static-table-only encoder.
///
/// With `QPACK_MAX_TABLE_CAPACITY = 0` we never reference the dynamic table, so
/// `Section Acknowledgment` (`1xxxxxxx`, §4.4.1) and `Insert Count Increment`
/// (`00xxxxxx`, §4.4.3) are always `QPACK_DECODER_STREAM_ERROR`. However, a peer
/// that resets or abandons a request stream (for instance after receiving our
/// GOAWAY rejection) may legitimately emit `Stream Cancellation` (`01xxxxxx` +
/// 6-bit prefixed QUIC stream ID, RFC 9204 §2.2.2.2 / §4.4.2). This parser
/// validates and consumes `Stream Cancellation` across arbitrary chunk boundaries
/// while rejecting all other instructions and malformed/overflowing stream IDs.
struct QpackDecoderState {
  value: u64,
  /// `u8::MAX` when between instructions; otherwise the bit shift (`0, 7, …, 63`)
  /// for the next continuation byte of an in-flight `Stream Cancellation` stream ID.
  shift: u8,
}

impl QpackDecoderState {
  const IDLE: u8 = u8::MAX;

  const fn new() -> Self {
    Self {
      value: 0,
      shift: Self::IDLE,
    }
  }

  fn feed(&mut self, bytes: &[u8]) -> Result<(), H3Error> {
    for &b in bytes {
      if self.shift == Self::IDLE {
        // Only `Stream Cancellation` (`01xxxxxx`, RFC 9204 §4.4.2) is legal when
        // dynamic-table capacity is 0; `1xxxxxxx` (Section Ack) and `00xxxxxx`
        // (Insert Count Increment) are decoder-stream errors.
        if b & 0xc0 != 0x40 {
          return Err(H3Error::QpackDecoderStreamError);
        }
        let prefix = b & 0x3f;
        if prefix == 0x3f {
          self.value = 63;
          self.shift = 0;
        }
      } else {
        let chunk = u64::from(b & 0x7f);
        // Reject any continuation payload whose shifted value would exceed the 62-bit
        // QUIC stream ID range (RFC 9000 §2.1) — including nonzero chunks at shift 63
        // that `checked_shl` alone would shift off the top of `u64`.
        let max_chunk = crate::varint::MAX
          .checked_shr(u32::from(self.shift))
          .ok_or(H3Error::QpackDecoderStreamError)?;
        if chunk > max_chunk {
          return Err(H3Error::QpackDecoderStreamError);
        }
        let add = chunk
          .checked_shl(u32::from(self.shift))
          .ok_or(H3Error::QpackDecoderStreamError)?;
        self.value = self
          .value
          .checked_add(add)
          .ok_or(H3Error::QpackDecoderStreamError)?;
        if self.value > crate::varint::MAX {
          return Err(H3Error::QpackDecoderStreamError);
        }
        if b & 0x80 == 0 {
          self.value = 0;
          self.shift = Self::IDLE;
        } else {
          let next_shift = self
            .shift
            .checked_add(7)
            .ok_or(H3Error::QpackDecoderStreamError)?;
          if next_shift >= 64 {
            return Err(H3Error::QpackDecoderStreamError);
          }
          self.shift = next_shift;
        }
      }
    }
    Ok(())
  }
}

/// Compact 8-byte `Option<u64>` for a 62-bit QUIC varint GOAWAY identifier: stores
/// `id + 1` in a `NonZeroU64` (valid because every QUIC varint satisfies
/// `id <= crate::varint::MAX < u64::MAX`), halving inline storage vs `Option<u64>`.
#[derive(Clone, Copy)]
struct OptGoAwayId(Option<core::num::NonZeroU64>);

impl OptGoAwayId {
  const NONE: Self = Self(None);

  /// Encodes a 62-bit varint identifier, returning `None` if `id > crate::varint::MAX`.
  const fn some(id: u64) -> Option<Self> {
    if id > crate::varint::MAX {
      return None;
    }
    match core::num::NonZeroU64::new(id.wrapping_add(1)) {
      Some(nz) => Some(Self(Some(nz))),
      None => None,
    }
  }

  /// Decodes the stored GOAWAY identifier, or `None` if unset.
  const fn get(self) -> Option<u64> {
    match self.0 {
      Some(nz) => Some(nz.get().saturating_sub(1)),
      None => None,
    }
  }

  /// Whether a GOAWAY identifier has been stored.
  const fn is_some(self) -> bool {
    self.0.is_some()
  }
}

/// The peer control stream's continuous frame parser (RFC 9114 §6.2.1 / §7.2).
///
/// The first frame MUST be SETTINGS (else [`H3Error::MissingSettings`]). After
/// it, the placement policy is role-aware (RFC 9114 §7.2):
///
/// - DATA / HEADERS / PUSH_PROMISE / an HTTP/2-reserved type / a second SETTINGS
///   → [`H3Error::FrameUnexpected`].
/// - CANCEL_PUSH → parsed; [`H3Error::IdError`] for a push ID beyond `MAX_PUSH_ID`
///   (or with push not enabled), and on a server for one it never promised.
/// - MAX_PUSH_ID → [`H3Error::FrameUnexpected`] for a client (it is client→server
///   only); a server records it, and it may not decrease.
/// - GOAWAY → parsed (RFC 9114 §5.2 / §7.2.6). Its payload must be exactly one
///   varint, else [`H3Error::FrameError`] (RFC 9114 §7.1). A client also requires a
///   client-initiated bidirectional stream ID, and neither role accepts an
///   identifier larger than the last one, else [`H3Error::IdError`] — see
///   [`accept_goaway`](Self::accept_goaway). The current (lowest) identifier is kept
///   in `goaway`.
/// - GREASE / unknown frames → skipped.
///
/// Bounded and no-alloc: a frame header buffers in `hdr_buf`, the SETTINGS
/// payload in `payload`, and single-varint control payloads in
/// [`CtrlCur::SingleVarint`]. An
/// oversize frame header is a graceful [`H3Error::FrameError`]; a SETTINGS payload
/// over the configured buffer capacity is [`H3Error::ExcessiveLoad`] (an
/// excessive-load policy). Neither panics. The default payload storage follows
/// [`DefaultCtrlBuf`].
struct ControlState<'a, B = DefaultCtrlBuf<'a>> {
  settings_seen: bool,
  /// Whether at least one validated RFC 9412 `ORIGIN` frame has completed on
  /// this client's peer control stream (distinguishing an empty `ORIGIN` frame
  /// from never having received one).
  origin_received: bool,
  /// When `true`, client connections ignore RFC 9412 `ORIGIN` frames as
  /// unknown/skipped (RFC 8336 §2.2 for proxy-configured clients) without
  /// applying ORIGIN-specific limits or mutating `peer_origins`.
  ignore_origin: bool,
  /// Validated `ORIGIN` byte prefix length in `payload[..origin_len]`.
  origin_len: u16,
  /// Number of validated origins stored in `payload[..origin_len]`.
  origin_count: u16,
  /// The identifier of the peer's most recent GOAWAY — the lowest it has sent,
  /// since a larger one is rejected — or `None` before any. Read by
  /// [`Connection::peer_goaway`] and the new-request gates.
  goaway: OptGoAwayId,
  /// Server only: the largest Push ID advertised by the client's `MAX_PUSH_ID`
  /// frames (`None` before any `MAX_PUSH_ID` arrives). Enforces RFC 9114 §7.2.7
  /// monotonicity and gates push `PRIORITY_UPDATE` (`0xf0701`) / `CANCEL_PUSH`.
  peer_max_push_id: OptGoAwayId,
  cur: CtrlCur,
  hdr_buf: [u8; CTRL_HDR_CAP],
  hdr_len: u8,
  payload: B,
  _storage: PhantomData<&'a mut ()>,
}

/// What one [`ControlState::feed`] call completed on the peer control stream.
#[derive(Default)]
struct CtrlFeed {
  /// The peer's SETTINGS, from the call whose bytes completed that frame (at most
  /// once per connection).
  settings: Option<Settings>,
  /// The peer's GOAWAY identifier, when a GOAWAY frame in this call set or lowered
  /// it; the lowest, if several did.
  goaway: Option<u64>,
  /// Summary of the validated RFC 9412 `ORIGIN` frame(s) completed in this call.
  origin: Option<OriginInfo>,
  /// New highest `MAX_PUSH_ID` accepted from the client in this call (server only).
  max_push_id: Option<u64>,
}

/// One control-stream action delivered by [`ControlState::feed`] to its caller.
enum CtrlAction {
  /// Validates that `push_id` referenced by an inbound RFC 9218 push
  /// `PRIORITY_UPDATE` (`0xf0701`) has actually been promised on this server
  /// connection before any Priority Field Value decoding/ignoring runs.
  CheckPushPriority(u64),
  /// Validated RFC 9218 `PRIORITY_UPDATE` frame.
  PriorityUpdate(PriorityUpdate),
  /// Client raised `MAX_PUSH_ID` (server only).
  MaxPushId(u64),
  /// Validated `CANCEL_PUSH` frame with the current `peer_max_push_id`.
  CancelPush { push_id: u64, peer_max: Option<u64> },
}

impl<B> ControlState<'_, B> {
  /// A fresh parser backed by caller-provided SETTINGS payload storage.
  fn with_buffer(payload: B) -> Self {
    Self {
      settings_seen: false,
      origin_received: false,
      ignore_origin: false,
      origin_len: 0,
      origin_count: 0,
      goaway: OptGoAwayId::NONE,
      peer_max_push_id: OptGoAwayId::NONE,
      cur: CtrlCur::None,
      hdr_buf: [0u8; CTRL_HDR_CAP],
      hdr_len: 0,
      payload,
      _storage: PhantomData,
    }
  }

  /// Returns an iterator over the validated RFC 9412 `ORIGIN` entries when at
  /// least one `ORIGIN` frame has completed, or `None` before any has arrived.
  fn peer_origins(&self) -> Option<PeerOrigins<'_>>
  where
    B: AsRef<[u8]>,
  {
    if !self.origin_received {
      return None;
    }
    let slice = self.payload.as_ref().get(..usize::from(self.origin_len))?;
    Some(PeerOrigins::new(slice))
  }

  /// Configures whether RFC 9412 `ORIGIN` frames are skipped as ignored
  /// (RFC 8336 §2.2 proxy client mode). Enabling while mid-`ORIGIN` frame
  /// cleanly transitions the parser to `CtrlCur::Skip` and clears any retained
  /// Origin Set.
  fn set_ignore_origin(&mut self, ignore: bool) {
    self.ignore_origin = ignore;
    if ignore {
      self.origin_received = false;
      self.origin_len = 0;
      self.origin_count = 0;
      if let CtrlCur::Origin {
        frame_remaining, ..
      } = self.cur
      {
        self.cur = CtrlCur::Skip {
          remaining: frame_remaining,
        };
      }
    }
  }

  /// Removes `target` from the committed RFC 9412 Origin Set (for example,
  /// after receiving an HTTP `421 Misdirected Request` response per RFC 8336
  /// §2.3), returning `true` if the origin was present.
  ///
  /// Safe to call even while another `ORIGIN` frame is partially buffered across
  /// fragmented reads: shifts any pending entries and the single staged entry
  /// down in place.
  fn remove_peer_origin(&mut self, target: &str) -> bool
  where
    B: AsMut<[u8]>,
  {
    if !self.origin_received || self.origin_len == 0 {
      return false;
    }
    let target_bytes = target.as_bytes();
    let orig_len = usize::from(self.origin_len);
    let Self {
      origin_len,
      origin_count,
      cur,
      payload,
      ..
    } = self;
    let payload = payload.as_mut();
    let Some(committed) = payload.get(..orig_len) else {
      return false;
    };
    let mut pos = 0usize;
    let mut found: Option<(usize, usize)> = None;
    while pos < committed.len() {
      let rest = committed.get(pos..).unwrap_or(&[]);
      let Ok((consumed, entry)) = origin::decode_origin_entry(rest) else {
        break;
      };
      let end = pos.saturating_add(consumed);
      if entry == target_bytes {
        found = Some((pos, end));
        break;
      }
      pos = end;
    }
    let Some((rm_start, rm_end)) = found else {
      return false;
    };
    let rm_width = rm_end.saturating_sub(rm_start);
    let Ok(rm_width_u16) = u16::try_from(rm_width) else {
      return false;
    };

    match cur {
      CtrlCur::Origin {
        pending_len,
        entry_pos,
        pending_count,
        phase,
        staging,
        ..
      } => {
        let p_len = usize::from(*pending_len);
        let tail = if matches!(phase, OriginPhase::Body) && *staging {
          p_len
            .saturating_add(2)
            .saturating_add(usize::from(*entry_pos))
        } else {
          p_len
        };
        if rm_end < tail && payload.get(..tail).is_some() {
          payload.copy_within(rm_end..tail, rm_start);
        }
        *origin_len = origin_len.saturating_sub(rm_width_u16);
        *origin_count = origin_count.saturating_sub(1);
        *pending_len = pending_len.saturating_sub(rm_width_u16);
        *pending_count = pending_count.saturating_sub(1);
      }
      _ => {
        if rm_end < orig_len && payload.get(..orig_len).is_some() {
          payload.copy_within(rm_end..orig_len, rm_start);
        }
        *origin_len = origin_len.saturating_sub(rm_width_u16);
        *origin_count = origin_count.saturating_sub(1);
      }
    }
    true
  }

  /// Feeds inbound control-stream `bytes`, advancing the frame loop. The returned
  /// [`CtrlFeed`] carries the peer's SETTINGS exactly once — from the call that
  /// completes the first (SETTINGS) frame's payload — the GOAWAY identifier
  /// whenever a GOAWAY frame completed in this call set or lowered it, and the
  /// latest validated `ORIGIN` summary. Valid RFC 9218 `PRIORITY_UPDATE`,
  /// `MAX_PUSH_ID`, and `CANCEL_PUSH` frames are delivered via `on_action`. A
  /// protocol violation takes precedence over anything completed earlier in the
  /// same call.
  ///
  /// `is_client` selects the role-dependent policy (RFC 9114 §7.2, RFC 9412 §2.1,
  /// RFC 9218 §7.2): a client rejects `MAX_PUSH_ID` and `PRIORITY_UPDATE`, while
  /// a server ignores `ORIGIN`; and a client requires a GOAWAY to carry a
  /// client-initiated bidirectional stream ID.
  fn feed(
    &mut self,
    is_client: bool,
    bytes: &[u8],
    on_action: &mut impl FnMut(CtrlAction) -> Result<(), H3Error>,
  ) -> Result<CtrlFeed, H3Error>
  where
    B: AsMut<[u8]>,
  {
    let mut pos = 0usize;
    let mut fed = CtrlFeed::default();
    loop {
      match self.cur {
        CtrlCur::None => match self.read_header(bytes, &mut pos)? {
          None => return Ok(fed), // header not yet complete
          Some(hdr) => {
            self.begin_frame(is_client, hdr, &mut fed)?;
          }
        },
        CtrlCur::Settings { remaining, acc } => {
          match Self::take_into(self.payload.as_mut(), acc, remaining, bytes, &mut pos)? {
            FramePart::More { remaining, acc } => {
              self.cur = CtrlCur::Settings { remaining, acc };
              return Ok(fed);
            }
            FramePart::Done { acc } => {
              let payload = self.payload.as_mut().get(..acc).unwrap_or(&[]);
              let settings = Settings::decode_payload(payload).map_err(|e| match e {
                crate::settings::SettingsError::Truncated(_)
                | crate::settings::SettingsError::Varint(_) => H3Error::FrameError,
                crate::settings::SettingsError::Duplicate(_)
                | crate::settings::SettingsError::Reserved(_)
                | crate::settings::SettingsError::InvalidConnectProtocol(_)
                | crate::settings::SettingsError::InvalidH3Datagram(_) => H3Error::SettingsError,
              })?;
              fed.settings = Some(settings);
              self.cur = CtrlCur::None;
            }
          }
        }
        CtrlCur::SingleVarint {
          kind,
          mut buf,
          acc,
          remaining,
        } => {
          let part = Self::take_into(
            &mut buf,
            usize::from(acc),
            u64::from(remaining),
            bytes,
            &mut pos,
          )?;
          match part {
            FramePart::More { remaining, acc } => {
              // Both counters stay within the 8-byte payload `begin_frame` admitted,
              // so they fit `u8` again; a failed conversion is unreachable and reads
              // as a malformed frame rather than a panic.
              let (Ok(acc), Ok(remaining)) = (u8::try_from(acc), u8::try_from(remaining)) else {
                return Err(H3Error::FrameError);
              };
              self.cur = CtrlCur::SingleVarint {
                kind,
                buf,
                acc,
                remaining,
              };
              return Ok(fed);
            }
            FramePart::Done { acc } => {
              let slice = buf.get(..acc).unwrap_or(&[]);
              match kind {
                SingleVarintKind::GoAway => {
                  let id = frame::decode_goaway(slice)?;
                  if self.accept_goaway(is_client, id)? {
                    fed.goaway = Some(id);
                  }
                }
                SingleVarintKind::MaxPushId => {
                  let id = frame::decode_max_push_id(slice)?;
                  if self.accept_max_push_id(id)? {
                    on_action(CtrlAction::MaxPushId(id))?;
                    fed.max_push_id = Some(id);
                  }
                }
                SingleVarintKind::CancelPush => {
                  let id = frame::decode_cancel_push(slice)?;
                  on_action(CtrlAction::CancelPush {
                    push_id: id,
                    peer_max: self.peer_max_push_id.get(),
                  })?;
                }
              }
              self.cur = CtrlCur::None;
            }
          }
        }
        CtrlCur::Origin {
          mut frame_remaining,
          mut frame_consumed,
          mut pending_len,
          mut entry_len,
          mut entry_pos,
          mut frame_encoded_len,
          mut validator,
          mut pending_count,
          mut frame_count,
          mut len_hi,
          mut phase,
          mut staging,
          mut incomplete,
        } => {
          loop {
            if matches!(phase, OriginPhase::SkipRest) {
              match Self::skip(frame_remaining, bytes, &mut pos) {
                Some(rem) => {
                  self.cur = CtrlCur::Origin {
                    frame_remaining: rem,
                    frame_consumed,
                    pending_len,
                    entry_len,
                    entry_pos,
                    frame_encoded_len,
                    validator,
                    pending_count,
                    frame_count,
                    len_hi,
                    phase,
                    staging,
                    incomplete,
                  };
                  return Ok(fed);
                }
                None => {
                  self.origin_received = true;
                  self.origin_len = pending_len;
                  self.origin_count = u16::from(pending_count);
                  let prev_complete = fed.origin.is_none_or(|prev| prev.is_complete());
                  fed.origin = Some(OriginInfo::with_complete(
                    u16::from(frame_count),
                    frame_encoded_len,
                    prev_complete && !incomplete,
                  ));
                  self.cur = CtrlCur::None;
                  break;
                }
              }
            }
            if frame_remaining == 0 && matches!(phase, OriginPhase::LenHi) {
              self.origin_received = true;
              self.origin_len = pending_len;
              self.origin_count = u16::from(pending_count);
              let prev_complete = fed.origin.is_none_or(|prev| prev.is_complete());
              fed.origin = Some(OriginInfo::with_complete(
                u16::from(frame_count),
                frame_encoded_len,
                prev_complete && !incomplete,
              ));
              self.cur = CtrlCur::None;
              break;
            }
            match phase {
              OriginPhase::LenHi => {
                if usize::from(frame_consumed) >= origin::MAX_ORIGIN_PAYLOAD_LEN {
                  incomplete = true;
                  phase = OriginPhase::SkipRest;
                  continue;
                }
                if frame_remaining < 2 {
                  return Err(H3Error::FrameError);
                }
                let Some(&b) = bytes.get(pos) else {
                  self.cur = CtrlCur::Origin {
                    frame_remaining,
                    frame_consumed,
                    pending_len,
                    entry_len,
                    entry_pos,
                    frame_encoded_len,
                    validator,
                    pending_count,
                    frame_count,
                    len_hi,
                    phase,
                    staging,
                    incomplete,
                  };
                  return Ok(fed);
                };
                pos = pos.saturating_add(1);
                frame_remaining = frame_remaining.saturating_sub(1);
                frame_consumed = frame_consumed.saturating_add(1);
                len_hi = b;
                phase = OriginPhase::LenLo;
              }
              OriginPhase::LenLo => {
                let Some(&b) = bytes.get(pos) else {
                  self.cur = CtrlCur::Origin {
                    frame_remaining,
                    frame_consumed,
                    pending_len,
                    entry_len,
                    entry_pos,
                    frame_encoded_len,
                    validator,
                    pending_count,
                    frame_count,
                    len_hi,
                    phase,
                    staging,
                    incomplete,
                  };
                  return Ok(fed);
                };
                pos = pos.saturating_add(1);
                frame_remaining = frame_remaining.saturating_sub(1);
                frame_consumed = frame_consumed.saturating_add(1);
                entry_len = u16::from_be_bytes([len_hi, b]);
                if u64::from(entry_len) > frame_remaining {
                  return Err(H3Error::FrameError);
                }
                if usize::from(frame_consumed).saturating_add(usize::from(entry_len))
                  > origin::MAX_ORIGIN_PAYLOAD_LEN
                {
                  incomplete = true;
                  phase = OriginPhase::SkipRest;
                  continue;
                }
                if entry_len == 0 {
                  // RFC 8336 §2.2: empty ASCII-Origin fails parsing -> ignore entry.
                  phase = OriginPhase::LenHi;
                  continue;
                }
                let p_len = usize::from(pending_len);
                let cap = self
                  .payload
                  .as_mut()
                  .len()
                  .min(origin::MAX_ORIGIN_PAYLOAD_LEN);
                let fits = p_len
                  .checked_add(2)
                  .and_then(|v| v.checked_add(usize::from(entry_len)))
                  .is_some_and(|end| end <= cap);
                validator = OriginValidator::new();
                entry_pos = 0;
                staging = fits;
                phase = OriginPhase::Body;
              }
              OriginPhase::Body => {
                let rem_entry = usize::from(entry_len.saturating_sub(entry_pos));
                let avail = bytes.len().saturating_sub(pos);
                if avail == 0 {
                  self.cur = CtrlCur::Origin {
                    frame_remaining,
                    frame_consumed,
                    pending_len,
                    entry_len,
                    entry_pos,
                    frame_encoded_len,
                    validator,
                    pending_count,
                    frame_count,
                    len_hi,
                    phase,
                    staging,
                    incomplete,
                  };
                  return Ok(fed);
                }
                let take = rem_entry.min(avail);
                let end_in = pos.saturating_add(take);
                let Some(chunk) = bytes.get(pos..end_in) else {
                  return Err(H3Error::FrameError);
                };
                validator.feed(chunk);
                let p_len = usize::from(pending_len);
                let e_pos = usize::from(entry_pos);
                if staging {
                  let dst_start = p_len.saturating_add(2).saturating_add(e_pos);
                  let dst_end = dst_start.saturating_add(take);
                  if let Some(dst) = self.payload.as_mut().get_mut(dst_start..dst_end) {
                    dst.copy_from_slice(chunk);
                  } else {
                    staging = false;
                  }
                }
                pos = end_in;
                let take_u16 = u16::try_from(take).unwrap_or(u16::MAX);
                entry_pos = entry_pos.saturating_add(take_u16);
                frame_remaining = frame_remaining.saturating_sub(u64::from(take_u16));
                frame_consumed = frame_consumed.saturating_add(take_u16);
                if entry_pos == entry_len {
                  if validator.finish() {
                    frame_count = frame_count.saturating_add(1);
                    frame_encoded_len =
                      frame_encoded_len.saturating_add(entry_len.saturating_add(2));
                    if staging {
                      let e_len = usize::from(entry_len);
                      let body_start = p_len.saturating_add(2);
                      let body_end = body_start.saturating_add(e_len);
                      let payload = self.payload.as_mut();
                      let is_dup = match (payload.get(..p_len), payload.get(body_start..body_end)) {
                        (Some(retained), Some(candidate)) => contains_origin(retained, candidate),
                        _ => false,
                      };
                      if !is_dup {
                        if usize::from(pending_count) < origin::MAX_ORIGINS_PER_FRAME
                          && let Some(entry_total) = 2u16.checked_add(entry_len)
                          && let Some(next_len) = pending_len.checked_add(entry_total)
                        {
                          if let Some(hdr_dst) = payload.get_mut(p_len..body_start) {
                            hdr_dst.copy_from_slice(&entry_len.to_be_bytes());
                          }
                          pending_len = next_len;
                          pending_count = pending_count.saturating_add(1);
                        } else {
                          incomplete = true;
                        }
                      }
                    } else {
                      incomplete = true;
                    }
                  }
                  staging = false;
                  phase = OriginPhase::LenHi;
                }
              }
              OriginPhase::SkipRest => {}
            }
          }
        }
        CtrlCur::PriorityUpdate {
          push,
          acc,
          remaining,
        } => {
          let part = Self::take_into(
            self.payload.as_mut(),
            usize::from(acc),
            remaining,
            bytes,
            &mut pos,
          )?;
          match part {
            FramePart::More { remaining, acc } => {
              let acc = u16::try_from(acc).map_err(|_| H3Error::ExcessiveLoad)?;
              self.cur = CtrlCur::PriorityUpdate {
                push,
                acc,
                remaining,
              };
              return Ok(fed);
            }
            FramePart::Done { acc } => {
              let slice = self
                .payload
                .as_mut()
                .get(..acc)
                .ok_or(H3Error::FrameError)?;
              if push {
                // Validate the element-ID varint first (empty/truncated is FrameError),
                // then enforce RFC 9218 §7.2: Push ID must not exceed peer MAX_PUSH_ID
                // (checked before ignoring a syntactically invalid Priority Field Value).
                let (push_id, _) = frame::split_priority_update(slice)?;
                if !self
                  .peer_max_push_id
                  .get()
                  .is_some_and(|max| push_id <= max)
                {
                  return Err(H3Error::IdError);
                }
                on_action(CtrlAction::CheckPushPriority(push_id))?;
              }
              if let Some(update) = frame::decode_priority_update(push, slice)? {
                on_action(CtrlAction::PriorityUpdate(update))?;
              }
              self.cur = CtrlCur::None;
            }
          }
        }
        CtrlCur::Skip { remaining } => match Self::skip(remaining, bytes, &mut pos) {
          Some(remaining) => {
            self.cur = CtrlCur::Skip { remaining };
            return Ok(fed);
          }
          None => self.cur = CtrlCur::None,
        },
      }
    }
  }

  /// Applies the identifier `id` of a peer GOAWAY whose payload decoded, returning
  /// whether it set or lowered the limit — `false` for a repeat of the current one.
  ///
  /// - **Type.** A server's GOAWAY, which only a client receives, carries a
  ///   client-initiated bidirectional stream ID: its two low bits are clear
  ///   (RFC 9000 §2.1). RFC 9114 §7.2.6: "A client MUST treat receipt of a GOAWAY
  ///   frame containing a stream ID of any other type as a connection error of type
  ///   H3_ID_ERROR." A client's GOAWAY carries a push ID, which has no such form.
  /// - **Order.** RFC 9114 §5.2: "Receiving a GOAWAY containing a larger identifier
  ///   than previously received MUST be treated as a connection error of type
  ///   H3_ID_ERROR." The same identifier again changes nothing; a smaller one
  ///   narrows the limit.
  fn accept_goaway(&mut self, is_client: bool, id: u64) -> Result<bool, H3Error> {
    if is_client && !is_client_bidi(id) {
      return Err(H3Error::IdError);
    }
    let encoded = OptGoAwayId::some(id).ok_or(H3Error::IdError)?;
    match self.goaway.get() {
      Some(last) if id > last => Err(H3Error::IdError),
      Some(last) if id == last => Ok(false),
      _ => {
        self.goaway = encoded;
        Ok(true)
      }
    }
  }

  /// Applies the Push ID from a client's `MAX_PUSH_ID` frame (RFC 9114 §7.2.7),
  /// enforcing monotonic non-decreasing values (`H3_ID_ERROR` on decrease) and
  /// returning `true` if the limit was set for the first time or increased.
  fn accept_max_push_id(&mut self, id: u64) -> Result<bool, H3Error> {
    let encoded = OptGoAwayId::some(id).ok_or(H3Error::IdError)?;
    match self.peer_max_push_id.get() {
      Some(prev) if id < prev => Err(H3Error::IdError),
      Some(prev) if id == prev => Ok(false),
      _ => {
        self.peer_max_push_id = encoded;
        Ok(true)
      }
    }
  }

  /// Reassembles a frame header byte-by-byte from `bytes[*pos..]`. Returns the
  /// decoded header (advancing `pos`), or `None` if more bytes are needed.
  fn read_header(
    &mut self,
    bytes: &[u8],
    pos: &mut usize,
  ) -> Result<Option<frame::FrameHeader>, H3Error> {
    loop {
      let Some(&b) = bytes.get(*pos) else {
        return Ok(None);
      };
      *pos = pos.saturating_add(1);
      let slot = self
        .hdr_buf
        .get_mut(usize::from(self.hdr_len))
        .ok_or(H3Error::FrameError)?;
      *slot = b;
      self.hdr_len = self.hdr_len.saturating_add(1);
      let next_len = usize::from(self.hdr_len);
      match frame::decode_header(self.hdr_buf.get(..next_len).unwrap_or(&[])) {
        Err(frame::FrameError::Truncated(_)) => {
          if next_len >= CTRL_HDR_CAP {
            return Err(H3Error::FrameError);
          }
        }
        Err(_) => return Err(H3Error::FrameError),
        Ok((_, hdr)) => {
          self.hdr_len = 0;
          return Ok(Some(hdr));
        }
      }
    }
  }

  /// Applies the control-stream frame-placement policy to a freshly decoded
  /// header and arms `cur` to consume its payload. `is_client` selects the
  /// role-dependent rules for push, `ORIGIN` (RFC 9412 §2.1), and
  /// `PRIORITY_UPDATE` (RFC 9218 §7.2) frames.
  fn begin_frame(
    &mut self,
    is_client: bool,
    hdr: frame::FrameHeader,
    fed: &mut CtrlFeed,
  ) -> Result<(), H3Error>
  where
    B: AsMut<[u8]>,
  {
    match hdr.kind() {
      frame::FrameKind::Settings => {
        if self.settings_seen {
          // A second SETTINGS frame on the control stream (RFC 9114 §7.2.4).
          return Err(H3Error::FrameUnexpected);
        }
        self.settings_seen = true;
        let remaining = hdr.length();
        let cap = self.payload.as_mut().len().min(CTRL_CAP);
        if usize::try_from(remaining).map_err(|_| H3Error::ExcessiveLoad)? > cap {
          // The SETTINGS payload exceeded the configured memory bound: an
          // excessive-load policy, not a malformed-frame error.
          return Err(H3Error::ExcessiveLoad);
        }
        self.cur = CtrlCur::Settings { remaining, acc: 0 };
        Ok(())
      }
      // The first control-stream frame MUST be SETTINGS (RFC 9114 §6.2.1).
      _ if !self.settings_seen => Err(H3Error::MissingSettings),
      // CANCEL_PUSH (RFC 9114 §7.2.3): single-varint payload (`1..=8` bytes).
      // Range validation against active `MAX_PUSH_ID` runs on completion so
      // malformed payloads still report `H3_FRAME_ERROR` and out-of-range /
      // disabled push IDs report `H3_ID_ERROR`.
      frame::FrameKind::CancelPush => {
        let remaining = usize::try_from(hdr.length())
          .ok()
          .filter(|len| (1..=frame::GOAWAY_PAYLOAD_CAP).contains(len))
          .and_then(|len| u8::try_from(len).ok())
          .ok_or(H3Error::FrameError)?;
        self.cur = CtrlCur::SingleVarint {
          kind: SingleVarintKind::CancelPush,
          buf: [0u8; frame::GOAWAY_PAYLOAD_CAP],
          acc: 0,
          remaining,
        };
        Ok(())
      }
      // MAX_PUSH_ID (RFC 9114 §7.2.7) is client→server only. A client receiving
      // it from the server is H3_FRAME_UNEXPECTED; a server parses its single
      // varint payload and enforces non-decreasing monotonicity.
      frame::FrameKind::MaxPushId => {
        if is_client {
          return Err(H3Error::FrameUnexpected);
        }
        let remaining = usize::try_from(hdr.length())
          .ok()
          .filter(|len| (1..=frame::GOAWAY_PAYLOAD_CAP).contains(len))
          .and_then(|len| u8::try_from(len).ok())
          .ok_or(H3Error::FrameError)?;
        self.cur = CtrlCur::SingleVarint {
          kind: SingleVarintKind::MaxPushId,
          buf: [0u8; frame::GOAWAY_PAYLOAD_CAP],
          acc: 0,
          remaining,
        };
        Ok(())
      }
      // GOAWAY (RFC 9114 §7.2.6): the payload is one varint, so 1 to 8 bytes. An
      // empty payload ends before that field and a longer one carries bytes after
      // it — both H3_FRAME_ERROR (RFC 9114 §7.1) — so they are rejected here without
      // buffering. Within the range, the varint's own width is checked against the
      // length once the payload is in (`frame::decode_goaway`).
      frame::FrameKind::GoAway => {
        let remaining = usize::try_from(hdr.length())
          .ok()
          .filter(|len| (1..=frame::GOAWAY_PAYLOAD_CAP).contains(len))
          .and_then(|len| u8::try_from(len).ok())
          .ok_or(H3Error::FrameError)?;
        self.cur = CtrlCur::SingleVarint {
          kind: SingleVarintKind::GoAway,
          buf: [0u8; frame::GOAWAY_PAYLOAD_CAP],
          acc: 0,
          remaining,
        };
        Ok(())
      }
      // ORIGIN (RFC 9412 §2.1 / RFC 8336 §2.2–§2.3): meaningful only on the
      // server's control stream; a server receiving ORIGIN from a client after
      // SETTINGS MUST ignore it. Multiple ORIGIN frames accumulate distinct
      // canonical valid origins into the connection's Origin Set; invalid
      // individual ASCII-Origin entries are ignored, entries that do not fit or
      // lie past 1,024 payload bytes are skipped (`OriginInfo::is_complete() == false`),
      // and broken framing stays fatal.
      frame::FrameKind::Origin => {
        if !is_client || self.ignore_origin {
          self.cur = CtrlCur::Skip {
            remaining: hdr.length(),
          };
          return Ok(());
        }
        let remaining = hdr.length();
        if remaining == 0 {
          self.origin_received = true;
          let prev_complete = fed.origin.is_none_or(|prev| prev.is_complete());
          fed.origin = Some(OriginInfo::with_complete(0, 0, prev_complete));
          return Ok(());
        }
        let pending_count = u8::try_from(self.origin_count).unwrap_or(u8::MAX);
        self.cur = CtrlCur::Origin {
          frame_remaining: remaining,
          frame_consumed: 0,
          pending_len: self.origin_len,
          entry_len: 0,
          entry_pos: 0,
          frame_encoded_len: 0,
          validator: OriginValidator::new(),
          pending_count,
          frame_count: 0,
          len_hi: 0,
          phase: OriginPhase::LenHi,
          staging: false,
          incomplete: false,
        };
        Ok(())
      }
      // PRIORITY_UPDATE (RFC 9218 §7.2): client→server control-stream frame only.
      frame::FrameKind::PriorityUpdateRequest | frame::FrameKind::PriorityUpdatePush => {
        if is_client {
          return Err(H3Error::FrameUnexpected);
        }
        let remaining = hdr.length();
        if remaining == 0 {
          // Must at least carry the Prioritized Element ID varint.
          return Err(H3Error::FrameError);
        }
        let cap = self.payload.as_mut().len().min(CTRL_CAP);
        if !usize::try_from(remaining).is_ok_and(|rem_usize| rem_usize <= cap) {
          return Err(H3Error::ExcessiveLoad);
        }
        self.cur = CtrlCur::PriorityUpdate {
          push: matches!(hdr.kind(), frame::FrameKind::PriorityUpdatePush),
          acc: 0,
          remaining,
        };
        Ok(())
      }
      // GREASE / unknown extension frames are ignored (RFC 9114 §9).
      frame::FrameKind::Unknown => {
        self.cur = CtrlCur::Skip {
          remaining: hdr.length(),
        };
        Ok(())
      }
      // Forbidden on the control stream (RFC 9114 §7.2): DATA / HEADERS are
      // request-stream frames, PUSH_PROMISE among them; and
      // the HTTP/2-reserved types (§7.2.8). A second SETTINGS is rejected by the
      // first match arm above.
      frame::FrameKind::Data
      | frame::FrameKind::Headers
      | frame::FrameKind::PushPromise
      | frame::FrameKind::Reserved => Err(H3Error::FrameUnexpected),
    }
  }

  /// Copies up to `remaining` payload bytes from `bytes[*pos..]` into
  /// `dst[acc..]`, advancing `pos`. `Done` once the whole payload is buffered;
  /// `More` when the input ran out first.
  fn take_into(
    dst: &mut [u8],
    acc: usize,
    remaining: u64,
    bytes: &[u8],
    pos: &mut usize,
  ) -> Result<FramePart, H3Error> {
    let avail = bytes.len().saturating_sub(*pos);
    let take = usize::try_from(remaining).unwrap_or(usize::MAX).min(avail);
    let end = pos.checked_add(take).ok_or(H3Error::FrameError)?;
    let src = bytes.get(*pos..end).ok_or(H3Error::FrameError)?;
    let acc_end = acc.checked_add(take).ok_or(H3Error::FrameError)?;
    let slot = dst.get_mut(acc..acc_end).ok_or(H3Error::FrameError)?;
    slot.copy_from_slice(src);
    *pos = end;
    let taken = u64::try_from(take).unwrap_or(u64::MAX);
    let remaining = remaining.saturating_sub(taken);
    if remaining == 0 {
      Ok(FramePart::Done { acc: acc_end })
    } else {
      Ok(FramePart::More {
        remaining,
        acc: acc_end,
      })
    }
  }

  /// Discards up to `remaining` payload bytes from `bytes[*pos..]`, advancing
  /// `pos`. Returns the leftover `remaining` if the input ran out, else `None`.
  fn skip(remaining: u64, bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let avail = bytes.len().saturating_sub(*pos);
    let take = usize::try_from(remaining).unwrap_or(usize::MAX).min(avail);
    *pos = pos.saturating_add(take);
    let taken = u64::try_from(take).unwrap_or(u64::MAX);
    let left = remaining.saturating_sub(taken);
    if left == 0 { None } else { Some(left) }
  }
}

/// The outcome of buffering part of a frame payload (see [`ControlState::take_into`]).
enum FramePart {
  /// The payload is fully buffered; `acc` bytes are ready to decode.
  Done { acc: usize },
  /// More payload bytes are needed: `remaining` still to come, `acc` buffered.
  More { remaining: u64, acc: usize },
}

/// One of the connection's mutually exclusive lifecycle phases.
///
/// The phase is the single source of truth for *where in the lifecycle* the
/// connection is; it changes ONLY through the centralized transition methods
/// ([`start`](Connection::start), [`establish`](Connection::establish),
/// [`begin_close`](Connection::begin_close), [`fail`](Connection::fail)), and
/// every public operation's preconditions are derived from it (see the
/// phase × operation table on [`Connection`]). The orthogonal data/role markers
/// (`settings_peer`, `request_sent`, `request_received`, `tunnel_id`, the stream
/// bookkeeping) are NOT phases — they record *what has been exchanged*, and are
/// read alongside the phase by the guards.
#[derive(Clone, Copy, Eq, PartialEq, derive_more::IsVariant)]
enum Phase {
  /// Constructed; setup not yet queued. [`start`](Connection::start) moves to
  /// [`Handshaking`](Self::Handshaking).
  Created,
  /// Setup queued (control+SETTINGS and the two idle QPACK streams). The SETTINGS
  /// exchange and the CONNECT request/response exchange are in progress.
  Handshaking,
  /// The CONNECT exchange completed (client received the response; server sent
  /// it). The tunnel is open for DATA.
  Open,
  /// Graceful close initiated (local [`close`](Connection::close) or a clean peer
  /// reset); winding down (a deferred FIN may still be flushing).
  Closing,
  /// A fatal connection-level error; terminal.
  Failed,
}

impl Phase {
  /// The `Handshaking → Open` establish transition body, operating on disjoint
  /// borrows of the phase, the event queue, and the `tunnel_established` flag so it
  /// can run BOTH from [`Connection::establish`] (`&mut self`) and from inside the
  /// lending [`Frames`] iterator (which already borrows the request FSM, so
  /// `&mut self` is unavailable). The single definition of "establish":
  /// `Handshaking → Open` plus [`Event::Established`] AND `tunnel_established`
  /// exactly once; a no-op in any other phase.
  ///
  /// `tunnel_established` is set HERE — on the one real transition — rather than
  /// derived from the phase, so it survives a later `Closing` (a post-`Open`
  /// half-close): the phase moves on but the tunnel was, in fact, established. It
  /// gates [`Frames::next`] yielding [`Frame::Data`] (DATA only after the CONNECT
  /// exchange completes, RFC 9114 §4.4).
  fn establish_into<EventBuf>(
    phase: &mut Self,
    events: &mut BoundedQueue<'_, Event, EventBuf>,
    tunnel_established: &mut bool,
  ) where
    EventBuf: AsMut<[Option<Event>]>,
  {
    if phase.is_handshaking() {
      *phase = Self::Open;
      *tunnel_established = true;
      let _ = events.push_lifecycle(Event::Established);
    }
  }

  /// The `{anything but Failed} → Failed` fail transition body, operating on
  /// disjoint borrows of the phase, the `close_pending` flag, the event queue, and
  /// the dedicated terminal-error slot so it can run BOTH from
  /// [`Connection::fail`] (`&mut self`) and from inside the lending [`Frames`]
  /// iterator on a lazy request-FSM error (which already borrows the request FSM, so
  /// `&mut self` is unavailable). The single definition of "fail":
  ///
  /// - phase → `Failed`;
  /// - `close_pending` cleared (so a `Failed` connection never flushes a deferred
  ///   graceful FIN);
  /// - the pending event queue cleared (so stale nonfatal lifecycle events queued
  ///   before the failure — an `Established` / `PeerClosed` / `Reset` — are
  ///   discarded; once `Failed` the connection is terminal-priority, so a prior
  ///   graceful event is moot and must not be delivered ahead of the terminal
  ///   `ConnError`);
  /// - the terminal [`H3Error`] recorded in the dedicated `conn_error` slot — NOT
  ///   the bounded event queue — so a saturated queue can never swallow the fatal
  ///   code. [`poll_event`](Connection::poll_event) surfaces it as the terminal
  ///   [`Event::ConnError`] FIRST and exactly once; with the queue cleared here and
  ///   the inbound guards keeping a `Failed` connection inert, it is the connection's
  ///   ONLY remaining observable event.
  ///
  /// Idempotent and exactly-once: a no-op when already `Failed`, and the FIRST fatal
  /// error wins the slot (a second fatal condition neither overwrites it nor
  /// re-records a duplicate).
  fn fail_into<EventBuf>(
    phase: &mut Self,
    close_pending: &mut bool,
    events: &mut BoundedQueue<'_, Event, EventBuf>,
    conn_error: &mut Option<H3Error>,
    error: H3Error,
  ) where
    EventBuf: AsMut<[Option<Event>]>,
  {
    if phase.is_failed() {
      return;
    }
    *phase = Self::Failed;
    // A `Failed` connection must not flush a deferred graceful FIN; clear it here
    // as the primary guard (belt-and-suspenders: `try_send_fin` also requires
    // `Phase::Closing`, but clearing here is the definitive invariant).
    *close_pending = false;
    // Discard any stale nonfatal lifecycle events queued before this failure. Once
    // `Failed` the connection is terminal-priority: the terminal `ConnError` is the
    // only signal the driver should observe, so a previously-queued graceful event
    // (an `Established` pulled just before a trailing fatal frame, a `PeerClosed`, a
    // `Reset`) must not be delivered ahead of it. The inbound guards keep a `Failed`
    // connection inert, so nothing re-enqueues after this point.
    events.clear();
    // Record the terminal error in its dedicated, non-droppable slot rather than
    // the bounded event queue, which a flood of benign events could have filled —
    // a fatal path (especially a no-return one like `provide_stream`'s duplicate
    // role or `handle_stream_fin`'s critical-stream close) must always be able to
    // surface its `ConnError`. First fatal wins (this branch runs only when not yet
    // `Failed`, so the slot is empty).
    *conn_error = Some(error);
  }
}

/// The outcome of a HEADERS-send guard ([`open_with`](Connection::open_with) /
/// [`accept_with`](Connection::accept_with)): either the operation is an
/// already-done idempotent no-op, or the preconditions hold and it carries the
/// resolved data (the peer's field-size limit, plus the target stream for the
/// server) needed to encode and send. Every error case is reported as the guard's
/// `Err`, so the public method has exactly one decision point.
enum SendGuard<T> {
  /// The send already happened (request sent / response sent); the call is a no-op
  /// `Ok(())`.
  AlreadyDone,
  /// Preconditions hold; proceed to encode + send with this resolved data.
  Proceed(T),
}

/// Maximum consecutive stream-abort control signals (`RESET_STREAM` / `STOP_SENDING`
/// from required resets, parked peer-reset cancellations, or best-effort GOAWAY
/// rejections) emitted before yielding a turn to GOAWAY or the byte ring when either
/// has work ready (one complete reset+stop pair).
const RESET_SIGNAL_BURST: u8 = 2;

/// Maximum parked peer-reset cancellations (`CancelPending` slots) retained in
/// `streams` awaiting `poll_transmit`, independent of transport stream credit.
/// Exceeding this bound fails the connection closed with [`H3Error::ExcessiveLoad`]
/// (matching `PendingResets`), capping retained slot memory
/// on dynamically-growing heap `SlabStore` builds even if transport closures return
/// stream credit faster than the driver polls transmits.
const MAX_PENDING_PEER_CANCELS: u16 = 256;

/// Which transmit source the most recent [`Connection::poll_transmit`] lent, so
/// [`Connection::consume_transmit`] and the next `poll_transmit`'s implicit
/// acknowledgment apply only to the transmit actually returned.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LastTransmit {
  /// No transmit is awaiting implicit acknowledgment or `consume_transmit`.
  None,
  /// A zero-byte control signal (`RESET_STREAM` or `STOP_SENDING`).
  Signal,
  /// The dedicated control-stream GOAWAY frame ([`GoAwayTx`]).
  GoAway,
  /// A connection-generated control-stream `CANCEL_PUSH` frame (`PushTracker`).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  CancelPush,
  /// Outbound RFC 9204 QPACK encoder-stream (`0x02`) instructions.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  QpackEnc,
  /// Outbound RFC 9204 QPACK decoder-stream (`0x03`) instructions.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  QpackDec,
  /// A byte transmit from the [`TxRing`].
  Ring,
}

/// The HTTP/3 Extended-CONNECT tunnel connection state machine.
///
/// Parameterized by the [`Role`] ([`Client`] or [`Server`]). See the
/// [module docs](self) for the lifecycle.
///
/// # Lifecycle `Phase`
///
/// The connection's lifecycle is a single internal `Phase` enum — the mutually
/// exclusive states `Created → Handshaking → Open`, plus the terminal/winding-down
/// `Closing` and `Failed`. The phase changes ONLY through four centralized
/// transition methods, and each public operation checks its preconditions through
/// one guard derived from the phase, so the guards are correct by construction
/// rather than scattered across the methods.
///
/// Orthogonal to the phase are the data/role markers, which record *what has been
/// exchanged* (not *where in the lifecycle* we are): `settings_peer` (presence =
/// the peer's SETTINGS were decoded), `request_sent` (client: the CONNECT request
/// was queued, exactly once), `request_received` (server: the request HEADERS were
/// OBSERVED — yielded to the driver via [`Frames::next`], not merely decoded),
/// `tunnel_established` (the tunnel reached `Open` — gates yielding [`Frame::Data`],
/// and stays `true` across a later `Closing`), `tunnel_id` / `roles` / `uni` /
/// `close_pending`, and the GOAWAY identifiers — the peer's
/// ([`peer_goaway`](Self::peer_goaway)) and our own ([`goaway`](Self::goaway)). A
/// GOAWAY is not a phase: it changes none (it does not by itself close the
/// connection, RFC 9114 §7.2.6). It only stops new requests: the client opens none
/// ([`Error::GoingAway`]), and a server that sent one rejects each new request stream
/// at or above its identifier.
///
/// ## Transitions (the only places the phase changes)
///
/// - [`start`](Self::start): `Created → Handshaking`, transactionally enqueuing
///   the three setup transmits (all-or-nothing). Idempotent no-op past `Created`;
///   `Err(Closed)` when `Closing`/`Failed`.
/// - `establish`: `Handshaking → Open`, enqueuing [`Event::Established`] exactly
///   once. No-op when not `Handshaking`.
/// - `begin_close`: `{Created, Handshaking, Open} → Closing` (the phase change
///   only). Idempotent; no-op when `Closing`/`Failed`. A local [`close`](Self::close)
///   additionally arms the deferred FIN; a peer reset does not.
/// - `fail`: `{anything but Failed} → Failed`, enqueuing [`Event::ConnError`]
///   exactly once. Idempotent.
///
/// A clean peer request-stream FIN is a *half-close* ([`Event::PeerClosed`]): it
/// does NOT force `Closing`/`Failed`, so local sends may continue.
///
/// ## Phase × operation
///
/// Each public operation routes through one guard. `WouldBlock` is retriable
/// (pump / drain and retry); `Closed` and the terminal `ConnError` events are not.
///
/// | operation | `Created` | `Handshaking` | `Open` | `Closing` / `Failed` |
/// |---|---|---|---|---|
/// | [`start`](Self::start) | enqueue setup → `Handshaking` (ring full → `WouldBlock`) | no-op `Ok` | no-op `Ok` | `Err(Closed)` |
/// | [`open_with`](Self::open_with) (client) | `Err(Closed)` | `request_sent` ⇒ no-op `Ok`; a GOAWAY received or sent → `GoingAway`; no peer SETTINGS → `WouldBlock`; not opted in → `ExtendedConnectUnsupported`; else send (field-size) | `request_sent` ⇒ no-op `Ok` | `Err(Closed)` |
/// | [`accept_with`](Self::accept_with) (server) | `Err(Closed)` | no `request_received` / no peer SETTINGS → `WouldBlock`; else send + establish (field-size) | no-op `Ok` (response already sent) | `Err(Closed)` |
/// | [`send_data`](Self::send_data) | `Err(Closed)` | `Err(Closed)` | send (no request stream → `Closed`; oversize → `FrameError`; full ring → `WouldBlock`) | `Err(Closed)` |
/// | [`close`](Self::close) | → `Closing` (+ deferred FIN) | → `Closing` (+ FIN) | → `Closing` (+ FIN) | no-op |
/// | [`handle_stream_reset`](Self::handle_stream_reset) | → `Closing` + `Reset` (request id only; no FIN) | → `Closing` + `Reset` | → `Closing` + `Reset` | no-op |
/// | [`goaway`](Self::goaway) | `Err(Closed)` | send GOAWAY (waits for our control stream and its leading SETTINGS; none once a server's request IDs are spent); no phase change | as `Handshaking` | `Closing`: as `Handshaking` once setup was queued, else `Err(Closed)`; `Failed`: `Err(Closed)` |
///
/// The `Created` terminal guard on the send paths enforces setup-before-traffic:
/// the control stream's SETTINGS must reach the wire before any request / response
/// / DATA frame (RFC 8441 §3 / RFC 9114 §6.2.1). In practice the peer's SETTINGS
/// cannot arrive before our own [`start`](Self::start), so it only fires on misuse.
///
/// ## The observation-gating invariant (readiness on OBSERVATION, not on bytes)
///
/// This section is the single canonical statement of the observation-gating
/// invariant; the `Frames` / `handle_stream` / drain APIs each restate only their
/// local specifics and cross-reference back here.
///
/// The CONNECT-HEADERS readiness the table gates on — the server's `request_received`
/// (which unblocks [`accept_with`](Self::accept_with)) and the client's
/// `Handshaking → Open` establish — is granted ONLY when [`Frames::next`] actually
/// yields the first [`Frame::Request`] / [`Frame::Response`] to the driver (the
/// observation point). Merely feeding the HEADERS bytes to
/// [`handle_stream`](Self::handle_stream) is not enough: a [`Frames`] iterator
/// dropped before any `next()` has its bytes validated (a malformed HEADERS section
/// or a trailing forbidden frame is still fatal) but advances NO readiness — the
/// server cannot then `accept_with` a CONNECT the driver never observed, and the
/// client does not become `Established` on a response it never validated. The driver
/// must observe and validate the request / response (pull it via `next()`) before
/// accepting or using the tunnel.
///
/// ## Tunnel DATA is yielded only once established (`tunnel_established`)
///
/// [`Frames::next`] yields [`Frame::Data`] ONLY after the tunnel has reached `Open`
/// — tracked by `tunnel_established`, set on the single `Handshaking → Open`
/// transition (reached by server [`accept_with`](Self::accept_with) or the client
/// observing the response). EVERY DATA-frame occurrence passes this establishment
/// gate, on BOTH paths — the yield path ([`Frames::next`]) AND the drop-drain (so
/// dropping the iterator cannot smuggle premature DATA past the gate) — and for EVERY
/// DATA frame, including a zero-length
/// one (the request FSM yields a length-0 DATA header as one empty occurrence rather
/// than silently consuming it, so it reaches the gate too). A peer that coalesces
/// request HEADERS and a DATA frame in one
/// [`handle_stream`](Self::handle_stream) read sends that DATA before the 2xx
/// response (RFC 9114 §4.4 forbids it); on the server, observing the HEADERS only
/// sets `request_received`, so the DATA is premature. Such premature DATA — server
/// before `accept_with`, or any never-established phase — is a malformed message
/// ([`H3Error::MessageError`], RFC 9114 §4.1.2): it routes through the centralized
/// fail transition (the connection becomes `Failed` with one terminal `ConnError`)
/// instead of being yielded to the driver OR silently discarded by the drain. Because
/// the gate is `tunnel_established` (not the phase), a post-`Open` half-close (phase
/// `Closing`, flag still `true`) STILL delivers peer DATA, whereas a `close()` while
/// still `Handshaking` (→ `Closing`, never established) does not re-leak pre-accept
/// DATA. An ESTABLISHED zero-length DATA frame is consumed but NOT surfaced as an
/// empty [`Frame::Data`] (it passes the gate, then `Frames::next` skips it — the
/// driver is never handed empty chunks). The client observes [`Frame::Response`]
/// (which establishes) before any [`Frame::Data`] in the same drain, and the stream
/// FSM requires HEADERS before DATA, so legitimate tunnel DATA always flows.
///
/// ### Dropped-unobserved: the request stream goes inert (`request_abandoned`)
///
/// Decoding the first HEADERS advances the inbound [`Stream`] FSM into its
/// tunnel phase as a side effect, and the drop-drain decodes that HEADERS too. So a
/// [`Frames`] dropped before any `next()` over a valid first HEADERS leaves the FSM
/// in `Tunnel` even though the driver never observed the CONNECT request / response —
/// and the consumed HEADERS bytes are gone with the per-call input, so the stream can
/// NEVER be observed afterwards. Rather than let that orphaned tunnel phase surface
/// later activity, the drop-drain marks the connection `request_abandoned`. The
/// request stream is then permanently inert to the DRIVER — it never surfaces tunnel
/// data and never grants readiness — but it is NOT terminal, so its later input is
/// still VALIDATED (only a `Failed` connection bypasses the FSM/gate entirely, see
/// below). An abandoned stream's bytes / FIN are driven through the same validation-only
/// path — the premature-DATA establishment gate and the FSM error checks — surfacing
/// nothing but failing the connection on the peer's protocol violations:
///
/// | inbound method | dropped-unobserved (`request_abandoned`) |
/// |---|---|
/// | [`handle_stream`](Self::handle_stream) (request stream) | validation-only: drives the FSM/gate, NO `Frame::Data` surfaced (the driver never established the tunnel); a clean read stays non-terminal, premature DATA → terminal `MessageError`, a forbidden frame → its FSM error |
/// | [`handle_stream_fin`](Self::handle_stream_fin) (request stream) | validation-only: a clean FIN surfaces NO `Event::PeerClosed` (the tunnel was never observed / established) and stays non-terminal; a malformed / mid-frame FIN → terminal (`FrameError` mid-frame; an incomplete message is `RequestIncomplete` on a server, `MessageError` on a client) |
///
/// Abandonment ITSELF is not a connection failure: a lazy driver dropping an iterator
/// is not a protocol violation, so readiness simply stays ungranted (server
/// [`accept_with`](Self::accept_with) keeps returning [`Error::WouldBlock`], the client
/// never becomes `Established`) — the correct consequence of not observing. But the
/// PEER's protocol violations on that stream (premature DATA, a forbidden frame, a
/// malformed FIN) are still its own faults and still fail the connection. Non-request
/// streams (control / QPACK) are unaffected, and a FIN on a critical stream still fails
/// the connection as usual.
///
/// ## Terminal-state guards (`Failed` is fully terminal-priority)
///
/// Once a connection-fatal error has occurred, the terminal [`Event::ConnError`] is
/// the connection's last observable signal — on BOTH directions. The driver-facing
/// *inbound* methods (those the driver calls to feed peer activity into the core)
/// all honor the `Failed` phase, so no later inbound activity is processed or
/// surfaces an event ahead of it; and the *output* methods are inert too:
/// [`poll_transmit`](Self::poll_transmit) emits nothing, and the fail transition
/// clears the pending event queue so [`poll_event`](Self::poll_event) yields EXACTLY
/// the terminal `ConnError` (no stale queued `Established` / `PeerClosed` / `Reset`,
/// no stale outbound DATA / `OpenRequest`), then `None`. `Closing` is treated
/// differently — a gracefully-closing connection has only half-closed locally, so
/// the peer's half stays live (inbound DATA keeps flowing until the peer FINs) and
/// the output side still flushes queued bytes and the deferred close FIN.
///
/// `Failed` is the ONLY state in which request-stream input bypasses the FSM/gate
/// entirely — there it is moot, the connection is already terminal. Every other state
/// (including `Closing`, and an abandoned-but-non-terminal request stream — see above)
/// STILL drives inbound request-stream bytes / FINs through validation, so a peer's
/// protocol violation (premature DATA, a forbidden frame, a malformed FIN) is caught
/// and fails the connection on the first occurrence.
///
/// | inbound method | `Failed` | `Closing` |
/// |---|---|---|
/// | [`handle_stream`](Self::handle_stream) | no-op: empty [`Frames`], bytes ignored on EVERY stream | processes (peer half still open; a forbidden frame still supersedes the close) |
/// | [`Frames::next`] (a live request iterator) | fused: `Ok(None)` (a lazy fatal error inside THIS iterator already routed through the fail transition; no `Frame` surfaces past the terminal `ConnError`) — parity with the drop path's `drain_for_errors` | yields normally (the close is not terminal) |
/// | [`handle_stream_fin`](Self::handle_stream_fin) | no-op (no `PeerClosed`, no second `ConnError`) | processes; a clean request FIN is `PeerClosed` (idempotent — at most once) |
/// | [`handle_stream_reset`](Self::handle_stream_reset) | no-op (no `Reset` after the fatal `ConnError`) | no-op (already terminal; `Reset` enqueued at most once) |
/// | [`provide_stream`](Self::provide_stream) | no-op (binds no id) | binds (a deferred close FIN may target a late request stream) |
/// | [`poll_transmit`](Self::poll_transmit) | no-op: emits nothing (no stale queued bytes, no graceful FIN) | drains; retries the deferred close FIN |
/// | [`poll_event`](Self::poll_event) | yields EXACTLY the terminal `ConnError` (first, once), then `None` | delivers queued events |
///
/// The remaining methods take no readiness guards and never panic when called out
/// of order, but several drive the transitions on a fatal/graceful condition:
/// [`provide_stream`](Self::provide_stream) records an id (usable even while
/// closing, so a deferred close FIN can target a late request stream), but
/// rebinding an already-bound role to a *different* id is a duplicate
/// critical/request stream — it `fail`s the connection without
/// rebinding, as does a request on an id that is not client-initiated
/// bidirectional; [`handle_stream_fin`](Self::handle_stream_fin) (each id matches at
/// most one case; an unknown unidirectional id or a spent request id is ignored, and
/// a server-initiated bidirectional id on a client is
/// [`H3Error::StreamCreation`]) `fail`s on a
/// connection-fatal FIN (a request stream ending mid-frame, or a critical stream
/// closing). A clean request-stream FIN is a *half-close*: it enqueues
/// [`Event::PeerClosed`] (at most once) WITHOUT changing the phase, so local sends
/// may continue. The purely read-only methods are
/// [`handle_stream`](Self::handle_stream) (parses inbound bytes — a
/// connection-fatal violation is an [`H3Error`], never a panic; a no-op once
/// `Failed`),
/// [`poll_transmit`](Self::poll_transmit) (also retries a deferred close FIN),
/// [`poll_event`](Self::poll_event), [`peer_settings`](Self::peer_settings), and
/// [`is_established`](Self::is_established).
pub struct Connection<
  'req,
  'ctrl,
  'tx,
  'event,
  'uni,
  Ro,
  Mo = Tunnel,
  ReqBuf = DefaultReqBuf<'req>,
  CtrlBuf = DefaultCtrlBuf<'ctrl>,
  TxBuf = DefaultTxBuf<'tx>,
  EventBuf = DefaultEventBuf<'event>,
  UniBuf = DefaultUniBuf<'uni>,
  St = DefaultStreamStore<'req, ReqBuf>,
> {
  settings_local: Settings,
  settings_peer: Option<Settings>,
  /// Per-stream state ([`StreamEntry`]) keyed by [`StreamId`]. A CONNECT tunnel
  /// ([`Tunnel`]) uses exactly one entry, pointed at by `tunnel_id`; the singular
  /// `request` FSM and per-tunnel markers moved onto that entry. See [`StreamStore`].
  streams: St,
  /// The CONNECT-tunnel stream slot's id, set ONLY on a [`Tunnel`] connection (the
  /// tunnel path: [`open_with`](Self::open_with) → [`provide_stream`](Self::provide_stream),
  /// [`accept_with`](Self::accept_with)). It is the tunnel-specialization pointer so
  /// [`send_data`](Self::send_data) / [`close`](Self::close) / `accept_with` find their
  /// one stream, and gates the connection-scoped establish. A [`General`] connection
  /// leaves this `None` (the general API is id-explicit — no tunnel pointer).
  tunnel_id: Option<StreamId>,
  /// The caller-provided (or default) HEADERS accumulator buffer, held until the
  /// FIRST request stream is registered. The CONNECT tunnel preallocates exactly
  /// one recv FSM, so its buffer is seeded here at construction and moved into the
  /// tunnel's [`StreamEntry`] on the first
  /// [`provide_stream`](Self::provide_stream)`(Request, …)`. (Additional request
  /// ids — the relaxed multi-stream path — mint a fresh `ReqBuf::default()` buffer;
  /// the general per-stream buffering is wired in a later task.)
  req_seed: Option<ReqBuf>,
  /// Role → stream id for the streams *we* open (outbound uni streams) and the
  /// bidirectional request stream; index by [`StreamRole::index`]. Inbound uni
  /// streams the peer opens are tracked in `uni` instead.
  roles: [Option<StreamId>; ROLE_COUNT],
  /// The peer control stream's continuous frame parser (SETTINGS first, then a
  /// role-aware policy for the push frames; GOAWAY parsed and checked, its
  /// identifier kept; GREASE skipped; DATA / HEADERS / PUSH_PROMISE / reserved /
  /// duplicate SETTINGS rejected). See [`ControlState`].
  ctrl: ControlState<'ctrl, CtrlBuf>,
  /// Incremental parser for the peer's QPACK decoder stream (RFC 9204 §4.4), accepting
  /// valid `Stream Cancellation` instructions across chunk boundaries while rejecting
  /// dynamic-table instructions.
  qpack_dec: QpackDecoderState,
  /// Every inbound (peer-opened) uni stream we are tracking, by id → state.
  /// Bounded at [`UNI_CAP`]; a stream occupies a slot from its first byte
  /// (`Pending`, while its type varint is mid-parse) through classification: a
  /// critical role routes its bytes to its handler, an `Ignored` entry discards
  /// them by lookup (so a GREASE payload is never reinterpreted as a stream-type
  /// varint), and reserving a slot for a new id when the table is full is
  /// [`H3Error::ExcessiveLoad`] rather than a silent drop — so a flood of partial
  /// or GREASE streams cannot saturate the table and then hide the peer's real
  /// control stream.
  uni: UniBuf,
  events: BoundedQueue<'event, Event, EventBuf>,
  tx: TxRing<'tx, TxBuf>,
  /// The single lifecycle state (see [`Phase`]). Every public operation's
  /// preconditions are derived from this, and it changes ONLY through the
  /// centralized transitions ([`start`](Self::start) / [`establish`](Self::establish)
  /// / [`begin_close`](Self::begin_close) / [`fail`](Self::fail)).
  phase: Phase,
  /// Client-only: set once [`open_with`](Self::open_with) has enqueued the CONNECT
  /// request HEADERS, so a second `open_with` is a no-op `Ok` (the request is sent
  /// exactly once). A data marker, not a phase. Never set on the server.
  ///
  /// This stays a connection field (not on the per-stream [`StreamEntry`]) because
  /// the client enqueues the request as an `OpenRequest` transmit BEFORE the driver
  /// reports the stream id via [`provide_stream`](Self::provide_stream) — i.e. before
  /// the tunnel's `StreamEntry` exists. The general per-stream send marker is wired
  /// with the per-stream send API in a later task.
  request_sent: bool,
  /// Client [`Tunnel`] only: whether the request committed by [`open_with`](Self::open_with)
  /// carried a recognized HTTP Datagram `:protocol` (`"connect-udp"` / `"connect-ip"`),
  /// carried forward to the tunnel [`StreamEntry`] when `provide_stream(Request, id)` binds it.
  tunnel_request_datagrams: bool,
  /// Client [`Tunnel`] only: whether the request committed by [`open_with`](Self::open_with)
  /// carried an unknown Extended CONNECT `:protocol` token (neither `"connect-udp"`,
  /// `"connect-ip"`, nor `"websocket"`).
  tunnel_request_unknown_protocol: bool,
  /// Set by [`close`](Self::close) when the empty FIN transmit could not be
  /// enqueued immediately (the transmit ring was full) or the request stream did
  /// not exist yet. [`poll_transmit`](Self::poll_transmit) retries the enqueue
  /// once the ring drains and the request id is known, so a close is never lost
  /// under backpressure. Cleared the moment the FIN is enqueued (exactly once).
  close_pending: bool,
  /// Set once [`start`](Self::start) has queued the setup — our control stream with
  /// its SETTINGS — and never cleared. The phase cannot say so once it is `Closing`,
  /// which a `close()` before `start` also reaches; [`goaway`](Self::goaway) needs to
  /// know, because without a control stream its frame could never be sent.
  setup_queued: bool,
  /// Set once our leading `ControlOut` setup transmit carrying local `SETTINGS`
  /// has finished writing to the transport (either acknowledged by the next
  /// `poll_transmit` or fully consumed via `consume_transmit`), gating outbound
  /// RFC 9297 §2.1.1 HTTP Datagrams so they never precede local `SETTINGS`.
  local_settings_sent: bool,
  /// The identifier of the GOAWAY this endpoint began with [`goaway`](Self::goaway)
  /// (RFC 9114 §5.2), or `None` before that. Fixed by the first call. A client then
  /// opens no new request; a server rejects every new request stream at or above it
  /// (see [`rejected_by_goaway`](Self::rejected_by_goaway)).
  local_goaway: OptGoAwayId,
  /// Dedicated transmit slot for this endpoint's own GOAWAY frame, armed by
  /// [`goaway`](Self::goaway) and scheduled independently of the byte [`TxRing`] so
  /// a flow-controlled request/response stream cannot delay GOAWAY indefinitely.
  /// Waits until the driver provides our control stream's id and the leading
  /// `OpenUni(ControlOut)` SETTINGS transmit has drained.
  goaway_tx: GoAwayTx,
  /// Which source the most recent [`poll_transmit`](Self::poll_transmit) lent, so
  /// [`consume_transmit`](Self::consume_transmit) and implicit acknowledgment apply
  /// only to that transmit.
  last_tx: LastTransmit,
  /// Consecutive stream-abort control signals emitted while GOAWAY or the byte ring
  /// had work ready, bounded at [`RESET_SIGNAL_BURST`] before yielding a turn.
  reset_signal_streak: u8,
  /// An [`Event::GoAway`] is owed for the peer's current GOAWAY identifier (kept in
  /// `ctrl`): set when a GOAWAY sets or lowers it, cleared when
  /// [`poll_event`](Self::poll_event) delivers it. A flag rather than a queued event,
  /// so the notice never takes or waits on a slot of the caller-sized event queue, and
  /// several lowering GOAWAYs before a poll make one event carrying the lowest.
  /// `poll_event` drops it once the connection has `Failed`.
  goaway_event_due: bool,
  /// A pending [`Event::Origin`] summary kept outside the caller-sized event
  /// queue so an RFC 9412 `ORIGIN` frame never displaces lifecycle events.
  origin_event_due: Option<OriginInfo>,
  /// Server (`General` mode): an [`Event::MaxPushId`] is owed for the client's
  /// latest highest `MAX_PUSH_ID` (stored in `ctrl.peer_max_push_id`), kept
  /// outside the bounded event queue so bursts never displace lifecycle events.
  max_push_id_event_due: bool,
  /// Server only: the smallest client-initiated bidirectional stream ID above every
  /// request stream accepted so far, `0` before the first — the identifier the
  /// server's GOAWAY carries, so no accepted request is at or above it. Meaningless
  /// once `request_ids_spent` is set.
  accept_bound: u64,
  /// Server only: a request was accepted on the last client-initiated bidirectional
  /// stream ID, 2^62-4, or on an id past it, so no larger one exists for a GOAWAY to
  /// carry. [`goaway`](Self::goaway) then sends none: the client can open no further
  /// request, so none is needed (RFC 9114 §5.2).
  request_ids_spent: bool,
  /// FIFO intrusive singly-linked list (`cancel_head`..`cancel_tail`) of parked
  /// `CancelPending` slots in `streams` by stable 1-based slot index; drains in O(1)
  /// via direct slot removal, keeps undrained cancellations accounted inside `streams`
  /// with zero secondary heap queues, and leaves all `pending_resets` inline slots free.
  cancel_head: Option<core::num::NonZeroUsize>,
  cancel_tail: Option<core::num::NonZeroUsize>,
  /// Number of parked `CancelPending` slots currently linked in `cancel_head`..`cancel_tail`,
  /// bounded at [`MAX_PENDING_PEER_CANCELS`] across every storage tier.
  cancel_len: u16,
  /// Fair 1:1 alternation toggle when BOTH `pending_resets` (required) and the
  /// peer-cancellation list have work ready, preventing steady arrivals in either
  /// channel from starving older entries in the other.
  prefer_peer_cancel: bool,
  /// The terminal connection error, recorded by [`fail`](Self::fail) /
  /// [`Phase::fail_into`] when the `Failed` transition happens (the FIRST fatal
  /// error wins). This dedicated slot — NOT the bounded `events` queue — is what
  /// makes the terminal [`Event::ConnError`] non-droppable: a fatal path can land
  /// in `Failed` even when `events` is saturated (e.g. a no-return path like a
  /// duplicate-role [`provide_stream`](Self::provide_stream) or a critical-stream
  /// [`handle_stream_fin`](Self::handle_stream_fin)), and the error must still
  /// surface. [`poll_event`](Self::poll_event) delivers it FIRST and takes it, so it
  /// is delivered exactly once; the fail transition also clears the pending event
  /// queue, so no stale graceful event precedes the terminal `ConnError`.
  conn_error: Option<H3Error>,
  /// Local QUIC `max_datagram_frame_size` transport parameter ceiling (RFC 9221,
  /// saturated at `u32::MAX` — 4 bytes inline), or `0` when HTTP/3 Datagrams are
  /// disabled.
  local_max_datagram_size: u32,
  /// Peer QUIC `max_datagram_frame_size` transport parameter ceiling (RFC 9221,
  /// saturated at `u32::MAX` — 4 bytes inline), reported by the QUIC driver via
  /// [`set_peer_max_datagram_size`](Self::set_peer_max_datagram_size).
  peer_max_datagram_size: u32,
  /// Lazily allocated heap-tier optional extension state (outbound HTTP/3
  /// Datagram FIFO queue and RFC 9114 Server Push tracker). Boxed behind
  /// `Option` so idle and [`Tunnel`] connections carry only an 8-byte null
  /// pointer inline (0 bytes on bare `no_std`) and zero heap allocation.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  extras: Option<std::boxed::Box<HeapExtras<ReqBuf>>>,
  /// The dedicated reset control-signal channel: a small bounded, id-keyed queue of
  /// stream-scoped `RESET_STREAM` aborts, the SOLE source of `RESET_STREAM`. A reset is
  /// modeled as a per-stream SIGNAL, not bytes: it is recorded here and emitted directly
  /// by [`poll_transmit`](Self::poll_transmit) (FIRST, one per call, never gated by byte
  /// [`TxRing`] slot capacity), so an abort can never be ring-gated, dropped, or stranded
  /// behind a held front transmit. Two sources feed it:
  ///
  /// - the lending [`Frames`] carrier (its [`RequestFrames`]) on a non-tunnel stream
  ///   error — a malformed message / validator violation / premature DATA — that resets
  ///   only that stream rather than failing the connection. The carrier holds disjoint
  ///   borrows of the per-stream entry's fields and cannot reach `streams` / `tx`, so it
  ///   only RECORDS the abort here; and
  /// - the capacity backstop ([`provide_request_stream`](Self::provide_request_stream)):
  ///   an at-capacity request stream is rejected and its `RESET_STREAM(RequestRejected)`
  ///   recorded here (RFC 9114 §4.1 — `H3_REQUEST_REJECTED` lets the peer safely retry).
  ///
  /// Recording is DEDUPED by stream id (FIRST code wins — exactly-once per RFC 9114
  /// §4.1.2). The slot bookkeeping (free the entry, clear `tunnel_id`) and DATA purge a
  /// recorded reset still needs run in [`reconcile_pending_resets`](Self::reconcile_pending_resets),
  /// at the head of every `&mut self` entry that can observe the effect (the inbound
  /// entrances, [`reset_stream`](Self::reset_stream), the registration and send paths,
  /// and [`poll_transmit`](Self::poll_transmit)), DECOUPLED from the abort emission — the
  /// abort lives in this channel regardless of whether the DATA tombstones have drained.
  /// A full channel is pathological (`RESET_CAP` distinct undrained resets), so it fails
  /// the connection closed rather than silently dropping an abort.
  ///
  /// This is the stream-scoped twin of `conn_error` (the connection-fatal slot): a
  /// distinct `Connection` field so the carrier's borrow of it stays disjoint from
  /// `phase` / `events` / `close_pending` / `conn_error`.
  pending_resets: PendingResets,
  _ro: PhantomData<fn() -> Ro>,
  _mo: PhantomData<fn() -> Mo>,
  _storage: PhantomData<(
    &'req mut (),
    &'ctrl mut (),
    &'tx mut (),
    &'event mut (),
    &'uni mut (),
  )>,
}

/// A connection backed by borrowed byte buffers.
///
/// This is the no-alloc, small-value form: callers own the request HEADERS
/// accumulator, control-stream payload buffer, transmit-ring byte storage,
/// event slots, and inbound-uni tracking slots. Each storage class has its own
/// lifetime parameter so the buffers do not have to come from the same owner.
pub type BorrowedConnection<'req, 'ctrl, 'tx, 'event, 'uni, Ro, Mo = Tunnel> = Connection<
  'req,
  'ctrl,
  'tx,
  'event,
  'uni,
  Ro,
  Mo,
  &'req mut [u8],
  &'ctrl mut [u8],
  &'tx mut [u8],
  &'event mut [Option<Event>],
  &'uni mut [UniSlot],
>;

#[cfg(any(feature = "std", feature = "alloc"))]
impl<Ro: Role, Mo: Mode> Connection<'static, 'static, 'static, 'static, 'static, Ro, Mo> {
  /// A fresh connection in the role `Ro`, with our local settings selected and
  /// all queues empty. Nothing is sent until [`start`](Self::start) (both roles);
  /// the client then sends its CONNECT request with
  /// [`open_with`](Connection::open_with) once the peer's SETTINGS arrive.
  ///
  /// No `Default` is implemented: in the bare no-alloc tier the default storage
  /// is borrowed slices, so there is no honest feature-independent default
  /// connection value.
  #[allow(clippy::new_without_default)]
  pub fn new() -> Self {
    Self::with_buffers(
      crate::stream::default_req_buf(),
      default_ctrl_buf(),
      queue::default_tx_buf(),
      queue::default_event_buf(),
      default_uni_buf(),
    )
  }
}

impl<'req, Ro, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf>
  Connection<
    'req,
    '_,
    '_,
    '_,
    '_,
    Ro,
    Mo,
    ReqBuf,
    CtrlBuf,
    TxBuf,
    EventBuf,
    UniBuf,
    DefaultStreamStore<'req, ReqBuf>,
  >
where
  Ro: Role,
  Mo: Mode,
{
  /// A fresh connection backed by caller-provided storage buffers (heap tiers).
  ///
  /// This constructor is the no-alloc-`Connection`-value alternative to
  /// `new`: put the buffers wherever your application wants (arena, static
  /// storage, stack, or an allocator outside this crate) and the connection
  /// value itself stores only the buffer handles. On the heap tiers the
  /// [`StreamStore`] grows dynamically, so it is constructed internally — no
  /// caller-provided slots are needed.
  ///
  /// `new` is named in plain code rather than linked: it exists only under
  /// `alloc`/`std`, while this constructor also exists under `no-atomic`, and an
  /// intra-doc link to a gated item is a rustdoc error in every build without
  /// it.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn with_buffers(
    request_headers: ReqBuf,
    control_payload: CtrlBuf,
    tx_bytes: TxBuf,
    event_slots: EventBuf,
    uni_slots: UniBuf,
  ) -> Self {
    Self::from_parts(
      request_headers,
      control_payload,
      tx_bytes,
      event_slots,
      uni_slots,
      crate::stream_store::SlabStore::new(),
    )
  }

  /// A fresh connection backed by caller-provided storage buffers (bare tier).
  ///
  /// Identical to the heap-tier [`with_buffers`](Self::with_buffers), but the bare
  /// `no_std` [`StreamStore`] is a fixed-capacity [`ArrayStore`] over
  /// caller-provided `stream_slots` (mirroring how the inbound-uni table takes
  /// `uni_slots`): initialize a `[StreamSlot::EMPTY; N]` (or
  /// `[ArraySlot::EMPTY; N]`) and pass `&mut slots[..]`. The slice length bounds
  /// concurrent streams (the CONNECT tunnel needs one).
  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  pub fn with_buffers(
    request_headers: ReqBuf,
    control_payload: CtrlBuf,
    tx_bytes: TxBuf,
    event_slots: EventBuf,
    uni_slots: UniBuf,
    stream_slots: &'req mut [ArraySlot<StreamEntry<'req, ReqBuf>>],
  ) -> Self {
    Self::from_parts(
      request_headers,
      control_payload,
      tx_bytes,
      event_slots,
      uni_slots,
      ArrayStore::with_slots(stream_slots),
    )
  }

  /// The construction body shared by both tiers' [`with_buffers`](Self::with_buffers):
  /// seeds the single tunnel HEADERS buffer (moved into the tunnel
  /// [`StreamEntry`] at the first [`provide_stream`](Self::provide_stream)) and
  /// stores the already-built [`StreamStore`].
  fn from_parts(
    request_headers: ReqBuf,
    control_payload: CtrlBuf,
    tx_bytes: TxBuf,
    event_slots: EventBuf,
    uni_slots: UniBuf,
    streams: DefaultStreamStore<'req, ReqBuf>,
  ) -> Self {
    let settings_local = if Ro::IS_CLIENT {
      Settings::for_client()
    } else {
      Settings::for_server()
    };
    Self {
      settings_local,
      settings_peer: None,
      streams,
      tunnel_id: None,
      req_seed: Some(request_headers),
      roles: [None; ROLE_COUNT],
      ctrl: ControlState::with_buffer(control_payload),
      qpack_dec: QpackDecoderState::new(),
      uni: uni_slots,
      events: BoundedQueue::with_buffer(event_slots),
      tx: TxRing::with_buffer(tx_bytes),
      phase: Phase::Created,
      request_sent: false,
      tunnel_request_datagrams: false,
      tunnel_request_unknown_protocol: false,
      close_pending: false,
      setup_queued: false,
      local_settings_sent: false,
      local_goaway: OptGoAwayId::NONE,
      goaway_tx: GoAwayTx::new(),
      last_tx: LastTransmit::None,
      reset_signal_streak: 0,
      goaway_event_due: false,
      origin_event_due: None,
      max_push_id_event_due: false,
      accept_bound: 0,
      request_ids_spent: false,
      cancel_head: None,
      cancel_tail: None,
      cancel_len: 0,
      prefer_peer_cancel: false,
      conn_error: None,
      local_max_datagram_size: 0,
      peer_max_datagram_size: 0,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      extras: None,
      pending_resets: PendingResets::new(),
      _ro: PhantomData,
      _mo: PhantomData,
      _storage: PhantomData,
    }
  }
}

impl<Ro, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'_, '_, '_, '_, '_, Ro, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  Ro: Role,
  Mo: Mode,
{
  /// The peer's settings, once its control-stream SETTINGS frame has been
  /// received and validated (`None` until then).
  ///
  /// The client polls this after [`handle_stream`](Self::handle_stream) to learn
  /// the peer's SETTINGS have arrived (there is no separate event): once it is
  /// `Some`, call [`open_with`](Connection::open_with) to send the CONNECT
  /// request.
  ///
  /// # Field-section size
  ///
  /// The peer's `MAX_FIELD_SECTION_SIZE`
  /// ([`Settings::max_field_section_size`]) bounds the *decoded* field-section
  /// size of outbound HEADERS: the sum over every field of its name length + value
  /// length + 32 bytes of per-field overhead (RFC 9114 §4.2.2). The core enforces
  /// it synchronously at send time — [`open_with`](Connection::open_with) (client)
  /// and [`accept_with`](Connection::accept_with) (server) return
  /// [`Error::FieldSectionTooLarge`] when the request/response exceeds the limit.
  /// (Our own peers never advertise it, so it reads back as `None` = unlimited.)
  ///
  /// This is distinct from the internal `HDR_CAP` bound, which limits the
  /// *encoded* inbound HEADERS buffer (a memory bound that fails oversize input
  /// gracefully with [`H3Error::FrameError`]).
  pub const fn peer_settings(&self) -> Option<Settings> {
    self.settings_peer
  }

  /// The identifier the peer's GOAWAY carried (RFC 9114 §5.2), or `None` before the
  /// peer sent one. If it sent several this is the latest, which is also the lowest:
  /// an identifier larger than the last is rejected as [`H3Error::IdError`].
  ///
  /// - **From a server** (read by a client): a client-initiated bidirectional stream
  ///   ID. Requests on streams at or above it will not be processed and may be
  ///   retried on a new connection; those below it may still complete. Once this is
  ///   `Some` no new request may be opened here:
  ///   [`open_with`](Connection::open_with) and
  ///   [`open_request`](Connection::open_request) return [`Error::GoingAway`].
  /// - **From a client** (read by a server): a push ID. The server promises no new
  ///   push afterwards, and opens no push stream for an ID at or above it.
  ///
  /// Comparing it with a request stream reads that stream's [`StreamId`] as its QUIC
  /// stream ID (RFC 9000 §2.1), so a driver that relies on it must hand the core the
  /// real QUIC stream IDs. [`Event::GoAway`] announces each change.
  pub const fn peer_goaway(&self) -> Option<u64> {
    self.ctrl.goaway.get()
  }

  /// The largest Push ID advertised by the peer's RFC 9114 §7.2.7
  /// `MAX_PUSH_ID` frames (server side), or `None` before any has arrived.
  pub const fn peer_max_push_id(&self) -> Option<u64> {
    self.ctrl.peer_max_push_id.get()
  }

  /// Returns a shared reference to the optional Server Push tracker (heap tiers).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn push_ref(&self) -> Option<&crate::push::PushTracker> {
    self.extras.as_deref().and_then(HeapExtras::push_ref)
  }

  /// Whether this client connection has enabled RFC 9114 Server Push
  /// (`General` mode on heap tiers with `set_max_push_id` transmitted or
  /// provisionally in flight).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn client_push_enabled(&self) -> bool {
    let prov = self.last_tx == LastTransmit::Ring && self.tx.provisional_front_max_push_id();
    !Mo::IS_TUNNEL
      && Ro::IS_CLIENT
      && self
        .push_ref()
        .is_some_and(|p| p.provisional_local_max_push_id(prov).is_some())
  }

  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn has_push_tracker(&self) -> bool {
    self.push_ref().is_some()
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  const fn client_push_enabled(&self) -> bool {
    false
  }

  /// Lazily allocates and returns a mutable reference to the Server Push
  /// tracker (heap tiers only).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn push_mut(&mut self) -> &mut crate::push::PushTracker {
    self
      .extras
      .get_or_insert_with(|| std::boxed::Box::new(HeapExtras::new()))
      .push_mut()
  }

  /// Clears any active/unflushed push-stream binding for `id` in the push
  /// tracker when the stream closes, flushes FIN, or resets, compacting
  /// contiguous retired Push IDs while retaining `stream_opened` history.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn clear_push_stream_binding(&mut self, id: StreamId) {
    self.clear_push_stream_binding_with_preamble(id, false);
  }

  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn clear_push_stream_binding_with_preamble(&mut self, id: StreamId, preamble_unstarted: bool) {
    if let Some(push) = self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())
    {
      let _ = push.finish_stream_binding_with_preamble(Ro::IS_CLIENT, id, preamble_unstarted);
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn clear_push_stream_binding(&mut self, _id: StreamId) {}

  /// Records a push-stream abort signal in the push-owned FIFO (heap tiers).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn queue_push_abort(&mut self, id: StreamId, is_stop: bool) {
    if !self.pending_resets.contains(id) {
      self.push_mut().queue_abort(id, is_stop);
    }
  }

  /// Whether a push-owned abort is already queued for `id`.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn has_push_abort_for(&self, id: StreamId) -> bool {
    self.push_ref().is_some_and(|p| p.has_abort_for(id))
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn has_push_abort_for(&self, _id: StreamId) -> bool {
    false
  }

  /// Whether any push-owned abort is waiting in `PushTracker::pending_aborts`.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn has_pending_push_aborts(&self) -> bool {
    self.push_ref().is_some_and(|p| p.has_pending_aborts())
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  const fn has_pending_push_aborts(&self) -> bool {
    false
  }

  /// Alternates required-abort priority between push-owned aborts and inline
  /// resets when both have signals ready.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn take_fair_push_abort_turn(&mut self) -> bool {
    self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())
      .is_some_and(|p| p.take_fair_abort_turn())
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  const fn take_fair_push_abort_turn(&mut self) -> bool {
    false
  }

  /// Pops the next queued push-stream abort signal (heap tiers).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn pop_push_abort(&mut self) -> Option<StreamKind> {
    let abort = self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())?
      .pop_abort(Ro::IS_CLIENT)?;
    let code = H3Error::RequestCancelled.code();
    Some(if abort.is_stop {
      StreamKind::StopSending { id: abort.id, code }
    } else {
      StreamKind::ResetStream { id: abort.id, code }
    })
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn pop_push_abort(&mut self) -> Option<StreamKind> {
    None
  }

  /// Clears a pending client push `STOP_SENDING` once the peer ends the stream.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn clear_push_stop_abort(&mut self, id: StreamId) {
    if let Some(push) = self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())
    {
      push.clear_stop_abort(Ro::IS_CLIENT, id);
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn clear_push_stop_abort(&mut self, _id: StreamId) {}

  /// Pops the next guaranteed-delivery push lifecycle event (heap tiers).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn pop_push_event(&mut self) -> Option<Event> {
    self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())?
      .pop_event(Ro::IS_CLIENT)
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn pop_push_event(&mut self) -> Option<Event> {
    None
  }

  /// Marks the oldest queued outbound `PUSH_PROMISE` on `request_stream` as
  /// fully transmitted on QUIC (server heap tiers).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn ack_queued_push_promise(&mut self, request_stream: StreamId) {
    if let Some(push) = self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())
    {
      push.ack_queued_promise(request_stream);
    }
  }

  /// Advances the client's transmitted `MAX_PUSH_ID` limit once the oldest
  /// queued `MAX_PUSH_ID` control frame finishes writing to QUIC.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn ack_queued_max_push_id(&mut self) {
    if let Some(push) = self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())
    {
      push.ack_queued_max_push_id();
    }
  }

  /// Applies FIN, `PUSH_PROMISE`, and `MAX_PUSH_ID` transmit completions
  /// reported by `TxRing`.
  fn apply_tx_completion(&mut self, completion: queue::TxCompletion) {
    if let Some(fin_sid) = completion.fin_stream {
      self.clear_push_stream_binding(fin_sid);
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if let Some(promise_sid) = completion.push_promise_stream {
      self.ack_queued_push_promise(promise_sid);
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if completion.max_push_id {
      self.ack_queued_max_push_id();
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if let Some((sid, token)) = completion.qpack_section
      && let Some(q) = self.qpack_mut()
    {
      q.encoder.mark_section_transmitted(sid, token);
    }
  }

  /// Clears push-owned abort and event queues on terminal failure.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn clear_push_queues(&mut self) {
    if let Some(push) = self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())
    {
      push.clear_queues();
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn clear_push_queues(&mut self) {}

  /// The validated ASCII origins accumulated from the server's RFC 9412
  /// `ORIGIN` frames (RFC 8336 §2.3 union semantics), or `None` before any
  /// `ORIGIN` frame has been received.
  ///
  /// Returns `Some(empty)` after receiving a valid zero-length `ORIGIN` frame
  /// with no prior origins; an empty `ORIGIN` frame arriving after earlier
  /// origins preserves the accumulated set.
  ///
  /// **Initial origin:** this iterator returns ONLY the origins received in
  /// `ORIGIN` frames, not the complete RFC 8336 §2.3 Origin Set. The driver
  /// MUST add the connection's initial origin (scheme `https`, the SNI host,
  /// and the remote port) when checking whether this connection is
  /// authoritative for an origin. Only meaningful on a [`Client`] connection; a
  /// server ignores inbound `ORIGIN` frames received after `SETTINGS` per
  /// RFC 9412 §2.1 / RFC 8336 §2.2. Authority verification and connection
  /// coalescing policy stay with the driver.
  pub fn peer_origins(&self) -> Option<PeerOrigins<'_>>
  where
    CtrlBuf: AsRef<[u8]>,
  {
    self.ctrl.peer_origins()
  }

  /// Converts a compact `u32` datagram size ceiling into `usize`, saturating
  /// at `usize::MAX` on 16-bit targets.
  const fn u32_to_usize_sat(v: u32) -> usize {
    #[cfg(target_pointer_width = "16")]
    {
      if v > u16::MAX as u32 {
        usize::MAX
      } else {
        v as usize
      }
    }
    #[cfg(not(target_pointer_width = "16"))]
    {
      v as usize
    }
  }

  /// Enables or disables local RFC 9297 HTTP/3 Datagrams (`SETTINGS_H3_DATAGRAM`)
  /// with the local QUIC transport `max_datagram_frame_size` ceiling (RFC 9221
  /// §3, which includes the QUIC `DATAGRAM` frame header).
  ///
  /// Must be called before [`start`](Self::start) so the advertised
  /// `SETTINGS_H3_DATAGRAM` value matches what is sent on the control stream.
  /// Passing `0` disables local HTTP Datagram reception; passing a non-zero
  /// value advertises `SETTINGS_H3_DATAGRAM` enabled and enforces the RFC 9221
  /// frame-size bound on inbound datagrams (values above `u32::MAX` saturate at
  /// `u32::MAX`). Note that the QUIC transport remains responsible for
  /// enforcing the full wire `DATAGRAM` frame size including any optional
  /// length varint on type `0x31` frames.
  pub fn enable_h3_datagram(&mut self, local_max_datagram_size: usize) -> Result<(), Error> {
    if self.is_terminal() {
      return Err(Error::Closed);
    }
    if !self.phase.is_created() {
      return Err(Error::Protocol(H3Error::SettingsError));
    }
    self.local_max_datagram_size = u32::try_from(local_max_datagram_size).unwrap_or(u32::MAX);
    self.settings_local = self
      .settings_local
      .with_h3_datagram(self.local_max_datagram_size > 0);
    Ok(())
  }

  /// Local QUIC `max_datagram_frame_size` ceiling configured via
  /// [`enable_h3_datagram`](Self::enable_h3_datagram) (`0` if disabled).
  pub const fn local_max_datagram_size(&self) -> usize {
    Self::u32_to_usize_sat(self.local_max_datagram_size)
  }

  /// Records the peer's QUIC transport `max_datagram_frame_size` (RFC 9221 §3,
  /// which includes the QUIC `DATAGRAM` frame header), or `None` (or `Some(0)`)
  /// if the peer does not support QUIC `DATAGRAM` frames.
  ///
  /// May be updated dynamically if the transport adjusts its effective datagram
  /// size limit (for instance due to PMTU changes). Values above `u32::MAX`
  /// saturate at `u32::MAX`. A no-op once `Failed`.
  pub fn set_peer_max_datagram_size(&mut self, max_size: Option<usize>) {
    if self.phase.is_failed() {
      return;
    }
    self.peer_max_datagram_size = match max_size {
      Some(n) => u32::try_from(n).unwrap_or(u32::MAX),
      None => 0,
    };
  }

  /// Peer QUIC `max_datagram_frame_size` ceiling reported via
  /// [`set_peer_max_datagram_size`](Self::set_peer_max_datagram_size), or
  /// `None` if disabled / unset.
  pub const fn peer_max_datagram_size(&self) -> Option<usize> {
    if self.peer_max_datagram_size == 0 {
      None
    } else {
      Some(Self::u32_to_usize_sat(self.peer_max_datagram_size))
    }
  }

  /// Maximum usable RFC 9221 QUIC `DATAGRAM` frame data length (Quarter Stream
  /// ID + HTTP Datagram payload) allowed by `max_frame_size`, accounting for
  /// the 1-byte minimum QUIC `DATAGRAM` frame type (`0x30`, RFC 9221 §4) and
  /// capped at `isize::MAX` so framed buffers can never exceed Rust's object
  /// size limit on narrow targets.
  const fn usable_datagram_data(max_frame_size: u32) -> usize {
    let data = Self::u32_to_usize_sat(max_frame_size.saturating_sub(1));
    let max_obj = usize::MAX >> 1;
    if data > max_obj { max_obj } else { data }
  }

  /// Whether this endpoint has advertised support for receiving HTTP/3
  /// Datagrams (`SETTINGS_H3_DATAGRAM` enabled and `local_max_datagram_size > 0`).
  pub const fn can_receive_datagrams(&self) -> bool {
    self.settings_local.enable_h3_datagram() && self.local_max_datagram_size > 0
  }

  /// Whether HTTP/3 Datagrams may be sent on this connection (RFC 9297
  /// §2.1.1: non-terminal post-setup connection, local `SETTINGS_H3_DATAGRAM`
  /// has finished transmitting to the transport, peer `SETTINGS_H3_DATAGRAM`
  /// was received enabled, and the peer advertised a QUIC
  /// `max_datagram_frame_size` large enough to carry at least a 1-byte frame
  /// type plus a 1-byte Quarter Stream ID, i.e. `>= 2`).
  pub const fn can_send_datagrams(&self) -> bool {
    if !self.setup_queued
      || self.is_terminal()
      || !self.local_settings_sent
      || !self.can_receive_datagrams()
    {
      return false;
    }
    match self.settings_peer {
      Some(s) => s.enable_h3_datagram() && self.peer_max_datagram_size >= 2,
      None => false,
    }
  }

  /// Whether HTTP/3 Datagrams are negotiated in both directions.
  pub const fn datagrams_negotiated(&self) -> bool {
    self.can_receive_datagrams() && self.can_send_datagrams()
  }

  /// Clears any queued outbound HTTP Datagrams (heap tiers only).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn clear_datagrams(&mut self) {
    if let Some(ex) = self.extras.as_deref_mut() {
      ex.dgram_tx.clear();
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn clear_datagrams(&mut self) {}

  /// Returns a shared reference to the optional QPACK dynamic pair (heap tiers).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn qpack_ref(&self) -> Option<&qpack::DynamicQpack> {
    self.extras.as_deref().and_then(HeapExtras::qpack_ref)
  }

  /// Returns a mutable reference to the optional QPACK dynamic pair (heap tiers).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn qpack_mut(&mut self) -> Option<&mut qpack::DynamicQpack> {
    self.extras.as_deref_mut().and_then(HeapExtras::qpack_mut)
  }

  /// Drops queued outbound QPACK encoder/decoder stream bytes (heap tiers).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn clear_qpack_outbound(&mut self) {
    if let Some(q) = self.qpack_mut() {
      q.clear_outbound();
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn clear_qpack_outbound(&mut self) {}

  /// Configures RFC 9204 QPACK dynamic-table support before [`start`](Self::start)
  /// (heap tiers only).
  ///
  /// `decoder_max_table_capacity` and `max_blocked_streams` control what this
  /// endpoint advertises in `SETTINGS_QPACK_MAX_TABLE_CAPACITY` and
  /// `SETTINGS_QPACK_BLOCKED_STREAMS` for inbound field sections;
  /// `encoder_max_table_capacity` independently caps our outbound encoder
  /// dynamic table (`0` allows decoding with a dynamic table while refusing to
  /// insert on outbound requests/responses). Passing `(0, 0, 0)` disables the
  /// dynamic table in both directions and leaves `Connection` in its default
  /// zero-allocation static-only profile.
  ///
  /// **Memory bound for blocked streams:** the call to
  /// [`handle_stream`](Self::handle_stream) in which a stream blocks parks the
  /// remaining bytes of that single read, and every later `handle_stream` call
  /// for that stream returns [`Error::Blocked`] without taking any bytes until
  /// [`Event::StreamUnblocked`] arrives. Peak parked input is therefore bounded
  /// by the rest of one driver read for each blocked stream (at most
  /// `max_blocked_streams` blocked plus up to 64 ready-to-replay streams),
  /// while subsequent stream bytes stay in QUIC's flow-control window (RFC 9204
  /// §2.2.1).
  ///
  /// Must be called while the connection is still `Created` (before `start()`).
  /// Rejects capacities above [`MAX_DYNAMIC_TABLE_CAPACITY`](qpack::MAX_DYNAMIC_TABLE_CAPACITY)
  /// (64 KiB) or `max_blocked_streams` above
  /// [`MAX_QPACK_BLOCKED_STREAMS`](qpack::MAX_QPACK_BLOCKED_STREAMS) (256) with
  /// [`Error::Protocol`]`(`[`H3Error::SettingsError`]`)`.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn configure_qpack(
    &mut self,
    decoder_max_table_capacity: usize,
    max_blocked_streams: u64,
    encoder_max_table_capacity: usize,
  ) -> Result<(), Error> {
    if self.is_terminal() {
      return Err(Error::Closed);
    }
    if !self.phase.is_created() {
      return Err(Error::Protocol(H3Error::SettingsError));
    }
    if decoder_max_table_capacity > qpack::MAX_DYNAMIC_TABLE_CAPACITY
      || encoder_max_table_capacity > qpack::MAX_DYNAMIC_TABLE_CAPACITY
      || max_blocked_streams > qpack::MAX_QPACK_BLOCKED_STREAMS
    {
      return Err(Error::Protocol(H3Error::SettingsError));
    }
    let cap_u64 = u64::try_from(decoder_max_table_capacity)
      .map_err(|_| Error::Protocol(H3Error::SettingsError))?;
    self.settings_local = self
      .settings_local
      .with_qpack_max_table_capacity(cap_u64)
      .with_qpack_blocked_streams(max_blocked_streams);
    if decoder_max_table_capacity == 0
      && max_blocked_streams == 0
      && encoder_max_table_capacity == 0
    {
      if let Some(ex) = self.extras.as_deref_mut() {
        ex.qpack = None;
      }
    } else {
      let ex = self
        .extras
        .get_or_insert_with(|| std::boxed::Box::new(HeapExtras::new()));
      ex.qpack = Some(std::boxed::Box::new(qpack::DynamicQpack::new(
        decoder_max_table_capacity,
        max_blocked_streams,
        encoder_max_table_capacity,
      )));
    }
    Ok(())
  }

  /// Local advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (`0` by default).
  pub const fn local_qpack_max_table_capacity(&self) -> u64 {
    self.settings_local.qpack_max_table_capacity()
  }

  /// Local advertised `SETTINGS_QPACK_BLOCKED_STREAMS` (`0` by default).
  pub const fn local_qpack_blocked_streams(&self) -> u64 {
    self.settings_local.qpack_blocked_streams()
  }

  /// Read-only view of the QPACK encoder's dynamic table (test-only; the
  /// dynamic engine is crate-private).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn qpack_encoder_table(&self) -> Option<&qpack::DynamicTable> {
    self
      .qpack_ref()
      .map(qpack::DynamicQpack::encoder)
      .map(qpack::QpackEncoder::table)
  }

  /// Read-only view of the QPACK decoder's dynamic table (test-only; the
  /// dynamic engine is crate-private).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn qpack_decoder_table(&self) -> Option<&qpack::DynamicTable> {
    self
      .qpack_ref()
      .map(qpack::DynamicQpack::decoder)
      .map(qpack::QpackDecoder::table)
  }

  /// Number of inbound streams currently blocked waiting for peer QPACK
  /// encoder-stream inserts (`0` when dynamic QPACK is disabled).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn qpack_blocked_streams(&self) -> usize {
    self.qpack_ref().map_or(0, |q| q.decoder.blocked_count())
  }

  /// Our outbound QPACK encoder stream's id once provided.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn qpack_enc_out_id(&self) -> Option<StreamId> {
    self
      .roles
      .get(StreamRole::QpackEncOut.index())
      .copied()
      .flatten()
  }

  /// Our outbound QPACK decoder stream's id once provided.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn qpack_dec_out_id(&self) -> Option<StreamId> {
    self
      .roles
      .get(StreamRole::QpackDecOut.index())
      .copied()
      .flatten()
  }

  /// Drops any queued outbound HTTP Datagrams associated with `id` (heap tiers).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn purge_datagrams(&mut self, id: StreamId) {
    if let Some(ex) = self.extras.as_deref_mut() {
      ex.dgram_tx.retain(|(sid, _)| *sid != id);
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn purge_datagrams(&mut self, _id: StreamId) {}

  /// Whether this connection takes no new requests because it is shutting down
  /// (RFC 9114 §5.2): the peer's GOAWAY arrived, or this endpoint began its own with
  /// [`goaway`](Self::goaway). The client's request-opening paths refuse with
  /// [`Error::GoingAway`] from then on.
  const fn going_away(&self) -> bool {
    self.ctrl.goaway.is_some() || self.local_goaway.is_some()
  }

  /// Our outbound control stream's id once the driver has provided it.
  fn control_out_id(&self) -> Option<StreamId> {
    self
      .roles
      .get(StreamRole::ControlOut.index())
      .copied()
      .flatten()
  }

  /// Whether the CONNECT HEADERS exchange has completed (the tunnel is open).
  pub const fn is_established(&self) -> bool {
    self.phase.is_open()
  }

  /// Whether the connection is winding down or terminal (phase `Closing` or
  /// `Failed`): a local [`close`](Self::close), a clean peer reset, or a fatal
  /// error have all made it so. The send paths are terminal (`Err(Closed)`) here.
  pub(crate) const fn is_terminal(&self) -> bool {
    matches!(self.phase, Phase::Closing | Phase::Failed)
  }

  /// Whether [`start`](Self::start) has queued the setup (phase past `Created`).
  /// Used by the lifecycle tests to assert the setup-before-traffic ordering, and
  /// gated to the same cfg as the test module that consumes it (the bare tier
  /// omits both).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) const fn is_started(&self) -> bool {
    !self.phase.is_created()
  }

  /// Whether a deferred graceful FIN is still pending (set by [`close`](Self::close)
  /// when the transmit ring was full; cleared once the FIN is enqueued or once the
  /// connection `fail`s). Used by regression tests to assert that every fatal path
  /// cancels the deferred FIN — the invariant "a `Failed` connection never flushes a
  /// graceful FIN" must hold on ALL fail paths, not only `Connection::fail`.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) const fn is_close_pending(&self) -> bool {
    self.close_pending
  }
}

impl<'req, 'event, Ro, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, 'event, '_, Ro, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  Ro: Role,
  Mo: Mode,
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Returns the latest RFC 9218 [`Priority`] received for tracked request
  /// stream `id` via a `PRIORITY_UPDATE` frame, or `None` if no priority update
  /// has been recorded for that live stream.
  ///
  /// Keeping the latest priority on each tracked stream entry ensures bursts of
  /// updates that overflow the bounded advisory event queue never lose the
  /// priority of an open request stream.
  pub fn stream_priority(&self, id: StreamId) -> Option<Priority> {
    self.streams.get(id).and_then(|entry| entry.priority)
  }

  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn stream_recv_buf_len(&self, id: StreamId) -> Option<usize>
  where
    ReqBuf: AsRef<[u8]>,
  {
    self.streams.get(id)?.fsm.as_ref().map(Stream::buf_len)
  }

  // ── Centralized transitions: the ONLY places `self.phase` changes ────────────

  /// `Created → Handshaking`, transactionally enqueuing the three setup transmits
  /// (control+SETTINGS and the two idle QPACK streams). All-or-nothing on a full
  /// ring (see [`enqueue_setup`](Self::enqueue_setup)); on an empty ring it always
  /// fits. Idempotent no-op once past `Created`; `Err(Closed)` when terminal.
  fn start_handshake(&mut self) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
  {
    match self.phase {
      // The setup is enqueued exactly once; a repeat (in any non-terminal post-
      // setup phase) is a no-op so it never opens a duplicate control stream.
      Phase::Handshaking | Phase::Open => Ok(()),
      Phase::Closing | Phase::Failed => Err(Error::Closed),
      Phase::Created => {
        // Enqueue the setup BEFORE flipping the phase, so a full-ring `WouldBlock`
        // leaves the phase `Created` (nothing enqueued) and a retry is single.
        self.enqueue_setup()?;
        self.phase = Phase::Handshaking;
        self.setup_queued = true;
        Ok(())
      }
    }
  }

  /// `Handshaking → Open`, enqueuing [`Event::Established`] exactly once. A no-op
  /// in any other phase (so a stray trigger cannot re-establish or revive a
  /// closed/failed connection). Delegates to [`Phase::establish_into`], the shared
  /// transition body (the client's response-HEADERS carrier runs the same body
  /// from inside the lending iterator).
  ///
  /// Then flushes a DEFERRED clean peer FIN: if a pre-establishment clean request
  /// FIN set `peer_fin_pending` (a half-close that arrived while still
  /// `Handshaking`, see [`handle_stream_fin`](Self::handle_stream_fin)), surface its
  /// [`Event::PeerClosed`] now — AFTER `establish_into` enqueued `Established`, so a
  /// tunnel-lifecycle `PeerClosed` never precedes `Established`. Exactly once, via the
  /// `peer_closed` flag. This is the SERVER's establish point (`accept_with` → here);
  /// the client cannot have a pending pre-establishment FIN (it establishes on
  /// observing the response HEADERS via its own carrier, which is not this method), so
  /// localizing the deferred emit here is correct and complete. A no-op flush when
  /// `establish_into` was itself a no-op (not `Handshaking`): `tunnel_established`
  /// stays `false`, so `peer_fin_pending` could not have been set on this path, and
  /// even a stray flag is harmless because nothing established.
  fn establish(&mut self)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    // Connection-level establishment is the CONNECT tunnel's: only a `Tunnel`
    // connection derives `Event::Established` + `Phase::Open` here. A `General`
    // connection establishes per-stream (the carrier sets the entry's `established`),
    // so this is a no-op for it.
    if !Mo::IS_TUNNEL {
      return;
    }
    // The tunnel's per-stream `established` / `peer_*` markers live on its
    // `StreamEntry` now; look it up by the tunnel-slot pointer (`tunnel_id`) and
    // borrow `phase` / `events` separately (disjoint fields from `self.streams`).
    let Some(id) = self.tunnel_id else {
      // No tunnel stream yet: still run the phase-only establish so a degenerate
      // order behaves as before (no per-stream marker to flip).
      Phase::establish_into(&mut self.phase, &mut self.events, &mut false);
      return;
    };
    let Some(entry) = self.streams.get_mut(id) else {
      Phase::establish_into(&mut self.phase, &mut self.events, &mut false);
      return;
    };
    Phase::establish_into(&mut self.phase, &mut self.events, &mut entry.established);
    if entry.peer_fin_pending && !entry.peer_closed {
      entry.peer_closed = true;
      entry.peer_fin_pending = false;
      let _ = self.events.push_lifecycle(Event::PeerClosed);
    }
  }

  /// Whether the CONNECT tunnel's request HEADERS have been OBSERVED (the tunnel
  /// entry's `observed`, the gate [`accept_with`](Self::accept_with) waits on, was
  /// the singular `request_received`). Test-only accessor: the marker now lives on
  /// the per-stream [`StreamEntry`], so the tunnel suite reads it through here rather
  /// than a bare field. Gated to the same cfg as the test module that consumes it.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn request_received(&self) -> bool {
    self
      .tunnel_id
      .and_then(|id| self.streams.get(id))
      .is_some_and(|e| e.observed)
  }

  /// Whether the connection is in the terminal `Failed` phase (a fatal,
  /// connection-scoped error occurred). Test-only probe used to assert that a
  /// per-stream event (e.g. a future non-tunnel reset) does NOT fail the whole
  /// connection. Gated to the same cfg as the test module that consumes it.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) const fn is_failed(&self) -> bool {
    self.phase.is_failed()
  }

  /// Whether `id` no longer names a live tracked request stream (either removed from
  /// `streams` or parked in `CancelPending` awaiting its `RESET_STREAM` transmit).
  /// Test-only probe: drives per-stream-reset isolation assertions.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn stream_is_gone(&self, id: StreamId) -> bool {
    self
      .streams
      .get(id)
      .is_none_or(StreamEntry::is_cancel_pending)
  }

  /// The graceful-close phase transition `{Created, Handshaking, Open} → Closing`.
  /// Idempotent; a no-op when already `Closing`/`Failed`. Returns whether it
  /// actually transitioned (so the caller runs its first-transition side effect
  /// exactly once).
  ///
  /// This is the phase change ONLY: it does NOT arm the deferred FIN. A local
  /// [`close`](Self::close) arms the FIN on top of this (the local half-close sends
  /// an empty FIN), whereas a peer reset ([`handle_stream_reset`](Self::handle_stream_reset))
  /// routes through here WITHOUT a FIN — the peer already reset the request stream,
  /// so FINing it would be spurious. Closing from `Created` is legal (a degenerate
  /// but valid order, e.g. `close()` before `start()`).
  fn begin_close(&mut self) -> bool {
    if self.is_terminal() {
      return false;
    }
    self.phase = Phase::Closing;
    true
  }

  /// `{anything but Failed} → Failed`, recording the terminal [`Event::ConnError`]
  /// in the dedicated, non-droppable `conn_error` slot exactly once. Idempotent — a
  /// second fatal condition neither overwrites the slot nor records a duplicate (the
  /// FIRST fatal error wins). `Failed` supersedes `Closing` (a fatal error during a
  /// graceful close still surfaces the error), but never overwrites an existing
  /// `Failed`. Delegates to [`Phase::fail_into`], the shared transition body (a lazy
  /// request-FSM error routes through the same body — into the same slot — from
  /// inside the lending iterator over a disjoint borrow).
  ///
  /// The terminal error goes to `conn_error`, not the bounded `events` queue, so a
  /// fatal path can surface its code even when the queue is saturated (a no-return
  /// path like a duplicate-role [`provide_stream`](Self::provide_stream) or a
  /// critical-stream [`handle_stream_fin`](Self::handle_stream_fin) would otherwise
  /// become `Failed` with no observable `ConnError`).
  /// [`poll_event`](Self::poll_event) delivers it FIRST — the fail transition also
  /// clears the pending event queue, so the terminal `ConnError` is the connection's
  /// only remaining observable event (stale graceful events are discarded).
  ///
  /// A failing connection also cancels any deferred graceful FIN: a `Failed`
  /// connection must not flush a clean close FIN. `close_pending` is cleared
  /// inside [`Phase::fail_into`] (the single definition of this invariant on ALL
  /// fatal paths); [`try_send_fin`](Self::try_send_fin) additionally requires
  /// `Phase::Closing` as belt-and-suspenders. This matters when a local
  /// [`close`](Self::close) deferred its FIN under a full ring and a fatal error
  /// then arrives before the FIN flushed.
  fn fail(&mut self, error: H3Error)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.clear_datagrams();
    self.clear_push_queues();
    self.clear_qpack_outbound();
    Phase::fail_into(
      &mut self.phase,
      &mut self.close_pending,
      &mut self.events,
      &mut self.conn_error,
      error,
    );
  }

  /// Pops the next guaranteed-delivery `Event::StreamUnblocked` (heap tiers),
  /// discarding stale notifications for streams that have already been replayed,
  /// cancelled, or retired.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn pop_qpack_unblocked_event(&mut self) -> Option<Event> {
    let Self {
      streams, extras, ..
    } = self;
    let decoder = &mut extras.as_deref_mut()?.qpack.as_deref_mut()?.decoder;
    while let Some(id) = decoder.pop_unblocked() {
      let live = streams.get(id).is_some_and(|e| !e.is_cancel_pending());
      if live && decoder.is_ready_to_unblock(id) {
        return Some(Event::StreamUnblocked(id));
      }
    }
    None
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn pop_qpack_unblocked_event(&mut self) -> Option<Event> {
    None
  }

  /// Reconciles dynamic QPACK field sections reported in `summary` after
  /// purging queued transmits for `id`: marks any implicitly completed head
  /// section transmitted first, then rolls back wholly unstarted sections, and
  /// flushes any deferred provisional decoder feedback.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn reconcile_purged_qpack_tokens(&mut self, id: StreamId, summary: &queue::PurgeSummary) {
    let count = usize::from(summary.purged_qpack_count);
    let prov = if self.last_tx == LastTransmit::Ring {
      self.tx.provisional_front_qpack_section()
    } else {
      None
    };
    let Self {
      streams, extras, ..
    } = self;
    if let Some(q) = extras.as_deref_mut().and_then(HeapExtras::qpack_mut) {
      if summary.completed_qpack_token != 0 {
        q.encoder
          .mark_section_transmitted(id, summary.completed_qpack_token);
      }
      for &tok in summary.purged_qpack_tokens.get(..count).unwrap_or(&[]) {
        q.encoder.rollback_section(id, tok);
      }
      let _ = q.encoder.flush_deferred_decoder_instrs(prov, |cid| {
        if let Some(entry) = streams.get_mut(cid) {
          entry.qpack_peer_cancelled = true;
        }
      });
    }
  }

  /// Whether outbound encoding on `id` may reference the QPACK dynamic table:
  /// requires active encoder capacity and that the peer has not already sent
  /// QPACK `StreamCancellation(id)` (RFC 9204 §2.2.2.2).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn can_encode_dynamic_on(&self, id: StreamId) -> bool {
    self
      .qpack_ref()
      .is_some_and(|q| q.encoder.active_capacity() > 0 && !q.encoder.is_stream_cancelled(id))
      && !self
        .streams
        .get(id)
        .is_some_and(|entry| entry.qpack_peer_cancelled)
  }

  /// Flushes deferred QPACK decoder-stream instructions against updated
  /// transmit state, updating `qpack_peer_cancelled` on any cancelled stream.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn flush_qpack_deferred_decoder(&mut self, provisional_section: Option<(StreamId, u16)>) {
    let Self {
      streams, extras, ..
    } = self;
    if let Some(q) = extras.as_deref_mut().and_then(HeapExtras::qpack_mut) {
      let _ = q
        .encoder
        .flush_deferred_decoder_instrs(provisional_section, |cid| {
          if let Some(entry) = streams.get_mut(cid) {
            entry.qpack_peer_cancelled = true;
          }
        });
    }
  }

  /// Fails the connection if a prior `consume_transmit` or purge disproved a
  /// deferred provisional QPACK decoder-stream acknowledgment.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn reconcile_qpack_decoder_error(&mut self)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    if let Some(err) = self
      .qpack_mut()
      .and_then(|q| q.encoder.take_decoder_stream_error())
    {
      self.fail(err);
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn reconcile_qpack_decoder_error(&mut self)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
  }

  /// Notifies the QPACK decoder that inbound stream `id` was cancelled/reset
  /// (removing any blocked entry and queueing `StreamCancellation(id)`).
  /// Fails the connection with `H3Error::ExcessiveLoad` if the outbound QPACK
  /// decoder buffer cannot accept the cancellation instruction.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn qpack_cancel_inbound_stream(&mut self, id: StreamId)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    let err = self
      .qpack_mut()
      .and_then(|q| q.decoder.on_stream_cancelled(id).err());
    if let Some(h3) = err {
      self.fail(h3);
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn qpack_cancel_inbound_stream(&mut self, _id: StreamId)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
  }

  /// Records a driver-assigned `id` for `role`. The driver calls this for every
  /// stream it opens (after acting on an `OpenUni` / `OpenRequest` transmit) and
  /// for the inbound request stream the peer opens (server side).
  ///
  /// For [`StreamRole::Request`] this inserts a fresh per-stream [`StreamEntry`]
  /// (its recv FSM + lifecycle markers) into the [`StreamStore`] under `id`, which must
  /// be a client-initiated bidirectional stream ID (RFC 9114 §6.1): any other `id` is a
  /// stream-creation error, treated like a duplicate critical stream below — the
  /// connection is `fail`ed with [`Event::ConnError`]`(`[`H3Error::StreamCreation`]`)`
  /// and nothing is registered.
  /// Unlike the critical streams, a request stream is **not** write-once-singular: each
  /// new request `id` gets its own store entry (the multi-stream core). At store capacity
  /// the insert is dropped and the overflow stream is aborted in both directions,
  /// `RESET_STREAM` then `STOP_SENDING` (RFC 9114 §4.1.1), with
  /// [`H3Error::RequestRejected`] on a server or [`H3Error::RequestCancelled`] on a
  /// client (RFC 9114 §4.1.1 reserves `H3_REQUEST_REJECTED` for servers). That is NOT
  /// connection-fatal, unless the reset channel already holds four required aborts that
  /// [`poll_transmit`](Self::poll_transmit) has not yet sent: recording this one then
  /// fails the connection with [`H3Error::ExcessiveLoad`]. On a
  /// [`Tunnel`] connection the FIRST request id also records `tunnel_id`, the CONNECT
  /// tunnel-slot pointer the tunnel send paths use; a [`General`] connection records no
  /// tunnel pointer.
  ///
  /// The driver provides each request stream ONCE per QUIC stream. Re-providing the SAME
  /// request `id` is an idempotent no-op while its entry is live or its abort is still
  /// pending (recorded but not yet polled). Re-providing it after that abort was polled
  /// breaks this contract: the core keeps no record of spent ids, so the call registers a
  /// fresh entry, and the stream's later bytes may fail the connection (for example DATA
  /// before HEADERS is [`H3Error::FrameUnexpected`]) — never a panic. RFC 9000 §2.1 forbids
  /// the QUIC stack to reuse a stream ID, so a driver that takes its ids from the stack
  /// never re-provides one.
  ///
  /// Binding a *critical* (control / QPACK) role stays write-once: each maps to
  /// exactly one stream id for the connection's lifetime. Re-providing the SAME
  /// `(role, id)` is an idempotent no-op; rebinding a critical role to a DIFFERENT
  /// id is a duplicate critical stream (RFC 9114 §6.1 / §6.2.1) — the connection is
  /// `fail`ed (phase → `Failed`) with a terminal
  /// [`Event::ConnError`]`(`[`H3Error::StreamCreation`]`)`, the stored id left
  /// UNCHANGED. (`provide_stream` keeps its `()` signature; the failure is signalled
  /// terminally via the phase and the event.)
  ///
  /// On a [`Tunnel`] connection a [`close`](Self::close) before the request stream is
  /// bound leaves `tunnel_id` unbound, so the later FIRST `provide_stream(Request, id)`
  /// still records it — the deferred close FIN then has its target id. By contrast, a
  /// `Failed` connection is terminal, so `provide_stream` is a no-op there: it does
  /// not bind a new id (nothing usable could come of it after the terminal
  /// `ConnError`).
  #[allow(private_bounds)]
  pub fn provide_stream(&mut self, role: StreamRole, id: StreamId)
  where
    EventBuf: AsMut<[Option<Event>]>,
    ReqBuf: ReqBufAlloc,
    TxBuf: AsMut<[u8]>,
  {
    // A `Failed` connection is terminal: registering a new stream id on it serves
    // no purpose and must not happen — the driver should not be opening streams
    // for a connection-fatal core. No-op so a late registration cannot resurrect
    // bookkeeping after the terminal `ConnError`. (`Closing` still binds: a
    // deferred close FIN may target a request stream the driver opens late — see
    // the method docs.)
    if self.phase.is_failed() {
      return;
    }
    // Reconcile any deferred stream-scoped reset FIRST, so a request stream a prior
    // `Frames` carrier condemned is freed before the membership check in
    // `provide_request_stream` below. Its abort stays recorded, so a same-id re-provide
    // inside that pending window is refused rather than read as a live re-provide.
    self.reconcile_pending_resets();
    if role.is_request() {
      // Only a client-initiated bidirectional stream carries a request (RFC 9114 §6.1),
      // so every id in `streams` has that type and an inbound entrance can route a
      // store-absent id by its type alone. Any other id is a stream-creation error,
      // the treatment a duplicate critical stream gets below.
      if !is_client_bidi(id.get()) {
        self.fail(H3Error::StreamCreation);
        return;
      }
      // The error scope and establish split derive from the connection's `Mode` marker
      // (`Mo::IS_TUNNEL`), the single source of truth — not a per-entry guess. On a
      // `Tunnel` connection the FIRST request id records the `tunnel_id` pointer (so a
      // protocol violation on it is connection-fatal and its final response establishes
      // the whole connection); a `General` connection records no tunnel pointer (every
      // request stream is per-stream scoped). See [`provide_request_stream`].
      //
      // The driver provides an INBOUND stream; the core enqueues no HEADERS of its own
      // here (the server responds later via `accept_with` / `send_response`), so a
      // capacity rejection (the overflow stream already reset inside) needs no further
      // action — discard the outcome.
      let _ = self.provide_request_stream(id);
      return;
    }
    // Critical (control / QPACK) streams stay write-once-singular in `roles`.
    if let Some(Some(existing)) = self.roles.get(role.index()) {
      if *existing == id {
        return; // Idempotent: the same (role, id) re-registered is a no-op.
      }
      // The role is already bound to a different id: a duplicate critical stream.
      // Do NOT rebind; fail the connection terminally (exactly once).
      self.fail(H3Error::StreamCreation);
      return;
    }
    if let Some(slot) = self.roles.get_mut(role.index()) {
      *slot = Some(id);
      self.tx.bind_open_uni(role, id);
    }
  }

  /// Registers an inbound request stream `id`: inserts a fresh [`StreamEntry`] into
  /// the [`StreamStore`] (seeding the FIRST entry's recv-FSM buffer from the
  /// construction-time `req_seed`, additional entries from `ReqBuf::default()`), and —
  /// on a [`Tunnel`] connection only — records the CONNECT tunnel-slot pointer
  /// `tunnel_id` the first time. A re-provide is a no-op while the id's entry is live or
  /// its abort is still pending (the single-use contract on
  /// [`provide_stream`](Self::provide_stream)); an at-capacity insert is dropped and the
  /// overflow stream reset with [`H3Error::RequestRejected`] via
  /// [`enqueue_stream_reset`](Self::enqueue_stream_reset) (not connection-fatal). The
  /// caller has already checked that `id` is client-initiated bidirectional.
  ///
  /// Returns the [`RequestRegister`] outcome so a caller that also enqueues request
  /// HEADERS ([`open_request`](Self::open_request)) can tell an accepted/idempotent
  /// registration from a capacity rejection: it MUST NOT enqueue HEADERS on a rejected
  /// (untracked) id (the stream was reset, not opened).
  ///
  /// The tunnel-vs-general identity is NOT stored per entry — the error scope and
  /// establish split derive from the connection's [`Mode`] marker (`Mo::IS_TUNNEL`). The
  /// `tunnel_id` pointer is recorded ONLY on a [`Tunnel`] connection (the first request
  /// id is the one tunnel); a [`General`] connection records no tunnel pointer (the
  /// general API is id-explicit, every stream per-stream scoped — RFC 9114 §4.1.2).
  #[allow(private_bounds)]
  fn provide_request_stream(&mut self, id: StreamId) -> RequestRegister
  where
    ReqBuf: ReqBufAlloc,
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    // REFUSE a re-provide inside the id's abort window: its reset is recorded but not yet
    // polled, so the stream is spent and a fresh entry must not sit behind the queued
    // abort. No new entry, no second RESET, no `tunnel_id`. `open_request` pre-checks the
    // same window and reports `StreamCreation`. Once the abort is polled the core keeps
    // no record of the id; single use is then the driver's contract (see
    // `provide_stream`).
    if self.pending_resets.contains(id) {
      return RequestRegister::Rejected;
    }
    // Idempotent re-provide of an already-registered LIVE request id: the entry (and
    // its in-flight recv FSM) is kept as-is. A `CancelPending` entry is already dead and
    // awaiting its local `RESET_STREAM`, so refuse re-registration identically to
    // `pending_resets.contains(id)`.
    if let Some(entry) = self.streams.get(id) {
      return if entry.is_cancel_pending() {
        RequestRegister::Rejected
      } else {
        RequestRegister::Inserted
      };
    }
    // A server that sent GOAWAY rejects each NEW request stream at or above the
    // identifier it sent. RFC 9114 §5.2: "Requests or pushes with the indicated
    // identifier or greater are rejected (Section 4.1.1) by the sender of the GOAWAY."
    // Only a server's GOAWAY carries a stream ID (a client's carries a push ID), so a
    // client's own GOAWAY rejects none of its requests. This runs after the live
    // re-provide above, so a request accepted before the GOAWAY is never rejected by it,
    // and before the seed buffer is taken, so a rejection consumes nothing.
    if self.rejected_by_goaway(id) {
      self.reject_after_goaway(id);
      if self.phase.is_failed() {
        return RequestRegister::Failed;
      }
      return RequestRegister::Rejected;
    }
    // The CONNECT tunnel preallocates exactly one recv FSM, seeded at construction; the
    // first request id takes that buffer. Additional concurrent streams mint a fresh,
    // CORRECTLY-SIZED accumulator via `ReqBufAlloc::fresh` — NOT `ReqBuf::default()`,
    // whose `Vec` value is empty (zero capacity) and would reject the second stream's
    // first HEADERS with `FrameError`. (A borrowed-buffer connection's `fresh` is an
    // empty slice, so it supports only the seeded tunnel stream — bare multi-stream
    // buffering is a later task.)
    let (buf, seeded) = match self.req_seed.take() {
      Some(buf) => (buf, true),
      None => (ReqBuf::fresh(), false),
    };
    // Seed the send half-FSM by role: a CLIENT registers a stream only when it has
    // already enqueued the request HEADERS (`open_request` / `open_with`), so it starts
    // in `RequestSent` (request body may follow); an inbound SERVER request stream has
    // sent no response yet, so it starts in `Idle` (body gated until the final response).
    let send = if Ro::IS_CLIENT {
      SendState::RequestSent
    } else {
      SendState::Idle
    };
    let mut entry = StreamEntry::new(Stream::with_buffer(buf), send, seeded, Mo::IS_TUNNEL);
    if Mo::IS_TUNNEL && Ro::IS_CLIENT {
      if self.tunnel_request_datagrams {
        entry.datagrams = DatagramState::EnabledProtocol;
      } else if self.tunnel_request_unknown_protocol {
        entry.datagrams = DatagramState::PendingUnknownProtocol;
      }
    }
    if let Err(returned) = self.streams.insert(id, entry) {
      if returned.seeded
        && let Some(buf) = returned.fsm.into_buffer()
      {
        self.req_seed = Some(buf);
      }
      // If a tunnel client already queued / partly wrote an `OpenRequest` for this
      // stream, bind it to `id` BEFORE enqueueing the capacity reset so `purge_stream`
      // drops any remaining HEADERS suffix and `poll_transmit` never offers stale
      // request bytes after `RESET_STREAM`.
      if Mo::IS_TUNNEL && Ro::IS_CLIENT && self.tunnel_id.is_none() {
        self.tx.bind_open_request(id);
      }
      // At store capacity: drop the overflow stream and abort BOTH directions
      // (`RESET_STREAM` then `STOP_SENDING`, RFC 9114 §4.1.1) — `H3_REQUEST_REJECTED`
      // on a server (unprocessed request, safely retriable) or `H3_REQUEST_CANCELLED` on
      // a client (RFC 9114 §4.1.1 reserves `H3_REQUEST_REJECTED` for servers). The entry
      // was never inserted, so `reset_stream`'s `streams.remove` would no-op — record the
      // abort directly via `enqueue_stream_reset`, which puts it in the dedicated reset
      // channel (and purges any bound `OpenRequest` suffix). `poll_transmit` emits it
      // FIRST and unconditionally — never byte-ring-gated, so it is delivered even under
      // a full ring. NOT connection-fatal; the driver also bounds concurrency via QUIC
      // `MAX_STREAMS`.
      // The rejected id was never inserted, so it is absent from the store like a freed
      // reset id: the inbound entrances absorb the peer's already-in-flight bytes on it
      // by its type (a store-absent request id), never as a fresh uni stream.
      self.enqueue_stream_reset(id, Self::capacity_overflow_error().code(), true);
      if !Ro::IS_CLIENT {
        self.qpack_cancel_inbound_stream(id);
      }
      if self.phase.is_failed() {
        return RequestRegister::Failed;
      }
      return RequestRegister::Rejected;
    }
    // On a `Tunnel` connection the first registered request id names the single CONNECT
    // tunnel slot. A `General` connection records no tunnel pointer (per-stream scoped).
    // Bind any outstanding `OpenRequest` transmit to `Existing(id)` so a partial write
    // resumes on this stream and a later `reset_stream(id, ..)` purges its remainder.
    if Mo::IS_TUNNEL && self.tunnel_id.is_none() {
      self.tunnel_id = Some(id);
      if Ro::IS_CLIENT {
        self.tx.bind_open_request(id);
      }
    }
    // An accepted request: a server's GOAWAY must stay above it (see `goaway`), however
    // long ago the request completed, so the bound only grows. A request on the last
    // client-initiated bidirectional stream ID leaves no larger one: record that the
    // IDs are spent rather than let the bound saturate onto the accepted request.
    if !Ro::IS_CLIENT {
      match next_request_stream_id(id.get()) {
        Some(next) => self.accept_bound = self.accept_bound.max(next),
        None => self.request_ids_spent = true,
      }
    }
    RequestRegister::Inserted
  }

  /// Removes `id` from `streams` without clearing its `PushTracker` binding
  /// (used by `reset_stream` so the server can purge `self.tx` first and
  /// inspect whether the push-stream preamble ever left `TxRing`).
  fn remove_stream_defer_push_binding(&mut self, id: StreamId) -> Option<RemovedStream> {
    let entry = self.streams.remove(id)?;
    let peer_open = !entry.peer_closed && !entry.peer_fin_pending;
    let is_push = entry.is_push;
    if entry.seeded
      && let Some(buf) = entry.fsm.into_buffer()
    {
      self.req_seed = Some(buf);
    }
    Some(RemovedStream { peer_open, is_push })
  }

  /// Removes `id` from `streams`, recycling the seeded HEADERS accumulator buffer back
  /// into `req_seed` if this entry owned it so the next sequential request stream on a
  /// borrowed-buffer connection can reuse it.
  fn remove_stream(&mut self, id: StreamId) -> Option<RemovedStream> {
    let entry = self.streams.remove(id)?;
    let peer_open = !entry.peer_closed && !entry.peer_fin_pending;
    let is_push = entry.is_push;
    if entry.seeded
      && let Some(buf) = entry.fsm.into_buffer()
    {
      self.req_seed = Some(buf);
    }
    if is_push {
      self.clear_push_stream_binding(id);
    }
    Some(RemovedStream { peer_open, is_push })
  }

  /// Removes a server outbound push stream from `streams` on `finish()` without
  /// clearing its `PushTracker` stream binding yet, so a `CANCEL_PUSH` arriving
  /// before the queued FIN reaches QUIC can still purge `self.tx` and emit
  /// `RESET_STREAM(H3_REQUEST_CANCELLED)`.
  fn remove_stream_keep_push_binding(&mut self, id: StreamId) {
    let Some(entry) = self.streams.remove(id) else {
      return;
    };
    if entry.seeded
      && let Some(buf) = entry.fsm.into_buffer()
    {
      self.req_seed = Some(buf);
    }
  }

  /// Removes the stream at stable slot `idx` in O(1), recycling its seeded HEADERS
  /// accumulator buffer back into `req_seed` if owned and clearing `tunnel_id` if it
  /// matched the removed stream.
  fn remove_stream_at(&mut self, idx: usize) {
    let Some((id, entry)) = self.streams.remove_at(idx, StoreToken::new()) else {
      return;
    };
    let is_push = entry.is_push;
    if entry.seeded
      && let Some(buf) = entry.fsm.into_buffer()
    {
      self.req_seed = Some(buf);
    }
    if self.tunnel_id == Some(id) {
      self.tunnel_id = None;
    }
    if is_push {
      self.clear_push_stream_binding(id);
    }
  }

  /// Schedules a local `RESET_STREAM(H3_REQUEST_CANCELLED)` (without `STOP_SENDING`)
  /// for the peer-reset `General` stream at already-resolved stable slot `idx` whose
  /// local send half had not yet finished on the wire, immediately recycling any seeded
  /// HEADERS buffer (and dropping any unseeded recv buffer).
  ///
  /// Kept strictly separate from `pending_resets` on every storage tier so peer
  /// cancellations never occupy the bounded inline slots required by application
  /// `reset_stream`, carrier errors, or capacity backstops regardless of callback order:
  /// the stream parks in place inside its existing `streams` slot (`CancelPending`),
  /// stays counted against `streams` until emitted with an explicit cap of
  /// [`MAX_PENDING_PEER_CANCELS`] (failing closed with [`H3Error::ExcessiveLoad`] if
  /// transport stream closures outpace transmit polling), and links its stable 1-based
  /// slot index onto the FIFO `cancel_head`..`cancel_tail` list for O(1) direct removal
  /// in `poll_transmit`.
  ///
  /// The stream has no abort recorded in `pending_resets`: the only caller,
  /// [`handle_stream_reset`](Self::handle_stream_reset), has reconciled deferred resets
  /// and found it live, and registration refuses an id whose abort is pending.
  fn schedule_peer_reset_cancel(&mut self, id: StreamId, idx: usize)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    if self.cancel_len >= MAX_PENDING_PEER_CANCELS {
      self.remove_stream_at(idx);
      self.fail(H3Error::ExcessiveLoad);
      return;
    }
    let Some(slot_tag) = idx.checked_add(1).and_then(core::num::NonZeroUsize::new) else {
      return;
    };
    let Some(entry) = self.streams.get_at_mut(idx, StoreToken::new()) else {
      return;
    };
    let reclaimed = entry.fsm.replace_with_cancel(None);
    if entry.seeded {
      if let Some(buf) = reclaimed {
        self.req_seed = Some(buf);
      }
      entry.seeded = false;
    }
    let is_push = entry.is_push;
    entry.peer_closed = true;
    if let Some(tail_tag) = self.cancel_tail {
      let tail_idx = tail_tag.get().saturating_sub(1);
      if let Some(tail) = self.streams.get_at_mut(tail_idx, StoreToken::new()) {
        tail.fsm.set_next_cancel(Some(slot_tag));
      }
      self.cancel_tail = Some(slot_tag);
    } else {
      self.cancel_head = Some(slot_tag);
      self.cancel_tail = Some(slot_tag);
    }
    self.cancel_len = self.cancel_len.saturating_add(1);
    if is_push {
      self.clear_push_stream_binding(id);
    }
  }

  /// Whether at least one parked peer-reset cancellation awaits transmission (O(1)).
  const fn has_peer_cancel(&self) -> bool {
    self.cancel_head.is_some()
  }

  /// Pops the oldest parked peer-reset cancellation in strict FIFO order via O(1)
  /// direct slot removal, freeing its `streams` slot.
  fn take_peer_cancel(&mut self) -> Option<StreamId> {
    let head_tag = self.cancel_head?;
    let head_idx = head_tag.get().saturating_sub(1);
    let (id, entry) = self.streams.remove_at(head_idx, StoreToken::new())?;
    self.cancel_head = entry.fsm.next_cancel();
    if self.cancel_head.is_none() {
      self.cancel_tail = None;
    }
    self.cancel_len = self.cancel_len.saturating_sub(1);
    if self.tunnel_id == Some(id) {
      self.tunnel_id = None;
    }
    Some(id)
  }

  /// Pops the next required stream-abort signal (`RESET_STREAM` or `STOP_SENDING`) from
  /// `pending_resets` (required entries), the peer-cancellation list, or the
  /// push-owned abort FIFO, alternating fairly so sustained request resets
  /// cannot starve push-stream aborts.
  fn pop_required_reset(&mut self) -> Option<StreamKind> {
    let has_inline_req = self.pending_resets.has_required();
    let has_peer_cancel = self.has_peer_cancel();
    let has_push_abort = self.has_pending_push_aborts();
    if !has_inline_req && !has_peer_cancel {
      return self.pop_push_abort();
    }
    if has_push_abort && self.take_fair_push_abort_turn() {
      return self.pop_push_abort();
    }
    let take_peer = has_peer_cancel && (!has_inline_req || self.prefer_peer_cancel);
    if has_inline_req && has_peer_cancel {
      self.prefer_peer_cancel = !self.prefer_peer_cancel;
    }
    if take_peer {
      self.take_peer_cancel().map(|id| StreamKind::ResetStream {
        id,
        code: H3Error::RequestCancelled.code(),
      })
    } else {
      self.pending_resets.pop_required()
    }
  }

  /// Maps a request-stream FIN error to the wire error code permitted for this role.
  /// RFC 9114 §8.1 defines `H3_REQUEST_INCOMPLETE` (`0x010d`) as a server's view of a
  /// client's stream: "The client's stream terminated without containing a fully formed
  /// request." So a client, `General` or `Tunnel`, whose server ended the stream before
  /// a final response uses `H3_MESSAGE_ERROR` (`0x010e`) instead: a `General` client
  /// resets the stream with it, and a `Tunnel` client fails the connection with it.
  /// Mid-frame truncation stays `H3_FRAME_ERROR`.
  const fn map_stream_fin_error(error: H3Error) -> H3Error {
    if Ro::IS_CLIENT && matches!(error, H3Error::RequestIncomplete) {
      H3Error::MessageError
    } else {
      error
    }
  }

  /// Error code for a local `StreamStore` capacity overflow: RFC 9114 §4.1.1 reserves
  /// `H3_REQUEST_REJECTED` for servers rejecting an unprocessed request; a client
  /// cancelling its own overflow stream sends `H3_REQUEST_CANCELLED`.
  const fn capacity_overflow_error() -> H3Error {
    if Ro::IS_CLIENT {
      H3Error::RequestCancelled
    } else {
      H3Error::RequestRejected
    }
  }

  /// Whether this server rejects the new request stream `id` for arriving at or above
  /// its GOAWAY identifier (RFC 9114 §5.2): a client-initiated bidirectional stream ID
  /// (RFC 9000 §2.1) at or above `local_goaway`. Never true on a client, whose GOAWAY
  /// carries a push ID. The caller has already looked `id` up and found no entry, so an
  /// accepted request — always below the identifier (see [`goaway`](Self::goaway)) —
  /// never reads as rejected. A rejected id is never registered, so its late bytes and
  /// close reach the inbound entrances as a store-absent request id and are absorbed by
  /// its type, with no per-stream state.
  fn rejected_by_goaway(&self, id: StreamId) -> bool {
    !Ro::IS_CLIENT
      && is_client_bidi(id.get())
      && self
        .local_goaway
        .get()
        .is_some_and(|limit| id.get() >= limit)
  }

  /// Rejects the new request stream `id`, which arrived at or above this server's
  /// GOAWAY identifier (RFC 9114 §5.2), with `H3_REQUEST_REJECTED`: the request was not
  /// processed, which is what that code says (RFC 9114 §4.1.1), so the client may retry
  /// it on another connection. Both directions are aborted — `RESET_STREAM`, then
  /// `STOP_SENDING` so a request still sending its body stops — as RFC 9114 §4.1.1
  /// recommends for a cancelled request.
  ///
  /// The id is never registered, so it needs no per-stream state: its late bytes and
  /// close are absorbed as a store-absent request id. The explicit abort is best effort,
  /// unlike the capacity backstop's: RFC 9114 §5.2 asks for it with a SHOULD, "in order
  /// to clean up transport state", and the GOAWAY has already told the peer that this
  /// stream will not be processed. So a reset channel full of other aborts skips it
  /// rather than failing a graceful shutdown with `H3_EXCESSIVE_LOAD` when a burst of
  /// requests was in flight, and a required reset may later take its place.
  fn reject_after_goaway(&mut self, id: StreamId)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    if !self.phase.is_failed() {
      let _ = self
        .pending_resets
        .record_rejection(id, H3Error::RequestRejected.code());
      self.qpack_cancel_inbound_stream(id);
    }
  }

  /// Resets request stream `id` with application error `code`: records the abort in the
  /// dedicated reset channel (the SOLE source of `RESET_STREAM` — a QUIC `RESET_STREAM`
  /// carrying no bytes, the driver issues `reset_stream(id, code)` on QUIC), purges the
  /// stream's already-queued DATA/FIN from the transmit ring, frees the stream's
  /// [`StreamStore`] slot, and leaves the connection and every OTHER stream live. This
  /// is the stream-scoped counterpart to the connection-fatal `fail` transition: the
  /// connection `phase` is unchanged (it stays `Open` / `Handshaking` / `Closing`) and
  /// no [`Event::ConnError`] is enqueued — unless the reset channel is full. It holds
  /// four required aborts that [`poll_transmit`](Self::poll_transmit) has not yet sent
  /// (a best-effort GOAWAY rejection gives up its place to one), and recording a fifth
  /// fails the connection with [`H3Error::ExcessiveLoad`] rather than drop the abort.
  ///
  /// Used for stream-scoped errors on a GENERAL (non-tunnel) request stream — a
  /// malformed message / validator violation / premature DATA (RFC 9114 §4.1.2) — and
  /// as the driver-requested per-stream cancel. A fatal on the CONNECT **tunnel** stream
  /// is connection-fatal instead (one tunnel = one connection), failing the whole
  /// connection rather than resetting here.
  ///
  /// A no-op if `id` is not a tracked request stream, if the peer reset it and it is
  /// parked until our `RESET_STREAM(H3_REQUEST_CANCELLED)` is sent (see
  /// [`handle_stream_reset`](Self::handle_stream_reset)), or if the connection is
  /// already `Failed` (a reset is moot then, and a stale `RESET_STREAM` must not follow
  /// the terminal `ConnError`). If `id` was the tunnel-slot pointer (`tunnel_id`) it is
  /// cleared.
  ///
  /// EXACTLY-ONCE (RFC 9114 §4.1.2 — at most one `RESET_STREAM` per stream): pending
  /// carrier-recorded resets are reconciled FIRST (their slots freed + DATA purged), so
  /// a stream a `Frames` carrier already condemned is gone from `streams` before the
  /// membership check below. As a second guard, an `id` already in the reset channel is
  /// left to that recorded abort — the FIRST code wins; this call does not record a
  /// second with a possibly-different `code`.
  #[allow(private_bounds)]
  pub fn reset_stream(&mut self, id: StreamId, code: u64)
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_qpack_decoder_error();
    if self.phase.is_failed() {
      return;
    }
    // Reconcile deferred resets before touching `streams`: a carrier reset for `id` has
    // its slot freed and DATA purged here while its original abort stays recorded in
    // `pending_resets`, where `reset_live_stream` finds it.
    self.reconcile_pending_resets();
    // A parked peer-reset cancellation (`CancelPending`) already owns this stream's
    // single abort.
    if self
      .streams
      .get(id)
      .is_some_and(StreamEntry::is_cancel_pending)
    {
      return;
    }
    self.reset_live_stream(id, code);
  }

  /// The part of [`reset_stream`](Self::reset_stream) after its store-backed guard:
  /// unless a reset for `id` is already recorded, frees `id`'s slot (clearing
  /// `tunnel_id` if it pointed at `id`) and records the abort. A no-op if `id` has no
  /// entry.
  ///
  /// The caller has checked that the connection is not `Failed`, reconciled deferred
  /// resets, and found that `id` is not a parked `CancelPending` cancellation.
  /// [`handle_stream_fin`](Self::handle_stream_fin) knows all three from its entrance
  /// and its one lookup, so its stream-scoped resets call this directly and search the
  /// store only to remove the entry.
  fn reset_live_stream(&mut self, id: StreamId, code: u64)
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    // A reset for `id` already recorded already owns this stream's single abort — do not
    // record a duplicate with a different code (first code wins).
    if self.pending_resets.contains(id) || self.has_push_abort_for(id) {
      return;
    }
    if let Some(removed) = self.remove_stream_defer_push_binding(id) {
      let peer_open = removed.peer_open;
      if !(removed.is_push && !Ro::IS_CLIENT) {
        self.qpack_cancel_inbound_stream(id);
      }
      if self.tunnel_id == Some(id) {
        self.tunnel_id = None;
      }
      if removed.is_push && Ro::IS_CLIENT {
        self.clear_push_stream_binding(id);
        // Inbound server-initiated push stream: receiver has no local send half,
        // so emit `STOP_SENDING` only while the peer's sending half is still open
        // (RFC 9000 §3.5) and absorb any late in-flight bytes until peer FIN/RESET.
        if peer_open {
          #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
          if let Some(push) = self
            .extras
            .as_deref_mut()
            .and_then(|ex| ex.push.as_deref_mut())
          {
            push.record_ignored_push_stream(id);
          }
          self.enqueue_stream_stop(id, code);
        }
      } else {
        // Request stream or server outbound push stream (for server push streams
        // `peer_open` is false, so only `RESET_STREAM` is emitted).
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        let server_push_id = if removed.is_push && !Ro::IS_CLIENT {
          self.push_ref().and_then(|p| p.push_id_of(id))
        } else {
          None
        };
        let purge = self.enqueue_stream_reset_with_purge(id, code, peer_open);
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        if removed.is_push {
          self.clear_push_stream_binding_with_preamble(id, purge.purged_unstarted_preamble);
          if let Some(pid) = server_push_id
            && let Some(push) = self
              .extras
              .as_deref_mut()
              .and_then(|ex| ex.push.as_deref_mut())
          {
            let _ = push.mark_cancelled(false, pid, false, false);
            push.queue_cancel_push(pid);
          }
        }
        #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
        let _ = purge;
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      return;
    }
    // Server outbound push stream whose FIN was already queued via `finish()`
    // (removed from `streams`) but not yet flushed to QUIC: purge its queued
    // bytes, release its push binding, emit `RESET_STREAM`, and send `CANCEL_PUSH`.
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if !Ro::IS_CLIENT
      && let Some(pid) = self.push_ref().and_then(|p| p.push_id_of(id))
    {
      let purge = self.enqueue_stream_reset_with_purge(id, code, false);
      self.clear_push_stream_binding_with_preamble(id, purge.purged_unstarted_preamble);
      if let Some(push) = self
        .extras
        .as_deref_mut()
        .and_then(|ex| ex.push.as_deref_mut())
      {
        let _ = push.mark_cancelled(false, pid, false, false);
        push.queue_cancel_push(pid);
      }
    }
  }

  /// Records a required `STOP_SENDING`-only abort for a client inbound push
  /// stream `id` (RFC 9000 §3.5: no local send half on a peer uni stream).
  fn enqueue_stream_stop(&mut self, id: StreamId, code: u64)
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    if self.phase.is_failed() {
      return;
    }
    if !self.pending_resets.record_stop_reconciled(id, code) {
      self.fail(H3Error::ExcessiveLoad);
    }
  }

  /// Withdraws an orphaned dependent server push stream whose sole queued
  /// `PUSH_PROMISE` was discarded before reaching QUIC.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn withdraw_orphaned_push_stream(&mut self, orphaned: crate::push::OrphanedPush)
  where
    TxBuf: AsMut<[u8]>,
  {
    let Some(bound_sid) = orphaned.bound_stream else {
      return;
    };
    if let Some(entry) = self.streams.remove(bound_sid)
      && entry.seeded
      && let Some(buf) = entry.fsm.into_buffer()
    {
      self.req_seed = Some(buf);
    }
    let ps = self.tx.purge_stream(bound_sid);
    if self.last_tx == LastTransmit::Ring && !self.tx.has_front() {
      self.last_tx = LastTransmit::None;
    }
    self.reconcile_purged_qpack_tokens(bound_sid, &ps);
    if let Some(push) = self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())
    {
      push.finish_orphaned_push_stream(orphaned.push_id);
      if !self.phase.is_failed() && !self.pending_resets.contains(bound_sid) {
        push.queue_abort(bound_sid, false);
      }
    }
  }

  /// Server: withdraws all wholly unstarted queued `PUSH_PROMISE` transmits
  /// (and any dependent push streams) when peer `GOAWAY` arrives (RFC 9114 §5.2).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn withdraw_unstarted_server_pushes(&mut self)
  where
    TxBuf: AsMut<[u8]>,
  {
    if Ro::IS_CLIENT {
      return;
    }
    let mut withdrawn = [None; queue::TX_N];
    let mut count = 0usize;
    self.tx.withdraw_unstarted_push_promises(|req_sid, token| {
      if let Some(slot) = withdrawn.get_mut(count) {
        *slot = Some((req_sid, token));
        count = count.saturating_add(1);
      }
    });
    if self.last_tx == LastTransmit::Ring && !self.tx.has_front() {
      self.last_tx = LastTransmit::None;
    }
    for (req_sid, token) in withdrawn.into_iter().take(count).flatten() {
      if token != 0
        && let Some(q) = self.qpack_mut()
      {
        q.encoder.rollback_section(req_sid, token);
      }
      let orphaned = self
        .extras
        .as_deref_mut()
        .and_then(|ex| ex.push.as_deref_mut())
        .and_then(|p| p.purge_queued_promise(req_sid));
      if let Some(orphaned) = orphaned {
        self.withdraw_orphaned_push_stream(orphaned);
      }
    }
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn withdraw_unstarted_server_pushes(&mut self) {}

  /// Purges queued transmits for `id` from `self.tx`, reconciling any
  /// already-completed or discarded outbound `PUSH_PROMISE` frames on `id` and
  /// withdrawing any dependent outbound push streams whose sole promise was
  /// discarded before reaching QUIC.
  fn purge_stream_tx_summary(&mut self, id: StreamId) -> queue::PurgeSummary
  where
    TxBuf: AsMut<[u8]>,
  {
    let summary = self.tx.purge_stream(id);
    if self.last_tx == LastTransmit::Ring && !self.tx.has_front() {
      self.last_tx = LastTransmit::None;
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    self.reconcile_purged_qpack_tokens(id, &summary);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if !Ro::IS_CLIENT {
      for _ in 0..summary.completed_promises {
        self.ack_queued_push_promise(id);
      }
      for _ in 0..summary.purged_promises {
        let orphaned = self
          .extras
          .as_deref_mut()
          .and_then(|ex| ex.push.as_deref_mut())
          .and_then(|p| p.purge_queued_promise(id));
        if let Some(orphaned) = orphaned {
          self.withdraw_orphaned_push_stream(orphaned);
        }
      }
    }
    summary
  }

  fn purge_stream_tx(&mut self, id: StreamId) -> bool
  where
    TxBuf: AsMut<[u8]>,
  {
    self.purge_stream_tx_summary(id).purged_uncompleted
  }

  fn enqueue_stream_reset_with_purge(
    &mut self,
    id: StreamId,
    code: u64,
    stop: bool,
  ) -> queue::PurgeSummary
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    if self.phase.is_failed() {
      return queue::PurgeSummary::default();
    }
    // Purge the stream's queued DATA/FIN so `poll` never yields stale same-stream bytes;
    // decoupled from the abort, which emits from the channel below.
    let summary = self.purge_stream_tx_summary(id);
    self.purge_datagrams(id);
    if !self.pending_resets.record_reconciled(id, code, stop) {
      self.fail(H3Error::ExcessiveLoad);
    }
    summary
  }

  /// Records `id`'s abort into the dedicated reset channel (`RESET_STREAM`, and
  /// `STOP_SENDING` too when `stop` is true, e.g. capacity cancellation per RFC 9114
  /// §4.1.1) and purges the stream's already-queued ordinary transmits
  /// ([`Existing(id)`](StreamKind::Existing) DATA/FIN, freeing held bodies) from the
  /// byte [`TxRing`], so no stale same-stream transmit is ever yielded once the stream
  /// is reset (RFC 9114 §4.1.2). The abort itself is emitted LATER, directly from the
  /// channel by [`poll_transmit`](Self::poll_transmit) — never from the byte ring — so
  /// it can never be ring-slot-gated, dropped, or stranded behind a held front
  /// transmit. The purge is therefore DECOUPLED from the abort: it only drops stale
  /// DATA and neither gates nor is gated by emission.
  ///
  /// Requires NO existing [`StreamStore`] entry — the capacity backstop's at-capacity
  /// stream was never inserted, yet must still be aborted on the wire; its purge drops
  /// any bound `OpenRequest` suffix (or no-ops if none was queued). Callers do their
  /// own slot bookkeeping first, so the recorded entry is marked already-reconciled.
  /// A no-op when already `Failed` (a reset is moot — a stale
  /// `RESET_STREAM` must not follow the terminal `ConnError`). Recording is deduped by
  /// id (FIRST code wins); a full channel is pathological (`RESET_CAP` distinct
  /// undrained resets), so the connection fails closed ([`H3Error::ExcessiveLoad`])
  /// rather than silently dropping the abort.
  fn enqueue_stream_reset(&mut self, id: StreamId, code: u64, stop: bool)
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    let _ = self.enqueue_stream_reset_with_purge(id, code, stop);
  }

  /// Reconciles any NOT-YET-RECONCILED entries in the dedicated reset channel against
  /// `streams` and the transmit ring, ONE-SHOT per reset, WITHOUT emitting (or removing)
  /// any abort. For each unreconciled deferred carrier reset it frees the
  /// [`StreamStore`] slot (clearing the tunnel-slot pointer `tunnel_id` if it matched),
  /// purges the stream's already-queued DATA/FIN from the ring, and clears a pending
  /// `STOP_SENDING` when the peer's sending half had already ended
  /// (`peer_closed || peer_fin_pending`). None of these steps can fail the connection
  /// (with no `EventBuf` bound, `fail` is out of reach), so an entrance's own `Failed`
  /// check still holds after reconciling.
  ///
  /// Run at the head of every `&mut self` entry that can observe the effect — the inbound
  /// entrances ([`handle_stream`](Self::handle_stream),
  /// [`handle_stream_fin`](Self::handle_stream_fin),
  /// [`handle_stream_reset`](Self::handle_stream_reset)), [`reset_stream`](Self::reset_stream),
  /// [`provide_stream`](Self::provide_stream), the send guards and
  /// [`poll_transmit`](Self::poll_transmit) — so a stream the lending [`Frames`] carrier
  /// condemned (it holds only disjoint per-entry borrows, not `streams` / `tx`, so it
  /// could only record the abort) reads as GONE before the driver looks. A deferred reset
  /// is therefore reconciled at whichever entrance comes first, whatever stream that
  /// entrance is about; that changes only when its slot is freed and its queue purged,
  /// never which signals are emitted or with what codes.
  fn reconcile_pending_resets(&mut self)
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    // Snapshot and mark unreconciled ids first so the per-id `&mut self` store / ring
    // calls below do not hold a borrow of `pending_resets`. At most `RESET_CAP` ids; the
    // aborts stay recorded for `poll_transmit` to emit.
    for id in self
      .pending_resets
      .take_unreconciled_ids()
      .into_iter()
      .flatten()
    {
      self.finish_reconcile_reset(id);
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    {
      self.reconcile_deferred_qpack_retires();
      while let Some(sid) = self
        .extras
        .as_deref_mut()
        .and_then(|ex| ex.push.as_deref_mut())
        .and_then(crate::push::PushTracker::pop_deferred_remove_stream)
      {
        let _ = self.remove_stream(sid);
        self.qpack_cancel_inbound_stream(sid);
      }
    }
  }

  /// Removes the client push streams a `Frames` carrier retired because their peer
  /// had already ended them when a stream-scoped error was found.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn reconcile_deferred_qpack_retires(&mut self) {
    let mut retired = std::vec::Vec::new();
    if let Some(q) = self.qpack_mut()
      && !q.decoder.deferred_retire.is_empty()
    {
      core::mem::swap(&mut retired, &mut q.decoder.deferred_retire);
    }
    for (id, _is_push) in retired {
      let _ = self.remove_stream(id);
    }
  }

  /// Completes slot removal, DATA purge, and `STOP_SENDING` bookkeeping for an already
  /// marked-reconciled deferred reset `id`.
  fn finish_reconcile_reset(&mut self, id: StreamId)
  where
    TxBuf: AsMut<[u8]>,
  {
    let removed = self.remove_stream(id);
    if removed.is_some() && self.tunnel_id == Some(id) {
      self.tunnel_id = None;
    }
    let _ = self.purge_stream_tx(id);
    self.purge_datagrams(id);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if Ro::IS_CLIENT
      && matches!(removed, Some(ref r) if r.is_push && r.peer_open)
      && let Some(push) = self
        .extras
        .as_deref_mut()
        .and_then(|ex| ex.push.as_deref_mut())
    {
      push.record_ignored_push_stream(id);
    }
    if matches!(removed, Some(r) if !r.peer_open) {
      self.pending_resets.clear_stop(id);
    }
  }

  /// Routes an eager request-stream error by SCOPE (derived from the connection's
  /// [`Mode`] marker `Mo::IS_TUNNEL`) — the `&mut self` twin of the lending carrier's
  /// [`RequestFrames::fail_or_reset`], shared by the request-stream FIN branches of
  /// [`handle_stream_fin`](Self::handle_stream_fin):
  ///
  /// - a CONNECT **tunnel** connection: connection-fatal via [`fail`](Self::fail)
  ///   (one tunnel = one connection);
  /// - a **general** connection: a stream-scoped reset with the error's
  ///   [`code`](H3Error::code) (free the slot + enqueue `RESET_STREAM`, RFC 9114
  ///   §4.1.2), leaving the connection live. It goes through
  ///   [`reset_live_stream`](Self::reset_live_stream): the FIN branch's own lookup
  ///   already found `id` live and not `CancelPending`, so
  ///   [`reset_stream`](Self::reset_stream)'s guard lookup is not repeated.
  fn fail_or_reset_stream(&mut self, id: StreamId, error: H3Error)
  where
    EventBuf: AsMut<[Option<Event>]>,
    TxBuf: AsMut<[u8]>,
  {
    if Mo::IS_TUNNEL || is_connection_error(error) {
      self.fail(error);
    } else {
      self.reset_live_stream(id, error.code());
    }
  }

  /// Withdraws any unpolled [`StreamKind::OpenRequest`] once shutdown has begun (peer
  /// GOAWAY or local [`goaway`](Self::goaway)); an already-polled zero-progress head is
  /// deferred until [`poll_transmit`](Self::poll_transmit) so a driver that already
  /// allocated the stream can still register it via `provide_stream` first.
  fn withdraw_unstarted_open_requests(&mut self)
  where
    TxBuf: AsMut<[u8]>,
  {
    if Ro::IS_CLIENT && self.tx.withdraw_open_requests() > 0 {
      self.request_sent = false;
      self.tunnel_request_datagrams = false;
      self.tunnel_request_unknown_protocol = false;
    }
  }

  /// The control-and-SETTINGS transmit plus the two idle QPACK uni streams.
  /// Shared by [`start`](Self::start) on both roles.
  ///
  /// All-or-nothing: the three setup transmits go in together or not at all. The
  /// ring is preflighted for three free slots BEFORE the first enqueue, so a ring
  /// without room returns [`Error::WouldBlock`] having enqueued NOTHING. This is
  /// what keeps the `Created → Handshaking` transition transactional — without it,
  /// enqueueing 1–2 transmits and then hitting a full ring would leave the phase
  /// `Created`, and a retry would emit a SECOND (partial) setup sequence, opening
  /// duplicate critical streams the peer rejects with `H3_STREAM_CREATION_ERROR`.
  /// The three enqueues below therefore cannot individually fail on a full ring.
  fn enqueue_setup(&mut self) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
  {
    const SETUP_TRANSMITS: usize = 3;
    if !self.tx.has_capacity_mut(SETUP_TRANSMITS) {
      return Err(Error::WouldBlock);
    }
    let settings = self.settings_local;
    // Control stream: type byte 0x00, then a SETTINGS frame.
    self
      .tx
      .enqueue(StreamKind::OpenUni(StreamRole::ControlOut), false, |out| {
        write_control_settings(out, &settings)
      })
      .map_err(map_tx)?;
    // QPACK encoder stream: just the type byte (then idle).
    self
      .tx
      .enqueue(StreamKind::OpenUni(StreamRole::QpackEncOut), false, |out| {
        write_type_byte(out, STREAM_TYPE_QPACK_ENC)
      })
      .map_err(map_tx)?;
    // QPACK decoder stream: just the type byte (then idle).
    self
      .tx
      .enqueue(StreamKind::OpenUni(StreamRole::QpackDecOut), false, |out| {
        write_type_byte(out, STREAM_TYPE_QPACK_DEC)
      })
      .map_err(map_tx)?;
    for role in [
      StreamRole::ControlOut,
      StreamRole::QpackEncOut,
      StreamRole::QpackDecOut,
    ] {
      if let Some(id) = self.roles.get(role.index()).copied().flatten() {
        self.tx.bind_open_uni(role, id);
      }
    }
    Ok(())
  }

  /// Feeds the peer's control-stream bytes through the continuous frame parser
  /// (RFC 9114 §6.2.1 / §7.2). The first frame must be SETTINGS; afterwards the
  /// placement policy is role-aware (see [`ControlState`]): DATA / HEADERS /
  /// PUSH_PROMISE / an HTTP/2-reserved type / a second SETTINGS are protocol
  /// violations, CANCEL_PUSH is [`H3Error::IdError`], a client rejects MAX_PUSH_ID
  /// (a server skips it), GOAWAY is parsed and checked, and GREASE / unknown frames
  /// are skipped. When the first SETTINGS frame completes its payload is decoded and
  /// stored; the client then observes [`peer_settings`](Self::peer_settings)
  /// becoming `Some` and calls [`open_with`](Self::open_with) to send its CONNECT
  /// request.
  ///
  /// A GOAWAY that sets or lowers the peer's identifier owes the driver an
  /// [`Event::GoAway`] (`goaway_event_due`), kept outside the event queue so it
  /// neither takes nor waits on a queue slot, and so several GOAWAYs before a poll
  /// make one event carrying the lowest identifier.
  ///
  /// On a client it also withdraws a CONNECT request that was queued but never handed
  /// to the driver (its `OpenRequest` transmit not yet polled). RFC 9114 §5.2:
  /// "Endpoints MUST NOT initiate new requests or promise new pushes on the connection
  /// after receipt of a GOAWAY frame from the peer." Polling that transmit now would
  /// tell the driver to open the request stream after receipt, so it is dropped and
  /// [`open_with`](Self::open_with) refuses from then on. A request the driver already
  /// holds, even partly written, was initiated before receipt and finishes.
  fn handle_control(&mut self, bytes: &[u8]) -> Result<(), H3Error>
  where
    CtrlBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
    TxBuf: AsMut<[u8]>,
  {
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let fed = {
      let Self {
        ctrl,
        events,
        streams,
        req_seed,
        tunnel_id,
        tx,
        last_tx,
        pending_resets,
        extras,
        ..
      } = self;
      ctrl.feed(Ro::IS_CLIENT, bytes, &mut |action| match action {
        CtrlAction::CheckPushPriority(push_id) => {
          // RFC 9218 §7.2: push PRIORITY_UPDATE MUST reference a Push ID that
          // the server has actually transmitted in a PUSH_PROMISE (or holds as
          // an unconsumed polled front transmit), and never succeeds in Tunnel mode.
          let prov_stream = if *last_tx == LastTransmit::Ring {
            tx.provisional_front_push_promise_stream()
          } else {
            None
          };
          let ok = !Mo::IS_TUNNEL
            && extras
              .as_deref()
              .and_then(HeapExtras::push_ref)
              .is_some_and(|p| {
                p.was_promised_on_wire(push_id)
                  || prov_stream.and_then(|s| p.provisional_push_id_for_promise_stream(s))
                    == Some(push_id)
              });
          if !ok {
            return Err(H3Error::IdError);
          }
          Ok(())
        }
        CtrlAction::PriorityUpdate(update) => {
          if let PriorityTarget::Request(sid) = update.target()
            && let Some(entry) = streams.get_mut(sid)
          {
            entry.priority = Some(update.priority());
          }
          events.push_priority_update(update);
          Ok(())
        }
        CtrlAction::MaxPushId(max_push_id) => {
          // Record in PushTracker only if the server has already allocated it;
          // `ctrl.peer_max_push_id` already tracks the peer limit inline so a
          // server that never pushes allocates zero push state.
          if !Mo::IS_TUNNEL
            && let Some(tracker) = extras.as_deref_mut().and_then(|ex| ex.push.as_deref_mut())
          {
            let _ = tracker.accept_peer_max_push_id(max_push_id)?;
          }
          Ok(())
        }
        CtrlAction::CancelPush { push_id, peer_max } => {
          if Mo::IS_TUNNEL {
            return Err(H3Error::IdError);
          }
          let prov_max = *last_tx == LastTransmit::Ring && tx.provisional_front_max_push_id();
          let active_max = if Ro::IS_CLIENT {
            extras
              .as_deref()
              .and_then(HeapExtras::push_ref)
              .and_then(|p| p.provisional_local_max_push_id(prov_max))
          } else {
            peer_max
          };
          if !active_max.is_some_and(|max| push_id <= max) {
            return Err(H3Error::IdError);
          }
          // On a server with no allocated PushTracker, no promise has ever been
          // sent -> reject unpromised CANCEL_PUSH without allocating.
          let Some(ex) = extras.as_deref_mut() else {
            return Err(H3Error::IdError);
          };
          let HeapExtras { push, qpack, .. } = ex;
          let Some(tracker) = push.as_deref_mut() else {
            return Err(H3Error::IdError);
          };
          let prov_promised = if !Ro::IS_CLIENT && *last_tx == LastTransmit::Ring {
            tx.provisional_front_push_promise_stream()
              .and_then(|sid| tracker.provisional_push_id_for_promise_stream(sid))
          } else {
            None
          };
          // RFC 9114 §7.2.3: a server MUST reject CANCEL_PUSH for a push ID not
          // yet transmitted in a PUSH_PROMISE with H3_ID_ERROR; a client
          // tolerates reordered CANCEL_PUSH arriving ahead of PUSH_PROMISE.
          let outcome = tracker.mark_cancelled_with_provisional(
            Ro::IS_CLIENT,
            push_id,
            !Ro::IS_CLIENT,
            false,
            active_max,
            prov_promised,
          )?;
          if let Some(bound_id) = outcome.bound_stream {
            if let Some(entry) = streams.remove(bound_id) {
              if entry.seeded
                && let Some(buf) = entry.fsm.into_buffer()
              {
                *req_seed = Some(buf);
              }
              if *tunnel_id == Some(bound_id) {
                *tunnel_id = None;
              }
            }
            if Ro::IS_CLIENT {
              if let Some(q) = qpack.as_deref_mut() {
                q.decoder.on_stream_cancelled(bound_id)?;
              }
              tracker.record_ignored_push_stream(bound_id);
            } else {
              let ps = tx.purge_stream(bound_id);
              if *last_tx == LastTransmit::Ring && !tx.has_front() {
                *last_tx = LastTransmit::None;
              }
              if let Some(q) = qpack.as_deref_mut() {
                if ps.completed_qpack_token != 0 {
                  q.encoder
                    .mark_section_transmitted(bound_id, ps.completed_qpack_token);
                }
                let q_count = usize::from(ps.purged_qpack_count);
                for &tok in ps.purged_qpack_tokens.get(..q_count).unwrap_or(&[]) {
                  q.encoder.rollback_section(bound_id, tok);
                }
                let prov = if *last_tx == LastTransmit::Ring {
                  tx.provisional_front_qpack_section()
                } else {
                  None
                };
                q.encoder.flush_deferred_decoder_instrs(prov, |cid| {
                  if let Some(entry) = streams.get_mut(cid) {
                    entry.qpack_peer_cancelled = true;
                  }
                })?;
              }
            }
            if !pending_resets.contains(bound_id) {
              tracker.queue_abort(bound_id, Ro::IS_CLIENT);
            }
          }
          if outcome.newly_cancelled {
            tracker.push_cancel_event(push_id);
          }
          Ok(())
        }
      })?
    };
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    let fed = {
      let Self {
        ctrl,
        events,
        streams,
        ..
      } = self;
      ctrl.feed(Ro::IS_CLIENT, bytes, &mut |action| match action {
        CtrlAction::CheckPushPriority(push_id) => {
          let _ = push_id;
          Err(H3Error::IdError)
        }
        CtrlAction::PriorityUpdate(update) => {
          if let PriorityTarget::Request(sid) = update.target()
            && let Some(entry) = streams.get_mut(sid)
          {
            entry.priority = Some(update.priority());
          }
          events.push_priority_update(update);
          Ok(())
        }
        CtrlAction::MaxPushId(max_push_id) => {
          let _ = max_push_id;
          Ok(())
        }
        CtrlAction::CancelPush { push_id, peer_max } => {
          let _ = (push_id, peer_max);
          Err(H3Error::IdError)
        }
      })?
    };
    if let Some(settings) = fed.settings {
      self.settings_peer = Some(settings);
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      if let Some(q) = self.qpack_mut() {
        q.configure_peer(
          settings.qpack_max_table_capacity(),
          settings.qpack_blocked_streams(),
        );
      }
    }
    if let Some(info) = fed.origin {
      let complete =
        self.origin_event_due.is_none_or(|prev| prev.is_complete()) && info.is_complete();
      self.origin_event_due = Some(OriginInfo::with_complete(
        u16::try_from(info.count()).unwrap_or(u16::MAX),
        u16::try_from(info.encoded_len()).unwrap_or(u16::MAX),
        complete,
      ));
    }
    if fed.max_push_id.is_some() && !Mo::IS_TUNNEL {
      self.max_push_id_event_due = true;
    }
    if fed.goaway.is_some() {
      self.goaway_event_due = true;
      self.withdraw_unstarted_open_requests();
      self.withdraw_unstarted_server_pushes();
    }
    Ok(())
  }

  /// Drives the inbound request stream FSM with `bytes`, returning a lending
  /// frame iterator. The client tunnel is established (phase `Handshaking → Open`,
  /// with [`Event::Established`] enqueued) when the iterator actually yields its
  /// first response HEADERS — not on entry — so a split or partial response cannot
  /// flip it a round early; see [`RequestFrames::establish_on_response`]. A lazy
  /// fatal error surfaced while draining the iterator routes through
  /// [`Phase::fail_into`] (see [`Frames::next`]). `observed` is the entry's `observed`
  /// marker, read by the caller's routing lookup so this path does not search again.
  #[inline]
  fn handle_request<'a>(
    &'a mut self,
    id: StreamId,
    bytes: &'a [u8],
    scratch: &'a mut [u8],
    observed: bool,
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))] replay: ReplayArgs,
  ) -> Result<Frames<'a, 'req, 'event, ReqBuf, EventBuf>, H3Error>
  where
    ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    let is_client = Ro::IS_CLIENT;
    let flags = RequestFrameFlags {
      establish_on_response: is_client,
      needs_request: !is_client && !observed,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      replay,
    };
    Ok(Frames {
      inner: self.build_request_frames(id, bytes, scratch, flags),
    })
  }

  /// Builds the [`RequestFrames`] carrier for the tunnel stream `id`, shared by the
  /// live drain ([`handle_request`](Self::handle_request)) and the abandoned
  /// validation-only drain ([`drain_request_abandoned`](Self::drain_request_abandoned)).
  /// Returns `None` if `id` has no [`StreamEntry`] (the caller then hands the driver
  /// an empty [`Frames`]).
  #[inline]
  fn build_request_frames<'a>(
    &'a mut self,
    id: StreamId,
    bytes: &'a [u8],
    scratch: &'a mut [u8],
    flags: RequestFrameFlags,
  ) -> Option<RequestFrames<'a, 'req, 'event, ReqBuf, EventBuf>>
  where
    ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    let is_client = Ro::IS_CLIENT;
    let RequestFrameFlags {
      establish_on_response,
      needs_request,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        replay: ReplayArgs {
        use_replay,
        replay_prefix,
      },
    } = flags;
    // Destructure `self` into disjoint field borrows: the per-stream FSM + markers come
    // from the looked-up entry in `streams` (one field), the rest are distinct
    // connection-shared fields, so all the carrier's borrows are disjoint.
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let provisional_max_push_id =
      self.last_tx == LastTransmit::Ring && self.tx.provisional_front_max_push_id();
    let Self {
      streams,
      phase,
      events,
      close_pending,
      conn_error,
      pending_resets,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      local_goaway,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      extras,
      ..
    } = self;
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let (dgram_tx, push, qpack) = match extras.as_deref_mut() {
      Some(ex) => (
        Some(&mut ex.dgram_tx),
        ex.push.as_deref_mut(),
        ex.qpack.as_deref_mut(),
      ),
      None => (None, None, None),
    };
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let local_goaway = *local_goaway;
    let entry = streams.get_mut(id)?;
    let first_headers_seen = entry.fsm.as_ref()?.headers_seen();
    let is_tunnel = Mo::IS_TUNNEL;
    let is_push = entry.is_push;
    let request_abandoned = &mut entry.abandoned;
    let tunnel_established = &mut entry.established;
    let final_response_seen = &mut entry.final_response_seen;
    let is_connect = &mut entry.is_connect;
    let req_method_head = &mut entry.req_method_head;
    let connect_open = &mut entry.connect_open;
    let recv_body = &mut entry.recv_body;
    let datagrams = &mut entry.datagrams;
    let observed = &mut entry.observed;
    let on_first_request = needs_request.then_some(observed);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let peer_closed = &mut entry.peer_closed;
    let fsm = entry.fsm.as_mut()?;
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let (qpack_dec, qpack_decoded, items) = match qpack {
      Some(q) => {
        let qpack::DynamicQpack {
          decoder,
          decoded,
          replay_buf,
          ..
        } = q;
        let items = if use_replay {
          fsm.handle_chained(replay_buf.as_slice(), bytes, scratch)
        } else {
          fsm.handle(bytes, scratch)
        };
        (Some(decoder), Some(decoded), items)
      }
      None => (None, None, fsm.handle(bytes, scratch)),
    };
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    let items = fsm.handle(bytes, scratch);
    Some(RequestFrames {
      drain_on_drop: RequestFrames::<ReqBuf, EventBuf>::drain_for_errors,
      items,
      id,
      phase,
      events,
      close_pending,
      conn_error,
      pending_resets,
      request_abandoned,
      is_client,
      establish_on_response,
      is_tunnel,
      on_first_request,
      tunnel_established,
      final_response_seen,
      is_connect,
      req_method_head,
      connect_open,
      recv_body,
      datagrams,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      dgram_tx,
      is_push,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      local_goaway,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      push,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      provisional_max_push_id,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      qpack_dec,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      qpack_decoded,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      peer_closed,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      replay_prefix,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      blocked_now: false,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      retired_now: false,
      first_headers_seen,
    })
  }

  /// Drives later request-stream `bytes` through the VALIDATION-ONLY path on an
  /// already-abandoned (dropped-unobserved) request stream, surfacing nothing.
  fn drain_request_abandoned(
    &mut self,
    id: StreamId,
    bytes: &[u8],
    scratch: &mut [u8],
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))] replay: ReplayArgs,
  ) where
    ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    let flags = RequestFrameFlags {
      establish_on_response: false,
      needs_request: false,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      replay,
    };
    if let Some(mut rf) = self.build_request_frames(id, bytes, scratch, flags) {
      rf.drain_for_errors();
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if replay.use_replay
      && let Some(q) = self.qpack_mut()
    {
      q.replay_buf.clear();
      if q.replay_buf.capacity() > 4096 {
        q.replay_buf.shrink_to(4096);
      }
    }
  }

  fn handle_qpack(&mut self, role: StreamRole, bytes: &[u8]) -> Result<(), H3Error> {
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let provisional_section = if self.last_tx == LastTransmit::Ring {
      self.tx.provisional_front_qpack_section()
    } else {
      None
    };
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    {
      let Self {
        streams, extras, ..
      } = self;
      if let Some(q) = extras.as_deref_mut().and_then(HeapExtras::qpack_mut) {
        return match role {
          StreamRole::QpackEncIn => {
            let mut unblocked = std::vec::Vec::new();
            q.decoder
              .feed_encoder_stream(bytes, |id| unblocked.push(id))?;
            for id in unblocked {
              q.decoder.push_unblocked(id);
            }
            Ok(())
          }
          StreamRole::QpackDecIn => {
            q.encoder
              .feed_decoder_stream_with_provisional(bytes, provisional_section, |cid| {
                if let Some(entry) = streams.get_mut(cid) {
                  entry.qpack_peer_cancelled = true;
                }
              })
          }
          StreamRole::QpackEncOut => {
            if bytes.is_empty() {
              Ok(())
            } else {
              Err(H3Error::QpackEncoderStreamError)
            }
          }
          _ => {
            if bytes.is_empty() {
              Ok(())
            } else {
              Err(H3Error::QpackDecoderStreamError)
            }
          }
        };
      }
    }
    match role {
      StreamRole::QpackEncIn | StreamRole::QpackEncOut => {
        // Set Dynamic Table Capacity(0) == the single byte 0x20 is the only legal
        // static-mode instruction; accept (skip) it, reject everything else.
        if bytes.iter().all(|&b| b == 0x20) {
          Ok(())
        } else {
          Err(H3Error::QpackEncoderStreamError)
        }
      }
      StreamRole::QpackDecIn => self.qpack_dec.feed(bytes),
      _ => {
        if bytes.is_empty() {
          Ok(())
        } else {
          Err(H3Error::QpackDecoderStreamError)
        }
      }
    }
  }

  /// Advances an inbound uni stream's leading type varint (and, for an enabled
  /// client push stream `0x01`, its trailing Push ID varint) across arbitrary
  /// chunk boundaries, buffering partial varints in its `uni` slot.
  fn advance_uni_header(&mut self, id: StreamId, bytes: &[u8]) -> Result<UniAdvance, H3Error>
  where
    UniBuf: AsMut<[UniSlot]>,
  {
    let slot_idx = self.uni_slot(id)?;
    let mut consumed = 0usize;
    loop {
      let (is_push_id, buf, len) = self.pending_buf(slot_idx)?;
      match varint::decode(buf.get(..len).unwrap_or(&[])) {
        Ok((_, val)) => {
          if is_push_id {
            return Ok(UniAdvance::PushOpened {
              push_id: val,
              offset: consumed,
            });
          }
          if val == STREAM_TYPE_PUSH {
            // RFC 9114 §6.2.2: only servers can open push streams; a server
            // receiving a client-initiated push stream MUST fail with
            // H3_STREAM_CREATION_ERROR. A client that has not enabled push
            // fails with H3_ID_ERROR.
            if !Ro::IS_CLIENT {
              return Err(H3Error::StreamCreation);
            }
            if !self.client_push_enabled() {
              return Err(H3Error::IdError);
            }
            if let Some(slot) = self.uni.as_mut().get_mut(slot_idx) {
              slot.entry = Some(UniEntry {
                id,
                state: UniState::PushIdPending {
                  buf: [0u8; 8],
                  len: 0,
                },
              });
            }
            continue;
          }
          let role = self.classify_pending(slot_idx, id, val)?;
          return Ok(UniAdvance::Classified {
            role,
            offset: consumed,
          });
        }
        Err(varint::VarintError::Truncated(_)) => {}
        Err(_) => return Err(H3Error::FrameError),
      }
      let Some(&b) = bytes.get(consumed) else {
        // Ran out of input mid-varint; keep the partial for the next call.
        return Ok(UniAdvance::More);
      };
      consumed = consumed.saturating_add(1);
      self.push_pending_byte(slot_idx, b)?;
    }
  }

  /// Registers a freshly opened inbound server-initiated push stream (`0x01`)
  /// for `push_id` on a client `General` connection.
  ///
  /// Frees `id`'s `uni` tracking slot immediately once its header is parsed so
  /// push streams never occupy the 16-slot unknown/critical `uni` table.
  /// Returns `Ok(true)` when a live push stream entry was inserted (caller
  /// should drive remaining bytes via `handle_request`), `Ok(false)` when the
  /// push was already cancelled / post-GOAWAY / over the 64-stream cap (late
  /// bytes absorbed via `ignored_push_streams` and
  /// `STOP_SENDING(H3_REQUEST_CANCELLED)` recorded), or `Err(H3Error)` on a
  /// connection-fatal violation (`H3_ID_ERROR`).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  fn open_inbound_push_stream(&mut self, id: StreamId, push_id: u64) -> Result<bool, H3Error>
  where
    EventBuf: AsMut<[Option<Event>]>,
    UniBuf: AsMut<[UniSlot]>,
  {
    let _ = self.take_uni_state(id);
    let prov_max = self.last_tx == LastTransmit::Ring && self.tx.provisional_front_max_push_id();
    let Some(max_push_id) = self
      .push_ref()
      .and_then(|p| p.provisional_local_max_push_id(prov_max))
    else {
      return Err(H3Error::IdError);
    };
    if push_id > max_push_id {
      return Err(H3Error::IdError);
    }
    let Some(alloc_buf) = self.extras.as_deref().and_then(|ex| ex.push_buf_factory) else {
      return Err(H3Error::IdError);
    };
    // RFC 9114 §6.2.2 + §5.2: record and check push-stream ID uniqueness BEFORE
    // applying post-GOAWAY rejection so two post-GOAWAY streams with the same
    // Push ID still fail with H3_ID_ERROR, without advancing client_goaway_bound.
    let accepted = !self
      .local_goaway
      .get()
      .is_some_and(|limit| push_id >= limit);
    let at_open_cap = self
      .push_ref()
      .is_some_and(|p| p.active_push_stream_count() >= crate::push::MAX_TRACKED_PUSHES);
    let outcome = self.push_mut().record_client_push_stream_with_limit(
      push_id,
      id,
      accepted && !at_open_cap,
      max_push_id,
    )?;
    if outcome == crate::push::PushStreamOutcome::AlreadyCancelled {
      self.push_mut().record_ignored_push_stream(id);
      self.queue_push_abort(id, true);
      if let Some(q) = self.qpack_mut() {
        q.decoder.on_stream_cancelled(id)?;
      }
      return Ok(false);
    }
    let method_head = self.push_ref().is_some_and(|p| p.is_push_head(push_id));
    let buf = alloc_buf();
    let entry = StreamEntry::new_push(Stream::with_buffer(buf), true, false, method_head);
    if self.streams.insert(id, entry).is_err() {
      self.clear_push_stream_binding(id);
      self.push_mut().record_ignored_push_stream(id);
      self.queue_push_abort(id, true);
      if let Some(q) = self.qpack_mut() {
        q.decoder.on_stream_cancelled(id)?;
      }
      return Ok(false);
    }
    self.push_mut().push_stream_event(id, push_id);
    Ok(true)
  }

  #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
  fn open_inbound_push_stream(&mut self, _id: StreamId, _push_id: u64) -> Result<bool, H3Error>
  where
    EventBuf: AsMut<[Option<Event>]>,
    UniBuf: AsMut<[UniSlot]>,
  {
    Err(H3Error::IdError)
  }

  /// The index of `id`'s slot in the `uni` table, reserving a free slot as a
  /// fresh [`UniState::Pending`] on first sight. A full table when a NEW id must
  /// be reserved is [`H3Error::ExcessiveLoad`] (consistent with the
  /// classified-overflow behavior), so a flood of partial / GREASE streams cannot
  /// hide a later critical stream.
  fn uni_slot(&mut self, id: StreamId) -> Result<usize, H3Error>
  where
    UniBuf: AsMut<[UniSlot]>,
  {
    let slots = self.uni.as_mut();
    if let Some(i) = slots
      .iter()
      .position(|s| matches!(s.entry, Some(e) if e.id == id))
    {
      return Ok(i);
    }
    let i = slots
      .iter()
      .position(|s| s.entry.is_none())
      .ok_or(H3Error::ExcessiveLoad)?;
    if let Some(slot) = slots.get_mut(i) {
      slot.entry = Some(UniEntry {
        id,
        state: UniState::Pending {
          buf: [0u8; 8],
          len: 0,
        },
      });
    }
    Ok(i)
  }

  /// The partial varint bytes buffered in slot `slot_idx` (`is_push_id == false`
  /// for `Pending`, `true` for `PushIdPending`). Reaching a classified (or empty)
  /// slot here is an internal inconsistency surfaced as `H3_STREAM_CREATION_ERROR`.
  fn pending_buf(&mut self, slot_idx: usize) -> Result<(bool, [u8; 8], usize), H3Error>
  where
    UniBuf: AsMut<[UniSlot]>,
  {
    match self
      .uni
      .as_mut()
      .get_mut(slot_idx)
      .and_then(|s| s.entry.as_ref())
    {
      Some(UniEntry {
        state: UniState::Pending { buf, len },
        ..
      }) => Ok((false, *buf, *len)),
      Some(UniEntry {
        state: UniState::PushIdPending { buf, len },
        ..
      }) => Ok((true, *buf, *len)),
      _ => Err(H3Error::StreamCreation),
    }
  }

  /// Appends one byte to the partial varint buffer in slot `slot_idx` (`Pending`
  /// or `PushIdPending`). A varint exceeding 8 bytes is malformed (`FrameError`).
  fn push_pending_byte(&mut self, slot_idx: usize, b: u8) -> Result<(), H3Error>
  where
    UniBuf: AsMut<[UniSlot]>,
  {
    match self
      .uni
      .as_mut()
      .get_mut(slot_idx)
      .and_then(|s| s.entry.as_mut())
    {
      Some(UniEntry {
        state: UniState::Pending { buf, len } | UniState::PushIdPending { buf, len },
        ..
      }) => {
        let dst = buf.get_mut(*len).ok_or(H3Error::FrameError)?;
        *dst = b;
        *len = len.saturating_add(1);
        Ok(())
      }
      _ => Err(H3Error::StreamCreation),
    }
  }

  /// Transitions slot `slot_idx` from [`UniState::Pending`] to
  /// [`UniState::Classified`], returning the role.
  ///
  /// A second control/QPACK stream of a kind already classified under a
  /// *different* id is `H3_STREAM_CREATION_ERROR` (RFC 9114 §6.2.1 / RFC 9204
  /// §4.2). The slot was already reserved while pending, so no capacity check is
  /// needed here.
  fn classify_pending(&mut self, slot_idx: usize, id: StreamId, ty: u64) -> Result<UniRole, H3Error>
  where
    UniBuf: AsMut<[UniSlot]>,
  {
    let role = classify_stream_type(ty)?;
    // Check explicit `roles` ownership first so a peer stream automatically classified
    // under a critical role already registered via `provide_stream` fails with
    // `H3_STREAM_CREATION_ERROR` (RFC 9114 §6.2.1 / RFC 9204 §4.2).
    if let Some(stream_role) = role.stream_role()
      && let Some(Some(existing)) = self.roles.get(stream_role.index())
      && *existing != id
    {
      return Err(H3Error::StreamCreation);
    }
    let slots = self.uni.as_mut();
    // A duplicate critical stream (same role, classified under a different id) is
    // a creation error. Pending slots carry no role yet, so they never match.
    if role != UniRole::Ignored
      && slots
        .iter()
        .filter_map(|s| s.entry.as_ref())
        .any(|e| e.id != id && matches!(e.state, UniState::Classified(r) if r == role))
    {
      return Err(H3Error::StreamCreation);
    }
    if let Some(slot) = slots.get_mut(slot_idx) {
      slot.entry = Some(UniEntry {
        id,
        state: UniState::Classified(role),
      });
    }
    // Mirror critical inbound uni ownership into `roles` so a subsequent explicit
    // `provide_stream` for the same role is idempotent on `id` and fails on any other id.
    if let Some(stream_role) = role.stream_role()
      && let Some(slot) = self.roles.get_mut(stream_role.index())
    {
      *slot = Some(id);
    }
    Ok(role)
  }

  /// The classified [`UniRole`] of inbound uni stream `id`, if it is tracked AND
  /// already classified. A still-`Pending` stream returns `None` (its bytes flow
  /// back into [`advance_uni_header`](Self::advance_uni_header) to continue the type varint), so its
  /// continuation is never routed to a handler before its type is known.
  fn uni_role_of(&self, id: StreamId) -> Option<UniRole>
  where
    UniBuf: AsRef<[UniSlot]>,
  {
    self
      .uni
      .as_ref()
      .iter()
      .filter_map(|s| s.entry.as_ref())
      .find(|e| e.id == id)
      .and_then(|e| match e.state {
        UniState::Classified(role) => Some(role),
        UniState::Pending { .. } | UniState::PushIdPending { .. } => None,
      })
  }

  /// The role a registered (outbound or request) `id` currently plays, if any.
  /// Inbound uni streams are tracked in `uni`, not here; see [`uni_role_of`].
  ///
  /// [`uni_role_of`]: Self::uni_role_of
  fn role_of(&self, id: StreamId) -> Option<StreamRole> {
    self
      .roles
      .iter()
      .position(|s| matches!(s, Some(rid) if *rid == id))
      .and_then(role_from_index)
  }

  /// Routes inbound `bytes` on stream `id` to the right handler.
  ///
  /// - The request stream yields decoded [`Frame`]s. Drain the returned [`Frames`]
  ///   to receive all tunnel DATA in this call; ALL supplied request-stream bytes
  ///   are validated regardless (see the terminal-error note below), but unread
  ///   tunnel DATA in a call whose iterator is dropped early is discarded.
  /// - The peer control stream's SETTINGS frame is parsed and stored.
  /// - QPACK streams must stay idle past their type byte.
  /// - An id with no request entry is routed by its QUIC type (`id` is the QUIC stream
  ///   ID, RFC 9000 §2.1):
  ///   - an unknown unidirectional id is a new inbound uni stream: its leading type
  ///     varint is parsed (buffered across calls if split) and classified into the
  ///     bounded `uni` table. A GREASE / unknown type is recorded as `Ignored` and its
  ///     bytes discarded; a push stream (type 0x01) is read by a client that enabled
  ///     push, and is otherwise [`H3Error::IdError`] on a client and
  ///     [`H3Error::StreamCreation`] on a server; a full table is
  ///     [`H3Error::ExcessiveLoad`].
  ///   - a bidirectional id is a spent request stream — reset, retired, rejected, or
  ///     never provided — and its bytes are absorbed: no frame, no error. A request's
  ///     bytes must therefore follow its [`provide_stream`](Self::provide_stream); bytes
  ///     delivered earlier are absorbed and that request waits.
  ///   - except on a client, where a server-initiated bidirectional id is
  ///     [`H3Error::StreamCreation`] (RFC 9114 §6.1: no extension that permits one is
  ///     negotiated).
  ///
  /// `scratch` is transient Huffman-decode space for the request stream's HEADERS
  /// decode (see [`Stream::handle`]): an in-progress field section is
  /// buffered inside the request FSM, so `scratch` need NOT be preserved across
  /// calls — it may be a fresh buffer each call. It must outlive the returned
  /// [`Frames`] (and so shares its lifetime) and be large enough for the longest
  /// single decoded field line's name+value.
  ///
  /// Returns:
  /// - [`Err`]`(`[`Error::Blocked`]`)` when `id` is currently blocked awaiting
  ///   RFC 9204 QPACK encoder-stream inserts; **no bytes from `bytes` are
  ///   taken** (leave them in QUIC's receive buffer and call again once
  ///   [`Event::StreamUnblocked`] arrives for `id`). The call in which a stream
  ///   first blocks parks only the remaining tail of that single read.
  /// - [`Err`]`(`[`Error::Protocol`]`(h3))` on a connection-fatal protocol
  ///   violation; the driver closes the QUIC connection with `h3.code()`. Every
  ///   connection-fatal inbound error ALSO drives the connection's centralized
  ///   fail transition before it is returned — the eager non-request and no-FSM
  ///   errors here, and the lazy request-FSM errors inside [`Frames::next`] — so
  ///   the connection becomes terminal (a subsequent [`send_data`](Self::send_data) /
  ///   [`open_with`](Connection::open_with) / [`accept_with`](Connection::accept_with)
  ///   reports [`Error::Closed`]) and exactly one [`Event::ConnError`] is enqueued.
  ///   The driver still learns the error code from the returned `Err`.
  ///
  /// Once the connection is `Failed` (terminal), this is a no-op for EVERY stream:
  /// it returns an empty [`Frames`] without processing the bytes. The terminal
  /// [`Event::ConnError`] is the connection's last observable signal, so no inbound
  /// frame — application DATA, a peer HEADERS, a control-stream frame — may be
  /// processed or yielded after a connection-fatal error and ahead of that
  /// `ConnError`. `Closing` is NOT short-circuited: a gracefully-closing connection
  /// keeps processing inbound DATA (the peer's half stays open until it FINs).
  ///
  /// EVERY byte supplied here for the request stream is validated even if the
  /// returned [`Frames`] is not fully drained: dropping it after pulling only some
  /// frames (or none) drives the request FSM over the remaining input purely to
  /// detect a protocol error (discarding any unread tunnel DATA in that call), and
  /// routes any such error through the same fail transition. So a peer cannot smuggle
  /// a forbidden frame (a second HEADERS, PUSH_PROMISE, DATA before HEADERS, …) past
  /// an early-stopping driver and leave the connection non-terminal — but a driver
  /// that wants the tunnel DATA must drain.
  ///
  /// Validation is NOT observation: dropping [`Frames`] checks the bytes but advances
  /// no readiness, so the driver must pull the request / response via [`Frames::next`]
  /// before accepting or using the tunnel. See the observation-gating section on
  /// [`Connection`].
  pub fn handle_stream<'a>(
    &'a mut self,
    id: StreamId,
    bytes: &'a [u8],
    scratch: &'a mut [u8],
  ) -> Result<Frames<'a, 'req, 'event, ReqBuf, EventBuf>, Error>
  where
    ReqBuf: AsRef<[u8]> + AsMut<[u8]>,
    CtrlBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
    TxBuf: AsMut<[u8]>,
    UniBuf: AsRef<[UniSlot]> + AsMut<[UniSlot]>,
  {
    // A `Failed` connection is terminal: it must neither process nor yield any
    // inbound bytes, on ANY stream (request, control, QPACK, uni). The terminal
    // `ConnError` is the last observable signal — surfacing application DATA (or
    // any other frame) after a connection-fatal error, and before that `ConnError`
    // is polled, would break the terminal ordering. So short-circuit to an empty,
    // no-op iterator. This is NOT done for `Closing`: after a local graceful
    // `close()` the peer may still legitimately send on its half until it FINs, so
    // `Closing` keeps processing inbound DATA (and a forbidden frame received while
    // `Closing` still supersedes the close — see `drain_for_errors`).
    self.reconcile_qpack_decoder_error();
    if self.phase.is_failed() {
      return Ok(Frames::empty());
    }
    // Materialize a stream-scoped reset a prior `Frames` carrier deferred (free the
    // slot + purge its queued DATA) before routing these bytes, so a reset stream is
    // already gone — new bytes on it then read as a store-absent id, never the
    // half-reset entry.
    self.reconcile_pending_resets();
    // A request stream or live push stream is keyed in `streams`, so store membership —
    // not a single `tunnel_id` — selects the frame-stream path. ONE lookup decides it
    // and reads every flag the path needs. An id with no entry is routed by its QUIC
    // type alone (RFC 9000 §2.1).
    let Some((cancel_pending, abandoned, observed)) = self
      .streams
      .get(id)
      .map(|e| (e.is_cancel_pending(), e.abandoned, e.observed))
    else {
      return match absent_stream(Ro::IS_CLIENT, id.get()) {
        // A unidirectional stream (control, QPACK, GREASE, or a new inbound push
        // stream). If a brand-new push stream completes its Push ID varint here,
        // `handle_non_request` returns `Ok(Some(body_offset))` so we yield frames
        // from `bytes[body_offset..]` immediately in the same call.
        AbsentStream::Uni => match self.handle_non_request(id, bytes) {
          Ok(None) => Ok(Frames::empty()),
          Ok(Some(body_offset)) => {
            let rest = bytes.get(body_offset..).unwrap_or(&[]);
            self
              .handle_request(
                id,
                rest,
                scratch,
                false,
                #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
                ReplayArgs::NONE,
              )
              .map_err(Error::Protocol)
          }
          Err(e) => {
            self.fail(e);
            Err(Error::Protocol(e))
          }
        },
        AbsentStream::Spent => Ok(Frames::empty()),
        AbsentStream::ServerBidi => {
          self.fail(H3Error::StreamCreation);
          Err(Error::Protocol(H3Error::StreamCreation))
        }
      };
    };
    if cancel_pending {
      return Ok(Frames::empty());
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let replay = {
      let mut args = ReplayArgs::NONE;
      let mut still_blocked = false;
      if let Some(q) = self.qpack_mut()
        && q.decoder.is_blocked(id)
      {
        if let Some(parked) = q.decoder.take_ready(id) {
          let use_replay = !parked.tail.is_empty();
          if use_replay {
            q.replay_buf = parked.tail;
          } else {
            q.replay_buf.clear();
          }
          args = ReplayArgs {
            use_replay,
            replay_prefix: parked.prefix,
          };
        } else {
          still_blocked = true;
        }
      }
      if still_blocked {
        return Err(Error::Blocked);
      }
      args
    };
    if abandoned {
      self.drain_request_abandoned(
        id,
        bytes,
        scratch,
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        replay,
      );
      return Ok(Frames::empty());
    }
    self
      .handle_request(
        id,
        bytes,
        scratch,
        observed,
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        replay,
      )
      .map_err(Error::Protocol)
  }

  /// Processes inbound `bytes` on a stream `id` not currently in `streams`,
  /// returning `Ok(Some(body_offset))` if a newly classified client push stream
  /// (`0x01`) just opened so `handle_stream` can drive its remaining response
  /// frames in the same call.
  fn handle_non_request(&mut self, id: StreamId, bytes: &[u8]) -> Result<Option<usize>, H3Error>
  where
    CtrlBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
    TxBuf: AsMut<[u8]>,
    UniBuf: AsRef<[UniSlot]> + AsMut<[UniSlot]>,
  {
    // A refused or cancelled client push stream whose peer sending half has not
    // ended yet: absorb late bytes without occupying a `uni` slot or reparsing
    // the stream header.
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if Ro::IS_CLIENT
      && self
        .push_ref()
        .is_some_and(|p| p.is_ignored_push_stream(id))
    {
      return Ok(None);
    }
    // An already-tracked inbound uni stream: route by its recorded role. A
    // critical role goes to its handler; `Ignored` discards late bytes.
    if let Some(role) = self.uni_role_of(id) {
      if let Some(sr) = role.stream_role() {
        self.dispatch_registered(sr, bytes)?;
      }
      return Ok(None);
    }
    // A stream *we* opened (outbound uni / request) that the driver delivers bytes
    // on. The request id is handled by the caller; outbound uni streams are
    // write-only, so this is defensive.
    if let Some(role) = self.role_of(id) {
      self.dispatch_registered(role, bytes)?;
      return Ok(None);
    }
    // A brand-new (or mid-header) inbound uni stream: advance its leading type
    // varint (and Push ID varint for enabled client push streams).
    match self.advance_uni_header(id, bytes)? {
      UniAdvance::More => Ok(None),
      UniAdvance::Classified {
        role: UniRole::Ignored,
        ..
      } => Ok(None),
      UniAdvance::Classified { role, offset } => {
        let rest = bytes.get(offset..).unwrap_or(&[]);
        if let Some(sr) = role.stream_role() {
          self.dispatch_registered(sr, rest)?;
        }
        Ok(None)
      }
      UniAdvance::PushOpened { push_id, offset } => {
        if self.open_inbound_push_stream(id, push_id)? {
          Ok(Some(offset))
        } else {
          Ok(None)
        }
      }
    }
  }

  /// Routes a registered non-request stream by role. Produces no frames.
  fn dispatch_registered(&mut self, role: StreamRole, bytes: &[u8]) -> Result<(), H3Error>
  where
    CtrlBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
    TxBuf: AsMut<[u8]>,
  {
    match role {
      StreamRole::ControlIn | StreamRole::ControlOut => self.handle_control(bytes),
      StreamRole::QpackEncIn
      | StreamRole::QpackDecIn
      | StreamRole::QpackEncOut
      | StreamRole::QpackDecOut => self.handle_qpack(role, bytes),
      // A registered request id is handled before role lookup; reaching here for
      // Request means the role table and request id diverged, which is a protocol
      // error from the caller's stream registration sequence.
      StreamRole::Request => Err(H3Error::FrameUnexpected),
    }
  }
}

impl<'req, Ro, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, '_, '_, Ro, Tunnel, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  Ro: Role,
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Sends a chunk of tunnel payload as an HTTP/3 DATA frame on the CONNECT tunnel's
  /// request stream — the [`Tunnel`]-marker analogue of the general
  /// [`send_data_on`](Connection::send_data_on): it shares the same per-id DATA enqueue
  /// (`enqueue_data_on`), so the DATA frame travels the exact same per-id path as a
  /// general request/response body. The difference is only the signature and the implicit
  /// id: it keeps the tunnel's `send_data(&[u8])` arity (copying the borrowed slice into a
  /// `backend::DataBuf` on the heap tiers, since the caller hands no owned buffer) and
  /// targets the single tunnel-slot pointer (`tunnel_id`) instead of an explicit id. That
  /// alias is named in plain code rather than linked: it exists only under `alloc`/`std`,
  /// and an intra-doc link to a gated item is a rustdoc error in every build without it.
  ///
  /// As a [`Tunnel`] method, a framing/transport error here is CONNECTION-fatal (one
  /// tunnel = one connection), where a general stream resets per-stream.
  ///
  /// Returns:
  /// - [`Err`]`(`[`Error::Closed`]`)` before the tunnel is established or after
  ///   it has been closed;
  /// - [`Err`]`(`[`Error::WouldBlock`]`)` when the transmit queue is full — drain
  ///   it with [`poll_transmit`](Self::poll_transmit) and retry;
  /// - [`Err`]`(`[`Error::Protocol`]`(`[`H3Error::FrameError`]`))` when the framed
  ///   payload does not fit a single transmit slot (the v1 no-alloc bound).
  pub fn send_data(&mut self, payload: &[u8]) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
  {
    // The tunnel precondition: DATA flows only while the tunnel is `Open`. This one
    // phase check covers every non-open state — `Created` / `Handshaking` (not yet
    // open) and `Closing` / `Failed` (no longer open) all report `Closed`. It also
    // pins setup-before-traffic: the control stream's SETTINGS reach the wire (in
    // `Handshaking`) before any DATA frame (RFC 8441 / RFC 9114 ordering). This is
    // the TUNNEL gate; the general `send_data_on` enqueue is shared underneath.
    if !self.phase.is_open() {
      return Err(Error::Closed);
    }
    let id = self.tunnel_id.ok_or(Error::Closed)?;
    // The tunnel keeps its `send_data(&[u8])` arity over the shared DATA enqueue. On heap
    // tiers the shared helper takes an owned `DataBuf`, so the borrowed slice is copied
    // into one here (the caller did not hand us a buffer to hold zero-copy); on bare it
    // forwards the slice to the copy-into-ring path.
    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    {
      self.enqueue_data_on(id, crate::backend::copy_from_slice(payload))
    }
    #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
    {
      self.enqueue_data_on(id, payload)
    }
  }

  /// Closes the tunnel: moves to phase `Closing` (from any non-terminal phase) and
  /// enqueues an empty FIN transmit on the request stream.
  ///
  /// Unlike the other tunnel methods this has no general per-id counterpart in
  /// Phase 0: it is connection-level (the tunnel-slot pointer `tunnel_id` IS the
  /// connection's one stream), so it half-closes the connection rather than a single
  /// general stream. A per-id graceful half-close for general streams is future work.
  ///
  /// If the transmit ring is momentarily full (or the request stream has not been
  /// opened yet), the FIN cannot be enqueued now; it is marked pending and
  /// [`poll_transmit`](Self::poll_transmit) retries it once the ring drains, so a
  /// close under backpressure is never silently dropped. The FIN is emitted
  /// exactly once: a second `close` while one is already pending is a no-op, and
  /// once enqueued `close_pending` is cleared. A `close` on an already-terminal
  /// connection (`Closing`/`Failed`) is a no-op.
  pub fn close(&mut self)
  where
    TxBuf: AsMut<[u8]>,
  {
    // Enter `Closing` (a no-op if already terminal), and on the FIRST transition
    // arm the deferred FIN — the local half-close sends an empty FIN on the request
    // stream (deferred via `close_pending` if the ring is full / the stream is not
    // yet bound). Arming only on a real transition keeps the FIN exactly-once.
    if self.begin_close() {
      self.clear_datagrams();
      self.close_pending = true;
      self.try_send_fin();
    }
  }
}

impl<'req, Ro, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, '_, '_, Ro, General, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  Ro: Role,
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Sends a chunk of DATA-frame payload (request/response body, or tunnel bytes) on
  /// the request stream `id` — the GENERAL per-stream DATA entry point.
  ///
  /// On the heap tiers (`alloc` / `std` / `no-atomic`) `body` is anything that
  /// converts into the refcounted [`DataBuf`](crate::backend::DataBuf) (e.g.
  /// `bytes::Bytes` / `portable_atomic_util::Arc<[u8]>`); it is held **zero-copy**
  /// as the DATA frame's body segment (a cheap clone, not a memcpy into the ring),
  /// so only the small frame header is bounded by the per-slot capacity — a large
  /// body no longer has to fit one transmit slot. The driver writes the resulting
  /// two-segment [`Transmit`] (header + body) with a vectored `writev`.
  ///
  /// Distinct in name from the tunnel [`send_data`](Self::send_data) because Rust
  /// cannot overload by arity and the tunnel keeps its `send_data(&[u8])` (a thin
  /// wrapper over this). `id` must name a known request stream; the connection must
  /// be non-terminal and past setup.
  ///
  /// Returns:
  /// - [`Err`]`(`[`Error::Closed`]`)` when the connection is closing/failed, setup
  ///   has not run, or `id` is not a known request stream;
  /// - [`Err`]`(`[`Error::WouldBlock`]`)` when the transmit ring is momentarily full
  ///   — drain it with [`poll_transmit`](Self::poll_transmit) and retry;
  /// - [`Err`]`(`[`Error::Protocol`]`(`[`H3Error::FrameError`]`))` when the DATA
  ///   frame header does not fit a transmit slot (only the header is so bounded).
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  pub fn send_data_on<B>(&mut self, id: StreamId, body: B) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
    B: Into<crate::backend::DataBuf>,
  {
    self.guard_send_on(id, SendOp::Body)?;
    let body = body.into();
    let body_len = u64::try_from(core::ops::Deref::deref(&body).len())
      .map_err(|_| Error::Protocol(H3Error::MessageError))?;
    let next_body = self
      .streams
      .get(id)
      .ok_or(Error::Closed)?
      .send_body
      .check_data(body_len)
      .map_err(Error::Protocol)?;
    self.enqueue_data_on(id, body)?;
    if let Some(entry) = self.streams.get_mut(id) {
      entry.send_body = next_body;
    }
    Ok(())
  }

  /// Sends a chunk of DATA-frame payload on the request stream `id` — the GENERAL
  /// per-stream DATA entry point (bare `no_std` tier).
  ///
  /// With no refcounted buffer type available, `payload` is copied into the
  /// caller-provided transmit storage as a single framed DATA segment (the v1
  /// no-alloc bound: the framed payload must fit one transmit slot). See the heap
  /// tiers' [`send_data_on`](Self::send_data_on) for the zero-copy variant.
  ///
  /// Returns:
  /// - [`Err`]`(`[`Error::Closed`]`)` when the connection is closing/failed, setup
  ///   has not run, or `id` is not a known request stream;
  /// - [`Err`]`(`[`Error::WouldBlock`]`)` when the transmit ring is momentarily full
  ///   — drain it with [`poll_transmit`](Self::poll_transmit) and retry;
  /// - [`Err`]`(`[`Error::Protocol`]`(`[`H3Error::FrameError`]`))` when the framed
  ///   payload does not fit a single transmit slot (the v1 no-alloc bound).
  #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  pub fn send_data_on(&mut self, id: StreamId, payload: &[u8]) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.guard_send_on(id, SendOp::Body)?;
    let payload_len =
      u64::try_from(payload.len()).map_err(|_| Error::Protocol(H3Error::MessageError))?;
    let next_body = self
      .streams
      .get(id)
      .ok_or(Error::Closed)?
      .send_body
      .check_data(payload_len)
      .map_err(Error::Protocol)?;
    self.enqueue_data_on(id, payload)?;
    if let Some(entry) = self.streams.get_mut(id) {
      entry.send_body = next_body;
    }
    Ok(())
  }

  /// Sends a trailing HEADERS section (trailers) on the request stream `id`, in
  /// either direction (request trailers from a client, response trailers from a
  /// server). EXACTLY ONE trailing section is allowed, after the body: on a successful
  /// enqueue the stream's `SendState` moves to `SendState::TrailersSent`, so a
  /// following [`send_data_on`](Self::send_data_on) (DATA after trailers) or a second
  /// `send_trailers` (two trailing sections) is rejected with
  /// [`Error::Protocol`]`(`[`H3Error::FrameUnexpected`]`)` — only [`finish`](Self::finish)
  /// (the FIN) may follow (RFC 9114 §4.1). The driver owns trailer validity; the core
  /// stays semantics-agnostic (the full validator is a later task).
  ///
  /// Returns the same `Err` set as [`send_data_on`](Self::send_data_on), plus
  /// [`Error::FieldSectionTooLarge`] when the trailers' decoded field-section size
  /// exceeds the peer's advertised `MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2), and
  /// [`Error::Protocol`]`(`[`H3Error::MessageError`]`)` when the trailing section is
  /// malformed — a pseudo-header (none are allowed in trailers) or a forbidden
  /// connection-specific / uppercase field (RFC 9114 §4.1 / §4.2), validated in the
  /// single encode pass under `MessageKind::Trailers`. Nothing is committed on rejection.
  pub fn send_trailers<H: Headers + ?Sized>(
    &mut self,
    id: StreamId,
    headers: &H,
  ) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.guard_send_on(id, SendOp::Trailers)?;
    let next_body = self
      .streams
      .get(id)
      .ok_or(Error::Closed)?
      .send_body
      .check_trailers()
      .map_err(Error::Protocol)?;
    // The peer's SETTINGS bound the trailers' field-section size, as for any HEADERS
    // frame. When they have not arrived the size is unbounded locally; matching the
    // request/response paths, block until they do.
    let limit = self
      .settings_peer
      .ok_or(Error::WouldBlock)?
      .max_field_section_size();
    let trailers = OutboundValidator::new(headers);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if self.can_encode_dynamic_on(id) {
      if !self.tx.has_capacity_mut(1) {
        return Err(Error::WouldBlock);
      }
      let max_decoded = limit.map(|l| usize::try_from(l).unwrap_or(usize::MAX));
      let (pairs, _) = qpack::collect_headers_with_limit(&trailers, max_decoded)
        .map_err(map_dynamic_encode_err)?;
      trailers.validate(MessageKind::Trailers)?;
      let Self { tx, extras, .. } = self;
      let enc = &mut extras
        .as_deref_mut()
        .and_then(HeapExtras::qpack_mut)
        .ok_or(Error::Closed)?
        .encoder;
      let mut qpack_token = 0u16;
      tx.enqueue(StreamKind::Existing(id), false, |out| {
        write_dynamic_headers_frame(out, enc, id, &pairs, &mut qpack_token)
      })
      .map_err(map_tx)?;
      tx.tag_last_qpack_token(qpack_token);
    } else {
      self
        .tx
        .enqueue(StreamKind::Existing(id), false, |out| {
          let frame_len = write_headers_frame(out, &trailers, limit)?;
          trailers.validate(MessageKind::Trailers)?;
          Ok(frame_len)
        })
        .map_err(map_tx)?;
    }
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    self
      .tx
      .enqueue(StreamKind::Existing(id), false, |out| {
        let frame_len = write_headers_frame(out, &trailers, limit)?;
        trailers.validate(MessageKind::Trailers)?;
        Ok(frame_len)
      })
      .map_err(map_tx)?;
    // The trailing section is queued: move the send half to `TrailersSent` so nothing but
    // the FIN may follow (no DATA-after-trailers, no second trailing section). Only reached
    // on success, so a `WouldBlock` retry does not advance the state.
    if let Some(entry) = self.streams.get_mut(id) {
      entry.send = SendState::TrailersSent;
      entry.send_body = next_body;
    }
    Ok(())
  }

  /// Half-closes the request stream `id` by enqueuing an empty FIN transmit on it —
  /// the GENERAL per-stream finish (end of the locally-sent message: after the
  /// request body / trailers on a client, or the response body / trailers on a
  /// server). Unlike the connection-level [`close`](Self::close) it does NOT change
  /// the connection phase; it is a per-stream send-half close.
  ///
  /// Returns the same `Err` set as [`send_data_on`](Self::send_data_on) (a full ring
  /// is [`Error::WouldBlock`] — retry after [`poll_transmit`](Self::poll_transmit)).
  ///
  /// Closes the stream's LOCAL send half exactly once: on a successful enqueue the entry's
  /// `SendState` moves to `SendState::Closed`, after which every further local send on
  /// `id` (body / trailers / a second `finish` / a response) is rejected with
  /// [`Error::Protocol`]`(`[`H3Error::FrameUnexpected`]`)`. A [`Error::WouldBlock`] (full
  /// ring) does NOT advance the state — the caller retries the same `finish` — so the FIN
  /// is enqueued, and the half closed, exactly once.
  pub fn finish(&mut self, id: StreamId) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.guard_send_on(id, SendOp::Finish)?;
    self
      .streams
      .get(id)
      .ok_or(Error::Closed)?
      .send_body
      .check_complete()
      .map_err(Error::Protocol)?;
    // An empty FIN: zero bytes, fin = true. The fill closure writes nothing, so its
    // error type is the uninhabited-in-practice `()`; a full ring is the only failure
    // and maps to `WouldBlock` (retry after `poll_transmit`).
    self
      .tx
      .enqueue(StreamKind::Existing(id), true, |_out| Ok::<usize, ()>(0))
      .map_err(|e| match e {
        TxError::Full => Error::WouldBlock,
        TxError::Fill(()) => too_large(),
      })?;
    // The FIN is queued: close the local send half so nothing follows it on the wire.
    // Only reached on success, so a backpressure retry does not double-close.
    self.purge_datagrams(id);
    let mut retire = false;
    let mut is_push = false;
    if let Some(entry) = self.streams.get_mut(id) {
      entry.send = SendState::Closed;
      entry.send_body = BodyPhase::Done;
      retire = entry.peer_closed;
      is_push = entry.is_push;
    }
    if retire {
      if is_push {
        self.remove_stream_keep_push_binding(id);
      } else {
        self.remove_stream(id);
      }
    }
    Ok(())
  }

  /// The maximum Push ID queued or advertised by this client via
  /// `set_max_push_id`, or `None` if server push is disabled (or on a server
  /// connection). Inbound promises and push streams are validated against the
  /// transmitted limit once the `MAX_PUSH_ID` frame completes transmission.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn local_max_push_id(&self) -> Option<u64> {
    self.push_ref().and_then(|p| p.queued_local_max_push_id())
  }

  /// Looks up the Push ID bound to an active unidirectional push stream
  /// `stream_id` (client inbound or server outbound), or `None` if `stream_id`
  /// is not an active push stream.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn push_id_of(&self, stream_id: StreamId) -> Option<u64> {
    self.push_ref().and_then(|p| p.push_id_of(stream_id))
  }

  /// Looks up the active unidirectional push stream bound to `push_id`, if any.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn push_stream_of(&self, push_id: u64) -> Option<StreamId> {
    self.push_ref().and_then(|p| p.stream_of(push_id))
  }

  /// Cancels server push `push_id` by sending an RFC 9114 §7.2.3 `CANCEL_PUSH`
  /// frame (`0x03`) on `ControlOut` and aborting any active push stream bound
  /// to `push_id` (`STOP_SENDING(H3_REQUEST_CANCELLED)` on a client;
  /// `RESET_STREAM(H3_REQUEST_CANCELLED)` on a server).
  ///
  /// Returns:
  /// - [`Error::Closed`] when the connection is `Created`, `Closing`, or `Failed`;
  /// - [`Error::Protocol`]`(`[`H3Error::IdError`]`)` if push is disabled or
  ///   `push_id` exceeds the active `MAX_PUSH_ID`;
  /// - [`Error::WouldBlock`] until `ControlOut` is provided or while the
  ///   transmit ring is full;
  /// - [`Error::Protocol`]`(`[`H3Error::ExcessiveLoad`]`)` if the push tracker
  ///   has reached `MAX_TRACKED_PUSHES`.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn cancel_push(&mut self, push_id: u64) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_qpack_decoder_error();
    self.reconcile_pending_resets();
    match self.phase {
      Phase::Created | Phase::Closing | Phase::Failed => return Err(Error::Closed),
      Phase::Handshaking | Phase::Open => {}
    }
    let prov_max = self.last_tx == LastTransmit::Ring && self.tx.provisional_front_max_push_id();
    let active_max = if Ro::IS_CLIENT {
      self
        .push_ref()
        .and_then(|p| p.provisional_local_max_push_id(prov_max))
    } else {
      self.ctrl.peer_max_push_id.get()
    };
    if !active_max.is_some_and(|max| push_id <= max) {
      return Err(Error::Protocol(H3Error::IdError));
    }
    let Some(push) = self.push_ref() else {
      return Err(Error::Protocol(H3Error::IdError));
    };
    if push_id < push.retired_below() {
      return Err(Error::Closed);
    }
    let known = if Ro::IS_CLIENT {
      push.was_known_to_client(push_id)
    } else {
      push.was_promised_locally(push_id)
    };
    if !known {
      return Err(Error::Protocol(H3Error::IdError));
    }
    // RFC 9114 §7.2.3: when the client has already received the corresponding
    // push stream, abort with STOP_SENDING only and do not send CANCEL_PUSH.
    let client_stream_arrived = Ro::IS_CLIENT && push.stream_of(push_id).is_some();
    if !client_stream_arrived {
      let Some(control) = self.control_out_id() else {
        return Err(Error::WouldBlock);
      };
      if !self.tx.has_capacity_mut(1) {
        return Err(Error::WouldBlock);
      }
      self
        .tx
        .enqueue(StreamKind::Existing(control), false, |out| {
          frame::encode_cancel_push(push_id, out).map_err(|_| Error::Protocol(H3Error::FrameError))
        })
        .map_err(map_tx)?;
    }
    let outcome = self
      .push_mut()
      .mark_cancelled_with_provisional(Ro::IS_CLIENT, push_id, false, true, active_max, None)
      .map_err(Error::Protocol)?;
    if let Some(sid) = outcome.bound_stream {
      let _ = self.remove_stream(sid);
      if Ro::IS_CLIENT {
        self.qpack_cancel_inbound_stream(sid);
        self.push_mut().record_ignored_push_stream(sid);
      } else {
        let _ = self.purge_stream_tx_summary(sid);
      }
      self.queue_push_abort(sid, Ro::IS_CLIENT);
    }
    Ok(())
  }
}

impl<'req, Ro, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, '_, '_, Ro, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  Ro: Role,
  Mo: Mode,
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Clears zero-progress stall markers across all transmit channels after any
  /// channel makes positive forward progress.
  fn clear_tx_stalls(&mut self) {
    self.goaway_tx.clear_stall();
    self.tx.clear_stall();
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if let Some(push) = self
      .extras
      .as_deref_mut()
      .and_then(|ex| ex.push.as_deref_mut())
    {
      push.clear_cancel_push_stall();
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if let Some(q) = self.qpack_mut() {
      q.encoder.out.clear_stall();
      q.decoder.out.clear_stall();
    }
  }

  /// Reports that the driver wrote `n` bytes of the transmit last returned by
  /// [`poll_transmit`](Self::poll_transmit) — a partial QUIC `writev`. The next
  /// `poll_transmit` re-yields that transmit's remaining segments (re-sliced past
  /// the `n` already-written bytes); the transmit is only dropped once every byte
  /// is written. A `poll_transmit` with no intervening `consume_transmit`
  /// acknowledges the previous transmit as fully written (the "driver re-polls"
  /// model). Calling this with no transmit in flight is a no-op.
  pub fn consume_transmit(&mut self, n: usize) {
    if self.phase.is_failed() {
      self.last_tx = LastTransmit::None;
      return;
    }
    let mut data_channel = false;
    match self.last_tx {
      LastTransmit::None | LastTransmit::Signal => {}
      LastTransmit::GoAway => {
        data_channel = true;
        self.goaway_tx.consume(n);
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      LastTransmit::CancelPush => {
        data_channel = true;
        if let Some(push) = self
          .extras
          .as_deref_mut()
          .and_then(|ex| ex.push.as_deref_mut())
        {
          push.consume_cancel_push(n);
        }
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      LastTransmit::QpackEnc => {
        data_channel = true;
        let Self {
          streams, extras, ..
        } = self;
        if let Some(q) = extras.as_deref_mut().and_then(HeapExtras::qpack_mut) {
          q.encoder.consume_encoder_stream_with(n, |cid| {
            if let Some(entry) = streams.get_mut(cid) {
              entry.qpack_peer_cancelled = true;
            }
          });
        }
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      LastTransmit::QpackDec => {
        data_channel = true;
        if let Some(q) = self.qpack_mut() {
          q.decoder.out.consume(n);
        }
      }
      LastTransmit::Ring => {
        data_channel = true;
        self.tx.consume(n);
        if self.setup_queued && !self.local_settings_sent && self.tx.front_control_setup_completed()
        {
          self.local_settings_sent = true;
        }
        let completion = self.tx.take_front_completion();
        self.apply_tx_completion(completion);
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        {
          let prov = self.tx.provisional_front_qpack_section();
          self.flush_qpack_deferred_decoder(prov);
        }
      }
    }
    if data_channel && n > 0 {
      self.clear_tx_stalls();
    }
  }

  /// Attempts to enqueue the pending empty FIN transmit on the request stream.
  /// A no-op unless a close is pending and the request stream exists; on a
  /// successful enqueue it clears `close_pending` so the FIN is sent exactly once.
  /// Leaves `close_pending` set if the ring is full (retried from
  /// [`poll_transmit`](Self::poll_transmit)).
  ///
  /// The graceful FIN is emitted ONLY in `Phase::Closing`: a `Failed` connection
  /// does not flush a clean close FIN. `fail` already clears `close_pending` (the
  /// primary guard), so this phase check is belt-and-suspenders against a deferred
  /// FIN surviving a later failure.
  fn try_send_fin(&mut self)
  where
    TxBuf: AsMut<[u8]>,
  {
    if !self.close_pending || !self.phase.is_closing() {
      return;
    }
    let Some(id) = self.tunnel_id else {
      return; // No request stream yet; retry once it is provided.
    };
    // An empty FIN: zero bytes, fin = true. The fill closure writes nothing.
    if self
      .tx
      .enqueue(StreamKind::Existing(id), true, |_out| Ok::<usize, ()>(0))
      .is_ok()
    {
      self.close_pending = false;
    }
  }

  /// Shared precondition for the general per-stream send paths
  /// ([`send_data_on`](Self::send_data_on) / [`send_trailers`](Self::send_trailers) /
  /// [`finish`](Self::finish)): the connection must be non-terminal and past setup, `id`
  /// must name a known request stream, and the stream's [`SendState`] must permit `op`.
  /// A terminal/`Created` connection or an unknown `id` is [`Error::Closed`].
  ///
  /// Materializes a deferred stream-scoped reset FIRST (`reconcile_pending_resets`), so a
  /// stream condemned by a `Frames` carrier (e.g. a malformed General-mode request that
  /// recorded its abort in `pending_resets`) is already removed from `streams` before the
  /// membership check — its `id` then reads as unknown (`Error::Closed`), so a condemned
  /// stream can never be sent on by any of these paths.
  ///
  /// The send-state gate is the [`SendState`] transition table for `op` (a local refusal
  /// — [`Error::Protocol`]`(`[`H3Error::FrameUnexpected`]`)`, the connection stays live):
  ///
  /// - **Body / trailers** ([`SendOp::Body`] / [`SendOp::Trailers`]) require a body-open
  ///   state ([`SendState::can_send_body`]): the CLIENT request-body window
  ///   ([`SendState::RequestSent`]) or the SERVER post-final-response window
  ///   ([`SendState::FinalSent`]). They are rejected before the SERVER's final response
  ///   ([`SendState::Idle`] — premature DATA / malformed ordering, RFC 9114 §4.1), after a
  ///   trailing section ([`SendState::TrailersSent`] — at most one trailing section,
  ///   nothing after it), and after the FIN ([`SendState::Closed`]).
  /// - **FIN** ([`SendOp::Finish`]) is legal from any state that can still terminate the
  ///   send half — the body-open states OR [`SendState::TrailersSent`] (a clean FIN after
  ///   the trailers) — and rejected only from [`SendState::Idle`] (a SERVER FIN before any
  ///   response leaves the response with no HEADERS) and [`SendState::Closed`] (a second
  ///   FIN). The CLIENT never holds [`SendState::Idle`], so its request body / trailers /
  ///   FIN before any response stay legal (no over-restriction).
  fn guard_send_on(&mut self, id: StreamId, op: SendOp) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_qpack_decoder_error();
    self.reconcile_pending_resets();
    match self.phase {
      Phase::Closing | Phase::Failed | Phase::Created => return Err(Error::Closed),
      Phase::Handshaking | Phase::Open => {}
    }
    let Some(entry) = self.streams.get(id) else {
      return Err(Error::Closed);
    };
    if entry.is_cancel_pending() {
      return Err(Error::Closed);
    }
    let allowed = match op {
      // A FIN may terminate the send half from a body-open state or after the trailing
      // section; a body requires the body-open window; trailers additionally require
      // that the stream is not an established CONNECT tunnel (RFC 9114 §4.4).
      SendOp::Finish => entry.send.can_send_body() || entry.send == SendState::TrailersSent,
      SendOp::Body => entry.send.can_send_body(),
      SendOp::Trailers => entry.send.can_send_body() && !entry.connect_open,
    };
    if !allowed {
      return Err(Error::Protocol(H3Error::FrameUnexpected));
    }
    Ok(())
  }

  /// Enqueues a DATA frame for `body` on the request stream `id`, the shared body of the
  /// tunnel [`send_data`](Self::send_data) (heap tiers) and the general
  /// [`send_data_on`](Self::send_data_on). Holds `body` zero-copy as the DATA frame's body
  /// segment (a refcounted clone, not a memcpy into the ring), so only the small frame
  /// header is bounded by the per-slot capacity. The caller has already run its own
  /// precondition (the tunnel `is_open` gate, or the general [`guard_send_on`](Self::guard_send_on)).
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  fn enqueue_data_on(&mut self, id: StreamId, body: crate::backend::DataBuf) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
  {
    use core::ops::Deref;
    let body_len = body.deref().len();
    self
      .tx
      .enqueue_data(StreamKind::Existing(id), false, body, |out| {
        write_data_header(out, body_len)
      })
      .map_err(map_tx)
  }

  /// Enqueues a DATA frame for `payload` on the request stream `id` (bare `no_std` tier),
  /// the shared body of the tunnel [`send_data`](Self::send_data) and the general
  /// [`send_data_on`](Self::send_data_on). With no refcounted buffer type, `payload` is
  /// copied into the transmit storage as a single framed DATA segment (the v1 no-alloc
  /// bound: the framed payload must fit one transmit slot). The caller has already run its
  /// own precondition (the tunnel `is_open` gate, or [`guard_send_on`](Self::guard_send_on)).
  #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
  fn enqueue_data_on(&mut self, id: StreamId, payload: &[u8]) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
  {
    self
      .tx
      .enqueue(StreamKind::Existing(id), false, |out| {
        write_data_frame(out, payload)
      })
      .map_err(map_tx)
  }

  /// Signal a QUIC `RESET_STREAM` for `id` with application error `code`. A no-op
  /// once the connection is `Failed` (terminal): a reset is moot then, and a `Reset`
  /// event must not land ahead of the terminal `ConnError`. Otherwise the full
  /// matrix — intentionally parallel to [`handle_stream_fin`](Self::handle_stream_fin),
  /// differing ONLY in the request-stream action (an id with no request entry shares
  /// the same `resolve_absent_close` body) — with each `id` matching at most one
  /// case:
  ///
  /// - **Request stream**, scoped by whether the connection is a CONNECT tunnel (the
  ///   `Mode` marker `Mo::IS_TUNNEL`):
  ///   - a **general** connection's request stream is stream-scoped: the connection
  ///     and every OTHER stream stay live — NO [`Event::Reset`], NO phase change. A
  ///     `RESET_STREAM` carries no frame bytes. For the stream itself:
  ///     - on a server, a reset carrying `H3_NO_ERROR`, or a code treated as it
  ///       (RFC 9114 §8.1), on a request it observed or has begun answering keeps an
  ///       early response going (RFC 9114 §4.1): the stream stays, with its peer half
  ///       marked closed, so the response can finish; it is freed at once if the
  ///       response's FIN is already queued;
  ///     - otherwise the peer aborted the stream: its queued transmits are purged.
  ///       Unless our send half had already finished on the wire, the stream stays
  ///       parked until [`poll_transmit`](Self::poll_transmit) sends
  ///       `RESET_STREAM(H3_REQUEST_CANCELLED)` for it, without `STOP_SENDING`, and is
  ///       freed then; meanwhile [`reset_stream`](Self::reset_stream) and a second
  ///       peer reset are no-ops, and the send paths return [`Error::Closed`]. A
  ///       finished send half frees the stream at once. At most 256 streams wait
  ///       parked: one more fails the connection with [`H3Error::ExcessiveLoad`].
  ///   - the **CONNECT tunnel** is connection-scoped (one tunnel = one connection): a
  ///     reset of the established tunnel is a teardown. On the abandoned
  ///     (lazily-dropped, never-observed) tunnel stream it is a no-op (there is no
  ///     framing to validate and the stream is already inert). Otherwise, while not
  ///     already terminal, enqueue [`Event::Reset`] exactly once and transition to
  ///     `Closing` via the phase-only `begin_close`; a reset arriving while already
  ///     `Closing` is a no-op (a redundant `Reset`). Unlike [`close`](Self::close)
  ///     this does NOT arm a local FIN: the peer already reset the stream, so FINing it
  ///     would be spurious. This is the phase transition (and the `Reset` signal) only.
  /// - **An outbound critical stream** we opened (control or QPACK encoder/decoder,
  ///   tracked in `roles`): resetting it is
  ///   [`Event::ConnError`]`(`[`H3Error::ClosedCriticalStream`]`)` (RFC 9114 §6.2.1),
  ///   and supersedes a graceful `Closing` (it fires even when already terminal-but-
  ///   not-`Failed`).
  /// - **An inbound uni stream** (tracked in the `uni` table), by its state:
  ///   - a classified *critical* role (control / QPACK enc / QPACK dec) →
  ///     [`H3Error::ClosedCriticalStream`]; the slot is also freed.
  ///   - a classified `Ignored` (GREASE / extension) stream → **free the slot** so a
  ///     peer cannot reset `UNI_CAP` GREASE streams to wedge the table and starve a
  ///     real critical stream into [`H3Error::ExcessiveLoad`].
  ///   - still `Pending` (reset before its type varint completed) → **free the slot**
  ///     for the same reason.
  /// - **Any other unidirectional id** (unknown / untracked) is ignored (no panic).
  /// - **A request id with no entry** — a spent stream: reset, retired, rejected, or
  ///   never provided (on a server, also any server-initiated bidirectional id). The
  ///   peer's sending half has ended, so a pending `STOP_SENDING` for `id` is cleared
  ///   (RFC 9000 §3.5) while a queued `RESET_STREAM` is kept; nothing else changes.
  /// - **A server-initiated bidirectional id on a client** is
  ///   [`Event::ConnError`]`(`[`H3Error::StreamCreation`]`)` (RFC 9114 §6.1): a lone
  ///   `RESET_STREAM` is a receipt of the stream (RFC 9000 §3.2).
  pub fn handle_stream_reset(&mut self, id: StreamId, code: u64)
  where
    EventBuf: AsMut<[Option<Event>]>,
    TxBuf: AsMut<[u8]>,
    UniBuf: AsMut<[UniSlot]>,
  {
    // A `Failed` connection is terminal: a reset is moot. Do nothing — no `Reset`
    // (it would be delivered, FIFO, BEFORE the terminal `ConnError` from the
    // dedicated slot, breaking terminal ordering) and no second `ConnError`.
    self.reconcile_qpack_decoder_error();
    if self.phase.is_failed() {
      return;
    }
    // Materialize deferred stream-scoped resets first, so a stream a `Frames` carrier
    // condemned is already gone and routes as a spent id below.
    self.reconcile_pending_resets();
    // ONE store lookup per mode: a hit takes the request-stream path; a miss routes by
    // the id's type in `resolve_absent_close`, with no second lookup.
    if !Mo::IS_TUNNEL
      && let Some((idx, entry)) = self.streams.get_mut_indexed(id, StoreToken::new())
    {
      if entry.is_cancel_pending() {
        return;
      }
      let send = entry.send;
      let observed = entry.observed;
      let is_push = entry.is_push;
      // Inbound server-initiated push stream reset by the server: the client has
      // no local send half, so retire the stream.
      if is_push && Ro::IS_CLIENT {
        self.remove_stream_at(idx);
        self.qpack_cancel_inbound_stream(id);
        return;
      }
      // RFC 9114 §§4.1, 8–8.1: a server may send `STOP_SENDING(H3_NO_ERROR)` while
      // delivering an early response, and the client answers with `RESET_STREAM`
      // carrying `H3_NO_ERROR` or a reserved/unknown/context-inappropriate code (all
      // equivalent to `H3_NO_ERROR`). Preserve queued response DATA and FIN: retire the
      // entry if our response FIN is already enqueued (`SendState::Closed`), or keep it
      // with `peer_closed` set so the server can finish sending its response. Only an
      // unobserved `Idle` stream has no response path and falls through to abandonment.
      if !Ro::IS_CLIENT
        && !is_push
        && !is_client_request_abort_code(code)
        && (observed || send != SendState::Idle)
      {
        if send != SendState::Closed {
          entry.peer_closed = true;
          self.qpack_cancel_inbound_stream(id);
          return;
        }
        self.remove_stream_at(idx);
        self.qpack_cancel_inbound_stream(id);
        return;
      }
      // Otherwise the peer aborted the stream: purge any queued same-stream transmits
      // so discarded bytes cannot linger or block sibling streams (peer `RESET_STREAM`
      // already ended the peer's sending half). If our local send half was not already
      // finished on the wire (or an uncompleted queued transmit or FIN was purged), emit
      // `RESET_STREAM(H3_REQUEST_CANCELLED)` without `STOP_SENDING` so neither a client
      // upload nor a partially-processed server response strands open (RFC 9000 §3.5 /
      // RFC 9114 §4.1.1).
      let send_open = send != SendState::Closed;
      let purge = self.purge_stream_tx_summary(id);
      let purged = purge.purged_uncompleted;
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      if is_push && !Ro::IS_CLIENT {
        self.clear_push_stream_binding_with_preamble(id, purge.purged_unstarted_preamble);
      }
      self.purge_datagrams(id);
      if !(is_push && !Ro::IS_CLIENT) {
        self.qpack_cancel_inbound_stream(id);
      }
      if send_open || purged {
        self.schedule_peer_reset_cancel(id, idx);
      } else {
        self.remove_stream_at(idx);
      }
      return;
    }
    if Mo::IS_TUNNEL
      && let Some(entry) = self.streams.get_mut(id)
    {
      // The peer's `RESET_STREAM` ended its sending half (RFC 9000 §3.5): record it on
      // the retained tunnel entry (abandoned or live) so a later explicit `reset_stream`
      // emits only the local `RESET_STREAM` with no obsolete `STOP_SENDING`.
      entry.peer_closed = true;
      let abandoned = entry.abandoned;
      self.qpack_cancel_inbound_stream(id);
      // An abandoned tunnel request stream is inert and a `RESET_STREAM` carries no
      // frame bytes, so — unlike a FIN (which `handle_stream_fin` still validates for
      // mid-frame truncation) — there is nothing to validate here: no `Reset` event
      // (the tunnel was never observed), no failure (a lazy drop is not a violation).
      if abandoned {
        return;
      }
      // The CONNECT tunnel (one tunnel = one connection): a reset is a teardown. Push
      // `Reset` exactly once — only while NOT already terminal (`Failed` is handled
      // above; this guards the redundant reset-while-`Closing` case) — then enter
      // `Closing` via the phase-only transition. No deferred FIN is armed: the peer
      // already reset the request stream, so FINing it would be spurious.
      if !self.is_terminal() {
        self.clear_datagrams();
        let _ = self.events.push_lifecycle(Event::Reset(code));
        let _ = self.begin_close();
      }
      return;
    }
    // An id with no request entry resolves identically to FIN (by its type: uni,
    // spent, or a client's server-initiated bidi), so the two matrices share one body
    // and cannot drift.
    let _ = self.resolve_absent_close(id, false);
  }

  /// Signal the QUIC stream FIN for `id`, and learn whether the peer's message on it
  /// was whole.
  ///
  /// Returns:
  /// - `Ok(())` when the end is accepted: the message on a request or push stream
  ///   was whole (its leading message completed and its body matched any
  ///   `Content-Length`), or the stream carries no message (a GREASE / extension or
  ///   still-unclassified uni stream, an outbound server push stream).
  /// - [`Err`]`(`[`Error::Blocked`]`)` when `id` is blocked awaiting RFC 9204 QPACK
  ///   encoder-stream inserts. **Nothing is taken**: the FIN is not recorded. Once
  ///   [`Event::StreamUnblocked`] arrives for `id`, call
  ///   [`handle_stream`](Self::handle_stream) for it (with any bytes still unread, or
  ///   none) to replay the parked bytes, then call this again; the stream may block
  ///   once more. If the stream is reset or cancelled meanwhile no unblock event
  ///   comes, and calling this again releases what the core still holds for it.
  /// - [`Err`]`(`[`Error::Protocol`]`(h3))` when the core refuses the end or the
  ///   close is a protocol violation. `h3` is the code the core acted on: the
  ///   stream-scoped reset of a general request stream or the `STOP_SENDING`-free
  ///   retirement of a client push stream (the connection stays live), or the
  ///   connection error it recorded (terminal).
  /// - [`Err`]`(`[`Error::Closed`]`)` when the connection has already failed, or when
  ///   the stream's message can no longer be judged: its id has no live entry (it was
  ///   reset, found bad, rejected, retired, or never provided), the stream awaits our
  ///   own reset, or it is a client push stream that was refused or cancelled.
  ///
  /// A no-op once the connection is `Failed` (terminal): a FIN is moot then, and
  /// surfacing anything — a `PeerClosed` or a second `ConnError` — would land ahead
  /// of the terminal `ConnError` and break terminal ordering. Otherwise the full
  /// matrix (each `id` matches at most one case):
  ///
  /// - **Request stream or client push stream** (routed through [`Stream::fin`]):
  ///   - a clean end at a frame boundary once the leading message completed (the
  ///     request / final response) and its body matched any `Content-Length` is a
  ///     graceful half-close that does NOT make the connection terminal; its SCOPE
  ///     rides the `Mode` marker (`Mo::IS_TUNNEL`), exactly like
  ///     [`Event::Established`] / [`Event::Reset`]:
  ///     - a **CONNECT tunnel** (and the tunnel is established) enqueues the
  ///       connection-level [`Event::PeerClosed`]. Idempotent: a second clean FIN on
  ///       the (already half-closed) stream enqueues no duplicate (the peer FINs its
  ///       send side at most once);
  ///     - a **general** request stream records the per-stream half-close and enqueues
  ///       NO connection event (RFC 9114 §2 — a stream-id-less `Event::PeerClosed`
  ///       would read as the whole connection closing; a General connection has no
  ///       connection-wide lifecycle). The stream is retired once its local send half is
  ///       also closed (a full close);
  ///   - a refused FIN — at a frame boundary while the leading message is still
  ///     incomplete (no HEADERS, or only interim 1xx leading sections —
  ///     [`H3Error::RequestIncomplete`] on a server, [`H3Error::MessageError`] on any
  ///     client since RFC 9114 §8.1 defines `H3_REQUEST_INCOMPLETE` for a client's
  ///     stream), with a body shorter than its `Content-Length`
  ///     ([`H3Error::MessageError`], RFC 9114 §4.1.2), or mid-frame
  ///     ([`H3Error::FrameError`], RFC 9114 §7.1, connection-fatal on both modes) — is
  ///     scoped by whether the connection is a CONNECT tunnel (the `Mode` marker
  ///     `Mo::IS_TUNNEL`): on a tunnel it is connection-fatal ([`Event::ConnError`],
  ///     terminal); on a **general** connection a frame-boundary refusal is a
  ///     stream-scoped reset (free the slot + a `RESET_STREAM` transmit, RFC 9114
  ///     §4.1.2, or only the retirement of a client push stream whose peer already
  ///     ended it) that leaves the connection live. Each is returned as
  ///     [`Error::Protocol`].
  /// - **An outbound critical stream** (control or QPACK encoder/decoder we
  ///   opened, tracked in `roles`): closing it is
  ///   [`Event::ConnError`]`(`[`H3Error::ClosedCriticalStream`]`)` (RFC 9114
  ///   §6.2.1).
  /// - **An inbound uni stream** (tracked in the `uni` table), by its state:
  ///   - a classified *critical* role (control / QPACK enc / QPACK dec) →
  ///     [`H3Error::ClosedCriticalStream`]; the slot is also freed (the
  ///     connection is failing, so retaining it serves no purpose).
  ///   - a classified `Ignored` (GREASE / extension) stream → **free the slot**: a
  ///     closed extension stream releases its tracking capacity, so a peer cannot
  ///     open+FIN `UNI_CAP` GREASE streams to wedge the table and then have a real
  ///     control stream rejected with [`H3Error::ExcessiveLoad`].
  ///   - still `Pending` (closed before its type varint completed) → **free the
  ///     slot** for the same reason.
  ///   - a push stream still reading its Push ID → [`H3Error::FrameError`].
  /// - **A client push stream that was refused or cancelled** releases the record
  ///   that absorbs its late bytes.
  /// - **Any other unidirectional id** (unknown / untracked) is ignored (no panic).
  /// - **A request id with no entry** — a spent stream: reset, retired, rejected, or
  ///   never provided (on a server, also any server-initiated bidirectional id). The
  ///   peer's sending half has ended, so a pending `STOP_SENDING` for `id` is cleared
  ///   (RFC 9000 §3.5) while a queued `RESET_STREAM` is kept; nothing else changes.
  /// - **A server-initiated bidirectional id on a client** is
  ///   [`Event::ConnError`]`(`[`H3Error::StreamCreation`]`)` (RFC 9114 §6.1).
  #[must_use = "an `Err` means the message on the stream was not whole, or the FIN was not taken"]
  pub fn handle_stream_fin(&mut self, id: StreamId) -> Result<(), Error>
  where
    EventBuf: AsMut<[Option<Event>]>,
    TxBuf: AsMut<[u8]>,
    UniBuf: AsMut<[UniSlot]>,
  {
    // A `Failed` connection is terminal: a FIN on any stream is moot. Change nothing —
    // no `PeerClosed` (it would be delivered, FIFO, BEFORE the terminal `ConnError`
    // that `poll_event` surfaces from the dedicated slot, breaking terminal
    // ordering) and no second `ConnError` (`fail` is idempotent, but the FIN is
    // simply irrelevant once a fatal error already occurred). The answer is still an
    // error: the message on `id` cannot be vouched for.
    self.reconcile_qpack_decoder_error();
    if self.phase.is_failed() {
      return Err(Error::Closed);
    }
    // Materialize deferred stream-scoped resets first, so a stream a `Frames` carrier
    // condemned is already gone and routes as a spent id below.
    self.reconcile_pending_resets();
    // A stream parked on QPACK (still waiting, or ready but not yet replayed by
    // `handle_stream`) has bytes the FSM has not seen, so its end cannot be judged.
    // Take nothing, exactly as `handle_stream` does.
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if self.qpack_ref().is_some_and(|q| q.decoder.is_blocked(id)) {
      return Err(Error::Blocked);
    }
    // A client push stream whose promise says `HEAD`, or has not arrived yet, may end
    // without the body its `Content-Length` names (RFC 9114 §4.6: the push stream may
    // overtake the promise). Asked here, at the end, not when the head arrived.
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let may_answer_head = Ro::IS_CLIENT && self.push_ref().is_some_and(|p| p.may_answer_head(id));
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    let may_answer_head = false;
    // ONE store lookup: a hit takes the request-stream path, where the same mutable
    // borrow reads the guards and records the peer's half-close; a miss routes by the
    // id's type in `resolve_absent_close`, with no second lookup. A path that then frees
    // the slot (a retire or a stream-scoped reset) searches once more to remove it: the
    // store removes only by id.
    if let Some(entry) = self.streams.get_mut(id) {
      // A stream parked until our own `RESET_STREAM` is sent is being discarded.
      if entry.is_cancel_pending() {
        return Err(Error::Closed);
      }
      // A second FIN after an accepted one: the verdict stands.
      if entry.peer_closed {
        return Ok(());
      }
      let is_push = entry.is_push;
      // Outbound server push streams have no peer sending half; ignore stray FINs.
      if is_push && !Ro::IS_CLIENT {
        return Ok(());
      }
      // Read the per-stream FIN outcome first (`Stream::fin` is a pure read). Each path
      // below is done with `entry` before it calls a `&mut self` method (`fail`,
      // `remove_stream`, a reset), which reborrows all of `self`.
      let Some(fsm) = entry.fsm.as_ref() else {
        return Ok(());
      };
      let fin = fsm.fin().and_then(|()| {
        if is_push && may_answer_head && entry.recv_body.body_without_octets() {
          Ok(())
        } else {
          entry.recv_body.check_complete()
        }
      });
      if entry.abandoned {
        entry.peer_closed = true;
        if let Err(e) = fin {
          let mapped = Self::map_stream_fin_error(e);
          self.fail_or_reset_stream(id, mapped);
          return Err(Error::Protocol(mapped));
        }
        if !Mo::IS_TUNNEL {
          let send_state = self.streams.get(id).map(|e| (e.send, e.observed));
          if matches!(send_state, Some((SendState::Closed, _))) {
            self.remove_stream(id);
          } else if !Ro::IS_CLIENT && matches!(send_state, Some((SendState::Idle, false))) {
            self.reset_live_stream(id, H3Error::RequestRejected.code());
          }
        }
        return Ok(());
      }
      return match fin {
        Ok(()) => {
          if Mo::IS_TUNNEL {
            // The per-stream markers live on the entry and `self.events` is a disjoint
            // field, so the tunnel half-close is surfaced / deferred exactly once here.
            if entry.established {
              if !entry.peer_closed {
                entry.peer_closed = true;
                let _ = self.events.push_lifecycle(Event::PeerClosed);
              }
            } else {
              entry.peer_fin_pending = true;
            }
          } else {
            entry.peer_closed = true;
            let local_closed = entry.send == SendState::Closed;
            // Retire only once the LOCAL send half is also closed (full close); a
            // half-closed stream may still send locally, so keep its entry until then.
            if local_closed {
              self.remove_stream(id);
            }
          }
          Ok(())
        }
        // A FIN with no completed leading message — before any HEADERS or after ONLY
        // interim 1xx leading sections (`RequestIncomplete` on a server, mapped to
        // `MessageError` on any client per RFC 9114 §8.1) — a body short of its
        // `Content-Length` (`MessageError`), or mid-frame (`FrameError`), scoped by
        // `Mo::IS_TUNNEL`: connection-fatal on the tunnel (make it terminal so a later
        // send is rejected, signalled once), a stream-scoped reset on a general
        // connection (RFC 9114 §4.1.2 — free + `RESET_STREAM`, connection live).
        Err(e) => {
          entry.peer_closed = true;
          let mapped = Self::map_stream_fin_error(e);
          self.fail_or_reset_stream(id, mapped);
          Err(Error::Protocol(mapped))
        }
      };
    }
    // An id with no request entry resolves identically to `RESET_STREAM` (by its type),
    // so the shared body keeps the FIN and reset matrices from drifting.
    self.resolve_absent_close(id, true)
  }

  /// Resolves the close of an id with no request entry by its QUIC type. For a FIN,
  /// the result is [`handle_stream_fin`](Self::handle_stream_fin)'s answer; a reset
  /// ignores it.
  fn resolve_absent_close(&mut self, id: StreamId, is_fin: bool) -> Result<(), Error>
  where
    EventBuf: AsMut<[Option<Event>]>,
    UniBuf: AsMut<[UniSlot]>,
  {
    match absent_stream(Ro::IS_CLIENT, id.get()) {
      AbsentStream::Uni => self.resolve_non_request_close(id, is_fin),
      AbsentStream::Spent => {
        self.pending_resets.clear_stop(id);
        Err(Error::Closed)
      }
      AbsentStream::ServerBidi => {
        self.fail(H3Error::StreamCreation);
        Err(Error::Protocol(H3Error::StreamCreation))
      }
    }
  }

  fn resolve_non_request_close(&mut self, id: StreamId, is_fin: bool) -> Result<(), Error>
  where
    EventBuf: AsMut<[Option<Event>]>,
    UniBuf: AsMut<[UniSlot]>,
  {
    // Clear any pending `STOP_SENDING` for this peer-initiated uni stream now
    // that the peer's sending half has ended (RFC 9000 §3.5).
    self.pending_resets.clear_stop(id);
    self.clear_push_stop_abort(id);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let was_ignored_push = Ro::IS_CLIENT
      && self
        .extras
        .as_deref_mut()
        .and_then(|ex| ex.push.as_deref_mut())
        .is_some_and(|p| p.clear_ignored_push_stream(id));
    // An outbound critical stream we opened (tracked in `roles`, not `uni`):
    // closing it is a closed-critical-stream connection error (terminal).
    if self.role_of(id).is_some_and(is_critical_role) {
      self.fail(H3Error::ClosedCriticalStream);
      return Err(Error::Protocol(H3Error::ClosedCriticalStream));
    }
    // An inbound (peer-opened) uni stream tracked in the `uni` table. Resolve the
    // outcome from its state, then free its slot for every case here: a critical
    // close fails the connection (so the slot is moot), a FIN mid-Push-ID header
    // is `H3_FRAME_ERROR` (RFC 9114 §7.1), and closed Ignored / Pending / reset
    // PushIdPending streams release their capacity cleanly.
    if let Some(state) = self.take_uni_state(id) {
      match state {
        UniState::Classified(UniRole::ControlIn | UniRole::QpackEncIn | UniRole::QpackDecIn) => {
          self.fail(H3Error::ClosedCriticalStream);
          return Err(Error::Protocol(H3Error::ClosedCriticalStream));
        }
        UniState::PushIdPending { .. } if is_fin => {
          self.fail(H3Error::FrameError);
          return Err(Error::Protocol(H3Error::FrameError));
        }
        UniState::PushIdPending { .. } => {
          // Server reset an inbound push stream mid-Push-ID varint: emit QPACK
          // StreamCancellation so the peer can release any dynamic references
          // encoded for this push stream (RFC 9204 §2.2.2.2).
          self.qpack_cancel_inbound_stream(id);
        }
        UniState::Pending { .. } if !is_fin && self.client_push_enabled() => {
          // An unclassified server uni stream reset while push is enabled may
          // have been a push stream carrying dynamic field sections.
          self.qpack_cancel_inbound_stream(id);
        }
        UniState::Pending { .. } | UniState::Classified(UniRole::Ignored) => {}
      }
    } else {
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      if !was_ignored_push
        && !is_fin
        && Ro::IS_CLIENT
        && self.client_push_enabled()
        && is_server_uni(id.get())
      {
        // QUIC can deliver RESET_STREAM for a server-initiated uni stream before
        // any bytes reach the client (no `uni` slot yet). When push is enabled,
        // the stream may have carried dynamic push headers, so emit Stream
        // Cancellation (RFC 9204 §2.2.2.2). Local and known critical streams were
        // already filtered out by `role_of` and `take_uni_state` above.
        self.qpack_cancel_inbound_stream(id);
      }
      // A client push stream we refused or cancelled: its message was never taken.
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      if was_ignored_push {
        return Err(Error::Closed);
      }
    }
    // Otherwise `id` is unknown / untracked: ignore it (no panic).
    Ok(())
  }

  /// Removes `id`'s entry from the `uni` table, returning its [`UniState`] if it
  /// was tracked. Used on FIN to both inspect the closed inbound uni stream's role
  /// and release its tracking slot in one step — so a closed GREASE / extension or
  /// still-`Pending` stream frees its capacity (it can no longer send bytes, so it
  /// need not be retained), and a closed critical stream's now-moot slot is
  /// reclaimed while the connection fails.
  fn take_uni_state(&mut self, id: StreamId) -> Option<UniState>
  where
    UniBuf: AsMut<[UniSlot]>,
  {
    let slot = self
      .uni
      .as_mut()
      .iter_mut()
      .find(|s| matches!(s.entry, Some(e) if e.id == id))?;
    slot.entry.take().map(|e| e.state)
  }

  /// The next queued transmit (bytes the driver must write on a QUIC stream),
  /// or `None` if the queue is empty.
  ///
  /// Inert once `Failed`: a terminal connection emits NO transmit. The terminal
  /// [`Event::ConnError`] from [`poll_event`](Self::poll_event) is the connection's
  /// last observable output, so stale outbound bytes queued before a no-return fatal
  /// path (DATA / an `OpenRequest` enqueued while `Open`) must not still be written
  /// after the failure. This mirrors the inbound `Failed` no-op in
  /// [`handle_stream`](Self::handle_stream): once `Failed` the connection is fully
  /// terminal-priority on BOTH directions. `Closing` is NOT short-circuited — a
  /// graceful close still flushes queued bytes, the deferred close FIN, and a GOAWAY
  /// still pending from [`goaway`](Self::goaway).
  ///
  /// Lending: the returned [`Transmit`] borrows the connection's transmit ring
  /// and is valid until the next `poll_transmit`.
  ///
  /// Reset ordering & LIVENESS: a stream reset is a per-stream control SIGNAL, not
  /// bytes. Pending `RESET_STREAM` aborts — and the `STOP_SENDING` that follows one for
  /// a request rejected after our GOAWAY — come from the dedicated reset channel and are
  /// emitted FIRST, one per call, in bounded bursts before yielding a turn to ready
  /// GOAWAY or byte-ring traffic so sustained cancellations cannot starve live streams
  /// or shutdown, and unconditionally when nothing else is ready: an abort is never
  /// gated by ring slot capacity, so `poll_transmit` can ALWAYS emit a recorded abort
  /// and can NEVER return `None` while one is pending. This dissolves the whole
  /// reset-stranding class (a full ring, tombstone ordering, a held front transmit) by
  /// construction. The stream's stale queued DATA was already purged from the ring when
  /// the reset was recorded (and re-asserted by the reconcile below), so the abort
  /// supersedes — never trails — it.
  pub fn poll_transmit(&mut self) -> Option<Transmit<'_>>
  where
    TxBuf: AsRef<[u8]> + AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    // Reconcile any deferred stream-scoped reset (free the slot + purge the stream's
    // queued DATA) BEFORE the `Failed` guard, so a condemned stream reads as gone and no
    // stale same-stream DATA is yielded. A stream reset does not fail the connection, so
    // this runs on a live (non-`Failed`) connection.
    self.reconcile_qpack_decoder_error();
    self.reconcile_pending_resets();
    if self.phase.is_failed() {
      self.last_tx = LastTransmit::None;
      return None;
    }
    // Acknowledge ONLY the transmit returned by the previous `poll_transmit` BEFORE
    // emitting any signal or frame, so an implicitly acknowledged byte-ring or GOAWAY
    // transmit is retired before a reset/stop signal returns (and a `consume_transmit(0)`
    // on that empty signal can never rewind the retired frame).
    let prev_tx = self.last_tx;
    let mut made_progress = false;
    match prev_tx {
      LastTransmit::None | LastTransmit::Signal => {}
      LastTransmit::GoAway => {
        made_progress = self.goaway_tx.reclaim();
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      LastTransmit::CancelPush => {
        if let Some(push) = self
          .extras
          .as_deref_mut()
          .and_then(|ex| ex.push.as_deref_mut())
        {
          made_progress = push.reclaim_cancel_push();
        }
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      LastTransmit::QpackEnc => {
        if let Some(q) = self.qpack_mut() {
          made_progress = q.encoder.out.reclaim();
          q.encoder.commit_tx_insert_count();
        }
        self.flush_qpack_deferred_decoder(None);
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      LastTransmit::QpackDec => {
        if let Some(q) = self.qpack_mut() {
          made_progress = q.decoder.out.reclaim();
        }
      }
      LastTransmit::Ring => {
        let completion = self.tx.reclaim();
        made_progress = completion.implicit_ack;
        self.apply_tx_completion(completion);
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        self.flush_qpack_deferred_decoder(None);
      }
    }
    self.last_tx = LastTransmit::None;
    self.reconcile_qpack_decoder_error();
    if self.phase.is_failed() {
      return None;
    }
    if made_progress {
      self.clear_tx_stalls();
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if let Some(q) = self.qpack_mut()
      && !q.replay_buf.is_empty()
    {
      q.replay_buf.clear();
      if q.replay_buf.capacity() > 4096 {
        q.replay_buf.shrink_to(4096);
      }
    }
    // Defer withdrawal of an already-polled zero-progress `OpenRequest` until here so a
    // driver that allocated the stream before GOAWAY / `consume_transmit(0)` can still
    // call `provide_stream` beforehand and bind the HEADERS to `Existing(id)`.
    if Ro::IS_CLIENT
      && self.going_away()
      && self.tunnel_id.is_none()
      && self.tx.withdraw_unstarted_front_open_request()
    {
      self.request_sent = false;
      self.tunnel_request_datagrams = false;
      self.tunnel_request_unknown_protocol = false;
    }
    // The same second look for a server's promises: one lent out when the peer's
    // GOAWAY arrived, and then not written at all (`consume_transmit(0)`), is withdrawn
    // here, so it never goes out after the GOAWAY (RFC 9114 §5.2).
    if !Ro::IS_CLIENT && self.peer_goaway().is_some() {
      self.withdraw_unstarted_server_pushes();
    }
    // Drop any leading tombstones when no byte-ring transmit is in flight, then retry a
    // deferred close FIN so ring availability is current before scheduling below.
    self.tx.reclaim_tombstones();
    if self.setup_queued && !self.local_settings_sent && !self.tx.has_control_setup() {
      self.local_settings_sent = true;
    }
    self.try_send_fin();
    let control = self.control_out_id();
    let goaway_ready =
      control.is_some() && self.goaway_tx.is_pending() && !self.tx.has_control_setup();
    let ring_ready = self.tx.has_live();
    let setup_unstalled = self.tx.front_is_unstalled_setup();
    // Check dynamic QPACK state and pending buffers BEFORE scanning the ring
    // for setup roles so static-only connections perform zero extra ring walks.
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let (
      qpack_enc_id,
      qpack_enc_elig,
      qpack_enc_stalled,
      qpack_dec_id,
      qpack_dec_elig,
      qpack_dec_stalled,
    ) = if let Some(q) = self.qpack_ref() {
      let enc_has = q.encoder.out.has_pending();
      let dec_has = q.decoder.out.has_pending();
      let enc_id = if enc_has {
        self.qpack_enc_out_id()
      } else {
        None
      };
      let dec_id = if dec_has {
        self.qpack_dec_out_id()
      } else {
        None
      };
      let enc_elig =
        enc_id.is_some() && !setup_unstalled && !self.tx.has_setup_role(StreamRole::QpackEncOut);
      let dec_elig =
        dec_id.is_some() && !setup_unstalled && !self.tx.has_setup_role(StreamRole::QpackDecOut);
      (
        enc_id,
        enc_elig,
        q.encoder.out.is_stalled(),
        dec_id,
        dec_elig,
        q.decoder.out.is_stalled(),
      )
    } else {
      (None, false, false, None, false, false)
    };
    // Serialize writes on `ControlOut` across `goaway_tx` and the byte ring:
    // once a control-stream frame from either channel has made positive write
    // progress (`consumed > 0`), it MUST finish before another control-stream
    // frame is yielded (even after a zero-progress retry). A stalled partial
    // GOAWAY may still yield to a DIFFERENT stream (QPACK streams or another
    // stream in the byte ring).
    let ring_front_on_control = control.is_some_and(|c| self.tx.front_targets_stream(c));
    let ring_partial_control = control.is_some_and(|c| self.tx.front_is_partial_on_stream(c));
    let goaway_partial = self.goaway_tx.has_progress();
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let (cancel_ready, cancel_partial, cancel_stalled) =
      self.push_ref().map_or((false, false, false), |p| {
        (
          control.is_some() && !self.tx.has_control_setup() && p.has_pending_cancel_push(),
          p.cancel_push_has_progress(),
          p.cancel_push_is_stalled(),
        )
      });
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    let cancel_partial = false;
    let goaway_elig = goaway_ready && !ring_partial_control && !cancel_partial && !setup_unstalled;
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let cancel_elig = cancel_ready && !ring_partial_control && !goaway_partial && !setup_unstalled;
    let ring_elig = ring_ready && !((goaway_partial || cancel_partial) && ring_front_on_control);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let data_or_goaway_ready =
      goaway_elig || cancel_elig || qpack_enc_elig || qpack_dec_elig || ring_elig;
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    let data_or_goaway_ready = goaway_elig || ring_elig;
    // Stream-abort signals (required resets and peer cancellations first, then
    // best-effort GOAWAY rejections) take priority over GOAWAY and byte-ring traffic in
    // bounded bursts (`RESET_SIGNAL_BURST`) while either has work ready so sustained
    // resets cannot starve GOAWAY or writable streams. Required channels are strictly
    // FIFO internally and alternate 1:1 via `prefer_peer_cancel`.
    if self.reset_signal_streak < RESET_SIGNAL_BURST || !data_or_goaway_ready {
      let signal = self
        .pop_required_reset()
        .or_else(|| self.pending_resets.pop_best_effort());
      if let Some(kind) = signal {
        self.reset_signal_streak = if data_or_goaway_ready {
          self.reset_signal_streak.saturating_add(1)
        } else {
          0
        };
        self.last_tx = LastTransmit::Signal;
        return Some(Transmit::new(kind, &[], false));
      }
    }
    // Two-pass fair channel selection across independent transmit streams:
    // Pass 1 picks the highest-priority UNSTALLED eligible channel so a
    // flow-controlled stream (`consume_transmit(0)`) never starves independent
    // writable streams (e.g. QPACK decoder feedback), while bounding:
    // - consecutive QPACK transmits ahead of a writable `TxRing` (`QPACK_TX_BURST`),
    //   preserved across GOAWAY retries so a stalled GOAWAY cannot reset it; and
    // - consecutive `QpackEnc` transmits ahead of writable `QpackDec`
    //   (`QPACK_ENC_DEC_BURST`), tracked independently of `TxRing` turns so
    //   continuous encoder writes cannot starve decoder feedback.
    // Pass 2 rotates round-robin when every eligible channel is stalled.
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    const QPACK_TX_BURST: u8 = 4;
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    const QPACK_ENC_DEC_BURST: u8 = 2;
    #[derive(Clone, Copy)]
    enum TxPick {
      GoAway,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      CancelPush,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      QpackEnc,
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      QpackDec,
      Ring,
    }
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let ring_unstalled = ring_elig && !self.tx.is_stalled();
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let enc_unstalled = qpack_enc_elig && !qpack_enc_stalled;
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let dec_unstalled = qpack_dec_elig && !qpack_dec_stalled;
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let yield_qpack_to_ring = ring_unstalled
      && self
        .qpack_ref()
        .is_some_and(|q| q.qpack_tx_streak >= QPACK_TX_BURST);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let yield_enc_to_dec = dec_unstalled
      && self
        .qpack_ref()
        .is_some_and(|q| q.qpack_enc_streak >= QPACK_ENC_DEC_BURST);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    let pick = if goaway_elig && !self.goaway_tx.is_stalled() {
      Some(TxPick::GoAway)
    } else if cancel_elig && !cancel_stalled {
      Some(TxPick::CancelPush)
    } else if yield_qpack_to_ring {
      Some(TxPick::Ring)
    } else if yield_enc_to_dec {
      Some(TxPick::QpackDec)
    } else if enc_unstalled {
      Some(TxPick::QpackEnc)
    } else if dec_unstalled {
      Some(TxPick::QpackDec)
    } else if ring_unstalled {
      Some(TxPick::Ring)
    } else {
      let start = self.qpack_ref().map_or_else(
        || match prev_tx {
          LastTransmit::GoAway => 1u8,
          LastTransmit::CancelPush => 2u8,
          LastTransmit::QpackEnc => 3u8,
          LastTransmit::QpackDec => 4u8,
          _ => 0u8,
        },
        |q| q.stall_rr,
      );
      let mut chosen = None;
      for step in 0..5u8 {
        let mut idx = start.wrapping_add(step);
        while idx >= 5 {
          idx = idx.saturating_sub(5);
        }
        let cand = match idx {
          0 if goaway_elig => Some(TxPick::GoAway),
          1 if cancel_elig => Some(TxPick::CancelPush),
          2 if qpack_enc_elig => Some(TxPick::QpackEnc),
          3 if qpack_dec_elig => Some(TxPick::QpackDec),
          4 if ring_elig => Some(TxPick::Ring),
          _ => None,
        };
        if cand.is_some() {
          chosen = cand;
          break;
        }
      }
      chosen
    };
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    let pick = if goaway_elig && !self.goaway_tx.is_stalled() {
      Some(TxPick::GoAway)
    } else if ring_elig && !self.tx.is_stalled() {
      Some(TxPick::Ring)
    } else if prev_tx == LastTransmit::GoAway {
      if ring_elig {
        Some(TxPick::Ring)
      } else if goaway_elig {
        Some(TxPick::GoAway)
      } else {
        None
      }
    } else if goaway_elig {
      Some(TxPick::GoAway)
    } else if ring_elig {
      Some(TxPick::Ring)
    } else {
      None
    };
    match pick {
      Some(TxPick::GoAway) => {
        if let Some(control) = control {
          self.reset_signal_streak = 0;
          #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
          if let Some(q) = self.qpack_mut() {
            q.stall_rr = 1;
          }
          self.last_tx = LastTransmit::GoAway;
          return self.goaway_tx.poll(control);
        }
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      Some(TxPick::CancelPush) => {
        if let Some(control) = control {
          self.reset_signal_streak = 0;
          if let Some(q) = self.qpack_mut() {
            q.stall_rr = 2;
          }
          self.last_tx = LastTransmit::CancelPush;
          return self
            .extras
            .as_deref_mut()
            .and_then(|ex| ex.push.as_deref_mut())
            .and_then(|p| p.poll_cancel_push(control));
        }
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      Some(TxPick::QpackEnc) => {
        if let Some(enc_id) = qpack_enc_id {
          self.reset_signal_streak = 0;
          self.last_tx = LastTransmit::QpackEnc;
          return self
            .extras
            .as_deref_mut()
            .and_then(HeapExtras::qpack_mut)
            .and_then(|q| {
              q.stall_rr = 3;
              q.qpack_tx_streak = if ring_unstalled {
                q.qpack_tx_streak.saturating_add(1)
              } else {
                0
              };
              q.qpack_enc_streak = if dec_unstalled {
                q.qpack_enc_streak.saturating_add(1)
              } else {
                0
              };
              q.encoder.out.poll()
            })
            .map(|slice| Transmit::new(StreamKind::Existing(enc_id), slice, false));
        }
      }
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      Some(TxPick::QpackDec) => {
        if let Some(dec_id) = qpack_dec_id {
          self.reset_signal_streak = 0;
          self.last_tx = LastTransmit::QpackDec;
          return self
            .extras
            .as_deref_mut()
            .and_then(HeapExtras::qpack_mut)
            .and_then(|q| {
              q.stall_rr = 4;
              q.qpack_tx_streak = if ring_unstalled {
                q.qpack_tx_streak.saturating_add(1)
              } else {
                0
              };
              q.qpack_enc_streak = 0;
              q.decoder.out.poll()
            })
            .map(|slice| Transmit::new(StreamKind::Existing(dec_id), slice, false));
        }
      }
      Some(TxPick::Ring) => {
        self.reset_signal_streak = 0;
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        if let Some(q) = self.qpack_mut() {
          q.stall_rr = 0;
          q.qpack_tx_streak = 0;
        }
        self.last_tx = LastTransmit::Ring;
        return self.tx.poll();
      }
      None => {}
    }
    // Nothing is pending: the signal block above is skipped only when a channel
    // is eligible, and then one of the arms above returns. So `poll_transmit`
    // never reports idle while a signal or frame is pending.
    self.reset_signal_streak = 0;
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if let Some(q) = self.qpack_mut() {
      q.qpack_tx_streak = 0;
      q.qpack_enc_streak = 0;
    }
    None
  }

  /// Read-only send-eligibility predicate for stream `id`, shared across
  /// [`max_datagram_payload_size`](Self::max_datagram_payload_size),
  /// `guard_send_datagram`, and `poll_datagram`.
  fn stream_can_send_datagrams(&self, id: StreamId) -> bool {
    if !self.can_send_datagrams() || self.pending_resets.contains(id) {
      return false;
    }
    self.streams.get(id).is_some_and(|entry| {
      !entry.is_cancel_pending()
        && !entry.abandoned
        && entry.datagrams.is_enabled()
        && entry.send.can_send_body()
    })
  }

  /// Maximum RFC 9297 HTTP Datagram payload byte length (excluding the leading
  /// 1-byte minimum QUIC `DATAGRAM` frame type and the Quarter Stream ID
  /// varint) that fits within the peer's QUIC `max_datagram_frame_size` on
  /// request stream `id`, or `None` if datagrams cannot currently be sent on
  /// `id` (connection closed/unnegotiated, stream absent/pending-reset/closed,
  /// stream not datagram-eligible, or stream send half not accepting body).
  pub fn max_datagram_payload_size(&self, id: StreamId) -> Option<usize> {
    if !self.stream_can_send_datagrams(id) {
      return None;
    }
    let qsid = crate::datagram::quarter_stream_id(id).ok()?;
    let budget = Self::usable_datagram_data(self.peer_max_datagram_size);
    budget.checked_sub(varint::len_of(qsid))
  }

  /// Explicitly enables RFC 9297 HTTP Datagrams on live request stream `id`
  /// for HTTP/3 extensions that define datagram semantics without using
  /// recognized Extended CONNECT datagram protocols (`"connect-udp"` /
  /// `"connect-ip"`, which are enabled automatically).
  ///
  /// Returns [`Error::DatagramUnsupported`] if a non-2xx final response has
  /// already terminally rejected datagrams on `id`, and [`Error::Closed`] if
  /// the connection or stream is closed/abandoned.
  pub fn enable_stream_datagrams(&mut self, id: StreamId) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_pending_resets();
    if self.is_terminal() {
      return Err(Error::Closed);
    }
    let Some(entry) = self.streams.get_mut(id) else {
      return Err(Error::Closed);
    };
    if entry.is_cancel_pending() || entry.abandoned {
      return Err(Error::Closed);
    }
    if entry.is_push || entry.datagrams.is_rejected() {
      return Err(Error::DatagramUnsupported);
    }
    if !entry.datagrams.is_enabled() {
      entry.datagrams = DatagramState::EnabledExplicit;
    }
    Ok(())
  }

  /// Feeds an inbound QUIC `DATAGRAM` frame payload (RFC 9221) into the HTTP/3
  /// connection state machine, validating RFC 9297 framing and associating the
  /// datagram with a live, datagram-eligible client-initiated bidirectional
  /// request stream.
  ///
  /// - Once `Failed`, ignores the datagram and returns `Ok(None)`.
  /// - Unsolicited datagrams (before [`start`](Self::start) or without
  ///   [`enable_h3_datagram`](Self::enable_h3_datagram)), datagrams exceeding
  ///   the usable RFC 9221 `local_max_datagram_size - 1` data ceiling, and
  ///   malformed/truncated/overflowing Quarter Stream IDs fail the connection
  ///   with [`H3Error::DatagramError`].
  /// - Valid datagrams targeting an unknown, closed, peer-half-closed
  ///   (`FIN`/`RESET`), cancelled, abandoned, or pre-header server stream (as
  ///   well as Extended CONNECT requests with an unknown `:protocol` before the
  ///   final response, or late in-flight client datagrams on a server stream
  ///   after a non-2xx rejection of a datagram-enabled request) are silently
  ///   discarded (`Ok(None)`) per RFC 9297 §2.1.
  /// - Valid datagrams targeting a request whose headers do not define HTTP
  ///   Datagram semantics (such as an ordinary `GET`, `"websocket"` Extended
  ///   CONNECT, an unknown `:protocol` after a final response without
  ///   [`enable_stream_datagrams`](Self::enable_stream_datagrams), or a client
  ///   stream after a non-2xx rejection) abort with [`H3Error::DatagramError`]
  ///   per RFC 9297 §2: in [`General`] mode only that stream is reset (its
  ///   abort is queued on [`poll_transmit`](Self::poll_transmit)), the
  ///   connection stays live, and this method returns `Ok(None)`; in [`Tunnel`]
  ///   mode the connection fails and this method returns
  ///   `Err(H3Error::DatagramError)`.
  pub fn handle_datagram<'a>(
    &mut self,
    datagram: &'a [u8],
  ) -> Result<Option<crate::datagram::HttpDatagram<'a>>, H3Error>
  where
    EventBuf: AsMut<[Option<Event>]>,
    TxBuf: AsMut<[u8]>,
  {
    self.reconcile_pending_resets();
    if self.phase.is_failed() {
      return Ok(None);
    }
    if !self.setup_queued || !self.can_receive_datagrams() {
      self.fail(H3Error::DatagramError);
      return Err(H3Error::DatagramError);
    }
    if datagram.len() > Self::usable_datagram_data(self.local_max_datagram_size) {
      self.fail(H3Error::DatagramError);
      return Err(H3Error::DatagramError);
    }
    let Ok(decoded) = crate::datagram::decode_http_datagram(datagram) else {
      self.fail(H3Error::DatagramError);
      return Err(H3Error::DatagramError);
    };
    let sid = decoded.stream_id();
    let Some(entry) = self.streams.get(sid) else {
      return Ok(None);
    };
    if entry.is_cancel_pending() || entry.abandoned || entry.peer_closed || entry.peer_fin_pending {
      return Ok(None);
    }
    // On a server, datagrams may arrive ahead of request HEADERS due to QUIC
    // stream/datagram reordering; silently discard until request headers are
    // known, independently of datagram eligibility (RFC 9297 §2.1).
    if !Ro::IS_CLIENT {
      let headers_known = entry.observed || entry.fsm.as_ref().is_some_and(Stream::headers_seen);
      if !headers_known {
        return Ok(None);
      }
    }
    match entry.datagrams {
      DatagramState::EnabledProtocol | DatagramState::EnabledExplicit => Ok(Some(decoded)),
      DatagramState::PendingUnknownProtocol => {
        // Extended CONNECT with an unknown `:protocol` token: drop datagrams
        // silently until the final response is sent/seen unless the driver
        // explicitly opts in via `enable_stream_datagrams` (RFC 9297 §2).
        Ok(None)
      }
      DatagramState::RejectedAfterEnabled if !Ro::IS_CLIENT => {
        // Late in-flight optimistic client datagrams after a server non-2xx
        // rejection are discarded silently without resetting our own response
        // stream (RFC 9297 §2.1).
        Ok(None)
      }
      DatagramState::Disabled
      | DatagramState::RejectedClosed
      | DatagramState::RejectedAfterEnabled => {
        // Request semantics do not permit HTTP Datagrams on this stream (or
        // peer sent datagrams on a rejected tunnel): abort with 0x33 per
        // RFC 9297 §2. In `General` mode this is stream-scoped (the reset is
        // already queued and the connection stays live), so return `Ok(None)`.
        self.fail_or_reset_stream(sid, H3Error::DatagramError);
        if self.phase.is_failed() {
          Err(H3Error::DatagramError)
        } else {
          Ok(None)
        }
      }
    }
  }

  /// Read-only validation of outbound HTTP/3 Datagram preconditions for `id`
  /// and `payload_len`, returning the exact wire byte length
  /// `[Quarter Stream ID][payload]`.
  fn guard_send_datagram(&self, id: StreamId, payload_len: usize) -> Result<usize, Error> {
    if !self.setup_queued || self.is_terminal() {
      return Err(Error::Closed);
    }
    if !self.can_receive_datagrams() {
      return Err(Error::DatagramUnsupported);
    }
    let Some(peer) = self.settings_peer else {
      return Err(Error::WouldBlock);
    };
    if !peer.enable_h3_datagram() || self.peer_max_datagram_size == 0 {
      return Err(Error::DatagramUnsupported);
    }
    if !self.local_settings_sent {
      return Err(Error::WouldBlock);
    }
    if self.pending_resets.contains(id) {
      return Err(Error::Closed);
    }
    let Some(entry) = self.streams.get(id) else {
      return Err(Error::Closed);
    };
    if entry.is_cancel_pending() || entry.abandoned || entry.send == SendState::Closed {
      return Err(Error::Closed);
    }
    if !entry.datagrams.is_enabled() {
      return Err(Error::DatagramUnsupported);
    }
    if !entry.send.can_send_body() {
      return Err(Error::Protocol(H3Error::FrameUnexpected));
    }
    let wire_len = match crate::datagram::encoded_len(id, payload_len) {
      Ok(n) => n,
      Err(crate::datagram::DatagramError::InvalidStreamId) => {
        return Err(Error::Protocol(H3Error::DatagramError));
      }
      Err(_) => return Err(Error::DatagramTooLarge),
    };
    if wire_len > Self::usable_datagram_data(self.peer_max_datagram_size) {
      return Err(Error::DatagramTooLarge);
    }
    Ok(wire_len)
  }

  /// Encodes an outbound RFC 9297 HTTP Datagram for request stream `id`
  /// directly into caller-provided `out`, returning the bytes written.
  ///
  /// Available on all feature tiers (including bare `no_std`, zero heap
  /// allocation). Enforces negotiation (`SETTINGS_H3_DATAGRAM` sent and
  /// received, plus peer QUIC `max_datagram_frame_size`), datagram-eligible
  /// live stream state, and RFC 9221 size bounds before writing.
  pub fn encode_datagram(
    &self,
    id: StreamId,
    payload: &[u8],
    out: &mut [u8],
  ) -> Result<usize, Error> {
    let wire_len = self.guard_send_datagram(id, payload.len())?;
    if out.len() < wire_len {
      return Err(Error::DatagramTooLarge);
    }
    crate::datagram::encode_http_datagram(id, payload, out).map_err(|_| Error::DatagramTooLarge)
  }

  /// Enqueues an outbound RFC 9297 HTTP Datagram for request stream `id` into
  /// the connection's bounded datagram queue for retrieval via
  /// `poll_datagram` (heap tiers).
  ///
  /// Returns [`Error::WouldBlock`] if local `SETTINGS` have not finished
  /// transmitting, peer `SETTINGS` have not arrived yet, or
  /// [`MAX_QUEUED_DATAGRAMS`] datagrams are already queued;
  /// [`Error::DatagramUnsupported`] if HTTP Datagrams are not negotiated or the
  /// request stream does not support datagrams; [`Error::DatagramTooLarge`] if
  /// the framed datagram exceeds the usable RFC 9221 transport budget; and
  /// [`Error::Closed`] if the connection or stream is closed.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn send_datagram(&mut self, id: StreamId, payload: &[u8]) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_pending_resets();
    let wire_len = self.guard_send_datagram(id, payload.len())?;
    if self
      .extras
      .as_deref()
      .is_some_and(|ex| ex.dgram_tx.len() >= MAX_QUEUED_DATAGRAMS)
    {
      return Err(Error::WouldBlock);
    }
    let mut buf = std::vec::Vec::new();
    buf
      .try_reserve_exact(wire_len)
      .map_err(|_| Error::DatagramTooLarge)?;
    buf.resize(wire_len, 0);
    let n = crate::datagram::encode_http_datagram(id, payload, &mut buf)
      .map_err(|_| Error::DatagramTooLarge)?;
    buf.truncate(n);
    let queue = &mut self
      .extras
      .get_or_insert_with(|| std::boxed::Box::new(HeapExtras::new()))
      .dgram_tx;
    queue.push_back((id, crate::backend::from_vec(buf)));
    Ok(())
  }

  /// Pops the next outbound QUIC `DATAGRAM` frame payload (already prefixed
  /// with its RFC 9297 Quarter Stream ID) queued by `send_datagram` (heap
  /// tiers).
  ///
  /// Clears stale queued datagrams when the connection is `Closing` or `Failed`,
  /// waits while local `SETTINGS` have not yet finished transmitting, and
  /// revalidates each queued packet against current stream send-side
  /// eligibility and the current RFC 9221 transport size ceiling (discarding
  /// stale or now-oversized packets while preserving FIFO order among eligible
  /// ones).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn poll_datagram(&mut self) -> Option<crate::backend::DataBuf> {
    if self.is_terminal() {
      self.clear_datagrams();
      return None;
    }
    if !self.local_settings_sent {
      return None;
    }
    let peer_ok = self.can_receive_datagrams()
      && self
        .settings_peer
        .as_ref()
        .is_some_and(Settings::enable_h3_datagram);
    let budget = if peer_ok {
      Self::usable_datagram_data(self.peer_max_datagram_size)
    } else {
      0
    };
    let Self {
      streams,
      pending_resets,
      extras,
      ..
    } = self;
    let queue = &mut extras.as_deref_mut()?.dgram_tx;
    while let Some((sid, data)) = queue.pop_front() {
      if pending_resets.contains(sid) || data.len() > budget {
        continue;
      }
      let eligible = streams.get(sid).is_some_and(|entry| {
        !entry.is_cancel_pending()
          && !entry.abandoned
          && entry.datagrams.is_enabled()
          && entry.send.can_send_body()
      });
      if eligible {
        return Some(data);
      }
    }
    None
  }

  /// Enqueues the control + QPACK setup streams: the control stream's type byte
  /// (`0x00`) followed by our SETTINGS frame, the QPACK encoder stream (`0x02`),
  /// and the QPACK decoder stream (`0x03`). Available for both roles.
  ///
  /// The client sends its CONNECT request separately with
  /// [`open_with`](Self::open_with), *after* the peer's SETTINGS arrive; the
  /// server accepts the peer's request with
  /// [`accept_with`](Self::accept_with). Drive the enqueued setup with
  /// [`poll_transmit`](Self::poll_transmit), opening each requested stream and
  /// reporting its id via [`provide_stream`](Self::provide_stream).
  ///
  /// Drives the `Created → Handshaking` transition. The setup is enqueued exactly
  /// once: a second `start` (already `Handshaking`/`Open`) is a no-op `Ok(())` (it
  /// must not open a duplicate control stream, which the peer would reject with
  /// `H3_STREAM_CREATION_ERROR`). Returns [`Error::Closed`] if the connection is
  /// already terminal (`Closing`/`Failed`).
  ///
  /// `start` is transactional: the three setup transmits go in together or not at
  /// all. If the transmit ring lacks three free slots it returns
  /// [`Error::WouldBlock`] having enqueued NOTHING and left the phase `Created`, so
  /// a retry sends exactly one setup sequence — never a partial-then-duplicate one
  /// (which would open duplicate critical streams). Normally `start` is the first
  /// call on an empty ring, so this never blocks; the guard just rules out the
  /// partial path. Drain the ring with [`poll_transmit`](Self::poll_transmit) and
  /// retry.
  pub fn start(&mut self) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
  {
    self.start_handshake()
  }

  /// Begins a graceful shutdown (RFC 9114 §5.2): sends a GOAWAY frame on our control
  /// stream and returns `Ok(Some(id))` with the identifier it carries, or `Ok(None)`
  /// when a server needs none (see below). GOAWAY by itself does not close the
  /// connection, so no phase changes: requests already accepted complete, and the
  /// driver closes the connection once they have (RFC 9114 §5.2 suggests
  /// `H3_NO_ERROR`).
  ///
  /// The identifier is the one the RFC asks of each role. RFC 9114 §5.2: "The server
  /// sends a client-initiated bidirectional stream ID; the client sends a push ID."
  ///
  /// - **Server:** the smallest client-initiated bidirectional stream ID above every
  ///   request stream it has accepted (provided and registered), so no accepted
  ///   request is at or above it — `0` if it accepted none. From then on each NEW
  ///   request stream at or above it is rejected — `RESET_STREAM` then `STOP_SENDING`,
  ///   both `H3_REQUEST_REJECTED` (RFC 9114 §4.1.1) — and never registered, while one
  ///   below it, opened before the client saw the GOAWAY, is still accepted. This reads
  ///   each [`StreamId`] as the QUIC stream ID (RFC 9000 §2.1).
  ///
  ///   The rejection's abort is best effort: RFC 9114 §5.2 asks for it with a SHOULD,
  ///   and the GOAWAY already tells the client that the request was not processed. So
  ///   when four other aborts are waiting to be sent, the reset channel's capacity, the
  ///   abort is dropped rather than fail the shutdown with `H3_EXCESSIVE_LOAD`, and a
  ///   queued one gives up its place to a required abort. The stream is rejected either
  ///   way: never registered, its late bytes and close absorbed.
  ///
  ///   If a request was accepted on the last client-initiated bidirectional stream ID,
  ///   2^62-4 (or on an id past it), no larger one exists: any GOAWAY would claim that
  ///   request unprocessed and invite a retry of a request that may already have run.
  ///   None is needed either. RFC 9114 §5.2: "If a client has consumed all available
  ///   bidirectional stream IDs with requests, the server need not send a GOAWAY
  ///   frame, since the client is unable to make further requests." So the server
  ///   sends none and returns `Ok(None)`, now and on every repeat.
  /// - **Client:** the smallest push ID above every promise and push stream it has
  ///   accepted, `0` if it accepted none. RFC 9114 §5.2: "This identifier MAY be zero
  ///   if no requests or pushes were processed." `Ok(None)` once the last push ID,
  ///   2^62-1, was accepted, since no larger one exists.
  ///   The client also opens no new request from then on (`open_with` /
  ///   `open_request` return [`Error::GoingAway`]); this endpoint has decided to stop
  ///   using the connection.
  ///
  /// The frame follows our SETTINGS on the control stream, so it waits until the
  /// driver has provided our control stream's id and the leading SETTINGS transmit
  /// has drained. It occupies its own dedicated slot rather than the byte transmit
  /// ring, so a full ring or a flow-controlled request/response stream cannot delay
  /// GOAWAY indefinitely, and [`poll_transmit`](Self::poll_transmit) schedules it
  /// once the control stream is ready. The shutdown itself — the identifier, the
  /// rejections, the refused requests — takes effect at once.
  ///
  /// Sent once: the identifier is fixed by the first call, which already sits above
  /// every request accepted, and a repeat returns it again and sends nothing. So
  /// this endpoint never sends a larger identifier than before, which RFC 9114 §5.2
  /// forbids. Allowed while `Closing` once [`start`](Self::start) has queued the setup
  /// (the control stream outlives a closed tunnel).
  ///
  /// Returns [`Error::Closed`] before `start` (no SETTINGS have gone out to precede
  /// it), while `Closing` after a `close()` that came before `start` (no control stream
  /// will ever carry it), and once the connection has `Failed`.
  pub fn goaway(&mut self) -> Result<Option<u64>, Error>
  where
    TxBuf: AsMut<[u8]>,
  {
    match self.phase {
      Phase::Created | Phase::Failed => return Err(Error::Closed),
      Phase::Closing if !self.setup_queued => return Err(Error::Closed),
      Phase::Handshaking | Phase::Open | Phase::Closing => {}
    }
    if let Some(id) = self.local_goaway.get() {
      return Ok(Some(id));
    }
    let id = if Ro::IS_CLIENT {
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      {
        match self.push_ref() {
          Some(p) => match p.client_goaway_id() {
            Some(pid) => pid,
            None => return Ok(None),
          },
          None => 0,
        }
      }
      #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
      {
        0
      }
    } else if self.request_ids_spent {
      return Ok(None);
    } else {
      self.accept_bound
    };
    let Some(encoded) = OptGoAwayId::some(id) else {
      return Ok(None);
    };
    self.local_goaway = encoded;
    self.goaway_tx.arm(id);
    self.withdraw_unstarted_open_requests();
    Ok(Some(id))
  }

  /// The next connection event, or `None` if there is none.
  ///
  /// The terminal [`Event::ConnError`] is delivered FIRST and supersedes everything
  /// else. It comes from the dedicated, non-droppable `conn_error` slot (set by the
  /// fail transition) rather than the bounded event queue, so it surfaces even if
  /// the queue was saturated when the connection failed. It is `take`n on return,
  /// so it is yielded exactly once.
  ///
  /// Once the connection is `Failed` it is terminal-priority: the fail transition
  /// already cleared the pending event queue (discarding stale nonfatal lifecycle
  /// events), the inbound guards keep a `Failed` connection inert, and a GOAWAY notice
  /// still owed is dropped here, so after the terminal `ConnError` every further
  /// `poll_event` is `None`. The driver therefore observes EXACTLY the terminal error —
  /// no stale `Established` / `PeerClosed` / `Reset` / `GoAway` ahead of or after it.
  ///
  /// Before any failure (the `conn_error` slot empty) this drains the lifecycle queue
  /// in FIFO order, then delivers an [`Event::GoAway`] if one is owed. That notice is
  /// kept apart from the caller-sized queue (`goaway_event_due`), so it never takes a
  /// slot a lifecycle event needs nor is lost to a full queue; it carries the peer's
  /// current, lowest identifier.
  pub fn poll_event(&mut self) -> Option<Event>
  where
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_qpack_decoder_error();
    if let Some(error) = self.conn_error.take() {
      return Some(Event::ConnError(error));
    }
    if self.phase.is_failed() {
      self.goaway_event_due = false;
      self.origin_event_due = None;
      self.max_push_id_event_due = false;
      self.clear_push_queues();
      self.clear_qpack_outbound();
      return None;
    }
    if self.goaway_event_due {
      if let Some(lifecycle) = self
        .events
        .pop_lifecycle()
        .or_else(|| self.pop_push_event())
        .or_else(|| self.pop_qpack_unblocked_event())
      {
        return Some(lifecycle);
      }
      self.goaway_event_due = false;
      return self.ctrl.goaway.get().map(Event::GoAway);
    }
    if let Some(event) = self.events.pop() {
      return Some(event);
    }
    if let Some(event) = self.pop_push_event() {
      return Some(event);
    }
    if let Some(event) = self.pop_qpack_unblocked_event() {
      return Some(event);
    }
    if let Some(info) = self.origin_event_due.take() {
      return Some(Event::Origin(info));
    }
    if self.max_push_id_event_due {
      self.max_push_id_event_due = false;
      return self.ctrl.peer_max_push_id.get().map(Event::MaxPushId);
    }
    None
  }
}

impl<'req, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, '_, '_, Server, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  Mo: Mode,
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Sends an RFC 9412 `ORIGIN` frame (`0x0c`) advertising `origins` on the
  /// server's control stream.
  ///
  /// Passing an empty iterator encodes a valid zero-length `ORIGIN` frame.
  /// Every entry is validated strictly with [`origin::is_valid_ascii_origin`],
  /// and total entries / bytes are bounded by [`origin::MAX_ORIGINS_PER_FRAME`]
  /// and [`origin::MAX_ORIGIN_PAYLOAD_LEN`].
  ///
  /// Returns:
  /// - [`Error::Closed`] when the connection is `Created`, `Closing`, or `Failed`;
  /// - [`Error::WouldBlock`] until the driver provides `StreamRole::ControlOut`
  ///   or while the transmit ring is full;
  /// - [`Error::Protocol`]`(`[`H3Error::FrameError`]`)` if an origin is invalid
  ///   or the encoded frame exceeds the configured bounds (local refusal; the
  ///   connection stays live).
  pub fn send_origin<'a, I>(&mut self, origins: I) -> Result<(), Error>
  where
    I: IntoIterator<Item = &'a str>,
    TxBuf: AsMut<[u8]>,
  {
    match self.phase {
      Phase::Created | Phase::Closing | Phase::Failed => return Err(Error::Closed),
      Phase::Handshaking | Phase::Open => {}
    }
    let Some(control) = self.control_out_id() else {
      return Err(Error::WouldBlock);
    };
    let mut origins = Some(origins);
    self
      .tx
      .enqueue(StreamKind::Existing(control), false, |out| {
        let iter = origins.take().ok_or(Error::Protocol(H3Error::FrameError))?;
        origin::encode_origin_frame(iter, out).map_err(|_| Error::Protocol(H3Error::FrameError))
      })
      .map_err(map_tx)
  }
}

impl<'req, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, '_, '_, Client, Mo, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  Mo: Mode,
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Configures whether this client ignores RFC 9412 `ORIGIN` frames as
  /// unknown/skipped (RFC 8336 §2.2: clients configured to use a proxy MUST
  /// ignore `ORIGIN` frames).
  ///
  /// When enabled, inbound `ORIGIN` frames after `SETTINGS` are skipped in O(1)
  /// memory without enforcing ORIGIN-specific payload caps, mutating
  /// [`peer_origins`](Self::peer_origins), or emitting [`Event::Origin`].
  pub fn set_ignore_origin(&mut self, ignore: bool) {
    self.ctrl.set_ignore_origin(ignore);
    if ignore {
      self.origin_event_due = None;
    }
  }

  /// Whether this client is configured to ignore RFC 9412 `ORIGIN` frames
  /// (RFC 8336 §2.2 proxy mode).
  pub const fn ignore_origin(&self) -> bool {
    self.ctrl.ignore_origin
  }

  /// Removes `origin` from this client's retained RFC 9412 peer-origin list
  /// (for instance, after receiving an HTTP `421 Misdirected Request` response
  /// per RFC 8336 §2.3), returning `true` if it was present.
  ///
  /// Because the core stores only origins advertised in `ORIGIN` frames, the
  /// driver must also track and remove the connection's initial origin (scheme
  /// `https`, SNI host, remote port) separately if a `421` targets it.
  /// Removing an origin frees its retained slot and lets a subsequent server
  /// `ORIGIN` frame re-advertise it visibly. Safe to call even while another
  /// `ORIGIN` frame is partially received across fragmented reads.
  pub fn remove_peer_origin(&mut self, origin: &str) -> bool
  where
    CtrlBuf: AsMut<[u8]>,
  {
    self.ctrl.remove_peer_origin(origin)
  }

  /// Sends an RFC 9218 `PRIORITY_UPDATE` frame (`0xf0700` for request streams,
  /// `0xf0701` for push streams) on the client's control stream.
  ///
  /// Returns:
  /// - [`Error::Closed`] when the connection is `Created`, `Closing`, or `Failed`;
  /// - [`Error::Protocol`]`(`[`H3Error::IdError`]`)` if a request target is not a
  ///   valid client-initiated bidirectional QUIC stream ID, or if a push target is
  ///   requested while server push is disabled;
  /// - [`Error::WouldBlock`] until the driver provides `StreamRole::ControlOut`
  ///   or while the transmit ring is full.
  pub fn send_priority_update(
    &mut self,
    target: PriorityTarget,
    priority: Priority,
  ) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
  {
    match self.phase {
      Phase::Created | Phase::Closing | Phase::Failed => return Err(Error::Closed),
      Phase::Handshaking | Phase::Open => {}
    }
    match target {
      PriorityTarget::Request(id) => {
        if !is_client_bidi(id.get()) || id.get() > varint::MAX {
          return Err(Error::Protocol(H3Error::IdError));
        }
      }
      PriorityTarget::Push(pid) => {
        // RFC 9218 §7.2: client may only send push PRIORITY_UPDATE for a Push ID
        // within the MAX_PUSH_ID it has advertised (General mode on heap tiers).
        #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
        let allowed = !Mo::IS_TUNNEL && {
          let prov = self.last_tx == LastTransmit::Ring && self.tx.provisional_front_max_push_id();
          self.push_ref().is_some_and(|p| {
            p.provisional_local_max_push_id(prov)
              .is_some_and(|max| pid <= max)
              && p.was_known_to_client(pid)
          })
        };
        #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
        let allowed = {
          let _ = pid;
          false
        };
        if !allowed {
          return Err(Error::Protocol(H3Error::IdError));
        }
      }
    }
    let Some(control) = self.control_out_id() else {
      return Err(Error::WouldBlock);
    };
    self
      .tx
      .enqueue(StreamKind::Existing(control), false, |out| {
        frame::encode_priority_update(target, priority, out)
          .map_err(|_| Error::Protocol(H3Error::FrameError))
      })
      .map_err(map_tx)
  }
}

impl<'req, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, '_, '_, Client, Tunnel, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Sends the CONNECT request HEADERS — call this AFTER the peer's SETTINGS have
  /// been received (i.e. [`peer_settings`](Connection::peer_settings) is `Some`).
  ///
  /// This is the [`Tunnel`]-marker analogue of the general [`General`]-marker
  /// [`open_request`](Connection::open_request): it opens a request stream with the
  /// same `write_headers_frame` encode+size-check, adding exactly one extra
  /// precondition — the Extended-CONNECT opt-in (`SETTINGS_ENABLE_CONNECT_PROTOCOL`,
  /// checked in `guard_open` where `open_request`'s `guard_open_request` does not) —
  /// and recording the resulting stream as the `tunnel_id`. The connection's [`Tunnel`]
  /// marker makes it connection-scoped: it establishes the whole connection
  /// ([`Event::Established`], `Phase::Open`) and a stream error on it is
  /// CONNECTION-fatal (one tunnel = one connection), where a general `open_request`
  /// stream establishes per-stream and resets per-stream (RFC 9114 §4.1.2). It also
  /// goes through the id-minting `OpenRequest` round-trip rather than taking a
  /// driver-supplied id.
  ///
  /// A client MUST NOT send a request carrying the `:protocol` pseudo-header
  /// before it has received `SETTINGS_ENABLE_CONNECT_PROTOCOL=1` (RFC 8441 §3 /
  /// RFC 9220), so the opt-in and the peer's `MAX_FIELD_SECTION_SIZE` are checked
  /// synchronously here at send time:
  ///
  /// - [`Error::Closed`] — the connection is already closing (a prior
  ///   [`close`](Connection::close), or a peer reset via
  ///   [`handle_stream_reset`](Connection::handle_stream_reset)), so the request
  ///   must not be sent. Terminal, mirroring [`accept_with`](Connection::accept_with).
  /// - [`Error::WouldBlock`] — the peer's SETTINGS have not arrived yet. Pump more
  ///   inbound bytes through [`handle_stream`](Connection::handle_stream) (so the
  ///   peer's control-stream SETTINGS are decoded) and retry.
  /// - [`Error::ExtendedConnectUnsupported`] — the peer did not advertise Extended
  ///   CONNECT. A valid refusal, not a connection error: the HTTP/3 connection
  ///   stays healthy and the driver reports tunnel-setup failure or falls back.
  /// - [`Error::FieldSectionTooLarge`] — the request's decoded field-section size
  ///   (the sum over every field of name length + value length + 32 bytes of
  ///   overhead, RFC 9114 §4.2.2) exceeds the peer's advertised
  ///   `MAX_FIELD_SECTION_SIZE`.
  /// - [`Error::GoingAway`] — before the request was sent, the peer sent a GOAWAY (see
  ///   [`peer_goaway`](Connection::peer_goaway)), so it must not be sent on this
  ///   connection (RFC 9114 §5.2), or this client began its own shutdown with
  ///   [`goaway`](Connection::goaway): open the tunnel on a new connection. A request
  ///   already sent is in transit and is not withdrawn; the repeat call stays the
  ///   no-op below.
  ///
  /// On success the request HEADERS frame is enqueued as an `OpenRequest`
  /// transmit; the driver pumps [`poll_transmit`](Connection::poll_transmit) to
  /// open the request stream and report its id via
  /// [`provide_stream`](Connection::provide_stream). Calling `open_with` again
  /// after the request was already sent is a no-op `Ok(())` (the request is sent
  /// exactly once).
  pub fn open_with<H: Headers + ?Sized>(&mut self, request: &H) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
  {
    let limit = match self.guard_open()? {
      SendGuard::AlreadyDone => return Ok(()),
      SendGuard::Proceed(limit) => limit,
    };
    // Encode and size-check the request HEADERS in a SINGLE traversal: the field
    // section is written into the transmit slot and its decoded size measured in
    // the one pass, then validated against the peer's MAX_FIELD_SECTION_SIZE. The
    // same pass accumulates the full structural scan (`MessageKind::Request`), so a
    // malformed CONNECT request (duplicate/misplaced pseudo, forbidden field, …) is
    // rejected before commit. On a too-large or malformed section the closure errors,
    // so the slot is discarded (never committed) and `request_sent` below is NOT
    // reached — the bytes we validated are exactly the bytes we would have sent.
    let request = OutboundValidator::new(request);
    self
      .tx
      .enqueue(StreamKind::OpenRequest, false, |out| {
        let frame_len = write_headers_frame(out, &request, limit)?;
        request.validate(MessageKind::Request)?;
        Ok(frame_len)
      })
      .map_err(map_tx)?;
    self.request_sent = true;
    self.tunnel_request_datagrams = request.is_datagram_protocol();
    self.tunnel_request_unknown_protocol = request.is_unknown_protocol();
    Ok(())
  }

  /// The single source of truth for `open_with`'s preconditions. Returns the
  /// resolved field-size limit to proceed, [`SendGuard::AlreadyDone`] for the
  /// idempotent already-sent case, or the appropriate `Err`. The phase decides
  /// the terminal / not-started cases; the data markers decide readiness.
  fn guard_open(&self) -> Result<SendGuard<Option<u64>>, Error> {
    match self.phase {
      // Terminal: a prior `close()` / reset / fatal error. Checked before the
      // readiness gate so a closed-and-not-yet-ready connection reports `Closed`,
      // not `WouldBlock`. Mirrors `accept_with`.
      Phase::Closing | Phase::Failed => Err(Error::Closed),
      // Setup (control + SETTINGS) must precede the CONNECT request: a request
      // ahead of `start` would put the CONNECT HEADERS on the wire before our
      // SETTINGS (RFC 8441 / RFC 9114 ordering). In practice the peer's SETTINGS
      // cannot arrive before our own `start`, so this only fires on misuse.
      Phase::Created => Err(Error::Closed),
      // During shutdown, an unbound zero-progress `OpenRequest` at the ring head is in
      // its deferred-withdrawal window: it may still bind via `provide_stream` before
      // the next `poll_transmit`, or be withdrawn by `poll_transmit`. Return
      // `WouldBlock` rather than falsely claiming idempotent success while its fate is
      // unsettled; once bound it returns `Ok(())`, once withdrawn `Err(GoingAway)`.
      Phase::Handshaking | Phase::Open
        if self.request_sent
          && self.going_away()
          && self.tunnel_id.is_none()
          && self.tx.has_unstarted_front_open_request() =>
      {
        Err(Error::WouldBlock)
      }
      // The request is sent exactly once; a repeat is a no-op (only reachable in a
      // non-terminal post-setup phase, so it never resends after a teardown).
      Phase::Handshaking | Phase::Open if self.request_sent => Ok(SendGuard::AlreadyDone),
      // RFC 9114 §5.2: "Endpoints MUST NOT initiate new requests or promise new pushes
      // on the connection after receipt of a GOAWAY frame from the peer." Whatever the
      // identifier, so this does not compare the (not yet known) stream id against it.
      // Definitive, so it is checked before the retriable SETTINGS gate below.
      Phase::Handshaking | Phase::Open if self.going_away() => Err(Error::GoingAway),
      Phase::Handshaking | Phase::Open => {
        // The peer's SETTINGS gate the request: the RFC 8441 opt-in and the peer's
        // MAX_FIELD_SECTION_SIZE are both checked synchronously here at send time.
        let settings = self.settings_peer.ok_or(Error::WouldBlock)?;
        if !settings.enable_connect_protocol() {
          return Err(Error::ExtendedConnectUnsupported);
        }
        Ok(SendGuard::Proceed(settings.max_field_section_size()))
      }
    }
  }
}

impl<'req, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, '_, '_, Client, General, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Opens a new request stream on the driver-minted QUIC bidi id `id`, registering
  /// its [`StreamEntry`] slot and enqueuing the request HEADERS as an `Existing(id)`
  /// transmit so the bytes flush on `id` via
  /// [`poll_transmit`](Connection::poll_transmit).
  ///
  /// This is the GENERAL request entry point (any HTTP request), distinct from the
  /// CONNECT-tunnel [`open_with`](Connection::open_with) in two ways:
  ///
  /// - **Id-explicit, no round-trip.** It mirrors
  ///   [`provide_stream`](Connection::provide_stream) ("ids are the driver's"): the
  ///   driver opens the QUIC stream first, then calls this with that id. There is no
  ///   `OpenRequest`/`provide_stream` round-trip and no single-outstanding-request
  ///   limit — call it repeatedly with DISTINCT ids for genuinely concurrent request
  ///   streams, each its own slot.
  /// - **Per-request Extended-CONNECT opt-in.** A normal request does not require
  ///   `SETTINGS_ENABLE_CONNECT_PROTOCOL`; an Extended CONNECT request
  ///   (`CONNECT` carrying `:protocol`) requires the peer to have advertised
  ///   `SETTINGS_ENABLE_CONNECT_PROTOCOL` enabled and returns
  ///   [`Error::ExtendedConnectUnsupported`] pre-commit otherwise (RFC 8441 §3 /
  ///   RFC 9220 §3). Both require a non-terminal post-setup phase and the peer's
  ///   SETTINGS for the `MAX_FIELD_SECTION_SIZE` size check.
  ///
  /// Transactional: it registers the stream entry AND enqueues its leading HEADERS
  /// together, or registers nothing. The transmit slot is preflighted before the entry
  /// is inserted, so a momentarily full ring returns [`Error::WouldBlock`] with no entry
  /// and no queued HEADERS for the proposed request, and the retry starts fresh. (The
  /// call may still have reconciled an unrelated deferred reset first, freeing that
  /// other stream's slot.) An entry therefore never lingers without its leading HEADERS
  /// queued, so a later [`send_data_on`](Connection::send_data_on) /
  /// [`send_trailers`](Connection::send_trailers) / [`finish`](Connection::finish)
  /// cannot put a body on the wire ahead of the HEADERS.
  ///
  /// Returns, when several apply, the first in this order:
  ///
  /// 1. [`Error::Closed`] — the connection is closing/failed, or setup has not run
  ///    (`Created`), so the request must not be sent (mirrors `open_with`).
  /// 2. [`Error::GoingAway`] — the peer sent a GOAWAY (see
  ///    [`peer_goaway`](Connection::peer_goaway)), so no new request may be opened on
  ///    this connection, whatever `id` is (RFC 9114 §5.2), or this client began its own
  ///    shutdown with [`goaway`](Connection::goaway). Nothing is registered or
  ///    enqueued; open the request on a new connection. Requests opened before the
  ///    GOAWAY are in transit and continue.
  /// 3. [`Error::WouldBlock`] — the peer's SETTINGS have not arrived yet: pump more
  ///    inbound bytes and retry.
  /// 4. [`Error::Protocol`]`(`[`H3Error::StreamCreation`]`)` — `id` is not a
  ///    client-initiated bidirectional stream ID, the only kind that carries a request
  ///    (RFC 9114 §6.1), refused before the call changes any state. No open on such an
  ///    id can succeed, so this permanent refusal comes before the transient full-ring
  ///    [`Error::WouldBlock`] below, and the caller does not retry an id that will
  ///    always fail.
  /// 5. [`Error::Protocol`]`(`[`H3Error::StreamCreation`]`)` — `id` cannot be opened
  ///    again, refused BEFORE any transmit (no HEADERS, no entry, no rollback):
  ///    - its abort is still pending: it was RESET (locally or rejected at capacity) and
  ///      that abort has not been polled yet. The request must be retried on a NEW id;
  ///      OR
  ///    - it is ALREADY a tracked LIVE request stream (a duplicate / retried open). Its
  ///      leading HEADERS are already enqueued and its send half-FSM is past `Idle`, so
  ///      opening it again would write a SECOND leading field section onto the same
  ///      QUIC stream (an invalid `HEADERS HEADERS DATA` sequence, RFC 9114 §4.1).
  /// 6. [`Error::WouldBlock`] — the transmit ring is momentarily full: drain it with
  ///    [`poll_transmit`](Connection::poll_transmit) and retry. Nothing is registered,
  ///    so the retry is a clean re-open.
  /// 7. [`Error::FieldSectionTooLarge`] — the request's decoded field-section size
  ///    exceeds the peer's advertised `MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2), or the
  ///    encoded section does not fit a transmit slot, which applies even when the peer
  ///    advertised no limit. At the same point a malformed request section is refused
  ///    with [`Error::Protocol`]`(`[`H3Error::MessageError`]`)`, and an error from the
  ///    `headers` supplier itself is returned unchanged. The HEADERS are encoded and
  ///    validated BEFORE the stream is registered, so any of these failures leaves no
  ///    entry and does not consume the construction-time recv-buffer seed.
  /// 8. [`Error::Protocol`]`(`[`H3Error::RequestCancelled`]`)` — the stream store is at
  ///    capacity, so the stream cannot be tracked. The overflow id is reset with
  ///    `H3_REQUEST_CANCELLED` (RFC 9114 §4.1.1 reserves `H3_REQUEST_REJECTED` for
  ///    servers) and NO HEADERS are enqueued for it — the open failed. NOT
  ///    connection-fatal, unless the reset channel is already full: recording that
  ///    abort then fails the connection with `H3_EXCESSIVE_LOAD`, and this returns
  ///    [`Error::Closed`].
  ///
  /// The driver opens each request stream ONCE per QUIC stream (RFC 9114 §4.1: "A
  /// client MUST send only a single request on a given stream."). A retry after
  /// [`Error::WouldBlock`] or a validation error stays legal, since that call registered
  /// nothing. Re-opening an id after its abort was polled breaks this contract: the core
  /// keeps no record of spent ids, so the open is not refused, and the stream's later
  /// bytes may fail the connection — never a panic.
  #[allow(private_bounds)]
  pub fn open_request<H: Headers + ?Sized>(
    &mut self,
    id: StreamId,
    headers: &H,
  ) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    ReqBuf: ReqBufAlloc,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_qpack_decoder_error();
    // Same phase + peer-SETTINGS preconditions as `open_with`, resolving both
    // `MAX_FIELD_SECTION_SIZE` and peer `ENABLE_CONNECT_PROTOCOL` before any
    // state is mutated. Extended CONNECT (`:protocol`) requests enforce peer
    // `ENABLE_CONNECT_PROTOCOL` inside the transactional encode closure below.
    let (limit, peer_enable_connect) = self.guard_open_request()?;
    // Only a client-initiated bidirectional stream carries a request (RFC 9114 §6.1),
    // and every id in `streams` has that type. Refused before any state is touched, so
    // ahead of the reconciliation the checks below need. The refusal is permanent, so
    // it also precedes the transient full-ring `WouldBlock`: the caller does not retry
    // an id that will always fail.
    if !is_client_bidi(id.get()) {
      return Err(Error::Protocol(H3Error::StreamCreation));
    }
    // Materialize any deferred stream-scoped reset FIRST so a stream a prior `Frames`
    // carrier condemned (e.g. a malformed response on this client `id`) is freed before
    // the checks below. The freed entry then reads as gone (not a live duplicate), while
    // its abort, still recorded, fences the id for as long as it is pending.
    self.reconcile_pending_resets();
    // REFUSE a re-open inside the id's abort window: its reset is recorded but not yet
    // polled, so the stream is spent and HEADERS must not be enqueued behind its queued
    // abort. After the abort is polled, single use is the driver's contract (see the
    // method docs); the core keeps no record of spent ids.
    if self.pending_resets.contains(id) {
      return Err(Error::Protocol(H3Error::StreamCreation));
    }
    // REJECT a duplicate / retried open of an already-tracked LIVE id BEFORE any
    // transmit or state change. The existing entry's leading request HEADERS are
    // already enqueued and its send half-FSM is past `Idle`, so re-providing here
    // (an idempotent re-bind) and enqueueing again would emit a SECOND leading
    // field section on the same QUIC stream — an invalid `HEADERS HEADERS DATA`
    // sequence (RFC 9114 §4.1). No transmit, no rollback, no state touched.
    if self.streams.get(id).is_some() {
      return Err(Error::Protocol(H3Error::StreamCreation));
    }
    // Preflight the one transmit slot the request HEADERS need BEFORE registering the
    // stream, so a full ring registers NOTHING (no entry lingers without its leading
    // HEADERS, and the construction-time seed buffer is not consumed) and the caller
    // simply retries once the ring drains. This keeps `open_request` transactional —
    // either the entry AND its HEADERS are committed, or neither — mirroring
    // `enqueue_setup`'s all-or-nothing preflight.
    if !self.tx.has_capacity_mut(1) {
      return Err(Error::WouldBlock);
    }
    // Encode + validate the request HEADERS into the preflighted ring slot BEFORE
    // registering the stream, so the seed buffer is consumed only on a committed
    // open. `tx.enqueue` bumps the queue length only after `fill` returns `Ok`, so a
    // size / structure failure (`Fill`: the field section exceeds the peer's
    // `MAX_FIELD_SECTION_SIZE`, or a malformed request — duplicate/misplaced pseudo,
    // forbidden field, …) commits NOTHING to the ring AND leaves `req_seed` intact,
    // so the next valid `open_request` on a borrowed/no-alloc (bare) tier still gets
    // the seeded recv buffer (not `ReqBufAlloc::fresh()`'s empty `&mut []`). No entry
    // exists yet, so there is nothing to roll back and no `RESET_STREAM` to send (the
    // HEADERS never reached the wire). The single encode pass mirrors `open_with`.
    let request = OutboundValidator::new(headers);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if self.can_encode_dynamic_on(id) {
      if !self.tx.has_capacity_mut(1) {
        return Err(Error::WouldBlock);
      }
      let max_decoded = limit.map(|l| usize::try_from(l).unwrap_or(usize::MAX));
      let (pairs, _) =
        qpack::collect_headers_with_limit(&request, max_decoded).map_err(map_dynamic_encode_err)?;
      request.validate(MessageKind::Request)?;
      if request.is_extended_connect() && !peer_enable_connect {
        return Err(Error::ExtendedConnectUnsupported);
      }
      let Self { tx, extras, .. } = self;
      let enc = &mut extras
        .as_deref_mut()
        .and_then(HeapExtras::qpack_mut)
        .ok_or(Error::Closed)?
        .encoder;
      let mut qpack_token = 0u16;
      tx.enqueue(StreamKind::Existing(id), false, |out| {
        write_dynamic_headers_frame(out, enc, id, &pairs, &mut qpack_token)
      })
      .map_err(map_tx)?;
      tx.tag_last_qpack_token(qpack_token);
    } else if let Err(e) = self.tx.enqueue(StreamKind::Existing(id), false, |out| {
      let frame_len = write_headers_frame(out, &request, limit)?;
      request.validate(MessageKind::Request)?;
      if request.is_extended_connect() && !peer_enable_connect {
        return Err(Error::ExtendedConnectUnsupported);
      }
      Ok(frame_len)
    }) {
      return Err(map_tx(e));
    }
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    if let Err(e) = self.tx.enqueue(StreamKind::Existing(id), false, |out| {
      let frame_len = write_headers_frame(out, &request, limit)?;
      request.validate(MessageKind::Request)?;
      if request.is_extended_connect() && !peer_enable_connect {
        return Err(Error::ExtendedConnectUnsupported);
      }
      Ok(frame_len)
    }) {
      return Err(map_tx(e));
    }
    let is_connect = request.is_connect();
    let is_head = request.is_head();
    let content_length = request.content_length();
    let is_datagram_protocol = request.is_datagram_protocol();
    let is_unknown_protocol = request.is_unknown_protocol();
    match self.provide_request_stream(id) {
      RequestRegister::Inserted => {
        if let Some(entry) = self.streams.get_mut(id) {
          if is_connect {
            entry.is_connect = true;
          }
          entry.req_method_head = is_head;
          entry.send_body = BodyPhase::for_request(is_connect, content_length);
          if is_datagram_protocol {
            entry.datagrams = DatagramState::EnabledProtocol;
          } else if is_unknown_protocol {
            entry.datagrams = DatagramState::PendingUnknownProtocol;
          }
        }
        Ok(())
      }
      RequestRegister::Rejected => Err(Error::Protocol(H3Error::RequestCancelled)),
      RequestRegister::Failed => Err(Error::Closed),
    }
  }

  /// The preconditions for [`open_request`](Self::open_request): resolves the
  /// peer's `MAX_FIELD_SECTION_SIZE` and `ENABLE_CONNECT_PROTOCOL` flag once
  /// peer `SETTINGS` arrive (Extended CONNECT opt-in is checked inside
  /// `open_request` only when the request carries `:protocol`).
  fn guard_open_request(&self) -> Result<(Option<u64>, bool), Error> {
    match self.phase {
      // Terminal, or setup not yet run: the request must not be sent (mirrors
      // `guard_open`'s `Closing`/`Failed`/`Created` arms).
      Phase::Closing | Phase::Failed | Phase::Created => Err(Error::Closed),
      // No new request after the peer's GOAWAY, at any id (RFC 9114 §5.2; see
      // `guard_open`). Definitive, so ahead of the retriable SETTINGS gate.
      Phase::Handshaking | Phase::Open if self.going_away() => Err(Error::GoingAway),
      // The peer's SETTINGS gate the request for `MAX_FIELD_SECTION_SIZE` and
      // (for Extended CONNECT requests) `ENABLE_CONNECT_PROTOCOL`.
      Phase::Handshaking | Phase::Open => {
        let settings = self.settings_peer.ok_or(Error::WouldBlock)?;
        Ok((
          settings.max_field_section_size(),
          settings.enable_connect_protocol(),
        ))
      }
    }
  }

  /// Enables or increases RFC 9114 §7.2.7 Server Push capacity by sending a
  /// `MAX_PUSH_ID` frame (`0x0d`) carrying `max_push_id` on `ControlOut`.
  ///
  /// Server push is disabled by default (`local_max_push_id() == None`).
  /// Subsequent calls must supply a monotonically non-decreasing `max_push_id`
  /// (`<= varint::MAX`); a smaller value is rejected locally with
  /// [`Error::Protocol`]`(`[`H3Error::IdError`]`)`.
  ///
  /// The tracker maintains a rolling window of [`MAX_TRACKED_PUSHES`](crate::MAX_TRACKED_PUSHES)
  /// (64) unretired Push IDs above the retired watermark. Raising `max_push_id`
  /// past that 64-ID window (or while 64 push events/aborts await polling)
  /// returns [`Error::Protocol`]`(`[`H3Error::ExcessiveLoad`]`)`; retry once
  /// earlier pushes finish or are cancelled and events/transmits are drained.
  ///
  /// Returns [`Error::Closed`] before `start` or once closing/failed, and
  /// [`Error::WouldBlock`] until `ControlOut` is provided or while the transmit
  /// ring is full (transactional: `local_max_push_id` updates only once queued).
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  #[allow(private_bounds)]
  pub fn set_max_push_id(&mut self, max_push_id: u64) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    ReqBuf: ReqBufAlloc,
  {
    match self.phase {
      Phase::Created | Phase::Closing | Phase::Failed => return Err(Error::Closed),
      Phase::Handshaking | Phase::Open => {}
    }
    // Borrowed-buffer connections cannot allocate concurrent `HDR_CAP` header
    // accumulators for inbound server push streams; refuse before advertising
    // any `MAX_PUSH_ID` credit on the wire.
    if !ReqBuf::CAN_ALLOC {
      return Err(Error::Protocol(H3Error::ExcessiveLoad));
    }
    if let Some(push) = self.push_ref() {
      push
        .check_local_max_push_id(max_push_id)
        .map_err(Error::Protocol)?;
    } else {
      let window = u64::try_from(crate::push::MAX_TRACKED_PUSHES).unwrap_or(u64::MAX);
      if max_push_id > varint::MAX {
        return Err(Error::Protocol(H3Error::IdError));
      }
      if max_push_id >= window {
        return Err(Error::Protocol(H3Error::ExcessiveLoad));
      }
    }
    let Some(control) = self.control_out_id() else {
      return Err(Error::WouldBlock);
    };
    self
      .tx
      .enqueue_max_push_id(control, |out| {
        frame::encode_max_push_id(max_push_id, out)
          .map_err(|_| Error::Protocol(H3Error::FrameError))
      })
      .map_err(map_tx)?;
    let extras = self
      .extras
      .get_or_insert_with(|| std::boxed::Box::new(HeapExtras::new()));
    extras.push_buf_factory = Some(ReqBuf::fresh);
    extras
      .push_mut()
      .queue_local_max_push_id(max_push_id)
      .map_err(Error::Protocol)?;
    Ok(())
  }
}

impl<'req, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, '_, '_, Server, Tunnel, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Accepts the peer's request, enqueuing the response HEADERS frame on the
  /// (already-registered) request stream, marking the tunnel established, and
  /// enqueuing [`Event::Established`].
  ///
  /// This is the [`Tunnel`]-marker analogue of the general [`General`]-marker
  /// [`send_response`](Connection::send_response): it is `send_response(id, response,
  /// last = true)` (the same `write_headers_frame` encode+size-check + final-response
  /// enqueue) PLUS the tunnel establish path — run the connection-scoped `establish`
  /// (phase → `Open`, push [`Event::Established`], flush any deferred `peer_fin_pending`
  /// as [`Event::PeerClosed`]). `send_response` pushes NO connection event. The error
  /// scope rides the connection's [`Mode`] marker: a stream error on a [`Tunnel`]
  /// connection is CONNECTION-fatal (one tunnel = one connection), where a [`General`]
  /// connection's response stream resets per-stream (RFC 9114 §4.1.2).
  ///
  /// A CONNECT tunnel is established only by a valid `2xx` final response (RFC 9114
  /// §4.4), so — unlike the status-agnostic general `send_response` —`accept_with`
  /// ENFORCES that `response`'s committed `:status` is a `2xx`. The `2xx` check rides
  /// the SAME single-pass `OutboundValidator` encode that `send_response` uses to classify
  /// finality: a missing, malformed (not three ASCII digits in `100..=599`), interim
  /// (`1xx`), or non-`2xx` final (`3xx`–`5xx`) `:status` is rejected with
  /// [`Error::Protocol`]`(`[`H3Error::MessageError`]`)` (a local caller bug) BEFORE the
  /// response is committed — the transmit slot is discarded, the tunnel is NOT marked
  /// established, and NO [`Event::Established`] is pushed. To send a non-`2xx` (the
  /// CONNECT request was refused) use [`send_response`](Connection::send_response).
  ///
  /// The response section is ALSO held to the full RFC 9114 §4 structure (the SAME
  /// `validate::OutboundScan` the inbound path uses, run under `MessageKind::Response`):
  /// a duplicate / misplaced pseudo-header or a forbidden connection-specific / uppercase
  /// field is rejected with the same `MessageError`, pre-commit, so a malformed acceptance
  /// neither reaches the wire nor establishes the tunnel.
  ///
  /// The preconditions mirror the client's [`open_with`](Connection::open_with)
  /// (QUIC streams are unordered, so the request stream — and this call — can
  /// arrive before the peer's control-stream SETTINGS):
  ///
  /// - [`Error::WouldBlock`] — the server is not ready to respond yet, for either
  ///   of two reasons (pump more inbound bytes through
  ///   [`handle_stream`](Connection::handle_stream) and retry):
  ///   - the peer's CONNECT request HEADERS have not been decoded yet. The request
  ///     stream id is registered (via [`provide_stream`](Connection::provide_stream))
  ///     when the QUIC stream opens, *before* any HEADERS arrive, so registration
  ///     alone is not enough: the server must first see the request as a
  ///     [`Frame::Request`] from `handle_stream`.
  ///   - the peer's SETTINGS have not arrived yet, so the peer's
  ///     `MAX_FIELD_SECTION_SIZE` is not yet known and the response must not be
  ///     sent. This matches `open_with`'s peer-SETTINGS gate; the server has no
  ///     `enable_connect_protocol` opt-in to check (that is client-only).
  /// - [`Error::Closed`] after the tunnel has begun closing (a prior
  ///   [`close`](Connection::close) or a peer reset via
  ///   [`handle_stream_reset`](Connection::handle_stream_reset)).
  /// - [`Error::FieldSectionTooLarge`] if the response's decoded field-section
  ///   size exceeds the peer's advertised `MAX_FIELD_SECTION_SIZE` (RFC 9114
  ///   §4.2.2 / §7.2.4.1), enforced in the single encode+measure pass exactly as
  ///   `open_with` enforces it for the request. Our own client advertises no
  ///   limit, so this never fires against our peers, but it is enforced against
  ///   real ones.
  /// - [`Error::Protocol`]`(`[`H3Error::MessageError`]`)` if the committed `:status`
  ///   is not a valid `2xx` (missing / malformed / interim / non-`2xx` final — see
  ///   above): a CONNECT acceptance must be a `2xx`. Nothing is committed.
  ///
  /// On success the response HEADERS frame is enqueued, the tunnel is marked
  /// established, and [`Event::Established`] is pushed — only on success, so an
  /// over-limit, unsendable, or non-`2xx` response commits nothing. The response is
  /// sent exactly once: a repeat `accept_with` after a successful one is a no-op
  /// `Ok(())` (no second HEADERS, no second `Established`), mirroring the client's
  /// exactly-once `request_sent` guard. A single CONNECT phase carries exactly one
  /// response HEADERS, so re-sending it would be a protocol violation.
  pub fn accept_with<H: Headers + ?Sized>(&mut self, response: &H) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    // Reconcile any deferred stream-scoped reset FIRST (as the general send guards do).
    // On a `Tunnel` connection an error on the tunnel stream is connection-fatal (it never
    // records a per-stream reset), so this is a defensive no-op for the tunnel slot, kept
    // for uniformity with the other `&mut self` entries.
    self.reconcile_qpack_decoder_error();
    self.reconcile_pending_resets();
    let (id, limit) = match self.guard_accept()? {
      SendGuard::AlreadyDone => return Ok(()),
      SendGuard::Proceed(resolved) => resolved,
    };
    // The committed `:status` is the source of truth for whether this is a CONNECT
    // acceptance, NOT the caller's word: a CONNECT tunnel is established only by a valid
    // `2xx` final response (RFC 9114 §4.4). The `OutboundValidator` records the first
    // `:status`'s class DURING the single encode pass that produces the bytes — so the
    // bytes committed and the acceptance decision come from ONE pass, exactly as
    // `send_response` derives interim-vs-final. A missing / malformed / interim (`1xx`)
    // / non-`2xx` final (`3xx`–`5xx`) `:status` makes the fill closure return `Err`, so
    // the transmit slot is discarded BEFORE commit: nothing reaches the wire, and the
    // `FinalSent` / `establish()` transitions below are NOT reached (no
    // `Event::Established`).
    let capsule_rules = self
      .streams
      .get(id)
      .is_some_and(|e| e.datagrams.is_datagram_protocol());
    let observer = OutboundValidator::new(response);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if self.can_encode_dynamic_on(id) {
      if !self.tx.has_capacity_mut(1) {
        return Err(Error::WouldBlock);
      }
      let max_decoded = limit.map(|l| usize::try_from(l).unwrap_or(usize::MAX));
      let (pairs, _) = qpack::collect_headers_with_limit(&observer, max_decoded)
        .map_err(map_dynamic_encode_err)?;
      observer.validate_outbound(MessageKind::Response, capsule_rules, true)?;
      observer.require_2xx()?;
      let Self { tx, extras, .. } = self;
      let enc = &mut extras
        .as_deref_mut()
        .and_then(HeapExtras::qpack_mut)
        .ok_or(Error::Closed)?
        .encoder;
      let mut qpack_token = 0u16;
      tx.enqueue(StreamKind::Existing(id), false, |out| {
        write_dynamic_headers_frame(out, enc, id, &pairs, &mut qpack_token)
      })
      .map_err(map_tx)?;
      tx.tag_last_qpack_token(qpack_token);
    } else {
      self
        .tx
        .enqueue(StreamKind::Existing(id), false, |out| {
          let frame_len = write_headers_frame(out, &observer, limit)?;
          observer.validate_outbound(MessageKind::Response, capsule_rules, true)?;
          observer.require_2xx()?;
          Ok(frame_len)
        })
        .map_err(map_tx)?;
    }
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    self
      .tx
      .enqueue(StreamKind::Existing(id), false, |out| {
        let frame_len = write_headers_frame(out, &observer, limit)?;
        observer.validate_outbound(MessageKind::Response, capsule_rules, true)?;
        observer.require_2xx()?;
        Ok(frame_len)
      })
      .map_err(map_tx)?;
    // The slot is committed (the closure returned `Ok` only after structural
    // validation and `require_2xx` succeeded), so this re-read cannot diverge from
    // the committed bytes.
    observer.require_2xx()?;
    // `accept_with` runs only on a `Tunnel` connection, so the tunnel-vs-general identity
    // is already settled by the `Mo` marker — there is no per-entry flag to flip. The
    // CONNECT 2xx IS this stream's FINAL response: move the send half to `FinalSent` so
    // tunnel DATA / FIN may now flow (`send_data` / `finish`). Without this the tunnel's
    // own body would be rejected as premature by `guard_send_on`.
    if let Some(entry) = self.streams.get_mut(id) {
      entry.send = SendState::FinalSent;
      entry.send_body = BodyPhase::Tunnel;
      entry.connect_open = true;
      entry.datagrams = entry.datagrams.finalize_2xx();
    }
    // The single `Handshaking → Open` transition: flips the phase and enqueues
    // `Event::Established` exactly once — only after the response is committed.
    self.establish();
    Ok(())
  }

  /// The single source of truth for `accept_with`'s preconditions. Returns the
  /// resolved `(request stream id, field-size limit)` to proceed,
  /// [`SendGuard::AlreadyDone`] for the idempotent already-responded case, or the
  /// appropriate `Err`. Mirrors `guard_open`: the phase decides the terminal /
  /// not-started / already-done cases; the data markers decide readiness.
  fn guard_accept(&self) -> Result<SendGuard<(StreamId, Option<u64>)>, Error> {
    match self.phase {
      // The response is sent exactly once: an established server responded already,
      // so a repeat is a no-op `Ok` (no second HEADERS, no second `Established`).
      Phase::Open => Ok(SendGuard::AlreadyDone),
      // Terminal: a prior `close()` / reset / fatal error takes precedence over the
      // readiness gates, so a closing server reports `Closed`, not `WouldBlock`.
      Phase::Closing | Phase::Failed => Err(Error::Closed),
      // Setup (control + SETTINGS) must precede the response: a response ahead of
      // `start` would precede our own SETTINGS on the wire (RFC 8441 / RFC 9114).
      Phase::Created => Err(Error::Closed),
      Phase::Handshaking => {
        // The request HEADERS must be decoded before the server responds. The
        // request stream id is registered (via `provide_stream`) the moment the
        // QUIC stream opens — before any HEADERS — so registration alone is not
        // enough; block until `handle_stream` has yielded `Frame::Request` (which
        // sets the tunnel entry's `observed`). Enforces "accept after the request
        // arrives". A missing tunnel slot / entry reads as not-yet-observed. (A tunnel
        // entry is never `CancelPending`: only a `General` peer reset parks one.)
        let id = self.tunnel_id.ok_or(Error::WouldBlock)?;
        let Some(entry) = self.streams.get(id) else {
          return Err(Error::WouldBlock);
        };
        if !entry.observed {
          return Err(Error::WouldBlock);
        }
        // The CONNECT 2xx is a FINAL leading section: legal only from `Idle`. A non-`Idle`
        // send-state means a final response was already sent on this stream by the general
        // `send_response`, or trailers / a FIN already followed it — a second leading section
        // (here the CONNECT 2xx) is out of sequence. The all-`Open` idempotent repeat is
        // handled above; this catches the mixed general-then-tunnel misuse on the same
        // stream while still in `Handshaking`.
        if entry.send != SendState::Idle {
          return Err(Error::Protocol(H3Error::FrameUnexpected));
        }
        // The peer's SETTINGS gate the response, exactly as in `open_with`: its
        // MAX_FIELD_SECTION_SIZE is checked synchronously at send time. Until it
        // arrives, an unlimited limit could send an over-limit response and commit
        // the tunnel — so block and retry instead.
        let settings = self.settings_peer.ok_or(Error::WouldBlock)?;
        Ok(SendGuard::Proceed((id, settings.max_field_section_size())))
      }
    }
  }
}

impl<'req, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
  Connection<'req, '_, '_, '_, '_, Server, General, ReqBuf, CtrlBuf, TxBuf, EventBuf, UniBuf, St>
where
  St: StreamStore<StreamEntry<'req, ReqBuf>>,
{
  /// Sends a response HEADERS frame on the request stream `id`, the GENERAL
  /// (non-CONNECT) server response entry point.
  ///
  /// `id` must name a known request stream the server has OBSERVED as a
  /// [`Frame::Request`] (registered via [`provide_stream`](Connection::provide_stream)
  /// and seen via [`handle_stream`](Connection::handle_stream)). The `:status` is the
  /// driver's to choose; the core stays status-agnostic.
  ///
  /// Interim vs final is derived from the response's `:status`, NOT from `last`: the
  /// SAME classifier the connection applies to a CLIENT's RECEIVED response
  /// ([`validate::status_class_is_interim`]) decides it here — `1xx` ⇒ interim, `2xx`–`5xx`
  /// ⇒ final. `last` is kept in the signature but treated as a CHECKED ASSERTION the
  /// caller makes about that class: it must equal the derived finality (`last == true` for
  /// a final `:status`, `last == false` for an interim), or the call is a caller bug and
  /// is rejected with [`Error::Protocol`]`(`[`H3Error::MessageError`]`)` — so a
  /// `send_response(:status 200, last = false)` or `(:status 103, last = true)` can never
  /// put a misclassified response on the wire. A response with no `:status`, or a
  /// non-numeric / out-of-range one, is likewise [`H3Error::MessageError`] (it cannot be
  /// classified).
  ///
  /// - **Interim** (`1xx`): more responses follow, the stream is NOT marked established,
  ///   and no body may flow yet (`SendState::Idle` is unchanged).
  /// - **Final** (`2xx`–`5xx`): the per-stream entry is marked `established` (gating
  ///   yielding [`Frame::Data`] on this stream) and its `SendState` moves to
  ///   `SendState::FinalSent` (response body / trailers / FIN may now follow).
  ///
  /// The legal server response sequence is enforced (RFC 9114 §4.1.2): zero or more
  /// interim responses (`SendState::Idle`), then exactly ONE final response. A second
  /// `send_response` of EITHER kind after the final (`SendState::FinalSent` /
  /// `SendState::TrailersSent`), or any `send_response` after [`finish`](Connection::finish)
  /// closed the local send half (`SendState::Closed`), is rejected with
  /// [`Error::Protocol`]`(`[`H3Error::FrameUnexpected`]`)` (a local refusal — the
  /// connection stays live).
  ///
  /// **No connection event.** Unlike the CONNECT-tunnel
  /// [`accept_with`](Connection::accept_with), `send_response` pushes NO
  /// [`Event::Established`]: [`Event`]s are connection-scoped, and a general request
  /// stream is not connection-scoped. Per-stream lifecycle is surfaced through
  /// [`Frames`] and these return values; `Event::Established` stays the
  /// CONNECT-tunnel-only signal. `send_response` also does NOT change the connection
  /// phase (it stays whatever the connection-level lifecycle set it to).
  ///
  /// Returns:
  /// - [`Error::WouldBlock`] — the request registered on `id` has not been observed yet,
  ///   the peer's SETTINGS have not arrived (its `MAX_FIELD_SECTION_SIZE` is unknown),
  ///   or the transmit ring is momentarily full (drain it with
  ///   [`poll_transmit`](Connection::poll_transmit) and retry).
  /// - [`Error::Closed`] — the connection is closing/failed, or setup has not run; or
  ///   `id` can never take a response, because the peer reset the stream or `id` is
  ///   spent (reset, retired, rejected or never provided).
  ///   [`send_data_on`](Connection::send_data_on) and [`finish`](Connection::finish)
  ///   report the same.
  /// - [`Error::Protocol`]`(`[`H3Error::FrameUnexpected`]`)` — an out-of-sequence
  ///   response: a second response after the final one, or any response after
  ///   [`finish`](Connection::finish) (see the sequence rule above).
  /// - [`Error::Protocol`]`(`[`H3Error::MessageError`]`)` — the response cannot be
  ///   classified or `last` contradicts the `:status` class (see the derivation above).
  /// - [`Error::FieldSectionTooLarge`] — the response's decoded field-section size
  ///   exceeds the peer's advertised `MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2),
  ///   enforced in the single encode+measure pass exactly as `accept_with` does.
  pub fn send_response<H: Headers + ?Sized>(
    &mut self,
    id: StreamId,
    headers: &H,
    last: bool,
  ) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    // The guard materializes any deferred stream-scoped reset first, so a stream
    // condemned for reset (e.g. a malformed General-mode request) is gone before the
    // response can be enqueued — see `guard_send_response`. It also rejects a response
    // out of sequence (after the final, or after `finish`).
    let limit = self.guard_send_response(id)?;
    // Finality is DERIVED from the `:status` of the field section ACTUALLY ENCODED,
    // NOT taken from `last` and NOT from a separate traversal: the `OutboundValidator`
    // records the first `:status`'s class DURING the single encode pass that produces
    // the bytes, so the bytes committed and the finality decision come from one pass.
    // `last` is asserted to match that recorded class. A misclassified / unclassifiable
    // response, or a `last` that contradicts the encoded class, makes the fill closure
    // return `Err` so the transmit slot is discarded BEFORE commit — nothing reaches
    // the wire and the `established` / `SendState` transition below is NOT reached.
    let (capsule_rules, response_to_connect) = self.streams.get(id).map_or((false, false), |e| {
      (e.datagrams.is_datagram_protocol(), e.is_connect)
    });
    let observer = OutboundValidator::new(headers);
    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    if self.can_encode_dynamic_on(id) {
      if !self.tx.has_capacity_mut(1) {
        return Err(Error::WouldBlock);
      }
      let max_decoded = limit.map(|l| usize::try_from(l).unwrap_or(usize::MAX));
      let (pairs, _) = qpack::collect_headers_with_limit(&observer, max_decoded)
        .map_err(map_dynamic_encode_err)?;
      let interim = observer.finality()?;
      observer.validate_outbound(
        if interim {
          MessageKind::Interim
        } else {
          MessageKind::Response
        },
        capsule_rules,
        response_to_connect,
      )?;
      if last == interim {
        return Err(Error::Protocol(H3Error::MessageError));
      }
      let Self { tx, extras, .. } = self;
      let enc = &mut extras
        .as_deref_mut()
        .and_then(HeapExtras::qpack_mut)
        .ok_or(Error::Closed)?
        .encoder;
      let mut qpack_token = 0u16;
      tx.enqueue(StreamKind::Existing(id), false, |out| {
        write_dynamic_headers_frame(out, enc, id, &pairs, &mut qpack_token)
      })
      .map_err(map_tx)?;
      tx.tag_last_qpack_token(qpack_token);
    } else {
      self
        .tx
        .enqueue(StreamKind::Existing(id), false, |out| {
          let frame_len = write_headers_frame(out, &observer, limit)?;
          let interim = observer.finality()?;
          observer.validate_outbound(
            if interim {
              MessageKind::Interim
            } else {
              MessageKind::Response
            },
            capsule_rules,
            response_to_connect,
          )?;
          if last == interim {
            return Err(Error::Protocol(H3Error::MessageError));
          }
          Ok(frame_len)
        })
        .map_err(map_tx)?;
    }
    #[cfg(not(any(feature = "std", feature = "alloc", feature = "no-atomic")))]
    self
      .tx
      .enqueue(StreamKind::Existing(id), false, |out| {
        let frame_len = write_headers_frame(out, &observer, limit)?;
        let interim = observer.finality()?;
        observer.validate_outbound(
          if interim {
            MessageKind::Interim
          } else {
            MessageKind::Response
          },
          capsule_rules,
          response_to_connect,
        )?;
        if last == interim {
          return Err(Error::Protocol(H3Error::MessageError));
        }
        Ok(frame_len)
      })
      .map_err(map_tx)?;
    // The slot is committed: re-read the class the encode pass recorded to drive the
    // state transition. It is `Some(Some(_))` (the closure returned `Ok` only after
    // `finality()` succeeded), so this cannot diverge from the committed bytes.
    let interim = observer.finality()?;
    // `send_response` runs only on a `General` connection (the marker is the single source
    // of truth for the stream-scoped error scope — RFC 9114 §4.1.2), so there is no
    // per-entry flag to flip. The FINAL response marks the entry established (gating
    // `Frame::Data`) but pushes NO connection `Event` — general streams are not
    // connection-scoped (see the doc above); an interim response leaves it unestablished.
    // A missing entry was already rejected by the guard.
    let is_2xx = !interim && observer.require_2xx().is_ok();
    let status_code = observer.status_code().unwrap_or(200);
    let content_length = observer.content_length();
    if let Some(entry) = self.streams.get_mut(id)
      && !interim
    {
      entry.established = true;
      entry.send_body = BodyPhase::for_response(
        status_code,
        entry.req_method_head,
        entry.is_connect,
        content_length,
      );
      if is_2xx {
        if entry.is_connect {
          entry.connect_open = true;
        }
        entry.datagrams = entry.datagrams.finalize_2xx();
      } else {
        // A non-2xx final response permanently terminates HTTP Datagram
        // eligibility for this request stream (RFC 9297 §2).
        entry.datagrams = entry.datagrams.reject();
      }
      // The FINAL response leading section is now SENT: move the send half to `FinalSent`
      // so response body / trailers / FIN may follow (`send_data_on` / `send_trailers` /
      // `finish`). An interim response leaves it `Idle` — a body before the FINAL response
      // would be premature DATA (RFC 9114 §4.1).
      entry.send = SendState::FinalSent;
    }
    if !interim && !is_2xx {
      self.purge_datagrams(id);
    }
    Ok(())
  }

  /// The preconditions for [`send_response`](Self::send_response). Returns the
  /// resolved `MAX_FIELD_SECTION_SIZE` limit, or the appropriate `Err`. Like
  /// [`guard_accept`](Self::guard_accept) it gates on a non-terminal post-setup
  /// phase, the request being OBSERVED on `id`, and the peer's SETTINGS — but it is
  /// per-`id` (not the single tunnel slot) and has no exactly-once short-circuit
  /// (interim 1xx then final responses are several `send_response` calls).
  ///
  /// A request id with no entry is spent (reset, retired, rejected or never provided),
  /// so it is [`Error::Closed`]: the driver responds only to a request it observed, and
  /// an observed request had an entry, so this id can never take a response. A parked
  /// peer-reset cancellation (`CancelPending`) can never take one either, so it is
  /// [`Error::Closed`] too, as it is for [`send_data_on`](Self::send_data_on) and
  /// [`finish`](Self::finish). [`Error::WouldBlock`] tells the caller to pump inbound
  /// bytes and retry, so it is kept for a registered request not yet observed.
  ///
  /// Materializes deferred stream-scoped resets FIRST (`reconcile_pending_resets`), so a
  /// stream condemned by a `Frames` carrier is removed from `streams` before the lookup —
  /// its `id` then reads as spent ([`Error::Closed`]), so a condemned stream is never
  /// responded on. A malformed request is also never marked `observed` (the flip runs
  /// only AFTER validation), so the two defenses compose.
  ///
  /// Enforces the SERVER leading-HEADERS sequence (RFC 9114 §4.1.2: zero or more interim
  /// 1xx, then exactly one final response) via the stream's [`SendState`]: a response is
  /// legal only from [`SendState::Idle`] (no final response yet — the start state and the
  /// state across interim responses). Once the FINAL response has been sent
  /// ([`SendState::FinalSent`]), or trailers / FIN have followed it
  /// ([`SendState::TrailersSent`] / [`SendState::Closed`]), a further `send_response` —
  /// interim OR final — is a placement violation
  /// [`Error::Protocol`]`(`[`H3Error::FrameUnexpected`]`)` (no second leading section after
  /// the final, none after the FIN). A DEFINITIVE refusal (the connection stays live),
  /// distinct from the retriable `WouldBlock` readiness gates. Several interim responses
  /// before the first final stay allowed (each leaves the state [`SendState::Idle`]).
  fn guard_send_response(&mut self, id: StreamId) -> Result<Option<u64>, Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_qpack_decoder_error();
    self.reconcile_pending_resets();
    match self.phase {
      // Terminal, or setup not yet run: the response must not be sent.
      Phase::Closing | Phase::Failed | Phase::Created => Err(Error::Closed),
      Phase::Handshaking | Phase::Open => {
        // No entry: a spent request id (reset, retired, rejected or never provided); a
        // request the driver observed had an entry. A `CancelPending` entry is a
        // peer-reset stream awaiting only its local `RESET_STREAM`. Neither can ever take
        // a response, so neither is a retriable `WouldBlock`.
        let Some(entry) = self.streams.get(id) else {
          return Err(Error::Closed);
        };
        if entry.is_cancel_pending() {
          return Err(Error::Closed);
        }
        // The request on `id` must be observed first (registration alone is not enough).
        if !entry.observed {
          return Err(Error::WouldBlock);
        }
        // A response is the FIRST/interim leading section: legal only from `Idle`. Any
        // later send-state (the final sent, trailers/FIN after it) rejects a further
        // response — no second leading section after the final, none after the FIN.
        if entry.send != SendState::Idle {
          return Err(Error::Protocol(H3Error::FrameUnexpected));
        }
        // The peer's SETTINGS gate the response for its `MAX_FIELD_SECTION_SIZE`.
        let settings = self.settings_peer.ok_or(Error::WouldBlock)?;
        Ok(settings.max_field_section_size())
      }
    }
  }

  /// Sends an RFC 9114 §7.2.5 `PUSH_PROMISE` frame (`0x05`) for `push_id` on
  /// the observed client-initiated bidirectional request stream `request_stream`.
  ///
  /// Transactional and single-pass: validates that the promised request is safe
  /// and cacheable (`GET` or `HEAD`, RFC 9114 §4.6), carries non-empty
  /// `:scheme`, `:path`, and `:authority` (consistent with any `Host` header),
  /// carries no `content-length`, respects the peer's `MAX_FIELD_SECTION_SIZE`,
  /// satisfies `push_id <= peer_max_push_id`, and compares against any earlier
  /// `PUSH_PROMISE` for `push_id` using a 128-bit digest (detecting accidental
  /// differences per RFC 9114 §7.2.5) before committing the transmit slot.
  ///
  /// A promise that is withdrawn before it was written has spent its push ID:
  /// if a reset of `request_stream` discards the only promise of `push_id`, that
  /// ID cannot be promised again.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  pub fn send_push_promise<H: Headers + ?Sized>(
    &mut self,
    request_stream: StreamId,
    push_id: u64,
    headers: &H,
  ) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_qpack_decoder_error();
    self.reconcile_pending_resets();
    match self.phase {
      Phase::Created | Phase::Closing | Phase::Failed => return Err(Error::Closed),
      Phase::Handshaking | Phase::Open => {}
    }
    // RFC 9114 §5.2: server MUST NOT initiate new pushes after any peer GOAWAY.
    if self.ctrl.goaway.is_some() {
      return Err(Error::GoingAway);
    }
    let Some(entry) = self.streams.get(request_stream) else {
      return Err(Error::Closed);
    };
    if entry.is_cancel_pending() {
      return Err(Error::Closed);
    }
    if entry.is_push || entry.connect_open || entry.send == SendState::Closed {
      return Err(Error::Protocol(H3Error::FrameUnexpected));
    }
    if !entry.observed {
      return Err(Error::WouldBlock);
    }
    let limit = self
      .settings_peer
      .ok_or(Error::WouldBlock)?
      .max_field_section_size();
    let Some(max_push_id) = self.ctrl.peer_max_push_id.get() else {
      return Err(Error::Protocol(H3Error::IdError));
    };
    if push_id > max_push_id {
      return Err(Error::Protocol(H3Error::IdError));
    }
    if self.push_ref().is_some_and(|p| p.is_cancelled(push_id)) {
      return Err(Error::Closed);
    }
    if !self.tx.has_capacity_mut(1) {
      return Err(Error::WouldBlock);
    }
    let validator = OutboundPushValidator::new(headers);
    if self.can_encode_dynamic_on(request_stream) {
      let max_decoded = limit.map(|l| usize::try_from(l).unwrap_or(usize::MAX));
      let (pairs, _) = qpack::collect_headers_with_limit(&validator, max_decoded)
        .map_err(map_dynamic_encode_err)?;
      let fp = validator.finish()?;
      if let Some(tracker) = self.push_ref() {
        tracker
          .check_server_promise_fit(push_id, fp)
          .map_err(Error::Protocol)?;
      }
      let Self { tx, extras, .. } = self;
      let enc = &mut extras
        .as_deref_mut()
        .and_then(HeapExtras::qpack_mut)
        .ok_or(Error::Closed)?
        .encoder;
      let mut qpack_token = 0u16;
      tx.enqueue_push_promise(request_stream, |out| {
        write_dynamic_push_promise_frame(
          out,
          enc,
          request_stream,
          push_id,
          &pairs,
          &mut qpack_token,
        )
      })
      .map_err(map_tx)?;
      tx.tag_last_qpack_token(qpack_token);
    } else {
      let push_ref = self.extras.as_deref().and_then(HeapExtras::push_ref);
      self
        .tx
        .enqueue_push_promise(request_stream, |out| {
          let frame_len = write_push_promise_frame(out, push_id, &validator, limit)?;
          let fp = validator.finish()?;
          if let Some(tracker) = push_ref {
            tracker
              .check_server_promise_fit(push_id, fp)
              .map_err(Error::Protocol)?;
          }
          Ok(frame_len)
        })
        .map_err(map_tx)?;
    }
    let fp = validator.finish()?;
    let method_head = validator.is_head();
    let tracker = self.push_mut();
    let _ = tracker.accept_peer_max_push_id(max_push_id);
    tracker
      .queue_server_promise(request_stream, push_id, fp, method_head)
      .map_err(Error::Protocol)?;
    Ok(())
  }

  /// Opens a server-initiated unidirectional push stream `stream_id`
  /// (`(stream_id & 0x03) == 3`, RFC 9000 §2.1 / RFC 9114 §6.2.2) for `push_id`,
  /// enqueueing the `[0x01][push_id varint]` preamble on `stream_id` and
  /// registering it so `send_response`, `send_data_on`, `send_trailers`, and
  /// `finish` can deliver the pushed response on `stream_id`.
  ///
  /// Transactional: rejects invalid stream IDs, out-of-range or duplicate push
  /// IDs, cancelled pushes, and pushes at or above the client's `GOAWAY` push
  /// ID before mutating state.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  #[allow(private_bounds)]
  pub fn open_push_stream(&mut self, stream_id: StreamId, push_id: u64) -> Result<(), Error>
  where
    TxBuf: AsMut<[u8]>,
    ReqBuf: ReqBufAlloc,
    EventBuf: AsMut<[Option<Event>]>,
  {
    self.reconcile_pending_resets();
    match self.phase {
      Phase::Created | Phase::Closing | Phase::Failed => return Err(Error::Closed),
      Phase::Handshaking | Phase::Open => {}
    }
    if !is_server_uni(stream_id.get())
      || stream_id.get() > varint::MAX
      || self.streams.get(stream_id).is_some()
      || self.role_of(stream_id).is_some()
      || self.pending_resets.contains(stream_id)
      || self.has_push_abort_for(stream_id)
      || self
        .push_ref()
        .is_some_and(|p| p.push_id_of(stream_id).is_some())
    {
      return Err(Error::Protocol(H3Error::StreamCreation));
    }
    let Some(max_push_id) = self.ctrl.peer_max_push_id.get() else {
      return Err(Error::Protocol(H3Error::IdError));
    };
    if push_id > max_push_id {
      return Err(Error::Protocol(H3Error::IdError));
    }
    if self.ctrl.goaway.get().is_some_and(|limit| push_id >= limit) {
      return Err(Error::GoingAway);
    }
    let Some(tracker) = self.push_ref() else {
      return Err(Error::Protocol(H3Error::IdError));
    };
    if tracker.is_cancelled(push_id) {
      return Err(Error::Closed);
    }
    if !tracker.is_promised(push_id) || tracker.is_stream_opened(push_id) {
      return Err(Error::Protocol(H3Error::IdError));
    }
    if !tracker.can_open_server_push_stream() {
      return Err(Error::WouldBlock);
    }
    if !self.tx.has_capacity_mut(1) {
      return Err(Error::WouldBlock);
    }
    self
      .tx
      .enqueue_push_preamble(stream_id, |out| {
        let mut at = write_type_byte(out, STREAM_TYPE_PUSH)?;
        let dst = out.get_mut(at..).ok_or_else(too_large)?;
        let n = varint::encode(push_id, dst).map_err(|_| too_large())?;
        at = at.checked_add(n).ok_or_else(too_large)?;
        Ok(at)
      })
      .map_err(map_tx)?;
    let method_head = self.push_ref().is_some_and(|p| p.is_push_head(push_id));
    let entry = StreamEntry::new_push(
      Stream::with_buffer(ReqBuf::empty()),
      false,
      false,
      method_head,
    );
    if self.streams.insert(stream_id, entry).is_err() {
      let _ = self.tx.purge_stream(stream_id);
      if self.last_tx == LastTransmit::Ring && !self.tx.has_front() {
        self.last_tx = LastTransmit::None;
      }
      return Err(Error::Protocol(H3Error::ExcessiveLoad));
    }
    let _ = self
      .push_mut()
      .record_server_push_stream(push_id, stream_id)
      .map_err(Error::Protocol)?;
    Ok(())
  }
}

/// Writes a single uni-stream type byte (`ty` fits one byte for our types).
fn write_type_byte(out: &mut [u8], ty: u64) -> Result<usize, Error> {
  varint::encode(ty, out).map_err(|_| Error::Protocol(H3Error::FrameError))
}

/// Writes the control stream's preamble: the type byte then a SETTINGS frame.
fn write_control_settings(out: &mut [u8], settings: &Settings) -> Result<usize, Error> {
  // Encode the SETTINGS payload into a small scratch to learn its length.
  let mut payload = [0u8; 48];
  let plen = settings
    .encode_payload(&mut payload)
    .map_err(|_| Error::Protocol(H3Error::SettingsError))?;
  let payload = payload.get(..plen).unwrap_or(&[]);
  // [type byte][SETTINGS frame header][payload].
  let mut at = write_type_byte(out, STREAM_TYPE_CONTROL)?;
  at = write_frame_header(out, at, FrameType::Settings, plen)?;
  copy_into(out, at, payload)
}

/// Bytes reserved at the front of a [`TX_CAP`] workspace for a prepended HEADERS
/// frame header (type + length varints). A QUIC frame header is at most two 8-byte
/// varints (16 bytes); since the field section is encoded into the remaining
/// `TX_CAP - HEADERS_HDR_RESERVE` bytes, its length varint is far smaller than
/// this, so header + field section is guaranteed to fit one transmit slot.
const HEADERS_HDR_RESERVE: usize = CTRL_HDR_CAP;

/// A [`Headers`] adapter that runs the FULL outbound message validator
/// ([`validate::OutboundScan`]) in the SAME single `for_each` traversal that
/// encodes the field section, AND records the FIRST `:status`'s interim/final
/// class + `2xx`-ness (via [`validate::status_class_is_interim`] /
/// [`validate::status_is_2xx`]) from that one pass.
///
/// This covers BOTH outbound concerns in one traversal:
/// - **Finality** (`:status` class): a non-replayable / interior-mutable supplier
///   could yield one `:status` to a separate classifying traversal and a different
///   one to the encoder. Classifying DURING the encode pass means the finality
///   decision is driven by the `:status` of the bytes actually committed.
/// - **Structure:** the same pass accumulates the borrow-free
///   [`validate::OutboundScan`], so the section is held to the SAME RFC 9114 §4
///   rules an INBOUND section is — duplicate/misplaced pseudo-headers, forbidden
///   connection-specific fields, uppercase names, trailer rules — symmetric with
///   [`validate::validate`], with no second traversal of the supplier.
///
/// `status` distinguishes "no `:status` seen" (`None`) from "a `:status` seen,
/// classified" (`Some(Option<bool>)`): `Some(Some(interim))` is a valid
/// interim/final, `Some(None)` an unclassifiable value. The first `:status` wins
/// for finality (a duplicate `:status` is rejected by `validate` via the scan).
struct OutboundValidator<'a, H: Headers + ?Sized> {
  inner: &'a H,
  /// The full structural scan, accumulated pair-by-pair during the encode pass.
  /// Held in a `Cell` (taken and restored per visited field) because the encoder
  /// drives `for_each(&self, …)` and the visitor cannot borrow `&mut self`; the
  /// take/restore is panic-free (no `RefCell` borrow tracking).
  scan: core::cell::Cell<validate::OutboundScan>,
  /// The first `:status`'s interim classification, recorded during the single encode
  /// pass: outer `None` = no `:status` seen; `Some(None)` = a `:status` that is not a
  /// valid `1xx`–`5xx`; `Some(Some(interim))` = a valid code's interim flag.
  status: core::cell::Cell<Option<Option<bool>>>,
  /// Whether that first `:status` is a valid `2xx`, recorded in the SAME pass so the
  /// CONNECT-acceptance check (`is_2xx`) and the interim check (`finality`) both come
  /// from the bytes actually encoded. `false` until a `2xx` `:status` is seen.
  is_2xx: core::cell::Cell<bool>,
}

impl<'a, H: Headers + ?Sized> OutboundValidator<'a, H> {
  const fn new(inner: &'a H) -> Self {
    Self {
      inner,
      scan: core::cell::Cell::new(validate::OutboundScan::new()),
      status: core::cell::Cell::new(None),
      is_2xx: core::cell::Cell::new(false),
    }
  }

  /// Runs the SHARED per-[`MessageKind`] finalizer on the section accumulated by
  /// the encode pass, mapping a structural violation to
  /// [`Error::Protocol`]`(`[`H3Error::MessageError`]`)`. Read only AFTER the encode
  /// pass has run; the take/restore leaves the accumulated scan in place to read.
  fn validate(&self, kind: MessageKind) -> Result<(), Error> {
    self.validate_outbound(kind, false, false)
  }

  fn validate_outbound(
    &self,
    kind: MessageKind,
    capsule_rules: bool,
    response_to_connect: bool,
  ) -> Result<(), Error> {
    let scan = self.scan.take();
    let res = scan.finish_outbound(kind, capsule_rules, response_to_connect);
    self.scan.set(scan);
    res.map_err(Error::Protocol)
  }

  /// Whether `:method` observed during the encode pass was `CONNECT`.
  fn is_connect(&self) -> bool {
    let scan = self.scan.take();
    let res = scan.is_connect();
    self.scan.set(scan);
    res
  }

  /// Whether `:method` observed during the encode pass was `HEAD`.
  fn is_head(&self) -> bool {
    let scan = self.scan.take();
    let res = scan.is_head();
    self.scan.set(scan);
    res
  }

  /// Validated three-digit `:status` code observed during the encode pass.
  fn status_code(&self) -> Option<u16> {
    let scan = self.scan.take();
    let res = scan.status_code();
    self.scan.set(scan);
    res
  }

  /// Validated `content-length` value observed during the encode pass.
  fn content_length(&self) -> Option<u64> {
    let scan = self.scan.take();
    let res = scan.content_length();
    self.scan.set(scan);
    res
  }

  /// Whether `:method` was `CONNECT` and `:protocol` was present (Extended
  /// CONNECT, RFC 8441 / RFC 9220).
  fn is_extended_connect(&self) -> bool {
    let scan = self.scan.take();
    let res = scan.is_extended_connect();
    self.scan.set(scan);
    res
  }

  /// Whether `:method` was `CONNECT` and `:protocol` was a recognized HTTP
  /// Datagram protocol (`"connect-udp"` or `"connect-ip"`).
  fn is_datagram_protocol(&self) -> bool {
    let scan = self.scan.take();
    let res = scan.is_datagram_protocol();
    self.scan.set(scan);
    res
  }

  /// Whether `:method` was `CONNECT` and `:protocol` was an extension token
  /// unknown to the core (neither `"connect-udp"`, `"connect-ip"`, nor
  /// `"websocket"`).
  fn is_unknown_protocol(&self) -> bool {
    let scan = self.scan.take();
    let res = scan.is_unknown_protocol();
    self.scan.set(scan);
    res
  }

  /// The recorded finality of the encoded section: `Ok(true)` interim (`1xx`),
  /// `Ok(false)` final (`2xx`–`5xx`). A section with no `:status`, or a `:status`
  /// that is not exactly three ASCII digits in `100..=599`, is unclassifiable and
  /// rejected as [`Error::Protocol`]`(`[`H3Error::MessageError`]`)` (a malformed
  /// response — a local caller bug). Read only AFTER the encode pass has run.
  fn finality(&self) -> Result<bool, Error> {
    match self.status.get() {
      Some(Some(interim)) => Ok(interim),
      Some(None) | None => Err(Error::Protocol(H3Error::MessageError)),
    }
  }

  /// Whether the encoded section's first `:status` is a valid `2xx` — the CONNECT
  /// acceptance check (RFC 9114 §4.4): a tunnel is established only by a `2xx` final
  /// response. A missing / malformed / interim (`1xx`) / non-`2xx` final (`3xx`–`5xx`)
  /// `:status` is NOT a CONNECT acceptance and is rejected as
  /// [`Error::Protocol`]`(`[`H3Error::MessageError`]`)`. Read only AFTER the encode
  /// pass has run. The recorded `2xx` bit is meaningful only once a `:status` was seen,
  /// so this also requires the outer `status` to be set (a no-`:status` response leaves
  /// `is_2xx` at its `false` default and so is rejected here too).
  fn require_2xx(&self) -> Result<(), Error> {
    if self.status.get().is_some() && self.is_2xx.get() {
      Ok(())
    } else {
      Err(Error::Protocol(H3Error::MessageError))
    }
  }
}

impl<H: Headers + ?Sized> Headers for OutboundValidator<'_, H> {
  fn for_each(&self, f: &mut dyn FnMut(crate::headers::HeaderField<'_>)) -> Result<(), Error> {
    self.inner.for_each(&mut |field| {
      let name = field.name();
      let value = field.value();
      // Accumulate the structural scan for THIS pair (take/restore: the visitor
      // holds `&self`, and this is panic-free).
      let mut scan = self.scan.take();
      scan.observe(name, value);
      self.scan.set(scan);
      // Record the first `:status`'s finality + 2xx-ness from the same pass.
      if name == ":status" && self.status.get().is_none() {
        self
          .status
          .set(Some(validate::status_class_is_interim_bytes(value)));
        self.is_2xx.set(validate::status_is_2xx_bytes(value));
      }
      f(field);
    })
  }
}

/// Single-pass outbound validator + fingerprint accumulator for server
/// `PUSH_PROMISE` frames (`0x05`, RFC 9114 §4.6 / §7.2.5).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
struct OutboundPushValidator<'a, H: Headers + ?Sized> {
  inner: &'a H,
  scan: core::cell::Cell<validate::OutboundPushScan>,
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl<'a, H: Headers + ?Sized> OutboundPushValidator<'a, H> {
  const fn new(inner: &'a H) -> Self {
    Self {
      inner,
      scan: core::cell::Cell::new(validate::OutboundPushScan::new()),
    }
  }

  fn finish(&self) -> Result<validate::FieldFingerprint, Error> {
    let scan = self.scan.take();
    let res = scan.finish();
    self.scan.set(scan);
    res.map_err(Error::Protocol)
  }

  fn is_head(&self) -> bool {
    let scan = self.scan.take();
    let res = scan.is_head();
    self.scan.set(scan);
    res
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
impl<H: Headers + ?Sized> Headers for OutboundPushValidator<'_, H> {
  fn for_each(&self, f: &mut dyn FnMut(crate::headers::HeaderField<'_>)) -> Result<(), Error> {
    self.inner.for_each(&mut |field| {
      let mut scan = self.scan.take();
      scan.observe(field.name(), field.value());
      self.scan.set(scan);
      f(field);
    })
  }
}

/// Bytes reserved at the front of a [`TX_CAP`] workspace for a `PUSH_PROMISE`
/// frame header (`<= 16` bytes) plus its leading Push ID varint (`<= 8` bytes).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
const PUSH_PROMISE_HDR_RESERVE: usize = CTRL_HDR_CAP + 8;

/// Writes a `PUSH_PROMISE` frame (`[0x05][len][push_id][QPACK field section]`)
/// into `out` in a single traversal of `headers`, enforcing `limit`.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn write_push_promise_frame<H: Headers + ?Sized>(
  out: &mut [u8],
  push_id: u64,
  headers: &H,
  limit: Option<u64>,
) -> Result<usize, Error> {
  let max_decoded = limit.map(|l| usize::try_from(l).unwrap_or(usize::MAX));
  let (fs_len, _decoded_size) = {
    let workspace = out
      .get_mut(PUSH_PROMISE_HDR_RESERVE..)
      .ok_or_else(too_large)?;
    match qpack::encode_field_section_from(headers, workspace, max_decoded) {
      Ok(out) => out,
      Err(qpack::EncodeError::TooLarge | qpack::EncodeError::BufferExhausted) => {
        return Err(Error::FieldSectionTooLarge);
      }
      Err(qpack::EncodeError::Qpack(e)) => return Err(Error::Protocol(e.to_h3())),
      Err(qpack::EncodeError::Supplier(e)) => return Err(e),
    }
  };
  let pid_len = varint::len_of(push_id);
  let payload_len = pid_len.checked_add(fs_len).ok_or_else(too_large)?;
  let payload_len64 = u64::try_from(payload_len).map_err(|_| too_large())?;
  let hdr_len = frame::encode_header_raw(frame::PUSH_PROMISE_FRAME_TYPE, payload_len64, out)
    .map_err(|_| too_large())?;
  let pid_dst = out.get_mut(hdr_len..).ok_or_else(too_large)?;
  let n_pid = varint::encode(push_id, pid_dst).map_err(|_| too_large())?;
  let prefix_len = hdr_len.checked_add(n_pid).ok_or_else(too_large)?;
  if prefix_len > PUSH_PROMISE_HDR_RESERVE {
    return Err(too_large());
  }
  let src_end = PUSH_PROMISE_HDR_RESERVE
    .checked_add(fs_len)
    .ok_or_else(too_large)?;
  let frame_len = prefix_len.checked_add(fs_len).ok_or_else(too_large)?;
  out.get(..src_end).ok_or_else(too_large)?;
  out.get(..frame_len).ok_or_else(too_large)?;
  if prefix_len < PUSH_PROMISE_HDR_RESERVE && fs_len != 0 {
    out.copy_within(PUSH_PROMISE_HDR_RESERVE..src_end, prefix_len);
  }
  Ok(frame_len)
}

/// Maps a [`qpack::EncodeError`] from dynamic encoding onto [`Error`].
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn map_dynamic_encode_err(e: qpack::EncodeError) -> Error {
  match e {
    qpack::EncodeError::TooLarge | qpack::EncodeError::BufferExhausted => {
      Error::FieldSectionTooLarge
    }
    qpack::EncodeError::Qpack(q) => Error::Protocol(q.to_h3()),
    qpack::EncodeError::Supplier(s) => s,
  }
}

/// Finishes framing a dynamically encoded HEADERS payload already placed at
/// `out[HEADERS_HDR_RESERVE..HEADERS_HDR_RESERVE + fs_len]`.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn finish_dynamic_headers_frame(out: &mut [u8], fs_len: usize) -> Result<usize, Error> {
  let at = write_frame_header(out, 0, FrameType::Headers, fs_len)?;
  if at > HEADERS_HDR_RESERVE {
    return Err(too_large());
  }
  let src_end = HEADERS_HDR_RESERVE
    .checked_add(fs_len)
    .ok_or_else(too_large)?;
  let frame_len = at.checked_add(fs_len).ok_or_else(too_large)?;
  out.get(..src_end).ok_or_else(too_large)?;
  out.get(..frame_len).ok_or_else(too_large)?;
  if at < HEADERS_HDR_RESERVE && fs_len != 0 {
    out.copy_within(HEADERS_HDR_RESERVE..src_end, at);
  }
  Ok(frame_len)
}

/// Writes a dynamically encoded HEADERS frame (`[header][QPACK field section]`)
/// into `out` using `encoder` for stream `id`, recording the rollback token in
/// `token_out` and rolling back immediately if framing fails post-encode.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn write_dynamic_headers_frame(
  out: &mut [u8],
  encoder: &mut qpack::QpackEncoder,
  id: StreamId,
  pairs: &[qpack::OwnedHeaderField],
  token_out: &mut u16,
) -> Result<usize, Error> {
  let (fs_len, token) = {
    let workspace = out.get_mut(HEADERS_HDR_RESERVE..).ok_or_else(too_large)?;
    encoder
      .encode_pairs_tracked(Some(id), pairs, workspace)
      .map_err(map_dynamic_encode_err)?
  };
  match finish_dynamic_headers_frame(out, fs_len) {
    Ok(frame_len) => {
      *token_out = token;
      Ok(frame_len)
    }
    Err(e) => {
      encoder.rollback_section(id, token);
      Err(e)
    }
  }
}

/// Finishes framing a dynamically encoded `PUSH_PROMISE` payload already placed
/// at `out[PUSH_PROMISE_HDR_RESERVE..PUSH_PROMISE_HDR_RESERVE + fs_len]`.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn finish_dynamic_push_promise_frame(
  out: &mut [u8],
  push_id: u64,
  fs_len: usize,
) -> Result<usize, Error> {
  let pid_len = varint::len_of(push_id);
  let payload_len = pid_len.checked_add(fs_len).ok_or_else(too_large)?;
  let payload_len64 = u64::try_from(payload_len).map_err(|_| too_large())?;
  let hdr_len = frame::encode_header_raw(frame::PUSH_PROMISE_FRAME_TYPE, payload_len64, out)
    .map_err(|_| too_large())?;
  let pid_dst = out.get_mut(hdr_len..).ok_or_else(too_large)?;
  let n_pid = varint::encode(push_id, pid_dst).map_err(|_| too_large())?;
  let prefix_len = hdr_len.checked_add(n_pid).ok_or_else(too_large)?;
  if prefix_len > PUSH_PROMISE_HDR_RESERVE {
    return Err(too_large());
  }
  let src_end = PUSH_PROMISE_HDR_RESERVE
    .checked_add(fs_len)
    .ok_or_else(too_large)?;
  let frame_len = prefix_len.checked_add(fs_len).ok_or_else(too_large)?;
  out.get(..src_end).ok_or_else(too_large)?;
  out.get(..frame_len).ok_or_else(too_large)?;
  if prefix_len < PUSH_PROMISE_HDR_RESERVE && fs_len != 0 {
    out.copy_within(PUSH_PROMISE_HDR_RESERVE..src_end, prefix_len);
  }
  Ok(frame_len)
}

/// Writes a dynamically encoded `PUSH_PROMISE` frame
/// (`[0x05][len][push_id][QPACK field section]`) into `out` using `encoder` for
/// `request_stream`, recording the rollback token in `token_out` and rolling
/// back immediately if framing fails post-encode.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn write_dynamic_push_promise_frame(
  out: &mut [u8],
  encoder: &mut qpack::QpackEncoder,
  request_stream: StreamId,
  push_id: u64,
  pairs: &[qpack::OwnedHeaderField],
  token_out: &mut u16,
) -> Result<usize, Error> {
  let (fs_len, token) = {
    let workspace = out
      .get_mut(PUSH_PROMISE_HDR_RESERVE..)
      .ok_or_else(too_large)?;
    encoder
      .encode_pairs_tracked(Some(request_stream), pairs, workspace)
      .map_err(map_dynamic_encode_err)?
  };
  match finish_dynamic_push_promise_frame(out, push_id, fs_len) {
    Ok(frame_len) => {
      *token_out = token;
      Ok(frame_len)
    }
    Err(e) => {
      encoder.rollback_section(request_stream, token);
      Err(e)
    }
  }
}

/// Writes a HEADERS frame (`[header][QPACK field section]`) for `headers` into
/// `out`, enforcing the peer's `MAX_FIELD_SECTION_SIZE` (`limit`, when advertised)
/// in the SAME traversal that encodes the bytes.
///
/// The field section is encoded once via [`qpack::encode_field_section_from`] into
/// a workspace sized to the transmit slot ([`TX_CAP`], less a small reserve for
/// the prepended frame header), which BOTH writes the bytes AND bounds the RFC
/// 9114 §4.2.2 decoded size against `limit` in a single [`Headers::for_each`]
/// pass. The size check happens inside that pass, *before* and independent of any
/// output-buffer exhaustion, so:
///
/// - a section whose decoded size exceeds the peer's `limit`
///   ([`qpack::EncodeError::TooLarge`]), AND
/// - a section that overflows the local encode workspace
///   ([`qpack::EncodeError::BufferExhausted`] — too large for us to send)
///
/// BOTH map to the LOCAL [`Error::FieldSectionTooLarge`] refusal — never to a peer
/// protocol error such as `QPACK_DECOMPRESSION_FAILED`. On either, this returns
/// WITHOUT writing the frame header, so the caller's transmit slot is discarded
/// (never committed) and `request_sent` / `established` stay false. Only a genuine
/// encoder fault ([`qpack::EncodeError::Qpack`]) or a supplier error surfaces as a
/// protocol/driver error. A non-replayable / interior-mutable [`Headers`] supplier
/// therefore cannot be measured in one pass and encoded differently in another.
fn write_headers_frame<H: Headers + ?Sized>(
  out: &mut [u8],
  headers: &H,
  limit: Option<u64>,
) -> Result<usize, Error> {
  // Encode the field section directly into the transmit slot after a worst-case
  // frame-header gap. Once the real header length is known, the field section is
  // moved down in-place. This keeps the single encode+measure pass but avoids a
  // separate TX_CAP stack scratch and a scratch-to-slot copy.
  let max_decoded = limit.map(|l| usize::try_from(l).unwrap_or(usize::MAX));
  let (fs_len, _decoded_size) = {
    let workspace = out.get_mut(HEADERS_HDR_RESERVE..).ok_or(too_large())?;
    match qpack::encode_field_section_from(headers, workspace, max_decoded) {
      Ok(out) => out,
      // Both "over the peer's limit" and "too large for the local workspace" are a
      // LOCAL refusal, not a peer protocol error.
      Err(qpack::EncodeError::TooLarge | qpack::EncodeError::BufferExhausted) => {
        return Err(Error::FieldSectionTooLarge);
      }
      Err(qpack::EncodeError::Qpack(e)) => return Err(Error::Protocol(e.to_h3())),
      Err(qpack::EncodeError::Supplier(e)) => return Err(e),
    }
  };
  let at = write_frame_header(out, 0, FrameType::Headers, fs_len)?;
  if at > HEADERS_HDR_RESERVE {
    return Err(too_large());
  }
  let src_end = HEADERS_HDR_RESERVE.checked_add(fs_len).ok_or(too_large())?;
  let frame_len = at.checked_add(fs_len).ok_or(too_large())?;
  out.get(..src_end).ok_or(too_large())?;
  out.get(..frame_len).ok_or(too_large())?;
  if at < HEADERS_HDR_RESERVE && fs_len != 0 {
    out.copy_within(HEADERS_HDR_RESERVE..src_end, at);
  }
  Ok(frame_len)
}

/// Writes a DATA frame (`[header][payload]`) for `payload` — the bare-tier path
/// that copies the whole framed DATA into one transmit slot (no refcounted body).
#[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
fn write_data_frame(out: &mut [u8], payload: &[u8]) -> Result<usize, Error> {
  let at = write_frame_header(out, 0, FrameType::Data, payload.len())?;
  copy_into(out, at, payload)
}

/// Writes ONLY a DATA frame header (type + length varints) for a body of
/// `body_len` bytes — the heap-tier vectored path, whose body segment is the held
/// [`DataBuf`](crate::backend::DataBuf) and so is never copied into the ring.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
fn write_data_header(out: &mut [u8], body_len: usize) -> Result<usize, Error> {
  write_frame_header(out, 0, FrameType::Data, body_len)
}

/// Writes a frame header of `(ty, length)` at `out[at..]`, returning the new
/// offset.
fn write_frame_header(
  out: &mut [u8],
  at: usize,
  ty: FrameType,
  length: usize,
) -> Result<usize, Error> {
  let dst = out.get_mut(at..).ok_or(too_large())?;
  let len64 = u64::try_from(length).map_err(|_| too_large())?;
  let n = frame::encode_header(ty, len64, dst).map_err(|_| too_large())?;
  at.checked_add(n).ok_or(too_large())
}

/// Copies `src` into `out[at..]`, returning the index just past it. A `src` that
/// does not fit is a too-large (capacity-exceeded) error.
fn copy_into(out: &mut [u8], at: usize, src: &[u8]) -> Result<usize, Error> {
  let end = at.checked_add(src.len()).ok_or(too_large())?;
  let dst = out.get_mut(at..end).ok_or(too_large())?;
  dst.copy_from_slice(src);
  Ok(end)
}

/// The error for a transmit whose framed bytes exceed [`TX_CAP`].
fn too_large() -> Error {
  Error::Protocol(H3Error::FrameError)
}

/// Returns `true` when `retained` (`[u16 BE len][bytes]…`) already contains
/// an entry equal to `candidate`.
fn contains_origin(retained: &[u8], candidate: &[u8]) -> bool {
  let mut pos = 0usize;
  while pos < retained.len() {
    let rest = retained.get(pos..).unwrap_or(&[]);
    let Ok((consumed, entry)) = origin::decode_origin_entry(rest) else {
      break;
    };
    if entry == candidate {
      return true;
    }
    pos = pos.saturating_add(consumed);
  }
  false
}

/// Maps a transmit-ring enqueue error to a connection [`Error`]. A full ring is
/// retriable ([`Error::WouldBlock`] — drain with `poll_transmit` and retry); an
/// oversized frame (a single frame exceeding [`TX_CAP`]) surfaces from `fill` as
/// the too-large protocol error.
fn map_tx(e: TxError<Error>) -> Error {
  match e {
    TxError::Full => Error::WouldBlock,
    TxError::Fill(inner) => inner,
  }
}

/// Whether `role` is a critical stream (a control or QPACK encoder/decoder
/// stream, either direction): closing one is `H3_CLOSED_CRITICAL_STREAM` and a
/// duplicate is `H3_STREAM_CREATION_ERROR` (RFC 9114 §6.2.1). The request stream
/// is not critical in this sense (its FIN ends the tunnel).
const fn is_critical_role(role: StreamRole) -> bool {
  matches!(
    role,
    StreamRole::ControlIn
      | StreamRole::ControlOut
      | StreamRole::QpackEncIn
      | StreamRole::QpackEncOut
      | StreamRole::QpackDecIn
      | StreamRole::QpackDecOut
  )
}

/// Classifies an inbound uni-stream type code into the [`UniRole`] we track, or
/// [`UniRole::Ignored`] for a GREASE / unknown stream type.
///
/// The push stream type (0x01) is a KNOWN type, not GREASE: an endpoint that reaches
/// this function with it has not enabled server push, so it is [`H3Error::IdError`]
/// (RFC 9114 §6.2.2 / §7.2.7), not an ignored stream. A client that enabled push
/// reads the stream's push ID before classification.
const fn classify_stream_type(ty: u64) -> Result<UniRole, H3Error> {
  Ok(match ty {
    STREAM_TYPE_CONTROL => UniRole::ControlIn,
    STREAM_TYPE_PUSH => return Err(H3Error::IdError),
    STREAM_TYPE_QPACK_ENC => UniRole::QpackEncIn,
    STREAM_TYPE_QPACK_DEC => UniRole::QpackDecIn,
    _ => UniRole::Ignored,
  })
}

/// Whether `id` is a client-initiated bidirectional QUIC stream ID — the kind every
/// HTTP/3 request stream is (RFC 9114 §6.1) — read from its two low bits, both clear
/// for that kind (RFC 9000 §2.1).
const fn is_client_bidi(id: u64) -> bool {
  (id & 0x03) == 0
}

/// Whether `id` is a server-initiated unidirectional QUIC stream ID — the kind
/// every HTTP/3 push stream is (RFC 9114 §6.2.2 / RFC 9000 §2.1: both low bits set).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
const fn is_server_uni(id: u64) -> bool {
  (id & 0x03) == 0x03
}

/// How an inbound entrance routes a stream id that has no request entry: by its QUIC
/// type alone (RFC 9000 §2.1). Registration admits only client-initiated bidirectional
/// ids, so a stored id is always a request stream and this split is total.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AbsentStream {
  /// A unidirectional stream (bit `0x02` set): the peer's control or QPACK stream,
  /// another inbound uni stream, or one of our own, routed through the `uni` table and
  /// `roles` as before.
  Uni,
  /// A request id without an entry — reset, retired, rejected at capacity or after our
  /// GOAWAY, or never provided — or, on a server, a server-initiated bidirectional id.
  /// Its bytes are absorbed, and its FIN or `RESET_STREAM` only clears a pending
  /// `STOP_SENDING` (the peer's sending half has ended, RFC 9000 §3.5).
  Spent,
  /// A server-initiated bidirectional stream on a client: a connection error of type
  /// `H3_STREAM_CREATION_ERROR` (RFC 9114 §6.1), at every inbound entrance, since a lone
  /// `RESET_STREAM` is a receipt of the stream too (RFC 9000 §3.2).
  ServerBidi,
}

/// Classifies stream `id`, which has no request entry, on a client (`is_client`) or a
/// server. On a server a server-initiated bidirectional id is spent: an HTTP/3 server
/// opens no bidirectional stream, and the QUIC stack already refuses a peer's frame on
/// one it has not opened (RFC 9000 §19.8).
const fn absent_stream(is_client: bool, id: u64) -> AbsentStream {
  if (id & 0x02) != 0 {
    AbsentStream::Uni
  } else if is_client && (id & 0x01) != 0 {
    AbsentStream::ServerBidi
  } else {
    AbsentStream::Spent
  }
}

/// The largest client-initiated bidirectional stream ID a varint can hold, 2^62-4:
/// the largest identifier a server's GOAWAY can carry (RFC 9114 §5.2).
const MAX_REQUEST_STREAM_ID: u64 = 0x3fff_ffff_ffff_fffc;

/// The smallest client-initiated bidirectional stream ID strictly above `id` — the
/// next request stream after it (RFC 9000 §2.1) — or `None` for an `id` at or past
/// [`MAX_REQUEST_STREAM_ID`], above which no request stream ID exists. `None` is
/// reported, never a saturated value, because saturating would land ON an accepted
/// request and a GOAWAY carrying it would declare that request unprocessed.
const fn next_request_stream_id(id: u64) -> Option<u64> {
  match (id | 0x03).checked_add(1) {
    Some(next) if next <= MAX_REQUEST_STREAM_ID => Some(next),
    _ => None,
  }
}

/// The inverse of [`StreamRole::index`].
const fn role_from_index(i: usize) -> Option<StreamRole> {
  Some(match i {
    0 => StreamRole::ControlOut,
    1 => StreamRole::ControlIn,
    2 => StreamRole::QpackEncOut,
    3 => StreamRole::QpackEncIn,
    4 => StreamRole::QpackDecOut,
    5 => StreamRole::QpackDecIn,
    6 => StreamRole::Request,
    _ => return None,
  })
}

const _: () = assert!(TX_CAP > 16, "a transmit slot must hold a frame header");
const _: () = assert!(
  core::mem::size_of::<OptGoAwayId>() == 8,
  "OptGoAwayId must fit in one 64-bit word"
);
const _: () = assert!(
  core::mem::size_of::<CtrlCur>() <= 40,
  "CtrlCur must not grow past 40 bytes"
);

#[cfg(all(test, any(feature = "std", feature = "alloc")))]
mod tests;
