//! The driver-facing vocabulary: stream identity, transmit intents, and events.

use derive_more::{Display, IsVariant, TryUnwrap, Unwrap};
use http_semantics::priority::Priority;

/// The QUIC stream ID of a stream (RFC 9000 §2.1), as the driver's QUIC stack assigned
/// it; the core never mints these.
///
/// It is not opaque: the core reads its two low bits, the initiator (`0x01`) and the
/// direction (`0x02`). A request stream must be client-initiated bidirectional (both
/// bits clear, RFC 9114 §6.1), and an inbound id with no request entry is routed by its
/// type — a unidirectional id is a new or tracked uni stream, a bidirectional one a
/// spent request stream, and a server-initiated bidirectional one on a client a
/// stream-creation error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct StreamId(u64);

impl StreamId {
  /// Wraps the QUIC stream ID the driver's QUIC stack assigned.
  #[inline(always)]
  pub const fn new(id: u64) -> Self {
    Self(id)
  }

  /// The underlying id.
  #[inline(always)]
  pub const fn get(self) -> u64 {
    self.0
  }
}

/// The role a tracked stream plays in the connection (a fixed, bounded set).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, Display)]
#[display("{}", self.as_str())]
#[non_exhaustive]
pub enum StreamRole {
  /// Our outbound control stream (carries our SETTINGS).
  ControlOut,
  /// The peer's control stream (carries its SETTINGS).
  ControlIn,
  /// Our QPACK encoder stream (idle while the dynamic table is disabled).
  QpackEncOut,
  /// The peer's QPACK encoder stream.
  QpackEncIn,
  /// Our QPACK decoder stream (idle).
  QpackDecOut,
  /// The peer's QPACK decoder stream.
  QpackDecIn,
  /// The bidirectional request stream carrying the CONNECT + DATA tunnel.
  Request,
}

/// The number of distinct [`StreamRole`] variants (the bound for role-indexed
/// fixed arrays in the connection).
pub(crate) const ROLE_COUNT: usize = 7;

impl StreamRole {
  /// A stable, snake_case name for the role (logging / diagnostics).
  #[inline(always)]
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::ControlOut => "control_out",
      Self::ControlIn => "control_in",
      Self::QpackEncOut => "qpack_enc_out",
      Self::QpackEncIn => "qpack_enc_in",
      Self::QpackDecOut => "qpack_dec_out",
      Self::QpackDecIn => "qpack_dec_in",
      Self::Request => "request",
    }
  }

  /// A dense `0..ROLE_COUNT` index for this role, for indexing a fixed array.
  #[inline(always)]
  pub(crate) const fn index(self) -> usize {
    match self {
      Self::ControlOut => 0,
      Self::ControlIn => 1,
      Self::QpackEncOut => 2,
      Self::QpackEncIn => 3,
      Self::QpackDecOut => 4,
      Self::QpackDecIn => 5,
      Self::Request => 6,
    }
  }
}

/// A piece of a body, lent out of the input of the `Connection::handle_stream` call that
/// found it.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct DataItem<'a> {
  payload: &'a [u8],
  offset: usize,
}

impl core::fmt::Debug for DataItem<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("DataItem")
      .field("payload_len", &self.payload.len())
      .field("offset", &self.offset)
      .finish_non_exhaustive()
  }
}

impl<'a> DataItem<'a> {
  /// A piece whose `payload` lies at `offset` of the input.
  #[inline]
  pub const fn new(payload: &'a [u8], offset: usize) -> Self {
    Self { payload, offset }
  }

  /// The octets of the body.
  #[inline]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }

  /// Where [`payload`](Self::payload) lies in the input. Who owns that input can keep the
  /// octets where they are.
  #[inline]
  pub const fn place(&self) -> core::ops::Range<usize> {
    self.offset..self.offset.saturating_add(self.payload.len())
  }
}

/// What became of a stream that a driver gave to `Connection::provide_stream`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant)]
pub enum Provided {
  /// The connection knows the stream, or knew it already.
  Registered,
  /// The stream was turned away, and the connection goes on. The transmits that abort
  /// it are queued. A stream that came after our GOAWAY gets none while four other
  /// aborts wait, for the GOAWAY has told the client already.
  Rejected,
  /// The connection has failed, now or before. [`Event::ConnError`] says why.
  Failed,
}

/// What kind of stream a [`Transmit`] targets — so the driver knows the quinn call.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, Unwrap, TryUnwrap)]
#[unwrap(ref, ref_mut)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum StreamKind {
  /// An existing stream (already opened + provided).
  Existing(StreamId),
  /// Open a new unidirectional stream for this role, then write.
  OpenUni(StreamRole),
  /// Open the bidirectional request stream, then write.
  OpenRequest,
  /// Abort the existing request stream `id` with QUIC `RESET_STREAM` carrying
  /// application error `code` — NOT "write bytes". A [`Transmit`] with this kind
  /// has empty [`bytes`](Transmit::bytes) and a `false` [`fin`](Transmit::fin); the
  /// driver issues `reset_stream(id, code)` on the QUIC stream instead of `write`.
  /// Emitted for a stream-scoped HTTP/3 error (a malformed message on a general
  /// request stream, or a request rejected after our GOAWAY with
  /// [`H3Error`](crate::error::H3Error)`::RequestRejected`), which resets just that
  /// stream while the connection and every other stream stay live — unlike a
  /// connection-fatal error, which surfaces an [`Event::ConnError`] and closes the
  /// whole connection.
  // `Unwrap`/`TryUnwrap` cannot generate an accessor for a struct-like (anonymous
  // record) variant, so skip it for those two derives; `IsVariant` still yields
  // `is_reset_stream`, and callers destructure the fields via a `match` / `if let`.
  #[unwrap(ignore)]
  #[try_unwrap(ignore)]
  ResetStream {
    /// The request stream to abort.
    id: StreamId,
    /// The QUIC application error code to reset it with (an [`H3Error`] code).
    ///
    /// [`H3Error`]: crate::error::H3Error
    code: u64,
  },
  /// Abort READING the request stream `id`: ask the peer to stop sending with QUIC
  /// `STOP_SENDING` carrying application error `code` — NOT "write bytes". Like
  /// [`ResetStream`](Self::ResetStream) it has empty [`bytes`](Transmit::bytes) and a
  /// `false` [`fin`](Transmit::fin); the driver issues `stop_sending(id, code)` (for
  /// example quinn's `RecvStream::stop`) instead of `write`. Emitted right after the
  /// `ResetStream` whenever both directions of a request stream are aborted while the
  /// peer's sending half is still open (RFC 9114 §4.1.1) — including requests rejected
  /// after our GOAWAY with [`H3Error`](crate::error::H3Error)`::RequestRejected`,
  /// deferred stream-error resets, and explicit `Connection::reset_stream` calls. Bytes the peer sent before it saw the stop may
  /// still arrive on `id`; `Connection::handle_stream` absorbs them.
  // Struct-like, so skipped by `Unwrap` / `TryUnwrap` for the reason `ResetStream` is.
  #[unwrap(ignore)]
  #[try_unwrap(ignore)]
  StopSending {
    /// The request stream whose receiving half to abort.
    id: StreamId,
    /// The QUIC application error code to stop it with (an [`H3Error`] code).
    ///
    /// [`H3Error`]: crate::error::H3Error
    code: u64,
  },
}

/// Bytes the driver must write on a stream, as an ordered vector of slices (so a
/// DATA frame's body is never copied just to concatenate it onto its header), the
/// target stream, and whether to FIN afterwards.
///
/// Most transmits are single-segment: SETTINGS, the QPACK stream preambles,
/// HEADERS (request / response / trailers), and an empty FIN each carry one slice
/// (with [`segments`](Self::segments) of length 1). A DATA transmit is
/// **vectored**: segment 0 is the DATA frame header (type + length varints) and
/// segment 1 is the body, so the body slice points straight at the held buffer
/// (zero-copy) — write the two in order with a vectored `writev`. A
/// [`StreamKind::ResetStream`] or [`StreamKind::StopSending`] transmit carries no
/// slices (an abort: the driver issues `reset_stream(id, code)` or
/// `stop_sending(id, code)` instead of writing).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Transmit<'a> {
  kind: StreamKind,
  segments: [&'a [u8]; 2],
  seg_count: usize,
  fin: bool,
}

impl core::fmt::Debug for Transmit<'_> {
  /// The stream kind, the total length of the segments, their count and the
  /// FIN flag; never the segments, which are the encoded frames and carry the
  /// field values of a HEADERS block and the payload of DATA.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Transmit")
      .field("kind", &self.kind)
      .field("len", &self.len())
      .field("seg_count", &self.seg_count)
      .field("fin", &self.fin)
      .finish_non_exhaustive()
  }
}

impl<'a> Transmit<'a> {
  /// Constructs a single-segment transmit (one slice). Used by the header / FIN /
  /// reset paths; DATA uses [`with_segments`](Self::with_segments).
  #[inline(always)]
  pub const fn new(kind: StreamKind, bytes: &'a [u8], fin: bool) -> Self {
    Self {
      kind,
      segments: [bytes, &[]],
      seg_count: 1,
      fin,
    }
  }

  /// Constructs a vectored transmit from `segments[..seg_count]` (segment 0 then
  /// segment 1). `seg_count` is clamped to the segment array length, so an
  /// out-of-range count cannot widen the exposed slice.
  #[inline(always)]
  pub const fn with_segments(
    kind: StreamKind,
    segments: [&'a [u8]; 2],
    seg_count: usize,
    fin: bool,
  ) -> Self {
    let seg_count = if seg_count > 2 { 2 } else { seg_count };
    Self {
      kind,
      segments,
      seg_count,
      fin,
    }
  }

  /// Which stream to write on / open.
  #[inline(always)]
  pub const fn kind(&self) -> StreamKind {
    self.kind
  }

  /// The slices to write, in order (use with a vectored `writev`). A DATA transmit
  /// yields `[frame-header, body]`; every other transmit yields a single slice.
  #[inline(always)]
  pub fn segments(&self) -> &[&'a [u8]] {
    self.segments.get(..self.seg_count).unwrap_or(&[])
  }

  /// The first segment, for single-segment callers (SETTINGS / QPACK / HEADERS /
  /// FIN). For a multi-segment DATA transmit this is just the frame header; use
  /// [`segments`](Self::segments) to get the body too.
  #[inline(always)]
  pub fn bytes(&self) -> &'a [u8] {
    match self.segments.first() {
      Some(seg) => seg,
      None => &[],
    }
  }

  /// Whether to FIN the stream after writing.
  #[inline(always)]
  pub const fn fin(&self) -> bool {
    self.fin
  }

  /// The total byte length across every segment.
  #[inline]
  pub fn len(&self) -> usize {
    let mut total = 0usize;
    for seg in self.segments() {
      total = total.saturating_add(seg.len());
    }
    total
  }

  /// Whether the transmit carries no bytes (e.g. an empty FIN or a reset).
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
}

/// Summary of a received RFC 9412 `ORIGIN` frame.
///
/// Describes the valid entries carried by that received `ORIGIN` frame (not
/// the cumulative set). Read the accumulated peer origins through
/// `Connection::peer_origins`; per RFC 8336 §2.3, the driver must also include
/// the connection's initial origin (scheme `https`, SNI host, remote port) when
/// forming the full Origin Set.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct OriginInfo {
  count: u16,
  encoded_len: u16,
  complete: bool,
}

impl OriginInfo {
  /// Constructs a complete summary from the entry count and encoded byte length.
  #[inline(always)]
  pub const fn new(count: u16, encoded_len: u16) -> Self {
    Self {
      count,
      encoded_len,
      complete: true,
    }
  }

  /// Constructs a summary with an explicit completeness flag (`false` when one
  /// or more valid entries were skipped due to local size/count limits or the
  /// 1,024-byte per-frame cap).
  #[inline(always)]
  pub const fn with_complete(count: u16, encoded_len: u16, complete: bool) -> Self {
    Self {
      count,
      encoded_len,
      complete,
    }
  }

  /// Number of validated ASCII origins in the received `ORIGIN` frame.
  #[inline(always)]
  pub const fn count(self) -> usize {
    self.count as usize
  }

  /// Encoded byte length (`2 + origin.len()` per entry) of the validated ASCII
  /// origins in the received `ORIGIN` frame.
  #[inline(always)]
  pub const fn encoded_len(self) -> usize {
    self.encoded_len as usize
  }

  /// Returns `true` when the received `ORIGIN` frame carried zero valid origins.
  #[inline(always)]
  pub const fn is_empty(self) -> bool {
    self.count == 0
  }

  /// Returns `true` when every valid entry in the `ORIGIN` frame was processed
  /// within local storage and per-frame bounds, or `false` when one or more
  /// entries were skipped because they did not fit or lay past 1,024 bytes.
  #[inline(always)]
  pub const fn is_complete(self) -> bool {
    self.complete
  }
}

/// The stream or push identified by an RFC 9218 `PRIORITY_UPDATE` frame.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant, TryUnwrap)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum PriorityTarget {
  /// A client-initiated bidirectional request stream (`0xf0700`).
  Request(StreamId),
  /// A server push identifier (`0xf0701`).
  Push(u64),
}

/// A decoded RFC 9218 `PRIORITY_UPDATE` control-stream signal.
///
/// Scheduling stays with the driver; the core validates and surfaces the
/// parsed [`PriorityTarget`] and [`Priority`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct PriorityUpdate {
  id: u64,
  is_push: bool,
  priority: Priority,
}

impl PriorityUpdate {
  /// Constructs a request-stream priority update (`0xf0700`).
  #[inline(always)]
  pub const fn for_request(id: StreamId, priority: Priority) -> Self {
    Self {
      id: id.get(),
      is_push: false,
      priority,
    }
  }

  /// Constructs a push-stream priority update (`0xf0701`).
  #[inline(always)]
  pub const fn for_push(push_id: u64, priority: Priority) -> Self {
    Self {
      id: push_id,
      is_push: true,
      priority,
    }
  }

  /// The targeted request stream or push ID.
  #[inline(always)]
  pub const fn target(self) -> PriorityTarget {
    if self.is_push {
      PriorityTarget::Push(self.id)
    } else {
      PriorityTarget::Request(StreamId::new(self.id))
    }
  }

  /// The parsed RFC 9218 priority parameters.
  #[inline(always)]
  pub const fn priority(self) -> Priority {
    self.priority
  }

  /// Returns `true` when this update targets a request stream.
  #[inline(always)]
  pub const fn is_request(self) -> bool {
    !self.is_push
  }

  /// Returns `true` when this update targets a push stream.
  #[inline(always)]
  pub const fn is_push(self) -> bool {
    self.is_push
  }
}

/// An owned connection-level signal, drained via `Connection::poll_event`.
///
/// Stream opening is *not* signalled here: the core asks the driver to open a
/// stream via a [`Transmit`] whose [`StreamKind`] is
/// [`OpenUni`](StreamKind::OpenUni) / [`OpenRequest`](StreamKind::OpenRequest),
/// drained from `Connection::poll_transmit`. Events carry lifecycle signals only.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, Unwrap, TryUnwrap)]
#[unwrap(ref, ref_mut)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum Event {
  /// The CONNECT exchange completed (2xx sent/seen); the tunnel is open.
  Established,
  /// The request stream's FIN was observed (graceful tunnel end).
  PeerClosed,
  /// The peer reset the request stream with this application error code.
  Reset(u64),
  /// The peer began a graceful shutdown with a GOAWAY frame (RFC 9114 §5.2), and this
  /// is the identifier it carried. GOAWAY by itself does not close the connection.
  ///
  /// - **From a server** (a client receives this): a client-initiated bidirectional
  ///   stream ID. Requests on streams at or above it will not be processed, so they
  ///   may be retried on a new connection; those below it may still complete. No new
  ///   request may be opened on this connection (`Error::GoingAway`).
  /// - **From a client** (a server receives this): a push ID. The server promises no
  ///   new push afterwards, and opens no push stream for an ID at or above it.
  ///
  /// Raised for the first GOAWAY and for each that lowers the identifier; a repeat of
  /// the current one raises nothing. It is held apart from the queue of the other
  /// events, so it never takes their slots nor waits on them: `Connection::poll_event`
  /// delivers it once the queued events are out, carrying the lowest identifier by
  /// then, and never after a terminal `ConnError`. `Connection::peer_goaway` holds the
  /// current identifier.
  // No `Unwrap` accessor: the crate's API is panic-free, so only the fallible
  // `try_unwrap_go_away*` forms exist for it.
  #[unwrap(ignore)]
  GoAway(u64),
  /// The server advertised origins in an RFC 9412 `ORIGIN` frame (`0x0c`).
  ///
  /// [`OriginInfo`] describes the received frame itself. Read the accumulated
  /// peer origins with `Connection::peer_origins`, and add the connection's
  /// initial origin (scheme `https`, SNI host, remote port) in the driver per
  /// RFC 8336 §2.3. It takes none of the places that `Limits::with_max_events` counts.
  #[unwrap(ignore)]
  Origin(OriginInfo),
  /// The client sent an RFC 9218 `PRIORITY_UPDATE` frame (`0xf0700` or
  /// `0xf0701`) on its control stream. Scheduling policy remains with the driver.
  ///
  /// For tracked request streams, the latest priority is also recorded on the
  /// stream and readable via `Connection::stream_priority`. Updates may arrive for
  /// closed, never-opened, or far-future client-initiated bidirectional stream IDs
  /// (RFC 9218 §7.2); the driver must bound any storage it retains for streams
  /// that do not yet exist.
  ///
  /// None is dropped. A later update takes the place of an earlier one for the same
  /// stream that still waits; and when every place of `Limits::with_max_events` is
  /// taken, the connection stops in front of the next `PRIORITY_UPDATE` frame
  /// (`Frames::taken`).
  #[unwrap(ignore)]
  PriorityUpdate(PriorityUpdate),
  /// The client advertised a new maximum Push ID in an RFC 9114 §7.2.7
  /// `MAX_PUSH_ID` frame (`0x0d`, server `General` mode).
  #[unwrap(ignore)]
  MaxPushId(u64),
  /// The peer cancelled a server push via an RFC 9114 §7.2.3 `CANCEL_PUSH`
  /// frame (`0x03`, `General` mode).
  ///
  /// On a client, receiving a server-sent `CANCEL_PUSH` also aborts an already
  /// open inbound push stream for that Push ID even if response bytes have
  /// arrived.
  #[unwrap(ignore)]
  CancelPush(u64),
  /// The server opened an inbound unidirectional push stream (`0x01`, client
  /// `General` mode). Read its associated Push ID with `Connection::push_id_of`.
  #[unwrap(ignore)]
  PushStream(StreamId),
  /// A stream that had been blocked awaiting RFC 9204 QPACK dynamic-table
  /// inserts now has all required entries available. Call
  /// `Connection::handle_stream` on this stream (even with an empty slice `&[]`)
  /// to decode and drain its unblocked headers and buffered frames, then give
  /// again a FIN that `Connection::handle_stream_fin` refused with `Error::Blocked`.
  #[unwrap(ignore)]
  StreamUnblocked(StreamId),
  /// A terminal connection-level HTTP/3 error; the driver closes the connection.
  ConnError(crate::error::H3Error),
}

const _: () = assert!(
  core::mem::size_of::<Event>() <= 16,
  "Event must stay compact (<= 16 bytes) across all tiers and target architectures"
);

#[cfg(test)]
mod tests;
