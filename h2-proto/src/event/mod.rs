//! Driver-facing HTTP/2 connection vocabulary: [`Transmit`] slices, queued
//! [`Event`] notices, and borrowed [`InboundItem`] callbacks.
//!
//! Every enum uses unit or newtype variants with named payload structs whose
//! fields stay private behind accessors. Every `Debug` implementation prints
//! only lengths, counts, flags, and identifiers, never raw header values,
//! payloads, opaque ping bytes, or peer debug bytes.

use core::{fmt, ops::Range};

use derive_more::{IsVariant, TryUnwrap};

use crate::{
  error::H2Error,
  frame::{PING_PAYLOAD_LEN, Settings},
  hpack::HeaderField,
  priority::Priority,
  stream_id::StreamId,
  validate::ValidatedMeta,
};

#[cfg(test)]
mod tests;

/// Octets that the transport takes next: a control frame, or a header block. A
/// body is never among them, see `Connection::start_data`.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct Transmit<'a> {
  bytes: &'a [u8],
}

impl fmt::Debug for Transmit<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Transmit")
      .field("len", &self.len())
      .finish_non_exhaustive()
  }
}

impl<'a> Transmit<'a> {
  /// Constructs a transmit of `bytes`.
  #[inline]
  pub const fn new(bytes: &'a [u8]) -> Self {
    Self { bytes }
  }

  /// Returns the octets to write, in order.
  #[inline]
  pub const fn bytes(&self) -> &'a [u8] {
    self.bytes
  }

  /// Returns how many octets these are.
  #[inline]
  pub const fn len(&self) -> usize {
    self.bytes.len()
  }

  /// Returns `true` when there are none.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.bytes.is_empty()
  }
}

/// What the items and events of a stream have in common: the number that the driver
/// has attached to it.
macro_rules! attached_number {
  () => {
    /// The same with the number that belongs to the stream.
    #[inline]
    #[must_use]
    pub const fn with_attached(mut self, attached: Option<u32>) -> Self {
      self.attached = attached;
      self
    }

    /// Returns the number that `Connection::attach` had given to the stream when
    /// this was noticed.
    #[inline]
    pub const fn attached(&self) -> Option<u32> {
      self.attached
    }
  };
}

/// Payload for [`Event::PeerSettings`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct SettingsEvent {
  peer_settings: Settings,
  is_initial: bool,
}

impl SettingsEvent {
  /// Creates a peer-settings event payload.
  #[inline]
  pub const fn new(peer_settings: Settings, is_initial: bool) -> Self {
    Self {
      peer_settings,
      is_initial,
    }
  }

  /// Returns the peer's updated effective [`Settings`].
  #[inline]
  pub const fn peer_settings(&self) -> Settings {
    self.peer_settings
  }

  /// Returns `true` for the peer's mandatory initial `SETTINGS` handshake frame.
  #[inline]
  pub const fn is_initial(&self) -> bool {
    self.is_initial
  }
}

/// Payload for [`Event::Ping`].
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct PingEvent {
  opaque_data: [u8; PING_PAYLOAD_LEN],
  ack: bool,
}

impl fmt::Debug for PingEvent {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PingEvent")
      .field("ack", &self.ack)
      .field("opaque_len", &PING_PAYLOAD_LEN)
      .finish_non_exhaustive()
  }
}

impl PingEvent {
  /// Creates a `PING` event payload.
  #[inline]
  pub const fn new(opaque_data: [u8; PING_PAYLOAD_LEN], ack: bool) -> Self {
    Self { opaque_data, ack }
  }

  /// Returns the 8-octet opaque ping payload.
  #[inline]
  pub const fn opaque_data(&self) -> &[u8; PING_PAYLOAD_LEN] {
    &self.opaque_data
  }

  /// Returns `true` if this is a peer `PING ACK`.
  #[inline]
  pub const fn is_ack(&self) -> bool {
    self.ack
  }
}

/// Payload for [`Event::GoAway`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct GoAwayEvent {
  last_stream_id: StreamId,
  error_code: H2Error,
  debug_len: usize,
}

impl GoAwayEvent {
  /// Creates a `GOAWAY` event payload.
  #[inline]
  pub const fn new(last_stream_id: StreamId, error_code: H2Error, debug_len: usize) -> Self {
    Self {
      last_stream_id,
      error_code,
      debug_len,
    }
  }

  /// Returns the peer's highest processed stream identifier.
  #[inline]
  pub const fn last_stream_id(&self) -> StreamId {
    self.last_stream_id
  }

  /// Returns the HTTP/2 error code carried in the `GOAWAY` frame.
  #[inline]
  pub const fn error_code(&self) -> H2Error {
    self.error_code
  }

  /// Returns the length in octets of optional debug data delivered via
  /// [`InboundItem::GoAway`].
  #[inline]
  pub const fn debug_len(&self) -> usize {
    self.debug_len
  }
}

/// Payload for [`Event::StreamGoAway`].
///
/// Emitted for each locally initiated stream whose identifier exceeds a
/// received `GOAWAY` frame's `last_stream_id` (RFC 9113 §6.8). The peer
/// guarantees it did not process any such stream, so every stream reported
/// here is safe to retry on a fresh connection.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct StreamGoAwayEvent {
  stream_id: StreamId,
  error_code: H2Error,
  attached: Option<u32>,
}

impl StreamGoAwayEvent {
  /// Creates a stream-excluded-by-`GOAWAY` event payload.
  #[inline]
  pub const fn new(stream_id: StreamId, error_code: H2Error) -> Self {
    Self {
      stream_id,
      error_code,
      attached: None,
    }
  }

  attached_number!();

  /// Returns the locally initiated stream identifier excluded by `GOAWAY`.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the HTTP/2 error code carried by the `GOAWAY` frame.
  #[inline]
  pub const fn error_code(&self) -> H2Error {
    self.error_code
  }

  /// Returns `true`: per RFC 9113 §6.8, any stream excluded by `GOAWAY` was
  /// never processed by the peer and is safe to retry on a new connection.
  #[inline]
  pub const fn is_retryable(&self) -> bool {
    true
  }
}

/// Payload for [`Event::RstStream`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RstStreamEvent {
  stream_id: StreamId,
  error_code: H2Error,
  attached: Option<u32>,
}

impl RstStreamEvent {
  /// Creates a `RST_STREAM` event payload.
  #[inline]
  pub const fn new(stream_id: StreamId, error_code: H2Error) -> Self {
    Self {
      stream_id,
      error_code,
      attached: None,
    }
  }

  attached_number!();

  /// Returns the reset stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the peer's error code.
  #[inline]
  pub const fn error_code(&self) -> H2Error {
    self.error_code
  }
}

/// Payload for [`Event::WindowUpdate`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct WindowUpdateEvent {
  stream_id: StreamId,
  increment: u32,
  attached: Option<u32>,
}

impl WindowUpdateEvent {
  /// Creates a `WINDOW_UPDATE` event payload.
  #[inline]
  pub const fn new(stream_id: StreamId, increment: u32) -> Self {
    Self {
      stream_id,
      increment,
      attached: None,
    }
  }

  attached_number!();

  /// Returns the updated stream identifier (`StreamId::ZERO` for connection
  /// flow control).
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the non-zero window increment.
  #[inline]
  pub const fn increment(&self) -> u32 {
    self.increment
  }
}

/// Payload for [`Event::PriorityUpdate`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct PriorityUpdateEvent {
  stream_id: StreamId,
  priority: Priority,
  attached: Option<u32>,
}

impl PriorityUpdateEvent {
  /// Creates a `PRIORITY_UPDATE` event payload.
  #[inline]
  pub const fn new(stream_id: StreamId, priority: Priority) -> Self {
    Self {
      stream_id,
      priority,
      attached: None,
    }
  }

  attached_number!();

  /// Returns the prioritized client request stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the parsed RFC 9218 [`Priority`].
  #[inline]
  pub const fn priority(&self) -> Priority {
    self.priority
  }
}

/// Payload for [`Event::StreamError`] and [`InboundItem::HeadersRejected`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct StreamErrorEvent {
  stream_id: StreamId,
  error_code: H2Error,
  attached: Option<u32>,
}

impl StreamErrorEvent {
  /// Creates a stream-error event payload.
  #[inline]
  pub const fn new(stream_id: StreamId, error_code: H2Error) -> Self {
    Self {
      stream_id,
      error_code,
      attached: None,
    }
  }

  attached_number!();

  /// Returns the affected stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the HTTP/2 error code queued in `RST_STREAM`.
  #[inline]
  pub const fn error_code(&self) -> H2Error {
    self.error_code
  }
}

/// Payload for [`Event::ConnError`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ConnErrorEvent {
  error_code: H2Error,
}

impl ConnErrorEvent {
  /// Creates a connection-error event payload.
  #[inline]
  pub const fn new(error_code: H2Error) -> Self {
    Self { error_code }
  }

  /// Returns the fatal connection error code queued in `GOAWAY`.
  #[inline]
  pub const fn error_code(&self) -> H2Error {
    self.error_code
  }
}

/// Owned, `Copy` connection lifecycle notices queued during `handle_bytes` and
/// drained via `Connection::poll_event`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum Event {
  /// Peer's `SETTINGS` frame was received and applied (a `SETTINGS ACK` has
  /// been queued automatically).
  PeerSettings(SettingsEvent),
  /// Peer acknowledged our oldest pending `SETTINGS` frame.
  SettingsAck,
  /// Peer sent a `PING` (a `PING ACK` was queued automatically) or `PING ACK`.
  Ping(PingEvent),
  /// Peer sent a `GOAWAY` frame.
  ///
  /// Every locally initiated stream with `stream_id > last_stream_id` was
  /// removed and is also reported via [`Event::StreamGoAway`]; per RFC 9113
  /// §6.8 those excluded streams were never processed by the peer and are safe
  /// to retry on a fresh connection. Streams at or below `last_stream_id` may
  /// still complete normally.
  GoAway(GoAwayEvent),
  /// A locally initiated stream was removed because its identifier exceeded a
  /// received `GOAWAY` frame's `last_stream_id` (RFC 9113 §6.8); it was never
  /// processed by the peer and is safe to retry on a fresh connection.
  StreamGoAway(StreamGoAwayEvent),
  /// Peer reset an active stream with `RST_STREAM`.
  RstStream(RstStreamEvent),
  /// Peer sent a connection or stream `WINDOW_UPDATE`.
  WindowUpdate(WindowUpdateEvent),
  /// Client sent an RFC 9218 `PRIORITY_UPDATE` for a request stream.
  PriorityUpdate(PriorityUpdateEvent),
  /// A stream-scoped protocol or semantic violation caused an automatic
  /// `RST_STREAM` while keeping the connection alive.
  StreamError(StreamErrorEvent),
  /// A connection-scoped protocol violation or budget breach caused an
  /// automatic `GOAWAY` and closed the connection.
  ConnError(ConnErrorEvent),
}

/// One decoded HPACK header field delivered inside [`InboundItem::HeaderField`].
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct HeaderFieldItem<'a> {
  stream_id: StreamId,
  field: HeaderField<'a>,
  attached: Option<u32>,
}

impl fmt::Debug for HeaderFieldItem<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HeaderFieldItem")
      .field("stream_id", &self.stream_id)
      .field("name_len", &self.field.name().len())
      .field("value_len", &self.field.value().len())
      .field("never_index", &self.field.never_index())
      .finish_non_exhaustive()
  }
}

impl<'a> HeaderFieldItem<'a> {
  /// Creates a decoded header-field item.
  #[inline]
  pub const fn new(stream_id: StreamId, field: HeaderField<'a>) -> Self {
    Self {
      stream_id,
      field,
      attached: None,
    }
  }

  attached_number!();

  /// Returns the stream carrying this header field.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the borrowed decoded [`HeaderField`].
  #[inline]
  pub const fn field(&self) -> HeaderField<'a> {
    self.field
  }
}

/// Completion notice for a validated HTTP/2 header block delivered via
/// [`InboundItem::HeadersComplete`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct HeadersCompleteItem {
  stream_id: StreamId,
  meta: ValidatedMeta,
  end_stream: bool,
  is_trailers: bool,
  attached: Option<u32>,
}

impl HeadersCompleteItem {
  /// Creates a completed-headers item.
  #[inline]
  pub const fn new(
    stream_id: StreamId,
    meta: ValidatedMeta,
    end_stream: bool,
    is_trailers: bool,
  ) -> Self {
    Self {
      stream_id,
      meta,
      end_stream,
      is_trailers,
      attached: None,
    }
  }

  attached_number!();

  /// Returns the stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the validated semantic metadata extracted from the header block.
  #[inline]
  pub const fn meta(&self) -> ValidatedMeta {
    self.meta
  }

  /// Returns `true` if `END_STREAM` was set on the opening `HEADERS` frame.
  #[inline]
  pub const fn end_stream(&self) -> bool {
    self.end_stream
  }

  /// Returns `true` if this block was a trailing field section rather than
  /// request, interim, or final response headers.
  #[inline]
  pub const fn is_trailers(&self) -> bool {
    self.is_trailers
  }
}

/// A request whose header list is over the limit, delivered via
/// [`InboundItem::HeadersTooLarge`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct HeadersTooLargeItem {
  stream_id: StreamId,
  end_stream: bool,
}

impl HeadersTooLargeItem {
  /// Creates a notice of a request head over the limit.
  #[inline]
  pub const fn new(stream_id: StreamId, end_stream: bool) -> Self {
    Self {
      stream_id,
      end_stream,
    }
  }

  /// Returns the stream of the request. It is open and waits for an answer.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns `true` if `END_STREAM` was set on the opening `HEADERS` frame, so
  /// that no body follows.
  #[inline]
  pub const fn end_stream(&self) -> bool {
    self.end_stream
  }
}

/// A piece of a body, lent out of the input and delivered via
/// [`InboundItem::Data`].
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct DataItem<'a> {
  stream_id: StreamId,
  payload: &'a [u8],
  offset: usize,
  end_stream: bool,
  attached: Option<u32>,
}

impl fmt::Debug for DataItem<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DataItem")
      .field("stream_id", &self.stream_id)
      .field("payload_len", &self.payload.len())
      .field("offset", &self.offset)
      .field("end_stream", &self.end_stream)
      .finish_non_exhaustive()
  }
}

impl<'a> DataItem<'a> {
  /// Creates a `DATA` item whose `payload` lies at `offset` of the input.
  #[inline]
  pub const fn new(
    stream_id: StreamId,
    payload: &'a [u8],
    offset: usize,
    end_stream: bool,
  ) -> Self {
    Self {
      stream_id,
      payload,
      offset,
      end_stream,
      attached: None,
    }
  }

  attached_number!();

  /// Returns the stream identifier.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the octets of the body, without padding.
  #[inline]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }

  /// Returns where [`DataItem::payload`] lies in the input of the
  /// `Connection::handle_bytes` call that delivers it. Who owns that input can
  /// keep the octets where they are.
  #[inline]
  pub const fn place(&self) -> Range<usize> {
    self.offset..self.offset.saturating_add(self.payload.len())
  }

  /// Returns `true` if the body ends behind these octets.
  #[inline]
  pub const fn end_stream(&self) -> bool {
    self.end_stream
  }
}

/// Borrowed `GOAWAY` frame delivered via [`InboundItem::GoAway`] (exposing any
/// opaque debug data without heap allocation).
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct GoAwayItem<'a> {
  last_stream_id: StreamId,
  error_code: H2Error,
  debug_data: &'a [u8],
}

impl fmt::Debug for GoAwayItem<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("GoAwayItem")
      .field("last_stream_id", &self.last_stream_id)
      .field("error_code", &self.error_code)
      .field("debug_len", &self.debug_data.len())
      .finish_non_exhaustive()
  }
}

impl<'a> GoAwayItem<'a> {
  /// Creates a `GOAWAY` item.
  #[inline]
  pub const fn new(last_stream_id: StreamId, error_code: H2Error, debug_data: &'a [u8]) -> Self {
    Self {
      last_stream_id,
      error_code,
      debug_data,
    }
  }

  /// Returns the peer's highest processed stream identifier.
  #[inline]
  pub const fn last_stream_id(&self) -> StreamId {
    self.last_stream_id
  }

  /// Returns the error code carried in `GOAWAY`.
  #[inline]
  pub const fn error_code(&self) -> H2Error {
    self.error_code
  }

  /// Returns the borrowed opaque diagnostic bytes.
  #[inline]
  pub const fn debug_data(&self) -> &'a [u8] {
    self.debug_data
  }
}

/// Borrowed inbound stream items delivered synchronously to the callback passed
/// to `Connection::handle_bytes`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum InboundItem<'a> {
  /// One decoded HPACK header field belonging to an in-progress header block.
  ///
  /// Commit the block only upon receiving [`InboundItem::HeadersComplete`];
  /// discard accumulated fields on [`InboundItem::HeadersRejected`],
  /// [`InboundItem::HeadersTooLarge`] or a fatal connection error.
  ///
  /// Per RFC 9113 §8.2.3, split `cookie` header fields are delivered one by one
  /// in wire order; callers that pass decoded headers into non-HTTP/2 contexts
  /// (such as HTTP/1.1 forwarding or application APIs expecting one `Cookie`
  /// value) MUST concatenate multiple `cookie` field values using `"; "`
  /// (`0x3b, 0x20`).
  HeaderField(HeaderFieldItem<'a>),
  /// The preceding sequence of [`InboundItem::HeaderField`] items passed RFC
  /// 9113 §8 / RFC 8441 validation and transitioned the stream state machine.
  HeadersComplete(HeadersCompleteItem),
  /// The preceding sequence of [`InboundItem::HeaderField`] items failed
  /// stream-scoped semantic or state validation; the stream was reset with
  /// `RST_STREAM` and the caller should discard any buffered fields for it.
  ///
  /// The code `ENHANCE_YOUR_CALM` says that the header list was over the limit:
  /// a response on a client, or trailers on either side. No other cause has it.
  HeadersRejected(StreamErrorEvent),
  /// The header list of a new request is over
  /// `Limits::max_header_list_size` (server only). The stream was not reset: it
  /// is open, counts as one of the peer's streams, and waits for an answer.
  ///
  /// The caller discards the [`InboundItem::HeaderField`] items of this block,
  /// which are the ones that fit. It answers with 431 (Request Header Fields Too
  /// Large) and `END_STREAM`, and without a body, because the request may have
  /// been a `HEAD`. If the request has not ended, it resets the stream with
  /// `NO_ERROR` behind the answer. `DATA` and trailers that arrive before that
  /// come as those of any other request.
  HeadersTooLarge(HeadersTooLargeItem),
  /// Octets of a body, as they arrive: what this input holds of the payload of a
  /// `DATA` frame. A frame that arrives in several reads is delivered in several
  /// pieces, and each lies in the input of its own call.
  ///
  /// `end_stream` comes with the last octet of the frame, padding included. If the
  /// payload ended in an earlier call, an empty piece carries it.
  ///
  /// Call `Connection::release_data(stream_id, payload.len())` once the
  /// application has consumed the bytes to replenish flow-control windows, also
  /// before the rest of the frame is there.
  Data(DataItem<'a>),
  /// A peer `GOAWAY` frame carrying its borrowed debug payload.
  GoAway(GoAwayItem<'a>),
}
