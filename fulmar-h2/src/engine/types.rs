//! Public vocabulary of the Sans-I/O HTTP/2 engine: inbound items, failures, request settings,
//! connection stages, and statistics.

use crate::{Reason, engine::key::StreamKey};
use fulmar_proto::{
  Error, ErrorKind, Fields, HeadBuilder, RequestHead, RequestOptions, ResponseHead, RetryClass,
  Wait, pool::Lane,
};
use http_semantics::priority::Priority;
use std::{
  alloc::{Allocator, Global},
  error::Error as StdError,
  fmt,
  ops::Range,
  time::{Duration, Instant},
};

/// Whether the outbound response carries a message body (`Send`) or is defined to have none
/// (`Omit`: answers to `HEAD`, `204 No Content`, and `304 Not Modified`).
///
/// When [`BodyRule::Omit`] is returned, `END_STREAM` is placed on the response head and any
/// chunks passed to `send` or `finish` are accepted and discarded.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum BodyRule {
  /// A response body and/or trailers may follow via `send` and `finish`.
  Send,
  /// The response carries no body (`HEAD`, `204`, or `304`); later chunks are taken and thrown away.
  Omit,
}

/// One item delivered by [`Engine::receive`](super::Engine::receive),
/// [`Engine::receive_end`](super::Engine::receive_end),
/// [`Engine::handle_deadline`](super::Engine::handle_deadline), or
/// [`Engine::abort`](super::Engine::abort).
#[non_exhaustive]
pub enum Inbound<'a, A: Allocator = Global> {
  /// A new peer request head (server role).
  Request(InboundRequest<'a, A>),
  /// An informational `1xx` response head other than `100 Continue`.
  Interim(InboundResponse<'a, A>),
  /// A final (`2xx`..=`5xx`) response head.
  Response(InboundResponse<'a, A>),
  /// A slice of inbound body octets borrowed directly from `input`.
  Data(InboundData<'a>),
  /// Trailing fields; they end the inbound body.
  Trailers(InboundTrailers<'a, A>),
  /// The inbound request body exceeded `max_body_bytes` (server role).
  ///
  /// Delivered once; remaining body octets are discarded and the application may still answer.
  BodyTooLong(StreamKey),
  /// No `DATA` for as long as [`Wait::Body`] allows. Only the caller knows whether the application
  /// waits.
  BodyLate(StreamKey),
  /// The peer wants no more of our body. Its answer may still go on.
  Stopped(StreamKey),
  /// The exchange has failed. Nothing else comes for this key. It must still be released.
  ///
  /// **If the engine's stage is [`Stage::Closed`] when the call returns, keep this until the
  /// transport is gone,** and only then tell anybody. The class says what the peer has seen so far.
  /// A transport that still writes could make it untrue.
  Failed(StreamFailure<A>),
}

impl<A: Allocator> fmt::Debug for Inbound<'_, A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Request(req) => f.debug_tuple("Request").field(req).finish(),
      Self::Interim(resp) => f.debug_tuple("Interim").field(resp).finish(),
      Self::Response(resp) => f.debug_tuple("Response").field(resp).finish(),
      Self::Data(data) => f.debug_tuple("Data").field(data).finish(),
      Self::Trailers(trailers) => f.debug_tuple("Trailers").field(trailers).finish(),
      Self::BodyTooLong(key) => f.debug_tuple("BodyTooLong").field(key).finish(),
      Self::BodyLate(key) => f.debug_tuple("BodyLate").field(key).finish(),
      Self::Stopped(key) => f.debug_tuple("Stopped").field(key).finish(),
      Self::Failed(failure) => f.debug_tuple("Failed").field(failure).finish(),
    }
  }
}

/// A received request head lent out of the engine's [`HeadBuilder`] (server role).
pub struct InboundRequest<'a, A: Allocator = Global> {
  key: StreamKey,
  end: bool,
  expects_continue: bool,
  builder: Option<&'a mut HeadBuilder<A>>,
}

impl<'a, A: Allocator> InboundRequest<'a, A> {
  #[inline]
  pub(crate) fn new(
    key: StreamKey,
    end: bool,
    expects_continue: bool,
    builder: &'a mut HeadBuilder<A>,
  ) -> Self {
    Self {
      key,
      end,
      expects_continue,
      builder: Some(builder),
    }
  }

  /// Key of the stream that received this request head.
  #[inline]
  pub const fn key(&self) -> StreamKey {
    self.key
  }

  /// Whether `END_STREAM` arrived on this head (no body or trailers follow).
  #[inline]
  pub const fn is_end(&self) -> bool {
    self.end
  }

  /// Whether the request expects `100 Continue` per RFC 9110 §10.1.1 and has not already ended.
  #[inline]
  pub const fn expects_continue(&self) -> bool {
    self.expects_continue
  }

  /// Lends the request head, or returns `None` after [`take_head`](Self::take_head) has moved it
  /// out.
  pub fn head(&mut self) -> Option<&RequestHead<A>> {
    self.builder.as_mut()?.request().ok()
  }
}

impl<A: Allocator + Clone> InboundRequest<'_, A> {
  /// Takes ownership of the request head out of the engine's builder. Subsequent calls to
  /// [`head`](Self::head) and `take_head` return `None`.
  pub fn take_head(&mut self) -> Option<RequestHead<A>> {
    self.builder.take()?.take_request().ok()
  }
}

impl<A: Allocator> fmt::Debug for InboundRequest<'_, A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("InboundRequest")
      .field("key", &self.key)
      .field("is_end", &self.end)
      .field("expects_continue", &self.expects_continue)
      .field("has_head", &self.builder.is_some())
      .finish()
  }
}

/// A received response head lent out of the engine's [`HeadBuilder`].
pub struct InboundResponse<'a, A: Allocator = Global> {
  key: StreamKey,
  end: bool,
  builder: Option<&'a mut HeadBuilder<A>>,
}

impl<'a, A: Allocator> InboundResponse<'a, A> {
  #[inline]
  pub(crate) fn new(key: StreamKey, end: bool, builder: &'a mut HeadBuilder<A>) -> Self {
    Self {
      key,
      end,
      builder: Some(builder),
    }
  }

  /// Key of the stream that received this response head.
  #[inline]
  pub const fn key(&self) -> StreamKey {
    self.key
  }

  /// Whether `END_STREAM` arrived on this head (no body or trailers follow).
  #[inline]
  pub const fn is_end(&self) -> bool {
    self.end
  }

  /// Lends the response head, or returns `None` after [`take_head`](Self::take_head) has moved it
  /// out.
  pub fn head(&mut self) -> Option<&ResponseHead<A>> {
    self.builder.as_mut()?.response().ok()
  }
}

impl<A: Allocator + Clone> InboundResponse<'_, A> {
  /// Takes ownership of the response head out of the engine's builder. Subsequent calls to
  /// [`head`](Self::head) and `take_head` return `None`.
  pub fn take_head(&mut self) -> Option<ResponseHead<A>> {
    self.builder.take()?.take_response().ok()
  }
}

impl<A: Allocator> fmt::Debug for InboundResponse<'_, A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("InboundResponse")
      .field("key", &self.key)
      .field("is_end", &self.end)
      .field("has_head", &self.builder.is_some())
      .finish()
  }
}

/// A borrowed slice of inbound body octets from a `DATA` frame.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct InboundData<'a> {
  key: StreamKey,
  payload: &'a [u8],
  offset: usize,
  end: bool,
}

impl<'a> InboundData<'a> {
  #[inline]
  pub(crate) const fn new(key: StreamKey, payload: &'a [u8], offset: usize, end: bool) -> Self {
    Self {
      key,
      payload,
      offset,
      end,
    }
  }

  /// Key of the stream that received these octets.
  #[inline]
  pub const fn key(&self) -> StreamKey {
    self.key
  }

  /// The body octets, borrowed without copying from the `input` slice passed to `receive`.
  #[inline]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }

  /// Byte range of [`payload`](Self::payload) inside the `input` slice passed to `receive`.
  #[inline]
  pub const fn place(&self) -> Range<usize> {
    self.offset..self.offset.saturating_add(self.payload.len())
  }

  /// Whether this piece ends the inbound body (`END_STREAM`).
  #[inline]
  pub const fn is_end(&self) -> bool {
    self.end
  }
}

impl fmt::Debug for InboundData<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("InboundData")
      .field("key", &self.key)
      .field("len", &self.payload.len())
      .field("offset", &self.offset)
      .field("is_end", &self.end)
      .finish()
  }
}

/// Received trailing fields lent out of the engine's [`HeadBuilder`].
pub struct InboundTrailers<'a, A: Allocator = Global> {
  key: StreamKey,
  builder: Option<&'a mut HeadBuilder<A>>,
}

impl<'a, A: Allocator> InboundTrailers<'a, A> {
  #[inline]
  pub(crate) fn new(key: StreamKey, builder: &'a mut HeadBuilder<A>) -> Self {
    Self {
      key,
      builder: Some(builder),
    }
  }

  /// Key of the stream that received these trailers.
  #[inline]
  pub const fn key(&self) -> StreamKey {
    self.key
  }

  /// Lends the trailing fields, or returns `None` after [`take_fields`](Self::take_fields) has
  /// moved them out.
  pub fn fields(&mut self) -> Option<&Fields<A>> {
    self.builder.as_mut()?.fields().ok()
  }
}

impl<A: Allocator + Clone> InboundTrailers<'_, A> {
  /// Takes ownership of the trailing fields out of the engine's builder. Subsequent calls to
  /// [`fields`](Self::fields) and `take_fields` return `None`.
  pub fn take_fields(&mut self) -> Option<Fields<A>> {
    self.builder.take()?.take_fields().ok()
  }
}

impl<A: Allocator> fmt::Debug for InboundTrailers<'_, A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("InboundTrailers")
      .field("key", &self.key)
      .field("has_fields", &self.builder.is_some())
      .finish()
  }
}

/// Why an exchange or the connection has failed.
///
/// `Copy`: an [`Error`] allocates on the heap, and the engine asks nobody's heap for one.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Fault {
  kind: ErrorKind,
  class: RetryClass,
  code: Option<Reason>,
}

impl Fault {
  #[inline]
  pub(crate) const fn new(kind: ErrorKind, class: RetryClass, code: Option<Reason>) -> Self {
    Self { kind, class, code }
  }

  /// What happened.
  #[inline]
  pub const fn kind(&self) -> ErrorKind {
    self.kind
  }

  /// What the failure proves about whether the request may be sent again.
  #[inline]
  pub const fn retry_class(&self) -> RetryClass {
    self.class
  }

  /// HTTP/2 error code reported by the peer, if any. Never carries a code that this side raised.
  #[inline]
  pub const fn code(&self) -> Option<Reason> {
    self.code
  }
}

impl From<Fault> for Error {
  fn from(fault: Fault) -> Self {
    let err = Error::new(fault.kind, fault.class);
    match fault.code {
      Some(code) => err.with_code(u64::from(code.code())),
      None => err,
    }
  }
}

impl fmt::Debug for Fault {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Fault")
      .field("kind", &self.kind)
      .field("retry_class", &self.class)
      .field("code", &self.code)
      .finish()
  }
}

impl fmt::Display for Fault {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}", self.kind)
  }
}

/// Why a request head or trailer section cannot be sent: the source of an [`ErrorKind::InvalidMessage`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum InvalidHead {
  /// The head contained a reserved field (`content-length`, `transfer-encoding`, `expect`, or
  /// `upgrade`).
  Reserved,
  /// The head contained duplicate `host` fields, an empty `host` value, or a `host` field on a
  /// plain `CONNECT` request.
  Host,
  /// The head carried a `:protocol` value with a method other than `CONNECT`.
  Protocol,
  /// The protocol core rejected the head or trailers.
  Core(h2_proto::Error),
}

impl fmt::Display for InvalidHead {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Reserved => f.write_str("request head contains a reserved field"),
      Self::Host => f.write_str("request head has an invalid host field"),
      Self::Protocol => f.write_str("request head has a protocol with a non-CONNECT method"),
      Self::Core(err) => write!(f, "{err}"),
    }
  }
}

impl StdError for InvalidHead {
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    match self {
      Self::Core(err) => Some(err),
      Self::Reserved | Self::Host | Self::Protocol => None,
    }
  }
}

/// Failure report for one stream delivered via [`Inbound::Failed`].
pub struct StreamFailure<A: Allocator = Global> {
  key: StreamKey,
  fault: Fault,
  cause: Option<InvalidHead>,
  head: Option<RequestHead<A>>,
}

impl<A: Allocator> StreamFailure<A> {
  #[inline]
  pub(crate) fn new(
    key: StreamKey,
    fault: Fault,
    cause: Option<InvalidHead>,
    head: Option<RequestHead<A>>,
  ) -> Self {
    Self {
      key,
      fault,
      cause,
      head,
    }
  }

  /// Key of the failed stream.
  #[inline]
  pub const fn key(&self) -> StreamKey {
    self.key
  }

  /// Fault describing what happened and its retry classification.
  #[inline]
  pub const fn fault(&self) -> Fault {
    self.fault
  }

  /// Detailed cause when [`Fault::kind`] is [`ErrorKind::InvalidMessage`].
  #[inline]
  pub const fn cause(&self) -> Option<&InvalidHead> {
    self.cause.as_ref()
  }

  /// Moves the original request head back out, if no final response head had arrived before the
  /// failure.
  #[inline]
  pub fn take_head(&mut self) -> Option<RequestHead<A>> {
    self.head.take()
  }
}

impl<A: Allocator> From<StreamFailure<A>> for Error {
  fn from(failure: StreamFailure<A>) -> Self {
    let err = Error::from(failure.fault);
    match failure.cause {
      Some(cause) => err.with_source(cause),
      None => err,
    }
  }
}

impl<A: Allocator> fmt::Debug for StreamFailure<A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("StreamFailure")
      .field("key", &self.key)
      .field("fault", &self.fault)
      .field("cause", &self.cause)
      .field("has_head", &self.head.is_some())
      .finish()
  }
}

/// Error returned when [`Engine::request`](super::Engine::request) refuses to queue a request.
///
/// The request was never encoded (`RetryClass::Unprocessed`) and its head is returned intact.
pub struct OpenRefused<A: Allocator = Global> {
  fault: Fault,
  cause: Option<InvalidHead>,
  head: RequestHead<A>,
}

impl<A: Allocator> OpenRefused<A> {
  #[inline]
  pub(crate) fn new(fault: Fault, cause: Option<InvalidHead>, head: RequestHead<A>) -> Self {
    Self { fault, cause, head }
  }

  /// Fault explaining why the request was refused.
  #[inline]
  pub const fn fault(&self) -> Fault {
    self.fault
  }

  /// Detailed cause when [`Fault::kind`] is [`ErrorKind::InvalidMessage`].
  #[inline]
  pub const fn cause(&self) -> Option<&InvalidHead> {
    self.cause.as_ref()
  }

  /// Splits this refusal into an [`Error`] (carrying any [`InvalidHead`] as source) and the
  /// returned [`RequestHead`].
  pub fn into_parts(self) -> (Error, RequestHead<A>) {
    let err = Error::from(self.fault);
    let err = match self.cause {
      Some(cause) => err.with_source(cause),
      None => err,
    };
    (err, self.head)
  }
}

impl<A: Allocator> From<OpenRefused<A>> for Error {
  fn from(refused: OpenRefused<A>) -> Self {
    refused.into_parts().0
  }
}

impl<A: Allocator> fmt::Debug for OpenRefused<A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("OpenRefused")
      .field("fault", &self.fault)
      .field("cause", &self.cause)
      .finish()
  }
}

/// Per-request settings passed to [`Engine::request`](super::Engine::request) alongside its head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSettings {
  lane: Lane,
  priority: Option<Priority>,
  response_head: Option<Option<Duration>>,
  body: Option<Option<Duration>>,
  write: Option<Option<Duration>>,
  max_body: Option<Option<u64>>,
  expects_continue: bool,
  after_refusal: bool,
  deadline: Option<Instant>,
}

impl Default for RequestSettings {
  fn default() -> Self {
    Self {
      lane: Lane::Normal,
      priority: None,
      response_head: None,
      body: None,
      write: None,
      max_body: None,
      expects_continue: false,
      after_refusal: false,
      deadline: None,
    }
  }
}

impl From<&RequestOptions> for RequestSettings {
  fn from(options: &RequestOptions) -> Self {
    Self {
      lane: options.lane(),
      priority: options.priority(),
      response_head: options.limit_for(Wait::ResponseHead),
      body: options.limit_for(Wait::Body),
      write: options.limit_for(Wait::Write),
      max_body: options.max_body(),
      expects_continue: options.expects_continue(),
      after_refusal: options.after_refusal(),
      deadline: None,
    }
  }
}

impl RequestSettings {
  /// Sets the absolute instant at which the total-exchange deadline ends.
  #[must_use]
  #[inline]
  pub const fn with_deadline(mut self, deadline: Instant) -> Self {
    self.deadline = Some(deadline);
    self
  }

  /// Sets the queue lane for this request.
  #[must_use]
  #[inline]
  pub const fn with_lane(mut self, lane: Lane) -> Self {
    self.lane = lane;
    self
  }

  /// Sets the RFC 9218 priority for this request.
  #[must_use]
  #[inline]
  pub const fn with_priority(mut self, priority: Priority) -> Self {
    self.priority = Some(priority);
    self
  }

  /// Sets whether to send `expect: 100-continue` and hold the body until `100` or `continue_wait`.
  ///
  /// Has no effect when `end` is `true` or on `CONNECT` requests.
  #[must_use]
  #[inline]
  pub const fn with_expects_continue(mut self, yes: bool) -> Self {
    self.expects_continue = yes;
    self
  }

  /// Marks this request as a retry after a peer stream refusal.
  #[must_use]
  #[inline]
  pub const fn with_after_refusal(mut self, yes: bool) -> Self {
    self.after_refusal = yes;
    self
  }

  /// Overrides one per-wait timeout for this exchange (`None` disables the limit).
  #[must_use]
  #[inline]
  pub const fn with_limit_for(mut self, wait: Wait, limit: Option<Duration>) -> Self {
    match wait {
      Wait::ResponseHead => self.response_head = Some(limit),
      Wait::Body => self.body = Some(limit),
      Wait::Write => self.write = Some(limit),
      _ => {}
    }
    self
  }

  /// Overrides the maximum response body size in octets for this exchange (`None` disables it).
  #[must_use]
  #[inline]
  pub const fn with_max_body(mut self, octets: Option<u64>) -> Self {
    self.max_body = Some(octets);
    self
  }

  /// Queue lane of this request.
  #[inline]
  pub const fn lane(&self) -> Lane {
    self.lane
  }

  /// RFC 9218 priority of this request, if explicitly set.
  #[inline]
  pub const fn priority(&self) -> Option<Priority> {
    self.priority
  }

  /// Per-exchange timeout override for `wait`, if set.
  #[inline]
  pub const fn limit_for(&self, wait: Wait) -> Option<Option<Duration>> {
    match wait {
      Wait::ResponseHead => self.response_head,
      Wait::Body => self.body,
      Wait::Write => self.write,
      _ => None,
    }
  }

  /// Per-exchange maximum response body size override, if set.
  #[inline]
  pub const fn max_body(&self) -> Option<Option<u64>> {
    self.max_body
  }

  /// Whether this request asks for `100-continue`.
  #[inline]
  pub const fn expects_continue(&self) -> bool {
    self.expects_continue
  }

  /// Whether this request is retrying after a peer refusal.
  #[inline]
  pub const fn after_refusal(&self) -> bool {
    self.after_refusal
  }

  /// Absolute total-exchange deadline, if set.
  #[inline]
  pub const fn deadline(&self) -> Option<Instant> {
    self.deadline
  }
}

/// Reason [`Engine::send`](super::Engine::send), [`Engine::finish`](super::Engine::finish),
/// [`Engine::respond`](super::Engine::respond), or [`Engine::inform`](super::Engine::inform)
/// refused an outbound head, chunk, or body end.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SendRefused {
  /// The stream has failed, been reset or released, or our sending half has already ended.
  Gone,
  /// A head or chunk is not allowed in the current sending phase (for example, a second final
  /// head, an interim after the final head, or a chunk before `respond` or after `end = true`).
  NotNow,
  /// The status, framing, or fields are invalid or refused by the protocol core.
  Invalid,
}

impl From<SendRefused> for Error {
  fn from(refused: SendRefused) -> Self {
    let kind = match refused {
      SendRefused::Gone => ErrorKind::Closed,
      SendRefused::NotNow | SendRefused::Invalid => ErrorKind::InvalidMessage,
    };
    Error::new(kind, RetryClass::Unknown)
  }
}

impl fmt::Display for SendRefused {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Gone => "the stream is gone or its sending half has ended",
      Self::NotNow => "no outbound body was announced for this stream",
      Self::Invalid => "the fields cannot be sent on this stream",
    })
  }
}

impl StdError for SendRefused {}

/// Lifecycle stage of an HTTP/2 connection engine.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum Stage {
  /// Initial `SETTINGS` from the peer have not yet arrived.
  Handshake,
  /// Connection is open and accepts new exchanges.
  Open,
  /// Connection accepts no new exchanges while existing streams finish.
  Draining,
  /// No exchanges remain; final outbound bytes (such as `GOAWAY`) are draining.
  Closing,
  /// Connection is finished and produces no further outbound bytes.
  Closed,
}

/// Snapshot of connection counters and measurements returned by [`Engine::stats`](super::Engine::stats).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Stats {
  pub(crate) open: usize,
  pub(crate) opened: u64,
  pub(crate) refused: u64,
  pub(crate) failed: u64,
  pub(crate) queued: usize,
  pub(crate) sent: u64,
  pub(crate) received: u64,
  pub(crate) unread: u64,
  pub(crate) round_trip: Option<Duration>,
  pub(crate) interim_dropped: u64,
}

impl Stats {
  /// Streams currently open in the protocol core.
  #[inline]
  pub const fn open(&self) -> usize {
    self.open
  }

  /// Total streams opened on this connection.
  #[inline]
  pub const fn opened(&self) -> u64 {
    self.opened
  }

  /// Streams refused with `REFUSED_STREAM`.
  #[inline]
  pub const fn refused(&self) -> u64 {
    self.refused
  }

  /// Exchanges that ended in failure.
  #[inline]
  pub const fn failed(&self) -> u64 {
    self.failed
  }

  /// Client requests currently waiting in the queue for a stream.
  #[inline]
  pub const fn queued(&self) -> usize {
    self.queued
  }

  /// Total outbound octets taken by the transport.
  #[inline]
  pub const fn sent(&self) -> u64 {
    self.sent
  }

  /// Total inbound octets consumed by the protocol core.
  #[inline]
  pub const fn received(&self) -> u64 {
    self.received
  }

  /// Inbound body octets delivered to the application and not yet reported as consumed.
  #[inline]
  pub const fn unread(&self) -> u64 {
    self.unread
  }

  /// Most recent round-trip time measured by a keepalive `PING` exchange, if any.
  #[inline]
  pub const fn round_trip(&self) -> Option<Duration> {
    self.round_trip
  }

  /// Interim `1xx` heads dropped by the engine.
  #[inline]
  pub const fn interim_dropped(&self) -> u64 {
    self.interim_dropped
  }
}
