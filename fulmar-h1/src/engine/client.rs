//! Sans-I/O HTTP/1.1 client connection engine.
//!
//! Wraps [`h1_proto::Connection`] for one HTTP/1.1 client connection without
//! sockets, clocks, locks, or heap allocation. Adds deadline tracking, outbound
//! request framing choices, per-exchange body limits, backpressure, deferred
//! EOF handling, and failure retry classification.

use crate::engine::{
  clock,
  shared::{
    Fault, FieldList, FieldListHeaders, OutError, Step, TrailerLine, format_u64, map_core_error,
    map_h1_version, map_out_error, non_payload_limit,
  },
};
use fulmar_proto::{
  BodyLength, ErrorKind, InputEnd, Limit, Limits, Phase, RetryClass, StatusCode, Timeouts, Version,
  Wait,
};
use h1_proto::{
  BodyFraming, BodyPlan, BodyProgress, Client, Connection, Event, General, HeadView, HeaderSlots,
  Headers, Item, MAX_HEADERS, NO_TRAILERS, ParseOptions, PayloadFraming, StartLine, Target,
  Transport, parse_response_head_into,
};
use std::{
  fmt,
  time::{Duration, Instant},
};

/// Refusal message when `send_request` is called outside the `Ready` state.
const NOT_READY: &str = "connection is not ready for a new request";
/// Refusal message when `frame_data` or `finish` is called after the connection ended.
const CONNECTION_OVER: &str = "connection is no longer usable";
/// Refusal message when `frame_data` or `finish` is called while waiting for `100 Continue`.
const AWAITING_CONTINUE: &str = "request body is waiting for 100 Continue";
/// Refusal message when `frame_data` or `finish` is called after the peer stopped the body.
const BODY_CANCELLED: &str = "request body was stopped by peer";
/// Refusal message when `frame_data` or `finish` is called with no request body in flight.
const NO_REQUEST_BODY: &str = "no request body is in flight";
/// Refusal message when `finish` is given trailers for a request without a body.
const UNCHUNKED_TRAILERS: &str = "trailers require a chunked request body";

/// Parameters describing one outbound HTTP/1.1 request head.
///
/// Built with `const fn` setters and passed by value to
/// [`ClientConnection::send_request`]. `Debug` prints structural metadata and
/// never prints the target, host, protocol name, or field values.
#[derive(Clone, Copy)]
pub struct RequestStart<'a> {
  method: &'a str,
  target: Target<'a>,
  host: Option<&'a str>,
  fields: FieldList<'a>,
  body: BodyLength,
  trailers: bool,
  expect_continue: bool,
  upgrade: Option<&'a str>,
  proxy_authorization: Option<&'a [u8]>,
}

impl<'a> RequestStart<'a> {
  /// Starts a request with `method` and `target`, no body (`Exact(0)`), and no
  /// extra fields.
  #[inline]
  pub const fn new(method: &'a str, target: Target<'a>) -> Self {
    Self {
      method,
      target,
      host: None,
      fields: FieldList::empty(),
      body: BodyLength::Exact(0),
      trailers: false,
      expect_continue: false,
      upgrade: None,
      proxy_authorization: None,
    }
  }

  /// Writes a `host` header field as the first line of the head.
  ///
  /// Without this, the caller's field list must carry a valid `Host` field
  /// (RFC 9112 §3.2).
  #[must_use]
  #[inline]
  pub const fn with_host(mut self, host: &'a str) -> Self {
    self.host = Some(host);
    self
  }

  /// Appends the caller's field lines after the lines added by the engine.
  #[must_use]
  #[inline]
  pub const fn with_fields(mut self, fields: FieldList<'a>) -> Self {
    self.fields = fields;
    self
  }

  /// Sets the request body length. Defaults to [`BodyLength::Exact`]`(0)`.
  #[must_use]
  #[inline]
  pub const fn with_body(mut self, length: BodyLength) -> Self {
    self.body = length;
    self
  }

  /// Declares whether trailers will follow the body.
  ///
  /// When `true`, the body is framed with `transfer-encoding: chunked` even if
  /// its length is known, because only chunked framing carries trailers
  /// (RFC 9112 §7.1.2).
  #[must_use]
  #[inline]
  pub const fn with_trailers(mut self, yes: bool) -> Self {
    self.trailers = yes;
    self
  }

  /// Requests `expect: 100-continue` before sending the request body
  /// (RFC 9110 §10.1.1).
  ///
  /// Ignored when the request has no body, because RFC 9110 §10.1.1 forbids
  /// generating a `100-continue` expectation without content.
  #[must_use]
  #[inline]
  pub const fn with_expect_continue(mut self, yes: bool) -> Self {
    self.expect_continue = yes;
    self
  }

  /// Adds `connection: upgrade` and `upgrade: <protocol>` to offer a protocol
  /// switch (RFC 9110 §7.8).
  #[must_use]
  #[inline]
  pub const fn with_upgrade(mut self, protocol: &'a str) -> Self {
    self.upgrade = Some(protocol);
    self
  }

  /// Writes `proxy-authorization` as the last line of the request head.
  #[must_use]
  #[inline]
  pub const fn with_proxy_authorization(mut self, value: &'a [u8]) -> Self {
    self.proxy_authorization = Some(value);
    self
  }

  /// The request method.
  #[inline]
  pub const fn method(&self) -> &'a str {
    self.method
  }

  /// The request target.
  #[inline]
  pub const fn target(&self) -> Target<'a> {
    self.target
  }

  /// The `host` value to emit, if set via [`with_host`](Self::with_host).
  #[inline]
  pub const fn host(&self) -> Option<&'a str> {
    self.host
  }

  /// The caller-supplied field list.
  #[inline]
  pub const fn fields(&self) -> FieldList<'a> {
    self.fields
  }

  /// The declared request body length.
  #[inline]
  pub const fn body(&self) -> BodyLength {
    self.body
  }

  /// Whether trailers will follow the request body.
  #[inline]
  pub const fn has_trailers(&self) -> bool {
    self.trailers
  }

  /// Whether `100-continue` was requested.
  #[inline]
  pub const fn expects_continue(&self) -> bool {
    self.expect_continue
  }

  /// The upgrade protocol list, if set via [`with_upgrade`](Self::with_upgrade).
  #[inline]
  pub const fn upgrade(&self) -> Option<&'a str> {
    self.upgrade
  }
}

impl fmt::Debug for RequestStart<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RequestStart")
      .field("method_len", &self.method.len())
      .field("has_host", &self.host.is_some())
      .field("fields", &self.fields)
      .field("body", &self.body)
      .field("trailers", &self.trailers)
      .field("expect_continue", &self.expect_continue)
      .field("has_upgrade", &self.upgrade.is_some())
      .field(
        "has_proxy_authorization",
        &self.proxy_authorization.is_some(),
      )
      .finish_non_exhaustive()
  }
}

/// Borrowed view of one parsed HTTP/1.1 response head (interim or final).
///
/// Borrows directly from the input slice passed to [`ClientConnection::handle`].
/// `Debug` prints status, version, reason length, body length, and the redacted
/// [`HeadView`], never the reason phrase or header bytes.
#[derive(Clone, Copy)]
pub struct ResponseView<'b> {
  status: StatusCode,
  version: Version,
  reason: &'b [u8],
  length: BodyLength,
  head: HeadView<'b>,
}

impl<'b> ResponseView<'b> {
  /// The validated response status code (`100..=999`).
  #[inline]
  pub const fn status(&self) -> StatusCode {
    self.status
  }

  /// The HTTP version stated on the status line.
  #[inline]
  pub const fn version(&self) -> Version {
    self.version
  }

  /// The opaque reason-phrase bytes from the status line (RFC 9112 §4).
  #[inline]
  pub const fn reason(&self) -> &'b [u8] {
    self.reason
  }

  /// The framed response body length: [`BodyLength::Exact`] for counted or
  /// bodiless responses, [`BodyLength::Unknown`] for chunked or close-delimited
  /// responses.
  #[inline]
  pub const fn length(&self) -> BodyLength {
    self.length
  }

  /// Iterates over the response header lines `(name, value)` in arrival order.
  #[inline]
  pub fn fields(&self) -> impl Iterator<Item = (&'b str, &'b [u8])> + Clone + use<'b> {
    self.head.headers()
  }

  /// The underlying lazy [`HeadView`] over the scanned head block.
  #[inline]
  pub const fn head(&self) -> HeadView<'b> {
    self.head
  }
}

impl fmt::Debug for ResponseView<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ResponseView")
      .field("status", &self.status)
      .field("version", &self.version)
      .field("reason_len", &self.reason.len())
      .field("length", &self.length)
      .field("head", &self.head)
      .finish_non_exhaustive()
  }
}

/// One inbound event produced by [`ClientConnection::handle`].
///
/// Borrowed slices point into the input slice passed to `handle`. `Debug`
/// prints only lengths and redacted views, never body bytes, header values, or
/// trailer text.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum ClientEvent<'b> {
  /// An informational `1xx` response head other than `100 Continue` and
  /// `101 Switching Protocols`.
  Interim(ResponseView<'b>),
  /// The final response head (`200..=999`).
  Response(ResponseView<'b>),
  /// Decoded response body payload octets in arrival order.
  ///
  /// The slice always stands at the very end of the bytes consumed by this
  /// step: `step.consumed() - data.len()` bytes of framing lie in front of it,
  /// and no consumed bytes follow it (`data` is
  /// `&input[step.consumed() - data.len()..step.consumed()]`). A caller that
  /// hands out only a prefix of `data` can therefore leave the remainder in
  /// its input window without losing framing alignment.
  Data(&'b [u8]),
  /// One trailer field line from a chunked response body (RFC 9112 §7.1.2).
  Trailer(TrailerLine<'b>),
  /// The response message is complete.
  End,
  /// The server accepted the client's upgrade offer with `101 Switching Protocols`
  /// (RFC 9110 §7.8). Any bytes left unconsumed in `handle`'s input belong to
  /// the new protocol.
  Switched(HeadView<'b>),
}

impl fmt::Debug for ClientEvent<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Interim(view) => f.debug_tuple("Interim").field(view).finish(),
      Self::Response(view) => f.debug_tuple("Response").field(view).finish(),
      Self::Data(bytes) => f
        .debug_struct("Data")
        .field("len", &bytes.len())
        .finish_non_exhaustive(),
      Self::Trailer(line) => f.debug_tuple("Trailer").field(line).finish(),
      Self::End => f.write_str("End"),
      Self::Switched(head) => f.debug_tuple("Switched").field(head).finish(),
    }
  }
}

/// Idempotent, allocation-free header supplier passed to
/// `h1_proto::Connection::open_request`.
///
/// Emits lines in exact required order: `host`, framing (`content-length` or
/// `transfer-encoding`), `expect`, `connection: upgrade` and `upgrade`, the
/// caller's field list verbatim, and optional `proxy-authorization` last.
struct RequestHeaders<'a> {
  host: Option<&'a str>,
  framing: Option<(&'static str, &'a [u8])>,
  expect_continue: bool,
  upgrade: Option<&'a str>,
  fields: FieldList<'a>,
  proxy_authorization: Option<&'a [u8]>,
}

impl Headers for RequestHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), h1_proto::Error> {
    if let Some(host) = self.host {
      f("host", host.as_bytes());
    }
    if let Some((name, value)) = self.framing {
      f(name, value);
    }
    if self.expect_continue {
      f("expect", b"100-continue");
    }
    if let Some(protocol) = self.upgrade {
      f("connection", b"upgrade");
      f("upgrade", protocol.as_bytes());
    }
    self.fields.visit(f);
    if let Some(value) = self.proxy_authorization {
      f("proxy-authorization", value);
    }
    Ok(())
  }
}

/// Lifecycle state of a [`ClientConnection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
  /// Idle between exchanges, ready to accept `send_request`.
  Ready,
  /// Head written; outbound head or body bytes are still being sent.
  Sending,
  /// Whole request has been sent; awaiting the final response head.
  Waiting,
  /// Final response head received; receiving body, trailers, or `End`.
  Receiving,
  /// Cleanly ended without reusability; no further exchange may start.
  Spent,
  /// Ended by a fault, transport failure, or terminal timeout.
  Failed(ErrorKind),
  /// Switched to another protocol via `101 Switching Protocols`.
  HandedOver,
}

/// State of the outbound request body for the current exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestBody {
  /// Request declared no body (`BodyPlan::None`); `finish` returns `Ok(0)`.
  NoBody,
  /// Request body has been finished (or no exchange is active).
  Done,
  /// Request body is held back waiting for `100 Continue` or `continue_wait`.
  AwaitingContinue,
  /// Caller may frame and finish body data.
  Open,
  /// Peer stopped the request body (early `close` response or final answer instead of `100`).
  Cancelled,
}

/// Framing category of the inbound response body being received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseBody {
  /// No body is being received (or response is bodiless).
  None,
  /// Counted (`Content-Length`) or chunked body.
  Framed,
  /// Close-delimited body (RFC 9112 §6.3 item 8): requires [`InputEnd::Clean`]
  /// (RFC 9112 §9.8) and exposes `u64::MAX` for direct reads.
  CloseDelimited,
}

/// Whether the terminal failure came from a peer close/transport failure or
/// from a local deadline/protocol/limit cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureCause {
  /// Peer closed the connection or the transport failed (eligible for `IdleClosed`).
  PeerClosedOrFailed,
  /// Timeout, protocol violation, or policy limit (never `IdleClosed`).
  Other,
}

/// Sans-I/O HTTP/1.1 client connection engine.
///
/// Holds no socket, clock, lock, or heap allocation. Drives one exchange at a
/// time over [`h1_proto::Connection`], tracks wait deadlines, enforces
/// per-exchange body limits and backpressure, defers transport EOF until
/// buffered bytes are drained, and proves [`RetryClass`] for every failure.
pub struct ClientConnection {
  core: Connection<Client, General>,
  state: State,
  request_body: RequestBody,
  request_body_left: Option<u64>,
  response_body: ResponseBody,
  eof: Option<InputEnd>,
  failure_cause: FailureCause,
  reused: bool,
  exposed: bool,
  saw_response_byte: bool,
  output_waiting: bool,
  reader_waiting: bool,
  ever_wanted_body: bool,
  body_limit_applied: bool,
  eof_forwarded: bool,
  spent_after_end: bool,
  max_interim: u32,
  interim_count: u32,
  default_max_body: Option<u64>,
  max_body: Option<u64>,
  non_payload_bytes: u64,
  default_continue_wait: Option<Duration>,
  default_response_head: Option<Duration>,
  default_body: Option<Duration>,
  default_write: Option<Duration>,
  response_head_limit: Option<Duration>,
  body_limit: Option<Duration>,
  write_limit: Option<Duration>,
  write_started: Option<Instant>,
  phase_started: Option<Instant>,
}

const _: () = assert!(core::mem::size_of::<ClientConnection>() <= 512);

impl ClientConnection {
  /// Creates a new client engine in the ready state with `limits` and `timeouts`.
  #[must_use]
  pub fn new(limits: &Limits, timeouts: &Timeouts) -> Self {
    let core_limits = Connection::<Client, General>::default_limits()
      .with_max_body_bytes(u64::MAX)
      .with_max_chunk_framing_bytes(u64::MAX)
      .allow_opportunistic_upgrade(true);
    Self {
      core: Connection::<Client, General>::with_limits(core_limits),
      state: State::Ready,
      request_body: RequestBody::Done,
      request_body_left: None,
      response_body: ResponseBody::None,
      eof: None,
      failure_cause: FailureCause::Other,
      reused: false,
      exposed: false,
      saw_response_byte: false,
      output_waiting: false,
      reader_waiting: false,
      ever_wanted_body: false,
      body_limit_applied: false,
      eof_forwarded: false,
      spent_after_end: false,
      max_interim: limits.max_interim(),
      interim_count: 0,
      default_max_body: limits.max_body_bytes(),
      max_body: limits.max_body_bytes(),
      non_payload_bytes: 0,
      default_continue_wait: timeouts.continue_wait(),
      default_response_head: timeouts.response_head(),
      default_body: timeouts.body(),
      default_write: timeouts.write(),
      response_head_limit: timeouts.response_head(),
      body_limit: timeouts.body(),
      write_limit: timeouts.write(),
      write_started: None,
      phase_started: None,
    }
  }

  /// Encodes a new request head into `out`, returning the number of bytes written.
  ///
  /// Lines are written in order: `host`, framing (`content-length` or
  /// `transfer-encoding`), `expect` (omitted when there is no body),
  /// `connection: upgrade` and `upgrade`, followed by the caller's field list
  /// verbatim. On `Err`, nothing was written and the engine's state is unchanged.
  /// Starting a new exchange resets per-exchange limits and timeouts to the
  /// values configured in [`new`](Self::new).
  pub fn send_request(
    &mut self,
    now: Instant,
    start: RequestStart<'_>,
    out: &mut [u8],
  ) -> Result<usize, OutError> {
    if !matches!(self.state, State::Ready) {
      return Err(OutError::Refused(h1_proto::Error::InvalidState(NOT_READY)));
    }

    let mut len_buf = [0u8; 20];
    let (plan, framing, has_body, body_left) = match (start.trailers, start.body) {
      (true, _) | (_, BodyLength::Unknown) => (
        BodyPlan::Chunked,
        Some(("transfer-encoding", b"chunked".as_slice())),
        true,
        None,
      ),
      (false, BodyLength::Exact(0)) => {
        let framing = if matches!(start.method, "POST" | "PUT" | "PATCH") {
          Some(("content-length", b"0".as_slice()))
        } else {
          None
        };
        (BodyPlan::None, framing, false, Some(0))
      }
      (false, BodyLength::Exact(len)) => (
        BodyPlan::ContentLength(len),
        Some(("content-length", format_u64(len, &mut len_buf))),
        true,
        Some(len),
      ),
    };

    // RFC 9110 §10.1.1 forbids `expect: 100-continue` on requests without content; trailers are
    // not content.
    let expect_continue = has_body && start.body != BodyLength::Exact(0) && start.expect_continue;

    let written = if start.fields.len() <= 10 {
      self.encode_request_slice::<16>(start, plan, framing, expect_continue, out)?
    } else if start.fields.len() <= 58 {
      self.encode_request_slice_large(start, plan, framing, expect_continue, out)?
    } else {
      let headers = RequestHeaders {
        host: start.host,
        framing,
        expect_continue,
        upgrade: start.upgrade,
        fields: start.fields,
        proxy_authorization: start.proxy_authorization,
      };
      self
        .core
        .open_request(start.method, &start.target, &headers, plan, out)
        .map_err(map_out_error)?
    };

    self.state = State::Sending;
    self.request_body = if !has_body {
      RequestBody::NoBody
    } else if expect_continue {
      RequestBody::AwaitingContinue
    } else {
      RequestBody::Open
    };
    self.request_body_left = body_left;
    self.response_body = ResponseBody::None;
    self.eof = None;
    self.failure_cause = FailureCause::Other;
    self.exposed = false;
    self.saw_response_byte = false;
    self.output_waiting = true;
    self.reader_waiting = false;
    self.ever_wanted_body = false;
    self.body_limit_applied = false;
    self.eof_forwarded = false;
    self.spent_after_end = false;
    self.interim_count = 0;
    self.non_payload_bytes = 0;
    self.max_body = self.default_max_body;
    self.response_head_limit = self.default_response_head;
    self.body_limit = self.default_body;
    self.write_limit = self.default_write;
    self.write_started = Some(now);
    self.phase_started = None;

    Ok(written)
  }

  /// Whether the caller may currently frame and send request body bytes.
  ///
  /// Returns `false` when there is no body, the body is already finished, a
  /// `100 Continue` is still awaited, or the peer ended the body early.
  #[inline]
  pub fn may_send_body(&self) -> bool {
    matches!(self.state, State::Sending | State::Receiving)
      && matches!(self.request_body, RequestBody::Open)
  }

  /// Whether the engine cancelled the outbound request upload (for example
  /// after an early final response with `Connection: close` or in place of
  /// `100 Continue`).
  #[inline]
  pub const fn upload_cancelled(&self) -> bool {
    matches!(self.request_body, RequestBody::Cancelled) || self.spent_after_end
  }

  /// Whether the outbound request body is currently held back waiting for `100 Continue`.
  #[cfg(feature = "blocking")]
  #[inline]
  pub(crate) const fn awaiting_continue(&self) -> bool {
    matches!(self.request_body, RequestBody::AwaitingContinue)
  }

  /// Whether every byte of a counted outbound request body has been framed.
  ///
  /// Returns `false` for chunked bodies, while counted bytes remain, and when no
  /// exchange is active.
  #[inline]
  pub const fn body_is_full(&self) -> bool {
    matches!(self.request_body_left, Some(0))
  }

  /// Remaining bytes of a counted outbound request body, or `None` when chunked
  /// or no exchange is active.
  #[cfg(feature = "blocking")]
  #[inline]
  pub(crate) const fn body_left(&self) -> Option<u64> {
    self.request_body_left
  }

  /// Writes framing prefix bytes for `len` payload octets into `out` and
  /// returns the [`PayloadFraming`] describing the prefix length and suffix.
  ///
  /// On `Err`, nothing was written and no state changed.
  pub fn frame_data(&mut self, len: u64, out: &mut [u8]) -> Result<PayloadFraming, OutError> {
    if !self.may_send_body() {
      return Err(OutError::Refused(self.refused_body_send_error()));
    }
    let framing = self
      .core
      .send_body_framing(len, out)
      .map_err(map_out_error)?;
    if let Some(left) = self.request_body_left.as_mut() {
      *left = left.saturating_sub(len);
    }
    if len > 0 || framing.prefix > 0 {
      self.output_waiting = true;
    }
    Ok(framing)
  }

  /// Terminates the outbound request body (including counted bodies) and writes
  /// any terminating chunk and trailers into `out`.
  ///
  /// For a request without a body, returns `Ok(0)` without asking `h1-proto`
  /// (provided `trailers` is empty). Trailers are accepted only for chunked
  /// bodies. On `Err`, nothing was written and no state changed.
  pub fn finish(
    &mut self,
    now: Instant,
    trailers: FieldList<'_>,
    out: &mut [u8],
  ) -> Result<usize, OutError> {
    if matches!(
      self.state,
      State::Sending | State::Waiting | State::Receiving
    ) && matches!(self.request_body, RequestBody::NoBody)
    {
      if !trailers.is_empty() {
        return Err(OutError::Refused(h1_proto::Error::InvalidState(
          UNCHUNKED_TRAILERS,
        )));
      }
      self.request_body = RequestBody::Done;
      return Ok(0);
    }
    if !self.may_send_body() {
      return Err(OutError::Refused(self.refused_body_send_error()));
    }
    let written = if trailers.is_empty() {
      self.core.finish_body(NO_TRAILERS, out)
    } else {
      let headers = FieldListHeaders(trailers);
      self.core.finish_body(Some(&headers), out)
    }
    .map_err(map_out_error)?;

    self.request_body = RequestBody::Done;
    if written > 0 {
      self.output_waiting = true;
      self.write_started.get_or_insert(now);
    } else if self.output_waiting {
      self.write_started.get_or_insert(now);
    } else if matches!(self.state, State::Sending) {
      self.state = State::Waiting;
      self.phase_started = Some(now);
    }
    Ok(written)
  }

  /// Feeds all currently buffered inbound bytes and yields at most one event.
  ///
  /// Pulls items from `h1-proto` until one produces a [`ClientEvent`] or no
  /// further item is available. `Step::consumed` counts every byte consumed by
  /// the core, including when no event is returned.
  ///
  /// After [`handle_eof`](Self::handle_eof), calling `handle` with everything
  /// left (or an empty slice) produces an event, a [`Fault`], or consumes
  /// framing bytes before producing an event or [`Fault`] on the next call; it
  /// never returns zero consumed bytes with no event.
  ///
  /// After a terminal fault, failure, or deadline, every later call returns a
  /// [`Fault`] with the same [`ErrorKind`] and the current
  /// [`retry_class`](Self::retry_class). Any non-empty `input` offered after a
  /// failure is still recorded as received answer bytes so `IdleClosed` can
  /// worsen to `Unknown`.
  pub fn handle<'b>(
    &mut self,
    now: Instant,
    input: &'b [u8],
  ) -> Result<Step<ClientEvent<'b>>, Fault> {
    match self.state {
      State::Failed(kind) => {
        if !input.is_empty() {
          self.saw_response_byte = true;
        }
        return Err(Fault::new(kind, self.retry_class()));
      }
      State::Spent | State::HandedOver => {
        return Err(Fault::new(ErrorKind::Closed, self.retry_class()));
      }
      State::Ready => return self.handle_ready(input),
      State::Sending | State::Waiting | State::Receiving => {}
    }

    if !input.is_empty() {
      self.saw_response_byte = true;
    }

    let mut total_consumed = 0usize;
    loop {
      let rest = input.get(total_consumed..).unwrap_or_default();
      let in_body = matches!(self.state, State::Receiving);
      let should_limit = in_body
        && !self.body_limit_applied
        && (self.ever_wanted_body || !rest.is_empty() || !self.core.wants_read());
      let limit_to_apply = if should_limit {
        self.body_limit_applied = true;
        self.max_body
      } else {
        None
      };

      let limit_result = {
        let mut items = self.core.handle(rest);
        if let Some(max) = limit_to_apply
          && let Err(err) = items.limit_body(max)
        {
          Err(err)
        } else {
          let res = items.next();
          let consumed = items.consumed();
          Ok((res, consumed))
        }
      };
      let (next_res, step_consumed) = match limit_result {
        Ok(pair) => pair,
        Err(err) => {
          return Err(self.fail(map_core_error(&err, false), FailureCause::Other));
        }
      };

      total_consumed = total_consumed.saturating_add(step_consumed);

      if in_body {
        let payload_len = match &next_res {
          Ok(Some(Item::BodyChunk { data, .. })) => data.len(),
          _ => 0,
        };
        let overhead = step_consumed.saturating_sub(payload_len);
        if let Ok(overhead_u64) = u64::try_from(overhead) {
          self.non_payload_bytes = self.non_payload_bytes.saturating_add(overhead_u64);
        }
        if let Some(limit) = non_payload_limit(self.max_body)
          && self.non_payload_bytes > limit
        {
          return Err(self.fail(ErrorKind::Refused(Limit::Body), FailureCause::Other));
        }
      }

      match next_res {
        Err(err) => {
          return Err(self.fail(map_core_error(&err, false), FailureCause::Other));
        }
        Ok(Some(Item::Head {
          view,
          line,
          interim,
          ..
        })) => {
          let StartLine::Status(status_line) = line else {
            return Err(self.fail(ErrorKind::Internal, FailureCause::Other));
          };
          let Some(status) = StatusCode::new(status_line.code) else {
            return Err(self.fail(ErrorKind::Protocol, FailureCause::Other));
          };
          let version = map_h1_version(status_line.version);

          if interim {
            self.interim_count = self.interim_count.saturating_add(1);
            if self.interim_count > self.max_interim {
              return Err(self.fail(ErrorKind::Protocol, FailureCause::Other));
            }
            if matches!(self.core.poll_event(), Some(Event::ExchangeAborted { .. })) {
              return Err(self.fail(ErrorKind::Closed, FailureCause::PeerClosedOrFailed));
            }
            if status == StatusCode::CONTINUE {
              if matches!(self.request_body, RequestBody::AwaitingContinue) {
                self.request_body = RequestBody::Open;
                self.phase_started = None;
              }
              continue;
            }
            let response = ResponseView {
              status,
              version,
              reason: status_line.reason,
              length: BodyLength::Exact(0),
              head: view,
            };
            return Ok(Step::event(total_consumed, ClientEvent::Interim(response)));
          }

          let (length, response_body) = self.classify_response_body(&view, rest, step_consumed);
          match self.request_body {
            RequestBody::AwaitingContinue => {
              // Final answer arrived instead of `100 Continue`: body is never sent
              // and the connection cannot be reused after this response.
              self.request_body = RequestBody::Cancelled;
              self.spent_after_end = true;
              self.output_waiting = false;
              self.write_started = None;
            }
            RequestBody::Open => {
              // If the peer sent `close` (or a close-delimited body), `h1-proto`
              // has abandoned the client send side; detect it via a zero-length probe.
              if self.core.send_body_framing(0, &mut []).is_err() {
                self.request_body = RequestBody::Cancelled;
                self.spent_after_end = true;
                self.output_waiting = false;
                self.write_started = None;
              }
            }
            RequestBody::NoBody | RequestBody::Done => {
              // Even when the body is already finished, a peer that stated `close`
              // may stop reading our trailing octets; stop the `write` clock so it
              // cannot abort an answer that is still arriving cleanly.
              if self.output_waiting && self.core.transport() != Transport::Live {
                if matches!(self.request_body, RequestBody::Done) {
                  self.request_body = RequestBody::Cancelled;
                }
                self.spent_after_end = true;
                self.output_waiting = false;
                self.write_started = None;
              }
            }
            RequestBody::Cancelled => {}
          }
          // RFC 9112 §§6.1, 6.3, 9.3: do not return an HTTP/1.0 connection to
          // the pool so subsequent requests cannot send `Transfer-Encoding` to
          // a known HTTP/1.0 server.
          if version == Version::Http10 {
            self.spent_after_end = true;
          }

          self.state = State::Receiving;
          self.response_body = response_body;
          self.reader_waiting = false;
          self.ever_wanted_body = false;
          self.body_limit_applied = false;
          self.non_payload_bytes = 0;
          self.phase_started = None;

          let response = ResponseView {
            status,
            version,
            reason: status_line.reason,
            length,
            head: view,
          };
          return Ok(Step::event(total_consumed, ClientEvent::Response(response)));
        }
        Ok(Some(Item::BodyChunk { data, .. })) => {
          self.phase_started = None;
          return Ok(Step::event(total_consumed, ClientEvent::Data(data)));
        }
        Ok(Some(Item::Trailer { name, value, .. })) => {
          self.phase_started = None;
          return Ok(Step::event(
            total_consumed,
            ClientEvent::Trailer(TrailerLine::new(name, value)),
          ));
        }
        Ok(Some(Item::ExchangeComplete { .. })) => {
          return self.finish_exchange(input, total_consumed);
        }
        Ok(Some(Item::Switched { head, .. })) => {
          self.state = State::HandedOver;
          self.request_body = RequestBody::Done;
          self.request_body_left = None;
          self.response_body = ResponseBody::None;
          self.output_waiting = false;
          self.reader_waiting = false;
          self.write_started = None;
          self.phase_started = None;
          return Ok(Step::event(total_consumed, ClientEvent::Switched(head)));
        }
        Ok(Some(_)) => continue,
        Ok(None) => {
          if step_consumed > 0 && total_consumed < input.len() {
            continue;
          }
          if step_consumed == 0 && self.eof.is_some() {
            if !self.eof_forwarded && self.core.wants_read() {
              return self.forward_eof(input, total_consumed);
            }
            if total_consumed == 0 {
              return Err(self.fail(ErrorKind::Closed, FailureCause::PeerClosedOrFailed));
            }
          }
          if matches!(self.state, State::Receiving)
            && self.reader_waiting
            && self.eof.is_none()
            && self.core.wants_read()
          {
            if step_consumed > 0 {
              self.phase_started = Some(now);
            } else {
              self.phase_started.get_or_insert(now);
            }
          }
          return Ok(Step::none(total_consumed));
        }
      }
    }
  }

  /// Notes that the peer ended its write side.
  ///
  /// In `Ready`, the connection ends immediately. During an exchange, EOF is
  /// only recorded and is forwarded to `h1-proto` only once `handle` has
  /// drained every remaining buffered byte and the core still needs input.
  pub fn handle_eof(&mut self, _now: Instant, end: InputEnd) {
    match self.state {
      State::Ready => {
        let _ = self.core.handle_eof();
        let _ = self.fail(ErrorKind::Closed, FailureCause::PeerClosedOrFailed);
      }
      State::Sending | State::Waiting | State::Receiving => {
        self.eof = Some(match self.eof {
          Some(InputEnd::Truncated) => InputEnd::Truncated,
          _ => end,
        });
        if matches!(self.state, State::Receiving) {
          self.phase_started = None;
        }
      }
      State::Spent | State::Failed(_) | State::HandedOver => {}
    }
  }

  /// Reports outbound transport progress after each write attempt: `sent` bytes
  /// were accepted (which may be `0`) and `left` still wait to go out.
  ///
  /// `exposed` is recorded in every state, including after a fault, failure, or
  /// timeout, so [`retry_class`](Self::retry_class) can worsen and never
  /// improve. The first call with `left > 0` starts the `write` clock, any call
  /// with `sent > 0` and `left > 0` restarts it, and `left == 0` stops it and
  /// starts `continue_wait` or `response_head`.
  pub fn handle_sent(&mut self, now: Instant, sent: usize, left: usize, exposed: bool) {
    self.exposed |= exposed;

    if !matches!(self.state, State::Sending | State::Receiving) {
      return;
    }
    if matches!(self.request_body, RequestBody::Cancelled) || self.spent_after_end {
      return;
    }

    if left > 0 {
      self.output_waiting = true;
      if sent > 0 {
        self.write_started = Some(now);
      } else {
        self.write_started.get_or_insert(now);
      }
    } else {
      self.output_waiting = false;
      self.write_started = None;
      if matches!(self.state, State::Sending) {
        match self.request_body {
          RequestBody::AwaitingContinue => {
            self.phase_started.get_or_insert(now);
          }
          RequestBody::NoBody | RequestBody::Done => {
            self.state = State::Waiting;
            self.phase_started = Some(now);
          }
          RequestBody::Open | RequestBody::Cancelled => {}
        }
      }
    }
  }

  /// Reports an unrecoverable transport error.
  ///
  /// Records `exposed` in every state, even after the connection is already
  /// over. If the connection was still active, transitions it to a terminal
  /// [`ErrorKind::Io`] failure.
  pub fn handle_failed(&mut self, _now: Instant, exposed: bool) {
    self.exposed |= exposed;
    if matches!(
      self.state,
      State::Spent | State::Failed(_) | State::HandedOver
    ) {
      return;
    }
    let _ = self.fail(ErrorKind::Io, FailureCause::PeerClosedOrFailed);
  }

  /// Applies the earliest expired clock at `now`, returning its [`Phase`].
  ///
  /// [`Phase::Continue`] is not a failure: it releases the request body to be
  /// sent (RFC 9110 §10.1.1). Every other expired phase ends the connection
  /// with [`ErrorKind::Timeout`].
  pub fn handle_timeout(&mut self, now: Instant) -> Option<Phase> {
    let (phase, at) = self.active_deadline()?;
    if now < at {
      return None;
    }
    match phase {
      Phase::Continue => {
        self.phase_started = None;
        self.request_body = RequestBody::Open;
        Some(Phase::Continue)
      }
      Phase::Write | Phase::ResponseHead | Phase::Body => {
        let _ = self.fail(ErrorKind::Timeout(phase), FailureCause::Other);
        Some(phase)
      }
      _ => None,
    }
  }

  /// Marks that the caller is waiting for response body bytes.
  ///
  /// Enables [`wants_read`](Self::wants_read) and
  /// [`readable_directly`](Self::readable_directly) while receiving a body and
  /// starts the `body` clock if the core still needs input. Calling this while
  /// the reader is already waiting leaves the `body` clock's start unchanged;
  /// only [`body_paused`](Self::body_paused) or arriving bytes move it.
  pub fn want_body(&mut self, now: Instant) {
    if matches!(self.state, State::Receiving) {
      self.reader_waiting = true;
      self.ever_wanted_body = true;
      if self.eof.is_none() && self.core.wants_read() {
        self.phase_started.get_or_insert(now);
      }
    }
  }

  /// Marks that the caller is no longer waiting for response body bytes.
  ///
  /// Stops [`wants_read`](Self::wants_read),
  /// [`readable_directly`](Self::readable_directly), and the `body` clock.
  pub fn body_paused(&mut self) {
    if matches!(self.state, State::Receiving) {
      self.reader_waiting = false;
      self.phase_started = None;
    }
  }

  /// Changes the timeout for `wait` on the current exchange.
  ///
  /// Running clocks keep their original start instant, so changing `limit`
  /// moves the active deadline immediately. Reset by the next
  /// [`send_request`](Self::send_request).
  pub fn set_limit_for(&mut self, _now: Instant, wait: Wait, limit: Option<Duration>) {
    match wait {
      Wait::ResponseHead => self.response_head_limit = limit,
      Wait::Body => self.body_limit = limit,
      Wait::Write => self.write_limit = limit,
      _ => {}
    }
  }

  /// Changes the response body size limit for the current exchange.
  ///
  /// Takes effect when called before the response body is first read. Reset by
  /// the next [`send_request`](Self::send_request).
  pub fn set_max_body(&mut self, bytes: Option<u64>) {
    if !self.body_limit_applied {
      self.max_body = bytes;
    }
  }

  /// The active response body size limit for the current exchange, if any.
  #[inline]
  pub const fn max_body(&self) -> Option<u64> {
    self.max_body
  }

  /// Whether reading more bytes from the transport can advance the engine.
  ///
  /// Before the final response head, delegates to `h1-proto`. While receiving a
  /// response body, returns `true` only while the caller is waiting
  /// ([`want_body`](Self::want_body)). Always `false` after EOF or once the
  /// connection is over.
  #[inline]
  pub fn wants_read(&self) -> bool {
    if self.eof.is_some() {
      return false;
    }
    match self.state {
      State::Ready | State::Spent | State::Failed(_) | State::HandedOver => false,
      State::Sending | State::Waiting => self.core.wants_read(),
      State::Receiving => self.reader_waiting && self.core.wants_read(),
    }
  }

  /// How many response body bytes may be read directly into caller memory.
  ///
  /// Returns `Some(n)` while receiving a body that the caller waits for when
  /// `h1-proto` has committed to `n > 0` payload bytes, or `Some(u64::MAX)` for
  /// a close-delimited body.
  #[inline]
  pub fn readable_directly(&self) -> Option<u64> {
    if !matches!(self.state, State::Receiving)
      || !self.reader_waiting
      || self.eof.is_some()
      || !self.core.wants_read()
    {
      return None;
    }
    if matches!(self.response_body, ResponseBody::CloseDelimited) {
      return Some(u64::MAX);
    }
    self
      .core
      .body_progress()
      .and_then(|progress| progress.announced)
      .filter(|&n| n > 0)
  }

  /// The earliest instant at which an active wait clock will expire.
  #[inline]
  pub fn deadline(&self) -> Option<Instant> {
    self.active_deadline().map(|(_, at)| at)
  }

  /// Whether the failed request on this connection may be retried.
  ///
  /// Computed from what the engine knows when asked: if no byte of the request
  /// was exposed, [`RetryClass::Unprocessed`]; if this was a reused connection,
  /// no byte of a response arrived, and the peer closed or the transport
  /// failed, [`RetryClass::IdleClosed`]; otherwise [`RetryClass::Unknown`].
  #[inline]
  pub fn retry_class(&self) -> RetryClass {
    if !self.exposed {
      return RetryClass::Unprocessed;
    }
    if self.reused
      && !self.saw_response_byte
      && matches!(self.failure_cause, FailureCause::PeerClosedOrFailed)
    {
      return RetryClass::IdleClosed;
    }
    RetryClass::Unknown
  }

  /// Marks the connection as reused even before it has completed an exchange.
  ///
  /// Used by a connection pool when a connection waited idle in the pool before
  /// carrying its first request, so a peer close before any response byte is
  /// classified as [`RetryClass::IdleClosed`].
  #[inline]
  pub fn mark_reused(&mut self) {
    self.reused = true;
  }

  /// Notes that the peer may have read a byte of the request, without a write
  /// attempt to report through [`handle_sent`](Self::handle_sent).
  ///
  /// As there, [`retry_class`](Self::retry_class) can worsen and never improve.
  #[inline]
  pub fn note_exposed(&mut self, exposed: bool) {
    self.exposed |= exposed;
  }

  /// Whether the connection is ready to carry a (next) request.
  ///
  /// After [`ClientEvent::End`], this is `true` only if the request was sent
  /// completely, `h1-proto`'s transport is `Live`, and nothing other than
  /// discarded empty lines lay behind the answer.
  #[inline]
  pub const fn is_reusable(&self) -> bool {
    matches!(self.state, State::Ready)
  }

  /// Handles bytes arriving while the connection is idle in `Ready`.
  fn handle_ready<'b>(&mut self, input: &'b [u8]) -> Result<Step<ClientEvent<'b>>, Fault> {
    if input.is_empty() {
      return Ok(Step::empty());
    }
    let (item_res, consumed) = {
      let mut items = self.core.handle(input);
      let res = items.next();
      let consumed = items.consumed();
      (res, consumed)
    };
    match item_res {
      Ok(None) if self.core.transport() == Transport::Live && !self.core.wants_read() => {
        Ok(Step::none(consumed))
      }
      Ok(_) => Err(self.fail(ErrorKind::Protocol, FailureCause::Other)),
      Err(err) => Err(self.fail(map_core_error(&err, false), FailureCause::Other)),
    }
  }

  /// Determines `BodyLength` and close-delimited status immediately after a
  /// final response head has been committed by `h1-proto`.
  fn classify_response_body(
    &self,
    view: &HeadView<'_>,
    rest: &[u8],
    head_len: usize,
  ) -> (BodyLength, ResponseBody) {
    if let Some(BodyProgress {
      announced: Some(n), ..
    }) = self.core.body_progress()
    {
      return (BodyLength::Exact(n), ResponseBody::Framed);
    }
    if !self.core.wants_read() {
      return (BodyLength::Exact(0), ResponseBody::None);
    }
    if self.core.transport() == Transport::Live {
      return (BodyLength::Unknown, ResponseBody::Framed);
    }
    if view.header("transfer-encoding").is_none() {
      return (BodyLength::Unknown, ResponseBody::CloseDelimited);
    }
    let head_bytes = rest.get(..head_len).unwrap_or_default();
    if is_close_delimited_head(head_bytes) {
      (BodyLength::Unknown, ResponseBody::CloseDelimited)
    } else {
      (BodyLength::Unknown, ResponseBody::Framed)
    }
  }

  /// Finalizes a completed response, checking RFC 9112 §9.8 truncation for
  /// close-delimited bodies and draining any trailing bytes behind `End`.
  fn finish_exchange<'b>(
    &mut self,
    input: &'b [u8],
    mut total_consumed: usize,
  ) -> Result<Step<ClientEvent<'b>>, Fault> {
    if matches!(self.response_body, ResponseBody::CloseDelimited)
      && matches!(self.eof, Some(InputEnd::Truncated))
    {
      return Err(self.fail(ErrorKind::Closed, FailureCause::PeerClosedOrFailed));
    }

    let mut reusable = matches!(self.request_body, RequestBody::NoBody | RequestBody::Done)
      && !self.output_waiting
      && !self.spent_after_end
      && self.eof.is_none()
      && self.core.transport() == Transport::Live;

    if reusable {
      let tail = input.get(total_consumed..).unwrap_or_default();
      let (tail_res, tail_consumed) = {
        let mut items = self.core.handle(tail);
        let res = items.next();
        let consumed = items.consumed();
        (res, consumed)
      };
      match tail_res {
        Ok(None) => {
          total_consumed = total_consumed.saturating_add(tail_consumed);
          if self.core.transport() != Transport::Live || self.core.wants_read() {
            reusable = false;
          }
        }
        Ok(Some(_)) | Err(_) => {
          reusable = false;
        }
      }
    }

    self.phase_started = None;
    self.write_started = None;
    self.reader_waiting = false;
    self.ever_wanted_body = false;
    self.body_limit_applied = false;
    self.request_body_left = None;
    self.response_body = ResponseBody::None;

    if reusable {
      self.state = State::Ready;
      self.reused = true;
      self.exposed = false;
      self.saw_response_byte = false;
      self.failure_cause = FailureCause::Other;
      self.request_body = RequestBody::Done;
      self.output_waiting = false;
      self.spent_after_end = false;
      self.eof = None;
      self.eof_forwarded = false;
      self.interim_count = 0;
      self.non_payload_bytes = 0;
    } else {
      self.state = State::Spent;
      self.request_body = RequestBody::Cancelled;
      self.output_waiting = false;
    }

    Ok(Step::event(total_consumed, ClientEvent::End))
  }

  /// Forwards deferred transport EOF to `h1-proto` and pumps it one final time.
  fn forward_eof<'b>(
    &mut self,
    input: &'b [u8],
    mut total_consumed: usize,
  ) -> Result<Step<ClientEvent<'b>>, Fault> {
    self.eof_forwarded = true;
    if let Err(err) = self.core.handle_eof() {
      return Err(self.fail(map_core_error(&err, true), FailureCause::PeerClosedOrFailed));
    }

    let rest = input.get(total_consumed..).unwrap_or_default();
    let (eof_res, eof_consumed) = {
      let mut items = self.core.handle(rest);
      let res = items.next();
      let consumed = items.consumed();
      (res, consumed)
    };
    total_consumed = total_consumed.saturating_add(eof_consumed);

    match eof_res {
      Ok(Some(Item::ExchangeComplete { .. })) => self.finish_exchange(input, total_consumed),
      Err(err) => Err(self.fail(map_core_error(&err, true), FailureCause::PeerClosedOrFailed)),
      Ok(_) => Err(self.fail(ErrorKind::Closed, FailureCause::PeerClosedOrFailed)),
    }
  }

  /// Computes the earliest currently active `(Phase, Instant)` deadline.
  fn active_deadline(&self) -> Option<(Phase, Instant)> {
    match self.state {
      State::Ready | State::Spent | State::Failed(_) | State::HandedOver => None,
      State::Sending => {
        let write = if self.output_waiting {
          clock::deadline_of(self.write_started, self.write_limit).map(|at| (Phase::Write, at))
        } else {
          None
        };
        let cont =
          if !self.output_waiting && matches!(self.request_body, RequestBody::AwaitingContinue) {
            clock::deadline_of(self.phase_started, self.default_continue_wait)
              .map(|at| (Phase::Continue, at))
          } else {
            None
          };
        clock::earlier(cont, write)
      }
      State::Waiting => clock::deadline_of(self.phase_started, self.response_head_limit)
        .map(|at| (Phase::ResponseHead, at)),
      State::Receiving => {
        let body = if self.reader_waiting && self.eof.is_none() && self.core.wants_read() {
          clock::deadline_of(self.phase_started, self.body_limit).map(|at| (Phase::Body, at))
        } else {
          None
        };
        let write = if self.output_waiting {
          clock::deadline_of(self.write_started, self.write_limit).map(|at| (Phase::Write, at))
        } else {
          None
        };
        clock::earlier(body, write)
      }
    }
  }

  /// Latches a terminal failure with `kind` and `cause`, stopping all clocks
  /// and returning the corresponding [`Fault`].
  fn fail(&mut self, kind: ErrorKind, cause: FailureCause) -> Fault {
    self.state = State::Failed(kind);
    self.failure_cause = cause;
    self.request_body = RequestBody::Cancelled;
    self.request_body_left = None;
    self.response_body = ResponseBody::None;
    self.output_waiting = false;
    self.reader_waiting = false;
    self.write_started = None;
    self.phase_started = None;
    Fault::new(kind, self.retry_class())
  }

  /// Returns a descriptive `h1_proto::Error::InvalidState` when body sending is
  /// refused by the engine's state.
  fn refused_body_send_error(&self) -> h1_proto::Error {
    if matches!(
      self.state,
      State::Spent | State::Failed(_) | State::HandedOver
    ) {
      return h1_proto::Error::InvalidState(CONNECTION_OVER);
    }
    match self.request_body {
      RequestBody::AwaitingContinue => h1_proto::Error::InvalidState(AWAITING_CONTINUE),
      RequestBody::Cancelled => h1_proto::Error::InvalidState(BODY_CANCELLED),
      RequestBody::NoBody | RequestBody::Done | RequestBody::Open => {
        h1_proto::Error::InvalidState(NO_REQUEST_BODY)
      }
    }
  }

  /// Encodes a request head through `h1-proto`'s zero-digest slice fast path
  /// by collecting synthesized and caller fields into a stack array in exact
  /// wire order.
  #[inline]
  fn encode_request_slice<'a, const N: usize>(
    &mut self,
    start: RequestStart<'a>,
    plan: BodyPlan,
    framing: Option<(&'static str, &'a [u8])>,
    expect_continue: bool,
    out: &mut [u8],
  ) -> Result<usize, OutError> {
    let mut pairs: [(&'a str, &'a [u8]); N] = [("", &[]); N];
    let mut len = 0usize;
    let mut overflow = false;

    let mut push = |name: &'a str, value: &'a [u8]| {
      if let Some(slot) = pairs.get_mut(len) {
        *slot = (name, value);
        len = len.saturating_add(1);
      } else {
        overflow = true;
      }
    };

    if let Some(host) = start.host {
      push("host", host.as_bytes());
    }
    if let Some((name, value)) = framing {
      push(name, value);
    }
    if expect_continue {
      push("expect", b"100-continue");
    }
    if let Some(protocol) = start.upgrade {
      push("connection", b"upgrade");
      push("upgrade", protocol.as_bytes());
    }
    start.fields.visit_borrowed(&mut push);
    if let Some(value) = start.proxy_authorization {
      push("proxy-authorization", value);
    }

    if overflow {
      let headers = RequestHeaders {
        host: start.host,
        framing,
        expect_continue,
        upgrade: start.upgrade,
        fields: start.fields,
        proxy_authorization: start.proxy_authorization,
      };
      return self
        .core
        .open_request(start.method, &start.target, &headers, plan, out)
        .map_err(map_out_error);
    }

    let slice = pairs.get(..len).unwrap_or_default();
    self
      .core
      .open_request(start.method, &start.target, slice, plan, out)
      .map_err(map_out_error)
  }

  /// Outlined 64-slot stack tier for requests carrying 11 to 58 caller fields.
  #[cold]
  #[inline(never)]
  fn encode_request_slice_large<'a>(
    &mut self,
    start: RequestStart<'a>,
    plan: BodyPlan,
    framing: Option<(&'static str, &'a [u8])>,
    expect_continue: bool,
    out: &mut [u8],
  ) -> Result<usize, OutError> {
    self.encode_request_slice::<64>(start, plan, framing, expect_continue, out)
  }
}

/// Outlined fallback for the rare response head carrying both a `close`
/// transport state and a `Transfer-Encoding` header: asks `h1-proto`'s own
/// stateless response parser whether RFC 9112 §6.3 classified it as
/// close-delimited rather than chunked.
#[cold]
#[inline(never)]
fn is_close_delimited_head(head_bytes: &[u8]) -> bool {
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  matches!(
    parse_response_head_into(head_bytes, &mut slots, ParseOptions::strict()),
    Ok(Some(parsed)) if matches!(parsed.framing(), BodyFraming::ReadToClose)
  )
}

#[cfg(test)]
impl ClientConnection {
  pub(super) const fn is_over_for_test(&self) -> bool {
    matches!(
      self.state,
      State::Spent | State::Failed(_) | State::HandedOver
    )
  }

  pub(super) const fn is_failed_for_test(&self) -> bool {
    matches!(self.state, State::Failed(_))
  }

  pub(super) fn caller_has_pending_action_for_test(&self) -> bool {
    self.output_waiting
      || self.may_send_body()
      || (matches!(self.state, State::Receiving)
        && (!self.reader_waiting || !self.core.wants_read()))
      || self.eof.is_some()
  }
}

impl fmt::Debug for ClientConnection {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientConnection")
      .field("state", &self.state)
      .field("request_body", &self.request_body)
      .field("response_body", &self.response_body)
      .field("reused", &self.reused)
      .field("exposed", &self.exposed)
      .field("saw_response_byte", &self.saw_response_byte)
      .field("output_waiting", &self.output_waiting)
      .field("reader_waiting", &self.reader_waiting)
      .field("interim_count", &self.interim_count)
      .field("max_interim", &self.max_interim)
      .field("non_payload_bytes", &self.non_payload_bytes)
      .field("eof", &self.eof)
      .field("has_write_clock", &self.write_started.is_some())
      .field("has_phase_clock", &self.phase_started.is_some())
      .finish_non_exhaustive()
  }
}
