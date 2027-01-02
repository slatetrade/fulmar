//! Sans-I/O HTTP/1.1 server connection engine.
//!
//! Wraps [`h1_proto::Connection`] for one HTTP/1.1 server connection without
//! sockets, clocks, locks, or heap allocation. Adds wait deadlines, automatic
//! responses (`100 Continue`, head-error refusals, half-head `408`, and dropped
//! responder refusals), keep-alive and framing decisions, per-exchange body
//! limits, unread-body draining, staged close, and protocol handover.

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
  BodyPlan, Connection, General, HeadView, Headers, Item, NO_TRAILERS, PayloadFraming, Refusal,
  Server, StartLine, Target, TransitionRefused, Transport, Tunnel, TunnelWithRefused,
  grammar::token_list_contains,
};
use std::{
  fmt,
  time::{Duration, Instant},
};

/// Maximum discarded bytes in a staged close before reading pauses: 256 KiB.
const STAGED_DISCARD_LIMIT: u32 = 256 * 1024;

/// Empty header slice passed to `h1-proto` for bare interim heads.
const NO_HEADERS: &[(&str, &[u8])] = &[];

/// Refusal message when `respond` or `inform` is called with no response owed.
const NO_RESPONSE_OWED: &str = "no response is owed on this connection";
/// Refusal message when `inform` exceeds the per-exchange interim limit.
const TOO_MANY_INTERIMS: &str = "per-exchange interim response limit exceeded";
/// Refusal message when `respond` is given a `1xx` status code.
const INTERIM_NOT_FINAL: &str = "a 1xx response is interim, not final";
/// Refusal message when `frame_data` or `finish` is called with no response body in flight.
const NO_RESPONSE_BODY: &str = "no response body is in flight";
/// Refusal message when `inform` is called after a broken or cut request body.
const BROKEN_BODY_TAKES_NO_INTERIM: &str = "no interim response after a broken request body";

/// Borrowed view of one parsed HTTP/1.1 request head.
///
/// Borrows directly from the input slice passed to [`ServerConnection::handle`].
/// `Debug` prints structural metadata and redacted views, never the method
/// bytes, request target, or field values.
#[derive(Clone, Copy)]
pub struct RequestView<'b> {
  method: &'b str,
  target: Target<'b>,
  version: Version,
  length: BodyLength,
  expects_continue: bool,
  head: HeadView<'b>,
}

impl<'b> RequestView<'b> {
  /// The request method token (RFC 9110 §9.1).
  #[inline]
  pub const fn method(&self) -> &'b str {
    self.method
  }

  /// The parsed request-target form (RFC 9112 §3.2).
  #[inline]
  pub const fn target(&self) -> Target<'b> {
    self.target
  }

  /// The HTTP version stated on the request line.
  #[inline]
  pub const fn version(&self) -> Version {
    self.version
  }

  /// The framed request body length: [`BodyLength::Exact`] for counted or
  /// bodiless requests, [`BodyLength::Unknown`] for chunked requests.
  #[inline]
  pub const fn length(&self) -> BodyLength {
    self.length
  }

  /// Whether the client requested `100-continue` for a non-empty request body
  /// (RFC 9110 §10.1.1).
  #[inline]
  pub const fn expects_continue(&self) -> bool {
    self.expects_continue
  }

  /// Iterates over the request header lines `(name, value)` in arrival order.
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

impl fmt::Debug for RequestView<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RequestView")
      .field("method_len", &self.method.len())
      .field("target", &self.target)
      .field("version", &self.version)
      .field("length", &self.length)
      .field("expects_continue", &self.expects_continue)
      .field("head", &self.head)
      .finish_non_exhaustive()
  }
}

/// One inbound event produced by [`ServerConnection::handle`].
///
/// Borrowed slices point into the input slice passed to `handle`. `Debug`
/// prints only lengths and redacted views, never body bytes, header values, or
/// trailer text.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum ServerEvent<'b> {
  /// A complete request head. When [`RequestView::length`] is
  /// `BodyLength::Exact(0)` and no body follows, no [`End`](Self::End) event
  /// is emitted.
  Request(RequestView<'b>),
  /// Decoded request body payload octets in arrival order.
  Data(&'b [u8]),
  /// One trailer field line from a chunked request body (RFC 9112 §7.1.2).
  Trailer(TrailerLine<'b>),
  /// The request body and any trailing section are complete.
  End,
}

impl fmt::Debug for ServerEvent<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Request(view) => f.debug_tuple("Request").field(view).finish(),
      Self::Data(bytes) => f
        .debug_struct("Data")
        .field("len", &bytes.len())
        .finish_non_exhaustive(),
      Self::Trailer(line) => f.debug_tuple("Trailer").field(line).finish(),
      Self::End => f.write_str("End"),
    }
  }
}

/// Parameters describing one outbound HTTP/1.1 final response head.
///
/// Built with `const fn` setters and passed by value to
/// [`ServerConnection::respond`]. `Debug` prints structural metadata and never
/// prints field values or date bytes.
#[derive(Clone, Copy)]
pub struct ResponseStart<'a> {
  status: StatusCode,
  fields: FieldList<'a>,
  body: BodyLength,
  trailers: bool,
  date: Option<&'a [u8; 29]>,
}

impl<'a> ResponseStart<'a> {
  /// Starts a final response with `status`, an empty body (`Exact(0)`), no
  /// extra fields, no trailers, and no engine-generated `date` header.
  #[inline]
  pub const fn new(status: StatusCode) -> Self {
    Self {
      status,
      fields: FieldList::empty(),
      body: BodyLength::Exact(0),
      trailers: false,
      date: None,
    }
  }

  /// Appends the caller's field lines after the engine's `date` and framing
  /// lines.
  ///
  /// `transfer-encoding` lines in `fields` are omitted; `content-length` lines
  /// are omitted except on responses to `HEAD` and `304` (never `204`).
  #[must_use]
  #[inline]
  pub const fn with_fields(mut self, fields: FieldList<'a>) -> Self {
    self.fields = fields;
    self
  }

  /// Sets the response body length. Defaults to [`BodyLength::Exact`]`(0)`.
  #[must_use]
  #[inline]
  pub const fn with_body(mut self, length: BodyLength) -> Self {
    self.body = length;
    self
  }

  /// Declares whether trailers will follow the response body.
  ///
  /// For HTTP/1.1 clients this selects `transfer-encoding: chunked` even when
  /// the length is known (RFC 9112 §7.1.2). For HTTP/1.0 clients trailers are
  /// omitted and a known length goes out counted.
  #[must_use]
  #[inline]
  pub const fn with_trailers(mut self, yes: bool) -> Self {
    self.trailers = yes;
    self
  }

  /// Supplies an IMF-fixdate value (29 bytes) written as the first `date` line
  /// unless the caller's field list already contains a `date` field.
  #[must_use]
  #[inline]
  pub const fn with_date(mut self, date: &'a [u8; 29]) -> Self {
    self.date = Some(date);
    self
  }

  /// The response status code.
  #[inline]
  pub const fn status(&self) -> StatusCode {
    self.status
  }

  /// The caller-supplied field list.
  #[inline]
  pub const fn fields(&self) -> FieldList<'a> {
    self.fields
  }

  /// The declared response body length.
  #[inline]
  pub const fn body(&self) -> BodyLength {
    self.body
  }

  /// Whether trailers were declared for the response body.
  #[inline]
  pub const fn has_trailers(&self) -> bool {
    self.trailers
  }

  /// The IMF-fixdate value to emit when no `date` field is in `fields`.
  #[inline]
  pub const fn date(&self) -> Option<&'a [u8; 29]> {
    self.date
  }
}

impl fmt::Debug for ResponseStart<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ResponseStart")
      .field("status", &self.status)
      .field("fields", &self.fields)
      .field("body", &self.body)
      .field("trailers", &self.trailers)
      .field("has_date", &self.date.is_some())
      .finish_non_exhaustive()
  }
}

/// Which consumer owns the next event produced by [`ServerConnection::handle`].
///
/// Exhaustive: a multi-task driver checks [`ServerConnection::input_for`] before
/// calling `handle` so each inbound event reaches its sole consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputFor {
  /// No inbound event can be produced; `handle` consumes nothing.
  Nobody,
  /// The next event is [`ServerEvent::Request`] for the connection accept loop.
  Head,
  /// The next event is [`ServerEvent::Data`], [`ServerEvent::Trailer`], or
  /// [`ServerEvent::End`] for the request body reader.
  Body,
  /// Unread request body octets are being discarded; `handle` yields no event
  /// and any party may drive it.
  Drain,
}

/// How the driver should close the transport once [`ServerConnection::closing`]
/// returns `Some`.
///
/// Exhaustive: these three cover every HTTP/1.1 server close path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Close {
  /// Half-close and close immediately: all output is with the socket and no
  /// unread peer bytes are known to remain.
  Now,
  /// Half-close the write side, then read and discard up to 256 KiB until the
  /// peer closes or `linger` expires (RFC 9112 §9.6).
  Staged,
  /// Reset the transport immediately without a graceful shutdown or TLS close
  /// alert, because an answer was cut or a stalled write timed out.
  Abort,
}

/// Idempotent, allocation-free header supplier for `h1_proto::Connection::send_response`.
///
/// Emits lines in exact required order: `date` (when absent from caller list),
/// framing (`content-length` or `transfer-encoding`), filtered caller fields,
/// then `connection: close` or `connection: keep-alive` when required.
struct ResponseHeaders<'a> {
  date: Option<&'a [u8; 29]>,
  framing: Option<(&'static str, &'a [u8])>,
  fields: FieldList<'a>,
  keep_content_length: bool,
  connection: Option<(&'static str, &'static [u8])>,
}

impl Headers for ResponseHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), h1_proto::Error> {
    if let Some(date) = self.date {
      f("date", date.as_slice());
    }
    if let Some((name, value)) = self.framing {
      f(name, value);
    }
    self.fields.visit(&mut |name, value| {
      if name.eq_ignore_ascii_case("transfer-encoding") {
        return;
      }
      if !self.keep_content_length && name.eq_ignore_ascii_case("content-length") {
        return;
      }
      f(name, value);
    });
    if let Some((name, value)) = self.connection {
      f(name, value);
    }
    Ok(())
  }
}

/// Idempotent, allocation-free header supplier for `h1_proto::Connection::send_error_response`.
///
/// Strips `transfer-encoding`, `content-length`, and `connection` from the
/// caller's list because `send_error_response` sends a bare refusal and appends
/// `Connection: close` itself.
struct ErrorResponseHeaders<'a> {
  date: Option<&'a [u8; 29]>,
  emit_content_length_zero: bool,
  fields: FieldList<'a>,
}

impl Headers for ErrorResponseHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(&str, &[u8])) -> Result<(), h1_proto::Error> {
    if let Some(date) = self.date {
      f("date", date.as_slice());
    }
    if self.emit_content_length_zero {
      f("content-length", b"0");
    }
    self.fields.visit(&mut |name, value| {
      if name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("connection")
      {
        return;
      }
      f(name, value);
    });
    Ok(())
  }
}

/// Closing disposition inside [`State::Over`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverClose {
  Now,
  Abort,
}

/// Lifecycle state of a [`ServerConnection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
  Idle,
  Head,
  Open,
  Settling,
  Staged,
  HandedOver,
  Over(OverClose),
}

/// Receive half of an active [`State::Open`] exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RxState {
  /// No body, or body already ended cleanly.
  Ended,
  /// Body still arriving and not dropped by the application.
  Comes,
  /// Application dropped the body via `abandon_body`.
  Abandoned,
  /// Body timed out, exceeded a limit, or had malformed framing.
  Broken,
  /// Body was cut short by transport EOF.
  Cut,
}

/// Send half of an active [`State::Open`] exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxState {
  /// Final response head has not been written yet.
  Owed,
  /// Final response head written; response body is in flight.
  Sending,
  /// Final response is complete.
  Sent,
}

/// Pending automatic output to be encoded by [`ServerConnection::transmit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwedOutput {
  None,
  /// Automatic `100 Continue` via `core.send_interim`.
  Continue,
  /// Automatic refusal via `core.send_error_response` (bad head or failed core).
  CoreError(StatusCode),
  /// Automatic refusal via `core.send_response` (dropped responder with live core).
  CoreResponse(StatusCode),
  /// Engine-encoded `408 Request Timeout` for a half-head timeout.
  HalfHeadTimeout,
  /// Engine-encoded `414`/`431` refusal when a head exceeds `max_head_bytes`
  /// below `h1-proto`'s 16 KiB floor.
  HeadLimit(StatusCode),
}

/// Sans-I/O HTTP/1.1 server connection engine.
///
/// Holds no socket, clock, lock, or heap allocation. Drives exchanges over
/// [`h1_proto::Connection`], tracks monotonic wait deadlines, emits automatic
/// `100 Continue` and refusal responses, decides keep-alive and outbound
/// framing, drains bounded unread bodies, and manages graceful, staged, and
/// abortive closes.
pub struct ServerConnection {
  core: Connection<Server, General>,
  state: State,
  rx: RxState,
  tx: TxState,
  response_body_left: Option<u64>,
  owed: OwedOutput,
  eof: Option<InputEnd>,
  req_version: Version,
  broken_status: Option<StatusCode>,
  first_request: bool,
  method_head: bool,
  req_body_counted: bool,
  expect_100_owed: bool,
  reader_waiting: bool,
  body_begun: bool,
  body_limit_applied: bool,
  eof_forwarded: bool,
  shutdown: bool,
  close_after_answer: bool,
  takes_body_flag: bool,
  tx_chunked: bool,
  finished_at_respond: bool,
  output_waiting: bool,
  drain_exceeded: bool,
  can_stage_from_now: bool,
  max_interim: u32,
  interim_count: u32,
  discarded_bytes: u32,
  max_head_bytes: u16,
  max_fields: u8,
  default_max_body: Option<u64>,
  max_body: Option<u64>,
  max_drain_bytes: u64,
  non_payload_bytes: u64,
  drained_bytes: u64,
  request_head_limit: Option<Duration>,
  idle_limit: Option<Duration>,
  linger_limit: Option<Duration>,
  default_body: Option<Duration>,
  default_write: Option<Duration>,
  body_limit: Option<Duration>,
  write_limit: Option<Duration>,
  write_started: Option<Instant>,
  phase_started: Option<Instant>,
}

const _: () = assert!(core::mem::size_of::<ServerConnection>() <= 512);

impl ServerConnection {
  /// Creates a new server engine in the idle state with `limits` and `timeouts`.
  ///
  /// The initial `request_head` deadline runs from `now`.
  #[must_use]
  pub fn new(limits: &Limits, timeouts: &Timeouts, now: Instant) -> Self {
    let core_limits = Connection::<Server, General>::default_limits()
      .with_max_body_bytes(u64::MAX)
      .with_max_chunk_framing_bytes(u64::MAX);
    let max_head_bytes = u16::try_from(limits.max_head_bytes().max(1)).unwrap_or(u16::MAX);
    let max_fields =
      u8::try_from(limits.max_fields().min(h1_proto::MAX_HEADERS)).unwrap_or(u8::MAX);
    Self {
      core: Connection::<Server, General>::with_limits(core_limits),
      state: State::Idle,
      rx: RxState::Ended,
      tx: TxState::Owed,
      response_body_left: None,
      owed: OwedOutput::None,
      eof: None,
      req_version: Version::Http11,
      broken_status: None,
      first_request: true,
      method_head: false,
      req_body_counted: false,
      expect_100_owed: false,
      reader_waiting: false,
      body_begun: false,
      body_limit_applied: false,
      eof_forwarded: false,
      shutdown: false,
      close_after_answer: false,
      takes_body_flag: false,
      tx_chunked: false,
      finished_at_respond: false,
      output_waiting: false,
      drain_exceeded: false,
      can_stage_from_now: false,
      max_interim: limits.max_interim(),
      interim_count: 0,
      discarded_bytes: 0,
      max_head_bytes,
      max_fields,
      default_max_body: limits.max_body_bytes(),
      max_body: limits.max_body_bytes(),
      max_drain_bytes: limits.max_drain_bytes(),
      non_payload_bytes: 0,
      drained_bytes: 0,
      request_head_limit: timeouts.request_head(),
      idle_limit: timeouts.idle(),
      linger_limit: timeouts.linger(),
      default_body: timeouts.body(),
      default_write: timeouts.write(),
      body_limit: timeouts.body(),
      write_limit: timeouts.write(),
      write_started: None,
      phase_started: Some(now),
    }
  }

  /// Feeds all currently buffered inbound bytes and yields at most one event.
  ///
  /// When [`input_for`](Self::input_for) is [`InputFor::Nobody`], nothing is
  /// consumed and no event is returned; if non-empty bytes are offered while
  /// closing with [`Close::Now`] after a last answer, the engine switches to a
  /// staged close so unread bytes do not trigger a TCP reset (RFC 9112 §9.6).
  ///
  /// In [`InputFor::Body`], nothing is consumed until [`want_body`](Self::want_body)
  /// is active. On the first call after the first `want_body`, the exchange's
  /// body limit is applied via `Items::limit_body` before any body byte is read
  /// and before a `100 Continue` can fall due.
  ///
  /// In [`InputFor::Drain`], unread body octets are discarded without yielding
  /// an event until the body ends, `max_drain_bytes` is exceeded, or EOF or a
  /// framing fault ends the drain.
  pub fn handle<'b>(
    &mut self,
    now: Instant,
    input: &'b [u8],
  ) -> Result<Step<ServerEvent<'b>>, Fault> {
    let mode = self.input_for();
    match mode {
      InputFor::Nobody => {
        if !input.is_empty()
          && matches!(self.state, State::Over(OverClose::Now))
          && self.can_stage_from_now
          && self.eof.is_none()
        {
          self.enter_staged(now);
        }
        return Ok(Step::empty());
      }
      InputFor::Body if !self.reader_waiting => return Ok(Step::empty()),
      InputFor::Head | InputFor::Body | InputFor::Drain => {}
    }

    if matches!(self.state, State::Idle) && !input.is_empty() {
      self.state = State::Head;
      if self.first_request {
        self.first_request = false;
      } else {
        self.phase_started = Some(now);
      }
    }

    if matches!(mode, InputFor::Body) && !self.body_limit_applied {
      self.body_limit_applied = true;
      if let Some(max) = self.max_body {
        let limit_res = {
          let mut items = self.core.handle(input);
          items.limit_body(max)
        };
        if let Err(err) = limit_res {
          return Err(self.handle_limit_refusal(now, &err));
        }
      }
    }

    // If the client already sent body octets without waiting for 100, no 100
    // is owed any more.
    if matches!(mode, InputFor::Body) && !input.is_empty() {
      self.expect_100_owed = false;
      if matches!(self.owed, OwedOutput::Continue) {
        self.owed = OwedOutput::None;
      }
    }

    let mut total_consumed = 0usize;
    loop {
      let rest = input.get(total_consumed..).unwrap_or_default();
      let (next_res, step_consumed) = {
        let mut items = self.core.handle(rest);
        let res = items.next();
        let consumed = items.consumed();
        (res, consumed)
      };
      total_consumed = total_consumed.saturating_add(step_consumed);

      if step_consumed > 0 && matches!(mode, InputFor::Body | InputFor::Drain) {
        self.expect_100_owed = false;
      }

      if matches!(mode, InputFor::Drain) {
        if let Ok(used_u64) = u64::try_from(step_consumed) {
          self.drained_bytes = self.drained_bytes.saturating_add(used_u64);
        }
        if self.drained_bytes > self.max_drain_bytes {
          return Ok(self.handle_drain_exceeded(now, total_consumed));
        }
      }

      if matches!(mode, InputFor::Body) {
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
          return Err(self.fault_broken_body(
            now,
            ErrorKind::Refused(Limit::Body),
            StatusCode::BAD_REQUEST,
            false,
          ));
        }
      }

      match next_res {
        Err(err) => {
          return self.handle_core_err(
            now,
            mode,
            &err,
            false,
            total_consumed,
            input.get(total_consumed..).unwrap_or_default(),
          );
        }
        Ok(Some(Item::Head { view, line, .. })) => {
          let StartLine::Request(req_line) = line else {
            return Err(self.fault_bad_head(
              now,
              ErrorKind::Internal,
              StatusCode::INTERNAL_SERVER_ERROR,
            ));
          };
          if total_consumed > usize::from(self.max_head_bytes) {
            let status = head_limit_status(
              input.get(..total_consumed).unwrap_or(input),
              self.max_head_bytes,
            );
            return Err(self.fault_head_limit(now, status));
          }
          if view.field_count() > usize::from(self.max_fields) {
            return Err(self.fault_head_limit(now, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE));
          }
          let request = self.commit_request_head(view, req_line);
          return Ok(Step::event(total_consumed, ServerEvent::Request(request)));
        }
        Ok(Some(Item::BodyChunk { data, .. })) => {
          self.expect_100_owed = false;
          if matches!(self.owed, OwedOutput::Continue) {
            self.owed = OwedOutput::None;
          }
          if matches!(mode, InputFor::Body) {
            self.phase_started = Some(now);
            return Ok(Step::event(total_consumed, ServerEvent::Data(data)));
          }
        }
        Ok(Some(Item::Trailer { name, value, .. })) => {
          self.expect_100_owed = false;
          if matches!(self.owed, OwedOutput::Continue) {
            self.owed = OwedOutput::None;
          }
          if matches!(mode, InputFor::Body) {
            self.phase_started = Some(now);
            return Ok(Step::event(
              total_consumed,
              ServerEvent::Trailer(TrailerLine::new(name, value)),
            ));
          }
        }
        Ok(Some(Item::ExchangeComplete { .. })) => {
          return Ok(self.handle_body_complete(now, mode, total_consumed));
        }
        Ok(Some(Item::ExpectContinue { .. })) => {
          if input.is_empty() && matches!(mode, InputFor::Body) && matches!(self.tx, TxState::Owed)
          {
            self.expect_100_owed = true;
          }
        }
        Ok(Some(_)) => {}
        Ok(None) => {
          if step_consumed > 0 && total_consumed < input.len() {
            continue;
          }
          if matches!(mode, InputFor::Head)
            && self.core.wants_read()
            && input.len().saturating_sub(total_consumed) >= usize::from(self.max_head_bytes)
          {
            let pending = input.get(total_consumed..).unwrap_or_default();
            let status = head_limit_status(pending, self.max_head_bytes);
            return Err(self.fault_head_limit(now, status));
          }
          if step_consumed == 0
            && self.eof.is_some()
            && !self.eof_forwarded
            && self.core.wants_read()
          {
            return self.forward_eof(now, mode, input, total_consumed);
          }
          if matches!(mode, InputFor::Body)
            && input.is_empty()
            && self.expect_100_owed
            && matches!(self.tx, TxState::Owed)
            && matches!(self.owed, OwedOutput::None)
            && self.eof.is_none()
          {
            self.owed = OwedOutput::Continue;
          }
          if matches!(self.state, State::Idle | State::Head | State::Settling)
            && self.eof_forwarded
            && self.core.transport() != Transport::Live
          {
            self.state = State::Over(OverClose::Now);
            self.phase_started = None;
            self.can_stage_from_now = false;
          }
          return Ok(Step::none(total_consumed));
        }
      }
    }
  }

  /// Notes that the peer ended its write side.
  ///
  /// Does not immediately notify `h1-proto`; EOF is forwarded only once
  /// [`handle`](Self::handle) has drained all buffered input and `h1-proto`
  /// still needs bytes. In a staged close with all output flushed, transitions
  /// immediately to [`Close::Now`].
  pub fn handle_eof(&mut self, _now: Instant, end: InputEnd) {
    match self.state {
      State::HandedOver => {}
      State::Over(_) => {
        self.note_eof(end);
        self.can_stage_from_now = false;
      }
      State::Staged => {
        self.note_eof(end);
        if !self.owes_output() && !self.output_waiting {
          self.state = State::Over(OverClose::Now);
          self.phase_started = None;
          self.can_stage_from_now = false;
        }
      }
      State::Idle | State::Head | State::Open | State::Settling => {
        self.note_eof(end);
      }
    }
  }

  /// Reports outbound transport progress: `sent` bytes were accepted and `left`
  /// still wait to go out.
  ///
  /// Starts or restarts the `write` clock while `left > 0`, stops it when
  /// `left == 0`, and starts `linger` (or finishes a staged close after peer
  /// EOF) once a staged connection's output is fully handed to the socket.
  pub fn handle_sent(&mut self, now: Instant, sent: usize, left: usize) {
    if matches!(
      self.state,
      State::HandedOver | State::Over(OverClose::Abort)
    ) {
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
      match self.state {
        State::Idle if !self.first_request => {
          self.phase_started.get_or_insert(now);
        }
        State::Staged if !self.owes_output() => {
          if self.eof.is_some() {
            self.state = State::Over(OverClose::Now);
            self.phase_started = None;
            self.can_stage_from_now = false;
          } else {
            self.phase_started.get_or_insert(now);
          }
        }
        _ => {}
      }
    }
  }

  /// Reports an unrecoverable transport read or write error.
  ///
  /// Drops any pending output and transitions the connection to [`Close::Now`].
  pub fn handle_failed(&mut self, _now: Instant) {
    if matches!(
      self.state,
      State::HandedOver | State::Over(OverClose::Abort)
    ) {
      return;
    }
    self.state = State::Over(OverClose::Now);
    self.owed = OwedOutput::None;
    self.output_waiting = false;
    self.write_started = None;
    self.phase_started = None;
    self.reader_waiting = false;
    self.expect_100_owed = false;
    self.takes_body_flag = false;
    self.response_body_left = None;
    self.finished_at_respond = false;
    self.can_stage_from_now = false;
  }

  /// Records `bytes` discarded unopened from the socket during a staged close.
  ///
  /// Once 256 KiB have been discarded, [`wants_read`](Self::wants_read) becomes
  /// `false` while the socket stays open for the remainder of `linger`.
  pub fn handle_discarded(&mut self, bytes: usize) {
    if !matches!(self.state, State::Staged) {
      return;
    }
    let delta = u32::try_from(bytes).unwrap_or(u32::MAX);
    self.discarded_bytes = self.discarded_bytes.saturating_add(delta);
  }

  /// Applies the earliest expired wait clock at `now`, returning its [`Phase`].
  ///
  /// Call repeatedly until `None`.
  pub fn handle_timeout(&mut self, now: Instant) -> Option<Phase> {
    let (phase, at) = self.active_deadline()?;
    if now < at {
      return None;
    }
    match phase {
      Phase::Write => {
        self.enter_abort();
        Some(Phase::Write)
      }
      Phase::Idle => {
        self.state = State::Over(OverClose::Now);
        self.phase_started = None;
        self.can_stage_from_now = !self.first_request;
        Some(Phase::Idle)
      }
      Phase::RequestHead => match self.state {
        State::Idle => {
          self.state = State::Over(OverClose::Now);
          self.phase_started = None;
          self.can_stage_from_now = false;
          Some(Phase::RequestHead)
        }
        State::Head => {
          self.owed = OwedOutput::HalfHeadTimeout;
          self.enter_staged(now);
          Some(Phase::RequestHead)
        }
        _ => None,
      },
      Phase::Body => match self.state {
        State::Open => {
          let _ = self.fault_broken_body(
            now,
            ErrorKind::Timeout(Phase::Body),
            StatusCode::REQUEST_TIMEOUT,
            false,
          );
          Some(Phase::Body)
        }
        State::Settling => {
          self.enter_staged(now);
          Some(Phase::Body)
        }
        _ => None,
      },
      Phase::Linger => {
        self.state = State::Over(OverClose::Now);
        self.phase_started = None;
        self.can_stage_from_now = false;
        Some(Phase::Linger)
      }
      _ => None,
    }
  }

  /// Marks that the application is waiting for request body bytes.
  ///
  /// Enables [`wants_read`](Self::wants_read) and starts the `body` clock while
  /// a request body is arriving. If a `100 Continue` is owed, the next
  /// [`handle`](Self::handle) call that finds no body byte makes
  /// [`owes_output`](Self::owes_output) return `true`.
  pub fn want_body(&mut self, now: Instant) {
    if matches!(self.state, State::Open) && matches!(self.rx, RxState::Comes) {
      self.reader_waiting = true;
      self.body_begun = true;
      self.phase_started.get_or_insert(now);
    }
  }

  /// Marks that the application is no longer waiting for request body bytes.
  ///
  /// Stops [`wants_read`](Self::wants_read) and the `body` clock without
  /// abandoning the body.
  pub fn body_paused(&mut self) {
    if matches!(self.state, State::Open) && matches!(self.rx, RxState::Comes) {
      self.reader_waiting = false;
      self.phase_started = None;
    }
  }

  /// Marks that the application dropped the request body before its end.
  ///
  /// If the connection can stay open for the remaining counted bytes,
  /// [`input_for`](Self::input_for) becomes [`InputFor::Drain`]; once the
  /// response is complete, transitions into draining or a staged close.
  pub fn abandon_body(&mut self, now: Instant) {
    if !matches!(self.state, State::Open) || !matches!(self.rx, RxState::Comes) {
      return;
    }
    self.rx = RxState::Abandoned;
    self.reader_waiting = false;
    self.phase_started = None;
    if matches!(self.owed, OwedOutput::Continue) {
      self.owed = OwedOutput::None;
    }
    self.turn(now);
  }

  /// Changes the timeout for `wait` on the current exchange only.
  ///
  /// Running clocks keep their original start instant, so changing `limit`
  /// moves the active deadline immediately. [`Wait::ResponseHead`] has no
  /// effect on a server. Reset when the next request head arrives.
  pub fn set_limit_for(&mut self, _now: Instant, wait: Wait, limit: Option<Duration>) {
    match wait {
      Wait::Body => self.body_limit = limit,
      Wait::Write => self.write_limit = limit,
      Wait::ResponseHead => {}
      _ => {}
    }
  }

  /// Changes the request body size limit for the current exchange only.
  ///
  /// Takes effect when called before the body is first read via
  /// [`handle`](Self::handle). Reset when the next request head arrives.
  pub fn set_max_body(&mut self, bytes: Option<u64>) {
    if !self.body_limit_applied {
      self.max_body = bytes;
    }
  }

  /// Encodes an interim (`1xx`, other than `101`) response head into `out`.
  ///
  /// Enforces `max_interim` per exchange (the engine's own automatic `100` does
  /// not count). For HTTP/1.0 clients nothing is written and `Ok(0)` is
  /// returned (RFC 9110 §15.2). On `Err`, nothing was written and state is
  /// unchanged.
  pub fn inform(
    &mut self,
    now: Instant,
    status: StatusCode,
    fields: FieldList<'_>,
    out: &mut [u8],
  ) -> Result<usize, OutError> {
    if !matches!(self.state, State::Open) || !matches!(self.tx, TxState::Owed) {
      return Err(OutError::Refused(h1_proto::Error::InvalidState(
        NO_RESPONSE_OWED,
      )));
    }
    if matches!(self.rx, RxState::Broken | RxState::Cut)
      || self.core.transport() == Transport::Failed
    {
      return Err(OutError::Refused(h1_proto::Error::InvalidState(
        BROKEN_BODY_TAKES_NO_INTERIM,
      )));
    }
    if status == StatusCode::SWITCHING_PROTOCOLS || !status.is_informational() {
      let headers = FieldListHeaders(fields);
      return self
        .core
        .send_interim(status.code(), &headers, out)
        .map_err(map_out_error);
    }
    if self.interim_count >= self.max_interim {
      return Err(OutError::Refused(h1_proto::Error::InvalidState(
        TOO_MANY_INTERIMS,
      )));
    }
    if self.req_version == Version::Http10 {
      return Ok(0);
    }

    let headers = FieldListHeaders(fields);
    let written = self
      .core
      .send_interim(status.code(), &headers, out)
      .map_err(map_out_error)?;

    self.interim_count = self.interim_count.saturating_add(1);
    if status == StatusCode::CONTINUE {
      self.expect_100_owed = false;
      if matches!(self.owed, OwedOutput::Continue) {
        self.owed = OwedOutput::None;
      }
    }
    if written > 0 {
      self.output_waiting = true;
      self.write_started.get_or_insert(now);
    } else if self.output_waiting {
      self.write_started.get_or_insert(now);
    }
    Ok(written)
  }

  /// Encodes the final response head into `out`, deciding persistence and body
  /// framing.
  ///
  /// Lines are written in order: `date` (unless present in `start.fields()`),
  /// framing (`content-length` or `transfer-encoding: chunked`), the filtered
  /// caller field list, then `connection: close` (unless already stated) or
  /// `connection: keep-alive` for an HTTP/1.0 client that asked for and gets
  /// persistence. Any pending automatic `100 Continue` falls away on success.
  ///
  /// After a malformed request body, encodes via `send_error_response` with no
  /// body, turning any `2xx` status into `400 Bad Request` and omitting any
  /// caller `connection` line. On `Err`, nothing was written and state is
  /// unchanged.
  pub fn respond(
    &mut self,
    now: Instant,
    start: ResponseStart<'_>,
    out: &mut [u8],
  ) -> Result<usize, OutError> {
    if !matches!(self.state, State::Open) || !matches!(self.tx, TxState::Owed) {
      return Err(OutError::Refused(h1_proto::Error::InvalidState(
        NO_RESPONSE_OWED,
      )));
    }
    if start.status.is_informational() {
      return Err(OutError::Refused(h1_proto::Error::InvalidState(
        INTERIM_NOT_FINAL,
      )));
    }

    // Malformed request body: the core is failed and allows one bare refusal.
    if self.core.transport() == Transport::Failed {
      let effective_status = if start.status.is_success() {
        StatusCode::BAD_REQUEST
      } else {
        start.status
      };
      let bodiless = self.method_head
        || effective_status == StatusCode::NO_CONTENT
        || effective_status == StatusCode::NOT_MODIFIED;
      let written =
        self.encode_error_response(effective_status, start.date, !bodiless, start.fields, out)?;

      self.close_after_answer = true;
      self.takes_body_flag = false;
      self.tx_chunked = false;
      self.response_body_left = Some(0);
      self.finished_at_respond = true;
      self.expect_100_owed = false;
      if matches!(self.owed, OwedOutput::Continue) {
        self.owed = OwedOutput::None;
      }
      self.tx = TxState::Sent;
      self.output_waiting = true;
      self.write_started.get_or_insert(now);
      self.turn(now);
      return Ok(written);
    }

    let bodiless = self.method_head
      || start.status == StatusCode::NO_CONTENT
      || start.status == StatusCode::NOT_MODIFIED;
    let is_http10 = self.req_version == Version::Http10;

    let mut len_buf = [0u8; 20];
    let (plan, framing, takes_body) = if bodiless {
      (BodyPlan::None, None, false)
    } else if is_http10 {
      match start.body {
        BodyLength::Exact(0) => (
          BodyPlan::None,
          Some(("content-length", b"0".as_slice())),
          false,
        ),
        BodyLength::Exact(len) => (
          BodyPlan::ContentLength(len),
          Some(("content-length", format_u64(len, &mut len_buf))),
          true,
        ),
        BodyLength::Unknown => (BodyPlan::CloseDelimited, None, true),
      }
    } else {
      match (start.trailers, start.body) {
        (true, _) | (_, BodyLength::Unknown) => (
          BodyPlan::Chunked,
          Some(("transfer-encoding", b"chunked".as_slice())),
          true,
        ),
        (false, BodyLength::Exact(0)) => (
          BodyPlan::None,
          Some(("content-length", b"0".as_slice())),
          false,
        ),
        (false, BodyLength::Exact(len)) => (
          BodyPlan::ContentLength(len),
          Some(("content-length", format_u64(len, &mut len_buf))),
          true,
        ),
      }
    };

    let keep_content_length = (self.method_head || start.status == StatusCode::NOT_MODIFIED)
      && start.status != StatusCode::NO_CONTENT;

    let (written, close) = if start.fields.len() <= 5 {
      self.encode_response_slice::<8>(start, plan, framing, keep_content_length, out)?
    } else if start.fields.len() <= 61 {
      self.encode_response_slice_large(start, plan, framing, keep_content_length, out)?
    } else {
      self.encode_response_fallback(start, plan, framing, keep_content_length, out)?
    };

    self.close_after_answer = close;
    self.takes_body_flag = takes_body;
    self.tx_chunked = matches!(plan, BodyPlan::Chunked);
    self.response_body_left = match plan {
      BodyPlan::ContentLength(len) => Some(len),
      BodyPlan::None => Some(0),
      BodyPlan::Chunked | BodyPlan::CloseDelimited => None,
    };
    self.finished_at_respond = !takes_body;
    self.expect_100_owed = false;
    if matches!(self.owed, OwedOutput::Continue) {
      self.owed = OwedOutput::None;
    }
    self.tx = if takes_body {
      TxState::Sending
    } else {
      TxState::Sent
    };
    self.output_waiting = true;
    self.write_started.get_or_insert(now);
    self.turn(now);
    Ok(written)
  }

  /// Whether a response body may be framed and sent after
  /// [`respond`](Self::respond).
  ///
  /// Returns `false` for `HEAD`, `204`, `304`, empty non-trailer responses,
  /// bare refusals sent through `send_error_response`, and whenever no response
  /// body is in flight.
  #[inline]
  pub const fn takes_body(&self) -> bool {
    self.takes_body_flag
  }

  /// Whether every byte of a counted outbound response body has been framed.
  ///
  /// Returns `false` for chunked or close-delimited responses, while counted
  /// bytes remain, and when no response is in flight.
  #[inline]
  pub const fn body_is_full(&self) -> bool {
    matches!(self.response_body_left, Some(0))
  }

  /// Writes framing prefix bytes for `len` response payload octets into `out`
  /// and returns the [`PayloadFraming`] describing prefix length and suffix.
  ///
  /// On `Err`, nothing was written and state is unchanged.
  pub fn frame_data(&mut self, len: u64, out: &mut [u8]) -> Result<PayloadFraming, OutError> {
    if !matches!(self.state, State::Open) || !matches!(self.tx, TxState::Sending) {
      return Err(OutError::Refused(h1_proto::Error::InvalidState(
        NO_RESPONSE_BODY,
      )));
    }
    let framing = self
      .core
      .send_body_framing(len, out)
      .map_err(map_out_error)?;
    if let Some(left) = self.response_body_left.as_mut() {
      *left = left.saturating_sub(len);
    }
    if len > 0 || framing.prefix > 0 {
      self.output_waiting = true;
    }
    Ok(framing)
  }

  /// Terminates the outbound response body (including counted bodies) and
  /// writes any chunk terminator and trailers into `out`.
  ///
  /// Trailers are emitted only for chunked responses. After a bodiless
  /// [`respond`](Self::respond) (`Exact(0)` without trailers, or when
  /// [`takes_body`](Self::takes_body) is `false`), returns `Ok(0)` without
  /// calling `h1-proto`. On `Err`, nothing was written and state is unchanged.
  pub fn finish(
    &mut self,
    now: Instant,
    trailers: FieldList<'_>,
    out: &mut [u8],
  ) -> Result<usize, OutError> {
    if self.finished_at_respond {
      self.finished_at_respond = false;
      self.response_body_left = None;
      return Ok(0);
    }
    if !matches!(self.state, State::Open) || !matches!(self.tx, TxState::Sending) {
      return Err(OutError::Refused(h1_proto::Error::InvalidState(
        NO_RESPONSE_BODY,
      )));
    }

    let written = if self.tx_chunked && !trailers.is_empty() {
      let headers = FieldListHeaders(trailers);
      self.core.finish_body(Some(&headers), out)
    } else {
      self.core.finish_body(NO_TRAILERS, out)
    }
    .map_err(map_out_error)?;

    self.tx = TxState::Sent;
    self.takes_body_flag = false;
    self.tx_chunked = false;
    self.response_body_left = None;
    if written > 0 {
      self.output_waiting = true;
      self.write_started.get_or_insert(now);
    } else if self.output_waiting {
      self.write_started.get_or_insert(now);
    }
    self.turn(now);
    Ok(written)
  }

  /// Signals that the responder or response body writer was dropped before
  /// completing the response.
  ///
  /// Before the final response head, queues an automatic refusal (`500`, or the
  /// broken request's `408`/`413`/`400`) and enters a staged close. After the
  /// final head while a body is still in flight, aborts the connection with a
  /// reset. Does nothing after a complete response.
  pub fn give_up(&mut self, now: Instant) {
    if !matches!(self.state, State::Open) || matches!(self.tx, TxState::Sent) {
      return;
    }
    match self.tx {
      TxState::Owed => {
        let status = self
          .broken_status
          .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        self.owed = if self.core.transport() == Transport::Failed {
          OwedOutput::CoreError(status)
        } else {
          OwedOutput::CoreResponse(status)
        };
        self.expect_100_owed = false;
        self.takes_body_flag = false;
        self.response_body_left = None;
        self.finished_at_respond = false;
        self.enter_staged(now);
      }
      TxState::Sending => {
        self.response_body_left = None;
        self.enter_abort();
      }
      TxState::Sent => {}
    }
  }

  /// Attempts to hand the underlying `h1-proto` connection over to a tunnel
  /// handshake (RFC 9110 §7.8).
  ///
  /// On `Ok`, the engine enters the handed-over state. On `Err`, the original
  /// connection is restored untouched so the request can still be answered
  /// normally.
  pub fn upgrade<T, E>(
    &mut self,
    step: impl FnOnce(Connection<Server, Tunnel>) -> Result<T, E>,
  ) -> Result<T, TunnelWithRefused<E>> {
    if matches!(
      self.state,
      State::Staged | State::Over(_) | State::HandedOver
    ) {
      return Err(TunnelWithRefused::Transition(TransitionRefused::NOT_OPEN));
    }
    let core = std::mem::replace(&mut self.core, Connection::new());
    match core.into_tunnel_with(step) {
      Ok(done) => {
        self.state = State::HandedOver;
        self.owed = OwedOutput::None;
        self.output_waiting = false;
        self.write_started = None;
        self.phase_started = None;
        self.reader_waiting = false;
        self.expect_100_owed = false;
        self.takes_body_flag = false;
        self.tx_chunked = false;
        self.response_body_left = None;
        self.finished_at_respond = false;
        self.can_stage_from_now = false;
        Ok(done)
      }
      Err((core, refused)) => {
        self.core = core;
        Err(refused)
      }
    }
  }

  /// Initiates a graceful server shutdown on this connection.
  ///
  /// If idle, closes immediately with [`Close::Now`]. If reading a request head
  /// or serving an exchange, lets the current request finish and closes behind
  /// its response without calling `h1-proto`'s `close()`.
  pub fn begin_shutdown(&mut self, _now: Instant) {
    self.shutdown = true;
    match self.state {
      State::Idle => {
        self.state = State::Over(OverClose::Now);
        self.phase_started = None;
        self.can_stage_from_now = !self.first_request;
      }
      State::Head
      | State::Open
      | State::Settling
      | State::Staged
      | State::Over(_)
      | State::HandedOver => {}
    }
  }

  /// Whose event [`handle`](Self::handle) yields next.
  #[inline]
  pub fn input_for(&self) -> InputFor {
    match self.state {
      State::Idle | State::Head => InputFor::Head,
      State::Settling => InputFor::Drain,
      State::Open => match self.rx {
        RxState::Comes => InputFor::Body,
        RxState::Abandoned if self.will_stay_for_abandoned() => InputFor::Drain,
        RxState::Ended | RxState::Abandoned | RxState::Broken | RxState::Cut => InputFor::Nobody,
      },
      State::Staged | State::Over(_) | State::HandedOver => InputFor::Nobody,
    }
  }

  /// Whether reading more bytes from the transport can advance the engine.
  ///
  /// Always `false` after [`handle_eof`](Self::handle_eof).
  #[inline]
  pub fn wants_read(&self) -> bool {
    if self.eof.is_some() {
      return false;
    }
    match self.state {
      State::Idle | State::Head | State::Settling => true,
      State::Open => match self.rx {
        RxState::Comes => self.reader_waiting,
        RxState::Abandoned => self.will_stay_for_abandoned(),
        RxState::Ended | RxState::Broken | RxState::Cut => false,
      },
      State::Staged => self.discarded_bytes < STAGED_DISCARD_LIMIT,
      State::Over(_) | State::HandedOver => false,
    }
  }

  /// Whether [`transmit`](Self::transmit) has an automatic message (`100
  /// Continue` or a refusal) ready to write.
  #[inline]
  pub const fn owes_output(&self) -> bool {
    !matches!(self.owed, OwedOutput::None)
  }

  /// Writes any owed automatic output (`100 Continue`, bad-head refusal,
  /// half-head `408`, or dropped-responder refusal) into `out`.
  ///
  /// Returns `Ok(0)` when nothing is owed. On [`OutError::Full`], nothing was
  /// written and the message remains owed.
  pub fn transmit(
    &mut self,
    now: Instant,
    date: &[u8; 29],
    out: &mut [u8],
  ) -> Result<usize, OutError> {
    let written = match self.owed {
      OwedOutput::None => return Ok(0),
      OwedOutput::Continue => self
        .core
        .send_interim(StatusCode::CONTINUE.code(), NO_HEADERS, out)
        .map_err(map_out_error)?,
      OwedOutput::CoreError(status) => {
        let headers: &[(&str, &[u8])] = &[("date", date.as_slice()), ("content-length", b"0")];
        self
          .core
          .send_error_response(status.code(), status.reason().as_bytes(), headers, out)
          .map_err(map_out_error)?
      }
      OwedOutput::CoreResponse(status) => {
        let headers: &[(&str, &[u8])] = &[
          ("date", date.as_slice()),
          ("content-length", b"0"),
          ("connection", b"close"),
        ];
        self
          .core
          .send_response(
            status.code(),
            status.reason().as_bytes(),
            headers,
            BodyPlan::None,
            out,
          )
          .map_err(map_out_error)?
      }
      OwedOutput::HalfHeadTimeout => write_fixed_refusal(StatusCode::REQUEST_TIMEOUT, date, out)?,
      OwedOutput::HeadLimit(status) => write_fixed_refusal(status, date, out)?,
    };

    let was_continue = matches!(self.owed, OwedOutput::Continue);
    self.owed = OwedOutput::None;
    if was_continue {
      self.expect_100_owed = false;
    }
    if written > 0 {
      self.output_waiting = true;
      self.write_started.get_or_insert(now);
    } else if self.output_waiting {
      self.write_started.get_or_insert(now);
    }
    Ok(written)
  }

  /// How many request body bytes may be read directly into caller memory.
  ///
  /// Returns `Some(n)` when receiving a body that the reader waits for, no
  /// `100 Continue` is owed, and `h1-proto` has committed to `n > 0` payload
  /// octets within the exchange's body limit.
  #[inline]
  pub fn readable_directly(&self) -> Option<u64> {
    if !matches!(self.state, State::Open)
      || !matches!(self.rx, RxState::Comes)
      || !self.reader_waiting
      || self.expect_100_owed
      || self.eof.is_some()
      || !self.core.wants_read()
    {
      return None;
    }
    let announced = self
      .core
      .body_progress()
      .and_then(|progress| progress.announced)
      .filter(|&n| n > 0)?;
    if !self.body_limit_applied
      && let Some(max) = self.max_body
      && announced > max
    {
      return None;
    }
    Some(announced)
  }

  /// How the driver should close the transport, or `None` while the connection
  /// is active or output is still waiting to reach the socket.
  #[inline]
  pub fn closing(&self) -> Option<Close> {
    match self.state {
      State::Over(OverClose::Abort) => Some(Close::Abort),
      State::Over(OverClose::Now) => (!self.output_waiting).then_some(Close::Now),
      State::Staged => (!self.owes_output() && !self.output_waiting).then_some(Close::Staged),
      State::Idle | State::Head | State::Open | State::Settling | State::HandedOver => None,
    }
  }

  /// The earliest instant at which an active wait clock will expire.
  #[inline]
  pub fn deadline(&self) -> Option<Instant> {
    self.active_deadline().map(|(_, at)| at)
  }

  /// Notes transport EOF, preserving `Truncated` if already observed.
  fn note_eof(&mut self, end: InputEnd) {
    self.eof = Some(match self.eof {
      Some(InputEnd::Truncated) => InputEnd::Truncated,
      _ => end,
    });
  }

  /// Whether the remaining bytes of an abandoned request body are counted and
  /// fit within `max_drain_bytes`.
  fn drainable_remaining_fits(&self) -> bool {
    if !self.req_body_counted || self.drain_exceeded {
      return false;
    }
    let Some(remaining) = self
      .core
      .body_progress()
      .and_then(|progress| progress.announced)
    else {
      return false;
    };
    self.drained_bytes.saturating_add(remaining) <= self.max_drain_bytes
  }

  /// Whether an abandoned body in `Open` can be drained to keep the connection.
  fn will_stay_for_abandoned(&self) -> bool {
    !self.shutdown
      && !self.close_after_answer
      && !matches!(self.rx, RxState::Broken | RxState::Cut)
      && self.core.transport() == Transport::Live
      && !self.expect_100_owed
      && self.drainable_remaining_fits()
  }

  /// Probing pass after `Item::Head`: offers empty slices until nothing comes
  /// to discover `ExpectContinue`, `ExpectOther`, and bodiless completion.
  fn commit_request_head<'b>(
    &mut self,
    view: HeadView<'b>,
    req_line: h1_proto::RequestLine<'b>,
  ) -> RequestView<'b> {
    let mut expects_continue = false;
    let mut rx_ended = false;
    let mut more = self.core.handle(&[]);
    loop {
      match more.next() {
        Ok(Some(Item::ExpectContinue { .. })) => {
          expects_continue = true;
        }
        Ok(Some(Item::ExpectOther { .. })) => {}
        Ok(Some(Item::ExchangeComplete { .. })) => {
          rx_ended = true;
          break;
        }
        Ok(Some(_)) => {}
        Ok(None) | Err(_) => break,
      }
    }

    let length = if rx_ended {
      BodyLength::Exact(0)
    } else {
      match self
        .core
        .body_progress()
        .and_then(|progress| progress.announced)
      {
        Some(n) => BodyLength::Exact(n),
        None => BodyLength::Unknown,
      }
    };
    let version = map_h1_version(req_line.version);
    let expect_owed = expects_continue && !rx_ended;

    self.state = State::Open;
    self.rx = if rx_ended {
      RxState::Ended
    } else {
      RxState::Comes
    };
    self.tx = TxState::Owed;
    self.owed = OwedOutput::None;
    self.req_version = version;
    self.broken_status = None;
    self.first_request = false;
    self.method_head = req_line.method == "HEAD";
    self.req_body_counted = matches!(length, BodyLength::Exact(_));
    self.expect_100_owed = expect_owed;
    self.reader_waiting = false;
    self.body_begun = false;
    self.body_limit_applied = false;
    self.close_after_answer = false;
    self.takes_body_flag = false;
    self.tx_chunked = false;
    self.response_body_left = None;
    self.finished_at_respond = false;
    self.drain_exceeded = false;
    self.can_stage_from_now = false;
    self.interim_count = 0;
    self.non_payload_bytes = 0;
    self.drained_bytes = 0;
    self.max_body = self.default_max_body;
    self.body_limit = self.default_body;
    self.write_limit = self.default_write;
    self.phase_started = None;

    RequestView {
      method: req_line.method,
      target: req_line.target,
      version,
      length,
      expects_continue: expect_owed,
      head: view,
    }
  }

  /// Handles `Item::ExchangeComplete` in `Body` or `Drain`.
  fn handle_body_complete(
    &mut self,
    now: Instant,
    mode: InputFor,
    total_consumed: usize,
  ) -> Step<ServerEvent<'static>> {
    self.expect_100_owed = false;
    if matches!(self.owed, OwedOutput::Continue) {
      self.owed = OwedOutput::None;
    }
    self.rx = RxState::Ended;
    self.reader_waiting = false;
    self.phase_started = None;

    if matches!(self.state, State::Settling) {
      if self.shutdown || self.core.transport() != Transport::Live {
        self.state = State::Over(OverClose::Now);
        self.can_stage_from_now = true;
      } else {
        self.state = State::Idle;
        self.first_request = false;
        self.drained_bytes = 0;
        self.phase_started = (!self.output_waiting).then_some(now);
      }
      return Step::none(total_consumed);
    }

    self.turn(now);
    if matches!(mode, InputFor::Body) {
      Step::event(total_consumed, ServerEvent::End)
    } else {
      Step::none(total_consumed)
    }
  }

  /// Handles `drained_bytes > max_drain_bytes` while draining.
  fn handle_drain_exceeded(
    &mut self,
    now: Instant,
    total_consumed: usize,
  ) -> Step<ServerEvent<'static>> {
    self.drain_exceeded = true;
    if matches!(self.state, State::Settling) {
      self.enter_staged(now);
    }
    Step::none(total_consumed)
  }

  /// Handles an error from `Items::limit_body` on the first body read.
  fn handle_limit_refusal(&mut self, now: Instant, err: &h1_proto::Error) -> Fault {
    let status = match err {
      h1_proto::Error::Refused(Refusal::ChunkFramingTooLarge { .. }) => StatusCode::BAD_REQUEST,
      _ => StatusCode::CONTENT_TOO_LARGE,
    };
    self.fault_broken_body(now, map_core_error(err, false), status, false)
  }

  /// Handles an error returned by `h1-proto` during `handle` or `forward_eof`.
  fn handle_core_err(
    &mut self,
    now: Instant,
    mode: InputFor,
    err: &h1_proto::Error,
    after_eof: bool,
    total_consumed: usize,
    unconsumed: &[u8],
  ) -> Result<Step<ServerEvent<'static>>, Fault> {
    if matches!(mode, InputFor::Head) {
      if after_eof {
        self.state = State::Over(OverClose::Now);
        self.phase_started = None;
        self.can_stage_from_now = false;
        return Err(Fault::new(ErrorKind::Closed, RetryClass::Unknown));
      }
      let kind = map_core_error(err, false);
      let status = match err {
        h1_proto::Error::Protocol(h1_proto::H1Error::HeadTooLarge(_)) => {
          head_limit_status(unconsumed, self.max_head_bytes)
        }
        _ => err
          .suggested_status()
          .and_then(|suggested| StatusCode::new(suggested.code()))
          .unwrap_or(StatusCode::BAD_REQUEST),
      };
      return Err(self.fault_bad_head(now, kind, status));
    }

    if matches!(self.state, State::Settling) {
      if after_eof {
        self.state = State::Over(OverClose::Now);
        self.phase_started = None;
        self.can_stage_from_now = false;
      } else {
        self.enter_staged(now);
      }
      return Ok(Step::none(total_consumed));
    }

    // Open (Body or early Drain).
    if after_eof {
      self.rx = RxState::Cut;
      self.reader_waiting = false;
      self.expect_100_owed = false;
      if matches!(self.owed, OwedOutput::Continue) {
        self.owed = OwedOutput::None;
      }
      self.phase_started = None;
      if matches!(self.tx, TxState::Sending) {
        self.enter_abort();
      } else {
        self.state = State::Over(OverClose::Now);
        self.can_stage_from_now = false;
      }
      return Err(Fault::new(ErrorKind::Closed, RetryClass::Unknown));
    }

    if let h1_proto::Error::Refused(refusal) = err {
      let status = match refusal {
        Refusal::ChunkFramingTooLarge { .. } => StatusCode::BAD_REQUEST,
        _ => StatusCode::CONTENT_TOO_LARGE,
      };
      return Err(self.fault_broken_body(now, ErrorKind::Refused(Limit::Body), status, false));
    }

    let kind = map_core_error(err, false);
    Err(self.fault_broken_body(now, kind, StatusCode::BAD_REQUEST, true))
  }

  /// Forwards deferred transport EOF to `h1-proto` and pumps it once more.
  fn forward_eof<'b>(
    &mut self,
    now: Instant,
    mode: InputFor,
    input: &'b [u8],
    mut total_consumed: usize,
  ) -> Result<Step<ServerEvent<'b>>, Fault> {
    self.eof_forwarded = true;
    if let Err(err) = self.core.handle_eof() {
      return self.handle_core_err(
        now,
        mode,
        &err,
        true,
        total_consumed,
        input.get(total_consumed..).unwrap_or_default(),
      );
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
      Err(err) => self.handle_core_err(
        now,
        mode,
        &err,
        true,
        total_consumed,
        input.get(total_consumed..).unwrap_or_default(),
      ),
      Ok(Some(Item::ExchangeComplete { .. })) => {
        Ok(self.handle_body_complete(now, mode, total_consumed))
      }
      Ok(_) => {
        if matches!(self.state, State::Idle | State::Head | State::Settling) {
          self.state = State::Over(OverClose::Now);
          self.phase_started = None;
          self.can_stage_from_now = false;
        }
        Ok(Step::none(total_consumed))
      }
    }
  }

  /// Enters `Staged` after a bad request head with `status` queued via
  /// `send_error_response`.
  fn fault_bad_head(&mut self, now: Instant, kind: ErrorKind, status: StatusCode) -> Fault {
    self.owed = OwedOutput::CoreError(status);
    self.enter_staged(now);
    Fault::new(kind, RetryClass::Unknown)
  }

  /// Enters `Staged` after a request head exceeds `max_head_bytes` while
  /// `h1-proto` has not latched its own `Failed` state.
  fn fault_head_limit(&mut self, now: Instant, status: StatusCode) -> Fault {
    self.owed = OwedOutput::HeadLimit(status);
    self.enter_staged(now);
    Fault::new(ErrorKind::Refused(Limit::Head), RetryClass::Unknown)
  }

  /// Marks the active request body as broken (`S10`, `S11a`, or `S12`).
  fn fault_broken_body(
    &mut self,
    now: Instant,
    kind: ErrorKind,
    status: StatusCode,
    core_failed: bool,
  ) -> Fault {
    self.rx = RxState::Broken;
    self.broken_status = Some(status);
    self.reader_waiting = false;
    self.expect_100_owed = false;
    if matches!(self.owed, OwedOutput::Continue) {
      self.owed = OwedOutput::None;
    }
    self.phase_started = None;
    if core_failed && matches!(self.tx, TxState::Sending) {
      self.enter_abort();
    } else {
      self.turn(now);
    }
    Fault::new(kind, RetryClass::Unknown)
  }

  /// Evaluates exchange completion once `tx == TxState::Sent`.
  fn turn(&mut self, now: Instant) {
    if !matches!(self.state, State::Open) || !matches!(self.tx, TxState::Sent) {
      return;
    }

    if matches!(self.rx, RxState::Comes) && self.body_begun {
      // A reader that has begun keeps its body until End or abandon_body.
      return;
    }

    let close_needed = self.close_after_answer
      || self.shutdown
      || self.drain_exceeded
      || matches!(self.rx, RxState::Broken | RxState::Cut)
      || self.core.transport() != Transport::Live;

    if close_needed {
      self.reader_waiting = false;
      self.phase_started = None;
      if matches!(self.rx, RxState::Ended) {
        self.state = State::Over(OverClose::Now);
        self.can_stage_from_now = true;
      } else {
        self.enter_staged(now);
      }
      return;
    }

    match self.rx {
      RxState::Ended => {
        self.state = State::Idle;
        self.first_request = false;
        self.reader_waiting = false;
        self.phase_started = (!self.output_waiting).then_some(now);
      }
      RxState::Comes | RxState::Abandoned => {
        self.state = State::Settling;
        self.rx = RxState::Abandoned;
        self.reader_waiting = false;
        self.phase_started = Some(now);
      }
      RxState::Broken | RxState::Cut => {
        self.enter_staged(now);
      }
    }
  }

  /// Transitions into `Staged`, starting `linger` (or completing immediately
  /// after peer EOF) if no output is owed or waiting.
  fn enter_staged(&mut self, now: Instant) {
    self.state = State::Staged;
    self.reader_waiting = false;
    self.phase_started = None;
    self.can_stage_from_now = false;
    if !self.owes_output() && !self.output_waiting {
      if self.eof.is_some() {
        self.state = State::Over(OverClose::Now);
      } else {
        self.phase_started = Some(now);
      }
    }
  }

  /// Transitions immediately into `Over(Abort)`, discarding all pending output.
  fn enter_abort(&mut self) {
    self.state = State::Over(OverClose::Abort);
    self.owed = OwedOutput::None;
    self.output_waiting = false;
    self.write_started = None;
    self.phase_started = None;
    self.reader_waiting = false;
    self.expect_100_owed = false;
    self.takes_body_flag = false;
    self.tx_chunked = false;
    self.response_body_left = None;
    self.finished_at_respond = false;
    self.can_stage_from_now = false;
  }

  /// Computes the earliest currently active `(Phase, Instant)` deadline.
  fn active_deadline(&self) -> Option<(Phase, Instant)> {
    let state_deadline = match self.state {
      State::Idle => {
        if self.first_request {
          clock::deadline_of(self.phase_started, self.request_head_limit)
            .map(|at| (Phase::RequestHead, at))
        } else {
          clock::deadline_of(self.phase_started, self.idle_limit).map(|at| (Phase::Idle, at))
        }
      }
      State::Head => clock::deadline_of(self.phase_started, self.request_head_limit)
        .map(|at| (Phase::RequestHead, at)),
      State::Open => {
        if matches!(self.rx, RxState::Comes) && self.reader_waiting {
          clock::deadline_of(self.phase_started, self.body_limit).map(|at| (Phase::Body, at))
        } else {
          None
        }
      }
      State::Settling => {
        clock::deadline_of(self.phase_started, self.body_limit).map(|at| (Phase::Body, at))
      }
      State::Staged => {
        clock::deadline_of(self.phase_started, self.linger_limit).map(|at| (Phase::Linger, at))
      }
      State::Over(_) | State::HandedOver => None,
    };

    let write_deadline = if self.output_waiting {
      clock::deadline_of(self.write_started, self.write_limit).map(|at| (Phase::Write, at))
    } else {
      None
    };

    clock::earlier(write_deadline, state_deadline)
  }

  /// Encodes a normal final response head through `h1-proto`'s zero-digest
  /// slice fast path by collecting up to `N - 3` filtered caller fields into a
  /// stack array in the same walk that inspects `date` and `connection`.
  #[inline]
  fn encode_response_slice<'a, const N: usize>(
    &mut self,
    start: ResponseStart<'a>,
    plan: BodyPlan,
    framing: Option<(&'static str, &'a [u8])>,
    keep_content_length: bool,
    out: &mut [u8],
  ) -> Result<(usize, bool), OutError> {
    let mut pairs: [(&'a str, &'a [u8]); N] = [("", &[]); N];
    let limit = N.saturating_sub(1);
    let mut end = 2usize;
    let mut caller_has_date = false;
    let mut caller_says_close = false;
    let mut caller_says_keep_alive = false;
    let mut overflow = false;

    start.fields.visit_borrowed(|name, value| {
      match name.len() {
        4 if name.eq_ignore_ascii_case("date") => caller_has_date = true,
        10 if name.eq_ignore_ascii_case("connection") => {
          if token_list_contains(value, "close") {
            caller_says_close = true;
          }
          if token_list_contains(value, "keep-alive") {
            caller_says_keep_alive = true;
          }
        }
        14 if !keep_content_length && name.eq_ignore_ascii_case("content-length") => return,
        17 if name.eq_ignore_ascii_case("transfer-encoding") => return,
        _ => {}
      }
      if end < limit
        && let Some(slot) = pairs.get_mut(end)
      {
        *slot = (name, value);
        end = end.saturating_add(1);
      } else {
        overflow = true;
      }
    });

    if overflow {
      return self.encode_response_fallback(start, plan, framing, keep_content_length, out);
    }

    let date_to_emit = if caller_has_date { None } else { start.date };
    let close = self.should_close_after_response(plan, caller_says_close);
    let connection =
      self.response_connection_header(close, caller_says_close, caller_says_keep_alive);

    let mut start_idx = 2usize;
    if let Some(framing_pair) = framing {
      start_idx = start_idx.saturating_sub(1);
      if let Some(slot) = pairs.get_mut(start_idx) {
        *slot = framing_pair;
      }
    }
    if let Some(date) = date_to_emit {
      start_idx = start_idx.saturating_sub(1);
      if let Some(slot) = pairs.get_mut(start_idx) {
        *slot = ("date", date.as_slice());
      }
    }
    if let Some(conn_pair) = connection
      && let Some(slot) = pairs.get_mut(end)
    {
      *slot = conn_pair;
      end = end.saturating_add(1);
    }

    let slice = pairs.get(start_idx..end).unwrap_or_default();
    let written = self
      .core
      .send_response(
        start.status.code(),
        start.status.reason().as_bytes(),
        slice,
        plan,
        out,
      )
      .map_err(map_out_error)?;
    Ok((written, close))
  }

  /// Outlined 64-slot stack tier for responses carrying 6 to 61 caller fields.
  #[cold]
  #[inline(never)]
  fn encode_response_slice_large<'a>(
    &mut self,
    start: ResponseStart<'a>,
    plan: BodyPlan,
    framing: Option<(&'static str, &'a [u8])>,
    keep_content_length: bool,
    out: &mut [u8],
  ) -> Result<(usize, bool), OutError> {
    self.encode_response_slice::<64>(start, plan, framing, keep_content_length, out)
  }

  /// Fallback path using [`ResponseHeaders`] when a response carries more than
  /// 61 caller fields.
  #[cold]
  #[inline(never)]
  fn encode_response_fallback<'a>(
    &mut self,
    start: ResponseStart<'a>,
    plan: BodyPlan,
    framing: Option<(&'static str, &'a [u8])>,
    keep_content_length: bool,
    out: &mut [u8],
  ) -> Result<(usize, bool), OutError> {
    let mut caller_has_date = false;
    let mut caller_says_close = false;
    let mut caller_says_keep_alive = false;
    start.fields.visit_borrowed(|name, value| {
      if name.eq_ignore_ascii_case("date") {
        caller_has_date = true;
      } else if name.eq_ignore_ascii_case("connection") {
        if token_list_contains(value, "close") {
          caller_says_close = true;
        }
        if token_list_contains(value, "keep-alive") {
          caller_says_keep_alive = true;
        }
      }
    });
    let date_to_emit = if caller_has_date { None } else { start.date };
    let close = self.should_close_after_response(plan, caller_says_close);
    let connection =
      self.response_connection_header(close, caller_says_close, caller_says_keep_alive);

    let headers = ResponseHeaders {
      date: date_to_emit,
      framing,
      fields: start.fields,
      keep_content_length,
      connection,
    };

    let written = self
      .core
      .send_response(
        start.status.code(),
        start.status.reason().as_bytes(),
        &headers,
        plan,
        out,
      )
      .map_err(map_out_error)?;
    Ok((written, close))
  }

  /// Encodes a bare refusal after a malformed request body through
  /// `send_error_response`, using a stack slice for up to 62 caller fields.
  #[cold]
  #[inline(never)]
  fn encode_error_response(
    &mut self,
    effective_status: StatusCode,
    date: Option<&[u8; 29]>,
    emit_content_length_zero: bool,
    fields: FieldList<'_>,
    out: &mut [u8],
  ) -> Result<usize, OutError> {
    let mut pairs: [(&str, &[u8]); 64] = [("", &[]); 64];
    let mut end = 2usize;
    let mut caller_has_date = false;
    let mut overflow = false;

    fields.visit_borrowed(|name, value| {
      match name.len() {
        4 if name.eq_ignore_ascii_case("date") => caller_has_date = true,
        10 if name.eq_ignore_ascii_case("connection") => return,
        14 if name.eq_ignore_ascii_case("content-length") => return,
        17 if name.eq_ignore_ascii_case("transfer-encoding") => return,
        _ => {}
      }
      if let Some(slot) = pairs.get_mut(end) {
        *slot = (name, value);
        end = end.saturating_add(1);
      } else {
        overflow = true;
      }
    });

    let date_to_emit = if caller_has_date { None } else { date };
    if overflow {
      let headers = ErrorResponseHeaders {
        date: date_to_emit,
        emit_content_length_zero,
        fields,
      };
      return self
        .core
        .send_error_response(
          effective_status.code(),
          effective_status.reason().as_bytes(),
          &headers,
          out,
        )
        .map_err(map_out_error);
    }

    let mut start_idx = 2usize;
    if emit_content_length_zero {
      start_idx = start_idx.saturating_sub(1);
      if let Some(slot) = pairs.get_mut(start_idx) {
        *slot = ("content-length", b"0".as_slice());
      }
    }
    if let Some(d) = date_to_emit {
      start_idx = start_idx.saturating_sub(1);
      if let Some(slot) = pairs.get_mut(start_idx) {
        *slot = ("date", d.as_slice());
      }
    }

    let slice = pairs.get(start_idx..end).unwrap_or_default();
    self
      .core
      .send_error_response(
        effective_status.code(),
        effective_status.reason().as_bytes(),
        slice,
        out,
      )
      .map_err(map_out_error)
  }

  #[inline]
  fn should_close_after_response(&self, plan: BodyPlan, caller_says_close: bool) -> bool {
    let unread_and_not_reading = matches!(self.rx, RxState::Abandoned)
      || (matches!(self.rx, RxState::Comes) && !self.body_begun);

    self.core.transport() != Transport::Live
      || self.shutdown
      || matches!(self.rx, RxState::Broken | RxState::Cut)
      || self.expect_100_owed
      || (unread_and_not_reading && !self.drainable_remaining_fits())
      || matches!(plan, BodyPlan::CloseDelimited)
      || caller_says_close
  }

  #[inline]
  fn response_connection_header(
    &self,
    close: bool,
    caller_says_close: bool,
    caller_says_keep_alive: bool,
  ) -> Option<(&'static str, &'static [u8])> {
    if close {
      if caller_says_close {
        None
      } else {
        Some(("connection", b"close".as_slice()))
      }
    } else if self.req_version == Version::Http10 && !caller_says_keep_alive {
      Some(("connection", b"keep-alive".as_slice()))
    } else {
      None
    }
  }
}

/// Selects `414 URI Too Long` when the first `min(max_head_bytes, MAX_HEAD_BYTES)`
/// octets of the unconsumed head, after stripping any leading empty CRLF lines
/// from that prefix, contain no newline, or `431 Request Header Fields Too Large`
/// once a newline has appeared within it.
fn head_limit_status(head_bytes: &[u8], max_head_bytes: u16) -> StatusCode {
  let limit = usize::from(max_head_bytes).min(h1_proto::MAX_HEAD_BYTES);
  let mut prefix = head_bytes.get(..limit).unwrap_or(head_bytes);
  while let Some(rest) = prefix.strip_prefix(b"\r\n") {
    prefix = rest;
  }
  if prefix.contains(&b'\n') {
    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
  } else {
    StatusCode::URI_TOO_LONG
  }
}

/// Writes a fixed bare refusal (`408`, `414`, or `431`) with `date`,
/// `content-length: 0`, and `connection: close` into `out` without allocation,
/// returning `OutError::Full(need)` without touching `out` if too short.
fn write_fixed_refusal(
  status: StatusCode,
  date: &[u8; 29],
  out: &mut [u8],
) -> Result<usize, OutError> {
  let prefix: &[u8] = match status {
    StatusCode::URI_TOO_LONG => b"HTTP/1.1 414 URI Too Long\r\ndate: ",
    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE => {
      b"HTTP/1.1 431 Request Header Fields Too Large\r\ndate: "
    }
    _ => b"HTTP/1.1 408 Request Timeout\r\ndate: ",
  };
  const SUFFIX: &[u8] = b"\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
  let need = prefix
    .len()
    .saturating_add(date.len())
    .saturating_add(SUFFIX.len());
  let Some(dst) = out.get_mut(..need) else {
    return Err(OutError::Full(need));
  };
  let Some((p_dst, rest)) = dst.split_at_mut_checked(prefix.len()) else {
    return Err(OutError::Full(need));
  };
  let Some((d_dst, s_dst)) = rest.split_at_mut_checked(date.len()) else {
    return Err(OutError::Full(need));
  };
  p_dst.copy_from_slice(prefix);
  d_dst.copy_from_slice(date);
  s_dst.copy_from_slice(SUFFIX);
  Ok(need)
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TestStateSnapshot {
  Idle {
    first_request: bool,
    idle_running: bool,
  },
  Head,
  OpenBodyComes {
    reader_waiting: bool,
  },
  OpenBodyEnded,
  OpenBodyAbandoned {
    will_stay: bool,
  },
  OpenBodyBrokenOrCut,
  Settling,
  Staged {
    discarded: u32,
    linger_running: bool,
  },
  OverNow,
  OverAbort,
  HandedOver,
}

#[cfg(test)]
impl ServerConnection {
  pub(super) fn snapshot_for_test(&self) -> (TestStateSnapshot, bool, bool, bool, bool) {
    let snap = match self.state {
      State::Idle => TestStateSnapshot::Idle {
        first_request: self.first_request,
        idle_running: self.phase_started.is_some(),
      },
      State::Head => TestStateSnapshot::Head,
      State::Open => match self.rx {
        RxState::Comes => TestStateSnapshot::OpenBodyComes {
          reader_waiting: self.reader_waiting,
        },
        RxState::Ended => TestStateSnapshot::OpenBodyEnded,
        RxState::Abandoned => TestStateSnapshot::OpenBodyAbandoned {
          will_stay: self.will_stay_for_abandoned(),
        },
        RxState::Broken | RxState::Cut => TestStateSnapshot::OpenBodyBrokenOrCut,
      },
      State::Settling => TestStateSnapshot::Settling,
      State::Staged => TestStateSnapshot::Staged {
        discarded: self.discarded_bytes,
        linger_running: self.phase_started.is_some(),
      },
      State::Over(OverClose::Now) => TestStateSnapshot::OverNow,
      State::Over(OverClose::Abort) => TestStateSnapshot::OverAbort,
      State::HandedOver => TestStateSnapshot::HandedOver,
    };
    (
      snap,
      self.eof.is_some(),
      self.output_waiting,
      self.write_started.is_some(),
      self.owes_output(),
    )
  }

  pub(super) const fn waits_for_application_for_test(&self) -> bool {
    matches!(self.state, State::Open)
      && (!matches!(self.tx, TxState::Sent) || matches!(self.rx, RxState::Comes))
  }

  pub(super) const fn is_handed_over_for_test(&self) -> bool {
    matches!(self.state, State::HandedOver)
  }
}

impl fmt::Debug for ServerConnection {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerConnection")
      .field("state", &self.state)
      .field("rx", &self.rx)
      .field("tx", &self.tx)
      .field("owed", &self.owed)
      .field("eof", &self.eof)
      .field("req_version", &self.req_version)
      .field("first_request", &self.first_request)
      .field("method_head", &self.method_head)
      .field("expect_100_owed", &self.expect_100_owed)
      .field("reader_waiting", &self.reader_waiting)
      .field("body_begun", &self.body_begun)
      .field("shutdown", &self.shutdown)
      .field("close_after_answer", &self.close_after_answer)
      .field("takes_body", &self.takes_body_flag)
      .field("output_waiting", &self.output_waiting)
      .field("interim_count", &self.interim_count)
      .field("max_interim", &self.max_interim)
      .field("non_payload_bytes", &self.non_payload_bytes)
      .field("drained_bytes", &self.drained_bytes)
      .field("discarded_bytes", &self.discarded_bytes)
      .field("has_write_clock", &self.write_started.is_some())
      .field("has_phase_clock", &self.phase_started.is_some())
      .finish_non_exhaustive()
  }
}
