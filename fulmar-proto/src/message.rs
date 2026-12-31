//! Requests and responses.

use crate::{
  Body, ConnectInfo, Fields, Method, RequestHead, ResponseHead, StatusCode,
  error::{InvalidField, InvalidFieldKind, InvalidRequest, InvalidRequestKind},
  fields::check_value,
  pool::Lane,
};
use http_semantics::{grammar, priority::Priority};
use std::{fmt, sync::Arc, time::Duration};

/// The fields of a request that have a call of their own.
const RESERVED: [&str; 4] = ["content-length", "transfer-encoding", "expect", "upgrade"];

/// A request: a head, a body, and what its caller wants of the client that sends it.
///
/// `Debug` prints what the parts print of themselves: no value, no target and no body.
pub struct Request<B = Body> {
  head: RequestHead,
  body: B,
  options: RequestOptions,
}

impl Request {
  /// A request without fields and without a body.
  ///
  /// The path and the query go out byte for byte as they stand in `uri`. Only an empty path
  /// becomes `/`. The request is marked for a repeat if RFC 9110 §9.2.1 calls its method safe:
  /// [`with_idempotent`](Self::with_idempotent) marks any other.
  ///
  /// # Errors
  ///
  /// [`InvalidRequest`] for a `uri` that is none, that is neither `http` nor `https`, or that has
  /// no host. Also for one with user information or a fragment, because neither would be sent, and
  /// a silent loss is worse. And for CONNECT, whatever the URI: a tunnel is no exchange.
  pub fn new(method: Method, uri: &str) -> Result<Self, InvalidRequest> {
    let options = RequestOptions {
      is_idempotent: method.is_safe(),
      ..RequestOptions::default()
    };
    Ok(Self {
      head: RequestHead::new(method, uri)?,
      body: Body::empty(),
      options,
    })
  }

  /// [`new`](Self::new) with GET.
  ///
  /// # Errors
  ///
  /// As [`new`](Self::new).
  pub fn get(uri: &str) -> Result<Self, InvalidRequest> {
    Self::new(Method::GET, uri)
  }

  /// [`new`](Self::new) with POST.
  ///
  /// # Errors
  ///
  /// As [`new`](Self::new).
  pub fn post(uri: &str) -> Result<Self, InvalidRequest> {
    Self::new(Method::POST, uri)
  }

  /// [`new`](Self::new) with PUT.
  ///
  /// # Errors
  ///
  /// As [`new`](Self::new).
  pub fn put(uri: &str) -> Result<Self, InvalidRequest> {
    Self::new(Method::PUT, uri)
  }

  /// [`new`](Self::new) with PATCH.
  ///
  /// # Errors
  ///
  /// As [`new`](Self::new).
  pub fn patch(uri: &str) -> Result<Self, InvalidRequest> {
    Self::new(Method::PATCH, uri)
  }

  /// [`new`](Self::new) with DELETE.
  ///
  /// # Errors
  ///
  /// As [`new`](Self::new).
  pub fn delete(uri: &str) -> Result<Self, InvalidRequest> {
    Self::new(Method::DELETE, uri)
  }

  /// Adds a field behind the others, as [`Fields::append`] does.
  ///
  /// # Errors
  ///
  /// [`InvalidRequestKind::Field`] for what is no field, and [`InvalidRequestKind::Reserved`] for
  /// the four that have a call of their own. `content-length` and `transfer-encoding` follow from
  /// the body, `expect` is [`with_expect_continue`](Self::with_expect_continue), and `upgrade` is
  /// [`with_upgrade`](Self::with_upgrade).
  pub fn with_field(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self, InvalidRequest> {
    if RESERVED
      .iter()
      .any(|known| known.eq_ignore_ascii_case(name))
    {
      return Err(InvalidRequest::new(InvalidRequestKind::Reserved, 0));
    }
    let added = self.head.fields_mut().append(name, value);
    added.map_err(InvalidRequest::field)?;
    Ok(self)
  }

  /// Gives it a body, in the place of the one that it had.
  #[must_use]
  pub fn with_body(mut self, body: impl Into<Body>) -> Self {
    self.body = body.into();
    self
  }

  /// Says whether the request may arrive twice without harm. Such a request is sent once more when
  /// a connection that had been idle ended before any answer came, although the server may have
  /// seen it.
  #[must_use]
  pub fn with_idempotent(mut self, yes: bool) -> Self {
    self.options.is_idempotent = yes;
    self
  }

  /// Says whether the client may send the request again by itself. It may, unless this is `false`:
  /// then every failure is reported, also one after which a repeat would be safe. That is for
  /// orders, whose sender decides alone.
  #[must_use]
  pub fn with_retry(mut self, yes: bool) -> Self {
    self.options.retries = yes;
    self
  }

  /// Limits the whole exchange: waiting for a connection, dialling, a repeat, and the body of the
  /// answer.
  #[must_use]
  pub fn with_total_timeout(mut self, limit: Duration) -> Self {
    self.options.total_timeout = Some(limit);
    self
  }

  /// Which requests go first when they have to wait for a connection.
  #[must_use]
  pub fn with_lane(mut self, lane: Lane) -> Self {
    self.options.lane = lane;
    self
  }

  /// Asks the server whether it wants the body before the body is sent (RFC 9110 §10.1.1). It has
  /// no effect without a body or on `CONNECT` requests.
  #[must_use]
  pub fn with_expect_continue(mut self, yes: bool) -> Self {
    self.options.expects_continue = yes;
    self
  }

  /// Names the protocol that this request wants to go over to, and
  /// [`RequestHead::protocol`] says it. HTTP/1.1 asks for it with an `upgrade`, and HTTP/2 and
  /// HTTP/3 with an extended CONNECT.
  ///
  /// The answer to such a request is a stream and no exchange, so no driver's `send_request` takes
  /// one.
  ///
  /// # Errors
  ///
  /// [`InvalidRequestKind::Field`] if `protocol` is no list of protocols (RFC 9110 §7.8).
  pub fn with_upgrade(mut self, protocol: &str) -> Result<Self, InvalidRequest> {
    check_value(protocol.as_bytes()).map_err(InvalidRequest::field)?;
    if !grammar::is_protocol_list(protocol.as_bytes()) {
      let error = InvalidField::new(InvalidFieldKind::Value, 0);
      return Err(InvalidRequest::field(error));
    }
    self.head.set_protocol(protocol)?;
    Ok(self)
  }

  /// The same request once more, for whoever may have to send it again. `None` if its body cannot
  /// be had twice.
  pub fn try_clone(&self) -> Option<Self> {
    Some(Self {
      head: self.head.clone(),
      body: self.body.try_clone()?,
      options: self.options.clone(),
    })
  }

  /// Changes one of the client's timeouts for this exchange only. `None`: no limit.
  #[must_use]
  pub fn with_limit_for(mut self, wait: Wait, limit: Option<Duration>) -> Self {
    let options = &mut self.options;
    let of_this_wait = match wait {
      Wait::ResponseHead => &mut options.response_head,
      Wait::Body => &mut options.body,
      Wait::Write => &mut options.write,
    };
    *of_this_wait = Some(limit);
    self
  }

  /// Changes [`Limits::max_body_bytes`](crate::Limits::max_body_bytes) for the answer to this
  /// request only. `None`: no limit.
  #[must_use]
  pub fn with_max_body(mut self, bytes: Option<u64>) -> Self {
    self.options.max_body = Some(bytes);
    self
  }

  /// Lets the request go out in the early data of a TLS handshake, which an attacker can replay.
  /// Off by default.
  ///
  /// `with_early_data(true)` says: **this request may reach the server more than once.** Only such a
  /// request goes early, only if its method is safe and it has no body, and only once. If its first
  /// copy brings no answer it is sent a second time, over a handshake that has ended, and never a
  /// third time. [`with_retry(false)`](Self::with_retry) turns that off, and so does a request that
  /// is marked as [not idempotent](Self::with_idempotent).
  ///
  /// It has an effect over HTTP/3 only, and only if the client's options allow early data. Any other
  /// request waits for the handshake, and that is never an error.
  ///
  /// The second copy is the work of `fulmar-http`. Over a connection of `fulmar-h3` alone nobody
  /// sends it, and a 425 (Too Early) is yours to repeat.
  ///
  /// An answer to the first copy says nothing about TLS in its [`info`](Response::info).
  #[must_use]
  pub fn with_early_data(mut self, yes: bool) -> Self {
    self.options.early_data = yes;
    self
  }

  /// Says how urgent the answer is (RFC 9218). HTTP/2 and HTTP/3 send it, and HTTP/1.1 does not.
  #[must_use]
  pub fn with_priority(mut self, priority: Priority) -> Self {
    self.options.priority = Some(priority);
    self
  }
}

impl<B> Request<B> {
  /// The head.
  pub const fn head(&self) -> &RequestHead {
    &self.head
  }

  /// The head, to change it.
  pub const fn head_mut(&mut self) -> &mut RequestHead {
    &mut self.head
  }

  /// The body.
  pub const fn body(&self) -> &B {
    &self.body
  }

  /// The body, to read or to change it.
  pub const fn body_mut(&mut self) -> &mut B {
    &mut self.body
  }

  /// The body alone.
  pub fn into_body(self) -> B {
    self.body
  }

  /// What the `with_` calls have set, for drivers.
  pub const fn options(&self) -> &RequestOptions {
    &self.options
  }

  /// What the `with_` calls have set, to change it. For drivers.
  pub const fn options_mut(&mut self) -> &mut RequestOptions {
    &mut self.options
  }

  /// The same request with another body, made of this one.
  pub fn map_body<C>(self, f: impl FnOnce(B) -> C) -> Request<C> {
    Request {
      head: self.head,
      body: f(self.body),
      options: self.options,
    }
  }

  /// The three parts.
  pub fn into_parts(self) -> (RequestHead, B, RequestOptions) {
    (self.head, self.body, self.options)
  }

  /// A request made of the three parts.
  pub const fn from_parts(head: RequestHead, body: B, options: RequestOptions) -> Self {
    Self {
      head,
      body,
      options,
    }
  }
}

impl<B> fmt::Debug for Request<B> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Request")
      .field("head", &self.head)
      .field("options", &self.options)
      .finish_non_exhaustive()
  }
}

/// What the `with_` calls of a [`Request`] have set.
///
/// Nothing of it is sent as it stands. It is for the client that sends the request.
#[derive(Clone, Debug)]
pub struct RequestOptions {
  is_idempotent: bool,
  retries: bool,
  expects_continue: bool,
  early_data: bool,
  after_refusal: bool,
  lane: Lane,
  priority: Option<Priority>,
  total_timeout: Option<Duration>,
  response_head: Option<Option<Duration>>,
  body: Option<Option<Duration>>,
  write: Option<Option<Duration>>,
  max_body: Option<Option<u64>>,
}

impl Default for RequestOptions {
  /// What a request has for which no call was made: not marked as idempotent, and free to be sent
  /// again where that is safe.
  fn default() -> Self {
    Self {
      is_idempotent: false,
      retries: true,
      expects_continue: false,
      early_data: false,
      after_refusal: false,
      lane: Lane::Normal,
      priority: None,
      total_timeout: None,
      response_head: None,
      body: None,
      write: None,
      max_body: None,
    }
  }
}

impl RequestOptions {
  /// Whether somebody has said that the request may arrive twice without harm.
  ///
  /// It is a mark, and not what the method promises: it is `false` for a PUT that nobody has marked,
  /// although RFC 9110 §9.2.2 counts that method among the idempotent ones.
  pub const fn is_idempotent(&self) -> bool {
    self.is_idempotent
  }

  /// Whether the client may send it again by itself.
  pub const fn retries(&self) -> bool {
    self.retries
  }

  /// The limit for the whole exchange. `None`: the client's own.
  pub const fn total_timeout(&self) -> Option<Duration> {
    self.total_timeout
  }

  /// Which requests go first in the pool.
  pub const fn lane(&self) -> Lane {
    self.lane
  }

  /// Whether the server is asked before the body is sent.
  pub const fn expects_continue(&self) -> bool {
    self.expects_continue
  }

  /// The limit for this wait. `None`: the client's own. `Some(None)`: no limit.
  pub const fn limit_for(&self, wait: Wait) -> Option<Option<Duration>> {
    match wait {
      Wait::ResponseHead => self.response_head,
      Wait::Body => self.body,
      Wait::Write => self.write,
    }
  }

  /// The limit for the body of the answer. `None`: the client's own. `Some(None)`: no limit.
  pub const fn max_body(&self) -> Option<Option<u64>> {
    self.max_body
  }

  /// Whether the request may go out in early data.
  pub const fn early_data(&self) -> bool {
    self.early_data
  }

  /// How urgent the answer is. `None`: nobody has said.
  pub const fn priority(&self) -> Option<Priority> {
    self.priority
  }

  /// Whether the request is sent once more because the peer had refused its stream. HTTP/2 and
  /// HTTP/3 hold such a request back until another stream of the connection has ended: the peer
  /// would refuse it again otherwise, for the same reason.
  pub const fn after_refusal(&self) -> bool {
    self.after_refusal
  }

  /// Sets [`after_refusal`](Self::after_refusal). For drivers: it is no choice of the caller.
  pub const fn set_after_refusal(&mut self, yes: bool) {
    self.after_refusal = yes;
  }
}

/// The waits that one exchange may change, with
/// [`Request::with_limit_for`]. [`Timeouts`](crate::Timeouts) has them for all others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Wait {
  /// For the final head of the answer.
  ResponseHead,
  /// For the next bytes of the body.
  Body,
  /// For the peer to take what is sent.
  Write,
}

/// An answer: a head, a body, and the connection that it came over.
///
/// `Debug` prints what the parts print of themselves: no value and no body. Of
/// [`redirected_to`](Self::redirected_to) it prints only whether there is one.
pub struct Response<B = Body> {
  head: ResponseHead,
  body: B,
  info: Option<Arc<ConnectInfo>>,
  redirected_to: Option<Box<str>>,
}

impl Response {
  /// An answer with this status, without fields and without a body.
  pub const fn new(status: StatusCode) -> Self {
    Self {
      head: ResponseHead::new(status),
      body: Body::empty(),
      info: None,
      redirected_to: None,
    }
  }

  /// Adds a field behind the others, as [`Fields::append`] does.
  ///
  /// It takes `content-length` and `transfer-encoding`, so that the fields of another answer can be
  /// passed on. The driver leaves them out where the body says how long it is.
  ///
  /// # Errors
  ///
  /// [`InvalidField`] for what is no field.
  pub fn with_field(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self, InvalidField> {
    self.head.fields_mut().append(name, value)?;
    Ok(self)
  }

  /// Gives it a body, in the place of the one that it had.
  #[must_use]
  pub fn with_body(mut self, body: impl Into<Body>) -> Self {
    self.body = body.into();
    self
  }
}

impl<B> Response<B> {
  /// The head.
  pub const fn head(&self) -> &ResponseHead {
    &self.head
  }

  /// The head, to change it.
  pub const fn head_mut(&mut self) -> &mut ResponseHead {
    &mut self.head
  }

  /// The status.
  pub const fn status(&self) -> StatusCode {
    self.head.status()
  }

  /// The fields.
  pub const fn fields(&self) -> &Fields {
    self.head.fields()
  }

  /// The body.
  pub const fn body(&self) -> &B {
    &self.body
  }

  /// The body, to read or to change it.
  pub const fn body_mut(&mut self) -> &mut B {
    &mut self.body
  }

  /// The body alone.
  pub fn into_body(self) -> B {
    self.body
  }

  /// The connection that the answer came over. `None` for one that was made here.
  pub const fn info(&self) -> Option<&Arc<ConnectInfo>> {
    self.info.as_ref()
  }

  /// Sets [`info`](Self::info). For drivers.
  #[must_use]
  pub fn with_info(mut self, info: Arc<ConnectInfo>) -> Self {
    self.info = Some(info);
    self
  }

  /// The URI that has answered, if redirects were followed to it. `None` if the request's own has.
  /// [`into_parts`](Self::into_parts) loses it.
  pub fn redirected_to(&self) -> Option<&str> {
    self.redirected_to.as_deref()
  }

  /// Sets [`redirected_to`](Self::redirected_to). For drivers.
  #[must_use]
  pub fn with_redirected_to(mut self, uri: String) -> Self {
    self.redirected_to = Some(uri.into_boxed_str());
    self
  }

  /// The same answer with another body, made of this one.
  pub fn map_body<C>(self, f: impl FnOnce(B) -> C) -> Response<C> {
    Response {
      head: self.head,
      body: f(self.body),
      info: self.info,
      redirected_to: self.redirected_to,
    }
  }

  /// The three parts. [`redirected_to`](Self::redirected_to) is none of them.
  pub fn into_parts(self) -> (ResponseHead, B, Option<Arc<ConnectInfo>>) {
    (self.head, self.body, self.info)
  }

  /// An answer made of the three parts.
  pub const fn from_parts(head: ResponseHead, body: B, info: Option<Arc<ConnectInfo>>) -> Self {
    Self {
      head,
      body,
      info,
      redirected_to: None,
    }
  }
}

impl<B> fmt::Debug for Response<B> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Response")
      .field("head", &self.head)
      .field("info", &self.info)
      .field("has_redirected_to", &self.redirected_to.is_some())
      .finish_non_exhaustive()
  }
}

#[cfg(test)]
mod tests;
