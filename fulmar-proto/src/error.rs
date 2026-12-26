//! What can go wrong, where, and whether a repeat is safe.
//!
//! Nothing in here prints what a message carried: no value, no payload, no host, and not the text
//! of a source error either.

use crate::{Request, ResponseHead, memory::NoMemory};
use std::{error::Error as StdError, fmt, sync::Arc};

/// Why an exchange failed.
///
/// [`kind`](Self::kind) says what happened, and [`retry_class`](Self::retry_class) whether the
/// request may be sent again. `Display` prints these two, and [`source`](StdError::source) has the
/// error below, if there is one.
///
/// It is one word, so that a `Result` stays small. A clone has everything that the error has: one
/// dead connection can end many requests.
#[derive(Clone)]
pub struct Error(Box<Inner>);

#[derive(Clone)]
struct Inner {
  kind: ErrorKind,
  class: RetryClass,
  code: Option<u64>,
  head: Option<ResponseHead>,
  source: Option<Arc<dyn StdError + Send + Sync>>,
}

impl Error {
  /// An error of this kind. For drivers: whoever makes one vouches for the class.
  pub fn new(kind: ErrorKind, class: RetryClass) -> Self {
    Self(Box::new(Inner {
      kind,
      class,
      code: None,
      head: None,
      source: None,
    }))
  }

  /// Adds the code that the peer sent.
  #[must_use]
  pub fn with_code(mut self, code: u64) -> Self {
    self.0.code = Some(code);
    self
  }

  /// Adds the head of the answer with which a proxy refused.
  #[must_use]
  pub fn with_head(mut self, head: ResponseHead) -> Self {
    self.0.head = Some(head);
    self
  }

  /// Adds the error that is behind this one.
  #[must_use]
  pub fn with_source(self, source: impl StdError + Send + Sync + 'static) -> Self {
    self.with_shared_source(Arc::new(source))
  }

  /// Makes [`retry_class`](Self::retry_class) at least as cautious as `class`, never better:
  /// `Unprocessed` < `IdleClosed` < `Unknown`.
  ///
  /// For drivers combining failures across retries or redirects, so a later failure that never
  /// reached a server cannot hide an earlier attempt the server may have acted on.
  #[must_use]
  pub fn with_worse_class(mut self, class: RetryClass) -> Self {
    let rank = |c: RetryClass| match c {
      RetryClass::Unprocessed => 0u8,
      RetryClass::IdleClosed => 1u8,
      RetryClass::Unknown => 2u8,
    };
    if rank(class) > rank(self.0.class) {
      self.0.class = class;
    }
    self
  }

  pub(crate) fn with_shared_source(mut self, source: Arc<dyn StdError + Send + Sync>) -> Self {
    self.0.source = Some(source);
    self
  }

  /// What happened.
  pub fn kind(&self) -> ErrorKind {
    self.0.kind
  }

  /// Whether the request may be sent again.
  pub fn retry_class(&self) -> RetryClass {
    self.0.class
  }

  /// The code that the peer sent with a reset, a GOAWAY or a CONNECTION_CLOSE.
  pub fn code(&self) -> Option<u64> {
    self.0.code
  }

  /// The head of the answer that the failure came with, if there was one: the refusal of a proxy,
  /// but also an ordinary answer whose body was over the limit, or the redirect that was one too
  /// many. [`kind`](Self::kind) tells them apart.
  pub fn head(&self) -> Option<&ResponseHead> {
    self.0.head.as_ref()
  }
}

impl fmt::Display for Error {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{} ({})", self.0.kind, self.0.class.text())
  }
}

impl fmt::Debug for Error {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Error")
      .field("kind", &self.0.kind)
      .field("class", &self.0.class)
      .field("code", &self.0.code)
      .field("head", &self.0.head)
      .field("has_source", &self.0.source.is_some())
      .finish()
  }
}

impl StdError for Error {
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    lend(self.0.source.as_ref())
  }
}

/// A source, as [`StdError::source`] gives it.
fn lend(source: Option<&Arc<dyn StdError + Send + Sync>>) -> Option<&(dyn StdError + 'static)> {
  source.map(|source| &**source as &(dyn StdError + 'static))
}

/// Whether a request that failed may be sent again.
///
/// It is decided from what was sent and what was received, and never from the method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetryClass {
  /// The peer cannot have read a byte of the request, or it said that it did not act on it, with
  /// REFUSED_STREAM or a GOAWAY for example. A repeat is safe for every method.
  Unprocessed,
  /// A connection that had been idle ended before one byte of an answer came. A repeat is safe for
  /// a request that is marked idempotent.
  IdleClosed,
  /// Anything else. The peer may have acted on the request.
  Unknown,
}

impl RetryClass {
  const fn text(self) -> &'static str {
    match self {
      Self::Unprocessed => "the request was not processed",
      Self::IdleClosed => "an idle connection had ended",
      Self::Unknown => "the request may have been processed",
    }
  }
}

/// What happened to an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
  /// The caller's message cannot be sent as it is.
  InvalidMessage,
  /// The host's name has no address.
  Resolve,
  /// No connection could be made.
  Connect,
  /// The TLS handshake failed, or a record was bad.
  Tls,
  /// The proxy did not open the tunnel. [`Error::head`] is its answer.
  ProxyRefused,
  /// Too many requests wait for a connection already.
  PoolFull,
  /// A wait has reached its limit.
  Timeout(Phase),
  /// The connection ended, or the exchange was given up on this side.
  Closed,
  /// The peer broke the protocol.
  Protocol,
  /// The peer gave up on this exchange, and not on the connection.
  Reset,
  /// The peer wants another version of HTTP, or refused the offered protocol in the TLS
  /// handshake (ALPN).
  OtherVersion,
  /// A fault of this library. One connection has paid for it.
  Internal,
  /// The peer sent more than a limit allows.
  Refused(Limit),
  /// The source of the body that was being sent has failed.
  BodySource,
  /// The body could not be decoded.
  Decode,
  /// A chain of redirects was too long.
  TooManyRedirects,
  /// The client or the server is being shut down.
  ShutDown,
  /// The transport failed.
  Io,
}

impl fmt::Display for ErrorKind {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::InvalidMessage => "the message cannot be sent",
      Self::Resolve => "the host has no address",
      Self::Connect => "no connection could be made",
      Self::Tls => "TLS failed",
      Self::ProxyRefused => "the proxy refused",
      Self::PoolFull => "too many requests wait for a connection",
      Self::Timeout(phase) => return write!(f, "timed out waiting for {}", phase.text()),
      Self::Closed => "the connection is closed",
      Self::Protocol => "the peer broke the protocol",
      Self::Reset => "the peer gave up on the exchange",
      Self::OtherVersion => "the peer wants another version of HTTP",
      Self::Internal => "internal fault",
      Self::Refused(limit) => return write!(f, "over the limit for {}", limit.text()),
      Self::BodySource => "the source of the body failed",
      Self::Decode => "the body cannot be decoded",
      Self::TooManyRedirects => "too many redirects",
      Self::ShutDown => "shutting down",
      Self::Io => "the transport failed",
    })
  }
}

/// The wait that has reached its limit. [`Timeouts`](crate::Timeouts) has the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Phase {
  /// For the addresses of a host.
  Resolve,
  /// For a TCP or QUIC connection.
  Connect,
  /// For the end of the TLS handshake.
  Tls,
  /// For a proxy's answer to CONNECT.
  Proxy,
  /// For a connection of the pool, or for a free stream in one.
  PoolWait,
  /// For the head of a request, on a server.
  RequestHead,
  /// For a 100, before the body is sent without it.
  Continue,
  /// For the final head of an answer.
  ResponseHead,
  /// For the next bytes of a body.
  Body,
  /// For the peer to take what is sent.
  Write,
  /// For the next exchange on a connection.
  Idle,
  /// For the peer's end, after ours.
  Linger,
  /// For the exchanges that were under way at a shutdown.
  Drain,
  /// For the whole exchange, its body included.
  Total,
  /// For the settings of an HTTP/2 or HTTP/3 peer.
  Handshake,
  /// For the answer to a PING.
  KeepAlive,
}

impl Phase {
  const fn text(self) -> &'static str {
    match self {
      Self::Resolve => "the addresses of the host",
      Self::Connect => "a connection",
      Self::Tls => "the TLS handshake",
      Self::Proxy => "the proxy's answer",
      Self::PoolWait => "a place in the pool",
      Self::RequestHead => "the head of the request",
      Self::Continue => "the 100",
      Self::ResponseHead => "the head of the answer",
      Self::Body => "the next bytes of the body",
      Self::Write => "the peer to take what was sent",
      Self::Idle => "the next exchange",
      Self::Linger => "the peer's end",
      Self::Drain => "the last exchanges",
      Self::Total => "the end of the exchange",
      Self::Handshake => "the peer's settings",
      Self::KeepAlive => "the answer to a PING",
    }
  }
}

/// The limit that a message has passed. [`Limits`](crate::Limits) has the numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Limit {
  /// The bytes or the lines of a head.
  Head,
  /// The bytes of a body, as they were received.
  Body,
  /// The bytes of a body after decoding, or how many come from one that was received.
  Decoded,
  /// What the caller wanted to hold in memory.
  Collect,
}

impl Limit {
  const fn text(self) -> &'static str {
    match self {
      Self::Head => "the head",
      Self::Body => "the body",
      Self::Decoded => "the decoded body",
      Self::Collect => "a collected body",
    }
  }
}

/// How the input of a stream has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputEnd {
  /// The peer has closed its side. Over TLS it has said so with a closure alert.
  Clean,
  /// TLS ended without a closure alert, so something may be missing (RFC 9112 §9.8).
  Truncated,
}

/// What `send_request` says when it fails.
///
/// The request comes back if nothing of it was used, so that it can be sent again.
pub struct SendError {
  error: Error,
  request: Option<Box<Request>>,
}

impl SendError {
  /// An error, and the request if it can go back. For drivers.
  pub fn new(error: Error, request: Option<Box<Request>>) -> Self {
    Self { error, request }
  }

  /// Why the request failed.
  pub fn error(&self) -> &Error {
    &self.error
  }

  /// The error, and the request if it came back.
  pub fn into_parts(self) -> (Error, Option<Box<Request>>) {
    (self.error, self.request)
  }
}

impl From<SendError> for Error {
  fn from(error: SendError) -> Self {
    error.error
  }
}

impl fmt::Display for SendError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(&self.error, f)
  }
}

impl fmt::Debug for SendError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SendError")
      .field("error", &self.error)
      .field("has_request", &self.request.is_some())
      .finish()
  }
}

impl StdError for SendError {
  /// The source of [`error`](Self::error), whose text this error prints itself.
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    self.error.source()
  }
}

/// A field came more than once where only one line can be meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repeated;

impl fmt::Display for Repeated {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("the field came more than once")
  }
}

impl StdError for Repeated {}

/// The other half of a channel is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

impl fmt::Display for Closed {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("the other half of the channel is gone")
  }
}

impl StdError for Closed {}

/// Why a field was refused, and where. It does not say what was in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidField {
  kind: InvalidFieldKind,
  at: usize,
}

impl InvalidField {
  pub(crate) const fn new(kind: InvalidFieldKind, at: usize) -> Self {
    Self { kind, at }
  }

  /// The rule that was broken.
  pub const fn kind(&self) -> InvalidFieldKind {
    self.kind
  }

  /// The offset of the first byte that broke it: in the name for
  /// [`InvalidFieldKind::Name`], and in the value otherwise. For [`InvalidFieldKind::TooLong`] it
  /// is the first byte too many, of whichever of the two is too long. 0 if no byte is to blame.
  pub const fn at(&self) -> usize {
    self.at
  }
}

impl From<NoMemory> for InvalidField {
  fn from(_: NoMemory) -> Self {
    Self::new(InvalidFieldKind::NoMemory, 0)
  }
}

impl fmt::Display for InvalidField {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.kind.text())?;
    match self.kind {
      InvalidFieldKind::NoMemory => Ok(()),
      _ => write!(f, " at byte {}", self.at),
    }
  }
}

impl StdError for InvalidField {}

/// Which rule for a field was broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InvalidFieldKind {
  /// The name is empty, or has a byte that no token has (RFC 9110 §5.6.2).
  Name,
  /// The value has a byte that no value has: CR, LF, NUL or another control character
  /// (RFC 9110 §5.5).
  Value,
  /// The value begins or ends with a space or a tab, which are no part of a value
  /// (RFC 9110 §5.5). They would be lost on the way, and a signature over them would not match.
  Space,
  /// The name has more than 65,535 bytes, or the value 4 GiB or more.
  TooLong,
  /// The allocator has no memory for it.
  NoMemory,
}

impl InvalidFieldKind {
  const fn text(self) -> &'static str {
    match self {
      Self::Name => "not a field name",
      Self::Value => "not a field value",
      Self::Space => "a field value begins or ends with a space",
      Self::TooLong => "a field is too long",
      Self::NoMemory => "no memory for a field",
    }
  }
}

/// Why a request or a head was refused, and where. It does not say what was in it.
///
/// [`HeadBuilder`](crate::HeadBuilder) refuses the head of an answer and trailers with it too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidRequest {
  kind: InvalidRequestKind,
  at: usize,
}

impl InvalidRequest {
  pub(crate) const fn new(kind: InvalidRequestKind, at: usize) -> Self {
    Self { kind, at }
  }

  /// A field of the request or of the head was refused.
  pub(crate) const fn field(error: InvalidField) -> Self {
    let kind = match error.kind {
      InvalidFieldKind::NoMemory => InvalidRequestKind::NoMemory,
      kind => InvalidRequestKind::Field(kind),
    };
    Self::new(kind, error.at)
  }

  /// The rule that was broken.
  pub const fn kind(&self) -> InvalidRequestKind {
    self.kind
  }

  /// The offset of the first byte that broke it, in the part that [`kind`](Self::kind) names. In a
  /// URI it counts from the URI's beginning. 0 if no byte is to blame.
  pub const fn at(&self) -> usize {
    self.at
  }
}

impl From<NoMemory> for InvalidRequest {
  fn from(_: NoMemory) -> Self {
    Self::new(InvalidRequestKind::NoMemory, 0)
  }
}

impl fmt::Display for InvalidRequest {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.kind.text())?;
    match self.kind {
      InvalidRequestKind::Connect
      | InvalidRequestKind::Reserved
      | InvalidRequestKind::Incomplete
      | InvalidRequestKind::NoMemory => Ok(()),
      _ => write!(f, " at byte {}", self.at),
    }
  }
}

impl StdError for InvalidRequest {}

/// Which rule for a request or a head was broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InvalidRequestKind {
  /// The method is no token (RFC 9110 §5.6.2).
  Method,
  /// CONNECT opens a tunnel, which is no exchange.
  Connect,
  /// The URI is none by RFC 3986, or it has a fragment, which nobody would send.
  Uri,
  /// The scheme is neither `http` nor `https`.
  Scheme,
  /// The URI has no host, a host that no client can look up, user information, or a port that is 0
  /// or too large.
  Authority,
  /// The path does not begin with a slash, or the method has no use for it.
  Path,
  /// The field has a call of its own: `content-length` and `transfer-encoding` are what the body
  /// says, `expect` is [`with_expect_continue`](Request::with_expect_continue), and `upgrade` is
  /// [`with_upgrade`](Request::with_upgrade).
  Reserved,
  /// A field was refused. It is never [`InvalidFieldKind::NoMemory`]: that is
  /// [`NoMemory`](Self::NoMemory) here, whatever the memory was for.
  Field(InvalidFieldKind),
  /// A part is missing that the head cannot do without, or a status is no number of three digits.
  Incomplete,
  /// The allocator has no memory for a part of the head.
  NoMemory,
}

impl InvalidRequestKind {
  const fn text(self) -> &'static str {
    match self {
      Self::Method => "not a method",
      Self::Connect => "CONNECT is no exchange",
      Self::Uri => "not a URI for a request",
      Self::Scheme => "the scheme is neither http nor https",
      Self::Authority => "not a host for a request",
      Self::Path => "not a path for this method",
      Self::Reserved => "the field has a call of its own",
      Self::Field(kind) => kind.text(),
      Self::Incomplete => "a part of the head is missing",
      Self::NoMemory => "no memory for a part of the head",
    }
  }
}

/// An option has a value that cannot be used, or that contradicts another one.
#[derive(Clone)]
pub struct OptionsError {
  option: &'static str,
  source: Option<Arc<dyn StdError + Send + Sync>>,
}

impl OptionsError {
  /// The option with this name is wrong. For drivers.
  pub const fn new(option: &'static str) -> Self {
    Self {
      option,
      source: None,
    }
  }

  /// Adds the error that is behind this one.
  #[must_use]
  pub fn with_source(mut self, source: impl StdError + Send + Sync + 'static) -> Self {
    self.source = Some(Arc::new(source));
    self
  }

  /// The name of the option.
  pub const fn option(&self) -> &'static str {
    self.option
  }
}

impl fmt::Display for OptionsError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "the option `{}` cannot be used as it is set",
      self.option
    )
  }
}

impl fmt::Debug for OptionsError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("OptionsError")
      .field("option", &self.option)
      .field("has_source", &self.source.is_some())
      .finish()
  }
}

impl StdError for OptionsError {
  fn source(&self) -> Option<&(dyn StdError + 'static)> {
    lend(self.source.as_ref())
  }
}

#[cfg(test)]
mod tests;
