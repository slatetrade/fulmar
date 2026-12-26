//! Driver error types. Proto-layer errors are wrapped as typed variants so
//! callers can dispatch on the cause.

use websocket_proto::{
  connection::{EncodeError, HandleError},
  frame::CloseCode,
  h1_proto::OwnedHead,
  handshake::h1::{ClientHandshakeError, ServerHandshakeError},
  message::AssembleError,
};

/// Errors establishing a client connection.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectError {
  /// The URL was not `ws://` or `wss://` (or was `wss://` with no TLS
  /// feature — `tls`, `tls-ring` or `tls-aws-lc-rs` — compiled in).
  #[error("unsupported url scheme (expected ws:// or wss://)")]
  UnsupportedScheme,

  /// The URL failed RFC 3986 or WebSocket endpoint validation.
  #[error("invalid url: {0}")]
  InvalidUrl(#[source] uri_proto::EndpointError),

  /// Transport-level failure during the opening handshake (read, write, or
  /// flush on the stream). Failures while resolving, connecting, or running
  /// TLS in [`connect`](crate::connect) arrive as [`ConnectError::Dial`].
  #[error("io: {0}")]
  Io(#[from] std::io::Error),

  /// The opening handshake failed (request build or response validation).
  #[error("handshake: {0}")]
  Handshake(#[from] ClientHandshakeError),

  /// The server answered with a non-101 status.
  ///
  /// `head` carries the refusing response's header fields (such as
  /// `Retry-After`, `Location`, or `WWW-Authenticate`; the HTTP status code is
  /// `status`, since [`HeadView`](crate::HeadView) exposes no response status
  /// line). Any response content (body) after the head is not read before the
  /// transport is dropped; callers that need the refusal body should drive the
  /// Sans-I/O [`ClientHandshake`](crate::proto::handshake::h1::ClientHandshake)
  /// directly.
  #[error("server rejected the upgrade with status {status}")]
  #[non_exhaustive]
  Rejected {
    /// The HTTP status the server answered with.
    status: u16,
    /// The refusing response head.
    head: Box<OwnedHead>,
  },

  /// The server sent more interim (1xx) responses than this driver reads before
  /// the final one.
  ///
  /// RFC 9110 §15.2 puts no limit on how many may precede the answer, so the
  /// limit is this driver's: without one, a peer that streams 1xx heads keeps
  /// the connect attempt running forever with nothing to report.
  #[error("server sent more than {limit} interim responses before answering")]
  TooManyInterimResponses {
    /// How many interim responses were read before the attempt was abandoned.
    limit: usize,
  },

  /// The host was not reached, or TLS failed.
  ///
  /// [`Error::kind`](fulmar_proto::Error::kind) says which step failed
  /// (name lookup, TCP connect, TLS, or a step timeout), and
  /// [`std::error::Error::source`] says why.
  #[error("dial: {0}")]
  Dial(#[source] fulmar_proto::Error),

  /// The dial options supplied through [`ClientOptions::with_dial`](crate::ClientOptions::with_dial)
  /// contradict each other or carry an unusable value.
  #[error("invalid dial options: {0}")]
  InvalidOptions(#[source] fulmar_net::OptionsError),
}

/// Errors accepting a server connection.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AcceptError {
  /// Transport-level failure.
  #[error("io: {0}")]
  Io(#[from] std::io::Error),

  /// The request was not a valid WebSocket upgrade.
  #[error("handshake: {0}")]
  Handshake(#[from] ServerHandshakeError),
}

/// Errors on an established connection.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
  /// Transport-level failure.
  #[error("io: {0}")]
  Io(#[from] std::io::Error),

  /// Encoding an outbound frame failed.
  #[error("encode: {0}")]
  Encode(#[from] EncodeError),

  /// Feeding inbound bytes failed (use after the terminal state).
  #[error("handle: {0}")]
  Handle(#[from] HandleError),

  /// Assembling an inbound message failed (oversize, sequencing).
  #[error("assemble: {0}")]
  Assemble(#[from] AssembleError),

  /// The protocol layer failed the connection (a peer protocol violation). Carries
  /// the close code it raised (e.g. `ProtocolError`, `InvalidPayload`, `MessageTooBig`)
  /// so the cause is distinguishable from a transport reset.
  #[error("protocol failure: {0:?}")]
  Protocol(CloseCode),

  /// The connection is closed; no further sends are possible.
  #[error("connection closed")]
  Closed,

  /// The read half was dropped, so queued writes can no longer be pumped.
  #[error("read half dropped; writes can no longer make progress")]
  ReadHalfGone,
}
