//! The facts of a failure. This file has them, and `class` judges.

use fulmar_proto::{ErrorKind, Phase};

/// What is known about a request when it fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Facts {
  pub(crate) end: End,
  /// QUIC has taken an octet of the request.
  pub(crate) to_quic: bool,
  /// A header section of an answer has come. An interim one counts, and so does one that we have
  /// refused.
  #[allow(dead_code)] // for the class of a failure
  pub(crate) answered: bool,
  /// When QUIC took its first octet, no other request was open, and nothing had been heard for one
  /// second.
  #[allow(dead_code)] // for the class of a failure
  pub(crate) was_idle: bool,
  /// After that octet anything has come from the peer, an acknowledgement too.
  #[allow(dead_code)] // for the class of a failure
  pub(crate) heard: bool,
}

/// What ended the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
  /// The core cannot send this head.
  HeadRefused,
  /// A clock of ours.
  Clock(Phase),
  /// `shutdown`, for a request that waited.
  ShutDown,
  /// `reset` or `release`.
  OwnReset,
  /// Our body is not as long as its head has said.
  BodyWrong,
  /// The answer is too large, malformed or cut, or has too many interim heads.
  AnswerRefused(ErrorKind),
  /// The peer's GOAWAY leaves this request out.
  GoAway,
  /// The peer has reset the stream, with this code.
  StreamReset(u64),
  /// The connection ended before it was ready.
  Attempt(ErrorKind),
  /// The peer has closed the connection, with this code of the application.
  PeerClosed(u64),
  /// Nothing was heard for as long as QUIC waits.
  IdleTimeout,
  /// The peer does not know the connection any more.
  StatelessReset,
  /// The connection was lost in any other way.
  Transport,
  /// We have ended the connection: an error of the peer, `abort`, or a fault of ours.
  OwnClose(ErrorKind),
}
