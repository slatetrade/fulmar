//! What the caller of a failed request may believe.
//!
//! RFC 9114 §5.4: "If a connection terminates without a GOAWAY frame, clients MUST assume that any
//! request that was sent, whether in whole or in part, might have been processed."

use super::facts::{End, Facts};
use fulmar_proto::{ErrorKind, RetryClass};

/// `H3_NO_ERROR` (RFC 9114 §8.1).
const NO_ERROR: u64 = 0x0100;
/// `H3_REQUEST_REJECTED`.
const REQUEST_REJECTED: u64 = 0x010b;
/// `H3_VERSION_FALLBACK`.
const VERSION_FALLBACK: u64 = 0x0110;

/// What a failed request is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Verdict {
  pub(crate) kind: ErrorKind,
  pub(crate) class: RetryClass,
  /// The peer's own word. A GOAWAY of HTTP/3 carries no code and gets `H3_NO_ERROR`: whoever sends
  /// a request again asks for a code, to tell what the peer has said from what was merely lost.
  pub(crate) code: Option<u64>,
}

/// The only place that says whether a request may be sent again.
pub(crate) const fn judge(facts: &Facts) -> Verdict {
  let (kind, code) = name(facts.end);
  Verdict {
    kind,
    class: class(facts),
    code,
  }
}

/// What a failure is called.
const fn name(end: End) -> (ErrorKind, Option<u64>) {
  match end {
    End::HeadRefused => (ErrorKind::InvalidMessage, None),
    End::Clock(phase) => (ErrorKind::Timeout(phase), None),
    End::ShutDown => (ErrorKind::ShutDown, None),
    End::OwnReset => (ErrorKind::Closed, None),
    End::BodyWrong => (ErrorKind::BodySource, None),
    End::GoAway => (ErrorKind::Closed, Some(NO_ERROR)),
    End::StreamReset(VERSION_FALLBACK) | End::PeerClosed(VERSION_FALLBACK) => {
      (ErrorKind::OtherVersion, Some(VERSION_FALLBACK))
    }
    End::StreamReset(code) => (ErrorKind::Reset, Some(code)),
    End::PeerClosed(code) => (ErrorKind::Closed, Some(code)),
    // For a request a silent end is a connection that is gone, and not a wait that was too long:
    // nobody repeats a timeout.
    End::IdleTimeout | End::StatelessReset | End::Transport => (ErrorKind::Closed, None),
    End::AnswerRefused(kind) | End::Attempt(kind) | End::OwnClose(kind) => (kind, None),
  }
}

/// What the failure proves.
const fn class(facts: &Facts) -> RetryClass {
  // Nothing of it has left, and what was queued is thrown away. So nothing of it ever will.
  if !facts.to_quic {
    return RetryClass::Unprocessed;
  }
  match facts.end {
    // The peer says that it has done nothing with this request. One that has begun to answer has
    // read it, whatever it says afterwards. `H3_VERSION_FALLBACK` is not among these words: it says
    // that the operation cannot be served over HTTP/3, and not that nothing was done.
    End::GoAway | End::StreamReset(REQUEST_REJECTED) if !facts.answered => RetryClass::Unprocessed,
    // The connection had been idle, and the peer has given no sign of life since. So it had
    // probably forgotten the connection. That is no proof.
    End::IdleTimeout | End::StatelessReset if facts.was_idle && !facts.heard && !facts.answered => {
      RetryClass::IdleClosed
    }
    // QUIC may still send what it has, also when we have ended the request ourselves. Every variant
    // is named, so that a new one does not compile until somebody has decided about it.
    End::HeadRefused
    | End::Clock(_)
    | End::ShutDown
    | End::OwnReset
    | End::BodyWrong
    | End::AnswerRefused(_)
    | End::GoAway
    | End::StreamReset(_)
    | End::Attempt(_)
    | End::PeerClosed(_)
    | End::IdleTimeout
    | End::StatelessReset
    | End::Transport
    | End::OwnClose(_) => RetryClass::Unknown,
  }
}

#[cfg(test)]
mod tests;
