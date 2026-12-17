mod error_object;
mod judge;
mod refusal;
mod walk;

use core::fmt;
use std::vec::Vec;

pub use error_object::ErrorObject;
pub use refusal::{Member, Refusal};

use crate::{Id, Limits, RawJson, RawStr};

/// A classified inbound JSON-RPC 2.0 frame: either one message or a batch.
#[derive(Clone)]
#[non_exhaustive]
pub enum Inbound<'a> {
  /// A single top-level JSON-RPC object.
  Single(Message<'a>),
  /// A non-empty top-level JSON-RPC batch array.
  Batch(Vec<Message<'a>>),
}

impl fmt::Debug for Inbound<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Single(message) => f.debug_tuple("Single").field(message).finish(),
      Self::Batch(messages) => f
        .debug_struct("Batch")
        .field("len", &messages.len())
        .finish(),
    }
  }
}

/// One element of an [`Inbound`] JSON-RPC 2.0 frame.
#[derive(Clone)]
#[non_exhaustive]
pub enum Message<'a> {
  /// A response to an earlier request (`result` or `error` outcome).
  Response {
    /// The echoed request id.
    id: Id<'a>,
    /// Either the raw `result` span or the validated `error` object.
    outcome: Outcome<'a>,
  },
  /// A notification (`method`, no `id`, optional structured `params`).
  Notification {
    /// The method name, still escaped.
    method: RawStr<'a>,
    /// Structured parameters (`[` or `{`), if present.
    params: Option<RawJson<'a>>,
  },
  /// A request (`id`, `method`, optional structured `params`).
  Request {
    /// The request id.
    id: Id<'a>,
    /// The method name, still escaped.
    method: RawStr<'a>,
    /// Structured parameters (`[` or `{`), if present.
    params: Option<RawJson<'a>>,
  },
  /// Only inside a batch: one element's refusal does not refuse the frame.
  Invalid(Refusal),
}

impl fmt::Debug for Message<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Response { id, outcome } => f
        .debug_struct("Response")
        .field("id", id)
        .field("outcome", outcome)
        .finish(),
      Self::Notification { method, params } => f
        .debug_struct("Notification")
        .field("method", method)
        .field("params", params)
        .finish(),
      Self::Request { id, method, params } => f
        .debug_struct("Request")
        .field("id", id)
        .field("method", method)
        .field("params", params)
        .finish(),
      Self::Invalid(refusal) => f.debug_tuple("Invalid").field(refusal).finish(),
    }
  }
}

/// The outcome of a JSON-RPC 2.0 [`Message::Response`].
#[derive(Clone, Copy, Debug)]
pub enum Outcome<'a> {
  /// A success response carrying the raw `result` JSON value span.
  Result(RawJson<'a>),
  /// An error response carrying the validated [`ErrorObject`].
  Error(ErrorObject<'a>),
}

/// Validates and classifies an inbound JSON-RPC 2.0 frame under `limits`.
///
/// Enforces UTF-8 validity (including rejecting a leading UTF-8 BOM), JSON
/// syntax, batch limits, member uniqueness, and JSON-RPC 2.0 envelope rules.
/// Inside a batch, element-level violations produce [`Message::Invalid`] rather
/// than failing the whole frame.
///
/// # Bounds and server requests
///
/// - **Frame size:** `bytes` is bounded by the caller; `classify` inspects a
///   complete frame slice.
/// - **Linear envelope walk:** envelope scanning imposes no nesting bound of its
///   own and uses time and retained batch vector capacity linear in the frame
///   (at most [`Limits::max_batch`] elements), while `serde_json` enforces its
///   default 128-level recursion limit when skipping nested JSON values.
/// - **Codec-bounded payloads:** typed decoding of `result`, `params`, and
///   `error.data` via [`RawJson::decode`] or [`ErrorObject::data_as`] is
///   bounded by the chosen [`JsonCodec`](crate::JsonCodec)
///   ([`SerdeJson`](crate::SerdeJson) uses `serde_json`'s 128-level limit).
/// - **Server requests:** v1 classifies inbound [`Message::Request`] values and
///   never answers them automatically; call
///   [`encode_error_response`](crate::encode_error_response) if replying (for
///   example with `ErrorCode::METHOD_NOT_FOUND`). The `rpc.` reserved method
///   prefix from the JSON-RPC 2.0 specification is documented rather than
///   enforced.
pub fn classify<'a>(bytes: &'a [u8], limits: &Limits) -> Result<Inbound<'a>, Refusal> {
  walk::walk_frame(bytes, limits)
}

#[cfg(test)]
mod tests;
