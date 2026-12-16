use core::fmt;

use crate::{
  DecodeError, ErrorObject, Id, Inbound, JsonCodec, Limits, Message, Outcome, Refusal, RpcMethod,
  StatusClass, classify, classify_status,
};

/// The decoded outcome of a single correlated JSON-RPC 2.0 response.
///
/// Its `Debug` implementation requires no `T: Debug` bound and never prints
/// peer bytes or decoded result values (`Reply::Result(..)` prints only the
/// variant; `Reply::Error` uses [`ErrorObject`]'s redacted `Debug`).
pub enum Reply<'a, T> {
  /// A success response whose `result` decoded as `T`.
  Result(T),
  /// An error response carrying its validated [`ErrorObject`].
  Error {
    /// The parsed JSON-RPC error object.
    error: ErrorObject<'a>,
    /// `true` when the response echoed the expected request id; `false` when it
    /// arrived with `"id": null`.
    correlated: bool,
  },
}

impl<T> fmt::Debug for Reply<'_, T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Result(_) => f.write_str("Reply::Result(..)"),
      Self::Error { error, correlated } => f
        .debug_struct("Error")
        .field("error", error)
        .field("correlated", correlated)
        .finish(),
    }
  }
}

/// Errors returned by HTTP and single-response JSON-RPC decoding helpers.
///
/// Neither `Display` nor `Debug` prints any peer bytes.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ResponseError<'a> {
  /// Response body was empty or contained only JSON whitespace.
  #[error("empty JSON-RPC response body")]
  Empty,
  /// Response body failed frame or envelope validation.
  #[error("invalid JSON-RPC response: {0}")]
  Refused(#[source] Refusal),
  /// Expected a single response object, but received a JSON-RPC batch array.
  #[error("expected single JSON-RPC response, got batch")]
  UnexpectedBatch,
  /// Frame classified as a request or notification rather than a response.
  #[error("expected JSON-RPC response, got non-response message")]
  NotAResponse,
  /// Response id did not match the expected outbound id (and was not `null` on
  /// an error response).
  #[error("JSON-RPC response id does not match request")]
  IdMismatch,
  /// Payload codec failed to decode the `result` value into `M::Output`.
  #[error("failed to decode JSON-RPC result: {0}")]
  Decode(#[source] DecodeError),
  /// HTTP status was not in the 2xx `Successful` class.
  #[error("HTTP status {status} ({body_len} byte body)")]
  Http {
    /// The HTTP status code.
    status: u16,
    /// Parsed JSON-RPC error object when the body fit within `max_error_body`
    /// and classified as a single error response.
    error: Option<ErrorObject<'a>>,
    /// Byte length of the non-2xx HTTP response body.
    body_len: usize,
  },
  /// A notification response body was non-empty (beyond JSON whitespace).
  #[error("unexpected non-empty body on notification reply")]
  UnexpectedBody,
}

const fn is_json_whitespace(byte: u8) -> bool {
  matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// Validates and decodes a single JSON-RPC 2.0 response for outbound request
/// `expected`.
pub fn decode_response<'a, M: RpcMethod, C: JsonCodec>(
  expected: u64,
  body: &'a [u8],
  limits: &Limits,
) -> Result<Reply<'a, M::Output>, ResponseError<'a>> {
  let inbound = match classify(body, limits) {
    Ok(inbound) => inbound,
    Err(Refusal::Empty) => return Err(ResponseError::Empty),
    Err(err) => return Err(ResponseError::Refused(err)),
  };

  let msg = match inbound {
    Inbound::Single(msg) => msg,
    Inbound::Batch(_) => return Err(ResponseError::UnexpectedBatch),
  };

  let (id, outcome) = match msg {
    Message::Response { id, outcome } => (id, outcome),
    _ => return Err(ResponseError::NotAResponse),
  };

  match (id, outcome) {
    (id, outcome) if id.as_u64() == Some(expected) => match outcome {
      Outcome::Result(raw) => raw
        .decode::<M::Output, C>()
        .map(Reply::Result)
        .map_err(ResponseError::Decode),
      Outcome::Error(error) => Ok(Reply::Error {
        error,
        correlated: true,
      }),
    },
    (Id::Null, Outcome::Error(error)) => Ok(Reply::Error {
      error,
      correlated: false,
    }),
    _ => Err(ResponseError::IdMismatch),
  }
}

/// Validates that a notification's HTTP 2xx reply body contains only JSON
/// whitespace.
pub fn decode_notification_reply(body: &[u8]) -> Result<(), ResponseError<'static>> {
  if body.iter().copied().all(is_json_whitespace) {
    Ok(())
  } else {
    Err(ResponseError::UnexpectedBody)
  }
}

/// Dispatches an HTTP response by status class, decoding 2xx bodies via
/// [`decode_response`] and wrapping non-2xx statuses in [`ResponseError::Http`].
pub fn decode_http_response<'a, M: RpcMethod, C: JsonCodec>(
  status: u16,
  body: &'a [u8],
  expected: u64,
  limits: &Limits,
) -> Result<Reply<'a, M::Output>, ResponseError<'a>> {
  if classify_status(status) == StatusClass::Successful {
    return decode_response::<M, C>(expected, body, limits);
  }

  let body_len = body.len();
  let error = if body_len <= limits.max_error_body() {
    match classify(body, limits) {
      Ok(Inbound::Single(Message::Response {
        outcome: Outcome::Error(error),
        ..
      })) => Some(error),
      _ => None,
    }
  } else {
    None
  };

  Err(ResponseError::Http {
    status,
    error,
    body_len,
  })
}

#[cfg(test)]
mod tests;
