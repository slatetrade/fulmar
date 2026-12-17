use core::fmt;

/// A known JSON-RPC 2.0 envelope or error-object member name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Member {
  /// `"jsonrpc"`
  Jsonrpc,
  /// `"id"`
  Id,
  /// `"method"`
  Method,
  /// `"params"`
  Params,
  /// `"result"`
  Result,
  /// `"error"`
  Error,
  /// `"code"` (inside an error object)
  Code,
  /// `"message"` (inside an error object)
  Message,
  /// `"data"` (inside an error object)
  Data,
}

impl fmt::Display for Member {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Jsonrpc => "jsonrpc",
      Self::Id => "id",
      Self::Method => "method",
      Self::Params => "params",
      Self::Result => "result",
      Self::Error => "error",
      Self::Code => "code",
      Self::Message => "message",
      Self::Data => "data",
    })
  }
}

/// Why [`classify`](crate::classify()) or an element inside a batch refused an
/// input.
///
/// Neither `Display` nor `Debug` prints any peer bytes.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Refusal {
  /// Frame was empty or contained only JSON whitespace.
  #[error("frame is empty")]
  Empty,
  /// Frame was not valid UTF-8, began with a UTF-8 BOM, or was not valid JSON.
  ///
  /// `line` and `column` are diagnostics only; only the leading UTF-8 BOM (`1:1`)
  /// and `Utf8Error::valid_up_to` coordinates are pinned.
  #[error("malformed JSON at line {line}, column {column}")]
  NotJson {
    /// 1-based diagnostic line number of the failure.
    line: usize,
    /// 1-based diagnostic column number of the failure.
    column: usize,
  },
  /// Non-whitespace bytes followed the top-level JSON value.
  #[error("trailing bytes after JSON value")]
  TrailingBytes,
  /// Top-level JSON value was neither an object nor an array.
  #[error("top-level JSON value is not an object or array")]
  TopLevelScalar,
  /// Top-level JSON array had no elements.
  #[error("JSON-RPC batch array is empty")]
  EmptyBatch,
  /// Top-level JSON array had more elements than `Limits::max_batch` allows.
  #[error("JSON-RPC batch exceeds maximum of {max} elements")]
  BatchTooLong {
    /// Configured `max_batch` limit.
    max: usize,
  },
  /// A batch element was not a JSON object.
  #[error("batch element is not a JSON object")]
  NotAnObject,
  /// An envelope or error object repeated a known member.
  #[error("repeated JSON-RPC member {0}")]
  RepeatedMember(Member),
  /// An envelope or error object contained an unknown member with strict
  /// checking enabled.
  #[error("unknown JSON-RPC member")]
  UnknownMember,
  /// Envelope lacked the `"jsonrpc"` member.
  #[error("missing jsonrpc version member")]
  MissingVersion,
  /// `"jsonrpc"` was not the JSON string `"2.0"`.
  #[error("wrong jsonrpc version")]
  WrongVersion,
  /// `"id"` was present and was not a string, number, or `null`.
  #[error("id is not a string, number, or null")]
  IdWrongType,
  /// Envelope contained both `"method"` and an outcome (`"result"` or
  /// `"error"`).
  #[error("message carries both method and outcome")]
  MethodWithOutcome,
  /// `"method"` was not a JSON string.
  #[error("method is not a string")]
  MethodNotString,
  /// `"params"` was present and was neither a JSON array nor a JSON object.
  #[error("params is not an array or object")]
  ParamsNotStructured,
  /// Envelope had no `"method"`, `"result"`, or `"error"`.
  #[error("message has neither method nor outcome")]
  NoMethodNoOutcome,
  /// Response carried both non-null `"result"` and non-null `"error"`.
  #[error("response carries both result and error")]
  ResultAndError,
  /// Response had no `"id"` member.
  #[error("response is missing id")]
  ResponseWithoutId,
  /// `"error"` was not a JSON object.
  #[error("error member is not an object")]
  ErrorNotObject,
  /// Error object lacked a `"code"` member.
  #[error("error object is missing code")]
  ErrorCodeMissing,
  /// Error object's `"code"` was not an integer fitting in `i64`.
  #[error("error code is not a 64-bit integer")]
  ErrorCodeNotInteger,
  /// Error object lacked a `"message"` member.
  #[error("error object is missing message")]
  ErrorMessageMissing,
  /// Error object's `"message"` was not a JSON string.
  #[error("error message is not a string")]
  ErrorMessageNotString,
}

impl fmt::Debug for Refusal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Empty => f.write_str("Empty"),
      Self::NotJson { line, column } => f
        .debug_struct("NotJson")
        .field("line", line)
        .field("column", column)
        .finish(),
      Self::TrailingBytes => f.write_str("TrailingBytes"),
      Self::TopLevelScalar => f.write_str("TopLevelScalar"),
      Self::EmptyBatch => f.write_str("EmptyBatch"),
      Self::BatchTooLong { max } => f.debug_struct("BatchTooLong").field("max", max).finish(),
      Self::NotAnObject => f.write_str("NotAnObject"),
      Self::RepeatedMember(member) => f.debug_tuple("RepeatedMember").field(member).finish(),
      Self::UnknownMember => f.write_str("UnknownMember"),
      Self::MissingVersion => f.write_str("MissingVersion"),
      Self::WrongVersion => f.write_str("WrongVersion"),
      Self::IdWrongType => f.write_str("IdWrongType"),
      Self::MethodWithOutcome => f.write_str("MethodWithOutcome"),
      Self::MethodNotString => f.write_str("MethodNotString"),
      Self::ParamsNotStructured => f.write_str("ParamsNotStructured"),
      Self::NoMethodNoOutcome => f.write_str("NoMethodNoOutcome"),
      Self::ResultAndError => f.write_str("ResultAndError"),
      Self::ResponseWithoutId => f.write_str("ResponseWithoutId"),
      Self::ErrorNotObject => f.write_str("ErrorNotObject"),
      Self::ErrorCodeMissing => f.write_str("ErrorCodeMissing"),
      Self::ErrorCodeNotInteger => f.write_str("ErrorCodeNotInteger"),
      Self::ErrorMessageMissing => f.write_str("ErrorMessageMissing"),
      Self::ErrorMessageNotString => f.write_str("ErrorMessageNotString"),
    }
  }
}
