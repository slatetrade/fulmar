/// A JSON-RPC 2.0 error code: the integer in an error object's `code` member.
///
/// Any `i64` is representable. [`kind`](Self::kind) says which class of the
/// JSON-RPC 2.0 specification's code space a value falls in. Section 5.1 of
/// that specification reserves -32768 to -32000, and sets -32099 to -32000
/// aside for server errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ErrorCode(i64);

impl ErrorCode {
  /// Invalid JSON was received by the server (-32700).
  pub const PARSE_ERROR: Self = Self(-32700);
  /// The JSON sent is not a valid request object (-32600).
  pub const INVALID_REQUEST: Self = Self(-32600);
  /// The method does not exist or is not available (-32601).
  pub const METHOD_NOT_FOUND: Self = Self(-32601);
  /// Invalid method parameters (-32602).
  pub const INVALID_PARAMS: Self = Self(-32602);
  /// Internal JSON-RPC error (-32603).
  pub const INTERNAL_ERROR: Self = Self(-32603);

  /// Wraps a raw code.
  #[inline]
  pub const fn new(code: i64) -> Self {
    Self(code)
  }

  /// The raw code.
  #[inline]
  pub const fn get(self) -> i64 {
    self.0
  }

  /// The class this code falls in.
  ///
  /// The five predefined codes are checked first, then the server range
  /// (-32099 to -32000), then the rest of the reserved range (-32768 to
  /// -32000). Every other value is an application code.
  #[inline]
  pub const fn kind(self) -> ErrorCodeKind {
    // The arms are written disjoint on purpose, together covering
    // -32768..=-32000.
    match self.0 {
      -32700 => ErrorCodeKind::ParseError,
      -32603 => ErrorCodeKind::InternalError,
      -32602 => ErrorCodeKind::InvalidParams,
      -32601 => ErrorCodeKind::MethodNotFound,
      -32600 => ErrorCodeKind::InvalidRequest,
      -32099..=-32000 => ErrorCodeKind::Server,
      -32768..=-32701 | -32699..=-32604 | -32599..=-32100 => ErrorCodeKind::Reserved,
      _ => ErrorCodeKind::Application,
    }
  }
}

/// The class of an [`ErrorCode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCodeKind {
  /// -32700.
  ParseError,
  /// -32600.
  InvalidRequest,
  /// -32601.
  MethodNotFound,
  /// -32602.
  InvalidParams,
  /// -32603.
  InternalError,
  /// -32099 to -32000: implementation-defined server errors.
  Server,
  /// The rest of -32768 to -32000, reserved for future use by the
  /// specification.
  Reserved,
  /// Any code outside the reserved range: defined by the application.
  Application,
}

#[cfg(test)]
mod tests;
