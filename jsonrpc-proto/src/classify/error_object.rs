use core::fmt;

use serde::Deserialize;

use crate::{DecodeError, ErrorCode, JsonCodec, RawJson, RawStr};

/// A validated JSON-RPC 2.0 error object from an inbound response.
///
/// Neither `Debug` nor `Display` prints peer bytes from `message` or `data`.
#[derive(Clone, Copy)]
pub struct ErrorObject<'a> {
  code: ErrorCode,
  message: RawStr<'a>,
  data: Option<RawJson<'a>>,
}

impl<'a> ErrorObject<'a> {
  pub(crate) const fn new(
    code: ErrorCode,
    message: RawStr<'a>,
    data: Option<RawJson<'a>>,
  ) -> Self {
    Self {
      code,
      message,
      data,
    }
  }

  /// The integer error code.
  #[must_use]
  #[inline]
  pub const fn code(&self) -> ErrorCode {
    self.code
  }

  /// The error message string, still escaped.
  #[must_use]
  #[inline]
  pub const fn message(&self) -> RawStr<'a> {
    self.message
  }

  /// The optional raw `data` member (`None` when absent; `Some` of `null` when
  /// `"data": null`).
  #[must_use]
  #[inline]
  pub const fn data(&self) -> Option<RawJson<'a>> {
    self.data
  }

  /// Decodes the optional `data` member into `T` using payload codec `C`.
  pub fn data_as<T: Deserialize<'a>, C: JsonCodec>(&self) -> Result<Option<T>, DecodeError> {
    match self.data {
      Some(raw) => raw.decode::<T, C>().map(Some),
      None => Ok(None),
    }
  }
}

impl fmt::Debug for ErrorObject<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ErrorObject")
      .field("code", &self.code)
      .field("message", &self.message)
      .field("data", &self.data)
      .finish()
  }
}

impl fmt::Display for ErrorObject<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "JSON-RPC error {}, a message of {} bytes",
      self.code.get(),
      self.message.len()
    )
  }
}
