/// The RFC 9110 §15 class of an HTTP status code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusClass {
  /// 100–199.
  Informational,
  /// 200–299.
  Successful,
  /// 300–399.
  Redirection,
  /// 400–499.
  ClientError,
  /// 500–599.
  ServerError,
  /// Values outside `100..=599` (RFC 9110 §15).
  Invalid,
}

/// Classifies an HTTP status code into its RFC 9110 §15 class.
///
/// Status codes outside `100..=599` return [`StatusClass::Invalid`].
#[must_use]
#[inline]
pub const fn classify_status(status: u16) -> StatusClass {
  match status {
    100..=199 => StatusClass::Informational,
    200..=299 => StatusClass::Successful,
    300..=399 => StatusClass::Redirection,
    400..=499 => StatusClass::ClientError,
    500..=599 => StatusClass::ServerError,
    _ => StatusClass::Invalid,
  }
}

#[cfg(test)]
mod tests;
