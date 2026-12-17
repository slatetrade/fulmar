/// Configuration ceilings for inbound JSON-RPC classification and HTTP error
/// body inspection.
///
/// Defaults from [`Limits::new`]:
/// - `max_batch`: `128` elements
/// - `max_error_body`: `65536` bytes (64 KiB)
/// - `reject_unknown_members`: `false`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
  max_batch: usize,
  max_error_body: usize,
  reject_unknown_members: bool,
}

impl Limits {
  const DEFAULT_MAX_BATCH: usize = 128;
  const DEFAULT_MAX_ERROR_BODY: usize = 65_536;

  /// Creates default limits (`max_batch = 128`, `max_error_body = 65536`,
  /// `reject_unknown_members = false`).
  #[must_use]
  pub const fn new() -> Self {
    Self {
      max_batch: Self::DEFAULT_MAX_BATCH,
      max_error_body: Self::DEFAULT_MAX_ERROR_BODY,
      reject_unknown_members: false,
    }
  }

  /// Sets the maximum number of elements accepted in an inbound batch.
  #[must_use]
  pub const fn with_max_batch(mut self, max_batch: usize) -> Self {
    self.max_batch = max_batch;
    self
  }

  /// Sets the maximum byte length inspected for a JSON-RPC error object on a
  /// non-2xx HTTP response.
  #[must_use]
  pub const fn with_max_error_body(mut self, max_error_body: usize) -> Self {
    self.max_error_body = max_error_body;
    self
  }

  /// Controls whether unknown members in an envelope or error object are
  /// refused.
  #[must_use]
  pub const fn with_reject_unknown_members(mut self, reject_unknown_members: bool) -> Self {
    self.reject_unknown_members = reject_unknown_members;
    self
  }

  /// The maximum number of elements accepted in an inbound batch.
  #[must_use]
  pub const fn max_batch(&self) -> usize {
    self.max_batch
  }

  /// The maximum byte length inspected for a JSON-RPC error object on a
  /// non-2xx HTTP response.
  #[must_use]
  pub const fn max_error_body(&self) -> usize {
    self.max_error_body
  }

  /// Whether unknown members in an envelope or error object are refused.
  #[must_use]
  pub const fn reject_unknown_members(&self) -> bool {
    self.reject_unknown_members
  }
}

impl Default for Limits {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests;
