//! Fuzzing forwarder to the frozen `ea08a85` head-scanner oracle.

/// Compares every head-scanning path in `h1-proto` against the frozen
/// `ea08a85` scalar oracle on `input`.
pub fn assert_scanner_matches_oracle(
  input: &[u8],
  splits: &[usize],
  max_head_bytes: usize,
  max_headers: usize,
  leading_empty_lines: usize,
) {
  crate::head::oracle::assert_scanner_matches_oracle(
    input,
    splits,
    max_head_bytes,
    max_headers,
    leading_empty_lines,
  );
}
