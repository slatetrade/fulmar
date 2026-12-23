//! Fuzzing forwarders to the frozen `ea08a85` head-scanner oracle and to the
//! index-first reader's.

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

/// Reads `input` with the index-first reader on every tier of this CPU, as a
/// request and as a response, and compares it with the exact path and with the
/// frozen oracle.
#[cfg(feature = "memspan")]
pub fn assert_index_agrees(input: &[u8], options: crate::ParseOptions) {
  crate::head::index_oracle::assert_index_agrees(input, options);
}
