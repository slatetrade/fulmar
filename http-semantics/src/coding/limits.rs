//! Resource and decompression-bomb bounds for bounded HTTP response
//! decompression.

use core::num::NonZeroU32;

use super::header::DEFAULT_MAX_CODING_STACK;

/// Default maximum total decompressed output bytes per stream (16 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Suggested opt-in expansion ratio (`output / compressed_payload`, 100:1)
/// once decoded output exceeds [`DEFAULT_RATIO_FLOOR_BYTES`].
///
/// [`DecompressLimits::new`] leaves `max_expansion_ratio` disabled (`None`) by
/// default so ordinary repetitive payloads (large JSON arrays, HTML tables,
/// sparse CSVs) are not rejected; pass `Some(DEFAULT_MAX_EXPANSION_RATIO)` to
/// [`DecompressLimits::with_max_expansion_ratio`] to opt in.
pub const DEFAULT_MAX_EXPANSION_RATIO: NonZeroU32 = NonZeroU32::MIN.saturating_add(99);

/// Default minimum decoded output bytes before `max_expansion_ratio` is
/// enforced (64 KiB), avoiding false positives on small highly-compressible
/// responses.
pub const DEFAULT_RATIO_FLOOR_BYTES: u64 = 64 * 1024;

/// Default maximum gzip member header bytes across the fixed 10-byte header
/// and all optional fields (`FEXTRA`, `FNAME`, `FCOMMENT`, `FHCRC`) (64 KiB).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;

/// Fixed input slack (64 KiB) in the per-step input-to-output bound
/// (`max_header_bytes + 65_536 + 16 * total_output`).
#[cfg(feature = "decompress")]
const INPUT_LIMIT_SLACK_BYTES: u64 = 65_536;

/// Multiplier applied to `total_output` in the per-step input-to-output bound.
#[cfg(feature = "decompress")]
const INPUT_LIMIT_PER_OUTPUT_BYTE: u64 = 16;

/// Bounds enforced during `Content-Encoding` planning and streaming
/// decompression.
///
/// **Every limit applies independently to a single coding** (one
/// `Decompressor` instance). When two or more codings are stacked, expansion
/// multiplies across layers, so raising `max_coding_stack` above `1` weakens
/// per-layer ratio defences against wire size (while `max_output_bytes` still
/// caps each layer's own output).
///
/// In addition to the configurable fields below, streaming decompression always
/// enforces an input-to-output bound over all consumed compressed bytes
/// (framing included):
/// `total_input <= max_header_bytes + 65_536 + 16 * total_output` (with
/// saturating arithmetic), rejecting zero-output work amplification such as
/// runs of empty DEFLATE blocks or empty gzip members with
/// `InputLimitExceeded`.
///
/// Defaults:
/// - `max_output_bytes`: 16 MiB ([`DEFAULT_MAX_OUTPUT_BYTES`])
/// - `max_expansion_ratio`: `None` (disabled by default; see
///   [`Self::with_max_expansion_ratio`])
/// - `ratio_floor_bytes`: 64 KiB ([`DEFAULT_RATIO_FLOOR_BYTES`])
/// - `max_header_bytes`: 64 KiB ([`DEFAULT_MAX_HEADER_BYTES`])
/// - `max_coding_stack`: 1 ([`DEFAULT_MAX_CODING_STACK`])
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct DecompressLimits {
  max_output_bytes: u64,
  max_expansion_ratio: Option<NonZeroU32>,
  ratio_floor_bytes: u64,
  max_header_bytes: usize,
  max_coding_stack: usize,
}

impl DecompressLimits {
  /// Creates limits initialized to the crate defaults.
  #[inline]
  pub const fn new() -> Self {
    Self {
      max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
      max_expansion_ratio: None,
      ratio_floor_bytes: DEFAULT_RATIO_FLOOR_BYTES,
      max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
      max_coding_stack: DEFAULT_MAX_CODING_STACK,
    }
  }

  /// Maximum total decompressed output bytes allowed across a single coding
  /// stream.
  #[inline]
  pub const fn max_output_bytes(&self) -> u64 {
    self.max_output_bytes
  }

  /// Maximum expansion ratio (`total_output / compressed_payload_input`)
  /// enforced once `total_output > ratio_floor_bytes`, or `None` if disabled.
  #[inline]
  pub const fn max_expansion_ratio(&self) -> Option<NonZeroU32> {
    self.max_expansion_ratio
  }

  /// Minimum decoded output bytes before `max_expansion_ratio` applies.
  #[inline]
  pub const fn ratio_floor_bytes(&self) -> u64 {
    self.ratio_floor_bytes
  }

  /// Maximum gzip header bytes allowed per member (fixed header + optional
  /// fields + `FHCRC`).
  #[inline]
  pub const fn max_header_bytes(&self) -> usize {
    self.max_header_bytes
  }

  /// Maximum stacked non-`identity` codings allowed in `Content-Encoding`.
  #[inline]
  pub const fn max_coding_stack(&self) -> usize {
    self.max_coding_stack
  }

  /// Sets the maximum total decompressed output bytes for one coding stream.
  #[must_use]
  #[inline]
  pub const fn with_max_output_bytes(mut self, max_output_bytes: u64) -> Self {
    self.max_output_bytes = max_output_bytes;
    self
  }

  /// Sets the maximum expansion ratio (`None` disables the ratio bound while
  /// keeping `max_output_bytes`).
  ///
  /// This bound is disabled (`None`) by default because single-layer DEFLATE
  /// cannot exceed roughly 1032:1, `max_output_bytes` (16 MiB by default)
  /// already caps decoded output, and ordinary repetitive documents (such as
  /// large JSON arrays, repeated HTML tables, or sparse CSVs) routinely exceed
  /// 100:1. Enable this option — for example
  /// `Some(DEFAULT_MAX_EXPANSION_RATIO)` — when raising `max_output_bytes` far
  /// above 16 MiB for untrusted single-coding responses and wanting an earlier
  /// amplification cap.
  #[must_use]
  #[inline]
  pub const fn with_max_expansion_ratio(mut self, max_expansion_ratio: Option<NonZeroU32>) -> Self {
    self.max_expansion_ratio = max_expansion_ratio;
    self
  }

  /// Sets the minimum decoded output bytes before `max_expansion_ratio` is
  /// checked.
  #[must_use]
  #[inline]
  pub const fn with_ratio_floor_bytes(mut self, ratio_floor_bytes: u64) -> Self {
    self.ratio_floor_bytes = ratio_floor_bytes;
    self
  }

  /// Sets the maximum gzip header bytes permitted per member.
  #[must_use]
  #[inline]
  pub const fn with_max_header_bytes(mut self, max_header_bytes: usize) -> Self {
    self.max_header_bytes = max_header_bytes;
    self
  }

  /// Sets the maximum stacked non-`identity` codings permitted in
  /// `Content-Encoding`.
  ///
  /// Every limit in [`DecompressLimits`] applies independently to one coding;
  /// raising this above `1` allows stacked codings whose expansions multiply
  /// across layers (for example, two layers each at 100:1 reach 10,000:1),
  /// giving up the per-layer ratio defence against wire size while
  /// `max_output_bytes` continues to bound each layer's output. `identity`
  /// entries do not count toward this depth, while total tokens remain capped
  /// at `MAX_CODING_STACK_CAPACITY` (16).
  #[must_use]
  #[inline]
  pub const fn with_max_coding_stack(mut self, max_coding_stack: usize) -> Self {
    self.max_coding_stack = max_coding_stack;
    self
  }

  /// Computes the maximum additional output bytes already authorized by
  /// `max_output_bytes` and confirmed consumed DEFLATE payload bytes
  /// (`payload_input`), without adding a sentinel byte.
  ///
  /// Returning `0` means `current_output` has reached either `max_output_bytes`
  /// or the current expansion-ratio ceiling `max(payload_input * ratio,
  /// ratio_floor_bytes)`, so the caller must probe pending output with zero new
  /// input before reading further compressed bytes.
  #[cfg(feature = "decompress")]
  #[inline]
  pub(crate) fn earned_output_allowance(&self, payload_input: u64, current_output: u64) -> usize {
    let rem_output = self.max_output_bytes.saturating_sub(current_output);
    let rem = match self.max_expansion_ratio {
      Some(ratio) => {
        let ratio_cap_u128 = u128::from(payload_input)
          .saturating_mul(u128::from(ratio.get()))
          .max(u128::from(self.ratio_floor_bytes));
        let ratio_cap = u64::try_from(ratio_cap_u128).unwrap_or(u64::MAX);
        let rem_ratio = ratio_cap.saturating_sub(current_output);
        rem_output.min(rem_ratio)
      }
      None => rem_output,
    };
    usize::try_from(rem).unwrap_or(usize::MAX)
  }

  /// Maximum cumulative compressed wire bytes (framing included) allowed at
  /// `current_output`:
  /// `max_header_bytes + 65_536 + 16 * current_output` (saturating).
  #[cfg(feature = "decompress")]
  #[inline]
  pub(crate) fn max_input_bytes(&self, current_output: u64) -> u64 {
    let header_cap = u64::try_from(self.max_header_bytes).unwrap_or(u64::MAX);
    header_cap
      .saturating_add(INPUT_LIMIT_SLACK_BYTES)
      .saturating_add(current_output.saturating_mul(INPUT_LIMIT_PER_OUTPUT_BYTE))
  }

  /// Remaining pre-authorized compressed wire bytes before the input-to-output
  /// bound is reached at `current_output`.
  ///
  /// Returning `0` means `current_input` has reached
  /// [`Self::max_input_bytes`], so the next consumed compressed byte must
  /// produce at least one output byte or fail with `InputLimitExceeded`.
  #[cfg(feature = "decompress")]
  #[inline]
  pub(crate) fn remaining_input_allowance(&self, current_input: u64, current_output: u64) -> usize {
    let rem = self
      .max_input_bytes(current_output)
      .saturating_sub(current_input);
    usize::try_from(rem).unwrap_or(usize::MAX)
  }
}

impl Default for DecompressLimits {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}
