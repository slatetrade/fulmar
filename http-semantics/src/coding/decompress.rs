//! Pure `no_std`, `no_alloc`-capable Sans-I/O bounded HTTP response
//! decompressor (`gzip`, `deflate`, `identity`).

use core::{fmt, ops::DerefMut};

use miniz_oxide::inflate::{
  TINFLStatus,
  core::{
    DecompressorOxide, decompress_with_limit,
    inflate_flags::{TINFL_FLAG_HAS_MORE_INPUT, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF},
  },
};

use super::{
  crc32::Crc32,
  gzip::{GzipHeaderParser, GzipTrailerParser, HeaderStep, TrailerStep},
  header::{Coding, DeflateMode},
  limits::DecompressLimits,
  zlib::{Adler32, ZlibTrailerParser, ZlibTrailerStep, is_valid_zlib_header},
};

/// Size of the RFC 1951 §3.2 LZ77 sliding window in bytes (32 KiB).
///
/// RFC 1951 §3.2 specifies: "The representation used in the `deflate` format
/// limits distances to 32K bytes and lengths to 258 bytes, but does not limit
/// the size of a block, except for uncompressible blocks, which are limited as
/// noted above."
pub const WINDOW_SIZE: usize = 32_768;

/// Maximum compressed slice length handed to a single `miniz_oxide` call.
///
/// `miniz_oxide` 0.9.x narrows the consumed input length to `u32` when
/// computing its bit-buffer rewind allowance (`in_consumed as u32`), so a
/// single invocation of `>= 2^32` bytes on 64-bit targets can truncate the
/// rewind cap to zero and lose trailing bytes or trip a debug assertion.
/// Capping each call well below `u32::MAX` avoids that truncation cleanly.
#[cfg(not(test))]
const MAX_MINIZ_INPUT_CHUNK: usize = 64 * 1024 * 1024;
/// Small input slice cap under unit tests so the internal re-slice and
/// `NeedsMoreInput` continuation path is exercised directly on every vector.
#[cfg(test)]
const MAX_MINIZ_INPUT_CHUNK: usize = 16;

/// Failure returned by [`Decompressor::feed`] or [`Decompressor::finish`].
///
/// Once a [`Decompressor`] returns an error, that error is latched until
/// [`Decompressor::reset`] is called. Error values never echo untrusted wire
/// bytes.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum DecompressError {
  /// Gzip member header violates RFC 1952 (bad `ID1`/`ID2`/`CM` or non-zero
  /// reserved `FLG` bits).
  #[error("invalid gzip header")]
  InvalidGzipHeader,
  /// Gzip member header exceeded [`DecompressLimits::max_header_bytes`].
  #[error("gzip header exceeds configured limit")]
  HeaderTooLarge,
  /// Zlib header violates RFC 1950 (invalid `CM`/`CINFO`, bad `FCHECK`, or
  /// `FDICT` preset dictionary bit set).
  #[error("invalid zlib header")]
  InvalidZlibHeader,
  /// Underlying RFC 1951 DEFLATE bitstream is malformed or corrupt.
  #[error("corrupt deflate stream")]
  CorruptStream,
  /// Checksum verification failed (gzip `FHCRC`, gzip `CRC32` trailer, or zlib
  /// `ADLER32` trailer).
  #[error("decompression checksum mismatch")]
  ChecksumMismatch,
  /// Gzip trailer `ISIZE` did not match the member's uncompressed length
  /// modulo `2^32` (RFC 1952 §2.3.1).
  #[error("gzip trailer size mismatch")]
  SizeMismatch,
  /// Input ended before a complete compressed stream and its trailer arrived.
  #[error("truncated compressed stream")]
  TruncatedStream,
  /// Unexpected wire bytes followed the end of a completed compressed stream.
  #[error("trailing data after end of compressed stream")]
  TrailingData,
  /// Decompressed output exceeded [`DecompressLimits::max_output_bytes`].
  #[error("decompressed output exceeds configured limit")]
  OutputLimitExceeded,
  /// Expansion ratio exceeded [`DecompressLimits::max_expansion_ratio`] above
  /// [`DecompressLimits::ratio_floor_bytes`].
  #[error("decompression expansion ratio exceeds configured limit")]
  ExpansionRatioExceeded,
  /// Compressed wire input consumed (framing included) exceeded
  /// `max_header_bytes + 65_536 + 16 * total_output`.
  #[error("compressed input exceeds configured limit relative to decoded output")]
  InputLimitExceeded,
}

impl DecompressError {
  /// Returns `true` when this failure was triggered by a configured resource or
  /// decompression-bomb bound rather than malformed wire framing.
  #[inline]
  pub const fn is_limit_exceeded(self) -> bool {
    matches!(
      self,
      Self::HeaderTooLarge
        | Self::OutputLimitExceeded
        | Self::ExpansionRatioExceeded
        | Self::InputLimitExceeded
    )
  }
}

/// Stream progress reported by [`Decompressor::feed`] and
/// [`Decompressor::finish`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum StepStatus {
  /// All offered input bytes that could be processed without more wire data
  /// were consumed; supply the next chunk (or call [`Decompressor::finish`] at
  /// transport EOF).
  NeedsInput,
  /// Caller's `output` slice has no remaining room (or cannot hold additional
  /// pending bytes); drain `output[..step.written()]` and call again with
  /// `&input[step.consumed()..]` and fresh output space.
  OutputFull,
  /// The compressed stream (including all checksums and trailers) is complete.
  ///
  /// Because RFC 1952 §2.2 allows concatenated gzip members, [`Coding::Gzip`]
  /// reports [`Self::NeedsInput`] at member boundaries during `feed` and
  /// reports [`Self::Done`] on [`Decompressor::finish`].
  Done,
}

/// Result of a single [`Decompressor::feed`] or [`Decompressor::finish`] call.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct DecompressStep {
  consumed: usize,
  written: usize,
  status: StepStatus,
}

impl DecompressStep {
  /// Number of bytes consumed from the `input` slice passed to this call.
  #[inline]
  pub const fn consumed(&self) -> usize {
    self.consumed
  }

  /// Number of decompressed bytes written into the front of `output`.
  #[inline]
  pub const fn written(&self) -> usize {
    self.written
  }

  /// Stream progress state after this step.
  #[inline]
  pub const fn status(&self) -> StepStatus {
    self.status
  }
}

/// Checks cumulative decoded output bytes against `max_output_bytes` and
/// `max_expansion_ratio` (once `total_output_bytes > ratio_floor_bytes`).
#[inline]
pub(crate) fn check_output_limits(
  limits: &DecompressLimits,
  payload_input_bytes: u64,
  total_output_bytes: u64,
) -> Result<(), DecompressError> {
  if total_output_bytes > limits.max_output_bytes() {
    return Err(DecompressError::OutputLimitExceeded);
  }
  if let Some(max_ratio) = limits.max_expansion_ratio()
    && total_output_bytes > limits.ratio_floor_bytes()
  {
    let allowed = u128::from(payload_input_bytes).saturating_mul(u128::from(max_ratio.get()));
    if u128::from(total_output_bytes) > allowed {
      return Err(DecompressError::ExpansionRatioExceeded);
    }
  }
  Ok(())
}

/// Checks cumulative consumed compressed wire bytes (framing included) against
/// `max_header_bytes + 65_536 + 16 * total_output_bytes` (with saturating
/// arithmetic).
#[inline]
pub(crate) fn check_input_limit(
  limits: &DecompressLimits,
  total_input_bytes: u64,
  total_output_bytes: u64,
) -> Result<(), DecompressError> {
  if total_input_bytes > limits.max_input_bytes(total_output_bytes) {
    return Err(DecompressError::InputLimitExceeded);
  }
  Ok(())
}

/// Stage of the RFC 1952 multi-member gzip state machine.
#[derive(Copy, Clone, Eq, PartialEq)]
enum GzipPhase {
  /// Parsing a member's RFC 1952 header.
  Header,
  /// Inflating the member's raw RFC 1951 DEFLATE payload.
  Inflating,
  /// Parsing and verifying the member's 8-byte RFC 1952 trailer.
  Trailer,
  /// Clean boundary right after a verified member trailer; another member may
  /// follow (RFC 1952 §2.2) or `finish` may complete the stream.
  BetweenMembers,
  /// Completed via `finish`.
  Done,
}

impl GzipPhase {
  /// Short tag name for redacted `Debug` output.
  const fn tag(self) -> &'static str {
    match self {
      Self::Header => "Header",
      Self::Inflating => "Inflating",
      Self::Trailer => "Trailer",
      Self::BetweenMembers => "BetweenMembers",
      Self::Done => "Done",
    }
  }
}

/// Stage of the RFC 1950 / RFC 1951 deflate state machine.
#[derive(Copy, Clone, Eq, PartialEq)]
enum DeflatePhase {
  /// Buffering the first two wire octets so RFC 1950 header detection is
  /// independent of network chunking.
  Probe {
    /// Initial wire octets buffered so far.
    buf: [u8; 2],
    /// Number of octets currently stored in `buf` (`0..2`).
    len: u8,
  },
  /// Replaying the buffered 2-byte prefix as raw RFC 1951 DEFLATE payload
  /// after RFC 1950 header validation failed under [`DeflateMode::ZlibOrRaw`].
  ReplayRaw {
    /// Buffered initial wire octets.
    buf: [u8; 2],
    /// Next unread offset inside `buf` (`0..2`).
    pos: u8,
  },
  /// Inflating RFC 1951 DEFLATE payload directly from caller input slices.
  Inflating {
    /// `true` for raw RFC 1951 DEFLATE, `false` for RFC 1950 zlib.
    raw: bool,
  },
  /// Parsing and verifying the 4-byte big-endian RFC 1950 `ADLER32` trailer.
  ZlibTrailer,
  /// Single zlib or raw DEFLATE stream completed cleanly.
  Done,
}

impl DeflatePhase {
  /// Short tag name for redacted `Debug` output.
  const fn tag(self) -> &'static str {
    match self {
      Self::Probe { .. } => "Probe",
      Self::ReplayRaw { .. } => "ReplayRaw",
      Self::Inflating { raw: false } => "InflatingZlib",
      Self::Inflating { raw: true } => "InflatingRaw",
      Self::ZlibTrailer => "ZlibTrailer",
      Self::Done => "Done",
    }
  }
}

/// Format-specific state machine inside [`Decompressor`].
enum FormatState {
  /// Pass-through [`Coding::Identity`] stream.
  Identity {
    /// Whether `finish` has completed the stream.
    done: bool,
  },
  /// RFC 1952 [`Coding::Gzip`] stream (supporting concatenated members).
  Gzip {
    /// Current gzip member stage.
    phase: GzipPhase,
    /// Incremental RFC 1952 member header parser.
    header: GzipHeaderParser,
    /// Incremental 8-byte RFC 1952 member trailer parser.
    trailer: GzipTrailerParser,
    /// Running IEEE CRC-32 of the current member's uncompressed bytes.
    member_crc: Crc32,
    /// Running uncompressed byte count modulo `2^32` for the current member.
    member_isize: u32,
  },
  /// RFC 1950 / RFC 1951 [`Coding::Deflate`] stream.
  Deflate {
    /// Current deflate stage.
    phase: DeflatePhase,
    /// Running RFC 1950 Adler-32 checksum (used when `raw == false`).
    adler: Adler32,
    /// Incremental 4-byte RFC 1950 `ADLER32` trailer parser.
    trailer: ZlibTrailerParser,
  },
  /// Latched terminal error returned on all subsequent calls until `reset`.
  Failed(DecompressError),
}

impl FormatState {
  /// Constructs initial format state for `coding`.
  const fn for_coding(coding: Coding) -> Self {
    match coding {
      Coding::Identity => Self::Identity { done: false },
      Coding::Gzip => Self::Gzip {
        phase: GzipPhase::Header,
        header: GzipHeaderParser::new(),
        trailer: GzipTrailerParser::new(),
        member_crc: Crc32::new(),
        member_isize: 0,
      },
      Coding::Deflate => Self::Deflate {
        phase: DeflatePhase::Probe {
          buf: [0; 2],
          len: 0,
        },
        adler: Adler32::new(),
        trailer: ZlibTrailerParser::new(),
      },
    }
  }

  /// Short state tag for redacted `Debug` formatting.
  const fn tag(&self) -> &'static str {
    match self {
      Self::Identity { done: false } => "Identity",
      Self::Identity { done: true } => "IdentityDone",
      Self::Gzip { phase, .. } => phase.tag(),
      Self::Deflate { phase, .. } => phase.tag(),
      Self::Failed(_) => "Failed",
    }
  }

  /// Whether the stream has reached clean completion.
  const fn is_finished(&self) -> bool {
    matches!(
      self,
      Self::Identity { done: true }
        | Self::Gzip {
          phase: GzipPhase::Done,
          ..
        }
        | Self::Deflate {
          phase: DeflatePhase::Done,
          ..
        }
    )
  }
}

/// Result of a single low-level `miniz_oxide` inflate invocation.
struct InflateChunk {
  status: TINFLStatus,
  consumed: usize,
  written: usize,
  /// Start offset in `window` where the newly produced `written` bytes live.
  win_start: usize,
  /// End offset in `window` (`win_start + written <= WINDOW_SIZE`).
  win_end: usize,
}

/// Sans-I/O bounded streaming HTTP response decompressor (`gzip`, `deflate`,
/// `identity`).
///
/// Writes decoded bytes directly into caller-provided `&mut [u8]` output slices
/// using a single fixed 32 KiB LZ77 sliding window (`W`), with zero internal
/// `Vec` growth:
/// - In pure `no_std + no_alloc` environments, pass a borrowed
///   `&mut [u8; WINDOW_SIZE]` via [`Decompressor::with_window`].
/// - When a heap tier (`std`, `alloc`, or `no-atomic`) is enabled, construct a
///   heap-boxed window directly via `Decompressor::new`.
///
/// # Stack footprint
///
/// `Decompressor` stores `miniz_oxide`'s inflate tables inline (roughly
/// 10.5 KiB excluding `W`), so constructing or moving it places that state on
/// the caller's stack — worth accounting for on small-stack bare `no_std`
/// targets.
///
/// # Driving the decompressor
///
/// For each compressed wire chunk `mut chunk: &[u8]` after transport framing
/// (`Content-Length` / chunked transfer-coding):
///
/// ```
/// # #[cfg(feature = "decompress")]
/// # fn example(mut chunk: &[u8]) -> Result<(), http_semantics::coding::DecompressError> {
/// use http_semantics::coding::{
///   Coding, DecompressLimits, Decompressor, StepStatus, WINDOW_SIZE,
/// };
///
/// let mut window = [0u8; WINDOW_SIZE];
/// let mut decomp = Decompressor::with_window(Coding::Identity, &mut window, DecompressLimits::new());
/// let mut out = [0u8; 256];
/// loop {
///   let step = decomp.feed(chunk, &mut out)?;
///   let _decoded = &out[..step.written()];
///   chunk = &chunk[step.consumed()..];
///   match step.status() {
///     StepStatus::OutputFull => continue,
///     StepStatus::NeedsInput | StepStatus::Done => break,
///     _ => break,
///   }
/// }
/// loop {
///   let step = decomp.finish(&mut out)?;
///   let _decoded = &out[..step.written()];
///   if step.status() == StepStatus::Done {
///     break;
///   }
/// }
/// # Ok(())
/// # }
/// ```
pub struct Decompressor<W> {
  coding: Coding,
  deflate_mode: DeflateMode,
  limits: DecompressLimits,
  oxide: DecompressorOxide,
  window: W,
  /// Next write position in `window`, always strictly less than [`WINDOW_SIZE`].
  win_pos: usize,
  /// Whether `window` has filled at least once for the current DEFLATE stream.
  /// While `false`, `miniz_oxide` runs in non-wrapping mode so early
  /// back-references past `win_pos` are rejected without zeroing `window`.
  win_full: bool,
  format: FormatState,
  /// Total compressed wire bytes consumed across headers, payloads, and trailers.
  total_input: u64,
  /// Compressed payload bytes fed to DEFLATE (excluding gzip headers/trailers
  /// and zlib headers/Adler-32 trailers so framing bytes cannot inflate the
  /// `max_expansion_ratio` denominator).
  payload_input: u64,
  /// Total decompressed output bytes emitted across the stream.
  total_output: u64,
}

impl<W> fmt::Debug for Decompressor<W> {
  /// Redacted `Debug`: exposes only codec metadata, limits, counters, and state
  /// tag — never the 32 KiB sliding window or buffered wire octets.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Decompressor")
      .field("coding", &self.coding)
      .field("deflate_mode", &self.deflate_mode)
      .field("limits", &self.limits)
      .field("state", &self.format.tag())
      .field("total_input", &self.total_input)
      .field("total_output", &self.total_output)
      .finish_non_exhaustive()
  }
}

/// Allocates a zeroed 32 KiB window directly on the heap without materializing
/// `[0u8; 32_768]` on the caller's stack frame.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
fn alloc_boxed_window() -> std::boxed::Box<[u8; WINDOW_SIZE]> {
  #[cold]
  #[inline(never)]
  fn fallback_box_window() -> std::boxed::Box<[u8; WINDOW_SIZE]> {
    std::boxed::Box::new([0u8; WINDOW_SIZE])
  }

  let boxed_slice = std::vec![0u8; WINDOW_SIZE].into_boxed_slice();
  match boxed_slice.try_into() {
    Ok(array) => array,
    Err(_) => fallback_box_window(),
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(
    feature = "decompress",
    any(feature = "std", feature = "alloc", feature = "no-atomic")
  )))
)]
impl Decompressor<std::boxed::Box<[u8; WINDOW_SIZE]>> {
  /// Creates a streaming decompressor owning a heap-allocated 32 KiB LZ77
  /// sliding window, using [`DeflateMode::Zlib`] for [`Coding::Deflate`].
  pub fn new(coding: Coding, limits: DecompressLimits) -> Self {
    Self::with_window(coding, alloc_boxed_window(), limits)
  }

  /// Creates a streaming decompressor owning a heap-allocated 32 KiB LZ77
  /// sliding window with an explicit [`DeflateMode`].
  pub fn new_with_mode(
    coding: Coding,
    deflate_mode: DeflateMode,
    limits: DecompressLimits,
  ) -> Self {
    Self::with_window_and_mode(coding, deflate_mode, alloc_boxed_window(), limits)
  }
}

impl<W> Decompressor<W> {
  /// Active content coding configured on this decompressor.
  #[inline]
  pub const fn coding(&self) -> Coding {
    self.coding
  }

  /// Configured [`DeflateMode`] (used when [`coding`](Self::coding) is
  /// [`Coding::Deflate`]).
  #[inline]
  pub const fn deflate_mode(&self) -> DeflateMode {
    self.deflate_mode
  }

  /// Configured resource and decompression-bomb bounds.
  #[inline]
  pub const fn limits(&self) -> DecompressLimits {
    self.limits
  }

  /// Total compressed wire bytes consumed so far (including headers and
  /// trailers).
  #[inline]
  pub const fn total_input(&self) -> u64 {
    self.total_input
  }

  /// Total decompressed output bytes emitted so far.
  #[inline]
  pub const fn total_output(&self) -> u64 {
    self.total_output
  }

  /// Returns `true` once the compressed stream has completed cleanly.
  #[inline]
  pub const fn is_finished(&self) -> bool {
    self.format.is_finished()
  }

  /// Consumes the decompressor and returns its backing 32 KiB window storage
  /// for reuse across responses.
  #[inline]
  pub fn into_window(self) -> W {
    self.window
  }
}

impl<W: DerefMut<Target = [u8; WINDOW_SIZE]>> Decompressor<W> {
  /// Creates a streaming decompressor using caller-supplied 32 KiB window
  /// storage (for example `&mut [u8; WINDOW_SIZE]`) with zero heap allocation,
  /// defaulting to [`DeflateMode::Zlib`] for [`Coding::Deflate`].
  ///
  /// The contents of `window` do not need to be zeroed beforehand: decoding
  /// starts in non-wrapping mode (`win_pos == 0`), so any back-reference past
  /// bytes produced for the current stream is rejected before `window` is read.
  pub fn with_window(coding: Coding, window: W, limits: DecompressLimits) -> Self {
    Self::with_window_and_mode(coding, DeflateMode::Zlib, window, limits)
  }

  /// Creates a streaming decompressor using caller-supplied 32 KiB window
  /// storage and an explicit [`DeflateMode`].
  pub fn with_window_and_mode(
    coding: Coding,
    deflate_mode: DeflateMode,
    window: W,
    limits: DecompressLimits,
  ) -> Self {
    Self {
      coding,
      deflate_mode,
      limits,
      oxide: DecompressorOxide::new(),
      window,
      win_pos: 0,
      win_full: false,
      format: FormatState::for_coding(coding),
      total_input: 0,
      payload_input: 0,
      total_output: 0,
    }
  }

  /// Resets the decompressor in place for a new HTTP response, reusing both the
  /// internal DEFLATE tables and the 32 KiB window without allocation or
  /// zeroing.
  pub fn reset(&mut self, coding: Coding, deflate_mode: DeflateMode, limits: DecompressLimits) {
    self.coding = coding;
    self.deflate_mode = deflate_mode;
    self.limits = limits;
    self.oxide.init();
    self.win_pos = 0;
    self.win_full = false;
    self.format = FormatState::for_coding(coding);
    self.total_input = 0;
    self.payload_input = 0;
    self.total_output = 0;
  }

  /// Feeds compressed wire bytes and writes decoded bytes directly into
  /// `output`.
  ///
  /// When [`DecompressStep::status`] is [`StepStatus::OutputFull`], drain
  /// `&output[..step.written()]` and call `feed` again with the unconsumed tail
  /// `&input[step.consumed()..]` (even when that tail is empty, to drain
  /// buffered output from earlier input) and fresh output space.
  ///
  /// # Errors
  ///
  /// Returns [`DecompressError`] on malformed framing, checksum or size
  /// mismatch, trailing data after a single-stream coding, or exceeded
  /// [`DecompressLimits`]. Errors latch until [`reset`](Self::reset).
  ///
  /// When `feed` returns `Err`, bytes already written into the front of
  /// `output` during earlier internal steps of the same call are valid decoded
  /// output that are not reported via a [`DecompressStep`]; either discard them
  /// or recover their length as `self.total_output()` minus the caller's
  /// running count before the call.
  pub fn feed(
    &mut self,
    input: &[u8],
    output: &mut [u8],
  ) -> Result<DecompressStep, DecompressError> {
    self.step(input, output, false)
  }

  /// Signals transport EOF (no further compressed wire bytes will arrive) and
  /// flushes any remaining decoded bytes into `output`, verifying stream
  /// termination and trailers.
  ///
  /// Repeat while [`DecompressStep::status`] is [`StepStatus::OutputFull`]
  /// until [`StepStatus::Done`] is returned. If zero compressed wire bytes were
  /// ever fed (`total_input() == 0`), `finish` succeeds immediately with
  /// [`StepStatus::Done`] and zero bytes written; feeding one or more bytes of
  /// an incomplete stream still fails with [`DecompressError::TruncatedStream`].
  ///
  /// # Errors
  ///
  /// Returns [`DecompressError::TruncatedStream`] if one or more input bytes
  /// were fed and the stream or trailer is incomplete, or any checksum, size,
  /// corruption, or limit error encountered while flushing. As with
  /// [`feed`](Self::feed), any bytes already written into the front of `output`
  /// before an `Err` are valid but uncounted (`self.total_output()` minus the
  /// caller's prior running count gives their length).
  pub fn finish(&mut self, output: &mut [u8]) -> Result<DecompressStep, DecompressError> {
    self.step(&[], output, true)
  }

  /// Latches `err` into `self.format` and returns `Err(err)`.
  #[inline]
  fn fail(&mut self, err: DecompressError) -> Result<DecompressStep, DecompressError> {
    self.format = FormatState::Failed(err);
    Err(err)
  }

  /// Shared Sans-I/O step driver for [`feed`](Self::feed) and
  /// [`finish`](Self::finish).
  fn step(
    &mut self,
    input: &[u8],
    output: &mut [u8],
    is_finish: bool,
  ) -> Result<DecompressStep, DecompressError> {
    match self.format {
      FormatState::Failed(err) => Err(err),
      FormatState::Identity { .. } => self.step_identity(input, output, is_finish),
      FormatState::Gzip { .. } => self.step_gzip(input, output, is_finish),
      FormatState::Deflate { .. } => self.step_deflate(input, output, is_finish),
    }
  }

  /// Pass-through driver for [`Coding::Identity`] enforcing
  /// `max_output_bytes` and post-finish trailing-data rejection.
  fn step_identity(
    &mut self,
    input: &[u8],
    output: &mut [u8],
    is_finish: bool,
  ) -> Result<DecompressStep, DecompressError> {
    let done = matches!(self.format, FormatState::Identity { done: true });
    if done {
      if !input.is_empty() {
        return self.fail(DecompressError::TrailingData);
      }
      return Ok(DecompressStep {
        consumed: 0,
        written: 0,
        status: StepStatus::Done,
      });
    }

    if is_finish {
      self.format = FormatState::Identity { done: true };
      return Ok(DecompressStep {
        consumed: 0,
        written: 0,
        status: StepStatus::Done,
      });
    }

    if input.is_empty() {
      return Ok(DecompressStep {
        consumed: 0,
        written: 0,
        status: StepStatus::NeedsInput,
      });
    }

    if self.total_output >= self.limits.max_output_bytes() {
      return self.fail(DecompressError::OutputLimitExceeded);
    }

    if output.is_empty() {
      return Ok(DecompressStep {
        consumed: 0,
        written: 0,
        status: StepStatus::OutputFull,
      });
    }

    let copy_len = input.len().min(output.len());
    let copy_u64 = u64::try_from(copy_len).unwrap_or(u64::MAX);
    let Some(new_total) = self.total_output.checked_add(copy_u64) else {
      return self.fail(DecompressError::OutputLimitExceeded);
    };
    if new_total > self.limits.max_output_bytes() {
      return self.fail(DecompressError::OutputLimitExceeded);
    }

    if let (Some(dst), Some(src)) = (output.get_mut(..copy_len), input.get(..copy_len)) {
      dst.copy_from_slice(src);
    }
    self.total_input = self.total_input.saturating_add(copy_u64);
    self.payload_input = self.payload_input.saturating_add(copy_u64);
    self.total_output = new_total;

    let status = if copy_len < input.len() {
      StepStatus::OutputFull
    } else {
      StepStatus::NeedsInput
    };
    Ok(DecompressStep {
      consumed: copy_len,
      written: copy_len,
      status,
    })
  }

  /// RFC 1952 multi-member gzip streaming driver.
  fn step_gzip(
    &mut self,
    input: &[u8],
    output: &mut [u8],
    is_finish: bool,
  ) -> Result<DecompressStep, DecompressError> {
    let mut cursor = input;
    let mut out_rem = output;
    let mut total_consumed: usize = 0;
    let mut total_written: usize = 0;

    loop {
      let phase = match self.format {
        FormatState::Gzip { phase, .. } => phase,
        FormatState::Failed(err) => return Err(err),
        _ => return self.fail(DecompressError::CorruptStream),
      };

      match phase {
        GzipPhase::Done => {
          if !cursor.is_empty() {
            return self.fail(DecompressError::TrailingData);
          }
          return Ok(DecompressStep {
            consumed: total_consumed,
            written: total_written,
            status: StepStatus::Done,
          });
        }

        GzipPhase::BetweenMembers => {
          if cursor.is_empty() {
            if is_finish {
              if let FormatState::Gzip { phase, .. } = &mut self.format {
                *phase = GzipPhase::Done;
              }
              return Ok(DecompressStep {
                consumed: total_consumed,
                written: total_written,
                status: StepStatus::Done,
              });
            }
            return Ok(DecompressStep {
              consumed: total_consumed,
              written: total_written,
              status: StepStatus::NeedsInput,
            });
          }

          // RFC 1952 §2.2: "A gzip file consists of a series of `members`
          // (compressed data sets)." Reset per-member codec state while keeping
          // cumulative stream counters intact so multi-member streams cannot
          // bypass bomb bounds.
          self.oxide.init();
          self.win_pos = 0;
          self.win_full = false;
          if let FormatState::Gzip {
            phase,
            header,
            trailer,
            member_crc,
            member_isize,
          } = &mut self.format
          {
            header.reset();
            trailer.reset();
            *member_crc = Crc32::new();
            *member_isize = 0;
            *phase = GzipPhase::Header;
          }
        }

        GzipPhase::Header => {
          if cursor.is_empty() {
            if is_finish {
              if self.total_input == 0 {
                if let FormatState::Gzip { phase, .. } = &mut self.format {
                  *phase = GzipPhase::Done;
                }
                return Ok(DecompressStep {
                  consumed: total_consumed,
                  written: total_written,
                  status: StepStatus::Done,
                });
              }
              return self.fail(DecompressError::TruncatedStream);
            }
            return Ok(DecompressStep {
              consumed: total_consumed,
              written: total_written,
              status: StepStatus::NeedsInput,
            });
          }

          let input_rem = self
            .limits
            .remaining_input_allowance(self.total_input, self.total_output);
          if input_rem == 0 {
            return self.fail(DecompressError::InputLimitExceeded);
          }
          let slice = cursor.get(..cursor.len().min(input_rem)).unwrap_or(cursor);

          let max_header = self.limits.max_header_bytes();
          let step_res = match &mut self.format {
            FormatState::Gzip { header, .. } => header.feed(slice, max_header),
            _ => Err(DecompressError::CorruptStream),
          };
          match step_res {
            Err(err) => return self.fail(err),
            Ok(HeaderStep::NeedsInput(c)) => {
              let c_u64 = u64::try_from(c).unwrap_or(u64::MAX);
              self.total_input = self.total_input.saturating_add(c_u64);
              total_consumed = total_consumed.saturating_add(c);
              cursor = cursor.get(c..).unwrap_or(&[]);
              if !cursor.is_empty() {
                return self.fail(DecompressError::InputLimitExceeded);
              }
              if is_finish {
                return self.fail(DecompressError::TruncatedStream);
              }
              return Ok(DecompressStep {
                consumed: total_consumed,
                written: total_written,
                status: StepStatus::NeedsInput,
              });
            }
            Ok(HeaderStep::Complete(c)) => {
              let c_u64 = u64::try_from(c).unwrap_or(u64::MAX);
              self.total_input = self.total_input.saturating_add(c_u64);
              total_consumed = total_consumed.saturating_add(c);
              cursor = cursor.get(c..).unwrap_or(&[]);
              if let FormatState::Gzip { phase, .. } = &mut self.format {
                *phase = GzipPhase::Inflating;
              }
            }
          }
        }

        GzipPhase::Inflating => {
          let chunk = match self.inflate_once(cursor, out_rem.len(), !is_finish, true) {
            Ok(chunk) => chunk,
            Err(err) => return self.fail(err),
          };

          if chunk.written > 0 {
            let Some(produced) = self.window.get(chunk.win_start..chunk.win_end) else {
              return self.fail(DecompressError::CorruptStream);
            };
            let Some((dst, rest_out)) = out_rem.split_at_mut_checked(chunk.written) else {
              return self.fail(DecompressError::CorruptStream);
            };
            dst.copy_from_slice(produced);
            if let FormatState::Gzip {
              member_crc,
              member_isize,
              ..
            } = &mut self.format
            {
              member_crc.update(produced);
              // RFC 1952 §2.3.1: "This contains the size of the original
              // (uncompressed) input data modulo 2^32."
              *member_isize = member_isize.wrapping_add(chunk.written as u32);
            }
            out_rem = rest_out;
            total_written = total_written.saturating_add(chunk.written);
          }

          cursor = cursor.get(chunk.consumed..).unwrap_or(&[]);
          total_consumed = total_consumed.saturating_add(chunk.consumed);

          match chunk.status {
            TINFLStatus::Done => {
              if let FormatState::Gzip { phase, .. } = &mut self.format {
                *phase = GzipPhase::Trailer;
              }
            }
            TINFLStatus::NeedsMoreInput => {
              if !cursor.is_empty() {
                return self.fail(DecompressError::CorruptStream);
              }
              if is_finish {
                return self.fail(DecompressError::TruncatedStream);
              }
              return Ok(DecompressStep {
                consumed: total_consumed,
                written: total_written,
                status: StepStatus::NeedsInput,
              });
            }
            TINFLStatus::HasMoreOutput => {
              if out_rem.is_empty() {
                return Ok(DecompressStep {
                  consumed: total_consumed,
                  written: total_written,
                  status: StepStatus::OutputFull,
                });
              }
              if chunk.consumed == 0 && chunk.written == 0 {
                return self.fail(DecompressError::CorruptStream);
              }
            }
            TINFLStatus::FailedCannotMakeProgress => {
              return self.fail(DecompressError::TruncatedStream);
            }
            _ => return self.fail(DecompressError::CorruptStream),
          }
        }

        GzipPhase::Trailer => {
          if cursor.is_empty() {
            if is_finish {
              return self.fail(DecompressError::TruncatedStream);
            }
            return Ok(DecompressStep {
              consumed: total_consumed,
              written: total_written,
              status: StepStatus::NeedsInput,
            });
          }

          let input_rem = self
            .limits
            .remaining_input_allowance(self.total_input, self.total_output);
          if input_rem == 0 {
            return self.fail(DecompressError::InputLimitExceeded);
          }
          let slice = cursor.get(..cursor.len().min(input_rem)).unwrap_or(cursor);

          let step_res = match &mut self.format {
            FormatState::Gzip {
              trailer,
              member_crc,
              member_isize,
              ..
            } => trailer.feed(slice, member_crc.finalize(), *member_isize),
            _ => Err(DecompressError::CorruptStream),
          };
          match step_res {
            Err(err) => return self.fail(err),
            Ok(TrailerStep::NeedsInput(c)) => {
              let c_u64 = u64::try_from(c).unwrap_or(u64::MAX);
              self.total_input = self.total_input.saturating_add(c_u64);
              total_consumed = total_consumed.saturating_add(c);
              cursor = cursor.get(c..).unwrap_or(&[]);
              if !cursor.is_empty() {
                return self.fail(DecompressError::InputLimitExceeded);
              }
              if is_finish {
                return self.fail(DecompressError::TruncatedStream);
              }
              return Ok(DecompressStep {
                consumed: total_consumed,
                written: total_written,
                status: StepStatus::NeedsInput,
              });
            }
            Ok(TrailerStep::Complete(c)) => {
              let c_u64 = u64::try_from(c).unwrap_or(u64::MAX);
              self.total_input = self.total_input.saturating_add(c_u64);
              total_consumed = total_consumed.saturating_add(c);
              cursor = cursor.get(c..).unwrap_or(&[]);
              if let FormatState::Gzip { phase, .. } = &mut self.format {
                *phase = GzipPhase::BetweenMembers;
              }
            }
          }
        }
      }
    }
  }

  /// RFC 1950 zlib / opt-in RFC 1951 raw DEFLATE streaming driver.
  fn step_deflate(
    &mut self,
    input: &[u8],
    output: &mut [u8],
    is_finish: bool,
  ) -> Result<DecompressStep, DecompressError> {
    let mut cursor = input;
    let mut out_rem = output;
    let mut total_consumed: usize = 0;
    let mut total_written: usize = 0;

    loop {
      let phase = match self.format {
        FormatState::Deflate { phase, .. } => phase,
        FormatState::Failed(err) => return Err(err),
        _ => return self.fail(DecompressError::CorruptStream),
      };

      match phase {
        DeflatePhase::Done => {
          if !cursor.is_empty() {
            return self.fail(DecompressError::TrailingData);
          }
          return Ok(DecompressStep {
            consumed: total_consumed,
            written: total_written,
            status: StepStatus::Done,
          });
        }

        DeflatePhase::Probe { mut buf, mut len } => {
          while usize::from(len) < 2 {
            let Some((&byte, rest)) = cursor.split_first() else {
              if let FormatState::Deflate { phase, .. } = &mut self.format {
                *phase = DeflatePhase::Probe { buf, len };
              }
              if is_finish {
                if self.total_input == 0 {
                  if let FormatState::Deflate { phase, .. } = &mut self.format {
                    *phase = DeflatePhase::Done;
                  }
                  return Ok(DecompressStep {
                    consumed: total_consumed,
                    written: total_written,
                    status: StepStatus::Done,
                  });
                }
                return self.fail(DecompressError::TruncatedStream);
              }
              return Ok(DecompressStep {
                consumed: total_consumed,
                written: total_written,
                status: StepStatus::NeedsInput,
              });
            };
            if let Some(slot) = buf.get_mut(usize::from(len)) {
              *slot = byte;
            }
            len = len.saturating_add(1);
            total_consumed = total_consumed.saturating_add(1);
            self.total_input = self.total_input.saturating_add(1);
            cursor = rest;
          }

          let cmf = buf.first().copied().unwrap_or(0);
          let flg = buf.get(1).copied().unwrap_or(0);
          if is_valid_zlib_header(cmf, flg) {
            // The 2-byte RFC 1950 header is framing metadata: it counts toward
            // `total_input` (already incremented above) and NEVER toward
            // `payload_input` (used for `max_expansion_ratio`).
            if let FormatState::Deflate { phase, .. } = &mut self.format {
              *phase = DeflatePhase::Inflating { raw: false };
            }
          } else {
            match self.deflate_mode {
              DeflateMode::Zlib => return self.fail(DecompressError::InvalidZlibHeader),
              DeflateMode::ZlibOrRaw => {
                if let FormatState::Deflate { phase, .. } = &mut self.format {
                  *phase = DeflatePhase::ReplayRaw { buf, pos: 0 };
                }
              }
            }
          }
        }

        DeflatePhase::ReplayRaw { buf, pos } => {
          let replay_slice = buf.get(usize::from(pos)..2).unwrap_or(&[]);
          let has_more = !is_finish || !cursor.is_empty();
          let chunk = match self.inflate_once(replay_slice, out_rem.len(), has_more, false) {
            Ok(chunk) => chunk,
            Err(err) => return self.fail(err),
          };

          if chunk.written > 0 {
            let Some(produced) = self.window.get(chunk.win_start..chunk.win_end) else {
              return self.fail(DecompressError::CorruptStream);
            };
            let Some((dst, rest_out)) = out_rem.split_at_mut_checked(chunk.written) else {
              return self.fail(DecompressError::CorruptStream);
            };
            dst.copy_from_slice(produced);
            out_rem = rest_out;
            total_written = total_written.saturating_add(chunk.written);
          }

          let c_u8 = u8::try_from(chunk.consumed).unwrap_or(u8::MAX);
          let new_pos = pos.saturating_add(c_u8);

          match chunk.status {
            TINFLStatus::Done => {
              if usize::from(new_pos) < 2 || !cursor.is_empty() {
                return self.fail(DecompressError::TrailingData);
              }
              if let FormatState::Deflate { phase, .. } = &mut self.format {
                *phase = DeflatePhase::Done;
              }
              return Ok(DecompressStep {
                consumed: total_consumed,
                written: total_written,
                status: StepStatus::Done,
              });
            }
            TINFLStatus::NeedsMoreInput => {
              if usize::from(new_pos) < 2 {
                return self.fail(DecompressError::CorruptStream);
              }
              if let FormatState::Deflate { phase, .. } = &mut self.format {
                *phase = DeflatePhase::Inflating { raw: true };
              }
            }
            TINFLStatus::HasMoreOutput => {
              if let FormatState::Deflate { phase, .. } = &mut self.format {
                *phase = if usize::from(new_pos) >= 2 {
                  DeflatePhase::Inflating { raw: true }
                } else {
                  DeflatePhase::ReplayRaw { buf, pos: new_pos }
                };
              }
              if out_rem.is_empty() {
                return Ok(DecompressStep {
                  consumed: total_consumed,
                  written: total_written,
                  status: StepStatus::OutputFull,
                });
              }
              if chunk.consumed == 0 && chunk.written == 0 {
                return self.fail(DecompressError::CorruptStream);
              }
            }
            TINFLStatus::FailedCannotMakeProgress => {
              return self.fail(DecompressError::TruncatedStream);
            }
            _ => return self.fail(DecompressError::CorruptStream),
          }
        }

        DeflatePhase::Inflating { raw } => {
          let chunk = match self.inflate_once(cursor, out_rem.len(), !is_finish, true) {
            Ok(chunk) => chunk,
            Err(err) => return self.fail(err),
          };

          if chunk.written > 0 {
            let Some(produced) = self.window.get(chunk.win_start..chunk.win_end) else {
              return self.fail(DecompressError::CorruptStream);
            };
            let Some((dst, rest_out)) = out_rem.split_at_mut_checked(chunk.written) else {
              return self.fail(DecompressError::CorruptStream);
            };
            dst.copy_from_slice(produced);
            if !raw && let FormatState::Deflate { adler, .. } = &mut self.format {
              adler.update(produced);
            }
            out_rem = rest_out;
            total_written = total_written.saturating_add(chunk.written);
          }

          cursor = cursor.get(chunk.consumed..).unwrap_or(&[]);
          total_consumed = total_consumed.saturating_add(chunk.consumed);

          match chunk.status {
            TINFLStatus::Done => {
              if raw {
                if !cursor.is_empty() {
                  return self.fail(DecompressError::TrailingData);
                }
                if let FormatState::Deflate { phase, .. } = &mut self.format {
                  *phase = DeflatePhase::Done;
                }
                return Ok(DecompressStep {
                  consumed: total_consumed,
                  written: total_written,
                  status: StepStatus::Done,
                });
              }
              if let FormatState::Deflate { phase, .. } = &mut self.format {
                *phase = DeflatePhase::ZlibTrailer;
              }
            }
            TINFLStatus::NeedsMoreInput => {
              if !cursor.is_empty() {
                return self.fail(DecompressError::CorruptStream);
              }
              if is_finish {
                return self.fail(DecompressError::TruncatedStream);
              }
              return Ok(DecompressStep {
                consumed: total_consumed,
                written: total_written,
                status: StepStatus::NeedsInput,
              });
            }
            TINFLStatus::HasMoreOutput => {
              if out_rem.is_empty() {
                return Ok(DecompressStep {
                  consumed: total_consumed,
                  written: total_written,
                  status: StepStatus::OutputFull,
                });
              }
              if chunk.consumed == 0 && chunk.written == 0 {
                return self.fail(DecompressError::CorruptStream);
              }
            }
            TINFLStatus::FailedCannotMakeProgress => {
              return self.fail(DecompressError::TruncatedStream);
            }
            _ => return self.fail(DecompressError::CorruptStream),
          }
        }

        DeflatePhase::ZlibTrailer => {
          if cursor.is_empty() {
            if is_finish {
              return self.fail(DecompressError::TruncatedStream);
            }
            return Ok(DecompressStep {
              consumed: total_consumed,
              written: total_written,
              status: StepStatus::NeedsInput,
            });
          }

          let input_rem = self
            .limits
            .remaining_input_allowance(self.total_input, self.total_output);
          if input_rem == 0 {
            return self.fail(DecompressError::InputLimitExceeded);
          }
          let slice = cursor.get(..cursor.len().min(input_rem)).unwrap_or(cursor);

          let step_res = match &mut self.format {
            FormatState::Deflate { adler, trailer, .. } => trailer.feed(slice, adler.finalize()),
            _ => Err(DecompressError::CorruptStream),
          };
          match step_res {
            Err(err) => return self.fail(err),
            Ok(ZlibTrailerStep::NeedsInput(c)) => {
              let c_u64 = u64::try_from(c).unwrap_or(u64::MAX);
              self.total_input = self.total_input.saturating_add(c_u64);
              total_consumed = total_consumed.saturating_add(c);
              cursor = cursor.get(c..).unwrap_or(&[]);
              if !cursor.is_empty() {
                return self.fail(DecompressError::InputLimitExceeded);
              }
              if is_finish {
                return self.fail(DecompressError::TruncatedStream);
              }
              return Ok(DecompressStep {
                consumed: total_consumed,
                written: total_written,
                status: StepStatus::NeedsInput,
              });
            }
            Ok(ZlibTrailerStep::Complete(c)) => {
              let c_u64 = u64::try_from(c).unwrap_or(u64::MAX);
              self.total_input = self.total_input.saturating_add(c_u64);
              total_consumed = total_consumed.saturating_add(c);
              cursor = cursor.get(c..).unwrap_or(&[]);
              if !cursor.is_empty() {
                return self.fail(DecompressError::TrailingData);
              }
              if let FormatState::Deflate { phase, .. } = &mut self.format {
                *phase = DeflatePhase::Done;
              }
              return Ok(DecompressStep {
                consumed: total_consumed,
                written: total_written,
                status: StepStatus::Done,
              });
            }
          }
        }
      }
    }
  }

  /// Executes one chunk-invariant bounded raw RFC 1951 inflate step into
  /// `self.window`:
  ///
  /// 1. While both `earned > 0` and pre-authorized wire input `input_rem > 0`
  ///    (or `in_buf` is empty), inflates up to `min(caller_out_rem, earned)`
  ///    output bytes from at most `min(MAX_MINIZ_INPUT_CHUNK, input_rem)` wire
  ///    bytes at full speed.
  /// 2. At either limit boundary (`earned == 0` or `input_rem == 0`), first
  ///    requests caller output room when `input_rem == 0 && !in_buf.is_empty()`
  ///    and `caller_out_rem == 0`, then probes pending output with zero new
  ///    input (`&[]`) so a following symbol can neither retroactively credit an
  ///    over-limit output byte nor trigger `InputLimitExceeded` while buffered
  ///    output remains.
  /// 3. If no pending output remains and `in_buf` is non-empty, advances by at
  ///    most ONE compressed byte (`&in_buf[..1]`).
  fn inflate_once(
    &mut self,
    in_buf: &[u8],
    caller_out_rem: usize,
    has_more_input: bool,
    count_wire_input: bool,
  ) -> Result<InflateChunk, DecompressError> {
    let earned = self
      .limits
      .earned_output_allowance(self.payload_input, self.total_output);
    let input_rem = if count_wire_input {
      self
        .limits
        .remaining_input_allowance(self.total_input, self.total_output)
    } else {
      usize::MAX
    };

    if earned > 0 && (input_rem > 0 || in_buf.is_empty()) {
      let out_max = caller_out_rem.min(earned);
      let max_in = MAX_MINIZ_INPUT_CHUNK.min(input_rem);
      let slice = in_buf.get(..in_buf.len().min(max_in)).unwrap_or(in_buf);
      let capped = slice.len() < in_buf.len();
      let chunk = self.inflate_raw(slice, out_max, has_more_input || capped, count_wire_input)?;
      if capped && chunk.status == TINFLStatus::NeedsMoreInput {
        return Ok(InflateChunk {
          status: TINFLStatus::HasMoreOutput,
          ..chunk
        });
      }
      return Ok(chunk);
    }

    // At the input-limit boundary (`input_rem == 0`) with incoming bytes, wait
    // for caller output space so `miniz_oxide` never consumes a wire byte into
    // its bit buffer without being able to emit a byte that byte unlocked.
    if input_rem == 0 && !in_buf.is_empty() && caller_out_rem == 0 {
      return Ok(InflateChunk {
        status: TINFLStatus::HasMoreOutput,
        consumed: 0,
        written: 0,
        win_start: self.win_pos,
        win_end: self.win_pos,
      });
    }

    // Boundary (`earned == 0` or `input_rem == 0`): probe pending output with
    // zero new input first. When `earned == 0`, any `written == 1` fails
    // `check_output_limits` inside `inflate_raw`, so `caller_out_rem` is not
    // written to. When `earned > 0`, any drained bytes expand `input_rem` and
    // must be returned immediately so the caller copies them out of `window`.
    let probe_out_max = if earned > 0 {
      caller_out_rem.min(earned)
    } else {
      1
    };
    let probe_has_more = has_more_input || !in_buf.is_empty();
    let probe = self.inflate_raw(&[], probe_out_max, probe_has_more, count_wire_input)?;
    if probe.written > 0 {
      return Ok(InflateChunk {
        status: if probe.status == TINFLStatus::NeedsMoreInput && !in_buf.is_empty() {
          TINFLStatus::HasMoreOutput
        } else {
          probe.status
        },
        ..probe
      });
    }
    if probe.status != TINFLStatus::NeedsMoreInput || in_buf.is_empty() {
      return Ok(probe);
    }

    // No pending output bytes remain; advance by exactly ONE compressed byte so
    // no later byte can retroactively credit over-limit output or input.
    let next_earned = self
      .limits
      .earned_output_allowance(self.payload_input.saturating_add(1), self.total_output);
    let step_out_max = if next_earned > 0 {
      if caller_out_rem == 0 {
        return Ok(InflateChunk {
          status: TINFLStatus::HasMoreOutput,
          consumed: 0,
          written: 0,
          win_start: self.win_pos,
          win_end: self.win_pos,
        });
      }
      caller_out_rem.min(next_earned)
    } else {
      // Even after consuming this byte, `next_earned == 0`, so any
      // `written == 1` is guaranteed to fail `check_output_limits`.
      1
    };

    let one_byte = in_buf.get(..1).unwrap_or(&[]);
    let byte_has_more = has_more_input || in_buf.len() > 1;
    let chunk = self.inflate_raw(one_byte, step_out_max, byte_has_more, count_wire_input)?;
    if chunk.status == TINFLStatus::NeedsMoreInput && in_buf.len() > 1 {
      return Ok(InflateChunk {
        status: TINFLStatus::HasMoreOutput,
        ..chunk
      });
    }
    Ok(chunk)
  }

  /// Executes one raw RFC 1951 `miniz_oxide` inflate invocation into
  /// `self.window` with explicit `in_buf` and `out_max`, advancing and eagerly
  /// wrapping `win_pos` and checking output, ratio, and input limits before
  /// committing `self.total_input` and `self.total_output`.
  fn inflate_raw(
    &mut self,
    in_buf: &[u8],
    out_max: usize,
    has_more_input: bool,
    count_wire_input: bool,
  ) -> Result<InflateChunk, DecompressError> {
    let mut flags: u32 = 0;
    if has_more_input {
      flags |= TINFL_FLAG_HAS_MORE_INPUT;
    }
    if !self.win_full {
      flags |= TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    }

    let win_start = self.win_pos;
    // Relies on three `miniz_oxide` 0.9 behaviors beyond its public API docs:
    // 1. Switching from `TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF` to wrapping
    //    mode mid-stream once `window` fills (`DecompressorOxide` holds no
    //    output position, buffer length, mask, or mode across calls).
    // 2. `consumed` excludes unread whole bytes retained in the bit buffer on
    //    `TINFLStatus::HasMoreOutput` (required for split-invariant ratio and
    //    input-limit verdicts).
    // 3. A zero-input (`&[]`) call drains pending buffered output without
    //    advancing input.
    let (status, consumed, written) = decompress_with_limit(
      &mut self.oxide,
      in_buf,
      &mut *self.window,
      win_start,
      out_max,
      flags,
    );

    let Some(win_end) = win_start.checked_add(written) else {
      return Err(DecompressError::CorruptStream);
    };
    if win_end > WINDOW_SIZE || written > out_max {
      return Err(DecompressError::CorruptStream);
    }

    self.win_pos = win_end;
    if self.win_pos == WINDOW_SIZE {
      self.win_pos = 0;
      self.win_full = true;
    }

    let consumed_u64 = u64::try_from(consumed).unwrap_or(u64::MAX);
    let new_payload_input = self.payload_input.saturating_add(consumed_u64);
    let new_total_input = if count_wire_input {
      self.total_input.saturating_add(consumed_u64)
    } else {
      self.total_input
    };

    let written_u64 = u64::try_from(written).unwrap_or(u64::MAX);
    let Some(new_total_output) = self.total_output.checked_add(written_u64) else {
      return Err(DecompressError::OutputLimitExceeded);
    };
    check_output_limits(&self.limits, new_payload_input, new_total_output)?;
    check_input_limit(&self.limits, new_total_input, new_total_output)?;
    self.payload_input = new_payload_input;
    self.total_input = new_total_input;
    self.total_output = new_total_output;

    Ok(InflateChunk {
      status,
      consumed,
      written,
      win_start,
      win_end,
    })
  }
}
