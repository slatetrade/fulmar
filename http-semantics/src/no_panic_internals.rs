//! Leaf-path forwarders for the `no-panic` link-time test (`tests/no_panic.rs`).
//!
//! Gated behind `test-no-panic`, doc-hidden, and exempt from semver: these
//! `pub` forwarders expose the leaf entry points the test needs that the crate
//! does not otherwise publish — the RFC 9110 §12.4.2 `qvalue` reader, and §11.2's
//! two authentication leaves, `auth::auth_param` and `auth::token68_end`. Every
//! other link-checked leaf is already `pub` and is called directly.
//!
//! A `pub use` of a `pub(crate)` item is illegal (E0364/E0365), so this is a
//! thin forwarder rather than a re-export. Being `#[inline]` keeps the
//! forwarder itself out of the way; what carries the leaf body across the crate
//! boundary into the test binary is the fat LTO the test's documented
//! invocation turns on, since a shim is only provable over code the optimizer
//! can inline into it.
//!
//! The forwarder is what lets `media::parse_qvalue` stay `pub(crate)`. While the
//! shim lived in `h1-proto`'s test the function had to be `pub` — a crate
//! boundary admits no narrower visibility — so a reader of this crate's public
//! API met a `qvalue` reader that exists to serve another crate's test. The two
//! authentication leaves are `pub(crate)` for the same reason and no other:
//! `auth::auth_param` and `auth::token68_end` have no caller but the walks
//! above them, and neither is an entry point this crate offers.
//!
//! Names here are plain code spans rather than intra-doc links on purpose. This
//! doc block is merged with the outer doc on the `lib.rs` declaration and
//! resolved in the crate root's scope, and `media::parse_qvalue` is
//! `pub(crate)`, which `rustdoc::private_intra_doc_links` refuses under
//! `-D warnings`.

/// Forwards to `crate::media::parse_qvalue` — the RFC 9110 §12.4.2 `qvalue`
/// reader, whose digit accumulation is the media module's only CHECKED one.
///
/// Not the whole of its arithmetic: `matched_instances` and `weight_for` both
/// carry saturating arithmetic of their own, which the `weight_for` shim
/// covers.
#[inline]
pub fn parse_qvalue(v: &[u8]) -> Option<crate::media::Weight> {
  crate::media::parse_qvalue(v)
}

/// Forwards to `crate::auth::auth_param` — RFC 9110 §11.2's
/// `auth-param = token BWS "=" BWS ( token / quoted-string )`, read over one
/// list element with the list's own `OWS` already off both ends.
///
/// `tail` is the `ValueTail` below, and the shim drives all three of its
/// states. A `bool` cannot carry them: `Trails` separates a value that closed
/// across RFC 9110 §5.2's join from one that closed and then ran on past its
/// close.
#[inline]
pub fn auth_param(
  element: &[u8],
  tail: ValueTail,
) -> Result<crate::auth::AuthParam<'_>, crate::auth::AuthError> {
  crate::auth::auth_param(element, tail.inner())
}

/// What RFC 9110 §5.2's field-line join did with a quoted value an element
/// leaves open, spelled so a test crate can name it.
///
/// `crate::auth::ValueTail` is the enum the walks pass and it is `pub(crate)`
/// like the function it feeds, so a test crate cannot name it. This mirrors its
/// three states, and mirrors them as an ENUM: a `u8` here would put values at
/// the boundary that name no state at all and need a fallback arm to swallow
/// them, which is three states and a hole where the type should be.
///
/// `inner` is the whole of the crossing, and `From` is its inverse. That
/// conversion matches exhaustively over the CRATE-PRIVATE enum, so a state
/// added there stops this build rather than reaching the shim as one of the
/// states already here;
/// `every_value_tail_crosses_the_forwarder_as_itself` is where the two are
/// checked to be the same three.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ValueTail {
  /// Nothing was open where the element's line ended, or what was open never
  /// closed on any later one.
  Ends,
  /// It closed on a later field line and the element ended there.
  Continues,
  /// It closed on a later field line and the element did NOT end there.
  Trails,
}

impl ValueTail {
  /// The crate-private state this one mirrors.
  const fn inner(self) -> crate::auth::ValueTail {
    match self {
      Self::Ends => crate::auth::ValueTail::Ends,
      Self::Continues => crate::auth::ValueTail::Continues,
      Self::Trails => crate::auth::ValueTail::Trails,
    }
  }
}

impl From<crate::auth::ValueTail> for ValueTail {
  fn from(tail: crate::auth::ValueTail) -> Self {
    match tail {
      crate::auth::ValueTail::Ends => Self::Ends,
      crate::auth::ValueTail::Continues => Self::Continues,
      crate::auth::ValueTail::Trails => Self::Trails,
    }
  }
}

/// Forwards to `crate::auth::token68_end` — the RUN behind RFC 9110 §11.2's
/// `token68`: two loops, the alphabet's and the `=` pad's, with no way back to
/// the first.
///
/// Not the READING: whether the run its answer names is taken as a `token68`
/// at all is `crate::auth::token68`'s question, and that function is reached
/// through `credentials` and `challenges`, whose own shims cover it.
// gate-exempt: crate::auth::token68 — named for contrast, and the contrast is
// the point: this forwards to the RUN. The reading built on it is a different
// function with no forwarder, reached only through the two entry points whose
// shims inline it.
#[inline]
pub fn token68_end(value: &[u8], at: usize) -> Option<usize> {
  crate::auth::token68_end(value, at)
}

/// Forwards to `crate::coding::crc32::Crc32::update` — the slicing-by-4 pure
/// IEEE CRC-32 accumulator used by the RFC 1952 gzip header and trailer paths.
#[inline]
pub fn crc32_digest(chunks: &[&[u8]]) -> u32 {
  let mut crc = crate::coding::crc32::Crc32::new();
  for chunk in chunks {
    crc.update(chunk);
  }
  crc.finalize()
}

/// Forwards to `crate::coding::gzip::GzipHeaderParser::feed` — incremental
/// RFC 1952 member header parser across arbitrary input chunks.
#[inline]
pub fn gzip_header_parse(chunks: &[&[u8]], max_header_bytes: usize) -> usize {
  let mut parser = crate::coding::gzip::GzipHeaderParser::new();
  let mut consumed = 0usize;
  for chunk in chunks {
    match parser.feed(chunk, max_header_bytes) {
      Ok(crate::coding::gzip::HeaderStep::NeedsInput(c)) => {
        consumed = consumed.saturating_add(c);
      }
      Ok(crate::coding::gzip::HeaderStep::Complete(c)) => {
        return consumed.saturating_add(c);
      }
      Err(_) => return 0,
    }
  }
  consumed
}

/// Forwards to `crate::coding::gzip::GzipTrailerParser::feed` — incremental
/// 8-byte RFC 1952 trailer parser and `CRC32` / `ISIZE` verifier.
#[inline]
pub fn gzip_trailer_parse(chunks: &[&[u8]], expected_crc32: u32, expected_isize: u32) -> usize {
  let mut parser = crate::coding::gzip::GzipTrailerParser::new();
  let mut consumed = 0usize;
  for chunk in chunks {
    match parser.feed(chunk, expected_crc32, expected_isize) {
      Ok(crate::coding::gzip::TrailerStep::NeedsInput(c)) => {
        consumed = consumed.saturating_add(c);
      }
      Ok(crate::coding::gzip::TrailerStep::Complete(c)) => {
        return consumed.saturating_add(c);
      }
      Err(_) => return 0,
    }
  }
  consumed
}

/// Forwards to `crate::coding::zlib::is_valid_zlib_header` — RFC 1950 §2.2/§2.3
/// 2-byte `CMF`/`FLG` validation.
#[inline]
pub fn is_valid_zlib_header(cmf: u8, flg: u8) -> bool {
  crate::coding::zlib::is_valid_zlib_header(cmf, flg)
}

/// Forwards to `crate::coding::zlib::Adler32::update` — pure RFC 1950 §2.2
/// Adler-32 checksum accumulator.
#[inline]
pub fn adler32_digest(chunks: &[&[u8]]) -> u32 {
  let mut adler = crate::coding::zlib::Adler32::new();
  for chunk in chunks {
    adler.update(chunk);
  }
  adler.finalize()
}

/// Forwards to `crate::coding::zlib::ZlibTrailerParser::feed` — incremental
/// 4-byte RFC 1950 `ADLER32` trailer parser and verifier.
#[inline]
pub fn zlib_trailer_parse(chunks: &[&[u8]], expected_adler32: u32) -> usize {
  let mut parser = crate::coding::zlib::ZlibTrailerParser::new();
  let mut consumed = 0usize;
  for chunk in chunks {
    match parser.feed(chunk, expected_adler32) {
      Ok(crate::coding::zlib::ZlibTrailerStep::NeedsInput(c)) => {
        consumed = consumed.saturating_add(c);
      }
      Ok(crate::coding::zlib::ZlibTrailerStep::Complete(c)) => {
        return consumed.saturating_add(c);
      }
      Err(_) => return 0,
    }
  }
  consumed
}

/// Forwards to `crate::coding::DecompressLimits::earned_output_allowance`,
/// `crate::coding::DecompressLimits::remaining_input_allowance`,
/// `crate::coding::check_output_limits`, and `crate::coding::check_input_limit`
/// — decompression-bomb output, ratio, and input-to-output limit arithmetic.
#[inline]
pub fn check_decompress_limits(
  limits: &crate::coding::DecompressLimits,
  total_input: u64,
  payload_input: u64,
  total_output: u64,
) -> usize {
  let out_allowance = limits.earned_output_allowance(payload_input, total_output);
  let in_allowance = limits.remaining_input_allowance(total_input, total_output);
  if crate::coding::check_output_limits(limits, payload_input, total_output).is_err() {
    return 0;
  }
  if crate::coding::check_input_limit(limits, total_input, total_output).is_err() {
    return 0;
  }
  out_allowance.min(in_allowance)
}
