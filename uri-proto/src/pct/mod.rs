//! Strict IETF RFC 3986 percent-encoding and percent-decoding.
//!
//! Encoding follows RFC 3986 §2.1: "For consistency, URI producers and
//! normalizers should use uppercase hexadecimal digits for all
//! percent-encodings." Spaces encode as `%20`, never `+`, and decoding is
//! strictly RFC 3986 percent-decoding rather than
//! `application/x-www-form-urlencoded` (`+` stays `+`).
//!
//! RFC 3986 §2.4: "Implementations must not percent-encode or decode the same
//! string more than once, as decoding an already decoded string might lead to
//! misinterpreting a percent data octet as the beginning of a percent-encoding,
//! or vice versa in the case of percent-encoding an already percent-encoded
//! string."

#[cfg(test)]
mod tests;

use crate::BufferTooSmall;

/// Items that require a heap allocator: the `alloc`, `std`, and `no-atomic`
/// tiers, excluding bare `no_std`.
macro_rules! cfg_heap {
  ($($item:item)*) => {
    $(
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      #[cfg_attr(
        docsrs,
        doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
      )]
      $item
    )*
  };
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// The bytes that encode as themselves. Every other byte is written `%XX`.
///
/// Only ASCII bytes below `0x80` can ever be literal; `%` and `SP` (`0x20`)
/// are never literal in any constant, and no constructor can add bytes back,
/// so [`EncodeSet::remove`] only produces stricter subsets valid in the
/// component they belong to.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct EncodeSet {
  literal: u128,
}

impl EncodeSet {
  /// RFC 3986 §2.3 `unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"`. 66 bytes.
  ///
  /// The default safe set for one path segment and for query parameter keys or
  /// values. Because `.` (`0x2E`) is unreserved, percent-encoding leaves `.`
  /// and `..` unescaped; when joining paths onto a base endpoint, rely on
  /// [`crate::BaseEndpoint::join`] (which rejects dot segments with
  /// [`crate::JoinErrorKind::DotSegment`]) rather than percent-encoding alone
  /// to guard against segment traversal.
  ///
  /// RFC 3986 §2.3: "For consistency, percent-encoded octets in the
  /// ranges of ALPHA (%41-%5A and %61-%7A), DIGIT (%30-%39), hyphen (%2D),
  /// period (%2E), underscore (%5F), or tilde (%7E) should not be created by
  /// URI producers"
  pub const UNRESERVED: Self = build_unreserved();

  /// RFC 3986 §3.2.1 `userinfo = *( unreserved / pct-encoded / sub-delims / ":" )`. 78 bytes.
  pub const USERINFO: Self = add_bytes(Self::UNRESERVED, b"!$&'()*+,;=:");

  /// RFC 3986 §3.3 `pchar = unreserved / pct-encoded / sub-delims / ":" / "@"`: one path
  /// segment. 79 bytes.
  pub const PCHAR: Self = add_bytes(Self::USERINFO, b"@");

  /// RFC 3986 §3.3: `pchar` and `/`, a whole path that keeps its separators. 80 bytes.
  pub const PATH: Self = add_bytes(Self::PCHAR, b"/");

  /// RFC 3986 §3.4 `query = *( pchar / "/" / "?" )`. 81 bytes.
  ///
  /// Leaves `&`, `=`, and `+` literal, so query keys and values MUST use
  /// [`EncodeSet::UNRESERVED`] instead. RFC 3986 §2.2: "If data for a URI
  /// component would conflict with a reserved character's purpose as a
  /// delimiter, then the conflicting data must be percent-encoded before the
  /// URI is formed."
  pub const QUERY: Self = add_bytes(Self::PATH, b"?");

  /// Whether `byte` is encoded literally rather than as `%XX`.
  pub const fn contains(self, byte: u8) -> bool {
    match 1u128.checked_shl(byte as u32) {
      Some(bit) => (self.literal & bit) != 0,
      None => false,
    }
  }

  /// Returns a stricter set where `byte` is always encoded as `%XX`.
  ///
  /// A byte at or above `0x80` is always encoded already, so removing it
  /// returns `self` unchanged.
  #[must_use]
  pub const fn remove(self, byte: u8) -> Self {
    match 1u128.checked_shl(byte as u32) {
      Some(bit) => Self {
        literal: self.literal & !bit,
      },
      None => self,
    }
  }
}

impl core::fmt::Debug for EncodeSet {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let mut buf = [0u8; 128];
    let mut len: usize = 0;
    let mut b: u8 = 0;
    while b < 128 {
      if self.contains(b)
        && let Some(slot) = buf.get_mut(len)
      {
        *slot = b;
        len = len.saturating_add(1);
      }
      b = b.saturating_add(1);
    }
    let literal = buf
      .get(..len)
      .and_then(|bytes| core::str::from_utf8(bytes).ok())
      .unwrap_or_default();
    f.debug_tuple("EncodeSet").field(&literal).finish()
  }
}

const fn build_unreserved() -> EncodeSet {
  let mut literal: u128 = 0;
  let mut b: u8 = 0;
  while b < 128 {
    if (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
      && let Some(bit) = 1u128.checked_shl(b as u32)
    {
      literal |= bit;
    }
    b = b.saturating_add(1);
  }
  EncodeSet { literal }
}

const fn add_bytes(base: EncodeSet, mut extra: &[u8]) -> EncodeSet {
  let mut literal = base.literal;
  while let [b, rest @ ..] = extra {
    if let Some(bit) = 1u128.checked_shl(*b as u32) {
      literal |= bit;
    }
    extra = rest;
  }
  EncodeSet { literal }
}

#[inline]
fn escape_bytes(b: u8) -> [u8; 3] {
  let hi = HEX_UPPER
    .get(usize::from(b.checked_shr(4).unwrap_or(0)))
    .copied()
    .unwrap_or(b'0');
  let lo = HEX_UPPER
    .get(usize::from(b & 0x0F))
    .copied()
    .unwrap_or(b'0');
  [b'%', hi, lo]
}

fn write_encoded<W: core::fmt::Write>(
  input: &[u8],
  set: EncodeSet,
  out: &mut W,
) -> core::fmt::Result {
  let mut i: usize = 0;
  let len = input.len();
  while i < len {
    let start = i;
    while let Some(&b) = input.get(i) {
      if !set.contains(b) {
        break;
      }
      i = i.saturating_add(1);
    }
    if i > start
      && let Some(chunk) = input.get(start..i)
    {
      let s = core::str::from_utf8(chunk).map_err(|_| core::fmt::Error)?;
      out.write_str(s)?;
    }
    if let Some(&b) = input.get(i) {
      let esc = escape_bytes(b);
      let s = core::str::from_utf8(&esc).map_err(|_| core::fmt::Error)?;
      out.write_str(s)?;
      i = i.saturating_add(1);
    }
  }
  Ok(())
}

/// Returns the encoded length in bytes, or `None` when the length overflows `usize`.
pub fn encoded_len(input: &[u8], set: EncodeSet) -> Option<usize> {
  let mut escaped: usize = 0;
  for &b in input {
    if !set.contains(b) {
      escaped = escaped.saturating_add(1);
    }
  }
  escaped
    .checked_mul(2)
    .and_then(|extra| input.len().checked_add(extra))
}

/// Percent-encodes `input` under `set` into `out`, returning the bytes written.
///
/// Computes the required length first, so if `out` is too short nothing is
/// written and [`BufferTooSmall`] is returned with `need` saturated at
/// `usize::MAX`.
///
/// # Errors
///
/// Returns [`BufferTooSmall`] when `out.len()` is less than the encoded length.
pub fn encode_into(input: &[u8], set: EncodeSet, out: &mut [u8]) -> Result<usize, BufferTooSmall> {
  let Some(need) = encoded_len(input, set) else {
    return Err(BufferTooSmall {
      need: usize::MAX,
      have: out.len(),
    });
  };
  if need > out.len() {
    return Err(BufferTooSmall {
      need,
      have: out.len(),
    });
  }
  let mut pos: usize = 0;
  for &b in input {
    if set.contains(b) {
      if let Some(slot) = out.get_mut(pos) {
        *slot = b;
      }
      pos = pos.saturating_add(1);
    } else {
      let [pct, hi, lo] = escape_bytes(b);
      if let Some(slot) = out.get_mut(pos) {
        *slot = pct;
      }
      if let Some(slot) = out.get_mut(pos.saturating_add(1)) {
        *slot = hi;
      }
      if let Some(slot) = out.get_mut(pos.saturating_add(2)) {
        *slot = lo;
      }
      pos = pos.saturating_add(3);
    }
  }
  Ok(need)
}

/// Returns a lazy [`Display`](core::fmt::Display) adapter that percent-encodes
/// `input` under `set` with uppercase hex escapes and no allocation.
#[must_use]
pub fn encode(input: &[u8], set: EncodeSet) -> PercentEncode<'_> {
  PercentEncode { input, set }
}

/// Zero-allocation percent-encoding adapter returned by [`encode`].
///
/// `Display` writes the percent-encoded output into any
/// [`core::fmt::Write`] sink; `Debug` prints `input_len` and `set` only,
/// withholding all input bytes.
#[derive(Copy, Clone)]
pub struct PercentEncode<'a> {
  input: &'a [u8],
  set: EncodeSet,
}

impl core::fmt::Debug for PercentEncode<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("PercentEncode")
      .field("input_len", &self.input.len())
      .field("set", &self.set)
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for PercentEncode<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write_encoded(self.input, self.set, f)
  }
}

cfg_heap! {
  /// Percent-encodes `input` under `set`, borrowing when every input byte is in `set`.
  ///
  /// Because every byte in any [`EncodeSet`] is ASCII, a borrowed input is
  /// always valid UTF-8.
  ///
  /// # Panics
  ///
  /// Panics on allocation failure or capacity overflow.
  #[must_use]
  pub fn encode_to_cow(input: &[u8], set: EncodeSet) -> std::borrow::Cow<'_, str> {
    if let Some(first) = input.iter().position(|&b| !set.contains(b)) {
      let cap = encoded_len(input, set).unwrap_or(usize::MAX);
      let mut out = std::string::String::with_capacity(cap);
      if let Some(prefix) = input
        .get(..first)
        .and_then(|bytes| core::str::from_utf8(bytes).ok())
      {
        out.push_str(prefix);
      }
      let _ = write_encoded(input.get(first..).unwrap_or_default(), set, &mut out);
      std::borrow::Cow::Owned(out)
    } else {
      match core::str::from_utf8(input) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => std::borrow::Cow::Borrowed(""),
      }
    }
  }
}

/// Percent-encodes `input` under `set` into a policy-backed [`cower::Cow`],
/// borrowing `input` without writing when every byte is already in `set`.
///
/// Works on bare `no_std` without an allocator for any fixed-capacity or inline
/// policy whose owned string implements [`Default`] and [`core::fmt::Write`]
/// (such as `cower::Heapless<N>`, `cower::ArrayVecPolicy<N>`,
/// `cower::SmolBytesBufferPolicy`, `cower::CompactStrPolicy`, `cower::EcoPolicy`,
/// or `cower::DefaultPolicy` on heap tiers).
///
/// When every byte of `input` is in `set`, this returns `Ok(Cow::borrowed(..))`
/// without touching `P::Owned` (even if `input.len()` exceeds a fixed-capacity
/// policy's capacity).
///
/// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not `{:?}`-log
/// the returned value if `input` carries secrets.
///
/// # Errors
///
/// Returns [`core::fmt::Error`] if `P::Owned` cannot accept the encoded bytes
/// (for example, a fixed-capacity buffer ran out of space).
#[cfg(feature = "cower")]
#[cfg_attr(docsrs, doc(cfg(feature = "cower")))]
pub fn try_encode_to_cower<'a, P>(
  input: &'a [u8],
  set: EncodeSet,
) -> Result<cower::Cow<'a, str, P>, core::fmt::Error>
where
  P: ?Sized,
  str: cower::ToOwned<P>,
  <str as cower::ToOwned<P>>::Owned: Default + core::fmt::Write,
{
  if let Some(first) = input.iter().position(|&b| !set.contains(b)) {
    let mut out = <str as cower::ToOwned<P>>::Owned::default();
    if let Some(prefix) = input
      .get(..first)
      .and_then(|bytes| core::str::from_utf8(bytes).ok())
      && !prefix.is_empty()
    {
      core::fmt::Write::write_str(&mut out, prefix)?;
    }
    write_encoded(input.get(first..).unwrap_or_default(), set, &mut out)?;
    Ok(cower::Cow::owned(out))
  } else {
    let s = match core::str::from_utf8(input) {
      Ok(s) => s,
      Err(_) => "",
    };
    Ok(cower::Cow::borrowed(s))
  }
}

/// Percent-encodes `input` under `set` into an infallible heap-backed [`cower::Cow`],
/// borrowing `input` without allocating when every byte is already in `set`.
///
/// Supports every heap string policy whose owned type implements `From<String>`
/// (including immutable refcounted policies such as `cower::ArcStrPolicy` and
/// `cower::SmolBytesPolicy`, plus zero-copy move on `cower::DefaultPolicy`).
/// For inline-capable policies (`CompactStrPolicy`, `EcoPolicy`), prefer
/// [`try_encode_to_cower`] to avoid an intermediate `String` allocation on short outputs.
///
/// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not `{:?}`-log
/// the returned value if `input` carries secrets.
///
/// # Panics
///
/// Panics on allocation failure or capacity overflow.
#[cfg(all(
  feature = "cower",
  any(feature = "alloc", feature = "std", feature = "no-atomic")
))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(
    feature = "cower",
    any(feature = "alloc", feature = "std", feature = "no-atomic")
  )))
)]
#[must_use]
pub fn encode_to_cower<'a, P>(input: &'a [u8], set: EncodeSet) -> cower::Cow<'a, str, P>
where
  P: ?Sized,
  str: cower::ToOwned<P>,
  <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
{
  match encode_to_cow(input, set) {
    std::borrow::Cow::Borrowed(s) => cower::Cow::borrowed(s),
    std::borrow::Cow::Owned(s) => cower::Cow::owned(s.into()),
  }
}

#[inline]
const fn hex_digit(byte: u8) -> Option<u8> {
  match byte {
    b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
    b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
    b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
    _ => None,
  }
}

#[inline]
fn decode_escape_at(input: &[u8], at: usize) -> Result<u8, DecodeError> {
  let Some(&b1) = input.get(at.saturating_add(1)) else {
    return Err(DecodeError::new(DecodeErrorKind::Truncated, at));
  };
  let Some(hi) = hex_digit(b1) else {
    return Err(DecodeError::new(DecodeErrorKind::NotHex, at));
  };
  let Some(&b2) = input.get(at.saturating_add(2)) else {
    return Err(DecodeError::new(DecodeErrorKind::Truncated, at));
  };
  let Some(lo) = hex_digit(b2) else {
    return Err(DecodeError::new(DecodeErrorKind::NotHex, at));
  };
  Ok(hi.wrapping_mul(16) | lo)
}

/// Returns a streaming percent-decoder over `input` that checks `%XX` escape
/// syntax strictly.
///
/// Accepts both uppercase and lowercase hexadecimal digits, leaves `+`
/// unchanged, and yields one [`Err(DecodeError)`](DecodeError) at the first
/// malformed `%` escape before terminating. Strict validation applies to `%XX`
/// escape syntax only — it does not check component grammar, UTF-8, or reject
/// `%00`. RFC 3986 §7.3: "Note, however, that the `%00` percent-encoding (NUL)
/// may require special handling and should be rejected if the application is
/// not expecting to receive raw data within a component."
#[must_use]
pub fn decode(input: &[u8]) -> PercentDecode<'_> {
  PercentDecode {
    input,
    cursor: 0,
    failed: false,
  }
}

/// Streaming percent-decoding iterator returned by [`decode`].
///
/// Yields `Result<u8, DecodeError>` and implements
/// [`FusedIterator`](core::iter::FusedIterator): after the first `Err`, every
/// subsequent call returns `None`. `Debug` prints `remaining_len` and `failed`
/// only, withholding all input bytes.
#[derive(Clone)]
pub struct PercentDecode<'a> {
  input: &'a [u8],
  cursor: usize,
  failed: bool,
}

impl core::fmt::Debug for PercentDecode<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let remaining_len = if self.failed {
      0
    } else {
      self.input.len().saturating_sub(self.cursor)
    };
    f.debug_struct("PercentDecode")
      .field("remaining_len", &remaining_len)
      .field("failed", &self.failed)
      .finish_non_exhaustive()
  }
}

impl Iterator for PercentDecode<'_> {
  type Item = Result<u8, DecodeError>;

  fn next(&mut self) -> Option<Self::Item> {
    if self.failed {
      return None;
    }
    let &b = self.input.get(self.cursor)?;
    if b == b'%' {
      match decode_escape_at(self.input, self.cursor) {
        Ok(decoded) => {
          self.cursor = self.cursor.saturating_add(3);
          Some(Ok(decoded))
        }
        Err(err) => {
          self.failed = true;
          Some(Err(err))
        }
      }
    } else {
      self.cursor = self.cursor.saturating_add(1);
      Some(Ok(b))
    }
  }

  fn size_hint(&self) -> (usize, Option<usize>) {
    if self.failed {
      (0, Some(0))
    } else {
      (0, Some(self.input.len().saturating_sub(self.cursor)))
    }
  }
}

impl core::iter::FusedIterator for PercentDecode<'_> {}

/// Validates `%XX` percent-escapes in `input` and returns its decoded length in
/// bytes.
///
/// Validation covers `%XX` escape syntax only — it does not check component
/// grammar, UTF-8, or reject `%00`. RFC 3986 §7.3: "Note, however, that the
/// `%00` percent-encoding (NUL) may require special handling and should be
/// rejected if the application is not expecting to receive raw data within a
/// component."
///
/// # Errors
///
/// Returns [`DecodeError`] at the first truncated or non-hex percent-encoding.
pub fn decoded_len(input: &[u8]) -> Result<usize, DecodeError> {
  let mut len: usize = 0;
  for item in decode(input) {
    let _ = item?;
    len = len.saturating_add(1);
  }
  Ok(len)
}

/// Validates `%XX` percent-escapes and percent-decodes `input` into `out`,
/// returning the bytes written.
///
/// Validates all `%XX` escapes before writing anything, so on any error `out`
/// is left untouched. Escape validation covers `%XX` syntax only — it does not
/// check component grammar, UTF-8, or reject `%00`. RFC 3986 §7.3: "Note,
/// however, that the `%00` percent-encoding (NUL) may require special handling
/// and should be rejected if the application is not expecting to receive raw data
/// within a component."
///
/// # Errors
///
/// Returns [`DecodeIntoError::Invalid`] at the first malformed `%` escape, or
/// [`DecodeIntoError::BufferTooSmall`] when `out` is shorter than the decoded
/// length.
pub fn decode_into(input: &[u8], out: &mut [u8]) -> Result<usize, DecodeIntoError> {
  let need = decoded_len(input).map_err(DecodeIntoError::Invalid)?;
  if need > out.len() {
    return Err(DecodeIntoError::BufferTooSmall(BufferTooSmall {
      need,
      have: out.len(),
    }));
  }
  for (slot, item) in out.iter_mut().zip(decode(input)) {
    *slot = item.map_err(DecodeIntoError::Invalid)?;
  }
  Ok(need)
}

cfg_heap! {
  /// Validates and percent-decodes `input` into a `Vec<u8>`.
  ///
  /// # Errors
  ///
  /// Returns [`DecodeError`] at the first malformed `%` escape.
  ///
  /// # Panics
  ///
  /// Panics on allocation failure or capacity overflow.
  pub fn decode_to_vec(input: &[u8]) -> Result<std::vec::Vec<u8>, DecodeError> {
    let need = decoded_len(input)?;
    if need == input.len() {
      return Ok(input.to_vec());
    }
    let mut out = std::vec::Vec::with_capacity(need);
    for item in decode(input) {
      out.push(item?);
    }
    Ok(out)
  }

  /// Validates and percent-decodes `input` as UTF-8, borrowing when `input`
  /// holds no `%` and is already valid UTF-8.
  ///
  /// # Errors
  ///
  /// Returns [`DecodeUtf8Error::Invalid`] on a malformed `%` escape, or
  /// [`DecodeUtf8Error::NotUtf8`] if the input (or its decoded bytes) is not
  /// valid UTF-8.
  ///
  /// # Panics
  ///
  /// Panics on allocation failure or capacity overflow.
  pub fn decode_utf8(input: &[u8]) -> Result<std::borrow::Cow<'_, str>, DecodeUtf8Error> {
    if !input.contains(&b'%') {
      return match core::str::from_utf8(input) {
        Ok(s) => Ok(std::borrow::Cow::Borrowed(s)),
        Err(err) => Err(DecodeUtf8Error::NotUtf8(err)),
      };
    }
    let bytes = decode_to_vec(input).map_err(DecodeUtf8Error::Invalid)?;
    match std::string::String::from_utf8(bytes) {
      Ok(s) => Ok(std::borrow::Cow::Owned(s)),
      Err(err) => Err(DecodeUtf8Error::NotUtf8(err.utf8_error())),
    }
  }
}

/// Strictly percent-decodes `input` into a heap-backed [`cower::Cow<'a, [u8], P>`](cower::Cow),
/// borrowing `input` without allocating when it contains no `%`.
///
/// Note: [`cower::Cow`]'s `Debug` prints the decoded bytes. Do not `{:?}`-log
/// the returned value if `input` carries secrets.
///
/// # Errors
///
/// Returns [`DecodeError`] at the first malformed `%` escape.
///
/// # Panics
///
/// Panics on allocation failure or capacity overflow.
#[cfg(all(
  feature = "cower",
  any(feature = "alloc", feature = "std", feature = "no-atomic")
))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(
    feature = "cower",
    any(feature = "alloc", feature = "std", feature = "no-atomic")
  )))
)]
pub fn decode_to_cower<'a, P>(input: &'a [u8]) -> Result<cower::Cow<'a, [u8], P>, DecodeError>
where
  P: ?Sized,
  [u8]: cower::ToOwned<P>,
  <[u8] as cower::ToOwned<P>>::Owned: From<std::vec::Vec<u8>>,
{
  if !input.contains(&b'%') {
    return Ok(cower::Cow::borrowed(input));
  }
  let bytes = decode_to_vec(input)?;
  Ok(cower::Cow::owned(bytes.into()))
}

/// Strictly percent-decodes `input` as UTF-8 into a heap-backed [`cower::Cow<'a, str, P>`](cower::Cow),
/// borrowing `input` without allocating when it contains no `%`.
///
/// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not `{:?}`-log
/// the returned value if `input` carries secrets.
///
/// # Errors
///
/// Returns [`DecodeUtf8Error::Invalid`] on a malformed `%` escape, or
/// [`DecodeUtf8Error::NotUtf8`] if the input (or decoded bytes) is not valid UTF-8.
///
/// # Panics
///
/// Panics on allocation failure or capacity overflow.
#[cfg(all(
  feature = "cower",
  any(feature = "alloc", feature = "std", feature = "no-atomic")
))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(
    feature = "cower",
    any(feature = "alloc", feature = "std", feature = "no-atomic")
  )))
)]
pub fn decode_utf8_cower<'a, P>(input: &'a [u8]) -> Result<cower::Cow<'a, str, P>, DecodeUtf8Error>
where
  P: ?Sized,
  str: cower::ToOwned<P>,
  <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
{
  match decode_utf8(input)? {
    std::borrow::Cow::Borrowed(s) => Ok(cower::Cow::borrowed(s)),
    std::borrow::Cow::Owned(s) => Ok(cower::Cow::owned(s.into())),
  }
}

/// Malformed percent-encoding encountered while decoding.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct DecodeError {
  kind: DecodeErrorKind,
  at: usize,
}

impl DecodeError {
  pub(crate) const fn new(kind: DecodeErrorKind, at: usize) -> Self {
    Self { kind, at }
  }

  /// Which percent-encoding rule failed.
  pub const fn kind(&self) -> DecodeErrorKind {
    self.kind
  }

  /// The offset of the `%`.
  pub const fn at(&self) -> usize {
    self.at
  }
}

impl core::fmt::Display for DecodeError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write!(f, "{} at byte {}", self.kind.message(), self.at)
  }
}

impl core::error::Error for DecodeError {}

/// Why a percent-encoding escape failed to decode.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum DecodeErrorKind {
  /// Fewer than two bytes follow the `%`, and those that do are HEXDIG. More
  /// input could complete it.
  Truncated,
  /// A byte after the `%` is not HEXDIG.
  NotHex,
}

impl DecodeErrorKind {
  pub(crate) const fn message(self) -> &'static str {
    match self {
      Self::Truncated => "truncated percent-encoding",
      Self::NotHex => "percent-encoding with a non-hex digit",
    }
  }
}

/// Error returned by [`decode_into`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum DecodeIntoError {
  /// Input contained a malformed percent-encoding.
  Invalid(DecodeError),
  /// Output slice was shorter than the decoded byte length.
  BufferTooSmall(BufferTooSmall),
}

impl core::fmt::Display for DecodeIntoError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::Invalid(err) => core::fmt::Display::fmt(err, f),
      Self::BufferTooSmall(err) => core::fmt::Display::fmt(err, f),
    }
  }
}

impl core::error::Error for DecodeIntoError {
  fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
    match self {
      Self::Invalid(err) => Some(err),
      Self::BufferTooSmall(err) => Some(err),
    }
  }
}

cfg_heap! {
  /// Error returned by [`decode_utf8`]. `NotUtf8`'s offsets count decoded bytes, not input bytes.
  #[derive(Debug, Copy, Clone, Eq, PartialEq)]
  pub enum DecodeUtf8Error {
    /// Input contained a malformed percent-encoding.
    Invalid(DecodeError),
    /// Decoded bytes were not valid UTF-8.
    NotUtf8(core::str::Utf8Error),
  }

  impl core::fmt::Display for DecodeUtf8Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
      match self {
        Self::Invalid(err) => core::fmt::Display::fmt(err, f),
        Self::NotUtf8(err) => core::fmt::Display::fmt(err, f),
      }
    }
  }

  impl core::error::Error for DecodeUtf8Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
      match self {
        Self::Invalid(err) => Some(err),
        Self::NotUtf8(err) => Some(err),
      }
    }
  }
}
