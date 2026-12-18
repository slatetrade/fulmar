//! Strict RFC 3987 IRI percent-encoding on `&str`.
//!
//! Unlike [`crate::uri::pct`], which encodes raw `&[u8]` against RFC 3986 ASCII
//! sets, this module encodes UTF-8 `&str` inputs against RFC 3987 §2.2
//! internationalised sets: allowed ASCII bytes and non-bidi `ucschar` scalars
//! (plus `iprivate` in [`IQUERY`]) pass through verbatim, while disallowed ASCII
//! bytes, non-`ucschar` scalars, and all 12 UAX #9 `Bidi_Control` scalars are
//! percent-encoded in uppercase `%HH` per UTF-8 byte.

#[cfg(test)]
mod tests;

use uri_proto::BufferTooSmall;

use crate::{
  class::{decode_str_char, escape_bytes, is_bidi_format_char, is_iprivate, is_ucschar},
  iri::slice_str,
};

/// Which Unicode scalars pass through verbatim in [`encode_into`], [`encode`],
/// and `encode_to_cow`. Every other scalar has its UTF-8 bytes encoded as
/// uppercase `%HH`.
///
/// None of the 12 UAX #9 `Bidi_Control` scalars is ever left unencoded in any
/// set.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct IriEncodeSet {
  ascii: u128,
  allow_iprivate: bool,
}

const fn ascii_mask_from_uri_set(set: uri_proto::pct::EncodeSet) -> u128 {
  let mut mask: u128 = 0;
  let mut b: u8 = 0;
  while b < 128 {
    if set.contains(b)
      && let Some(bit) = 1u128.checked_shl(b as u32)
    {
      mask |= bit;
    }
    b = b.saturating_add(1);
  }
  mask
}

impl IriEncodeSet {
  #[inline]
  const fn contains_ascii(self, byte: u8) -> bool {
    match 1u128.checked_shl(byte as u32) {
      Some(bit) => (self.ascii & bit) != 0,
      None => false,
    }
  }

  /// Returns `true` if `ch` is emitted verbatim under this set rather than
  /// percent-encoded.
  #[inline]
  #[must_use]
  pub const fn contains_char(self, ch: char) -> bool {
    if ch.is_ascii() {
      self.contains_ascii(ch as u8)
    } else {
      (is_ucschar(ch) && !is_bidi_format_char(ch)) || (self.allow_iprivate && is_iprivate(ch))
    }
  }

  /// Returns a stricter set in which ASCII `byte` is always percent-encoded.
  ///
  /// Passing a byte `>= 0x80` returns `self` unchanged.
  #[inline]
  #[must_use]
  pub const fn remove_ascii(self, byte: u8) -> Self {
    if byte >= 0x80 {
      return self;
    }
    match 1u128.checked_shl(byte as u32) {
      Some(bit) => Self {
        ascii: self.ascii & !bit,
        allow_iprivate: self.allow_iprivate,
      },
      None => self,
    }
  }
}

impl core::fmt::Debug for IriEncodeSet {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let mut buf = [0u8; 128];
    let mut len: usize = 0;
    let mut b: u8 = 0;
    while b < 128 {
      if self.contains_ascii(b)
        && let Some(slot) = buf.get_mut(len)
      {
        *slot = b;
        len = len.saturating_add(1);
      }
      b = b.saturating_add(1);
    }
    let ascii = buf
      .get(..len)
      .and_then(|bytes| core::str::from_utf8(bytes).ok())
      .unwrap_or_default();
    f.debug_struct("IriEncodeSet")
      .field("ascii", &ascii)
      .field("allow_iprivate", &self.allow_iprivate)
      .finish()
  }
}

/// RFC 3987 §2.2 `iunreserved` (excluding `Bidi_Control` scalars).
pub const IUNRESERVED: IriEncodeSet = IriEncodeSet {
  ascii: ascii_mask_from_uri_set(uri_proto::pct::EncodeSet::UNRESERVED),
  allow_iprivate: false,
};

/// RFC 3987 §2.2 `iuserinfo` (`iunreserved / sub-delims / ":"`, excluding `Bidi_Control`).
pub const IUSERINFO: IriEncodeSet = IriEncodeSet {
  ascii: ascii_mask_from_uri_set(uri_proto::pct::EncodeSet::USERINFO),
  allow_iprivate: false,
};

/// RFC 3987 §2.2 `ireg-name` (`iunreserved / sub-delims`, excluding `Bidi_Control`).
pub const IREG_NAME: IriEncodeSet = IriEncodeSet {
  ascii: ascii_mask_from_uri_set(uri_proto::pct::EncodeSet::USERINFO.remove(b':')),
  allow_iprivate: false,
};

/// RFC 3987 §2.2 `ipchar` (`iunreserved / sub-delims / ":" / "@"`, excluding `Bidi_Control`).
pub const IPCHAR: IriEncodeSet = IriEncodeSet {
  ascii: ascii_mask_from_uri_set(uri_proto::pct::EncodeSet::PCHAR),
  allow_iprivate: false,
};

/// RFC 3987 §2.2 `ipath` (`ipchar / "/"`, excluding `Bidi_Control`).
pub const IPATH: IriEncodeSet = IriEncodeSet {
  ascii: ascii_mask_from_uri_set(uri_proto::pct::EncodeSet::PATH),
  allow_iprivate: false,
};

/// RFC 3987 §2.2 `iquery` (`ipchar / iprivate / "/" / "?"`, excluding `Bidi_Control`).
pub const IQUERY: IriEncodeSet = IriEncodeSet {
  ascii: ascii_mask_from_uri_set(uri_proto::pct::EncodeSet::QUERY),
  allow_iprivate: true,
};

/// RFC 3987 §2.2 `ifragment` (`ipchar / "/" / "?"`, excluding `Bidi_Control`).
pub const IFRAGMENT: IriEncodeSet = IriEncodeSet {
  ascii: ascii_mask_from_uri_set(uri_proto::pct::EncodeSet::QUERY),
  allow_iprivate: false,
};

/// Returns the encoded byte length of `input` under `set`, or `None` if it
/// overflows `usize`.
#[must_use]
pub fn encoded_len(input: &str, set: IriEncodeSet) -> Option<usize> {
  let bytes = input.as_bytes();
  let mut i: usize = 0;
  let mut escaped_bytes: usize = 0;
  while let Some(&b) = bytes.get(i) {
    if b < 0x80 {
      if !set.contains_ascii(b) {
        escaped_bytes = escaped_bytes.saturating_add(1);
      }
      i = i.saturating_add(1);
    } else if let Some((ch, len)) = decode_str_char(input, i) {
      if !set.contains_char(ch) {
        escaped_bytes = escaped_bytes.saturating_add(len);
      }
      i = i.saturating_add(len);
    } else {
      break;
    }
  }
  escaped_bytes
    .checked_mul(2)
    .and_then(|extra| input.len().checked_add(extra))
}

/// Percent-encodes `input` under `set` into `out`, returning the number of
/// bytes written.
///
/// Computes the required length first, so if `out` is too short nothing is
/// written and [`BufferTooSmall`] is returned with `need` saturated at
/// `usize::MAX`.
///
/// # Errors
///
/// Returns [`BufferTooSmall`] when `out.len()` is less than the encoded length.
pub fn encode_into(
  input: &str,
  set: IriEncodeSet,
  out: &mut [u8],
) -> Result<usize, BufferTooSmall> {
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

  let bytes = input.as_bytes();
  let mut i: usize = 0;
  let mut w: usize = 0;
  while i < bytes.len() {
    let start = i;
    while let Some(&b) = bytes.get(i) {
      if b < 0x80 {
        if !set.contains_ascii(b) {
          break;
        }
        i = i.saturating_add(1);
      } else if let Some((ch, len)) = decode_str_char(input, i) {
        if !set.contains_char(ch) {
          break;
        }
        i = i.saturating_add(len);
      } else {
        break;
      }
    }
    if i > start
      && let Some(chunk) = bytes.get(start..i)
      && let Some(tail) = out.get_mut(w..)
      && let Some((dst, _)) = tail.split_at_mut_checked(chunk.len())
    {
      dst.copy_from_slice(chunk);
      w = w.saturating_add(chunk.len());
    }
    if let Some(&b) = bytes.get(i) {
      let bad_len = if b < 0x80 {
        1
      } else {
        decode_str_char(input, i).map_or(1, |(_, len)| len)
      };
      let bad_end = i.saturating_add(bad_len);
      let bad_bytes = bytes.get(i..bad_end).unwrap_or_default();
      for &eb in bad_bytes {
        let esc = escape_bytes(eb);
        if let Some(tail) = out.get_mut(w..)
          && let Some((dst, _)) = tail.split_at_mut_checked(3)
        {
          dst.copy_from_slice(&esc);
          w = w.saturating_add(3);
        }
      }
      i = bad_end;
    }
  }
  Ok(need)
}

pub(crate) fn write_encoded_str<W: core::fmt::Write>(
  input: &str,
  set: IriEncodeSet,
  out: &mut W,
) -> core::fmt::Result {
  let bytes = input.as_bytes();
  let mut i: usize = 0;
  while i < bytes.len() {
    let start = i;
    while let Some(&b) = bytes.get(i) {
      if b < 0x80 {
        if !set.contains_ascii(b) {
          break;
        }
        i = i.saturating_add(1);
      } else if let Some((ch, len)) = decode_str_char(input, i) {
        if !set.contains_char(ch) {
          break;
        }
        i = i.saturating_add(len);
      } else {
        break;
      }
    }
    if i > start {
      out.write_str(slice_str(input, start, i))?;
    }
    if let Some(&b) = bytes.get(i) {
      let bad_len = if b < 0x80 {
        1
      } else {
        decode_str_char(input, i).map_or(1, |(_, len)| len)
      };
      let bad_end = i.saturating_add(bad_len);
      let bad_bytes = bytes.get(i..bad_end).unwrap_or_default();
      for &eb in bad_bytes {
        let esc = escape_bytes(eb);
        let s = core::str::from_utf8(&esc).map_err(|_| core::fmt::Error)?;
        out.write_str(s)?;
      }
      i = bad_end;
    }
  }
  Ok(())
}

/// Returns a lazy [`Display`](core::fmt::Display) adapter that percent-encodes
/// `input` under `set` with uppercase hex escapes and no allocation.
#[must_use]
pub fn encode(input: &str, set: IriEncodeSet) -> IriPercentEncode<'_> {
  IriPercentEncode { input, set }
}

/// Zero-allocation percent-encoding adapter returned by [`encode`].
///
/// `Display` writes the percent-encoded text into any [`core::fmt::Write`] sink;
/// `Debug` prints `input_len` and `set` only, withholding all input and encoded
/// bytes.
#[derive(Copy, Clone)]
pub struct IriPercentEncode<'a> {
  input: &'a str,
  set: IriEncodeSet,
}

impl core::fmt::Display for IriPercentEncode<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write_encoded_str(self.input, self.set, f)
  }
}

impl core::fmt::Debug for IriPercentEncode<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("IriPercentEncode")
      .field("input_len", &self.input.len())
      .field("set", &self.set)
      .finish_non_exhaustive()
  }
}

/// Percent-encodes `input` under `set`, borrowing without allocating when every
/// scalar in `input` is already allowed by `set`.
///
/// # Panics
///
/// Panics on allocation failure or capacity overflow.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
#[must_use]
pub fn encode_to_cow(input: &str, set: IriEncodeSet) -> std::borrow::Cow<'_, str> {
  let Some(need) = encoded_len(input, set) else {
    return std::borrow::Cow::Owned(std::string::String::new());
  };
  if need == input.len() {
    return std::borrow::Cow::Borrowed(input);
  }
  let mut buf = std::vec![0u8; need];
  let len = encode_into(input, set, &mut buf).unwrap_or(0);
  buf.truncate(len);
  std::borrow::Cow::Owned(std::string::String::from_utf8(buf).unwrap_or_default())
}

#[cfg(feature = "cower")]
fn first_disallowed_offset(input: &str, set: IriEncodeSet) -> Option<usize> {
  let bytes = input.as_bytes();
  let mut i: usize = 0;
  while let Some(&b) = bytes.get(i) {
    if b < 0x80 {
      if !set.contains_ascii(b) {
        return Some(i);
      }
      i = i.saturating_add(1);
    } else if let Some((ch, len)) = decode_str_char(input, i) {
      if !set.contains_char(ch) {
        return Some(i);
      }
      i = i.saturating_add(len);
    } else {
      return Some(i);
    }
  }
  None
}

/// Percent-encodes `input` under `set` into a policy-backed [`cower::Cow`],
/// borrowing `input` without touching `P::Owned` when every scalar is already
/// allowed by `set`.
///
/// Works on bare `no_std` without an allocator for any fixed-capacity or inline
/// policy whose owned string implements [`Default`] and [`core::fmt::Write`]
/// (such as `cower::Heapless<N>`, `cower::ArrayVecPolicy<N>`,
/// `cower::SmolBytesBufferPolicy`, `cower::CompactStrPolicy`, `cower::EcoPolicy`,
/// or `cower::DefaultPolicy` on heap tiers).
///
/// When every scalar of `input` satisfies `set.contains_char(ch)`, this returns
/// `Ok(Cow::borrowed(input))` without touching `P::Owned` (even if `input.len()`
/// exceeds a fixed-capacity policy's capacity).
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
  input: &'a str,
  set: IriEncodeSet,
) -> Result<cower::Cow<'a, str, P>, core::fmt::Error>
where
  P: ?Sized,
  str: cower::ToOwned<P>,
  <str as cower::ToOwned<P>>::Owned: Default + core::fmt::Write,
{
  let Some(first) = first_disallowed_offset(input, set) else {
    return Ok(cower::Cow::borrowed(input));
  };
  let mut out = <str as cower::ToOwned<P>>::Owned::default();
  if first > 0 {
    core::fmt::Write::write_str(&mut out, slice_str(input, 0, first))?;
  }
  write_encoded_str(slice_str(input, first, input.len()), set, &mut out)?;
  Ok(cower::Cow::owned(out))
}

/// Percent-encodes `input` under `set` into an infallible heap-backed
/// [`cower::Cow`], borrowing `input` without allocating when every scalar is
/// already allowed by `set`.
///
/// Supports every heap string policy whose owned type implements `From<String>`
/// (including immutable refcounted policies such as `cower::ArcStrPolicy` and
/// `cower::SmolBytesPolicy`, plus zero-copy move on `cower::DefaultPolicy`).
/// For inline-capable policies (`CompactStrPolicy`, `EcoPolicy`), prefer
/// [`try_encode_to_cower`] to avoid an intermediate `String` allocation on
/// short outputs.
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
pub fn encode_to_cower<'a, P>(input: &'a str, set: IriEncodeSet) -> cower::Cow<'a, str, P>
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
