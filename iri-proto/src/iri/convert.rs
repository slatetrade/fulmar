//! RFC 3987 §3.1 IRI-to-URI mapping and §3.2 URI-to-IRI conversion.

use uri_proto::BufferTooSmall;

use crate::class::{
  decode_utf8_non_ascii, escape_bytes, is_bidi_format_char, is_iprivate, is_ucschar,
  is_unreserved_ascii, parse_pct,
};

use super::{
  FLAG_ASCII, FLAG_AUTHORITY, FLAG_FRAGMENT, FLAG_PORT, FLAG_QUERY, FLAG_SCHEME, FLAG_USERINFO,
  HostKind, Iri, IriRef, ip::is_ipv4, slice_str,
};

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

/// Items that require both `cower` and a heap allocator.
macro_rules! cfg_heap_cower {
  ($($item:item)*) => {
    $(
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
      $item
    )*
  };
}

/// Computes the exact RFC 3987 §3.1 URI byte length, returning `None` on `usize` overflow.
#[inline]
fn checked_uri_len(src: &str, is_ascii: bool) -> Option<usize> {
  if is_ascii {
    return Some(src.len());
  }
  let non_ascii = src.bytes().filter(|b| !b.is_ascii()).count();
  non_ascii
    .checked_mul(2)
    .and_then(|extra| src.len().checked_add(extra))
}

#[inline]
fn uri_len_of(src: &str, is_ascii: bool) -> usize {
  checked_uri_len(src, is_ascii).unwrap_or(usize::MAX)
}

/// Writes RFC 3987 §3.1 URI bytes for `src` into `out`, writing nothing on error.
fn write_uri_bytes(src: &str, is_ascii: bool, out: &mut [u8]) -> Result<usize, BufferTooSmall> {
  let need = uri_len_of(src, is_ascii);
  if out.len() < need {
    return Err(BufferTooSmall {
      need,
      have: out.len(),
    });
  }
  if is_ascii {
    let bytes = src.as_bytes();
    if let Some((dst, _)) = out.split_at_mut_checked(bytes.len()) {
      dst.copy_from_slice(bytes);
    }
    return Ok(bytes.len());
  }
  let bytes = src.as_bytes();
  let mut i: usize = 0;
  let mut w: usize = 0;
  while i < bytes.len() {
    let start = i;
    while let Some(&b) = bytes.get(i) {
      if !b.is_ascii() {
        break;
      }
      i = i.saturating_add(1);
    }
    if i > start
      && let Some(chunk) = bytes.get(start..i)
      && let Some(tail) = out.get_mut(w..)
      && let Some((dst, _)) = tail.split_at_mut_checked(chunk.len())
    {
      dst.copy_from_slice(chunk);
      w = w.saturating_add(chunk.len());
    }
    while let Some(&b) = bytes.get(i) {
      if b.is_ascii() {
        break;
      }
      let esc = escape_bytes(b);
      if let Some(tail) = out.get_mut(w..)
        && let Some((dst, _)) = tail.split_at_mut_checked(3)
      {
        dst.copy_from_slice(&esc);
        w = w.saturating_add(3);
      }
      i = i.saturating_add(1);
    }
  }
  Ok(w)
}

/// Zero-allocation [`Display`](core::fmt::Display) adapter mapping an [`Iri`]
/// or [`IriRef`] to its RFC 3987 §3.1 URI spelling.
///
/// Per RFC 3987 §3.1 Step 1c, UTF-8 input is not Unicode-normalized; every
/// non-ASCII byte is emitted as an uppercase `%HH` triplet and ASCII bytes are
/// written verbatim. `Debug` prints lengths and the ASCII flag only, withholding
/// every IRI and URI byte.
#[derive(Copy, Clone)]
pub struct MappedToUri<'a> {
  src: &'a str,
  is_ascii: bool,
}

/// Writes the RFC 3987 §3.1 URI spelling of `src` directly to `out`.
fn write_uri_fmt<W: core::fmt::Write>(src: &str, is_ascii: bool, out: &mut W) -> core::fmt::Result {
  if is_ascii {
    return out.write_str(src);
  }
  let bytes = src.as_bytes();
  let mut i: usize = 0;
  let mut buf = [0u8; 63];
  while i < bytes.len() {
    let start = i;
    while let Some(&b) = bytes.get(i) {
      if !b.is_ascii() {
        break;
      }
      i = i.saturating_add(1);
    }
    if i > start {
      out.write_str(slice_str(src, start, i))?;
    }
    let mut w: usize = 0;
    while let Some(&b) = bytes.get(i) {
      if b.is_ascii() {
        break;
      }
      let esc = escape_bytes(b);
      if let Some(tail) = buf.get_mut(w..)
        && let Some((dst, _)) = tail.split_at_mut_checked(3)
      {
        dst.copy_from_slice(&esc);
        w = w.saturating_add(3);
      }
      i = i.saturating_add(1);
      if w == buf.len() {
        let s =
          core::str::from_utf8(buf.get(..w).unwrap_or_default()).map_err(|_| core::fmt::Error)?;
        out.write_str(s)?;
        w = 0;
      }
    }
    if w > 0 {
      let s =
        core::str::from_utf8(buf.get(..w).unwrap_or_default()).map_err(|_| core::fmt::Error)?;
      out.write_str(s)?;
    }
  }
  Ok(())
}

impl core::fmt::Display for MappedToUri<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write_uri_fmt(self.src, self.is_ascii, f)
  }
}

impl core::fmt::Debug for MappedToUri<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("MappedToUri")
      .field("iri_len", &self.src.len())
      .field("uri_len", &uri_len_of(self.src, self.is_ascii))
      .field("is_ascii", &self.is_ascii)
      .finish_non_exhaustive()
  }
}

/// O(1)-stack, zero-backtracking streaming percent-decoder shared by RFC 3987
/// §3.2 URI-to-IRI conversion and §5.3 normalisation / `eq_normalized`.
///
/// Decodes ASCII `unreserved` bytes and strictly legal RFC 3629 UTF-8 sequences
/// whose scalar is `ucschar` (excluding all 12 UAX #9 `Bidi_Control` scalars),
/// plus `iprivate` when `allow_iprivate` is `true` (§3.2 `iquery` only). All
/// other percent-encoded octets are re-emitted as uppercase `%HH`.
#[derive(Copy, Clone)]
pub(crate) struct NormalizedIriBytes<'a> {
  src: &'a [u8],
  pos: usize,
  pending: [u8; 12],
  pending_idx: u8,
  pending_len: u8,
  allow_iprivate: bool,
  ascii_lower: bool,
}

impl<'a> NormalizedIriBytes<'a> {
  #[inline]
  pub(crate) const fn new(src: &'a [u8], allow_iprivate: bool, ascii_lower: bool) -> Self {
    Self {
      src,
      pos: 0,
      pending: [0; 12],
      pending_idx: 0,
      pending_len: 0,
      allow_iprivate,
      ascii_lower,
    }
  }

  #[inline]
  fn push_pending_escape(&mut self, b: u8, at: usize) {
    let esc = escape_bytes(b);
    if let Some(tail) = self.pending.get_mut(at..)
      && let Some((dst, _)) = tail.split_at_mut_checked(3)
    {
      dst.copy_from_slice(&esc);
    }
  }
}

impl Iterator for NormalizedIriBytes<'_> {
  type Item = u8;

  fn next(&mut self) -> Option<u8> {
    if self.pending_idx < self.pending_len {
      let b = self.pending.get(usize::from(self.pending_idx)).copied()?;
      self.pending_idx = self.pending_idx.saturating_add(1);
      return Some(b);
    }
    self.pending_idx = 0;
    self.pending_len = 0;

    let &b = self.src.get(self.pos)?;
    if b != b'%' {
      self.pos = self.pos.saturating_add(1);
      return Some(if self.ascii_lower {
        b.to_ascii_lowercase()
      } else {
        b
      });
    }

    let Some(val0) = parse_pct(self.src, self.pos) else {
      self.pos = self.pos.saturating_add(1);
      return Some(b'%');
    };

    // Case 3a: ASCII octet.
    if val0 < 0x80 {
      self.pos = self.pos.saturating_add(3);
      if is_unreserved_ascii(val0) {
        return Some(if self.ascii_lower {
          val0.to_ascii_lowercase()
        } else {
          val0
        });
      }
      self.push_pending_escape(val0, 0);
      self.pending_idx = 1;
      self.pending_len = 3;
      return Some(b'%');
    }

    // Case 3b: candidate non-ASCII UTF-8 lead byte.
    let want: u8 = match val0 {
      0xC2..=0xDF => 2,
      0xE0..=0xEF => 3,
      0xF0..=0xF4 => 4,
      // Case 3c: invalid UTF-8 lead byte (0x80..=0xC1, 0xF5..=0xFF).
      _ => {
        self.pos = self.pos.saturating_add(3);
        self.push_pending_escape(val0, 0);
        self.pending_idx = 1;
        self.pending_len = 3;
        return Some(b'%');
      }
    };

    let mut raw = [val0, 0, 0, 0];
    let mut collected: u8 = 1;
    self.pos = self.pos.saturating_add(3);

    while collected < want {
      let Some(bk) = parse_pct(self.src, self.pos) else {
        break;
      };
      if (bk & 0xC0) != 0x80 {
        break;
      }
      if let Some(slot) = raw.get_mut(usize::from(collected)) {
        *slot = bk;
      }
      collected = collected.saturating_add(1);
      self.pos = self.pos.saturating_add(3);
    }

    if collected == want
      && let Some((ch, len)) =
        decode_utf8_non_ascii(raw.get(..usize::from(want)).unwrap_or_default())
      && len == usize::from(want)
    {
      let decode_ok =
        (is_ucschar(ch) && !is_bidi_format_char(ch)) || (self.allow_iprivate && is_iprivate(ch));
      if decode_ok {
        if let Some(src_bytes) = raw.get(..len)
          && let Some((dst, _)) = self.pending.split_at_mut_checked(src_bytes.len())
        {
          dst.copy_from_slice(src_bytes);
        }
        self.pending_idx = 1;
        self.pending_len = want;
        return Some(val0);
      }
    }

    // Rejected UTF-8 sequence, overlong, surrogate, disallowed scalar, or bidi control:
    // re-emit every collected octet as uppercase `%HH`.
    let mut j: u8 = 0;
    while j < collected {
      let byte = raw.get(usize::from(j)).copied().unwrap_or(0);
      self.push_pending_escape(byte, usize::from(j).saturating_mul(3));
      j = j.saturating_add(1);
    }
    self.pending_idx = 1;
    self.pending_len = collected.saturating_mul(3);
    Some(b'%')
  }
}

#[inline]
fn stream_write(
  out: &mut [u8],
  w: &mut usize,
  src: &[u8],
  allow_iprivate: bool,
  is_ascii: &mut bool,
) {
  for b in NormalizedIriBytes::new(src, allow_iprivate, false) {
    if !b.is_ascii() {
      *is_ascii = false;
    }
    if let Some(slot) = out.get_mut(*w) {
      *slot = b;
      *w = w.saturating_add(1);
    }
  }
}

#[inline]
fn push_byte(out: &mut [u8], w: &mut usize, b: u8) {
  if let Some(slot) = out.get_mut(*w) {
    *slot = b;
    *w = w.saturating_add(1);
  }
}

#[inline]
fn push_bytes(out: &mut [u8], w: &mut usize, bytes: &[u8]) {
  if !bytes.is_empty()
    && let Some(tail) = out.get_mut(*w..)
    && let Some((dst, _)) = tail.split_at_mut_checked(bytes.len())
  {
    dst.copy_from_slice(bytes);
    *w = w.saturating_add(bytes.len());
  }
}

#[cfg(any(
  feature = "cower",
  feature = "alloc",
  feature = "std",
  feature = "no-atomic"
))]
#[inline]
fn component_unchanged(src: &str, allow_iprivate: bool) -> bool {
  let bytes = src.as_bytes();
  if !bytes.contains(&b'%') {
    return true;
  }
  NormalizedIriBytes::new(bytes, allow_iprivate, false).eq(bytes.iter().copied())
}

/// Returns `true` if RFC 3987 §3.2 conversion of `uri` emits bytes identical to `uri.as_str()`.
#[cfg(any(
  feature = "cower",
  feature = "alloc",
  feature = "std",
  feature = "no-atomic"
))]
pub(crate) fn from_uri_is_unchanged(uri: uri_proto::UriRef<'_>) -> bool {
  if !uri.as_str().as_bytes().contains(&b'%') {
    return true;
  }
  if let Some(auth) = uri.authority() {
    if let Some(ui) = auth.userinfo()
      && !component_unchanged(ui, false)
    {
      return false;
    }
    if let uri_proto::Host::RegName(h) = auth.host()
      && !component_unchanged(h, false)
    {
      return false;
    }
  }
  if !component_unchanged(uri.path(), false) {
    return false;
  }
  if let Some(q) = uri.query()
    && !component_unchanged(q, true)
  {
    return false;
  }
  if let Some(f) = uri.fragment()
    && !component_unchanged(f, false)
  {
    return false;
  }
  true
}

#[cfg(feature = "cower")]
fn write_normalized_iri_str<W: core::fmt::Write>(
  src: &str,
  allow_iprivate: bool,
  out: &mut W,
) -> core::fmt::Result {
  if !src.as_bytes().contains(&b'%') {
    return out.write_str(src);
  }
  let mut iter = NormalizedIriBytes::new(src.as_bytes(), allow_iprivate, false);
  let mut buf = [0u8; 64];
  let mut w: usize = 0;
  while let Some(b0) = iter.next() {
    let need: usize = if b0 < 0x80 {
      1
    } else if b0 < 0xE0 {
      2
    } else if b0 < 0xF0 {
      3
    } else {
      4
    };
    if w.saturating_add(need) > buf.len() {
      let s =
        core::str::from_utf8(buf.get(..w).unwrap_or_default()).map_err(|_| core::fmt::Error)?;
      out.write_str(s)?;
      w = 0;
    }
    if let Some(slot) = buf.get_mut(w) {
      *slot = b0;
      w = w.saturating_add(1);
    }
    let mut rem = need.saturating_sub(1);
    while rem > 0 {
      let Some(bk) = iter.next() else {
        return Err(core::fmt::Error);
      };
      if let Some(slot) = buf.get_mut(w) {
        *slot = bk;
        w = w.saturating_add(1);
      }
      rem = rem.saturating_sub(1);
    }
  }
  if w > 0 {
    let s = core::str::from_utf8(buf.get(..w).unwrap_or_default()).map_err(|_| core::fmt::Error)?;
    out.write_str(s)?;
  }
  Ok(())
}

#[cfg(feature = "cower")]
fn write_from_uri_fmt<W: core::fmt::Write>(
  uri: uri_proto::UriRef<'_>,
  out: &mut W,
) -> core::fmt::Result {
  if let Some(scheme) = uri.scheme() {
    out.write_str(scheme)?;
    out.write_str(":")?;
  }
  if let Some(auth) = uri.authority() {
    out.write_str("//")?;
    if let Some(ui) = auth.userinfo() {
      write_normalized_iri_str(ui, false, out)?;
      out.write_str("@")?;
    }
    match auth.host() {
      uri_proto::Host::RegName(h) => write_normalized_iri_str(h, false, out)?,
      uri_proto::Host::Ipv4(_) | uri_proto::Host::Ipv6(_) | uri_proto::Host::IpvFuture(_) => {
        out.write_str(auth.host_str())?;
      }
    }
    if let Some(port) = auth.port_str() {
      out.write_str(":")?;
      out.write_str(port)?;
    }
  }
  write_normalized_iri_str(uri.path(), false, out)?;
  if let Some(q) = uri.query() {
    out.write_str("?")?;
    write_normalized_iri_str(q, true, out)?;
  }
  if let Some(f) = uri.fragment() {
    out.write_str("#")?;
    write_normalized_iri_str(f, false, out)?;
  }
  Ok(())
}

impl<'a> IriRef<'a> {
  /// Returns this reference as a [`uri_proto::UriRef`] without copying when it
  /// is already pure US-ASCII, or `None` if it contains any non-ASCII scalar.
  #[must_use]
  pub fn as_uri(&self) -> Option<uri_proto::UriRef<'a>> {
    if !self.is_ascii() {
      return None;
    }
    uri_proto::UriRef::parse(self.as_str()).ok()
  }

  /// Exact byte length of this reference after RFC 3987 §3.1 IRI-to-URI mapping,
  /// saturated at `usize::MAX` on overflow.
  #[must_use]
  pub fn uri_len(&self) -> usize {
    uri_len_of(self.src, self.is_ascii())
  }

  /// Returns a zero-allocation [`Display`](core::fmt::Display) adapter that
  /// formats this reference as an RFC 3986 URI-reference per RFC 3987 §3.1.
  #[must_use]
  pub const fn to_uri(&self) -> MappedToUri<'a> {
    MappedToUri {
      src: self.src,
      is_ascii: self.is_ascii(),
    }
  }

  /// Writes the RFC 3987 §3.1 URI-reference spelling into `out` in a single pass,
  /// returning the number of bytes written.
  ///
  /// Writes nothing to `out` on error.
  ///
  /// # Errors
  ///
  /// Returns [`BufferTooSmall`] if `out.len()` is less than [`Self::uri_len`].
  pub fn write_uri_into(&self, out: &mut [u8]) -> Result<usize, BufferTooSmall> {
    write_uri_bytes(self.src, self.is_ascii(), out)
  }

  /// Maps this reference to a validated [`uri_proto::UriRef`] written into `out`
  /// per RFC 3987 §3.1.
  ///
  /// Writes nothing to `out` on error.
  ///
  /// # Errors
  ///
  /// Returns [`BufferTooSmall`] if `out.len()` is less than [`Self::uri_len`].
  pub fn to_uri_into<'out>(
    &self,
    out: &'out mut [u8],
  ) -> Result<uri_proto::UriRef<'out>, BufferTooSmall> {
    let len = self.write_uri_into(out)?;
    let parsed = out
      .get(..len)
      .and_then(|bytes| core::str::from_utf8(bytes).ok())
      .and_then(|s| uri_proto::UriRef::parse(s).ok());
    match parsed {
      Some(uri) => Ok(uri),
      None => Err(BufferTooSmall {
        need: usize::MAX,
        have: out.len(),
      }),
    }
  }

  cfg_heap! {
    /// Maps this reference to an owned RFC 3986 URI-reference string per RFC 3987 §3.1.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn to_uri_string(&self) -> std::string::String {
      if self.is_ascii() {
        return std::string::String::from(self.src);
      }
      let need = self.uri_len();
      let mut buf = std::vec![0u8; need];
      let len = self.write_uri_into(&mut buf).unwrap_or(0);
      buf.truncate(len);
      std::string::String::from_utf8(buf).unwrap_or_default()
    }

    /// Maps this reference to an RFC 3986 URI-reference per RFC 3987 §3.1,
    /// borrowing without allocating when [`Self::is_ascii`] is `true`.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn to_uri_cow(&self) -> std::borrow::Cow<'a, str> {
      if self.is_ascii() {
        std::borrow::Cow::Borrowed(self.src)
      } else {
        std::borrow::Cow::Owned(self.to_uri_string())
      }
    }
  }

  /// Maps this reference to an RFC 3986 URI-reference inside a policy-backed
  /// [`cower::Cow`], borrowing without touching `P::Owned` when
  /// [`Self::is_ascii`] is `true` and writing directly into `P::Owned`
  /// otherwise.
  ///
  /// Works on bare `no_std` without an allocator for any policy whose owned
  /// string implements [`Default`] and [`core::fmt::Write`].
  ///
  /// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not
  /// `{:?}`-log the returned value if this reference carries secrets.
  ///
  /// # Errors
  ///
  /// Returns [`core::fmt::Error`] if `P::Owned` cannot accept the mapped URI
  /// bytes (for example, a fixed-capacity buffer ran out of space).
  #[cfg(feature = "cower")]
  #[cfg_attr(docsrs, doc(cfg(feature = "cower")))]
  pub fn try_to_uri_cower<P>(&self) -> Result<cower::Cow<'a, str, P>, core::fmt::Error>
  where
    P: ?Sized,
    str: cower::ToOwned<P>,
    <str as cower::ToOwned<P>>::Owned: Default + core::fmt::Write,
  {
    if self.is_ascii() {
      return Ok(cower::Cow::borrowed(self.src));
    }
    let mut out = <str as cower::ToOwned<P>>::Owned::default();
    write_uri_fmt(self.src, false, &mut out)?;
    Ok(cower::Cow::owned(out))
  }

  cfg_heap_cower! {
    /// Maps this reference to an RFC 3986 URI-reference inside an infallible
    /// heap-backed [`cower::Cow`], borrowing without allocating when
    /// [`Self::is_ascii`] is `true`.
    ///
    /// Supports every heap string policy whose owned type implements
    /// `From<String>`. For inline-capable policies, prefer
    /// [`Self::try_to_uri_cower`] to avoid an intermediate `String` on short
    /// outputs.
    ///
    /// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not
    /// `{:?}`-log the returned value if this reference carries secrets.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn to_uri_cower<P>(&self) -> cower::Cow<'a, str, P>
    where
      P: ?Sized,
      str: cower::ToOwned<P>,
      <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
    {
      if self.is_ascii() {
        cower::Cow::borrowed(self.src)
      } else {
        cower::Cow::owned(self.to_uri_string().into())
      }
    }
  }
}

impl IriRef<'_> {
  /// Exact byte length of `uri` after RFC 3987 §3.2 URI-to-IRI conversion.
  ///
  /// Always `<= uri.as_str().len()`.
  #[must_use]
  pub fn from_uri_len(uri: uri_proto::UriRef<'_>) -> usize {
    if !uri.as_str().as_bytes().contains(&b'%') {
      return uri.as_str().len();
    }
    let mut total: usize = 0;
    if let Some(s) = uri.scheme() {
      total = total.saturating_add(s.len()).saturating_add(1);
    }
    if let Some(auth) = uri.authority() {
      total = total.saturating_add(2);
      if let Some(ui) = auth.userinfo() {
        let len = NormalizedIriBytes::new(ui.as_bytes(), false, false).count();
        total = total.saturating_add(len).saturating_add(1);
      }
      match auth.host() {
        uri_proto::Host::RegName(h) => {
          let len = NormalizedIriBytes::new(h.as_bytes(), false, false).count();
          total = total.saturating_add(len);
        }
        uri_proto::Host::Ipv4(_) | uri_proto::Host::Ipv6(_) | uri_proto::Host::IpvFuture(_) => {
          total = total.saturating_add(auth.host_str().len());
        }
      }
      if let Some(p) = auth.port_str() {
        total = total.saturating_add(1).saturating_add(p.len());
      }
    }
    let path_len = NormalizedIriBytes::new(uri.path().as_bytes(), false, false).count();
    total = total.saturating_add(path_len);
    if let Some(q) = uri.query() {
      let q_len = NormalizedIriBytes::new(q.as_bytes(), true, false).count();
      total = total.saturating_add(1).saturating_add(q_len);
    }
    if let Some(f) = uri.fragment() {
      let f_len = NormalizedIriBytes::new(f.as_bytes(), false, false).count();
      total = total.saturating_add(1).saturating_add(f_len);
    }
    total
  }

  /// Converts an RFC 3986 URI-reference into an [`IriRef`] written into `out`
  /// per RFC 3987 §3.2 in a single pass with zero re-parse.
  ///
  /// Decodes ASCII `unreserved` percent-escapes and strictly legal RFC 3629
  /// UTF-8 sequences representing `ucschar` (excluding all 12 UAX #9
  /// `Bidi_Control` scalars), plus `iprivate` in `iquery` only. All reserved,
  /// disallowed, invalid/overlong/surrogate UTF-8, and bidi octets remain
  /// percent-encoded with uppercase hex. Re-classifies `RegName` as `Ipv4` if
  /// percent-decoding produces a valid `IPv4address`.
  ///
  /// Writes nothing to `out` on error.
  ///
  /// # Errors
  ///
  /// Returns [`BufferTooSmall`] if `out.len()` is less than [`Self::from_uri_len`].
  pub fn from_uri_into<'out>(
    uri: uri_proto::UriRef<'_>,
    out: &'out mut [u8],
  ) -> Result<IriRef<'out>, BufferTooSmall> {
    let need = Self::from_uri_len(uri);
    if out.len() < need {
      return Err(BufferTooSmall {
        need,
        have: out.len(),
      });
    }

    let mut w: usize = 0;
    let mut flags: u8 = 0;
    let mut scheme_end: usize = 0;
    let mut authority_end: usize = 0;
    let mut userinfo_at: usize = 0;
    let mut port_colon: usize = 0;
    let mut host_kind = HostKind::None;
    let mut is_ascii = true;

    if let Some(scheme) = uri.scheme() {
      flags |= FLAG_SCHEME;
      push_bytes(out, &mut w, scheme.as_bytes());
      scheme_end = w;
      push_byte(out, &mut w, b':');
    }

    if let Some(auth) = uri.authority() {
      flags |= FLAG_AUTHORITY;
      push_bytes(out, &mut w, b"//");
      if let Some(ui) = auth.userinfo() {
        flags |= FLAG_USERINFO;
        stream_write(out, &mut w, ui.as_bytes(), false, &mut is_ascii);
        userinfo_at = w;
        push_byte(out, &mut w, b'@');
      }
      match auth.host() {
        uri_proto::Host::Ipv4(h) => {
          push_bytes(out, &mut w, h.as_bytes());
          host_kind = HostKind::Ipv4;
        }
        uri_proto::Host::Ipv6(_) => {
          push_bytes(out, &mut w, auth.host_str().as_bytes());
          host_kind = HostKind::Ipv6;
        }
        uri_proto::Host::IpvFuture(_) => {
          push_bytes(out, &mut w, auth.host_str().as_bytes());
          host_kind = HostKind::IpvFuture;
        }
        uri_proto::Host::RegName(h) => {
          let host_start = w;
          let mut host_is_ascii = true;
          stream_write(out, &mut w, h.as_bytes(), false, &mut host_is_ascii);
          is_ascii &= host_is_ascii;
          let host_end = w;
          host_kind = if host_is_ascii && is_ipv4(out.get(host_start..host_end).unwrap_or_default())
          {
            HostKind::Ipv4
          } else {
            HostKind::RegName
          };
        }
      }
      if let Some(port) = auth.port_str() {
        flags |= FLAG_PORT;
        port_colon = w;
        push_byte(out, &mut w, b':');
        push_bytes(out, &mut w, port.as_bytes());
      }
      authority_end = w;
    }

    stream_write(out, &mut w, uri.path().as_bytes(), false, &mut is_ascii);
    let path_end = w;

    let query_end = if let Some(q) = uri.query() {
      flags |= FLAG_QUERY;
      push_byte(out, &mut w, b'?');
      stream_write(out, &mut w, q.as_bytes(), true, &mut is_ascii);
      w
    } else {
      path_end
    };

    if let Some(f) = uri.fragment() {
      flags |= FLAG_FRAGMENT;
      push_byte(out, &mut w, b'#');
      stream_write(out, &mut w, f.as_bytes(), false, &mut is_ascii);
    }

    if is_ascii {
      flags |= FLAG_ASCII;
    }

    let Ok(src) = core::str::from_utf8(out.get(..w).unwrap_or_default()) else {
      return Err(BufferTooSmall {
        need: usize::MAX,
        have: out.len(),
      });
    };

    Ok(IriRef {
      src,
      scheme_end,
      authority_end,
      userinfo_at,
      port_colon,
      path_end,
      query_end,
      flags,
      host_kind,
    })
  }

  cfg_heap! {
    /// Converts `uri` to an owned RFC 3987 IRI-reference string per §3.2.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn from_uri_string(uri: uri_proto::UriRef<'_>) -> std::string::String {
      let need = Self::from_uri_len(uri);
      let mut buf = std::vec![0u8; need];
      let len = Self::from_uri_into(uri, &mut buf)
        .map(|iri| iri.as_str().len())
        .unwrap_or(0);
      buf.truncate(len);
      std::string::String::from_utf8(buf).unwrap_or_default()
    }

    /// Converts `uri` to an RFC 3987 IRI-reference per §3.2, borrowing without
    /// allocating when no percent-escape changes.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn from_uri_cow<'u>(uri: uri_proto::UriRef<'u>) -> std::borrow::Cow<'u, str> {
      if from_uri_is_unchanged(uri) {
        std::borrow::Cow::Borrowed(uri.as_str())
      } else {
        std::borrow::Cow::Owned(Self::from_uri_string(uri))
      }
    }
  }

  /// Converts `uri` to an RFC 3987 IRI-reference inside a policy-backed
  /// [`cower::Cow`] per §3.2, borrowing without touching `P::Owned` when no
  /// percent-escape changes and writing directly into `P::Owned` otherwise.
  ///
  /// Works on bare `no_std` without an allocator for any policy whose owned
  /// string implements [`Default`] and [`core::fmt::Write`].
  ///
  /// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not
  /// `{:?}`-log the returned value if `uri` carries secrets.
  ///
  /// # Errors
  ///
  /// Returns [`core::fmt::Error`] if `P::Owned` cannot accept the converted IRI
  /// bytes (for example, a fixed-capacity buffer ran out of space).
  #[cfg(feature = "cower")]
  #[cfg_attr(docsrs, doc(cfg(feature = "cower")))]
  pub fn try_from_uri_cower<'u, P>(
    uri: uri_proto::UriRef<'u>,
  ) -> Result<cower::Cow<'u, str, P>, core::fmt::Error>
  where
    P: ?Sized,
    str: cower::ToOwned<P>,
    <str as cower::ToOwned<P>>::Owned: Default + core::fmt::Write,
  {
    if from_uri_is_unchanged(uri) {
      return Ok(cower::Cow::borrowed(uri.as_str()));
    }
    let mut out = <str as cower::ToOwned<P>>::Owned::default();
    write_from_uri_fmt(uri, &mut out)?;
    Ok(cower::Cow::owned(out))
  }

  cfg_heap_cower! {
    /// Converts `uri` to an RFC 3987 IRI-reference inside an infallible
    /// heap-backed [`cower::Cow`] per §3.2, borrowing without allocating when
    /// no percent-escape changes.
    ///
    /// Supports every heap string policy whose owned type implements
    /// `From<String>`. For inline-capable policies, prefer
    /// [`Self::try_from_uri_cower`] to avoid an intermediate `String` on short
    /// outputs.
    ///
    /// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not
    /// `{:?}`-log the returned value if `uri` carries secrets.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn from_uri_cower<'u, P>(uri: uri_proto::UriRef<'u>) -> cower::Cow<'u, str, P>
    where
      P: ?Sized,
      str: cower::ToOwned<P>,
      <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
    {
      if from_uri_is_unchanged(uri) {
        cower::Cow::borrowed(uri.as_str())
      } else {
        cower::Cow::owned(Self::from_uri_string(uri).into())
      }
    }
  }
}

impl<'a> Iri<'a> {
  /// Returns this IRI as a [`uri_proto::Uri`] without copying when it is
  /// already pure US-ASCII, or `None` if it contains any non-ASCII scalar.
  #[must_use]
  pub fn as_uri(&self) -> Option<uri_proto::Uri<'a>> {
    if !self.is_ascii() {
      return None;
    }
    uri_proto::Uri::parse(self.as_str()).ok()
  }

  /// Exact byte length of this IRI after RFC 3987 §3.1 IRI-to-URI mapping,
  /// saturated at `usize::MAX` on overflow.
  #[must_use]
  pub fn uri_len(&self) -> usize {
    self.inner.uri_len()
  }

  /// Returns a zero-allocation [`Display`](core::fmt::Display) adapter that
  /// formats this IRI as an RFC 3986 URI per RFC 3987 §3.1.
  #[must_use]
  pub const fn to_uri(&self) -> MappedToUri<'a> {
    self.inner.to_uri()
  }

  /// Writes the RFC 3987 §3.1 URI spelling into `out` in a single pass,
  /// returning the number of bytes written.
  ///
  /// Writes nothing to `out` on error.
  ///
  /// # Errors
  ///
  /// Returns [`BufferTooSmall`] if `out.len()` is less than [`Self::uri_len`].
  pub fn write_uri_into(&self, out: &mut [u8]) -> Result<usize, BufferTooSmall> {
    self.inner.write_uri_into(out)
  }

  /// Maps this IRI to a validated [`uri_proto::Uri`] written into `out` per
  /// RFC 3987 §3.1.
  ///
  /// Writes nothing to `out` on error.
  ///
  /// # Errors
  ///
  /// Returns [`BufferTooSmall`] if `out.len()` is less than [`Self::uri_len`].
  pub fn to_uri_into<'out>(
    &self,
    out: &'out mut [u8],
  ) -> Result<uri_proto::Uri<'out>, BufferTooSmall> {
    let len = self.write_uri_into(out)?;
    let parsed = out
      .get(..len)
      .and_then(|bytes| core::str::from_utf8(bytes).ok())
      .and_then(|s| uri_proto::Uri::parse(s).ok());
    match parsed {
      Some(uri) => Ok(uri),
      None => Err(BufferTooSmall {
        need: usize::MAX,
        have: out.len(),
      }),
    }
  }

  cfg_heap! {
    /// Maps this IRI to an owned RFC 3986 URI string per RFC 3987 §3.1.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn to_uri_string(&self) -> std::string::String {
      self.inner.to_uri_string()
    }

    /// Maps this IRI to an RFC 3986 URI per RFC 3987 §3.1, borrowing without
    /// allocating when [`Self::is_ascii`] is `true`.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn to_uri_cow(&self) -> std::borrow::Cow<'a, str> {
      self.inner.to_uri_cow()
    }
  }

  /// Maps this IRI to an RFC 3986 URI inside a policy-backed [`cower::Cow`],
  /// borrowing without touching `P::Owned` when [`Self::is_ascii`] is `true`
  /// and writing directly into `P::Owned` otherwise.
  ///
  /// Works on bare `no_std` without an allocator for any policy whose owned
  /// string implements [`Default`] and [`core::fmt::Write`].
  ///
  /// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not
  /// `{:?}`-log the returned value if this IRI carries secrets.
  ///
  /// # Errors
  ///
  /// Returns [`core::fmt::Error`] if `P::Owned` cannot accept the mapped URI
  /// bytes (for example, a fixed-capacity buffer ran out of space).
  #[cfg(feature = "cower")]
  #[cfg_attr(docsrs, doc(cfg(feature = "cower")))]
  pub fn try_to_uri_cower<P>(&self) -> Result<cower::Cow<'a, str, P>, core::fmt::Error>
  where
    P: ?Sized,
    str: cower::ToOwned<P>,
    <str as cower::ToOwned<P>>::Owned: Default + core::fmt::Write,
  {
    self.inner.try_to_uri_cower()
  }

  cfg_heap_cower! {
    /// Maps this IRI to an RFC 3986 URI inside an infallible heap-backed
    /// [`cower::Cow`], borrowing without allocating when [`Self::is_ascii`] is
    /// `true`.
    ///
    /// Supports every heap string policy whose owned type implements
    /// `From<String>`. For inline-capable policies, prefer
    /// [`Self::try_to_uri_cower`] to avoid an intermediate `String` on short
    /// outputs.
    ///
    /// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not
    /// `{:?}`-log the returned value if this IRI carries secrets.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn to_uri_cower<P>(&self) -> cower::Cow<'a, str, P>
    where
      P: ?Sized,
      str: cower::ToOwned<P>,
      <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
    {
      self.inner.to_uri_cower()
    }
  }
}

impl Iri<'_> {
  /// Exact byte length of `uri` after RFC 3987 §3.2 URI-to-IRI conversion.
  ///
  /// Always `<= uri.as_str().len()`.
  #[must_use]
  pub fn from_uri_len(uri: uri_proto::Uri<'_>) -> usize {
    let ur: uri_proto::UriRef<'_> = uri.into();
    IriRef::from_uri_len(ur)
  }

  /// Converts an RFC 3986 URI into an [`Iri`] written into `out` per RFC 3987
  /// §3.2 in a single pass with zero re-parse.
  ///
  /// Writes nothing to `out` on error.
  ///
  /// # Errors
  ///
  /// Returns [`BufferTooSmall`] if `out.len()` is less than [`Self::from_uri_len`].
  pub fn from_uri_into<'out>(
    uri: uri_proto::Uri<'_>,
    out: &'out mut [u8],
  ) -> Result<Iri<'out>, BufferTooSmall> {
    let ur: uri_proto::UriRef<'_> = uri.into();
    IriRef::from_uri_into(ur, out).map(|inner| Iri { inner })
  }

  cfg_heap! {
    /// Converts `uri` to an owned RFC 3987 IRI string per §3.2.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn from_uri_string(uri: uri_proto::Uri<'_>) -> std::string::String {
      let ur: uri_proto::UriRef<'_> = uri.into();
      IriRef::from_uri_string(ur)
    }

    /// Converts `uri` to an RFC 3987 IRI per §3.2, borrowing without allocating
    /// when no percent-escape changes.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn from_uri_cow<'u>(uri: uri_proto::Uri<'u>) -> std::borrow::Cow<'u, str> {
      let ur: uri_proto::UriRef<'u> = uri.into();
      IriRef::from_uri_cow(ur)
    }
  }

  /// Converts `uri` to an RFC 3987 IRI inside a policy-backed [`cower::Cow`]
  /// per §3.2, borrowing without touching `P::Owned` when no percent-escape
  /// changes and writing directly into `P::Owned` otherwise.
  ///
  /// Works on bare `no_std` without an allocator for any policy whose owned
  /// string implements [`Default`] and [`core::fmt::Write`].
  ///
  /// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not
  /// `{:?}`-log the returned value if `uri` carries secrets.
  ///
  /// # Errors
  ///
  /// Returns [`core::fmt::Error`] if `P::Owned` cannot accept the converted IRI
  /// bytes (for example, a fixed-capacity buffer ran out of space).
  #[cfg(feature = "cower")]
  #[cfg_attr(docsrs, doc(cfg(feature = "cower")))]
  pub fn try_from_uri_cower<'u, P>(
    uri: uri_proto::Uri<'u>,
  ) -> Result<cower::Cow<'u, str, P>, core::fmt::Error>
  where
    P: ?Sized,
    str: cower::ToOwned<P>,
    <str as cower::ToOwned<P>>::Owned: Default + core::fmt::Write,
  {
    let ur: uri_proto::UriRef<'u> = uri.into();
    IriRef::try_from_uri_cower(ur)
  }

  cfg_heap_cower! {
    /// Converts `uri` to an RFC 3987 IRI inside an infallible heap-backed
    /// [`cower::Cow`] per §3.2, borrowing without allocating when no
    /// percent-escape changes.
    ///
    /// Supports every heap string policy whose owned type implements
    /// `From<String>`. For inline-capable policies, prefer
    /// [`Self::try_from_uri_cower`] to avoid an intermediate `String` on short
    /// outputs.
    ///
    /// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not
    /// `{:?}`-log the returned value if `uri` carries secrets.
    ///
    /// # Panics
    ///
    /// Panics on allocation failure or capacity overflow.
    #[must_use]
    pub fn from_uri_cower<'u, P>(uri: uri_proto::Uri<'u>) -> cower::Cow<'u, str, P>
    where
      P: ?Sized,
      str: cower::ToOwned<P>,
      <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
    {
      let ur: uri_proto::UriRef<'u> = uri.into();
      IriRef::from_uri_cower(ur)
    }
  }
}
