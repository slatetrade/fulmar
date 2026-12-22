//! RFC 3986 §6.2 & RFC 9110 §4.2.3 URI normalisation and streaming `eq_normalized`.

use super::{
  Authority, FLAG_AUTHORITY, FLAG_FRAGMENT, FLAG_PORT, FLAG_QUERY, FLAG_SCHEME, FLAG_USERINFO,
  HostKind, Uri, UriRef,
  ip::is_ipv4,
  resolve::{DoubleSlashCounter, PathSink, SegmentClass, Writer, pop_segment, walk_path},
};
use crate::{
  class::{UNRESERVED, class},
  endpoint::Scheme,
  error::BufferTooSmall,
  pct::{HEX_UPPER, hex_digit},
};

/// Normalisation depth for [`Uri::normalize_into`] and [`Uri::eq_normalized`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum NormalizeMode {
  /// RFC 3986 §6.2.2 syntax-based normalisation: lowercase scheme and host,
  /// uppercase `%XX` hex digits, decode unreserved percent-encodings, and
  /// remove dot-segments (treating `%2e` and `%2E` as `.`).
  Syntax,
  /// Syntax-based plus RFC 3986 §6.2.3 / RFC 9110 §4.2.3 / RFC 6455 §3
  /// scheme-based rules: an empty `:` port is removed, and an empty path
  /// becomes `/`, for every scheme with an authority; the default port (`80`
  /// for `http` and `ws`, `443` for `https` and `wss`, matched ASCII
  /// case-insensitively on scheme) is removed even with leading zeros (such as
  /// `:0080`), while non-default ports (such as `:08080` or values above
  /// `u16::MAX`) remain verbatim.
  Scheme,
}

/// Failure normalising a [`Uri`] into a caller buffer.
///
/// Marked `#[non_exhaustive]` so future normalisation failure modes can be added
/// without a semver break. Neither `Debug` nor `Display` ever includes bytes
/// from the input URI.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NormalizeError {
  /// Caller output slice was shorter than [`Uri::normalized_max_len`]; nothing
  /// was written.
  ///
  /// [`BufferTooSmall::need`] carries the worst-case bound from
  /// [`Uri::normalized_max_len`], not necessarily the final reduced length;
  /// retrying with a buffer of at least `need` bytes always succeeds.
  BufferTooSmall(BufferTooSmall),
  /// The URI has no authority and its path would begin with `//` after
  /// dot-segment removal, which RFC 3986 §3.3 forbids. Nothing is written.
  ///
  /// This is a unit variant with no byte offset because the defect lies in the
  /// recomposed output path rather than a single input byte.
  AuthoritylessDoubleSlash,
}

impl core::fmt::Display for NormalizeError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::BufferTooSmall(err) => core::fmt::Display::fmt(err, f),
      Self::AuthoritylessDoubleSlash => {
        f.write_str("normalized URI has no authority and path begins with '//'")
      }
    }
  }
}

impl core::error::Error for NormalizeError {
  fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
    match self {
      Self::BufferTooSmall(err) => Some(err),
      Self::AuthoritylessDoubleSlash => None,
    }
  }
}

pub(crate) fn pct_dot_class(seg: &[u8]) -> SegmentClass {
  match seg {
    b"." | b"%2e" | b"%2E" => SegmentClass::Dot,
    b".." | b".%2e" | b".%2E" | b"%2e." | b"%2E." | b"%2e%2e" | b"%2E%2E" | b"%2e%2E"
    | b"%2E%2e" => SegmentClass::DotDot,
    _ => SegmentClass::Normal,
  }
}

fn write_pct_normalized(writer: &mut Writer<'_>, bytes: &[u8], lower_literals: bool) {
  let mut i: usize = 0;
  while let Some(&b) = bytes.get(i) {
    if b == b'%'
      && let Some(hi) = bytes.get(i.saturating_add(1)).and_then(|&x| hex_digit(x))
      && let Some(lo) = bytes.get(i.saturating_add(2)).and_then(|&x| hex_digit(x))
    {
      let decoded = hi.wrapping_mul(16) | lo;
      if (class(decoded) & UNRESERVED) != 0 {
        let out_b = if lower_literals {
          decoded.to_ascii_lowercase()
        } else {
          decoded
        };
        writer.push_byte(out_b);
      } else {
        writer.push_byte(b'%');
        writer.push_byte(HEX_UPPER.get(usize::from(hi)).copied().unwrap_or(b'0'));
        writer.push_byte(HEX_UPPER.get(usize::from(lo)).copied().unwrap_or(b'0'));
      }
      i = i.saturating_add(3);
    } else {
      let out_b = if lower_literals {
        b.to_ascii_lowercase()
      } else {
        b
      };
      writer.push_byte(out_b);
      i = i.saturating_add(1);
    }
  }
}

struct NormalizePathSink<'a, 'out> {
  writer: &'a mut Writer<'out>,
  path_start: usize,
}

impl PathSink for NormalizePathSink<'_, '_> {
  fn push(&mut self, leading_slash: bool, seg: &[u8]) {
    if leading_slash {
      self.writer.push_byte(b'/');
    }
    write_pct_normalized(self.writer, seg, false);
  }

  fn pop(&mut self) {
    pop_segment(self.writer.out, self.path_start, &mut self.writer.w);
  }
}

fn should_elide_port(scheme: &str, auth: Authority<'_>, port_digits: &str) -> bool {
  port_digits.is_empty()
    || Scheme::parse(scheme).is_some_and(|known| auth.port() == Ok(Some(known.default_port())))
}

fn checked_normalized_max_len(uri: &Uri<'_>, mode: NormalizeMode) -> Option<usize> {
  let extra = usize::from(
    mode == NormalizeMode::Scheme && uri.authority().is_some() && uri.path().is_empty(),
  );
  uri.as_str().len().checked_add(extra)
}

#[derive(Copy, Clone)]
pub(crate) struct NormalizedBytes<'a> {
  bytes: &'a [u8],
  pos: usize,
  pending: [u8; 2],
  pending_len: u8,
  lower_literals: bool,
}

impl<'a> NormalizedBytes<'a> {
  pub(crate) const fn new(bytes: &'a [u8]) -> Self {
    Self::new_inner(bytes, false)
  }

  const fn new_inner(bytes: &'a [u8], lower_literals: bool) -> Self {
    Self {
      bytes,
      pos: 0,
      pending: [0, 0],
      pending_len: 0,
      lower_literals,
    }
  }
}

impl Iterator for NormalizedBytes<'_> {
  type Item = u8;

  fn next(&mut self) -> Option<u8> {
    match self.pending_len {
      2 => {
        self.pending_len = 1;
        let [hi, _] = self.pending;
        return Some(hi);
      }
      1 => {
        self.pending_len = 0;
        let [_, lo] = self.pending;
        return Some(lo);
      }
      _ => {}
    }

    let &b = self.bytes.get(self.pos)?;
    if b == b'%'
      && let Some(hi) = self
        .bytes
        .get(self.pos.saturating_add(1))
        .and_then(|&x| hex_digit(x))
      && let Some(lo) = self
        .bytes
        .get(self.pos.saturating_add(2))
        .and_then(|&x| hex_digit(x))
    {
      self.pos = self.pos.saturating_add(3);
      let decoded = hi.wrapping_mul(16) | lo;
      if (class(decoded) & UNRESERVED) != 0 {
        Some(if self.lower_literals {
          decoded.to_ascii_lowercase()
        } else {
          decoded
        })
      } else {
        let hi_ch = HEX_UPPER.get(usize::from(hi)).copied().unwrap_or(b'0');
        let lo_ch = HEX_UPPER.get(usize::from(lo)).copied().unwrap_or(b'0');
        self.pending = [hi_ch, lo_ch];
        self.pending_len = 2;
        Some(b'%')
      }
    } else {
      self.pos = self.pos.saturating_add(1);
      Some(if self.lower_literals {
        b.to_ascii_lowercase()
      } else {
        b
      })
    }
  }
}

#[derive(Copy, Clone)]
pub(crate) struct NormalizedHostBytes<'a>(NormalizedBytes<'a>);

impl<'a> NormalizedHostBytes<'a> {
  pub(crate) const fn new(bytes: &'a [u8]) -> Self {
    Self(NormalizedBytes::new_inner(bytes, true))
  }
}

impl Iterator for NormalizedHostBytes<'_> {
  type Item = u8;

  fn next(&mut self) -> Option<u8> {
    self.0.next()
  }
}

fn find_byte_from(bytes: &[u8], from: usize, target: u8) -> Option<usize> {
  bytes
    .get(from..)?
    .iter()
    .position(|&b| b == target)
    .map(|off| from.saturating_add(off))
}

fn rfind_byte(bytes: &[u8], start: usize, end: usize, target: u8) -> Option<usize> {
  let mut i = end;
  while i > start {
    i = i.saturating_sub(1);
    if bytes.get(i) == Some(&target) {
      return Some(i);
    }
  }
  None
}

#[derive(Copy, Clone)]
pub(crate) struct RtlPathSegments<'a> {
  bytes: &'a [u8],
  start: usize,
  pos: usize,
  skip: usize,
  rightmost: bool,
  done: bool,
  yield_lone_slash: bool,
}

impl<'a> RtlPathSegments<'a> {
  pub(crate) fn new(bytes: &'a [u8], emit_empty_root: bool) -> Self {
    let n = bytes.len();
    let mut start: usize = 0;
    loop {
      if start >= n {
        return Self {
          bytes,
          start,
          pos: n,
          skip: 0,
          rightmost: false,
          done: !emit_empty_root,
          yield_lone_slash: emit_empty_root,
        };
      }
      if bytes.get(start) == Some(&b'/') {
        break;
      }
      let slash = find_byte_from(bytes, start, b'/');
      let end = slash.unwrap_or(n);
      let seg = bytes.get(start..end).unwrap_or_default();
      if pct_dot_class(seg) != SegmentClass::Normal {
        let Some(s_pos) = slash else {
          return Self {
            bytes,
            start: n,
            pos: n,
            skip: 0,
            rightmost: false,
            done: !emit_empty_root,
            yield_lone_slash: emit_empty_root,
          };
        };
        start = s_pos.saturating_add(1);
        continue;
      }
      break;
    }
    Self {
      bytes,
      start,
      pos: n,
      skip: 0,
      rightmost: true,
      done: false,
      yield_lone_slash: false,
    }
  }
}

impl<'a> Iterator for RtlPathSegments<'a> {
  type Item = (bool, &'a [u8]);

  fn next(&mut self) -> Option<Self::Item> {
    if self.done {
      return None;
    }
    if self.yield_lone_slash {
      self.yield_lone_slash = false;
      self.done = true;
      return Some((true, b""));
    }
    loop {
      let k = rfind_byte(self.bytes, self.start, self.pos, b'/');
      let has_slash = k.is_some();
      let seg_start = k.map_or(self.start, |idx| idx.saturating_add(1));
      let seg = self.bytes.get(seg_start..self.pos).unwrap_or_default();
      let class = pct_dot_class(seg);
      let was_rightmost = self.rightmost;
      self.rightmost = false;

      if let Some(slash_idx) = k {
        self.pos = slash_idx;
        if self.pos <= self.start {
          self.done = true;
        }
      } else {
        self.done = true;
      }

      if was_rightmost && has_slash {
        match class {
          SegmentClass::Dot => return Some((true, b"")),
          SegmentClass::DotDot => {
            self.skip = self.skip.saturating_add(1);
            return Some((true, b""));
          }
          SegmentClass::Normal => {
            if self.skip > 0 {
              self.skip = self.skip.saturating_sub(1);
            } else {
              return Some((true, seg));
            }
          }
        }
      } else {
        match class {
          SegmentClass::Dot => {}
          SegmentClass::DotDot => {
            self.skip = self.skip.saturating_add(1);
          }
          SegmentClass::Normal => {
            if self.skip > 0 {
              self.skip = self.skip.saturating_sub(1);
            } else {
              return Some((has_slash, seg));
            }
          }
        }
      }

      if self.done {
        return None;
      }
    }
  }
}

fn bytes_eq(mut a: impl Iterator<Item = u8>, mut b: impl Iterator<Item = u8>) -> bool {
  loop {
    match (a.next(), b.next()) {
      (Some(x), Some(y)) if x == y => {}
      (None, None) => return true,
      _ => return false,
    }
  }
}

fn eq_opt_normalized(a: Option<&str>, b: Option<&str>) -> bool {
  match (a, b) {
    (Some(x), Some(y)) => bytes_eq(
      NormalizedBytes::new(x.as_bytes()),
      NormalizedBytes::new(y.as_bytes()),
    ),
    (None, None) => true,
    _ => false,
  }
}

fn effective_port_str<'a>(scheme: &str, auth: Authority<'a>) -> Option<&'a str> {
  let digits = auth.port_str()?;
  if should_elide_port(scheme, auth, digits) {
    None
  } else {
    Some(digits)
  }
}

fn eq_port(
  scheme_a: &str,
  auth_a: Authority<'_>,
  scheme_b: &str,
  auth_b: Authority<'_>,
  mode: NormalizeMode,
) -> bool {
  match mode {
    NormalizeMode::Syntax => auth_a.port_str() == auth_b.port_str(),
    NormalizeMode::Scheme => {
      effective_port_str(scheme_a, auth_a) == effective_port_str(scheme_b, auth_b)
    }
  }
}

impl Uri<'_> {
  /// Worst-case byte length needed by [`Uri::normalize_into`] under `mode`.
  ///
  /// Runs in O(1) without scanning bytes, and saturates at `usize::MAX`.
  #[must_use]
  pub fn normalized_max_len(&self, mode: NormalizeMode) -> usize {
    checked_normalized_max_len(self, mode).unwrap_or(usize::MAX)
  }

  /// Crate-private core used by [`Uri::normalize_into`] (after the
  /// authorityless `//` dry run) and [`Endpoint::normalize_into`](crate::Endpoint::normalize_into)
  /// (where an authority is guaranteed by the endpoint profile).
  pub(crate) fn normalize_with_authority_into<'out>(
    &self,
    mode: NormalizeMode,
    out: &'out mut [u8],
  ) -> Result<Uri<'out>, BufferTooSmall> {
    let need = checked_normalized_max_len(self, mode).unwrap_or(usize::MAX);
    if out.len() < need {
      return Err(BufferTooSmall {
        need,
        have: out.len(),
      });
    }

    let mut writer = Writer { out, w: 0 };
    for &b in self.scheme().as_bytes() {
      writer.push_byte(b.to_ascii_lowercase());
    }
    let scheme_end = writer.w;
    writer.push_byte(b':');

    let mut flags = FLAG_SCHEME;
    let mut authority_end: usize = 0;
    let mut userinfo_at: usize = 0;
    let mut port_colon: usize = 0;
    let mut host_kind = HostKind::RegName;

    let has_authority = self.authority().is_some();
    if let Some(auth) = self.authority() {
      flags |= FLAG_AUTHORITY;
      writer.push_bytes(b"//");
      if let Some(userinfo) = auth.userinfo() {
        flags |= FLAG_USERINFO;
        write_pct_normalized(&mut writer, userinfo.as_bytes(), false);
        userinfo_at = writer.w;
        writer.push_byte(b'@');
      }
      let host_start = writer.w;
      write_pct_normalized(&mut writer, auth.host_str().as_bytes(), true);
      let host_end = writer.w;
      host_kind = auth.host_kind;
      if host_kind == HostKind::RegName
        && host_end.saturating_sub(host_start) < auth.host_str().len()
        && is_ipv4(writer.out.get(host_start..host_end).unwrap_or_default())
      {
        host_kind = HostKind::Ipv4;
      }
      if let Some(port_digits) = auth.port_str()
        && (mode == NormalizeMode::Syntax || !should_elide_port(self.scheme(), auth, port_digits))
      {
        flags |= FLAG_PORT;
        port_colon = writer.w;
        writer.push_byte(b':');
        writer.push_bytes(port_digits.as_bytes());
      }
      authority_end = writer.w;
    }

    let path_start = writer.w;
    let mut sink = NormalizePathSink {
      writer: &mut writer,
      path_start,
    };
    walk_path(b"", self.path().as_bytes(), pct_dot_class, &mut sink);
    if mode == NormalizeMode::Scheme && has_authority && writer.w == path_start {
      writer.push_byte(b'/');
    }
    let path_end = writer.w;

    let mut query_end = path_end;
    if let Some(q) = self.query() {
      flags |= FLAG_QUERY;
      writer.push_byte(b'?');
      write_pct_normalized(&mut writer, q.as_bytes(), false);
      query_end = writer.w;
    }

    if let Some(f) = self.fragment() {
      flags |= FLAG_FRAGMENT;
      writer.push_byte(b'#');
      write_pct_normalized(&mut writer, f.as_bytes(), false);
    }

    let input = writer.finish();
    Ok(Uri {
      inner: UriRef {
        input,
        scheme_end,
        authority_end,
        userinfo_at,
        port_colon,
        path_end,
        query_end,
        flags,
        host_kind,
      },
    })
  }

  /// Normalises `self` into `out` per RFC 3986 §6.2 (and RFC 9110 §4.2.3 /
  /// RFC 6455 §3 under [`NormalizeMode::Scheme`]).
  ///
  /// Under [`NormalizeMode::Syntax`], scheme and host bytes (including decoded
  /// unreserved `reg-name` bytes, IPv6 hex digits, and `IPvFuture` payloads)
  /// are lowercased, `%XX` hex digits are uppercased, `%XX` octets matching
  /// RFC 3986 §2.3 `unreserved` are decoded, dot-segments are removed with
  /// `%2e` / `%2E` treated as `.`, and a `Host::RegName` that shrank into a
  /// valid `IPv4address` becomes [`Host::Ipv4`](crate::Host::Ipv4). Only ASCII
  /// hex case is normalised inside IPv6 literals; RFC 5952 re-compression is
  /// out of scope. RFC 9110 §4.2.3's fourth bullet is read through RFC 3986
  /// §2.3 `unreserved`, so bytes outside both reserved and unreserved (such as
  /// `{` / `%7B`) stay percent-encoded.
  ///
  /// Under [`NormalizeMode::Scheme`], any scheme with an authority additionally
  /// elides an empty `:` port and turns an empty path into `/`, and `http`,
  /// `https`, `ws`, and `wss` (ASCII case-insensitively) elide their default
  /// port (`80` or `443`, including leading-zero spellings such as `:0080`),
  /// while non-default ports (such as `:08080` or values above `u16::MAX`)
  /// stay verbatim.
  ///
  /// On `Ok`, bytes in `out` past the returned `Uri::as_str().len()` are
  /// unspecified (they may hold popped path segments). On any `Err`, nothing is
  /// written to `out`.
  ///
  /// # Errors
  ///
  /// Returns [`NormalizeError::AuthoritylessDoubleSlash`] if `self` has no
  /// authority and its reduced path would begin with `//`. This check runs
  /// before the buffer size check and takes precedence over
  /// [`NormalizeError::BufferTooSmall`].
  ///
  /// Returns [`NormalizeError::BufferTooSmall`] if `out.len()` is less than
  /// [`Uri::normalized_max_len`] (with `need` equal to that worst-case bound,
  /// or `usize::MAX` on length overflow).
  pub fn normalize_into<'out>(
    &self,
    mode: NormalizeMode,
    out: &'out mut [u8],
  ) -> Result<Uri<'out>, NormalizeError> {
    if self.authority().is_none() {
      let mut counter = DoubleSlashCounter::new();
      walk_path(b"", self.path().as_bytes(), pct_dot_class, &mut counter);
      if counter.is_double_slash() {
        return Err(NormalizeError::AuthoritylessDoubleSlash);
      }
    }
    self
      .normalize_with_authority_into(mode, out)
      .map_err(NormalizeError::BufferTooSmall)
  }

  /// Normalises `self` into an owned `String` under `mode`.
  ///
  /// Allocates [`Uri::normalized_max_len`] zeroed bytes, delegates to
  /// [`Uri::normalize_into`], and truncates to the normalised length.
  ///
  /// # Errors
  ///
  /// Returns [`NormalizeError::AuthoritylessDoubleSlash`] if `self` has no
  /// authority and its reduced path would begin with `//`. Never returns
  /// [`NormalizeError::BufferTooSmall`].
  ///
  /// # Panics
  ///
  /// Panics on allocation failure or capacity overflow.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
  )]
  pub fn normalize_to_string(
    &self,
    mode: NormalizeMode,
  ) -> Result<std::string::String, NormalizeError> {
    let mut buf = std::vec![0u8; self.normalized_max_len(mode)];
    let len = self.normalize_into(mode, &mut buf)?.as_str().len();
    buf.truncate(len);
    if buf.capacity() > len.saturating_mul(2) {
      buf.shrink_to_fit();
    }
    match std::string::String::from_utf8(buf) {
      Ok(s) => Ok(s),
      Err(_) => Ok(std::string::String::new()),
    }
  }

  /// Compares `self` and `other` for equivalence under `mode` without
  /// allocating or writing to a buffer.
  ///
  /// Total on all valid [`Uri`] inputs: compares the normalised component
  /// tuples (scheme, authority presence, userinfo presence and normalised
  /// bytes, host normalised bytes, port under `mode`, path after `%2e`-aware
  /// dot-segment removal, and query/fragment presence and normalised bytes).
  /// Whenever both sides succeed under [`Uri::normalize_into`], this agrees
  /// with comparing the normalised output strings; pairs where both sides are
  /// refused by [`NormalizeError::AuthoritylessDoubleSlash`] still compare equal
  /// when their normalised component tuples match (`s:/.//a` equals
  /// `s:/b/..//a`), and never equate an authorityless path with an
  /// authority-bearing URI (`s:/.//a` is not equal to `s://a`).
  ///
  /// Under [`NormalizeMode::Scheme`], `:080` and empty `:` are elided to match
  /// an absent port on `http`/`ws`, while non-default leading-zero spellings
  /// such as `:08080` remain distinct from `:8080`. IPv6 literals only
  /// lowercase ASCII hex digits per RFC 3986 §6.2.2.1 (`[::1]` is not equal to
  /// `[0:0:0:0:0:0:0:1]`; RFC 5952 re-compression is out of scope, so callers
  /// needing address equality should compare parsed IP addresses). RFC 9110
  /// §4.2.3's fourth bullet is read through RFC 3986 §2.3 `unreserved`, so
  /// bytes outside both reserved and unreserved stay percent-encoded.
  #[must_use]
  pub fn eq_normalized(&self, other: &Self, mode: NormalizeMode) -> bool {
    if !self.scheme().eq_ignore_ascii_case(other.scheme()) {
      return false;
    }

    let auth_a = self.authority();
    let auth_b = other.authority();
    match (auth_a, auth_b) {
      (Some(a), Some(b)) => {
        if !eq_opt_normalized(a.userinfo(), b.userinfo()) {
          return false;
        }
        if !bytes_eq(
          NormalizedHostBytes::new(a.host_str().as_bytes()),
          NormalizedHostBytes::new(b.host_str().as_bytes()),
        ) {
          return false;
        }
        if !eq_port(self.scheme(), a, other.scheme(), b, mode) {
          return false;
        }
      }
      (None, None) => {}
      _ => return false,
    }

    if !eq_opt_normalized(self.query(), other.query()) {
      return false;
    }
    if !eq_opt_normalized(self.fragment(), other.fragment()) {
      return false;
    }

    let mut pa = RtlPathSegments::new(
      self.path().as_bytes(),
      mode == NormalizeMode::Scheme && auth_a.is_some(),
    );
    let mut pb = RtlPathSegments::new(
      other.path().as_bytes(),
      mode == NormalizeMode::Scheme && auth_b.is_some(),
    );
    loop {
      match (pa.next(), pb.next()) {
        (Some((ha, sa)), Some((hb, sb))) => {
          if ha != hb || !bytes_eq(NormalizedBytes::new(sa), NormalizedBytes::new(sb)) {
            return false;
          }
        }
        (None, None) => return true,
        _ => return false,
      }
    }
  }
}
