//! RFC 3987 §5.3 IRI normalisation and bufferless total `eq_normalized`.

// RFC 3987 §5.3.2.1: "When an IRI uses components of the generic syntax, the
// component syntax equivalence rules always apply; namely, that the scheme and
// US-ASCII only host are case insensitive and therefore should be normalized to
// lowercase."
// RFC 3987 §5.3.2.2: "Equivalence of IRIs MUST rely on the assumption that IRIs
// are appropriately pre-character-normalized rather than apply character
// normalization when comparing two IRIs."

use uri_proto::BufferTooSmall;

use crate::error::NormalizeError;

use super::{
  FLAG_ASCII, FLAG_AUTHORITY, FLAG_FRAGMENT, FLAG_PORT, FLAG_QUERY, FLAG_SCHEME, FLAG_USERINFO,
  HostKind, Iri, IriRef,
  convert::NormalizedIriBytes,
  ip::is_ipv4,
  resolve::{DoubleSlashCounter, PathSink, SegmentClass, Writer, pop_segment, walk_path},
  slice_str,
};

/// Normalisation depth for [`Iri::normalize_into`] and [`Iri::eq_normalized`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum NormalizeMode {
  /// RFC 3987 §5.3.2 syntax-based normalisation:
  /// - lowercase ASCII `scheme`;
  /// - lowercase ASCII letters in `ihost` only when the normalized host is US-ASCII only;
  /// - uppercase hex digits in all surviving `%XX` escapes;
  /// - decode `%XX` sequences representing `iunreserved` (`unreserved` plus non-bidi `ucschar`,
  ///   never `iprivate`);
  /// - remove `.` and `..` path segments after percent-decoding (so `%2e` becomes `.`).
  Syntax,

  /// RFC 3987 §5.3.2 + §5.3.3 scheme-based normalisation: everything in
  /// [`NormalizeMode::Syntax`], plus:
  /// - elide an empty port (`:`) for any scheme with an authority;
  /// - elide the default port (including leading zeros, such as `:0080`) for
  ///   `http` (80), `https` (443), `ws` (80), and `wss` (443);
  /// - normalise an empty path to `/` when an authority is present.
  Scheme,
}

pub(crate) fn pct_dot_class(seg: &[u8]) -> SegmentClass {
  match seg {
    b"." | b"%2e" | b"%2E" => SegmentClass::Dot,
    b".." | b".%2e" | b".%2E" | b"%2e." | b"%2E." | b"%2e%2e" | b"%2E%2E" | b"%2e%2E"
    | b"%2E%2e" => SegmentClass::DotDot,
    _ => SegmentClass::Normal,
  }
}

#[inline]
fn write_normalized(writer: &mut Writer<'_>, bytes: &[u8], ascii_lower: bool) {
  for b in NormalizedIriBytes::new(bytes, false, ascii_lower) {
    writer.push_byte(b);
  }
}

/// Returns `true` iff every byte emitted by syntax-normalising `host_bytes` is US-ASCII.
#[inline]
fn host_is_ascii_only(host_bytes: &[u8]) -> bool {
  NormalizedIriBytes::new(host_bytes, false, false).all(|b| b.is_ascii())
}

#[inline]
fn default_port_for_scheme(scheme: &str) -> Option<u16> {
  if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws") {
    Some(80)
  } else if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") {
    Some(443)
  } else {
    None
  }
}

#[derive(Copy, Clone)]
struct AuthParts<'a> {
  src: &'a str,
  userinfo_end: usize,
  host_start: usize,
  host_end: usize,
  host_kind: HostKind,
  has_userinfo: bool,
  has_port: bool,
}

impl<'a> AuthParts<'a> {
  #[inline]
  fn from_iri(iri: &Iri<'a>) -> Option<Self> {
    let r = &iri.inner;
    if (r.flags & FLAG_AUTHORITY) == 0 {
      return None;
    }
    let auth_start = r.scheme_end.saturating_add(3);
    let src = slice_str(r.src, auth_start, r.authority_end);
    let has_userinfo = (r.flags & FLAG_USERINFO) != 0;
    let userinfo_end = if has_userinfo {
      r.userinfo_at.saturating_sub(auth_start)
    } else {
      0
    };
    let host_start = if has_userinfo {
      userinfo_end.saturating_add(1)
    } else {
      0
    };
    let has_port = (r.flags & FLAG_PORT) != 0;
    let host_end = if has_port {
      r.port_colon.saturating_sub(auth_start)
    } else {
      src.len()
    };
    Some(Self {
      src,
      userinfo_end,
      host_start,
      host_end,
      host_kind: r.host_kind,
      has_userinfo,
      has_port,
    })
  }

  #[inline]
  fn userinfo(&self) -> Option<&'a str> {
    if self.has_userinfo {
      Some(slice_str(self.src, 0, self.userinfo_end))
    } else {
      None
    }
  }

  #[inline]
  fn host_str(&self) -> &'a str {
    slice_str(self.src, self.host_start, self.host_end)
  }

  #[inline]
  fn port_str(&self) -> Option<&'a str> {
    if self.has_port {
      Some(slice_str(
        self.src,
        self.host_end.saturating_add(1),
        self.src.len(),
      ))
    } else {
      None
    }
  }
}

#[inline]
fn port_matches_u16(digits: &str, target: u16) -> bool {
  if digits.is_empty() {
    return false;
  }
  let mut val: u16 = 0;
  for &b in digits.as_bytes() {
    let Some(next) = val
      .checked_mul(10)
      .and_then(|v| v.checked_add(u16::from(b.saturating_sub(b'0'))))
    else {
      return false;
    };
    val = next;
  }
  val == target
}

#[inline]
fn should_elide_port(scheme: &str, port_digits: &str) -> bool {
  port_digits.is_empty()
    || default_port_for_scheme(scheme).is_some_and(|default| port_matches_u16(port_digits, default))
}

#[inline]
fn effective_port_str<'a>(scheme: &str, auth: AuthParts<'a>) -> Option<&'a str> {
  let digits = auth.port_str()?;
  if should_elide_port(scheme, digits) {
    None
  } else {
    Some(digits)
  }
}

fn is_authorityless_double_slash(iri: &Iri<'_>) -> bool {
  if (iri.inner.flags & FLAG_AUTHORITY) != 0 {
    return false;
  }
  let mut counter = DoubleSlashCounter::new();
  walk_path(b"", iri.path().as_bytes(), pct_dot_class, &mut counter);
  counter.is_double_slash()
}

#[inline]
fn checked_normalized_max_len(iri: &Iri<'_>, mode: NormalizeMode) -> Option<usize> {
  let has_authority = (iri.inner.flags & FLAG_AUTHORITY) != 0;
  let extra = usize::from(
    mode == NormalizeMode::Scheme && has_authority && iri.inner.path_end == iri.inner.authority_end,
  );
  iri.as_str().len().checked_add(extra)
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
    write_normalized(self.writer, seg, false);
  }

  fn pop(&mut self) {
    pop_segment(self.writer.out, self.path_start, &mut self.writer.w);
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

/// Zero-allocation reverse-order surviving path-segment iterator for bufferless
/// `eq_normalized`.
///
/// UTF-8 safe because ASCII `/` (`0x2F`) never appears inside a multi-byte
/// UTF-8 sequence.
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
      NormalizedIriBytes::new(x.as_bytes(), false, false),
      NormalizedIriBytes::new(y.as_bytes(), false, false),
    ),
    (None, None) => true,
    _ => false,
  }
}

fn eq_port(
  scheme_a: &str,
  auth_a: AuthParts<'_>,
  scheme_b: &str,
  auth_b: AuthParts<'_>,
  mode: NormalizeMode,
) -> bool {
  match mode {
    NormalizeMode::Syntax => auth_a.port_str() == auth_b.port_str(),
    NormalizeMode::Scheme => {
      effective_port_str(scheme_a, auth_a) == effective_port_str(scheme_b, auth_b)
    }
  }
}

impl Iri<'_> {
  /// Worst-case byte length needed by [`Iri::normalize_into`] under `mode`.
  ///
  /// Runs in O(1) without scanning bytes, and saturates at `usize::MAX`.
  #[must_use]
  pub fn normalized_max_len(&self, mode: NormalizeMode) -> usize {
    checked_normalized_max_len(self, mode).unwrap_or(usize::MAX)
  }

  /// Normalises `self` into `out` per RFC 3987 §5.3 under `mode` in a single
  /// pass with zero re-parse.
  ///
  /// Under [`NormalizeMode::Syntax`]:
  /// - lowercases the ASCII `scheme`;
  /// - lowercases ASCII letters in `ihost` only when the normalized host is
  ///   US-ASCII only (RFC 3987 §5.3.2.1; non-ASCII hosts preserve ASCII letter
  ///   case, while IPv6 and IPvFuture literals always lowercase ASCII letters);
  /// - uppercases hex digits in all surviving `%XX` escapes;
  /// - decodes `%XX` sequences representing `iunreserved` (`unreserved` plus
  ///   non-bidi `ucschar`, never `iprivate` and never any of the 12 UAX #9
  ///   `Bidi_Control` scalars);
  /// - removes dot-segments after percent-decoding (`%2e` / `%2E` act as `.`);
  /// - re-classifies `IriHost::RegName` as `IriHost::Ipv4` if normalisation
  ///   yields a valid `IPv4address`;
  /// - never performs Unicode character normalisation (NFC) per RFC 3987 §5.3.2.2.
  ///
  /// Under [`NormalizeMode::Scheme`], additionally elides empty `:` ports and
  /// promotes empty paths to `/` for any scheme with an authority, and elides
  /// default ports (`http:80`, `https:443`, `ws:80`, `wss:443`, including
  /// leading zeros).
  ///
  /// On `Ok`, bytes in `out` past the returned `Iri::as_str().len()` are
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
  /// [`Iri::normalized_max_len`].
  pub fn normalize_into<'out>(
    &self,
    mode: NormalizeMode,
    out: &'out mut [u8],
  ) -> Result<Iri<'out>, NormalizeError> {
    if is_authorityless_double_slash(self) {
      return Err(NormalizeError::AuthoritylessDoubleSlash);
    }
    self.normalize_checked_into(mode, out)
  }

  fn normalize_checked_into<'out>(
    &self,
    mode: NormalizeMode,
    out: &'out mut [u8],
  ) -> Result<Iri<'out>, NormalizeError> {
    let need = checked_normalized_max_len(self, mode).unwrap_or(usize::MAX);
    if out.len() < need {
      return Err(NormalizeError::BufferTooSmall(BufferTooSmall {
        need,
        have: out.len(),
      }));
    }

    let have = out.len();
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
    let mut host_kind = HostKind::None;

    let auth = AuthParts::from_iri(self);
    let has_authority = auth.is_some();
    if let Some(auth) = auth {
      flags |= FLAG_AUTHORITY;
      writer.push_bytes(b"//");
      if let Some(ui) = auth.userinfo() {
        flags |= FLAG_USERINFO;
        write_normalized(&mut writer, ui.as_bytes(), false);
        userinfo_at = writer.w;
        writer.push_byte(b'@');
      }
      let host_start = writer.w;
      let host_bytes = auth.host_str().as_bytes();
      match auth.host_kind {
        HostKind::None | HostKind::RegName => {
          let ascii_only = host_is_ascii_only(host_bytes);
          write_normalized(&mut writer, host_bytes, ascii_only);
          let host_end = writer.w;
          host_kind =
            if ascii_only && is_ipv4(writer.out.get(host_start..host_end).unwrap_or_default()) {
              HostKind::Ipv4
            } else {
              HostKind::RegName
            };
        }
        HostKind::Ipv4 => {
          writer.push_bytes(host_bytes);
          host_kind = HostKind::Ipv4;
        }
        HostKind::Ipv6 | HostKind::IpvFuture => {
          write_normalized(&mut writer, host_bytes, true);
          host_kind = auth.host_kind;
        }
      }
      if let Some(port_digits) = auth.port_str()
        && (mode == NormalizeMode::Syntax || !should_elide_port(self.scheme(), port_digits))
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
      write_normalized(&mut writer, q.as_bytes(), false);
      query_end = writer.w;
    }

    if let Some(f) = self.fragment() {
      flags |= FLAG_FRAGMENT;
      writer.push_byte(b'#');
      write_normalized(&mut writer, f.as_bytes(), false);
    }

    let Some(src) = writer.finish() else {
      return Err(NormalizeError::BufferTooSmall(BufferTooSmall {
        need: usize::MAX,
        have,
      }));
    };
    if src.is_ascii() {
      flags |= FLAG_ASCII;
    }

    Ok(Iri {
      inner: IriRef {
        src,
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

  /// Normalises `self` into an owned `String` under `mode`.
  ///
  /// # Errors
  ///
  /// Returns [`NormalizeError::AuthoritylessDoubleSlash`] if `self` has no
  /// authority and its reduced path would begin with `//` (before allocating).
  /// Never returns [`NormalizeError::BufferTooSmall`].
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
    if is_authorityless_double_slash(self) {
      return Err(NormalizeError::AuthoritylessDoubleSlash);
    }
    let mut buf = std::vec![0u8; self.normalized_max_len(mode)];
    let len = self.normalize_checked_into(mode, &mut buf)?.as_str().len();
    buf.truncate(len);
    if buf.capacity() > len.saturating_mul(2) {
      buf.shrink_to_fit();
    }
    Ok(std::string::String::from_utf8(buf).unwrap_or_default())
  }

  /// Compares `self` and `other` for RFC 3987 §5.3 equivalence under `mode`
  /// without allocating or writing to a buffer.
  ///
  /// Total equivalence relation (reflexive, symmetric, transitive) on all valid
  /// [`Iri`] values, including authority-less IRIs whose [`Iri::normalize_into`]
  /// returns [`NormalizeError::AuthoritylessDoubleSlash`]. Whenever both sides
  /// succeed under `normalize_into`, `eq_normalized` agrees identically with
  /// comparing their normalized strings.
  #[must_use]
  pub fn eq_normalized(&self, other: &Iri<'_>, mode: NormalizeMode) -> bool {
    if !self.scheme().eq_ignore_ascii_case(other.scheme()) {
      return false;
    }

    let auth_a = AuthParts::from_iri(self);
    let auth_b = AuthParts::from_iri(other);
    match (auth_a, auth_b) {
      (Some(a), Some(b)) => {
        if !eq_opt_normalized(a.userinfo(), b.userinfo()) {
          return false;
        }
        let a_host_bytes = a.host_str().as_bytes();
        let b_host_bytes = b.host_str().as_bytes();
        let a_ascii = match a.host_kind {
          HostKind::None | HostKind::RegName => host_is_ascii_only(a_host_bytes),
          HostKind::Ipv4 | HostKind::Ipv6 | HostKind::IpvFuture => true,
        };
        let b_ascii = match b.host_kind {
          HostKind::None | HostKind::RegName => host_is_ascii_only(b_host_bytes),
          HostKind::Ipv4 | HostKind::Ipv6 | HostKind::IpvFuture => true,
        };
        if a_ascii != b_ascii {
          return false;
        }
        if !bytes_eq(
          NormalizedIriBytes::new(a_host_bytes, false, a_ascii),
          NormalizedIriBytes::new(b_host_bytes, false, b_ascii),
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
          if ha != hb
            || !bytes_eq(
              NormalizedIriBytes::new(sa, false, false),
              NormalizedIriBytes::new(sb, false, false),
            )
          {
            return false;
          }
        }
        (None, None) => return true,
        _ => return false,
      }
    }
  }
}

#[cfg(all(
  feature = "cower",
  any(feature = "alloc", feature = "std", feature = "no-atomic")
))]
#[inline]
fn slice_unchanged(bytes: &[u8], ascii_lower: bool) -> bool {
  if !ascii_lower && !bytes.contains(&b'%') {
    return true;
  }
  NormalizedIriBytes::new(bytes, false, ascii_lower).eq(bytes.iter().copied())
}

#[cfg(all(
  feature = "cower",
  any(feature = "alloc", feature = "std", feature = "no-atomic")
))]
fn is_already_normalized(iri: &Iri<'_>, mode: NormalizeMode) -> bool {
  if iri.scheme().as_bytes().iter().any(u8::is_ascii_uppercase) {
    return false;
  }
  let auth = AuthParts::from_iri(iri);
  if let Some(auth) = auth {
    if let Some(ui) = auth.userinfo()
      && !slice_unchanged(ui.as_bytes(), false)
    {
      return false;
    }
    let host_bytes = auth.host_str().as_bytes();
    match auth.host_kind {
      HostKind::None | HostKind::RegName => {
        let ascii_only = host_is_ascii_only(host_bytes);
        if !slice_unchanged(host_bytes, ascii_only) {
          return false;
        }
      }
      HostKind::Ipv4 => {}
      HostKind::Ipv6 | HostKind::IpvFuture => {
        if host_bytes.iter().any(u8::is_ascii_uppercase) {
          return false;
        }
      }
    }
    if mode == NormalizeMode::Scheme
      && let Some(port_digits) = auth.port_str()
      && should_elide_port(iri.scheme(), port_digits)
    {
      return false;
    }
  }
  let path = iri.path();
  if mode == NormalizeMode::Scheme && auth.is_some() && path.is_empty() {
    return false;
  }
  if !slice_unchanged(path.as_bytes(), false) {
    return false;
  }
  if path.split('/').any(|seg| seg == "." || seg == "..") {
    return false;
  }
  if let Some(q) = iri.query()
    && !slice_unchanged(q.as_bytes(), false)
  {
    return false;
  }
  if let Some(f) = iri.fragment()
    && !slice_unchanged(f.as_bytes(), false)
  {
    return false;
  }
  true
}

#[cfg(all(
  feature = "cower",
  any(feature = "alloc", feature = "std", feature = "no-atomic")
))]
impl<'a> Iri<'a> {
  /// Normalises `self` under `mode` into a heap-backed [`cower::Cow`],
  /// borrowing `self.as_str()` without allocating when `self` is already
  /// normalised under `mode`.
  ///
  /// Supports every heap string policy whose owned type implements
  /// `From<String>` (including immutable refcounted policies such as
  /// `cower::ArcStrPolicy` and `cower::SmolBytesPolicy`, plus zero-copy move
  /// on `cower::DefaultPolicy`).
  ///
  /// Note: [`cower::Cow`]'s `Debug` prints the string contents. Do not
  /// `{:?}`-log the returned value if this IRI carries secrets.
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
  #[cfg_attr(
    docsrs,
    doc(cfg(all(
      feature = "cower",
      any(feature = "alloc", feature = "std", feature = "no-atomic")
    )))
  )]
  pub fn normalize_to_cower<P>(
    &self,
    mode: NormalizeMode,
  ) -> Result<cower::Cow<'a, str, P>, NormalizeError>
  where
    P: ?Sized,
    str: cower::ToOwned<P>,
    <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
  {
    if is_already_normalized(self, mode) {
      return Ok(cower::Cow::borrowed(self.as_str()));
    }
    Ok(cower::Cow::owned(self.normalize_to_string(mode)?.into()))
  }
}
