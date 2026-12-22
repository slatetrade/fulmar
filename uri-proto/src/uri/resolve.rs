//! RFC 3986 §5.2 strict reference resolution and shared §5.2.4 path-segment walker.

use super::{
  Authority, FLAG_AUTHORITY, FLAG_FRAGMENT, FLAG_PORT, FLAG_QUERY, FLAG_SCHEME, FLAG_USERINFO,
  HostKind, Uri, UriRef, ascii,
};
use crate::error::BufferTooSmall;

/// Failure resolving a [`UriRef`] against a base [`Uri`].
///
/// Marked `#[non_exhaustive]` so future resolution failure modes can be added
/// without a semver break. Neither `Debug` nor `Display` ever includes bytes
/// from the base URI or reference.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResolveError {
  /// Caller output slice was shorter than [`Uri::resolved_max_len`]; nothing
  /// was written.
  ///
  /// [`BufferTooSmall::need`] carries the worst-case bound from
  /// [`Uri::resolved_max_len`], not necessarily the final dot-reduced length;
  /// retrying with a buffer of at least `need` bytes always succeeds.
  BufferTooSmall(BufferTooSmall),
  /// The target has no authority and its path would begin with `//`, which
  /// RFC 3986 §3.3 forbids. Nothing is written.
  ///
  /// The target's authority is undefined exactly when the reference carries a
  /// scheme and no authority, or when the reference carries neither scheme nor
  /// authority and the base has no authority. This is a unit variant with no
  /// byte offset because the defect lies in the recomposed output path rather
  /// than a single input byte.
  AuthoritylessDoubleSlash,
}

impl core::fmt::Display for ResolveError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::BufferTooSmall(err) => core::fmt::Display::fmt(err, f),
      Self::AuthoritylessDoubleSlash => {
        f.write_str("resolved URI has no authority and path begins with '//'")
      }
    }
  }
}

impl core::error::Error for ResolveError {
  fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
    match self {
      Self::BufferTooSmall(err) => Some(err),
      Self::AuthoritylessDoubleSlash => None,
    }
  }
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum SegmentClass {
  Dot,
  DotDot,
  Normal,
}

pub(crate) trait PathSink {
  fn push(&mut self, leading_slash: bool, seg: &[u8]);
  fn pop(&mut self);
}

pub(crate) struct DoubleSlashCounter {
  depth: usize,
  first_bare: bool,
}

impl DoubleSlashCounter {
  pub(crate) const fn new() -> Self {
    Self {
      depth: 0,
      first_bare: false,
    }
  }

  pub(crate) const fn is_double_slash(&self) -> bool {
    self.first_bare && self.depth >= 2
  }
}

impl PathSink for DoubleSlashCounter {
  fn push(&mut self, leading_slash: bool, seg: &[u8]) {
    if self.depth == 0 {
      self.first_bare = leading_slash && seg.is_empty();
    }
    self.depth = self.depth.saturating_add(1);
  }

  fn pop(&mut self) {
    self.depth = self.depth.saturating_sub(1);
  }
}

pub(crate) fn pop_segment(out: &[u8], path_start: usize, w: &mut usize) {
  while *w > path_start {
    *w = w.saturating_sub(1);
    if out.get(*w) == Some(&b'/') {
      break;
    }
  }
}

struct TwoSlices<'a> {
  prefix: &'a [u8],
  tail: &'a [u8],
}

impl<'a> TwoSlices<'a> {
  fn total(&self) -> usize {
    self.prefix.len().saturating_add(self.tail.len())
  }

  fn byte_at(&self, i: usize) -> Option<u8> {
    if let Some(&b) = self.prefix.get(i) {
      Some(b)
    } else {
      self.tail.get(i.saturating_sub(self.prefix.len())).copied()
    }
  }

  fn next_slash(&self, from: usize) -> usize {
    let plen = self.prefix.len();
    if from < plen {
      if let Some(off) = self
        .prefix
        .get(from..)
        .and_then(|s| s.iter().position(|&b| b == b'/'))
      {
        return from.saturating_add(off);
      }
      if let Some(off) = self.tail.iter().position(|&b| b == b'/') {
        return plen.saturating_add(off);
      }
      return self.total();
    }
    let tail_from = from.saturating_sub(plen);
    if let Some(off) = self
      .tail
      .get(tail_from..)
      .and_then(|s| s.iter().position(|&b| b == b'/'))
    {
      from.saturating_add(off)
    } else {
      self.total()
    }
  }

  fn segment(&self, start: usize, end: usize) -> &'a [u8] {
    let plen = self.prefix.len();
    if end <= plen {
      self.prefix.get(start..end).unwrap_or_default()
    } else if start >= plen {
      self
        .tail
        .get(start.saturating_sub(plen)..end.saturating_sub(plen))
        .unwrap_or_default()
    } else {
      // Unreachable when `prefix` is empty or ends with `'/'`.
      b""
    }
  }
}

/// Segment-at-a-time RFC 3986 §5.2.4 dot-segment walker over `prefix ++ tail`.
///
/// Requires `prefix` to be empty or end with `b'/'`, so no segment straddles
/// `prefix` and `tail`.
#[inline]
pub(crate) fn walk_path<S: PathSink, F: Fn(&[u8]) -> SegmentClass>(
  prefix: &[u8],
  tail: &[u8],
  classify: F,
  sink: &mut S,
) {
  let slices = TwoSlices { prefix, tail };
  let total = slices.total();
  let mut pos: usize = 0;

  while pos < total && slices.byte_at(pos) != Some(b'/') {
    let end = slices.next_slash(pos);
    let seg = slices.segment(pos, end);
    match classify(seg) {
      SegmentClass::Dot | SegmentClass::DotDot => {
        pos = if end < total {
          end.saturating_add(1)
        } else {
          total
        };
      }
      SegmentClass::Normal => {
        sink.push(false, seg);
        pos = end;
        break;
      }
    }
  }

  while pos < total {
    let seg_start = pos.saturating_add(1);
    let end = slices.next_slash(seg_start);
    let last = end == total;
    let seg = slices.segment(seg_start, end);
    match classify(seg) {
      SegmentClass::Dot => {
        if last {
          sink.push(true, b"");
        }
      }
      SegmentClass::DotDot => {
        sink.pop();
        if last {
          sink.push(true, b"");
        }
      }
      SegmentClass::Normal => {
        sink.push(true, seg);
      }
    }
    pos = end;
  }
}

fn literal_dot_class(seg: &[u8]) -> SegmentClass {
  match seg {
    b"." => SegmentClass::Dot,
    b".." => SegmentClass::DotDot,
    _ => SegmentClass::Normal,
  }
}

pub(crate) struct Writer<'out> {
  pub(crate) out: &'out mut [u8],
  pub(crate) w: usize,
}

impl<'out> Writer<'out> {
  pub(crate) fn push_byte(&mut self, b: u8) {
    if let Some(slot) = self.out.get_mut(self.w) {
      *slot = b;
      self.w = self.w.saturating_add(1);
    }
  }

  pub(crate) fn push_bytes(&mut self, bytes: &[u8]) {
    if !bytes.is_empty()
      && let Some(tail) = self.out.get_mut(self.w..)
      && let Some((dst, _)) = tail.split_at_mut_checked(bytes.len())
    {
      dst.copy_from_slice(bytes);
      self.w = self.w.saturating_add(bytes.len());
    }
  }

  pub(crate) fn finish(self) -> &'out str {
    let w = self.w;
    let buf: &'out [u8] = self.out;
    ascii(buf.get(..w).unwrap_or_default())
  }
}

struct CopyPathSink<'a, 'out> {
  writer: &'a mut Writer<'out>,
  path_start: usize,
}

impl PathSink for CopyPathSink<'_, '_> {
  fn push(&mut self, leading_slash: bool, seg: &[u8]) {
    if leading_slash {
      self.writer.push_byte(b'/');
    }
    self.writer.push_bytes(seg);
  }

  fn pop(&mut self) {
    pop_segment(self.writer.out, self.path_start, &mut self.writer.w);
  }
}

fn checked_opt_part(part: Option<&str>) -> Option<usize> {
  match part {
    Some(s) => s.len().checked_add(1),
    None => Some(0),
  }
}

fn checked_auth_part(auth: Option<Authority<'_>>) -> Option<usize> {
  match auth {
    Some(a) => a.as_str().len().checked_add(2),
    None => Some(0),
  }
}

fn checked_max_len(base: &Uri<'_>, reference: UriRef<'_>) -> Option<usize> {
  if reference.scheme().is_some() {
    return Some(reference.as_str().len());
  }
  if reference.authority().is_some() {
    return base
      .scheme()
      .len()
      .checked_add(1)?
      .checked_add(reference.as_str().len());
  }
  let r_path = reference.path();
  let b_auth = base.authority();
  let b_path = base.path();
  let base_prefix = base
    .scheme()
    .len()
    .checked_add(1)?
    .checked_add(checked_auth_part(b_auth)?)?;
  let (path_bound, query) = if r_path.is_empty() {
    (b_path.len(), reference.query().or_else(|| base.query()))
  } else if r_path.as_bytes().first() == Some(&b'/') {
    (r_path.len(), reference.query())
  } else {
    let merge_bound = if b_auth.is_some() && b_path.is_empty() {
      1
    } else {
      b_path.len()
    };
    (merge_bound.checked_add(r_path.len())?, reference.query())
  };
  base_prefix
    .checked_add(path_bound)?
    .checked_add(checked_opt_part(query)?)?
    .checked_add(checked_opt_part(reference.fragment())?)
}

fn merge_prefix(base_has_auth: bool, base_path: &[u8]) -> &[u8] {
  if base_has_auth && base_path.is_empty() {
    return b"/";
  }
  let mut i = base_path.len();
  while i > 0 {
    i = i.saturating_sub(1);
    if base_path.get(i) == Some(&b'/') {
      return base_path.get(..i.saturating_add(1)).unwrap_or_default();
    }
  }
  b""
}

impl Uri<'_> {
  /// Worst-case byte length needed by [`Uri::resolve_into`] for `reference`.
  ///
  /// Runs in O(1) without scanning path bytes, and saturates at `usize::MAX`.
  #[must_use]
  pub fn resolved_max_len(&self, reference: UriRef<'_>) -> usize {
    checked_max_len(self, reference).unwrap_or(usize::MAX)
  }

  /// Resolves `reference` against `self` per RFC 3986 §5.2 (strict) into `out`.
  ///
  /// Uses strict scheme handling (a reference with a scheme such as `http:g`
  /// resolves to `http:g`, never relative to the base) and ignores `self`'s
  /// fragment per RFC 3986 §5.1 and §5.2.2.
  ///
  /// Unlike [`BaseEndpoint::join`](crate::BaseEndpoint::join), which keeps the
  /// base path prefix and rejects dot segments, `//` network-path references,
  /// and `#` fragments, `resolve_into` drops the base path's last segment on
  /// merge, removes dot segments (clamping `..` at root), and lets `reference`
  /// replace the authority or scheme. Use `resolve_into` for peer-chosen
  /// references (such as HTTP `Location` redirects), never for constructing API
  /// paths. Resolve against the URI of the request that was sent (after a
  /// [`BaseEndpoint::join`](crate::BaseEndpoint::join), the joined URI), strip
  /// any fragment with [`Uri::without_fragment`] (RFC 9110 §10.2.2 permits
  /// fragments in `Location`, such as `Location: /People.html#tim`), and
  /// validate the result with
  /// [`Endpoint::from_uri`](crate::Endpoint::from_uri) before dialling.
  ///
  /// Only literal `.` and `..` path segments are removed per RFC 3986 §5.2.4;
  /// percent-encoded spellings such as `%2e` stay verbatim (`http://a/b/c`
  /// with `%2e%2e/g` resolves to `http://a/b/%2e%2e/g`).
  /// [`Uri::normalize_into`] with
  /// [`NormalizeMode::Syntax`](crate::NormalizeMode::Syntax) folds them; apply
  /// path policy after that. Base paths ending in `..` or containing `%2e` also
  /// follow RFC 3986 §5.2.3 literally (`http://a/b/..` with `g` resolves to
  /// `http://a/b/g`; RFC 3986 erratum 4789 is Held for Document Update), and
  /// excess `..` segments clamp at root (`../../../g` becomes `http://a/g`;
  /// RFC 3986 erratum 4547 is also Held for Document Update). Normalise the
  /// base first when it may end in `..` or contain `%2e` segments.
  ///
  /// On `Ok`, bytes in `out` past the returned `Uri::as_str().len()` are
  /// unspecified (they may hold popped path segments). On any `Err`, nothing is
  /// written to `out`.
  ///
  /// # Errors
  ///
  /// Returns [`ResolveError::AuthoritylessDoubleSlash`] if the target has no
  /// authority and its reduced path would begin with `//`. This check runs
  /// before the buffer size check and takes precedence over
  /// [`ResolveError::BufferTooSmall`].
  ///
  /// Returns [`ResolveError::BufferTooSmall`] if `out.len()` is less than
  /// [`Uri::resolved_max_len`] (with `need` equal to that worst-case bound, or
  /// `usize::MAX` on length overflow).
  pub fn resolve_into<'out>(
    &self,
    reference: UriRef<'_>,
    out: &'out mut [u8],
  ) -> Result<Uri<'out>, ResolveError> {
    let (target_scheme, target_authority, do_rds, prefix, tail, target_query, target_fragment) =
      if let Some(r_scheme) = reference.scheme() {
        (
          r_scheme,
          reference.authority(),
          true,
          b"".as_slice(),
          reference.path().as_bytes(),
          reference.query(),
          reference.fragment(),
        )
      } else if let Some(r_auth) = reference.authority() {
        (
          self.scheme(),
          Some(r_auth),
          true,
          b"".as_slice(),
          reference.path().as_bytes(),
          reference.query(),
          reference.fragment(),
        )
      } else {
        let b_auth = self.authority();
        let r_path = reference.path();
        if r_path.is_empty() {
          (
            self.scheme(),
            b_auth,
            false,
            b"".as_slice(),
            self.path().as_bytes(),
            reference.query().or_else(|| self.query()),
            reference.fragment(),
          )
        } else if r_path.as_bytes().first() == Some(&b'/') {
          (
            self.scheme(),
            b_auth,
            true,
            b"".as_slice(),
            r_path.as_bytes(),
            reference.query(),
            reference.fragment(),
          )
        } else {
          let prefix = merge_prefix(b_auth.is_some(), self.path().as_bytes());
          (
            self.scheme(),
            b_auth,
            true,
            prefix,
            r_path.as_bytes(),
            reference.query(),
            reference.fragment(),
          )
        }
      };

    if do_rds && target_authority.is_none() {
      let mut counter = DoubleSlashCounter::new();
      walk_path(prefix, tail, literal_dot_class, &mut counter);
      if counter.is_double_slash() {
        return Err(ResolveError::AuthoritylessDoubleSlash);
      }
    }

    let need = checked_max_len(self, reference).unwrap_or(usize::MAX);
    if out.len() < need {
      return Err(ResolveError::BufferTooSmall(BufferTooSmall {
        need,
        have: out.len(),
      }));
    }

    let mut writer = Writer { out, w: 0 };
    writer.push_bytes(target_scheme.as_bytes());
    let scheme_end = writer.w;
    writer.push_byte(b':');

    let mut flags = FLAG_SCHEME;
    let mut authority_end: usize = 0;
    let mut userinfo_at: usize = 0;
    let mut port_colon: usize = 0;
    let mut host_kind = HostKind::RegName;

    if let Some(auth) = target_authority {
      flags |= FLAG_AUTHORITY;
      writer.push_bytes(b"//");
      let auth_start = writer.w;
      writer.push_bytes(auth.as_str().as_bytes());
      authority_end = writer.w;
      if auth.has_userinfo {
        flags |= FLAG_USERINFO;
        userinfo_at = auth_start.saturating_add(auth.userinfo_at);
      }
      if auth.has_port {
        flags |= FLAG_PORT;
        port_colon = auth_start.saturating_add(auth.port_colon);
      }
      host_kind = auth.host_kind;
    }

    let path_start = writer.w;
    if do_rds {
      let mut sink = CopyPathSink {
        writer: &mut writer,
        path_start,
      };
      walk_path(prefix, tail, literal_dot_class, &mut sink);
    } else {
      writer.push_bytes(tail);
    }
    let path_end = writer.w;

    let mut query_end = path_end;
    if let Some(q) = target_query {
      flags |= FLAG_QUERY;
      writer.push_byte(b'?');
      writer.push_bytes(q.as_bytes());
      query_end = writer.w;
    }

    if let Some(f) = target_fragment {
      flags |= FLAG_FRAGMENT;
      writer.push_byte(b'#');
      writer.push_bytes(f.as_bytes());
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

  /// Resolves `reference` against `self` per RFC 3986 §5.2 into an owned `String`.
  ///
  /// Allocates [`Uri::resolved_max_len`] zeroed bytes, delegates to
  /// [`Uri::resolve_into`], and truncates to the resolved length.
  ///
  /// # Errors
  ///
  /// Returns [`ResolveError::AuthoritylessDoubleSlash`] if the target has no
  /// authority and its reduced path would begin with `//`. Never returns
  /// [`ResolveError::BufferTooSmall`].
  ///
  /// # Panics
  ///
  /// Panics on allocation failure or capacity overflow.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
  )]
  pub fn resolve_to_string(
    &self,
    reference: UriRef<'_>,
  ) -> Result<std::string::String, ResolveError> {
    let mut buf = std::vec![0u8; self.resolved_max_len(reference)];
    let len = self.resolve_into(reference, &mut buf)?.as_str().len();
    buf.truncate(len);
    if buf.capacity() > len.saturating_mul(2) {
      buf.shrink_to_fit();
    }
    match std::string::String::from_utf8(buf) {
      Ok(s) => Ok(s),
      Err(_) => Ok(std::string::String::new()),
    }
  }
}
