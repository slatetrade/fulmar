//! RFC 3987 §6.5 / RFC 3986 §5.2 strict reference resolution and shared §5.2.4
//! path-segment walker.

// Per RFC 3987 §6.5: "Processing of relative IRI references against a base is
// handled straightforwardly; the algorithms of [RFC3986] can be applied
// directly, treating the characters additionally allowed in IRI references in
// the same way that unreserved characters are in URI references."

use uri_proto::BufferTooSmall;

use crate::error::ResolveError;

use super::{
  FLAG_ASCII, FLAG_AUTHORITY, FLAG_FRAGMENT, FLAG_PORT, FLAG_QUERY, FLAG_SCHEME, FLAG_USERINFO,
  HostKind, Iri, IriRef, slice_str,
};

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

/// Zero-allocation dry-run counter tracking whether `remove_dot_segments`
/// produces a path starting with `//`.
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

/// Pops the last segment (and its preceding `/`, if any) from `out[path_start..*w]`.
///
/// UTF-8 safe: ASCII `/` (`0x2F`) never appears inside a multi-byte UTF-8 sequence,
/// so scanning backward for `b'/'` always stops on a UTF-8 char boundary.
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
  #[inline]
  pub(crate) fn push_byte(&mut self, b: u8) {
    if let Some(slot) = self.out.get_mut(self.w) {
      *slot = b;
      self.w = self.w.saturating_add(1);
    }
  }

  #[inline]
  pub(crate) fn push_bytes(&mut self, bytes: &[u8]) {
    if !bytes.is_empty()
      && let Some(tail) = self.out.get_mut(self.w..)
      && let Some((dst, _)) = tail.split_at_mut_checked(bytes.len())
    {
      dst.copy_from_slice(bytes);
      self.w = self.w.saturating_add(bytes.len());
    }
  }

  #[inline]
  pub(crate) fn finish(self) -> Option<&'out str> {
    let w = self.w;
    let buf: &'out [u8] = self.out;
    core::str::from_utf8(buf.get(..w)?).ok()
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

#[derive(Copy, Clone)]
struct RawAuthority<'a> {
  src: &'a str,
  userinfo_end: usize,
  host_end: usize,
  host_kind: HostKind,
  has_userinfo: bool,
  has_port: bool,
}

impl<'a> RawAuthority<'a> {
  #[inline]
  fn from_iri_ref(iri_ref: &IriRef<'a>) -> Option<Self> {
    if (iri_ref.flags & FLAG_AUTHORITY) == 0 {
      return None;
    }
    let auth_start = if iri_ref.is_relative() {
      2
    } else {
      iri_ref.scheme_end.saturating_add(3)
    };
    let src = slice_str(iri_ref.src, auth_start, iri_ref.authority_end);
    let has_userinfo = (iri_ref.flags & FLAG_USERINFO) != 0;
    let userinfo_end = if has_userinfo {
      iri_ref.userinfo_at.saturating_sub(auth_start)
    } else {
      0
    };
    let has_port = (iri_ref.flags & FLAG_PORT) != 0;
    let host_end = if has_port {
      iri_ref.port_colon.saturating_sub(auth_start)
    } else {
      src.len()
    };
    Some(Self {
      src,
      userinfo_end,
      host_end,
      host_kind: iri_ref.host_kind,
      has_userinfo,
      has_port,
    })
  }
}

fn checked_opt_part(part: Option<&str>) -> Option<usize> {
  match part {
    Some(s) => s.len().checked_add(1),
    None => Some(0),
  }
}

fn checked_max_len(base: &Iri<'_>, reference: IriRef<'_>) -> Option<usize> {
  if !reference.is_relative() {
    return Some(reference.as_str().len());
  }
  if (reference.flags & FLAG_AUTHORITY) != 0 {
    return base
      .inner
      .scheme_end
      .checked_add(1)?
      .checked_add(reference.as_str().len());
  }
  let base_has_auth = (base.inner.flags & FLAG_AUTHORITY) != 0;
  let base_prefix = if base_has_auth {
    base.inner.authority_end
  } else {
    base.inner.scheme_end.checked_add(1)?
  };
  let r_path = reference.path();
  let b_path = base.path();
  let (path_bound, query) = if r_path.is_empty() {
    (b_path.len(), reference.query().or_else(|| base.query()))
  } else if r_path.as_bytes().first() == Some(&b'/') {
    (r_path.len(), reference.query())
  } else {
    let merge_bound = if base_has_auth && b_path.is_empty() {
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

struct ResolvePlan<'a> {
  target_scheme: &'a str,
  target_authority: Option<RawAuthority<'a>>,
  do_rds: bool,
  prefix: &'a [u8],
  tail: &'a [u8],
  target_query: Option<&'a str>,
  target_fragment: Option<&'a str>,
  both_ascii: bool,
}

impl<'a> ResolvePlan<'a> {
  fn new(base: &Iri<'a>, reference: IriRef<'a>) -> Self {
    let both_ascii = base.is_ascii() && reference.is_ascii();
    if let Some(r_scheme) = reference.scheme() {
      Self {
        target_scheme: r_scheme,
        target_authority: RawAuthority::from_iri_ref(&reference),
        do_rds: true,
        prefix: b"",
        tail: reference.path().as_bytes(),
        target_query: reference.query(),
        target_fragment: reference.fragment(),
        both_ascii,
      }
    } else if let Some(r_auth) = RawAuthority::from_iri_ref(&reference) {
      Self {
        target_scheme: base.scheme(),
        target_authority: Some(r_auth),
        do_rds: true,
        prefix: b"",
        tail: reference.path().as_bytes(),
        target_query: reference.query(),
        target_fragment: reference.fragment(),
        both_ascii,
      }
    } else {
      let b_auth = RawAuthority::from_iri_ref(&base.inner);
      let r_path = reference.path();
      if r_path.is_empty() {
        Self {
          target_scheme: base.scheme(),
          target_authority: b_auth,
          do_rds: false,
          prefix: b"",
          tail: base.path().as_bytes(),
          target_query: reference.query().or_else(|| base.query()),
          target_fragment: reference.fragment(),
          both_ascii,
        }
      } else if r_path.as_bytes().first() == Some(&b'/') {
        Self {
          target_scheme: base.scheme(),
          target_authority: b_auth,
          do_rds: true,
          prefix: b"",
          tail: r_path.as_bytes(),
          target_query: reference.query(),
          target_fragment: reference.fragment(),
          both_ascii,
        }
      } else {
        let prefix = merge_prefix(b_auth.is_some(), base.path().as_bytes());
        Self {
          target_scheme: base.scheme(),
          target_authority: b_auth,
          do_rds: true,
          prefix,
          tail: r_path.as_bytes(),
          target_query: reference.query(),
          target_fragment: reference.fragment(),
          both_ascii,
        }
      }
    }
  }

  fn is_authorityless_double_slash(&self) -> bool {
    if !self.do_rds || self.target_authority.is_some() {
      return false;
    }
    let mut counter = DoubleSlashCounter::new();
    walk_path(self.prefix, self.tail, literal_dot_class, &mut counter);
    counter.is_double_slash()
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  fn checked_write_bound(&self) -> Option<usize> {
    let auth_part = match self.target_authority {
      Some(a) => a.src.len().checked_add(2)?,
      None => 0,
    };
    self
      .target_scheme
      .len()
      .checked_add(1)?
      .checked_add(auth_part)?
      .checked_add(self.prefix.len())?
      .checked_add(self.tail.len())?
      .checked_add(checked_opt_part(self.target_query)?)?
      .checked_add(checked_opt_part(self.target_fragment)?)
  }

  fn write_into<'out>(&self, out: &'out mut [u8]) -> Result<Iri<'out>, ResolveError> {
    let have = out.len();
    let mut writer = Writer { out, w: 0 };
    writer.push_bytes(self.target_scheme.as_bytes());
    let scheme_end = writer.w;
    writer.push_byte(b':');

    let mut flags = FLAG_SCHEME;
    let mut authority_end: usize = 0;
    let mut userinfo_at: usize = 0;
    let mut port_colon: usize = 0;
    let mut host_kind = HostKind::None;

    if let Some(auth) = self.target_authority {
      flags |= FLAG_AUTHORITY;
      writer.push_bytes(b"//");
      let auth_start = writer.w;
      writer.push_bytes(auth.src.as_bytes());
      authority_end = writer.w;
      if auth.has_userinfo {
        flags |= FLAG_USERINFO;
        userinfo_at = auth_start.saturating_add(auth.userinfo_end);
      }
      if auth.has_port {
        flags |= FLAG_PORT;
        port_colon = auth_start.saturating_add(auth.host_end);
      }
      host_kind = auth.host_kind;
    }

    let path_start = writer.w;
    if self.do_rds {
      let mut sink = CopyPathSink {
        writer: &mut writer,
        path_start,
      };
      walk_path(self.prefix, self.tail, literal_dot_class, &mut sink);
    } else {
      writer.push_bytes(self.tail);
    }
    let path_end = writer.w;

    let mut query_end = path_end;
    if let Some(q) = self.target_query {
      flags |= FLAG_QUERY;
      writer.push_byte(b'?');
      writer.push_bytes(q.as_bytes());
      query_end = writer.w;
    }

    if let Some(f) = self.target_fragment {
      flags |= FLAG_FRAGMENT;
      writer.push_byte(b'#');
      writer.push_bytes(f.as_bytes());
    }

    let Some(src) = writer.finish() else {
      return Err(ResolveError::BufferTooSmall(BufferTooSmall {
        need: usize::MAX,
        have,
      }));
    };
    if self.both_ascii || src.is_ascii() {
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
}

impl Iri<'_> {
  /// Worst-case byte length needed by [`Iri::resolve_into`] for `reference`.
  ///
  /// Runs in O(1) without scanning path or authority bytes, and saturates at
  /// `usize::MAX`.
  #[must_use]
  pub fn resolved_max_len(&self, reference: IriRef<'_>) -> usize {
    checked_max_len(self, reference).unwrap_or(usize::MAX)
  }

  /// Resolves `reference` against `self` per RFC 3987 §6.5 / RFC 3986 §5.2
  /// (strict) into `out` in a single pass with zero re-parse.
  ///
  /// Uses strict scheme handling and ignores `self`'s fragment per RFC 3986
  /// §5.1 and §5.2.2. Only literal `.` and `..` path segments are removed per
  /// RFC 3986 §5.2.4; percent-encoded spellings such as `%2e` stay verbatim.
  ///
  /// On `Ok`, bytes in `out` past the returned `Iri::as_str().len()` are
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
  /// [`Iri::resolved_max_len`] (with `need` equal to that worst-case bound, or
  /// `usize::MAX` on length overflow).
  pub fn resolve_into<'out>(
    &self,
    reference: IriRef<'_>,
    out: &'out mut [u8],
  ) -> Result<Iri<'out>, ResolveError> {
    let plan = ResolvePlan::new(self, reference);
    if plan.is_authorityless_double_slash() {
      return Err(ResolveError::AuthoritylessDoubleSlash);
    }

    let need = checked_max_len(self, reference).unwrap_or(usize::MAX);
    if out.len() < need {
      return Err(ResolveError::BufferTooSmall(BufferTooSmall {
        need,
        have: out.len(),
      }));
    }

    plan.write_into(out)
  }

  /// Resolves `reference` against `self` per RFC 3987 §6.5 / RFC 3986 §5.2
  /// into an owned `String`.
  ///
  /// # Errors
  ///
  /// Returns [`ResolveError::AuthoritylessDoubleSlash`] if the target has no
  /// authority and its reduced path would begin with `//` (before allocating).
  /// Never returns [`ResolveError::BufferTooSmall`].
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
    reference: IriRef<'_>,
  ) -> Result<std::string::String, ResolveError> {
    let plan = ResolvePlan::new(self, reference);
    if plan.is_authorityless_double_slash() {
      return Err(ResolveError::AuthoritylessDoubleSlash);
    }
    let cap = plan.checked_write_bound().unwrap_or(usize::MAX);
    let mut buf = std::vec![0u8; cap];
    let len = plan.write_into(&mut buf)?.as_str().len();
    buf.truncate(len);
    if buf.capacity() > len.saturating_mul(2) {
      buf.shrink_to_fit();
    }
    Ok(std::string::String::from_utf8(buf).unwrap_or_default())
  }
}
