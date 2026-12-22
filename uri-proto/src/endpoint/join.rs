//! Base endpoints and relative-path joining without dropping the base path prefix.

#[cfg(feature = "cower")]
use super::fmt_parts;
use super::{
  Endpoint, EndpointError, EndpointErrorKind, RequestTarget, Scheme, checked_rendered_len,
  write_parts,
};
use crate::{
  class::{PCHAR, QUERY, run, scan},
  error::{BufferTooSmall, UriErrorKind},
  uri::Uri,
};

/// An endpoint a relative path is joined onto: an [`Endpoint`] with no query.
///
/// `Display` writes [`BaseEndpoint::as_str`]; `Debug` prints structural
/// metadata through [`Endpoint`], withholding all host and path bytes.
#[derive(Copy, Clone)]
pub struct BaseEndpoint<'a> {
  endpoint: Endpoint<'a>,
}

fn cut_at_semicolon(piece: &[u8]) -> &[u8] {
  let mut i: usize = 0;
  while let Some(&b) = piece.get(i) {
    if b == b';' {
      return piece.get(..i).unwrap_or_default();
    }
    i = i.saturating_add(1);
  }
  piece
}

fn is_dot_piece(piece: &[u8]) -> bool {
  matches!(
    cut_at_semicolon(piece),
    b"."
      | b".."
      | b"%2e"
      | b"%2E"
      | b".%2e"
      | b".%2E"
      | b"%2e."
      | b"%2E."
      | b"%2e%2e"
      | b"%2E%2E"
      | b"%2e%2E"
      | b"%2E%2e"
  )
}

fn is_encoded_sep(seg: &[u8], i: usize) -> bool {
  matches!(
    (
      seg.get(i),
      seg.get(i.saturating_add(1)),
      seg.get(i.saturating_add(2)),
    ),
    (Some(&b'%'), Some(&b'2'), Some(&(b'F' | b'f')))
      | (Some(&b'%'), Some(&b'5'), Some(&(b'C' | b'c')))
  )
}

fn is_plain_dot_segment(seg: &[u8]) -> bool {
  matches!(
    seg,
    [b'.'] | [b'.', b'.'] | [b'.', b';', ..] | [b'.', b'.', b';', ..]
  )
}

fn segment_is_dot(seg: &[u8], has_pct: bool) -> bool {
  if has_pct {
    segment_has_dot(seg)
  } else {
    is_plain_dot_segment(seg)
  }
}

fn segment_has_dot(seg: &[u8]) -> bool {
  let mut piece_start: usize = 0;
  let mut i: usize = 0;
  while let Some(&b) = seg.get(i) {
    if b == b'%' {
      if is_encoded_sep(seg, i) {
        if is_dot_piece(seg.get(piece_start..i).unwrap_or_default()) {
          return true;
        }
        i = i.saturating_add(3);
        piece_start = i;
        continue;
      }
      i = i.saturating_add(3);
    } else {
      i = i.saturating_add(1);
    }
  }
  is_dot_piece(seg.get(piece_start..).unwrap_or_default())
}

impl<'a> BaseEndpoint<'a> {
  /// Parses a base endpoint (an [`Endpoint`] with no query).
  ///
  /// Checks run in component order, so a query is reported as
  /// [`EndpointErrorKind::Query`] at its `?` before any fragment.
  ///
  /// # Errors
  ///
  /// Returns [`EndpointError`] on syntax or profile violations, including a
  /// query component.
  pub fn parse(input: &'a str) -> Result<Self, EndpointError> {
    let uri = Uri::parse(input)?;
    let endpoint = Endpoint::from_uri_inner(uri, true)?;
    Ok(Self { endpoint })
  }

  /// Promotes an existing [`Endpoint`] if it carries no query.
  ///
  /// # Errors
  ///
  /// Returns [`EndpointError`] with [`EndpointErrorKind::Query`] at the `?` if
  /// `endpoint` has a query.
  pub fn from_endpoint(endpoint: Endpoint<'a>) -> Result<Self, EndpointError> {
    if let Some(q) = endpoint.query() {
      let q_mark = endpoint
        .as_str()
        .len()
        .saturating_sub(q.len())
        .saturating_sub(1);
      return Err(EndpointError::new(EndpointErrorKind::Query, q_mark));
    }
    Ok(Self { endpoint })
  }

  /// The underlying [`Endpoint`].
  pub const fn endpoint(&self) -> Endpoint<'a> {
    self.endpoint
  }

  /// The full base endpoint slice as parsed.
  pub const fn as_str(&self) -> &'a str {
    self.endpoint.as_str()
  }

  /// Concatenates a relative `path` (with optional `?query`) onto `self` without
  /// writing a `//` at the seam or dropping the base path prefix.
  ///
  /// Unlike RFC 3986 §5.2 relative resolution, the base path's last segment is
  /// always preserved. Errors carry byte offsets into `path`. The dot-segment
  /// check covers RFC 3986 dot-segments, plus the pieces that a server decoding
  /// once or stripping `;`-parameters would see. It does not cover double
  /// encoding or overlong UTF-8.
  ///
  /// # Errors
  ///
  /// Returns [`JoinError`] when `path` begins with `//`, contains a dot-segment,
  /// carries a `#` fragment, or violates RFC 3986 path/query syntax.
  pub fn join<'t>(&self, path: &'t str) -> Result<Joined<'t>, JoinError>
  where
    'a: 't,
  {
    let bytes = path.as_bytes();
    if bytes.first() == Some(&b'/') && bytes.get(1) == Some(&b'/') {
      return Err(JoinError::new(JoinErrorKind::NetworkPath, 0));
    }

    let mut i: usize = 0;
    let mut query_start: Option<usize> = None;

    loop {
      let seg_start = i;
      let plain_end = scan(bytes, seg_start, PCHAR);
      let (seg_end, has_pct) = if bytes.get(plain_end) == Some(&b'%') {
        let end = run(bytes, plain_end, PCHAR)
          .map_err(|at| JoinError::new(JoinErrorKind::Syntax(UriErrorKind::Percent), at))?;
        (end, true)
      } else {
        (plain_end, false)
      };
      let seg = bytes.get(seg_start..seg_end).unwrap_or_default();
      match bytes.get(seg_end) {
        None => {
          if segment_is_dot(seg, has_pct) {
            return Err(JoinError::new(JoinErrorKind::DotSegment, seg_start));
          }
          break;
        }
        Some(&b'/') => {
          if segment_is_dot(seg, has_pct) {
            return Err(JoinError::new(JoinErrorKind::DotSegment, seg_start));
          }
          i = seg_end.saturating_add(1);
        }
        Some(&b'?') => {
          if segment_is_dot(seg, has_pct) {
            return Err(JoinError::new(JoinErrorKind::DotSegment, seg_start));
          }
          query_start = Some(seg_end.saturating_add(1));
          break;
        }
        Some(&b'#') => {
          if segment_is_dot(seg, has_pct) {
            return Err(JoinError::new(JoinErrorKind::DotSegment, seg_start));
          }
          return Err(JoinError::new(JoinErrorKind::Fragment, seg_end));
        }
        Some(_) => {
          return Err(JoinError::new(
            JoinErrorKind::Syntax(UriErrorKind::Path),
            seg_end,
          ));
        }
      }
    }

    let empty_query = if let Some(q_start) = query_start {
      let q_end = run(bytes, q_start, QUERY)
        .map_err(|at| JoinError::new(JoinErrorKind::Syntax(UriErrorKind::Percent), at))?;
      match bytes.get(q_end) {
        None => q_start == bytes.len(),
        Some(&b'#') => return Err(JoinError::new(JoinErrorKind::Fragment, q_end)),
        Some(_) => {
          return Err(JoinError::new(
            JoinErrorKind::Syntax(UriErrorKind::Query),
            q_end,
          ));
        }
      }
    } else {
      false
    };

    let base_path = self.endpoint.path();
    let r_starts_slash = bytes.first() == Some(&b'/');
    let (slash, tail) = if base_path.is_empty() {
      (!r_starts_slash, path)
    } else if base_path.as_bytes().last() == Some(&b'/') {
      if r_starts_slash {
        (false, path.get(1..).unwrap_or_default())
      } else {
        (false, path)
      }
    } else if path.is_empty() || r_starts_slash || bytes.first() == Some(&b'?') {
      (false, path)
    } else {
      (true, path)
    };

    Ok(Joined {
      base: self.endpoint.as_str(),
      path_offset: self.endpoint.path_offset(),
      scheme: self.endpoint.scheme(),
      slash,
      tail,
      empty_query,
    })
  }
}

impl core::fmt::Debug for BaseEndpoint<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_tuple("BaseEndpoint").field(&self.endpoint).finish()
  }
}

impl core::fmt::Display for BaseEndpoint<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// The joined URI produced by [`BaseEndpoint::join`].
///
/// `Display` and [`Joined::write_into`] write the absolute URI; [`Joined::target`]
/// gives its request target. `Debug` prints structural lengths and flags only,
/// withholding all host, path, and query bytes.
#[derive(Copy, Clone)]
pub struct Joined<'t> {
  base: &'t str,
  path_offset: usize,
  scheme: Scheme,
  slash: bool,
  tail: &'t str,
  empty_query: bool,
}

impl<'t> Joined<'t> {
  /// `Some` when the joined absolute URI is identical to the base slice
  /// (no inserted `/` and empty tail).
  #[must_use]
  pub const fn as_str(&self) -> Option<&'t str> {
    if !self.slash && self.tail.is_empty() {
      Some(self.base)
    } else {
      None
    }
  }

  /// The origin-form request target (or WebSocket resource name) for this
  /// joined URI.
  #[must_use]
  pub fn target(&self) -> RequestTarget<'t> {
    let head = self.base.get(self.path_offset..).unwrap_or_default();
    let tail = if self.scheme.is_websocket() && self.empty_query {
      self
        .tail
        .get(..self.tail.len().saturating_sub(1))
        .unwrap_or_default()
    } else {
      self.tail
    };
    RequestTarget {
      head,
      slash: self.slash,
      tail,
    }
  }

  /// What `Display` writes, in bytes. Saturates at `usize::MAX`.
  pub fn rendered_len(&self) -> usize {
    self
      .base
      .len()
      .saturating_add(usize::from(self.slash))
      .saturating_add(self.tail.len())
  }

  /// Writes the absolute URI into `out` and returns its length. Writes nothing on error.
  ///
  /// # Errors
  ///
  /// Returns [`BufferTooSmall`] when `out.len()` is less than [`Joined::rendered_len`].
  pub fn write_into(&self, out: &mut [u8]) -> Result<usize, BufferTooSmall> {
    let Some(need) = checked_rendered_len(self.base.len(), self.slash, self.tail.len()) else {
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
    write_parts(out, self.base.as_bytes(), self.slash, self.tail.as_bytes());
    Ok(need)
  }

  /// Returns the joined absolute URI as a policy-backed [`cower::Cow<'t, str, P>`](cower::Cow),
  /// borrowing when [`Joined::as_str`] is `Some` and writing directly into `P::Owned`
  /// otherwise (bare `no_std` compatible).
  ///
  /// Note: [`cower::Cow`]'s `Debug` prints the URI bytes. Do not `{:?}`-log
  /// the returned value if the URI carries secrets.
  ///
  /// # Errors
  ///
  /// Returns [`core::fmt::Error`] if `P::Owned` cannot accept the rendered URI.
  #[cfg(feature = "cower")]
  #[cfg_attr(docsrs, doc(cfg(feature = "cower")))]
  pub fn try_to_cower<P>(&self) -> Result<cower::Cow<'t, str, P>, core::fmt::Error>
  where
    P: ?Sized,
    str: cower::ToOwned<P>,
    <str as cower::ToOwned<P>>::Owned: Default + core::fmt::Write,
  {
    if let Some(s) = self.as_str() {
      return Ok(cower::Cow::borrowed(s));
    }
    let mut out = <str as cower::ToOwned<P>>::Owned::default();
    fmt_parts(&mut out, self.base, self.slash, self.tail)?;
    Ok(cower::Cow::owned(out))
  }

  /// Returns the joined absolute URI as a heap-backed [`cower::Cow<'t, str, P>`](cower::Cow),
  /// borrowing when [`Joined::as_str`] is `Some`.
  ///
  /// Note: [`cower::Cow`]'s `Debug` prints the URI bytes. Do not `{:?}`-log
  /// the returned value if the URI carries secrets.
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
  pub fn to_cower<P>(&self) -> cower::Cow<'t, str, P>
  where
    P: ?Sized,
    str: cower::ToOwned<P>,
    <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
  {
    if let Some(s) = self.as_str() {
      return cower::Cow::borrowed(s);
    }
    let mut out = std::string::String::with_capacity(self.rendered_len());
    out.push_str(self.base);
    if self.slash {
      out.push('/');
    }
    out.push_str(self.tail);
    cower::Cow::owned(out.into())
  }
}

impl core::fmt::Debug for Joined<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Joined")
      .field("scheme", &self.scheme)
      .field("base_len", &self.base.len())
      .field("slash", &self.slash)
      .field("tail_len", &self.tail.len())
      .finish_non_exhaustive()
  }
}

impl core::fmt::Display for Joined<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.base)?;
    if self.slash {
      f.write_str("/")?;
    }
    f.write_str(self.tail)
  }
}

/// Where and why a relative path could not be joined onto a [`BaseEndpoint`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct JoinError {
  kind: JoinErrorKind,
  at: usize,
}

impl JoinError {
  pub(crate) const fn new(kind: JoinErrorKind, at: usize) -> Self {
    Self { kind, at }
  }

  /// The syntax or path safety rule that rejected the relative path.
  pub const fn kind(&self) -> JoinErrorKind {
    self.kind
  }

  /// Byte offset into the `path` argument passed to [`BaseEndpoint::join`].
  pub const fn at(&self) -> usize {
    self.at
  }
}

impl core::fmt::Display for JoinError {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write!(f, "{} at byte {}", self.kind.message(), self.at)
  }
}

impl core::error::Error for JoinError {}

/// Which rule rejected a relative path in [`BaseEndpoint::join`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum JoinErrorKind {
  /// Path, query, or percent-encoding syntax violation (`Path`, `Query`, or `Percent`).
  Syntax(UriErrorKind),
  /// Path begins with `//` (a network-path reference).
  NetworkPath,
  /// Path has a `.` or `..` segment.
  ///
  /// Covers RFC 3986 dot-segments, plus the pieces that a server decoding once
  /// or stripping `;`-parameters would see. It does not cover double encoding
  /// or overlong UTF-8.
  DotSegment,
  /// Fragment identifiers are not allowed.
  Fragment,
}

impl JoinErrorKind {
  pub(crate) const fn message(self) -> &'static str {
    match self {
      Self::Syntax(inner) => inner.message(),
      Self::NetworkPath => "path begins with \"//\"",
      Self::DotSegment => "path has a \".\" or \"..\" segment",
      Self::Fragment => "fragment is not allowed",
    }
  }
}
