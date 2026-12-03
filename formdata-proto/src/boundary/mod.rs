//! How a multipart media type's `boundary` parameter is read.

use http_semantics::{media::MediaType, multipart::MultipartError};

use crate::FormDataError;

/// RFC 2046 §5.1.1's longest boundary, in bytes, and so the length of the
/// buffer [`read_boundary`] writes a boundary into.
pub const MAX_BOUNDARY: usize = 70;

/// The name the `boundary` group is built on.
const BOUNDARY: &[u8] = b"boundary";

/// A parameter of the `boundary` group, by the form of its name.
enum Member {
  /// `boundary` itself.
  Plain,
  /// `boundary*`, `boundary*0`, and every other name that `boundary*` begins.
  Starred,
}

/// The member of the `boundary` group that `name` names, matched ASCII
/// case-insensitively, or `None` for a name outside the group.
fn group_member(name: &[u8]) -> Option<Member> {
  let (base, rest) = name.split_at_checked(BOUNDARY.len())?;
  if !base.eq_ignore_ascii_case(BOUNDARY) {
    return None;
  }
  match rest.first() {
    None => Some(Member::Plain),
    Some(b'*') => Some(Member::Starred),
    Some(_) => None,
  }
}

/// Reads the boundary out of a multipart media type's parameters, and writes
/// it into `out` with its escapes undone.
///
/// [`FormData::from_content_type`](crate::FormData::from_content_type) reads
/// the request's `Content-Type` with this. A caller that reads a nested
/// `multipart/mixed` part (RFC 7578 §4.3) reads the inner boundary out of the
/// part's media type with it too, and builds the inner reader from it with
/// [`FormData::from_boundary_with_scratch`](crate::FormData::from_boundary_with_scratch)
/// and [`Flavour::Nested`](crate::Flavour::Nested).
///
/// # The `boundary` group
///
/// `boundary` counts as one parameter together with every parameter named
/// `boundary` and then `*` and anything after it, such as `boundary*` and
/// `boundary*0`. Names are matched ASCII case-insensitively, and every
/// parameter outside the group is ignored.
///
/// - **The boundary is the value of the group's one member,** which must be
///   the plain `boundary`.
/// - **Two members are refused,** whatever their values and whether or not
///   either is starred. A reader that picked one of two boundaries would frame
///   the same body differently from a reader that picked the other.
/// - **A starred member alone is no boundary,** and its value is not read.
///
/// # The value
///
/// A quoted value has its escapes undone: each backslash and the byte behind
/// it become that byte. The boundary is written into `out`, and the part of
/// `out` it fills is returned.
///
/// `out` is [`MAX_BOUNDARY`] bytes long, so the bound is on the boundary once
/// its escapes are undone. A quoted spelling longer than 70 bytes is read
/// whenever the boundary it spells fits.
///
/// Nothing else is checked here. The media type's type and subtype are the
/// caller's to check. The boundary's bytes are the framer's: a reader built
/// from them refuses one that is not RFC 2046 §5.1.1's
/// `boundary := 0*69<bchars> bcharsnospace`, with
/// [`FormDataError::Framing`] carrying [`MultipartError::InvalidBoundary`].
///
/// # Errors
///
/// - [`FormDataError::RepeatedBoundary`] for two members of the group.
/// - [`FormDataError::MissingBoundary`] for no member, or a starred one alone.
/// - [`FormDataError::Framing`] with [`MultipartError::InvalidBoundary`] for a
///   boundary longer than [`MAX_BOUNDARY`] bytes once its escapes are undone.
/// - [`FormDataError::ContentType`] when the parameters cannot be walked. A
///   media type that [`media_type`](http_semantics::media::media_type) or
///   [`mime_content_type`](http_semantics::media::mime_content_type) returned
///   has had every parameter walked already, so it never gives this.
pub fn read_boundary<'o>(
  media: &MediaType<'_>,
  out: &'o mut [u8; MAX_BOUNDARY],
) -> Result<&'o [u8], FormDataError> {
  let mut seen = false;
  let mut plain = None;
  for param in media.params() {
    let (name, value) = param.map_err(|_| FormDataError::ContentType)?;
    let Some(member) = group_member(name) else {
      continue;
    };
    if seen {
      return Err(FormDataError::RepeatedBoundary);
    }
    seen = true;
    if let Member::Plain = member {
      plain = Some(value);
    }
  }
  let value = plain.ok_or(FormDataError::MissingBoundary)?;
  // `unescape_into` counts the unescaped length before it writes, so a
  // boundary that does not fit is refused whatever its spelling's length.
  let len = value
    .unescape_into(out.as_mut_slice())
    .map_err(|_| FormDataError::Framing(MultipartError::InvalidBoundary))?;
  // `len` is at most `out`'s length, so the slice is always there.
  out
    .get(..len)
    .ok_or(FormDataError::Framing(MultipartError::InvalidBoundary))
}

#[cfg(test)]
mod tests;
