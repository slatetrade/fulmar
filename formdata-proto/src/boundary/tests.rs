// `read_boundary`: the `boundary` group, the bound on the unescaped boundary,
// and a media type read in either grammar.
//
// Every test here runs on every tier: the values are built in fixed buffers.

use super::*;
use http_semantics::media::{media_type, mime_content_type};

/// What a boundary too long to be one is refused with.
const INVALID: FormDataError = FormDataError::Framing(MultipartError::InvalidBoundary);

/// A request field up to its boundary's spelling.
const FIELD: &[u8] = b"multipart/form-data; boundary=";

/// `read_boundary` over the request field `value`, read with RFC 9110 §8.3.1's
/// grammar as `media_type` reads it.
fn read<'o>(value: &[u8], out: &'o mut [u8; MAX_BOUNDARY]) -> Result<&'o [u8], FormDataError> {
  read_boundary(&media_type(value).unwrap(), out)
}

/// `pieces`, written one after another into `buf`.
fn join<'b>(buf: &'b mut [u8], pieces: &[&[u8]]) -> &'b [u8] {
  let mut len = 0;
  for piece in pieces {
    buf[len..len + piece.len()].copy_from_slice(piece);
    len += piece.len();
  }
  &buf[..len]
}

// The group's one member, the plain `boundary`, is the boundary. Two members
// are refused whatever their values, and a starred member alone is no
// boundary. Names match ASCII case-insensitively, and a parameter outside the
// group is ignored, one whose name merely begins with `boundary` included.
#[test]
fn the_boundary_group_has_one_plain_member() {
  type Row<'a> = (&'a [u8], Result<&'a [u8], FormDataError>);
  let mut out = [0u8; MAX_BOUNDARY];
  let rows: &[Row<'_>] = &[
    (b"multipart/form-data; boundary=x", Ok(b"x")),
    (
      b"Multipart/Form-Data; BOUNDARY=\"simple boundary\"",
      Ok(b"simple boundary"),
    ),
    (
      b"multipart/form-data; charset=utf-8; boundaryx=y; boundary=x",
      Ok(b"x"),
    ),
    (b"multipart/form-data", Err(FormDataError::MissingBoundary)),
    (
      b"multipart/form-data; boundary*=utf-8''b",
      Err(FormDataError::MissingBoundary),
    ),
    (
      b"multipart/form-data; boundary=a; boundary=b",
      Err(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary=a; BOUNDARY=a",
      Err(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary=a; boundary*=utf-8''b",
      Err(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary*=utf-8''b; boundary=a",
      Err(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary=a; BOUNDARY*=utf-8''b",
      Err(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary*0=a; boundary*1=b",
      Err(FormDataError::RepeatedBoundary),
    ),
  ];
  for &(value, want) in rows {
    assert_eq!(read(value, &mut out), want, "{}", value.escape_ascii());
  }
}

// The bound is on the boundary once its escapes are undone, and its spelling
// may be longer: one escaped byte makes a 70-byte boundary 71 bytes between
// its quotes. A boundary that does not fit is refused, quoted or not.
#[test]
fn the_bound_is_on_the_unescaped_boundary() {
  let mut buf = [0u8; 128];
  let mut out = [0u8; MAX_BOUNDARY];
  let fits = [b'x'; MAX_BOUNDARY];

  let value = join(&mut buf, &[FIELD, &fits]);
  assert_eq!(read(value, &mut out), Ok(fits.as_slice()));
  let value = join(&mut buf, &[FIELD, &fits, b"x"]);
  assert_eq!(read(value, &mut out), Err(INVALID));

  let value = join(&mut buf, &[FIELD, b"\"\\", &fits, b"\""]);
  assert_eq!(value.len() - FIELD.len(), MAX_BOUNDARY + 3);
  assert_eq!(read(value, &mut out), Ok(fits.as_slice()));
  let value = join(&mut buf, &[FIELD, b"\"\\x", &fits, b"\""]);
  assert_eq!(read(value, &mut out), Err(INVALID));
}

// The type and subtype are not read: `multipart/mixed` and `text/plain` give
// their boundaries. So does a nested part's media type, read in RFC 2045's
// grammar as a part's `Content-Type` is, and the group rule holds there too.
#[test]
fn any_media_type_gives_its_boundary() {
  let mut out = [0u8; MAX_BOUNDARY];
  assert_eq!(
    read(b"multipart/mixed; boundary=x", &mut out),
    Ok(b"x".as_slice())
  );
  assert_eq!(
    read(b"text/plain; boundary=x", &mut out),
    Ok(b"x".as_slice())
  );

  let part = mime_content_type(b"multipart/mixed; boundary=BbC04y").unwrap();
  assert_eq!(read_boundary(&part, &mut out), Ok(b"BbC04y".as_slice()));
  let part = mime_content_type(b"multipart/mixed; boundary=a; Boundary*=b").unwrap();
  assert_eq!(
    read_boundary(&part, &mut out),
    Err(FormDataError::RepeatedBoundary)
  );
}
