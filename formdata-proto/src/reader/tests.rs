// Building a reader: the request's `Content-Type` through both constructors
// that read it, a bare boundary in either flavour, the scratch the
// discontiguous feed owns, and `into_scratch`.
//
// Every test here runs on every tier, from fixed buffers, except the one in
// the `heap` module at the end, which keeps its scratch in a `Box`.

use super::*;
use http_semantics::multipart::MultipartError;

/// What a boundary RFC 2046 §5.1.1 does not admit is refused with.
const INVALID: FormDataError = FormDataError::Framing(MultipartError::InvalidBoundary);

/// What a scratch shorter than the head limit is refused with.
const TOO_SHORT: FormDataError = FormDataError::Framing(MultipartError::ScratchTooShort);

/// The head limit of most rows here, and the length of the scratch that holds
/// it.
const HEAD: usize = 64;

/// The default limits, with a head limit of `HEAD`.
const LIMITS: Limits = Limits::new().with_max_part_head_bytes(HEAD);

/// A request field up to its boundary's spelling.
const FIELD: &[u8] = b"multipart/form-data; boundary=";

/// `pieces`, written one after another into `buf`.
fn join<'b>(buf: &'b mut [u8], pieces: &[&[u8]]) -> &'b [u8] {
  let mut len = 0;
  for piece in pieces {
    buf[len..len + piece.len()].copy_from_slice(piece);
    len += piece.len();
  }
  &buf[..len]
}

// The request's `Content-Type`, each refused value with its typed reason,
// through both constructors that read it. The value is read before the
// scratch is measured, so with an empty scratch a refused value keeps its own
// reason, and an accepted one is refused for the scratch.
#[test]
fn the_content_type_is_multipart_form_data_with_one_boundary() {
  let mut long = [0u8; 128];
  let long = join(&mut long, &[FIELD, &[b'x'; 71]]);
  // 71 bytes between the quotes, and 70 once the escape is undone.
  let mut escaped = [0u8; 128];
  let escaped = join(&mut escaped, &[FIELD, b"\"\\x", &[b'x'; 69], b"\""]);
  let rows: &[(&[u8], Option<FormDataError>)] = &[
    (b"multipart/form-data; boundary=x", None),
    (b"Multipart/Form-Data; BOUNDARY=\"simple boundary\"", None),
    (escaped, None),
    (b"multipart/form-data; charset=utf-8; boundary=x", None),
    (
      b"multipart/mixed; boundary=x",
      Some(FormDataError::NotFormData),
    ),
    (b"multipart/form-data", Some(FormDataError::MissingBoundary)),
    (b"multipart/form-data; boundary=\"\"", Some(INVALID)),
    (long, Some(INVALID)),
    (b"multipart/form-data; boundary=\"x \"", Some(INVALID)),
    (
      b"multipart/form-data; boundary=a; boundary=b",
      Some(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary=a; BOUNDARY=a",
      Some(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary=a; boundary*=utf-8''b",
      Some(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary*=utf-8''b; boundary=a",
      Some(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary*0=a; boundary*1=b",
      Some(FormDataError::RepeatedBoundary),
    ),
    (
      b"multipart/form-data; boundary*=utf-8''b",
      Some(FormDataError::MissingBoundary),
    ),
    // No RFC 9110 media type: no solidus, a list, and a parameter with no
    // value.
    (b"multipart", Some(FormDataError::ContentType)),
    (
      b"multipart/form-data; boundary=x, text/plain",
      Some(FormDataError::ContentType),
    ),
    (
      b"multipart/form-data; boundary",
      Some(FormDataError::ContentType),
    ),
  ];
  for &(value, want) in rows {
    assert_eq!(
      FormData::from_content_type(value, LIMITS).err(),
      want,
      "{}",
      value.escape_ascii()
    );
    assert_eq!(
      FormData::from_content_type_with_scratch(value, [0u8; HEAD], LIMITS).err(),
      want,
      "{}, with a scratch that holds the head limit",
      value.escape_ascii()
    );
    assert_eq!(
      FormData::from_content_type_with_scratch(value, [0u8; 0], LIMITS).err(),
      want.or(Some(TOO_SHORT)),
      "{}, with an empty scratch",
      value.escape_ascii()
    );
  }
}

// The head limit is the framer's bound on a part head, and the scratch has to
// hold it: an empty scratch is refused unless the limit is 0, and a scratch of
// 8 bytes holds a limit of 8 and not one of 9. A boundary is checked before
// the scratch is measured.
#[test]
fn the_scratch_holds_the_head_limit() {
  let value: &[u8] = b"multipart/form-data; boundary=x";
  let zero = Limits::new().with_max_part_head_bytes(0);
  assert!(FormData::from_content_type_with_scratch(value, [0u8; 0], zero).is_ok());
  for max in [1, HEAD, Limits::new().max_part_head_bytes(), usize::MAX] {
    let limits = Limits::new().with_max_part_head_bytes(max);
    assert_eq!(
      FormData::from_content_type_with_scratch(value, [0u8; 0], limits).err(),
      Some(TOO_SHORT),
      "max_part_head_bytes {max}"
    );
  }

  let eight = Limits::new().with_max_part_head_bytes(8);
  assert!(FormData::from_boundary_with_scratch(b"x", Flavour::Form, [0u8; 8], eight).is_ok());
  let nine = Limits::new().with_max_part_head_bytes(9);
  assert_eq!(
    FormData::from_boundary_with_scratch(b"x", Flavour::Form, [0u8; 8], nine).err(),
    Some(TOO_SHORT)
  );

  assert_eq!(
    FormData::from_boundary_with_scratch(b"", Flavour::Form, [0u8; 0], LIMITS).err(),
    Some(INVALID)
  );
}

// A bare boundary builds a reader in either flavour and for either feed, under
// RFC 2046 §5.1.1's boundary rule. The contiguous feed measures no scratch, so
// any head limit builds one, and its scratch is empty.
#[test]
fn a_bare_boundary_builds_a_reader() {
  for flavour in [Flavour::Form, Flavour::Nested] {
    assert!(FormData::from_boundary(b"BbC04y", flavour, LIMITS).is_ok());
    assert!(FormData::from_boundary_with_scratch(b"BbC04y", flavour, [0u8; HEAD], LIMITS).is_ok());
    for refused in [b"".as_slice(), b"x ", &[b'x'; 71]] {
      assert_eq!(
        FormData::from_boundary(refused, flavour, LIMITS).err(),
        Some(INVALID),
        "{}",
        refused.escape_ascii()
      );
      assert_eq!(
        FormData::from_boundary_with_scratch(refused, flavour, [0u8; HEAD], LIMITS).err(),
        Some(INVALID),
        "{}",
        refused.escape_ascii()
      );
    }
  }

  let unbounded = Limits::new().with_max_part_head_bytes(usize::MAX);
  let form = FormData::from_boundary(b"x", Flavour::Form, unbounded).unwrap();
  let _: [u8; 0] = form.into_scratch();
}

// `into_scratch` gives back the scratch the reader was built with, as it was
// handed in, and so does a copy of the reader.
#[test]
fn into_scratch_gives_back_the_scratch() {
  let limits = Limits::new().with_max_part_head_bytes(4);
  let form = FormData::from_boundary_with_scratch(b"x", Flavour::Form, *b"abcd", limits).unwrap();
  let copy = form.clone();
  assert_eq!(form.into_scratch(), *b"abcd");
  assert_eq!(copy.into_scratch(), *b"abcd");
}

/// The row that keeps its scratch on the heap: gated to the tiers that have
/// one, since the bare `no_std` tier has neither an allocator nor the
/// `alloc as std` alias.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod heap {
  use super::*;
  use std::boxed::Box;

  // `into_scratch` gives back the very box the reader was built with. Each
  // pointer is read from a bound value, never from a temporary.
  #[test]
  fn into_scratch_gives_back_the_same_box() {
    let scratch: Box<[u8]> = std::vec![0u8; HEAD].into_boxed_slice();
    let at = scratch.as_ptr();
    let form =
      FormData::from_content_type_with_scratch(b"multipart/form-data; boundary=x", scratch, LIMITS)
        .unwrap();
    let back = form.into_scratch();
    assert_eq!(back.as_ptr(), at);
    assert_eq!(back.len(), HEAD);
  }
}
