// The `Content-Disposition` grammar, read straight from a field's value: OWS,
// the type, the `;` list, the attribute, OWS around the `=`, the rule behind a
// value, the two groups, `name*`'s `ext-value`, and the byte order in which
// faults answer.
//
// Every test here runs on every tier: the values are byte strings.

use super::*;

/// What `read` refuses `value` with under `flavour`, or `None` when it reads
/// it.
fn refusal(value: &[u8], flavour: Flavour) -> Option<FormDataError> {
  read(value, flavour).err()
}

/// The raw view of the name `read` gives `value` under [`Flavour::Form`].
fn name(value: &[u8]) -> Option<&[u8]> {
  read(value, Flavour::Form).ok()?.name.map(|name| name.raw())
}

// OWS is admitted around the `;` and on both sides of the `=`, and a `;` with
// nothing but OWS behind it ends the list. Parameters outside the two groups
// are skipped, a name that merely begins like a group's base included, and so
// is a skipped parameter's quoted value, whatever it holds. `{` and `}` are
// RFC 2045 token bytes.
#[test]
fn the_grammar_reads_each_edge_it_admits() {
  let rows: &[(&[u8], &[u8])] = &[
    (b"form-data; name=a", b"a"),
    (b"form-data;name=a", b"a"),
    (b"form-data ; name=a", b"a"),
    (b"form-data\t;\tname=a", b"a"),
    (b"form-data; name = \"a\"", b"a"),
    (b"form-data; name= a", b"a"),
    (b"form-data; name =a", b"a"),
    (b"form-data; name=\"a\" ; filename=b", b"a"),
    (b"form-data; name=a;", b"a"),
    (b"form-data; name=a; ", b"a"),
    (b"form-data; name*=utf-8''a ;", b"utf-8''a"),
    (b"form-data; NAME=a", b"a"),
    (b"form-data; Name*=UTF-8''a", b"UTF-8''a"),
    (b"form-data; x=\"; name=g\"; name=a", b"a"),
    (b"form-data; names=b; namex*=c; filenames=d; name=a", b"a"),
    (b"form-data; size=12; name=a; x-y={z}", b"a"),
  ];
  for &(value, want) in rows {
    assert_eq!(name(value), Some(want), "{}", value.escape_ascii());
  }

  // A `;` straight behind the type, which matters in `Nested`, where no name
  // is required.
  assert!(read(b"file;", Flavour::Nested).is_ok());
  assert!(read(b"file ; ", Flavour::Nested).is_ok());

  // multer's parameter search: a quoted value that holds a `filename` gives
  // no filename here.
  let parsed = read(b"form-data; name=\"a\"; x=\"; filename=g\"", Flavour::Form);
  assert!(parsed.is_ok_and(|parsed| parsed.filename.is_none()));
}

// Each fault of the grammar is `MalformedDisposition`, in either flavour.
#[test]
fn each_fault_of_the_grammar_is_malformed() {
  let rows: &[&[u8]] = &[
    b"",
    b"; name=a",
    b"form-data@; name=a",
    b"form\"data\"; name=a",
    b"form-data name=a",
    b"form-data;; name=a",
    b"form-data; =a",
    b"form-data; name",
    b"form-data; name a",
    b"form-data; name=",
    b"form-data; name=;",
    b"form-data; name=a b",
    b"form-data; name=\"a\" b",
    b"form-data; name=\"a\"b",
    b"form-data; name=\"a",
    b"form-data; name=\"a\\\"",
    b"form-data; name=a (comment)",
    b"form-data; (comment) name=a",
    b"form-data; name=caf\xC3\xA9",
    b"form-data; name=a/b",
    b"form-data; name*=utf-8''a b",
  ];
  for &value in rows {
    for flavour in [Flavour::Form, Flavour::Nested] {
      assert_eq!(
        refusal(value, flavour),
        Some(FormDataError::MalformedDisposition),
        "{}",
        value.escape_ascii()
      );
    }
  }
}

// `name*` is RFC 8187 §3.2.1's `ext-value` in UTF-8: a charset of
// `mime-charsetc` bytes, a language of ALPHA, DIGIT and `-`, each closed by a
// `'`, and a value whose `%` always has two hex digits behind it.
#[test]
fn name_star_is_an_ext_value_in_utf_8() {
  let accepted: &[(&[u8], &[u8])] = &[
    (b"form-data; name*=utf-8''a", b"utf-8''a"),
    (b"form-data; name*=Utf-8'en'a", b"Utf-8'en'a"),
    (b"form-data; name*=utf-8'en-US'a%20b", b"utf-8'en-US'a%20b"),
    (b"form-data; name*=utf-8''", b"utf-8''"),
    (b"form-data; name*=utf-8''a'b", b"utf-8''a'b"),
  ];
  for &(value, want) in accepted {
    assert_eq!(name(value), Some(want), "{}", value.escape_ascii());
  }
  let refused: &[(&[u8], FormDataError)] = &[
    (
      b"form-data; name*=utf8''a",
      FormDataError::UnsupportedCharset,
    ),
    (
      b"form-data; name*=us-ascii''a",
      FormDataError::UnsupportedCharset,
    ),
    (b"form-data; name*=''a", FormDataError::MalformedDisposition),
    (
      b"form-data; name*=utf-8",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8'en",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=u\"tf-8''a",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8'e_n'a",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''%",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''%G0",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a;b",
      FormDataError::MalformedDisposition,
    ),
  ];
  for &(value, want) in refused {
    assert_eq!(
      refusal(value, Flavour::Form),
      Some(want),
      "{}",
      value.escape_ascii()
    );
  }
}

// The first byte at fault answers: the type before any parameter, a second
// member of a group at its attribute, before anything behind it is read, and
// a fault in an earlier value before a later repeat. The two groups are
// counted apart.
#[test]
fn the_first_byte_at_fault_answers() {
  let rows: &[(&[u8], FormDataError)] = &[
    (
      b"attachment; name=a b",
      FormDataError::NotFormDataDisposition,
    ),
    (b"attachment name=a", FormDataError::NotFormDataDisposition),
    (
      b"attachment; name=\"a\"; name=b",
      FormDataError::NotFormDataDisposition,
    ),
    (b"form-data; name=a; name=b c", FormDataError::RepeatedName),
    (b"form-data; name=a; name", FormDataError::RepeatedName),
    (
      b"form-data; name=a; name*=iso-8859-1''x",
      FormDataError::RepeatedName,
    ),
    (
      b"form-data; filename=a; filename*0=\"b",
      FormDataError::RepeatedFilename,
    ),
    (
      b"form-data; name=a b; name=c",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=iso-8859-1'\"'x",
      FormDataError::UnsupportedCharset,
    ),
    (
      b"form-data; name*=iso-8859-1''x; name=c",
      FormDataError::UnsupportedCharset,
    ),
    (
      b"form-data; name*=utf-8''a%2; name=c",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name=a; filename=b; filename=c",
      FormDataError::RepeatedFilename,
    ),
    (
      b"form-data; filename=a; name=b; name=c",
      FormDataError::RepeatedName,
    ),
  ];
  for &(value, want) in rows {
    assert_eq!(
      refusal(value, Flavour::Form),
      Some(want),
      "{}",
      value.escape_ascii()
    );
  }

  // Both groups read at once, neither taken for the other.
  let both = read(b"form-data; filename=b; name=a", Flavour::Form).ok();
  let raw = both.map(|both| {
    (
      both.name.map(|name| name.raw()),
      both.filename.map(|filename| filename.raw()),
    )
  });
  assert_eq!(raw, Some((Some(b"a".as_slice()), Some(b"b".as_slice()))));
}
