// `interpret`, over heads that a real framer run cuts out of a body: the
// head's lines, `Content-Disposition` with its `name` and `filename` groups,
// both views of every value and the accessors that read them,
// `Content-Type`, `Content-Transfer-Encoding`, and the nested flavour.
//
// Every test here runs on every tier, from fixed buffers, except the one in
// the `heap` module at the end, which asserts what `to_decoded` borrows.

use super::*;
use crate::ValueForm;
use http_semantics::multipart::{Event, Framer};

/// The longest head a test frames, and so the framer's bound on a head.
const MAX_HEAD: usize = 512;

/// A `Content-Disposition` line up to its value.
const FIELD: &[u8] = b"Content-Disposition: ";

/// What a buffer that `decode_into` must leave alone is filled with.
const SENTINEL: u8 = 0xA5;

/// `pieces`, written one after another into `buf`.
fn join<'b>(buf: &'b mut [u8], pieces: &[&[u8]]) -> &'b [u8] {
  let mut len = 0;
  for piece in pieces {
    buf[len..len + piece.len()].copy_from_slice(piece);
    len += piece.len();
  }
  &buf[..len]
}

/// Frames `head` as the one part of a body whose boundary is `B`, and hands
/// `check` what `interpret` reads from the head the framer yields, under
/// `flavour`.
fn with_part<R>(
  head: &[u8],
  flavour: Flavour,
  check: impl FnOnce(Result<Part<'_>, FormDataError>) -> R,
) -> R {
  let mut buf = [0u8; 2 * MAX_HEAD];
  let body = join(&mut buf, &[b"--B\r\n", head, b"\r\n\r\n--B--"]);
  let mut framer = Framer::new(b"B", MAX_HEAD).unwrap();
  let mut events = framer.feed(body);
  match events.next() {
    Some(Ok(Event::PartStart(part))) => check(interpret(part, flavour, false)),
    other => panic!("{} framed as {other:?}", head.escape_ascii()),
  }
}

/// What `interpret` refuses `head` with under `flavour`, or `None` when it
/// reads the part.
fn refusal(head: &[u8], flavour: Flavour) -> Option<FormDataError> {
  with_part(head, flavour, |part| part.err())
}

/// What `interpret` refuses a [`Flavour::Form`] head with, when the head is
/// one `Content-Disposition` line whose value is `disposition`.
fn disposition_refusal(disposition: &[u8]) -> Option<FormDataError> {
  let mut buf = [0u8; MAX_HEAD];
  refusal(join(&mut buf, &[FIELD, disposition]), Flavour::Form)
}

/// Which value of a part a row reads.
enum Which {
  /// [`Part::name`].
  Name,
  /// [`Part::filename`].
  Filename,
}

/// A `Content-Disposition` value, the value it is read for, and the two views
/// that value gives.
struct Views {
  /// The field's value. It gives the part a name in every row.
  disposition: &'static [u8],
  /// Which value the row reads.
  which: Which,
  /// The form the value took.
  form: ValueForm,
  /// The raw view.
  raw: &'static [u8],
  /// The decoded view.
  decoded: &'static [u8],
  /// Whether the value holds an escape. Only an escape decodes to a byte that
  /// is not borrowed from the raw view, and `to_decoded` borrows exactly when
  /// there is none.
  escaped: bool,
}

/// A row whose value holds no escape.
const fn literal(
  disposition: &'static [u8],
  which: Which,
  form: ValueForm,
  raw: &'static [u8],
  decoded: &'static [u8],
) -> Views {
  Views {
    disposition,
    which,
    form,
    raw,
    decoded,
    escaped: false,
  }
}

/// A row whose value holds at least one escape.
const fn escaped(
  disposition: &'static [u8],
  which: Which,
  form: ValueForm,
  raw: &'static [u8],
  decoded: &'static [u8],
) -> Views {
  Views {
    disposition,
    which,
    form,
    raw,
    decoded,
    escaped: true,
  }
}

/// Every value read, with both of its views: the value-decoding rows, and the
/// accepted head rows that read a name.
const VIEWS: &[Views] = &[
  // The percent encoders: HTML, and curl's default.
  escaped(
    b"form-data; name=f; filename=\"a%22b.txt\"",
    Which::Filename,
    ValueForm::Quoted,
    b"a%22b.txt",
    b"a\"b.txt",
  ),
  escaped(
    b"form-data; name=\"x%0D%0Ay\"",
    Which::Name,
    ValueForm::Quoted,
    b"x%0D%0Ay",
    b"x\r\ny",
  ),
  literal(
    b"form-data; name=f; filename=\"100%25.txt\"",
    Which::Filename,
    ValueForm::Quoted,
    b"100%25.txt",
    b"100%25.txt",
  ),
  literal(
    b"form-data; name=f; filename=\"%0a\"",
    Which::Filename,
    ValueForm::Quoted,
    b"%0a",
    b"%0a",
  ),
  // The backslash encoders: Go, reqwest's filename, and curl's FORMESCAPE.
  escaped(
    b"form-data; name=f; filename=\"a\\\"b.txt\"",
    Which::Filename,
    ValueForm::Quoted,
    b"a\\\"b.txt",
    b"a\"b.txt",
  ),
  escaped(
    b"form-data; name=f; filename=\"C:\\\\dir\\\\f.txt\"",
    Which::Filename,
    ValueForm::Quoted,
    b"C:\\\\dir\\\\f.txt",
    b"C:\\dir\\f.txt",
  ),
  escaped(
    b"form-data; name=f; filename=\"x\\\\\"",
    Which::Filename,
    ValueForm::Quoted,
    b"x\\\\",
    b"x\\",
  ),
  escaped(
    b"form-data; name=\"a%0Db\"",
    Which::Name,
    ValueForm::Quoted,
    b"a%0Db",
    b"a\rb",
  ),
  // Both conventions in one value, read once from left to right: a backslash
  // before a `%` is a literal byte, and the `%22` behind it still decodes.
  escaped(
    b"form-data; name=f; filename=\"a\\\\b\\\"c%0Ad\"",
    Which::Filename,
    ValueForm::Quoted,
    b"a\\\\b\\\"c%0Ad",
    b"a\\b\"c\nd",
  ),
  escaped(
    b"form-data; name=f; filename=\"\\%22\"",
    Which::Filename,
    ValueForm::Quoted,
    b"\\%22",
    b"\\\"",
  ),
  // A value that carries a pair ends later here than in undici: the first
  // reader differential.
  escaped(
    b"form-data; name=f; filename=\"safe.jpg\\\"; filename=x; y=.php\"",
    Which::Filename,
    ValueForm::Quoted,
    b"safe.jpg\\\"; filename=x; y=.php",
    b"safe.jpg\"; filename=x; y=.php",
  ),
  // reqwest's names.
  escaped(
    b"form-data; name*=utf-8''a%20b",
    Which::Name,
    ValueForm::Extended,
    b"utf-8''a%20b",
    b"a b",
  ),
  escaped(
    b"form-data; name*=UTF-8'en'it's%2Fmine",
    Which::Name,
    ValueForm::Extended,
    b"UTF-8'en'it's%2Fmine",
    b"it's/mine",
  ),
  escaped(
    b"form-data; name*=utf-8''a%2fb",
    Which::Name,
    ValueForm::Extended,
    b"utf-8''a%2fb",
    b"a/b",
  ),
  literal(
    b"form-data; name=\"%20\"",
    Which::Name,
    ValueForm::Quoted,
    b"%20",
    b"%20",
  ),
  escaped(
    b"form-data; name*=utf-8''%22;",
    Which::Name,
    ValueForm::Extended,
    b"utf-8''%22",
    b"\"",
  ),
  // A `%XX` in a `name*` decodes to any byte, the first and the last included.
  escaped(
    b"form-data; name*=utf-8''%00%Ff",
    Which::Name,
    ValueForm::Extended,
    b"utf-8''%00%Ff",
    b"\x00\xFF",
  ),
  // All eleven bytes reqwest leaves as they are beyond `attr-char`.
  literal(
    b"form-data; name*=utf-8'''()*,:=@[\\]",
    Which::Name,
    ValueForm::Extended,
    b"utf-8'''()*,:=@[\\]",
    b"'()*,:=@[\\]",
  ),
  // Literal bytes: backslashes before other bytes, UTF-8, Shift_JIS, a NUL,
  // and empty values.
  literal(
    b"form-data; name=f; filename=\"C:\\dir\\f.txt\"",
    Which::Filename,
    ValueForm::Quoted,
    b"C:\\dir\\f.txt",
    b"C:\\dir\\f.txt",
  ),
  literal(
    b"form-data; name=f; filename=\"\xE4\xB8\xAD\xE6\x96\x87.txt\"",
    Which::Filename,
    ValueForm::Quoted,
    b"\xE4\xB8\xAD\xE6\x96\x87.txt",
    b"\xE4\xB8\xAD\xE6\x96\x87.txt",
  ),
  literal(
    b"form-data; name=f; filename=\"\x95\x5C.txt\"",
    Which::Filename,
    ValueForm::Quoted,
    b"\x95\x5C.txt",
    b"\x95\x5C.txt",
  ),
  literal(
    b"form-data; name=f; filename=\"a.php\x00.jpg\"",
    Which::Filename,
    ValueForm::Quoted,
    b"a.php\x00.jpg",
    b"a.php\x00.jpg",
  ),
  literal(
    b"form-data; name=f; filename=\"\"",
    Which::Filename,
    ValueForm::Quoted,
    b"",
    b"",
  ),
  literal(
    b"form-data; name=\"\"",
    Which::Name,
    ValueForm::Quoted,
    b"",
    b"",
  ),
  // A token is itself.
  literal(
    b"form-data; name=a%22b",
    Which::Name,
    ValueForm::Token,
    b"a%22b",
    b"a%22b",
  ),
  // A trailing `;`, and OWS on both sides of the `=`.
  literal(
    b"form-data; name=\"a\";",
    Which::Name,
    ValueForm::Quoted,
    b"a",
    b"a",
  ),
  literal(
    b"form-data; name = \"a\"",
    Which::Name,
    ValueForm::Quoted,
    b"a",
    b"a",
  ),
  literal(
    b"form-data; name= a",
    Which::Name,
    ValueForm::Token,
    b"a",
    b"a",
  ),
  // .NET's file part: a `filename*` behind the `filename`, spelled as .NET
  // writes the pair. The filename is the `filename`, in its own form, and an
  // admitted pair's `filename` holds no escape.
  literal(
    b"form-data; name=file; filename=test.txt; filename*=utf-8''test.txt",
    Which::Filename,
    ValueForm::Token,
    b"test.txt",
    b"test.txt",
  ),
  literal(
    b"form-data; name=f; filename=\"my file.txt\"; filename*=UTF-8''my%20file.txt",
    Which::Filename,
    ValueForm::Quoted,
    b"my file.txt",
    b"my file.txt",
  ),
  literal(
    b"form-data; name=f; filename=\"a;b.txt\"; filename*=utf-8''a%3Bb.txt; size=3",
    Which::Filename,
    ValueForm::Quoted,
    b"a;b.txt",
    b"a;b.txt",
  ),
  // The accepted names: a head whose only name is a `name*`, and names
  // matched ASCII case-insensitively, the disposition type's included.
  literal(
    b"form-data; name*=utf-8''f",
    Which::Name,
    ValueForm::Extended,
    b"utf-8''f",
    b"f",
  ),
  literal(
    b"form-data; NAME=\"a\"",
    Which::Name,
    ValueForm::Quoted,
    b"a",
    b"a",
  ),
  literal(
    b"Form-Data; name=\"a\"",
    Which::Name,
    ValueForm::Quoted,
    b"a",
    b"a",
  ),
];

/// Frames the head a row's `Content-Disposition` value makes, and hands
/// `check` the value the row reads.
fn with_value(row: &Views, check: impl FnOnce(DispositionValue<'_>)) {
  let mut buf = [0u8; MAX_HEAD];
  let head = join(&mut buf, &[FIELD, row.disposition]);
  with_part(head, Flavour::Form, |part| {
    let part = match part {
      Ok(part) => part,
      Err(error) => panic!("{} refused: {error:?}", row.disposition.escape_ascii()),
    };
    let value = match row.which {
      Which::Name => part.name(),
      Which::Filename => part.filename(),
    };
    match value {
      Some(value) => check(value),
      None => panic!("{} read no such value", row.disposition.escape_ascii()),
    }
  });
}

/// Asserts a row's views through every accessor that reads them.
fn assert_views(value: DispositionValue<'_>, row: &Views) {
  let shown = row.disposition.escape_ascii();
  assert_eq!(value.form(), row.form, "{shown}");
  assert_eq!(value.raw(), row.raw, "{shown}");

  // The chunks: none is empty, a literal run lies inside the raw view and is
  // as long as it can be, and an escape decodes to one byte from elsewhere.
  let raw = value.raw().as_ptr_range();
  let mut joined = [0u8; MAX_HEAD];
  let mut len = 0;
  let mut escapes = 0;
  let mut after_run = false;
  for chunk in value.decoded() {
    assert!(!chunk.is_empty(), "{shown}");
    let run = raw.contains(&chunk.as_ptr());
    if run {
      assert!(!after_run, "{shown}: two literal runs in a row");
    } else {
      assert_eq!(chunk.len(), 1, "{shown}: an escape is one byte");
      escapes += 1;
    }
    after_run = run;
    joined[len..len + chunk.len()].copy_from_slice(chunk);
    len += chunk.len();
  }
  assert_eq!(&joined[..len], row.decoded, "{shown}");
  assert_eq!(escapes > 0, row.escaped, "{shown}");

  // An `out` as long as the raw view suffices. One a byte shorter than the
  // decoded view gets its length back, and is left as it was.
  let mut out = [SENTINEL; MAX_HEAD];
  assert_eq!(
    value.decode_into(&mut out[..row.raw.len()]),
    Ok(row.decoded),
    "{shown}"
  );
  if let Some(short) = row.decoded.len().checked_sub(1) {
    let mut out = [SENTINEL; MAX_HEAD];
    let error = value.decode_into(&mut out[..short]).unwrap_err();
    assert_eq!(error.decoded_len(), row.decoded.len(), "{shown}");
    assert!(out.iter().all(|byte| *byte == SENTINEL), "{shown}");
  }
}

// Every value gives both views, through every accessor.
#[test]
fn every_value_gives_its_raw_and_decoded_views() {
  for row in VIEWS {
    with_value(row, |value| assert_views(value, row));
  }
}

// RFC 7578 §4.2: each refused head, with its typed reason.
#[test]
fn each_refused_head_names_its_reason() {
  let rows: &[(&[u8], FormDataError)] = &[
    (b"", FormDataError::MissingDisposition),
    (b"Content-Type: text/plain", FormDataError::MissingDisposition),
    (
      b"Content-Disposition: attachment; name=\"a\"",
      FormDataError::NotFormDataDisposition,
    ),
    (
      b"Content-Disposition: form-data; filename=\"a.txt\"",
      FormDataError::MissingName,
    ),
    (b"Content-Disposition: form-data", FormDataError::MissingName),
    // A continuation alone is no name: it is skipped.
    (
      b"Content-Disposition: form-data; name*0=\"a\"",
      FormDataError::MissingName,
    ),
    (
      b"Content-Disposition: form-data; name=\"a\"; name=\"b\"",
      FormDataError::RepeatedName,
    ),
    (
      b"Content-Disposition: form-data; name=\"f\"; filename=\"a\"; filename=\"b\"",
      FormDataError::RepeatedFilename,
    ),
    (
      b"Content-Disposition: form-data; name=\"a\"; name*=utf-8''b",
      FormDataError::RepeatedName,
    ),
    (
      b"Content-Disposition: form-data; name*=utf-8''b; name=\"a\"",
      FormDataError::RepeatedName,
    ),
    (
      b"Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; filename*=UTF-8''b.php",
      FormDataError::FilenameMismatch,
    ),
    (
      b"Content-Disposition: form-data; name=\"f\"; filename*=UTF-8''b.php; filename=\"a.txt\"",
      FormDataError::FilenameMismatch,
    ),
    (
      b"Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; FILENAME*=UTF-8''b.php",
      FormDataError::FilenameMismatch,
    ),
    (
      b"Content-Disposition: form-data; name=\"f\"; filename*0=\"a\"; filename*1=\"b.php\"",
      FormDataError::RepeatedFilename,
    ),
    (
      b"Content-Disposition: form-data; name=\"a\"; name*0=\"b\"",
      FormDataError::RepeatedName,
    ),
    (
      b"Content-Disposition: form-data; name=\"a\"; name*0*=utf-8''b",
      FormDataError::RepeatedName,
    ),
    // The file part .NET's `MultipartFormDataContent` writes for a filename
    // outside US-ASCII, here `中文.txt`: its `filename` is an RFC 2047
    // encoded-word, which is not decoded, so the two differ (original issue 95).
    (
      b"Content-Disposition: form-data; name=file; filename=\"=?utf-8?B?5Lit5paHLnR4dA==?=\"; filename*=utf-8''%E4%B8%AD%E6%96%87.txt",
      FormDataError::FilenameMismatch,
    ),
    // An empty pair, whose empty `filename*` ends the field: Busboy skips such
    // a part.
    (
      b"Content-Disposition: form-data; name=\"f\"; filename=\"\"; filename*=utf-8''",
      FormDataError::FilenameMismatch,
    ),
    // A second line of each field read here, the first in another case.
    (
      b"Content-Disposition: form-data; name=\"a\"\r\ncontent-disposition: form-data; name=\"a\"",
      FormDataError::RepeatedField(PartField::Disposition),
    ),
    (
      b"Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\nContent-Type: text/plain",
      FormDataError::RepeatedField(PartField::ContentType),
    ),
    (
      b"Content-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: binary\r\nCONTENT-TRANSFER-ENCODING: binary",
      FormDataError::RepeatedField(PartField::TransferEncoding),
    ),
  ];
  for &(head, want) in rows {
    assert_eq!(
      refusal(head, Flavour::Form),
      Some(want),
      "{}",
      head.escape_ascii()
    );
  }
}

// Each refused value, with its typed reason. The `name*` rows hold a byte of
// each class no sender writes there.
#[test]
fn each_refused_value_names_its_reason() {
  let rows: &[(&[u8], FormDataError)] = &[
    (
      b"form-data; name*=iso-8859-1''x",
      FormDataError::UnsupportedCharset,
    ),
    (
      b"form-data; name*=utf-8''a%2",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=\"utf-8''a\"",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a\"b",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8'\"'x",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name=f; filename=\"dir\\\"",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name=f; filename=\"a\"b.txt\"",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a\x01b",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a\x7Fb",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''caf\xC3\xA9",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a/b",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a<b",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a>b",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a?b",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a{b",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; name*=utf-8''a}b",
      FormDataError::MalformedDisposition,
    ),
  ];
  for &(disposition, want) in rows {
    assert_eq!(
      disposition_refusal(disposition),
      Some(want),
      "{}",
      disposition.escape_ascii()
    );
  }
}

// A `filename*`, or a continuation, that is the only member of the `filename`
// group gives no filename: a `filename*` is read as a `name*` is, a byte a
// `name*` admits beyond a token's included, but is never the filename, and a
// continuation is skipped. Nor does a parameter whose quoted value holds what
// looks like a `filename`.
#[test]
fn a_lone_starred_filename_gives_no_filename() {
  for disposition in [
    b"form-data; name=f; filename*=UTF-8''b.php".as_slice(),
    b"form-data; name=f; FileName*=UTF-8''b.php",
    b"form-data; name=f; filename*=utf-8''b(1).php",
    b"form-data; name=f; filename*0=\"b.php\"",
    b"form-data; name=f; filename*0*=utf-8''b.php",
    b"form-data; name=f; x=\"; filename=g\"",
  ] {
    let mut buf = [0u8; MAX_HEAD];
    let head = join(&mut buf, &[FIELD, disposition]);
    with_part(head, Flavour::Form, |part| {
      let part = part.unwrap();
      assert!(part.filename().is_none(), "{}", disposition.escape_ascii());
      assert_eq!(
        part.name().map(|name| name.raw()),
        Some(b"f".as_slice()),
        "{}",
        disposition.escape_ascii()
      );
    });
  }
}

// The `Content-Disposition` value reaches its reader as received. A line whose
// `filename` pair ends in OWS behind the `filename*` value is
// `FilenameMismatch`, because undici reads that OWS into the `filename*`.
// OWS at the end of a line behind any other value, and OWS before the value,
// are skipped as before.
#[test]
fn the_disposition_reaches_its_reader_as_received() {
  for head in [
    b"Content-Disposition: form-data; name=file; filename=a.txt; filename*=utf-8''a.txt\t"
      .as_slice(),
    b"Content-Disposition: form-data; name=file; filename=a.txt; filename*=utf-8''a.txt ",
  ] {
    assert_eq!(
      refusal(head, Flavour::Form),
      Some(FormDataError::FilenameMismatch),
      "{}",
      head.escape_ascii()
    );
  }
  for head in [
    b"Content-Disposition: form-data; name=file; filename=a.txt; filename*=utf-8''a.txt".as_slice(),
    b"Content-Disposition: form-data; name=file; filename=a.txt; filename*=utf-8''a.txt;\t ",
    b"Content-Disposition: form-data; name=file; filename=a.txt \t",
    b"Content-Disposition: form-data; name=file; filename=\"a.txt\"\t",
    b"Content-Disposition:\t form-data; name=file; filename=a.txt",
    b"Content-Disposition:form-data; name=file; filename=a.txt",
  ] {
    with_part(head, Flavour::Form, |part| match part {
      Ok(part) => assert_eq!(
        part.filename().map(|filename| filename.raw()),
        Some(b"a.txt".as_slice()),
        "{}",
        head.escape_ascii()
      ),
      Err(error) => panic!("{} refused: {error:?}", head.escape_ascii()),
    });
  }
}

// The `Content-Type` and `Content-Transfer-Encoding` fields, and RFC 7578
// §4.5's own three-line head, whose field names are lowercase. A `Content-Type`
// that RFC 2045's grammar cannot read is kept raw and refuses nothing.
#[test]
fn content_type_and_transfer_encoding_are_read_and_never_refuse() {
  let unreadable: &[(&[u8], &[u8])] = &[
    (b"Content-Type: jpeg", b"jpeg"),
    (b"Content-Type:  text/plain;\t", b"text/plain;"),
    (
      b"Content-Type: text/plain; charset=\"caf\xC3\xA9\"",
      b"text/plain; charset=\"caf\xC3\xA9\"",
    ),
  ];
  for &(line, raw) in unreadable {
    let mut buf = [0u8; MAX_HEAD];
    let head = join(
      &mut buf,
      &[b"Content-Disposition: form-data; name=f\r\n", line],
    );
    with_part(head, Flavour::Form, |part| {
      let content_type = part.map(|part| part.content_type());
      assert!(
        matches!(content_type, Ok(PartContentType::Unreadable(bytes)) if bytes == raw),
        "{}: {content_type:?}",
        line.escape_ascii()
      );
    });
  }

  with_part(
    b"Content-Disposition: form-data; name=f\r\nContent-Type: image/gif",
    Flavour::Form,
    |part| match part.map(|part| part.content_type()) {
      Ok(PartContentType::Parsed(media)) => {
        assert_eq!(media.ty(), "image");
        assert_eq!(media.subtype(), "gif");
      }
      other => panic!("{other:?}"),
    },
  );

  with_part(
    b"Content-Disposition: form-data; name=f",
    Flavour::Form,
    |part| {
      let part = part.unwrap();
      assert!(matches!(part.content_type(), PartContentType::Absent));
      assert_eq!(part.transfer_encoding(), None);
    },
  );

  with_part(
    b"Content-Disposition: form-data; name=f\r\nContent-Transfer-Encoding: \tbinary ",
    Flavour::Form,
    |part| {
      assert_eq!(
        part.unwrap().transfer_encoding(),
        Some(b"binary".as_slice())
      )
    },
  );

  with_part(
    b"content-disposition: form-data; name=\"field1\"\r\ncontent-type: text/plain;charset=UTF-8\r\ncontent-transfer-encoding: quoted-printable",
    Flavour::Form,
    |part| {
      let part = part.unwrap();
      assert_eq!(
        part.name().map(|name| name.raw()),
        Some(b"field1".as_slice())
      );
      match part.content_type() {
        PartContentType::Parsed(media) => {
          assert_eq!(media.ty(), "text");
          assert_eq!(media.subtype(), "plain");
        }
        other => panic!("{other:?}"),
      }
      assert_eq!(
        part.transfer_encoding(),
        Some(b"quoted-printable".as_slice())
      );
    },
  );
}

// Every line is walked before any value is read, so the first line with a
// fault answers, wherever a fault of a value stands. Within one line, a line
// break is tried before a fold, and a fold before the field name.
#[test]
fn a_line_fault_outranks_a_value_fault() {
  let rows: &[(&[u8], FormDataError)] = &[
    (
      b"Content-Disposition: attachment\r\nX Note: a",
      FormDataError::MalformedFieldName,
    ),
    (
      b"Content-Disposition: form-data; name=\"a\r\nX-Note: b\nc",
      FormDataError::LineBreak,
    ),
    (
      b"Content-Disposition: form-data; name*=iso-8859-1''x\r\nX-Caf\xC3\xA9: a",
      FormDataError::MalformedFieldName,
    ),
    (
      b"Content-Disposition: form-data\r\nContent-Type: a\r\nContent-Type: b",
      FormDataError::RepeatedField(PartField::ContentType),
    ),
    (
      b"X-Note: a\r\nno colon here",
      FormDataError::MalformedFieldName,
    ),
    // The first line with a fault answers.
    (
      b"X Note: a\r\nX-Note: b\rc",
      FormDataError::MalformedFieldName,
    ),
    (b"X-Note: b\rc\r\nX Note: a", FormDataError::LineBreak),
    // A line break before a fold, and a fold before a field name.
    (
      b"Content-Disposition: form-data; name=a\r\n x\ry",
      FormDataError::LineBreak,
    ),
    (
      b"Content-Disposition: form-data; name=a\r\n no colon",
      FormDataError::FoldedField,
    ),
    (b"no colon\rhere", FormDataError::LineBreak),
  ];
  for &(head, want) in rows {
    assert_eq!(
      refusal(head, Flavour::Form),
      Some(want),
      "{}",
      head.escape_ascii()
    );
  }
}

// A fold under `Content-Disposition` is refused for the fold, whatever the
// line above it holds and whichever flavour reads it.
#[test]
fn a_folded_disposition_is_folded_field_whatever_its_first_line_holds() {
  let first_lines: &[&[u8]] = &[
    b"Content-Disposition: form-data; name=\"a\"",
    b"Content-Disposition: attachment",
    b"Content-Disposition: form-data",
    b"Content-Disposition: form-data; name=\"a",
    b"Content-Disposition: form-data; name*=iso-8859-1''x",
    b"Content-Disposition:",
  ];
  for &first in first_lines {
    for fold in [b" ; filename=\"b\"".as_slice(), b"\tx"] {
      let mut buf = [0u8; MAX_HEAD];
      let head = join(&mut buf, &[first, b"\r\n", fold]);
      for flavour in [Flavour::Form, Flavour::Nested] {
        assert_eq!(
          refusal(head, flavour),
          Some(FormDataError::FoldedField),
          "{}",
          head.escape_ascii()
        );
      }
    }
  }
}

// An octet above 0x7F is admitted in a field's value, read or skipped, and in
// a continuation line, and refused in a field name. A CR or an LF inside any
// line is refused.
#[test]
fn eight_bit_octets_are_admitted_in_values_and_refused_in_names() {
  with_part(
    b"Content-Disposition: form-data; name=\"caf\xC3\xA9\"",
    Flavour::Form,
    |part| {
      assert_eq!(
        part.unwrap().name().map(|name| name.raw()),
        Some(b"caf\xC3\xA9".as_slice())
      );
    },
  );
  let accepted: &[&[u8]] = &[
    b"X-Note: caf\xC3\xA9\r\nContent-Disposition: form-data; name=f",
    b"X-Note: a\r\n \xE4\xB8\xAD\r\nContent-Disposition: form-data; name=f",
    b"Content-Disposition: form-data; name=f\r\nContent-Type: text/caf\xC3\xA9",
    b"Content-Disposition: form-data; name=f\r\nX-Note: \x00\x7F\xFF",
  ];
  for &head in accepted {
    assert_eq!(
      refusal(head, Flavour::Form),
      None,
      "{}",
      head.escape_ascii()
    );
  }
  let refused: &[(&[u8], FormDataError)] = &[
    (
      b"X-Caf\xC3\xA9: a\r\nContent-Disposition: form-data; name=f",
      FormDataError::MalformedFieldName,
    ),
    (
      b"Content-Disposition: form-data; name=f\r\nX-Caf\xC3\xA9: a",
      FormDataError::MalformedFieldName,
    ),
    (
      b"Content-Disposition: form-data; name=\"a\rb\"",
      FormDataError::LineBreak,
    ),
    (
      b"Content-Disposition: form-data; name=\"a\nb\"",
      FormDataError::LineBreak,
    ),
    (
      b"X-Note: a\nb\r\nContent-Disposition: form-data; name=f",
      FormDataError::LineBreak,
    ),
    (
      b"X-Note: a\r\n b\rc\r\nContent-Disposition: form-data; name=f",
      FormDataError::LineBreak,
    ),
  ];
  for &(head, want) in refused {
    assert_eq!(
      refusal(head, Flavour::Form),
      Some(want),
      "{}",
      head.escape_ascii()
    );
  }
}

// Folds: a continuation of a field that is skipped is skipped with it,
// however many there are and whatever they hold. One that continues a
// field read here, or that is the head's first line, is refused, in either
// flavour.
#[test]
fn folds_are_skipped_under_ignored_fields_and_refused_under_read_ones() {
  let accepted: &[&[u8]] = &[
    b"X-Note: a\r\n b\r\n\tc\r\nContent-Disposition: form-data; name=f",
    b"Content-Disposition: form-data; name=f\r\nX-Note: a\r\n no colon",
    b"Content-Disposition: form-data; name=f\r\nX-Note: a\r\n Content-Disposition: form-data; name=g",
  ];
  let refused: &[&[u8]] = &[
    b"Content-Disposition: form-data; name=f\r\n x",
    b"Content-Disposition: form-data; name=f\r\nContent-Type: text/plain\r\n\tx",
    b"Content-Disposition: form-data; name=f\r\nContent-Transfer-Encoding: binary\r\n x",
    b"X-Note: a\r\n b\r\nContent-Type: text/plain\r\n c\r\nContent-Disposition: form-data; name=f",
    b" x\r\nContent-Disposition: form-data; name=f",
    b"\tContent-Disposition: form-data; name=f",
  ];
  for flavour in [Flavour::Form, Flavour::Nested] {
    for &head in accepted {
      with_part(head, flavour, |part| match part {
        Ok(part) => assert_eq!(
          part.name().map(|name| name.raw()),
          Some(b"f".as_slice()),
          "{}",
          head.escape_ascii()
        ),
        Err(error) => panic!("{} refused: {error:?}", head.escape_ascii()),
      });
    }
    for &head in refused {
      assert_eq!(
        refusal(head, flavour),
        Some(FormDataError::FoldedField),
        "{}",
        head.escape_ascii()
      );
    }
  }
}

// `Nested` makes `Content-Disposition` optional, does not compare its type,
// and makes the name optional. Nothing else changes: the type is still a
// token, the groups' rules and the line rules still hold, and the values read
// the same.
#[test]
fn nested_heads_relax_exactly_the_nesting_points() {
  let relaxed: &[(&[u8], FormDataError)] = &[
    (b"", FormDataError::MissingDisposition),
    (b"Content-Type: text/plain", FormDataError::MissingDisposition),
    (
      b"Content-Disposition: file; filename=\"file1.txt\"",
      FormDataError::NotFormDataDisposition,
    ),
    (
      b"Content-Disposition: attachment; filename=\"a\"",
      FormDataError::NotFormDataDisposition,
    ),
    (b"Content-Disposition: file;", FormDataError::NotFormDataDisposition),
    (
      b"Content-Disposition: form-data; filename=\"a\"",
      FormDataError::MissingName,
    ),
    (b"Content-Disposition: form-data", FormDataError::MissingName),
    (
      b"Content-Disposition: file; filename=\"file2.gif\"\r\nContent-Type: image/gif\r\nContent-Transfer-Encoding: binary",
      FormDataError::NotFormDataDisposition,
    ),
  ];
  for &(head, form) in relaxed {
    assert_eq!(
      refusal(head, Flavour::Form),
      Some(form),
      "{}",
      head.escape_ascii()
    );
    assert_eq!(
      refusal(head, Flavour::Nested),
      None,
      "{}",
      head.escape_ascii()
    );
  }

  let still_refused: &[(&[u8], FormDataError)] = &[
    (b"Content-Disposition:", FormDataError::MalformedDisposition),
    (
      b"Content-Disposition: @file; filename=a",
      FormDataError::MalformedDisposition,
    ),
    (
      b"Content-Disposition: file; filename=\"a\" b",
      FormDataError::MalformedDisposition,
    ),
    (
      b"Content-Disposition: file; filename=\"a\"; filename*=utf-8''b",
      FormDataError::FilenameMismatch,
    ),
    (
      b"Content-Disposition: file; filename=\"a\"; filename=\"b\"",
      FormDataError::RepeatedFilename,
    ),
    (
      b"Content-Disposition: file; name=\"a\"; name*=utf-8''b",
      FormDataError::RepeatedName,
    ),
    (
      b"Content-Disposition: file; name*=iso-8859-1''a",
      FormDataError::UnsupportedCharset,
    ),
    (
      b"Content-Disposition: file\r\nContent-Disposition: file",
      FormDataError::RepeatedField(PartField::Disposition),
    ),
    (
      b"Content-Disposition: file\r\n ; filename=\"a\"",
      FormDataError::FoldedField,
    ),
  ];
  for &(head, want) in still_refused {
    assert_eq!(
      refusal(head, Flavour::Nested),
      Some(want),
      "{}",
      head.escape_ascii()
    );
  }

  with_part(b"", Flavour::Nested, |part| {
    let part = part.unwrap();
    assert!(part.name().is_none());
    assert!(part.filename().is_none());
    assert!(matches!(part.content_type(), PartContentType::Absent));
  });
  with_part(
    b"Content-Disposition: file; filename=\"file2.gif\"\r\nContent-Type: image/gif\r\nContent-Transfer-Encoding: binary",
    Flavour::Nested,
    |part| {
      let part = part.unwrap();
      assert!(part.name().is_none());
      assert_eq!(
        part.filename().map(|filename| filename.raw()),
        Some(b"file2.gif".as_slice())
      );
      assert!(matches!(part.content_type(), PartContentType::Parsed(_)));
      assert_eq!(part.transfer_encoding(), Some(b"binary".as_slice()));
    },
  );
  with_part(
    b"Content-Disposition: form-data; name=\"a\"; filename=\"b\\\"c\"",
    Flavour::Nested,
    |part| {
      let part = part.unwrap();
      assert_eq!(part.name().map(|name| name.raw()), Some(b"a".as_slice()));
      let filename = part.filename().unwrap();
      let mut out = [0u8; 8];
      assert_eq!(filename.decode_into(&mut out), Ok(b"b\"c".as_slice()));
    },
  );
  // A `filename` beside a `filename*` that agrees with it.
  with_part(
    b"Content-Disposition: file; filename=\"a.txt\"; filename*=utf-8''a.txt",
    Flavour::Nested,
    |part| {
      let filename = part.unwrap().filename().map(|filename| filename.raw());
      assert_eq!(filename, Some(b"a.txt".as_slice()));
    },
  );
}

// A part's head names the part and its file, types its content and may name an
// encoding, and every one of those is the sender's. `Debug` of the part prints
// whether it has a name, a filename and a transfer encoding, and which of three
// states its content type is in, and never a byte of any of them: not as text
// and not as the decimal list a derived `Debug` of its bytes prints, compact or
// pretty. Each marker is in the head, and the check sees a marker there.
#[test]
fn debug_prints_flags_and_no_name_filename_type_or_encoding_byte() {
  use crate::debug_probe::{Rendered, assert_withholds_all};

  /// Reads `head`, and checks what `Debug` of the part it gives withholds
  /// `markers` and prints `want`.
  fn check(head: &[u8], flavour: Flavour, want: &str, markers: &[&str]) {
    with_part(head, flavour, |part| {
      let part = part.unwrap();
      assert_withholds_all(&part, head, markers);
      assert_eq!(
        Rendered::debug(&part).as_str(),
        want,
        "{}",
        head.escape_ascii()
      );
    });
  }

  // Every field, and a content type that RFC 2045's grammar reads. The name,
  // the filename, the type and its parameter, and the encoding are what a
  // derived `Debug` would have printed.
  let head: &[u8] =
    b"Content-Disposition: form-data; name=\"NAME-MARKER\"; filename=\"FILE-MARKER\"\r\n\
Content-Type: text/x-TYPE-MARKER; charset=PARAM-MARKER\r\n\
Content-Transfer-Encoding: ENCODING-MARKER";
  with_part(head, Flavour::Form, |part| {
    let part = part.unwrap();
    assert_eq!(
      part.name().map(|name| name.raw()),
      Some(&b"NAME-MARKER"[..])
    );
    assert_eq!(
      part.filename().map(|filename| filename.raw()),
      Some(&b"FILE-MARKER"[..])
    );
    assert!(matches!(part.content_type(), PartContentType::Parsed(_)));
    assert_eq!(part.transfer_encoding(), Some(&b"ENCODING-MARKER"[..]));
  });
  check(
    head,
    Flavour::Form,
    "Part { has_name: true, has_filename: true, content_type: Parsed, has_transfer_encoding: true, .. }",
    &[
      "NAME-MARKER",
      "FILE-MARKER",
      "TYPE-MARKER",
      "PARAM-MARKER",
      "ENCODING-MARKER",
    ],
  );

  // A content type that grammar cannot read is kept raw, so its bytes are in
  // the part, and are not printed.
  let head: &[u8] = b"Content-Disposition: form-data; name=\"NAME-MARKER\"\r\n\
Content-Type: TYPE-MARKER";
  with_part(head, Flavour::Form, |part| {
    assert!(matches!(
      part.unwrap().content_type(),
      PartContentType::Unreadable(raw) if raw == b"TYPE-MARKER"
    ));
  });
  check(
    head,
    Flavour::Form,
    "Part { has_name: true, has_filename: false, content_type: Unreadable, has_transfer_encoding: false, .. }",
    &["NAME-MARKER", "TYPE-MARKER"],
  );

  // No content type, no filename and no encoding.
  check(
    b"Content-Disposition: form-data; name=\"NAME-MARKER\"",
    Flavour::Form,
    "Part { has_name: true, has_filename: false, content_type: Absent, has_transfer_encoding: false, .. }",
    &["NAME-MARKER"],
  );

  // A nested part has a filename and no name.
  check(
    b"Content-Disposition: file; filename=\"FILE-MARKER\"",
    Flavour::Nested,
    "Part { has_name: false, has_filename: true, content_type: Absent, has_transfer_encoding: false, .. }",
    &["FILE-MARKER"],
  );
}

/// The rows that assert what `to_decoded` borrows: gated to the tiers that
/// have a heap, since the bare `no_std` tier has neither an allocator nor the
/// `alloc as std` alias.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod heap {
  use super::*;
  use std::borrow::Cow;

  // `to_decoded` borrows a value exactly when it holds no escape, and copies
  // it when it holds one. Either way it gives the decoded view.
  #[test]
  fn to_decoded_borrows_exactly_the_values_with_no_escape() {
    for row in VIEWS {
      with_value(row, |value| {
        let shown = row.disposition.escape_ascii();
        match value.to_decoded() {
          Cow::Borrowed(bytes) => {
            assert!(!row.escaped, "{shown} was borrowed");
            assert_eq!(bytes, row.decoded, "{shown}");
          }
          Cow::Owned(bytes) => {
            assert!(row.escaped, "{shown} was copied");
            assert_eq!(bytes, row.decoded, "{shown}");
          }
        }
      });
    }
  }
}
