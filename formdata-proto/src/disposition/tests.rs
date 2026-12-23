// The `Content-Disposition` grammar, read straight from a field's value: OWS,
// the type, the `;` list, the attribute, OWS around the `=`, the rule behind a
// value, the two groups and the one pair the `filename` group admits, the
// `ext-value` of `name*` and of `filename*`, and the byte order in which
// faults answer.
//
// Every test here runs on every tier: the values are byte strings.

use super::*;

/// What `read` refuses `value` with under `flavour` with default pair rules,
/// or `None` when it reads it.
fn refusal(value: &[u8], flavour: Flavour) -> Option<FormDataError> {
  read(value, flavour, false).err()
}

/// The raw view of the name `read` gives `value` under [`Flavour::Form`].
fn name(value: &[u8]) -> Option<&[u8]> {
  read(value, Flavour::Form, false)
    .ok()?
    .name
    .map(|name| name.raw())
}

/// The filename `read` gives `value` under `flavour`.
fn filename_of(value: &[u8], flavour: Flavour) -> Option<DispositionValue<'_>> {
  read(value, flavour, false).ok()?.filename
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
  assert!(read(b"file;", Flavour::Nested, false).is_ok());
  assert!(read(b"file ; ", Flavour::Nested, false).is_ok());

  // multer's parameter search: a quoted value that holds a `filename` gives
  // no filename here.
  let parsed = read(
    b"form-data; name=\"a\"; x=\"; filename=g\"",
    Flavour::Form,
    false,
  );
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

// The first byte at fault answers: the type before any parameter, a member
// its group does not admit at its attribute, before anything behind it is
// read, a `filename` pair not spelled as .NET writes it at the end of its
// second value, before anything behind it, a `filename` behind a `filename*`
// included, and a fault in an earlier value before a later repeat or a later
// pair. An admitted pair is still held to the grammar behind it. The two
// groups are counted apart.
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
      b"form-data; filename=a; filename*=utf-8''b c",
      FormDataError::FilenameMismatch,
    ),
    (
      b"form-data; filename*=utf-8''b; filename=a c",
      FormDataError::FilenameMismatch,
    ),
    (
      b"form-data; filename=a; filename*=utf-8''b; filename=c",
      FormDataError::FilenameMismatch,
    ),
    (
      b"form-data; filename*=utf-8''a; filename=a; filename*=utf-8''a",
      FormDataError::FilenameMismatch,
    ),
    (
      b"form-data; filename*=utf-8''a; filename=a; filename=a",
      FormDataError::FilenameMismatch,
    ),
    (
      b"form-data; filename=a; filename*=utf-8''a b",
      FormDataError::FilenameMismatch,
    ),
    (
      b"form-data; filename=a b; filename*=utf-8''c",
      FormDataError::MalformedDisposition,
    ),
    (
      b"form-data; filename=a; filename*=utf-8''a; b",
      FormDataError::MalformedDisposition,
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
  let both = read(b"form-data; filename=b; name=a", Flavour::Form, false).ok();
  let raw = both.map(|both| {
    (
      both.name.map(|name| name.raw()),
      both.filename.map(|filename| filename.raw()),
    )
  });
  assert_eq!(raw, Some((Some(b"a".as_slice()), Some(b"b".as_slice()))));
}

/// A field's value that holds an admitted `filename` pair, and the form, the
/// raw view and the decoded view of the filename it gives.
type Admitted = (&'static [u8], ValueForm, &'static [u8], &'static [u8]);

// A `filename` and a `filename*` spelled as .NET writes them are read, in
// either flavour: the `filename` first and the `filename*` straight behind
// it, both names in lowercase with nothing around their `=`, `;` or the end
// straight behind each value, a non-empty `filename` of printable US-ASCII
// with no `%`, no backslash and no `/`, and a `filename*` with no language and
// only `attr-char` bytes and `%XX` escapes in its value, which decodes to
// exactly the `filename`. The charset's case is free, and so is what stands
// before and behind the pair. The filename is the `filename`, in its own form.
#[test]
fn a_filename_beside_a_filename_star_that_agrees_is_the_filename() {
  let rows: &[Admitted] = &[
    // .NET's `MultipartFormDataContent`, which escapes every byte that is not
    // an `attr-char`.
    (
      b"form-data; name=file; filename=test.txt; filename*=utf-8''test.txt",
      ValueForm::Token,
      b"test.txt",
      b"test.txt",
    ),
    (
      b"form-data; name=\"upload\"; filename=\"a.txt\"; filename*=utf-8''a.txt",
      ValueForm::Quoted,
      b"a.txt",
      b"a.txt",
    ),
    (
      b"form-data; name=f; filename=\"my file.txt\"; filename*=UTF-8''my%20file.txt",
      ValueForm::Quoted,
      b"my file.txt",
      b"my file.txt",
    ),
    (
      b"form-data; name=f; filename=\"report(1).txt\"; filename*=utf-8''report%281%29.txt",
      ValueForm::Quoted,
      b"report(1).txt",
      b"report(1).txt",
    ),
    // The charset in any case.
    (
      b"form-data; name=f; filename=a.txt; filename*=Utf-8''a.txt",
      ValueForm::Token,
      b"a.txt",
      b"a.txt",
    ),
    (
      b"form-data; name=f; filename=a.txt; filename*=uTF-8''a.txt",
      ValueForm::Token,
      b"a.txt",
      b"a.txt",
    ),
    // A `;` inside the quoted `filename`, which the `filename*` escapes, in
    // either case of hex digit; and `~`, the last printable byte.
    (
      b"form-data; name=f; filename=\"a;b.txt\"; filename*=utf-8''a%3Bb.txt",
      ValueForm::Quoted,
      b"a;b.txt",
      b"a;b.txt",
    ),
    (
      b"form-data; name=f; filename=\"a;b.txt\"; filename*=utf-8''a%3bb.txt",
      ValueForm::Quoted,
      b"a;b.txt",
      b"a;b.txt",
    ),
    (
      b"form-data; name=f; filename=\"a~b\"; filename*=utf-8''a~b",
      ValueForm::Quoted,
      b"a~b",
      b"a~b",
    ),
    // A `+`, an `attr-char` that RFC 8187 reads as itself and HttpClient
    // leaves as it is. Netty reads it as a space, which is outside the pair's
    // guarantee, so the pair is still read.
    (
      b"form-data; name=f; filename=a+b.txt; filename*=utf-8''a+b.txt",
      ValueForm::Token,
      b"a+b.txt",
      b"a+b.txt",
    ),
    // The pair followed by another parameter, and by a `;` with OWS behind it:
    // only the byte straight behind each value is held.
    (
      b"form-data; name=f; filename=a.txt; filename*=utf-8''a.txt; size=3",
      ValueForm::Token,
      b"a.txt",
      b"a.txt",
    ),
    (
      b"form-data; name=f; filename=a.txt; filename*=utf-8''a.txt; \t",
      ValueForm::Token,
      b"a.txt",
      b"a.txt",
    ),
  ];
  for &(value, form, raw, decoded) in rows {
    for flavour in [Flavour::Form, Flavour::Nested] {
      let shown = value.escape_ascii();
      let Some(filename) = filename_of(value, flavour) else {
        panic!(
          "{shown} gave no filename under {flavour:?}: {:?}",
          refusal(value, flavour)
        );
      };
      assert_eq!(filename.form(), form, "{shown}");
      assert_eq!(filename.raw(), raw, "{shown}");
      let mut out = [0u8; 16];
      assert_eq!(filename.decode_into(&mut out), Ok(decoded), "{shown}");
    }
  }
}

// A `filename` and a `filename*` spelled as .NET writes them, but whose values
// differ, are `FilenameMismatch` in either flavour: a byte apart at the start,
// in the middle or at the end, or a length apart either way.
#[test]
fn a_filename_beside_a_filename_star_that_differs_is_a_mismatch() {
  let rows: &[&[u8]] = &[
    // A reader that prefers `filename*` and one that keeps `filename` would
    // name different files.
    b"form-data; name=f; filename=\"evil.php\"; filename*=UTF-8''safe.jpg",
    b"form-data; name=f; filename=xbc; filename*=utf-8''abc",
    b"form-data; name=f; filename=axc; filename*=utf-8''abc",
    b"form-data; name=f; filename=abx; filename*=utf-8''abc",
    b"form-data; name=f; filename=ab; filename*=utf-8''abc",
    b"form-data; name=f; filename=abc; filename*=utf-8''ab",
    b"form-data; name=f; filename=a; filename*=utf-8''",
    // The known gap: .NET writes a filename outside US-ASCII, here `中文.txt`,
    // as an RFC 2047 encoded-word beside its `filename*`, and no view decodes
    // an encoded-word.
    b"form-data; name=file; filename=\"=?utf-8?B?5Lit5paHLnR4dA==?=\"; filename*=utf-8''%E4%B8%AD%E6%96%87.txt",
  ];
  for &value in rows {
    for flavour in [Flavour::Form, Flavour::Nested] {
      assert_eq!(
        refusal(value, flavour),
        Some(FormDataError::FilenameMismatch),
        "{}",
        value.escape_ascii()
      );
    }
  }
}

// A `filename` and a `filename*` that break any rule of the pair's spelling
// but the fifth are `FilenameMismatch` in either flavour, their values
// agreeing or not: readers part ways on each of these spellings.
#[test]
fn a_pair_spelled_otherwise_than_dotnet_writes_it_is_a_mismatch() {
  let rows: &[&[u8]] = &[
    // Rule 1: the `filename` behind the `filename*`. multer finds the first
    // `filename`, sees the `*` behind it, and reads no file at all.
    b"form-data; name=f; filename*=utf-8''a.txt; filename=\"a.txt\"",
    b"form-data; name=f; filename*=utf-8''a.txt; filename=a.txt",
    b"form-data; name=f; filename*=UTF-8''safe.jpg; filename=\"evil.php\"",
    // Rule 2: a name not in lowercase, and OWS on either side of each `=`.
    b"form-data; name=f; FILENAME=\"a.txt\"; filename*=utf-8''a.txt",
    b"form-data; name=f; filename=\"a.txt\"; FILENAME*=utf-8''a.txt",
    b"form-data; name=f; Filename=\"a.txt\"; Filename*=utf-8''a.txt",
    b"form-data; name=f; filename =\"a.txt\"; filename*=utf-8''a.txt",
    b"form-data; name=f; filename=\t\"a.txt\"; filename*=utf-8''a.txt",
    b"form-data; name=f; filename=\"a.txt\"; filename*\t=utf-8''a.txt",
    b"form-data; name=f; filename=\"a.txt\"; filename*= utf-8''a.txt",
    // Rule 3: OWS straight behind a value, before its `;` or at the end of the
    // field. multer joins an HTAB to a token, and undici to a `filename*`.
    b"form-data; name=f; filename=a.txt\t; filename*=utf-8''a.txt",
    b"form-data; name=f; filename=\"a.txt\" ; filename*=utf-8''a.txt",
    b"form-data; name=f; filename=\"a.txt\"; filename*=utf-8''a.txt\t; size=3",
    b"form-data; name=f; filename=\"a.txt\"; filename*=utf-8''a.txt\t",
    b"form-data; name=f; filename=\"a.txt\"; filename*=utf-8''a.txt ",
    // Rule 4: a `%`, a backslash, or a byte outside printable US-ASCII in the
    // `filename`, which readers decode differently, or not at all.
    b"form-data; name=f; filename=\"draft%22v\"; filename*=utf-8''draft%22v",
    b"form-data; name=f; filename=\"100%.txt\"; filename*=utf-8''100%25.txt",
    b"form-data; name=f; filename=\"a%20b\"; filename*=utf-8''a%20b",
    b"form-data; name=f; filename=\"a\\\\b\"; filename*=utf-8''a%5Cb",
    b"form-data; name=f; filename=\"caf\xC3\xA9\"; filename*=utf-8''caf%C3%A9",
    b"form-data; name=f; filename=\"a\x7Fb\"; filename*=utf-8''a%7Fb",
    b"form-data; name=f; filename=\"a\x1Fb\"; filename*=utf-8''a%1Fb",
    // .NET's own pair for a name that holds `%22`.
    b"form-data; name=file; filename=\"draft %22.txt\"; filename*=utf-8''draft%20%2522.txt",
    // Rule 6: a parameter between the two members. undici checks for a `;`
    // before it skips OWS, so the first row's SP before `;` makes it refuse
    // the body.
    b"form-data; filename=\"a.txt\"; name=\"upload\" ; filename*=utf-8''a.txt",
    b"form-data; filename=\"a.txt\"; name=\"upload\"; filename*=utf-8''a.txt",
    b"form-data; name=f; filename=a.txt; size=3; filename*=utf-8''a.txt",
    // Rule 7: a byte in the `filename*`'s value that `extended` admits but that
    // is no `attr-char`: `(` in a real name, then each byte that reqwest leaves
    // as it is but the backslash, which would break rule 4 too. Go reads the
    // value as a token, and refuses the whole field at such a byte.
    b"form-data; name=f; filename=\"report(1).txt\"; filename*=utf-8''report(1).txt",
    b"form-data; name=f; filename=\"a'b\"; filename*=utf-8''a'b",
    b"form-data; name=f; filename=\"a(b\"; filename*=utf-8''a(b",
    b"form-data; name=f; filename=\"a)b\"; filename*=utf-8''a)b",
    b"form-data; name=f; filename=\"a*b\"; filename*=utf-8''a*b",
    b"form-data; name=f; filename=\"a,b\"; filename*=utf-8''a,b",
    b"form-data; name=f; filename=\"a:b\"; filename*=utf-8''a:b",
    b"form-data; name=f; filename=\"a=b\"; filename*=utf-8''a=b",
    b"form-data; name=f; filename=\"a@b\"; filename*=utf-8''a@b",
    b"form-data; name=f; filename=\"a[b\"; filename*=utf-8''a[b",
    b"form-data; name=f; filename=\"a]b\"; filename*=utf-8''a]b",
    // Rule 8: any language, a valid tag included. HttpClient writes none, and
    // actix-web refuses one that is not a BCP 47 tag, such as `x-`.
    b"form-data; name=f; filename=a.txt; filename*=utf-8'en'a.txt",
    b"form-data; name=f; filename=test.txt; filename*=utf-8'en-US'test.txt",
    b"form-data; name=f; filename=a.txt; filename*=UTF-8'x-'a.txt",
    // Rule 9: an empty `filename`, and so an empty pair. Busboy skips the part
    // when an empty `filename*` ends the field, and HttpClient refuses an empty
    // file name.
    b"form-data; name=f; filename=\"\"; filename*=utf-8''",
    b"form-data; name=f; filename=\"\"; filename*=utf-8''a",
    // Rule 10: a `/` in the `filename`. aiohttp takes the basename of the
    // `filename` but not of the `filename*`, and Busboy takes it of either.
    b"form-data; name=f; filename=\"/report.txt\"; filename*=utf-8''%2Freport.txt",
    b"form-data; name=f; filename=\"a/b.txt\"; filename*=utf-8''a%2Fb.txt",
  ];
  for &value in rows {
    for flavour in [Flavour::Form, Flavour::Nested] {
      assert_eq!(
        refusal(value, flavour),
        Some(FormDataError::FilenameMismatch),
        "{}",
        value.escape_ascii()
      );
    }
  }

  // A `{` never reaches the pair's rules: `extended` refuses it first, as it
  // refuses it in a `name*`.
  assert_eq!(
    refusal(
      b"form-data; name=f; filename=\"a{b\"; filename*=utf-8''a{b",
      Flavour::Form
    ),
    Some(FormDataError::MalformedDisposition)
  );
}

// The `filename` group admits no other two members: a second `filename`, a
// second `filename*`, a continuation beside any other member, and a third
// member behind an admitted pair are each `RepeatedFilename`, in either
// flavour. Each is refused at its attribute, so a value behind it that would
// refuse the field for another reason is never read.
#[test]
fn the_filename_group_admits_no_other_two_members() {
  let rows: &[&[u8]] = &[
    b"form-data; name=f; filename=a; filename=a",
    b"form-data; name=f; filename*=utf-8''a; filename*=utf-8''a",
    b"form-data; name=f; filename=a; filename*0=a",
    b"form-data; name=f; filename*0=a; filename=a",
    b"form-data; name=f; filename*=utf-8''a; filename*0*=utf-8''a",
    b"form-data; name=f; filename*0*=utf-8''a; filename*=utf-8''a",
    b"form-data; name=f; filename*0=a; filename*1=a",
    b"form-data; name=f; filename=a; filename*=utf-8''a; filename=a",
    b"form-data; name=f; filename=a; filename*=utf-8''a; filename*=utf-8''a",
    b"form-data; name=f; filename=a; filename*=utf-8''a; filename*0=a",
    b"form-data; name=f; filename=a; filename=\"",
    b"form-data; name=f; filename*=utf-8''a; filename*=iso-8859-1''a",
    b"form-data; name=f; filename*0=a; filename*=\"",
  ];
  for &value in rows {
    for flavour in [Flavour::Form, Flavour::Nested] {
      assert_eq!(
        refusal(value, flavour),
        Some(FormDataError::RepeatedFilename),
        "{}",
        value.escape_ascii()
      );
    }
  }
}

// A `filename*` is read as a `name*` is, alone or beside a `filename` in
// either order, so each value a `name*` refuses refuses it with the same
// reason: a charset other than UTF-8, a charset or a language outside its
// alphabet, a `%` without two hex digits behind it, a quoted value, and a
// byte the value does not admit. Standing second, it is refused before the
// pair is compared.
#[test]
fn a_filename_star_is_refused_as_a_name_star_is() {
  let values: &[(&[u8], FormDataError)] = &[
    (b"utf8''a", FormDataError::UnsupportedCharset),
    (b"iso-8859-1''a", FormDataError::UnsupportedCharset),
    (b"''a", FormDataError::MalformedDisposition),
    (b"utf-8", FormDataError::MalformedDisposition),
    (b"utf-8'en", FormDataError::MalformedDisposition),
    (b"utf-8'e_n'a", FormDataError::MalformedDisposition),
    (b"utf-8''%", FormDataError::MalformedDisposition),
    (b"utf-8''%G0", FormDataError::MalformedDisposition),
    (b"utf-8''a%2", FormDataError::MalformedDisposition),
    (b"\"utf-8''a\"", FormDataError::MalformedDisposition),
    (b"utf-8''a{b", FormDataError::MalformedDisposition),
    (b"utf-8''caf\xC3\xA9", FormDataError::MalformedDisposition),
  ];
  // What stands before a value and behind it: a `name*`, a lone `filename*`,
  // and a `filename*` behind a `filename` and before one.
  let sites: &[(&[u8], &[u8])] = &[
    (b"form-data; name*=", b""),
    (b"form-data; name=a; filename*=", b""),
    (b"form-data; name=a; filename=a; filename*=", b""),
    (b"form-data; name=a; filename*=", b"; filename=a"),
  ];
  for &(value, want) in values {
    for &(front, back) in sites {
      let mut buf = [0u8; 128];
      let field = join(&mut buf, &[front, value, back]);
      assert_eq!(
        refusal(field, Flavour::Form),
        Some(want),
        "{}",
        field.escape_ascii()
      );
    }
  }
}

// With `refuse_extended_filename` on, every `filename*` and every continuation
// of the `filename` group is `ExtendedFilename` at its attribute: alone, before
// a `filename` and behind one, in both flavours. Each spelling is also tried
// with a value that would be refused for itself, which shows that the value is
// never read. Two plain `filename` parameters stay `RepeatedFilename`, a lone
// `filename` and the `name` group are untouched, and with the option off the
// same values read as they did before it existed.
#[test]
fn refuse_extended_filename_refuses_every_starred_member() {
  let starred: &[&[u8]] = &[
    b"filename*=utf-8''a.txt",
    b"FILENAME*=UTF-8''a.txt",
    b"filename*=iso-8859-1''a.txt",
    b"filename*=utf-8''%ZZ",
    b"filename*=\"",
    b"filename*0=a.txt",
    b"filename*0*=utf-8''a.txt",
    b"filename*1=a.txt",
    b"Filename*0=\"",
  ];
  for &member in starred {
    let mut alone = [0u8; 128];
    let mut behind = [0u8; 128];
    let mut before = [0u8; 128];
    let values = [
      join(&mut alone, &[b"form-data; name=f; ", member]),
      join(
        &mut behind,
        &[b"form-data; name=f; filename=a.txt; ", member],
      ),
      join(
        &mut before,
        &[b"form-data; name=f; ", member, b"; filename=a.txt"],
      ),
    ];
    for value in values {
      for flavour in [Flavour::Form, Flavour::Nested] {
        assert_eq!(
          read(value, flavour, true).err(),
          Some(FormDataError::ExtendedFilename),
          "{} under {flavour:?}",
          value.escape_ascii()
        );
      }
    }
  }

  for flavour in [Flavour::Form, Flavour::Nested] {
    // Two starred members: the first one answers.
    assert_eq!(
      read(
        b"form-data; name=f; filename*=utf-8''a; filename*=utf-8''b",
        flavour,
        true
      )
      .err(),
      Some(FormDataError::ExtendedFilename)
    );

    // Two plain `filename` parameters, either way.
    for refuse in [false, true] {
      for value in [
        b"form-data; name=f; filename=a; filename=b".as_slice(),
        b"form-data; name=f; filename=a; FileName=a",
      ] {
        assert_eq!(
          read(value, flavour, refuse).err(),
          Some(FormDataError::RepeatedFilename),
          "{} under {flavour:?}, refuse {refuse}",
          value.escape_ascii()
        );
      }
    }

    // A lone `filename` keeps its value, and a `name*` is not the option's.
    let single = read(b"form-data; name=f; filename=\"report.txt\"", flavour, true)
      .expect("a lone filename is read");
    assert_eq!(
      single.filename.map(|f| f.raw()),
      Some(b"report.txt".as_slice())
    );
    let extended_name = read(b"form-data; name*=utf-8''f; filename=a.txt", flavour, true)
      .expect("a name* is read with the option on");
    assert!(extended_name.name.is_some());
    assert_eq!(
      extended_name.filename.map(|f| f.raw()),
      Some(b"a.txt".as_slice())
    );

    // Off, the default: a lone starred member gives no filename, .NET's pair
    // is read, and the other shapes keep their errors.
    let star_only = read(b"form-data; name=f; filename*=utf-8''a.txt", flavour, false)
      .expect("a lone filename* is skipped");
    assert!(star_only.filename.is_none());
    let continuation_only = read(b"form-data; name=f; filename*0=a.txt", flavour, false)
      .expect("a lone continuation is skipped");
    assert!(continuation_only.filename.is_none());
    let pair = read(
      b"form-data; name=f; filename=a.txt; filename*=utf-8''a.txt",
      flavour,
      false,
    )
    .expect(".NET's pair is read");
    assert_eq!(pair.filename.map(|f| f.raw()), Some(b"a.txt".as_slice()));
    assert_eq!(
      read(
        b"form-data; name=f; filename*=utf-8''a.txt; filename=a.txt",
        flavour,
        false
      )
      .err(),
      Some(FormDataError::FilenameMismatch)
    );
    assert_eq!(
      read(
        b"form-data; name=f; filename=a.txt; filename*0=a.txt",
        flavour,
        false
      )
      .err(),
      Some(FormDataError::RepeatedFilename)
    );
  }

  // A fault earlier in the field still answers first.
  assert_eq!(
    read(
      b"form-data; name=a; name=b; filename*=utf-8''a",
      Flavour::Form,
      true
    )
    .err(),
    Some(FormDataError::RepeatedName)
  );
}
