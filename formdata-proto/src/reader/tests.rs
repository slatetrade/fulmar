// Building a reader, and reading a form with it.
//
// - Building: the request's `Content-Type` through both constructors that
//   read it, a bare boundary in either flavour, the scratch the discontiguous
//   feed owns, and `into_scratch`.
// - Reading: each limit and its terminal error, the count a dropped or a
//   leaked cursor leaves, a limit inside bytes the contiguous feed leaves
//   unconsumed, the latch, an owed `End` at the limit, a feed after
//   `finish()`, arrival order, a form with no part, a head's octets under
//   every split, and a nested `multipart/mixed` part read by the nesting recipe.
//
// Every test here runs on every tier, from fixed buffers, except the one in
// the `heap` module at the end, which keeps its scratch in a `Box`. The
// corpus-sized tests, which cut a form at every point, stop after every
// event, or offer a byte at a time, carry
// `#[cfg_attr(miri, ignore = "corpus-sized")]`, and
// `a_sample_of_the_corpus_sized_tests` runs a small slice of each under miri.

use super::*;
use crate::PartContentType;
use core::{fmt, iter};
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

// ── Reading a form ───────────────────────────────────────────────────────────

/// The head limit of the tests that read a form, and the length of the
/// scratch a discontiguous reader owns for it.
const ROOM: usize = 128;

/// The default limits, with a head limit of `ROOM`.
const ROOMY: Limits = Limits::new().with_max_part_head_bytes(ROOM);

/// How many bytes a fold keeps, and a contiguous caller holds.
const ARENA: usize = 2048;

/// The most parts a fold holds.
const MAX_PARTS: usize = 4;

/// A form of one part, `a`, holding `abc`.
const SINGLE: &[u8] = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nabc\r\n--B--\r\n";

/// The part `SINGLE` folds to.
const SINGLE_PARTS: &[Want] = &[(b"a", b"abc")];

/// A form of two parts that ends at its close-delimiter line's CRLF. The
/// content of part `b` holds a proper prefix of the delimiter.
const SHORT: &[u8] = b"--B\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\
\r\n\
alpha\r\n\
--B\r\n\
Content-Disposition: form-data; name=\"b\"; filename=\"b.txt\"\r\n\
Content-Type: text/plain\r\n\
\r\n\
bravo\r\n-bravo\r\n\
--B--\r\n";

/// `SHORT` behind a preamble, with padding behind its first boundary, and
/// before an epilogue.
const LONG: &[u8] = b"preamble\r\n\
--B \t\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\
\r\n\
alpha\r\n\
--B\r\n\
Content-Disposition: form-data; name=\"b\"; filename=\"b.txt\"\r\n\
Content-Type: text/plain\r\n\
\r\n\
bravo\r\n-bravo\r\n\
--B--\r\n\
epilogue";

/// The parts `SHORT` and `LONG` fold to.
const TWO_PARTS: &[Want] = &[(b"a", b"alpha"), (b"b", b"bravo\r\n-bravo")];

/// The head line of a part named `a`, without its CRLF.
const HEAD_A: &[u8] = b"Content-Disposition: form-data; name=\"a\"";

/// The head line of a part named `b`, the longest of the three.
const HEAD_B: &[u8] = b"Content-Disposition: form-data; name=\"b\"; filename=\"b.txt\"";

/// The head line of a part named `c`.
const HEAD_C: &[u8] = b"Content-Disposition: form-data; name=\"c\"";

/// A form of two parts, `a` holding `1` and `c` holding `2`.
const TWO: &[u8] = b"--B\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\
\r\n\
1\r\n\
--B\r\n\
Content-Disposition: form-data; name=\"c\"\r\n\
\r\n\
2\r\n\
--B--\r\n";

/// The first part `TWO` folds to.
const PART_A_1: &[Want] = &[(b"a", b"1")];

/// A form whose one part has a `Content-Disposition` with no name.
const NAMELESS: &[u8] = b"--B\r\nContent-Disposition: form-data\r\n\r\nx\r\n--B--\r\n";

/// A form of two parts, `a` holding `1`, then one whose
/// `Content-Disposition` has no name.
const NAMELESS_SECOND: &[u8] = b"--B\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\
\r\n\
1\r\n\
--B\r\n\
Content-Disposition: form-data\r\n\
\r\n\
2\r\n\
--B--\r\n";

/// A form whose one part, `a` holding `x`, is followed by a line that begins
/// with the dash-boundary and is no delimiter line.
const JUNK: &[u8] =
  b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B JUNK\r\n--B--\r\n";

/// The part `JUNK` yields before its fault.
const PART_A_X: &[Want] = &[(b"a", b"x")];

/// A form of three parts, two of them named `a`.
const ORDER: &[u8] = b"--B\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\
\r\n\
first\r\n\
--B\r\n\
Content-Disposition: form-data; name=\"b\"\r\n\
\r\n\
second\r\n\
--B\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\
\r\n\
third\r\n\
--B--\r\n";

/// A part whose filename is Shift_JIS with 0x5C, the backslash, for the trail
/// byte of its first character, beside a field that is skipped and holds an
/// 8-bit octet.
const OCTETS: &[u8] = b"--B\r\n\
Content-Disposition: form-data; name=\"f\"; filename=\"\x95\x5C.txt\"\r\n\
X-Note: caf\xE9\r\n\
\r\n\
data\r\n\
--B--\r\n";

/// HTML 4.01 §17.13.4.2's form with two files nested in one
/// `multipart/mixed` part, with CRLF line breaks where the page shows LF.
const HTML_FORM: &[u8] = b"--AaB03x\r\n\
Content-Disposition: form-data; name=\"submit-name\"\r\n\
\r\n\
Larry\r\n\
--AaB03x\r\n\
Content-Disposition: form-data; name=\"files\"\r\n\
Content-Type: multipart/mixed; boundary=BbC04y\r\n\
\r\n\
--BbC04y\r\n\
Content-Disposition: file; filename=\"file1.txt\"\r\n\
Content-Type: text/plain\r\n\
\r\n\
... contents of file1.txt ...\r\n\
--BbC04y\r\n\
Content-Disposition: file; filename=\"file2.gif\"\r\n\
Content-Type: image/gif\r\n\
Content-Transfer-Encoding: binary\r\n\
\r\n\
...contents of file2.gif...\r\n\
--BbC04y--\r\n\
--AaB03x--\r\n";

/// The request's `Content-Type` value in that example.
const HTML_TYPE: &[u8] = b"multipart/form-data; boundary=AaB03x";

/// A fixed-capacity byte buffer.
struct Buf<const N: usize> {
  bytes: [u8; N],
  len: usize,
}

impl<const N: usize> Buf<N> {
  fn new() -> Self {
    Self {
      bytes: [0; N],
      len: 0,
    }
  }

  fn push(&mut self, more: &[u8]) -> &mut Self {
    let end = self.len + more.len();
    self.bytes[self.len..end].copy_from_slice(more);
    self.len = end;
    self
  }

  fn as_slice(&self) -> &[u8] {
    &self.bytes[..self.len]
  }

  /// Drops the first `n` bytes, which is what a contiguous caller does with
  /// the bytes the reader consumed.
  fn consume(&mut self, n: usize) {
    self.bytes.copy_within(n..self.len, 0);
    self.len -= n;
  }
}

/// Where a run of bytes sits in a fold's arena.
type Span = (usize, usize);

/// Which of its three states a part's `Content-Type` was in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MediaState {
  /// No `Content-Type`.
  Absent,
  /// A media type, kept as its type, a solidus and its subtype.
  Parsed,
  /// A value the grammar cannot read, kept raw.
  Unreadable,
}

/// One part, folded: where each of its views sits in the fold's arena.
#[derive(Clone, Copy)]
struct Folded {
  /// The name's raw view.
  name: Option<Span>,
  /// The filename's raw view, and its decoded view.
  filename: Option<(Span, Span)>,
  /// The `Content-Type`'s state, and its bytes.
  media: (MediaState, Span),
  /// The `Content-Transfer-Encoding` value.
  encoding: Option<Span>,
  /// The content, joined.
  content: Span,
}

impl Folded {
  const EMPTY: Self = Self {
    name: None,
    filename: None,
    media: (MediaState::Absent, (0, 0)),
    encoding: None,
    content: (0, 0),
  };
}

/// What a form folds to. Adjacent `Data` are joined, and an empty `Data`
/// fails the test, as does any event out of order or after the last one.
/// After `End`, only the limit may still answer, for bytes of the epilogue.
struct Fold {
  arena: Buf<ARENA>,
  parts: [Folded; MAX_PARTS],
  /// How many `Part`s.
  count: usize,
  /// How many `PartEnd`s.
  closed: usize,
  end: bool,
  error: Option<FormDataError>,
}

impl Fold {
  fn new() -> Self {
    Self {
      arena: Buf::new(),
      parts: [Folded::EMPTY; MAX_PARTS],
      count: 0,
      closed: 0,
      end: false,
      error: None,
    }
  }

  /// Keeps `bytes` in the arena, and answers where.
  fn keep(&mut self, bytes: &[u8]) -> Span {
    let start = self.arena.len;
    self.arena.push(bytes);
    (start, self.arena.len)
  }

  fn apply(&mut self, event: Result<Event<'_>, FormDataError>) {
    assert!(self.error.is_none(), "an event after an error: {event:?}");
    assert!(
      !self.end || matches!(event, Err(FormDataError::TotalTooLarge)),
      "an event after End: {event:?}"
    );
    match event {
      Ok(Event::Part(part)) => {
        assert_eq!(self.count, self.closed, "a Part inside a part");
        let name = part.name().map(|name| self.keep(name.raw()));
        let filename = part.filename().map(|filename| {
          let raw = self.keep(filename.raw());
          let start = self.arena.len;
          let decoded = filename
            .decode_into(&mut self.arena.bytes[start..])
            .unwrap()
            .len();
          self.arena.len += decoded;
          (raw, (start, self.arena.len))
        });
        let media = match part.content_type() {
          PartContentType::Absent => (MediaState::Absent, self.keep(b"")),
          PartContentType::Parsed(media) => {
            let start = self.arena.len;
            self
              .arena
              .push(media.ty().as_bytes())
              .push(b"/")
              .push(media.subtype().as_bytes());
            (MediaState::Parsed, (start, self.arena.len))
          }
          PartContentType::Unreadable(raw) => (MediaState::Unreadable, self.keep(raw)),
        };
        let encoding = part.transfer_encoding().map(|value| self.keep(value));
        let at = self.arena.len;
        self.parts[self.count] = Folded {
          name,
          filename,
          media,
          encoding,
          content: (at, at),
        };
        self.count += 1;
      }
      Ok(Event::Data(data)) => {
        assert!(!data.is_empty(), "an empty Data");
        assert_eq!(self.count, self.closed + 1, "a Data outside a part");
        self.arena.push(data);
        self.parts[self.count - 1].content.1 = self.arena.len;
      }
      Ok(Event::PartEnd) => {
        assert_eq!(self.count, self.closed + 1, "a PartEnd outside a part");
        self.closed += 1;
      }
      Ok(Event::End) => {
        assert_eq!(self.count, self.closed, "an End inside a part");
        self.end = true;
      }
      Err(error) => self.error = Some(error),
    }
  }

  fn bytes(&self, (start, end): Span) -> &[u8] {
    &self.arena.bytes[start..end]
  }

  fn name(&self, index: usize) -> Option<&[u8]> {
    self.parts[index].name.map(|span| self.bytes(span))
  }

  /// The filename's raw view, and its decoded view.
  fn filename(&self, index: usize) -> Option<(&[u8], &[u8])> {
    self.parts[index]
      .filename
      .map(|(raw, decoded)| (self.bytes(raw), self.bytes(decoded)))
  }

  fn media(&self, index: usize) -> (MediaState, &[u8]) {
    let (state, span) = self.parts[index].media;
    (state, self.bytes(span))
  }

  fn encoding(&self, index: usize) -> Option<&[u8]> {
    self.parts[index].encoding.map(|span| self.bytes(span))
  }

  fn content(&self, index: usize) -> &[u8] {
    self.bytes(self.parts[index].content)
  }

  /// Asserts that part `index` has the same head in `self` as in `other`.
  fn assert_head(&self, other: &Self, index: usize, how: fmt::Arguments<'_>) {
    assert_eq!(
      self.name(index),
      other.name(index),
      "{how}: part {index}'s name"
    );
    assert_eq!(
      self.filename(index),
      other.filename(index),
      "{how}: part {index}'s filename"
    );
    assert_eq!(
      self.media(index),
      other.media(index),
      "{how}: part {index}'s media type"
    );
    assert_eq!(
      self.encoding(index),
      other.encoding(index),
      "{how}: part {index}'s transfer encoding"
    );
  }

  /// Asserts that `self` folded to the same parts and the same ending as
  /// `other`.
  fn assert_same(&self, other: &Self, how: fmt::Arguments<'_>) {
    assert_eq!(self.count, other.count, "{how}: how many parts");
    for index in 0..self.count {
      self.assert_head(other, index, how);
      assert_eq!(
        self.content(index),
        other.content(index),
        "{how}: part {index}'s content"
      );
    }
    assert_eq!(self.closed, other.closed, "{how}: the PartEnds");
    assert_eq!(self.end, other.end, "{how}: the End");
    assert_eq!(self.error, other.error, "{how}: the error");
  }

  /// Asserts that `self` yielded nothing that `drained` did not, and that its
  /// limit fired no later than that of `drained`: its parts and their
  /// contents begin those of `drained`, and it ends as `drained` does, or
  /// with `TotalTooLarge`.
  fn assert_no_later_than(&self, drained: &Self, how: fmt::Arguments<'_>) {
    assert!(
      self.count <= drained.count,
      "{how}: a part the drained run never began"
    );
    for index in 0..self.count {
      self.assert_head(drained, index, how);
      assert!(
        drained.content(index).starts_with(self.content(index)),
        "{how}: part {index}'s content"
      );
    }
    assert!(
      self.closed <= drained.closed,
      "{how}: a PartEnd the drained run never yielded"
    );
    assert!(
      !self.end || drained.end,
      "{how}: an End the drained run never yielded"
    );
    match drained.error {
      Some(error) => assert_eq!(self.error, Some(error), "{how}: the limit never fired"),
      None => assert!(
        (self.end && self.error.is_none()) || self.error == Some(FormDataError::TotalTooLarge),
        "{how}: ended as {:?}, after {} parts",
        self.error,
        self.count
      ),
    }
  }
}

/// One part a form must fold to: its name, and its content.
type Want = (&'static [u8], &'static [u8]);

/// How a form must end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
  /// `End`, every part closed, and no error.
  End,
  /// `End`, and then `TotalTooLarge`, for bytes of the epilogue.
  EndThenTooLarge,
  /// This error, after this many `PartEnd`s, and no `End`.
  Fail(usize, FormDataError),
}

/// Checks `fold` against the parts and the ending a form must fold to.
fn check(fold: &Fold, parts: &[Want], ending: Ending, how: fmt::Arguments<'_>) {
  assert_eq!(fold.count, parts.len(), "{how}: how many parts");
  for (index, &(name, content)) in parts.iter().enumerate() {
    assert_eq!(fold.name(index), Some(name), "{how}: part {index}'s name");
    assert_eq!(
      fold.content(index),
      content,
      "{how}: part {index}'s content"
    );
  }
  match ending {
    Ending::End => {
      assert!(fold.end, "{how}: no End");
      assert_eq!(fold.closed, parts.len(), "{how}: the PartEnds");
      assert_eq!(fold.error, None, "{how}: the error");
    }
    Ending::EndThenTooLarge => {
      assert!(fold.end, "{how}: no End");
      assert_eq!(
        fold.error,
        Some(FormDataError::TotalTooLarge),
        "{how}: the error"
      );
    }
    Ending::Fail(closed, error) => {
      assert!(!fold.end, "{how}: an End");
      assert_eq!(fold.closed, closed, "{how}: the PartEnds before the error");
      assert_eq!(fold.error, Some(error), "{how}: the error");
    }
  }
}

/// Which feed a reader takes.
#[derive(Debug, Clone, Copy)]
enum Feed {
  /// Its caller offers what an input left unconsumed again, at the front of
  /// its next input.
  Contiguous,
  /// Its caller offers each input on its own, and the input is consumed
  /// whole.
  Discontiguous,
}

/// Both feeds.
const FEEDS: [Feed; 2] = [Feed::Contiguous, Feed::Discontiguous];

/// A reader of either feed, so that a test states its answers once for both.
enum Reader {
  /// The contiguous feed.
  Contiguous(FormData),
  /// The discontiguous feed, with a scratch of `ROOM` bytes.
  Discontiguous(FormData<[u8; ROOM]>),
}

impl Reader {
  /// A reader of `feed` for `boundary`, reading `flavour` parts under
  /// `limits`.
  fn new(feed: Feed, boundary: &[u8], flavour: Flavour, limits: Limits) -> Self {
    match feed {
      Feed::Contiguous => {
        Self::Contiguous(FormData::from_boundary(boundary, flavour, limits).unwrap())
      }
      Feed::Discontiguous => Self::Discontiguous(
        FormData::from_boundary_with_scratch(boundary, flavour, [0u8; ROOM], limits).unwrap(),
      ),
    }
  }

  /// A reader of `feed` for the request's `Content-Type` value.
  fn from_content_type(feed: Feed, value: &[u8], limits: Limits) -> Self {
    match feed {
      Feed::Contiguous => Self::Contiguous(FormData::from_content_type(value, limits).unwrap()),
      Feed::Discontiguous => Self::Discontiguous(
        FormData::from_content_type_with_scratch(value, [0u8; ROOM], limits).unwrap(),
      ),
    }
  }

  fn contiguous(&self) -> bool {
    matches!(self, Self::Contiguous(_))
  }

  fn feed<'c>(&'c mut self, input: &'c [u8]) -> Events<'c> {
    match self {
      Self::Contiguous(form) => form.feed(input),
      Self::Discontiguous(form) => form.feed(input),
    }
  }

  fn finish(&mut self) -> Events<'_> {
    match self {
      Self::Contiguous(form) => form.finish(),
      Self::Discontiguous(form) => form.finish(),
    }
  }
}

/// Pulls every event of `events` into `fold`, and answers how much it
/// consumed. A cursor that has answered `None` must answer it again.
fn drain(events: &mut Events<'_>, fold: &mut Fold) -> usize {
  while let Some(event) = events.next() {
    fold.apply(event);
  }
  assert!(events.next().is_none(), "an event after None");
  events.consumed()
}

/// Offers `body`, cut before each of `cuts`, to `reader` as its feed's caller
/// would, and then calls `finish()`, handing `on` each event with the input
/// of the cursor that yielded it. The contiguous caller offers what an input
/// left unconsumed again, at the front of its next input. The discontiguous
/// one offers each piece on its own, which is consumed whole until an error
/// ends the form.
fn drive(
  reader: &mut Reader,
  body: &[u8],
  cuts: &[usize],
  mut on: impl FnMut(Result<Event<'_>, FormDataError>, &[u8]),
) {
  let contiguous = reader.contiguous();
  let mut held = Buf::<ARENA>::new();
  let mut failed = false;
  let mut from = 0;
  for to in cuts.iter().copied().chain(iter::once(body.len())) {
    let piece = &body[from..to];
    from = to;
    if contiguous {
      held.push(piece);
    }
    let input = if contiguous { held.as_slice() } else { piece };
    let consumed = {
      let mut events = reader.feed(input);
      while let Some(event) = events.next() {
        failed |= event.is_err();
        on(event, input);
      }
      assert!(events.next().is_none(), "an event after None");
      events.consumed()
    };
    if contiguous {
      held.consume(consumed);
    } else if !failed {
      assert_eq!(consumed, piece.len(), "a piece is consumed whole");
    }
  }
  let mut events = reader.finish();
  while let Some(event) = events.next() {
    on(event, &[][..]);
  }
  assert!(events.next().is_none(), "an event after None");
  assert_eq!(events.consumed(), 0, "a finish() cursor consumes nothing");
}

/// The fold of `body` through a new reader of `feed` for the boundary `B`,
/// reading `Form` parts under `limits`, cut before each of `cuts`.
fn fold_of(feed: Feed, limits: Limits, body: &[u8], cuts: &[usize]) -> Fold {
  let mut fold = Fold::new();
  let reader = &mut Reader::new(feed, b"B", Flavour::Form, limits);
  drive(reader, body, cuts, |event, _| fold.apply(event));
  fold
}

/// A caller that pulls at most one event from each cursor before it drops
/// the cursor, and then offers what was left unconsumed again: the contiguous
/// caller at the front of its next input, with the next `chunk` bytes of the
/// body behind it, and the discontiguous one on its own, and then the next
/// `chunk` bytes once nothing is left. It calls `finish()` the same way.
///
/// With `leak`, it forgets the cursor of that offer, counted from 0, instead
/// of dropping it, and answers whether it made that offer.
fn fold_stopping(
  reader: &mut Reader,
  body: &[u8],
  chunk: usize,
  leak: Option<usize>,
  fold: &mut Fold,
) -> bool {
  let contiguous = reader.contiguous();
  let mut held = Buf::<ARENA>::new();
  let mut rest: &[u8] = &[];
  let mut pieces = body.chunks(chunk);
  let mut leaked = false;
  for offer in 0.. {
    let (yielded, consumed) = {
      let input = if contiguous { held.as_slice() } else { rest };
      let mut events = reader.feed(input);
      let yielded = match events.next() {
        Some(event) => {
          fold.apply(event);
          true
        }
        None => false,
      };
      let consumed = events.consumed();
      if leak == Some(offer) {
        core::mem::forget(events);
        leaked = true;
      }
      (yielded, consumed)
    };
    if contiguous {
      held.consume(consumed);
    } else if !yielded && fold.error.is_some() {
      // After an error nothing is consumed, and nothing is left to offer.
      rest = &[];
    } else {
      rest = &rest[consumed..];
    }
    if contiguous || rest.is_empty() {
      match pieces.next() {
        Some(piece) if contiguous => {
          held.push(piece);
        }
        Some(piece) => rest = piece,
        None if yielded => {}
        None => break,
      }
    }
  }
  while let Some(event) = reader.finish().next() {
    fold.apply(event);
  }
  leaked
}

/// Every cut point from 1 up, for `bytewise`. A `static`, so that a slice of
/// it lives as long as the program.
static BYTEWISE: [usize; ARENA] = {
  let mut cuts = [0; ARENA];
  let mut at = 0;
  while at < ARENA {
    cuts[at] = at + 1;
    at += 1;
  }
  cuts
};

/// The cuts that offer `body` a byte at a time.
fn bytewise(body: &[u8]) -> &'static [usize] {
  &BYTEWISE[..body.len().saturating_sub(1)]
}

/// Calls `run` with every way to cut a body of `len` bytes into one, two or
/// three pieces.
fn for_each_split(len: usize, mut run: impl FnMut(&[usize])) {
  run(&[]);
  for first in 1..len {
    run(&[first]);
    for second in first + 1..len {
      run(&[first, second]);
    }
  }
}

/// Where `needle` first stands in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> usize {
  haystack
    .windows(needle.len())
    .position(|window| window == needle)
    .unwrap()
}

// Each of the three limits, passed alone, ends the form with its own typed
// error, in both feeds, offered whole and cut in two, and each passes at its
// exact value. The error is terminal: the fold refuses any event after it,
// from the cursor that yielded it, from a later feed and from `finish()`.
#[test]
fn each_limit_passed_alone_is_its_own_terminal_error() {
  let mut buf = [0u8; 256];
  let body = join(
    &mut buf,
    &[
      b"--B\r\n",
      HEAD_A,
      b"\r\n\r\n1\r\n--B\r\n",
      HEAD_B,
      b"\r\n\r\n22\r\n--B\r\n",
      HEAD_C,
      b"\r\n\r\n333\r\n--B--\r\n",
    ],
  );
  let parts: &[Want] = &[(b"a", b"1"), (b"b", b"22"), (b"c", b"333")];
  // A head is its line and that line's CRLF, and part b's is the longest.
  let longest = HEAD_B.len() + 2;
  let len = widen(body.len());
  let too_large = FormDataError::Framing(MultipartError::HeadTooLarge);
  let rows = [
    (ROOMY.with_max_parts(3), 3, Ending::End),
    (
      ROOMY.with_max_parts(2),
      2,
      Ending::Fail(2, FormDataError::TooManyParts),
    ),
    (ROOMY.with_max_part_head_bytes(longest), 3, Ending::End),
    (
      ROOMY.with_max_part_head_bytes(longest - 1),
      1,
      Ending::Fail(1, too_large),
    ),
    (ROOMY.with_max_total_bytes(len), 3, Ending::End),
    (
      ROOMY.with_max_total_bytes(len - 1),
      3,
      Ending::Fail(2, FormDataError::TotalTooLarge),
    ),
  ];
  for (limits, count, ending) in rows {
    for feed in FEEDS {
      for cuts in [&[][..], &[body.len() / 2][..]] {
        let fold = fold_of(feed, limits, body, cuts);
        check(
          &fold,
          &parts[..count],
          ending,
          format_args!("{limits:?}, {feed:?}, cut at {cuts:?}"),
        );
      }
    }
  }
}

// A form offered a byte at a time, each byte behind everything the reader has
// not consumed, so that under the contiguous feed each part head is offered
// over and over until its blank line comes. With the limit at the form's
// length the form is read whole: a byte is counted once, when it is
// consumed, and never each time it is offered.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn a_head_offered_a_byte_at_a_time_is_counted_once() {
  counted_once(SHORT, TWO_PARTS);
  counted_once(LONG, TWO_PARTS);
}

/// Offers `body`, whose parts are `parts`, a byte at a time in both feeds,
/// under a limit of its own length.
fn counted_once(body: &[u8], parts: &[Want]) {
  let limits = ROOMY.with_max_total_bytes(widen(body.len()));
  for feed in FEEDS {
    let fold = fold_of(feed, limits, body, bytewise(body));
    check(
      &fold,
      parts,
      Ending::End,
      format_args!("{feed:?}, a byte at a time: {}", body.escape_ascii()),
    );
  }
}

// A discontiguous reader whose scratch is twice its head limit holds a head
// to the limit, not to the scratch: a head as long as the limit is read, and
// one a byte longer is `HeadTooLarge`.
#[test]
fn a_scratch_twice_the_head_limit_refuses_a_head_a_byte_over_it() {
  let mut buf = [0u8; 128];
  let body = join(&mut buf, &[b"--B\r\n", HEAD_B, b"\r\n\r\nx\r\n--B--\r\n"]);
  // A head is its line and that line's CRLF.
  let head = HEAD_B.len() + 2;
  let mut scratch = [0u8; 2 * ROOM];
  for limit in [head, head - 1] {
    let limits = ROOMY.with_max_part_head_bytes(limit);
    let mut form =
      FormData::from_boundary_with_scratch(b"B", Flavour::Form, &mut scratch[..2 * limit], limits)
        .unwrap();
    let mut fold = Fold::new();
    drain(&mut form.feed(body), &mut fold);
    drain(&mut form.finish(), &mut fold);
    if limit == head {
      check(
        &fold,
        &[(b"b", b"x")],
        Ending::End,
        format_args!("a head as long as the limit"),
      );
    } else {
      let too_large = FormDataError::Framing(MultipartError::HeadTooLarge);
      check(
        &fold,
        &[],
        Ending::Fail(0, too_large),
        format_args!("a head a byte longer than the limit"),
      );
    }
  }
}

// No event is yielded for a byte past the limit, in either feed, offered
// whole or cut in two, at every limit up to the form's length: a part begins
// only once its head's blank line lies within the limit, every `Data` byte
// lies within it, and a `PartEnd`, or the `End`, comes only once its
// delimiter line does. A form a byte or more longer than the limit is
// `TotalTooLarge`.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn no_event_is_yielded_for_a_byte_past_the_total_limit() {
  for limit in 0..=LONG.len() {
    within_the_limit(LONG, TWO_PARTS, limit);
  }
}

/// Folds `body`, whose parts are `parts`, under a limit of `limit` bytes, in
/// both feeds, offered whole and cut in two.
fn within_the_limit(body: &[u8], parts: &[Want], limit: usize) {
  let limits = ROOMY.with_max_total_bytes(widen(limit));
  for feed in FEEDS {
    for cuts in [&[][..], &[body.len() / 2][..]] {
      let fold = fold_of(feed, limits, body, cuts);
      assert_within(
        &fold,
        body,
        parts,
        limit,
        format_args!("{feed:?}, a limit of {limit}, cut at {cuts:?}"),
      );
    }
  }
}

/// Asserts that `fold`, of `body` under a limit of `limit` bytes, yielded no
/// event for a byte past the limit, and that the parts it yielded begin
/// `parts`.
fn assert_within(fold: &Fold, body: &[u8], parts: &[Want], limit: usize, how: fmt::Arguments<'_>) {
  assert!(fold.count <= parts.len(), "{how}: how many parts");
  for (index, &(name, content)) in parts.iter().enumerate().take(fold.count) {
    let start = find(body, content);
    let end = start + content.len();
    // The delimiter line behind the content ends at the first CRLF behind its
    // boundary.
    let boundary = end + find(&body[end..], b"--B");
    let line = boundary + find(&body[boundary..], b"\r\n") + 2;
    let yielded = fold.content(index);
    assert_eq!(fold.name(index), Some(name), "{how}: part {index}'s name");
    assert!(start <= limit, "{how}: part {index} began past the limit");
    assert!(
      content.starts_with(yielded),
      "{how}: part {index}'s content"
    );
    assert!(
      start + yielded.len() <= limit,
      "{how}: part {index}'s content ran past the limit"
    );
    assert!(
      index >= fold.closed || line <= limit,
      "{how}: part {index} ended past the limit"
    );
  }
  if limit < body.len() {
    assert_eq!(
      fold.error,
      Some(FormDataError::TotalTooLarge),
      "{how}: the error"
    );
  } else {
    check(fold, parts, Ending::End, how);
  }
}

// A cursor may be dropped after any event, and the count still holds every
// byte it consumed: the limit fires at the byte it fires at when every cursor
// is drained, in both feeds, with the limit at the form's length and a byte
// short of it, whether the caller offers a byte, five bytes or the whole form
// at a time. A cursor leaked with `mem::forget` stays charged for all its
// feed handed the framer instead, so the limit may fire early, and never
// fires late.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn the_total_survives_a_dropped_cursor() {
  let short = Ending::Fail(1, FormDataError::TotalTooLarge);
  total_survives(SHORT, short, &[1, 5, SHORT.len()], usize::MAX);
  total_survives(
    LONG,
    Ending::EndThenTooLarge,
    &[1, 5, LONG.len()],
    usize::MAX,
  );
}

/// Folds `body`, whose parts are `TWO_PARTS`, through callers that stop after
/// each event, offering `chunk` bytes at a time for each of `chunks`, and
/// through callers that leak one of their first `leaks` cursors as well. The
/// limit is the body's length, and then a byte short of it, where a caller
/// that drains every cursor ends as `short` says.
fn total_survives(body: &[u8], short: Ending, chunks: &[usize], leaks: usize) {
  for (limit, ending) in [(body.len(), Ending::End), (body.len() - 1, short)] {
    let limits = ROOMY.with_max_total_bytes(widen(limit));
    for feed in FEEDS {
      let drained = fold_of(feed, limits, body, &[]);
      check(
        &drained,
        TWO_PARTS,
        ending,
        format_args!("{feed:?}, a limit of {limit}, drained"),
      );
      for &chunk in chunks {
        let mut stopped = Fold::new();
        let reader = &mut Reader::new(feed, b"B", Flavour::Form, limits);
        fold_stopping(reader, body, chunk, None, &mut stopped);
        stopped.assert_same(
          &drained,
          format_args!("{feed:?}, a limit of {limit}, {chunk} bytes at a time"),
        );
        for leak in 0..leaks {
          let mut leaked = Fold::new();
          let reader = &mut Reader::new(feed, b"B", Flavour::Form, limits);
          if !fold_stopping(reader, body, chunk, Some(leak), &mut leaked) {
            break;
          }
          leaked.assert_no_later_than(
            &drained,
            format_args!(
              "{feed:?}, a limit of {limit}, {chunk} bytes at a time, cursor {leak} leaked"
            ),
          );
        }
      }
    }
  }
}

// A caller whose bytes run past the limit inside a part head, or inside bytes
// that may begin a delimiter, is answered `TotalTooLarge` on its first offer
// that runs past the limit, and never stalls: the contiguous feed leaves those
// bytes unconsumed, so a reader that answered `None` would have its caller
// offer them again for ever. The limit falls at every byte of the head and
// its blank line, and behind the content at every length of a proper prefix
// of the delimiter.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn a_head_across_the_total_limit_is_total_too_large_not_a_stall() {
  let head = find(SINGLE, b"Content-Disposition");
  let content = find(SINGLE, b"abc");
  for limit in head..content {
    across_the_edge(SINGLE, limit, &[]);
  }
  let end = content + b"abc".len();
  for limit in end..=end + 4 {
    across_the_edge(SINGLE, limit, SINGLE_PARTS);
  }
}

/// Offers `body` under a limit of `limit` bytes, whole and then a byte at a
/// time, each byte behind what the reader has not consumed, in both feeds.
/// The first offer that runs past the limit is answered `TotalTooLarge`,
/// after the events of `parts`, and no offer before it is.
fn across_the_edge(body: &[u8], limit: usize, parts: &[Want]) {
  let limits = ROOMY.with_max_total_bytes(widen(limit));
  let ending = Ending::Fail(0, FormDataError::TotalTooLarge);
  for feed in FEEDS {
    let mut reader = Reader::new(feed, b"B", Flavour::Form, limits);
    let mut fold = Fold::new();
    drain(&mut reader.feed(body), &mut fold);
    check(
      &fold,
      parts,
      ending,
      format_args!("{feed:?}, a limit of {limit}, offered whole"),
    );

    let mut reader = Reader::new(feed, b"B", Flavour::Form, limits);
    let mut fold = Fold::new();
    let mut held = Buf::<ARENA>::new();
    for end in 1..=body.len() {
      let byte = &body[end - 1..end];
      match &mut reader {
        Reader::Contiguous(form) => {
          held.push(byte);
          let consumed = drain(&mut form.feed(held.as_slice()), &mut fold);
          held.consume(consumed);
        }
        Reader::Discontiguous(form) => {
          drain(&mut form.feed(byte), &mut fold);
        }
      }
      assert_eq!(
        fold.error.is_some(),
        end > limit,
        "{feed:?}, a limit of {limit}, offered up to byte {end}"
      );
      if end > limit {
        break;
      }
    }
    check(
      &fold,
      parts,
      ending,
      format_args!("{feed:?}, a limit of {limit}, offered a byte at a time"),
    );
  }
}

// An error ends the cursor that yielded it, and every later one: the same
// cursor answers `None` from then on, and a later feed or `finish()` yields
// nothing and consumes nothing. Each refusal leaves the framer able to read
// on: a part refused by its head, and the part one over `max_parts`, leave it
// in the part's content, and a framer error inside a part of the input that
// the limit cuts short leaves input past the limit behind it.
//
// The part one over `max_parts` is refused for the limit whatever its fields
// say, a head with no name included. After each refusal the cursor's
// `consumed()` is past the head the framer read whole before the reader
// refused it, or, after the framer's own error, where it was before the call
// that yielded it.
//
// A scratch that shrinks after the reader is built is refused as the framer
// refuses it, and latches too, before the limit can answer.
#[test]
fn an_error_ends_its_own_cursor_and_every_later_one() {
  let rows = [
    Refusal {
      body: NAMELESS,
      limits: ROOMY,
      parts: &[],
      closed: 0,
      error: FormDataError::MissingName,
      consumed: find(NAMELESS, b"x\r\n--B--"),
    },
    Refusal {
      body: NAMELESS,
      limits: ROOMY.with_max_parts(0),
      parts: &[],
      closed: 0,
      error: FormDataError::TooManyParts,
      consumed: find(NAMELESS, b"x\r\n--B--"),
    },
    Refusal {
      body: TWO,
      limits: ROOMY.with_max_parts(1),
      parts: PART_A_1,
      closed: 1,
      error: FormDataError::TooManyParts,
      consumed: find(TWO, b"2\r\n--B--"),
    },
    Refusal {
      body: NAMELESS_SECOND,
      limits: ROOMY,
      parts: PART_A_1,
      closed: 1,
      error: FormDataError::MissingName,
      consumed: find(NAMELESS_SECOND, b"2\r\n--B--"),
    },
    Refusal {
      body: NAMELESS_SECOND,
      limits: ROOMY.with_max_parts(1),
      parts: PART_A_1,
      closed: 1,
      error: FormDataError::TooManyParts,
      consumed: find(NAMELESS_SECOND, b"2\r\n--B--"),
    },
    Refusal {
      body: JUNK,
      // Past the byte that breaks the delimiter line, and short of the form's
      // end.
      limits: ROOMY.with_max_total_bytes(widen(find(JUNK, b"JUNK") + 2)),
      parts: PART_A_X,
      closed: 0,
      error: FormDataError::Framing(MultipartError::MalformedDelimiter),
      consumed: find(JUNK, b"\r\n--B JUNK"),
    },
  ];
  for row in &rows {
    for feed in FEEDS {
      let mut reader = Reader::new(feed, b"B", Flavour::Form, row.limits);
      let mut fold = Fold::new();
      {
        let mut events = reader.feed(row.body);
        while fold.error.is_none() {
          let Some(event) = events.next() else {
            panic!("{feed:?}: {} ended with no error", row.body.escape_ascii());
          };
          fold.apply(event);
        }
        for _ in 0..3 {
          assert!(
            events.next().is_none(),
            "{feed:?}: {} yielded after its error",
            row.body.escape_ascii()
          );
        }
        assert_eq!(
          events.consumed(),
          row.consumed,
          "{feed:?}: {} consumed",
          row.body.escape_ascii()
        );
      }
      check(
        &fold,
        row.parts,
        Ending::Fail(row.closed, row.error),
        format_args!("{feed:?}: {}", row.body.escape_ascii()),
      );
      nothing_follows(&mut reader);
    }
  }

  for total in [Limits::new().max_total_bytes(), 0] {
    let scratch = Shrinking {
      buf: [0; HEAD],
      calls: 0,
    };
    let limits = LIMITS.with_max_total_bytes(total);
    let mut form =
      FormData::from_boundary_with_scratch(b"B", Flavour::Form, scratch, limits).unwrap();
    {
      let mut events = form.feed(SINGLE);
      assert!(
        matches!(
          events.next(),
          Some(Err(FormDataError::Framing(MultipartError::ScratchShrank)))
        ),
        "a limit of {total}"
      );
      for _ in 0..3 {
        assert!(
          events.next().is_none(),
          "a limit of {total}: an event after the shrink"
        );
      }
      assert_eq!(events.consumed(), 0, "a limit of {total}");
    }
    for input in [SINGLE, &[][..]] {
      assert!(
        form.feed(input).next().is_none(),
        "a limit of {total}: a later feed"
      );
    }
    assert!(
      form.finish().next().is_none(),
      "a limit of {total}: a later finish()"
    );
  }
}

/// A form that one of the reader's refusals ends.
struct Refusal {
  /// The form.
  body: &'static [u8],
  /// The limits it is read under.
  limits: Limits,
  /// The parts it yields before the refusal.
  parts: &'static [Want],
  /// How many of them end before it.
  closed: usize,
  /// The refusal.
  error: FormDataError,
  /// What the cursor that yielded the refusal answers `consumed()` with.
  consumed: usize,
}

/// A scratch whose `as_mut` gives all of its buffer on the first call, when
/// the reader is built, and a byte less on every later one: an `S` that
/// breaks the rule that every call gives the same slice.
struct Shrinking {
  buf: [u8; HEAD],
  calls: usize,
}

impl AsMut<[u8]> for Shrinking {
  fn as_mut(&mut self) -> &mut [u8] {
    self.calls += 1;
    let len = if self.calls == 1 { HEAD } else { HEAD - 1 };
    &mut self.buf[..len]
  }
}

/// Asserts that a reader that has yielded an error yields nothing more, and
/// consumes nothing, whatever it is fed, and from `finish()`.
fn nothing_follows(reader: &mut Reader) {
  for input in [SINGLE, &[][..], &b"x"[..]] {
    let mut events = reader.feed(input);
    assert!(events.next().is_none(), "a feed after an error yielded");
    assert_eq!(events.consumed(), 0, "a feed after an error consumed");
  }
  let mut events = reader.finish();
  assert!(events.next().is_none(), "a finish() after an error yielded");
  assert_eq!(events.consumed(), 0, "a finish() after an error consumed");
}

// An owed `End` at the limit: a cursor dropped between the close-delimiter
// line's `PartEnd` and its `End`, with the limit at the form's length. An
// empty feed then yields the `End`, and no error, since it offers no byte
// past the limit. A one-byte feed does, and yields one `TotalTooLarge`.
// Nothing follows.
#[test]
fn an_owed_end_at_the_limit_is_end_then_one_total_too_large() {
  let limits = ROOMY.with_max_total_bytes(widen(SINGLE.len()));
  for feed in FEEDS {
    let mut reader = Reader::new(feed, b"B", Flavour::Form, limits);
    let mut fold = Fold::new();
    {
      let mut events = reader.feed(SINGLE);
      while fold.closed == 0 {
        fold.apply(events.next().unwrap());
      }
      assert_eq!(
        events.consumed(),
        SINGLE.len(),
        "{feed:?}: the close-delimiter line is consumed"
      );
    }
    assert!(
      !fold.end,
      "{feed:?}: the End came before the cursor was dropped"
    );
    {
      let mut events = reader.feed(&[]);
      fold.apply(events.next().unwrap());
      assert!(
        events.next().is_none(),
        "{feed:?}: an empty feed yielded more than the End"
      );
    }
    check(
      &fold,
      SINGLE_PARTS,
      Ending::End,
      format_args!("{feed:?}, after an empty feed"),
    );
    {
      let mut events = reader.feed(b"x");
      fold.apply(events.next().unwrap());
      assert!(
        events.next().is_none(),
        "{feed:?}: an event after TotalTooLarge"
      );
    }
    check(
      &fold,
      SINGLE_PARTS,
      Ending::EndThenTooLarge,
      format_args!("{feed:?}, after a byte past the limit"),
    );
    nothing_follows(&mut reader);
  }
}

// A feed after `finish()` is a caller error that reads none of its input, so
// it is not held to the limit: however far past the limit its input runs, it
// consumes nothing and yields no error, and it yields the `End` that a
// dropped cursor left owed.
#[test]
fn a_feed_after_finish_is_not_held_to_the_limit() {
  let limits = ROOMY.with_max_total_bytes(widen(SINGLE.len()));
  for feed in FEEDS {
    let mut reader = Reader::new(feed, b"B", Flavour::Form, limits);
    let mut fold = Fold::new();
    {
      let mut events = reader.feed(SINGLE);
      while fold.closed == 0 {
        fold.apply(events.next().unwrap());
      }
    }
    // Dropped unpulled, so the `End` stays owed.
    drop(reader.finish());
    for input in [SINGLE, &b"x"[..], &[][..]] {
      let consumed = drain(&mut reader.feed(input), &mut fold);
      assert_eq!(consumed, 0, "{feed:?}: a feed after finish() consumed");
    }
    check(
      &fold,
      SINGLE_PARTS,
      Ending::End,
      format_args!("{feed:?}, fed after finish()"),
    );
  }
}

// Parts come out in the order they arrive, and the two parts named `a` come
// out as two parts, each with its own content, never joined.
#[test]
fn parts_keep_arrival_order_and_same_name_parts() {
  let parts: &[Want] = &[(b"a", b"first"), (b"b", b"second"), (b"a", b"third")];
  for feed in FEEDS {
    for cuts in [&[][..], &[ORDER.len() / 2][..]] {
      let fold = fold_of(feed, ROOMY, ORDER, cuts);
      check(
        &fold,
        parts,
        Ending::End,
        format_args!("{feed:?}, cut at {cuts:?}"),
      );
    }
  }
}

// A form with no part, only its close-delimiter line, yields `End` and no
// part, in both feeds, whether the body ends at that line's CRLF, at the line
// itself, or behind a preamble and before an epilogue. It does under a part
// limit of 0 too, which refuses the first part of a form that has one.
#[test]
fn an_empty_form_is_end_with_no_part() {
  let bodies = [
    &b"--B--\r\n"[..],
    &b"--B--"[..],
    &b"preamble\r\n--B--\r\nepilogue"[..],
  ];
  for body in bodies {
    for limits in [ROOMY, ROOMY.with_max_parts(0)] {
      for feed in FEEDS {
        let fold = fold_of(feed, limits, body, &[]);
        check(
          &fold,
          &[],
          Ending::End,
          format_args!("{feed:?}, {limits:?}: {}", body.escape_ascii()),
        );
      }
    }
  }
  for feed in FEEDS {
    let fold = fold_of(feed, ROOMY.with_max_parts(0), SINGLE, &[]);
    check(
      &fold,
      &[],
      Ending::Fail(0, FormDataError::TooManyParts),
      format_args!("{feed:?}, one part"),
    );
  }
}

// A head's octets read alike in both feeds, however the form is cut: a
// Shift_JIS filename whose trail byte is 0x5C, the backslash, keeps that byte
// in both of its views, and an 8-bit octet in a skipped field's value refuses
// nothing, with the form cut into one, two or three pieces at every point.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn head_octets_read_alike_in_both_feeds_under_every_split() {
  let reference = octets_reference();
  for_each_split(OCTETS.len(), |cuts| octets_alike(&reference, cuts));
}

/// The fold of `OCTETS`, offered whole to a contiguous reader, and checked.
fn octets_reference() -> Fold {
  let fold = fold_of(Feed::Contiguous, ROOMY, OCTETS, &[]);
  check(
    &fold,
    &[(b"f", b"data")],
    Ending::End,
    format_args!("offered whole"),
  );
  let filename: &[u8] = b"\x95\x5C.txt";
  assert_eq!(fold.filename(0), Some((filename, filename)));
  assert_eq!(fold.media(0), (MediaState::Absent, &b""[..]));
  fold
}

/// Asserts that `OCTETS`, cut before each of `cuts`, folds as `reference`
/// does, in both feeds.
fn octets_alike(reference: &Fold, cuts: &[usize]) {
  for feed in FEEDS {
    fold_of(feed, ROOMY, OCTETS, cuts)
      .assert_same(reference, format_args!("{feed:?}, cut at {cuts:?}"));
  }
}

/// What the nesting recipe keeps while the outer reader reads a form: the inner
/// reader, from the start of a nested part to its end, and what it read.
struct Recipe {
  /// The inner reader.
  inner: Option<FormData<[u8; ROOM]>>,
  /// The inner form, folded.
  fold: Fold,
  /// How many of the outer reader's `Data` borrowed none of their input, but
  /// the outer framer's own copy of its delimiter.
  carried: usize,
  /// Whether the inner `End` came from the inner `finish()`.
  ended_by_finish: bool,
}

impl Recipe {
  fn new() -> Self {
    Self {
      inner: None,
      fold: Fold::new(),
      carried: 0,
      ended_by_finish: false,
    }
  }

  /// Follows the recipe for one event of the outer reader, yielded by a
  /// cursor over `input`.
  fn on(&mut self, event: Result<Event<'_>, FormDataError>, input: &[u8]) {
    match event {
      Ok(Event::Part(part)) => {
        if let PartContentType::Parsed(media) = part.content_type()
          && media.ty().eq_ignore_ascii_case("multipart")
          && media.subtype().eq_ignore_ascii_case("mixed")
        {
          let mut out = [0u8; MAX_BOUNDARY];
          let boundary = read_boundary(&media, &mut out).unwrap();
          let inner =
            FormData::from_boundary_with_scratch(boundary, Flavour::Nested, [0u8; ROOM], ROOMY)
              .unwrap();
          self.inner = Some(inner);
        }
      }
      Ok(Event::Data(data)) => {
        if !input.as_ptr_range().contains(&data.as_ptr()) {
          self.carried += 1;
        }
        if let Some(inner) = &mut self.inner {
          let consumed = drain(&mut inner.feed(data), &mut self.fold);
          assert_eq!(
            consumed,
            data.len(),
            "the inner reader consumes each piece whole"
          );
        }
      }
      Ok(Event::PartEnd) => {
        if let Some(mut inner) = self.inner.take() {
          assert!(!self.fold.end, "an inner End before the inner finish()");
          drain(&mut inner.finish(), &mut self.fold);
          self.ended_by_finish = self.fold.end;
        }
      }
      Ok(Event::End) | Err(_) => {}
    }
  }
}

/// Reads `HTML_FORM` through `outer`, cut before each of `cuts`, following
/// the nesting recipe, and answers the outer form's fold and the recipe.
fn read_nested(outer: &mut Reader, cuts: &[usize]) -> (Fold, Recipe) {
  let mut fold = Fold::new();
  let mut recipe = Recipe::new();
  drive(outer, HTML_FORM, cuts, |event, input| {
    fold.apply(event);
    recipe.on(event, input);
  });
  (fold, recipe)
}

/// Checks what the nesting recipe read out of `HTML_FORM`.
fn check_html(outer: &Fold, recipe: &Recipe, how: fmt::Arguments<'_>) {
  let start = find(HTML_FORM, b"--BbC04y\r\n");
  let nested = &HTML_FORM[start..find(HTML_FORM, b"\r\n--AaB03x--")];
  check(
    outer,
    &[(b"submit-name", b"Larry"), (b"files", nested)],
    Ending::End,
    how,
  );
  assert_eq!(
    outer.media(1),
    (MediaState::Parsed, &b"multipart/mixed"[..]),
    "{how}: the nested part's media type"
  );
  let inner = &recipe.fold;
  assert_eq!(inner.count, 2, "{how}: the inner parts");
  assert_eq!(inner.name(0), None, "{how}: the first file's name");
  assert_eq!(
    inner.filename(0),
    Some((&b"file1.txt"[..], &b"file1.txt"[..])),
    "{how}: the first file's filename"
  );
  assert_eq!(
    inner.media(0),
    (MediaState::Parsed, &b"text/plain"[..]),
    "{how}: the first file's media type"
  );
  assert_eq!(inner.encoding(0), None, "{how}: the first file's encoding");
  assert_eq!(
    inner.content(0),
    b"... contents of file1.txt ...",
    "{how}: the first file's content"
  );
  assert_eq!(inner.name(1), None, "{how}: the second file's name");
  assert_eq!(
    inner.filename(1),
    Some((&b"file2.gif"[..], &b"file2.gif"[..])),
    "{how}: the second file's filename"
  );
  assert_eq!(
    inner.media(1),
    (MediaState::Parsed, &b"image/gif"[..]),
    "{how}: the second file's media type"
  );
  assert_eq!(
    inner.encoding(1),
    Some(&b"binary"[..]),
    "{how}: the second file's encoding"
  );
  assert_eq!(
    inner.content(1),
    b"...contents of file2.gif...",
    "{how}: the second file's content"
  );
  assert_eq!(inner.closed, 2, "{how}: the inner PartEnds");
  assert!(inner.end, "{how}: no inner End");
  assert_eq!(inner.error, None, "{how}: the inner error");
  assert!(
    recipe.ended_by_finish,
    "{how}: the inner End came before the inner finish()"
  );
}

// The nesting recipe over HTML 4.01's example of two files nested in one
// `multipart/mixed` part, in both feeds: `read_boundary` on the outer part's
// media type, an inner reader built by `from_boundary_with_scratch` with
// `Flavour::Nested`, each outer `Data` fed to it, and its `finish()` called
// at the outer `PartEnd`. The inner parts carry a `file` disposition and no
// name, and the inner `End` comes from the inner `finish()`.
#[test]
fn html_4_01s_two_files_are_read_by_the_nesting_recipe() {
  for feed in FEEDS {
    let outer = &mut Reader::from_content_type(feed, HTML_TYPE, ROOMY);
    let (fold, recipe) = read_nested(outer, &[]);
    check_html(&fold, &recipe, format_args!("{feed:?}"));
  }
}

// The outer reader takes the discontiguous feed, which keeps the bytes at the
// end of an input that may begin its delimiter, and hands them out of its own
// copy of the delimiter once the next input shows they are content. Cut
// there, inside the `CRLF "--"` of the inner delimiter and of the inner
// close-delimiter line at each of its four lengths, and inside the `--` that
// opens the inner body, the outer reader yields the same form, the inner
// reader frames its pieces as it frames the unsplit body, and the inner `End`
// still comes from the inner `finish()`.
#[test]
fn a_nested_body_split_at_the_outer_carry() {
  let outer = &mut Reader::from_content_type(Feed::Contiguous, HTML_TYPE, ROOMY);
  let (reference, unsplit) = read_nested(outer, &[]);
  check_html(&reference, &unsplit, format_args!("unsplit"));
  let first = find(
    HTML_FORM,
    b"--BbC04y\r\nContent-Disposition: file; filename=\"file1.txt\"",
  );
  let second = find(
    HTML_FORM,
    b"\r\n--BbC04y\r\nContent-Disposition: file; filename=\"file2.gif\"",
  );
  let close = find(HTML_FORM, b"\r\n--BbC04y--");
  let cuts = [
    first + 1,
    first + 2,
    second + 1,
    second + 2,
    second + 3,
    second + 4,
    close + 1,
    close + 2,
    close + 3,
    close + 4,
  ];
  for cut in cuts {
    let outer = &mut Reader::from_content_type(Feed::Discontiguous, HTML_TYPE, ROOMY);
    let (fold, recipe) = read_nested(outer, &[cut]);
    fold.assert_same(&reference, format_args!("cut at {cut}: the outer form"));
    recipe
      .fold
      .assert_same(&unsplit.fold, format_args!("cut at {cut}: the inner form"));
    assert!(
      recipe.ended_by_finish,
      "cut at {cut}: the inner End came before the inner finish()"
    );
    assert!(
      recipe.carried > 0,
      "cut at {cut}: no outer Data came out of the carry"
    );
  }
}

// What the corpus-sized tests above run, on a sample small enough for miri: a
// one-part form offered a byte at a time; three limits on the long form; the
// callers that stop after each event over the short form offered whole, with
// each of the first two cursors leaked in turn; one limit inside a head and
// one inside a prefix of the delimiter; and the octet form cut inside its
// filename and inside its 8-bit octet.
#[test]
fn a_sample_of_the_corpus_sized_tests() {
  counted_once(SINGLE, SINGLE_PARTS);
  for limit in [0, LONG.len() / 2, LONG.len() - 1] {
    within_the_limit(LONG, TWO_PARTS, limit);
  }
  let short = Ending::Fail(1, FormDataError::TotalTooLarge);
  total_survives(SHORT, short, &[SHORT.len()], 2);
  across_the_edge(SINGLE, find(SINGLE, b"Content-Disposition") + 1, &[]);
  across_the_edge(SINGLE, find(SINGLE, b"abc\r\n-") + 6, SINGLE_PARTS);
  let reference = octets_reference();
  let filename = find(OCTETS, b"\x95\x5C");
  let octet = find(OCTETS, b"\xE9");
  octets_alike(&reference, &[filename + 1, octet]);
  octets_alike(&reference, &[filename, octet + 1]);
}

/// `Debug` shows the reader's limits, counts and state, and never a byte the
/// peer sent: not a part head's, not a content byte's, not the boundary's. Each
/// test renders into a fixed buffer, so it runs on every tier.
mod debug {
  use super::*;
  use core::fmt;

  /// A filename in a part head, which is in the scratch afterwards.
  const FILENAME: &str = "q4-layoffs.xlsx";

  /// A form value, which is in the input.
  const PASSWORD: &str = "hunter2-s3cret";

  /// The boundary, which the framer stores.
  const BOUNDARY: &str = "bnd-s3cret";

  /// A part whose head names `FILENAME`, then the delimiter line that ends it.
  /// The reader is left reading the head of a second part.
  const FIRST: &[u8] = b"--bnd-s3cret\r\n\
Content-Disposition: form-data; name=\"f\"; filename=\"q4-layoffs.xlsx\"\r\n\
\r\n\
data\r\n\
--bnd-s3cret\r\n";

  /// The second part, shorter in the head than the first, so that the first
  /// head's bytes outlive it in the scratch, and holding `PASSWORD`.
  const SECOND: &[u8] = b"Content-Disposition: form-data; name=\"p\"\r\n\
\r\n\
hunter2-s3cret\r\n\
--bnd-s3cret--\r\n";

  /// A fixed-capacity `fmt::Write`. A write that does not fit is an error and
  /// never a cut, so no test reads a prefix of the text as all of it.
  struct Sink<const N: usize> {
    bytes: [u8; N],
    len: usize,
  }

  impl<const N: usize> Sink<N> {
    fn text(&self) -> &str {
      core::str::from_utf8(&self.bytes[..self.len]).unwrap()
    }
  }

  impl<const N: usize> fmt::Write for Sink<N> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
      let end = self.len + text.len();
      let room = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
      room.copy_from_slice(text.as_bytes());
      self.len = end;
      Ok(())
    }
  }

  /// `args`, written into a sink of `N` bytes.
  fn render<const N: usize>(args: fmt::Arguments<'_>) -> Sink<N> {
    let mut sink = Sink {
      bytes: [0; N],
      len: 0,
    };
    fmt::write(&mut sink, args).expect("the text is longer than the sink");
    sink
  }

  /// Whether `debug` holds `marker` as text, or as the decimal list that a
  /// derived `Debug` of its bytes prints. That list is its first three bytes,
  /// `113, 52, 45` for `q4-layoffs.xlsx`, read off the formatter.
  fn holds(debug: &str, marker: &str) -> bool {
    let first_three = &marker.as_bytes()[..3];
    let listed = render::<32>(format_args!("{first_three:?}"));
    let decimal = listed.text().trim_start_matches('[').trim_end_matches(']');
    assert_eq!(decimal.matches(", ").count(), 2, "{decimal}");
    debug.contains(marker) || debug.contains(decimal)
  }

  // `Debug` is what a driver's trace line prints. The reader owns the
  // scratch, which keeps every part head copied into it, and the first part's
  // head outlives it behind the second's; the framer inside stores the peer's
  // boundary. Neither is printed, as text or as the decimal list a derived
  // `Debug` would print, whether the body is half read or ended, and `S` needs
  // no `Debug` of its own.
  #[test]
  fn a_reader_prints_no_scratch_byte_and_no_delimiter_byte() {
    /// A scratch that is no `Debug`.
    struct Opaque([u8; ROOM]);
    impl AsMut<[u8]> for Opaque {
      fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
      }
    }

    let mut form = FormData::from_boundary_with_scratch(
      BOUNDARY.as_bytes(),
      Flavour::Form,
      Opaque([0; ROOM]),
      ROOMY,
    )
    .unwrap();
    let mut fold = Fold::new();
    drain(&mut form.feed(FIRST), &mut fold);
    drain(&mut form.feed(&SECOND[..10]), &mut fold);
    let mid = render::<2048>(format_args!("{form:?}"));
    drain(&mut form.feed(&SECOND[10..]), &mut fold);
    drain(&mut form.finish(), &mut fold);
    let done = render::<2048>(format_args!("{form:?}"));
    assert!(fold.end);
    assert_eq!(fold.error, None);

    // The marker is where the test says it is: in the scratch, behind the
    // second head, so a derived `Debug` would have printed it.
    let scratch = form.into_scratch().0;
    let raw = render::<2048>(format_args!("{:?}", &scratch[..]));
    assert!(holds(raw.text(), FILENAME), "{}", raw.text());

    for debug in [mid.text(), done.text()] {
      assert!(!holds(debug, FILENAME), "{debug}");
      assert!(!holds(debug, BOUNDARY), "{debug}");
      assert!(
        debug.starts_with(
          "FormData { framer: Framer { core: Core { delimiter_len: 14, max_head: 128, state: "
        ),
        "{debug}"
      );
      assert!(debug.contains(", .. }, limits: Limits { "), "{debug}");
      assert!(debug.contains(", flavour: Form, parts: "), "{debug}");
      assert!(debug.contains(", failed: false, finished: "), "{debug}");
    }
    assert!(
      mid.text().ends_with("finished: false, .. }"),
      "{}",
      mid.text()
    );
    assert!(
      done.text().ends_with("finished: true, .. }"),
      "{}",
      done.text()
    );
  }

  // A cursor holds the input, which is a form's content, through the framer's
  // cursor. It prints how long the input is, and never what is in it or in the
  // scratch: the password, the filename, as text or as decimals.
  #[test]
  fn a_cursor_prints_no_input_byte_and_no_scratch_byte() {
    let mut form =
      FormData::from_boundary_with_scratch(BOUNDARY.as_bytes(), Flavour::Form, [0u8; ROOM], ROOMY)
        .unwrap();
    let mut fold = Fold::new();
    drain(&mut form.feed(FIRST), &mut fold);
    let mut events = form.feed(SECOND);
    let before = render::<2048>(format_args!("{events:?}"));
    assert!(matches!(events.next(), Some(Ok(Event::Part(_)))));
    let after = render::<2048>(format_args!("{events:?}"));
    let want = render::<128>(format_args!(
      "source: Input, input_len: {}, scratch_len: {ROOM}, pos: ",
      SECOND.len()
    ));
    // The cursor settles the reader's count when it is dropped.
    drop(events);

    let scratch = form.into_scratch();
    let raw_scratch = render::<2048>(format_args!("{:?}", &scratch[..]));
    let raw_input = render::<2048>(format_args!("{SECOND:?}"));
    assert!(
      holds(raw_scratch.text(), FILENAME),
      "{}",
      raw_scratch.text()
    );
    assert!(holds(raw_input.text(), PASSWORD), "{}", raw_input.text());

    for debug in [before.text(), after.text()] {
      assert!(!holds(debug, PASSWORD), "{debug}");
      assert!(!holds(debug, FILENAME), "{debug}");
      assert!(!holds(debug, BOUNDARY), "{debug}");
      assert!(
        debug.starts_with("Events { inner: Some(Events { core: Core { "),
        "{debug}"
      );
      assert!(debug.contains(want.text()), "{debug}");
      assert!(debug.contains("), total: "), "{debug}");
      assert!(debug.contains(", cut: false, "), "{debug}");
      assert!(
        debug.ends_with(", flavour: Form, refuse_extended_filename: false, .. }"),
        "{debug}"
      );
    }
    assert!(
      before
        .text()
        .contains("pos: 0, mark: 0, consumed: 0, .. }), "),
      "{}",
      before.text()
    );
  }

  // The contiguous feed keeps no scratch, so its cursor's input is the only
  // place the peer's bytes are. A head in it is printed no more than a value
  // is.
  #[test]
  fn a_contiguous_cursor_prints_no_input_byte() {
    let mut form = FormData::from_boundary(BOUNDARY.as_bytes(), Flavour::Form, ROOMY).unwrap();
    let events = form.feed(FIRST);
    let debug = render::<2048>(format_args!("{events:?}"));
    let raw_input = render::<2048>(format_args!("{FIRST:?}"));
    let want = render::<128>(format_args!(
      "source: Input, input_len: {}, scratch_len: 0, pos: 0, mark: 0, consumed: 0, .. }}), ",
      FIRST.len()
    ));

    assert!(holds(raw_input.text(), FILENAME), "{}", raw_input.text());
    let debug = debug.text();
    assert!(!holds(debug, FILENAME), "{debug}");
    assert!(!holds(debug, BOUNDARY), "{debug}");
    assert!(debug.contains(want.text()), "{debug}");
  }

  // The events a reader yields are the peer's bytes: a part's name and
  // filename and type, and its content, which can be a password. `Debug` of an
  // event prints which event it is, a part through its own `Debug`, which
  // prints flags, and a content run's length, and never a byte of any of them:
  // not as text and not as the decimal list a derived `Debug` of its bytes
  // prints, compact or pretty. Each marker is in the body, and the check sees
  // a marker there.
  #[test]
  fn an_event_prints_flags_and_lengths_and_no_name_filename_or_content_byte() {
    use crate::debug_probe::{Rendered, assert_withholds_all};

    /// A part whose head holds three markers, and whose content holds one.
    const BODY: &[u8] = b"--bnd-s3cret\r\n\
Content-Disposition: form-data; name=\"NAME-MARKER\"; filename=\"FILE-MARKER\"\r\n\
Content-Type: text/x-TYPE-MARKER\r\n\
\r\n\
CONTENT-MARKER\r\n\
--bnd-s3cret--\r\n";
    const MARKERS: [&str; 4] = [
      "NAME-MARKER",
      "FILE-MARKER",
      "TYPE-MARKER",
      "CONTENT-MARKER",
    ];

    let mut form = FormData::from_boundary(BOUNDARY.as_bytes(), Flavour::Form, ROOMY).unwrap();
    let mut events = form.feed(BODY);
    let mut seen = [false; 4];
    loop {
      match events.next() {
        Some(Ok(event)) => {
          assert_withholds_all(&event, BODY, &MARKERS);
          match event {
            Event::Part(part) => {
              seen[0] = true;
              assert_eq!(
                part.name().map(|name| name.raw()),
                Some(&b"NAME-MARKER"[..])
              );
              assert_eq!(
                Rendered::debug(&event).as_str(),
                "Part(Part { has_name: true, has_filename: true, content_type: Parsed, has_transfer_encoding: false, .. })"
              );
            }
            Event::Data(data) => {
              seen[1] = true;
              assert!(!data.is_empty());
              assert_eq!(
                Rendered::debug(&event).as_str(),
                Rendered::new(format_args!("Data {{ len: {}, .. }}", data.len())).as_str()
              );
            }
            Event::PartEnd => {
              seen[2] = true;
              assert_eq!(Rendered::debug(&event).as_str(), "PartEnd");
            }
            Event::End => {
              seen[3] = true;
              assert_eq!(Rendered::debug(&event).as_str(), "End");
            }
          }
        }
        Some(Err(error)) => panic!("{error:?}"),
        None => break,
      }
    }
    assert_eq!(seen, [true; 4]);
  }
}

// `Limits::with_refuse_extended_filename(true)` through the reader: each
// starred member of the `filename` group, alone and in either order beside a
// `filename`, ends the form in a terminal `ExtendedFilename`, on both feeds and
// in both flavours, and no `Part` is yielded for it. The discontiguous feed
// gets the body cut inside the head, so the refusal comes from the scratch.
#[test]
fn refuse_extended_filename_refuses_starred_filenames_on_both_feeds() {
  const END: &[u8] = b"\r\n\r\nx\r\n--B--\r\n";
  let strict = Limits::new()
    .with_max_part_head_bytes(256)
    .with_refuse_extended_filename(true);
  let starred: &[&[u8]] = &[
    b"filename*=utf-8''a.txt",
    b"filename*0=a.txt",
    b"filename*0*=utf-8''a.txt",
  ];
  for &member in starred {
    let mut alone = [0u8; 256];
    let mut behind = [0u8; 256];
    let mut before = [0u8; 256];
    let bodies = [
      join(
        &mut alone,
        &[
          b"--B\r\nContent-Disposition: form-data; name=f; ",
          member,
          END,
        ],
      ),
      join(
        &mut behind,
        &[
          b"--B\r\nContent-Disposition: form-data; name=f; filename=a.txt; ",
          member,
          END,
        ],
      ),
      join(
        &mut before,
        &[
          b"--B\r\nContent-Disposition: form-data; name=f; ",
          member,
          b"; filename=a.txt",
          END,
        ],
      ),
    ];
    for body in bodies {
      for flavour in [Flavour::Form, Flavour::Nested] {
        let mut contiguous = FormData::from_boundary(b"B", flavour, strict).unwrap();
        {
          let mut events = contiguous.feed(body);
          assert_eq!(
            events.next().map(|r| r.err()),
            Some(Some(FormDataError::ExtendedFilename)),
            "{} under {flavour:?}",
            body.escape_ascii()
          );
          assert!(events.next().is_none());
        }
        assert!(contiguous.finish().next().is_none());

        let mut discontiguous =
          FormData::from_boundary_with_scratch(b"B", flavour, [0u8; 256], strict).unwrap();
        let (front, back) = body.split_at(body.len() / 2);
        let mut refusals = 0;
        let mut parts = 0;
        for input in [front, back] {
          let mut events = discontiguous.feed(input);
          while let Some(event) = events.next() {
            match event {
              Err(FormDataError::ExtendedFilename) => refusals += 1,
              Ok(Event::Part(_)) => parts += 1,
              other => panic!("{} under {flavour:?}: {other:?}", body.escape_ascii()),
            }
          }
        }
        assert_eq!((refusals, parts), (1, 0), "{}", body.escape_ascii());
        assert!(discontiguous.finish().next().is_none());
      }
    }
  }
}

// The default reads .NET's pair and a lone `filename*` as before, both
// `Content-Type` constructors carry the option, and with it on a lone
// `filename` part still reads before a starred part ends the form.
#[test]
fn refuse_extended_filename_leaves_the_default_and_a_lone_filename_alone() {
  let pair_body: &[u8] = b"--B\r\nContent-Disposition: form-data; name=\"file\"; \
    filename=\"a+b.txt\"; filename*=utf-8''a+b.txt\r\n\r\npayload\r\n--B--\r\n";
  let mixed_singles_body: &[u8] = b"--B\r\nContent-Disposition: form-data; name=\"a\"; \
    filename=\"only.txt\"\r\n\r\n1\r\n\
    --B\r\nContent-Disposition: form-data; name=\"b\"; \
    filename*=utf-8''star.txt\r\n\r\n2\r\n\
    --B\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n3\r\n--B--\r\n";

  // Default limits admit the .NET pair and skip the lone `filename*`.
  let default_limits = Limits::new().with_max_part_head_bytes(256);
  let mut form = FormData::from_content_type(b"multipart/form-data; boundary=B", default_limits)
    .expect("default reader builds");
  let mut events = form.feed(pair_body);
  match events.next() {
    Some(Ok(Event::Part(part))) => {
      assert_eq!(part.name().map(|v| v.raw()), Some(b"file".as_slice()));
      assert_eq!(
        part.filename().map(|v| v.raw()),
        Some(b"a+b.txt".as_slice())
      );
    }
    other => panic!("default reader must admit .NET pair, got {other:?}"),
  }
  assert!(matches!(events.next(), Some(Ok(Event::Data(b"payload")))));
  assert!(matches!(events.next(), Some(Ok(Event::PartEnd))));
  assert!(matches!(events.next(), Some(Ok(Event::End))));
  assert!(events.next().is_none());
  drop(events);
  assert!(form.finish().next().is_none());

  let mut form = FormData::from_content_type(b"multipart/form-data; boundary=B", default_limits)
    .expect("default reader builds");
  let mut events = form.feed(mixed_singles_body);
  let mut filenames = [None, None, None];
  let mut index = 0;
  while let Some(event) = events.next() {
    match event {
      Ok(Event::Part(part)) => {
        filenames[index] = Some(part.filename().map(|v| v.raw() == b"only.txt"));
        index += 1;
      }
      Ok(_) => {}
      Err(error) => panic!("{error:?}"),
    }
  }
  assert_eq!(filenames, [Some(Some(true)), Some(None), Some(None)]);

  // Both `Content-Type` constructors carry the option.
  let strict = default_limits.with_refuse_extended_filename(true);
  let mut from_ct =
    FormData::from_content_type(b"multipart/form-data; boundary=B", strict).unwrap();
  assert_eq!(
    from_ct.feed(pair_body).next().map(|r| r.err()),
    Some(Some(FormDataError::ExtendedFilename))
  );
  let mut from_ct_scratch = FormData::from_content_type_with_scratch(
    b"multipart/form-data; boundary=B",
    [0u8; 256],
    strict,
  )
  .unwrap();
  assert_eq!(
    from_ct_scratch.feed(pair_body).next().map(|r| r.err()),
    Some(Some(FormDataError::ExtendedFilename))
  );

  // With the option on, the lone `filename` part reads, and the lone
  // `filename*` part behind it ends the form.
  let mut ok_form =
    FormData::from_content_type(b"multipart/form-data; boundary=B", strict).unwrap();
  let mut events = ok_form.feed(mixed_singles_body);
  match events.next() {
    Some(Ok(Event::Part(part))) => {
      assert_eq!(part.name().map(|v| v.raw()), Some(b"a".as_slice()));
      assert_eq!(
        part.filename().map(|v| v.raw()),
        Some(b"only.txt".as_slice())
      );
    }
    other => panic!("part 1 failed: {other:?}"),
  }
  assert!(matches!(events.next(), Some(Ok(Event::Data(b"1")))));
  assert!(matches!(events.next(), Some(Ok(Event::PartEnd))));
  assert_eq!(
    events.next().map(|r| r.err()),
    Some(Some(FormDataError::ExtendedFilename))
  );
  assert!(events.next().is_none());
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
