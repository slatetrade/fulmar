// The contiguous feed's tests.
//
// Tier policy: every test here runs on every tier, the bare `no_std` one
// included. No test allocates: bodies, the inputs a caller keeps, and the folds
// are all built in fixed buffers. The corpus-sized tests carry
// `#[cfg_attr(miri, ignore = "corpus-sized")]`, and the sample tests at the end
// of this file run a small slice of the same corpus under miri.

use super::*;
use core::fmt;

const SEP: &[u8] = b"SEP";

/// A head bound no body here comes near.
const ROOMY: usize = 1 << 12;

/// A fixed-capacity byte buffer.
#[derive(Clone)]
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
  /// the bytes the framer consumed.
  fn consume(&mut self, n: usize) {
    self.bytes.copy_within(n..self.len, 0);
    self.len -= n;
  }
}

/// Where one folded part's head and content sit, as `(start, end)` ranges.
#[derive(Clone, Copy)]
struct Span {
  head: (usize, usize),
  content: (usize, usize),
}

impl Span {
  const EMPTY: Self = Self {
    head: (0, 0),
    content: (0, 0),
  };
}

const MAX_PARTS: usize = 8;

/// What a body folds to. Adjacent `Data` are joined, an empty `Data` fails
/// the test, and so does any event out of order.
#[derive(Clone)]
struct Fold {
  arena: Buf<4096>,
  parts: [Span; MAX_PARTS],
  /// How many `PartStart`s.
  count: usize,
  /// How many `PartEnd`s.
  closed: usize,
  end: bool,
  error: Option<MultipartError>,
}

impl Fold {
  fn new() -> Self {
    Self {
      arena: Buf::new(),
      parts: [Span::EMPTY; MAX_PARTS],
      count: 0,
      closed: 0,
      end: false,
      error: None,
    }
  }

  fn apply(&mut self, event: Result<Event<'_>, MultipartError>) {
    assert!(
      !self.end && self.error.is_none(),
      "an event after the last one: {event:?}"
    );
    match event {
      Ok(Event::PartStart(head)) => {
        assert_eq!(self.count, self.closed, "a PartStart inside a part");
        let start = self.arena.len;
        self.arena.push(head.bytes);
        let end = self.arena.len;
        self.parts[self.count] = Span {
          head: (start, end),
          content: (end, end),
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

  fn head(&self, index: usize) -> &[u8] {
    let (start, end) = self.parts[index].head;
    &self.arena.bytes[start..end]
  }

  fn content(&self, index: usize) -> &[u8] {
    let (start, end) = self.parts[index].content;
    &self.arena.bytes[start..end]
  }
}

/// How a body must end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
  /// `End`, every part closed.
  End,
  /// This error, after this many `PartEnd`s.
  Fail(usize, MultipartError),
}

/// One part a body must fold to: its head, then its content.
type Part = (&'static [u8], &'static [u8]);

/// Checks `fold` against the parts and the ending a body must fold to.
fn check(fold: &Fold, parts: &[Part], ending: Ending, how: fmt::Arguments<'_>) {
  assert_eq!(fold.count, parts.len(), "{how}: how many parts");
  for (index, &(head, content)) in parts.iter().enumerate() {
    assert_eq!(fold.head(index), head, "{how}: part {index}'s head");
    assert_eq!(
      fold.content(index),
      content,
      "{how}: part {index}'s content"
    );
  }
  match ending {
    Ending::End => {
      assert!(fold.end, "{how}: no End");
      assert_eq!(fold.error, None, "{how}");
    }
    Ending::Fail(closed, error) => {
      assert!(!fold.end, "{how}: an End");
      assert_eq!(fold.closed, closed, "{how}: the PartEnds before the error");
      assert_eq!(fold.error, Some(error), "{how}");
    }
  }
}

/// Pulls every event of `events` into `fold`, and answers how much it
/// consumed.
fn drain(events: &mut Events<'_>, fold: &mut Fold) -> usize {
  while let Some(event) = events.next() {
    fold.apply(event);
  }
  events.consumed()
}

/// The contiguous fold of `body` fed whole, then `finish()`.
fn fold_whole(boundary: &[u8], max_head: usize, body: &[u8]) -> Fold {
  let mut framer = Framer::new(boundary, max_head).unwrap();
  let mut fold = Fold::new();
  drain(&mut framer.feed(body), &mut fold);
  drain(&mut framer.finish(), &mut fold);
  fold
}

/// The contiguous fold of `body` arriving in two inputs, cut at `cut`. The
/// caller keeps what the first leaves unconsumed and offers it again with the
/// second appended.
fn fold_cut(boundary: &[u8], max_head: usize, body: &[u8], cut: usize) -> Fold {
  let mut framer = Framer::new(boundary, max_head).unwrap();
  let mut fold = Fold::new();
  let mut held = Buf::<4096>::new();
  for piece in [&body[..cut], &body[cut..]] {
    held.push(piece);
    let consumed = drain(&mut framer.feed(held.as_slice()), &mut fold);
    held.consume(consumed);
  }
  drain(&mut framer.finish(), &mut fold);
  fold
}

/// The contiguous fold of `body` arriving `chunk` bytes at a time, the
/// unconsumed bytes of each input offered again at the front of the next.
fn fold_chunks(boundary: &[u8], max_head: usize, body: &[u8], chunk: usize) -> Fold {
  let mut framer = Framer::new(boundary, max_head).unwrap();
  let mut fold = Fold::new();
  let mut held = Buf::<4096>::new();
  for piece in body.chunks(chunk) {
    held.push(piece);
    let consumed = drain(&mut framer.feed(held.as_slice()), &mut fold);
    held.consume(consumed);
  }
  drain(&mut framer.finish(), &mut fold);
  fold
}

/// A caller that pulls one event from each cursor and drops the cursor,
/// then offers what was left unconsumed again, with the next `chunk` bytes of
/// the body appended. Once `End` has been seen, every suffix it offers must
/// be consumed whole, with no event. Before each offer it also feeds an empty
/// input. `finish()` is pulled the same way, one event per cursor.
fn fold_stopping(boundary: &[u8], max_head: usize, body: &[u8], chunk: usize) -> Fold {
  let mut framer = Framer::new(boundary, max_head).unwrap();
  let mut fold = Fold::new();
  let mut held = Buf::<4096>::new();
  let mut pieces = body.chunks(chunk);
  loop {
    // An empty input reads nothing: it yields an owed `End` and nothing else,
    // and consumes nothing.
    {
      let mut empty = framer.feed(&[]);
      if let Some(event) = empty.next() {
        assert_eq!(
          event,
          Ok(Event::End),
          "an empty feed yields only an owed End"
        );
        fold.apply(event);
        assert_eq!(empty.next(), None, "an empty feed yields nothing after End");
      }
      assert_eq!(empty.consumed(), 0, "an empty feed consumes nothing");
    }
    let ended = fold.end;
    let (yielded, consumed) = {
      let mut events = framer.feed(held.as_slice());
      let yielded = match events.next() {
        Some(event) => {
          fold.apply(event);
          true
        }
        None => false,
      };
      (yielded, events.consumed())
    };
    if ended {
      assert!(!yielded, "an event after End");
      assert_eq!(consumed, held.len, "a suffix after End is consumed whole");
    }
    held.consume(consumed);
    match pieces.next() {
      Some(piece) => {
        held.push(piece);
      }
      None if yielded => {}
      None => break,
    }
  }
  loop {
    let mut end = framer.finish();
    let Some(event) = end.next() else {
      break;
    };
    fold.apply(event);
    assert_eq!(end.consumed(), 0, "a finish() cursor consumes nothing");
  }
  fold
}

/// A body, and what it must fold to.
struct Row {
  boundary: &'static [u8],
  max_head: usize,
  body: &'static [u8],
  parts: &'static [Part],
  ending: Ending,
}

fn check_row(row: &Row, fold: &Fold, how: fmt::Arguments<'_>) {
  check(
    fold,
    row.parts,
    row.ending,
    format_args!("{how}, {}", row.body.escape_ascii()),
  );
}

/// RFC 2046's own example, `rfc2046.txt:1153-1171`, transcribed with CRLF line
/// ends and its five-space indent removed. Its first two lines are the
/// message's last header line and the blank line after it, which the framer
/// reads as preamble.
const RFC2046_EXAMPLE: &[u8] = b"Content-type: multipart/mixed; boundary=\"simple boundary\"\r\n\
\r\n\
This is the preamble.  It is to be ignored, though it\r\n\
is a handy place for composition agents to include an\r\n\
explanatory note to non-MIME conformant readers.\r\n\
\r\n\
--simple boundary\r\n\
\r\n\
This is implicitly typed plain US-ASCII text.\r\n\
It does NOT end with a linebreak.\r\n\
--simple boundary\r\n\
Content-type: text/plain; charset=us-ascii\r\n\
\r\n\
This is explicitly typed plain US-ASCII text.\r\n\
It DOES end with a linebreak.\r\n\
\r\n\
--simple boundary--\r\n\
\r\n\
This is the epilogue.  It is also to be ignored.\r\n";

/// The literal anchors: bodies whose parts are written out by hand. A fault
/// the whole machine shares looks the same however a body is cut or fed, so
/// only a written answer shows it.
const ROWS: &[Row] = &[
  // RFC 2046's example: boundary `simple boundary`, which holds a space.
  Row {
    boundary: b"simple boundary",
    max_head: ROOMY,
    body: RFC2046_EXAMPLE,
    parts: &[
      (
        b"",
        b"This is implicitly typed plain US-ASCII text.\r\nIt does NOT end with a linebreak.",
      ),
      (
        b"Content-type: text/plain; charset=us-ascii\r\n",
        b"This is explicitly typed plain US-ASCII text.\r\nIt DOES end with a linebreak.\r\n",
      ),
    ],
    ending: Ending::End,
  },
  // The bare-CR and padding rows: the CR restart at match position 1, a CR
  // ending a part's content, and the CR-seen tail of a preamble candidate.
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"x\r\r\n--B\r\n\r\ny\r\n--B--\r\n",
    parts: &[(b"", b"y")],
    ending: Ending::End,
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B\r\n\r\nx\r\r\n--B--\r\n",
    parts: &[(b"", b"x\r")],
    ending: Ending::End,
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B \r\r\n--B\r\n\r\nx\r\n--B--\r\n",
    parts: &[(b"", b"x")],
    ending: Ending::End,
  },
  // A boundary ending in `-`, whose last byte competes with the
  // close-delimiter's hyphens.
  Row {
    boundary: b"B-",
    max_head: ROOMY,
    body: b"--B-\r\n\r\nx\r\n--B---\r\n",
    parts: &[(b"", b"x")],
    ending: Ending::End,
  },
  Row {
    boundary: b"B-",
    max_head: ROOMY,
    body: b"--B-\r\n\r\nx\r\n--B--\r\n",
    parts: &[(b"", b"x")],
    ending: Ending::Fail(0, MultipartError::MalformedDelimiter),
  },
  // Held prefixes: content that opens with a proper prefix of the
  // dash-boundary and then breaks it, and a held `CRLF --SE` with data behind
  // the byte that breaks it.
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\n--SEx\r\n--SEP--\r\n",
    parts: &[(b"", b"--SEx")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\nab\r\n--SEx\r\n--SEP--\r\n",
    parts: &[(b"", b"ab\r\n--SEx")],
    ending: Ending::End,
  },
  // The one-dash boundary `-`, dash-boundary `---`: content `--x`.
  Row {
    boundary: b"-",
    max_head: ROOMY,
    body: b"---\r\n\r\n--x\r\n-----\r\n",
    parts: &[(b"", b"--x")],
    ending: Ending::End,
  },
  // Two preamble lines that begin with the dash-boundary and fail their tail,
  // one after a single hyphen and one at the CR behind `--`, where the byte
  // that failed the tail opens the real first line. Then contents that end in
  // each kind of proper prefix of the delimiter, contents that hold the
  // dash-boundary inside a line, behind a bare LF and behind a bare CR, and two
  // contents that open with a proper prefix of the dash-boundary right before
  // the real delimiter.
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP-\r\n--SEP\r\n\r\nx\r\n--SEP--\r\n",
    parts: &[(b"", b"x")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP--\r\r\n--SEP\r\n\r\nx\r\n--SEP--\r\n",
    parts: &[(b"", b"x")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\nx\r\n\r\n--SEP--\r\n",
    parts: &[(b"", b"x\r\n")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\nx\r\n-\r\n--SEP--\r\n",
    parts: &[(b"", b"x\r\n-")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\nx\r\n--\r\n--SEP--\r\n",
    parts: &[(b"", b"x\r\n--")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\nx\r\n--SE\r\n--SEP--\r\n",
    parts: &[(b"", b"x\r\n--SE")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\nab--SEPcd\r\n--SEP--\r\n",
    parts: &[(b"", b"ab--SEPcd")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\nab\n--SEP--\r\n\r\n--SEP--\r\n",
    parts: &[(b"", b"ab\n--SEP--\r\n")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\nab\r--SEP--\r\n\r\n--SEP--\r\n",
    parts: &[(b"", b"ab\r--SEP--\r\n")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n\r\n--SE\r\n--SEP--\r\n",
    parts: &[(b"", b"--SE")],
    ending: Ending::End,
  },
  Row {
    boundary: b"-",
    max_head: ROOMY,
    body: b"---\r\n\r\n--\r\n-----\r\n",
    parts: &[(b"", b"--")],
    ending: Ending::End,
  },
  // Two bodies other readers frame differently: `x--B` opens no line, so it is
  // preamble, and a part with an empty content stands right before the next
  // delimiter line.
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"x--B\r\n\r\nA\r\n--B\r\n\r\nb\r\n--B--\r\n",
    parts: &[(b"", b"b")],
    ending: Ending::End,
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--B\r\n\
            Content-Disposition: form-data; name=\"b\"; filename=\"evil.php\"\r\n\
            \r\nX\r\n--B--\r\n",
    parts: &[
      (b"Content-Disposition: form-data; name=\"a\"\r\n", b""),
      (
        b"Content-Disposition: form-data; name=\"b\"; filename=\"evil.php\"\r\n",
        b"X",
      ),
    ],
    ending: Ending::End,
  },
  // Zero parts: `End` alone, with and without a preamble, from a feed and
  // from `finish()`.
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B--\r\n",
    parts: &[],
    ending: Ending::End,
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B--",
    parts: &[],
    ending: Ending::End,
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"preamble\r\n--B--\r\n",
    parts: &[],
    ending: Ending::End,
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"preamble\r\n--B--",
    parts: &[],
    ending: Ending::End,
  },
  // The close line. It may end the body on its padding, and `finish()`
  // proves it; any other tail inside a part is an error, with no `PartEnd`
  // before it.
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B\r\n\r\na\r\n--B--",
    parts: &[(b"", b"a")],
    ending: Ending::End,
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B\r\n\r\na\r\n--B-- \t",
    parts: &[(b"", b"a")],
    ending: Ending::End,
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B\r\n\r\na\r\n--B--JUNK",
    parts: &[(b"", b"a")],
    ending: Ending::Fail(0, MultipartError::MalformedDelimiter),
  },
  // A CR that the body's end cuts off from its LF: the line never ended.
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B\r\n\r\na\r\n--B--\r",
    parts: &[(b"", b"a")],
    ending: Ending::Fail(0, MultipartError::Unterminated),
  },
  // A CR with no LF behind it, and a byte that is not one.
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B\r\n\r\na\r\n--B--\rX",
    parts: &[(b"", b"a")],
    ending: Ending::Fail(0, MultipartError::MalformedDelimiter),
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B\r\n\r\na\r\n--B JUNK",
    parts: &[(b"", b"a")],
    ending: Ending::Fail(0, MultipartError::MalformedDelimiter),
  },
  Row {
    boundary: b"B",
    max_head: ROOMY,
    body: b"--B\r\n\r\na\r\n--B\r\n\r\nb\r\n--B--JUNK",
    parts: &[(b"", b"a"), (b"", b"b")],
    ending: Ending::Fail(1, MultipartError::MalformedDelimiter),
  },
  // A body that never reaches a delimiter line is `Unterminated`,
  // with no event before it.
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::Unterminated),
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"no delimiter at all\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::Unterminated),
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SE",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::Unterminated),
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"x\r\n--SE",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::Unterminated),
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEPARATOR\r\n--SEP JUNK\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::Unterminated),
  },
  // A head of exactly the bound, and one byte over it.
  Row {
    boundary: SEP,
    max_head: 6,
    body: b"--SEP\r\nX: y\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[(b"X: y\r\n", b"z")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: 5,
    body: b"--SEP\r\nX: y\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::HeadTooLarge),
  },
  // A bound of 0 admits the empty head alone; a head of one line, `CR CRLF`,
  // is over it.
  Row {
    boundary: SEP,
    max_head: 0,
    body: b"--SEP\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[(b"", b"z")],
    ending: Ending::End,
  },
  Row {
    boundary: SEP,
    max_head: 0,
    body: b"--SEP\r\n\r\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::HeadTooLarge),
  },
  // A head line that begins with the dash-boundary, first or later, and lines
  // that begin with proper prefixes of it, which are field lines like any
  // other.
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n--SEP: x\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::BoundaryInHead),
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\nA: b\r\n--SEPX\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::BoundaryInHead),
  },
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\n--SE: x\r\n-\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[(b"--SE: x\r\n-\r\n", b"z")],
    ending: Ending::End,
  },
  // A head over the bound that also holds a dash-boundary
  // line. Byte order decides: the dash line first, then the bound first, and
  // the byte that does both, where the bound is asked first.
  Row {
    boundary: SEP,
    max_head: 8,
    body: b"--SEP\r\n--SEP: x\r\nY: 123456789\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::BoundaryInHead),
  },
  Row {
    boundary: SEP,
    max_head: 8,
    body: b"--SEP\r\nY: 123456789\r\n--SEP: x\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::HeadTooLarge),
  },
  Row {
    boundary: SEP,
    max_head: 4,
    body: b"--SEP\r\n--SEP: x\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::HeadTooLarge),
  },
  Row {
    boundary: SEP,
    max_head: 5,
    body: b"--SEP\r\n--SEP: x\r\n\r\nz\r\n--SEP--\r\n",
    parts: &[],
    ending: Ending::Fail(0, MultipartError::BoundaryInHead),
  },
  // A head surfaced raw, split on CRLF only. A bare LF inside a
  // line, a NUL, an obs-fold continuation, a CR before a line's CRLF, a line
  // that is a bare CR, and a line with no colon.
  Row {
    boundary: SEP,
    max_head: ROOMY,
    body: b"--SEP\r\nA: x\ny\r\nB: \0\r\n continued\r\nX: a\r\r\n\r\r\nno colon\r\n\r\nz\r\n\
            --SEP--\r\n",
    parts: &[(
      b"A: x\ny\r\nB: \0\r\n continued\r\nX: a\r\r\n\r\r\nno colon\r\n",
      b"z",
    )],
    ending: Ending::End,
  },
];

// ── The literal anchors ──────────────────────────────────────────────────────

#[test]
fn every_row_folds_to_its_literal_parts_unsplit() {
  for row in ROWS {
    let fold = fold_whole(row.boundary, row.max_head, row.body);
    check_row(row, &fold, format_args!("unsplit"));
  }
}

// The same rows however a contiguous caller cuts them: at every point once,
// which crosses every byte of every close line, and a byte at a time, which
// holds every prefix of every delimiter and every head across inputs.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_row_folds_alike_however_a_contiguous_caller_cuts_it() {
  for row in ROWS {
    for cut in 0..=row.body.len() {
      let fold = fold_cut(row.boundary, row.max_head, row.body, cut);
      check_row(row, &fold, format_args!("cut at {cut}"));
    }
    for chunk in [1, 2, 3, 5] {
      let fold = fold_chunks(row.boundary, row.max_head, row.body, chunk);
      check_row(row, &fold, format_args!("in {chunk}-byte inputs"));
    }
  }
}

// ── The generated bodies ─────────────────────────────────────────────────────

/// A 70-byte boundary: the longest, with a space and hyphens inside it.
const LONG: &[u8] = b"----=_Part_123_4567890.abc defghij(klm)nopq+rst,uvwxyz/ABC:DEFG=HIJ?'Z";

/// The generator's boundaries: 1 and 70 bytes, and the one-dash boundary.
const BOUNDARIES: [&[u8]; 3] = [b"B", b"-", LONG];

/// The generator's heads: empty, one field line, and two.
const HEADS: [&[u8]; 3] = [
  b"",
  b"Content-Disposition: form-data; name=\"f\"\r\n",
  b"Content-Disposition: form-data; name=\"g\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n",
];

/// How many content shapes [`write_content`] writes.
const SHAPES: usize = 22;

/// How many body layouts [`generate`] writes.
const LAYOUTS: usize = 3;

/// Writes content shape `shape` for `boundary` into `out`, and answers whether
/// the part's delimiter shares the head's blank line, which only an empty
/// content can.
///
/// The alphabet holds CR, LF, `-` and the boundary's bytes. Contents end in a
/// CR, a CRLF, `CRLF -`, and proper prefixes of `CRLF --boundary`, open with
/// proper prefixes of the dash-boundary, and hold the dash-boundary inside a
/// line, behind a bare LF and behind a bare CR. Two are empty, one in each
/// form.
fn write_content(shape: usize, boundary: &[u8], out: &mut Buf<256>) -> bool {
  let mut stored = Buf::<80>::new();
  stored.push(b"\r\n--").push(boundary);
  let delimiter = stored.as_slice();
  let dash = &delimiter[2..];
  let longest = delimiter.len() - 1;
  match shape {
    0 => {}
    1 => return true,
    2 => {
      out.push(b"x");
    }
    3 => {
      out.push(b"a").push(&delimiter[..1]);
    }
    4 => {
      out.push(b"a").push(&delimiter[..2]);
    }
    5 => {
      out.push(b"a").push(&delimiter[..3]);
    }
    6 => {
      out.push(b"a").push(&delimiter[..4]);
    }
    7 => {
      out.push(b"a").push(&delimiter[..delimiter.len() / 2 + 1]);
    }
    8 => {
      out.push(b"a").push(&delimiter[..longest]);
    }
    9 => {
      out.push(&dash[..dash.len() - 1]);
    }
    10 => {
      out.push(&dash[..2]).push(b"x");
    }
    11 => {
      out.push(&dash[..dash.len() - 1]).push(b"x\r\n");
    }
    12 => {
      out.push(b"ab").push(dash).push(b"cd");
    }
    13 => {
      out.push(b"ab\n").push(dash).push(b"--\r\n");
    }
    14 => {
      out.push(b"ab\r").push(dash).push(b"--\r\n");
    }
    15 => {
      out.push(boundary);
    }
    16 => {
      out.push(b"\r\n\r\n");
    }
    17 => {
      out.push(b"-\r\n-");
    }
    18 => {
      out.push(b"\r\r\n");
    }
    19 => {
      out.push(b"\n--").push(boundary).push(b"\r\n");
    }
    20 => {
      out
        .push(&delimiter[..longest])
        .push(b"x")
        .push(&delimiter[..longest]);
    }
    _ => {
      out.push(b"--\r\n--");
    }
  }
  // Only content a body may hold: no delimiter inside it, and no dash-boundary
  // at its start, which is a line start.
  let content = out.as_slice();
  assert!(
    !content
      .windows(delimiter.len())
      .any(|window| window == delimiter),
    "shape {shape} holds the delimiter"
  );
  assert!(
    !content.starts_with(dash),
    "shape {shape} opens with the dash-boundary"
  );
  false
}

/// One generated body, with the parts its generator wrote.
struct Generated {
  boundary: &'static [u8],
  body: Buf<2048>,
  parts: [Span; 3],
  count: usize,
}

/// Writes the body that starts from content shape `first`, in `layout`:
///
/// - 0: two parts, no preamble, no padding, a close line with its CRLF;
/// - 1: two parts, the preamble a lone CRLF, a space of padding on every
///   delimiter line, and a body that ends on its close line's padding;
/// - 2: three parts, a preamble holding a line that begins with the
///   dash-boundary and is no delimiter, padding of a space and a tab, and an
///   epilogue that holds a close line of its own.
fn generate(boundary: &'static [u8], first: usize, layout: usize) -> Generated {
  let (preamble, pad, close, count): (&[u8], &[u8], &[u8], usize) = match layout {
    0 => (b"", b"", b"\r\n", 2),
    1 => (b"\r\n", b" ", b"", 2),
    _ => (b"This is the preamble.\r\n", b" \t", b"\r\nepilogue\r\n", 3),
  };
  let mut body = Buf::<2048>::new();
  body.push(preamble);
  if layout == 2 {
    body.push(b"--").push(boundary).push(b"X\r\n");
  }
  body.push(b"--").push(boundary).push(pad).push(b"\r\n");
  let mut parts = [Span::EMPTY; 3];
  for (index, part) in parts.iter_mut().enumerate().take(count) {
    let mut content = Buf::<256>::new();
    let line_start = write_content((first + 7 * index) % SHAPES, boundary, &mut content);
    let head = body.len;
    body.push(HEADS[(first + index) % HEADS.len()]);
    let blank = body.len;
    body.push(b"\r\n");
    let start = body.len;
    body.push(content.as_slice());
    *part = Span {
      head: (head, blank),
      content: (start, body.len),
    };
    if line_start {
      body.push(b"--");
    } else {
      body.push(b"\r\n--");
    }
    body.push(boundary);
    if index + 1 < count {
      body.push(pad).push(b"\r\n");
    } else {
      body.push(b"--").push(pad).push(close);
    }
  }
  if layout == 2 {
    body.push(b"--").push(boundary).push(b"--\r\n");
  }
  Generated {
    boundary,
    body,
    parts,
    count,
  }
}

fn for_each_generated(mut test: impl FnMut(&Generated)) {
  for boundary in BOUNDARIES {
    for first in 0..SHAPES {
      for layout in 0..LAYOUTS {
        test(&generate(boundary, first, layout));
      }
    }
  }
}

/// Checks `fold` against the parts the generator wrote, ending in `End`.
fn check_generated(generated: &Generated, fold: &Fold, how: &str) {
  let body = generated.body.as_slice();
  let shown = body.escape_ascii();
  assert!(fold.end, "{how}: no End for {shown}");
  assert_eq!(fold.error, None, "{how}: {shown}");
  assert_eq!(fold.count, generated.count, "{how}: {shown}");
  for (index, span) in generated.parts[..generated.count].iter().enumerate() {
    let head = &body[span.head.0..span.head.1];
    let content = &body[span.content.0..span.content.1];
    assert_eq!(
      fold.head(index),
      head,
      "{how}: part {index}'s head in {shown}"
    );
    assert_eq!(
      fold.content(index),
      content,
      "{how}: part {index}'s content in {shown}"
    );
  }
}

#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_generated_body_folds_to_the_parts_its_generator_wrote() {
  for_each_generated(|generated| {
    let body = generated.body.as_slice();
    let fold = fold_whole(generated.boundary, ROOMY, body);
    check_generated(generated, &fold, "unsplit");
    let fold = fold_chunks(generated.boundary, ROOMY, body, 1);
    check_generated(generated, &fold, "a byte at a time");
  });
}

#[test]
fn the_long_boundary_is_70_bytes() {
  assert_eq!(LONG.len(), MAX_BOUNDARY);
  assert!(is_boundary(LONG));
}

// ── Stopping after each event, and the owed End ──────────────────────────────

#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_row_folds_alike_when_the_caller_stops_after_each_event() {
  for row in ROWS {
    for chunk in [1, 2, 3, 7, row.body.len().max(1)] {
      let fold = fold_stopping(row.boundary, row.max_head, row.body, chunk);
      check_row(
        row,
        &fold,
        format_args!("stopping after each event, in {chunk}-byte inputs"),
      );
    }
  }
}

#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_generated_body_folds_alike_when_the_caller_stops_after_each_event() {
  for_each_generated(|generated| {
    let body = generated.body.as_slice();
    for chunk in [1, 5, body.len()] {
      let fold = fold_stopping(generated.boundary, ROOMY, body, chunk);
      check_generated(generated, &fold, "stopping after each event");
    }
  });
}

/// A body whose close line ends the input.
const CLOSED: &[u8] = b"--B\r\n\r\nx\r\n--B--\r\n";

/// Pulls `CLOSED` up to its close line's `PartEnd`, and drops the cursor there,
/// with `End` owed and nothing left unconsumed.
fn stop_before_the_owed_end(framer: &mut Framer) {
  let mut events = framer.feed(CLOSED);
  assert!(matches!(events.next(), Some(Ok(Event::PartStart(_)))));
  assert_eq!(events.next(), Some(Ok(Event::Data(b"x"))));
  assert_eq!(events.next(), Some(Ok(Event::PartEnd)));
  assert_eq!(events.consumed(), CLOSED.len());
}

#[test]
fn an_end_owed_by_a_dropped_cursor_comes_from_an_empty_feed() {
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  stop_before_the_owed_end(&mut framer);
  let mut events = framer.feed(&[]);
  assert_eq!(events.next(), Some(Ok(Event::End)));
  assert_eq!(events.consumed(), 0);
  assert_eq!(events.next(), None);
  assert_eq!(events.consumed(), 0);
  assert_eq!(framer.finish().next(), None);
}

#[test]
fn an_end_owed_by_a_dropped_cursor_comes_from_finish() {
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  stop_before_the_owed_end(&mut framer);
  let mut end = framer.finish();
  assert_eq!(end.next(), Some(Ok(Event::End)));
  assert_eq!(end.consumed(), 0);
  assert_eq!(end.next(), None);
}

#[test]
fn a_suffix_offered_again_right_after_end_is_consumed_whole() {
  let body: &[u8] = b"--B\r\n\r\nx\r\n--B--\r\nEPILOGUE";
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  let mut fold = Fold::new();
  let consumed = {
    let mut events = framer.feed(body);
    while !fold.end {
      let event = events.next().unwrap();
      fold.apply(event);
    }
    events.consumed()
  };
  assert_eq!(&body[consumed..], b"EPILOGUE");
  let mut events = framer.feed(&body[consumed..]);
  assert_eq!(events.next(), None);
  assert_eq!(events.consumed(), b"EPILOGUE".len());
}

// ── consumed(), event by event ───────────────────────────────────────────────

/// A two-part body. Its offsets: the first head `A: 1\r\n` runs from 5 to 11,
/// `xy` from 13 to 15, the delimiter line from 15 to 22, the empty head's
/// blank line from 22 to 24, `z` from 24 to 25, the close line from 25 to 34,
/// and `EPI` from 34 to 37.
const TWO_PARTS: &[u8] = b"--B\r\nA: 1\r\n\r\nxy\r\n--B\r\n\r\nz\r\n--B--\r\nEPI";

#[test]
fn consumed_points_where_the_table_says_after_each_event() {
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  let mut events = framer.feed(TWO_PARTS);
  let expected: [(Event<'_>, usize); 7] = [
    (Event::PartStart(PartHead { bytes: b"A: 1\r\n" }), 13),
    (Event::Data(b"xy"), 15),
    (Event::PartEnd, 22),
    (Event::PartStart(PartHead { bytes: b"" }), 24),
    (Event::Data(b"z"), 25),
    (Event::PartEnd, 34),
    (Event::End, 34),
  ];
  for (event, consumed) in expected {
    assert_eq!(events.next(), Some(Ok(event)));
    assert_eq!(events.consumed(), consumed, "after {event:?}");
  }
  assert_eq!(events.next(), None);
  assert_eq!(events.consumed(), TWO_PARTS.len(), "the epilogue, unread");
  let mut end = framer.finish();
  assert_eq!(end.next(), None);
  assert_eq!(end.consumed(), 0, "a finish() cursor has no input");
}

#[test]
fn an_owed_end_does_not_move_consumed() {
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  {
    let mut events = framer.feed(TWO_PARTS);
    for _ in 0..6 {
      assert!(matches!(events.next(), Some(Ok(_))));
    }
    assert_eq!(events.consumed(), 34);
  }
  let mut events = framer.feed(b"EPI");
  assert_eq!(events.next(), Some(Ok(Event::End)));
  assert_eq!(events.consumed(), 0);
  assert_eq!(events.next(), None);
  assert_eq!(events.consumed(), 3);
}

// A cursor dropped right after the `Data` in front of a committed delimiter has
// read that delimiter already, so an empty feed, which is shorter than what the
// framer has read at its front, must read nothing and consume nothing.
#[test]
fn an_empty_feed_after_a_cursor_dropped_before_a_delimiter_reads_nothing() {
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  {
    let mut events = framer.feed(TWO_PARTS);
    assert_eq!(
      events.next(),
      Some(Ok(Event::PartStart(PartHead { bytes: b"A: 1\r\n" })))
    );
    assert_eq!(events.next(), Some(Ok(Event::Data(b"xy"))));
    assert_eq!(events.consumed(), 15);
  }
  {
    let mut empty = framer.feed(&[]);
    assert_eq!(empty.next(), None);
    assert_eq!(empty.consumed(), 0);
  }
  let mut events = framer.feed(&TWO_PARTS[15..]);
  let expected: [(Event<'_>, usize); 5] = [
    (Event::PartEnd, 7),
    (Event::PartStart(PartHead { bytes: b"" }), 9),
    (Event::Data(b"z"), 10),
    (Event::PartEnd, 19),
    (Event::End, 19),
  ];
  for (event, consumed) in expected {
    assert_eq!(events.next(), Some(Ok(event)));
    assert_eq!(events.consumed(), consumed, "after {event:?}");
  }
  assert_eq!(events.next(), None);
  assert_eq!(events.consumed(), TWO_PARTS.len() - 15);
}

// Bytes at the end of the preamble that may begin `CRLF --boundary` stay
// unconsumed, and the caller offers them again with the rest.
#[test]
fn a_preamble_ending_in_a_delimiter_prefix_leaves_it_unconsumed() {
  let mut framer = Framer::new(SEP, ROOMY).unwrap();
  {
    let mut events = framer.feed(b"pre\r\n--S");
    assert_eq!(events.next(), None);
    assert_eq!(
      events.consumed(),
      3,
      "the 5 bytes of CRLF --S are held back"
    );
  }
  let rest: &[u8] = b"\r\n--SEP\r\n\r\nx\r\n--SEP--\r\n";
  let mut events = framer.feed(rest);
  assert_eq!(
    events.next(),
    Some(Ok(Event::PartStart(PartHead { bytes: b"" })))
  );
  assert_eq!(events.next(), Some(Ok(Event::Data(b"x"))));
}

// After an error, the cursor's `consumed()` stays where the call that failed
// found it.
#[test]
fn consumed_does_not_move_on_an_error() {
  let mut framer = Framer::new(SEP, ROOMY).unwrap();
  let mut events = framer.feed(b"--SEP\r\n\r\nab\r\n--SEP JUNK");
  assert!(matches!(events.next(), Some(Ok(Event::PartStart(_)))));
  assert_eq!(events.consumed(), 9);
  assert_eq!(events.next(), Some(Ok(Event::Data(b"ab"))));
  assert_eq!(events.consumed(), 11);
  assert_eq!(events.next(), Some(Err(MultipartError::MalformedDelimiter)));
  assert_eq!(events.consumed(), 11);
  assert_eq!(events.next(), None);
}

// ── Part heads ───────────────────────────────────────────────────────────────

// An h-byte head fed a byte at a time is read in h + 2 byte visits, the blank
// line's two included: each re-offer resumes where the last read stopped. The
// head holds a line that begins with a proper prefix of the dash-boundary and
// a line that is a bare CR, so the dash-boundary test and the blank-line test
// are among the visits counted.
#[test]
fn a_head_fed_a_byte_at_a_time_is_read_once() {
  let head: &[u8] = b"X: 1\r\n--SE: x\r\n\r\r\n-\r\n";
  let mut framer = Framer::new(SEP, ROOMY).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(b"--SEP\r\n"), &mut fold), 7);
  let mut rest = Buf::<64>::new();
  rest.push(head).push(b"\r\n");
  let mut held = Buf::<64>::new();
  for &byte in rest.as_slice() {
    held.push(&[byte]);
    let consumed = drain(&mut framer.feed(held.as_slice()), &mut fold);
    held.consume(consumed);
  }
  assert_eq!(fold.count, 1);
  assert_eq!(fold.head(0), head);
  assert_eq!(framer.core.visits, head.len() + 2);
}

// ── The close line and the epilogue ──────────────────────────────────────────

#[test]
fn the_epilogue_and_any_later_input_are_consumed_unread() {
  for body in [
    b"--B--\r\nEPILOGUE".as_slice(),
    b"--B\r\n\r\na\r\n--B--\r\nEPILOGUE",
  ] {
    let mut framer = Framer::new(b"B", ROOMY).unwrap();
    let mut fold = Fold::new();
    let consumed = drain(&mut framer.feed(body), &mut fold);
    assert!(fold.end, "{}", body.escape_ascii());
    assert_eq!(consumed, body.len(), "{}", body.escape_ascii());
    let later: &[u8] = b"--B\r\n\r\nmore\r\n";
    let mut events = framer.feed(later);
    assert_eq!(events.next(), None);
    assert_eq!(events.consumed(), later.len());
    // And `finish()` after `End` yields nothing: no `Unterminated`.
    assert_eq!(framer.finish().next(), None);
  }
}

// `transport-padding` is read as state, so a caller whose buffer is far
// smaller than the line still reads it.
#[test]
fn a_caller_with_a_128_byte_buffer_reads_10_000_bytes_of_padding() {
  let mut whole = Buf::<10_100>::new();
  whole.push(b"--B\r\n\r\na\r\n--B");
  for _ in 0..10_000 {
    whole.push(b" ");
  }
  whole.push(b"\r\n\r\nb\r\n--B--\r\n");
  let mut rest = whole.as_slice();
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  let mut fold = Fold::new();
  let mut held = Buf::<128>::new();
  while !rest.is_empty() {
    let take = (held.bytes.len() - held.len).min(rest.len());
    held.push(&rest[..take]);
    rest = &rest[take..];
    let consumed = drain(&mut framer.feed(held.as_slice()), &mut fold);
    assert!(
      consumed > 0 || held.len < held.bytes.len(),
      "stalled with a full buffer"
    );
    held.consume(consumed);
  }
  drain(&mut framer.finish(), &mut fold);
  check(
    &fold,
    &[(b"", b"a"), (b"", b"b")],
    Ending::End,
    format_args!("10 000 bytes of padding"),
  );
}

// ── Empty inputs, and feeding after the end ──────────────────────────────────

#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn an_empty_feed_consumes_nothing_and_changes_nothing() {
  for row in ROWS {
    for chunk in [1, 3] {
      let mut framer = Framer::new(row.boundary, row.max_head).unwrap();
      let mut fold = Fold::new();
      let mut held = Buf::<4096>::new();
      for piece in row.body.chunks(chunk) {
        let mut empty = framer.feed(&[]);
        assert_eq!(empty.next(), None);
        assert_eq!(empty.consumed(), 0);
        held.push(piece);
        let consumed = drain(&mut framer.feed(held.as_slice()), &mut fold);
        held.consume(consumed);
      }
      let mut empty = framer.feed(&[]);
      assert_eq!(empty.next(), None);
      assert_eq!(empty.consumed(), 0);
      drain(&mut framer.finish(), &mut fold);
      check_row(
        row,
        &fold,
        format_args!("an empty feed before each {chunk}-byte input"),
      );
    }
  }
}

#[test]
fn after_an_error_nothing_is_read_or_yielded() {
  let mut framer = Framer::new(SEP, ROOMY).unwrap();
  let mut fold = Fold::new();
  drain(&mut framer.feed(b"--SEP\r\n--SEP: x\r\n\r\n"), &mut fold);
  assert_eq!(fold.error, Some(MultipartError::BoundaryInHead));
  let mut late = framer.feed(b"z\r\n--SEP--\r\n");
  assert_eq!(late.next(), None);
  assert_eq!(late.consumed(), 0);
  assert_eq!(framer.finish().next(), None);
}

// A feed after `finish()` reads none of its input and consumes
// nothing. It yields an `End` a dropped cursor left owed, and nothing else.
#[test]
fn a_feed_after_finish_yields_only_an_owed_end() {
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  let mut fold = Fold::new();
  drain(&mut framer.feed(b"--B\r\n\r\nx\r\n--B--"), &mut fold);
  assert_eq!(framer.finish().next(), Some(Ok(Event::PartEnd)));
  let mut late = framer.feed(b"x");
  assert_eq!(late.next(), Some(Ok(Event::End)));
  assert_eq!(late.consumed(), 0);
  assert_eq!(late.next(), None);
  assert_eq!(late.consumed(), 0);
  assert_eq!(framer.finish().next(), None);
  // After `End`, by `finish()` or a feed, a feed reads nothing, empty or not.
  for input in [b"".as_slice(), b"--B\r\n"] {
    let mut late = framer.feed(input);
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 0);
  }
}

#[test]
fn a_feed_after_an_unpulled_finish_changes_nothing() {
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  let mut fold = Fold::new();
  drain(&mut framer.feed(b"--B\r\n\r\nx\r\n--B--"), &mut fold);
  framer.finish();
  let mut late = framer.feed(b"\r\n");
  assert_eq!(late.next(), None);
  assert_eq!(late.consumed(), 0);
  drain(&mut framer.finish(), &mut fold);
  check(
    &fold,
    &[(b"", b"x")],
    Ending::End,
    format_args!("finish() again"),
  );
}

#[test]
fn after_unterminated_nothing_is_yielded() {
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  let mut fold = Fold::new();
  drain(&mut framer.feed(b"--B\r\n\r\nx"), &mut fold);
  assert_eq!(
    framer.finish().next(),
    Some(Err(MultipartError::Unterminated))
  );
  let mut late = framer.feed(b"\r\n--B--\r\n");
  assert_eq!(late.next(), None);
  assert_eq!(late.consumed(), 0);
  assert_eq!(framer.finish().next(), None);
}

// ── The head's accessors ─────────────────────────────────────────────────────

/// A head holding every kind of line the framer must surface raw.
const RAW_HEAD: &[u8] = b"A: x\ny\r\nB: \0\r\n continued\r\nX: a\r\r\n\r\r\nno colon\r\n\
                          content-TYPE: text/plain\r\nContent-Type: second\r\n";

#[test]
fn a_head_is_handed_over_as_its_raw_lines() {
  let mut body = Buf::<160>::new();
  body.push(b"--SEP\r\n").push(RAW_HEAD).push(b"\r\nz");
  let mut framer = Framer::new(SEP, ROOMY).unwrap();
  let mut events = framer.feed(body.as_slice());
  let Some(Ok(Event::PartStart(head))) = events.next() else {
    panic!("no PartStart");
  };
  assert_eq!(head.bytes, RAW_HEAD);
  assert_eq!(head.len(), RAW_HEAD.len());
  assert!(!head.is_empty());
  let mut fields = head.fields();
  assert_eq!(fields.next(), Some(b"A: x\ny".as_slice()));
  assert_eq!(fields.next(), Some(b"B: \0".as_slice()));
  assert_eq!(fields.next(), Some(b" continued".as_slice()));
  assert_eq!(fields.next(), Some(b"X: a\r".as_slice()));
  assert_eq!(fields.next(), Some(b"\r".as_slice()));
  assert_eq!(fields.next(), Some(b"no colon".as_slice()));
  assert_eq!(fields.next(), Some(b"content-TYPE: text/plain".as_slice()));
  assert_eq!(fields.next(), Some(b"Content-Type: second".as_slice()));
  assert_eq!(fields.next(), None);
  assert_eq!(head.header(b"a"), Some(b" x\ny".as_slice()));
  assert_eq!(head.header(b"B"), Some(b" \0".as_slice()));
  assert_eq!(head.header(b"x"), Some(b" a\r".as_slice()));
  assert_eq!(
    head.header(b"Content-Type"),
    Some(b" text/plain".as_slice()),
    "the first of two, compared case-insensitively"
  );
  assert_eq!(head.header(b"no colon"), None);
  assert_eq!(head.header(b" continued"), None);
  assert_eq!(head.header(b"C"), None);
}

#[test]
fn an_empty_head_has_no_lines() {
  let mut framer = Framer::new(SEP, ROOMY).unwrap();
  let mut events = framer.feed(b"--SEP\r\n\r\nz");
  let Some(Ok(Event::PartStart(head))) = events.next() else {
    panic!("no PartStart");
  };
  assert_eq!(head.len(), 0);
  assert!(head.is_empty());
  assert_eq!(head.fields().next(), None);
  assert_eq!(head.header(b"Content-Type"), None);
}

// ── Construction, and Clone ──────────────────────────────────────────────────

#[test]
fn the_boundary_is_checked_once_at_construction() {
  for refused in [b"".as_slice(), b"a ", b"a\"b", b"a\r\nb", b"a;b"] {
    assert_eq!(
      Framer::new(refused, 0).err(),
      Some(MultipartError::InvalidBoundary),
      "{}",
      refused.escape_ascii()
    );
  }
  let long = [b'x'; MAX_BOUNDARY + 1];
  assert_eq!(
    Framer::new(&long, 0).err(),
    Some(MultipartError::InvalidBoundary)
  );
  for accepted in [
    &long[..MAX_BOUNDARY],
    LONG,
    b"simple boundary",
    b"-",
    b"a b",
  ] {
    assert!(
      Framer::new(accepted, 0).is_ok(),
      "{}",
      accepted.escape_ascii()
    );
  }
  let _: [u8; 0] = Framer::new(SEP, 0).unwrap().into_scratch();
}

#[test]
fn a_copy_taken_mid_body_carries_on_from_the_same_place() {
  let mut framer = Framer::new(b"B", ROOMY).unwrap();
  let mut fold = Fold::new();
  let mut held = Buf::<64>::new();
  // The first input stops inside the first part's delimiter, so the copy is
  // taken with bytes held back.
  held.push(&TWO_PARTS[..17]);
  let consumed = drain(&mut framer.feed(held.as_slice()), &mut fold);
  held.consume(consumed);
  held.push(&TWO_PARTS[17..]);
  let mut copy = framer.clone();
  let mut copied = fold.clone();
  drain(&mut framer.feed(held.as_slice()), &mut fold);
  drain(&mut framer.finish(), &mut fold);
  drain(&mut copy.feed(held.as_slice()), &mut copied);
  drain(&mut copy.finish(), &mut copied);
  for folded in [&fold, &copied] {
    check(
      folded,
      &[(b"A: 1\r\n", b"xy"), (b"", b"z")],
      Ending::End,
      format_args!("a copy"),
    );
  }
}

// ── The miri samples ─────────────────────────────────────────────────────────

// What the corpus-sized tests above run, on a sample small enough for miri:
// three generated bodies, one for each boundary and each layout, each fed whole
// and by a caller that stops after each event; and the held-prefix and
// one-dash rows, cut at every point and fed by a caller that stops after each
// event.
#[test]
fn a_sample_of_the_corpus_folds_alike() {
  for (boundary, first, layout) in [
    (BOUNDARIES[0], 7, 2),
    (BOUNDARIES[1], 21, 1),
    (BOUNDARIES[2], 9, 0),
  ] {
    let generated = generate(boundary, first, layout);
    let body = generated.body.as_slice();
    check_generated(&generated, &fold_whole(boundary, ROOMY, body), "unsplit");
    check_generated(
      &generated,
      &fold_stopping(boundary, ROOMY, body, 5),
      "stopping after each event",
    );
  }
  for row in &ROWS[6..9] {
    for cut in 0..=row.body.len() {
      let fold = fold_cut(row.boundary, row.max_head, row.body, cut);
      check_row(row, &fold, format_args!("cut at {cut}"));
    }
    let fold = fold_stopping(row.boundary, row.max_head, row.body, 1);
    check_row(row, &fold, format_args!("stopping after each event"));
  }
}
