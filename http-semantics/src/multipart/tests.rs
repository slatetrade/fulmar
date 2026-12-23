// The framer's tests: the contiguous feed, the discontiguous feed, and the two
// side by side.
//
// Tier policy: every test here runs on every tier, the bare `no_std` one
// included, except those in the `heap` module at the end, which keep their
// scratch in a `Box` or a `Vec`. No other test allocates: bodies, the inputs a
// caller keeps, the scratches and the folds are all built in fixed buffers. The
// corpus-sized tests carry `#[cfg_attr(miri, ignore = "corpus-sized")]`, and
// the sample tests near the end of this file run a small slice of the same
// corpus under miri.

use super::*;
use core::{fmt, ops::Range};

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

  /// Empties the fold, so that a corpus of runs can fold into one.
  fn reset(&mut self) {
    self.arena.len = 0;
    self.count = 0;
    self.closed = 0;
    self.end = false;
    self.error = None;
  }

  /// Asserts that `self` folded to the same parts and the same ending as
  /// `other`.
  fn assert_same(&self, other: &Self, how: fmt::Arguments<'_>) {
    assert_eq!(self.count, other.count, "{how}: how many parts");
    for index in 0..self.count {
      assert_eq!(
        self.head(index),
        other.head(index),
        "{how}: part {index}'s head"
      );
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

/// How long the scratch of [`EitherFeed`]'s discontiguous framer is, and the
/// head bound of both its framers.
const BOTH_HEAD: usize = 128;

/// A framer of either feed, so that one test body states its answers once for
/// both.
enum EitherFeed {
  Contiguous(Framer),
  Discontiguous(Framer<[u8; BOTH_HEAD]>),
}

impl EitherFeed {
  /// A contiguous framer and a discontiguous one, for `boundary`.
  fn both(boundary: &[u8]) -> [Self; 2] {
    [
      Self::Contiguous(Framer::new(boundary, BOTH_HEAD).unwrap()),
      Self::Discontiguous(Framer::with_scratch(boundary, [0u8; BOTH_HEAD], BOTH_HEAD).unwrap()),
    ]
  }

  fn name(&self) -> &'static str {
    match self {
      Self::Contiguous(_) => "contiguous",
      Self::Discontiguous(_) => "discontiguous",
    }
  }

  fn feed<'c>(&'c mut self, input: &'c [u8]) -> Events<'c> {
    match self {
      Self::Contiguous(framer) => framer.feed(input),
      Self::Discontiguous(framer) => framer.feed(input),
    }
  }

  fn finish(&mut self) -> Events<'_> {
    match self {
      Self::Contiguous(framer) => framer.finish(),
      Self::Discontiguous(framer) => framer.finish(),
    }
  }
}

/// Pulls every event of `events` into `fold`, and answers how much it
/// consumed.
///
/// Content is never copied: every `Data` must borrow `input`, or, for a
/// discontiguous framer's carry, at most 73 bytes of the delimiter it stores,
/// whose bytes lie at `stored`. Every head must borrow a discontiguous
/// framer's scratch, whose bytes lie at `scratch`, or a contiguous framer's
/// `input`.
fn drain_from(
  events: &mut Events<'_>,
  input: &[u8],
  stored: Option<&Range<*const u8>>,
  scratch: Option<&Range<*const u8>>,
  fold: &mut Fold,
) -> usize {
  let within = input.as_ptr_range();
  let heads = scratch.unwrap_or(&within);
  while let Some(event) = events.next() {
    match event {
      Ok(Event::Data(data)) => {
        let at = data.as_ptr_range();
        let in_input = within.start <= at.start && at.end <= within.end;
        let in_stored = stored.is_some_and(|stored| {
          stored.start <= at.start && at.end <= stored.end && data.len() <= 73
        });
        assert!(
          in_input || in_stored,
          "a Data that borrows neither the input nor the stored delimiter: {}",
          data.escape_ascii()
        );
      }
      Ok(Event::PartStart(head)) => {
        let at = head.bytes.as_ptr_range();
        assert!(
          heads.start <= at.start && at.end <= heads.end,
          "a head that borrows neither the scratch nor the input as its feed says: {}",
          head.bytes.escape_ascii()
        );
      }
      _ => {}
    }
    fold.apply(event);
  }
  events.consumed()
}

/// Folds `body` through the contiguous feed of `framer`, cut before each of
/// `cuts`. Each piece is appended to what the last input left unconsumed, in
/// `held`, and offered with it.
fn fold_contiguous(
  framer: &mut Framer,
  body: &[u8],
  cuts: &[usize],
  held: &mut Buf<4096>,
  fold: &mut Fold,
) {
  fold.reset();
  held.len = 0;
  let mut from = 0;
  for to in cuts.iter().copied().chain(core::iter::once(body.len())) {
    held.push(&body[from..to]);
    from = to;
    let input = held.as_slice();
    let consumed = drain_from(&mut framer.feed(input), input, None, None, fold);
    held.consume(consumed);
  }
  drain(&mut framer.finish(), fold);
}

/// Folds `body` through the discontiguous feed of `framer`, cut before each of
/// `cuts`. Each piece is fed on its own, and must be consumed whole, and every
/// head must come out of the scratch.
fn fold_discontiguous<S: AsMut<[u8]>>(
  framer: &mut Framer<S>,
  body: &[u8],
  cuts: &[usize],
  fold: &mut Fold,
) {
  fold.reset();
  let stored = framer.core.stored.as_ptr_range();
  // Through the scratch's own `as_mut`, which every `S` here answers with the
  // same slice the framer works in.
  let scratch = framer.scratch.as_mut().as_ptr_range();
  let mut from = 0;
  for to in cuts.iter().copied().chain(core::iter::once(body.len())) {
    let piece = &body[from..to];
    from = to;
    let failed = fold.error.is_some();
    let consumed = drain_from(
      &mut framer.feed(piece),
      piece,
      Some(&stored),
      Some(&scratch),
      fold,
    );
    if !failed && fold.error.is_none() {
      assert_eq!(consumed, piece.len(), "an input is consumed whole");
    }
  }
  assert_eq!(
    drain(&mut framer.finish(), fold),
    0,
    "a finish() cursor consumes nothing"
  );
}

/// A discontiguous caller that pulls one event from each cursor and drops the
/// cursor, then offers what was left unconsumed again, on its own. Once an
/// input is consumed whole, it offers the next `chunk` bytes of the body.
/// Before each offer it feeds an empty input, and once `End` has been seen
/// every offer must be consumed whole, with no event. `finish()` is pulled the
/// same way, one event per cursor.
fn fold_stopping_alone<S: AsMut<[u8]>>(framer: &mut Framer<S>, body: &[u8], chunk: usize) -> Fold {
  let mut fold = Fold::new();
  let mut pieces = body.chunks(chunk);
  let mut rest: &[u8] = &[];
  loop {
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
      let mut events = framer.feed(rest);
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
      assert_eq!(consumed, rest.len(), "an input after End is consumed whole");
    } else if !yielded && fold.error.is_none() {
      assert_eq!(
        consumed,
        rest.len(),
        "an input is consumed whole once its cursor answers None"
      );
    }
    // After an error nothing is consumed, and nothing is left to offer.
    rest = if !yielded && fold.error.is_some() {
      &[]
    } else {
      &rest[consumed..]
    };
    if rest.is_empty() {
      match pieces.next() {
        Some(piece) => rest = piece,
        None if yielded => {}
        None => break,
      }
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

/// Asserts that the `suffix` a dropped discontiguous cursor left unconsumed may
/// be offered again in any split: whole, cut once at every point, and a byte
/// at a time.
///
/// Each split is fed, piece by piece, to a copy of `framer` that has folded
/// `fold` so far, and every piece must be consumed whole. The copy is then fed
/// `later`, the rest of the body, whole, and finished. Every split must fold to
/// what the whole suffix folds to.
fn every_reoffer_folds_alike<const N: usize>(
  framer: &Framer<[u8; N]>,
  fold: &Fold,
  suffix: &[u8],
  later: &[u8],
) {
  let run = |cuts: &[usize]| {
    let mut copy = framer.clone();
    let mut folded = fold.clone();
    let mut from = 0;
    for to in cuts.iter().copied().chain(core::iter::once(suffix.len())) {
      let piece = &suffix[from..to];
      from = to;
      let consumed = drain(&mut copy.feed(piece), &mut folded);
      if folded.error.is_none() {
        assert_eq!(
          consumed,
          piece.len(),
          "a piece of {} is consumed whole: {}",
          suffix.escape_ascii(),
          piece.escape_ascii()
        );
      }
    }
    drain(&mut copy.feed(later), &mut folded);
    drain(&mut copy.finish(), &mut folded);
    folded
  };
  let whole = run(&[]);
  for cut in 1..suffix.len() {
    run(&[cut]).assert_same(
      &whole,
      format_args!("{} offered again, cut at {cut}", suffix.escape_ascii()),
    );
  }
  run(bytewise(suffix)).assert_same(
    &whole,
    format_args!("{} offered again a byte at a time", suffix.escape_ascii()),
  );
}

/// A discontiguous caller that pulls one event from each cursor and drops the
/// cursor, then offers what was left unconsumed again on its own, with `body`
/// in `chunk`-byte inputs. At each stop it first checks, with
/// [`every_reoffer_folds_alike`], every split in which that suffix could come
/// back.
fn fold_stopping_and_reoffering<const N: usize>(
  framer: &mut Framer<[u8; N]>,
  body: &[u8],
  chunk: usize,
) -> Fold {
  let mut fold = Fold::new();
  // The current input is `body[at..end]`.
  let (mut at, mut end) = (0, 0);
  loop {
    let rest = &body[at..end];
    let (yielded, consumed) = {
      let mut events = framer.feed(rest);
      let yielded = match events.next() {
        Some(event) => {
          fold.apply(event);
          true
        }
        None => false,
      };
      (yielded, events.consumed())
    };
    if fold.error.is_some() {
      break;
    }
    if yielded {
      every_reoffer_folds_alike(framer, &fold, &rest[consumed..], &body[end..]);
    } else {
      assert_eq!(
        consumed,
        rest.len(),
        "an input is consumed whole once its cursor answers None"
      );
    }
    at += consumed;
    if at == end {
      if end < body.len() {
        end = (end + chunk).min(body.len());
      } else if !yielded {
        break;
      }
    }
  }
  drain(&mut framer.finish(), &mut fold);
  fold
}

/// Calls `run` with the cuts of every split of a `len`-byte body into one, two
/// or three pieces, none of them empty.
fn for_each_split(len: usize, mut run: impl FnMut(&[usize])) {
  run(&[]);
  for first in 1..len {
    run(&[first]);
    for second in first + 1..len {
      run(&[first, second]);
    }
  }
}

/// Every cut point from 1 up, for [`bytewise`]. A `static`, so that a slice of
/// it lives as long as the program.
static BYTEWISE: [usize; 2048] = {
  let mut cuts = [0; 2048];
  let mut at = 0;
  while at < cuts.len() {
    cuts[at] = at + 1;
    at += 1;
  }
  cuts
};

/// The cuts that feed `body` a byte at a time.
fn bytewise(body: &[u8]) -> &'static [usize] {
  &BYTEWISE[..body.len().saturating_sub(1)]
}

/// Asserts that `body` folds as `reference` does however it is cut: into one,
/// two or three pieces at every point, and a byte at a time. Each cut runs
/// through the contiguous feed, and through the discontiguous feed with
/// `scratch` cut to exactly `max_head` bytes, so that a head that fills its
/// bound fills the scratch too.
fn every_split_folds_alike(
  boundary: &[u8],
  max_head: usize,
  body: &[u8],
  reference: &Fold,
  scratch: &mut [u8],
) {
  let fresh = Framer::new(boundary, max_head).unwrap();
  let mut held = Buf::<4096>::new();
  let mut fold = Fold::new();
  let mut run = |cuts: &[usize]| {
    fold_contiguous(&mut fresh.clone(), body, cuts, &mut held, &mut fold);
    fold.assert_same(
      reference,
      format_args!("contiguous, cut at {cuts:?}: {}", body.escape_ascii()),
    );
    let mut framer = Framer::with_scratch(boundary, &mut scratch[..max_head], max_head).unwrap();
    fold_discontiguous(&mut framer, body, cuts, &mut fold);
    fold.assert_same(
      reference,
      format_args!("discontiguous, cut at {cuts:?}: {}", body.escape_ascii()),
    );
  };
  for_each_split(body.len(), &mut run);
  run(bytewise(body));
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

// Every row folds to its literal parts in both feeds however it is cut: into
// one, two or three pieces at every point, and a byte at a time. That crosses
// every close line, puts the blank line's CR and LF of every bound-edge head in
// separate inputs, and holds every prefix of every delimiter across inputs, in
// both carry forms.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_split_of_every_row_folds_to_its_literal_parts_in_both_feeds() {
  let mut scratch = [0u8; ROOMY];
  for row in ROWS {
    let reference = fold_whole(row.boundary, row.max_head, row.body);
    check_row(row, &reference, format_args!("unsplit"));
    every_split_folds_alike(
      row.boundary,
      row.max_head,
      row.body,
      &reference,
      &mut scratch,
    );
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

// The generated bodies are up to 861 bytes long, too long to cut into three
// pieces at every pair of points, so the compact bodies below are what that
// runs over. These are cut once at every point and fed a byte at a time, in
// both feeds.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_generated_body_folds_to_its_parts_cut_anywhere_in_both_feeds() {
  let mut scratch = [0u8; ROOMY];
  let mut held = Buf::<4096>::new();
  let mut fold = Fold::new();
  for_each_generated(|generated| {
    let boundary = generated.boundary;
    let body = generated.body.as_slice();
    let fresh = Framer::new(boundary, ROOMY).unwrap();
    for cut in 0..=body.len() {
      let once = [cut];
      let cuts: &[usize] = if cut == 0 || cut == body.len() {
        &[]
      } else {
        &once
      };
      fold_contiguous(&mut fresh.clone(), body, cuts, &mut held, &mut fold);
      check_generated(generated, &fold, "contiguous, cut once");
      let mut framer = Framer::with_scratch(boundary, &mut scratch[..], ROOMY).unwrap();
      fold_discontiguous(&mut framer, body, cuts, &mut fold);
      check_generated(generated, &fold, "discontiguous, cut once");
    }
    let mut framer = Framer::with_scratch(boundary, &mut scratch[..], ROOMY).unwrap();
    fold_discontiguous(&mut framer, body, bytewise(body), &mut fold);
    check_generated(generated, &fold, "discontiguous, a byte at a time");
  });
}

/// Writes a body short enough to be cut into three pieces at every pair of
/// points, with the parts its generator wrote: content shape `shape` for
/// `boundary`, in a layout and under a head that the shape picks.
///
/// - Layout 0 has no preamble and no padding, and the close line's CRLF.
/// - Layout 1 has a lone-CRLF preamble and a space of padding on each
///   delimiter line, and ends on the close line's padding. Under a 1-byte
///   boundary a second part follows, with an empty head and the content `z`.
/// - Layout 2 has a preamble line that begins with the dash-boundary and is no
///   delimiter, a tab of padding, and an epilogue.
///
/// Under the 70-byte boundary the head is empty or one short line, which keeps
/// those bodies under 400 bytes.
fn compact(boundary: &'static [u8], shape: usize) -> Generated {
  let long = boundary.len() > 1;
  let layout = shape % LAYOUTS;
  let (preamble, pad, close): (&[u8], &[u8], &[u8]) = match layout {
    0 => (b"", b"", b"\r\n"),
    1 => (b"\r\n", b" ", b""),
    _ => (b"", b"\t", b"\r\nepilogue"),
  };
  let pick = (shape / LAYOUTS) % HEADS.len();
  let head: &[u8] = match (long, pick) {
    (false, _) => HEADS[pick],
    (true, 1) => b"A: b\r\n",
    (true, _) => b"",
  };
  let mut body = Buf::<2048>::new();
  body.push(preamble);
  if layout == 2 {
    body.push(b"--").push(boundary).push(b"X\r\n");
  }
  body.push(b"--").push(boundary).push(pad).push(b"\r\n");
  let mut content = Buf::<256>::new();
  let line_start = write_content(shape, boundary, &mut content);
  let mut parts = [Span::EMPTY; 3];
  let head_at = body.len;
  body.push(head);
  let blank = body.len;
  body.push(b"\r\n");
  let start = body.len;
  body.push(content.as_slice());
  parts[0] = Span {
    head: (head_at, blank),
    content: (start, body.len),
  };
  let opener: &[u8] = if line_start { b"--" } else { b"\r\n--" };
  body.push(opener).push(boundary);
  let mut count = 1;
  if layout == 1 && !long {
    body.push(pad).push(b"\r\n");
    let blank = body.len;
    body.push(b"\r\nz\r\n--").push(boundary);
    parts[1] = Span {
      head: (blank, blank),
      content: (blank + 2, blank + 3),
    };
    count = 2;
  }
  body.push(b"--").push(pad).push(close);
  Generated {
    boundary,
    body,
    parts,
    count,
  }
}

/// Calls `test` with every compact body: each content shape, under each
/// boundary.
fn for_each_compact(mut test: impl FnMut(&Generated)) {
  for boundary in BOUNDARIES {
    for shape in 0..SHAPES {
      test(&compact(boundary, shape));
    }
  }
}

// Every compact body folds to the parts its generator wrote in both feeds,
// however it is cut: into one, two or three pieces at every point, and a byte
// at a time.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_split_of_every_compact_body_folds_to_its_parts_in_both_feeds() {
  let mut scratch = [0u8; ROOMY];
  for_each_compact(|generated| {
    let body = generated.body.as_slice();
    let reference = fold_whole(generated.boundary, ROOMY, body);
    check_generated(generated, &reference, "unsplit");
    every_split_folds_alike(generated.boundary, ROOMY, body, &reference, &mut scratch);
  });
}

// ── The byteranges fixtures ──────────────────────────────────────────────────

/// The byteranges reader's golden file: every body its tests hand the reader.
/// Each line is one record, whose first two TAB-separated fields are a
/// boundary and a body, each written by `escape_ascii`.
const FIXTURES: &str = include_str!("../range/byteranges.golden");

/// How many of [`FIXTURES`]' records have a boundary the framer accepts: all
/// but the three whose boundary the reader refuses.
const FIXTURE_COUNT: usize = 342;

/// Reads back a field that `escape_ascii` wrote.
fn unescape(field: &str) -> Buf<512> {
  let mut out = Buf::new();
  let mut rest = field.as_bytes();
  while let Some((&byte, tail)) = rest.split_first() {
    rest = tail;
    if byte != b'\\' {
      out.push(&[byte]);
      continue;
    }
    let (&escape, tail) = rest
      .split_first()
      .expect("a field that ends in a backslash");
    rest = tail;
    let byte = match escape {
      b't' => b'\t',
      b'r' => b'\r',
      b'n' => b'\n',
      b'x' => {
        let (digits, tail) = rest.split_at(2);
        rest = tail;
        u8::from_str_radix(core::str::from_utf8(digits).unwrap(), 16).unwrap()
      }
      escaped => escaped,
    };
    out.push(&[byte]);
  }
  out
}

/// Calls `test` with the boundary and the body of every fixture whose boundary
/// the framer accepts.
fn for_each_fixture(mut test: impl FnMut(&[u8], &[u8])) {
  let mut count = 0;
  for line in FIXTURES.lines() {
    let mut fields = line.split('\t');
    let boundary = unescape(fields.next().unwrap());
    let body = unescape(fields.next().unwrap());
    if is_boundary(boundary.as_slice()) {
      count += 1;
      test(boundary.as_slice(), body.as_slice());
    }
  }
  assert_eq!(count, FIXTURE_COUNT, "the fixtures read");
}

// Every fixture folds in both feeds, however it is cut, as it folds whole in
// the contiguous feed: into one, two or three pieces at every point, and a
// byte at a time.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_split_of_every_fixture_folds_alike_in_both_feeds() {
  let mut scratch = [0u8; ROOMY];
  for_each_fixture(|boundary, body| {
    let reference = fold_whole(boundary, ROOMY, body);
    every_split_folds_alike(boundary, ROOMY, body, &reference, &mut scratch);
  });
}

/// Calls `test` with every body the every-split runs cut, its head bound, and
/// what it folds to whole: the rows, checked against their literal parts; the
/// fixtures; and the compact bodies, checked against the parts their generator
/// wrote.
fn for_each_split_body(mut test: impl FnMut(&[u8], usize, &[u8], &Fold)) {
  for row in ROWS {
    let reference = fold_whole(row.boundary, row.max_head, row.body);
    check_row(row, &reference, format_args!("unsplit"));
    test(row.boundary, row.max_head, row.body, &reference);
  }
  for_each_fixture(|boundary, body| {
    let reference = fold_whole(boundary, ROOMY, body);
    test(boundary, ROOMY, body, &reference);
  });
  for_each_compact(|generated| {
    let body = generated.body.as_slice();
    let reference = fold_whole(generated.boundary, ROOMY, body);
    check_generated(generated, &reference, "unsplit");
    test(generated.boundary, ROOMY, body, &reference);
  });
}

// The discontiguous runs of the every-split tests again, with the scratch an
// owned array longer than `max_head` rather than a borrowed slice exactly as
// long. The events are the same.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_split_folds_alike_with_an_owned_array_for_a_scratch() {
  let mut fold = Fold::new();
  for_each_split_body(|boundary, max_head, body, reference| {
    let fresh = Framer::with_scratch(boundary, [0u8; ROOMY], max_head).unwrap();
    let mut run = |cuts: &[usize]| {
      fold_discontiguous(&mut fresh.clone(), body, cuts, &mut fold);
      fold.assert_same(
        reference,
        format_args!("an owned array, cut at {cuts:?}: {}", body.escape_ascii()),
      );
    };
    for_each_split(body.len(), &mut run);
    run(bytewise(body));
  });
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

// A discontiguous caller that stops after each event and offers what was left
// unconsumed again on its own reads every row to its literal parts.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_row_folds_alike_when_a_discontiguous_caller_stops_after_each_event() {
  let mut scratch = [0u8; ROOMY];
  for row in ROWS {
    for chunk in [1, 2, 3, 7, row.body.len().max(1)] {
      let mut framer =
        Framer::with_scratch(row.boundary, &mut scratch[..row.max_head], row.max_head).unwrap();
      let fold = fold_stopping_alone(&mut framer, row.body, chunk);
      check_row(
        row,
        &fold,
        format_args!("stopping after each event, in {chunk}-byte inputs"),
      );
    }
  }
}

// The same over the generated, compact and fixture bodies, in both feeds.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_other_body_folds_alike_when_the_caller_stops_after_each_event() {
  let mut scratch = [0u8; ROOMY];
  let mut run = |boundary: &[u8], body: &[u8], reference: &Fold| {
    for chunk in [1, 5, body.len().max(1)] {
      let mut framer = Framer::with_scratch(boundary, &mut scratch[..], ROOMY).unwrap();
      fold_stopping_alone(&mut framer, body, chunk).assert_same(
        reference,
        format_args!(
          "discontiguous, in {chunk}-byte inputs: {}",
          body.escape_ascii()
        ),
      );
      fold_stopping(boundary, ROOMY, body, chunk).assert_same(
        reference,
        format_args!(
          "contiguous, in {chunk}-byte inputs: {}",
          body.escape_ascii()
        ),
      );
    }
  };
  let mut generated_body = |generated: &Generated| {
    let body = generated.body.as_slice();
    let reference = fold_whole(generated.boundary, ROOMY, body);
    check_generated(generated, &reference, "unsplit");
    run(generated.boundary, body, &reference);
  };
  for_each_generated(&mut generated_body);
  for_each_compact(generated_body);
  for_each_fixture(|boundary, body| {
    let reference = fold_whole(boundary, ROOMY, body);
    run(boundary, body, &reference);
  });
}

// A discontiguous caller that stops after each event may offer what was left
// unconsumed again in any split, pieces shorter than what the framer read past
// its last event included. Cut once at every point, and a byte at a time, the
// suffix folds to what it folds to whole, and every piece is consumed whole.
// Over every compact body, in 5-byte inputs and whole.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn every_split_of_a_dropped_cursors_suffix_folds_alike() {
  for_each_compact(|generated| {
    let body = generated.body.as_slice();
    for chunk in [5, body.len().max(1)] {
      let mut framer =
        Framer::with_scratch(generated.boundary, [0u8; BOTH_HEAD], BOTH_HEAD).unwrap();
      let fold = fold_stopping_and_reoffering(&mut framer, body, chunk);
      check_generated(
        generated,
        &fold,
        "stopping after each event, every split of each suffix offered again",
      );
    }
  });
}

// A cursor dropped right after an event it handed out with a read past
// `consumed()` has read bytes it did not consume: a delimiter it committed, the
// start of a possible one at an input's end, or the bytes of a broken match
// behind a carry. The discontiguous feed gives them back, so the unconsumed
// suffix may come back a byte at first: that byte is consumed, and the rest, in
// pieces, gives the same events.
#[test]
fn a_reoffer_shorter_than_what_was_read_ahead_resumes() {
  /// Feeds `input` and pulls every event, which must be `expected`, and then
  /// `None` with the whole input consumed.
  fn feed_all<const N: usize>(framer: &mut Framer<[u8; N]>, input: &[u8], expected: &[Event<'_>]) {
    let mut events = framer.feed(input);
    for event in expected {
      assert_eq!(events.next(), Some(Ok(*event)), "{}", input.escape_ascii());
    }
    assert_eq!(events.next(), None, "{}", input.escape_ascii());
    assert_eq!(events.consumed(), input.len(), "{}", input.escape_ascii());
  }

  // A committed delimiter, behind the `Data`: the input that first exposed this.
  let mut framer = Framer::with_scratch(b"B", [0u8; 0], 0).unwrap();
  {
    let mut events = framer.feed(b"--B\r\n\r\nx\r\n--B--\r\n");
    assert_eq!(
      events.next(),
      Some(Ok(Event::PartStart(PartHead { bytes: b"" })))
    );
    assert_eq!(events.next(), Some(Ok(Event::Data(b"x"))));
    assert_eq!(events.consumed(), 8);
  }
  feed_all(&mut framer, b"\r", &[]);
  feed_all(&mut framer, b"\n--", &[]);
  feed_all(&mut framer, b"B--\r\n", &[Event::PartEnd, Event::End]);

  // The start of a possible delimiter at the input's end, behind the `Data`.
  let mut framer = Framer::with_scratch(b"B", [0u8; 0], 0).unwrap();
  {
    let mut events = framer.feed(b"--B\r\n\r\nx\r\n--");
    assert!(matches!(events.next(), Some(Ok(Event::PartStart(_)))));
    assert_eq!(events.next(), Some(Ok(Event::Data(b"x"))));
    assert_eq!(events.consumed(), 8);
  }
  feed_all(&mut framer, b"\r", &[]);
  feed_all(&mut framer, b"\n--B--\r\n", &[Event::PartEnd, Event::End]);

  // The bytes of a match broken behind a carry: content, handed out after it.
  let mut framer = Framer::with_scratch(b"B", [0u8; 0], 0).unwrap();
  feed_all(
    &mut framer,
    b"--B\r\n\r\nx\r",
    &[Event::PartStart(PartHead { bytes: b"" }), Event::Data(b"x")],
  );
  {
    let mut events = framer.feed(b"\n-y\r\n--B--\r\n");
    assert_eq!(events.next(), Some(Ok(Event::Data(b"\r"))));
    assert_eq!(events.consumed(), 0);
  }
  feed_all(&mut framer, b"\n", &[Event::Data(b"\n")]);
  feed_all(
    &mut framer,
    b"-y\r\n--B--\r\n",
    &[Event::Data(b"-y"), Event::PartEnd, Event::End],
  );
}

/// A body whose close line ends the input.
const CLOSED: &[u8] = b"--B\r\n\r\nx\r\n--B--\r\n";

/// Pulls `CLOSED` up to its close line's `PartEnd`, and drops the cursor there,
/// with `End` owed and nothing left unconsumed.
fn stop_before_the_owed_end(framer: &mut EitherFeed) {
  let mut events = framer.feed(CLOSED);
  assert!(matches!(events.next(), Some(Ok(Event::PartStart(_)))));
  assert_eq!(events.next(), Some(Ok(Event::Data(b"x"))));
  assert_eq!(events.next(), Some(Ok(Event::PartEnd)));
  assert_eq!(events.consumed(), CLOSED.len());
}

#[test]
fn an_end_owed_by_a_dropped_cursor_comes_from_an_empty_feed() {
  for mut framer in EitherFeed::both(b"B") {
    let feed = framer.name();
    stop_before_the_owed_end(&mut framer);
    let mut events = framer.feed(&[]);
    assert_eq!(events.next(), Some(Ok(Event::End)), "{feed}");
    assert_eq!(events.consumed(), 0, "{feed}");
    assert_eq!(events.next(), None, "{feed}");
    assert_eq!(events.consumed(), 0, "{feed}");
    assert_eq!(framer.finish().next(), None, "{feed}");
  }
}

#[test]
fn an_end_owed_by_a_dropped_cursor_comes_from_finish() {
  for mut framer in EitherFeed::both(b"B") {
    let feed = framer.name();
    stop_before_the_owed_end(&mut framer);
    let mut end = framer.finish();
    assert_eq!(end.next(), Some(Ok(Event::End)), "{feed}");
    assert_eq!(end.consumed(), 0, "{feed}");
    assert_eq!(end.next(), None, "{feed}");
  }
}

#[test]
fn a_suffix_offered_again_right_after_end_is_consumed_whole() {
  let body: &[u8] = b"--B\r\n\r\nx\r\n--B--\r\nEPILOGUE";
  for mut framer in EitherFeed::both(b"B") {
    let feed = framer.name();
    let mut fold = Fold::new();
    let consumed = {
      let mut events = framer.feed(body);
      while !fold.end {
        let event = events.next().unwrap();
        fold.apply(event);
      }
      events.consumed()
    };
    assert_eq!(&body[consumed..], b"EPILOGUE", "{feed}");
    let mut events = framer.feed(&body[consumed..]);
    assert_eq!(events.next(), None, "{feed}");
    assert_eq!(events.consumed(), b"EPILOGUE".len(), "{feed}");
  }
}

// ── consumed(), event by event ───────────────────────────────────────────────

/// A two-part body. Its offsets: the first head `A: 1\r\n` runs from 5 to 11,
/// `xy` from 13 to 15, the delimiter line from 15 to 22, the empty head's
/// blank line from 22 to 24, `z` from 24 to 25, the close line from 25 to 34,
/// and `EPI` from 34 to 37.
const TWO_PARTS: &[u8] = b"--B\r\nA: 1\r\n\r\nxy\r\n--B\r\n\r\nz\r\n--B--\r\nEPI";

#[test]
fn consumed_points_where_the_table_says_after_each_event() {
  for mut framer in EitherFeed::both(b"B") {
    let feed = framer.name();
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
      assert_eq!(events.next(), Some(Ok(event)), "{feed}");
      assert_eq!(events.consumed(), consumed, "{feed}, after {event:?}");
    }
    assert_eq!(events.next(), None, "{feed}");
    assert_eq!(
      events.consumed(),
      TWO_PARTS.len(),
      "{feed}: the epilogue, unread"
    );
    let mut end = framer.finish();
    assert_eq!(end.next(), None, "{feed}");
    assert_eq!(end.consumed(), 0, "{feed}: a finish() cursor has no input");
  }
}

#[test]
fn an_owed_end_does_not_move_consumed() {
  for mut framer in EitherFeed::both(b"B") {
    let feed = framer.name();
    {
      let mut events = framer.feed(TWO_PARTS);
      for _ in 0..6 {
        assert!(matches!(events.next(), Some(Ok(_))), "{feed}");
      }
      assert_eq!(events.consumed(), 34, "{feed}");
    }
    let mut events = framer.feed(b"EPI");
    assert_eq!(events.next(), Some(Ok(Event::End)), "{feed}");
    assert_eq!(events.consumed(), 0, "{feed}");
    assert_eq!(events.next(), None, "{feed}");
    assert_eq!(events.consumed(), 3, "{feed}");
  }
}

// A cursor dropped right after the `Data` in front of a committed delimiter has
// read that delimiter already. The contiguous feed keeps it read, so an empty
// feed, shorter than what that framer has read at its front, reads nothing. The
// discontiguous feed gives it back, and an empty input holds nothing to read.
// Either way the empty feed yields and consumes nothing, and the suffix offered
// again gives the same events.
#[test]
fn an_empty_feed_after_a_cursor_dropped_before_a_delimiter_reads_nothing() {
  for mut framer in EitherFeed::both(b"B") {
    let feed = framer.name();
    {
      let mut events = framer.feed(TWO_PARTS);
      assert_eq!(
        events.next(),
        Some(Ok(Event::PartStart(PartHead { bytes: b"A: 1\r\n" }))),
        "{feed}"
      );
      assert_eq!(events.next(), Some(Ok(Event::Data(b"xy"))), "{feed}");
      assert_eq!(events.consumed(), 15, "{feed}");
    }
    {
      let mut empty = framer.feed(&[]);
      assert_eq!(empty.next(), None, "{feed}");
      assert_eq!(empty.consumed(), 0, "{feed}");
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
      assert_eq!(events.next(), Some(Ok(event)), "{feed}");
      assert_eq!(events.consumed(), consumed, "{feed}, after {event:?}");
    }
    assert_eq!(events.next(), None, "{feed}");
    assert_eq!(events.consumed(), TWO_PARTS.len() - 15, "{feed}");
  }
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

// The discontiguous feed consumes those bytes, and the match carries on in the
// next input.
#[test]
fn a_discontiguous_preamble_ending_in_a_delimiter_prefix_is_consumed_whole() {
  let mut framer = Framer::with_scratch(SEP, [0u8; 8], 8).unwrap();
  {
    let mut events = framer.feed(b"pre\r\n--S");
    assert_eq!(events.next(), None);
    assert_eq!(events.consumed(), 8);
  }
  let mut events = framer.feed(b"EP\r\n\r\nx\r\n--SEP--\r\n");
  let expected: [(Event<'_>, usize); 4] = [
    (Event::PartStart(PartHead { bytes: b"" }), 6),
    (Event::Data(b"x"), 7),
    (Event::PartEnd, 18),
    (Event::End, 18),
  ];
  for (event, consumed) in expected {
    assert_eq!(events.next(), Some(Ok(event)));
    assert_eq!(events.consumed(), consumed, "after {event:?}");
  }
  assert_eq!(events.next(), None);
}

// Bytes an input ended on that may begin `CRLF --boundary` are the carry. When
// the next input shows they are content, they come first, borrowed from the
// delimiter the framer stores, and `consumed()` does not move for them.
#[test]
fn a_carry_that_proves_to_be_content_comes_first_and_moves_nothing() {
  let mut framer = Framer::with_scratch(b"B", [0u8; 8], 8).unwrap();
  let stored = framer.core.stored.as_ptr_range();
  {
    let mut events = framer.feed(b"--B\r\n\r\nx\r\n-");
    assert_eq!(
      events.next(),
      Some(Ok(Event::PartStart(PartHead { bytes: b"" })))
    );
    assert_eq!(events.consumed(), 7);
    assert_eq!(events.next(), Some(Ok(Event::Data(b"x"))));
    assert_eq!(events.consumed(), 8);
    assert_eq!(events.next(), None);
    assert_eq!(events.consumed(), 11, "the held CRLF - is consumed");
  }
  let mut events = framer.feed(b"y\r\n--B--\r\n");
  let Some(Ok(Event::Data(carry))) = events.next() else {
    panic!("no carry");
  };
  assert_eq!(carry, b"\r\n-");
  assert!(
    stored.contains(&carry.as_ptr()),
    "borrowed from the delimiter"
  );
  assert_eq!(events.consumed(), 0);
  let expected: [(Event<'_>, usize); 3] = [
    (Event::Data(b"y"), 1),
    (Event::PartEnd, 10),
    (Event::End, 10),
  ];
  for (event, consumed) in expected {
    assert_eq!(events.next(), Some(Ok(event)));
    assert_eq!(events.consumed(), consumed, "after {event:?}");
  }
  assert_eq!(events.next(), None);
  assert_eq!(events.consumed(), 10);
}

// At a part's first content byte the head's blank line stands in for the
// delimiter's CRLF, so a carry there is a prefix of the dash-boundary alone,
// and that is what comes back when it proves to be content.
#[test]
fn a_carry_at_a_content_start_is_a_prefix_of_the_dash_boundary() {
  let mut framer = Framer::with_scratch(b"B", [0u8; 8], 8).unwrap();
  {
    let mut events = framer.feed(b"--B\r\n\r\n--");
    assert_eq!(
      events.next(),
      Some(Ok(Event::PartStart(PartHead { bytes: b"" })))
    );
    assert_eq!(events.next(), None);
    assert_eq!(events.consumed(), 9);
  }
  let mut events = framer.feed(b"x\r\n--B--\r\n");
  let expected: [(Event<'_>, usize); 4] = [
    (Event::Data(b"--"), 0),
    (Event::Data(b"x"), 1),
    (Event::PartEnd, 10),
    (Event::End, 10),
  ];
  for (event, consumed) in expected {
    assert_eq!(events.next(), Some(Ok(event)));
    assert_eq!(events.consumed(), consumed, "after {event:?}");
  }
  assert_eq!(events.next(), None);
}

/// A body whose one part's content opens with the longest proper prefix of
/// the 70-byte boundary's dash-boundary, 71 bytes, and later holds the longest
/// proper prefix of its delimiter, 73 bytes. Each is broken by the byte behind
/// it. Answers the body, the content, and where each prefix ends.
fn longest_prefixes() -> (Buf<320>, Buf<160>, usize, usize) {
  let mut dash = Buf::<80>::new();
  dash.push(b"--").push(LONG);
  let prefix = &dash.as_slice()[..dash.len - 1];
  let mut content = Buf::<160>::new();
  content.push(prefix).push(b"x\r\n").push(prefix).push(b"y");
  let mut body = Buf::<320>::new();
  body.push(b"--").push(LONG).push(b"\r\n\r\n");
  let line_start = body.len + prefix.len();
  let crlf = line_start + 3 + prefix.len();
  body
    .push(content.as_slice())
    .push(b"\r\n--")
    .push(LONG)
    .push(b"--\r\n");
  (body, content, line_start, crlf)
}

// The longest carries of the 70-byte boundary, 71 bytes at a content start and
// 73 bytes anywhere else, are handed out whole when they prove to be content.
#[test]
fn the_longest_carries_are_handed_out_whole() {
  let (body, content, line_start, crlf) = longest_prefixes();
  let body = body.as_slice();
  for (cut, carry) in [
    (line_start, &body[76..line_start]),
    (crlf, &body[line_start + 1..crlf]),
  ] {
    let mut framer = Framer::with_scratch(LONG, [0u8; 0], 0).unwrap();
    let mut fold = Fold::new();
    assert_eq!(drain(&mut framer.feed(&body[..cut]), &mut fold), cut);
    let mut events = framer.feed(&body[cut..]);
    assert_eq!(events.next(), Some(Ok(Event::Data(carry))));
    assert_eq!(events.consumed(), 0);
    fold.apply(Ok(Event::Data(carry)));
    drain(&mut events, &mut fold);
    drain(&mut framer.finish(), &mut fold);
    assert_eq!(fold.count, 1);
    assert_eq!(fold.content(0), content.as_slice());
    assert!(fold.end);
  }
  assert_eq!(crlf - line_start - 1, 73, "the longest CRLF carry");
  assert_eq!(line_start - 76, 71, "the longest line-start carry");
}

// The same body cut into one, two or three pieces at every point, in both
// feeds, so that each carry straddles every split point.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn the_longest_carries_straddle_every_split_point_in_both_feeds() {
  let (body, content, ..) = longest_prefixes();
  let body = body.as_slice();
  let reference = fold_whole(LONG, 0, body);
  assert_eq!(reference.count, 1);
  assert_eq!(reference.content(0), content.as_slice());
  assert!(reference.end);
  every_split_folds_alike(LONG, 0, body, &reference, &mut []);
}

// After an error, the cursor's `consumed()` stays where the call that failed
// found it.
#[test]
fn consumed_does_not_move_on_an_error() {
  for mut framer in EitherFeed::both(SEP) {
    let feed = framer.name();
    let mut events = framer.feed(b"--SEP\r\n\r\nab\r\n--SEP JUNK");
    assert!(
      matches!(events.next(), Some(Ok(Event::PartStart(_)))),
      "{feed}"
    );
    assert_eq!(events.consumed(), 9, "{feed}");
    assert_eq!(events.next(), Some(Ok(Event::Data(b"ab"))), "{feed}");
    assert_eq!(events.consumed(), 11, "{feed}");
    assert_eq!(
      events.next(),
      Some(Err(MultipartError::MalformedDelimiter)),
      "{feed}"
    );
    assert_eq!(events.consumed(), 11, "{feed}");
    assert_eq!(events.next(), None, "{feed}");
  }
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
    for mut framer in EitherFeed::both(b"B") {
      let feed = framer.name();
      let mut fold = Fold::new();
      let consumed = drain(&mut framer.feed(body), &mut fold);
      assert!(fold.end, "{feed}: {}", body.escape_ascii());
      assert_eq!(consumed, body.len(), "{feed}: {}", body.escape_ascii());
      let later: &[u8] = b"--B\r\n\r\nmore\r\n";
      let mut events = framer.feed(later);
      assert_eq!(events.next(), None, "{feed}");
      assert_eq!(events.consumed(), later.len(), "{feed}");
      // And `finish()` after `End` yields nothing: no `Unterminated`.
      assert_eq!(framer.finish().next(), None, "{feed}");
    }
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

// The discontiguous feed reads the same padding in 128-byte inputs, each
// consumed whole: past the boundary, nothing is held but the line's state.
#[test]
fn a_discontiguous_caller_reads_10_000_bytes_of_padding_in_128_byte_inputs() {
  let mut whole = Buf::<10_100>::new();
  whole.push(b"--B\r\n\r\na\r\n--B");
  for _ in 0..10_000 {
    whole.push(b" ");
  }
  whole.push(b"\r\n\r\nb\r\n--B--\r\n");
  let mut framer = Framer::with_scratch(b"B", [0u8; 8], 8).unwrap();
  let mut fold = Fold::new();
  for piece in whole.as_slice().chunks(128) {
    assert_eq!(drain(&mut framer.feed(piece), &mut fold), piece.len());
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
#[cfg_attr(miri, ignore = "corpus-sized")]
fn an_empty_feed_consumes_nothing_and_changes_nothing_in_the_discontiguous_feed() {
  let mut scratch = [0u8; ROOMY];
  for row in ROWS {
    for chunk in [1, 3] {
      let mut framer =
        Framer::with_scratch(row.boundary, &mut scratch[..row.max_head], row.max_head).unwrap();
      let mut fold = Fold::new();
      for piece in row.body.chunks(chunk) {
        let mut empty = framer.feed(&[]);
        assert_eq!(empty.next(), None);
        assert_eq!(empty.consumed(), 0);
        drain(&mut framer.feed(piece), &mut fold);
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
  for mut framer in EitherFeed::both(SEP) {
    let feed = framer.name();
    let mut fold = Fold::new();
    drain(&mut framer.feed(b"--SEP\r\n--SEP: x\r\n\r\n"), &mut fold);
    assert_eq!(fold.error, Some(MultipartError::BoundaryInHead), "{feed}");
    let mut late = framer.feed(b"z\r\n--SEP--\r\n");
    assert_eq!(late.next(), None, "{feed}");
    assert_eq!(late.consumed(), 0, "{feed}");
    assert_eq!(framer.finish().next(), None, "{feed}");
  }
}

// A feed after `finish()` reads none of its input and consumes
// nothing. It yields an `End` a dropped cursor left owed, and nothing else.
#[test]
fn a_feed_after_finish_yields_only_an_owed_end() {
  for mut framer in EitherFeed::both(b"B") {
    let feed = framer.name();
    let mut fold = Fold::new();
    drain(&mut framer.feed(b"--B\r\n\r\nx\r\n--B--"), &mut fold);
    assert_eq!(framer.finish().next(), Some(Ok(Event::PartEnd)), "{feed}");
    let mut late = framer.feed(b"x");
    assert_eq!(late.next(), Some(Ok(Event::End)), "{feed}");
    assert_eq!(late.consumed(), 0, "{feed}");
    assert_eq!(late.next(), None, "{feed}");
    assert_eq!(late.consumed(), 0, "{feed}");
    assert_eq!(framer.finish().next(), None, "{feed}");
    // After `End`, by `finish()` or a feed, a feed reads nothing, empty or not.
    for input in [b"".as_slice(), b"--B\r\n"] {
      let mut late = framer.feed(input);
      assert_eq!(late.next(), None, "{feed}");
      assert_eq!(late.consumed(), 0, "{feed}");
    }
  }
}

#[test]
fn a_feed_after_an_unpulled_finish_changes_nothing() {
  for mut framer in EitherFeed::both(b"B") {
    let feed = framer.name();
    let mut fold = Fold::new();
    drain(&mut framer.feed(b"--B\r\n\r\nx\r\n--B--"), &mut fold);
    framer.finish();
    let mut late = framer.feed(b"\r\n");
    assert_eq!(late.next(), None, "{feed}");
    assert_eq!(late.consumed(), 0, "{feed}");
    drain(&mut framer.finish(), &mut fold);
    check(
      &fold,
      &[(b"", b"x")],
      Ending::End,
      format_args!("{feed}, finish() again"),
    );
  }
}

#[test]
fn after_unterminated_nothing_is_yielded() {
  for mut framer in EitherFeed::both(b"B") {
    let feed = framer.name();
    let mut fold = Fold::new();
    drain(&mut framer.feed(b"--B\r\n\r\nx"), &mut fold);
    assert_eq!(
      framer.finish().next(),
      Some(Err(MultipartError::Unterminated)),
      "{feed}"
    );
    let mut late = framer.feed(b"\r\n--B--\r\n");
    assert_eq!(late.next(), None, "{feed}");
    assert_eq!(late.consumed(), 0, "{feed}");
    assert_eq!(framer.finish().next(), None, "{feed}");
  }
}

// ── The head's accessors ─────────────────────────────────────────────────────

/// A head holding every kind of line the framer must surface raw.
const RAW_HEAD: &[u8] = b"A: x\ny\r\nB: \0\r\n continued\r\nX: a\r\r\n\r\r\nno colon\r\n\
                          content-TYPE: text/plain\r\nContent-Type: second\r\n";

/// Checks that `head` is [`RAW_HEAD`], line by line and field by field.
fn check_raw_head(head: PartHead<'_>, feed: &str) {
  assert_eq!(head.bytes, RAW_HEAD, "{feed}");
  assert_eq!(head.len(), RAW_HEAD.len(), "{feed}");
  assert!(!head.is_empty(), "{feed}");
  let mut fields = head.fields();
  assert_eq!(fields.next(), Some(b"A: x\ny".as_slice()), "{feed}");
  assert_eq!(fields.next(), Some(b"B: \0".as_slice()), "{feed}");
  assert_eq!(fields.next(), Some(b" continued".as_slice()), "{feed}");
  assert_eq!(fields.next(), Some(b"X: a\r".as_slice()), "{feed}");
  assert_eq!(fields.next(), Some(b"\r".as_slice()), "{feed}");
  assert_eq!(fields.next(), Some(b"no colon".as_slice()), "{feed}");
  assert_eq!(
    fields.next(),
    Some(b"content-TYPE: text/plain".as_slice()),
    "{feed}"
  );
  assert_eq!(
    fields.next(),
    Some(b"Content-Type: second".as_slice()),
    "{feed}"
  );
  assert_eq!(fields.next(), None, "{feed}");
  assert_eq!(head.header(b"a"), Some(b" x\ny".as_slice()), "{feed}");
  assert_eq!(head.header(b"B"), Some(b" \0".as_slice()), "{feed}");
  assert_eq!(head.header(b"x"), Some(b" a\r".as_slice()), "{feed}");
  assert_eq!(
    head.header(b"Content-Type"),
    Some(b" text/plain".as_slice()),
    "{feed}: the first of two, compared case-insensitively"
  );
  assert_eq!(head.header(b"no colon"), None, "{feed}");
  assert_eq!(head.header(b" continued"), None, "{feed}");
  assert_eq!(head.header(b"C"), None, "{feed}");
}

#[test]
fn a_head_is_handed_over_as_its_raw_lines() {
  let mut body = Buf::<160>::new();
  body.push(b"--SEP\r\n").push(RAW_HEAD).push(b"\r\nz");
  for mut framer in EitherFeed::both(SEP) {
    let feed = framer.name();
    let mut events = framer.feed(body.as_slice());
    let Some(Ok(Event::PartStart(head))) = events.next() else {
      panic!("{feed}: no PartStart");
    };
    check_raw_head(head, feed);
  }
}

// A head that runs past an input's end is held in the scratch, and handed over
// from there whole: the same raw lines, whatever inputs they came in.
#[test]
fn a_head_held_in_the_scratch_is_handed_over_as_its_raw_lines() {
  let mut body = Buf::<160>::new();
  body.push(b"--SEP\r\n").push(RAW_HEAD).push(b"\r\nz");
  let body = body.as_slice();
  for cut in [8, 20, 7 + RAW_HEAD.len(), 8 + RAW_HEAD.len()] {
    let mut framer = Framer::with_scratch(SEP, [0u8; 128], RAW_HEAD.len()).unwrap();
    let scratch = framer.scratch.as_ptr_range();
    {
      let mut events = framer.feed(&body[..cut]);
      assert_eq!(events.next(), None, "cut at {cut}");
      assert_eq!(events.consumed(), cut, "cut at {cut}");
    }
    let mut events = framer.feed(&body[cut..]);
    let Some(Ok(Event::PartStart(head))) = events.next() else {
      panic!("cut at {cut}: no PartStart");
    };
    assert!(
      scratch.contains(&head.bytes.as_ptr()),
      "cut at {cut}: borrowed from the scratch"
    );
    check_raw_head(head, "held");
  }
}

// Every head the discontiguous feed hands out comes out of its scratch, one
// that arrives whole in one input too, while the contiguous feed's head borrows
// its input. The bytes, and so the lines, are the same.
#[test]
fn a_discontiguous_head_comes_out_of_the_scratch_even_when_it_arrives_whole() {
  fn inside(range: &Range<*const u8>, bytes: &[u8]) -> bool {
    let at = bytes.as_ptr_range();
    range.start <= at.start && at.end <= range.end
  }
  let body: &[u8] = b"--B\r\nX: y\r\n\r\n--B--\r\n";
  let mut framer = Framer::with_scratch(b"B", [0u8; 6], 6).unwrap();
  let scratch = framer.scratch.as_ptr_range();
  {
    let mut events = framer.feed(body);
    let Some(Ok(Event::PartStart(head))) = events.next() else {
      panic!("discontiguous: no PartStart");
    };
    assert_eq!(head.bytes, b"X: y\r\n");
    assert!(inside(&scratch, head.bytes), "the head borrows the scratch");
    let field = head.fields().next().unwrap();
    assert_eq!(field, b"X: y");
    assert!(
      inside(&scratch, field),
      "its first field borrows the scratch"
    );
  }
  let mut framer = Framer::new(b"B", 6).unwrap();
  let mut events = framer.feed(body);
  let Some(Ok(Event::PartStart(head))) = events.next() else {
    panic!("contiguous: no PartStart");
  };
  assert_eq!(head.bytes, b"X: y\r\n");
  assert!(
    inside(&body.as_ptr_range(), head.bytes),
    "the head borrows the input"
  );
}

#[test]
fn an_empty_head_has_no_lines() {
  for mut framer in EitherFeed::both(SEP) {
    let feed = framer.name();
    let mut events = framer.feed(b"--SEP\r\n\r\nz");
    let Some(Ok(Event::PartStart(head))) = events.next() else {
      panic!("{feed}: no PartStart");
    };
    assert_eq!(head.len(), 0, "{feed}");
    assert!(head.is_empty(), "{feed}");
    assert_eq!(head.fields().next(), None, "{feed}");
    assert_eq!(head.header(b"Content-Type"), None, "{feed}");
  }
}

// ── The scratch ──────────────────────────────────────────────────────────────

// A head of exactly the bound fills a scratch of exactly the bound, with its
// blank line's CR at the end of one input and its LF at the start of the next.
// The CR waits outside the scratch until the LF says it is the blank line's.
#[test]
fn a_head_of_exactly_the_bound_fits_a_scratch_of_exactly_the_bound() {
  let pieces: [&[u8]; 3] = [b"--SEP\r\nX: y\r\n", b"\r", b"\nz\r\n--SEP--\r\n"];
  let mut framer = Framer::with_scratch(SEP, [0u8; 6], 6).unwrap();
  let mut fold = Fold::new();
  for piece in pieces {
    assert_eq!(drain(&mut framer.feed(piece), &mut fold), piece.len());
  }
  drain(&mut framer.finish(), &mut fold);
  check(
    &fold,
    &[(b"X: y\r\n", b"z")],
    Ending::End,
    format_args!("a 6-byte head, a 6-byte scratch"),
  );
  // And one byte over the bound is refused, never truncated.
  let mut framer = Framer::with_scratch(SEP, [0u8; 5], 5).unwrap();
  let mut fold = Fold::new();
  for piece in pieces {
    drain(&mut framer.feed(piece), &mut fold);
  }
  drain(&mut framer.finish(), &mut fold);
  check(
    &fold,
    &[],
    Ending::Fail(0, MultipartError::HeadTooLarge),
    format_args!("a 6-byte head, a 5-byte scratch"),
  );
}

// A CR that begins a head line at the end of one input is one of the head's
// bytes once the next input shows a byte that is not an LF behind it: it joins
// the scratch ahead of that input's bytes.
#[test]
fn a_cr_that_begins_a_head_line_at_an_input_end_joins_the_head() {
  let mut framer = Framer::with_scratch(SEP, [0u8; 9], 9).unwrap();
  {
    let mut events = framer.feed(b"--SEP\r\nA: 1\r\n\r");
    assert_eq!(events.next(), None);
    assert_eq!(events.consumed(), 14);
  }
  let mut events = framer.feed(b"\r\n\r\nz\r\n--SEP--\r\n");
  let expected: [(Event<'_>, usize); 4] = [
    (
      Event::PartStart(PartHead {
        bytes: b"A: 1\r\n\r\r\n",
      }),
      4,
    ),
    (Event::Data(b"z"), 5),
    (Event::PartEnd, 16),
    (Event::End, 16),
  ];
  for (event, consumed) in expected {
    assert_eq!(events.next(), Some(Ok(event)));
    assert_eq!(events.consumed(), consumed, "after {event:?}");
  }
  assert_eq!(events.next(), None);
}

// An empty scratch, with a bound of 0, admits the empty head alone, however the
// body is cut, and refuses any other at its first byte.
#[test]
fn an_empty_scratch_admits_only_an_empty_head() {
  let rows: [(&[u8], &[Part], Ending); 2] = [
    (b"--B\r\n\r\nz\r\n--B--\r\n", &[(b"", b"z")], Ending::End),
    (
      b"--B\r\nX\r\n\r\nz\r\n--B--\r\n",
      &[],
      Ending::Fail(0, MultipartError::HeadTooLarge),
    ),
  ];
  let mut fold = Fold::new();
  for (body, parts, ending) in rows {
    for_each_split(body.len(), |cuts| {
      let mut framer = Framer::with_scratch(b"B", [0u8; 0], 0).unwrap();
      fold_discontiguous(&mut framer, body, cuts, &mut fold);
      check(
        &fold,
        parts,
        ending,
        format_args!("cut at {cuts:?}: {}", body.escape_ascii()),
      );
    });
  }
}

#[test]
fn a_max_head_longer_than_the_scratch_is_refused() {
  assert_eq!(
    Framer::with_scratch(b"B", [0u8; 8], 9).err(),
    Some(MultipartError::ScratchTooShort)
  );
  assert_eq!(
    Framer::with_scratch(b"B", [0u8; 0], 1).err(),
    Some(MultipartError::ScratchTooShort)
  );
  assert!(Framer::with_scratch(b"B", [0u8; 8], 8).is_ok());
  assert!(Framer::with_scratch(b"B", [0u8; 0], 0).is_ok());
  // The boundary is checked as `new` checks it, and first.
  assert_eq!(
    Framer::with_scratch(b"a ", [0u8; 8], 9).err(),
    Some(MultipartError::InvalidBoundary)
  );
  let mut slice = [0u8; 4];
  assert_eq!(
    Framer::with_scratch(b"B", &mut slice[..], 5).err(),
    Some(MultipartError::ScratchTooShort)
  );
}

/// A test-only scratch that breaks the same-slice rule: its `n`th call to
/// `as_mut` gives `lens[n]` bytes, and every call past the end of `lens` gives
/// the last. The first call is the one `with_scratch` measures, and every
/// `feed` and `finish` makes one more.
struct Fickle {
  bytes: [u8; 32],
  lens: &'static [usize],
  calls: usize,
}

impl Fickle {
  fn new(lens: &'static [usize]) -> Self {
    Self {
      bytes: [0; 32],
      lens,
      calls: 0,
    }
  }
}

impl AsMut<[u8]> for Fickle {
  fn as_mut(&mut self) -> &mut [u8] {
    let len = self.lens[self.calls.min(self.lens.len() - 1)];
    self.calls += 1;
    &mut self.bytes[..len]
  }
}

// A scratch that comes back shorter than `max_head` is refused with a terminal
// error, never a panic, by the first feed over it, before that feed reads a
// byte: here one whose head would run past its end, and then one whose head
// was held from an earlier input. Neither refused feed consumes anything, and
// nothing is yielded after the error.
#[test]
fn a_scratch_that_comes_back_shorter_is_a_terminal_error() {
  let mut framer = Framer::with_scratch(SEP, Fickle::new(&[32, 4]), 32).unwrap();
  {
    let mut events = framer.feed(b"--SEP\r\nX-Long: 12");
    assert_eq!(events.next(), Some(Err(MultipartError::ScratchShrank)));
    assert_eq!(events.consumed(), 0);
    assert_eq!(events.next(), None);
  }
  let mut late = framer.feed(b"345\r\n\r\nz\r\n--SEP--\r\n");
  assert_eq!(late.next(), None);
  assert_eq!(late.consumed(), 0);
  assert_eq!(framer.finish().next(), None);

  let mut framer = Framer::with_scratch(SEP, Fickle::new(&[32, 32, 4]), 32).unwrap();
  {
    let mut events = framer.feed(b"--SEP\r\nX-Long: 12");
    assert_eq!(events.next(), None);
    assert_eq!(events.consumed(), 17);
  }
  let mut events = framer.feed(b"345\r\n\r\nz\r\n--SEP--\r\n");
  assert_eq!(events.next(), Some(Err(MultipartError::ScratchShrank)));
  assert_eq!(events.consumed(), 0);
  assert_eq!(events.next(), None);
}

// A scratch that comes back one byte short is refused though the head would
// fit what is left, so no head byte is kept in the shorter slice or handed out
// of it. Shorter from the first feed on, that feed is refused before it reads
// a byte. Shorter from the second, the first byte of the head stays where the
// first feed kept it, and the second feed is refused before the rest joins it.
#[test]
fn a_scratch_one_byte_short_is_refused_though_the_head_would_fit() {
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 7]), 8).unwrap();
  {
    let mut events = framer.feed(b"--B\r\nX");
    assert_eq!(events.next(), Some(Err(MultipartError::ScratchShrank)));
    assert_eq!(events.consumed(), 0);
    assert_eq!(events.next(), None);
  }
  {
    let mut late = framer.feed(b": y\r\n\r\n");
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 0);
  }
  assert_eq!(framer.finish().next(), None);

  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 7]), 8).unwrap();
  {
    let mut events = framer.feed(b"--B\r\nX");
    assert_eq!(events.next(), None);
    assert_eq!(events.consumed(), 6);
  }
  {
    let mut events = framer.feed(b": y\r\n\r\n");
    assert_eq!(events.next(), Some(Err(MultipartError::ScratchShrank)));
    assert_eq!(events.consumed(), 0);
    assert_eq!(events.next(), None);
  }
  assert_eq!(framer.finish().next(), None);
}

// A CR at a head line's start that ends an input is kept out of the scratch
// until the next input's first byte says it is a head byte. A scratch that
// comes back shorter while that CR and the head before it are held is refused
// before the next input is read, so the CR never goes in.
#[test]
fn a_scratch_that_shrinks_under_a_held_cr_is_a_terminal_error() {
  let mut framer = Framer::with_scratch(SEP, Fickle::new(&[9, 9, 6]), 9).unwrap();
  {
    let mut events = framer.feed(b"--SEP\r\nA: 1\r\n\r");
    assert_eq!(events.next(), None);
    assert_eq!(events.consumed(), 14);
  }
  let mut events = framer.feed(b"X: 2\r\n\r\nz\r\n--SEP--\r\n");
  assert_eq!(events.next(), Some(Err(MultipartError::ScratchShrank)));
  assert_eq!(events.consumed(), 0);
  assert_eq!(events.next(), None);
}

// A shorter slice is refused by the first feed over it, before that feed reads
// a byte, though this body's head never runs past an input's end.
#[test]
fn a_scratch_that_comes_back_shorter_is_refused_though_no_head_straddles() {
  let mut framer = Framer::with_scratch(SEP, Fickle::new(&[32, 0]), 32).unwrap();
  let mut fold = Fold::new();
  assert_eq!(
    drain(
      &mut framer.feed(b"--SEP\r\nA: b\r\n\r\nz\r\n--SEP--\r\n"),
      &mut fold,
    ),
    0
  );
  drain(&mut framer.finish(), &mut fold);
  check(
    &fold,
    &[],
    Ending::Fail(0, MultipartError::ScratchShrank),
    format_args!("a scratch of 0 bytes, refused before it is read"),
  );
}

// A scratch that shrinks while the framer is in a part's content, with no head
// held, is refused by the next feed, before it reads a byte: one holding the
// rest of a body that needs no scratch at all, and an empty one alike.
#[test]
fn a_scratch_that_shrinks_in_content_is_refused_by_the_next_feed() {
  for rest in [b"\r\n--SEP--\r\n".as_slice(), b""] {
    let how = rest.escape_ascii();
    let mut framer = Framer::with_scratch(SEP, Fickle::new(&[32, 32, 31]), 32).unwrap();
    {
      let mut events = framer.feed(b"--SEP\r\nA: b\r\n\r\nz");
      assert_eq!(
        events.next(),
        Some(Ok(Event::PartStart(PartHead { bytes: b"A: b\r\n" })))
      );
      assert_eq!(events.next(), Some(Ok(Event::Data(b"z"))));
      assert_eq!(events.next(), None);
      assert_eq!(events.consumed(), 16);
    }
    {
      let mut events = framer.feed(rest);
      assert_eq!(
        events.next(),
        Some(Err(MultipartError::ScratchShrank)),
        "{how}"
      );
      assert_eq!(events.consumed(), 0, "{how}");
      assert_eq!(events.next(), None, "{how}");
    }
    {
      let mut late = framer.feed(b"\r\n--SEP--\r\n");
      assert_eq!(late.next(), None, "{how}");
      assert_eq!(late.consumed(), 0, "{how}");
    }
    assert_eq!(framer.finish().next(), None, "{how}");
  }
}

// An empty feed after a cursor dropped with a delimiter read behind its last
// event yields nothing over a whole scratch. Over a scratch that has shrunk it
// is refused all the same, so the shrink cannot pass unseen: a scratch that
// comes back whole for the next feed finds the body already ended in the error.
#[test]
fn an_empty_feed_after_a_dropped_cursor_is_refused_over_a_shrunken_scratch() {
  // Measured at 1 byte and fed with 1, then 0 for the empty feed, then 1 again.
  let body: &[u8] = b"--B\r\n\r\nx\r\n--B--\r\n";
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[1, 1, 0, 1]), 1).unwrap();
  {
    let mut events = framer.feed(body);
    assert_eq!(
      events.next(),
      Some(Ok(Event::PartStart(PartHead { bytes: b"" })))
    );
    assert_eq!(events.next(), Some(Ok(Event::Data(b"x"))));
    assert_eq!(events.consumed(), 8);
  }
  {
    let mut empty = framer.feed(&[]);
    assert_eq!(empty.next(), Some(Err(MultipartError::ScratchShrank)));
    assert_eq!(empty.consumed(), 0);
    assert_eq!(empty.next(), None);
  }
  {
    let mut restored = framer.feed(&body[8..]);
    assert_eq!(restored.next(), None);
    assert_eq!(restored.consumed(), 0);
  }
  assert_eq!(framer.finish().next(), None);

  // The same with a two-part body's delimiter read ahead.
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 7]), 8).unwrap();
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
    assert_eq!(empty.next(), Some(Err(MultipartError::ScratchShrank)));
    assert_eq!(empty.consumed(), 0);
    assert_eq!(empty.next(), None);
  }
  {
    let mut late = framer.feed(&TWO_PARTS[15..]);
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 0);
  }
  assert_eq!(framer.finish().next(), None);
}

// An `End` that a dropped cursor left owed comes first, from a feed over a
// scratch that has since shrunk. Nothing after `End` is read, so nothing there
// is refused: that feed and every later one consume their input whole, unread.
#[test]
fn an_owed_end_is_not_refused_over_a_shrunken_scratch() {
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 0]), 8).unwrap();
  {
    let mut events = framer.feed(CLOSED);
    assert_eq!(
      events.next(),
      Some(Ok(Event::PartStart(PartHead { bytes: b"" })))
    );
    assert_eq!(events.next(), Some(Ok(Event::Data(b"x"))));
    assert_eq!(events.next(), Some(Ok(Event::PartEnd)));
    assert_eq!(events.consumed(), CLOSED.len());
  }
  {
    let mut events = framer.feed(b"EPI");
    assert_eq!(events.next(), Some(Ok(Event::End)));
    assert_eq!(events.consumed(), 0);
    assert_eq!(events.next(), None);
    assert_eq!(events.consumed(), 3);
  }
  {
    let mut late = framer.feed(b"--B\r\n");
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 5);
  }
  assert_eq!(framer.finish().next(), None);
}

// `finish()` over a scratch that has shrunk is refused before it resolves the
// end of the body: a close line that ends on its padding is not proven, and a
// body cut short is not called `Unterminated`. A feed after it reads nothing,
// and is not refused.
#[test]
fn finish_over_a_shrunken_scratch_is_refused_before_it_resolves_the_end() {
  // Measured at 1 byte and fed with 1, then 0 from `finish()` on.
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[1, 1, 0]), 1).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(b"--B--"), &mut fold), 5);
  {
    let mut end = framer.finish();
    assert_eq!(end.next(), Some(Err(MultipartError::ScratchShrank)));
    assert_eq!(end.consumed(), 0);
    assert_eq!(end.next(), None);
  }
  {
    let mut late = framer.feed(b"\r\n");
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 0);
  }
  assert_eq!(framer.finish().next(), None);

  let bodies: [(&[u8], usize); 2] = [(b"--B\r\n\r\nx", 8), (b"--B\r\n\r\nx\r\n--B--", 15)];
  for (body, consumed) in bodies {
    let how = body.escape_ascii();
    let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 0]), 8).unwrap();
    let mut fold = Fold::new();
    assert_eq!(drain(&mut framer.feed(body), &mut fold), consumed, "{how}");
    assert_eq!(
      framer.finish().next(),
      Some(Err(MultipartError::ScratchShrank)),
      "{how}"
    );
  }
}

// An `End` left owed behind the `PartEnd` that `finish()` proved still comes
// first over a scratch that has since shrunk, from a second `finish()` or from a
// feed after the first. A feed after `finish()` reads and resolves nothing, so
// it is not refused even while the body is still open, though a second
// `finish()` there is.
#[test]
fn an_owed_end_and_a_feed_after_finish_are_not_refused_over_a_shrunken_scratch() {
  let closing: &[u8] = b"--B\r\n\r\nx\r\n--B--";
  // Whole for the feed and the first `finish()`, then 0.
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 8, 0]), 8).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(closing), &mut fold), 15);
  assert_eq!(framer.finish().next(), Some(Ok(Event::PartEnd)));
  {
    let mut end = framer.finish();
    assert_eq!(end.next(), Some(Ok(Event::End)));
    assert_eq!(end.consumed(), 0);
    assert_eq!(end.next(), None);
  }
  {
    let mut late = framer.feed(b"x");
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 0);
  }

  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 8, 0]), 8).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(closing), &mut fold), 15);
  assert_eq!(framer.finish().next(), Some(Ok(Event::PartEnd)));
  {
    let mut late = framer.feed(b"x");
    assert_eq!(late.next(), Some(Ok(Event::End)));
    assert_eq!(late.consumed(), 0);
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 0);
  }
  assert_eq!(framer.finish().next(), None);

  // A `finish()` that is never pulled leaves the body open.
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 8, 0]), 8).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(b"--B\r\n\r\nx"), &mut fold), 8);
  framer.finish();
  {
    let mut late = framer.feed(b"\r\n--B--\r\n");
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 0);
  }
  assert_eq!(
    framer.finish().next(),
    Some(Err(MultipartError::ScratchShrank))
  );
}

// A shrink that a `finish()` saw is owed even when that cursor is dropped
// unpulled: the next `finish()` answers it first, though its own slice has
// grown back, and resolves nothing.
#[test]
fn a_shrink_seen_by_an_unpulled_finish_is_answered_by_the_next_finish() {
  // Measured at 1 byte and fed with 1, then 0 for the first `finish()`, then 1.
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[1, 1, 0, 1]), 1).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(b"--B--"), &mut fold), 5);
  framer.finish();
  {
    let mut end = framer.finish();
    assert_eq!(end.next(), Some(Err(MultipartError::ScratchShrank)));
    assert_eq!(end.consumed(), 0);
    assert_eq!(end.next(), None);
  }
  assert_eq!(framer.finish().next(), None);
}

// A shrink that a feed saw is owed even when that cursor is dropped unpulled:
// the next feed answers it first, though its own slice has grown back, and
// reads none of its input.
#[test]
fn a_shrink_seen_by_an_unpulled_feed_is_answered_by_the_next_feed() {
  // Whole for the first feed, 7 bytes for the second, whole again after.
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 7, 8]), 8).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(b"--B\r\n\r\nx"), &mut fold), 8);
  framer.feed(b"\r\n--B");
  {
    let mut events = framer.feed(b"\r\n--B--\r\n");
    assert_eq!(events.next(), Some(Err(MultipartError::ScratchShrank)));
    assert_eq!(events.consumed(), 0);
    assert_eq!(events.next(), None);
  }
  assert_eq!(framer.finish().next(), None);
}

// A feed after `finish()` neither answers an owed shrink nor makes one owed. It
// yields nothing and consumes nothing, and leaves the shrink an unpulled
// `finish()` saw for the next `finish()`. Its own short slice makes nothing
// owed: after a `finish()` that saw no shrink, the next one proves the close
// line.
#[test]
fn a_feed_after_finish_leaves_a_seen_shrink_for_the_next_finish() {
  let closing: &[u8] = b"--B\r\n\r\nx\r\n--B--";
  // Whole for the feed, 7 bytes for the first `finish()`, whole again after.
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 7, 8]), 8).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(closing), &mut fold), 15);
  framer.finish();
  {
    let mut late = framer.feed(b"\r\n");
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 0);
  }
  {
    let mut end = framer.finish();
    assert_eq!(end.next(), Some(Err(MultipartError::ScratchShrank)));
    assert_eq!(end.consumed(), 0);
    assert_eq!(end.next(), None);
  }

  // Whole for the feed and the first `finish()`, 0 for the feed after it.
  let mut framer = Framer::with_scratch(b"B", Fickle::new(&[8, 8, 8, 0, 8]), 8).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(closing), &mut fold), 15);
  framer.finish();
  {
    let mut late = framer.feed(b"\r\n");
    assert_eq!(late.next(), None);
    assert_eq!(late.consumed(), 0);
  }
  let mut end = framer.finish();
  assert_eq!(end.next(), Some(Ok(Event::PartEnd)));
  assert_eq!(end.next(), Some(Ok(Event::End)));
  assert_eq!(end.next(), None);
}

// A scratch longer than `max_head` keeps `max_head` as the bound, whether it
// was longer from the start or came back longer than `with_scratch` measured.
#[test]
fn a_scratch_longer_than_max_head_keeps_max_head_as_the_bound() {
  let pieces: [&[u8]; 2] = [b"--SEP\r\nX: y1", b"\r\n\r\nz\r\n--SEP--\r\n"];
  let mut array = Framer::with_scratch(SEP, [0u8; 32], 6).unwrap();
  let mut fickle = Framer::with_scratch(SEP, Fickle::new(&[6, 32]), 6).unwrap();
  let mut fold = Fold::new();
  for piece in pieces {
    drain(&mut array.feed(piece), &mut fold);
  }
  drain(&mut array.finish(), &mut fold);
  check(
    &fold,
    &[],
    Ending::Fail(0, MultipartError::HeadTooLarge),
    format_args!("a 32-byte array"),
  );
  let mut fold = Fold::new();
  for piece in pieces {
    drain(&mut fickle.feed(piece), &mut fold);
  }
  drain(&mut fickle.finish(), &mut fold);
  check(
    &fold,
    &[],
    Ending::Fail(0, MultipartError::HeadTooLarge),
    format_args!("a scratch that came back longer"),
  );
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

#[test]
fn the_state_and_an_owned_scratch_are_clone() {
  fn is_clone<T: Clone>() {}
  is_clone::<Core>();
  is_clone::<Framer>();
  is_clone::<Framer<[u8; 64]>>();
}

// A copy of a discontiguous framer taken with part of a head in its scratch
// carries on from the same place: the copy has its own scratch.
#[test]
fn a_copy_taken_with_a_head_held_carries_on_from_the_same_place() {
  let mut framer = Framer::with_scratch(b"B", [0u8; 64], 64).unwrap();
  let mut fold = Fold::new();
  assert_eq!(drain(&mut framer.feed(b"--B\r\nA: 1\r\nB"), &mut fold), 12);
  let mut copy = framer.clone();
  let mut copied = fold.clone();
  let rest: &[u8] = b": 2\r\n\r\nxy\r\n--B--\r\n";
  drain(&mut framer.feed(rest), &mut fold);
  drain(&mut framer.finish(), &mut fold);
  drain(&mut copy.feed(rest), &mut copied);
  drain(&mut copy.finish(), &mut copied);
  for folded in [&fold, &copied] {
    check(
      folded,
      &[(b"A: 1\r\nB: 2\r\n", b"xy")],
      Ending::End,
      format_args!("a copy"),
    );
  }
}

/// An embedder's own state, which owns its framer and the framer's scratch as
/// fields beside its own.
struct Upload {
  framer: Framer<[u8; 64]>,
  parts: usize,
  bytes: usize,
}

#[test]
fn an_embedder_owns_a_framer_and_its_scratch_beside_its_own_fields() {
  let mut upload = Upload {
    framer: Framer::with_scratch(b"B", [0u8; 64], 64).unwrap(),
    parts: 0,
    bytes: 0,
  };
  let pieces: [&[u8]; 3] = [
    b"--B\r\nA: 1\r",
    b"\n\r\nab\r\n--B\r\n\r\ncd",
    b"\r\n--B--\r\n",
  ];
  for piece in pieces {
    let mut events = upload.framer.feed(piece);
    while let Some(event) = events.next() {
      match event {
        Ok(Event::PartStart(_)) => upload.parts += 1,
        Ok(Event::Data(data)) => upload.bytes += data.len(),
        Ok(Event::PartEnd | Event::End) => {}
        Err(error) => panic!("{error}"),
      }
    }
  }
  assert_eq!(upload.framer.finish().next(), None);
  assert_eq!((upload.parts, upload.bytes), (2, 4));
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

// What the corpus-sized tests above run in both feeds, on a sample small
// enough for miri: the held-prefix and one-dash rows, each cut into one, two or
// three pieces at every point; one fixture, cut once at every point; and a
// discontiguous caller that stops after each event, over the held-prefix rows,
// offering each suffix again in every split. Those rows' heads are empty, so a
// bound of `BOTH_HEAD` answers as their own does.
#[test]
fn a_sample_of_the_corpus_folds_alike_in_both_feeds() {
  let mut scratch = [0u8; ROOMY];
  for row in [&ROWS[6], &ROWS[8]] {
    let reference = fold_whole(row.boundary, row.max_head, row.body);
    check_row(row, &reference, format_args!("unsplit"));
    every_split_folds_alike(
      row.boundary,
      row.max_head,
      row.body,
      &reference,
      &mut scratch,
    );
  }
  let mut fixture = None;
  for_each_fixture(|boundary, body| {
    if boundary == SEP && fixture.is_none() {
      let mut held = Buf::<512>::new();
      held.push(body);
      fixture = Some(held);
    }
  });
  let fixture = fixture.unwrap();
  let body = fixture.as_slice();
  let reference = fold_whole(SEP, ROOMY, body);
  let mut fold = Fold::new();
  for cut in 1..body.len() {
    let mut framer = Framer::with_scratch(SEP, &mut scratch[..], ROOMY).unwrap();
    fold_discontiguous(&mut framer, body, &[cut], &mut fold);
    fold.assert_same(&reference, format_args!("a fixture, cut at {cut}"));
  }
  for row in &ROWS[6..9] {
    let mut framer =
      Framer::with_scratch(row.boundary, &mut scratch[..row.max_head], row.max_head).unwrap();
    let fold = fold_stopping_alone(&mut framer, row.body, 1);
    check_row(row, &fold, format_args!("stopping after each event"));
    let mut framer = Framer::with_scratch(row.boundary, [0u8; BOTH_HEAD], BOTH_HEAD).unwrap();
    let fold = fold_stopping_and_reoffering(&mut framer, row.body, row.body.len());
    check_row(
      row,
      &fold,
      format_args!("stopping after each event, every split of each suffix offered again"),
    );
  }
}

/// `Debug` shows the framer's state and never a byte the peer sent: not a part
/// head's, not a content byte's, not the boundary's. Each test renders into a
/// fixed buffer, so it runs on every tier.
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
  /// The framer is left reading the head of a second part.
  const FIRST: &[u8] = b"--bnd-s3cret\r\n\
Content-Disposition: form-data; name=\"f\"; filename=\"q4-layoffs.xlsx\"\r\n\
\r\n\
data\r\n\
--bnd-s3cret\r\n";

  /// The second part, shorter in the head than the first, so that the first
  /// head's bytes outlive it in the scratch, and holding `PASSWORD`.
  const SECOND: &[u8] = b"A: 1\r\n\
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

  // `Debug` is what a driver's trace line prints. The scratch keeps every part
  // head copied into it, and the first part's head outlives it behind the
  // second's; the delimiter is the peer's boundary. Neither is printed, as
  // text or as the decimal list a derived `Debug` would print, before or
  // after the body's end, and `S` needs no `Debug` of its own.
  #[test]
  fn a_framer_prints_no_scratch_byte_and_no_delimiter_byte() {
    /// A scratch that is no `Debug`.
    struct Opaque([u8; 96]);
    impl AsMut<[u8]> for Opaque {
      fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
      }
    }

    let mut framer = Framer::with_scratch(BOUNDARY.as_bytes(), Opaque([0; 96]), 96).unwrap();
    let mut fold = Fold::new();
    drain(&mut framer.feed(FIRST), &mut fold);
    drain(&mut framer.feed(&SECOND[..3]), &mut fold);
    let mid = render::<2048>(format_args!("{framer:?}"));
    drain(&mut framer.feed(&SECOND[3..]), &mut fold);
    drain(&mut framer.finish(), &mut fold);
    let done = render::<2048>(format_args!("{framer:?}"));
    assert!(fold.end);
    assert_eq!(fold.error, None);

    // The marker is where the test says it is: in the scratch, behind the
    // second head, so a derived `Debug` would have printed it.
    let scratch = framer.into_scratch().0;
    let raw = render::<2048>(format_args!("{:?}", &scratch[..]));
    assert!(holds(raw.text(), FILENAME), "{}", raw.text());

    for debug in [mid.text(), done.text()] {
      assert!(!holds(debug, FILENAME), "{debug}");
      assert!(!holds(debug, BOUNDARY), "{debug}");
      assert!(
        debug.starts_with("Framer { core: Core { delimiter_len: 14, max_head: 96, state: "),
        "{debug}"
      );
      assert!(debug.ends_with(", .. }, .. }"), "{debug}");
    }
    assert!(mid.text().contains("finished: false"), "{}", mid.text());
    assert!(done.text().contains("finished: true"), "{}", done.text());
  }

  // A cursor holds the input, which is a form's content, and the scratch's
  // working slice. It prints how long each is, and never what is in either: the
  // password in the input, the filename in a head, as text or as decimals.
  #[test]
  fn a_cursor_prints_no_input_byte_and_no_scratch_byte() {
    let mut framer = Framer::with_scratch(BOUNDARY.as_bytes(), [0u8; 96], 96).unwrap();
    let mut fold = Fold::new();
    drain(&mut framer.feed(FIRST), &mut fold);
    let mut events = framer.feed(SECOND);
    let before = render::<2048>(format_args!("{events:?}"));
    assert!(matches!(events.next(), Some(Ok(Event::PartStart(_)))));
    let after = render::<2048>(format_args!("{events:?}"));
    let want = render::<128>(format_args!(
      "source: Input, input_len: {}, scratch_len: 96, pos: ",
      SECOND.len()
    ));

    let scratch = framer.into_scratch();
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
      assert!(debug.starts_with("Events { core: Core { "), "{debug}");
      assert!(debug.contains(want.text()), "{debug}");
      assert!(debug.ends_with(", .. }"), "{debug}");
    }
    assert!(
      before.text().contains("pos: 0, mark: 0, consumed: 0, .. }"),
      "{}",
      before.text()
    );
  }

  // The contiguous feed keeps no scratch, so its cursor's input is the only
  // place the peer's bytes are, and a head in it is printed no more than a
  // value is.
  #[test]
  fn a_contiguous_cursor_prints_no_input_byte() {
    let mut framer = Framer::new(BOUNDARY.as_bytes(), 96).unwrap();
    let events = framer.feed(FIRST);
    let debug = render::<2048>(format_args!("{events:?}"));
    let raw_input = render::<2048>(format_args!("{FIRST:?}"));
    let want = render::<128>(format_args!(
      "source: Input, input_len: {}, scratch_len: 0, pos: 0, mark: 0, consumed: 0, .. }}",
      FIRST.len()
    ));

    assert!(holds(raw_input.text(), FILENAME), "{}", raw_input.text());
    let debug = debug.text();
    assert!(!holds(debug, FILENAME), "{debug}");
    assert!(!holds(debug, BOUNDARY), "{debug}");
    assert!(debug.ends_with(want.text()), "{debug}");
  }

  // The events a framer yields are the peer's bytes. A part's head carries its
  // name, its filename and its content type, and a content run is the form's
  // content, which can be a password. `Debug` of an event prints which event
  // it is, a head's length and a content run's length, and never a byte of
  // either: not as text and not as the decimal list a derived `Debug` of its
  // bytes prints, compact or pretty. That goes for the head and for the walk
  // over its lines as well. Each marker is in the body, and the check sees a
  // marker there.
  #[test]
  fn an_event_a_head_and_its_lines_print_lengths_and_no_peer_byte() {
    use crate::debug_probe::{Rendered, assert_withholds_all};

    /// A part whose head holds three markers, and whose content holds one.
    const BODY: &[u8] = b"--bnd-s3cret\r\n\
Content-Disposition: form-data; name=\"NAME-MARKER\"; filename=\"FILE-MARKER\"\r\n\
Content-Type: TYPE-MARKER\r\n\
\r\n\
CONTENT-MARKER\r\n\
--bnd-s3cret--\r\n";
    const MARKERS: [&str; 4] = [
      "NAME-MARKER",
      "FILE-MARKER",
      "TYPE-MARKER",
      "CONTENT-MARKER",
    ];

    let mut framer = Framer::new(BOUNDARY.as_bytes(), 256).unwrap();
    let mut events = framer.feed(BODY);
    let mut seen = [false; 4];
    loop {
      match events.next() {
        Some(Ok(event)) => {
          assert_withholds_all(&event, BODY, &MARKERS);
          match event {
            Event::PartStart(head) => {
              seen[0] = true;
              // The head is 103 bytes: its first line is 76 with its CRLF and
              // its second is 27.
              assert_eq!(head.len(), 103);
              assert_eq!(head.header(b"content-type"), Some(&b" TYPE-MARKER"[..]));
              assert_withholds_all(&head, BODY, &MARKERS);
              assert_eq!(Rendered::debug(&head).as_str(), "PartHead { len: 103, .. }");
              assert_eq!(
                Rendered::debug(&event).as_str(),
                "PartStart(PartHead { len: 103, .. })"
              );

              let mut fields = head.fields();
              assert_withholds_all(&fields, BODY, &MARKERS);
              assert_eq!(
                Rendered::debug(&fields).as_str(),
                "Fields { remaining_len: 103, .. }"
              );
              assert!(fields.next().is_some());
              assert_withholds_all(&fields, BODY, &MARKERS);
              assert_eq!(
                Rendered::debug(&fields).as_str(),
                "Fields { remaining_len: 27, .. }"
              );
              assert!(fields.next().is_some());
              assert!(fields.next().is_none());
              assert_eq!(
                Rendered::debug(&fields).as_str(),
                "Fields { remaining_len: 0, .. }"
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

#[test]
fn swar_find_byte_and_find_crlf_edge_cases() {
  // Lengths 0..=17 across tricky neighbor bytes (`0x0C` = `'\r' ^ 1`,
  // `0x8D` = `'\r' ^ 0x80`, `0x00`, `0xFF`) with `\r` at every index including
  // 8-byte chunk boundaries 7, 8, 15, 16.
  for fill in [0x00u8, 0x0C, 0x0E, 0x8D, 0xFF] {
    for len in 0..=17usize {
      let mut buf = [fill; 17];
      assert_eq!(
        find_byte(b'\r', &buf[..len]),
        None,
        "fill={fill:#04x} len={len}"
      );
      for pos in 0..len {
        buf[pos] = b'\r';
        assert_eq!(
          find_byte(b'\r', &buf[..len]),
          Some(pos),
          "fill={fill:#04x} len={len} pos={pos}"
        );
        // A second CR after `pos` must still report the first.
        if pos + 1 < len {
          buf[pos + 1] = b'\r';
          assert_eq!(find_byte(b'\r', &buf[..len]), Some(pos));
          buf[pos + 1] = fill;
        }
        buf[pos] = fill;
      }
    }
  }

  // `find_crlf` across lengths 0..=17, including CRLF straddling chunk
  // boundaries `(7, 8)` and `(15, 16)`, and preceded by bare CRs.
  for len in 0..=17usize {
    let mut buf = [b'a'; 17];
    assert_eq!(find_crlf(&buf[..len]), None);
    if len > 0 {
      buf[len - 1] = b'\r';
      assert_eq!(find_crlf(&buf[..len]), None);
      buf[len - 1] = b'a';
    }
    for pos in 0..len.saturating_sub(1) {
      buf[pos] = b'\r';
      buf[pos + 1] = b'\n';
      assert_eq!(find_crlf(&buf[..len]), Some(pos), "len={len} pos={pos}");
      // A bare CR immediately before CRLF (`\r\r\n`) must find the second CR.
      if pos > 0 {
        buf[pos - 1] = b'\r';
        assert_eq!(
          find_crlf(&buf[..len]),
          Some(pos),
          "cr-crlf len={len} pos={pos}"
        );
        buf[pos - 1] = b'a';
      }
      buf[pos] = b'a';
      buf[pos + 1] = b'a';
    }
  }

  // `skip_to_cr` false-positive CR / CRLF sequences inside content, including
  // chunk-boundary alignments and split feeds.
  let body = b"--B\r\nH1: v1\r\nH2: 12345678\r\n\r\n\
    0123456\r89abcdef\r\r\n01234567\r\nx89abcdef\r\n-x\r\n-\r\n--B--\r\n";
  let expected_content = b"0123456\r89abcdef\r\r\n01234567\r\nx89abcdef\r\n-x\r\n-";
  let reference = fold_whole(b"B", 64, body);
  assert_eq!(reference.error, None);
  assert!(reference.end);
  assert_eq!(reference.count, 1);
  assert_eq!(reference.content(0), expected_content);

  let head = PartHead {
    bytes: reference.head(0),
  };
  let mut fields = head.fields();
  assert_eq!(fields.next(), Some(b"H1: v1".as_slice()));
  assert_eq!(fields.next(), Some(b"H2: 12345678".as_slice()));
  assert_eq!(fields.next(), None);

  let mut scratch = [0u8; 64];
  let mut held = Buf::<4096>::new();
  let mut fold = Fold::new();
  for cut in 1..body.len() {
    let mut c = Framer::new(b"B", 64).unwrap();
    fold_contiguous(&mut c, body, &[cut], &mut held, &mut fold);
    fold.assert_same(&reference, format_args!("contiguous cut={cut}"));
    let mut d = Framer::with_scratch(b"B", &mut scratch[..], 64).unwrap();
    fold_discontiguous(&mut d, body, &[cut], &mut fold);
    fold.assert_same(&reference, format_args!("discontiguous cut={cut}"));
  }
}

#[test]
fn simd_width_find_byte_find_crlf_and_framing() {
  const LENS: [usize; 14] = [0, 1, 15, 16, 31, 32, 63, 64, 127, 128, 129, 192, 255, 256];
  for len in LENS {
    let mut buf = [b'x'; 256];
    assert_eq!(find_byte(b'\r', &buf[..len]), None);
    assert_eq!(find_crlf(&buf[..len]), None);

    for pos in [
      0usize,
      1,
      7,
      8,
      15,
      16,
      31,
      32,
      63,
      64,
      65,
      127,
      128,
      191,
      len.saturating_sub(2),
      len.saturating_sub(1),
    ] {
      if pos >= len {
        continue;
      }
      buf[pos] = b'\r';
      assert_eq!(
        find_byte(b'\r', &buf[..len]),
        Some(pos),
        "find_byte len={len} pos={pos}"
      );
      if pos + 1 < len {
        buf[pos + 1] = b'\n';
        assert_eq!(
          find_crlf(&buf[..len]),
          Some(pos),
          "find_crlf len={len} pos={pos}"
        );
        if pos > 0 {
          buf[pos - 1] = b'\r';
          assert_eq!(
            find_crlf(&buf[..len]),
            Some(pos),
            "find_crlf cr-crlf len={len} pos={pos}"
          );
          buf[pos - 1] = b'x';
        }
        buf[pos + 1] = b'x';
      } else {
        assert_eq!(
          find_crlf(&buf[..len]),
          None,
          "trailing cr len={len} pos={pos}"
        );
      }
      buf[pos] = b'x';
    }
  }

  // Long multipart body spanning 16/32/64-byte boundaries in both part heads
  // and content, with false-positive CR/CRLF sequences straddling boundaries.
  let body = b"--BoundarySimd123456\r\n\
    Content-Disposition: form-data; name=\"payload\"; filename=\"0123456789abcdef0123456789abcdef.bin\"\r\n\
    X-Long-Header: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\
    \r\n\
    0123456789abcdef0123456789abcde\r0123456789abcdef0123456789abcde\r\r\n\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\r\n-not-a-boundary\r\n\
    --BoundarySimd123456--\r\n";
  let reference = fold_whole(b"BoundarySimd123456", 256, body);
  assert_eq!(reference.error, None);
  assert!(reference.end);
  assert_eq!(reference.count, 1);

  let head = PartHead {
    bytes: reference.head(0),
  };
  let mut fields = head.fields();
  assert_eq!(
    fields.next(),
    Some(
      b"Content-Disposition: form-data; name=\"payload\"; filename=\"0123456789abcdef0123456789abcdef.bin\""
        .as_slice()
    )
  );
  assert_eq!(
    fields.next(),
    Some(
      b"X-Long-Header: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".as_slice()
    )
  );
  assert_eq!(fields.next(), None);

  // Part head past the 256-byte `Fields::next` memspan threshold, including a
  // bare CR before the real CRLF on a long field line.
  let long_head_bytes = b"Content-Disposition: form-data; name=\"payload\"; \
    filename=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.bin\"\r\n\
    X-Long-Header: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
    \r0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\
    Content-Type: application/octet-stream\r\n";
  assert!(long_head_bytes.len() >= 256);
  let mut long_fields = PartHead {
    bytes: long_head_bytes,
  }
  .fields();
  assert_eq!(
    long_fields.next(),
    Some(
      b"Content-Disposition: form-data; name=\"payload\"; \
      filename=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.bin\""
        .as_slice()
    )
  );
  assert_eq!(
    long_fields.next(),
    Some(
      b"X-Long-Header: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
      \r0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        .as_slice()
    )
  );
  assert_eq!(
    long_fields.next(),
    Some(b"Content-Type: application/octet-stream".as_slice())
  );
  assert_eq!(long_fields.next(), None);

  let mut scratch = [0u8; 256];
  let mut held = Buf::<4096>::new();
  let mut fold = Fold::new();
  for cut in [
    1usize,
    15,
    16,
    17,
    31,
    32,
    33,
    63,
    64,
    65,
    127,
    128,
    191,
    192,
    body.len() - 10,
    body.len() - 3,
    body.len() - 2,
    body.len() - 1,
  ] {
    if cut >= body.len() {
      continue;
    }
    let mut c = Framer::new(b"BoundarySimd123456", 256).unwrap();
    fold_contiguous(&mut c, body, &[cut], &mut held, &mut fold);
    fold.assert_same(&reference, format_args!("simd contiguous cut={cut}"));
    let mut d = Framer::with_scratch(b"BoundarySimd123456", &mut scratch[..], 256).unwrap();
    fold_discontiguous(&mut d, body, &[cut], &mut fold);
    fold.assert_same(&reference, format_args!("simd discontiguous cut={cut}"));
  }
}

#[test]
fn long_content_steps_over_every_false_positive_cr() {
  // Each 64-byte run pushes the next CR past the 64-byte SWAR prefix, so the
  // scan after the first false positive runs out of line, where it steps over
  // CR, CR LF CR, CR LF CR LF, CR CR LF and CR LF x without stopping.
  const CONTENT: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\r\n\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\nx\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  let body = b"--B\r\nH: v\r\n\r\n\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\r\n\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\nx\
    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
    \r\n--B--\r\n";
  let reference = fold_whole(b"B", 64, body);
  assert_eq!(reference.error, None);
  assert!(reference.end);
  assert_eq!(reference.count, 1);
  assert_eq!(reference.content(0), CONTENT);

  let mut scratch = [0u8; 64];
  let mut held = Buf::<4096>::new();
  let mut fold = Fold::new();
  for cut in [
    1usize,
    13,
    64,
    77,
    78,
    145,
    146,
    213,
    280,
    349,
    body.len() - 1,
  ] {
    let mut c = Framer::new(b"B", 64).unwrap();
    fold_contiguous(&mut c, body, &[cut], &mut held, &mut fold);
    fold.assert_same(&reference, format_args!("contiguous cut={cut}"));
    let mut d = Framer::with_scratch(b"B", &mut scratch[..], 64).unwrap();
    fold_discontiguous(&mut d, body, &[cut], &mut fold);
    fold.assert_same(&reference, format_args!("discontiguous cut={cut}"));
  }

  // A CR-free run past the 1024-byte inline baseline window exercises the
  // cross-tier tail search, and a long head line exercises the `HeadLine::Text`
  // fast-scan and its exact `max_head` bound.
  let mut wide_body = [b'a'; 1280];
  let prefix = b"--BoundaryWide123456\r\nX-Header: 0123456789abcdef0123456789abcdef\r\n\r\n";
  let suffix = b"\r\n--BoundaryWide123456--\r\n";
  wide_body[..prefix.len()].copy_from_slice(prefix);
  let tail_at = wide_body.len() - suffix.len();
  wide_body[tail_at..].copy_from_slice(suffix);
  let wide = fold_whole(b"BoundaryWide123456", 128, &wide_body);
  assert_eq!(wide.error, None);
  assert!(wide.end);
  assert_eq!(wide.count, 1);
  assert_eq!(
    wide.head(0),
    b"X-Header: 0123456789abcdef0123456789abcdef\r\n"
  );
  assert_eq!(wide.content(0).len(), tail_at - prefix.len());

  // Exact `max_head` boundary inside `HeadLine::Text` fast-scan (44 bytes fits,
  // 43 bytes fails with `HeadTooLarge`).
  let exact_fit = fold_whole(b"BoundaryWide123456", 44, &wide_body);
  assert_eq!(exact_fit.error, None);
  assert!(exact_fit.end);
  let one_short = fold_whole(b"BoundaryWide123456", 43, &wide_body);
  assert_eq!(one_short.error, Some(MultipartError::HeadTooLarge));

  // Near-matching 70-byte nested boundaries differing only on their final byte
  // in both preamble and content exercise the single-probe delimiter fast path.
  const OUTER_70: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234A";
  const INNER_70: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234B";
  let mut nested = Buf::<512>::new();
  nested
    .push(b"preamble\r\n--")
    .push(INNER_70)
    .push(b"\r\n--")
    .push(OUTER_70)
    .push(b"\r\nH: v\r\n\r\nbody\r\n--")
    .push(INNER_70)
    .push(b"\r\ntail\r\n--")
    .push(OUTER_70)
    .push(b"--\r\n");
  let nested_fold = fold_whole(OUTER_70, 64, nested.as_slice());
  assert_eq!(nested_fold.error, None);
  assert!(nested_fold.end);
  assert_eq!(nested_fold.count, 1);
  let mut expect_content = Buf::<128>::new();
  expect_content
    .push(b"body\r\n--")
    .push(INNER_70)
    .push(b"\r\ntail");
  assert_eq!(nested_fold.content(0), expect_content.as_slice());
}

/// The scratch rows that keep their scratch on the heap: gated to the tiers
/// that have one, since the bare `no_std` tier has neither an allocator nor the
/// `alloc as std` alias.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod heap {
  use super::*;
  use std::{boxed::Box, vec::Vec};

  // The discontiguous runs of the every-split tests again, with the scratch a
  // `Box<[u8]>` that each run hands back through `into_scratch` for the next,
  // holding whatever the last run left in it. The events are the same.
  #[test]
  #[cfg_attr(miri, ignore = "corpus-sized")]
  fn every_split_folds_alike_with_a_box_for_a_scratch() {
    let mut scratch: Box<[u8]> = std::vec![0u8; ROOMY].into_boxed_slice();
    let mut fold = Fold::new();
    for_each_split_body(|boundary, max_head, body, reference| {
      let mut run = |cuts: &[usize]| {
        let mut framer =
          Framer::with_scratch(boundary, core::mem::take(&mut scratch), max_head).unwrap();
        fold_discontiguous(&mut framer, body, cuts, &mut fold);
        fold.assert_same(
          reference,
          format_args!("a box, cut at {cuts:?}: {}", body.escape_ascii()),
        );
        scratch = framer.into_scratch();
      };
      for_each_split(body.len(), &mut run);
      run(bytewise(body));
    });
  }

  // `into_scratch` gives back the very buffer the framer was built with.
  #[test]
  fn into_scratch_gives_back_the_same_box() {
    let scratch: Box<[u8]> = std::vec![0u8; 16].into_boxed_slice();
    let at = scratch.as_ptr();
    let mut framer = Framer::with_scratch(b"B", scratch, 16).unwrap();
    let mut fold = Fold::new();
    drain(&mut framer.feed(b"--B\r\nA: 1\r\n"), &mut fold);
    drain(&mut framer.feed(b"\r\nz\r\n--B--\r\n"), &mut fold);
    drain(&mut framer.finish(), &mut fold);
    check(
      &fold,
      &[(b"A: 1\r\n", b"z")],
      Ending::End,
      format_args!("a boxed scratch"),
    );
    let back = framer.into_scratch();
    assert_eq!(back.as_ptr(), at);
    assert_eq!(back.len(), 16);
  }

  // A `Vec` gives its length, not its capacity, so one built with
  // `Vec::with_capacity` holds no head at all.
  #[test]
  fn a_vec_built_with_capacity_admits_no_head() {
    assert_eq!(
      Framer::with_scratch(b"B", Vec::<u8>::with_capacity(64), 1).err(),
      Some(MultipartError::ScratchTooShort)
    );
    assert!(Framer::with_scratch(b"B", Vec::<u8>::with_capacity(64), 0).is_ok());
    assert!(Framer::with_scratch(b"B", std::vec![0u8; 64], 64).is_ok());
  }

  // An owned array, a box, a vec and a borrowed slice give the same events for
  // a body whose heads and carries are held across inputs: cut once at every
  // point, and fed a byte at a time. The corpus-sized tests cut every corpus
  // body into three pieces with the array and with the box.
  #[test]
  fn every_kind_of_scratch_gives_the_same_events() {
    let body: &[u8] = b"--B\r\nA: 1\r\nB: 2\r\n\r\nab\r\n-cd\r\n--B--\r\n";
    let reference = fold_whole(b"B", 16, body);
    let mut fold = Fold::new();
    let mut slice = [0u8; 16];
    let mut run = |cuts: &[usize]| {
      let mut array = Framer::with_scratch(b"B", [0u8; 16], 16).unwrap();
      fold_discontiguous(&mut array, body, cuts, &mut fold);
      fold.assert_same(&reference, format_args!("an array, cut at {cuts:?}"));
      let boxed: Box<[u8]> = std::vec![0u8; 16].into_boxed_slice();
      let mut boxed = Framer::with_scratch(b"B", boxed, 16).unwrap();
      fold_discontiguous(&mut boxed, body, cuts, &mut fold);
      fold.assert_same(&reference, format_args!("a box, cut at {cuts:?}"));
      let mut vec = Framer::with_scratch(b"B", std::vec![0u8; 16], 16).unwrap();
      fold_discontiguous(&mut vec, body, cuts, &mut fold);
      fold.assert_same(&reference, format_args!("a vec, cut at {cuts:?}"));
      let mut borrowed = Framer::with_scratch(b"B", &mut slice[..], 16).unwrap();
      fold_discontiguous(&mut borrowed, body, cuts, &mut fold);
      fold.assert_same(&reference, format_args!("a slice, cut at {cuts:?}"));
    };
    for cut in 1..body.len() {
      run(&[cut]);
    }
    run(&[]);
    run(bytewise(body));
  }
}

#[test]
fn swar_find_crlf_has_no_cross_lane_borrow_false_positives() {
  // `\r` (0x0D) followed by 0x0C (whose XOR with 0x0D is 0x01) followed by `\n`
  // triggers a false positive in borrow-propagating SWAR `(x - 1) & !x & 0x80`
  // masks; `eq_mask_exact` must reject it at every alignment and still find
  // true `\r\n` pairs straddling 8-byte chunk boundaries.
  for align in 0usize..16 {
    let mut buf = [b'x'; 40];
    buf[align] = b'\r';
    buf[align + 1] = 0x0C;
    buf[align + 2] = b'\n';
    assert_eq!(
      find_crlf_swar(&buf[..align + 12]),
      None,
      "false positive at align={align}"
    );
    // Place a true CRLF after the decoy across chunk and tail boundaries.
    for true_at in [align + 3, align + 7, align + 8, align + 15, align + 16] {
      buf[true_at] = b'\r';
      buf[true_at + 1] = b'\n';
      assert_eq!(
        find_crlf_swar(&buf[..true_at + 4]),
        Some(true_at),
        "align={align} true_at={true_at}"
      );
      buf[true_at] = b'x';
      buf[true_at + 1] = b'x';
    }
  }

  // Trailing lone CR and `\r\n` straddling the 64-byte prefix probe boundary
  // must frame identically when split at any chunk boundary.
  let mut body = [b'a'; 200];
  let prefix = b"--B\r\n\r\n";
  body[..prefix.len()].copy_from_slice(prefix);
  // Put a lone CR right at byte 63 of content (offset `prefix.len() + 63`)
  // followed by `\n--B--\r\n`.
  let cr_at = prefix.len() + 63;
  let close = b"\r\n--B--\r\n";
  body[cr_at..cr_at + close.len()].copy_from_slice(close);
  let slice = &body[..cr_at + close.len()];
  let whole = fold_whole(b"B", 64, slice);
  assert_eq!(whole.content(0).len(), 63);
  let mut held = Buf::new();
  let mut fold = Fold::new();
  for cut in [cr_at, cr_at + 1, cr_at + 2, cr_at + 3] {
    let mut framer = Framer::new(b"B", 64).unwrap();
    fold_contiguous(&mut framer, slice, &[cut], &mut held, &mut fold);
    fold.assert_same(&whole, format_args!("contiguous cut at {cut}"));
    let mut discontig = Framer::with_scratch(b"B", [0u8; 64], 64).unwrap();
    fold_discontiguous(&mut discontig, slice, &[cut], &mut fold);
    fold.assert_same(&whole, format_args!("discontiguous cut at {cut}"));
  }
}

#[test]
fn pair_scan_long_body_trailing_cr_and_consecutive_crlf() {
  // Long part head (>= 256 bytes, exercising `FindCrlf` memspan dispatch)
  // containing bare CRs inside field values, followed by a > 256-byte binary
  // body (exercising `SkipToCr` `skip_until_pair`) containing lone CRs,
  // false-positive `\r\nX`, and `\r\n\r\n--B--` right at the delimiter seam.
  let mut body = [b'x'; 700];
  let mut at = 0usize;
  let push = |dst: &mut [u8], pos: &mut usize, src: &[u8]| {
    dst[*pos..*pos + src.len()].copy_from_slice(src);
    *pos += src.len();
  };
  push(&mut body, &mut at, b"--B\r\nX-Long: ");
  let head_val_start = at;
  at += 270;
  body[head_val_start + 15] = b'\r';
  body[head_val_start + 120] = b'\r';
  body[head_val_start + 260] = b'\r';
  push(&mut body, &mut at, b"\r\nX-Second: ok\r\n\r\n");

  let content_start = at;
  let content_len = 280usize;
  at += content_len;
  // Scatter lone CRs and false-positive CRLFs well past the 64-byte prefix
  // probe, plus `\r\n` right before the closing `\r\n--B--\r\n`.
  for off in [5usize, 63, 64, 127, 128, 191, 192, 240, 275] {
    body[content_start + off] = b'\r';
  }
  body[content_start + 150] = b'\r';
  body[content_start + 151] = b'\n';
  body[content_start + 152] = b'Z';
  body[content_start + 278] = b'\r';
  body[content_start + 279] = b'\n';

  let close_at = at;
  push(&mut body, &mut at, b"\r\n--B--\r\n");
  let slice = &body[..at];

  let whole = fold_whole(b"B", 512, slice);
  assert_eq!(whole.content(0).len(), content_len);
  let head = PartHead {
    bytes: whole.head(0),
  };
  let mut fields = head.fields();
  let first_line = fields.next().expect("first header line");
  assert_eq!(first_line.len(), 278);
  assert_eq!(fields.next(), Some(b"X-Second: ok".as_slice()));
  assert_eq!(fields.next(), None);
  let mut held = Buf::new();
  let mut fold = Fold::new();
  // Cut right after lone `\r` at `close_at + 1` (so chunk 1 ends in `\r\n\r`
  // past the 128-byte dispatch threshold -> hits `rest.last() == Some(&b'\r')`
  // inside `SkipToCr`), as well as right after `\r\n` and `\r\n-`.
  for cut in [
    content_start + 151,
    content_start + 279,
    close_at,
    close_at + 1,
    close_at + 2,
    close_at + 3,
  ] {
    let mut framer = Framer::new(b"B", 512).unwrap();
    fold_contiguous(&mut framer, slice, &[cut], &mut held, &mut fold);
    fold.assert_same(&whole, format_args!("contiguous cut at {cut}"));
    let mut discontig = Framer::with_scratch(b"B", [0u8; 512], 512).unwrap();
    fold_discontiguous(&mut discontig, slice, &[cut], &mut fold);
    fold.assert_same(&whole, format_args!("discontiguous cut at {cut}"));
  }
}
