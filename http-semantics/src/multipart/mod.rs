//! RFC 2046 §5.1's multipart framing, read incrementally and with no heap.
//!
//! [`Framer`] reads a multipart body in however many inputs it arrives in, and
//! turns it into [`Event`]s: each part's head, its content in one or more
//! [`Event::Data`] pieces, the end of each part, and the end of the body. It
//! frames, and that is all it does. What a part's header fields mean is the
//! layer above's business, so a head arrives as raw field lines
//! ([`PartHead`]), and the layer above decides which of them to read.
//!
//! The grammar is RFC 2046 §5.1.1's. These are its rules for the framing, as it
//! spells and wraps them and without its comments. It also defines
//! `transport-padding`, `preamble`, `epilogue` and `discard-text`, which this
//! module reads as described below.
//!
//! ```text
//! multipart-body := [preamble CRLF]
//!                   dash-boundary transport-padding CRLF
//!                   body-part *encapsulation
//!                   close-delimiter transport-padding
//!                   [CRLF epilogue]
//! encapsulation := delimiter transport-padding
//!                  CRLF body-part
//! delimiter := CRLF dash-boundary
//! dash-boundary := "--" boundary
//! close-delimiter := delimiter "--"
//! body-part := MIME-part-headers [CRLF *OCTET]
//! ```
//!
//! # How a body is read
//!
//! - **The boundary** is 1 to 70 `bchars` that do not end in a space. It is
//!   checked once, when the framer is built.
//! - **A delimiter is matched as the prefix of a line**: `--boundary` at a
//!   line's start, or `CRLF --boundary` anywhere. The body's start and a part's
//!   first content byte are line starts. A line that begins with the
//!   dash-boundary is framing, never data.
//! - **Its tail is held to the grammar.** After the boundary, only
//!   `transport-padding` (spaces and tabs) and then a CRLF make a delimiter
//!   line, and only `--`, padding, and then a CRLF or the end of the body make
//!   the close-delimiter line. Inside a part, a tail that breaks this is
//!   [`MultipartError::MalformedDelimiter`], and one that the body's end cuts
//!   short is [`MultipartError::Unterminated`]. Before the first delimiter
//!   line the line is preamble text, and the byte that broke its tail is read
//!   again as preamble.
//! - **The preamble and the epilogue are discarded.** Neither is surfaced, and
//!   nothing after the close-delimiter line is read at all.
//! - **A head is surfaced raw.** It runs from the byte after its delimiter line
//!   to the last byte before the blank line's CRLF, so an empty head is 0
//!   bytes long. Every field line in it is surfaced, as sent. A head line that
//!   begins with the dash-boundary is [`MultipartError::BoundaryInHead`].
//! - **Lines end at CRLF only.** A bare CR or a bare LF is a byte like any
//!   other, in a head and in content.
//! - **A body with no part** (`--boundary--`) yields [`Event::End`] alone.
//!   Whether such a body is acceptable is the layer above's decision.
//!
//! # The contiguous feed
//!
//! [`Framer::new`] builds a framer for a caller that keeps its input in one
//! buffer. A part head, or bytes that may yet begin a delimiter, that run past
//! the end of an input are left unconsumed. [`Events::consumed`] says where the
//! unconsumed bytes start, and the caller must offer them again at the front of
//! its next input. The framer keeps its place in what it has already read, so a
//! head that arrives a byte at a time is read once, not once per byte.
//!
//! Everything else is consumed as it is read. Once a delimiter's boundary has
//! matched, the rest of its line is read as state, whatever its padding's
//! length. So what the caller's buffer has to hold at once is the larger of two
//! things, and nothing longer: a whole part head and its blank line
//! (`max_head + 2` bytes), or a whole delimiter (the boundary's length plus 4,
//! at most 74 bytes).
//!
//! # The end of the body
//!
//! [`Framer::finish`] says the body has ended. A body may end on its
//! close-delimiter line's padding, because the CRLF before an epilogue is
//! optional, and `finish` proves that line. A body that ends anywhere else is
//! [`MultipartError::Unterminated`].

/// The longest boundary RFC 2046 §5.1.1 admits: "Boundary delimiters must not
/// appear within the encapsulated material, and must be no longer than 70
/// characters, not counting the two leading hyphens."
pub(crate) const MAX_BOUNDARY: usize = 70;

/// What every delimiter opens with: `delimiter := CRLF dash-boundary` up to the
/// boundary itself.
const OPENING: &[u8] = b"\r\n--";

/// How many bytes the stored delimiter can take.
const STORED: usize = OPENING.len() + MAX_BOUNDARY;

/// The only line break RFC 2046 §5.1.1's framing is written in.
const CRLF: &[u8] = b"\r\n";

/// RFC 2046 §5.1.1's `boundary := 0*69<bchars> bcharsnospace`.
///
/// One to seventy characters, which §5.1.1's prose states in words as well: the
/// boundary parameter "consists of 1 to 70 characters from a set of characters
/// known to be very robust through mail gateways, and NOT ending with white
/// space". The production is where the asymmetry lives: every character but the
/// last may be a `bchars`, which admits `SP`, and the last may not.
pub(crate) fn is_boundary(boundary: &[u8]) -> bool {
  let Some((last, head)) = boundary.split_last() else {
    // `0*69<bchars> bcharsnospace` names the last character unconditionally, so
    // the empty boundary is not one.
    return false;
  };
  head.len() <= MAX_BOUNDARY.saturating_sub(1)
    && head.iter().all(|byte| is_bchar(*byte))
    && is_bcharsnospace(*last)
}

/// RFC 2046 §5.1.1's `bchars := bcharsnospace / " "`.
const fn is_bchar(byte: u8) -> bool {
  is_bcharsnospace(byte) || byte == b' '
}

/// RFC 2046 §5.1.1's `bcharsnospace`, transcribed rule for rule:
///
/// ```text
/// bcharsnospace := DIGIT / ALPHA / "'" / "(" / ")" /
///                  "+" / "_" / "," / "-" / "." /
///                  "/" / ":" / "=" / "?"
/// ```
///
/// Neither this set nor RFC 9110 §5.6.2's `tchar` contains the other: `(`,
/// `)`, `,`, `/`, `:`, `=` and `?` are `bcharsnospace` and not `tchar`, while
/// `!`, `#`, `$`, `%`, `&`, `*`, `^`, `` ` ``, `|` and `~` are `tchar` and not
/// `bcharsnospace`. So neither check stands in for the other, however many
/// strings satisfy both. §5.1.1's reason for its own set is the transport
/// rather than the grammar: "characters known to be very robust through mail
/// gateways".
const fn is_bcharsnospace(byte: u8) -> bool {
  byte.is_ascii_alphanumeric()
    || matches!(
      byte,
      b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
    )
}

/// Why a multipart body could not be framed, or a framer could not be built.
///
/// Every variant but [`InvalidBoundary`](Self::InvalidBoundary) ends the body:
/// once a cursor has yielded one, the framer yields nothing more.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum MultipartError {
  /// The boundary is not RFC 2046 §5.1.1's
  /// `boundary := 0*69<bchars> bcharsnospace`: it is empty, longer than 70
  /// bytes, ends in a space, or holds a byte outside `bchars`.
  #[error("not an RFC 2046 boundary")]
  InvalidBoundary,
  /// A part head longer than the framer's `max_head`.
  ///
  /// The head is refused, never truncated. Its length is every byte from the
  /// one after its delimiter line to the last one before the blank line's
  /// CRLF, so the blank line does not count. It is refused at the first byte
  /// that takes that count past `max_head`, which can come after the head is
  /// already certain to be too long, because the CRLF that ends a line counts
  /// too.
  ///
  /// A head that is too long and also holds a line beginning with the
  /// dash-boundary gets whichever answer its bytes reach first: this one, at
  /// the first byte past `max_head`, or [`BoundaryInHead`](Self::BoundaryInHead),
  /// at the byte that completes the dash-boundary. When the byte that
  /// completes the dash-boundary also takes the head past `max_head`, the
  /// answer is this one.
  #[error("part head longer than the bound")]
  HeadTooLarge,
  /// A line inside a part that begins with the dash-boundary and is no
  /// delimiter line: behind its boundary stands neither padding and a CRLF,
  /// nor `--`, padding, and then a CRLF or the end of the body.
  ///
  /// Such a line is framing, so it cannot be content, and it is not a
  /// delimiter either. Before the first delimiter line the same line is
  /// preamble text instead. A line that the body's end cuts short is
  /// [`Unterminated`](Self::Unterminated), not this.
  #[error("a line beginning with the dash-boundary is no delimiter line")]
  MalformedDelimiter,
  /// A part-head line that begins with the dash-boundary.
  ///
  /// A delimiter needs a CRLF in front of its dash-boundary, and inside a head
  /// that CRLF belongs to the field line above, so such a line is no
  /// delimiter. It is not a field line either, because no line of a body part
  /// may begin with the dash-boundary.
  #[error("a part-head line begins with the dash-boundary")]
  BoundaryInHead,
  /// The body ended before its close-delimiter line did.
  ///
  /// [`Framer::finish`] answers this for a body that ends anywhere but on the
  /// close-delimiter line's padding: in the preamble, in a head, in content,
  /// or part way through a delimiter line, a close-delimiter line cut off after
  /// its CR included.
  #[error("the body ended before its close-delimiter line")]
  Unterminated,
}

/// An incremental RFC 2046 §5.1 multipart framer, with no heap.
///
/// It holds the delimiter `CRLF "--" boundary`, at most 74 bytes, inline, and
/// reads a body into [`Event`]s through [`feed`](Self::feed) and
/// [`finish`](Self::finish). The module's documentation gives the reading
/// rules.
///
/// `S` is the framer's scratch, which it owns. [`Framer::new`]'s framer is a
/// `Framer<[u8; 0]>`, because the contiguous feed keeps no part head of its
/// own and never reads its scratch.
///
/// `Framer<S>` is `Clone` whenever `S` is, and a copy taken part way through a
/// body carries on from the same place.
#[derive(Debug, Clone)]
pub struct Framer<S = [u8; 0]> {
  /// The state machine.
  core: Core,
  /// The scratch, which the framer owns. The contiguous feed never reads it.
  scratch: S,
}

impl Framer {
  /// Builds a framer for the contiguous feed.
  ///
  /// `boundary` is the value of the media type's `boundary` parameter, with any
  /// quotes already off. `max_head` bounds a part head: a longer one is
  /// [`MultipartError::HeadTooLarge`], never truncated, and the blank line's
  /// CRLF does not count towards it.
  ///
  /// A part head, or bytes that may yet begin a delimiter, that run past an
  /// input's end are left unconsumed, and the caller offers them again with
  /// more bytes appended. So a caller whose buffer cannot hold `max_head + 2`
  /// bytes, or 74, can stall with nothing consumed.
  ///
  /// # Errors
  ///
  /// [`MultipartError::InvalidBoundary`] when `boundary` is not RFC 2046
  /// §5.1.1's `boundary := 0*69<bchars> bcharsnospace`.
  pub fn new(boundary: &[u8], max_head: usize) -> Result<Self, MultipartError> {
    Ok(Self {
      core: Core::new(boundary, max_head)?,
      scratch: [],
    })
  }
}

impl<S: AsMut<[u8]>> Framer<S> {
  /// Gives the scratch back, so an embedder can reuse one buffer across bodies.
  pub fn into_scratch(self) -> S {
    self.scratch
  }

  /// Feeds the next input, and returns a cursor over the events it proves.
  ///
  /// The events borrow the cursor: process each one before pulling the next.
  /// The cursor is lazy, and reads only as far as the event it hands back.
  ///
  /// Under the contiguous feed the bytes after [`Events::consumed`] are not
  /// consumed: offer them again, at the front of the next input. An input
  /// shorter than the bytes the framer has already read there is not read at
  /// all, and consumes nothing.
  ///
  /// An error is the exception to all of this: the body has ended in it, so
  /// nothing is read, consumed or yielded after it, and the bytes after
  /// [`Events::consumed`] are not offered again. Once the body has ended
  /// without an error, every byte of every later input is consumed unread. After
  /// [`finish`](Self::finish), a feed is a caller error: it reads none of its
  /// input, consumes nothing, and yields only an [`Event::End`] that a dropped
  /// cursor left owed.
  pub fn feed<'c>(&'c mut self, input: &'c [u8]) -> Events<'c> {
    self.core.feed(input)
  }

  /// Says the body has ended, and returns a cursor over what that proves, then
  /// `None`, or [`MultipartError::Unterminated`].
  ///
  /// What the end proves is the close-delimiter line, when the body ends on its
  /// padding: that line's [`Event::PartEnd`] (every delimiter line but the
  /// first ends a part), then [`Event::End`]. A body with no part, ending at
  /// `--boundary--`, owes `End` alone.
  ///
  /// An `End` that a dropped cursor left owed, behind a close-delimiter line's
  /// `PartEnd`, is yielded and nothing after it. Once `End` has been yielded,
  /// by a feed or by an earlier `finish`, this yields nothing, and after an
  /// error it yields nothing too. In every other state it yields
  /// `Err(Unterminated)`.
  ///
  /// [`Events::consumed`] is 0 on this cursor, because it has no input.
  pub fn finish(&mut self) -> Events<'_> {
    self.core.finish()
  }
}

/// One thing a multipart body is made of, as the framer reads it.
///
/// A body yields, for each part in order, `PartStart`, any number of `Data`,
/// and `PartEnd`, and then `End`. Adjacent `Data` carry one part's content in
/// order. Where one input ended and the next began is not part of the content,
/// so join them to have it whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'e> {
  /// A part begins, and this is its head, read whole.
  PartStart(PartHead<'e>),
  /// The next bytes of the current part's content. Never empty.
  Data(&'e [u8]),
  /// The current part has ended: the delimiter line behind it is proven, to
  /// its CRLF, or to the end of the body for a close-delimiter line.
  PartEnd,
  /// The body has ended at its close-delimiter line. Nothing after that line
  /// is read.
  End,
}

/// A part's head, raw: every byte from the one after its delimiter line to the
/// last one before the blank line's CRLF.
///
/// Its field lines are surfaced as sent. Continuation lines, lines with no
/// colon, and lines holding a bare CR, a bare LF or any other octet are all
/// among them, because what a head may hold is the layer above's decision.
/// Lines end at CRLF only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartHead<'e> {
  /// The head's bytes, each field line with its CRLF.
  bytes: &'e [u8],
}

impl<'e> PartHead<'e> {
  /// How many bytes the head takes: every field line with its CRLF, and not the
  /// blank line. An empty head takes 0.
  pub fn len(&self) -> usize {
    self.bytes.len()
  }

  /// Whether the head is empty: its delimiter line was followed at once by the
  /// blank line.
  pub fn is_empty(&self) -> bool {
    self.bytes.is_empty()
  }

  /// The head's lines, in order, each without its CRLF.
  pub fn fields(&self) -> Fields<'e> {
    Fields { rest: self.bytes }
  }

  /// The value of the first line whose field name is `name`, compared ASCII
  /// case-insensitively.
  ///
  /// A line's field name is the bytes before its first colon, and its value is
  /// every byte after that colon, as sent: no white space is removed, and a
  /// continuation line below is not joined. A line with no colon has no field
  /// name. A repeated field is not detected, because the first line answers;
  /// [`fields`](Self::fields) sees every line.
  pub fn header(&self, name: &[u8]) -> Option<&'e [u8]> {
    self.fields().find_map(|line| {
      let colon = line.iter().position(|byte| *byte == b':')?;
      let field = line.get(..colon)?;
      if field.eq_ignore_ascii_case(name) {
        line.get(colon.saturating_add(1)..)
      } else {
        None
      }
    })
  }
}

/// The lines of a [`PartHead`], in order, each without its CRLF.
///
/// Returned by [`PartHead::fields`].
#[derive(Debug, Clone)]
pub struct Fields<'e> {
  /// The lines not yet handed out.
  rest: &'e [u8],
}

impl<'e> Iterator for Fields<'e> {
  type Item = &'e [u8];

  fn next(&mut self) -> Option<&'e [u8]> {
    let rest = self.rest;
    if rest.is_empty() {
      return None;
    }
    let Some(at) = rest.windows(CRLF.len()).position(|pair| pair == CRLF) else {
      // Every line of a framed head ends on its CRLF, so this is the remainder
      // of a head that has none. Handed out whole, to keep this total.
      self.rest = &[];
      return Some(rest);
    };
    self.rest = rest
      .get(at.saturating_add(CRLF.len())..)
      .unwrap_or_default();
    rest.get(..at)
  }
}

/// A cursor over the events that one input proves, or that the end of the
/// body proves.
///
/// Returned by [`Framer::feed`] and [`Framer::finish`]. It is not an
/// `Iterator`, because each event borrows the cursor: drop the event before
/// pulling the next one.
#[derive(Debug)]
pub struct Events<'c> {
  /// The framer's state.
  core: &'c mut Core,
  /// The input. Empty on a [`Framer::finish`] cursor.
  input: &'c [u8],
  /// What the cursor reads.
  source: Source,
  /// The next byte of `input` to read.
  pos: usize,
  /// Where the bytes of `input` not yet handed out begin: the current run of
  /// content, or the head being read.
  mark: usize,
  /// What [`Events::consumed`] answers.
  consumed: usize,
}

impl Events<'_> {
  /// The next event, `None` once this input proves nothing more, or the error
  /// that ends the body.
  ///
  /// The cursor is lazy: each call reads only as far as the event it hands
  /// back. Errors are terminal, so after one this framer yields nothing more,
  /// from this cursor or from any later one.
  // Not `Iterator::next`: the event borrows the cursor, which `Iterator`'s
  // `Item` cannot express.
  #[allow(clippy::should_implement_trait)]
  pub fn next(&mut self) -> Option<Result<Event<'_>, MultipartError>> {
    let input = self.input;
    loop {
      let step = match self.source {
        Source::Input => self.read(),
        Source::End => self.end(),
        Source::Nothing => self.owed(),
      }?;
      let event = match step {
        Step::Data { start, end } => match input.get(start..end) {
          Some(data) if !data.is_empty() => Event::Data(data),
          // `Data` is cut from bytes this cursor has read, and only when there
          // are some, so this arm is never taken. It keeps this total.
          _ => continue,
        },
        Step::Start { start, len } => Event::PartStart(PartHead {
          bytes: start
            .checked_add(len)
            .and_then(|end| input.get(start..end))
            .unwrap_or_default(),
        }),
        Step::PartEnd => Event::PartEnd,
        Step::End => Event::End,
        Step::Fail(error) => return Some(Err(error)),
      };
      return Some(Ok(event));
    }
  }

  /// How far into this input the framer has consumed.
  ///
  /// Right after each event it points at:
  ///
  /// | Event | `consumed()` points at |
  /// |---|---|
  /// | `PartStart` | the first content byte |
  /// | `Data` | the byte after the data |
  /// | `PartEnd` | the byte after the delimiter line's CRLF |
  /// | `End` | the byte after the close-delimiter line's CRLF |
  ///
  /// It is 0 on a [`Framer::finish`] cursor, and an `End` that an earlier
  /// cursor left owed does not move it. Once the cursor has answered `None`, it
  /// points past everything consumed: the whole input, but for a part head or
  /// bytes that may begin a delimiter running past its end, and once the body
  /// has ended, the whole input always. It stays 0 on a cursor that reads
  /// nothing: a feed after an error, after [`Framer::finish`], or shorter than
  /// the bytes the framer has already read at its front.
  ///
  /// A cursor may be dropped after any event. Every byte after this point is
  /// then unconsumed, and the contiguous feed reads it again from the front of
  /// the next input. After an error this stays where it was before the call
  /// that yielded the error.
  pub fn consumed(&self) -> usize {
    self.consumed
  }

  /// One feed cursor's step: the next event, or `None` once the input proves
  /// nothing more.
  fn read(&mut self) -> Option<Step> {
    loop {
      let flow = match self.core.state {
        State::Preamble(current) => self.preamble(current),
        State::Delimiter { tail, first } => self.delimiter(tail, first),
        State::Head(scan) => self.head(scan),
        State::Content(current) => self.content(current),
        State::EndOwed => {
          self.core.state = State::Ended;
          Flow::Yield(Step::End)
        }
        State::Ended => {
          // Nothing after the close-delimiter line is read: every byte is
          // consumed unseen.
          self.consumed = self.input.len();
          self.core.scanned = 0;
          Flow::Exhausted
        }
        State::Failed => Flow::Exhausted,
      };
      match flow {
        Flow::Continue => {}
        Flow::Yield(step) => return Some(step),
        Flow::Exhausted => return None,
      }
    }
  }

  /// The [`Framer::finish`] cursor's step.
  fn end(&mut self) -> Option<Step> {
    let step = match self.core.state {
      State::Failed | State::Ended => return None,
      State::EndOwed => {
        self.core.state = State::Ended;
        Step::End
      }
      // The body ended on a close-delimiter line's padding, which
      // `close-delimiter transport-padding [CRLF epilogue]` allows.
      State::Delimiter {
        tail: Tail::ClosePadding,
        first,
      } => {
        if first {
          self.core.state = State::Ended;
          Step::End
        } else {
          self.core.state = State::EndOwed;
          Step::PartEnd
        }
      }
      State::Preamble(_) | State::Delimiter { .. } | State::Head(_) | State::Content(_) => {
        self.core.state = State::Failed;
        Step::Fail(MultipartError::Unterminated)
      }
    };
    Some(step)
  }

  /// The step of a cursor that reads no input: a feed after
  /// [`Framer::finish`], or one shorter than the bytes the framer has already
  /// read at its front. It yields an owed `End`, and nothing else.
  fn owed(&mut self) -> Option<Step> {
    if self.core.state != State::EndOwed {
      return None;
    }
    self.core.state = State::Ended;
    Some(Step::End)
  }

  /// Reads the preamble, looking for the first delimiter line.
  fn preamble(&mut self, current: Match) -> Flow {
    let Some(&byte) = self.input.get(self.pos) else {
      // The bytes matched so far may still begin the first delimiter, so they
      // stay unconsumed.
      self.settle(self.pos.saturating_sub(usize::from(current.len)));
      return Flow::Exhausted;
    };
    if current == MID_LINE {
      if self.skip_to_cr() {
        self.core.state = State::Preamble(CR_MATCHED);
      }
      return Flow::Continue;
    }
    match self.core.advance(current, byte) {
      Advance::Partial(next) => {
        self.pos = self.pos.saturating_add(1);
        self.core.state = State::Preamble(next);
      }
      Advance::Committed => {
        self.pos = self.pos.saturating_add(1);
        self.core.state = State::Delimiter {
          tail: Tail::Boundary,
          first: true,
        };
      }
      // Preamble text, and the byte that broke the match is read again: it may
      // be the CR of `CRLF --boundary` itself.
      Advance::Broken => self.core.state = State::Preamble(MID_LINE),
    }
    Flow::Continue
  }

  /// Reads the rest of a line that began with the dash-boundary.
  fn delimiter(&mut self, tail: Tail, first: bool) -> Flow {
    let Some(&byte) = self.input.get(self.pos) else {
      // Once the boundary has matched, the line is read as state, so every
      // byte of it is consumed whatever the padding's length.
      self.settle(self.pos);
      return Flow::Exhausted;
    };
    match tail.step(byte) {
      TailStep::Next(next) => {
        self.pos = self.pos.saturating_add(1);
        self.core.state = State::Delimiter { tail: next, first };
        Flow::Continue
      }
      TailStep::Ordinary => {
        self.pos = self.pos.saturating_add(1);
        self.mark = self.pos;
        self.core.state = State::Head(HeadScan::NEW);
        // The first delimiter line ends no part.
        if first {
          Flow::Continue
        } else {
          self.settle(self.pos);
          Flow::Yield(Step::PartEnd)
        }
      }
      TailStep::Close => {
        self.pos = self.pos.saturating_add(1);
        self.settle(self.pos);
        if first {
          // A body with no part.
          self.core.state = State::Ended;
          Flow::Yield(Step::End)
        } else {
          // `End` follows at once, and stays owed if the cursor is dropped
          // first.
          self.core.state = State::EndOwed;
          Flow::Yield(Step::PartEnd)
        }
      }
      // Before the first delimiter line, a line that only began like one is
      // preamble text, and the byte that broke its tail is read again as
      // preamble.
      TailStep::Broken if first => {
        self.core.state = State::Preamble(MID_LINE);
        Flow::Continue
      }
      TailStep::Broken => {
        self.core.state = State::Failed;
        Flow::Yield(Step::Fail(MultipartError::MalformedDelimiter))
      }
    }
  }

  /// Reads a part head.
  fn head(&mut self, scan: HeadScan) -> Flow {
    let Some(&byte) = self.input.get(self.pos) else {
      // A head is surfaced whole, from one input, so a head this input ends
      // inside stays unconsumed. `scanned` keeps the framer's place in it, so
      // a re-offer resumes where this read stopped.
      self.settle(self.mark);
      return Flow::Exhausted;
    };
    self.core.visit();
    match self.core.head_step(scan, byte) {
      HeadStep::Next(next) => {
        self.pos = self.pos.saturating_add(1);
        self.core.state = State::Head(next);
        Flow::Continue
      }
      HeadStep::Done => {
        self.pos = self.pos.saturating_add(1);
        let start = self.mark;
        self.mark = self.pos;
        self.core.state = State::Content(LINE_START);
        self.settle(self.pos);
        Flow::Yield(Step::Start {
          start,
          len: scan.len,
        })
      }
      HeadStep::Fail(error) => {
        self.core.state = State::Failed;
        Flow::Yield(Step::Fail(error))
      }
    }
  }

  /// Reads a part's content, looking for the delimiter that ends it.
  fn content(&mut self, current: Match) -> Flow {
    let Some(&byte) = self.input.get(self.pos) else {
      // The bytes matched so far may still begin the delimiter, so they stay
      // unconsumed. The content before them is handed out first.
      let start = self.pos.saturating_sub(usize::from(current.len));
      if self.mark < start {
        let data = Step::Data {
          start: self.mark,
          end: start,
        };
        self.mark = start;
        self.settle(start);
        return Flow::Yield(data);
      }
      self.settle(start);
      return Flow::Exhausted;
    };
    if current == MID_LINE {
      if self.skip_to_cr() {
        self.core.state = State::Content(CR_MATCHED);
      }
      return Flow::Continue;
    }
    match self.core.advance(current, byte) {
      Advance::Partial(next) => {
        self.pos = self.pos.saturating_add(1);
        self.core.state = State::Content(next);
        Flow::Continue
      }
      Advance::Committed => {
        self.pos = self.pos.saturating_add(1);
        self.core.state = State::Delimiter {
          tail: Tail::Boundary,
          first: false,
        };
        // The delimiter ends where this read did, and the content before it is
        // the part's: the CRLF in front of the dash-boundary is the
        // delimiter's, not the content's.
        let start = self
          .pos
          .saturating_sub(usize::from(self.core.full(current.form)));
        if self.mark < start {
          let data = Step::Data {
            start: self.mark,
            end: start,
          };
          self.mark = self.pos;
          self.settle(start);
          Flow::Yield(data)
        } else {
          Flow::Continue
        }
      }
      // Content, and the byte that broke the match is read again: it may be the
      // CR of the delimiter itself.
      Advance::Broken => {
        self.core.state = State::Content(MID_LINE);
        Flow::Continue
      }
    }
  }

  /// Moves just past the next CR, which may begin `CRLF --boundary`, and
  /// answers `true`, or moves to the end of the input and answers `false`.
  fn skip_to_cr(&mut self) -> bool {
    let found = self
      .input
      .get(self.pos..)
      .and_then(|rest| rest.iter().position(|byte| *byte == b'\r'));
    match found {
      Some(at) => {
        self.pos = self.pos.saturating_add(at).saturating_add(1);
        true
      }
      None => {
        self.pos = self.input.len();
        false
      }
    }
  }

  /// Records that this input is consumed up to `consumed`, and that the
  /// framer has already read the bytes from there to where this read stopped.
  ///
  /// Those bytes are where the contiguous feed's carry lives: a part head, or
  /// bytes that may begin a delimiter, left at the front of the next input and
  /// not read twice.
  fn settle(&mut self, consumed: usize) {
    self.consumed = consumed;
    self.core.scanned = self.pos.saturating_sub(consumed);
  }
}

/// What a cursor reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
  /// Its input: a [`Framer::feed`] cursor.
  Input,
  /// The end of the body: a [`Framer::finish`] cursor.
  End,
  /// Nothing: a feed after [`Framer::finish`], or one shorter than the bytes
  /// the framer has already read at its front.
  Nothing,
}

/// What a cursor hands back, before its bytes are borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
  /// [`Event::Data`] over `input[start..end]`.
  Data {
    /// Where the data begins.
    start: usize,
    /// Where it ends.
    end: usize,
  },
  /// [`Event::PartStart`], with the head `len` bytes from `start`.
  Start {
    /// Where the head begins.
    start: usize,
    /// How long it is.
    len: usize,
  },
  /// [`Event::PartEnd`].
  PartEnd,
  /// [`Event::End`].
  End,
  /// The error that ends the body.
  Fail(MultipartError),
}

/// What reading the next byte, or the input's end, leads to.
enum Flow {
  /// Read on.
  Continue,
  /// Hand this back.
  Yield(Step),
  /// The input proves nothing more.
  Exhausted,
}

/// The framer's whole state, and no scratch: the state machine [`Framer`] is
/// built around.
#[derive(Debug, Clone)]
pub(crate) struct Core {
  /// The delimiter `CRLF "--" boundary`, in its first `delimiter` bytes.
  stored: [u8; STORED],
  /// How many bytes of `stored` the delimiter takes, from 5 to 74.
  delimiter: u8,
  /// The longest part head allowed.
  max_head: usize,
  /// Where the framer is in the body.
  state: State,
  /// How many bytes at the front of the next input the framer has already
  /// read: a part head, or bytes that may begin a delimiter, left unconsumed,
  /// or a delimiter a cursor dropped after the `Data` before it.
  scanned: usize,
  /// Whether [`Framer::finish`] has been called.
  finished: bool,
  /// How many times a part-head byte has been read: the test-only visit
  /// counter, which shows a re-offered head is not read again.
  #[cfg(test)]
  visits: usize,
}

impl Core {
  /// A framer's state at the start of a body.
  ///
  /// # Errors
  ///
  /// [`MultipartError::InvalidBoundary`] when `boundary` is not RFC 2046
  /// §5.1.1's `boundary`.
  pub(crate) fn new(boundary: &[u8], max_head: usize) -> Result<Self, MultipartError> {
    if !is_boundary(boundary) {
      return Err(MultipartError::InvalidBoundary);
    }
    let mut stored = [0; STORED];
    for (slot, byte) in stored.iter_mut().zip(OPENING.iter().chain(boundary)) {
      *slot = *byte;
    }
    let Ok(delimiter) = u8::try_from(OPENING.len().saturating_add(boundary.len())) else {
      return Err(MultipartError::InvalidBoundary);
    };
    Ok(Self {
      stored,
      delimiter,
      max_head,
      state: State::Preamble(LINE_START),
      scanned: 0,
      finished: false,
      #[cfg(test)]
      visits: 0,
    })
  }

  /// [`Framer::feed`].
  pub(crate) fn feed<'c>(&'c mut self, input: &'c [u8]) -> Events<'c> {
    let source = if self.finished || input.len() < self.scanned {
      Source::Nothing
    } else {
      Source::Input
    };
    let pos = if source == Source::Input {
      self.scanned
    } else {
      0
    };
    Events {
      core: self,
      input,
      source,
      pos,
      mark: 0,
      consumed: 0,
    }
  }

  /// [`Framer::finish`].
  pub(crate) fn finish(&mut self) -> Events<'_> {
    self.finished = true;
    Events {
      core: self,
      input: &[],
      source: Source::End,
      pos: 0,
      mark: 0,
      consumed: 0,
    }
  }

  /// How many bytes a delimiter takes in `form`.
  fn full(&self, form: Form) -> u8 {
    match form {
      Form::Crlf => self.delimiter,
      Form::LineStart => self.delimiter.saturating_sub(2),
    }
  }

  /// The byte that would extend `current`, or `None` once it is whole.
  fn expected(&self, current: Match) -> Option<u8> {
    if current.len >= self.full(current.form) {
      return None;
    }
    let at = current
      .form
      .offset()
      .checked_add(usize::from(current.len))?;
    self.stored.get(at).copied()
  }

  /// What `byte` does to the match `current`.
  fn advance(&self, current: Match, byte: u8) -> Advance {
    if self.expected(current) != Some(byte) {
      return Advance::Broken;
    }
    let len = current.len.saturating_add(1);
    if len >= self.full(current.form) {
      Advance::Committed
    } else {
      Advance::Partial(Match {
        form: current.form,
        len,
      })
    }
  }

  /// What `byte` does to the part head read as far as `scan`.
  ///
  /// Each byte is read once here, so a re-offered head costs nothing to read
  /// again. When one byte both takes the head past `max_head` and completes a
  /// dash-boundary line, the bound is asked first, so the answer is
  /// [`MultipartError::HeadTooLarge`].
  fn head_step(&self, scan: HeadScan, byte: u8) -> HeadStep {
    let mut len = scan.len;
    // How much of the dash-boundary the line holds so far, while it may still
    // be a dash-boundary line.
    let dash = match (scan.line, byte) {
      // The blank line's CR, or the first byte of a line: the next byte says.
      (HeadLine::Start, b'\r') => {
        return HeadStep::Next(HeadScan {
          len,
          line: HeadLine::StartCr,
        });
      }
      // The blank line, whose CRLF is not part of the head.
      (HeadLine::StartCr, b'\n') => return HeadStep::Done,
      // The CR began a line of the head, so it is one of the head's bytes.
      (HeadLine::StartCr, _) => {
        let Some(counted) = self.count(len) else {
          return HeadStep::Fail(MultipartError::HeadTooLarge);
        };
        len = counted;
        None
      }
      (HeadLine::Start, _) => Some(0),
      (HeadLine::Dash(matched), _) => Some(matched),
      (HeadLine::Text | HeadLine::TextCr, _) => None,
    };
    let Some(len) = self.count(len) else {
      return HeadStep::Fail(MultipartError::HeadTooLarge);
    };
    if scan.line == HeadLine::TextCr && byte == b'\n' {
      return HeadStep::Next(HeadScan {
        len,
        line: HeadLine::Start,
      });
    }
    if let Some(matched) = dash
      && self.expected(Match {
        form: Form::LineStart,
        len: matched,
      }) == Some(byte)
    {
      let matched = matched.saturating_add(1);
      if matched >= self.full(Form::LineStart) {
        return HeadStep::Fail(MultipartError::BoundaryInHead);
      }
      return HeadStep::Next(HeadScan {
        len,
        line: HeadLine::Dash(matched),
      });
    }
    let line = if byte == b'\r' {
      HeadLine::TextCr
    } else {
      HeadLine::Text
    };
    HeadStep::Next(HeadScan { len, line })
  }

  /// `len` with one more head byte, or `None` when that is past `max_head`.
  fn count(&self, len: usize) -> Option<usize> {
    len
      .checked_add(1)
      .filter(|counted| *counted <= self.max_head)
  }

  /// Counts one read of a part-head byte.
  #[cfg(test)]
  fn visit(&mut self) {
    self.visits = self.visits.saturating_add(1);
  }

  /// Counts one read of a part-head byte, which only test builds keep.
  #[cfg(not(test))]
  fn visit(&mut self) {}
}

/// Where the framer is in the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
  /// Before the first delimiter line, looking for one.
  Preamble(Match),
  /// Reading the rest of a line that began with the dash-boundary.
  Delimiter {
    /// How far past the boundary the line has got.
    tail: Tail,
    /// Whether this is the body's first delimiter line, which ends no part.
    first: bool,
  },
  /// Reading a part head.
  Head(HeadScan),
  /// Reading a part's content, looking for the delimiter that ends it.
  Content(Match),
  /// A close-delimiter line's `PartEnd` has been yielded, and its `End` not
  /// yet.
  EndOwed,
  /// `End` has been yielded.
  Ended,
  /// An error has been yielded.
  Failed,
}

/// How much of the stored delimiter the latest bytes match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Match {
  /// Which of the delimiter's two forms is matched.
  form: Form,
  /// How many of that form's bytes have matched.
  len: u8,
}

/// At a line's start with nothing read: `--boundary` may begin here.
const LINE_START: Match = Match {
  form: Form::LineStart,
  len: 0,
};

/// Inside a line with nothing matched: only `CRLF --boundary` may begin.
const MID_LINE: Match = Match {
  form: Form::Crlf,
  len: 0,
};

/// A CR read, which may begin `CRLF --boundary`.
const CR_MATCHED: Match = Match {
  form: Form::Crlf,
  len: 1,
};

/// The two forms a delimiter is matched in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
  /// `CRLF --boundary`: the stored delimiter, whole.
  Crlf,
  /// `--boundary` alone, at a line start with no CRLF of its own before it in
  /// the region: the body's start, and a part's first content byte, whose CRLF
  /// is the head's blank line.
  LineStart,
}

impl Form {
  /// Where this form begins in the stored delimiter.
  const fn offset(self) -> usize {
    match self {
      Self::Crlf => 0,
      Self::LineStart => 2,
    }
  }
}

/// What one byte does to a delimiter match.
enum Advance {
  /// The match is longer, and not yet whole.
  Partial(Match),
  /// The dash-boundary has matched in full, so the line is framing.
  Committed,
  /// The byte does not extend the match.
  Broken,
}

/// How far a line that began with the dash-boundary has got past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tail {
  /// Right after the boundary.
  Boundary,
  /// After padding behind the boundary.
  Padding,
  /// After one hyphen behind the boundary.
  OneDash,
  /// After the close-delimiter's two hyphens, and any padding behind them.
  ClosePadding,
  /// After the CR that may end a delimiter line.
  Cr,
  /// After the CR that may end a close-delimiter line.
  CloseCr,
}

/// What one byte does to a line's tail.
enum TailStep {
  /// The line goes on.
  Next(Tail),
  /// A delimiter line, proven at its CRLF.
  Ordinary,
  /// A close-delimiter line, proven at its CRLF.
  Close,
  /// No delimiter line of either kind.
  Broken,
}

impl Tail {
  /// What `byte` does to this tail.
  ///
  /// `transport-padding := *LWSP-char`, a space or a tab, may stand after the
  /// boundary or after the close-delimiter's `--`, and the `--` comes straight
  /// after the boundary.
  fn step(self, byte: u8) -> TailStep {
    match (self, byte) {
      (Self::Boundary | Self::Padding, b' ' | b'\t') => TailStep::Next(Self::Padding),
      (Self::Boundary | Self::Padding, b'\r') => TailStep::Next(Self::Cr),
      (Self::Boundary, b'-') => TailStep::Next(Self::OneDash),
      (Self::OneDash, b'-') | (Self::ClosePadding, b' ' | b'\t') => {
        TailStep::Next(Self::ClosePadding)
      }
      (Self::ClosePadding, b'\r') => TailStep::Next(Self::CloseCr),
      (Self::Cr, b'\n') => TailStep::Ordinary,
      (Self::CloseCr, b'\n') => TailStep::Close,
      _ => TailStep::Broken,
    }
  }
}

/// How far into a part head the framer has read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeadScan {
  /// The head bytes read so far: every byte but a CR at a line's start, which
  /// waits for the byte behind it to say whether it is the blank line's.
  len: usize,
  /// Where in its current line.
  line: HeadLine,
}

impl HeadScan {
  /// A head with nothing read.
  const NEW: Self = Self {
    len: 0,
    line: HeadLine::Start,
  };
}

/// Where in a part-head line the framer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadLine {
  /// At a line's start.
  Start,
  /// After a CR at a line's start: the blank line's, or a line's first byte.
  StartCr,
  /// In a line whose bytes so far are this many bytes of the dash-boundary.
  Dash(u8),
  /// In a line that is no dash-boundary line, after a byte that is not a CR.
  Text,
  /// In a line that is no dash-boundary line, after a CR.
  TextCr,
}

/// What one byte does to a part head.
enum HeadStep {
  /// The head goes on.
  Next(HeadScan),
  /// The blank line: the head is whole.
  Done,
  /// The head is refused.
  Fail(MultipartError),
}

#[cfg(test)]
mod tests;
