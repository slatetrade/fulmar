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
//! # The discontiguous feed
//!
//! [`Framer::with_scratch`] builds a framer for a caller whose inputs are
//! separate buffers, such as the chunks of a chunked body. Each input is
//! consumed whole, so nothing is offered again:
//!
//! - bytes at the end of an input that may yet begin a delimiter are kept as a
//!   length into the framer's own copy of the delimiter. When the next input
//!   shows they are content, they are handed out from that copy, before any of
//!   the next input's bytes;
//! - every part head is copied into the scratch the framer owns, and handed out
//!   from there once its blank line arrives, whether it came in one input or
//!   ran past the end of one.
//!
//! Content is never copied. Every [`Event::Data`] borrows the input, or the
//! framer's copy of the delimiter for the at most 73 bytes held across an
//! input's end.
//!
//! The two feeds are one state machine and differ only in where those bytes
//! go. A body read through either, however it is cut into inputs, yields the
//! same events once adjacent [`Event::Data`] are joined.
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
/// [`InvalidBoundary`](Self::InvalidBoundary) and
/// [`ScratchTooShort`](Self::ScratchTooShort) refuse to build a framer. Every
/// other variant ends the body: once a cursor has yielded one, the framer
/// yields nothing more.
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
  /// [`Framer::with_scratch`]'s `max_head` is longer than its scratch.
  ///
  /// The discontiguous feed copies every part head into the scratch, so the
  /// scratch has to hold the longest head `max_head` admits. A `Vec<u8>` gives
  /// its length, not its capacity, so one built by `Vec::with_capacity` holds
  /// no head at all.
  #[error("max_head is longer than the scratch")]
  ScratchTooShort,
  /// The scratch got shorter than `max_head` after the framer was built.
  ///
  /// The scratch's `as_mut` must give the same slice on every call, as every
  /// core, alloc and std type does. A later slice shorter than `max_head`
  /// breaks that, whether or not a part head needs the room it lost. A
  /// [`Framer::feed`] or [`Framer::finish`] given such a slice while the body
  /// is still being read makes this error owed at once, as an `End` can be
  /// owed: a cursor dropped unpulled does not lose it, and a slice that grows
  /// back does not undo it. The first cursor that may answer it then answers
  /// it first, before it reads, resolves or hands out anything, so nothing is
  /// consumed and nothing panics. That cursor is the one that saw the shrink,
  /// or the next feed before `finish`, or the next `finish`, whatever input or
  /// slice it is given.
  ///
  /// A feed after `finish` neither sees a shrink nor answers one: it leaves
  /// this error owed for the next `finish`. A shrink seen while an
  /// [`Event::End`] is owed, once the body has ended, or after an error makes
  /// nothing owed, because those read and resolve nothing: the owed `End`
  /// still comes, and nothing after it.
  #[error("the scratch got shorter than max_head")]
  ScratchShrank,
}

/// An incremental RFC 2046 §5.1 multipart framer, with no heap.
///
/// It holds the delimiter `CRLF "--" boundary`, at most 74 bytes, inline, and
/// reads a body into [`Event`]s through [`feed`](Self::feed) and
/// [`finish`](Self::finish). The module's documentation gives the reading
/// rules.
///
/// `S` is the framer's scratch, which it owns.
///
/// - [`Framer::new`] builds a framer for the contiguous feed. It is a
///   `Framer<[u8; 0]>`, because that feed keeps no part head of its own and
///   never reads its scratch.
/// - [`Framer::with_scratch`] builds one for the discontiguous feed, which
///   keeps every part head in `S`. That is an owned `[u8; N]` on every tier, a
///   `Box<[u8]>` or a `Vec<u8>` on the heap tiers, or a borrowed `&mut [u8]`.
///   Because the framer owns it, an embedder can hold the framer and its
///   scratch side by side, as two fields of one struct.
///
/// `Framer<S>` is `Clone` whenever `S` is, and a copy taken part way through a
/// body carries on from the same place.
///
/// `Debug` is for every `S`, and prints the state machine's counters and flags
/// alone. It prints no byte of the scratch, which holds every part head copied
/// into it and keeps the stale heads of earlier parts, and none of the
/// delimiter: a head carries field names and filenames, and the boundary comes
/// from the peer's `Content-Type`.
#[derive(Clone)]
pub struct Framer<S = [u8; 0]> {
  /// The state machine.
  core: Core,
  /// The scratch, which the framer owns. The contiguous feed never reads it.
  scratch: S,
}

impl<S> core::fmt::Debug for Framer<S> {
  /// The state machine alone, and nothing of `S`: the scratch holds every part
  /// head copied into it, stale bytes of earlier heads included, and a head
  /// carries field names and filenames.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Framer")
      .field("core", &self.core)
      .finish_non_exhaustive()
  }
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
  /// Builds a framer for the discontiguous feed, which keeps its part heads in
  /// `scratch`.
  ///
  /// `boundary` and `max_head` are as in [`Framer::new`]. Each input is
  /// consumed whole. Bytes that may yet begin a delimiter are kept as a length
  /// into the framer's own copy of the delimiter, and every part head is copied
  /// into `scratch` and handed out from there.
  ///
  /// The scratch's length is read once, here, and a `max_head` longer than it
  /// is refused. From then on the bound is `max_head`, as in [`Framer::new`],
  /// and a longer scratch is used only up to `max_head` bytes. A `Vec<u8>`
  /// gives its length, not its capacity, so build it with `vec![0; n]`.
  ///
  /// The scratch's `as_mut` must give the same slice on every call, as every
  /// core, alloc and std type does, and the framer owns `scratch`, so a caller
  /// cannot swap it between calls. A later slice shorter than `max_head` is
  /// refused from the first [`feed`](Self::feed) or [`finish`](Self::finish)
  /// given it, whether or not a part head needs the room: from that call on
  /// [`MultipartError::ScratchShrank`] is owed, even if its cursor is dropped
  /// unpulled or the slice grows back, and the first cursor that may answer it
  /// gives it before it reads, consumes, resolves or hands out anything. That
  /// variant's documentation says which calls answer it. A slice of the right
  /// length over other storage cannot be detected: the framer then works in
  /// whatever that storage holds, and nothing panics and nothing is unsound,
  /// but the events are unspecified.
  ///
  /// # Errors
  ///
  /// [`MultipartError::InvalidBoundary`] when `boundary` is not RFC 2046
  /// §5.1.1's `boundary := 0*69<bchars> bcharsnospace`, and
  /// [`MultipartError::ScratchTooShort`] when `max_head` is longer than
  /// `scratch`.
  pub fn with_scratch(
    boundary: &[u8],
    mut scratch: S,
    max_head: usize,
  ) -> Result<Self, MultipartError> {
    let room = scratch.as_mut().len();
    let mut core = Core::new(boundary, max_head)?;
    if max_head > room {
      return Err(MultipartError::ScratchTooShort);
    }
    core.discontiguous = true;
    Ok(Self { core, scratch })
  }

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
  /// consumed, and the caller must offer them again, at the front of the next
  /// input. There, an input shorter than the bytes the framer has already read
  /// at its front is not read at all, and consumes nothing. Under the
  /// discontiguous feed the input is consumed whole once the cursor has
  /// answered `None`. A cursor dropped before then leaves the bytes after
  /// [`Events::consumed`] unconsumed, and they may be offered again on their
  /// own, in pieces of any length: they give the same events as if offered
  /// whole, and each piece is consumed whole in turn.
  ///
  /// An error is the exception to all of this: the body has ended in it, so
  /// nothing is read, consumed or yielded after it, and the bytes after
  /// [`Events::consumed`] are not offered again. Once the body has ended
  /// without an error, every byte of every later input is consumed unread. After
  /// [`finish`](Self::finish), a feed is a caller error: it reads none of its
  /// input, consumes nothing, and yields only an [`Event::End`] that a dropped
  /// cursor left owed.
  ///
  /// Under the discontiguous feed, a scratch slice shorter than `max_head`
  /// given to a feed before `finish` while the body is still being read makes
  /// [`MultipartError::ScratchShrank`] owed. This feed's cursor, or the next
  /// feed's before `finish`, answers it first, with nothing read or consumed,
  /// even if the slice has grown back. A feed after `finish` sees no shrink
  /// and answers none, and leaves one already owed for the next `finish`. An
  /// owed `End` still comes first, and once the body has ended or failed a
  /// feed answers as above.
  pub fn feed<'c>(&'c mut self, input: &'c [u8]) -> Events<'c> {
    self.core.feed(input, self.scratch.as_mut())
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
  /// Under the discontiguous feed, a scratch slice shorter than `max_head`
  /// while the body is still being read makes this answer
  /// [`MultipartError::ScratchShrank`] instead of resolving the end, and so
  /// does a shrink an earlier call saw that no cursor has answered yet, even
  /// if the slice has grown back. An owed `End` still comes first, and once
  /// the body has ended or failed this answers as above.
  ///
  /// [`Events::consumed`] is 0 on this cursor, because it has no input.
  pub fn finish(&mut self) -> Events<'_> {
    self.core.finish(self.scratch.as_mut())
  }
}

/// One thing a multipart body is made of, as the framer reads it.
///
/// A body yields, for each part in order, `PartStart`, any number of `Data`,
/// and `PartEnd`, and then `End`. Adjacent `Data` carry one part's content in
/// order. Where one input ended and the next began is not part of the content,
/// so join them to have it whole.
#[derive(Clone, Copy, PartialEq, Eq)]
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

impl core::fmt::Debug for Event<'_> {
  /// The variant, a head through its own `Debug`, which prints a length, and a
  /// content run's length; never a byte of either.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::PartStart(head) => f.debug_tuple("PartStart").field(head).finish(),
      Self::Data(data) => f
        .debug_struct("Data")
        .field("len", &data.len())
        .finish_non_exhaustive(),
      Self::PartEnd => f.write_str("PartEnd"),
      Self::End => f.write_str("End"),
    }
  }
}

/// A part's head, raw: every byte from the one after its delimiter line to the
/// last one before the blank line's CRLF.
///
/// Its field lines are surfaced as sent. Continuation lines, lines with no
/// colon, and lines holding a bare CR, a bare LF or any other octet are all
/// among them, because what a head may hold is the layer above's decision.
/// Lines end at CRLF only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PartHead<'e> {
  /// The head's bytes, each field line with its CRLF.
  bytes: &'e [u8],
}

impl core::fmt::Debug for PartHead<'_> {
  /// The head's length; never a field line, which carries a part's name, its
  /// filename and its content type.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("PartHead")
      .field("len", &self.bytes.len())
      .finish_non_exhaustive()
  }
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
#[derive(Clone)]
pub struct Fields<'e> {
  /// The lines not yet handed out.
  rest: &'e [u8],
}

impl core::fmt::Debug for Fields<'_> {
  /// How many bytes of field lines are left; never a line.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Fields")
      .field("remaining_len", &self.rest.len())
      .finish_non_exhaustive()
  }
}

impl<'e> Iterator for Fields<'e> {
  type Item = &'e [u8];

  fn next(&mut self) -> Option<&'e [u8]> {
    let rest = self.rest;
    if rest.is_empty() {
      return None;
    }
    #[cfg(feature = "memspan")]
    let found = if rest.len() >= MEMSPAN_PART_HEAD_MIN {
      find_crlf_memspan_cold(rest)
    } else {
      find_crlf_inline(rest)
    };
    #[cfg(not(feature = "memspan"))]
    let found = find_crlf_swar(rest);
    let Some(at) = found else {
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
///
/// `Debug` prints the framer's state and the cursor's positions, and no byte of
/// the input or of the scratch: the input is the body's content, which can be a
/// password, and the scratch holds part heads.
pub struct Events<'c> {
  /// The framer's state.
  core: &'c mut Core,
  /// The input. Empty on a [`Framer::finish`] cursor.
  input: &'c [u8],
  /// The part of the scratch the framer works in: the first `max_head` bytes of
  /// the slice the scratch's `as_mut` gave this call. It is empty under the
  /// contiguous feed, which never reads its scratch, and when that slice is
  /// shorter than `max_head`, over which no cursor reads.
  scratch: &'c mut [u8],
  /// What the cursor reads.
  source: Source,
  /// The next byte of `input` to read.
  pos: usize,
  /// Where the bytes of `input` not yet handed out begin: the current run of
  /// content, or the head being read.
  mark: usize,
  /// What [`Events::consumed`] answers.
  consumed: usize,
  /// The `memspan` dispatch tier, taken once in `Core::feed` for inputs of at
  /// least `MEMSPAN_THRESHOLD` bytes, so `Events::read`'s state-machine loop
  /// stays free of CPU-detection loads.
  #[cfg(feature = "memspan")]
  tier: memspan::Tier,
}

impl core::fmt::Debug for Events<'_> {
  /// The framer's state, what the cursor reads, its positions, and the lengths
  /// of the input and the scratch, never their bytes: the input is the body's
  /// content, which can be a password, and the scratch holds part heads.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Events")
      .field("core", &self.core)
      .field("source", &self.source)
      .field("input_len", &self.input.len())
      .field("scratch_len", &self.scratch.len())
      .field("pos", &self.pos)
      .field("mark", &self.mark)
      .field("consumed", &self.consumed)
      .finish_non_exhaustive()
  }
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
      // A shrink seen while the body was open is owed, as an `End` can be: the
      // first cursor that may answer it does, before anything is read,
      // resolved or lent, whatever slice it got. A feed after `finish()`
      // leaves it owed for the next `finish()`.
      let step = if self.core.state == State::ShrinkOwed && self.source != Source::AfterFinish {
        self.core.state = State::Failed;
        Some(Step::Fail(MultipartError::ScratchShrank))
      } else {
        match self.source {
          Source::Input => self.read(),
          Source::End => self.end(),
          Source::Nothing | Source::AfterFinish => self.owed(),
        }
      }?;
      let event = match step {
        Step::Data { start, end } => match input.get(start..end) {
          Some(data) if !data.is_empty() => Event::Data(data),
          // `Data` is cut from bytes this cursor has read, and only when there
          // are some, so this arm is never taken. It keeps this total.
          _ => continue,
        },
        // Checked before the stored delimiter is borrowed, so that no borrow of
        // the cursor is live on the arm that reads on.
        Step::Carry { form, len } => match form.offset().checked_add(usize::from(len)) {
          Some(end) if len > 0 && end <= STORED => {
            Event::Data(self.core.stored.get(form.offset()..end).unwrap_or_default())
          }
          // A carry is 1 to 73 bytes of the stored delimiter, so this arm is
          // never taken. It keeps this total.
          _ => continue,
        },
        Step::Start { start, len } => Event::PartStart(PartHead {
          bytes: start
            .checked_add(len)
            .and_then(|end| input.get(start..end))
            .unwrap_or_default(),
        }),
        Step::Held { len } => match self.scratch.get(..len) {
          Some(bytes) => Event::PartStart(PartHead { bytes }),
          // The head was copied into this very slice before the step was
          // handed back, so this arm is never taken. It keeps this total
          // without handing out a head that is not the one read.
          None => {
            self.core.state = State::Failed;
            return Some(Err(MultipartError::ScratchShrank));
          }
        },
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
  /// It is 0 on a [`Framer::finish`] cursor. An `End` that an earlier cursor
  /// left owed does not move it, and neither does a `Data` handed out of the
  /// discontiguous feed's carry, the bytes an earlier input ended on. Once the
  /// cursor has answered `None` and the body has not failed, it points past
  /// everything consumed: under the discontiguous feed the whole input, and
  /// under the contiguous feed the whole input but for a part head or bytes
  /// that may begin a delimiter running past its end. Once the body has ended
  /// without an error it is the whole input in both. It stays 0 on a cursor
  /// that reads nothing: a feed after an error, after [`Framer::finish`], or,
  /// under the contiguous feed, shorter than the bytes the framer has already
  /// read at its front.
  ///
  /// A cursor may be dropped after any event. Every byte after this point is
  /// then unconsumed, and the next input begins with it: the contiguous feed's
  /// caller must offer it at the front of its next input, and the discontiguous
  /// feed's may offer it on its own, in pieces of any length. An error is the
  /// exception, because the body has ended in it and no input is read again:
  /// there this stays where it was before the call that yielded the error, and
  /// the bytes after it are not offered.
  pub fn consumed(&self) -> usize {
    self.consumed
  }

  /// The boundary of the body this cursor reads, without the dash-boundary's
  /// hyphens.
  pub(crate) fn boundary(&self) -> &[u8] {
    self.core.boundary()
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
        // An owed shrink is answered in `next` before any cursor reads, so
        // this cursor reads nothing in it, as after an error.
        State::ShrinkOwed | State::Failed => Flow::Exhausted,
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
      // An owed shrink is answered in `next` before this cursor resolves
      // anything, so it resolves nothing in it, as after an error.
      State::ShrinkOwed | State::Failed | State::Ended => return None,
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
  /// [`Framer::finish`], or a contiguous one shorter than the bytes the framer
  /// has already read at its front. It yields an owed `End`, and nothing else.
  fn owed(&mut self) -> Option<Step> {
    if self.core.state != State::EndOwed {
      return None;
    }
    self.core.state = State::Ended;
    Some(Step::End)
  }

  /// Reads the preamble, looking for the first delimiter line.
  fn preamble(&mut self, mut current: Match) -> Flow {
    let mut pos = self.pos;
    loop {
      let Some(&byte) = self.input.get(pos) else {
        self.pos = pos;
        self.core.state = State::Preamble(current);
        if self.core.discontiguous {
          // The input is consumed whole. The bytes matched so far live on in the
          // match itself, and before the first delimiter they are never data, so
          // nothing else needs keeping.
          self.settle(pos);
        } else {
          // The bytes matched so far may still begin the first delimiter, so they
          // stay unconsumed.
          self.settle(pos.saturating_sub(usize::from(current.len)));
        }
        return Flow::Exhausted;
      };
      if current == MID_LINE {
        self.pos = pos;
        self.core.state = if self.skip_to_cr() {
          State::Preamble(CR_MATCHED)
        } else {
          State::Preamble(MID_LINE)
        };
        return Flow::Continue;
      }
      if pos == self.pos
        && let Some(need) = self.core.remaining_delimiter(current)
        && let Some(rest) = self.input.get(pos..)
        && rest.starts_with(need)
      {
        self.pos = pos.saturating_add(need.len());
        self.core.state = State::Delimiter {
          tail: Tail::Boundary,
          first: true,
        };
        return Flow::Continue;
      }
      match self.core.advance(current, byte) {
        Advance::Partial(next) => {
          pos = pos.saturating_add(1);
          current = next;
        }
        Advance::Committed => {
          self.pos = pos.saturating_add(1);
          self.core.state = State::Delimiter {
            tail: Tail::Boundary,
            first: true,
          };
          return Flow::Continue;
        }
        // Preamble text, and the byte that broke the match is read again: it may
        // be the CR of `CRLF --boundary` itself.
        Advance::Broken => {
          self.pos = pos;
          self.core.state = State::Preamble(MID_LINE);
          return Flow::Continue;
        }
      }
    }
  }

  /// Reads the rest of a line that began with the dash-boundary.
  fn delimiter(&mut self, mut tail: Tail, first: bool) -> Flow {
    let mut pos = self.pos;
    loop {
      let Some(&byte) = self.input.get(pos) else {
        self.pos = pos;
        self.core.state = State::Delimiter { tail, first };
        // Once the boundary has matched, the line is read as state, so every
        // byte of it is consumed whatever the padding's length.
        self.settle(pos);
        return Flow::Exhausted;
      };
      match tail.step(byte) {
        TailStep::Next(next) => {
          pos = pos.saturating_add(1);
          tail = next;
        }
        TailStep::Ordinary => {
          pos = pos.saturating_add(1);
          self.pos = pos;
          self.mark = pos;
          self.core.state = State::Head(HeadScan::NEW);
          // The first delimiter line ends no part.
          if first {
            return Flow::Continue;
          }
          self.settle(pos);
          return Flow::Yield(Step::PartEnd);
        }
        TailStep::Close => {
          pos = pos.saturating_add(1);
          self.pos = pos;
          self.settle(pos);
          if first {
            // A body with no part.
            self.core.state = State::Ended;
            return Flow::Yield(Step::End);
          }
          // `End` follows at once, and stays owed if the cursor is dropped
          // first.
          self.core.state = State::EndOwed;
          return Flow::Yield(Step::PartEnd);
        }
        // Before the first delimiter line, a line that only began like one is
        // preamble text, and the byte that broke its tail is read again as
        // preamble.
        TailStep::Broken if first => {
          self.pos = pos;
          self.core.state = State::Preamble(MID_LINE);
          return Flow::Continue;
        }
        TailStep::Broken => {
          self.pos = pos;
          return self.fail(MultipartError::MalformedDelimiter);
        }
      }
    }
  }

  /// Reads a part head.
  fn head(&mut self, mut scan: HeadScan) -> Flow {
    let mut pos = self.pos;
    loop {
      let Some(&byte) = self.input.get(pos) else {
        self.pos = pos;
        self.core.state = State::Head(scan);
        if !self.core.discontiguous {
          // A head is surfaced whole, from one input, so a head this input ends
          // inside stays unconsumed. `scanned` keeps the framer's place in it,
          // so a re-offer resumes where this read stopped.
          self.settle(self.mark);
          return Flow::Exhausted;
        }
        // The head read so far joins what the scratch holds of it, and the input
        // is consumed whole. A CR at a line's start is not one of the head's
        // bytes until the byte behind it says so, so it stays out: the scratch
        // may be exactly `max_head` bytes long, and the head may already fill it.
        let end = if scan.line == HeadLine::StartCr && self.mark < pos {
          pos.saturating_sub(1)
        } else {
          pos
        };
        if !self.hold(self.mark, end) {
          return self.fail(MultipartError::ScratchShrank);
        }
        self.mark = pos;
        self.settle(pos);
        return Flow::Exhausted;
      };
      if scan.line == HeadLine::Text
        && let Some(rest) = self.input.get(pos..)
      {
        let budget = self.core.max_head.saturating_sub(scan.len);
        let window_len = rest.len().min(budget);
        if window_len > 0
          && let Some(window) = rest.get(..window_len)
        {
          #[cfg(feature = "memspan")]
          let cr = find_byte_inline(b'\r', window);
          #[cfg(not(feature = "memspan"))]
          let cr = find_byte_swar(b'\r', window);
          match cr {
            Some(at) => {
              let step = at.saturating_add(1);
              self.core.visit_n(step);
              pos = pos.saturating_add(step);
              scan = HeadScan {
                len: scan.len.saturating_add(step),
                line: HeadLine::TextCr,
              };
              continue;
            }
            None => {
              self.core.visit_n(window_len);
              pos = pos.saturating_add(window_len);
              scan.len = scan.len.saturating_add(window_len);
              continue;
            }
          }
        }
      }
      self.core.visit();
      match self.core.head_step(scan, byte) {
        HeadStep::Next(next) => {
          // A CR that began this line at the end of an earlier input was kept
          // out of the scratch, and this byte makes it one of the head's: it goes
          // in ahead of this input's bytes.
          if self.core.discontiguous
            && scan.line == HeadLine::StartCr
            && pos == self.mark
            && !self.keep(b"\r")
          {
            self.pos = pos;
            return self.fail(MultipartError::ScratchShrank);
          }
          pos = pos.saturating_add(1);
          scan = next;
        }
        HeadStep::Done => {
          let start = self.mark;
          // The head ends before the blank line's CR. The discontiguous feed
          // hands every head out of its scratch: the part that came in earlier
          // inputs is there already, and the rest joins it, all of it when the
          // head came whole in this input. The contiguous feed borrows the head
          // from this input.
          let step = if self.core.discontiguous {
            let rest = scan.len.saturating_sub(self.core.held);
            if !self.hold(start, start.saturating_add(rest)) {
              self.pos = pos;
              return self.fail(MultipartError::ScratchShrank);
            }
            self.core.held = 0;
            Step::Held { len: scan.len }
          } else {
            Step::Start {
              start,
              len: scan.len,
            }
          };
          pos = pos.saturating_add(1);
          self.pos = pos;
          self.mark = pos;
          self.core.state = State::Content(LINE_START);
          self.settle(pos);
          return Flow::Yield(step);
        }
        HeadStep::Fail(error) => {
          self.pos = pos;
          return self.fail(error);
        }
      }
    }
  }

  /// Reads a part's content, looking for the delimiter that ends it.
  fn content(&mut self, mut current: Match) -> Flow {
    let mut pos = self.pos;
    loop {
      let Some(&byte) = self.input.get(pos) else {
        self.pos = pos;
        self.core.state = State::Content(current);
        // The bytes matched so far may still begin the delimiter. The content
        // before them is handed out first.
        let start = pos.saturating_sub(self.in_input(current));
        if self.mark < start {
          let data = Step::Data {
            start: self.mark,
            end: start,
          };
          self.mark = start;
          self.give_back(start);
          self.settle(start);
          return Flow::Yield(data);
        }
        if self.core.discontiguous {
          // The input is consumed whole, and the matched bytes become the carry:
          // a length into the stored delimiter, in the match's form, handed out
          // from there if the next input shows they are content.
          self.core.carry = current.len;
          self.mark = pos;
          self.settle(pos);
        } else {
          // They stay unconsumed, and the caller offers them again.
          self.settle(start);
        }
        return Flow::Exhausted;
      };
      if current == MID_LINE {
        self.pos = pos;
        self.core.state = if self.skip_to_cr() {
          State::Content(CR_MATCHED)
        } else {
          State::Content(MID_LINE)
        };
        return Flow::Continue;
      }
      if pos == self.pos
        && let Some(need) = self.core.remaining_delimiter(current)
        && let Some(rest) = self.input.get(pos..)
        && rest.starts_with(need)
      {
        pos = pos.saturating_add(need.len());
        self.pos = pos;
        self.core.state = State::Delimiter {
          tail: Tail::Boundary,
          first: false,
        };
        let whole = Match {
          form: current.form,
          len: self.core.full(current.form),
        };
        let start = pos.saturating_sub(self.in_input(whole));
        self.core.carry = 0;
        if self.mark < start {
          let data = Step::Data {
            start: self.mark,
            end: start,
          };
          self.mark = pos;
          self.give_back(start);
          self.settle(start);
          return Flow::Yield(data);
        }
        return Flow::Continue;
      }
      match self.core.advance(current, byte) {
        Advance::Partial(next) => {
          pos = pos.saturating_add(1);
          current = next;
        }
        Advance::Committed => {
          pos = pos.saturating_add(1);
          self.pos = pos;
          self.core.state = State::Delimiter {
            tail: Tail::Boundary,
            first: false,
          };
          // The delimiter ends where this read did, and the content before it is
          // the part's: the CRLF in front of the dash-boundary is the
          // delimiter's, not the content's. So is a carry, which is not in this
          // input at all.
          let whole = Match {
            form: current.form,
            len: self.core.full(current.form),
          };
          let start = pos.saturating_sub(self.in_input(whole));
          self.core.carry = 0;
          if self.mark < start {
            let data = Step::Data {
              start: self.mark,
              end: start,
            };
            self.mark = pos;
            self.give_back(start);
            self.settle(start);
            return Flow::Yield(data);
          }
          return Flow::Continue;
        }
        // Content, and the byte that broke the match is read again: it may be the
        // CR of the delimiter itself.
        Advance::Broken => {
          self.pos = pos;
          self.core.state = State::Content(MID_LINE);
          let carry = core::mem::take(&mut self.core.carry);
          if carry == 0 {
            return Flow::Continue;
          }
          // The carry was content after all, and it comes before any of this
          // input's. Nothing more of this input is consumed by it.
          self.give_back(self.consumed);
          self.settle(self.consumed);
          return Flow::Yield(Step::Carry {
            form: current.form,
            len: carry,
          });
        }
      }
    }
  }

  /// How many of the bytes `current` has matched are in this input, and not
  /// in the carry.
  fn in_input(&self, current: Match) -> usize {
    usize::from(current.len.saturating_sub(self.core.carry))
  }

  /// Appends `input[from..to]` to the part head the scratch holds, and answers
  /// whether it fit.
  fn hold(&mut self, from: usize, to: usize) -> bool {
    let input = self.input;
    input.get(from..to).is_some_and(|bytes| self.keep(bytes))
  }

  /// Appends `bytes` to the part head the scratch holds, and answers whether
  /// they fit.
  ///
  /// A discontiguous cursor reads only when its scratch slice is `max_head`
  /// bytes long, and a head never grows past `max_head`, so they always fit.
  /// The answer keeps this total.
  fn keep(&mut self, bytes: &[u8]) -> bool {
    let held = self.core.held;
    let Some(slots) = held
      .checked_add(bytes.len())
      .and_then(|end| self.scratch.get_mut(held..end))
    else {
      return false;
    };
    for (slot, byte) in slots.iter_mut().zip(bytes) {
      *slot = *byte;
    }
    self.core.held = held.saturating_add(bytes.len());
    true
  }

  /// Ends the body with `error`.
  fn fail(&mut self, error: MultipartError) -> Flow {
    self.core.state = State::Failed;
    Flow::Yield(Step::Fail(error))
  }

  /// Moves just past the next CR that may still begin `CRLF --boundary` (at
  /// the end of `input`, followed by LF at the end of `input`, or followed by
  /// `LF '-'`), and answers `true`, or moves to the end of `input` and answers
  /// `false`.
  fn skip_to_cr(&mut self) -> bool {
    #[cfg(feature = "memspan")]
    {
      let mut pos = self.pos;
      while let Some(rest) = self.input.get(pos..) {
        // Probe the leading prefix inline with 64-bit SWAR so short part
        // bodies inside a large buffered multipart stream hit their closing
        // `\r\n-` without an out-of-line `memspan` call.
        let search = if rest.len() >= MEMSPAN_DISPATCH_MIN {
          rest.get(..MEMSPAN_PREFIX_PROBE).unwrap_or(rest)
        } else {
          rest
        };
        if let Some(at) = find_byte_swar(b'\r', search) {
          let after_cr = pos.saturating_add(at).saturating_add(1);
          match self.input.get(after_cr) {
            None => {
              self.pos = after_cr;
              return true;
            }
            Some(b'\n') => match self.input.get(after_cr.saturating_add(1)) {
              None | Some(b'-') => {
                self.pos = after_cr;
                return true;
              }
              Some(b'\r') => pos = after_cr.saturating_add(1),
              Some(_) => pos = after_cr.saturating_add(2),
            },
            Some(b'\r') => pos = after_cr,
            Some(_) => pos = after_cr.saturating_add(1),
          }
          // After a false-positive CR inside a long stream (e.g. a binary
          // upload), hand the remainder to one `memspan` scan rather than
          // re-probing in SWAR.
          if self.input.len().saturating_sub(pos) < MEMSPAN_THRESHOLD {
            continue;
          }
        } else if search.len() < rest.len() {
          pos = pos.saturating_add(search.len());
        } else {
          self.pos = self.input.len();
          return false;
        }
        let (next_pos, found) = skip_to_cr_memspan_cold(self.input, pos, self.tier);
        self.pos = next_pos;
        return found;
      }
      self.pos = self.input.len();
      false
    }
    #[cfg(not(feature = "memspan"))]
    {
      let mut pos = self.pos;
      while let Some(rest) = self.input.get(pos..) {
        let Some(at) = find_crlf_swar(rest) else {
          self.pos = self.input.len();
          return rest.last() == Some(&b'\r');
        };
        let after_cr = pos.saturating_add(at).saturating_add(1);
        match self.input.get(after_cr.saturating_add(1)) {
          None | Some(b'-') => {
            self.pos = after_cr;
            return true;
          }
          Some(b'\r') => pos = after_cr.saturating_add(1),
          Some(_) => pos = after_cr.saturating_add(2),
        }
      }
      self.pos = self.input.len();
      false
    }
  }

  /// Under the discontiguous feed, gives the bytes from `to` to where this
  /// read stopped back to the input: the read goes on from `to`, in a part's
  /// content, mid-line.
  ///
  /// Three events are handed out with the read past `to`, where they are
  /// consumed: the `Data` in front of a delimiter that is committed, the
  /// `Data` in front of bytes at an input's end that may begin one, and a
  /// carry that proved to be content. The contiguous feed keeps the bytes
  /// behind them read, and its caller offers them again with more appended.
  /// The discontiguous feed's caller may offer them again in pieces of any
  /// length, so it keeps none, and reads them again: at most a delimiter's 74.
  /// Reading them again from content mid-line finds the same answers. In the
  /// first two they are a CRLF match that began at `to` with its CR, and in
  /// the third the matched bytes of a broken match, which hold no CR.
  fn give_back(&mut self, to: usize) {
    if self.core.discontiguous {
      self.core.state = State::Content(MID_LINE);
      self.pos = to;
      self.mark = to;
    }
  }

  /// Records that this input is consumed up to `consumed`, and that the
  /// framer has already read the bytes from there to where this read stopped.
  ///
  /// Those bytes are where the contiguous feed's carry lives: a part head, or
  /// bytes that may begin a delimiter, left at the front of the next input and
  /// not read twice. The contiguous feed also has them when a cursor is dropped
  /// before it answers `None`. The discontiguous feed never has them, because
  /// [`Events::give_back`] hands them back first.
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
  /// Nothing: a contiguous feed before [`Framer::finish`] shorter than the
  /// bytes the framer has already read at its front. The discontiguous feed
  /// keeps no such bytes.
  Nothing,
  /// Nothing: a feed after [`Framer::finish`], a caller error. It yields only
  /// an owed `End`, and leaves an owed shrink for the next `finish`.
  AfterFinish,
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
  /// [`Event::Data`] over the discontiguous feed's carry: the first `len`
  /// bytes of the stored delimiter's `form`.
  Carry {
    /// Which of the delimiter's forms the carry was matched in.
    form: Form,
    /// How many of its bytes.
    len: u8,
  },
  /// [`Event::PartStart`], with the head `len` bytes from `start` in the
  /// input: the contiguous feed's, which borrows every head from its input.
  Start {
    /// Where the head begins.
    start: usize,
    /// How long it is.
    len: usize,
  },
  /// [`Event::PartStart`], with the head the first `len` bytes of the
  /// scratch: the discontiguous feed's, which copies every head there.
  Held {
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
#[derive(Clone)]
pub(crate) struct Core {
  /// The delimiter `CRLF "--" boundary`, in its first `delimiter` bytes.
  stored: [u8; STORED],
  /// How many bytes of `stored` the delimiter takes, from 5 to 74.
  delimiter: u8,
  /// The longest part head allowed.
  max_head: usize,
  /// Where the framer is in the body.
  state: State,
  /// How many bytes at the front of the next input the contiguous feed has
  /// already read: a part head, or bytes that may begin a delimiter, that it
  /// left unconsumed, or the bytes a cursor had read past the last event it
  /// handed out before it was dropped, such as a delimiter behind a `Data`.
  /// Always 0 under the discontiguous feed, which gives such bytes back to
  /// its input.
  scanned: usize,
  /// How many of the current delimiter match's bytes came in earlier inputs:
  /// the discontiguous feed's carry, which is that many bytes of the match's
  /// form in `stored`. Always 0 under the contiguous feed, which leaves those
  /// bytes unconsumed instead.
  carry: u8,
  /// How many bytes of the current part head the scratch holds: the part of a
  /// discontiguous feed's head that came in earlier inputs. Always 0 under the
  /// contiguous feed, and outside a head.
  held: usize,
  /// Whether this framer reads the discontiguous feed, which keeps what
  /// straddles an input's end itself, rather than the contiguous one.
  discontiguous: bool,
  /// Whether [`Framer::finish`] has been called.
  finished: bool,
  /// How many times a part-head byte has been read: the test-only visit
  /// counter, which shows a re-offered head is not read again.
  #[cfg(test)]
  visits: usize,
}

impl core::fmt::Debug for Core {
  /// Every field but the stored delimiter, whose bytes are the boundary the
  /// peer's `Content-Type` named, so only its length is printed.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Core")
      .field("delimiter_len", &self.delimiter)
      .field("max_head", &self.max_head)
      .field("state", &self.state)
      .field("scanned", &self.scanned)
      .field("carry", &self.carry)
      .field("held", &self.held)
      .field("discontiguous", &self.discontiguous)
      .field("finished", &self.finished)
      .finish_non_exhaustive()
  }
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
      carry: 0,
      held: 0,
      discontiguous: false,
      finished: false,
      #[cfg(test)]
      visits: 0,
    })
  }

  /// [`Framer::feed`], over the slice the scratch's `as_mut` gave this call.
  ///
  /// This and [`Core::finish`] are where that slice is checked, once per call,
  /// and [`Core::latch`] records what the check saw. A feed after
  /// [`Framer::finish`] reads and resolves nothing, so it checks nothing.
  pub(crate) fn feed<'c>(&'c mut self, input: &'c [u8], scratch: &'c mut [u8]) -> Events<'c> {
    let source = if self.finished {
      Source::AfterFinish
    } else if input.len() < self.scanned {
      // The framer has already read `scanned` bytes at the front of the next
      // input, and the contiguous feed's caller is to offer those again. An
      // input shorter than that cannot hold them, so reading would resume past
      // its end: it reads nothing and consumes nothing, and `scanned` stays for
      // the input that does hold them. The discontiguous feed keeps `scanned`
      // at 0, so this arm is the contiguous feed's alone.
      Source::Nothing
    } else {
      Source::Input
    };
    let pos = if source == Source::Input {
      self.scanned
    } else {
      0
    };
    let room = self.room(scratch);
    if source != Source::AfterFinish {
      self.latch(room.is_none());
    }
    Events {
      core: self,
      input,
      scratch: room.unwrap_or_default(),
      source,
      pos,
      mark: 0,
      consumed: 0,
      #[cfg(feature = "memspan")]
      tier: if input.len() >= MEMSPAN_THRESHOLD {
        memspan::Tier::current()
      } else {
        memspan::Tier::scalar()
      },
    }
  }

  /// [`Framer::finish`], over the slice the scratch's `as_mut` gave this call,
  /// which is checked as [`Core::feed`] checks it.
  pub(crate) fn finish<'c>(&'c mut self, scratch: &'c mut [u8]) -> Events<'c> {
    self.finished = true;
    let room = self.room(scratch);
    self.latch(room.is_none());
    Events {
      core: self,
      input: &[],
      scratch: room.unwrap_or_default(),
      source: Source::End,
      pos: 0,
      mark: 0,
      consumed: 0,
      #[cfg(feature = "memspan")]
      tier: memspan::Tier::scalar(),
    }
  }

  /// Makes a [`MultipartError::ScratchShrank`] owed when this call's scratch
  /// slice is `short` while the body is still being read.
  ///
  /// It is owed in the state itself, so it outlives a cursor dropped unpulled
  /// and a slice that grows back. An owed `End`, the end of the body and an
  /// error are left as they are: a shrink seen there reads and resolves
  /// nothing, so nothing is owed for it.
  fn latch(&mut self, short: bool) {
    if short && self.state.is_open() {
      self.state = State::ShrinkOwed;
    }
  }

  /// The boundary the framer was built with: the stored delimiter behind its
  /// `CRLF "--"`.
  fn boundary(&self) -> &[u8] {
    self
      .stored
      .get(OPENING.len()..usize::from(self.delimiter))
      .unwrap_or_default()
  }

  /// The part of `scratch` the framer works in: its first `max_head` bytes, so
  /// a longer slice is used only that far, and none under the contiguous feed,
  /// which never reads its scratch.
  ///
  /// `None` when the slice is shorter than `max_head`. The cursor then works in
  /// none of it, and [`Core::latch`] makes the shrink owed while the body is
  /// still being read.
  fn room<'s>(&self, scratch: &'s mut [u8]) -> Option<&'s mut [u8]> {
    let room = if self.discontiguous { self.max_head } else { 0 };
    scratch.get_mut(..room)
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

  /// The bytes of the stored delimiter still needed to complete `current`,
  /// non-empty whenever `current.len < self.full(current.form)`.
  #[inline]
  fn remaining_delimiter(&self, current: Match) -> Option<&[u8]> {
    let full = self.full(current.form);
    if current.len >= full {
      return None;
    }
    let offset = current.form.offset();
    let start = offset.checked_add(usize::from(current.len))?;
    let end = offset.checked_add(usize::from(full))?;
    self.stored.get(start..end)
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

  /// Counts `n` reads of part-head bytes skipped in one scan.
  #[cfg(test)]
  fn visit_n(&mut self, n: usize) {
    self.visits = self.visits.saturating_add(n);
  }

  /// Counts one read of a part-head byte, which only test builds keep.
  #[cfg(not(test))]
  fn visit(&mut self) {}

  /// Counts `n` reads of part-head bytes, which only test builds keep.
  #[cfg(not(test))]
  fn visit_n(&mut self, _n: usize) {}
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
  /// A scratch slice shorter than `max_head` was seen while the body was
  /// being read, and its [`MultipartError::ScratchShrank`] not yielded yet. A
  /// feed after `finish` leaves it owed; any other cursor yields it first.
  ShrinkOwed,
  /// `End` has been yielded.
  Ended,
  /// An error has been yielded.
  Failed,
}

impl State {
  /// Whether the body is still being read: no `End` or shrink owed, no `End`
  /// yielded, and no error. These are the states in which a feed reads,
  /// `finish` resolves, and a short scratch slice makes a shrink owed.
  const fn is_open(self) -> bool {
    matches!(
      self,
      Self::Preamble(_) | Self::Delimiter { .. } | Self::Head(_) | Self::Content(_)
    )
  }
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

/// Minimum remaining length to hand a CR search to `memspan`, and to hoist the
/// dispatch tier in `Core::feed`; shorter slices stay on inline 64-bit SWAR.
#[cfg(feature = "memspan")]
const MEMSPAN_THRESHOLD: usize = 64;

/// Leading bytes `Events::skip_to_cr` probes inline with 64-bit SWAR before
/// calling out to `memspan`.
#[cfg(feature = "memspan")]
const MEMSPAN_PREFIX_PROBE: usize = 64;

/// Minimum remaining input length for `Events::skip_to_cr` to bound its SWAR
/// probe to [`MEMSPAN_PREFIX_PROBE`] bytes and hand the unread remainder
/// (`>= MEMSPAN_THRESHOLD`) to `memspan`.
#[cfg(feature = "memspan")]
const MEMSPAN_DISPATCH_MIN: usize = 128;

/// Minimum remaining part-head length before `Fields::next` enters the
/// outlined enter-once CRLF scanner instead of inline baseline SIMD.
#[cfg(feature = "memspan")]
const MEMSPAN_PART_HEAD_MIN: usize = 256;

/// Single-byte search kernel for compile-time baseline SIMD dispatch.
#[cfg(feature = "memspan")]
struct FindByteBaseline<'a> {
  needle: u8,
  haystack: &'a [u8],
}

#[cfg(feature = "memspan")]
impl memspan::WithTier for FindByteBaseline<'_> {
  type Output = Option<usize>;

  #[inline(always)]
  fn call<S: memspan::Scanner>(self, scan: S) -> Option<usize> {
    scan.skip_until(self.haystack, self.needle)
  }
}

/// Finds `needle` using inline compile-time baseline SIMD via `memspan` for
/// slices of at least 16 bytes and inline 64-bit SWAR below.
#[cfg(feature = "memspan")]
#[inline]
fn find_byte_inline(needle: u8, haystack: &[u8]) -> Option<usize> {
  if haystack.len() >= 16 {
    return memspan::Tier::baseline().dispatch(FindByteBaseline { needle, haystack });
  }
  find_byte_swar(needle, haystack)
}

/// Enter-once SIMD loop stepping over false-positive CRs inside a single
/// dispatched `memspan` region without per-CR tier dispatch or cross-feature
/// calls.
#[cfg(feature = "memspan")]
struct SkipToCr<'a> {
  input: &'a [u8],
  pos: usize,
}

#[cfg(feature = "memspan")]
impl memspan::WithTier for SkipToCr<'_> {
  type Output = (usize, bool);

  #[inline(always)]
  fn call<S: memspan::Scanner>(self, scan: S) -> (usize, bool) {
    let input = self.input;
    let mut pos = self.pos;
    while let Some(rest) = input.get(pos..) {
      let at = if rest.len() < 16 {
        find_byte_swar(b'\r', rest)
      } else {
        scan.skip_until(rest, b'\r')
      };
      let Some(at) = at else {
        return (input.len(), false);
      };
      let mut after_cr = pos.saturating_add(at).saturating_add(1);
      loop {
        match input.get(after_cr) {
          None => return (after_cr, true),
          Some(b'\n') => match input.get(after_cr.saturating_add(1)) {
            None | Some(b'-') => return (after_cr, true),
            Some(b'\r') => after_cr = after_cr.saturating_add(2),
            Some(_) => {
              pos = after_cr.saturating_add(2);
              break;
            }
          },
          Some(b'\r') => after_cr = after_cr.saturating_add(1),
          Some(_) => {
            pos = after_cr.saturating_add(1);
            break;
          }
        }
      }
    }
    (input.len(), false)
  }
}

/// Cold trampoline for `Events::skip_to_cr`, so the framer's state-machine
/// loop keeps its registers while the scan itself runs at full optimization.
#[cfg(feature = "memspan")]
#[cold]
#[inline(never)]
fn skip_to_cr_memspan_cold(input: &[u8], pos: usize, tier: memspan::Tier) -> (usize, bool) {
  skip_to_cr_memspan(input, pos, tier)
}

/// Moves from `pos` just past the next CR in `input` that may still begin
/// `CRLF --boundary`, entering `tier`'s SIMD region once for the whole scan.
///
/// False-positive CRs are stepped over inside the dispatched region, so a long
/// binary part pays one dispatch and zero per-CR cross-feature calls however
/// many CRs its content holds.
#[cfg(feature = "memspan")]
#[inline(never)]
fn skip_to_cr_memspan(input: &[u8], pos: usize, tier: memspan::Tier) -> (usize, bool) {
  tier.dispatch(SkipToCr { input, pos })
}

/// Returns the byte offset of the first `b"\r\n"` in `haystack`, accelerating
/// the CR search with [`find_byte_inline`].
#[cfg(feature = "memspan")]
#[inline]
fn find_crlf_inline(haystack: &[u8]) -> Option<usize> {
  let mut pos = 0usize;
  while let Some(rest) = haystack.get(pos..) {
    let at = find_byte_inline(b'\r', rest)?;
    let mut cr = pos.saturating_add(at);
    loop {
      let after = cr.saturating_add(1);
      match haystack.get(after) {
        Some(b'\n') => return Some(cr),
        Some(b'\r') => cr = after,
        Some(_) => {
          pos = after.saturating_add(1);
          break;
        }
        None => return None,
      }
    }
  }
  None
}

/// Enter-once SIMD loop locating the first `b"\r\n"` inside a single
/// dispatched `memspan` region.
#[cfg(feature = "memspan")]
struct FindCrlf<'a> {
  haystack: &'a [u8],
}

#[cfg(feature = "memspan")]
impl memspan::WithTier for FindCrlf<'_> {
  type Output = Option<usize>;

  #[inline(always)]
  fn call<S: memspan::Scanner>(self, scan: S) -> Option<usize> {
    let haystack = self.haystack;
    let mut pos = 0usize;
    while let Some(rest) = haystack.get(pos..) {
      let at = if rest.len() < 16 {
        find_byte_swar(b'\r', rest)?
      } else {
        scan.skip_until(rest, b'\r')?
      };
      let mut cr = pos.saturating_add(at);
      loop {
        let after = cr.saturating_add(1);
        match haystack.get(after) {
          Some(b'\n') => return Some(cr),
          Some(b'\r') => cr = after,
          Some(_) => {
            pos = after.saturating_add(1);
            break;
          }
          None => return None,
        }
      }
    }
    None
  }
}

/// Cold trampoline for `Fields::next`, so the short-line scan loop keeps its
/// registers while long part heads take the wider `memspan` scan.
#[cfg(feature = "memspan")]
#[cold]
#[inline(never)]
fn find_crlf_memspan_cold(haystack: &[u8]) -> Option<usize> {
  find_crlf_memspan(haystack)
}

/// Returns the byte offset of the first `b"\r\n"` in `haystack`, entering the
/// active `memspan` SIMD region once for the whole scan.
#[cfg(feature = "memspan")]
#[inline(never)]
fn find_crlf_memspan(haystack: &[u8]) -> Option<usize> {
  memspan::dispatch(FindCrlf { haystack })
}

/// Test entry point: `memspan` from [`MEMSPAN_THRESHOLD`] bytes, as
/// `Events::skip_to_cr` hands a remainder over, and inline baseline SIMD / SWAR
/// below.
#[cfg(all(test, feature = "memspan"))]
#[inline]
fn find_byte(needle: u8, haystack: &[u8]) -> Option<usize> {
  if haystack.len() >= MEMSPAN_THRESHOLD {
    return memspan::skip_until_with(memspan::Tier::current(), haystack, needle);
  }
  find_byte_inline(needle, haystack)
}

/// Test entry point: [`find_crlf_memspan`] from [`MEMSPAN_PART_HEAD_MIN`]
/// bytes, as `Fields::next` routes a part head, and [`find_crlf_inline`] below.
#[cfg(all(test, feature = "memspan"))]
#[inline]
fn find_crlf(haystack: &[u8]) -> Option<usize> {
  if haystack.len() >= MEMSPAN_PART_HEAD_MIN {
    return find_crlf_memspan(haystack);
  }
  find_crlf_inline(haystack)
}

/// Returns the byte offset of the first occurrence of `needle` in `haystack`,
/// scanning 8 bytes at a time via 64-bit SWAR with a scalar tail.
#[inline]
fn find_byte_swar(needle: u8, haystack: &[u8]) -> Option<usize> {
  const LO: u64 = 0x0101_0101_0101_0101;
  const HI: u64 = 0x8080_8080_8080_8080;

  let splat = u64::from_le_bytes([needle; 8]);
  let (chunks, tail) = haystack.as_chunks::<8>();
  let mut offset = 0usize;
  for chunk in chunks {
    // Little-endian lane order places byte 0 in the LSBs so cross-lane borrows
    // from `wrapping_sub(LO)` only propagate toward higher indices; the lowest
    // set bit in `zero_mask` is therefore always the exact first match.
    let x = u64::from_le_bytes(*chunk) ^ splat;
    let zero_mask = x.wrapping_sub(LO) & !x & HI;
    if zero_mask != 0 {
      let lane = usize::try_from(zero_mask.trailing_zeros() >> 3).unwrap_or(0);
      return Some(offset.saturating_add(lane));
    }
    offset = offset.saturating_add(8);
  }
  for (i, &b) in tail.iter().enumerate() {
    if b == needle {
      return Some(offset.saturating_add(i));
    }
  }
  None
}

/// Exact per-lane byte equality mask: bit `8*k + 7` is set iff byte `k` of
/// `word` equals `splat`'s byte `k`, with zero cross-lane carry or borrow.
#[cfg(any(test, not(feature = "memspan")))]
#[inline(always)]
const fn eq_mask_exact(word: u64, splat: u64) -> u64 {
  const LO_7: u64 = 0x7F7F_7F7F_7F7F_7F7F;
  const HI: u64 = 0x8080_8080_8080_8080;
  let x = word ^ splat;
  !(((x & LO_7).wrapping_add(LO_7)) | x) & HI
}

/// Returns the byte offset of the first `b"\r\n"` in `haystack`, scanning 8
/// bytes at a time via borrow-free 64-bit SWAR pair detection so lone `\r`
/// bytes in binary payloads do not break out of the chunk loop.
#[cfg(any(test, not(feature = "memspan")))]
#[inline]
fn find_crlf_swar(haystack: &[u8]) -> Option<usize> {
  const CR: u64 = u64::from_le_bytes([b'\r'; 8]);
  const LF: u64 = u64::from_le_bytes([b'\n'; 8]);

  let (chunks, tail) = haystack.as_chunks::<8>();
  let mut offset = 0usize;
  let mut prev_cr = 0u64;
  for chunk in chunks {
    let word = u64::from_le_bytes(*chunk);
    let cr = eq_mask_exact(word, CR);
    let lf = eq_mask_exact(word, LF);
    let pair_at_lf = ((cr << 8) | prev_cr) & lf;
    if pair_at_lf != 0 {
      let lf_lane = usize::try_from(pair_at_lf.trailing_zeros() >> 3).unwrap_or(0);
      return Some(offset.saturating_add(lf_lane).saturating_sub(1));
    }
    prev_cr = cr >> 56;
    offset = offset.saturating_add(8);
  }
  let mut carry_cr = prev_cr != 0;
  for (i, &b) in tail.iter().enumerate() {
    if carry_cr && b == b'\n' {
      return Some(offset.saturating_add(i).saturating_sub(1));
    }
    carry_cr = b == b'\r';
  }
  None
}

/// Test entry point delegating to [`find_byte_swar`].
#[cfg(all(test, not(feature = "memspan")))]
#[inline]
fn find_byte(needle: u8, haystack: &[u8]) -> Option<usize> {
  find_byte_swar(needle, haystack)
}

/// Test entry point delegating to [`find_crlf_swar`].
#[cfg(all(test, not(feature = "memspan")))]
#[inline]
fn find_crlf(haystack: &[u8]) -> Option<usize> {
  find_crlf_swar(haystack)
}

#[cfg(test)]
mod tests;
