//! The reader, how one is built from a request's `Content-Type` or from a
//! bare boundary, and the events it reads a form into.

use http_semantics::{
  media::media_type,
  multipart::{self, Framer},
};

use crate::{FormDataError, Limits, MAX_BOUNDARY, Part, head::interpret, read_boundary};

/// An incremental `multipart/form-data` reader (RFC 7578), with no heap.
///
/// It is built around one RFC 2046 [`Framer`], and holds a form to the
/// caller's [`Limits`].
///
/// `S` is the reader's scratch, which it owns, as the framer does. So an
/// embedder can hold the reader as an ordinary field, beside its other state.
/// `FormData<S>` is `Clone` whenever `S` is.
///
/// - [`FormData::from_content_type`] and [`FormData::from_boundary`] build a
///   reader for a caller that keeps its input in one buffer. It is a
///   `FormData<[u8; 0]>`, because that feed keeps no part head of its own.
/// - [`FormData::from_content_type_with_scratch`] and
///   [`FormData::from_boundary_with_scratch`] build one for a caller whose
///   inputs are separate buffers, such as the chunks of a chunked body. That
///   feed copies each part head into `S`, so `S` holds at least
///   [`Limits::max_part_head_bytes`] bytes. It is an owned `[u8; N]` on every
///   tier, a `Box<[u8]>` or a `Vec<u8>` on the heap tiers, or a borrowed
///   `&mut [u8]`, and [`into_scratch`](FormData::into_scratch) gives it back.
///
/// `Debug` is for every `S`, and prints the limits, the counts and the framer's
/// state alone. It prints no byte of the scratch, of the delimiter or of any
/// input: a part head carries field names and filenames, and a part's content
/// can be a password.
///
/// # Reading a form
///
/// [`feed`](FormData::feed) hands the reader each input in turn, and
/// [`finish`](FormData::finish) says the body has ended. Each returns an
/// [`Events`] cursor over the [`Event`]s that the input proves: for each part,
/// in the order the parts arrive, its head read into a [`Part`], its content
/// and its end, and then the end of the form. A cursor borrows the reader
/// until it is dropped, so it is dropped before the next call.
///
/// # A nested `multipart/mixed` part
///
/// RFC 7578 §4.3 deprecates sending the files of one field nested inside one
/// `multipart/mixed` part, and asks a reader meant for wide use to read them
/// still. Such a part's content is read with a second reader:
///
/// 1. The part's [`content_type`](Part::content_type) is
///    [`Parsed`](crate::PartContentType::Parsed), with the type `multipart`
///    and the subtype `mixed`. [`read_boundary`] reads the inner boundary out
///    of it.
/// 2. [`FormData::from_boundary_with_scratch`] builds the inner reader from
///    that boundary, with [`Flavour::Nested`] and a scratch of its own, so an
///    embedder can hold it beside the outer reader, as a second field.
/// 3. Each [`Event::Data`] of the part is fed to the inner reader.
/// 4. At the part's [`Event::PartEnd`], the inner reader's
///    [`finish`](FormData::finish) is called.
///
/// Two of these steps are traps:
///
/// - **The inner `End` comes from the inner `finish`.** The part's content
///   stops before the CRLF of the outer delimiter, so the inner
///   close-delimiter line ends where the inner body does, with no CRLF behind
///   it. Only the end of the body proves such a line, so a caller that waits
///   for the inner `End` before it calls `finish` never sees it.
/// - **The inner reader takes the discontiguous feed.** The part's content
///   comes as pieces that are not one buffer: each `Data` borrows its own
///   input, or, under the discontiguous feed, the outer framer's own copy of
///   its delimiter, for bytes held across the end of an input. A reader built
///   by [`FormData::from_boundary`] needs its input in one buffer, and the API
///   cannot stop a caller from building the inner reader that way.
///
/// A nested `Content-Type` such as `multipart/mixed; boundary=x;`, whose value
/// ends in `;`, is [`Unreadable`](crate::PartContentType::Unreadable), because
/// the grammar of RFC 2045 refuses the trailing `;`. A caller can still read
/// that raw value with [`media_type`], in the grammar of RFC 9110, and hand
/// the media type it gives to [`read_boundary`].
///
/// # The origin's parser, not a filter's
///
/// `FormData` is written to be the parser of the origin that acts on a form,
/// not a filter in front of another parser. Readers of `multipart/form-data`
/// disagree about some bodies, and
/// [`DispositionValue`](crate::DispositionValue) lists the differences known
/// to remain. A filter that read a body as this reader does could pass one
/// that the parser behind it reads otherwise.
/// [`Limits::with_refuse_extended_filename`] closes the differences over
/// `filename*` and its continuations, and no other.
#[derive(Clone)]
pub struct FormData<S = [u8; 0]> {
  /// The multipart framer, which owns the scratch and bounds each part head
  /// by `max_part_head_bytes`.
  framer: Framer<S>,
  /// The limits the form is held to.
  limits: Limits,
  /// Which parts the reader reads.
  flavour: Flavour,
  /// How many parts have begun.
  parts: usize,
  /// How many bytes of the body the reader has consumed, counted against
  /// `max_total_bytes`. A feed charges it with everything the feed hands the
  /// framer, and the feed's cursor sets it, when it is dropped, to the count
  /// before the feed plus what the cursor consumed.
  total: u64,
  /// Whether an error has been yielded. After one, nothing is: not by the
  /// cursor that yielded it, and not by any later feed or finish.
  failed: bool,
  /// Whether `finish` has been called. A feed after it is a caller error that
  /// the framer reads none of, so the feed is not held to the limit.
  finished: bool,
}

impl<S> core::fmt::Debug for FormData<S> {
  /// The framer's state, the limits and the counts, and no byte of the scratch,
  /// of the delimiter or of an input: a part head carries field names and
  /// filenames, and a part's content can be a password.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("FormData")
      .field("framer", &self.framer)
      .field("limits", &self.limits)
      .field("flavour", &self.flavour)
      .field("parts", &self.parts)
      .field("total", &self.total)
      .field("failed", &self.failed)
      .field("finished", &self.finished)
      .finish_non_exhaustive()
  }
}

/// Which parts a reader reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavour {
  /// The parts of a `multipart/form-data` body (RFC 7578), which is what
  /// [`FormData::from_content_type`] reads.
  Form,
  /// The inner parts of a `multipart/mixed` part nested in a form: RFC 7578
  /// §4.3's older way to send several files for one form field.
  ///
  /// [`read_boundary`] reads the inner boundary out of that part's media
  /// type, and [`FormData`] gives the whole recipe for reading one.
  Nested,
}

impl FormData {
  /// Builds a reader from the request's `Content-Type` value, such as
  /// `multipart/form-data; boundary=x`, for a caller that keeps its input in
  /// one buffer.
  ///
  /// - The value is read with RFC 9110 §8.3.1's grammar, because it is the
  ///   message's own HTTP field.
  /// - Its type and subtype must be `multipart` and `form-data`, matched ASCII
  ///   case-insensitively.
  /// - Its boundary is read by [`read_boundary`], which says how the `boundary`
  ///   parameter is found and unescaped. Every other parameter is ignored.
  ///
  /// The reader reads [`Flavour::Form`] parts, and bounds each part head by
  /// [`Limits::max_part_head_bytes`].
  ///
  /// # Errors
  ///
  /// In the order they are checked:
  ///
  /// - [`FormDataError::ContentType`] when the value is not an RFC 9110 §8.3.1
  ///   media type.
  /// - [`FormDataError::NotFormData`] when it is not `multipart/form-data`.
  /// - [`FormDataError::RepeatedBoundary`] or
  ///   [`FormDataError::MissingBoundary`], as [`read_boundary`] gives them.
  /// - [`FormDataError::Framing`] with
  ///   [`InvalidBoundary`](http_semantics::multipart::MultipartError::InvalidBoundary)
  ///   when the boundary is not RFC 2046 §5.1.1's
  ///   `boundary := 0*69<bchars> bcharsnospace`: it is empty, longer than 70
  ///   bytes once its escapes are undone, ends in a space, or holds a byte
  ///   outside `bchars`.
  pub fn from_content_type(value: &[u8], limits: Limits) -> Result<Self, FormDataError> {
    let mut out = [0; MAX_BOUNDARY];
    let boundary = content_type_boundary(value, &mut out)?;
    Self::from_boundary(boundary, Flavour::Form, limits)
  }

  /// Builds a reader from a bare boundary, for a caller that keeps its input
  /// in one buffer.
  ///
  /// It is for a caller with no HTTP `Content-Type` to read the boundary from,
  /// or one that holds a nested part's whole content in one buffer.
  /// `boundary` has its quotes and escapes off already, as [`read_boundary`]
  /// writes it. `flavour` says which parts the reader reads, and each part head
  /// is bounded by [`Limits::max_part_head_bytes`].
  ///
  /// # Errors
  ///
  /// [`FormDataError::Framing`] with
  /// [`InvalidBoundary`](http_semantics::multipart::MultipartError::InvalidBoundary)
  /// when `boundary` is not RFC 2046 §5.1.1's
  /// `boundary := 0*69<bchars> bcharsnospace`.
  pub fn from_boundary(
    boundary: &[u8],
    flavour: Flavour,
    limits: Limits,
  ) -> Result<Self, FormDataError> {
    let framer =
      Framer::new(boundary, limits.max_part_head_bytes()).map_err(FormDataError::Framing)?;
    Ok(Self::new(framer, flavour, limits))
  }
}

impl<S: AsMut<[u8]>> FormData<S> {
  /// Builds a reader from the request's `Content-Type` value, as
  /// [`FormData::from_content_type`] does, for a caller whose inputs are
  /// separate buffers.
  ///
  /// The reader owns `scratch`, and copies each part head into it. The framer
  /// is built with [`Limits::max_part_head_bytes`] as its bound on a part head,
  /// so a scratch shorter than that is refused, and a longer one is used only
  /// up to it. An empty scratch is refused unless the limit is 0. The scratch's
  /// length is read once, here, and [`Framer::with_scratch`] says what `S`'s
  /// `as_mut` must give from then on.
  ///
  /// # Errors
  ///
  /// [`FormData::from_content_type`]'s errors, and then
  /// [`FormDataError::Framing`] with
  /// [`ScratchTooShort`](http_semantics::multipart::MultipartError::ScratchTooShort)
  /// when `scratch` is shorter than [`Limits::max_part_head_bytes`]. The value
  /// is read first, so a value that is refused for itself gets its own error
  /// whatever the scratch.
  pub fn from_content_type_with_scratch(
    value: &[u8],
    scratch: S,
    limits: Limits,
  ) -> Result<Self, FormDataError> {
    let mut out = [0; MAX_BOUNDARY];
    let boundary = content_type_boundary(value, &mut out)?;
    Self::from_boundary_with_scratch(boundary, Flavour::Form, scratch, limits)
  }

  /// Builds a reader from a bare boundary, as [`FormData::from_boundary`] does,
  /// for a caller whose inputs are separate buffers.
  ///
  /// The scratch is held to the rule
  /// [`FormData::from_content_type_with_scratch`] states. A nested
  /// `multipart/mixed` part (RFC 7578 §4.3) is read this way, with
  /// [`Flavour::Nested`] and the inner boundary that [`read_boundary`] reads
  /// out of the part's media type, because the outer part's content reaches
  /// its caller as separate pieces.
  ///
  /// # Errors
  ///
  /// [`FormDataError::Framing`] with
  /// [`InvalidBoundary`](http_semantics::multipart::MultipartError::InvalidBoundary)
  /// when `boundary` is not RFC 2046 §5.1.1's
  /// `boundary := 0*69<bchars> bcharsnospace`, and then with
  /// [`ScratchTooShort`](http_semantics::multipart::MultipartError::ScratchTooShort)
  /// when `scratch` is shorter than [`Limits::max_part_head_bytes`].
  pub fn from_boundary_with_scratch(
    boundary: &[u8],
    flavour: Flavour,
    scratch: S,
    limits: Limits,
  ) -> Result<Self, FormDataError> {
    let framer = Framer::with_scratch(boundary, scratch, limits.max_part_head_bytes())
      .map_err(FormDataError::Framing)?;
    Ok(Self::new(framer, flavour, limits))
  }

  /// Feeds the next input, and returns a cursor over the events it proves.
  ///
  /// The cursor is lazy, and reads only as far as the event it hands back.
  /// The events borrow the cursor: process each one before pulling the next.
  ///
  /// # What is consumed
  ///
  /// [`Events::consumed`] says how far into `input` the reader has consumed.
  ///
  /// - Under the contiguous feed, a part head, or bytes that may yet begin a
  ///   delimiter, that run past the end of `input` are left unconsumed, and
  ///   the caller must offer them again, at the front of the next input.
  /// - Under the discontiguous feed, `input` is consumed whole once the cursor
  ///   has answered `None`. A cursor dropped before then leaves the bytes
  ///   after [`Events::consumed`] unconsumed, and they may be offered again on
  ///   their own, in pieces of any length.
  /// - An input that the limit cuts is consumed whole under neither feed. Its
  ///   cursor ends in [`FormDataError::TotalTooLarge`] rather than `None`,
  ///   unless an error inside the window ends it first, and no byte of it is
  ///   offered again, as after any error.
  ///
  /// [`Framer::feed`] gives the rest of each feed's rules, which the reader
  /// keeps.
  ///
  /// # The limit on the form's length
  ///
  /// The reader counts every byte it consumes against
  /// [`Limits::max_total_bytes`], and hands the framer only as much of `input`
  /// as that limit still allows. No event is yielded for a byte beyond the
  /// limit. Once the framer has proved all it can from what it was handed, a
  /// cursor whose `input` holds more answers [`FormDataError::TotalTooLarge`].
  /// So a contiguous caller whose input runs past the limit inside a part
  /// head, or inside bytes that may begin a delimiter, gets that answer on its
  /// first input that runs past it, and never stalls offering the same bytes
  /// again.
  ///
  /// The limit counts the preamble, the padding and the epilogue too, so a
  /// feed after [`Event::End`] can still answer `TotalTooLarge`. A caller that
  /// has acted on `End` already treats that answer as its transport's own
  /// limit firing: a transport that cut the body off at the same length would
  /// have stopped at the same byte.
  ///
  /// # The count, and how long the cursor borrows
  ///
  /// A feed charges the count with everything it hands the framer, and its
  /// cursor sets the count, when the cursor is dropped, to the count before
  /// the feed plus what the cursor consumed. So a cursor dropped after any
  /// event, or never pulled, leaves the count exact, and the limit fires at
  /// the byte it would fire at had every cursor been drained. A cursor leaked
  /// with [`core::mem::forget`] is never settled, and stays charged for
  /// everything its feed handed the framer: the limit may then fire early,
  /// never late.
  ///
  /// Because the cursor settles the count when it is dropped, it borrows the
  /// reader and `input` until then, not only until its last use. Drop it, or
  /// let it go out of scope, before the next `feed` or `finish`, and before
  /// the bytes of `input` are moved or overwritten. A cursor that is a
  /// temporary, as in `drain(&mut form.feed(input))`, is dropped at the end of
  /// its statement.
  ///
  /// # After an error, and after `finish`
  ///
  /// After an error, a feed yields nothing and consumes nothing, and the
  /// framer is not fed again. After [`finish`](Self::finish), a feed is a
  /// caller error: it is not held to the limit, reads none of `input`,
  /// consumes nothing, and yields only an [`Event::End`] that a dropped
  /// cursor left owed. It never yields an error.
  pub fn feed<'c>(&'c mut self, input: &'c [u8]) -> Events<'c> {
    let Self {
      framer,
      limits,
      flavour,
      parts,
      total,
      failed,
      finished,
    } = self;
    let base = *total;
    let (inner, cut) = if *failed {
      (None, false)
    } else {
      let room = limits.max_total_bytes().saturating_sub(base);
      let window = window_of(input, room, *finished);
      // Charged in full now, and settled to what the framer consumed when the
      // cursor is dropped, so that a leaked cursor errs early, never late.
      *total = base.saturating_add(widen(window.len()));
      (Some(framer.feed(window)), window.len() < input.len())
    };
    Events {
      inner,
      total,
      base,
      parts,
      failed,
      cut,
      max_parts: limits.max_parts(),
      flavour: *flavour,
      refuse_extended_filename: limits.refuse_extended_filename(),
    }
  }

  /// Says the body has ended, and returns a cursor over what that proves,
  /// then `None`, or an error.
  ///
  /// What the end proves is a close-delimiter line the body ends on, with no
  /// CRLF behind it: that line's [`Event::PartEnd`], when it ends a part, and
  /// then [`Event::End`]. An `End` that a dropped cursor left owed is yielded
  /// too, and nothing after it. A body that ends anywhere else is
  /// [`FormDataError::Framing`] with
  /// [`Unterminated`](http_semantics::multipart::MultipartError::Unterminated).
  ///
  /// Under the discontiguous feed, a scratch slice shorter than
  /// [`Limits::max_part_head_bytes`] while the body is still being read makes
  /// it [`FormDataError::Framing`] with
  /// [`ScratchShrank`](http_semantics::multipart::MultipartError::ScratchShrank)
  /// instead, and so does a shrink an earlier call saw that no cursor has
  /// answered yet, even if the slice has grown back. [`Framer::finish`] gives
  /// the rest of that rule.
  ///
  /// Once `End` has been yielded, by a feed or by an earlier `finish`, this
  /// yields nothing, and after an error it yields nothing either. The end of
  /// the body is no byte, so it is not counted against
  /// [`Limits::max_total_bytes`], and [`Events::consumed`] is 0 on this
  /// cursor.
  pub fn finish(&mut self) -> Events<'_> {
    let Self {
      framer,
      limits,
      flavour,
      parts,
      total,
      failed,
      finished,
    } = self;
    *finished = true;
    let base = *total;
    let inner = if *failed { None } else { Some(framer.finish()) };
    Events {
      inner,
      total,
      base,
      parts,
      failed,
      cut: false,
      max_parts: limits.max_parts(),
      flavour: *flavour,
      refuse_extended_filename: limits.refuse_extended_filename(),
    }
  }

  /// Gives the scratch back, so an embedder can reuse one buffer across
  /// bodies.
  pub fn into_scratch(self) -> S {
    self.framer.into_scratch()
  }
}

impl<S> FormData<S> {
  /// A reader at the start of a body, around a framer built for it.
  fn new(framer: Framer<S>, flavour: Flavour, limits: Limits) -> Self {
    Self {
      framer,
      limits,
      flavour,
      parts: 0,
      total: 0,
      failed: false,
      finished: false,
    }
  }
}

/// One thing a form is made of, as the reader reads it.
///
/// A form yields, for each part in order, `Part`, any number of `Data`, and
/// `PartEnd`, and then `End`. Adjacent `Data` carry one part's content in
/// order. Where one input ended and the next began is not part of the
/// content, so join them to have it whole.
///
/// Parts come out in the order they arrive, and parts that share a name come
/// out one by one, never joined. RFC 7578 §5.2: "Form parts with identical
/// field names MUST NOT be coalesced."
///
/// # A form with no part
///
/// A body whose one delimiter line is its close-delimiter line, such as
/// `--B--`, yields `End` and no part. An empty HTML form submits such a body.
/// This departs from RFC 2046 §5.1.1, whose `multipart-body` holds at least
/// one `body-part`, for interoperability. A caller that needs a part counts
/// the `Part`s it sees.
#[derive(Clone, Copy)]
pub enum Event<'e> {
  /// A part begins, and this is its head, read.
  Part(Part<'e>),
  /// The next bytes of the current part's content, as the framer yields them,
  /// never copied: a slice of the input, or, under the discontiguous feed, of
  /// the framer's own copy of its delimiter, for bytes held across the end of
  /// an input. Never empty.
  Data(&'e [u8]),
  /// The current part has ended: the delimiter line behind it is proven.
  PartEnd,
  /// The form has ended at its close-delimiter line. Nothing after that line
  /// is read, though [`Limits::max_total_bytes`] still counts it.
  End,
}

impl core::fmt::Debug for Event<'_> {
  /// The variant, a part through its own `Debug`, which prints flags and no
  /// name or filename, and a content run's length; never a content byte.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::Part(part) => f.debug_tuple("Part").field(part).finish(),
      Self::Data(data) => f
        .debug_struct("Data")
        .field("len", &data.len())
        .finish_non_exhaustive(),
      Self::PartEnd => f.write_str("PartEnd"),
      Self::End => f.write_str("End"),
    }
  }
}

/// A cursor over the events one input proves, or the end of the body proves.
///
/// Returned by [`FormData::feed`] and [`FormData::finish`]. It is not an
/// `Iterator`, because each event borrows the cursor: drop the event before
/// pulling the next one.
///
/// # Dropping the cursor
///
/// The cursor implements `Drop`. Its feed charged the reader's count of
/// consumed bytes with everything it handed the framer, and dropping the
/// cursor sets the count to what it was before the feed plus what the cursor
/// consumed. A cursor may be dropped after any event, or before the first:
/// [`FormData::feed`] says what is then offered again.
///
/// So the cursor borrows the reader and its input until it is dropped, not
/// only until its last use. A cursor leaked with [`core::mem::forget`] never
/// sets the count, which stays charged for everything its feed handed the
/// framer: the limit may then fire early, never late.
///
/// # `Debug`
///
/// It prints the framer's cursor, the counts and the flags, and no byte of the
/// input: a part's content can be a password.
pub struct Events<'c> {
  /// The framer's cursor over the part of the input the limit allows, or
  /// `None` when the reader had failed already, so that the framer is not
  /// fed again.
  inner: Option<multipart::Events<'c>>,
  /// The reader's count of consumed bytes, which this cursor's feed charged
  /// and which this cursor's drop settles.
  total: &'c mut u64,
  /// The count before this cursor's feed charged it.
  base: u64,
  /// The reader's count of the parts that have begun.
  parts: &'c mut usize,
  /// The reader's latch, set once an error has been yielded.
  failed: &'c mut bool,
  /// Whether the input holds bytes past the limit, which the framer was not
  /// handed.
  cut: bool,
  /// How many parts the form may hold.
  max_parts: usize,
  /// Which parts the reader reads.
  flavour: Flavour,
  /// Whether every `filename*` and every continuation of the `filename` group
  /// is refused.
  refuse_extended_filename: bool,
}

impl core::fmt::Debug for Events<'_> {
  /// The framer's cursor, the counts and the flags, and no byte of the input,
  /// which the framer's cursor reports only as a length: a part's content can
  /// be a password.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Events")
      .field("inner", &self.inner)
      .field("total", &self.total)
      .field("base", &self.base)
      .field("parts", &self.parts)
      .field("failed", &self.failed)
      .field("cut", &self.cut)
      .field("max_parts", &self.max_parts)
      .field("flavour", &self.flavour)
      .field("refuse_extended_filename", &self.refuse_extended_filename)
      .finish_non_exhaustive()
  }
}

impl Events<'_> {
  /// The next event, `None` once this input proves nothing more, or the error
  /// that ends the form.
  ///
  /// The cursor is lazy: each call reads only as far as the event it hands
  /// back. In order, a call:
  ///
  /// 1. answers `None` once the reader has yielded an error, on this cursor
  ///    or on an earlier one;
  /// 2. asks the framer for its next event, and answers a framer error as
  ///    [`FormDataError::Framing`];
  /// 3. at the start of a part, asks [`Limits::max_parts`] before it reads
  ///    the head. The part one over the limit is
  ///    [`FormDataError::TooManyParts`], whatever its fields say, and no
  ///    [`Event::Part`] is yielded for it. A part within the limit has its
  ///    head read into an [`Event::Part`], or into the error that refuses the
  ///    part, as [`Part`] says;
  /// 4. hands [`Event::Data`], [`Event::PartEnd`] and [`Event::End`] on as the
  ///    framer yields them;
  /// 5. once the framer has nothing more, answers
  ///    [`FormDataError::TotalTooLarge`] when the input holds bytes past what
  ///    [`Limits::max_total_bytes`] allows, and `None` otherwise.
  ///
  /// Every error is terminal: this cursor and every later one answer `None`
  /// after it, and the framer is not fed again.
  // Not `Iterator::next`: the event borrows the cursor, which `Iterator`'s
  // `Item` cannot express.
  #[allow(clippy::should_implement_trait)]
  pub fn next(&mut self) -> Option<Result<Event<'_>, FormDataError>> {
    // The latch comes first, so that a part refused by its head yields none
    // of its content, and a framer error inside a cut input is not followed
    // by `TotalTooLarge` when the failed framer then answers `None`.
    if *self.failed {
      return None;
    }
    let inner = self.inner.as_mut()?;
    let answer = match inner.next() {
      Some(Ok(multipart::Event::PartStart(head))) => {
        // Counted before the head is interpreted, so the part one over the
        // limit is refused whatever its fields say.
        if *self.parts >= self.max_parts {
          Err(FormDataError::TooManyParts)
        } else {
          *self.parts = self.parts.saturating_add(1);
          interpret(head, self.flavour, self.refuse_extended_filename).map(Event::Part)
        }
      }
      Some(Ok(multipart::Event::Data(data))) => Ok(Event::Data(data)),
      Some(Ok(multipart::Event::PartEnd)) => Ok(Event::PartEnd),
      Some(Ok(multipart::Event::End)) => Ok(Event::End),
      Some(Err(error)) => Err(FormDataError::Framing(error)),
      // The framer has proved everything the part of the input within the
      // limit proves, and the input holds more.
      None if self.cut => Err(FormDataError::TotalTooLarge),
      None => return None,
    };
    if answer.is_err() {
      *self.failed = true;
    }
    Some(answer)
  }

  /// How far into this input the reader has consumed.
  ///
  /// The reader hands the framer the front of the input, so this is the
  /// framer's own answer, which [`multipart::Events::consumed`] gives event by
  /// event. It is 0 on a [`FormData::finish`] cursor, and on a cursor that
  /// reads nothing: a feed after an error, or after `finish`.
  ///
  /// Once this cursor has yielded an error, it counts every byte the framer
  /// consumed before the error was found, in this call too:
  ///
  /// - after a part refused by its head, or by [`Limits::max_parts`], it is
  ///   past that part's head, which the framer read whole before the reader
  ///   looked at it;
  /// - after [`FormDataError::TotalTooLarge`], it is past every byte the
  ///   framer consumed of the part of the input within the limit;
  /// - after a framer error, it stays where it was before the call that
  ///   yielded the error.
  ///
  /// No byte needs offering again after an error, since nothing more is read.
  pub fn consumed(&self) -> usize {
    self.inner.as_ref().map_or(0, multipart::Events::consumed)
  }
}

/// Settles the reader's count of consumed bytes: its feed charged the count
/// with everything it handed the framer, and the drop sets the count to what
/// it was before the feed plus what this cursor consumed, never above what the
/// feed charged.
impl Drop for Events<'_> {
  fn drop(&mut self) {
    *self.total = self.base.saturating_add(widen(self.consumed()));
  }
}

/// The front of `input` the framer is handed: the `room` bytes
/// [`Limits::max_total_bytes`] still allows, or all of `input` once `finish`
/// has been called, since a feed after that reads none of it.
fn window_of(input: &[u8], room: u64, finished: bool) -> &[u8] {
  if finished {
    return input;
  }
  // A room past `usize::MAX` holds any input whole.
  let room = usize::try_from(room).unwrap_or(usize::MAX);
  input.get(..room).unwrap_or(input)
}

/// `len` bytes, counted as the limit on the form's length counts them. A
/// `usize` is at most 64 bits wide, so this never saturates.
fn widen(len: usize) -> u64 {
  u64::try_from(len).unwrap_or(u64::MAX)
}

/// The request's `Content-Type` value read as an RFC 9110 §8.3.1 media type,
/// held to `multipart/form-data`, and its boundary written into `out` by
/// [`read_boundary`].
fn content_type_boundary<'o>(
  value: &[u8],
  out: &'o mut [u8; MAX_BOUNDARY],
) -> Result<&'o [u8], FormDataError> {
  let media = media_type(value).map_err(|_| FormDataError::ContentType)?;
  let form_data = media.ty().eq_ignore_ascii_case("multipart")
    && media.subtype().split('+').next().is_some_and(|s| s.eq_ignore_ascii_case("form-data"));
  if !form_data {
    return Err(FormDataError::NotFormData);
  }
  read_boundary(&media, out)
}

#[cfg(test)]
mod tests;
