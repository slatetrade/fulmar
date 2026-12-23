//! A head as a connection receives it: whole, scanned, and with its start line still
//! to be read.
//!
//! With the feature `memspan` the index of `head/index.rs` and `head/fields.rs` reads
//! it. The scanner of `head/scan.rs` is the exact path behind the index, and the only
//! reader of every other build. Both give the same view.

#[cfg(feature = "memspan")]
use super::{
  fields::{PlainLine, PlainRequestLine, index_tier, read_head_without_spans},
  index::Positions,
  scan::{KeyFields, MAX_HEAD_BYTES},
};
use super::{
  request_line::{RequestLine, parse_request_line_body},
  scan::{scan_head, scan_head_from_buffer},
  status_line::{StatusLine, parse_status_line_body},
  view::HeadView,
};
use crate::{
  error::H1Error,
  validate::{BodyFraming, HeadDirectives, validate_request, validate_request_head},
};

/// The start line of one kind of message.
pub(crate) trait FirstLine<'a>: Copy {
  /// What the index reads of such a line by itself.
  #[cfg(feature = "memspan")]
  type Plain: PlainLine<'a>;

  /// The line that the index has read at the start of `head`.
  #[cfg(feature = "memspan")]
  fn of_index(line: Self::Plain, head: &'a [u8]) -> Self;

  /// Any such line, without its CRLF.
  fn parse(body: &'a [u8]) -> Result<Self, H1Error>;

  /// Panics where a connection learns something else from `head` than from the
  /// scanner's view of the same bytes.
  #[cfg(all(feature = "memspan", any(test, fuzzing)))]
  fn assert_agrees(head: &Received<'a, Self>, want: &HeadView<'a>);
}

impl<'a> FirstLine<'a> for RequestLine<'a> {
  #[cfg(feature = "memspan")]
  type Plain = PlainRequestLine;

  #[cfg(feature = "memspan")]
  #[inline(always)]
  fn of_index(line: PlainRequestLine, head: &'a [u8]) -> Self {
    line.text(head)
  }

  #[inline]
  fn parse(body: &'a [u8]) -> Result<Self, H1Error> {
    parse_request_line_body(body)
  }

  #[cfg(all(feature = "memspan", any(test, fuzzing)))]
  fn assert_agrees(head: &Received<'a, Self>, want: &HeadView<'a>) {
    super::index_oracle::assert_same_request(head, want);
  }
}

impl<'a> FirstLine<'a> for StatusLine<'a> {
  #[cfg(feature = "memspan")]
  type Plain = Self;

  #[cfg(feature = "memspan")]
  #[inline(always)]
  fn of_index(line: Self, _: &'a [u8]) -> Self {
    line
  }

  #[inline]
  fn parse(body: &'a [u8]) -> Result<Self, H1Error> {
    parse_status_line_body(body)
  }

  #[cfg(all(feature = "memspan", any(test, fuzzing)))]
  fn assert_agrees(head: &Received<'a, Self>, want: &HeadView<'a>) {
    super::index_oracle::assert_same_response(head, want);
  }
}

/// A head that has arrived whole, and whose lines are well formed.
pub(crate) struct Received<'a, L> {
  view: HeadView<'a>,
  /// The start line, when the index has read it. Its codec reads any other.
  plain_line: Option<L>,
  /// As in `validate_request_with`.
  host_is_plain: bool,
}

impl<'a, L: FirstLine<'a>> Received<'a, L> {
  /// The head at the start of `input`, or `None` while it has not all arrived. What
  /// it refuses, and the order of its errors, are those of [`scan_head_from_buffer`].
  pub(crate) fn from_buffer(input: &'a [u8]) -> Result<Option<Self>, H1Error> {
    #[cfg(feature = "memspan")]
    if let Some(head) = Self::by_index(input) {
      return Ok(Some(head));
    }
    Ok(scan_head_from_buffer(input)?.map(|(_, view)| Self::of_scanner(view)))
  }

  /// The head that `block` is, as [`find_head_end`](super::scan::find_head_end) has
  /// measured it. What it refuses, a block with more behind its head among it, is
  /// what [`scan_head`] refuses.
  pub(crate) fn from_block(block: &'a [u8]) -> Result<Self, H1Error> {
    #[cfg(feature = "memspan")]
    if let Some(head) = Self::by_index(block)
      && head.view.block().len() == block.len()
    {
      return Ok(head);
    }
    scan_head(block).map(Self::of_scanner)
  }

  const fn of_scanner(view: HeadView<'a>) -> Self {
    Self {
      view,
      plain_line: None,
      host_is_plain: false,
    }
  }

  /// The head at the start of `input`, when the index can read it on this CPU.
  #[cfg(feature = "memspan")]
  fn by_index(input: &'a [u8]) -> Option<Self> {
    let head = Self::at_tier(index_tier(input)?, input)?;
    #[cfg(any(test, fuzzing))]
    super::index_oracle::assert_received_agrees(&head, input);
    Some(head)
  }

  /// The head at the start of `input`, when the index can read it at this tier.
  ///
  /// Out of line, because it needs half a kilobyte of stack. A connection keeps no
  /// room for the positions: it would have to hold it while it is idle too.
  #[cfg(feature = "memspan")]
  #[inline(never)]
  pub(super) fn at_tier(tier: memspan::Tier, input: &'a [u8]) -> Option<Self> {
    let bounded = input.get(..MAX_HEAD_BYTES).unwrap_or(input);
    let mut key = KeyFields::default();
    let head = read_head_without_spans::<L::Plain>(tier, bounded, &mut Positions::new(), &mut key)?;
    let block = bounded.get(..head.end)?;
    Some(Self {
      view: HeadView::new(
        block,
        head.start_line_end as u32,
        head.field_count as u16,
        key,
        None,
      ),
      plain_line: head.line.map(|line| L::of_index(line, block)),
      host_is_plain: head.host_is_plain,
    })
  }

  /// The head itself.
  pub(crate) const fn view(&self) -> HeadView<'a> {
    self.view
  }

  /// Whether the index has read it, its start line included.
  pub(super) const fn is_plain(&self) -> bool {
    self.plain_line.is_some()
  }

  /// Its start line.
  #[inline(always)]
  pub(crate) fn line(&self) -> Result<L, H1Error> {
    match self.plain_line {
      Some(line) => Ok(line),
      None => L::parse(self.view.start_line_body()),
    }
  }
}

impl<'a> Received<'a, RequestLine<'a>> {
  /// What [`validate_request`] says about the head. `line` is its start line.
  #[inline(always)]
  pub(crate) fn validate(
    &self,
    line: &RequestLine<'_>,
  ) -> Result<(BodyFraming, HeadDirectives), H1Error> {
    if self.is_plain() {
      // The target of a plain line has the form that goes with its method.
      validate_request_head(line.version, &self.view, self.host_is_plain)
    } else {
      validate_request(line, &self.view)
    }
  }
}
