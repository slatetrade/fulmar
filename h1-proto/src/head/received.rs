//! A head as a connection receives it: whole, with its start line read.
//!
//! With the feature `memspan` the index of `head/index.rs` and `head/fields.rs` reads
//! it. The scanner of `head/scan.rs` is the exact path behind the index, and the only
//! reader of every other build. Both give the same view.

#[cfg(feature = "memspan")]
use super::{
  fields::{PlainLine, PlainRequestLine, index_tier, read_head_without_spans},
  index::Positions,
  scan::MAX_HEAD_BYTES,
};
use super::{
  request_line::{RequestLine, Target, parse_request_line_body},
  scan::{scan_head, scan_head_from_buffer},
  status_line::{StatusLine, parse_status_line_body},
  version::Version,
  view::HeadView,
};
use crate::{
  error::H1Error,
  event::StartLine,
  validate::{BodyFraming, HeadDirectives, validate_request, validate_request_head},
};

/// The start line of one kind of message.
pub(crate) trait FirstLine<'a>: Copy {
  /// What stands in the place of a line that has not been read.
  const EMPTY: Self;

  /// What the index reads of such a line by itself.
  #[cfg(feature = "memspan")]
  type Plain: PlainLine<'a>;

  /// The line that the index has read at the start of `head`.
  #[cfg(feature = "memspan")]
  fn of_index(line: Self::Plain, head: &'a [u8]) -> Self;

  /// Any such line, without its CRLF.
  fn parse(body: &'a [u8]) -> Result<Self, H1Error>;

  /// The line as an item carries it.
  fn into_item(self) -> StartLine<'a>;

  /// Panics where a connection learns something else from `head` than from the
  /// scanner's view of the same bytes.
  #[cfg(all(feature = "memspan", any(test, fuzzing)))]
  fn assert_agrees(head: &Received<'a, Self>, want: &HeadView<'a>);
}

impl<'a> FirstLine<'a> for RequestLine<'a> {
  const EMPTY: Self = Self {
    method: "",
    target: Target::Asterisk,
    version: Version::Http11,
  };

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

  #[inline(always)]
  fn into_item(self) -> StartLine<'a> {
    StartLine::Request(self)
  }

  #[cfg(all(feature = "memspan", any(test, fuzzing)))]
  fn assert_agrees(head: &Received<'a, Self>, want: &HeadView<'a>) {
    super::index_oracle::assert_same_request(head, want);
  }
}

impl<'a> FirstLine<'a> for StatusLine<'a> {
  const EMPTY: Self = Self {
    version: Version::Http11,
    code: 0,
    reason: &[],
  };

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

  #[inline(always)]
  fn into_item(self) -> StartLine<'a> {
    StartLine::Status(self)
  }

  #[cfg(all(feature = "memspan", any(test, fuzzing)))]
  fn assert_agrees(head: &Received<'a, Self>, want: &HeadView<'a>) {
    super::index_oracle::assert_same_response(head, want);
  }
}

/// A head that has arrived whole, and whose lines are well formed.
///
/// A user makes room for one with [`empty`](Self::empty), and it is read into that
/// place. If it came back as a result, it would be copied out of the `Option` and the
/// `Result` around it, and again out of each struct on its way to the driver: 150 bytes
/// every time that have only just been written, piece by piece. The CPU waits for such a
/// copy, as `fields::Answer` explains, and the next copy waits for that one. Together
/// they took 30 to 45 ns for each head.
#[derive(Copy, Clone)]
pub(crate) struct Received<'a, L> {
  view: HeadView<'a>,
  line: L,
  /// The index has read the start line too. Then its target has the form that goes with
  /// its method.
  is_plain: bool,
  /// As in `validate_request_with`.
  host_is_plain: bool,
}

impl<'a, L: FirstLine<'a>> Received<'a, L> {
  /// Room for one head. A second would add its key fields to those of the first.
  pub(crate) fn empty() -> Self {
    Self {
      view: HeadView::empty(),
      line: L::EMPTY,
      is_plain: false,
      host_is_plain: false,
    }
  }

  /// Reads the head at the start of `input`, or says `false` while that has not all
  /// arrived. What it refuses, and the order of the errors, are those of
  /// [`scan_head_from_buffer`], and then of the start line's codec.
  pub(crate) fn read(&mut self, input: &'a [u8]) -> Result<bool, H1Error> {
    if !self.read_by_index(input) {
      let Some((_, view)) = scan_head_from_buffer(input)? else {
        return Ok(false);
      };
      self.set_scanned(view);
    }
    self.read_line()?;
    Ok(true)
  }

  /// Reads the head that `block` is, as [`find_head_end`](super::scan::find_head_end)
  /// has measured it. What it refuses, a block with more behind its head among it, is
  /// what [`scan_head`] and then the start line's codec refuse.
  pub(crate) fn read_block(&mut self, block: &'a [u8]) -> Result<(), H1Error> {
    if !self.read_by_index(block) || self.view.block().len() != block.len() {
      self.set_scanned(scan_head(block)?);
    }
    self.read_line()
  }

  const fn set_scanned(&mut self, view: HeadView<'a>) {
    self.view = view;
    self.is_plain = false;
    self.host_is_plain = false;
  }

  /// Reads the start line by its codec, unless the index has read it.
  pub(super) fn read_line(&mut self) -> Result<(), H1Error> {
    if !self.is_plain {
      self.line = L::parse(self.view.start_line_body())?;
    }
    Ok(())
  }

  /// Reads the head at the start of `input` by the index, if that can read it on this
  /// CPU. It leaves a start line without the plain form to [`read_line`](Self::read_line).
  #[cfg(feature = "memspan")]
  fn read_by_index(&mut self, input: &'a [u8]) -> bool {
    let Some(tier) = index_tier(input) else {
      return false;
    };
    let is_read = self.read_at(tier, input);
    #[cfg(any(test, fuzzing))]
    if is_read {
      super::index_oracle::assert_received_agrees(self, input);
    }
    is_read
  }

  /// A build without `memspan` has no index.
  #[cfg(not(feature = "memspan"))]
  const fn read_by_index(&mut self, _: &'a [u8]) -> bool {
    false
  }

  /// As [`read_by_index`](Self::read_by_index), at this tier, and for a head that
  /// nothing has been read into yet.
  ///
  /// Out of line, because it needs half a kilobyte of stack. A connection keeps no
  /// room for the positions: it would have to hold it while it is idle too.
  #[cfg(feature = "memspan")]
  #[inline(never)]
  pub(super) fn read_at(&mut self, tier: memspan::Tier, input: &'a [u8]) -> bool {
    let bounded = input.get(..MAX_HEAD_BYTES).unwrap_or(input);
    let key = self.view.key_fields_mut();
    let read = read_head_without_spans::<L::Plain>(tier, bounded, &mut Positions::new(), key);
    let Some(head) = read else {
      return false;
    };
    let Some(block) = bounded.get(..head.end) else {
      return false;
    };
    let start_line_end = head.start_line_end as u32;
    self.view.set_block(block, start_line_end, head.field_count);
    if let Some(line) = head.line {
      self.line = L::of_index(line, block);
      self.is_plain = true;
    }
    self.host_is_plain = head.host_is_plain;
    true
  }

  /// The head itself.
  pub(crate) const fn view(&self) -> &HeadView<'a> {
    &self.view
  }

  /// Its start line.
  pub(crate) const fn line(&self) -> &L {
    &self.line
  }

  /// Whether the index has read it, its start line included.
  pub(super) const fn is_plain(&self) -> bool {
    self.is_plain
  }
}

impl<'a> Received<'a, RequestLine<'a>> {
  /// What [`validate_request`] says about the head.
  #[inline(always)]
  pub(crate) fn validate(&self) -> Result<(BodyFraming, HeadDirectives), H1Error> {
    if self.is_plain() {
      validate_request_head(self.line.version, &self.view, self.host_is_plain)
    } else {
      validate_request(&self.line, &self.view)
    }
  }
}
