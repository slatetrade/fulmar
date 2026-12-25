//! The lazy view of one scanned head: field access by re-walking the validated
//! block, or by the places of its fields if a driver has lent room for them.
//!
//! A head is read far more often than it is scanned, but almost none of it is
//! read twice: a WebSocket handshake looks at a handful of fields and forwards
//! the rest untouched. So the view stores the block, where its start line ends,
//! how many fields it holds, and the key-field record the scan folded — and
//! finds a field by walking the block again. Walking costs a pass over at most
//! `MAX_HEAD_BYTES` of borrowed memory; storing a table would cost every
//! connection a fixed array of name/value slices whether or not it ever reads
//! one, which is the 2 KB-per-connection shape this core exists to avoid. A driver
//! that reads many fields has one small table for all its connections, and lends it to
//! `Connection::handle_into`.
//!
//! A view a connection hands out as an exchange's head also carries the
//! exchange that read it. No field question reads it: it is the half of a
//! head's identity that the bytes cannot give, so two byte-identical requests
//! one connection read in turn are still two heads.
//!
//! On the heap tiers, `OwnedHead` keeps one head past the buffer it was scanned
//! out of: a copy of the block, of what the scan recorded and of the exchange
//! that read it, read back as the same view. It copies the record rather than
//! scanning the copy, so the wire is still read once.

use super::{
  ascii_text,
  request_line::{RequestLine, parse_request_line_body},
  scan::{FieldSpan, KeyFields},
  stateless::{HeaderSpan, MatchingSlotHeaders, matching_span_values},
  swar::{find_byte, trim_ows_fast},
};
use crate::event::ExchangeId;
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
use core::alloc::{AllocError, Allocator};
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
use std::{alloc::Global, boxed::Box, vec::Vec};

// The anti-table budget, checked at module scope so that every `cargo check` on
// every tier enforces it — inside a `#[test]` it would only fire under `cargo
// test` on the tiers that run one. ('_ is not legal in a const item, so
// 'static stands in; the size does not depend on the lifetime.)
const _: () = assert!(core::mem::size_of::<HeadView<'static>>() <= 128);
// No padding, where a `usize` has 8 bytes: see the type.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(
  core::mem::size_of::<HeadView<'static>>()
    == core::mem::size_of::<Option<ExchangeId>>()
      + core::mem::size_of::<&[u8]>()
      + core::mem::size_of::<&[HeaderSpan]>()
      + core::mem::size_of::<KeyFields>()
      + core::mem::size_of::<u32>()
      + core::mem::size_of::<usize>()
);

/// A zero-copy view of one scanned head, borrowed from the block it was scanned
/// out of.
///
/// Field access is lazy: [`headers`](Self::headers) and
/// [`header`](Self::header) re-walk the block, which the scan already proved
/// well-formed, so a field the caller never asks for costs nothing. After
/// [`Connection::handle_into`](crate::Connection::handle_into) they look into the
/// driver's slots instead. Names surface as `&str` because a validated field name is a
/// `token` (RFC 9110 §5.6.2) and therefore ASCII; values stay `&[u8]`, because
/// `obs-text` (§5.5) is legal field content and need not be UTF-8.
///
/// A view that a connection hands out as an exchange's head also records which
/// exchange read it. There is no public accessor for that: it is what lets
/// [`Connection::head_binding`](crate::Connection::head_binding) tell the head
/// that armed a tunnel, and
/// [`Connection::head_is_current`](crate::Connection::head_is_current) tell the
/// head a General connection is holding now, from a byte-identical one that the
/// same connection read for another exchange.
//
// The order of the fields is chosen. A view is copied right after it has been written, in
// pieces of 16 bytes, and the CPU has to wait for a piece that was written in two (see
// `fields::Answer`). So `head` is one piece: every walk over the fields begins with it, and
// when it stood across two, each head took 7 to 18 ns more. No padding stands at the end,
// because the compiler would move it together with what follows the view in an item, and
// so cut that into other pieces.
#[derive(Copy, Clone)]
#[repr(C)]
pub struct HeadView<'a> {
  /// The exchange this head was read in, when a connection read it as an
  /// exchange's head.
  ///
  /// `Some` on the view an [`Item::Head`](crate::Item::Head) carries, where it
  /// is that item's own `exchange`, and on the view a
  /// [`ServerTunnelRequest`](crate::ServerTunnelRequest) carries. `None` on
  /// every other view: a 101's, a tunnel client's, and one the scanner alone
  /// produced.
  ///
  /// Half of the identity that
  /// [`Connection::head_binding`](crate::Connection::head_binding) and
  /// [`Connection::head_is_current`](crate::Connection::head_is_current) check,
  /// the digest of the block being the other half. The bytes say what the
  /// request was, and this says which exchange read it.
  exchange: Option<ExchangeId>,
  /// The complete head block: start line, field lines, and the empty line that
  /// ends them, both CRLFs of the terminator included.
  head: &'a [u8],
  /// Where each field is, if the driver has lent room for that and it was enough.
  /// Otherwise empty: then a walk over the fields goes over the head.
  spans: &'a [HeaderSpan],
  /// What the scan recorded about the fields the core reads back.
  key: KeyFields,
  /// Offset just past the start line's CRLF — where the field lines begin.
  start_line_end: u32,
  /// Field lines the scan counted, capped at
  /// [`MAX_HEADERS`](crate::head::MAX_HEADERS).
  field_count: usize,
}

impl<'a> HeadView<'a> {
  /// Wraps a block the scanner has just validated, or rebuilds a view over a
  /// copy of one.
  ///
  /// The scanner passes `None`: no exchange has read the block yet. A
  /// connection that hands it out as an exchange's head records that exchange
  /// with [`with_exchange`](Self::with_exchange); [`OwnedHead::view`] passes
  /// back the exchange the copy kept.
  pub(super) const fn new(
    head: &'a [u8],
    start_line_end: u32,
    field_count: usize,
    key: KeyFields,
    exchange: Option<ExchangeId>,
  ) -> Self {
    Self {
      exchange,
      head,
      spans: &[],
      key,
      start_line_end,
      field_count,
    }
  }

  /// The view of no head, as the place for one that a reader fills.
  pub(super) fn empty() -> Self {
    Self::new(&[], 0, 0, KeyFields::default(), None)
  }

  /// The record, for the reader that fills it.
  pub(super) const fn key_fields_mut(&mut self) -> &mut KeyFields {
    &mut self.key
  }

  /// Makes this the view of `head`, whose key fields it has already.
  pub(super) const fn set_block(
    &mut self,
    head: &'a [u8],
    start_line_end: u32,
    field_count: usize,
  ) {
    self.head = head;
    self.start_line_end = start_line_end;
    self.field_count = field_count;
  }

  /// Gives this view the places of all its fields, or none.
  pub(super) const fn set_spans(&mut self, spans: &'a [HeaderSpan]) {
    self.spans = spans;
  }

  /// How many places it has.
  #[cfg(any(test, fuzzing))]
  pub(crate) const fn places(&self) -> usize {
    self.spans.len()
  }

  /// The field lines in arrival order, as `(name, value)` with the value's OWS
  /// trimmed off (RFC 9110 §5.5).
  ///
  /// Repeated fields are yielded once per line, exactly as they arrived: RFC
  /// 9110 §5.2 gives combining them a meaning only for list-typed fields, and
  /// that is the consumer's rule to apply, not the view's.
  pub fn headers(&self) -> FieldsIter<'a> {
    FieldsIter {
      head: self.head,
      spans: self.spans,
      at: if self.spans.is_empty() {
        self.field_lines_at()
      } else {
        0
      },
    }
  }

  /// The first value for `name`, compared ASCII case-insensitively (RFC 9110
  /// §5.1). Walks the block, so it is O(head length) per lookup, or O(number of
  /// fields) after [`Connection::handle_into`](crate::Connection::handle_into).
  pub fn header(&self, name: &str) -> Option<&'a [u8]> {
    self.header_all(name).next()
  }

  /// Every value for `name` in arrival order, compared ASCII
  /// case-insensitively (RFC 9110 §5.1).
  ///
  /// `Clone`, because a field's cardinality and its content are two questions
  /// over one walk: a consumer that must ask both — "is this field present at
  /// all" and "what are its elements" — re-walks rather than buffering, which
  /// is what a no-alloc reader can afford.
  pub fn header_all<'n>(
    &self,
    name: &'n str,
  ) -> impl Iterator<Item = &'a [u8]> + Clone + use<'a, 'n> {
    if self.spans.is_empty() {
      MatchingHeaders::Lines {
        head: self.head,
        at: self.field_lines_at(),
        needle: name.as_bytes(),
      }
    } else {
      MatchingHeaders::Places(matching_span_values(self.head, self.spans, name))
    }
  }

  /// How many field lines the head carries. Lines, not distinct names: a
  /// repeated field counts once per line.
  pub fn field_count(&self) -> usize {
    self.field_count
  }

  /// The RFC 9112 §3 request-line this head begins with, or `None` when it
  /// begins with something else.
  ///
  /// Derived rather than re-verified: the block is immutable, this view is
  /// `Copy`, and the parse is a pure function over the same byte range the
  /// receive path already ran it over — so a consumer that needs the method,
  /// the request-target or the version reads what the ONE §3 codec in this
  /// crate produced, instead of re-implementing it in a crate of its own.
  ///
  /// `None` collapses two cases. The first is a RESPONSE head, whose start line
  /// is the §4 status-line: a caller holding a view of one asks a question that
  /// has no answer, and `None` is that answer. The second is a start line
  /// NEITHER start-line grammar accepts, and it is UNREACHABLE on any view a
  /// caller can hold: the scan only DELIMITS the start line, but every receive
  /// path that hands a view out has already run the §3 or the §4 codec over
  /// these same bytes and had it succeed.
  pub fn request_line(&self) -> Option<RequestLine<'a>> {
    parse_request_line_body(self.start_line_body()).ok()
  }

  /// The complete head block, exactly as it was scanned: start line, field
  /// lines, and the empty line that ends them.
  ///
  /// `pub(crate)`, and deliberately so — this is the view's whole borrowed
  /// extent, and handing it out would let a consumer re-parse the head with a
  /// grammar of its own instead of reading it back through the accessors above.
  /// What the crate itself needs it for is identity rather than content:
  /// `connection::head_digest` folds these bytes into one of the two facts a
  /// connection keeps about WHICH request armed it, the other being the
  /// exchange the view was read in.
  pub(crate) const fn block(&self) -> &'a [u8] {
    self.head
  }

  /// The exchange this view was read in, or `None` when no connection read it
  /// as an exchange's head.
  pub(crate) const fn exchange(&self) -> Option<ExchangeId> {
    self.exchange
  }

  /// This view, recorded as read in `exchange`.
  ///
  /// Outside tests the connection is the only caller, at the two places it
  /// hands a head out as an exchange's: the pump's `commit_head`, with the
  /// exchange of the [`Item::Head`](crate::Item::Head) it builds, and a server
  /// tunnel's classification. The view is otherwise unchanged, so every field
  /// question answers as before.
  #[must_use]
  pub(crate) const fn with_exchange(self, exchange: ExchangeId) -> Self {
    Self {
      exchange: Some(exchange),
      ..self
    }
  }

  /// What the scan recorded about the fields whose values the core reads back.
  pub(crate) const fn key_fields(&self) -> &KeyFields {
    &self.key
  }

  /// The value a [`key_fields`](Self::key_fields) span covers.
  ///
  /// A span is only meaningful against the block it was measured on, and this
  /// is the pairing that guarantees it: the span comes from this view's own
  /// scan, and the block is this view's own. `None` is therefore unreachable
  /// for a span this view handed out, and callers answer it as a violation
  /// rather than assuming a value.
  pub(crate) fn key_value(&self, span: FieldSpan) -> Option<&'a [u8]> {
    span.value_in(self.head)
  }

  /// The start line, its CRLF included.
  pub(crate) fn start_line_bytes(&self) -> &'a [u8] {
    usize::try_from(self.start_line_end)
      .ok()
      .and_then(|end| self.head.get(..end))
      .unwrap_or_default()
  }

  /// The start line without its CRLF: what the RFC 9112 §3 and §4 codecs parse.
  ///
  /// The scanner delimits this line without parsing it: request against
  /// response is the caller's context, so the caller runs the matching codec.
  #[inline]
  pub(crate) fn start_line_body(&self) -> &'a [u8] {
    self
      .start_line_bytes()
      .strip_suffix(b"\r\n")
      .unwrap_or_default()
  }

  /// Offset the field lines begin at. An offset the platform's `usize` cannot
  /// hold — impossible below the 16 KiB head cap — reads as an empty field
  /// section rather than as some other line.
  fn field_lines_at(&self) -> usize {
    usize::try_from(self.start_line_end).unwrap_or(self.head.len())
  }
}

impl core::fmt::Debug for HeadView<'_> {
  /// The block's length, the field count and whether a connection read it as an
  /// exchange's head; never the block, which on a request carries
  /// `Authorization` and `Cookie`.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    // Exhaustive, with no `..`: a field added to `HeadView` does not compile
    // here until it is printed or this impl says why it is not.
    let Self {
      head,
      spans: _,
      start_line_end: _,
      field_count,
      key: _,
      exchange,
    } = *self;
    f.debug_struct("HeadView")
      .field("head_len", &head.len())
      .field("field_count", &field_count)
      .field("has_exchange", &exchange.is_some())
      .finish_non_exhaustive()
  }
}

/// Iterator over a head's field lines, yielding `(name, value)` in arrival
/// order.
///
/// Produced by [`HeadView::headers`]. It walks over the block, or over the places of
/// its fields if the view has them. The block was validated by the scan, so a line it
/// cannot split ends the iteration rather than being reported: there is no such line in
/// a head the scanner accepted.
#[derive(Clone)]
pub struct FieldsIter<'a> {
  /// The head block being walked.
  head: &'a [u8],
  /// The places of its fields, if the view has them. They stay as they are, so that a
  /// loop over the lines has no more to keep in registers than without them.
  spans: &'a [HeaderSpan],
  /// The next field: which of `spans` it is, or without them where its line begins.
  at: usize,
}

impl core::fmt::Debug for FieldsIter<'_> {
  /// The block's length and the cursor; never the block, which holds the field
  /// lines the walk has yet to reach and the ones it has passed.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("FieldsIter")
      .field("head_len", &self.head.len())
      .field("at", &self.at)
      .finish_non_exhaustive()
  }
}

/// Splits the next validated field line in `rest` directly in one forward pass
/// (name up to `:`, raw value up to `\r\n`), returning `(name, raw_value,
/// line_len_including_crlf)` or `None` at the terminating empty line.
#[inline]
fn split_validated_field_line(rest: &[u8]) -> Option<(&[u8], &[u8], usize)> {
  if rest.first().is_none_or(|&b| b == b'\r') {
    return None;
  }
  let colon = find_byte(rest, b':')?;
  let (name_bytes, after_name) = rest.split_at_checked(colon)?;
  let (_colon, after_colon) = after_name.split_first()?;
  let cr = find_byte(after_colon, b'\r')?;
  let (raw_value, terminator) = after_colon.split_at_checked(cr)?;
  if !matches!(terminator, [b'\r', b'\n', ..]) {
    return None;
  }
  // The colon and CRLF. All of it lies in `rest`.
  let end = colon.wrapping_add(cr).wrapping_add(3);
  Some((name_bytes, raw_value, end))
}

/// Iterator over matching header values for [`HeadView::header_all`], skipping
/// UTF-8 checks and OWS trimming on non-matching field lines.
#[derive(Clone)]
enum MatchingHeaders<'a, 'n> {
  /// By the places of the fields, for a view that has them.
  Places(MatchingSlotHeaders<'a, 'a, 'n>),
  /// By the lines.
  Lines {
    /// The validated head block being walked.
    head: &'a [u8],
    /// Offset of the next field line within `head`.
    at: usize,
    /// Target field name bytes compared ASCII case-insensitively.
    needle: &'n [u8],
  },
}

impl<'a> Iterator for MatchingHeaders<'a, '_> {
  type Item = &'a [u8];

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let (head, at, needle) = match self {
      Self::Places(places) => return places.next(),
      Self::Lines { head, at, needle } => (*head, at, *needle),
    };
    loop {
      let rest = head.get(*at..)?;
      let (name_bytes, raw_value, end) = split_validated_field_line(rest)?;
      *at = at.wrapping_add(end);
      if name_bytes.len() == needle.len() && name_bytes.eq_ignore_ascii_case(needle) {
        return Some(trim_ows_fast(raw_value));
      }
    }
  }
}

impl<'a> Iterator for FieldsIter<'a> {
  type Item = (&'a str, &'a [u8]);

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    if !self.spans.is_empty() {
      let span = self.spans.get(self.at)?;
      self.at = self.at.wrapping_add(1);
      let name = ascii_text(span.name_in(self.head)?)?;
      return Some((name, span.value_in(self.head)?));
    }
    let rest = self.head.get(self.at..)?;
    let (name_bytes, raw_value, end) = split_validated_field_line(rest)?;
    let name = ascii_text(name_bytes)?;
    self.at = self.at.wrapping_add(end);
    Some((name, trim_ows_fast(raw_value)))
  }
}

cfg_heap! {
  impl HeadView<'_> {
    /// Copies this head into memory from `alloc`: the block, what the scan
    /// recorded about it, and the exchange that read it.
    ///
    /// Makes one request to `alloc` for the exact length of the block.
    ///
    /// # Errors
    ///
    /// [`AllocError`] when `alloc` refuses the block; nothing has changed.
    pub fn to_owned_in<A: Allocator>(&self, alloc: A) -> Result<OwnedHead<A>, AllocError> {
      // Exhaustive, with no `..`: a field added to `HeadView` does not compile
      // here until the copy carries it or says why it need not.
      let Self {
        head,
        // The table is the driver's. A walk over the copy goes over its block.
        spans: _,
        start_line_end,
        field_count,
        key,
        exchange,
      } = *self;
      let mut buf = Vec::new_in(alloc);
      buf.try_reserve_exact(head.len()).map_err(|_| AllocError)?;
      buf.extend_from_slice(head);
      Ok(OwnedHead {
        block: buf.into_boxed_slice(),
        start_line_end,
        field_count,
        key,
        exchange,
      })
    }
  }

  /// An owned copy of a validated head: the block, what the scan recorded about
  /// it, and the exchange that read it.
  ///
  /// A [`HeadView`] borrows the input it was scanned out of, so it cannot
  /// outlive the driver's buffer. A caller that has to keep a head longer — a
  /// state machine holding a request across calls while something else decides
  /// how to answer it — copies it once, with [`HeadView::to_owned_in`] or
  /// [`From`], and reads it back through [`view`](Self::view).
  ///
  /// # The same answers, from one reading of the wire
  ///
  /// [`view`](Self::view) rebuilds the view over the copy without scanning or
  /// validating anything. The block is copied byte for byte, and what the scan
  /// recorded — where the start line ends, how many field lines there are, and
  /// the key fields, whose spans are offsets within the block — travels beside
  /// it unchanged, as does the exchange the source view was read in. So every
  /// accessor of the rebuilt view answers what the source view answered, and
  /// [`Connection::head_binding`](crate::Connection::head_binding) and
  /// [`Connection::head_is_current`](crate::Connection::head_is_current), which
  /// compare that exchange and digest the block's bytes as each documents,
  /// answer for it what they answer for the borrowed head, however long the copy
  /// was kept: [`Matches`](crate::HeadBinding::Matches) for the head that armed
  /// the connection. Both answer within the limit they document, so a head that
  /// another connection read in an exchange of the same number can be answered
  /// the same way.
  ///
  /// The only ways in are [`HeadView::to_owned_in`] and [`From`], so the block
  /// is always one the scanner accepted. There is no way out: no
  /// `AsRef<[u8]>`, no `as_bytes`, no `into_inner`. The head is read through
  /// the view's accessors, and never handed to a parser with a grammar of its
  /// own.
  ///
  /// `Debug` prints the block's length and the field count, and never the
  /// block, which on a request carries `Authorization` and `Cookie`. There is
  /// no `PartialEq`, for the reason [`HeadView`] has none: comparing two heads
  /// is a question about fields rather than bytes, and the answer depends on
  /// which fields the caller means.
  ///
  /// # Allocation failure
  ///
  /// [`HeadView::to_owned_in`] returns [`Err(AllocError)`](AllocError) when the
  /// caller's allocator refuses the block. [`From`] allocates the copy from
  /// [`Global`], at most [`MAX_HEAD_BYTES`](crate::MAX_HEAD_BYTES) bytes, and
  /// so does [`Clone`], which clones the block in `A`. If either [`From`] or
  /// [`Clone`] fails to allocate, the global allocation-error handler runs: it
  /// aborts on `std`, and the default `no_std` handler panics. That caveat is
  /// confined to `From` and `Clone`: [`HeadView::to_owned_in`],
  /// [`view`](Self::view) and every accessor behind it never panic or abort on
  /// allocation failure.
  #[derive(Clone)]
  pub struct OwnedHead<A: Allocator = Global> {
    /// The complete head block — start line, field lines, and the empty line
    /// that ends them — copied byte for byte from the source view.
    block: Box<[u8], A>,
    /// Offset just past the start line's CRLF, as the source view recorded it.
    start_line_end: u32,
    /// Field lines the scan counted, as the source view recorded them.
    field_count: usize,
    /// What the scan recorded about the key fields. Its spans are offsets
    /// within the block rather than pointers into it, so they are as true of
    /// the copy as of the block they were measured on.
    key: KeyFields,
    /// The exchange the source view was read in, as it recorded it.
    ///
    /// Copied rather than dropped because it is half of what
    /// [`Connection::head_binding`](crate::Connection::head_binding) binds and
    /// [`Connection::head_is_current`](crate::Connection::head_is_current)
    /// compares: a copy without it would bind nothing, not even on the
    /// connection that read the source.
    exchange: Option<ExchangeId>,
  }

  impl From<HeadView<'_>> for OwnedHead {
    /// Copies the view's block, what its scan recorded and the exchange that
    /// read it into an owned head.
    ///
    /// Allocates the copy: see [`OwnedHead`]'s "Allocation failure" for what a
    /// failed allocation does.
    fn from(view: HeadView<'_>) -> Self {
      // Exhaustive, with no `..`: a field added to `HeadView` does not compile
      // here until the copy carries it or says why it need not.
      let HeadView {
        head,
        // The table is the driver's. A walk over the copy goes over its block.
        spans: _,
        start_line_end,
        field_count,
        key,
        exchange,
      } = view;
      Self {
        block: Box::from(head),
        start_line_end,
        field_count,
        key,
        exchange,
      }
    }
  }

  impl<A: Allocator> OwnedHead<A> {
    /// The view this head was copied from, rebuilt over the copy: no scan and
    /// no validation.
    ///
    /// It answers every question the source view answered, byte for byte, and
    /// allocates nothing.
    pub fn view(&self) -> HeadView<'_> {
      HeadView::new(
        &self.block,
        self.start_line_end,
        self.field_count,
        self.key,
        self.exchange,
      )
    }
  }

  impl<A: Allocator> core::fmt::Debug for OwnedHead<A> {
    /// The block's length and the field count, never the block: on a request
    /// it carries `Authorization` and `Cookie`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
      f.debug_struct("OwnedHead")
        .field("block_len", &self.block.len())
        .field("field_count", &self.field_count)
        .finish_non_exhaustive()
    }
  }
}

#[cfg(test)]
mod tests {
  use crate::head::{
    request_line::parse_request_line, scan::by_value::scan_head, status_line::parse_status_line,
  };

  const HEAD: &[u8] = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Raw: caf\xC3\xA9\r\n\r\n";

  // RFC 9112 §2.1 (`HTTP-message = start-line CRLF *( field-line CRLF ) CRLF
  // [ message-body ]`): the scanner delimits the start line but does not parse
  // it — §3 request-line against §4 status-line is the caller's context — so
  // the view hands the line, its CRLF included, to the caller's codec.
  #[test]
  fn start_line_bytes_feed_the_start_line_codecs() {
    let v = scan_head(HEAD).unwrap();
    assert_eq!(v.start_line_bytes(), b"GET /chat HTTP/1.1\r\n".as_slice());
    assert_eq!(
      parse_request_line(v.start_line_bytes()).unwrap().method,
      "GET"
    );

    let r = scan_head(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n").unwrap();
    assert_eq!(
      r.start_line_bytes(),
      b"HTTP/1.1 101 Switching Protocols\r\n".as_slice()
    );
    assert_eq!(parse_status_line(r.start_line_bytes()).unwrap().code, 101);
    assert_eq!(r.field_count(), 1);
  }

  // RFC 9112 §3: the request-line reads back out of the block, and it is the
  // same line the §3 codec produces from `start_line_bytes` — one parser, and a
  // consumer that needs the method or the target gets what it produced rather
  // than a second reading of the same bytes.
  //
  // A RESPONSE head answers `None`: its start line is the §4 status-line, so the
  // question has no answer, and that is what `None` says.
  #[test]
  fn request_line_is_derived_from_the_block_and_absent_on_a_response() {
    let v = scan_head(HEAD).unwrap();
    let derived = v.request_line().expect("the fixture is a request head");
    let parsed = parse_request_line(v.start_line_bytes()).unwrap();
    assert_eq!(derived.method, parsed.method);
    assert_eq!(derived.target, parsed.target);
    assert_eq!(derived.version, parsed.version);
    assert_eq!(derived.method, "GET");

    let r = scan_head(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n").unwrap();
    assert!(r.request_line().is_none());
    assert_eq!(parse_status_line(r.start_line_bytes()).unwrap().code, 101);
  }

  // RFC 9110 §5.1 (field names are ASCII case-insensitive) and §5.5 (a field
  // value is bytes: `obs-text` is content, not an encoding error).
  #[test]
  fn header_lookup_is_case_insensitive_and_ordered() {
    let v = scan_head(HEAD).unwrap();
    assert_eq!(v.header("HOST"), Some(b"example.com".as_slice()));
    assert_eq!(v.header("x-raw"), Some(b"caf\xC3\xA9".as_slice()));
    assert_eq!(v.header("missing"), None);

    // RFC 9110 §5.2: repeated field lines are ordered, and every one of them is
    // part of the field's value.
    let v = scan_head(b"GET / HTTP/1.1\r\nA: 1\r\nB: x\r\na: 2\r\n\r\n").unwrap();
    let mut all = v.header_all("A");
    assert_eq!(all.next(), Some(b"1".as_slice()));
    assert_eq!(all.next(), Some(b"2".as_slice()));
    assert_eq!(all.next(), None);
    assert_eq!(v.header("a"), Some(b"1".as_slice()));
  }

  // A request head carries credentials, so `Debug` of the view and of its field
  // walk, what a driver's trace line prints, shows the block's length, the field
  // count, whether an exchange read it and the cursor, and never the bytes:
  // neither as text nor as the decimal list a derived `Debug` of the block would
  // print, in the compact and the pretty form alike.
  #[test]
  fn head_view_and_fields_iter_debug_print_no_head_bytes() {
    use crate::{
      debug_probe::{Rendered, assert_withholds_all},
      event::ExchangeId,
    };

    const REQUEST: &[u8] = b"GET /PATH-MARKER HTTP/1.1\r\nHost: HOST-MARKER.example\r\nAuthorization: Bearer SECRET-MARKER\r\n\r\n";
    const MARKERS: [&str; 3] = ["PATH-MARKER", "HOST-MARKER", "SECRET-MARKER"];

    let view = scan_head(REQUEST).unwrap();
    // The control beside the probe's own: the credential is in the head, and the
    // accessor hands it out.
    assert_eq!(
      view.header("authorization"),
      Some(b"Bearer SECRET-MARKER".as_slice())
    );
    assert_withholds_all(&view, REQUEST, &MARKERS);
    assert_withholds_all(&view.headers(), REQUEST, &MARKERS);

    assert_eq!(
      Rendered::debug(&view).as_str(),
      Rendered::new(format_args!(
        "HeadView {{ head_len: {}, field_count: 2, has_exchange: false, .. }}",
        REQUEST.len()
      ))
      .as_str()
    );
    assert_eq!(
      Rendered::debug(&view.headers()).as_str(),
      Rendered::new(format_args!(
        "FieldsIter {{ head_len: {}, at: {}, .. }}",
        REQUEST.len(),
        view.start_line_bytes().len()
      ))
      .as_str()
    );

    // A view an exchange read says so, and still prints no exchange and no byte.
    let read = view.with_exchange(ExchangeId::new(7));
    assert_withholds_all(&read, REQUEST, &MARKERS);
    assert_eq!(
      Rendered::debug(&read).as_str(),
      Rendered::new(format_args!(
        "HeadView {{ head_len: {}, field_count: 2, has_exchange: true, .. }}",
        REQUEST.len()
      ))
      .as_str()
    );
  }
}

#[cfg(all(test, any(feature = "std", feature = "alloc", feature = "no-atomic")))]
mod heap_tests {
  use super::{HeadView, OwnedHead};
  use crate::{
    event::ExchangeId,
    grammar::Expectations,
    head::{
      request_line::RequestLine,
      scan::{FieldSpan, KeyFields, MAX_HEAD_BYTES, MAX_HEADERS, by_value::scan_head},
    },
  };

  const HEAD: &[u8] = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Raw: caf\xC3\xA9\r\n\r\n";

  // RFC 9112 §2.1 with §5: the field lines are read back in arrival order out
  // of the block itself — this view has no places to read them from.
  #[test]
  fn lazy_view_iterates_in_order_without_table() {
    let v = scan_head(HEAD).unwrap();
    assert_eq!(v.field_count(), 4);
    let names: std::vec::Vec<&str> = v.headers().map(|(n, _)| n).collect();
    assert_eq!(names, ["Host", "Upgrade", "Connection", "X-Raw"]);
    assert_eq!(v.header("HOST"), Some(b"example.com".as_slice())); // case-insensitive
    assert_eq!(v.header("x-raw"), Some(b"caf\xC3\xA9".as_slice())); // obs-text value survives
    assert_eq!(v.header("missing"), None);
  }

  /// The heads this module's tests and the scanner's tests read, plus one
  /// `Connection` value that does not parse. Between them every `KeyFields`
  /// member is held away from its default by at least one head, which
  /// `owned_head_answers_as_the_view_did` asserts rather than assumes.
  const FIXTURES: &[&[u8]] = &[
    HEAD,
    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
    b"GET / HTTP/1.1\r\nA: 1\r\nB: x\r\na: 2\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nContent-Length: 3\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: \tchunked \r\n\r\n",
    b"GET / HTTP/1.1\r\nHost:\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\nExpect: 100-continue\r\nExpect: whatever\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: h\r\nConnection: upgrade,@\r\n\r\n",
  ];

  /// A key-field span read the only way it means anything — against the block
  /// of the view that recorded it — with its offset beside the bytes, so a
  /// span moved onto an equal value elsewhere in the block still differs.
  fn read<'a>(view: &HeadView<'a>, span: Option<FieldSpan>) -> Option<(usize, Option<&'a [u8]>)> {
    span.map(|span| (span.value_at(), view.key_value(span)))
  }

  /// Asks `owned.view()` every question `source` answers and compares the two
  /// answers. Returns which `KeyFields` members `source` holds away from their
  /// defaults, in declaration order.
  #[track_caller]
  fn assert_answers_as<A: core::alloc::Allocator>(
    source: HeadView<'_>,
    owned: &OwnedHead<A>,
  ) -> [bool; 12] {
    let copy = owned.view();

    assert_eq!(copy.block(), source.block());
    assert_eq!(copy.exchange(), source.exchange(), "exchange");
    assert_eq!(copy.start_line_bytes(), source.start_line_bytes());
    assert_eq!(copy.field_count(), source.field_count());
    match (copy.request_line(), source.request_line()) {
      (None, None) => {}
      (Some(copied), Some(line)) => {
        let RequestLine {
          method,
          target,
          version,
        } = line;
        assert_eq!(copied.method, method);
        assert_eq!(copied.target, target);
        assert_eq!(copied.version, version);
      }
      (copied, line) => panic!("request-line {copied:?} against {line:?}"),
    }

    let fields: std::vec::Vec<(&str, &[u8])> = source.headers().collect();
    assert_eq!(copy.headers().collect::<std::vec::Vec<_>>(), fields);
    for (name, _) in &fields {
      assert_eq!(copy.header(name), source.header(name), "{name}");
      assert!(copy.header_all(name).eq(source.header_all(name)), "{name}");
    }
    assert_eq!(copy.header("x-absent"), None);
    assert_eq!(source.header("x-absent"), None);

    // Exhaustive, with no `..`: a member added to `KeyFields` does not compile
    // here until this comparison carries it.
    let KeyFields {
      host,
      host_count,
      content_length,
      content_length_count,
      transfer_encoding,
      transfer_encoding_count,
      connection_close,
      connection_keep_alive,
      connection_upgrade,
      has_upgrade_field,
      expect,
      connection_malformed,
    } = *source.key_fields();
    let key = copy.key_fields();
    assert_eq!(read(&copy, key.host), read(&source, host), "host");
    assert_eq!(key.host_count, host_count);
    assert_eq!(
      read(&copy, key.content_length),
      read(&source, content_length),
      "content-length"
    );
    assert_eq!(key.content_length_count, content_length_count);
    assert_eq!(
      read(&copy, key.transfer_encoding),
      read(&source, transfer_encoding),
      "transfer-encoding"
    );
    assert_eq!(key.transfer_encoding_count, transfer_encoding_count);
    assert_eq!(key.connection_close, connection_close);
    assert_eq!(key.connection_keep_alive, connection_keep_alive);
    assert_eq!(key.connection_upgrade, connection_upgrade);
    assert_eq!(key.has_upgrade_field, has_upgrade_field);
    assert_eq!(key.expect, expect);
    assert_eq!(key.connection_malformed, connection_malformed);

    [
      host.is_some(),
      host_count != 0,
      content_length.is_some(),
      content_length_count != 0,
      transfer_encoding.is_some(),
      transfer_encoding_count != 0,
      connection_close,
      connection_keep_alive,
      connection_upgrade,
      has_upgrade_field,
      expect != Expectations::new(),
      connection_malformed,
    ]
  }

  // An owned head is the view it was copied from, kept: every accessor of
  // `view()` answers what the source answered, at both of the scanner's caps
  // as well as over the fixtures, and nothing is scanned a second time. Each
  // source is recorded as read in an exchange of its own, as a connection's
  // pump records the heads it hands out, so the copy has one to carry.
  #[test]
  fn owned_head_answers_as_the_view_did() {
    // Exactly `MAX_HEAD_BYTES`, with two key fields AFTER the padding, so their
    // spans sit at the far end of the largest block the scanner accepts.
    const TAIL: &[u8] = b"\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
    let mut at_byte_cap = std::vec::Vec::from(&b"GET /big HTTP/1.1\r\nX-Pad: "[..]);
    at_byte_cap.resize(MAX_HEAD_BYTES - TAIL.len(), b'a');
    at_byte_cap.extend_from_slice(TAIL);
    assert_eq!(at_byte_cap.len(), MAX_HEAD_BYTES);

    // Exactly `MAX_HEADERS` field lines, the last of them a framing field.
    let mut at_field_cap = std::vec::Vec::from(&b"GET / HTTP/1.1\r\nHost: h\r\n"[..]);
    for i in 2..MAX_HEADERS {
      at_field_cap.extend_from_slice(std::format!("H{i}: v\r\n").as_bytes());
    }
    at_field_cap.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
    assert_eq!(scan_head(&at_field_cap).unwrap().field_count(), MAX_HEADERS);

    let mut held = [false; 12];
    for (number, head) in (1..).zip(
      FIXTURES
        .iter()
        .copied()
        .chain([at_byte_cap.as_slice(), at_field_cap.as_slice()]),
    ) {
      let source = scan_head(head)
        .unwrap()
        .with_exchange(ExchangeId::new(number));
      let members = assert_answers_as(source, &OwnedHead::from(source));
      let in_global = source.to_owned_in(std::alloc::Global).unwrap();
      assert_eq!(assert_answers_as(source, &in_global), members);
      for (seen, now) in held.iter_mut().zip(members) {
        *seen |= now;
      }
    }
    // A member every fixture leaves at its default is compared only there,
    // where a copy that dropped it would answer the same.
    assert_eq!(held, [true; 12]);
  }

  // The copy borrows nothing: it is read after the buffer it was copied out of
  // is gone, and still answers.
  #[test]
  fn owned_head_outlives_its_buffer() {
    let buffer = std::vec::Vec::from(HEAD);
    let owned = OwnedHead::from(scan_head(&buffer).unwrap());
    drop(buffer);
    let view = owned.view();
    assert_eq!(view.header("host"), Some(b"example.com".as_slice()));
    assert_eq!(view.field_count(), 4);
  }

  // A request head carries credentials, so `Debug` — what a driver's trace line
  // prints — shows the block's length and the field count, and never the bytes:
  // neither as text nor as the decimal list a derived `Debug` of a byte slice
  // would print.
  #[test]
  fn owned_head_debug_prints_no_block() {
    const SECRET: &str = "c2VjcmV0";
    const REQUEST: &[u8] =
      b"GET /private HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic c2VjcmV0\r\n\r\n";
    let owned = OwnedHead::from(scan_head(REQUEST).unwrap());
    let debug = std::format!("{owned:?}");

    // `99, 50, 86, …`, taken from the formatter rather than typed in, so it is
    // exactly what a derived `Debug` of the block would contain.
    let listed = std::format!("{:?}", SECRET.as_bytes());
    let decimal = listed.trim_start_matches('[').trim_end_matches(']');
    assert!(!debug.contains(SECRET), "{debug}");
    assert!(!debug.contains(decimal), "{debug}");
    assert!(
      debug.contains(&std::format!("{}", REQUEST.len())),
      "{debug}"
    );
    assert_eq!(
      debug,
      std::format!(
        "OwnedHead {{ block_len: {}, field_count: 2, .. }}",
        REQUEST.len()
      )
    );
  }
}
