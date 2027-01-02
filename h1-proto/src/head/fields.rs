//! Stage two of the index-first head reader: from the positions of a head to its
//! start line, the spans of its fields and its key fields.
//!
//! [`index`](super::index) has classified every byte of the head and gives two
//! positions for each line. What it leaves open about a field line are the few
//! bytes around them: a colon, no more than one SP behind it, no blank at either
//! end of the value, and CRLF.
//!
//! The answer is a head that the exact path accepts too, with the same end, the
//! same spans and the same record, or none: then the exact path has to be asked.
//! So nothing here reports an error, and nothing says that a head is incomplete.

use core::marker::PhantomData;

use memspan::{Class, ClassSpec, Scanner, Tier, TierKind, WithTier};

use super::{
  index::{FieldContent, Index, Positions, Printable, class, index, may_end},
  request_line::{RequestLine, Target},
  scan::{FieldSpan, HeadExtent, INBOUND_KEY_FIELDS, KeyFields, MAX_HEADERS, record_key_field},
  stateless::HeaderSpan,
  status_line::StatusLine,
  swar::{is_origin_fast_byte, is_reg_name_fast_byte},
  version::Version,
};

const CRLF: u16 = u16::from_le_bytes(*b"\r\n");

/// The bytes of an origin-form target without a `%` (RFC 9112 §3.2.1).
struct OriginForm;

impl ClassSpec for OriginForm {
  const CLASS: Class = class(b"!$=_~", &[(b'&', b';'), (b'?', b'Z'), (b'a', b'z')]);
}

/// The bytes of a `reg-name` without a `%` (RFC 3986 §3.2.2).
struct RegName;

impl ClassSpec for RegName {
  const CLASS: Class = class(
    b"!$;=_~",
    &[(b'&', b'.'), (b'0', b'9'), (b'A', b'Z'), (b'a', b'z')],
  );
}

// The classes against the tables that the exact path reads.
const _: () = {
  let mut b = 0u8;
  loop {
    assert!(OriginForm::CLASS.contains(b) == is_origin_fast_byte(b));
    assert!(RegName::CLASS.contains(b) == is_reg_name_fast_byte(b));
    if b == u8::MAX {
      break;
    }
    b = b.wrapping_add(1);
  }
};

/// For each length the first letter of the key field whose name has it, in lower
/// case, and zero where none has. No two key fields have names of one length.
static KEY_LETTERS: [u8; 32] = {
  let mut letters = [0; 32];
  let mut len = 0usize;
  let mut rest: &mut [u8] = &mut letters;
  while let [letter, tail @ ..] = rest {
    *letter = key_letter(len);
    len = len.wrapping_add(1);
    rest = tail;
  }
  letters
};

const fn key_letter(len: usize) -> u8 {
  let mut names = INBOUND_KEY_FIELDS;
  while let [name, rest @ ..] = names {
    assert!(name.len() < 32);
    if let [first, ..] = name.as_bytes()
      && name.len() == len
    {
      return first.to_ascii_lowercase();
    }
    names = rest;
  }
  0
}

// One bit for each field line.
const _: () = assert!(MAX_HEADERS <= u64::BITS as usize);

/// The length of an input from which on the index is faster than the exact path. It
/// is also the least that stage one can load.
pub(super) const MIN_LENGTH: usize = 64;

/// Whether the index is faster than the exact path at a tier. SSE2 has no byte
/// shuffle, so that each class takes many compares there, and the index a third more
/// time than the exact path.
pub(super) const fn has_index(kind: TierKind) -> bool {
  !matches!(kind, TierKind::Scalar | TierKind::Sse2)
}

/// The tier at which the index should read `input` on this CPU, or `None` where the
/// exact path is faster.
#[inline(always)]
pub(super) fn index_tier(input: &[u8]) -> Option<Tier> {
  if input.len() < MIN_LENGTH {
    return None;
  }
  let tier = Tier::current();
  has_index(tier.kind()).then_some(tier)
}

/// A head that the index has read.
pub(crate) struct IndexedHead<L> {
  /// The start line, when it has the plain form. The line's codec reads any
  /// other.
  pub(crate) line: Option<L>,
  /// Offset just past the start line's CRLF.
  pub(crate) start_line_end: usize,
  /// Offset just past the head, its empty line included.
  pub(crate) end: usize,
  /// How many spans were written.
  pub(crate) field_count: usize,
  /// `Host` came once, and its value is a `reg-name` with or without a port.
  pub(crate) host_is_plain: bool,
}

/// A head has more fields than there are places for their spans. The pass that has counted
/// them, the second one if `is_wide`, may still read it without spans.
#[derive(Copy, Clone, Debug)]
pub(crate) struct NoRoom {
  pub(crate) is_wide: bool,
}

/// Reads the head at the start of `input`, which is all that the exact path may
/// look at too. `None` means that the exact path has to be asked: also when the
/// input is shorter than [`MIN_LENGTH`], when the tier [has no index](has_index), and
/// when the head has more fields than `spans` has places or ends behind `u16::MAX`.
///
/// `key` must be empty. It is written only for a head that is returned.
#[inline(always)]
pub(crate) fn read_head<'a, L: PlainLine<'a>>(
  tier: Tier,
  input: &'a [u8],
  positions: &mut Positions,
  spans: &mut [HeaderSpan],
  key: &mut KeyFields,
) -> Option<IndexedHead<L>> {
  read::<L, true>(tier, input, positions, spans, key).into_head(input)
}

/// As [`read_head`], for a caller that can also do without spans. `Err` says that there
/// are too few places for them.
#[inline(always)]
pub(crate) fn read_head_if_room<'a, L: PlainLine<'a>>(
  tier: Tier,
  input: &'a [u8],
  positions: &mut Positions,
  spans: &mut [HeaderSpan],
  key: &mut KeyFields,
) -> Result<Option<IndexedHead<L>>, NoRoom> {
  let answer = read::<L, true>(tier, input, positions, spans, key);
  match answer.into_head(input) {
    None if answer.has_no_room() => Err(NoRoom {
      is_wide: answer.is_wider(),
    }),
    head => Ok(head),
  }
}

/// As [`read_head`], for a caller that keeps no spans. With `WIDE` it begins with the
/// second pass, because the first one is known not to read this head.
#[inline(always)]
pub(crate) fn read_head_without_spans<'a, L: PlainLine<'a>, const WIDE: bool>(
  tier: Tier,
  input: &'a [u8],
  positions: &mut Positions,
  key: &mut KeyFields,
) -> Option<IndexedHead<L>> {
  let answer = if WIDE {
    read_wide_head::<L, false>(tier, input, positions, &mut [], key)
  } else {
    read::<L, false>(tier, input, positions, &mut [], key)
  };
  answer.into_head(input)
}

/// What the last pass answers, for all of the above. `SPANS` says whether there are places
/// for spans.
#[inline(always)]
fn read<'a, L: PlainLine<'a>, const SPANS: bool>(
  tier: Tier,
  input: &'a [u8],
  positions: &mut Positions,
  spans: &mut [HeaderSpan],
  key: &mut KeyFields,
) -> Answer {
  if input.len() < MIN_LENGTH {
    return Answer::EXACT;
  }
  let task = ReadHead::<L, false, SPANS> {
    input,
    positions,
    spans,
    key,
    line: PhantomData,
  };
  let mut answer = tier.dispatch(task);
  if answer.is_wider() {
    answer = read_wide_head::<L, SPANS>(tier, input, positions, spans, key);
  }
  answer
}

/// The second pass over a head that the first one could not read, for the values
/// that hold HTAB or `obs-text` and for those with more than one blank around
/// them.
#[cold]
#[inline(never)]
fn read_wide_head<'a, L: PlainLine<'a>, const SPANS: bool>(
  tier: Tier,
  input: &'a [u8],
  positions: &mut Positions,
  spans: &mut [HeaderSpan],
  key: &mut KeyFields,
) -> Answer {
  let task = ReadHead::<L, true, SPANS> {
    input,
    positions,
    spans,
    key,
    line: PhantomData,
  };
  tier.dispatch(task)
}

/// How the first pass alone answers. The tests ask, because the second pass hides
/// what the first one leaves to it.
#[cfg(any(test, fuzzing))]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum FirstPass {
  Head,
  Wider,
  Exact,
}

/// Asks the first pass alone.
#[cfg(any(test, fuzzing))]
pub(crate) fn first_pass<'a, L: PlainLine<'a>>(
  tier: Tier,
  input: &'a [u8],
  positions: &mut Positions,
  spans: &mut [HeaderSpan],
) -> FirstPass {
  let task = ReadHead::<L, false, true> {
    input,
    positions,
    spans,
    key: &mut KeyFields::default(),
    line: PhantomData,
  };
  let answer = tier.dispatch(task);
  if answer.is_wider() {
    FirstPass::Wider
  } else if answer.into_head::<L>(input).is_some() {
    FirstPass::Head
  } else {
    FirstPass::Exact
  }
}

struct ReadHead<'a, 'o, L, const WIDE: bool, const SPANS: bool> {
  input: &'a [u8],
  positions: &'o mut Positions,
  spans: &'o mut [HeaderSpan],
  key: &'o mut KeyFields,
  line: PhantomData<L>,
}

/// How a pass answers: with a head, or not.
///
/// Two integers, because those come back in registers. An [`IndexedHead`] would come
/// back through memory, written in pieces and read whole: the pass stores its fields
/// one by one, and the caller copies 16 bytes at a time. A CPU cannot hand several
/// stores on to one load, so that load waits until all of them are in the cache. It
/// takes 5 to 8 ns, as long as reading two of the head's lines, and every head pays it.
/// `ci/blocked_reads.py` finds such loads.
#[derive(Copy, Clone)]
struct Answer {
  /// The [`HeadExtent`], and above it the flags.
  head: u64,
  /// What [`PlainLine::read`] has given, with the flag [`HAS_LINE`](Self::HAS_LINE).
  line: u64,
}

impl Answer {
  const IS_HEAD: u64 = 1 << 48;
  const IS_WIDER: u64 = 1 << 49;
  const HAS_LINE: u64 = 1 << 50;
  const HOST_IS_PLAIN: u64 = 1 << 51;
  const HAS_NO_ROOM: u64 = 1 << 52;

  /// The exact path has to be asked.
  const EXACT: Self = Self { head: 0, line: 0 };

  /// The second pass may accept what this one did not.
  const WIDER: Self = Self {
    head: Self::IS_WIDER,
    line: 0,
  };

  /// For a head with more lines than there are places. With `is_wide` the second pass has
  /// counted them.
  ///
  /// A pass ends a line at every byte that it does not know. So the first one can count
  /// too many in a head whose values hold HTAB or `obs-text`, and the second has to say
  /// whether there is room. None of those ends is a CRLF.
  #[cold]
  #[inline(never)]
  fn without_room(input: &[u8], positions: &[[u16; 2]], is_wide: bool) -> Self {
    let ends_line = |&[_, end]: &[u16; 2]| {
      let behind = input.get(usize::from(end)..).unwrap_or_default();
      behind.starts_with(b"\r\n")
    };
    if !positions.iter().all(ends_line) {
      return Self::WIDER;
    }
    let is_wide = if is_wide { Self::IS_WIDER } else { 0 };
    Self {
      head: Self::HAS_NO_ROOM | is_wide,
      line: 0,
    }
  }

  /// A head that ends at `end`, which the positions of 16 bits bound.
  #[inline(always)]
  fn of_head(end: usize, lines: &Lines, line: Option<u64>, host_is_plain: bool) -> Self {
    let extent = HeadExtent::new(end, lines.start_line_end, lines.field_count);
    let mut head = Self::IS_HEAD | extent.0;
    if line.is_some() {
      head |= Self::HAS_LINE;
    }
    if host_is_plain {
      head |= Self::HOST_IS_PLAIN;
    }
    Self {
      head,
      line: line.unwrap_or_default(),
    }
  }

  #[inline(always)]
  const fn is_wider(self) -> bool {
    self.head & Self::IS_WIDER != 0
  }

  #[inline(always)]
  const fn has_no_room(self) -> bool {
    self.head & Self::HAS_NO_ROOM != 0
  }

  /// The head at the start of `input`, if this is one.
  #[inline(always)]
  fn into_head<'a, L: PlainLine<'a>>(self, input: &'a [u8]) -> Option<IndexedHead<L>> {
    if self.head & Self::IS_HEAD == 0 {
      return None;
    }
    let extent = HeadExtent(self.head);
    let start_line_end = extent.start_line_end();
    let has_line = self.head & Self::HAS_LINE != 0;
    Some(IndexedHead {
      line: has_line.then(|| L::of_bits(self.line, input, start_line_end)),
      start_line_end,
      end: extent.end(),
      field_count: extent.field_count(),
      host_is_plain: self.head & Self::HOST_IS_PLAIN != 0,
    })
  }
}

impl<'a, L: PlainLine<'a>, const WIDE: bool, const SPANS: bool> WithTier
  for ReadHead<'a, '_, L, WIDE, SPANS>
{
  type Output = Answer;

  #[inline(always)]
  fn call<S: Scanner>(self, scan: S) -> Answer {
    // The kind is a constant here, so such a tier has none of the code below.
    if !has_index(scan.kind()) {
      return Answer::EXACT;
    }
    #[cfg(all(test, feature = "std", not(miri)))]
    super::index_oracle::count_pass();
    let input = self.input;
    let found = if WIDE {
      index::<S, FieldContent>(scan, input, self.positions)
    } else if may_end(scan, input) {
      index::<S, Printable>(scan, input, self.positions)
    } else {
      Index::Exact
    };
    let (end, count) = match found {
      Index::Head { end, positions } => (end, positions),
      Index::Wider => return Answer::WIDER,
      Index::Exact => return Answer::EXACT,
    };
    let Some(positions) = self.positions.first(count) else {
      return Answer::EXACT;
    };
    let (positions, _) = positions.as_chunks();
    let lines = match read_lines::<WIDE, SPANS>(input, positions, self.spans) {
      Ok(lines) => lines,
      Err(answer) => return answer,
    };

    if SPANS {
      record_keys(input, &*self.spans, lines.candidates, self.key);
    } else {
      let fields = FieldLines::<WIDE>(positions);
      record_keys(input, fields, lines.candidates, self.key);
    }
    let line_end = lines.start_line_end.wrapping_sub(2);
    let line = L::read(scan, input, lines.delimiter, line_end);
    let host_is_plain = L::HAS_HOST && is_host_plain(scan, input, self.key);
    Answer::of_head(end, &lines, line, host_is_plain)
  }
}

/// What the lines of a head gave beside the spans.
struct Lines {
  /// The start line's first byte that is no `tchar`.
  delimiter: usize,
  start_line_end: usize,
  field_count: usize,
  /// A bit for each field whose name has the length and the first letter of a key
  /// field.
  candidates: u64,
}

/// Checks the bytes around the two positions of every line, and with `SPANS` writes
/// the span of every field.
///
/// Each check goes into one flag, which is tested once behind the loop. After a
/// check that failed, a delimiter can stand in front of its line's start, so the
/// lengths wrap. Nothing is read through them.
///
/// `Err` is what the pass answers for a head that it does not read.
#[inline(always)]
fn read_lines<const WIDE: bool, const SPANS: bool>(
  input: &[u8],
  positions: &[[u16; 2]],
  spans: &mut [HeaderSpan],
) -> Result<Lines, Answer> {
  let (&[delimiter, end], lines) = positions.split_first().ok_or(Answer::WIDER)?;
  let start_line_end = usize::from(end).wrapping_add(2);
  let line_end = input.get(usize::from(end)..start_line_end);
  let line_end = line_end.and_then(|bytes| bytes.first_chunk());
  let &[cr, lf] = line_end.ok_or(Answer::WIDER)?;
  let mut wrong = u32::from(u16::from_le_bytes([cr, lf]) ^ CRLF);
  let mut candidates = 0u64;
  let mut start = start_line_end;

  let mut field = |i: usize, &[delimiter, end]: &[u16; 2], span: Option<&mut HeaderSpan>| {
    let delimiter = usize::from(delimiter);
    let end = usize::from(end);
    // From the colon to the LF, so that one check of its length does for all six
    // bytes. Even the line of an empty value has three of them.
    let edges = input.get(delimiter..end.wrapping_add(2))?;
    let (&[colon, second, third], &[last, cr, lf]) = (edges.first_chunk()?, edges.last_chunk()?);
    wrong |= u32::from(colon ^ b':');
    wrong |= u32::from(u16::from_le_bytes([cr, lf]) ^ CRLF);

    let has_space = second == b' ';
    let first = if has_space { third } else { second };
    let mut value = delimiter
      .wrapping_add(1)
      .wrapping_add(usize::from(has_space));
    let mut value_end = end;
    // Below 0x21 a line holds SP and HTAB only, and an empty value has no ends.
    let has_blank = (value != end) & ((first < 0x21) | (last < 0x21));
    if !WIDE {
      wrong |= u32::from(has_blank);
    } else if has_blank {
      (value, value_end) = trimmed(input, value, end);
    }

    let name_len = delimiter.wrapping_sub(start);
    if let Some(span) = span {
      let value_len = value_end.wrapping_sub(value);
      *span = HeaderSpan::from_bounded(start, name_len, value, value_len);
    }
    // Many names have the length of a key field, and hardly any its first letter
    // too. Each one that is let through costs a branch that nobody can foretell.
    let initial = input.get(start).copied().unwrap_or_default();
    let letter = KEY_LETTERS.get(name_len & 31).copied().unwrap_or_default();
    candidates |= u64::from(initial | 0x20 == letter).wrapping_shl(i as u32);
    start = end.wrapping_add(2);
    Some(())
  };
  if SPANS {
    let Some(spans) = spans.get_mut(..lines.len()) else {
      return Err(Answer::without_room(input, positions, WIDE));
    };
    for (i, (line, span)) in lines.iter().zip(spans).enumerate() {
      field(i, line, Some(span)).ok_or(Answer::WIDER)?;
    }
  } else {
    for (i, line) in lines.iter().enumerate() {
      field(i, line, None).ok_or(Answer::WIDER)?;
    }
  }

  if wrong != 0 {
    return Err(Answer::WIDER);
  }
  Ok(Lines {
    delimiter: usize::from(delimiter),
    start_line_end,
    field_count: lines.len(),
    candidates,
  })
}

/// The value at `from..to` without the OWS around it (RFC 9110 §5.6.3).
fn trimmed(input: &[u8], mut from: usize, mut to: usize) -> (usize, usize) {
  let is_blank = |at: usize| matches!(input.get(at), Some(b' ' | b'\t'));
  while from < to && is_blank(from) {
    from = from.wrapping_add(1);
  }
  while from < to && is_blank(to.wrapping_sub(1)) {
    to = to.wrapping_sub(1);
  }
  (from, to)
}

/// Folds the key fields among the `candidates` into `key`, in arrival order. Bit `i`
/// stands for field `i`.
///
/// Out of line, and behind the loop over the lines: that loop needs every
/// register for itself, and only few of its fields are key fields.
#[inline(never)]
fn record_keys<F: Fields>(input: &[u8], fields: F, mut candidates: u64, key: &mut KeyFields) {
  while candidates != 0 {
    let i = candidates.trailing_zeros() as usize;
    candidates &= candidates.wrapping_sub(1);
    if let Some((name, value, at)) = fields.field(input, i) {
      record_key_field(name, value, FieldSpan::from_bounded(at, value.len()), key);
    }
  }
}

/// What has kept the places of the fields.
trait Fields: Copy {
  /// The name of field `i`, its value, and where the value begins.
  fn field(self, input: &[u8], i: usize) -> Option<(&[u8], &[u8], usize)>;
}

impl Fields for &[HeaderSpan] {
  #[inline(always)]
  fn field(self, input: &[u8], i: usize) -> Option<(&[u8], &[u8], usize)> {
    let span = self.get(i)?;
    let (name, value) = (span.name_in(input)?, span.value_in(input)?);
    Some((name, value, usize::from(span.value_start)))
  }
}

/// The positions of the lines, the start line's first, as the pass with `WIDE` has
/// checked them.
#[derive(Copy, Clone)]
struct FieldLines<'o, const WIDE: bool>(&'o [[u16; 2]]);

impl<const WIDE: bool> Fields for FieldLines<'_, WIDE> {
  #[inline(always)]
  fn field(self, input: &[u8], i: usize) -> Option<(&[u8], &[u8], usize)> {
    let &[[_, before], [delimiter, end]] = self.0.get(i..)?.first_chunk()?;
    let delimiter = usize::from(delimiter);
    let name = input.get(usize::from(before).wrapping_add(2)..delimiter)?;
    let (mut from, mut to) = (delimiter.wrapping_add(1), usize::from(end));
    if WIDE {
      (from, to) = trimmed(input, from, to);
    } else {
      // The first pass takes no value with another blank around it than one SP.
      from = from.wrapping_add(usize::from(input.get(from) == Some(&b' ')));
    }
    Some((name, input.get(from..to)?, from))
  }
}

/// A request line with an origin-form target, as offsets into its head. A class has
/// proved every byte of the method and of the target, and the method is not
/// CONNECT: so neither rule about a method and its target (RFC 9112 §3.2.3, §3.2.4)
/// has anything to say about it.
///
/// It stays bytes because a `str` takes a walk over them.
///
/// It is one integer because a [`ParsedRequestHead`](super::stateless::ParsedRequestHead)
/// keeps it: so it is written there whole, and read whole. The lowest 16 bits are the
/// length of the method, behind which stands one SP, the next 16 the offset just past
/// the target, and bit 32 stands for HTTP/1.1.
#[derive(Copy, Clone)]
pub(crate) struct PlainRequestLine(u64);

impl PlainRequestLine {
  const IS_HTTP_11: u64 = 1 << 32;

  pub(crate) const fn version(&self) -> Version {
    if self.0 & Self::IS_HTTP_11 != 0 {
      Version::Http11
    } else {
      Version::Http10
    }
  }

  const fn method_len(&self) -> usize {
    self.0 as u16 as usize
  }

  const fn target_end(&self) -> usize {
    self.0.wrapping_shr(16) as u16 as usize
  }

  pub(crate) fn method<'a>(&self, head: &'a [u8]) -> &'a [u8] {
    head.get(..self.method_len()).unwrap_or_default()
  }

  pub(crate) fn target<'a>(&self, head: &'a [u8]) -> &'a [u8] {
    let start = self.method_len().wrapping_add(1);
    head.get(start..self.target_end()).unwrap_or_default()
  }

  /// The line as text.
  #[inline(always)]
  pub(crate) fn text<'a>(&self, head: &'a [u8]) -> RequestLine<'a> {
    let method_len = self.method_len();
    let end = self.target_end();
    let text = head.get(..end).and_then(memspan::ascii_str);
    let text = text.unwrap_or_default();
    let target = text.get(method_len.wrapping_add(1)..end);
    RequestLine {
      method: text.get(..method_len).unwrap_or_default(),
      target: Target::Origin {
        path_and_query: target.unwrap_or_default(),
      },
      version: self.version(),
    }
  }
}

/// A start line with a plain form that most messages have, and that needs no more
/// than a look at a class mask.
pub(crate) trait PlainLine<'a>: Sized {
  /// Whether the message is a request, where `Host` matters.
  const HAS_HOST: bool;

  /// The line `input[..end]` in one integer, when it has the plain form. `delimiter`
  /// is its first byte that is no `tchar`.
  fn read<S: Scanner>(scan: S, input: &[u8], delimiter: usize, end: usize) -> Option<u64>;

  /// The line that [`read`](Self::read) has found at the start of `input`. `end` is the
  /// offset just past its CRLF.
  fn of_bits(bits: u64, input: &'a [u8], end: usize) -> Self;
}

impl<'a> PlainLine<'a> for PlainRequestLine {
  const HAS_HOST: bool = true;

  /// Any method but CONNECT, a path without a `%`, and HTTP/1.1 or HTTP/1.0.
  #[inline(always)]
  fn read<S: Scanner>(scan: S, input: &[u8], delimiter: usize, end: usize) -> Option<u64> {
    let (rest, &[name @ .., minor]) = input.get(..end)?.split_last_chunk::<9>()?;
    let version = match minor {
      b'1' => Self::IS_HTTP_11,
      b'0' => 0,
      _ => return None,
    };
    let (method, [b' ', target @ ..]) = rest.split_at_checked(delimiter)? else {
      return None;
    };
    if name != *b" HTTP/1." || target.first() != Some(&b'/') || method == b"CONNECT" {
      return None;
    }
    let at = delimiter.wrapping_add(1);
    let is_plain = run::<S, OriginForm>(scan, input, at, target.len()) == target.len();
    is_plain.then_some(version | delimiter as u64 | (rest.len() as u64).wrapping_shl(16))
  }

  #[inline(always)]
  fn of_bits(bits: u64, _: &'a [u8], _: usize) -> Self {
    Self(bits)
  }
}

impl<'a> PlainLine<'a> for StatusLine<'a> {
  const HAS_HOST: bool = false;

  /// HTTP/1.1 or HTTP/1.0, a code, and any reason: a line holds no byte that a
  /// reason may not have. The code is in the lowest 16 bits, and the next one stands
  /// for HTTP/1.1.
  #[inline(always)]
  fn read<S: Scanner>(_: S, input: &[u8], _: usize, end: usize) -> Option<u64> {
    let &[version @ .., before, a, b, c, behind] = input.get(..end)?.first_chunk::<13>()?;
    let is_http_11 = match &version {
      b"HTTP/1.1" => true,
      b"HTTP/1.0" => false,
      _ => return None,
    };
    let [a, b, c] = [a, b, c].map(|digit| digit.wrapping_sub(b'0'));
    if (before != b' ') | (behind != b' ') | (a > 9) | (b > 9) | (c > 9) {
      return None;
    }
    let code = u16::from(a)
      .wrapping_mul(100)
      .wrapping_add(u16::from(b).wrapping_mul(10))
      .wrapping_add(u16::from(c));
    Some(u64::from(code) | u64::from(is_http_11).wrapping_shl(16))
  }

  #[inline(always)]
  fn of_bits(bits: u64, input: &'a [u8], end: usize) -> Self {
    let is_http_11 = bits.wrapping_shr(16) != 0;
    Self {
      version: if is_http_11 {
        Version::Http11
      } else {
        Version::Http10
      },
      code: bits as u16,
      reason: input.get(13..end.wrapping_sub(2)).unwrap_or_default(),
    }
  }
}

/// Whether `Host` came once, with a value that is valid at a look: empty, or a
/// `reg-name` without a `%`, with or without a port.
#[inline(always)]
fn is_host_plain<S: Scanner>(scan: S, input: &[u8], key: &KeyFields) -> bool {
  if key.host_count != 1 {
    return false;
  }
  let Some(span) = key.host else {
    return false;
  };
  let Some(value) = span.value_in(input) else {
    return false;
  };
  let name = run::<S, RegName>(scan, input, span.value_at(), value.len());
  match value.get(name..) {
    Some([]) => true,
    Some([b':', port @ ..]) => name != 0 && port.iter().all(u8::is_ascii_digit),
    _ => false,
  }
}

/// How many of the `len` bytes from `at` on stand in front of the first one that
/// is not in `C`.
#[inline(always)]
fn run<S: Scanner, C: ClassSpec>(scan: S, input: &[u8], at: usize, len: usize) -> usize {
  // Most paths and hosts fit in 32 bytes. On tiers whose vectors are 16 or 32
  // bytes wide, one 32-byte classification covers the whole run without a loop
  // and halves vector work relative to 64 bytes, while longer runs stay on
  // 64-byte blocks so 33..=64-byte targets pay one mask extraction rather than
  // two.
  if matches!(
    scan.kind(),
    TierKind::Avx2 | TierKind::Neon | TierKind::Simd128
  ) && len <= 32
  {
    let Some((block, shift)) = window::<32>(input, at) else {
      return 0;
    };
    let members = scan.class_mask_32::<C>(block).wrapping_shr(shift);
    return (members.trailing_ones() as usize).min(len);
  }
  let mut done = 0usize;
  while done < len {
    let from = at.wrapping_add(done);
    let Some((block, shift)) = window::<64>(input, from) else {
      return done;
    };
    let members = scan.class_mask::<C>(block).wrapping_shr(shift);
    let here = members.trailing_ones() as usize;
    if here < 64 {
      return done.wrapping_add(here).min(len);
    }
    done = done.wrapping_add(64);
  }
  len
}

/// The `N` bytes from `at` on, or the last `N` of `input` where fewer are left. A
/// mask of them has bit 0 for the byte at `at` once it is shifted right by the
/// second value.
#[inline(always)]
fn window<const N: usize>(input: &[u8], at: usize) -> Option<(&[u8; N], u32)> {
  let start = at.min(input.len().checked_sub(N)?);
  let shift = at.wrapping_sub(start);
  if shift >= N {
    return None;
  }
  Some((input.get(start..)?.first_chunk()?, shift as u32))
}
