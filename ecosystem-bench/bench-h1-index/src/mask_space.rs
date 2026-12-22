//! Both stages with every check on masks. Only the AVX-512 tier runs this: a mask is cheap there.
//!
//! Stage 1 takes six masks from a block, checks 64 bytes at a time with them, and stores three
//! streams of positions: each line's first delimiter, where each value starts, and each line's CR.
//! Stage 2 subtracts them from each other, and reads no byte of the input but the names that main
//! looks at.

use memspan::Scanner;

use crate::{
  fields::{Keys, Span, may_be_key},
  index::MAX_FIELDS,
  masks,
  variant::Variant,
};

/// The shortest line takes four bytes, `a:` and its CRLF, so 64 bytes hold the ends of 16 lines.
const LINES_IN_A_BLOCK: usize = 16;

/// The start line, the field lines, and room for a whole store behind them.
const STREAM: usize = 1 + MAX_FIELDS + LINES_IN_A_BLOCK;

pub(crate) const SLOTS: usize = 3 * STREAM;

/// The three streams, one behind the other.
struct Streams<'a> {
  delimiters: &'a [u16],
  ends: &'a [u16],
  values: &'a [u16],
}

impl<'a> Streams<'a> {
  #[inline(always)]
  fn new(index: &'a [u16]) -> Option<Self> {
    let (delimiters, index) = index.split_at_checked(STREAM)?;
    let (ends, values) = index.split_at_checked(STREAM)?;
    Some(Self {
      delimiters,
      ends,
      values,
    })
  }
}

pub(crate) struct Found {
  /// Where the head ends, its empty line included.
  pub(crate) end: usize,
  /// How many lines it has, the start line included.
  pub(crate) lines: usize,
  /// The start line's first delimiter and its CR.
  pub(crate) first: [u16; 2],
}

/// What a block hands to the next one. The numbers in brackets say how many of its last bits.
struct State {
  /// Outside `P` (1) and (2), as in `index`.
  outside: u64,
  outside_two: u64,
  in_name: bool,
  /// The delimiter of a field line (1) and (2).
  colon: u64,
  colon_two: u64,
  /// A space (1).
  space: u64,
  /// The end of a line (1).
  line_end: u64,
  /// Whether the start line's own delimiter and end are still to come. The rules for a field do not
  /// apply to them.
  first_delimiter: bool,
  first_end: bool,
  delimiters: usize,
  ends: usize,
  values: usize,
}

enum Step {
  Next,
  Refuse,
  End(usize),
}

/// As `index::index`.
#[inline(always)]
pub(crate) fn index<S: Scanner, const STORE: bool>(
  scan: S,
  data: &[u8],
  len: usize,
  out: &mut [u16],
) -> Option<Found> {
  if !masks::is_inside(*data.first()?, false, false) {
    return None;
  }
  let mut state = State {
    outside: 1,
    outside_two: 2,
    in_name: false,
    colon: 0,
    colon_two: 0,
    space: 0,
    line_end: 0,
    first_delimiter: true,
    first_end: true,
    delimiters: 0,
    ends: 0,
    values: 0,
  };
  let end = blocks::<_, STORE>(scan, data, len, &mut state, out)?;
  // Two positions for each line, and one value for each line but the first.
  if state.delimiters != state.ends || state.ends != state.values + 1 {
    return None;
  }
  let streams = Streams::new(out)?;
  Some(Found {
    end,
    lines: state.ends,
    first: [*streams.delimiters.first()?, *streams.ends.first()?],
  })
}

#[inline(always)]
fn blocks<S: Scanner, const STORE: bool>(
  scan: S,
  data: &[u8],
  len: usize,
  state: &mut State,
  out: &mut [u16],
) -> Option<usize> {
  let mut base = 0;
  let (blocks, rest) = data.get(..len)?.as_chunks::<64>();
  for block in blocks {
    match step::<_, STORE>(scan, block, 0, base, data, state, out) {
      Step::Next => base += 64,
      Step::Refuse => return None,
      Step::End(end) => return Some(end),
    }
  }
  if rest.is_empty() {
    return None;
  }
  let (block, shift) = masks::window(data, base as usize)?;
  match step::<_, STORE>(scan, block, shift, base, data, state, out) {
    Step::End(end) => Some(end),
    Step::Next | Step::Refuse => None,
  }
}

#[inline(always)]
fn step<S: Scanner, const STORE: bool>(
  scan: S,
  block: &[u8; 64],
  shift: u32,
  base: u32,
  data: &[u8],
  state: &mut State,
  out: &mut [u16],
) -> Step {
  let p = masks::inside_a_line(scan, block) >> shift;
  let np = !p;
  // The base's three conditions and one more: no colon in the last two bytes. A value starts behind
  // it, and the rule for a second space reaches two bytes far.
  if np | state.outside | u64::from(state.in_name) | state.colon_two == 0 {
    state.outside_two = 0;
    // A space in front of the next block's first byte may stand at the end of a value.
    state.space = u64::from(block[63] == b' ');
    return Step::Next;
  }

  let of = masks::line_masks(scan, block);
  let (t, colon, space) = (of.tchar >> shift, of.colon >> shift, of.space >> shift);
  let (cr, lf) = (of.cr >> shift, of.lf >> shift);
  let behind_one = np << 1 | state.outside;
  let behind_two = np << 2 | state.outside_two;
  let starts = p & behind_one;
  let ends = np & !behind_one;
  let (sum, in_name) = t.carrying_add(starts, state.in_name);
  let delimiters = sum & !t;
  let third = np & behind_one & behind_two;

  let mut field_delimiters = delimiters;
  let mut field_ends = ends;
  if state.first_delimiter && delimiters != 0 {
    field_delimiters &= delimiters - 1;
    state.first_delimiter = false;
  }
  if state.first_end && ends != 0 {
    field_ends &= ends - 1;
    state.first_end = false;
  }

  let behind_colon = field_delimiters << 1 | state.colon;
  let behind_colon_two = field_delimiters << 2 | state.colon_two;
  let behind_space = space << 1 | state.space;
  let behind_end = ends << 1 | state.line_end;
  // Every line ends in CRLF. Its delimiter is neither its end nor its first byte, and in a field
  // line it is a colon. One space may follow, no second one, and none may stand in front of the CR
  // unless it is that one space of an empty value.
  let wrong = ends & !cr
    | behind_end & !lf
    | delimiters & (ends | starts)
    | field_delimiters & !colon
    | behind_colon_two & behind_space & space
    | field_ends & behind_space & !behind_colon_two;
  let values = behind_colon & !space | behind_colon_two & behind_space;

  let (keep, end) = if third == 0 {
    (!0, None)
  } else {
    let i = third.trailing_zeros();
    let at = (base + i).wrapping_sub(2) as usize;
    let end = at.wrapping_add(4);
    if data.get(at..end) != Some(b"\r\n\r\n") {
      return Step::Refuse;
    }
    (((1u64 << i) - 1) >> 1, Some(end))
  };
  if wrong & keep != 0 {
    return Step::Refuse;
  }

  state.outside = np >> 63;
  state.outside_two = np >> 62;
  state.in_name = in_name;
  state.colon = field_delimiters >> 63;
  state.colon_two = field_delimiters >> 62;
  state.space = space >> 63;
  state.line_end = ends >> 63;

  if store::<_, STORE>(
    scan,
    delimiters & keep,
    ends & keep,
    values & keep,
    base,
    state,
    out,
  )
  .is_none()
  {
    return Step::Refuse;
  }
  match end {
    Some(end) => Step::End(end),
    None => Step::Next,
  }
}

/// Appends the positions to the three streams. `None` when there are more than a valid head has.
#[inline(always)]
fn store<S: Scanner, const STORE: bool>(
  scan: S,
  delimiters: u64,
  ends: u64,
  values: u64,
  base: u32,
  state: &mut State,
  out: &mut [u16],
) -> Option<()> {
  let count = ends.count_ones() as usize;
  if count > LINES_IN_A_BLOCK || state.ends + count > 1 + MAX_FIELDS {
    return None;
  }
  if STORE {
    let base = base as u16;
    let (first, out) = out.split_at_mut_checked(STREAM)?;
    let (second, third) = out.split_at_mut_checked(STREAM)?;
    let to = first.get_mut(state.delimiters..)?.first_chunk_mut()?;
    masks::store_16_positions(scan, delimiters, base, to);
    let to = second.get_mut(state.ends..)?.first_chunk_mut()?;
    masks::store_16_positions(scan, ends, base, to);
    let to = third.get_mut(state.values..)?.first_chunk_mut()?;
    masks::store_16_positions(scan, values, base, to);
  }
  state.delimiters += delimiters.count_ones() as usize;
  state.ends += count;
  state.values += values.count_ones() as usize;
  Some(())
}

/// Stage 2 for a head of `lines` lines.
#[inline(always)]
pub(crate) fn fields<V: Variant, const REQUEST: bool>(
  data: &[u8],
  index: &[u16],
  lines: usize,
  spans: &mut [Span; MAX_FIELDS],
) -> Option<Keys> {
  let streams = Streams::new(index)?;
  let delimiters = streams.delimiters.get(1..lines)?;
  let (&first_end, ends) = streams.ends.get(..lines)?.split_first()?;
  let values = streams.values.get(..lines - 1)?;
  let mut start = first_end.wrapping_add(2);
  let mut keys = Keys::default();
  let lines = delimiters.iter().zip(ends).zip(values);
  for (((&delimiter, &end), &value), span) in lines.zip(spans.iter_mut()) {
    *span = Span {
      name: start,
      name_len: delimiter.wrapping_sub(start),
      value,
      value_len: end.wrapping_sub(value),
    };
    let name_len = usize::from(span.name_len);
    if may_be_key::<V, REQUEST>(data, usize::from(start), name_len) {
      keys.note::<REQUEST>(
        data,
        usize::from(start),
        name_len,
        usize::from(value),
        usize::from(span.value_len),
      );
    }
    start = end.wrapping_add(2);
  }
  Some(keys)
}
