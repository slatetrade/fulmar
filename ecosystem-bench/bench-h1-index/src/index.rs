//! Stage 1: where each line's first delimiter and its CR stand, 64 bytes at a time.
//!
//! No line waits for the one before it. The start line gives two positions, and so does every field
//! line: the first byte that is not a `tchar`, and the first byte outside `P` behind it.

use memspan::Scanner;

use crate::masks::{self, TCHAR};

/// Main's limits. Positions fit into 16 bits because nothing behind the first limit is looked at.
pub(crate) const MAX_HEAD_BYTES: usize = 16_384;
pub(crate) const MAX_FIELDS: usize = 64;

/// Two for each field line, and two for the start line.
const MAX_POSITIONS: usize = 2 * (MAX_FIELDS + 1);

/// How many positions a block writes without a branch. What it writes beyond its own count is
/// rubbish: the next block overwrites it, and nothing reads behind the count.
const UNCONDITIONAL: usize = 8;

pub(crate) const SLOTS: usize = MAX_POSITIONS + UNCONDITIONAL;
pub(crate) type Index = [u16; SLOTS];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Found {
  /// Where the head ends, its empty line included.
  pub(crate) end: usize,
  /// How many positions the index holds.
  pub(crate) count: usize,
}

/// What a block hands to the next one.
struct State {
  /// Whether the last byte was outside `P`: 0 or 1. The model has bit 63 of `prev` for it.
  outside: u64,
  /// The same for the last two bytes, the earlier one in bit 0. The model has bits 62 and 63.
  outside_two: u64,
  /// Whether a line's first bytes have all been `tchar`s so far.
  in_name: bool,
  count: u32,
}

enum Step {
  Next,
  Refuse,
  End(Found),
}

/// `data[..len]` is what the parser may look at. `data` has at least 64 bytes, and all behind `len`
/// are zero.
#[inline(always)]
pub(crate) fn index<S: Scanner>(
  scan: S,
  data: &[u8],
  len: usize,
  out: &mut Index,
) -> Option<Found> {
  // A control byte, or an empty line in front of the start line.
  if !masks::is_inside(*data.first()?) {
    return None;
  }
  // As if a byte outside P stood in front of the head, and one inside P in front of that.
  let mut state = State {
    outside: 1,
    outside_two: 2,
    in_name: false,
    count: 0,
  };
  let mut base = 0;
  let (blocks, rest) = data.get(..len)?.as_chunks::<64>();
  for block in blocks {
    match step(scan, block, 0, base, data, &mut state, out) {
      Step::Next => base += 64,
      Step::Refuse => return None,
      Step::End(found) => return Some(found),
    }
  }
  if rest.is_empty() {
    return None;
  }
  let (block, shift) = masks::window(data, base as usize)?;
  match step(scan, block, shift, base, data, &mut state, out) {
    Step::End(found) => Some(found),
    Step::Next | Step::Refuse => None,
  }
}

/// One block. Bit 0 of the masks, once shifted by `shift`, stands for `data[base]`.
#[inline(always)]
fn step<S: Scanner>(
  scan: S,
  block: &[u8; 64],
  shift: u32,
  base: u32,
  data: &[u8],
  state: &mut State,
  out: &mut Index,
) -> Step {
  let p = masks::inside(scan, block) >> shift;
  let np = !p;
  // Inside one long value: nothing starts here and nothing ends. Without the test of the last byte,
  // a line that starts at this block's first byte would be lost.
  if np | state.outside | u64::from(state.in_name) == 0 {
    state.outside_two = 0;
    return Step::Next;
  }

  let t = masks::members(scan, &TCHAR, block) >> shift;
  let behind_one = np << 1 | state.outside;
  let behind_two = np << 2 | state.outside_two;
  let starts = p & behind_one;
  let ends = np & !behind_one;
  // The sum carries through the run of `tchar`s at the start of each line and stops behind it.
  let (sum, in_name) = t.carrying_add(starts, state.in_name);
  let delimiters = sum & !t;
  let third = np & behind_one & behind_two;
  state.outside = np >> 63;
  state.outside_two = np >> 62;
  state.in_name = in_name;

  if third == 0 {
    if delimiters & ends != 0 {
      return Step::Refuse;
    }
    return match flatten(delimiters | ends, base, state.count, out) {
      Some(count) => {
        state.count = count;
        Step::Next
      }
      None => Step::Refuse,
    };
  }

  // Three bytes outside P in a row: the end of the head, or something unusual. The run begins at the
  // last line's CR. What stands behind that is not the parser's business.
  let i = third.trailing_zeros();
  let at = (base + i).wrapping_sub(2) as usize;
  let end = at.wrapping_add(4);
  if data.get(at..end) != Some(b"\r\n\r\n") {
    return Step::Refuse;
  }
  let keep = ((1u64 << i) - 1) >> 1;
  if delimiters & ends & keep != 0 {
    return Step::Refuse;
  }
  match flatten((delimiters | ends) & keep, base, state.count, out) {
    Some(count) => Step::End(Found {
      end,
      count: count as usize,
    }),
    None => Step::Refuse,
  }
}

/// Appends the position of every bit of `mask`. `None` when that would be more than a valid head has.
#[inline(always)]
fn flatten(mut mask: u64, base: u32, count: u32, out: &mut Index) -> Option<u32> {
  let first = count as usize;
  let total = first + mask.count_ones() as usize;
  if total > MAX_POSITIONS {
    return None;
  }
  let out = out.get_mut(first..)?;
  // The count of trailing zeros is 64 once no bit is left.
  for slot in out.first_chunk_mut::<UNCONDITIONAL>()? {
    *slot = (base + mask.trailing_zeros()) as u16;
    mask &= mask.wrapping_sub(1);
  }
  let mut slots = out.iter_mut().skip(UNCONDITIONAL);
  while mask != 0 {
    *slots.next()? = (base + mask.trailing_zeros()) as u16;
    mask &= mask - 1;
  }
  Some(total as u32)
}
