//! Stage 1: where each line's first delimiter and its CR stand, 64 bytes at a time.
//!
//! No line waits for the one before it. The start line gives two positions, and so does every field
//! line: the first byte that is not a `tchar`, and the first byte outside `P` behind it.

use memspan::{Scanner, TierKind};

use crate::{
  mask_space,
  masks::{self, TCHAR},
  variant::Variant,
};

/// Main's limits. Positions fit into 16 bits because nothing behind the first limit is looked at.
pub(crate) const MAX_HEAD_BYTES: usize = 16_384;
pub(crate) const MAX_FIELDS: usize = 64;

/// Two for each field line, and two for the start line.
const MAX_POSITIONS: usize = 2 * (MAX_FIELDS + 1);

/// A block writes positions beyond its own count, without a branch: at most 64 of them. They are
/// rubbish: the next block overwrites them, and nothing reads behind the count.
const MOST_AT_ONCE: usize = 64;

pub(crate) const SLOTS: usize = if mask_space::SLOTS > MAX_POSITIONS + MOST_AT_ONCE {
  mask_space::SLOTS
} else {
  MAX_POSITIONS + MOST_AT_ONCE
};

/// The positions. They begin with a cache line, so that few of the vector stores cross into another.
#[derive(Clone, Debug)]
#[repr(align(64))]
pub(crate) struct Index(pub(crate) [u16; SLOTS]);

/// How many slots the candidate needs: it writes at most 32 at once.
pub(crate) const ENOUGH_SLOTS: usize = MAX_POSITIONS + 32;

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
/// are zero. Without `STORE` the positions are counted and not written, to time the masks alone. With
/// `SHORT` no compression stores them.
#[inline(always)]
pub(crate) fn index<S: Scanner, V: Variant, const STORE: bool, const SHORT: bool>(
  scan: S,
  data: &[u8],
  len: usize,
  out: &mut [u16; SLOTS],
) -> Option<Found> {
  // A control byte, or an empty line in front of the start line.
  if !masks::is_inside(*data.first()?, V::OBS_TEXT, V::TAB) {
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
    match step::<_, V, STORE, SHORT>(scan, block, 0, base, data, &mut state, out) {
      Step::Next => base += 64,
      Step::Refuse => return None,
      Step::End(found) => return Some(found),
    }
  }
  if rest.is_empty() {
    return None;
  }
  let (block, shift) = masks::window(data, base as usize)?;
  match step::<_, V, STORE, SHORT>(scan, block, shift, base, data, &mut state, out) {
    Step::End(found) => Some(found),
    Step::Next | Step::Refuse => None,
  }
}

/// One block. Bit 0 of the masks, once shifted by `shift`, stands for `data[base]`.
#[inline(always)]
fn step<S: Scanner, V: Variant, const STORE: bool, const SHORT: bool>(
  scan: S,
  block: &[u8; 64],
  shift: u32,
  base: u32,
  data: &[u8],
  state: &mut State,
  out: &mut [u16; SLOTS],
) -> Step {
  let p = masks::inside::<S, V>(scan, block) >> shift;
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
  let (sum, in_name) = if V::ONE_ADDITION {
    // A name that goes on from the last block leaves bit 0 of `starts` free: the byte in front of
    // this block was a `tchar`, and those are all in `P`.
    t.overflowing_add(starts | u64::from(state.in_name))
  } else {
    t.carrying_add(starts, state.in_name)
  };
  let delimiters = sum & !t;
  // A delimiter never falls on a line's end. On a line's first byte it leaves an empty name, which
  // stage 2 looks for if this does not.
  let clashes = delimiters & if V::LEAN { ends | starts } else { ends };
  let third = np & behind_one & behind_two;
  state.outside = np >> 63;
  state.outside_two = np >> 62;
  state.in_name = in_name;

  if third == 0 {
    if clashes != 0 {
      return Step::Refuse;
    }
    return match flatten::<_, V, STORE, SHORT>(scan, delimiters | ends, base, state.count, out) {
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
  if clashes & keep != 0 {
    return Step::Refuse;
  }
  match flatten::<_, V, STORE, SHORT>(scan, (delimiters | ends) & keep, base, state.count, out) {
    Some(count) => Step::End(Found {
      end,
      count: count as usize,
    }),
    None => Step::Refuse,
  }
}

/// Appends the position of every bit of `mask`. `None` when that would be more than a valid head has.
#[inline(always)]
fn flatten<S: Scanner, V: Variant, const STORE: bool, const SHORT: bool>(
  scan: S,
  mask: u64,
  base: u32,
  count: u32,
  out: &mut [u16; SLOTS],
) -> Option<u32> {
  let first = count as usize;
  let here = mask.count_ones() as usize;
  let total = first + here;
  if total > MAX_POSITIONS {
    return None;
  }
  if !STORE {
    return Some(total as u32);
  }
  let out = out.get_mut(first..)?;
  let kind = scan.kind();
  if V::COMPRESSED != 0 && !SHORT && kind == TierKind::Avx512 {
    if V::COMPRESSED == 64 {
      masks::store_64_positions(scan, mask, base as u16, out.first_chunk_mut()?);
    } else if V::COMPRESSED == 16 && here <= 16 {
      masks::store_16_positions(scan, mask, base as u16, out.first_chunk_mut()?);
    } else if here <= 32 {
      // No valid head has more: the shortest line takes four bytes and gives two positions.
      masks::store_32_positions(scan, mask, base as u16, out.first_chunk_mut()?);
    } else {
      return None;
    }
    return Some(total as u32);
  }
  // aarch64 counts bits in a vector register. The second count costs it more than it gains.
  let halves = if kind == TierKind::Neon { 0 } else { V::HALVES };
  match (halves, V::WRITES) {
    (4, _) => write_halves::<V, 4>(kind, mask, base, out)?,
    (3, _) => write_halves::<V, 3>(kind, mask, base, out)?,
    (_, 4) => write::<V, 4>(kind, mask, base, out)?,
    (_, 6) => write::<V, 6>(kind, mask, base, out)?,
    _ => write::<V, 8>(kind, mask, base, out)?,
  }
  Some(total as u32)
}

/// [`write`] for each half of the mask, the lower one first. Each position waits for the one before
/// it, on Zen 3 for two cycles, and two short chains run side by side.
#[inline(always)]
fn write_halves<V: Variant, const N: usize>(
  kind: TierKind,
  mask: u64,
  base: u32,
  out: &mut [u16],
) -> Option<()> {
  let lower = mask & u64::from(u32::MAX);
  write::<V, N>(kind, lower, base, out)?;
  let out = out.get_mut(lower.count_ones() as usize..)?;
  write::<V, N>(kind, mask >> 32, base + 32, out)
}

/// Writes `N` positions without a branch, and the others in a loop.
#[inline(always)]
fn write<V: Variant, const N: usize>(
  kind: TierKind,
  mask: u64,
  base: u32,
  out: &mut [u16],
) -> Option<()> {
  let mut mask = turned(kind, mask);
  for slot in out.first_chunk_mut::<N>()? {
    let position = base + take_lowest::<V>(kind, &mut mask);
    if V::VOLATILE {
      masks::store_alone(slot, position as u16);
    } else {
      *slot = masks::opaque(u64::from(position)) as u16;
    }
  }
  let mut slots = out.iter_mut().skip(N);
  while mask != 0 {
    *slots.next()? = (base + take_lowest::<V>(kind, &mut mask)) as u16;
  }
  Some(())
}

/// aarch64 counts leading zeros only, so there a mask is turned around once, for all its bits.
#[inline(always)]
fn turned(kind: TierKind, mask: u64) -> u64 {
  if kind == TierKind::Neon {
    mask.reverse_bits()
  } else {
    mask
  }
}

/// Takes the lowest bit out of a mask that `turned` has made. The answer is its number, and 64 once
/// no bit is left.
#[inline(always)]
fn take_lowest<V: Variant>(kind: TierKind, mask: &mut u64) -> u32 {
  if kind == TierKind::Neon {
    let number = mask.leading_zeros();
    *mask = hidden::<V>(*mask & !(1u64 << 63).wrapping_shr(number));
    number
  } else {
    let number = mask.trailing_zeros();
    *mask = hidden::<V>(*mask & mask.wrapping_sub(1));
    number
  }
}

/// What is left of a mask. The compiler may know which of its bits are gone only where volatile
/// stores already keep it from storing the positions together.
#[inline(always)]
fn hidden<V: Variant>(mask: u64) -> u64 {
  if V::VOLATILE {
    mask
  } else {
    masks::opaque(mask)
  }
}
