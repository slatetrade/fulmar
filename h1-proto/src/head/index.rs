//! Stage one of the index-first head reader: where every line of a head has its
//! first delimiter and its end, 64 bytes at a time.
//!
//! The exact path walks a head line by line, and no line can begin before the
//! one in front of it has ended. Here 64 bytes become two masks with one bit for
//! each byte: the bytes that may stand inside a line, and the `tchar`s. A few
//! word operations on the two give both positions of every line in the block at
//! once:
//!
//! - its first delimiter, the first byte that is no `tchar`: the colon of a field
//!   line, the SP behind a method;
//! - its end, the first byte behind it that may not stand inside a line: its CR.
//!
//! [`fields`](super::fields) then reads the few bytes around these positions.
//! Nothing here judges a head. A shape that this stage does not know, a run of
//! three bytes outside any line other than CRLFCRLF for one, is left to the
//! exact path.

use memspan::{Class, ClassSpec, Scanner};

use super::scan::MAX_HEADERS;

/// The bytes that the lines of most heads are made of: SP and `VCHAR`.
///
/// A value may hold HTAB and `obs-text` as well, and asking for them costs every
/// head up to a tenth of its time. So the first pass over a head asks for these,
/// and only a head that it cannot read is read again with [`FieldContent`].
pub(super) struct Printable;

impl ClassSpec for Printable {
  const CLASS: Class = class(b"", &[(b' ', b'~')]);
}

/// Every byte that may stand inside a line: HTAB, SP, `VCHAR` and `obs-text`
/// (RFC 9110 §5.5).
pub(super) struct FieldContent;

impl ClassSpec for FieldContent {
  const CLASS: Class = class(b"\t", &[(b' ', b'~'), (0x80, 0xFF)]);
}

/// RFC 9110 §5.6.2 `tchar`.
struct Tchar;

impl ClassSpec for Tchar {
  const CLASS: Class = class(
    b"!*+-.|~",
    &[(b'#', b'\''), (b'0', b'9'), (b'A', b'Z'), (b'^', b'z')],
  );
}

/// The byte behind every line.
struct LineFeed;

impl ClassSpec for LineFeed {
  const CLASS: Class = class(b"\n", &[]);
}

/// A class from its parts. With a range written the wrong way round it gets none of
/// its ranges, and the proof that follows each class stops the build.
pub(super) const fn class(bytes: &'static [u8], ranges: &'static [(u8, u8)]) -> Class {
  match Class::new(bytes, ranges) {
    Some(class) => class,
    None => class(bytes, &[]),
  }
}

// The classes against the grammar's own predicates. The word operations below
// also need every `tchar` to be a byte of a line.
const _: () = {
  let mut b = 0u8;
  loop {
    assert!(Tchar::CLASS.contains(b) == crate::grammar::is_token_byte(b));
    assert!(FieldContent::CLASS.contains(b) == super::status_line::is_reason_byte(b));
    assert!(Printable::CLASS.contains(b) == (b == b' ' || b.is_ascii_graphic()));
    assert!(Printable::CLASS.contains(b) || !Tchar::CLASS.contains(b));
    assert!(FieldContent::CLASS.contains(b) || !Printable::CLASS.contains(b));
    if b == u8::MAX {
      break;
    }
    b = b.wrapping_add(1);
  }
};

/// Two for each line, the start line included.
const MAX_POSITIONS: usize = 2 * (MAX_HEADERS + 1);

/// A block of 64 bytes may overwrite 64 slots behind the positions found so far.
const SLOTS: usize = MAX_POSITIONS + 64;

/// The positions of one head, two for each line: its first delimiter and its CR,
/// as offsets into the head.
///
/// A caller keeps one of these for all its heads. Nothing reads a slot that the
/// head at hand has not written, so it is never cleared. It begins with a cache
/// line, so that few of the vector stores cross into another.
#[derive(Clone)]
#[repr(align(64))]
pub(crate) struct Positions([u16; SLOTS]);

impl Positions {
  /// Slots for a head of [`MAX_HEADERS`] fields.
  pub(crate) const fn new() -> Self {
    Self([0; SLOTS])
  }

  /// Slots that hold no position of any head, to show that none is read before
  /// it is written.
  #[cfg(any(test, fuzzing))]
  pub(crate) const fn poisoned() -> Self {
    Self([u16::MAX; SLOTS])
  }

  /// Whether no slot has been written since [`poisoned`](Self::poisoned).
  #[cfg(all(test, feature = "std", not(miri)))]
  pub(crate) fn is_poisoned(&self) -> bool {
    self.0.iter().all(|&slot| slot == u16::MAX)
  }

  /// The first `count` positions.
  #[inline(always)]
  pub(super) fn first(&self, count: usize) -> Option<&[u16]> {
    self.0.get(..count)
  }
}

/// What the positions of an input are.
pub(super) enum Index {
  /// The first `positions` slots hold those of a head that ends at `end`, its
  /// empty line included.
  Head {
    /// Offset just past the head.
    end: usize,
    /// Slots used, two for each line.
    positions: usize,
  },
  /// Something stands in the way that a wider class may accept.
  Wider,
  /// No class changes the answer: the input ends before its head does, or it
  /// does not begin with a start line.
  Exact,
}

/// What a block hands on to the next one.
struct Carry {
  /// 1 when the last byte may not stand inside a line, else 0.
  outside: u64,
  /// The same for the last two bytes, the earlier one in bit 0.
  outside_two: u64,
  /// Whether the last line's bytes so far are all `tchar`s.
  in_token: bool,
}

/// What the two masks of a block say, with a bit for each byte.
struct Marks {
  /// The first delimiter of each line, and its end.
  found: u64,
  /// Where a line has no delimiter, or nothing in front of it.
  clashes: u64,
  /// The third of at least three bytes in a row that no line holds.
  third: u64,
}

/// Whether a head may end in `input`: whether an LF stands two bytes behind another
/// one, as in CRLFCRLF.
///
/// The parsers keep nothing from one call to the next, so an incomplete head comes
/// again from its first byte, and only the exact path can say that it is incomplete.
/// This look saves it the index each time. A complete head hardly pays for it: most
/// often nothing follows it.
#[inline(always)]
pub(super) fn may_end<S: Scanner>(scan: S, input: &[u8]) -> bool {
  let has_end = |block: &[u8; 64]| {
    let lines = scan.class_mask::<LineFeed>(block);
    lines & (lines << 2) != 0
  };
  if input.ends_with(b"\r\n\r\n") {
    return true;
  }
  // Each block begins with the last two bytes of the one in front, so that both LFs
  // are in one of them.
  let mut rest = input;
  while let Some(block) = rest.first_chunk() {
    if has_end(block) {
      return true;
    }
    rest = rest.get(62..).unwrap_or_default();
  }
  input.last_chunk().is_some_and(has_end)
}

/// Finds the positions of the head at the start of `input`, whose lines may hold
/// the bytes of `P`.
#[inline(always)]
pub(super) fn index<S: Scanner, P: ClassSpec>(scan: S, input: &[u8], out: &mut Positions) -> Index {
  // No start line begins with anything else, and an empty line in front of one
  // would pass for the end of a head.
  if !input.first().is_some_and(u8::is_ascii_graphic) {
    return Index::Exact;
  }
  // As if an LF stood in front of the head, and a line's byte in front of that.
  let mut carry = Carry {
    outside: 1,
    outside_two: 0b10,
    in_token: false,
  };
  let mut count = 0usize;
  let mut base = 0usize;
  let (blocks, rest) = input.as_chunks::<64>();
  let last = 'blocks: {
    for bytes in blocks {
      if let Some(marks) = classify::<S, P>(scan, bytes, 0, &mut carry) {
        if marks.third != 0 {
          break 'blocks marks;
        }
        if marks.clashes != 0 || !append(scan, marks.found, base, &mut count, out) {
          return Index::Wider;
        }
      }
      base = base.wrapping_add(64);
    }
    if rest.is_empty() {
      return Index::Exact;
    }
    // What is left is in the last 64 bytes. Their masks are shifted until bit 0
    // stands for the first byte that no block has had.
    let Some(bytes) = input.last_chunk::<64>() else {
      return Index::Exact;
    };
    let shift = base.wrapping_sub(input.len().wrapping_sub(64)) as u32;
    match classify::<S, P>(scan, bytes, shift, &mut carry) {
      Some(marks) if marks.third != 0 => marks,
      _ => return Index::Exact,
    }
  };

  // Three bytes outside any line are the end of a head, the end of the input, or
  // something unusual. The run begins at the last line's CR.
  let bit = last.third.trailing_zeros();
  let at = base.wrapping_add(bit as usize).wrapping_sub(2);
  let end = at.wrapping_add(4);
  // Positions have 16 bits. In a head that ends behind them, some would name bytes
  // at its start.
  if end > input.len().min(usize::from(u16::MAX)) {
    return Index::Exact;
  }
  let run = input.get(at..).and_then(|rest| rest.first_chunk());
  // Up to that CR and no further: what follows a head is not this stage's
  // business.
  let keep = 1u64.wrapping_shl(bit).wrapping_sub(1) >> 1;
  if run != Some(b"\r\n\r\n")
    || last.clashes & keep != 0
    || !append(scan, last.found & keep, base, &mut count, out)
  {
    return Index::Wider;
  }
  Index::Head {
    end,
    positions: count,
  }
}

/// The marks of 64 bytes, from the one at `shift` on. `None` stands for the middle
/// of one long value, which has none.
#[inline(always)]
fn classify<S: Scanner, P: ClassSpec>(
  scan: S,
  bytes: &[u8; 64],
  shift: u32,
  carry: &mut Carry,
) -> Option<Marks> {
  // A byte behind the input has no bit here, as if it stood in no line.
  let inside = scan.class_mask::<P>(bytes).wrapping_shr(shift);
  let outside = !inside;
  // No line starts here and none ends. The byte in front counts too, or a line
  // that begins with this block would be lost.
  if outside | carry.outside | u64::from(carry.in_token) == 0 {
    carry.outside_two = 0;
    return None;
  }

  let token = scan.class_mask::<Tchar>(bytes).wrapping_shr(shift);
  let behind_one = (outside << 1) | carry.outside;
  let behind_two = (outside << 2) | carry.outside_two;
  let starts = inside & behind_one;
  let ends = outside & !behind_one;
  // The sum carries through the `tchar`s at the start of each line and stops
  // behind them.
  let (sum, in_token) = token.carrying_add(starts, carry.in_token);
  let delimiters = sum & !token;
  *carry = Carry {
    outside: outside >> 63,
    outside_two: outside >> 62,
    in_token,
  };
  Some(Marks {
    found: delimiters | ends,
    clashes: delimiters & (ends | starts),
    third: outside & behind_one & behind_two,
  })
}

/// Appends the offset of every bit of `mask`. `false` when a head of
/// [`MAX_HEADERS`] fields has fewer.
#[inline(always)]
fn append<S: Scanner>(
  scan: S,
  mask: u64,
  base: usize,
  count: &mut usize,
  out: &mut Positions,
) -> bool {
  let free = out.0.get_mut(*count..);
  let Some(free) = free.and_then(|free| free.first_chunk_mut::<64>()) else {
    return false;
  };
  *count = count.wrapping_add(scan.positions(mask, base as u16, free));
  *count <= MAX_POSITIONS
}
