//! Decoding, up to two octets at a time.
//!
//! The next 12 bits of the input are an index into [`LOOKUP`], which says what they
//! begin with. 84 of the 256 octets have codes that short, and all that a head is made
//! of is among them. The others go through [`long_codes`].
//!
//! **The bits are inverted.** The padding is ones, so inverted it is zeros, and zeros
//! are what a shift brings in behind the last bit. So the end of the input needs no
//! care of its own: what is left of it ends in zeros, and at zeros the table stops.

use super::{HuffmanError, codes::CODES, put};

/// How many bits make an index.
const LOOKUP_BITS: u32 = 12;
const LOOKUPS: usize = 1 << LOOKUP_BITS;

/// What the next 12 bits begin with, at the place of these bits inverted:
///
/// - bits 0 to 7: how many bits that takes, and `0` for a longer code or the padding,
/// - bits 8 to 15: eight times the number of octets, one or two,
/// - bits 16 to 31: the octets, the first one lowest.
///
/// The low two fields of a few entries can be added up without one running into the
/// other. And a shift by an entry is a shift by its first field: only the lowest six
/// bits of a distance count.
static LOOKUP: [u32; LOOKUPS] = lookup();

/// The compiler runs this, so an overflow or a wrong index does not compile.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn lookup() -> [u32; LOOKUPS] {
  let mut table = [0; LOOKUPS];
  let mut first = 0;
  while first < CODES.len() {
    let (code, len) = CODES[first];
    if len as u32 <= LOOKUP_BITS {
      let left = LOOKUP_BITS - len as u32;
      let start = code << left;
      let entry = (first as u32) << 16 | 8 << 8 | len as u32;
      fill(&mut table, start, left, entry);
      let mut second = 0;
      while second < CODES.len() {
        let (code, len) = CODES[second];
        if len as u32 <= left {
          let left = left - len as u32;
          let entry = entry + ((second as u32) << 24 | 8 << 8 | len as u32);
          fill(&mut table, start | code << left, left, entry);
        }
        second += 1;
      }
    }
    first += 1;
  }
  table
}

/// Puts `entry` at every index that begins with the bits of `start` in front of the
/// last `left`.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn fill(table: &mut [u32; LOOKUPS], start: u32, left: u32, entry: u32) {
  let mut rest = 0;
  while rest < 1 << left {
    table[LOOKUPS - 1 - (start | rest) as usize] = entry;
    rest += 1;
  }
}

/// The codes of more than 12 bits. RFC 7541 has them in order: a longer code is a
/// larger number, if both are written from the highest bit on, and the codes of one
/// length follow one another without a gap.
struct Long {
  /// How many bits the codes of each length have.
  lens: [u32; LONG_LENS],
  /// The first code of each length, from the highest bit on, and the EOS symbol.
  starts: [u32; LONG_LENS + 1],
  /// How many octets have a shorter one of these codes.
  before: [u32; LONG_LENS],
  /// The octets in the order of their codes.
  octets: [u8; LONG_CODES],
}

const LONG_LENS: usize = 14;
const LONG_CODES: usize = 172;
static LONG: Long = long();

/// As for [`lookup`], the compiler runs this.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn long() -> Long {
  let mut long = Long {
    lens: [0; LONG_LENS],
    starts: [0; LONG_LENS + 1],
    before: [0; LONG_LENS],
    octets: [0; LONG_CODES],
  };
  let (mut lens, mut codes) = (0, 0);
  let mut len = LOOKUP_BITS + 1;
  while len <= 30 {
    let before = codes;
    let mut octet = 0;
    while octet < CODES.len() {
      if CODES[octet].1 as u32 == len {
        if codes == before {
          long.lens[lens] = len;
          long.starts[lens] = CODES[octet].0 << (32 - len);
          long.before[lens] = before as u32;
        }
        long.octets[codes] = octet as u8;
        codes += 1;
      }
      octet += 1;
    }
    if codes > before {
      lens += 1;
    }
    len += 1;
  }
  assert!(lens == LONG_LENS && codes == LONG_CODES);
  long.starts[LONG_LENS] = EOS << 2;
  long
}

/// The EOS symbol, 30 ones.
const EOS: u32 = 0x3fff_ffff;

/// Where the octets go.
trait Sink {
  /// Takes the first `len` octets of `word`. `false` means that there is no room.
  fn put(&mut self, word: u64, len: usize) -> bool;
}

struct Slice<'a> {
  out: &'a mut [u8],
  written: usize,
}

impl Sink for Slice<'_> {
  #[inline(always)]
  fn put(&mut self, word: u64, len: usize) -> bool {
    let has_room = put(self.out, self.written, word.to_le_bytes(), len);
    self.written = self.written.wrapping_add(len);
    has_room
  }
}

struct Count(usize);

impl Sink for Count {
  #[inline(always)]
  fn put(&mut self, _: u64, len: usize) -> bool {
    self.0 = self.0.saturating_add(len);
    true
  }
}

/// Decodes `input` into `out`, and returns how many octets that are. Those behind them
/// in `out` may have changed.
///
/// If `out` is too small, the rest of the input is still checked, so that a mistake in
/// it is never taken for a want of room.
pub fn decode(input: &[u8], out: &mut [u8]) -> Result<usize, HuffmanError> {
  let mut sink = Slice { out, written: 0 };
  match run(input, &mut sink) {
    Ok(()) => Ok(sink.written),
    Err(HuffmanError::BufferTooSmall(_)) => Err(without_room(input)),
    Err(err) => Err(err),
  }
}

#[cold]
#[inline(never)]
fn without_room(input: &[u8]) -> HuffmanError {
  match decoded_len(input) {
    Ok(len) => HuffmanError::BufferTooSmall(len),
    Err(err) => err,
  }
}

/// Returns how many octets [`decode`] makes of `input`, or what is wrong with it.
pub fn decoded_len(input: &[u8]) -> Result<usize, HuffmanError> {
  let mut sink = Count(0);
  run(input, &mut sink)?;
  Ok(sink.0)
}

#[inline(always)]
fn look_up(bits: u64) -> u32 {
  // 12 bits are always an index.
  let index = bits.wrapping_shr(u64::BITS.wrapping_sub(LOOKUP_BITS));
  LOOKUP.get(index as usize).copied().unwrap_or(0)
}

/// The octets of three entries, one behind the other.
#[inline(always)]
fn join(a: u32, b: u32, c: u32) -> u64 {
  let ab = a.wrapping_add(b);
  let [a_word, b_word, c_word] = [a, b, c].map(|entry| u64::from(entry.wrapping_shr(16)));
  a_word | b_word.wrapping_shl(a.wrapping_shr(8)) | c_word.wrapping_shl(ab.wrapping_shr(8))
}

/// How many bits a sum of entries takes, and how many octets it has.
#[inline(always)]
fn totals(sum: u32) -> (u64, usize) {
  let [bits, octets, ..] = sum.to_le_bytes();
  (u64::from(bits), usize::from(octets.wrapping_shr(3)))
}

const NO_ROOM: HuffmanError = HuffmanError::BufferTooSmall(0);

#[inline(always)]
fn run(input: &[u8], sink: &mut impl Sink) -> Result<(), HuffmanError> {
  let end = (input.len() as u64).wrapping_mul(8);
  // The first bit that is not decoded yet.
  let mut at = 0u64;
  loop {
    // As long as there are eight octets from there on. A load has 57 bits at least that
    // count. Three entries take up to 36 of them, and the fourth needs 12. It is the
    // first one of the next round, and looked up before that has its load: the two run
    // side by side.
    let mut next = look_up(window(input, at));
    while let Some(octets) = rest_at(input, at).first_chunk::<8>() {
      let bits = (!u64::from_be_bytes(*octets)).wrapping_shl(at as u32 & 7);
      let a = next;
      let bits = bits.wrapping_shl(a);
      let b = look_up(bits);
      let bits = bits.wrapping_shl(b);
      let c = look_up(bits);
      next = look_up(bits.wrapping_shl(c));
      let (taken, len) = totals(a.wrapping_add(b).wrapping_add(c));
      if !sink.put(join(a, b, c), len) {
        return Err(NO_ROOM);
      }
      at = at.wrapping_add(taken);
      if c == 0 {
        // 21 bits are left at least, so this is not the padding.
        at = long_codes(input, at, end, sink)?;
        next = look_up(window(input, at));
      }
    }
    // The rest is all in one load.
    let mut bits = window(input, at);
    loop {
      let a = look_up(bits);
      bits = bits.wrapping_shl(a);
      let b = look_up(bits);
      bits = bits.wrapping_shl(b);
      let c = look_up(bits);
      bits = bits.wrapping_shl(c);
      let (taken, len) = totals(a.wrapping_add(b).wrapping_add(c));
      if !sink.put(join(a, b, c), len) {
        return Err(NO_ROOM);
      }
      at = at.wrapping_add(taken);
      if c == 0 {
        break;
      }
    }
    match end.checked_sub(at) {
      // The table has stopped at nine ones or more, those behind the end among them.
      // So what is left are ones.
      Some(0..=7) => return Ok(()),
      Some(_) => at = long_codes(input, at, end, sink)?,
      // A code has begun with the last bits of the input, and ended behind them.
      None => return Err(HuffmanError::Padding),
    }
  }
}

#[inline(always)]
fn run_four(input: &[u8], sink: &mut impl Sink) -> Result<(), HuffmanError> {
  let end = (input.len() as u64).wrapping_mul(8);
  // The first bit that is not decoded yet.
  let mut at = 0u64;
  loop {
    // As long as there are eight octets from there on. A load has 57 bits at least that
    // count. Three entries take up to 36 of them, and the fourth needs 12. It is the
    // first one of the next round, and looked up before that has its load: the two run
    // side by side.
    let mut next = wide(window(input, at));
    while let Some(octets) = rest_at(input, at).first_chunk::<8>() {
      let bits = (!u64::from_be_bytes(*octets)).wrapping_shl(at as u32 & 7);
      let a = next;
      let a_bits = bits;
      let bits = bits.wrapping_shl(a);
      let b = wide(bits);
      let b_bits = bits;
      let bits = bits.wrapping_shl(b);
      let c = wide(bits);
      let c_bits = bits;
      next = wide(bits.wrapping_shl(c));
      let (taken, len) = wide_totals(a.wrapping_add(b).wrapping_add(c));
      if !sink.put(wide_join([(a, a_bits), (b, b_bits), (c, c_bits)]), len) {
        return Err(NO_ROOM);
      }
      at = at.wrapping_add(taken);
      if c == 0 {
        // 21 bits are left at least, so this is not the padding.
        at = long_codes(input, at, end, sink)?;
        next = wide(window(input, at));
      }
    }
    // The rest is all in one load.
    let mut bits = window(input, at);
    loop {
      let a = wide(bits);
      let a_bits = bits;
      bits = bits.wrapping_shl(a);
      let b = wide(bits);
      let b_bits = bits;
      bits = bits.wrapping_shl(b);
      let c = wide(bits);
      let c_bits = bits;
      bits = bits.wrapping_shl(c);
      let (taken, len) = wide_totals(a.wrapping_add(b).wrapping_add(c));
      if !sink.put(wide_join([(a, a_bits), (b, b_bits), (c, c_bits)]), len) {
        return Err(NO_ROOM);
      }
      at = at.wrapping_add(taken);
      if c == 0 {
        break;
      }
    }
    match end.checked_sub(at) {
      // The table has stopped at nine ones or more, those behind the end among them.
      // So what is left are ones.
      Some(0..=7) => return Ok(()),
      Some(_) => at = long_codes(input, at, end, sink)?,
      // A code has begun with the last bits of the input, and ended behind them.
      None => return Err(HuffmanError::Padding),
    }
  }
}

const WIDE_BITS: u32 = 14;
/// Bits 0 to 5: how many bits, bits 6 and 7: how many octets.
static WIDE: [u8; 1 << WIDE_BITS] = wide_table();
/// By the next eight bits, or behind 256 by bits 8 to 12 of a code of ten bits and more:
/// the octet, and its length from bit 8 on.
static OCTETS: [u16; 288] = octets_table();

#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn wide_table() -> [u8; 1 << WIDE_BITS] {
  let mut table = [0; 1 << WIDE_BITS];
  let mut first = 0;
  while first < CODES.len() {
    let (code, len) = CODES[first];
    if len as u32 <= 12 {
      let left = WIDE_BITS - len as u32;
      let start = code << left;
      let mut rest = 0;
      while rest < 1 << left {
        table[(1 << WIDE_BITS) - 1 - (start | rest) as usize] = 1 << 6 | len;
        rest += 1;
      }
      let mut second = 0;
      while second < CODES.len() {
        let (code, two) = CODES[second];
        if two as u32 <= left && two <= 8 {
          let left = left - two as u32;
          let mut rest = 0;
          while rest < 1 << left {
            table[(1 << WIDE_BITS) - 1 - (start | code << left | rest) as usize] =
              2 << 6 | (len + two);
            rest += 1;
          }
        }
        second += 1;
      }
    }
    first += 1;
  }
  table
}

#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn octets_table() -> [u16; 288] {
  let mut table = [0; 288];
  let mut octet = 0;
  while octet < CODES.len() {
    let (code, len) = CODES[octet];
    let entry = octet as u16 | (len as u16) << 8;
    if len <= 8 {
      let left = 8 - len as u32;
      let mut rest = 0;
      while rest < 1 << left {
        table[255 - (code << left | rest) as usize] = entry;
        rest += 1;
      }
    } else if len <= 12 {
      let left = 12 - len as u32;
      let mut rest = 0;
      while rest < 1 << left {
        table[256 + 31 - ((code << left | rest) & 31) as usize] = entry;
        rest += 1;
      }
    }
    octet += 1;
  }
  table
}

#[inline(always)]
fn wide(bits: u64) -> u32 {
  let index = bits.wrapping_shr(u64::BITS.wrapping_sub(WIDE_BITS));
  u32::from(WIDE.get(index as usize).copied().unwrap_or(0))
}

#[inline(always)]
fn wide_totals(sum: u32) -> (u64, usize) {
  (u64::from(sum & 63), sum.wrapping_shr(6) as usize)
}

/// The octets that `entry` has found at the front of `bits`.
#[inline(always)]
fn wide_octets(entry: u32, bits: u64) -> u64 {
  let top = bits.wrapping_shr(56) as usize;
  let long = (bits.wrapping_shr(52) as usize & 31) | 256;
  let first = OCTETS
    .get(if top < 2 { long } else { top })
    .copied()
    .unwrap_or(0);
  let next = bits
    .wrapping_shl(u32::from(first.wrapping_shr(8)))
    .wrapping_shr(56);
  let second = OCTETS.get(next as usize).copied().unwrap_or(0);
  let is_two = 0u64.wrapping_sub(u64::from(entry.wrapping_shr(7)));
  let has_one = 0u64.wrapping_sub(u64::from(entry != 0));
  u64::from(first & 0xff) & has_one | u64::from(second & 0xff).wrapping_shl(8) & is_two
}

#[inline(always)]
fn wide_join([(a, a_bits), (b, b_bits), (c, c_bits)]: [(u32, u64); 3]) -> u64 {
  let ab = a.wrapping_add(b);
  let at_b = a.wrapping_shr(6).wrapping_mul(8);
  let at_c = ab.wrapping_shr(6).wrapping_mul(8);
  wide_octets(a, a_bits)
    | wide_octets(b, b_bits).wrapping_shl(at_b)
    | wide_octets(c, c_bits).wrapping_shl(at_c)
}

/// As [`decode`], with look-ups of 14 bits in a table of lengths alone.
pub fn decode_four(input: &[u8], out: &mut [u8]) -> Result<usize, HuffmanError> {
  let mut sink = Slice { out, written: 0 };
  run_four(input, &mut sink)?;
  Ok(sink.written)
}

/// Decodes the codes of more than 12 bits that follow one another at `at`, and returns
/// where they end. More than seven bits are left there.
#[cold]
#[inline(never)]
fn long_codes(
  input: &[u8],
  mut at: u64,
  end: u64,
  sink: &mut impl Sink,
) -> Result<u64, HuffmanError> {
  loop {
    let bits = window(input, at);
    let left = end.wrapping_sub(at);
    if left < 8 || look_up(bits) != 0 {
      return Ok(at);
    }
    let code = !(bits.wrapping_shr(32) as u32);
    // Which length: the last one that does not start behind this code.
    let starts = LONG.starts.iter();
    let of_len = starts
      .filter(|&&start| start <= code)
      .count()
      .wrapping_sub(1);
    let (Some(&len), Some(&start), Some(&before)) = (
      LONG.lens.get(of_len),
      LONG.starts.get(of_len),
      LONG.before.get(of_len),
    ) else {
      return Err(if left >= 30 {
        HuffmanError::Eos
      } else {
        HuffmanError::Padding
      });
    };
    if u64::from(len) > left {
      return Err(HuffmanError::Padding);
    }
    let among = code
      .wrapping_sub(start)
      .wrapping_shr(32u32.wrapping_sub(len));
    let octet = LONG.octets.get(before.wrapping_add(among) as usize);
    let octet = octet.copied().unwrap_or(0);
    if !sink.put(u64::from(octet), 1) {
      return Err(NO_ROOM);
    }
    at = at.wrapping_add(u64::from(len));
  }
}

/// The octets from the one on that has the bit `at`.
#[inline(always)]
fn rest_at(input: &[u8], at: u64) -> &[u8] {
  input.get(at.wrapping_shr(3) as usize..).unwrap_or(&[])
}

/// The bits from `at` on, inverted, the first one highest: 57 at least, or all that are
/// left, and zeros behind them.
#[inline(always)]
fn window(input: &[u8], at: u64) -> u64 {
  let rest = rest_at(input, at);
  let bits = if let Some(octets) = rest.first_chunk::<8>() {
    !u64::from_be_bytes(*octets)
  } else if let Some(octets) = input.last_chunk::<8>() {
    // These, without the ones in front of the rest.
    let front = u64::BITS.wrapping_sub((rest.len() as u32).wrapping_mul(8));
    (!u64::from_be_bytes(*octets))
      .checked_shl(front)
      .unwrap_or(0)
  } else {
    short(rest)
  };
  bits.wrapping_shl(at as u32 & 7)
}

/// Up to seven octets, inverted, the first one highest, and zeros behind them.
#[inline(always)]
fn short(octets: &[u8]) -> u64 {
  if let (Some(first), Some(last)) = (octets.first_chunk::<4>(), octets.last_chunk::<4>()) {
    // Four from each end. Those in the middle are the same twice.
    let [first, last] = [first, last].map(|four| u64::from(!u32::from_be_bytes(*four)));
    let behind = u64::BITS.wrapping_sub((octets.len() as u32).wrapping_mul(8));
    first.wrapping_shl(32) | last.wrapping_shl(behind)
  } else {
    octets.iter().rev().fold(0, |bits: u64, &octet| {
      bits.wrapping_shr(8) | u64::from(!octet).wrapping_shl(56)
    })
  }
}
