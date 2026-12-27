//! Decoding, up to two octets at a time.
//!
//! The next 14 bits of the input are an index into [`LENS`], which says how many bits
//! the first octet takes, or the first two. That is all that the next look-up waits for.
//! Which octets these are says the small table [`OCTETS`], and nothing waits for that.
//! 84 of the 256 octets have codes of up to 12 bits, and all that a head is made of is
//! among them. The others go through [`long_codes`].
//!
//! **The bits are inverted.** The padding is ones, so inverted it is zeros, and zeros
//! are what a shift brings in behind the last bit. So the end of the input needs no
//! care of its own: what is left of it ends in zeros, and at zeros the table stops.

use super::{HuffmanError, codes::CODES, put};

/// How many bits make an index of [`LENS`]: two of the most frequent codes have 5 to 7
/// each.
const INDEX_BITS: u32 = 14;
const INDICES: usize = 1 << INDEX_BITS;
/// The longest code that the tables know.
const SHORT: u32 = 12;

/// What the next 14 bits begin with, at the place of these bits inverted:
///
/// - bits 0 to 5: how many bits that takes, and `0` for a longer code or the padding,
/// - bits 6 and 7: the number of octets, one or two.
///
/// Entries can be added up, up to four of them, without the first field running into the
/// second. And a shift by an entry is a shift by its first field: only the lowest six
/// bits of a distance count.
static LENS: [u8; INDICES] = lens();

/// The compiler runs this, so an overflow or a wrong index does not compile.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn lens() -> [u8; INDICES] {
  let mut table = [0; INDICES];
  let mut first = 0;
  while first < CODES.len() {
    let (code, len) = CODES[first];
    if len as u32 <= SHORT {
      let left = INDEX_BITS - len as u32;
      let start = code << left;
      fill(&mut table, start, left, 1 << 6 | len);
      let mut second = 0;
      while second < CODES.len() {
        let (code, second_len) = CODES[second];
        if second_len as u32 <= left {
          let left = left - second_len as u32;
          fill(
            &mut table,
            start | code << left,
            left,
            2 << 6 | (len + second_len),
          );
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
const fn fill(table: &mut [u8; INDICES], start: u32, left: u32, entry: u8) {
  let mut rest = 0;
  while rest < 1 << left {
    table[INDICES - 1 - (start | rest) as usize] = entry;
    rest += 1;
  }
}

/// The octet of each code of up to 12 bits, and from bit 8 on how long the code is.
///
/// A code of up to eight bits stands at the next eight bits, inverted. The longer ones
/// begin with seven ones, and stand behind these by the five bits that follow.
static OCTETS: [u16; 256 + 32] = octets();

/// As for [`lens`], the compiler runs this.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn octets() -> [u16; 256 + 32] {
  let mut table = [0; 256 + 32];
  let mut octet = 0;
  while octet < CODES.len() {
    let (code, len) = CODES[octet];
    if len as u32 <= SHORT {
      // The last index of the part that the code stands in, and how many bits it has.
      let (last, bits) = if len <= 8 { (255, 8) } else { (256 + 31, 12) };
      let left = bits - len as u32;
      let mut rest = 0;
      while rest < 1 << left {
        let place = (code << left | rest) & (if len <= 8 { 0xff } else { 0x1f });
        table[last - place as usize] = (len as u16) << 8 | octet as u16;
        rest += 1;
      }
    }
    octet += 1;
  }
  table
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

/// As for [`lens`], the compiler runs this.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn long() -> Long {
  let mut long = Long {
    lens: [0; LONG_LENS],
    starts: [0; LONG_LENS + 1],
    before: [0; LONG_LENS],
    octets: [0; LONG_CODES],
  };
  let (mut lens, mut codes) = (0, 0);
  let mut len = SHORT + 1;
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
  // 14 bits are always an index.
  let index = bits.wrapping_shr(u64::BITS.wrapping_sub(INDEX_BITS));
  u32::from(LENS.get(index as usize).copied().unwrap_or(0))
}

/// How many bits a sum of entries takes, and how many octets it has.
#[inline(always)]
fn totals(sum: u32) -> (u64, usize) {
  (u64::from(sum & 0x3f), sum.wrapping_shr(6) as usize)
}

/// The one or two octets that `entry` has found at the front of `bits`. Behind a single
/// one are zeros. An entry that has found none has something here all the same.
#[inline(always)]
fn octets_of(entry: u32, bits: u64) -> u64 {
  let next = bits.wrapping_shr(56) as usize;
  let behind_ones = 256 | (bits.wrapping_shr(52) as usize & 31);
  let first = OCTETS.get(if next < 2 { behind_ones } else { next });
  let first = u32::from(first.copied().unwrap_or(0));
  let next = bits.wrapping_shl(first.wrapping_shr(8)).wrapping_shr(56);
  let second = u32::from(OCTETS.get(next as usize).copied().unwrap_or(0));
  // All ones for two octets, and zero for one.
  let is_two = 0u32.wrapping_sub(entry.wrapping_shr(7));
  u64::from(first & 0xff | second.wrapping_shl(8) & is_two & 0xff00)
}

/// The octets of three entries, one behind the other. Each comes with its bits. An entry
/// that has found none is the last one that counts.
#[inline(always)]
fn join([a, b, c]: [(u32, u64); 3]) -> u64 {
  let behind_a = a.0.wrapping_shr(6).wrapping_mul(8);
  let behind_b = a.0.wrapping_add(b.0).wrapping_shr(6).wrapping_mul(8);
  octets_of(a.0, a.1)
    | octets_of(b.0, b.1).wrapping_shl(behind_a)
    | octets_of(c.0, c.1).wrapping_shl(behind_b)
}

const NO_ROOM: HuffmanError = HuffmanError::BufferTooSmall(0);

#[inline(always)]
fn run(input: &[u8], sink: &mut impl Sink) -> Result<(), HuffmanError> {
  let end = (input.len() as u64).wrapping_mul(8);
  // The first bit that is not decoded yet.
  let mut at = 0u64;
  loop {
    // As long as there are eight octets from there on. A load has 57 bits at least that
    // count. Three entries take up to 42 of them, and the fourth needs 14. It is the
    // first one of the next round, and looked up before that has its load: the two run
    // side by side.
    let mut next = look_up(window(input, at));
    while let Some(octets) = rest_at(input, at).first_chunk::<8>() {
      let a_bits = (!u64::from_be_bytes(*octets)).wrapping_shl(at as u32 & 7);
      let a = next;
      let b_bits = a_bits.wrapping_shl(a);
      let b = look_up(b_bits);
      let c_bits = b_bits.wrapping_shl(b);
      let c = look_up(c_bits);
      next = look_up(c_bits.wrapping_shl(c));
      let (taken, len) = totals(a.wrapping_add(b).wrapping_add(c));
      if !sink.put(join([(a, a_bits), (b, b_bits), (c, c_bits)]), len) {
        return Err(NO_ROOM);
      }
      at = at.wrapping_add(taken);
      if c == 0 {
        // 29 bits are left at least, so this is not the padding.
        at = long_codes(input, at, end, sink)?;
        next = look_up(window(input, at));
      }
    }
    // The rest is all in one load.
    let mut a_bits = window(input, at);
    loop {
      let a = look_up(a_bits);
      let b_bits = a_bits.wrapping_shl(a);
      let b = look_up(b_bits);
      let c_bits = b_bits.wrapping_shl(b);
      let c = look_up(c_bits);
      let (taken, len) = totals(a.wrapping_add(b).wrapping_add(c));
      if !sink.put(join([(a, a_bits), (b, b_bits), (c, c_bits)]), len) {
        return Err(NO_ROOM);
      }
      at = at.wrapping_add(taken);
      a_bits = c_bits.wrapping_shl(c);
      if c == 0 {
        break;
      }
    }
    match end.checked_sub(at) {
      // The table has stopped at ten ones or more, those behind the end among them. So
      // what is left are ones.
      Some(0..=7) => return Ok(()),
      Some(_) => at = long_codes(input, at, end, sink)?,
      // A code has begun with the last bits of the input, and ended behind them.
      None => return Err(HuffmanError::Padding),
    }
  }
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
