//! Decoding, up to two octets at a time.
//!
//! The next 12 bits of the input are an index into [`LOOKUP`], which says what they
//! begin with. 84 of the 256 octets have codes that short, and nearly all that a head is
//! made of is among them. The others, of which `~`, `$`, `@` and `{` are the most
//! frequent, go through [`long_codes`].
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
/// Tables of 13 and 14 bits need no more room if the octets are looked up apart. They take
/// a sixth to a third less time for a value of a kilobyte, and up to a quarter more for
/// the strings of a head, where they save few look-ups and each one costs more.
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

/// Puts `entry` at the place of every index that begins with the bits of `start` in front
/// of the last `left`. That place is the index with all its bits inverted.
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
  if input.len() < 8 {
    // All input bits fit in a single load; avoid the eight-byte loop setup.
    let all = short(input);
    let mut bits = all;
    loop {
      let mut a = look_up(bits);
      while a != 0 {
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
        if c == 0 || bits == 0 {
          break;
        }
        a = look_up(bits);
      }
      match end.checked_sub(at) {
        // The table has stopped at nine ones or more, those behind the end among them.
        // So what is left are ones.
        Some(0..=7) => return Ok(()),
        Some(_) => {
          at = long_codes(input, at, end, sink)?;
          bits = all.wrapping_shl(at as u32);
        }
        // A code has begun with the last bits of the input, and ended behind them.
        None => return Err(HuffmanError::Padding),
      }
    }
  }
  loop {
    let mut prefetched = 0u32;
    let mut has_prefetched = false;
    if let Some(first_eight) = rest_at(input, at).first_chunk::<8>() {
      // As long as there are eight octets from there on. A load has 57 bits at least that
      // count. Three entries take up to 36 of them, and the fourth needs 12. It is the
      // first one of the next round, and looked up before that has its load: the two run
      // side by side.
      let mut bits = (!u64::from_be_bytes(*first_eight)).wrapping_shl(at as u32 & 7);
      let mut next = look_up(bits);
      loop {
        let a = next;
        bits = bits.wrapping_shl(a);
        let b = look_up(bits);
        bits = bits.wrapping_shl(b);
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
          if let Some(octets) = rest_at(input, at).first_chunk::<8>() {
            bits = (!u64::from_be_bytes(*octets)).wrapping_shl(at as u32 & 7);
            next = look_up(bits);
            continue;
          }
          break;
        }
        if let Some(octets) = rest_at(input, at).first_chunk::<8>() {
          bits = (!u64::from_be_bytes(*octets)).wrapping_shl(at as u32 & 7);
        } else {
          prefetched = next;
          has_prefetched = true;
          break;
        }
      }
    }
    // The rest is all in one load.
    let mut bits = window_tail(input, at);
    let mut a = if has_prefetched {
      prefetched
    } else {
      look_up(bits)
    };
    while a != 0 {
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
      if c == 0 || bits == 0 {
        break;
      }
      a = look_up(bits);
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

/// Decodes the codes of more than 12 bits that follow one another at `at`, and returns
/// where they end. More than seven bits have to be left at `at`, and any number may be
/// left at the end.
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

/// The remaining tail bits from `at` on when `input.len() >= 8` and fewer than
/// eight octets remain from `at`, inverted, with zeros behind them.
#[inline(always)]
fn window_tail(input: &[u8], at: u64) -> u64 {
  let rest = rest_at(input, at);
  let bits = if let Some(octets) = input.last_chunk::<8>() {
    let front = u64::BITS.wrapping_sub((rest.len() as u32).wrapping_mul(8));
    (!u64::from_be_bytes(*octets))
      .checked_shl(front)
      .unwrap_or(0)
  } else {
    0
  };
  bits.wrapping_shl(at as u32 & 7)
}

/// Up to seven octets, inverted, the first one highest, and zeros behind them.
#[inline(always)]
fn short(octets: &[u8]) -> u64 {
  match octets {
    [] => 0,
    &[a] => u64::from(!a).wrapping_shl(56),
    &[a, b] => u64::from(!u16::from_be_bytes([a, b])).wrapping_shl(48),
    &[a, b, c] => u64::from(!u32::from_be_bytes([a, b, c, 0xff])).wrapping_shl(32),
    _ => {
      if let (Some(first), Some(last)) = (octets.first_chunk::<4>(), octets.last_chunk::<4>()) {
        // Four from each end. Those in the middle are the same twice.
        let [first, last] = [first, last].map(|four| u64::from(!u32::from_be_bytes(*four)));
        let behind = u64::BITS.wrapping_sub((octets.len() as u32).wrapping_mul(8));
        first.wrapping_shl(32) | last.wrapping_shl(behind)
      } else {
        0
      }
    }
  }
}
