//! Encoding, eight octets at a time.

use super::{HuffmanError, codes::CODES, put};

/// The code of each octet from the highest bit on, and in the lowest eight bits how long
/// it is.
///
/// No code has more than 30 bits. So the lengths of a few entries can be added up
/// without running into the codes, and a shift by an entry is a shift by its length:
/// only the lowest six bits of a distance count.
static ENTRIES: [u64; 256] = entries();

/// The bits of an entry that are not its length.
const CODE: u64 = !0xff;

/// The compiler runs this, so an overflow or a wrong index does not compile.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
const fn entries() -> [u64; 256] {
  let mut entries = [0; 256];
  let mut octet = 0;
  while octet < CODES.len() {
    let (code, len) = CODES[octet];
    entries[octet] = (code as u64) << (64 - len as u32) | len as u64;
    octet += 1;
  }
  entries
}

#[inline(always)]
fn entry(octet: u8) -> u64 {
  ENTRIES.get(usize::from(octet)).copied().unwrap_or(0)
}

/// Returns how many octets [`encode`] makes of `input`, or `usize::MAX` if the number
/// does not fit.
pub fn encoded_len(input: &[u8]) -> usize {
  let bits = input
    .iter()
    .fold(0u64, |bits, &octet| bits.wrapping_add(entry(octet) & !CODE));
  usize::try_from(bits.div_ceil(8)).unwrap_or(usize::MAX)
}

/// Encodes `input` into `out`, and returns how many octets that are. Those behind them
/// in `out` may have changed, and all of them if there is too little room.
///
/// Eight octets of room behind the last one make it faster.
pub fn encode(input: &[u8], out: &mut [u8]) -> Result<usize, HuffmanError> {
  run(input, out).ok_or_else(|| without_room(input))
}

#[cold]
#[inline(never)]
fn without_room(input: &[u8]) -> HuffmanError {
  HuffmanError::BufferTooSmall(encoded_len(input))
}

#[inline(always)]
fn run(input: &[u8], out: &mut [u8]) -> Option<usize> {
  let mut writer = Writer {
    bits: 0,
    pending: 0,
    written: 0,
  };
  let (eights, rest) = input.as_chunks::<8>();
  for eight in eights {
    if !writer.eight(eight.map(entry), out) {
      writer = by_fours(writer, eight, out)?;
    }
  }
  if !rest.is_empty() && !writer.eight(last_entries(input, rest), out) {
    writer = by_fours(writer, rest, out)?;
  }
  writer.end(out)
}

/// The entries of `rest`, the up to seven octets that `input` ends with, and zeros for
/// those that are missing to eight. A zero is an entry without bits.
#[inline(always)]
fn last_entries(input: &[u8], rest: &[u8]) -> [u64; 8] {
  if let Some(last) = input.last_chunk::<8>() {
    // The first ones of these are encoded already.
    let mut to_skip = 8usize.saturating_sub(rest.len());
    return last.map(|octet| {
      let is_encoded = to_skip > 0;
      to_skip = to_skip.saturating_sub(1);
      if is_encoded { 0 } else { entry(octet) }
    });
  }
  let mut entries = [0; 8];
  for (slot, &octet) in entries.iter_mut().zip(rest) {
    *slot = entry(octet);
  }
  entries
}

/// Apart, and with the writer by its value, so that it stays in registers around this.
#[inline(never)]
fn by_fours(mut writer: Writer, octets: &[u8], out: &mut [u8]) -> Option<Writer> {
  writer.fours(octets, out)?;
  Some(writer)
}

/// The codes of four entries one behind the other, and how many bits they have. They are
/// right up to 56 bits, but for the lowest eight, where the lengths are.
#[inline(always)]
fn join([a, b, c, d]: [u64; 4]) -> (u64, u32) {
  // Two pairs, and the second behind the first. A length moves down only.
  let ab = a.wrapping_add(b);
  let front = a | b.wrapping_shr(a as u32);
  let back = c | d.wrapping_shr(c as u32);
  let len = (ab.wrapping_add(c).wrapping_add(d) & !CODE) as u32;
  (front | back.wrapping_shr(ab as u32), len)
}

struct Writer {
  /// What does not fill an octet yet, from the highest bit on, and zeros behind it.
  bits: u64,
  /// How many bits that are, up to seven.
  pending: u32,
  written: usize,
}

impl Writer {
  /// Encodes eight octets with one store. `false` means that their codes are too long for
  /// that or the room is too short, and that nothing has changed. Eight octets of a head
  /// have about 50 bits.
  #[inline(always)]
  fn eight(&mut self, entries: [u64; 8], out: &mut [u8]) -> bool {
    let [a, b, c, d, e, f, g, h] = entries;
    let (front, front_len) = join([a, b, c, d]);
    let (back, back_len) = join([e, f, g, h]);
    let codes = front | back.wrapping_shr(front_len);
    self.codes(codes, front_len.wrapping_add(back_len), out)
  }

  /// Encodes octets by fours, as [`eight`](Self::eight) does, and what is left or has
  /// long codes one by one. `None` means that there is no room.
  #[inline(always)]
  fn fours(&mut self, octets: &[u8], out: &mut [u8]) -> Option<()> {
    let (fours, rest) = octets.as_chunks::<4>();
    for four in fours {
      let (codes, len) = join(four.map(entry));
      if !self.codes(codes, len, out) {
        for &octet in four {
          self.one(octet, out)?;
        }
      }
    }
    for &octet in rest {
      self.one(octet, out)?;
    }
    Some(())
  }

  /// Takes `len` bits of `codes`, whose lowest eight bits say nothing.
  #[inline(always)]
  fn codes(&mut self, codes: u64, len: u32, out: &mut [u8]) -> bool {
    // With seven that wait, 63 bits.
    if len > 56 {
      return false;
    }
    let Some(room) = out.get_mut(self.written..) else {
      return false;
    };
    let Some(room) = room.first_chunk_mut::<8>() else {
      return false;
    };
    self.bits |= (codes & CODE).wrapping_shr(self.pending);
    *room = self.bits.to_be_bytes();
    self.take(len);
    true
  }

  #[inline(always)]
  fn one(&mut self, octet: u8, out: &mut [u8]) -> Option<()> {
    let entry = entry(octet);
    let len = (entry & !CODE) as u32;
    self.bits |= (entry & CODE).wrapping_shr(self.pending);
    let whole = self.pending.wrapping_add(len).wrapping_shr(3) as usize;
    if !put(out, self.written, self.bits.to_be_bytes(), whole) {
      return None;
    }
    self.take(len);
    Some(())
  }

  /// Counts `len` more bits, and lets go of the octets that are full, which are written.
  #[inline(always)]
  fn take(&mut self, len: u32) {
    let pending = self.pending.wrapping_add(len);
    self.written = self.written.wrapping_add(pending.wrapping_shr(3) as usize);
    self.bits = self.bits.wrapping_shl(pending & !7);
    self.pending = pending & 7;
  }

  /// Fills the last octet with ones, the first bits of the EOS symbol.
  #[inline(always)]
  fn end(self, out: &mut [u8]) -> Option<usize> {
    if self.pending == 0 {
      return Some(self.written);
    }
    let [octet, ..] = self.bits.to_be_bytes();
    *out.get_mut(self.written)? = octet | 0xffu8.wrapping_shr(self.pending);
    Some(self.written.wrapping_add(1))
  }
}
