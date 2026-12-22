//! The mask step: 64 bytes in, one bit for each of them out. Nothing outside this file depends on
//! the CPU.
//!
//! Each function takes the scanner that `memspan` hands out inside a dispatched region. Its kind is
//! a constant there, so the `match` leaves one arm, and that arm inlines into the region.

use memspan::{Scanner, TierKind};

/// A set of bytes from 0x20 to 0x7F as two nibble tables: byte `b` belongs to it when
/// `low[b & 15] & HIGH[b >> 4]` is not zero. The scalar tier has the same set as one table.
pub(crate) struct Class {
  low: [u8; 16],
  table: [bool; 256],
}

/// One bit for each high nibble from 2 to 7.
const HIGH: [u8; 16] = [0, 0, 1, 2, 4, 8, 16, 32, 0, 0, 0, 0, 0, 0, 0, 0];

impl Class {
  const fn new(low: [u8; 16]) -> Self {
    let mut table = [false; 256];
    let mut b = 0;
    while b < 256 {
      table[b] = low[b & 15] & HIGH[b >> 4] != 0;
      b += 1;
    }
    Self { low, table }
  }
}

/// `T`, the bytes of a token (RFC 9110 section 5.6.2).
pub(crate) const TCHAR: Class = Class::new([
  0x3a, 0x3f, 0x3e, 0x3f, 0x3f, 0x3f, 0x3f, 0x3f, 0x3e, 0x3e, 0x3d, 0x15, 0x34, 0x15, 0x3d, 0x1c,
]);

/// The bytes of an origin-form target behind its first `/`, without `%`.
pub(crate) const ORIGIN: Class = Class::new([
  0x2e, 0x3f, 0x3e, 0x3e, 0x3f, 0x3e, 0x3f, 0x3f, 0x3f, 0x3f, 0x3f, 0x17, 0x15, 0x17, 0x35, 0x1f,
]);

/// The bytes of a registered name (RFC 3986 section 3.2.2), without `%`.
pub(crate) const REG_NAME: Class = Class::new([
  0x2a, 0x3f, 0x3e, 0x3e, 0x3f, 0x3e, 0x3f, 0x3f, 0x3f, 0x3f, 0x3d, 0x17, 0x15, 0x17, 0x35, 0x1c,
]);

/// Whether the byte is in `P`, the bytes that may stand inside a line.
#[inline(always)]
pub(crate) const fn is_inside(b: u8) -> bool {
  matches!(b, 0x20..=0x7E)
}

const INSIDE: [bool; 256] = {
  let mut table = [false; 256];
  let mut b = 0;
  while b < 256 {
    table[b] = is_inside(b as u8);
    b += 1;
  }
  table
};

const fn is_reg_name(b: u8) -> bool {
  b.is_ascii_alphanumeric()
    || matches!(b, b'-' | b'.' | b'_' | b'~')
    || matches!(
      b,
      b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

const fn is_tchar(b: u8) -> bool {
  b.is_ascii_alphanumeric()
    || matches!(
      b,
      b'!'
        | b'#'
        | b'$'
        | b'%'
        | b'&'
        | b'\''
        | b'*'
        | b'+'
        | b'-'
        | b'.'
        | b'^'
        | b'_'
        | b'`'
        | b'|'
        | b'~'
    )
}

// The tables hold the grammar's bytes, and every token byte is in `P`. Stage 1 relies on the latter.
const _: () = {
  let mut b = 0;
  while b < 256 {
    let byte = b as u8;
    assert!(TCHAR.table[b] == is_tchar(byte));
    assert!(REG_NAME.table[b] == is_reg_name(byte));
    assert!(ORIGIN.table[b] == (is_reg_name(byte) || matches!(byte, b':' | b'@' | b'/' | b'?')));
    assert!(INSIDE[b] || !TCHAR.table[b]);
    assert!(INSIDE[b] == ((byte.wrapping_add(1) as i8) > 0x20));
    b += 1;
  }
};

/// Which of the 64 bytes are in `P`.
#[inline(always)]
pub(crate) fn inside<S: Scanner>(scan: S, block: &[u8; 64]) -> u64 {
  match scan.kind() {
    // SAFETY: only a region that `memspan` has entered on this tier hands out a scanner of this
    // kind, and `memspan` enters it after it has proved the whole Ice Lake set.
    #[cfg(target_arch = "x86_64")]
    TierKind::Avx512 => unsafe { x86::inside_avx512(block) },
    // SAFETY: the same, for the x86-64-v3 set.
    #[cfg(target_arch = "x86_64")]
    TierKind::Avx2 => unsafe { x86::inside_avx2(block) },
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    TierKind::Neon => neon::inside(block),
    _ => look_up(&INSIDE, block),
  }
}

/// Which of the 64 bytes are in `class`.
#[inline(always)]
pub(crate) fn members<S: Scanner>(scan: S, class: &'static Class, block: &[u8; 64]) -> u64 {
  match scan.kind() {
    // SAFETY: as in `inside`.
    #[cfg(target_arch = "x86_64")]
    TierKind::Avx512 => unsafe { x86::members_avx512(&class.low, block) },
    // SAFETY: as in `inside`.
    #[cfg(target_arch = "x86_64")]
    TierKind::Avx2 => unsafe { x86::members_avx2(&class.low, block) },
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    TierKind::Neon => neon::members(&class.low, block),
    _ => look_up(&class.table, block),
  }
}

#[inline(always)]
fn look_up(table: &[bool; 256], block: &[u8; 64]) -> u64 {
  let mut mask = 0;
  for (i, &b) in block.iter().enumerate() {
    mask |= u64::from(table[usize::from(b)]) << i;
  }
  mask
}

/// Stores `base` plus the number of each bit of `mask`, in order, and rubbish behind them. Only the
/// AVX-512 tier has an instruction for it, and every other one answers `false`.
#[inline(always)]
pub(crate) fn store_positions<S: Scanner>(
  scan: S,
  mask: u64,
  base: u16,
  out: &mut [u16; 64],
) -> bool {
  match scan.kind() {
    #[cfg(target_arch = "x86_64")]
    TierKind::Avx512 => {
      // SAFETY: as in `inside`.
      unsafe { x86::store_positions(mask, base, out) };
      true
    }
    _ => {
      let _ = (mask, base, out);
      false
    }
  }
}

/// Gives `x` back, and hides from the compiler all that it knows about it.
///
/// The flatten needs this. LLVM would gather its eight positions in a vector register, to store them
/// at once, and that costs more than it saves. It also knows which low bits a mask has lost already,
/// and then makes two instructions of one `blsr`.
#[inline(always)]
pub(crate) fn opaque(mut x: u64) -> u64 {
  // SAFETY: the assembly is a comment. It changes no register, no flag and no memory.
  #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
  unsafe {
    core::arch::asm!(
      "/* {0} */",
      inout(reg) x,
      options(pure, nomem, nostack, preserves_flags)
    );
  }
  x
}

/// The 64 bytes that begin at `at`, or the last 64 when fewer than that are left. The second value
/// says how far to shift their masks right, so that bit 0 stands for the byte at `at`.
///
/// `None` when `data` has fewer than 64 bytes, or none at `at`.
#[inline(always)]
pub(crate) fn window(data: &[u8], at: usize) -> Option<(&[u8; 64], u32)> {
  let start = at.min(data.len().checked_sub(64)?);
  let shift = at - start;
  if shift > 63 {
    return None;
  }
  Some((data.get(start..)?.first_chunk()?, shift as u32))
}

/// How many bytes of `data[at..at + len]` stand in front of the first one outside `class`.
#[inline(always)]
pub(crate) fn run<S: Scanner>(
  scan: S,
  class: &'static Class,
  data: &[u8],
  at: usize,
  len: usize,
) -> usize {
  let mut done = 0;
  while done < len {
    let Some((block, shift)) = window(data, at + done) else {
      return done;
    };
    let mut others = !(members(scan, class, block) >> shift);
    let left = len - done;
    if left < 64 {
      others &= (1u64 << left) - 1;
    }
    if others != 0 {
      return done + others.trailing_zeros() as usize;
    }
    done += 64;
  }
  len
}

#[cfg(target_arch = "x86_64")]
mod x86 {
  use core::arch::x86_64::{
    __m256i, __m512i, _mm_loadu_si128, _mm256_add_epi8, _mm256_and_si256,
    _mm256_broadcastsi128_si256, _mm256_cmpeq_epi8, _mm256_cmpgt_epi8, _mm256_loadu_si256,
    _mm256_movemask_epi8, _mm256_set1_epi8, _mm256_setzero_si256, _mm256_shuffle_epi8,
    _mm256_srli_epi16, _mm512_add_epi8, _mm512_add_epi16, _mm512_and_si512, _mm512_broadcast_i32x4,
    _mm512_castsi512_si256, _mm512_cmpgt_epi8_mask, _mm512_cvtepu8_epi16,
    _mm512_extracti64x4_epi64, _mm512_loadu_si512, _mm512_maskz_compress_epi8, _mm512_set1_epi8,
    _mm512_set1_epi16, _mm512_shuffle_epi8, _mm512_srli_epi16, _mm512_storeu_si512,
    _mm512_test_epi8_mask,
  };

  use super::HIGH;

  #[inline]
  #[target_feature(enable = "avx512bw")]
  fn load_avx512(block: &[u8; 64]) -> __m512i {
    // SAFETY: `block` is 64 readable bytes, and this load needs no alignment.
    unsafe { _mm512_loadu_si512(block.as_ptr().cast()) }
  }

  #[inline]
  #[target_feature(enable = "avx512bw")]
  fn table_avx512(table: &[u8; 16]) -> __m512i {
    // SAFETY: `table` is 16 readable bytes, and this load needs no alignment.
    _mm512_broadcast_i32x4(unsafe { _mm_loadu_si128(table.as_ptr().cast()) })
  }

  /// 0x20 to 0x7E: the next byte is above 0x20 as a signed number.
  #[inline]
  #[target_feature(enable = "avx512bw")]
  pub(super) fn inside_avx512(block: &[u8; 64]) -> u64 {
    let next = _mm512_add_epi8(load_avx512(block), _mm512_set1_epi8(1));
    _mm512_cmpgt_epi8_mask(next, _mm512_set1_epi8(0x20))
  }

  /// The shuffle gives zero for a byte above 0x7F, so such a byte is in no class.
  #[inline]
  #[target_feature(enable = "avx512bw")]
  pub(super) fn members_avx512(low: &[u8; 16], block: &[u8; 64]) -> u64 {
    let v = load_avx512(block);
    let high_nibble = _mm512_and_si512(_mm512_srli_epi16::<4>(v), _mm512_set1_epi8(0x0F));
    _mm512_test_epi8_mask(
      _mm512_shuffle_epi8(table_avx512(low), v),
      _mm512_shuffle_epi8(table_avx512(&HIGH), high_nibble),
    )
  }

  /// 0, 1, 2, and so on to 63.
  const NUMBERS: [u8; 64] = {
    let mut numbers = [0; 64];
    let mut i = 0;
    while i < 64 {
      numbers[i] = i as u8;
      i += 1;
    }
    numbers
  };

  /// The compression goes into a register. The form that writes to memory is slow on AMD.
  #[inline]
  #[target_feature(enable = "avx512bw,avx512vbmi2")]
  fn numbers_of_bits(mask: u64) -> __m512i {
    _mm512_maskz_compress_epi8(mask, load_avx512(&NUMBERS))
  }

  #[inline]
  #[target_feature(enable = "avx512bw,avx512vbmi2")]
  pub(super) fn store_positions(mask: u64, base: u16, out: &mut [u16; 64]) {
    let numbers = numbers_of_bits(mask);
    let base = _mm512_set1_epi16(base as i16);
    let first = _mm512_cvtepu8_epi16(_mm512_castsi512_si256(numbers));
    let second = _mm512_cvtepu8_epi16(_mm512_extracti64x4_epi64::<1>(numbers));
    let at = out.as_mut_ptr();
    // SAFETY: the two stores fill the 128 bytes of `out` and need no alignment.
    unsafe {
      _mm512_storeu_si512(at.cast(), _mm512_add_epi16(first, base));
      _mm512_storeu_si512(at.add(32).cast(), _mm512_add_epi16(second, base));
    }
  }

  #[inline]
  #[target_feature(enable = "avx2")]
  fn load_avx2(block: &[u8; 64]) -> (__m256i, __m256i) {
    let at = block.as_ptr();
    // SAFETY: both loads lie inside the 64 readable bytes of `block` and need no alignment.
    unsafe {
      (
        _mm256_loadu_si256(at.cast()),
        _mm256_loadu_si256(at.add(32).cast()),
      )
    }
  }

  #[inline]
  #[target_feature(enable = "avx2")]
  fn table_avx2(table: &[u8; 16]) -> __m256i {
    // SAFETY: `table` is 16 readable bytes, and this load needs no alignment.
    _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(table.as_ptr().cast()) })
  }

  #[inline]
  #[target_feature(enable = "avx2")]
  fn movemask_avx2(first: __m256i, second: __m256i) -> u64 {
    let first = _mm256_movemask_epi8(first) as u32;
    let second = _mm256_movemask_epi8(second) as u32;
    u64::from(first) | u64::from(second) << 32
  }

  #[inline]
  #[target_feature(enable = "avx2")]
  fn inside_half(v: __m256i) -> __m256i {
    _mm256_cmpgt_epi8(
      _mm256_add_epi8(v, _mm256_set1_epi8(1)),
      _mm256_set1_epi8(0x20),
    )
  }

  #[inline]
  #[target_feature(enable = "avx2")]
  pub(super) fn inside_avx2(block: &[u8; 64]) -> u64 {
    let (first, second) = load_avx2(block);
    movemask_avx2(inside_half(first), inside_half(second))
  }

  #[inline]
  #[target_feature(enable = "avx2")]
  fn others_half(low: __m256i, high: __m256i, v: __m256i) -> __m256i {
    let high_nibble = _mm256_and_si256(_mm256_srli_epi16::<4>(v), _mm256_set1_epi8(0x0F));
    let both = _mm256_and_si256(
      _mm256_shuffle_epi8(low, v),
      _mm256_shuffle_epi8(high, high_nibble),
    );
    _mm256_cmpeq_epi8(both, _mm256_setzero_si256())
  }

  #[inline]
  #[target_feature(enable = "avx2")]
  pub(super) fn members_avx2(low: &[u8; 16], block: &[u8; 64]) -> u64 {
    let (first, second) = load_avx2(block);
    let (low, high) = (table_avx2(low), table_avx2(&HIGH));
    !movemask_avx2(
      others_half(low, high, first),
      others_half(low, high, second),
    )
  }
}

// Plain functions, inlined always. NEON belongs to the target, so no caller lacks it; and behind
// `#[target_feature]` inlining is only a wish, which LLVM did not grant everywhere.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
  use core::arch::aarch64::{
    uint8x16_t, vaddq_u8, vandq_u8, vcgtq_s8, vdupq_n_s8, vdupq_n_u8, vgetq_lane_u64, vld1q_u8,
    vpaddq_u8, vqtbl1q_u8, vreinterpretq_s8_u8, vreinterpretq_u64_u8, vshrq_n_u8, vtstq_u8,
  };

  use super::HIGH;

  /// One bit for each lane of a half vector.
  const WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];

  #[inline(always)]
  fn table(table: &[u8; 16]) -> uint8x16_t {
    // SAFETY: `table` is 16 readable bytes, and the whole build has NEON.
    unsafe { vld1q_u8(table.as_ptr()) }
  }

  #[inline(always)]
  fn load(block: &[u8; 64]) -> [uint8x16_t; 4] {
    let at = block.as_ptr();
    // SAFETY: the four loads lie inside the 64 readable bytes of `block`, and the whole build has
    // NEON.
    unsafe {
      [
        vld1q_u8(at),
        vld1q_u8(at.add(16)),
        vld1q_u8(at.add(32)),
        vld1q_u8(at.add(48)),
      ]
    }
  }

  /// One bit for each lane of four vectors whose lanes are 0x00 or 0xFF: three rounds of pairwise
  /// additions gather the weights.
  #[inline(always)]
  fn movemask(lanes: [uint8x16_t; 4]) -> u64 {
    let weights = table(&WEIGHTS);
    let [a, b, c, d] = lanes;
    // SAFETY: the whole build has NEON.
    unsafe {
      let ab = vpaddq_u8(vandq_u8(a, weights), vandq_u8(b, weights));
      let cd = vpaddq_u8(vandq_u8(c, weights), vandq_u8(d, weights));
      let all = vpaddq_u8(ab, cd);
      vgetq_lane_u64::<0>(vreinterpretq_u64_u8(vpaddq_u8(all, all)))
    }
  }

  #[inline(always)]
  fn inside_lanes(v: uint8x16_t) -> uint8x16_t {
    // SAFETY: the whole build has NEON.
    unsafe {
      let next = vaddq_u8(v, vdupq_n_u8(1));
      vcgtq_s8(vreinterpretq_s8_u8(next), vdupq_n_s8(0x20))
    }
  }

  /// 0x20 to 0x7E: the next byte is above 0x20 as a signed number.
  #[inline(always)]
  pub(super) fn inside(block: &[u8; 64]) -> u64 {
    let [a, b, c, d] = load(block);
    movemask([
      inside_lanes(a),
      inside_lanes(b),
      inside_lanes(c),
      inside_lanes(d),
    ])
  }

  #[inline(always)]
  fn member_lanes(low: uint8x16_t, high: uint8x16_t, v: uint8x16_t) -> uint8x16_t {
    // SAFETY: the whole build has NEON.
    let lanes = unsafe {
      vtstq_u8(
        vqtbl1q_u8(low, vandq_u8(v, vdupq_n_u8(0x0F))),
        vqtbl1q_u8(high, vshrq_n_u8::<4>(v)),
      )
    };
    opaque(lanes)
  }

  /// Gives the lanes back. LLVM would otherwise merge the test above with the weights of `movemask`,
  /// and make three instructions of two.
  #[inline(always)]
  fn opaque(mut lanes: uint8x16_t) -> uint8x16_t {
    // SAFETY: the assembly is a comment. It changes no register, no flag and no memory.
    unsafe {
      core::arch::asm!(
        "/* {0:v} */",
        inout(vreg) lanes,
        options(pure, nomem, nostack, preserves_flags)
      );
    }
    lanes
  }

  #[inline(always)]
  pub(super) fn members(low: &[u8; 16], block: &[u8; 64]) -> u64 {
    let (low, high) = (table(low), table(&HIGH));
    let [a, b, c, d] = load(block);
    movemask([
      member_lanes(low, high, a),
      member_lanes(low, high, b),
      member_lanes(low, high, c),
      member_lanes(low, high, d),
    ])
  }
}
