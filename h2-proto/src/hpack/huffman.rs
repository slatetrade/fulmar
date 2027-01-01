//! RFC 7541 Appendix B Huffman codec.
//!
//! The code itself is [`http_semantics::huffman`], which HPACK and QPACK share. Here it
//! has the errors of HPACK.

use http_semantics::huffman::{self, HuffmanError};

use super::HpackError;
use crate::error::BufferTooSmallDetail;

#[cold]
fn error(err: HuffmanError, have: usize) -> HpackError {
  match err {
    HuffmanError::Eos => HpackError::HuffmanEos,
    HuffmanError::BufferTooSmall(needed) => {
      HpackError::Buffer(BufferTooSmallDetail::new(needed, have))
    }
    _ => HpackError::HuffmanPadding,
  }
}

/// Returns the number of octets `input` occupies when Huffman-encoded
/// (saturating at `usize::MAX`).
#[inline]
pub fn encoded_len(input: &[u8]) -> usize {
  huffman::encoded_len(input)
}

/// Huffman-encodes `input` into `out` per RFC 7541 §5.2 / Appendix B,
/// returning the number of octets written.
///
/// An undersized destination is reported with the exact required length in
/// [`BufferTooSmallDetail::needed`]. What `out` holds then, or behind the octets
/// written, is not specified.
#[inline]
pub fn encode(input: &[u8], out: &mut [u8]) -> Result<usize, HpackError> {
  let have = out.len();
  huffman::encode(input, out).map_err(|err| error(err, have))
}

/// Decodes a Huffman-coded byte string from `input` into `out`, returning the
/// number of decoded octets written. What `out` holds behind them is not specified.
///
/// Rejects the EOS symbol ([`HpackError::HuffmanEos`]) and padding longer than
/// 7 bits or not all ones ([`HpackError::HuffmanPadding`], RFC 7541 §5.2).
///
/// If `out` runs out of space, the rest of `input` is still checked, so a wire
/// Huffman error is never masked behind [`HpackError::Buffer`].
#[inline]
pub fn decode(input: &[u8], out: &mut [u8]) -> Result<usize, HpackError> {
  let have = out.len();
  huffman::decode(input, out).map_err(|err| error(err, have))
}

/// Returns how many octets [`decode`] makes of `input`, or what is wrong with it.
#[inline]
pub(super) fn decoded_len(input: &[u8]) -> Result<usize, HpackError> {
  huffman::decoded_len(input).map_err(|err| error(err, 0))
}

const CODE: u64 = !0xff;

const fn pack(code: u32, len: u8) -> u64 {
  ((code as u64).wrapping_shl(64u32.wrapping_sub(len as u32))) | (len as u64)
}

/// RFC 7541 Appendix B Huffman entries: code left-aligned in the upper bits and
/// bit length in the lowest 8 bits.
#[rustfmt::skip]
static ENTRIES: [u64; 256] = [
  pack(0x1ff8, 13), pack(0x7fffd8, 23), pack(0xfffffe2, 28), pack(0xfffffe3, 28),
  pack(0xfffffe4, 28), pack(0xfffffe5, 28), pack(0xfffffe6, 28), pack(0xfffffe7, 28),
  pack(0xfffffe8, 28), pack(0xffffea, 24), pack(0x3ffffffc, 30), pack(0xfffffe9, 28),
  pack(0xfffffea, 28), pack(0x3ffffffd, 30), pack(0xfffffeb, 28), pack(0xfffffec, 28),
  pack(0xfffffed, 28), pack(0xfffffee, 28), pack(0xfffffef, 28), pack(0xffffff0, 28),
  pack(0xffffff1, 28), pack(0xffffff2, 28), pack(0x3ffffffe, 30), pack(0xffffff3, 28),
  pack(0xffffff4, 28), pack(0xffffff5, 28), pack(0xffffff6, 28), pack(0xffffff7, 28),
  pack(0xffffff8, 28), pack(0xffffff9, 28), pack(0xffffffa, 28), pack(0xffffffb, 28),
  pack(0x14, 6), pack(0x3f8, 10), pack(0x3f9, 10), pack(0xffa, 12),
  pack(0x1ff9, 13), pack(0x15, 6), pack(0xf8, 8), pack(0x7fa, 11),
  pack(0x3fa, 10), pack(0x3fb, 10), pack(0xf9, 8), pack(0x7fb, 11),
  pack(0xfa, 8), pack(0x16, 6), pack(0x17, 6), pack(0x18, 6),
  pack(0x0, 5), pack(0x1, 5), pack(0x2, 5), pack(0x19, 6),
  pack(0x1a, 6), pack(0x1b, 6), pack(0x1c, 6), pack(0x1d, 6),
  pack(0x1e, 6), pack(0x1f, 6), pack(0x5c, 7), pack(0xfb, 8),
  pack(0x7ffc, 15), pack(0x20, 6), pack(0xffb, 12), pack(0x3fc, 10),
  pack(0x1ffa, 13), pack(0x21, 6), pack(0x5d, 7), pack(0x5e, 7),
  pack(0x5f, 7), pack(0x60, 7), pack(0x61, 7), pack(0x62, 7),
  pack(0x63, 7), pack(0x64, 7), pack(0x65, 7), pack(0x66, 7),
  pack(0x67, 7), pack(0x68, 7), pack(0x69, 7), pack(0x6a, 7),
  pack(0x6b, 7), pack(0x6c, 7), pack(0x6d, 7), pack(0x6e, 7),
  pack(0x6f, 7), pack(0x70, 7), pack(0x71, 7), pack(0x72, 7),
  pack(0xfc, 8), pack(0x73, 7), pack(0xfd, 8), pack(0x1ffb, 13),
  pack(0x7fff0, 19), pack(0x1ffc, 13), pack(0x3ffc, 14), pack(0x22, 6),
  pack(0x7ffd, 15), pack(0x3, 5), pack(0x23, 6), pack(0x4, 5),
  pack(0x24, 6), pack(0x5, 5), pack(0x25, 6), pack(0x26, 6),
  pack(0x27, 6), pack(0x6, 5), pack(0x74, 7), pack(0x75, 7),
  pack(0x28, 6), pack(0x29, 6), pack(0x2a, 6), pack(0x7, 5),
  pack(0x2b, 6), pack(0x76, 7), pack(0x2c, 6), pack(0x8, 5),
  pack(0x9, 5), pack(0x2d, 6), pack(0x77, 7), pack(0x78, 7),
  pack(0x79, 7), pack(0x7a, 7), pack(0x7b, 7), pack(0x7ffe, 15),
  pack(0x7fc, 11), pack(0x3ffd, 14), pack(0x1ffd, 13), pack(0xffffffc, 28),
  pack(0xfffe6, 20), pack(0x3fffd2, 22), pack(0xfffe7, 20), pack(0xfffe8, 20),
  pack(0x3fffd3, 22), pack(0x3fffd4, 22), pack(0x3fffd5, 22), pack(0x7fffd9, 23),
  pack(0x3fffd6, 22), pack(0x7fffda, 23), pack(0x7fffdb, 23), pack(0x7fffdc, 23),
  pack(0x7fffdd, 23), pack(0x7fffde, 23), pack(0xffffeb, 24), pack(0x7fffdf, 23),
  pack(0xffffec, 24), pack(0xffffed, 24), pack(0x3fffd7, 22), pack(0x7fffe0, 23),
  pack(0xffffee, 24), pack(0x7fffe1, 23), pack(0x7fffe2, 23), pack(0x7fffe3, 23),
  pack(0x7fffe4, 23), pack(0x1fffdc, 21), pack(0x3fffd8, 22), pack(0x7fffe5, 23),
  pack(0x3fffd9, 22), pack(0x7fffe6, 23), pack(0x7fffe7, 23), pack(0xffffef, 24),
  pack(0x3fffda, 22), pack(0x1fffdd, 21), pack(0xfffe9, 20), pack(0x3fffdb, 22),
  pack(0x3fffdc, 22), pack(0x7fffe8, 23), pack(0x7fffe9, 23), pack(0x1fffde, 21),
  pack(0x7fffea, 23), pack(0x3fffdd, 22), pack(0x3fffde, 22), pack(0xfffff0, 24),
  pack(0x1fffdf, 21), pack(0x3fffdf, 22), pack(0x7fffeb, 23), pack(0x7fffec, 23),
  pack(0x1fffe0, 21), pack(0x1fffe1, 21), pack(0x3fffe0, 22), pack(0x1fffe2, 21),
  pack(0x7fffed, 23), pack(0x3fffe1, 22), pack(0x7fffee, 23), pack(0x7fffef, 23),
  pack(0xfffea, 20), pack(0x3fffe2, 22), pack(0x3fffe3, 22), pack(0x3fffe4, 22),
  pack(0x7ffff0, 23), pack(0x3fffe5, 22), pack(0x3fffe6, 22), pack(0x7ffff1, 23),
  pack(0x3ffffe0, 26), pack(0x3ffffe1, 26), pack(0xfffeb, 20), pack(0x7fff1, 19),
  pack(0x3fffe7, 22), pack(0x7ffff2, 23), pack(0x3fffe8, 22), pack(0x1ffffec, 25),
  pack(0x3ffffe2, 26), pack(0x3ffffe3, 26), pack(0x3ffffe4, 26), pack(0x7ffffde, 27),
  pack(0x7ffffdf, 27), pack(0x3ffffe5, 26), pack(0xfffff1, 24), pack(0x1ffffed, 25),
  pack(0x7fff2, 19), pack(0x1fffe3, 21), pack(0x3ffffe6, 26), pack(0x7ffffe0, 27),
  pack(0x7ffffe1, 27), pack(0x3ffffe7, 26), pack(0x7ffffe2, 27), pack(0xfffff2, 24),
  pack(0x1fffe4, 21), pack(0x1fffe5, 21), pack(0x3ffffe8, 26), pack(0x3ffffe9, 26),
  pack(0xffffffd, 28), pack(0x7ffffe3, 27), pack(0x7ffffe4, 27), pack(0x7ffffe5, 27),
  pack(0xfffec, 20), pack(0xfffff3, 24), pack(0xfffed, 20), pack(0x1fffe6, 21),
  pack(0x3fffe9, 22), pack(0x1fffe7, 21), pack(0x1fffe8, 21), pack(0x7ffff3, 23),
  pack(0x3fffea, 22), pack(0x3fffeb, 22), pack(0x1ffffee, 25), pack(0x1ffffef, 25),
  pack(0xfffff4, 24), pack(0xfffff5, 24), pack(0x3ffffea, 26), pack(0x7ffff4, 23),
  pack(0x3ffffeb, 26), pack(0x7ffffe6, 27), pack(0x3ffffec, 26), pack(0x3ffffed, 26),
  pack(0x7ffffe7, 27), pack(0x7ffffe8, 27), pack(0x7ffffe9, 27), pack(0x7ffffea, 27),
  pack(0x7ffffeb, 27), pack(0xffffffe, 28), pack(0x7ffffec, 27), pack(0x7ffffed, 27),
  pack(0x7ffffee, 27), pack(0x7ffffef, 27), pack(0x7fffff0, 27), pack(0x3ffffee, 26),
];

#[inline(always)]
fn entry(octet: u8) -> u64 {
  ENTRIES.get(usize::from(octet)).copied().unwrap_or(0)
}

#[inline(always)]
fn join([a, b, c, d]: [u64; 4]) -> (u64, u32) {
  let ab = a.wrapping_add(b);
  let front = a | b.wrapping_shr(a as u32);
  let back = c | d.wrapping_shr(c as u32);
  let len = (ab.wrapping_add(c).wrapping_add(d) & !CODE) as u32;
  (front | back.wrapping_shr(ab as u32), len)
}

#[inline(always)]
fn emit_codes(
  bits: &mut u64,
  pending: &mut u32,
  written: &mut usize,
  codes: u64,
  len: u32,
  out: &mut [u8],
) -> bool {
  if len > 56 {
    return false;
  }
  let Some(room) = out
    .get_mut(*written..)
    .and_then(|rest| rest.first_chunk_mut::<8>())
  else {
    return false;
  };
  *bits |= (codes & CODE).wrapping_shr(*pending);
  *room = bits.to_be_bytes();
  let next = pending.wrapping_add(len);
  *written = written.wrapping_add(next.wrapping_shr(3) as usize);
  *bits = bits.wrapping_shl(next & !7);
  *pending = next & 7;
  true
}

#[inline(always)]
fn write_eight(
  bits: &mut u64,
  pending: &mut u32,
  written: &mut usize,
  octets: [u8; 8],
  out: &mut [u8],
) -> bool {
  let [a, b, c, d, e, f, g, h] = octets.map(entry);
  let (front, front_len) = join([a, b, c, d]);
  let (back, back_len) = join([e, f, g, h]);
  let codes = front | back.wrapping_shr(front_len);
  emit_codes(
    bits,
    pending,
    written,
    codes,
    front_len.wrapping_add(back_len),
    out,
  )
}

#[inline(always)]
fn write_one_capped(
  bits: &mut u64,
  pending: &mut u32,
  written: &mut usize,
  octet: u8,
  out: &mut [u8],
  limit: usize,
) -> bool {
  if *written >= limit {
    return false;
  }
  let e = entry(octet);
  let len = (e & !CODE) as u32;
  if !emit_codes(bits, pending, written, e, len, out) {
    return false;
  }
  *written < limit
}

#[cold]
#[inline(never)]
fn write_fours_capped(
  bits: &mut u64,
  pending: &mut u32,
  written: &mut usize,
  octets: &[u8],
  out: &mut [u8],
  limit: usize,
) -> bool {
  let (fours, rest) = octets.as_chunks::<4>();
  for four in fours {
    let (codes, len) = join(four.map(entry));
    if !emit_codes(bits, pending, written, codes, len, out) {
      for &octet in four {
        if !write_one_capped(bits, pending, written, octet, out, limit) {
          return false;
        }
      }
    } else if *written >= limit {
      return false;
    }
  }
  for &octet in rest {
    if !write_one_capped(bits, pending, written, octet, out, limit) {
      return false;
    }
  }
  true
}

#[inline(always)]
fn write_tail_capped(
  bits: &mut u64,
  pending: &mut u32,
  written: &mut usize,
  tail: &[u8],
  out: &mut [u8],
  limit: usize,
) -> bool {
  let (codes, len) = match *tail {
    [a] => {
      let ea = entry(a);
      (ea, (ea & !CODE) as u32)
    }
    [a, b] => {
      let (ea, eb) = (entry(a), entry(b));
      (
        ea | eb.wrapping_shr(ea as u32),
        (ea.wrapping_add(eb) & !CODE) as u32,
      )
    }
    [a, b, c] => join([entry(a), entry(b), entry(c), 0]),
    [a, b, c, d] => join([entry(a), entry(b), entry(c), entry(d)]),
    [a, b, c, d, e] => {
      let (front, fl) = join([entry(a), entry(b), entry(c), entry(d)]);
      let ee = entry(e);
      (
        front | ee.wrapping_shr(fl),
        fl.wrapping_add((ee & !CODE) as u32),
      )
    }
    [a, b, c, d, e, f] => {
      let (front, fl) = join([entry(a), entry(b), entry(c), entry(d)]);
      let (ee, ef) = (entry(e), entry(f));
      let back = ee | ef.wrapping_shr(ee as u32);
      let bl = (ee.wrapping_add(ef) & !CODE) as u32;
      (front | back.wrapping_shr(fl), fl.wrapping_add(bl))
    }
    [a, b, c, d, e, f, g] => {
      let (front, fl) = join([entry(a), entry(b), entry(c), entry(d)]);
      let (back, bl) = join([entry(e), entry(f), entry(g), 0]);
      (front | back.wrapping_shr(fl), fl.wrapping_add(bl))
    }
    _ => return true,
  };
  if emit_codes(bits, pending, written, codes, len, out) {
    return *written < limit;
  }
  write_fours_capped(bits, pending, written, tail, out, limit)
}

/// Writes `src` (length `< 127`) as an RFC 7541 §5.2 Auto-Huffman string into
/// `out[at..]` (which must have at least `src.len() + 16` octets of room), and
/// when `HASH` is true simultaneously computes the exact `index::hash(src)` in
/// the same pass. Returns `(wire_len, hash)`.
#[inline(always)]
pub(super) fn encode_auto<const HASH: bool>(
  src: &[u8],
  out: &mut [u8],
  at: usize,
) -> Option<(usize, u64)> {
  let limit = src.len();
  if limit == 0 {
    *out.get_mut(at)? = 0;
    let hash = if HASH {
      let [first, second, _] = super::index::FACTORS;
      super::index::fold(first, second)
    } else {
      0
    };
    return Some((1, hash));
  }
  let body = out.get_mut(at.saturating_add(1)..)?;
  let mut bits = 0u64;
  let mut pending = 0u32;
  let mut written = 0usize;
  let mut huff_ok = true;

  let [mut first, second, step] = super::index::FACTORS;
  let mut sum = if HASH {
    (limit as u64).wrapping_mul(step)
  } else {
    0
  };

  let (blocks, rest) = src.as_chunks::<16>();
  for block in blocks {
    let [
      b0,
      b1,
      b2,
      b3,
      b4,
      b5,
      b6,
      b7,
      b8,
      b9,
      b10,
      b11,
      b12,
      b13,
      b14,
      b15,
    ] = *block;
    let lo_bytes = [b0, b1, b2, b3, b4, b5, b6, b7];
    let hi_bytes = [b8, b9, b10, b11, b12, b13, b14, b15];
    if HASH {
      let low = u64::from_le_bytes(lo_bytes);
      let high = u64::from_le_bytes(hi_bytes);
      sum = sum.wrapping_add(super::index::fold(low ^ first, high ^ second));
      first = first.wrapping_add(step);
    }
    if huff_ok {
      if !write_eight(&mut bits, &mut pending, &mut written, lo_bytes, body) {
        huff_ok = write_fours_capped(
          &mut bits,
          &mut pending,
          &mut written,
          &lo_bytes,
          body,
          limit,
        );
      }
      if huff_ok && !write_eight(&mut bits, &mut pending, &mut written, hi_bytes, body) {
        huff_ok = write_fours_capped(
          &mut bits,
          &mut pending,
          &mut written,
          &hi_bytes,
          body,
          limit,
        );
      }
    }
  }

  let hash = if HASH {
    let (low, high) = super::octets::ends(rest);
    sum.wrapping_add(super::index::fold(low ^ first, high ^ second))
  } else {
    0
  };

  if huff_ok && !rest.is_empty() {
    let (eights, tail) = rest.as_chunks::<8>();
    for &eight in eights {
      if !write_eight(&mut bits, &mut pending, &mut written, eight, body) {
        huff_ok = write_fours_capped(&mut bits, &mut pending, &mut written, &eight, body, limit);
      }
    }
    if huff_ok && !tail.is_empty() {
      huff_ok = write_tail_capped(&mut bits, &mut pending, &mut written, tail, body, limit);
    }
  }

  if huff_ok {
    let huff_len = if pending == 0 {
      written
    } else {
      let [octet, ..] = bits.to_be_bytes();
      if let Some(slot) = body.get_mut(written) {
        *slot = octet | 0xffu8.wrapping_shr(pending);
        written.saturating_add(1)
      } else {
        limit
      }
    };
    if huff_len < limit {
      *out.get_mut(at)? = 0x80 | (huff_len as u8);
      return Some((huff_len.saturating_add(1), hash));
    }
  }

  *out.get_mut(at)? = limit as u8;
  body.get_mut(..limit)?.copy_from_slice(src);
  Some((limit.saturating_add(1), hash))
}

#[cfg(test)]
mod fused_tests {
  use super::*;

  #[test]
  fn fused_table_and_hash_match_reference() {
    // Verify every single octet 0..=255 matches `http_semantics::huffman::encode`.
    for byte in 0u8..=255 {
      let mut ref_buf = [0u8; 8];
      let ref_len = huffman::encode(&[byte], &mut ref_buf).unwrap();
      let e = entry(byte);
      let bit_len = (e & !CODE) as usize;
      assert_eq!(bit_len.div_ceil(8), ref_len, "byte {byte:#x}");
      let mut bits = 0u64;
      let mut pending = 0u32;
      let mut written = 0usize;
      let mut got_buf = [0u8; 16];
      assert!(emit_codes(
        &mut bits,
        &mut pending,
        &mut written,
        e,
        bit_len as u32,
        &mut got_buf
      ));
      if pending > 0 {
        let [oct, ..] = bits.to_be_bytes();
        got_buf[written] = oct | (0xffu8 >> pending);
        written += 1;
      }
      assert_eq!(
        &got_buf[..written],
        &ref_buf[..ref_len],
        "code mismatch for byte {byte:#x}"
      );
    }

    // Verify lengths 0..=126 across compressible ASCII, incompressible high bytes, and mixed strings.
    let mut mixed = [0u8; 126];
    for (i, b) in mixed.iter_mut().enumerate() {
      *b = match i % 5 {
        0 => b'a' + (i % 26) as u8,
        1 => b'0' + (i % 10) as u8,
        2 => b'/',
        3 => b'A' + (i % 26) as u8,
        _ => (i.wrapping_mul(37)) as u8,
      };
    }
    for corpus in [
      &b"www.example.com/v1/orders?symbol=BTC-USD&seq=0042"[..],
      &mixed[..],
    ] {
      for len in 0..=corpus.len() {
        let s = &corpus[..len];
        let mut out = [0u8; 256];
        let (wire_len, got_hash) = encode_auto::<true>(s, &mut out, 3).unwrap();
        assert_eq!(got_hash, super::super::index::hash(s), "hash len={len}");
        let mut ref_huff = [0u8; 512];
        let hlen = huffman::encode(s, &mut ref_huff).unwrap();
        if hlen < s.len() {
          assert_eq!(wire_len, hlen + 1, "huff wire_len len={len}");
          assert_eq!(out[3], 0x80 | hlen as u8, "huff prefix len={len}");
          assert_eq!(&out[4..4 + hlen], &ref_huff[..hlen], "huff body len={len}");
        } else {
          assert_eq!(wire_len, s.len() + 1, "raw wire_len len={len}");
          assert_eq!(out[3], s.len() as u8, "raw prefix len={len}");
          assert_eq!(&out[4..4 + s.len()], s, "raw body len={len}");
        }
      }
    }
  }
}
