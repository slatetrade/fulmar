//! RFC 7541 Appendix B Huffman codec (RFC 9204 §4.1.2).
//!
//! The code itself is [`http_semantics::huffman`], which HPACK and QPACK share. Here it
//! has the errors of QPACK.

use http_semantics::huffman::{self, HuffmanError};

use super::QpackError;
use crate::error::BufferTooSmallDetail;

#[cold]
fn error(err: HuffmanError, have: usize) -> QpackError {
  match err {
    HuffmanError::Eos => QpackError::HuffmanEos,
    HuffmanError::BufferTooSmall(needed) => {
      QpackError::Buffer(BufferTooSmallDetail::new(needed, have))
    }
    _ => QpackError::HuffmanPadding,
  }
}

/// Returns the number of octets `input` occupies when Huffman-encoded
/// (saturating at `usize::MAX`).
// No production caller sizes an encode yet; kept for tests.
#[cfg_attr(not(test), allow(dead_code))]
#[inline]
pub fn encoded_len(input: &[u8]) -> usize {
  huffman::encoded_len(input)
}

/// Decodes a Huffman-coded byte string from `input` into `out`, returning the
/// number of decoded octets written. What `out` holds behind them is not specified.
///
/// Rejects the EOS symbol ([`QpackError::HuffmanEos`]) and padding longer than
/// 7 bits or not all ones ([`QpackError::HuffmanPadding`], RFC 7541 §5.2).
///
/// If `out` runs out of space, the rest of `input` is still checked, so a wire
/// Huffman error is never masked behind [`QpackError::Buffer`].
#[inline]
pub fn decode(input: &[u8], out: &mut [u8]) -> Result<usize, QpackError> {
  let have = out.len();
  huffman::decode(input, out).map_err(|err| error(err, have))
}

/// Returns how many octets [`decode`] makes of `input`, or what is wrong with it.
#[inline]
pub(super) fn decoded_len(input: &[u8]) -> Result<usize, QpackError> {
  huffman::decoded_len(input).map_err(|err| error(err, 0))
}
