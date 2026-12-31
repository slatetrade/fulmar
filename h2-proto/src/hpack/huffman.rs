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
