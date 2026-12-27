//! The Huffman code of HPACK and QPACK (RFC 7541 §5.2 and Appendix B, RFC 9204
//! §4.1.2).
//!
//! Both header compressions have the same code, so both take it from here, although it is
//! no rule of RFC 9110. Nothing allocates, and no input makes it panic.
//!
//! The strings of a head are short: most have between 4 and 40 octets. So what comes
//! before and behind the loop counts as much as the loop, and the tables are small:
//! 16 KiB for [`decode`] and 2 KiB for [`encode`]. Larger ones save look-ups, and take
//! the cache from everything around them.

mod codes;
mod decode;
mod decode12;
mod decode13;
mod encode;

pub use decode::{decode, decoded_len};
pub use decode12::decode as decode_twelve;
pub use decode13::decode as decode_thirteen;
pub use encode::{encode, encoded_len};

/// Why a string was not decoded, or not encoded.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum HuffmanError {
  /// The input has the symbol that stands for its end (EOS), which RFC 7541 §5.2
  /// makes a decoding error.
  #[error("Huffman-coded string has the EOS symbol")]
  Eos,
  /// The input ends inside a code, or with padding that is longer than 7 bits or not
  /// all ones (RFC 7541 §5.2). Up to seven ones are the beginning of the EOS symbol, and
  /// good padding.
  #[error("Huffman-coded string ends with invalid padding")]
  Padding,
  /// The output needs this many octets, or more if the number is `usize::MAX`, which only
  /// a target with 32 bits can reach.
  #[error("output buffer too small: needed {0} octets")]
  BufferTooSmall(usize),
}

/// Writes the first `len` octets of `word` at `at`, eight at most, and may write all of
/// them, which takes one store. `false` means that `out` has no room for the `len` octets.
#[inline(always)]
fn put(out: &mut [u8], at: usize, word: [u8; 8], len: usize) -> bool {
  let Some(room) = out.get_mut(at..) else {
    return false;
  };
  if let Some(room) = room.first_chunk_mut::<8>() {
    *room = word;
    return true;
  }
  match (room.get_mut(..len), word.get(..len)) {
    (Some(room), Some(octets)) => {
      room.copy_from_slice(octets);
      true
    }
    _ => false,
  }
}

#[cfg(test)]
mod tests;
