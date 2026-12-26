//! The code that coded before: an automaton over half octets, and one octet at a time
//! with its length counted first. Both are plain enough to be read against RFC 7541, so
//! they judge the present code, here and in the fuzz target `huffman`.

mod generated;

use std::vec::Vec;

use generated::{CODE_TABLE, HUFFMAN_ROOT, is_accepting, step};

/// What is wrong with an input.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Fault {
  Eos,
  Padding,
}

pub fn decode(input: &[u8]) -> Result<Vec<u8>, Fault> {
  let mut state = HUFFMAN_ROOT;
  let mut out = Vec::new();
  for &octet in input {
    for nibble in [octet >> 4, octet & 0x0f] {
      let [low, high] = step(state, nibble).to_le_bytes();
      match high {
        0 => state = low,
        1..=127 => {
          out.push(low);
          state = high;
        }
        _ => return Err(Fault::Eos),
      }
    }
  }
  if is_accepting(state) {
    Ok(out)
  } else {
    Err(Fault::Padding)
  }
}

pub fn encode(input: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  let (mut bits, mut pending) = (0u64, 0);
  for &octet in input {
    let (code, len) = CODE_TABLE[usize::from(octet)];
    bits = bits << len | u64::from(code);
    pending += len;
    while pending >= 8 {
      pending -= 8;
      out.push((bits >> pending) as u8);
    }
  }
  if pending > 0 {
    out.push((bits << (8 - pending)) as u8 | 0xff >> pending);
  }
  out
}
