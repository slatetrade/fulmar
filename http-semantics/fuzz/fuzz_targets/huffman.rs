//! Fuzz target: the Huffman code against the plain one of the tests. Both say the same of
//! every input, and what is encoded comes back.
#![no_main]

use http_semantics::huffman::{self, HuffmanError};
use libfuzzer_sys::fuzz_target;

#[path = "../../src/huffman/tests/nibbles/mod.rs"]
mod nibbles;

fuzz_target!(|data: &[u8]| {
  // The first octet says how much room there is beyond what is needed.
  let Some((&spare, input)) = data.split_first() else {
    return;
  };
  let spare = usize::from(spare % 10);

  let right = nibbles::decode(input);
  let mut out = vec![0; right.as_ref().map_or(input.len() * 2, Vec::len) + spare];
  let decoded = huffman::decode(input, &mut out).map(|len| &out[..len]);
  match &right {
    Ok(right) => assert_eq!(decoded, Ok(&right[..])),
    Err(nibbles::Fault::Eos) => assert_eq!(decoded, Err(HuffmanError::Eos)),
    Err(nibbles::Fault::Padding) => assert_eq!(decoded, Err(HuffmanError::Padding)),
  }
  if let Ok(right) = &right
    && let Some(room) = right.len().checked_sub(1)
  {
    let too_small = Err(HuffmanError::BufferTooSmall(right.len()));
    assert_eq!(huffman::decode(input, &mut out[..room]), too_small);
  }

  let coded = nibbles::encode(input);
  assert_eq!(huffman::encoded_len(input), coded.len());
  let mut out = vec![0; coded.len() + spare];
  assert_eq!(huffman::encode(input, &mut out), Ok(coded.len()));
  assert_eq!(out[..coded.len()], coded);
  let mut back = vec![0; input.len() + spare];
  assert_eq!(huffman::decode(&coded, &mut back), Ok(input.len()));
  assert_eq!(&back[..input.len()], input);
});
