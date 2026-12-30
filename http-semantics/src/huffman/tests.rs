//! What needs a heap is in `judged`: the plain code of `nibbles` says there what is
//! right.

use super::*;

const WWW: &[u8] = b"www.example.com";
/// RFC 7541, Appendix C.4.1.
const WWW_CODED: [u8; 12] = [
  0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
];

#[test]
fn the_example_of_the_rfc() {
  let mut out = [0; 32];
  assert_eq!(encoded_len(WWW), 12);
  assert_eq!(encode(WWW, &mut out), Ok(12));
  assert_eq!(out[..12], WWW_CODED);
  let mut out = [0; 32];
  assert_eq!(decoded_len(&WWW_CODED), Ok(15));
  assert_eq!(decode(&WWW_CODED, &mut out), Ok(15));
  assert_eq!(&out[..15], WWW);
}

#[test]
fn nothing_is_coded_as_nothing() {
  assert_eq!(encoded_len(b""), 0);
  assert_eq!(encode(b"", &mut []), Ok(0));
  assert_eq!(decoded_len(b""), Ok(0));
  assert_eq!(decode(b"", &mut []), Ok(0));
}

#[test]
fn a_room_that_is_too_small_gets_the_right_number() {
  for room in 0..32 {
    let mut out = [0xaa; 40];
    let answer = encode(WWW, &mut out[..room]);
    if room < 12 {
      assert_eq!(answer, Err(HuffmanError::BufferTooSmall(12)));
    } else {
      assert_eq!(answer, Ok(12));
      assert_eq!(out[..12], WWW_CODED);
    }
    assert!(out[room..].iter().all(|&octet| octet == 0xaa));

    let mut out = [0xaa; 40];
    let answer = decode(&WWW_CODED, &mut out[..room]);
    if room < 15 {
      assert_eq!(answer, Err(HuffmanError::BufferTooSmall(15)));
    } else {
      assert_eq!(answer, Ok(15));
      assert_eq!(&out[..15], WWW);
    }
    assert!(out[room..].iter().all(|&octet| octet == 0xaa));
  }
}

#[test]
fn the_end_is_checked_whatever_the_room() {
  // Ones alone: the padding has seven at most, and 30 are the EOS symbol.
  let ones = [0xff; 12];
  for len in 1..=ones.len() {
    let wrong = if len < 4 {
      HuffmanError::Padding
    } else {
      HuffmanError::Eos
    };
    for room in [0, 1, 40] {
      assert_eq!(decode(&ones[..len], &mut [0; 40][..room]), Err(wrong));
    }
    assert_eq!(decoded_len(&ones[..len]), Err(wrong));
  }
  // `0` is five zeros, and three more are no padding.
  assert_eq!(decode(&[0], &mut [0; 9]), Err(HuffmanError::Padding));
  // Ones behind the padding make it longer.
  for (tail, wrong) in [
    (&[0xff][..], HuffmanError::Padding),
    (&[0xff, 0xff, 0xff, 0xfc][..], HuffmanError::Eos),
  ] {
    let mut input = [0; 16];
    input[..12].copy_from_slice(&WWW_CODED);
    input[12..12 + tail.len()].copy_from_slice(tail);
    for room in [0, 4, 40] {
      let input = &input[..12 + tail.len()];
      assert_eq!(decode(input, &mut [0; 40][..room]), Err(wrong));
    }
  }
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod nibbles;

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod judged {
  use proptest::prelude::*;
  use std::{vec, vec::Vec};

  use super::{nibbles, *};

  /// Holds both directions against the judge. `input` is a string, and an encoded one.
  fn judge(input: &[u8]) {
    let coded = nibbles::encode(input);
    assert_eq!(encoded_len(input), coded.len(), "{input:x?}");
    // With room for whole words, and with none to spare.
    for spare in [8, 0] {
      let mut out = vec![0; coded.len() + spare];
      assert_eq!(encode(input, &mut out), Ok(coded.len()), "{input:x?}");
      assert_eq!(out[..coded.len()], coded, "{input:x?}");
    }
    judge_decoding(&coded);
    judge_decoding(input);
  }

  fn judge_decoding(input: &[u8]) {
    let right = nibbles::decode(input);
    let len = right.as_ref().map_or(input.len() * 2, Vec::len);
    let wrong = |fault| match fault {
      nibbles::Fault::Eos => HuffmanError::Eos,
      nibbles::Fault::Padding => HuffmanError::Padding,
    };
    let right_len = right.as_ref().map(Vec::len).map_err(|fault| wrong(*fault));
    assert_eq!(decoded_len(input), right_len, "{input:x?}");
    for spare in [8, 0] {
      let mut out = vec![0; len + spare];
      assert_eq!(decode(input, &mut out), right_len, "{input:x?}");
      if let Ok(right) = &right {
        assert_eq!(out[..len], right[..], "{input:x?}");
      }
    }
    if let Ok(right) = &right
      && let Some(room) = right.len().checked_sub(1)
    {
      let too_small = Err(HuffmanError::BufferTooSmall(right.len()));
      assert_eq!(decode(input, &mut vec![0; room]), too_small, "{input:x?}");
    }
  }

  #[test]
  fn every_two_octets() {
    let step = if cfg!(miri) { 97 } else { 1 };
    for two in (0..=u16::MAX).step_by(step) {
      judge(&two.to_be_bytes());
    }
  }

  /// Each code at each place among those of two bits less or more than a look-up has.
  #[test]
  fn every_octet_behind_every_front() {
    let step = if cfg!(miri) { 41 } else { 1 };
    for octet in (0..=u8::MAX).step_by(step) {
      for front in 0..=12 {
        let mut input = [b'0'; 24];
        input[front] = octet;
        judge(&input);
        judge(&input[..front + 1]);
        input[front + 1] = b'X';
        input[front + 2] = octet;
        judge(&input);
      }
    }
  }

  fn text() -> impl Strategy<Value = Vec<u8>> {
    let octet = prop_oneof![
      40 => prop::sample::select(&b"abcdefghijklmnopqrstuvwxyz0123456789-./=%_:; "[..]),
      10 => 0x20u8..0x7f,
      1 => any::<u8>(),
    ];
    prop::collection::vec(octet, 0..=90)
  }

  proptest! {
    #![proptest_config(ProptestConfig {
      cases: if cfg!(miri) { 12 } else { 2_000 },
      failure_persistence: None,
      ..ProptestConfig::default()
    })]

    #[test]
    fn texts(input in text()) {
      judge(&input);
    }

    #[test]
    fn octets(input in prop::collection::vec(any::<u8>(), 0..=40)) {
      judge(&input);
    }

    /// An encoded text with one bit turned, or cut, or with something behind it.
    #[test]
    fn damaged(input in text(), at in any::<prop::sample::Index>(), how in 0..3, more in 0u8..4) {
      let mut coded = nibbles::encode(&input);
      if !coded.is_empty() {
        let bit = at.index(coded.len() * 8);
        match how {
          0 => coded[bit / 8] ^= 1 << (bit % 8),
          1 => coded.truncate(bit / 8),
          _ => coded.extend(vec![0xff; usize::from(more)]),
        }
      }
      judge_decoding(&coded);
    }

    /// Mostly ones, so that long codes, the EOS symbol and ends are frequent.
    #[test]
    fn ones(input in prop::collection::vec(prop_oneof![5 => Just(0xffu8), 1 => any::<u8>()], 0..=30)) {
      judge_decoding(&input);
    }
  }
}
