use super::*;

#[test]
fn rfc9000_appendix_a2_and_a3_examples() {
  // Appendix A.2: largest_acked = 0xabe8b3
  let enc16 = encode(0xac5c02, Some(0xabe8b3)).unwrap();
  assert_eq!(enc16.len(), PacketNumberLen::Two);
  assert_eq!(enc16.value(), 0x5c02);

  let enc24 = encode(0xace8fe, Some(0xabe8b3)).unwrap();
  assert_eq!(enc24.len(), PacketNumberLen::Three);
  assert_eq!(enc24.value(), 0x00ac_e8fe & 0x00ff_ffff);

  // Appendix A.3: largest_pn = 0xa82f30ea, truncated = 0x9b32 (16 bits) -> 0xa82f9b32
  assert_eq!(
    decode(Some(0xa82f_30ea), 0x9b32, PacketNumberLen::Two),
    0xa82f_9b32
  );
}

#[test]
fn encode_boundaries_for_every_width() {
  // Zero with no prior ack -> 1 byte.
  assert_eq!(
    encode(0, None).unwrap(),
    EncodedPacketNumber::new(PacketNumberLen::One, 0)
  );
  // num_unacked = 127 -> 1 byte; 128 -> 2 bytes.
  assert_eq!(encode(126, None).unwrap().len(), PacketNumberLen::One);
  assert_eq!(encode(127, None).unwrap().len(), PacketNumberLen::Two);
  assert_eq!(encode(127, Some(0)).unwrap().len(), PacketNumberLen::One);
  assert_eq!(encode(128, Some(0)).unwrap().len(), PacketNumberLen::Two);

  // 2-byte / 3-byte boundary: 2^15 - 1 vs 2^15.
  assert_eq!(
    encode((1 << 15) - 1, Some(0)).unwrap().len(),
    PacketNumberLen::Two
  );
  assert_eq!(
    encode(1 << 15, Some(0)).unwrap().len(),
    PacketNumberLen::Three
  );

  // 3-byte / 4-byte boundary: 2^23 - 1 vs 2^23.
  assert_eq!(
    encode((1 << 23) - 1, Some(0)).unwrap().len(),
    PacketNumberLen::Three
  );
  assert_eq!(
    encode(1 << 23, Some(0)).unwrap().len(),
    PacketNumberLen::Four
  );

  // Upper limit: 2^62 - 1 accepted; 2^62 rejected.
  let at_max = encode(MAX_PACKET_NUMBER, Some(MAX_PACKET_NUMBER - 1)).unwrap();
  assert_eq!(at_max.len(), PacketNumberLen::One);
  assert_eq!(at_max.value(), 0xff);
  assert_eq!(
    encode(MAX_PACKET_NUMBER + 1, None),
    Err(PacketNumberError::TooLarge(MAX_PACKET_NUMBER + 1))
  );
}

#[test]
fn decode_at_zero_and_max_packet_number() {
  // No packet authenticated yet.
  assert_eq!(decode(None, 0, PacketNumberLen::One), 0);
  assert_eq!(decode(None, 127, PacketNumberLen::One), 127);
  assert_eq!(decode(None, 255, PacketNumberLen::One), 255);

  // Near 0: must not underflow when candidate > expected + hwin.
  assert_eq!(decode(Some(0), 200, PacketNumberLen::One), 200);
  assert_eq!(decode(Some(5), 0, PacketNumberLen::One), 0);

  // Near 2^62 - 1: must never exceed MAX_PACKET_NUMBER.
  assert_eq!(
    decode(Some(MAX_PACKET_NUMBER - 1), 0xff, PacketNumberLen::One),
    MAX_PACKET_NUMBER
  );
  assert_eq!(
    decode(Some(MAX_PACKET_NUMBER - 1), 0x00, PacketNumberLen::One),
    (1u64 << 62) - 256
  );
  assert_eq!(
    decode(Some(MAX_PACKET_NUMBER), 0xff, PacketNumberLen::One),
    MAX_PACKET_NUMBER
  );
  assert_eq!(
    decode(Some(MAX_PACKET_NUMBER), 0x00, PacketNumberLen::One),
    (1u64 << 62) - 256
  );
  assert_eq!(
    decode(Some(MAX_PACKET_NUMBER), 0x7f, PacketNumberLen::One),
    (1u64 << 62) - 129
  );
}

#[test]
fn encode_bytes_checks_buffer_without_partial_write() {
  let pn = EncodedPacketNumber::new(PacketNumberLen::Three, 0x00ab_cdef);
  let mut exact = [0u8; 3];
  assert_eq!(pn.encode_bytes(&mut exact), Ok(3));
  assert_eq!(exact, [0xab, 0xcd, 0xef]);

  let mut short = [0x55u8; 2];
  assert_eq!(
    pn.encode_bytes(&mut short),
    Err(BufferTooSmallDetail::new(3, 2))
  );
  assert_eq!(short, [0x55u8; 2]);
}
