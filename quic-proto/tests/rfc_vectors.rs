//! Official RFC 9000 Appendix A and RFC 9001 Appendix A test vectors.

use quic_proto::{
  ConnectionId, EncodedPacketNumber, Frame, InitialHeader, PacketNumberLen, ProtectedPacket,
  RetryHeader, ShortHeader, TransportParameters, VERSION_1,
  frame::decode_payload,
  packet::{decode_datagram, decode_packet},
  packet_number, transport_params, varint,
};

fn decode_hex(s: &str) -> Vec<u8> {
  let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
  assert_eq!(clean.len() % 2, 0);
  clean
    .as_chunks::<2>()
    .0
    .iter()
    .map(|&[hi_b, lo_b]| {
      let hi = (hi_b as char).to_digit(16).expect("hex digit") as u8;
      let lo = (lo_b as char).to_digit(16).expect("hex digit") as u8;
      (hi << 4) | lo
    })
    .collect()
}

// ── RFC 9000 Appendix A.1: Variable-Length Integers ──────────────────────────

#[test]
fn rfc9000_appendix_a1_varint_vectors() {
  let vectors: &[(&str, u64, usize)] = &[
    ("c2197c5eff14e88c", 151_288_809_941_952_652, 8),
    ("9d7f3e7d", 494_878_333, 4),
    ("7bbd", 15_293, 2),
    ("25", 37, 1),
  ];
  for &(hex, expected_val, expected_len) in vectors {
    let wire = decode_hex(hex);
    assert_eq!(varint::decode(&wire), Ok((expected_len, expected_val)));
    assert_eq!(varint::len_of(expected_val), expected_len);
    let mut out = [0u8; 8];
    let n = varint::encode(expected_val, &mut out).unwrap();
    assert_eq!(n, expected_len);
    assert_eq!(&out[..n], wire.as_slice());
  }

  // Non-minimal 2-byte encoding of 37 (0x4025).
  assert_eq!(varint::decode(&[0x40, 0x25]), Ok((2, 37)));
}

// ── RFC 9000 Appendix A.2 & A.3: Packet Numbers ──────────────────────────────

#[test]
fn rfc9000_appendix_a2_packet_number_encoding() {
  let enc2 = packet_number::encode(0x00ac_5c02, Some(0x00ab_e8b3)).unwrap();
  assert_eq!(enc2.len(), PacketNumberLen::Two);
  assert_eq!(enc2.value(), 0x5c02);
  let mut buf = [0u8; 4];
  assert_eq!(enc2.encode_bytes(&mut buf), Ok(2));
  assert_eq!(&buf[..2], &[0x5c, 0x02]);

  let enc3 = packet_number::encode(0x00ac_e8fe, Some(0x00ab_e8b3)).unwrap();
  assert_eq!(enc3.len(), PacketNumberLen::Three);
  assert_eq!(enc3.value(), 0x00ac_e8fe);
  assert_eq!(enc3.encode_bytes(&mut buf), Ok(3));
  assert_eq!(&buf[..3], &[0xac, 0xe8, 0xfe]);
}

#[test]
fn rfc9000_appendix_a3_packet_number_decoding() {
  assert_eq!(
    packet_number::decode(Some(0xa82f_30ea), 0x9b32, PacketNumberLen::Two),
    0xa82f_9b32
  );
}

// ── RFC 9001 Appendix A.2: Client Initial ────────────────────────────────────

#[test]
fn rfc9001_appendix_a2_client_initial() {
  let protected = decode_hex(
    "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
     d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
     1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
     8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
     30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
     457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
     4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
     4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
     485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
     059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
     7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
     9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
     be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
     68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
     c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
     f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
     291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
     25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
     14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
     ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
     e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
     c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
     203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
     cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
     fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
     a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
     90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
     162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
     40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
     6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
     8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
     be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
     54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
     760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
     f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
     056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
     7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
     e221af44860018ab0856972e194cd934",
  );
  assert_eq!(protected.len(), 1200);

  let (consumed, pkt) = decode_packet(&protected, 0).unwrap();
  assert_eq!(consumed, 1200);
  let ProtectedPacket::Initial(init) = pkt else {
    panic!("expected Initial packet");
  };
  assert_eq!(init.version(), VERSION_1);
  assert_eq!(init.dcid().as_bytes(), &decode_hex("8394c8f03e515708"));
  assert!(init.scid().is_empty());
  assert!(init.token().is_empty());
  assert_eq!(init.protected_offset(), 18);
  assert_eq!(init.payload_length(), 1182);
  assert_eq!(
    init.hp_sample().unwrap().as_slice(),
    decode_hex("d1b1c98dd7689fb8ec11d242b123dc9b").as_slice()
  );

  // Apply RFC 9001 A.2 header protection mask (437b9aec36).
  let mask = decode_hex("437b9aec36");
  let mut unprot = protected.clone();
  unprot[0] ^= mask[0] & 0x0f;
  let pn_len_bytes = ((unprot[0] & 0x03) + 1) as usize;
  assert_eq!(pn_len_bytes, 4);
  for i in 0..pn_len_bytes {
    unprot[init.protected_offset() + i] ^= mask[1 + i];
  }
  let expected_unprot_hdr = decode_hex("c300000001088394c8f03e5157080000449e00000002");
  assert_eq!(&unprot[..22], expected_unprot_hdr.as_slice());

  // Step 2: decode unprotected header fields.
  let hdr = pkt.decode_unprotected(&unprot).unwrap();
  assert!(hdr.fixed_bit());
  assert_eq!(hdr.reserved_bits(), 0);
  assert_eq!(hdr.spin_bit(), None);
  assert_eq!(hdr.key_phase(), None);
  assert_eq!(hdr.pn_len(), PacketNumberLen::Four);
  assert_eq!(hdr.truncated_pn(), 2);
  assert_eq!(hdr.payload_offset(), 22);
  assert_eq!(hdr.payload().len(), 1178); // 1162 plaintext + 16 AEAD tag

  // Re-encode the unprotected header octet-for-octet.
  let mut encoded_hdr = [0u8; 64];
  let written = InitialHeader::new(
    init.dcid(),
    init.scid(),
    init.token(),
    hdr.payload().len(),
    EncodedPacketNumber::new(hdr.pn_len(), hdr.truncated_pn()),
  )
  .encode(&mut encoded_hdr)
  .unwrap();
  assert_eq!(written.pn_offset(), 18);
  assert_eq!(
    &encoded_hdr[..written.len()],
    expected_unprot_hdr.as_slice()
  );

  // Unprotected Client Initial payload: CRYPTO frame + 917 PADDING bytes = 1162 bytes.
  let crypto_frame_wire = decode_hex(
    "060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
     04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
     616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
     04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
     baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
     0d0010000e0403050306030203080408 050806002d00020101001c0002400100
     3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
     75300901100f088394c8f03e51570806 048000ffff",
  );
  assert_eq!(crypto_frame_wire.len(), 245);
  let mut payload = crypto_frame_wire.clone();
  payload.resize(1162, 0x00);

  let frames: Vec<Frame<'_>> = decode_payload(&payload)
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(frames.len(), 2);
  let Frame::Crypto(cf) = frames[0] else {
    panic!("expected CRYPTO frame");
  };
  assert_eq!(cf.offset(), 0);
  assert_eq!(cf.data().len(), 0xf1);
  assert_eq!(frames[1], Frame::Padding(917));

  // Decode the ClientHello quic_transport_parameters extension (tail 50 bytes).
  let tp_offset = cf.data().len() - 50;
  assert_eq!(
    &cf.data()[tp_offset - 4..tp_offset],
    &[0x00, 0x39, 0x00, 0x32]
  );
  let tp = transport_params::decode(
    &cf.data()[tp_offset..],
    transport_params::EndpointRole::Client,
  )
  .unwrap();
  assert_eq!(tp.initial_max_data(), varint::MAX);
  assert_eq!(tp.initial_max_stream_data_bidi_local(), 65_535);
  assert_eq!(tp.initial_max_stream_data_bidi_remote(), 65_535);
  assert_eq!(tp.initial_max_stream_data_uni(), 65_535);
  assert_eq!(tp.initial_max_streams_bidi(), 16);
  assert_eq!(tp.initial_max_streams_uni(), 16);
  assert_eq!(tp.max_idle_timeout(), 30_000);
  assert_eq!(
    tp.initial_source_connection_id(),
    Some(ConnectionId::from_slice(&decode_hex("8394c8f03e515708")).unwrap())
  );
  assert_eq!(
    tp.max_udp_payload_size(),
    TransportParameters::new().max_udp_payload_size()
  );
}

// ── RFC 9001 Appendix A.3: Server Initial ────────────────────────────────────

#[test]
fn rfc9001_appendix_a3_server_initial() {
  let protected = decode_hex(
    "cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
     5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
     dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
     022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
     2158407dd074ee",
  );
  assert_eq!(protected.len(), 135);

  let (consumed, pkt) = decode_packet(&protected, 0).unwrap();
  assert_eq!(consumed, 135);
  let ProtectedPacket::Initial(init) = pkt else {
    panic!("expected Initial packet");
  };
  assert_eq!(init.version(), VERSION_1);
  assert!(init.dcid().is_empty());
  assert_eq!(init.scid().as_bytes(), &decode_hex("f067a5502a4262b5"));
  assert!(init.token().is_empty());
  assert_eq!(init.protected_offset(), 18);
  assert_eq!(init.payload_length(), 117);
  assert_eq!(
    init.hp_sample().unwrap().as_slice(),
    decode_hex("2cd0991cd25b0aac406a5816b6394100").as_slice()
  );

  // Apply RFC 9001 A.3 header protection mask (2ec0d8356a).
  let mask = decode_hex("2ec0d8356a");
  let mut unprot = protected.clone();
  unprot[0] ^= mask[0] & 0x0f;
  let pn_len_bytes = ((unprot[0] & 0x03) + 1) as usize;
  assert_eq!(pn_len_bytes, 2);
  for i in 0..pn_len_bytes {
    unprot[init.protected_offset() + i] ^= mask[1 + i];
  }
  let expected_unprot_hdr = decode_hex("c1000000010008f067a5502a4262b50040750001");
  assert_eq!(&unprot[..20], expected_unprot_hdr.as_slice());

  let hdr = pkt.decode_unprotected(&unprot).unwrap();
  assert!(hdr.fixed_bit());
  assert_eq!(hdr.reserved_bits(), 0);
  assert_eq!(hdr.pn_len(), PacketNumberLen::Two);
  assert_eq!(hdr.truncated_pn(), 1);
  assert_eq!(hdr.payload_offset(), 20);
  assert_eq!(hdr.payload().len(), 115); // 99 plaintext + 16 AEAD tag

  let mut encoded_hdr = [0u8; 64];
  let written = InitialHeader::new(
    init.dcid(),
    init.scid(),
    init.token(),
    hdr.payload().len(),
    EncodedPacketNumber::new(hdr.pn_len(), hdr.truncated_pn()),
  )
  .encode(&mut encoded_hdr)
  .unwrap();
  assert_eq!(
    &encoded_hdr[..written.len()],
    expected_unprot_hdr.as_slice()
  );

  // Unprotected Server Initial payload: ACK + CRYPTO.
  let payload = decode_hex(
    "02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
     88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
     0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
     020304",
  );
  assert_eq!(payload.len(), 99);
  let frames: Vec<Frame<'_>> = decode_payload(&payload)
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(frames.len(), 2);
  let Frame::Ack(ack) = frames[0] else {
    panic!("expected ACK frame");
  };
  assert_eq!(ack.largest_acked(), 0);
  assert_eq!(ack.ack_delay(), 0);
  assert_eq!(ack.range_count(), 1);
  assert_eq!(ack.ecn(), None);
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(ranges.len(), 1);
  assert_eq!((ranges[0].smallest(), ranges[0].largest()), (0, 0));

  let Frame::Crypto(cf) = frames[1] else {
    panic!("expected CRYPTO frame");
  };
  assert_eq!(cf.offset(), 0);
  assert_eq!(cf.data().len(), 0x5a);
}

// ── RFC 9001 Appendix A.4: Retry ─────────────────────────────────────────────

#[test]
fn rfc9001_appendix_a4_retry() {
  let wire = decode_hex(
    "ff000000010008f067a5502a4262b574 6f6b656e04a265ba2eff4d829058fb3f
     0f2496ba",
  );
  let (consumed, pkt) = decode_packet(&wire, 0).unwrap();
  assert_eq!(consumed, wire.len());
  let ProtectedPacket::Retry(retry) = pkt else {
    panic!("expected Retry packet");
  };
  assert!(retry.fixed_bit());
  assert_eq!(retry.unused_bits(), 0x0f);
  assert_eq!(retry.version(), VERSION_1);
  assert!(retry.dcid().is_empty());
  assert_eq!(retry.scid().as_bytes(), &decode_hex("f067a5502a4262b5"));
  assert_eq!(retry.token(), b"token");
  assert_eq!(
    retry.integrity_tag().as_slice(),
    decode_hex("04a265ba2eff4d829058fb3f0f2496ba").as_slice()
  );

  // Re-encode octet-for-octet.
  let mut out = [0u8; 64];
  let n = RetryHeader::new(
    retry.dcid(),
    retry.scid(),
    retry.token(),
    *retry.integrity_tag(),
  )
  .with_unused_bits(retry.unused_bits())
  .encode(&mut out)
  .unwrap();
  assert_eq!(&out[..n], wire.as_slice());
}

// ── RFC 9001 Appendix A.5: ChaCha20-Poly1305 Short Header ────────────────────

#[test]
fn rfc9001_appendix_a5_short_header() {
  let protected = decode_hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
  assert_eq!(protected.len(), 21);

  let (consumed, pkt) = decode_packet(&protected, 0).unwrap();
  assert_eq!(consumed, 21);
  let ProtectedPacket::Short(short) = pkt else {
    panic!("expected Short header packet");
  };
  assert!(short.fixed_bit());
  assert!(!short.spin_bit());
  assert!(short.dcid().is_empty());
  assert_eq!(short.protected_offset(), 1);
  assert_eq!(
    short.hp_sample().unwrap().as_slice(),
    decode_hex("5e5cd55c41f69080575d7999c25a5bfb").as_slice()
  );

  // Apply RFC 9001 A.5 header protection mask (aefefe7d03).
  let mask = decode_hex("aefefe7d03");
  let mut unprot = protected.clone();
  unprot[0] ^= mask[0] & 0x1f;
  let pn_len_bytes = ((unprot[0] & 0x03) + 1) as usize;
  assert_eq!(pn_len_bytes, 3);
  for i in 0..pn_len_bytes {
    unprot[short.protected_offset() + i] ^= mask[1 + i];
  }
  let expected_unprot_hdr = decode_hex("4200bff4");
  assert_eq!(&unprot[..4], expected_unprot_hdr.as_slice());

  let hdr = pkt.decode_unprotected(&unprot).unwrap();
  assert!(hdr.fixed_bit());
  assert_eq!(hdr.spin_bit(), Some(false));
  assert_eq!(hdr.reserved_bits(), 0);
  assert_eq!(hdr.key_phase(), Some(false));
  assert_eq!(hdr.pn_len(), PacketNumberLen::Three);
  assert_eq!(hdr.truncated_pn(), 49_140);
  assert_eq!(hdr.payload_offset(), 4);
  assert_eq!(hdr.payload().len(), 17); // 1 byte PING + 16 byte Poly1305 tag
  assert_eq!(
    packet_number::decode(Some(654_360_563), hdr.truncated_pn(), hdr.pn_len()),
    654_360_564
  );

  // Re-encode the unprotected short header octet-for-octet.
  let mut out = [0u8; 16];
  let written = ShortHeader::new(
    short.dcid(),
    hdr.spin_bit().unwrap(),
    hdr.key_phase().unwrap(),
    EncodedPacketNumber::new(hdr.pn_len(), hdr.truncated_pn()),
  )
  .encode(&mut out)
  .unwrap();
  assert_eq!(&out[..written.len()], expected_unprot_hdr.as_slice());

  // Unprotected payload: single PING frame (0x01).
  let frames: Vec<Frame<'_>> = decode_payload(&[0x01])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(frames, vec![Frame::Ping]);
}

#[test]
fn coalesced_rfc9001_packets_in_one_datagram() {
  let server_init = decode_hex(
    "cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
     5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
     dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
     022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
     2158407dd074ee",
  );
  let short_pkt = decode_hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
  let mut datagram = Vec::new();
  datagram.extend_from_slice(&server_init);
  datagram.extend_from_slice(&short_pkt);

  let packets: Vec<_> = decode_datagram(&datagram, 0).map(|r| r.unwrap()).collect();
  assert_eq!(packets.len(), 2);
  assert!(packets[0].is_initial());
  assert_eq!(packets[0].raw(), server_init.as_slice());
  assert!(packets[1].is_short());
  assert_eq!(packets[1].raw(), short_pkt.as_slice());
}
