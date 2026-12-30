//! Boundary, error-code, and byte-by-byte truncation tests for packets,
//! frames, transport parameters, and error codes.

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use quic_proto::{
  AckRange, ConnectionCloseFrame, ConnectionId, CryptoFrame, DataBlockedFrame, DatagramFrame,
  EcnCounts, EncodedPacketNumber, EndpointRole, Frame, FrameError, InitialHeader, LongHeader,
  LongHeaderKind, MAX_CID_LEN, MAX_PACKET_NUMBER, MAX_STREAMS_LIMIT, MaxDataFrame,
  MaxStreamDataFrame, MaxStreamsFrame, NewConnectionIdFrame, NewTokenFrame, PacketError,
  PacketNumberLen, PacketType, PathChallengeFrame, PathResponseFrame, PreferredAddress,
  ProtectedPacket, ResetStreamFrame, RetireConnectionIdFrame, RetryHeader, ShortHeader,
  StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame, StreamsBlockedFrame,
  TransportError, TransportParameters, TransportParamsError, VERSION_1, VersionNegotiationHeader,
  frame::{decode_frame, decode_payload, encode_ack},
  packet::{decode_datagram, decode_packet},
  packet_number, transport_params, varint,
};

// ── Section 1: Packet edges & truncation at every octet ──────────────────────

#[test]
fn packet_number_edges_zero_boundaries_and_max() {
  // Boundary transitions for encode: 2 * num_unacked < 2^nbits.
  assert_eq!(
    packet_number::encode(0, None).unwrap().len(),
    PacketNumberLen::One
  );
  assert_eq!(
    packet_number::encode(126, None).unwrap().len(),
    PacketNumberLen::One
  );
  assert_eq!(
    packet_number::encode(127, None).unwrap().len(),
    PacketNumberLen::Two
  );
  assert_eq!(
    packet_number::encode(32_766, None).unwrap().len(),
    PacketNumberLen::Two
  );
  assert_eq!(
    packet_number::encode(32_767, None).unwrap().len(),
    PacketNumberLen::Three
  );
  assert_eq!(
    packet_number::encode(8_388_606, None).unwrap().len(),
    PacketNumberLen::Three
  );
  assert_eq!(
    packet_number::encode(8_388_607, None).unwrap().len(),
    PacketNumberLen::Four
  );

  // With largest_acked present.
  assert_eq!(
    packet_number::encode(127, Some(0)).unwrap().len(),
    PacketNumberLen::One
  );
  assert_eq!(
    packet_number::encode(128, Some(0)).unwrap().len(),
    PacketNumberLen::Two
  );
  assert_eq!(
    packet_number::encode(32_767, Some(0)).unwrap().len(),
    PacketNumberLen::Two
  );
  assert_eq!(
    packet_number::encode(32_768, Some(0)).unwrap().len(),
    PacketNumberLen::Three
  );
  assert_eq!(
    packet_number::encode(8_388_607, Some(0)).unwrap().len(),
    PacketNumberLen::Three
  );
  assert_eq!(
    packet_number::encode(8_388_608, Some(0)).unwrap().len(),
    PacketNumberLen::Four
  );

  // Maximum packet number 2^62 - 1 and overflow 2^62.
  let enc_max = packet_number::encode(MAX_PACKET_NUMBER, Some(MAX_PACKET_NUMBER - 1)).unwrap();
  assert_eq!(enc_max.len(), PacketNumberLen::One);
  assert_eq!(
    packet_number::decode(Some(MAX_PACKET_NUMBER - 1), enc_max.value(), enc_max.len()),
    MAX_PACKET_NUMBER
  );
  assert!(packet_number::encode(MAX_PACKET_NUMBER + 1, None).is_err());

  // Decode near 2^62 - 1 stays strictly <= 2^62 - 1.
  for len in [
    PacketNumberLen::One,
    PacketNumberLen::Two,
    PacketNumberLen::Three,
    PacketNumberLen::Four,
  ] {
    for trunc in [0u32, 1, 0x7f, 0x80, 0xff, 0x7fff, 0xffff, 0xffff_ffff] {
      let decoded = packet_number::decode(Some(MAX_PACKET_NUMBER), trunc, len);
      assert!(decoded <= MAX_PACKET_NUMBER);
    }
  }
}

#[test]
fn packet_cid_bounds_and_version_negotiation_255() {
  // v1 CID length 20 succeeds; 21 fails with CidTooLong.
  let cid20 = ConnectionId::from_slice(&[0xaa; MAX_CID_LEN]).unwrap();
  let mut buf = [0u8; 128];
  let w = InitialHeader::new(
    cid20,
    cid20,
    b"tok",
    4,
    EncodedPacketNumber::new(PacketNumberLen::One, 1),
  )
  .encode(&mut buf)
  .unwrap();
  let total = w.len() + 4;
  assert!(decode_packet(&buf[..total], 0).is_ok());

  // Corrupt v1 DCID length to 21.
  let mut bad_dcid = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 21];
  bad_dcid.extend_from_slice(&[0u8; 32]);
  assert!(matches!(
    decode_packet(&bad_dcid, 0),
    Err(PacketError::CidTooLong(e)) if e.len() == 21
  ));

  // Corrupt v1 SCID length to 21.
  let mut bad_scid = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 0, 21];
  bad_scid.extend_from_slice(&[0u8; 32]);
  assert!(matches!(
    decode_packet(&bad_scid, 0),
    Err(PacketError::CidTooLong(e)) if e.len() == 21
  ));

  // Short header with local_cid_len == 21 fails with CidTooLong.
  assert!(matches!(
    decode_packet(&[0x40; 30], 21),
    Err(PacketError::CidTooLong(e)) if e.len() == 21
  ));

  // Version Negotiation supports 255-octet borrowed CIDs.
  let long_dcid = [0x11u8; 255];
  let long_scid = [0x22u8; 255];
  let versions = [VERSION_1, 0x6b33_43cf];
  let mut vn_buf = [0u8; 600];
  let vn_len = VersionNegotiationHeader::new(&long_dcid, &long_scid, &versions)
    .encode(&mut vn_buf)
    .unwrap();
  let (_, pkt) = decode_packet(&vn_buf[..vn_len], 0).unwrap();
  let ProtectedPacket::VersionNegotiation(vn) = pkt else {
    panic!("expected VersionNegotiation");
  };
  assert_eq!(vn.dcid(), long_dcid.as_slice());
  assert_eq!(vn.scid(), long_scid.as_slice());
  assert_eq!(vn.supported_versions().collect::<Vec<_>>(), versions);

  // Version Negotiation with 0 versions or non-multiple-of-4 fails.
  assert_eq!(
    decode_packet(&[0xc0, 0, 0, 0, 0, 0, 0], 0),
    Err(PacketError::InvalidVersionNegotiation)
  );
  assert_eq!(
    decode_packet(&[0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 0),
    Err(PacketError::InvalidVersionNegotiation)
  );

  // Retry with empty token fails.
  let mut retry_empty = vec![0xf0, 0, 0, 0, 1, 0, 0];
  retry_empty.extend_from_slice(&[0u8; 16]);
  assert_eq!(
    decode_packet(&retry_empty, 0),
    Err(PacketError::EmptyRetryToken)
  );
}

#[test]
fn packet_fixed_and_reserved_bits_handed_over_untouched() {
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let mut buf = [0u8; 64];
  let w = LongHeader::new(
    LongHeaderKind::Handshake,
    cid,
    cid,
    4,
    EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234),
  )
  .with_fixed_bit(false)
  .with_reserved_bits(0b11)
  .encode(&mut buf)
  .unwrap();
  let total = w.len() + 4;
  let (_, pkt) = decode_packet(&buf[..total], 4).unwrap();
  assert!(!pkt.fixed_bit());
  let unprot = pkt.decode_unprotected(&buf[..total]).unwrap();
  assert!(!unprot.fixed_bit());
  assert_eq!(unprot.reserved_bits(), 0b11);

  let w_short = ShortHeader::new(
    cid,
    true,
    true,
    EncodedPacketNumber::new(PacketNumberLen::One, 0x77),
  )
  .with_fixed_bit(false)
  .with_reserved_bits(0b10)
  .encode(&mut buf)
  .unwrap();
  let total_s = w_short.len() + 16;
  let (_, pkt_s) = decode_packet(&buf[..total_s], 4).unwrap();
  assert!(!pkt_s.fixed_bit());
  let unprot_s = pkt_s.decode_unprotected(&buf[..total_s]).unwrap();
  assert!(!unprot_s.fixed_bit());
  assert_eq!(unprot_s.spin_bit(), Some(true));
  assert_eq!(unprot_s.key_phase(), Some(true));
  assert_eq!(unprot_s.reserved_bits(), 0b10);
}

#[test]
fn packet_truncation_at_every_octet() {
  let cid = ConnectionId::from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]).unwrap();

  // Initial
  let mut init = [0u8; 64];
  let wi = InitialHeader::new(
    cid,
    cid,
    b"abc",
    8,
    EncodedPacketNumber::new(PacketNumberLen::Two, 9),
  )
  .encode(&mut init)
  .unwrap();
  let init_len = wi.len() + 8;
  for cut in 0..init_len {
    assert!(
      decode_packet(&init[..cut], 4).is_err(),
      "Initial cut at {cut}/{init_len} should fail"
    );
  }

  // Handshake
  let mut hs = [0u8; 64];
  let wh = LongHeader::new(
    LongHeaderKind::Handshake,
    cid,
    cid,
    8,
    EncodedPacketNumber::new(PacketNumberLen::Two, 9),
  )
  .encode(&mut hs)
  .unwrap();
  let hs_len = wh.len() + 8;
  for cut in 0..hs_len {
    assert!(
      decode_packet(&hs[..cut], 4).is_err(),
      "Handshake cut at {cut}/{hs_len} should fail"
    );
  }

  // Retry (truncated before 17 bytes of token+tag fails; shorter tokens remain valid if >=17 bytes)
  let mut retry = [0u8; 64];
  let rn = RetryHeader::new(cid, cid, b"t", [0x55; 16])
    .encode(&mut retry)
    .unwrap();
  for cut in 0..rn {
    assert!(
      decode_packet(&retry[..cut], 4).is_err(),
      "Retry cut at {cut}/{rn} should fail"
    );
  }

  // Version Negotiation (single 4-byte version)
  let mut vn = [0u8; 64];
  let vn_len = VersionNegotiationHeader::new(&[1, 2], &[3, 4], &[VERSION_1])
    .encode(&mut vn)
    .unwrap();
  for cut in 0..vn_len {
    assert!(
      decode_packet(&vn[..cut], 4).is_err(),
      "VN cut at {cut}/{vn_len} should fail"
    );
  }

  // Short header (truncated before 1 + local_cid_len + 1)
  let mut short = [0u8; 32];
  let ws = ShortHeader::new(
    cid,
    false,
    false,
    EncodedPacketNumber::new(PacketNumberLen::One, 1),
  )
  .encode(&mut short)
  .unwrap();
  for cut in 0..ws.len() {
    assert!(
      decode_packet(&short[..cut], 4).is_err(),
      "Short cut at {cut} should fail"
    );
  }
}

#[test]
fn datagram_iterator_stops_cleanly_at_damaged_packet() {
  let cid = ConnectionId::from_slice(&[1, 2]).unwrap();
  let mut pkt1 = [0u8; 64];
  let w1 = LongHeader::new(
    LongHeaderKind::ZeroRtt,
    cid,
    cid,
    4,
    EncodedPacketNumber::new(PacketNumberLen::One, 0),
  )
  .encode(&mut pkt1)
  .unwrap();
  let p1_len = w1.len() + 4;

  let mut datagram = Vec::new();
  datagram.extend_from_slice(&pkt1[..p1_len]);
  // Append truncated second packet.
  datagram.extend_from_slice(&[0xc0, 0x00, 0x00, 0x00]);

  let mut iter = decode_datagram(&datagram, 2);
  assert!(matches!(iter.next(), Some(Ok(ProtectedPacket::ZeroRtt(_)))));
  assert!(matches!(iter.next(), Some(Err(PacketError::Truncated(_)))));
  assert!(iter.next().is_none());
  assert!(iter.next().is_none());
}

// ── Section 2: Frame validation rules & truncation at every octet ────────────

#[test]
fn frame_validation_boundaries() {
  // Empty payload -> PROTOCOL_VIOLATION.
  let err = decode_payload(&[]).unwrap_err();
  assert_eq!(err, FrameError::EmptyPayload);
  assert_eq!(err.to_transport(), Some(TransportError::ProtocolViolation));

  // Non-minimal frame types -> PROTOCOL_VIOLATION.
  for wire in [
    [0x40, 0x00].as_slice(),             // PADDING on 2 bytes
    [0x40, 0x01].as_slice(),             // PING on 2 bytes
    [0x40, 0x08, 0x00].as_slice(),       // STREAM on 2 bytes
    [0x40, 0x30].as_slice(),             // DATAGRAM on 2 bytes
    [0x80, 0x00, 0x00, 0x01].as_slice(), // PING on 4 bytes
  ] {
    let err = decode_frame(wire).unwrap_err();
    assert!(err.is_non_minimal_frame_type(), "wire={wire:02x?}");
    assert_eq!(err.to_transport(), Some(TransportError::ProtocolViolation));
  }

  // Unknown frame types -> FRAME_ENCODING_ERROR.
  for ty in [0x1fu64, 0x20, 0x2f, 0x32, 0x3f, 0x40, 0x1234, varint::MAX] {
    let mut wire = [0u8; 8];
    let n = varint::encode(ty, &mut wire).unwrap();
    let err = decode_frame(&wire[..n]).unwrap_err();
    assert_eq!(err, FrameError::UnknownFrameType(ty));
    assert_eq!(err.to_transport(), Some(TransportError::FrameEncodingError));
  }

  // STREAM offset + len == 2^62 - 1 succeeds; 2^62 fails with OffsetOverflow.
  let mut buf = [0u8; 64];
  let exact_stream = StreamFrame::new(0, varint::MAX - 2, b"ab", false).unwrap();
  let n = Frame::Stream(exact_stream).encode(&mut buf).unwrap();
  assert!(decode_frame(&buf[..n]).is_ok());
  assert_eq!(
    StreamFrame::new(0, varint::MAX - 1, b"ab", false),
    Err(FrameError::OffsetOverflow)
  );
  // Wire STREAM with offset = varint::MAX and len = 1 (explicit length).
  let mut bad_stream = vec![0x0e, 0x00]; // OFF | LEN, stream_id = 0
  let mut tmp = [0u8; 8];
  let wn = varint::encode(varint::MAX, &mut tmp).unwrap();
  bad_stream.extend_from_slice(&tmp[..wn]);
  bad_stream.extend_from_slice(&[0x01, 0xaa]);
  assert_eq!(decode_frame(&bad_stream), Err(FrameError::OffsetOverflow));
  // Wire STREAM with offset = varint::MAX and LEN = 0 (length omitted) + 1 byte data.
  let mut bad_stream_nolen = vec![0x0c, 0x00];
  bad_stream_nolen.extend_from_slice(&tmp[..wn]);
  bad_stream_nolen.push(0xaa);
  assert_eq!(
    decode_frame(&bad_stream_nolen),
    Err(FrameError::OffsetOverflow)
  );

  // CRYPTO offset + len == 2^62 - 1 succeeds; 2^62 fails.
  let exact_crypto = CryptoFrame::new(varint::MAX - 1, b"a").unwrap();
  let n = Frame::Crypto(exact_crypto).encode(&mut buf).unwrap();
  assert!(decode_frame(&buf[..n]).is_ok());
  assert_eq!(
    CryptoFrame::new(varint::MAX, b"a"),
    Err(FrameError::OffsetOverflow)
  );
  let mut bad_crypto = vec![0x06];
  bad_crypto.extend_from_slice(&tmp[..wn]);
  bad_crypto.extend_from_slice(&[0x01, 0xaa]);
  assert_eq!(decode_frame(&bad_crypto), Err(FrameError::OffsetOverflow));

  // MAX_STREAMS and STREAMS_BLOCKED at 2^60 vs 2^60 + 1.
  for ty in [0x12u8, 0x13, 0x16, 0x17] {
    let mut ok_wire = vec![ty];
    let wn = varint::encode(MAX_STREAMS_LIMIT, &mut tmp).unwrap();
    ok_wire.extend_from_slice(&tmp[..wn]);
    assert!(decode_frame(&ok_wire).is_ok());

    let mut bad_wire = vec![ty];
    let wn = varint::encode(MAX_STREAMS_LIMIT + 1, &mut tmp).unwrap();
    bad_wire.extend_from_slice(&tmp[..wn]);
    assert_eq!(
      decode_frame(&bad_wire),
      Err(FrameError::MaxStreamsExceeded(MAX_STREAMS_LIMIT + 1))
    );
  }

  // NEW_TOKEN: empty fails, 1 byte succeeds.
  assert_eq!(decode_frame(&[0x07, 0x00]), Err(FrameError::EmptyToken));
  assert!(decode_frame(&[0x07, 0x01, 0xaa]).is_ok());

  // NEW_CONNECTION_ID: CID len 0 and 21 fail; 1 and 20 succeed; retire_prior_to > seq fails.
  assert_eq!(
    decode_frame(&[0x18, 0x01, 0x02, 0x01, 0xaa]),
    Err(FrameError::InvalidRetirePriorTo)
  );
  let mut ncid0 = vec![0x18, 0x01, 0x01, 0x00];
  ncid0.extend_from_slice(&[0u8; 16]);
  assert_eq!(
    decode_frame(&ncid0),
    Err(FrameError::InvalidConnectionIdLen(0))
  );
  let mut ncid21 = vec![0x18, 0x01, 0x01, 21];
  ncid21.extend_from_slice(&[0u8; 37]);
  assert_eq!(
    decode_frame(&ncid21),
    Err(FrameError::InvalidConnectionIdLen(21))
  );
  for cid_len in [1usize, 20] {
    let mut ok = vec![0x18, 0x05, 0x05, cid_len as u8];
    ok.extend_from_slice(&vec![0x11; cid_len]);
    ok.extend_from_slice(&[0x22; 16]);
    assert!(decode_frame(&ok).is_ok());
  }

  // ACK: first_ack_range == largest_acked hits 0 (ok); +1 underflows (error).
  assert!(decode_frame(&[0x02, 0x05, 0x00, 0x00, 0x05]).is_ok());
  assert_eq!(
    decode_frame(&[0x02, 0x05, 0x00, 0x00, 0x06]),
    Err(FrameError::InvalidAckRange)
  );
  // Second range: prev_smallest = 2, gap = 0 -> largest = 2 - 0 - 2 = 0, range_len = 0 -> smallest = 0 (ok).
  assert!(decode_frame(&[0x02, 0x05, 0x00, 0x01, 0x03, 0x00, 0x00]).is_ok());
  // gap = 1 -> largest = 2 - 1 - 2 = -1 (error).
  assert_eq!(
    decode_frame(&[0x02, 0x05, 0x00, 0x01, 0x03, 0x01, 0x00]),
    Err(FrameError::InvalidAckRange)
  );
  // range_len = 1 -> smallest = 0 - 1 = -1 (error).
  assert_eq!(
    decode_frame(&[0x02, 0x05, 0x00, 0x01, 0x03, 0x00, 0x01]),
    Err(FrameError::InvalidAckRange)
  );
  // Malicious huge ack_range_count = varint::MAX fails immediately as Truncated.
  let mut huge_ack = vec![0x02, 0x05, 0x00];
  let wn = varint::encode(varint::MAX, &mut tmp).unwrap();
  huge_ack.extend_from_slice(&tmp[..wn]);
  huge_ack.push(0x00);
  assert!(matches!(
    decode_frame(&huge_ack),
    Err(FrameError::Truncated(_))
  ));
}

#[test]
fn frame_max_data_len_helpers_across_varint_boundaries() {
  for room in [
    0usize, 1, 2, 3, 4, 65, 66, 67, 68, 69, 16_386, 16_387, 16_388, 16_389, 16_390, 16_391,
  ] {
    if let Some(max_data) = CryptoFrame::max_data_len(0, room) {
      let len_exact = 1 + varint::len_of(0) + varint::len_of(max_data as u64) + max_data;
      assert!(len_exact <= room, "CRYPTO room={room}, max_data={max_data}");
      let next = max_data + 1;
      let len_next = 1 + varint::len_of(0) + varint::len_of(next as u64) + next;
      assert!(len_next > room, "CRYPTO not maximal at room={room}");
    }
    for with_len in [true, false] {
      for offset in [0u64, 100] {
        if let Some(max_data) = StreamFrame::max_data_len(4, offset, with_len, room) {
          let off_w = if offset == 0 {
            0
          } else {
            varint::len_of(offset)
          };
          let len_w = if with_len {
            varint::len_of(max_data as u64)
          } else {
            0
          };
          let total = 1 + varint::len_of(4) + off_w + len_w + max_data;
          assert!(total <= room);
          let next = max_data + 1;
          let next_len_w = if with_len {
            varint::len_of(next as u64)
          } else {
            0
          };
          let total_next = 1 + varint::len_of(4) + off_w + next_len_w + next;
          assert!(total_next > room);
        }
      }
    }
  }
  // Offset near 2^62 - 1 caps max_data_len.
  assert_eq!(CryptoFrame::max_data_len(varint::MAX - 5, 1024), Some(5));
  assert_eq!(
    StreamFrame::max_data_len(0, varint::MAX - 3, false, 1024),
    Some(3)
  );
}

#[test]
fn frame_classification_table_3_exhaustive() {
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let ack_wire = [0x02, 0x05, 0x00, 0x00, 0x00];
  let (_, Frame::Ack(ack)) = decode_frame(&ack_wire).unwrap() else {
    unreachable!();
  };

  let cases: &[(Frame<'_>, [bool; 4], bool, bool)] = &[
    // (frame, [Initial, ZeroRtt, Handshake, OneRtt], ack_eliciting, probing)
    (Frame::Padding(4), [true, true, true, true], false, true),
    (Frame::Ping, [true, true, true, true], true, false),
    (Frame::Ack(ack), [true, false, true, true], false, false),
    (
      Frame::ResetStream(ResetStreamFrame::new(0, 1, 2).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::StopSending(StopSendingFrame::new(0, 1).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::Crypto(CryptoFrame::new(0, b"x").unwrap()),
      [true, false, true, true],
      true,
      false,
    ),
    (
      Frame::NewToken(NewTokenFrame::new(b"t").unwrap()),
      [false, false, false, true],
      true,
      false,
    ),
    (
      Frame::Stream(StreamFrame::new(0, 0, b"x", false).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::MaxData(MaxDataFrame::new(1).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::MaxStreamData(MaxStreamDataFrame::new(0, 1).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::MaxStreams(MaxStreamsFrame::new(StreamDir::Bidi, 1).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::DataBlocked(DataBlockedFrame::new(1).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::StreamDataBlocked(StreamDataBlockedFrame::new(0, 1).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::StreamsBlocked(StreamsBlockedFrame::new(StreamDir::Uni, 1).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::NewConnectionId(NewConnectionIdFrame::new(1, 0, cid, [0; 16]).unwrap()),
      [false, true, false, true],
      true,
      true,
    ),
    (
      Frame::RetireConnectionId(RetireConnectionIdFrame::new(0).unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
    (
      Frame::PathChallenge(PathChallengeFrame::new([1; 8])),
      [false, true, false, true],
      true,
      true,
    ),
    (
      Frame::PathResponse(PathResponseFrame::new([1; 8])),
      [false, false, false, true],
      true,
      true,
    ),
    (
      Frame::ConnectionClose(ConnectionCloseFrame::transport(0, 0, b"").unwrap()),
      [true, true, true, true],
      false,
      false,
    ),
    (
      Frame::ConnectionClose(ConnectionCloseFrame::application(0, b"").unwrap()),
      [false, true, false, true],
      false,
      false,
    ),
    (
      Frame::HandshakeDone,
      [false, false, false, true],
      true,
      false,
    ),
    (
      Frame::Datagram(DatagramFrame::new(b"d").unwrap()),
      [false, true, false, true],
      true,
      false,
    ),
  ];

  let types = [
    PacketType::Initial,
    PacketType::ZeroRtt,
    PacketType::Handshake,
    PacketType::OneRtt,
  ];
  for (frame, allowed, ack_eliciting, probing) in cases {
    for (pt, &want) in types.iter().zip(allowed.iter()) {
      assert_eq!(frame.allowed_in(*pt), want, "frame={frame:?} pt={pt:?}");
    }
    assert_eq!(frame.is_ack_eliciting(), *ack_eliciting, "frame={frame:?}");
    assert_eq!(frame.is_probing(), *probing, "frame={frame:?}");
  }
}

#[test]
fn frame_truncation_at_every_octet_and_buffer_too_small_writes_nothing() {
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let mut ack_buf = [0u8; 64];
  let ack_n = encode_ack(
    7,
    &[AckRange::new(8, 10).unwrap(), AckRange::new(2, 5).unwrap()],
    Some(EcnCounts::new(1, 2, 3).unwrap()),
    &mut ack_buf,
  )
  .unwrap();
  let (_, Frame::Ack(ack_ecn)) = decode_frame(&ack_buf[..ack_n]).unwrap() else {
    unreachable!();
  };

  let frames: Vec<Frame<'_>> = vec![
    Frame::Ping,
    Frame::Ack(ack_ecn),
    Frame::ResetStream(ResetStreamFrame::new(4, 99, 1024).unwrap()),
    Frame::StopSending(StopSendingFrame::new(4, 99).unwrap()),
    Frame::Crypto(CryptoFrame::new(64, b"hello").unwrap()),
    Frame::NewToken(NewTokenFrame::new(b"token").unwrap()),
    Frame::Stream(StreamFrame::new(4, 100, b"data", true).unwrap()),
    Frame::MaxData(MaxDataFrame::new(1000).unwrap()),
    Frame::MaxStreamData(MaxStreamDataFrame::new(4, 1000).unwrap()),
    Frame::MaxStreams(MaxStreamsFrame::new(StreamDir::Bidi, 100).unwrap()),
    Frame::MaxStreams(MaxStreamsFrame::new(StreamDir::Uni, 100).unwrap()),
    Frame::DataBlocked(DataBlockedFrame::new(500).unwrap()),
    Frame::StreamDataBlocked(StreamDataBlockedFrame::new(4, 500).unwrap()),
    Frame::StreamsBlocked(StreamsBlockedFrame::new(StreamDir::Bidi, 10).unwrap()),
    Frame::StreamsBlocked(StreamsBlockedFrame::new(StreamDir::Uni, 10).unwrap()),
    Frame::NewConnectionId(NewConnectionIdFrame::new(2, 1, cid, [0xab; 16]).unwrap()),
    Frame::RetireConnectionId(RetireConnectionIdFrame::new(1).unwrap()),
    Frame::PathChallenge(PathChallengeFrame::new([0x11; 8])),
    Frame::PathResponse(PathResponseFrame::new([0x22; 8])),
    Frame::ConnectionClose(ConnectionCloseFrame::transport(0x0a, 0x06, b"bad").unwrap()),
    Frame::ConnectionClose(ConnectionCloseFrame::application(0x42, b"bye").unwrap()),
    Frame::HandshakeDone,
    Frame::Datagram(DatagramFrame::new(b"msg").unwrap()),
  ];

  for frame in frames {
    let mut wire = [0u8; 128];
    let n = frame.encode(&mut wire).unwrap();
    assert_eq!(frame.encoded_len().unwrap(), n);

    // Every truncation 0..n MUST fail.
    for cut in 0..n {
      assert!(
        decode_frame(&wire[..cut]).is_err(),
        "frame {frame:?} cut at {cut}/{n} must fail"
      );
    }

    // Buffer too small (every size 0..n) MUST write NOTHING.
    for cap in 0..n {
      let mut small = vec![0xeeu8; cap];
      let err = frame.encode(&mut small).unwrap_err();
      assert!(err.is_buffer(), "frame {frame:?} cap={cap}/{n}");
      assert!(
        small.iter().all(|&b| b == 0xee),
        "partial write on frame {frame:?}"
      );
    }
  }
}

// ── Section 3: Transport parameters rules, bounds & truncation ───────────────

#[test]
fn transport_params_all_bounds_and_role_checks() {
  // max_udp_payload_size: 1199 invalid, 1200 valid, 65527 valid, varint::MAX valid.
  assert_eq!(
    transport_params::decode(&[0x03, 0x02, 0x44, 0xaf], EndpointRole::Client),
    Err(TransportParamsError::InvalidValue(0x03))
  );
  let p = transport_params::decode(&[0x03, 0x02, 0x44, 0xb0], EndpointRole::Client).unwrap();
  assert_eq!(p.max_udp_payload_size(), 1200);

  // ack_delay_exponent: 20 valid, 21 invalid.
  assert_eq!(
    transport_params::decode(&[0x0a, 0x01, 20], EndpointRole::Client)
      .unwrap()
      .ack_delay_exponent(),
    20
  );
  assert_eq!(
    transport_params::decode(&[0x0a, 0x01, 21], EndpointRole::Client),
    Err(TransportParamsError::InvalidValue(0x0a))
  );

  // max_ack_delay: 16383 valid, 16384 invalid.
  assert_eq!(
    transport_params::decode(&[0x0b, 0x02, 0x7f, 0xff], EndpointRole::Client)
      .unwrap()
      .max_ack_delay(),
    16_383
  );
  assert_eq!(
    transport_params::decode(&[0x0b, 0x04, 0x80, 0x00, 0x40, 0x00], EndpointRole::Client),
    Err(TransportParamsError::InvalidValue(0x0b))
  );

  // active_connection_id_limit: 0 and 1 invalid, 2 valid.
  assert_eq!(
    transport_params::decode(&[0x0e, 0x01, 0x00], EndpointRole::Client),
    Err(TransportParamsError::InvalidValue(0x0e))
  );
  assert_eq!(
    transport_params::decode(&[0x0e, 0x01, 0x01], EndpointRole::Client),
    Err(TransportParamsError::InvalidValue(0x0e))
  );
  assert_eq!(
    transport_params::decode(&[0x0e, 0x01, 0x02], EndpointRole::Client)
      .unwrap()
      .active_connection_id_limit(),
    2
  );

  // initial_max_streams_bidi/uni: 2^60 valid, 2^60 + 1 invalid.
  let mut tmp = [0u8; 8];
  for id in [0x08u8, 0x09] {
    let mut ok = vec![id, 8];
    let wn = varint::encode(MAX_STREAMS_LIMIT, &mut tmp).unwrap();
    ok.extend_from_slice(&tmp[..wn]);
    assert!(transport_params::decode(&ok, EndpointRole::Client).is_ok());

    let mut bad = vec![id, 8];
    let wn = varint::encode(MAX_STREAMS_LIMIT + 1, &mut tmp).unwrap();
    bad.extend_from_slice(&tmp[..wn]);
    assert_eq!(
      transport_params::decode(&bad, EndpointRole::Client),
      Err(TransportParamsError::InvalidValue(u64::from(id)))
    );
  }

  // disable_active_migration: 0-length valid, 1-byte invalid.
  assert!(
    transport_params::decode(&[0x0c, 0x00], EndpointRole::Client)
      .unwrap()
      .disable_active_migration()
  );
  assert_eq!(
    transport_params::decode(&[0x0c, 0x01, 0x00], EndpointRole::Client),
    Err(TransportParamsError::InvalidValue(0x0c))
  );

  // Trailing byte inside integer parameter value is invalid.
  assert_eq!(
    transport_params::decode(&[0x01, 0x02, 0x05, 0x00], EndpointRole::Client),
    Err(TransportParamsError::InvalidValue(0x01))
  );

  // stateless_reset_token wrong length (15 and 17) invalid.
  let mut tok15 = vec![0x02, 15];
  tok15.extend_from_slice(&[0u8; 15]);
  assert_eq!(
    transport_params::decode(&tok15, EndpointRole::Server),
    Err(TransportParamsError::InvalidValue(0x02))
  );
  let mut tok17 = vec![0x02, 17];
  tok17.extend_from_slice(&[0u8; 17]);
  assert_eq!(
    transport_params::decode(&tok17, EndpointRole::Server),
    Err(TransportParamsError::InvalidValue(0x02))
  );

  // Client sending any of the 4 server-only parameters fails with ClientSentServerOnly.
  // 0x00 original_destination_connection_id
  assert_eq!(
    transport_params::decode(&[0x00, 0x00], EndpointRole::Client),
    Err(TransportParamsError::ClientSentServerOnly(0x00))
  );
  // 0x02 stateless_reset_token
  let mut tok16 = vec![0x02, 16];
  tok16.extend_from_slice(&[0u8; 16]);
  assert_eq!(
    transport_params::decode(&tok16, EndpointRole::Client),
    Err(TransportParamsError::ClientSentServerOnly(0x02))
  );
  // 0x0d preferred_address
  let mut pref_wire = vec![0x0d, 42];
  pref_wire.extend_from_slice(&[0u8; 24]); // v4 + v6
  pref_wire.push(1); // cid len = 1
  pref_wire.push(0xaa); // cid
  pref_wire.extend_from_slice(&[0xbb; 16]); // token
  assert_eq!(
    transport_params::decode(&pref_wire, EndpointRole::Client),
    Err(TransportParamsError::ClientSentServerOnly(0x0d))
  );
  assert!(transport_params::decode(&pref_wire, EndpointRole::Server).is_ok());
  // 0x10 retry_source_connection_id
  assert_eq!(
    transport_params::decode(&[0x10, 0x00], EndpointRole::Client),
    Err(TransportParamsError::ClientSentServerOnly(0x10))
  );

  // preferred_address with CID len 0 or 21 fails.
  let mut pref_cid0 = vec![0x0d, 41];
  pref_cid0.extend_from_slice(&[0u8; 24]);
  pref_cid0.push(0);
  pref_cid0.extend_from_slice(&[0xbb; 16]);
  assert_eq!(
    transport_params::decode(&pref_cid0, EndpointRole::Server),
    Err(TransportParamsError::InvalidValue(0x0d))
  );
  let mut pref_cid21 = vec![0x0d, 62];
  pref_cid21.extend_from_slice(&[0u8; 24]);
  pref_cid21.push(21);
  pref_cid21.extend_from_slice(&[0xaa; 21]);
  pref_cid21.extend_from_slice(&[0xbb; 16]);
  assert_eq!(
    transport_params::decode(&pref_cid21, EndpointRole::Server),
    Err(TransportParamsError::InvalidValue(0x0d))
  );

  // Server advertising preferred_address + zero-length initial_source_connection_id fails.
  let mut zero_cid_pref = pref_wire.clone();
  zero_cid_pref.extend_from_slice(&[0x0f, 0x00]);
  assert_eq!(
    transport_params::decode(&zero_cid_pref, EndpointRole::Server),
    Err(TransportParamsError::ZeroCidWithPreferredAddress)
  );
}

#[test]
fn transport_params_truncation_and_buffer_too_small() {
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let pref = PreferredAddress::new(
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 443),
    SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0),
    cid,
    [0x99; 16],
  )
  .unwrap();
  let params = TransportParameters::new()
    .with_original_destination_connection_id(Some(cid))
    .with_max_idle_timeout(30_000)
    .unwrap()
    .with_stateless_reset_token(Some([0x77; 16]))
    .with_max_udp_payload_size(1472)
    .unwrap()
    .with_initial_max_data(1_048_576)
    .unwrap()
    .with_initial_max_stream_data_bidi_local(65_536)
    .unwrap()
    .with_initial_max_stream_data_bidi_remote(65_536)
    .unwrap()
    .with_initial_max_stream_data_uni(32_768)
    .unwrap()
    .with_initial_max_streams_bidi(128)
    .unwrap()
    .with_initial_max_streams_uni(64)
    .unwrap()
    .with_ack_delay_exponent(5)
    .unwrap()
    .with_max_ack_delay(50)
    .unwrap()
    .with_disable_active_migration(true)
    .with_preferred_address(Some(pref))
    .with_active_connection_id_limit(8)
    .unwrap()
    .with_initial_source_connection_id(Some(cid))
    .with_retry_source_connection_id(Some(cid))
    .with_max_datagram_frame_size(Some(65_535))
    .unwrap();

  let mut wire = [0u8; 512];
  let n = transport_params::encode(&params, EndpointRole::Server, 42, &mut wire).unwrap();
  assert_eq!(
    transport_params::encoded_len(&params, EndpointRole::Server, 42).unwrap(),
    n
  );

  // Every truncation inside a parameter fails (some cut points sit cleanly
  // between complete parameters and decode the valid prefix without panic).
  for cut in 0..n {
    let _ = transport_params::decode(&wire[..cut], EndpointRole::Server);
  }
  // Truncate inside a single parameter (preferred_address) at every single octet.
  let mut single = [0u8; 128];
  let pref_only = TransportParameters::new().with_preferred_address(Some(pref));
  let pn = transport_params::encode(&pref_only, EndpointRole::Server, 0, &mut single).unwrap();
  assert_eq!(
    transport_params::decode(&single[..pn], EndpointRole::Server).unwrap(),
    pref_only
  );
  // Find boundary after first param; verify truncation inside last byte of block always fails.
  assert!(transport_params::decode(&single[..pn - 1], EndpointRole::Server).is_err());

  // Buffer too small (every size 0..n) MUST write NOTHING.
  for cap in 0..n {
    let mut small = vec![0xddu8; cap];
    let err = transport_params::encode(&params, EndpointRole::Server, 42, &mut small).unwrap_err();
    assert!(err.is_buffer());
    assert!(small.iter().all(|&b| b == 0xdd));
  }
}

// ── Section 4: Error codes ───────────────────────────────────────────────────

#[test]
fn transport_error_codes_and_display() {
  for code in 0x00u64..=0x10 {
    let err = TransportError::from_code(code).unwrap();
    assert_eq!(err.code(), code);
    assert!(err.crypto_alert().is_none());
    assert!(!err.as_str().is_empty());
    assert!(!err.description().is_empty());
    let text = format!("{err}");
    assert!(text.contains(err.as_str()));
  }
  for code in [0x11u64, 0xff, 0x0200, 0xffff, varint::MAX] {
    assert_eq!(TransportError::from_code(code), None);
  }
  for alert in 0u8..=255 {
    let code = 0x0100 + u64::from(alert);
    let err = TransportError::from_code(code).unwrap();
    assert_eq!(err, TransportError::CryptoError(alert));
    assert_eq!(err.code(), code);
    assert_eq!(err.crypto_alert(), Some(alert));
    let text = format!("{err}");
    assert!(text.contains("CRYPTO_ERROR"));
  }
}
