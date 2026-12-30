use super::*;

#[test]
fn empty_payload_is_protocol_violation() {
  let err = decode_payload(&[]).unwrap_err();
  assert_eq!(err, FrameError::EmptyPayload);
  assert_eq!(err.to_transport(), Some(TransportError::ProtocolViolation));
}

#[test]
fn padding_runs_are_merged_and_non_minimal_padding_fails() {
  let payload = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
  let frames: std::vec::Vec<Frame<'_>> = decode_payload(&payload)
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();
  assert_eq!(frames, [Frame::Padding(3), Frame::Ping, Frame::Padding(2)]);

  // Non-minimal 2-byte encoding of PADDING (0x40 0x00) after 1 valid PADDING byte.
  let bad = [0x00, 0x40, 0x00];
  let mut iter = decode_payload(&bad).unwrap();
  assert_eq!(iter.next(), Some(Ok(Frame::Padding(1))));
  let err = iter.next().unwrap().unwrap_err();
  assert_eq!(err, FrameError::NonMinimalFrameType(0));
  assert_eq!(err.to_transport(), Some(TransportError::ProtocolViolation));
  assert!(iter.next().is_none());
}

#[test]
fn ack_ranges_validate_on_decode_and_iterate_highest_down() {
  let ranges = [
    AckRange::new(100, 105).unwrap(),
    AckRange::new(50, 50).unwrap(),
    AckRange::new(0, 10).unwrap(),
  ];
  let ecn = EcnCounts::new(3, 1, 2).unwrap();
  let mut buf = [0u8; 64];
  let n = encode_ack(42, &ranges, Some(ecn), &mut buf).unwrap();
  let (consumed, frame) = decode_frame(&buf[..n]).unwrap();
  assert_eq!(consumed, n);
  let Frame::Ack(ack) = frame else {
    panic!("expected Ack");
  };
  assert_eq!(ack.largest_acked(), 105);
  assert_eq!(ack.ack_delay(), 42);
  assert_eq!(ack.range_count(), 3);
  assert_eq!(ack.ecn(), Some(ecn));
  let decoded: std::vec::Vec<AckRange> = ack.ranges().collect();
  assert_eq!(decoded, ranges);

  // Re-encoding via Frame::encode yields identical bytes.
  let mut buf2 = [0u8; 64];
  let n2 = frame.encode(&mut buf2).unwrap();
  assert_eq!(&buf2[..n2], &buf[..n]);
}

#[test]
fn stream_and_crypto_max_data_len_boundaries() {
  // STREAM(id=0, off=0, with_length=true): fixed prefix = 1(type) + 1(id) = 2 bytes.
  assert_eq!(StreamFrame::max_data_len(0, 0, true, 0), None);
  assert_eq!(StreamFrame::max_data_len(0, 0, true, 2), None);
  assert_eq!(StreamFrame::max_data_len(0, 0, true, 3), Some(0)); // 2 + 1(len=0) + 0
  assert_eq!(StreamFrame::max_data_len(0, 0, true, 66), Some(63)); // 2 + 1 + 63 = 66
  assert_eq!(StreamFrame::max_data_len(0, 0, true, 67), Some(63)); // 64 needs 2 + 2 + 64 = 68!
  assert_eq!(StreamFrame::max_data_len(0, 0, true, 68), Some(64)); // 2 + 2 + 64 = 68

  // Verify exact fit for rooms 3..=200.
  let data = [0x42u8; 256];
  let mut out = [0u8; 256];
  for room in 3..=200 {
    let max_n = StreamFrame::max_data_len(0, 0, true, room).unwrap();
    let f = Frame::Stream(StreamFrame::new(0, 0, &data[..max_n], false).unwrap());
    let written = f.encode(&mut out[..room]).unwrap();
    assert!(written <= room);
    let over = Frame::Stream(StreamFrame::new(0, 0, &data[..max_n + 1], false).unwrap());
    assert!(matches!(
      over.encode(&mut out[..room]),
      Err(FrameError::Buffer(_))
    ));
  }

  // STREAM without length (end of packet): prefix = 2 bytes.
  assert_eq!(StreamFrame::max_data_len(0, 0, false, 1), None);
  assert_eq!(StreamFrame::max_data_len(0, 0, false, 2), Some(0));
  assert_eq!(StreamFrame::max_data_len(0, 0, false, 67), Some(65));

  // CRYPTO(off=0): prefix = 1(type) + 1(off=0) = 2 bytes.
  assert_eq!(CryptoFrame::max_data_len(0, 2), None);
  assert_eq!(CryptoFrame::max_data_len(0, 3), Some(0));
  assert_eq!(CryptoFrame::max_data_len(0, 67), Some(63));
  assert_eq!(CryptoFrame::max_data_len(0, 68), Some(64));

  // Offset near 2^62 - 1 caps max_data_len.
  assert_eq!(
    StreamFrame::max_data_len(0, varint::MAX - 5, false, 100),
    Some(5)
  );
  assert_eq!(CryptoFrame::max_data_len(varint::MAX - 3, 100), Some(3));
}

#[test]
fn classification_table_3_ack_eliciting_and_probing() {
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let ack_wire = [0x02, 0x00, 0x00, 0x00, 0x00];
  let (_, ack_frame) = decode_frame(&ack_wire).unwrap();

  let cases: &[(Frame<'_>, [bool; 4], bool, bool)] = &[
    // (frame, [Initial, Handshake, ZeroRtt, OneRtt], ack_eliciting, probing)
    (Frame::Padding(1), [true, true, true, true], false, true),
    (Frame::Ping, [true, true, true, true], true, false),
    (ack_frame, [true, true, false, true], false, false),
    (
      Frame::ResetStream(ResetStreamFrame::new(0, 0, 0).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::StopSending(StopSendingFrame::new(0, 0).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::Crypto(CryptoFrame::new(0, b"hi").unwrap()),
      [true, true, false, true],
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
      Frame::Stream(StreamFrame::new(0, 0, b"a", false).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::MaxData(MaxDataFrame::new(10).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::MaxStreamData(MaxStreamDataFrame::new(0, 10).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::MaxStreams(MaxStreamsFrame::new(StreamDir::Bidi, 1).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::DataBlocked(DataBlockedFrame::new(10).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::StreamDataBlocked(StreamDataBlockedFrame::new(0, 10).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::StreamsBlocked(StreamsBlockedFrame::new(StreamDir::Uni, 1).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::NewConnectionId(NewConnectionIdFrame::new(1, 0, cid, [0; 16]).unwrap()),
      [false, false, true, true],
      true,
      true,
    ),
    (
      Frame::RetireConnectionId(RetireConnectionIdFrame::new(0).unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
    (
      Frame::PathChallenge(PathChallengeFrame::new([1; 8])),
      [false, false, true, true],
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
      [false, false, true, true],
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
      Frame::Datagram(DatagramFrame::new(b"dg").unwrap()),
      [false, false, true, true],
      true,
      false,
    ),
  ];

  for (frame, allowed, ack_eliciting, probing) in cases {
    assert_eq!(
      frame.allowed_in(PacketType::Initial),
      allowed[0],
      "{frame:?}"
    );
    assert_eq!(
      frame.allowed_in(PacketType::Handshake),
      allowed[1],
      "{frame:?}"
    );
    assert_eq!(
      frame.allowed_in(PacketType::ZeroRtt),
      allowed[2],
      "{frame:?}"
    );
    assert_eq!(
      frame.allowed_in(PacketType::OneRtt),
      allowed[3],
      "{frame:?}"
    );
    assert_eq!(frame.is_ack_eliciting(), *ack_eliciting, "{frame:?}");
    assert_eq!(frame.is_probing(), *probing, "{frame:?}");
  }
}
