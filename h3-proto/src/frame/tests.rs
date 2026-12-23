use super::*;

#[test]
fn encode_decode_header() {
  // DATA frame with a 5-byte payload: type=0x00, len=0x05.
  let mut buf = [0u8; 16];
  let n = encode_header(FrameType::Data, 5, &mut buf).unwrap();
  assert_eq!(&buf[..n], &[0x00, 0x05]);
  let (consumed, hdr) = decode_header(&buf[..n]).unwrap();
  assert_eq!(consumed, 2);
  assert_eq!(hdr.kind(), FrameKind::Data);
  assert_eq!(hdr.length(), 5);
}

#[test]
fn settings_and_headers_types() {
  let mut buf = [0u8; 16];
  let n = encode_header(FrameType::Settings, 0, &mut buf).unwrap();
  assert_eq!(
    decode_header(&buf[..n]).unwrap().1.kind(),
    FrameKind::Settings
  );
  let n = encode_header(FrameType::Headers, 3, &mut buf).unwrap();
  assert_eq!(
    decode_header(&buf[..n]).unwrap().1.kind(),
    FrameKind::Headers
  );
}

#[test]
fn grease_decodes_as_unknown() {
  // GREASE type 0x21 (= 0x1f*0 + 0x21), length 0: an unknown extension.
  let (_, hdr) = decode_header(&[0x21, 0x00]).unwrap();
  assert_eq!(hdr.kind(), FrameKind::Unknown);
  assert!(hdr.kind().is_unknown());
}

#[test]
fn known_control_frames_decode_to_their_kind() {
  // CANCEL_PUSH (0x03), GOAWAY (0x07), MAX_PUSH_ID (0x0d), PUSH_PROMISE (0x05)
  // each decode to their own distinct kind rather than a shared catch-all.
  assert_eq!(
    decode_header(&[0x03, 0x00]).unwrap().1.kind(),
    FrameKind::CancelPush
  );
  assert_eq!(
    decode_header(&[0x07, 0x00]).unwrap().1.kind(),
    FrameKind::GoAway
  );
  assert_eq!(
    decode_header(&[0x0d, 0x00]).unwrap().1.kind(),
    FrameKind::MaxPushId
  );
  assert_eq!(
    decode_header(&[0x05, 0x00]).unwrap().1.kind(),
    FrameKind::PushPromise
  );
}

#[test]
fn http2_reserved_frame_types_decode_as_reserved() {
  // The HTTP/2-reserved frame types (RFC 9114 §7.2.8): 0x02, 0x06, 0x08, 0x09.
  for ty in [0x02u8, 0x06, 0x08, 0x09] {
    let (_, hdr) = decode_header(&[ty, 0x00]).unwrap();
    assert_eq!(hdr.kind(), FrameKind::Reserved, "type {ty:#x}");
    assert!(hdr.kind().is_reserved());
  }
}

#[test]
fn frame_kind_as_str() {
  assert_eq!(FrameKind::Data.as_str(), "DATA");
  assert_eq!(FrameKind::Reserved.as_str(), "RESERVED");
  assert_eq!(FrameKind::GoAway.as_str(), "GOAWAY");
  assert_eq!(FrameKind::Unknown.as_str(), "UNKNOWN");
}

#[test]
fn decode_header_truncated() {
  assert!(matches!(decode_header(&[]), Err(FrameError::Truncated(_))));
  assert!(matches!(
    decode_header(&[0x00]),
    Err(FrameError::Truncated(_))
  )); // type but no length
}

#[test]
fn multi_byte_length_roundtrips() {
  // length 16384 needs a 4-byte varint; type DATA needs 1 → 5-byte header.
  let mut buf = [0u8; 16];
  let n = encode_header(FrameType::Data, 16384, &mut buf).unwrap();
  assert_eq!(n, 5);
  let (consumed, hdr) = decode_header(&buf[..n]).unwrap();
  assert_eq!(consumed, 5);
  assert_eq!((hdr.kind(), hdr.length()), (FrameKind::Data, 16384));
}

#[test]
fn multi_byte_type_decodes_as_unknown() {
  // Type 64 encoded as a 2-byte varint [0x40, 0x40], length 0 → Unknown.
  let (consumed, hdr) = decode_header(&[0x40, 0x40, 0x00]).unwrap();
  assert_eq!(consumed, 3);
  assert_eq!(hdr.kind(), FrameKind::Unknown);
}

#[test]
fn encode_header_rejects_small_buffer() {
  // 1-byte buffer holds the type varint but not the length varint.
  let mut buf = [0u8; 1];
  assert!(matches!(
    encode_header(FrameType::Data, 5, &mut buf),
    Err(FrameError::Varint(VarintError::Buffer(_)))
  ));
}

#[test]
fn goaway_frame_roundtrips_at_every_varint_width() {
  // The encoder writes the header and then the identifier as the one varint the
  // decoder reads back — at each varint width, up to the widest stream ID a server
  // can send (2^62-4).
  for id in [
    0u64,
    63,
    64,
    16_383,
    16_384,
    (1 << 30) - 1,
    1 << 30,
    crate::varint::MAX - 3,
  ] {
    let mut buf = [0u8; 16];
    let n = encode_goaway(id, &mut buf).unwrap();
    let (consumed, hdr) = decode_header(&buf[..n]).unwrap();
    assert_eq!(hdr.kind(), FrameKind::GoAway, "id {id}");
    assert_eq!(hdr.length(), (n - consumed) as u64, "id {id}");
    assert_eq!(decode_goaway(&buf[consumed..n]), Ok(id), "id {id}");
  }
  assert_eq!(FrameType::GoAway.code(), 0x07);
  assert_eq!(FrameType::GoAway.as_str(), "GOAWAY");
  assert!(FrameType::Data.is_data());
  assert!(FrameType::Headers.is_headers());
  assert!(FrameType::Settings.is_settings());
  assert!(FrameType::GoAway.is_go_away());
  #[cfg(any(feature = "std", feature = "alloc"))]
  assert_eq!(std::format!("{}", FrameType::Settings), "SETTINGS");
}

#[test]
fn goaway_payload_must_be_exactly_one_varint() {
  assert_eq!(decode_goaway(&[0x04]), Ok(4));
  // Empty, truncated, and a byte after the varint: all H3_FRAME_ERROR.
  assert_eq!(decode_goaway(&[]), Err(H3Error::FrameError));
  assert_eq!(decode_goaway(&[0x40]), Err(H3Error::FrameError));
  assert_eq!(decode_goaway(&[0x04, 0x00]), Err(H3Error::FrameError));
}

#[test]
fn goaway_encode_rejects_an_id_past_the_varint_range_and_a_short_buffer() {
  let mut buf = [0u8; 16];
  assert!(matches!(
    encode_goaway(crate::varint::MAX + 1, &mut buf),
    Err(FrameError::Varint(VarintError::TooLarge))
  ));
  // Room for the header but not the 2-byte varint after it.
  let mut short = [0u8; 3];
  assert!(matches!(
    encode_goaway(64, &mut short),
    Err(FrameError::Varint(VarintError::Buffer(_)))
  ));
}

#[test]
fn origin_and_priority_update_frame_types_decode() {
  let mut buf = [0u8; 32];
  for (code, expected_kind, expected_name) in [
    (ORIGIN_FRAME_TYPE, FrameKind::Origin, "ORIGIN"),
    (
      PRIORITY_UPDATE_REQUEST_FRAME_TYPE,
      FrameKind::PriorityUpdateRequest,
      "PRIORITY_UPDATE_REQUEST",
    ),
    (
      PRIORITY_UPDATE_PUSH_FRAME_TYPE,
      FrameKind::PriorityUpdatePush,
      "PRIORITY_UPDATE_PUSH",
    ),
  ] {
    assert_eq!(expected_kind.as_str(), expected_name);
    let n = encode_header_raw(code, 5, &mut buf).unwrap();
    let (consumed, hdr) = decode_header(&buf[..n]).unwrap();
    assert_eq!(consumed, n);
    assert_eq!(hdr.kind(), expected_kind);
    assert_eq!(hdr.length(), 5);
  }
}

#[test]
fn priority_update_codec_roundtrips_and_validates() {
  let prio = Priority::new(0, true).unwrap();
  let mut buf = [0u8; 32];

  // Request stream update (0xf0700).
  let n = encode_priority_update(PriorityTarget::Request(StreamId::new(8)), prio, &mut buf)
    .expect("encode request priority update");
  let (hdr_len, hdr) = decode_header(&buf[..n]).unwrap();
  assert_eq!(hdr.kind(), FrameKind::PriorityUpdateRequest);
  assert_eq!(hdr.length(), (n - hdr_len) as u64);
  let decoded = decode_priority_update(false, &buf[hdr_len..n])
    .expect("valid")
    .expect("parsed");
  assert_eq!(decoded.target(), PriorityTarget::Request(StreamId::new(8)));
  assert_eq!(decoded.priority(), prio);

  // Push stream update (0xf0701) with default priority (empty field value).
  let n = encode_priority_update(PriorityTarget::Push(3), Priority::DEFAULT, &mut buf)
    .expect("encode push priority update");
  let (hdr_len, hdr) = decode_header(&buf[..n]).unwrap();
  assert_eq!(hdr.kind(), FrameKind::PriorityUpdatePush);
  let decoded = decode_priority_update(true, &buf[hdr_len..n])
    .expect("valid")
    .expect("parsed");
  assert_eq!(decoded.target(), PriorityTarget::Push(3));
  assert_eq!(decoded.priority(), Priority::DEFAULT);

  // Empty payload or truncated element ID -> FrameError.
  assert_eq!(decode_priority_update(false, &[]), Err(H3Error::FrameError));
  assert_eq!(
    decode_priority_update(false, &[0x40]),
    Err(H3Error::FrameError)
  );
  // Non-client-bidi request stream ID -> IdError.
  for bad_id in [1u8, 2, 3, 5] {
    assert_eq!(
      decode_priority_update(false, &[bad_id, b'u', b'=', b'1']),
      Err(H3Error::IdError)
    );
  }
  // Malformed Priority Field Value -> Ok(None) (ignored per RFC 9218 §7.1).
  assert_eq!(decode_priority_update(false, b"\x04u=1,"), Ok(None));
  // Out-of-range urgency ignored, valid incremental kept.
  let partial = decode_priority_update(false, b"\x04u=9, i")
    .unwrap()
    .unwrap();
  assert_eq!(partial.priority(), Priority::new(3, true).unwrap());

  // Direct encoder rejects non-client-bidi request stream IDs with InvalidElementId,
  // while push IDs are independent of stream-type low bits.
  for bad_id in [1u64, 2, 3, 5, 6, 7] {
    assert_eq!(
      encode_priority_update(
        PriorityTarget::Request(StreamId::new(bad_id)),
        Priority::DEFAULT,
        &mut buf,
      ),
      Err(FrameError::InvalidElementId)
    );
    assert!(
      encode_priority_update(PriorityTarget::Push(bad_id), Priority::DEFAULT, &mut buf).is_ok()
    );
  }
}

mod properties {
  use super::*;
  use proptest::prelude::*;

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 8 } else { 64 }))]

    #[test]
    fn priority_update_roundtrip(
      stream_index in 0u64..=(crate::varint::MAX >> 2),
      urgency in 0u8..=7,
      incremental in any::<bool>(),
    ) {
      let id = StreamId::new(stream_index << 2);
      let prio = Priority::new(urgency, incremental).unwrap();
      let mut buf = [0u8; 32];
      let n = encode_priority_update(PriorityTarget::Request(id), prio, &mut buf).unwrap();
      let (hdr_len, hdr) = decode_header(&buf[..n]).unwrap();
      prop_assert_eq!(hdr.kind(), FrameKind::PriorityUpdateRequest);
      prop_assert_eq!(hdr.length(), (n - hdr_len) as u64);
      let decoded = decode_priority_update(false, &buf[hdr_len..n]).unwrap().unwrap();
      prop_assert_eq!(decoded.target(), PriorityTarget::Request(id));
      prop_assert_eq!(decoded.priority(), prio);
    }

    #[test]
    fn decode_priority_update_arbitrary_bytes_never_panics(
      push in any::<bool>(),
      bytes in proptest::collection::vec(any::<u8>(), 0..=128),
    ) {
      let _ = decode_priority_update(push, &bytes);
    }

    #[test]
    fn server_push_varint_frames_roundtrip(push_id in 0u64..=crate::varint::MAX) {
      let mut buf = [0u8; 16];
      let n1 = encode_cancel_push(push_id, &mut buf).unwrap();
      let (h1, hdr1) = decode_header(&buf[..n1]).unwrap();
      prop_assert_eq!(hdr1.kind(), FrameKind::CancelPush);
      prop_assert_eq!(decode_cancel_push(&buf[h1..n1]), Ok(push_id));

      let n2 = encode_max_push_id(push_id, &mut buf).unwrap();
      let (h2, hdr2) = decode_header(&buf[..n2]).unwrap();
      prop_assert_eq!(hdr2.kind(), FrameKind::MaxPushId);
      prop_assert_eq!(decode_max_push_id(&buf[h2..n2]), Ok(push_id));
    }
  }
}

#[test]
fn cancel_push_max_push_id_and_push_promise_codecs() {
  let mut buf = [0u8; 16];
  for id in [0u64, 63, 64, 16383, 16384, crate::varint::MAX] {
    let n = encode_cancel_push(id, &mut buf).unwrap();
    let (h, hdr) = decode_header(&buf[..n]).unwrap();
    assert_eq!(hdr.kind(), FrameKind::CancelPush);
    assert_eq!(decode_cancel_push(&buf[h..n]), Ok(id));

    let n = encode_max_push_id(id, &mut buf).unwrap();
    let (h, hdr) = decode_header(&buf[..n]).unwrap();
    assert_eq!(hdr.kind(), FrameKind::MaxPushId);
    assert_eq!(decode_max_push_id(&buf[h..n]), Ok(id));
  }
  assert_eq!(decode_cancel_push(&[]), Err(H3Error::FrameError));
  assert_eq!(decode_cancel_push(&[0x40]), Err(H3Error::FrameError));
  assert_eq!(decode_cancel_push(&[0x00, 0x00]), Err(H3Error::FrameError));
  assert_eq!(decode_max_push_id(&[]), Err(H3Error::FrameError));
  assert_eq!(decode_max_push_id(&[0x00, 0x01]), Err(H3Error::FrameError));
  assert_eq!(
    split_push_promise(&[0x07, 0x00, 0x00, 0xd1]),
    Ok((7, [0x00, 0x00, 0xd1].as_slice()))
  );
  assert_eq!(split_push_promise(&[]), Err(H3Error::FrameError));
  assert_eq!(split_push_promise(&[0x80, 0x00]), Err(H3Error::FrameError));
}
