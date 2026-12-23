use super::*;
use crate::{
  DEFAULT_HEADER_TABLE_SIZE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, FRAME_HEADER_LEN,
  error::{BufferTooSmallDetail, TruncatedDetail},
};

fn sid(id: u32) -> StreamId {
  StreamId::new(id).expect("valid 31-bit stream id")
}

#[test]
fn frame_type_codes_and_names_roundtrip() {
  let cases = [
    (0x00, FrameType::Data, "DATA"),
    (0x01, FrameType::Headers, "HEADERS"),
    (0x02, FrameType::Priority, "PRIORITY"),
    (0x03, FrameType::RstStream, "RST_STREAM"),
    (0x04, FrameType::Settings, "SETTINGS"),
    (0x05, FrameType::PushPromise, "PUSH_PROMISE"),
    (0x06, FrameType::Ping, "PING"),
    (0x07, FrameType::GoAway, "GOAWAY"),
    (0x08, FrameType::WindowUpdate, "WINDOW_UPDATE"),
    (0x09, FrameType::Continuation, "CONTINUATION"),
    (0x10, FrameType::PriorityUpdate, "PRIORITY_UPDATE"),
  ];
  for (code, ft, name) in cases {
    assert_eq!(FrameType::from_code(code), ft);
    assert_eq!(ft.code(), code);
    assert_eq!(ft.as_str(), name);
  }
  for unk_code in [0x0au8, 0x0f, 0x11, 0xfe, 0xff] {
    let ft = FrameType::from_code(unk_code);
    assert_eq!(ft, FrameType::Unknown(unk_code));
    assert_eq!(ft.code(), unk_code);
    assert_eq!(ft.as_str(), "UNKNOWN");
    assert!(ft.is_unknown());
  }
}

#[test]
fn flags_bit_operations() {
  let f = Flags::EMPTY
    .with(Flags::END_STREAM)
    .with(Flags::END_HEADERS);
  assert!(!f.is_empty());
  assert!(f.contains(Flags::END_STREAM));
  assert!(f.contains(Flags::END_HEADERS));
  assert!(!f.contains(Flags::PADDED));
  assert_eq!(f.without(Flags::END_STREAM).bits(), Flags::END_HEADERS);
}

#[test]
fn header_encode_decode_and_reserved_bit_ignored() {
  // Exact 9-byte header: length=0x010203, type=HEADERS(0x01), flags=0x05, R=1 + stream_id=0x12345678.
  let wire = [0x01, 0x02, 0x03, 0x01, 0x05, 0x92, 0x34, 0x56, 0x78];
  let hdr = decode_header(&wire).expect("header decodes");
  assert_eq!(hdr.length(), 0x01_0203);
  assert_eq!(hdr.frame_type(), FrameType::Headers);
  assert_eq!(hdr.flags().bits(), 0x05);
  assert_eq!(hdr.stream_id().get(), 0x1234_5678);

  // Re-encoding MUST clear the reserved high bit (0x92 -> 0x12).
  let mut out = [0u8; 9];
  assert_eq!(encode_header(hdr, &mut out), Ok(FRAME_HEADER_LEN));
  assert_eq!(out, [0x01, 0x02, 0x03, 0x01, 0x05, 0x12, 0x34, 0x56, 0x78]);
}

#[test]
fn encode_header_clears_undefined_flags_for_known_types_and_preserves_unknown() {
  let known_cases = [
    (FrameType::Data, 8u32, sid(1)),
    (FrameType::Headers, 8, sid(1)),
    (FrameType::Priority, 5, sid(1)),
    (FrameType::RstStream, 4, sid(1)),
    (FrameType::Settings, 0, StreamId::ZERO),
    (FrameType::PushPromise, 8, sid(1)),
    (FrameType::Ping, 8, StreamId::ZERO),
    (FrameType::GoAway, 8, StreamId::ZERO),
    (FrameType::WindowUpdate, 4, StreamId::ZERO),
    (FrameType::Continuation, 8, sid(1)),
    (FrameType::PriorityUpdate, 8, StreamId::ZERO),
  ];
  let mut out = [0u8; 9];
  for (ft, len, stream_id) in known_cases {
    let mask = ft.defined_flags_mask();
    let [_, l0, l1, l2] = len.to_be_bytes();
    let [s0, s1, s2, s3] = stream_id.get().to_be_bytes();
    for raw_flags in 0u8..=u8::MAX {
      let wire = [l0, l1, l2, ft.code(), raw_flags, s0, s1, s2, s3];
      let decoded = decode_header(&wire).unwrap();
      // Decoder retains raw flags per RFC 9113 §4.1.
      assert_eq!(decoded.flags().bits(), raw_flags);
      // Encoder clears every undefined flag bit.
      encode_header(decoded, &mut out).unwrap();
      assert_eq!(out[4], raw_flags & mask, "type={ft:?}, raw={raw_flags:#x}");
    }
  }
  // Unknown extension frame type preserves all 256 flag combinations verbatim.
  for raw_flags in 0u8..=u8::MAX {
    let hdr = FrameHeader::new(
      0,
      FrameType::Unknown(0xfe),
      Flags::from_bits(raw_flags),
      sid(1),
    )
    .unwrap();
    encode_header(hdr, &mut out).unwrap();
    assert_eq!(out[4], raw_flags);
    assert_eq!(decode_header(&out).unwrap().flags().bits(), raw_flags);
  }
}

#[test]
fn encode_header_rejects_impossible_known_frame_headers_without_writing() {
  let bad_cases = [
    (
      FrameHeader::new(0, FrameType::Ping, Flags::EMPTY, StreamId::ZERO).unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(8, FrameType::Ping, Flags::EMPTY, sid(1)).unwrap(),
      FrameError::ProtocolError,
    ),
    (
      FrameHeader::new(
        6,
        FrameType::Settings,
        Flags::EMPTY.with(Flags::ACK),
        StreamId::ZERO,
      )
      .unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(5, FrameType::Settings, Flags::EMPTY, StreamId::ZERO).unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(0, FrameType::Settings, Flags::EMPTY, sid(1)).unwrap(),
      FrameError::ProtocolError,
    ),
    (
      FrameHeader::new(0, FrameType::Data, Flags::EMPTY, StreamId::ZERO).unwrap(),
      FrameError::ProtocolError,
    ),
    (
      FrameHeader::new(0, FrameType::Data, Flags::EMPTY.with(Flags::PADDED), sid(1)).unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(
        5,
        FrameType::Headers,
        Flags::EMPTY.with(Flags::PADDED).with(Flags::PRIORITY),
        sid(1),
      )
      .unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(4, FrameType::Priority, Flags::EMPTY, sid(1)).unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(3, FrameType::RstStream, Flags::EMPTY, sid(1)).unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(4, FrameType::PushPromise, Flags::EMPTY, sid(2)).unwrap(),
      FrameError::ProtocolError,
    ),
    (
      FrameHeader::new(
        4,
        FrameType::PushPromise,
        Flags::EMPTY.with(Flags::PADDED),
        sid(1),
      )
      .unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(7, FrameType::GoAway, Flags::EMPTY, StreamId::ZERO).unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(5, FrameType::WindowUpdate, Flags::EMPTY, sid(1)).unwrap(),
      FrameError::FrameSizeError,
    ),
    (
      FrameHeader::new(0, FrameType::Continuation, Flags::EMPTY, StreamId::ZERO).unwrap(),
      FrameError::ProtocolError,
    ),
    (
      FrameHeader::new(3, FrameType::PriorityUpdate, Flags::EMPTY, StreamId::ZERO).unwrap(),
      FrameError::FrameSizeError,
    ),
  ];
  for (hdr, expected) in bad_cases {
    let mut dst = [0xccu8; 9];
    assert_eq!(encode_header(hdr, &mut dst), Err(expected), "{hdr:?}");
    assert!(dst.iter().all(|&b| b == 0xcc), "dst untouched for {hdr:?}");
  }
}

#[test]
fn header_truncated_and_oversize_errors() {
  for n in 0..FRAME_HEADER_LEN {
    let buf = [0u8; 9];
    assert_eq!(
      decode_header(&buf[..n]),
      Err(FrameError::Truncated(TruncatedDetail::new(
        FRAME_HEADER_LEN - n
      )))
    );
  }
  assert_eq!(
    FrameHeader::new(
      MAX_MAX_FRAME_SIZE + 1,
      FrameType::Data,
      Flags::EMPTY,
      sid(1)
    ),
    Err(FrameError::PayloadTooLarge(MAX_MAX_FRAME_SIZE + 1))
  );
  let hdr = FrameHeader::new(8, FrameType::Ping, Flags::EMPTY, StreamId::ZERO).expect("valid");
  let mut short = [0u8; 8];
  assert_eq!(
    encode_header(hdr, &mut short),
    Err(FrameError::Buffer(BufferTooSmallDetail::new(9, 8)))
  );
}

#[test]
fn decode_frame_rejects_max_frame_size_before_buffering_payload() {
  // Header declares 16_385 bytes, input only has the 9-byte header.
  let hdr = FrameHeader::new(
    DEFAULT_MAX_FRAME_SIZE + 1,
    FrameType::Data,
    Flags::EMPTY,
    sid(1),
  )
  .unwrap();
  let mut wire = [0u8; 9];
  encode_header(hdr, &mut wire).unwrap();
  assert_eq!(
    decode_frame(&wire, DEFAULT_MAX_FRAME_SIZE),
    Err(FrameError::PayloadTooLarge(DEFAULT_MAX_FRAME_SIZE + 1))
  );
}

#[test]
fn data_frame_roundtrip_padding_and_errors() {
  let mut buf = [0u8; 64];
  let n = encode_data(sid(1), b"hello", true, &mut buf).expect("encode data");
  let (consumed, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).expect("decode data");
  assert_eq!(consumed, n);
  let df = frame.try_unwrap_data().expect("DATA variant");
  assert_eq!(df.stream_id(), sid(1));
  assert!(df.end_stream());
  assert_eq!(df.pad_len(), None);
  assert_eq!(df.flow_controlled_len(), 5);
  assert_eq!(df.payload(), b"hello");

  // Padded DATA: pad_len=3, payload="hi", 3 zero padding bytes -> total wire length = 6.
  let padded_hdr =
    FrameHeader::new(6, FrameType::Data, Flags::EMPTY.with(Flags::PADDED), sid(3)).unwrap();
  let padded_payload = [3u8, b'h', b'i', 0, 0, 0];
  let decoded = decode_payload(padded_hdr, &padded_payload).expect("padded data decodes");
  let df = decoded.try_unwrap_data().unwrap();
  assert_eq!(df.payload(), b"hi");
  assert_eq!(df.pad_len(), Some(3));
  assert_eq!(df.flow_controlled_len(), 6);

  // Pad length == 0 increases frame size by 1 (RFC 9113 §6.1 note).
  let pad0_hdr =
    FrameHeader::new(1, FrameType::Data, Flags::EMPTY.with(Flags::PADDED), sid(3)).unwrap();
  let df0 = decode_payload(pad0_hdr, &[0u8])
    .expect("pad=0 valid")
    .try_unwrap_data()
    .unwrap();
  assert_eq!(df0.payload(), b"");
  assert_eq!(df0.pad_len(), Some(0));
  assert_eq!(df0.flow_controlled_len(), 1);

  // DATA on stream 0 -> PROTOCOL_ERROR (RFC 9113 §6.1).
  let s0 = FrameHeader::new(0, FrameType::Data, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(decode_payload(s0, &[]), Err(FrameError::ProtocolError));
  assert_eq!(
    encode_data(StreamId::ZERO, b"x", false, &mut buf),
    Err(FrameError::ProtocolError)
  );

  // PADDED with empty payload -> FRAME_SIZE_ERROR (missing mandatory Pad Length field).
  let empty_pad =
    FrameHeader::new(0, FrameType::Data, Flags::EMPTY.with(Flags::PADDED), sid(1)).unwrap();
  assert_eq!(
    decode_payload(empty_pad, &[]),
    Err(FrameError::FrameSizeError)
  );

  // pad_len >= payload.len() -> PROTOCOL_ERROR (RFC 9113 §6.1).
  let bad_pad =
    FrameHeader::new(3, FrameType::Data, Flags::EMPTY.with(Flags::PADDED), sid(1)).unwrap();
  assert_eq!(
    decode_payload(bad_pad, &[3, 0, 0]),
    Err(FrameError::ProtocolError)
  );
  assert_eq!(
    decode_payload(bad_pad, &[4, 0, 0]),
    Err(FrameError::ProtocolError)
  );
}

#[test]
fn headers_frame_roundtrip_padded_priority_and_errors() {
  let mut buf = [0u8; 64];
  let spec = PrioritySpec::new(true, sid(5), 42);
  let n = encode_headers(sid(7), &[0x82, 0x86], false, true, Some(spec), &mut buf)
    .expect("encode headers");
  let (consumed, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).expect("decode headers");
  assert_eq!(consumed, n);
  let hf = frame.try_unwrap_headers().unwrap();
  assert_eq!(hf.stream_id(), sid(7));
  assert!(!hf.end_stream());
  assert!(hf.end_headers());
  assert_eq!(hf.pad_len(), None);
  assert_eq!(hf.priority(), Some(spec));
  assert_eq!(hf.fragment(), &[0x82, 0x86]);

  // PADDED + PRIORITY combined.
  let flags = Flags::EMPTY
    .with(Flags::PADDED)
    .with(Flags::PRIORITY)
    .with(Flags::END_HEADERS)
    .with(Flags::END_STREAM);
  // 1 (pad_len=2) + 5 (priority) + 2 (fragment) + 2 (padding) = 10 bytes.
  let hdr = FrameHeader::new(10, FrameType::Headers, flags, sid(9)).unwrap();
  let payload = [2, 0x80, 0x00, 0x00, 0x01, 16, 0x82, 0x84, 0, 0];
  let hf = decode_payload(hdr, &payload)
    .expect("padded+priority headers")
    .try_unwrap_headers()
    .unwrap();
  assert!(hf.end_stream());
  assert!(hf.end_headers());
  assert_eq!(hf.pad_len(), Some(2));
  assert_eq!(hf.priority(), Some(PrioritySpec::new(true, sid(1), 16)));
  assert_eq!(hf.fragment(), &[0x82, 0x84]);

  // HEADERS on stream 0 -> PROTOCOL_ERROR.
  let s0 = FrameHeader::new(0, FrameType::Headers, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(decode_payload(s0, &[]), Err(FrameError::ProtocolError));

  // Missing priority bytes -> FRAME_SIZE_ERROR.
  let short_prio = FrameHeader::new(
    4,
    FrameType::Headers,
    Flags::EMPTY.with(Flags::PRIORITY),
    sid(1),
  )
  .unwrap();
  assert_eq!(
    decode_payload(short_prio, &[0, 0, 0, 1]),
    Err(FrameError::FrameSizeError)
  );

  // PADDED + PRIORITY with pad overlapping priority -> PROTOCOL_ERROR.
  let overlap = FrameHeader::new(
    6,
    FrameType::Headers,
    Flags::EMPTY.with(Flags::PADDED).with(Flags::PRIORITY),
    sid(1),
  )
  .unwrap();
  assert_eq!(
    decode_payload(overlap, &[1, 0, 0, 0, 0, 0]),
    Err(FrameError::ProtocolError)
  );
  // pad_len == 0 with 5-byte priority is valid with empty fragment.
  let ok_empty = decode_payload(overlap, &[0, 0, 0, 0, 0, 15])
    .expect("valid")
    .try_unwrap_headers()
    .unwrap();
  assert_eq!(ok_empty.fragment(), &[]);
  assert_eq!(
    ok_empty.priority(),
    Some(PrioritySpec::new(false, StreamId::ZERO, 15))
  );
}

#[test]
fn priority_and_rst_stream_roundtrip_and_errors() {
  let mut buf = [0u8; 32];
  let spec = PrioritySpec::new(false, sid(3), 255);
  let n = encode_priority(sid(1), spec, &mut buf).unwrap();
  assert_eq!(n, FRAME_HEADER_LEN + PRIORITY_PAYLOAD_LEN);
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let pf = frame.try_unwrap_priority().unwrap();
  assert_eq!(pf.stream_id(), sid(1));
  assert_eq!(pf.priority(), spec);

  // PRIORITY stream 0 -> PROTOCOL_ERROR; wrong length -> FRAME_SIZE_ERROR.
  let p_s0 = FrameHeader::new(5, FrameType::Priority, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(
    decode_payload(p_s0, &[0; 5]),
    Err(FrameError::ProtocolError)
  );
  let p_bad_len = FrameHeader::new(4, FrameType::Priority, Flags::EMPTY, sid(1)).unwrap();
  assert_eq!(
    decode_payload(p_bad_len, &[0; 4]),
    Err(FrameError::FrameSizeError)
  );

  // RST_STREAM roundtrip + errors.
  let n = encode_rst_stream(sid(5), H2Error::Cancel, &mut buf).unwrap();
  assert_eq!(n, FRAME_HEADER_LEN + RST_STREAM_PAYLOAD_LEN);
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let rf = frame.try_unwrap_rst_stream().unwrap();
  assert_eq!(rf.stream_id(), sid(5));
  assert_eq!(rf.error_code(), H2Error::Cancel);

  let r_s0 = FrameHeader::new(4, FrameType::RstStream, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(
    decode_payload(r_s0, &[0; 4]),
    Err(FrameError::ProtocolError)
  );
  let r_bad_len = FrameHeader::new(3, FrameType::RstStream, Flags::EMPTY, sid(1)).unwrap();
  assert_eq!(
    decode_payload(r_bad_len, &[0; 3]),
    Err(FrameError::FrameSizeError)
  );
}

#[test]
fn settings_roundtrip_duplicates_unknowns_and_errors() {
  let mut buf = [0u8; 128];
  // ACK roundtrip.
  let n = encode_settings_ack(&mut buf).unwrap();
  assert_eq!(n, FRAME_HEADER_LEN);
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let sf = frame.try_unwrap_settings().unwrap();
  assert!(sf.is_ack());
  assert_eq!(sf.param_count(), 0);

  // ACK with non-empty payload -> FRAME_SIZE_ERROR (RFC 9113 §6.5).
  let bad_ack = FrameHeader::new(
    6,
    FrameType::Settings,
    Flags::EMPTY.with(Flags::ACK),
    StreamId::ZERO,
  )
  .unwrap();
  assert_eq!(
    decode_payload(bad_ack, &[0; 6]),
    Err(FrameError::FrameSizeError)
  );

  // Non-zero stream ID -> PROTOCOL_ERROR.
  let bad_sid = FrameHeader::new(0, FrameType::Settings, Flags::EMPTY, sid(1)).unwrap();
  assert_eq!(decode_payload(bad_sid, &[]), Err(FrameError::ProtocolError));

  // Payload not multiple of 6 -> FRAME_SIZE_ERROR.
  let bad_len = FrameHeader::new(5, FrameType::Settings, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(
    decode_payload(bad_len, &[0; 5]),
    Err(FrameError::FrameSizeError)
  );

  // Full Settings struct roundtrip.
  let configured = Settings::new()
    .with_header_table_size(8_192)
    .with_enable_push(false)
    .with_max_concurrent_streams(Some(256))
    .with_initial_window_size(131_072)
    .unwrap()
    .with_max_frame_size(32_768)
    .unwrap()
    .with_max_header_list_size(Some(65_536))
    .with_enable_connect_protocol(true)
    .with_no_rfc7540_priorities(true);
  let n = encode_settings(&configured, &mut buf).unwrap();
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let sf = frame.try_unwrap_settings().unwrap();
  assert!(!sf.is_ack());
  assert_eq!(sf.param_count(), 8);
  let decoded = Settings::decode_payload(sf.raw_params()).unwrap();
  assert_eq!(decoded, configured);

  // Default Settings encodes as empty payload (0 bytes), decodes back to defaults.
  let n = encode_settings(&Settings::new(), &mut buf).unwrap();
  assert_eq!(n, FRAME_HEADER_LEN);
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let decoded =
    Settings::decode_payload(frame.try_unwrap_settings().unwrap().raw_params()).unwrap();
  assert_eq!(decoded, Settings::default());
  assert_eq!(decoded.header_table_size(), DEFAULT_HEADER_TABLE_SIZE);
  assert_eq!(decoded.initial_window_size(), DEFAULT_INITIAL_WINDOW_SIZE);
  assert_eq!(decoded.max_frame_size(), DEFAULT_MAX_FRAME_SIZE);

  // Duplicate setting IDs are applied in order (last wins), unknown IDs ignored.
  let params = [
    Setting::new(SETTING_HEADER_TABLE_SIZE, 1024),
    Setting::new(0x9999, 12345),
    Setting::new(SETTING_HEADER_TABLE_SIZE, 2048),
  ];
  let n = encode_settings_params(&params, &mut buf).unwrap();
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let decoded =
    Settings::decode_payload(frame.try_unwrap_settings().unwrap().raw_params()).unwrap();
  assert_eq!(decoded.header_table_size(), 2048);

  // Invalid setting values (RFC 9113 §6.5.2, RFC 8441 §3, RFC 9218 §5.1).
  let mut s = Settings::new();
  assert_eq!(
    s.apply_setting(Setting::new(SETTING_ENABLE_PUSH, 2)),
    Err(FrameError::ProtocolError)
  );
  assert_eq!(
    s.apply_setting(Setting::new(SETTING_INITIAL_WINDOW_SIZE, 0x8000_0000)),
    Err(FrameError::FlowControlError)
  );
  assert_eq!(
    s.apply_setting(Setting::new(SETTING_MAX_FRAME_SIZE, 16_383)),
    Err(FrameError::ProtocolError)
  );
  assert_eq!(
    s.apply_setting(Setting::new(SETTING_MAX_FRAME_SIZE, 16_777_216)),
    Err(FrameError::ProtocolError)
  );
  assert_eq!(
    s.apply_setting(Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 2)),
    Err(FrameError::ProtocolError)
  );
  assert_eq!(
    s.apply_setting(Setting::new(SETTING_NO_RFC7540_PRIORITIES, 2)),
    Err(FrameError::ProtocolError)
  );

  // Every undersized destination reports the complete required length and leaves
  // the buffer untouched so a single retry with `needed()` always succeeds.
  let client_settings = Settings::new()
    .with_enable_push(false)
    .with_max_concurrent_streams(Some(128))
    .with_max_header_list_size(Some(65_536));
  let payload_need = client_settings.encoded_len();
  assert_eq!(payload_need, 18);
  for have in 0..payload_need {
    let mut dst = [0xaau8; 32];
    assert_eq!(
      client_settings.encode_payload(&mut dst[..have]),
      Err(FrameError::Buffer(BufferTooSmallDetail::new(
        payload_need,
        have
      )))
    );
    assert!(dst.iter().all(|&b| b == 0xaa));
  }
  let mut exact_payload = [0u8; 18];
  assert_eq!(
    client_settings.encode_payload(&mut exact_payload),
    Ok(payload_need)
  );

  let frame_need = FRAME_HEADER_LEN + payload_need;
  assert_eq!(frame_need, 27);
  for have in 0..frame_need {
    let mut dst = [0xbbu8; 32];
    assert_eq!(
      encode_settings(&client_settings, &mut dst[..have]),
      Err(FrameError::Buffer(BufferTooSmallDetail::new(
        frame_need, have
      )))
    );
    assert!(dst.iter().all(|&b| b == 0xbb));
  }
  // Invalid setting values rejected by encode_settings_params AND encode_frame(RawFrame::Settings)
  // before modifying the destination buffer (RFC 9113 §6.5.2).
  let bad_setting_cases = [
    (
      Setting::new(SETTING_ENABLE_PUSH, 2),
      FrameError::ProtocolError,
    ),
    (
      Setting::new(SETTING_INITIAL_WINDOW_SIZE, 0x8000_0000),
      FrameError::FlowControlError,
    ),
    (
      Setting::new(SETTING_MAX_FRAME_SIZE, 16_383),
      FrameError::ProtocolError,
    ),
    (
      Setting::new(SETTING_MAX_FRAME_SIZE, 16_777_216),
      FrameError::ProtocolError,
    ),
    (
      Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 2),
      FrameError::ProtocolError,
    ),
    (
      Setting::new(SETTING_NO_RFC7540_PRIORITIES, 2),
      FrameError::ProtocolError,
    ),
  ];
  for (bad, expected) in bad_setting_cases {
    let mut dst = [0xddu8; 32];
    let params = [Setting::new(SETTING_HEADER_TABLE_SIZE, 1024), bad];
    assert_eq!(encode_settings_params(&params, &mut dst), Err(expected));
    assert!(dst.iter().all(|&b| b == 0xdd));

    let [i0, i1] = bad.id().to_be_bytes();
    let [v0, v1, v2, v3] = bad.value().to_be_bytes();
    let raw = [0x00, 0x01, 0x00, 0x00, 0x04, 0x00, i0, i1, v0, v1, v2, v3];
    let frame = RawFrame::Settings(SettingsFrame::new(&raw).unwrap());
    assert_eq!(encode_frame(&frame, &mut dst), Err(expected));
    assert!(dst.iter().all(|&b| b == 0xdd));
  }

  // RFC 8441 §3: SETTINGS_ENABLE_CONNECT_PROTOCOL MUST NOT downgrade from 1 to 0
  // within a single frame or across Settings::apply_setting calls.
  let downgrade_params = [
    Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 1),
    Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 0),
  ];
  let mut dst = [0xeeu8; 32];
  assert_eq!(
    encode_settings_params(&downgrade_params, &mut dst),
    Err(FrameError::ProtocolError)
  );
  assert!(dst.iter().all(|&b| b == 0xee));

  let downgrade_raw = [
    0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
  ];
  let downgrade_frame = RawFrame::Settings(SettingsFrame::new(&downgrade_raw).unwrap());
  assert_eq!(
    encode_frame(&downgrade_frame, &mut dst),
    Err(FrameError::ProtocolError)
  );
  assert!(dst.iter().all(|&b| b == 0xee));
  assert_eq!(
    Settings::decode_payload(&downgrade_raw),
    Err(FrameError::ProtocolError)
  );

  // Legal transitions: 0->1, 1->1, 0->0, with unknown IDs preserved in wire order.
  let legal_sequences: &[&[Setting]] = &[
    &[
      Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 0),
      Setting::new(0x9999, 7),
      Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 1),
    ],
    &[
      Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 1),
      Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 1),
    ],
    &[
      Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 0),
      Setting::new(SETTING_ENABLE_CONNECT_PROTOCOL, 0),
    ],
  ];
  for seq in legal_sequences {
    let n = encode_settings_params(seq, &mut buf).unwrap();
    let (_, decoded_frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
    let sf = decoded_frame.try_unwrap_settings().unwrap();
    assert_eq!(sf.param_count(), seq.len());
    let mut reencoded = [0u8; 64];
    let m = encode_frame(&decoded_frame, &mut reencoded).unwrap();
    assert_eq!(&reencoded[..m], &buf[..n]);
  }

  let mut exact_frame = [0u8; 27];
  assert_eq!(
    encode_settings(&client_settings, &mut exact_frame),
    Ok(frame_need)
  );
}

#[test]
fn push_promise_ping_goaway_window_update_continuation_roundtrip() {
  let mut buf = [0u8; 128];

  // PUSH_PROMISE.
  let n = encode_push_promise(sid(1), sid(2), &[0x82], true, &mut buf).unwrap();
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let pp = frame.try_unwrap_push_promise().unwrap();
  assert_eq!(pp.stream_id(), sid(1));
  assert_eq!(pp.promised_stream_id(), sid(2));
  assert!(pp.end_headers());
  assert_eq!(pp.fragment(), &[0x82]);

  // PUSH_PROMISE with promised_stream_id == 0 -> PROTOCOL_ERROR.
  let bad_pp = FrameHeader::new(4, FrameType::PushPromise, Flags::EMPTY, sid(1)).unwrap();
  assert_eq!(
    decode_payload(bad_pp, &[0, 0, 0, 0]),
    Err(FrameError::ProtocolError)
  );
  // PUSH_PROMISE parity rules (RFC 9113 §5.1.1 / §6.6): associated stream must be
  // client-initiated (odd), promised stream must be server-initiated (even, non-zero).
  // Odd promised stream (including with reserved high bit set) -> PROTOCOL_ERROR.
  assert_eq!(
    decode_payload(bad_pp, &[0x80, 0, 0, 3]),
    Err(FrameError::ProtocolError)
  );
  assert_eq!(
    PushPromiseFrame::new(sid(1), sid(3), b"h", true),
    Err(FrameError::ProtocolError)
  );
  assert_eq!(
    encode_push_promise(sid(1), sid(3), b"h", true, &mut buf),
    Err(FrameError::ProtocolError)
  );
  // Even associated stream -> PROTOCOL_ERROR across decode, new, and encode.
  let even_assoc = FrameHeader::new(4, FrameType::PushPromise, Flags::EMPTY, sid(2)).unwrap();
  assert_eq!(
    decode_payload(even_assoc, &[0, 0, 0, 4]),
    Err(FrameError::ProtocolError)
  );
  assert_eq!(
    PushPromiseFrame::new(sid(2), sid(4), b"h", true),
    Err(FrameError::ProtocolError)
  );
  assert_eq!(
    encode_push_promise(sid(2), sid(4), b"h", true, &mut buf),
    Err(FrameError::ProtocolError)
  );
  // Valid odd associated + even promised with reserved bits set on wire -> accepted.
  let reserved_pp = FrameHeader::new(5, FrameType::PushPromise, Flags::EMPTY, sid(1)).unwrap();
  let decoded_pp = decode_payload(reserved_pp, &[0x80, 0, 0, 4, 0x82])
    .expect("reserved bit masked before parity check")
    .try_unwrap_push_promise()
    .unwrap();
  assert_eq!(decoded_pp.stream_id(), sid(1));
  assert_eq!(decoded_pp.promised_stream_id(), sid(4));
  assert_eq!(decoded_pp.fragment(), &[0x82]);

  // PING.
  let opaque = [1, 2, 3, 4, 5, 6, 7, 8];
  let n = encode_ping(&opaque, true, &mut buf).unwrap();
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let ping = frame.try_unwrap_ping().unwrap();
  assert!(ping.is_ack());
  assert_eq!(ping.opaque_data(), &opaque);

  let bad_ping_sid = FrameHeader::new(8, FrameType::Ping, Flags::EMPTY, sid(1)).unwrap();
  assert_eq!(
    decode_payload(bad_ping_sid, &[0; 8]),
    Err(FrameError::ProtocolError)
  );
  let bad_ping_len = FrameHeader::new(7, FrameType::Ping, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(
    decode_payload(bad_ping_len, &[0; 7]),
    Err(FrameError::FrameSizeError)
  );

  // GOAWAY.
  let n = encode_goaway(sid(99), H2Error::EnhanceYourCalm, b"slow down", &mut buf).unwrap();
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let ga = frame.try_unwrap_go_away().unwrap();
  assert_eq!(ga.last_stream_id(), sid(99));
  assert_eq!(ga.error_code(), H2Error::EnhanceYourCalm);
  assert_eq!(ga.debug_data(), b"slow down");

  let bad_ga_len = FrameHeader::new(7, FrameType::GoAway, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(
    decode_payload(bad_ga_len, &[0; 7]),
    Err(FrameError::FrameSizeError)
  );
  let bad_ga_sid = FrameHeader::new(8, FrameType::GoAway, Flags::EMPTY, sid(1)).unwrap();
  assert_eq!(
    decode_payload(bad_ga_sid, &[0; 8]),
    Err(FrameError::ProtocolError)
  );

  // WINDOW_UPDATE (stream 0 and non-zero stream).
  for target in [StreamId::ZERO, sid(11)] {
    let n = encode_window_update(target, 65_536, &mut buf).unwrap();
    let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
    let wu = frame.try_unwrap_window_update().unwrap();
    assert_eq!(wu.stream_id(), target);
    assert_eq!(wu.increment(), 65_536);
  }
  // WINDOW_UPDATE increment 0 -> PROTOCOL_ERROR; wrong length -> FRAME_SIZE_ERROR.
  let wu_zero = FrameHeader::new(4, FrameType::WindowUpdate, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(
    decode_payload(wu_zero, &[0x80, 0x00, 0x00, 0x00]),
    Err(FrameError::ProtocolError)
  );
  let wu_len = FrameHeader::new(3, FrameType::WindowUpdate, Flags::EMPTY, sid(1)).unwrap();
  assert_eq!(
    decode_payload(wu_len, &[0; 3]),
    Err(FrameError::FrameSizeError)
  );

  // CONTINUATION.
  let n = encode_continuation(sid(13), b"frag", true, &mut buf).unwrap();
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let cf = frame.try_unwrap_continuation().unwrap();
  assert_eq!(cf.stream_id(), sid(13));
  assert!(cf.end_headers());
  assert_eq!(cf.fragment(), b"frag");

  let cont_s0 = FrameHeader::new(0, FrameType::Continuation, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(decode_payload(cont_s0, &[]), Err(FrameError::ProtocolError));
}

#[test]
fn priority_update_and_unknown_frames_roundtrip() {
  let mut buf = [0u8; 128];
  let n = encode_priority_update(sid(1), b"u=0, i", &mut buf).unwrap();
  let (_, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  let pu = frame.try_unwrap_priority_update().unwrap();
  assert_eq!(pu.prioritized_element_id(), sid(1));
  assert_eq!(pu.priority_field_value(), b"u=0, i");

  // Valid extension parameters, empty dictionary, inner lists, decimals, byte sequences,
  // booleans, parameters, and both request (odd) and push (even) stream IDs.
  for (elem_id, val) in [
    (sid(1), b"".as_slice()),
    (sid(1), b"   ".as_slice()),
    (sid(2), b"u=5, ext=\"val\\\"\\\\\"".as_slice()),
    (sid(3), b"u=0,\ti=?0, *tok=foo/bar:baz;p=1.25".as_slice()),
    (
      sid(4),
      b"list=(1 2 \"a\");k=?1, bin=:YWJj:, empty=::".as_slice(),
    ),
    (
      sid(5),
      b"pad1=:YQ==:, pad2=:YWI=:, neg=-999999999999.999".as_slice(),
    ),
  ] {
    let n = encode_priority_update(elem_id, val, &mut buf).unwrap();
    let (_, decoded) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
    let pu = decoded.try_unwrap_priority_update().unwrap();
    assert_eq!(pu.prioritized_element_id(), elem_id);
    assert_eq!(pu.priority_field_value(), val);
  }

  // Non-ASCII, ASCII control bytes, and malformed RFC 8941 §4.2.2 Structured Fields
  // dictionaries rejected on outbound paths without writing `dst` (RFC 9218 §7.1),
  // while inbound decode preserves raw bytes for connection-level RFC 9218 §7 policy.
  for bad_val in [
    b"\xff".as_slice(),
    b"u=0,\x80".as_slice(),
    b"u=0\r\n".as_slice(),
    b"\0".as_slice(),
    b"\x7f".as_slice(),
    b"u=3,".as_slice(),
    b",u=3".as_slice(),
    b"U=3".as_slice(),
    b"\tu=0".as_slice(),
    b"u=0 foo".as_slice(),
    b"u=?2".as_slice(),
    b"u=\"unclosed".as_slice(),
    b"u=\"bad\\a\"".as_slice(),
    b"u=\"a\tb\"".as_slice(),
    b"u=1.".as_slice(),
    b"u=1.2345".as_slice(),
    b"u=1234567890123.1".as_slice(),
    b"u=1234567890123456".as_slice(),
    b"u=-".as_slice(),
    b"u=(1\t2)".as_slice(),
    b"u=(1 2".as_slice(),
    b"u=((1))".as_slice(),
    b"u=:YWJ:".as_slice(),
    b"u=:YR==:".as_slice(),
    b"u=:Y=Jj:".as_slice(),
    b"u=1;".as_slice(),
    b"u=1;\tk=1".as_slice(),
    b"u=1;k=(1)".as_slice(),
  ] {
    assert_eq!(
      PriorityUpdateFrame::new(sid(1), bad_val),
      Err(FrameError::ProtocolError),
      "PriorityUpdateFrame::new should reject {bad_val:?}"
    );
    let mut dst = [0xaau8; 64];
    assert_eq!(
      encode_priority_update(sid(1), bad_val, &mut dst),
      Err(FrameError::ProtocolError),
      "encode_priority_update should reject {bad_val:?}"
    );
    assert!(dst.iter().all(|&b| b == 0xaa));

    let hdr = FrameHeader::new(
      4 + bad_val.len() as u32,
      FrameType::PriorityUpdate,
      Flags::EMPTY,
      StreamId::ZERO,
    )
    .unwrap();
    let mut wire_payload = [0u8; 64];
    wire_payload[3] = 1;
    wire_payload[4..4 + bad_val.len()].copy_from_slice(bad_val);
    let decoded_raw = decode_payload(hdr, &wire_payload[..4 + bad_val.len()]).unwrap();
    assert_eq!(
      encode_frame(&decoded_raw, &mut dst),
      Err(FrameError::ProtocolError),
      "encode_frame should reject {bad_val:?}"
    );
    assert!(dst.iter().all(|&b| b == 0xaa));
  }

  // PRIORITY_UPDATE on non-zero stream -> PROTOCOL_ERROR; element id 0 -> PROTOCOL_ERROR; <4 bytes -> FRAME_SIZE_ERROR.
  let pu_bad_sid = FrameHeader::new(4, FrameType::PriorityUpdate, Flags::EMPTY, sid(1)).unwrap();
  assert_eq!(
    decode_payload(pu_bad_sid, &[0, 0, 0, 1]),
    Err(FrameError::ProtocolError)
  );
  let pu_zero_elem =
    FrameHeader::new(4, FrameType::PriorityUpdate, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(
    decode_payload(pu_zero_elem, &[0x80, 0, 0, 0]),
    Err(FrameError::ProtocolError)
  );
  let pu_short =
    FrameHeader::new(3, FrameType::PriorityUpdate, Flags::EMPTY, StreamId::ZERO).unwrap();
  assert_eq!(
    decode_payload(pu_short, &[0, 0, 1]),
    Err(FrameError::FrameSizeError)
  );

  // Unknown frame type (0xef) passes through cleanly for skipping (RFC 9113 §4.1).
  let unk =
    RawFrame::Unknown(UnknownFrame::new(0xef, Flags::from_bits(0xaa), sid(5), b"ext").unwrap());
  let n = encode_frame(&unk, &mut buf).unwrap();
  let (_, decoded) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
  assert_eq!(decoded, unk);
  assert_eq!(decoded.frame_type(), FrameType::Unknown(0xef));
  assert_eq!(decoded.stream_id(), sid(5));

  // Known frame type codes MUST NOT be smuggled through UnknownFrame or FrameType::Unknown.
  for known in [
    0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10,
  ] {
    assert_eq!(
      UnknownFrame::new(known, Flags::EMPTY, StreamId::ZERO, &[]),
      Err(FrameError::ProtocolError),
      "known code {known:#x} rejected by UnknownFrame::new"
    );
    assert_eq!(
      FrameHeader::new(0, FrameType::Unknown(known), Flags::EMPTY, StreamId::ZERO),
      Err(FrameError::ProtocolError),
      "known code {known:#x} rejected by FrameHeader::new"
    );
  }
}

#[test]
fn encode_frame_dispatches_every_variant() {
  let mut buf = [0u8; 128];
  let frames = [
    RawFrame::Data(DataFrame::new(sid(1), b"abc", true).unwrap()),
    RawFrame::Headers(HeadersFrame::new(sid(3), b"hdr", false, true).unwrap()),
    RawFrame::Priority(PriorityFrame::new(sid(5), PrioritySpec::new(true, sid(1), 10)).unwrap()),
    RawFrame::RstStream(RstStreamFrame::new(sid(7), H2Error::RefusedStream).unwrap()),
    RawFrame::Settings(SettingsFrame::ack()),
    RawFrame::PushPromise(PushPromiseFrame::new(sid(1), sid(2), b"pp", true).unwrap()),
    RawFrame::Ping(PingFrame::new(*b"12345678", false)),
    RawFrame::GoAway(GoAwayFrame::new(sid(9), H2Error::NoError, b"bye").unwrap()),
    RawFrame::WindowUpdate(WindowUpdateFrame::new(sid(1), 1024).unwrap()),
    RawFrame::Continuation(ContinuationFrame::new(sid(3), b"more", true).unwrap()),
    RawFrame::PriorityUpdate(PriorityUpdateFrame::new(sid(1), b"u=1").unwrap()),
  ];
  for frame in frames {
    let n = encode_frame(&frame, &mut buf).unwrap();
    let (consumed, decoded) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
    assert_eq!(consumed, n);
    assert_eq!(decoded, frame);
  }
}

#[cfg(feature = "std")]
mod prop_tests {
  use proptest::prelude::*;

  use super::*;

  proptest! {
    #![proptest_config(ProptestConfig {
      cases: if cfg!(miri) { 8 } else { 256 },
      ..ProptestConfig::default()
    })]

    #[test]
    fn header_roundtrips_arbitrary_valid_fields(
      length in 0u32..=MAX_MAX_FRAME_SIZE,
      ty in any::<u8>(),
      flags in any::<u8>(),
      raw_sid in 0u32..=0x7fff_ffffu32,
    ) {
      let sid = StreamId::new(raw_sid).unwrap();
      let ft = FrameType::from_code(ty);
      let hdr = FrameHeader::new(length, ft, Flags::from_bits(flags), sid).unwrap();
      let mut buf = [0u8; 9];
      if let Ok(n) = encode_header(hdr, &mut buf) {
        prop_assert_eq!(n, 9);
        prop_assert_eq!(buf[5] & 0x80, 0);
        let decoded = decode_header(&buf).unwrap();
        prop_assert_eq!(decoded.length(), length);
        prop_assert_eq!(decoded.frame_type(), ft);
        prop_assert_eq!(decoded.flags().bits(), flags & ft.defined_flags_mask());
        prop_assert_eq!(decoded.stream_id(), sid);
      }
    }

    #[test]
    fn decode_frame_never_panics_on_arbitrary_bytes(
      bytes in prop::collection::vec(any::<u8>(), 0..=128),
      max_frame in DEFAULT_MAX_FRAME_SIZE..=65_536u32,
    ) {
      let _ = decode_frame(&bytes, max_frame);
    }

    #[test]
    fn data_frame_roundtrips(
      raw_sid in 1u32..=0x7fff_ffffu32,
      end_stream in any::<bool>(),
      payload in prop::collection::vec(any::<u8>(), 0..=128),
    ) {
      let mut buf = std::vec![0u8; payload.len() + 9];
      let sid = StreamId::new(raw_sid).unwrap();
      let n = encode_data(sid, &payload, end_stream, &mut buf).unwrap();
      let (consumed, frame) = decode_frame(&buf[..n], DEFAULT_MAX_FRAME_SIZE).unwrap();
      prop_assert_eq!(consumed, n);
      let df = frame.try_unwrap_data().unwrap();
      prop_assert_eq!(df.stream_id(), sid);
      prop_assert_eq!(df.end_stream(), end_stream);
      prop_assert_eq!(df.payload(), payload.as_slice());
      prop_assert_eq!(df.flow_controlled_len(), payload.len() as u32);
    }
  }
}
