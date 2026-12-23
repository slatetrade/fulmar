use super::*;

#[test]
fn quarter_stream_id_conversion_and_bounds() {
  assert_eq!(quarter_stream_id(StreamId::new(0)), Ok(0));
  assert_eq!(quarter_stream_id(StreamId::new(4)), Ok(1));
  assert_eq!(quarter_stream_id(StreamId::new(16)), Ok(4));
  assert_eq!(
    quarter_stream_id(StreamId::new(varint::MAX - 3)),
    Ok(MAX_QUARTER_STREAM_ID)
  );
  assert_eq!(
    stream_id_from_quarter(MAX_QUARTER_STREAM_ID),
    Ok(StreamId::new(varint::MAX - 3))
  );
  assert_eq!(
    stream_id_from_quarter(MAX_QUARTER_STREAM_ID + 1),
    Err(DatagramError::InvalidQuarterStreamId)
  );
  for bad in [1u64, 2, 3, 5, 6, 7, varint::MAX + 1] {
    assert_eq!(
      quarter_stream_id(StreamId::new(bad)),
      Err(DatagramError::InvalidStreamId)
    );
  }
}

#[test]
fn encode_decode_roundtrip_and_exact_buffers() {
  for (sid, payload) in [
    (StreamId::new(0), b"".as_slice()),
    (StreamId::new(4), b"hello"),
    (StreamId::new(256), b"\x00\x01\x02\x03"),
    (StreamId::new(varint::MAX - 3), b"max-stream"),
  ] {
    let needed = encoded_len(sid, payload.len()).unwrap();
    let mut exact = [0u8; 64];
    let n = encode_http_datagram(sid, payload, &mut exact[..needed]).unwrap();
    assert_eq!(n, needed);

    let dg = decode_http_datagram(&exact[..n]).unwrap();
    assert_eq!(dg.stream_id(), sid);
    assert_eq!(dg.quarter_stream_id(), sid.get() >> 2);
    assert_eq!(dg.payload(), payload);

    assert!(matches!(
      encode_http_datagram(sid, payload, &mut exact[..needed - 1]),
      Err(DatagramError::Buffer(_))
    ));
  }
}

#[test]
fn decode_rejects_empty_truncated_and_overflow_qsid() {
  assert!(matches!(
    decode_http_datagram(&[]),
    Err(DatagramError::Truncated(_))
  ));
  assert!(matches!(
    decode_http_datagram(&[0x40]),
    Err(DatagramError::Truncated(_))
  ));
  // Varint encoding of MAX_QUARTER_STREAM_ID + 1 (2^60).
  let mut buf = [0u8; 8];
  let n = varint::encode(MAX_QUARTER_STREAM_ID + 1, &mut buf).unwrap();
  assert_eq!(
    decode_http_datagram(&buf[..n]),
    Err(DatagramError::InvalidQuarterStreamId)
  );
}

mod properties {
  use super::*;
  use proptest::prelude::*;

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 8 } else { 64 }))]

    #[test]
    fn datagram_roundtrip(
      qsid in 0u64..=MAX_QUARTER_STREAM_ID,
      payload in proptest::collection::vec(any::<u8>(), 0..=128),
    ) {
      let sid = StreamId::new(qsid << 2);
      let mut buf = [0u8; 140];
      let needed = encoded_len(sid, payload.len()).unwrap();
      let n = encode_http_datagram(sid, &payload, &mut buf[..needed]).unwrap();
      prop_assert_eq!(n, needed);
      let dg = decode_http_datagram(&buf[..n]).unwrap();
      prop_assert_eq!(dg.stream_id(), sid);
      prop_assert_eq!(dg.payload(), payload.as_slice());
    }

    #[test]
    fn decode_arbitrary_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..=128)) {
      let _ = decode_http_datagram(&bytes);
    }
  }
}
