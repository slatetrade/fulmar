use super::*;

#[test]
fn capsule_protocol_header_parsing() {
  assert_eq!(parse_capsule_protocol(b"?1"), Ok(true));
  assert_eq!(parse_capsule_protocol(b"?0"), Ok(false));
  assert_eq!(parse_capsule_protocol(b"  ?1  "), Ok(true));
  assert_eq!(
    parse_capsule_protocol(b"?1;foo=bar;baz=\"x\\\\y\""),
    Ok(true)
  );
  assert_eq!(
    parse_capsule_protocol(b"?0;n=-12.3;b=:YQ==:;t=a/b:c"),
    Ok(false)
  );

  for bad in [
    b"".as_slice(),
    b"1",
    b"true",
    b"?2",
    b"\t?1",
    b"?1\t",
    b"?1 extra",
    b"?1;",
    b"?1;BAD=1",
    b"?1\x80",
  ] {
    assert_eq!(
      parse_capsule_protocol(bad),
      Err(CapsuleError::InvalidCapsuleProtocol),
      "expected InvalidCapsuleProtocol for {:?}",
      core::str::from_utf8(bad)
    );
  }
}

#[test]
fn stateless_encode_decode_exact_buffers() {
  for (ty, payload) in [
    (CAPSULE_TYPE_DATAGRAM, b"".as_slice()),
    (CAPSULE_TYPE_DATAGRAM, b"udp-packet"),
    (0x3f, b"a"),
    (0x40, b"two-byte-type"),
    (0x1_0000, b"four-byte-type"),
  ] {
    let needed = encoded_capsule_len(ty, payload.len()).unwrap();
    let mut buf = [0u8; 64];
    let n = encode_capsule(ty, payload, &mut buf[..needed]).unwrap();
    assert_eq!(n, needed);
    let (hlen, hdr) = decode_capsule_header(&buf[..n]).unwrap();
    assert_eq!(hdr.ty(), ty);
    assert_eq!(hdr.length(), payload.len() as u64);
    assert_eq!(&buf[hlen..n], payload);

    assert!(matches!(
      encode_capsule(ty, payload, &mut buf[..needed - 1]),
      Err(CapsuleError::Buffer(_))
    ));
  }
}

#[test]
fn incremental_decoder_skips_unknown_and_reassembles_byte_by_byte() {
  let mut wire = [0u8; 256];
  let mut at = 0usize;
  // 1. DATAGRAM capsule (0x00, "hello")
  at += encode_datagram_capsule(b"hello", &mut wire[at..]).unwrap();
  // 2. Unknown capsule (0x21, 50 bytes) — skipped in O(1) even with 16-byte buffer!
  let unknown_payload = [0xabu8; 50];
  at += encode_capsule(0x21, &unknown_payload, &mut wire[at..]).unwrap();
  // 3. Empty DATAGRAM capsule (0x00, "")
  at += encode_datagram_capsule(b"", &mut wire[at..]).unwrap();
  // 4. DATAGRAM capsule (0x00, "world!")
  at += encode_datagram_capsule(b"world!", &mut wire[at..]).unwrap();

  // Bare-tier style small 16-byte buffer (smaller than the 50-byte unknown capsule!).
  let mut storage = [0u8; 16];
  let mut dec = CapsuleDecoder::with_buffer(&mut storage[..], CapsuleFilter::DatagramOnly);

  let mut collected_count = 0usize;
  let expected: [&[u8]; 3] = [b"hello", b"", b"world!"];
  // Feed 1 byte at a time.
  for chunk in wire[..at].chunks(1) {
    let mut items = dec.feed(chunk);
    while let Some(cap) = items.next().unwrap() {
      assert!(cap.is_datagram());
      assert_eq!(cap.payload(), expected[collected_count]);
      collected_count += 1;
    }
  }
  assert_eq!(collected_count, 3);
  assert_eq!(dec.fin(), Ok(()));
}

#[test]
fn incremental_decoder_rejects_oversize_recognized_and_truncated_fin() {
  let mut storage = [0u8; 4];
  let mut dec = CapsuleDecoder::with_buffer(&mut storage[..], CapsuleFilter::DatagramOnly);
  let mut wire = [0u8; 16];
  let n = encode_datagram_capsule(b"12345", &mut wire).unwrap();
  assert_eq!(
    dec.feed(&wire[..n]).next(),
    Err(CapsuleError::PayloadTooLarge)
  );

  // Truncated mid-payload on FIN -> Truncated.
  let mut storage2 = [0u8; 16];
  let mut dec2 = CapsuleDecoder::with_buffer(&mut storage2[..], CapsuleFilter::DatagramOnly);
  let n2 = encode_datagram_capsule(b"abcdef", &mut wire).unwrap();
  assert_eq!(dec2.feed(&wire[..n2 - 1]).next(), Ok(None));
  assert!(matches!(dec2.fin(), Err(CapsuleError::Truncated(_))));

  // Truncated mid-skip of unknown capsule on FIN -> Truncated.
  let mut storage3 = [0u8; 4];
  let mut dec3 = CapsuleDecoder::with_buffer(&mut storage3[..], CapsuleFilter::DatagramOnly);
  assert_eq!(dec3.feed(&[0x21, 0x05, 0xaa, 0xbb]).next(), Ok(None));
  assert!(matches!(dec3.fin(), Err(CapsuleError::Truncated(_))));
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[test]
fn heap_decoder_new_with_usize_max_never_panics() {
  // Constructing with `usize::MAX` must not eagerly allocate or panic.
  let mut dec = CapsuleDecoder::new(CapsuleFilter::DatagramOnly, usize::MAX);
  let mut wire = [0u8; 32];
  let n = encode_datagram_capsule(b"hello", &mut wire).unwrap();
  // Contiguous fast path decodes without allocating.
  {
    let mut items = dec.feed(&wire[..n]);
    let cap = items.next().unwrap().unwrap();
    assert_eq!(cap.payload(), b"hello");
    assert!(items.next().unwrap().is_none());
  }
  // Split delivery of a small capsule grows fallibly and succeeds.
  let mut got = std::vec::Vec::new();
  for chunk in wire[..n].chunks(1) {
    let mut items = dec.feed(chunk);
    while let Some(cap) = items.next().unwrap() {
      got.extend_from_slice(cap.payload());
    }
  }
  assert_eq!(got, b"hello");
  assert_eq!(dec.fin(), Ok(()));
}

#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#[test]
fn capsule_header_alone_does_not_allocate_declared_payload() {
  // Declare a 100_000_000-byte DATAGRAM capsule (4-byte QUIC varint length
  // 0x85_f5_e1_00) under a huge max ceiling, supplying zero payload bytes.
  let mut dec = CapsuleDecoder::new(CapsuleFilter::DatagramOnly, usize::MAX);
  let mut hdr = [0u8; 16];
  let n = encode_capsule_header(CapsuleHeader::new(0, 100_000_000), &mut hdr).unwrap();
  {
    let mut items = dec.feed(&hdr[..n]);
    assert_eq!(items.next(), Ok(None));
  }
  assert_eq!(
    dec.allocated_capacity(),
    0,
    "capsule header alone must not pre-allocate declared payload"
  );
  // Feeding 8 payload bytes grows storage by a small bounded increment only.
  {
    let mut items = dec.feed(b"12345678");
    assert_eq!(items.next(), Ok(None));
  }
  assert!(dec.allocated_capacity() <= 64);
  assert!(matches!(dec.fin(), Err(CapsuleError::Truncated(_))));
}

#[test]
fn dropping_capsule_items_early_preserves_framing_and_errors() {
  // Input contains an empty DATAGRAM capsule [0, 0] followed by a partial
  // 2-byte DATAGRAM capsule [0, 2, b'A']. Consuming only the first capsule and
  // dropping the iterator must NOT lose the partial second capsule.
  let mut storage = [0u8; 16];
  let mut dec = CapsuleDecoder::with_buffer(&mut storage[..], CapsuleFilter::DatagramOnly);
  {
    let mut items = dec.feed(&[0, 0, 0, 2, b'A']);
    let first = items.next().unwrap().expect("first empty capsule");
    assert_eq!(first.payload(), b"");
    // Drop `items` early with [0, 2, b'A'] unread.
  }
  assert!(
    matches!(dec.fin(), Err(CapsuleError::Truncated(_))),
    "early drop must preserve mid-capsule truncation on FIN"
  );
  // Feeding the remaining byte completes the second capsule cleanly.
  {
    let mut items = dec.feed(&[b'B']);
    let second = items.next().unwrap().expect("completed second capsule");
    assert_eq!(second.payload(), b"AB");
    assert_eq!(items.next(), Ok(None));
  }
  assert_eq!(dec.fin(), Ok(()));

  // Dropping early ahead of an oversized second capsule latches PayloadTooLarge.
  let mut storage2 = [0u8; 4];
  let mut dec2 = CapsuleDecoder::with_buffer(&mut storage2[..], CapsuleFilter::DatagramOnly);
  {
    let mut items = dec2.feed(&[0, 0, 0, 10, 1, 2]);
    let first = items.next().unwrap().expect("first empty capsule");
    assert_eq!(first.payload(), b"");
  }
  assert_eq!(dec2.fin(), Err(CapsuleError::PayloadTooLarge));
  assert_eq!(
    dec2.feed(&[3, 4]).next(),
    Err(CapsuleError::PayloadTooLarge)
  );
}

mod properties {
  use super::*;
  use proptest::prelude::*;

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 8 } else { 64 }))]

    #[test]
    fn capsule_chunk_invariance(
      payload in proptest::collection::vec(any::<u8>(), 0..=48),
      split in 0usize..=64,
    ) {
      let mut wire = [0u8; 64];
      let n = encode_datagram_capsule(&payload, &mut wire).unwrap();
      let cut = split.min(n);
      let mut storage = [0u8; 64];
      let mut dec = CapsuleDecoder::with_buffer(&mut storage[..], CapsuleFilter::DatagramOnly);
      let mut found = false;
      {
        let mut items = dec.feed(&wire[..cut]);
        if let Some(c) = items.next().unwrap() {
          prop_assert_eq!(c.payload(), payload.as_slice());
          found = true;
        }
      }
      {
        let mut items = dec.feed(&wire[cut..n]);
        if let Some(c) = items.next().unwrap() {
          prop_assert!(!found);
          prop_assert_eq!(c.payload(), payload.as_slice());
          found = true;
        }
      }
      prop_assert!(found);
      prop_assert_eq!(dec.fin(), Ok(()));
    }

    #[test]
    fn parse_capsule_protocol_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..=64)) {
      let _ = parse_capsule_protocol(&bytes);
    }
  }
}
