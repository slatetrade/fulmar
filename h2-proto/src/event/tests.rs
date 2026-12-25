use super::*;

#[test]
fn transmit_single_and_vectored_segments_and_redacted_debug() {
  let t1 = Transmit::new(b"secret-header-value");
  assert_eq!(t1.segments(), &[&b"secret-header-value"[..]]);
  assert_eq!(t1.bytes(), b"secret-header-value");
  assert_eq!(t1.len(), 19);
  assert!(!t1.is_empty());

  let t2 = Transmit::with_segments([b"HDR9BYTES", b"secret-body"], 2);
  assert_eq!(t2.segments(), &[&b"HDR9BYTES"[..], &b"secret-body"[..]]);
  assert_eq!(t2.bytes(), b"HDR9BYTES");
  assert_eq!(t2.len(), 20);

  // Over-large seg_count is clamped to 2.
  let t3 = Transmit::with_segments([b"a", b"b"], 99);
  assert_eq!(t3.segments().len(), 2);

  #[cfg(feature = "std")]
  {
    let dbg = std::format!("{t1:?}");
    assert!(!dbg.contains("secret"));
    assert!(dbg.contains("len: 19"));
  }
}

#[test]
fn event_and_inbound_item_accessors() {
  let sid = StreamId::new(3).expect("sid");
  let se = SettingsEvent::new(Settings::new().with_enable_connect_protocol(true), true);
  assert!(se.is_initial());
  assert!(se.peer_settings().enable_connect_protocol());
  assert!(Event::PeerSettings(se).is_peer_settings());

  let pe = PingEvent::new(*b"12345678", false);
  assert_eq!(pe.opaque_data(), b"12345678");
  assert!(!pe.is_ack());

  let ge = GoAwayEvent::new(sid, H2Error::NoError, 4);
  assert_eq!(
    (ge.last_stream_id(), ge.error_code(), ge.debug_len()),
    (sid, H2Error::NoError, 4)
  );

  let sga = StreamGoAwayEvent::new(sid, H2Error::NoError);
  assert_eq!(
    (sga.stream_id(), sga.error_code(), sga.is_retryable()),
    (sid, H2Error::NoError, true)
  );
  assert!(Event::StreamGoAway(sga).is_stream_go_away());

  let re = RstStreamEvent::new(sid, H2Error::Cancel);
  assert_eq!((re.stream_id(), re.error_code()), (sid, H2Error::Cancel));

  let wu = WindowUpdateEvent::new(StreamId::ZERO, 1024);
  assert_eq!((wu.stream_id(), wu.increment()), (StreamId::ZERO, 1024));

  let pu = PriorityUpdateEvent::new(sid, Priority::new(1, true).expect("p"));
  assert_eq!((pu.stream_id(), pu.priority().urgency()), (sid, 1));

  let data = DataItem::new(sid, b"hello", 9, true);
  assert_eq!(
    (data.stream_id(), data.payload(), data.end_stream()),
    (sid, &b"hello"[..], true)
  );
  assert_eq!(data.place(), 9..14);
  assert!(InboundItem::Data(data).is_data());
}
