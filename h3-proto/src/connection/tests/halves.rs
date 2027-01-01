//! One half of a stream ends and the other goes on: `handle_stop_sending`,
//! `stop_receiving`, what `provide_stream` answers, and `is_stream_blocked`.

use super::*;

/// The code that the tests stop and reset with.
const CODE: u64 = H3Error::RequestCancelled.code();

/// A request with a body of five octets.
const UPLOAD: [(&str, &str); 5] = [
  (":method", "POST"),
  (":scheme", "https"),
  (":path", "/"),
  (":authority", "a"),
  ("content-length", "5"),
];

/// A request whose body may end anywhere.
const OPEN_UPLOAD: [(&str, &str); 4] = [
  (":method", "POST"),
  (":scheme", "https"),
  (":path", "/"),
  (":authority", "a"),
];

/// An answer with a field that an encoder with a dynamic table puts there.
const ANSWER: [(&str, &str); 2] = [(":status", "200"), ("x-kept", "in the table")];

const REQUEST: StreamId = StreamId::new(0);

/// The peer's SETTINGS: a dynamic table of 4,096 octets, and four streams that may block.
const TABLE: [u8; 5] = [0x01, 0x50, 0x00, 0x07, 0x04];

/// A started connection that has sent its setup and has the peer's SETTINGS. With
/// `dynamic` both sides have a dynamic table, and the peer's encoder stream is open.
fn started<Ro: Role>(dynamic: bool) -> Connection<Ro, General> {
  let (table, blocked) = if dynamic { (4096, 4) } else { (0, 0) };
  let limits = Limits::new().with_qpack(table, blocked, table);
  let mut c = Connection::<Ro, General>::new(limits);
  let _ = start_and_open_setup(&mut c, if Ro::IS_CLIENT { 2 } else { 3 });
  let settings: &[u8] = if dynamic { &TABLE } else { &[] };
  assert_eq!(
    feed_control(&mut c, &peer_control_settings(settings)),
    Ok(())
  );
  if dynamic {
    assert_eq!(feed(&mut c, peer_encoder::<Ro>(), &[0x02]), Ok(Vec::new()));
  }
  drain_transmits(&mut c);
  c
}

/// The peer's QPACK encoder stream.
const fn peer_encoder<Ro: Role>() -> StreamId {
  StreamId::new(if Ro::IS_CLIENT { 7 } else { 6 })
}

/// What a stream gave the driver.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Got {
  Head,
  Data(Vec<u8>),
  Trailers,
}

fn data(octets: &[u8]) -> Got {
  Got::Data(octets.to_vec())
}

/// Gives `bytes` to the connection, and says what came out.
fn feed<Ro: Role, Mo: Mode>(
  c: &mut Connection<Ro, Mo>,
  id: StreamId,
  bytes: &[u8],
) -> Result<Vec<Got>, Error> {
  let mut scratch = std::vec![0u8; 1024];
  let mut got = Vec::new();
  let mut frames = c.handle_stream(id, bytes, &mut scratch)?;
  while let Some(frame) = frames.next().map_err(Error::Protocol)? {
    got.push(match frame {
      Frame::Request(_) | Frame::Response { .. } => Got::Head,
      Frame::Trailers(_) => Got::Trailers,
      Frame::Data(octets) => data(octets.payload()),
      Frame::PushPromise(_) => panic!("nobody promises anything here"),
      Frame::HeadersTooLarge => panic!("no head is too large here"),
    });
  }
  Ok(got)
}

/// One transmit: its kind, its octets, and whether it ends the stream.
type Sent = (StreamKind, Vec<u8>, bool);

/// Everything that the connection wants to send now.
fn sent<Ro: Role, Mo: Mode>(c: &mut Connection<Ro, Mo>) -> Vec<Sent> {
  let mut out = Vec::new();
  while let Some(t) = c.poll_transmit() {
    out.push((t.kind(), transmit_all_bytes(&t), t.fin()));
  }
  out
}

/// What of `sent` is for stream `id`.
fn of(id: StreamId, sent: Vec<Sent>) -> Vec<Sent> {
  sent
    .into_iter()
    .filter(|(kind, ..)| match *kind {
      StreamKind::Existing(at)
      | StreamKind::ResetStream { id: at, .. }
      | StreamKind::StopSending { id: at, .. } => at == id,
      _ => false,
    })
    .collect()
}

/// Everything that the connection wants to send now for stream `id`.
fn sent_on<Ro: Role, Mo: Mode>(c: &mut Connection<Ro, Mo>, id: StreamId) -> Vec<Sent> {
  let all = sent(c);
  of(id, all)
}

fn stop(id: StreamId, code: u64) -> Sent {
  (StreamKind::StopSending { id, code }, Vec::new(), false)
}

fn reset(id: StreamId, code: u64) -> Sent {
  (StreamKind::ResetStream { id, code }, Vec::new(), false)
}

const NOT_AFTER_THE_END: Result<(), Error> = Err(Error::Protocol(H3Error::FrameUnexpected));

/// Every later send on a stream whose sending half is over.
fn no_send_follows<Ro: Role>(
  c: &mut Connection<Ro, General>,
  id: StreamId,
  answer: &Result<(), Error>,
) {
  assert_eq!(
    &c.send_data_on(id, bytes::Bytes::from_static(b"more")),
    answer
  );
  assert_eq!(&c.send_trailers(id, &[("x-check", "ok")][..]), answer);
  assert_eq!(&c.finish(id), answer);
}

/// How far a sender has come when the peer stops it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Upto {
  Nothing,
  Head,
  Body,
  Fin,
  /// The first transmit of the stream is written in part.
  HalfWritten,
  Written,
}

const EACH_POINT: [Upto; 6] = [
  Upto::Nothing,
  Upto::Head,
  Upto::Body,
  Upto::Fin,
  Upto::HalfWritten,
  Upto::Written,
];

/// Writes the first octet of the first transmit for `id`.
fn write_one_octet<Ro: Role>(c: &mut Connection<Ro, General>, id: StreamId) {
  loop {
    let kind = c
      .poll_transmit()
      .expect("something waits for the stream")
      .kind();
    if kind == StreamKind::Existing(id) {
      break;
    }
  }
  c.consume_transmit(1);
}

#[test]
fn a_stop_ends_one_half() {
  for dynamic in [false, true] {
    for ended in [false, true] {
      for upto in EACH_POINT {
        let case = std::format!("dynamic={dynamic} ended={ended} upto={upto:?}");
        let mut s = started::<Server>(dynamic);
        s.provide_stream(StreamRole::Request, REQUEST);
        let mut request = request_headers_frame(&UPLOAD);
        request.extend_from_slice(&data_frame(b"ab"));
        assert_eq!(
          feed(&mut s, REQUEST, &request),
          Ok(std::vec![Got::Head, data(b"ab")])
        );
        if ended {
          assert_eq!(
            feed(&mut s, REQUEST, &data_frame(b"cde")),
            Ok(std::vec![data(b"cde")])
          );
          assert_eq!(s.handle_stream_fin(REQUEST), Ok(()));
        }
        if upto >= Upto::Head {
          s.send_response(REQUEST, &ANSWER[..], true).expect("head");
        }
        if upto >= Upto::Body {
          s.send_data_on(REQUEST, bytes::Bytes::from_static(b"answer"))
            .expect("body");
        }
        if upto >= Upto::Fin {
          s.finish(REQUEST).expect("end");
        }
        match upto {
          Upto::HalfWritten => write_one_octet(&mut s, REQUEST),
          Upto::Written => {
            drain_transmits(&mut s);
          }
          _ => {}
        }

        s.handle_stop_sending(REQUEST);
        assert_eq!(sent_on(&mut s, REQUEST), Vec::new(), "{case}");
        // A second one changes nothing.
        s.handle_stop_sending(REQUEST);
        if ended {
          assert!(s.streams.get(REQUEST).is_none(), "{case}");
          no_send_follows(&mut s, REQUEST, &Err(Error::Closed));
        } else {
          no_send_follows(&mut s, REQUEST, &NOT_AFTER_THE_END);
          assert_eq!(
            s.send_response(REQUEST, &ANSWER[..], true),
            NOT_AFTER_THE_END,
            "{case}"
          );
          // The rest of the request comes, and its end gets its verdict.
          assert_eq!(
            feed(&mut s, REQUEST, &data_frame(b"cde")),
            Ok(std::vec![data(b"cde")]),
            "{case}"
          );
          assert_eq!(s.handle_stream_fin(REQUEST), Ok(()), "{case}");
          assert!(s.streams.get(REQUEST).is_none(), "{case}");
        }
        assert_eq!(sent_on(&mut s, REQUEST), Vec::new(), "{case}");
        assert_eq!(s.poll_event(), None, "{case}");
        assert!(!s.is_failed(), "{case}");
      }
    }
  }
}

#[test]
fn a_short_request_is_still_refused_after_a_stop() {
  // The peer's half goes on with its rules: a body short of its length is malformed.
  let mut s = started::<Server>(false);
  s.provide_stream(StreamRole::Request, REQUEST);
  let mut request = request_headers_frame(&UPLOAD);
  request.extend_from_slice(&data_frame(b"ab"));
  assert_eq!(
    feed(&mut s, REQUEST, &request),
    Ok(std::vec![Got::Head, data(b"ab")])
  );
  s.handle_stop_sending(REQUEST);
  assert_eq!(
    s.handle_stream_fin(REQUEST),
    Err(Error::Protocol(H3Error::MessageError))
  );
  assert!(s.streams.get(REQUEST).is_none());
  assert_eq!(sent_on(&mut s, REQUEST), Vec::new(), "both halves are over");
}

#[test]
fn a_stopped_stream_is_not_reset_twice() {
  // The driver has reset our half by itself. Whatever ends the stream now, the core
  // signals the peer's half alone.
  let malformed = H3Error::MessageError.code();
  let stopped = || {
    let mut s = started::<Server>(false);
    s.provide_stream(StreamRole::Request, REQUEST);
    assert_eq!(
      feed(&mut s, REQUEST, &request_headers_frame(&UPLOAD)),
      Ok(std::vec![Got::Head])
    );
    s.handle_stop_sending(REQUEST);
    s
  };
  // The driver gives the stream up.
  let mut s = stopped();
  s.reset_stream(REQUEST, CODE);
  assert_eq!(sent_on(&mut s, REQUEST), std::vec![stop(REQUEST, CODE)]);
  assert!(s.streams.get(REQUEST).is_none());
  // The body is longer than its length says: found while the frames are read.
  let mut s = stopped();
  assert_eq!(
    feed(&mut s, REQUEST, &data_frame(b"abcdef")),
    Err(Error::Protocol(H3Error::MessageError))
  );
  assert_eq!(
    sent_on(&mut s, REQUEST),
    std::vec![stop(REQUEST, malformed)]
  );
  assert!(s.streams.get(REQUEST).is_none());
}

#[test]
fn a_stopped_client_still_gets_its_answer() {
  for dynamic in [false, true] {
    for upto in EACH_POINT {
      let case = std::format!("dynamic={dynamic} upto={upto:?}");
      let mut c = started::<Client>(dynamic);
      c.open_request(REQUEST, &UPLOAD[..]).expect("head");
      if upto >= Upto::Body {
        c.send_data_on(REQUEST, bytes::Bytes::from_static(b"abcde"))
          .expect("body");
      }
      if upto >= Upto::Fin {
        c.finish(REQUEST).expect("end");
      }
      match upto {
        Upto::HalfWritten => write_one_octet(&mut c, REQUEST),
        Upto::Written => {
          drain_transmits(&mut c);
        }
        _ => {}
      }
      c.handle_stop_sending(REQUEST);
      assert_eq!(sent_on(&mut c, REQUEST), Vec::new(), "{case}");
      no_send_follows(&mut c, REQUEST, &NOT_AFTER_THE_END);

      assert_eq!(
        feed(&mut c, REQUEST, &request_headers_frame(&ANSWER)),
        Ok(std::vec![Got::Head]),
        "{case}"
      );
      assert_eq!(
        feed(&mut c, REQUEST, &data_frame(b"answer")),
        Ok(std::vec![data(b"answer")]),
        "{case}"
      );
      assert_eq!(
        feed(
          &mut c,
          REQUEST,
          &request_headers_frame(&[("x-check", "ok")])
        ),
        Ok(std::vec![Got::Trailers]),
        "{case}"
      );
      assert_eq!(c.handle_stream_fin(REQUEST), Ok(()), "{case}");
      assert!(c.streams.get(REQUEST).is_none(), "{case}");
      assert_eq!(sent_on(&mut c, REQUEST), Vec::new(), "{case}");
      assert_eq!(c.poll_event(), None, "{case}");
    }
  }
}

#[test]
fn a_stop_releases_table_references() {
  let mut s = started::<Server>(true);
  s.provide_stream(StreamRole::Request, REQUEST);
  assert_eq!(
    feed(&mut s, REQUEST, &request_headers_frame(&OPEN_UPLOAD)),
    Ok(std::vec![Got::Head])
  );
  s.send_response(REQUEST, &ANSWER[..], true).expect("head");
  let refs = |s: &Connection<Server, General>| {
    s.qpack_encoder_table()
      .expect("a dynamic table")
      .total_refs()
  };
  assert!(refs(&s) > 0, "the head refers to the entry it put in");
  s.handle_stop_sending(REQUEST);
  assert_eq!(
    refs(&s),
    0,
    "the head was never sent, so nothing holds the entry"
  );
}

#[test]
fn nobody_may_stop_a_critical_stream() {
  fn each<Ro: Role>() {
    for n in 0..3u64 {
      let mut c = Connection::<Ro, General>::new(Limits::new());
      let control = start_and_open_setup(&mut c, if Ro::IS_CLIENT { 2 } else { 3 });
      let id = StreamId::new(control.get() + 4 * n);
      c.handle_stop_sending(id);
      assert_eq!(
        c.poll_event(),
        Some(Event::ConnError(H3Error::ClosedCriticalStream)),
        "{id:?}"
      );
      assert_eq!(c.poll_event(), None);
      assert!(c.poll_transmit().is_none());
    }
    // The peer's own streams are not ours to stop sending on.
    let mut c = started::<Ro>(true);
    let control = if Ro::IS_CLIENT { 3 } else { 2 };
    for id in [
      StreamId::new(control),
      peer_encoder::<Ro>(),
      StreamId::new(40),
    ] {
      c.handle_stop_sending(id);
      assert!(!c.is_failed(), "{id:?}");
      assert_eq!(sent(&mut c), Vec::new());
    }
  }
  each::<Client>();
  each::<Server>();
}

/// A server that has got the head of a request and two octets of its body.
fn server_in_a_body(dynamic: bool) -> Connection<Server, General> {
  let mut s = started::<Server>(dynamic);
  s.provide_stream(StreamRole::Request, REQUEST);
  let mut request = request_headers_frame(&OPEN_UPLOAD);
  request.extend_from_slice(&data_frame(b"ab"));
  assert_eq!(
    feed(&mut s, REQUEST, &request),
    Ok(std::vec![Got::Head, data(b"ab")])
  );
  s
}

/// A trailing section that refers to the dynamic entry `inserts - 1`.
fn section_after(inserts: u8) -> Vec<u8> {
  headers_frame_from_qpack(&[inserts + 1, 0x00, 0x80])
}

/// The encoder stream's octets that put one more entry into the table.
fn one_insert(first: bool) -> Vec<u8> {
  let mut enc = Vec::new();
  if first {
    qpack::push_set_capacity(&mut enc, 4096).unwrap();
  }
  qpack::push_insert_literal(&mut enc, b"x-entry", b"1").unwrap();
  enc
}

#[test]
fn stop_receiving_leaves_our_half() {
  #[derive(Debug, Clone, Copy)]
  enum At {
    Head,
    MidFrame,
    Blocked,
  }
  for at in [At::Head, At::MidFrame, At::Blocked] {
    let mut s = server_in_a_body(true);
    match at {
      At::Head => {}
      // A DATA frame of which more is to come.
      At::MidFrame => assert_eq!(
        feed(&mut s, REQUEST, &[0x00, 0x05, b'c']),
        Ok(std::vec![data(b"c")])
      ),
      At::Blocked => {
        assert_eq!(feed(&mut s, REQUEST, &section_after(1)), Ok(Vec::new()));
        assert!(s.is_stream_blocked(REQUEST));
      }
    }
    s.stop_receiving(REQUEST, CODE);
    assert_eq!(
      sent_on(&mut s, REQUEST),
      std::vec![stop(REQUEST, CODE)],
      "{at:?}"
    );
    // Again: nothing.
    s.stop_receiving(REQUEST, CODE);
    assert_eq!(sent_on(&mut s, REQUEST), Vec::new());

    s.send_response(REQUEST, &ANSWER[..], true).expect("head");
    s.send_data_on(REQUEST, bytes::Bytes::from_static(b"answer"))
      .expect("body");
    assert!(s.streams.get(REQUEST).is_some(), "our half goes on");
    s.finish(REQUEST).expect("end");
    assert!(s.streams.get(REQUEST).is_none(), "{at:?}");
    let out = sent_on(&mut s, REQUEST);
    assert_eq!(out.len(), 3, "{at:?}: {out:?}");
    assert!(
      out
        .iter()
        .all(|(kind, ..)| *kind == StreamKind::Existing(REQUEST))
    );
    assert!(out[2].2, "the answer ends");
    assert_eq!(s.poll_event(), None);
    assert!(!s.is_failed());
  }
}

#[test]
fn a_client_stops_an_answer_and_finishes_its_upload() {
  let mut c = started::<Client>(false);
  c.open_request(REQUEST, &UPLOAD[..]).expect("head");
  drain_transmits(&mut c);
  c.stop_receiving(REQUEST, CODE);
  assert_eq!(sent_on(&mut c, REQUEST), std::vec![stop(REQUEST, CODE)]);
  c.send_data_on(REQUEST, bytes::Bytes::from_static(b"abcde"))
    .expect("body");
  c.finish(REQUEST).expect("end");
  assert_eq!(sent_on(&mut c, REQUEST).len(), 2);
  assert!(c.streams.get(REQUEST).is_none());
  // An answer that was under way when the server heard of it.
  assert_eq!(
    feed(&mut c, REQUEST, &request_headers_frame(&ANSWER)),
    Ok(Vec::new())
  );
  assert_eq!(c.handle_stream_fin(REQUEST), Err(Error::Closed));
}

#[test]
fn stop_receiving_tells_qpack() {
  // The inserts come after the stop, or before it with their event not taken yet.
  for inserted in [false, true] {
    let mut s = server_in_a_body(true);
    assert_eq!(feed(&mut s, REQUEST, &section_after(1)), Ok(Vec::new()));
    assert_eq!(s.qpack_blocked_streams(), 1);
    if inserted {
      assert_eq!(
        feed(&mut s, peer_encoder::<Server>(), &one_insert(true)),
        Ok(Vec::new())
      );
    }
    drain_transmits(&mut s);
    s.stop_receiving(REQUEST, CODE);
    assert_eq!(s.qpack_blocked_streams(), 0);
    assert!(!s.is_stream_blocked(REQUEST));
    // Stream Cancellation of stream 0 (RFC 9204 §4.4.2) on our decoder stream.
    let cancelled = sent_on(&mut s, StreamId::new(11));
    assert_eq!(cancelled.len(), 1);
    assert_eq!(cancelled[0].1.first(), Some(&0x40), "{cancelled:?}");
    if !inserted {
      assert_eq!(
        feed(&mut s, peer_encoder::<Server>(), &one_insert(true)),
        Ok(Vec::new())
      );
    }
    assert_eq!(s.poll_event(), None, "nothing waits any more");
    // The place among the blocked streams is free: four others may wait.
    for n in 1..=4 {
      let id = StreamId::new(4 * n);
      s.provide_stream(StreamRole::Request, id);
      let head = headers_frame_from_qpack(&[0x03, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80]);
      assert_eq!(feed(&mut s, id, &head), Ok(Vec::new()));
      assert!(s.is_stream_blocked(id));
    }
    assert!(!s.is_failed());
  }
}

#[test]
fn after_a_stop_nothing_is_whole() {
  fn late<Ro: Role>(mut c: Connection<Ro, General>) {
    c.stop_receiving(REQUEST, CODE);
    assert_eq!(sent_on(&mut c, REQUEST), std::vec![stop(REQUEST, CODE)]);
    // A whole frame, half a frame, and what is no frame at all.
    for bytes in [&data_frame(b"cde")[..], &[0x01, 0x40], &[0xff; 9], b""] {
      assert_eq!(feed(&mut c, REQUEST, bytes), Ok(Vec::new()));
    }
    assert_eq!(c.handle_stream_fin(REQUEST), Err(Error::Closed));
    c.handle_stream_reset(REQUEST, CODE);
    assert_eq!(c.poll_event(), None);
    assert_eq!(sent(&mut c), Vec::new());
    assert!(!c.is_failed());
    assert!(c.streams.get(REQUEST).is_some(), "our half goes on");
  }
  late(server_in_a_body(false));
  let mut c = started::<Client>(false);
  c.open_request(REQUEST, &OPEN_UPLOAD[..]).expect("head");
  drain_transmits(&mut c);
  late(c);
}

#[test]
fn a_stop_that_the_peer_forestalls_is_not_sent() {
  // RFC 9000 §3.5: a STOP_SENDING for a stream that has ended helps nobody.
  for with_fin in [false, true] {
    let mut s = server_in_a_body(false);
    s.stop_receiving(REQUEST, CODE);
    if with_fin {
      assert_eq!(s.handle_stream_fin(REQUEST), Err(Error::Closed));
    } else {
      s.handle_stream_reset(REQUEST, CODE);
    }
    assert_eq!(sent_on(&mut s, REQUEST), Vec::new());
    s.send_response(REQUEST, &ANSWER[..], true).expect("head");
    s.finish(REQUEST).expect("end");
    assert!(s.streams.get(REQUEST).is_none());
  }
}

#[test]
fn a_reset_joins_a_stop_that_waits() {
  let other = H3Error::InternalError.code();
  // The stop has not been sent: the reset takes no second place.
  let mut s = server_in_a_body(false);
  s.stop_receiving(REQUEST, CODE);
  s.reset_stream(REQUEST, other);
  assert_eq!(
    sent_on(&mut s, REQUEST),
    std::vec![reset(REQUEST, other), stop(REQUEST, CODE)]
  );
  assert!(s.streams.get(REQUEST).is_none());
  // It has been sent: the reset alone.
  let mut s = server_in_a_body(false);
  s.stop_receiving(REQUEST, CODE);
  drain_transmits(&mut s);
  s.reset_stream(REQUEST, other);
  assert_eq!(sent_on(&mut s, REQUEST), std::vec![reset(REQUEST, other)]);
}

#[test]
fn a_fifth_stop_that_nobody_polled_fails_the_connection() {
  let mut s = started::<Server>(false);
  let head = request_headers_frame(&OPEN_UPLOAD);
  for n in 0..5u64 {
    let id = StreamId::new(4 * n);
    s.provide_stream(StreamRole::Request, id);
    assert_eq!(feed(&mut s, id, &head), Ok(std::vec![Got::Head]));
    assert!(!s.is_failed());
    s.stop_receiving(id, CODE);
  }
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::ExcessiveLoad))
  );
}

#[test]
fn only_a_request_is_stopped_this_way() {
  // A push is given up with `cancel_push`, and the other ids name no request.
  let mut c = fin_verdict_push_client();
  let push = StreamId::new(15);
  let mut wire = std::vec![0x01u8, 0x00];
  wire.extend_from_slice(&request_headers_frame(&ANSWER));
  assert_eq!(feed(&mut c, push, &wire), Ok(std::vec![Got::Head]));
  for id in [push.get(), 2, 3, 40, 41] {
    c.stop_receiving(StreamId::new(id), CODE);
  }
  assert_eq!(sent(&mut c), Vec::new());
  assert_eq!(
    feed(&mut c, push, &data_frame(b"pushed")),
    Ok(std::vec![data(b"pushed")])
  );
  assert!(!c.is_failed());
}

/// One way in which one half of a stream ends, or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
  Finish,
  StopSending,
  StopReceiving,
  PeerFin,
  PeerReset,
  /// A reset with `H3_NO_ERROR`, which leaves a server's answer alone.
  PeerResetNoError,
}

const EACH_END: [End; 6] = [
  End::Finish,
  End::StopSending,
  End::StopReceiving,
  End::PeerFin,
  End::PeerReset,
  End::PeerResetNoError,
];

/// Ends the halves of a stream in the order of `ends`, polling after each when `eager`.
fn end_in_order<Ro: Role>(mut c: Connection<Ro, General>, ends: &[End], eager: bool) {
  let case = std::format!("client={} ends={ends:?} eager={eager}", Ro::IS_CLIENT);
  let (mut ours, mut theirs) = (true, true);
  // The signals that must go out, and the FIN. What nobody has polled may be taken back.
  let (mut reset, mut stop, mut fin) = (false, false, false);
  let mut out = Vec::new();
  for &end in ends {
    match end {
      End::Finish => {
        assert_eq!(c.finish(REQUEST).is_ok(), ours, "{case}");
        fin |= ours;
        ours = false;
      }
      End::StopSending => {
        c.handle_stop_sending(REQUEST);
        fin &= eager;
        ours = false;
      }
      End::StopReceiving => {
        c.stop_receiving(REQUEST, CODE);
        stop |= theirs;
        theirs = false;
      }
      End::PeerFin => {
        let verdict = c.handle_stream_fin(REQUEST);
        assert_eq!(
          verdict,
          if theirs { Ok(()) } else { Err(Error::Closed) },
          "{case}"
        );
        stop &= eager;
        theirs = false;
      }
      End::PeerReset | End::PeerResetNoError => {
        let code = if end == End::PeerReset {
          CODE
        } else {
          H3Error::NoError.code()
        };
        c.handle_stream_reset(REQUEST, code);
        if theirs && (Ro::IS_CLIENT || end == End::PeerReset) {
          // The peer gives the whole exchange up. A FIN that has gone out stands.
          reset = ours || (fin && !eager);
          fin &= eager;
          ours = false;
        }
        stop &= eager;
        theirs = false;
      }
    }
    if eager {
      out.extend(sent_on(&mut c, REQUEST));
    }
  }
  out.extend(sent_on(&mut c, REQUEST));
  let resets = out
    .iter()
    .filter(|t| matches!(t.0, StreamKind::ResetStream { .. }))
    .count();
  let stops = out
    .iter()
    .filter(|t| matches!(t.0, StreamKind::StopSending { .. }))
    .count();
  let fins = out.iter().filter(|t| t.2).count();
  assert_eq!(
    (resets, stops, fins),
    (usize::from(reset), usize::from(stop), usize::from(fin)),
    "{case}: {out:?}"
  );
  assert_eq!(
    c.streams.get(REQUEST).is_some(),
    ours || theirs,
    "the stream is known while one half goes on: {case}"
  );
  assert_eq!(c.poll_event(), None, "{case}");
  assert!(!c.is_failed(), "{case}");
}

#[test]
fn both_halves_end_in_either_order() {
  fn server() -> Connection<Server, General> {
    let mut s = server_in_a_body(false);
    s.send_response(REQUEST, &ANSWER[..], true).expect("head");
    s.send_data_on(REQUEST, bytes::Bytes::from_static(b"answer"))
      .expect("body");
    s
  }
  fn client() -> Connection<Client, General> {
    let mut c = started::<Client>(false);
    c.open_request(REQUEST, &OPEN_UPLOAD[..]).expect("head");
    c.send_data_on(REQUEST, bytes::Bytes::from_static(b"ab"))
      .expect("body");
    assert_eq!(
      feed(&mut c, REQUEST, &request_headers_frame(&ANSWER)),
      Ok(std::vec![Got::Head])
    );
    c
  }
  // QUIC tells a receiver of one end of a stream: its FIN, or one reset.
  let possible = |ends: &[End]| {
    let peer = [End::PeerFin, End::PeerReset, End::PeerResetNoError];
    let distinct = (1..ends.len()).all(|n| !ends[..n].contains(&ends[n]));
    distinct && ends.iter().filter(|e| peer.contains(e)).count() <= 1
  };
  let mut runs = 0;
  let mut run = |ends: &[End]| {
    if possible(ends) {
      for eager in [false, true] {
        end_in_order(server(), ends, eager);
        end_in_order(client(), ends, eager);
        runs += 1;
      }
    }
  };
  for a in EACH_END {
    run(&[a]);
    for b in EACH_END {
      run(&[a, b]);
      for c in EACH_END {
        run(&[a, b, c]);
      }
    }
  }
  assert_eq!(runs, 2 * (6 + 24 + 60));
}

#[test]
fn provide_says_what_happened() {
  let mut s = Connection::<Server, General>::new(Limits::new());
  let control = start_and_open_setup(&mut s, 3);
  let id = |n: u64| StreamId::new(4 * n);
  assert_eq!(
    s.provide_stream(StreamRole::Request, id(0)),
    Provided::Registered
  );
  assert_eq!(
    s.provide_stream(StreamRole::Request, id(0)),
    Provided::Registered,
    "known already"
  );
  assert_eq!(
    s.provide_stream(StreamRole::ControlOut, control),
    Provided::Registered,
    "bound already"
  );
  // Stopped, and its STOP_SENDING still waits: the stream itself goes on.
  s.stop_receiving(id(0), CODE);
  assert_eq!(
    s.provide_stream(StreamRole::Request, id(0)),
    Provided::Registered
  );
  // Reset by us, and the reset still waits.
  s.reset_stream(id(0), CODE);
  assert_eq!(
    s.provide_stream(StreamRole::Request, id(0)),
    Provided::Rejected
  );
  // Reset by the client, and our own reset still waits.
  assert_eq!(
    s.provide_stream(StreamRole::Request, id(1)),
    Provided::Registered
  );
  s.handle_stream_reset(id(1), CODE);
  assert_eq!(
    s.provide_stream(StreamRole::Request, id(1)),
    Provided::Rejected
  );
  // At and above the identifier of our GOAWAY.
  assert_eq!(s.goaway(), Ok(Some(8)));
  for n in [2, 3, 2] {
    assert_eq!(
      s.provide_stream(StreamRole::Request, id(n)),
      Provided::Rejected
    );
  }
  assert!(!s.is_failed());

  // Neither a request nor a client's stream: the connection fails, and stays failed.
  assert_eq!(
    s.provide_stream(StreamRole::Request, StreamId::new(1)),
    Provided::Failed
  );
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::StreamCreation))
  );
  assert_eq!(
    s.provide_stream(StreamRole::Request, id(4)),
    Provided::Failed
  );
  // A critical role bound to a second stream.
  let mut c = Connection::<Client, General>::new(Limits::new());
  let control = start_and_open_setup(&mut c, 2);
  assert_eq!(
    c.provide_stream(StreamRole::ControlOut, StreamId::new(control.get() + 40)),
    Provided::Failed
  );
  assert_eq!(
    c.poll_event(),
    Some(Event::ConnError(H3Error::StreamCreation))
  );
}

// ── a tunnel, and a push ────────────────────────────────────────────────────────────

#[test]
fn a_stopped_tunnel_stays_connected() {
  let mut h = Harness::new();
  h.run_until_established();
  let id = h.request_id.expect("the tunnel's stream");
  h.server.send_data(b"queued").expect("open");
  h.server.handle_stop_sending(id);
  assert_eq!(h.server.send_data(b"more"), Err(Error::Closed));
  assert_eq!(h.server.poll_event(), None, "no Reset");
  assert!(h.server.is_established());
  // The client's half goes on.
  h.client.send_data(b"up").expect("open");
  h.pump();
  assert_eq!(h.server_rx, b"up");
  assert_eq!(h.client_rx, b"", "what was queued is gone");
  // And no FIN follows on a half that is over.
  h.server.close();
  assert_eq!(sent_on(&mut h.server, id), Vec::new());

  // Both halves are over: the stream is gone, and nothing follows either.
  let mut h = Harness::new();
  h.run_until_established();
  let id = h.request_id.expect("the tunnel's stream");
  assert_eq!(h.client.handle_stream_fin(id), Ok(()));
  assert_eq!(h.client.poll_event(), Some(Event::PeerClosed));
  h.client.handle_stop_sending(id);
  assert!(h.client.streams.get(id).is_none());
  assert_eq!(h.client.send_data(b"more"), Err(Error::Closed));
  assert!(!h.client.is_failed());
}

#[test]
fn a_tunnel_stopped_before_its_answer_is_not_accepted() {
  let mut s = server_request_observed_not_yet_accepted(REQUEST);
  s.handle_stop_sending(REQUEST);
  assert_eq!(s.accept_with(&RESPONSE[..]), Err(Error::Closed));
  assert!(!s.is_established());
  assert_eq!(sent_on(&mut s, REQUEST), Vec::new());
}

#[test]
fn a_tunnel_may_stop_its_peer() {
  let mut h = Harness::new();
  h.run_until_established();
  let id = h.request_id.expect("the tunnel's stream");
  h.client.stop_receiving(id, CODE);
  assert_eq!(sent_on(&mut h.client, id), std::vec![stop(id, CODE)]);
  assert_eq!(
    feed(&mut h.client, id, &data_frame(b"late")),
    Ok(Vec::new())
  );
  // The server's driver answers with a reset, which says nothing new.
  h.client.handle_stream_reset(id, CODE);
  assert_eq!(h.client.poll_event(), None);
  assert!(!h.client.is_terminal());
  h.client.send_data(b"up").expect("our half goes on");
  h.pump();
  assert_eq!(h.server_rx, b"up");
}

#[test]
fn a_stopped_push_ends_as_a_reset_one_without_the_reset() {
  let push = StreamId::new(15);
  let pair_upto = |upto: Upto| {
    let (mut client, mut server) = setup_general_pair_for_push();
    client.open_request(REQUEST, &GET_REQUEST[..]).unwrap();
    client.set_max_push_id(5).unwrap();
    for (kind, bytes, _) in sent(&mut client) {
      let StreamKind::Existing(id) = kind else {
        panic!("the setup is over")
      };
      if id == REQUEST {
        server.provide_stream(StreamRole::Request, id);
      }
      feed(&mut server, id, &bytes).expect("from an honest client");
    }
    let _ = server.poll_event();
    server
      .send_push_promise(REQUEST, 0, PUSH_PROMISE_GET)
      .unwrap();
    server.open_push_stream(push, 0).unwrap();
    if upto >= Upto::Head {
      server.send_response(push, PUSH_RESPONSE_200, true).unwrap();
    }
    if upto >= Upto::Body {
      server
        .send_data_on(push, bytes::Bytes::from_static(b"pushed"))
        .unwrap();
    }
    if upto >= Upto::Fin {
      server.finish(push).unwrap();
    }
    match upto {
      Upto::HalfWritten => write_one_octet(&mut server, push),
      Upto::Written => {
        drain_transmits(&mut server);
      }
      _ => {}
    }
    server
  };
  for upto in EACH_POINT {
    let mut stopped = pair_upto(upto);
    stopped.handle_stop_sending(push);
    let mut other = pair_upto(upto);
    other.reset_stream(push, CODE);
    let mut expected = sent(&mut other);
    let before = expected.len();
    expected.retain(|(kind, ..)| !kind.is_reset_stream());
    // One that is written to its end has nothing left to stop.
    assert_eq!(before - expected.len(), usize::from(upto != Upto::Written));
    let out = sent(&mut stopped);
    assert_eq!(out, expected, "{upto:?}");
    assert_eq!(of(push, out), Vec::new());
    assert!(stopped.streams.get(push).is_none());
    assert_eq!(stopped.push_stream_of(0), None);
    assert!(!stopped.is_failed());
  }
}

// ── a stream that waits for the peer's QPACK encoder ─────────────────────────────────

mod blocked {
  use proptest::prelude::*;

  use super::*;

  #[derive(Debug, Clone, Copy)]
  enum Step {
    /// One more entry comes on the encoder stream.
    Insert,
    /// A head on this stream that refers to the entry `ahead` of those that have come.
    Head {
      stream: u64,
      ahead: u8,
    },
    Bytes {
      stream: u64,
    },
    PeerReset {
      stream: u64,
    },
    StopReceiving {
      stream: u64,
    },
    Reset {
      stream: u64,
    },
    Events,
    Transmits,
  }

  const STREAMS: u64 = 5;

  fn step() -> impl Strategy<Value = Step> {
    let stream = 0..STREAMS;
    prop_oneof![
      3 => Just(Step::Insert),
      6 => (stream.clone(), 0u8..3).prop_map(|(stream, ahead)| Step::Head { stream, ahead }),
      2 => stream.clone().prop_map(|stream| Step::Bytes { stream }),
      1 => stream.clone().prop_map(|stream| Step::PeerReset { stream }),
      1 => stream.clone().prop_map(|stream| Step::StopReceiving { stream }),
      1 => stream.prop_map(|stream| Step::Reset { stream }),
      1 => Just(Step::Events),
      1 => Just(Step::Transmits),
    ]
  }

  /// A server after `steps`.
  fn after(steps: &[Step]) -> Connection<Server, General> {
    let id = |stream: u64| StreamId::new(4 * stream);
    let mut s = started::<Server>(true);
    for stream in 0..STREAMS {
      s.provide_stream(StreamRole::Request, id(stream));
    }
    let mut inserts = 0u8;
    for &step in steps {
      match step {
        Step::Insert => {
          let _ = feed(&mut s, peer_encoder::<Server>(), &one_insert(inserts == 0));
          inserts += 1;
        }
        Step::Head { stream, ahead } => {
          // GET, https, `/`, `:authority: a`, and the newest entry it needs.
          let needs = (inserts + ahead).max(1);
          let head =
            headers_frame_from_qpack(&[needs + 1, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80]);
          let _ = feed(&mut s, id(stream), &head);
        }
        Step::Bytes { stream } => {
          let _ = feed(&mut s, id(stream), &data_frame(b"body"));
        }
        Step::PeerReset { stream } => s.handle_stream_reset(id(stream), CODE),
        Step::StopReceiving { stream } => s.stop_receiving(id(stream), CODE),
        Step::Reset { stream } => s.reset_stream(id(stream), CODE),
        Step::Events => while s.poll_event().is_some() {},
        Step::Transmits => {
          drain_transmits(&mut s);
        }
      }
    }
    s
  }

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 2 } else { 64 }))]

    /// What `is_stream_blocked` says is what `handle_stream` would answer, after every
    /// step and for every stream, and asking changes nothing.
    #[test]
    fn blocked_means_blocked(
      steps in proptest::collection::vec(step(), 1..=(if cfg!(miri) { 6 } else { 16 })),
    ) {
      for upto in 1..=steps.len() {
        for stream in 0..=STREAMS {
          let id = StreamId::new(4 * stream);
          let mut s = after(&steps[..upto]);
          let said = s.is_stream_blocked(id);
          prop_assert_eq!(said, s.is_stream_blocked(id));
          let got = feed(&mut s, id, b"x");
          prop_assert_eq!(said, got == Err(Error::Blocked), "{:?} on {:?}", &steps[..upto], id);
        }
      }
    }
  }

  #[test]
  fn a_stream_that_is_ready_is_not_blocked() {
    let mut s = started::<Server>(true);
    s.provide_stream(StreamRole::Request, REQUEST);
    let head = headers_frame_from_qpack(&[0x02, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80]);
    assert_eq!(feed(&mut s, REQUEST, &head), Ok(Vec::new()));
    assert!(s.is_stream_blocked(REQUEST));
    assert_eq!(feed(&mut s, REQUEST, b"x"), Err(Error::Blocked));
    assert_eq!(
      feed(&mut s, peer_encoder::<Server>(), &one_insert(true)),
      Ok(Vec::new())
    );
    assert!(!s.is_stream_blocked(REQUEST), "the entry is here");
    assert_eq!(s.poll_event(), Some(Event::StreamUnblocked(REQUEST)));
    assert_eq!(feed(&mut s, REQUEST, b""), Ok(std::vec![Got::Head]));
    assert!(!s.is_stream_blocked(StreamId::new(44)), "nobody knows it");
  }

  #[cfg(not(miri))]
  #[test]
  fn handle_stream_after_reconcile_failure_does_not_return_blocked() {
    let mut c = Connection::<Client, General>::new(Limits::new().with_qpack(64, 1, 0));
    let _ = start_and_open_setup(&mut c, 2);
    assert_eq!(feed_control(&mut c, &peer_control_settings(&[])), Ok(()));
    c.open_request(
      REQUEST,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "a"),
      ],
    )
    .expect("open_request");
    c.set_max_push_id(0).expect("set_max_push_id");
    drain_transmits(&mut c);

    // Push stream 7 binds push ID 0 before its promise arrives.
    assert_eq!(
      feed(&mut c, StreamId::new(7), &[0x01, 0x00]),
      Ok(Vec::new())
    );

    // Open peer QPACK encoder stream 11, set table capacity to 64 (`3f 21`),
    // and feed 131,072 separate `:status 200` inserts without draining output
    // so the decoder output queue is completely full.
    let enc = StreamId::new(11);
    assert_eq!(feed(&mut c, enc, &[0x02, 0x3f, 0x21]), Ok(Vec::new()));
    let mut scratch = [0u8; 64];
    let insert = [0xd9, 0x03, b'2', b'0', b'0'];
    for _ in 0..131_072 {
      let mut frames = c
        .handle_stream(enc, &insert, &mut scratch)
        .expect("qpack insert");
      assert!(frames.next().expect("no frame error").is_none());
    }

    // One read on request 0: a static POST push promise for push 0 defers
    // removal of stream 7, and the following HEADERS requires insert 131,073
    // and parks request 0 as blocked.
    let req_bytes = [
      0x05, 0x09, 0x00, 0x00, 0x00, 0xd4, 0xd7, 0x50, 0x01, 0x61, 0xc1, 0x01, 0x03, 0x02, 0x00,
      0x80,
    ];
    assert_eq!(feed(&mut c, REQUEST, &req_bytes), Ok(Vec::new()));
    assert!(c.is_stream_blocked(REQUEST));
    assert!(!c.is_failed());

    // The next call reconciles stream 7's deferred removal, overflowing the
    // full QPACK decoder output queue and failing the connection with
    // `ExcessiveLoad`. Terminal failure must take precedence over `Blocked`.
    assert_eq!(feed(&mut c, REQUEST, b"x"), Ok(Vec::new()));
    assert!(!c.is_stream_blocked(REQUEST));
    assert!(c.is_failed());
    assert_eq!(
      c.poll_event(),
      Some(Event::ConnError(H3Error::ExcessiveLoad))
    );
  }
}
