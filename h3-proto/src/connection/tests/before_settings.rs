//! What goes before the peer's SETTINGS, what waits for them, and what they change when they
//! come.

use super::{
  heads::{FIRST, Got, REQUEST, TABLE, owned, peer_encoder, read, sent},
  *,
};

const NEXT: StreamId = StreamId::new(4);

/// A request that opens a tunnel to a host, which needs no setting of the server.
const PLAIN_CONNECT: [(&str, &str); 2] = [(":method", "CONNECT"), (":authority", "a.example:443")];

const MALFORMED: Error = Error::Protocol(H3Error::MessageError);

/// How much of the peer's SETTINGS is here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settings {
  Nothing,
  Half,
  All,
}

/// Gives a connection the peer's control stream, whose SETTINGS are `payload`, as far as
/// `settings` says.
fn give<Ro: Role, Mo: Mode>(c: &mut Connection<Ro, Mo>, settings: Settings, payload: &[u8]) {
  let control = StreamId::new(if Ro::IS_CLIENT { 3 } else { 2 });
  let octets = peer_control_settings(payload);
  let upto = match settings {
    Settings::Nothing => return,
    Settings::Half => octets.len() - payload.len() / 2,
    Settings::All => octets.len(),
  };
  let octets = octets.get(..upto).expect("within the stream");
  assert_eq!(read(c, control, octets), Ok((Vec::new(), octets.len())));
  assert_eq!(c.peer_settings().is_some(), settings == Settings::All);
}

/// A connection that has sent its setup, and has heard nothing of its peer.
fn alone<Ro: Role, Mo: Mode>(limits: Limits) -> Connection<Ro, Mo> {
  let mut c = Connection::<Ro, Mo>::new(limits);
  let _ = start_and_open_setup(&mut c, if Ro::IS_CLIENT { 2 } else { 3 });
  c
}

fn see_request(s: &mut Connection<Server, General>, id: StreamId, fields: &[(&str, &str)]) {
  let _ = s.provide_stream(StreamRole::Request, id);
  let request = request_headers_frame(fields);
  assert_eq!(
    read(s, id, &request),
    Ok((std::vec![Got::Request(owned(fields))], request.len()))
  );
}

/// Everything that a stream sends through the ring.
fn sent_on<Ro: Role>(c: &mut Connection<Ro, General>, id: StreamId) -> Vec<u8> {
  let mut out = Vec::new();
  for (kind, octets) in sent(c) {
    assert_eq!(
      kind,
      StreamKind::Existing(id),
      "only this stream has something"
    );
    out.extend_from_slice(&octets);
  }
  out
}

const TRAILERS: [(&str, &str); 1] = [("x-check", "ok")];

/// The heads that a client sends for a request, the ring's and those of the `_into` calls.
fn requests(settings: Settings, payload: &[u8]) -> [Vec<u8>; 2] {
  let mut c = alone::<Client, General>(Limits::new());
  give(&mut c, settings, payload);
  c.open_request(REQUEST, &GET_REQUEST[..])
    .expect("a request");
  c.send_trailers(REQUEST, &TRAILERS[..]).expect("trailers");
  let mut out = Vec::new();
  c.open_request_into(NEXT, &GET_REQUEST[..], &mut out)
    .expect("a request");
  c.send_trailers_into(NEXT, &TRAILERS[..], &mut out)
    .expect("trailers");
  [sent_on(&mut c, REQUEST), out]
}

/// The heads that a server sends for an answer with `status`, in both ways.
fn answers(settings: Settings, payload: &[u8], status: &str) -> [Vec<u8>; 2] {
  let mut s = alone::<Server, General>(Limits::new());
  give(&mut s, settings, payload);
  let interim = [(":status", "103"), ("link", "</a.css>")];
  let last = [(":status", status), ("server", "a server")];
  see_request(&mut s, REQUEST, &GET_REQUEST);
  s.send_response(REQUEST, &interim[..], false)
    .expect("an interim answer");
  s.send_response(REQUEST, &last[..], true)
    .expect("an answer");
  s.send_trailers(REQUEST, &TRAILERS[..]).expect("trailers");
  see_request(&mut s, NEXT, &GET_REQUEST);
  let mut out = Vec::new();
  s.send_response_into(NEXT, &interim[..], false, &mut out)
    .expect("an interim answer");
  s.send_response_into(NEXT, &last[..], true, &mut out)
    .expect("an answer");
  s.send_trailers_into(NEXT, &TRAILERS[..], &mut out)
    .expect("trailers");
  [sent_on(&mut s, REQUEST), out]
}

#[test]
fn heads_go_before_the_settings() {
  // A limit that none of these heads reaches, and an extension of the peer.
  let payload = [0x06, 0x80, 0x01, 0x00, 0x00, 0x21, 0x07];
  let after = requests(Settings::All, &payload);
  assert_eq!(after[0], after[1], "both ways out give the same octets");
  let answered = ["200", "431"].map(|status| answers(Settings::All, &payload, status));
  for settings in [Settings::Nothing, Settings::Half] {
    assert_eq!(requests(settings, &payload), after, "{settings:?}");
    for (status, answered) in ["200", "431"].into_iter().zip(&answered) {
      assert_eq!(&answers(settings, &payload, status), answered);
    }
  }
}

#[test]
fn only_extended_connect_waits() {
  for payload in [&[0x08u8, 0x01][..], &[0x08, 0x00], &[]] {
    let allowed = payload == [0x08, 0x01];
    let mut c = alone::<Client, General>(Limits::new());
    let mut out = b"before".to_vec();
    for settings in [Settings::Nothing, Settings::Half] {
      if settings == Settings::Half {
        // The stream begins, and the SETTINGS do not end.
        let half = [0x00, 0x04];
        assert_eq!(read(&mut c, StreamId::new(3), &half), Ok((Vec::new(), 2)));
      }
      assert_eq!(
        c.open_request(NEXT, &CONNECT_REQUEST[..]),
        Err(Error::WouldBlock)
      );
      assert_eq!(
        c.open_request_into(NEXT, &CONNECT_REQUEST[..], &mut out),
        Err(Error::WouldBlock)
      );
      assert_eq!(out, b"before");
      assert!(c.stream_is_gone(NEXT), "nothing is registered");
      assert_eq!(sent(&mut c), Vec::new());
    }
    // Others beside it go at once.
    for (n, request) in [&GET_REQUEST[..], &PLAIN_CONNECT].into_iter().enumerate() {
      let id = StreamId::new(4 * (n as u64 + 2));
      assert_eq!(c.open_request(id, request), Ok(()));
    }
    let mut rest = std::vec![payload.len() as u8];
    rest.extend_from_slice(payload);
    assert_eq!(
      read(&mut c, StreamId::new(3), &rest),
      Ok((Vec::new(), rest.len()))
    );
    let want = if allowed {
      Ok(())
    } else {
      Err(Error::ExtendedConnectUnsupported)
    };
    assert_eq!(c.open_request(NEXT, &CONNECT_REQUEST[..]), want);
    // The tunnel's own call is always an Extended CONNECT.
    let mut c = alone::<Client, Tunnel>(Limits::new());
    assert_eq!(c.open_with(&CONNECT_REQUEST[..]), Err(Error::WouldBlock));
    give(&mut c, Settings::All, payload);
    assert_eq!(c.open_with(&CONNECT_REQUEST[..]), want);
  }
}

/// The section of the first HEADERS frame in `octets`.
fn section(octets: &[u8]) -> &[u8] {
  let (at, header) = crate::frame::decode_header(octets).expect("a frame");
  assert_eq!(header.kind(), crate::frame::FrameKind::Headers);
  octets
    .get(at..at + header.length() as usize)
    .expect("a whole frame")
}

fn the_table_waits<Ro: Role>(
  mut c: Connection<Ro, General>,
  head: impl Fn(&mut Connection<Ro, General>, StreamId, &mut Vec<u8>),
) {
  let mut early = Vec::new();
  head(&mut c, REQUEST, &mut early);
  assert_eq!(section(&early).first(), Some(&0), "no entry of a table");
  assert_eq!(sent(&mut c), Vec::new(), "our encoder says nothing");
  assert_eq!(
    c.qpack_encoder_table().expect("a dynamic table").capacity(),
    0
  );
  // The same field again, once the peer has a table for it.
  give(&mut c, Settings::All, &TABLE);
  let mut late = Vec::new();
  head(&mut c, NEXT, &mut late);
  assert_ne!(section(&late).first(), Some(&0), "an entry of the table");
  let ours = StreamId::new(if Ro::IS_CLIENT { 6 } else { 7 });
  let said = sent(&mut c);
  assert!(!said.is_empty());
  assert!(
    said
      .iter()
      .all(|(kind, _)| *kind == StreamKind::Existing(ours))
  );
}

#[test]
fn the_table_waits_for_the_peer() {
  let limits = Limits::new().with_qpack(4096, 4, 4096);
  the_table_waits(alone::<Client, General>(limits), |c, id, out| {
    let mut request = GET_REQUEST.to_vec();
    request.push(FIRST);
    c.open_request_into(id, &request[..], out)
      .expect("a request");
  });
  let mut s = alone::<Server, General>(limits);
  see_request(&mut s, REQUEST, &GET_REQUEST);
  see_request(&mut s, NEXT, &GET_REQUEST);
  the_table_waits(s, |s, id, out| {
    s.send_response_into(id, &[(":status", "200"), FIRST][..], true, out)
      .expect("an answer");
  });
  // The peer's table is another matter: its encoder may begin before its SETTINGS are here.
  let mut s = alone::<Server, General>(limits);
  let mut encoder = std::vec![0x02];
  qpack::push_set_capacity(&mut encoder, 4096).expect("a capacity");
  qpack::push_insert_literal(&mut encoder, FIRST.0.as_bytes(), FIRST.1.as_bytes())
    .expect("an entry");
  assert_eq!(
    read(&mut s, peer_encoder::<Server>(), &encoder),
    Ok((Vec::new(), encoder.len()))
  );
  assert!(!s.is_failed() && s.peer_settings().is_none());
}

#[test]
fn a_limit_that_comes_late() {
  let long = "v".repeat(2_048);
  let mut request = GET_REQUEST.to_vec();
  request.push(("x-long", &long));
  let answer = [(":status", "200"), ("x-long", long.as_str())];
  // The peer takes 1,024 octets, as it says too late.
  let payload = [0x06, 0x44, 0x00];
  let mut c = alone::<Client, General>(Limits::new());
  let mut out = Vec::new();
  assert_eq!(c.open_request_into(REQUEST, &request[..], &mut out), Ok(()));
  assert!(c.start_data(REQUEST, 5, false).is_ok());
  give(&mut c, Settings::All, &payload);
  assert!(!c.is_failed());
  assert_eq!((sent(&mut c), c.poll_event()), (Vec::new(), None));
  assert!(
    c.start_data(REQUEST, 5, true).is_ok(),
    "the request goes on"
  );
  let too_large = Err(Error::FieldSectionTooLarge);
  assert_eq!(c.open_request_into(NEXT, &request[..], &mut out), too_large);
  assert_eq!(c.open_request(NEXT, &GET_REQUEST[..]), Ok(()));

  let mut s = alone::<Server, General>(Limits::new());
  see_request(&mut s, REQUEST, &GET_REQUEST);
  see_request(&mut s, NEXT, &GET_REQUEST);
  assert_eq!(
    s.send_response_into(REQUEST, &answer[..], true, &mut out),
    Ok(())
  );
  give(&mut s, Settings::All, &payload);
  assert!(!s.is_failed());
  assert_eq!((sent(&mut s), s.poll_event()), (Vec::new(), None));
  assert!(s.start_data(REQUEST, 5, true).is_ok(), "the answer goes on");
  assert_eq!(
    s.send_response_into(NEXT, &answer[..], true, &mut out),
    too_large
  );
}

/// The calls that are `WouldBlock`, among `answers`.
fn waiting<'a>(answers: &[(&'a str, Result<(), Error>)]) -> Vec<&'a str> {
  answers
    .iter()
    .filter(|(_, answer)| *answer == Err(Error::WouldBlock))
    .map(|(call, _)| *call)
    .collect()
}

#[test]
fn no_call_waits_in_silence() {
  // Every call that can be `WouldBlock`, on a connection that has sent its setup and has
  // heard nothing of its peer but a request. Its transmit ring is empty.
  let extended = &CONNECT_REQUEST[..];
  let get = &GET_REQUEST[..];
  let mut out = Vec::new();
  let at = |n: u64| StreamId::new(4 * n);
  let mut c = Connection::<Client, General>::new(Limits::new());
  c.enable_h3_datagram(1200).expect("before start");
  let _ = start_and_open_setup(&mut c, 2);
  c.set_peer_max_datagram_size(Some(1200));
  let mut datagram = [0u8; 64];
  let answers = [
    ("open_request", c.open_request(at(0), get)),
    (
      "open_request_into",
      c.open_request_into(at(1), get, &mut out),
    ),
    ("open_request, extended", c.open_request(at(2), extended)),
    (
      "open_request_into, extended",
      c.open_request_into(at(2), extended, &mut out),
    ),
    ("send_data_on", c.send_data_on(at(0), b"x".to_vec())),
    ("send_trailers", c.send_trailers(at(0), &TRAILERS[..])),
    ("finish", c.finish(at(0))),
    ("start_data", c.start_data(at(1), 1, false).map(|_| ())),
    (
      "send_datagram",
      c.enable_stream_datagrams(at(1))
        .and_then(|()| c.send_datagram(at(1), b"x")),
    ),
    (
      "encode_datagram",
      c.encode_datagram(at(1), b"x", &mut datagram).map(|_| ()),
    ),
    (
      "send_trailers_into",
      c.send_trailers_into(at(1), &TRAILERS[..], &mut out),
    ),
    (
      "send_priority_update",
      c.send_priority_update(
        PriorityTarget::Request(at(1)),
        Priority::new(1, false).expect("an urgency"),
      ),
    ),
    ("set_max_push_id", c.set_max_push_id(1)),
    ("cancel_push", c.cancel_push(1)),
    ("goaway", c.goaway().map(|_| ())),
  ];
  assert_eq!(
    waiting(&answers),
    [
      "open_request, extended",
      "open_request_into, extended",
      "send_datagram",
      "encode_datagram",
    ]
  );

  let mut s = alone::<Server, General>(Limits::new());
  see_request(&mut s, at(0), get);
  see_request(&mut s, at(1), get);
  let ok = &[(":status", "200")][..];
  let answers = [
    ("send_response", s.send_response(at(0), ok, true)),
    (
      "send_response_into",
      s.send_response_into(at(1), ok, true, &mut out),
    ),
    (
      "send_push_promise",
      s.send_push_promise(at(0), 0, PUSH_PROMISE_GET),
    ),
    ("open_push_stream", s.open_push_stream(StreamId::new(15), 0)),
    ("send_data_on", s.send_data_on(at(0), b"x".to_vec())),
    ("send_trailers", s.send_trailers(at(0), &TRAILERS[..])),
    ("finish", s.finish(at(0))),
    ("start_data", s.start_data(at(1), 1, false).map(|_| ())),
    (
      "send_trailers_into",
      s.send_trailers_into(at(1), &TRAILERS[..], &mut out),
    ),
    ("send_origin", s.send_origin(["https://a.example"])),
    ("goaway", s.goaway().map(|_| ())),
  ];
  assert_eq!(waiting(&answers), ["send_push_promise"]);

  let mut c = alone::<Client, Tunnel>(Limits::new());
  assert_eq!(c.open_with(extended), Err(Error::WouldBlock));
  let mut s = alone::<Server, Tunnel>(Limits::new());
  let _ = s.provide_stream(StreamRole::Request, REQUEST);
  deliver_connect_request(&mut s, REQUEST);
  assert_eq!(s.accept_with(ok), Ok(()));
  assert_eq!(s.send_data(b"x"), Ok(()));
}

/// The payload of the SETTINGS that a server sends.
fn announced(offer: Option<bool>) -> crate::settings::Settings {
  let mut s = Connection::<Server, General>::new(Limits::new());
  if let Some(offer) = offer {
    assert_eq!(s.set_extended_connect(offer), Ok(()));
  }
  s.start().expect("start");
  let setup = s.poll_transmit().expect("the control stream");
  let payload = setup.bytes().get(3..).expect("a type, and a frame header");
  crate::settings::Settings::decode_payload(payload).expect("our SETTINGS")
}

#[test]
fn the_offer_can_be_withdrawn() {
  assert!(announced(None).enable_connect_protocol());
  assert!(announced(Some(true)).enable_connect_protocol());
  assert!(!announced(Some(false)).enable_connect_protocol());

  let request = request_headers_frame(&CONNECT_REQUEST);
  // To a server that does not offer it the request is malformed, whoever reads it.
  for reads in [true, false] {
    let mut s = Connection::<Server, General>::new(Limits::new());
    assert_eq!(s.set_extended_connect(false), Ok(()));
    let _ = start_and_open_setup(&mut s, 3);
    let _ = s.provide_stream(StreamRole::Request, REQUEST);
    if reads {
      assert_eq!(read(&mut s, REQUEST, &request), Err(MALFORMED));
    } else {
      let mut scratch = [0u8; 256];
      drop(s.handle_stream(REQUEST, &request, &mut scratch));
    }
    let code = H3Error::MessageError.code();
    let kinds: Vec<_> = sent(&mut s).into_iter().map(|(kind, _)| kind).collect();
    assert_eq!(
      kinds,
      [
        StreamKind::ResetStream { id: REQUEST, code },
        StreamKind::StopSending { id: REQUEST, code },
      ]
    );
    // Every other request is as good as before, and so is a tunnel to a host.
    see_request(&mut s, NEXT, &GET_REQUEST);
    see_request(&mut s, StreamId::new(8), &PLAIN_CONNECT);
    assert!(!s.is_failed());
  }
  let mut s = Connection::<Server, Tunnel>::new(Limits::new());
  assert_eq!(s.set_extended_connect(false), Ok(()));
  let _ = start_and_open_setup(&mut s, 3);
  let _ = s.provide_stream(StreamRole::Request, REQUEST);
  assert_eq!(read(&mut s, REQUEST, &request), Err(MALFORMED));
  assert!(s.is_failed());
  // The offer is made with the SETTINGS, and by a server.
  let too_late = Err(Error::Protocol(H3Error::SettingsError));
  let mut s = alone::<Server, General>(Limits::new());
  assert_eq!(s.set_extended_connect(false), too_late);
  let _ = s.provide_stream(StreamRole::Request, REQUEST);
  assert!(matches!(
    read(&mut s, REQUEST, &request)
      .as_ref()
      .map(|(got, _)| got.as_slice()),
    Ok([Got::Request(_)])
  ));
  let mut c = Connection::<Client, General>::new(Limits::new());
  assert_eq!(c.set_extended_connect(true), too_late);
  assert_eq!(c.set_extended_connect(false), too_late);
  let mut s = Connection::<Server, Tunnel>::new(Limits::new());
  s.close();
  assert_eq!(s.set_extended_connect(false), Err(Error::Closed));
}
