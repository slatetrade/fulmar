//! End-to-end `Engine<Client>` and `Engine<Server>` HTTP/3 conformance tests
//! over `SimNet` and `BarePeer` covering RFC 9114, RFC 9218, RFC 9221, and
//! RFC 9297 requirements.

use super::{
  Ed25519Certs, addr, client_addr, default_test_limits, fast_provider, make_raw_req, make_req,
  peer::{
    BarePeer, assert_clean_engine, connect_client_to_peer, connect_peer_to_server, drive_with_peer,
    encode_control_stream, encode_data, encode_frame, encode_get_headers, encode_headers_frame,
    encode_post_headers, encode_priority_update, encode_qpack_literal_section,
    encode_response_headers, push_varint,
  },
};
use crate::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, Client, ClientConfig, Code, ConnId, DatagramError, Engine, Event, RequestSettings,
    Server, ServerConfig, ShardId, Stage, StreamKey,
    stream::{SchedPlace, TxState},
  },
  quic::{ConnectionError, QuicBytes, StreamId},
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Method, ResponseHead, RetryClass, StatusCode, Timeouts,
};
use h3_proto::{H3Error, frame, qpack};
use quic_sim::SimNet;
use std::sync::Arc;

fn peer_app_close_code(peer: &BarePeer) -> Option<u64> {
  match peer.lost.as_ref()? {
    ConnectionError::ApplicationClosed(ac) => Some(ac.error_code.into_inner()),
    _ => None,
  }
}

fn make_client_engine(
  certs: &Ed25519Certs,
  limits: Limits,
  timeouts: Timeouts,
  start: std::time::Instant,
) -> Engine<Client> {
  let cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(limits)
      .with_timeouts(timeouts)
      .isolate_panics(false),
  )
  .unwrap();
  Engine::<Client>::new(cfg, false, start).unwrap()
}

fn make_server_engine(
  certs: &Ed25519Certs,
  limits: Limits,
  extended_connect: bool,
  start: std::time::Instant,
) -> Engine<Server> {
  let cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_extended_connect(extended_connect)
      .with_limits(limits)
      .with_timeouts(Timeouts::server())
      .isolate_panics(false),
  )
  .unwrap();
  Engine::<Server>::new(cfg, ShardId::new(0), false, start).unwrap()
}

type PeerSetup<Ro> = (
  SimNet,
  Engine<Ro>,
  std::net::SocketAddr,
  BarePeer,
  ConnId,
  Option<(StreamId, StreamId, StreamId)>,
);

type HeaderCase<'a> = (&'a str, &'a [(&'a [u8], &'a [u8])]);

fn setup_client_with_peer(
  certs: &Ed25519Certs,
  seed: u64,
  c_limits: Limits,
  c_timeouts: Timeouts,
  peer_settings: Option<&[(u64, u64)]>,
  peer_dgram_buf: Option<usize>,
) -> PeerSetup<Client> {
  let start = epoch();
  let sa = addr("192.0.2.2:443");
  let ca = client_addr((seed % 40_000) as usize + 20_000);
  let mut net = SimNet::new(seed, start);
  let mut client = make_client_engine(certs, c_limits, c_timeouts, start);
  let mut tcfg = BarePeer::transport_from_limits(default_test_limits(true));
  tcfg.datagram_receive_buffer_size(peer_dgram_buf);
  let (mut peer, cid) = connect_client_to_peer(&mut net, certs, tcfg, &mut client, ca, sa);
  let crit = peer_settings.map(|settings| {
    let ids = peer.open_h3_critical(settings);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .is_some_and(|conn| conn.core.peer_settings_received())
      },
    );
    ids
  });
  (net, client, ca, peer, cid, crit)
}

fn setup_server_with_peer(
  certs: &Ed25519Certs,
  seed: u64,
  s_limits: Limits,
  extended_connect: bool,
  peer_settings: Option<&[(u64, u64)]>,
  peer_dgram_buf: Option<usize>,
) -> PeerSetup<Server> {
  let start = epoch();
  let sa = addr("192.0.2.2:443");
  let ca = client_addr((seed % 40_000) as usize + 30_000);
  let mut net = SimNet::new(seed, start);
  let mut server = make_server_engine(certs, s_limits, extended_connect, start);
  let mut tcfg = BarePeer::transport_from_limits(default_test_limits(false));
  tcfg.datagram_receive_buffer_size(peer_dgram_buf);
  let (mut peer, sid) = connect_peer_to_server(&mut net, certs, tcfg, &mut server, sa, ca);
  let crit = peer_settings.map(|settings| {
    let ids = peer.open_h3_critical(settings);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, _, _| {
        s.get(sid)
          .is_some_and(|conn| conn.core.peer_settings_received())
      },
    );
    ids
  });
  (net, server, sa, peer, sid, crit)
}

fn decode_first_response_headers(raw: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
  let (hdr_len, hdr) = frame::decode_header(raw).ok()?;
  if hdr.kind() != frame::FrameKind::Headers {
    return None;
  }
  let end = hdr_len + usize::try_from(hdr.length()).ok()?;
  let payload = raw.get(hdr_len..end)?;
  let mut scratch = [0u8; 512];
  let mut lines = qpack::decode_field_section_into(payload, &mut scratch).ok()?;
  let mut out = Vec::new();
  while let Some(pair) = lines.next().ok()? {
    out.push((pair.name().to_owned(), pair.value().to_vec()));
  }
  Some(out)
}

fn decode_first_response_status(raw: &[u8]) -> Option<String> {
  decode_first_response_headers(raw)?
    .into_iter()
    .find(|(name, _)| name == ":status")
    .and_then(|(_, val)| String::from_utf8(val).ok())
}

fn verify_client_sibling_ok(
  net: &mut SimNet,
  client: &mut Engine<Client>,
  ca: std::net::SocketAddr,
  peer: &mut BarePeer,
  cid: ConnId,
) {
  let ok_key = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/sibling-ok"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("sibling request must open");
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(net, (client, ca), peer, dl, &mut evs, |_, p, _| {
    !p.opened_bi.is_empty()
  });
  let sib_id = peer.opened_bi.pop_front().expect("sibling bidi stream");
  peer
    .write(sib_id, &encode_response_headers(b"200", Some(2)))
    .unwrap();
  peer.write(sib_id, &encode_data(b"ok")).unwrap();
  peer.finish(sib_id);

  let mut got_head = false;
  let mut body = Vec::new();
  let mut done = false;
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(net, (client, ca), peer, dl, &mut evs, |c, _, e| {
    if !got_head
      && e
        .iter()
        .any(|ev| matches!(ev, Event::Head(k) if *k == ok_key))
    {
      let resp = c.take_response(ok_key).unwrap();
      assert_eq!(resp.head().status(), StatusCode::OK);
      got_head = true;
    }
    if got_head && !done {
      match c.read_body_into(c.now, ok_key, 64, &mut body).unwrap() {
        BodyRead::End => done = true,
        BodyRead::More | BodyRead::Wait => {}
      }
    }
    done
  });
  assert!(done, "sibling response must reach BodyRead::End");
  assert_eq!(body, b"ok");
  client.release(net.now(), ok_key);
}

#[test]
fn client_engine_control_settings_framing_and_malformed_response_isolation() {
  let certs = Ed25519Certs::new(fast_provider());

  // 1. Non-SETTINGS first frame on server control stream -> H3_MISSING_SETTINGS.
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_101,
      default_test_limits(false),
      Timeouts::client(),
      None,
      None,
    );
    let ctrl = peer.open_uni().unwrap();
    let mut bad = vec![0x00];
    bad.extend_from_slice(&encode_frame(0x07, &[0x00])); // GOAWAY before SETTINGS
    peer.write(ctrl, &bad).unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(
      peer_app_close_code(&peer),
      Some(H3Error::MissingSettings.code())
    );
    assert_clean_engine(&mut client, &[cid]);
  }

  // 2. Both roles reject SETTINGS_ENABLE_CONNECT_PROTOCOL=2 and SETTINGS_H3_DATAGRAM=2 with
  //    H3_SETTINGS_ERROR.
  for (idx, setting_id) in [0x08u64, 0x33].into_iter().enumerate() {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_110 + idx as u64,
      default_test_limits(false),
      Timeouts::client(),
      None,
      None,
    );
    let ctrl = peer.open_uni().unwrap();
    peer
      .write(ctrl, &encode_control_stream(&[(setting_id, 2)]))
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(
      peer_app_close_code(&peer),
      Some(H3Error::SettingsError.code())
    );
    assert_clean_engine(&mut client, &[cid]);

    let (mut net, mut server, sa, mut peer, sid, _) = setup_server_with_peer(
      &certs,
      40_120 + idx as u64,
      default_test_limits(true),
      true,
      None,
      None,
    );
    let ctrl = peer.open_uni().unwrap();
    peer
      .write(ctrl, &encode_control_stream(&[(setting_id, 2)]))
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(
      peer_app_close_code(&peer),
      Some(H3Error::SettingsError.code())
    );
    assert_clean_engine(&mut server, &[sid]);
  }

  // 3. Duplicate SETTINGS on server control stream -> H3_FRAME_UNEXPECTED.
  {
    let (mut net, mut client, ca, mut peer, cid, crit) = setup_client_with_peer(
      &certs,
      40_130,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let (ctrl, _, _) = crit.unwrap();
    peer.write(ctrl, &encode_frame(0x04, &[])).unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(
      peer_app_close_code(&peer),
      Some(H3Error::FrameUnexpected.code())
    );
    assert_clean_engine(&mut client, &[cid]);
  }

  // 4. Server SETTINGS frame on a request stream -> H3_FRAME_UNEXPECTED.
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_131,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/bad-frame"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    peer.write(req_id, &encode_frame(0x04, &[])).unwrap();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(
      peer_app_close_code(&peer),
      Some(H3Error::FrameUnexpected.code())
    );
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // 5. Server closes QPACK encoder stream (0x02) with FIN -> H3_CLOSED_CRITICAL_STREAM.
  {
    let (mut net, mut client, ca, mut peer, cid, crit) = setup_client_with_peer(
      &certs,
      40_132,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let (_, enc, _) = crit.unwrap();
    peer.finish(enc);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(
      peer_app_close_code(&peer),
      Some(H3Error::ClosedCriticalStream.code())
    );
    assert_clean_engine(&mut client, &[cid]);
  }

  // 6. Malformed response heads fail only the offending stream (H3_MESSAGE_ERROR) while keeping
  //    the connection open for sibling requests.
  let bad_responses: &[HeaderCase<'_>] = &[
    ("missing-status", &[(b"content-type", b"text/plain")]),
    (
      "request-pseudo",
      &[(b":status", b"200"), (b":method", b"GET")],
    ),
    ("uppercase-name", &[(b":status", b"200"), (b"X-Bad", b"1")]),
  ];
  for (idx, &(label, fields)) in bad_responses.iter().enumerate() {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_140 + idx as u64,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let bad_key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/bad-resp"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    peer
      .write(
        req_id,
        &encode_headers_frame(&encode_qpack_literal_section(fields)),
      )
      .unwrap();
    peer.finish(req_id);

    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == bad_key))
          || p.lost.is_some()
      },
    );
    assert!(peer.lost.is_none(), "{label}: connection must stay open");
    assert_eq!(client.stage(cid), Stage::Open);
    assert!(client.take_response(bad_key).is_none());
    let fail = client.failure(bad_key).expect("failure recorded");
    assert_eq!(fail.error().kind(), ErrorKind::Protocol);
    client.release(net.now(), bad_key);

    verify_client_sibling_ok(&mut net, &mut client, ca, &mut peer, cid);
    assert_clean_engine(&mut client, &[cid]);
  }

  // 7. Response Content-Length mismatch (both too short and too long) fails only the stream.
  for (idx, (declared, payload)) in [(10u64, b"short".as_slice()), (3, b"too-long".as_slice())]
    .into_iter()
    .enumerate()
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_150 + idx as u64,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let bad_key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/bad-cl"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    peer
      .write(req_id, &encode_response_headers(b"200", Some(declared)))
      .unwrap();
    peer.write(req_id, &encode_data(payload)).unwrap();
    peer.finish(req_id);

    let mut failed = false;
    let mut body = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, p, e| {
        if e
          .iter()
          .any(|ev| matches!(ev, Event::Head(k) if *k == bad_key))
        {
          let _ = c.take_response(bad_key);
        }
        if e
          .iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == bad_key))
        {
          failed = true;
        } else {
          match c.read_body_into(c.now, bad_key, 64, &mut body) {
            Err(_) => failed = true,
            Ok(BodyRead::End) => panic!("mismatched Content-Length must not reach BodyRead::End"),
            Ok(BodyRead::More | BodyRead::Wait) => {}
          }
        }
        failed || p.lost.is_some()
      },
    );
    assert!(failed, "Content-Length mismatch must fail stream");
    assert!(peer.lost.is_none(), "connection must stay open");
    assert_eq!(client.stage(cid), Stage::Open);
    client.release(net.now(), bad_key);

    verify_client_sibling_ok(&mut net, &mut client, ca, &mut peer, cid);
    assert_clean_engine(&mut client, &[cid]);
  }
}

#[test]
fn server_engine_concatenates_multiple_cookie_field_lines() {
  let certs = Ed25519Certs::new(fast_provider());
  let (mut net, mut server, sa, mut peer, sid, _) = setup_server_with_peer(
    &certs,
    40_200,
    default_test_limits(true),
    false,
    Some(&[]),
    None,
  );
  let req_id = peer.open_bi().unwrap();
  let wire = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/cookies"),
    (b"cookie", b"a=1"),
    (b"cookie", b"b=2"),
    (b"cookie", b"c=3"),
  ]));
  peer.write(req_id, &wire).unwrap();
  peer.finish(req_id);

  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|ev| match *ev {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .expect("server must deliver request head");
  let req = server.take_request(key).unwrap();
  let cookies: Vec<&[u8]> = req.head().fields().get_all("cookie").collect();
  assert_eq!(cookies, vec![b"a=1; b=2; c=3".as_slice()]);
  server
    .respond(
      net.now(),
      key,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn engine_http_datagram_errors_and_absent_max_datagram_frame_size() {
  let certs = Ed25519Certs::new(fast_provider());
  let dgram_limits_srv = default_test_limits(true).with_datagram_buffer(64 * 1024);
  let dgram_limits_cli = default_test_limits(false).with_datagram_buffer(64 * 1024);

  // 1. QUIC DATAGRAM targeting an ordinary GET stream or a WebSocket tunnel stream aborts only
  //    that stream with H3_DATAGRAM_ERROR while the connection stays Open.
  {
    let (mut net, mut server, sa, mut peer, sid, _) = setup_server_with_peer(
      &certs,
      40_300,
      dgram_limits_srv,
      true,
      Some(&[(0x33, 1)]),
      Some(64 * 1024),
    );

    // Ordinary GET on stream 0 (quarter stream ID 0).
    let get_id = peer.open_bi().unwrap();
    assert_eq!(u64::from(get_id), 0);
    peer.write(get_id, &encode_get_headers(b"/plain")).unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
    );
    let get_key = evs
      .iter()
      .find_map(|ev| match *ev {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap();
    let _ = server.take_request(get_key).unwrap();

    peer
      .conn
      .as_mut()
      .unwrap()
      .datagrams()
      .send(QuicBytes::from_static(&[0x00, b'h', b'i']), false)
      .unwrap();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| {
        p.streams
          .get(&get_id)
          .is_some_and(|s| s.reset_code.is_some() || s.stopped_code.is_some())
          || p.lost.is_some()
      },
    );
    assert!(
      peer.lost.is_none(),
      "GET datagram error must stay stream-scoped"
    );
    assert_eq!(server.stage(sid), Stage::Open);
    let get_st = peer.streams.get(&get_id).unwrap();
    assert_eq!(
      get_st.reset_code.or(get_st.stopped_code),
      Some(H3Error::DatagramError.code())
    );
    server.release(net.now(), get_key);

    // Extended CONNECT websocket on stream 4 (quarter stream ID 1).
    let ws_id = peer.open_bi().unwrap();
    assert_eq!(u64::from(ws_id), 4);
    let ws_hdr = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/ws"),
    ]));
    peer.write(ws_id, &ws_hdr).unwrap();
    evs.clear();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
    );
    let ws_key = evs
      .iter()
      .find_map(|ev| match *ev {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap();
    let _ = server.take_request(ws_key).unwrap();
    server
      .respond(
        net.now(),
        ws_key,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .unwrap();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.streams.get(&ws_id).is_some_and(|s| !s.recv.is_empty()),
    );

    peer
      .conn
      .as_mut()
      .unwrap()
      .datagrams()
      .send(QuicBytes::from_static(&[0x01, b'w', b's']), false)
      .unwrap();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| {
        p.streams
          .get(&ws_id)
          .is_some_and(|s| s.reset_code.is_some() || s.stopped_code.is_some())
          || p.lost.is_some()
      },
    );
    assert!(
      peer.lost.is_none(),
      "websocket datagram error must stay stream-scoped"
    );
    assert_eq!(server.stage(sid), Stage::Open);
    let ws_st = peer.streams.get(&ws_id).unwrap();
    assert_eq!(
      ws_st.reset_code.or(ws_st.stopped_code),
      Some(H3Error::DatagramError.code())
    );
    server.release(net.now(), ws_key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // 2. Empty, truncated, and overflow Quarter Stream ID QUIC DATAGRAMs close the connection with
  //    H3_DATAGRAM_ERROR.
  let bad_dgrams: &[&[u8]] = &[
    &[],
    &[0x40],
    &[0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
  ];
  for (idx, &raw) in bad_dgrams.iter().enumerate() {
    let (mut net, mut server, sa, mut peer, sid, _) = setup_server_with_peer(
      &certs,
      40_310 + idx as u64,
      dgram_limits_srv,
      true,
      Some(&[(0x33, 1)]),
      Some(64 * 1024),
    );
    peer
      .conn
      .as_mut()
      .unwrap()
      .datagrams()
      .send(QuicBytes::copy_from_slice(raw), false)
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(
      peer_app_close_code(&peer),
      Some(H3Error::DatagramError.code())
    );
    assert_clean_engine(&mut server, &[sid]);
  }

  // 3. Datagram arriving after the request stream's receive side has closed (FIN) is silently
  //    dropped and leaves the connection healthy.
  {
    let (mut net, mut server, sa, mut peer, sid, _) = setup_server_with_peer(
      &certs,
      40_320,
      dgram_limits_srv,
      true,
      Some(&[(0x33, 1)]),
      Some(64 * 1024),
    );
    let tun_id = peer.open_bi().unwrap();
    let hdr = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"CONNECT"),
      (b":protocol", b"connect-udp"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/.well-known/masque/udp/127.0.0.1/443/"),
      (b"capsule-protocol", b"?1"),
    ]));
    peer.write(tun_id, &hdr).unwrap();
    peer.finish(tun_id);

    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
    );
    let key = evs
      .iter()
      .find_map(|ev| match *ev {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap();
    let req = server.take_request(key).unwrap();
    assert!(req.is_end());
    let mut resp = ResponseHead::new(StatusCode::OK);
    resp.fields_mut().append("capsule-protocol", "?1").unwrap();
    server
      .respond(net.now(), key, &resp, BodyLength::Unknown, false)
      .unwrap();
    let dl = net.now() + Duration::from_millis(100);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.streams.get(&tun_id).is_some_and(|s| !s.recv.is_empty()),
    );

    // Send a late HTTP Datagram for stream 0 after client already sent FIN.
    peer
      .conn
      .as_mut()
      .unwrap()
      .datagrams()
      .send(
        QuicBytes::from_static(&[0x00, 0x00, b'l', b'a', b't', b'e']),
        false,
      )
      .unwrap();
    let dl = net.now() + Duration::from_millis(150);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert!(peer.lost.is_none());
    assert_eq!(server.stage(sid), Stage::Open);
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // 4. Peer advertises SETTINGS_H3_DATAGRAM=1 WITHOUT QUIC max_datagram_frame_size -> client
  //    must not send QUIC DATAGRAMs (max_datagram() == None, send_datagram -> Unsupported).
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_330,
      dgram_limits_cli,
      Timeouts::client(),
      Some(&[(0x08, 1), (0x33, 1)]),
      None,
    );
    let mut head = make_raw_req(
      b"CONNECT",
      Some(b"https"),
      b"localhost",
      Some(b"/.well-known/masque/udp/127.0.0.1/443/"),
      Some(b"connect-udp"),
    );
    head.fields_mut().append("capsule-protocol", "?1").unwrap();
    let key = client
      .request(
        net.now(),
        cid,
        head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let sid = peer.opened_bi.pop_front().unwrap();
    let resp = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":status", b"200"),
      (b"capsule-protocol", b"?1"),
    ]));
    peer.write(sid, &resp).unwrap();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
    );
    let _ = client.take_response(key).unwrap();
    assert_eq!(client.max_datagram(key), None);
    assert_eq!(
      client.send_datagram(net.now(), key, Bytes::from(b"\x00hi".to_vec())),
      Err(DatagramError::Unsupported)
    );
    assert!(peer.lost.is_none());
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }
}

#[test]
fn engine_tolerates_zero_byte_uni_streams_both_roles() {
  let certs = Ed25519Certs::new(fast_provider());

  // 1. Server tolerates 0-byte FIN and 0-byte RESET on client uni streams.
  {
    let (mut net, mut server, sa, mut peer, sid, _) = setup_server_with_peer(
      &certs,
      40_400,
      default_test_limits(true),
      false,
      Some(&[]),
      None,
    );
    let u_fin = peer.open_uni().unwrap();
    peer.finish(u_fin);
    let u_rst = peer.open_uni().unwrap();
    peer.reset(u_rst, H3Error::NoError.code());

    let req_id = peer.open_bi().unwrap();
    peer
      .write(req_id, &encode_get_headers(b"/after-zero"))
      .unwrap();
    peer.finish(req_id);

    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
    );
    assert!(peer.lost.is_none());
    assert_eq!(server.stage(sid), Stage::Open);
    let key = evs
      .iter()
      .find_map(|ev| match *ev {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap();
    assert_eq!(
      server.take_request(key).unwrap().head().path(),
      "/after-zero"
    );
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // 2. Client tolerates 0-byte FIN and 0-byte RESET on server uni streams.
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_401,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let u_fin = peer.open_uni().unwrap();
    peer.finish(u_fin);
    let u_rst = peer.open_uni().unwrap();
    peer.reset(u_rst, H3Error::NoError.code());

    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(100);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert!(peer.lost.is_none());
    assert_eq!(client.stage(cid), Stage::Open);
    verify_client_sibling_ok(&mut net, &mut client, ca, &mut peer, cid);
    assert_clean_engine(&mut client, &[cid]);
  }
}

#[test]
fn engine_treats_unknown_and_grease_error_codes_as_no_error() {
  let certs = Ed25519Certs::new(fast_provider());
  let grease_code = 0x1fu64 * 7 + 0x21; // 0xfa

  // 1. Peer RESET_STREAM(0xfa) -> ErrorKind::Reset, RetryClass::Unknown, connection stays Open.
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_500,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/grease-rst"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    peer.reset(req_id, grease_code);

    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let fail = client.failure(key).unwrap();
    assert_eq!(fail.error().kind(), ErrorKind::Reset);
    assert_eq!(fail.error().retry_class(), RetryClass::Unknown);
    assert_eq!(fail.error().code(), Some(grease_code));
    assert_eq!(client.stage(cid), Stage::Open);
    client.release(net.now(), key);
    verify_client_sibling_ok(&mut net, &mut client, ca, &mut peer, cid);
    assert_clean_engine(&mut client, &[cid]);
  }

  // 2. Peer STOP_SENDING(0xfa) while delivering a complete response preserves the full response.
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_501,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/grease-stop"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    peer.stop(req_id, grease_code);
    peer
      .write(req_id, &encode_response_headers(b"200", Some(6)))
      .unwrap();
    peer.write(req_id, &encode_data(b"answer")).unwrap();
    peer.finish(req_id);

    let mut got_head = false;
    let mut body = Vec::new();
    let mut done = false;
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, e| {
        if !got_head && e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)) {
          assert_eq!(
            c.take_response(key).unwrap().head().status(),
            StatusCode::OK
          );
          got_head = true;
        }
        if got_head && !done {
          match c.read_body_into(c.now, key, 64, &mut body).unwrap() {
            BodyRead::End => done = true,
            BodyRead::More | BodyRead::Wait => {}
          }
        }
        done
      },
    );
    assert!(done);
    assert_eq!(body, b"answer");
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // 3. Peer CONNECTION_CLOSE(0xfa) -> ErrorKind::Closed, RetryClass::Unknown, code Some(0xfa).
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_502,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/grease-close"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    peer.close_app(net.now(), grease_code);

    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let fail = client.failure(key).unwrap();
    assert_eq!(fail.error().kind(), ErrorKind::Closed);
    assert_eq!(fail.error().retry_class(), RetryClass::Unknown);
    assert_eq!(fail.error().code(), Some(grease_code));
    // Release the failed request so the connection can emit Event::Closed once drained.
    client.release(net.now(), key);
    while let Some(ev) = client.poll_event() {
      evs.push(ev);
    }
    if !evs
      .iter()
      .any(|ev| matches!(ev, Event::Closed(id, _) if *id == cid))
    {
      let dl = net.now() + Duration::from_secs(10);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, _, e| {
          e.iter()
            .any(|ev| matches!(ev, Event::Closed(id, _) if *id == cid))
        },
      );
    }
    let closed_err = evs
      .iter()
      .find_map(|ev| match ev {
        Event::Closed(id, err) if *id == cid => Some(err.clone()),
        _ => None,
      })
      .unwrap();
    assert_eq!(closed_err.kind(), ErrorKind::Closed);
    assert_eq!(closed_err.retry_class(), RetryClass::Unknown);
    assert_eq!(closed_err.code(), Some(grease_code));
    assert_clean_engine(&mut client, &[]);
  }
}

#[test]
fn engine_options_asterisk_accepted_and_get_asterisk_rejected() {
  let certs = Ed25519Certs::new(fast_provider());
  let (mut net, mut server, sa, mut peer, sid, _) = setup_server_with_peer(
    &certs,
    40_600,
    default_test_limits(true),
    false,
    Some(&[]),
    None,
  );

  // 1. OPTIONS * delivers Method::OPTIONS with path "*" to the server handler.
  let opt_id = peer.open_bi().unwrap();
  let opt_wire = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"OPTIONS"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"*"),
  ]));
  peer.write(opt_id, &opt_wire).unwrap();
  peer.finish(opt_id);

  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let opt_key = evs
    .iter()
    .find_map(|ev| match *ev {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let req = server.take_request(opt_key).unwrap();
  assert_eq!(req.head().method(), &Method::OPTIONS);
  assert_eq!(req.head().path(), "*");
  server
    .respond(
      net.now(),
      opt_key,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  server.release(net.now(), opt_key);
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.streams.get(&opt_id).is_some_and(|s| s.fin),
  );
  assert_eq!(
    decode_first_response_status(&peer.streams.get(&opt_id).unwrap().recv).as_deref(),
    Some("200")
  );

  // 2. Non-OPTIONS `:path: *` (`GET *`) is rejected on the stream without delivering
  //    Event::Head to the handler, leaving the connection open.
  let bad_id = peer.open_bi().unwrap();
  let bad_wire = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"*"),
  ]));
  peer.write(bad_id, &bad_wire).unwrap();
  peer.finish(bad_id);

  evs.clear();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| {
      p.streams.get(&bad_id).is_some_and(|s| {
        (s.fin && !s.recv.is_empty()) || s.reset_code.is_some() || s.stopped_code.is_some()
      })
    },
  );
  assert!(
    !evs.iter().any(|ev| matches!(ev, Event::Head(_))),
    "GET * must not be handed to application"
  );
  let bad_st = peer.streams.get(&bad_id).unwrap();
  let got_400 = decode_first_response_status(&bad_st.recv).as_deref() == Some("400");
  let got_msg_err = bad_st.reset_code.or(bad_st.stopped_code) == Some(H3Error::MessageError.code());
  assert!(
    got_400 || got_msg_err,
    "GET * must be rejected with 400 or H3_MESSAGE_ERROR, got recv={:?} reset={:?} stopped={:?}",
    bad_st.recv,
    bad_st.reset_code,
    bad_st.stopped_code
  );
  assert_eq!(server.stage(sid), Stage::Open);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn client_engine_h3_request_rejected_emission_boundary() {
  let certs = Ed25519Certs::new(fast_provider());

  // 1. Server STOP_SENDING(H3_REQUEST_REJECTED) -> client echoes RESET_STREAM(H3_REQUEST_REJECTED).
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_700,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/rejected"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    peer.stop(req_id, Code::REQUEST_REJECTED.get());

    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Stopped(k) if *k == key))
      },
    );
    assert!(
      evs
        .iter()
        .any(|ev| matches!(ev, Event::Stopped(k) if *k == key))
    );
    let st = client.get(cid).unwrap().streams.get(key.index).unwrap();
    assert_eq!(st.tx, TxState::Done);
    assert!(st.server_rejected);
    assert!(
      client
        .send(net.now(), key, Bytes::from(b"late".to_vec()))
        .is_err()
    );
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // 2. Server STOP_SENDING(H3_NO_ERROR) -> client closes send half without marking server_rejected.
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_701,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/stop-no-err"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    peer.stop(req_id, Code::NO_ERROR.get());

    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Stopped(k) if *k == key))
      },
    );
    assert!(
      evs
        .iter()
        .any(|ev| matches!(ev, Event::Stopped(k) if *k == key))
    );
    let st = client.get(cid).unwrap().streams.get(key.index).unwrap();
    assert_eq!(st.tx, TxState::Done);
    assert!(!st.server_rejected);
    assert!(
      client
        .send(net.now(), key, Bytes::from(b"late".to_vec()))
        .is_err()
    );
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // 3. Client-initiated release/cancel of an open upload sends H3_REQUEST_CANCELLED, never
  //    H3_REQUEST_REJECTED.
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_702,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/client-cancel"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    client.release(net.now(), key);

    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| {
        p.streams
          .get(&req_id)
          .is_some_and(|s| s.reset_code.is_some())
      },
    );
    let reset = peer.streams.get(&req_id).unwrap().reset_code;
    assert_eq!(reset, Some(Code::REQUEST_CANCELLED.get()));
    assert_ne!(reset, Some(Code::REQUEST_REJECTED.get()));
    assert_clean_engine(&mut client, &[cid]);
  }

  // 4. Client response-head timeout sends H3_REQUEST_CANCELLED, never H3_REQUEST_REJECTED.
  {
    let short_head = Timeouts::client().with_response_head(Some(Duration::from_millis(100)));
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
      &certs,
      40_703,
      default_test_limits(false),
      short_head,
      Some(&[]),
      None,
    );
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/head-timeout"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    // Finish the request so the response-head clock starts, and leave the server silent.
    client.finish(net.now(), key, None).unwrap();

    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
          && p
            .streams
            .get(&req_id)
            .is_some_and(|s| s.stopped_code.is_some())
      },
    );
    let st = peer.streams.get(&req_id).unwrap();
    assert_eq!(st.stopped_code, Some(Code::REQUEST_CANCELLED.get()));
    assert_ne!(st.reset_code, Some(Code::REQUEST_REJECTED.get()));
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }
}

#[test]
fn engine_priority_update_id_errors_role_check_and_unknown_params() {
  let certs = Ed25519Certs::new(fast_provider());

  // 1. Server sending PRIORITY_UPDATE(0x0f0700) or PRIORITY_UPDATE(0x0f0701) on control stream ->
  //    Engine<Client> closes connection with H3_FRAME_UNEXPECTED.
  for (idx, frame_ty) in [0x0f0700u64, 0x0f0701].into_iter().enumerate() {
    let (mut net, mut client, ca, mut peer, cid, crit) = setup_client_with_peer(
      &certs,
      40_800 + idx as u64,
      default_test_limits(false),
      Timeouts::client(),
      Some(&[]),
      None,
    );
    let (ctrl, _, _) = crit.unwrap();
    let mut payload = Vec::new();
    push_varint(&mut payload, 0);
    payload.extend_from_slice(b"u=1");
    peer.write(ctrl, &encode_frame(frame_ty, &payload)).unwrap();

    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(
      peer_app_close_code(&peer),
      Some(H3Error::FrameUnexpected.code())
    );
    assert_clean_engine(&mut client, &[cid]);
  }

  // 2. Client sending PRIORITY_UPDATE(0x0f0700) naming a non-request stream ID (1, 2, 3) ->
  //    Engine<Server> closes connection with H3_ID_ERROR.
  for (idx, bad_id) in [1u64, 2, 3].into_iter().enumerate() {
    let (mut net, mut server, sa, mut peer, sid, crit) = setup_server_with_peer(
      &certs,
      40_810 + idx as u64,
      default_test_limits(true),
      false,
      Some(&[]),
      None,
    );
    let (ctrl, _, _) = crit.unwrap();
    peer
      .write(ctrl, &encode_priority_update(bad_id, b"u=1"))
      .unwrap();

    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(peer_app_close_code(&peer), Some(H3Error::IdError.code()));
    assert_clean_engine(&mut server, &[sid]);
  }

  // 3. Client sending PRIORITY_UPDATE(0x0f0701) (push variant) when push is not enabled ->
  //    Engine<Server> closes connection with H3_ID_ERROR.
  {
    let (mut net, mut server, sa, mut peer, sid, crit) = setup_server_with_peer(
      &certs,
      40_820,
      default_test_limits(true),
      false,
      Some(&[]),
      None,
    );
    let (ctrl, _, _) = crit.unwrap();
    let mut payload = Vec::new();
    push_varint(&mut payload, 0);
    payload.extend_from_slice(b"u=2");
    peer.write(ctrl, &encode_frame(0x0f0701, &payload)).unwrap();

    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert_eq!(peer_app_close_code(&peer), Some(H3Error::IdError.code()));
    assert_clean_engine(&mut server, &[sid]);
  }

  // 4. Client sending PRIORITY_UPDATE with unknown, wrong-type, and out-of-range parameters keeps
  //    the connection open and applies valid sibling parameters to server scheduling.
  {
    let (mut net, mut server, sa, mut peer, sid, crit) = setup_server_with_peer(
      &certs,
      40_830,
      default_test_limits(true),
      false,
      Some(&[]),
      None,
    );
    let (ctrl, _, _) = crit.unwrap();
    peer
      .write(ctrl, &encode_priority_update(0, b"u=1, foo=bar, i=42"))
      .unwrap();
    peer
      .write(ctrl, &encode_priority_update(4, b"u=9, i"))
      .unwrap();

    let s0 = peer.open_bi().unwrap();
    assert_eq!(u64::from(s0), 0);
    peer
      .write(s0, &encode_post_headers(b"/p0", Some(0)))
      .unwrap();
    peer.finish(s0);

    let s4 = peer.open_bi().unwrap();
    assert_eq!(u64::from(s4), 4);
    peer
      .write(s4, &encode_post_headers(b"/p4", Some(0)))
      .unwrap();
    peer.finish(s4);

    let mut evs = Vec::new();
    let mut keys: Vec<(String, StreamKey)> = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, _, e| {
        for ev in e {
          if let Event::Head(k) = *ev
            && !keys.iter().any(|(_, existing)| *existing == k)
            && let Some(req) = s.take_request(k)
          {
            keys.push((req.head().path().to_owned(), k));
          }
        }
        keys.len() == 2
      },
    );
    assert!(peer.lost.is_none());
    assert_eq!(server.stage(sid), Stage::Open);

    let k0 = keys.iter().find(|(p, _)| p == "/p0").unwrap().1;
    let k4 = keys.iter().find(|(p, _)| p == "/p4").unwrap().1;
    server
      .respond(
        net.now(),
        k0,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(10),
        false,
      )
      .unwrap();
    server
      .respond(
        net.now(),
        k4,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(10),
        false,
      )
      .unwrap();
    assert_eq!(
      server
        .get(sid)
        .unwrap()
        .streams
        .get(k0.index)
        .unwrap()
        .sched,
      SchedPlace::Seq(1),
      "valid u=1 must apply while unknown foo=bar and wrong-type i=42 are ignored"
    );
    assert_eq!(
      server
        .get(sid)
        .unwrap()
        .streams
        .get(k4.index)
        .unwrap()
        .sched,
      SchedPlace::Ring(3),
      "valid i must apply with default urgency 3 while out-of-range u=9 is ignored"
    );
    server.release(net.now(), k0);
    server.release(net.now(), k4);
    assert_clean_engine(&mut server, &[sid]);
  }
}

// RFC 9110 §6.6.1: an origin server without a clock MUST NOT generate a Date
// header field.
#[test]
fn server_without_date_omits_date_header() {
  const DATE: [u8; 29] = *b"Thu, 01 Jan 1970 00:00:00 GMT";

  let certs = Ed25519Certs::new(fast_provider());
  let (mut net, mut server, sa, mut peer, sid, _) = setup_server_with_peer(
    &certs,
    40_900,
    default_test_limits(true),
    false,
    Some(&[]),
    None,
  );

  // Without set_date, the response head omits `date`.
  let s0 = peer.open_bi().unwrap();
  peer.write(s0, &encode_get_headers(b"/no-date")).unwrap();
  peer.finish(s0);

  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let k0 = evs
    .iter()
    .find_map(|ev| match *ev {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(k0).unwrap();
  server
    .respond(
      net.now(),
      k0,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  server.release(net.now(), k0);

  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.streams.get(&s0).is_some_and(|s| s.fin),
  );
  let hdrs0 = decode_first_response_headers(&peer.streams.get(&s0).unwrap().recv).unwrap();
  assert!(
    hdrs0.iter().any(|(n, v)| n == ":status" && v == b"200"),
    "expected 200 status: {hdrs0:?}"
  );
  assert!(
    !hdrs0.iter().any(|(n, _)| n == "date"),
    "server without clock must omit date header: {hdrs0:?}"
  );

  // Control: calling set_date emits `date` on subsequent responses.
  server.set_date(DATE);
  let s4 = peer.open_bi().unwrap();
  peer.write(s4, &encode_get_headers(b"/with-date")).unwrap();
  peer.finish(s4);

  evs.clear();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let k4 = evs
    .iter()
    .find_map(|ev| match *ev {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(k4).unwrap();
  server
    .respond(
      net.now(),
      k4,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  server.release(net.now(), k4);

  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.streams.get(&s4).is_some_and(|s| s.fin),
  );
  let hdrs4 = decode_first_response_headers(&peer.streams.get(&s4).unwrap().recv).unwrap();
  assert!(
    hdrs4
      .iter()
      .any(|(n, v)| n == "date" && v.as_slice() == DATE),
    "server with clock must emit date header: {hdrs4:?}"
  );
  assert_clean_engine(&mut server, &[sid]);
}

// RFC 9110 §15.1: a client MUST understand the class of any unrecognized status
// code (1xx interim, 2xx..=5xx final) and treat it as equivalent to the x00
// status code of that class.
#[test]
fn client_handles_unrecognized_status_codes_by_class() {
  let certs = Ed25519Certs::new(fast_provider());
  let (mut net, mut client, ca, mut peer, cid, _) = setup_client_with_peer(
    &certs,
    40_910,
    default_test_limits(false),
    Timeouts::client(),
    Some(&[]),
    None,
  );

  // 1. Unrecognized 199 interim followed by 200 final response.
  {
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/199"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    let interim = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":status", b"199"),
      (b"x-note", b"hi"),
    ]));
    peer.write(req_id, &interim).unwrap();
    peer
      .write(req_id, &encode_response_headers(b"200", Some(2)))
      .unwrap();
    peer.write(req_id, &encode_data(b"ok")).unwrap();
    peer.finish(req_id);

    let mut interims = Vec::new();
    let mut final_status = None;
    let mut body = Vec::new();
    let mut done = false;
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        while let Some(resp) = c.take_response(key) {
          if resp.is_interim() {
            interims.push(resp.head().status().code());
          } else {
            final_status = Some(resp.head().status().code());
          }
        }
        if final_status.is_some() && !done {
          match c.read_body_into(c.now, key, 64, &mut body).unwrap() {
            BodyRead::End => done = true,
            BodyRead::More | BodyRead::Wait => {}
          }
        }
        done
      },
    );
    assert_eq!(interims, vec![199]);
    assert_eq!(final_status, Some(200));
    assert_eq!(body, b"ok");
    client.release(net.now(), key);
  }

  // 2. Unrecognized 2xx, 3xx, 4xx, and 5xx final responses.
  struct StatusCase<'a> {
    uri: &'a str,
    fields: &'a [(&'a [u8], &'a [u8])],
    expected_code: u16,
    expected_loc: Option<&'a [u8]>,
    payload: &'a [u8],
  }

  let cases = [
    StatusCase {
      uri: "https://localhost/299",
      fields: &[(b":status", b"299"), (b"content-length", b"3")],
      expected_code: 299,
      expected_loc: None,
      payload: b"299",
    },
    StatusCase {
      uri: "https://localhost/399",
      fields: &[
        (b":status", b"399"),
        (b"location", b"/next"),
        (b"content-length", b"3"),
      ],
      expected_code: 399,
      expected_loc: Some(b"/next"),
      payload: b"399",
    },
    StatusCase {
      uri: "https://localhost/471",
      fields: &[(b":status", b"471"), (b"content-length", b"3")],
      expected_code: 471,
      expected_loc: None,
      payload: b"471",
    },
    StatusCase {
      uri: "https://localhost/599",
      fields: &[(b":status", b"599"), (b"content-length", b"3")],
      expected_code: 599,
      expected_loc: None,
      payload: b"599",
    },
  ];

  for StatusCase {
    uri,
    fields,
    expected_code,
    expected_loc,
    payload,
  } in cases
  {
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, uri),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let req_id = peer.opened_bi.pop_front().unwrap();
    peer
      .write(
        req_id,
        &encode_headers_frame(&encode_qpack_literal_section(fields)),
      )
      .unwrap();
    peer.write(req_id, &encode_data(payload)).unwrap();
    peer.finish(req_id);

    let mut got_head = None;
    let mut body = Vec::new();
    let mut done = false;
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        if got_head.is_none()
          && let Some(resp) = c.take_response(key)
        {
          assert!(!resp.is_interim());
          got_head = Some(resp.into_head());
        }
        if got_head.is_some() && !done {
          match c.read_body_into(c.now, key, 64, &mut body).unwrap() {
            BodyRead::End => done = true,
            BodyRead::More | BodyRead::Wait => {}
          }
        }
        done
      },
    );
    let head = got_head.expect("response head");
    assert_eq!(head.status().code(), expected_code);
    if let Some(loc) = expected_loc {
      assert_eq!(head.fields().get("location"), Some(loc));
    }
    assert_eq!(body, payload);
    client.release(net.now(), key);
  }

  assert!(peer.lost.is_none());
  assert_eq!(client.stage(cid), Stage::Open);
  assert_clean_engine(&mut client, &[cid]);
}
