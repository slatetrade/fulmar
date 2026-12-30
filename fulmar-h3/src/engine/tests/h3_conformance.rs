//! Full-engine HTTP/3 conformance and QPACK interoperability suites over `SimNet`.
//!
//! Ports the `#86` `h3spec` error matrix and `qpackers/qifs` QPACK corpus from bare `h3-proto`
//! through `Engine<Server>` and `Engine<Client>` over real QUIC connections in `SimNet`,
//! verifying real QUIC `CONNECTION_CLOSE` and `RESET_STREAM` error codes, stream isolation,
//! critical-stream enforcement, and dynamic-table / blocked-stream round-trips under reordering.

use super::{
  Ed25519Certs, addr, client_addr, connect_pair, default_test_limits, drive_pair, fast_provider,
  make_req,
  peer::{
    BarePeer, assert_clean_engine, connect_client_to_peer, connect_peer_to_server, drive_with_peer,
    encode_data, encode_frame, encode_get_headers, encode_headers_frame, encode_qpack_set_capacity,
    encode_response_headers,
  },
};
use crate::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, Client, ClientConfig, Code, ConnId, Engine, Event, RequestSettings, Server,
    ServerConfig, ShardId, Stage, StreamKey,
  },
  quic::{ConnectionError, StreamId},
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{
  BodyLength, Bytes, HeadBuilder, Method, RequestHead, ResponseHead, StatusCode, Timeouts, Version,
};
use h3_proto::{H3Error, qpack};
use quic_sim::{Plan, SimNet};
use std::{
  collections::BTreeMap,
  fs,
  net::SocketAddr,
  path::{Path, PathBuf},
  sync::Arc,
};

type HeaderBlock = Vec<(String, Vec<u8>)>;

fn conformance_limits(is_server: bool, qpack_cap: usize, qpack_blocked: u64) -> Limits {
  let base = default_test_limits(is_server).with_max_request_streams(64);
  let sw: u64 = 64 * 1024;
  let min_cw = qpack_blocked
    .saturating_mul(sw)
    .saturating_add(128 * 1024)
    .saturating_mul(2)
    .max(base.connection_window());
  base
    .with_qpack(qpack_cap, qpack_blocked)
    .with_stream_window(sw)
    .with_connection_window(min_cw)
}

fn make_server_cfg(
  certs: &Ed25519Certs,
  qpack_cap: usize,
  qpack_blocked: u64,
) -> Arc<ServerConfig> {
  ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(conformance_limits(true, qpack_cap, qpack_blocked))
      .with_timeouts(Timeouts::server())
      .isolate_panics(false),
  )
  .unwrap()
}

fn make_client_cfg(
  certs: &Ed25519Certs,
  qpack_cap: usize,
  qpack_blocked: u64,
) -> Arc<ClientConfig> {
  ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(conformance_limits(false, qpack_cap, qpack_blocked))
      .with_timeouts(Timeouts::client())
      .isolate_panics(false),
  )
  .unwrap()
}

fn encode_static_headers_frame(fields: &[(&str, &str)]) -> Vec<u8> {
  let mut qbuf = [0u8; 2048];
  let n = qpack::encode_field_section(fields.iter().copied(), &mut qbuf).expect("qpack encode");
  encode_headers_frame(&qbuf[..n])
}

struct ServerPeerHarness {
  net: SimNet,
  server: Engine<Server>,
  sa: SocketAddr,
  peer: BarePeer,
  sid: ConnId,
  crit: Option<(StreamId, StreamId, StreamId)>,
}

fn server_peer_setup(
  certs: &Ed25519Certs,
  seed: u64,
  qpack_cap: usize,
  qpack_blocked: u64,
  open_critical: bool,
) -> ServerPeerHarness {
  let start = epoch();
  let sa = addr("192.0.2.2:443");
  let ca = client_addr((seed % 40_000) as usize + 5_000);
  let mut net = SimNet::new(seed, start);
  let mut server = Engine::<Server>::new(
    make_server_cfg(certs, qpack_cap, qpack_blocked),
    ShardId::new(0),
    false,
    start,
  )
  .unwrap();
  let transport =
    BarePeer::transport_from_limits(conformance_limits(false, qpack_cap, qpack_blocked));
  let (mut peer, sid) = connect_peer_to_server(&mut net, certs, transport, &mut server, sa, ca);
  let crit = if open_critical {
    let mut settings = Vec::new();
    if qpack_cap > 0 {
      settings.push((0x01, qpack_cap as u64));
    }
    if qpack_blocked > 0 {
      settings.push((0x07, qpack_blocked));
    }
    let ids = peer.open_h3_critical(&settings);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, _, _| s.get(sid).is_some_and(|c| c.core.peer_settings_received()),
    );
    assert!(
      server
        .get(sid)
        .is_some_and(|c| c.core.peer_settings_received()),
      "server must receive peer SETTINGS before test body"
    );
    Some(ids)
  } else {
    None
  };
  ServerPeerHarness {
    net,
    server,
    sa,
    peer,
    sid,
    crit,
  }
}

fn peer_app_close_code(peer: &BarePeer) -> Option<u64> {
  match peer.lost.as_ref()? {
    ConnectionError::ApplicationClosed(ac) => Some(ac.error_code.into_inner()),
    _ => None,
  }
}

fn expect_server_conn_error(
  net: &mut SimNet,
  server: &mut Engine<Server>,
  sa: SocketAddr,
  peer: &mut BarePeer,
  sid: ConnId,
  expected: H3Error,
  label: &str,
) {
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(net, (server, sa), peer, dl, &mut evs, |_, p, _| {
    p.lost.is_some()
  });
  assert_eq!(
    peer_app_close_code(peer),
    Some(expected.code()),
    "{label}: expected QUIC APPLICATION_CLOSE {:?} (0x{:x}), got {:?}",
    expected,
    expected.code(),
    peer.lost
  );
  assert_ne!(
    server.stage(sid),
    Stage::Open,
    "{label}: server must leave Stage::Open after fatal protocol error"
  );
  assert_clean_engine(server, &[sid]);
}

fn expect_server_stream_error_and_sibling_ok(
  net: &mut SimNet,
  (server, sa, sid): (&mut Engine<Server>, SocketAddr, ConnId),
  peer: &mut BarePeer,
  bad_stream: StreamId,
  expected: H3Error,
  label: &str,
) {
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(net, (server, sa), peer, dl, &mut evs, |_, p, _| {
    p.streams
      .get(&bad_stream)
      .is_some_and(|st| st.reset_code.is_some())
      || p.lost.is_some()
  });
  assert!(
    peer.lost.is_none(),
    "{label}: stream-scoped error must not close connection: {:?}",
    peer.lost
  );
  assert_eq!(
    peer.streams.get(&bad_stream).and_then(|st| st.reset_code),
    Some(expected.code()),
    "{label}: expected RESET_STREAM {:?} (0x{:x})",
    expected,
    expected.code()
  );
  assert_eq!(
    server.stage(sid),
    Stage::Open,
    "{label}: connection must stay Stage::Open after stream-scoped error"
  );

  // Sibling request stream must still be accepted and answered cleanly.
  let sibling = peer.open_bi().expect("open sibling bidi");
  peer
    .write(sibling, &encode_get_headers(b"/sibling"))
    .unwrap();
  peer.finish(sibling);
  evs.clear();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(net, (server, sa), peer, dl, &mut evs, |_, _, e| {
    e.iter().any(|ev| matches!(ev, Event::Head(_)))
  });
  let key = evs
    .iter()
    .find_map(|ev| match *ev {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap_or_else(|| panic!("{label}: sibling request must deliver Event::Head"));
  let req = server.take_request(key).unwrap();
  assert_eq!(req.head().path(), "/sibling");
  server
    .respond(
      net.now(),
      key,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(2),
      false,
    )
    .unwrap();
  let _ = server
    .send(net.now(), key, Bytes::from(b"ok".to_vec()))
    .unwrap();
  server.finish(net.now(), key, None).unwrap();
  server.release(net.now(), key);

  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(net, (server, sa), peer, dl, &mut evs, |_, p, _| {
    p.streams.get(&sibling).is_some_and(|st| st.fin)
  });
  assert!(
    peer
      .streams
      .get(&sibling)
      .is_some_and(|st| st.fin && !st.recv.is_empty()),
    "{label}: sibling response must complete cleanly"
  );
  assert_clean_engine(server, &[sid]);
}

#[test]
fn h3spec_server_request_frame_ordering_and_forbidden_frames() {
  let certs = Ed25519Certs::new(fast_provider());

  // 1. DATA before HEADERS, CANCEL_PUSH, PUSH_PROMISE, SETTINGS, GOAWAY, MAX_PUSH_ID,
  // PRIORITY_UPDATE, and HTTP/2-reserved frame types on a request stream -> H3_FRAME_UNEXPECTED.
  let forbidden_on_request: &[(&str, u64, &[u8])] = &[
    ("DATA before HEADERS", 0x00, b""),
    ("CANCEL_PUSH on request", 0x03, &[0x00]),
    ("SETTINGS on request", 0x04, &[]),
    ("PUSH_PROMISE on request", 0x05, &[0x00]),
    ("GOAWAY on request", 0x07, &[0x00]),
    ("MAX_PUSH_ID on request", 0x0d, &[0x00]),
    ("H2 PRIORITY on request", 0x02, &[0x00]),
    ("H2 PING on request", 0x06, &[0x00]),
    ("H2 WINDOW_UPDATE on request", 0x08, &[0x00]),
    ("H2 CONTINUATION on request", 0x09, &[0x00]),
    ("PRIORITY_UPDATE req on request", 0xf0700, &[0x00]),
    ("PRIORITY_UPDATE push on request", 0xf0701, &[0x00]),
  ];
  for (i, &(label, ty, payload)) in forbidden_on_request.iter().enumerate() {
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, 9200 + i as u64, 0, 0, true);
    let req = peer.open_bi().unwrap();
    peer.write(req, &encode_frame(ty, payload)).unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::FrameUnexpected,
      label,
    );
  }

  // 2. ORIGIN (0x0c) on a request stream must be ignored; subsequent HEADERS succeeds.
  {
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, 9220, 0, 0, true);
    let req = peer.open_bi().unwrap();
    let mut wire = encode_frame(0x0c, &[]);
    wire.extend_from_slice(&encode_get_headers(b"/after-origin"));
    peer.write(req, &wire).unwrap();
    peer.finish(req);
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
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .expect("ORIGIN on request stream must be ignored");
    assert_eq!(
      server.take_request(key).unwrap().head().path(),
      "/after-origin"
    );
    server.release(net.now(), key);
    assert_eq!(server.stage(sid), Stage::Open);
    assert_clean_engine(&mut server, &[sid]);
  }

  // 3. DATA after trailing HEADERS -> H3_FRAME_UNEXPECTED.
  {
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, 9221, 0, 0, true);
    let req = peer.open_bi().unwrap();
    let mut wire = encode_static_headers_frame(&[
      (":method", "POST"),
      (":scheme", "https"),
      (":authority", "localhost"),
      (":path", "/"),
    ]);
    wire.extend_from_slice(&encode_data(b"body"));
    wire.extend_from_slice(&encode_static_headers_frame(&[("x-checksum", "ok")]));
    wire.extend_from_slice(&encode_data(b"after-trailers"));
    peer.write(req, &wire).unwrap();
    // Drain the request body so Engine reads through DATA + trailers + trailing DATA.
    let mut evs = Vec::new();
    let mut cursor = 0usize;
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, p, e| {
        while cursor < e.len() {
          match e[cursor] {
            Event::Head(k) => {
              let _ = s.take_request(k);
              let mut body = Vec::new();
              let _ = s.read_body_into(s.now, k, 1024, &mut body);
            }
            Event::Readable(k) => {
              let mut body = Vec::new();
              let _ = s.read_body_into(s.now, k, 1024, &mut body);
            }
            _ => {}
          }
          cursor += 1;
        }
        p.lost.is_some()
      },
    );
    assert_eq!(
      peer_app_close_code(&peer),
      Some(H3Error::FrameUnexpected.code()),
      "DATA after trailing HEADERS must trigger H3_FRAME_UNEXPECTED"
    );
    assert_clean_engine(&mut server, &[sid]);
  }

  // 4. Request stream ending cleanly (FIN) mid-frame -> H3_FRAME_ERROR.
  {
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, 9222, 0, 0, true);
    let req = peer.open_bi().unwrap();
    peer.write(req, &[0x01, 0x05, 0x00, 0x00]).unwrap();
    peer.finish(req);
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::FrameError,
      "FIN mid-frame",
    );
  }

  // 5. Request stream ending cleanly (FIN) before any HEADERS -> stream-scoped H3_REQUEST_INCOMPLETE.
  {
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, 9223, 0, 0, true);
    let req = peer.open_bi().unwrap();
    peer.finish(req);
    expect_server_stream_error_and_sibling_ok(
      &mut net,
      (&mut server, sa, sid),
      &mut peer,
      req,
      H3Error::RequestIncomplete,
      "empty request FIN",
    );
  }
}

#[test]
fn h3spec_server_pseudo_headers_and_connection_fields() {
  let certs = Ed25519Certs::new(fast_provider());
  let mut seed = 9240u64;

  // 1. Exact h3spec raw QPACK wire payloads for pseudo-header violations.
  let raw_bad_headers: &[(&str, &[u8])] = &[
    ("missing :authority and host", b"\x00\x00\xd1\xd7\xc1"),
    (
      "duplicated :method",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\xd1",
    ),
    (
      "unknown pseudo-header :foo",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\x24:foo\x03bar",
    ),
    (
      "pseudo-header after regular field",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\x23foo\x03bar\xc1",
    ),
  ];
  for &(label, block) in raw_bad_headers {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let req = peer.open_bi().unwrap();
    peer.write(req, &encode_headers_frame(block)).unwrap();
    peer.finish(req);
    expect_server_stream_error_and_sibling_ok(
      &mut net,
      (&mut server, sa, sid),
      &mut peer,
      req,
      H3Error::MessageError,
      label,
    );
  }

  // 2. Missing mandatory pseudo-headers and HTTP(S) authority/host rules.
  let missing_cases: &[(&str, &[(&str, &str)])] = &[
    (
      "missing :method",
      &[
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", "/"),
      ],
    ),
    (
      "missing :scheme",
      &[
        (":method", "GET"),
        (":authority", "localhost"),
        (":path", "/"),
      ],
    ),
    (
      "missing :path",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "localhost"),
      ],
    ),
    (
      "HTTPS missing :authority and host",
      &[(":method", "GET"), (":scheme", "HTTPS"), (":path", "/")],
    ),
    (
      "empty :authority",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", ""),
        (":path", "/"),
      ],
    ),
    (
      "empty host",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", ""),
      ],
    ),
    (
      "mismatched :authority and host",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "a.example"),
        (":path", "/"),
        ("host", "b.example"),
      ],
    ),
    ("CONNECT missing :authority", &[(":method", "CONNECT")]),
  ];
  for &(label, fields) in missing_cases {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let req = peer.open_bi().unwrap();
    peer
      .write(req, &encode_static_headers_frame(fields))
      .unwrap();
    peer.finish(req);
    expect_server_stream_error_and_sibling_ok(
      &mut net,
      (&mut server, sa, sid),
      &mut peer,
      req,
      H3Error::MessageError,
      label,
    );
  }

  // 3. Forbidden connection-specific fields, non-trailers TE, and uppercase field name.
  let forbidden_fields = [
    ("connection", "close"),
    ("keep-alive", "timeout=5"),
    ("proxy-connection", "keep-alive"),
    ("transfer-encoding", "chunked"),
    ("upgrade", "websocket"),
    ("te", "gzip"),
    ("Host", "localhost"),
  ];
  for (name, val) in forbidden_fields {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let req = peer.open_bi().unwrap();
    let wire = encode_static_headers_frame(&[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "localhost"),
      (":path", "/"),
      (name, val),
    ]);
    peer.write(req, &wire).unwrap();
    peer.finish(req);
    expect_server_stream_error_and_sibling_ok(
      &mut net,
      (&mut server, sa, sid),
      &mut peer,
      req,
      H3Error::MessageError,
      name,
    );
  }

  // 4. MUST accept `te: trailers`.
  {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let req = peer.open_bi().unwrap();
    let wire = encode_static_headers_frame(&[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "localhost"),
      (":path", "/te-ok"),
      ("te", "trailers"),
    ]);
    peer.write(req, &wire).unwrap();
    peer.finish(req);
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
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .expect("te: trailers must be accepted");
    let got = server.take_request(key).unwrap();
    assert_eq!(got.head().fields().get("te"), Some(b"trailers".as_slice()));
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // 4b. Valid HTTP(S) authority/host forms: `host` alone, matching `:authority` + `host`, and uppercase `HTTPS`.
  for &(label, fields, expected_auth) in &[
    (
      "host alone",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/host-only"),
        ("host", "host-only.example"),
      ][..],
      "host-only.example",
    ),
    (
      "matching :authority and host",
      &[
        (":method", "GET"),
        (":scheme", "HTTPS"),
        (":authority", "both.example"),
        (":path", "/both"),
        ("host", "both.example"),
      ][..],
      "both.example",
    ),
  ] {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let req = peer.open_bi().unwrap();
    peer
      .write(req, &encode_static_headers_frame(fields))
      .unwrap();
    peer.finish(req);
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
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap_or_else(|| panic!("{label}: request must be accepted"));
    let got = server.take_request(key).unwrap();
    assert_eq!(got.head().authority(), expected_auth, "{label}");
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // 5. Request trailers carrying `connection: close` -> stream-scoped H3_MESSAGE_ERROR.
  {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let req = peer.open_bi().unwrap();
    let mut wire = encode_static_headers_frame(&[
      (":method", "POST"),
      (":scheme", "https"),
      (":authority", "localhost"),
      (":path", "/bad-trailers"),
    ]);
    wire.extend_from_slice(&encode_data(b"hello"));
    wire.extend_from_slice(&encode_static_headers_frame(&[("connection", "close")]));
    peer.write(req, &wire).unwrap();
    peer.finish(req);
    let mut evs = Vec::new();
    let mut cursor = 0usize;
    let mut key_opt = None;
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, p, e| {
        while cursor < e.len() {
          match e[cursor] {
            Event::Head(k) if key_opt.is_none() => {
              key_opt = Some(k);
              let _ = s.take_request(k);
              let mut body = Vec::new();
              let _ = s.read_body_into(s.now, k, 1024, &mut body);
            }
            Event::Readable(k) => {
              let mut body = Vec::new();
              let _ = s.read_body_into(s.now, k, 1024, &mut body);
            }
            _ => {}
          }
          cursor += 1;
        }
        p.streams
          .get(&req)
          .is_some_and(|st| st.reset_code.is_some())
          || p.lost.is_some()
      },
    );
    if let Some(k) = key_opt {
      server.release(net.now(), k);
    }
    expect_server_stream_error_and_sibling_ok(
      &mut net,
      (&mut server, sa, sid),
      &mut peer,
      req,
      H3Error::MessageError,
      "bad trailer connection: close",
    );
  }
}

#[test]
fn h3spec_server_control_stream_settings_and_ids() {
  let certs = Ed25519Certs::new(fast_provider());
  let mut seed = 9280u64;

  // 1. First control frame != SETTINGS -> H3_MISSING_SETTINGS.
  {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, false);
    let ctrl = peer.open_uni().unwrap();
    let mut bad = vec![0x00];
    bad.extend_from_slice(&encode_frame(0x0d, &[0x01]));
    peer.write(ctrl, &bad).unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::MissingSettings,
      "first control frame != SETTINGS",
    );
  }

  // 2. DATA, HEADERS, or duplicate SETTINGS on control stream -> H3_FRAME_UNEXPECTED.
  for &(label, ty) in &[
    ("DATA on ctrl", 0x00u64),
    ("HEADERS on ctrl", 0x01),
    ("2nd SETTINGS", 0x04),
  ] {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      crit,
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let (ctrl, _, _) = crit.unwrap();
    peer.write(ctrl, &encode_frame(ty, &[])).unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::FrameUnexpected,
      label,
    );
  }

  // 3. HTTP/2 reserved settings (0x02..=0x05), GREASE before reserved, duplicate setting -> H3_SETTINGS_ERROR.
  let bad_settings_payloads: &[(&str, &[u8])] = &[
    ("reserved setting 0x02", &[0x02, 0x00]),
    ("reserved setting 0x03", &[0x03, 0x00]),
    ("reserved setting 0x04", &[0x04, 0x00]),
    ("reserved setting 0x05", &[0x05, 0x00]),
    ("GREASE before reserved 0x02", &[0x21, 0x00, 0x02, 0x00]),
    (
      "duplicate setting 0x07",
      &[0x07, 0x40, 0x64, 0x01, 0x50, 0x00, 0x07, 0x40, 0x64],
    ),
  ];
  for &(label, payload) in bad_settings_payloads {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, false);
    let ctrl = peer.open_uni().unwrap();
    let mut bad = vec![0x00];
    bad.extend_from_slice(&encode_frame(0x04, payload));
    peer.write(ctrl, &bad).unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::SettingsError,
      label,
    );
  }

  // 4. Truncated SETTINGS -> H3_FRAME_ERROR.
  for &(label, payload) in &[
    ("truncated setting value", &[0x01u8][..]),
    ("truncated setting varint", &[0x40][..]),
    ("truncated setting 4-byte varint", &[0x01, 0x80, 0x00][..]),
  ] {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, false);
    let ctrl = peer.open_uni().unwrap();
    let mut bad = vec![0x00];
    bad.extend_from_slice(&encode_frame(0x04, payload));
    peer.write(ctrl, &bad).unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::FrameError,
      label,
    );
  }

  // 5. CANCEL_PUSH invalid ID, MAX_PUSH_ID decrease, GOAWAY increase -> H3_ID_ERROR.
  let id_error_frames: &[(&str, Vec<u8>)] = &[
    ("CANCEL_PUSH not allowed", encode_frame(0x03, &[0x00])),
    (
      "MAX_PUSH_ID decrease",
      [encode_frame(0x0d, &[0x05]), encode_frame(0x0d, &[0x03])].concat(),
    ),
    (
      "GOAWAY increase",
      [encode_frame(0x07, &[0x00]), encode_frame(0x07, &[0x04])].concat(),
    ),
  ];
  for (label, wire) in id_error_frames {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      crit,
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let (ctrl, _, _) = crit.unwrap();
    peer.write(ctrl, wire).unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::IdError,
      label,
    );
  }

  // 6. MAX_PUSH_ID trailing octet and 2^30 GOAWAY -> H3_FRAME_ERROR; 2^30 SETTINGS -> H3_EXCESSIVE_LOAD.
  {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      crit,
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let (ctrl, _, _) = crit.unwrap();
    peer
      .write(ctrl, &encode_frame(0x0d, &[0x05, 0x00]))
      .unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::FrameError,
      "MAX_PUSH_ID trailing octet",
    );
  }
  {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      crit,
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let (ctrl, _, _) = crit.unwrap();
    peer
      .write(ctrl, b"\x07\xc0\x00\x00\x00\x40\x00\x00\x00")
      .unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::FrameError,
      "over-long GOAWAY",
    );
  }
  {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, false);
    let ctrl = peer.open_uni().unwrap();
    peer
      .write(ctrl, b"\x00\x04\xc0\x00\x00\x00\x40\x00\x00\x00")
      .unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::ExcessiveLoad,
      "over-long SETTINGS",
    );
  }

  // 7. Long unknown/GREASE frame (0x21, 40_000 bytes) on control stream must be ignored.
  {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      crit,
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let (ctrl, _, _) = crit.unwrap();
    let big = encode_frame(0x21, &vec![0u8; 40_000]);
    let mut off = 0usize;
    let mut evs = Vec::new();
    while off < big.len() {
      let wrote = peer.write(ctrl, &big[off..]).unwrap();
      off += wrote;
      let dl = net.now() + Duration::from_secs(1);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| p.lost.is_some(),
      );
      assert!(peer.lost.is_none(), "long GREASE frame must not close conn");
    }
    let req = peer.open_bi().unwrap();
    peer
      .write(req, &encode_get_headers(b"/after-grease"))
      .unwrap();
    peer.finish(req);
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
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .expect("request after 40 KB GREASE frame must succeed");
    assert_eq!(
      server.take_request(key).unwrap().head().path(),
      "/after-grease"
    );
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }
}

#[test]
fn h3spec_server_critical_streams_qpack_and_one_byte_chunking() {
  let certs = Ed25519Certs::new(fast_provider());
  let mut seed = 9320u64;

  // 1. Closing control, QPACK encoder, QPACK decoder, or mid-instruction QPACK encoder -> H3_CLOSED_CRITICAL_STREAM.
  for &(label, which, extra) in &[
    ("close control", 0usize, &[][..]),
    ("close qpack enc", 1, &[][..]),
    ("close qpack dec", 2, &[][..]),
    ("close qpack enc mid-instruction", 1, &[0x3f][..]),
  ] {
    seed += 1;
    let cap = if extra.is_empty() { 0 } else { 4096 };
    let blocked = if extra.is_empty() { 0 } else { 100 };
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      crit,
    } = server_peer_setup(&certs, seed, cap, blocked, true);
    let (ctrl, enc, dec) = crit.unwrap();
    let target = [ctrl, enc, dec][which];
    if !extra.is_empty() {
      peer.write(target, extra).unwrap();
    }
    peer.finish(target);
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::ClosedCriticalStream,
      label,
    );
  }

  // 2. Duplicate control, client push stream (0x01), duplicate QPACK enc/dec -> H3_STREAM_CREATION_ERROR.
  for &(label, wire) in &[
    ("2nd control stream", &b"\x00\x04\x00"[..]),
    ("client push stream", &b"\x01\x00"[..]),
    ("2nd qpack enc stream", &[0x02][..]),
    ("2nd qpack dec stream", &[0x03][..]),
  ] {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let extra = peer.open_uni().unwrap();
    peer.write(extra, wire).unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::StreamCreation,
      label,
    );
  }

  // 3. Unknown/GREASE unidirectional stream (0x21) + FIN must be ignored.
  {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, true);
    let grease = peer.open_uni().unwrap();
    peer.write(grease, &[0x21, 0xde, 0xad, 0xbe, 0xef]).unwrap();
    peer.finish(grease);
    let req = peer.open_bi().unwrap();
    peer
      .write(req, &encode_get_headers(b"/after-grease-uni"))
      .unwrap();
    peer.finish(req);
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
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .expect("GREASE uni stream must be ignored");
    assert_eq!(
      server.take_request(key).unwrap().head().path(),
      "/after-grease-uni"
    );
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // 4. QPACK field-section errors in both static-only (0,0) and dynamic (4096,100) modes.
  let bad_sections: &[(&str, &[u8])] = &[
    (
      "invalid static index 99",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\xff\x24",
    ),
    (
      "dynamic index 0 with RIC 0",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\x80",
    ),
    (
      "truncated field line",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\x52\x05ab",
    ),
    (
      "badly padded Huffman string",
      b"\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1\x52\x81\x00",
    ),
  ];
  for &(cap, blocked) in &[(0usize, 0u64), (4096, 100)] {
    for &(label, section) in bad_sections {
      seed += 1;
      let ServerPeerHarness {
        mut net,
        mut server,
        sa,
        mut peer,
        sid,
        ..
      } = server_peer_setup(&certs, seed, cap, blocked, true);
      let req = peer.open_bi().unwrap();
      peer.write(req, &encode_headers_frame(section)).unwrap();
      expect_server_conn_error(
        &mut net,
        &mut server,
        sa,
        &mut peer,
        sid,
        H3Error::QpackDecompressionFailed,
        label,
      );
    }

    // SetDynamicTableCapacity exceeding limit (10_000_000_000) -> QPACK_ENCODER_STREAM_ERROR.
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      crit,
    } = server_peer_setup(&certs, seed, cap, blocked, true);
    let (_, enc, _) = crit.unwrap();
    peer.write(enc, b"\x3f\xe1\xc7\xaf\xa0\x25").unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::QpackEncoderStreamError,
      "capacity overflow",
    );

    // InsertCountIncrement(0) on decoder stream -> QPACK_DECODER_STREAM_ERROR.
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      crit,
    } = server_peer_setup(&certs, seed, cap, blocked, true);
    let (_, _, dec) = crit.unwrap();
    peer.write(dec, &[0x00]).unwrap();
    expect_server_conn_error(
      &mut net,
      &mut server,
      sa,
      &mut peer,
      sid,
      H3Error::QpackDecoderStreamError,
      "InsertCountIncrement(0)",
    );
  }

  // 5. One-byte incremental control SETTINGS + request delivery over real QUIC packets.
  {
    seed += 1;
    let ServerPeerHarness {
      mut net,
      mut server,
      sa,
      mut peer,
      sid,
      ..
    } = server_peer_setup(&certs, seed, 0, 0, false);
    let ctrl = peer.open_uni().unwrap();
    let mut ctrl_wire = vec![0x00];
    ctrl_wire.extend_from_slice(&encode_frame(0x04, &[0x21, 0x00, 0x06, 0x40, 0x80]));
    let mut evs = Vec::new();
    for b in &ctrl_wire {
      peer.write(ctrl, core::slice::from_ref(b)).unwrap();
      let dl = net.now() + Duration::from_millis(50);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| p.lost.is_some(),
      );
      assert!(peer.lost.is_none());
    }
    assert!(
      server
        .get(sid)
        .is_some_and(|c| c.core.peer_settings_received())
    );

    let req = peer.open_bi().unwrap();
    let req_wire = encode_static_headers_frame(&[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "localhost"),
      (":path", "/chunked"),
      ("te", "trailers"),
    ]);
    for b in &req_wire {
      peer.write(req, core::slice::from_ref(b)).unwrap();
      let dl = net.now() + Duration::from_millis(50);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        dl,
        &mut evs,
        |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
      );
    }
    peer.finish(req);
    let dl = net.now() + Duration::from_secs(1);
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
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .expect("1-byte chunked request must decode cleanly over QUIC");
    assert_eq!(server.take_request(key).unwrap().head().path(), "/chunked");
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }
}

#[test]
fn h3spec_client_response_and_control_errors() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  let setup_client = |seed: u64, cap: usize, blocked: u64| {
    let start = epoch();
    let ca = client_addr((seed % 40_000) as usize + 12_000);
    let mut net = SimNet::new(seed, start);
    let mut client =
      Engine::<Client>::new(make_client_cfg(&certs, cap, blocked), false, start).unwrap();
    let transport = BarePeer::transport_from_limits(conformance_limits(true, cap, blocked));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, transport, &mut client, ca, sa);
    let mut settings = Vec::new();
    if cap > 0 {
      settings.push((0x01, cap as u64));
    }
    if blocked > 0 {
      settings.push((0x07, blocked));
    }
    let crit = peer.open_h3_critical(&settings);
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
    (net, client, ca, peer, cid, crit)
  };

  // 1. Server sends DATA before HEADERS -> client closes with H3_FRAME_UNEXPECTED.
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client(9360, 0, 0);
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/bad-resp-data"),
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
    peer.write(req_id, &encode_data(b"premature")).unwrap();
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

  // 2. Server sends `connection: close` in response HEADERS -> stream-scoped H3_MESSAGE_ERROR,
  // sibling request succeeds on the same connection.
  {
    let (mut net, mut client, ca, mut peer, cid, _) = setup_client(9361, 0, 0);
    let bad_key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/bad-resp-hdr"),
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
        &encode_static_headers_frame(&[(":status", "200"), ("connection", "close")]),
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
    assert!(peer.lost.is_none());
    assert_eq!(client.stage(cid), Stage::Open);
    client.release(net.now(), bad_key);

    let ok_key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/sibling-ok"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    evs.clear();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let sib_id = peer.opened_bi.pop_front().unwrap();
    peer
      .write(sib_id, &encode_response_headers(b"200", Some(2)))
      .unwrap();
    peer.write(sib_id, &encode_data(b"ok")).unwrap();
    peer.finish(sib_id);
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
      },
    );
    assert!(done, "sibling response body must reach BodyRead::End");
    assert_eq!(body, b"ok");
    client.release(net.now(), ok_key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // 3. Server closes control stream -> H3_CLOSED_CRITICAL_STREAM.
  {
    let (mut net, mut client, ca, mut peer, cid, (ctrl, _, _)) = setup_client(9362, 0, 0);
    peer.finish(ctrl);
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

  // 4. Server sends QPACK encoder capacity overflow -> QPACK_ENCODER_STREAM_ERROR.
  {
    let (mut net, mut client, ca, mut peer, cid, (_, enc, _)) = setup_client(9363, 4096, 100);
    peer.write(enc, b"\x3f\xe1\xc7\xaf\xa0\x25").unwrap();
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
      Some(H3Error::QpackEncoderStreamError.code())
    );
    assert_clean_engine(&mut client, &[cid]);
  }
}

fn qifs_fixtures_root() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .expect("workspace root")
    .join("h3-proto/tests/fixtures/qifs")
}

fn parse_qif(path: &Path) -> Vec<HeaderBlock> {
  let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
  let mut blocks = Vec::new();
  let mut cur = Vec::new();
  for line in text.lines() {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.starts_with('#') {
      continue;
    }
    if line.is_empty() {
      if !cur.is_empty() {
        blocks.push(core::mem::take(&mut cur));
      }
      continue;
    }
    let (name, value) = line
      .split_once('\t')
      .unwrap_or_else(|| panic!("invalid QIF line in {}: {line:?}", path.display()));
    cur.push((name.to_owned(), value.as_bytes().to_vec()));
  }
  if !cur.is_empty() {
    blocks.push(cur);
  }
  blocks
}

fn parse_offline_chunks(path: &Path) -> Vec<(u64, Vec<u8>)> {
  let raw = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
  let mut pos = 0usize;
  let mut chunks = Vec::new();
  while pos < raw.len() {
    assert!(
      pos + 12 <= raw.len(),
      "truncated header in {}",
      path.display()
    );
    let sid = u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap());
    let len = u32::from_be_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize;
    pos += 12;
    assert!(
      pos + len <= raw.len(),
      "truncated payload in {}",
      path.display()
    );
    chunks.push((sid, raw[pos..pos + len].to_vec()));
    pos += len;
  }
  chunks
}

fn run_qifs_encoded_file_over_simnet(
  certs: &Ed25519Certs,
  seed: u64,
  out_path: &Path,
  expected_streams: usize,
  cap: usize,
  blocked: u64,
) {
  let chunks = parse_offline_chunks(out_path);
  let ServerPeerHarness {
    mut net,
    mut server,
    sa,
    mut peer,
    sid,
    crit,
  } = server_peer_setup(certs, seed, cap, blocked, true);
  let (_, enc_id, _) = crit.unwrap();
  let mut evs = Vec::new();

  // `qpack-05` offline dumps assume initial table capacity = `cap` from the filename; RFC 9204
  // starts at 0 until an explicit Set Dynamic Table Capacity instruction arrives.
  if cap > 0 {
    peer
      .write(enc_id, &encode_qpack_set_capacity(cap as u64))
      .unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.lost.is_some(),
    );
    assert!(
      peer.lost.is_none(),
      "{}: init cap failed",
      out_path.display()
    );
  }

  let mut stream_map: BTreeMap<u64, StreamId> = BTreeMap::new();
  let mut sent_streams: Vec<StreamId> = Vec::new();

  for (chunk_idx, (file_sid, payload)) in chunks.into_iter().enumerate() {
    if file_sid == 0 {
      // On small dynamic tables (256 B) with parked blocked streams, drip encoder bytes so each
      // unblocked stream replays before a later insert in the same chunk evicts its entry.
      let has_unsettled = sent_streams.iter().any(|id| {
        peer
          .streams
          .get(id)
          .is_none_or(|st| st.reset_code.is_none())
      });
      let step = if cap <= 256 && has_unsettled {
        1
      } else {
        payload.len().max(1)
      };
      let mut pos = 0usize;
      while pos < payload.len() {
        let end = (pos + step).min(payload.len());
        let wrote = peer.write(enc_id, &payload[pos..end]).unwrap();
        assert!(
          wrote > 0,
          "{}: encoder stream write blocked",
          out_path.display()
        );
        pos += wrote;
        let dl = net.now() + Duration::from_secs(1);
        drive_with_peer(
          &mut net,
          (&mut server, sa),
          &mut peer,
          dl,
          &mut evs,
          |_, p, _| p.lost.is_some(),
        );
        assert!(
          peer.lost.is_none(),
          "{} chunk {chunk_idx}: QPACK encoder stream caused conn close {:?}",
          out_path.display(),
          peer.lost
        );
      }
    } else {
      let real_sid = *stream_map.entry(file_sid).or_insert_with(|| {
        let id = peer.open_bi().expect("open QIFS request bidi");
        sent_streams.push(id);
        id
      });
      peer
        .write(real_sid, &encode_headers_frame(&payload))
        .unwrap();
      peer.finish(real_sid);
      let dl = net.now() + Duration::from_secs(1);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| p.lost.is_some(),
      );
      assert!(
        peer.lost.is_none(),
        "{} chunk {chunk_idx} stream {file_sid}: QPACK section caused conn close {:?}",
        out_path.display(),
        peer.lost
      );
    }
  }

  assert_eq!(sent_streams.len(), expected_streams);
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| {
      p.lost.is_some()
        || sent_streams
          .iter()
          .all(|id| p.streams.get(id).is_some_and(|st| st.reset_code.is_some()))
    },
  );
  assert!(
    peer.lost.is_none(),
    "{}: QPACK decoding must complete with zero connection errors, got {:?}",
    out_path.display(),
    peer.lost
  );
  assert_eq!(server.stage(sid), Stage::Open);

  // Every QIFS corpus block (`draft-examples` partial headers or `netbsd` `connection: keep-alive`)
  // must unblock and reach HTTP/3 semantic validation (stream-scoped H3_MESSAGE_ERROR, NOT a QPACK
  // connection error).
  for &id in &sent_streams {
    assert_eq!(
      peer.streams.get(&id).and_then(|st| st.reset_code),
      Some(Code::MESSAGE_ERROR.get()),
      "{}: stream {id:?} must decode via QPACK and fail only at HTTP/3 header validation",
      out_path.display()
    );
  }

  // Follow-up valid GET on the same connection confirms the QPACK decoder state is healthy.
  let follow = peer.open_bi().unwrap();
  peer
    .write(follow, &encode_get_headers(b"/after-qifs"))
    .unwrap();
  peer.finish(follow);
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
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap_or_else(|| {
      panic!(
        "{}: follow-up request after QIFS failed",
        out_path.display()
      )
    });
  assert_eq!(
    server.take_request(key).unwrap().head().path(),
    "/after-qifs"
  );
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn qifs_cross_encoder_decode_over_simnet() {
  let certs = Ed25519Certs::new(fast_provider());
  let root = qifs_fixtures_root();

  run_qifs_encoded_file_over_simnet(
    &certs,
    9400,
    &root.join("encoded/qpack-05/draft-examples.out"),
    3,
    4096,
    100,
  );

  let cases: &[(&str, &str, usize, u64)] = if cfg!(miri) {
    &[
      ("nghttp3", "netbsd.out.4096.100.0", 4096, 100),
      ("quinn", "netbsd.out.4096.100.0", 4096, 100),
    ]
  } else {
    &[
      ("f5", "netbsd.out.4096.100.0", 4096, 100),
      ("f5", "netbsd.out.256.100.0", 256, 100),
      ("f5", "netbsd.out.4096.0.1", 4096, 0),
      ("ls-qpack", "netbsd.out.4096.100.0", 4096, 100),
      ("ls-qpack", "netbsd.out.256.100.0", 256, 100),
      ("ls-qpack", "netbsd.out.4096.0.1", 4096, 0),
      ("ls-qpack", "netbsd.out.0.0.0", 0, 0),
      ("nghttp3", "netbsd.out.4096.100.0", 4096, 100),
      ("nghttp3", "netbsd.out.256.100.0", 256, 100),
      ("nghttp3", "netbsd.out.4096.0.1", 4096, 0),
      ("nghttp3", "netbsd.out.0.0.0", 0, 0),
      ("proxygen", "netbsd.out.4096.100.0", 4096, 100),
      ("proxygen", "netbsd.out.256.100.0", 256, 100),
      ("proxygen", "netbsd.out.4096.0.1", 4096, 0),
      ("qthingey", "netbsd.out.4096.100.0", 4096, 100),
      ("qthingey", "netbsd.out.256.100.0", 256, 100),
      ("qthingey", "netbsd.out.4096.0.1", 4096, 0),
      ("quinn", "netbsd.out.4096.100.0", 4096, 100),
      ("quinn", "netbsd.out.256.100.0", 256, 100),
      ("quinn", "netbsd.out.4096.0.1", 4096, 0),
    ]
  };

  for (idx, &(enc, file, cap, blocked)) in cases.iter().enumerate() {
    let path = root.join("encoded/qpack-05").join(enc).join(file);
    run_qifs_encoded_file_over_simnet(&certs, 9410 + idx as u64, &path, 18, cap, blocked);
  }
}

fn build_h3_request_from_qif(block: &HeaderBlock) -> (RequestHead, Vec<(String, Vec<u8>)>) {
  let mut b = HeadBuilder::new(Version::H3);
  let mut expected_regular = Vec::new();
  for (name, val) in block {
    match name.as_str() {
      ":method" => b.method(val),
      ":scheme" => b.scheme(val),
      ":authority" => b.authority(val),
      ":path" => b.path(val),
      // Strip RFC 9114 §4.2 forbidden connection-specific header from HTTP/1.1-origin QIF trace.
      "connection" => continue,
      other => {
        b.field(other.as_bytes(), val, false);
        expected_regular.push((other.to_owned(), val.clone()));
      }
    }
  }
  (
    b.take_request().expect("valid QIF request"),
    expected_regular,
  )
}

#[test]
fn qifs_netbsd_roundtrip_over_simnet() {
  let certs = Ed25519Certs::new(fast_provider());
  let blocks = parse_qif(&qifs_fixtures_root().join("qifs/netbsd.qif"));
  assert_eq!(blocks.len(), 18);

  let configs: &[(usize, u64, bool)] = if cfg!(miri) {
    &[(0, 0, false), (4096, 100, true)]
  } else {
    &[
      (0, 0, false),
      (256, 100, false),
      (4096, 100, false),
      (256, 100, true),
      (4096, 100, true),
    ]
  };

  let sa = addr("192.0.2.2:443");
  for (cfg_idx, &(cap, blocked, reorder)) in configs.iter().enumerate() {
    let start = epoch();
    let mut client =
      Engine::<Client>::new(make_client_cfg(&certs, cap, blocked), false, start).unwrap();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, cap, blocked),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(9500 + cfg_idx as u64, start);
    let ca = client_addr(250 + cfg_idx);
    let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    // Let peer SETTINGS exchange complete so both QPACK encoders activate their dynamic tables.
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let settle = net.now() + Duration::from_secs(2);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      settle,
      (&mut ce, &mut se),
      |c, s, _, _| {
        c.get(cid).is_some_and(|x| x.core.peer_settings_received())
          && s.get(sid).is_some_and(|x| x.core.peer_settings_received())
      },
    );

    if reorder {
      // Variable delay reorders QUIC datagrams so request streams overtake QPACK encoder updates.
      net.set_plan(Plan::new().with_delay(Duration::from_millis(5)..Duration::from_millis(35)));
    }

    let mut pending_keys: Vec<(StreamKey, String, HeaderBlock)> = Vec::new();
    for block in &blocks {
      let (req_head, expected_fields) = build_h3_request_from_qif(block);
      let expected_path = req_head.path().to_owned();
      let key = client
        .request(
          net.now(),
          cid,
          req_head,
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      pending_keys.push((key, expected_path, expected_fields));
    }

    let mut server_seen: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
    let mut client_done = 0usize;
    let mut ce_cursor = 0usize;
    let mut se_cursor = 0usize;
    let dl = net.now() + Duration::from_secs(10);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      dl,
      (&mut ce, &mut se),
      |c, s, c_ev, s_ev| {
        while se_cursor < s_ev.len() {
          if let Event::Head(skey) = s_ev[se_cursor] {
            let req = s.take_request(skey).unwrap();
            let path = req.head().path().to_owned();
            let got_fields: Vec<(String, Vec<u8>)> = req
              .head()
              .fields()
              .iter()
              .map(|f| (f.name().to_owned(), f.value().to_vec()))
              .collect();
            let mut resp = ResponseHead::new(StatusCode::OK);
            for (n, v) in &got_fields {
              resp.fields_mut().append(n, v).unwrap();
            }
            resp.fields_mut().append("x-echo-path", &path).unwrap();
            server_seen.insert(path, got_fields);
            s.respond(s.now, skey, &resp, BodyLength::Exact(0), true)
              .unwrap();
            s.release(s.now, skey);
          }
          se_cursor += 1;
        }
        while ce_cursor < c_ev.len() {
          if let Event::Head(ckey) = c_ev[ce_cursor] {
            let resp = c.take_response(ckey).unwrap();
            assert_eq!(resp.head().status(), StatusCode::OK);
            let echo_path = std::str::from_utf8(
              resp
                .head()
                .fields()
                .get("x-echo-path")
                .expect("echo path header"),
            )
            .unwrap()
            .to_owned();
            let (_, _, want_fields) = pending_keys
              .iter()
              .find(|(k, p, _)| *k == ckey && *p == echo_path)
              .expect("matching pending client key");
            let got_resp_fields: Vec<(String, Vec<u8>)> = resp
              .head()
              .fields()
              .iter()
              .filter(|f| !matches!(f.name(), "x-echo-path" | "content-length" | "date"))
              .map(|f| (f.name().to_owned(), f.value().to_vec()))
              .collect();
            assert_eq!(
              &got_resp_fields, want_fields,
              "response header round-trip mismatch on {echo_path} (cap={cap}, blocked={blocked}, reorder={reorder})"
            );
            c.release(c.now, ckey);
            client_done += 1;
          }
          ce_cursor += 1;
        }
        client_done == pending_keys.len()
      },
    );

    assert_eq!(
      client_done,
      blocks.len(),
      "all 18 netbsd QIF requests/responses must complete (cap={cap}, blocked={blocked}, reorder={reorder})"
    );
    for (_, path, want_fields) in &pending_keys {
      assert_eq!(
        server_seen.get(path),
        Some(want_fields),
        "server request header mismatch on {path} (cap={cap}, blocked={blocked}, reorder={reorder})"
      );
    }
    assert_clean_engine(&mut client, &[cid]);
    assert_clean_engine(&mut server, &[sid]);
  }
}
