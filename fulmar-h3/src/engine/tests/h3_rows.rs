//! Tests for every state-transition row of the connection and stream state tables (`row_i*`, `row_o*`, `row_k*`)
//! and every reachable `quinn-proto` stream answer (`every_answer_of_quinn`).

use super::{
  Ed25519Certs, SERVER_NAME, addr, client_addr, connect_pair, default_test_limits, drive_pair,
  fast_provider, flush_engine, make_req,
  peer::{
    BarePeer, assert_clean_engine, connect_client_to_peer, connect_peer_to_server, drive_with_peer,
    encode_data, encode_frame, encode_get_headers, encode_headers_frame, encode_post_headers,
    encode_qpack_blocked_section, encode_qpack_insert_literal, encode_qpack_literal_section,
    encode_qpack_set_capacity, encode_response_headers, push_varint,
  },
};
use crate::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, BodyRule, Client, ClientConfig, Code, ConnId, Engine, Event, RequestSettings,
    SendRefused, Server, ServerConfig, ShardId, Stage, StreamKey,
    stream::{RxState, TxState},
  },
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Method, ResponseHead, RetryClass, StatusCode,
};
use quic_sim::SimNet;
use std::{collections::VecDeque, sync::Arc};

fn make_server_with_limits(
  certs: &Ed25519Certs,
  limits: Limits,
  start: std::time::Instant,
) -> Engine<Server> {
  let cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(limits)
      .isolate_panics(false),
  )
  .unwrap();
  Engine::<Server>::new(cfg, ShardId::new(0), false, start).unwrap()
}

fn make_client_with_limits(
  certs: &Ed25519Certs,
  limits: Limits,
  start: std::time::Instant,
) -> Engine<Client> {
  let cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(limits)
      .isolate_panics(false),
  )
  .unwrap();
  Engine::<Client>::new(cfg, false, start).unwrap()
}

fn stream_rx<Ro: h3_proto::Role>(eng: &Engine<Ro>, key: StreamKey) -> Option<RxState> {
  let conn = eng
    .get(key.conn)
    .or_else(|| eng.leaving.get(&key.conn).map(Box::as_ref))?;
  Some(conn.streams.get_checked(key.index, key.generation)?.rx)
}

fn stream_tx<Ro: h3_proto::Role>(eng: &Engine<Ro>, key: StreamKey) -> Option<TxState> {
  let conn = eng
    .get(key.conn)
    .or_else(|| eng.leaving.get(&key.conn).map(Box::as_ref))?;
  Some(conn.streams.get_checked(key.index, key.generation)?.tx)
}

fn stream_blocked<Ro: h3_proto::Role>(eng: &Engine<Ro>, key: StreamKey) -> Option<bool> {
  let conn = eng
    .get(key.conn)
    .or_else(|| eng.leaving.get(&key.conn).map(Box::as_ref))?;
  Some(conn.streams.get_checked(key.index, key.generation)?.blocked)
}

fn stream_held_back<Ro: h3_proto::Role>(eng: &Engine<Ro>, key: StreamKey) -> Option<bool> {
  let conn = eng
    .get(key.conn)
    .or_else(|| eng.leaving.get(&key.conn).map(Box::as_ref))?;
  Some(
    conn
      .streams
      .get_checked(key.index, key.generation)?
      .held_back,
  )
}

// ============================================================================
// Inbound rows I1 .. I11
// ============================================================================

#[test]
fn row_i1() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(101, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  // Send a partial HEADERS frame first: stream stays in `Head`.
  let hdr = encode_post_headers(b"/i1", Some(4));
  peer.write(bidi, &hdr[..hdr.len() - 1]).unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_millis(50);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| s.get(sid).is_some_and(|c| c.streams.live() == 1),
  );
  assert!(!evs.iter().any(|e| matches!(e, Event::Head(_))));

  // Complete the final head -> transitions `Head` -> `Body` and emits `Event::Head`.
  peer.write(bidi, &hdr[hdr.len() - 1..]).unwrap();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  assert_eq!(stream_rx(&server, key), Some(RxState::Body));
  let req = server.take_request(key).unwrap();
  assert_eq!(req.head().path(), "/i1");
  assert!(!req.is_end());
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_i2() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(102, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);

  let req = make_req(Method::GET, "https://localhost/i2");
  let key = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();

  // Send 103 Early Hints (interim): stays in `Head`, emits `Event::Head`.
  let h103 = encode_response_headers(b"103", None);
  peer.write(bidi, &h103).unwrap();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
  );
  assert_eq!(stream_rx(&client, key), Some(RxState::Head));
  let resp = client.take_response(key).unwrap();
  assert!(resp.is_interim());
  assert_eq!(resp.head().status(), StatusCode::EARLY_HINTS);

  // Send 16 more 103s (17 total > client default max_interim=16): cancels with Protocol.
  for _ in 0..16 {
    peer.write(bidi, &h103).unwrap();
  }
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
    },
  );
  assert_eq!(stream_rx(&client, key), Some(RxState::Over));
  let fail = client.failure(key).unwrap();
  assert_eq!(fail.error().kind(), ErrorKind::Protocol);
  client.release(net.now(), key);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn row_i3() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let limits = default_test_limits(true)
    .with_qpack(4_096, 4)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let mut server = make_server_with_limits(&certs, limits, start);
  let mut net = SimNet::new(103, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let (_ctrl, _enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
  let bidi = peer.open_bi().unwrap();
  // Send a dynamic-indexed head requiring 1 QPACK insert, followed immediately by DATA in the same write.
  let blocked_head = encode_headers_frame(&encode_qpack_blocked_section(
    4_096,
    1,
    &[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/i3"),
    ],
    &[0],
  ));
  let mut wire = blocked_head;
  wire.extend_from_slice(&encode_data(b"tail-after-blocked"));
  peer.write(bidi, &wire).unwrap();

  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_millis(80);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| {
      s.get(sid)
        .and_then(|c| c.streams.slot_of_id(u64::from(bidi)))
        .and_then(|slot| s.get(sid)?.streams.get(slot))
        .is_some_and(|st| st.blocked)
    },
  );
  let conn = server.get(sid).unwrap();
  let slot = conn.streams.slot_of_id(u64::from(bidi)).unwrap();
  let st = conn.streams.get(slot).unwrap();
  assert_eq!(st.rx, RxState::Head);
  assert!(st.blocked);
  assert!(!st.rest.is_empty(), "tail bytes must stay in `rest`");
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_i4() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let limits = default_test_limits(true)
    .with_qpack(4_096, 4)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let mut server = make_server_with_limits(&certs, limits, start);
  let mut net = SimNet::new(104, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let (_ctrl, enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
  let bidi = peer.open_bi().unwrap();
  let mut wire = encode_headers_frame(&encode_qpack_blocked_section(
    4_096,
    1,
    &[
      (b":method", b"POST"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/i4"),
    ],
    &[0],
  ));
  wire.extend_from_slice(&encode_data(b"hello-unblocked"));
  peer.write(bidi, &wire).unwrap();
  peer.finish(bidi);

  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_millis(80);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| {
      s.get(sid)
        .and_then(|c| c.streams.slot_of_id(u64::from(bidi)))
        .and_then(|slot| s.get(sid)?.streams.get(slot))
        .is_some_and(|st| st.blocked)
    },
  );
  assert!(!evs.iter().any(|e| matches!(e, Event::Head(_))));

  // Now send the QPACK capacity + insert -> triggers `StreamUnblocked`, feeds `rest`, then reads FIN!
  let mut ins = encode_qpack_set_capacity(4_096);
  ins.extend_from_slice(&encode_qpack_insert_literal(b"x-dyn", b"val"));
  peer.write(enc, &ins).unwrap();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  assert_eq!(stream_blocked(&server, key), Some(false));
  let req = server.take_request(key).unwrap();
  assert_eq!(req.head().fields().get("x-dyn"), Some(&b"val"[..]));
  let mut body = Vec::new();
  assert_eq!(
    server
      .read_body_into(net.now(), key, 1024, &mut body)
      .unwrap(),
    BodyRead::End
  );
  assert_eq!(body, b"hello-unblocked");
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_i5() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(105, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer
    .write(bidi, &encode_post_headers(b"/i5", None))
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  peer.write(bidi, &encode_data(b"body-chunk")).unwrap();
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key))
    },
  );
  let mut chunks = VecDeque::new();
  assert_eq!(
    server.read_body(net.now(), key, 1024, &mut chunks).unwrap(),
    BodyRead::Wait
  );
  assert_eq!(chunks.len(), 1);
  assert_eq!(&*chunks[0], b"body-chunk");
  assert_eq!(stream_rx(&server, key), Some(RxState::Body));
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_i6() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(106, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer
    .write(bidi, &encode_post_headers(b"/i6", None))
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  // Send DATA while server has no `read_body` active -> `next(0)` emits `Event::Readable`,
  // `read_body(room=0)` returns `BodyRead::More` without draining the bytes!
  peer.write(bidi, &encode_data(b"waits-in-quic")).unwrap();
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key))
    },
  );
  let mut out = Vec::new();
  assert_eq!(
    server.read_body_into(net.now(), key, 0, &mut out).unwrap(),
    BodyRead::More
  );
  assert!(out.is_empty());
  assert_eq!(stream_rx(&server, key), Some(RxState::Body));
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_i7() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(107, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer
    .write(bidi, &encode_post_headers(b"/i7", Some(4)))
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  peer.write(bidi, &encode_data(b"done")).unwrap();
  peer.finish(bidi);
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key))
    },
  );
  let mut out = Vec::new();
  assert_eq!(
    server
      .read_body_into(net.now(), key, 1024, &mut out)
      .unwrap(),
    BodyRead::End
  );
  assert_eq!(out, b"done");
  assert_eq!(stream_rx(&server, key), Some(RxState::End));
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_i8() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(108, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  // Announce Content-Length: 10, send only 4 bytes + FIN -> core refuses FIN with Protocol.
  peer
    .write(bidi, &encode_post_headers(b"/i8", Some(10)))
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  peer.write(bidi, &encode_data(b"1234")).unwrap();
  peer.finish(bidi);
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key))
    },
  );
  let mut out = Vec::new();
  let err = server
    .read_body_into(net.now(), key, 1024, &mut out)
    .unwrap_err();
  assert_eq!(err.kind(), ErrorKind::Protocol);
  assert_eq!(stream_rx(&server, key), Some(RxState::Over));
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_i9() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(109, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer
    .write(bidi, &encode_post_headers(b"/i9", None))
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  peer.reset(bidi, Code::REQUEST_CANCELLED.get());
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key))
    },
  );
  assert_eq!(stream_rx(&server, key), Some(RxState::Over));
  let mut out = Vec::new();
  let err = server
    .read_body_into(net.now(), key, 1024, &mut out)
    .unwrap_err();
  assert_eq!(err.kind(), ErrorKind::Reset);
  assert_eq!(err.code(), Some(Code::REQUEST_CANCELLED.get()));
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_i10() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(110, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer
    .write(bidi, &encode_post_headers(b"/i10", None))
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  server.stop_reading(net.now(), key);
  assert_eq!(stream_rx(&server, key), Some(RxState::Over));
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| p.streams.get(&bidi).and_then(|s| s.stopped_code).is_some(),
  );
  assert_eq!(
    peer.streams.get(&bidi).and_then(|s| s.stopped_code),
    Some(Code::NO_ERROR.get())
  );
  // Our send half stays open after `stop_reading`.
  let resp = ResponseHead::new(StatusCode::OK);
  assert_eq!(
    server
      .respond(net.now(), key, &resp, BodyLength::Exact(0), true)
      .unwrap(),
    BodyRule::Send
  );
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_i11() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(111, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);
  let req = make_req(Method::GET, "https://localhost/i11");
  let key = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();

  // Send a response head that exceeds the client's default `max_head_bytes` (64 KiB) -> settle I11!
  let huge_val = vec![b'x'; 70 * 1024];
  let bad = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":status", b"200"),
    (b"x-big", &huge_val),
  ]));
  let _ = peer.write(bidi, &bad);
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
    },
  );
  assert_eq!(stream_rx(&client, key), Some(RxState::Over));
  let fail = client.failure(key).unwrap();
  assert_eq!(
    fail.error().kind(),
    ErrorKind::Refused(fulmar_proto::Limit::Head)
  );
  client.release(net.now(), key);
  assert_clean_engine(&mut client, &[cid]);
}

// ============================================================================
// Outbound rows O0, O0a..O0d, O1..O9, O11
// ============================================================================

#[test]
fn row_o0() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(200, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  // Queue a request while still in Handshake -> starts in `Waiting`.
  let req = make_req(Method::POST, "https://localhost/o0");
  let key = client
    .request(
      start,
      cid,
      req,
      BodyLength::Exact(3),
      false,
      RequestSettings::default(),
    )
    .unwrap();
  assert_eq!(stream_tx(&client, key), Some(TxState::Waiting));
  assert_eq!(client.queued(cid), 1);
  assert!(
    client
      .send(start, key, Bytes::from(b"abc".to_vec()))
      .unwrap()
  );
  client.finish(start, key, None).unwrap();

  // Handshake finishes -> `open_queued` moves stream from `Waiting` -> `Ending` -> `Sent` -> server sees HEAD + body!
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    start + Duration::from_secs(5),
    (&mut ce, &mut se),
    |_, _, _, s_ev| s_ev.iter().any(|e| matches!(e, Event::Head(_))),
  );
  assert_eq!(client.queued(cid), 0);
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();
  let mut body = Vec::new();
  assert_eq!(
    server
      .read_body_into(net.now(), skey, 64, &mut body)
      .unwrap(),
    BodyRead::End
  );
  assert_eq!(body, b"abc");
  client.release(net.now(), key);
  server.release(net.now(), skey);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn row_o0a() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let sa = addr("192.0.2.2:443");
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let req = make_req(Method::GET, "https://localhost/o0a");
  let key = client
    .request(
      start,
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  assert_eq!(stream_tx(&client, key), Some(TxState::Waiting));
  assert_eq!(client.queued(cid), 1);

  // Release while `Waiting` -> leaves queue and frees slot immediately; QUIC never saw it.
  client.release(start, key);
  assert_eq!(client.queued(cid), 0);
  assert_eq!(stream_tx(&client, key), None);
  assert_eq!(client.stats().streams(), 0);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn row_o0b() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(202, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);

  let req = make_req(Method::POST, "https://localhost/o0b");
  let key = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(5),
      false,
      RequestSettings::default().with_expects_continue(true),
    )
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();
  assert_eq!(stream_tx(&client, key), Some(TxState::Open));
  assert_eq!(stream_held_back(&client, key), Some(true));

  // Send and finish while `held_back`: chunks and FIN stay in raw buffer, never sent yet.
  assert!(
    client
      .send(net.now(), key, Bytes::from(b"hello".to_vec()))
      .unwrap()
  );
  client.finish(net.now(), key, None).unwrap();
  let drive_until = net.now() + Duration::from_millis(80);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, _| false,
  );
  assert_eq!(stream_tx(&client, key), Some(TxState::Open));
  assert_eq!(stream_held_back(&client, key), Some(true));
  assert!(!peer.streams[&bidi].fin);
  client.release(net.now(), key);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn row_o0c() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(203, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);

  let req = make_req(Method::POST, "https://localhost/o0c");
  let key = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(5),
      false,
      RequestSettings::default().with_expects_continue(true),
    )
    .unwrap();
  let _ = client
    .send(net.now(), key, Bytes::from(b"go100".to_vec()))
    .unwrap();
  client.finish(net.now(), key, None).unwrap();

  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();
  assert_eq!(stream_held_back(&client, key), Some(true));

  // Server sends 100 Continue -> `let_go` sends held body + FIN (and emits NO Event::Head for 100!).
  peer
    .write(bidi, &encode_response_headers(b"100", None))
    .unwrap();
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| p.streams.get(&bidi).is_some_and(|s| s.fin),
  );
  assert!(!evs.iter().any(|e| matches!(e, Event::Head(_))));
  assert_eq!(stream_held_back(&client, key), Some(false));
  assert!(peer.streams[&bidi].recv.windows(5).any(|w| w == b"go100"));
  client.release(net.now(), key);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn row_o0d() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(204, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server()),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);

  let req = make_req(Method::POST, "https://localhost/o0d");
  let key = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(5),
      false,
      RequestSettings::default().with_expects_continue(true),
    )
    .unwrap();
  let _ = client
    .send(net.now(), key, Bytes::from(b"never".to_vec()))
    .unwrap();

  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();

  // Server sends final 413 instead of 100 -> `never_send` drops body, emits Stopped, send/finish say Gone.
  peer
    .write(bidi, &encode_response_headers(b"413", Some(0)))
    .unwrap();
  peer.finish(bidi);
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Stopped(k) if *k == key))
    },
  );
  assert!(!peer.streams[&bidi].recv.windows(5).any(|w| w == b"never"));
  assert_eq!(
    client.send(net.now(), key, Bytes::from(b"x".to_vec())),
    Err(SendRefused::Gone)
  );
  assert_eq!(client.finish(net.now(), key, None), Err(SendRefused::Gone));
  client.release(net.now(), key);
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| p.streams[&bidi].reset_code.is_some(),
  );
  assert_eq!(
    peer.streams[&bidi].reset_code,
    Some(Code::REQUEST_CANCELLED.get())
  );
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn row_o1() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(205, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let req = make_req(Method::GET, "https://localhost/o1");
  let ckey = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| s.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();
  assert_eq!(stream_tx(&server, skey), Some(TxState::Idle));

  let resp = ResponseHead::new(StatusCode::OK);
  assert_eq!(
    server
      .respond(net.now(), skey, &resp, BodyLength::Exact(4), false)
      .unwrap(),
    BodyRule::Send
  );
  assert_eq!(stream_tx(&server, skey), Some(TxState::Open));
  // Second `respond` returns `NotNow`.
  assert_eq!(
    server.respond(net.now(), skey, &resp, BodyLength::Exact(0), true),
    Err(SendRefused::NotNow)
  );
  client.release(net.now(), ckey);
  server.release(net.now(), skey);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_o2() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(206, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let req = make_req(Method::GET, "https://localhost/o2");
  let ckey = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| s.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();

  // 101 and >=200 rejected; up to 8 valid 1xx accepted while staying `Idle`; 9th rejected.
  assert_eq!(
    server.inform(
      net.now(),
      skey,
      &ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS)
    ),
    Err(SendRefused::Invalid)
  );
  assert_eq!(
    server.inform(net.now(), skey, &ResponseHead::new(StatusCode::OK)),
    Err(SendRefused::Invalid)
  );
  let hints = ResponseHead::new(StatusCode::EARLY_HINTS);
  for _ in 0..8 {
    server.inform(net.now(), skey, &hints).unwrap();
    assert_eq!(stream_tx(&server, skey), Some(TxState::Idle));
  }
  assert_eq!(
    server.inform(net.now(), skey, &hints),
    Err(SendRefused::Invalid)
  );
  client.release(net.now(), ckey);
  server.release(net.now(), skey);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_o3() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(207, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let req = make_req(Method::GET, "https://localhost/o3");
  let ckey = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| s.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();
  // Before `respond`: `send` returns `NotNow`.
  assert_eq!(
    server.send(net.now(), skey, Bytes::from(b"a".to_vec())),
    Err(SendRefused::NotNow)
  );
  server
    .respond(
      net.now(),
      skey,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(40_000),
      false,
    )
    .unwrap();
  // Under 32 KiB -> `Ok(true)`.
  assert!(
    server
      .send(net.now(), skey, Bytes::from(vec![b'a'; 10_000]))
      .unwrap()
  );
  // Crossing 32 KiB -> `Ok(false)`.
  assert!(
    !server
      .send(net.now(), skey, Bytes::from(vec![b'b'; 25_000]))
      .unwrap()
  );
  assert_eq!(stream_tx(&server, skey), Some(TxState::Open));
  // Exceeding announced Content-Length -> `Err(Gone)` and cancels stream.
  assert_eq!(
    server.send(net.now(), skey, Bytes::from(vec![b'c'; 6_000])),
    Err(SendRefused::Gone)
  );
  client.release(net.now(), ckey);
  server.release(net.now(), skey);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_o4() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(208, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let req = make_req(Method::GET, "https://localhost/o4");
  let ckey = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| s.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();
  server
    .respond(
      net.now(),
      skey,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    )
    .unwrap();
  // Push > 32 KiB so `send` returns `false`, then let `serve` drain below 32 KiB -> `Event::Writable`!
  assert!(
    !server
      .send(net.now(), skey, Bytes::from(vec![b'w'; 40_000]))
      .unwrap()
  );
  se.clear();
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| {
      s.iter()
        .any(|e| matches!(e, Event::Writable(k) if *k == skey))
    },
  );
  assert!(
    se.iter()
      .any(|e| matches!(e, Event::Writable(k) if *k == skey))
  );
  client.release(net.now(), ckey);
  server.release(net.now(), skey);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_o5() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(209, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let req = make_req(Method::GET, "https://localhost/o5");
  let ckey = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| s.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();
  server
    .respond(
      net.now(),
      skey,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    )
    .unwrap();
  let mut trailers = Fields::new();
  trailers.append("x-tail", "ok").unwrap();
  server.finish(net.now(), skey, Some(trailers)).unwrap();
  assert_eq!(stream_tx(&server, skey), Some(TxState::Ending));

  // Client receives head, BodyRead::End, and trailers.
  ce.clear();
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, c, _| c.iter().any(|e| matches!(e, Event::Head(k) if *k == ckey)),
  );
  let _ = client.take_response(ckey).unwrap();
  let mut body = Vec::new();
  let base_now = net.now();
  let until = base_now + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    until,
    (&mut ce, &mut se),
    |c, _, _, _| {
      matches!(
        c.read_body_into(base_now, ckey, 1024, &mut body),
        Ok(BodyRead::End)
      )
    },
  );
  let got_t = client.take_trailers(ckey).unwrap();
  assert_eq!(got_t.get("x-tail"), Some(&b"ok"[..]));
  client.release(net.now(), ckey);
  server.release(net.now(), skey);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_o6() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(210, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let req = make_req(Method::GET, "https://localhost/o6");
  let ckey = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| s.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();
  server
    .respond(
      net.now(),
      skey,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(5),
      false,
    )
    .unwrap();
  let _ = server
    .send(net.now(), skey, Bytes::from(b"hello".to_vec()))
    .unwrap();
  server.finish(net.now(), skey, None).unwrap();
  assert_eq!(stream_tx(&server, skey), Some(TxState::Ending));
  // One `poll_transmit` runs `turn` -> `serve` -> `offer` -> moves `Ending` to `Sent`.
  let mut out = Vec::new();
  assert!(server.poll_transmit(net.now(), 10, &mut out).is_some());
  assert_eq!(stream_tx(&server, skey), Some(TxState::Sent));
  client.release(net.now(), ckey);
  server.release(net.now(), skey);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_o7() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(211, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let req = make_req(Method::GET, "https://localhost/o7");
  let ckey = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| s.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();
  server
    .respond(
      net.now(),
      skey,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  se.clear();
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| s.iter().any(|e| matches!(e, Event::Sent(k) if *k == skey)),
  );
  assert_eq!(stream_tx(&server, skey), Some(TxState::Done));
  client.release(net.now(), ckey);
  server.release(net.now(), skey);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_o8() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(212, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer.write(bidi, &encode_get_headers(b"/o8")).unwrap();
  peer.finish(bidi);
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  // Client sends STOP_SENDING while server holds request -> TxState::Held(code) and Event::Failed,
  // NO RESET_STREAM sent yet!
  peer.stop(bidi, Code::REQUEST_CANCELLED.get());
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
    },
  );
  assert_eq!(
    stream_tx(&server, key),
    Some(TxState::Held(Code::REQUEST_CANCELLED))
  );
  assert_eq!(peer.streams[&bidi].reset_code, None);
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_o9() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(213, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer.write(bidi, &encode_get_headers(b"/o9")).unwrap();
  peer.finish(bidi);
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  // Application calls `reset` on server while holding key -> `Held(code)`.
  server.reset(net.now(), key, Code::INTERNAL_ERROR);
  assert_eq!(
    stream_tx(&server, key),
    Some(TxState::Held(Code::INTERNAL_ERROR))
  );
  server.release(net.now(), key);
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| p.streams[&bidi].reset_code.is_some(),
  );
  assert_eq!(
    peer.streams[&bidi].reset_code,
    Some(Code::INTERNAL_ERROR.get())
  );
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_o11() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(214, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer.write(bidi, &encode_get_headers(b"/o11")).unwrap();
  peer.finish(bidi);
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();
  peer.stop(bidi, Code::REQUEST_REJECTED.get());
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| stream_tx(s, key) == Some(TxState::Held(Code::REQUEST_REJECTED)),
  );
  // Before release: server holds `Held(code)` and has NOT reset the stream in QUIC yet.
  let (_, send_before) = server.test_quic_open_streams(sid).unwrap();
  assert_eq!(send_before, 4, "stream send half must stay open while held");

  // `release` on `Held(code)` sends RESET_STREAM with `Code::REQUEST_REJECTED` and frees slot.
  server.release(net.now(), key);
  assert_eq!(stream_tx(&server, key), None);
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| {
      s.test_quic_open_streams(sid)
        .is_some_and(|(remote_bi, send)| remote_bi == 0 && send <= 3)
    },
  );
  let (remote_bi, send_after) = server.test_quic_open_streams(sid).unwrap();
  assert_eq!(remote_bi, 0);
  assert!(send_after <= 3);
  assert_clean_engine(&mut server, &[sid]);
}

// ============================================================================
// Connection rows K0, K1, K4, K5, K9, K10, K11, K12
// ============================================================================

#[test]
fn row_k0() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));

  let _ = client.connect(start, sa, SERVER_NAME).unwrap();
  let mut pkt = Vec::new();
  assert!(client.poll_transmit(start, 1, &mut pkt).is_some());
  server.handle_datagrams(start, &crate::engine::RecvMeta::new(ca), &pkt);
  let _ = server.poll_timeout();
  // On acceptance, server starts core immediately in `Handshake` before handshake completes.
  let sid = server
    .conns
    .iter()
    .enumerate()
    .find_map(|(i, (g, s))| {
      s.as_ref().map(|_| ConnId {
        index: i,
        generation: *g,
      })
    })
    .unwrap();
  let conn = server.get(sid).unwrap();
  assert_eq!(conn.stage, Stage::Handshake);
  assert!(conn.core_started);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_k1() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let sa = addr("192.0.2.2:443");
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();
  // Client does NOT start core during Handshake before QUIC Connected; starts on Connected.
  assert!(!client.get(cid).unwrap().core_started);

  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(301, start);
  let ca = client_addr(0);
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    start + Duration::from_secs(5),
    (&mut ce, &mut se),
    |_, _, c, _| c.iter().any(|e| matches!(e, Event::Connected(_))),
  );
  assert!(client.get(cid).unwrap().core_started);
  assert_eq!(client.get(cid).unwrap().critical_open_count, 3);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn row_k4() {
  // Peer offers only 2 uni streams during handshake -> engine stays in `Handshake` (not `Open`),
  // retrying `open_critical` on each turn until peer grants a 3rd uni stream.
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(304, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let mut transport = BarePeer::transport_from_limits(Limits::server());
  transport.max_concurrent_uni_streams(crate::quic::VarInt::from_u32(2));
  let mut peer = BarePeer::server(&certs, sa, transport);
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let mut evs = Vec::new();
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    start + Duration::from_millis(500),
    &mut evs,
    |c, p, _| p.connected && c.get(cid).is_some_and(|conn| conn.setup),
  );
  // Handshake finished in QUIC (`setup == true`), handshakes counter decremented,
  // but only 2 critical streams opened so stage stays `Handshake` and no `Event::Connected`!
  assert_eq!(client.stage(cid), Stage::Handshake);
  assert_eq!(client.handshakes, 0);
  assert_eq!(client.get(cid).unwrap().critical_open_count, 2);
  assert!(!evs.iter().any(|e| matches!(e, Event::Connected(_))));
  assert!(client.get(cid).unwrap().next.is_some());
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn row_k5() {
  // Starting from 2 uni streams, when the peer closes one of our uni streams? Better: peer
  // with 3 uni streams transitions Handshake -> Open, clears `next`, emits `Event::Connected`.
  // And with only 2 uni streams forever, connect deadline (`next`) fires Timeout(Connect)!
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(305, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let mut transport = BarePeer::transport_from_limits(Limits::server());
  transport.max_concurrent_uni_streams(crate::quic::VarInt::from_u32(2));
  let mut peer = BarePeer::server(&certs, sa, transport);
  let _ = client.connect(start, sa, SERVER_NAME).unwrap();

  let mut evs = Vec::new();
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    start + Duration::from_secs(15),
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Closed(_, _))),
  );
  assert!(!evs.iter().any(|e| matches!(e, Event::Connected(_))));
  let err = evs
    .iter()
    .find_map(|e| match e {
      Event::Closed(_, err) => Some(err.clone()),
      _ => None,
    })
    .expect("must close on connect timeout when 3rd critical stream never opens");
  assert_eq!(err.kind(), ErrorKind::Timeout(fulmar_proto::Phase::Connect));
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert_clean_engine(&mut client, &[]);
}

#[test]
fn row_k9() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(309, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let (ctrl, _enc, _dec) = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| p.opened_uni.len() == 3,
  );
  // Closing the peer's control stream causes `Event::ConnError(H3_CLOSED_CRITICAL_STREAM)` -> K9 Closing!
  peer.finish(ctrl);
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, p, _| s.stage(sid) == Stage::Closing || p.lost.is_some(),
  );
  assert!(matches!(server.stage(sid), Stage::Closing | Stage::Closed));
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_k10() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(310, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer
    .write(bidi, &encode_post_headers(b"/k10", Some(5)))
    .unwrap();
  peer.write(bidi, &encode_data(b"alive")).unwrap();
  peer.finish(bidi);
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  // Peer closes connection before server reads body: buffered body is still readable to End!
  peer.close_app(net.now(), Code::NO_ERROR.get());
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(5);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| s.leaving.contains_key(&sid) || s.stage(sid) == Stage::Closing,
  );
  let mut body = Vec::new();
  assert_eq!(
    server
      .read_body_into(net.now(), key, 1024, &mut body)
      .unwrap(),
    BodyRead::End
  );
  assert_eq!(body, b"alive");
  server.release(net.now(), key);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_k11() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(311, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let req = make_req(Method::POST, "https://localhost/k11");
  let ckey = client
    .request(
      net.now(),
      cid,
      req,
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let drive_until = net.now() + Duration::from_secs(2);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, s| s.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();

  // `abort` transitions to Closing and calls `fail_all` immediately.
  server.abort(net.now(), sid, Code::INTERNAL_ERROR);
  assert_eq!(server.stage(sid), Stage::Closing);
  assert_eq!(stream_rx(&server, skey), Some(RxState::Over));
  assert_eq!(stream_tx(&server, skey), Some(TxState::Done));
  server.release(net.now(), skey);
  client.release(net.now(), ckey);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn row_k12() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(312, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let _ = peer.open_h3_critical(&[]);
  let bidi = peer.open_bi().unwrap();
  peer.write(bidi, &encode_get_headers(b"/k12")).unwrap();
  peer.finish(bidi);
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(key).unwrap();

  // Peer closes and drains -> connection moves to `leaving` (`Stage::Closed` in public view),
  // `Event::Closed` is deferred until `release(key)`!
  peer.close_app(net.now(), Code::NO_ERROR.get());
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(10);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| s.leaving.contains_key(&sid),
  );
  assert!(server.leaving.contains_key(&sid));
  assert_eq!(server.stage(sid), Stage::Closed);
  assert!(
    !evs
      .iter()
      .any(|e| matches!(e, Event::Closed(id, _) if *id == sid))
  );
  assert_eq!(server.stats().connections(), 1);

  server.release(net.now(), key);
  let closed = server.poll_event();
  assert!(matches!(closed, Some(Event::Closed(id, _)) if id == sid));
  assert!(server.leaving.is_empty());
  assert_eq!(server.stats().connections(), 0);
  assert_clean_engine(&mut server, &[]);
}

// ============================================================================
// every_answer_of_quinn (reachable QUIC stream outcomes)
// ============================================================================

#[test]
fn every_answer_of_quinn() {
  // Exercises every reachable Table C answer a peer can induce:
  // - streams().open(Bi/Uni): Some & None (when peer limit is hit)
  // - streams().accept(Bi/Uni): Some & None
  // - chunks.next(n): Piece, Empty (Waits at n=0), None (FIN), Blocked (Nothing), Reset(code)
  // - recv_stream.received_reset(): Ok(None) & Ok(Some(code)) while QPACK-blocked
  // - recv_stream.stop(code): Ok & ClosedStream
  // - send_stream.write_chunks: Ok(written), Err(Blocked), Err(Stopped(code))
  // - send_stream.finish(): Ok(()), Err(Stopped(code))
  // - send_stream.reset(code) & set_priority(p)
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());

  // 1. Server side: QPACK-blocked stream -> received_reset() = Ok(None) then Ok(Some(code));
  //    normal stream -> Piece, Waits(0), Blocked, End, stop(), write_chunks(Ok & Blocked & Stopped), finish(Ok).
  let s_limits = default_test_limits(true)
    .with_qpack(4_096, 4)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024)
    .with_send_window(32 * 1024);
  let mut server = make_server_with_limits(&certs, s_limits, start);
  let mut net = SimNet::new(400, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let mut c_transport = BarePeer::transport_from_limits(Limits::client());
  c_transport.stream_receive_window(crate::quic::VarInt::from_u32(4_096));
  let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, c_transport, &mut server, sa, ca);
  peer.auto_read = false; // hold back receive credit so server hits `WriteError::Blocked`!
  let _ = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);

  // Stream A: blocked on QPACK insert -> received_reset() Ok(None), then peer resets -> Ok(Some(code))!
  let s_a = peer.open_bi().unwrap();
  peer
    .write(
      s_a,
      &encode_headers_frame(&encode_qpack_blocked_section(
        4_096,
        1,
        &[
          (b":method", b"GET"),
          (b":scheme", b"https"),
          (b":authority", b"localhost"),
          (b":path", b"/a"),
        ],
        &[0],
      )),
    )
    .unwrap();
  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_millis(80);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| {
      s.get(sid)
        .and_then(|c| c.streams.slot_of_id(u64::from(s_a)))
        .and_then(|sl| s.get(sid)?.streams.get(sl))
        .is_some_and(|st| st.blocked)
    },
  );
  // Extra data while blocked triggers another Readable -> `received_reset()` returns Ok(None).
  peer.write(s_a, &encode_data(b"x")).unwrap();
  let drive_until = net.now() + Duration::from_millis(80);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, _| false,
  );
  // Now reset `s_a` while blocked -> `received_reset()` returns Ok(Some(code))!
  peer.reset(s_a, Code::REQUEST_CANCELLED.get());
  let drive_until = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| {
      s.get(sid)
        .and_then(|c| c.streams.slot_of_id(u64::from(s_a)))
        .is_none()
    },
  );

  // Stream B: server writes > 4 KiB into a peer with 4 KiB window (`auto_read = false`) ->
  // hits `WriteError::Blocked`; then peer sends STOP_SENDING -> hits `WriteError::Stopped` / `Stopped`!
  let s_b = peer.open_bi().unwrap();
  peer.write(s_b, &encode_get_headers(b"/b")).unwrap();
  peer.finish(s_b);
  evs.clear();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let k_b = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(k_b).unwrap();
  server
    .respond(
      net.now(),
      k_b,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    )
    .unwrap();
  let _ = server
    .send(net.now(), k_b, Bytes::from(vec![b'z'; 16 * 1024]))
    .unwrap();
  let mut buf = Vec::new();
  flush_engine(&mut server, sa, &mut net, 10, &mut buf);
  // Now peer sends STOP_SENDING on s_b.
  peer.stop(s_b, Code::REQUEST_CANCELLED.get());
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_b))
    },
  );
  server.release(net.now(), k_b);

  // Stream C: client side hits `streams().open(Bi) == None` when peer allows only 1 bidi stream.
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut net2 = SimNet::new(401, start);
  let mut s_transport =
    BarePeer::transport_from_limits(Limits::server().with_max_request_streams(1));
  s_transport.max_concurrent_bidi_streams(crate::quic::VarInt::from_u32(1));
  let (mut s_peer, cid) =
    connect_client_to_peer(&mut net2, &certs, s_transport, &mut client, ca, sa);
  let _ = s_peer.open_h3_critical(&[]);
  assert_eq!(client.free_streams(cid), 1);
  let k1 = client
    .request(
      net2.now(),
      cid,
      make_req(Method::GET, "https://localhost/1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let k2 = client
    .request(
      net2.now(),
      cid,
      make_req(Method::GET, "https://localhost/2"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut ce = Vec::new();
  let drive_until = net2.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net2,
    (&mut client, ca),
    &mut s_peer,
    drive_until,
    &mut ce,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  assert_eq!(client.free_streams(cid), 0);
  assert_eq!(client.queued(cid), 1);
  client.release(net2.now(), k1);
  client.release(net2.now(), k2);
  let _ = (encode_frame, push_varint);
  assert_clean_engine(&mut server, &[sid]);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn trailers_only_request_omits_expect_continue() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let mut server = make_server_with_limits(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(402, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/trailers-only"),
      BodyLength::Exact(0),
      false,
      RequestSettings::default().with_expects_continue(true),
    )
    .unwrap();
  let mut tr = Fields::new();
  tr.append("x-digest", "ok").unwrap();
  client.finish(net.now(), key, Some(tr)).unwrap();

  let mut ce = Vec::new();
  let mut se = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until,
    (&mut ce, &mut se),
    |_, _, _, se| se.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  assert_eq!(
    stream_held_back(&client, key),
    Some(false),
    "trailers-only request must not be held back for 100 Continue"
  );

  let sk = se
    .iter()
    .find_map(|ev| match ev {
      Event::Head(k) => Some(*k),
      _ => None,
    })
    .expect("server must receive request head");
  let req = server.take_request(sk).expect("inbound request");
  assert!(
    !req.expects_continue(),
    "server must not observe Expect: 100-continue on trailers-only request"
  );
  assert!(
    !req.head().fields().contains("expect"),
    "wire headers must omit expect on trailers-only request"
  );

  // Trailers must arrive immediately without the server sending 100 Continue.
  let drive_until2 = net.now() + Duration::from_millis(200);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    drive_until2,
    (&mut ce, &mut se),
    |_, _, _, _| false,
  );
  let mut body = Vec::new();
  assert_eq!(
    server
      .read_body_into(net.now(), sk, 1024, &mut body)
      .unwrap(),
    BodyRead::End
  );
  assert!(body.is_empty());
  let got_tr = server
    .take_trailers(sk)
    .expect("trailers must arrive without 100 Continue");
  assert_eq!(got_tr.get("x-digest"), Some(&b"ok"[..]));

  client.release(net.now(), key);
  server.release(net.now(), sk);
  assert_clean_engine(&mut client, &[cid]);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn connect_and_extended_connect_omit_expect_continue_and_stay_open() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client_with_limits(&certs, default_test_limits(false), start);
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_extended_connect(true)
      .with_limits(default_test_limits(true))
      .isolate_panics(false),
  )
  .unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(403, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  // Let server SETTINGS (including ENABLE_CONNECT_PROTOCOL) reach the client first.
  let mut ce = Vec::new();
  let mut se = Vec::new();
  let settle_until = net.now() + Duration::from_millis(50);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    settle_until,
    (&mut ce, &mut se),
    |_, _, _, _| false,
  );

  let mut plain_hb = fulmar_proto::HeadBuilder::new(fulmar_proto::Version::H3);
  plain_hb.method(b"CONNECT");
  plain_hb.scheme(b"https");
  plain_hb.authority(b"example.com:443");
  let plain_connect = plain_hb.take_request().unwrap();

  let mut ext_hb = fulmar_proto::HeadBuilder::new(fulmar_proto::Version::H3);
  ext_hb.method(b"CONNECT");
  ext_hb.scheme(b"https");
  ext_hb.authority(b"localhost");
  ext_hb.path(b"/tunnel");
  ext_hb.protocol(b"websocket");
  let ext_connect = ext_hb.take_request().unwrap();

  for (label, head, payload) in [
    ("plain CONNECT", plain_connect, &b"plain-tunnel"[..]),
    ("extended CONNECT", ext_connect, &b"ext-tunnel"[..]),
  ] {
    ce.clear();
    se.clear();
    let key = client
      .request(
        net.now(),
        cid,
        head,
        BodyLength::Unknown,
        false,
        RequestSettings::default().with_expects_continue(true),
      )
      .unwrap();

    let head_until = net.now() + Duration::from_secs(1);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      head_until,
      (&mut ce, &mut se),
      |_, _, _, se| se.iter().any(|ev| matches!(ev, Event::Head(_))),
    );
    assert_eq!(
      stream_held_back(&client, key),
      Some(false),
      "{label} must not be held back for 100 Continue"
    );

    let sk = se
      .iter()
      .find_map(|ev| match ev {
        Event::Head(k) => Some(*k),
        _ => None,
      })
      .expect("server must receive CONNECT request head");
    let req = server.take_request(sk).expect("inbound CONNECT request");
    assert!(
      !req.expects_continue(),
      "{label} must not report expects_continue on server"
    );
    assert!(
      !req.head().fields().contains("expect"),
      "{label} wire headers must omit expect"
    );

    // Server answers 200 OK; client takes response and sends data over the open tunnel.
    server
      .respond(
        net.now(),
        sk,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .unwrap();
    ce.clear();
    se.clear();
    let resp_until = net.now() + Duration::from_secs(1);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      resp_until,
      (&mut ce, &mut se),
      |_, _, ce, _| {
        ce.iter()
          .any(|ev| matches!(ev, Event::Head(k) if *k == key))
      },
    );
    let resp = client.take_response(key).expect("200 OK response");
    assert_eq!(resp.head().status(), StatusCode::OK);

    assert!(
      client
        .send(net.now(), key, Bytes::copy_from_slice(payload))
        .expect("client tunnel send side must remain open after 200 OK")
    );
    ce.clear();
    se.clear();
    let body_until = net.now() + Duration::from_secs(1);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      body_until,
      (&mut ce, &mut se),
      |_, _, _, se| {
        se.iter()
          .any(|ev| matches!(ev, Event::Readable(k) if *k == sk))
      },
    );
    let mut got = Vec::new();
    match server
      .read_body_into(net.now(), sk, 1024, &mut got)
      .unwrap()
    {
      BodyRead::Wait | BodyRead::More => {}
      other => panic!("{label}: expected tunnel payload data, got {other:?}"),
    }
    assert_eq!(got, payload);

    client.finish(net.now(), key, None).unwrap();
    server.finish(net.now(), sk, None).unwrap();
    let fin_until = net.now() + Duration::from_millis(200);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      fin_until,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    client.release(net.now(), key);
    server.release(net.now(), sk);
  }

  assert_clean_engine(&mut client, &[cid]);
  assert_clean_engine(&mut server, &[sid]);
}
