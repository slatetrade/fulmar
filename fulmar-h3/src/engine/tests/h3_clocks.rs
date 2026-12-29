//! Tests for HTTP/3 limits, per-stream and connection clocks, two-step GOAWAY shutdown,
//! and failure facts collection.

use super::{
  Ed25519Certs, SERVER_NAME, addr, client_addr, connect_pair, default_test_limits, deliver_arrival,
  drive_pair, fast_provider, flush_engine, make_req,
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
    BodyRead, Client, ClientConfig, Code, ConnId, Engine, Event, RequestSettings, Server,
    ServerConfig, ShardId, Stage, StreamKey,
    facts::End,
    prng::Prng,
    stream::{PlantedMistakes, RxState, Stream, TxState},
  },
  quic::{StreamId, VarInt},
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Limit, Method, Phase, Request, ResponseHead, RetryClass,
  StatusCode, Timeouts, Wait,
};
use h3_proto::Role;
use quic_sim::{Plan, SimNet};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Instant};

fn encode_goaway(id: u64) -> Vec<u8> {
  let mut payload = Vec::new();
  push_varint(&mut payload, id);
  encode_frame(0x07, &payload)
}

fn make_client_cfg(
  certs: &Ed25519Certs,
  limits: Limits,
  timeouts: Timeouts,
  keep_alive: Option<Duration>,
) -> Arc<ClientConfig> {
  ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(limits)
      .with_timeouts(timeouts)
      .with_keep_alive(keep_alive)
      .isolate_panics(false),
  )
  .unwrap()
}

fn make_server_cfg(certs: &Ed25519Certs, limits: Limits, timeouts: Timeouts) -> Arc<ServerConfig> {
  ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(limits)
      .with_timeouts(timeouts)
      .isolate_panics(false),
  )
  .unwrap()
}

/// Drives `engine` and `peer` through `target`, ensuring `net.now()` reaches `target` if `stop`
/// does not trigger earlier.
fn drive_to_time_with_peer<Ro: Role>(
  net: &mut SimNet,
  (engine, eng_addr): (&mut Engine<Ro>, SocketAddr),
  peer: &mut BarePeer,
  target: Instant,
  events: &mut Vec<Event>,
  mut stop: impl FnMut(&mut Engine<Ro>, &mut BarePeer, &[Event]) -> bool,
) {
  let mut buf = Vec::with_capacity(16_384);
  drive_with_peer(
    net,
    (engine, eng_addr),
    peer,
    target,
    events,
    |e, p, evs| stop(e, p, evs),
  );
  if stop(engine, peer, events) {
    return;
  }
  if net.now() < target {
    let arrivals = net.advance(target);
    for a in &arrivals {
      if a.to() == eng_addr {
        deliver_arrival(engine, target, a);
      } else if a.to() == peer.local {
        peer.handle_datagram(target, a.from(), a.data());
      }
    }
    if engine.poll_timeout().is_some_and(|t| t <= target) {
      engine.handle_timeout(target);
    }
    if peer.poll_timeout().is_some_and(|t| t <= target) {
      peer.handle_timeout(target);
    }
    flush_engine(engine, eng_addr, net, 10, &mut buf);
    peer.flush(net);
    while let Some(ev) = engine.poll_event() {
      events.push(ev);
    }
  }
}

/// Drives a client/server `Engine` pair through `target`, advancing `net.now()` to `target` if
/// `stop` does not trigger earlier.
fn drive_to_time_pair(
  net: &mut SimNet,
  (client, ca): (&mut Engine<Client>, SocketAddr),
  (server, sa): (&mut Engine<Server>, SocketAddr),
  target: Instant,
  (ce, se): (&mut Vec<Event>, &mut Vec<Event>),
  mut stop: impl FnMut(&mut Engine<Client>, &mut Engine<Server>, &[Event], &[Event]) -> bool,
) {
  let mut buf = Vec::with_capacity(16_384);
  drive_pair(
    net,
    (client, ca),
    (server, sa),
    target,
    (ce, se),
    |c, s, c_ev, s_ev| stop(c, s, c_ev, s_ev),
  );
  if stop(client, server, ce, se) {
    return;
  }
  if net.now() < target {
    let arrivals = net.advance(target);
    for a in &arrivals {
      if a.to() == ca {
        deliver_arrival(client, target, a);
      } else if a.to() == sa {
        deliver_arrival(server, target, a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= target) {
      client.handle_timeout(target);
    }
    if server.poll_timeout().is_some_and(|t| t <= target) {
      server.handle_timeout(target);
    }
    flush_engine(client, ca, net, 10, &mut buf);
    flush_engine(server, sa, net, 10, &mut buf);
    while let Some(ev) = client.poll_event() {
      ce.push(ev);
    }
    while let Some(ev) = server.poll_event() {
      se.push(ev);
    }
  }
}

fn make_req_with_pad(uri: &str, pad_len: usize) -> fulmar_proto::RequestHead {
  let pad = "x".repeat(pad_len);
  Request::new(Method::GET, uri)
    .unwrap()
    .with_field("x-pad", pad)
    .unwrap()
    .into_parts()
    .0
}

// ============================================================================
// 1. every_wait_has_an_end (all 16 rows with default Timeouts & Limits)
// ============================================================================

#[test]
fn every_wait_has_an_end() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // Row 1: a request waits for a stream -> Timeout(PoolWait), Unprocessed after 30 s.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3001, start);
    let ca = client_addr(1);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_concurrent_bidi_streams(VarInt::from_u32(1));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let _ = peer.open_h3_critical(&[]);

    // Occupy the single stream with k1.
    let k1 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/r1a"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );

    // Queue k2, which must wait in `TxState::Waiting`.
    let t0 = net.now();
    let k2 = client
      .request(
        t0,
        cid,
        make_req(Method::GET, "https://localhost/r1b"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    evs.clear();
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::Failed(k) if *k == k2)),
      "row 1 must not fire before 30 s"
    );
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(30),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == k2))
      },
    );
    let fail = client.failure(k2).expect("row 1 failure");
    assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::PoolWait));
    assert_eq!(fail.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(fail.facts().unwrap().end, End::Clock(Phase::PoolWait));
    assert!(!fail.facts().unwrap().to_quic);
    client.release(net.now(), k2);
    client.release(net.now(), k1);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 2: a stream is there, and no credit for the head -> Timeout(Write) after 30 s.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3002, start);
    let ca = client_addr(2);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.stream_receive_window(VarInt::from_u32(32));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);

    let t0 = net.now();
    let key = client
      .request(
        t0,
        cid,
        make_req_with_pad("https://localhost/r2", 256),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::Failed(k) if *k == key)),
      "row 2 must not fire before 30 s"
    );
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(30),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let fail = client.failure(key).expect("row 2 failure");
    assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(fail.facts().unwrap().end, End::Clock(Phase::Write));
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 3: a body waits for a 100 -> the body goes out after 1 s.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3003, start);
    let ca = client_addr(3);
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server()),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/r3"),
        BodyLength::Exact(5),
        false,
        RequestSettings::default().with_expects_continue(true),
      )
      .unwrap();
    let _ = client
      .send(net.now(), key, Bytes::from(b"hello".to_vec()))
      .unwrap();
    client.finish(net.now(), key, None).unwrap();

    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();
    let head_sent_at = net.now();
    let head_len = peer.streams.get(&bidi).map_or(0, |s| s.recv.len());
    assert!(head_len > 0);
    assert!(!peer.streams.get(&bidi).unwrap().fin);

    // At +900 ms: still holding the body.
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      head_sent_at + Duration::from_millis(900),
      &mut evs,
      |_, _, _| false,
    );
    assert!(!peer.streams.get(&bidi).unwrap().fin);

    // By +1.1 s: continue_wait fires at 1 s and sends body + FIN.
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      head_sent_at + Duration::from_millis(1_100),
      &mut evs,
      |_, p, _| p.streams.get(&bidi).is_some_and(|s| s.fin),
    );
    let ps = peer.streams.get(&bidi).unwrap();
    assert!(ps.fin, "row 3 body must go out after 1 s");
    assert!(ps.recv.windows(5).any(|w| w == b"hello"));
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 4: the request is out -> Timeout(ResponseHead) after 60 s.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3004, start);
    let ca = client_addr(4);
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server()),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);

    let t0 = net.now();
    let key = client
      .request(
        t0,
        cid,
        make_req(Method::GET, "https://localhost/r4"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(59),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::Failed(k) if *k == key)),
      "row 4 must not fire before 60 s"
    );
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(61),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let fail = client.failure(key).expect("row 4 failure");
    assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::ResponseHead));
    assert_eq!(fail.facts().unwrap().end, End::Clock(Phase::ResponseHead));
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 5: server stopped our body with STOP_SENDING -> Timeout(ResponseHead) 60 s after the stop.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3005, start);
    let ca = client_addr(5);
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server()),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);

    // Open request with an unfinished body (`end = false`): response_head must NOT run yet.
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/r5"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();

    // Wait 10 s with body still open -> still alive, no Failed.
    let wait_until = net.now() + Duration::from_secs(10);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      wait_until,
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::Failed(k) if *k == key))
    );

    // Peer sends STOP_SENDING.
    peer.stop(bidi, Code::NO_ERROR.get());
    let dl = net.now() + Duration::from_secs(1);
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
    let stop_at = net.now();

    // 59 s after stop -> NOT failed yet.
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      stop_at + Duration::from_secs(59),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::Failed(k) if *k == key)),
      "row 5 must wait 60 s after STOP_SENDING"
    );

    // 60 s after stop -> Timeout(ResponseHead)!
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      stop_at + Duration::from_secs(60),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let fail = client
      .failure(key)
      .expect("row 5 failure after STOP_SENDING");
    assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::ResponseHead));
    assert_eq!(fail.facts().unwrap().end, End::Clock(Phase::ResponseHead));
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 6: the final head has come -> BodyLate after 30 s.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3006, start);
    let ca = client_addr(6);
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server()),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/r6"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();
    peer
      .write(bidi, &encode_response_headers(b"200", None))
      .unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
    );
    let _ = client.take_response(key).unwrap();
    let head_at = net.now();
    evs.clear();

    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      head_at + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::BodyLate(k) if *k == key))
    );

    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      head_at + Duration::from_secs(30),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
      },
    );
    assert!(
      evs
        .iter()
        .any(|e| matches!(e, Event::BodyLate(k) if *k == key))
    );
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 7: trailers wait for the table -> BodyLate 30 s after the last octet.
  {
    let start = epoch();
    let c_limits = default_test_limits(false)
      .with_qpack(4_096, 4)
      .with_stream_window(64 * 1024)
      .with_connection_window(512 * 1024);
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        c_limits,
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3007, start);
    let ca = client_addr(7);
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server()),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/r7"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();
    let mut wire = encode_response_headers(b"200", None);
    wire.extend_from_slice(&encode_data(b"abc"));
    // Trailers blocked on QPACK dynamic entry 0, plus FIN, right behind the last body octet.
    wire.extend_from_slice(&encode_headers_frame(&encode_qpack_blocked_section(
      4_096,
      1,
      &[],
      &[0],
    )));
    peer.write(bidi, &wire).unwrap();
    peer.finish(bidi);
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
    );
    let _ = client.take_response(key).unwrap();
    let mut body = Vec::new();
    assert_eq!(
      client
        .read_body_into(net.now(), key, 64, &mut body)
        .unwrap(),
      BodyRead::Wait
    );
    assert_eq!(body, b"abc");
    assert!(
      client
        .get(cid)
        .and_then(|c| c.streams.get_checked(key.index, key.generation))
        .is_some_and(|s| s.blocked),
      "trailers must be blocked on the QPACK dynamic table"
    );
    let last_octet_at = net.now();
    evs.clear();

    // Still quiet at +29 s after last octet.
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      last_octet_at + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::BodyLate(k) if *k == key))
    );

    // BodyLate fires at +30 s after last octet while trailers wait for the QPACK table.
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      last_octet_at + Duration::from_secs(30),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
      },
    );
    assert!(
      evs
        .iter()
        .any(|e| matches!(e, Event::BodyLate(k) if *k == key))
    );
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 8: the answer is whole, and our body has no credit -> Timeout(Write) after 30 s.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3008, start);
    let ca = client_addr(8);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.stream_receive_window(VarInt::from_u32(512));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/r8"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let _ = client
      .send(net.now(), key, Bytes::from(vec![0xaa; 4_096]))
      .unwrap();
    let write_start = net.now();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();

    // Server sends whole answer + FIN without giving any more receive credit on client's body.
    peer
      .write(bidi, &encode_response_headers(b"200", Some(0)))
      .unwrap();
    peer.finish(bidi);
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
    );
    let resp = client.take_response(key).unwrap();
    assert!(resp.is_end());
    let mut out = Vec::new();
    assert_eq!(
      client.read_body_into(net.now(), key, 64, &mut out).unwrap(),
      BodyRead::End
    );
    evs.clear();

    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      write_start + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::Failed(k) if *k == key))
    );

    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      write_start + Duration::from_secs(30),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let fail = client.failure(key).expect("row 8 failure");
    assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(fail.facts().unwrap().end, End::Clock(Phase::Write));
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 9: half a head has come, on a server -> rejected (H3_REQUEST_REJECTED), slot free after 30 s.
  {
    let start = epoch();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3009, start);
    let ca = client_addr(9);
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.max_idle_timeout(None);
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    let _ = peer.open_h3_critical(&[]);
    let bidi = peer.open_bi().unwrap();
    let hdr = encode_get_headers(b"/r9");
    peer.write(bidi, &hdr[..hdr.len() / 2]).unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, _, _| s.stats().streams() == 1,
    );
    let opened_at = net.now();
    assert!(!evs.iter().any(|e| matches!(e, Event::Head(_))));

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      opened_at + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert_eq!(server.stats().streams(), 1);

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      opened_at + Duration::from_secs(31),
      &mut evs,
      |s, p, _| {
        s.stats().streams() == 0 && p.streams.get(&bidi).and_then(|ps| ps.reset_code).is_some()
      },
    );
    assert_eq!(server.stats().streams(), 0);
    assert!(!evs.iter().any(|e| matches!(e, Event::Head(_))));
    assert_eq!(
      peer.streams.get(&bidi).and_then(|ps| ps.reset_code),
      Some(Code::REQUEST_REJECTED.get())
    );
    assert_clean_engine(&mut server, &[sid]);
  }

  // Row 10: a head waits for the table, on a server -> rejected (H3_REQUEST_REJECTED), slot free after 30 s.
  {
    let start = epoch();
    let s_limits = default_test_limits(true)
      .with_qpack(4_096, 4)
      .with_stream_window(64 * 1024)
      .with_connection_window(512 * 1024);
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, s_limits, Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3010, start);
    let ca = client_addr(10);
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.max_idle_timeout(None);
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    let _ = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
    let bidi = peer.open_bi().unwrap();
    let blocked_hdr = encode_headers_frame(&encode_qpack_blocked_section(
      4_096,
      1,
      &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/r10"),
      ],
      &[0],
    ));
    peer.write(bidi, &blocked_hdr).unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, _, _| s.stats().streams() == 1,
    );
    let opened_at = net.now();

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      opened_at + Duration::from_secs(31),
      &mut evs,
      |s, p, _| {
        s.stats().streams() == 0 && p.streams.get(&bidi).and_then(|ps| ps.reset_code).is_some()
      },
    );
    assert_eq!(server.stats().streams(), 0);
    assert!(!evs.iter().any(|e| matches!(e, Event::Head(_))));
    assert_eq!(
      peer.streams.get(&bidi).and_then(|ps| ps.reset_code),
      Some(Code::REQUEST_REJECTED.get())
    );
    assert_clean_engine(&mut server, &[sid]);
  }

  // Row 11: the head has come, and the body has not, on a server -> BodyLate 30 s after take_request.
  {
    let start = epoch();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3011, start);
    let ca = client_addr(11);
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.max_idle_timeout(None);
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    let _ = peer.open_h3_critical(&[]);
    let bidi = peer.open_bi().unwrap();
    peer
      .write(bidi, &encode_post_headers(b"/r11", None))
      .unwrap();
    let mut evs = Vec::new();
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
      .unwrap();
    let head_at = net.now();
    evs.clear();

    // Wait 10 s BEFORE take_request: body clock must NOT start yet.
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      head_at + Duration::from_secs(10),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::BodyLate(k) if *k == key))
    );

    let _ = server.take_request(key).unwrap();
    let took_at = net.now();
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      took_at + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::BodyLate(k) if *k == key)),
      "row 11 must wait 30 s after take_request"
    );

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      took_at + Duration::from_secs(30),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
      },
    );
    assert!(
      evs
        .iter()
        .any(|e| matches!(e, Event::BodyLate(k) if *k == key))
    );
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // Row 12: an answer has no credit (even its head) -> Failed, Timeout(Write) after 30 s.
  {
    let start = epoch();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3012, start);
    let ca = client_addr(12);
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.stream_receive_window(VarInt::from_u32(32));
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);
    let bidi = peer.open_bi().unwrap();
    peer.write(bidi, &encode_get_headers(b"/r12")).unwrap();
    peer.finish(bidi);
    let mut evs = Vec::new();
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
      .unwrap();
    let _ = server.take_request(key).unwrap();
    let mut head = ResponseHead::new(StatusCode::OK);
    head.fields_mut().append("x-pad", "y".repeat(256)).unwrap();
    let respond_at = net.now();
    server
      .respond(respond_at, key, &head, BodyLength::Exact(0), true)
      .unwrap();
    evs.clear();

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      respond_at + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::Failed(k) if *k == key))
    );

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      respond_at + Duration::from_secs(30),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let fail = server.failure(key).expect("row 12 failure");
    assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::Write));
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // Row 13: a 431 has no credit -> slot is free after 30 s.
  {
    let start = epoch();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    server.set_date(*b"Sun, 06 Nov 1994 08:49:37 GMT");
    let mut net = SimNet::new(3013, start);
    let ca = client_addr(13);
    let mut t = BarePeer::transport_from_limits(Limits::client());
    // 24 bytes lets server SETTINGS (~16 B) through while blocking the ~60 B 431 HEADERS frame.
    t.stream_receive_window(VarInt::from_u32(24));
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);
    let bidi = peer.open_bi().unwrap();
    let huge_val = vec![b'a'; 20_000];
    let big_hdr = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/r13"),
      (b"x-big", &huge_val),
    ]));
    peer.write(bidi, &big_hdr).unwrap();
    peer.finish(bidi);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, _, _| s.stats().streams() == 1,
    );
    let at_431 = net.now();
    assert!(!evs.iter().any(|e| matches!(e, Event::Head(_))));

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      at_431 + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert_eq!(server.stats().streams(), 1);

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      at_431 + Duration::from_secs(31),
      &mut evs,
      |s, _, _| s.stats().streams() == 0,
    );
    assert_eq!(server.stats().streams(), 0);
    assert_clean_engine(&mut server, &[sid]);
  }

  // Row 14: an answer was finished and released, and has no credit -> slot is free after 30 s.
  {
    let start = epoch();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3014, start);
    let ca = client_addr(14);
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.stream_receive_window(VarInt::from_u32(64));
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);
    let bidi = peer.open_bi().unwrap();
    peer.write(bidi, &encode_get_headers(b"/r14")).unwrap();
    peer.finish(bidi);
    let mut evs = Vec::new();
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
      .unwrap();
    let _ = server.take_request(key).unwrap();
    let respond_at = net.now();
    server
      .respond(
        respond_at,
        key,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(2_048),
        false,
      )
      .unwrap();
    let _ = server
      .send(respond_at, key, Bytes::from(vec![0xbb; 2_048]))
      .unwrap();
    server.finish(respond_at, key, None).unwrap();
    server.release(respond_at, key);

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      respond_at + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert_eq!(server.stats().streams(), 1);

    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      respond_at + Duration::from_secs(31),
      &mut evs,
      |s, _, _| s.stats().streams() == 0,
    );
    assert_eq!(server.stats().streams(), 0);
    assert_clean_engine(&mut server, &[sid]);
  }

  // Row 15: our encoder stream has no credit, and a head is held behind it -> connection closes
  // with H3_EXCESSIVE_LOAD after 30 s.
  {
    let start = epoch();
    let c_limits = default_test_limits(false)
      .with_qpack(4_096, 4)
      .with_stream_window(64 * 1024)
      .with_connection_window(512 * 1024);
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        c_limits,
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3015, start);
    let ca = client_addr(15);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.stream_receive_window(VarInt::from_u32(32));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.get(cid).is_some_and(|conn| conn.peer_settings_received),
    );

    // Request carrying a dynamic-table-eligible header > 32 B blocks encoder stream (`critical[1]`).
    let t0 = net.now();
    let key = client
      .request(
        t0,
        cid,
        make_req_with_pad("https://localhost/r15", 128),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let dl = t0 + Duration::from_millis(100);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.get(cid).is_some_and(|conn| conn.critical[1].queued > 0),
    );
    assert!(
      client.get(cid).unwrap().critical[1].queued > 0,
      "encoder stream must have queued bytes"
    );

    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert_eq!(client.stage(cid), Stage::Open);

    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(31),
      &mut evs,
      |c, _, _| c.stage(cid) == Stage::Closing || c.stage(cid) == Stage::Closed,
    );
    client.release(net.now(), key);
    let dl = net.now() + Duration::from_secs(5);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.is_empty(),
    );
    let closed_err = evs
      .iter()
      .find_map(|e| match e {
        Event::Closed(_, err) => Some(err),
        _ => None,
      })
      .expect("row 15 connection must close");
    assert_eq!(closed_err.kind(), ErrorKind::Protocol);
    assert_eq!(closed_err.code(), Some(Code::EXCESSIVE_LOAD.get()));
    assert_clean_engine(&mut client, &[]);
  }

  // Row 16: shutdown was called, and a request is open -> connection closes, Timeout(Drain) after 30 s.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3016, start);
    let ca = client_addr(16);
    let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/r16"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let dl = net.now() + Duration::from_secs(1);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      dl,
      (&mut ce, &mut se),
      |_, _, _, s_ev| s_ev.iter().any(|e| matches!(e, Event::Head(_))),
    );
    let skey = se
      .iter()
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap();
    let _ = server.take_request(skey).unwrap();
    ce.clear();
    se.clear();

    let shut_at = net.now();
    client.shutdown(shut_at, cid);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      shut_at + Duration::from_secs(29),
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    assert_eq!(client.stage(cid), Stage::Draining);

    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      shut_at + Duration::from_secs(31),
      (&mut ce, &mut se),
      |c, _, _, _| c.stage(cid) == Stage::Closing || c.stage(cid) == Stage::Closed,
    );
    let fail = client.failure(key).expect("row 16 request failure");
    assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::Drain));
    assert_eq!(fail.facts().unwrap().end, End::Clock(Phase::Drain));
    client.release(net.now(), key);
    server.release(net.now(), skey);
    let dl = net.now() + Duration::from_secs(5);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      dl,
      (&mut ce, &mut se),
      |c, s, _, _| c.is_empty() && s.is_empty(),
    );
    let closed_err = ce
      .iter()
      .find_map(|e| match e {
        Event::Closed(_, err) => Some(err),
        _ => None,
      })
      .expect("row 16 client Closed");
    assert_eq!(closed_err.kind(), ErrorKind::Timeout(Phase::Drain));
    let _ = sid;
  }
}

// ============================================================================
// 2. the_clocks_against_a_table (property: 1,000 seeds or H3_SEAM_SEEDS)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OracleClockKind {
  Total,
  PoolWait,
  ContinueWait,
  ResponseHead,
  Body,
  Write,
}

#[derive(Debug, Clone, Copy)]
struct OracleEntry {
  start: Instant,
  limit: Option<Duration>,
  fixed_end: Option<Instant>,
}

impl OracleEntry {
  fn end(self) -> Option<Instant> {
    if let Some(fixed) = self.fixed_end {
      return Some(fixed);
    }
    self.limit.and_then(|d| self.start.checked_add(d))
  }
}

/// Computes the exact independent oracle table of every active clock deadline for `conn` directly
/// from stream states and limits (without trusting `conn.next`).
fn oracle_table_for_client(
  conn: &crate::engine::Conn<Client>,
  timeouts: Timeouts,
) -> BTreeMap<(u32, OracleClockKind), OracleEntry> {
  let mut table = BTreeMap::new();
  for s in conn.streams.iter() {
    let slot = s.slot_index;
    if !s.total_ended()
      && let Some(dl) = s.total_deadline
    {
      table.insert(
        (slot, OracleClockKind::Total),
        OracleEntry {
          start: dl,
          limit: None,
          fixed_end: Some(dl),
        },
      );
    }
    if s.tx == TxState::Waiting
      && let Some(st) = s.clk_pool_wait
    {
      table.insert(
        (slot, OracleClockKind::PoolWait),
        OracleEntry {
          start: st,
          limit: timeouts.pool_wait(),
          fixed_end: None,
        },
      );
    }
    if s.held_back
      && s.tx == TxState::Open
      && s.queue.is_empty()
      && let Some(st) = s.clk_continue_wait
    {
      table.insert(
        (slot, OracleClockKind::ContinueWait),
        OracleEntry {
          start: st,
          limit: timeouts.continue_wait(),
          fixed_end: None,
        },
      );
    }
    if s.rx == RxState::Head
      && matches!(s.tx, TxState::Sent | TxState::Done)
      && let Some(st) = s.clk_response_head
    {
      table.insert(
        (slot, OracleClockKind::ResponseHead),
        OracleEntry {
          start: st,
          limit: s.limit_response_head,
          fixed_end: None,
        },
      );
    }
    if s.rx == RxState::Body
      && s.holds()
      && !s.waits
      && s.kept.is_empty()
      && let Some(st) = s.clk_body
    {
      table.insert(
        (slot, OracleClockKind::Body),
        OracleEntry {
          start: st,
          limit: s.limit_body,
          fixed_end: None,
        },
      );
    }
    if matches!(s.tx, TxState::Idle | TxState::Open | TxState::Ending)
      && (!s.queue.is_empty() || s.tx == TxState::Ending)
      && let Some(st) = s.clk_write
    {
      let base = s.excused_at.map_or(st, |ex| st.max(ex));
      table.insert(
        (slot, OracleClockKind::Write),
        OracleEntry {
          start: base,
          limit: s.limit_write,
          fixed_end: None,
        },
      );
    }
  }
  table
}

#[test]
fn the_clocks_against_a_table() {
  let seeds: usize = std::env::var("H3_SEAM_SEEDS")
    .ok()
    .and_then(|v| v.parse().ok())
    .unwrap_or(1_000);
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let timeouts = Timeouts::client()
    .with_idle(None)
    .with_pool_wait(Some(Duration::from_secs(10)))
    .with_continue_wait(Some(Duration::from_secs(2)))
    .with_response_head(Some(Duration::from_secs(12)))
    .with_body(Some(Duration::from_secs(8)))
    .with_write(Some(Duration::from_secs(9)));
  let c_cfg = make_client_cfg(&certs, default_test_limits(false), timeouts, None);

  // Run 20 real connected sessions of 50 seeds each (1,000 seeds total).
  let batch_size = 50usize;
  let batches = seeds.div_ceil(batch_size);
  let mut completed = 0usize;

  for batch in 0..batches {
    let start = epoch();
    let mut client = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
    let mut net = SimNet::new(4000 + batch as u64, start);
    let ca = client_addr(batch);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_concurrent_bidi_streams(VarInt::from_u32(4));
    t.max_idle_timeout(None);
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let _ = peer.open_h3_critical(&[]);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.get(cid).is_some_and(|conn| conn.peer_settings_received),
    );

    for sub in 0..batch_size {
      if completed >= seeds {
        break;
      }
      let seed = (batch * batch_size + sub) as u64;
      completed += 1;
      let mut prng = Prng::from_seed({
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&seed.to_le_bytes());
        s
      });
      let mut next_u64 = || {
        let mut b = [0u8; 8];
        prng.fill_bytes(&mut b);
        u64::from_le_bytes(b)
      };

      let mut active_keys: Vec<StreamKey> = Vec::new();
      let mut body_late_keys: Vec<StreamKey> = Vec::new();
      let mut peer_bidi: BTreeMap<StreamKey, StreamId> = BTreeMap::new();
      let mut expected_deadlines: BTreeMap<(StreamKey, OracleClockKind), Option<Instant>> =
        BTreeMap::new();

      let steps = 16 + (next_u64() as usize % 24);
      for _ in 0..steps {
        let now = net.now();
        let op = next_u64() % 10;
        match op {
          // Open a new request with random per-exchange limits / `None` / deadline.
          0..=2 if active_keys.len() < 6 => {
            let pick_lim = |r: u64| match r % 5 {
              0 => None,
              1 => Some(Duration::from_secs(1)),
              2 => Some(Duration::from_secs(4)),
              3 => Some(Duration::from_secs(15)),
              _ => Some(Duration::from_secs(40)),
            };
            let r1 = next_u64();
            let r2 = next_u64();
            let r3 = next_u64();
            let mut st = RequestSettings::default()
              .with_limit_for(Wait::ResponseHead, pick_lim(r1))
              .with_limit_for(Wait::Body, pick_lim(r2))
              .with_limit_for(Wait::Write, pick_lim(r3));
            let has_body = next_u64() % 2 == 0;
            if has_body && next_u64() % 3 == 0 {
              st = st.with_expects_continue(true);
            }
            if next_u64() % 3 == 0 {
              st = st.with_deadline(now + Duration::from_secs(2 + (next_u64() % 30)));
            }
            let head = make_req(
              if has_body { Method::POST } else { Method::GET },
              "https://localhost/clk",
            );
            if let Ok(key) = client.request(now, cid, head, BodyLength::Unknown, !has_body, st) {
              active_keys.push(key);
              if has_body && next_u64() % 2 == 0 {
                let _ = client.send(now, key, Bytes::from(b"body-chunk".to_vec()));
                if next_u64() % 2 == 0 {
                  let _ = client.finish(now, key, None);
                }
              }
            }
          }
          // Change a per-exchange limit dynamically (including `None`, shorter, or longer).
          3..=4 if !active_keys.is_empty() => {
            let k = active_keys[next_u64() as usize % active_keys.len()];
            let wait = match next_u64() % 3 {
              0 => Wait::ResponseHead,
              1 => Wait::Body,
              _ => Wait::Write,
            };
            let lim = match next_u64() % 4 {
              0 => None,
              1 => Some(Duration::from_secs(1)),
              2 => Some(Duration::from_secs(6)),
              _ => Some(Duration::from_secs(30)),
            };
            client.set_limit_for(now, k, wait, lim);
          }
          // Peer sends final 200 head (moving stream into RxState::Body) or a body chunk.
          5 if !peer.opened_bi.is_empty() || !peer_bidi.is_empty() => {
            while let Some(bidi) = peer.opened_bi.pop_front() {
              if let Some(k) = active_keys.iter().copied().find(|&k| {
                client
                  .get(cid)
                  .and_then(|c| c.streams.get_checked(k.index, k.generation))
                  .and_then(|s| s.id)
                  == Some(bidi)
              }) {
                peer_bidi.insert(k, bidi);
              }
            }
            if let Some((&_k, &bidi)) = peer_bidi.iter().next() {
              let _ = peer.write(bidi, &encode_response_headers(b"200", None));
            }
          }
          // Call `wait_longer`, including with `from` in the past!
          6 if !active_keys.is_empty() => {
            let k = if !body_late_keys.is_empty() && next_u64() % 2 == 0 {
              body_late_keys.pop().unwrap()
            } else {
              active_keys[next_u64() as usize % active_keys.len()]
            };
            let back = Duration::from_secs(next_u64() % 15);
            let from = now.checked_sub(back).unwrap_or(now);
            client.wait_longer(k, from);
          }
          // Advance time (sometimes early before `next`, sometimes past `next`) and fire timeout.
          _ => {
            let mut buf = Vec::with_capacity(4_096);
            flush_engine(&mut client, ca, &mut net, 10, &mut buf);
            peer.flush(&mut net);

            // Snapshot oracle BEFORE advancing time and assert `next <= earliest`.
            let (conn_next, oracle) = {
              let conn = client.get(cid).expect("client conn alive");
              (conn.next, oracle_table_for_client(conn, timeouts))
            };
            let earliest_oracle = oracle.values().filter_map(|e| e.end()).min();
            if let Some(want) = earliest_oracle {
              let got = conn_next.unwrap_or_else(|| {
                panic!("seed {seed}: clocks run ({oracle:?}), but conn.next is None!")
              });
              assert!(
                got <= want,
                "seed {seed}: conn.next ({got:?}) is LATER than oracle earliest ({want:?}): {oracle:?}"
              );
            }

            // Record expected ends for active streams before advancing.
            expected_deadlines.clear();
            for &k in &active_keys {
              for kind in [
                OracleClockKind::Total,
                OracleClockKind::PoolWait,
                OracleClockKind::ContinueWait,
                OracleClockKind::ResponseHead,
                OracleClockKind::Body,
                OracleClockKind::Write,
              ] {
                if let Some(entry) = oracle.get(&(k.index, kind)) {
                  expected_deadlines.insert((k, kind), entry.end());
                }
              }
            }

            let step_ms = match conn_next {
              Some(at) if at > now && next_u64() % 3 == 0 => {
                // Early call before `next`.
                let gap = at.saturating_duration_since(now);
                (gap.as_millis() as u64 / 2).max(1)
              }
              Some(at) if at > now => at.saturating_duration_since(now).as_millis() as u64,
              _ => 500 + (next_u64() % 2_000),
            };
            let target = now + Duration::from_millis(step_ms);
            let arrivals = net.advance(target);
            for a in &arrivals {
              if a.to() == ca {
                deliver_arrival(&mut client, target, a);
              } else if a.to() == peer.local {
                peer.handle_datagram(target, a.from(), a.data());
              }
            }
            if client.poll_timeout().is_some_and(|t| t <= target) {
              client.handle_timeout(target);
            }
            if peer.poll_timeout().is_some_and(|t| t <= target) {
              peer.handle_timeout(target);
            }
            flush_engine(&mut client, ca, &mut net, 10, &mut buf);
            peer.flush(&mut net);

            // Check events: no clock may fire BEFORE its expected deadline!
            while let Some(ev) = client.poll_event() {
              match ev {
                Event::Head(k) => {
                  while let Some(resp) = client.take_response(k) {
                    if !resp.is_interim() {
                      let mut tmp = Vec::new();
                      let _ = client.read_body_into(target, k, 64 * 1024, &mut tmp);
                    }
                  }
                }
                Event::Readable(k) => {
                  let mut tmp = Vec::new();
                  let _ = client.read_body_into(target, k, 64 * 1024, &mut tmp);
                }
                Event::BodyLate(k) => {
                  if let Some(Some(dl)) = expected_deadlines.get(&(k, OracleClockKind::Body)) {
                    assert!(
                      target >= *dl,
                      "seed {seed}: BodyLate fired early at {target:?} < {dl:?}"
                    );
                  }
                  body_late_keys.push(k);
                }
                Event::Failed(k) => {
                  if let Some(fail) = client.failure(k) {
                    let kind_opt = match fail.error().kind() {
                      ErrorKind::Timeout(Phase::Total) => Some(OracleClockKind::Total),
                      ErrorKind::Timeout(Phase::PoolWait) => Some(OracleClockKind::PoolWait),
                      ErrorKind::Timeout(Phase::ResponseHead) => {
                        Some(OracleClockKind::ResponseHead)
                      }
                      ErrorKind::Timeout(Phase::Write) => Some(OracleClockKind::Write),
                      _ => None,
                    };
                    if let Some(ck) = kind_opt
                      && let Some(Some(dl)) = expected_deadlines.get(&(k, ck))
                    {
                      assert!(
                        target >= *dl,
                        "seed {seed}: {ck:?} fired early at {target:?} < {dl:?}"
                      );
                    }
                  }
                  client.release(target, k);
                  active_keys.retain(|&x| x != k);
                  peer_bidi.remove(&k);
                }
                _ => {}
              }
            }
          }
        }

        // After every step: verify `conn.next` invariant against oracle!
        let conn = client.get(cid).expect("client conn alive");
        let oracle = oracle_table_for_client(conn, timeouts);
        let earliest_oracle = oracle.values().filter_map(|e| e.end()).min();
        if let Some(want) = earliest_oracle {
          let got = conn.next.unwrap_or_else(|| {
            panic!("seed {seed}: post-step clocks run ({oracle:?}) with conn.next == None")
          });
          assert!(
            got <= want,
            "seed {seed}: post-step conn.next ({got:?}) > oracle ({want:?})"
          );
        }
      }

      // Clean up all streams of this seed so the next seed starts clean.
      let now = net.now();
      for k in active_keys {
        client.release(now, k);
      }
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |c, _, _| c.stats().streams() == 0,
      );
      evs.clear();
      assert_eq!(client.stats().surprises(), 0);
    }
  }
}

// ============================================================================
// 3. each_clock_has_its_state (plus slot size report)
// ============================================================================

#[test]
fn each_clock_has_its_state() {
  let slot_size = core::mem::size_of::<Stream>();
  eprintln!("fulmar-h3 stream slot size: {slot_size} octets");
  assert!(slot_size > 0);

  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();

  // Client clocks: connect, pool_wait, total, continue_wait, response_head, body, write,
  // keep_alive, drain.
  {
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3101, start);
    let ca = client_addr(101);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_concurrent_bidi_streams(VarInt::from_u32(1));
    let mut peer = BarePeer::server(&certs, sa, t);
    let cid = client.connect(start, sa, SERVER_NAME).unwrap();

    // connect runs in Handshake; keep_alive & drain do not.
    {
      let c = client.get(cid).unwrap();
      assert!(c.clk_connect.is_some());
      assert!(c.clk_keep_alive.is_none());
      assert!(c.clk_drain.is_none());
    }

    let mut evs = Vec::new();
    let dl = start + Duration::from_secs(5);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, e| {
        p.connected
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Connected(id) if *id == cid))
      },
    );
    let _ = peer.open_h3_critical(&[]);

    // In Open with no streams: connect stopped, keep_alive stopped.
    {
      let c = client.get(cid).unwrap();
      assert!(c.clk_connect.is_none());
      assert!(c.clk_keep_alive.is_none());
    }

    // Open k1 (POST, expects_continue, with total deadline): occupies the single stream.
    let total_dl = net.now() + Duration::from_secs(120);
    let k1 = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/state1"),
        BodyLength::Exact(4),
        false,
        RequestSettings::default()
          .with_expects_continue(true)
          .with_deadline(total_dl),
      )
      .unwrap();
    // Immediately after request (Waiting): pool_wait + total run; others do not.
    {
      let s = client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(k1.index, k1.generation)
        .unwrap();
      assert!(s.clk_pool_wait.is_some());
      assert_eq!(s.total_deadline, Some(total_dl));
      assert!(s.clk_continue_wait.is_none());
      assert!(s.clk_response_head.is_none());
      assert!(s.clk_body.is_none());
      assert!(s.clk_write.is_none());
    }

    // Queue k2 behind k1: k2 stays Waiting -> pool_wait runs.
    let k2 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/state2"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();

    // Drive so k1's head goes to QUIC (continue_wait starts; pool_wait stops; write stops).
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();
    {
      let c = client.get(cid).unwrap();
      assert!(
        c.clk_keep_alive.is_some(),
        "keep_alive runs while exchange is open"
      );
      let s1 = c.streams.get_checked(k1.index, k1.generation).unwrap();
      assert!(s1.clk_pool_wait.is_none());
      assert!(s1.clk_continue_wait.is_some());
      assert!(s1.clk_write.is_none());
      assert!(s1.clk_response_head.is_none());
      assert!(s1.clk_body.is_none());
      let s2 = c.streams.get_checked(k2.index, k2.generation).unwrap();
      assert!(s2.clk_pool_wait.is_some());
    }

    // Send 100 Continue -> continue_wait stops!
    peer
      .write(bidi, &encode_response_headers(b"100", None))
      .unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .and_then(|conn| conn.streams.get_checked(k1.index, k1.generation))
          .is_some_and(|s| !s.held_back)
      },
    );
    {
      let s1 = client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(k1.index, k1.generation)
        .unwrap();
      assert!(s1.clk_continue_wait.is_none());
      assert!(s1.clk_response_head.is_none());
    }

    // Send body + finish -> write runs while queued, then stops on Sent and response_head starts!
    let _ = client
      .send(net.now(), k1, Bytes::from(b"abcd".to_vec()))
      .unwrap();
    client.finish(net.now(), k1, None).unwrap();
    {
      let s1 = client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(k1.index, k1.generation)
        .unwrap();
      assert!(s1.clk_write.is_some());
    }
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .and_then(|conn| conn.streams.get_checked(k1.index, k1.generation))
          .is_some_and(|s| matches!(s.tx, TxState::Sent | TxState::Done))
      },
    );
    {
      let s1 = client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(k1.index, k1.generation)
        .unwrap();
      assert!(s1.clk_write.is_none());
      assert!(s1.clk_response_head.is_some());
      assert!(s1.clk_body.is_none());
    }

    // Final 200 head -> response_head stops, body starts!
    peer
      .write(bidi, &encode_response_headers(b"200", None))
      .unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == k1)),
    );
    let _ = client.take_response(k1).unwrap();
    let body_t0 = {
      let s1 = client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(k1.index, k1.generation)
        .unwrap();
      assert!(s1.clk_response_head.is_none());
      s1.clk_body.expect("body clock started")
    };

    // Advance 5 s, send a body octet -> body clock restarts!
    let target = net.now() + Duration::from_secs(5);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      target,
      &mut evs,
      |_, _, _| false,
    );
    peer.write(bidi, &encode_data(b"z")).unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Readable(k) if *k == k1))
      },
    );
    let mut buf = Vec::new();
    let _ = client.read_body_into(net.now(), k1, 64, &mut buf).unwrap();
    assert_eq!(buf, b"z");
    {
      let s1 = client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(k1.index, k1.generation)
        .unwrap();
      assert!(
        s1.clk_body.unwrap() > body_t0,
        "body clock must restart on octet"
      );
    }

    // End response body -> body stops, total stops once both halves Done, keep_alive stops after k2 fails on shutdown.
    peer.finish(bidi);
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .and_then(|conn| conn.streams.get_checked(k1.index, k1.generation))
          .is_some_and(|s| s.rx == RxState::End && s.tx == TxState::Done)
      },
    );
    {
      let s1 = client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(k1.index, k1.generation)
        .unwrap();
      assert!(s1.clk_body.is_none());
      assert!(s1.total_deadline.is_none());
    }

    // Release k2, verify keep_alive stops when idle.
    client.release(net.now(), k1);
    client.release(net.now(), k2);
    let dl = net.now() + Duration::from_millis(100);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.stats().streams() == 0,
    );
    assert!(client.get(cid).unwrap().clk_keep_alive.is_none());
  }

  // Server clocks: request_head, body (only after take_request), last_call, drain.
  {
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3102, start);
    let ca = client_addr(102);
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.max_idle_timeout(None);
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    let _ = peer.open_h3_critical(&[]);
    let bidi = peer.open_bi().unwrap();
    let hdr = encode_post_headers(b"/srv-state", None);
    peer.write(bidi, &hdr[..hdr.len() - 1]).unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, _, _| s.stats().streams() == 1,
    );
    {
      let s = server.get(sid).unwrap().streams.iter().next().unwrap();
      assert!(s.clk_request_head.is_some());
      assert!(s.clk_body.is_none());
    }
    peer.write(bidi, &hdr[hdr.len() - 1..]).unwrap();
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
      .unwrap();
    // Before take_request: request_head stopped, body STILL stopped.
    {
      let s = server
        .get(sid)
        .unwrap()
        .streams
        .get_checked(key.index, key.generation)
        .unwrap();
      assert!(s.clk_request_head.is_none());
      assert!(s.clk_body.is_none());
    }
    let _ = server.take_request(key).unwrap();
    // After take_request: body runs!
    {
      let s = server
        .get(sid)
        .unwrap()
        .streams
        .get_checked(key.index, key.generation)
        .unwrap();
      assert!(s.clk_body.is_some());
    }
    // shutdown starts drain and last_call once serve writes the announcement GOAWAY.
    server.shutdown(net.now(), sid);
    let _ = server.poll_timeout();
    {
      let c = server.get(sid).unwrap();
      assert!(c.clk_drain.is_some());
      assert!(c.clk_last_call.is_some());
    }
    server.release(net.now(), key);
  }
}

// ============================================================================
// 4. waiting_for_a_turn_is_no_fault (urgency 3 beside urgency 1 for 1 hour)
// ============================================================================

fn run_waiting_for_a_turn(duration: Duration, faults: PlantedMistakes) -> Result<(), String> {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(200);

  let s_limits = default_test_limits(true)
    .with_stream_window(64 * 1024)
    .with_connection_window(128 * 1024)
    .with_send_window(32 * 1024);
  let s_timeouts = Timeouts::server().with_idle(None);
  let mut server = Engine::<Server>::new(
    make_server_cfg(&certs, s_limits, s_timeouts),
    ShardId::new(0),
    false,
    start,
  )
  .unwrap();
  server.test_set_faults(faults);

  let mut t = BarePeer::transport_from_limits(Limits::client());
  t.max_idle_timeout(None);
  t.stream_receive_window(VarInt::from_u32(64 * 1024));
  t.receive_window(VarInt::from_u32(64 * 1024));
  let mut net = SimNet::new(3200, start);
  let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
  peer.auto_read = false;
  let _ = peer.open_h3_critical(&[]);

  // Open two requests: b_fast (urgency 1, incremental) and b_slow (urgency 3, incremental).
  let b_fast = peer.open_bi().unwrap();
  let b_slow = peer.open_bi().unwrap();
  let req_fast = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/u1"),
    (b"priority", b"u=1, i"),
  ]));
  let req_slow = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/u3"),
    (b"priority", b"u=3, i"),
  ]));
  peer.write(b_fast, &req_fast).unwrap();
  peer.finish(b_fast);
  peer.write(b_slow, &req_slow).unwrap();
  peer.finish(b_slow);

  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().filter(|ev| matches!(ev, Event::Head(_))).count() == 2,
  );
  let mut k_fast = None;
  let mut k_slow = None;
  for ev in &evs {
    if let Event::Head(k) = *ev {
      let req = server.take_request(k).unwrap();
      if req.head().path() == "/u1" {
        k_fast = Some(k);
      } else {
        k_slow = Some(k);
      }
    }
  }
  let (k_fast, k_slow) = (k_fast.unwrap(), k_slow.unwrap());
  let chunk = Bytes::from(vec![0x42u8; 16 * 1024]);
  for k in [k_fast, k_slow] {
    server
      .respond(
        net.now(),
        k,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .unwrap();
    // Fill above 32 KiB high-water so both stay listed continuously.
    while server.send(net.now(), k, chunk.clone()).unwrap() {}
  }
  evs.clear();

  // Drive for `duration`: peer drains ONLY b_fast (every 2 s) so b_fast saturates send_window
  // continuously and b_slow waits for its turn the entire time.
  let end_at = net.now() + duration;
  while net.now() < end_at {
    let next_step = (net.now() + Duration::from_secs(2)).min(end_at);
    peer.drain_stream(b_fast);
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      next_step,
      &mut evs,
      |_, _, _| false,
    );
    for ev in evs.drain(..) {
      match ev {
        Event::Writable(k) if k == k_fast => {
          while server.send(net.now(), k_fast, chunk.clone()).unwrap() {}
        }
        Event::Writable(k) if k == k_slow => {
          while server.send(net.now(), k_slow, chunk.clone()).unwrap() {}
        }
        Event::Failed(k) => {
          return Err(format!(
            "urgency 3 stream (or urgency 1) failed while waiting its turn: {k:?}"
          ));
        }
        _ => {}
      }
    }
  }

  let slow_tx = server
    .get(sid)
    .unwrap()
    .streams
    .get_checked(k_slow.index, k_slow.generation)
    .unwrap()
    .tx;
  if slow_tx != TxState::Open {
    return Err(format!("expected urgency 3 stream Open, got {slow_tx:?}"));
  }

  server.finish(net.now(), k_fast, None).unwrap();
  server.finish(net.now(), k_slow, None).unwrap();
  peer.auto_read = true;
  peer.drain_stream(b_fast);
  peer.drain_stream(b_slow);
  let dl = net.now() + Duration::from_secs(10);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| {
      p.streams.get(&b_fast).is_some_and(|s| s.fin) && p.streams.get(&b_slow).is_some_and(|s| s.fin)
    },
  );
  if !peer.streams.get(&b_slow).is_some_and(|s| s.fin) {
    return Err("urgency 3 stream did not finish cleanly".to_owned());
  }
  server.release(net.now(), k_fast);
  server.release(net.now(), k_slow);
  assert_clean_engine(&mut server, &[sid]);
  Ok(())
}

#[test]
fn waiting_for_a_turn_is_no_fault() {
  run_waiting_for_a_turn(Duration::from_secs(3_600), PlantedMistakes::default()).unwrap();
}

// ============================================================================
// 5. a_reader_that_stops_is_found
// ============================================================================

#[test]
fn a_reader_that_stops_is_found() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // Part A: 1 of 4 streams stops reading -> reset after 30 s and before 40 s; other 3 go on.
  {
    let start = epoch();
    let s_limits = default_test_limits(true).with_send_window(512 * 1024);
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, s_limits, Timeouts::server().with_idle(None)),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.max_idle_timeout(None);
    t.stream_receive_window(VarInt::from_u32(32 * 1024));
    t.receive_window(VarInt::from_u32(512 * 1024));
    let mut net = SimNet::new(3301, start);
    let ca = client_addr(210);
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);

    let mut bidis = Vec::new();
    for i in 0..4 {
      let b = peer.open_bi().unwrap();
      let hdr = encode_get_headers(format!("/s{i}").as_bytes());
      peer.write(b, &hdr).unwrap();
      peer.finish(b);
      bidis.push(b);
    }
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().filter(|ev| matches!(ev, Event::Head(_))).count() == 4,
    );
    let mut keys = [None; 4];
    for ev in &evs {
      if let Event::Head(k) = *ev {
        let req = server.take_request(k).unwrap();
        let idx: usize = req.head().path()[2..].parse().unwrap();
        keys[idx] = Some(k);
      }
    }
    let keys: Vec<StreamKey> = keys.into_iter().map(Option::unwrap).collect();
    let chunk = Bytes::from(vec![0x55u8; 16 * 1024]);
    for &k in &keys {
      server
        .respond(
          net.now(),
          k,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Unknown,
          false,
        )
        .unwrap();
      while server.send(net.now(), k, chunk.clone()).unwrap() {}
    }
    evs.clear();

    // Stop reading stream #2 right now; keep draining #0, #1, #3 every 500 ms for 45 s.
    let stop_at = net.now();
    let mut reset_at: Option<Instant> = None;
    for _ in 0..90 {
      let target = net.now() + Duration::from_millis(500);
      for i in [0usize, 1, 3] {
        peer.drain_stream(bidis[i]);
      }
      drive_to_time_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        target,
        &mut evs,
        |_, _, _| false,
      );
      for ev in evs.drain(..) {
        match ev {
          Event::Writable(k) => while server.send(net.now(), k, chunk.clone()).unwrap() {},
          Event::Failed(k) => {
            assert_eq!(k, keys[2], "only stopped stream #2 may fail");
            let fail = server.failure(k).unwrap();
            assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::Write));
            reset_at = Some(net.now());
          }
          _ => {}
        }
      }
    }
    let elapsed = reset_at
      .expect("stopped stream #2 must be reset")
      .saturating_duration_since(stop_at);
    assert!(
      elapsed >= Duration::from_secs(30) && elapsed < Duration::from_secs(40),
      "stopped stream #2 reset at {elapsed:?}, expected in [30s, 40s)"
    );
    // Other three streams are still open and healthy!
    for i in [0usize, 1, 3] {
      let s = server
        .get(sid)
        .unwrap()
        .streams
        .get_checked(keys[i].index, keys[i].generation)
        .unwrap();
      assert_eq!(s.tx, TxState::Open);
    }
    for k in keys {
      server.release(net.now(), k);
    }
    assert_clean_engine(&mut server, &[sid]);
  }

  // Part B: all streams stop -> all are reset.
  {
    let start = epoch();
    let mut server = Engine::<Server>::new(
      make_server_cfg(
        &certs,
        default_test_limits(true),
        Timeouts::server().with_idle(None),
      ),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.max_idle_timeout(None);
    t.stream_receive_window(VarInt::from_u32(16 * 1024));
    let mut net = SimNet::new(3302, start);
    let ca = client_addr(211);
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);

    for i in 0..2 {
      let b = peer.open_bi().unwrap();
      peer
        .write(b, &encode_get_headers(format!("/all{i}").as_bytes()))
        .unwrap();
      peer.finish(b);
    }
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().filter(|ev| matches!(ev, Event::Head(_))).count() == 2,
    );
    let keys: Vec<StreamKey> = evs
      .iter()
      .filter_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .collect();
    let t0 = net.now();
    for &k in &keys {
      let _ = server.take_request(k).unwrap();
      server
        .respond(
          t0,
          k,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Unknown,
          false,
        )
        .unwrap();
      let _ = server
        .send(t0, k, Bytes::from(vec![0x77u8; 40_000]))
        .unwrap();
    }
    evs.clear();
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      t0 + Duration::from_secs(32),
      &mut evs,
      |_, _, e| e.iter().filter(|ev| matches!(ev, Event::Failed(_))).count() == 2,
    );
    for &k in &keys {
      let fail = server.failure(k).expect("all stopped streams must fail");
      assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::Write));
      server.release(net.now(), k);
    }
    assert_clean_engine(&mut server, &[sid]);
  }

  // Part C: 1 octet every 20 s -> reset at 30 s.
  {
    let start = epoch();
    let mut server = Engine::<Server>::new(
      make_server_cfg(
        &certs,
        default_test_limits(true),
        Timeouts::server().with_idle(None),
      ),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.max_idle_timeout(None);
    t.stream_receive_window(VarInt::from_u32(64));
    let mut net = SimNet::new(3303, start);
    let ca = client_addr(212);
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);
    let bidi = peer.open_bi().unwrap();
    peer.write(bidi, &encode_get_headers(b"/drip1")).unwrap();
    peer.finish(bidi);
    let mut evs = Vec::new();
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
      .unwrap();
    let _ = server.take_request(key).unwrap();
    let t0 = net.now();
    server
      .respond(
        t0,
        key,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .unwrap();
    let _ = server
      .send(t0, key, Bytes::from(vec![0x11u8; 8_192]))
      .unwrap();
    evs.clear();

    // At +20 s: peer reads 1 octet (and even if credit opens by 8 bytes, < 1 KiB -> no progress!).
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      t0 + Duration::from_secs(20),
      &mut evs,
      |_, _, _| false,
    );
    if let Some(conn) = peer.conn.as_mut() {
      let mut r = conn.recv_stream(bidi);
      if let Ok(mut ch) = r.read(true) {
        let _ = ch.next(1);
        let _ = ch.finalize();
      }
    }
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      t0 + Duration::from_secs(32),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let fail = server.failure(key).expect("1 B every 20 s must reset");
    assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::Write));
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // Part D: 1 KiB every 20 s -> NOT reset over 90 s.
  {
    let start = epoch();
    let mut server = Engine::<Server>::new(
      make_server_cfg(
        &certs,
        default_test_limits(true),
        Timeouts::server().with_idle(None),
      ),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.max_idle_timeout(None);
    t.stream_receive_window(VarInt::from_u32(4_096));
    let mut net = SimNet::new(3304, start);
    let ca = client_addr(213);
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);
    let bidi = peer.open_bi().unwrap();
    peer.write(bidi, &encode_get_headers(b"/drip1k")).unwrap();
    peer.finish(bidi);
    let mut evs = Vec::new();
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
      .unwrap();
    let _ = server.take_request(key).unwrap();
    let t0 = net.now();
    server
      .respond(
        t0,
        key,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .unwrap();
    let _ = server
      .send(t0, key, Bytes::from(vec![0x22u8; 32_768]))
      .unwrap();
    evs.clear();

    // Every 20 s for 100 s: peer reads 1,024 bytes (>= window/8 = 512 so MAX_STREAM_DATA is sent).
    for step in 1..=5 {
      let at = t0 + Duration::from_secs(step * 20);
      drive_to_time_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        at,
        &mut evs,
        |_, _, _| false,
      );
      if let Some(conn) = peer.conn.as_mut() {
        let mut r = conn.recv_stream(bidi);
        if let Ok(mut ch) = r.read(true) {
          let mut left = 1_024usize;
          while left > 0 {
            match ch.next(left) {
              Ok(Some(c)) => left = left.saturating_sub(c.bytes.len()),
              _ => break,
            }
          }
          let _ = ch.finalize();
        }
      }
      drive_to_time_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        at + Duration::from_millis(200),
        &mut evs,
        |_, _, _| false,
      );
      assert!(
        !evs
          .iter()
          .any(|e| matches!(e, Event::Failed(k) if *k == key)),
        "1 KiB every 20 s must NOT reset (step {step})"
      );
    }
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }
}

// ============================================================================
// 6. nobody_reads_our_critical_streams
// ============================================================================

#[test]
fn nobody_reads_our_critical_streams() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // Part A: QPACK encoder stream blocked -> H3_EXCESSIVE_LOAD after 30 s.
  // Part B: QPACK encoder stream exceeds 64 KiB -> H3_EXCESSIVE_LOAD immediately at end of serve.
  for over_64k in [false, true] {
    let start = epoch();
    let c_limits = default_test_limits(false)
      .with_qpack(65_536, 4)
      .with_stream_window(64 * 1024)
      .with_connection_window(512 * 1024);
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        c_limits,
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3400 + u64::from(over_64k), start);
    let ca = client_addr(220 + usize::from(over_64k));
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.stream_receive_window(VarInt::from_u32(32));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[(0x01, 65_536), (0x07, 16)]);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.get(cid).is_some_and(|conn| conn.peer_settings_received),
    );

    let t0 = net.now();
    let mut keys = Vec::new();
    if over_64k {
      // Fill critical[1] to 65,536 while peer gives no credit, then trigger one real dynamic
      // header insert so `critical[1].queued > 65_536` closes the connection immediately.
      {
        let c = client.get_mut(cid).unwrap();
        c.critical[1].push(&vec![0x00u8; 65_536]);
      }
      let mut req = Request::new(Method::GET, "https://localhost/enc/over").unwrap();
      req = req
        .with_field("x-dyn", format!("v-{}", "x".repeat(256)))
        .unwrap();
      if let Ok(k) = client.request(
        net.now(),
        cid,
        req.into_parts().0,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      ) {
        keys.push(k);
      }
      let mut buf = Vec::new();
      flush_engine(&mut client, ca, &mut net, 10, &mut buf);
      assert!(
        client.stage(cid) == Stage::Closing || client.stage(cid) == Stage::Closed,
        "encoder stream > 64 KiB must close immediately"
      );
    } else {
      let k = client
        .request(
          t0,
          cid,
          make_req_with_pad("https://localhost/enc-time", 128),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      keys.push(k);
      drive_to_time_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        t0 + Duration::from_secs(31),
        &mut evs,
        |c, _, _| c.stage(cid) == Stage::Closing || c.stage(cid) == Stage::Closed,
      );
    }
    for k in keys {
      client.release(net.now(), k);
    }
    let dl = net.now() + Duration::from_secs(5);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.is_empty(),
    );
    let closed_err = evs
      .iter()
      .find_map(|e| match e {
        Event::Closed(_, err) => Some(err),
        _ => None,
      })
      .expect("encoder stall must close connection");
    assert_eq!(closed_err.kind(), ErrorKind::Protocol);
    assert_eq!(closed_err.code(), Some(Code::EXCESSIVE_LOAD.get()));
    assert_clean_engine(&mut client, &[]);
  }

  // Part C & D: QPACK decoder stream blocked -> H3_EXCESSIVE_LOAD after 30 s, or after 64 KiB.
  for over_64k in [false, true] {
    let start = epoch();
    let s_limits = default_test_limits(true)
      .with_qpack(4_096, 4)
      .with_stream_window(64 * 1024)
      .with_connection_window(512 * 1024);
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, s_limits, Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3410 + u64::from(over_64k), start);
    let ca = client_addr(225 + usize::from(over_64k));
    let mut t = BarePeer::transport_from_limits(Limits::client());
    t.stream_receive_window(VarInt::from_u32(20));
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
    peer.auto_read = false;
    let (_ctrl, enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
    // Insert dynamic entry 0 on server's QPACK decoder so every dynamic request triggers a
    // Section Acknowledgement on server's decoder stream (`critical[2]`).
    let mut ins = encode_qpack_set_capacity(4_096);
    ins.extend_from_slice(&encode_qpack_insert_literal(b"x-k", b"val"));
    peer.write(enc, &ins).unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |_, _, _| false,
    );

    let dyn_req = encode_headers_frame(&encode_qpack_blocked_section(
      4_096,
      1,
      &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/dec"),
      ],
      &[0],
    ));

    let t0 = net.now();
    if over_64k {
      // Exhaust peer's 20-byte decoder stream window first, fill critical[2] to exactly 65,536,
      // then trigger 1 more Section Ack (> 64 KiB) via a real dynamic request.
      let mut buf = Vec::new();
      {
        let c = server.get_mut(sid).unwrap();
        c.critical[2].push(&[0x80u8; 20]);
        c.fresh = true;
      }
      server.touch(sid);
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);
      let rem = 65_536_usize.saturating_sub(server.get(sid).unwrap().critical[2].queued);
      {
        let c = server.get_mut(sid).unwrap();
        c.critical[2].push(&vec![0x80u8; rem]);
      }
      let bidi = peer.open_bi().unwrap();
      peer.write(bidi, &dyn_req).unwrap();
      peer.finish(bidi);
      let dl = t0 + Duration::from_secs(1);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        dl,
        &mut evs,
        |s, _, _| s.stage(sid) == Stage::Closing || s.stage(sid) == Stage::Closed,
      );
      assert!(
        server.stage(sid) == Stage::Closing || server.stage(sid) == Stage::Closed,
        "decoder stream > 64 KiB must close immediately"
      );
    } else {
      // Send enough dynamic requests (> 20 bytes of Section Acks) so critical[2].queued > 0.
      for _ in 0..24 {
        if let Some(bidi) = peer.open_bi() {
          peer.write(bidi, &dyn_req).unwrap();
          peer.finish(bidi);
        }
      }
      let dl = t0 + Duration::from_millis(500);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        dl,
        &mut evs,
        |s, _, _| s.get(sid).is_some_and(|c| c.critical[2].queued > 0),
      );
      assert!(server.get(sid).unwrap().critical[2].queued > 0);
      drive_to_time_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        t0 + Duration::from_secs(31),
        &mut evs,
        |s, _, _| s.stage(sid) == Stage::Closing || s.stage(sid) == Stage::Closed,
      );
    }
    // Release any server keys emitted before closing.
    for ev in &evs {
      if let Event::Head(k) = *ev {
        let _ = server.take_request(k);
        server.release(net.now(), k);
      }
    }
    let dl = net.now() + Duration::from_secs(5);
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      dl,
      &mut evs,
      |s, _, _| s.is_empty(),
    );
    let closed_err = evs
      .iter()
      .find_map(|e| match e {
        Event::Closed(_, err) => Some(err),
        _ => None,
      })
      .expect("decoder stall must close connection");
    assert_eq!(closed_err.kind(), ErrorKind::Protocol);
    assert_eq!(closed_err.code(), Some(Code::EXCESSIVE_LOAD.get()));
    assert_clean_engine(&mut server, &[]);
  }
}

// ============================================================================
// 7. body_late_is_said_once
// ============================================================================

#[test]
fn body_late_is_said_once() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // Part A & B: silent peer -> BodyLate once; doing nothing emits no second; wait_longer arms again.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client().with_idle(None),
        None,
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3501, start);
    let ca = client_addr(230);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_idle_timeout(None);
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let _ = peer.open_h3_critical(&[]);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/bl1"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();
    peer
      .write(bidi, &encode_response_headers(b"200", None))
      .unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
    );
    let _ = client.take_response(key).unwrap();
    let t0 = net.now();
    evs.clear();

    // Wait 120 s doing nothing -> BodyLate MUST be emitted exactly ONCE.
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(120),
      &mut evs,
      |_, _, _| false,
    );
    let count = evs
      .iter()
      .filter(|e| matches!(e, Event::BodyLate(k) if *k == key))
      .count();
    assert_eq!(
      count, 1,
      "BodyLate must fire exactly once while standing still"
    );
    evs.clear();

    // Call wait_longer(key, now) -> fires once more 30 s later.
    let wl_at = net.now();
    client.wait_longer(key, wl_at);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      wl_at + Duration::from_secs(29),
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::BodyLate(k) if *k == key))
    );
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      wl_at + Duration::from_secs(30),
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
      },
    );
    assert_eq!(
      evs
        .iter()
        .filter(|e| matches!(e, Event::BodyLate(k) if *k == key))
        .count(),
      1
    );
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Part C: reader that does not read while octets wait (`s.waits` or `s.kept`) for an hour: NEVER.
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client().with_idle(None),
        None,
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3502, start);
    let ca = client_addr(231);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_idle_timeout(None);
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let _ = peer.open_h3_critical(&[]);

    // Stream 1: octets sit in `s.kept` (arrived with head).
    // Stream 2: octets sit in QUIC (`s.waits == true`, arrived after head).
    let k_kept = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/bl-kept"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let k_waits = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/bl-waits"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.opened_bi.len() == 2,
    );
    let b_kept = peer.opened_bi.pop_front().unwrap();
    let b_waits = peer.opened_bi.pop_front().unwrap();

    // Send head + body together on b_kept; head alone on b_waits first.
    let mut combined = encode_response_headers(b"200", None);
    combined.extend_from_slice(&encode_data(b"unread-kept"));
    peer.write(b_kept, &combined).unwrap();
    peer
      .write(b_waits, &encode_response_headers(b"200", None))
      .unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Head(k) if *k == k_kept))
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Head(k) if *k == k_waits))
      },
    );
    let _ = client.take_response(k_kept).unwrap();
    let _ = client.take_response(k_waits).unwrap();

    // Send body on b_waits WITHOUT calling read_body so `s.waits` becomes true.
    peer.write(b_waits, &encode_data(b"unread-waits")).unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .and_then(|conn| conn.streams.get_checked(k_waits.index, k_waits.generation))
          .is_some_and(|s| s.waits)
      },
    );
    evs.clear();

    // Advance 1 full hour without reading either stream: BodyLate MUST NEVER fire!
    let end_hour = net.now() + Duration::from_secs(3_600);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      end_hour,
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs.iter().any(|e| matches!(e, Event::BodyLate(_))),
      "BodyLate must never fire while unread bytes wait in kept or QUIC: {evs:?}"
    );
    client.release(net.now(), k_kept);
    client.release(net.now(), k_waits);
    assert_clean_engine(&mut client, &[cid]);
  }
}

// ============================================================================
// 8. ping_only_while_a_request_is_open
// ============================================================================

#[test]
fn ping_only_while_a_request_is_open() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // Part A: idle client sends NO ping and expires at the 20 s idle timeout.
  {
    let start = epoch();
    let c_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(20)));
    let s_timeouts = Timeouts::server().with_idle(Some(Duration::from_secs(20)));
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        c_timeouts,
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), s_timeouts),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3601, start);
    let ca = client_addr(240);
    let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);
    let connected_at = net.now();
    let (mut ce, mut se) = (Vec::new(), Vec::new());

    // Let initial QUIC PMTUD probes finish in the first second, then verify the idle client
    // has no keep_alive clock armed and sends zero additional PINGs across the 15 s mark.
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      connected_at + Duration::from_secs(1),
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    let pings_after_pmtud = client.get(cid).unwrap().quic.stats().frame_tx.ping;
    assert!(
      client.get(cid).unwrap().clk_keep_alive.is_none(),
      "idle client must not arm keep_alive clock"
    );

    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      connected_at + Duration::from_secs(17),
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    assert_eq!(
      client.get(cid).unwrap().quic.stats().frame_tx.ping,
      pings_after_pmtud,
      "idle client must send no keep-alive PING"
    );

    // By +25 s: idle timeout closes the connection.
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      connected_at + Duration::from_secs(25),
      (&mut ce, &mut se),
      |c, s, _, _| c.is_empty() && s.is_empty(),
    );
    assert!(ce.iter().any(
      |e| matches!(e, Event::Closed(_, err) if err.kind() == ErrorKind::Timeout(Phase::Idle))
    ));
  }

  // Part B: client waiting for an answer keeps the connection alive over a 20 s idle timeout.
  {
    let start = epoch();
    let c_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(20)));
    let s_timeouts = Timeouts::server().with_idle(Some(Duration::from_secs(20)));
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        c_timeouts,
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), s_timeouts),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3602, start);
    let ca = client_addr(241);
    let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/slow-server"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let dl = net.now() + Duration::from_secs(1);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      dl,
      (&mut ce, &mut se),
      |_, _, _, s_ev| s_ev.iter().any(|e| matches!(e, Event::Head(_))),
    );
    let skey = se
      .iter()
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap();
    let _ = server.take_request(skey).unwrap();
    ce.clear();
    se.clear();

    // Server thinks silently for 45 s (> 2 * 20 s idle timeout!).
    let think_until = net.now() + Duration::from_secs(45);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      think_until,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    assert_eq!(client.stage(cid), Stage::Open);
    assert!(
      client.get(cid).unwrap().quic.stats().frame_tx.ping >= 2,
      "client with open request must send keep-alive PINGs"
    );

    // Server answers at 45 s and client receives it intact.
    server
      .respond(
        net.now(),
        skey,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(2),
        false,
      )
      .unwrap();
    let _ = server
      .send(net.now(), skey, Bytes::from(b"ok".to_vec()))
      .unwrap();
    server.finish(net.now(), skey, None).unwrap();
    server.release(net.now(), skey);
    let dl = net.now() + Duration::from_secs(2);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      dl,
      (&mut ce, &mut se),
      |_, _, c_ev, _| {
        c_ev
          .iter()
          .any(|e| matches!(e, Event::Head(k) if *k == key))
      },
    );
    let _ = client.take_response(key).unwrap();
    let mut body = Vec::new();
    assert_eq!(
      client
        .read_body_into(net.now(), key, 64, &mut body)
        .unwrap(),
      BodyRead::End
    );
    assert_eq!(body, b"ok");
    client.release(net.now(), key);
  }
}

// ============================================================================
// 9. limits_are_exact
// ============================================================================

#[test]
fn limits_are_exact() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // Options: keep_alive default 15 s, Duration::ZERO refused; RequestSettings::from(&RequestOptions).
  {
    let opts = ClientOptions::new(Arc::new(certs.client.clone()));
    assert_eq!(opts.keep_alive(), Some(Duration::from_secs(15)));
    let err = ClientConfig::new(opts.with_keep_alive(Some(Duration::ZERO))).unwrap_err();
    assert_eq!(err.option(), "keep_alive");

    let req = Request::get("https://localhost/")
      .unwrap()
      .with_limit_for(Wait::ResponseHead, Some(Duration::from_secs(7)))
      .with_limit_for(Wait::Body, None)
      .with_limit_for(Wait::Write, Some(Duration::from_secs(9)))
      .with_max_body(Some(123));
    let st = RequestSettings::from(req.options());
    assert_eq!(
      st.limit_for(Wait::ResponseHead),
      Some(Some(Duration::from_secs(7)))
    );
    assert_eq!(st.limit_for(Wait::Body), Some(None));
    assert_eq!(
      st.limit_for(Wait::Write),
      Some(Some(Duration::from_secs(9)))
    );
    assert_eq!(st.max_body(), Some(Some(123)));
  }

  // Row 1: max_body_bytes at n - 1, n, n + 1 (client & server) + set_max_body below/above what
  // has come (both in RxState::Body and after RxState::End!).
  {
    let start = epoch();
    let n = 100u64;
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let s_limits = default_test_limits(true)
      .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(n)));
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, s_limits, Timeouts::server()),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3701, start);
    let ca = client_addr(250);
    let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    // Server max_body_bytes = 100: 99 ok, 100 ok, 101 -> Refused(Body) (server can still answer 413!).
    for len in [n - 1, n, n + 1] {
      let key = client
        .request(
          net.now(),
          cid,
          make_req(Method::POST, "https://localhost/mb"),
          BodyLength::Exact(len),
          false,
          RequestSettings::default(),
        )
        .unwrap();
      let _ = client
        .send(net.now(), key, Bytes::from(vec![0x61u8; len as usize]))
        .unwrap();
      client.finish(net.now(), key, None).unwrap();

      let (mut ce, mut se) = (Vec::new(), Vec::new());
      let dl = net.now() + Duration::from_secs(2);
      drive_pair(
        &mut net,
        (&mut client, ca),
        (&mut server, sa),
        dl,
        (&mut ce, &mut se),
        |_, _, _, s_ev| s_ev.iter().any(|e| matches!(e, Event::Head(_))),
      );
      let skey = se
        .iter()
        .find_map(|e| match *e {
          Event::Head(k) => Some(k),
          _ => None,
        })
        .unwrap();
      let _ = server.take_request(skey).unwrap();
      let mut got = Vec::new();
      let res = loop {
        match server.read_body_into(net.now(), skey, 4_096, &mut got) {
          Ok(BodyRead::More) => continue,
          Ok(BodyRead::Wait) => {
            let dl = net.now() + Duration::from_secs(1);
            drive_pair(
              &mut net,
              (&mut client, ca),
              (&mut server, sa),
              dl,
              (&mut ce, &mut se),
              |_, _, _, s_ev| {
                s_ev
                  .iter()
                  .any(|e| matches!(e, Event::Readable(k) if *k == skey))
              },
            );
            se.clear();
          }
          other => break other,
        }
      };
      if len <= n {
        assert_eq!(res.unwrap(), BodyRead::End);
        assert_eq!(got.len() as u64, len);
        server
          .respond(
            net.now(),
            skey,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          )
          .unwrap();
      } else {
        let err = res.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
        // Server can still answer 413 after Refused(Body)!
        server
          .respond(
            net.now(),
            skey,
            &ResponseHead::new(StatusCode::CONTENT_TOO_LARGE),
            BodyLength::Exact(0),
            true,
          )
          .unwrap();
      }
      server.release(net.now(), skey);
      let dl = net.now() + Duration::from_secs(2);
      drive_pair(
        &mut net,
        (&mut client, ca),
        (&mut server, sa),
        dl,
        (&mut ce, &mut se),
        |_, _, c_ev, _| {
          c_ev
            .iter()
            .any(|e| matches!(e, Event::Head(k) if *k == key))
        },
      );
      let resp = client.take_response(key).unwrap();
      if len <= n {
        assert_eq!(resp.head().status(), StatusCode::OK);
      } else {
        assert_eq!(resp.head().status(), StatusCode::CONTENT_TOO_LARGE);
      }
      client.release(net.now(), key);
    }

    // Client RequestSettings::with_max_body(Some(n)): n ok, n + 1 -> Refused(Body) + Failed.
    for len in [n, n + 1] {
      let key = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/cmb"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default().with_max_body(Some(n)),
        )
        .unwrap();
      let (mut ce, mut se) = (Vec::new(), Vec::new());
      let dl = net.now() + Duration::from_secs(2);
      drive_pair(
        &mut net,
        (&mut client, ca),
        (&mut server, sa),
        dl,
        (&mut ce, &mut se),
        |_, _, _, s_ev| s_ev.iter().any(|e| matches!(e, Event::Head(_))),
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
          BodyLength::Exact(len),
          false,
        )
        .unwrap();
      let _ = server
        .send(net.now(), skey, Bytes::from(vec![0x62u8; len as usize]))
        .unwrap();
      server.finish(net.now(), skey, None).unwrap();
      server.release(net.now(), skey);

      let dl = net.now() + Duration::from_secs(2);
      drive_pair(
        &mut net,
        (&mut client, ca),
        (&mut server, sa),
        dl,
        (&mut ce, &mut se),
        |_, _, c_ev, _| {
          c_ev
            .iter()
            .any(|e| matches!(e, Event::Head(k) | Event::Failed(k) if *k == key))
        },
      );
      if len <= n {
        let _ = client.take_response(key).unwrap();
        let mut got = Vec::new();
        assert_eq!(
          client
            .read_body_into(net.now(), key, 4_096, &mut got)
            .unwrap(),
          BodyRead::End
        );
        assert_eq!(got.len() as u64, n);
      } else {
        let dl = net.now() + Duration::from_secs(1);
        drive_pair(
          &mut net,
          (&mut client, ca),
          (&mut server, sa),
          dl,
          (&mut ce, &mut se),
          |_, _, c_ev, _| {
            c_ev
              .iter()
              .any(|e| matches!(e, Event::Failed(k) if *k == key))
          },
        );
        let fail = client.failure(key).expect("client BodyTooLong failure");
        assert_eq!(fail.error().kind(), ErrorKind::Refused(Limit::Body));
        assert_eq!(
          fail.facts().unwrap().end,
          End::AnswerRefused(ErrorKind::Refused(Limit::Body))
        );
        let mut got = Vec::new();
        assert_eq!(
          client
            .read_body_into(net.now(), key, 4_096, &mut got)
            .unwrap_err()
            .kind(),
          ErrorKind::Refused(Limit::Body)
        );
      }
      client.release(net.now(), key);
    }

    // set_max_body on server AFTER body has ended already (RxState::End -> Over) AND above what came.
    {
      // Server without limit initially (like the driver does).
      let mut srv_nolim = Engine::<Server>::new(
        make_server_cfg(
          &certs,
          default_test_limits(true)
            .with_common(fulmar_proto::Limits::server().with_max_body_bytes(None)),
          Timeouts::server(),
        ),
        ShardId::new(0),
        false,
        net.now(),
      )
      .unwrap();
      let mut cli2 = Engine::<Client>::new(
        make_client_cfg(
          &certs,
          default_test_limits(false),
          Timeouts::client(),
          Some(Duration::from_secs(15)),
        ),
        false,
        net.now(),
      )
      .unwrap();
      let sa2 = addr("192.0.2.3:443");
      let ca2 = client_addr(251);
      let (cid2, sid2) = connect_pair(&mut net, &mut cli2, ca2, &mut srv_nolim, sa2);

      // Case 1: whole 50-byte body arrives (RxState::End, sitting in s.kept), then set_max_body(Some(49))
      // -> transitions End -> Over, drops s.kept, read_body returns Refused(Body)!
      let k1 = cli2
        .request(
          net.now(),
          cid2,
          make_req(Method::POST, "https://localhost/smb-below"),
          BodyLength::Exact(50),
          false,
          RequestSettings::default(),
        )
        .unwrap();
      let _ = cli2
        .send(net.now(), k1, Bytes::from(vec![0x31u8; 50]))
        .unwrap();
      cli2.finish(net.now(), k1, None).unwrap();

      let (mut ce, mut se) = (Vec::new(), Vec::new());
      let dl = net.now() + Duration::from_secs(2);
      drive_pair(
        &mut net,
        (&mut cli2, ca2),
        (&mut srv_nolim, sa2),
        dl,
        (&mut ce, &mut se),
        |_, s, _, s_ev| {
          s_ev.iter().any(|e| matches!(e, Event::Head(_)))
            && s
              .get(sid2)
              .is_some_and(|c| c.streams.iter().any(|st| st.rx == RxState::End))
        },
      );
      let sk1 = se
        .iter()
        .find_map(|e| match *e {
          Event::Head(k) => Some(k),
          _ => None,
        })
        .unwrap();
      let _ = srv_nolim.take_request(sk1).unwrap();
      // First raise to 50 (above/equal): still RxState::End!
      srv_nolim.set_max_body(net.now(), sk1, Some(50));
      assert_eq!(
        srv_nolim
          .get(sid2)
          .unwrap()
          .streams
          .get_checked(sk1.index, sk1.generation)
          .unwrap()
          .rx,
        RxState::End
      );
      // Now lower to 49 (below what already came): End -> Over, kept dropped!
      srv_nolim.set_max_body(net.now(), sk1, Some(49));
      {
        let st = srv_nolim
          .get(sid2)
          .unwrap()
          .streams
          .get_checked(sk1.index, sk1.generation)
          .unwrap();
        assert_eq!(st.rx, RxState::Over);
        assert!(st.kept.is_empty());
      }
      let mut out = Vec::new();
      assert_eq!(
        srv_nolim
          .read_body_into(net.now(), sk1, 1024, &mut out)
          .unwrap_err()
          .kind(),
        ErrorKind::Refused(Limit::Body)
      );
      assert!(out.is_empty());
      srv_nolim.release(net.now(), sk1);
      cli2.release(net.now(), k1);
    }
  }

  // Row 2: max_interim at 15, 16 (ok) and 17 (Protocol).
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3702, start);
    let ca = client_addr(252);
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server()),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);
    let h103 = encode_response_headers(b"103", None);
    let h200 = encode_response_headers(b"200", Some(0));

    for count in [15usize, 16, 17] {
      let key = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/interim"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let mut evs = Vec::new();
      let dl = net.now() + Duration::from_secs(1);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      let bidi = peer.opened_bi.pop_front().unwrap();
      for _ in 0..count {
        peer.write(bidi, &h103).unwrap();
      }
      if count <= 16 {
        peer.write(bidi, &h200).unwrap();
        peer.finish(bidi);
      }
      let dl = net.now() + Duration::from_secs(2);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |c, _, e| {
          if count <= 16 {
            c.get(cid)
              .and_then(|conn| conn.streams.get_checked(key.index, key.generation))
              .is_some_and(|s| s.rx == RxState::End)
          } else {
            e.iter()
              .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
          }
        },
      );
      if count <= 16 {
        let mut interims = 0usize;
        let mut saw_final = false;
        while let Some(r) = client.take_response(key) {
          if r.is_interim() {
            interims += 1;
          } else {
            saw_final = true;
          }
        }
        assert_eq!(interims, count);
        assert!(saw_final);
      } else {
        let fail = client.failure(key).expect("17th interim must fail");
        assert_eq!(fail.error().kind(), ErrorKind::Protocol);
        assert_eq!(
          fail.facts().unwrap().end,
          End::AnswerRefused(ErrorKind::Protocol)
        );
      }
      client.release(net.now(), key);
    }
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 3: 64 KiB critical stream bound at 65,535 / 65,536 (ok) vs 65,537 (H3_EXCESSIVE_LOAD).
  {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3703, start);
    let ca = client_addr(253);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.stream_receive_window(VarInt::from_u32(16));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    peer.auto_read = false;
    let _ = peer.open_h3_critical(&[]);
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, _| false,
    );

    // Fill critical[1]'s remaining stream window (16 bytes total minus 1-byte stream type = 15)
    // first, then queue exact 65,535 -> 65,536 -> 65,537.
    let mut buf = Vec::new();
    {
      let c = client.get_mut(cid).unwrap();
      c.critical[1].push(&[0x00; 15]);
      c.fresh = true;
    }
    client.touch(cid);
    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    assert_eq!(client.get(cid).unwrap().critical[1].queued, 0);

    // 65,535 bytes waiting -> fine.
    {
      let c = client.get_mut(cid).unwrap();
      c.critical[1].push(&vec![0x00u8; 65_535]);
      c.fresh = true;
    }
    client.touch(cid);
    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    assert_eq!(client.stage(cid), Stage::Open);
    assert_eq!(client.get(cid).unwrap().critical[1].queued, 65_535);

    // +1 = 65,536 bytes waiting (n is fine) -> still Open!
    {
      let c = client.get_mut(cid).unwrap();
      c.critical[1].push(&[0x00u8; 1]);
      c.fresh = true;
    }
    client.touch(cid);
    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    assert_eq!(client.stage(cid), Stage::Open);
    assert_eq!(client.get(cid).unwrap().critical[1].queued, 65_536);

    // +1 = 65,537 bytes waiting (n + 1 is not) -> closes immediately with H3_EXCESSIVE_LOAD!
    {
      let c = client.get_mut(cid).unwrap();
      c.critical[1].push(&[0x00u8; 1]);
      c.fresh = true;
    }
    client.touch(cid);
    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    assert_eq!(client.stage(cid), Stage::Closing);
    let dl = net.now() + Duration::from_secs(5);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.is_empty(),
    );
    let closed_err = evs
      .iter()
      .find_map(|e| match e {
        Event::Closed(_, err) => Some(err),
        _ => None,
      })
      .expect("65,537 critical bytes must close");
    assert_eq!(closed_err.kind(), ErrorKind::Protocol);
    assert_eq!(closed_err.code(), Some(Code::EXCESSIVE_LOAD.get()));
  }
}

// ============================================================================
// 10. a_server_goes_in_two_steps (1,000 seeds without loss, 1,000 seeds at 5% loss)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GoawayReqOutcome {
  AnsweredWhole,
  KnownUnprocessed,
  Unknown,
}

fn run_goaway_seed(
  seed: u64,
  loss_per_mille: u16,
  c_cfg: &Arc<ClientConfig>,
  s_cfg: &Arc<ServerConfig>,
) -> (Vec<(usize, bool, GoawayReqOutcome)>, Duration, Duration) {
  let mut prng = Prng::from_seed({
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&seed.to_le_bytes());
    s[8..10].copy_from_slice(&loss_per_mille.to_le_bytes());
    s
  });
  let mut next_u64 = || {
    let mut b = [0u8; 8];
    prng.fill_bytes(&mut b);
    u64::from_le_bytes(b)
  };

  let start = epoch();
  let sa = addr("192.0.2.2:443");
  let ca = client_addr((seed as usize) % 40_000);
  let mut client = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(50_000 + seed + u64::from(loss_per_mille) * 100_000, start);

  // Delays of 1 to 60 ms each way with jitter of 3.
  let base_ms = 1 + (next_u64() % 60);
  let mut plan =
    Plan::new().with_delay(Duration::from_millis(base_ms)..Duration::from_millis(base_ms * 3));
  if loss_per_mille > 0 {
    plan = plan.with_loss(loss_per_mille);
  }
  net.set_plan(plan);

  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);
  let base_now = net.now();

  let shutdown_at = base_now + Duration::from_millis(next_u64() % 200);
  let mut req_times: Vec<(Instant, usize)> = (0..14)
    .map(|i| (base_now + Duration::from_millis(next_u64() % 450), i))
    .collect();
  req_times.sort_by_key(|&(t, _)| t);

  let mut next_req = 0usize;
  let mut shutdown_called = false;
  let mut handler_seen = [false; 14];
  let mut outcome: [Option<GoawayReqOutcome>; 14] = [None; 14];
  let mut client_keys: BTreeMap<StreamKey, (usize, Vec<u8>)> = BTreeMap::new();
  let mut pending_answers: Vec<(Instant, StreamKey, usize)> = Vec::new();
  let mut last_answer_at = shutdown_at;
  let mut server_closing_at: Option<Instant> = None;
  let mut server_last_call = Duration::from_secs(1);
  let mut buf = Vec::with_capacity(16_384);
  let hard_limit = base_now + Duration::from_secs(60);

  loop {
    let now = net.now();
    // Schedule due requests.
    while next_req < req_times.len() && req_times[next_req].0 <= now {
      let idx = req_times[next_req].1;
      next_req += 1;
      let head = make_req(Method::GET, &format!("https://localhost/g/{idx}"));
      match client.request(
        now,
        cid,
        head,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      ) {
        Ok(k) => {
          client_keys.insert(k, (idx, Vec::new()));
        }
        Err(refused) => {
          assert_eq!(refused.error().retry_class(), RetryClass::Unprocessed);
          outcome[idx] = Some(GoawayReqOutcome::KnownUnprocessed);
        }
      }
    }

    // Trigger server shutdown at its scheduled time.
    if !shutdown_called && now >= shutdown_at {
      shutdown_called = true;
      if let Some(info) = server.info(sid) {
        server_last_call = crate::engine::h3::last_call_duration(info.rtt());
      }
      server.shutdown(now, sid);
    }

    // Send scheduled server answers.
    let mut i = 0;
    while i < pending_answers.len() {
      if pending_answers[i].0 <= now {
        let (_, skey, idx) = pending_answers.swap_remove(i);
        let payload = vec![(idx as u8).wrapping_add(1); 128 + idx * 37];
        if server
          .respond(
            now,
            skey,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(payload.len() as u64),
            false,
          )
          .is_ok()
        {
          let _ = server.send(now, skey, Bytes::from(payload));
          let _ = server.finish(now, skey, None);
        }
        server.release(now, skey);
        last_answer_at = last_answer_at.max(now);
      } else {
        i += 1;
      }
    }

    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    flush_engine(&mut server, sa, &mut net, 10, &mut buf);

    if server_closing_at.is_none() && matches!(server.stage(sid), Stage::Closing | Stage::Closed) {
      server_closing_at = Some(now);
    }

    // Poll server events.
    while let Some(ev) = server.poll_event() {
      match ev {
        Event::Head(skey) => {
          if let Some(req) = server.take_request(skey) {
            let idx: usize = req.head().path()[3..].parse().unwrap();
            handler_seen[idx] = true;
            let work_ms = match next_u64() % 4 {
              0 => 0,
              1 => 5,
              2 => 60,
              _ => 180,
            };
            pending_answers.push((now + Duration::from_millis(work_ms), skey, idx));
          }
        }
        Event::Failed(skey) => {
          pending_answers.retain(|(_, k, _)| *k != skey);
          server.release(now, skey);
        }
        _ => {}
      }
    }

    // Poll client events.
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Head(k) => {
          while let Some(resp) = client.take_response(k) {
            if !resp.is_interim()
              && let Some((idx, mut body)) = client_keys.remove(&k)
            {
              match client.read_body_into(now, k, 64 * 1024, &mut body) {
                Ok(BodyRead::End) => {
                  let expected = vec![(idx as u8).wrapping_add(1); 128 + idx * 37];
                  assert_eq!(body, expected, "seed {seed}: cut or corrupted answer {idx}");
                  outcome[idx] = Some(GoawayReqOutcome::AnsweredWhole);
                  client.release(now, k);
                }
                Ok(BodyRead::More | BodyRead::Wait) => {
                  client_keys.insert(k, (idx, body));
                }
                Err(_) => {
                  client_keys.insert(k, (idx, body));
                }
              }
            }
          }
        }
        Event::Readable(k) => {
          if let Some((idx, mut body)) = client_keys.remove(&k) {
            loop {
              match client.read_body_into(now, k, 64 * 1024, &mut body) {
                Ok(BodyRead::End) => {
                  let expected = vec![(idx as u8).wrapping_add(1); 128 + idx * 37];
                  assert_eq!(body, expected, "seed {seed}: cut or corrupted answer {idx}");
                  outcome[idx] = Some(GoawayReqOutcome::AnsweredWhole);
                  client.release(now, k);
                  break;
                }
                Ok(BodyRead::More) => continue,
                Ok(BodyRead::Wait) => {
                  client_keys.insert(k, (idx, body));
                  break;
                }
                Err(_) => {
                  client_keys.insert(k, (idx, body));
                  break;
                }
              }
            }
          }
        }
        Event::Failed(k) => {
          if let Some((idx, _)) = client_keys.remove(&k) {
            let fail = client.failure(k).expect("failed request has StreamFailure");
            let facts = fail.facts().expect("client failure has Facts");
            let known_unprocessed = !facts.to_quic
              || (matches!(facts.end, End::GoAway) && !facts.answered)
              || (matches!(facts.end, End::StreamReset(c) if c == Code::REQUEST_REJECTED.get())
                && !facts.answered);
            outcome[idx] = Some(if known_unprocessed {
              GoawayReqOutcome::KnownUnprocessed
            } else {
              GoawayReqOutcome::Unknown
            });
          }
          client.release(now, k);
        }
        _ => {}
      }
    }

    if client.is_empty() && server.is_empty() && next_req == req_times.len() && shutdown_called {
      break;
    }

    let next_req_at = req_times.get(next_req).map(|&(t, _)| t);
    let next_shut = (!shutdown_called).then_some(shutdown_at);
    let next_ans = pending_answers.iter().map(|&(t, _, _)| t).min();
    let next_at = [
      net.next(),
      client.poll_timeout(),
      server.poll_timeout(),
      next_req_at,
      next_shut,
      next_ans,
    ]
    .into_iter()
    .flatten()
    .min()
    .expect("two-step shutdown stalled");
    assert!(
      next_at <= hard_limit,
      "seed {seed} (loss={loss_per_mille}): did not finish within 60 s"
    );

    let arrivals = net.advance(next_at);
    for a in &arrivals {
      if a.to() == ca {
        deliver_arrival(&mut client, next_at, a);
      } else if a.to() == sa {
        deliver_arrival(&mut server, next_at, a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= next_at) {
      client.handle_timeout(next_at);
    }
    if server.poll_timeout().is_some_and(|t| t <= next_at) {
      server.handle_timeout(next_at);
    }
  }

  assert_eq!(client.stats().surprises(), 0);
  assert_eq!(server.stats().surprises(), 0);
  assert_eq!(client.stats().streams(), 0);
  assert_eq!(server.stats().streams(), 0);

  let results: Vec<(usize, bool, GoawayReqOutcome)> = (0..14)
    .map(|i| {
      (
        i,
        handler_seen[i],
        outcome[i].expect("every request resolved"),
      )
    })
    .collect();
  let close_gap = server_closing_at
    .unwrap_or(net.now())
    .saturating_duration_since(last_answer_at.max(shutdown_at));
  (results, close_gap, server_last_call)
}

#[test]
fn a_server_goes_in_two_steps() {
  let seeds: u64 = std::env::var("H3_GOAWAY_SEEDS")
    .ok()
    .and_then(|v| v.parse().ok())
    .unwrap_or(1_000);
  let certs = Ed25519Certs::new(fast_provider());
  let c_cfg = make_client_cfg(
    &certs,
    default_test_limits(false),
    Timeouts::client(),
    Some(Duration::from_secs(15)),
  );
  let s_cfg = make_server_cfg(&certs, default_test_limits(true), Timeouts::server());

  // 1. 1,000 seeds without loss: ZERO Unknown, ZERO handler-seen Unprocessed, bounded close time.
  let mut answered_no_loss = 0usize;
  let mut unprocessed_no_loss = 0usize;
  for seed in 0..seeds {
    let (res, close_gap, last_call) = run_goaway_seed(seed, 0, &c_cfg, &s_cfg);
    for (idx, seen, out) in res {
      assert!(
        !(seen && out == GoawayReqOutcome::KnownUnprocessed),
        "no-loss seed {seed}: handler saw req {idx}, yet client got KnownUnprocessed"
      );
      assert_ne!(
        out,
        GoawayReqOutcome::Unknown,
        "no-loss seed {seed}: req {idx} left Unknown without loss"
      );
      match out {
        GoawayReqOutcome::AnsweredWhole => answered_no_loss += 1,
        GoawayReqOutcome::KnownUnprocessed => unprocessed_no_loss += 1,
        GoawayReqOutcome::Unknown => {}
      }
    }
    // Server must close within 2 * last_call after last answer (+ RTT/ack slack for last answer ack).
    let max_wait = last_call.saturating_mul(2) + Duration::from_secs(2);
    assert!(
      close_gap <= max_wait,
      "no-loss seed {seed}: server closed {close_gap:?} after last answer (2*last_call={:?})",
      last_call.saturating_mul(2)
    );
  }
  eprintln!(
    "a_server_goes_in_two_steps (0% loss, {seeds} seeds): answered={answered_no_loss}, unprocessed={unprocessed_no_loss}, unknown=0"
  );

  // 2. 1,000 seeds with 5% loss (50 per mille): <= 1% of seeds leave a request Unknown.
  let mut unknown_seeds = 0u64;
  let mut unknown_reqs = 0usize;
  for seed in 0..seeds {
    let (res, _, _) = run_goaway_seed(seed, 50, &c_cfg, &s_cfg);
    let mut seed_has_unknown = false;
    for (idx, seen, out) in res {
      assert!(
        !(seen && out == GoawayReqOutcome::KnownUnprocessed),
        "5%-loss seed {seed}: handler saw req {idx}, yet client got KnownUnprocessed"
      );
      if out == GoawayReqOutcome::Unknown {
        seed_has_unknown = true;
        unknown_reqs += 1;
      }
    }
    if seed_has_unknown {
      unknown_seeds += 1;
    }
  }
  let pct = (unknown_seeds as f64) * 100.0 / (seeds as f64);
  eprintln!(
    "a_server_goes_in_two_steps (5% loss, {seeds} seeds): unknown_seeds={unknown_seeds}/{seeds} ({pct:.2}%), unknown_reqs={unknown_reqs}"
  );
  assert!(
    unknown_seeds * 100 <= seeds,
    "too many 5%-loss seeds left a request Unknown: {unknown_seeds}/{seeds} ({pct:.2}% > 1%)"
  );
}

// ============================================================================
// 11. goaway_at_every_step
// ============================================================================

#[test]
fn goaway_at_every_step() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // Two-step GOAWAY (2^62 - 4, then 12, then lower 8) + one-step GOAWAY.
  for two_step in [true, false] {
    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(3800 + u64::from(two_step), start);
    let ca = client_addr(260 + usize::from(two_step));
    let mut t = BarePeer::transport_from_limits(Limits::server());
    // Allow 4 open streams so the 5th request sits in the wait queue.
    t.max_concurrent_bidi_streams(VarInt::from_u32(4));
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let (ctrl, _, _) = peer.open_h3_critical(&[]);

    // Open 4 requests (stream IDs 0, 4, 8, 12) + 1 queued request (Waiting).
    let mut keys = Vec::new();
    for i in 0..5 {
      let k = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, &format!("https://localhost/ga/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      keys.push(k);
    }
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| p.opened_bi.len() == 4,
    );
    assert_eq!(client.queued(cid), 1);
    let b0 = peer.opened_bi.pop_front().unwrap(); // id 0: complete BEFORE GOAWAY
    let b1 = peer.opened_bi.pop_front().unwrap(); // id 4: answered in part BEFORE GOAWAY
    let b2 = peer.opened_bi.pop_front().unwrap(); // id 8: in flight; cut by 2nd GOAWAY (id=8)
    let b3 = peer.opened_bi.pop_front().unwrap(); // id 12: in flight; cut by 1st final GOAWAY (id=12)

    // Complete b0 (id 0).
    let mut r0 = encode_response_headers(b"200", Some(4));
    r0.extend_from_slice(&encode_data(b"done"));
    peer.write(b0, &r0).unwrap();
    peer.finish(b0);

    // Partially answer b1 (id 4): head + first half of body.
    let mut r1_part1 = encode_response_headers(b"200", Some(8));
    r1_part1.extend_from_slice(&encode_data(b"part"));
    peer.write(b1, &r1_part1).unwrap();

    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Head(k) if *k == keys[0]))
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Head(k) if *k == keys[1]))
      },
    );
    let _ = client.take_response(keys[0]).unwrap();
    let mut body0 = Vec::new();
    assert_eq!(
      client
        .read_body_into(net.now(), keys[0], 64, &mut body0)
        .unwrap(),
      BodyRead::End
    );
    assert_eq!(body0, b"done");
    let _ = client.take_response(keys[1]).unwrap();
    let mut body1 = Vec::new();
    assert_eq!(
      client
        .read_body_into(net.now(), keys[1], 64, &mut body1)
        .unwrap(),
      BodyRead::Wait
    );
    assert_eq!(body1, b"part");
    evs.clear();

    // First GOAWAY: if two_step, send 2^62 - 4 first -> MUST fail queued request (keys[4]) only,
    // transition stage to Draining, and refuse new requests immediately!
    if two_step {
      peer.write(ctrl, &encode_goaway((1u64 << 62) - 4)).unwrap();
      let dl = net.now() + Duration::from_secs(1);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, _, e| {
          e.iter()
            .any(|ev| matches!(ev, Event::Failed(k) if *k == keys[4]))
        },
      );
      assert_eq!(client.stage(cid), Stage::Draining);
      assert_eq!(client.queued(cid), 0);
      assert_eq!(client.free_streams(cid), 0);
      let f4 = client
        .failure(keys[4])
        .expect("queued req fails on first GOAWAY");
      assert_eq!(f4.error().kind(), ErrorKind::Closed);
      assert_eq!(f4.error().code(), Some(Code::NO_ERROR.get()));
      assert_eq!(f4.error().retry_class(), RetryClass::Unprocessed);
      assert_eq!(f4.facts().unwrap().end, End::GoAway);
      // New request after first GOAWAY is refused immediately!
      let refused = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/after-ga"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap_err();
      assert_eq!(refused.error().kind(), ErrorKind::Closed);
      assert_eq!(refused.error().code(), Some(Code::NO_ERROR.get()));
      assert_eq!(refused.error().retry_class(), RetryClass::Unprocessed);
      // Streams 0, 4, 8, 12 are NOT failed by 2^62 - 4!
      assert!(
        !evs
          .iter()
          .any(|e| matches!(e, Event::Failed(k) if *k != keys[4]))
      );
      evs.clear();
    }

    // Send GOAWAY(12): fails keys[3] (id 12) (and keys[4] if one-step).
    peer.write(ctrl, &encode_goaway(12)).unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == keys[3]))
      },
    );
    assert_eq!(client.stage(cid), Stage::Draining);
    if !two_step {
      let f4 = client
        .failure(keys[4])
        .expect("queued req fails on GOAWAY(12)");
      assert_eq!(f4.facts().unwrap().end, End::GoAway);
      assert_eq!(f4.error().code(), Some(Code::NO_ERROR.get()));
    }
    let f3 = client
      .failure(keys[3])
      .expect("stream 12 fails on GOAWAY(12)");
    assert_eq!(f3.facts().unwrap().end, End::GoAway);
    assert_eq!(f3.error().code(), Some(Code::NO_ERROR.get()));
    let _ = b3;
    evs.clear();

    // Send a second GOAWAY with lower ID (8): fails keys[2] (id 8)!
    peer.write(ctrl, &encode_goaway(8)).unwrap();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == keys[2]))
      },
    );
    let f2 = client
      .failure(keys[2])
      .expect("stream 8 fails on lower GOAWAY(8)");
    assert_eq!(f2.facts().unwrap().end, End::GoAway);
    let _ = b2;
    evs.clear();

    // Connection must STAY Draining while keys[1] (id 4) is still open, and complete keys[1] whole!
    assert_eq!(client.stage(cid), Stage::Draining);
    peer.write(b1, &encode_data(b"2222")).unwrap();
    peer.finish(b1);
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Readable(k) if *k == keys[1]))
      },
    );
    assert_eq!(
      client
        .read_body_into(net.now(), keys[1], 64, &mut body1)
        .unwrap(),
      BodyRead::End
    );
    assert_eq!(
      body1, b"part2222",
      "partial answer below GOAWAY must not be cut"
    );

    for k in keys {
      client.release(net.now(), k);
    }

    // Once its last stream has ended, client MUST close the connection itself with H3_NO_ERROR!
    let dl = net.now() + Duration::from_secs(5);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.is_empty(),
    );
    assert!(
      client.is_empty(),
      "client must close after its last stream ends"
    );
    let closed_err = evs
      .iter()
      .find_map(|e| match e {
        Event::Closed(_, err) => Some(err),
        _ => None,
      })
      .expect("client Closed event");
    assert_eq!(closed_err.kind(), ErrorKind::Closed);
    assert_eq!(closed_err.code(), Some(Code::NO_ERROR.get()));
    assert_clean_engine(&mut client, &[]);
  }
}

// ============================================================================
// 12. no_answer_is_cut_by_our_end (100 answers of 200,000 octets to slow reader)
// ============================================================================

#[test]
fn no_answer_is_cut_by_our_end() {
  const N_ANSWERS: usize = 100;
  const BODY_LEN: usize = 200_000;

  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(270);

  let c_cfg = make_client_cfg(
    &certs,
    default_test_limits(false),
    Timeouts::client().with_drain(Some(Duration::from_secs(120))),
    Some(Duration::from_secs(15)),
  );
  let s_cfg = make_server_cfg(
    &certs,
    default_test_limits(true),
    Timeouts::server().with_drain(Some(Duration::from_secs(120))),
  );
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(3900, start);
  net.set_plan(Plan::new().with_delay(Duration::from_millis(5)..Duration::from_millis(10)));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let mut c_bodies: BTreeMap<StreamKey, (usize, Vec<u8>)> = BTreeMap::new();
  for i in 0..N_ANSWERS {
    let k = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, &format!("https://localhost/big/{i}")),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    c_bodies.insert(k, (i, Vec::with_capacity(BODY_LEN)));
  }

  // Wait for server to accept all 100 requests and start sending 200,000-byte answers.
  let mut s_pending: BTreeMap<StreamKey, (usize, usize)> = BTreeMap::new();
  let mut buf = Vec::with_capacity(16_384);
  let mut shut_called = false;
  let mut completed = 0usize;
  let hard_limit = net.now() + Duration::from_secs(120);

  loop {
    let now = net.now();
    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    flush_engine(&mut server, sa, &mut net, 10, &mut buf);

    while let Some(ev) = server.poll_event() {
      match ev {
        Event::Head(skey) => {
          let req = server.take_request(skey).unwrap();
          let idx: usize = req.head().path()[5..].parse().unwrap();
          server
            .respond(
              now,
              skey,
              &ResponseHead::new(StatusCode::OK),
              BodyLength::Exact(BODY_LEN as u64),
              false,
            )
            .unwrap();
          let mut sent = 0usize;
          let fill = (idx as u8).wrapping_add(1);
          while sent < BODY_LEN {
            let take = (BODY_LEN - sent).min(16 * 1024);
            let more = server
              .send(now, skey, Bytes::from(vec![fill; take]))
              .unwrap();
            sent += take;
            if !more {
              break;
            }
          }
          if sent == BODY_LEN {
            server.finish(now, skey, None).unwrap();
            server.release(now, skey);
          } else {
            s_pending.insert(skey, (idx, sent));
          }
        }
        Event::Writable(skey) => {
          if let Some((idx, mut sent)) = s_pending.remove(&skey) {
            let fill = (idx as u8).wrapping_add(1);
            while sent < BODY_LEN {
              let take = (BODY_LEN - sent).min(16 * 1024);
              let more = server
                .send(now, skey, Bytes::from(vec![fill; take]))
                .unwrap();
              sent += take;
              if !more {
                break;
              }
            }
            if sent == BODY_LEN {
              server.finish(now, skey, None).unwrap();
              server.release(now, skey);
            } else {
              s_pending.insert(skey, (idx, sent));
            }
          }
        }
        Event::Failed(skey) => {
          panic!("server answer must not fail during shutdown: {skey:?}");
        }
        _ => {}
      }
    }

    // Call server.shutdown() as soon as all 100 answers are in flight.
    if !shut_called && server.stats().opened() == N_ANSWERS as u64 {
      shut_called = true;
      server.shutdown(now, sid);
    }

    // Slow reader on client: read at most 16 KiB per stream per turn.
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Head(k) => {
          while let Some(r) = client.take_response(k) {
            assert!(!r.is_interim());
          }
        }
        Event::Failed(k) => {
          let fail = client.failure(k);
          panic!("client answer was cut during server shutdown: {fail:?}");
        }
        _ => {}
      }
    }
    let live_keys: Vec<StreamKey> = c_bodies.keys().copied().collect();
    for k in live_keys {
      if let Some((idx, mut body)) = c_bodies.remove(&k) {
        match client.read_body_into(now, k, 16 * 1024, &mut body) {
          Ok(BodyRead::End) => {
            assert_eq!(body.len(), BODY_LEN, "answer {idx} truncated");
            let fill = (idx as u8).wrapping_add(1);
            assert!(body.iter().all(|&b| b == fill), "answer {idx} corrupted");
            completed += 1;
            client.release(now, k);
          }
          Ok(BodyRead::More | BodyRead::Wait) => {
            c_bodies.insert(k, (idx, body));
          }
          Err(err) => panic!("answer {idx} read error during shutdown: {err:?}"),
        }
      }
    }

    if completed == N_ANSWERS && client.is_empty() && server.is_empty() {
      break;
    }

    let next_at = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
      .expect("no_answer_is_cut_by_our_end stalled");
    assert!(
      next_at <= hard_limit,
      "timed out with {completed}/{N_ANSWERS} completed"
    );
    let arrivals = net.advance(next_at);
    for a in &arrivals {
      if a.to() == ca {
        deliver_arrival(&mut client, next_at, a);
      } else if a.to() == sa {
        deliver_arrival(&mut server, next_at, a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= next_at) {
      client.handle_timeout(next_at);
    }
    if server.poll_timeout().is_some_and(|t| t <= next_at) {
      server.handle_timeout(next_at);
    }
  }

  assert_eq!(completed, N_ANSWERS);
  assert_eq!(client.stats().surprises(), 0);
  assert_eq!(server.stats().surprises(), 0);
  assert_eq!(client.stats().streams(), 0);
  assert_eq!(server.stats().streams(), 0);
}

// ============================================================================
// 13. drain_ends
// ============================================================================

#[test]
fn drain_ends() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(280);
  let drain_dur = Duration::from_secs(5);

  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      default_test_limits(false),
      Timeouts::client().with_drain(Some(drain_dur)),
      Some(Duration::from_secs(15)),
    ),
    false,
    start,
  )
  .unwrap();
  let mut server = Engine::<Server>::new(
    make_server_cfg(
      &certs,
      default_test_limits(true),
      Timeouts::server().with_drain(Some(drain_dur)),
    ),
    ShardId::new(0),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(4100, start);
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/forever"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let dl = net.now() + Duration::from_secs(1);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    dl,
    (&mut ce, &mut se),
    |_, _, _, s_ev| s_ev.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();
  ce.clear();
  se.clear();

  // Server calls shutdown; handler never answers -> drain expires after 5 s with Timeout(Drain).
  let shut_at = net.now();
  server.shutdown(shut_at, sid);
  drive_to_time_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    shut_at + Duration::from_secs(4),
    (&mut ce, &mut se),
    |_, _, _, _| false,
  );
  assert_eq!(server.stage(sid), Stage::Draining);

  drive_to_time_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    shut_at + Duration::from_secs(6),
    (&mut ce, &mut se),
    |_, s, _, _| matches!(s.stage(sid), Stage::Closing | Stage::Closed),
  );
  let sfail = server.failure(skey).expect("server stream fails on drain");
  assert_eq!(sfail.error().kind(), ErrorKind::Timeout(Phase::Drain));
  server.release(net.now(), skey);

  // Client observes PeerClosed(H3_NO_ERROR) because server closed with H3_NO_ERROR.
  let dl = net.now() + Duration::from_secs(2);
  drive_to_time_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    dl,
    (&mut ce, &mut se),
    |_, _, c_ev, _| {
      c_ev
        .iter()
        .any(|e| matches!(e, Event::Failed(k) if *k == key))
    },
  );
  let cfail = client
    .failure(key)
    .expect("client stream fails when server closes");
  assert_eq!(
    cfail.facts().unwrap().end,
    End::PeerClosed(Code::NO_ERROR.get())
  );
  client.release(net.now(), key);

  let dl = net.now() + Duration::from_secs(5);
  drive_to_time_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    dl,
    (&mut ce, &mut se),
    |c, s, _, _| c.is_empty() && s.is_empty(),
  );
  let s_closed = se
    .iter()
    .find_map(|e| match e {
      Event::Closed(_, err) => Some(err),
      _ => None,
    })
    .expect("server Closed");
  assert_eq!(s_closed.kind(), ErrorKind::Timeout(Phase::Drain));
}

// ============================================================================
// 14. shutdown_before_the_handshake_is_over
// ============================================================================

#[test]
fn shutdown_before_the_handshake_is_over() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(290);
  let c_cfg = make_client_cfg(
    &certs,
    default_test_limits(false),
    Timeouts::client(),
    Some(Duration::from_secs(15)),
  );
  let s_cfg = make_server_cfg(&certs, default_test_limits(true), Timeouts::server());

  // Client shutdown during Handshake + second shutdown call (idempotent).
  {
    let mut client = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
    let cid = client.connect(start, sa, SERVER_NAME).unwrap();
    let key = client
      .request(
        start,
        cid,
        make_req(Method::GET, "https://localhost/early-shut"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    assert_eq!(client.stage(cid), Stage::Handshake);

    client.shutdown(start, cid);
    assert_eq!(client.stage(cid), Stage::Closing);
    // Second call does nothing.
    client.shutdown(start, cid);
    assert_eq!(client.stage(cid), Stage::Closing);

    let mut failed = false;
    while let Some(ev) = client.poll_event() {
      if let Event::Failed(k) = ev
        && k == key
      {
        failed = true;
      }
    }
    assert!(failed);
    let fail = client.failure(key).unwrap();
    assert_eq!(fail.error().kind(), ErrorKind::ShutDown);
    assert_eq!(fail.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(fail.facts().unwrap().end, End::Attempt(ErrorKind::ShutDown));
    client.release(start, key);
  }

  // Server shutdown during Handshake + twice.
  {
    let mut client = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
    let _ = client.connect(start, sa, SERVER_NAME).unwrap();
    let mut pkt = Vec::new();
    assert!(client.poll_transmit(start, 1, &mut pkt).is_some());
    server.handle_datagrams(start, &crate::engine::RecvMeta::new(ca), &pkt);
    assert_eq!(server.stats().connections(), 1);
    let sid = ConnId {
      index: 0,
      generation: 0,
    };
    assert_eq!(server.stage(sid), Stage::Handshake);
    server.shutdown(start, sid);
    assert_eq!(server.stage(sid), Stage::Closing);
    server.shutdown(start, sid);
    assert_eq!(server.stage(sid), Stage::Closing);
  }

  // Shutdown after abort does nothing (both roles).
  {
    let mut net = SimNet::new(4200, start);
    let mut client = Engine::<Client>::new(c_cfg.clone(), false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
    let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    client.abort(net.now(), cid, Code::INTERNAL_ERROR);
    client.shutdown(net.now(), cid);
    assert_eq!(client.stage(cid), Stage::Closing);

    server.abort(net.now(), sid, Code::INTERNAL_ERROR);
    server.shutdown(net.now(), sid);
    assert_eq!(server.stage(sid), Stage::Closing);
  }
}

// ============================================================================
// 15. the_facts_are_right
// ============================================================================

#[test]
fn the_facts_are_right() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // Part A: link dies at datagram k, for every k of an exchange, on a new AND on an idle connection.
  for idle_conn in [false, true] {
    for kill_at in 0usize..12 {
      let start = epoch();
      let c_timeouts = Timeouts::client().with_idle(Some(Duration::from_secs(10)));
      let mut client = Engine::<Client>::new(
        make_client_cfg(&certs, default_test_limits(false), c_timeouts, None),
        false,
        start,
      )
      .unwrap();
      let mut net = SimNet::new(
        4300 + (kill_at as u64) + if idle_conn { 100 } else { 0 },
        start,
      );
      let ca = client_addr(300 + kill_at);
      let mut t = BarePeer::transport_from_limits(Limits::server());
      t.max_idle_timeout(Some(
        crate::quic::IdleTimeout::try_from(Duration::from_secs(10)).unwrap(),
      ));
      let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
      let _ = peer.open_h3_critical(&[]);
      let mut evs = Vec::new();
      let dl = net.now() + Duration::from_millis(100);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, _, _| false,
      );

      if idle_conn {
        // Stay completely quiet for 2 s (> 1 s idle threshold, < 10 s QUIC idle timeout).
        let quiet_until = net.now() + Duration::from_secs(2);
        drive_to_time_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          quiet_until,
          &mut evs,
          |_, _, _| false,
        );
      }

      let key = client
        .request(
          net.now(),
          cid,
          make_req(Method::POST, "https://localhost/facts"),
          BodyLength::Exact(8),
          false,
          RequestSettings::default(),
        )
        .unwrap();
      let _ = client
        .send(net.now(), key, Bytes::from(b"12345678".to_vec()))
        .unwrap();
      client.finish(net.now(), key, None).unwrap();

      // Step datagrams one by one, killing the link after `kill_at` delivered datagrams.
      let mut delivered = 0usize;
      let mut link_dead = false;
      let mut peer_sent_resp_head = false;
      let mut client_received_from_peer_after_send = false;
      let mut buf = Vec::with_capacity(16_384);
      let limit = net.now() + Duration::from_secs(25);
      let mut got_failure = None;
      let mut got_whole = false;

      while net.now() < limit && got_failure.is_none() && !got_whole {
        flush_engine(&mut client, ca, &mut net, 1, &mut buf);
        peer.flush(&mut net);

        // Once peer receives the request stream, send partial response (head + 2 bytes, no FIN).
        if !peer_sent_resp_head && !peer.opened_bi.is_empty() {
          let bidi = peer.opened_bi[0];
          if peer.streams.get(&bidi).is_some_and(|s| s.fin) {
            peer_sent_resp_head = true;
            let mut resp = encode_response_headers(b"200", Some(8));
            resp.extend_from_slice(&encode_data(b"ab"));
            peer.write(bidi, &resp).unwrap();
            peer.flush(&mut net);
          }
        }

        while let Some(ev) = client.poll_event() {
          match ev {
            Event::Head(k) if k == key => {
              let _ = client.take_response(k);
              let mut tmp = Vec::new();
              if matches!(
                client.read_body_into(net.now(), k, 64, &mut tmp),
                Ok(BodyRead::End)
              ) {
                got_whole = true;
              }
            }
            Event::Readable(k) if k == key => {
              let mut tmp = Vec::new();
              if matches!(
                client.read_body_into(net.now(), k, 64, &mut tmp),
                Ok(BodyRead::End)
              ) {
                got_whole = true;
              }
            }
            Event::Failed(k) if k == key => {
              got_failure = client.failure(k);
            }
            _ => {}
          }
        }
        if got_failure.is_some() || got_whole {
          break;
        }

        let next_at = [net.next(), client.poll_timeout(), peer.poll_timeout()]
          .into_iter()
          .flatten()
          .min();
        let Some(at) = next_at else {
          break;
        };
        if at > limit {
          break;
        }
        let arrivals = net.advance(at);
        for a in &arrivals {
          if !link_dead && delivered >= kill_at {
            link_dead = true;
            net.set_plan(Plan::new().with_down(true));
          }
          if link_dead {
            continue;
          }
          delivered += 1;
          if a.to() == ca {
            client_received_from_peer_after_send = true;
            deliver_arrival(&mut client, at, a);
          } else if a.to() == peer.local {
            peer.handle_datagram(at, a.from(), a.data());
          }
        }
        if client.poll_timeout().is_some_and(|t| t <= at) {
          client.handle_timeout(at);
        }
        if peer.poll_timeout().is_some_and(|t| t <= at) {
          peer.handle_timeout(at);
        }
      }

      if let Some(fail) = got_failure {
        let facts = fail.facts().expect("client failure has Facts");
        assert_eq!(facts.end, End::IdleTimeout);
        assert!(facts.to_quic);
        assert_eq!(
          facts.was_idle, idle_conn,
          "idle_conn={idle_conn}, kill_at={kill_at}: wrong was_idle"
        );
        assert_eq!(
          facts.heard, client_received_from_peer_after_send,
          "idle_conn={idle_conn}, kill_at={kill_at}: wrong heard"
        );
      }
      client.release(net.now(), key);
    }
  }

  // Part B: `heard` MUST NOT count a peer packet carrying CONNECTION_CLOSE alone!
  // We complete the TLS handshake while stripping coalesced client 1-RTT packets so the peer
  // has received zero 1-RTT packets (`pending_acks` empty in Data space), ensuring `quinn-proto`
  // emits a bare `CONNECTION_CLOSE` with zero bundled `ACK` frames.
  {
    fn strip_short_header(dgram: &[u8]) -> &[u8] {
      fn read_varint(buf: &[u8], pos: &mut usize) -> Option<usize> {
        let first = *buf.get(*pos)?;
        let len = 1usize << (first >> 6);
        let slice = buf.get(*pos..*pos + len)?;
        let mut val = u64::from(first & 0x3f);
        for &b in &slice[1..] {
          val = (val << 8) | u64::from(b);
        }
        *pos += len;
        usize::try_from(val).ok()
      }
      let mut pos = 0usize;
      while pos < dgram.len() {
        let first = dgram[pos];
        if first & 0x80 == 0 {
          // Short Header (1-RTT) starts here — stop before it.
          break;
        }
        let pkt_type = (first >> 4) & 0x03;
        pos += 5; // first byte + 4-byte version
        let dcid_len = *dgram.get(pos).unwrap_or(&0) as usize;
        pos += 1 + dcid_len;
        let scid_len = *dgram.get(pos).unwrap_or(&0) as usize;
        pos += 1 + scid_len;
        if pkt_type == 0 {
          let Some(tok_len) = read_varint(dgram, &mut pos) else {
            break;
          };
          pos += tok_len;
        }
        let Some(payload_len) = read_varint(dgram, &mut pos) else {
          break;
        };
        pos = (pos + payload_len).min(dgram.len());
      }
      &dgram[..pos]
    }

    let start = epoch();
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client(),
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(4350, start);
    let ca = client_addr(350);
    let mut peer = BarePeer::server(
      &certs,
      sa,
      BarePeer::transport_from_limits(Limits::server()),
    );
    let cid = client.connect(net.now(), sa, SERVER_NAME).unwrap();
    let mut buf = Vec::with_capacity(16_384);
    let mut client_connected = false;
    let dl = net.now() + Duration::from_secs(5);
    while net.now() < dl && !(client_connected && peer.connected) {
      flush_engine(&mut client, ca, &mut net, 10, &mut buf);
      peer.flush(&mut net);
      while let Some(ev) = client.poll_event() {
        if matches!(ev, Event::Connected(id) if id == cid) {
          client_connected = true;
        }
      }
      if client_connected && peer.connected {
        break;
      }
      let next_at = [net.next(), client.poll_timeout(), peer.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
      let arrivals = net.advance(next_at);
      for a in &arrivals {
        if a.to() == ca {
          deliver_arrival(&mut client, next_at, a);
        } else if a.to() == peer.local {
          let long_only = strip_short_header(a.data());
          if !long_only.is_empty() {
            peer.handle_datagram(next_at, a.from(), long_only);
          }
        }
      }
      if client.poll_timeout().is_some_and(|t| t <= next_at) {
        client.handle_timeout(next_at);
      }
      if peer.poll_timeout().is_some_and(|t| t <= next_at) {
        peer.handle_timeout(next_at);
      }
    }
    assert!(client_connected && peer.connected);
    // Deliver peer's HANDSHAKE_DONE (1-RTT) to client without giving peer any 1-RTT packet.
    peer.flush(&mut net);
    let hd_dl = net.now() + Duration::from_millis(100);
    while let Some(at) = net.next() {
      if at > hd_dl {
        break;
      }
      let arrivals = net.advance(at);
      for a in &arrivals {
        if a.to() == ca {
          deliver_arrival(&mut client, at, a);
        }
      }
    }
    // Run client's turn now so Step 0 records `last_heard_at` BEFORE the 2 s idle pause.
    while client.poll_event().is_some() {}

    // Advance 2 s quietly so the connection is idle (`was_idle = true`).
    let quiet_until = net.now() + Duration::from_secs(2);
    let _ = net.advance(quiet_until);

    // Client sends request (written to QUIC in poll_transmit), BUT peer has NOT received it;
    // peer sends a bare CONNECTION_CLOSE(0x0100) with zero ACK frames!
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/cc-not-heard"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut c_pkt = Vec::new();
    assert!(client.poll_transmit(net.now(), 10, &mut c_pkt).is_some());
    peer.close_app(net.now(), Code::NO_ERROR.get());
    let mut p_pkt = Vec::new();
    let p_conn = peer.conn.as_mut().unwrap();
    assert!(p_conn.poll_transmit(net.now(), 1, &mut p_pkt).is_some());
    let rx_before = client.get(cid).unwrap().quic.stats().frame_rx;
    client.handle_datagrams(net.now(), &crate::engine::RecvMeta::new(sa), &p_pkt);
    let rx_after = client.get(cid).unwrap().quic.stats().frame_rx;
    assert!(
      rx_after.connection_close > rx_before.connection_close,
      "peer must have delivered CONNECTION_CLOSE"
    );
    assert_eq!(
      rx_after.acks, rx_before.acks,
      "bare CONNECTION_CLOSE test requires no bundled ACK"
    );

    let mut failed = false;
    while let Some(ev) = client.poll_event() {
      if let Event::Failed(k) = ev
        && k == key
      {
        failed = true;
      }
    }
    assert!(failed);
    let fail = client.failure(key).unwrap();
    let facts = fail.facts().unwrap();
    assert_eq!(facts.end, End::PeerClosed(Code::NO_ERROR.get()));
    assert!(facts.to_quic);
    assert!(facts.was_idle);
    assert!(
      !facts.heard,
      "CONNECTION_CLOSE frame must NOT count as heard! facts={facts:?}"
    );
    client.release(net.now(), key);
  }

  // Part C: every `End` variant produced by its real cause.
  {
    let start = epoch();
    let ca = client_addr(360);

    // 1. HeadRefused: peer advertises tiny MAX_FIELD_SECTION_SIZE (0x06 = 64), client queues big head.
    {
      let mut client = Engine::<Client>::new(
        make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
        false,
        start,
      )
      .unwrap();
      let mut net = SimNet::new(4361, start);
      let (mut peer, cid) = connect_client_to_peer(
        &mut net,
        &certs,
        BarePeer::transport_from_limits(Limits::server()),
        &mut client,
        ca,
        sa,
      );
      let _ = peer.open_h3_critical(&[(0x06, 64)]);
      let mut evs = Vec::new();
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |c, _, _| c.get(cid).is_some_and(|conn| conn.peer_settings_received),
      );
      let key = client
        .request(
          net.now(),
          cid,
          make_req_with_pad("https://localhost/hr", 200),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let dl = net.now() + Duration::from_millis(200);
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
      let f = client.failure(key).unwrap();
      assert_eq!(f.facts().unwrap().end, End::HeadRefused);
      assert!(!f.facts().unwrap().to_quic);
      assert_eq!(f.error().kind(), ErrorKind::InvalidMessage);
      client.release(net.now(), key);
    }

    // 2. BodyWrong, OwnReset, StreamReset, AnswerRefused(Head/Protocol), OwnClose, StatelessReset.
    {
      let mut client = Engine::<Client>::new(
        make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
        false,
        start,
      )
      .unwrap();
      let mut net = SimNet::new(4362, start);
      let (mut peer, cid) = connect_client_to_peer(
        &mut net,
        &certs,
        BarePeer::transport_from_limits(Limits::server()),
        &mut client,
        ca,
        sa,
      );
      let _ = peer.open_h3_critical(&[]);
      let mut evs = Vec::new();

      // BodyWrong: announce Content-Length 2, finish with 0 bytes.
      let k_bw = client
        .request(
          net.now(),
          cid,
          make_req(Method::POST, "https://localhost/bw"),
          BodyLength::Exact(2),
          false,
          RequestSettings::default(),
        )
        .unwrap();
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      let _ = peer.opened_bi.pop_front();
      assert!(client.finish(net.now(), k_bw, None).is_err());
      let f_bw = client.failure(k_bw).unwrap();
      assert_eq!(f_bw.facts().unwrap().end, End::BodyWrong);
      assert_eq!(f_bw.error().kind(), ErrorKind::BodySource);
      client.release(net.now(), k_bw);

      // OwnReset: client calls reset(key, code).
      let k_or = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/or"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      let _ = peer.opened_bi.pop_front();
      client.reset(net.now(), k_or, Code::REQUEST_CANCELLED);
      let f_or = client.failure(k_or).unwrap();
      assert_eq!(f_or.facts().unwrap().end, End::OwnReset);
      client.release(net.now(), k_or);

      // StreamReset(code): peer resets stream with H3_REQUEST_REJECTED.
      let k_sr = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/sr"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      let b_sr = peer.opened_bi.pop_front().unwrap();
      peer.reset(b_sr, Code::REQUEST_REJECTED.get());
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, _, e| {
          e.iter()
            .any(|ev| matches!(ev, Event::Failed(k) if *k == k_sr))
        },
      );
      let f_sr = client.failure(k_sr).unwrap();
      assert_eq!(
        f_sr.facts().unwrap().end,
        End::StreamReset(Code::REQUEST_REJECTED.get())
      );
      assert!(!f_sr.facts().unwrap().answered);
      client.release(net.now(), k_sr);

      // AnswerRefused(Refused(Limit::Head)) with `answered == true`.
      let k_hl = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/hl"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      let b_hl = peer.opened_bi.pop_front().unwrap();
      let huge = vec![b'z'; 70_000];
      let big_resp = encode_headers_frame(&encode_qpack_literal_section(&[
        (b":status", b"200"),
        (b"x-huge", &huge),
      ]));
      peer.write(b_hl, &big_resp).unwrap();
      let dl = net.now() + Duration::from_secs(1);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, _, e| {
          e.iter()
            .any(|ev| matches!(ev, Event::Failed(k) if *k == k_hl))
        },
      );
      let f_hl = client.failure(k_hl).unwrap();
      assert_eq!(
        f_hl.facts().unwrap().end,
        End::AnswerRefused(ErrorKind::Refused(Limit::Head))
      );
      assert!(f_hl.facts().unwrap().answered);
      client.release(net.now(), k_hl);

      // OwnClose(Closed): client calls abort after Ready.
      let k_oc = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/oc"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let dl = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      client.abort(net.now(), cid, Code::INTERNAL_ERROR);
      let f_oc = client.failure(k_oc).unwrap();
      assert_eq!(f_oc.facts().unwrap().end, End::OwnClose(ErrorKind::Closed));
      client.release(net.now(), k_oc);
    }

    // 3. StatelessReset + Attempt(Connect) + Transport.
    {
      let secret = [0x99u8; 32];
      let s1_cfg = ServerConfig::new(
        ServerOptions::new(Arc::new(certs.server.clone()))
          .with_limits(default_test_limits(true))
          .with_secret(secret)
          .isolate_panics(false),
      )
      .unwrap();
      let s2_cfg = ServerConfig::new(
        ServerOptions::new(Arc::new(certs.server.clone()))
          .with_limits(default_test_limits(true))
          .with_secret(secret)
          .with_stateless_resets(true)
          .isolate_panics(false),
      )
      .unwrap();
      let mut client = Engine::<Client>::new(
        make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
        false,
        start,
      )
      .unwrap();
      let mut s1 = Engine::<Server>::new(s1_cfg, ShardId::new(0), false, start).unwrap();
      let mut net = SimNet::new(4363, start);
      let (cid, _) = connect_pair(&mut net, &mut client, ca, &mut s1, sa);
      let k_sr = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/stateless"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let mut pkt = Vec::new();
      assert!(client.poll_transmit(net.now(), 1, &mut pkt).is_some());
      let mut s2 = Engine::<Server>::new(s2_cfg, ShardId::new(0), false, net.now()).unwrap();
      s2.handle_datagrams(net.now(), &crate::engine::RecvMeta::new(ca), &pkt);
      let mut reset_pkt = Vec::new();
      assert!(s2.poll_transmit(net.now(), 1, &mut reset_pkt).is_some());
      client.handle_datagrams(net.now(), &crate::engine::RecvMeta::new(sa), &reset_pkt);
      while client.poll_event().is_some() {}
      let f = client.failure(k_sr).unwrap();
      assert_eq!(f.facts().unwrap().end, End::StatelessReset);
      client.release(net.now(), k_sr);

      // Attempt(Connect): unreachable during Handshake.
      let mut c2 = Engine::<Client>::new(
        make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
        false,
        start,
      )
      .unwrap();
      let cid2 = c2.connect(start, sa, SERVER_NAME).unwrap();
      let k_att = c2
        .request(
          start,
          cid2,
          make_req(Method::GET, "https://localhost/att"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      c2.handle_unreachable(start, sa, crate::engine::Unreachable::Icmp);
      let f_att = c2.failure(k_att).unwrap();
      assert_eq!(f_att.facts().unwrap().end, End::Attempt(ErrorKind::Connect));
      c2.release(start, k_att);
    }

    // 4. `answered == true` when response HEADERS is QPACK-blocked while `s.rx == Head`.
    {
      let c_limits = default_test_limits(false)
        .with_qpack(4_096, 4)
        .with_stream_window(64 * 1024)
        .with_connection_window(512 * 1024);
      let mut client = Engine::<Client>::new(
        make_client_cfg(&certs, c_limits, Timeouts::client(), None),
        false,
        start,
      )
      .unwrap();
      let mut net = SimNet::new(4364, start);
      let (mut peer, cid) = connect_client_to_peer(
        &mut net,
        &certs,
        BarePeer::transport_from_limits(Limits::server()),
        &mut client,
        ca,
        sa,
      );
      let _ = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
      let key = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/blocked-ans"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      let mut evs = Vec::new();
      let dl = net.now() + Duration::from_secs(1);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |_, p, _| !p.opened_bi.is_empty(),
      );
      let bidi = peer.opened_bi.pop_front().unwrap();
      let blocked_resp = encode_headers_frame(&encode_qpack_blocked_section(
        4_096,
        1,
        &[(b":status", b"200")],
        &[0],
      ));
      peer.write(bidi, &blocked_resp).unwrap();
      let dl = net.now() + Duration::from_secs(1);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        dl,
        &mut evs,
        |c, _, _| {
          c.get(cid)
            .and_then(|conn| conn.streams.get_checked(key.index, key.generation))
            .is_some_and(|s| s.blocked)
        },
      );
      peer.reset(bidi, Code::REQUEST_REJECTED.get());
      let dl = net.now() + Duration::from_secs(1);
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
      let f = client.failure(key).unwrap();
      assert!(
        f.facts().unwrap().answered,
        "QPACK-blocked response head must count as answered"
      );
      client.release(net.now(), key);
    }

    // 5. `End::Transport` via `classify_lost_end` on transport error after Ready.
    {
      let err = crate::quic::ConnectionError::VersionMismatch;
      assert_eq!(
        crate::engine::classify_lost_end(&err, true, ErrorKind::Protocol),
        End::Transport
      );
      assert_eq!(
        crate::engine::classify_lost_end(&err, false, ErrorKind::Connect),
        End::Attempt(ErrorKind::Connect)
      );
    }
  }
}

// ============================================================================
// 16. a_thousand_exchanges (SimNet 0..20% loss, up to 200 ms delay, any order)
// ============================================================================

#[test]
fn a_thousand_exchanges() {
  const TOTAL: usize = 1_000;
  const WAVE: usize = 25;

  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(400);

  let c_cfg = make_client_cfg(
    &certs,
    default_test_limits(false),
    Timeouts::client()
      .with_response_head(Some(Duration::from_secs(120)))
      .with_body(Some(Duration::from_secs(120)))
      .with_write(Some(Duration::from_secs(120))),
    Some(Duration::from_secs(15)),
  );
  let s_cfg = make_server_cfg(
    &certs,
    default_test_limits(true),
    Timeouts::server()
      .with_body(Some(Duration::from_secs(120)))
      .with_write(Some(Duration::from_secs(120))),
  );
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(2026_3600, start);
  net.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(5)..Duration::from_millis(200))
      .with_loss(80),
  );

  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let mut sent = 0usize;
  let mut done = 0usize;
  let mut prng = Prng::from_seed([0x3bu8; 32]);
  let mut next_u64 = || {
    let mut b = [0u8; 8];
    prng.fill_bytes(&mut b);
    u64::from_le_bytes(b)
  };

  let mut c_bodies: BTreeMap<StreamKey, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
  let mut s_bodies: BTreeMap<StreamKey, Vec<u8>> = BTreeMap::new();
  let mut buf = Vec::with_capacity(16_384);
  let hard_limit = net.now() + Duration::from_secs(600);

  while done < TOTAL {
    let now = net.now();
    // Vary network conditions across waves (0% to 20% loss, up to 200 ms delay, out of order).
    let loss = ((sent / 100) as u16 * 20).min(200);
    net.set_plan(
      Plan::new()
        .with_delay(Duration::from_millis(1)..Duration::from_millis(200))
        .with_loss(loss),
    );

    while sent < TOTAL && c_bodies.len() < WAVE {
      let idx = sent;
      sent += 1;
      let len = match next_u64() % 5 {
        0 => 0,
        1 => 1,
        2 => 512,
        3 => 4_096,
        _ => 12_000,
      };
      let payload: Vec<u8> = (0..len)
        .map(|j| ((idx.wrapping_mul(31).wrapping_add(j)) & 0xff) as u8)
        .collect();
      let head = make_req(Method::POST, &format!("https://localhost/ex/{idx}"));
      let end = payload.is_empty();
      let key = client
        .request(
          now,
          cid,
          head,
          BodyLength::Exact(payload.len() as u64),
          end,
          RequestSettings::default(),
        )
        .unwrap();
      if !end {
        let _ = client.send(now, key, Bytes::from(payload.clone())).unwrap();
        client.finish(now, key, None).unwrap();
      }
      c_bodies.insert(key, (payload, Vec::with_capacity(len)));
    }

    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    flush_engine(&mut server, sa, &mut net, 10, &mut buf);

    while let Some(ev) = server.poll_event() {
      match ev {
        Event::Head(skey) => {
          if let Some(req) = server.take_request(skey) {
            let mut body = Vec::new();
            let res = if req.is_end() {
              Ok(BodyRead::End)
            } else {
              server.read_body_into(now, skey, 64 * 1024, &mut body)
            };
            match res {
              Ok(BodyRead::End) => {
                let len = body.len();
                server
                  .respond(
                    now,
                    skey,
                    &ResponseHead::new(StatusCode::OK),
                    BodyLength::Exact(len as u64),
                    len == 0,
                  )
                  .unwrap();
                if len > 0 {
                  let _ = server.send(now, skey, Bytes::from(body)).unwrap();
                  server.finish(now, skey, None).unwrap();
                }
                server.release(now, skey);
              }
              Ok(BodyRead::More | BodyRead::Wait) => {
                s_bodies.insert(skey, body);
              }
              Err(e) => panic!("server unexpected read error: {e:?}"),
            }
          }
        }
        Event::Readable(skey) => {
          if let Some(mut body) = s_bodies.remove(&skey) {
            loop {
              match server.read_body_into(now, skey, 64 * 1024, &mut body) {
                Ok(BodyRead::End) => {
                  let len = body.len();
                  server
                    .respond(
                      now,
                      skey,
                      &ResponseHead::new(StatusCode::OK),
                      BodyLength::Exact(len as u64),
                      len == 0,
                    )
                    .unwrap();
                  if len > 0 {
                    let _ = server.send(now, skey, Bytes::from(body)).unwrap();
                    server.finish(now, skey, None).unwrap();
                  }
                  server.release(now, skey);
                  break;
                }
                Ok(BodyRead::More) => continue,
                Ok(BodyRead::Wait) => {
                  s_bodies.insert(skey, body);
                  break;
                }
                Err(e) => panic!("server unexpected read error: {e:?}"),
              }
            }
          }
        }
        Event::Failed(skey) => panic!("server stream failed unexpectedly: {skey:?}"),
        _ => {}
      }
    }

    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Head(k) => {
          while let Some(resp) = client.take_response(k) {
            if !resp.is_interim()
              && let Some((expected, mut got)) = c_bodies.remove(&k)
            {
              match client.read_body_into(now, k, 64 * 1024, &mut got) {
                Ok(BodyRead::End) => {
                  assert_eq!(got, expected);
                  client.release(now, k);
                  done += 1;
                }
                Ok(BodyRead::More | BodyRead::Wait) => {
                  c_bodies.insert(k, (expected, got));
                }
                Err(e) => panic!("client read error: {e:?}"),
              }
            }
          }
        }
        Event::Readable(k) => {
          if let Some((expected, mut got)) = c_bodies.remove(&k) {
            loop {
              match client.read_body_into(now, k, 64 * 1024, &mut got) {
                Ok(BodyRead::End) => {
                  assert_eq!(got, expected);
                  client.release(now, k);
                  done += 1;
                  break;
                }
                Ok(BodyRead::More) => continue,
                Ok(BodyRead::Wait) => {
                  c_bodies.insert(k, (expected, got));
                  break;
                }
                Err(e) => panic!("client read error: {e:?}"),
              }
            }
          }
        }
        Event::Failed(k) => {
          let fail = client.failure(k);
          panic!("client exchange failed unexpectedly: {fail:?}");
        }
        _ => {}
      }
    }

    if done == TOTAL {
      break;
    }

    let next_at = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
      .expect("a_thousand_exchanges stalled");
    assert!(next_at <= hard_limit, "timed out at {done}/{TOTAL}");
    let arrivals = net.advance(next_at);
    for a in &arrivals {
      if a.to() == ca {
        deliver_arrival(&mut client, next_at, a);
      } else if a.to() == sa {
        deliver_arrival(&mut server, next_at, a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= next_at) {
      client.handle_timeout(next_at);
    }
    if server.poll_timeout().is_some_and(|t| t <= next_at) {
      server.handle_timeout(next_at);
    }
  }

  // Graceful shutdown so both engines drain completely with nothing left over.
  net.set_plan(Plan::new().with_delay(Duration::from_millis(5)..Duration::from_millis(10)));
  server.shutdown(net.now(), sid);
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let dl = net.now() + Duration::from_secs(40);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    dl,
    (&mut ce, &mut se),
    |c, s, _, _| c.is_empty() && s.is_empty(),
  );
  assert_eq!(client.stats().connections(), 0);
  assert_eq!(
    server.stats().connections(),
    0,
    "server did not drain within 40 s (stage={:?}, streams={})",
    server.stage(sid),
    server.stats().streams()
  );
  assert_eq!(client.stats().streams(), 0);
  assert_eq!(server.stats().streams(), 0);
  assert_eq!(client.stats().queued(), 0);
  assert_eq!(server.stats().queued(), 0);
  assert_eq!(client.stats().surprises(), 0);
  assert_eq!(server.stats().surprises(), 0);
}

// ============================================================================
// 17. one_hour_mixed_readers_leaves_nothing_open
// ============================================================================

#[test]
fn one_hour_mixed_readers_leaves_nothing_open() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(410);

  let c_limits = default_test_limits(false)
    .with_stream_window(32 * 1024)
    .with_connection_window(256 * 1024);
  let s_limits = default_test_limits(true)
    .with_stream_window(32 * 1024)
    .with_connection_window(256 * 1024);
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      c_limits,
      Timeouts::client().with_idle(None),
      Some(Duration::from_secs(15)),
    ),
    false,
    start,
  )
  .unwrap();
  let mut server = Engine::<Server>::new(
    make_server_cfg(&certs, s_limits, Timeouts::server().with_idle(None)),
    ShardId::new(0),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(4500, start);
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  // Over 1 simulated hour (3,600 s), run waves of:
  // - slow reader (reads 4 KiB every 10 s until complete),
  // - stopped reader (stops reading mid-answer -> server write clock resets it),
  // - absent reader (sends POST without finishing -> server BodyLate fires -> server resets).
  let end_hour = net.now() + Duration::from_secs(3_600);
  let mut next_wave = net.now();
  let mut slow_keys: BTreeMap<StreamKey, Vec<u8>> = BTreeMap::new();
  let mut stopped_keys: Vec<StreamKey> = Vec::new();
  let mut absent_keys: Vec<StreamKey> = Vec::new();
  let mut s_sending: BTreeMap<StreamKey, usize> = BTreeMap::new();
  let mut buf = Vec::with_capacity(16_384);

  while net.now() < end_hour {
    let now = net.now();
    if now >= next_wave && now + Duration::from_secs(120) < end_hour {
      next_wave = now + Duration::from_secs(180);

      let k_slow = client
        .request(
          now,
          cid,
          make_req(Method::GET, "https://localhost/mix-slow"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      slow_keys.insert(k_slow, Vec::new());

      let k_stop = client
        .request(
          now,
          cid,
          make_req(Method::GET, "https://localhost/mix-stop"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      stopped_keys.push(k_stop);

      let k_abs = client
        .request(
          now,
          cid,
          make_req(Method::POST, "https://localhost/mix-abs"),
          BodyLength::Unknown,
          false,
          RequestSettings::default(),
        )
        .unwrap();
      absent_keys.push(k_abs);
    }

    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    flush_engine(&mut server, sa, &mut net, 10, &mut buf);

    while let Some(ev) = server.poll_event() {
      match ev {
        Event::Head(skey) => {
          let req = server.take_request(skey).unwrap();
          match req.head().path() {
            "/mix-slow" => {
              let payload = Bytes::from(vec![0x10u8; 24 * 1024]);
              server
                .respond(
                  now,
                  skey,
                  &ResponseHead::new(StatusCode::OK),
                  BodyLength::Exact(payload.len() as u64),
                  false,
                )
                .unwrap();
              let _ = server.send(now, skey, payload).unwrap();
              server.finish(now, skey, None).unwrap();
              server.release(now, skey);
            }
            "/mix-stop" => {
              server
                .respond(
                  now,
                  skey,
                  &ResponseHead::new(StatusCode::OK),
                  BodyLength::Exact(128 * 1024),
                  false,
                )
                .unwrap();
              let mut sent = 0usize;
              while sent < 128 * 1024 {
                let more = server
                  .send(now, skey, Bytes::from(vec![0x20u8; 16 * 1024]))
                  .unwrap();
                sent += 16 * 1024;
                if !more {
                  break;
                }
              }
              if sent < 128 * 1024 {
                s_sending.insert(skey, sent);
              }
            }
            _ => {
              // Absent client body: wait for BodyLate, then reset & release.
            }
          }
        }
        Event::Writable(skey) => {
          if let Some(mut sent) = s_sending.remove(&skey) {
            while sent < 128 * 1024 {
              let Ok(more) = server.send(now, skey, Bytes::from(vec![0x20u8; 16 * 1024])) else {
                break;
              };
              sent += 16 * 1024;
              if !more {
                break;
              }
            }
            if sent < 128 * 1024 {
              s_sending.insert(skey, sent);
            } else {
              let _ = server.finish(now, skey, None);
              server.release(now, skey);
            }
          }
        }
        Event::BodyLate(skey) => {
          server.reset(now, skey, Code::REQUEST_CANCELLED);
          server.release(now, skey);
        }
        Event::Failed(skey) => {
          s_sending.remove(&skey);
          server.release(now, skey);
        }
        _ => {}
      }
    }

    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Head(k) => {
          let _ = client.take_response(k);
        }
        Event::Failed(k) => {
          let _ = client.failure(k);
          slow_keys.remove(&k);
          stopped_keys.retain(|&x| x != k);
          absent_keys.retain(|&x| x != k);
          client.release(now, k);
        }
        _ => {}
      }
    }

    // Slow reader drains 4 KiB per tick.
    let skeys: Vec<StreamKey> = slow_keys.keys().copied().collect();
    for k in skeys {
      if let Some(mut body) = slow_keys.remove(&k) {
        match client.read_body_into(now, k, 4 * 1024, &mut body) {
          Ok(BodyRead::End) => {
            assert_eq!(body.len(), 24 * 1024);
            client.release(now, k);
          }
          Ok(BodyRead::More | BodyRead::Wait) => {
            slow_keys.insert(k, body);
          }
          Err(_) => {
            client.release(now, k);
          }
        }
      }
    }

    let step_cap = (now + Duration::from_secs(10)).min(end_hour);
    let next_at = [
      net.next(),
      client.poll_timeout(),
      server.poll_timeout(),
      Some(step_cap),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap();
    let arrivals = net.advance(next_at);
    for a in &arrivals {
      if a.to() == ca {
        deliver_arrival(&mut client, next_at, a);
      } else if a.to() == sa {
        deliver_arrival(&mut server, next_at, a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= next_at) {
      client.handle_timeout(next_at);
    }
    if server.poll_timeout().is_some_and(|t| t <= next_at) {
      server.handle_timeout(next_at);
    }
  }

  // Graceful shutdown at the end of the hour: every open counter must reach 0!
  server.shutdown(net.now(), sid);
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let dl = net.now() + Duration::from_secs(40);
  drive_to_time_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    dl,
    (&mut ce, &mut se),
    |c, s, _, _| c.is_empty() && s.is_empty(),
  );

  // Release any leftover client keys if shutdown cancelled them.
  for k in slow_keys.into_keys().chain(stopped_keys).chain(absent_keys) {
    client.release(net.now(), k);
  }
  while client.poll_event().is_some() {}
  while server.poll_event().is_some() {}

  assert_eq!(client.stats().connections(), 0);
  assert_eq!(server.stats().connections(), 0);
  assert_eq!(client.stats().streams(), 0);
  assert_eq!(server.stats().streams(), 0);
  assert_eq!(client.stats().queued(), 0);
  assert_eq!(server.stats().queued(), 0);
  assert_eq!(client.stats().surprises(), 0);
  assert_eq!(server.stats().surprises(), 0);
  assert!(client.is_empty());
  assert!(server.is_empty());
}

#[test]
fn blocked_control_stream_does_not_discard_goaway_on_shutdown() {
  let start2 = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(250);

  // Small 4-byte uni receive window so server SETTINGS exhausts the control stream window,
  // blocking subsequent GOAWAY frames until the peer reads the control stream.
  let mut server2 = Engine::<Server>::new(
    make_server_cfg(
      &certs,
      default_test_limits(true),
      Timeouts::server().with_drain(Some(Duration::from_secs(30))),
    ),
    ShardId::new(0),
    false,
    start2,
  )
  .unwrap();
  let mut t2 = BarePeer::transport_from_limits(Limits::client());
  t2.max_idle_timeout(None);
  t2.stream_receive_window(VarInt::from_u32(4));
  let mut net2 = SimNet::new(9202, start2);
  let (mut peer2, sid2) = connect_peer_to_server(&mut net2, &certs, t2, &mut server2, sa, ca);
  peer2.auto_read = false;
  let _ = peer2.open_h3_critical(&[]);
  let mut evs2 = Vec::new();
  let dl = net2.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net2,
    (&mut server2, sa),
    &mut peer2,
    dl,
    &mut evs2,
    |_, _, _| false,
  );
  let shut_at = net2.now();
  server2.shutdown(shut_at, sid2);
  let _ = server2.poll_timeout();
  assert!(
    server2.get(sid2).unwrap().critical[0].queued > 0,
    "announcement GOAWAY must remain partially queued behind 4-byte control window"
  );
  assert!(
    server2.get(sid2).unwrap().clk_last_call.is_none(),
    "last_call must wait until QUIC accepts the queued GOAWAY"
  );
  // Advance 5 seconds (> 2 * max last_call = 2 s): server must NOT close while GOAWAY is unsent.
  drive_to_time_with_peer(
    &mut net2,
    (&mut server2, sa),
    &mut peer2,
    shut_at + Duration::from_secs(5),
    &mut evs2,
    |_, _, _| false,
  );
  assert_eq!(server2.stage(sid2), Stage::Draining);
  assert!(server2.get(sid2).unwrap().critical[0].queued > 0);

  // Now peer reads control stream: both GOAWAY frames go out and server closes cleanly after last_call.
  peer2.auto_read = true;
  let uni_ids: Vec<StreamId> = peer2.opened_uni.iter().copied().collect();
  for id in uni_ids {
    peer2.drain_stream(id);
  }
  drive_to_time_with_peer(
    &mut net2,
    (&mut server2, sa),
    &mut peer2,
    shut_at + Duration::from_secs(10),
    &mut evs2,
    |s, _, _| s.is_empty(),
  );
  assert!(server2.is_empty(), "server must close once GOAWAYs finish");
  // Control stream payload starts with stream type 0x00 and ends with two GOAWAY (0x07) frames.
  let ctrl_bytes = peer2
    .streams
    .values()
    .find(|ps| ps.recv.first() == Some(&0x00))
    .expect("peer must receive server control stream")
    .recv
    .as_slice();
  let goaway_markers = ctrl_bytes
    .windows(2)
    .filter(|w| *w == [0x07, 0x08] || *w == [0x07, 0x01])
    .count();
  assert!(
    goaway_markers >= 2,
    "peer must receive both GOAWAY frames before server closes (got {ctrl_bytes:?})"
  );
}

#[test]
fn critical_stream_cap_enforced_before_serve() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(251);

  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  t.stream_receive_window(VarInt::from_u32(16));
  let mut net = SimNet::new(9203, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  peer.auto_read = false;
  let _ = peer.open_h3_critical(&[]);
  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/prio-cap"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );

  // Repeated set_priority without polling must hit H3_EXCESSIVE_LOAD without exceeding 64 KiB.
  let mut closed_early = false;
  for i in 0..20_000u32 {
    let prio = http_semantics::priority::Priority::new((i % 8) as u8, i % 2 == 0).unwrap();
    client.set_priority(net.now(), key, prio);
    if let Some(conn) = client.get(cid) {
      assert!(
        conn.critical[0].queued <= crate::engine::stream::CRITICAL_LIMIT,
        "critical queue exceeded 64 KiB: {}",
        conn.critical[0].queued
      );
      if conn.stage == Stage::Closing {
        closed_early = true;
        break;
      }
    } else {
      closed_early = true;
      break;
    }
  }
  assert!(
    closed_early,
    "blocked control stream must close with H3_EXCESSIVE_LOAD before exceeding 64 KiB"
  );
  let fail = client.failure(key).expect("stream failed on overflow");
  assert_eq!(fail.error().kind(), ErrorKind::Protocol);
  client.release(net.now(), key);
}

#[test]
fn body_late_stays_latched_across_non_payload_framing() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(252);

  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      default_test_limits(false),
      Timeouts::client().with_body(Some(Duration::from_secs(10))),
      Some(Duration::from_secs(5)),
    ),
    false,
    start,
  )
  .unwrap();
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  let mut net = SimNet::new(9204, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);

  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/body-latch"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();
  peer
    .write(bidi, &encode_response_headers(b"200", None))
    .unwrap();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
  );
  let _ = client.take_response(key).unwrap();
  let mut buf = Vec::new();
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut buf).unwrap(),
    BodyRead::Wait
  );
  evs.clear();

  // First BodyLate fires after 10 s.
  let t0 = net.now();
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(11),
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
    },
  );
  assert_eq!(
    evs
      .iter()
      .filter(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
      .count(),
    1
  );
  evs.clear();

  // Peer sends ONLY the DATA frame type + length (1-byte payload not sent yet): 0 body octets.
  peer.write(bidi, &[0x00, 0x01]).unwrap();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key))
    },
  );
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut buf).unwrap(),
    BodyRead::Wait
  );
  assert!(buf.is_empty());
  evs.clear();

  // Advance 25 s without wait_longer or any payload byte: BodyLate must NOT fire again.
  let t1 = net.now();
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t1 + Duration::from_secs(25),
    &mut evs,
    |_, _, _| false,
  );
  assert!(
    !evs
      .iter()
      .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key)),
    "BodyLate must not fire again after non-payload framing bytes"
  );

  // Now deliver 1 actual body octet -> rearms the body clock -> fires BodyLate after 10 s.
  peer.write(bidi, b"x").unwrap();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key))
    },
  );
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut buf).unwrap(),
    BodyRead::Wait
  );
  assert_eq!(buf, b"x");
  evs.clear();

  let t2 = net.now();
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t2 + Duration::from_secs(11),
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
    },
  );
  assert_eq!(
    evs
      .iter()
      .filter(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
      .count(),
    1
  );
  client.release(net.now(), key);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn peer_goaway_cancels_excluded_stream_with_live_send_half() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(253);

  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  let mut net = SimNet::new(9205, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let (ctrl, _, _) = peer.open_h3_critical(&[]);

  // Open a kept stream (ID 0) first so the client stays in Draining when GOAWAY(bidi) arrives
  // and transmits RESET_STREAM(H3_REQUEST_CANCELLED) on `bidi` rather than closing immediately.
  let k_keep = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/goaway-keep"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/goaway-live-tx"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.len() >= 2,
  );
  let _bidi_keep = peer.opened_bi.pop_front().unwrap();
  let bidi = peer.opened_bi.pop_front().unwrap();
  // Peer finishes the response half early while client's upload remains open.
  peer
    .write(bidi, &encode_response_headers(b"200", Some(0)))
    .unwrap();
  peer.finish(bidi);
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
  );
  let _ = client.take_response(key).unwrap();
  let mut out = Vec::new();
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut out).unwrap(),
    BodyRead::End
  );
  evs.clear();

  // Now peer sends GOAWAY excluding `bidi` while `k_keep` remains open.
  peer.write(ctrl, &encode_goaway(u64::from(bidi))).unwrap();
  let dl = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Stopped(k) if *k == key))
        && p.streams.get(&bidi).and_then(|ps| ps.reset_code).is_some()
    },
  );
  assert!(
    evs
      .iter()
      .any(|ev| matches!(ev, Event::Stopped(k) if *k == key))
  );
  assert_eq!(
    peer.streams.get(&bidi).and_then(|ps| ps.reset_code),
    Some(Code::REQUEST_CANCELLED.get())
  );
  // Prior RxState::End is preserved, and releasing both streams lets the draining connection close.
  assert_eq!(
    client
      .get(cid)
      .unwrap()
      .streams
      .get_checked(key.index, key.generation)
      .unwrap()
      .rx,
    RxState::End
  );
  client.release(net.now(), key);
  client.release(net.now(), k_keep);
  let dl = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, _, _| c.is_empty(),
  );
  assert!(client.is_empty());
}

#[test]
fn deferred_poll_preserves_ingress_heard_timestamp() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(254);

  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  let mut net = SimNet::new(9206, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );

  // Trigger a peer packet (PING -> ACK/PING) and deliver it via handle_datagrams at `t_recv`
  // WITHOUT polling the client until 2 seconds later.
  if let Some(c) = peer.conn.as_mut() {
    c.ping();
  }
  peer.flush(&mut net);
  let mut delivered_at = None;
  while let Some(at) = net.next() {
    let arrivals = net.advance(at);
    for a in &arrivals {
      if a.to() == ca {
        deliver_arrival(&mut client, at, a);
        delivered_at = Some(at);
      }
    }
    if delivered_at.is_some() {
      break;
    }
  }
  let t_recv = delivered_at.expect("peer ping datagram delivered to client");

  // Two seconds of complete silence before the application opens a request and polls.
  let t_req = t_recv + Duration::from_secs(2);
  let _ = net.advance(t_req);
  let key = client
    .request(
      t_req,
      cid,
      make_req(Method::GET, "https://localhost/deferred-idle"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut tx_buf = Vec::new();
  let _ = client.poll_transmit(t_req, 10, &mut tx_buf);
  let st = client
    .get(cid)
    .unwrap()
    .streams
    .get_checked(key.index, key.generation)
    .unwrap();
  assert!(
    st.to_quic,
    "first request octet must have been handed to QUIC"
  );
  assert!(
    st.was_idle,
    "deferred poll 2 s behind ingress datagram must record was_idle = true"
  );
  client.release(t_req, key);
  assert_clean_engine(&mut client, &[cid]);
}

fn run_small_neighbour_case(
  seed: u64,
  small_urgency: u8,
  shut_count: usize,
  faults: PlantedMistakes,
) -> Result<(), String> {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(260 + seed as usize);

  let s_limits = default_test_limits(true)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024)
    .with_send_window(512 * 1024);
  let mut server = Engine::<Server>::new(
    make_server_cfg(&certs, s_limits, Timeouts::server().with_idle(None)),
    ShardId::new(0),
    false,
    start,
  )
  .unwrap();
  server.test_set_faults(faults);

  let mut t = BarePeer::transport_from_limits(Limits::client());
  t.max_idle_timeout(None);
  t.stream_receive_window(VarInt::from_u32(16 * 1024));
  t.receive_window(VarInt::from_u32(512 * 1024));
  let mut net = SimNet::new(9300 + seed, start);
  let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
  peer.auto_read = false;
  let _ = peer.open_h3_critical(&[]);

  let b_small = peer.open_bi().unwrap();
  let prio_small = format!("u={small_urgency}, i");
  let req_small = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/small"),
    (b"priority", prio_small.as_bytes()),
  ]));
  peer.write(b_small, &req_small).unwrap();
  peer.finish(b_small);

  for i in 0..shut_count {
    let b_shut = peer.open_bi().unwrap();
    let path = format!("/shut/{i}");
    let req_shut = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", path.as_bytes()),
      (b"priority", b"u=3, i"),
    ]));
    peer.write(b_shut, &req_shut).unwrap();
    peer.finish(b_shut);
  }

  let mut evs = Vec::new();
  let total_streams = 1 + shut_count;
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().filter(|ev| matches!(ev, Event::Head(_))).count() == total_streams,
  );
  let mut k_small = None;
  let mut k_shuts = Vec::new();
  for ev in &evs {
    if let Event::Head(k) = *ev {
      let req = server.take_request(k).unwrap();
      if req.head().path() == "/small" {
        k_small = Some(k);
      } else {
        k_shuts.push(k);
      }
    }
  }
  let k_small = k_small.expect("small stream head");
  assert_eq!(k_shuts.len(), shut_count);

  let small_chunk = Bytes::from(vec![0x61u8; 4 * 1024]);
  let shut_chunk = Bytes::from(vec![0x62u8; 16 * 1024]);

  server
    .respond(
      net.now(),
      k_small,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    )
    .unwrap();
  let _ = server
    .send(net.now(), k_small, small_chunk.clone())
    .unwrap();

  for &k in &k_shuts {
    server
      .respond(
        net.now(),
        k,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .unwrap();
    // Fill past the 32 KiB peer stream window so each shut stream stays refused on its own window.
    for _ in 0..4 {
      if !server.send(net.now(), k, shut_chunk.clone()).unwrap() {
        break;
      }
    }
  }

  // Let initial frames land and drain ONLY b_small.
  let dl = net.now() + Duration::from_millis(200);
  drive_to_time_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  peer.drain_stream(b_small);
  evs.clear();

  // Every 10 s for 45 s, send 4 KiB on the small neighbour (which empties every time) and drain
  // ONLY b_small. Every shut stream must fail with Timeout(Write) within 40 s.
  let t0 = net.now();
  let mut failed_shuts = Vec::new();
  for step in 1..=5u64 {
    let at = t0 + Duration::from_secs(step * 10 - 2);
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      at,
      &mut evs,
      |_, _, _| false,
    );
    let _ = server.send(net.now(), k_small, small_chunk.clone());
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      at + Duration::from_millis(200),
      &mut evs,
      |_, _, _| false,
    );
    peer.drain_stream(b_small);
    for ev in evs.drain(..) {
      if let Event::Failed(k) = ev {
        if k == k_small {
          return Err("small neighbour must not fail".to_owned());
        }
        if k_shuts.contains(&k) && !failed_shuts.contains(&k) {
          failed_shuts.push(k);
        }
      }
    }
    if failed_shuts.len() == shut_count {
      break;
    }
  }

  if failed_shuts.len() != shut_count {
    return Err(format!(
      "expected all {shut_count} shut stream(s) to reset (u_small={small_urgency}), got {}",
      failed_shuts.len()
    ));
  }
  for &k in &k_shuts {
    let fail = server
      .failure(k)
      .ok_or_else(|| "missing failure on shut stream".to_owned())?;
    if fail.error().kind() != ErrorKind::Timeout(Phase::Write) {
      return Err(format!(
        "expected Timeout(Write), got {:?}",
        fail.error().kind()
      ));
    }
    server.release(net.now(), k);
  }
  server.finish(net.now(), k_small, None).unwrap();
  peer.auto_read = true;
  peer.drain_stream(b_small);
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.streams.get(&b_small).is_some_and(|s| s.fin),
  );
  server.release(net.now(), k_small);
  assert_clean_engine(&mut server, &[sid]);
  Ok(())
}

#[test]
fn a_small_neighbour_excuses_nobody() {
  // Small neighbour above (u=1), beside (u=3), below (u=5), and two shut streams behind u=1.
  run_small_neighbour_case(1, 1, 1, PlantedMistakes::default()).unwrap();
  run_small_neighbour_case(2, 3, 1, PlantedMistakes::default()).unwrap();
  run_small_neighbour_case(3, 5, 1, PlantedMistakes::default()).unwrap();
  run_small_neighbour_case(4, 1, 2, PlantedMistakes::default()).unwrap();
}

#[test]
fn write_clock_planted_faults_are_caught() {
  let excuse_err = run_small_neighbour_case(
    11,
    1,
    1,
    PlantedMistakes {
      write_excuse_despite_room: true,
      ..Default::default()
    },
  );
  assert!(
    excuse_err.is_err(),
    "excusing in spite of `room` must turn a_small_neighbour_excuses_nobody red"
  );

  let never_err = run_waiting_for_a_turn(
    Duration::from_secs(60),
    PlantedMistakes {
      write_never_excuse: true,
      ..Default::default()
    },
  );
  assert!(
    never_err.is_err(),
    "never excusing must turn waiting_for_a_turn_is_no_fault red"
  );

  let crit_err = run_critical_stream_excuse(
    Duration::from_secs(60),
    PlantedMistakes {
      write_ignore_critical_givers: true,
      ..Default::default()
    },
  );
  assert!(
    crit_err.is_err(),
    "ignoring critical-stream givers must turn critical_stream_progress_excuses_connection_blocked_request red"
  );
}

#[test]
fn framing_only_reads_do_not_postpone_first_body_late() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(270);

  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      default_test_limits(false),
      Timeouts::client()
        .with_idle(None)
        .with_body(Some(Duration::from_secs(10))),
      None,
    ),
    false,
    start,
  )
  .unwrap();
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  let mut net = SimNet::new(9401, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);

  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/empty-data-body-late"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();
  peer
    .write(bidi, &encode_response_headers(b"200", None))
    .unwrap();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
  );
  let _ = client.take_response(key).unwrap();
  let mut buf = Vec::new();
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut buf).unwrap(),
    BodyRead::Wait
  );
  evs.clear();

  // Send an empty DATA frame (0 payload bytes) at +6 s and read immediately: must NOT postpone
  // the first BodyLate past the original 10 s deadline.
  let t0 = net.now();
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(6),
    &mut evs,
    |_, _, _| false,
  );
  peer.write(bidi, &[0x00, 0x00]).unwrap();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key))
    },
  );
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut buf).unwrap(),
    BodyRead::Wait
  );
  assert!(buf.is_empty());

  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(11),
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
    },
  );
  assert_eq!(
    evs
      .iter()
      .filter(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
      .count(),
    1,
    "empty DATA frame must not postpone first BodyLate"
  );
  client.release(net.now(), key);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn sequential_follower_is_excused_while_predecessor_streams() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(271);

  let s_limits = default_test_limits(true)
    .with_stream_window(64 * 1024)
    .with_connection_window(128 * 1024)
    .with_send_window(32 * 1024);
  let mut server = Engine::<Server>::new(
    make_server_cfg(&certs, s_limits, Timeouts::server().with_idle(None)),
    ShardId::new(0),
    false,
    start,
  )
  .unwrap();

  let mut t = BarePeer::transport_from_limits(Limits::client());
  t.max_idle_timeout(None);
  t.stream_receive_window(VarInt::from_u32(64 * 1024));
  t.receive_window(VarInt::from_u32(64 * 1024));
  let mut net = SimNet::new(9402, start);
  let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, t, &mut server, sa, ca);
  peer.auto_read = false;
  let _ = peer.open_h3_critical(&[]);

  // Two non-incremental requests at the same urgency (u=3, non-incremental -> seq[3]).
  let b0 = peer.open_bi().unwrap();
  let b1 = peer.open_bi().unwrap();
  for (b, path) in [(b0, b"/seq0".as_slice()), (b1, b"/seq1".as_slice())] {
    let hdr = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"GET"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", path),
      (b"priority", b"u=3"),
    ]));
    peer.write(b, &hdr).unwrap();
    peer.finish(b);
  }

  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().filter(|ev| matches!(ev, Event::Head(_))).count() == 2,
  );
  let mut k0 = None;
  let mut k1 = None;
  for ev in &evs {
    if let Event::Head(k) = *ev {
      let req = server.take_request(k).unwrap();
      if req.head().path() == "/seq0" {
        k0 = Some(k);
      } else {
        k1 = Some(k);
      }
    }
  }
  let (k0, k1) = (k0.unwrap(), k1.unwrap());
  let chunk = Bytes::from(vec![0x77u8; 16 * 1024]);
  for k in [k0, k1] {
    server
      .respond(
        net.now(),
        k,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .unwrap();
    while server.send(net.now(), k, chunk.clone()).unwrap() {}
  }
  evs.clear();

  // Stream b0 for 45 s (> 30 s write timeout) while b1 waits behind it in seq[3].
  let end_at = net.now() + Duration::from_secs(45);
  while net.now() < end_at {
    let next_step = (net.now() + Duration::from_secs(2)).min(end_at);
    peer.drain_stream(b0);
    drive_to_time_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      next_step,
      &mut evs,
      |_, _, _| false,
    );
    for ev in evs.drain(..) {
      match ev {
        Event::Writable(k) if k == k0 => {
          while server.send(net.now(), k0, chunk.clone()).unwrap() {}
        }
        Event::Failed(k) => {
          panic!("sequential follower must not expire while predecessor streams: {k:?}");
        }
        _ => {}
      }
    }
  }

  // Finish both and confirm b1 completes cleanly.
  server.finish(net.now(), k0, None).unwrap();
  server.finish(net.now(), k1, None).unwrap();
  peer.auto_read = true;
  peer.drain_stream(b0);
  peer.drain_stream(b1);
  let dl = net.now() + Duration::from_secs(5);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| {
      p.streams.get(&b0).is_some_and(|s| s.fin) && p.streams.get(&b1).is_some_and(|s| s.fin)
    },
  );
  assert!(peer.streams.get(&b1).unwrap().fin);
  server.release(net.now(), k0);
  server.release(net.now(), k1);
  assert_clean_engine(&mut server, &[sid]);
}

#[test]
fn abort_clears_queued_body_late_before_failed() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(272);

  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      default_test_limits(false),
      Timeouts::client()
        .with_idle(None)
        .with_body(Some(Duration::from_secs(10))),
      None,
    ),
    false,
    start,
  )
  .unwrap();
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  let mut net = SimNet::new(9403, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);

  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/abort-body-late"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();
  peer
    .write(bidi, &encode_response_headers(b"200", None))
    .unwrap();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
  );
  let _ = client.take_response(key).unwrap();
  let mut buf = Vec::new();
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut buf).unwrap(),
    BodyRead::Wait
  );
  while client.poll_event().is_some() {}

  // Trigger BodyLate via handle_timeout, then abort BEFORE polling events.
  let fire_at = net.now() + Duration::from_secs(11);
  client.handle_timeout(fire_at);
  client.abort(fire_at, cid, Code::NO_ERROR);

  let mut after = Vec::new();
  while let Some(ev) = client.poll_event() {
    after.push(ev);
  }
  assert!(
    !after
      .iter()
      .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key)),
    "abort must clear stale queued BodyLate before delivering Failed (got {after:?})"
  );
  assert!(
    after
      .iter()
      .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
  );
  client.release(fire_at, key);
}

#[test]
fn lowering_max_body_after_fin_does_not_promote_extra_retry() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(273);

  let mut client = Engine::<Client>::new(
    make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
    false,
    start,
  )
  .unwrap();
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  t.max_concurrent_bidi_streams(VarInt::from_u32(2));
  let mut net = SimNet::new(9404, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);

  // Open k1 and k2 (consuming both stream slots).
  let k1 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/retry-k1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let k2 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/retry-k2"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.len() >= 2,
  );
  let b1 = peer.opened_bi.pop_front().unwrap();
  let b2 = peer.opened_bi.pop_front().unwrap();

  // Queue two after_refusal retries (r1, r2) behind k1 and k2.
  let r1 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/retry-r1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_after_refusal(true),
    )
    .unwrap();
  let r2 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/retry-r2"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_after_refusal(true),
    )
    .unwrap();
  assert_eq!(client.get(cid).unwrap().wait_queue.len(), 2);

  // Complete b1 with a 10-byte body + FIN: `one_may_go` promotes r1 (r2 remains after_refusal).
  peer
    .write(b1, &encode_response_headers(b"200", Some(10)))
    .unwrap();
  peer.write(b1, &encode_data(b"0123456789")).unwrap();
  peer.finish(b1);
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, _, _| {
      c.get(cid)
        .and_then(|conn| conn.streams.get_checked(k1.index, k1.generation))
        .is_some_and(|s| s.rx == RxState::End)
    },
  );
  let _ = client.take_response(k1).unwrap();
  let mut body = Vec::new();
  assert_eq!(
    client.read_body_into(net.now(), k1, 64, &mut body).unwrap(),
    BodyRead::End
  );
  assert_eq!(body.len(), 10);
  // Exactly one after_refusal entry (r2) must remain unpromoted before set_max_body.
  let after_refusal_before = client
    .get(cid)
    .unwrap()
    .wait_queue
    .entries()
    .iter()
    .filter(|e| e.after_refusal)
    .count();
  assert_eq!(after_refusal_before, 1);

  // Retroactively lower max_body below 10 on the already-completed stream k1: must transition
  // k1 to Over WITHOUT promoting r2 a second time!
  client.set_max_body(net.now(), k1, Some(5));
  let after_refusal_after = client
    .get(cid)
    .unwrap()
    .wait_queue
    .entries()
    .iter()
    .filter(|e| e.after_refusal)
    .count();
  assert_eq!(
    after_refusal_after, 1,
    "lowering max_body after FIN must not promote a second retry"
  );
  let _ = (b2, r1, r2);
  client.release(net.now(), k1);
  client.release(net.now(), k2);
  client.release(net.now(), r1);
  client.release(net.now(), r2);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn wait_longer_while_framing_waits_rearms_body_late() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(274);

  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      default_test_limits(false),
      Timeouts::client()
        .with_idle(None)
        .with_body(Some(Duration::from_secs(10))),
      None,
    ),
    false,
    start,
  )
  .unwrap();
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  let mut net = SimNet::new(9405, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);

  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/wait-longer-framing"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();
  peer
    .write(bidi, &encode_response_headers(b"200", None))
    .unwrap();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
  );
  let _ = client.take_response(key).unwrap();
  let mut buf = Vec::new();
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut buf).unwrap(),
    BodyRead::Wait
  );
  evs.clear();

  // First BodyLate fires at +10 s.
  let t0 = net.now();
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(11),
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
    },
  );
  assert!(
    evs
      .iter()
      .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
  );
  evs.clear();

  // Before the caller calls wait_longer, peer sends a partial DATA header (0 payload bytes),
  // setting `s.waits = true`.
  peer.write(bidi, &[0x00, 0x01]).unwrap();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key))
    },
  );
  assert!(
    client
      .get(cid)
      .unwrap()
      .streams
      .get_checked(key.index, key.generation)
      .unwrap()
      .waits
  );

  // Caller answers BodyLate with wait_longer while framing waits, then reads the framing bytes.
  let t_rearm = net.now();
  client.wait_longer(key, t_rearm);
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut buf).unwrap(),
    BodyRead::Wait
  );
  assert!(buf.is_empty());
  evs.clear();

  // BodyLate MUST fire again at t_rearm + 10 s.
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t_rearm + Duration::from_secs(11),
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
    },
  );
  assert_eq!(
    evs
      .iter()
      .filter(|ev| matches!(ev, Event::BodyLate(k) if *k == key))
      .count(),
    1,
    "wait_longer while framing waits must still arm the next BodyLate"
  );
  client.release(net.now(), key);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn early_final_response_ends_suppressed_upload_and_clocks() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(275);

  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      default_test_limits(false),
      Timeouts::client().with_idle(None),
      Some(Duration::from_secs(15)),
    ),
    false,
    start,
  )
  .unwrap();
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  let mut net = SimNet::new(9406, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);

  let total_dl = net.now() + Duration::from_secs(20);
  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/early-413"),
      BodyLength::Exact(8),
      false,
      RequestSettings::default()
        .with_expects_continue(true)
        .with_deadline(total_dl),
    )
    .unwrap();
  let _ = client
    .send(net.now(), key, Bytes::from(b"payload8".to_vec()))
    .unwrap();
  client.finish(net.now(), key, None).unwrap();

  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();

  // Peer sends early 413 with a body + FIN without sending STOP_SENDING.
  peer
    .write(bidi, &encode_response_headers(b"413", Some(9)))
    .unwrap();
  peer.write(bidi, &encode_data(b"too-large")).unwrap();
  peer.finish(bidi);
  let dl = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, e| {
      e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key))
        && e
          .iter()
          .any(|ev| matches!(ev, Event::Stopped(k) if *k == key))
        && p.streams.get(&bidi).and_then(|ps| ps.reset_code).is_some()
    },
  );
  assert_eq!(
    peer.streams.get(&bidi).and_then(|ps| ps.reset_code),
    Some(Code::REQUEST_CANCELLED.get())
  );
  let resp = client.take_response(key).unwrap();
  assert_eq!(resp.head().status(), StatusCode::CONTENT_TOO_LARGE);
  let mut body = Vec::new();
  assert_eq!(
    client
      .read_body_into(net.now(), key, 64, &mut body)
      .unwrap(),
    BodyRead::End
  );
  assert_eq!(body, b"too-large");
  assert!(
    !peer.streams[&bidi]
      .recv
      .windows(8)
      .any(|w| w == b"payload8")
  );
  {
    let conn = client.get(cid).unwrap();
    let s = conn.streams.get_checked(key.index, key.generation).unwrap();
    assert_eq!(s.tx, TxState::Done);
    assert_eq!(s.rx, RxState::End);
    assert!(s.total_deadline.is_none());
    assert!(conn.clk_keep_alive.is_none());
  }
  evs.clear();

  // Hold the key past total_dl: must NOT acquire a spurious Timeout(Total) failure.
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    total_dl + Duration::from_secs(5),
    &mut evs,
    |_, _, _| false,
  );
  assert!(
    !evs
      .iter()
      .any(|ev| matches!(ev, Event::Failed(k) if *k == key)),
    "completed early-response exchange must not fire Timeout(Total)"
  );
  client.release(net.now(), key);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn critical_stream_single_byte_drip_still_times_out() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(276);

  let c_limits = default_test_limits(false)
    .with_qpack(4_096, 4)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      c_limits,
      Timeouts::client().with_idle(None),
      Some(Duration::from_secs(15)),
    ),
    false,
    start,
  )
  .unwrap();
  let mut net = SimNet::new(9407, start);
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  t.stream_receive_window(VarInt::from_u32(32));
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  peer.auto_read = false;
  let _ = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, _, _| c.get(cid).is_some_and(|conn| conn.peer_settings_received),
  );

  // Trigger > 32 bytes of QPACK encoder instructions so critical[1] stays queued behind the 32 B
  // peer stream window.
  let t0 = net.now();
  let key = client
    .request(
      t0,
      cid,
      make_req_with_pad("https://localhost/crit-drip", 256),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let dl = t0 + Duration::from_millis(200);
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  assert!(
    client.get(cid).unwrap().critical[1].queued > 64,
    "encoder stream must have > 64 queued bytes"
  );
  let enc_id = client.get(cid).unwrap().critical[1].id.unwrap();

  // At +15 s, peer reads 8 bytes from the encoder stream (< 1 KiB threshold): must NOT postpone
  // the 30 s critical write timeout!
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(15),
    &mut evs,
    |_, _, _| false,
  );
  if let Some(conn) = peer.conn.as_mut() {
    let mut r = conn.recv_stream(enc_id);
    if let Ok(mut ch) = r.read(true) {
      let _ = ch.next(8);
      let _ = ch.finalize();
    }
  }

  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(32),
    &mut evs,
    |c, _, _| c.stage(cid) == Stage::Closing || c.stage(cid) == Stage::Closed,
  );
  assert!(
    matches!(client.stage(cid), Stage::Closing | Stage::Closed),
    "single-byte critical stream drip below 1 KiB must still time out at 30 s"
  );
  client.release(net.now(), key);
  let dl = net.now() + Duration::from_secs(5);
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, _, _| c.is_empty(),
  );
  let closed_err = evs
    .iter()
    .find_map(|e| match e {
      Event::Closed(_, err) => Some(err),
      _ => None,
    })
    .expect("critical stream timeout must close connection");
  assert_eq!(closed_err.kind(), ErrorKind::Protocol);
  assert_eq!(closed_err.code(), Some(Code::EXCESSIVE_LOAD.get()));
}

#[test]
fn total_deadline_does_not_fail_completed_exchange_awaiting_fin_ack() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  for release_before_deadline in [false, true] {
    let start = epoch();
    let ca = client_addr(277 + usize::from(release_before_deadline));
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        Timeouts::client().with_idle(None),
        None,
      ),
      false,
      start,
    )
    .unwrap();
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_idle_timeout(None);
    let mut net = SimNet::new(9408 + u64::from(release_before_deadline), start);
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let _ = peer.open_h3_critical(&[]);

    let total_dl = net.now() + Duration::from_secs(5);
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/sent-total"),
        BodyLength::Exact(0),
        false,
        RequestSettings::default().with_deadline(total_dl),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();

    // Peer completes the response half while the client's send half has not sent FIN yet.
    peer
      .write(bidi, &encode_response_headers(b"200", Some(0)))
      .unwrap();
    peer.finish(bidi);
    let dl = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .and_then(|conn| conn.streams.get_checked(key.index, key.generation))
          .is_some_and(|s| s.rx == RxState::End)
      },
    );
    let _ = client.take_response(key).unwrap();
    let mut out = Vec::new();
    assert_eq!(
      client.read_body_into(net.now(), key, 64, &mut out).unwrap(),
      BodyRead::End
    );

    // Client finishes its send half and hands FIN to QUIC without delivering ACK yet:
    // stream is now RxState::End + TxState::Sent.
    client.finish(net.now(), key, None).unwrap();
    let mut tx_buf = Vec::new();
    flush_engine(&mut client, ca, &mut net, 10, &mut tx_buf);
    {
      let s = client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(key.index, key.generation)
        .unwrap();
      assert_eq!(s.rx, RxState::End);
      assert_eq!(s.tx, TxState::Sent);
      assert!(
        s.total_deadline.is_none(),
        "total deadline must stop once rx=End and tx=Sent"
      );
    }
    if release_before_deadline {
      client.release(net.now(), key);
    }
    while client.poll_event().is_some() {}

    // Advance client's clock past total_dl before peer ACKs the FIN: must not fail or reset.
    let past_dl = total_dl + Duration::from_secs(2);
    client.handle_timeout(past_dl);
    let mut after = Vec::new();
    while let Some(ev) = client.poll_event() {
      after.push(ev);
    }
    assert!(
      !after
        .iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == key)),
      "completed exchange awaiting FIN ACK must not fire Timeout(Total)"
    );
    if !release_before_deadline {
      client.release(past_dl, key);
    }

    // Now deliver the in-flight FIN to peer and confirm it arrives cleanly without RESET_STREAM.
    let dl = past_dl + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, p, _| c.stats().streams() == 0 && p.streams.get(&bidi).is_some_and(|s| s.fin),
    );
    assert!(peer.streams.get(&bidi).unwrap().fin);
    assert_eq!(peer.streams.get(&bidi).unwrap().reset_code, None);
    assert_clean_engine(&mut client, &[cid]);
  }
}

#[test]
fn lowering_max_body_after_reset_discards_kept_bytes() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  for use_chunks_api in [false, true] {
    let start = epoch();
    let ca = client_addr(279 + usize::from(use_chunks_api));
    let mut client = Engine::<Client>::new(
      make_client_cfg(&certs, default_test_limits(false), Timeouts::client(), None),
      false,
      start,
    )
    .unwrap();
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_idle_timeout(None);
    let mut net = SimNet::new(9410 + u64::from(use_chunks_api), start);
    let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
    let _ = peer.open_h3_critical(&[]);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/reset-kept"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );
    let bidi = peer.opened_bi.pop_front().unwrap();

    // Send response head + DATA payload first so bytes sit in `s.kept`, then peer resets before
    // the first read so `s.rx == RxState::Over` still holds `s.kept`.
    let mut wire = encode_response_headers(b"200", None);
    wire.extend_from_slice(&encode_data(b"hello"));
    peer.write(bidi, &wire).unwrap();
    let dl = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .and_then(|conn| conn.streams.get_checked(key.index, key.generation))
          .is_some_and(|s| s.rx == RxState::Body && s.kept_bytes == 5)
      },
    );
    peer.reset(bidi, Code::INTERNAL_ERROR.get());
    let dl = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .and_then(|conn| conn.streams.get_checked(key.index, key.generation))
          .is_some_and(|s| s.rx == RxState::Over)
      },
    );
    let _ = client.take_response(key).unwrap();
    assert_eq!(
      client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(key.index, key.generation)
        .unwrap()
        .kept_bytes,
      5
    );

    // Lower max_body below 5 on the already-reset stream: must discard kept bytes while
    // preserving the original Reset error.
    client.set_max_body(net.now(), key, Some(0));
    assert_eq!(
      client
        .get(cid)
        .unwrap()
        .streams
        .get_checked(key.index, key.generation)
        .unwrap()
        .kept_bytes,
      0
    );

    if use_chunks_api {
      let mut chunks = std::collections::VecDeque::new();
      let err = client
        .read_body(net.now(), key, 64, &mut chunks)
        .unwrap_err();
      assert!(
        chunks.is_empty(),
        "read_body must not return discarded kept bytes"
      );
      assert_eq!(err.kind(), ErrorKind::Reset);
    } else {
      let mut buf = Vec::new();
      let err = client
        .read_body_into(net.now(), key, 64, &mut buf)
        .unwrap_err();
      assert!(
        buf.is_empty(),
        "read_body_into must not return discarded kept bytes"
      );
      assert_eq!(err.kind(), ErrorKind::Reset);
    }

    let fail = client.failure(key).expect("original reset failure kept");
    assert_eq!(fail.error().kind(), ErrorKind::Reset);
    assert_eq!(
      fail.facts().unwrap().end,
      End::StreamReset(Code::INTERNAL_ERROR.get())
    );
    client.release(net.now(), key);
    assert_clean_engine(&mut client, &[cid]);
  }
}

fn run_critical_stream_excuse(duration: Duration, faults: PlantedMistakes) -> Result<(), String> {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(275);

  let c_limits = default_test_limits(false)
    .with_qpack(65_536, 4)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      c_limits,
      Timeouts::client()
        .with_idle(None)
        .with_total(None)
        .with_write(Some(Duration::from_secs(30))),
      None,
    ),
    false,
    start,
  )
  .unwrap();
  client.test_set_faults(faults);

  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  t.receive_window(VarInt::from_u32(8 * 1024));
  t.stream_receive_window(VarInt::from_u32(64 * 1024));
  let mut net = SimNet::new(9501, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[(0x01, 65_536), (0x07, 16)]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, p, _| {
      c.get(cid).is_some_and(|conn| conn.peer_settings_received)
        && p.opened_uni.len() >= 3
        && p
          .opened_uni
          .iter()
          .any(|id| p.streams.get(id).and_then(|s| s.recv.first()) == Some(&0x02))
    },
  );
  let enc_uni = *peer
    .opened_uni
    .iter()
    .find(|id| peer.streams.get(id).and_then(|s| s.recv.first()) == Some(&0x02))
    .ok_or_else(|| "missing client QPACK encoder stream".to_string())?;
  let enc_before = peer.streams[&enc_uni].recv.len();

  // Saturate the 8 KiB connection window with a single request whose own 64 KiB stream window
  // remains wide open, then queue QPACK encoder stream bytes ahead of the first MAX_DATA grant.
  peer.auto_read = false;
  let k_req = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/wait-behind-qpack"),
      BodyLength::Exact(1024 * 1024),
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let _ = client.send(net.now(), k_req, Bytes::from(vec![b'r'; 16 * 1024]));
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  let b_req = *peer
    .opened_bi
    .front()
    .ok_or_else(|| "request stream was not opened on peer".to_string())?;
  let _ = client.send(net.now(), k_req, Bytes::from(vec![b'r'; 8 * 1024]));

  // Preload the QPACK encoder stream and release the initial 8 KiB grant from `b_req` so every
  // subsequent 8 KiB connection grant is taken by the QPACK encoder stream.
  {
    let conn = client.get_mut(cid).unwrap();
    conn.critical[1].push(&[0x3f; 16 * 1024]);
  }
  peer.drain_stream(b_req);
  let req_initial = peer.streams[&b_req].recv.len();

  let t0 = net.now();
  let end_time = t0 + duration;
  evs.clear();
  while net.now() < end_time {
    {
      let conn = client.get_mut(cid).unwrap();
      if conn.critical[1].queued < 16 * 1024 {
        conn.critical[1].push(&[0x3f; 12 * 1024]);
      }
    }
    peer.drain_stream(enc_uni);
    let target = (net.now() + Duration::from_secs(10)).min(end_time);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      target,
      &mut evs,
      |c, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == k_req))
          || c.stage(cid) != Stage::Open
      },
    );
    if evs
      .iter()
      .any(|ev| matches!(ev, Event::Failed(k) if *k == k_req))
    {
      let kind = client.failure(k_req).map(|f| f.error().kind());
      return Err(format!(
        "connection-blocked request reset at {:?} (kind={kind:?}) while QPACK encoder made progress",
        net.now().saturating_duration_since(t0)
      ));
    }
    if client.stage(cid) != Stage::Open {
      return Err(format!(
        "connection left Open ({:?}) at {:?}",
        client.stage(cid),
        net.now().saturating_duration_since(t0)
      ));
    }
  }

  peer.drain_stream(enc_uni);
  peer.drain_stream(b_req);
  let enc_grew = peer.streams[&enc_uni].recv.len().saturating_sub(enc_before);
  let min_expected = usize::try_from(duration.as_secs() / 10).unwrap_or(1) * 4 * 1024;
  if enc_grew < min_expected {
    return Err(format!(
      "QPACK encoder wrote only {enc_grew} bytes over {duration:?} (expected >= {min_expected})"
    ));
  }
  let req_after = peer.streams[&b_req].recv.len();
  if req_after > req_initial {
    return Err(format!(
      "request advanced from {req_initial} to {req_after} instead of staying blocked behind QPACK encoder"
    ));
  }

  client.release(net.now(), k_req);
  Ok(())
}

#[test]
fn critical_stream_progress_excuses_connection_blocked_request() {
  run_critical_stream_excuse(Duration::from_secs(3600), PlantedMistakes::default()).unwrap();
}

#[test]
fn critical_stream_small_instructions_do_not_excuse_shut_request() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(276);

  let c_limits = default_test_limits(false)
    .with_qpack(65_536, 4)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      c_limits,
      Timeouts::client()
        .with_idle(None)
        .with_total(None)
        .with_write(Some(Duration::from_secs(30))),
      None,
    ),
    false,
    start,
  )
  .unwrap();

  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  t.receive_window(VarInt::from_u32(512 * 1024));
  t.stream_receive_window(VarInt::from_u32(8 * 1024));
  let mut net = SimNet::new(9502, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let (peer_ctrl, _, _) = peer.open_h3_critical(&[(0x01, 65_536), (0x07, 16)]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, p, _| {
      c.get(cid).is_some_and(|conn| conn.peer_settings_received)
        && p.opened_uni.len() >= 3
        && p
          .opened_uni
          .iter()
          .any(|id| p.streams.get(id).and_then(|s| s.recv.first()) == Some(&0x02))
    },
  );
  let enc_uni = *peer
    .opened_uni
    .iter()
    .find(|id| peer.streams.get(id).and_then(|s| s.recv.first()) == Some(&0x02))
    .expect("client QPACK encoder stream");
  let enc_before = peer.streams[&enc_uni].recv.len();

  // Fill `k_shut`'s own 8 KiB stream window while leaving ~500 KiB of connection credit free.
  peer.auto_read = false;
  let k_shut = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/shut-beside-small-qpack"),
      BodyLength::Exact(1024 * 1024),
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let _ = client.send(net.now(), k_shut, Bytes::from(vec![b's'; 16 * 1024]));
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  let t0 = net.now();
  evs.clear();

  // Every 8 s, emit a small 64-byte QPACK encoder instruction that empties without blocking
  // (`room = true`), triggered by a benign GREASE frame on the peer control stream.
  for _ in 0..5 {
    {
      let conn = client.get_mut(cid).unwrap();
      conn.critical[1].push(&[0x3f; 64]);
    }
    peer.write(peer_ctrl, &encode_frame(0x21, &[])).unwrap();
    peer.drain_stream(enc_uni);
    let target = net.now() + Duration::from_secs(8);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      target,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == k_shut))
      },
    );
    if evs
      .iter()
      .any(|ev| matches!(ev, Event::Failed(k) if *k == k_shut))
    {
      break;
    }
  }

  let fail = client
    .failure(k_shut)
    .expect("shut-window request must time out despite small QPACK encoder writes");
  assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::Write));
  let elapsed = net.now().saturating_duration_since(t0);
  assert!(
    elapsed >= Duration::from_secs(29) && elapsed <= Duration::from_secs(34),
    "expected write timeout near 30 s, got {elapsed:?}"
  );
  peer.drain_stream(enc_uni);
  assert!(
    peer.streams[&enc_uni].recv.len() >= enc_before + 192,
    "expected >= 3 small QPACK encoder writes before timeout"
  );
  assert_eq!(client.stage(cid), Stage::Open);
  client.release(net.now(), k_shut);
}

/// When a same-urgency sibling consumes an exact 16 KiB (`STREAM_CHUNK_LIMIT`) connection grant
/// returning `Offer::More`, a refused sibling sees `before_room == true`, and the giver then hits
/// `Offer::Refused` in the same pass (`room = false`), the refused sibling must still be excused.
#[test]
fn exact_chunk_turn_still_excuses_connection_blocked_sibling() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(277);

  let c_limits = default_test_limits(false)
    .with_stream_window(128 * 1024)
    .with_connection_window(512 * 1024);
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      c_limits,
      Timeouts::client()
        .with_idle(None)
        .with_total(None)
        .with_write(Some(Duration::from_secs(30))),
      None,
    ),
    false,
    start,
  )
  .unwrap();

  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  // 16 KiB connection window matches one `STREAM_CHUNK_LIMIT` turn; stream windows stay wide open.
  t.receive_window(VarInt::from_u32(16 * 1024));
  t.stream_receive_window(VarInt::from_u32(128 * 1024));
  let mut net = SimNet::new(9503, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_uni.len() >= 3,
  );

  peer.auto_read = false;
  let prio = http_semantics::priority::Priority::new(3, true).unwrap();
  let k_a = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/exact-chunk-a"),
      BodyLength::Exact(1024 * 1024),
      false,
      RequestSettings::default().with_priority(Some(prio)),
    )
    .unwrap();
  let _ = client.send(net.now(), k_a, Bytes::from(vec![b'a'; 16 * 1024]));
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  let b_a = peer.opened_bi[0];
  while matches!(
    client.send(net.now(), k_a, Bytes::from(vec![b'a'; 8 * 1024])),
    Ok(true)
  ) {}

  let k_b = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/exact-chunk-b"),
      BodyLength::Exact(1024 * 1024),
      false,
      RequestSettings::default().with_priority(Some(prio)),
    )
    .unwrap();
  while matches!(
    client.send(net.now(), k_b, Bytes::from(vec![b'b'; 8 * 1024])),
    Ok(true)
  ) {}
  let t0 = net.now();
  evs.clear();

  // Advance to `t0 + 15 s` and release exactly one 16 KiB `MAX_DATA` grant by draining `b_a`.
  // `k_a` consumes all 16 KiB (`Offer::More`), `k_b` is refused, and `k_a` then hits `Blocked`
  // (`room = false`) in the same pass, extending `k_b`'s write deadline to `t0 + 45 s`.
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(15),
    &mut evs,
    |_, _, _| false,
  );
  peer.drain_stream(b_a);
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(35),
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_b))
    },
  );
  assert!(
    !evs
      .iter()
      .any(|ev| matches!(ev, Event::Failed(k) if *k == k_b)),
    "connection-blocked sibling timed out at {:?} despite exact-16KiB turn by same-urgency giver",
    net.now().saturating_duration_since(t0)
  );
  assert_eq!(client.stage(cid), Stage::Open);

  // Release credit again at `t0 + 35 s` and verify `k_b` now makes progress cleanly.
  peer.auto_read = true;
  peer.drain_stream(b_a);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_bi.len() >= 2,
  );
  let b_b = peer.opened_bi[1];
  peer.drain_stream(b_b);
  assert!(
    !peer.streams[&b_b].recv.is_empty(),
    "excused sibling must write once next credit grant arrives"
  );

  client.release(net.now(), k_a);
  client.release(net.now(), k_b);
}

/// When the QPACK encoder stream is blocked on its own window (`hold == true`) and a higher-urgency
/// stream writes body octets exhausting connection credit before stopping at a held trailer
/// (`Offer::Held { wrote: true }`), a connection-blocked sibling must still be excused.
#[test]
fn held_trailer_after_body_write_still_excuses_sibling() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(278);

  let c_limits = default_test_limits(false)
    .with_qpack(65_536, 4)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      c_limits,
      Timeouts::client().with_idle(None).with_total(None),
      None,
    ),
    false,
    start,
  )
  .unwrap();

  // Stream window 16 KiB, connection window 32 KiB: after an initial 2 KiB write on `k_a` is
  // drained (below the 16 KiB `MAX_DATA` threshold), QPACK encoder fills its own 16 KiB stream
  // window (`hold == true`) and `k_a` consumes the remaining ~14 KiB. Draining `b_a` then crosses
  // half of `receive_window` (16 KiB), releasing ~16 KiB `MAX_DATA` in one grant.
  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  t.stream_receive_window(VarInt::from_u32(16 * 1024));
  t.receive_window(VarInt::from_u32(32 * 1024));
  let mut net = SimNet::new(9504, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[(0x01, 65_536), (0x07, 16)]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, p, _| {
      c.get(cid).is_some_and(|conn| conn.peer_settings_received)
        && p.opened_uni.len() >= 3
        && p
          .opened_uni
          .iter()
          .any(|id| p.streams.get(id).and_then(|s| s.recv.first()) == Some(&0x02))
    },
  );
  let enc_uni = *peer
    .opened_uni
    .iter()
    .find(|id| peer.streams.get(id).and_then(|s| s.recv.first()) == Some(&0x02))
    .expect("client QPACK encoder stream");

  // Open `k_a` (u=1) and `k_b` (u=3) and prime `k_a` with 2 KiB while `auto_read = true`.
  let hi = http_semantics::priority::Priority::new(1, true).unwrap();
  let lo = http_semantics::priority::Priority::new(3, true).unwrap();
  let prime_len = 2 * 1024;
  let rest_len = 29 * 1024 + 512;
  let body_a_len = prime_len + rest_len;
  let k_a = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/held-trailer-a"),
      BodyLength::Exact(body_a_len as u64),
      false,
      RequestSettings::default().with_priority(Some(hi)),
    )
    .unwrap();
  let k_b = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/held-trailer-b"),
      BodyLength::Exact(1024 * 1024),
      false,
      RequestSettings::default()
        .with_priority(Some(lo))
        .with_limit_for(fulmar_proto::Wait::Write, Some(Duration::from_secs(10))),
    )
    .unwrap();
  client
    .send(net.now(), k_a, Bytes::from(vec![b'p'; prime_len]))
    .unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  let b_a = peer.opened_bi[0];
  let b_b = peer.opened_bi[1];

  peer.auto_read = false;

  // Fill `enc_uni`'s 16 KiB stream window (leaving 4 KiB queued -> `hold == true`), and send
  // `rest_len` + trailers on `k_a` so `k_a` consumes the remaining ~14 KiB of connection credit
  // and keeps ~15.9 KiB of body followed by a held trailer.
  {
    let conn = client.get_mut(cid).unwrap();
    conn.critical[1].push(&[0x3f; 20 * 1024]);
  }
  client
    .send(net.now(), k_a, Bytes::from(vec![b'a'; rest_len]))
    .unwrap();
  let mut trailers = fulmar_proto::Fields::new();
  trailers.append("x-tr", "held").unwrap();
  client.finish(net.now(), k_a, Some(trailers)).unwrap();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  assert!(
    client.get(cid).unwrap().critical[1].queued > 0,
    "QPACK encoder must remain blocked on its own stream window (hold == true)"
  );

  // Queue body on `k_b` while connection credit is 0 and `k_b`'s own stream window is open.
  client
    .send(net.now(), k_b, Bytes::from(vec![b'b'; 16 * 1024]))
    .unwrap();
  let t0 = net.now();
  evs.clear();

  // At `t0 + 6 s`, draining `b_a` releases ~8 KiB of connection credit. `k_a` writes its remaining
  // ~8 KiB body, stops at the held trailer (`Offer::Held { wrote: true }`), and `k_b` is refused
  // solely by connection credit — extending `k_b`'s 10 s write deadline to `t0 + 16 s`.
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(6),
    &mut evs,
    |_, _, _| false,
  );
  peer.drain_stream(b_a);
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(13),
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_b))
    },
  );
  assert!(
    !evs
      .iter()
      .any(|ev| matches!(ev, Event::Failed(k) if *k == k_b)),
    "connection-blocked sibling timed out at {:?} after giver stopped on held trailer",
    net.now().saturating_duration_since(t0)
  );
  assert_eq!(client.stage(cid), Stage::Open);

  // Unblock `enc_uni` and `b_a` and confirm `k_b` finishes writing cleanly.
  peer.auto_read = true;
  peer.drain_stream(enc_uni);
  peer.drain_stream(b_a);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  peer.drain_stream(b_b);
  assert!(peer.streams[&b_b].recv.len() > 100);

  client.release(net.now(), k_a);
  client.release(net.now(), k_b);
}

/// With two backlogged equal-urgency writers and repeated `16_385`-byte connection grants, stream A
/// writes 16 KiB (`Offer::More`), stream B writes 1 byte (`< 1 KiB` progress threshold) and hits
/// `Offer::Refused`, and stream A then hits `Offer::Refused` with zero bytes. Stream B must still
/// be excused rather than timing out at its original write deadline.
#[test]
fn partial_write_after_full_chunk_turn_excuses_sibling() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let ca = client_addr(279);

  let c_limits = default_test_limits(false)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      c_limits,
      Timeouts::client()
        .with_idle(None)
        .with_total(None)
        .with_write(Some(Duration::from_secs(30))),
      None,
    ),
    false,
    start,
  )
  .unwrap();

  let mut t = BarePeer::transport_from_limits(Limits::server());
  t.max_idle_timeout(None);
  t.receive_window(VarInt::from_u32(16 * 1024 + 1));
  t.stream_receive_window(VarInt::from_u32(128 * 1024));
  let mut net = SimNet::new(9505, start);
  let (mut peer, cid) = connect_client_to_peer(&mut net, &certs, t, &mut client, ca, sa);
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.opened_uni.len() >= 3,
  );

  peer.auto_read = false;
  let prio = http_semantics::priority::Priority::new(3, true).unwrap();
  let k_a = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/partial-a"),
      BodyLength::Exact(1024 * 1024),
      false,
      RequestSettings::default().with_priority(Some(prio)),
    )
    .unwrap();
  let _ = client.send(net.now(), k_a, Bytes::from(vec![b'a'; 16 * 1024]));
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, _| false,
  );
  let b_a = peer.opened_bi[0];
  while matches!(
    client.send(net.now(), k_a, Bytes::from(vec![b'a'; 8 * 1024])),
    Ok(true)
  ) {}

  let k_b = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/partial-b"),
      BodyLength::Exact(1024 * 1024),
      false,
      RequestSettings::default().with_priority(Some(prio)),
    )
    .unwrap();
  while matches!(
    client.send(net.now(), k_b, Bytes::from(vec![b'b'; 8 * 1024])),
    Ok(true)
  ) {}
  let t0 = net.now();
  evs.clear();

  // Grant 16,385 bytes at `t0 + 10 s` and again at `t0 + 25 s`. Each grant gives `k_a` 16 KiB
  // (`Offer::More`) and `k_b` 1 byte (`Offer::Refused`, below 1 KiB progress), rotating both back
  // to `[k_a, k_b]`. `k_b` must still be alive past `t0 + 35 s`.
  for step_s in [10u64, 25u64] {
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      t0 + Duration::from_secs(step_s),
      &mut evs,
      |_, _, _| false,
    );
    while matches!(
      client.send(net.now(), k_a, Bytes::from(vec![b'a'; 8 * 1024])),
      Ok(true)
    ) {}
    peer.drain_stream(b_a);
    if let Some(&b_b) = peer.opened_bi.get(1) {
      peer.drain_stream(b_b);
    }
    let step_end = net.now() + Duration::from_millis(200);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      step_end,
      &mut evs,
      |_, _, _| false,
    );
  }
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    t0 + Duration::from_secs(35),
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_b))
    },
  );
  assert!(
    !evs
      .iter()
      .any(|ev| matches!(ev, Event::Failed(k) if *k == k_b)),
    "connection-blocked sibling timed out at {:?} after 16385-byte partial-write turns",
    net.now().saturating_duration_since(t0)
  );
  assert_eq!(client.stage(cid), Stage::Open);

  client.release(net.now(), k_a);
  client.release(net.now(), k_b);
}

fn event_key(ev: &Event) -> Option<StreamKey> {
  match *ev {
    Event::Head(k)
    | Event::Readable(k)
    | Event::Writable(k)
    | Event::Sent(k)
    | Event::Stopped(k)
    | Event::BodyLate(k)
    | Event::Failed(k) => Some(k),
    _ => None,
  }
}

struct ReleasedEndingSetup {
  net: SimNet,
  client: Engine<Client>,
  peer: BarePeer,
  ca: SocketAddr,
  cid: ConnId,
  key: StreamKey,
  bidi: StreamId,
  send_at: Instant,
}

/// Connects a client engine to a `BarePeer` whose receive window stalls the upload in
/// `TxState::Ending`, delivers a complete `200 OK` response (`RxState::End`), and calls
/// `client.release(now, key)`.
fn setup_released_end_ending(
  certs: &Ed25519Certs,
  seed: u64,
  max_bidi: u32,
  faults: crate::engine::stream::PlantedMistakes,
) -> ReleasedEndingSetup {
  let start = epoch();
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      certs,
      default_test_limits(false),
      Timeouts::client().with_idle(Some(Duration::from_secs(60))),
      None,
    ),
    false,
    start,
  )
  .unwrap();
  client.test_set_faults(faults);

  let mut net = SimNet::new(seed, start);
  let sa = addr("192.0.2.2:443");
  let ca = client_addr((seed % 200) as usize);
  let mut s_transport =
    BarePeer::transport_from_limits(Limits::server().with_max_request_streams(max_bidi));
  s_transport.stream_receive_window(VarInt::from_u32(1_024));
  s_transport.max_concurrent_bidi_streams(VarInt::from_u32(max_bidi));
  s_transport.max_idle_timeout(None);

  let (mut peer, cid) = connect_client_to_peer(&mut net, certs, s_transport, &mut client, ca, sa);
  peer.auto_read = false;
  let _ = peer.open_h3_critical(&[]);

  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/released-ending"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let _ = client
    .send(net.now(), key, Bytes::from(vec![0xaa; 8_192]))
    .unwrap();
  client.finish(net.now(), key, None).unwrap();
  let send_at = net.now();

  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();

  // Peer sends a complete answer while giving no further receive window for the upload.
  peer
    .write(bidi, &encode_response_headers(b"200", Some(0)))
    .unwrap();
  peer.finish(bidi);
  let dl = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
  );
  let resp = client.take_response(key).unwrap();
  assert!(resp.is_end());
  let mut out = Vec::new();
  assert_eq!(
    client.read_body_into(net.now(), key, 64, &mut out).unwrap(),
    BodyRead::End
  );

  let st = client
    .get(cid)
    .unwrap()
    .streams
    .get_checked(key.index, key.generation)
    .unwrap();
  assert_eq!(st.rx, RxState::End);
  assert_eq!(st.tx, TxState::Ending);

  client.release(net.now(), key);
  while client.poll_event().is_some() {}
  ReleasedEndingSetup {
    net,
    client,
    peer,
    ca,
    cid,
    key,
    bidi,
    send_at,
  }
}

#[test]
fn released_ending_write_clock_frees_slot_and_place() {
  let certs = Ed25519Certs::new(fast_provider());
  let ReleasedEndingSetup {
    mut net,
    mut client,
    mut peer,
    ca,
    cid,
    key,
    bidi,
    send_at,
  } = setup_released_end_ending(
    &certs,
    9101,
    1,
    crate::engine::stream::PlantedMistakes::default(),
  );
  let release_at = net.now();

  assert_eq!(client.stats().streams(), 1);
  assert_eq!(client.free_streams(cid), 0);
  assert_eq!(peer.streams.get(&bidi).and_then(|ps| ps.reset_code), None);

  let mut evs = Vec::new();
  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    send_at + Duration::from_secs(29),
    &mut evs,
    |_, _, _| false,
  );
  assert_eq!(client.stats().streams(), 1);
  assert_eq!(peer.streams.get(&bidi).and_then(|ps| ps.reset_code), None);
  assert!(!evs.iter().any(|e| event_key(e) == Some(key)));

  drive_to_time_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    release_at + Duration::from_secs(31),
    &mut evs,
    |c, p, _| {
      c.stats().streams() == 0 && p.streams.get(&bidi).and_then(|ps| ps.reset_code).is_some()
    },
  );
  assert_eq!(
    peer.streams.get(&bidi).and_then(|ps| ps.reset_code),
    Some(Code::REQUEST_CANCELLED.get())
  );
  assert_eq!(client.stats().streams(), 0);
  let conn = client.get(cid).unwrap();
  assert!(conn.streams.is_empty());
  assert!(conn.sched.ring.iter().all(|q| q.is_empty()));
  assert!(conn.sched.seq.iter().all(|q| q.is_empty()));
  assert!(
    !evs.iter().any(|e| event_key(e) == Some(key)),
    "released stream must emit no events on write timeout"
  );

  // Once the peer observes the reset, the concurrent stream place returns and a new request opens.
  peer.drain_stream(bidi);
  let dl = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, _, _| c.free_streams(cid) == 1,
  );
  assert_eq!(client.free_streams(cid), 1);

  let key2 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/reused-place"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let dl = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  assert_eq!(client.queued(cid), 0);
  client.release(net.now(), key2);
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn released_ending_stop_sending_and_connection_lost() {
  let certs = Ed25519Certs::new(fast_provider());

  // Row 1: peer sends STOP_SENDING after client released the stream in (End, Ending).
  {
    let ReleasedEndingSetup {
      mut net,
      mut client,
      mut peer,
      ca,
      cid,
      key,
      bidi,
      ..
    } = setup_released_end_ending(
      &certs,
      9102,
      4,
      crate::engine::stream::PlantedMistakes::default(),
    );
    assert_eq!(client.stats().streams(), 1);
    peer.stop(bidi, Code::NO_ERROR.get());
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| c.stats().streams() == 0,
    );
    assert_eq!(client.stats().streams(), 0);
    assert!(client.get(cid).unwrap().streams.is_empty());
    assert!(
      !evs.iter().any(|e| event_key(e) == Some(key)),
      "released stream must emit no event on STOP_SENDING"
    );
    assert_clean_engine(&mut client, &[cid]);
  }

  // Row 2: connection is lost after client released the stream in (End, Ending).
  {
    let ReleasedEndingSetup {
      mut net,
      mut client,
      mut peer,
      ca,
      cid,
      key,
      ..
    } = setup_released_end_ending(
      &certs,
      9103,
      4,
      crate::engine::stream::PlantedMistakes::default(),
    );
    assert_eq!(client.stats().streams(), 1);
    peer.close_app(net.now(), Code::NO_ERROR.get());
    let mut evs = Vec::new();
    let dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, e| {
        c.stats().streams() == 0
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Closed(id, _) if *id == cid))
      },
    );
    assert_eq!(client.stats().streams(), 0);
    assert!(client.is_empty());
    assert!(client.leaving.is_empty());
    assert!(
      evs
        .iter()
        .any(|ev| matches!(ev, Event::Closed(id, _) if *id == cid))
    );
    assert!(
      !evs.iter().any(|e| event_key(e) == Some(key)),
      "released stream must emit no event when connection is lost"
    );
    assert_eq!(client.stats().surprises(), 0);
  }
}

/// Drives a client stream into `(RxState::Over, TxState::Ending)`, calls `client.release`, and
/// returns the reset code observed by the peer (if any).
fn run_over_ending_release(
  certs: &Ed25519Certs,
  seed: u64,
  faults: crate::engine::stream::PlantedMistakes,
) -> Option<u64> {
  let start = epoch();
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      certs,
      default_test_limits(false),
      Timeouts::client().with_idle(Some(Duration::from_secs(60))),
      None,
    ),
    false,
    start,
  )
  .unwrap();
  client.test_set_faults(faults);

  let mut net = SimNet::new(seed, start);
  let sa = addr("192.0.2.2:443");
  let ca = client_addr((seed % 200) as usize);
  let mut s_transport = BarePeer::transport_from_limits(Limits::server());
  s_transport.stream_receive_window(VarInt::from_u32(1_024));
  s_transport.max_idle_timeout(None);

  let (mut peer, cid) = connect_client_to_peer(&mut net, certs, s_transport, &mut client, ca, sa);
  peer.auto_read = false;
  let _ = peer.open_h3_critical(&[]);

  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::POST, "https://localhost/over-ending"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let _ = client
    .send(net.now(), key, Bytes::from(vec![0xbb; 8_192]))
    .unwrap();
  client.finish(net.now(), key, None).unwrap();

  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| !p.opened_bi.is_empty(),
  );
  let bidi = peer.opened_bi.pop_front().unwrap();

  // Peer sends response headers without FIN while the client upload is still queued in Ending,
  // then the client stops reading so the stream enters (RxState::Over, TxState::Ending).
  peer
    .write(bidi, &encode_response_headers(b"200", None))
    .unwrap();
  let dl = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
  );
  let _ = client.take_response(key).unwrap();
  client.stop_reading(net.now(), key);
  let st = client
    .get(cid)
    .unwrap()
    .streams
    .get_checked(key.index, key.generation)
    .unwrap();
  assert_eq!(st.rx, RxState::Over);
  assert_eq!(st.tx, TxState::Ending);

  client.release(net.now(), key);
  let dl = net.now() + Duration::from_millis(300);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.streams.get(&bidi).and_then(|ps| ps.reset_code).is_some(),
  );
  let code = peer.streams.get(&bidi).and_then(|ps| ps.reset_code);
  if !faults.client_release_keeps_over_ending {
    assert_eq!(client.stats().streams(), 0);
    assert_clean_engine(&mut client, &[cid]);
  }
  code
}

#[test]
fn released_over_with_ending_is_cancelled() {
  let certs = Ed25519Certs::new(fast_provider());
  let code = run_over_ending_release(
    &certs,
    9104,
    crate::engine::stream::PlantedMistakes::default(),
  );
  assert_eq!(code, Some(Code::REQUEST_CANCELLED.get()));
}

#[test]
fn released_ending_planted_faults() {
  let certs = Ed25519Certs::new(fast_provider());

  // Letting Ending continue behind Over misses the required H3_REQUEST_CANCELLED reset.
  let over_fault = crate::engine::stream::PlantedMistakes {
    client_release_keeps_over_ending: true,
    ..Default::default()
  };
  assert_eq!(run_over_ending_release(&certs, 9105, over_fault), None);

  // Cancelling Ending behind End cuts off the queued upload instead of letting it finish.
  let end_fault = crate::engine::stream::PlantedMistakes {
    client_release_cancels_end_ending: true,
    ..Default::default()
  };
  let ReleasedEndingSetup {
    mut net,
    mut client,
    mut peer,
    ca,
    cid,
    bidi,
    ..
  } = setup_released_end_ending(&certs, 9106, 4, end_fault);
  let mut evs = Vec::new();
  let dl = net.now() + Duration::from_millis(300);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, p, _| p.streams.get(&bidi).and_then(|ps| ps.reset_code).is_some(),
  );
  assert_eq!(
    peer.streams.get(&bidi).and_then(|ps| ps.reset_code),
    Some(Code::REQUEST_CANCELLED.get())
  );
  assert_clean_engine(&mut client, &[cid]);
}

#[test]
fn keep_alive_does_not_starve_backed_off_pto() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");
  let start = epoch();
  let normal_delay = Duration::from_millis(200);
  let normal_plan = Plan::new().with_delay(normal_delay..normal_delay);

  let c_timeouts = Timeouts::client()
    .with_idle(Some(Duration::from_secs(60)))
    .with_response_head(Some(Duration::from_secs(60)));
  let s_timeouts = Timeouts::server().with_idle(Some(Duration::from_secs(60)));
  let mut client = Engine::<Client>::new(
    make_client_cfg(
      &certs,
      default_test_limits(false),
      c_timeouts,
      Some(Duration::from_secs(3)),
    ),
    false,
    start,
  )
  .unwrap();
  let mut server = Engine::<Server>::new(
    make_server_cfg(&certs, default_test_limits(true), s_timeouts),
    ShardId::new(0),
    false,
    start,
  )
  .unwrap();

  let mut net = SimNet::new(9107, start);
  net.set_plan(normal_plan.clone());
  let ca = client_addr(242);
  let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  // Let handshake confirmation and initial PMTUD probes settle before starting the blackout.
  let (mut ce, mut se) = (Vec::new(), Vec::new());
  let settled_at = net.now() + Duration::from_secs(3);
  drive_to_time_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    settled_at,
    (&mut ce, &mut se),
    |_, _, _, _| false,
  );
  ce.clear();
  se.clear();

  let pings_before = client.get(cid).unwrap().quic.stats().frame_tx.ping;

  // Drop every datagram while the client opens a request; PTO backs off past the 3 s keep-alive.
  net.set_plan(Plan::new().with_loss(1000));
  let key = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/after-blackout"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();

  // Drive past the first several PTOs so PTO duration exceeds the 3 s keep-alive interval.
  let backoff_mark = net.now() + Duration::from_secs(6);
  drive_to_time_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    backoff_mark,
    (&mut ce, &mut se),
    |_, _, _, _| false,
  );
  let sent_at_6s = client.get(cid).unwrap().quic.stats().path.sent_packets;

  // Keep the link down across multiple keep-alive intervals (6 s..16 s). Without deferral, bare
  // keep-alive PINGs every 3 s reset RFC 9002's last-ack-eliciting timestamp and starve PTO #4.
  let restore_at = backoff_mark + Duration::from_secs(10);
  drive_to_time_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    restore_at,
    (&mut ce, &mut se),
    |_, _, _, _| false,
  );
  let stats_at_restore = client.get(cid).unwrap().quic.stats();
  assert_eq!(
    stats_at_restore.frame_tx.ping, pings_before,
    "keep-alive must defer while QUIC LossDetection PTO is armed before idle"
  );
  assert!(
    stats_at_restore.path.sent_packets > sent_at_6s,
    "backed-off PTO must still transmit probes during blackout"
  );

  // Restore the link before the idle timeout: the next scheduled PTO delivers the request cleanly.
  net.set_plan(normal_plan);
  let deliver_dl = net.now() + Duration::from_secs(30);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    deliver_dl,
    (&mut ce, &mut se),
    |_, _, _, s_ev| s_ev.iter().any(|e| matches!(e, Event::Head(_))),
  );
  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .expect("PTO retransmission must deliver request after blackout");
  let _ = server.take_request(skey).unwrap();
  server
    .respond(
      net.now(),
      skey,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(9),
      false,
    )
    .unwrap();
  let _ = server
    .send(net.now(), skey, Bytes::from(b"recovered".to_vec()))
    .unwrap();
  server.finish(net.now(), skey, None).unwrap();
  server.release(net.now(), skey);

  let resp_dl = net.now() + Duration::from_secs(3);
  drive_pair(
    &mut net,
    (&mut client, ca),
    (&mut server, sa),
    resp_dl,
    (&mut ce, &mut se),
    |_, _, c_ev, _| {
      c_ev
        .iter()
        .any(|e| matches!(e, Event::Head(k) if *k == key))
    },
  );
  let _ = client.take_response(key).unwrap();
  let mut body = Vec::new();
  assert_eq!(
    client
      .read_body_into(net.now(), key, 64, &mut body)
      .unwrap(),
    BodyRead::End
  );
  assert_eq!(body, b"recovered");
  client.release(net.now(), key);
}

#[test]
fn keep_alive_deferral_edge_cases() {
  let certs = Ed25519Certs::new(fast_provider());
  let sa = addr("192.0.2.2:443");

  // 1. Fractional local idle timeout (10.0005 s) is truncated by quinn-proto to 10.000 s.
  // Keep-alive must still send PINGs instead of treating the 10.000 s Idle timer as earlier.
  {
    let start = epoch();
    let c_timeouts = Timeouts::client()
      .with_idle(Some(Duration::from_nanos(10_000_500_000)))
      .with_response_head(Some(Duration::from_secs(30)));
    let s_timeouts = Timeouts::server().with_idle(Some(Duration::from_secs(75)));
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        c_timeouts,
        Some(Duration::from_secs(3)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), s_timeouts),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(9108, start);
    let ca = client_addr(243);
    let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/fractional-idle"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let dl = net.now() + Duration::from_secs(1);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      dl,
      (&mut ce, &mut se),
      |_, _, _, s_ev| s_ev.iter().any(|e| matches!(e, Event::Head(_))),
    );
    let skey = se
      .iter()
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap();
    let _ = server.take_request(skey).unwrap();
    ce.clear();
    se.clear();
    let pings_before = client.get(cid).unwrap().quic.stats().frame_tx.ping;

    let hold_until = net.now() + Duration::from_secs(14);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      hold_until,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    assert_eq!(
      client.stage(cid),
      Stage::Open,
      "fractional local idle timeout must not defer keep-alive until Idle expiry"
    );
    assert!(
      client.get(cid).unwrap().quic.stats().frame_tx.ping >= pings_before + 3,
      "client must transmit keep-alive PINGs across 14 s with 10.0005 s idle and 3 s keep-alive"
    );
    client.release(net.now(), key);
  }

  // 2. First ACK-eliciting upload after a quiet period extends QUIC's Idle timer, and our idle
  // lower bound tracks that extension so keep-alive continues deferring to a viable PTO beyond
  // `last_heard_at + idle`.
  {
    let start = epoch();
    let normal_delay = Duration::from_millis(80);
    let normal_plan = Plan::new().with_delay(normal_delay..normal_delay);
    let c_timeouts = Timeouts::client()
      .with_idle(Some(Duration::from_secs(30)))
      .with_response_head(Some(Duration::from_secs(60)))
      .with_write(Some(Duration::from_secs(60)));
    let s_timeouts = Timeouts::server().with_idle(Some(Duration::from_secs(60)));
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        c_timeouts,
        Some(Duration::from_secs(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut server = Engine::<Server>::new(
      make_server_cfg(&certs, default_test_limits(true), s_timeouts),
      ShardId::new(0),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(9109, start);
    net.set_plan(normal_plan.clone());
    let ca = client_addr(244);
    let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/delayed-upload"),
        BodyLength::Exact(4),
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let dl = net.now() + Duration::from_secs(2);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      dl,
      (&mut ce, &mut se),
      |_, _, _, s_ev| s_ev.iter().any(|e| matches!(e, Event::Head(_))),
    );
    let skey = se
      .iter()
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap();
    let _ = server.take_request(skey).unwrap();
    // Let PMTUD and initial ACKs settle cleanly.
    let settled = net.now() + Duration::from_secs(2);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      settled,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    let last_heard = client.get(cid).unwrap().last_heard_at.unwrap();
    assert!(client.get(cid).unwrap().idle_reset_armed);

    // Stay quiet for 12 s (< 15 s keep-alive), then send body while dropping server ACKs.
    let upload_at = last_heard + Duration::from_secs(12);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      upload_at,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    let last_heard_before_upload = client.get(cid).unwrap().last_heard_at.unwrap();
    assert!(
      upload_at >= last_heard_before_upload + Duration::from_secs(8),
      "client must stay quiet long enough before upload for idle_base extension to matter"
    );
    assert!(client.get(cid).unwrap().idle_reset_armed);
    let pings_before = client.get(cid).unwrap().quic.stats().frame_tx.ping;
    net.set_plan(Plan::new().with_loss(1000));
    client
      .send(net.now(), key, Bytes::from(b"body".to_vec()))
      .unwrap();
    client.finish(net.now(), key, None).unwrap();

    // Flush the upload packet; verify idle_base advanced to upload_at (Idle -> upload_at + 30 s).
    let mut buf = Vec::with_capacity(4096);
    super::flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    assert_eq!(
      client.get(cid).unwrap().idle_base,
      Some(upload_at),
      "first ACK-eliciting transmit after receipt must extend idle_base"
    );
    assert!(!client.get(cid).unwrap().idle_reset_armed);

    // Drive past `last_heard_before_upload + 34 s` (past the stale 30 s floor, before the
    // extended Idle): keep-alive must STILL defer rather than firing a bare PING that starves PTO.
    let check_at = last_heard_before_upload + Duration::from_secs(34);
    drive_to_time_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      check_at,
      (&mut ce, &mut se),
      |_, _, _, _| false,
    );
    assert_eq!(client.stage(cid), Stage::Open);
    assert_eq!(
      client.get(cid).unwrap().last_heard_at,
      Some(last_heard_before_upload)
    );
    assert_eq!(
      client.get(cid).unwrap().quic.stats().frame_tx.ping,
      pings_before,
      "keep-alive must use extended idle_base and not inject a PING past last_heard + idle"
    );
    client.release(net.now(), key);
  }

  // 3. An ACK-only transmission (delayed ACK for a peer PING) must not satisfy a deferred
  // keep-alive: once the delayed ACK leaves and only Idle remains, keep-alive must fire PING
  // immediately before Idle expires.
  {
    let start = epoch();
    let tiny_delay = Duration::from_millis(1);
    let tiny_plan = Plan::new().with_delay(tiny_delay..tiny_delay);
    let c_timeouts = Timeouts::client()
      .with_idle(Some(Duration::from_millis(35)))
      .with_response_head(Some(Duration::from_secs(5)));
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        c_timeouts,
        Some(Duration::from_millis(15)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(9110, start);
    net.set_plan(tiny_plan);
    let ca = client_addr(245);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_idle_timeout(Some(
      crate::quic::IdleTimeout::try_from(Duration::from_secs(10)).unwrap(),
    ));
    let mut peer = BarePeer::server(&certs, sa, t);
    let cid = client.connect(start, sa, SERVER_NAME).unwrap();
    let mut evs = Vec::new();
    let dl = start + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, e| {
        p.connected
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Connected(id) if *id == cid))
      },
    );
    let _ = peer.open_h3_critical(&[]);
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/ack-only-defer"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, _| !p.opened_bi.is_empty(),
    );

    // Wait briefly so handshake/request ACKs finish, then have peer send a PING so client arms
    // its 25 ms delayed ACK timer (`MaxAckDelay < 35 ms Idle`, after `15 ms keep_alive`).
    let settle = net.now() + Duration::from_millis(10);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      settle,
      &mut evs,
      |_, _, _| false,
    );
    peer.conn.as_mut().unwrap().ping();
    let pings_before = client.get(cid).unwrap().quic.stats().frame_tx.ping;

    // Drive 60 ms (> 35 ms idle): client must defer at +15 ms for the 25 ms delayed ACK, NOT
    // treat that ACK-only transmit as satisfying keep-alive, and send a PING at +25 ms to stay
    // alive past 35 ms.
    let survive_until = net.now() + Duration::from_millis(60);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      survive_until,
      &mut evs,
      |_, _, _| false,
    );
    assert_eq!(
      client.stage(cid),
      Stage::Open,
      "ACK-only delayed ACK must not satisfy deferred keep-alive and let 35 ms Idle expire"
    );
    assert!(
      client.get(cid).unwrap().quic.stats().frame_tx.ping > pings_before,
      "keep-alive must transmit a PING after the ACK-only delayed ACK leaves"
    );
    client.release(net.now(), key);
  }

  // 4. An inbound frame that cancels a deferred PTO must tighten `self.next` / `poll_timeout()` to
  // the new earlier keep-alive deadline instead of sleeping through to the stale PTO deadline.
  {
    let start = epoch();
    let delay = Duration::from_millis(150);
    let normal_plan = Plan::new().with_delay(delay..delay);
    let c_timeouts = Timeouts::client()
      .with_idle(Some(Duration::from_secs(30)))
      .with_response_head(Some(Duration::from_secs(60)));
    let mut client = Engine::<Client>::new(
      make_client_cfg(
        &certs,
        default_test_limits(false),
        c_timeouts,
        Some(Duration::from_secs(1)),
      ),
      false,
      start,
    )
    .unwrap();
    let mut net = SimNet::new(9111, start);
    net.set_plan(normal_plan.clone());
    let ca = client_addr(246);
    let mut t = BarePeer::transport_from_limits(Limits::server());
    t.max_idle_timeout(Some(
      crate::quic::IdleTimeout::try_from(Duration::from_secs(30)).unwrap(),
    ));
    let mut peer = BarePeer::server(&certs, sa, t);
    let cid = client.connect(start, sa, SERVER_NAME).unwrap();
    let mut evs = Vec::new();
    let dl = start + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |_, p, e| {
        p.connected
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Connected(id) if *id == cid))
      },
    );
    let _ = peer.open_h3_critical(&[]);

    let settled = net.now() + Duration::from_secs(2);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      settled,
      &mut evs,
      |_, _, _| false,
    );
    evs.clear();

    // Drop traffic while sending a request so PTO backs off well past the 1 s keep-alive and
    // keep-alive defers to a future PTO (>= 3 s ahead).
    net.set_plan(Plan::new().with_loss(1000));
    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/cancel-defer"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let defer_by = net.now() + Duration::from_secs(10);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      defer_by,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .unwrap()
          .clk_keep_alive_defer
          .is_some_and(|(d, _)| d.saturating_duration_since(c.now) >= Duration::from_secs(3))
      },
    );
    let (deferred_to, _) = client
      .get(cid)
      .unwrap()
      .clk_keep_alive_defer
      .expect("keep-alive must have deferred to a backed-off PTO >= 3 s away");

    // Restore the link and have the peer send a PING so the client hears a frame, cancels the
    // deferral, and immediately tightens `conn.next` and `poll_timeout()` to `now + 1 s`
    // (earlier than `deferred_to`).
    net.set_plan(normal_plan);
    peer.conn.as_mut().unwrap().ping();
    let hear_dl = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      hear_dl,
      &mut evs,
      |c, _, _| c.get(cid).unwrap().clk_keep_alive_defer.is_none(),
    );
    let heard_at = net.now();
    let conn_next = client
      .get(cid)
      .unwrap()
      .next
      .expect("conn.next must remain armed after deferral cancellation");
    assert!(
      conn_next < deferred_to,
      "conn.next ({conn_next:?}) must tighten below stale deferred PTO ({deferred_to:?})"
    );
    assert!(
      conn_next <= heard_at + Duration::from_millis(1_100),
      "conn.next ({conn_next:?}) must wake within the 1 s keep-alive interval after {heard_at:?}"
    );

    // Advance past QUIC's 25 ms MaxAckDelay so QUIC's own next timer is still the backed-off PTO
    // (`>= deferred_to`), proving `Engine::poll_timeout()` itself tightened to `conn.next`.
    let after_ack = heard_at + Duration::from_millis(50);
    drive_to_time_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      after_ack,
      &mut evs,
      |_, _, _| false,
    );
    let next_to = client
      .poll_timeout()
      .expect("poll_timeout must remain armed after delayed ACK clears");
    assert!(
      next_to < deferred_to,
      "poll_timeout ({next_to:?}) must tighten below stale deferred PTO ({deferred_to:?})"
    );
    assert!(
      next_to <= heard_at + Duration::from_millis(1_100),
      "poll_timeout ({next_to:?}) must wake within the 1 s keep-alive interval after {heard_at:?}"
    );
    client.release(net.now(), key);
  }
}
