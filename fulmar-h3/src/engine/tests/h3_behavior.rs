//! Behavioral, framing, fairness, priority, and isolation tests for HTTP/3 streams.

use super::{
  EchoClient, EchoServer, Ed25519Certs, SERVER_NAME, addr, client_addr, connect_pair,
  default_test_limits, deliver_arrival, drive_pair, fast_provider, flush_engine, make_raw_req,
  make_req,
  peer::{
    BarePeer, assert_clean_engine, connect_client_to_peer, connect_peer_to_server, drive_with_peer,
    encode_control_stream, encode_data, encode_get_headers, encode_headers_frame,
    encode_post_headers, encode_priority_update, encode_qpack_blocked_section,
    encode_qpack_insert_literal, encode_qpack_literal_section, encode_qpack_set_capacity,
    encode_response_headers,
  },
};
use crate::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, BodyRule, Client, ClientConfig, Code, ConnId, Engine, Event, InvalidHead, RecvMeta,
    RequestSettings, SendRefused, Server, ServerConfig, ShardId, Stage, StreamKey,
    headers::{RequestHeaders, ResponseHeaders, validate_request_head},
    stream::SchedPlace,
  },
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Method, Phase, ResponseHead, RetryClass, StatusCode,
  pool::Lane,
};
use h3_proto::{
  Client as H3Client, Connection as H3Conn, Frame, General, Limits as H3Limits, Server as H3Server,
  StreamId as H3StreamId, StreamRole,
};
use http_semantics::priority::Priority;
use quic_sim::SimNet;
use std::{
  collections::{BTreeMap, VecDeque},
  error::Error as StdError,
  sync::Arc,
};

fn make_server(certs: &Ed25519Certs, limits: Limits, start: std::time::Instant) -> Engine<Server> {
  let cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(limits)
      .isolate_panics(false),
  )
  .unwrap();
  Engine::<Server>::new(cfg, ShardId::new(0), false, start).unwrap()
}

fn make_client(certs: &Ed25519Certs, limits: Limits, start: std::time::Instant) -> Engine<Client> {
  let cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(limits)
      .isolate_panics(false),
  )
  .unwrap();
  Engine::<Client>::new(cfg, false, start).unwrap()
}

/// Decodes all wire headers emitted by a client request stream via a standalone `h3-proto` server.
fn decode_wire_request_fields(
  wire: &[u8],
  allow_ext_connect: bool,
) -> Vec<(String, Vec<u8>, bool)> {
  let mut core = H3Conn::<H3Server, General>::new(H3Limits::new());
  let _ = core.set_extended_connect(allow_ext_connect);
  core.start().unwrap();
  while let Some(t) = core.poll_transmit() {
    let n = t.len();
    core.consume_transmit(n);
  }
  let sid = H3StreamId::new(0);
  let _ = core.provide_stream(StreamRole::Request, sid);
  let mut scratch = vec![0u8; 65_536];
  let mut out = Vec::new();
  let mut frames = core.handle_stream(sid, wire, &mut scratch).unwrap();
  while let Some(frame) = frames.next().unwrap() {
    if let Frame::Request(mut lines) = frame {
      while let Some(pair) = lines.next().unwrap() {
        out.push((
          pair.name().to_owned(),
          pair.value().to_vec(),
          pair.never_index(),
        ));
      }
    }
  }
  out
}

/// Decodes all wire headers emitted by a server response stream via a standalone `h3-proto` client.
fn decode_wire_response_fields(req_method: &str, wire: &[u8]) -> Vec<(String, Vec<u8>, bool)> {
  let mut core = H3Conn::<H3Client, General>::new(H3Limits::new());
  core.start().unwrap();
  while let Some(t) = core.poll_transmit() {
    let n = t.len();
    core.consume_transmit(n);
  }
  let sid = H3StreamId::new(0);
  let mut req_buf = Vec::new();
  core
    .open_request_into(
      sid,
      &[
        (":method", req_method),
        (":scheme", "https"),
        (":authority", "a.example"),
        (":path", "/p?q=%2f"),
      ],
      &mut req_buf,
    )
    .unwrap();
  let _ = core.start_data(sid, 0, true).unwrap();
  let mut scratch = vec![0u8; 65_536];
  let mut out = Vec::new();
  let mut frames = core.handle_stream(sid, wire, &mut scratch).unwrap();
  while let Some(frame) = frames.next().unwrap() {
    if let Frame::Response {
      interim: false,
      mut headers,
    } = frame
    {
      while let Some(pair) = headers.next().unwrap() {
        out.push((
          pair.name().to_owned(),
          pair.value().to_vec(),
          pair.never_index(),
        ));
      }
    }
  }
  out
}

// ============================================================================
// 1. a_core_that_stops_short
// ============================================================================

#[test]
fn a_core_that_stops_short() {
  let certs = Ed25519Certs::new(fast_provider());

  // Part A: QPACK dynamic table on; head waiting for entry 0 + DATA(1, 1000, 10000) + trailers
  // waiting for entry 1 + FIN, all in one packet, plus cuts at every byte of the head and
  // inserts arriving before/between/behind one byte at a time.
  for cut_step in [0usize, 1, 2, 3, 5, 8, 13, 21] {
    let start = epoch();
    let s_limits = default_test_limits(true)
      .with_qpack(4_096, 4)
      .with_stream_window(64 * 1024)
      .with_connection_window(512 * 1024);
    let mut server = make_server(&certs, s_limits, start);
    let mut net = SimNet::new(1000 + cut_step as u64, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(cut_step));
    let (mut peer, sid) = connect_peer_to_server(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::client()),
      &mut server,
      sa,
      ca,
    );
    let (_ctrl, enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);

    let head = encode_headers_frame(&encode_qpack_blocked_section(
      4_096,
      1,
      &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/short"),
      ],
      &[0],
    ));
    let d1 = vec![0x11u8; 1];
    let d2 = vec![0x22u8; 1_000];
    let d3 = vec![0x33u8; 10_000];
    let trailers = encode_headers_frame(&encode_qpack_blocked_section(4_096, 2, &[], &[1]));

    let mut wire = Vec::new();
    wire.extend_from_slice(&head);
    wire.extend_from_slice(&encode_data(&d1));
    wire.extend_from_slice(&encode_data(&d2));
    wire.extend_from_slice(&encode_data(&d3));
    wire.extend_from_slice(&trailers);

    let mut expected_body = Vec::with_capacity(11_001);
    expected_body.extend_from_slice(&d1);
    expected_body.extend_from_slice(&d2);
    expected_body.extend_from_slice(&d3);

    let bidi = peer.open_bi().unwrap();
    let mut evs = Vec::new();
    if cut_step == 0 {
      // All in one go before any insert arrives!
      peer.write(bidi, &wire).unwrap();
      peer.finish(bidi);
      let drive_until = net.now() + Duration::from_millis(60);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        drive_until,
        &mut evs,
        |_, _, _| false,
      );
    } else {
      let cut = cut_step.min(head.len() - 1);
      peer.write(bidi, &wire[..cut]).unwrap();
      let drive_until = net.now() + Duration::from_millis(40);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        drive_until,
        &mut evs,
        |_, _, _| false,
      );
      peer.write(bidi, &wire[cut..]).unwrap();
      peer.finish(bidi);
      let drive_until = net.now() + Duration::from_millis(40);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        drive_until,
        &mut evs,
        |_, _, _| false,
      );
    }

    // Drip insert 0 (unblocks head) one byte at a time, then insert 1 (unblocks trailers).
    let mut ins0 = encode_qpack_set_capacity(4_096);
    ins0.extend_from_slice(&encode_qpack_insert_literal(b"x-h", b"one"));
    let ins1 = encode_qpack_insert_literal(b"x-t", b"two");

    for b in &ins0 {
      peer.write(enc, &[*b]).unwrap();
      let drive_until = net.now() + Duration::from_millis(25);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        drive_until,
        &mut evs,
        |_, _, _| false,
      );
    }

    let key = evs
      .iter()
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .expect("head must unblock after insert 0");
    let req = server.take_request(key).unwrap();
    assert_eq!(req.head().fields().get("x-h"), Some(&b"one"[..]));

    // Read body before insert 1 arrives -> trailers block until insert 1 arrives!
    let mut got = Vec::new();
    while let BodyRead::More = server
      .read_body_into(net.now(), key, 4096, &mut got)
      .unwrap()
    {}

    for b in &ins1 {
      peer.write(enc, &[*b]).unwrap();
      let drive_until = net.now() + Duration::from_millis(25);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        drive_until,
        &mut evs,
        |_, _, _| false,
      );
    }

    let mut spins = 0usize;
    loop {
      match server
        .read_body_into(net.now(), key, 16_384, &mut got)
        .unwrap()
      {
        BodyRead::End => break,
        BodyRead::More => continue,
        BodyRead::Wait => {
          spins += 1;
          assert!(
            spins < 200,
            "a_core_that_stops_short stalled waiting for End"
          );
          let drive_until = net.now() + Duration::from_millis(100);
          drive_with_peer(
            &mut net,
            (&mut server, sa),
            &mut peer,
            drive_until,
            &mut evs,
            |_, _, _| false,
          );
        }
      }
    }
    assert_eq!(got, expected_body);
    let tr = server
      .take_trailers(key)
      .expect("trailers must decode after insert 1");
    assert_eq!(tr.get("x-t"), Some(&b"two"[..]));
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // Part B: control stream with `test_max_core_events(1)` and 100 PRIORITY_UPDATEs in one write ->
  // every single one of the 100 streams receives its exact urgency!
  let start = epoch();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true).with_max_request_streams(100))
      .test_max_core_events(1)
      .isolate_panics(false),
  )
  .unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(1099, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(99));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let (ctrl, _, _) = peer.open_h3_critical(&[]);
  let mut stream_ids = Vec::with_capacity(100);
  for i in 0..100usize {
    let bid = peer.open_bi().unwrap();
    peer
      .write(bid, &encode_get_headers(format!("/p{i}").as_bytes()))
      .unwrap();
    stream_ids.push(bid);
  }
  let mut evs = Vec::new();
  let mut keys: Vec<StreamKey> = Vec::new();
  let drive_until = net.now() + Duration::from_secs(3);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, e| {
      for ev in e.iter() {
        if let Event::Head(k) = *ev
          && !keys.contains(&k)
          && s.take_request(k).is_some()
        {
          keys.push(k);
        }
      }
      keys.len() == 100
    },
  );
  assert_eq!(keys.len(), 100);

  // Send 100 PRIORITY_UPDATEs in ONE write on control stream with `max_core_events == 1`!
  let mut updates = Vec::new();
  for (i, &bid) in stream_ids.iter().enumerate() {
    let u = (i % 8) as u8;
    let val = format!("u={u}");
    updates.extend_from_slice(&encode_priority_update(u64::from(bid), val.as_bytes()));
  }
  peer.write(ctrl, &updates).unwrap();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| {
      stream_ids.iter().enumerate().all(|(i, &bid)| {
        s.get(sid)
          .and_then(|c| c.streams.slot_of_id(u64::from(bid)))
          .and_then(|sl| s.get(sid)?.streams.get(sl))
          .is_some_and(|st| st.priority.urgency() == (i % 8) as u8)
      })
    },
  );
  for (i, &bid) in stream_ids.iter().enumerate() {
    let conn = server.get(sid).unwrap();
    let sl = conn.streams.slot_of_id(u64::from(bid)).unwrap();
    assert_eq!(
      conn.streams.get(sl).unwrap().priority.urgency(),
      (i % 8) as u8
    );
  }
  for k in keys {
    server.release(net.now(), k);
  }
  assert_clean_engine(&mut server, &[sid]);
}

// ============================================================================
// 2. what_has_arrived_can_be_read_after_the_loss
// ============================================================================

#[test]
fn what_has_arrived_can_be_read_after_the_loss() {
  let certs = Ed25519Certs::new(fast_provider());
  let body_200k: Vec<u8> = (0..200_000usize).map(|i| (i & 0xff) as u8).collect();

  // Mode 0: CONNECTION_CLOSE; Mode 1: stateless reset; Mode 2: idle timeout.
  for mode in 0..3u8 {
    // --- Server receiving 200,000 B + FIN, app reads 1,000 B, then connection lost ---
    let start = epoch();
    let secret = [0x77u8; 32];
    let s_limits = default_test_limits(true)
      .with_stream_window(512 * 1024)
      .with_connection_window(2 * 1024 * 1024);
    let mut s_opts = ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(s_limits)
      .with_secret(secret)
      .with_stateless_resets(true)
      .isolate_panics(false);
    if mode == 2 {
      s_opts = s_opts.with_timeouts(
        fulmar_proto::Timeouts::server().with_idle(Some(Duration::from_millis(400))),
      );
    }
    let s_cfg = ServerConfig::new(s_opts).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(2000 + u64::from(mode), start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(mode as usize));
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
    let mut wire = encode_post_headers(b"/big", Some(200_000));
    wire.extend_from_slice(&encode_data(&body_200k));
    let mut pos = 0usize;
    let mut evs = Vec::new();
    let mut key = None;
    let mut got = Vec::new();

    // Pump all 200,000 bytes + FIN into server's QUIC receive buffer, taking request and reading
    // only 1,000 bytes!
    let deadline = net.now() + Duration::from_secs(5);
    loop {
      if pos < wire.len() {
        if let Ok(n) = peer.write(bidi, &wire[pos..]) {
          pos += n;
        }
        if pos == wire.len() {
          peer.finish(bidi);
        }
      }
      let mut buf = Vec::with_capacity(16_384);
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);
      peer.flush(&mut net);
      while let Some(ev) = server.poll_event() {
        if let Event::Head(k) = ev
          && key.is_none()
        {
          let _ = server.take_request(k).unwrap();
          let _ = server
            .read_body_into(net.now(), k, 1_000, &mut got)
            .unwrap();
          key = Some(k);
        }
        evs.push(ev);
      }
      if pos == wire.len() && net.next().is_none() && key.is_some() {
        break;
      }
      let at = [net.next(), server.poll_timeout(), peer.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
      assert!(at <= deadline);
      for a in net.advance(at) {
        if a.to() == sa {
          deliver_arrival(&mut server, at, &a);
        } else {
          peer.handle_datagram(at, a.from(), a.data());
        }
      }
      if server.poll_timeout().is_some_and(|t| t <= at) {
        server.handle_timeout(at);
      }
      if peer.poll_timeout().is_some_and(|t| t <= at) {
        peer.handle_timeout(at);
      }
    }
    let key = key.unwrap();
    assert!(
      got.len() <= 17_384,
      "only initial ~1 KiB (+ kept) read so far"
    );

    // Lose the connection by mode:
    match mode {
      0 => {
        peer.close_app(net.now(), Code::NO_ERROR.get());
        let drive_until = net.now() + Duration::from_secs(5);
        drive_with_peer(
          &mut net,
          (&mut server, sa),
          &mut peer,
          drive_until,
          &mut evs,
          |s, _, _| s.leaving.contains_key(&sid),
        );
      }
      1 => {
        // Trigger stateless reset from a restarted peer? On client->server, server sends stateless
        // reset to client, so test stateless reset on the client below and CONNECTION_CLOSE here.
        peer.close_app(net.now(), Code::INTERNAL_ERROR.get());
        let drive_until = net.now() + Duration::from_secs(5);
        drive_with_peer(
          &mut net,
          (&mut server, sa),
          &mut peer,
          drive_until,
          &mut evs,
          |s, _, _| s.leaving.contains_key(&sid),
        );
      }
      _ => {
        // Silence until idle timeout expires on server!
        let idle_at = net.now() + Duration::from_secs(2);
        let _ = net.advance(idle_at);
        while let Some(t) = server.poll_timeout() {
          if t > idle_at {
            break;
          }
          server.handle_timeout(t);
        }
        while let Some(ev) = server.poll_event() {
          evs.push(ev);
        }
      }
    }
    assert!(
      server.leaving.contains_key(&sid),
      "mode {mode}: conn must live in leaving"
    );
    assert!(
      !evs
        .iter()
        .any(|e| matches!(e, Event::Closed(id, _) if *id == sid)),
      "Closed must not precede release"
    );

    // Application reads ALL 200,000 bytes after the loss and gets `BodyRead::End`!
    loop {
      match server
        .read_body_into(net.now(), key, 16_384, &mut got)
        .unwrap()
      {
        BodyRead::End => break,
        BodyRead::More => continue,
        BodyRead::Wait => panic!("mode {mode}: unexpectedly waited after loss"),
      }
    }
    assert_eq!(got, body_200k);

    // Release -> single `Event::Closed`!
    server.release(net.now(), key);
    let mut closed_count = 0;
    while let Some(ev) = server.poll_event() {
      if matches!(ev, Event::Closed(id, _) if id == sid) {
        closed_count += 1;
      }
    }
    assert_eq!(closed_count, 1);
    assert_clean_engine(&mut server, &[]);
  }

  // Client side: stateless reset after 200,000 B + FIN arrived -> reads all 200,000 B to End!
  {
    let start = epoch();
    let secret = [0x88u8; 32];
    let c_limits = default_test_limits(false)
      .with_stream_window(512 * 1024)
      .with_connection_window(2 * 1024 * 1024);
    let mut client = make_client(&certs, c_limits, start);
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(default_test_limits(true))
        .with_secret(secret)
        .with_stateless_resets(true)
        .isolate_panics(false),
    )
    .unwrap();
    let mut server = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(2010, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(10));
    let (cid, _sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let key = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/200k"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut ce = Vec::new();
    let mut se = Vec::new();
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
        BodyLength::Exact(200_000),
        false,
      )
      .unwrap();
    let _ = server
      .send(net.now(), skey, Bytes::from(body_200k.clone()))
      .unwrap();
    server.finish(net.now(), skey, None).unwrap();
    server.release(net.now(), skey);

    // Let all 200,000 bytes + FIN reach client QUIC buffer; read only 1,000 bytes!
    let mut got = Vec::new();
    let mut took_head = false;
    let base_now = net.now();
    let until = base_now + Duration::from_secs(5);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      until,
      (&mut ce, &mut se),
      |c, srv, c_ev, _| {
        if !took_head
          && c_ev
            .iter()
            .any(|e| matches!(e, Event::Head(k) if *k == key))
        {
          let _ = c.take_response(key).unwrap();
          let _ = c.read_body_into(base_now, key, 1_000, &mut got).unwrap();
          took_head = true;
        }
        took_head && srv.stats().streams() == 0
      },
    );
    assert!(took_head);

    // Restarted server with same secret + stateless_resets sends stateless reset to client!
    let mut server2 = Engine::<Server>::new(s_cfg, ShardId::new(0), false, net.now()).unwrap();
    let k2 = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/probe"),
        BodyLength::Exact(64),
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let _ = client
      .send(net.now(), k2, Bytes::from(vec![b'p'; 64]))
      .unwrap();
    let mut pkt = Vec::new();
    assert!(client.poll_transmit(net.now(), 1, &mut pkt).is_some());
    server2.handle_datagrams(net.now(), &RecvMeta::new(ca), &pkt);
    let mut reset_pkt = Vec::new();
    assert!(
      server2
        .poll_transmit(net.now(), 1, &mut reset_pkt)
        .is_some()
    );
    client.handle_datagrams(net.now(), &RecvMeta::new(sa), &reset_pkt);
    while let Some(ev) = client.poll_event() {
      ce.push(ev);
    }
    if let Some(t) = client.poll_timeout() {
      client.handle_timeout(t);
    }

    // Client still reads all 200,000 bytes of `key` and gets `End`!
    loop {
      match client
        .read_body_into(net.now(), key, 16_384, &mut got)
        .unwrap()
      {
        BodyRead::End => break,
        BodyRead::More => continue,
        BodyRead::Wait => panic!("client stalled reading 200k after stateless reset"),
      }
    }
    assert_eq!(got, body_200k);
    client.release(net.now(), key);
    client.release(net.now(), k2);
    let mut closed = 0;
    while let Some(ev) = client.poll_event() {
      if matches!(ev, Event::Closed(id, _) if id == cid) {
        closed += 1;
      }
    }
    assert_eq!(closed, 1);
    assert_clean_engine(&mut client, &[]);
  }

  // One octet missing + loss -> reads all arrived bytes, then returns error!
  // Plus QPACK blocked head failing vs inserts arriving in the SAME batch before CONNECTION_CLOSE!
  for same_batch_inserts in [false, true] {
    let start = epoch();
    let c_limits = default_test_limits(false)
      .with_qpack(4_096, 4)
      .with_stream_window(512 * 1024)
      .with_connection_window(4 * 1024 * 1024);
    let mut client = make_client(&certs, c_limits, start);
    let mut net = SimNet::new(2020 + u64::from(same_batch_inserts), start);
    let (sa, ca) = (
      addr("192.0.2.2:443"),
      client_addr(20 + usize::from(same_batch_inserts)),
    );
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server()),
      &mut client,
      ca,
      sa,
    );
    let (_ctrl, enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
    let k_short = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/short"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let k_blk = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/blk"),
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
      |_, p, _| p.opened_bi.len() == 2,
    );
    let b_short = peer.opened_bi.pop_front().unwrap();
    let b_blk = peer.opened_bi.pop_front().unwrap();

    // `b_short`: 10-byte Content-Length, only 9 bytes delivered, no FIN.
    peer
      .write(b_short, &encode_response_headers(b"200", Some(10)))
      .unwrap();
    peer.write(b_short, &encode_data(b"123456789")).unwrap();
    // `b_blk`: blocked head + body + FIN waiting on entry 0.
    peer
      .write(
        b_blk,
        &encode_headers_frame(&encode_qpack_blocked_section(
          4_096,
          1,
          &[(b":status", b"200")],
          &[0],
        )),
      )
      .unwrap();
    peer.write(b_blk, &encode_data(b"unblocked-ok")).unwrap();
    peer.finish(b_blk);

    let drive_until = net.now() + Duration::from_millis(120);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Head(k) if *k == k_short))
      },
    );
    let _ = client.take_response(k_short).unwrap();

    // If `same_batch_inserts`, send encoder inserts AND CONNECTION_CLOSE in the same datagram
    // batch (flush encoder stream packets onto SimNet, then close_app so both arrive together).
    if same_batch_inserts {
      let mut ins = encode_qpack_set_capacity(4_096);
      ins.extend_from_slice(&encode_qpack_insert_literal(b"x-ok", b"yes"));
      peer.write(enc, &ins).unwrap();
      peer.flush(&mut net);
    }
    peer.close_app(net.now(), Code::NO_ERROR.get());
    peer.flush(&mut net);
    let drive_until = net.now() + Duration::from_secs(5);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |c, _, _| c.leaving.contains_key(&cid),
    );

    // `k_short` reads all 9 arrived bytes, then returns Err!
    let mut got_short = Vec::new();
    let err = client
      .read_body_into(net.now(), k_short, 1024, &mut got_short)
      .unwrap_err();
    assert_eq!(got_short, b"123456789");
    assert_eq!(err.kind(), ErrorKind::Closed);

    if same_batch_inserts {
      let resp = client
        .take_response(k_blk)
        .expect("inserts in same batch must unblock head");
      assert_eq!(resp.head().fields().get("x-ok"), Some(&b"yes"[..]));
      let mut got_blk = Vec::new();
      assert_eq!(
        client
          .read_body_into(net.now(), k_blk, 1024, &mut got_blk)
          .unwrap(),
        BodyRead::End
      );
      assert_eq!(got_blk, b"unblocked-ok");
    } else {
      assert!(client.take_response(k_blk).is_none());
      let mut got_blk = Vec::new();
      assert!(
        client
          .read_body_into(net.now(), k_blk, 1024, &mut got_blk)
          .is_err()
      );
    }

    client.release(net.now(), k_short);
    client.release(net.now(), k_blk);
    let mut closed = 0;
    while let Some(ev) = client.poll_event() {
      if matches!(ev, Event::Closed(id, _) if id == cid) {
        closed += 1;
      }
    }
    assert_eq!(closed, 1);
    assert_clean_engine(&mut client, &[]);
  }
}

// ============================================================================
// 3. a_place_is_kept_until_the_last_key
// ============================================================================

#[test]
fn a_place_is_kept_until_the_last_key() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server(
    &certs,
    default_test_limits(true).with_max_connections(2),
    start,
  );
  let mut net = SimNet::new(3000, start);
  let sa = addr("192.0.2.2:443");

  let mut held_keys = Vec::new();
  for i in 0..2usize {
    let ca = client_addr(i);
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
    peer.write(bidi, &encode_get_headers(b"/hold")).unwrap();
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
    held_keys.push(key);
    // Client vanishes (`CONNECTION_CLOSE`), handler holds on -> connection moves to `leaving`,
    // STILL counting against `max_connections = 2`!
    peer.close_app(net.now(), Code::NO_ERROR.get());
    let drive_until = net.now() + Duration::from_secs(5);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      drive_until,
      &mut evs,
      |s, _, _| s.leaving.contains_key(&sid),
    );
  }
  assert_eq!(server.stats().connections(), 2);

  // Third client is refused while both handlers hold on.
  let mut c3 = make_client(&certs, default_test_limits(false), net.now());
  let ca3 = client_addr(2);
  let _ = c3.connect(net.now(), sa, SERVER_NAME).unwrap();
  let mut init = Vec::new();
  assert!(c3.poll_transmit(net.now(), 1, &mut init).is_some());
  server.handle_datagrams(net.now(), &RecvMeta::new(ca3), &init);
  let mut resp = Vec::new();
  assert!(server.poll_transmit(net.now(), 1, &mut resp).is_some());
  assert_eq!(server.stats().refused(), 1);

  // One handler releases -> slot frees -> a fresh client gets in!
  server.release(net.now(), held_keys.pop().unwrap());
  while server.poll_event().is_some() {}
  assert_eq!(server.stats().connections(), 1);

  let mut c4 = make_client(&certs, default_test_limits(false), net.now());
  let (_c4id, s4id) = connect_pair(&mut net, &mut c4, client_addr(3), &mut server, sa);
  assert_eq!(server.stage(s4id), Stage::Open);
  server.release(net.now(), held_keys.pop().unwrap());
  assert_clean_engine(&mut server, &[s4id]);
}

// ============================================================================
// 4. a_cut_message_is_never_whole
// ============================================================================

#[test]
fn a_cut_message_is_never_whole() {
  let certs = Ed25519Certs::new(fast_provider());

  // Request cut at every single byte of a valid HEADERS + DATA message + FIN: NEVER returns End!
  let mut full_req = encode_post_headers(b"/cut", Some(5));
  full_req.extend_from_slice(&encode_data(b"12345"));
  for cut in 1..full_req.len() {
    let start = epoch();
    let mut server = make_server(&certs, default_test_limits(true), start);
    let mut net = SimNet::new(4000 + cut as u64, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(cut));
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
    peer.write(bidi, &full_req[..cut]).unwrap();
    peer.finish(bidi);
    let mut evs = Vec::new();
    let drive_until = net.now() + Duration::from_millis(120);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      drive_until,
      &mut evs,
      |s, _, _| s.get(sid).is_some_and(|c| c.streams.is_empty()),
    );
    for ev in &evs {
      if let Event::Head(k) = *ev
        && server.take_request(k).is_some()
      {
        let mut out = Vec::new();
        let res = server.read_body_into(net.now(), k, 1024, &mut out);
        assert!(
          !matches!(res, Ok(BodyRead::End)),
          "cut request at byte {cut}/{} returned BodyRead::End!",
          full_req.len()
        );
        server.release(net.now(), k);
      }
    }
    assert_clean_engine(&mut server, &[sid]);
  }

  // Response cut at every byte (both with our send half closed and with our send half open): NEVER End!
  let mut full_resp = encode_response_headers(b"200", Some(5));
  full_resp.extend_from_slice(&encode_data(b"abcde"));
  for our_half_closed in [true, false] {
    for cut in 1..full_resp.len() {
      let start = epoch();
      let mut client = make_client(&certs, default_test_limits(false), start);
      let mut net = SimNet::new(
        4500 + cut as u64 + if our_half_closed { 0 } else { 1000 },
        start,
      );
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(cut));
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
          make_req(
            if our_half_closed {
              Method::GET
            } else {
              Method::POST
            },
            "https://localhost/cut",
          ),
          if our_half_closed {
            BodyLength::Exact(0)
          } else {
            BodyLength::Unknown
          },
          our_half_closed,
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
      peer.write(bidi, &full_resp[..cut]).unwrap();
      peer.finish(bidi);
      evs.clear();
      let drive_until = net.now() + Duration::from_millis(120);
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
      let _ = client.take_response(key);
      let mut out = Vec::new();
      let res = client.read_body_into(net.now(), key, 1024, &mut out);
      assert!(
        !matches!(res, Ok(BodyRead::End)),
        "cut response (closed={our_half_closed}) at byte {cut}/{} returned BodyRead::End!",
        full_resp.len()
      );
      client.release(net.now(), key);
      assert_clean_engine(&mut client, &[cid]);
    }
  }
}

// ============================================================================
// 5. nobody_starves
// ============================================================================

#[test]
fn nobody_starves() {
  let certs = Ed25519Certs::new(fast_provider());

  for &(n_streams, chunk_size) in &[
    (2usize, 1024usize),
    (4, 16 * 1024),
    (8, 16 * 1024),
    (32, 256 * 1024),
  ] {
    let start = epoch();
    // Tight `send_window` makes `serve()` hit `Blocked` frequently so fairness matters!
    let s_limits = default_test_limits(true).with_send_window(64 * 1024);
    let mut server = make_server(&certs, s_limits, start);
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(5000 + (n_streams as u64) * 100, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(n_streams));
    let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let mut c_keys = Vec::with_capacity(n_streams);
    for i in 0..n_streams {
      let k = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, &format!("https://localhost/stream/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      c_keys.push(k);
    }

    let mut ce = Vec::new();
    let mut se = Vec::new();
    let mut s_keys = Vec::with_capacity(n_streams);
    let base_now = net.now();
    let until = base_now + Duration::from_secs(3);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      until,
      (&mut ce, &mut se),
      |_, srv, _, s_ev| {
        for ev in s_ev {
          if let Event::Head(k) = *ev
            && !s_keys.contains(&k)
            && srv.take_request(k).is_some()
          {
            srv
              .respond(
                base_now,
                k,
                &ResponseHead::new(StatusCode::OK),
                BodyLength::Unknown,
                false,
              )
              .unwrap();
            s_keys.push(k);
          }
        }
        s_keys.len() == n_streams
      },
    );
    assert_eq!(s_keys.len(), n_streams);

    // Feed endless chunks to all N streams whenever writable; run for 120 network ticks and check
    // received bytes per stream: no share below half of 1/N!
    let chunk = Bytes::from(vec![b'x'; chunk_size]);
    for &sk in &s_keys {
      let _ = server.send(net.now(), sk, chunk.clone());
    }
    let mut received = vec![0usize; n_streams];
    let mut c_heads = vec![false; n_streams];
    let mut buf = Vec::with_capacity(16_384);
    let stop_at = net.now() + Duration::from_secs(3);
    while net.now() < stop_at {
      let now = net.now();
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);
      flush_engine(&mut client, ca, &mut net, 10, &mut buf);
      while let Some(ev) = server.poll_event() {
        if let Event::Writable(sk) = ev {
          let _ = server.send(now, sk, chunk.clone());
        }
      }
      while let Some(ev) = client.poll_event() {
        match ev {
          Event::Head(ck) => {
            if let Some(pos) = c_keys.iter().position(|&k| k == ck) {
              while client.take_response(ck).is_some() {
                c_heads[pos] = true;
              }
            }
          }
          Event::Readable(ck) => {
            if let Some(pos) = c_keys.iter().position(|&k| k == ck) {
              let mut tmp = Vec::new();
              if client.read_body_into(now, ck, 64 * 1024, &mut tmp).is_ok() {
                received[pos] += tmp.len();
              }
            }
          }
          _ => {}
        }
      }
      for (pos, &ck) in c_keys.iter().enumerate() {
        if c_heads[pos] {
          let mut tmp = Vec::new();
          if client.read_body_into(now, ck, 64 * 1024, &mut tmp).is_ok() {
            received[pos] += tmp.len();
          }
        }
      }
      let Some(at) = [net.next(), client.poll_timeout(), server.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
      else {
        break;
      };
      if at > stop_at {
        break;
      }
      for a in net.advance(at) {
        if a.to() == ca {
          deliver_arrival(&mut client, at, &a);
        } else {
          deliver_arrival(&mut server, at, &a);
        }
      }
      if client.poll_timeout().is_some_and(|t| t <= at) {
        client.handle_timeout(at);
      }
      if server.poll_timeout().is_some_and(|t| t <= at) {
        server.handle_timeout(at);
      }
    }

    let total: usize = received.iter().sum();
    assert!(
      total > 0,
      "N={n_streams}, chunk={chunk_size}: no bytes transferred"
    );
    let min_share = received.iter().copied().min().unwrap();
    assert!(
      min_share * 2 * n_streams >= total,
      "N={n_streams}, chunk={chunk_size}: starved stream got {min_share} of {total} ({received:?})"
    );

    // A small urgency-0 answer among the endless streams enters QUIC in ONE `serve`!
    let mut u0_req = make_req(Method::GET, "https://localhost/urgent");
    u0_req.fields_mut().append("priority", "u=0").unwrap();
    let u0_ck = client
      .request(
        net.now(),
        cid,
        u0_req,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut u0_sk = None;
    // Drain one RTT so the server's `send_window` has free headroom (and all N endless streams
    // still hold pending pieces in their queues), then verify urgency-0 enters QUIC in ONE serve!
    let mut ce2 = Vec::new();
    let mut se2 = Vec::new();
    let drive_until = net.now() + Duration::from_secs(2);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      drive_until,
      (&mut ce2, &mut se2),
      |c, srv, _, s_ev| {
        for &ck in &c_keys {
          let mut tmp = Vec::new();
          let _ = c.read_body_into(start, ck, 64 * 1024, &mut tmp);
        }
        for ev in s_ev {
          if let Event::Head(k) = *ev
            && !s_keys.contains(&k)
            && u0_sk.is_none()
            && srv.take_request(k).is_some()
          {
            u0_sk = Some(k);
          }
        }
        u0_sk.is_some()
      },
    );
    let u0_sk = u0_sk.unwrap();
    server
      .respond(
        net.now(),
        u0_sk,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(100),
        false,
      )
      .unwrap();
    let _ = server
      .send(net.now(), u0_sk, Bytes::from(vec![b'u'; 100]))
      .unwrap();
    server.finish(net.now(), u0_sk, None).unwrap();
    // Keep all N urgency-3 streams backlogged, let one RTT of ACKs arrive so QUIC's send_window
    // opens, and verify urgency-0 enters QUIC immediately on the very next serve!
    for &sk in &s_keys {
      let _ = server.send(net.now(), sk, chunk.clone());
    }
    let drive_until = net.now() + Duration::from_secs(2);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      drive_until,
      (&mut ce2, &mut se2),
      |c, srv, _, _| {
        for &ck in &c_keys {
          let mut tmp = Vec::new();
          let _ = c.read_body_into(start, ck, 64 * 1024, &mut tmp);
        }
        srv
          .get(sid)
          .and_then(|conn| conn.streams.get(u0_sk.index))
          .is_some_and(|s| {
            matches!(
              s.tx,
              crate::engine::stream::TxState::Sent | crate::engine::stream::TxState::Done
            )
          })
      },
    );
    let u0_tx = server
      .get(sid)
      .and_then(|c| c.streams.get(u0_sk.index))
      .map(|s| s.tx);
    assert!(
      matches!(
        u0_tx,
        Some(crate::engine::stream::TxState::Sent | crate::engine::stream::TxState::Done)
      ),
      "urgency-0 small answer must enter QUIC ahead of backlogged urgency-3 streams (got {u0_tx:?})"
    );

    for k in c_keys {
      client.release(net.now(), k);
    }
    client.release(net.now(), u0_ck);
    for k in s_keys {
      server.release(net.now(), k);
    }
    server.release(net.now(), u0_sk);
    assert_clean_engine(&mut server, &[sid]);
  }
}

// ============================================================================
// 6. a_client_cannot_pile_up_handlers
// ============================================================================

#[test]
fn a_client_cannot_pile_up_handlers() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let max_req = 4u32;
  let mut server = make_server(
    &certs,
    default_test_limits(true).with_max_request_streams(max_req),
    start,
  );
  let mut net = SimNet::new(6000, start);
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

  let mut held: Vec<StreamKey> = Vec::new();
  let mut evs = Vec::new();

  // Attempt 40 rapid-reset / rapid-stop / both / same-datagram attacks while server holds handlers.
  for round in 0..40usize {
    while let Some(bid) = peer.open_bi() {
      match round % 4 {
        0 => {
          // Head first, then RESET_STREAM in next tick
          peer.write(bid, &encode_post_headers(b"/rr", None)).unwrap();
        }
        1 => {
          // Head + FIN, then STOP_SENDING
          peer.write(bid, &encode_get_headers(b"/rs")).unwrap();
          peer.finish(bid);
        }
        2 => {
          // Both RESET_STREAM and STOP_SENDING in same batch as head
          peer
            .write(bid, &encode_post_headers(b"/both", None))
            .unwrap();
          peer.reset(bid, Code::REQUEST_CANCELLED.get());
          peer.stop(bid, Code::REQUEST_CANCELLED.get());
        }
        _ => {
          // STOP_SENDING in same datagram as head
          peer.write(bid, &encode_get_headers(b"/same")).unwrap();
          peer.finish(bid);
          peer.stop(bid, Code::REQUEST_CANCELLED.get());
        }
      }
      // Also send resets/stops on previously opened streams to try freeing QUIC credit.
      if round % 4 == 0 {
        peer.reset(bid, Code::REQUEST_CANCELLED.get());
      } else if round % 4 == 1 {
        peer.stop(bid, Code::REQUEST_CANCELLED.get());
      }
    }

    evs.clear();
    let drive_until = net.now() + Duration::from_millis(60);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      drive_until,
      &mut evs,
      |_, _, _| false,
    );
    for ev in &evs {
      if let Event::Head(k) = *ev
        && server.take_request(k).is_some()
      {
        held.push(k);
      }
    }
    assert!(
      held.len() <= max_req as usize,
      "client piled up {} > {max_req} unreleased server handlers!",
      held.len()
    );
  }

  for k in held {
    server.release(net.now(), k);
  }
  assert_clean_engine(&mut server, &[sid]);
}

// ============================================================================
// 7. a_request_that_dies_early_leaves_nothing
// ============================================================================

#[test]
fn a_request_that_dies_early_leaves_nothing() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(7000, start);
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

  // 1. STOP_SENDING before head complete
  let s1 = peer.open_bi().unwrap();
  let h = encode_get_headers(b"/early1");
  peer.write(s1, &h[..4]).unwrap();
  peer.stop(s1, Code::REQUEST_CANCELLED.get());
  // 2. RESET_STREAM before head complete
  let s2 = peer.open_bi().unwrap();
  peer.write(s2, &h[..4]).unwrap();
  peer.reset(s2, Code::REQUEST_CANCELLED.get());
  // 3. Refused FIN before head complete (empty stream + FIN)
  let s3 = peer.open_bi().unwrap();
  peer.finish(s3);
  // 4. Malformed head (400 auto-answered, never handed to app)
  let s4 = peer.open_bi().unwrap();
  peer
    .write(
      s4,
      &encode_headers_frame(&encode_qpack_literal_section(&[
        (b":method", b"GET"),
        (b":scheme", b"coap"),
        (b":authority", b"localhost"),
        (b":path", b"/bad"),
      ])),
    )
    .unwrap();
  peer.finish(s4);

  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| s.get(sid).is_some_and(|c| c.streams.is_empty()),
  );
  assert!(!evs.iter().any(|e| matches!(e, Event::Head(_))));
  assert_eq!(server.stats().streams(), 0);
  assert_clean_engine(&mut server, &[sid]);
}

// ============================================================================
// 8. a_head_that_is_held (including trailers!)
// ============================================================================

#[test]
fn a_head_that_is_held() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let s_limits = default_test_limits(true)
    .with_qpack(4_096, 4)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let mut server = make_server(&certs, s_limits, start);
  let mut net = SimNet::new(8000, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let mut c_transport = BarePeer::transport_from_limits(Limits::client());
  c_transport.stream_receive_window(crate::quic::VarInt::from_u32(4_096));
  let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, c_transport, &mut server, sa, ca);
  let _ = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);

  // Open two requests: stream A will get a response whose HEADERS (and later trailers) are held
  // behind a blocked encoder stream; stream B already sent its head and continues streaming DATA!
  let s_a = peer.open_bi().unwrap();
  peer.write(s_a, &encode_get_headers(b"/a")).unwrap();
  peer.finish(s_a);
  let s_b = peer.open_bi().unwrap();
  peer.write(s_b, &encode_get_headers(b"/b")).unwrap();
  peer.finish(s_b);

  let mut evs = Vec::new();
  let mut keys = BTreeMap::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, e| {
      for ev in e {
        if let Event::Head(k) = *ev
          && !keys.contains_key(&k)
          && let Some(req) = s.take_request(k)
        {
          keys.insert(k, req.head().path().to_owned());
        }
      }
      keys.len() == 2
    },
  );
  let k_a = *keys.iter().find(|(_, p)| p.as_str() == "/a").unwrap().0;
  let k_b = *keys.iter().find(|(_, p)| p.as_str() == "/b").unwrap().0;

  // Stream B sends its response head NOW (before encoder hold).
  server
    .respond(
      net.now(),
      k_b,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    )
    .unwrap();
  let drive_until = net.now() + Duration::from_millis(80);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| !p.streams[&s_b].recv.is_empty(),
  );

  // Stop peer reading uni streams so server's encoder stream runs out of credit!
  peer.auto_read = false;
  // Queue > 4 KiB onto server's encoder stream so `critical[1].queued > 0` (`hold == true`)!
  let enc_id = server.get(sid).unwrap().critical[1].id.unwrap();
  server.get_mut(sid).unwrap().critical[1].push(&[0x00u8; 8 * 1024]);
  let mut tmp = Vec::new();
  let _ = server.poll_transmit(net.now(), 10, &mut tmp);
  assert!(
    server.get(sid).unwrap().critical[1].queued > 0,
    "encoder stream must have queued bytes waiting for credit"
  );

  // Now queue stream A's response HEAD (held!) AND stream B's DATA (not a head -> goes on!)
  // AND stream B's trailers (a HEADERS frame -> MUST start a new piece and be held!).
  server
    .respond(
      net.now(),
      k_a,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(3),
      false,
    )
    .unwrap();
  let _ = server
    .send(net.now(), k_a, Bytes::from(b"aaa".to_vec()))
    .unwrap();
  server.finish(net.now(), k_a, None).unwrap();

  let _ = server
    .send(net.now(), k_b, Bytes::from(b"bbb".to_vec()))
    .unwrap();
  let mut trailers = Fields::new();
  trailers.append("x-tr", "held").unwrap();
  server.finish(net.now(), k_b, Some(trailers)).unwrap();

  // Verify trailers did NOT coalesce behind B's DATA piece: B's last piece is a head piece!
  let b_queue = &server
    .get(sid)
    .unwrap()
    .streams
    .get(k_b.index)
    .unwrap()
    .queue;
  assert!(
    b_queue.back().is_some_and(|p| p.is_head()),
    "trailers must start their own head piece so hold sees them"
  );

  let drive_until = net.now() + Duration::from_millis(120);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, _| false,
  );
  // While encoder stream has no credit: stream A's head is STILL held (0 bytes sent),
  // stream B's DATA ("bbb") DID get written, and stream B's trailers + FIN are HELD!
  peer.drain_stream(s_a);
  peer.drain_stream(s_b);
  assert!(
    peer.streams[&s_a].recv.is_empty(),
    "held head must wait for encoder credit"
  );
  assert!(
    peer.streams[&s_b].recv.windows(3).any(|w| w == b"bbb"),
    "non-head DATA must go on"
  );
  assert!(
    !peer.streams[&s_b].fin,
    "held trailers + FIN must wait for encoder credit"
  );

  // Grant credit on the encoder stream -> both stream A and stream B's trailers + FIN go out!
  peer.auto_read = true;
  for &uid in &peer.opened_uni.clone() {
    peer.drain_stream(uid);
  }
  let _ = enc_id;
  let drive_until = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| p.streams[&s_a].fin && p.streams[&s_b].fin,
  );
  assert!(peer.streams[&s_a].fin);
  assert!(peer.streams[&s_b].fin);
  server.release(net.now(), k_a);
  server.release(net.now(), k_b);
  assert_clean_engine(&mut server, &[sid]);
}

// ============================================================================
// 9. blocked_streams
// ============================================================================

#[test]
fn blocked_streams() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  // Exact flow-control window boundary:
  // blocked = 2, stream_window = 65_536 -> 7/8 * conn_window >= 2 * 65_536 + 65_536 = 196_608
  // -> conn_window >= ceil(196_608 * 8 / 7) = 224_695.
  let exact_conn_window = (3 * 65_536u64 * 8).div_ceil(7);
  let s_limits = default_test_limits(true)
    .with_qpack(4_096, 2)
    .with_stream_window(65_536)
    .with_connection_window(exact_conn_window);
  // One byte less must be rejected by ServerConfig::new!
  assert_eq!(
    ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(s_limits.with_connection_window(exact_conn_window - 1))
    )
    .unwrap_err()
    .option(),
    "connection_window"
  );

  let mut server = make_server(&certs, s_limits, start);
  let mut net = SimNet::new(9000, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  let (_ctrl, enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 2)]);

  let blocked_req = |path: &[u8]| {
    encode_headers_frame(&encode_qpack_blocked_section(
      4_096,
      1,
      &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", path),
      ],
      &[0],
    ))
  };

  // Case 1: reset between block and unblock.
  let s_reset = peer.open_bi().unwrap();
  peer.write(s_reset, &blocked_req(b"/rst")).unwrap();

  // Case 2: peer ignores RFC 9204 §2.1.3 — fills the full 64 KiB stream window on TWO blocked
  // streams BEFORE sending the QPACK insert on the encoder stream!
  // Plus FIN behind blocked head on s_fin, and unblock without reader room on s_fill!
  let s_fin = peer.open_bi().unwrap();
  peer.write(s_fin, &blocked_req(b"/fin")).unwrap();
  peer
    .write(s_fin, &encode_data(&vec![b'f'; 50_000]))
    .unwrap();
  peer.finish(s_fin);

  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_millis(120);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, _| false,
  );

  // Reset `s_reset` while blocked -> frees its blocked-stream slot cleanly!
  peer.reset(s_reset, Code::REQUEST_CANCELLED.get());
  let drive_until = net.now() + Duration::from_millis(120);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, _| {
      s.get(sid)
        .and_then(|c| c.streams.slot_of_id(u64::from(s_reset)))
        .is_none()
    },
  );

  // Open another blocked stream that fills the entire 64 KiB stream window (`unblock without room`).
  let s_fill = peer.open_bi().unwrap();
  peer.write(s_fill, &blocked_req(b"/fill")).unwrap();
  let _ = peer.write(s_fill, &encode_data(&vec![b'g'; 60_000]));
  peer.finish(s_fill);
  let drive_until = net.now() + Duration::from_millis(120);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, _, _| false,
  );

  // Even with both blocked streams filling their windows, the encoder stream STILL has credit
  // under the exact 7/8 rule! Send the insert -> both unblock cleanly!
  let mut ins = encode_qpack_set_capacity(4_096);
  ins.extend_from_slice(&encode_qpack_insert_literal(b"x-b", b"ok"));
  assert_eq!(peer.write(enc, &ins).unwrap(), ins.len());

  let mut got_keys = BTreeMap::new();
  let drive_until = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, _, e| {
      for ev in e {
        if let Event::Head(k) = *ev
          && !got_keys.contains_key(&k)
          && let Some(req) = s.take_request(k)
        {
          got_keys.insert(k, req.head().path().to_owned());
        }
      }
      got_keys.len() == 2
    },
  );
  assert_eq!(got_keys.len(), 2);

  // Drain both bodies to `End`!
  for (&k, path) in &got_keys {
    let mut body = Vec::new();
    let expected_len = if path == "/fin" { 50_000 } else { 60_000 };
    let deadline = net.now() + Duration::from_secs(2);
    loop {
      match server
        .read_body_into(net.now(), k, 16_384, &mut body)
        .unwrap()
      {
        BodyRead::End => break,
        BodyRead::More => continue,
        BodyRead::Wait => {
          drive_with_peer(
            &mut net,
            (&mut server, sa),
            &mut peer,
            deadline,
            &mut evs,
            |_, _, _| true,
          );
          let at = [net.next(), server.poll_timeout(), peer.poll_timeout()]
            .into_iter()
            .flatten()
            .min()
            .unwrap();
          assert!(at <= deadline, "blocked_streams stalled waiting for End");
          for a in net.advance(at) {
            if a.to() == sa {
              deliver_arrival(&mut server, at, &a);
            } else {
              peer.handle_datagram(at, a.from(), a.data());
            }
          }
          if server.poll_timeout().is_some_and(|t| t <= at) {
            server.handle_timeout(at);
          }
          if peer.poll_timeout().is_some_and(|t| t <= at) {
            peer.handle_timeout(at);
          }
        }
      }
    }
    assert_eq!(body.len(), expected_len);
    server.release(net.now(), k);
  }
  assert_clean_engine(&mut server, &[sid]);
}

// ============================================================================
// 10. answers_before_settings
// ============================================================================

#[test]
fn answers_before_settings() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server(&certs, default_test_limits(true), start);
  let mut net = SimNet::new(10_000, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca,
  );
  // Client NEVER opens a control stream!
  // 1. Normal request -> server answers 200 OK.
  let s1 = peer.open_bi().unwrap();
  peer
    .write(s1, &encode_get_headers(b"/no-settings"))
    .unwrap();
  peer.finish(s1);
  // 2. Oversized head -> server sends 431 automatically.
  let s2 = peer.open_bi().unwrap();
  let big = vec![b'a'; 20_000];
  peer
    .write(
      s2,
      &encode_headers_frame(&encode_qpack_literal_section(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/431"),
        (b"x-big", &big),
      ])),
    )
    .unwrap();
  peer.finish(s2);

  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, e| e.iter().any(|ev| matches!(ev, Event::Head(_))) && p.streams[&s2].fin,
  );
  let k1 = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(k1).unwrap();
  server
    .respond(
      net.now(),
      k1,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(2),
      false,
    )
    .unwrap();
  let _ = server
    .send(net.now(), k1, Bytes::from(b"ok".to_vec()))
    .unwrap();
  server.finish(net.now(), k1, None).unwrap();
  server.release(net.now(), k1);

  let drive_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| p.streams[&s1].fin && p.streams[&s2].fin,
  );
  let f1 = decode_wire_response_fields("GET", &peer.streams[&s1].recv);
  assert_eq!(f1[0].1, b"200");
  let f2 = decode_wire_response_fields("GET", &peer.streams[&s2].recv);
  assert_eq!(f2[0].1, b"431");
  assert_clean_engine(&mut server, &[sid]);
}

// ============================================================================
// 11. answers_that_no_application_gives
// ============================================================================

#[test]
fn answers_that_no_application_gives() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server(&certs, default_test_limits(true), start);
  let date = *b"Sun, 06 Nov 1994 08:49:37 GMT";
  server.set_date(date);
  let mut net = SimNet::new(11_000, start);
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

  // Build all 5 auto-response cases:
  // (a) Frame::HeadersTooLarge (larger than h3_proto's field section limit)
  // (b) 101 lines (> default server max_fields = 100)
  // (c) 16,385 octets (> default server max_head_bytes = 16,384)
  // (d) 24-byte method -> 501
  // (e) `:scheme coap` -> 400
  let huge = vec![b'h'; 24_000];
  let case_a = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/a"),
    (b"x-huge", &huge),
  ]));

  let mut fields_101: Vec<(Vec<u8>, Vec<u8>)> = vec![
    (b":method".to_vec(), b"GET".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"localhost".to_vec()),
    (b":path".to_vec(), b"/b".to_vec()),
  ];
  for i in 0..101usize {
    fields_101.push((format!("x-{i}").into_bytes(), b"1".to_vec()));
  }
  let refs_101: Vec<(&[u8], &[u8])> = fields_101
    .iter()
    .map(|(n, v)| (n.as_slice(), v.as_slice()))
    .collect();
  let case_b = encode_headers_frame(&encode_qpack_literal_section(&refs_101));

  // Pseudo-header lengths: ":method"+"GET"(10) + ":scheme"+"https"(12) + ":authority"+"localhost"(19)
  // + ":path"+"/c"(7) = 48. Field "x-pad"(5) + value(16332) = 16337 -> total = 16,385!
  let pad_16385 = vec![b'p'; 16_385 - 48 - 5];
  let case_c = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/c"),
    (b"x-pad", &pad_16385),
  ]));

  let case_d = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"ABCDEFGHIJKLMNOPQRSTUVWX"), // 24 octets -> 501
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/d"),
  ]));

  let case_e = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"coap"),
    (b":authority", b"localhost"),
    (b":path", b"/e"),
  ]));

  let cases: [(&str, Vec<u8>, &[u8], bool); 5] = [
    ("HeadersTooLarge", case_a, b"431", false), // no FIN -> must send STOP_SENDING(0x0100)!
    ("101_lines", case_b, b"431", true),
    ("16385_octets", case_c, b"431", false),
    ("24_byte_method", case_d, b"501", true),
    ("scheme_coap", case_e, b"400", false),
  ];

  let mut stream_cases = Vec::new();
  for (label, wire, expected_status, send_fin) in cases {
    let bid = peer.open_bi().unwrap();
    peer.write(bid, &wire).unwrap();
    if send_fin {
      peer.finish(bid);
    }
    stream_cases.push((label, bid, expected_status, send_fin));
  }

  let mut evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut evs,
    |s, p, _| {
      s.stats().streams() == 0 && stream_cases.iter().all(|(_, bid, _, _)| p.streams[bid].fin)
    },
  );
  // Application heard NOTHING!
  assert!(!evs.iter().any(|e| matches!(e, Event::Head(_))));
  assert_eq!(server.stats().streams(), 0);

  for (label, bid, expected_status, send_fin) in stream_cases {
    let ps = &peer.streams[&bid];
    assert!(ps.fin, "{label}: expected FIN");
    let decoded = decode_wire_response_fields("GET", &ps.recv);
    assert_eq!(decoded[0].0, ":status", "{label}");
    assert_eq!(decoded[0].1, expected_status, "{label}");
    assert_eq!(decoded[1].0, "date", "{label}");
    assert_eq!(decoded[1].1, &date[..], "{label}");
    assert_eq!(decoded[2].0, "content-length", "{label}");
    assert_eq!(decoded[2].1, b"0", "{label}");
    if !send_fin {
      assert_eq!(
        ps.stopped_code,
        Some(Code::NO_ERROR.get()),
        "{label}: unfinished request must receive STOP_SENDING(0x0100)"
      );
    }
  }

  // Also test into a peer that gives our half zero credit (stream_receive_window = 0):
  // peer resets/stops -> slot is freed in the end, and application heard nothing!
  let mut server2 = make_server(&certs, default_test_limits(true), start);
  let mut net2 = SimNet::new(11_001, start);
  let mut zero_tr = BarePeer::transport_from_limits(Limits::client());
  zero_tr.stream_receive_window(crate::quic::VarInt::from_u32(0));
  let (mut peer2, sid2) = connect_peer_to_server(&mut net2, &certs, zero_tr, &mut server2, sa, ca);
  let _ = peer2.open_h3_critical(&[]);
  let bid = peer2.open_bi().unwrap();
  peer2
    .write(
      bid,
      &encode_headers_frame(&encode_qpack_literal_section(&[
        (b":method", b"GET"),
        (b":scheme", b"coap"),
        (b":authority", b"localhost"),
        (b":path", b"/zero-credit"),
      ])),
    )
    .unwrap();
  peer2.finish(bid);
  let mut evs2 = Vec::new();
  let drive_until = net2.now() + Duration::from_millis(120);
  drive_with_peer(
    &mut net2,
    (&mut server2, sa),
    &mut peer2,
    drive_until,
    &mut evs2,
    |_, _, _| false,
  );
  peer2.stop(bid, Code::REQUEST_CANCELLED.get());
  let drive_until = net2.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net2,
    (&mut server2, sa),
    &mut peer2,
    drive_until,
    &mut evs2,
    |s, _, _| s.stats().streams() == 0,
  );
  assert!(!evs2.iter().any(|e| matches!(e, Event::Head(_))));
  assert_eq!(server2.stats().streams(), 0);
  assert_clean_engine(&mut server, &[sid]);
  assert_clean_engine(&mut server2, &[sid2]);
}

// ============================================================================
// 12. chunks_have_their_exact_size
// ============================================================================

#[test]
fn chunks_have_their_exact_size() {
  let certs = Ed25519Certs::new(fast_provider());

  // Part A: 130 1-byte DATA frames, each flushed in its own datagram -> 64 B, 64 B, 2 B chunks!
  {
    let start = epoch();
    let mut server = make_server(&certs, default_test_limits(true), start);
    let mut net = SimNet::new(12_000, start);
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
    let bid = peer.open_bi().unwrap();
    peer
      .write(bid, &encode_post_headers(b"/ones", Some(130)))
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

    for i in 0..130u8 {
      peer.write(bid, &encode_data(&[i])).unwrap();
      if i == 129 {
        peer.finish(bid);
      }
      peer.flush(&mut net);
      let at = net.next().unwrap();
      for a in net.advance(at) {
        if a.to() == sa {
          deliver_arrival(&mut server, at, &a);
        } else {
          peer.handle_datagram(at, a.from(), a.data());
        }
      }
    }

    let mut chunks = VecDeque::new();
    assert_eq!(
      server
        .read_body(net.now(), key, 16_384, &mut chunks)
        .unwrap(),
      BodyRead::End
    );
    let lens: Vec<usize> = chunks.iter().map(Bytes::len).collect();
    assert_eq!(lens, vec![64, 64, 2]);
    let joined: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
    let expected: Vec<u8> = (0..130u8).collect();
    assert_eq!(joined, expected);
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }

  // Part B: full-packet DATA (64 KiB) -> chunks of 14..16 KiB, and `read_body_into` with and
  // without existing room produces the exact same octets!
  let payload: Vec<u8> = (0..64 * 1024usize)
    .map(|i| ((i * 7) & 0xff) as u8)
    .collect();
  for use_into in [false, true] {
    let start = epoch();
    let mut server = make_server(&certs, default_test_limits(true), start);
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(12_100 + u64::from(use_into), start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(1));
    let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let ckey = client
      .request(
        net.now(),
        cid,
        make_req(Method::POST, "https://localhost/full"),
        BodyLength::Exact(payload.len() as u64),
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let _ = client
      .send(net.now(), ckey, Bytes::from(payload.clone()))
      .unwrap();
    client.finish(net.now(), ckey, None).unwrap();

    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let drive_until = net.now() + Duration::from_secs(3);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      drive_until,
      (&mut ce, &mut se),
      |c, _, _, s| {
        s.iter().any(|e| matches!(e, Event::Head(_)))
          && c.get(cid).is_some_and(|conn| {
            conn
              .streams
              .get(ckey.index)
              .is_some_and(|st| st.tx == crate::engine::stream::TxState::Done)
          })
      },
    );
    let skey = se
      .iter()
      .find_map(|e| match *e {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .unwrap();
    let _ = server.take_request(skey).unwrap();

    if !use_into {
      let mut chunks = VecDeque::new();
      assert_eq!(
        server
          .read_body(net.now(), skey, 128 * 1024, &mut chunks)
          .unwrap(),
        BodyRead::End
      );
      let mut total = Vec::new();
      for (idx, chunk) in chunks.iter().enumerate() {
        assert!(chunk.len() <= 16 * 1024);
        if idx > 0 && idx + 1 < chunks.len() {
          assert!(
            (14 * 1024..=16 * 1024).contains(&chunk.len()),
            "interior full-packet chunk {} has len {}, expected 14..=16 KiB",
            idx,
            chunk.len()
          );
        }
        total.extend_from_slice(chunk);
      }
      assert_eq!(total, payload);
    } else {
      // Half with pre-reserved Vec, half with zero-capacity Vec.
      let mut v1 = Vec::with_capacity(64 * 1024);
      v1.extend_from_slice(b"prefix:");
      assert_eq!(
        server
          .read_body_into(net.now(), skey, 32 * 1024, &mut v1)
          .unwrap(),
        BodyRead::More
      );
      let mut v2 = Vec::new();
      assert_eq!(
        server
          .read_body_into(net.now(), skey, 64 * 1024, &mut v2)
          .unwrap(),
        BodyRead::End
      );
      let mut combined = v1[b"prefix:".len()..].to_vec();
      combined.extend_from_slice(&v2);
      assert_eq!(combined, payload);
    }
    client.release(net.now(), ckey);
    server.release(net.now(), skey);
    assert_clean_engine(&mut server, &[sid]);
  }
}

// ============================================================================
// 13. what_goes_out_is_what_was_given (request, response, and DATA frame headers)
// ============================================================================

#[test]
fn what_goes_out_is_what_was_given() {
  // Helper: encode a client request with `h3_proto::Connection<Client, General>` and decode it
  // with `h3_proto::Connection<Server, General>` to assert exact wire order, values, and N-bit!
  let encode_req = |head: &fulmar_proto::RequestHead,
                    length: BodyLength,
                    end: bool,
                    settings: &RequestSettings,
                    allow_ext_connect: bool|
   -> Vec<(String, Vec<u8>, bool)> {
    let host_override = validate_request_head(head).unwrap();
    let mut c = H3Conn::<H3Client, General>::new(H3Limits::new());
    c.start().unwrap();
    while let Some(t) = c.poll_transmit() {
      let n = t.len();
      c.consume_transmit(n);
    }
    if allow_ext_connect {
      let ctrl = encode_control_stream(&[(0x08, 1)]);
      let mut scratch = vec![0u8; 4096];
      let mut f = c
        .handle_stream(H3StreamId::new(3), &ctrl, &mut scratch)
        .unwrap();
      while f.next().unwrap().is_some() {}
    }
    let adapter = RequestHeaders::new(head, host_override, length, end, settings);
    let mut buf = Vec::new();
    c.open_request_into(H3StreamId::new(0), &adapter, &mut buf)
      .unwrap();
    decode_wire_request_fields(&buf, allow_ext_connect)
  };

  // Row 1: GET, Accept: x, X-A: 1, accept: y, X-A: (empty), x-b 0xE9
  {
    let mut h = make_req(Method::GET, "https://a.example/p?q=%2f");
    h.fields_mut().append("Accept", "x").unwrap();
    h.fields_mut().append("X-A", "1").unwrap();
    h.fields_mut().append("accept", "y").unwrap();
    h.fields_mut().append("X-A", "").unwrap();
    h.fields_mut().append("x-b", &[0xe9u8][..]).unwrap();
    let got = encode_req(
      &h,
      BodyLength::Exact(0),
      true,
      &RequestSettings::default(),
      false,
    );
    assert_eq!(
      got,
      vec![
        (":method".into(), b"GET".to_vec(), false),
        (":scheme".into(), b"https".to_vec(), false),
        (":authority".into(), b"a.example".to_vec(), false),
        (":path".into(), b"/p?q=%2f".to_vec(), false),
        ("accept".into(), b"x".to_vec(), false),
        ("x-a".into(), b"1".to_vec(), false),
        ("accept".into(), b"y".to_vec(), false),
        ("x-a".into(), b"".to_vec(), false),
        ("x-b".into(), vec![0xe9], false),
      ]
    );
  }

  // Row 2: POST, no body -> content-length 0
  {
    let h = make_req(Method::POST, "https://a.example/p?q=%2f");
    let got = encode_req(
      &h,
      BodyLength::Exact(0),
      true,
      &RequestSettings::default(),
      false,
    );
    assert_eq!(got.len(), 5);
    assert_eq!(got[4], ("content-length".into(), b"0".to_vec(), false));
  }

  // Row 3: DELETE, no body -> only the four pseudo-headers
  {
    let h = make_req(Method::DELETE, "https://a.example/p?q=%2f");
    let got = encode_req(
      &h,
      BodyLength::Exact(0),
      true,
      &RequestSettings::default(),
      false,
    );
    assert_eq!(got.len(), 4);
  }

  // Row 4: POST, Exact(5), expects 100, priority u=1, i
  {
    let h = make_req(Method::POST, "https://a.example/p?q=%2f");
    let st = RequestSettings::default()
      .with_expects_continue(true)
      .with_priority(Some(Priority::new(1, true).unwrap()));
    let got = encode_req(&h, BodyLength::Exact(5), false, &st, false);
    assert_eq!(
      &got[4..],
      &[
        ("content-length".into(), b"5".to_vec(), false),
        ("expect".into(), b"100-continue".to_vec(), false),
        ("priority".into(), b"u=1, i".to_vec(), false),
      ]
    );
  }

  // Row 5: GET, settings priority + explicit `priority: u=7` -> caller's wins
  {
    let mut h = make_req(Method::GET, "https://a.example/p?q=%2f");
    h.fields_mut().append("priority", "u=7").unwrap();
    let st = RequestSettings::default().with_priority(Some(Priority::new(1, true).unwrap()));
    let got = encode_req(&h, BodyLength::Exact(0), true, &st, false);
    assert_eq!(&got[4..], &[("priority".into(), b"u=7".to_vec(), false)]);
  }

  // Row 6: GET, Host: b.example:1 -> `:authority b.example:1`, no `host`
  {
    let mut h = make_req(Method::GET, "https://a.example/p?q=%2f");
    h.fields_mut().append("Host", "b.example:1").unwrap();
    let got = encode_req(
      &h,
      BodyLength::Exact(0),
      true,
      &RequestSettings::default(),
      false,
    );
    assert_eq!(got.len(), 4);
    assert_eq!(
      got[2],
      (":authority".into(), b"b.example:1".to_vec(), false)
    );
  }

  // Row 7: connection-specific stripping (`te: trailers` kept, `te: gzip` & `connection` & `x-c` stripped)
  {
    let mut h = make_req(Method::GET, "https://a.example/p?q=%2f");
    h.fields_mut().append("connection", "x-c").unwrap();
    h.fields_mut().append("x-c", "1").unwrap();
    h.fields_mut().append("keep-alive", "1").unwrap();
    h.fields_mut().append("proxy-connection", "1").unwrap();
    h.fields_mut().append("te", "gzip").unwrap();
    h.fields_mut().append("te", "trailers").unwrap();
    h.fields_mut().append("x-d", "1").unwrap();
    let got = encode_req(
      &h,
      BodyLength::Exact(0),
      true,
      &RequestSettings::default(),
      false,
    );
    assert_eq!(
      &got[4..],
      &[
        ("te".into(), b"trailers".to_vec(), false),
        ("x-d".into(), b"1".to_vec(), false),
      ]
    );
  }

  // Row 8: sensitive header -> never_indexed
  {
    let mut h = make_req(Method::GET, "https://a.example/p?q=%2f");
    h.fields_mut().append("x-key", "k").unwrap();
    h.fields_mut().mark_sensitive("x-key").unwrap();
    let got = encode_req(
      &h,
      BodyLength::Exact(0),
      true,
      &RequestSettings::default(),
      false,
    );
    assert_eq!(&got[4..], &[("x-key".into(), b"k".to_vec(), true)]);
  }

  // Row 9: extended CONNECT with websocket + `host: b.example`
  {
    let mut h = make_raw_req(
      b"CONNECT",
      Some(b"https"),
      b"a.example",
      Some(b"/p?q=%2f"),
      Some(b"websocket"),
    );
    h.fields_mut().append("host", "b.example").unwrap();
    // Before SETTINGS: core returns WouldBlock!
    let mut c = H3Conn::<H3Client, General>::new(H3Limits::new());
    c.start().unwrap();
    let host_override = validate_request_head(&h).unwrap();
    let settings = RequestSettings::default();
    let adapter = RequestHeaders::new(&h, host_override, BodyLength::Unknown, false, &settings);
    let mut buf = Vec::new();
    assert_eq!(
      c.open_request_into(H3StreamId::new(0), &adapter, &mut buf),
      Err(h3_proto::Error::WouldBlock)
    );
    // After SETTINGS enabling extended CONNECT:
    let got = encode_req(
      &h,
      BodyLength::Unknown,
      false,
      &RequestSettings::default(),
      true,
    );
    assert_eq!(
      got,
      vec![
        (":method".into(), b"CONNECT".to_vec(), false),
        (":scheme".into(), b"https".to_vec(), false),
        (":authority".into(), b"b.example".to_vec(), false),
        (":path".into(), b"/p?q=%2f".to_vec(), false),
        (":protocol".into(), b"websocket".to_vec(), false),
      ]
    );
  }

  // Row 10: reserved fields (`content-length`, `transfer-encoding`, `expect`, `upgrade`) -> InvalidHead::Reserved
  for reserved in ["content-length", "transfer-encoding", "expect", "upgrade"] {
    let mut h = make_req(Method::GET, "https://a.example/p?q=%2f");
    h.fields_mut().append(reserved, "1").unwrap();
    assert_eq!(validate_request_head(&h), Err(InvalidHead::Reserved));
  }

  // Row 11: two host lines, empty host, missing authority+host, host on plain CONNECT -> InvalidHead::Host
  {
    let mut two = make_req(Method::GET, "https://a.example/p?q=%2f");
    two.fields_mut().append("host", "a").unwrap();
    two.fields_mut().append("host", "b").unwrap();
    assert_eq!(validate_request_head(&two), Err(InvalidHead::Host));

    let mut empty = make_req(Method::GET, "https://a.example/p?q=%2f");
    empty.fields_mut().append("host", "").unwrap();
    assert_eq!(validate_request_head(&empty), Err(InvalidHead::Host));

    let no_auth = make_raw_req(b"GET", Some(b"https"), b"", Some(b"/"), None);
    let err = validate_request_head(&no_auth).unwrap_err();
    assert_eq!(err, InvalidHead::Host);
    let msg = err.to_string();
    assert!(
      msg.contains("missing") && msg.contains("authority") && msg.contains("host"),
      "InvalidHead::Host Display must name missing authority/host, got: {msg}"
    );

    let mut host_only = make_raw_req(b"GET", Some(b"https"), b"", Some(b"/"), None);
    host_only.fields_mut().append("host", "a.example").unwrap();
    assert_eq!(
      validate_request_head(&host_only),
      Ok(Some(b"a.example".as_slice()))
    );

    let mut plain_c = make_raw_req(b"CONNECT", Some(b"https"), b"a.example:443", None, None);
    plain_c
      .fields_mut()
      .append("host", "b.example:443")
      .unwrap();
    assert_eq!(validate_request_head(&plain_c), Err(InvalidHead::Host));
  }

  // Row 12: protocol with GET -> InvalidHead::Protocol
  {
    let bad_p = make_raw_req(
      b"GET",
      Some(b"https"),
      b"a.example",
      Some(b"/p?q=%2f"),
      Some(b"websocket"),
    );
    assert_eq!(validate_request_head(&bad_p), Err(InvalidHead::Protocol));
  }

  // ---- Response table (with `set_date` of `Sun, 06 Nov 1994 08:49:37 GMT`) ----
  let date = *b"Sun, 06 Nov 1994 08:49:37 GMT";
  let encode_resp = |req_method: &str,
                     head: &ResponseHead,
                     length: BodyLength,
                     rule: BodyRule,
                     keep_caller_cl: bool|
   -> Vec<(String, Vec<u8>, bool)> {
    let mut s = H3Conn::<H3Server, General>::new(H3Limits::new());
    s.start().unwrap();
    while let Some(t) = s.poll_transmit() {
      let n = t.len();
      s.consume_transmit(n);
    }
    let sid = H3StreamId::new(0);
    let _ = s.provide_stream(StreamRole::Request, sid);
    let req_wire = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", req_method.as_bytes()),
      (b":scheme", b"https"),
      (b":authority", b"a.example"),
      (b":path", b"/p?q=%2f"),
    ]));
    let mut scratch = vec![0u8; 4096];
    {
      let mut f = s.handle_stream(sid, &req_wire, &mut scratch).unwrap();
      while f.next().unwrap().is_some() {}
    }
    let adapter = ResponseHeaders::new(head, Some(&date), Some(length), rule, keep_caller_cl);
    let mut buf = Vec::new();
    s.send_response_into(sid, &adapter, true, &mut buf).unwrap();
    decode_wire_response_fields(req_method, &buf)
  };

  // Resp Row 1: 200, X-A: 1, x-b: 2, X-A: (empty), Exact(5)
  {
    let mut h = ResponseHead::new(StatusCode::OK);
    h.fields_mut().append("X-A", "1").unwrap();
    h.fields_mut().append("x-b", "2").unwrap();
    h.fields_mut().append("X-A", "").unwrap();
    let got = encode_resp("GET", &h, BodyLength::Exact(5), BodyRule::Send, false);
    assert_eq!(
      got,
      vec![
        (":status".into(), b"200".to_vec(), false),
        ("date".into(), date.to_vec(), false),
        ("content-length".into(), b"5".to_vec(), false),
        ("x-a".into(), b"1".to_vec(), false),
        ("x-b".into(), b"2".to_vec(), false),
        ("x-a".into(), b"".to_vec(), false),
      ]
    );
  }

  // Resp Row 2: 200, date: x, Exact(0), end -> `:status 200, content-length 0, date x`
  {
    let mut h = ResponseHead::new(StatusCode::OK);
    h.fields_mut().append("date", "x").unwrap();
    let got = encode_resp("GET", &h, BodyLength::Exact(0), BodyRule::Send, false);
    assert_eq!(
      got,
      vec![
        (":status".into(), b"200".to_vec(), false),
        ("content-length".into(), b"0".to_vec(), false),
        ("date".into(), b"x".to_vec(), false),
      ]
    );
  }

  // Resp Row 3: 200, Unknown -> `:status 200, date ..`
  {
    let h = ResponseHead::new(StatusCode::OK);
    let got = encode_resp("GET", &h, BodyLength::Unknown, BodyRule::Send, false);
    assert_eq!(
      got,
      vec![
        (":status".into(), b"200".to_vec(), false),
        ("date".into(), date.to_vec(), false),
      ]
    );
  }

  // Resp Row 4: 200, content-length: 9, Exact(5) -> caller's CL replaced by Exact(5)
  {
    let mut h = ResponseHead::new(StatusCode::OK);
    h.fields_mut().append("content-length", "9").unwrap();
    let got = encode_resp("GET", &h, BodyLength::Exact(5), BodyRule::Send, false);
    assert_eq!(
      got,
      vec![
        (":status".into(), b"200".to_vec(), false),
        ("date".into(), date.to_vec(), false),
        ("content-length".into(), b"5".to_vec(), false),
      ]
    );
  }

  // Resp Row 5: 304, content-length: 9, Exact(0) -> keeps caller's `content-length: 9`
  {
    let mut h = ResponseHead::new(StatusCode::NOT_MODIFIED);
    h.fields_mut().append("content-length", "9").unwrap();
    let got = encode_resp("GET", &h, BodyLength::Exact(0), BodyRule::Omit, true);
    assert_eq!(
      got,
      vec![
        (":status".into(), b"304".to_vec(), false),
        ("date".into(), date.to_vec(), false),
        ("content-length".into(), b"9".to_vec(), false),
      ]
    );
  }

  // Resp Row 6: 200 to a HEAD, Exact(5) -> no content-length synthesized
  {
    let h = ResponseHead::new(StatusCode::OK);
    let got = encode_resp("HEAD", &h, BodyLength::Exact(5), BodyRule::Omit, true);
    assert_eq!(
      got,
      vec![
        (":status".into(), b"200".to_vec(), false),
        ("date".into(), date.to_vec(), false),
      ]
    );
  }

  // Resp Row 7: connection-specific stripping on response (`te: trailers` also stripped on response!)
  {
    let mut h = ResponseHead::new(StatusCode::OK);
    h.fields_mut().append("connection", "x-c").unwrap();
    h.fields_mut().append("x-c", "1").unwrap();
    h.fields_mut().append("keep-alive", "1").unwrap();
    h.fields_mut().append("te", "trailers").unwrap();
    h.fields_mut().append("upgrade", "h3").unwrap();
    h.fields_mut().append("x-d", "1").unwrap();
    let got = encode_resp("GET", &h, BodyLength::Unknown, BodyRule::Send, false);
    assert_eq!(
      got,
      vec![
        (":status".into(), b"200".to_vec(), false),
        ("date".into(), date.to_vec(), false),
        ("x-d".into(), b"1".to_vec(), false),
      ]
    );
  }

  // ---- DATA frame header exact byte vectors ----
  let mut c = H3Conn::<H3Client, General>::new(H3Limits::new());
  c.start().unwrap();
  let sid = H3StreamId::new(0);
  let mut req_buf = Vec::new();
  c.open_request_into(
    sid,
    &[
      (":method", "POST"),
      (":scheme", "https"),
      (":authority", "a.example"),
      (":path", "/p"),
    ],
    &mut req_buf,
  )
  .unwrap();
  let data_cases: [(usize, &[u8]); 6] = [
    (5, &[0x00, 0x05]),
    (63, &[0x00, 0x3f]),
    (64, &[0x00, 0x40, 0x40]),
    (400, &[0x00, 0x41, 0x90]),
    (16_383, &[0x00, 0x7f, 0xff]),
    (16_384, &[0x00, 0x80, 0x00, 0x40, 0x00]),
  ];
  for (len, expected) in data_cases {
    let start = c.start_data(sid, len, false).unwrap();
    assert_eq!(
      start.header(),
      expected,
      "DATA header mismatch for len={len}"
    );
  }
}

// ============================================================================
// 14. a_small_answer_is_one_datagram
// ============================================================================

#[test]
fn a_small_answer_is_one_datagram() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server(&certs, default_test_limits(true), start);
  let mut client = make_client(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(14_000, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

  let ckey = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/small"),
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
  // Drain any pending server ACKs before issuing the 3-call answer.
  let mut out = Vec::new();
  while server.poll_transmit(net.now(), 10, &mut out).is_some() {}

  let skey = se
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .unwrap();
  let _ = server.take_request(skey).unwrap();

  // Three calls: head, 400 octets, finish -> coalesced into ONE piece in `s.queue` and ONE `Transmit`!
  server
    .respond(
      net.now(),
      skey,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(400),
      false,
    )
    .unwrap();
  let _ = server
    .send(net.now(), skey, Bytes::from(vec![b's'; 400]))
    .unwrap();
  server.finish(net.now(), skey, None).unwrap();

  assert_eq!(
    server
      .get(sid)
      .unwrap()
      .streams
      .get(skey.index)
      .unwrap()
      .queue
      .len(),
    1,
    "head + DATA header + 400 B body must coalesce into ONE piece"
  );
  let mut transmits = 0usize;
  while server.poll_transmit(net.now(), 10, &mut out).is_some() {
    transmits += 1;
  }
  assert_eq!(
    transmits, 1,
    "small 400 B answer must leave in ONE Transmit"
  );
  client.release(net.now(), ckey);
  server.release(net.now(), skey);
  assert_clean_engine(&mut server, &[sid]);
}

// ============================================================================
// 15. the_body_waits_for_a_100
// ============================================================================

#[test]
fn the_body_waits_for_a_100() {
  let certs = Ed25519Certs::new(fast_provider());

  // Subcase A: 100 arrives -> body goes out; Subcase B: final answer arrives -> body never goes,
  // release resets our half; Subcase C: STOP_SENDING while waiting -> body dropped, Event::Stopped.
  for sub in 0..3u8 {
    let start = epoch();
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(15_000 + u64::from(sub), start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(sub as usize));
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
        make_req(Method::POST, "https://localhost/100"),
        BodyLength::Exact(8),
        false,
        RequestSettings::default().with_expects_continue(true),
      )
      .unwrap();
    let _ = client
      .send(net.now(), key, Bytes::from(b"payload8".to_vec()))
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
    let bid = peer.opened_bi.pop_front().unwrap();
    let drive_until = net.now() + Duration::from_millis(60);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |_, _, _| false,
    );
    // Body has NOT been sent yet!
    assert!(!peer.streams[&bid].recv.windows(8).any(|w| w == b"payload8"));

    match sub {
      0 => {
        peer
          .write(bid, &encode_response_headers(b"100", None))
          .unwrap();
        let drive_until = net.now() + Duration::from_secs(1);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |_, p, _| p.streams[&bid].fin,
        );
        assert!(peer.streams[&bid].recv.windows(8).any(|w| w == b"payload8"));
        client.release(net.now(), key);
      }
      1 => {
        peer
          .write(bid, &encode_response_headers(b"413", Some(0)))
          .unwrap();
        peer.finish(bid);
        let drive_until = net.now() + Duration::from_secs(1);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
        );
        assert!(!peer.streams[&bid].recv.windows(8).any(|w| w == b"payload8"));
        let _ = client.take_response(key).unwrap();
        client.release(net.now(), key);
        let drive_until = net.now() + Duration::from_secs(1);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |_, p, _| p.streams[&bid].reset_code.is_some(),
        );
        assert_eq!(
          peer.streams[&bid].reset_code,
          Some(Code::REQUEST_CANCELLED.get())
        );
      }
      _ => {
        peer.stop(bid, Code::NO_ERROR.get());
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
        assert!(!peer.streams[&bid].recv.windows(8).any(|w| w == b"payload8"));
        client.release(net.now(), key);
      }
    }
    assert_clean_engine(&mut client, &[cid]);
  }
}

// ============================================================================
// 16. requests_wait_for_a_stream
// ============================================================================

#[test]
fn requests_wait_for_a_stream() {
  let certs = Ed25519Certs::new(fast_provider());

  // Part A: 200 requests at once against server allowing 100 -> 100 open, 100 wait ordered by
  // lane, urgency, age; finish 10 -> next 10 open in exact order!
  {
    let start = epoch();
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(16_000, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server().with_max_request_streams(100)),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);
    assert_eq!(client.free_streams(cid), 100);

    let mut keys = Vec::new();
    // First 100 fill the limit.
    for i in 0..100 {
      let k = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, &format!("https://localhost/fill/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      keys.push(k);
    }
    let mut evs = Vec::new();
    let drive_until = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |_, p, _| p.opened_bi.len() == 100,
    );
    assert_eq!(client.free_streams(cid), 0);

    // Queue 100 more: mix Normal u=5, Normal u=1, Urgent u=6, Urgent u=0.
    let mut queued_specs = Vec::new();
    for i in 0..100usize {
      let (lane, u) = match i {
        50 => (Lane::Urgent, 0),
        60 => (Lane::Urgent, 6),
        70 => (Lane::Normal, 1),
        _ => (Lane::Normal, 5),
      };
      let path = format!("/q/{i}");
      let k = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, &format!("https://localhost{path}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default()
            .with_lane(lane)
            .with_priority(Some(Priority::new(u, false).unwrap())),
        )
        .unwrap();
      queued_specs.push((k, path));
    }
    assert_eq!(client.queued(cid), 100);

    // Close 15 open streams on peer (> 100/8 so QUIC emits MAX_STREAMS), drain client reads &
    // release them -> 15 more open on client in exact (lane, urgency, age) order!
    let mut closing_ids = Vec::with_capacity(15);
    for _ in 0..15 {
      let b = peer.opened_bi.pop_front().unwrap();
      peer
        .write(b, &encode_response_headers(b"200", Some(0)))
        .unwrap();
      peer.finish(b);
      peer.drain_stream(b);
      closing_ids.push(b);
    }
    let mut drained_15 = [false; 15];
    let drive_until = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |c, p, _| {
        for &b in &closing_ids {
          p.drain_stream(b);
        }
        for (i, &k) in keys[..15].iter().enumerate() {
          if !drained_15[i] {
            let now = c.now;
            let _ = c.take_response(k);
            let mut b = Vec::new();
            if matches!(c.read_body_into(now, k, 64, &mut b), Ok(BodyRead::End)) {
              c.release(now, k);
              drained_15[i] = true;
            }
          }
        }
        c.queued(cid) == 85 && p.opened_bi.len() == 100
      },
    );
    assert_eq!(client.queued(cid), 85);

    // Verify first 5 newly opened streams were:
    // /q/50 (Urgent u=0), /q/60 (Urgent u=6), /q/70 (Normal u=1), /q/0 & /q/1 (Normal u=5 by age)!
    let newly_opened: Vec<_> = peer.opened_bi.iter().skip(85).take(5).copied().collect();
    let drive_until = net.now() + Duration::from_millis(120);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |_, p, _| newly_opened.iter().all(|id| !p.streams[id].recv.is_empty()),
    );
    let paths: Vec<String> = newly_opened
      .iter()
      .map(|id| {
        let f = decode_wire_request_fields(&peer.streams[id].recv, false);
        String::from_utf8(f.iter().find(|x| x.0 == ":path").unwrap().1.clone()).unwrap()
      })
      .collect();
    assert_eq!(paths, vec!["/q/50", "/q/60", "/q/70", "/q/0", "/q/1"]);

    for k in keys {
      client.release(net.now(), k);
    }
    for (k, _) in queued_specs {
      client.release(net.now(), k);
    }
    assert_clean_engine(&mut client, &[cid]);
  }

  // Part B: peer advertising 2^60 streams -> client caps pre-opened IDs at 128!
  {
    let start = epoch();
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(16_001, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(1));
    let tr = BarePeer::transport_from_limits(Limits::server());
    let mut peer = BarePeer::server_with_advertised_bidi(&certs, sa, tr, 1 << 60);
    let cid = client.connect(net.now(), sa, SERVER_NAME).unwrap();
    let mut evs = Vec::new();
    let deadline = net.now() + Duration::from_secs(10);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      deadline,
      &mut evs,
      |_, p, e| {
        p.connected
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Connected(id) if *id == cid))
      },
    );
    let _ = peer.open_h3_critical(&[]);
    assert_eq!(client.free_streams(cid), 128);
    assert_clean_engine(&mut client, &[cid]);
  }

  // Part C: extended CONNECT before SETTINGS lets GET behind it pass, and its ID is not lost!
  {
    let start = epoch();
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(16_002, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(2));
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server().with_max_request_streams(4)),
      &mut client,
      ca,
      sa,
    );
    // Do NOT send server SETTINGS yet!
    let before = client.free_streams(cid);
    assert_eq!(before, 4);
    let ext = make_raw_req(
      b"CONNECT",
      Some(b"https"),
      b"localhost",
      Some(b"/ws"),
      Some(b"websocket"),
    );
    let k_ext = client
      .request(
        net.now(),
        cid,
        ext,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let k_get = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/pass"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();

    let mut evs = Vec::new();
    let drive_until = net.now() + Duration::from_millis(120);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |_, p, _| p.opened_bi.len() == 1,
    );
    // GET opened using stream 0 (no ID lost!), ext CONNECT still queued, 3 free IDs left!
    assert_eq!(peer.opened_bi.len(), 1);
    assert_eq!(u64::from(peer.opened_bi[0]), 0);
    assert_eq!(client.queued(cid), 1);
    assert_eq!(client.free_streams(cid), 3);

    // Peer sends SETTINGS enabling extended CONNECT -> ext CONNECT opens on stream 4!
    let _ = peer.open_h3_critical(&[(0x08, 1)]);
    let drive_until = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |c, p, _| c.queued(cid) == 0 && p.opened_bi.len() == 2,
    );
    assert_eq!(u64::from(peer.opened_bi[1]), 4);
    client.release(net.now(), k_ext);
    client.release(net.now(), k_get);
    assert_clean_engine(&mut client, &[cid]);
  }
}

// ============================================================================
// 17. a_request_whose_time_is_up_is_never_opened
// ============================================================================

#[test]
fn a_request_whose_time_is_up_is_never_opened() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client(&certs, default_test_limits(false), start);
  let mut net = SimNet::new(17_000, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::server().with_max_request_streams(1)),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);

  // 1. Deadline already passed -> `request` refuses immediately with Timeout(Total), Unprocessed.
  let past = net.now();
  let err = client
    .request(
      past,
      cid,
      make_req(Method::GET, "https://localhost/past"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_deadline(past),
    )
    .unwrap_err();
  assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);

  // 2. Fill the 1 stream, queue expired req + live req behind it, advance past deadline, free
  //    the stream -> expired req fails Unprocessed and peer NEVER sees it, live req opens!
  let k0 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/first"),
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
    |_, p, _| p.opened_bi.len() == 1,
  );
  let b0 = peer.opened_bi.pop_front().unwrap();

  let dl = net.now() + Duration::from_millis(50);
  let k_exp = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/expired"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_deadline(dl),
    )
    .unwrap();
  let k_ok = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/behind"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_deadline(dl + Duration::from_secs(5)),
    )
    .unwrap();

  // Advance past `dl`, then complete b0 so stream credit arrives in the same step!
  let _ = net.advance(dl + Duration::from_millis(10));
  peer
    .write(b0, &encode_response_headers(b"200", Some(0)))
    .unwrap();
  peer.finish(b0);
  evs.clear();
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl + Duration::from_secs(1),
    &mut evs,
    |_, p, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Failed(k) if *k == k_exp))
        && p.opened_bi.len() == 1
    },
  );
  let mut fail = client.failure(k_exp).unwrap();
  assert_eq!(fail.error().kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(fail.error().retry_class(), RetryClass::Unprocessed);
  assert_eq!(fail.take_head().unwrap().path(), "/expired");

  // Peer only saw `/behind` on stream 4!
  let b1 = peer.opened_bi.pop_front().unwrap();
  let drive_until = net.now() + Duration::from_millis(120);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut evs,
    |_, p, _| !p.streams[&b1].recv.is_empty(),
  );
  let fields = decode_wire_request_fields(&peer.streams[&b1].recv, false);
  let path = fields.iter().find(|f| f.0 == ":path").unwrap().1.as_slice();
  assert_eq!(path, b"/behind");

  client.release(net.now(), k0);
  client.release(net.now(), k_exp);
  client.release(net.now(), k_ok);
  assert_clean_engine(&mut client, &[cid]);
}

// ============================================================================
// 18. a_refused_request_goes_when_a_stream_has_ended
// ============================================================================

#[test]
fn a_refused_request_goes_when_a_stream_has_ended() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());

  // Scenario A: server allows 100 streams, refuses what comes above 50 at work (H3_REQUEST_REJECTED),
  // and takes 1s per accepted stream. 300 requests at once; refused ones retry with `after_refusal`:
  // all 300 served within 10s, and NONE is refused twice!
  {
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut server = make_server(
      &certs,
      default_test_limits(true).with_max_request_streams(100),
      start,
    );
    let mut net = SimNet::new(18_000, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
    let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let t0 = net.now();
    let mut req_keys: BTreeMap<StreamKey, (usize, usize)> = BTreeMap::new(); // key -> (req_id, refusals)
    for i in 0..300usize {
      let k = client
        .request(
          t0,
          cid,
          make_req(Method::GET, &format!("https://localhost/w/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .unwrap();
      req_keys.insert(k, (i, 0));
    }

    let mut srv_working: VecDeque<(StreamKey, std::time::Instant)> = VecDeque::new();
    let mut served = 0usize;
    let mut max_refusals_per_req = 0usize;
    let mut buf = Vec::with_capacity(16_384);
    let deadline = t0 + Duration::from_secs(10);

    loop {
      let now = net.now();
      // Complete any server work whose 1s processing time has elapsed.
      while let Some(&(sk, done_at)) = srv_working.front() {
        if done_at > now {
          break;
        }
        srv_working.pop_front();
        server
          .respond(
            now,
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          )
          .unwrap();
        server.release(now, sk);
      }

      flush_engine(&mut client, ca, &mut net, 10, &mut buf);
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);

      while let Some(ev) = server.poll_event() {
        if let Event::Head(sk) = ev
          && server.take_request(sk).is_some()
        {
          if srv_working.len() >= 50 {
            server.reset(now, sk, Code::REQUEST_REJECTED);
            server.release(now, sk);
          } else {
            srv_working.push_back((sk, now + Duration::from_secs(1)));
          }
        }
      }

      while let Some(ev) = client.poll_event() {
        match ev {
          Event::Head(ck) => {
            if let Some(resp) = client.take_response(ck)
              && !resp.is_interim()
            {
              let mut body = Vec::new();
              if matches!(
                client.read_body_into(now, ck, 64, &mut body),
                Ok(BodyRead::End)
              ) {
                served += 1;
                req_keys.remove(&ck);
                client.release(now, ck);
              }
            }
          }
          Event::Readable(ck) => {
            if req_keys.contains_key(&ck) {
              let mut body = Vec::new();
              if matches!(
                client.read_body_into(now, ck, 64, &mut body),
                Ok(BodyRead::End)
              ) {
                served += 1;
                req_keys.remove(&ck);
                client.release(now, ck);
              }
            }
          }
          Event::Failed(ck) => {
            if let Some((req_id, refusals)) = req_keys.remove(&ck) {
              let mut fail = client.failure(ck).unwrap();
              assert_eq!(fail.error().code(), Some(Code::REQUEST_REJECTED.get()));
              let new_refusals = refusals + 1;
              max_refusals_per_req = max_refusals_per_req.max(new_refusals);
              let head = fail.take_head().unwrap();
              client.release(now, ck);
              let retry_k = client
                .request(
                  now,
                  cid,
                  head,
                  BodyLength::Exact(0),
                  true,
                  RequestSettings::default().with_after_refusal(true),
                )
                .unwrap();
              req_keys.insert(retry_k, (req_id, new_refusals));
            }
          }
          _ => {}
        }
      }

      if served == 300 {
        break;
      }

      let next_work = srv_working.front().map(|(_, t)| *t);
      let next_at = [
        net.next(),
        next_work,
        client.poll_timeout(),
        server.poll_timeout(),
      ]
      .into_iter()
      .flatten()
      .min()
      .expect("300-request refusal scenario stalled");
      assert!(next_at <= deadline, "served only {served}/300 within 10s");
      for a in net.advance(next_at) {
        if a.to() == ca {
          deliver_arrival(&mut client, next_at, &a);
        } else {
          deliver_arrival(&mut server, next_at, &a);
        }
      }
      if client.poll_timeout().is_some_and(|t| t <= next_at) {
        client.handle_timeout(next_at);
      }
      if server.poll_timeout().is_some_and(|t| t <= next_at) {
        server.handle_timeout(next_at);
      }
    }

    assert_eq!(served, 300);
    assert!(net.now() <= deadline);
    assert!(
      max_refusals_per_req <= 1,
      "no request may be refused twice, saw {max_refusals_per_req}"
    );
    assert_clean_engine(&mut client, &[cid]);
    assert_clean_engine(&mut server, &[sid]);
  }

  // Scenario B: 50 waiting `after_refusal`, plus 1 normal request behind; 1 stream ends -> 1
  // promoted `after_refusal` goes IN FRONT OF the unrefused request; end of a refused stream lets
  // nobody go; 0 streams open -> all go!
  {
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(18_001, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(1));
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server().with_max_request_streams(100)),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);

    // Open 2 initial streams: b0 (will be refused) and b1 (will finish normally).
    let k0 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/b0"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let k1 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/b1"),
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
      |_, p, _| p.opened_bi.len() == 2,
    );
    let b0 = peer.opened_bi.pop_front().unwrap();
    let b1 = peer.opened_bi.pop_front().unwrap();

    // Queue 50 `after_refusal` requests: while b0 & b1 are open, NONE opens!
    let mut ar_keys = Vec::new();
    for i in 0..50usize {
      let k = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, &format!("https://localhost/ar/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default().with_after_refusal(true),
        )
        .unwrap();
      ar_keys.push(k);
    }
    let mut tmp = Vec::new();
    let _ = client.poll_transmit(net.now(), 10, &mut tmp);
    assert_eq!(client.queued(cid), 50);

    // Refusing b0 with `H3_REQUEST_REJECTED` lets NOBODY go!
    peer.reset(b0, Code::REQUEST_REJECTED.get());
    let drive_until = net.now() + Duration::from_millis(120);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == k0))
      },
    );
    client.release(net.now(), k0);
    assert_eq!(client.queued(cid), 50);

    // Now finish b1 normally (with a fresh non-refused request also queued at the same moment):
    // wait — we also want to verify promoted `ar/0` goes ahead of an unrefused request!
    // When b1 finishes, open_ours drops to 0 so all would open unless another stream is open;
    // open one holder stream `b2` first, then finish b1 + queue an unrefused request `fresh`!
    let k2 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/b2"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let drive_until = net.now() + Duration::from_millis(120);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |_, p, _| p.opened_bi.len() == 1,
    );
    let b2 = peer.opened_bi.pop_front().unwrap();
    // Finish b1 -> promotes `ar/0` to front!
    peer
      .write(b1, &encode_response_headers(b"200", Some(0)))
      .unwrap();
    peer.finish(b1);
    let drive_until = net.now() + Duration::from_millis(120);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |c, p, _| c.queued(cid) == 49 && p.opened_bi.len() == 1,
    );
    let promoted_bid = peer.opened_bi.pop_front().unwrap();
    let drive_until = net.now() + Duration::from_millis(60);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |_, p, _| !p.streams[&promoted_bid].recv.is_empty(),
    );
    let f = decode_wire_request_fields(&peer.streams[&promoted_bid].recv, false);
    assert_eq!(f.iter().find(|x| x.0 == ":path").unwrap().1, b"/ar/0");
    assert_eq!(client.queued(cid), 49);

    // End both remaining open streams (`b2` and `promoted_bid`) with REQUEST_REJECTED so neither
    // promotes individually and open client streams drop to 0 -> ALL 49 waiting requests go!
    peer.reset(b2, Code::REQUEST_REJECTED.get());
    peer.reset(promoted_bid, Code::REQUEST_REJECTED.get());
    let drive_until = net.now() + Duration::from_secs(2);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |c, _, _| c.queued(cid) == 0,
    );
    assert_eq!(client.queued(cid), 0);

    client.release(net.now(), k1);
    client.release(net.now(), k2);
    for k in ar_keys {
      client.release(net.now(), k);
    }
    assert_clean_engine(&mut client, &[cid]);
  }

  // Scenario C: promoted `after_refusal` request goes strictly IN FRONT OF an unrefused request
  // queued on the same connection when one stream ends and one new stream ID arrives.
  {
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(18_002, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(2));
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server().with_max_request_streams(2)),
      &mut client,
      ca,
      sa,
    );
    let _ = peer.open_h3_critical(&[]);
    let k0 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/hold0"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let k1 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/hold1"),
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
      |_, p, _| p.opened_bi.len() == 2,
    );
    let b0 = peer.opened_bi.pop_front().unwrap();
    let _b1 = peer.opened_bi.pop_front().unwrap();
    assert_eq!(client.free_streams(cid), 0);

    // Queue an unrefused Urgent request FIRST, and an after_refusal Normal request SECOND.
    let k_fresh = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/fresh"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default()
          .with_lane(Lane::Urgent)
          .with_priority(Some(Priority::new(0, false).unwrap())),
      )
      .unwrap();
    let k_ar = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/promoted_ar"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default().with_after_refusal(true),
      )
      .unwrap();

    // Finish b0 -> `one_may_go()` promotes `k_ar` to front, and QUIC grants 1 new stream ID ->
    // `promoted_ar` opens BEFORE `fresh`!
    peer
      .write(b0, &encode_response_headers(b"200", Some(0)))
      .unwrap();
    peer.finish(b0);
    peer.drain_stream(b0);
    let mut released_k0 = false;
    let drive_until = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |c, p, _| {
        p.drain_stream(b0);
        if !released_k0 {
          let now = c.now;
          let _ = c.take_response(k0);
          let mut tmp = Vec::new();
          if matches!(c.read_body_into(now, k0, 64, &mut tmp), Ok(BodyRead::End)) {
            c.release(now, k0);
            released_k0 = true;
          }
        }
        p.opened_bi.len() == 1
      },
    );
    let next_bid = peer.opened_bi.pop_front().unwrap();
    let drive_until = net.now() + Duration::from_millis(120);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      drive_until,
      &mut evs,
      |_, p, _| !p.streams[&next_bid].recv.is_empty(),
    );
    let f = decode_wire_request_fields(&peer.streams[&next_bid].recv, false);
    assert_eq!(
      f.iter().find(|x| x.0 == ":path").unwrap().1,
      b"/promoted_ar"
    );
    assert_eq!(client.queued(cid), 1);

    client.release(net.now(), k1);
    client.release(net.now(), k_fresh);
    client.release(net.now(), k_ar);
    assert_clean_engine(&mut client, &[cid]);
  }
}

// ============================================================================
// 19. the_order_in_which_a_request_is_refused
// ============================================================================

#[test]
fn the_order_in_which_a_request_is_refused() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut client = make_client(&certs, default_test_limits(false).with_max_queued(1), start);
  let sa = addr("192.0.2.2:443");
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  // Fill the queue (max_queued = 1) BEFORE aborting so all 4 faults exist at once?
  // Note: `abort` drains queue; so check (1) InvalidMessage > Timeout > Closed on closing conn,
  // and (2) InvalidMessage > Timeout > PoolFull on open/handshake conn with full queue!
  let _fill = client
    .request(
      start,
      cid,
      make_req(Method::GET, "https://localhost/fill"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  assert_eq!(client.queued(cid), 1);

  let mut bad_head = make_req(Method::GET, "https://localhost/bad");
  bad_head.fields_mut().append("upgrade", "h2c").unwrap();
  let past_settings = RequestSettings::default().with_deadline(start);

  // Faults: bad head + past deadline + full queue -> InvalidMessage (Unprocessed, head returned)!
  let ref1 = client
    .request(
      start,
      cid,
      bad_head.clone(),
      BodyLength::Exact(0),
      true,
      past_settings.clone(),
    )
    .unwrap_err();
  let (e1, h1) = ref1.into_parts();
  assert_eq!(
    (e1.kind(), e1.retry_class()),
    (ErrorKind::InvalidMessage, RetryClass::Unprocessed)
  );
  assert_eq!(h1.path(), "/bad");
  assert_eq!(
    e1.source().and_then(|s| s.downcast_ref::<InvalidHead>()),
    Some(&InvalidHead::Reserved)
  );

  // Missing authority + no host header -> InvalidMessage (Unprocessed) with InvalidHead::Host before sending.
  let no_auth_head = make_raw_req(b"GET", Some(b"https"), b"", Some(b"/no-auth"), None);
  let ref_auth = client
    .request(
      start,
      cid,
      no_auth_head,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap_err();
  let (e_auth, h_auth) = ref_auth.into_parts();
  assert_eq!(
    (e_auth.kind(), e_auth.retry_class()),
    (ErrorKind::InvalidMessage, RetryClass::Unprocessed)
  );
  assert_eq!(h_auth.path(), "/no-auth");
  assert_eq!(
    e_auth
      .source()
      .and_then(|s| s.downcast_ref::<InvalidHead>()),
    Some(&InvalidHead::Host)
  );

  // Without bad head: past deadline + full queue -> Timeout(Total) (Unprocessed, head returned)!
  let good_head = make_req(Method::GET, "https://localhost/good");
  let ref2 = client
    .request(
      start,
      cid,
      good_head.clone(),
      BodyLength::Exact(0),
      true,
      past_settings.clone(),
    )
    .unwrap_err();
  let (e2, h2) = ref2.into_parts();
  assert_eq!(
    (e2.kind(), e2.retry_class()),
    (ErrorKind::Timeout(Phase::Total), RetryClass::Unprocessed)
  );
  assert_eq!(h2.path(), "/good");

  // Without past deadline: full queue -> PoolFull (Unprocessed, head returned)!
  let ref3 = client
    .request(
      start,
      cid,
      good_head.clone(),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap_err();
  let (e3, h3) = ref3.into_parts();
  assert_eq!(
    (e3.kind(), e3.retry_class()),
    (ErrorKind::PoolFull, RetryClass::Unprocessed)
  );
  assert_eq!(h3.path(), "/good");

  // Now put connection into Closing (`abort`): verify InvalidMessage > Timeout(Total) > Closed!
  client.abort(start, cid, Code::NO_ERROR);
  let ref_c1 = client
    .request(
      start,
      cid,
      bad_head,
      BodyLength::Exact(0),
      true,
      past_settings.clone(),
    )
    .unwrap_err();
  assert_eq!(ref_c1.error().kind(), ErrorKind::InvalidMessage);
  assert_eq!(ref_c1.error().retry_class(), RetryClass::Unprocessed);

  let ref_c2 = client
    .request(
      start,
      cid,
      good_head.clone(),
      BodyLength::Exact(0),
      true,
      past_settings,
    )
    .unwrap_err();
  assert_eq!(ref_c2.error().kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(ref_c2.error().retry_class(), RetryClass::Unprocessed);

  let ref_c3 = client
    .request(
      start,
      cid,
      good_head,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap_err();
  let (ec3, hc3) = ref_c3.into_parts();
  assert_eq!(
    (ec3.kind(), ec3.retry_class()),
    (ErrorKind::Closed, RetryClass::Unprocessed)
  );
  assert_eq!(hc3.path(), "/good");
}

// ============================================================================
// 20. ranks
// ============================================================================

#[test]
fn ranks() {
  let certs = Ed25519Certs::new(fast_provider());

  // Part A: Client that never sent any priority signal -> responses share in `ring`!
  {
    let start = epoch();
    let mut server = make_server(&certs, default_test_limits(true), start);
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(20_000, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(0));
    let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let mut cks = Vec::new();
    for i in 0..2 {
      cks.push(
        client
          .request(
            net.now(),
            cid,
            make_req(Method::GET, &format!("https://localhost/np/{i}")),
            BodyLength::Exact(0),
            true,
            RequestSettings::default(),
          )
          .unwrap(),
      );
    }
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let mut sks = Vec::new();
    let drive_until = net.now() + Duration::from_secs(2);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      drive_until,
      (&mut ce, &mut se),
      |_, srv, _, s_ev| {
        for ev in s_ev {
          if let Event::Head(k) = *ev
            && !sks.contains(&k)
            && srv.take_request(k).is_some()
          {
            sks.push(k);
          }
        }
        sks.len() == 2
      },
    );
    for &sk in &sks {
      server
        .respond(
          net.now(),
          sk,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(100),
          false,
        )
        .unwrap();
      assert_eq!(
        server
          .get(sid)
          .unwrap()
          .streams
          .get(sk.index)
          .unwrap()
          .sched,
        SchedPlace::Ring(3),
        "client with no priority signal must share in ring[3]"
      );
    }
    for k in cks {
      client.release(net.now(), k);
    }
    for k in sks {
      server.release(net.now(), k);
    }
    assert_clean_engine(&mut server, &[sid]);
  }

  // Part B: 3 non-incremental bodies in `seq[3]` beside 1 incremental event stream in `ring[3]`:
  // each of the 3 sequential bodies ends in order (1st, 2nd, 3rd), and when the 1st writes its
  // last byte to QUIC, its QUIC rank stays high (`2*(7-3)+1 = 9`) so its last octets aren't
  // starved!
  {
    let start = epoch();
    let mut server = make_server(
      &certs,
      default_test_limits(true).with_send_window(64 * 1024),
      start,
    );
    let mut client = make_client(&certs, default_test_limits(false), start);
    let mut net = SimNet::new(20_001, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(1));
    let (cid, sid) = connect_pair(&mut net, &mut client, ca, &mut server, sa);

    let mut cks = Vec::new();
    for i in 0..4usize {
      let p = if i < 3 {
        Priority::new(3, false).unwrap()
      } else {
        Priority::new(3, true).unwrap()
      };
      cks.push(
        client
          .request(
            net.now(),
            cid,
            make_req(Method::GET, &format!("https://localhost/seq/{i}")),
            BodyLength::Exact(0),
            true,
            RequestSettings::default().with_priority(Some(p)),
          )
          .unwrap(),
      );
    }
    let (mut ce, mut se) = (Vec::new(), Vec::new());
    let mut sks_by_path: BTreeMap<String, StreamKey> = BTreeMap::new();
    let drive_until = net.now() + Duration::from_secs(2);
    drive_pair(
      &mut net,
      (&mut client, ca),
      (&mut server, sa),
      drive_until,
      (&mut ce, &mut se),
      |_, srv, _, s_ev| {
        for ev in s_ev {
          if let Event::Head(k) = *ev
            && !sks_by_path.values().any(|&v| v == k)
            && let Some(req) = srv.take_request(k)
          {
            sks_by_path.insert(req.head().path().to_owned(), k);
          }
        }
        sks_by_path.len() == 4
      },
    );
    let s0 = sks_by_path["/seq/0"];
    let s1 = sks_by_path["/seq/1"];
    let s2 = sks_by_path["/seq/2"];
    let s_ev = sks_by_path["/seq/3"];

    let body = Bytes::from(vec![b'q'; 128 * 1024]);
    for &sk in &[s0, s1, s2, s_ev] {
      server
        .respond(
          net.now(),
          sk,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(body.len() as u64),
          false,
        )
        .unwrap();
      let _ = server.send(net.now(), sk, body.clone()).unwrap();
      server.finish(net.now(), sk, None).unwrap();
    }
    // Verify initial ranks: s0 (head of seq) = 9, s1/s2 = 8, s_ev (ring) = 9!
    let conn = server.get(sid).unwrap();
    assert_eq!(conn.streams.get(s0.index).unwrap().quic_rank, Some((3, 9)));
    assert_eq!(conn.streams.get(s1.index).unwrap().quic_rank, Some((3, 8)));
    assert_eq!(conn.streams.get(s2.index).unwrap().quic_rank, Some((3, 8)));
    assert_eq!(
      conn.streams.get(s_ev.index).unwrap().quic_rank,
      Some((3, 9))
    );

    // Drive until all 4 responses finish on client, recording finish order of the 3 sequential ones!
    let mut seq_finish_order = Vec::new();
    let mut finished = [false; 4];
    let mut got_head = [false; 4];
    let mut buf = Vec::with_capacity(16_384);
    let deadline = net.now() + Duration::from_secs(10);
    while finished.iter().any(|&f| !f) {
      let now = net.now();
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);
      flush_engine(&mut client, ca, &mut net, 10, &mut buf);
      while let Some(ev) = client.poll_event() {
        if let Event::Head(ck) = ev
          && let Some(pos) = cks.iter().position(|&k| k == ck)
        {
          while client.take_response(ck).is_some() {
            got_head[pos] = true;
          }
        }
      }
      for (pos, &ck) in cks.iter().enumerate() {
        if got_head[pos] && !finished[pos] {
          let mut tmp = Vec::new();
          if matches!(
            client.read_body_into(now, ck, 64 * 1024, &mut tmp),
            Ok(BodyRead::End)
          ) {
            finished[pos] = true;
            if pos < 3 {
              seq_finish_order.push(pos);
            }
          }
        }
      }
      // Verify s0's QUIC rank never drops below 9 even after leaving `seq[3]`!
      if let Some(st0) = server.get(sid).and_then(|c| c.streams.get(s0.index)) {
        assert_eq!(st0.quic_rank, Some((3, 9)));
      }
      if finished.iter().all(|&f| f) {
        break;
      }
      let at = [net.next(), client.poll_timeout(), server.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
      assert!(at <= deadline);
      for a in net.advance(at) {
        if a.to() == ca {
          deliver_arrival(&mut client, at, &a);
        } else {
          deliver_arrival(&mut server, at, &a);
        }
      }
      if client.poll_timeout().is_some_and(|t| t <= at) {
        client.handle_timeout(at);
      }
      if server.poll_timeout().is_some_and(|t| t <= at) {
        server.handle_timeout(at);
      }
    }
    assert_eq!(
      seq_finish_order,
      vec![0, 1, 2],
      "sequential bodies must end in order 0, 1, 2"
    );
    for k in cks {
      client.release(net.now(), k);
    }
    for &k in &[s0, s1, s2, s_ev] {
      server.release(net.now(), k);
    }
    assert_clean_engine(&mut server, &[sid]);
  }

  // Part C: priority precedence — line, two lines, frame before, frame after, answer line, all together!
  {
    let start = epoch();
    let mut server = make_server(&certs, default_test_limits(true), start);
    let mut net = SimNet::new(20_002, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(2));
    let (mut peer, sid) = connect_peer_to_server(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::client()),
      &mut server,
      sa,
      ca,
    );
    let (ctrl, _, _) = peer.open_h3_critical(&[]);

    // 1. Frame BEFORE stream 0 opens: PRIORITY_UPDATE(0, "u=1, i") -> wins over request line `u=6`!
    peer
      .write(ctrl, &encode_priority_update(0, b"u=1, i"))
      .unwrap();
    let mut evs = Vec::new();
    let drive_until = net.now() + Duration::from_millis(60);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      drive_until,
      &mut evs,
      |_, _, _| false,
    );

    // Open stream 0 with two request `priority` lines (`u=6`, `i=?0`) -> frame before wins (`u=1, i`)!
    let s0 = peer.open_bi().unwrap();
    assert_eq!(u64::from(s0), 0);
    peer
      .write(
        s0,
        &encode_headers_frame(&encode_qpack_literal_section(&[
          (b":method", b"GET"),
          (b":scheme", b"https"),
          (b":authority", b"localhost"),
          (b":path", b"/r14-0"),
          (b"priority", b"u=6"),
          (b"priority", b"i=?0"),
        ])),
      )
      .unwrap();
    peer.finish(s0);

    // Open stream 4 with two request `priority` lines (`u=5`, `i`): line 2 layers over line 1 -> `u=5, i`!
    let s4 = peer.open_bi().unwrap();
    assert_eq!(u64::from(s4), 4);
    peer
      .write(
        s4,
        &encode_headers_frame(&encode_qpack_literal_section(&[
          (b":method", b"GET"),
          (b":scheme", b"https"),
          (b":authority", b"localhost"),
          (b":path", b"/r14-4"),
          (b"priority", b"u=5"),
          (b"priority", b"i"),
        ])),
      )
      .unwrap();
    peer.finish(s4);

    let mut keys = BTreeMap::new();
    let drive_until = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      drive_until,
      &mut evs,
      |s, _, e| {
        for ev in e {
          if let Event::Head(k) = *ev
            && !keys.contains_key(&k)
            && let Some(req) = s.take_request(k)
          {
            keys.insert(k, req.head().path().to_owned());
          }
        }
        keys.len() == 2
      },
    );
    let k0 = *keys.iter().find(|(_, p)| p.as_str() == "/r14-0").unwrap().0;
    let k4 = *keys.iter().find(|(_, p)| p.as_str() == "/r14-4").unwrap().0;

    assert_eq!(
      server
        .get(sid)
        .unwrap()
        .streams
        .get(k0.index)
        .unwrap()
        .priority,
      Priority::new(1, true).unwrap()
    );
    assert_eq!(
      server
        .get(sid)
        .unwrap()
        .streams
        .get(k4.index)
        .unwrap()
        .priority,
      Priority::new(5, true).unwrap()
    );

    // Response line on k4 overrides only urgency (`u=2`) while keeping `i=true`!
    let mut r4 = ResponseHead::new(StatusCode::OK);
    r4.fields_mut().append("priority", "u=2").unwrap();
    server
      .respond(net.now(), k4, &r4, BodyLength::Unknown, false)
      .unwrap();
    assert_eq!(
      server
        .get(sid)
        .unwrap()
        .streams
        .get(k4.index)
        .unwrap()
        .priority,
      Priority::new(2, true).unwrap()
    );

    // Frame AFTER response on k4: PRIORITY_UPDATE(4, "u=6, i=?0") -> response line `u=2` STILL
    // overrides urgency, while frame's `i=?0` takes effect -> `u=2, i=?0`!
    peer
      .write(ctrl, &encode_priority_update(4, b"u=6, i=?0"))
      .unwrap();
    let drive_until = net.now() + Duration::from_millis(120);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      drive_until,
      &mut evs,
      |s, _, _| {
        s.get(sid)
          .and_then(|c| c.streams.get(k4.index))
          .is_some_and(|st| !st.priority.incremental())
      },
    );
    assert_eq!(
      server
        .get(sid)
        .unwrap()
        .streams
        .get(k4.index)
        .unwrap()
        .priority,
      Priority::new(2, false).unwrap()
    );

    server.release(net.now(), k0);
    server.release(net.now(), k4);
    assert_clean_engine(&mut server, &[sid]);
  }
}

// ============================================================================
// 21. one_place_does_it (single-caller QUIC stream operations)
// ============================================================================

#[test]
fn one_place_does_it() {
  // Inspect every non-test production `.rs` file in `fulmar-h3/src/engine` and assert single-caller stream I/O invariants:
  // - `recv_stream(...).read(` appears ONLY inside `fn read_one`
  // - `send_stream(...).write_chunks(` appears ONLY inside `fn serve` and `fn offer`
  // - `send_stream(...).finish(` appears ONLY inside `fn offer`
  // - `send_stream(...).reset(` appears ONLY inside `fn end_out` and `fn release`
  let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
  let files = [
    root.join("engine.rs"),
    root.join("engine/config.rs"),
    root.join("engine/h3.rs"),
    root.join("engine/headers.rs"),
    root.join("engine/keys.rs"),
    root.join("engine/prng.rs"),
    root.join("engine/stream.rs"),
    root.join("engine/types.rs"),
  ];

  let mut read_callers = Vec::new();
  let mut write_callers = Vec::new();
  let mut finish_callers = Vec::new();
  let mut reset_callers = Vec::new();

  for path in &files {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
    let mut current_fn = String::from("<module>");
    for (line_no, raw_line) in text.lines().enumerate() {
      let trimmed = raw_line.trim();
      if trimmed.starts_with("//") {
        continue;
      }
      if let Some(fn_pos) = trimmed.find("fn ") {
        let after = &trimmed[fn_pos + 3..];
        let name: String = after
          .chars()
          .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
          .collect();
        if !name.is_empty() {
          current_fn = name;
        }
      }
      let loc = format!(
        "{}:{}:{}",
        path.file_name().unwrap().to_str().unwrap(),
        line_no + 1,
        current_fn
      );
      if trimmed.contains(".read(true)")
        || (trimmed.contains("recv_stream(") && trimmed.contains(".read("))
      {
        read_callers.push((current_fn.clone(), loc.clone()));
      }
      if trimmed.contains("send_stream(") && trimmed.contains(".write_chunks(") {
        write_callers.push((current_fn.clone(), loc.clone()));
      }
      if trimmed.contains("send_stream(") && trimmed.contains(".finish(") {
        finish_callers.push((current_fn.clone(), loc.clone()));
      }
      if trimmed.contains("send_stream(") && trimmed.contains(".reset(") {
        reset_callers.push((current_fn.clone(), loc));
      }
    }
  }

  assert!(
    !read_callers.is_empty(),
    "must find read_one's recv_stream.read call"
  );
  for (func, loc) in &read_callers {
    assert_eq!(func, "read_one", "unexpected recv_stream.read at {loc}");
  }

  assert!(
    !write_callers.is_empty(),
    "must find serve/offer write_chunks calls"
  );
  for (func, loc) in &write_callers {
    assert!(
      func == "serve" || func == "offer",
      "unexpected send_stream.write_chunks at {loc}"
    );
  }

  assert!(
    !finish_callers.is_empty(),
    "must find offer's send_stream.finish call"
  );
  for (func, loc) in &finish_callers {
    assert_eq!(func, "offer", "unexpected send_stream.finish at {loc}");
  }

  assert!(
    !reset_callers.is_empty(),
    "must find end_out/release send_stream.reset calls"
  );
  for (func, loc) in &reset_callers {
    assert!(
      func == "end_out" || func == "release",
      "unexpected send_stream.reset at {loc}"
    );
  }
}

// ============================================================================
// 22. a_panic_takes_its_keys_along
// ============================================================================

#[test]
fn a_panic_takes_its_keys_along() {
  let certs = Ed25519Certs::new(fast_provider());

  for in_give in [true, false] {
    let start = epoch();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_limits(default_test_limits(true).with_max_handshakes(128))
        .isolate_panics(true),
    )
    .unwrap();
    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(default_test_limits(false))
        .isolate_panics(true),
    )
    .unwrap();

    let sa = addr("192.0.2.2:443");
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(22_000 + u64::from(in_give), start);
    let mut clients = Vec::with_capacity(100);
    let mut buf = Vec::with_capacity(16_384);

    // Connect 100 clients in waves of 25.
    for wave in 0..4 {
      let base = wave * 25;
      for i in base..base + 25 {
        let ca = client_addr(i);
        let mut c = Engine::<Client>::new(c_cfg.clone(), false, net.now()).unwrap();
        let cid = c.connect(net.now(), sa, SERVER_NAME).unwrap();
        clients.push((c, cid, ca, None::<ConnId>));
      }
      let deadline = net.now() + Duration::from_secs(10);
      loop {
        for (c, _, ca, _) in &mut clients[base..] {
          flush_engine(c, *ca, &mut net, 10, &mut buf);
          while c.poll_event().is_some() {}
        }
        flush_engine(&mut server, sa, &mut net, 10, &mut buf);
        while let Some(ev) = server.poll_event() {
          if let Event::Connected(sid) = ev {
            let remote = server.info(sid).unwrap().remote();
            if let Some(entry) = clients.iter_mut().find(|(_, _, ca, _)| *ca == remote) {
              entry.3 = Some(sid);
            }
          }
        }
        if clients[base..]
          .iter()
          .all(|(c, cid, _, sid)| c.stage(*cid) == Stage::Open && sid.is_some())
        {
          break;
        }
        let next_c = clients[base..]
          .iter_mut()
          .filter_map(|(c, _, _, _)| c.poll_timeout())
          .min();
        let at = [net.next(), server.poll_timeout(), next_c]
          .into_iter()
          .flatten()
          .min()
          .unwrap();
        assert!(at <= deadline);
        for a in net.advance(at) {
          if a.to() == sa {
            deliver_arrival(&mut server, at, &a);
          } else if let Some((c, _, _, _)) = clients.iter_mut().find(|(_, _, ca, _)| *ca == a.to())
          {
            deliver_arrival(c, at, &a);
          }
        }
        if server.poll_timeout().is_some_and(|t| t <= at) {
          server.handle_timeout(at);
        }
        for (c, _, _, _) in &mut clients[base..] {
          if c.poll_timeout().is_some_and(|t| t <= at) {
            c.handle_timeout(at);
          }
        }
      }
    }

    // Open a request on connection 0 so the server holds a real StreamKey before the panic!
    let cid0 = clients[0].1;
    let ca0 = clients[0].2;
    let sid0 = clients[0].3.unwrap();
    let c0 = &mut clients[0].0;
    let ck0 = c0
      .request(
        net.now(),
        cid0,
        make_req(Method::POST, "https://localhost/victim"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let mut victim_skey = None;
    let mut ce = Vec::new();
    let mut se = Vec::new();
    let drive_until = net.now() + Duration::from_secs(2);
    drive_pair(
      &mut net,
      (c0, ca0),
      (&mut server, sa),
      drive_until,
      (&mut ce, &mut se),
      |_, srv, _, s_ev| {
        for ev in s_ev {
          if let Event::Head(k) = *ev
            && victim_skey.is_none()
            && srv.take_request(k).is_some()
          {
            victim_skey = Some(k);
          }
        }
        victim_skey.is_some()
      },
    );
    let victim_skey = victim_skey.unwrap();
    let _ = ck0;

    // Arm panic on `victim_skey` inside `give` or `serve`, and trigger it!
    server.test_arm_stream_panic(victim_skey, in_give);
    if in_give {
      let _ = clients[0]
        .0
        .send(net.now(), ck0, Bytes::from(b"boom".to_vec()));
      let _ = clients[0].0.finish(net.now(), ck0, None);
    } else {
      server
        .respond(
          net.now(),
          victim_skey,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(4),
          false,
        )
        .unwrap();
      let _ = server.send(net.now(), victim_skey, Bytes::from(b"boom".to_vec()));
    }

    // Queue HTTP/3 POST echoes on all 99 other connections!
    let msg = b"alive-after-stream-panic";
    let mut survivors: Vec<(EchoClient, StreamKey)> = Vec::with_capacity(99);
    for (c, cid, _, _) in &mut clients[1..] {
      let mut ec = EchoClient::default();
      let k = ec.start_post(c, net.now(), *cid, msg);
      survivors.push((ec, k));
    }
    let mut echo_srv = EchoServer::default();
    let mut victim_closed = None;
    let mut victim_read_triggered = false;
    let deadline = net.now() + Duration::from_secs(10);
    loop {
      let now = net.now();
      for (idx, (c, _, ca, _)) in clients.iter_mut().enumerate() {
        flush_engine(c, *ca, &mut net, 10, &mut buf);
        while let Some(ev) = c.poll_event() {
          if idx > 0 {
            survivors[idx - 1].0.handle_event(c, now, &ev);
          }
        }
      }
      flush_engine(&mut server, sa, &mut net, 10, &mut buf);
      while let Some(ev) = server.poll_event() {
        match ev {
          Event::Closed(id, err) if id == sid0 => {
            victim_closed = Some(err);
          }
          Event::Readable(k) if in_give && k == victim_skey && !victim_read_triggered => {
            victim_read_triggered = true;
            let mut tmp = Vec::new();
            let _ = server.read_body_into(now, victim_skey, 64, &mut tmp);
          }
          other => {
            echo_srv.handle_event(&mut server, now, &other);
          }
        }
      }
      let all_ok = survivors
        .iter()
        .all(|(ec, k)| ec.done.get(k).is_some_and(|b| b == msg));
      if victim_closed.is_some() && all_ok {
        break;
      }
      let next_c = clients
        .iter_mut()
        .filter_map(|(c, _, _, _)| c.poll_timeout())
        .min();
      let at = [net.next(), server.poll_timeout(), next_c]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
      assert!(at <= deadline);
      for a in net.advance(at) {
        if a.to() == sa {
          deliver_arrival(&mut server, at, &a);
        } else if let Some((c, _, _, _)) = clients.iter_mut().find(|(_, _, ca, _)| *ca == a.to()) {
          deliver_arrival(c, at, &a);
        }
      }
      if server.poll_timeout().is_some_and(|t| t <= at) {
        server.handle_timeout(at);
      }
      for (c, _, _, _) in &mut clients {
        if c.poll_timeout().is_some_and(|t| t <= at) {
          c.handle_timeout(at);
        }
      }
    }

    let err = victim_closed.unwrap();
    assert_eq!(err.kind(), ErrorKind::Internal);
    assert_eq!(server.stats().panics(), 1);
    assert_eq!(server.stats().connections(), 99);

    // Every call with the dead `victim_skey` returns the closed-stream responses (and never panics)!
    let mut out_q = VecDeque::new();
    let rb = server
      .read_body(net.now(), victim_skey, 64, &mut out_q)
      .unwrap_err();
    assert_eq!(
      (rb.kind(), rb.retry_class()),
      (ErrorKind::Closed, RetryClass::Unknown)
    );
    let mut out_v = Vec::new();
    let rbi = server
      .read_body_into(net.now(), victim_skey, 64, &mut out_v)
      .unwrap_err();
    assert_eq!(
      (rbi.kind(), rbi.retry_class()),
      (ErrorKind::Closed, RetryClass::Unknown)
    );
    assert!(server.take_request(victim_skey).is_none());
    assert!(server.take_trailers(victim_skey).is_none());
    assert!(server.failure(victim_skey).is_none());
    assert_eq!(
      server.send(net.now(), victim_skey, Bytes::from(b"x".to_vec())),
      Err(SendRefused::Gone)
    );
    assert_eq!(
      server.finish(net.now(), victim_skey, None),
      Err(SendRefused::Gone)
    );
    assert_eq!(
      server.inform(
        net.now(),
        victim_skey,
        &ResponseHead::new(StatusCode::EARLY_HINTS)
      ),
      Err(SendRefused::Gone)
    );
    assert_eq!(
      server.respond(
        net.now(),
        victim_skey,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true
      ),
      Err(SendRefused::Gone)
    );
    server.stop_reading(net.now(), victim_skey);
    server.reset(net.now(), victim_skey, Code::NO_ERROR);
    server.set_priority(net.now(), victim_skey, Priority::DEFAULT);
    server.release(net.now(), victim_skey);
  }
}

#[test]
fn two_request_streams_in_one_packet_with_first_breaking_protocol_frees_place_and_closes() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let mut server = make_server(
    &certs,
    default_test_limits(true).with_max_connections(1),
    start,
  );
  let mut net = SimNet::new(4011, start);
  let sa = addr("192.0.2.2:443");
  let ca1 = client_addr(1);

  let (mut peer, sid) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca1,
  );
  let _ = peer.open_h3_critical(&[]);
  let mut evs = Vec::new();
  let settle_until = net.now() + Duration::from_millis(50);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    settle_until,
    &mut evs,
    |_, _, _| false,
  );
  evs.clear();

  // Open two bidirectional request streams in the same packet: the first breaks HTTP/3 with a
  // DATA frame before HEADERS (`H3_FRAME_UNEXPECTED`), while the second carries a valid GET.
  let s_bad = peer.open_bi().unwrap();
  let s_ok = peer.open_bi().unwrap();
  peer.write(s_bad, &encode_data(b"bad")).unwrap();
  peer.write(s_ok, &encode_get_headers(b"/second")).unwrap();
  peer.finish(s_ok);
  peer.flush(&mut net);

  let until = net.now() + Duration::from_secs(5);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Closed(id, _) if *id == sid))
    },
  );

  let closed_err = evs
    .iter()
    .find_map(|ev| match ev {
      Event::Closed(id, err) if *id == sid => Some(err.clone()),
      _ => None,
    })
    .expect("connection with protocol error on first stream must emit Event::Closed");
  assert_eq!(closed_err.code(), Some(Code::FRAME_UNEXPECTED.get()));
  assert!(
    !server.leaving.contains_key(&sid),
    "unheld second stream must not keep dead connection in leaving"
  );
  assert_eq!(
    server.stats().connections(),
    0,
    "connection place must be freed once QUIC drains"
  );

  // Because max_connections == 1 and the place is free again, a new client can connect.
  let ca2 = client_addr(2);
  let (mut peer2, sid2) = connect_peer_to_server(
    &mut net,
    &certs,
    BarePeer::transport_from_limits(Limits::client()),
    &mut server,
    sa,
    ca2,
  );
  let _ = peer2.open_h3_critical(&[]);
  let s2 = peer2.open_bi().unwrap();
  peer2.write(s2, &encode_get_headers(b"/after")).unwrap();
  peer2.finish(s2);
  evs.clear();
  let until2 = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer2,
    until2,
    &mut evs,
    |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
  );
  let key2 = evs
    .iter()
    .find_map(|ev| match ev {
      Event::Head(k) if k.conn == sid2 => Some(*k),
      _ => None,
    })
    .expect("second client must be accepted after freed place");
  let _ = server.take_request(key2).unwrap();
  server
    .respond(
      net.now(),
      key2,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .unwrap();
  server.release(net.now(), key2);
}

#[cfg(feature = "net")]
#[test]
fn proven_retry_address_cannot_exceed_max_per_address_without_finishing_handshake() {
  use crate::engine::{Entry, Place};
  use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Mutex, OnceLock},
  };

  struct GateInner {
    places: usize,
    per_addr: HashMap<IpAddr, usize>,
  }

  struct GateState {
    max_connections: usize,
    max_per_address: usize,
    inner: Mutex<GateInner>,
  }

  struct TestPlace {
    state: Arc<GateState>,
    addr: OnceLock<Option<IpAddr>>,
  }

  impl Place for TestPlace {
    fn proven(&self, addr: SocketAddr) -> bool {
      if self.addr.get().is_some() {
        return true;
      }
      let mut inner = self.state.inner.lock().unwrap();
      if self.addr.get().is_some() {
        return true;
      }
      let ip = addr.ip();
      let count = inner.per_addr.get(&ip).copied().unwrap_or(0);
      if count >= self.state.max_per_address {
        return false;
      }
      inner.per_addr.insert(ip, count + 1);
      let _ = self.addr.set(Some(ip));
      true
    }
  }

  impl Drop for TestPlace {
    fn drop(&mut self) {
      let mut inner = self.state.inner.lock().unwrap();
      inner.places = inner.places.saturating_sub(1);
      if let Some(Some(ip)) = self.addr.get()
        && let Some(count) = inner.per_addr.get_mut(ip)
      {
        *count = count.saturating_sub(1);
        if *count == 0 {
          inner.per_addr.remove(ip);
        }
      }
    }
  }

  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let gate_state = Arc::new(GateState {
    max_connections: 8,
    max_per_address: 2,
    inner: Mutex::new(GateInner {
      places: 0,
      per_addr: HashMap::new(),
    }),
  });
  let cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(
        default_test_limits(true)
          .with_max_connections(16)
          .with_max_handshakes(16),
      )
      .isolate_panics(false),
  )
  .unwrap();
  let gate_ref = Arc::clone(&gate_state);
  assert!(cfg.set_gate(Arc::new(move |validated| {
    let mut inner = gate_ref.inner.lock().unwrap();
    if inner.places >= gate_ref.max_connections {
      return Entry::Full;
    }
    if !validated && inner.places >= gate_ref.max_connections / 2 {
      return Entry::Prove;
    }
    inner.places += 1;
    Entry::Place(Arc::new(TestPlace {
      state: Arc::clone(&gate_ref),
      addr: OnceLock::new(),
    }))
  })));

  let mut server = Engine::<Server>::new(cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(4012, start);
  let sa = addr("192.0.2.2:443");
  let mut buf = Vec::with_capacity(4_096);

  // 1. Fill the unproven half (4 places) with silent unproven Initials from one address.
  let unproven_ip = Ipv4Addr::new(192, 0, 2, 10);
  for i in 0..4u16 {
    let from = SocketAddr::from((unproven_ip, 50_000 + i));
    let mut cli = make_client(&certs, default_test_limits(false), net.now());
    let _ = cli.connect(net.now(), sa, SERVER_NAME).unwrap();
    flush_engine(&mut cli, from, &mut net, 4, &mut buf);
    let at = net.next().expect("initial packet scheduled");
    for a in net.advance(at) {
      if a.to() == sa {
        deliver_arrival(&mut server, at, &a);
      }
    }
    // Discard server reply so these 4 handshakes stay unproven and incomplete.
    flush_engine(&mut server, sa, &mut net, 4, &mut buf);
    if let Some(at2) = net.next() {
      let _ = net.advance(at2);
    }
  }
  assert_eq!(gate_state.inner.lock().unwrap().places, 4);

  // 2. One address answers 6 Retries in a row and never finishes any handshake. It must hold at
  //    most `max_per_address == 2` places; the remaining 4 validated Initials must be refused.
  let attacker_ip = Ipv4Addr::new(192, 0, 2, 20);
  for i in 0..6u16 {
    let from = SocketAddr::from((attacker_ip, 51_000 + i));
    let mut cli = make_client(&certs, default_test_limits(false), net.now());
    let _ = cli.connect(net.now(), sa, SERVER_NAME).unwrap();

    // Send unvalidated Initial -> server replies with Retry.
    flush_engine(&mut cli, from, &mut net, 4, &mut buf);
    let at1 = net.next().expect("unvalidated initial");
    for a in net.advance(at1) {
      if a.to() == sa {
        deliver_arrival(&mut server, at1, &a);
      }
    }
    flush_engine(&mut server, sa, &mut net, 4, &mut buf);

    // Deliver Retry to client -> client sends validated Initial -> deliver to server and drop client.
    let at2 = net.next().expect("retry packet");
    for a in net.advance(at2) {
      if a.to() == from {
        deliver_arrival(&mut cli, at2, &a);
      }
    }
    flush_engine(&mut cli, from, &mut net, 4, &mut buf);
    let at3 = net.next().expect("validated initial");
    for a in net.advance(at3) {
      if a.to() == sa {
        deliver_arrival(&mut server, at3, &a);
      }
    }
    flush_engine(&mut server, sa, &mut net, 4, &mut buf);
    while let Some(at_drop) = net.next() {
      let _ = net.advance(at_drop);
    }
  }

  {
    let inner = gate_state.inner.lock().unwrap();
    assert_eq!(
      inner
        .per_addr
        .get(&IpAddr::V4(attacker_ip))
        .copied()
        .unwrap_or(0),
      2,
      "one proven address answering Retries must not exceed max_per_address"
    );
    assert_eq!(
      inner.places, 6,
      "attacker must not steal remaining places beyond max_per_address"
    );
  }
  assert!(
    server.stats().retried() >= 6,
    "expected Retry for each attempt (stats={:?})",
    server.stats()
  );
  assert!(
    server.stats().refused() >= 4,
    "validated attempts above max_per_address must be refused (stats={:?})",
    server.stats()
  );

  // 3. Another address can still answer Retry, complete its handshake (counted once even though
  //    `proven` is asked again at Connected), and complete an exchange.
  let good_ip = Ipv4Addr::new(192, 0, 2, 30);
  let good_addr = SocketAddr::from((good_ip, 52_000));
  let mut good_cli = make_client(&certs, default_test_limits(false), net.now());
  let (good_cid, _good_sid) = connect_pair(&mut net, &mut good_cli, good_addr, &mut server, sa);
  assert_eq!(
    gate_state
      .inner
      .lock()
      .unwrap()
      .per_addr
      .get(&IpAddr::V4(good_ip))
      .copied()
      .unwrap_or(0),
    1,
    "asking proven again at Connected must count the address only once"
  );
  let ck = good_cli
    .request(
      net.now(),
      good_cid,
      make_req(Method::GET, "https://localhost/ok"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let drive_until = net.now() + Duration::from_secs(1);
  let mut answered = false;
  let mut got_ok = false;
  let mut loop_guard = 0usize;
  while !got_ok && loop_guard < 100 {
    loop_guard += 1;
    flush_engine(&mut good_cli, good_addr, &mut net, 10, &mut buf);
    flush_engine(&mut server, sa, &mut net, 10, &mut buf);
    while let Some(ev) = server.poll_event() {
      if let Event::Head(sk) = ev
        && !answered
        && server.take_request(sk).is_some()
      {
        server
          .respond(
            net.now(),
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          )
          .unwrap();
        server.release(net.now(), sk);
        answered = true;
      }
    }
    while let Some(ev) = good_cli.poll_event() {
      if let Event::Head(k) = ev
        && k == ck
        && let Some(resp) = good_cli.take_response(k)
      {
        assert_eq!(resp.head().status(), StatusCode::OK);
        got_ok = true;
      }
    }
    if got_ok {
      break;
    }
    let Some(at) = [net.next(), good_cli.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    else {
      break;
    };
    if at > drive_until {
      break;
    }
    for a in net.advance(at) {
      if a.to() == sa {
        deliver_arrival(&mut server, at, &a);
      } else if a.to() == good_addr {
        deliver_arrival(&mut good_cli, at, &a);
      }
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
    if good_cli.poll_timeout().is_some_and(|t| t <= at) {
      good_cli.handle_timeout(at);
    }
  }
  assert!(got_ok, "legitimate client must still succeed");
  good_cli.release(net.now(), ck);
}
