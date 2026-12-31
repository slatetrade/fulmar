//! Randomized seam property tests (`seam::credit_is_what_was_read_*`) and planted-mistake
//! falsification suite (`each_rule_is_needed`).
//!
//! Run in CI via:
//! `H3_SEAM_SEEDS=1000 cargo test -p fulmar-h3 --release --all-features --lib engine::tests::seam -- --nocapture`

use super::{
  Ed25519Certs, addr, client_addr, default_test_limits, deliver_arrival, fast_provider,
  flush_engine, make_raw_req, make_req,
  peer::{
    BarePeer, assert_clean_engine, connect_client_to_peer, connect_peer_to_server, drive_with_peer,
    encode_data, encode_get_headers, encode_headers_frame, encode_post_headers,
    encode_priority_update, encode_qpack_blocked_section, encode_qpack_insert_literal,
    encode_qpack_set_capacity, encode_response_headers, encode_settings,
  },
};
use crate::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, Client, ClientConfig, Code, ConnId, Engine, Event, RequestSettings, Server,
    ServerConfig, ShardId, Stage, StreamKey,
    stream::{PlantedMistakes, RxState, TxState},
  },
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{
  BodyLength, Bytes, Error, ErrorKind, Method, ResponseHead, StatusCode, Timeouts,
};
use quic_sim::SimNet;
use std::{collections::BTreeMap, error::Error as StdError, sync::Arc};

struct SplitMix64(u64);

impl SplitMix64 {
  fn new(seed: u64) -> Self {
    Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
  }

  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn range(&mut self, n: usize) -> usize {
    (self.next_u64() as usize) % n.max(1)
  }

  fn chance(&mut self, num: u64, den: u64) -> bool {
    (self.next_u64() % den) < num
  }
}

fn seam_seeds() -> usize {
  std::env::var("H3_SEAM_SEEDS")
    .ok()
    .and_then(|s| s.parse::<usize>().ok())
    .unwrap_or(64)
}

#[derive(Debug)]
struct SeamFinding(String);

/// Checks live seam invariants on every step of a server seam run.
fn check_server_invariants(
  server: &Engine<Server>,
  sid: ConnId,
  max_req_streams: usize,
  peer: &BarePeer,
  active_keys: &BTreeMap<StreamKey, (crate::quic::StreamId, usize)>,
) -> Result<(), SeamFinding> {
  if server.stats().surprises() != 0 {
    return Err(SeamFinding(format!(
      "server recorded {} surprises",
      server.stats().surprises()
    )));
  }
  if active_keys.len() > max_req_streams {
    return Err(SeamFinding(format!(
      "handed out {} > max_request_streams ({max_req_streams})",
      active_keys.len()
    )));
  }
  if let Some(conn) = server.get(sid) {
    for idx in conn.streams.all_indices() {
      if let Some(st) = conn.streams.get(idx) {
        if !st.rest.is_empty() && !st.blocked {
          return Err(SeamFinding("non-empty `rest` on unblocked stream".into()));
        }
        if st.rest.len() > 16 * 1024 {
          return Err(SeamFinding(format!("rest > 16 KiB: {}", st.rest.len())));
        }
        if st.kept_bytes > 16 * 1024 {
          return Err(SeamFinding(format!("kept > 16 KiB: {}", st.kept_bytes)));
        }
      }
    }
  }
  // No RESET_STREAM sent to peer while the server application still holds the stream key.
  for &(stream_id, _) in active_keys.values() {
    if peer
      .streams
      .get(&stream_id)
      .and_then(|ps| ps.reset_code)
      .is_some()
    {
      return Err(SeamFinding(format!(
        "peer saw RESET_STREAM on {stream_id:?} while server still held request"
      )));
    }
  }
  Ok(())
}

/// Runs one randomized server-role seam seed over a real `Engine<Server>` + `BarePeer` + `SimNet`.
fn run_server_seam_seed(
  certs: &Ed25519Certs,
  seed: u64,
  faults: PlantedMistakes,
) -> Result<(), SeamFinding> {
  let mut rng = SplitMix64::new(seed);
  let start = epoch();
  let max_req = 4u32;
  let use_qpack = rng.chance(1, 2);
  let mut s_limits = default_test_limits(true)
    .with_max_request_streams(max_req)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  if use_qpack {
    s_limits = s_limits.with_qpack(4_096, 4);
  }
  // Terminal clocks have their own suite; keep non-terminal timers enabled.
  let s_timeouts = Timeouts::server()
    .with_request_head(None)
    .with_response_head(None)
    .with_body(None)
    .with_write(None)
    .with_idle(None);
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(s_limits)
      .with_timeouts(s_timeouts)
      .with_extended_connect(true)
      .isolate_panics(false),
  )
  .unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  server.test_set_faults(faults);

  let mut net = SimNet::new(seed ^ 0x51a0, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr((seed % 40_000) as usize));
  let mut peer_transport = BarePeer::transport_from_limits(Limits::client());
  peer_transport.max_idle_timeout(None);
  let (mut peer, sid) =
    connect_peer_to_server(&mut net, certs, peer_transport, &mut server, sa, ca);
  let (_ctrl, enc, _dec) = if use_qpack {
    peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4), (0x08, 1)])
  } else {
    peer.open_h3_critical(&[(0x08, 1)])
  };

  let mut qpack_inserted = false;
  let mut next_ins_bytes: Vec<u8> = if use_qpack {
    let mut v = encode_qpack_set_capacity(4_096);
    v.extend_from_slice(&encode_qpack_insert_literal(b"x-seam", b"ok"));
    v
  } else {
    Vec::new()
  };

  struct Script {
    id: crate::quic::StreamId,
    wire: Vec<u8>,
    pos: usize,
    expected_body: Vec<u8>,
    whole: bool,
    cut: bool,
    send_fin: bool,
    reset_at: Option<usize>,
    stop_at: Option<usize>,
    finished: bool,
    reset_sent: bool,
    stop_sent: bool,
    is_connect: bool,
    tunnel_2xx: bool,
  }

  let num_streams = 2 + rng.range(4);
  let mut scripts: Vec<Script> = Vec::new();
  for i in 0..num_streams {
    let Some(id) = peer.open_bi() else {
      break;
    };
    let is_connect = rng.chance(1, 8);
    let tunnel_2xx = is_connect && rng.chance(1, 2);
    let path = format!("/s{i}");
    let body_len = rng.range(4_096);
    let body: Vec<u8> = (0..body_len)
      .map(|k| ((seed as usize).wrapping_add(i * 31 + k) & 0xff) as u8)
      .collect();
    let mode = if is_connect {
      let m = rng.range(5);
      if m >= 1 { m + 1 } else { 0 }
    } else {
      rng.range(6)
    };
    let use_dyn = use_qpack && rng.chance(1, 2);
    let hdr = if is_connect {
      let extended = rng.chance(1, 2);
      if extended {
        if use_dyn {
          encode_headers_frame(&encode_qpack_blocked_section(
            4_096,
            1,
            &[
              (b":method", b"CONNECT"),
              (b":scheme", b"https"),
              (b":authority", b"localhost"),
              (b":path", path.as_bytes()),
              (b":protocol", b"chat"),
            ],
            &[0],
          ))
        } else {
          encode_headers_frame(&super::peer::encode_qpack_literal_section(&[
            (b":method", b"CONNECT"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", path.as_bytes()),
            (b":protocol", b"chat"),
          ]))
        }
      } else {
        encode_headers_frame(&super::peer::encode_qpack_literal_section(&[
          (b":method", b"CONNECT"),
          (b":authority", b"tunnel.example:443"),
        ]))
      }
    } else {
      let cl_for_head = if mode == 1 {
        Some((body.len() + 1) as u64)
      } else {
        Some(body.len() as u64)
      };
      if use_dyn {
        let cl_s = cl_for_head.unwrap().to_string();
        encode_headers_frame(&encode_qpack_blocked_section(
          4_096,
          1,
          &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", path.as_bytes()),
            (b"content-length", cl_s.as_bytes()),
          ],
          &[0],
        ))
      } else {
        encode_post_headers(path.as_bytes(), cl_for_head)
      }
    };

    let mut wire = hdr;
    if !body.is_empty() {
      let mut off = 0;
      while off < body.len() {
        let take = (1 + rng.range(1024)).min(body.len() - off);
        wire.extend_from_slice(&encode_data(&body[off..off + take]));
        off += take;
      }
    }
    let mut whole = true;
    let mut cut = false;
    let mut send_fin = true;
    let mut reset_at = None;
    let mut stop_at = None;

    match mode {
      1 => {
        // Content-Length mismatch
        whole = false;
        cut = true;
      }
      2 if wire.len() > 4 => {
        // Truncate mid-frame + FIN
        let cut_pos = 1 + rng.range(wire.len() - 2);
        wire.truncate(cut_pos);
        whole = false;
        cut = true;
      }
      3 => {
        // Reset stream mid-way
        reset_at = Some(rng.range(wire.len().max(1)));
        whole = false;
        send_fin = false;
      }
      4 => {
        // STOP_SENDING mid-way (request body itself still finishes or resets)
        stop_at = Some(rng.range(wire.len().max(1)));
      }
      5 => {
        // Both STOP_SENDING and RESET_STREAM
        stop_at = Some(rng.range(wire.len().max(1)));
        reset_at = Some(rng.range(wire.len().max(1)));
        whole = false;
        send_fin = false;
      }
      _ => {}
    }

    scripts.push(Script {
      id,
      wire,
      pos: 0,
      expected_body: body,
      whole,
      cut,
      send_fin,
      reset_at,
      stop_at,
      finished: false,
      reset_sent: false,
      stop_sent: false,
      is_connect,
      tunnel_2xx,
    });
  }

  let mut active: BTreeMap<StreamKey, (crate::quic::StreamId, usize)> = BTreeMap::new();
  let mut bodies: BTreeMap<StreamKey, Vec<u8>> = BTreeMap::new();
  let mut tunnel_answered: std::collections::BTreeSet<StreamKey> =
    std::collections::BTreeSet::new();
  let mut ended_ok: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
  let mut failed_or_dropped: BTreeMap<usize, bool> = BTreeMap::new();
  let mut evs = Vec::new();
  let mut buf = Vec::with_capacity(16_384);

  for step in 0..400 {
    // 1. Occasionally drip QPACK inserts (even overtaking/lagging request streams).
    if !qpack_inserted && (!next_ins_bytes.is_empty()) && (rng.chance(1, 3) || step > 40) {
      let take = (1 + rng.range(8)).min(next_ins_bytes.len());
      let chunk: Vec<u8> = next_ins_bytes.drain(..take).collect();
      let _ = peer.write(enc, &chunk);
      if next_ins_bytes.is_empty() {
        qpack_inserted = true;
      }
    }

    // 2. Advance a random peer stream script.
    if !scripts.is_empty() {
      let idx = rng.range(scripts.len());
      let sc = &mut scripts[idx];
      if !sc.finished && !sc.reset_sent {
        if let Some(at) = sc.stop_at
          && !sc.stop_sent
          && sc.pos >= at
        {
          sc.stop_sent = true;
          peer.stop(sc.id, Code::REQUEST_CANCELLED.get());
        }
        if let Some(at) = sc.reset_at
          && !sc.reset_sent
          && sc.pos >= at
        {
          sc.reset_sent = true;
          peer.reset(sc.id, Code::REQUEST_CANCELLED.get());
        } else if sc.pos < sc.wire.len() {
          let take = (1 + rng.range(1500)).min(sc.wire.len() - sc.pos);
          if let Ok(n) = peer.write(sc.id, &sc.wire[sc.pos..sc.pos + take]) {
            sc.pos += n;
          }
        } else if sc.send_fin && !sc.finished {
          peer.finish(sc.id);
          sc.finished = true;
        }
      }
    }

    // 3. Exchange packets one simulation tick.
    super::flush_engine(&mut server, sa, &mut net, 10, &mut buf);
    peer.flush(&mut net);
    if let Some(at) = [net.next(), server.poll_timeout(), peer.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    {
      let arrivals = net.advance(at);
      for a in &arrivals {
        if a.to() == sa {
          super::deliver_arrival(&mut server, at, a);
        } else if a.to() == peer.local {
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

    // 4. Drain server events and act as an application (sometimes reading late or releasing early).
    evs.clear();
    while let Some(ev) = server.poll_event() {
      evs.push(ev);
    }
    for ev in &evs {
      match *ev {
        Event::Head(key) => {
          if let Some(_req) = server.take_request(key) {
            let sidx = server
              .get(sid)
              .and_then(|c| c.streams.get(key.index))
              .and_then(|s| s.id)
              .and_then(|id| scripts.iter().position(|sc| sc.id == id))
              .unwrap();
            active.insert(key, (scripts[sidx].id, sidx));
            bodies.insert(key, Vec::new());
            // Immediately check invariants BEFORE releasing.
            check_server_invariants(&server, sid, max_req as usize, &peer, &active)?;
            if scripts[sidx].is_connect {
              if scripts[sidx].tunnel_2xx {
                let _ = server.respond(
                  net.now(),
                  key,
                  &ResponseHead::new(StatusCode::OK),
                  BodyLength::Unknown,
                  false,
                );
                tunnel_answered.insert(key);
                if rng.chance(1, 2) {
                  let _ = server.send(net.now(), key, Bytes::from(b"tun".to_vec()));
                }
                if rng.chance(1, 3) {
                  let _ = server.finish(net.now(), key, None);
                }
              } else {
                let _ = server.respond(
                  net.now(),
                  key,
                  &ResponseHead::new(StatusCode::FORBIDDEN),
                  BodyLength::Exact(0),
                  true,
                );
                failed_or_dropped.insert(sidx, true);
                active.remove(&key);
                bodies.remove(&key);
                server.release(net.now(), key);
                continue;
              }
            }
            // Occasionally let go early.
            if rng.chance(1, 10) {
              failed_or_dropped.insert(sidx, true);
              active.remove(&key);
              bodies.remove(&key);
              tunnel_answered.remove(&key);
              server.release(net.now(), key);
            }
          }
        }
        Event::Failed(key) => {
          if let Some((_, sidx)) = active.remove(&key) {
            failed_or_dropped.insert(sidx, true);
          }
          bodies.remove(&key);
          server.release(net.now(), key);
        }
        _ => {}
      }
    }

    // 5. Read body on active streams with random room.
    let keys: Vec<StreamKey> = active.keys().copied().collect();
    for key in keys {
      if rng.chance(1, 4) {
        continue; // deliberate slow reader
      }
      let room = if rng.chance(1, 5) {
        0
      } else {
        1 + rng.range(4096)
      };
      let body = bodies.entry(key).or_default();
      match server.read_body_into(net.now(), key, room, body) {
        Ok(BodyRead::End) => {
          let (_, sidx) = active.remove(&key).unwrap();
          let got = bodies.remove(&key).unwrap_or_default();
          if scripts[sidx].cut {
            return Err(SeamFinding(format!(
              "cut request {sidx} returned BodyRead::End (len {})",
              got.len()
            )));
          }
          ended_ok.insert(sidx, got);
          if tunnel_answered.remove(&key) {
            let _ = server.finish(net.now(), key, None);
          } else {
            let _ = server.respond(
              net.now(),
              key,
              &ResponseHead::new(StatusCode::OK),
              BodyLength::Exact(0),
              true,
            );
          }
          server.release(net.now(), key);
        }
        Ok(BodyRead::More | BodyRead::Wait) => {}
        Err(_) => {
          if let Some((_, sidx)) = active.remove(&key) {
            failed_or_dropped.insert(sidx, true);
          }
          bodies.remove(&key);
          server.release(net.now(), key);
        }
      }
    }

    check_server_invariants(&server, sid, max_req as usize, &peer, &active)?;

    let all_scripts_done = qpack_inserted && scripts.iter().all(|s| s.finished || s.reset_sent);
    if all_scripts_done
      && active.is_empty()
      && server.get(sid).is_some_and(|c| c.streams.is_empty())
    {
      break;
    }
  }

  // Deterministic finish-up phase: send any remaining peer script bytes and drain every open
  // server stream unless the connection itself closed (e.g. a sibling stream truncated a frame).
  for _ in 0..400 {
    let conn_closed = server
      .get(sid)
      .is_none_or(|c| c.stage == crate::engine::Stage::Closing || c.lost.is_some());
    if conn_closed {
      break;
    }
    if !qpack_inserted && !next_ins_bytes.is_empty() {
      if let Ok(n) = peer.write(enc, &next_ins_bytes) {
        next_ins_bytes.drain(..n);
      }
      if next_ins_bytes.is_empty() {
        qpack_inserted = true;
      }
    }
    for sc in &mut scripts {
      if !sc.finished && !sc.reset_sent {
        if let Some(at) = sc.stop_at
          && !sc.stop_sent
          && sc.pos >= at
        {
          sc.stop_sent = true;
          peer.stop(sc.id, Code::REQUEST_CANCELLED.get());
        }
        if let Some(at) = sc.reset_at
          && !sc.reset_sent
          && sc.pos >= at
        {
          sc.reset_sent = true;
          peer.reset(sc.id, Code::REQUEST_CANCELLED.get());
        } else if sc.pos < sc.wire.len() {
          if let Ok(n) = peer.write(sc.id, &sc.wire[sc.pos..]) {
            sc.pos += n;
          }
        } else if sc.send_fin && !sc.finished {
          peer.finish(sc.id);
          sc.finished = true;
        }
      }
    }

    super::flush_engine(&mut server, sa, &mut net, 10, &mut buf);
    peer.flush(&mut net);
    if let Some(at) = [net.next(), server.poll_timeout(), peer.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    {
      let arrivals = net.advance(at);
      for a in &arrivals {
        if a.to() == sa {
          super::deliver_arrival(&mut server, at, a);
        } else if a.to() == peer.local {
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

    while let Some(ev) = server.poll_event() {
      match ev {
        Event::Head(key) => {
          if let Some(_req) = server.take_request(key) {
            let sidx = server
              .get(sid)
              .and_then(|c| c.streams.get(key.index))
              .and_then(|s| s.id)
              .and_then(|id| scripts.iter().position(|sc| sc.id == id))
              .unwrap();
            active.insert(key, (scripts[sidx].id, sidx));
            bodies.insert(key, Vec::new());
            if scripts[sidx].is_connect && scripts[sidx].tunnel_2xx {
              let _ = server.respond(
                net.now(),
                key,
                &ResponseHead::new(StatusCode::OK),
                BodyLength::Unknown,
                false,
              );
              tunnel_answered.insert(key);
            }
          }
        }
        Event::Failed(key) => {
          if let Some((_, sidx)) = active.remove(&key) {
            failed_or_dropped.insert(sidx, true);
          }
          bodies.remove(&key);
          server.release(net.now(), key);
        }
        _ => {}
      }
    }

    let keys: Vec<StreamKey> = active.keys().copied().collect();
    for key in keys {
      let body = bodies.entry(key).or_default();
      match server.read_body_into(net.now(), key, 16_384, body) {
        Ok(BodyRead::End) => {
          let (_, sidx) = active.remove(&key).unwrap();
          let got = bodies.remove(&key).unwrap_or_default();
          if scripts[sidx].cut {
            return Err(SeamFinding(format!(
              "cut request {sidx} returned BodyRead::End (len {})",
              got.len()
            )));
          }
          ended_ok.insert(sidx, got);
          if tunnel_answered.remove(&key) {
            let _ = server.finish(net.now(), key, None);
          } else {
            let _ = server.respond(
              net.now(),
              key,
              &ResponseHead::new(StatusCode::OK),
              BodyLength::Exact(0),
              true,
            );
          }
          server.release(net.now(), key);
        }
        Ok(BodyRead::More | BodyRead::Wait) => {}
        Err(_) => {
          if let Some((_, sidx)) = active.remove(&key) {
            failed_or_dropped.insert(sidx, true);
          }
          bodies.remove(&key);
          server.release(net.now(), key);
        }
      }
    }

    check_server_invariants(&server, sid, max_req as usize, &peer, &active)?;

    let all_scripts_done = qpack_inserted && scripts.iter().all(|s| s.finished || s.reset_sent);
    if all_scripts_done
      && active.is_empty()
      && server.get(sid).is_some_and(|c| c.streams.is_empty())
    {
      break;
    }
  }

  let conn_closed = server
    .get(sid)
    .is_none_or(|c| c.stage == crate::engine::Stage::Closing || c.lost.is_some());

  // Release any remaining active streams (e.g. if connection closed mid-flight).
  let remaining: Vec<StreamKey> = active.keys().copied().collect();
  for key in remaining {
    let (_, sidx) = active.remove(&key).unwrap();
    let body = bodies.remove(&key).unwrap_or_default();
    let _ = (sidx, body);
    server.release(net.now(), key);
  }
  let mut final_evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(6);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut final_evs,
    |s, _, _| {
      s.get(sid).is_some_and(|c| c.streams.is_empty())
        && s
          .test_quic_open_streams(sid)
          .is_some_and(|(remote_bi, send)| remote_bi == 0 && send <= 3)
    },
  );
  for ev in &final_evs {
    if let Event::Head(k) = *ev {
      let _ = server.take_request(k);
      server.release(net.now(), k);
    }
  }

  // Check end-of-run invariants:
  for (i, sc) in scripts.iter().enumerate() {
    if sc.whole && sc.stop_at.is_none() && !failed_or_dropped.contains_key(&i) && !conn_closed {
      match ended_ok.get(&i) {
        Some(got) if *got == sc.expected_body => {}
        Some(got) => {
          return Err(SeamFinding(format!(
            "stream {i} body mismatch: got {} bytes, expected {}",
            got.len(),
            sc.expected_body.len()
          )));
        }
        None => {
          return Err(SeamFinding(format!(
            "whole stream {i} never reached BodyRead::End"
          )));
        }
      }
    }
  }
  if server.get(sid).is_some_and(|c| !c.streams.is_empty()) {
    return Err(SeamFinding(format!(
      "leaked {} server slots at end of run",
      server.get(sid).unwrap().streams.live()
    )));
  }
  if server.stats().surprises() != 0 {
    return Err(SeamFinding("surprises != 0 at end".into()));
  }
  Ok(())
}

/// Runs one randomized client-role seam seed over `Engine<Client>` + `BarePeer` + `SimNet`.
fn run_client_seam_seed(
  certs: &Ed25519Certs,
  seed: u64,
  faults: PlantedMistakes,
) -> Result<(), SeamFinding> {
  let mut rng = SplitMix64::new(seed ^ 0xc11e_0001);
  let start = epoch();
  let use_qpack = rng.chance(1, 2);
  let mut c_limits = default_test_limits(false)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  if use_qpack {
    c_limits = c_limits.with_qpack(4_096, 4);
  }
  // Terminal clocks have their own suite; keep continue_wait and keep_alive enabled.
  let c_timeouts = Timeouts::client()
    .with_request_head(None)
    .with_response_head(None)
    .with_body(None)
    .with_write(None)
    .with_idle(None);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(c_limits)
      .with_timeouts(c_timeouts)
      .isolate_panics(false),
  )
  .unwrap();
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  client.test_set_faults(faults);

  let mut net = SimNet::new(seed ^ 0xc11e, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr((seed % 40_000) as usize));
  let mut peer_transport =
    BarePeer::transport_from_limits(Limits::server().with_max_request_streams(8));
  peer_transport.max_idle_timeout(None);
  let (mut peer, cid) =
    connect_client_to_peer(&mut net, certs, peer_transport, &mut client, ca, sa);
  let (_ctrl, enc, _dec) = if use_qpack {
    peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4), (0x08, 1)])
  } else {
    peer.open_h3_critical(&[(0x08, 1)])
  };

  let mut ins_bytes: Vec<u8> = if use_qpack {
    let mut v = encode_qpack_set_capacity(4_096);
    v.extend_from_slice(&encode_qpack_insert_literal(b"x-cseam", b"yes"));
    v
  } else {
    Vec::new()
  };

  struct ClientReq {
    key: StreamKey,
    expected_resp: Vec<u8>,
    whole_resp: bool,
    cut_resp: bool,
    send_stop: bool,
    send_100: bool,
    drop_early: bool,
    is_connect: bool,
    answer_2xx: bool,
    tx_finished: bool,
    resp_wire: Vec<u8>,
    resp_pos: usize,
    resp_fin: bool,
    peer_id: Option<crate::quic::StreamId>,
    stop_sent: bool,
    got_head: bool,
    got_body: Vec<u8>,
    done: bool,
    ended_clean: bool,
  }

  let n_reqs = 2 + rng.range(4);
  let mut reqs: Vec<ClientReq> = Vec::new();
  for i in 0..n_reqs {
    let is_connect = rng.chance(1, 8);
    let answer_2xx = !is_connect || rng.chance(1, 2);
    let expects_100 = !is_connect && rng.chance(1, 3);
    let req_body = if is_connect {
      Vec::new()
    } else if expects_100 || rng.chance(1, 2) {
      vec![b'r'; 16 + rng.range(512)]
    } else {
      Vec::new()
    };
    let (head, length, end) = if is_connect {
      if rng.chance(1, 2) {
        let mut hb = fulmar_proto::HeadBuilder::new(fulmar_proto::Version::H3);
        hb.method(b"CONNECT");
        hb.scheme(b"https");
        hb.authority(b"localhost");
        hb.path(format!("/ct{i}").as_bytes());
        hb.protocol(b"chat");
        (hb.take_request().unwrap(), BodyLength::Unknown, false)
      } else {
        let mut hb = fulmar_proto::HeadBuilder::new(fulmar_proto::Version::H3);
        hb.method(b"CONNECT");
        hb.scheme(b"https");
        hb.authority(b"tunnel.example:443");
        (hb.take_request().unwrap(), BodyLength::Unknown, false)
      }
    } else {
      (
        make_req(
          if req_body.is_empty() {
            Method::GET
          } else {
            Method::POST
          },
          &format!("https://localhost/c{i}"),
        ),
        BodyLength::Exact(req_body.len() as u64),
        req_body.is_empty(),
      )
    };
    let settings = RequestSettings::default().with_expects_continue(expects_100);
    let key = client
      .request(net.now(), cid, head, length, end, settings)
      .unwrap();
    if !is_connect && !req_body.is_empty() {
      let _ = client.send(net.now(), key, Bytes::from(req_body));
      let _ = client.finish(net.now(), key, None);
    }

    let resp_len = rng.range(2048);
    let resp_body: Vec<u8> = (0..resp_len)
      .map(|k| ((seed as usize).wrapping_add(i * 19 + k) & 0xff) as u8)
      .collect();
    let mode = if is_connect && answer_2xx {
      let m = rng.range(4);
      if m >= 1 { m + 1 } else { 0 }
    } else {
      rng.range(5)
    };
    let send_100 = expects_100 && rng.chance(1, 2);
    let send_stop = rng.chance(1, 3);
    let drop_early = rng.chance(1, 8);

    let mut wire = Vec::new();
    if send_100 {
      wire.extend_from_slice(&encode_response_headers(b"100", None));
    }
    let use_dyn = use_qpack && rng.chance(1, 2);
    let status_bytes: &[u8] = if answer_2xx { b"200" } else { b"403" };
    let cl_for_resp = if is_connect && answer_2xx {
      None
    } else if mode == 1 {
      Some((resp_body.len() + 1) as u64)
    } else {
      Some(resp_body.len() as u64)
    };
    if use_dyn {
      let cl_s = cl_for_resp.map(|n| n.to_string());
      let mut pairs: Vec<(&[u8], &[u8])> = vec![(b":status", status_bytes)];
      if let Some(ref s) = cl_s {
        pairs.push((b"content-length", s.as_bytes()));
      }
      wire.extend_from_slice(&encode_headers_frame(&encode_qpack_blocked_section(
        4_096,
        1,
        &pairs,
        &[0],
      )));
    } else {
      wire.extend_from_slice(&encode_response_headers(status_bytes, cl_for_resp));
    }
    if !resp_body.is_empty() {
      wire.extend_from_slice(&encode_data(&resp_body));
    }
    let mut whole_resp = true;
    let mut cut_resp = false;
    if mode == 1 {
      whole_resp = false;
      cut_resp = true;
    } else if mode == 2 && wire.len() > 4 {
      wire.truncate(1 + rng.range(wire.len() - 2));
      whole_resp = false;
      cut_resp = true;
    }

    reqs.push(ClientReq {
      key,
      expected_resp: resp_body,
      whole_resp,
      cut_resp,
      send_stop,
      send_100,
      drop_early,
      is_connect,
      answer_2xx,
      tx_finished: !is_connect,
      resp_wire: wire,
      resp_pos: 0,
      resp_fin: false,
      peer_id: None,
      stop_sent: false,
      got_head: false,
      got_body: Vec::new(),
      done: false,
      ended_clean: false,
    });
  }

  let mut buf = Vec::with_capacity(16_384);
  let mut next_unmatched = 0usize;

  for step in 0..400 {
    if !ins_bytes.is_empty() && (rng.chance(1, 3) || step > 30) {
      let take = (1 + rng.range(8)).min(ins_bytes.len());
      let chunk: Vec<u8> = ins_bytes.drain(..take).collect();
      let _ = peer.write(enc, &chunk);
    }

    // Bind any newly opened bidi streams on peer by exact client-assigned StreamId.
    while let Some(bid) = peer.opened_bi.pop_front() {
      let sid_u64 = u64::from(bid);
      if let Some(r) = reqs.iter_mut().find(|r| {
        client
          .get(cid)
          .and_then(|c| c.streams.get(r.key.index))
          .and_then(|s| s.id)
          .is_some_and(|id| u64::from(id) == sid_u64)
      }) {
        r.peer_id = Some(bid);
      } else if next_unmatched < reqs.len() {
        reqs[next_unmatched].peer_id = Some(bid);
        next_unmatched += 1;
      }
    }

    // Peer sends responses / STOP_SENDING.
    let idx = rng.range(reqs.len());
    if let Some(bid) = reqs[idx].peer_id {
      if reqs[idx].send_stop && !reqs[idx].stop_sent && rng.chance(1, 2) {
        reqs[idx].stop_sent = true;
        peer.stop(bid, Code::NO_ERROR.get());
      }
      if reqs[idx].resp_pos < reqs[idx].resp_wire.len() {
        let take = (1 + rng.range(1024)).min(reqs[idx].resp_wire.len() - reqs[idx].resp_pos);
        if let Ok(n) = peer.write(
          bid,
          &reqs[idx].resp_wire[reqs[idx].resp_pos..reqs[idx].resp_pos + take],
        ) {
          reqs[idx].resp_pos += n;
        }
      } else if !reqs[idx].resp_fin {
        peer.finish(bid);
        reqs[idx].resp_fin = true;
      }
    }

    super::flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    peer.flush(&mut net);
    if let Some(at) = [net.next(), client.poll_timeout(), peer.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    {
      let arrivals = net.advance(at);
      for a in &arrivals {
        if a.to() == ca {
          super::deliver_arrival(&mut client, at, a);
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

    // Poll client events.
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Head(k) => {
          if let Some(r) = reqs.iter_mut().find(|r| r.key == k && !r.done) {
            while let Some(resp) = client.take_response(k) {
              if !resp.is_interim() {
                r.got_head = true;
              }
            }
          }
        }
        Event::Failed(k) => {
          if let Some(r) = reqs.iter_mut().find(|r| r.key == k && !r.done) {
            r.done = true;
            client.release(net.now(), k);
          }
        }
        _ => {}
      }
    }

    for r in &mut reqs {
      if r.done {
        continue;
      }
      if r.drop_early && step > 10 && rng.chance(1, 5) {
        if r.is_connect && r.answer_2xx && r.got_head && !r.tx_finished && rng.chance(1, 2) {
          let _ = client.finish(net.now(), r.key, None);
          r.tx_finished = true;
        }
        r.done = true;
        client.release(net.now(), r.key);
        continue;
      }
      if r.got_head {
        if r.is_connect && !r.tx_finished {
          if r.answer_2xx && rng.chance(1, 2) {
            let _ = client.send(net.now(), r.key, Bytes::from(b"hi".to_vec()));
          }
          if !r.answer_2xx || rng.chance(1, 2) {
            let _ = client.finish(net.now(), r.key, None);
            r.tx_finished = true;
          }
        }
        let room = 1 + rng.range(2048);
        match client.read_body_into(net.now(), r.key, room, &mut r.got_body) {
          Ok(BodyRead::End) => {
            if r.cut_resp {
              return Err(SeamFinding("cut response returned BodyRead::End".into()));
            }
            if r.is_connect && !r.tx_finished {
              let _ = client.finish(net.now(), r.key, None);
              r.tx_finished = true;
            }
            r.ended_clean = true;
            r.done = true;
            client.release(net.now(), r.key);
          }
          Ok(BodyRead::More | BodyRead::Wait) => {}
          Err(_) => {
            r.done = true;
            client.release(net.now(), r.key);
          }
        }
      }
    }

    if client.stats().surprises() != 0 {
      return Err(SeamFinding("client surprises != 0".into()));
    }
    if reqs.iter().all(|r| r.done) && client.get(cid).is_some_and(|c| c.streams.is_empty()) {
      break;
    }
  }

  // Verify every non-dropped whole response arrived whole (unless another stream in this run
  // triggered a connection-level frame-truncation error that closed the whole connection).
  let conn_closed = client
    .get(cid)
    .is_none_or(|c| c.stage == crate::engine::Stage::Closing || c.lost.is_some());
  for (i, r) in reqs.iter().enumerate() {
    if !r.done {
      return Err(SeamFinding(format!("client req {i} stuck unfinished")));
    }
    if r.whole_resp && !r.drop_early && !conn_closed {
      if !r.ended_clean {
        return Err(SeamFinding(format!(
          "whole client response {i} (stop={}) did not end cleanly",
          r.send_stop
        )));
      }
      if r.got_body != r.expected_resp {
        return Err(SeamFinding(format!(
          "client response {i} body mismatch: {} vs {}",
          r.got_body.len(),
          r.expected_resp.len()
        )));
      }
    }
  }

  let mut final_evs = Vec::new();
  let drive_until = net.now() + Duration::from_secs(6);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    drive_until,
    &mut final_evs,
    |c, _, _| c.get(cid).is_some_and(|conn| conn.streams.is_empty()),
  );
  if client.get(cid).is_some_and(|c| !c.streams.is_empty()) {
    return Err(SeamFinding(format!(
      "leaked {} client slots",
      client.get(cid).unwrap().streams.live()
    )));
  }
  let _ = reqs.iter().any(|r| r.send_100);
  Ok(())
}

#[test]
fn credit_is_what_was_read_server() {
  let seeds = seam_seeds();
  let certs = Ed25519Certs::new(fast_provider());
  for seed in 0..seeds as u64 {
    if let Err(finding) = run_server_seam_seed(&certs, seed, PlantedMistakes::default()) {
      panic!("server seam failed on seed {seed}: {}", finding.0);
    }
  }
  eprintln!("seam server: {seeds} seeds passed");
}

#[test]
fn credit_is_what_was_read_client() {
  let seeds = seam_seeds();
  let certs = Ed25519Certs::new(fast_provider());
  for seed in 0..seeds as u64 {
    if let Err(finding) = run_client_seam_seed(&certs, seed, PlantedMistakes::default()) {
      panic!("client seam failed on seed {seed}: {}", finding.0);
    }
  }
  eprintln!("seam client: {seeds} seeds passed");
}

/// Checks one planted mistake against targeted seam runs covering all 15 planted invariants.
fn probe_mistake(certs: &Ed25519Certs, name: &str, faults: PlantedMistakes) -> usize {
  let mut found = 0usize;
  let runs = 16u64;

  // 1a. Blocked-head rest / flow-control mistakes (rows 1, 2, 3).
  if faults.drop_rest || faults.rest_last || faults.read_on_blocked {
    for seed in 0..runs {
      let start = epoch();
      let s_limits = default_test_limits(true)
        .with_qpack(4_096, 4)
        .with_stream_window(64 * 1024)
        .with_connection_window(512 * 1024);
      let mut server = Engine::<Server>::new(
        ServerConfig::new(
          ServerOptions::new(Arc::new(certs.server.clone()))
            .with_limits(s_limits)
            .isolate_panics(false),
        )
        .unwrap(),
        ShardId::new(0),
        false,
        start,
      )
      .unwrap();
      server.test_set_faults(faults);
      let mut net = SimNet::new(10_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, _sid) = connect_peer_to_server(
        &mut net,
        certs,
        BarePeer::transport_from_limits(Limits::client()),
        &mut server,
        sa,
        ca,
      );
      let (_ctrl, enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
      let b = peer.open_bi().unwrap();
      let mut evs = Vec::new();

      if faults.read_on_blocked {
        // Blocked QPACK head + 128 KiB DATA (> 64 KiB server stream window) with no encoder insert:
        // a healthy server stops reading while blocked so peer cannot write past the 64 KiB window.
        let hdr = encode_headers_frame(&encode_qpack_blocked_section(
          4_096,
          1,
          &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", b"/blk"),
          ],
          &[0],
        ));
        let mut wire = hdr.clone();
        wire.extend_from_slice(&encode_data(&vec![b'x'; 128 * 1024]));
        let mut written = 0usize;
        let drive_until = net.now() + Duration::from_millis(250);
        drive_with_peer(
          &mut net,
          (&mut server, sa),
          &mut peer,
          drive_until,
          &mut evs,
          |_, p, _| {
            if written < wire.len()
              && let Ok(n) = p.write(b, &wire[written..])
            {
              written += n;
            }
            false
          },
        );
        if written > 64 * 1024 + hdr.len() + 1024 {
          found += 1;
        }
      } else {
        // `drop_rest` or `rest_last`: send blocked HEADERS + first DATA in one write before
        // encoder insert arrives.
        let hdr = encode_headers_frame(&encode_qpack_blocked_section(
          4_096,
          1,
          &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", b"/rest"),
            (b"content-length", b"16"),
          ],
          &[0],
        ));
        let mut first = hdr;
        if faults.drop_rest {
          first.extend_from_slice(&encode_data(b"0123456789abcdef"));
          peer.write(b, &first).unwrap();
          peer.finish(b);
        } else {
          first.extend_from_slice(&encode_data(b"AAAAAAAA"));
          peer.write(b, &first).unwrap();
        }
        let drive_until = net.now() + Duration::from_millis(80);
        drive_with_peer(
          &mut net,
          (&mut server, sa),
          &mut peer,
          drive_until,
          &mut evs,
          |_, _, _| false,
        );
        if faults.rest_last {
          peer.write(b, &encode_data(b"BBBBBBBB")).unwrap();
          peer.finish(b);
          let drive_until = net.now() + Duration::from_millis(80);
          drive_with_peer(
            &mut net,
            (&mut server, sa),
            &mut peer,
            drive_until,
            &mut evs,
            |_, _, _| false,
          );
        }
        // Now unblock with QPACK dynamic table entry 0.
        let mut ins = encode_qpack_set_capacity(4_096);
        ins.extend_from_slice(&encode_qpack_insert_literal(b"x-seam", b"ok"));
        peer.write(enc, &ins).unwrap();
        let drive_until = net.now() + Duration::from_millis(200);
        drive_with_peer(
          &mut net,
          (&mut server, sa),
          &mut peer,
          drive_until,
          &mut evs,
          |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
        );
        let expected: &[u8] = if faults.drop_rest {
          b"0123456789abcdef"
        } else {
          b"AAAAAAAABBBBBBBB"
        };
        let mut got = Vec::new();
        let mut ended_ok = false;
        if let Some(key) = evs.iter().find_map(|e| match *e {
          Event::Head(k) => Some(k),
          _ => None,
        }) {
          let _ = server.take_request(key);
          let read_until = net.now() + Duration::from_millis(200);
          drive_with_peer(
            &mut net,
            (&mut server, sa),
            &mut peer,
            read_until,
            &mut evs,
            |s, _, _| {
              let now = s.now;
              match s.read_body_into(now, key, 1024, &mut got) {
                Ok(BodyRead::End) => {
                  ended_ok = true;
                  true
                }
                Err(_) => true,
                _ => false,
              }
            },
          );
          server.release(net.now(), key);
        }
        if !ended_ok || got.as_slice() != expected {
          found += 1;
        }
      }
    }
  }

  // 1b. Server STOP_SENDING must hold reset until release (row 9).
  if faults.stop_sending_resets_immediately {
    for seed in 0..runs {
      let start = epoch();
      let mut server = Engine::<Server>::new(
        ServerConfig::new(
          ServerOptions::new(Arc::new(certs.server.clone()))
            .with_limits(default_test_limits(true).with_max_request_streams(1))
            .isolate_panics(false),
        )
        .unwrap(),
        ShardId::new(0),
        false,
        start,
      )
      .unwrap();
      server.test_set_faults(faults);
      let mut net = SimNet::new(12_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, sid) = connect_peer_to_server(
        &mut net,
        certs,
        BarePeer::transport_from_limits(Limits::client()),
        &mut server,
        sa,
        ca,
      );
      let _ = peer.open_h3_critical(&[]);
      let b = peer.open_bi().unwrap();
      peer.write(b, &encode_get_headers(b"/hold-reset")).unwrap();
      peer.finish(b);
      let mut evs = Vec::new();
      let drive_until = net.now() + Duration::from_millis(200);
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
      let _ = server.take_request(key);
      peer.stop(b, Code::REQUEST_CANCELLED.get());
      let drive_until = net.now() + Duration::from_millis(120);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        drive_until,
        &mut evs,
        |_, _, _| false,
      );
      // Healthy server keeps TxState::Held so peer cannot open a 2nd stream until `release`;
      // resetting immediately transitions to TxState::Done and grants MAX_STREAMS(2).
      let reset_early = server
        .get(sid)
        .and_then(|c| c.streams.get(key.index))
        .is_some_and(|s| s.tx == TxState::Done)
        || peer.open_bi().is_some();
      if reset_early {
        found += 1;
      }
      server.release(net.now(), key);
    }
  }

  // 1c. Early end before request head is taken keeps receiving half (row 11).
  if faults.early_end_keeps_rx {
    for seed in 0..runs {
      let start = epoch();
      let mut server = Engine::<Server>::new(
        ServerConfig::new(
          ServerOptions::new(Arc::new(certs.server.clone()))
            .with_limits(default_test_limits(true))
            .isolate_panics(false),
        )
        .unwrap(),
        ShardId::new(0),
        false,
        start,
      )
      .unwrap();
      server.test_set_faults(faults);
      let mut net = SimNet::new(15_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, sid) = connect_peer_to_server(
        &mut net,
        certs,
        BarePeer::transport_from_limits(Limits::client()),
        &mut server,
        sa,
        ca,
      );
      let _ = peer.open_h3_critical(&[]);
      let b = peer.open_bi().unwrap();
      // Send an incomplete HEADERS frame (no FIN) + STOP_SENDING: must free the stream slot!
      peer.write(b, &[0x01, 0x20, 0x00, 0x00]).unwrap();
      peer.stop(b, Code::REQUEST_CANCELLED.get());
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
      if server.get(sid).is_some_and(|c| !c.streams.is_empty()) {
        found += 1;
      }
    }
  }

  // 1d. FIN that violates Content-Length must never return BodyRead::End (row 12).
  if faults.fin_blind {
    for seed in 0..runs {
      let start = epoch();
      let mut server = Engine::<Server>::new(
        ServerConfig::new(
          ServerOptions::new(Arc::new(certs.server.clone()))
            .with_limits(default_test_limits(true))
            .isolate_panics(false),
        )
        .unwrap(),
        ShardId::new(0),
        false,
        start,
      )
      .unwrap();
      server.test_set_faults(faults);
      let mut net = SimNet::new(17_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, _sid) = connect_peer_to_server(
        &mut net,
        certs,
        BarePeer::transport_from_limits(Limits::client()),
        &mut server,
        sa,
        ca,
      );
      let _ = peer.open_h3_critical(&[]);
      let b = peer.open_bi().unwrap();
      let mut wire = encode_post_headers(b"/short", Some(100));
      wire.extend_from_slice(&encode_data(b"short"));
      peer.write(b, &wire).unwrap();
      let mut evs = Vec::new();
      let drive_until = net.now() + Duration::from_millis(200);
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
      let _ = server.take_request(key);
      // Send premature FIN only after the request is handed out so the reader observes the FIN.
      peer.finish(b);
      let mut got = Vec::new();
      let mut ended_ok = false;
      let read_until = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        read_until,
        &mut evs,
        |s, _, _| {
          let now = s.now;
          match s.read_body_into(now, key, 1024, &mut got) {
            Ok(BodyRead::End) => {
              ended_ok = true;
              true
            }
            Err(_) => true,
            _ => false,
          }
        },
      );
      if ended_ok {
        found += 1;
      }
      server.release(net.now(), key);
    }
  }

  // 2a. Client STOP_SENDING must end only send half, preserving response (row 13a).
  if faults.client_stop_kills_both {
    for seed in 0..runs {
      let start = epoch();
      let mut client = Engine::<Client>::new(
        ClientConfig::new(
          ClientOptions::new(Arc::new(certs.client.clone()))
            .with_limits(default_test_limits(false))
            .isolate_panics(false),
        )
        .unwrap(),
        false,
        start,
      )
      .unwrap();
      client.test_set_faults(faults);
      let mut net = SimNet::new(20_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, cid) = connect_client_to_peer(
        &mut net,
        certs,
        BarePeer::transport_from_limits(Limits::server()),
        &mut client,
        ca,
        sa,
      );
      let _ = peer.open_h3_critical(&[]);
      let k = client
        .request(
          net.now(),
          cid,
          make_req(Method::POST, "https://localhost/stop"),
          BodyLength::Unknown,
          false,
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
        |_, p, _| !p.opened_bi.is_empty(),
      );
      let b = peer.opened_bi.pop_front().unwrap();
      // Deliver STOP_SENDING first while the client is still waiting for the response head.
      peer.stop(b, Code::NO_ERROR.get());
      let stop_until = net.now() + Duration::from_millis(80);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        stop_until,
        &mut evs,
        |_, _, _| false,
      );
      let mut resp = encode_response_headers(b"200", Some(8));
      resp.extend_from_slice(&encode_data(b"response"));
      let _ = peer.write(b, &resp);
      peer.finish(b);
      let mut got = Vec::new();
      let mut ended_ok = false;
      let drive_until = net.now() + Duration::from_millis(250);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        drive_until,
        &mut evs,
        |c, _, _| {
          let now = c.now;
          let _ = c.take_response(k);
          match c.read_body_into(now, k, 1024, &mut got) {
            Ok(BodyRead::End) => {
              ended_ok = true;
              true
            }
            Err(_) => true,
            _ => false,
          }
        },
      );
      if !ended_ok || got.as_slice() != b"response" {
        found += 1;
      }
      client.release(net.now(), k);
    }
  }

  // 2b. Client release must cancel an open exchange (row 13b).
  if faults.client_release_noop {
    for seed in 0..runs {
      let start = epoch();
      let mut client = Engine::<Client>::new(
        ClientConfig::new(
          ClientOptions::new(Arc::new(certs.client.clone()))
            .with_limits(default_test_limits(false))
            .isolate_panics(false),
        )
        .unwrap(),
        false,
        start,
      )
      .unwrap();
      client.test_set_faults(faults);
      let mut net = SimNet::new(25_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, cid) = connect_client_to_peer(
        &mut net,
        certs,
        BarePeer::transport_from_limits(Limits::server()),
        &mut client,
        ca,
        sa,
      );
      let _ = peer.open_h3_critical(&[]);
      let k = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/drop"),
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
        |_, p, _| !p.opened_bi.is_empty(),
      );
      // Release before peer responds: healthy code cancels & frees slot; noop leaks it!
      client.release(net.now(), k);
      let drive_until = net.now() + Duration::from_millis(120);
      drive_with_peer(
        &mut net,
        (&mut client, ca),
        &mut peer,
        drive_until,
        &mut evs,
        |_, _, _| false,
      );
      if client.get(cid).is_some_and(|c| !c.streams.is_empty()) {
        found += 1;
      }
    }
  }

  // 3. Control stream without draining core_events (row 4).
  if faults.control_no_events {
    for seed in 0..runs {
      let start = epoch();
      let mut server = Engine::<Server>::new(
        ServerConfig::new(
          ServerOptions::new(Arc::new(certs.server.clone()))
            .with_limits(default_test_limits(true))
            .test_max_core_events(1)
            .isolate_panics(false),
        )
        .unwrap(),
        ShardId::new(0),
        false,
        start,
      )
      .unwrap();
      server.test_set_faults(faults);
      let mut net = SimNet::new(30_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, sid) = connect_peer_to_server(
        &mut net,
        certs,
        BarePeer::transport_from_limits(Limits::client()),
        &mut server,
        sa,
        ca,
      );
      let (ctrl, _, _) = peer.open_h3_critical(&[]);
      let mut batch = Vec::new();
      for i in 0..4u64 {
        batch.extend_from_slice(&encode_priority_update(i * 4, b"u=1"));
      }
      peer.write(ctrl, &batch).unwrap();
      let mut evs = Vec::new();
      let drive_until = net.now() + Duration::from_millis(200);
      drive_with_peer(
        &mut net,
        (&mut server, sa),
        &mut peer,
        drive_until,
        &mut evs,
        |s, _, _| s.stats().surprises() > 0 || s.stage(sid) == crate::engine::Stage::Closing,
      );
      if server.stats().surprises() > 0 {
        found += 1;
      }
    }
  }

  // 4. Connection-loss planted mistakes (rows 5, 6, 7, 8).
  if faults.lost_fail_at_once
    || faults.lost_pump_waits
    || faults.lost_skip_core_events
    || faults.gone_drop_streams
  {
    for seed in 0..runs {
      let start = epoch();
      let limits = default_test_limits(false)
        .with_qpack(4_096, 4)
        .with_stream_window(512 * 1024)
        .with_connection_window(4 * 1024 * 1024);
      let mut client = Engine::<Client>::new(
        ClientConfig::new(
          ClientOptions::new(Arc::new(certs.client.clone()))
            .with_limits(limits)
            .isolate_panics(false),
        )
        .unwrap(),
        false,
        start,
      )
      .unwrap();
      client.test_set_faults(faults);
      let mut net = SimNet::new(40_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, cid) = connect_client_to_peer(
        &mut net,
        certs,
        BarePeer::transport_from_limits(Limits::server()),
        &mut client,
        ca,
        sa,
      );
      let (_ctrl, enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
      let key = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/lost"),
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

      if faults.lost_skip_core_events {
        // Blocked head + inserts + CONNECTION_CLOSE in one batch: without core_events() first, head fails!
        peer
          .write(
            bidi,
            &encode_headers_frame(&encode_qpack_blocked_section(
              4_096,
              1,
              &[(b":status", b"200")],
              &[0],
            )),
          )
          .unwrap();
        peer.finish(bidi);
        let drive_until = net.now() + Duration::from_millis(80);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |c, _, _| {
            c.get(cid)
              .is_some_and(|conn| conn.streams.get(key.index).is_some_and(|s| s.blocked))
          },
        );
        let mut ins = encode_qpack_set_capacity(4_096);
        ins.extend_from_slice(&encode_qpack_insert_literal(b"x-last", b"ok"));
        peer.write(enc, &ins).unwrap();
        peer.flush(&mut net);
        peer.close_app(net.now(), Code::NO_ERROR.get());
        peer.flush(&mut net);
        let drive_until = net.now() + Duration::from_secs(1);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |_, _, e| {
            e.iter()
              .any(|ev| matches!(ev, Event::Failed(k) | Event::Head(k) if *k == key))
          },
        );
        if client.take_response(key).is_none() {
          found += 1;
        }
      } else if faults.lost_pump_waits {
        // Response with 1 byte missing + close -> must return Err, not Wait!
        peer
          .write(bidi, &encode_response_headers(b"200", Some(20)))
          .unwrap();
        peer.write(bidi, &encode_data(b"short")).unwrap();
        let drive_until = net.now() + Duration::from_millis(80);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(k) if *k == key)),
        );
        let _ = client.take_response(key);
        peer.close_app(net.now(), Code::NO_ERROR.get());
        let drive_until = net.now() + Duration::from_millis(200);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |c, _, _| {
            c.get(cid).is_some_and(|conn| conn.lost.is_some()) || c.leaving.contains_key(&cid)
          },
        );
        let mut out = Vec::new();
        if matches!(
          client.read_body_into(net.now(), key, 1024, &mut out),
          Ok(BodyRead::Wait)
        ) {
          found += 1;
        }
      } else {
        // Large response (64 KiB + FIN) so body bytes still wait in QUIC when CONNECTION_CLOSE
        // arrives (stream is in RxState::Body, not yet RxState::End): must read all 64 KiB to End!
        let big_body = vec![0x61u8; 64 * 1024];
        let mut wire = encode_response_headers(b"200", Some(big_body.len() as u64));
        wire.extend_from_slice(&encode_data(&big_body));
        let mut off = 0usize;
        let mut took = false;
        let mut got = Vec::new();
        let fill_until = net.now() + Duration::from_secs(2);
        while net.now() < fill_until {
          if off < wire.len() {
            if let Ok(n) = peer.write(bidi, &wire[off..]) {
              off += n;
            }
            if off == wire.len() {
              peer.finish(bidi);
            }
          }
          let mut tmp_buf = Vec::with_capacity(16_384);
          super::flush_engine(&mut client, ca, &mut net, 10, &mut tmp_buf);
          peer.flush(&mut net);
          while let Some(ev) = client.poll_event() {
            if let Event::Head(k) = ev
              && k == key
              && !took
            {
              let _ = client.take_response(key);
              let _ = client.read_body_into(net.now(), key, 100, &mut got);
              took = true;
            }
          }
          if off == wire.len() && took {
            let settle_until = net.now() + Duration::from_millis(80);
            drive_with_peer(
              &mut net,
              (&mut client, ca),
              &mut peer,
              settle_until,
              &mut evs,
              |_, _, _| false,
            );
            break;
          }
          let Some(at) = [net.next(), client.poll_timeout(), peer.poll_timeout()]
            .into_iter()
            .flatten()
            .min()
          else {
            break;
          };
          for a in net.advance(at) {
            if a.to() == ca {
              super::deliver_arrival(&mut client, at, &a);
            } else {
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
        peer.close_app(net.now(), Code::NO_ERROR.get());
        let drive_until = net.now() + Duration::from_secs(6);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |c, _, e| {
            c.leaving.contains_key(&cid)
              || e
                .iter()
                .any(|ev| matches!(ev, Event::Closed(id, _) if *id == cid))
          },
        );
        let mut ended = false;
        loop {
          match client.read_body_into(net.now(), key, 16_384, &mut got) {
            Ok(BodyRead::End) => {
              ended = true;
              break;
            }
            Ok(BodyRead::More) => continue,
            Ok(BodyRead::Wait) | Err(_) => break,
          }
        }
        if !ended || got != big_body {
          found += 1;
        }
      }
      client.release(net.now(), key);
    }
  }

  // 5. Held head dropped from scheduling list (row 10).
  if faults.drop_held_head_from_list {
    for seed in 0..runs {
      let start = epoch();
      let s_limits = default_test_limits(true)
        .with_qpack(4_096, 4)
        .with_stream_window(64 * 1024)
        .with_connection_window(512 * 1024);
      let mut server = Engine::<Server>::new(
        ServerConfig::new(
          ServerOptions::new(Arc::new(certs.server.clone()))
            .with_limits(s_limits)
            .isolate_panics(false),
        )
        .unwrap(),
        ShardId::new(0),
        false,
        start,
      )
      .unwrap();
      server.test_set_faults(faults);
      let mut net = SimNet::new(50_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, sid) = connect_peer_to_server(
        &mut net,
        certs,
        BarePeer::transport_from_limits(
          Limits::client()
            .with_stream_window(16 * 1024)
            .with_connection_window(512 * 1024),
        ),
        &mut server,
        sa,
        ca,
      );
      let _ = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);
      let bidi = peer.open_bi().unwrap();
      peer.write(bidi, &encode_get_headers(b"/held")).unwrap();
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
      let _ = server.take_request(key);
      // Queue more bytes on our QPACK encoder stream than the peer's 16 KiB stream window so
      // `serve` hits `WriteError::Blocked` on `critical[1]` and sets `hold = true`.
      if let Some(conn) = server.get_mut(sid) {
        conn.critical[1].push(&[0u8; 48 * 1024]);
      }
      server
        .respond(
          net.now(),
          key,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .unwrap();
      let mut tmp = Vec::new();
      let _ = server.poll_transmit(net.now(), 10, &mut tmp);
      // With `drop_held_head_from_list`, the stream was removed from `sched`!
      let dropped = server
        .get(sid)
        .and_then(|c| c.streams.get(key.index))
        .is_some_and(|s| {
          s.sched == crate::engine::stream::SchedPlace::None && s.tx == TxState::Ending
        });
      if dropped {
        found += 1;
      }
      server.release(net.now(), key);
    }
  }

  // 6. Client queue mistakes (rows 14 & 15).
  if faults.drop_unused_id
    || faults.refused_triggers_one_may_go
    || faults.ignore_after_refusal
    || faults.open_expired_request
  {
    for seed in 0..runs {
      let start = epoch();
      let mut client = Engine::<Client>::new(
        ClientConfig::new(
          ClientOptions::new(Arc::new(certs.client.clone()))
            .with_limits(default_test_limits(false))
            .isolate_panics(false),
        )
        .unwrap(),
        false,
        start,
      )
      .unwrap();
      client.test_set_faults(faults);
      let mut net = SimNet::new(60_000 + seed, start);
      let (sa, ca) = (addr("192.0.2.2:443"), client_addr(seed as usize));
      let (mut peer, cid) = connect_client_to_peer(
        &mut net,
        certs,
        BarePeer::transport_from_limits(Limits::server().with_max_request_streams(4)),
        &mut client,
        ca,
        sa,
      );
      if faults.drop_unused_id {
        // Extended CONNECT before peer SETTINGS -> `WouldBlock` must NOT drop the ID!
        let before = client.free_streams(cid);
        let h = make_raw_req(
          b"CONNECT",
          Some(b"https"),
          b"localhost",
          Some(b"/ws"),
          Some(b"websocket"),
        );
        let k = client
          .request(
            net.now(),
            cid,
            h,
            BodyLength::Unknown,
            false,
            RequestSettings::default(),
          )
          .unwrap();
        let mut tmp = Vec::new();
        let _ = client.poll_transmit(net.now(), 10, &mut tmp);
        if client.free_streams(cid) < before {
          found += 1;
        }
        client.release(net.now(), k);
      } else if faults.open_expired_request {
        // Queue 1 request while 4 streams fill limit, advance past deadline, free 1 stream -> must not open!
        let _ = peer.open_h3_critical(&[]);
        let mut open_keys = Vec::new();
        for i in 0..4 {
          let k = client
            .request(
              net.now(),
              cid,
              make_req(Method::GET, &format!("https://localhost/f{i}")),
              BodyLength::Exact(0),
              true,
              RequestSettings::default(),
            )
            .unwrap();
          open_keys.push(k);
        }
        let mut evs = Vec::new();
        let drive_until = net.now() + Duration::from_millis(100);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |_, p, _| p.opened_bi.len() == 4,
        );
        let dl = net.now() + Duration::from_millis(50);
        let exp_k = client
          .request(
            net.now(),
            cid,
            make_req(Method::GET, "https://localhost/exp"),
            BodyLength::Exact(0),
            true,
            RequestSettings::default().with_deadline(dl),
          )
          .unwrap();
        // Advance simulation past `dl` WITHOUT firing `client.handle_timeout`, so that `open_queued`
        // (and not `walk_clocks`) faces the expired waiting request when `MAX_STREAMS` arrives.
        let _ = net.advance(dl + Duration::from_millis(10));
        let b0 = peer.opened_bi.pop_front().unwrap();
        peer.opened_bi.clear();
        peer
          .write(b0, &encode_response_headers(b"200", Some(0)))
          .unwrap();
        peer.finish(b0);
        peer.drain_stream(b0);
        let mut released_0 = false;
        let mut buf = Vec::with_capacity(4_096);
        let end_at = dl + Duration::from_millis(300);
        while net.now() < end_at && peer.opened_bi.is_empty() {
          flush_engine(&mut client, ca, &mut net, 10, &mut buf);
          peer.flush(&mut net);
          peer.drain_stream(b0);
          if !released_0 {
            let now = net.now();
            let _ = client.take_response(open_keys[0]);
            let mut tmp = Vec::new();
            if matches!(
              client.read_body_into(now, open_keys[0], 64, &mut tmp),
              Ok(BodyRead::End)
            ) {
              client.release(now, open_keys[0]);
              released_0 = true;
            }
          }
          if !peer.opened_bi.is_empty() {
            break;
          }
          let next_at = [net.next(), peer.poll_timeout()]
            .into_iter()
            .flatten()
            .min();
          let Some(at) = next_at else {
            break;
          };
          if at > end_at {
            break;
          }
          let arrivals = net.advance(at);
          for a in &arrivals {
            if a.to() == ca {
              deliver_arrival(&mut client, at, a);
            } else if a.to() == peer.local {
              peer.handle_datagram(at, a.from(), a.data());
            }
          }
          if peer.poll_timeout().is_some_and(|t| t <= at) {
            peer.handle_timeout(at);
          }
        }
        if !peer.opened_bi.is_empty() {
          found += 1;
        }
        client.release(net.now(), exp_k);
        for k in open_keys {
          client.release(net.now(), k);
        }
      } else {
        // `ignore_after_refusal` or `refused_triggers_one_may_go`
        let _ = peer.open_h3_critical(&[]);
        let k1 = client
          .request(
            net.now(),
            cid,
            make_req(Method::GET, "https://localhost/r1"),
            BodyLength::Exact(0),
            true,
            RequestSettings::default(),
          )
          .unwrap();
        let mut evs = Vec::new();
        let drive_until = net.now() + Duration::from_millis(100);
        drive_with_peer(
          &mut net,
          (&mut client, ca),
          &mut peer,
          drive_until,
          &mut evs,
          |_, p, _| !p.opened_bi.is_empty(),
        );
        let b1 = peer.opened_bi.pop_front().unwrap();
        let k2 = client
          .request(
            net.now(),
            cid,
            make_req(Method::GET, "https://localhost/r2"),
            BodyLength::Exact(0),
            true,
            RequestSettings::default().with_after_refusal(true),
          )
          .unwrap();
        if faults.refused_triggers_one_may_go {
          let k_hold = client
            .request(
              net.now(),
              cid,
              make_req(Method::GET, "https://localhost/hold"),
              BodyLength::Exact(0),
              true,
              RequestSettings::default(),
            )
            .unwrap();
          let drive_until = net.now() + Duration::from_millis(100);
          drive_with_peer(
            &mut net,
            (&mut client, ca),
            &mut peer,
            drive_until,
            &mut evs,
            |_, p, _| !p.opened_bi.is_empty(),
          );
          // Refuse b1 with H3_REQUEST_REJECTED -> must NOT promote k2!
          peer.reset(b1, Code::REQUEST_REJECTED.get());
          let drive_until = net.now() + Duration::from_millis(120);
          drive_with_peer(
            &mut net,
            (&mut client, ca),
            &mut peer,
            drive_until,
            &mut evs,
            |c, _, _| c.queued(cid) == 0,
          );
          if client.queued(cid) == 0 {
            found += 1;
          }
          client.release(net.now(), k_hold);
        } else {
          // `ignore_after_refusal`: k2 opens immediately even though k1 is still open!
          let mut tmp = Vec::new();
          let _ = client.poll_transmit(net.now(), 10, &mut tmp);
          if client.queued(cid) == 0 {
            found += 1;
          }
        }
        client.release(net.now(), k1);
        client.release(net.now(), k2);
      }
    }
  }

  eprintln!("planted mistake [{name}]: found in {found}/{runs} runs");
  found
}

#[test]
fn each_rule_is_needed() {
  let certs = Ed25519Certs::new(fast_provider());
  let cases: [(&str, PlantedMistakes); 18] = [
    (
      "1_drop_rest",
      PlantedMistakes {
        drop_rest: true,
        ..Default::default()
      },
    ),
    (
      "2_rest_last",
      PlantedMistakes {
        rest_last: true,
        ..Default::default()
      },
    ),
    (
      "3_read_on_blocked",
      PlantedMistakes {
        read_on_blocked: true,
        ..Default::default()
      },
    ),
    (
      "4_control_no_events",
      PlantedMistakes {
        control_no_events: true,
        ..Default::default()
      },
    ),
    (
      "5_lost_fail_at_once",
      PlantedMistakes {
        lost_fail_at_once: true,
        ..Default::default()
      },
    ),
    (
      "6_lost_pump_waits",
      PlantedMistakes {
        lost_pump_waits: true,
        ..Default::default()
      },
    ),
    (
      "7_lost_skip_core_events",
      PlantedMistakes {
        lost_skip_core_events: true,
        ..Default::default()
      },
    ),
    (
      "8_gone_drop_streams",
      PlantedMistakes {
        gone_drop_streams: true,
        ..Default::default()
      },
    ),
    (
      "9_stop_sending_resets_immediately",
      PlantedMistakes {
        stop_sending_resets_immediately: true,
        ..Default::default()
      },
    ),
    (
      "10_drop_held_head_from_list",
      PlantedMistakes {
        drop_held_head_from_list: true,
        ..Default::default()
      },
    ),
    (
      "11_early_end_keeps_rx",
      PlantedMistakes {
        early_end_keeps_rx: true,
        ..Default::default()
      },
    ),
    (
      "12_fin_blind",
      PlantedMistakes {
        fin_blind: true,
        ..Default::default()
      },
    ),
    (
      "13a_client_stop_kills_both",
      PlantedMistakes {
        client_stop_kills_both: true,
        ..Default::default()
      },
    ),
    (
      "13b_client_release_noop",
      PlantedMistakes {
        client_release_noop: true,
        ..Default::default()
      },
    ),
    (
      "14a_drop_unused_id",
      PlantedMistakes {
        drop_unused_id: true,
        ..Default::default()
      },
    ),
    (
      "14b_refused_triggers_one_may_go",
      PlantedMistakes {
        refused_triggers_one_may_go: true,
        ..Default::default()
      },
    ),
    (
      "14c_ignore_after_refusal",
      PlantedMistakes {
        ignore_after_refusal: true,
        ..Default::default()
      },
    ),
    (
      "15_open_expired_request",
      PlantedMistakes {
        open_expired_request: true,
        ..Default::default()
      },
    ),
  ];

  for (name, faults) in cases {
    let hits = probe_mistake(&certs, name, faults);
    assert!(
      hits > 0,
      "planted mistake `{name}` was caught by 0 runs — test is vacuous!"
    );
  }
  let _ = (
    assert_clean_engine::<Client>,
    ErrorKind::Closed,
    RxState::Head,
  );
}

fn error_source_code(err: &Error) -> Option<u64> {
  err
    .source()
    .and_then(|s| s.downcast_ref::<Error>())
    .and_then(Error::code)
}

struct TwoStreamOutcome {
  res_a: Result<BodyRead, Error>,
  res_b: Result<BodyRead, Error>,
  stage_after_turn: Stage,
  closed_err: Option<Error>,
  surprises: u64,
}

fn run_two_stream_truncation(certs: &Ed25519Certs, faults: PlantedMistakes) -> TwoStreamOutcome {
  const B_BODY_LEN: usize = 32 * 1024;
  let start = epoch();
  let c_limits = default_test_limits(false)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(c_limits)
      .isolate_panics(false),
  )
  .unwrap();
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  client.test_set_faults(faults);

  let mut net = SimNet::new(0x5ea3_0103, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(103));
  let (mut peer, cid) = connect_client_to_peer(
    &mut net,
    certs,
    BarePeer::transport_from_limits(Limits::server().with_max_request_streams(8)),
    &mut client,
    ca,
    sa,
  );
  let _ = peer.open_h3_critical(&[]);

  let key_a = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/trunc-a"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let key_b = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/whole-b"),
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
    |_, p, _| p.opened_bi.len() >= 2,
  );
  let id_a = client
    .get(cid)
    .and_then(|c| c.streams.get(key_a.index))
    .and_then(|s| s.id)
    .expect("key_a must have a QUIC stream id");
  let id_b = client
    .get(cid)
    .and_then(|c| c.streams.get(key_b.index))
    .and_then(|s| s.id)
    .expect("key_b must have a QUIC stream id");

  // Stream A: response HEADERS + prefix of a 64-byte DATA frame (no FIN yet).
  let mut a_head = encode_response_headers(b"200", Some(64));
  let a_data_full = encode_data(&[b'a'; 64]);
  let a_trunc_len = a_data_full.len() - 10;
  a_head.extend_from_slice(&a_data_full[..16]);
  peer.write(id_a, &a_head).unwrap();

  // Stream B: whole 32 KiB response + FIN so at least 16 KiB remains in QUIC after the first read.
  let mut b_wire = encode_response_headers(b"200", Some(B_BODY_LEN as u64));
  let b_payload = vec![b'b'; B_BODY_LEN];
  b_wire.extend_from_slice(&encode_data(&b_payload));
  let mut b_pos = 0usize;

  let mut got_head_a = false;
  let mut got_head_b = false;
  let dl = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, p, e| {
      if b_pos < b_wire.len()
        && let Ok(n) = p.write(id_b, &b_wire[b_pos..])
      {
        b_pos += n;
        if b_pos == b_wire.len() {
          p.finish(id_b);
        }
      }
      for ev in e {
        if let &Event::Head(k) = ev {
          if k == key_a && c.take_response(k).is_some_and(|r| !r.is_interim()) {
            got_head_a = true;
          } else if k == key_b && c.take_response(k).is_some_and(|r| !r.is_interim()) {
            got_head_b = true;
          }
        }
      }
      got_head_a && got_head_b && b_pos == b_wire.len()
    },
  );
  assert!(got_head_a && got_head_b, "both response heads must arrive");
  assert_eq!(b_pos, b_wire.len(), "peer must finish writing B");

  // Drain A's initial kept prefix so the later truncated tail triggers a fresh Event::Readable(A),
  // and half-read B so part of B's body is consumed while the rest remains in QUIC.
  let mut got_a = Vec::new();
  let first_a = client
    .read_body_into(net.now(), key_a, 16_384, &mut got_a)
    .expect("initial read of A must succeed");
  assert_eq!(first_a, BodyRead::Wait);
  assert!(!got_a.is_empty());

  let mut got_b = Vec::new();
  let first_b = client
    .read_body_into(net.now(), key_b, 512, &mut got_b)
    .expect("initial read of B must succeed");
  assert_eq!(first_b, BodyRead::More);
  assert!(!got_b.is_empty() && got_b.len() < B_BODY_LEN);

  // Let B's entire 32 KiB flight + FIN finish arriving and being ACKed so peer's cwnd is clear.
  let settle_until = net.now() + Duration::from_millis(100);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    settle_until,
    &mut evs,
    |_, _, _| false,
  );

  // Deliver the truncated remainder of A's DATA frame + FIN in one packet without reading A yet.
  evs.clear();
  peer.write(id_a, &a_data_full[16..a_trunc_len]).unwrap();
  peer.finish(id_a);
  let dl = net.now() + Duration::from_millis(200);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Readable(k) if *k == key_a))
    },
  );
  assert!(
    evs
      .iter()
      .any(|ev| matches!(ev, Event::Readable(k) if *k == key_a)),
    "peer's truncated tail on A must reach client QUIC"
  );
  assert_eq!(client.stage(cid), Stage::Open);

  // Read A then B in one turn (no poll_event / poll_transmit / handle_timeout between them).
  let res_a = client.read_body_into(net.now(), key_a, 16_384, &mut got_a);
  let res_b = client.read_body_into(net.now(), key_b, 16_384, &mut got_b);
  let stage_after_turn = client.stage(cid);
  let surprises = client.stats().surprises();

  client.release(net.now(), key_a);
  client.release(net.now(), key_b);
  evs.clear();
  let dl = net.now() + Duration::from_secs(6);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    dl,
    &mut evs,
    |c, _, e| {
      c.stage(cid) == Stage::Closed
        && e
          .iter()
          .any(|ev| matches!(ev, Event::Closed(id, _) if *id == cid))
    },
  );
  let closed_err = evs.into_iter().find_map(|ev| match ev {
    Event::Closed(id, err) if id == cid => Some(err),
    _ => None,
  });

  TwoStreamOutcome {
    res_a,
    res_b,
    stage_after_turn,
    closed_err,
    surprises,
  }
}

#[test]
fn core_failure_closes_sibling_stream_in_same_turn() {
  let certs = Ed25519Certs::new(fast_provider());
  let out = run_two_stream_truncation(&certs, PlantedMistakes::default());

  let err_a = out.res_a.expect_err("truncated stream A must fail");
  assert_eq!(err_a.kind(), ErrorKind::Protocol);
  assert_eq!(
    error_source_code(&err_a),
    Some(Code::FRAME_ERROR.get()),
    "stream A must carry H3_FRAME_ERROR in its source: {err_a:?}"
  );

  let err_b = out.res_b.expect_err("sibling stream B must fail");
  assert_eq!(err_b.kind(), ErrorKind::Protocol);
  assert_eq!(
    error_source_code(&err_b),
    Some(Code::FRAME_ERROR.get()),
    "stream B must carry H3_FRAME_ERROR in its source: {err_b:?}"
  );

  assert_eq!(out.stage_after_turn, Stage::Closing);
  assert_eq!(out.surprises, 0);

  let closed = out.closed_err.expect("connection must emit Event::Closed");
  assert_eq!(closed.kind(), ErrorKind::Protocol);
  assert_eq!(closed.code(), Some(Code::FRAME_ERROR.get()));
}

#[test]
fn core_failure_while_qpack_blocked_stream_unblocks() {
  let certs = Ed25519Certs::new(fast_provider());

  // Case A: QPACK encoder stream inserts entry 0 (unblocking S) and immediately fails with
  // H3_QPACK_ENCODER_STREAM_ERROR in the same chunk.
  {
    let start = epoch();
    let c_limits = default_test_limits(false)
      .with_qpack(4_096, 4)
      .with_stream_window(64 * 1024)
      .with_connection_window(512 * 1024);
    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(c_limits)
        .isolate_panics(false),
    )
    .unwrap();
    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut net = SimNet::new(0x5ea3_0201, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(201));
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server().with_max_request_streams(8)),
      &mut client,
      ca,
      sa,
    );
    let (_ctrl, enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);

    let key_s = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/qpack-fail-a"),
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
    let id_s = peer.opened_bi.pop_front().unwrap();

    let mut wire = encode_headers_frame(&encode_qpack_blocked_section(
      4_096,
      1,
      &[(b":status", b"200"), (b"content-length", b"4")],
      &[0],
    ));
    wire.extend_from_slice(&encode_data(b"body"));
    peer.write(id_s, &wire).unwrap();
    peer.finish(id_s);

    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        c.get(cid)
          .and_then(|conn| conn.streams.get(key_s.index))
          .is_some_and(|s| s.blocked)
      },
    );
    assert!(
      client
        .get(cid)
        .and_then(|conn| conn.streams.get(key_s.index))
        .is_some_and(|s| s.blocked),
      "stream S must be blocked on QPACK entry 0"
    );

    // Insert entry 0 (unblocking S), then immediately exceed announced table capacity (4_096).
    let mut enc_batch = encode_qpack_set_capacity(4_096);
    enc_batch.extend_from_slice(&encode_qpack_insert_literal(b"x-test", b"ok"));
    enc_batch.extend_from_slice(&encode_qpack_set_capacity(8_192));
    peer.write(enc, &enc_batch).unwrap();

    evs.clear();
    let dl = net.now() + Duration::from_millis(300);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, e| {
        c.stage(cid) == Stage::Closing
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Failed(k) if *k == key_s))
      },
    );

    let expected_code = h3_proto::H3Error::QpackEncoderStreamError.code();
    let fail_count = evs
      .iter()
      .filter(|ev| matches!(ev, Event::Failed(k) if *k == key_s))
      .count();
    assert_eq!(fail_count, 1, "blocked stream S must fail exactly once");
    assert!(
      evs
        .iter()
        .all(|ev| !matches!(ev, Event::Head(k) if *k == key_s)),
      "blocked stream S must not deliver Head after fatal encoder error"
    );
    let fail = client.failure(key_s).expect("stream S failure missing");
    assert_eq!(fail.error().kind(), ErrorKind::Protocol);
    assert_eq!(error_source_code(fail.error()), Some(expected_code));
    assert_eq!(client.stats().surprises(), 0);

    client.release(net.now(), key_s);
    evs.clear();
    let dl = net.now() + Duration::from_secs(6);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, e| {
        c.stage(cid) == Stage::Closed
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Closed(id, _) if *id == cid))
      },
    );
    assert!(
      evs
        .iter()
        .all(|ev| !matches!(ev, Event::Failed(k) if *k == key_s)),
      "stream S must not emit a second Failed event"
    );
    let closed = evs
      .into_iter()
      .find_map(|ev| match ev {
        Event::Closed(id, err) if id == cid => Some(err),
        _ => None,
      })
      .expect("Event::Closed missing");
    assert_eq!(closed.kind(), ErrorKind::Protocol);
    assert_eq!(closed.code(), Some(expected_code));
  }

  // Case B: two QPACK-blocked streams S1 and S2 unblock together; S1's trailing SETTINGS frame
  // fails the core with H3_FRAME_UNEXPECTED while S2 is also freshly released.
  {
    let start = epoch();
    let c_limits = default_test_limits(false)
      .with_qpack(4_096, 4)
      .with_stream_window(64 * 1024)
      .with_connection_window(512 * 1024);
    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(certs.client.clone()))
        .with_limits(c_limits)
        .isolate_panics(false),
    )
    .unwrap();
    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut net = SimNet::new(0x5ea3_0202, start);
    let (sa, ca) = (addr("192.0.2.2:443"), client_addr(202));
    let (mut peer, cid) = connect_client_to_peer(
      &mut net,
      &certs,
      BarePeer::transport_from_limits(Limits::server().with_max_request_streams(8)),
      &mut client,
      ca,
      sa,
    );
    let (_ctrl, enc, _dec) = peer.open_h3_critical(&[(0x01, 4_096), (0x07, 4)]);

    let key_1 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/qpack-fail-b1"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let key_2 = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/qpack-fail-b2"),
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
      |_, p, _| p.opened_bi.len() >= 2,
    );
    let id_1 = client
      .get(cid)
      .and_then(|c| c.streams.get(key_1.index))
      .and_then(|s| s.id)
      .unwrap();
    let id_2 = client
      .get(cid)
      .and_then(|c| c.streams.get(key_2.index))
      .and_then(|s| s.id)
      .unwrap();

    let blocked_head = encode_headers_frame(&encode_qpack_blocked_section(
      4_096,
      1,
      &[(b":status", b"200")],
      &[0],
    ));
    let mut wire_1 = blocked_head.clone();
    wire_1.extend_from_slice(&encode_settings(&[]));
    peer.write(id_1, &wire_1).unwrap();
    peer.finish(id_1);

    let mut wire_2 = blocked_head;
    wire_2.extend_from_slice(&encode_data(b"ok"));
    peer.write(id_2, &wire_2).unwrap();
    peer.finish(id_2);

    let dl = net.now() + Duration::from_millis(200);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, _| {
        let b1 = c
          .get(cid)
          .and_then(|conn| conn.streams.get(key_1.index))
          .is_some_and(|s| s.blocked);
        let b2 = c
          .get(cid)
          .and_then(|conn| conn.streams.get(key_2.index))
          .is_some_and(|s| s.blocked);
        b1 && b2
      },
    );

    let mut ins = encode_qpack_set_capacity(4_096);
    ins.extend_from_slice(&encode_qpack_insert_literal(b"x-test", b"ok"));
    peer.write(enc, &ins).unwrap();

    evs.clear();
    let dl = net.now() + Duration::from_millis(300);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, e| {
        c.stage(cid) == Stage::Closing
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Failed(k) if *k == key_1))
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Failed(k) if *k == key_2))
      },
    );

    for (label, key) in [("S1", key_1), ("S2", key_2)] {
      let count = evs
        .iter()
        .filter(|ev| matches!(ev, Event::Failed(k) if *k == key))
        .count();
      assert_eq!(count, 1, "{label} must emit Event::Failed exactly once");
      let fail = client
        .failure(key)
        .unwrap_or_else(|| panic!("{label} failure missing"));
      assert_eq!(fail.error().kind(), ErrorKind::Protocol);
      assert_eq!(
        error_source_code(fail.error()),
        Some(Code::FRAME_UNEXPECTED.get()),
        "{label} must carry H3_FRAME_UNEXPECTED in its source"
      );
    }
    assert_eq!(client.stats().surprises(), 0);

    client.release(net.now(), key_1);
    client.release(net.now(), key_2);
    evs.clear();
    let dl = net.now() + Duration::from_secs(6);
    drive_with_peer(
      &mut net,
      (&mut client, ca),
      &mut peer,
      dl,
      &mut evs,
      |c, _, e| {
        c.stage(cid) == Stage::Closed
          && e
            .iter()
            .any(|ev| matches!(ev, Event::Closed(id, _) if *id == cid))
      },
    );
    assert!(
      evs
        .iter()
        .all(|ev| !matches!(ev, Event::Failed(k) if *k == key_1 || *k == key_2)),
      "neither S1 nor S2 may emit a second Failed event"
    );
    let closed = evs
      .into_iter()
      .find_map(|ev| match ev {
        Event::Closed(id, err) if id == cid => Some(err),
        _ => None,
      })
      .expect("Event::Closed missing");
    assert_eq!(closed.kind(), ErrorKind::Protocol);
    assert_eq!(closed.code(), Some(Code::FRAME_UNEXPECTED.get()));
  }
}

#[test]
fn planted_core_failure_rules() {
  let certs = Ed25519Certs::new(fast_provider());

  // Without the core-failed check in flush: the deterministic two-stream truncation test fails to
  // close the connection in the same turn and loses H3_FRAME_ERROR on both streams.
  let skip_flush = PlantedMistakes {
    skip_flush_core_over: true,
    ..Default::default()
  };
  let out_skip = run_two_stream_truncation(&certs, skip_flush);
  let err_a_skip = out_skip.res_a.expect_err("A must fail");
  let err_b_skip = out_skip.res_b.expect_err("B must fail");
  assert_ne!(
    out_skip.stage_after_turn,
    Stage::Closing,
    "without flush check, connection stays open across the turn"
  );
  assert_eq!(
    error_source_code(&err_a_skip),
    None,
    "without flush check, stream A loses H3_FRAME_ERROR"
  );
  assert_eq!(
    error_source_code(&err_b_skip),
    None,
    "without flush check, stream B loses H3_FRAME_ERROR"
  );

  // Without flushing between handle_stream_fin and match in Read::End: A loses H3_FRAME_ERROR
  // while the connection still closes and gives B the code.
  let flush_late = PlantedMistakes {
    fin_flush_after_match: true,
    ..Default::default()
  };
  let out_late = run_two_stream_truncation(&certs, flush_late);
  let err_a_late = out_late.res_a.expect_err("A must fail");
  let err_b_late = out_late.res_b.expect_err("B must fail");
  assert_eq!(out_late.stage_after_turn, Stage::Closing);
  assert_eq!(err_a_late.kind(), ErrorKind::Protocol);
  assert_eq!(
    error_source_code(&err_a_late),
    None,
    "without early flush in Read::End, stream A must be missing H3_FRAME_ERROR"
  );
  assert_eq!(err_b_late.kind(), ErrorKind::Protocol);
  assert_eq!(
    error_source_code(&err_b_late),
    Some(Code::FRAME_ERROR.get()),
    "stream B still receives H3_FRAME_ERROR from the late close"
  );
}

#[cfg(feature = "__interop")]
fn hq_certs() -> Ed25519Certs {
  let mut certs = Ed25519Certs::new(fast_provider());
  let alpn = fulmar_tls::rustls::enums::ApplicationProtocol::from(b"hq-interop".as_slice());
  certs.client.alpn_protocols = vec![alpn.clone()];
  certs.server.alpn_protocols = vec![alpn];
  certs
}

/// Runs one randomized server-role HTTP/0.9 (`hq-interop`) seam seed over `Engine<Server>` +
/// `BarePeer` + `SimNet`, checking the same invariants as `credit_is_what_was_read_server`.
#[cfg(feature = "__interop")]
fn run_hq_server_seam_seed(certs: &Ed25519Certs, seed: u64) -> Result<(), SeamFinding> {
  let mut rng = SplitMix64::new(seed ^ 0x4851_0001);
  let start = epoch();
  let max_req = 4u32;
  let s_limits = default_test_limits(true)
    .with_max_request_streams(max_req)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let s_timeouts = Timeouts::server()
    .with_request_head(None)
    .with_response_head(None)
    .with_body(None)
    .with_write(None)
    .with_idle(None);
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(s_limits)
      .with_timeouts(s_timeouts)
      .with_extended_connect(true)
      .isolate_panics(false),
  )
  .unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();

  let mut net = SimNet::new(seed ^ 0x4851, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr((seed % 40_000) as usize));
  let mut peer_transport = BarePeer::transport_from_limits(Limits::client());
  peer_transport.max_idle_timeout(None);
  // HTTP/0.9 has no unidirectional control/QPACK streams.
  peer_transport.max_concurrent_uni_streams(crate::quic::VarInt::from_u32(0));
  let (mut peer, sid) =
    connect_peer_to_server(&mut net, certs, peer_transport, &mut server, sa, ca);

  struct Script {
    id: crate::quic::StreamId,
    wire: Vec<u8>,
    pos: usize,
    expected_path: String,
    expected_resp: Vec<u8>,
    whole: bool,
    bad: bool,
    trailing: bool,
    send_fin: bool,
    reset_at: Option<usize>,
    finished: bool,
    reset_sent: bool,
  }

  let num_streams = 2 + rng.range(4);
  let mut scripts: Vec<Script> = Vec::new();
  let mut by_path: BTreeMap<String, usize> = BTreeMap::new();
  for i in 0..num_streams {
    let Some(id) = peer.open_bi() else {
      break;
    };
    let path = format!("/hq{i}");
    let resp_len = if i == 0 { 0 } else { rng.range(4_096) };
    let resp: Vec<u8> = (0..resp_len)
      .map(|k| ((seed as usize).wrapping_add(i * 17 + k) & 0xff) as u8)
      .collect();
    let mode = rng.range(6);
    let mut wire = format!("GET {path}\r\n").into_bytes();
    let mut whole = true;
    let mut bad = false;
    let mut trailing = false;
    let mut send_fin = true;
    let mut reset_at = None;

    match mode {
      1 => {
        // Truncated before CRLF + FIN -> must reset.
        wire.truncate(wire.len().saturating_sub(2));
        whole = false;
        bad = true;
      }
      2 => {
        // Trailing bytes after CRLF -> must reset (either before Head or on trailing piece).
        wire.extend_from_slice(b"extra");
        whole = false;
        bad = true;
        trailing = true;
      }
      3 => {
        // Bad method / oversized request line -> must reset.
        if rng.chance(1, 2) {
          wire = format!("POST {path}\r\n").into_bytes();
        } else {
          wire = vec![b'a'; 4_200];
          wire[..5].copy_from_slice(b"GET /");
          wire.extend_from_slice(b"\r\n");
        }
        whole = false;
        bad = true;
      }
      4 => {
        // Peer resets stream mid-line.
        reset_at = Some(rng.range(wire.len().max(1)));
        whole = false;
        send_fin = false;
      }
      _ => {}
    }

    by_path.insert(path.clone(), scripts.len());
    scripts.push(Script {
      id,
      wire,
      pos: 0,
      expected_path: path,
      expected_resp: resp,
      whole,
      bad,
      trailing,
      send_fin,
      reset_at,
      finished: false,
      reset_sent: false,
    });
  }

  let mut active: BTreeMap<StreamKey, (crate::quic::StreamId, usize)> = BTreeMap::new();
  let mut ended_ok: BTreeMap<usize, bool> = BTreeMap::new();
  let mut buf = Vec::with_capacity(16_384);

  for _step in 0..800 {
    if !scripts.is_empty() {
      let idx = rng.range(scripts.len());
      let sc = &mut scripts[idx];
      if !sc.finished && !sc.reset_sent {
        if let Some(at) = sc.reset_at
          && sc.pos >= at
        {
          sc.reset_sent = true;
          peer.reset(sc.id, Code::REQUEST_CANCELLED.get());
        } else if sc.pos < sc.wire.len() {
          let chunk_max = if sc.wire.len() > 128 { 512 } else { 8 };
          let take = (1 + rng.range(chunk_max)).min(sc.wire.len() - sc.pos);
          if let Ok(n) = peer.write(sc.id, &sc.wire[sc.pos..sc.pos + take]) {
            sc.pos += n;
          }
        } else if sc.send_fin && !sc.finished {
          peer.finish(sc.id);
          sc.finished = true;
        }
      }
    }

    super::flush_engine(&mut server, sa, &mut net, 10, &mut buf);
    peer.flush(&mut net);
    if let Some(at) = [net.next(), server.poll_timeout(), peer.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    {
      let arrivals = net.advance(at);
      for a in &arrivals {
        if a.to() == sa {
          super::deliver_arrival(&mut server, at, a);
        } else if a.to() == peer.local {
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

    while let Some(ev) = server.poll_event() {
      match ev {
        Event::Head(key) => {
          if let Some(req) = server.take_request(key) {
            if req.head().method() != &Method::GET {
              return Err(SeamFinding("hq server head method != GET".into()));
            }
            if req.head().authority() != "localhost" {
              return Err(SeamFinding(format!(
                "hq server authority {:?} != \"localhost\"",
                req.head().authority()
              )));
            }
            let sidx = by_path[req.head().path()];
            if scripts[sidx].bad && !scripts[sidx].trailing {
              return Err(SeamFinding(format!(
                "bad hq request {sidx} produced Event::Head"
              )));
            }
            if req.head().path() != scripts[sidx].expected_path {
              return Err(SeamFinding("hq path mismatch".into()));
            }
            active.insert(key, (scripts[sidx].id, sidx));
          }
        }
        Event::Failed(key) => {
          active.remove(&key);
          server.release(net.now(), key);
        }
        _ => {}
      }
    }

    let keys: Vec<StreamKey> = active.keys().copied().collect();
    for key in keys {
      let mut scratch_body = Vec::new();
      match server.read_body_into(net.now(), key, 1024, &mut scratch_body) {
        Ok(BodyRead::End) => {
          let (_, sidx) = active.remove(&key).unwrap();
          if scripts[sidx].bad {
            return Err(SeamFinding(format!(
              "bad hq request {sidx} reached BodyRead::End"
            )));
          }
          if !scratch_body.is_empty() {
            return Err(SeamFinding("hq GET unexpectedly had request body".into()));
          }
          ended_ok.insert(sidx, true);
          let payload = scripts[sidx].expected_resp.clone();
          let _ = server.respond(
            net.now(),
            key,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(payload.len() as u64),
            payload.is_empty(),
          );
          if !payload.is_empty() {
            let _ = server.send(net.now(), key, Bytes::from(payload));
            let _ = server.finish(net.now(), key, None);
          }
          server.release(net.now(), key);
        }
        Ok(BodyRead::More | BodyRead::Wait) => {}
        Err(_) => {
          active.remove(&key);
          server.release(net.now(), key);
        }
      }
    }

    check_server_invariants(&server, sid, max_req as usize, &peer, &active)?;

    if scripts.iter().all(|s| {
      s.finished
        || s.reset_sent
        || peer
          .streams
          .get(&s.id)
          .and_then(|ps| ps.reset_code)
          .is_some()
    }) && active.is_empty()
      && server.get(sid).is_some_and(|c| c.streams.is_empty())
    {
      break;
    }
  }

  let mut final_evs = Vec::new();
  let drive_until = net.now() + Duration::from_millis(500);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    drive_until,
    &mut final_evs,
    |s, p, _| {
      s.get(sid).is_some_and(|c| c.streams.is_empty())
        && scripts.iter().all(|sc| {
          if sc.whole {
            p.streams.get(&sc.id).is_some_and(|ps| ps.fin)
          } else if sc.bad {
            p.streams.get(&sc.id).and_then(|ps| ps.reset_code).is_some()
          } else {
            true
          }
        })
    },
  );

  for (i, sc) in scripts.iter().enumerate() {
    if sc.whole {
      if !ended_ok.contains_key(&i) {
        return Err(SeamFinding(format!(
          "whole hq server stream {i} did not end"
        )));
      }
      let ps = peer.streams.get(&sc.id).expect("peer stream missing");
      if !ps.fin || ps.recv != sc.expected_resp {
        return Err(SeamFinding(format!(
          "hq server stream {i} response mismatch: fin={} len={} expected={}",
          ps.fin,
          ps.recv.len(),
          sc.expected_resp.len()
        )));
      }
    } else if sc.bad {
      let ps = peer.streams.get(&sc.id).expect("peer stream missing");
      if ps.reset_code.is_none() {
        return Err(SeamFinding(format!(
          "bad hq server stream {i} was not reset"
        )));
      }
    }
  }
  if server.get(sid).is_some_and(|c| !c.streams.is_empty()) {
    return Err(SeamFinding("leaked hq server slots".into()));
  }
  if server
    .get(sid)
    .is_some_and(|c| c.core.hq_stream_count() != 0)
  {
    return Err(SeamFinding("leaked hq server core entries".into()));
  }
  Ok(())
}

/// Runs one randomized client-role HTTP/0.9 (`hq-interop`) seam seed over `Engine<Client>` +
/// `BarePeer` + `SimNet`, including 0-byte empty FIN responses, resets, stops, and early drops.
#[cfg(feature = "__interop")]
fn run_hq_client_seam_seed(certs: &Ed25519Certs, seed: u64) -> Result<(), SeamFinding> {
  let mut rng = SplitMix64::new(seed ^ 0x4851_c11e);
  let start = epoch();
  let c_limits = default_test_limits(false)
    .with_stream_window(64 * 1024)
    .with_connection_window(512 * 1024);
  let c_timeouts = Timeouts::client()
    .with_request_head(None)
    .with_response_head(None)
    .with_body(None)
    .with_write(None)
    .with_idle(None);
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(c_limits)
      .with_timeouts(c_timeouts)
      .isolate_panics(false),
  )
  .unwrap();
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();

  let mut net = SimNet::new(seed ^ 0x0048_5199, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr((seed % 40_000) as usize));
  let mut peer_transport = BarePeer::transport_from_limits(Limits::server());
  peer_transport.max_idle_timeout(None);
  peer_transport.max_concurrent_uni_streams(crate::quic::VarInt::from_u32(0));
  let (mut peer, cid) =
    connect_client_to_peer(&mut net, certs, peer_transport, &mut client, ca, sa);

  struct ReqState {
    key: StreamKey,
    path: String,
    expected_resp: Vec<u8>,
    pos: usize,
    whole: bool,
    reset_at: Option<usize>,
    drop_early: bool,
    got_head: bool,
    got_body: Vec<u8>,
    ended_clean: bool,
    done: bool,
    peer_finished: bool,
    peer_reset: bool,
  }

  let num_reqs = 3 + rng.range(4);
  let mut reqs: Vec<ReqState> = Vec::new();
  for i in 0..num_reqs {
    let path = format!("/f{i}");
    let head = make_req(Method::GET, &format!("https://localhost{path}"));
    let key = client
      .request(
        net.now(),
        cid,
        head,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    // Test both empty (0-byte -> must fail cleanly without a head) and non-empty responses.
    let resp_len = if i == 0 { 0 } else { 1 + rng.range(4_096) };
    let resp: Vec<u8> = (0..resp_len)
      .map(|k| ((seed as usize).wrapping_add(i * 17 + k) & 0xff) as u8)
      .collect();
    let mode = if i == 0 { 99 } else { rng.range(4) };
    let (whole, reset_at, drop_early) = match mode {
      99 => (false, None, false),
      1 => (false, Some(rng.range(resp.len().max(1))), false),
      2 => (false, None, true),
      _ => (true, None, false),
    };
    reqs.push(ReqState {
      key,
      path,
      expected_resp: resp,
      pos: 0,
      whole,
      reset_at,
      drop_early,
      got_head: false,
      got_body: Vec::new(),
      ended_clean: false,
      done: false,
      peer_finished: false,
      peer_reset: false,
    });
  }

  let mut buf = Vec::with_capacity(16_384);
  for _step in 0..800 {
    super::flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    peer.flush(&mut net);
    if let Some(at) = [net.next(), client.poll_timeout(), peer.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    {
      let arrivals = net.advance(at);
      for a in &arrivals {
        if a.to() == ca {
          super::deliver_arrival(&mut client, at, a);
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

    // Peer responds on any stream whose `GET <path>\r\n` + FIN arrived.
    let accepted: Vec<crate::quic::StreamId> = peer.opened_bi.iter().copied().collect();
    for sid in accepted {
      let Some(ps) = peer.streams.get(&sid) else {
        continue;
      };
      if !ps.fin {
        continue;
      }
      let expected_line = ps.recv.clone();
      let Some(idx) = reqs
        .iter()
        .position(|r| format!("GET {}\r\n", r.path).as_bytes() == expected_line.as_slice())
      else {
        return Err(SeamFinding(format!(
          "hq client sent unexpected request line: {:?}",
          String::from_utf8_lossy(&expected_line)
        )));
      };
      let r = &mut reqs[idx];
      if r.peer_finished || r.peer_reset {
        continue;
      }
      if let Some(at) = r.reset_at
        && r.pos >= at
      {
        r.peer_reset = true;
        peer.reset(sid, Code::REQUEST_CANCELLED.get());
      } else if r.pos < r.expected_resp.len() {
        let take = (1 + rng.range(512)).min(r.expected_resp.len() - r.pos);
        if let Ok(n) = peer.write(sid, &r.expected_resp[r.pos..r.pos + take]) {
          r.pos += n;
        }
      } else {
        peer.finish(sid);
        r.peer_finished = true;
      }
    }

    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Head(key) => {
          if let Some(r) = reqs.iter_mut().find(|r| r.key == key)
            && !r.done
          {
            while let Some(resp) = client.take_response(key) {
              if resp.head().status() != StatusCode::OK {
                return Err(SeamFinding("hq client head status != 200".into()));
              }
              r.got_head = true;
            }
          }
        }
        Event::Failed(key) => {
          if let Some(r) = reqs.iter_mut().find(|r| r.key == key)
            && !r.done
          {
            r.done = true;
            client.release(net.now(), key);
          }
        }
        _ => {}
      }
    }

    for r in &mut reqs {
      if r.done || !r.got_head {
        continue;
      }
      if r.drop_early && (!r.got_body.is_empty() || rng.chance(1, 3)) {
        r.done = true;
        client.release(net.now(), r.key);
        continue;
      }
      let room = 1 + rng.range(2048);
      match client.read_body_into(net.now(), r.key, room, &mut r.got_body) {
        Ok(BodyRead::End) => {
          r.ended_clean = true;
          r.done = true;
          client.release(net.now(), r.key);
        }
        Ok(BodyRead::More | BodyRead::Wait) => {}
        Err(_) => {
          r.done = true;
          client.release(net.now(), r.key);
        }
      }
    }

    if client.stats().surprises() != 0 {
      return Err(SeamFinding("hq client surprises != 0".into()));
    }
    if reqs.iter().all(|r| r.done) && client.get(cid).is_some_and(|c| c.streams.is_empty()) {
      break;
    }
  }

  for (i, r) in reqs.iter().enumerate() {
    if !r.done {
      return Err(SeamFinding(format!("hq client req {i} stuck unfinished")));
    }
    if i == 0 && (r.got_head || r.ended_clean) {
      return Err(SeamFinding(
        "0-byte empty FIN on hq client unexpectedly produced a head or clean end".into(),
      ));
    }
    if r.whole && (!r.got_head || !r.ended_clean || r.got_body != r.expected_resp) {
      return Err(SeamFinding(format!(
        "hq client req {i} mismatch: head={} end={} got={} exp={}",
        r.got_head,
        r.ended_clean,
        r.got_body.len(),
        r.expected_resp.len()
      )));
    }
  }
  if client.get(cid).is_some_and(|c| !c.streams.is_empty()) {
    return Err(SeamFinding("leaked hq client slots".into()));
  }
  if client
    .get(cid)
    .is_some_and(|c| c.core.hq_stream_count() != 0)
  {
    return Err(SeamFinding("leaked hq client core entries".into()));
  }
  Ok(())
}

#[cfg(feature = "__interop")]
#[test]
fn hq_is_the_same_engine() {
  use fulmar_tls::rustls::enums::ApplicationProtocol;

  // A TLS config mixing `hq-interop` with `h3` or any other ALPN must be refused on both roles.
  for mixed in [
    vec![
      ApplicationProtocol::Http3,
      ApplicationProtocol::from(b"hq-interop".as_slice()),
    ],
    vec![
      ApplicationProtocol::from(b"hq-interop".as_slice()),
      ApplicationProtocol::from(b"custom-proto".as_slice()),
    ],
  ] {
    let mut mixed_certs = Ed25519Certs::new(fast_provider());
    mixed_certs.client.alpn_protocols = mixed.clone();
    mixed_certs.server.alpn_protocols = mixed;
    assert!(ClientConfig::new(ClientOptions::new(Arc::new(mixed_certs.client))).is_err());
    assert!(ServerConfig::new(ServerOptions::new(Arc::new(mixed_certs.server))).is_err());
  }

  let seeds = seam_seeds().min(64);
  let certs = hq_certs();
  for seed in 0..seeds as u64 {
    if let Err(finding) = run_hq_server_seam_seed(&certs, seed) {
      panic!("hq server seam failed on seed {seed}: {}", finding.0);
    }
    if let Err(finding) = run_hq_client_seam_seed(&certs, seed) {
      panic!("hq client seam failed on seed {seed}: {}", finding.0);
    }
  }
  verify_hq_shutdown_cutoff(&certs);
  eprintln!("hq seam: {seeds} server + {seeds} client seeds + shutdown cutoff passed");
}

/// Verifies that holding one `Hq` transfer open across server shutdown's final `goaway()` cutoff
/// rejects later requests without `Event::Head` while allowing the open transfer to complete.
#[cfg(feature = "__interop")]
fn verify_hq_shutdown_cutoff(certs: &Ed25519Certs) {
  let start = epoch();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(default_test_limits(true))
      .isolate_panics(false),
  )
  .unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(0x4851_0009, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(9));
  let mut peer_transport = BarePeer::transport_from_limits(Limits::client());
  peer_transport.max_concurrent_uni_streams(crate::quic::VarInt::from_u32(0));
  let (mut peer, sid) =
    connect_peer_to_server(&mut net, certs, peer_transport, &mut server, sa, ca);

  // Open first request and deliver it to the application without responding yet.
  let s1 = peer.open_bi().unwrap();
  peer.write(s1, b"GET /open\r\n").unwrap();
  peer.finish(s1);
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
  let k1 = evs
    .iter()
    .find_map(|e| match *e {
      Event::Head(k) => Some(k),
      _ => None,
    })
    .expect("first hq request must produce Head");
  let req1 = server.take_request(k1).expect("first hq request missing");
  assert_eq!(req1.head().path(), "/open");

  // Begin graceful shutdown and advance past the first `last_call` so `core.goaway()` fires.
  server.shutdown(net.now(), sid);
  evs.clear();
  let cutoff_until = net.now() + Duration::from_secs(2);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    cutoff_until,
    &mut evs,
    |s, _, _| {
      s.get(sid).is_some_and(|c| {
        matches!(
          c.goaway_step,
          crate::engine::stream::GoAwayStep::Final
            | crate::engine::stream::GoAwayStep::ReadyToClose
        )
      })
    },
  );

  // A new request after the cutoff must be rejected with REQUEST_REJECTED and no Event::Head.
  let s2 = peer.open_bi().unwrap();
  peer.write(s2, b"GET /late\r\n").unwrap();
  peer.finish(s2);
  evs.clear();
  let rej_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    rej_until,
    &mut evs,
    |_, p, _| p.streams.get(&s2).and_then(|ps| ps.reset_code).is_some(),
  );
  assert!(
    !evs.iter().any(|ev| matches!(ev, Event::Head(_))),
    "late hq request after goaway cutoff must not produce Head"
  );
  assert_eq!(
    peer.streams.get(&s2).and_then(|ps| ps.reset_code),
    Some(Code::REQUEST_REJECTED.get()),
    "late hq request must be reset with REQUEST_REJECTED"
  );

  // Original open request still completes cleanly.
  server
    .respond(
      net.now(),
      k1,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(2),
      false,
    )
    .unwrap();
  let _ = server.send(net.now(), k1, Bytes::from(b"ok".to_vec()));
  server.finish(net.now(), k1, None).unwrap();
  server.release(net.now(), k1);
  let done_until = net.now() + Duration::from_secs(1);
  drive_with_peer(
    &mut net,
    (&mut server, sa),
    &mut peer,
    done_until,
    &mut evs,
    |s, p, _| {
      s.get(sid).is_none_or(|c| c.streams.is_empty()) && p.streams.get(&s1).is_some_and(|ps| ps.fin)
    },
  );
  let ps1 = peer.streams.get(&s1).unwrap();
  assert!(ps1.fin);
  assert_eq!(ps1.recv, b"ok");
  assert!(
    server
      .get(sid)
      .is_none_or(|c| c.streams.is_empty() && c.core.hq_stream_count() == 0),
    "hq server connection must have zero leaked streams after shutdown"
  );
}

#[cfg(feature = "__interop")]
#[test]
fn force_key_update_advances_1rtt_keys() {
  let start = epoch();
  let certs = hq_certs();
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(default_test_limits(false))
      .isolate_panics(false),
  )
  .unwrap();
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut net = SimNet::new(0x4b45_5955, start);
  let (sa, ca) = (addr("192.0.2.2:443"), client_addr(11));
  let mut peer_transport =
    BarePeer::transport_from_limits(Limits::server().with_max_request_streams(8));
  peer_transport.max_concurrent_uni_streams(crate::quic::VarInt::from_u32(0));
  let mut peer = BarePeer::server(&certs, sa, peer_transport);
  let cid = client.connect(net.now(), sa, super::SERVER_NAME).unwrap();

  // Drive until client emits Event::Connected, BEFORE server's HANDSHAKE_DONE arrives.
  let mut evs = Vec::new();
  let connect_until = net.now() + Duration::from_secs(10);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    connect_until,
    &mut evs,
    |_, _, e| {
      e.iter()
        .any(|ev| matches!(ev, Event::Connected(id) if *id == cid))
    },
  );
  assert_eq!(
    client
      .get(cid)
      .unwrap()
      .quic
      .stats()
      .frame_rx
      .handshake_done,
    0,
    "client must reach Connected before HANDSHAKE_DONE arrives"
  );
  let mut drain_buf = Vec::with_capacity(4096);
  while client
    .poll_transmit(net.now(), 10, &mut drain_buf)
    .is_some()
  {}
  assert_eq!(client.test_send_len(), 0);

  // Calling force_key_update before handshake confirmation must be ignored (RFC 9001 §6.1).
  client.force_key_update(cid);
  assert!(client.poll_event().is_none());
  assert_eq!(
    client.test_send_len(),
    0,
    "pre-confirmation force_key_update must be a no-op"
  );

  // Now complete handshake confirmation (HANDSHAKE_DONE from server).
  let confirm_until = net.now() + Duration::from_secs(10);
  drive_with_peer(
    &mut net,
    (&mut client, ca),
    &mut peer,
    confirm_until,
    &mut evs,
    |c, p, _| p.connected && c.get(cid).unwrap().quic.stats().frame_rx.handshake_done != 0,
  );
  assert_ne!(
    client
      .get(cid)
      .unwrap()
      .quic
      .stats()
      .frame_rx
      .handshake_done,
    0,
    "HANDSHAKE_DONE must arrive"
  );

  let run_one = |client: &mut Engine<Client>,
                 peer: &mut BarePeer,
                 net: &mut SimNet,
                 path: &str,
                 payload: &[u8]| {
    let head = make_req(Method::GET, &format!("https://localhost{path}"));
    let key = client
      .request(
        net.now(),
        cid,
        head,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let mut evs = Vec::new();
    let mut responded = false;
    let mut got_head = false;
    let mut got_body = Vec::new();
    let mut ended = false;
    let mut buf = Vec::with_capacity(16_384);
    for _ in 0..400 {
      super::flush_engine(client, ca, net, 10, &mut buf);
      peer.flush(net);
      if let Some(at) = [net.next(), client.poll_timeout(), peer.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
      {
        let arrivals = net.advance(at);
        for a in &arrivals {
          if a.to() == ca {
            super::deliver_arrival(client, at, a);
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
      if !responded
        && let Some(sid) = peer.opened_bi.iter().copied().find(|id| {
          peer
            .streams
            .get(id)
            .is_some_and(|ps| ps.fin && ps.recv == format!("GET {path}\r\n").as_bytes())
        })
      {
        let _ = peer.write(sid, payload);
        peer.finish(sid);
        responded = true;
      }
      while let Some(ev) = client.poll_event() {
        evs.push(ev);
      }
      for ev in evs.drain(..) {
        if let Event::Head(k) = ev
          && k == key
          && let Some(resp) = client.take_response(k)
        {
          assert_eq!(resp.head().status(), StatusCode::OK);
          got_head = true;
        }
      }
      if got_head && !ended {
        match client.read_body_into(net.now(), key, 4096, &mut got_body) {
          Ok(BodyRead::End) => {
            ended = true;
            client.release(net.now(), key);
            break;
          }
          Ok(BodyRead::More | BodyRead::Wait) => {}
          Err(err) => panic!("unexpected read error on {path}: {err:?}"),
        }
      }
    }
    assert!(ended, "request {path} did not complete");
    assert_eq!(got_body, payload);
  };

  run_one(&mut client, &mut peer, &mut net, "/before", b"phase-zero");
  while client
    .poll_transmit(net.now(), 10, &mut drain_buf)
    .is_some()
  {}
  assert_eq!(client.test_send_len(), 0);
  let pings_before = client.get(cid).unwrap().quic.stats().frame_tx.ping;
  client.force_key_update(cid);
  assert!(client.poll_event().is_none());
  assert_eq!(
    client.test_send_len(),
    1,
    "post-confirmation force_key_update must schedule connection turn"
  );
  // A second force_key_update on the same connection must be a no-op.
  client.force_key_update(cid);
  run_one(&mut client, &mut peer, &mut net, "/after", b"phase-one");
  let pings_after_first = client.get(cid).unwrap().quic.stats().frame_tx.ping;
  assert!(
    pings_after_first > pings_before,
    "forced key update must elicit an ACK via PING"
  );

  // Even after waiting past 3 PTOs so previous keys are discarded, a repeated force_key_update
  // must remain a no-op.
  let later = net.now() + Duration::from_secs(2);
  let _ = net.advance(later);
  client.handle_timeout(later);
  peer.handle_timeout(later);
  while client
    .poll_transmit(net.now(), 10, &mut drain_buf)
    .is_some()
  {}
  assert_eq!(client.test_send_len(), 0);
  let pings_before_second = client.get(cid).unwrap().quic.stats().frame_tx.ping;
  client.force_key_update(cid);
  assert_eq!(
    client.test_send_len(),
    0,
    "repeated force_key_update must remain a no-op after key discard"
  );
  assert_eq!(
    client.get(cid).unwrap().quic.stats().frame_tx.ping,
    pings_before_second
  );

  assert_eq!(client.stage(cid), Stage::Open);
  assert_eq!(client.stats().surprises(), 0);
  assert_eq!(crate::quic::tls::failed_seals(), 0);
  assert_eq!(crate::quic::tls::dropped_keys(), 0);
}
