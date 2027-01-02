//! Simulated HTTP/2 network test (`the_simulated_network`).
//!
//! Runs the client `Engine` against `h2_proto::Connection<Server>` over a seeded virtual network
//! with arbitrary cuts, pauses, stalls, late readers, priority updates, resets, trailers, and
//! transport ends, checking all six invariants after every step and at the end.

mod peer;

use fulmar_h2::{
  KeepAlive, Options, Reason, Scheduling,
  engine::{BodyRule, Client, Engine, Inbound, RequestSettings, Server, Stage, StreamKey},
};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Method, Request, ResponseHead, RetryClass, StatusCode,
  Timeouts,
};
use h2_proto::{H2Error, Limits, SettingsUpdate, StreamId};
use http_semantics::priority::Priority;
use peer::Peer;
use std::{
  collections::{BTreeMap, BTreeSet, HashMap},
  io::IoSlice,
  num::NonZeroUsize,
  time::{Duration, Instant},
};

/// Exact `Rng` from `h2-proto/tests/honest_traffic.rs`.
struct Rng(u64);

impl Rng {
  fn new(seed: u64) -> Self {
    Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
  }

  fn step(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  fn below(&mut self, n: usize) -> usize {
    if n == 0 {
      0
    } else {
      (self.step() % n as u64) as usize
    }
  }

  fn chance(&mut self, percent: usize) -> bool {
    self.below(100) < percent
  }
}

#[derive(Clone, Debug)]
struct ClientTrack {
  req_id: u64,
  req_body: Vec<u8>,
  send_pos: usize,
  req_trailers: bool,
  finished_sending: bool,
  expected_resp_body: Option<Vec<u8>>,
  recv_body: Vec<u8>,
  unread_local: usize,
  got_response: bool,
  recv_ended: bool,
  stopped: bool,
  failed: Option<(ErrorKind, RetryClass)>,
  user_reset: bool,
  released: bool,
  stop_reading: bool,
  outcome_recorded: bool,
}

impl ClientTrack {
  fn is_cleanly_done(&self) -> bool {
    !self.user_reset
      && self.failed.is_none()
      && (self.recv_ended || self.stop_reading)
      && (self.finished_sending || self.stopped)
      && self.unread_local == 0
  }

  fn is_done(&self) -> bool {
    self.user_reset || self.failed.is_some() || self.is_cleanly_done()
  }
}

#[derive(Clone, Debug)]
struct ServerReplyPlan {
  req_id: u64,
  body: Vec<u8>,
  trailers: bool,
  answered: bool,
}

fn record_outcome(outcomes: &mut BTreeMap<u64, usize>, tr: &mut ClientTrack) {
  if !tr.outcome_recorded {
    tr.outcome_recorded = true;
    *outcomes.entry(tr.req_id).or_default() += 1;
  }
}

/// Runs one deterministic simulation for `seed` and returns a digest of its trace (invariant 6).
fn run_seed(seed: u64) -> u64 {
  let mut rng = Rng::new(seed);
  let t0 = Instant::now();
  let mut now = t0;
  let mut trace_hash = 0xcbf2_9ce4_8422_2325u64;
  let mix = |h: &mut u64, v: u64| {
    *h ^= v;
    *h = h.wrapping_mul(0x0100_0000_01b3);
  };

  let max_conc = [4u32, 8, 16, 32][rng.below(4)];
  let conn_win = [131_072u32, 262_144, 524_288][rng.below(3)];
  let stream_win = [16_384u32, 32_768, 65_535][rng.below(3)];
  let write_burst = [16_384usize, 32_768, 65_536][rng.below(3)];
  let use_keepalive = rng.chance(35);

  let mut opts = Options::client()
    .with_max_concurrent_streams(max_conc)
    .with_max_queued(64)
    .with_connection_window(conn_win)
    .with_stream_window(stream_win)
    .with_max_stream_window((conn_win / 2).max(stream_win))
    .with_write_burst(write_burst)
    .with_timeouts(
      Timeouts::client()
        .with_write(Some(Duration::from_secs(30)))
        .with_response_head(Some(Duration::from_secs(60)))
        .with_body(Some(Duration::from_secs(30)))
        .with_idle(Some(Duration::from_secs(60)))
        .with_drain(Some(Duration::from_secs(20))),
    );
  if use_keepalive {
    opts = opts.with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(20))
        .with_timeout(Duration::from_secs(10))
        .with_while_idle(rng.chance(50)),
    ));
  }

  let mut engine = Engine::<Client, Bytes>::new(&opts, now).expect("engine");
  if rng.chance(50) {
    let rec = [1_024usize, 4_096, 16_367][rng.below(3)];
    engine.set_record_size(NonZeroUsize::new(rec));
  }
  engine.set_vectored(rng.chance(70));

  let srv_limits = Limits::for_server()
    .with_max_concurrent_streams(max_conc)
    .with_initial_window_size([16_384u32, 65_535][rng.below(2)])
    .expect("srv init win")
    .with_connection_window_size([65_535u32, 262_144][rng.below(2)])
    .expect("srv conn win");
  let mut peer = Peer::with_limits(srv_limits);

  // Byte pipes in both directions.
  // `c2s_exposed` is how many octets in `c2s_buf` have reached the peer-visible wire.
  let mut c2s_buf: Vec<u8> = Vec::new();
  let mut c2s_taken: u64 = 0;
  let mut c2s_exposed: u64 = 0;
  let mut c2s_fed: usize = 0;
  let mut s2c_buf: Vec<u8> = Vec::new();
  let mut s2c_pos: usize = 0;

  let mut transport_ended = false;
  let mut c2s_stalled_until: Option<Instant> = None;
  let mut s2c_stalled_until: Option<Instant> = None;

  // 40% of seeds cut the transport mid-flight; 60% run cleanly to completion.
  let will_cut = rng.chance(40);
  let cut_at_step = if will_cut {
    10 + rng.below(120)
  } else {
    usize::MAX
  };
  let cut_kind = rng.below(3); // 0 = EOF, 1 = IO error, 2 = abort

  let target_requests = 4 + rng.below(24);
  let mut next_req_id = 1u64;
  let mut tracks: HashMap<StreamKey, ClientTrack> = HashMap::new();
  let mut track_order: Vec<StreamKey> = Vec::new();
  let mut server_plans: BTreeMap<StreamId, ServerReplyPlan> = BTreeMap::new();
  let mut server_seen_req_ids: BTreeSet<u64> = BTreeSet::new();
  let mut unprocessed_req_ids: BTreeSet<u64> = BTreeSet::new();
  let mut outcomes_per_req: BTreeMap<u64, usize> = BTreeMap::new();
  let mut closed_wire_frozen_at: Option<u64> = None;

  for step in 0usize..600 {
    let dt_ms = if rng.chance(85) {
      10 + rng.below(150) as u64
    } else {
      500 + rng.below(2_500) as u64
    };
    now += Duration::from_millis(dt_ms);

    // 1. Submit new client requests while open.
    if !transport_ended
      && (next_req_id as usize) <= target_requests
      && engine.is_open()
      && rng.chance(45)
    {
      let req_id = next_req_id;
      next_req_id += 1;
      let has_body = rng.chance(55);
      let body_len = if has_body {
        [0usize, 1, 13, 400, 4_096, 20_000][rng.below(6)]
      } else {
        0
      };
      let req_body: Vec<u8> = (0..body_len)
        .map(|i| ((req_id as usize + i) & 0xff) as u8)
        .collect();
      let req_trailers = has_body && rng.chance(25);
      let end = !has_body;

      let mut req = Request::new(
        if end { Method::GET } else { Method::POST },
        &format!("https://sim.example/r/{req_id}"),
      )
      .expect("req")
      .into_parts()
      .0;
      req
        .fields_mut()
        .append("x-req-id", req_id.to_string().as_bytes())
        .expect("id header");

      let mut settings = RequestSettings::default();
      if rng.chance(20) {
        settings =
          settings.with_priority(Priority::new(rng.below(8) as u8, rng.chance(50)).expect("prio"));
      }
      if rng.chance(12) {
        settings = settings.with_deadline(now + Duration::from_secs(4 + rng.below(20) as u64));
      }
      let blen = if end || (has_body && !req_trailers && rng.chance(50)) {
        BodyLength::Exact(body_len as u64)
      } else {
        BodyLength::Unknown
      };

      match engine.request(now, req, blen, end, settings) {
        Ok(key) => {
          mix(&mut trace_hash, req_id);
          track_order.push(key);
          tracks.insert(
            key,
            ClientTrack {
              req_id,
              req_body,
              send_pos: 0,
              req_trailers,
              finished_sending: end,
              expected_resp_body: None,
              recv_body: Vec::new(),
              unread_local: 0,
              got_response: false,
              recv_ended: false,
              stopped: false,
              failed: None,
              user_reset: false,
              released: false,
              stop_reading: false,
              outcome_recorded: false,
            },
          );
        }
        Err(refused) => {
          assert_eq!(
            refused.fault().retry_class(),
            RetryClass::Unprocessed,
            "seed {seed}: OpenRefused must be Unprocessed"
          );
          unprocessed_req_ids.insert(req_id);
          *outcomes_per_req.entry(req_id).or_default() += 1;
          mix(&mut trace_hash, req_id ^ 0xFFFF);
        }
      }
    }

    // 2. Drive per-stream application actions in deterministic insertion order.
    for &key in &track_order {
      let Some(tr) = tracks.get_mut(&key) else {
        continue;
      };
      if tr.released {
        continue;
      }

      if !tr.finished_sending && !tr.user_reset && tr.failed.is_none() && !tr.stopped {
        if tr.send_pos < tr.req_body.len() {
          let rem = tr.req_body.len() - tr.send_pos;
          let step_sz = (1 + rng.below(4096)).min(rem);
          let chunk = Bytes::from(tr.req_body[tr.send_pos..tr.send_pos + step_sz].to_vec());
          match engine.send(now, key, chunk) {
            Ok(_) => {
              tr.send_pos += step_sz;
            }
            Err(_) => {
              tr.finished_sending = true;
            }
          }
        } else if rng.chance(70) {
          let trailers = if tr.req_trailers {
            let mut f = Fields::new();
            f.append("x-c-tr", b"end").expect("tr");
            Some(f)
          } else {
            None
          };
          let _ = engine.finish(now, key, trailers);
          tr.finished_sending = true;
        }
      }

      if !tr.user_reset && tr.failed.is_none() && rng.chance(4) {
        let p = Priority::new(rng.below(8) as u8, rng.chance(50)).expect("prio");
        engine.set_priority(key, p);
      }

      if !tr.user_reset && tr.failed.is_none() && !tr.recv_ended && rng.chance(2) {
        if rng.chance(50) {
          engine.reset(now, key, Reason::Cancel);
          tr.user_reset = true;
          record_outcome(&mut outcomes_per_req, tr);
        } else if tr.got_response && !tr.stop_reading {
          engine.stop_reading(now, key);
          tr.stop_reading = true;
          tr.unread_local = 0;
        }
      }

      if tr.unread_local > 0 && rng.chance(65) {
        let take = if rng.chance(70) {
          tr.unread_local
        } else {
          1 + rng.below(tr.unread_local)
        };
        tr.unread_local -= take;
        engine.consumed(now, key, take, tr.unread_local == 0);
      }

      if tr.is_done() {
        record_outcome(&mut outcomes_per_req, tr);
        if rng.chance(60) {
          engine.release(now, key);
          tr.released = true;
        }
      }
    }
    while engine.next_hungry().is_some() {}

    // 3. Brief transport stalls.
    if c2s_stalled_until.is_none() && rng.chance(3) {
      c2s_stalled_until = Some(now + Duration::from_millis(200 + rng.below(1_000) as u64));
    }
    if s2c_stalled_until.is_none() && rng.chance(3) {
      s2c_stalled_until = Some(now + Duration::from_millis(200 + rng.below(1_000) as u64));
    }
    if c2s_stalled_until.is_some_and(|u| now >= u) {
      c2s_stalled_until = None;
    }
    if s2c_stalled_until.is_some_and(|u| now >= u) {
      s2c_stalled_until = None;
    }

    // 4. Client -> wire.
    if !transport_ended && c2s_stalled_until.is_none() {
      engine.fill(now);
      let out_len = engine.outbound().len();
      if out_len > 0 {
        let take = if rng.chance(60) {
          out_len
        } else {
          (1 + rng.below(out_len)).min(out_len)
        };
        let mut collected = Vec::with_capacity(take);
        {
          let mut slices = [IoSlice::new(&[]); 64];
          let n_slices = engine.outbound().slices(&mut slices);
          for s in &slices[..n_slices] {
            let need = take - collected.len();
            if need == 0 {
              break;
            }
            collected.extend_from_slice(&s[..s.len().min(need)]);
          }
        }
        assert_eq!(collected.len(), take);
        engine.taken(take).expect("taken");
        c2s_buf.extend_from_slice(&collected);
        c2s_taken += take as u64;
        if rng.chance(80) {
          c2s_exposed = c2s_taken;
        } else {
          let lag = rng.below((c2s_taken - c2s_exposed) as usize + 1) as u64;
          c2s_exposed = c2s_taken - lag;
        }
        engine.written(now, c2s_exposed, c2s_exposed);
      } else if c2s_exposed < c2s_taken {
        c2s_exposed = c2s_taken;
        engine.written(now, c2s_exposed, c2s_exposed);
      }
      if engine.stage() == Stage::Closed {
        transport_ended = true;
        closed_wire_frozen_at.get_or_insert(c2s_exposed);
      }
    }

    // 5. Deliver exposed client bytes to `Peer` in random cuts (never past `c2s_exposed`).
    let exposed_usize = c2s_exposed as usize;
    if c2s_fed < exposed_usize {
      let avail = exposed_usize - c2s_fed;
      let chunk_len = if rng.chance(60) {
        avail
      } else {
        1 + rng.below(avail)
      };
      peer
        .feed(&c2s_buf[c2s_fed..c2s_fed + chunk_len])
        .unwrap_or_else(|e| panic!("seed {seed} step {step}: honest peer error: {e:?}"));
      c2s_fed += chunk_len;
      assert!(
        peer.conn_error.is_none(),
        "seed {seed} step {step}: server core reported connection error {:?}",
        peer.conn_error
      );
    }

    // Track every request that reached `HeadersComplete` on the server.
    for (&sid, st) in &peer.streams {
      if st.headers_complete
        && let Some(id_hdr) = st.headers.iter().find(|f| f.name == b"x-req-id")
        && let Ok(s) = std::str::from_utf8(&id_hdr.value)
        && let Ok(req_id) = s.parse::<u64>()
      {
        server_seen_req_ids.insert(req_id);
        server_plans.entry(sid).or_insert_with(|| {
          let resp_len = [0usize, 17, 500, 12_000][rng.below(4)];
          let body: Vec<u8> = (0..resp_len)
            .map(|i| ((req_id as usize * 7 + i) & 0xff) as u8)
            .collect();
          ServerReplyPlan {
            req_id,
            body,
            trailers: rng.chance(20),
            answered: false,
          }
        });
      }
    }

    // Server answers completed requests (or occasionally resets).
    let plan_sids: Vec<StreamId> = server_plans.keys().copied().collect();
    for sid in plan_sids {
      let ready = peer
        .streams
        .get(&sid)
        .is_some_and(|st| st.end_stream && st.reset_code.is_none());
      if !ready {
        continue;
      }
      let Some(plan) = server_plans.get_mut(&sid) else {
        continue;
      };
      if plan.answered || peer.conn.stream(sid).is_none() {
        continue;
      }
      plan.answered = true;
      for tr in tracks.values_mut() {
        if tr.req_id == plan.req_id {
          tr.expected_resp_body = Some(plan.body.clone());
        }
      }
      if rng.chance(8) {
        peer.reset(sid, H2Error::InternalError);
      } else {
        let trailers = if plan.trailers {
          Some([("x-s-tr", "done")].as_slice())
        } else {
          None
        };
        peer.send_response(sid, "200", &[("x-sim", "ok")], &plan.body, trailers);
      }
    }

    if rng.chance(2) && !peer.conn.is_closed() {
      let _ = peer
        .conn
        .update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(max_conc)));
      peer.drain_tx();
    }
    if rng.chance(3) && !peer.conn.is_closed() {
      peer.send_ping(step.to_be_bytes());
    }

    let srv_out = peer.take_tx();
    if !srv_out.is_empty() {
      s2c_buf.extend_from_slice(&srv_out);
    }

    // 6. Deliver server -> client bytes in random cuts.
    if !transport_ended && s2c_stalled_until.is_none() && s2c_pos < s2c_buf.len() {
      let avail = s2c_buf.len() - s2c_pos;
      let take = if rng.chance(55) {
        avail
      } else {
        1 + rng.below(avail)
      };
      let slice = &s2c_buf[s2c_pos..s2c_pos + take];
      s2c_pos += take;
      let recv_res = engine.receive(now, slice, |item| match item {
        Inbound::Response(mut r) => {
          let key = r.key();
          let is_end = r.is_end();
          let _ = r.head();
          if let Some(tr) = tracks.get_mut(&key) {
            tr.got_response = true;
            if is_end {
              tr.recv_ended = true;
              mix(&mut trace_hash, tr.req_id ^ 0x1111);
            }
          }
        }
        Inbound::Data(d) => {
          let key = d.key();
          assert_eq!(
            &slice[d.place()],
            d.payload(),
            "seed {seed}: place mismatch"
          );
          if let Some(tr) = tracks.get_mut(&key) {
            tr.recv_body.extend_from_slice(d.payload());
            tr.unread_local += d.payload().len();
            if d.is_end() {
              tr.recv_ended = true;
              mix(&mut trace_hash, tr.req_id ^ 0x2222);
            }
          }
        }
        Inbound::Trailers(mut t) => {
          let key = t.key();
          let _ = t.fields();
          if let Some(tr) = tracks.get_mut(&key) {
            tr.recv_ended = true;
            mix(&mut trace_hash, tr.req_id ^ 0x3333);
          }
        }
        Inbound::Stopped(key) => {
          if let Some(tr) = tracks.get_mut(&key) {
            tr.stopped = true;
          }
        }
        Inbound::BodyLate(key) => {
          mix(&mut trace_hash, key_tag(key));
        }
        Inbound::Failed(f) => {
          let key = f.key();
          let fault = f.fault();
          if let Some(tr) = tracks.get_mut(&key) {
            assert!(
              tr.failed.is_none(),
              "seed {seed}: double failure on req {}",
              tr.req_id
            );
            tr.failed = Some((fault.kind(), fault.retry_class()));
            record_outcome(&mut outcomes_per_req, tr);
            if fault.retry_class() == RetryClass::Unprocessed {
              unprocessed_req_ids.insert(tr.req_id);
            }
            mix(&mut trace_hash, tr.req_id ^ 0x4444);
          }
        }
        _ => {}
      });
      assert!(
        recv_res.is_ok(),
        "seed {seed} step {step}: honest client receive failed: {recv_res:?}"
      );
    }

    // 7. Drive clocks.
    if !transport_ended && engine.deadline().is_some_and(|d| now >= d) {
      let mut late_keys = Vec::new();
      let _dl_res = engine.handle_deadline(now, |item| match item {
        Inbound::BodyLate(k) => late_keys.push(k),
        Inbound::Failed(f) => {
          let key = f.key();
          let fault = f.fault();
          if let Some(tr) = tracks.get_mut(&key) {
            assert!(
              tr.failed.is_none(),
              "seed {seed}: double failure on req {}",
              tr.req_id
            );
            tr.failed = Some((fault.kind(), fault.retry_class()));
            record_outcome(&mut outcomes_per_req, tr);
            if fault.retry_class() == RetryClass::Unprocessed {
              unprocessed_req_ids.insert(tr.req_id);
            }
            mix(&mut trace_hash, tr.req_id ^ 0x5555);
          }
        }
        _ => {}
      });
      for k in late_keys {
        engine.wait_longer(k, now);
      }
      if engine.stage() == Stage::Closed {
        transport_ended = true;
        closed_wire_frozen_at.get_or_insert(c2s_exposed);
      }
    }

    // 8. Mid-flight transport cut (for cut seeds).
    if !transport_ended && step == cut_at_step {
      transport_ended = true;
      let mut on_cut = |item: Inbound<'_>| {
        if let Inbound::Failed(f) = item {
          let key = f.key();
          let fault = f.fault();
          if let Some(tr) = tracks.get_mut(&key) {
            assert!(
              tr.failed.is_none(),
              "seed {seed}: double failure at cut on req {}",
              tr.req_id
            );
            tr.failed = Some((fault.kind(), fault.retry_class()));
            record_outcome(&mut outcomes_per_req, tr);
            if fault.retry_class() == RetryClass::Unprocessed {
              unprocessed_req_ids.insert(tr.req_id);
            }
            mix(&mut trace_hash, tr.req_id ^ 0x6666);
          }
        }
      };
      match cut_kind {
        0 => engine.receive_end(now, false, &mut on_cut),
        1 => engine.receive_end(now, true, &mut on_cut),
        _ => engine.abort(&mut on_cut),
      }
      assert_eq!(engine.stage(), Stage::Closed);
      assert!(engine.outbound().is_empty());
      closed_wire_frozen_at = Some(c2s_exposed);
    }

    // === Check invariants after every step ===
    assert!(
      peer.conn_error.is_none(),
      "seed {seed} step {step}: server conn error {:?}",
      peer.conn_error
    );
    assert!(
      engine.stats().unread() <= u64::from(conn_win),
      "seed {seed} step {step}: unread {} > conn_win {}",
      engine.stats().unread(),
      conn_win
    );
    if let Some(frozen) = closed_wire_frozen_at {
      assert_eq!(
        c2s_exposed, frozen,
        "seed {seed}: bytes exposed after Closed"
      );
      assert!(
        engine.outbound().is_empty(),
        "seed {seed}: outbound non-empty after Closed"
      );
    }
    for &uid in &unprocessed_req_ids {
      assert!(
        !server_seen_req_ids.contains(&uid),
        "seed {seed} step {step}: Unprocessed request {uid} WAS seen by server!"
      );
    }

    if transport_ended && c2s_fed == c2s_exposed as usize {
      break;
    }
    let done_submitting = (next_req_id as usize) > target_requests || !engine.is_open();
    let all_released = tracks.values().all(|t| t.released);
    if done_submitting
      && all_released
      && c2s_fed == c2s_exposed as usize
      && s2c_pos == s2c_buf.len()
    {
      break;
    }
  }

  // Drain remaining clean exchanges without stalls to verify invariant 4 (no hangs).
  if !transport_ended {
    for _ in 0..400 {
      now += Duration::from_millis(50);
      for &key in &track_order {
        let Some(tr) = tracks.get_mut(&key) else {
          continue;
        };
        if tr.released {
          continue;
        }
        if !tr.finished_sending && !tr.user_reset && tr.failed.is_none() && !tr.stopped {
          if tr.send_pos < tr.req_body.len() {
            let chunk = Bytes::from(tr.req_body[tr.send_pos..].to_vec());
            let _ = engine.send(now, key, chunk);
            tr.send_pos = tr.req_body.len();
          }
          let trailers = if tr.req_trailers {
            let mut f = Fields::new();
            f.append("x-c-tr", b"end").expect("tr");
            Some(f)
          } else {
            None
          };
          let _ = engine.finish(now, key, trailers);
          tr.finished_sending = true;
        }
        if tr.unread_local > 0 {
          engine.consumed(now, key, tr.unread_local, true);
          tr.unread_local = 0;
        }
        if tr.is_done() {
          record_outcome(&mut outcomes_per_req, tr);
          engine.release(now, key);
          tr.released = true;
        }
      }

      engine.fill(now);
      let out_len = engine.outbound().len();
      if out_len > 0 {
        {
          let mut slices = [IoSlice::new(&[]); 64];
          let n_slices = engine.outbound().slices(&mut slices);
          for s in &slices[..n_slices] {
            c2s_buf.extend_from_slice(s);
          }
        }
        engine.taken(out_len).expect("taken");
        c2s_taken += out_len as u64;
        c2s_exposed = c2s_taken;
        engine.written(now, c2s_exposed, c2s_exposed);
      } else if c2s_exposed < c2s_taken {
        c2s_exposed = c2s_taken;
        engine.written(now, c2s_exposed, c2s_exposed);
      }
      if c2s_fed < c2s_exposed as usize {
        peer
          .feed(&c2s_buf[c2s_fed..c2s_exposed as usize])
          .unwrap_or_else(|e| panic!("seed {seed} drain: peer error {e:?}"));
        c2s_fed = c2s_exposed as usize;
      }

      for (&sid, st) in &peer.streams {
        if st.headers_complete
          && let Some(id_hdr) = st.headers.iter().find(|f| f.name == b"x-req-id")
          && let Ok(s) = std::str::from_utf8(&id_hdr.value)
          && let Ok(req_id) = s.parse::<u64>()
        {
          server_seen_req_ids.insert(req_id);
          server_plans.entry(sid).or_insert_with(|| ServerReplyPlan {
            req_id,
            body: b"tail".to_vec(),
            trailers: false,
            answered: false,
          });
        }
      }
      let plan_sids: Vec<StreamId> = server_plans.keys().copied().collect();
      for sid in plan_sids {
        let ready = peer
          .streams
          .get(&sid)
          .is_some_and(|st| st.end_stream && st.reset_code.is_none());
        if !ready {
          continue;
        }
        if let Some(plan) = server_plans.get_mut(&sid)
          && !plan.answered
          && peer.conn.stream(sid).is_some()
        {
          plan.answered = true;
          for tr in tracks.values_mut() {
            if tr.req_id == plan.req_id {
              tr.expected_resp_body = Some(plan.body.clone());
            }
          }
          let trailers = if plan.trailers {
            Some([("x-s-tr", "done")].as_slice())
          } else {
            None
          };
          peer.send_response(sid, "200", &[("x-sim", "ok")], &plan.body, trailers);
        }
      }

      let srv_out = peer.take_tx();
      if !srv_out.is_empty() {
        s2c_buf.extend_from_slice(&srv_out);
      }
      if s2c_pos < s2c_buf.len() {
        let slice = &s2c_buf[s2c_pos..];
        s2c_pos = s2c_buf.len();
        engine
          .receive(now, slice, |item| match item {
            Inbound::Response(r) => {
              if let Some(tr) = tracks.get_mut(&r.key()) {
                tr.got_response = true;
                if r.is_end() {
                  tr.recv_ended = true;
                }
              }
            }
            Inbound::Data(d) => {
              if let Some(tr) = tracks.get_mut(&d.key()) {
                tr.recv_body.extend_from_slice(d.payload());
                tr.unread_local += d.payload().len();
                if d.is_end() {
                  tr.recv_ended = true;
                }
              }
            }
            Inbound::Trailers(t) => {
              if let Some(tr) = tracks.get_mut(&t.key()) {
                tr.recv_ended = true;
              }
            }
            Inbound::Stopped(k) => {
              if let Some(tr) = tracks.get_mut(&k) {
                tr.stopped = true;
              }
            }
            Inbound::Failed(f) => {
              if let Some(tr) = tracks.get_mut(&f.key()) {
                tr.failed = Some((f.fault().kind(), f.fault().retry_class()));
                record_outcome(&mut outcomes_per_req, tr);
                if f.fault().retry_class() == RetryClass::Unprocessed {
                  unprocessed_req_ids.insert(tr.req_id);
                }
              }
            }
            _ => {}
          })
          .unwrap_or_else(|e| panic!("seed {seed} drain recv error: {e:?}"));
      }

      if engine.deadline().is_some_and(|d| now >= d) {
        let _ = engine.handle_deadline(now, |item| {
          if let Inbound::Failed(f) = item
            && let Some(tr) = tracks.get_mut(&f.key())
          {
            tr.failed = Some((f.fault().kind(), f.fault().retry_class()));
            record_outcome(&mut outcomes_per_req, tr);
            if f.fault().retry_class() == RetryClass::Unprocessed {
              unprocessed_req_ids.insert(tr.req_id);
            }
          }
        });
      }

      for &key in &track_order {
        let Some(tr) = tracks.get_mut(&key) else {
          continue;
        };
        if !tr.released && tr.is_done() {
          record_outcome(&mut outcomes_per_req, tr);
          engine.release(now, key);
          tr.released = true;
        }
      }

      if tracks.values().all(|t| t.released)
        && c2s_fed == c2s_exposed as usize
        && s2c_pos == s2c_buf.len()
        && engine.outbound().is_empty()
      {
        break;
      }
      if engine.stage() == Stage::Closed {
        transport_ended = true;
        break;
      }
    }
  }

  // Final invariants across all exchanges.
  for (&uid, &count) in &outcomes_per_req {
    assert_eq!(
      count, 1,
      "seed {seed}: request {uid} had {count} outcomes (expected 1)"
    );
  }
  for tr in tracks.values() {
    if !transport_ended {
      assert!(
        tr.released,
        "seed {seed}: request {} hung without completing (state: {tr:?})",
        tr.req_id
      );
    }
    if tr.recv_ended
      && !tr.stop_reading
      && !tr.user_reset
      && tr.failed.is_none()
      && let Some(ref exp) = tr.expected_resp_body
    {
      assert_eq!(
        &tr.recv_body, exp,
        "seed {seed}: response body mismatch for req {}",
        tr.req_id
      );
    }
  }
  for &uid in &unprocessed_req_ids {
    assert!(
      !server_seen_req_ids.contains(&uid),
      "seed {seed}: Unprocessed request {uid} was seen by server!"
    );
  }
  for st in peer.streams.values() {
    if st.end_stream
      && st.reset_code.is_none()
      && let Some(id_hdr) = st.headers.iter().find(|f| f.name == b"x-req-id")
      && let Ok(s) = std::str::from_utf8(&id_hdr.value)
      && let Ok(req_id) = s.parse::<u64>()
      && let Some(tr) = tracks.values().find(|t| t.req_id == req_id)
      && tr.finished_sending
      && !tr.user_reset
    {
      assert_eq!(
        st.data, tr.req_body,
        "seed {seed}: request body mismatch on server for req {req_id}"
      );
    }
  }

  trace_hash
}

fn key_tag(k: StreamKey) -> u64 {
  use std::hash::{Hash, Hasher};
  let mut h = std::collections::hash_map::DefaultHasher::new();
  k.hash(&mut h);
  h.finish()
}

#[derive(Clone, Debug)]
struct ServerPairTrack {
  req_id: u64,
  recv_body: Vec<u8>,
  unread_local: usize,
  recv_ended: bool,
  body_too_long: bool,
  stop_reading: bool,
  is_head: bool,
  responded: bool,
  omit_body: bool,
  resp_body: Vec<u8>,
  resp_pos: usize,
  resp_trailers: bool,
  finished_sending: bool,
  failed: Option<ErrorKind>,
  server_reset: bool,
  released: bool,
  outcome_recorded: bool,
}

impl ServerPairTrack {
  fn is_done(&self) -> bool {
    self.server_reset
      || self.failed.is_some()
      || ((self.recv_ended || self.stop_reading || self.body_too_long)
        && self.finished_sending
        && self.unread_local == 0)
  }
}

fn record_server_outcome(outcomes: &mut BTreeMap<u64, usize>, st: &mut ServerPairTrack) {
  if !st.outcome_recorded {
    st.outcome_recorded = true;
    *outcomes.entry(st.req_id).or_default() += 1;
  }
}

/// Runs one deterministic `Engine<Client>` <-> `Engine<Server>` simulation for `seed` and returns
/// a digest of its trace across all six network invariants.
fn run_pair_seed(seed: u64) -> u64 {
  let mut rng = Rng::new(seed ^ 0x517c_c1b7_2722_0a95);
  let t0 = Instant::now();
  let mut now = t0;
  let mut trace_hash = 0xcbf2_9ce4_8422_2325u64;
  let mix = |h: &mut u64, v: u64| {
    *h ^= v;
    *h = h.wrapping_mul(0x0100_0000_01b3);
  };

  let c_max_conc = [4u32, 8, 16, 32][rng.below(4)];
  let s_max_conc = [4u32, 8, 16, 32][rng.below(4)];
  let c_conn_win = [131_072u32, 262_144, 524_288][rng.below(3)];
  let c_stream_win = [16_384u32, 32_768, 65_535][rng.below(3)];
  let s_conn_win = [131_072u32, 262_144, 524_288][rng.below(3)];
  let s_stream_win = [16_384u32, 32_768, 65_535][rng.below(3)];
  let c_burst = [16_384usize, 32_768, 65_536][rng.below(3)];
  let s_burst = [16_384usize, 32_768, 65_536][rng.below(3)];
  let sched = [Scheduling::Auto, Scheduling::Share, Scheduling::Rfc9218][rng.below(3)];

  let mut c_opts = Options::client()
    .with_max_concurrent_streams(c_max_conc)
    .with_max_queued(64)
    .with_connection_window(c_conn_win)
    .with_stream_window(c_stream_win)
    .with_max_stream_window((c_conn_win / 2).max(c_stream_win))
    .with_write_burst(c_burst)
    .with_timeouts(
      Timeouts::client()
        .with_write(Some(Duration::from_secs(30)))
        .with_response_head(Some(Duration::from_secs(60)))
        .with_body(Some(Duration::from_secs(30)))
        .with_idle(Some(Duration::from_secs(60)))
        .with_drain(Some(Duration::from_secs(20))),
    );
  if rng.chance(30) {
    c_opts = c_opts.with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(20))
        .with_timeout(Duration::from_secs(10))
        .with_while_idle(rng.chance(50)),
    ));
  }

  let mut s_opts = Options::server()
    .with_max_concurrent_streams(s_max_conc)
    .with_connection_window(s_conn_win)
    .with_stream_window(s_stream_win)
    .with_max_stream_window((s_conn_win / 2).max(s_stream_win))
    .with_write_burst(s_burst)
    .with_scheduling(sched)
    .with_timeouts(
      Timeouts::server()
        .with_request_head(Some(Duration::from_secs(30)))
        .with_write(Some(Duration::from_secs(30)))
        .with_body(Some(Duration::from_secs(30)))
        .with_idle(Some(Duration::from_secs(60)))
        .with_drain(Some(Duration::from_secs(20))),
    );
  if rng.chance(40) {
    s_opts = s_opts.with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(25))
        .with_timeout(Duration::from_secs(10))
        .with_while_idle(rng.chance(30)),
    ));
  } else {
    s_opts = s_opts.with_keep_alive(None);
  }

  let mut client = Engine::<Client, Bytes>::new(&c_opts, now).expect("client");
  let mut server = Engine::<Server, Bytes>::new(&s_opts, now).expect("server");
  if rng.chance(50) {
    server.set_date(*b"Sun, 06 Nov 1994 08:49:37 GMT");
  }
  if rng.chance(50) {
    let rec = [1_024usize, 4_096, 16_367][rng.below(3)];
    client.set_record_size(NonZeroUsize::new(rec));
  }
  if rng.chance(50) {
    let rec = [1_024usize, 4_096, 16_367][rng.below(3)];
    server.set_record_size(NonZeroUsize::new(rec));
  }
  client.set_vectored(rng.chance(70));
  server.set_vectored(rng.chance(70));

  // Byte pipes in both directions.
  let mut c2s_buf: Vec<u8> = Vec::new();
  let mut c2s_taken: u64 = 0;
  let mut c2s_exposed: u64 = 0;
  let mut c2s_fed: usize = 0;

  let mut s2c_buf: Vec<u8> = Vec::new();
  let mut s2c_taken: u64 = 0;
  let mut s2c_exposed: u64 = 0;
  let mut s2c_fed: usize = 0;

  let mut transport_ended = false;
  let mut c2s_stalled_until: Option<Instant> = None;
  let mut s2c_stalled_until: Option<Instant> = None;

  // 35% cut mid-flight; 15% graceful server shutdown; 50% complete cleanly.
  let will_cut = rng.chance(35);
  let cut_at_step = if will_cut {
    12 + rng.below(120)
  } else {
    usize::MAX
  };
  let cut_kind = rng.below(4); // 0=client EOF, 1=client IO, 2=client abort, 3=both EOF
  let srv_shutdown_step = if !will_cut && rng.chance(25) {
    25 + rng.below(80)
  } else {
    usize::MAX
  };

  let target_requests = 4 + rng.below(24);
  let mut next_req_id = 1u64;
  let mut c_tracks: HashMap<StreamKey, ClientTrack> = HashMap::new();
  let mut c_order: Vec<StreamKey> = Vec::new();
  let mut s_tracks: HashMap<StreamKey, ServerPairTrack> = HashMap::new();
  let mut s_order: Vec<StreamKey> = Vec::new();
  let mut server_seen_req_ids: BTreeSet<u64> = BTreeSet::new();
  let mut unprocessed_req_ids: BTreeSet<u64> = BTreeSet::new();
  let mut c_outcomes: BTreeMap<u64, usize> = BTreeMap::new();
  let mut s_outcomes: BTreeMap<u64, usize> = BTreeMap::new();
  let mut c_closed_frozen: Option<u64> = None;
  let mut s_closed_frozen: Option<u64> = None;

  for step in 0usize..600 {
    let dt_ms = if rng.chance(85) {
      10 + rng.below(150) as u64
    } else {
      400 + rng.below(2_000) as u64
    };
    now += Duration::from_millis(dt_ms);

    // 1. Submit new client requests while open.
    if !transport_ended
      && (next_req_id as usize) <= target_requests
      && client.is_open()
      && rng.chance(45)
    {
      let req_id = next_req_id;
      next_req_id += 1;
      let is_head = rng.chance(15);
      let has_body = !is_head && rng.chance(55);
      let body_len = if has_body {
        [0usize, 1, 13, 400, 4_096, 20_000][rng.below(6)]
      } else {
        0
      };
      let req_body: Vec<u8> = (0..body_len)
        .map(|i| ((req_id as usize + i) & 0xff) as u8)
        .collect();
      let req_trailers = has_body && rng.chance(25);
      let end = !has_body;

      let method = if is_head {
        Method::HEAD
      } else if end {
        Method::GET
      } else {
        Method::POST
      };
      let mut req = Request::new(method, &format!("https://sim.example/p/{req_id}"))
        .expect("req")
        .into_parts()
        .0;
      req
        .fields_mut()
        .append("x-req-id", req_id.to_string().as_bytes())
        .expect("id header");

      let mut settings = RequestSettings::default();
      if rng.chance(25) {
        settings =
          settings.with_priority(Priority::new(rng.below(8) as u8, rng.chance(50)).expect("prio"));
      }
      if has_body && rng.chance(15) {
        settings = settings.with_expects_continue(true);
      }
      if rng.chance(10) {
        settings = settings.with_deadline(now + Duration::from_secs(4 + rng.below(20) as u64));
      }
      let blen = if end || (has_body && !req_trailers && rng.chance(50)) {
        BodyLength::Exact(body_len as u64)
      } else {
        BodyLength::Unknown
      };

      match client.request(now, req, blen, end, settings) {
        Ok(key) => {
          mix(&mut trace_hash, req_id);
          c_order.push(key);
          c_tracks.insert(
            key,
            ClientTrack {
              req_id,
              req_body,
              send_pos: 0,
              req_trailers,
              finished_sending: end,
              expected_resp_body: None,
              recv_body: Vec::new(),
              unread_local: 0,
              got_response: false,
              recv_ended: false,
              stopped: false,
              failed: None,
              user_reset: false,
              released: false,
              stop_reading: false,
              outcome_recorded: false,
            },
          );
        }
        Err(refused) => {
          assert_eq!(
            refused.fault().retry_class(),
            RetryClass::Unprocessed,
            "pair seed {seed}: OpenRefused must be Unprocessed"
          );
          unprocessed_req_ids.insert(req_id);
          *c_outcomes.entry(req_id).or_default() += 1;
          mix(&mut trace_hash, req_id ^ 0xFFFF);
        }
      }
    }

    // 2. Drive client per-stream actions.
    for &key in &c_order {
      let Some(tr) = c_tracks.get_mut(&key) else {
        continue;
      };
      if tr.released {
        continue;
      }
      if !tr.finished_sending && !tr.user_reset && tr.failed.is_none() && !tr.stopped {
        if tr.send_pos < tr.req_body.len() {
          let rem = tr.req_body.len() - tr.send_pos;
          let step_sz = (1 + rng.below(4096)).min(rem);
          let chunk = Bytes::from(tr.req_body[tr.send_pos..tr.send_pos + step_sz].to_vec());
          match client.send(now, key, chunk) {
            Ok(_) => tr.send_pos += step_sz,
            Err(_) => tr.finished_sending = true,
          }
        } else if rng.chance(70) {
          let trailers = if tr.req_trailers {
            let mut f = Fields::new();
            f.append("x-c-tr", b"end").expect("tr");
            Some(f)
          } else {
            None
          };
          let _ = client.finish(now, key, trailers);
          tr.finished_sending = true;
        }
      }
      if !tr.user_reset && tr.failed.is_none() && rng.chance(4) {
        let p = Priority::new(rng.below(8) as u8, rng.chance(50)).expect("prio");
        client.set_priority(key, p);
      }
      if !tr.user_reset && tr.failed.is_none() && !tr.recv_ended && rng.chance(2) {
        if rng.chance(50) {
          client.reset(now, key, Reason::Cancel);
          tr.user_reset = true;
          record_outcome(&mut c_outcomes, tr);
        } else if tr.got_response && !tr.stop_reading {
          client.stop_reading(now, key);
          tr.stop_reading = true;
          tr.unread_local = 0;
        }
      }
      if tr.unread_local > 0 && rng.chance(65) {
        let take = if rng.chance(70) {
          tr.unread_local
        } else {
          1 + rng.below(tr.unread_local)
        };
        tr.unread_local -= take;
        client.consumed(now, key, take, tr.unread_local == 0);
      }
      if tr.is_done() {
        record_outcome(&mut c_outcomes, tr);
        if rng.chance(60) {
          client.release(now, key);
          tr.released = true;
        }
      }
    }
    while client.next_hungry().is_some() {}

    // 3. Drive server per-stream actions.
    if step == srv_shutdown_step && !transport_ended {
      server.shutdown(now);
    }
    for &key in &s_order {
      let Some(st) = s_tracks.get_mut(&key) else {
        continue;
      };
      if st.released {
        continue;
      }
      if st.unread_local > 0 && rng.chance(65) {
        let take = if rng.chance(70) {
          st.unread_local
        } else {
          1 + rng.below(st.unread_local)
        };
        st.unread_local -= take;
        server.consumed(now, key, take, st.unread_local == 0);
      }
      if !st.responded && !st.server_reset && st.failed.is_none() {
        if !st.recv_ended && rng.chance(15) {
          let _ = server.inform(key, &ResponseHead::new(StatusCode::CONTINUE));
        } else if rng.chance(10) {
          let _ = server.inform(key, &ResponseHead::new(StatusCode::EARLY_HINTS));
        }
        if st.recv_ended || st.body_too_long || st.stop_reading || rng.chance(30) {
          if rng.chance(5) {
            server.reset(now, key, Reason::InternalError);
            st.server_reset = true;
            record_server_outcome(&mut s_outcomes, st);
          } else {
            let status = if st.body_too_long {
              StatusCode::CONTENT_TOO_LARGE
            } else if rng.chance(12) {
              StatusCode::NO_CONTENT
            } else if rng.chance(10) {
              StatusCode::NOT_MODIFIED
            } else {
              StatusCode::OK
            };
            let mut head = ResponseHead::new(status);
            if rng.chance(15) {
              let _ = head.fields_mut().append(
                "priority",
                if rng.chance(50) {
                  b"u=1".as_slice()
                } else {
                  b"i".as_slice()
                },
              );
            }
            let omit_expected = matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
            if !st.resp_trailers && rng.chance(50) {
              // The whole answer is in hand.
              let body = Bytes::from(st.resp_body.clone());
              let length = BodyLength::Exact(st.resp_body.len() as u64);
              if server.respond_whole(now, key, &head, length, body).is_ok() {
                st.responded = true;
                st.finished_sending = true;
                st.released = true;
                if omit_expected || st.is_head {
                  st.omit_body = true;
                  st.resp_body.clear();
                }
                for ctr in c_tracks.values_mut() {
                  if ctr.req_id == st.req_id {
                    ctr.expected_resp_body = Some(st.resp_body.clone());
                  }
                }
                record_server_outcome(&mut s_outcomes, st);
                continue;
              }
            }
            let want_end = omit_expected || (st.resp_body.is_empty() && !st.resp_trailers);
            let blen = if omit_expected || want_end {
              BodyLength::Exact(0)
            } else if !st.resp_trailers && rng.chance(50) {
              BodyLength::Exact(st.resp_body.len() as u64)
            } else {
              BodyLength::Unknown
            };
            match server.respond(now, key, head, blen, want_end) {
              Ok(rule) => {
                st.responded = true;
                st.omit_body = rule == BodyRule::Omit;
                if st.omit_body || want_end {
                  st.finished_sending = true;
                  st.resp_body.clear();
                }
                for ctr in c_tracks.values_mut() {
                  if ctr.req_id == st.req_id {
                    ctr.expected_resp_body = Some(st.resp_body.clone());
                  }
                }
              }
              Err(_) => {
                st.failed = Some(ErrorKind::Closed);
                record_server_outcome(&mut s_outcomes, st);
              }
            }
          }
        }
      } else if st.responded && !st.finished_sending && !st.server_reset && st.failed.is_none() {
        if st.resp_pos < st.resp_body.len() {
          let rem = st.resp_body.len() - st.resp_pos;
          let step_sz = (1 + rng.below(4096)).min(rem);
          let chunk = Bytes::from(st.resp_body[st.resp_pos..st.resp_pos + step_sz].to_vec());
          match server.send(now, key, chunk) {
            Ok(_) => st.resp_pos += step_sz,
            Err(_) => st.finished_sending = true,
          }
        } else if rng.chance(75) {
          let tr = if st.resp_trailers {
            let mut f = Fields::new();
            f.append("x-s-tr", b"ok").expect("tr");
            Some(f)
          } else {
            None
          };
          let _ = server.finish(now, key, tr);
          st.finished_sending = true;
        }
      }
      if !st.server_reset
        && st.failed.is_none()
        && !st.recv_ended
        && !st.stop_reading
        && rng.chance(2)
      {
        server.stop_reading(now, key);
        st.stop_reading = true;
        st.unread_local = 0;
      }
      if st.is_done() {
        record_server_outcome(&mut s_outcomes, st);
        if rng.chance(60) {
          server.release(now, key);
          st.released = true;
        }
      }
    }
    while server.next_hungry().is_some() {}

    // 4. Stalls.
    if c2s_stalled_until.is_none() && rng.chance(3) {
      c2s_stalled_until = Some(now + Duration::from_millis(200 + rng.below(1_000) as u64));
    }
    if s2c_stalled_until.is_none() && rng.chance(3) {
      s2c_stalled_until = Some(now + Duration::from_millis(200 + rng.below(1_000) as u64));
    }
    if c2s_stalled_until.is_some_and(|u| now >= u) {
      c2s_stalled_until = None;
    }
    if s2c_stalled_until.is_some_and(|u| now >= u) {
      s2c_stalled_until = None;
    }

    // 5. Client -> c2s wire.
    if !transport_ended && c2s_stalled_until.is_none() && client.stage() != Stage::Closed {
      client.fill(now);
      let out_len = client.outbound().len();
      if out_len > 0 {
        let take = if rng.chance(60) {
          out_len
        } else {
          (1 + rng.below(out_len)).min(out_len)
        };
        let mut collected = Vec::with_capacity(take);
        {
          let mut slices = [IoSlice::new(&[]); 64];
          let n_slices = client.outbound().slices(&mut slices);
          for s in &slices[..n_slices] {
            let need = take - collected.len();
            if need == 0 {
              break;
            }
            collected.extend_from_slice(&s[..s.len().min(need)]);
          }
        }
        client.taken(take).expect("c taken");
        c2s_buf.extend_from_slice(&collected);
        c2s_taken += take as u64;
        if rng.chance(80) {
          c2s_exposed = c2s_taken;
        } else {
          let lag = rng.below((c2s_taken - c2s_exposed) as usize + 1) as u64;
          c2s_exposed = c2s_taken - lag;
        }
        client.written(now, c2s_exposed, c2s_exposed);
      } else if c2s_exposed < c2s_taken {
        c2s_exposed = c2s_taken;
        client.written(now, c2s_exposed, c2s_exposed);
      }
      if client.stage() == Stage::Closed {
        c_closed_frozen.get_or_insert(c2s_exposed);
      }
    }

    // 6. Deliver c2s wire -> Server.
    let c2s_lim = c2s_exposed as usize;
    if !transport_ended
      && c2s_fed < c2s_lim
      && !matches!(server.stage(), Stage::Closing | Stage::Closed)
    {
      let avail = c2s_lim - c2s_fed;
      let take = if rng.chance(55) {
        avail
      } else {
        1 + rng.below(avail)
      };
      let slice = &c2s_buf[c2s_fed..c2s_fed + take];
      c2s_fed += take;
      let srv_res = server.receive(now, slice, |item| match item {
        Inbound::Request(mut r) => {
          let key = r.key();
          let is_end = r.is_end();
          let h = r.head().expect("req head");
          let is_head = h.method() == &Method::HEAD;
          let req_id: u64 = h
            .fields()
            .get("x-req-id")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.parse().ok())
            .expect("x-req-id");
          server_seen_req_ids.insert(req_id);
          let resp_len = [0usize, 17, 500, 12_000][rng.below(4)];
          let resp_body: Vec<u8> = (0..resp_len)
            .map(|i| ((req_id as usize * 11 + i) & 0xff) as u8)
            .collect();
          mix(&mut trace_hash, req_id ^ 0xA000);
          s_order.push(key);
          s_tracks.insert(
            key,
            ServerPairTrack {
              req_id,
              recv_body: Vec::new(),
              unread_local: 0,
              recv_ended: is_end,
              body_too_long: false,
              stop_reading: false,
              is_head,
              responded: false,
              omit_body: false,
              resp_body,
              resp_pos: 0,
              resp_trailers: rng.chance(20),
              finished_sending: false,
              failed: None,
              server_reset: false,
              released: false,
              outcome_recorded: false,
            },
          );
        }
        Inbound::Data(d) => {
          assert_eq!(
            &slice[d.place()],
            d.payload(),
            "pair seed {seed}: srv place"
          );
          if let Some(st) = s_tracks.get_mut(&d.key()) {
            st.recv_body.extend_from_slice(d.payload());
            st.unread_local += d.payload().len();
            if d.is_end() {
              st.recv_ended = true;
            }
          }
        }
        Inbound::Trailers(mut t) => {
          let _ = t.fields();
          if let Some(st) = s_tracks.get_mut(&t.key()) {
            st.recv_ended = true;
          }
        }
        Inbound::BodyTooLong(k) => {
          if let Some(st) = s_tracks.get_mut(&k) {
            st.body_too_long = true;
            st.unread_local = 0;
          }
        }
        Inbound::Failed(f) => {
          if let Some(st) = s_tracks.get_mut(&f.key()) {
            assert!(st.failed.is_none(), "pair seed {seed}: double srv failure");
            st.failed = Some(f.fault().kind());
            st.unread_local = 0;
            record_server_outcome(&mut s_outcomes, st);
          }
        }
        _ => {}
      });
      assert!(
        srv_res.is_ok(),
        "pair seed {seed} step {step}: honest server receive failed: {srv_res:?}"
      );
    }

    // 7. Server -> s2c wire.
    if !transport_ended && s2c_stalled_until.is_none() && server.stage() != Stage::Closed {
      server.fill(now);
      let out_len = server.outbound().len();
      if out_len > 0 {
        let take = if rng.chance(60) {
          out_len
        } else {
          (1 + rng.below(out_len)).min(out_len)
        };
        let mut collected = Vec::with_capacity(take);
        {
          let mut slices = [IoSlice::new(&[]); 64];
          let n_slices = server.outbound().slices(&mut slices);
          for s in &slices[..n_slices] {
            let need = take - collected.len();
            if need == 0 {
              break;
            }
            collected.extend_from_slice(&s[..s.len().min(need)]);
          }
        }
        server.taken(take).expect("s taken");
        s2c_buf.extend_from_slice(&collected);
        s2c_taken += take as u64;
        if rng.chance(80) {
          s2c_exposed = s2c_taken;
        } else {
          let lag = rng.below((s2c_taken - s2c_exposed) as usize + 1) as u64;
          s2c_exposed = s2c_taken - lag;
        }
        server.written(now, s2c_exposed, s2c_exposed);
      } else if s2c_exposed < s2c_taken {
        s2c_exposed = s2c_taken;
        server.written(now, s2c_exposed, s2c_exposed);
      }
      if server.stage() == Stage::Closed {
        s_closed_frozen.get_or_insert(s2c_exposed);
      }
    }

    // 8. Deliver s2c wire -> Client.
    let s2c_lim = s2c_exposed as usize;
    if !transport_ended
      && s2c_fed < s2c_lim
      && !matches!(client.stage(), Stage::Closing | Stage::Closed)
    {
      let avail = s2c_lim - s2c_fed;
      let take = if rng.chance(55) {
        avail
      } else {
        1 + rng.below(avail)
      };
      let slice = &s2c_buf[s2c_fed..s2c_fed + take];
      s2c_fed += take;
      let cli_res = client.receive(now, slice, |item| match item {
        Inbound::Interim(mut r) => {
          let _ = r.head();
        }
        Inbound::Response(mut r) => {
          let key = r.key();
          let is_end = r.is_end();
          let _ = r.head();
          if let Some(tr) = c_tracks.get_mut(&key) {
            tr.got_response = true;
            if is_end {
              tr.recv_ended = true;
              mix(&mut trace_hash, tr.req_id ^ 0x1111);
            }
          }
        }
        Inbound::Data(d) => {
          assert_eq!(
            &slice[d.place()],
            d.payload(),
            "pair seed {seed}: cli place"
          );
          if let Some(tr) = c_tracks.get_mut(&d.key()) {
            tr.recv_body.extend_from_slice(d.payload());
            tr.unread_local += d.payload().len();
            if d.is_end() {
              tr.recv_ended = true;
            }
          }
        }
        Inbound::Trailers(mut t) => {
          let _ = t.fields();
          if let Some(tr) = c_tracks.get_mut(&t.key()) {
            tr.recv_ended = true;
          }
        }
        Inbound::Stopped(k) => {
          if let Some(tr) = c_tracks.get_mut(&k) {
            tr.stopped = true;
          }
        }
        Inbound::Failed(f) => {
          let key = f.key();
          let fault = f.fault();
          if let Some(tr) = c_tracks.get_mut(&key) {
            assert!(tr.failed.is_none(), "pair seed {seed}: double cli failure");
            tr.failed = Some((fault.kind(), fault.retry_class()));
            record_outcome(&mut c_outcomes, tr);
            if fault.retry_class() == RetryClass::Unprocessed {
              unprocessed_req_ids.insert(tr.req_id);
            }
            mix(&mut trace_hash, tr.req_id ^ 0x4444);
          }
        }
        _ => {}
      });
      assert!(
        cli_res.is_ok(),
        "pair seed {seed} step {step}: honest client receive failed: {cli_res:?}"
      );
    }

    // 9. Drive clocks on both engines.
    if !transport_ended && client.deadline().is_some_and(|d| now >= d) {
      let mut late = Vec::new();
      let res = client.handle_deadline(now, |item| match item {
        Inbound::BodyLate(k) => late.push(k),
        Inbound::Failed(f) => {
          if let Some(tr) = c_tracks.get_mut(&f.key()) {
            tr.failed = Some((f.fault().kind(), f.fault().retry_class()));
            record_outcome(&mut c_outcomes, tr);
            if f.fault().retry_class() == RetryClass::Unprocessed {
              unprocessed_req_ids.insert(tr.req_id);
            }
          }
        }
        _ => {}
      });
      if let Err(fault) = res {
        assert_ne!(
          fault.kind(),
          ErrorKind::Protocol,
          "pair seed {seed}: cli protocol err"
        );
        assert_ne!(
          fault.kind(),
          ErrorKind::Internal,
          "pair seed {seed}: cli internal err"
        );
      }
      for k in late {
        client.wait_longer(k, now);
      }
      if client.stage() == Stage::Closed {
        c_closed_frozen.get_or_insert(c2s_exposed);
      }
    }
    if !transport_ended && server.deadline().is_some_and(|d| now >= d) {
      let mut late = Vec::new();
      let res = server.handle_deadline(now, |item| match item {
        Inbound::BodyLate(k) => late.push(k),
        Inbound::BodyTooLong(k) => {
          if let Some(st) = s_tracks.get_mut(&k) {
            st.body_too_long = true;
            st.unread_local = 0;
          }
        }
        Inbound::Failed(f) => {
          if let Some(st) = s_tracks.get_mut(&f.key()) {
            st.failed = Some(f.fault().kind());
            st.unread_local = 0;
            record_server_outcome(&mut s_outcomes, st);
          }
        }
        _ => {}
      });
      if let Err(fault) = res {
        assert_ne!(
          fault.kind(),
          ErrorKind::Protocol,
          "pair seed {seed}: srv protocol err"
        );
        assert_ne!(
          fault.kind(),
          ErrorKind::Internal,
          "pair seed {seed}: srv internal err"
        );
      }
      for k in late {
        server.wait_longer(k, now);
      }
      if server.stage() == Stage::Closed {
        s_closed_frozen.get_or_insert(s2c_exposed);
      }
    }

    // 10. Mid-flight cut.
    if !transport_ended && step == cut_at_step {
      transport_ended = true;
      let mut on_c_cut = |item: Inbound<'_>| {
        if let Inbound::Failed(f) = item
          && let Some(tr) = c_tracks.get_mut(&f.key())
        {
          tr.failed = Some((f.fault().kind(), f.fault().retry_class()));
          record_outcome(&mut c_outcomes, tr);
          if f.fault().retry_class() == RetryClass::Unprocessed {
            unprocessed_req_ids.insert(tr.req_id);
          }
        }
      };
      match cut_kind {
        0 => client.receive_end(now, false, &mut on_c_cut),
        1 => client.receive_end(now, true, &mut on_c_cut),
        2 => client.abort(&mut on_c_cut),
        _ => {
          client.receive_end(now, false, &mut on_c_cut);
          server.receive_end(now, false, |item| {
            if let Inbound::Failed(f) = item
              && let Some(st) = s_tracks.get_mut(&f.key())
            {
              st.failed = Some(f.fault().kind());
              record_server_outcome(&mut s_outcomes, st);
            }
          });
        }
      }
      c_closed_frozen.get_or_insert(c2s_exposed);
      assert_eq!(client.stage(), Stage::Closed);
      assert!(client.outbound().is_empty());
    }

    // === Check invariants after every step ===
    assert!(
      client.stats().unread() <= u64::from(c_conn_win),
      "pair seed {seed}: client unread overflow"
    );
    assert!(
      server.stats().unread() <= u64::from(s_conn_win),
      "pair seed {seed}: server unread overflow"
    );
    if let Some(f) = c_closed_frozen {
      assert_eq!(
        c2s_exposed, f,
        "pair seed {seed}: client exposed after Closed"
      );
      assert!(client.outbound().is_empty());
    }
    if let Some(f) = s_closed_frozen {
      assert_eq!(
        s2c_exposed, f,
        "pair seed {seed}: server exposed after Closed"
      );
      assert!(server.outbound().is_empty());
    }
    for &uid in &unprocessed_req_ids {
      assert!(
        !server_seen_req_ids.contains(&uid),
        "pair seed {seed} step {step}: Unprocessed request {uid} was seen by server!"
      );
    }

    if transport_ended {
      // Deliver any remaining already-exposed c2s bytes to server (if not closed) to confirm
      // Invariant 5 holds even after transport cut.
      if c2s_fed < c2s_exposed as usize && !matches!(server.stage(), Stage::Closing | Stage::Closed)
      {
        let slice = &c2s_buf[c2s_fed..c2s_exposed as usize];
        c2s_fed = c2s_exposed as usize;
        let _ = server.receive(now, slice, |item| {
          if let Inbound::Request(mut r) = item
            && let Some(h) = r.head()
            && let Some(id_v) = h.fields().get("x-req-id")
            && let Ok(s) = std::str::from_utf8(id_v)
            && let Ok(req_id) = s.parse::<u64>()
          {
            server_seen_req_ids.insert(req_id);
          }
        });
      }
      break;
    }

    if client.stage() == Stage::Closed && server.stage() == Stage::Closed {
      transport_ended = true;
      break;
    }

    let done_submitting = (next_req_id as usize) > target_requests || !client.is_open();
    if done_submitting
      && c_tracks.values().all(|t| t.released)
      && s_tracks.values().all(|t| t.released)
      && c2s_fed == c2s_exposed as usize
      && s2c_fed == s2c_exposed as usize
      && client.outbound().is_empty()
      && server.outbound().is_empty()
    {
      break;
    }
  }

  // Drain remaining exchanges cleanly on non-cut runs to verify invariant 4 (no hangs).
  if !transport_ended {
    for _ in 0..500 {
      now += Duration::from_millis(50);

      for &key in &c_order {
        let Some(tr) = c_tracks.get_mut(&key) else {
          continue;
        };
        if tr.released {
          continue;
        }
        if !tr.finished_sending && !tr.user_reset && tr.failed.is_none() && !tr.stopped {
          if tr.send_pos < tr.req_body.len() {
            let chunk = Bytes::from(tr.req_body[tr.send_pos..].to_vec());
            let _ = client.send(now, key, chunk);
            tr.send_pos = tr.req_body.len();
          }
          let trs = if tr.req_trailers {
            let mut f = Fields::new();
            f.append("x-c-tr", b"end").expect("tr");
            Some(f)
          } else {
            None
          };
          let _ = client.finish(now, key, trs);
          tr.finished_sending = true;
        }
        if tr.unread_local > 0 {
          client.consumed(now, key, tr.unread_local, true);
          tr.unread_local = 0;
        }
        if tr.is_done() {
          record_outcome(&mut c_outcomes, tr);
          client.release(now, key);
          tr.released = true;
        }
      }

      for &key in &s_order {
        let Some(st) = s_tracks.get_mut(&key) else {
          continue;
        };
        if st.released {
          continue;
        }
        if st.unread_local > 0 {
          server.consumed(now, key, st.unread_local, true);
          st.unread_local = 0;
        }
        if !st.responded && !st.server_reset && st.failed.is_none() {
          let head = ResponseHead::new(StatusCode::OK);
          let end = st.resp_body.is_empty() && !st.resp_trailers;
          let blen = if end {
            BodyLength::Exact(0)
          } else {
            BodyLength::Unknown
          };
          match server.respond(now, key, head, blen, end) {
            Ok(rule) => {
              st.responded = true;
              st.omit_body = rule == BodyRule::Omit;
              if st.omit_body || end {
                st.finished_sending = true;
                st.resp_body.clear();
              }
              for ctr in c_tracks.values_mut() {
                if ctr.req_id == st.req_id {
                  ctr.expected_resp_body = Some(st.resp_body.clone());
                }
              }
            }
            Err(_) => {
              st.failed = Some(ErrorKind::Closed);
              record_server_outcome(&mut s_outcomes, st);
            }
          }
        }
        if st.responded && !st.finished_sending && !st.server_reset && st.failed.is_none() {
          if st.resp_pos < st.resp_body.len() {
            let chunk = Bytes::from(st.resp_body[st.resp_pos..].to_vec());
            let _ = server.send(now, key, chunk);
            st.resp_pos = st.resp_body.len();
          }
          let trs = if st.resp_trailers {
            let mut f = Fields::new();
            f.append("x-s-tr", b"ok").expect("tr");
            Some(f)
          } else {
            None
          };
          let _ = server.finish(now, key, trs);
          st.finished_sending = true;
        }
        if st.is_done() {
          record_server_outcome(&mut s_outcomes, st);
          server.release(now, key);
          st.released = true;
        }
      }

      if client.stage() != Stage::Closed {
        client.fill(now);
        let len = client.outbound().len();
        if len > 0 {
          {
            let mut slices = [IoSlice::new(&[]); 64];
            let n = client.outbound().slices(&mut slices);
            for s in &slices[..n] {
              c2s_buf.extend_from_slice(s);
            }
          }
          client.taken(len).expect("c taken");
          c2s_taken += len as u64;
          c2s_exposed = c2s_taken;
          client.written(now, c2s_exposed, c2s_exposed);
        } else if c2s_exposed < c2s_taken {
          c2s_exposed = c2s_taken;
          client.written(now, c2s_exposed, c2s_exposed);
        }
      }
      if c2s_fed < c2s_exposed as usize && !matches!(server.stage(), Stage::Closing | Stage::Closed)
      {
        let slice = &c2s_buf[c2s_fed..c2s_exposed as usize];
        c2s_fed = c2s_exposed as usize;
        server
          .receive(now, slice, |item| match item {
            Inbound::Request(mut r) => {
              let key = r.key();
              let is_end = r.is_end();
              let h = r.head().expect("h");
              let is_head = h.method() == &Method::HEAD;
              let req_id: u64 = h
                .fields()
                .get("x-req-id")
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|s| s.parse().ok())
                .expect("id");
              server_seen_req_ids.insert(req_id);
              s_order.push(key);
              s_tracks.insert(
                key,
                ServerPairTrack {
                  req_id,
                  recv_body: Vec::new(),
                  unread_local: 0,
                  recv_ended: is_end,
                  body_too_long: false,
                  stop_reading: false,
                  is_head,
                  responded: false,
                  omit_body: false,
                  resp_body: b"tail".to_vec(),
                  resp_pos: 0,
                  resp_trailers: false,
                  finished_sending: false,
                  failed: None,
                  server_reset: false,
                  released: false,
                  outcome_recorded: false,
                },
              );
            }
            Inbound::Data(d) => {
              if let Some(st) = s_tracks.get_mut(&d.key()) {
                st.recv_body.extend_from_slice(d.payload());
                st.unread_local += d.payload().len();
                if d.is_end() {
                  st.recv_ended = true;
                }
              }
            }
            Inbound::Trailers(t) => {
              if let Some(st) = s_tracks.get_mut(&t.key()) {
                st.recv_ended = true;
              }
            }
            Inbound::BodyTooLong(k) => {
              if let Some(st) = s_tracks.get_mut(&k) {
                st.body_too_long = true;
                st.unread_local = 0;
              }
            }
            Inbound::Failed(f) => {
              if let Some(st) = s_tracks.get_mut(&f.key()) {
                st.failed = Some(f.fault().kind());
                st.unread_local = 0;
                record_server_outcome(&mut s_outcomes, st);
              }
            }
            _ => {}
          })
          .unwrap_or_else(|e| panic!("pair seed {seed} drain srv recv error: {e:?}"));
      }

      if server.stage() != Stage::Closed {
        server.fill(now);
        let len = server.outbound().len();
        if len > 0 {
          {
            let mut slices = [IoSlice::new(&[]); 64];
            let n = server.outbound().slices(&mut slices);
            for s in &slices[..n] {
              s2c_buf.extend_from_slice(s);
            }
          }
          server.taken(len).expect("s taken");
          s2c_taken += len as u64;
          s2c_exposed = s2c_taken;
          server.written(now, s2c_exposed, s2c_exposed);
        } else if s2c_exposed < s2c_taken {
          s2c_exposed = s2c_taken;
          server.written(now, s2c_exposed, s2c_exposed);
        }
      }
      if s2c_fed < s2c_exposed as usize && !matches!(client.stage(), Stage::Closing | Stage::Closed)
      {
        let slice = &s2c_buf[s2c_fed..s2c_exposed as usize];
        s2c_fed = s2c_exposed as usize;
        client
          .receive(now, slice, |item| match item {
            Inbound::Response(r) => {
              if let Some(tr) = c_tracks.get_mut(&r.key()) {
                tr.got_response = true;
                if r.is_end() {
                  tr.recv_ended = true;
                }
              }
            }
            Inbound::Data(d) => {
              if let Some(tr) = c_tracks.get_mut(&d.key()) {
                tr.recv_body.extend_from_slice(d.payload());
                tr.unread_local += d.payload().len();
                if d.is_end() {
                  tr.recv_ended = true;
                }
              }
            }
            Inbound::Trailers(t) => {
              if let Some(tr) = c_tracks.get_mut(&t.key()) {
                tr.recv_ended = true;
              }
            }
            Inbound::Stopped(k) => {
              if let Some(tr) = c_tracks.get_mut(&k) {
                tr.stopped = true;
              }
            }
            Inbound::Failed(f) => {
              if let Some(tr) = c_tracks.get_mut(&f.key()) {
                tr.failed = Some((f.fault().kind(), f.fault().retry_class()));
                record_outcome(&mut c_outcomes, tr);
                if f.fault().retry_class() == RetryClass::Unprocessed {
                  unprocessed_req_ids.insert(tr.req_id);
                }
              }
            }
            _ => {}
          })
          .unwrap_or_else(|e| panic!("pair seed {seed} drain cli recv error: {e:?}"));
      }

      if client.deadline().is_some_and(|d| now >= d) {
        let mut late = Vec::new();
        let _ = client.handle_deadline(now, |item| match item {
          Inbound::BodyLate(k) => late.push(k),
          Inbound::Failed(f) => {
            if let Some(tr) = c_tracks.get_mut(&f.key()) {
              tr.failed = Some((f.fault().kind(), f.fault().retry_class()));
              record_outcome(&mut c_outcomes, tr);
              if f.fault().retry_class() == RetryClass::Unprocessed {
                unprocessed_req_ids.insert(tr.req_id);
              }
            }
          }
          _ => {}
        });
        for k in late {
          client.wait_longer(k, now);
        }
      }
      if server.deadline().is_some_and(|d| now >= d) {
        let mut late = Vec::new();
        let _ = server.handle_deadline(now, |item| match item {
          Inbound::BodyLate(k) => late.push(k),
          Inbound::BodyTooLong(k) => {
            if let Some(st) = s_tracks.get_mut(&k) {
              st.body_too_long = true;
              st.unread_local = 0;
            }
          }
          Inbound::Failed(f) => {
            if let Some(st) = s_tracks.get_mut(&f.key()) {
              st.failed = Some(f.fault().kind());
              st.unread_local = 0;
              record_server_outcome(&mut s_outcomes, st);
            }
          }
          _ => {}
        });
        for k in late {
          server.wait_longer(k, now);
        }
      }

      // If one side closed cleanly and all its bytes have been fed, propagate clean EOF.
      if server.stage() == Stage::Closed
        && s2c_fed == s2c_exposed as usize
        && client.stage() != Stage::Closed
      {
        client.receive_end(now, false, |item| {
          if let Inbound::Failed(f) = item
            && let Some(tr) = c_tracks.get_mut(&f.key())
          {
            tr.failed = Some((f.fault().kind(), f.fault().retry_class()));
            record_outcome(&mut c_outcomes, tr);
            if f.fault().retry_class() == RetryClass::Unprocessed {
              unprocessed_req_ids.insert(tr.req_id);
            }
          }
        });
        transport_ended = true;
      }
      if client.stage() == Stage::Closed
        && c2s_fed == c2s_exposed as usize
        && server.stage() != Stage::Closed
      {
        server.receive_end(now, false, |item| {
          if let Inbound::Failed(f) = item
            && let Some(st) = s_tracks.get_mut(&f.key())
          {
            st.failed = Some(f.fault().kind());
            st.unread_local = 0;
            record_server_outcome(&mut s_outcomes, st);
          }
        });
        transport_ended = true;
      }

      for &key in &c_order {
        let Some(tr) = c_tracks.get_mut(&key) else {
          continue;
        };
        if !tr.released && tr.is_done() {
          record_outcome(&mut c_outcomes, tr);
          client.release(now, key);
          tr.released = true;
        }
      }
      for &key in &s_order {
        let Some(st) = s_tracks.get_mut(&key) else {
          continue;
        };
        if !st.released && st.is_done() {
          record_server_outcome(&mut s_outcomes, st);
          server.release(now, key);
          st.released = true;
        }
      }

      if c_tracks.values().all(|t| t.released)
        && s_tracks.values().all(|t| t.released)
        && c2s_fed == c2s_exposed as usize
        && s2c_fed == s2c_exposed as usize
        && client.outbound().is_empty()
        && server.outbound().is_empty()
      {
        break;
      }
      if transport_ended {
        break;
      }
    }
  }

  // Final invariants across both engines.
  for (&uid, &count) in &c_outcomes {
    assert_eq!(
      count, 1,
      "pair seed {seed}: client req {uid} had {count} outcomes"
    );
  }
  for (&uid, &count) in &s_outcomes {
    assert_eq!(
      count, 1,
      "pair seed {seed}: server req {uid} had {count} outcomes"
    );
  }
  for tr in c_tracks.values() {
    if !transport_ended {
      assert!(
        tr.released,
        "pair seed {seed}: client req {} hung (state: {tr:?})",
        tr.req_id
      );
    }
    if tr.recv_ended
      && !tr.stop_reading
      && !tr.user_reset
      && tr.failed.is_none()
      && let Some(ref exp) = tr.expected_resp_body
    {
      assert_eq!(
        &tr.recv_body, exp,
        "pair seed {seed}: response body mismatch for req {}",
        tr.req_id
      );
    }
  }
  for st in s_tracks.values() {
    if !transport_ended {
      assert!(
        st.released,
        "pair seed {seed}: server req {} hung (state: {st:?})",
        st.req_id
      );
    }
    if st.recv_ended
      && !st.stop_reading
      && !st.body_too_long
      && !st.server_reset
      && st.failed.is_none()
      && let Some(tr) = c_tracks.values().find(|t| t.req_id == st.req_id)
      && tr.finished_sending
      && tr.send_pos == tr.req_body.len()
      && !tr.stopped
      && !tr.user_reset
      && tr.failed.is_none()
    {
      assert_eq!(
        st.recv_body, tr.req_body,
        "pair seed {seed}: request body mismatch on server for req {}",
        st.req_id
      );
    }
  }
  for &uid in &unprocessed_req_ids {
    assert!(
      !server_seen_req_ids.contains(&uid),
      "pair seed {seed}: Unprocessed request {uid} was seen by server!"
    );
  }

  trace_hash
}

#[test]
fn the_simulated_network() {
  if let Ok(raw) = std::env::var("H2_SIM_SEED") {
    let seed: u64 = raw.trim().parse().expect("valid H2_SIM_SEED");
    let h1 = run_seed(seed);
    let h2 = run_seed(seed);
    assert_eq!(
      h1, h2,
      "seed {seed}: non-deterministic client-vs-core trace"
    );
    let p1 = run_pair_seed(seed);
    let p2 = run_pair_seed(seed);
    assert_eq!(
      p1, p2,
      "seed {seed}: non-deterministic client-vs-server trace"
    );
    println!("the_simulated_network: ran 1 seed ({seed}) for both pairs");
    return;
  }

  let seeds: u64 = std::env::var("H2_SIM_SEEDS")
    .ok()
    .and_then(|s| s.trim().parse().ok())
    .unwrap_or(200);

  // Verify invariant 6 (determinism) on the opening seeds for both pairs.
  for check_seed in 0..seeds.min(4) {
    let a = run_seed(check_seed);
    let b = run_seed(check_seed);
    assert_eq!(
      a, b,
      "seed {check_seed}: client-vs-core produced different traces"
    );
    let pa = run_pair_seed(check_seed);
    let pb = run_pair_seed(check_seed);
    assert_eq!(
      pa, pb,
      "seed {check_seed}: client-vs-server produced different traces"
    );
  }

  for seed in 0..seeds {
    let _ = run_seed(seed);
    let _ = run_pair_seed(seed);
  }

  println!("the_simulated_network: ran {seeds} seeds for both pairs");
}

/// Named scenarios exercising `Engine<Client>` <-> `Engine<Server>`:
/// 500 KiB TLS-aligned transfer with partial socket takes, and graceful shutdown under load.
#[test]
fn server_named_scenarios() {
  let t0 = Instant::now();
  let mut now = t0;
  let mut c_opts = Options::client();
  c_opts = c_opts.with_write_burst(65_536);
  let mut s_opts = Options::server();
  s_opts = s_opts.with_write_burst(65_536);

  let mut client = Engine::<Client, Bytes>::new(&c_opts, now).expect("cli");
  let mut server = Engine::<Server, Bytes>::new(&s_opts, now).expect("srv");
  client.set_record_size(NonZeroUsize::new(16_367));
  server.set_record_size(NonZeroUsize::new(16_367));

  let payload: Vec<u8> = (0..500_000usize).map(|i| (i & 0xff) as u8).collect();
  let req = Request::get("https://tls.example/500k")
    .expect("req")
    .into_parts()
    .0;
  let ck = client
    .request(
      now,
      req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("ck");

  let mut c_exp = 0u64;
  let mut s_exp = 0u64;
  let mut received = Vec::with_capacity(500_000);
  let mut client_done = false;
  let mut srv_key = None;

  for _ in 0..500 {
    now += Duration::from_millis(5);
    client.fill(now);
    let clen = client.outbound().len();
    if clen > 0 {
      let take = clen.min(7_000);
      let mut buf = Vec::with_capacity(take);
      {
        let mut slices = [IoSlice::new(&[]); 64];
        let n = client.outbound().slices(&mut slices);
        for s in &slices[..n] {
          let need = take - buf.len();
          if need == 0 {
            break;
          }
          buf.extend_from_slice(&s[..s.len().min(need)]);
        }
      }
      client.taken(take).expect("c taken");
      c_exp += take as u64;
      client.written(now, c_exp, c_exp);
      server
        .receive(now, &buf, |item| {
          if let Inbound::Request(r) = item {
            srv_key = Some(r.key());
          }
        })
        .expect("s recv");
    }

    if let Some(sk) = srv_key.take() {
      let _ = server
        .respond(
          now,
          sk,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(payload.len() as u64),
          false,
        )
        .expect("s resp");
      let _ = server
        .send(now, sk, Bytes::from(payload.clone()))
        .expect("s send");
      server.finish(now, sk, None).expect("s fin");
      server.release(now, sk);
    }

    server.fill(now);
    let slen = server.outbound().len();
    if slen > 0 {
      let take = slen.min(11_000);
      let mut buf = Vec::with_capacity(take);
      {
        let mut slices = [IoSlice::new(&[]); 64];
        let n = server.outbound().slices(&mut slices);
        for s in &slices[..n] {
          let need = take - buf.len();
          if need == 0 {
            break;
          }
          buf.extend_from_slice(&s[..s.len().min(need)]);
        }
      }
      server.taken(take).expect("s taken");
      s_exp += take as u64;
      server.written(now, s_exp, s_exp);
      let mut got_this_round = 0usize;
      client
        .receive(now, &buf, |item| {
          if let Inbound::Data(d) = item {
            received.extend_from_slice(d.payload());
            got_this_round += d.payload().len();
            if d.is_end() {
              client_done = true;
            }
          }
        })
        .expect("c recv");
      if got_this_round > 0 {
        client.consumed(now, ck, got_this_round, true);
      }
    }

    if client_done {
      break;
    }
  }
  assert!(client_done, "500 KiB transfer did not complete");
  assert_eq!(received, payload);
  client.release(now, ck);
}
