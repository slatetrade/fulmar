//! Simulated HTTP/2 network test (`the_simulated_network`).
//!
//! Runs the client `Engine` against `h2_proto::Connection<Server>` over a seeded virtual network
//! with arbitrary cuts, pauses, stalls, late readers, priority updates, resets, trailers, and
//! transport ends, checking all six invariants after every step and at the end.

mod peer;

use fulmar_h2::{
  KeepAlive, Options, Reason,
  engine::{Client, Engine, Inbound, RequestSettings, Stage, StreamKey},
};
use fulmar_proto::{BodyLength, Bytes, ErrorKind, Fields, Method, Request, RetryClass, Timeouts};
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

#[test]
fn the_simulated_network() {
  if let Ok(raw) = std::env::var("H2_SIM_SEED") {
    let seed: u64 = raw.trim().parse().expect("valid H2_SIM_SEED");
    let h1 = run_seed(seed);
    let h2 = run_seed(seed);
    assert_eq!(h1, h2, "seed {seed}: non-deterministic trace");
    println!("the_simulated_network: ran 1 seed ({seed})");
    return;
  }

  let seeds: u64 = std::env::var("H2_SIM_SEEDS")
    .ok()
    .and_then(|s| s.trim().parse().ok())
    .unwrap_or(200);

  // Verify invariant 6 (determinism) on the opening seeds.
  for check_seed in 0..seeds.min(4) {
    let a = run_seed(check_seed);
    let b = run_seed(check_seed);
    assert_eq!(
      a, b,
      "seed {check_seed}: same seed produced different traces"
    );
  }

  for seed in 0..seeds {
    let _ = run_seed(seed);
  }

  println!("the_simulated_network: ran {seeds} seeds");
}
