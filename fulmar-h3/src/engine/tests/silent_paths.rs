//! Engine-level tests for silent path doubt, closed-port ICMP doubt, `network_changed`, and
//! `Event::Moved`.

use super::{
  Ed25519Certs, SERVER_NAME, addr, client_addr, deliver_arrival, ecn_to_bits, fast_provider,
  flush_engine, make_req,
};
use crate::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, Client, ClientConfig, ConnId, Engine, Event, RequestSettings, Server, ServerConfig,
    ShardId, StreamKey, Unreachable,
  },
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{BodyLength, Bytes, Method, ResponseHead, RetryClass, StatusCode, Timeouts};
use h3_proto::Role;
use quic_sim::{Plan, SimNet};
use std::{collections::BTreeMap, io::Write as _, net::SocketAddr, sync::Arc, time::Instant};

fn flush_one<Ro: Role>(
  engine: &mut Engine<Ro>,
  local: SocketAddr,
  net: &mut SimNet,
  buf: &mut Vec<u8>,
) -> usize {
  let now = net.now();
  let mut count = 0usize;
  while let Some(tx) = engine.poll_transmit(now, 10, buf) {
    net.send(
      local,
      tx.destination(),
      ecn_to_bits(tx.ecn()),
      tx.segment_size(),
      buf,
    );
    count += 1;
  }
  count
}

fn setup_pair(
  certs: &Ed25519Certs,
  seed: u64,
  plan: Plan,
  limits: (Limits, Limits),
  timeouts: (Timeouts, Timeouts),
  keep_alive: Option<Duration>,
) -> (
  Engine<Client>,
  Engine<Server>,
  SimNet,
  ConnId,
  ConnId,
  SocketAddr,
  SocketAddr,
) {
  let (c_limits, s_limits) = limits;
  let (c_timeouts, s_timeouts) = timeouts;
  let start = epoch();
  let mut c_opts = ClientOptions::new(Arc::new(certs.client.clone()))
    .with_limits(c_limits)
    .with_timeouts(c_timeouts)
    .isolate_panics(false);
  if let Some(ka) = keep_alive {
    c_opts = c_opts.with_keep_alive(Some(ka));
  }
  let c_cfg = ClientConfig::new(c_opts).unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_limits(s_limits)
      .with_timeouts(s_timeouts)
      .isolate_panics(false),
  )
  .unwrap();
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(seed, start);
  net.set_plan(plan);
  let ca = client_addr((seed % 40_000) as usize + 1_000);
  let sa = addr("192.0.2.2:443");
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let mut buf = Vec::with_capacity(16_384);
  let mut c_ok = false;
  let mut sid = None;
  let deadline = start + Duration::from_secs(60);
  loop {
    flush_engine(&mut client, ca, &mut net, 10, &mut buf);
    flush_engine(&mut server, sa, &mut net, 10, &mut buf);
    while let Some(ev) = client.poll_event() {
      if matches!(ev, Event::Connected(_)) {
        c_ok = true;
      }
    }
    while let Some(ev) = server.poll_event() {
      if let Event::Connected(id) = ev {
        sid = Some(id);
      }
    }
    if c_ok
      && sid.is_some()
      && client
        .get(cid)
        .is_some_and(|c| c.core.peer_settings_received())
    {
      break;
    }
    let at = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
      .unwrap();
    assert!(at <= deadline, "handshake timed out");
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
  (client, server, net, cid, sid.unwrap(), ca, sa)
}

/// Steps `client`, `server`, and `net` until `until`.
fn drive_until(
  client: &mut Engine<Client>,
  server: &mut Engine<Server>,
  net: &mut SimNet,
  addrs: (SocketAddr, SocketAddr),
  until: Instant,
  c_events: &mut Vec<Event>,
  s_events: &mut Vec<Event>,
) {
  let (ca, sa) = addrs;
  let mut buf = Vec::with_capacity(16_384);
  loop {
    flush_engine(client, ca, net, 10, &mut buf);
    flush_engine(server, sa, net, 10, &mut buf);
    while let Some(e) = client.poll_event() {
      c_events.push(e);
    }
    while let Some(e) = server.poll_event() {
      s_events.push(e);
    }
    let next = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min();
    let Some(at) = next.filter(|&t| t <= until) else {
      break;
    };
    for a in net.advance(at) {
      if a.to() == ca {
        deliver_arrival(client, at, &a);
      } else {
        deliver_arrival(server, at, &a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
  }
  let _ = net.advance(until);
  if client.poll_timeout().is_some_and(|t| t <= until) {
    client.handle_timeout(until);
  }
  if server.poll_timeout().is_some_and(|t| t <= until) {
    server.handle_timeout(until);
  }
  flush_engine(client, ca, net, 10, &mut buf);
  flush_engine(server, sa, net, 10, &mut buf);
  while let Some(e) = client.poll_event() {
    c_events.push(e);
  }
  while let Some(e) = server.poll_event() {
    s_events.push(e);
  }
}

#[derive(Clone, Copy, Debug)]
enum ExchangeKind {
  Get,
  Upload1Mb,
  Download1Mb,
}

#[test]
fn silence_is_a_doubt() {
  let certs = Ed25519Certs::new(fast_provider());
  let one_mb: Vec<u8> = (0..1024 * 1024).map(|i| (i & 0xff) as u8).collect();

  // Check both 20 ms RTT (limit = 3 s) and 1.5 s RTT (limit = 4 * 1.5 s = 6 s).
  for (rtt_ms, expected_limit_ms) in [(20u64, 3_000u64), (1_500u64, 6_000u64)] {
    let half = Duration::from_millis(rtt_ms / 2);
    let base_plan = Plan::new().with_delay(half..half);

    for kind in [
      ExchangeKind::Get,
      ExchangeKind::Upload1Mb,
      ExchangeKind::Download1Mb,
    ] {
      // Measure how many datagrams the exchange sends on a clean path, then kill the path at
      // representative datagram indices `k` covering every phase (start, middle, end) for large
      // transfers and every `k` for GET.
      let ks: Vec<usize> = match kind {
        ExchangeKind::Get => vec![0, 1, 2],
        ExchangeKind::Upload1Mb | ExchangeKind::Download1Mb => {
          if rtt_ms == 20 {
            vec![0, 1, 3, 10, 40, 120, 300]
          } else {
            vec![0, 1, 5, 25]
          }
        }
      };

      for k in ks {
        let seed = 10_000 + rtt_ms + (k as u64) * 31 + (kind as u64) * 7;
        let timeouts = Timeouts::client()
          .with_idle(Some(Duration::from_secs(120)))
          .with_response_head(Some(Duration::from_secs(120)))
          .with_body(Some(Duration::from_secs(120)))
          .with_write(Some(Duration::from_secs(120)));
        let s_timeouts = Timeouts::server()
          .with_idle(Some(Duration::from_secs(120)))
          .with_request_head(Some(Duration::from_secs(120)))
          .with_body(Some(Duration::from_secs(120)))
          .with_write(Some(Duration::from_secs(120)));
        let s_limits = Limits::server()
          .with_max_request_streams(1)
          .with_common(fulmar_proto::Limits::server().with_max_body_bytes(Some(2 * 1024 * 1024)));
        let (mut client, mut server, mut net, cid, _sid, ca, sa) = setup_pair(
          &certs,
          seed,
          base_plan.clone(),
          (Limits::client(), s_limits),
          (timeouts, s_timeouts),
          None,
        );

        // Settle handshake ACKs so the RTT estimate is converged and asked_at is None.
        let mut ce = Vec::new();
        let mut se = Vec::new();
        let settle = net.now() + Duration::from_millis(rtt_ms * 4 + 200);
        drive_until(
          &mut client,
          &mut server,
          &mut net,
          (ca, sa),
          settle,
          &mut ce,
          &mut se,
        );
        ce.clear();
        se.clear();
        assert!(client.is_open(cid));

        // Start primary exchange + one queued request waiting for a stream slot (`max_request_streams = 1`).
        let ck = match kind {
          ExchangeKind::Get => client
            .request(
              net.now(),
              cid,
              make_req(Method::GET, "https://localhost/get"),
              BodyLength::Exact(0),
              true,
              RequestSettings::default(),
            )
            .unwrap(),
          ExchangeKind::Upload1Mb => client
            .request(
              net.now(),
              cid,
              make_req(Method::POST, "https://localhost/up"),
              BodyLength::Exact(one_mb.len() as u64),
              false,
              RequestSettings::default(),
            )
            .unwrap(),
          ExchangeKind::Download1Mb => client
            .request(
              net.now(),
              cid,
              make_req(Method::GET, "https://localhost/dl"),
              BodyLength::Exact(0),
              true,
              RequestSettings::default(),
            )
            .unwrap(),
        };
        let ck_wait = client
          .request(
            net.now(),
            cid,
            make_req(Method::GET, "https://localhost/wait"),
            BodyLength::Exact(0),
            true,
            RequestSettings::default(),
          )
          .unwrap();

        let mut c_up_off = 0usize;
        let mut c_up_writable = true;
        let mut c_rx = Vec::new();
        let mut c_done = false;
        let mut done_before_doubt = false;
        let mut wait_failed = false;

        let mut s_streams: BTreeMap<StreamKey, (String, usize, usize, bool)> = BTreeMap::new();
        let mut tx_buf = Vec::with_capacity(16_384);
        let mut client_tx_count = 0usize;
        let mut down_at: Option<Instant> = None;
        let mut restored = false;
        let mut first_unanswered_asked_at: Option<Instant> = None;
        let mut doubt_at: Option<Instant> = None;
        let mut first_probe_after_restore: Option<Instant> = None;
        let mut recovered_open_at: Option<Instant> = None;
        let mut restore_at: Option<Instant> = None;

        let max_sim = net.now() + Duration::from_secs(180);
        let mut step_body = Vec::new();

        while net.now() < max_sim
          && !(c_done && (down_at.is_none() || (restored && recovered_open_at.is_some())))
        {
          // Pump client upload chunks.
          if matches!(kind, ExchangeKind::Upload1Mb) {
            while c_up_writable && c_up_off < one_mb.len() {
              let end = (c_up_off + 32 * 1024).min(one_mb.len());
              match client.send(
                net.now(),
                ck,
                Bytes::copy_from_slice(&one_mb[c_up_off..end]),
              ) {
                Ok(more) => {
                  c_up_writable = more;
                  c_up_off = end;
                  if c_up_off == one_mb.len() {
                    let _ = client.finish(net.now(), ck, None);
                  }
                }
                Err(_) => break,
              }
            }
          }

          // Pump client transmits one by one so we can drop the path right at datagram `k`.
          while let Some(tx) = client.poll_transmit(net.now(), 1, &mut tx_buf) {
            if down_at.is_none() && client_tx_count == k {
              down_at = Some(net.now());
              net.set_plan(base_plan.clone().with_down(true));
            }
            if restored && first_probe_after_restore.is_none() {
              first_probe_after_restore = Some(net.now());
            }
            net.send(
              ca,
              tx.destination(),
              ecn_to_bits(tx.ecn()),
              tx.segment_size(),
              &tx_buf,
            );
            client_tx_count += 1;
          }
          flush_one(&mut server, sa, &mut net, &mut tx_buf);

          // Track the unanswered question while the path is down and still open. If a packet that
          // was already on the wire arrives right after `down_at`, `note_heard` clears `asked_at`
          // and the next outgoing question / tail-loss probe starts a fresh silence window.
          if down_at.is_some() && !restored && doubt_at.is_none() && client.is_open(cid) {
            first_unanswered_asked_at = client.get(cid).and_then(|c| c.asked_at());
          }

          // Check doubt transition and timing.
          if down_at.is_some() && !restored {
            if !client.is_open(cid) && doubt_at.is_none() {
              doubt_at = Some(net.now());
              let asked = first_unanswered_asked_at.expect("must have asked_at before doubt");
              let elapsed = net.now().saturating_duration_since(asked);
              let min_expected = Duration::from_millis(expected_limit_ms);
              assert!(
                elapsed >= min_expected,
                "{kind:?} rtt={rtt_ms}ms k={k}: doubted too early at {elapsed:?} < {min_expected:?}"
              );
              // Within 1 ms of exact `max(3s, 4*rtt)` (allowing small RTT smoothing drift at 1.5s).
              let max_expected = min_expected + Duration::from_millis(500);
              assert!(
                elapsed <= max_expected,
                "{kind:?} rtt={rtt_ms}ms k={k}: doubted too late at {elapsed:?} > {max_expected:?}"
              );
            } else if client.is_open(cid)
              && let Some(asked) = first_unanswered_asked_at
            {
              let elapsed = net.now().saturating_duration_since(asked);
              assert!(
                elapsed <= Duration::from_millis(expected_limit_ms + 500),
                "{kind:?} rtt={rtt_ms}ms k={k}: still open after {elapsed:?}"
              );
            }
          }

          let restore_target = match (down_at, doubt_at) {
            (Some(d_at), Some(dt)) => {
              Some((d_at + Duration::from_secs(10)).max(dt + Duration::from_secs(1)))
            }
            (Some(d_at), None) => Some(d_at + Duration::from_secs(25)),
            _ => None,
          };
          if let Some(target) = restore_target
            && !restored
            && net.now() >= target
          {
            restored = true;
            restore_at = Some(net.now());
            net.set_plan(base_plan.clone());
          }
          if restored && recovered_open_at.is_none() && client.is_open(cid) {
            recovered_open_at = Some(net.now());
          }

          // Process client events.
          while let Some(ev) = client.poll_event() {
            match ev {
              Event::Writable(key) if key == ck => c_up_writable = true,
              Event::Head(key) if key == ck => {
                while let Some(r) = client.take_response(key) {
                  if !r.is_interim() {
                    loop {
                      step_body.clear();
                      match client.read_body_into(net.now(), key, 64 * 1024, &mut step_body) {
                        Ok(BodyRead::More) => c_rx.extend_from_slice(&step_body),
                        Ok(BodyRead::Wait) => {
                          c_rx.extend_from_slice(&step_body);
                          break;
                        }
                        Ok(BodyRead::End) => {
                          c_rx.extend_from_slice(&step_body);
                          client.release(net.now(), key);
                          c_done = true;
                          if doubt_at.is_none() {
                            done_before_doubt = true;
                          }
                          break;
                        }
                        Err(e) => panic!("{kind:?} rtt={rtt_ms}ms k={k}: client read err: {e}"),
                      }
                    }
                  }
                }
              }
              Event::Readable(key) if key == ck => loop {
                step_body.clear();
                match client.read_body_into(net.now(), key, 64 * 1024, &mut step_body) {
                  Ok(BodyRead::More) => c_rx.extend_from_slice(&step_body),
                  Ok(BodyRead::Wait) => {
                    c_rx.extend_from_slice(&step_body);
                    break;
                  }
                  Ok(BodyRead::End) => {
                    c_rx.extend_from_slice(&step_body);
                    client.release(net.now(), key);
                    c_done = true;
                    if doubt_at.is_none() {
                      done_before_doubt = true;
                    }
                    break;
                  }
                  Err(e) => panic!("{kind:?} rtt={rtt_ms}ms k={k}: client read err: {e}"),
                }
              },
              Event::Failed(key) if key == ck_wait => {
                let fail = client.failure(key).unwrap();
                assert_eq!(
                  fail.error().retry_class(),
                  RetryClass::Unprocessed,
                  "waiting stream must fail Unprocessed on silence doubt"
                );
                client.release(net.now(), key);
                wait_failed = true;
              }
              Event::Closed(_, err) => {
                panic!("{kind:?} rtt={rtt_ms}ms k={k}: connection closed unexpectedly: {err}");
              }
              _ => {}
            }
          }

          // Process server events.
          while let Some(ev) = server.poll_event() {
            match ev {
              Event::Head(sk) => {
                if let Some(req) = server.take_request(sk) {
                  let path = req.head().path().to_owned();
                  if path == "/get" {
                    let _ = server.respond(
                      net.now(),
                      sk,
                      &ResponseHead::new(StatusCode::OK),
                      BodyLength::Exact(2),
                      false,
                    );
                    let _ = server.send(net.now(), sk, Bytes::from(b"ok".to_vec()));
                    let _ = server.finish(net.now(), sk, None);
                    server.release(net.now(), sk);
                  } else if path == "/dl" {
                    let _ = server.respond(
                      net.now(),
                      sk,
                      &ResponseHead::new(StatusCode::OK),
                      BodyLength::Exact(one_mb.len() as u64),
                      false,
                    );
                    s_streams.insert(sk, (path, 0, 0, true));
                  } else if path == "/up" {
                    s_streams.insert(sk, (path, 0, 0, false));
                  } else {
                    let _ = server.respond(
                      net.now(),
                      sk,
                      &ResponseHead::new(StatusCode::OK),
                      BodyLength::Exact(0),
                      true,
                    );
                    server.release(net.now(), sk);
                  }
                }
              }
              Event::Readable(sk) => {
                if let Some((path, rx_n, _, _)) = s_streams.get_mut(&sk)
                  && path == "/up"
                {
                  loop {
                    step_body.clear();
                    match server.read_body_into(net.now(), sk, 64 * 1024, &mut step_body) {
                      Ok(BodyRead::More) => *rx_n += step_body.len(),
                      Ok(BodyRead::Wait) => {
                        *rx_n += step_body.len();
                        break;
                      }
                      Ok(BodyRead::End) => {
                        *rx_n += step_body.len();
                        let len_bytes = rx_n.to_string().into_bytes();
                        let _ = server.respond(
                          net.now(),
                          sk,
                          &ResponseHead::new(StatusCode::OK),
                          BodyLength::Exact(len_bytes.len() as u64),
                          false,
                        );
                        let _ = server.send(net.now(), sk, Bytes::from(len_bytes));
                        let _ = server.finish(net.now(), sk, None);
                        server.release(net.now(), sk);
                        s_streams.remove(&sk);
                        break;
                      }
                      Err(_) => {
                        server.release(net.now(), sk);
                        s_streams.remove(&sk);
                        break;
                      }
                    }
                  }
                }
              }
              Event::Writable(sk) => {
                if let Some((_, _, _, writable)) = s_streams.get_mut(&sk) {
                  *writable = true;
                }
              }
              _ => {}
            }
          }

          // Pump server download chunks.
          let dl_keys: Vec<StreamKey> = s_streams
            .iter()
            .filter_map(|(k, (p, _, _, w))| (p == "/dl" && *w).then_some(*k))
            .collect();
          for sk in dl_keys {
            while let Some((_, _, off, writable)) = s_streams.get_mut(&sk) {
              if !*writable || *off >= one_mb.len() {
                break;
              }
              let end = (*off + 32 * 1024).min(one_mb.len());
              match server.send(net.now(), sk, Bytes::copy_from_slice(&one_mb[*off..end])) {
                Ok(more) => {
                  *writable = more;
                  *off = end;
                  if *off == one_mb.len() {
                    let _ = server.finish(net.now(), sk, None);
                    server.release(net.now(), sk);
                    s_streams.remove(&sk);
                    break;
                  }
                }
                Err(_) => {
                  s_streams.remove(&sk);
                  break;
                }
              }
            }
          }

          if c_done && (down_at.is_none() || (restored && recovered_open_at.is_some())) {
            break;
          }

          let restore_tick = if restored {
            None
          } else {
            match (down_at, doubt_at) {
              (Some(d_at), Some(dt)) => {
                Some((d_at + Duration::from_secs(10)).max(dt + Duration::from_secs(1)))
              }
              (Some(d_at), None) => Some(d_at + Duration::from_secs(25)),
              _ => None,
            }
          };
          let next_at = [
            net.next(),
            client.poll_timeout(),
            server.poll_timeout(),
            restore_tick,
          ]
          .into_iter()
          .flatten()
          .min();
          let Some(at) = next_at else {
            break;
          };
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

        if down_at.is_none() || (done_before_doubt && doubt_at.is_none()) {
          // Fewer than `k + 1` active-exchange datagrams; skip remaining `k` values.
          break;
        }
        assert!(
          doubt_at.is_some(),
          "{kind:?} rtt={rtt_ms}ms k={k}: path died for 10s without entering doubt"
        );
        assert!(
          wait_failed,
          "{kind:?} rtt={rtt_ms}ms k={k}: waiting stream must have failed Unprocessed"
        );
        assert!(
          c_done,
          "{kind:?} rtt={rtt_ms}ms k={k}: exchange must complete once path returns"
        );
        match kind {
          ExchangeKind::Get => assert_eq!(c_rx, b"ok"),
          ExchangeKind::Upload1Mb => assert_eq!(c_rx, one_mb.len().to_string().as_bytes()),
          ExchangeKind::Download1Mb => assert_eq!(c_rx, one_mb),
        }

        // Behind GET (and Download1Mb before the server fills its congestion window at k == 0),
        // the connection must be open again within `max(3 s, 4 * RTT) + 1 RTT` of restoration.
        // Once a Download1Mb server is already congestion-blocked (`k > 0`), `quinn-proto 0.11.19`
        // holds back even an ACK-only reply to the client's `PING` until its own backed-off PTO
        // fires (`connection/mod.rs:558-623`), so verify that our client still emits its probe
        // within the silence limit and that the connection opens again and finishes the download.
        let r_at = restore_at.unwrap();
        let o_at = recovered_open_at.unwrap_or_else(|| {
          panic!(
            "{kind:?} rtt={rtt_ms}ms k={k}: connection must be open again after recovery \
             (done_before_doubt={done_before_doubt}, doubt_at={doubt_at:?}, \
             restore_at={restore_at:?}, is_open={})",
            client.is_open(cid)
          )
        });
        if !done_before_doubt {
          let max_recover = Duration::from_millis(expected_limit_ms + rtt_ms + 500);
          if matches!(kind, ExchangeKind::Get)
            || (matches!(kind, ExchangeKind::Download1Mb) && k == 0)
          {
            assert!(
              o_at.saturating_duration_since(r_at) <= max_recover,
              "{kind:?} rtt={rtt_ms}ms k={k}: recovery took {:?} > {max_recover:?}",
              o_at.saturating_duration_since(r_at)
            );
          } else if matches!(kind, ExchangeKind::Download1Mb) {
            let probe_at = first_probe_after_restore
              .expect("client must transmit a doubt probe after restoration");
            let max_probe = Duration::from_millis(expected_limit_ms + 500);
            assert!(
              probe_at.saturating_duration_since(r_at) <= max_probe,
              "{kind:?} rtt={rtt_ms}ms k={k}: first probe after restore took {:?} > {max_probe:?}",
              probe_at.saturating_duration_since(r_at)
            );
          }
        }
      }
    }
  }
}

#[test]
fn silence_after_late_in_flight_packet() {
  // If a server packet that was already in flight arrives right after the client sends a request
  // into a dead path, `note_heard` clears `asked_at`. Subsequent QUIC tail-loss probes
  // (`IMMEDIATE_ACK` when the peer supports ACK frequency) must restart `asked_at` so doubt still
  // fires after `PTO + 3 s` rather than waiting for the idle timeout.
  let certs = Ed25519Certs::new(fast_provider());
  let base_plan = Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10));
  let timeouts = Timeouts::client()
    .with_idle(Some(Duration::from_secs(60)))
    .with_response_head(Some(Duration::from_secs(60)));
  let (mut client, mut server, mut net, cid, _sid, ca, sa) = setup_pair(
    &certs,
    10_020,
    base_plan.clone(),
    (Limits::client(), Limits::server()),
    (
      timeouts,
      Timeouts::server().with_idle(Some(Duration::from_secs(60))),
    ),
    None,
  );
  // Short settle so a server ACK can still be on the wire, then send an explicit request and cut
  // the path while a response/ACK is already in flight.
  let mut tx_buf = Vec::with_capacity(4_096);
  let warmup = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/warm"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  // Drive until the server responds and its response packet is queued in `net` toward the client.
  let mut srv_sent = false;
  let lim = net.now() + Duration::from_secs(5);
  while !srv_sent && net.now() < lim {
    flush_one(&mut client, ca, &mut net, &mut tx_buf);
    flush_one(&mut server, sa, &mut net, &mut tx_buf);
    while let Some(ev) = server.poll_event() {
      if let Event::Head(sk) = ev
        && server.take_request(sk).is_some()
      {
        let _ = server.respond(
          net.now(),
          sk,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(2),
          false,
        );
        let _ = server.send(net.now(), sk, Bytes::from(b"ok".to_vec()));
        let _ = server.finish(net.now(), sk, None);
        server.release(net.now(), sk);
        flush_one(&mut server, sa, &mut net, &mut tx_buf);
        srv_sent = true;
      }
    }
    if srv_sent {
      break;
    }
    let at = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
      .unwrap();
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
  assert!(srv_sent);

  // Kill the path NOW (while the warmup response is already in `net.queue`), and send a second GET
  // into the dead path. 10 ms later the in-flight warmup response arrives and clears `asked_at`.
  net.set_plan(base_plan.with_down(true));
  let _req2 = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/lost"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let cut_at = net.now();
  flush_one(&mut client, ca, &mut net, &mut tx_buf);
  assert!(client.get(cid).unwrap().asked_at().is_some());

  let mut doubt_at = None;
  let until = cut_at + Duration::from_secs(6);
  while net.now() < until {
    flush_one(&mut client, ca, &mut net, &mut tx_buf);
    if !client.is_open(cid) {
      doubt_at = Some(net.now());
      break;
    }
    let Some(at) = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
      .filter(|&t| t <= until)
    else {
      break;
    };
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
  client.release(net.now(), warmup);
  let doubt_at = doubt_at.expect("PTO IMMEDIATE_ACK must restart silence doubt within 6 s");
  let elapsed = doubt_at.saturating_duration_since(cut_at);
  assert!(
    (Duration::from_secs(3)..=Duration::from_millis(4_000)).contains(&elapsed),
    "expected doubt shortly after PTO + 3 s, got {elapsed:?}"
  );
}

#[test]
fn no_doubt_on_a_path_that_works() {
  let certs = Ed25519Certs::new(fast_provider());

  // Part 1: 1,000 seeds across 1..=200 ms RTT, 0..=5 % loss each direction, +/-25 % jitter,
  // 1 minute of exchanges with pauses: ZERO doubts.
  let mut doubts_normal = 0u64;
  for seed in 0..1_000u64 {
    let rtt_ms = 1 + (seed * 37) % 200;
    let loss_pm = ((seed * 13) % 6) as u16 * 10; // 0, 10, 20, 30, 40, 50 per-mille (0..=5%)
    let half_us = rtt_ms * 500;
    let lo_us = half_us * 3 / 4;
    let hi_us = (half_us * 5 / 4).max(lo_us + 1);
    let plan = Plan::new()
      .with_delay(Duration::from_micros(lo_us)..Duration::from_micros(hi_us))
      .with_loss(loss_pm);

    let (mut client, mut server, mut net, cid, _sid, ca, sa) = setup_pair(
      &certs,
      20_000 + seed,
      plan,
      (Limits::client(), Limits::server()),
      (
        Timeouts::client().with_idle(Some(Duration::from_secs(120))),
        Timeouts::server().with_idle(Some(Duration::from_secs(120))),
      ),
      None,
    );

    let mut tx_buf = Vec::with_capacity(4_096);
    let mut step_body = Vec::new();
    let end_time = net.now() + Duration::from_secs(60);
    let mut next_req_at = net.now();
    let mut active: Option<StreamKey> = None;

    while net.now() < end_time {
      if active.is_none()
        && net.now() >= next_req_at
        && let Ok(k) = client.request(
          net.now(),
          cid,
          make_req(Method::GET, "https://localhost/q"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
      {
        active = Some(k);
      }
      flush_one(&mut client, ca, &mut net, &mut tx_buf);
      flush_one(&mut server, sa, &mut net, &mut tx_buf);
      if !client.is_open(cid) {
        doubts_normal += 1;
        break;
      }
      while let Some(ev) = server.poll_event() {
        if let Event::Head(sk) = ev
          && server.take_request(sk).is_some()
        {
          let _ = server.respond(
            net.now(),
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(2),
            false,
          );
          let _ = server.send(net.now(), sk, Bytes::from(b"ok".to_vec()));
          let _ = server.finish(net.now(), sk, None);
          server.release(net.now(), sk);
        }
      }
      while let Some(ev) = client.poll_event() {
        match ev {
          Event::Head(k) if Some(k) == active => {
            if client.take_response(k).is_some() {
              step_body.clear();
              if matches!(
                client.read_body_into(net.now(), k, 64, &mut step_body),
                Ok(BodyRead::End)
              ) {
                client.release(net.now(), k);
                active = None;
                next_req_at = net.now() + Duration::from_secs(10);
              }
            }
          }
          Event::Readable(k) if Some(k) == active => {
            step_body.clear();
            if matches!(
              client.read_body_into(net.now(), k, 64, &mut step_body),
              Ok(BodyRead::End)
            ) {
              client.release(net.now(), k);
              active = None;
              next_req_at = net.now() + Duration::from_secs(10);
            }
          }
          _ => {}
        }
      }
      let next_at = [
        net.next(),
        client.poll_timeout(),
        server.poll_timeout(),
        active.is_none().then_some(next_req_at),
      ]
      .into_iter()
      .flatten()
      .min();
      let Some(at) = next_at.filter(|&t| t <= end_time) else {
        break;
      };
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
  }
  assert_eq!(
    doubts_normal, 0,
    "1..200 ms RTT and 0..5% loss must produce zero doubts across 1,000 seeds"
  );

  // Part 2: 700 ms RTT, 5 % loss each direction, +/-25 % jitter -> at most 1 doubt per 500 questions.
  let lo_us = 350_000 * 3 / 4;
  let hi_us = 350_000 * 5 / 4;
  let plan_700 = Plan::new()
    .with_delay(Duration::from_micros(lo_us)..Duration::from_micros(hi_us))
    .with_loss(50);
  let mut questions_700 = 0u64;
  let mut doubts_700 = 0u64;
  for seed in 0..200u64 {
    let (mut client, mut server, mut net, cid, _sid, ca, sa) = setup_pair(
      &certs,
      40_000 + seed,
      plan_700.clone(),
      (Limits::client(), Limits::server()),
      (
        Timeouts::client().with_idle(Some(Duration::from_secs(120))),
        Timeouts::server().with_idle(Some(Duration::from_secs(120))),
      ),
      None,
    );
    let mut tx_buf = Vec::with_capacity(4_096);
    let mut step_body = Vec::new();
    for _ in 0..10u32 {
      if !client.is_open(cid) {
        // Wait for open again before asking the next question.
        let wait_dl = net.now() + Duration::from_secs(10);
        let mut ce = Vec::new();
        let mut se = Vec::new();
        drive_until(
          &mut client,
          &mut server,
          &mut net,
          (ca, sa),
          wait_dl,
          &mut ce,
          &mut se,
        );
        if !client.is_open(cid) {
          break;
        }
      }
      let Ok(ck) = client.request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/q700"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      ) else {
        break;
      };
      questions_700 += 1;
      let mut doubted_this = false;
      let mut done = false;
      let q_dl = net.now() + Duration::from_secs(20);
      while !done && net.now() < q_dl {
        flush_one(&mut client, ca, &mut net, &mut tx_buf);
        flush_one(&mut server, sa, &mut net, &mut tx_buf);
        if !doubted_this && !client.is_open(cid) {
          doubted_this = true;
          doubts_700 += 1;
        }
        while let Some(ev) = server.poll_event() {
          if let Event::Head(sk) = ev
            && server.take_request(sk).is_some()
          {
            let _ = server.respond(
              net.now(),
              sk,
              &ResponseHead::new(StatusCode::OK),
              BodyLength::Exact(2),
              false,
            );
            let _ = server.send(net.now(), sk, Bytes::from(b"ok".to_vec()));
            let _ = server.finish(net.now(), sk, None);
            server.release(net.now(), sk);
          }
        }
        while let Some(ev) = client.poll_event() {
          match ev {
            Event::Head(k) if k == ck => {
              if client.take_response(k).is_some() {
                step_body.clear();
                if matches!(
                  client.read_body_into(net.now(), k, 64, &mut step_body),
                  Ok(BodyRead::End)
                ) {
                  client.release(net.now(), k);
                  done = true;
                }
              }
            }
            Event::Readable(k) if k == ck => {
              step_body.clear();
              if matches!(
                client.read_body_into(net.now(), k, 64, &mut step_body),
                Ok(BodyRead::End)
              ) {
                client.release(net.now(), k);
                done = true;
              }
            }
            _ => {}
          }
        }
        if done {
          break;
        }
        let next_at = [net.next(), client.poll_timeout(), server.poll_timeout()]
          .into_iter()
          .flatten()
          .min();
        let Some(at) = next_at.filter(|&t| t <= q_dl) else {
          break;
        };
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
    }
  }
  let _ = writeln!(
    std::io::stderr(),
    "no_doubt_on_a_path_that_works (700ms, 5% loss): {doubts_700} doubts in {questions_700} questions"
  );
  assert!(questions_700 >= 1_500);
  // At most 1 in 500 questions.
  assert!(
    doubts_700 * 500 <= questions_700,
    "too many doubts at 700ms 5% loss: {doubts_700} / {questions_700}"
  );
}

#[test]
fn a_radio_that_wakes_up() {
  let certs = Ed25519Certs::new(fast_provider());
  let normal_plan = Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10));

  for (wake_ms, expect_doubt) in [(1_400u64, false), (3_500u64, true)] {
    let (mut client, mut server, mut net, cid, _sid, ca, sa) = setup_pair(
      &certs,
      50_000 + wake_ms,
      normal_plan.clone(),
      (Limits::client(), Limits::server()),
      (
        Timeouts::client().with_idle(Some(Duration::from_secs(60))),
        Timeouts::server().with_idle(Some(Duration::from_secs(60))),
      ),
      None,
    );
    let mut ce = Vec::new();
    let mut se = Vec::new();
    let settle = net.now() + Duration::from_secs(5);
    drive_until(
      &mut client,
      &mut server,
      &mut net,
      (ca, sa),
      settle,
      &mut ce,
      &mut se,
    );
    assert!(client.is_open(cid));

    // Simulate radio wake-up delay on the first packet after the pause: the client's question
    // arrives after `wake_ms / 2` and the answer returns after another `wake_ms / 2`.
    let half_wake = Duration::from_millis(wake_ms / 2);
    net.set_plan(Plan::new().with_delay(half_wake..half_wake));

    let ck = client
      .request(
        net.now(),
        cid,
        make_req(Method::GET, "https://localhost/radio"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();

    let mut tx_buf = Vec::with_capacity(4_096);
    let mut step_body = Vec::new();
    let mut saw_doubt = false;
    let mut done = false;
    let limit = net.now() + Duration::from_secs(15);

    while !done && net.now() < limit {
      flush_one(&mut client, ca, &mut net, &mut tx_buf);
      flush_one(&mut server, sa, &mut net, &mut tx_buf);
      if !client.is_open(cid) {
        saw_doubt = true;
      }
      while let Some(ev) = server.poll_event() {
        if let Event::Head(sk) = ev
          && server.take_request(sk).is_some()
        {
          // Restore normal radio latency once the first request reached the server.
          let _ = server.respond(
            net.now(),
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(2),
            false,
          );
          let _ = server.send(net.now(), sk, Bytes::from(b"ok".to_vec()));
          let _ = server.finish(net.now(), sk, None);
          server.release(net.now(), sk);
        }
      }
      while let Some(ev) = client.poll_event() {
        match ev {
          Event::Head(k) if k == ck => {
            if client.take_response(k).is_some() {
              step_body.clear();
              if matches!(
                client.read_body_into(net.now(), k, 64, &mut step_body),
                Ok(BodyRead::End)
              ) {
                client.release(net.now(), k);
                done = true;
              }
            }
          }
          Event::Readable(k) if k == ck => {
            step_body.clear();
            if matches!(
              client.read_body_into(net.now(), k, 64, &mut step_body),
              Ok(BodyRead::End)
            ) {
              client.release(net.now(), k);
              done = true;
            }
          }
          _ => {}
        }
      }
      if done {
        break;
      }
      let next_at = [net.next(), client.poll_timeout(), server.poll_timeout()]
        .into_iter()
        .flatten()
        .min();
      let Some(at) = next_at.filter(|&t| t <= limit) else {
        break;
      };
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

    assert!(done, "radio wake {wake_ms} ms request must complete");
    assert_eq!(
      saw_doubt, expect_doubt,
      "radio wake {wake_ms} ms doubt mismatch"
    );
    assert!(
      client.is_open(cid),
      "radio wake {wake_ms} ms answer must end any doubt"
    );
  }
}

#[test]
fn what_is_no_question() {
  let certs = Ed25519Certs::new(fast_provider());

  // 1. Lone ACK behind a download + 2. PLPMTUD search on a 1,280-octet path over 11 minutes on an
  // idle connection with 1-hour idle timeout: ZERO doubts!
  let plan_1280 = Plan::new()
    .with_delay(Duration::from_millis(10)..Duration::from_millis(10))
    .with_mtu(1_280);
  let (mut client, mut server, mut net, cid, _sid, ca, sa) = setup_pair(
    &certs,
    60_000,
    plan_1280,
    (Limits::client(), Limits::server()),
    (
      Timeouts::client().with_idle(Some(Duration::from_secs(3_600))),
      Timeouts::server().with_idle(Some(Duration::from_secs(3_600))),
    ),
    None,
  );

  // Run one download so the client sends lone ACKs behind the server's final response flight.
  let ck = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/dl"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut tx_buf = Vec::with_capacity(4_096);
  let mut step_body = Vec::new();
  let mut dl_done = false;
  let mut second_req_started = false;
  let mut second_req_done = false;
  let mut second_ck: Option<StreamKey> = None;
  let mut probes_before_10m = 0u64;
  let reprobe_at = net.now() + Duration::from_secs(10 * 60 + 5);
  let end_time = net.now() + Duration::from_secs(11 * 60);

  while net.now() < end_time {
    if dl_done && !second_req_started && net.now() >= reprobe_at {
      probes_before_10m = client
        .get(cid)
        .unwrap()
        .quic
        .stats()
        .path
        .sent_plpmtud_probes;
      assert!(
        probes_before_10m > 0,
        "initial PLPMTUD search must send probes on 1,280-octet path"
      );
      second_req_started = true;
      second_ck = Some(
        client
          .request(
            net.now(),
            cid,
            make_req(Method::GET, "https://localhost/poke"),
            BodyLength::Exact(0),
            true,
            RequestSettings::default(),
          )
          .unwrap(),
      );
    }
    flush_one(&mut client, ca, &mut net, &mut tx_buf);
    flush_one(&mut server, sa, &mut net, &mut tx_buf);
    assert!(
      client.is_open(cid),
      "lone ACK or PLPMTUD probe on 1,280 MTU path must never trigger doubt (at {:?})",
      net.now()
    );
    while let Some(ev) = server.poll_event() {
      if let Event::Head(sk) = ev
        && let Some(req) = server.take_request(sk)
      {
        if req.head().path() == "/dl" {
          let payload = vec![0x33u8; 32 * 1024];
          let _ = server.respond(
            net.now(),
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(payload.len() as u64),
            false,
          );
          let _ = server.send(net.now(), sk, Bytes::from(payload));
          let _ = server.finish(net.now(), sk, None);
          server.release(net.now(), sk);
        } else {
          let _ = server.respond(
            net.now(),
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(2),
            false,
          );
          let _ = server.send(net.now(), sk, Bytes::from(b"ok".to_vec()));
          let _ = server.finish(net.now(), sk, None);
          server.release(net.now(), sk);
        }
      }
    }
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Head(k) if k == ck => {
          if client.take_response(k).is_some() {
            loop {
              step_body.clear();
              match client.read_body_into(net.now(), k, 64 * 1024, &mut step_body) {
                Ok(BodyRead::More) => {}
                Ok(BodyRead::Wait) => break,
                Ok(BodyRead::End) => {
                  client.release(net.now(), k);
                  dl_done = true;
                  break;
                }
                Err(e) => panic!("dl err: {e}"),
              }
            }
          }
        }
        Event::Readable(k) if k == ck => loop {
          step_body.clear();
          match client.read_body_into(net.now(), k, 64 * 1024, &mut step_body) {
            Ok(BodyRead::More) => {}
            Ok(BodyRead::Wait) => break,
            Ok(BodyRead::End) => {
              client.release(net.now(), k);
              dl_done = true;
              break;
            }
            Err(e) => panic!("dl err: {e}"),
          }
        },
        Event::Head(k) if Some(k) == second_ck => {
          if client.take_response(k).is_some() {
            step_body.clear();
            if matches!(
              client.read_body_into(net.now(), k, 64, &mut step_body),
              Ok(BodyRead::End)
            ) {
              client.release(net.now(), k);
              second_req_done = true;
              second_ck = None;
            }
          }
        }
        Event::Readable(k) if Some(k) == second_ck => {
          step_body.clear();
          if matches!(
            client.read_body_into(net.now(), k, 64, &mut step_body),
            Ok(BodyRead::End)
          ) {
            client.release(net.now(), k);
            second_req_done = true;
            second_ck = None;
          }
        }
        Event::Closed(_, err) => panic!("idle 1-hour connection closed early: {err}"),
        _ => {}
      }
    }
    let next_at = [
      net.next(),
      client.poll_timeout(),
      server.poll_timeout(),
      (!second_req_started).then_some(reprobe_at),
    ]
    .into_iter()
    .flatten()
    .min();
    let Some(at) = next_at.filter(|&t| t <= end_time) else {
      break;
    };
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
  assert!(dl_done);
  assert!(second_req_done);
  let probes_after_11m = client
    .get(cid)
    .unwrap()
    .quic
    .stats()
    .path
    .sent_plpmtud_probes;
  assert!(
    probes_after_11m > probes_before_10m,
    "expected PLPMTUD search to begin again after 10 minutes (before={probes_before_10m}, after={probes_after_11m})"
  );
  assert!(client.is_open(cid));
}

#[test]
fn a_closed_port_forged_icmp() {
  // Engine half of `a_closed_port`: one forged ICMP refusal -> one PING, is_open stays true;
  // ten forged ICMP refusals per second for a minute -> every request is answered.
  let certs = Ed25519Certs::new(fast_provider());
  let plan = Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10));
  let (mut client, mut server, mut net, cid, _sid, ca, sa) = setup_pair(
    &certs,
    70_000,
    plan,
    (Limits::client(), Limits::server()),
    (
      Timeouts::client().with_idle(Some(Duration::from_secs(120))),
      Timeouts::server().with_idle(Some(Duration::from_secs(120))),
    ),
    None,
  );
  let mut ce = Vec::new();
  let mut se = Vec::new();
  let settle = net.now() + Duration::from_millis(100);
  drive_until(
    &mut client,
    &mut server,
    &mut net,
    (ca, sa),
    settle,
    &mut ce,
    &mut se,
  );
  assert!(client.is_open(cid));

  // One forged ICMP refusal: queues one PING, stays open.
  let pings_before = client.get(cid).unwrap().quic.stats().frame_tx.ping;
  client.handle_unreachable(net.now(), sa, Unreachable::Icmp);
  assert!(client.is_open(cid), "single forged ICMP must not doubt");
  client.socket_is_empty(cid);
  let mut tx_buf = Vec::with_capacity(4_096);
  let sent = flush_one(&mut client, ca, &mut net, &mut tx_buf);
  assert!(sent >= 1);
  let pings_after = client.get(cid).unwrap().quic.stats().frame_tx.ping;
  assert_eq!(
    pings_after,
    pings_before + 1,
    "single forged ICMP must send one PING"
  );
  let after_one = net.now() + Duration::from_millis(50);
  drive_until(
    &mut client,
    &mut server,
    &mut net,
    (ca, sa),
    after_one,
    &mut ce,
    &mut se,
  );
  assert!(client.is_open(cid));

  // Ten forged ICMP refusals per second for a full minute while sending requests: every request
  // is answered cleanly.
  let t0 = net.now();
  let mut answered = 0usize;
  let mut step_body = Vec::new();
  for tick in 0..600u64 {
    let target = t0 + Duration::from_millis(tick * 100);
    // Inject one forged ICMP refusal every 100 ms (10/s).
    client.handle_unreachable(net.now(), sa, Unreachable::Icmp);
    client.socket_is_empty(cid);

    let mut req_key = None;
    if tick % 10 == 0 && client.is_open(cid) {
      req_key = client
        .request(
          net.now(),
          cid,
          make_req(Method::GET, &format!("https://localhost/f/{tick}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .ok();
    }

    let step_until = target + Duration::from_millis(100);
    while net.now() < step_until {
      flush_one(&mut client, ca, &mut net, &mut tx_buf);
      flush_one(&mut server, sa, &mut net, &mut tx_buf);
      while let Some(ev) = server.poll_event() {
        if let Event::Head(sk) = ev
          && server.take_request(sk).is_some()
        {
          let _ = server.respond(
            net.now(),
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(2),
            false,
          );
          let _ = server.send(net.now(), sk, Bytes::from(b"ok".to_vec()));
          let _ = server.finish(net.now(), sk, None);
          server.release(net.now(), sk);
        }
      }
      while let Some(ev) = client.poll_event() {
        match ev {
          Event::Head(k) if Some(k) == req_key => {
            if client.take_response(k).is_some() {
              step_body.clear();
              if matches!(
                client.read_body_into(net.now(), k, 64, &mut step_body),
                Ok(BodyRead::End)
              ) {
                client.release(net.now(), k);
                answered += 1;
                req_key = None;
              }
            }
          }
          Event::Readable(k) if Some(k) == req_key => {
            step_body.clear();
            if matches!(
              client.read_body_into(net.now(), k, 64, &mut step_body),
              Ok(BodyRead::End)
            ) {
              client.release(net.now(), k);
              answered += 1;
              req_key = None;
            }
          }
          Event::Closed(_, err) => panic!("forged ICMP flood must never close conn: {err}"),
          _ => {}
        }
      }
      let next_at = [net.next(), client.poll_timeout(), server.poll_timeout()]
        .into_iter()
        .flatten()
        .min();
      let Some(at) = next_at.filter(|&t| t <= step_until) else {
        let _ = net.advance(step_until);
        break;
      };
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
    assert!(
      req_key.is_none(),
      "request at tick {tick} must be answered under 10/s forged ICMP"
    );
  }
  assert_eq!(answered, 60);
}

#[test]
fn network_changed() {
  let certs = Ed25519Certs::new(fast_provider());
  // 50 ms RTT (25 ms each way) so an already-in-flight response arrives before ping_sent + min_rtt.
  let plan = Plan::new().with_delay(Duration::from_millis(25)..Duration::from_millis(25));
  let (mut client, mut server, mut net, cid, _sid, ca, sa) = setup_pair(
    &certs,
    80_000,
    plan,
    (Limits::client(), Limits::server()),
    (
      Timeouts::client().with_idle(Some(Duration::from_secs(60))),
      Timeouts::server().with_idle(Some(Duration::from_secs(60))),
    ),
    None,
  );
  let mut ce = Vec::new();
  let mut se = Vec::new();
  let settle = net.now() + Duration::from_millis(150);
  drive_until(
    &mut client,
    &mut server,
    &mut net,
    (ca, sa),
    settle,
    &mut ce,
    &mut se,
  );
  assert!(client.is_open(cid));

  // Send a request and drive until the server's response is on the wire (25 ms in flight to client).
  let ck = client
    .request(
      net.now(),
      cid,
      make_req(Method::GET, "https://localhost/in-flight"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let mut tx_buf = Vec::with_capacity(4_096);
  let mut responded = false;
  let limit = net.now() + Duration::from_secs(5);
  while !responded && net.now() < limit {
    flush_one(&mut client, ca, &mut net, &mut tx_buf);
    flush_one(&mut server, sa, &mut net, &mut tx_buf);
    while let Some(ev) = server.poll_event() {
      if let Event::Head(sk) = ev
        && server.take_request(sk).is_some()
      {
        let _ = server.respond(
          net.now(),
          sk,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(2),
          false,
        );
        let _ = server.send(net.now(), sk, Bytes::from(b"ok".to_vec()));
        let _ = server.finish(net.now(), sk, None);
        server.release(net.now(), sk);
        flush_one(&mut server, sa, &mut net, &mut tx_buf);
        responded = true;
      }
    }
    if responded {
      break;
    }
    let at = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
      .unwrap();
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
  assert!(responded);

  // Signal network_changed while the server's response is already on its way: in doubt at once.
  let pings_before = client.get(cid).unwrap().quic.stats().frame_tx.ping;
  client.network_changed(net.now(), cid);
  assert!(!client.is_open(cid), "network_changed must doubt at once");
  let sent = flush_one(&mut client, ca, &mut net, &mut tx_buf);
  assert!(sent >= 1);
  assert_eq!(
    client.get(cid).unwrap().quic.stats().frame_tx.ping,
    pings_before + 1,
    "network_changed must send a PING"
  );
  let ping_sent_at = net.now();

  // Deliver the in-flight response (arrives at ping_sent_at + 25 ms < ping_sent_at + min_rtt):
  // it must NOT end the doubt.
  let mid = ping_sent_at + Duration::from_millis(35);
  drive_until(
    &mut client,
    &mut server,
    &mut net,
    (ca, sa),
    mid,
    &mut ce,
    &mut se,
  );
  assert!(
    !client.is_open(cid),
    "answer that was already on its way must not end network_changed doubt"
  );

  // Deliver the server's ACK to the PING (arrives at ping_sent_at + 50 ms >= ping_sent_at + min_rtt):
  // that answer ends the doubt.
  let after_rtt = ping_sent_at + Duration::from_millis(80);
  drive_until(
    &mut client,
    &mut server,
    &mut net,
    (ca, sa),
    after_rtt,
    &mut ce,
    &mut se,
  );
  assert!(
    client.is_open(cid),
    "answer to the PING must end network_changed doubt"
  );
  client.release(net.now(), ck);

  // Calling network_changed on a connection in Handshake or Draining does nothing.
  let mut handshake_client = Engine::<Client>::new(
    ClientConfig::new(ClientOptions::new(Arc::new(certs.client.clone()))).unwrap(),
    false,
    net.now(),
  )
  .unwrap();
  let hcid = handshake_client
    .connect(net.now(), sa, SERVER_NAME)
    .unwrap();
  handshake_client.network_changed(net.now(), hcid);
  assert!(handshake_client.get(hcid).unwrap().doubt.is_none());

  client.shutdown(net.now(), cid);
  client.network_changed(net.now(), cid);
  assert!(client.get(cid).unwrap().doubt.is_none());
}
