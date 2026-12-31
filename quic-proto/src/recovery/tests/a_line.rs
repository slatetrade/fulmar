//! Simulated link with real `Recovery` and `Received` instances measuring
//! steady-state throughput on a lossless 100 Mbit/s 40 ms bottleneck and
//! Mathis-law throughput under 0.1% and 1% random loss.

use core::{cmp::Reverse, time::Duration};
use std::{collections::BinaryHeap, vec::Vec};

use crate::{
  frame::{Frame, decode_frame},
  limits::{CongestionAlgorithm, Limits},
  received::{EcnCodepoint, Received, Space},
  time::Time,
};

use super::{
  super::{Recovery, Room, Sent, View},
  MS, Rng,
};

const D: u64 = 1_452;
const NS: u64 = 1_000_000_000;

#[derive(Eq, PartialEq)]
enum Ev {
  Pace,
  Timer(u64),
  Rx(u64),
  LateAck(u64),
  Ack(Vec<u8>),
}

impl Ord for Ev {
  fn cmp(&self, other: &Self) -> core::cmp::Ordering {
    let rank = |e: &Self| match e {
      Self::Ack(_) => 0u8,
      Self::Rx(_) => 1,
      Self::LateAck(_) => 2,
      Self::Pace => 3,
      Self::Timer(_) => 4,
    };
    rank(self).cmp(&rank(other))
  }
}

impl PartialOrd for Ev {
  fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

struct LineSpec {
  rate_bps: u64,
  rtt_ms: u64,
  buf_pkts: u64,
  loss_prob: f64,
  secs: u64,
  skip_secs: u64,
}

fn simulate(alg: CongestionAlgorithm, line: LineSpec, seed: u64) -> f64 {
  let LineSpec {
    rate_bps,
    rtt_ms,
    buf_pkts,
    loss_prob,
    secs,
    skip_secs,
  } = line;
  let mut rng = Rng::new(seed ^ 0x1a11_0000_a11e_0001);
  let mut rec = Recovery::<u32>::new(true, Limits::new().with_congestion(alg));
  rec.set_datagram(D);
  let mut rx = Received::new(Space::Data);

  let one_way_ns = (rtt_ms * MS) / 2;
  let tx_ns = ((u128::from(NS) * 8 * u128::from(D)) / u128::from(rate_bps)) as u64;
  let end_ns = secs * NS;
  let skip_ns = skip_secs * NS;

  let mut q: BinaryHeap<Reverse<(u64, u64, Ev)>> = BinaryHeap::new();
  let mut seq = 0u64;
  let mut now_ns = 0u64;
  let mut free_ns = 0u64;
  let mut pace_wake: Option<u64> = None;
  let mut timer_gen = 0u64;
  let mut late_gen = 0u64;
  let mut delivered = 0u64;

  let view = View {
    client: true,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(0),
    may_send: true,
  };

  let push = |at: u64, ev: Ev, q: &mut BinaryHeap<Reverse<(u64, u64, Ev)>>, seq: &mut u64| {
    *seq += 1;
    q.push(Reverse((at, *seq, ev)));
  };

  let send_one = |rec: &mut Recovery<u32>,
                  now_ns: u64,
                  free_ns: &mut u64,
                  rng: &mut Rng,
                  q: &mut BinaryHeap<Reverse<(u64, u64, Ev)>>,
                  seq: &mut u64| {
    let pn = rec.sent(
      Time::from_nanos(now_ns),
      Space::Data,
      Sent {
        size: D as u16,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
    let start = now_ns.max(*free_ns);
    if start - now_ns <= buf_pkts.saturating_mul(tx_ns) && !rng.chance(loss_prob) {
      *free_ns = start + tx_ns;
      *seq += 1;
      q.push(Reverse((*free_ns + one_way_ns, *seq, Ev::Rx(pn))));
    }
  };

  let send_burst = |rec: &mut Recovery<u32>,
                    now_ns: u64,
                    free_ns: &mut u64,
                    pace_wake: &mut Option<u64>,
                    timer_gen: &mut u64,
                    rng: &mut Rng,
                    q: &mut BinaryHeap<Reverse<(u64, u64, Ev)>>,
                    seq: &mut u64| {
    loop {
      match rec.room(Time::from_nanos(now_ns), Space::Data, true) {
        Room::Octets(_) => send_one(rec, now_ns, free_ns, rng, q, seq),
        Room::Pace(until) => {
          let t = until.as_nanos();
          if pace_wake.is_none_or(|w| w <= now_ns || t < w) {
            *pace_wake = Some(t);
            push(t, Ev::Pace, q, seq);
          }
          break;
        }
        Room::Window | Room::Full => break,
      }
    }
    *timer_gen += 1;
    if let Some(dl) = rec.deadline(&view) {
      push(dl.as_nanos().max(now_ns + 1), Ev::Timer(*timer_gen), q, seq);
    }
  };

  send_burst(
    &mut rec,
    now_ns,
    &mut free_ns,
    &mut pace_wake,
    &mut timer_gen,
    &mut rng,
    &mut q,
    &mut seq,
  );

  while let Some(Reverse((t, _, ev))) = q.pop() {
    now_ns = t;
    if now_ns > end_ns {
      break;
    }
    let now = Time::from_nanos(now_ns);
    match ev {
      Ev::Pace => {
        send_burst(
          &mut rec,
          now_ns,
          &mut free_ns,
          &mut pace_wake,
          &mut timer_gen,
          &mut rng,
          &mut q,
          &mut seq,
        );
      }
      Ev::Timer(tag) => {
        if tag != timer_gen {
          continue;
        }
        let owed = rec.handle_deadline(now, &view, |_, _| {});
        for _ in 0..owed.get(Space::Data) {
          rec.probe(Space::Data, true, |_, _| {});
          send_one(&mut rec, now_ns, &mut free_ns, &mut rng, &mut q, &mut seq);
        }
        send_burst(
          &mut rec,
          now_ns,
          &mut free_ns,
          &mut pace_wake,
          &mut timer_gen,
          &mut rng,
          &mut q,
          &mut seq,
        );
      }
      Ev::Rx(pn) => {
        if rx.insert(now, pn, true, EcnCodepoint::NotEct) {
          if now_ns > skip_ns {
            delivered += D;
          }
          if rx.should_ack(now) {
            let mut buf = [0u8; 256];
            if let Some((len, _)) = rx.write(now, 256, &mut buf) {
              late_gen += 1;
              push(
                now_ns + one_way_ns,
                Ev::Ack(buf[..len].to_vec()),
                &mut q,
                &mut seq,
              );
            }
          } else if let Some(dl) = rx.ack_deadline() {
            late_gen += 1;
            push(dl.as_nanos(), Ev::LateAck(late_gen), &mut q, &mut seq);
          }
        }
      }
      Ev::LateAck(tag) => {
        if tag == late_gen && rx.should_ack(now) {
          let mut buf = [0u8; 256];
          if let Some((len, _)) = rx.write(now, 256, &mut buf) {
            push(
              now_ns + one_way_ns,
              Ev::Ack(buf[..len].to_vec()),
              &mut q,
              &mut seq,
            );
          }
        }
      }
      Ev::Ack(bytes) => {
        let (_, Frame::Ack(ack)) = decode_frame(&bytes).expect("ack") else {
          panic!("expected ACK");
        };
        let delay = Duration::from_micros(ack.ack_delay().saturating_mul(8));
        rec
          .handle_ack(now, Space::Data, &ack, delay, true, |_, _| {})
          .expect("valid ack");
        send_burst(
          &mut rec,
          now_ns,
          &mut free_ns,
          &mut pace_wake,
          &mut timer_gen,
          &mut rng,
          &mut q,
          &mut seq,
        );
      }
    }
  }

  (delivered as f64) * 8.0 / ((secs - skip_secs) as f64)
}

#[test]
fn a_line_lossless_100mbit_reaches_90_percent_for_both_algorithms() {
  if cfg!(miri) {
    let bps = simulate(
      CongestionAlgorithm::Cubic,
      LineSpec {
        rate_bps: 10_000_000,
        rtt_ms: 10,
        buf_pkts: 64,
        loss_prob: 0.0,
        secs: 2,
        skip_secs: 1,
      },
      1,
    );
    assert!(bps > 0.0);
    return;
  }
  let rate = 100_000_000u64;
  let rtt_ms = 40u64;
  let bdp_pkts = rate * rtt_ms / 8_000 / D;
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let bps = simulate(
      alg,
      LineSpec {
        rate_bps: rate,
        rtt_ms,
        buf_pkts: bdp_pkts,
        loss_prob: 0.0,
        secs: 20,
        skip_secs: 5,
      },
      1,
    );
    let util = bps / (rate as f64);
    assert!(
      util >= 0.90,
      "{alg:?} reached only {:.1}% of 100 Mbit/s (expected >= 90%)",
      util * 100.0
    );
  }
}

#[test]
fn a_line_newreno_random_loss_matches_mathis_formula_within_30_percent() {
  if cfg!(miri) {
    let bps = simulate(
      CongestionAlgorithm::NewReno,
      LineSpec {
        rate_bps: 10_000_000,
        rtt_ms: 10,
        buf_pkts: 64,
        loss_prob: 0.01,
        secs: 2,
        skip_secs: 1,
      },
      1,
    );
    assert!(bps > 0.0);
    return;
  }
  let rate = 1_000_000_000u64;
  let rtt_ms = 40u64;
  for &p in &[0.001f64, 0.01f64] {
    let mut sum = 0.0;
    for seed in 1..=3u64 {
      sum += simulate(
        CongestionAlgorithm::NewReno,
        LineSpec {
          rate_bps: rate,
          rtt_ms,
          buf_pkts: 1_000_000,
          loss_prob: p,
          secs: 40,
          skip_secs: 10,
        },
        seed,
      );
    }
    let avg = sum / 3.0;
    let mathis = 1.22 * (D as f64) * 8.0 / (0.040 * p.sqrt());
    let ratio = avg / mathis;
    assert!(
      (0.70..=1.30).contains(&ratio),
      "NewReno at p={p}: avg={:.2} Mbit/s, mathis={:.2} Mbit/s, ratio={ratio:.2}",
      avg / 1e6,
      mathis / 1e6
    );
  }
}
