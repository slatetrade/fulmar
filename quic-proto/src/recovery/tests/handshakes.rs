//! Two `Recovery` + `Received` instances running a simulated QUIC handshake
//! over a lossy link (2–30% loss for an initial window, then clean) across
//! 20,000 seeds. Every handshake must complete and confirm without stalling.

use core::{cmp::Reverse, time::Duration};
use std::{
  collections::{BTreeSet, BinaryHeap, VecDeque},
  vec::Vec,
};

use crate::{
  frame::{Frame, decode_frame},
  limits::{CongestionAlgorithm, Limits},
  received::{EcnCodepoint, Received, Space},
  time::Time,
};

use super::{
  super::{Fate, INITIAL_DATAGRAM, Recovery, Room, Sent, View},
  MS, Rng,
};

#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Default)]
struct Frag {
  kind: u8,
  index: u16,
}

const FRAG_CI: u8 = 1;
const FRAG_SI: u8 = 2;
const FRAG_SH: u8 = 3;
const FRAG_CH: u8 = 4;
const FRAG_DONE: u8 = 5;
const FRAG_BULK: u8 = 6;

#[derive(Clone, Eq, PartialEq)]
struct WirePkt {
  space: Space,
  number: u64,
  frag: Option<Frag>,
  eliciting: bool,
  ack: Option<Vec<u8>>,
}

#[derive(Eq, PartialEq)]
enum Event {
  Rx { to_client: bool, pkt: WirePkt },
  Timer { to_client: bool, tag: u64 },
}

impl Ord for Event {
  fn cmp(&self, other: &Self) -> core::cmp::Ordering {
    // Ties are already broken by the sequence counter in the heap tuple.
    let a = matches!(self, Self::Timer { .. });
    let b = matches!(other, Self::Timer { .. });
    a.cmp(&b)
  }
}

impl PartialOrd for Event {
  fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

struct Config {
  ci: u16,
  si: u16,
  sh: u16,
  ch: u16,
  sb: u16,
  cb: u16,
  owd_ns: u64,
  jit_ns: u64,
  loss: f64,
  until_ns: u64,
}

impl Config {
  fn sample(rng: &mut Rng) -> Self {
    let pick_u16 = |r: &mut Rng, xs: &[u16]| xs[r.range_usize(xs.len())];
    let pick_u64 = |r: &mut Rng, xs: &[u64]| xs[r.range_usize(xs.len())];
    let pick_f64 = |r: &mut Rng, xs: &[f64]| xs[r.range_usize(xs.len())];
    Self {
      ci: pick_u16(rng, &[1, 2]),
      si: pick_u16(rng, &[1, 2]),
      sh: 1 + rng.range(12) as u16,
      ch: 1 + rng.range(8) as u16,
      sb: pick_u16(rng, &[0, 0, 50]),
      cb: pick_u16(rng, &[0, 50]),
      owd_ns: pick_u64(rng, &[1, 10, 50, 100]) * MS,
      jit_ns: pick_u64(rng, &[0, 0, 2]) * MS,
      loss: pick_f64(rng, &[0.02, 0.05, 0.10, 0.20, 0.30]),
      until_ns: pick_u64(rng, &[200, 500, 1_500]) * MS,
    }
  }
}

struct Endpoint {
  client: bool,
  rec: Recovery<Frag>,
  rx: [Received; 3],
  wait: [VecDeque<Frag>; 3],
  since: [Option<Time>; 2],
  have: [BTreeSet<Frag>; 3],
  keys: [bool; 3],
  dead: [bool; 3],
  probes: [u8; 3],
  complete: bool,
  confirmed: bool,
  valid: bool,
  rx_pkts: u64,
  tx_pkts: u64,
  bulk: u16,
  seq: u16,
  heard: Time,
  timer_gen: u64,
}

impl Endpoint {
  fn new(client: bool, alg: CongestionAlgorithm) -> Self {
    let limits = Limits::new().with_congestion(alg);
    Self {
      client,
      rec: Recovery::new(client, limits),
      rx: [
        Received::new(Space::Initial),
        Received::new(Space::Handshake),
        Received::new(Space::Data),
      ],
      wait: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
      since: [None, None],
      have: [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()],
      keys: [true, false, false],
      dead: [false, false, false],
      probes: [0, 0, 0],
      complete: false,
      confirmed: false,
      valid: client,
      rx_pkts: 0,
      tx_pkts: 0,
      bulk: 0,
      seq: 0,
      heard: Time::from_nanos(0),
      timer_gen: 0,
    }
  }

  fn may_send(&self) -> bool {
    self.valid || self.tx_pkts < self.rx_pkts.saturating_mul(3)
  }

  fn view(&self) -> View {
    View {
      client: self.client,
      confirmed: self.confirmed,
      keys: self.keys,
      waiting: self.since,
      heard: self.heard,
      may_send: self.may_send(),
    }
  }

  fn enqueue(&mut self, now: Time, sp: Space, frag: Frag) {
    let i = sp.index();
    if self.dead[i] {
      return;
    }
    if self.wait[i].is_empty() && i < 2 {
      self.since[i] = Some(now);
    }
    self.wait[i].push_back(frag);
  }

  fn pop_wait(&mut self, sp: Space) -> Option<Frag> {
    let i = sp.index();
    let f = self.wait[i].pop_front();
    if self.wait[i].is_empty() && i < 2 {
      self.since[i] = None;
    }
    f
  }

  fn drop_space(&mut self, sp: Space) {
    let i = sp.index();
    if self.dead[i] {
      return;
    }
    self.dead[i] = true;
    self.keys[i] = false;
    self.wait[i].clear();
    if i < 2 {
      self.since[i] = None;
    }
    self.probes[i] = 0;
    self.rec.discard(sp, |_, _| {});
  }

  fn confirm(&mut self) {
    self.confirmed = true;
    self.drop_space(Space::Handshake);
  }

  fn has_all(&self, sp: Space, kind: u8, count: u16) -> bool {
    (0..count).all(|idx| self.have[sp.index()].contains(&Frag { kind, index: idx }))
  }
}

struct Sim {
  rng: Rng,
  cfg: Config,
  now_ns: u64,
  seq: u64,
  q: BinaryHeap<Reverse<(u64, u64, Event)>>,
  client: Endpoint,
  server: Endpoint,
}

impl Sim {
  fn new(seed: u64) -> Self {
    let mut rng = Rng::new(seed ^ 0x4a1d_54a4_e000_0001);
    let cfg = Config::sample(&mut rng);
    let alg = if seed % 2 == 0 {
      CongestionAlgorithm::Cubic
    } else {
      CongestionAlgorithm::NewReno
    };
    let mut sim = Self {
      rng,
      cfg,
      now_ns: 0,
      seq: 0,
      q: BinaryHeap::new(),
      client: Endpoint::new(true, alg),
      server: Endpoint::new(false, alg),
    };
    let ci = sim.cfg.ci;
    for i in 0..ci {
      sim.client.enqueue(
        Time::from_nanos(0),
        Space::Initial,
        Frag {
          kind: FRAG_CI,
          index: i,
        },
      );
    }
    sim.flush(true);
    sim
  }

  fn side_mut(&mut self, is_client: bool) -> &mut Endpoint {
    if is_client {
      &mut self.client
    } else {
      &mut self.server
    }
  }

  fn push(&mut self, at_ns: u64, ev: Event) {
    self.seq += 1;
    self.q.push(Reverse((at_ns, self.seq, ev)));
  }

  fn emit(&mut self, is_client: bool, sp: Space, frag: Option<Frag>, eliciting: bool) {
    let now = Time::from_nanos(self.now_ns);
    let side = self.side_mut(is_client);
    if let Some(f) = frag {
      assert!(side.rec.item(sp, f));
    }
    let ack = if side.rx[sp.index()].should_ack(now) {
      let mut buf = [0u8; 256];
      side.rx[sp.index()]
        .write(now, 256, &mut buf)
        .map(|(len, _)| buf[..len].to_vec())
    } else {
      None
    };
    side.tx_pkts += 1;
    let size = if eliciting {
      INITIAL_DATAGRAM as u16
    } else {
      40
    };
    let number = side.rec.sent(
      now,
      sp,
      Sent {
        size,
        eliciting,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
    if is_client && sp == Space::Handshake {
      side.drop_space(Space::Initial);
    }
    let drop_it = self.now_ns < self.cfg.until_ns && self.rng.chance(self.cfg.loss);
    if !drop_it {
      let jitter = if self.cfg.jit_ns > 0 {
        self.rng.range(self.cfg.jit_ns)
      } else {
        0
      };
      let arrival = self.now_ns + self.cfg.owd_ns + jitter;
      self.push(
        arrival,
        Event::Rx {
          to_client: !is_client,
          pkt: WirePkt {
            space: sp,
            number,
            frag,
            eliciting,
            ack,
          },
        },
      );
    }
  }

  fn take_frag(&mut self, is_client: bool, sp: Space, probe: bool) -> Option<Frag> {
    let now = Time::from_nanos(self.now_ns);
    let side = self.side_mut(is_client);
    if probe {
      let waits = !side.wait[sp.index()].is_empty() || (sp == Space::Data && side.bulk > 0);
      let mut stolen = Vec::new();
      side.rec.probe(sp, waits, |frag, fate| {
        if fate == Fate::Lost {
          stolen.push(frag);
        }
      });
      for f in stolen {
        side.enqueue(now, sp, f);
      }
    }
    if let Some(f) = side.pop_wait(sp) {
      return Some(f);
    }
    if sp == Space::Data && side.bulk > 0 {
      side.bulk -= 1;
      side.seq += 1;
      return Some(Frag {
        kind: FRAG_BULK,
        index: side.seq,
      });
    }
    None
  }

  fn flush(&mut self, is_client: bool) {
    let now = Time::from_nanos(self.now_ns);
    for sp in Space::ALL {
      loop {
        let can = {
          let s = self.side_mut(is_client);
          s.keys[sp.index()] && s.probes[sp.index()] > 0 && s.may_send()
        };
        if !can {
          break;
        }
        self.side_mut(is_client).probes[sp.index()] -= 1;
        let frag = self.take_frag(is_client, sp, true);
        self.emit(is_client, sp, frag, true);
      }
    }

    for sp in Space::ALL {
      loop {
        let (has_key, may, confirmed) = {
          let s = self.side_mut(is_client);
          (s.keys[sp.index()], s.may_send(), s.confirmed)
        };
        if !has_key || !may {
          break;
        }
        let room = self.side_mut(is_client).rec.room(now, sp, confirmed);
        match room {
          Room::Octets(_) => {
            let Some(frag) = self.take_frag(is_client, sp, false) else {
              break;
            };
            self.emit(is_client, sp, Some(frag), true);
          }
          Room::Pace(until) => {
            let s = self.side_mut(is_client);
            s.timer_gen += 1;
            let tag = s.timer_gen;
            self.push(
              until.as_nanos().max(self.now_ns + 1),
              Event::Timer {
                to_client: is_client,
                tag,
              },
            );
            break;
          }
          Room::Window | Room::Full => break,
        }
      }
      // ACK-only packets never ask `room()`.
      let send_ack = {
        let s = self.side_mut(is_client);
        s.keys[sp.index()] && s.may_send() && s.rx[sp.index()].should_ack(now)
      };
      if send_ack {
        self.emit(is_client, sp, None, false);
      }
    }
    self.arm(is_client);
  }

  fn arm(&mut self, is_client: bool) {
    let dl = {
      let s = self.side_mut(is_client);
      let view = s.view();
      let mut best = s.rec.deadline(&view);
      for sp in Space::ALL {
        if s.keys[sp.index()]
          && let Some(a) = s.rx[sp.index()].ack_deadline()
        {
          best = Some(best.map_or(a, |b| b.min(a)));
        }
      }
      best
    };
    let s = self.side_mut(is_client);
    s.timer_gen += 1;
    let tag = s.timer_gen;
    if let Some(at) = dl {
      self.push(
        at.as_nanos().max(self.now_ns),
        Event::Timer {
          to_client: is_client,
          tag,
        },
      );
    }
  }

  fn on_timer(&mut self, is_client: bool, tag: u64) {
    if self.side_mut(is_client).timer_gen != tag {
      return;
    }
    let now = Time::from_nanos(self.now_ns);
    let (owed, lost) = {
      let s = self.side_mut(is_client);
      let view = s.view();
      let mut lost = Vec::new();
      let owed = s.rec.handle_deadline(now, &view, |frag, fate| {
        if fate == Fate::Lost {
          lost.push(frag);
        }
      });
      (owed, lost)
    };
    {
      let s = self.side_mut(is_client);
      for f in lost {
        let sp = frag_space(f.kind);
        s.enqueue(now, sp, f);
      }
      for sp in Space::ALL {
        let count = owed.get(sp);
        if count > 0 {
          s.probes[sp.index()] = s.probes[sp.index()].saturating_add(count);
        }
      }
    }
    self.flush(is_client);
  }

  fn on_rx(&mut self, is_client: bool, pkt: WirePkt) {
    let now = Time::from_nanos(self.now_ns);
    let sp = pkt.space;
    {
      let s = self.side_mut(is_client);
      s.rx_pkts += 1;
      s.heard = now;
      if s.dead[sp.index()]
        || !s.keys[sp.index()]
        || (!is_client && sp == Space::Data && !s.complete)
      {
        // Unreadable packet still grants server anti-amplification credit.
        self.flush(is_client);
        return;
      }
      if !s.rx[sp.index()].insert(now, pkt.number, pkt.eliciting, EcnCodepoint::NotEct) {
        return;
      }
      if !is_client && sp == Space::Handshake {
        s.valid = true;
        s.drop_space(Space::Initial);
      }
      if let Some(ack_bytes) = pkt.ack {
        let (_, Frame::Ack(ack)) = decode_frame(&ack_bytes).expect("ack") else {
          panic!("expected ACK");
        };
        let confirmed = s.confirmed;
        let mut lost = Vec::new();
        s.rec
          .handle_ack(now, sp, &ack, Duration::ZERO, confirmed, |frag, fate| {
            if fate == Fate::Lost {
              lost.push(frag);
            }
          })
          .expect("valid ack");
        for f in lost {
          s.enqueue(now, sp, f);
        }
        if sp == Space::Data && is_client && !s.confirmed {
          s.confirm();
        }
      }
      if let Some(f) = pkt.frag {
        s.have[sp.index()].insert(f);
      }
    }

    let cfg_ci = self.cfg.ci;
    let cfg_si = self.cfg.si;
    let cfg_sh = self.cfg.sh;
    let cfg_ch = self.cfg.ch;
    let cfg_sb = self.cfg.sb;
    let cfg_cb = self.cfg.cb;
    {
      let s = self.side_mut(is_client);
      if !is_client {
        if !s.keys[Space::Handshake.index()]
          && !s.dead[Space::Handshake.index()]
          && s.has_all(Space::Initial, FRAG_CI, cfg_ci)
        {
          s.keys[Space::Handshake.index()] = true;
          s.keys[Space::Data.index()] = true;
          for i in 0..cfg_si {
            s.enqueue(
              now,
              Space::Initial,
              Frag {
                kind: FRAG_SI,
                index: i,
              },
            );
          }
          for i in 0..cfg_sh {
            s.enqueue(
              now,
              Space::Handshake,
              Frag {
                kind: FRAG_SH,
                index: i,
              },
            );
          }
          s.bulk = cfg_sb;
        }
        if !s.complete && s.has_all(Space::Handshake, FRAG_CH, cfg_ch) {
          s.complete = true;
          s.confirmed = true;
          s.enqueue(
            now,
            Space::Data,
            Frag {
              kind: FRAG_DONE,
              index: 0,
            },
          );
          s.drop_space(Space::Handshake);
        }
      } else {
        if !s.keys[Space::Handshake.index()]
          && !s.dead[Space::Handshake.index()]
          && s.has_all(Space::Initial, FRAG_SI, cfg_si)
        {
          s.keys[Space::Handshake.index()] = true;
        }
        if s.keys[Space::Handshake.index()]
          && !s.complete
          && s.has_all(Space::Handshake, FRAG_SH, cfg_sh)
        {
          s.complete = true;
          s.keys[Space::Data.index()] = true;
          for i in 0..cfg_ch {
            s.enqueue(
              now,
              Space::Handshake,
              Frag {
                kind: FRAG_CH,
                index: i,
              },
            );
          }
          s.bulk = cfg_cb;
        }
        if s.have[Space::Data.index()].contains(&Frag {
          kind: FRAG_DONE,
          index: 0,
        }) && !s.confirmed
        {
          s.confirm();
        }
      }
    }
    self.flush(is_client);
  }

  fn run(&mut self) -> Option<u64> {
    let limit_ns = 30_000 * MS;
    while let Some(Reverse((t, _, ev))) = self.q.pop() {
      self.now_ns = t;
      if t > limit_ns {
        return None;
      }
      match ev {
        Event::Rx { to_client, pkt } => self.on_rx(to_client, pkt),
        Event::Timer { to_client, tag } => self.on_timer(to_client, tag),
      }
      if self.client.confirmed && self.server.complete {
        return Some(self.now_ns);
      }
    }
    None
  }
}

fn frag_space(kind: u8) -> Space {
  match kind {
    FRAG_CI | FRAG_SI => Space::Initial,
    FRAG_SH | FRAG_CH => Space::Handshake,
    _ => Space::Data,
  }
}

#[test]
fn handshakes_never_stall_across_20_000_lossy_seeds() {
  let runs = if cfg!(miri) { 16 } else { 20_000 };
  let mut stalls = 0u64;
  for seed in 0..runs {
    if Sim::new(seed).run().is_none() {
      stalls += 1;
    }
  }
  assert_eq!(stalls, 0, "{stalls} of {runs} lossy handshakes stalled");
}
