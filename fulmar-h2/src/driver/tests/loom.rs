//! Exhaustive concurrency tests for the inbound credit protocol over the real [`InboundCell`],
//! [`Inbox`], shared low-window flag, and [`crate::driver::credit`] functions under `loom`.

mod first_read;
mod pool_client;

use crate::{
  driver::{
    credit::{
      CreditSink, Fault, LatePark, collect_credit, collect_on_credit, owner_poll_park, push_credit,
      reader_poll_take, set_fault, update_low_window,
    },
    tunnel::{OUTBOUND_CAP, OutboundCell},
  },
  engine::StreamKey,
};
use fulmar_proto::{
  Bytes,
  mux::{InboundCell, Inbox, Threads},
};
use loom::{
  future::block_on,
  sync::{Arc, Mutex, atomic::AtomicBool},
  thread,
};
use std::{collections::VecDeque, env, future::poll_fn, process::Command, time::Instant};

/// One unit is 4 KiB so [`InboundCell`] never joins two units into one chunk.
const UNIT: usize = 4 * 1024;
static CHUNK_4K: [u8; UNIT] = [0xA5; UNIT];

const BREAK_ENV: &str = "FULMAR_H2_LOOM_BREAK";

#[derive(Clone, Copy)]
struct World {
  name: &'static str,
  streams: usize,
  ws: usize,
  wc: usize,
  tell_at: usize,
  st: usize,
  ct: usize,
  total: usize,
}

// Per-stream unit totals are sized (A: 2, B: 3, C: 5) so each world exhausts its target
// window with at least one unit still pending while staying within the CI time budget at
// `preemption_bound = 2`.
const WORLD_A: World = World {
  name: "A",
  streams: 2,
  ws: 2,
  wc: 2,
  tell_at: 2,
  st: 1,
  ct: 1,
  total: 2,
};

const WORLD_B: World = World {
  name: "B",
  streams: 2,
  ws: 2,
  wc: 10,
  tell_at: 2,
  st: 1,
  ct: 2,
  total: 3,
};

const WORLD_C: World = World {
  name: "C",
  streams: 1,
  ws: 4,
  wc: 10,
  tell_at: 2,
  st: 1,
  ct: 2,
  total: 5,
};

fn unit_bytes() -> Bytes {
  Bytes::try_from_static(&CHUNK_4K).unwrap_or_else(|| Bytes::copy_from_slice(&CHUNK_4K))
}

/// Yields while the reader holds the cell lock on an empty poll so `loom` exercises busy-cell
/// contention during `Credit` collection and `InboundCell::push`.
fn loom_clock() -> Instant {
  thread::yield_now();
  Instant::now()
}

/// Minimal peer and core window tracker matching `h2-proto`'s threshold-or-empty release rule.
struct WindowModel {
  todo: Vec<usize>,
  sw: Vec<usize>,
  sp: Vec<usize>,
  cwin: usize,
  cp: usize,
  wc: usize,
  st: usize,
  ct: usize,
  next_stream: usize,
}

impl WindowModel {
  fn new(w: World) -> Self {
    Self {
      todo: vec![w.total; w.streams],
      sw: vec![w.ws * UNIT; w.streams],
      sp: vec![0; w.streams],
      cwin: w.wc * UNIT,
      cp: 0,
      wc: w.wc * UNIT,
      st: w.st * UNIT,
      ct: w.ct * UNIT,
      next_stream: 0,
    }
  }

  fn settle(&mut self) {
    for (sw, sp) in self.sw.iter_mut().zip(self.sp.iter_mut()) {
      if *sp > 0 && (*sp >= self.st || *sw == 0) {
        *sw += *sp;
        *sp = 0;
      }
    }
    if self.cp > 0 && (self.cp >= self.ct || self.cwin == 0) {
      self.cwin += self.cp;
      self.cp = 0;
    }
  }

  fn can_peer_send(&self) -> bool {
    if self.cwin < UNIT {
      return false;
    }
    (0..self.todo.len()).any(|i| self.todo[i] > 0 && self.sw[i] >= UNIT)
  }

  /// Sends as many units as both windows currently allow, round-robin across streams.
  fn peer_send_all(&mut self, arrived: &mut [VecDeque<Bytes>]) -> bool {
    let n = self.todo.len();
    let mut sent_any = false;
    while self.cwin >= UNIT {
      let mut sent_round = false;
      for offset in 0..n {
        let i = (self.next_stream + offset) % n;
        if self.todo[i] > 0 && self.sw[i] >= UNIT && self.cwin >= UNIT {
          self.todo[i] -= 1;
          self.sw[i] -= UNIT;
          self.cwin -= UNIT;
          arrived[i].push_back(unit_bytes());
          self.next_stream = (i + 1) % n;
          sent_any = true;
          sent_round = true;
          break;
        }
      }
      if !sent_round {
        break;
      }
    }
    sent_any
  }
}

impl CreditSink for WindowModel {
  fn consumed(&mut self, key: StreamKey, octets: usize, _caught_up: bool) {
    let idx = key.index() as usize;
    self.sp[idx] += octets;
    self.cp += octets;
    self.settle();
  }

  fn window_is_low(&self) -> bool {
    self.cwin < self.wc / 2
  }
}

fn run_world(world: World, active_fault: Fault) {
  set_fault(active_fault);
  let mut builder = loom::model::Builder::new();
  builder.preemption_bound.get_or_insert(2);
  builder.check(move || {
    let inbox = Arc::new(Inbox::<StreamKey, Threads>::new());
    let low = Arc::new(AtomicBool::new(false));
    let late_park: Option<Arc<LatePark>> =
      (active_fault == Fault::LateCheck).then(|| Arc::new(Mutex::new(None)));

    let keys: Vec<StreamKey> = (0..world.streams)
      .map(|i| StreamKey::new(i as u32, 0))
      .collect();
    let clock: fn() -> Instant = if world.streams == 1 {
      loom_clock
    } else {
      Instant::now
    };
    let cells: Vec<Arc<InboundCell<Threads>>> = (0..world.streams)
      .map(|_| InboundCell::<Threads>::new(usize::MAX, clock))
      .collect();

    let mut readers = Vec::with_capacity(world.streams);
    for i in 0..world.streams {
      let cell = Arc::clone(&cells[i]);
      let inbox = Arc::clone(&inbox);
      let low = Arc::clone(&low);
      let late_park = late_park.clone();
      let key = keys[i];
      let tell_at = world.tell_at * UNIT;
      let expected = world.total * UNIT;
      readers.push(thread::spawn(move || {
        let mut taken = VecDeque::new();
        let mut got = 0usize;
        loop {
          let (res, should_tell) = block_on(poll_fn(|cx| {
            reader_poll_take(&cell, &low, tell_at, cx, &mut taken, 1)
          }));
          got += res.bytes();
          taken.clear();
          if should_tell {
            push_credit(&inbox, key, late_park.as_deref());
          }
          if res.into_end().is_some() {
            break;
          }
        }
        assert_eq!(got, expected);
      }));
    }

    let mut model = WindowModel::new(world);
    let mut arrived: Vec<VecDeque<Bytes>> = (0..world.streams).map(|_| VecDeque::new()).collect();
    let mut in_cell = vec![0usize; world.streams];
    let mut ended = vec![false; world.streams];
    let mut was_low = false;
    let mut taken_cmds = Vec::new();

    loop {
      let mut did_work = false;
      let mut refused = false;

      // 1. Drain credit notifications from the inbox.
      inbox.take(&mut taken_cmds);
      for key in taken_cmds.drain(..) {
        let i = key.index() as usize;
        let _ = collect_on_credit(
          &mut model,
          key,
          &cells[i],
          &mut in_cell[i],
          arrived[i].is_empty(),
        );
        did_work = true;
      }

      // 2. Peer sends as soon as both windows allow.
      if model.peer_send_all(&mut arrived) {
        did_work = true;
      }

      // 3. Push arrived units into each stream's cell, then end once all units are in.
      for i in 0..world.streams {
        if !arrived[i].is_empty() {
          let added = arrived[i].len() * UNIT;
          match cells[i].push(&mut arrived[i], 0) {
            Some(pushed) => {
              in_cell[i] += added;
              let collected = pushed.collected();
              if let Some(waker) = pushed.into_waker() {
                waker.wake();
              }
              if collected > 0 {
                in_cell[i] = in_cell[i].saturating_sub(collected);
                model.consumed(keys[i], collected, in_cell[i] == 0 && arrived[i].is_empty());
              }
              did_work = true;
            }
            None => {
              did_work = true;
              refused = true;
            }
          }
        }
        if arrived[i].is_empty() && model.todo[i] == 0 && !ended[i] {
          ended[i] = true;
          if let Some(waker) = cells[i].end(Ok(None)) {
            waker.wake();
          }
          did_work = true;
        }
      }

      // 4. Low-window flag update and sweep behind the pushes.
      if update_low_window::<Threads, _>(&mut model, &low, &mut was_low, |sink| {
        let mut total = 0usize;
        for i in 0..world.streams {
          total += collect_credit(
            sink,
            keys[i],
            &cells[i],
            &mut in_cell[i],
            arrived[i].is_empty(),
          );
        }
        total
      }) {
        did_work = true;
      }

      if ended.iter().all(|&done| done) {
        break;
      }

      if refused {
        thread::yield_now();
        continue;
      }

      if !did_work && !model.can_peer_send() {
        let mut parked = false;
        block_on(poll_fn(|cx| {
          owner_poll_park(
            &inbox,
            &mut taken_cmds,
            late_park.as_deref(),
            &mut parked,
            cx,
          )
        }));
      }
    }

    for reader in readers {
      reader.join().expect("reader thread panicked");
    }
    for i in 0..world.streams {
      let _ = collect_credit(&mut model, keys[i], &cells[i], &mut in_cell[i], true);
      assert_eq!(in_cell[i], 0);
    }
    // Force flush any final sub-threshold pending credit and verify windows are whole.
    for i in 0..world.streams {
      model.sw[i] += model.sp[i];
      model.sp[i] = 0;
      assert_eq!(model.sw[i], world.ws * UNIT);
    }
    model.cwin += model.cp;
    model.cp = 0;
    assert_eq!(model.cwin, world.wc * UNIT);
  });
  set_fault(Fault::None);
}

#[test]
fn no_credit_is_ever_lost() {
  for world in [WORLD_A, WORLD_B, WORLD_C] {
    let start = Instant::now();
    run_world(world, Fault::None);
    eprintln!(
      "loom no_credit_is_ever_lost world {} ok in {:.3}s",
      world.name,
      start.elapsed().as_secs_f64()
    );
  }
}

#[test]
fn each_rule_is_needed() {
  if let Ok(case) = env::var(BREAK_ENV) {
    match case.as_str() {
      "v5" => run_world(WORLD_A, Fault::SweepFirst),
      "v2" => run_world(WORLD_A, Fault::EarlyLoad),
      "v6" => run_world(WORLD_A, Fault::LateCheck),
      "v3" => run_world(WORLD_B, Fault::NoTellAt),
      "v4" => run_world(WORLD_C, Fault::TryCredit),
      other => panic!("unknown loom fault case: {other}"),
    }
    return;
  }

  let exe = env::current_exe().expect("current test executable");
  let cases = [
    ("v5", "visit before flag", WORLD_A.name),
    ("v2", "flag loaded before count", WORLD_A.name),
    ("v6", "park without last inbox check", WORLD_A.name),
    ("v3", "no tell_at threshold", WORLD_B.name),
    ("v4", "Credit skips busy cell", WORLD_C.name),
  ];

  for (code, desc, world_name) in cases {
    let start = Instant::now();
    let out = Command::new(&exe)
      .env(BREAK_ENV, code)
      .args([
        "--exact",
        "driver::tests::loom::each_rule_is_needed",
        "--nocapture",
      ])
      .output()
      .expect("spawn loom child");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
      !out.status.success(),
      "broken rule {code} ({desc}) in world {world_name} did NOT deadlock!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
      stderr.contains("deadlock") || stdout.contains("deadlock"),
      "broken rule {code} ({desc}) in world {world_name} failed without deadlock:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    eprintln!(
      "loom each_rule_is_needed {code} ({desc}) found deadlock in world {world_name} in {:.3}s",
      start.elapsed().as_secs_f64()
    );
  }
}

#[test]
fn a_writer_never_sleeps_on_room() {
  let start = Instant::now();
  for start_hungry in [true, false] {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound.get_or_insert(2);
    builder.check(move || {
      let inbox = Arc::new(Inbox::<StreamKey, Threads>::new());
      let cell = OutboundCell::<Threads>::new();
      let key = StreamKey::new(0, 0);

      let w_inbox = Arc::clone(&inbox);
      let w_cell = Arc::clone(&cell);
      let writer = thread::spawn(move || {
        let first = vec![0xABu8; OUTBOUND_CAP];
        let mut off = 0usize;
        while off < first.len() {
          let n = block_on(poll_fn(|cx| {
            let (poll, tell) = w_cell.poll_write(cx, &first[off..]);
            if tell {
              let _ = w_inbox.push(key, None);
            }
            poll
          }))
          .expect("first write");
          off += n;
        }

        let second = vec![0xCDu8; 4 * 1024];
        let mut off2 = 0usize;
        while off2 < second.len() {
          let n = block_on(poll_fn(|cx| {
            let (poll, tell) = w_cell.poll_write(cx, &second[off2..]);
            if tell {
              let _ = w_inbox.push(key, None);
            }
            poll
          }))
          .expect("second write");
          off2 += n;
        }

        let (close_poll, tell) = w_cell.poll_close();
        assert!(matches!(close_poll, std::task::Poll::Ready(Ok(()))));
        if tell {
          let _ = w_inbox.push(key, None);
        }
      });

      let mut taken_cmds = Vec::new();
      let mut got = 0usize;
      let mut wants = start_hungry;
      let mut hungry_flips = 0usize;
      let mut ended = false;

      loop {
        let mut did_work = false;
        inbox.take(&mut taken_cmds);
        for _k in taken_cmds.drain(..) {
          did_work = true;
          if let Some(taken) = cell.take(wants) {
            if let Some(waker) = taken.waker {
              waker.wake();
            }
            got += taken.data.len();
            if taken.ended {
              ended = true;
            }
            if !taken.data.is_empty() && wants {
              wants = false;
            }
          }
        }

        if ended {
          break;
        }

        if !wants && hungry_flips < 3 {
          // Simulate `Engine::next_hungry()` waking a previously backpressured stream.
          hungry_flips += 1;
          wants = true;
          if let Some(taken) = cell.take(true) {
            did_work = true;
            if let Some(waker) = taken.waker {
              waker.wake();
            }
            got += taken.data.len();
            if taken.ended {
              ended = true;
              break;
            }
            if !taken.data.is_empty() {
              wants = false;
            }
          }
        }

        if !did_work {
          let mut parked = false;
          block_on(poll_fn(|cx| {
            if !parked {
              inbox.take(&mut taken_cmds);
              if !taken_cmds.is_empty() {
                return std::task::Poll::Ready(());
              }
              parked = true;
              if inbox.poll_park(cx).is_ready() {
                return std::task::Poll::Ready(());
              }
              return std::task::Poll::Pending;
            }
            std::task::Poll::Ready(())
          }));
        }
      }

      writer.join().expect("writer thread panicked");
      assert_eq!(got, OUTBOUND_CAP + 4 * 1024);
      assert!(ended);
    });
  }
  eprintln!(
    "loom a_writer_never_sleeps_on_room ok in {:.3}s",
    start.elapsed().as_secs_f64()
  );
}
