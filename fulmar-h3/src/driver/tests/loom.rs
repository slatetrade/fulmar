//! Exhaustive concurrency models under `loom` exercising production [`fill_port`], [`settle_port`],
//! [`cut_port`], [`carry_collect`], [`finish_ports_with`], and [`Received`] over the real
//! [`InboundCell`], [`Inbox`], and [`Reply`].

use crate::{
  ClientOptions, Limits,
  driver::{
    body::{BodyReader, HowRead, LoomFault, Received, set_loom_fault},
    client::Handle,
    owner::{Command, Hub, Published, answer_reply},
    ports::{
      FillOutcome, Open, OpenBody, OwnerAnswer, Port, PortBody, Ports, carry_collect, cut_port,
      fill_port, finish_ports_with, settle_port,
    },
    tunnel::{OUTBOUND_CAP, OutboundCell},
  },
  engine::{BodyRead, Client, ClientConfig, ConnId, Stats, StreamKey},
};
use fulmar_net::Change;
use fulmar_proto::{
  BodyLength, BodySource, Bytes, ConnectInfo, Error, ErrorKind, Fields, Request, RequestHead,
  RequestOptions, RetryClass, SendError,
  mux::{Flag, InboundCell, Inbox, Reply, Threads},
};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, crypto::kx::NamedGroup,
};
use loom::{
  future::block_on,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  thread,
};
use std::{
  collections::VecDeque, env, future::poll_fn, process::Command as ProcessCommand, sync::OnceLock,
  task::Poll, time::Instant,
};

/// 4 KiB unit so `InboundCell` never coalesces two chunks into one.
const UNIT: usize = 4 * 1024;
const TOTAL_CHUNKS: usize = 5;
const CELL_CHUNKS: usize = 2;
const BREAK_ENV: &str = "FULMAR_H3_LOOM_BREAK";

fn unit_chunk(tag: u8) -> Bytes {
  Bytes::from(vec![tag; UNIT])
}

fn loom_key(index: u32) -> StreamKey {
  StreamKey {
    conn: ConnId {
      index: 0,
      generation: 1,
    },
    index,
    generation: 1,
  }
}

/// Yields while a reader holds the `InboundCell` lock on an empty poll so `loom` exercises
/// contended `cell.push(...) == None` paths.
fn loom_clock() -> Instant {
  thread::yield_now();
  Instant::now()
}

fn dummy_client_config() -> std::sync::Arc<ClientConfig> {
  static CFG: OnceLock<std::sync::Arc<ClientConfig>> = OnceLock::new();
  CFG
    .get_or_init(|| {
      #[cfg(feature = "tls-aws-lc-rs")]
      let base = &fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
      #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
      let base = &fulmar_tls::rustls_ring::DEFAULT_PROVIDER;
      let mut p = base.clone();
      p.kx_groups
        .to_mut()
        .retain(|g| g.name() == NamedGroup::X25519);
      let tls = RustlsClientConfig::builder(std::sync::Arc::new(p))
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .unwrap();
      let mut opts = ClientOptions::new(std::sync::Arc::new(tls));
      opts = opts.with_limits(Limits::client().with_body_buffer(CELL_CHUNKS * UNIT));
      ClientConfig::new(opts).unwrap()
    })
    .clone()
}

/// Deterministic in-memory `BodyReader` matching `Engine::read_body` (`Readable` only after `Wait`,
/// never after `More`).
struct FakeReader {
  total: usize,
  arrived: usize,
  read: usize,
  released: usize,
  read_max: usize,
}

impl FakeReader {
  fn new(total: usize, read_max: usize) -> Self {
    Self {
      total,
      arrived: 0,
      read: 0,
      released: 0,
      read_max,
    }
  }

  fn arrive_next(&mut self) -> bool {
    if self.arrived < self.total {
      self.arrived += 1;
      true
    } else {
      false
    }
  }
}

impl BodyReader for FakeReader {
  fn read_body(
    &mut self,
    _key: StreamKey,
    room: usize,
    out: &mut VecDeque<Bytes>,
  ) -> Result<BodyRead, Error> {
    let max_by_room = (room / UNIT).max(usize::from(room > 0));
    let avail = self.arrived.saturating_sub(self.read);
    let take = avail.min(self.read_max).min(max_by_room);
    for _ in 0..take {
      let tag = (self.read + 1) as u8;
      out.push_back(unit_chunk(tag));
      self.read += 1;
    }
    if take > 0 {
      thread::yield_now();
    }
    if self.read < self.arrived {
      Ok(BodyRead::More)
    } else if self.read == self.total {
      Ok(BodyRead::End)
    } else {
      Ok(BodyRead::Wait)
    }
  }

  fn read_body_into(
    &mut self,
    _key: StreamKey,
    room: usize,
    out: &mut Vec<u8>,
  ) -> Result<BodyRead, Error> {
    let max_by_room = (room / UNIT).max(usize::from(room > 0));
    let avail = self.arrived.saturating_sub(self.read);
    let take = avail.min(self.read_max).min(max_by_room);
    for _ in 0..take {
      let tag = (self.read + 1) as u8;
      out.extend_from_slice(&vec![tag; UNIT]);
      self.read += 1;
    }
    if self.read < self.arrived {
      Ok(BodyRead::More)
    } else if self.read == self.total {
      Ok(BodyRead::End)
    } else {
      Ok(BodyRead::Wait)
    }
  }

  fn take_trailers(&mut self, _key: StreamKey) -> Option<Fields> {
    None
  }

  fn failure(&mut self, _key: StreamKey) -> Option<(Error, Option<RequestHead>)> {
    None
  }

  fn release(&mut self, _key: StreamKey) {
    self.released += 1;
  }
}

#[derive(Clone, Copy)]
enum ReaderMode {
  ReadAll,
  CollectAfterFirst,
  DropAfterSecond,
}

fn setup_stream_port(
  hub: &Arc<Hub<Client, Threads>>,
  key: StreamKey,
) -> (Ports<Threads>, Received<Client, Threads>) {
  let cell = InboundCell::<Threads>::new(CELL_CHUNKS * UNIT, loom_clock);
  let reply = Reply::<OwnerAnswer<Threads>, Threads>::new();
  let mut port = Port::new(
    reply,
    PortBody::Known {
      data: Bytes::new(),
      trailers: None,
    },
    None,
    RequestOptions::default(),
    None,
  );
  port.role.reply = None;
  port.cell = Some(cell.clone());
  port.reads = true;
  let mut ports = Ports::new();
  ports.insert(key, port);
  let received = Received::new(hub.clone(), key, cell, BodyLength::Unknown);
  (ports, received)
}

fn run_finish_loom(
  hub: &Arc<Hub<Client, Threads>>,
  ports: &mut Ports<Threads>,
  commands: &mut Vec<Command<Client, Threads>>,
  reader: &mut FakeReader,
) {
  let now = Instant::now();
  let refusal = Error::new(ErrorKind::Closed, RetryClass::Unprocessed);
  let fallback = Error::new(ErrorKind::Closed, RetryClass::Unknown);
  hub.store_refusal_once(refusal.clone());

  let mut wake = Vec::new();
  let fault = crate::driver::body::loom_fault();

  if fault == LoomFault::Order {
    finish_ports_with(ports, Some(reader), &fallback, &mut wake);
    thread::yield_now();
  }

  let rest = hub.inbox.close();
  commands.extend(rest);

  if fault == LoomFault::FinBox {
    commands.clear();
  } else {
    let drained = core::mem::take(commands);
    for cmd in drained {
      match cmd {
        Command::Open(open) => {
          let reply = open.reply.clone();
          let req = open.into_request();
          let err = SendError::new(refusal.clone(), req.map(Box::new));
          if let Some(w) = reply.put(OwnerAnswer::Err(err)) {
            wake.push(w);
          }
        }
        Command::Collect(col) => {
          if let Some(cut_key) = carry_collect(ports, *col, 64 * 1024, now, &mut wake) {
            let _ = cut_port(ports, cut_key, reader);
          }
        }
        Command::Cancel(reply) => {
          if let Some(k) = ports.find_by_reply(&reply) {
            if let Some(p) = ports.get_mut(k) {
              p.role.reply = None;
            }
            let _ = cut_port(ports, k, reader);
          }
        }
        Command::Released(k, how) => {
          if let Some(p) = ports.get_mut(k) {
            p.reads = false;
          }
          match how {
            HowRead::Whole => {
              let _ = settle_port(ports, k, reader);
            }
            HowRead::Cut | HowRead::Closed => {
              let _ = cut_port(ports, k, reader);
            }
          }
        }
        _ => {}
      }
    }
  }

  if fault != LoomFault::Order {
    finish_ports_with(ports, Some(reader), &fallback, &mut wake);
  }

  for w in wake {
    w.wake();
  }
}

fn run_nobody_sleeps_case(mode: ReaderMode, arrival_burst: usize, read_max: usize, bound: usize) {
  let cfg = dummy_client_config();
  let mut builder = loom::model::Builder::new();
  builder.preemption_bound = Some(bound);
  builder.check(move || {
    let hub = Arc::new(Hub::<Client, Threads>::new(
      Stats::default(),
      loom_clock,
      cfg.clone(),
    ));
    let key = loom_key(0);
    let (mut ports, received) = setup_stream_port(&hub, key);
    let reader_done = Arc::new(AtomicBool::new(false));
    let reader_done_c = reader_done.clone();

    let reader_thread = thread::spawn(move || {
      let mut src = Box::new(received);
      let mut got_tags = Vec::new();
      match mode {
        ReaderMode::ReadAll => {
          block_on(async {
            while let Some(item) = poll_fn(|cx| src.poll_data(cx)).await {
              let chunk = item.expect("clean body chunk");
              assert_eq!(chunk.len(), UNIT);
              got_tags.push(chunk[0]);
            }
          });
          src.complete();
          assert_eq!(got_tags, vec![1, 2, 3, 4, 5]);
        }
        ReaderMode::CollectAfterFirst => {
          block_on(async {
            let first = poll_fn(|cx| src.poll_data(cx))
              .await
              .expect("first chunk")
              .expect("ok");
            assert_eq!(first.len(), UNIT);
            got_tags.push(first[0]);
            let rest = poll_fn(|cx| src.poll_collect(cx, 10 * UNIT).unwrap())
              .await
              .expect("collect ok");
            assert_eq!(rest.len(), (TOTAL_CHUNKS - 1) * UNIT);
            for c in rest.chunks(UNIT) {
              got_tags.push(c[0]);
            }
          });
          src.complete();
          assert_eq!(got_tags, vec![1, 2, 3, 4, 5]);
        }
        ReaderMode::DropAfterSecond => {
          block_on(async {
            for expected in 1u8..=2 {
              let chunk = poll_fn(|cx| src.poll_data(cx))
                .await
                .expect("chunk")
                .expect("ok");
              assert_eq!(chunk.len(), UNIT);
              assert_eq!(chunk[0], expected);
            }
          });
          drop(src);
        }
      }
      reader_done_c.store(true, Ordering::Release);
    });

    let mut fake = FakeReader::new(TOTAL_CHUNKS, read_max);
    let mut commands = Vec::new();
    let mut news_keys = Vec::new();
    let now = Instant::now();

    loop {
      let mut did = false;
      let mut refused = false;
      hub.inbox.take(&mut commands);
      let drained = core::mem::take(&mut commands);
      for cmd in drained {
        did = true;
        match cmd {
          Command::Room(k) => {
            if let Some(p) = ports.get_mut(k) {
              p.is_stopped = false;
            }
            ports.mark_news(k);
          }
          Command::Collect(col) => {
            let mut wake = Vec::new();
            if let Some(ck) = carry_collect(&mut ports, *col, 64 * 1024, now, &mut wake) {
              let _ = cut_port(&mut ports, ck, &mut fake);
            }
            for w in wake {
              w.wake();
            }
          }
          Command::Released(k, how) => {
            if let Some(p) = ports.get_mut(k) {
              p.reads = false;
            }
            match how {
              HowRead::Whole => {
                let _ = settle_port(&mut ports, k, &mut fake);
              }
              HowRead::Cut | HowRead::Closed => {
                let _ = cut_port(&mut ports, k, &mut fake);
              }
            }
          }
          _ => {}
        }
      }

      if ports.is_empty() {
        break;
      }

      // Arrive chunks one at a time (or in bursts when testing `nomore`).
      let mut arrived_any = false;
      for _ in 0..arrival_burst {
        if fake.arrive_next() {
          arrived_any = true;
        }
      }
      if arrived_any
        && ports
          .get(key)
          .is_some_and(|p| p.collecting.is_some() || (!p.is_stopped && !p.cell_ended))
      {
        ports.mark_news(key);
        did = true;
      }

      ports.take_news(&mut news_keys);
      let mut wake = Vec::new();
      for &k in &news_keys {
        if let Some(port) = ports.get_mut(k) {
          port.news = false;
          match fill_port(k, port, &mut fake, &mut wake) {
            FillOutcome::Done => {
              let _ = settle_port(&mut ports, k, &mut fake);
            }
            FillOutcome::Retry => {
              did = true;
              refused = true;
              ports.mark_news(k);
            }
            FillOutcome::Cut => {
              did = true;
              let _ = cut_port(&mut ports, k, &mut fake);
            }
          }
        }
      }
      for w in wake {
        w.wake();
      }

      if ports.is_empty() {
        break;
      }

      if refused {
        // Yield when `InboundCell::push` was refused so the reader holding the lock can finish.
        thread::yield_now();
        continue;
      }

      if !did {
        let mut parked = false;
        block_on(poll_fn(|cx| {
          if parked {
            return Poll::Ready(());
          }
          parked = true;
          hub.inbox.poll_park(cx)
        }));
      }
    }

    reader_thread.join().expect("reader thread failed");
    assert!(reader_done.load(Ordering::Acquire));
    assert_eq!(fake.released, 1, "key must be released exactly once");
  });
}

#[derive(Clone, Copy)]
enum OwnerGoKind {
  Reader,
  Collector,
  OpenCaller,
}

fn run_owner_goes_case(kind: OwnerGoKind, stop_after_step: usize, bound: usize) {
  let cfg = dummy_client_config();
  let mut builder = loom::model::Builder::new();
  builder.preemption_bound = Some(bound);
  builder.check(move || {
    let hub = Arc::new(Hub::<Client, Threads>::new(
      Stats::default(),
      loom_clock,
      cfg.clone(),
    ));
    let key = loom_key(0);
    let (mut ports, received) = setup_stream_port(&hub, key);
    let mut fake = FakeReader::new(3, 1);

    let caller_hub = hub.clone();
    let caller_thread = thread::spawn(move || match kind {
      OwnerGoKind::Reader => {
        let mut src = Box::new(received);
        block_on(async {
          while let Some(item) = poll_fn(|cx| src.poll_data(cx)).await {
            if item.is_err() {
              break;
            }
          }
        });
        drop(src);
      }
      OwnerGoKind::Collector => {
        let mut src = Box::new(received);
        block_on(async {
          let _ = poll_fn(|cx| src.poll_collect(cx, 10 * UNIT).unwrap()).await;
        });
        drop(src);
      }
      OwnerGoKind::OpenCaller => {
        drop(received);
        block_on(async {
          let req = Request::get("https://localhost/test").unwrap();
          let (head, _body, options) = req.into_parts();
          let reply = Reply::<OwnerAnswer<Threads>, Threads>::new();
          let open = Box::new(Open {
            head,
            length: BodyLength::Exact(0),
            body: OpenBody::Known {
              data: Bytes::new(),
              trailers: None,
            },
            options,
            total: None,
            reply: reply.clone(),
          });
          if caller_hub.inbox.push(Command::Open(open), Some(8)).is_ok() {
            let ans = poll_fn(|cx| reply.poll_take(cx)).await;
            assert!(matches!(ans, OwnerAnswer::Err(_)));
          }
        });
      }
    });

    let mut commands = Vec::new();
    let mut news_keys = Vec::new();
    let now = Instant::now();

    for step in 0..stop_after_step {
      hub.inbox.take(&mut commands);
      let drained = core::mem::take(&mut commands);
      for cmd in drained {
        match cmd {
          Command::Open(open) => {
            let mut p = Port::new(
              open.reply,
              PortBody::Known {
                data: Bytes::new(),
                trailers: None,
              },
              None,
              open.options,
              None,
            );
            p.reads = false;
            ports.insert(loom_key(1), p);
          }
          Command::Room(k) => {
            if let Some(p) = ports.get_mut(k) {
              p.is_stopped = false;
            }
            ports.mark_news(k);
          }
          Command::Collect(col) => {
            let mut wake = Vec::new();
            if let Some(ck) = carry_collect(&mut ports, *col, 64 * 1024, now, &mut wake) {
              let _ = cut_port(&mut ports, ck, &mut fake);
            }
            for w in wake {
              w.wake();
            }
          }
          Command::Released(k, how) => {
            if let Some(p) = ports.get_mut(k) {
              p.reads = false;
            }
            match how {
              HowRead::Whole => {
                let _ = settle_port(&mut ports, k, &mut fake);
              }
              HowRead::Cut | HowRead::Closed => {
                let _ = cut_port(&mut ports, k, &mut fake);
              }
            }
          }
          _ => {}
        }
      }

      if step == 0 && fake.arrive_next() {
        ports.mark_news(key);
      }

      ports.take_news(&mut news_keys);
      let mut wake = Vec::new();
      for &k in &news_keys {
        if let Some(p) = ports.get_mut(k) {
          p.news = false;
          let _ = fill_port(k, p, &mut fake, &mut wake);
        }
      }
      for w in wake {
        w.wake();
      }
      thread::yield_now();
    }

    run_finish_loom(&hub, &mut ports, &mut commands, &mut fake);
    caller_thread.join().expect("caller thread failed");
  });
}

#[test]
fn loom_nobody_sleeps() {
  set_loom_fault(LoomFault::None);
  let start = Instant::now();
  run_nobody_sleeps_case(ReaderMode::ReadAll, 1, 1, 2);
  run_nobody_sleeps_case(ReaderMode::CollectAfterFirst, 1, 1, 2);
  run_nobody_sleeps_case(ReaderMode::DropAfterSecond, 1, 1, 2);
  eprintln!(
    "loom_nobody_sleeps ok in {:.3}s (preemption_bound=2)",
    start.elapsed().as_secs_f64()
  );
}

#[test]
fn loom_the_owner_goes() {
  set_loom_fault(LoomFault::None);
  let start = Instant::now();
  for kind in [
    OwnerGoKind::Reader,
    OwnerGoKind::Collector,
    OwnerGoKind::OpenCaller,
  ] {
    for stop_step in 0..=2 {
      run_owner_goes_case(kind, stop_step, 2);
    }
  }
  eprintln!(
    "loom_the_owner_goes ok in {:.3}s (preemption_bound=2)",
    start.elapsed().as_secs_f64()
  );
}

#[test]
fn loom_each_rule_is_needed() {
  if let Ok(case) = env::var(BREAK_ENV) {
    match case.as_str() {
      "nomore" => {
        set_loom_fault(LoomFault::NoMore);
        // Burst 2 chunks at once with read_max=1 so read_body returns BodyRead::More.
        run_nobody_sleeps_case(ReaderMode::ReadAll, 2, 1, 2);
      }
      "noretry" => {
        set_loom_fault(LoomFault::NoRetry);
        run_nobody_sleeps_case(ReaderMode::ReadAll, 1, 1, 2);
      }
      "endfirst" => {
        set_loom_fault(LoomFault::EndFirst);
        // Burst all 5 chunks so the final chunk and End are ready while cell lock is contended.
        run_nobody_sleeps_case(ReaderMode::ReadAll, TOTAL_CHUNKS, 2, 2);
      }
      "noroom" => {
        set_loom_fault(LoomFault::NoRoom);
        run_nobody_sleeps_case(ReaderMode::ReadAll, 2, 2, 2);
      }
      "finbox" => {
        set_loom_fault(LoomFault::FinBox);
        run_owner_goes_case(OwnerGoKind::OpenCaller, 0, 2);
      }
      "collect" => {
        set_loom_fault(LoomFault::Collect);
        run_owner_goes_case(OwnerGoKind::Collector, 0, 2);
      }
      "order" => {
        set_loom_fault(LoomFault::Order);
        run_owner_goes_case(OwnerGoKind::Collector, 0, 2);
      }
      other => panic!("unknown loom fault case: {other}"),
    }
    return;
  }

  let exe = env::current_exe().expect("current test executable");
  let cases = [
    ("nomore", "stop after BodyRead::More with room left"),
    ("noretry", "refused cell push does not count as work"),
    ("endfirst", "cell.end sent before refused final chunk"),
    ("noroom", "reader skips Room after owner stopped"),
    ("finbox", "finish drops inbox items"),
    ("collect", "reader waits on refused Collect reply"),
    ("order", "finish drains ports before closing inbox"),
  ];

  let total_start = Instant::now();
  for (code, desc) in cases {
    let start = Instant::now();
    let out = ProcessCommand::new(&exe)
      .env(BREAK_ENV, code)
      .args([
        "--exact",
        "driver::tests::loom::loom_each_rule_is_needed",
        "--nocapture",
      ])
      .output()
      .expect("spawn loom child");
    assert!(
      !out.status.success(),
      "broken rule {code} ({desc}) was NOT caught by loom!\nstdout:\n{}\nstderr:\n{}",
      String::from_utf8_lossy(&out.stdout),
      String::from_utf8_lossy(&out.stderr),
    );
    eprintln!(
      "loom_each_rule_is_needed {code} ({desc}) caught in {:.3}s",
      start.elapsed().as_secs_f64()
    );
  }
  eprintln!(
    "loom_each_rule_is_needed all 7 rules caught in {:.3}s",
    total_start.elapsed().as_secs_f64()
  );
}

#[test]
fn loom_answer() {
  set_loom_fault(LoomFault::None);
  let cfg = dummy_client_config();
  let start = Instant::now();
  let mut builder = loom::model::Builder::new();
  builder.preemption_bound = Some(2);
  builder.check(move || {
    let hub = Arc::new(Hub::<Client, Threads>::new(
      Stats::default(),
      loom_clock,
      cfg.clone(),
    ));
    hub.free.store(4, Ordering::Release);
    hub.queued.store(2, Ordering::Release);
    let reply = Reply::<OwnerAnswer<Threads>, Threads>::new();

    let caller_hub = hub.clone();
    let caller_reply = reply.clone();
    let caller = thread::spawn(move || {
      let ans = block_on(poll_fn(|cx| caller_reply.poll_take(cx)));
      assert!(matches!(ans, OwnerAnswer::Err(_)));
      assert!(
        !caller_hub.open.get(),
        "caller must observe is_open == false before receiving answer"
      );
      assert_eq!(caller_hub.free.load(Ordering::Acquire), 0);
      assert_eq!(caller_hub.queued.load(Ordering::Acquire), 0);
    });

    let janitor_handle =
      Handle::<Threads>::from_owner_hub(hub.clone(), std::sync::Arc::new(ConnectInfo::new(None)));
    let janitor = thread::spawn(move || {
      let change = block_on(poll_fn(|cx| janitor_handle.poll_change(cx)));
      assert_eq!(change, Change::NotOpen);
      assert!(
        !janitor_handle.is_open(),
        "janitor must observe is_open == false when poll_change reports NotOpen"
      );
      assert_eq!(janitor_handle.free_streams(), 0);
      assert_eq!(janitor_handle.queued(), 0);
    });

    let mut published = Published::new();
    let err = SendError::new(Error::new(ErrorKind::Closed, RetryClass::Unprocessed), None);
    let (w1, w2) = answer_reply(
      &hub,
      &mut published,
      false,
      false,
      0,
      0,
      &reply,
      OwnerAnswer::Err(err),
    );
    if let Some(w) = w1 {
      w.wake();
    }
    if let Some(w) = w2 {
      w.wake();
    }

    caller.join().expect("caller thread failed");
    janitor.join().expect("janitor thread failed");
  });
  eprintln!(
    "loom_answer ok in {:.3}s (preemption_bound=2)",
    start.elapsed().as_secs_f64()
  );
}

#[test]
fn loom_the_queue() {
  use crate::driver::{served::Next, server::Queue};
  use fulmar_proto::mux::Inbox;

  struct TrackedItem {
    id: usize,
    drops: std::sync::Arc<[std::sync::atomic::AtomicUsize; 2]>,
  }

  impl Drop for TrackedItem {
    fn drop(&mut self) {
      self.drops[self.id].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
  }

  let start = Instant::now();
  for drop_after_first in [false, true] {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(move || {
      let inbox = Arc::new(Inbox::<Next<TrackedItem>, Threads>::new());
      let drops = std::sync::Arc::new([
        std::sync::atomic::AtomicUsize::new(0),
        std::sync::atomic::AtomicUsize::new(0),
      ]);

      let owner_inbox = inbox.clone();
      let owner_drops = drops.clone();
      let owner = thread::spawn(move || {
        for id in 0..2 {
          let item = TrackedItem {
            id,
            drops: owner_drops.clone(),
          };
          let _ = owner_inbox.push(Next::One(item), None);
        }
        let _ = owner_inbox.push(Next::End(None), None);
      });

      let mut queue: Queue<TrackedItem, Threads> = Queue::new(inbox);
      let mut got = Vec::new();
      block_on(async {
        while let Some(item) = poll_fn(|cx| queue.poll_next(cx)).await.expect("clean end") {
          got.push(item.id);
          drop(item);
          if drop_after_first {
            break;
          }
        }
      });
      drop(queue);
      owner.join().expect("owner thread failed");

      if drop_after_first {
        assert_eq!(got, vec![0]);
      } else {
        assert_eq!(got, vec![0, 1]);
      }
      assert_eq!(drops[0].load(std::sync::atomic::Ordering::SeqCst), 1);
      assert_eq!(drops[1].load(std::sync::atomic::Ordering::SeqCst), 1);
    });
  }
  eprintln!(
    "loom_the_queue ok in {:.3}s (preemption_bound=2)",
    start.elapsed().as_secs_f64()
  );
}

#[test]
fn loom_first_read() {
  use crate::{
    driver::{
      ports::ServerPort,
      served::{self, Conn, ServerEngine, ServerHubExtra, ServerState, Shards},
      server::{ServerBodyWriter, ServerConn, ServerResponder},
    },
    engine::{BodyRule, Code, InboundRequest, SendRefused, Server},
  };
  use fulmar_proto::{Body, Method, Response, ResponseHead, StatusCode, mux::Inbox};
  use std::sync::{Arc as StdArc, Mutex as StdMutex};

  #[derive(Clone, Copy, Debug, PartialEq)]
  enum ClientAct {
    Sends,
    Resets,
    Leaves,
  }

  #[derive(Clone, Copy, Debug, PartialEq)]
  enum AnswerAct {
    Never,
    First,
    Whole,
    Finished,
    Cut,
  }

  impl AnswerAct {
    const fn has_task(self) -> bool {
      matches!(self, Self::Whole | Self::Finished | Self::Cut)
    }

    async fn give(self, responder: ServerResponder<Threads>) -> Result<(), Error> {
      match self {
        Self::Whole => {
          responder
            .respond(Response::new(StatusCode::OK).with_body("x"))
            .await
        }
        Self::Finished => {
          let w: ServerBodyWriter<Threads> = responder
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await?;
          w.finish(None).await
        }
        _ => {
          let w = responder
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await?;
          drop(w);
          Ok(())
        }
      }
    }
  }

  struct FakeServerEngine {
    req: Option<InboundRequest>,
    chunks: VecDeque<Bytes>,
    rx_end: Option<Result<Option<Fields>, Error>>,
    rx_stopped: bool,
    tx_done: bool,
    released: usize,
  }

  impl FakeServerEngine {
    fn new(known_with_head: Option<&'static [u8]>) -> Self {
      let head = Request::new(Method::POST, "https://localhost/p")
        .unwrap()
        .into_parts()
        .0;
      let mut chunks = VecDeque::new();
      let mut rx_end = None;
      if let Some(bytes) = known_with_head {
        chunks.push_back(Bytes::copy_from_slice(bytes));
        rx_end = Some(Ok(None));
      }
      Self {
        req: Some(InboundRequest::new(head, false, false)),
        chunks,
        rx_end,
        rx_stopped: false,
        tx_done: false,
        released: 0,
      }
    }
  }

  impl BodyReader for FakeServerEngine {
    fn read_body(
      &mut self,
      _key: StreamKey,
      room: usize,
      out: &mut VecDeque<Bytes>,
    ) -> Result<BodyRead, Error> {
      if self.rx_stopped {
        return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
      }
      let mut took = false;
      if room > 0
        && let Some(c) = self.chunks.pop_front()
      {
        out.push_back(c);
        took = true;
      }
      if !self.chunks.is_empty() {
        return Ok(BodyRead::More);
      }
      match &self.rx_end {
        Some(Ok(_)) => Ok(BodyRead::End),
        Some(Err(e)) if took => {
          let _ = e;
          Ok(BodyRead::More)
        }
        Some(Err(e)) => Err(e.clone()),
        None => Ok(BodyRead::Wait),
      }
    }

    fn read_body_into(
      &mut self,
      _key: StreamKey,
      room: usize,
      out: &mut Vec<u8>,
    ) -> Result<BodyRead, Error> {
      if self.rx_stopped {
        return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
      }
      let mut took = false;
      if room > 0
        && let Some(c) = self.chunks.pop_front()
      {
        out.extend_from_slice(&c);
        took = true;
      }
      if !self.chunks.is_empty() {
        return Ok(BodyRead::More);
      }
      match &self.rx_end {
        Some(Ok(_)) => Ok(BodyRead::End),
        Some(Err(_)) if took => Ok(BodyRead::More),
        Some(Err(e)) => Err(e.clone()),
        None => Ok(BodyRead::Wait),
      }
    }

    fn take_trailers(&mut self, _key: StreamKey) -> Option<Fields> {
      None
    }

    fn failure(&mut self, _key: StreamKey) -> Option<(Error, Option<RequestHead>)> {
      None
    }

    fn release(&mut self, _key: StreamKey) {
      self.released += 1;
    }
  }

  impl ServerEngine for FakeServerEngine {
    fn take_request(&mut self, _key: StreamKey) -> Option<InboundRequest> {
      self.req.take()
    }

    fn stop_reading(&mut self, _key: StreamKey) {
      self.rx_stopped = true;
      self.chunks.clear();
    }

    fn set_max_body(&mut self, _key: StreamKey, _bytes: Option<u64>) {}

    fn inform(&mut self, _key: StreamKey, _head: &ResponseHead) -> Result<(), SendRefused> {
      Ok(())
    }

    fn respond(
      &mut self,
      _key: StreamKey,
      head: &ResponseHead,
      _length: BodyLength,
      end: bool,
    ) -> Result<BodyRule, SendRefused> {
      if self.tx_done {
        return Err(SendRefused::Gone);
      }
      let omit = matches!(
        head.status(),
        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
      );
      if end || omit {
        self.tx_done = true;
      }
      Ok(if omit { BodyRule::Omit } else { BodyRule::Send })
    }

    fn send(&mut self, _key: StreamKey, _chunk: Bytes) -> Result<bool, SendRefused> {
      if self.tx_done {
        Err(SendRefused::Gone)
      } else {
        Ok(true)
      }
    }

    fn finish(&mut self, _key: StreamKey, _trailers: Option<Fields>) -> Result<(), SendRefused> {
      if self.tx_done {
        Err(SendRefused::Gone)
      } else {
        self.tx_done = true;
        Ok(())
      }
    }

    fn reset(&mut self, _key: StreamKey, _code: Code) {
      self.tx_done = true;
      self.rx_stopped = true;
      self.chunks.clear();
    }

    fn wait_longer(&mut self, _key: StreamKey, _from: Instant) {}
  }

  fn fixed_now() -> Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
  }

  async fn read_body(mut body: Body, at_once: bool) -> Result<usize, Error> {
    if at_once {
      return body.collect(usize::MAX).await.map(|v| v.len());
    }
    let mut len = 0;
    while let Some(item) = body.data().await {
      len += item?.len();
    }
    Ok(len)
  }

  fn run_case(
    answer: AnswerAct,
    client: ClientAct,
    at_once: bool,
    known_with_head: Option<&'static [u8]>,
    max_body: Option<u64>,
  ) -> Result<usize, ErrorKind> {
    let hub = Arc::new(Hub::<Server, Threads>::new_server(
      Stats::default(),
      fixed_now,
      ServerHubExtra {
        left: core::sync::atomic::AtomicUsize::new(0),
        max_interim: 4,
        send_high_water: 64 * 1024,
        drain: None,
        shard: crate::engine::ShardId::new(0),
        foreign: Inbox::new(),
      },
    ));
    let shards = Shards::<Threads>::new(vec![hub.clone()]);
    let accepts = Arc::new(Inbox::new());
    let conn_id = ConnId {
      index: 0,
      generation: 1,
    };
    let key = StreamKey {
      conn: conn_id,
      index: 0,
      generation: 1,
    };
    let queue_inbox = Arc::new(Inbox::new());
    let info = StdArc::new(ConnectInfo::new(None));
    let mut conn_handle = ServerConn::new(hub.clone(), conn_id, queue_inbox.clone(), info.clone());
    let mut state = ServerState::new(
      accepts,
      shards,
      "127.0.0.1:443".parse().unwrap(),
      max_body,
      None,
      64 * 1024,
      512 * 1024,
    );
    state.conns.insert(
      conn_id,
      Conn {
        queue: queue_inbox,
        info,
      },
    );
    let mut ports = Ports::<Threads, ServerPort<Threads>>::new();
    let mut fake = FakeServerEngine::new(known_with_head);
    served::head(key, &state, &mut ports, &hub, &mut fake);
    let exchange = block_on(poll_fn(|cx| conn_handle.poll_next_request(cx)))
      .unwrap()
      .unwrap();
    let (request, responder) = (exchange.request, exchange.responder);

    let mut responder = Some(responder);
    let answerer = responder
      .take_if(|_| answer.has_task())
      .map(|r| thread::spawn(move || drop(block_on(answer.give(r)))));
    let reader = thread::spawn(move || {
      let writer = responder.take_if(|_| answer == AnswerAct::First).map(|r| {
        block_on(r.start(
          Response::new(StatusCode::NO_CONTENT).map_body(|_| ()),
          BodyLength::Unknown,
        ))
      });
      let end = block_on(read_body(request.into_body(), at_once));
      drop((responder, writer));
      end.map_err(|e| e.kind())
    });

    let mut commands = Vec::new();
    let mut news_keys = Vec::new();
    let mut wake = Vec::new();
    let mut client_step = 0u8;

    block_on(poll_fn(|cx| {
      loop {
        let mut did = false;
        hub.inbox.take(&mut commands);
        for cmd in commands.drain(..) {
          did = true;
          match cmd {
            Command::Respond(r) => served::respond(*r, &mut ports, &mut fake, &mut wake),
            Command::WriterReleased(k, how) => {
              served::writer_released(k, how, &mut ports, &mut fake, &mut wake);
            }
            Command::Unanswered(k) => served::unanswered(k, &mut ports, &mut fake, &mut wake),
            Command::Reset(k, c) => served::reset(k, c, &mut ports, &mut fake, &mut wake),
            Command::Begin(k) => served::begin(k, &mut ports, &mut fake, false),
            Command::TooLong(k) => {
              if let Some(p) = ports.get_mut(k) {
                p.role.broken.get_or_insert(StatusCode::CONTENT_TOO_LARGE);
              }
            }
            Command::Room(k) => {
              if let Some(p) = ports.get_mut(k) {
                p.is_stopped = false;
              }
              ports.mark_news(k);
            }
            Command::Collect(col) => {
              let ck = col.key;
              served::begin(ck, &mut ports, &mut fake, false);
              if let Some(cut) = carry_collect(&mut ports, *col, 64 * 1024, fixed_now(), &mut wake)
              {
                served::stop_reading_port(cut, &mut ports, &mut fake);
              } else {
                served::settle(ck, &mut ports, &mut fake);
              }
            }
            Command::Released(k, HowRead::Whole) => {
              if let Some(p) = ports.get_mut(k) {
                p.reads = false;
                p.cell = None;
              }
              served::settle(k, &mut ports, &mut fake);
            }
            Command::Released(k, HowRead::Cut) => {
              served::stop_reading_port(k, &mut ports, &mut fake);
            }
            _ => {}
          }
        }

        if ports.open_receivers() > 0 {
          ports.poll_take_pulls();
          let pulls = ports.take_pulls_buf();
          for &k in &pulls {
            did |= served::feed(k, &mut ports, &mut fake, &mut wake);
          }
          ports.recycle_pulls_buf(pulls);
        }

        if known_with_head.is_none() {
          match (client, client_step) {
            (ClientAct::Sends, 0) => {
              client_step = 1;
              fake.chunks.push_back(Bytes::copy_from_slice(b"x"));
              fake.rx_end = Some(Ok(None));
              if ports.get(key).is_some_and(|p| p.role.begun) {
                ports.mark_news(key);
              }
              did = true;
            }
            (ClientAct::Resets, 0) => {
              client_step = 1;
              fake.chunks.push_back(Bytes::copy_from_slice(b"x"));
              if ports.get(key).is_some_and(|p| p.role.begun) {
                ports.mark_news(key);
              }
              did = true;
            }
            (ClientAct::Resets, 1) => {
              client_step = 2;
              fake.rx_end = Some(Err(Error::new(ErrorKind::Reset, RetryClass::Unknown)));
              if ports.get(key).is_some_and(|p| p.role.begun) {
                ports.mark_news(key);
              }
              did = true;
            }
            (ClientAct::Leaves, 0) => {
              client_step = 1;
              fake.chunks.push_back(Bytes::copy_from_slice(b"x"));
              fake.rx_end = Some(Ok(None));
              if ports.get(key).is_some_and(|p| p.role.begun) {
                ports.mark_news(key);
              }
              did = true;
            }
            (ClientAct::Leaves, 1) => {
              client_step = 2;
              wake.drain(..).for_each(std::task::Waker::wake);
              return Poll::Ready(());
            }
            _ => {}
          }
        } else if client == ClientAct::Leaves && client_step == 0 {
          client_step = 1;
          wake.drain(..).for_each(std::task::Waker::wake);
          return Poll::Ready(());
        }

        ports.take_news(&mut news_keys);
        let mut retry = false;
        for &k in &news_keys {
          if let Some(port) = ports.get_mut(k) {
            port.news = false;
            match fill_port(k, port, &mut fake, &mut wake) {
              FillOutcome::Done => served::settle(k, &mut ports, &mut fake),
              FillOutcome::Retry => {
                did = true;
                retry = true;
                ports.mark_news(k);
              }
              FillOutcome::Cut => {
                did = true;
                served::stop_reading_port(k, &mut ports, &mut fake);
              }
            }
          }
        }
        wake.drain(..).for_each(std::task::Waker::wake);
        if retry {
          thread::yield_now();
        }

        if ports.is_empty() {
          return Poll::Ready(());
        }
        if !did {
          if ports.open_receivers() > 0
            && let Some(p) = ports.pulls_ref()
            && p.poll_park(cx).is_ready()
          {
            continue;
          }
          if hub.inbox.poll_park(cx).is_ready() {
            continue;
          }
          return Poll::Pending;
        }
      }
    }));

    // End the owner cleanly as `finish` does.
    let closed = Error::new(ErrorKind::Closed, RetryClass::Unknown);
    for cmd in hub.inbox.close() {
      if let Command::Collect(col) = cmd
        && let Some(w) = col.reply.put(Err(closed.clone()))
      {
        wake.push(w);
      }
    }
    served::part(
      conn_id,
      &mut state,
      Some(&mut ports),
      &closed,
      false,
      &mut wake,
    );
    wake.drain(..).for_each(std::task::Waker::wake);

    if let Some(t) = answerer {
      t.join().unwrap();
    }
    let out = reader.join().unwrap();
    drop(conn_handle);
    if client != ClientAct::Leaves {
      assert_eq!(fake.released, 1, "stream must be released exactly once");
    }
    out
  }

  let total_start = Instant::now();
  for answer in [
    AnswerAct::Never,
    AnswerAct::First,
    AnswerAct::Whole,
    AnswerAct::Finished,
    AnswerAct::Cut,
  ] {
    for client in [ClientAct::Sends, ClientAct::Resets, ClientAct::Leaves] {
      for at_once in [true, false] {
        let mut expected = Vec::new();
        if answer != AnswerAct::First && client != ClientAct::Resets {
          expected.push(Ok(1));
        }
        if answer != AnswerAct::Never || client == ClientAct::Leaves {
          expected.push(Err(ErrorKind::Closed));
        }
        if client == ClientAct::Resets && answer != AnswerAct::First {
          expected.push(Err(ErrorKind::Reset));
        }
        let world = format!("{answer:?}, {client:?}, at_once={at_once}");
        let seen = StdArc::new(StdMutex::new((0usize, Vec::new())));
        let mut builder = loom::model::Builder::new();
        let is_deep = client == ClientAct::Leaves && !answer.has_task();
        builder.preemption_bound = Some(if is_deep { 3 } else { 2 });
        builder.check({
          let (world, expected, seen) = (world.clone(), expected.clone(), StdArc::clone(&seen));
          move || {
            let end = run_case(answer, client, at_once, None, None);
            assert!(expected.contains(&end), "{world}: unexpected end {end:?}");
            let mut g = seen.lock().unwrap();
            g.0 += 1;
            if !g.1.contains(&end) {
              g.1.push(end);
            }
          }
        });
        let g = seen.lock().unwrap();
        assert_eq!(
          g.1.len(),
          expected.len(),
          "{world}: saw {:?}, expected {:?}",
          g.1,
          expected
        );
      }
    }
  }

  // Known-with-head difference: body arrived whole with head -> known body, ALWAYS Ok(1).
  for answer in [AnswerAct::First, AnswerAct::Whole, AnswerAct::Cut] {
    for at_once in [true, false] {
      let mut builder = loom::model::Builder::new();
      builder.preemption_bound = Some(2);
      builder.check(move || {
        assert_eq!(
          run_case(answer, ClientAct::Leaves, at_once, Some(b"x"), None),
          Ok(1)
        );
      });
    }
  }

  // Whole body arrived with head above `max_body`: stays in cell until first read so answering
  // first closes the cell (`Closed`) and reading first judges the limit (`Refused(Body)`), never
  // returning `Ok(0)`.
  for answer in [AnswerAct::First, AnswerAct::Whole, AnswerAct::Cut] {
    for at_once in [true, false] {
      let mut expected = vec![Err(ErrorKind::Closed)];
      if answer != AnswerAct::First {
        expected.push(Err(ErrorKind::Refused(fulmar_proto::Limit::Body)));
      }
      let world = format!("over-limit whole body: {answer:?}, at_once={at_once}");
      let seen = StdArc::new(StdMutex::new(Vec::new()));
      let mut builder = loom::model::Builder::new();
      builder.preemption_bound = Some(2);
      builder.check({
        let (world, expected, seen) = (world.clone(), expected.clone(), StdArc::clone(&seen));
        move || {
          let end = run_case(answer, ClientAct::Sends, at_once, Some(b"xx"), Some(1));
          assert!(expected.contains(&end), "{world}: unexpected end {end:?}");
          let mut g = seen.lock().unwrap();
          if !g.contains(&end) {
            g.push(end);
          }
        }
      });
      let g = seen.lock().unwrap();
      assert_eq!(
        g.len(),
        expected.len(),
        "{world}: saw {:?}, expected {:?}",
        *g,
        expected
      );
    }
  }
  eprintln!(
    "loom_first_read ok in {:.3}s",
    total_start.elapsed().as_secs_f64()
  );
}

#[test]
fn loom_a_writer_never_sleeps_on_room() {
  let start = Instant::now();
  for start_hungry in [true, false] {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(move || {
      let inbox = Arc::new(Inbox::<StreamKey, Threads>::new());
      let cell = OutboundCell::<Threads>::new();
      let key = loom_key(0);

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
        assert!(matches!(close_poll, Poll::Ready(Ok(()))));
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
                return Poll::Ready(());
              }
              parked = true;
              if inbox.poll_park(cx).is_ready() {
                return Poll::Ready(());
              }
              return Poll::Pending;
            }
            Poll::Ready(())
          }));
        }
      }

      writer.join().expect("writer thread panicked");
      assert_eq!(got, OUTBOUND_CAP + 4 * 1024);
      assert!(ended);
    });
  }
  eprintln!(
    "loom_a_writer_never_sleeps_on_room ok in {:.3}s",
    start.elapsed().as_secs_f64()
  );
}

#[test]
fn loom_the_last_shard_ends_the_queue() {
  use crate::{
    driver::{
      served::{Next, ServerHubExtra, Shards},
      server::ServerConn,
    },
    engine::{Server, ShardId},
  };

  let start = Instant::now();
  let mut builder = loom::model::Builder::new();
  builder.preemption_bound = Some(2);
  builder.check(|| {
    let hubs: Vec<_> = (0u8..2)
      .map(|id| {
        Arc::new(Hub::<Server, Threads>::new_server(
          Stats::default(),
          loom_clock,
          ServerHubExtra {
            left: core::sync::atomic::AtomicUsize::new(0),
            max_interim: 4,
            send_high_water: 64 * 1024,
            drain: None,
            shard: ShardId::new(id),
            foreign: Inbox::new(),
          },
        ))
      })
      .collect();
    let shards = Shards::<Threads>::new(hubs.clone());
    let accepts = Arc::new(Inbox::<Next<ServerConn<Threads>>, Threads>::new());

    let workers: Vec<_> = (0usize..2)
      .map(|idx| {
        let hub = hubs[idx].clone();
        let shards = shards.clone();
        let accepts = accepts.clone();
        thread::spawn(move || {
          let conn_id = ConnId {
            index: idx,
            generation: 1,
          };
          let conn = ServerConn::new(
            hub,
            conn_id,
            Arc::new(Inbox::new()),
            std::sync::Arc::new(ConnectInfo::new(None)),
          );
          let _ = accepts.push(Next::One(conn), None);
          shards.leave(&accepts);
        })
      })
      .collect();

    let mut got = Vec::new();
    let mut ends = 0usize;
    let mut batch = Vec::new();
    while ends == 0 {
      accepts.take(&mut batch);
      if batch.is_empty() {
        let mut parked = false;
        block_on(poll_fn(|cx| {
          if !parked {
            accepts.take(&mut batch);
            if !batch.is_empty() {
              return Poll::Ready(());
            }
            parked = true;
            if accepts.poll_park(cx).is_ready() {
              return Poll::Ready(());
            }
            return Poll::Pending;
          }
          Poll::Ready(())
        }));
        accepts.take(&mut batch);
      }
      for item in batch.drain(..) {
        match item {
          Next::One(conn) => {
            assert_eq!(ends, 0, "no connection may follow Next::End");
            got.push(conn);
          }
          Next::End(err) => {
            assert!(err.is_none());
            ends += 1;
          }
        }
      }
    }

    for worker in workers {
      worker.join().expect("shard worker panicked");
    }
    accepts.take(&mut batch);
    assert!(batch.is_empty(), "extra items left in accepts behind End");
    assert_eq!(got.len(), 2, "taker must receive both connections");
    assert_eq!(ends, 1, "Next::End must be pushed exactly once");
    drop(got);
  });
  eprintln!(
    "loom_the_last_shard_ends_the_queue ok in {:.3}s",
    start.elapsed().as_secs_f64()
  );
}

#[test]
fn loom_the_list() {
  use crate::{
    driver::datagrams::{DatagramList, TunnelDatagrams},
    engine::{DatagramError, MaySend},
  };
  use loom::sync::atomic::AtomicUsize;

  let start = std::time::Instant::now();

  // Part 1: writer pushing against an owner that takes on notification — no wakeup is lost.
  loom::model(|| {
    let list = Arc::new(DatagramList::<Threads>::new(4_096));
    let inbox = Arc::new(Inbox::<(), Threads>::new());
    let done = Arc::new(AtomicBool::new(false));
    let max = Arc::new(AtomicUsize::new(1_200));

    let w_list = list.clone();
    let w_inbox = inbox.clone();
    let w_done = done.clone();
    let w_max = max.clone();
    let writer = thread::spawn(move || {
      for b in [b"a".as_slice(), b"b".as_slice()] {
        if w_list.push_out(Bytes::copy_from_slice(b), &w_max).unwrap() {
          let _ = w_inbox.push((), None);
        }
      }
      w_done.store(true, Ordering::Release);
      let _ = w_inbox.push((), None);
    });

    let mut received = Vec::new();
    let mut scratch = VecDeque::new();
    let mut notes = Vec::new();
    block_on(poll_fn(|cx| {
      loop {
        inbox.take(&mut notes);
        notes.clear();
        let _ = list.take_all(&mut scratch);
        while let Some(d) = scratch.pop_front() {
          received.push(d);
        }
        if done.load(Ordering::Acquire) {
          let _ = list.take_all(&mut scratch);
          while let Some(d) = scratch.pop_front() {
            received.push(d);
          }
          return Poll::Ready(());
        }
        if inbox.poll_park(cx).is_pending() {
          return Poll::Pending;
        }
      }
    }));

    writer.join().expect("writer panicked");
    assert_eq!(
      received.len(),
      2,
      "owner must never lose a datagram or wakeup"
    );
    assert_eq!(received[0].as_ref(), b"a");
    assert_eq!(received[1].as_ref(), b"b");
  });

  // Part 2: owner putting and ending against a reader that parks — no wakeup is lost, and the end
  // is always the last thing.
  loom::model(|| {
    let list = Arc::new(DatagramList::<Threads>::new(4_096));

    let o_list = list.clone();
    let owner = thread::spawn(move || {
      for b in [b"x".as_slice(), b"y".as_slice()] {
        let mut batch = VecDeque::from([Bytes::copy_from_slice(b)]);
        let (dropped, w) = o_list.push_in(&mut batch);
        assert_eq!(dropped, 0);
        if let Some(w) = w {
          w.wake();
        }
      }
      if let Some(w) = o_list.end_in() {
        w.wake();
      }
    });

    let mut got = Vec::new();
    let end_err = block_on(async {
      loop {
        match poll_fn(|cx| list.poll_pop(cx)).await {
          Ok(d) => got.push(d),
          Err(err) => break err,
        }
      }
    });

    owner.join().expect("owner panicked");
    assert_eq!(end_err.kind(), ErrorKind::Closed);
    assert_eq!(got.len(), 2, "reader must see every datagram before Closed");
    assert_eq!(got[0].as_ref(), b"x");
    assert_eq!(got[1].as_ref(), b"y");
  });

  // Part 3: `TunnelDatagrams` `CLOSED` sentinel vs `0` ("never agreed") and `end_both` unread
  // inbound + outbound accounting under concurrent writer/reader/owner interleavings.
  loom::model(|| {
    let dg = TunnelDatagrams::<Threads>::new(4_096);
    dg.set_max(MaySend::Max(1_200));

    let o_dg = dg.clone();
    let owner = thread::spawn(move || {
      let mut batch = VecDeque::from([Bytes::copy_from_slice(b"in1")]);
      let (dropped, w) = o_dg.inbound.push_in(&mut batch);
      assert_eq!(dropped, 0);
      if let Some(w) = w {
        w.wake();
      }
      o_dg.set_max(MaySend::Closed);
      let (dropped_out, unread_in, w) = o_dg.end_both();
      if let Some(w) = w {
        w.wake();
      }
      (dropped_out, unread_in)
    });

    let send_res = dg.send(Bytes::copy_from_slice(b"out1"));
    assert!(
      matches!(send_res, Ok(_) | Err(DatagramError::Closed)),
      "agreed tunnel closing must never report Unsupported, got {send_res:?}"
    );
    assert!(
      dg.datagrams_agreed(),
      "agreed tunnel must remain datagrams_agreed even after MaySend::Closed"
    );
    let mut got_in = 0u64;
    let end_err = block_on(async {
      loop {
        match poll_fn(|cx| dg.poll_recv(cx)).await {
          Ok(_) => got_in += 1,
          Err(err) => break err,
        }
      }
    });
    assert_eq!(end_err.kind(), ErrorKind::Closed);
    let (dropped_out, unread_in) = owner.join().expect("owner panicked");
    if send_res.is_ok() {
      assert_eq!(dropped_out, 1);
    } else {
      assert_eq!(dropped_out, 0);
    }
    assert!(unread_in <= 1);
    assert_eq!(got_in, 1);
  });

  // Part 4: `MaySend::Closed` must never overwrite `0` ("never agreed").
  loom::model(|| {
    let dg = TunnelDatagrams::<Threads>::new(4_096);
    let o_dg = dg.clone();
    let owner = thread::spawn(move || {
      o_dg.set_max(MaySend::Never);
      o_dg.set_max(MaySend::Closed);
    });
    let res = dg.send(Bytes::copy_from_slice(b"x"));
    owner.join().expect("owner panicked");
    assert!(!dg.datagrams_agreed());
    assert_eq!(dg.max_datagram(), None);
    assert_eq!(
      dg.send(Bytes::copy_from_slice(b"y")),
      Err(DatagramError::Unsupported)
    );
    assert!(matches!(res, Ok(_) | Err(DatagramError::Unsupported)));
  });

  eprintln!("loom_the_list ok in {:.3}s", start.elapsed().as_secs_f64());
}
