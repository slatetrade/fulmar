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
  },
  engine::{BodyRead, Client, ClientConfig, ConnId, Stats, StreamKey},
};
use fulmar_net::Change;
use fulmar_proto::{
  BodyLength, BodySource, Bytes, ConnectInfo, Error, ErrorKind, Fields, Request, RequestHead,
  RequestOptions, RetryClass, SendError,
  mux::{Flag, InboundCell, Reply, Threads},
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
  port.reply = None;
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
              p.reply = None;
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
            HowRead::Cut => {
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
              HowRead::Cut => {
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
              HowRead::Cut => {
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
