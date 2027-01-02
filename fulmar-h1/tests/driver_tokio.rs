#![cfg(feature = "tokio")]

//! Deterministic `http-sim`, unit-property, and tokio loopback integration tests
//! for `fulmar-h1`'s caller-driven client driver.

mod common;

use fulmar_h1::{
  ClientConnection, ClientOptions, ConnectInfo, Duplex, Error, ErrorKind, Exclusive, H1Connection,
  Limits, NetStream, Parking, Request, Response, Switch, Timeouts, Upgraded,
};
use fulmar_proto::{
  Body, BodyLength, BodySource, Bytes, Fields, Limit, Method, Phase, RetryClass, StatusCode,
  Version, Wait,
};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use http_sim::{End, Plan, Script, Side, link};
use proptest::prelude::*;
use std::{
  collections::VecDeque,
  error::Error as StdError,
  future::{Future, poll_fn},
  io::{self, Read, Write},
  net::TcpListener as StdTcpListener,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker},
  thread,
  time::Duration,
};
use tokio::time::Instant as TokioInstant;

type TokioNet = agnostic_net::tokio::Net;

fn boxed_client(end: End, options: &ClientOptions) -> ClientConnection<TokioNet> {
  ClientConnection::new(NetStream::boxed(end, ConnectInfo::new(None)), options)
}

fn boxed_h1<H>(end: End, options: &ClientOptions) -> H1Connection<TokioNet, H> {
  H1Connection::new(NetStream::boxed(end, ConnectInfo::new(None)), options)
}

fn make_payload(seed: u64, len: usize) -> Vec<u8> {
  let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
  let mut out = Vec::with_capacity(len);
  for _ in 0..len {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    out.push((z ^ (z >> 31)) as u8);
  }
  out
}

fn response_counted(status: u16, extra_headers: &str, body: &[u8]) -> Vec<u8> {
  let mut out = format!(
    "HTTP/1.1 {status} OK\r\ncontent-length: {}\r\n{extra_headers}\r\n",
    body.len()
  )
  .into_bytes();
  out.extend_from_slice(body);
  out
}

fn response_chunked(
  status: u16,
  extra_headers: &str,
  body: &[u8],
  chunk_size: usize,
  trailers: &[(&str, &[u8])],
) -> Vec<u8> {
  let mut out =
    format!("HTTP/1.1 {status} OK\r\ntransfer-encoding: chunked\r\n{extra_headers}\r\n")
      .into_bytes();
  let step = chunk_size.max(1);
  for chunk in body.chunks(step) {
    out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
    out.extend_from_slice(chunk);
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"0\r\n");
  for &(name, value) in trailers {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"\r\n");
  out
}

fn response_close_delimited(status: u16, extra_headers: &str, body: &[u8]) -> Vec<u8> {
  let mut out = format!("HTTP/1.1 {status} OK\r\n{extra_headers}\r\n").into_bytes();
  out.extend_from_slice(body);
  out
}

/// Deterministic splitmix64 PRNG for test scenario generation.
struct TestRng(u64);

impl TestRng {
  fn new(seed: u64) -> Self {
    Self(seed ^ 0x9E37_79B9_7F4A_7C15)
  }

  fn next(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }

  fn range(&mut self, bound: usize) -> usize {
    (self.next() as usize) % bound
  }
}

/// Counting `Parking` implementation that records every park and unparked drop.
struct HomeRecord {
  parked: AtomicUsize,
  dropped_unparked: AtomicUsize,
  slot: Mutex<Option<H1Connection<TokioNet, CountingHome>>>,
}

impl HomeRecord {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      parked: AtomicUsize::new(0),
      dropped_unparked: AtomicUsize::new(0),
      slot: Mutex::new(None),
    })
  }

  fn home(self: &Arc<Self>) -> CountingHome {
    CountingHome {
      record: Arc::clone(self),
      did_park: false,
    }
  }

  fn parked(&self) -> usize {
    self.parked.load(Ordering::SeqCst)
  }

  fn dropped_unparked(&self) -> usize {
    self.dropped_unparked.load(Ordering::SeqCst)
  }

  fn take(&self) -> Option<H1Connection<TokioNet, CountingHome>> {
    self.slot.lock().unwrap().take()
  }
}

struct CountingHome {
  record: Arc<HomeRecord>,
  did_park: bool,
}

impl Parking<H1Connection<TokioNet, Self>> for CountingHome {
  fn park(mut self, connection: H1Connection<TokioNet, Self>, _hint: Option<Duration>) {
    self.did_park = true;
    self.record.parked.fetch_add(1, Ordering::SeqCst);
    *self.record.slot.lock().unwrap() = Some(connection);
  }

  fn is_reused(&self) -> bool {
    self.record.parked() > 0
  }
}

impl Drop for CountingHome {
  fn drop(&mut self) {
    if !self.did_park {
      self.record.dropped_unparked.fetch_add(1, Ordering::SeqCst);
    }
  }
}

/// Shared lifecycle counters for [`TrackedSource`].
#[derive(Default)]
struct SourceStats {
  polls: AtomicUsize,
  completes: AtomicUsize,
  abandons: AtomicUsize,
}

enum SourceStep {
  Chunk(Bytes),
  PendingOnce,
  PendingForever,
  Error(Error),
}

/// Configurable `BodySource` that counts `complete` and `abandon` calls.
struct TrackedSource {
  length: BodyLength,
  steps: VecDeque<SourceStep>,
  trailers: Option<Fields>,
  stats: Arc<SourceStats>,
}

impl TrackedSource {
  fn new(
    length: BodyLength,
    steps: Vec<SourceStep>,
    trailers: Option<Fields>,
  ) -> (Self, Arc<SourceStats>) {
    let stats = Arc::new(SourceStats::default());
    (
      Self {
        length,
        steps: steps.into(),
        trailers,
        stats: Arc::clone(&stats),
      },
      stats,
    )
  }
}

impl BodySource for TrackedSource {
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    self.stats.polls.fetch_add(1, Ordering::SeqCst);
    match self.steps.pop_front() {
      Some(SourceStep::Chunk(bytes)) => Poll::Ready(Some(Ok(bytes))),
      Some(SourceStep::PendingOnce) => {
        cx.waker().wake_by_ref();
        Poll::Pending
      }
      Some(SourceStep::PendingForever) => {
        self.steps.push_front(SourceStep::PendingForever);
        Poll::Pending
      }
      Some(SourceStep::Error(err)) => Poll::Ready(Some(Err(err))),
      None => Poll::Ready(None),
    }
  }

  fn length(&self) -> BodyLength {
    self.length
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }

  fn complete(self: Box<Self>) {
    self.stats.completes.fetch_add(1, Ordering::SeqCst);
  }

  fn abandon(self: Box<Self>) {
    self.stats.abandons.fetch_add(1, Ordering::SeqCst);
  }
}

/// Wrapper around `End` that can arm an immediate close or reset between two
/// exchanges (for testing `k = 0` on a reused connection).
struct ArmableEnd {
  inner: End,
  arm_close: Arc<AtomicBool>,
  arm_reset: Arc<AtomicBool>,
}

impl AsyncRead for ArmableEnd {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    if this.arm_reset.load(Ordering::SeqCst) {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
    }
    if this.arm_close.load(Ordering::SeqCst) {
      return Poll::Ready(Ok(0));
    }
    Pin::new(&mut this.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for ArmableEnd {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    if this.arm_reset.load(Ordering::SeqCst) {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
    }
    if this.arm_close.load(Ordering::SeqCst) {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
    }
    Pin::new(&mut this.inner).poll_write(cx, buf)
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let this = self.get_mut();
    if this.arm_reset.load(Ordering::SeqCst) {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
    }
    Pin::new(&mut this.inner).poll_flush(cx)
  }

  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let this = self.get_mut();
    if this.arm_reset.load(Ordering::SeqCst) {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
    }
    Pin::new(&mut this.inner).poll_close(cx)
  }
}

/// 1,000 exchanges with cuts, delays, counted/chunked/close-delimited/bodiless,
/// trailers both ways, and sizes 0 to 200 KB, staying on one connection as long as it lives.
#[tokio::test(start_paused = true)]
async fn a_thousand_exchanges() {
  let mut rng = TestRng::new(2026_1225);
  let mut completed = 0usize;
  let mut connections = 0usize;
  let sizes = [0usize, 1, 17, 400, 4096, 24_576, 65_536, 200_000];

  while completed < 1000 {
    connections += 1;
    let remaining = 1000 - completed;
    let max_on_conn = remaining.min(1 + rng.range(24));

    struct Case {
      method: Method,
      path: String,
      req_body: Vec<u8>,
      req_trailers: bool,
      expect_continue: bool,
      resp_body: Vec<u8>,
      resp_trailers: Option<(String, Vec<u8>)>,
      closes_conn: bool,
    }

    let mut cases = Vec::new();
    let mut raw_answers = Vec::new();
    let mut needs_close = false;

    for idx in 0..max_on_conn {
      let id = completed + idx;
      let resp_mode = rng.range(5); // 0=counted, 1=chunked+trailers, 2=close-delim, 3=HEAD/204/304/CL0, 4=counted+interim
      let size_pick = if rng.range(16) == 0 {
        sizes[7] // 200 KB
      } else {
        sizes[rng.range(6)]
      };
      let req_size = if rng.range(20) == 0 {
        sizes[7]
      } else if rng.range(3) == 0 {
        sizes[rng.range(5)]
      } else {
        0
      };

      let (method, req_body, req_trailers, expect_continue) = if resp_mode == 3 && rng.range(4) == 0
      {
        (Method::HEAD, Vec::new(), false, false)
      } else if req_size > 0 {
        let req_tr = rng.range(3) == 0;
        let exp = rng.range(4) == 0;
        (
          Method::POST,
          make_payload(id as u64 ^ 0x1111, req_size),
          req_tr,
          exp,
        )
      } else {
        (Method::GET, Vec::new(), false, false)
      };

      let mut resp_body = Vec::new();
      let mut resp_trailers = None;
      let mut closes_conn = false;

      let wire = match resp_mode {
        0 => {
          resp_body = make_payload(id as u64 ^ 0x2222, size_pick);
          response_counted(200, "", &resp_body)
        }
        1 => {
          resp_body = make_payload(id as u64 ^ 0x3333, size_pick);
          let tval = format!("tr-{id}").into_bytes();
          let chunk = if size_pick > 4096 {
            [1024usize, 16_384, 65_536][rng.range(3)]
          } else {
            [1usize, 13, 256, 1024][rng.range(4)]
          };
          let wire = response_chunked(200, "", &resp_body, chunk, &[("x-tr", &tval)]);
          resp_trailers = Some(("x-tr".to_owned(), tval));
          wire
        }
        2 => {
          resp_body = make_payload(id as u64 ^ 0x4444, size_pick);
          closes_conn = true;
          response_close_delimited(200, "", &resp_body)
        }
        3 => {
          if method == Method::HEAD {
            b"HTTP/1.1 200 OK\r\ncontent-length: 98765\r\n\r\n".to_vec()
          } else {
            match rng.range(3) {
              0 => b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
              1 => b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec(),
              _ => b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".to_vec(),
            }
          }
        }
        _ => {
          resp_body = make_payload(id as u64 ^ 0x5555, size_pick);
          let mut w = b"HTTP/1.1 103 Early Hints\r\nlink: </a.js>\r\n\r\n".to_vec();
          w.extend_from_slice(&response_counted(200, "", &resp_body));
          w
        }
      };

      raw_answers.push((expect_continue, wire));
      cases.push(Case {
        method,
        path: format!("/ex/{id}"),
        req_body,
        req_trailers,
        expect_continue,
        resp_body,
        resp_trailers,
        closes_conn,
      });

      if closes_conn {
        needs_close = true;
        break;
      }
    }

    let mut plan = Plan::new();
    if rng.range(2) == 0 {
      plan = plan.with_cuts();
    }
    if rng.range(2) == 0 {
      plan = plan.with_delays(Duration::ZERO..Duration::from_millis(4));
    }

    let (client_end, server_end) = link(rng.next(), plan);
    let mut script = Script::new(server_end);
    for (expect, wire) in raw_answers {
      if expect && rng.range(2) == 0 {
        script = script.interim_after(16, b"HTTP/1.1 100 Continue\r\n\r\n");
      }
      script = script.answer(wire);
    }
    if needs_close {
      script = script.then_close();
    }
    let server_task = tokio::spawn(script.run());

    let mut conn = boxed_client(client_end, &ClientOptions::new());

    for case in &cases {
      let mut req = Request::new(
        case.method.clone(),
        &format!("http://example.com{}", case.path),
      )
      .expect("build request");
      if case.expect_continue {
        req = req.with_expect_continue(true);
      }
      if !case.req_body.is_empty() {
        if case.req_trailers {
          let mut tr = Fields::new();
          tr.append("x-req-id", case.path.as_bytes()).unwrap();
          req = req.with_body(Body::full_with_trailers(case.req_body.clone(), tr));
        } else {
          req = req.with_body(case.req_body.clone());
        }
      }

      let resp = conn.send_request(req).await.expect("exchange must succeed");
      let mut body = resp.into_body();
      let mut got = Vec::new();
      while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.expect("body chunk"));
      }
      assert_eq!(got, case.resp_body, "body mismatch at {}", case.path);
      if let Some((name, val)) = &case.resp_trailers {
        let tr = body.trailers().expect("expected response trailers");
        assert_eq!(tr.get(name), Some(val.as_slice()));
      }
      completed += 1;
      if case.closes_conn {
        break;
      }
    }

    drop(conn);
    let _seen = server_task.await.expect("server task");
  }

  assert_eq!(completed, 1000);
  assert!(
    connections < 400,
    "expected connection reuse across 1,000 exchanges, opened {connections}"
  );
}

/// Sweeps every byte position across all 8 failure rows for both first and
/// second exchanges.
#[tokio::test(start_paused = true)]
async fn the_link_dies_at_every_byte() {
  let warm_req = || Request::get("http://example.com/w").unwrap();
  let warm_wire = b"GET /w HTTP/1.1\r\nhost: example.com\r\n\r\n";
  let r0 = warm_wire.len() as u64;
  let warm_resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec();
  let a0 = warm_resp.len() as u64;

  let post_body = b"0123456789abcdef".to_vec();
  let post_req = || {
    Request::post("http://example.com/p")
      .unwrap()
      .with_body(post_body.clone())
  };
  let post_wire =
    b"POST /p HTTP/1.1\r\nhost: example.com\r\ncontent-length: 16\r\n\r\n0123456789abcdef";
  let r_len = post_wire.len() as u64;

  let ans_head = b"HTTP/1.1 200 OK\r\ncontent-length: 20\r\n\r\n";
  let ans_body = b"ABCDEFGHIJKLMNOPQRST";
  let h_len = ans_head.len() as u64;
  let mut ans_wire = ans_head.to_vec();
  ans_wire.extend_from_slice(ans_body);
  let a_len = ans_wire.len() as u64;

  let opts = ClientOptions::new();

  struct TargetSpec {
    exchange: u8,
    plan: Plan,
    warm_req: Request,
    warm_resp: Vec<u8>,
    target_req: Request,
    target_answer: Option<Vec<u8>>,
    server_then_close: bool,
    arm_before_second: Option<&'static str>,
  }

  type TargetOutcome = (
    Result<Response, fulmar_h1::SendError>,
    Arc<HomeRecord>,
    tokio::task::JoinHandle<Vec<Vec<u8>>>,
  );

  // Helper: prepares an H1Connection ready for exchange 1 or exchange 2.
  async fn run_target(spec: TargetSpec, opts: &ClientOptions) -> TargetOutcome {
    let (client_end, server_end) = link(101, spec.plan);
    let mut script = Script::new(server_end);
    if spec.exchange == 2 {
      script = script.answer(spec.warm_resp);
    }
    if let Some(ans) = spec.target_answer {
      script = script.answer(ans);
    }
    if spec.server_then_close {
      script = script.then_close();
    }
    let server_task = tokio::spawn(script.run());

    let arm_close = Arc::new(AtomicBool::new(false));
    let arm_reset = Arc::new(AtomicBool::new(false));
    let stream = NetStream::boxed(
      ArmableEnd {
        inner: client_end,
        arm_close: Arc::clone(&arm_close),
        arm_reset: Arc::clone(&arm_reset),
      },
      ConnectInfo::new(None),
    );
    let record = HomeRecord::new();
    let mut conn = H1Connection::<TokioNet, CountingHome>::new(stream, opts);

    if spec.exchange == 2 {
      let resp = conn
        .send_request(record.home(), spec.warm_req, None)
        .await
        .expect("warmup exchange 1");
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
      conn = record.take().expect("warmup must park");
      match spec.arm_before_second {
        Some("close") => arm_close.store(true, Ordering::SeqCst),
        Some("reset") => arm_reset.store(true, Ordering::SeqCst),
        _ => {}
      }
    }

    let res = conn
      .send_request(record.home(), spec.target_req, None)
      .await;
    (res, record, server_task)
  }

  // Row 1: with_close or with_reset at client's side after k bytes, k in 0..=R.
  for exchange in [1u8, 2u8] {
    let want_class = if exchange == 1 {
      RetryClass::Unknown
    } else {
      RetryClass::IdleClosed
    };
    for is_reset in [false, true] {
      for k in 0..=r_len {
        let (plan, arm) = if exchange == 2 && k == 0 {
          (Plan::new(), Some(if is_reset { "reset" } else { "close" }))
        } else {
          let at = if exchange == 1 { k } else { r0 + k };
          let p = if is_reset {
            Plan::new().with_reset(Side::Left, at)
          } else {
            Plan::new().with_close(Side::Left, at)
          };
          (p, None)
        };
        let (res, _rec, server_task) = run_target(
          TargetSpec {
            exchange,
            plan,
            warm_req: warm_req(),
            warm_resp: warm_resp.clone(),
            target_req: post_req(),
            target_answer: Some(ans_wire.clone()),
            server_then_close: false,
            arm_before_second: arm,
          },
          &opts,
        )
        .await;
        let err = res.expect_err("client cut must fail");
        assert_eq!(
          err.error().retry_class(),
          want_class,
          "row 1 ex={exchange} reset={is_reset} k={k} err={:?}",
          err.error()
        );
        let _ = server_task.await;
      }
    }
  }

  // Row 2: server reads the request and closes without a word.
  for exchange in [1u8, 2u8] {
    let want_class = if exchange == 1 {
      RetryClass::Unknown
    } else {
      RetryClass::IdleClosed
    };
    let (res, _rec, server_task) = run_target(
      TargetSpec {
        exchange,
        plan: Plan::new(),
        warm_req: warm_req(),
        warm_resp: warm_resp.clone(),
        target_req: post_req(),
        target_answer: Some(Vec::new()),
        server_then_close: true,
        arm_before_second: None,
      },
      &opts,
    )
    .await;
    let err = res.expect_err("silent close must fail");
    assert_eq!(err.error().retry_class(), want_class);
    let _ = server_task.await;
  }

  // Row 3: with_reset at server's side after k bytes of the answer, k in 0..=A.
  for exchange in [1u8, 2u8] {
    let want_class = if exchange == 1 {
      RetryClass::Unknown
    } else {
      RetryClass::IdleClosed
    };
    for k in 0..=a_len {
      let (plan, arm) = if exchange == 2 && k == 0 {
        (Plan::new(), Some("reset"))
      } else {
        let at = if exchange == 1 { k } else { a0 + k };
        (Plan::new().with_reset(Side::Right, at), None)
      };
      let (res, _rec, server_task) = run_target(
        TargetSpec {
          exchange,
          plan,
          warm_req: warm_req(),
          warm_resp: warm_resp.clone(),
          target_req: post_req(),
          target_answer: Some(ans_wire.clone()),
          server_then_close: false,
          arm_before_second: arm,
        },
        &opts,
      )
      .await;
      let err = res.expect_err("server reset must fail");
      assert_eq!(
        err.error().retry_class(),
        want_class,
        "row 3 ex={exchange} k={k} err={:?}",
        err.error()
      );
      let _ = server_task.await;
    }
  }

  // Row 4: with_close at server's side after k bytes, 1 <= k < H -> Unknown for both.
  for exchange in [1u8, 2u8] {
    for k in 1..h_len {
      let at = if exchange == 1 { k } else { a0 + k };
      let (res, _rec, server_task) = run_target(
        TargetSpec {
          exchange,
          plan: Plan::new().with_close(Side::Right, at),
          warm_req: warm_req(),
          warm_resp: warm_resp.clone(),
          target_req: post_req(),
          target_answer: Some(ans_wire.clone()),
          server_then_close: false,
          arm_before_second: None,
        },
        &opts,
      )
      .await;
      let err = res.expect_err("truncated head must fail");
      assert_eq!(
        err.error().retry_class(),
        RetryClass::Unknown,
        "row 4 ex={exchange} k={k}"
      );
      let _ = server_task.await;
    }
  }

  // Row 5: with_close at server's side after k bytes, H <= k < A -> head OK, body Closed/Unknown.
  for exchange in [1u8, 2u8] {
    for k in h_len..a_len {
      let at = if exchange == 1 { k } else { a0 + k };
      let (res, _rec, server_task) = run_target(
        TargetSpec {
          exchange,
          plan: Plan::new().with_close(Side::Right, at),
          warm_req: warm_req(),
          warm_resp: warm_resp.clone(),
          target_req: post_req(),
          target_answer: Some(ans_wire.clone()),
          server_then_close: false,
          arm_before_second: None,
        },
        &opts,
      )
      .await;
      let resp = res.expect("head must arrive when H <= k < A");
      let err = resp
        .into_body()
        .collect(1024)
        .await
        .expect_err("truncated body must fail");
      assert_eq!(err.kind(), ErrorKind::Closed, "row 5 ex={exchange} k={k}");
      assert_eq!(
        err.retry_class(),
        RetryClass::Unknown,
        "row 5 ex={exchange} k={k}"
      );
      let _ = server_task.await;
    }
  }

  // Row 6: with_close at server's side after k = A -> whole answer, poll_spoiled Ready.
  for exchange in [1u8, 2u8] {
    let at = if exchange == 1 { a_len } else { a0 + a_len };
    let (res, rec, server_task) = run_target(
      TargetSpec {
        exchange,
        plan: Plan::new().with_close(Side::Right, at),
        warm_req: warm_req(),
        warm_resp: warm_resp.clone(),
        target_req: post_req(),
        target_answer: Some(ans_wire.clone()),
        server_then_close: false,
        arm_before_second: None,
      },
      &opts,
    )
    .await;
    let resp = res.expect("k=A head");
    let body = resp.into_body().collect(1024).await.expect("k=A body");
    assert_eq!(body, ans_body);
    let mut parked = rec.take().expect("k=A parks before EOF is read");
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(
      parked.poll_spoiled(&mut cx).is_ready(),
      "row 6 ex={exchange}: poll_spoiled must be ready"
    );
    drop(parked);
    let _ = server_task.await;
  }

  // Row 7: with_stall at client's side for ever after 0 bytes -> Timeout(Write), Unprocessed.
  for exchange in [1u8, 2u8] {
    let at = if exchange == 1 { 0 } else { r0 };
    let (res, _rec, server_task) = run_target(
      TargetSpec {
        exchange,
        plan: Plan::new().with_stall(Side::Left, at, Duration::from_secs(3600)),
        warm_req: warm_req(),
        warm_resp: warm_resp.clone(),
        target_req: post_req(),
        target_answer: Some(ans_wire.clone()),
        server_then_close: false,
        arm_before_second: None,
      },
      &opts,
    )
    .await;
    let err = res.expect_err("stall at 0 must time out");
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    server_task.abort();
  }

  // Row 8: with_stall at client's side for ever after 1..R bytes -> Timeout(Write), Unknown.
  for exchange in [1u8, 2u8] {
    for k in 1..r_len {
      let at = if exchange == 1 { k } else { r0 + k };
      let (res, _rec, server_task) = run_target(
        TargetSpec {
          exchange,
          plan: Plan::new().with_stall(Side::Left, at, Duration::from_secs(3600)),
          warm_req: warm_req(),
          warm_resp: warm_resp.clone(),
          target_req: post_req(),
          target_answer: Some(ans_wire.clone()),
          server_then_close: false,
          arm_before_second: None,
        },
        &opts,
      )
      .await;
      let err = res.expect_err("stall mid-request must time out");
      assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Write));
      assert_eq!(err.error().retry_class(), RetryClass::Unknown);
      server_task.abort();
    }
  }
}

/// From the instant `write` or `total` expires, the stream returns `Pending`
/// once more and then accepts all bytes; the driver must send nothing more, or
/// classify the error as `Unknown`.
#[tokio::test(start_paused = true)]
async fn nothing_goes_out_after_the_verdict() {
  struct LateAcceptStream {
    deadline: TokioInstant,
    pending_once_at_deadline: bool,
    accepted_after_deadline: Arc<AtomicUsize>,
  }

  impl AsyncRead for LateAcceptStream {
    fn poll_read(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      _buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Poll::Pending
    }
  }

  impl AsyncWrite for LateAcceptStream {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if TokioInstant::now() < this.deadline {
        return Poll::Pending;
      }
      if !this.pending_once_at_deadline {
        this.pending_once_at_deadline = true;
        return Poll::Pending;
      }
      this
        .accepted_after_deadline
        .fetch_add(buf.len(), Ordering::SeqCst);
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  for (label, total_timeout, expected_phase, wait_dur) in [
    ("write", None, Phase::Write, Duration::from_secs(30)),
    (
      "total",
      Some(Duration::from_secs(5)),
      Phase::Total,
      Duration::from_secs(5),
    ),
  ] {
    let accepted = Arc::new(AtomicUsize::new(0));
    let stream = NetStream::boxed(
      LateAcceptStream {
        deadline: TokioInstant::now() + wait_dur,
        pending_once_at_deadline: false,
        accepted_after_deadline: Arc::clone(&accepted),
      },
      ConnectInfo::new(None),
    );
    let mut conn = ClientConnection::<TokioNet>::new(stream, &ClientOptions::new());
    let mut req = Request::post("http://example.com/verdict")
      .unwrap()
      .with_body("payload");
    if let Some(t) = total_timeout {
      req = req.with_total_timeout(t);
    }
    let err = conn.send_request(req).await.expect_err("must time out");
    assert_eq!(
      err.error().kind(),
      ErrorKind::Timeout(expected_phase),
      "{label}"
    );
    let leaked = accepted.load(Ordering::SeqCst);
    assert!(
      leaked == 0 || err.error().retry_class() == RetryClass::Unknown,
      "{label}: {leaked} bytes left after verdict with {:?}",
      err.error().retry_class()
    );
    assert_eq!(
      leaked, 0,
      "{label}: nothing should go out after the verdict"
    );
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
  }
}

/// Drops the request future and then the response body at every `Pending`:
/// each time the connection is either parked and reusable for another exchange,
/// or closed — never a third state.
#[tokio::test(start_paused = true)]
async fn a_drop_at_every_pending() {
  let opts = ClientOptions::new();
  let resp1 = response_chunked(200, "", &make_payload(77, 12_000), 1500, &[]);
  let resp2 = response_counted(200, "", b"after-park");

  // Drop the request future at every Pending index.
  for drop_at in 0..40usize {
    let (client_end, server_end) = link(
      55,
      Plan::new()
        .with_cuts()
        .with_delays(Duration::from_millis(1)..Duration::from_millis(4)),
    );
    let server_task = tokio::spawn(Script::new(server_end).answer(resp1.clone()).run());
    let rec = HomeRecord::new();
    let conn = boxed_h1(client_end, &opts);
    let req = Request::post("http://example.com/drop-head")
      .unwrap()
      .with_body(make_payload(88, 2000));

    let mut reached_end = false;
    {
      let mut fut = Box::pin(conn.send_request(rec.home(), req, None));
      for _ in 0..drop_at {
        let ready = poll_fn(|cx| match fut.as_mut().poll(cx) {
          Poll::Pending => Poll::Ready(false),
          Poll::Ready(_) => Poll::Ready(true),
        })
        .await;
        if ready {
          reached_end = true;
          break;
        }
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
      }
      drop(fut);
    }

    assert_eq!(
      rec.parked() + rec.dropped_unparked(),
      1,
      "drop_head at {drop_at}: must be parked or closed"
    );
    if !reached_end {
      assert_eq!(rec.parked(), 0, "dropping future mid-head must close");
      assert_eq!(rec.dropped_unparked(), 1);
    }
    let _ = server_task.await;
    if reached_end {
      break;
    }
  }

  // Drop the response body at every Pending index.
  for drop_at in 0..60usize {
    let (client_end, server_end) = link(
      99,
      Plan::new()
        .with_cuts()
        .with_delays(Duration::from_millis(1)..Duration::from_millis(4)),
    );
    let server_task = tokio::spawn(
      Script::new(server_end)
        .answer(resp1.clone())
        .answer(resp2.clone())
        .run(),
    );
    let rec = HomeRecord::new();
    let conn = boxed_h1(client_end, &opts);
    let req = Request::get("http://example.com/drop-body").unwrap();
    let resp = conn
      .send_request(rec.home(), req, None)
      .await
      .expect("head arrives");
    let mut body = resp.into_body();
    let mut finished = false;

    for _ in 0..drop_at {
      let step = poll_fn(|cx| match body.poll_data(cx) {
        Poll::Pending => Poll::Ready(Some(false)),
        Poll::Ready(Some(Ok(_))) => Poll::Ready(Some(true)),
        Poll::Ready(Some(Err(err))) => panic!("unexpected body error: {err}"),
        Poll::Ready(None) => Poll::Ready(None),
      })
      .await;
      match step {
        None => {
          finished = true;
          break;
        }
        Some(false) => {
          tokio::time::advance(Duration::from_millis(1)).await;
          tokio::task::yield_now().await;
        }
        Some(true) => {}
      }
    }
    drop(body);

    assert_eq!(
      rec.parked() + rec.dropped_unparked(),
      1,
      "drop_body at {drop_at}: must be parked or closed"
    );
    if rec.parked() == 1 {
      let reused = rec.take().expect("parked connection");
      let rec2 = HomeRecord::new();
      let next = reused
        .send_request(
          rec2.home(),
          Request::get("http://example.com/reuse").unwrap(),
          None,
        )
        .await
        .expect("reused connection must carry next exchange");
      assert_eq!(next.into_body().collect(64).await.unwrap(), b"after-park");
      assert_eq!(rec2.parked(), 1);
    }
    server_task.abort();
    if finished {
      break;
    }
  }
}

/// A request already given to the engine and dropped before a byte was
/// written closes the connection rather than parking it.
#[tokio::test(start_paused = true)]
async fn a_request_that_the_engine_has_never_comes_back() {
  let (client_end, _server_end) = link(
    12,
    Plan::new().with_stall(Side::Left, 0, Duration::from_secs(3600)),
  );
  let trace = client_end.trace();
  let rec = HomeRecord::new();
  let conn = boxed_h1(client_end, &ClientOptions::new());
  let req = Request::get("http://example.com/stalled").unwrap();

  let mut fut = Box::pin(conn.send_request(rec.home(), req, None));
  let is_pending = poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx).is_pending())).await;
  assert!(is_pending);
  assert!(trace.sent().is_empty());
  drop(fut);

  assert_eq!(rec.parked(), 0);
  assert_eq!(rec.dropped_unparked(), 1);
}

/// Dropping a connection closes it cleanly so the peer sees EOF behind
/// whatever was written.
#[tokio::test(start_paused = true)]
async fn drop_is_a_close() {
  let (client_end, mut server_end) = link(13, Plan::new());
  let rec = HomeRecord::new();
  let conn = boxed_h1(client_end, &ClientOptions::new());
  let req = Request::post("http://example.com/bye")
    .unwrap()
    .with_body("hello-peer");

  let mut fut = Box::pin(conn.send_request(rec.home(), req, None));
  let is_pending = poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx).is_pending())).await;
  assert!(is_pending);
  drop(fut);

  let mut seen = Vec::new();
  server_end
    .read_to_end(&mut seen)
    .await
    .expect("peer must see clean EOF, not reset");
  assert!(seen.ends_with(b"hello-peer"));
}

/// Server answers 413 with `connection: close` after 1 MiB of an 8 MiB
/// upload, and `with_close` ends the link behind the answer: client gets the
/// full 413 response.
#[tokio::test(start_paused = true)]
async fn an_answer_behind_a_failed_write() {
  let err_body = make_payload(413, 4096);
  let resp_413 = response_counted(413, "connection: close\r\n", &err_body);

  for with_cuts in [false, true] {
    let mut plan = Plan::new().with_close(Side::Right, resp_413.len() as u64);
    if with_cuts {
      plan = plan.with_cuts();
    }
    let (client_end, server_end) = link(413, plan);
    let server_task = tokio::spawn(
      Script::new(server_end)
        .answer_after(1024 * 1024, resp_413.clone())
        .run(),
    );

    let mut conn = boxed_client(client_end, &ClientOptions::new());
    let total_up = 8 * 1024 * 1024usize;
    let piece = Bytes::from(vec![b'u'; 32 * 1024]);
    let steps = (0..(total_up / (32 * 1024)))
      .map(|_| SourceStep::Chunk(piece.clone()))
      .collect();
    let (source, _stats) = TrackedSource::new(BodyLength::Exact(total_up as u64), steps, None);

    let req = Request::post("http://example.com/upload")
      .unwrap()
      .with_body(Body::from_source(Box::new(source)));
    let resp = conn
      .send_request(req)
      .await
      .expect("client must read 413 behind failed write");
    assert_eq!(resp.status().code(), 413);
    let got = resp
      .into_body()
      .collect(64 * 1024)
      .await
      .expect("full 413 body");
    assert_eq!(got, err_body);

    drop(conn);
    let _ = server_task.await;
  }
}

/// 8 MiB up while 8 MiB come down with a 4 KiB link buffer: no deadlock and
/// never more than 64 KiB + one piece queued in `output`.
#[tokio::test(start_paused = true)]
async fn both_ways_at_once() {
  const TOTAL: usize = 8 * 1024 * 1024;
  const PIECE_SIZE: usize = 16 * 1024;
  const HIGH_WATER: usize = 64 * 1024;

  struct BoundedProducer {
    remaining: usize,
    produced: usize,
    head_len: usize,
    trace: http_sim::Trace,
    max_queued: Arc<AtomicUsize>,
    chunk: Bytes,
  }

  impl BodySource for BoundedProducer {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      if self.remaining == 0 {
        return Poll::Ready(None);
      }
      let sent_total = self.trace.sent().len();
      let sent_body = sent_total.saturating_sub(self.head_len);
      let queued_before = self.produced.saturating_sub(sent_body);
      self.max_queued.fetch_max(queued_before, Ordering::SeqCst);

      let n = self.remaining.min(PIECE_SIZE);
      self.remaining -= n;
      self.produced += n;
      let queued_after = self.produced.saturating_sub(sent_body);
      self.max_queued.fetch_max(queued_after, Ordering::SeqCst);

      let out = if n == self.chunk.len() {
        self.chunk.clone()
      } else {
        Bytes::from(vec![b'U'; n])
      };
      Poll::Ready(Some(Ok(out)))
    }

    fn length(&self) -> BodyLength {
      BodyLength::Exact(self.remaining as u64)
    }

    fn complete(self: Box<Self>) {}
    fn abandon(self: Box<Self>) {}
  }

  let (client_end, server_end) = link(808, Plan::new().with_buffer(4096));
  let client_trace = client_end.trace();

  let down_body = make_payload(808, TOTAL);
  let resp_wire = response_counted(200, "", &down_body);
  let head_wire =
    format!("POST /duplex HTTP/1.1\r\nhost: example.com\r\ncontent-length: {TOTAL}\r\n\r\n");
  let head_len = head_wire.len();

  let server_task = tokio::spawn(
    Script::new(server_end)
      .answer_after(head_len as u64, resp_wire)
      .run(),
  );

  let max_queued = Arc::new(AtomicUsize::new(0));
  let producer = BoundedProducer {
    remaining: TOTAL,
    produced: 0,
    head_len,
    trace: client_trace,
    max_queued: Arc::clone(&max_queued),
    chunk: Bytes::from(vec![b'U'; PIECE_SIZE]),
  };

  let mut conn = boxed_client(client_end, &ClientOptions::new());
  let req = Request::post("http://example.com/duplex")
    .unwrap()
    .with_body(Body::from_source(Box::new(producer)));
  let resp = conn.send_request(req).await.expect("duplex head");
  assert_eq!(resp.status(), StatusCode::OK);
  let got_down = resp
    .into_body()
    .collect(TOTAL + 1024)
    .await
    .expect("duplex download");
  assert_eq!(got_down, down_body);

  drop(conn);
  let seen = server_task.await.expect("server task");
  assert_eq!(seen.len(), 1);
  assert_eq!(seen[0].len(), head_len + TOTAL);
  assert!(
    max_queued.load(Ordering::SeqCst) <= HIGH_WATER + PIECE_SIZE,
    "output exceeded high water + one piece: {}",
    max_queued.load(Ordering::SeqCst)
  );
}

/// Property test: `data`, `read` into 1..=300_000 bytes, `collect`, and
/// mixtures across every framing with chunks of 1..=150_000 bytes yield the
/// exact bytes.
#[test]
fn every_way_of_reading() {
  #[derive(Debug, Clone)]
  enum Framing {
    Counted,
    Chunked { chunk_size: usize, trailers: bool },
    CloseDelimited,
  }

  #[derive(Debug, Clone)]
  enum ReadOp {
    Data,
    Read(usize),
    Collect,
  }

  let framing_strat = prop_oneof![
    Just(Framing::Counted),
    (
      prop_oneof![
        Just(1usize),
        2usize..=256,
        257usize..=32_768,
        32_769usize..=150_000
      ],
      any::<bool>()
    )
      .prop_map(|(chunk_size, trailers)| Framing::Chunked {
        chunk_size,
        trailers
      }),
    Just(Framing::CloseDelimited),
  ];

  let len_strat = prop_oneof![
    Just(0usize),
    Just(1usize),
    2usize..=512,
    513usize..=40_000,
    40_001usize..=160_000,
  ];

  let op_strat = prop_oneof![
    Just(ReadOp::Data),
    prop_oneof![
      Just(1usize),
      2usize..=256,
      257usize..=70_000,
      70_001usize..=300_000
    ]
    .prop_map(ReadOp::Read),
    Just(ReadOp::Collect),
  ];

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .start_paused(true)
    .build()
    .expect("tokio test rt");

  let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
    cases: 48,
    ..ProptestConfig::default()
  });

  runner
    .run(
      &(
        any::<u64>(),
        framing_strat,
        len_strat,
        proptest::collection::vec(op_strat, 1..=8),
        any::<bool>(),
      ),
      |(seed, framing, body_len, ops, with_cuts)| {
        rt.block_on(async move {
          let expected = make_payload(seed, body_len);
          let (wire, close_after, want_trailer) = match framing {
            Framing::Counted => (response_counted(200, "", &expected), false, false),
            Framing::Chunked {
              chunk_size,
              trailers,
            } => {
              let effective_chunk = if body_len > 4096 {
                chunk_size.max(64)
              } else {
                chunk_size
              };
              let tr: &[(&str, &[u8])] = if trailers { &[("x-sum", b"ok")] } else { &[] };
              (
                response_chunked(200, "", &expected, effective_chunk, tr),
                false,
                trailers,
              )
            }
            Framing::CloseDelimited => (response_close_delimited(200, "", &expected), true, false),
          };

          let mut plan = Plan::new();
          if with_cuts {
            plan = plan.with_cuts();
          }
          let (client_end, server_end) = link(seed, plan);
          let mut script = Script::new(server_end).answer(wire);
          if close_after {
            script = script.then_close();
          }
          let server_task = tokio::spawn(script.run());

          let mut conn = boxed_client(client_end, &ClientOptions::new());
          let resp = conn
            .send_request(Request::get("http://example.com/read").unwrap())
            .await
            .expect("send_request");
          let mut body = Some(resp.into_body());
          let mut got = Vec::with_capacity(body_len);

          for op in &ops {
            match op {
              ReadOp::Data => {
                let Some(b) = body.as_mut() else {
                  break;
                };
                if let Some(chunk) = b.data().await {
                  got.extend_from_slice(&chunk.expect("data"));
                } else {
                  break;
                }
              }
              ReadOp::Read(buf_size) => {
                let Some(b) = body.as_mut() else {
                  break;
                };
                let mut buf = vec![0u8; *buf_size];
                let n = b.read(&mut buf).await.expect("read");
                if n == 0 {
                  break;
                }
                got.extend_from_slice(&buf[..n]);
              }
              ReadOp::Collect => {
                if let Some(b) = body.take() {
                  let rest = b.collect(body_len + 1024).await.expect("collect");
                  got.extend_from_slice(&rest);
                }
                break;
              }
            }
          }

          if let Some(mut b) = body {
            // Drain any remainder alternating `read` and `data`.
            let mut toggle = false;
            loop {
              toggle = !toggle;
              if toggle {
                let mut buf = [0u8; 4096];
                let n = b.read(&mut buf).await.expect("tail read");
                if n == 0 {
                  break;
                }
                got.extend_from_slice(&buf[..n]);
              } else if let Some(chunk) = b.data().await {
                got.extend_from_slice(&chunk.expect("tail data"));
              } else {
                break;
              }
            }
            if want_trailer {
              let tr = b.trailers().expect("expected trailer");
              assert_eq!(tr.get("x-sum"), Some(b"ok".as_slice()));
            }
          }

          assert_eq!(got, expected);
          drop(conn);
          let _ = server_task.await;
        });
        Ok(())
      },
    )
    .expect("every_way_of_reading proptest failed");
}

/// Verifies via `Trace::read_into()` that `collect` and `read` of a 500 KB
/// counted body and a 1 MiB single chunk read directly into caller memory for
/// all bytes beyond what arrived in the initial head read.
#[tokio::test(start_paused = true)]
async fn reads_go_into_the_callers_memory() {
  // Helper: sum bytes read into `[start, end)`.
  fn bytes_in_range(reads: &[(usize, usize)], start: usize, end: usize) -> usize {
    reads
      .iter()
      .filter(|&&(ptr, len)| ptr >= start && ptr.saturating_add(len) <= end)
      .map(|&(_, len)| len)
      .sum()
  }

  // Case 1 & 2: 500 KB counted body (`read` and `collect`).
  let counted_len = 500 * 1024usize;
  let counted_body = make_payload(10, counted_len);
  let counted_wire = response_counted(200, "", &counted_body);
  let head_len = counted_wire.len() - counted_len;

  // 1. Counted + `read`
  {
    let (client_end, server_end) = link(10, Plan::new());
    let trace = client_end.trace();
    let server_task = tokio::spawn(Script::new(server_end).answer(counted_wire.clone()).run());
    let mut conn = boxed_client(client_end, &ClientOptions::new());
    let resp = conn
      .send_request(Request::get("http://example.com/c-read").unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let mut caller_buf = vec![0u8; counted_len];
    let buf_start = caller_buf.as_ptr() as usize;
    let buf_end = buf_start + caller_buf.len();

    let mut filled = 0usize;
    while filled < counted_len {
      let n = body.read(&mut caller_buf[filled..]).await.unwrap();
      assert!(n > 0);
      filled += n;
    }
    assert_eq!(body.read(&mut [0u8; 1]).await.unwrap(), 0);
    assert_eq!(caller_buf, counted_body);

    let reads = trace.read_into();
    let with_head = reads[0].1.saturating_sub(head_len);
    let direct = bytes_in_range(&reads, buf_start, buf_end);
    assert_eq!(
      direct,
      counted_len - with_head,
      "all counted bytes after head read must go straight into caller buffer"
    );
    assert!(direct > 400 * 1024);
    drop(conn);
    let _ = server_task.await;
  }

  // 2. Counted + `collect`
  {
    let (client_end, server_end) = link(11, Plan::new());
    let trace = client_end.trace();
    let server_task = tokio::spawn(Script::new(server_end).answer(counted_wire).run());
    let mut conn = boxed_client(client_end, &ClientOptions::new());
    let resp = conn
      .send_request(Request::get("http://example.com/c-collect").unwrap())
      .await
      .unwrap();
    let got = resp.into_body().collect(counted_len + 1024).await.unwrap();
    assert_eq!(got, counted_body);

    let buf_start = got.as_ptr() as usize;
    let buf_end = buf_start + got.capacity();
    let reads = trace.read_into();
    let with_head = reads[0].1.saturating_sub(head_len);
    let direct = bytes_in_range(&reads, buf_start, buf_end);
    assert_eq!(
      direct,
      counted_len - with_head,
      "collect of counted body must read straight into its Vec"
    );
    assert!(direct > 400 * 1024);
    drop(conn);
    let _ = server_task.await;
  }

  // Case 3 & 4: 1 MiB single chunk (`read` and `collect`).
  let chunk_len = 1024 * 1024usize;
  let chunk_body = make_payload(12, chunk_len);
  let chunk_wire = response_chunked(200, "", &chunk_body, chunk_len, &[]);

  // 3. Single 1 MiB chunk + `read`
  {
    let (client_end, server_end) = link(12, Plan::new());
    let trace = client_end.trace();
    let server_task = tokio::spawn(Script::new(server_end).answer(chunk_wire.clone()).run());
    let mut conn = boxed_client(client_end, &ClientOptions::new());
    let resp = conn
      .send_request(Request::get("http://example.com/k-read").unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let mut caller_buf = vec![0u8; chunk_len];
    let buf_start = caller_buf.as_ptr() as usize;
    let buf_end = buf_start + caller_buf.len();

    let mut filled = 0usize;
    while filled < chunk_len {
      let n = body.read(&mut caller_buf[filled..]).await.unwrap();
      assert!(n > 0);
      filled += n;
    }
    assert_eq!(body.read(&mut [0u8; 1]).await.unwrap(), 0);
    assert_eq!(caller_buf, chunk_body);

    let reads = trace.read_into();
    let direct = bytes_in_range(&reads, buf_start, buf_end);
    // All bytes after the initial head read (~64 KiB) + trailing 16 KiB floor go direct.
    assert!(
      direct >= chunk_len - 128 * 1024,
      "expected direct read of 1 MiB chunk into caller memory, got {direct}"
    );
    drop(conn);
    let _ = server_task.await;
  }

  // 4. Single 1 MiB chunk + `collect`
  {
    let (client_end, server_end) = link(13, Plan::new());
    let trace = client_end.trace();
    let server_task = tokio::spawn(Script::new(server_end).answer(chunk_wire).run());
    let mut conn = boxed_client(client_end, &ClientOptions::new());
    let resp = conn
      .send_request(Request::get("http://example.com/k-collect").unwrap())
      .await
      .unwrap();
    // Pass `chunk_len` as the limit so `Body::collect` stops doubling at 1 MiB
    // and probes EOF on the stack instead of reallocating and moving `got`
    // after the final 512 KiB direct-read step has already landed in it.
    let got = resp.into_body().collect(chunk_len).await.unwrap();
    assert_eq!(got, chunk_body);

    let buf_start = got.as_ptr() as usize;
    let buf_end = buf_start + got.capacity();
    let reads = trace.read_into();
    // At least the final doubling step (>= 512 KiB minus the 16 KiB floor)
    // went straight into the final Vec, and only the initial head read plus
    // the trailing tail touched the receive window.
    let direct_final = bytes_in_range(&reads, buf_start, buf_end);
    assert!(
      direct_final >= 512 * 1024 - 32 * 1024,
      "expected direct collect reads into final Vec, got {direct_final}"
    );
    let win_start = reads[0].0;
    let via_window = bytes_in_range(&reads, win_start, win_start.saturating_add(68 * 1024));
    assert!(
      via_window <= 68 * 1024 + 16 * 1024,
      "expected chunk payload to bypass the receive window, got {via_window}"
    );
    drop(conn);
    let _ = server_task.await;
  }
}

/// A whole 200 already in the link, or already buffered in the receive
/// window, before the request fails with `Closed`, `Unprocessed`, returns the
/// request, and writes nothing.
#[tokio::test(start_paused = true)]
async fn an_answer_that_came_first_is_no_answer() {
  let unsolicited = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";

  // Part A: lying in the link before `ClientConnection::send_request`.
  {
    let (client_end, mut server_end) = link(20, Plan::new());
    let trace = client_end.trace();
    server_end.write_all(unsolicited).await.unwrap();
    let mut conn = boxed_client(client_end, &ClientOptions::new());
    let req = Request::get("http://example.com/first").unwrap();
    let err = conn
      .send_request(req)
      .await
      .expect_err("unsolicited 200 in link must be rejected");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::Closed);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert!(returned.is_some());
    assert!(trace.sent().is_empty());
  }

  // Part B: already buffered inside `NetStream`'s receive window before `H1Connection::send_request`.
  {
    let (client_end, mut server_end) = link(21, Plan::new());
    let trace = client_end.trace();
    server_end.write_all(unsolicited).await.unwrap();

    let mut stream =
      NetStream::<agnostic_net::tokio::TcpStream>::boxed(client_end, ConnectInfo::new(None));
    let filled = poll_fn(|cx| stream.poll_fill(cx, usize::MAX))
      .await
      .expect("fill window");
    assert_eq!(filled, unsolicited.len());

    let rec = HomeRecord::new();
    let conn = H1Connection::<TokioNet, CountingHome>::new(stream, &ClientOptions::new());
    let req = Request::get("http://example.com/in-window").unwrap();
    let err = conn
      .send_request(rec.home(), req, None)
      .await
      .expect_err("unsolicited 200 in window must be rejected");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::Closed);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert!(returned.is_some());
    assert!(trace.sent().is_empty());
    assert_eq!(rec.parked(), 0);
    assert_eq!(rec.dropped_unparked(), 1);
  }
}

/// HEAD with `content-length`, 204, 304, and `content-length: 0` all park
/// the connection before the `Response` is even returned.
#[tokio::test(start_paused = true)]
async fn an_answer_without_a_body_parks_at_once() {
  let cases: [(&str, Method, &[u8]); 4] = [
    (
      "HEAD",
      Method::HEAD,
      b"HTTP/1.1 200 OK\r\ncontent-length: 12345\r\n\r\n",
    ),
    ("204", Method::GET, b"HTTP/1.1 204 No Content\r\n\r\n"),
    ("304", Method::GET, b"HTTP/1.1 304 Not Modified\r\n\r\n"),
    (
      "CL:0",
      Method::GET,
      b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
    ),
  ];

  for (name, method, wire) in cases {
    let (client_end, server_end) = link(30, Plan::new());
    let server_task = tokio::spawn(Script::new(server_end).answer(wire.to_vec()).run());
    let rec = HomeRecord::new();
    let conn = boxed_h1(client_end, &ClientOptions::new());
    let req = Request::new(method, "http://example.com/empty").unwrap();

    let resp = conn
      .send_request(rec.home(), req, None)
      .await
      .expect("bodiless exchange");
    // Connection must ALREADY be parked before touching or dropping `resp`.
    assert_eq!(
      rec.parked(),
      1,
      "{name}: connection must park before Response is returned"
    );
    assert!(resp.into_body().collect(64).await.unwrap().is_empty());
    drop(rec.take());
    let _ = server_task.await;
  }
}

/// Tests every parking precondition independently with a counting
/// `Parking`, plus `abandon` within and beyond `max_drain_bytes`.
#[tokio::test(start_paused = true)]
async fn parked_once_or_never() {
  let opts = ClientOptions::new();

  // 1. Clean reusable exchange -> parked once.
  {
    let (c, s) = link(40, Plan::new());
    let t = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"ok"))
        .run(),
    );
    let rec = HomeRecord::new();
    let resp = boxed_h1(c, &opts)
      .send_request(
        rec.home(),
        Request::get("http://example.com/1").unwrap(),
        None,
      )
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    assert_eq!(rec.parked(), 1);
    assert_eq!(rec.dropped_unparked(), 0);
    drop(rec.take());
    let _ = t.await;
  }

  // 2. `!engine.is_reusable()` (`connection: close`) -> never parked.
  {
    let (c, s) = link(41, Plan::new());
    let t = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "connection: close\r\n", b"ok"))
        .run(),
    );
    let rec = HomeRecord::new();
    let resp = boxed_h1(c, &opts)
      .send_request(
        rec.home(),
        Request::get("http://example.com/2").unwrap(),
        None,
      )
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    assert_eq!(rec.parked(), 0);
    assert_eq!(rec.dropped_unparked(), 1);
    let _ = t.await;
  }

  // 2b. HTTP/1.0 response with `connection: keep-alive` -> never parked.
  {
    let (c, s) = link(42, Plan::new());
    let t = tokio::spawn(
      Script::new(s)
        .answer(
          b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        )
        .run(),
    );
    let rec = HomeRecord::new();
    let resp = boxed_h1(c, &opts)
      .send_request(
        rec.home(),
        Request::get("http://example.com/2b").unwrap(),
        None,
      )
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    assert_eq!(rec.parked(), 0);
    assert_eq!(rec.dropped_unparked(), 1);
    let _ = t.await;
  }

  // 3. Failed write (even if server sends keep-alive 200) -> never parked.
  {
    struct WriteFailAfterHead {
      writes: usize,
      resp: Vec<u8>,
      pos: usize,
    }
    impl AsyncRead for WriteFailAfterHead {
      fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.writes == 0 || this.pos >= this.resp.len() {
          return Poll::Pending;
        }
        let n = (this.resp.len() - this.pos).min(buf.len());
        buf[..n].copy_from_slice(&this.resp[this.pos..this.pos + n]);
        this.pos += n;
        Poll::Ready(Ok(n))
      }
    }
    impl AsyncWrite for WriteFailAfterHead {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.writes == 0 {
          this.writes += 1;
          Poll::Ready(Ok(buf.len()))
        } else {
          Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
        }
      }
      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    let rec = HomeRecord::new();
    let stream = NetStream::boxed(
      WriteFailAfterHead {
        writes: 0,
        resp: response_counted(200, "", b"ok"),
        pos: 0,
      },
      ConnectInfo::new(None),
    );
    let (src, _) = TrackedSource::new(
      BodyLength::Exact(100),
      vec![
        SourceStep::PendingOnce,
        SourceStep::Chunk(Bytes::from(vec![b'a'; 100])),
      ],
      None,
    );
    let req = Request::post("http://example.com/3")
      .unwrap()
      .with_body(Body::from_source(Box::new(src)));
    let resp = H1Connection::<TokioNet, CountingHome>::new(stream, &opts)
      .send_request(rec.home(), req, None)
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    assert_eq!(rec.parked(), 0);
    assert_eq!(rec.dropped_unparked(), 1);
  }

  // 4. `unflushed` stays true (`poll_flush` always Pending) -> never parked.
  {
    struct UnflushedStream {
      written: bool,
      resp: Vec<u8>,
      pos: usize,
    }
    impl AsyncRead for UnflushedStream {
      fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.written || this.pos >= this.resp.len() {
          return Poll::Pending;
        }
        let n = (this.resp.len() - this.pos).min(buf.len());
        buf[..n].copy_from_slice(&this.resp[this.pos..this.pos + n]);
        this.pos += n;
        Poll::Ready(Ok(n))
      }
    }
    impl AsyncWrite for UnflushedStream {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        self.get_mut().written = true;
        Poll::Ready(Ok(buf.len()))
      }
      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
      }
      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    let rec = HomeRecord::new();
    let stream = NetStream::boxed(
      UnflushedStream {
        written: false,
        resp: b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".to_vec(),
        pos: 0,
      },
      ConnectInfo::new(None),
    );
    let resp = H1Connection::<TokioNet, CountingHome>::new(stream, &opts)
      .send_request(
        rec.home(),
        Request::get("http://example.com/4").unwrap(),
        None,
      )
      .await
      .unwrap();
    assert!(resp.into_body().collect(64).await.unwrap().is_empty());
    assert_eq!(rec.parked(), 0);
    assert_eq!(rec.dropped_unparked(), 1);
  }

  // 5. `output` non-empty / `sending` still active when early 200 arrives -> never parked.
  {
    let (c, s) = link(45, Plan::new());
    let t = tokio::spawn(
      Script::new(s)
        .answer_after(16, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".to_vec())
        .run(),
    );
    let (src, _) = TrackedSource::new(
      BodyLength::Exact(100),
      vec![SourceStep::PendingForever],
      None,
    );
    let req = Request::post("http://example.com/5")
      .unwrap()
      .with_body(Body::from_source(Box::new(src)));
    let rec = HomeRecord::new();
    let resp = boxed_h1(c, &opts)
      .send_request(rec.home(), req, None)
      .await
      .unwrap();
    assert!(resp.into_body().collect(64).await.unwrap().is_empty());
    assert_eq!(rec.parked(), 0);
    assert_eq!(rec.dropped_unparked(), 1);
    let _ = t.await;
  }

  // 6. `abandon` drains <= 64 KiB -> parked once; > 64 KiB -> never parked.
  for (size, want_parked) in [(4 * 1024usize, 1usize), (100 * 1024usize, 0usize)] {
    let (c, s) = link(46, Plan::new().with_buffer(256 * 1024));
    let wire = response_counted(200, "", &make_payload(46, size));
    let t = tokio::spawn(Script::new(s).answer(wire).run());
    let rec = HomeRecord::new();
    let resp = boxed_h1(c, &opts)
      .send_request(
        rec.home(),
        Request::get("http://example.com/abandon").unwrap(),
        None,
      )
      .await
      .unwrap();
    // Let server finish writing the response into the link before dropping body.
    tokio::task::yield_now().await;
    drop(resp);
    assert_eq!(rec.parked(), want_parked, "abandon size={size}");
    assert_eq!(
      rec.dropped_unparked(),
      1 - want_parked,
      "abandon size={size}"
    );
    drop(rec.take());
    let _ = t.await;
  }
}

/// Tests default client timeouts: ResponseHead, Expect continue_wait, Body,
/// idle reader with no body clock, and Total across stall, silence, and half body.
#[tokio::test(start_paused = true)]
async fn the_clocks() {
  let opts = ClientOptions::new();

  // Row 1: no answer -> Timeout(ResponseHead) at 60,000 ms, Unknown.
  {
    let (c, mut s) = link(50, Plan::new());
    let server = tokio::spawn(async move {
      let mut buf = [0u8; 256];
      let _ = s.read(&mut buf).await;
      tokio::time::sleep(Duration::from_secs(300)).await;
    });
    let mut conn = boxed_client(c, &opts);
    let t0 = TokioInstant::now();
    let err = conn
      .send_request(Request::get("http://example.com/t1").unwrap())
      .await
      .expect_err("must time out");
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::ResponseHead));
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(60_000));
    server.abort();
  }

  // Row 2: Expect: 100-continue and no 100 -> body begins at 1,000 ms.
  {
    let (c, mut s) = link(51, Plan::new());
    let t0 = TokioInstant::now();
    let server = tokio::spawn(async move {
      let mut buf = Vec::new();
      let mut tmp = [0u8; 256];
      let head_end = loop {
        let n = s.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos + 4;
        }
      };
      assert_eq!(buf.len(), head_end, "body must not arrive before 1,000 ms");
      let n = s.read(&mut tmp).await.unwrap();
      assert!(n > 0);
      let body_at = TokioInstant::now() - t0;
      s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        .await
        .unwrap();
      body_at
    });
    let mut conn = boxed_client(c, &opts);
    let req = Request::post("http://example.com/t2")
      .unwrap()
      .with_expect_continue(true)
      .with_body("delayed-body");
    let resp = conn.send_request(req).await.unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    let body_at = server.await.unwrap();
    assert_eq!(body_at, Duration::from_millis(1_000));
  }

  // Row 3: head at 0, then nothing; reader begins at 5,000 ms -> Timeout(Body) at 35,000 ms.
  {
    let (c, mut s) = link(52, Plan::new());
    let server = tokio::spawn(async move {
      let mut buf = [0u8; 256];
      let _ = s.read(&mut buf).await;
      s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\n")
        .await
        .unwrap();
      tokio::time::sleep(Duration::from_secs(300)).await;
    });
    let mut conn = boxed_client(c, &opts);
    let t0 = TokioInstant::now();
    let resp = conn
      .send_request(Request::get("http://example.com/t3").unwrap())
      .await
      .unwrap();
    tokio::time::sleep(Duration::from_millis(5_000)).await;
    let err = resp
      .into_body()
      .collect(128)
      .await
      .expect_err("body must time out");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(35_000));
    server.abort();
  }

  // Row 4: head at 0, nobody reads until 3,600,000 ms when body is there -> no failure.
  {
    let (c, mut s) = link(53, Plan::new());
    let server = tokio::spawn(async move {
      let mut buf = [0u8; 256];
      let _ = s.read(&mut buf).await;
      s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n")
        .await
        .unwrap();
      tokio::time::sleep(Duration::from_millis(3_600_000)).await;
      s.write_all(b"hello").await.unwrap();
    });
    let mut conn = boxed_client(c, &opts);
    let resp = conn
      .send_request(Request::get("http://example.com/t4").unwrap())
      .await
      .unwrap();
    tokio::time::sleep(Duration::from_millis(3_600_000)).await;
    let body = resp.into_body().collect(64).await.expect("no failure");
    assert_eq!(body, b"hello");
    server.await.unwrap();
  }

  // Row 5: total of 10,000 ms across stall (Unprocessed), no answer (Unknown), half body (Unknown).
  {
    // 5a: request stalls at once.
    let (c, _s) = link(
      54,
      Plan::new().with_stall(Side::Left, 0, Duration::from_secs(300)),
    );
    let mut conn = boxed_client(c, &opts);
    let t0 = TokioInstant::now();
    let req = Request::get("http://example.com/t5a")
      .unwrap()
      .with_total_timeout(Duration::from_millis(10_000));
    let err = conn.send_request(req).await.expect_err("total timeout");
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(10_000));

    // 5b: no answer.
    let (c, mut s) = link(55, Plan::new());
    let server = tokio::spawn(async move {
      let mut buf = [0u8; 256];
      let _ = s.read(&mut buf).await;
      tokio::time::sleep(Duration::from_secs(300)).await;
    });
    let mut conn = boxed_client(c, &opts);
    let t0 = TokioInstant::now();
    let req = Request::get("http://example.com/t5b")
      .unwrap()
      .with_total_timeout(Duration::from_millis(10_000));
    let err = conn.send_request(req).await.expect_err("total timeout");
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(10_000));
    server.abort();

    // 5c: half a body.
    let (c, mut s) = link(56, Plan::new());
    let server = tokio::spawn(async move {
      let mut buf = [0u8; 256];
      let _ = s.read(&mut buf).await;
      s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nfirst-half")
        .await
        .unwrap();
      tokio::time::sleep(Duration::from_secs(300)).await;
    });
    let mut conn = boxed_client(c, &opts);
    let t0 = TokioInstant::now();
    let req = Request::get("http://example.com/t5c")
      .unwrap()
      .with_total_timeout(Duration::from_millis(10_000));
    let resp = conn.send_request(req).await.unwrap();
    let err = resp
      .into_body()
      .collect(256)
      .await
      .expect_err("half-body total timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(10_000));
    server.abort();
  }
}

/// Per-request overrides (`with_limit_for`, `with_max_body`) apply to that
/// exchange only and revert to the connection's defaults on the next request.
#[tokio::test(start_paused = true)]
async fn limits_of_one_request() {
  // Part A: `ResponseHead = None` waits 10 hours; next request uses default 60s.
  {
    let (c, mut s) = link(60, Plan::new());
    let server = tokio::spawn(async move {
      let mut buf = [0u8; 256];
      let _ = s.read(&mut buf).await;
      tokio::time::sleep(Duration::from_secs(10 * 3600)).await;
      s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        .await
        .unwrap();
      let _ = s.read(&mut buf).await;
      tokio::time::sleep(Duration::from_secs(3600)).await;
    });

    let mut conn = boxed_client(c, &ClientOptions::new());
    let req1 = Request::get("http://example.com/ten-hours")
      .unwrap()
      .with_limit_for(Wait::ResponseHead, None);
    let resp1 = conn
      .send_request(req1)
      .await
      .expect("10-hour wait succeeds");
    assert_eq!(resp1.into_body().collect(64).await.unwrap(), b"ok");

    let t1 = TokioInstant::now();
    let err2 = conn
      .send_request(Request::get("http://example.com/default-head").unwrap())
      .await
      .expect_err("default 60s timeout must apply on next request");
    assert_eq!(err2.error().kind(), ErrorKind::Timeout(Phase::ResponseHead));
    assert_eq!(TokioInstant::now() - t1, Duration::from_secs(60));
    server.abort();
  }

  // Part B: `with_max_body(Some(10))` refuses 11 bytes, while 10 bytes succeeds
  // and does not restrict the next request to 10 bytes.
  {
    let (c, s) = link(61, Plan::new());
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"0123456789"))
        .answer(response_counted(200, "", &[b'x'; 50]))
        .run(),
    );
    let mut conn = boxed_client(c, &ClientOptions::new());
    let req1 = Request::get("http://example.com/ten")
      .unwrap()
      .with_max_body(Some(10));
    let r1 = conn.send_request(req1).await.unwrap();
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"0123456789");

    let r2 = conn
      .send_request(Request::get("http://example.com/fifty").unwrap())
      .await
      .unwrap();
    assert_eq!(r2.into_body().collect(128).await.unwrap().len(), 50);
    drop(conn);
    let _ = server.await;
  }

  {
    let (c, s) = link(62, Plan::new());
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"0123456789!"))
        .run(),
    );
    let mut conn = boxed_client(c, &ClientOptions::new());
    let req = Request::get("http://example.com/eleven")
      .unwrap()
      .with_max_body(Some(10));
    let r = conn.send_request(req).await.unwrap();
    let err = r
      .into_body()
      .collect(128)
      .await
      .expect_err("11 bytes must exceed max_body(10)");
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
    drop(conn);
    let _ = server.await;
  }
}

/// Nobody reads the response body: peer writes stop after the link's 64 KiB
/// buffer plus one receive window.
#[tokio::test(start_paused = true)]
async fn slow_readers_stop_the_peer() {
  let (client_end, server_end) = link(70, Plan::new());
  let server_trace = server_end.trace();
  let big_body = make_payload(70, 1024 * 1024);
  let wire = response_counted(200, "", &big_body);
  let head_len = wire.len() - big_body.len();
  let server = tokio::spawn(Script::new(server_end).answer(wire).run());

  let mut conn = boxed_client(client_end, &ClientOptions::new());
  let resp = conn
    .send_request(Request::get("http://example.com/slow").unwrap())
    .await
    .unwrap();

  // Do not read the body; give the server plenty of turns to fill any free buffer.
  for _ in 0..20 {
    tokio::task::yield_now().await;
  }
  tokio::time::sleep(Duration::from_secs(5)).await;

  let sent_while_unread = server_trace.sent().len();
  // Link's 64 KiB + one receive window (at most 132 KiB, typically 68 KiB).
  assert!(
    sent_while_unread <= head_len + 64 * 1024 + 132 * 1024,
    "peer kept writing despite unread body: {sent_while_unread} bytes"
  );

  // Reading resumes the peer and delivers the full 1 MiB body.
  let got = resp
    .into_body()
    .collect(2 * 1024 * 1024)
    .await
    .expect("resumed read");
  assert_eq!(got, big_body);
  drop(conn);
  let _ = server.await;
}

/// Each of the four reserved fields injected via `fields_mut` (lowercase
/// and uppercase) fails with `InvalidMessage`, returns the request, writes
/// nothing, and parks the connection.
#[tokio::test(start_paused = true)]
async fn reserved_lines_are_found() {
  let cases = [
    ("content-length", "0"),
    ("Content-Length", "0"),
    ("transfer-encoding", "chunked"),
    ("TRANSFER-ENCODING", "chunked"),
    ("expect", "100-continue"),
    ("Expect", "100-continue"),
    ("upgrade", "websocket"),
    ("UPGRADE", "websocket"),
  ];

  let (client_end, server_end) = link(80, Plan::new());
  let trace = client_end.trace();
  let server = tokio::spawn(
    Script::new(server_end)
      .answer(response_counted(200, "", b"still-alive"))
      .run(),
  );

  let rec = HomeRecord::new();
  let mut conn = boxed_h1(client_end, &ClientOptions::new());

  for (idx, (name, value)) in cases.iter().enumerate() {
    let mut req = Request::get("http://example.com/reserved").unwrap();
    req.head_mut().fields_mut().append(name, value).unwrap();
    let err = conn
      .send_request(rec.home(), req, None)
      .await
      .expect_err("reserved line must be rejected");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::InvalidMessage, "{name}");
    assert_eq!(error.retry_class(), RetryClass::Unprocessed, "{name}");
    assert!(returned.is_some(), "{name}");
    assert!(trace.sent().is_empty(), "{name}: nothing written");
    assert_eq!(rec.parked(), idx + 1, "{name}: connection must park");
    conn = rec.take().expect("connection parked");
  }

  // The parked connection still handles a valid request cleanly.
  let resp = conn
    .send_request(
      rec.home(),
      Request::get("http://example.com/ok").unwrap(),
      None,
    )
    .await
    .unwrap();
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"still-alive");
  drop(rec.take());
  let _ = server.await;
}

/// Verifies wire bytes `sent()` byte-for-byte against the request and
/// confirms a 1,000-byte POST leaves in a single `poll_write`.
#[tokio::test(start_paused = true)]
async fn what_goes_out_is_what_was_given() {
  let (client_end, server_end) = link(90, Plan::new());
  let trace = client_end.trace();
  let server = tokio::spawn(
    Script::new(server_end)
      .answer(response_counted(200, "", b"ok"))
      .run(),
  );

  let mut conn = boxed_client(client_end, &ClientOptions::new());
  let body = vec![b'P'; 1000];
  let req = Request::post("http://example.com/submit?a=1&b=2")
    .unwrap()
    .with_field("x-custom", "val")
    .unwrap()
    .with_body(body.clone());
  let resp = conn.send_request(req).await.unwrap();
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");

  let mut expected =
    b"POST /submit?a=1&b=2 HTTP/1.1\r\nhost: example.com\r\ncontent-length: 1000\r\nx-custom: val\r\n\r\n"
      .to_vec();
  expected.extend_from_slice(&body);
  assert_eq!(trace.sent(), expected);
  assert_eq!(
    trace.writes().len(),
    1,
    "head and 1,000-byte POST body must coalesce into one write: {:?}",
    trace.writes()
  );

  drop(conn);
  let _ = server.await;
}

/// A custom `BodySource` hears `complete` or `abandon` — exactly one of the
/// two, exactly once — on every exit path.
#[tokio::test(start_paused = true)]
async fn the_body_is_told_how_it_ended() {
  let opts = ClientOptions::new();

  // Path A: normal completion (counted).
  {
    let (c, s) = link(100, Plan::new());
    let t = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"ok"))
        .run(),
    );
    let (src, stats) = TrackedSource::new(
      BodyLength::Exact(5),
      vec![SourceStep::Chunk(Bytes::copy_from_slice(b"hello"))],
      None,
    );
    let mut conn = boxed_client(c, &opts);
    let resp = conn
      .send_request(
        Request::post("http://example.com/a")
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      )
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    assert_eq!(stats.completes.load(Ordering::SeqCst), 1);
    assert_eq!(stats.abandons.load(Ordering::SeqCst), 0);
    drop(conn);
    let _ = t.await;
  }

  // Path B: normal completion (streamed Exact(0)).
  {
    let (c, s) = link(101, Plan::new());
    let t = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"ok"))
        .run(),
    );
    let (src, stats) = TrackedSource::new(BodyLength::Exact(0), Vec::new(), None);
    let mut conn = boxed_client(c, &opts);
    let resp = conn
      .send_request(
        Request::post("http://example.com/b")
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      )
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    assert_eq!(stats.completes.load(Ordering::SeqCst), 1);
    assert_eq!(stats.abandons.load(Ordering::SeqCst), 0);
    drop(conn);
    let _ = t.await;
  }

  // Path C: source returns an error mid-upload.
  {
    let (c, _s) = link(102, Plan::new());
    let (src, stats) = TrackedSource::new(
      BodyLength::Unknown,
      vec![
        SourceStep::Chunk(Bytes::copy_from_slice(b"part")),
        SourceStep::Error(Error::new(ErrorKind::Io, RetryClass::Unknown)),
      ],
      None,
    );
    let mut conn = boxed_client(c, &opts);
    let err = conn
      .send_request(
        Request::post("http://example.com/c")
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      )
      .await
      .expect_err("source error");
    assert_eq!(err.error().kind(), ErrorKind::BodySource);
    assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
    assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);
  }

  // Path D: request future dropped mid-send.
  {
    let (c, _s) = link(103, Plan::new());
    let (src, stats) = TrackedSource::new(
      BodyLength::Unknown,
      vec![
        SourceStep::Chunk(Bytes::copy_from_slice(b"part")),
        SourceStep::PendingForever,
      ],
      None,
    );
    let mut conn = boxed_client(c, &opts);
    let req = Request::post("http://example.com/d")
      .unwrap()
      .with_body(Body::from_source(Box::new(src)));
    {
      let mut fut = Box::pin(conn.send_request(req));
      let pending = poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx).is_pending())).await;
      assert!(pending);
    }
    assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
    assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);
  }

  // Path E: early 413 behind failed write abandons the request body once.
  {
    let resp_413 = response_counted(413, "connection: close\r\n", b"too big");
    let (c, s) = link(
      104,
      Plan::new().with_close(Side::Right, resp_413.len() as u64),
    );
    let t = tokio::spawn(Script::new(s).answer_after(64, resp_413).run());
    let (src, stats) = TrackedSource::new(
      BodyLength::Exact(100_000),
      vec![
        SourceStep::Chunk(Bytes::from(vec![b'a'; 1024])),
        SourceStep::PendingForever,
      ],
      None,
    );
    let mut conn = boxed_client(c, &opts);
    let resp = conn
      .send_request(
        Request::post("http://example.com/e")
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      )
      .await
      .unwrap();
    assert_eq!(resp.status().code(), 413);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"too big");
    assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
    assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);
    drop(conn);
    let _ = t.await;
  }

  // Path F: Invalid reserved-header request returns body intact; dropping it abandons once.
  {
    let (c, _s) = link(105, Plan::new());
    let (src, stats) = TrackedSource::new(
      BodyLength::Exact(10),
      vec![SourceStep::Chunk(Bytes::copy_from_slice(b"0123456789"))],
      None,
    );
    let mut req = Request::post("http://example.com/f")
      .unwrap()
      .with_body(Body::from_source(Box::new(src)));
    req
      .head_mut()
      .fields_mut()
      .append("content-length", "10")
      .unwrap();
    let mut conn = boxed_client(c, &opts);
    let err = conn.send_request(req).await.expect_err("reserved");
    assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
    assert_eq!(stats.abandons.load(Ordering::SeqCst), 0);
    drop(err);
    assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
    assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);
  }
}

/// A source that announces 100 bytes and yields 99 or 101 fails with
/// `InvalidMessage` carrying `h1_proto::Error`, classified by exposed bytes,
/// and the server never sees a complete body of the wrong length.
#[tokio::test(start_paused = true)]
async fn a_body_keeps_its_length() {
  let opts = ClientOptions::new();

  // Case 1a: 99 bytes delivered before any byte exposed -> Unprocessed.
  {
    let (c, s) = link(110, Plan::new());
    let trace = c.trace();
    let (src, _) = TrackedSource::new(
      BodyLength::Exact(100),
      vec![SourceStep::Chunk(Bytes::from(vec![b'x'; 99]))],
      None,
    );
    let mut conn = boxed_client(c, &opts);
    let err = conn
      .send_request(
        Request::post("http://example.com/short-unexposed")
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      )
      .await
      .expect_err("short body must fail");
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert!(
      err
        .error()
        .source()
        .and_then(|e| e.downcast_ref::<h1_proto::Error>())
        .is_some(),
      "source must carry h1_proto::Error"
    );
    assert!(trace.sent().is_empty());
    drop(s);
  }

  // Case 1b: 50 bytes exposed, then 49 bytes + EOF (99 total) -> Unknown.
  {
    let (c, mut s) = link(111, Plan::new());
    let (src, _) = TrackedSource::new(
      BodyLength::Exact(100),
      vec![
        SourceStep::Chunk(Bytes::from(vec![b'x'; 50])),
        SourceStep::PendingOnce,
        SourceStep::Chunk(Bytes::from(vec![b'x'; 49])),
      ],
      None,
    );
    let mut conn = boxed_client(c, &opts);
    let err = conn
      .send_request(
        Request::post("http://example.com/short-exposed")
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      )
      .await
      .expect_err("short exposed body must fail");
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    assert!(
      err
        .error()
        .source()
        .and_then(|e| e.downcast_ref::<h1_proto::Error>())
        .is_some()
    );
    drop(conn);
    let mut seen = Vec::new();
    s.read_to_end(&mut seen).await.unwrap();
    let head_end = seen.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert!(seen.len() - head_end < 100);
  }

  // Case 2a: 101 bytes before any byte exposed -> Unprocessed.
  {
    let (c, _s) = link(112, Plan::new());
    let trace = c.trace();
    let (src, _) = TrackedSource::new(
      BodyLength::Exact(100),
      vec![SourceStep::Chunk(Bytes::from(vec![b'y'; 101]))],
      None,
    );
    let mut conn = boxed_client(c, &opts);
    let err = conn
      .send_request(
        Request::post("http://example.com/long-unexposed")
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      )
      .await
      .expect_err("long body must fail");
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert!(
      err
        .error()
        .source()
        .and_then(|e| e.downcast_ref::<h1_proto::Error>())
        .is_some()
    );
    assert!(trace.sent().is_empty());
  }

  // Case 2b: 50 bytes exposed, then 51 bytes (101 total) -> Unknown, server sees at most 50.
  {
    let (c, mut s) = link(113, Plan::new());
    let (src, _) = TrackedSource::new(
      BodyLength::Exact(100),
      vec![
        SourceStep::Chunk(Bytes::from(vec![b'y'; 50])),
        SourceStep::PendingOnce,
        SourceStep::Chunk(Bytes::from(vec![b'y'; 51])),
      ],
      None,
    );
    let mut conn = boxed_client(c, &opts);
    let err = conn
      .send_request(
        Request::post("http://example.com/long-exposed")
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      )
      .await
      .expect_err("long exposed body must fail");
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    assert!(
      err
        .error()
        .source()
        .and_then(|e| e.downcast_ref::<h1_proto::Error>())
        .is_some()
    );
    drop(conn);
    let mut seen = Vec::new();
    s.read_to_end(&mut seen).await.unwrap();
    let head_end = seen.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(seen.len() - head_end, 50);
  }
}

/// Verifies request recovery in `SendError`: known body, unasked source,
/// `Pending`-only source all come back with method, URI, fields + sensitive
/// marks, body, trailers, and options intact; a source that yielded a piece
/// does not come back.
#[tokio::test(start_paused = true)]
async fn the_request_comes_back() {
  let opts = ClientOptions::new();

  // Case 1: Known body with trailers, sensitive field mark, and options.
  {
    let (c, _s) = link(
      120,
      Plan::new().with_stall(Side::Left, 0, Duration::from_secs(300)),
    );
    let mut tr = Fields::new();
    tr.append("x-tail", b"tail-v").unwrap();
    let mut req = Request::put("http://example.com:8080/items?k=v")
      .unwrap()
      .with_field("x-secret", "s3cr3t")
      .unwrap()
      .with_idempotent(true)
      .with_retry(false)
      .with_expect_continue(true)
      .with_max_body(Some(42))
      .with_total_timeout(Duration::from_secs(1))
      .with_body(Body::full_with_trailers(
        Bytes::copy_from_slice(b"known-payload"),
        tr,
      ));
    req
      .head_mut()
      .fields_mut()
      .mark_sensitive("x-secret")
      .unwrap();

    let mut conn = boxed_client(c, &opts);
    let err = conn.send_request(req).await.expect_err("total timeout");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::Timeout(Phase::Total));
    let mut recovered = *returned.expect("known request must come back");
    assert_eq!(recovered.head().method(), &Method::PUT);
    assert_eq!(recovered.head().authority(), "example.com:8080");
    assert_eq!(recovered.head().path_and_query(), "/items?k=v");
    let secret_field = recovered
      .head()
      .fields()
      .iter()
      .find(|f| f.name() == "x-secret")
      .expect("x-secret present");
    assert_eq!(secret_field.value(), b"s3cr3t");
    assert!(secret_field.is_sensitive(), "sensitive mark preserved");
    assert!(recovered.options().is_idempotent());
    assert!(!recovered.options().retries());
    assert!(recovered.options().expects_continue());
    assert_eq!(recovered.options().max_body(), Some(Some(42)));
    let mut got = Vec::new();
    while let Some(chunk) = recovered.body_mut().data().await {
      got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(got, b"known-payload");
    let got_tr = recovered.body_mut().trailers().expect("trailers preserved");
    assert_eq!(got_tr.get("x-tail"), Some(b"tail-v".as_slice()));
  }

  // Case 2: Streamed source that was never asked (`Expect: 100-continue` + stall).
  {
    let (c, _s) = link(
      121,
      Plan::new().with_stall(Side::Left, 0, Duration::from_secs(300)),
    );
    let mut tr = Fields::new();
    tr.append("x-s", b"1").unwrap();
    let (src, stats) = TrackedSource::new(
      BodyLength::Unknown,
      vec![SourceStep::Chunk(Bytes::copy_from_slice(b"unasked"))],
      Some(tr),
    );
    let req = Request::post("http://example.com/unasked")
      .unwrap()
      .with_expect_continue(true)
      .with_total_timeout(Duration::from_secs(1))
      .with_body(Body::from_source(Box::new(src)));

    let mut conn = boxed_client(c, &opts);
    let err = conn.send_request(req).await.expect_err("timeout");
    assert_eq!(stats.polls.load(Ordering::SeqCst), 0);
    let mut recovered = *err.into_parts().1.expect("unasked source must come back");
    let mut got = Vec::new();
    while let Some(chunk) = recovered.body_mut().data().await {
      got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(got, b"unasked");
    assert_eq!(
      recovered.body_mut().trailers().unwrap().get("x-s"),
      Some(b"1".as_slice())
    );
  }

  // Case 3: Streamed source that only returned `Pending` still comes back.
  {
    let (c, _s) = link(
      122,
      Plan::new().with_stall(Side::Left, 0, Duration::from_secs(300)),
    );
    let (src, stats) =
      TrackedSource::new(BodyLength::Unknown, vec![SourceStep::PendingForever], None);
    let req = Request::post("http://example.com/pending-only")
      .unwrap()
      .with_total_timeout(Duration::from_secs(1))
      .with_body(Body::from_source(Box::new(src)));

    let mut conn = boxed_client(c, &opts);
    let err = conn.send_request(req).await.expect_err("timeout");
    assert!(stats.polls.load(Ordering::SeqCst) >= 1);
    assert!(
      err.into_parts().1.is_some(),
      "Pending-only source must still come back"
    );
  }

  // Case 4: Streamed source that already gave a piece does NOT come back.
  {
    let (c, _s) = link(
      123,
      Plan::new().with_stall(Side::Left, 0, Duration::from_secs(300)),
    );
    let (src, _) = TrackedSource::new(
      BodyLength::Unknown,
      vec![
        SourceStep::Chunk(Bytes::copy_from_slice(b"taken")),
        SourceStep::PendingForever,
      ],
      None,
    );
    let req = Request::post("http://example.com/used")
      .unwrap()
      .with_total_timeout(Duration::from_secs(1))
      .with_body(Body::from_source(Box::new(src)));

    let mut conn = boxed_client(c, &opts);
    let err = conn.send_request(req).await.expect_err("timeout");
    assert!(
      err.into_parts().1.is_none(),
      "source that already yielded a piece must not come back"
    );
  }
}

/// Over a request, its body, `poll_spoiled`, and a second request — each
/// polled on separate tasks — the socket only ever sees one waker (`will_wake`).
#[tokio::test(start_paused = true)]
async fn one_waker_for_the_socket() {
  struct RecordingStream {
    inner: End,
    wakers: Arc<Mutex<Vec<Waker>>>,
  }

  impl RecordingStream {
    fn record(&self, cx: &Context<'_>) {
      self.wakers.lock().unwrap().push(cx.waker().clone());
    }
  }

  impl AsyncRead for RecordingStream {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      self.record(cx);
      Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for RecordingStream {
    fn poll_write(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      self.record(cx);
      Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      self.record(cx);
      Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      self.record(cx);
      Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
  }

  let (client_end, server_end) = link(
    130,
    Plan::new().with_delays(Duration::from_millis(1)..Duration::from_millis(3)),
  );
  let server = tokio::spawn(
    Script::new(server_end)
      .answer(response_counted(200, "", b"first-body"))
      .answer(response_counted(200, "", b"second-body"))
      .run(),
  );

  let wakers = Arc::new(Mutex::new(Vec::new()));
  let stream = NetStream::boxed(
    RecordingStream {
      inner: client_end,
      wakers: Arc::clone(&wakers),
    },
    ConnectInfo::new(None),
  );
  let rec = HomeRecord::new();
  let conn = H1Connection::<TokioNet, CountingHome>::new(stream, &ClientOptions::new());

  // Task A: request 1 head.
  let home1 = rec.home();
  let resp1 = tokio::spawn(async move {
    conn
      .send_request(home1, Request::get("http://example.com/1").unwrap(), None)
      .await
      .unwrap()
  })
  .await
  .unwrap();

  // Task B: response 1 body.
  tokio::spawn(async move {
    assert_eq!(resp1.into_body().collect(64).await.unwrap(), b"first-body");
  })
  .await
  .unwrap();

  let mut parked = rec.take().expect("parked after exchange 1");

  // Task C: poll_spoiled.
  let parked = tokio::spawn(async move {
    let pending = poll_fn(|cx| Poll::Ready(parked.poll_spoiled(cx).is_pending())).await;
    assert!(pending);
    parked
  })
  .await
  .unwrap();

  // Task D: request 2 head.
  let home2 = rec.home();
  let resp2 = tokio::spawn(async move {
    parked
      .send_request(home2, Request::get("http://example.com/2").unwrap(), None)
      .await
      .unwrap()
  })
  .await
  .unwrap();

  // Task E: response 2 body.
  tokio::spawn(async move {
    assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"second-body");
  })
  .await
  .unwrap();

  // Check recorded wakers before dropping the connection (`Drop` uses `Waker::noop()`).
  let seen = wakers.lock().unwrap().clone();
  assert!(seen.len() >= 4, "expected multiple socket polls");
  let first = &seen[0];
  for (i, w) in seen.iter().enumerate() {
    assert!(
      first.will_wake(w),
      "socket saw a different waker at call {i}"
    );
  }

  drop(rec.take());
  let _ = server.await;
}

/// Loopback `poll_spoiled` under tokio.
#[tokio::test]
async fn spoiled() {
  common::run_spoiled::<TokioNet>().await;
}

/// Loopback `upgrade` under tokio.
#[tokio::test]
async fn upgrade_switches_or_not() {
  common::run_upgrade_switches_or_not::<TokioNet>().await;
}

/// `ClientConnection::send_request` waits for the previous response body
/// when it is read to the end, dropped, or broken.
#[tokio::test(start_paused = true)]
async fn a_connection_waits_for_its_last_body() {
  let opts = ClientOptions::new();

  // 1. Previous body read to the end -> next request proceeds on same connection.
  {
    let (c, s) = link(140, Plan::new());
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"first"))
        .answer(response_counted(200, "", b"second"))
        .run(),
    );
    let mut conn = boxed_client(c, &opts);
    let r1 = conn
      .send_request(Request::get("http://example.com/1").unwrap())
      .await
      .unwrap();
    let body1 = r1.into_body();

    let reader = tokio::spawn(async move {
      tokio::time::sleep(Duration::from_millis(20)).await;
      assert_eq!(body1.collect(64).await.unwrap(), b"first");
    });

    let r2 = conn
      .send_request(Request::get("http://example.com/2").unwrap())
      .await
      .unwrap();
    assert_eq!(r2.into_body().collect(64).await.unwrap(), b"second");
    reader.await.unwrap();
    drop(conn);
    let _ = server.await;
  }

  // 2a. Previous body dropped (small body drained) -> next request succeeds.
  {
    let (c, s) = link(141, Plan::new());
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"small"))
        .answer(response_counted(200, "", b"after-drop"))
        .run(),
    );
    let mut conn = boxed_client(c, &opts);
    let r1 = conn
      .send_request(Request::get("http://example.com/1").unwrap())
      .await
      .unwrap();
    let body1 = r1.into_body();

    let dropper = tokio::spawn(async move {
      tokio::time::sleep(Duration::from_millis(20)).await;
      drop(body1);
    });

    let r2 = conn
      .send_request(Request::get("http://example.com/2").unwrap())
      .await
      .unwrap();
    assert_eq!(r2.into_body().collect(64).await.unwrap(), b"after-drop");
    dropper.await.unwrap();
    drop(conn);
    let _ = server.await;
  }

  // 2b. Previous body dropped (too large to drain) -> waiter wakes with Closed/Unprocessed.
  {
    let (c, s) = link(142, Plan::new().with_buffer(256 * 1024));
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", &make_payload(142, 128 * 1024)))
        .run(),
    );
    let mut conn = boxed_client(c, &opts);
    let r1 = conn
      .send_request(Request::get("http://example.com/1").unwrap())
      .await
      .unwrap();
    let body1 = r1.into_body();

    let dropper = tokio::spawn(async move {
      tokio::time::sleep(Duration::from_millis(20)).await;
      drop(body1);
    });

    let err = conn
      .send_request(Request::get("http://example.com/2").unwrap())
      .await
      .expect_err("spent connection");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::Closed);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert!(returned.is_some());
    dropper.await.unwrap();
    drop(conn);
    let _ = server.await;
  }

  // 3. Previous body breaks mid-stream -> waiter wakes with Closed/Unprocessed.
  {
    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n";
    let (c, s) = link(
      143,
      Plan::new().with_close(Side::Right, (head.len() + 10) as u64),
    );
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", &[b'b'; 100]))
        .run(),
    );
    let mut conn = boxed_client(c, &opts);
    let r1 = conn
      .send_request(Request::get("http://example.com/1").unwrap())
      .await
      .unwrap();
    let body1 = r1.into_body();

    let reader = tokio::spawn(async move {
      tokio::time::sleep(Duration::from_millis(20)).await;
      assert!(body1.collect(256).await.is_err());
    });

    let err = conn
      .send_request(Request::get("http://example.com/2").unwrap())
      .await
      .expect_err("broken connection");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::Closed);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert!(returned.is_some());
    reader.await.unwrap();
    drop(conn);
    let _ = server.await;
  }
}

/// Loopback response body and connection dropped on a plain thread and
/// after their tokio runtime has shut down: neither panics.
#[test]
fn dropped_without_a_runtime() {
  for shut_down_runtime in [false, true] {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let peer = thread::spawn(move || {
      let (mut stream, _) = listener.accept().expect("accept");
      let mut buf = [0u8; 512];
      let _ = stream.read(&mut buf);
      let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\npartial");
      let _ = stream.flush();
      let _ = stream.read(&mut buf);
    });

    let rt = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .expect("tokio runtime");

    let (conn, body) = rt.block_on(async move {
      let tcp = <agnostic_net::tokio::TcpStream as agnostic_net::TcpStream>::connect(addr)
        .await
        .expect("connect");
      let mut conn = ClientConnection::<TokioNet>::new(
        NetStream::plain(tcp, ConnectInfo::new(None)),
        &ClientOptions::new(),
      );
      let resp = conn
        .send_request(Request::get(&format!("http://{addr}/drop")).unwrap())
        .await
        .expect("send_request");
      (conn, resp.into_body())
    });

    if shut_down_runtime {
      drop(rt);
      drop(body);
      drop(conn);
    } else {
      thread::spawn(move || {
        drop(body);
        drop(conn);
      })
      .join()
      .expect("plain thread drop must not panic");
      drop(rt);
    }

    peer.join().expect("peer thread");
  }
}

/// Hyper interoperability under tokio.
#[tokio::test]
async fn against_hyper() {
  common::run_against_hyper::<TokioNet>().await;
}

/// Compile-time `Send`/`Duplex` checks and pointer-size guarantee for
/// `H1Connection`.
#[test]
fn the_types() {
  fn assert_send<T: Send>() {}
  fn assert_send_val<T: Send>(_: &T) {}
  fn assert_duplex<T: Duplex>() {}

  assert_send::<Body>();
  assert_send::<ClientOptions>();
  assert_send::<ClientConnection<TokioNet>>();
  assert_send::<Switch<TokioNet>>();
  assert_duplex::<Upgraded<TokioNet>>();

  assert_eq!(
    std::mem::size_of::<H1Connection<TokioNet, CountingHome>>(),
    std::mem::size_of::<usize>(),
    "H1Connection must be a single pointer"
  );
  assert_eq!(
    std::mem::size_of::<H1Connection<TokioNet, ()>>(),
    std::mem::size_of::<usize>()
  );

  // Verify public request and upgrade futures are `Send`.
  fn check_client_futures(
    mut client: ClientConnection<TokioNet>,
    client_up: ClientConnection<TokioNet>,
    req1: Request,
    req2: Request,
  ) {
    let f1 = client.send_request(req1);
    assert_send_val(&f1);
    let f2 = client_up.upgrade(req2);
    assert_send_val(&f2);
    let _ = Limits::client();
    let _ = Timeouts::client();
  }
  fn check_h1_future(h1: H1Connection<TokioNet, CountingHome>, home: CountingHome, req: Request) {
    let f = h1.send_request(home, req, None);
    assert_send_val(&f);
  }
  let _ = check_client_futures as fn(_, _, _, _);
  let _ = check_h1_future as fn(_, _, _);
}

/// `Limits::client().with_send_high_water(0)` clamps to 1 byte so sending a
/// request with a known or streamed body completes cleanly instead of hanging.
#[tokio::test(start_paused = true)]
async fn zero_send_high_water_sends_body() {
  let opts = ClientOptions::new().with_limits(Limits::client().with_send_high_water(0));

  // Known body.
  {
    let payload = make_payload(150, 4096);
    let (c, s) = link(150, Plan::new());
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"known-ok"))
        .run(),
    );
    let mut conn = boxed_client(c, &opts);
    let req = Request::post("http://example.com/zero-hw-known")
      .unwrap()
      .with_body(Body::from(payload.clone()));
    let resp = tokio::time::timeout(Duration::from_secs(5), conn.send_request(req))
      .await
      .expect("send_request with send_high_water(0) must not hang")
      .expect("known body exchange");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(64).await.unwrap();
    assert_eq!(body, b"known-ok");
    drop(conn);
    let seen = server.await.unwrap();
    assert!(seen[0].ends_with(&payload));
  }

  // Streamed body.
  {
    let payload = make_payload(151, 1024);
    let (c, s) = link(151, Plan::new());
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"streamed-ok"))
        .run(),
    );
    let mut conn = boxed_client(c, &opts);
    let (src, stats) = TrackedSource::new(
      BodyLength::Exact(payload.len() as u64),
      vec![SourceStep::Chunk(Bytes::copy_from_slice(&payload))],
      None,
    );
    let req = Request::post("http://example.com/zero-hw-streamed")
      .unwrap()
      .with_body(Body::from_source(Box::new(src)));
    let resp = tokio::time::timeout(Duration::from_secs(5), conn.send_request(req))
      .await
      .expect("streamed send_request with send_high_water(0) must not hang")
      .expect("streamed body exchange");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(64).await.unwrap();
    assert_eq!(body, b"streamed-ok");
    assert_eq!(stats.completes.load(Ordering::SeqCst), 1);
    drop(conn);
    let seen = server.await.unwrap();
    assert!(seen[0].ends_with(&payload));
  }
}

/// A fresh `H1Connection` whose `Parking::is_reused()` is `true` (for example a
/// dialled connection that sat idle in a pool before its first exchange) reports
/// `RetryClass::IdleClosed` when the peer closes after receiving the request
/// without sending any response byte.
#[tokio::test(start_paused = true)]
async fn idle_reused_home_marks_peer_close_idle_closed() {
  struct IdleReusedHome;

  impl Parking<H1Connection<TokioNet, Self>> for IdleReusedHome {
    fn park(self, _connection: H1Connection<TokioNet, Self>, _hint: Option<Duration>) {}

    fn is_reused(&self) -> bool {
      true
    }
  }

  let (c, mut s) = link(152, Plan::new());
  let trace = c.trace();
  let peer = tokio::spawn(async move {
    let mut buf = [0u8; 512];
    let n = s.read(&mut buf).await.unwrap();
    assert!(n > 0, "request bytes must reach the peer");
    s.close().await.unwrap();
  });

  let conn = boxed_h1::<IdleReusedHome>(c, &ClientOptions::new());
  let req = Request::get("http://example.com/idle-reused").unwrap();
  let err = conn
    .send_request(IdleReusedHome, req, None)
    .await
    .expect_err("peer closed without sending a response");
  let (error, returned) = err.into_parts();
  assert_eq!(error.kind(), ErrorKind::Closed);
  assert_eq!(error.retry_class(), RetryClass::IdleClosed);
  assert!(returned.is_some());
  assert!(!trace.sent().is_empty());
  peer.await.unwrap();
}

/// Already-arrived response head or body bytes are handed to the engine before
/// checking whether the `response_head` or `body` deadline has elapsed.
#[tokio::test(start_paused = true)]
async fn arrived_bytes_beat_expired_clock() {
  // (a) Head arrives at 1 s; caller only polls again at 61 s (> 60 s response_head).
  {
    let (c, mut s) = link(153, Plan::new());
    let server = tokio::spawn(async move {
      let mut buf = [0u8; 256];
      let n = s.read(&mut buf).await.unwrap();
      assert!(n > 0);
      tokio::time::sleep(Duration::from_secs(1)).await;
      s.write_all(&response_counted(200, "", b"late-poll-ok"))
        .await
        .unwrap();
    });

    let mut conn = boxed_client(c, &ClientOptions::new());
    let req = Request::get("http://example.com/arrived-head").unwrap();
    let mut fut = Box::pin(conn.send_request(req));
    {
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      assert!(fut.as_mut().poll(&mut cx).is_pending());
    }

    tokio::time::sleep(Duration::from_secs(61)).await;
    let resp = fut
      .await
      .expect("already-arrived 200 head must win over expired response_head clock");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(64).await.unwrap();
    assert_eq!(body, b"late-poll-ok");
    drop(conn);
    server.await.unwrap();
  }

  // (b) Body bytes arrive at 1 s after one Pending `data()` poll; caller polls
  // again at 40 s (> 30 s body timeout) and still receives the bytes.
  {
    let (c, mut s) = link(154, Plan::new());
    let server = tokio::spawn(async move {
      let mut buf = [0u8; 256];
      let n = s.read(&mut buf).await.unwrap();
      assert!(n > 0);
      s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n")
        .await
        .unwrap();
      tokio::time::sleep(Duration::from_secs(1)).await;
      s.write_all(b"hello").await.unwrap();
    });

    let mut conn = boxed_client(c, &ClientOptions::new());
    let resp = conn
      .send_request(Request::get("http://example.com/arrived-body").unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    {
      let mut data_fut = std::pin::pin!(body.data());
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      assert!(data_fut.as_mut().poll(&mut cx).is_pending());
    }

    tokio::time::sleep(Duration::from_secs(40)).await;
    let chunk = body
      .data()
      .await
      .expect("expected body chunk")
      .expect("already-arrived body bytes must win over expired body clock");
    assert_eq!(&chunk[..], b"hello");
    assert!(body.data().await.is_none());
    drop(conn);
    server.await.unwrap();
  }
}

/// After an outbound write fails before the final response head, a first
/// `Poll::Pending` from the read side does not abort immediately; a ready 413
/// arriving on the next read is delivered, while a silent dead socket fails
/// within 1 second.
#[tokio::test(start_paused = true)]
async fn failed_write_waits_past_first_pending_for_early_answer() {
  struct PendingOnceThen413 {
    written: usize,
    write_failed: bool,
    read_pended_once: bool,
    response: Vec<u8>,
    pos: usize,
  }

  impl AsyncRead for PendingOnceThen413 {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if !this.write_failed {
        return Poll::Pending;
      }
      if !this.read_pended_once {
        this.read_pended_once = true;
        cx.waker().wake_by_ref();
        return Poll::Pending;
      }
      if this.pos >= this.response.len() {
        return Poll::Ready(Ok(0));
      }
      let n = buf.len().min(this.response.len() - this.pos);
      buf[..n].copy_from_slice(&this.response[this.pos..this.pos + n]);
      this.pos += n;
      Poll::Ready(Ok(n))
    }
  }

  impl AsyncWrite for PendingOnceThen413 {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if this.written == 0 {
        let take = buf.len().min(32);
        this.written += take;
        return Poll::Ready(Ok(take));
      }
      this.write_failed = true;
      Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  // Case 1: first read after failed write returns Pending with a wake, second gives 413.
  {
    let resp_413 = response_counted(413, "connection: close\r\n", b"too big");
    let stream = NetStream::boxed(
      PendingOnceThen413 {
        written: 0,
        write_failed: false,
        read_pended_once: false,
        response: resp_413,
        pos: 0,
      },
      ConnectInfo::new(None),
    );
    let mut conn = ClientConnection::<TokioNet>::new(stream, &ClientOptions::new());
    let req = Request::post("http://example.com/early-413")
      .unwrap()
      .with_body(Body::from(vec![b'u'; 4096]));
    let resp = conn
      .send_request(req)
      .await
      .expect("client must wait past first Pending and receive 413");
    assert_eq!(resp.status().code(), 413);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"too big");
  }

  // Case 2: silent read side after failed write caps the wait at 1 second.
  {
    struct SilentAfterWriteFail {
      written: usize,
    }
    impl AsyncRead for SilentAfterWriteFail {
      fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        Poll::Pending
      }
    }
    impl AsyncWrite for SilentAfterWriteFail {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.written == 0 {
          let take = buf.len().min(32);
          this.written += take;
          return Poll::Ready(Ok(take));
        }
        Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
      }
      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    let t0 = TokioInstant::now();
    let stream = NetStream::boxed(SilentAfterWriteFail { written: 0 }, ConnectInfo::new(None));
    let mut conn = ClientConnection::<TokioNet>::new(stream, &ClientOptions::new());
    let req = Request::post("http://example.com/silent-fail")
      .unwrap()
      .with_body(Body::from(vec![b'u'; 4096]));
    let err = conn
      .send_request(req)
      .await
      .expect_err("silent socket after failed write must fail");
    assert_eq!(err.error().kind(), ErrorKind::Closed);
    assert_eq!(TokioInstant::now() - t0, Duration::from_secs(1));
  }
}

/// A write failure after the final response head has arrived clears the write
/// clock so a slow response body lasting longer than `write` timeout still
/// completes cleanly.
#[tokio::test(start_paused = true)]
async fn failed_write_behind_final_head_stops_write_clock() {
  struct EarlyHeadWriteFailStream {
    head_sent: bool,
    body_sent: bool,
    writes: usize,
    body_at: TokioInstant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
  }

  impl AsyncRead for EarlyHeadWriteFailStream {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if !this.head_sent {
        if this.writes == 0 {
          return Poll::Pending;
        }
        this.head_sent = true;
        let head = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n";
        let n = head.len().min(buf.len());
        buf[..n].copy_from_slice(&head[..n]);
        return Poll::Ready(Ok(n));
      }
      if !this.body_sent {
        if TokioInstant::now() < this.body_at {
          let sleep = this
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(this.body_at)));
          if sleep.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
          }
        }
        this.body_sent = true;
        let body = b"done";
        let n = body.len().min(buf.len());
        buf[..n].copy_from_slice(&body[..n]);
        return Poll::Ready(Ok(n));
      }
      Poll::Ready(Ok(0))
    }
  }

  impl AsyncWrite for EarlyHeadWriteFailStream {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if this.writes == 0 {
        this.writes = 1;
        // Take the request head and leave the upload body pending.
        let take = buf.len().min(128);
        return Poll::Ready(Ok(take));
      }
      if !this.head_sent {
        return Poll::Pending;
      }
      Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  // Short write timeout (500 ms), long body timeout (10 s); body arrives at 2 s.
  let timeouts = Timeouts::client()
    .with_write(Some(Duration::from_millis(500)))
    .with_body(Some(Duration::from_secs(10)));
  let opts = ClientOptions::new().with_timeouts(timeouts);
  let body_at = TokioInstant::now() + Duration::from_secs(2);
  let stream = NetStream::boxed(
    EarlyHeadWriteFailStream {
      head_sent: false,
      body_sent: false,
      writes: 0,
      body_at,
      sleep: None,
    },
    ConnectInfo::new(None),
  );

  let mut conn = ClientConnection::<TokioNet>::new(stream, &opts);
  let req = Request::post("http://example.com/post-head-write-fail")
    .unwrap()
    .with_body(Body::from(vec![b'x'; 256 * 1024]));
  let resp = conn
    .send_request(req)
    .await
    .expect("early 200 head arrives while upload is still open");
  assert_eq!(resp.status(), StatusCode::OK);
  let got = resp
    .into_body()
    .collect(64)
    .await
    .expect("write clock must not kill body after write failure behind final head");
  assert_eq!(got, b"done");
}

/// `total` is checked at the start of every body read even when response body
/// bytes are already buffered locally.
#[tokio::test(start_paused = true)]
async fn buffered_body_cannot_run_past_total_deadline() {
  let (c, s) = link(155, Plan::new());
  let server = tokio::spawn(
    Script::new(s)
      .answer(response_counted(200, "", b"already-buffered-payload"))
      .run(),
  );
  let mut conn = boxed_client(c, &ClientOptions::new());
  let req = Request::get("http://example.com/total-buffered")
    .unwrap()
    .with_total_timeout(Duration::from_secs(5));
  let resp = conn.send_request(req).await.unwrap();
  let mut body = resp.into_body();
  let mut prefix = [0u8; 4];
  assert_eq!(body.read(&mut prefix).await.unwrap(), 4);
  assert_eq!(&prefix, b"alre");

  // Remaining bytes are already buffered in the receive window (`lent > 0`).
  tokio::time::sleep(Duration::from_secs(6)).await;
  let err = body
    .read(&mut prefix)
    .await
    .expect_err("reading buffered bytes after total deadline must time out");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(err.retry_class(), RetryClass::Unknown);
  drop(body);
  drop(conn);
  let _ = server.await;
}

/// A pre-finished `Body::channel` carrying trailers that is returned inside
/// `SendError` and retried over a fresh HTTP/1.1 connection keeps its trailers
/// and is framed as chunked on the second attempt too.
#[tokio::test(start_paused = true)]
async fn retried_finished_channel_keeps_trailers() {
  let (mut tx, body) = Body::channel(1024);
  tx.send(Bytes::copy_from_slice(b"channel-data"))
    .await
    .unwrap();
  let mut tr = Fields::new();
  tr.append("x-chan-trailer", "kept").unwrap();
  tx.finish(Some(tr));

  let req = Request::post("http://example.com/chan-retry")
    .unwrap()
    .with_body(body);

  // Attempt 1 fails on a pre-existing buffered byte in `NetStream`'s receive
  // window (exercising `reconstruct_request_from_parts` -> `Body::from`),
  // returning the request with its pre-finished channel intact.
  let (c1, mut s1) = link(156, Plan::new());
  s1.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
    .await
    .unwrap();
  let mut stream1 = NetStream::<agnostic_net::tokio::TcpStream>::boxed(c1, ConnectInfo::new(None));
  let filled = poll_fn(|cx| stream1.poll_fill(cx, usize::MAX))
    .await
    .expect("fill window");
  assert!(filled > 0);
  let rec1 = HomeRecord::new();
  let h1 = H1Connection::<TokioNet, CountingHome>::new(stream1, &ClientOptions::new());
  let err = h1
    .send_request(rec1.home(), req, None)
    .await
    .expect_err("buffered unsolicited response rejects attempt 1");
  let (error, returned) = err.into_parts();
  assert_eq!(error.kind(), ErrorKind::Closed);
  assert_eq!(error.retry_class(), RetryClass::Unprocessed);
  let retry_req = *returned.expect("untouched channel request must come back");

  // Attempt 2 sends the returned request on a clean connection and must frame it
  // chunked with its trailer preserved.
  let (c2, s2) = link(157, Plan::new());
  let server = tokio::spawn(
    Script::new(s2)
      .answer(response_counted(200, "", b"ok"))
      .run(),
  );
  let mut conn2 = boxed_client(c2, &ClientOptions::new());
  let resp = conn2
    .send_request(retry_req)
    .await
    .expect("retried channel request succeeds");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(16).await.unwrap(), b"ok");
  drop(conn2);
  let seen = server.await.unwrap();
  let wire = String::from_utf8_lossy(&seen[0]).to_ascii_lowercase();
  assert!(
    wire.contains("transfer-encoding: chunked"),
    "retried channel with trailers must use chunked framing: {wire}"
  );
  assert!(
    wire.contains("channel-data"),
    "retried channel must carry payload: {wire}"
  );
  assert!(
    wire.contains("x-chan-trailer: kept"),
    "retried channel must preserve trailers: {wire}"
  );
}

/// Calling `send_request` with an already-expired `total` deadline must write
/// zero bytes to the transport, park the clean connection, and return the
/// untouched request with `Timeout(Total)` + `Unprocessed` even if a peer would
/// answer immediately.
#[tokio::test(start_paused = true)]
async fn expired_total_writes_nothing_and_returns_request() {
  let (c, s) = link(158, Plan::new());
  let trace = c.trace();
  let server = tokio::spawn(
    Script::new(s)
      .answer(response_counted(200, "", b"should-not-run"))
      .run(),
  );

  let rec = HomeRecord::new();
  let conn = boxed_h1::<CountingHome>(c, &ClientOptions::new());
  let past = fulmar_net::LazyTimer::<<TokioNet as fulmar_h1::Net>::Runtime>::now()
    .checked_sub(Duration::from_millis(1))
    .expect("past instant");
  let req = Request::post("http://example.com/already-expired")
    .unwrap()
    .with_body("payload");

  let err = conn
    .send_request(rec.home(), req, Some(past))
    .await
    .expect_err("already-expired total must fail immediately");
  let (error, returned) = err.into_parts();
  assert_eq!(error.kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(error.retry_class(), RetryClass::Unprocessed);
  assert!(
    trace.sent().is_empty(),
    "zero bytes may leave when total is already expired"
  );
  assert_eq!(rec.parked(), 1, "untouched connection must be parked");
  let returned = *returned.expect("untouched request must come back");
  assert_eq!(returned.head().path_and_query(), "/already-expired");
  assert_eq!(returned.into_body().collect(64).await.unwrap(), b"payload");
  drop(rec.take());
  server.abort();
}

/// An early final rejection (`417` instead of `100 Continue`) with a nonempty
/// response body drops the upload `BodyReceiver` immediately before returning
/// the response head, waking a producer blocked in `BodySender::send` so
/// `tokio::join!(send_request, producer)` completes without deadlocking.
#[tokio::test(start_paused = true)]
async fn early_rejection_wakes_channel_producer_before_body_read() {
  let (c, s) = link(159, Plan::new());
  let resp_417 = response_counted(417, "connection: close\r\n", b"expectation failed");
  let server = tokio::spawn(Script::new(s).answer_after(16, resp_417).run());

  let (mut tx, body) = Body::channel(8);
  let mut conn = boxed_client(c, &ClientOptions::new());
  let req = Request::post("http://example.com/expect-417")
    .unwrap()
    .with_expect_continue(true)
    .with_body(body);

  let producer = async move {
    // First send fills the 8-byte channel buffer; second blocks until receiver drops.
    tx.send(Bytes::copy_from_slice(b"12345678")).await.unwrap();
    tx.send(Bytes::copy_from_slice(b"blocked")).await
  };

  let (send_res, prod_res) = tokio::time::timeout(Duration::from_secs(2), async {
    tokio::join!(conn.send_request(req), producer)
  })
  .await
  .expect("join!(send_request, producer) must not deadlock on early 417");

  assert!(
    prod_res.is_err(),
    "blocked channel producer must wake with Closed once 417 cancels upload"
  );
  let resp = send_res.expect("early 417 response");
  assert_eq!(resp.status().code(), 417);
  assert_eq!(
    resp.into_body().collect(64).await.unwrap(),
    b"expectation failed"
  );
  drop(conn);
  let _ = server.await;
}

/// When a small POST body finished staging (`sending == None`) and only part of
/// it has been written to the socket, an early `413` with `Connection: close`
/// and a nonempty response body must discard all remaining staged request bytes
/// so polling the response body writes nothing more to the transport.
#[tokio::test(start_paused = true)]
async fn no_staged_request_bytes_written_after_upload_cancelled() {
  struct Early413PartialWriteStream {
    sent_before_413: usize,
    sent_after_413: Arc<AtomicUsize>,
    delivered_head: bool,
    delivered_body: bool,
    head_returned_to_caller: Arc<AtomicBool>,
    head: Vec<u8>,
    body: Vec<u8>,
  }

  impl AsyncRead for Early413PartialWriteStream {
    fn poll_read(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if this.sent_before_413 == 0 {
        return Poll::Pending;
      }
      if !this.delivered_head {
        this.delivered_head = true;
        let n = this.head.len().min(buf.len());
        buf[..n].copy_from_slice(&this.head[..n]);
        return Poll::Ready(Ok(n));
      }
      if !this.delivered_body {
        this.delivered_body = true;
        let n = this.body.len().min(buf.len());
        buf[..n].copy_from_slice(&this.body[..n]);
        return Poll::Ready(Ok(n));
      }
      Poll::Ready(Ok(0))
    }
  }

  impl AsyncWrite for Early413PartialWriteStream {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if !this.head_returned_to_caller.load(Ordering::SeqCst) {
        if this.sent_before_413 == 0 {
          // Accept only a prefix of the staged head + body, leaving the rest in `output`.
          let take = buf.len().min(32);
          this.sent_before_413 += take;
          return Poll::Ready(Ok(take));
        }
        return Poll::Pending;
      }
      // Once the 413 head has been delivered, no further staged bytes may be written.
      this.sent_after_413.fetch_add(buf.len(), Ordering::SeqCst);
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  let sent_after_413 = Arc::new(AtomicUsize::new(0));
  let head_returned_to_caller = Arc::new(AtomicBool::new(false));
  let stream = NetStream::boxed(
    Early413PartialWriteStream {
      sent_before_413: 0,
      sent_after_413: Arc::clone(&sent_after_413),
      delivered_head: false,
      delivered_body: false,
      head_returned_to_caller: Arc::clone(&head_returned_to_caller),
      head: b"HTTP/1.1 413 Content Too Large\r\nconnection: close\r\ncontent-length: 8\r\n\r\n"
        .to_vec(),
      body: b"rejected".to_vec(),
    },
    ConnectInfo::new(None),
  );
  let mut conn = ClientConnection::<TokioNet>::new(stream, &ClientOptions::new());
  let req = Request::post("http://example.com/staged-cancel")
    .unwrap()
    .with_body(Body::from(vec![b'z'; 1024]));
  let resp = conn
    .send_request(req)
    .await
    .expect("early 413 head arrives while staged body still waits in output");
  head_returned_to_caller.store(true, Ordering::SeqCst);
  assert_eq!(resp.status().code(), 413);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"rejected");
  assert_eq!(
    sent_after_413.load(Ordering::SeqCst),
    0,
    "no staged request bytes may be written after 413 cancels upload"
  );
}

/// If the final byte of a response head arrives on the 32nd `poll_fill` round
/// right as `response_head` expires, the engine still sees the buffered head
/// and returns `200` rather than timing out.
#[tokio::test(start_paused = true)]
async fn response_completing_on_round_32_beats_expired_clock() {
  struct Exact32FillStream {
    wrote_req: bool,
    ready: Arc<AtomicBool>,
    response: Vec<u8>,
    pos: usize,
    fills: usize,
  }

  impl AsyncRead for Exact32FillStream {
    fn poll_read(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if !this.ready.load(Ordering::SeqCst) {
        return Poll::Pending;
      }
      if this.pos >= this.response.len() {
        return Poll::Ready(Ok(0));
      }
      // Deliver 1 byte on each of the first 31 fills, then the remainder on fill 32.
      this.fills += 1;
      let want = if this.fills < 32 {
        1
      } else {
        this.response.len() - this.pos
      };
      let n = want.min(buf.len());
      buf[..n].copy_from_slice(&this.response[this.pos..this.pos + n]);
      this.pos += n;
      Poll::Ready(Ok(n))
    }
  }

  impl AsyncWrite for Exact32FillStream {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      self.get_mut().wrote_req = true;
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  let ready = Arc::new(AtomicBool::new(false));
  let response = response_counted(200, "", b"ok32");
  assert!(response.len() > 32);
  let stream = NetStream::boxed(
    Exact32FillStream {
      wrote_req: false,
      ready: Arc::clone(&ready),
      response,
      pos: 0,
      fills: 0,
    },
    ConnectInfo::new(None),
  );
  let mut conn = ClientConnection::<TokioNet>::new(stream, &ClientOptions::new());
  let req = Request::get("http://example.com/round32").unwrap();
  let mut fut = Box::pin(conn.send_request(req));
  {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(fut.as_mut().poll(&mut cx).is_pending());
  }

  // Advance past the 60 s `response_head` deadline, then make all 32 fills ready.
  tokio::time::sleep(Duration::from_secs(61)).await;
  ready.store(true, Ordering::SeqCst);

  let resp = fut
    .await
    .expect("complete head buffered on round 32 must return 200, not Timeout");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(16).await.unwrap(), b"ok32");
}

/// If a channel upload producer drops (failing the upload body) while an early
/// `413` response has just been read into the receive window, the driver must
/// hand the buffered `413` to the engine BEFORE polling the upload source again,
/// delivering the `413` rather than failing with `ErrorKind::BodySource`.
#[tokio::test(start_paused = true)]
async fn buffered_early_413_beats_dropped_channel_upload() {
  struct Early413AfterFirstWrite {
    wrote_once: bool,
    delivered_413: bool,
    response: Vec<u8>,
    tx_to_drop: Option<fulmar_proto::BodySender>,
  }

  impl AsyncRead for Early413AfterFirstWrite {
    fn poll_read(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if !this.wrote_once {
        return Poll::Pending;
      }
      if !this.delivered_413 {
        this.delivered_413 = true;
        // Drop the channel sender as the 413 lands in the receive window so
        // polling `sending` before `engine.handle()` would fail with BodySource.
        drop(this.tx_to_drop.take());
        let n = this.response.len().min(buf.len());
        buf[..n].copy_from_slice(&this.response[..n]);
        return Poll::Ready(Ok(n));
      }
      Poll::Ready(Ok(0))
    }
  }

  impl AsyncWrite for Early413AfterFirstWrite {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      this.wrote_once = true;
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  let (mut tx, body) = Body::channel(4096);
  tx.send(Bytes::copy_from_slice(b"first-piece"))
    .await
    .unwrap();
  let resp_413 = response_counted(413, "connection: close\r\n", b"too large");
  let stream = NetStream::boxed(
    Early413AfterFirstWrite {
      wrote_once: false,
      delivered_413: false,
      response: resp_413,
      tx_to_drop: Some(tx),
    },
    ConnectInfo::new(None),
  );
  let mut conn = ClientConnection::<TokioNet>::new(stream, &ClientOptions::new());
  let req = Request::post("http://example.com/early-413-drop")
    .unwrap()
    .with_body(body);
  let resp = conn
    .send_request(req)
    .await
    .expect("buffered 413 must be delivered instead of BodySource error");
  assert_eq!(resp.status().code(), 413);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"too large");
}

/// `ClientConnection::send_request` and `ClientConnection::upgrade` count the
/// wait for an active previous response body against the `total` timeout, both
/// timing out during `acquire` and carrying only the remaining budget forward.
#[tokio::test(start_paused = true)]
async fn total_timeout_includes_wait_for_previous_body() {
  // 1. `send_request` times out at 100 ms while previous body stays open.
  {
    let (c, s) = link(160, Plan::new());
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"first-body"))
        .answer(response_counted(200, "", b"second-body"))
        .run(),
    );
    let mut conn = boxed_client(c, &ClientOptions::new());
    let r1 = conn
      .send_request(Request::get("http://example.com/1").unwrap())
      .await
      .unwrap();
    let _body1 = r1.into_body();

    let t0 = TokioInstant::now();
    let req2 = Request::get("http://example.com/2")
      .unwrap()
      .with_total_timeout(Duration::from_millis(100));
    let err = conn
      .send_request(req2)
      .await
      .expect_err("send_request must time out while waiting on previous body");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(100));
    let returned = *returned.expect("untouched request must come back");
    assert_eq!(returned.head().path_and_query(), "/2");
    drop(_body1);
    drop(conn);
    server.abort();
  }

  // 2. `upgrade` times out at 100 ms while previous body stays open.
  {
    let (c, s) = link(161, Plan::new());
    let server = tokio::spawn(
      Script::new(s)
        .answer(response_counted(200, "", b"first-body"))
        .run(),
    );
    let mut conn = boxed_client(c, &ClientOptions::new());
    let r1 = conn
      .send_request(Request::get("http://example.com/1").unwrap())
      .await
      .unwrap();
    let _body1 = r1.into_body();

    let t0 = TokioInstant::now();
    let req_up = Request::get("http://example.com/ws")
      .unwrap()
      .with_upgrade("demo/1")
      .unwrap()
      .with_total_timeout(Duration::from_millis(100));
    let err = conn
      .upgrade(req_up)
      .await
      .expect_err("upgrade must time out while waiting on previous body");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(100));
    assert!(returned.is_some());
    drop(_body1);
    server.abort();
  }

  // 3. Body 1 finishes at 60 ms -> only 40 ms remains of a 100 ms total budget.
  {
    let (c, mut s) = link(162, Plan::new());
    let server = tokio::spawn(async move {
      let mut buf = [0u8; 256];
      let _ = s.read(&mut buf).await.unwrap();
      s.write_all(&response_counted(200, "", b"one"))
        .await
        .unwrap();
      // Read second request and stall forever without answering.
      let _ = s.read(&mut buf).await.unwrap();
      tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let mut conn = boxed_client(c, &ClientOptions::new());
    let r1 = conn
      .send_request(Request::get("http://example.com/1").unwrap())
      .await
      .unwrap();
    let body1 = r1.into_body();
    let releaser = tokio::spawn(async move {
      tokio::time::sleep(Duration::from_millis(60)).await;
      assert_eq!(body1.collect(64).await.unwrap(), b"one");
    });

    let t0 = TokioInstant::now();
    let req2 = Request::get("http://example.com/2")
      .unwrap()
      .with_total_timeout(Duration::from_millis(100));
    let err = conn
      .send_request(req2)
      .await
      .expect_err("remaining 40 ms budget must expire at 100 ms total");
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(100));
    releaser.await.unwrap();
    drop(conn);
    server.abort();
  }
}

/// Calling `Body::collect(usize::MAX)` on a response advertising a huge
/// `Content-Length` above `max_body` refuses with `Refused(Limit::Body)` before
/// reserving memory for the advertised length.
#[tokio::test(start_paused = true)]
async fn collect_unbounded_refuses_huge_content_length_before_allocating() {
  let (c, mut s) = link(163, Plan::new());
  let huge = usize::MAX / 2;
  let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {huge}\r\n\r\n").into_bytes();
  let server = tokio::spawn(async move {
    let mut buf = [0u8; 256];
    let _ = s.read(&mut buf).await.unwrap();
    s.write_all(&head).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
  });

  let mut conn = boxed_client(c, &ClientOptions::new());
  let req = Request::get("http://example.com/huge")
    .unwrap()
    .with_max_body(Some(4096));
  let resp = conn.send_request(req).await.unwrap();
  let err = resp
    .into_body()
    .collect(usize::MAX)
    .await
    .expect_err("huge Content-Length above max_body must fail without allocating");
  assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
  drop(conn);
  server.abort();
}

/// A single socket read containing `103 Early Hints` followed immediately by
/// `413` with `Connection: close` must keep draining the buffered `413` before
/// polling a dropped channel upload again, delivering `413` rather than
/// `ErrorKind::BodySource`.
#[tokio::test(start_paused = true)]
async fn buffered_103_then_413_beats_dropped_channel_upload() {
  struct Early103And413Stream {
    wrote_once: bool,
    delivered: bool,
    response: Vec<u8>,
    tx_to_drop: Option<fulmar_proto::BodySender>,
  }

  impl AsyncRead for Early103And413Stream {
    fn poll_read(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if !this.wrote_once {
        return Poll::Pending;
      }
      if !this.delivered {
        this.delivered = true;
        drop(this.tx_to_drop.take());
        let n = this.response.len().min(buf.len());
        buf[..n].copy_from_slice(&this.response[..n]);
        return Poll::Ready(Ok(n));
      }
      Poll::Ready(Ok(0))
    }
  }

  impl AsyncWrite for Early103And413Stream {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      self.get_mut().wrote_once = true;
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  let (mut tx, body) = Body::channel(4096);
  tx.send(Bytes::copy_from_slice(b"first-piece"))
    .await
    .unwrap();
  let response = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n\
                   HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    .to_vec();
  let stream = NetStream::boxed(
    Early103And413Stream {
      wrote_once: false,
      delivered: false,
      response,
      tx_to_drop: Some(tx),
    },
    ConnectInfo::new(None),
  );
  let mut conn = ClientConnection::<TokioNet>::new(stream, &ClientOptions::new());
  let req = Request::post("http://example.com/early-103-413")
    .unwrap()
    .with_body(body);
  let resp = conn
    .send_request(req)
    .await
    .expect("buffered 103+413 must deliver 413 instead of BodySource error");
  assert_eq!(resp.status().code(), 413);
  assert!(resp.into_body().collect(64).await.unwrap().is_empty());
}

/// The two sides of a TLS connection over two streams that are joined already.
async fn tls_over(
  client: impl Duplex,
  server: impl Duplex,
) -> (
  NetStream<agnostic_net::tokio::TcpStream>,
  NetStream<agnostic_net::tokio::TcpStream>,
) {
  use fulmar_net::{TlsClient, TlsServer};
  use fulmar_proto::Version;
  use fulmar_tls::{harness::peer, rustls_ring::DEFAULT_PROVIDER};

  let config = peer::client_config(DEFAULT_PROVIDER).unwrap();
  let tls_client = TlsClient::from_config(Arc::new(config));
  let config = peer::server_config(DEFAULT_PROVIDER, &[64]).unwrap();
  let tls_server = TlsServer::from_config(config, &[Version::Http11]).unwrap();
  let client = NetStream::boxed(client, ConnectInfo::new(None));
  let server = NetStream::boxed(server, ConnectInfo::new(None));
  let (client, server) = tokio::join!(
    tls_client.connect(client, "127.0.0.1", &[Version::Http11]),
    tls_server.accept(server),
  );
  (client.unwrap(), server.unwrap())
}

/// A read over TLS sends what is sealed before it reads, so a request can go out in a step that no
/// write reports. Whatever ends the exchange then, its error is `Unprocessed` if and only if the
/// wire has taken nothing.
#[tokio::test(start_paused = true)]
async fn a_request_that_goes_out_in_a_read_is_not_unprocessed() {
  /// What ends the exchange.
  #[derive(Debug, Clone, Copy, PartialEq)]
  enum By {
    /// The peer, which closes as soon as the request is there.
    Peer,
    /// A clock, because nobody says anything.
    Clock,
    /// The source of the request's body, which fails at its second poll.
    Source,
  }

  /// The wire behind the handshake. It refuses `refusals` writes and wakes nobody for them, and
  /// takes every later one whole.
  struct Late {
    is_on: bool,
    refusals: usize,
    taken: usize,
    ends: bool,
  }

  struct LateWire {
    handshake: End,
    late: Arc<Mutex<Late>>,
  }

  impl AsyncRead for LateWire {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      let late = this.late.lock().unwrap();
      if !late.is_on {
        return Pin::new(&mut this.handshake).poll_read(cx, buf);
      }
      if late.ends && late.taken > 0 {
        return Poll::Ready(Ok(0));
      }
      Poll::Pending
    }
  }

  impl AsyncWrite for LateWire {
    fn poll_write(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      let mut late = this.late.lock().unwrap();
      if !late.is_on {
        return Pin::new(&mut this.handshake).poll_write(cx, buf);
      }
      if late.refusals > 0 {
        late.refusals -= 1;
        return Poll::Pending;
      }
      late.taken += buf.len();
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      let this = self.get_mut();
      if this.late.lock().unwrap().is_on {
        return Poll::Ready(Ok(()));
      }
      Pin::new(&mut this.handshake).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  let mut wrong = Vec::new();
  for by in [By::Peer, By::Clock, By::Source] {
    // The first poll tries to write five times, and the one at the clock twice. The third, the
    // fifth and the last of these belong to a read.
    for refusals in 0..8 {
      let late = Arc::new(Mutex::new(Late {
        is_on: false,
        refusals,
        taken: 0,
        ends: by == By::Peer,
      }));
      let (handshake, server_end) = link(155, Plan::new());
      let wire = LateWire {
        handshake,
        late: Arc::clone(&late),
      };
      let (stream, _peer) = tls_over(wire, server_end).await;
      let mut conn = ClientConnection::<TokioNet>::new(stream, &ClientOptions::new());
      late.lock().unwrap().is_on = true;

      let body = if by == By::Source {
        let error = Error::new(ErrorKind::BodySource, RetryClass::Unknown);
        let steps = vec![SourceStep::PendingOnce, SourceStep::Error(error)];
        Body::from_source(Box::new(
          TrackedSource::new(BodyLength::Unknown, steps, None).0,
        ))
      } else {
        Body::from("order")
      };
      let request = Request::post("https://127.0.0.1/orders")
        .unwrap()
        .with_body(body);
      let err = conn
        .send_request(request)
        .await
        .expect_err("nobody answers");
      let err = err.error();
      let is_unprocessed = err.retry_class() == RetryClass::Unprocessed;
      if is_unprocessed != (late.lock().unwrap().taken == 0) {
        wrong.push((by, refusals, err.kind()));
      }
    }
  }
  assert!(wrong.is_empty(), "the class is not the truth: {wrong:?}");
}

/// An answer with `close` cuts the upload in the middle, while nothing waits to go out. The
/// connection still ends with the closure alert.
#[tokio::test(start_paused = true)]
async fn a_cut_tls_upload_ends_with_the_closure_alert() {
  use fulmar_proto::InputEnd;

  let (client_end, server_end) = link(156, Plan::new());
  let (client, mut server) = tls_over(client_end, server_end).await;
  let server = tokio::spawn(async move {
    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    while !received.windows(5).any(|w| w == b"piece") {
      let n = server.read(&mut buf).await.unwrap();
      assert!(n > 0);
      received.extend_from_slice(&buf[..n]);
    }
    let answer = response_counted(413, "connection: close\r\n", b"too big");
    server.write_all(&answer).await.unwrap();
    server.flush().await.unwrap();
    while server.read(&mut buf).await.unwrap() > 0 {}
    server.input_end()
  });

  // The sender stays, so the upload has no end of its own.
  let (mut sender, body) = Body::channel(4096);
  let piece = || Bytes::copy_from_slice(b"piece");
  sender.send(piece()).await.unwrap();
  let mut conn = ClientConnection::<TokioNet>::new(client, &ClientOptions::new());
  let request = Request::post("https://127.0.0.1/upload")
    .unwrap()
    .with_body(body);
  let resp = conn.send_request(request).await.unwrap();
  assert_eq!(resp.status().code(), 413);
  assert!(sender.send(piece()).await.is_err());
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"too big");
  assert_eq!(server.await.unwrap(), Some(InputEnd::Clean));
}

/// Each chunk of the answer is here before it is read, and its line end stays in the receive
/// window. The upload has its turn in every read all the same.
#[tokio::test(start_paused = true)]
async fn an_upload_has_its_turn_beside_a_chunked_answer() {
  let (client, mut server) = link(157, Plan::new());
  let trace = client.trace();
  let mut conn = boxed_client(client, &ClientOptions::new());
  let (mut sender, body) = Body::channel(4096);
  let request = Request::post("http://example.com/duplex")
    .unwrap()
    .with_body(body);
  let (resp, ()) = tokio::join!(conn.send_request(request), async {
    assert!(server.read(&mut [0u8; 1024]).await.unwrap() > 0);
    let head = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
    server.write_all(head).await.unwrap();
  });

  let mut answer = resp.unwrap().into_body();
  for _ in 0..4 {
    let piece = Bytes::copy_from_slice(b"piece");
    sender.send(piece).await.unwrap();
    server.write_all(b"5\r\nhello\r\n").await.unwrap();
    let sent = trace.sent().len();
    let chunk = answer.data().await.unwrap().unwrap();
    assert_eq!(&chunk[..], b"hello");
    assert!(trace.sent().len() > sent);
  }
}

/// The answer is whole, and the source of the upload fails as soon as it is asked for more. The
/// caller gets the answer and its end.
#[tokio::test(start_paused = true)]
async fn a_source_that_fails_does_not_touch_a_whole_answer() {
  struct Upload {
    fails: Arc<AtomicBool>,
  }

  impl BodySource for Upload {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      if self.fails.load(Ordering::SeqCst) {
        let error = Error::new(ErrorKind::BodySource, RetryClass::Unknown);
        return Poll::Ready(Some(Err(error)));
      }
      Poll::Pending
    }
  }

  let (client, mut server) = link(158, Plan::new());
  let mut conn = boxed_client(client, &ClientOptions::new());
  let fails = Arc::new(AtomicBool::new(false));
  let upload = Upload {
    fails: Arc::clone(&fails),
  };
  let request = Request::post("http://example.com/upload")
    .unwrap()
    .with_body(Body::from_source(Box::new(upload)));
  let (resp, ()) = tokio::join!(conn.send_request(request), async {
    assert!(server.read(&mut [0u8; 1024]).await.unwrap() > 0);
    let answer = response_counted(200, "", b"hello");
    server.write_all(&answer).await.unwrap();
  });

  let mut answer = resp.unwrap().into_body();
  fails.store(true, Ordering::SeqCst);
  let chunk = answer.data().await.unwrap().unwrap();
  assert_eq!(&chunk[..], b"hello");
  assert!(answer.data().await.is_none());
}

/// In-memory duplex stream that answers immediately inside `poll_write` the moment the final body
/// byte of a counted request is written.
struct InstantAnswerStream {
  written: Vec<u8>,
  readable: VecDeque<u8>,
  answers: VecDeque<Vec<u8>>,
}

impl InstantAnswerStream {
  fn new(answers: Vec<Vec<u8>>) -> Self {
    Self {
      written: Vec::new(),
      readable: VecDeque::new(),
      answers: answers.into(),
    }
  }

  fn check_requests(&mut self) {
    while let Some(pos) = self.written.windows(4).position(|w| w == b"\r\n\r\n") {
      let head_end = pos + 4;
      let head_str = std::str::from_utf8(&self.written[..head_end]).unwrap();
      let cl: usize = head_str
        .lines()
        .find_map(|line| {
          let (k, v) = line.split_once(':')?;
          k.eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
      if self.written.len() < head_end + cl {
        break;
      }
      self.written.drain(..head_end + cl);
      if let Some(reply) = self.answers.pop_front() {
        self.readable.extend(reply);
      }
    }
  }
}

impl AsyncRead for InstantAnswerStream {
  fn poll_read(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    if this.readable.is_empty() {
      return Poll::Pending;
    }
    let n = buf.len().min(this.readable.len());
    for slot in &mut buf[..n] {
      *slot = this.readable.pop_front().unwrap();
    }
    Poll::Ready(Ok(n))
  }
}

impl AsyncWrite for InstantAnswerStream {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    this.written.extend_from_slice(buf);
    this.check_requests();
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

/// Async `Known` with `send_high_water(0)`: when the peer answers the instant the last byte is
/// written, `engine.finish` has already run in the same step so the connection parks and serves
/// the next request.
#[tokio::test(start_paused = true)]
async fn async_known_counted_finishes_at_last_byte_and_reuses() {
  let wire = InstantAnswerStream::new(vec![
    response_counted(200, "", b""),
    response_counted(200, "", b"ok"),
  ]);
  let opts = ClientOptions::new().with_limits(Limits::client().with_send_high_water(0));
  let rec = HomeRecord::new();
  let conn =
    H1Connection::<TokioNet, _>::new(NetStream::boxed(wire, ConnectInfo::new(None)), &opts);

  let resp1 = conn
    .send_request(
      rec.home(),
      Request::post("http://example.com/k1")
        .unwrap()
        .with_body("hello"),
      None,
    )
    .await
    .unwrap();
  assert!(resp1.into_body().collect(64).await.unwrap().is_empty());
  assert_eq!(
    rec.parked(),
    1,
    "async Known must park connection for reuse"
  );

  let conn2 = rec.take().expect("parked connection");
  let resp2 = conn2
    .send_request(
      rec.home(),
      Request::post("http://example.com/k2")
        .unwrap()
        .with_body("second"),
      None,
    )
    .await
    .unwrap();
  assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"ok");
  assert_eq!(rec.parked(), 2);
}

/// Async `Streamed` with `Exact(n)`: a peer that answers at the last byte and a source that panics
/// if asked again succeed, `complete` runs once (never `abandon`), and the connection parks for
/// reuse under both default and zero `send_high_water`. `Exact(0)` is never polled.
#[tokio::test(start_paused = true)]
async fn async_streamed_counted_finishes_at_last_byte_without_reasking() {
  struct PanicAfterLastSource {
    chunks: VecDeque<Bytes>,
    length: BodyLength,
    completes: Arc<AtomicUsize>,
    abandons: Arc<AtomicUsize>,
  }

  impl BodySource for PanicAfterLastSource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      match self.chunks.pop_front() {
        Some(chunk) => Poll::Ready(Some(Ok(chunk))),
        None => panic!("counted async BodySource must not be polled again after its last byte"),
      }
    }

    fn length(&self) -> BodyLength {
      self.length
    }

    fn complete(self: Box<Self>) {
      self.completes.fetch_add(1, Ordering::SeqCst);
    }

    fn abandon(self: Box<Self>) {
      self.abandons.fetch_add(1, Ordering::SeqCst);
    }
  }

  for high_water in [0usize, 64 * 1024] {
    let wire = InstantAnswerStream::new(vec![
      response_counted(200, "", b""),
      response_counted(200, "", b"zero"),
      response_counted(200, "", b"two"),
    ]);
    let opts = ClientOptions::new().with_limits(Limits::client().with_send_high_water(high_water));
    let rec = HomeRecord::new();
    let conn =
      H1Connection::<TokioNet, _>::new(NetStream::boxed(wire, ConnectInfo::new(None)), &opts);

    // 1. Multi-piece Exact(5) body whose source panics if polled after the 5th byte.
    let c1 = Arc::new(AtomicUsize::new(0));
    let a1 = Arc::new(AtomicUsize::new(0));
    let src1 = PanicAfterLastSource {
      chunks: vec![
        Bytes::copy_from_slice(b"he"),
        Bytes::copy_from_slice(b"llo"),
      ]
      .into(),
      length: BodyLength::Exact(5),
      completes: Arc::clone(&c1),
      abandons: Arc::clone(&a1),
    };
    let resp1 = conn
      .send_request(
        rec.home(),
        Request::post("http://example.com/s1")
          .unwrap()
          .with_body(Body::from_source(Box::new(src1))),
        None,
      )
      .await
      .unwrap();
    assert!(resp1.into_body().collect(64).await.unwrap().is_empty());
    assert_eq!(c1.load(Ordering::SeqCst), 1);
    assert_eq!(a1.load(Ordering::SeqCst), 0);
    assert_eq!(rec.parked(), 1);

    // 2. Exact(0) source that panics if polled even once.
    let c2 = Arc::new(AtomicUsize::new(0));
    let a2 = Arc::new(AtomicUsize::new(0));
    let src2 = PanicAfterLastSource {
      chunks: VecDeque::new(),
      length: BodyLength::Exact(0),
      completes: Arc::clone(&c2),
      abandons: Arc::clone(&a2),
    };
    let conn2 = rec.take().expect("parked after s1");
    let resp2 = conn2
      .send_request(
        rec.home(),
        Request::post("http://example.com/s2")
          .unwrap()
          .with_body(Body::from_source(Box::new(src2))),
        None,
      )
      .await
      .unwrap();
    assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"zero");
    assert_eq!(c2.load(Ordering::SeqCst), 1);
    assert_eq!(a2.load(Ordering::SeqCst), 0);
    assert_eq!(rec.parked(), 2);

    // 3. Follow-up request on the same reused connection.
    let conn3 = rec.take().expect("parked after s2");
    let resp3 = conn3
      .send_request(
        rec.home(),
        Request::get("http://example.com/s3").unwrap(),
        None,
      )
      .await
      .unwrap();
    assert_eq!(resp3.into_body().collect(64).await.unwrap(), b"two");
    assert_eq!(rec.parked(), 3);
  }
}

/// Connection death after the last byte is framed (and `engine.finish` runs) and before it is
/// flushed preserves `retry_class` for both async `Known` and async `Streamed`.
#[tokio::test(start_paused = true)]
async fn async_known_and_streamed_retry_class_after_last_byte_before_flush() {
  #[derive(Clone, Copy, PartialEq, Eq, Debug)]
  enum DeathMode {
    /// Transport cannot accept bytes (`Pending`) and peer closes -> 0 bytes exposed -> Unprocessed.
    PeerClosedUnexposed,
    /// Head is written (exposed), then the following body write fails with `BrokenPipe`.
    WriteFailedAfterHead,
    /// First `poll_write` fails with `BrokenPipe` (boxed stream conservatively marks bytes exposed).
    WriteFailedImmediately,
  }

  struct DieBeforeFlushWire {
    mode: DeathMode,
    warm_head_done: bool,
    head_seen: Vec<u8>,
    head_done: bool,
    dead: bool,
    readable: VecDeque<u8>,
  }

  impl AsyncRead for DieBeforeFlushWire {
    fn poll_read(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if !this.readable.is_empty() {
        let n = buf.len().min(this.readable.len());
        for slot in &mut buf[..n] {
          *slot = this.readable.pop_front().unwrap();
        }
        return Poll::Ready(Ok(n));
      }
      if this.warm_head_done && this.mode == DeathMode::PeerClosedUnexposed {
        return Poll::Ready(Ok(0));
      }
      if this.dead {
        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "peer died")));
      }
      Poll::Pending
    }
  }

  impl AsyncWrite for DieBeforeFlushWire {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if !this.warm_head_done {
        this.head_seen.extend_from_slice(buf);
        if let Some(pos) = this.head_seen.windows(4).position(|w| w == b"\r\n\r\n") {
          this.head_seen.drain(..pos + 4);
          this.warm_head_done = true;
          this.readable.extend(response_counted(200, "", b""));
        }
        return Poll::Ready(Ok(buf.len()));
      }
      match this.mode {
        DeathMode::PeerClosedUnexposed => Poll::Pending,
        DeathMode::WriteFailedImmediately => {
          this.dead = true;
          Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "died before body flush",
          )))
        }
        DeathMode::WriteFailedAfterHead => {
          if this.head_done {
            this.dead = true;
            return Poll::Ready(Err(io::Error::new(
              io::ErrorKind::BrokenPipe,
              "died before body flush",
            )));
          }
          // Accept bytes only up to the end of the request head so the head is exposed and the
          // following body write dies after being framed and finished.
          for (i, &b) in buf.iter().enumerate() {
            this.head_seen.push(b);
            if this.head_seen.ends_with(b"\r\n\r\n") {
              this.head_done = true;
              return Poll::Ready(Ok(i + 1));
            }
          }
          Poll::Ready(Ok(buf.len()))
        }
      }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      if self.dead {
        return Poll::Ready(Err(io::Error::new(
          io::ErrorKind::BrokenPipe,
          "died on flush",
        )));
      }
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  for is_streamed in [false, true] {
    for (reused, mode, expected) in [
      (
        false,
        DeathMode::PeerClosedUnexposed,
        RetryClass::Unprocessed,
      ),
      (
        true,
        DeathMode::PeerClosedUnexposed,
        RetryClass::Unprocessed,
      ),
      (false, DeathMode::WriteFailedAfterHead, RetryClass::Unknown),
      (
        true,
        DeathMode::WriteFailedAfterHead,
        RetryClass::IdleClosed,
      ),
      (
        false,
        DeathMode::WriteFailedImmediately,
        RetryClass::Unknown,
      ),
      (
        true,
        DeathMode::WriteFailedImmediately,
        RetryClass::IdleClosed,
      ),
    ] {
      let wire = DieBeforeFlushWire {
        mode,
        warm_head_done: !reused,
        head_seen: Vec::new(),
        head_done: false,
        dead: false,
        readable: VecDeque::new(),
      };
      // Use send_high_water(256) when failing before the head flushes so head + 5-byte body are
      // framed and finished BEFORE poll_write; use send_high_water(0) for WriteFailedAfterHead so
      // the head flushes first (exposed) and the 5-byte body is framed + finished before dying.
      let high_water = match mode {
        DeathMode::WriteFailedAfterHead => 0,
        DeathMode::PeerClosedUnexposed | DeathMode::WriteFailedImmediately => 256,
      };
      let opts =
        ClientOptions::new().with_limits(Limits::client().with_send_high_water(high_water));
      let rec = HomeRecord::new();
      let mut conn =
        H1Connection::<TokioNet, _>::new(NetStream::boxed(wire, ConnectInfo::new(None)), &opts);

      if reused {
        let warm = conn
          .send_request(
            rec.home(),
            Request::get("http://example.com/warm").unwrap(),
            None,
          )
          .await
          .unwrap();
        assert!(warm.into_body().collect(64).await.unwrap().is_empty());
        conn = rec.take().expect("warm connection parked");
      }

      let body = if is_streamed {
        let (src, _) = TrackedSource::new(
          BodyLength::Exact(5),
          vec![SourceStep::Chunk(Bytes::copy_from_slice(b"hello"))],
          None,
        );
        Body::from_source(Box::new(src))
      } else {
        Body::from("hello")
      };

      let err = conn
        .send_request(
          rec.home(),
          Request::post("http://example.com/die")
            .unwrap()
            .with_body(body),
          None,
        )
        .await
        .expect_err("connection must fail before body flush");
      assert_eq!(
        err.error().retry_class(),
        expected,
        "is_streamed={is_streamed}, reused={reused}, mode={mode:?}"
      );
      if !is_streamed && mode == DeathMode::PeerClosedUnexposed {
        assert!(err.into_parts().1.is_some());
      }
    }
  }
}

/// An early `HTTP/1.0 200 OK` with `Connection: keep-alive` arriving in the middle of
/// a 1 MiB counted upload must let the upload finish completely without tripping the
/// write timeout, deliver the answer body, and retire the connection without parking.
#[tokio::test(start_paused = true)]
async fn early_http_10_response_keeps_1mib_upload_and_avoids_write_timeout() {
  const UPLOAD_LEN: usize = 1024 * 1024;
  let payload = make_payload(188, UPLOAD_LEN);
  let (client_end, mut server_end) = link(188, Plan::new());

  let server = tokio::spawn(async move {
    let mut received = Vec::with_capacity(UPLOAD_LEN + 256);
    let mut tmp = [0u8; 16 * 1024];
    let head_end;
    loop {
      let n = server_end.read(&mut tmp).await.unwrap();
      assert!(n > 0, "EOF before request head finished");
      received.extend_from_slice(&tmp[..n]);
      if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n") {
        head_end = pos + 4;
        break;
      }
    }

    // Read only a prefix of the 1 MiB upload before answering so the HTTP/1.0 head
    // arrives mid-upload while most of the body is still queued.
    while received.len() - head_end < 64 * 1024 {
      let n = server_end.read(&mut tmp).await.unwrap();
      if n == 0 {
        return received.split_off(head_end);
      }
      received.extend_from_slice(&tmp[..n]);
    }
    server_end
      .write_all(b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\n")
      .await
      .unwrap();
    server_end.flush().await.unwrap();

    // Drain the remaining upload in paced chunks spanning longer than the 500 ms write
    // timeout so active writes must keep resetting the write clock.
    let mut since_pause = 0usize;
    while received.len() - head_end < UPLOAD_LEN {
      let n = server_end.read(&mut tmp).await.unwrap();
      if n == 0 {
        return received.split_off(head_end);
      }
      received.extend_from_slice(&tmp[..n]);
      since_pause += n;
      if since_pause >= 128 * 1024 {
        since_pause = 0;
        tokio::time::sleep(Duration::from_millis(100)).await;
      }
    }

    // Wait longer than the 500 ms write timeout after the upload finishes before
    // sending the 1-byte response body so a stale write clock would fire here.
    tokio::time::sleep(Duration::from_millis(700)).await;
    server_end.write_all(b"!").await.unwrap();
    server_end.flush().await.unwrap();
    received.split_off(head_end)
  });

  let timeouts = Timeouts::client()
    .with_write(Some(Duration::from_millis(500)))
    .with_body(Some(Duration::from_secs(10)));
  let opts = ClientOptions::new().with_timeouts(timeouts);
  let rec = HomeRecord::new();
  let req = Request::post("http://example.com/upload-http10")
    .unwrap()
    .with_body(Body::from(payload.clone()));
  let resp = boxed_h1(client_end, &opts)
    .send_request(rec.home(), req, None)
    .await
    .expect("early HTTP/1.0 200 head");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.head().version(), Version::Http10);

  let body = resp
    .into_body()
    .collect(64)
    .await
    .expect("answer body must finish without firing write timeout");
  assert_eq!(body, b"!");
  assert_eq!(rec.parked(), 0, "HTTP/1.0 connection must not be parked");
  assert_eq!(rec.dropped_unparked(), 1);

  let received = server.await.unwrap();
  assert_eq!(received.len(), payload.len());
  assert_eq!(received, payload);
}

/// An `HTTP/1.0 103` interim followed by an `HTTP/1.1 200` final response must
/// still retire the connection without parking, whereas an ordinary `HTTP/1.1`
/// response stays parked.
#[tokio::test(start_paused = true)]
async fn http_10_interim_then_http_11_final_is_not_parked() {
  let opts = ClientOptions::new();

  // 1. HTTP/1.0 103 + HTTP/1.1 200 Content-Length: 0 -> never parked.
  {
    let (c, s) = link(189, Plan::new());
    let t = tokio::spawn(
      Script::new(s)
        .answer(
          b"HTTP/1.0 103 Early Hints\r\nConnection: keep-alive\r\nLink: </a.css>\r\n\r\n\
            HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
        )
        .run(),
    );
    let rec = HomeRecord::new();
    let resp = boxed_h1(c, &opts)
      .send_request(
        rec.home(),
        Request::get("http://example.com/103-10").unwrap(),
        None,
      )
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.into_body().collect(64).await.unwrap().is_empty());
    assert_eq!(
      rec.parked(),
      0,
      "connection that saw HTTP/1.0 103 must not park"
    );
    assert_eq!(rec.dropped_unparked(), 1);
    let _ = t.await;
  }

  // 2. Control: ordinary HTTP/1.1 200 stays parked.
  {
    let (c, s) = link(190, Plan::new());
    let t = tokio::spawn(
      Script::new(s)
        .answer(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec())
        .run(),
    );
    let rec = HomeRecord::new();
    let resp = boxed_h1(c, &opts)
      .send_request(
        rec.home(),
        Request::get("http://example.com/11-ok").unwrap(),
        None,
      )
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.into_body().collect(64).await.unwrap().is_empty());
    assert_eq!(rec.parked(), 1, "ordinary HTTP/1.1 connection must park");
    drop(rec.take());
    let _ = t.await;
  }
}

// RFC 9112 §9.6: client sending `Connection: close` closes instead of parking
// even behind a keep-alive server response.
#[tokio::test(start_paused = true)]
async fn client_sending_connection_close_does_not_park_connection() {
  let opts = ClientOptions::new();
  let (c, s) = link(24_001, Plan::new());
  let t = tokio::spawn(
    Script::new(s)
      .answer(response_counted(200, "", b"ok"))
      .run(),
  );
  let rec = HomeRecord::new();
  let req = Request::get("http://example.com/close")
    .unwrap()
    .with_field("connection", "close")
    .unwrap();
  let resp = boxed_h1(c, &opts)
    .send_request(rec.home(), req, None)
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
  assert_eq!(rec.parked(), 0);
  assert_eq!(rec.dropped_unparked(), 1);
  let _ = t.await;
}

// RFC 9112 §§6.1, 6.3: HTTP/1.0 response with `Transfer-Encoding` (even beside
// `Content-Length`) and invalid/conflicting `Content-Length` responses are
// discarded without parking; identical comma-separated `Content-Length` values
// frame the body and park cleanly.
#[tokio::test(start_paused = true)]
async fn client_rejects_faulty_framing_and_accepts_identical_content_length_list() {
  let opts = ClientOptions::new();
  for (seed, wire) in [
    (
      24_010u64,
      b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello".as_slice(),
    ),
    (
      24_011u64,
      b"HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\nhello".as_slice(),
    ),
    (
      24_012u64,
      b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello".as_slice(),
    ),
    (
      24_013u64,
      b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello".as_slice(),
    ),
    (
      24_014u64,
      b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\nhello".as_slice(),
    ),
  ] {
    let (c, s) = link(seed, Plan::new());
    let t = tokio::spawn(Script::new(s).answer(wire.to_vec()).run());
    let rec = HomeRecord::new();
    let err = boxed_h1(c, &opts)
      .send_request(
        rec.home(),
        Request::get("http://example.com/bad-framing").unwrap(),
        None,
      )
      .await
      .expect_err("faulty framing must fail and discard response");
    assert_eq!(err.error().kind(), ErrorKind::Protocol);
    assert_eq!(rec.parked(), 0);
    assert_eq!(rec.dropped_unparked(), 1);
    let _ = t.await;
  }

  // Identical comma-list Content-Length succeeds and reuses the connection.
  {
    let (c, s) = link(24_015, Plan::new());
    let t = tokio::spawn(
      Script::new(s)
        .answer(b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello".to_vec())
        .run(),
    );
    let rec = HomeRecord::new();
    let resp = boxed_h1(c, &opts)
      .send_request(
        rec.home(),
        Request::get("http://example.com/same-cl").unwrap(),
        None,
      )
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"hello");
    assert_eq!(rec.parked(), 1);
    assert_eq!(rec.dropped_unparked(), 0);
    drop(rec.take());
    let _ = t.await;
  }
}

// RFC 9112 §7.1.2: chunked trailers stay isolated in `body.trailers()` and
// never merge into or overwrite fields in the response head.
#[tokio::test(start_paused = true)]
async fn client_keeps_chunked_trailers_separate_from_response_head() {
  let opts = ClientOptions::new();
  let (c, s) = link(24_020, Plan::new());
  let wire = response_chunked(
    200,
    "x-head: original\r\n",
    b"hello",
    5,
    &[
      ("content-length", b"99"),
      ("x-head", b"shadowed"),
      ("x-check", b"ok"),
    ],
  );
  let t = tokio::spawn(Script::new(s).answer(wire).run());
  let rec = HomeRecord::new();
  let resp = boxed_h1(c, &opts)
    .send_request(
      rec.home(),
      Request::get("http://example.com/trailers").unwrap(),
      None,
    )
    .await
    .unwrap();
  let (head, mut body, _) = resp.into_parts();

  assert!(head.fields().get("content-length").is_none());
  assert!(head.fields().get("x-check").is_none());
  assert_eq!(
    head.fields().get_all("x-head").collect::<Vec<_>>(),
    vec![b"original".as_slice()]
  );

  let mut got = Vec::new();
  while let Some(chunk) = body.data().await {
    got.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(got, b"hello");

  let trailers = body.trailers().expect("chunked trailers");
  assert_eq!(trailers.get("content-length"), Some(b"99".as_slice()));
  assert_eq!(trailers.get("x-head"), Some(b"shadowed".as_slice()));
  assert_eq!(trailers.get("x-check"), Some(b"ok".as_slice()));

  assert!(head.fields().get("content-length").is_none());
  assert!(head.fields().get("x-check").is_none());
  assert_eq!(
    head.fields().get_all("x-head").collect::<Vec<_>>(),
    vec![b"original".as_slice()]
  );
  assert_eq!(rec.parked(), 1);
  assert_eq!(rec.dropped_unparked(), 0);
  drop(rec.take());
  let _ = t.await;
}
