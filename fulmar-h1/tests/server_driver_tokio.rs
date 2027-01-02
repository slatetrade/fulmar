#![cfg(feature = "tokio")]

//! Deterministic `http-sim`, unit-property, and tokio loopback integration tests
//! for `fulmar-h1`'s caller-driven HTTP/1.1 server driver.

mod server_common;

use fulmar_h1::{
  BodyWriter, ConnectInfo, Error, ErrorKind, Limits, NetStream, ServerConnection, ServerOptions,
  Timeouts,
};
use fulmar_proto::{
  Body, BodyLength, BodySource, Bytes, Fields, Limit, Phase, Response, RetryClass, Scheme,
  StatusCode, Version, Wait,
};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use http_sim::{Caller, End, Ending, Plan, Side, link};
use std::{
  future::{Future, poll_fn},
  pin::{Pin, pin},
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  thread,
  time::Duration,
};
use tokio::time::Instant as TokioInstant;

type TokioNet = agnostic_net::tokio::Net;

/// Counts how often it is woken, for tests that poll by hand.
#[derive(Default)]
struct Woken(AtomicUsize);

impl Woken {
  fn count(&self) -> usize {
    self.0.load(Ordering::SeqCst)
  }
}

impl Wake for Woken {
  fn wake(self: Arc<Self>) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }
}

fn boxed_server(end: End, options: &ServerOptions) -> ServerConnection<TokioNet> {
  ServerConnection::new(NetStream::boxed(end, ConnectInfo::new(None)), options)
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

fn format_chunked_request(
  path: &str,
  body: &[u8],
  chunk_size: usize,
  trailers: &[(&str, &[u8])],
) -> Vec<u8> {
  let mut out =
    format!("POST {path} HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n")
      .into_bytes();
  let step = chunk_size.max(1);
  for chunk in body.chunks(step) {
    out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
    out.extend_from_slice(chunk);
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"0\r\n");
  for &(name, val) in trailers {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(val);
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"\r\n");
  out
}

/// Counts how many times an inner future is polled.
struct PollCounter<F> {
  inner: F,
  polls: Arc<AtomicUsize>,
}

impl<F: Future + Unpin> Future for PollCounter<F> {
  type Output = F::Output;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    this.polls.fetch_add(1, Ordering::SeqCst);
    Pin::new(&mut this.inner).poll(cx)
  }
}

/// A `BodySource` that never returns `Poll::Pending`, yielding `total` bytes in
/// `piece` chunks (and optionally reporting a declared length or failing).
struct AlwaysReadySource {
  remaining: usize,
  piece: usize,
  declared: BodyLength,
  byte: u8,
  fail_after: Option<usize>,
  produced: usize,
}

impl AlwaysReadySource {
  fn new(total: usize, piece: usize, declared: BodyLength, byte: u8) -> Self {
    Self {
      remaining: total,
      piece: piece.max(1),
      declared,
      byte,
      fail_after: None,
      produced: 0,
    }
  }
}

impl BodySource for AlwaysReadySource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if let Some(at) = self.fail_after
      && self.produced >= at
    {
      return Poll::Ready(Some(Err(Error::new(ErrorKind::Io, RetryClass::Unknown))));
    }
    if self.remaining == 0 {
      return Poll::Ready(None);
    }
    let n = self.remaining.min(self.piece);
    self.remaining -= n;
    self.produced += n;
    Poll::Ready(Some(Ok(Bytes::from(vec![self.byte; n]))))
  }

  fn length(&self) -> BodyLength {
    self.declared
  }
}

#[tokio::test(start_paused = true)]
async fn a_thousand_requests() {
  let plan = Plan::new()
    .with_cuts()
    .with_delays(Duration::from_millis(0)..Duration::from_millis(3));
  let (client, server) = link(1001, plan);
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  let server_task = tokio::spawn(async move {
    let mut i = 0usize;
    while let Some(ex) = conn.next_request().await.expect("next_request") {
      let (req, resp) = ex.into_parts();
      let mut body = req.into_body();
      let mut received = Vec::new();
      while let Some(piece) = body.data().await {
        received.extend_from_slice(&piece.expect("body data"));
      }
      let req_trailers = body.trailers();

      match i % 3 {
        // 0: known body (with trailers when the request had trailers)
        0 => {
          let answer_body = if let Some(tr) = req_trailers {
            Body::full_with_trailers(received, tr)
          } else {
            Body::full(received)
          };
          resp
            .respond(Response::new(StatusCode::OK).with_body(answer_body))
            .await
            .expect("respond known");
        }
        // 1: streamed body via channel
        1 => {
          let (mut tx, stream_body) = Body::channel(2048);
          let payload = received;
          let trailers = req_trailers;
          tokio::spawn(async move {
            for chunk in payload.chunks(512) {
              tx.send(Bytes::copy_from_slice(chunk)).await.unwrap();
            }
            tx.finish(trailers);
          });
          resp
            .respond(Response::new(StatusCode::OK).with_body(stream_body))
            .await
            .expect("respond streamed");
        }
        // 2: written by hand via start + BodyWriter
        _ => {
          let length = if req_trailers.is_some() || i.is_multiple_of(2) {
            BodyLength::Unknown
          } else {
            BodyLength::Exact(received.len() as u64)
          };
          let mut writer = resp
            .start(Response::new(StatusCode::OK).map_body(|_| ()), length)
            .await
            .expect("start");
          for chunk in received.chunks(333) {
            writer.send(Bytes::copy_from_slice(chunk)).await.unwrap();
          }
          writer.finish(req_trailers.as_ref()).await.unwrap();
        }
      }
      i += 1;
    }
    i
  });

  for i in 0..1000usize {
    let (wire, expected_body, expected_trailer) = match i % 4 {
      0 => (
        format!("GET /r/{i} HTTP/1.1\r\nHost: example.com\r\n\r\n").into_bytes(),
        Vec::new(),
        Vec::new(),
      ),
      1 => {
        let data = make_payload(i as u64, (i * 19) % 1500 + 1);
        let mut req = format!(
          "POST /r/{i} HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
          data.len()
        )
        .into_bytes();
        req.extend_from_slice(&data);
        (req, data, Vec::new())
      }
      2 => {
        let data = make_payload(i as u64, (i * 23) % 1200 + 1);
        let req = format_chunked_request(&format!("/r/{i}"), &data, (i % 97) + 1, &[]);
        (req, data, Vec::new())
      }
      _ => {
        let data = make_payload(i as u64, (i * 13) % 900 + 1);
        let tag = format!("v{i}");
        let req = format_chunked_request(
          &format!("/r/{i}"),
          &data,
          (i % 61) + 1,
          &[("x-tag", tag.as_bytes())],
        );
        let tr = format!("x-tag: {tag}\r\n").into_bytes();
        (req, data, tr)
      }
    };

    caller.send(&wire).await.expect("send req");
    let ans = caller.answer(false).await.expect("answer");
    assert_eq!(ans.status(), 200, "request {i}");
    assert_eq!(ans.body(), expected_body.as_slice(), "body {i}");
    if !expected_trailer.is_empty() {
      assert_eq!(ans.trailers(), expected_trailer.as_slice(), "trailers {i}");
    }
  }

  caller.finish().await.unwrap();
  assert_eq!(caller.end().await, Ending::Fin);
  assert_eq!(server_task.await.unwrap(), 1000);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_hardly_reads() {
  const COUNT: usize = 1000;
  let (mut client, server) = link(1002, Plan::new().with_buffer(64));
  let mut conn = boxed_server(server, &ServerOptions::new());
  let taken = Arc::new(AtomicUsize::new(0));
  let answered = Arc::new(AtomicUsize::new(0));
  let taken_s = Arc::clone(&taken);
  let answered_s = Arc::clone(&answered);

  let server_task = tokio::spawn(async move {
    let mut n = 0usize;
    while let Some(ex) = conn.next_request().await.expect("next_request") {
      let cur_taken = taken_s.fetch_add(1, Ordering::SeqCst) + 1;
      let cur_answered = answered_s.load(Ordering::SeqCst);
      assert!(
        cur_taken - cur_answered <= 1,
        "at most one answer may wait (taken={cur_taken}, answered={cur_answered})"
      );
      let (_req, resp) = ex.into_parts();
      // Response (~110 bytes) exceeds the 64-byte link buffer so the writer
      // must wait for the slow reader before the turn returns.
      resp
        .respond(
          Response::new(StatusCode::OK).with_body("0123456789012345678901234567890123456789"),
        )
        .await
        .expect("respond must not be cut when peer reads 1 byte every 20s");
      answered_s.fetch_add(1, Ordering::SeqCst);
      n += 1;
    }
    n
  });

  // Separate sender future pushing all 1,000 pipelined requests while reader
  // drains 1 byte every 20 seconds (below the 30s write timeout).
  let req_bytes = b"GET /p HTTP/1.1\r\nHost: h\r\n\r\n";
  let mut all_reqs = Vec::with_capacity(req_bytes.len() * COUNT);
  for _ in 0..COUNT {
    all_reqs.extend_from_slice(req_bytes);
  }
  let mut sent = 0usize;
  let mut shut = false;
  let mut total_read = 0usize;
  let mut responses_seen = 0usize;
  let mut tail_match = Vec::new();
  let mut saw_sender_stalled = false;

  loop {
    // Try to push as much of the 1,000 requests as the 64-byte inbound buffer accepts.
    while sent < all_reqs.len() {
      let res = poll_fn(
        |cx| match Pin::new(&mut client).poll_write(cx, &all_reqs[sent..]) {
          Poll::Ready(r) => Poll::Ready(Some(r)),
          Poll::Pending => Poll::Ready(None),
        },
      )
      .await;
      match res {
        Some(Ok(n)) => sent += n,
        Some(Err(err)) => panic!("unexpected write error: {err}"),
        None => {
          if sent < all_reqs.len() {
            saw_sender_stalled = true;
          }
          break;
        }
      }
    }
    if sent == all_reqs.len() && !shut {
      let closed = poll_fn(|cx| match Pin::new(&mut client).poll_close(cx) {
        Poll::Ready(r) => Poll::Ready(Some(r)),
        Poll::Pending => Poll::Ready(None),
      })
      .await;
      if let Some(r) = closed {
        r.unwrap();
        shut = true;
      }
    }

    // Read 1 byte every 20 seconds.
    tokio::time::sleep(Duration::from_secs(20)).await;
    let mut byte = [0u8; 1];
    let n = client
      .read(&mut byte)
      .await
      .expect("slow read must not reset");
    if n == 0 {
      break;
    }
    total_read += 1;
    tail_match.push(byte[0]);
    if tail_match.len() > 15 {
      tail_match.remove(0);
    }
    if tail_match.as_slice() == b"HTTP/1.1 200 OK" {
      responses_seen += 1;
    }
  }

  assert!(
    saw_sender_stalled,
    "peer sender must stall under backpressure"
  );
  assert_eq!(sent, all_reqs.len());
  assert_eq!(responses_seen, COUNT);
  assert!(total_read > COUNT * 80);
  assert_eq!(server_task.await.unwrap(), COUNT);
}

#[tokio::test(start_paused = true)]
async fn the_peer_dies_at_every_byte() {
  let requests: [&'static [u8]; 2] = [
    b"POST /c HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n0123456789",
    b"POST /k HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
  ];

  for (idx, req) in requests.into_iter().enumerate() {
    let head_end = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    for k in 0..req.len() {
      for is_reset in [false, true] {
        // For `is_reset && k > 0`, arm the reset at `k + 1` bytes so `req[..k]`
        // stays intact until the server reads it, then trigger the reset with 1
        // extra byte.
        let plan = if is_reset {
          let at = if k == 0 { 0 } else { (k + 1) as u64 };
          Plan::new().with_reset(Side::Left, at)
        } else {
          Plan::new()
        };
        let (client, server) = link((idx as u64) * 1000 + k as u64, plan);
        let server_trace = server.trace();
        let server_trace_c = server_trace.clone();
        let ready_to_kill = Arc::new(AtomicBool::new(false));
        let ready_to_kill_c = Arc::clone(&ready_to_kill);
        let mut caller = Caller::new(client);
        let mut conn = boxed_server(server, &ServerOptions::new());

        let client_task = tokio::spawn(async move {
          if k > 0 {
            let _ = caller.send(&req[..k]).await;
            if is_reset {
              if k < head_end {
                while server_trace_c
                  .read_into()
                  .iter()
                  .map(|&(_, n)| n)
                  .sum::<usize>()
                  < k
                {
                  tokio::task::yield_now().await;
                }
              } else {
                while !ready_to_kill_c.load(Ordering::SeqCst) {
                  tokio::task::yield_now().await;
                }
              }
              let _ = caller.send(b"x").await;
            } else {
              let _ = caller.finish().await;
            }
          } else if !is_reset {
            let _ = caller.finish().await;
          }
          let ans = caller.answer(false).await;
          let ending = caller.end().await;
          (ans, ending)
        });

        let first = conn.next_request().await;
        if k == 0 {
          // Idle connection ending (FIN or RST): no error, no answer.
          assert!(
            first.expect("idle end is not an error").is_none(),
            "k=0 reset={is_reset}"
          );
          assert!(server_trace.sent().is_empty());
        } else if k < head_end {
          // Half a request head: no answer goes out, loop hears Closed then None.
          let err = first.expect_err("half-head must error");
          assert_eq!(err.kind(), ErrorKind::Closed, "k={k} reset={is_reset}");
          assert!(conn.next_request().await.unwrap().is_none());
          assert!(
            server_trace.sent().is_empty(),
            "no answer for half request at k={k}"
          );
        } else {
          // Head arrived whole, body was cut short (S11 / S25).
          let ex = first.expect("head ok").expect("exchange");
          ready_to_kill.store(true, Ordering::SeqCst);
          let (r, resp) = ex.into_parts();
          let body_err = r.into_body().collect(1024).await.unwrap_err();
          assert_eq!(
            body_err.kind(),
            ErrorKind::Closed,
            "reader k={k} reset={is_reset}"
          );
          let resp_err = resp
            .respond(Response::new(StatusCode::OK).with_body("no"))
            .await
            .unwrap_err();
          assert_eq!(
            resp_err.kind(),
            ErrorKind::Closed,
            "writer k={k} reset={is_reset}"
          );
          let loop_err = conn.next_request().await.unwrap_err();
          assert_eq!(
            loop_err.kind(),
            ErrorKind::Closed,
            "loop k={k} reset={is_reset}"
          );
          assert!(conn.next_request().await.unwrap().is_none());
          assert!(
            server_trace.sent().is_empty(),
            "no answer on truncated body at k={k}"
          );
        }

        let (ans, _ending) = client_task.await.unwrap();
        if k < head_end {
          assert!(
            ans.is_none(),
            "half request must receive no answer at k={k}"
          );
        }
      }
    }
  }
}

/// Polls `fut` exactly `n` times (returning `Err(fut)` if still pending after
/// `n` polls, or `Ok(output)` if it completed within `n` polls).
async fn poll_n_times<F: Future + Unpin>(mut fut: F, n: usize) -> Result<F::Output, F> {
  for _ in 0..n {
    let step = poll_fn(|cx| match Pin::new(&mut fut).poll(cx) {
      Poll::Ready(out) => Poll::Ready(Some(out)),
      Poll::Pending => Poll::Ready(None),
    })
    .await;
    if let Some(out) = step {
      return Ok(out);
    }
    tokio::task::yield_now().await;
  }
  Err(fut)
}

#[tokio::test(start_paused = true)]
async fn a_drop_at_every_pending() {
  // 1. Dropping `next_request` at Pending loses nothing.
  {
    let (client, server) = link(2001, Plan::new().with_cuts());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    {
      let fut = pin!(conn.next_request());
      let _ = poll_n_times(fut, 1).await;
    }
    caller
      .send(b"GET /after-cancel HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    assert_eq!(ex.request().head().path(), "/after-cancel");
    let (_req, resp) = ex.into_parts();
    resp
      .respond(Response::new(StatusCode::OK).with_body("ok"))
      .await
      .unwrap();
    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
    assert_eq!(ans.body(), b"ok");
  }

  // 2. Dropping `Body::data` and `Body::read` at Pending loses no bytes.
  {
    let (client, server) = link(2002, Plan::new().with_cuts());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"POST /b HTTP/1.1\r\nHost: h\r\nContent-Length: 12\r\n\r\nhello")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    let mut body = req.into_body();
    let mut got = Vec::new();
    while got.len() < 5 {
      let piece = body.data().await.unwrap().unwrap();
      got.extend_from_slice(&piece);
    }
    assert_eq!(got, b"hello");
    // Cancel `data()` while pending, then cancel `read()` while pending.
    {
      let fut = pin!(body.data());
      assert!(poll_n_times(fut, 1).await.is_err());
    }
    {
      let mut tmp = [0u8; 8];
      let fut = pin!(body.read(&mut tmp));
      assert!(poll_n_times(fut, 1).await.is_err());
    }
    caller.send(b" world!").await.unwrap();
    let mut tmp = [0u8; 16];
    loop {
      let n = body.read(&mut tmp).await.unwrap();
      if n == 0 {
        break;
      }
      got.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(got, b"hello world!");
    resp
      .respond(Response::new(StatusCode::OK).with_body("ok"))
      .await
      .unwrap();
    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
  }

  // 3. Body dropped with bytes `lent` (after partial `read`) does not corrupt
  //    the pipelined request behind it (must NOT be 400).
  {
    let (client, server) = link(2003, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(
        b"POST /lent HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n0123456789GET /second HTTP/1.1\r\nHost: h\r\n\r\n",
      )
      .await
      .unwrap();
    let ex1 = conn.next_request().await.unwrap().unwrap();
    let (req1, resp1) = ex1.into_parts();
    let mut body1 = req1.into_body();
    let mut partial = [0u8; 3];
    assert_eq!(body1.read(&mut partial).await.unwrap(), 3);
    assert_eq!(&partial, b"012");
    // Drop body while 7 bytes remain lent in the receive window.
    drop(body1);
    resp1
      .respond(Response::new(StatusCode::OK).with_body("one"))
      .await
      .unwrap();
    let ans1 = caller.answer(false).await.unwrap();
    assert_eq!(ans1.status(), 200);
    assert_eq!(ans1.body(), b"one");

    let ex2 = conn
      .next_request()
      .await
      .unwrap()
      .expect("second request must parse cleanly");
    assert_eq!(ex2.request().head().path(), "/second");
    let (_req2, resp2) = ex2.into_parts();
    resp2
      .respond(Response::new(StatusCode::OK).with_body("two"))
      .await
      .unwrap();
    let ans2 = caller.answer(false).await.unwrap();
    assert_eq!(ans2.status(), 200);
    assert_eq!(ans2.body(), b"two");
  }

  // 4. Responder::respond (known), respond (streamed), start, BodyWriter::send
  //    (both dropped writer and continued writer), BodyWriter::finish, inform,
  //    and peer_closed dropped at every k Pending polls.
  for case in 0..7u8 {
    for drop_after_polls in 0..6usize {
      let (client, server) = link(
        2100 + u64::from(case) * 100 + drop_after_polls as u64,
        Plan::new().with_cuts().with_buffer(128),
      );
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      let payload = vec![b'a'; 512];
      let server_task = tokio::spawn(async move {
        let ex = conn.next_request().await.unwrap().unwrap();
        let (_req, mut resp) = ex.into_parts();
        match case {
          // 0: known body respond dropped at poll `drop_after_polls`
          0 => {
            let fut = pin!(resp.respond(Response::new(StatusCode::OK).with_body(payload)));
            let _ = poll_n_times(fut, drop_after_polls).await;
          }
          // 1: streamed body respond dropped at poll `drop_after_polls`
          1 => {
            let src = AlwaysReadySource::new(100 * 1024, 8 * 1024, BodyLength::Unknown, b'b');
            let fut = pin!(
              resp
                .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
            );
            let _ = poll_n_times(fut, drop_after_polls).await;
          }
          // 2: start dropped at poll `drop_after_polls`
          2 => {
            let fut = pin!(resp.start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Exact(512),
            ));
            let _ = poll_n_times(fut, drop_after_polls).await;
          }
          // 3: BodyWriter::send dropped while pending above high-water, then writer dropped
          3 => {
            let mut w = resp
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
              .unwrap();
            w.send(Bytes::from(vec![b'c'; 65 * 1024])).await.unwrap();
            {
              let fut = pin!(w.send(b"dropped-above-mark".to_vec()));
              let _ = poll_n_times(fut, drop_after_polls).await;
            }
            drop(w);
          }
          // 4: BodyWriter::send dropped while pending above high-water, then finished cleanly
          4 => {
            let mut w = resp
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
              .unwrap();
            w.send(Bytes::from(vec![b'e'; 65 * 1024])).await.unwrap();
            {
              let fut = pin!(w.send(b"maybe-queued".to_vec()));
              let _ = poll_n_times(fut, drop_after_polls).await;
            }
            w.send(b"tail".to_vec()).await.unwrap();
            w.finish(None).await.unwrap();
          }
          // 5: BodyWriter::finish dropped at poll `drop_after_polls`
          5 => {
            let mut w = resp
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
              .unwrap();
            w.send(Bytes::from(vec![b'd'; 64])).await.unwrap();
            let fut = pin!(w.finish(None));
            let _ = poll_n_times(fut, drop_after_polls).await;
          }
          // 6: inform & peer_closed dropped at pending, then answered normally
          _ => {
            let mut f = Fields::new();
            f.append("link", "</a.css>; rel=preload").unwrap();
            {
              let fut = pin!(resp.inform(StatusCode::EARLY_HINTS, &f));
              let _ = poll_n_times(fut, drop_after_polls).await;
            }
            {
              let fut = pin!(resp.peer_closed());
              let _ = poll_n_times(fut, drop_after_polls).await;
            }
            resp
              .respond(Response::new(StatusCode::OK).with_body("fine"))
              .await
              .unwrap();
          }
        }
        // Drive connection to completion (sends left-over answer or 500, or closes).
        while let Ok(Some(_)) = conn.next_request().await {}
      });

      caller
        .send(b"GET /drop HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();

      let mut final_ans = None;
      while let Some(ans) = caller.answer(false).await {
        if ans.status() >= 200 {
          final_ans = Some(ans);
          break;
        }
      }
      let ending = caller.end().await;
      server_task.await.unwrap();

      match (case, drop_after_polls) {
        (0, 0) => {
          let ans = final_ans.expect("dropped before 1st poll -> 500");
          assert_eq!(ans.status(), 500);
          assert_eq!(ending, Ending::Fin);
        }
        (0, _) => {
          let ans = final_ans.expect("known respond after 1st poll -> whole 200");
          assert_eq!(ans.status(), 200);
          assert_eq!(ans.body().len(), 512);
          assert_eq!(ending, Ending::Fin);
        }
        (1, 0) | (2, 0) => {
          let ans = final_ans.expect("dropped before head -> 500");
          assert_eq!(ans.status(), 500);
          assert_eq!(ending, Ending::Fin);
        }
        (1, _) => {
          // Either whole 200 (if finished within k polls) or cut (never looks whole).
          if let Some(ans) = final_ans {
            assert_eq!(ans.status(), 200);
            assert_eq!(ans.body().len(), 100 * 1024);
          }
        }
        (2, _) | (3, _) => {
          assert!(final_ans.is_none(), "cut body must not look whole");
        }
        (4, _) => {
          // Never half a chunk on a connection that goes on: whole chunked body
          // ends cleanly with either the dropped piece absent or whole + "tail".
          let ans = final_ans.expect("continued writer must finish cleanly");
          assert_eq!(ans.status(), 200);
          let expected_without = 65 * 1024 + b"tail".len();
          let expected_with = expected_without + b"maybe-queued".len();
          assert!(
            ans.body().len() == expected_without || ans.body().len() == expected_with,
            "unexpected chunked length after send cancel: {}",
            ans.body().len()
          );
          assert!(ans.body().ends_with(b"tail"));
          assert_eq!(ending, Ending::Fin);
        }
        (5, 0) => {
          assert!(
            final_ans.is_none(),
            "cut body before finish must not look whole"
          );
        }
        (5, _) => {
          let ans = final_ans.expect("finish queued at 1st poll -> whole 200");
          assert_eq!(ans.status(), 200);
          assert_eq!(ans.body().len(), 64);
          assert_eq!(ending, Ending::Fin);
        }
        (_, _) => {
          let ans = final_ans.expect("inform/peer_closed cancel -> 200");
          assert_eq!(ans.status(), 200);
          assert_eq!(ans.body(), b"fine");
        }
      }
    }
  }
}

#[tokio::test(start_paused = true)]
async fn a_source_that_is_always_ready() {
  const TOTAL: usize = 20 * 1024 * 1024;
  const PIECE: usize = 8 * 1024;

  for (label, plan) in [
    ("fast", Plan::new().with_buffer(256 * 1024)),
    (
      "slow",
      Plan::new()
        .with_buffer(8 * 1024)
        .with_delays(Duration::from_millis(0)..Duration::from_millis(1)),
    ),
  ] {
    let (client, server) = link(3001, plan);
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let server_task = tokio::spawn(async move {
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      let src = AlwaysReadySource::new(TOTAL, PIECE, BodyLength::Exact(TOTAL as u64), b's');
      resp
        .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
        .await
        .expect("always-ready 20 MB stream");
      assert!(conn.next_request().await.unwrap().is_none());
    });

    caller
      .send(b"GET /big HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
      .await
      .unwrap();
    let ans = caller.answer(false).await.expect(label);
    assert_eq!(ans.status(), 200, "{label}");
    assert_eq!(ans.body().len(), TOTAL, "{label}");
    assert!(ans.body().iter().all(|&b| b == b's'), "{label}");
    assert_eq!(caller.end().await, Ending::Fin, "{label}");
    server_task.await.unwrap();
  }
}

#[tokio::test]
async fn two_tasks_echo() {
  server_common::run_two_tasks_echo::<TokioNet, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[tokio::test(start_paused = true)]
async fn an_answer_before_the_upload_is_read() {
  const UPLOAD: u64 = 1024 * 1024 * 1024;
  const LINK_BUF: usize = 16 * 1024;
  let (client, server) = link(4001, Plan::new().with_buffer(LINK_BUF));
  let client_trace = client.trace();
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  let server_task = tokio::spawn(async move {
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    resp
      .respond(Response::new(StatusCode::CONTENT_TOO_LARGE).with_body("too large"))
      .await
      .unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
  });

  let head = format!("POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: {UPLOAD}\r\n\r\n");
  caller.send(head.as_bytes()).await.unwrap();

  // Stream upload chunks concurrently with the server's staged close until the
  // server stops discarding at 256 KiB and the client's sender stalls.
  let chunk = vec![b'u'; 16 * 1024];
  let mut uploaded = 0usize;
  let mut pending_streak = 0usize;
  while uploaded < 1024 * 1024 {
    let wrote = poll_fn(
      |cx| match Pin::new(caller.end_mut()).poll_write(cx, &chunk) {
        Poll::Ready(r) => Poll::Ready(Some(r)),
        Poll::Pending => Poll::Ready(None),
      },
    )
    .await;
    match wrote {
      Some(Ok(n)) => {
        uploaded += n;
        pending_streak = 0;
      }
      Some(Err(_)) => break,
      None => {
        pending_streak += 1;
        if pending_streak >= 16 {
          break;
        }
        tokio::task::yield_now().await;
      }
    }
  }

  let ans = caller
    .answer(false)
    .await
    .expect("client must receive whole 413 before any reset");
  assert_eq!(ans.status(), 413);
  assert_eq!(ans.body(), b"too large");

  server_task.await.unwrap();
  let _ = caller.end().await;

  // Staged close discards up to 256 KiB (plus link buffer), then stops reading.
  let total_sent = client_trace.sent().len();
  assert!(
    uploaded >= 256 * 1024,
    "expected staged close to discard up to 256 KiB, only uploaded {uploaded}"
  );
  assert!(
    total_sent <= head.len() + 256 * 1024 + LINK_BUF + 16 * 1024,
    "staged close discarded too much: {total_sent} bytes"
  );
}

#[tokio::test(start_paused = true)]
async fn a_reader_goes_on_behind_its_answer() {
  const BODY_LEN: usize = 1024 * 1024;
  let (client, server) = link(5001, Plan::new().with_buffer(32 * 1024));
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  let server_task = tokio::spawn(async move {
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    let mut body = req.into_body();

    // Begin reading so the body stays attached even behind a `Connection: close` answer.
    let mut first = [0u8; 64];
    let n = body.read(&mut first).await.unwrap();
    assert!(n > 0);
    let mut read_total = n;

    // Answer with `Connection: close` while nearly 1 MB of the body still waits.
    let answer = Response::new(StatusCode::OK)
      .with_field("connection", "close")
      .unwrap()
      .with_body("early-ok");
    resp.respond(answer).await.unwrap();

    // Continue reading the rest of the 1 MB body behind the completed answer.
    let mut buf = vec![0u8; 16 * 1024];
    loop {
      let n = body.read(&mut buf).await.unwrap();
      if n == 0 {
        break;
      }
      assert!(buf[..n].iter().all(|&b| b == b'r'));
      read_total += n;
    }
    assert_eq!(read_total, BODY_LEN);

    // Only after the body ends does the connection close.
    assert!(conn.next_request().await.unwrap().is_none());
  });

  let head = format!("POST /stream HTTP/1.1\r\nHost: h\r\nContent-Length: {BODY_LEN}\r\n\r\n");
  caller.send(head.as_bytes()).await.unwrap();
  // Send the first chunk so the handler can begin reading and respond.
  caller.send(&[b'r'; 1024]).await.unwrap();

  let ans = caller.answer(false).await.expect("early answer");
  assert_eq!(ans.status(), 200);
  assert_eq!(ans.body(), b"early-ok");
  assert!(
    String::from_utf8_lossy(ans.head())
      .to_ascii_lowercase()
      .contains("connection: close")
  );

  // Now send the remaining bytes of the 1 MB body.
  let remaining = BODY_LEN - 1024;
  let chunk = vec![b'r'; 16 * 1024];
  let mut left = remaining;
  while left > 0 {
    let take = left.min(chunk.len());
    caller.send(&chunk[..take]).await.unwrap();
    left -= take;
  }

  assert_eq!(caller.end().await, Ending::Fin);
  server_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn expect_100() {
  // 1. Read: one 100, and only when the body is read.
  {
    let (client, server) = link(6001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"POST /e1 HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n")
      .await
      .unwrap();

    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();

    // No 100 before body is read.
    let no_100 = poll_fn(|cx| {
      let mut tmp = [0u8; 64];
      Poll::Ready(
        Pin::new(caller.end_mut())
          .poll_read(cx, &mut tmp)
          .is_pending(),
      )
    })
    .await;
    assert!(no_100, "100 must not be sent before the body is read");

    let reader = tokio::spawn(async move {
      let data = req.into_body().collect(64).await.unwrap();
      assert_eq!(data, b"hello");
      resp
        .respond(Response::new(StatusCode::OK).with_body("got"))
        .await
        .unwrap();
    });

    let interim = caller.answer(false).await.unwrap();
    assert_eq!(interim.status(), 100);
    caller.send(b"hello").await.unwrap();
    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
    assert_eq!(ans.body(), b"got");
    assert!(
      !String::from_utf8_lossy(ans.head())
        .to_ascii_lowercase()
        .contains("connection: close")
    );
    reader.await.unwrap();
  }

  // 2. Not read: no 100, and the answer says `connection: close`.
  {
    let (client, server) = link(6002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"POST /e2 HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n")
      .await
      .unwrap();

    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    resp
      .respond(Response::new(StatusCode::UNAUTHORIZED).with_body("no"))
      .await
      .unwrap();

    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 401);
    assert!(
      String::from_utf8_lossy(ans.head())
        .to_ascii_lowercase()
        .contains("connection: close")
    );
    caller.finish().await.unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
    assert_eq!(caller.end().await, Ending::Fin);
  }

  // 3. Body already arrived behind the head: no 100 sent.
  {
    let (client, server) = link(6003, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(
        b"POST /e3 HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello",
      )
      .await
      .unwrap();

    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    let data = req.into_body().collect(64).await.unwrap();
    assert_eq!(data, b"hello");
    resp
      .respond(Response::new(StatusCode::OK).with_body("fast"))
      .await
      .unwrap();

    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200, "no 100 when body is already here");
    assert_eq!(ans.body(), b"fast");
  }
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_ends() {
  // 1. Peer FIN on idle connection -> `None` in the single poll that sees it, socket closed.
  {
    let (client, server) = link(7001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller.finish().await.unwrap();
    {
      let mut fut = pin!(conn.next_request());
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      match fut.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(None)) => {}
        other => panic!("expected Ready(Ok(None)) in single poll on FIN, got {other:?}"),
      }
    }
    assert_eq!(caller.end().await, Ending::Fin);
  }

  // 2. Idle timeout at 75,000 ms after an exchange -> `None` in the poll that sees it.
  {
    let (client, server) = link(7002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"GET /1 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    assert_eq!(caller.answer(false).await.unwrap().status(), 200);

    let t0 = TokioInstant::now();
    assert!(conn.next_request().await.unwrap().is_none());
    let elapsed = TokioInstant::now() - t0;
    assert_eq!(elapsed, Duration::from_millis(75_000));
    assert_eq!(caller.end().await, Ending::Fin);
  }

  // 3. `shutdown()` on idle connection -> `None` in the next poll, socket closed.
  {
    let (client, server) = link(7003, Plan::new());
    let caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    conn.shutdown();

    {
      let mut fut = pin!(conn.next_request());
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      match fut.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(None)) => {}
        other => panic!("expected Ready(Ok(None)) immediately after shutdown, got {other:?}"),
      }
    }
    assert_eq!(caller.end().await, Ending::Fin);
  }
}

#[tokio::test(start_paused = true)]
async fn a_half_closed_peer_is_answered() {
  let (client, server) = link(8001, Plan::new());
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  caller
    .send(b"POST /half HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nping")
    .await
    .unwrap();
  caller.finish().await.unwrap();

  let ex = conn.next_request().await.unwrap().unwrap();
  let (req, resp) = ex.into_parts();
  let body = req.into_body().collect(64).await.unwrap();
  assert_eq!(body, b"ping");
  resp
    .respond(Response::new(StatusCode::OK).with_body("pong"))
    .await
    .unwrap();

  let ans = caller.answer(false).await.unwrap();
  assert_eq!(ans.status(), 200);
  assert_eq!(ans.body(), b"pong");
  assert!(conn.next_request().await.unwrap().is_none());
  assert_eq!(caller.end().await, Ending::Fin);
}

#[tokio::test(start_paused = true)]
async fn peer_closed_hears() {
  // 1. Nothing in the window.
  {
    let (client, server) = link(9001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"GET /1 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, mut resp) = ex.into_parts();

    let pc = tokio::spawn(async move {
      resp.peer_closed().await;
      // Calling `peer_closed` again is immediately ready.
      resp.peer_closed().await;
      resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    });

    tokio::task::yield_now().await;
    caller.finish().await.unwrap();
    pc.await.unwrap();
    assert_eq!(caller.answer(false).await.unwrap().status(), 200);
    assert!(conn.next_request().await.unwrap().is_none());
  }

  // 2. Pipelined request in window + FIN: `peer_closed` hears FIN, and the
  //    pipelined request is still delivered afterwards.
  {
    let (client, server) = link(9002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    caller.finish().await.unwrap();

    let ex1 = conn.next_request().await.unwrap().unwrap();
    let (_req1, mut resp1) = ex1.into_parts();
    resp1.peer_closed().await;
    resp1
      .respond(Response::new(StatusCode::OK).with_body("A"))
      .await
      .unwrap();

    let ex2 = conn.next_request().await.unwrap().expect("pipelined /b");
    assert_eq!(ex2.request().head().path(), "/b");
    let (_req2, resp2) = ex2.into_parts();
    resp2
      .respond(Response::new(StatusCode::OK).with_body("B"))
      .await
      .unwrap();
    assert!(conn.next_request().await.unwrap().is_none());

    assert_eq!(caller.answer(false).await.unwrap().body(), b"A");
    assert_eq!(caller.answer(false).await.unwrap().body(), b"B");
  }

  // 3. More than a head's worth unread: sees nothing until reader consumes it.
  {
    let (client, server) = link(9003, Plan::new().with_buffer(64 * 1024));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let body_bytes = vec![b'x'; 24 * 1024];
    let mut wire = format!(
      "POST /big HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n",
      body_bytes.len()
    )
    .into_bytes();
    wire.extend_from_slice(&body_bytes);
    caller.send(&wire).await.unwrap();
    caller.finish().await.unwrap();

    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, mut resp) = ex.into_parts();
    let mut body = req.into_body();

    {
      let mut pc = pin!(resp.peer_closed());
      // With > 16 KiB unread, `peer_closed` must stay Pending.
      assert!(poll_n_times(pc.as_mut(), 2).await.is_err());

      // Reader drains the body -> window drops below 16 KiB -> `peer_closed` resolves at once.
      let mut buf = vec![0u8; 24 * 1024];
      let mut total = 0usize;
      while total < body_bytes.len() {
        let n = body.read(&mut buf).await.unwrap();
        assert!(n > 0);
        total += n;
      }
      pc.await;
      assert_eq!(body.read(&mut buf).await.unwrap(), 0);
    }
    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    assert_eq!(caller.answer(false).await.unwrap().status(), 200);
    assert!(conn.next_request().await.unwrap().is_none());
  }

  // 4. 60,000-byte body + FIN all present at 0 ms; another task drops the body
  //    unread at 1,000 ms -> `peer_closed` hears at 1,000 ms.
  {
    let (client, server) = link(9004, Plan::new().with_buffer(128 * 1024));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let mut wire = b"POST /drop60k HTTP/1.1\r\nHost: h\r\nContent-Length: 60000\r\n\r\n".to_vec();
    wire.extend(std::iter::repeat_n(b'z', 60_000));
    caller.send(&wire).await.unwrap();
    caller.finish().await.unwrap();

    let t0 = TokioInstant::now();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, mut resp) = ex.into_parts();

    let dropper = tokio::spawn(async move {
      tokio::time::sleep(Duration::from_millis(1000)).await;
      drop(req);
    });

    resp.peer_closed().await;
    let heard_at = TokioInstant::now() - t0;
    assert_eq!(heard_at, Duration::from_millis(1000));

    dropper.await.unwrap();
    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    assert_eq!(caller.answer(false).await.unwrap().status(), 200);
    assert!(conn.next_request().await.unwrap().is_none());
  }
}

#[tokio::test(start_paused = true)]
async fn a_client_that_sends_first() {
  let (client, server) = link(10_001, Plan::new().with_buffer(16 * 1024));
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());
  let t0 = TokioInstant::now();

  let server_task = tokio::spawn(async move {
    // Exchange 1: handler on its own task.
    let ex1 = conn.next_request().await.unwrap().unwrap();
    let (req1, resp1) = ex1.into_parts();

    let handler = tokio::spawn(async move {
      let mut body = req1.into_body();
      let mut buf = vec![0u8; 4096];
      let mut read = 0usize;
      while read < 20_000 {
        let n = body.read(&mut buf).await.unwrap();
        assert!(n > 0);
        read += n;
      }

      // Queue a 200,000-byte known response, poll once, and drop the future.
      let ans_body = vec![b'A'; 200_000];
      {
        let fut = pin!(resp1.respond(Response::new(StatusCode::OK).with_body(ans_body)));
        let _ = poll_n_times(fut, 1).await;
      }

      // Sleep 10 ms so the loop is asleep too, then drop the remaining 60,000-byte body.
      tokio::time::sleep(Duration::from_millis(10)).await;
      drop(body);
    });

    // Exchange 2 on the same keep-alive connection.
    let ex2 = conn
      .next_request()
      .await
      .expect("next_request 2")
      .expect("second request must arrive on same connection");
    assert_eq!(ex2.request().head().path(), "/second");
    let (_req2, resp2) = ex2.into_parts();
    resp2
      .respond(Response::new(StatusCode::OK).with_body("second-ok"))
      .await
      .unwrap();

    handler.await.unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
  });

  // Caller sends the ENTIRE 80,000-byte POST before reading anything.
  let mut req1 = b"POST /first HTTP/1.1\r\nHost: h\r\nContent-Length: 80000\r\n\r\n".to_vec();
  req1.extend(std::iter::repeat_n(b'q', 80_000));
  caller.send(&req1).await.unwrap();

  let ans1 = caller.answer(false).await.expect("whole 200k answer");
  let elapsed = TokioInstant::now() - t0;
  assert_eq!(ans1.status(), 200);
  assert_eq!(ans1.body().len(), 200_000);
  assert!(ans1.body().iter().all(|&b| b == b'A'));
  assert_eq!(elapsed, Duration::from_millis(10));

  // Second request on the same connection succeeds.
  caller
    .send(b"GET /second HTTP/1.1\r\nHost: h\r\n\r\n")
    .await
    .unwrap();
  let ans2 = caller.answer(false).await.expect("second answer");
  assert_eq!(ans2.status(), 200);
  assert_eq!(ans2.body(), b"second-ok");

  caller.finish().await.unwrap();
  assert_eq!(caller.end().await, Ending::Fin);
  server_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn slow_peers() {
  // 1. First request head byte by byte -> 408 at 30,000 ms from connection start.
  {
    let (client, server) = link(11_001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let t0 = TokioInstant::now();

    let client_task = tokio::spawn(async move {
      let partial = b"GET /slow HTTP";
      for &b in partial {
        tokio::time::sleep(Duration::from_millis(2_100)).await;
        caller.send(&[b]).await.unwrap();
      }
      let ans = caller.answer(false).await;
      let got_at = TokioInstant::now() - t0;
      let _ = caller.finish().await;
      (ans, got_at, caller.end().await)
    });

    let err = conn.next_request().await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
    assert!(conn.next_request().await.unwrap().is_none());

    let (ans, got_at, ending) = client_task.await.unwrap();
    let ans = ans.expect("408 refusal");
    assert_eq!(ans.status(), 408);
    assert_eq!(got_at, Duration::from_millis(30_000));
    assert_eq!(ending, Ending::Fin);
  }

  // 2. Second request head byte by byte -> 408 at 30,000 ms from its first byte.
  {
    let (client, server) = link(11_002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"GET /1 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex1 = conn.next_request().await.unwrap().unwrap();
    let (_r1, resp1) = ex1.into_parts();
    resp1.respond(Response::new(StatusCode::OK)).await.unwrap();
    assert_eq!(caller.answer(false).await.unwrap().status(), 200);

    // Stay idle for 10 s, then send the second request head byte by byte.
    let server_task = tokio::spawn(async move {
      let err = conn.next_request().await.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
      assert!(conn.next_request().await.unwrap().is_none());
    });

    tokio::time::sleep(Duration::from_secs(10)).await;
    let first_byte_at = TokioInstant::now();
    let partial = b"GET /slow2 HTT";
    for (idx, &b) in partial.iter().enumerate() {
      if idx > 0 {
        tokio::time::sleep(Duration::from_millis(2_100)).await;
      }
      caller.send(&[b]).await.unwrap();
    }
    let ans = caller.answer(false).await.expect("408 on second head");
    let got_408_at = TokioInstant::now() - first_byte_at;
    assert_eq!(ans.status(), 408);
    assert_eq!(got_408_at, Duration::from_millis(30_000));
    caller.finish().await.unwrap();
    assert_eq!(caller.end().await, Ending::Fin);
    server_task.await.unwrap();
  }

  // 3. Body with pause of 29 s -> whole; pause of 31 s -> Timeout(Body) at 30,000 ms.
  {
    let (client, server) = link(11_003, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let client_task = tokio::spawn(async move {
      caller
        .send(b"POST /ok29 HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\nabc")
        .await
        .unwrap();
      tokio::time::sleep(Duration::from_secs(29)).await;
      caller.send(b"def").await.unwrap();
      assert_eq!(caller.answer(false).await.unwrap().status(), 200);

      caller
        .send(b"POST /slow31 HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\nabc")
        .await
        .unwrap();
      tokio::time::sleep(Duration::from_secs(31)).await;
      let _ = caller.send(b"def").await;
      let ans = caller.answer(false).await.unwrap();
      assert_eq!(ans.status(), 408);
      let _ = caller.finish().await;
      assert_eq!(caller.end().await, Ending::Fin);
    });

    // Request 1: succeeds after 29 s pause.
    let mut ex1 = conn.next_request().await.unwrap().unwrap();
    ex1.set_limit_for(Wait::Body, Some(Duration::from_secs(30)));
    ex1.set_max_body(Some(1024));
    let (req1, resp1) = ex1.into_parts();
    assert_eq!(req1.into_body().collect(64).await.unwrap(), b"abcdef");
    resp1.respond(Response::new(StatusCode::OK)).await.unwrap();

    // Request 2: times out at 30,000 ms.
    let ex2 = conn.next_request().await.unwrap().unwrap();
    let (req2, resp2) = ex2.into_parts();
    let mut body2 = req2.into_body();
    let first = body2.data().await.unwrap().unwrap();
    assert_eq!(first.as_slice(), b"abc");
    let wait_start = TokioInstant::now();
    let err = body2.data().await.unwrap().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
    assert_eq!(
      TokioInstant::now() - wait_start,
      Duration::from_millis(30_000)
    );
    drop(resp2);
    let conn_err = conn.next_request().await.unwrap_err();
    assert_eq!(conn_err.kind(), ErrorKind::Timeout(Phase::Body));
    assert!(conn.next_request().await.unwrap().is_none());
    client_task.await.unwrap();
  }

  // 4. Peer that reads nothing -> cut at 30,000 ms.
  {
    let (client, server) = link(11_004, Plan::new().with_buffer(128));
    let server_trace = server.trace();
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"GET /stall HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    let t0 = TokioInstant::now();
    let err = resp
      .respond(Response::new(StatusCode::OK).with_body(vec![b'w'; 8192]))
      .await
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(30_000));
    let loop_err = conn.next_request().await.unwrap_err();
    assert_eq!(loop_err.kind(), ErrorKind::Timeout(Phase::Write));
    assert!(conn.next_request().await.unwrap().is_none());
    assert!(server_trace.sent().len() < 8192);
    assert!(caller.answer(false).await.is_none());
  }
}

#[tokio::test(start_paused = true)]
async fn the_refusal_comes_before_the_error() {
  let cases: [(&str, Vec<u8>, u16, ErrorKind); 3] = [
    (
      "bad head",
      b"GET / HTTP/1.1\r\nHost: h\r\nBad Header : 1\r\n\r\n".to_vec(),
      400,
      ErrorKind::Protocol,
    ),
    (
      "late head",
      b"GET /partial HTTP/1.1\r\nHost: h\r\n".to_vec(),
      408,
      ErrorKind::Timeout(Phase::RequestHead),
    ),
    (
      "too large head",
      {
        let mut v = b"GET /".to_vec();
        v.extend(std::iter::repeat_n(b'a', 17_000));
        v.extend_from_slice(b" HTTP/1.1\r\nHost: h\r\n\r\n");
        v
      },
      414,
      ErrorKind::Refused(Limit::Head),
    ),
  ];

  for (idx, (label, payload, expected_status, expected_kind)) in cases.into_iter().enumerate() {
    let (client, server) = link(12_000 + idx as u64, Plan::new().with_buffer(4096));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let saw_refusal = Arc::new(AtomicUsize::new(0));
    let saw_refusal_c = Arc::clone(&saw_refusal);

    let client_task = tokio::spawn(async move {
      let _ = caller.send(&payload).await;
      let ans = caller.answer(false).await.expect(label);
      assert_eq!(ans.status(), expected_status, "{label}");
      saw_refusal_c.store(1, Ordering::SeqCst);
      let _ = caller.finish().await;
      assert_eq!(caller.end().await, Ending::Fin, "{label}");
    });

    let err = conn.next_request().await.unwrap_err();
    assert_eq!(err.kind(), expected_kind, "{label}");
    assert_eq!(
      saw_refusal.load(Ordering::SeqCst),
      1,
      "{label}: refusal must arrive before next_request returns Err"
    );
    assert!(conn.next_request().await.unwrap().is_none(), "{label}");
    client_task.await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn nobody_answers() {
  // 1. Responder dropped while reader waits.
  {
    let (client, server) = link(13_001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"POST /na1 HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();

    let reader = tokio::spawn(async move {
      let err = req.into_body().collect(256).await.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Closed);
    });
    tokio::task::yield_now().await;
    drop(resp);

    let loop_task = tokio::spawn(async move {
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 500);
    caller.finish().await.unwrap();
    assert_eq!(caller.end().await, Ending::Fin);
    reader.await.unwrap();
    loop_task.await.unwrap();
  }

  // 2. Responder dropped while reader has taken part of a piece (bytes still `lent`).
  {
    let (client, server) = link(13_002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"POST /na2 HTTP/1.1\r\nHost: h\r\nContent-Length: 20\r\n\r\n01234567890123456789")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    let mut body = req.into_body();

    // Read 4 bytes of the 20-byte piece, leaving 16 bytes `lent`.
    let mut partial = [0u8; 4];
    assert_eq!(body.read(&mut partial).await.unwrap(), 4);
    assert_eq!(&partial, b"0123");

    drop(resp);

    // Loop runs staged close (which empties the window via `poll_discard`).
    let loop_task = tokio::spawn(async move {
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 500);
    caller.finish().await.unwrap();
    assert_eq!(caller.end().await, Ending::Fin);
    loop_task.await.unwrap();

    // Reader must see `Closed`, never bytes from an emptied window.
    let err = body.read(&mut partial).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Closed);
  }
}

#[tokio::test(start_paused = true)]
async fn no_body_where_none_belongs() {
  let (client, server) = link(14_001, Plan::new());
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  let server_task = tokio::spawn(async move {
    let mut step = 0usize;
    while let Some(ex) = conn.next_request().await.unwrap() {
      let (_req, resp) = ex.into_parts();
      if step == 9 {
        resp
          .respond(Response::new(StatusCode::OK).with_body("after"))
          .await
          .unwrap();
        break;
      }
      let status = match step / 3 {
        0 => StatusCode::OK,           // HEAD
        1 => StatusCode::NO_CONTENT,   // 204
        _ => StatusCode::NOT_MODIFIED, // 304
      };
      match step % 3 {
        // Known body (must not go out on wire)
        0 => {
          resp
            .respond(Response::new(status).with_body("ignored-known"))
            .await
            .unwrap();
        }
        // Streamed body (source must be dropped without sending)
        1 => {
          let src = AlwaysReadySource::new(100, 10, BodyLength::Exact(100), b'x');
          resp
            .respond(Response::new(status).with_body(Body::from_source(Box::new(src))))
            .await
            .unwrap();
        }
        // BodyWriter (pieces must be thrown away)
        _ => {
          let mut w = resp
            .start(
              Response::new(status).map_body(|_| ()),
              BodyLength::Exact(100),
            )
            .await
            .unwrap();
          w.send(b"ignored-piece-1".to_vec()).await.unwrap();
          w.send(b"ignored-piece-2".to_vec()).await.unwrap();
          w.finish(None).await.unwrap();
        }
      }
      step += 1;
    }
    assert!(conn.next_request().await.unwrap().is_none());
  });

  // 3 HEADs, 3 204s, 3 304s, then 1 final GET to prove framing stayed clean.
  for _ in 0..3 {
    caller
      .send(b"HEAD /h HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ans = caller.answer(true).await.unwrap();
    assert_eq!(ans.status(), 200);
    assert!(ans.body().is_empty());
  }
  for expected in [204u16, 304u16] {
    for _ in 0..3 {
      caller
        .send(b"GET /n HTTP/1.1\r\nHost: h\r\n\r\n")
        .await
        .unwrap();
      let ans = caller.answer(false).await.unwrap();
      assert_eq!(ans.status(), expected);
      assert!(ans.body().is_empty());
    }
  }
  caller
    .send(b"GET /after HTTP/1.1\r\nHost: h\r\n\r\n")
    .await
    .unwrap();
  let ans = caller.answer(false).await.unwrap();
  assert_eq!(ans.status(), 200);
  assert_eq!(ans.body(), b"after");

  caller.finish().await.unwrap();
  assert_eq!(caller.end().await, Ending::Fin);
  server_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn lengths_are_kept() {
  // Way 1: BodyWriter overflow is `InvalidMessage` and not queued; exact rest succeeds.
  {
    let (client, server) = link(15_001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"GET /1 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_r, resp) = ex.into_parts();
    let mut w = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Exact(5),
      )
      .await
      .unwrap();
    w.send(b"hi".to_vec()).await.unwrap();
    let err = w.send(b"1234".to_vec()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    // Still usable because the over-long piece was not queued.
    w.send(b"123".to_vec()).await.unwrap();
    w.finish(None).await.unwrap();
    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.body(), b"hi123");
  }

  // Way 1b: BodyWriter underflow cuts the answer with a reset.
  {
    let (client, server) = link(15_002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"GET /2 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_r, resp) = ex.into_parts();
    let mut w = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Exact(10),
      )
      .await
      .unwrap();
    w.send(b"short".to_vec()).await.unwrap();
    let err = w.finish(None).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    assert!(caller.answer(false).await.is_none());
    assert!(conn.next_request().await.unwrap().is_none());
  }

  // Way 2: Streamed `respond` overflow (a piece crossing the declared length) and underflow.
  for (seed, actual, piece, declared) in [(15_003, 12usize, 5usize, 8u64), (15_004, 4, 4, 8)] {
    let (client, server) = link(seed, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"GET /s HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_r, resp) = ex.into_parts();
    let src = AlwaysReadySource::new(actual, piece, BodyLength::Exact(declared), b'z');
    let err = resp
      .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
      .await
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    assert!(caller.answer(false).await.is_none());
    assert!(conn.next_request().await.unwrap().is_none());
  }

  // Way 3: BodyWriter with Exact(0) refuses non-empty send and succeeds on empty finish.
  {
    let (client, server) = link(15_006, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"GET /z HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_r, resp) = ex.into_parts();
    let mut w = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Exact(0),
      )
      .await
      .unwrap();
    assert_eq!(
      w.send(b"x".to_vec()).await.unwrap_err().kind(),
      ErrorKind::InvalidMessage
    );
    w.finish(None).await.unwrap();
    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
    assert!(ans.body().is_empty());
  }

  // A failing `BodySource` cuts the response with `BodySource` and a reset.
  {
    let (client, server) = link(15_007, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"GET /fail-src HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_r, resp) = ex.into_parts();
    let mut src = AlwaysReadySource::new(100, 10, BodyLength::Unknown, b'x');
    src.fail_after = Some(20);
    let err = resp
      .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
      .await
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BodySource);
    assert_eq!(
      conn.next_request().await.unwrap_err().kind(),
      ErrorKind::BodySource
    );
    assert!(caller.answer(false).await.is_none());
  }
}

#[tokio::test(start_paused = true)]
async fn shutdown_at_every_step() {
  // 1. Mid-head shutdown: request finishes, answer says `connection: close`, then ends.
  {
    let (client, server) = link(16_001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller.send(b"GET /half-head ").await.unwrap();
    {
      let fut = pin!(conn.next_request());
      assert!(poll_n_times(fut, 1).await.is_err());
    }
    conn.shutdown();
    caller
      .send(b"HTTP/1.1\r\nHost: h\r\n\r\nGET /never HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();

    let ex = conn
      .next_request()
      .await
      .unwrap()
      .expect("in-progress head completes");
    assert_eq!(ex.request().head().path(), "/half-head");
    let (_r, resp) = ex.into_parts();
    resp
      .respond(Response::new(StatusCode::OK).with_body("answered"))
      .await
      .unwrap();
    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
    assert_eq!(ans.body(), b"answered");
    assert!(
      String::from_utf8_lossy(ans.head())
        .to_ascii_lowercase()
        .contains("connection: close")
    );
    caller.finish().await.unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
    assert_eq!(caller.end().await, Ending::Fin);
  }

  // 2. Shutdown while exchange is out: answered whole, then connection closes.
  {
    let (client, server) = link(16_002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"GET /out HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    conn.shutdown();
    let (_r, resp) = ex.into_parts();
    resp
      .respond(Response::new(StatusCode::OK).with_body("whole"))
      .await
      .unwrap();
    assert!(conn.next_request().await.unwrap().is_none());

    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
    assert_eq!(ans.body(), b"whole");
    assert!(
      String::from_utf8_lossy(ans.head())
        .to_ascii_lowercase()
        .contains("connection: close")
    );
    assert_eq!(caller.end().await, Ending::Fin);
  }
}

#[tokio::test(start_paused = true)]
async fn what_goes_out_is_what_was_given() {
  // 1. Odd order, repeated, empty, obs-text (>0x7F), exactly one date, 1000-byte body in 1 write.
  {
    let (client, server) = link(17_001, Plan::new());
    let server_trace = server.trace();
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"GET /exact HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_r, resp) = ex.into_parts();

    let answer = Response::new(StatusCode::OK)
      .with_field("x-z", "last-first")
      .unwrap()
      .with_field("x-rep", "one")
      .unwrap()
      .with_field("x-empty", "")
      .unwrap()
      .with_field("x-rep", "two")
      .unwrap()
      .with_field("x-obs", b"hi-\x80-\xff")
      .unwrap()
      .with_body(vec![b'm'; 1000]);
    resp.respond(answer).await.unwrap();

    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
    assert_eq!(ans.body().len(), 1000);
    let head = ans.head();
    let date_count = head
      .windows(6)
      .filter(|w| w.eq_ignore_ascii_case(b"\r\ndate"))
      .count();
    assert_eq!(date_count, 1, "expected exactly one date header");

    // Verify exact order and byte-for-byte field preservation.
    let expected_subseq: &[&[u8]] = &[
      b"x-z: last-first\r\n",
      b"x-rep: one\r\n",
      b"x-empty: \r\n",
      b"x-rep: two\r\n",
      b"x-obs: hi-\x80-\xff\r\n",
    ];
    let mut cursor = 0usize;
    for needle in expected_subseq {
      let rel = head[cursor..]
        .windows(needle.len())
        .position(|w| w == *needle)
        .unwrap_or_else(|| {
          panic!(
            "missing {:?} in {:?}",
            needle,
            String::from_utf8_lossy(head)
          )
        });
      cursor += rel + needle.len();
    }

    assert_eq!(
      server_trace.writes().len(),
      1,
      "1000-byte answer must leave in one write, got {:?}",
      server_trace.writes()
    );
  }

  // 2. Caller-provided `date` is preserved without adding a second `date`.
  {
    let (client, server) = link(17_002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"GET /date HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_r, resp) = ex.into_parts();
    let answer = Response::new(StatusCode::OK)
      .with_field("date", "Sun, 06 Nov 1994 08:49:37 GMT")
      .unwrap();
    resp.respond(answer).await.unwrap();
    let ans = caller.answer(false).await.unwrap();
    let head = ans.head();
    let date_count = head
      .windows(6)
      .filter(|w| w.eq_ignore_ascii_case(b"\r\ndate"))
      .count();
    assert_eq!(date_count, 1);
    assert!(
      head
        .windows(b"date: Sun, 06 Nov 1994 08:49:37 GMT".len())
        .any(|w| w == b"date: Sun, 06 Nov 1994 08:49:37 GMT")
    );
  }
}

#[tokio::test(start_paused = true)]
async fn what_came_in_is_what_is_seen() {
  // Rows 1 through 6: valid requests without TLS.
  let rows = [
    (
      "origin form",
      "GET /a%2Fb//c?x=1&x=2 HTTP/1.1",
      Some("h:8080"),
      "h:8080",
      "/a%2Fb//c?x=1&x=2",
      Version::Http11,
    ),
    (
      "absolute overrides host",
      "GET http://e.org:81/p?q HTTP/1.1",
      Some("other"),
      "e.org:81",
      "/p?q",
      Version::Http11,
    ),
    (
      "absolute https empty path",
      "GET https://e.org HTTP/1.1",
      Some("e.org"),
      "e.org",
      "/",
      Version::Http11,
    ),
    (
      "absolute bare query",
      "GET http://e.org?q HTTP/1.1",
      Some("e.org"),
      "e.org",
      "/?q",
      Version::Http11,
    ),
    (
      "options asterisk",
      "OPTIONS * HTTP/1.1",
      Some("h"),
      "h",
      "*",
      Version::Http11,
    ),
    (
      "http10 without host",
      "GET / HTTP/1.0",
      None,
      "",
      "/",
      Version::Http10,
    ),
  ];

  for (idx, (label, req_line, host, exp_auth, exp_pq, exp_ver)) in rows.into_iter().enumerate() {
    let (client, server) = link(18_000 + idx as u64, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let wire = match host {
      Some(h) => format!("{req_line}\r\nHost: {h}\r\n\r\n"),
      None => format!("{req_line}\r\n\r\n"),
    };
    caller.send(wire.as_bytes()).await.unwrap();

    let mut ex = conn.next_request().await.expect(label).expect(label);
    assert!(ex.info().tls().is_none());
    let head = ex.request_mut().head();
    assert_eq!(head.scheme(), Scheme::Http, "{label}");
    assert_eq!(head.authority(), exp_auth, "{label}");
    assert_eq!(head.path_and_query(), exp_pq, "{label}");
    assert_eq!(head.version(), exp_ver, "{label}");

    let (_r, resp) = ex.into_parts();
    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    assert_eq!(caller.answer(false).await.unwrap().status(), 200, "{label}");
  }

  // Row 7: 24-letter method -> 501, connection: close, Err(Protocol), None.
  {
    let (client, server) = link(18_099, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"ABCDEFGHIJKLMNOPQRSTUVWX / HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();

    let client_task = tokio::spawn(async move {
      let ans = caller.answer(false).await.expect("501 refusal");
      assert_eq!(ans.status(), 501);
      assert!(
        String::from_utf8_lossy(ans.head())
          .to_ascii_lowercase()
          .contains("connection: close")
      );
      let _ = caller.finish().await;
      assert_eq!(caller.end().await, Ending::Fin);
    });

    let err = conn.next_request().await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol);
    assert!(conn.next_request().await.unwrap().is_none());
    client_task.await.unwrap();
  }
}

#[tokio::test]
async fn an_abort_is_seen_at_once() {
  server_common::run_an_abort_is_seen_at_once::<TokioNet>().await;
}

#[tokio::test(start_paused = true)]
async fn upgrade_switches_or_gives_back() {
  // 1. Early bytes preserved behind 101 + connection: upgrade added automatically.
  {
    let (client, server) = link(19_001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: demo/1\r\n\r\nEARLY")
      .await
      .unwrap();

    let ex = conn.next_request().await.unwrap().unwrap();
    assert_eq!(ex.request().head().protocol(), Some("demo/1"));
    let (_req, resp) = ex.into_parts();
    let up_resp = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let mut upgraded = resp.upgrade(up_resp).await.expect("upgrade ok");

    // Loop sees None after handover.
    assert!(conn.next_request().await.unwrap().is_none());

    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 101);
    assert!(
      String::from_utf8_lossy(ans.head())
        .to_ascii_lowercase()
        .contains("connection: upgrade")
    );

    let mut early = [0u8; 5];
    upgraded.read_exact(&mut early).await.unwrap();
    assert_eq!(&early, b"EARLY");
    upgraded.write_all(b"HELLO").await.unwrap();
    upgraded.flush().await.unwrap();

    let (mut client_end, mut buf) = caller.into_parts();
    while buf.len() < 5 {
      let mut tmp = [0u8; 16];
      let n = client_end.read(&mut tmp).await.unwrap();
      assert!(n > 0);
      buf.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&buf[..5], b"HELLO");
  }

  // 2. No offer -> gives responder back, request can still be answered 200.
  {
    let (client, server) = link(19_002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"GET /plain HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    assert_eq!(ex.request().head().protocol(), None);
    let (_req, resp) = ex.into_parts();
    let up_resp = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let err = resp.upgrade(up_resp).await.unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    let resp = err
      .into_responder()
      .expect("responder returned on no-offer");
    resp
      .respond(Response::new(StatusCode::OK).with_body("still-http"))
      .await
      .unwrap();
    assert_eq!(caller.answer(false).await.unwrap().body(), b"still-http");
  }

  // 3. Unread body -> gives responder back; reading body then lets upgrade succeed.
  {
    let (client, server) = link(19_003, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"POST /up HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: demo/1\r\nContent-Length: 3\r\n\r\nabc")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    let up_resp = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let err = resp.upgrade(up_resp).await.unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    let resp = err
      .into_responder()
      .expect("responder returned on unread body");

    assert_eq!(req.into_body().collect(64).await.unwrap(), b"abc");
    let up_resp = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let _upgraded = resp
      .upgrade(up_resp)
      .await
      .expect("upgrade succeeds after body");
    assert_eq!(caller.answer(false).await.unwrap().status(), 101);
  }

  // 4. `inform(103)` before upgrade + `Connection: close` refusing upgrade while returning responder.
  {
    let (client, server) = link(19_004, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"GET /close-up HTTP/1.1\r\nHost: h\r\nConnection: close, Upgrade\r\nUpgrade: demo/1\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, mut resp) = ex.into_parts();
    let mut f = Fields::new();
    f.append("link", "</x>; rel=preload").unwrap();
    resp.inform(StatusCode::EARLY_HINTS, &f).await.unwrap();
    let up_resp = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let err = resp.upgrade(up_resp).await.unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    let resp = err.into_responder().expect("responder returned");
    resp
      .respond(Response::new(StatusCode::OK).with_body("ok"))
      .await
      .unwrap();
    assert_eq!(caller.answer(false).await.unwrap().status(), 103);
    assert_eq!(caller.answer(false).await.unwrap().status(), 200);
  }

  // 5. A 100 that is owed (`Expect: 100-continue` + `Upgrade`): sends 100 then 101.
  {
    let (client, server) = link(19_005, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(
        b"POST /up100 HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: demo/1\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n",
      )
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    let up_resp = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let _upgraded = resp.upgrade(up_resp).await.expect("100 + 101 upgrade");
    let a100 = caller.answer(false).await.unwrap();
    assert_eq!(a100.status(), 100);
    let a101 = caller.answer(false).await.unwrap();
    assert_eq!(a101.status(), 101);
  }

  // 6. Status 200 passed to `upgrade`: `InvalidMessage`, gives responder back.
  {
    let (client, server) = link(19_006, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"GET /200 HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: demo/1\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    let bad = Response::new(StatusCode::OK)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let err = resp.upgrade(bad).await.unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    let resp = err.into_responder().expect("responder returned on 200");
    resp
      .respond(Response::new(StatusCode::OK).with_body("recovered"))
      .await
      .unwrap();
    assert_eq!(caller.answer(false).await.unwrap().body(), b"recovered");
  }

  // 7. Upgrade future dropped BEFORE 101 queued -> 500 + close;
  //    dropped AFTER 101 queued (while pending on tiny buffer) -> socket closes.
  {
    let (client, server) = link(19_007, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(
        b"GET /drop-before HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: demo/1\r\n\r\n",
      )
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    let up = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let fut = resp.upgrade(up);
    drop(fut);
    let loop_task = tokio::spawn(async move {
      assert!(conn.next_request().await.unwrap().is_none());
    });
    assert_eq!(caller.answer(false).await.unwrap().status(), 500);
    caller.finish().await.unwrap();
    assert_eq!(caller.end().await, Ending::Fin);
    loop_task.await.unwrap();
  }
  {
    let (client, server) = link(19_008, Plan::new().with_buffer(8));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let client_task = tokio::spawn(async move {
      caller
        .send(
          b"GET /drop-after HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: demo/1\r\n\r\n",
        )
        .await
        .unwrap();
      assert!(caller.answer(false).await.is_none());
    });
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    let up = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    {
      let fut = pin!(resp.upgrade(up));
      assert!(poll_n_times(fut, 1).await.is_err());
    }
    // Dropped after 101 was queued -> socket closes immediately with incomplete 101.
    assert!(conn.next_request().await.unwrap().is_none());
    client_task.await.unwrap();
  }

  // 8. Socket fails while 101 waits -> no responder comes back (`into_responder().is_none()`).
  {
    let (client, server) = link(
      19_009,
      Plan::new().with_buffer(8).with_reset(Side::Right, 10),
    );
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let client_task = tokio::spawn(async move {
      caller
        .send(
          b"GET /fail-101 HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: demo/1\r\n\r\n",
        )
        .await
        .unwrap();
      assert!(caller.answer(false).await.is_none());
    });
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    let up = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let err = resp.upgrade(up).await.unwrap_err();
    assert!(
      err.into_responder().is_none(),
      "no responder may come back once 101 failed mid-write"
    );
    assert!(conn.next_request().await.unwrap().is_none());
    client_task.await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn drive_with_finishes_what_was_left() {
  let (client, server) = link(20_001, Plan::new().with_buffer(4096));
  let mut caller = Caller::new(client);
  let options =
    ServerOptions::new().with_timeouts(Timeouts::server().with_idle(Some(Duration::from_secs(2))));
  let mut conn = boxed_server(server, &options);
  let t0 = TokioInstant::now();

  let client_task = tokio::spawn(async move {
    let mut req1 = b"POST /dw1 HTTP/1.1\r\nHost: h\r\nContent-Length: 10000\r\n\r\n".to_vec();
    req1.extend(std::iter::repeat_n(b'd', 10_000));
    caller.send(&req1).await.unwrap();

    let ans1 = caller
      .answer(false)
      .await
      .expect("answer 1 during drive_with");
    let got_ans1_at = TokioInstant::now() - t0;
    assert_eq!(ans1.status(), 200);
    assert_eq!(ans1.body().len(), 32_768);
    // Finished immediately without waiting for the 10-second work!
    assert!(
      got_ans1_at < Duration::from_secs(1),
      "answer 1 must not wait for 10s handler work (took {got_ans1_at:?})"
    );

    // Send request 2 AFTER the 2-second idle timeout has passed while the
    // handler is still working inside `drive_with`.
    tokio::time::sleep(Duration::from_secs(3)).await;
    caller
      .send(b"GET /dw2 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ans2 = caller.answer(false).await.expect("answer 2 after 10s work");
    assert_eq!(ans2.status(), 200);
    assert_eq!(ans2.body(), b"after-idle");
    caller.finish().await.unwrap();
    assert_eq!(caller.end().await, Ending::Fin);
  });

  let ex1 = conn.next_request().await.unwrap().unwrap();
  let (req1, resp1) = ex1.into_parts();

  conn
    .drive_with(async move {
      {
        let fut = pin!(resp1.respond(Response::new(StatusCode::OK).with_body(vec![b'x'; 32_768])));
        let _ = poll_n_times(fut, 1).await;
      }
      drop(req1);
      // Work for 10 seconds (> 2s idle timeout!).
      tokio::time::sleep(Duration::from_secs(10)).await;
    })
    .await;

  // Request 2 arrived during `drive_with` and must be returned even though 10s > 2s idle!
  let ex2 = conn
    .next_request()
    .await
    .expect("next_request must read waiting request before checking idle")
    .expect("request 2");
  assert_eq!(ex2.request().head().path(), "/dw2");
  let (_r2, resp2) = ex2.into_parts();
  resp2
    .respond(Response::new(StatusCode::OK).with_body("after-idle"))
    .await
    .unwrap();
  assert!(conn.next_request().await.unwrap().is_none());
  client_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn nobody_is_polled_in_vain() {
  // 1. A GET in one task: `next_request` twice (Pending + Ready), `respond` once.
  {
    let (client, server) = link(21_001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let next_polls = Arc::new(AtomicUsize::new(0));
    let respond_polls = Arc::new(AtomicUsize::new(0));
    let np = Arc::clone(&next_polls);
    let rp = Arc::clone(&respond_polls);

    let server_task = tokio::spawn(async move {
      let next_fut = pin!(conn.next_request());
      let ex = PollCounter {
        inner: next_fut,
        polls: np,
      }
      .await
      .unwrap()
      .unwrap();
      let (_req, resp) = ex.into_parts();
      let resp_fut = pin!(resp.respond(Response::new(StatusCode::OK).with_body("ok")));
      PollCounter {
        inner: resp_fut,
        polls: rp,
      }
      .await
      .unwrap();
    });

    // Let `next_request` poll once and park.
    tokio::task::yield_now().await;
    caller
      .send(b"GET /once HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
    server_task.await.unwrap();

    assert_eq!(
      next_polls.load(Ordering::SeqCst),
      2,
      "next_request polled twice"
    );
    assert_eq!(
      respond_polls.load(Ordering::SeqCst),
      1,
      "respond polled once"
    );
  }

  // 2. An echo on two tasks: a writer waiting on the application is not polled
  //    for the reader's pieces.
  {
    let (client, server) = link(21_002, Plan::new().with_buffer(128));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(b"POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 400\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();

    // Writer starts response, then waits on application work (not parked on the
    // socket) while the reader reads 10 separate body pieces.
    let writer_polls = Arc::new(AtomicUsize::new(0));
    let wp = Arc::clone(&writer_polls);
    let gate_open = Arc::new(AtomicBool::new(false));
    let gate_waker = Arc::new(std::sync::Mutex::new(None::<Waker>));
    let gate_open_w = Arc::clone(&gate_open);
    let gate_waker_w = Arc::clone(&gate_waker);
    let writer_task = tokio::spawn(async move {
      let mut w = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Unknown,
        )
        .await
        .unwrap();
      {
        let app_wait = pin!(poll_fn(|cx| {
          if gate_open_w.load(Ordering::SeqCst) {
            Poll::Ready(())
          } else {
            *gate_waker_w.lock().unwrap() = Some(cx.waker().clone());
            if gate_open_w.load(Ordering::SeqCst) {
              Poll::Ready(())
            } else {
              Poll::Pending
            }
          }
        }));
        PollCounter {
          inner: app_wait,
          polls: wp,
        }
        .await;
      }
      w.send(b"tail".to_vec()).await.unwrap();
      w.finish(None).await.unwrap();
    });

    let reader_task = tokio::spawn(async move {
      let mut body = req.into_body();
      let mut total = 0usize;
      while let Some(piece) = body.data().await {
        total += piece.unwrap().len();
      }
      assert_eq!(total, 400);
    });

    // Let writer park on its application gate.
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let polls_before_reads = writer_polls.load(Ordering::SeqCst);

    // Send 10 separate body pieces for the reader to read while writer waits on app work.
    for _ in 0..10 {
      caller.send(&[b'r'; 40]).await.unwrap();
      tokio::task::yield_now().await;
      tokio::task::yield_now().await;
    }

    let polls_after_reads = writer_polls.load(Ordering::SeqCst);
    assert_eq!(
      polls_after_reads, polls_before_reads,
      "writer waiting on application work must not be polled for reader pieces"
    );

    // Release the writer and verify response completes cleanly.
    gate_open.store(true, Ordering::SeqCst);
    if let Some(w) = gate_waker.lock().unwrap().take() {
      w.wake();
    }
    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
    assert_eq!(ans.body(), b"tail");
    reader_task.await.unwrap();
    writer_task.await.unwrap();
    caller.finish().await.unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
  }
}

/// Custom stream whose `poll_close` stays `Pending` forever, or whose
/// `poll_write` stops accepting bytes once `block_writes` is armed.
struct StalledStream {
  input: Vec<u8>,
  pos: usize,
  block_writes: bool,
  block_close: bool,
}

impl AsyncRead for StalledStream {
  fn poll_read(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<std::io::Result<usize>> {
    if self.pos < self.input.len() {
      let n = (self.input.len() - self.pos).min(buf.len());
      buf[..n].copy_from_slice(&self.input[self.pos..self.pos + n]);
      self.pos += n;
      Poll::Ready(Ok(n))
    } else {
      Poll::Pending
    }
  }
}

impl AsyncWrite for StalledStream {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    if self.block_writes {
      Poll::Pending
    } else {
      Poll::Ready(Ok(buf.len()))
    }
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    if self.block_writes {
      Poll::Pending
    } else {
      Poll::Ready(Ok(()))
    }
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    if self.block_close {
      Poll::Pending
    } else {
      Poll::Ready(Ok(()))
    }
  }
}

/// In-place handler tests (no task polling the loop) with a 16 KiB socket buffer:
/// verifies that a single fan-out waker wakes the active party for both
/// read-and-write echo and draining while responding.
#[tokio::test(start_paused = true)]
async fn in_place_handlers_finish_at_zero_ms() {
  // (a) Caller sends 40 KiB of an 80 KiB body, waits for its echo, then sends the rest;
  //     handler runs `while let Some(p) = body.data().await { w.send(p).await }` in place.
  {
    let t0 = TokioInstant::now();
    let (client, server) = link(23_001, Plan::new().with_buffer(16 * 1024));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let payload = make_payload(23_001, 80 * 1024);
    let half = 40 * 1024;
    let expected = payload.clone();

    let client_task = tokio::spawn(async move {
      let head = format!(
        "POST /echo-in-place HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n",
        payload.len()
      );
      caller.send(head.as_bytes()).await.unwrap();
      let (first_half, second_half) = payload.split_at(half);
      let mut sent = 0usize;
      let mut sent2 = 0usize;
      let mut received = Vec::new();
      let mut header_done = false;
      let mut raw = Vec::new();
      let mut rbuf = vec![0u8; 4096];
      let mut chunk_rem = 0usize;
      let mut need_chunk_crlf = false;
      let mut parse_pos = 0usize;

      // Helper to drain decoded chunked payload bytes from `raw[parse_pos..]`.
      let decode_chunks = |raw: &[u8],
                           parse_pos: &mut usize,
                           header_done: &mut bool,
                           chunk_rem: &mut usize,
                           need_chunk_crlf: &mut bool,
                           received: &mut Vec<u8>| {
        if !*header_done && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
          *header_done = true;
          *parse_pos = pos + 4;
        }
        if !*header_done {
          return;
        }
        loop {
          if *chunk_rem > 0 {
            let avail = raw.len().saturating_sub(*parse_pos);
            let take = avail.min(*chunk_rem);
            if take == 0 {
              break;
            }
            received.extend_from_slice(&raw[*parse_pos..*parse_pos + take]);
            *parse_pos += take;
            *chunk_rem -= take;
            if *chunk_rem == 0 {
              *need_chunk_crlf = true;
            }
          } else if *need_chunk_crlf {
            if raw.len().saturating_sub(*parse_pos) < 2 {
              break;
            }
            assert_eq!(&raw[*parse_pos..*parse_pos + 2], b"\r\n");
            *parse_pos += 2;
            *need_chunk_crlf = false;
          } else {
            let rest = &raw[*parse_pos..];
            let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
              break;
            };
            let sz_str = std::str::from_utf8(&rest[..crlf]).unwrap().trim();
            let sz = usize::from_str_radix(sz_str, 16).unwrap();
            *parse_pos += crlf + 2;
            if sz == 0 {
              break;
            }
            *chunk_rem = sz;
          }
        }
      };

      // Stage 1: send first 40 KiB, wait until all 40 KiB of its echo come back.
      poll_fn(|cx| {
        loop {
          let mut progressed = false;
          if sent < first_half.len()
            && let Poll::Ready(res) = Pin::new(caller.end_mut()).poll_write(cx, &first_half[sent..])
          {
            let n = res.unwrap();
            assert!(n > 0);
            sent += n;
            progressed = true;
          }
          if let Poll::Ready(res) = Pin::new(caller.end_mut()).poll_read(cx, &mut rbuf) {
            let n = res.unwrap();
            assert!(n > 0);
            raw.extend_from_slice(&rbuf[..n]);
            decode_chunks(
              &raw,
              &mut parse_pos,
              &mut header_done,
              &mut chunk_rem,
              &mut need_chunk_crlf,
              &mut received,
            );
            progressed = true;
          }
          if received.len() >= half {
            return Poll::Ready(());
          }
          if !progressed {
            return Poll::Pending;
          }
        }
      })
      .await;
      assert_eq!(sent, first_half.len());
      assert_eq!(&received[..half], &expected[..half]);

      // Stage 2: send remaining 40 KiB and read the rest of the chunked echo,
      // including the terminating `0\r\n\r\n` chunk.
      let mut got_zero_chunk = false;
      poll_fn(|cx| {
        loop {
          let mut progressed = false;
          if sent2 < second_half.len()
            && let Poll::Ready(res) =
              Pin::new(caller.end_mut()).poll_write(cx, &second_half[sent2..])
          {
            let n = res.unwrap();
            assert!(n > 0);
            sent2 += n;
            progressed = true;
          }
          if let Poll::Ready(res) = Pin::new(caller.end_mut()).poll_read(cx, &mut rbuf) {
            let n = res.unwrap();
            assert!(n > 0);
            raw.extend_from_slice(&rbuf[..n]);
            decode_chunks(
              &raw,
              &mut parse_pos,
              &mut header_done,
              &mut chunk_rem,
              &mut need_chunk_crlf,
              &mut received,
            );
            if received.len() == expected.len() && raw[parse_pos..].starts_with(b"\r\n") {
              got_zero_chunk = true;
            }
            progressed = true;
          }
          if sent2 == second_half.len() && got_zero_chunk {
            return Poll::Ready(());
          }
          if !progressed {
            return Poll::Pending;
          }
        }
      })
      .await;
      assert_eq!(received, expected);
      caller.finish().await.unwrap();
    });

    // Handler runs in place: nobody polls `conn.next_request()` until the exchange finishes.
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    let mut body = req.into_body();
    let mut w = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();
    while let Some(p) = body.data().await {
      w.send(p.unwrap()).await.unwrap();
    }
    w.finish(None).await.unwrap();
    client_task.await.unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
    assert_eq!(
      TokioInstant::now() - t0,
      Duration::ZERO,
      "in-place echo must finish at 0 ms without waiting for a timer"
    );
  }

  // (b) `a_client_that_sends_first` in place: `drop(request); resp.respond(200_000 bytes).await`
  //     with a 60_000-byte unread body and 16 KiB buffer, no loop polling concurrently.
  {
    let t0 = TokioInstant::now();
    let (client, server) = link(23_002, Plan::new().with_buffer(16 * 1024));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let client_task = tokio::spawn(async move {
      let mut req =
        b"POST /drain-in-place HTTP/1.1\r\nHost: h\r\nContent-Length: 60000\r\n\r\n".to_vec();
      req.extend(std::iter::repeat_n(b'u', 60_000));
      caller.send(&req).await.unwrap();
      let ans = caller.answer(false).await.unwrap();
      assert_eq!(ans.status(), 200);
      assert_eq!(ans.body().len(), 200_000);
      caller.finish().await.unwrap();
      assert_eq!(caller.end().await, Ending::Fin);
    });

    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    drop(req);
    resp
      .respond(Response::new(StatusCode::OK).with_body(vec![b'a'; 200_000]))
      .await
      .unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
    client_task.await.unwrap();
    assert_eq!(
      TokioInstant::now() - t0,
      Duration::ZERO,
      "in-place drain+respond must finish at 0 ms without waiting for a timer"
    );
  }
}

/// When `lent > 0` remains in the window, a writer send fails on reset, and the
/// loop closes the connection, the reader's next `read(&mut [0xAA; 1024])` must
/// return `Err(Closed)` rather than `Ok(900)` leaving the caller's buffer untouched.
#[tokio::test(start_paused = true)]
async fn read_after_failed_close_does_not_return_unwritten_lent_bytes() {
  let (client, server) = link(
    23_003,
    Plan::new().with_buffer(4096).with_reset(Side::Right, 10),
  );
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  let mut req_wire = b"POST /partial HTTP/1.1\r\nHost: h\r\nContent-Length: 1000\r\n\r\n".to_vec();
  req_wire.extend(std::iter::repeat_n(b'b', 1000));
  caller.send(&req_wire).await.unwrap();

  let ex = conn.next_request().await.unwrap().unwrap();
  let (req, resp) = ex.into_parts();
  let mut body = req.into_body();

  // Read 100 bytes directly from the 1000-byte window so `lent == 900`.
  let mut first = [0u8; 100];
  let n = body.read(&mut first).await.unwrap();
  assert_eq!(n, 100);
  assert!(first.iter().all(|&b| b == b'b'));

  // Writer fails on the reset after 10 outbound bytes; loop closes the stream.
  let werr = resp
    .respond(Response::new(StatusCode::OK).with_body("payload-past-reset"))
    .await
    .unwrap_err();
  assert_eq!(werr.kind(), ErrorKind::Closed);
  let lerr = conn.next_request().await.unwrap_err();
  assert_eq!(lerr.kind(), ErrorKind::Closed);

  // Reader must get `Err(Closed)` and never `Ok(900)` over an untouched buffer.
  let mut buf = [0xAAu8; 1024];
  let rerr = body.read(&mut buf).await.unwrap_err();
  assert_eq!(rerr.kind(), ErrorKind::Closed);
  assert!(buf.iter().all(|&b| b == 0xAA));
}

/// Both `Close::Now` `poll_shutdown` and an upgrade `101` flush are bounded by
/// the `write` timeout (30,000 ms).
#[tokio::test(start_paused = true)]
async fn close_now_and_upgrade_101_respect_write_timeout() {
  // (a) `poll_close` stays `Pending` forever -> `next_request()` ends at 30,000 ms.
  {
    let stream = StalledStream {
      input: b"GET /close-stall HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n".to_vec(),
      pos: 0,
      block_writes: false,
      block_close: true,
    };
    let mut conn = ServerConnection::<TokioNet>::new(
      NetStream::boxed(stream, ConnectInfo::new(None)),
      &ServerOptions::new(),
    );
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    resp
      .respond(Response::new(StatusCode::OK).with_body("bye"))
      .await
      .unwrap();
    let t0 = TokioInstant::now();
    let err = conn.next_request().await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(30_000));
    assert!(conn.next_request().await.unwrap().is_none());
  }

  // (b) Stream accepts no writes after the upgrade head -> `upgrade()` ends at 30,000 ms.
  {
    let stream = StalledStream {
      input: b"GET /up HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: demo/1\r\n\r\n"
        .to_vec(),
      pos: 0,
      block_writes: true,
      block_close: false,
    };
    let mut conn = ServerConnection::<TokioNet>::new(
      NetStream::boxed(stream, ConnectInfo::new(None)),
      &ServerOptions::new(),
    );
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    let up = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "demo/1")
      .unwrap()
      .map_body(|_| ());
    let t0 = TokioInstant::now();
    let err = resp.upgrade(up).await.unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Write));
    assert!(err.into_responder().is_none());
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(30_000));
    assert!(conn.next_request().await.unwrap().is_none());
  }
}

/// A small `max_head_bytes` refuses oversized heads immediately at 0 ms with
/// `431` (or `414` before the request line ends) rather than waiting for the
/// 30 s `request_head` timeout.
#[tokio::test(start_paused = true)]
async fn small_max_head_bytes_refuses_at_zero_ms() {
  let options = ServerOptions::new().with_limits(Limits::server().with_max_head_bytes(1024));

  // (a) 2 KiB header field -> 431 at 0 ms.
  {
    let t0 = TokioInstant::now();
    let (client, server) = link(23_004, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &options);

    let mut req = b"GET / HTTP/1.1\r\nHost: h\r\nX-Big: ".to_vec();
    req.extend(std::iter::repeat_n(b'a', 2048));
    req.extend_from_slice(b"\r\n\r\n");
    caller.send(&req).await.unwrap();

    let server_task = tokio::spawn(async move {
      let err = conn.next_request().await.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Refused(Limit::Head));
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let ans = caller.answer(false).await.expect("431 refusal");
    assert_eq!(ans.status(), 431);
    assert_eq!(TokioInstant::now() - t0, Duration::ZERO);
    caller.finish().await.unwrap();
    server_task.await.unwrap();
  }

  // (b) 2 KiB request line without CRLF -> 414 at 0 ms.
  {
    let t0 = TokioInstant::now();
    let (client, server) = link(23_005, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &options);

    let mut req = b"GET /".to_vec();
    req.extend(std::iter::repeat_n(b'p', 2048));
    caller.send(&req).await.unwrap();

    let server_task = tokio::spawn(async move {
      let err = conn.next_request().await.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Refused(Limit::Head));
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let ans = caller.answer(false).await.expect("414 refusal");
    assert_eq!(ans.status(), 414);
    assert_eq!(TokioInstant::now() - t0, Duration::ZERO);
    caller.finish().await.unwrap();
    server_task.await.unwrap();
  }
}

/// `peer_closed` still registers and hears EOF while `lent > 0`, and chunked
/// trailers survive when the loop immediately parses the next pipelined head.
#[tokio::test(start_paused = true)]
async fn peer_closed_with_lent_bytes_and_pipelined_trailers() {
  // 100 bytes read from 1000-byte window (`lent == 900`), then peer closes;
  // `peer_closed()` must still register on the socket and hear EOF at once.
  {
    let (client, server) = link(23_006, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let mut req = b"POST /eof-lent HTTP/1.1\r\nHost: h\r\nContent-Length: 2000\r\n\r\n".to_vec();
    req.extend(std::iter::repeat_n(b'x', 1000));
    caller.send(&req).await.unwrap();

    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, mut resp) = ex.into_parts();
    let mut body = req.into_body();
    let mut first = [0u8; 100];
    assert_eq!(body.read(&mut first).await.unwrap(), 100);

    // Poll `peer_closed()` while `lent == 900`, then have the peer send EOF.
    let pc_task = tokio::spawn(async move {
      resp.peer_closed().await;
      let _ = resp.respond(Response::new(StatusCode::OK)).await;
    });
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    caller.finish().await.unwrap();

    pc_task.await.unwrap();
    let _ = body.collect(4096).await;
    let _ = conn.next_request().await;
  }

  // Chunked request with trailers immediately followed by a pipelined GET;
  // trailers are taken atomically with `BodyEnd` so the loop taking request 2
  // cannot clear them.
  {
    let (client, server) = link(23_007, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let mut wire = format_chunked_request("/t1", b"hello", 5, &[("x-sum", b"42")]);
    wire.extend_from_slice(b"GET /t2 HTTP/1.1\r\nHost: h\r\n\r\n");
    caller.send(&wire).await.unwrap();
    caller.finish().await.unwrap();

    let ex1 = conn.next_request().await.unwrap().unwrap();
    let (req1, resp1) = ex1.into_parts();
    let mut body1 = req1.into_body();
    // Answer exchange 1 first while reader has begun so turn returns the instant `BodyEnd` fires.
    let mut first = [0u8; 5];
    assert_eq!(body1.read(&mut first).await.unwrap(), 5);
    assert_eq!(&first, b"hello");

    let writer_task = tokio::spawn(async move {
      resp1
        .respond(Response::new(StatusCode::OK).with_body("1"))
        .await
        .unwrap();
    });
    let loop_task = tokio::spawn(async move {
      let ex2 = conn.next_request().await.unwrap().expect("pipelined req2");
      assert_eq!(ex2.request().head().path(), "/t2");
      let (_r2, resp2) = ex2.into_parts();
      resp2
        .respond(Response::new(StatusCode::OK).with_body("2"))
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());
    });

    // Final read triggers `BodyEnd` -> turn returns -> loop can immediately take `/t2`.
    let mut end_buf = [0u8; 8];
    assert_eq!(body1.read(&mut end_buf).await.unwrap(), 0);
    let tr = body1
      .trailers()
      .expect("trailers must be captured atomically with BodyEnd");
    assert_eq!(tr.get("x-sum"), Some(b"42".as_slice()));

    writer_task.await.unwrap();
    loop_task.await.unwrap();
    assert_eq!(caller.answer(false).await.unwrap().body(), b"1");
    assert_eq!(caller.answer(false).await.unwrap().body(), b"2");
  }
}

/// A body is whole in the poll that has read its end, whichever round of that poll it was. By the
/// next poll the turn can belong to the next request, whose reader waits in the same place.
#[tokio::test(start_paused = true)]
async fn body_that_ends_in_the_last_round_is_whole_and_strands_no_other_reader() {
  // A trailer takes one round of a poll, so one of these bodies ends in the last one.
  for trailers in 0..=40u64 {
    let (client, server) = link(23_100 + trailers, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let mut wire =
      b"POST /1 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n"
        .to_vec();
    for _ in 0..trailers {
      wire.extend_from_slice(b"t: 1\r\n");
    }
    wire.extend_from_slice(b"\r\nPOST /2 HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n");
    caller.send(&wire).await.unwrap();

    let (request, responder) = conn.next_request().await.unwrap().unwrap().into_parts();
    let mut first = request.into_body();
    let mut into = [0; 8];
    assert_eq!(first.read(&mut into).await.unwrap(), 5);
    // The answer is whole before the body is, so the end of the body gives the turn back.
    responder
      .respond(Response::new(StatusCode::OK))
      .await
      .unwrap();

    let woken = Arc::new(Woken::default());
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(Waker::noop());
    let mut next = pin!(conn.next_request());
    let (mut end, mut second) = (None, None);
    for _ in 0..8 {
      if end.is_none()
        && let Poll::Ready(read) = first.poll_read(&mut cx, &mut into)
      {
        end = Some(read);
      }
      // The loop takes the next request as soon as it can, and its body is read at once.
      if second.is_none()
        && let Poll::Ready(exchange) = next.as_mut().poll(&mut cx)
      {
        let (request, responder) = exchange.unwrap().unwrap().into_parts();
        let mut body = request.into_body();
        let read = body.poll_read(&mut Context::from_waker(&waker), &mut into);
        assert!(read.is_pending());
        second = Some((body, responder));
      }
    }
    assert!(
      matches!(end, Some(Ok(0))),
      "the first body came whole with {trailers} trailers, and its reader got {end:?}"
    );

    let (mut body, _responder) = second.expect("the second request");
    let before = woken.count();
    caller.send(b"pong").await.unwrap();
    assert!(
      woken.count() > before,
      "the second body came, and its reader was not told ({trailers} trailers)"
    );
    let read = body.poll_read(&mut Context::from_waker(&waker), &mut into);
    assert!(matches!(read, Poll::Ready(Ok(4))), "{read:?}");
    assert_eq!(&into[..4], b"pong");
  }
}

/// What a [`PanicsInDrop`] does with a write.
#[derive(Clone, Copy)]
enum Writes {
  Taken,
  Blocked,
  Failed,
}

/// A transport that gives out `input`, then nothing more, and panics when it is dropped.
struct PanicsInDrop {
  input: &'static [u8],
  writes: Arc<std::sync::Mutex<Writes>>,
}

impl Drop for PanicsInDrop {
  fn drop(&mut self) {
    if !thread::panicking() {
      panic!("injected panic in the transport's drop");
    }
  }
}

impl AsyncRead for PanicsInDrop {
  fn poll_read(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<std::io::Result<usize>> {
    if self.input.is_empty() {
      return Poll::Pending;
    }
    let input = self.input;
    let (now, later) = input.split_at(input.len().min(buf.len()));
    buf[..now.len()].copy_from_slice(now);
    self.input = later;
    Poll::Ready(Ok(now.len()))
  }
}

impl AsyncWrite for PanicsInDrop {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    match *self.writes.lock().unwrap() {
      Writes::Taken => Poll::Ready(Ok(buf.len())),
      Writes::Blocked => Poll::Pending,
      Writes::Failed => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
    }
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

/// A connection over a [`PanicsInDrop`] whose first answer has begun, with that request's body.
async fn half_answered(
  input: &'static [u8],
) -> (
  ServerConnection<TokioNet>,
  Body,
  BodyWriter<TokioNet>,
  Arc<std::sync::Mutex<Writes>>,
) {
  let writes = Arc::new(std::sync::Mutex::new(Writes::Taken));
  let stream = PanicsInDrop {
    input,
    writes: Arc::clone(&writes),
  };
  let mut conn = ServerConnection::<TokioNet>::new(
    NetStream::boxed(stream, ConnectInfo::new(None)),
    &ServerOptions::new(),
  );
  let (request, responder) = conn.next_request().await.unwrap().unwrap().into_parts();
  let writer = responder
    .start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Exact(8),
    )
    .await
    .unwrap();
  (conn, request.into_body(), writer, writes)
}

/// A writer that is dropped before its end ends the connection. The loop that waits for it has to
/// hear of this, even if the transport panics while it is dropped.
#[tokio::test(start_paused = true)]
async fn unfinished_writer_wakes_the_loop_though_the_transport_panics_in_its_drop() {
  let (mut conn, _body, writer, _writes) =
    half_answered(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await;
  let woken = Arc::new(Woken::default());
  let waker = Waker::from(Arc::clone(&woken));
  let mut next = pin!(conn.next_request());
  let waits = next.as_mut().poll(&mut Context::from_waker(&waker));
  assert!(waits.is_pending());

  let before = woken.count();
  let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(writer)));
  assert!(dropped.is_err(), "an unfinished writer drops the transport");
  assert!(
    woken.count() > before,
    "the connection is over, and the loop was not told"
  );
  let over = next.as_mut().poll(&mut Context::from_waker(&waker));
  assert!(over.is_ready());
}

/// The same when the loop is the one that drops the transport, and a reader waits.
#[tokio::test(start_paused = true)]
async fn failed_write_wakes_the_reader_though_the_transport_panics_in_its_drop() {
  let (mut conn, mut body, mut writer, writes) =
    half_answered(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n").await;
  // These octets have to wait, so that it is the loop whose write fails.
  *writes.lock().unwrap() = Writes::Blocked;
  writer.send(vec![b'z'; 8]).await.unwrap();

  let woken = Arc::new(Woken::default());
  let waker = Waker::from(Arc::clone(&woken));
  let mut into = [0; 8];
  let waits = body.poll_read(&mut Context::from_waker(&waker), &mut into);
  assert!(waits.is_pending());

  *writes.lock().unwrap() = Writes::Failed;
  let before = woken.count();
  let mut next = pin!(conn.next_request());
  let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    next
      .as_mut()
      .poll(&mut Context::from_waker(Waker::noop()))
      .is_ready()
  }));
  assert!(polled.is_err(), "the loop drops the transport in this poll");
  assert!(
    woken.count() > before,
    "the body has failed, and its reader was not told"
  );
  let failed = body.poll_read(&mut Context::from_waker(&waker), &mut into);
  assert!(matches!(failed, Poll::Ready(Err(_))), "{failed:?}");
}

/// `BodyWriter::send` over a stream that accepts small writes (forcing >32 pump
/// rounds in one `send`) propagates `wake_self` and finishes writing all bytes
/// without stranding.
#[tokio::test(start_paused = true)]
async fn body_writer_send_propagates_wake_self_past_round_budget() {
  struct TinyWriteStream {
    input: Vec<u8>,
    pos: usize,
    written: Arc<AtomicUsize>,
  }

  impl AsyncRead for TinyWriteStream {
    fn poll_read(
      mut self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
      if self.pos < self.input.len() {
        let n = (self.input.len() - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.input[self.pos..self.pos + n]);
        self.pos += n;
        Poll::Ready(Ok(n))
      } else {
        Poll::Ready(Ok(0))
      }
    }
  }

  impl AsyncWrite for TinyWriteStream {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
      let n = buf.len().min(64);
      self.written.fetch_add(n, Ordering::SeqCst);
      Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  let written = Arc::new(AtomicUsize::new(0));
  let stream = TinyWriteStream {
    input: b"GET /rounds HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n".to_vec(),
    pos: 0,
    written: Arc::clone(&written),
  };
  let mut conn = ServerConnection::<TokioNet>::new(
    NetStream::boxed(stream, ConnectInfo::new(None)),
    &ServerOptions::new(),
  );
  let ex = conn.next_request().await.unwrap().unwrap();
  let (_req, resp) = ex.into_parts();
  let mut w = resp
    .start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Exact(8192),
    )
    .await
    .unwrap();
  let before = written.load(Ordering::SeqCst);
  // 8192 bytes / 64 bytes per write = 128 writes > MAX_ROUNDS (32):
  // `send` hits the round budget and must stay Pending with `wake_self = true`
  // until flushed rather than returning early with unwritten bytes stranded.
  w.send(vec![b'z'; 8192]).await.unwrap();
  assert!(
    written.load(Ordering::SeqCst) - before >= 8192,
    "BodyWriter::send must not leave bytes stranded after MAX_ROUNDS"
  );
  w.finish(None).await.unwrap();
  assert!(conn.next_request().await.unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn dropped_without_a_runtime() {
  // 1. Drop body, responder, and connection on a plain thread.
  {
    let (client, server) = link(22_001, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"POST /d1 HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\n\r\nhello")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();

    thread::spawn(move || {
      drop(req);
      drop(resp);
      drop(conn);
    })
    .join()
    .expect("dropping body, responder, and connection on a plain thread must not panic");
  }

  // 2. Drop body, body writer, and connection on a plain thread.
  {
    let (client, server) = link(22_002, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    caller
      .send(b"POST /d2 HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\n\r\nhello")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    let writer = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Exact(200),
      )
      .await
      .unwrap();

    thread::spawn(move || {
      drop(req);
      drop(writer);
      drop(conn);
    })
    .join()
    .expect("dropping body, writer, and connection on a plain thread must not panic");
  }
}

#[tokio::test]
async fn against_hyper() {
  server_common::run_against_hyper::<TokioNet>().await;
}

/// A counted streamed server response ends at its last byte without polling the source again,
/// marks the source complete once, and returns the connection turn so the next request is read
/// immediately under both default and zero `send_high_water`.
#[tokio::test(start_paused = true)]
async fn server_streamed_counted_finishes_at_last_byte_without_reasking() {
  use std::collections::VecDeque;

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
        None => panic!("counted server response source must not be asked again"),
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

  for (idx, high_water) in [0usize, 64 * 1024].into_iter().enumerate() {
    let (client, server) = link(23_000 + idx as u64, Plan::new());
    let mut caller = Caller::new(client);
    let opts = ServerOptions::new().with_limits(Limits::server().with_send_high_water(high_water));
    let mut conn = boxed_server(server, &opts);

    let c1 = Arc::new(AtomicUsize::new(0));
    let a1 = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::new(AtomicUsize::new(0));
    let a2 = Arc::new(AtomicUsize::new(0));
    let c1_s = Arc::clone(&c1);
    let a1_s = Arc::clone(&a1);
    let c2_s = Arc::clone(&c2);
    let a2_s = Arc::clone(&a2);

    let srv = tokio::spawn(async move {
      // Request 1: Exact(5) streamed response in two pieces.
      let ex1 = conn.next_request().await.unwrap().unwrap();
      let (_, resp1) = ex1.into_parts();
      let src1 = PanicAfterLastSource {
        chunks: vec![
          Bytes::copy_from_slice(b"he"),
          Bytes::copy_from_slice(b"llo"),
        ]
        .into(),
        length: BodyLength::Exact(5),
        completes: c1_s,
        abandons: a1_s,
      };
      resp1
        .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src1))))
        .await
        .unwrap();

      // Request 2: Exact(0) streamed response whose source panics if polled even once.
      let ex2 = conn.next_request().await.unwrap().unwrap();
      let (_, resp2) = ex2.into_parts();
      let src2 = PanicAfterLastSource {
        chunks: VecDeque::new(),
        length: BodyLength::Exact(0),
        completes: c2_s,
        abandons: a2_s,
      };
      resp2
        .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src2))))
        .await
        .unwrap();

      // Request 3 on the same keep-alive connection.
      let ex3 = conn.next_request().await.unwrap().unwrap();
      let (_, resp3) = ex3.into_parts();
      resp3
        .respond(Response::new(StatusCode::OK).with_body("third"))
        .await
        .unwrap();

      assert!(conn.next_request().await.unwrap().is_none());
    });

    caller
      .send(b"GET /1 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ans1 = caller.answer(false).await.unwrap();
    assert_eq!(ans1.status(), 200);
    assert_eq!(ans1.body(), b"hello");

    caller
      .send(b"GET /2 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ans2 = caller.answer(false).await.unwrap();
    assert_eq!(ans2.status(), 200);
    assert!(ans2.body().is_empty());

    caller
      .send(b"GET /3 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let ans3 = caller.answer(false).await.unwrap();
    assert_eq!(ans3.status(), 200);
    assert_eq!(ans3.body(), b"third");

    caller.finish().await.unwrap();
    assert_eq!(caller.end().await, Ending::Fin);
    srv.await.unwrap();

    assert_eq!(c1.load(Ordering::SeqCst), 1);
    assert_eq!(a1.load(Ordering::SeqCst), 0);
    assert_eq!(c2.load(Ordering::SeqCst), 1);
    assert_eq!(a2.load(Ordering::SeqCst), 0);
  }
}

#[tokio::test(start_paused = true)]
async fn new_at_anchors_first_request_head_timeout_to_accepted_at() {
  let (client, server) = link(23_100, Plan::new());
  let mut caller = Caller::new(client);
  let opts = ServerOptions::new()
    .with_timeouts(Timeouts::server().with_request_head(Some(Duration::from_secs(10))));

  let accepted_at = TokioInstant::now();
  // Simulate 4 seconds spent in protocol detection before constructing `ServerConnection`.
  tokio::time::advance(Duration::from_secs(4)).await;

  let mut conn = ServerConnection::<TokioNet>::new_at(
    NetStream::boxed(server, ConnectInfo::new(None)),
    &opts,
    accepted_at.into_std(),
  );

  // Send a partial request line so a half-head 408 timeout fires at `accepted_at + 10 s`.
  caller.send(b"GET /slow ").await.unwrap();

  let mut next = pin!(conn.next_request());
  let waker = Waker::noop();
  let mut cx = Context::from_waker(waker);
  assert!(next.as_mut().poll(&mut cx).is_pending());

  // At +9.9 s from `accepted_at` (5.9 s after `new_at`), the head timeout must not have fired yet.
  tokio::time::advance(Duration::from_millis(5_900)).await;
  tokio::task::yield_now().await;
  assert!(next.as_mut().poll(&mut cx).is_pending());

  // At +10.1 s from `accepted_at` (6.1 s after `new_at`), the 408 fires immediately and
  // closing the client side ends staged close without waiting for the 5 s close linger.
  tokio::time::advance(Duration::from_millis(200)).await;
  let (next_res, ans) = tokio::join!(next, async {
    let ans = caller.answer(false).await.unwrap();
    drop(caller);
    ans
  });
  let err = next_res.expect_err("head timeout must anchor to accepted_at");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
  assert_eq!(accepted_at.elapsed(), Duration::from_millis(10_100));
  assert_eq!(ans.status(), 408);
}

#[tokio::test(start_paused = true)]
async fn upgrade_error_into_error_preserves_kind() {
  let (client, server) = link(23_101, Plan::new());
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  let srv = tokio::spawn(async move {
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, responder) = ex.into_parts();
    // Request offered no upgrade; `upgrade` must fail and `into_error()` returns the exact error.
    let err = responder
      .upgrade(
        Response::new(StatusCode::SWITCHING_PROTOCOLS)
          .with_field("upgrade", "echo")
          .unwrap()
          .map_body(|_| ()),
      )
      .await
      .expect_err("upgrade without offer must fail");
    let kind = err.error().kind();
    assert_eq!(kind, ErrorKind::InvalidMessage);
    assert_eq!(err.into_error().kind(), kind);
    // Dropping the recovered responder inside `into_error()` sends 500 and closes.
    assert!(conn.next_request().await.unwrap().is_none());
  });

  caller
    .send(b"GET /plain HTTP/1.1\r\nHost: h\r\n\r\n")
    .await
    .unwrap();
  let ans = caller.answer(false).await.unwrap();
  assert_eq!(ans.status(), 500);
  srv.await.unwrap();
}

// RFC 9112 §7.1.2: chunked request trailers stay in `body.trailers()` and
// never merge into or overwrite fields in the request head.
#[tokio::test(start_paused = true)]
async fn server_keeps_chunked_trailers_separate_from_request_head() {
  let (client, server) = link(24_100, Plan::new());
  let mut caller = Caller::new(client);
  let mut conn = boxed_server(server, &ServerOptions::new());

  let srv = tokio::spawn(async move {
    let ex = conn.next_request().await.unwrap().unwrap();
    let (req, resp) = ex.into_parts();
    let (head, mut body, _) = req.into_parts();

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

    let trailers = body.trailers().expect("chunked request trailers");
    assert_eq!(trailers.get("content-length"), Some(b"99".as_slice()));
    assert_eq!(trailers.get("x-head"), Some(b"shadowed".as_slice()));
    assert_eq!(trailers.get("x-check"), Some(b"ok".as_slice()));

    assert!(head.fields().get("content-length").is_none());
    assert!(head.fields().get("x-check").is_none());
    assert_eq!(
      head.fields().get_all("x-head").collect::<Vec<_>>(),
      vec![b"original".as_slice()]
    );

    resp
      .respond(Response::new(StatusCode::OK).with_body("done"))
      .await
      .unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
  });

  caller
    .send(
      b"POST /trailers HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\
        X-Head: original\r\n\r\n5\r\nhello\r\n0\r\n\
        Content-Length: 99\r\nX-Head: shadowed\r\nX-Check: ok\r\n\r\n",
    )
    .await
    .unwrap();
  let ans = caller.answer(false).await.unwrap();
  assert_eq!(ans.status(), 200);
  assert_eq!(ans.body(), b"done");
  caller.finish().await.unwrap();
  srv.await.unwrap();
}

async fn tls_over_link(
  seed: u64,
  plan: Plan,
) -> (
  NetStream<agnostic_net::tokio::TcpStream>,
  NetStream<agnostic_net::tokio::TcpStream>,
) {
  use fulmar_net::{TlsClient, TlsServer};
  use fulmar_tls::{harness::peer, rustls_ring::DEFAULT_PROVIDER};

  let (client_end, server_end) = link(seed, plan);
  let client_cfg = peer::client_config(DEFAULT_PROVIDER).unwrap();
  let tls_client = TlsClient::from_config(Arc::new(client_cfg));
  let server_cfg = peer::server_config(DEFAULT_PROVIDER, &[64]).unwrap();
  let tls_server = TlsServer::from_config(server_cfg, &[Version::Http11]).unwrap();
  let client = NetStream::boxed(client_end, ConnectInfo::new(None));
  let server = NetStream::boxed(server_end, ConnectInfo::new(None));
  let (client, server) = tokio::join!(
    tls_client.connect(client, "127.0.0.1", &[Version::Http11]),
    tls_server.accept(server),
  );
  (client.unwrap(), server.unwrap())
}

async fn tls_write_all(
  stream: &mut NetStream<agnostic_net::tokio::TcpStream>,
  mut bytes: &[u8],
) -> Result<(), Error> {
  while !bytes.is_empty() {
    let n = poll_fn(|cx| stream.poll_write(cx, &[std::io::IoSlice::new(bytes)])).await?;
    bytes = &bytes[n..];
  }
  poll_fn(|cx| stream.poll_flush(cx)).await
}

async fn tls_read_to_end(stream: &mut NetStream<agnostic_net::tokio::TcpStream>) -> Vec<u8> {
  let mut out = Vec::new();
  let mut buf = [0u8; 4096];
  loop {
    let n = poll_fn(|cx| stream.poll_read(cx, &mut buf)).await.unwrap();
    if n == 0 {
      break;
    }
    out.extend_from_slice(&buf[..n]);
  }
  out
}

// RFC 9112 §9.8: a TLS server MUST initiate a closure alert (`close_notify`)
// before closing the connection, both on immediate close (`Connection: close`)
// and on staged close (early response while unread client body bytes remain).
#[tokio::test(start_paused = true)]
async fn tls_server_sends_close_notify_on_now_and_staged_close() {
  // 1. Immediate close (`Close::Now` via `Connection: close`).
  {
    let (mut client_tls, server_tls) = tls_over_link(24_101, Plan::new()).await;
    let mut conn = ServerConnection::<TokioNet>::new(server_tls, &ServerOptions::new());
    let srv = tokio::spawn(async move {
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      resp
        .respond(Response::new(StatusCode::OK).with_body("bye"))
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());
    });

    tls_write_all(
      &mut client_tls,
      b"GET /now HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let resp = tls_read_to_end(&mut client_tls).await;
    assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(resp.ends_with(b"\r\n\r\nbye"));
    assert_eq!(client_tls.input_end(), Some(fulmar_proto::InputEnd::Clean));
    drop(client_tls);
    srv.await.unwrap();
  }

  // 2. Staged close (`Close::Staged`: early 413 while unread request body bytes remain).
  {
    let (mut client_tls, server_tls) =
      tls_over_link(24_102, Plan::new().with_buffer(64 * 1024)).await;
    let mut conn = ServerConnection::<TokioNet>::new(server_tls, &ServerOptions::new());
    let srv = tokio::spawn(async move {
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      resp
        .respond(Response::new(StatusCode::CONTENT_TOO_LARGE).with_body("too large"))
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let mut req = b"POST /big HTTP/1.1\r\nHost: h\r\nContent-Length: 1048576\r\n\r\n".to_vec();
    req.extend_from_slice(&[b'u'; 4096]);
    tls_write_all(&mut client_tls, &req).await.unwrap();

    let resp = tls_read_to_end(&mut client_tls).await;
    assert!(resp.starts_with(b"HTTP/1.1 413 "));
    assert!(resp.ends_with(b"\r\n\r\ntoo large"));
    assert_eq!(client_tls.input_end(), Some(fulmar_proto::InputEnd::Clean));
    drop(client_tls);
    srv.await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn server_driver_enforces_max_fields_with_431() {
  let build_req = |extra_lines: usize| -> Vec<u8> {
    let mut wire = b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec();
    for i in 0..extra_lines {
      wire.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    wire.extend_from_slice(b"\r\n");
    wire
  };

  // 1. max_fields = 4 with 4 lines (Host + 3) -> accepted.
  {
    let (client, server) = link(23_201, Plan::new());
    let mut caller = Caller::new(client);
    let opts = ServerOptions::new().with_limits(Limits::server().with_max_fields(4));
    let mut conn = boxed_server(server, &opts);

    caller.send(&build_req(3)).await.unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    assert_eq!(caller.answer(false).await.unwrap().status(), 200);
  }

  // 2. max_fields = 4 with 5 lines (Host + 4) -> 431, connection: close, Err(Refused(Head)), None.
  {
    let (client, server) = link(23_202, Plan::new());
    let mut caller = Caller::new(client);
    let opts = ServerOptions::new().with_limits(Limits::server().with_max_fields(4));
    let mut conn = boxed_server(server, &opts);

    caller.send(&build_req(4)).await.unwrap();
    let client_task = tokio::spawn(async move {
      let ans = caller.answer(false).await.expect("431 refusal");
      assert_eq!(ans.status(), 431);
      assert!(
        String::from_utf8_lossy(ans.head())
          .to_ascii_lowercase()
          .contains("connection: close")
      );
      let _ = caller.finish().await;
      assert_eq!(caller.end().await, Ending::Fin);
    });

    let err = conn.next_request().await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Head));
    assert!(conn.next_request().await.unwrap().is_none());
    client_task.await.unwrap();
  }

  // 3. Default limits with 64 lines (Host + 63) -> accepted.
  {
    let (client, server) = link(23_203, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller.send(&build_req(63)).await.unwrap();
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    assert_eq!(caller.answer(false).await.unwrap().status(), 200);
  }
}

#[tokio::test(start_paused = true)]
async fn http_11_empty_host_is_refused_with_400() {
  let cases: [(&str, &[u8]); 4] = [
    ("empty host", b"GET / HTTP/1.1\r\nHost:\r\n\r\n"),
    ("blank host", b"GET / HTTP/1.1\r\nHost:   \t \r\n\r\n"),
    (
      "double-slash path with empty host",
      b"GET //a/p HTTP/1.1\r\nHost:\r\n\r\n",
    ),
    (
      "options asterisk with empty host",
      b"OPTIONS * HTTP/1.1\r\nHost:\r\n\r\n",
    ),
  ];

  for (idx, (label, wire)) in cases.into_iter().enumerate() {
    let (client, server) = link(23_300 + idx as u64, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller.send(wire).await.unwrap();

    let client_task = tokio::spawn(async move {
      let ans = caller.answer(false).await.expect("400 refusal");
      assert_eq!(ans.status(), 400, "{label}");
      assert!(
        String::from_utf8_lossy(ans.head())
          .to_ascii_lowercase()
          .contains("connection: close"),
        "{label}: expected connection: close"
      );
      let _ = caller.finish().await;
      assert_eq!(caller.end().await, Ending::Fin, "{label}");
    });

    let err = conn.next_request().await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{label}");
    assert!(conn.next_request().await.unwrap().is_none(), "{label}");
    client_task.await.unwrap();
  }
}
