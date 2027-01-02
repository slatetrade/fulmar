//! Async and blocking HTTP/1.1 driver lifecycle tests covering body framing,
//! abandonment, drain-to-reuse, trailers, pipelining, `Expect: 100-continue`,
//! upgrades, body-size limits, timeouts, backpressure, and peer disconnects.

#[cfg(feature = "tokio")]
mod async_driver {
  use fulmar_h1::{
    ClientConnection, ClientOptions, ConnectInfo, Error, ErrorKind, H1Connection, Limits,
    NetStream, Parking, Request, Response, ServerConnection, ServerOptions, Switch, Timeouts,
  };
  use fulmar_proto::{
    Body, BodyLength, BodySource, Bytes, Fields, InvalidRequestKind, Limit, Method, Phase,
    RetryClass, StatusCode, Wait,
  };
  use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
  use http_sim::{Caller, End, Ending, Plan, Script, Side, link};
  use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    io,
    pin::{Pin, pin},
    sync::{
      Arc, Mutex,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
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

  fn boxed_server(end: End, options: &ServerOptions) -> ServerConnection<TokioNet> {
    ServerConnection::new(NetStream::boxed(end, ConnectInfo::new(None)), options)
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
    chunks: &[&[u8]],
    trailers: &[(&str, &[u8])],
  ) -> Vec<u8> {
    let mut out =
      format!("HTTP/1.1 {status} OK\r\ntransfer-encoding: chunked\r\n{extra_headers}\r\n")
        .into_bytes();
    for chunk in chunks {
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

  fn head_lower(head: &[u8]) -> String {
    String::from_utf8_lossy(head).to_ascii_lowercase()
  }

  async fn read_until_double_crlf(end: &mut End) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
      let n = end.read(&mut tmp).await.expect("read request head");
      assert!(n > 0, "unexpected EOF reading head");
      buf.extend_from_slice(&tmp[..n]);
      if buf.windows(4).any(|w| w == b"\r\n\r\n") {
        return buf;
      }
    }
  }

  /// One-shot async latch using only `std` primitives so tests stay independent
  /// of optional runtime sync features.
  #[derive(Clone, Default)]
  struct Signal {
    inner: Arc<Mutex<(bool, Option<Waker>)>>,
  }

  impl Signal {
    fn new() -> Self {
      Self::default()
    }

    fn notify(&self) {
      let waker = {
        let mut guard = self.inner.lock().unwrap();
        guard.0 = true;
        guard.1.take()
      };
      if let Some(waker) = waker {
        waker.wake();
      }
    }

    async fn wait(&self) {
      poll_fn(|cx| {
        let mut guard = self.inner.lock().unwrap();
        if guard.0 {
          Poll::Ready(())
        } else {
          guard.1 = Some(cx.waker().clone());
          Poll::Pending
        }
      })
      .await;
    }
  }

  /// Counting `Parking` handle recording every park and unparked drop.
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

  #[derive(Default)]
  struct SourceStats {
    completes: AtomicUsize,
    abandons: AtomicUsize,
  }

  enum SourceStep {
    Chunk(Bytes),
    PendingOnce,
    PendingForever,
    Error(Error),
    Panic,
  }

  struct TrackedSource {
    length: BodyLength,
    steps: VecDeque<SourceStep>,
    stats: Arc<SourceStats>,
  }

  impl TrackedSource {
    fn new(length: BodyLength, steps: Vec<SourceStep>) -> (Self, Arc<SourceStats>) {
      let stats = Arc::new(SourceStats::default());
      (
        Self {
          length,
          steps: steps.into(),
          stats: Arc::clone(&stats),
        },
        stats,
      )
    }
  }

  impl BodySource for TrackedSource {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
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
        Some(SourceStep::Panic) => panic!("simulated body source panic"),
        None => Poll::Ready(None),
      }
    }

    fn length(&self) -> BodyLength {
      self.length
    }

    fn complete(self: Box<Self>) {
      self.stats.completes.fetch_add(1, Ordering::SeqCst);
    }

    fn abandon(self: Box<Self>) {
      self.stats.abandons.fetch_add(1, Ordering::SeqCst);
    }
  }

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

  /// Wrapper over `End` whose `poll_flush` returns `Poll::Pending` for a fixed
  /// virtual delay before completing, recording poll counts.
  struct DelayedFlushStream {
    inner: End,
    delay: Duration,
    flush_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    flush_polls: Arc<AtomicUsize>,
    flushes_completed: Arc<AtomicUsize>,
  }

  impl AsyncRead for DelayedFlushStream {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for DelayedFlushStream {
    fn poll_write(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      let this = self.get_mut();
      this.flush_polls.fetch_add(1, Ordering::SeqCst);
      if this.flush_sleep.is_none() {
        this.flush_sleep = Some(Box::pin(tokio::time::sleep(this.delay)));
      }
      if let Some(sleep) = this.flush_sleep.as_mut()
        && sleep.as_mut().poll(cx).is_pending()
      {
        return Poll::Pending;
      }
      this.flush_sleep = None;
      this.flushes_completed.fetch_add(1, Ordering::SeqCst);
      Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
  }

  /// Wrapper over `End` that can arm a deterministic peer reset while idle,
  /// optionally letting a first write expose bytes before failing reads.
  struct ResettableEnd {
    inner: End,
    arm_reset_all: Arc<AtomicBool>,
    arm_reset_read_only: Arc<AtomicBool>,
  }

  impl AsyncRead for ResettableEnd {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if this.arm_reset_all.load(Ordering::SeqCst)
        || this.arm_reset_read_only.load(Ordering::SeqCst)
      {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
      }
      Pin::new(&mut this.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for ResettableEnd {
    fn poll_write(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if this.arm_reset_all.load(Ordering::SeqCst) {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
      }
      Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      let this = self.get_mut();
      if this.arm_reset_all.load(Ordering::SeqCst) {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
      }
      Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      let this = self.get_mut();
      if this.arm_reset_all.load(Ordering::SeqCst) {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
      }
      Pin::new(&mut this.inner).poll_close(cx)
    }
  }

  /// RFC 9112 §4: when a server writes malformed non-HTTP response bytes while
  /// or after reading a POST body, the client fails with a protocol error,
  /// abandons an open request body exactly once, and does not reuse the connection.
  #[tokio::test(start_paused = true)]
  async fn client_malformed_non_http_response_after_post_body_abandons_once() {
    let opts = ClientOptions::new();

    // Case A: server reads first chunk of an open POST body, then writes non-HTTP garbage.
    {
      let (c, mut s) = link(30_001, Plan::new());
      let server = tokio::spawn(async move {
        let mut head = read_until_double_crlf(&mut s).await;
        // Wait until at least one chunk byte arrives behind the head.
        let mut tmp = [0u8; 256];
        let head_end = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        while head.len() <= head_end {
          let n = s.read(&mut tmp).await.unwrap();
          assert!(n > 0);
          head.extend_from_slice(&tmp[..n]);
        }
        s.write_all(b"NOT-HTTP GARBAGE\r\n\r\n").await.unwrap();
        s.flush().await.unwrap();
      });

      let (src, stats) = TrackedSource::new(
        BodyLength::Unknown,
        vec![
          SourceStep::Chunk(Bytes::copy_from_slice(b"post-chunk")),
          SourceStep::PendingForever,
        ],
      );
      let rec = HomeRecord::new();
      let req = Request::post("http://example.test/upload")
        .unwrap()
        .with_body(Body::from_source(Box::new(src)));
      let err = boxed_h1(c, &opts)
        .send_request(rec.home(), req, None)
        .await
        .expect_err("malformed response must fail");
      assert_eq!(err.error().kind(), ErrorKind::Protocol);
      assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
      assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      server.await.unwrap();
    }

    // Case B: server reads the complete POST body, then writes malformed non-HTTP bytes.
    {
      let (c, s) = link(30_002, Plan::new());
      let server = tokio::spawn(
        Script::new(s)
          .answer(b"GARBAGE-LINE\r\n\r\n".to_vec())
          .run(),
      );
      let (src, stats) = TrackedSource::new(
        BodyLength::Exact(4),
        vec![SourceStep::Chunk(Bytes::copy_from_slice(b"done"))],
      );
      let rec = HomeRecord::new();
      let req = Request::post("http://example.test/upload-done")
        .unwrap()
        .with_body(Body::from_source(Box::new(src)));
      let err = boxed_h1(c, &opts)
        .send_request(rec.home(), req, None)
        .await
        .expect_err("malformed response after complete POST must fail");
      assert_eq!(err.error().kind(), ErrorKind::Protocol);
      assert_eq!(stats.completes.load(Ordering::SeqCst), 1);
      assert_eq!(stats.abandons.load(Ordering::SeqCst), 0);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      let _ = server.await.unwrap();
    }
  }

  /// RFC 9112 §9.6 & RFC 9110 §7.6.1: client omits `Connection` when persistent,
  /// sends caller `Connection: close` (and arbitrary hop-by-hop options/headers)
  /// verbatim, and refuses to park/reuse the connection even when the server
  /// replies without `Connection: close`.
  #[tokio::test(start_paused = true)]
  async fn client_connection_close_request_not_reused_when_peer_stays_keep_alive() {
    let opts = ClientOptions::new();

    // 1. Persistent request omits `Connection` and parks once.
    {
      let (c, s) = link(30_003, Plan::new());
      let trace = c.trace();
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", b"ok"))
          .run(),
      );
      let rec = HomeRecord::new();
      let resp = boxed_h1(c, &opts)
        .send_request(
          rec.home(),
          Request::get("http://example.test/keep").unwrap(),
          None,
        )
        .await
        .unwrap();
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
      assert!(!head_lower(&trace.sent()).contains("connection:"));
      assert_eq!(rec.parked(), 1);
      drop(rec.take());
      let _ = server.await.unwrap();
    }

    // 2. Request with `Connection: close` is not parked even when server stays keep-alive.
    {
      let (c, s) = link(30_004, Plan::new());
      let trace = c.trace();
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", b"ok"))
          .run(),
      );
      let rec = HomeRecord::new();
      let req = Request::get("http://example.test/close")
        .unwrap()
        .with_field("connection", "close")
        .unwrap();
      let resp = boxed_h1(c, &opts)
        .send_request(rec.home(), req, None)
        .await
        .unwrap();
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
      let sent = head_lower(&trace.sent());
      assert_eq!(sent.matches("connection: close\r\n").count(), 1);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      let _ = server.await.unwrap();
    }

    // 3. Request with `Connection: close, x-hop` and `x-hop` preserves both on the wire.
    {
      let (c, s) = link(30_005, Plan::new());
      let trace = c.trace();
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", b"ok"))
          .run(),
      );
      let rec = HomeRecord::new();
      let req = Request::get("http://example.test/hop")
        .unwrap()
        .with_field("connection", "close, x-hop")
        .unwrap()
        .with_field("x-hop", "opaque-hop")
        .unwrap();
      let resp = boxed_h1(c, &opts)
        .send_request(rec.home(), req, None)
        .await
        .unwrap();
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
      let sent = head_lower(&trace.sent());
      assert!(sent.contains("connection: close, x-hop\r\n"), "{sent}");
      assert!(sent.contains("x-hop: opaque-hop\r\n"), "{sent}");
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      let _ = server.await.unwrap();
    }
  }

  /// RFC 9112 §6.3: client driver discards responses carrying signed, empty, or
  /// conflicting `Content-Length` and closes the connection without parking.
  #[tokio::test(start_paused = true)]
  async fn client_rejects_invalid_response_content_length_without_pooling() {
    let opts = ClientOptions::new();
    let bad_wires: [&[u8]; 3] = [
      b"HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc",
      b"HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n",
      b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 7\r\n\r\n1234",
    ];

    for (idx, wire) in bad_wires.iter().enumerate() {
      let (c, s) = link(30_010 + idx as u64, Plan::new());
      let server = tokio::spawn(Script::new(s).answer(wire.to_vec()).run());
      let rec = HomeRecord::new();
      let err = boxed_h1(c, &opts)
        .send_request(
          rec.home(),
          Request::get("http://example.test/bad-cl").unwrap(),
          None,
        )
        .await
        .expect_err("invalid response Content-Length must fail");
      assert_eq!(err.error().kind(), ErrorKind::Protocol);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      let _ = server.await.unwrap();
    }
  }

  /// RFC 9112 §6.3: async incoming `Body::length()` exposes exact remaining bytes
  /// for empty and counted bodies, `BodyLength::Unknown` for chunked and
  /// close-delimited bodies, and reaches `BodyLength::Exact(0)` at EOF.
  #[tokio::test(start_paused = true)]
  async fn async_body_length_tracks_empty_counted_chunked_and_close_delimited_to_eof() {
    let opts = ClientOptions::new();

    // 1. 204 No Content and 200 Content-Length: 0 -> Exact(0).
    {
      let (c, s) = link(30_020, Plan::new());
      let server = tokio::spawn(
        Script::new(s)
          .answer(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec())
          .answer(response_counted(200, "", b""))
          .run(),
      );
      let mut conn = boxed_client(c, &opts);

      let r204 = conn
        .send_request(Request::get("http://example.test/204").unwrap())
        .await
        .unwrap();
      assert_eq!(r204.body().length(), BodyLength::Exact(0));
      assert!(r204.into_body().collect(16).await.unwrap().is_empty());

      let r0 = conn
        .send_request(Request::get("http://example.test/cl0").unwrap())
        .await
        .unwrap();
      assert_eq!(r0.body().length(), BodyLength::Exact(0));
      assert!(r0.into_body().collect(16).await.unwrap().is_empty());

      drop(conn);
      let _ = server.await.unwrap();
    }

    // 2. Counted Content-Length: 10 decrements as bytes are read and ends at Exact(0).
    {
      let (c, s) = link(30_021, Plan::new());
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", b"0123456789"))
          .run(),
      );
      let mut conn = boxed_client(c, &opts);
      let resp = conn
        .send_request(Request::get("http://example.test/cl10").unwrap())
        .await
        .unwrap();
      let mut body = resp.into_body();
      assert_eq!(body.length(), BodyLength::Exact(10));

      let mut buf4 = [0u8; 4];
      assert_eq!(body.read(&mut buf4).await.unwrap(), 4);
      assert_eq!(&buf4, b"0123");
      assert_eq!(body.length(), BodyLength::Exact(6));

      let mut buf6 = [0u8; 6];
      assert_eq!(body.read(&mut buf6).await.unwrap(), 6);
      assert_eq!(&buf6, b"456789");
      assert_eq!(body.length(), BodyLength::Exact(0));

      assert_eq!(body.read(&mut buf4).await.unwrap(), 0);
      assert_eq!(body.length(), BodyLength::Exact(0));
      drop(conn);
      let _ = server.await.unwrap();
    }

    // 3. Chunked response -> Unknown while reading, Exact(0) at EOF.
    {
      let (c, s) = link(30_022, Plan::new());
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_chunked(200, "", &[b"abc".as_slice(), b"de"], &[]))
          .run(),
      );
      let mut conn = boxed_client(c, &opts);
      let resp = conn
        .send_request(Request::get("http://example.test/chunked").unwrap())
        .await
        .unwrap();
      let mut body = resp.into_body();
      assert_eq!(body.length(), BodyLength::Unknown);

      let mut got = Vec::new();
      let first = body.data().await.unwrap().unwrap();
      got.extend_from_slice(&first);
      assert_eq!(body.length(), BodyLength::Unknown);
      while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
      }
      assert_eq!(got, b"abcde");
      assert_eq!(body.length(), BodyLength::Exact(0));
      drop(conn);
      let _ = server.await.unwrap();
    }

    // 4. Close-delimited response -> Unknown while reading, Exact(0) at EOF.
    {
      let (c, s) = link(30_023, Plan::new());
      let server = tokio::spawn(
        Script::new(s)
          .answer(b"HTTP/1.1 200 OK\r\n\r\nclose-body".to_vec())
          .then_close()
          .run(),
      );
      let mut conn = boxed_client(c, &opts);
      let resp = conn
        .send_request(Request::get("http://example.test/close-delim").unwrap())
        .await
        .unwrap();
      let mut body = resp.into_body();
      assert_eq!(body.length(), BodyLength::Unknown);

      let mut got = Vec::new();
      let first = body.data().await.unwrap().unwrap();
      got.extend_from_slice(&first);
      assert_eq!(body.length(), BodyLength::Unknown);
      while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
      }
      assert_eq!(got, b"close-body");
      assert_eq!(body.length(), BodyLength::Exact(0));
      drop(conn);
      let _ = server.await.unwrap();
    }
  }

  /// RFC 9112 §6.3: client rejects reserved framing fields on `GET`, frames an
  /// unknown-length `GET` stream immediately with `Transfer-Encoding: chunked`
  /// without probing, and frames a positive-length `GET` with `Content-Length`.
  #[tokio::test(start_paused = true)]
  async fn client_get_body_framing_unknown_chunked_positive_cl_and_reserved_rejection() {
    let opts = ClientOptions::new();

    // 1. Reserved framing headers rejected at Request construction.
    for reserved in ["content-length", "transfer-encoding"] {
      let err = Request::get("http://example.test/res")
        .unwrap()
        .with_field(reserved, "5")
        .expect_err("reserved framing field must be rejected");
      assert_eq!(err.kind(), InvalidRequestKind::Reserved);
    }

    // 2. Unknown-length GET body emits `transfer-encoding: chunked` at 0 ms without probing.
    {
      let t0 = TokioInstant::now();
      let (c, mut s) = link(30_030, Plan::new());
      let (mut tx, rx) = Body::channel(1024);
      let head_seen = Signal::new();
      let head_seen_s = head_seen.clone();

      let server = tokio::spawn(async move {
        let head = read_until_double_crlf(&mut s).await;
        let head_str = head_lower(&head);
        assert!(
          head_str.starts_with("get /search http/1.1\r\n"),
          "{head_str}"
        );
        assert!(
          head_str.contains("transfer-encoding: chunked\r\n"),
          "{head_str}"
        );
        assert!(!head_str.contains("content-length:"), "{head_str}");
        head_seen_s.notify();

        let mut rest = Vec::new();
        let mut tmp = [0u8; 256];
        while !rest.windows(5).any(|w| w == b"0\r\n\r\n") {
          let n = s.read(&mut tmp).await.unwrap();
          assert!(n > 0);
          rest.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(rest, b"d\r\nfilter=active\r\n0\r\n\r\n");
        s.write_all(&response_counted(200, "", b"matched"))
          .await
          .unwrap();
        s.flush().await.unwrap();
      });

      let mut conn = boxed_client(c, &opts);
      let req = Request::get("http://example.test/search")
        .unwrap()
        .with_body(rx);
      let send_task = tokio::spawn(async move {
        let resp = conn.send_request(req).await.unwrap();
        resp.into_body().collect(64).await.unwrap()
      });

      // Server receives chunked head at 0 ms before any body chunk is sent.
      head_seen.wait().await;
      assert_eq!(TokioInstant::now() - t0, Duration::ZERO);

      tx.send(Bytes::copy_from_slice(b"filter=active"))
        .await
        .unwrap();
      tx.finish(None);

      let got = send_task.await.unwrap();
      assert_eq!(got, b"matched");
      server.await.unwrap();
    }

    // 3. Explicit positive-length GET sends `content-length` + payload and stays reusable.
    {
      let (c, s) = link(30_031, Plan::new());
      let trace = c.trace();
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", b"found"))
          .answer(response_counted(200, "", b"second"))
          .run(),
      );
      let mut conn = boxed_client(c, &opts);
      let r1 = conn
        .send_request(
          Request::get("http://example.test/query")
            .unwrap()
            .with_body("search-term"),
        )
        .await
        .unwrap();
      assert_eq!(r1.into_body().collect(64).await.unwrap(), b"found");
      assert_eq!(
        trace.sent(),
        b"GET /query HTTP/1.1\r\nhost: example.test\r\ncontent-length: 11\r\n\r\nsearch-term"
      );

      let r2 = conn
        .send_request(Request::get("http://example.test/next").unwrap())
        .await
        .unwrap();
      assert_eq!(r2.into_body().collect(64).await.unwrap(), b"second");
      drop(conn);
      let _ = server.await.unwrap();
    }
  }

  /// RFC 9110 §9.3.2 & RFC 9112 §6.3: server sends zero body octets on `HEAD`
  /// across known, streamed, and `BodyWriter` handlers, preserves explicit
  /// `Content-Length` without synthesizing one, and keeps keep-alive synchronized.
  #[tokio::test(start_paused = true)]
  async fn server_head_suppresses_body_for_known_streamed_and_body_writer_preserving_cl() {
    let (client, server) = link(30_040, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let srv_task = tokio::spawn(async move {
      // 1. Known body with explicit content-length: 555.
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      resp
        .respond(
          Response::new(StatusCode::OK)
            .with_field("content-length", "555")
            .unwrap()
            .with_body("ignored-known-body"),
        )
        .await
        .unwrap();

      // 2. Streamed unknown-length source without explicit content-length.
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      let (src, _) = TrackedSource::new(
        BodyLength::Unknown,
        vec![SourceStep::Chunk(Bytes::copy_from_slice(b"ignored-stream"))],
      );
      resp
        .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
        .await
        .unwrap();

      // 3. BodyWriter with explicit content-length: 777.
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      let mut writer = resp
        .start(
          Response::new(StatusCode::OK)
            .with_field("content-length", "777")
            .unwrap()
            .map_body(|_| ()),
          BodyLength::Exact(777),
        )
        .await
        .unwrap();
      writer.send(b"ignored-writer".to_vec()).await.unwrap();
      writer.finish(None).await.unwrap();

      // 4. Follow-up GET on the same connection proves framing stays synchronized.
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      resp
        .respond(Response::new(StatusCode::OK).with_body("sync-ok"))
        .await
        .unwrap();

      assert!(conn.next_request().await.unwrap().is_none());
    });

    caller
      .send(b"HEAD /known HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a1 = caller.answer(true).await.unwrap();
    assert_eq!(a1.status(), 200);
    assert!(head_lower(a1.head()).contains("content-length: 555\r\n"));
    assert!(a1.body().is_empty());

    caller
      .send(b"HEAD /stream HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a2 = caller.answer(true).await.unwrap();
    assert_eq!(a2.status(), 200);
    assert!(!head_lower(a2.head()).contains("content-length:"));
    assert!(!head_lower(a2.head()).contains("transfer-encoding:"));
    assert!(a2.body().is_empty());

    caller
      .send(b"HEAD /writer HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a3 = caller.answer(true).await.unwrap();
    assert_eq!(a3.status(), 200);
    assert!(head_lower(a3.head()).contains("content-length: 777\r\n"));
    assert!(a3.body().is_empty());

    caller
      .send(b"GET /after-head HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a4 = caller.answer(false).await.unwrap();
    assert_eq!(a4.status(), 200);
    assert_eq!(a4.body(), b"sync-ok");

    caller.finish().await.unwrap();
    srv_task.await.unwrap();
  }

  /// RFC 9112 §6.1 & §6.3: `304 Not Modified` suppresses handler-supplied
  /// streaming bodies and `Transfer-Encoding: chunked`, keeping keep-alive synced.
  #[tokio::test(start_paused = true)]
  async fn server_304_suppresses_streamed_body_and_te_keeping_connection_synced() {
    let (client, server) = link(30_041, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    let srv_task = tokio::spawn(async move {
      let ex1 = conn.next_request().await.unwrap().unwrap();
      let (_req1, resp1) = ex1.into_parts();
      let (src, stats) = TrackedSource::new(
        BodyLength::Unknown,
        vec![SourceStep::Chunk(Bytes::copy_from_slice(b"must-not-send"))],
      );
      resp1
        .respond(
          Response::new(StatusCode::NOT_MODIFIED)
            .with_field("transfer-encoding", "chunked")
            .unwrap()
            .with_field("etag", "\"v9\"")
            .unwrap()
            .with_body(Body::from_source(Box::new(src))),
        )
        .await
        .unwrap();
      assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);

      let ex2 = conn.next_request().await.unwrap().unwrap();
      let (_req2, resp2) = ex2.into_parts();
      resp2
        .respond(Response::new(StatusCode::OK).with_body("after-304"))
        .await
        .unwrap();

      assert!(conn.next_request().await.unwrap().is_none());
    });

    caller
      .send(b"GET /cached HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a1 = caller.answer(false).await.unwrap();
    assert_eq!(a1.status(), 304);
    assert!(a1.body().is_empty());
    let h1 = head_lower(a1.head());
    assert!(h1.contains("etag: \"v9\"\r\n"), "{h1}");
    assert!(!h1.contains("transfer-encoding:"), "{h1}");
    assert!(!h1.contains("content-length:"), "{h1}");

    caller
      .send(b"GET /next HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a2 = caller.answer(false).await.unwrap();
    assert_eq!(a2.status(), 200);
    assert_eq!(a2.body(), b"after-304");

    caller.finish().await.unwrap();
    srv_task.await.unwrap();
  }

  /// RFC 9112 §7.1.2 & RFC 9110 §6.5.1: undeclared and framing-named chunked
  /// trailers (`Content-Length`, `Transfer-Encoding`) stay separate from
  /// `ResponseHead` and `RequestHead` and never alter message framing.
  #[tokio::test(start_paused = true)]
  async fn trailers_never_merge_into_response_or_request_heads_or_alter_framing() {
    // 1. Client side: response trailers stay out of ResponseHead and do not desync reuse.
    {
      let (c, s) = link(30_050, Plan::new());
      let resp1 = response_chunked(
        200,
        "",
        &[b"hello".as_slice()],
        &[
          ("Content-Length", b"999".as_slice()),
          ("Transfer-Encoding", b"gzip"),
          ("X-Checksum", b"abc"),
        ],
      );
      let resp2 = response_counted(200, "", b"next");
      let server = tokio::spawn(Script::new(s).answer(resp1).answer(resp2).run());

      let mut conn = boxed_client(c, &ClientOptions::new());
      let r1 = conn
        .send_request(Request::get("http://example.test/tr1").unwrap())
        .await
        .unwrap();
      assert!(r1.fields().get("content-length").is_none());
      assert!(r1.fields().get("x-checksum").is_none());
      let te_vals: Vec<&[u8]> = r1.fields().get_all("transfer-encoding").collect();
      assert_eq!(te_vals, [b"chunked".as_slice()]);

      let mut body = r1.into_body();
      let mut got = Vec::new();
      while let Some(chunk) = body.data().await {
        got.extend_from_slice(&chunk.unwrap());
      }
      assert_eq!(got, b"hello");
      let trailers = body.trailers().expect("response trailers");
      assert_eq!(trailers.get("content-length"), Some(b"999".as_slice()));
      assert_eq!(trailers.get("transfer-encoding"), Some(b"gzip".as_slice()));
      assert_eq!(trailers.get("x-checksum"), Some(b"abc".as_slice()));

      let r2 = conn
        .send_request(Request::get("http://example.test/tr2").unwrap())
        .await
        .unwrap();
      assert_eq!(r2.into_body().collect(64).await.unwrap(), b"next");
      drop(conn);
      let _ = server.await.unwrap();
    }

    // 2. Server side: request trailers stay out of RequestHead and do not desync reuse.
    {
      let (client, server) = link(30_051, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      let srv_task = tokio::spawn(async move {
        let ex1 = conn.next_request().await.unwrap().unwrap();
        let (req1, resp1) = ex1.into_parts();
        assert!(req1.head().fields().get("content-length").is_none());
        assert!(req1.head().fields().get("x-sig").is_none());
        let te_vals: Vec<&[u8]> = req1.head().fields().get_all("transfer-encoding").collect();
        assert_eq!(te_vals, [b"chunked".as_slice()]);

        let mut body = req1.into_body();
        let mut got = Vec::new();
        while let Some(chunk) = body.data().await {
          got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got, b"chunk-in");
        let trailers = body.trailers().expect("request trailers");
        assert_eq!(trailers.get("content-length"), Some(b"999".as_slice()));
        assert_eq!(trailers.get("transfer-encoding"), Some(b"gzip".as_slice()));
        assert_eq!(trailers.get("x-sig"), Some(b"sig1".as_slice()));
        resp1
          .respond(Response::new(StatusCode::OK).with_body("ok1"))
          .await
          .unwrap();

        let ex2 = conn.next_request().await.unwrap().unwrap();
        assert_eq!(ex2.request().head().path(), "/after");
        let (_req2, resp2) = ex2.into_parts();
        resp2
          .respond(Response::new(StatusCode::OK).with_body("ok2"))
          .await
          .unwrap();

        assert!(conn.next_request().await.unwrap().is_none());
      });

      caller
        .send(
          b"POST /tr HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n\
            8\r\nchunk-in\r\n0\r\nContent-Length: 999\r\nTransfer-Encoding: gzip\r\nX-Sig: sig1\r\n\r\n",
        )
        .await
        .unwrap();
      assert_eq!(caller.answer(false).await.unwrap().body(), b"ok1");

      caller
        .send(b"GET /after HTTP/1.1\r\nHost: h\r\n\r\n")
        .await
        .unwrap();
      assert_eq!(caller.answer(false).await.unwrap().body(), b"ok2");

      caller.finish().await.unwrap();
      srv_task.await.unwrap();
    }
  }

  /// RFC 9112 §7.1.2 & §9.6: server abandoning an unread chunked body on a
  /// `Connection: close` request ends the connection without dispatching any
  /// pipelined follow-up request.
  #[tokio::test(start_paused = true)]
  async fn server_abandoning_chunked_body_with_connection_close_drops_pipelined_follower() {
    let (client, server) = link(30_060, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(
        b"POST /first HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
          5\r\nhello\r\n0\r\n\r\n\
          GET /second HTTP/1.1\r\nHost: h\r\n\r\n",
      )
      .await
      .unwrap();

    let srv_task = tokio::spawn(async move {
      let ex1 = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex1.request().head().path(), "/first");
      let (req1, resp1) = ex1.into_parts();
      drop(req1);
      resp1
        .respond(Response::new(StatusCode::OK).with_body("closed"))
        .await
        .unwrap();
      assert!(
        conn.next_request().await.unwrap().is_none(),
        "pipelined /second must never be dispatched"
      );
    });

    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 200);
    assert_eq!(ans.body(), b"closed");
    assert!(head_lower(ans.head()).contains("connection: close\r\n"));
    caller.finish().await.unwrap();
    assert_eq!(caller.end().await, Ending::Fin);
    srv_task.await.unwrap();
  }

  /// RFC 9112 §9.3: dropping unread or partially read Content-Length, redirect,
  /// or chunked-with-trailers response bodies within `max_drain_bytes` drains to
  /// the message boundary and parks the connection for reuse.
  #[tokio::test(start_paused = true)]
  async fn client_dropping_chunked_partial_and_redirect_bodies_drains_and_reuses() {
    let opts = ClientOptions::new().with_limits(Limits::client().with_max_drain_bytes(4 * 1024));

    // 1. Unread chunked body with multiple chunks and trailers.
    {
      let (c, s) = link(30_070, Plan::new().with_buffer(256 * 1024));
      let resp1 = response_chunked(
        200,
        "",
        &[b"chunk-one".as_slice(), b"chunk-two"],
        &[("X-Checksum", b"ok".as_slice()), ("X-Second", b"v2")],
      );
      let resp2 = response_counted(200, "", b"reused-1");
      let server = tokio::spawn(Script::new(s).answer(resp1).answer(resp2).run());

      let rec = HomeRecord::new();
      let r1 = boxed_h1(c, &opts)
        .send_request(
          rec.home(),
          Request::get("http://example.test/ch1").unwrap(),
          None,
        )
        .await
        .unwrap();
      tokio::task::yield_now().await;
      tokio::task::yield_now().await;
      drop(r1);
      assert_eq!(rec.parked(), 1);
      assert_eq!(rec.dropped_unparked(), 0);

      let conn = rec.take().expect("parked connection");
      let r2 = conn
        .send_request(
          rec.home(),
          Request::get("http://example.test/ch2").unwrap(),
          None,
        )
        .await
        .unwrap();
      assert_eq!(r2.into_body().collect(64).await.unwrap(), b"reused-1");
      drop(rec.take());
      let _ = server.await.unwrap();
    }

    // 2. Partially read Content-Length body (read 128 of 1024, drop rest).
    {
      let (c, s) = link(30_071, Plan::new().with_buffer(256 * 1024));
      let resp1 = response_counted(200, "", &[b'b'; 1024]);
      let resp2 = response_counted(200, "", b"reused-2");
      let server = tokio::spawn(Script::new(s).answer(resp1).answer(resp2).run());

      let rec = HomeRecord::new();
      let r1 = boxed_h1(c, &opts)
        .send_request(
          rec.home(),
          Request::get("http://example.test/part-cl").unwrap(),
          None,
        )
        .await
        .unwrap();
      tokio::task::yield_now().await;
      tokio::task::yield_now().await;
      let mut body = r1.into_body();
      let mut head_buf = [0u8; 128];
      assert_eq!(body.read(&mut head_buf).await.unwrap(), 128);
      drop(body);
      assert_eq!(rec.parked(), 1);

      let conn = rec.take().expect("parked connection");
      let r2 = conn
        .send_request(
          rec.home(),
          Request::get("http://example.test/part-cl2").unwrap(),
          None,
        )
        .await
        .unwrap();
      assert_eq!(r2.into_body().collect(64).await.unwrap(), b"reused-2");
      drop(rec.take());
      let _ = server.await.unwrap();
    }

    // 3. Partially read chunked body with trailers (read first chunk, drop rest).
    {
      let (c, s) = link(30_072, Plan::new().with_buffer(256 * 1024));
      let resp1 = response_chunked(
        200,
        "",
        &[b"first-piece".as_slice(), b"second-piece"],
        &[("X-Trailer", b"end".as_slice())],
      );
      let resp2 = response_counted(200, "", b"reused-3");
      let server = tokio::spawn(Script::new(s).answer(resp1).answer(resp2).run());

      let rec = HomeRecord::new();
      let r1 = boxed_h1(c, &opts)
        .send_request(
          rec.home(),
          Request::get("http://example.test/part-ch").unwrap(),
          None,
        )
        .await
        .unwrap();
      tokio::task::yield_now().await;
      tokio::task::yield_now().await;
      let mut body = r1.into_body();
      let piece = body.data().await.unwrap().unwrap();
      assert!(!piece.is_empty());
      drop(body);
      assert_eq!(rec.parked(), 1);

      let conn = rec.take().expect("parked connection");
      let r2 = conn
        .send_request(
          rec.home(),
          Request::get("http://example.test/part-ch2").unwrap(),
          None,
        )
        .await
        .unwrap();
      assert_eq!(r2.into_body().collect(64).await.unwrap(), b"reused-3");
      drop(rec.take());
      let _ = server.await.unwrap();
    }

    // 4. Unread 302 redirect response body within max_drain_bytes.
    {
      let (c, s) = link(30_073, Plan::new().with_buffer(256 * 1024));
      let resp1 = response_counted(302, "location: /target\r\n", &[b'r'; 256]);
      let resp2 = response_counted(200, "", b"reused-4");
      let server = tokio::spawn(Script::new(s).answer(resp1).answer(resp2).run());

      let rec = HomeRecord::new();
      let r1 = boxed_h1(c, &opts)
        .send_request(
          rec.home(),
          Request::get("http://example.test/old").unwrap(),
          None,
        )
        .await
        .unwrap();
      assert_eq!(r1.status(), StatusCode::FOUND);
      tokio::task::yield_now().await;
      tokio::task::yield_now().await;
      drop(r1);
      assert_eq!(rec.parked(), 1);

      let conn = rec.take().expect("parked connection");
      let r2 = conn
        .send_request(
          rec.home(),
          Request::get("http://example.test/target").unwrap(),
          None,
        )
        .await
        .unwrap();
      assert_eq!(r2.into_body().collect(64).await.unwrap(), b"reused-4");
      drop(rec.take());
      let _ = server.await.unwrap();
    }
  }

  /// RFC 9112 §9.3: dropping an unread response body that is still streaming
  /// (even within `max_drain_bytes`) or exceeds `max_drain_bytes` aborts draining
  /// and closes the connection without parking.
  #[tokio::test(start_paused = true)]
  async fn client_dropping_streaming_or_oversized_body_aborts_drain_and_closes() {
    // 1. Still-streaming Content-Length body within default 64 KiB drain limit.
    {
      let (c, mut s) = link(30_080, Plan::new());
      let dropped = Signal::new();
      let dropped_s = dropped.clone();
      let server = tokio::spawn(async move {
        let _ = read_until_double_crlf(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n0123456789abcdef")
          .await
          .unwrap();
        s.flush().await.unwrap();
        dropped_s.wait().await;
        let mut sink = [0u8; 32];
        let _ = s.read(&mut sink).await;
      });

      let rec = HomeRecord::new();
      let resp = boxed_h1(c, &ClientOptions::new())
        .send_request(
          rec.home(),
          Request::get("http://example.test/stream-cl").unwrap(),
          None,
        )
        .await
        .unwrap();
      tokio::task::yield_now().await;
      drop(resp);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      dropped.notify();
      server.await.unwrap();
    }

    // 2. Still-streaming chunked body within default 64 KiB drain limit.
    {
      let (c, mut s) = link(30_081, Plan::new());
      let dropped = Signal::new();
      let dropped_s = dropped.clone();
      let server = tokio::spawn(async move {
        let _ = read_until_double_crlf(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
          .await
          .unwrap();
        s.flush().await.unwrap();
        dropped_s.wait().await;
        let mut sink = [0u8; 32];
        let _ = s.read(&mut sink).await;
      });

      let rec = HomeRecord::new();
      let resp = boxed_h1(c, &ClientOptions::new())
        .send_request(
          rec.home(),
          Request::get("http://example.test/stream-ch").unwrap(),
          None,
        )
        .await
        .unwrap();
      tokio::task::yield_now().await;
      drop(resp);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      dropped.notify();
      server.await.unwrap();
    }

    // 3. Complete buffered body exceeding a small `max_drain_bytes(64)` limit.
    {
      let opts = ClientOptions::new().with_limits(Limits::client().with_max_drain_bytes(64));
      let (c, s) = link(30_082, Plan::new());
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", &[b'x'; 128]))
          .run(),
      );
      let rec = HomeRecord::new();
      let resp = boxed_h1(c, &opts)
        .send_request(
          rec.home(),
          Request::get("http://example.test/over-drain").unwrap(),
          None,
        )
        .await
        .unwrap();
      tokio::task::yield_now().await;
      drop(resp);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      let _ = server.await.unwrap();
    }
  }

  /// RFC 9112 §7.1: streaming chunked endpoints flush response headers to the
  /// wire before the first body chunk is produced and deliver chunks incrementally
  /// to callers before EOF (for both `Responder::start` and `Body::channel`).
  #[tokio::test(start_paused = true)]
  async fn streaming_chunked_endpoint_flushes_headers_before_body_and_streams_incrementally() {
    for use_channel in [false, true] {
      let (client_end, server_end) = link(30_090 + u64::from(use_channel), Plan::new());
      let allow_c1 = Signal::new();
      let allow_c2 = Signal::new();
      let allow_end = Signal::new();

      let c1_s = allow_c1.clone();
      let c2_s = allow_c2.clone();
      let end_s = allow_end.clone();

      let srv_task = tokio::spawn(async move {
        let mut srv = boxed_server(server_end, &ServerOptions::new());
        let ex = srv.next_request().await.unwrap().unwrap();
        let (_req, resp) = ex.into_parts();
        if use_channel {
          let (mut tx, rx) = Body::channel(1024);
          let feeder = tokio::spawn(async move {
            c1_s.wait().await;
            tx.send(Bytes::copy_from_slice(b"chunk-one")).await.unwrap();
            c2_s.wait().await;
            tx.send(Bytes::copy_from_slice(b"chunk-two")).await.unwrap();
            end_s.wait().await;
            tx.finish(None);
          });
          resp
            .respond(Response::new(StatusCode::OK).with_body(rx))
            .await
            .unwrap();
          feeder.await.unwrap();
        } else {
          let mut writer = resp
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await
            .unwrap();
          c1_s.wait().await;
          writer.send(b"chunk-one".to_vec()).await.unwrap();
          c2_s.wait().await;
          writer.send(b"chunk-two".to_vec()).await.unwrap();
          end_s.wait().await;
          writer.finish(None).await.unwrap();
        }
        assert!(srv.next_request().await.unwrap().is_none());
      });

      let mut client = boxed_client(client_end, &ClientOptions::new());
      // Headers arrive BEFORE allow_c1 is notified (zero body chunks produced yet).
      let resp = client
        .send_request(Request::get("http://example.test/stream").unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(
        resp.fields().get("transfer-encoding"),
        Some(b"chunked".as_slice())
      );

      let mut body = resp.into_body();
      allow_c1.notify();
      let piece1 = body.data().await.unwrap().unwrap();
      assert_eq!(piece1.as_ref(), b"chunk-one");

      allow_c2.notify();
      let piece2 = body.data().await.unwrap().unwrap();
      assert_eq!(piece2.as_ref(), b"chunk-two");

      allow_end.notify();
      assert!(body.data().await.is_none());

      drop(client);
      srv_task.await.unwrap();
    }
  }

  /// RFC 9112 §9.3.2: server processes pipelined HTTP/1.1 requests in strict
  /// FIFO order, pauses `next_request` until the active response completes, and
  /// never raises spurious `peer_closed` notices while the client stays open.
  #[tokio::test(start_paused = true)]
  async fn server_pipelined_requests_fifo_without_spurious_peer_closed() {
    let (client, server) = link(30_100, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(
        b"GET /p1 HTTP/1.1\r\nHost: h\r\n\r\n\
          GET /p2 HTTP/1.1\r\nHost: h\r\n\r\n\
          GET /p3 HTTP/1.1\r\nHost: h\r\n\r\n",
      )
      .await
      .unwrap();

    let srv_task = tokio::spawn(async move {
      for (expected_path, reply) in [("/p1", "one"), ("/p2", "two"), ("/p3", "three")] {
        let ex = conn.next_request().await.unwrap().unwrap();
        assert_eq!(ex.request().head().path(), expected_path);
        let (_req, mut resp) = ex.into_parts();

        // While the pipelined peer remains open, peer_closed must stay Pending.
        {
          let mut cx = Context::from_waker(Waker::noop());
          let mut closed_fut = pin!(resp.peer_closed());
          assert!(
            closed_fut.as_mut().poll(&mut cx).is_pending(),
            "spurious peer_closed on open pipelined request {expected_path}"
          );
        }

        // next_request must pause until this exchange's response completes.
        {
          let mut cx = Context::from_waker(Waker::noop());
          let mut next_fut = pin!(conn.next_request());
          assert!(
            next_fut.as_mut().poll(&mut cx).is_pending(),
            "next_request must not advance before prior response completes"
          );
        }

        resp
          .respond(Response::new(StatusCode::OK).with_body(reply))
          .await
          .unwrap();
      }

      assert!(conn.next_request().await.unwrap().is_none());
    });

    assert_eq!(caller.answer(false).await.unwrap().body(), b"one");
    assert_eq!(caller.answer(false).await.unwrap().body(), b"two");
    assert_eq!(caller.answer(false).await.unwrap().body(), b"three");
    caller.finish().await.unwrap();
    srv_task.await.unwrap();
  }

  /// RFC 9112 §9.3.2: server driver serves complete pipelined requests in FIFO
  /// order even when unread trailing bytes exceed `max_head_bytes`, refusing only
  /// when advancing to parse the oversized incomplete next request.
  #[tokio::test(start_paused = true)]
  async fn server_pipelined_buffer_serves_complete_requests_before_oversized_next_head_driver() {
    let opts = ServerOptions::new().with_limits(Limits::server().with_max_head_bytes(256));
    let (client, server) = link(30_110, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &opts);

    let mut wire = Vec::new();
    wire.extend_from_slice(b"GET /first HTTP/1.1\r\nHost: h\r\n\r\n");
    wire.extend_from_slice(b"GET /second HTTP/1.1\r\nHost: h\r\n\r\n");
    wire.extend_from_slice(b"GET /third HTTP/1.1\r\nHost: h\r\nX-Big: ");
    wire.extend(std::iter::repeat_n(b'a', 400));
    caller.send(&wire).await.unwrap();

    let srv_task = tokio::spawn(async move {
      for (expected_path, body) in [("/first", "r1"), ("/second", "r2")] {
        let ex = conn.next_request().await.unwrap().unwrap();
        assert_eq!(ex.request().head().path(), expected_path);
        let (_req, resp) = ex.into_parts();
        resp
          .respond(Response::new(StatusCode::OK).with_body(body))
          .await
          .unwrap();
      }
      let err = conn
        .next_request()
        .await
        .expect_err("oversized third request must fail");
      assert_eq!(err.kind(), ErrorKind::Refused(Limit::Head));
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let a1 = caller.answer(false).await.unwrap();
    assert_eq!(a1.status(), 200);
    assert_eq!(a1.body(), b"r1");
    let a2 = caller.answer(false).await.unwrap();
    assert_eq!(a2.status(), 200);
    assert_eq!(a2.body(), b"r2");
    let a3 = caller.answer(false).await.unwrap();
    assert_eq!(a3.status(), 431);
    caller.finish().await.unwrap();
    srv_task.await.unwrap();
  }

  /// RFC 9112 §7.1: when a chunked upload body source errors or a write fails
  /// mid-upload with no server response, the client omits the terminating
  /// `0\r\n\r\n`, abandons the source once, and closes the connection.
  #[tokio::test(start_paused = true)]
  async fn client_mid_upload_source_or_write_error_omits_final_chunk_and_closes() {
    // Case A: BodySource error after first chunk reached the wire.
    {
      let (c, mut s) = link(30_120, Plan::new());
      let trace = c.trace();
      let server = tokio::spawn(async move {
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw).await;
        raw
      });

      let (src, stats) = TrackedSource::new(
        BodyLength::Unknown,
        vec![
          SourceStep::Chunk(Bytes::copy_from_slice(b"first-chunk")),
          SourceStep::PendingOnce,
          SourceStep::Error(Error::new(ErrorKind::Io, RetryClass::Unknown)),
        ],
      );
      let rec = HomeRecord::new();
      let req = Request::post("http://example.test/up-err")
        .unwrap()
        .with_body(Body::from_source(Box::new(src)));
      let err = boxed_h1(c, &ClientOptions::new())
        .send_request(rec.home(), req, None)
        .await
        .expect_err("source error must fail upload");
      assert_eq!(err.error().kind(), ErrorKind::BodySource);
      assert!(err.into_parts().1.is_none());
      assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
      assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);

      let wire = server.await.unwrap();
      assert_eq!(wire, trace.sent());
      assert!(wire.windows(16).any(|w| w == b"b\r\nfirst-chunk\r\n"));
      assert!(
        !wire.windows(5).any(|w| w == b"0\r\n\r\n"),
        "aborted chunked upload must not emit terminating zero chunk"
      );
    }

    // Case B: Transport write failure mid-upload with no server response.
    {
      let (c, mut s) = link(30_121, Plan::new().with_write_error(Side::Left, 90));
      let trace = c.trace();
      let server = tokio::spawn(async move {
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw).await;
        raw
      });

      let (src, stats) = TrackedSource::new(
        BodyLength::Unknown,
        vec![
          SourceStep::Chunk(Bytes::from(vec![b'x'; 200])),
          SourceStep::PendingForever,
        ],
      );
      let rec = HomeRecord::new();
      let req = Request::post("http://example.test/write-err")
        .unwrap()
        .with_body(Body::from_source(Box::new(src)));
      let err = boxed_h1(c, &ClientOptions::new())
        .send_request(rec.home(), req, None)
        .await
        .expect_err("write failure must fail upload");
      assert_eq!(err.error().kind(), ErrorKind::Closed);
      assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
      assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);

      let _ = server.await.unwrap();
      assert!(
        !trace.sent().windows(5).any(|w| w == b"0\r\n\r\n"),
        "failed upload must not emit terminating zero chunk"
      );
    }
  }

  /// RFC 9112 §9.6: response-head, body, and total timeouts as well as dropping
  /// an in-flight request future abort promptly, close the underlying connection,
  /// yield no trailing bytes, and leave other connections working cleanly.
  #[tokio::test(start_paused = true)]
  async fn client_cancellation_and_timeouts_close_connection_yield_no_trailing_bytes() {
    let opts = ClientOptions::new();

    // 1. Response-head timeout closes connection cleanly.
    {
      let (c, mut s) = link(30_130, Plan::new());
      let server = tokio::spawn(async move {
        let _ = read_until_double_crlf(&mut s).await;
        let mut sink = [0u8; 32];
        // Client closes connection after 200 ms timeout; server observes EOF/Reset promptly.
        let res = s.read(&mut sink).await;
        matches!(res, Ok(0) | Err(_))
      });

      let rec = HomeRecord::new();
      let t0 = TokioInstant::now();
      let req = Request::get("http://example.test/rh")
        .unwrap()
        .with_limit_for(Wait::ResponseHead, Some(Duration::from_millis(200)));
      let err = boxed_h1(c, &opts)
        .send_request(rec.home(), req, None)
        .await
        .expect_err("response-head timeout");
      assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::ResponseHead));
      assert_eq!(TokioInstant::now() - t0, Duration::from_millis(200));
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      assert!(server.await.unwrap());
    }

    // 2. Body timeout mid-response-body yields sticky error (no trailing bytes) and closes.
    {
      let (c, mut s) = link(30_131, Plan::new());
      let server = tokio::spawn(async move {
        let _ = read_until_double_crlf(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart1")
          .await
          .unwrap();
        s.flush().await.unwrap();
        let mut sink = [0u8; 32];
        matches!(s.read(&mut sink).await, Ok(0) | Err(_))
      });

      let rec = HomeRecord::new();
      let req = Request::get("http://example.test/body-to")
        .unwrap()
        .with_limit_for(Wait::Body, Some(Duration::from_millis(200)));
      let resp = boxed_h1(c, &opts)
        .send_request(rec.home(), req, None)
        .await
        .unwrap();
      let mut body = resp.into_body();
      assert_eq!(body.data().await.unwrap().unwrap().as_ref(), b"part1");

      let t0 = TokioInstant::now();
      let err1 = body.data().await.unwrap().expect_err("body timeout");
      assert_eq!(err1.kind(), ErrorKind::Timeout(Phase::Body));
      assert_eq!(TokioInstant::now() - t0, Duration::from_millis(200));

      // Subsequent poll must repeat the sticky error and never yield trailing bytes.
      let err2 = body.data().await.unwrap().expect_err("sticky timeout");
      assert_eq!(err2.kind(), ErrorKind::Timeout(Phase::Body));

      drop(body);
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      assert!(server.await.unwrap());
    }

    // 3. Total timeout mid-response-body yields sticky error and closes connection.
    {
      let (c, mut s) = link(30_132, Plan::new());
      let server = tokio::spawn(async move {
        let _ = read_until_double_crlf(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhead1")
          .await
          .unwrap();
        s.flush().await.unwrap();
        let mut sink = [0u8; 32];
        matches!(s.read(&mut sink).await, Ok(0) | Err(_))
      });

      let mut conn = boxed_client(c, &opts);
      let req = Request::get("http://example.test/total-to")
        .unwrap()
        .with_total_timeout(Duration::from_millis(300));
      let resp = conn.send_request(req).await.unwrap();
      let mut body = resp.into_body();
      assert_eq!(body.data().await.unwrap().unwrap().as_ref(), b"head1");

      let err1 = body.data().await.unwrap().expect_err("total timeout");
      assert_eq!(err1.kind(), ErrorKind::Timeout(Phase::Total));
      let err2 = body
        .data()
        .await
        .unwrap()
        .expect_err("sticky total timeout");
      assert_eq!(err2.kind(), ErrorKind::Timeout(Phase::Total));

      drop(body);
      assert!(server.await.unwrap());
      let follow = conn
        .send_request(Request::get("http://example.test/after-total").unwrap())
        .await
        .expect_err("connection must be closed after total timeout");
      assert_eq!(follow.error().kind(), ErrorKind::Closed);
      assert_eq!(follow.error().retry_class(), RetryClass::Unprocessed);
    }

    // 4. Canceling/dropping a `send_request` future closes connection while a sibling succeeds.
    {
      let (c1, mut s1) = link(30_133, Plan::new());
      let head_arrived = Signal::new();
      let head_arrived_s = head_arrived.clone();
      let server1 = tokio::spawn(async move {
        let _ = read_until_double_crlf(&mut s1).await;
        head_arrived_s.notify();
        let mut sink = [0u8; 32];
        matches!(s1.read(&mut sink).await, Ok(0) | Err(_))
      });

      let rec = HomeRecord::new();
      let conn1 = boxed_h1(c1, &opts);
      {
        let mut fut = pin!(conn1.send_request(
          rec.home(),
          Request::get("http://example.test/cancel").unwrap(),
          None,
        ));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        head_arrived.wait().await;
      }
      assert_eq!(rec.parked(), 0);
      assert_eq!(rec.dropped_unparked(), 1);
      assert!(server1.await.unwrap());

      // Unaffected connection continues working normally.
      let (c2, s2) = link(30_134, Plan::new());
      let server2 = tokio::spawn(
        Script::new(s2)
          .answer(response_counted(200, "", b"healthy"))
          .run(),
      );
      let mut conn2 = boxed_client(c2, &opts);
      let resp = conn2
        .send_request(Request::get("http://example.test/ok").unwrap())
        .await
        .unwrap();
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"healthy");
      drop(conn2);
      let _ = server2.await.unwrap();
    }
  }

  /// RFC 9110 §10.1.1: server preserves the incoming `Expect` header for the
  /// handler, defers `100 Continue` on chunked requests until body reads begin,
  /// and reuses the connection afterwards.
  #[tokio::test(start_paused = true)]
  async fn server_expect_100_continue_chunked_deferred_and_reused_driver() {
    let (client, server) = link(30_140, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let allow_read = Signal::new();
    let allow_read_s = allow_read.clone();
    let head_checked = Signal::new();
    let head_checked_s = head_checked.clone();

    let srv_task = tokio::spawn(async move {
      let ex1 = conn.next_request().await.unwrap().unwrap();
      let (req1, resp1) = ex1.into_parts();
      assert_eq!(
        req1.head().fields().get("expect"),
        Some(b"100-CoNtInUe".as_slice())
      );
      head_checked_s.notify();

      allow_read_s.wait().await;
      let data = req1.into_body().collect(1024).await.unwrap();
      assert_eq!(data, b"chunked-100");
      resp1
        .respond(Response::new(StatusCode::OK).with_body("echo:chunked-100"))
        .await
        .unwrap();

      let ex2 = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex2.request().head().path(), "/reused");
      let (_req2, resp2) = ex2.into_parts();
      resp2
        .respond(Response::new(StatusCode::OK).with_body("reused-ok"))
        .await
        .unwrap();

      assert!(conn.next_request().await.unwrap().is_none());
    });

    caller
      .send(
        b"POST /ch100 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nExpect: 100-CoNtInUe\r\n\r\n",
      )
      .await
      .unwrap();
    head_checked.wait().await;
    tokio::task::yield_now().await;

    // 100 Continue must not have been emitted before the handler begins reading the body.
    {
      let mut ans_fut = pin!(caller.answer(false));
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      assert!(ans_fut.as_mut().poll(&mut cx).is_pending());
    }

    allow_read.notify();
    let interim = caller.answer(false).await.unwrap();
    assert_eq!(interim.status(), 100);

    caller.send(b"b\r\nchunked-100\r\n0\r\n\r\n").await.unwrap();
    let a1 = caller.answer(false).await.unwrap();
    assert_eq!(a1.status(), 200);
    assert_eq!(a1.body(), b"echo:chunked-100");

    caller
      .send(b"GET /reused HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a2 = caller.answer(false).await.unwrap();
    assert_eq!(a2.status(), 200);
    assert_eq!(a2.body(), b"reused-ok");

    caller.finish().await.unwrap();
    srv_task.await.unwrap();
  }

  /// RFC 9110 §15.2 & §10.1.1: concurrently sending `102` and `103` interim
  /// responses while reading an `Expect: 100-continue` request body completes
  /// cleanly without races or framing corruption.
  #[tokio::test(start_paused = true)]
  async fn server_concurrent_102_103_interims_alongside_expect_100_continue_body() {
    let (client, server) = link(30_150, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let srv_task = tokio::spawn(async move {
      let ex = conn.next_request().await.unwrap().unwrap();
      let (req, mut resp) = ex.into_parts();

      let reader = tokio::spawn(async move { req.into_body().collect(4096).await.unwrap() });
      let writer = tokio::spawn(async move {
        let mut f102 = Fields::new();
        f102.append("x-stage", "prep").unwrap();
        resp
          .inform(StatusCode::new(102).unwrap(), &f102)
          .await
          .unwrap();
        tokio::task::yield_now().await;
        let mut f103 = Fields::new();
        f103.append("link", "</style.css>; rel=preload").unwrap();
        resp.inform(StatusCode::EARLY_HINTS, &f103).await.unwrap();
        let got = reader.await.unwrap();
        assert_eq!(got, expected);
        resp
          .respond(Response::new(StatusCode::OK).with_body("done"))
          .await
          .unwrap();
      });
      writer.await.unwrap();

      let ex2 = conn.next_request().await.unwrap().unwrap();
      let (_req2, resp2) = ex2.into_parts();
      resp2
        .respond(Response::new(StatusCode::OK).with_body("clean-after"))
        .await
        .unwrap();
      assert!(conn.next_request().await.unwrap().is_none());
    });

    caller
      .send(
        b"POST /work HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 1024\r\n\r\n",
      )
      .await
      .unwrap();

    let mut interims = Vec::new();
    let mut saw_103_link = false;
    let final_ans = loop {
      let ans = caller.answer(false).await.unwrap();
      if (100..200).contains(&ans.status()) {
        interims.push(ans.status());
        if ans.status() == 100 {
          for piece in payload.chunks(256) {
            caller.send(piece).await.unwrap();
          }
        } else if ans.status() == 103
          && head_lower(ans.head()).contains("link: </style.css>; rel=preload\r\n")
        {
          saw_103_link = true;
        }
      } else {
        break ans;
      }
    };

    assert_eq!(final_ans.status(), 200);
    assert_eq!(final_ans.body(), b"done");
    assert_eq!(interims.len(), 3);
    assert!(interims.contains(&100));
    assert!(interims.contains(&102));
    assert!(interims.contains(&103));
    assert!(saw_103_link);

    caller
      .send(b"GET /after HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let after = caller.answer(false).await.unwrap();
    assert_eq!(after.status(), 200);
    assert_eq!(after.body(), b"clean-after");

    caller.finish().await.unwrap();
    srv_task.await.unwrap();
  }

  /// RFC 9110 §10.1.1: after responding or dropping the responder on an unread
  /// `Expect: 100-continue` request (including on a pipelined second request),
  /// reading the body fails immediately without hanging or emitting `100 Continue`,
  /// and no third pipelined request is served.
  #[tokio::test(start_paused = true)]
  async fn server_unread_expect_100_after_respond_or_drop_does_not_hang_or_serve_third_pipelined() {
    // Part A: respond 200 without reading body -> body.read() returns Closed, no 100.
    {
      let (client, server) = link(30_160, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(
          b"POST /skip HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 50\r\n\r\n",
        )
        .await
        .unwrap();

      let srv_task = tokio::spawn(async move {
        let ex = conn.next_request().await.unwrap().unwrap();
        let (req, resp) = ex.into_parts();
        resp
          .respond(Response::new(StatusCode::OK).with_body("early"))
          .await
          .unwrap();
        let mut buf = [0u8; 16];
        let err = req
          .into_body()
          .read(&mut buf)
          .await
          .expect_err("detached unread body must fail immediately");
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert!(conn.next_request().await.unwrap().is_none());
      });

      let ans = caller.answer(false).await.unwrap();
      assert_eq!(ans.status(), 200);
      assert_eq!(ans.body(), b"early");
      assert!(head_lower(ans.head()).contains("connection: close\r\n"));
      caller.finish().await.unwrap();
      srv_task.await.unwrap();
    }

    // Part B: drop responder without responding -> body.read() returns Closed, 500 emitted, no 100.
    {
      let (client, server) = link(30_161, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(
          b"POST /drop HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 50\r\n\r\n",
        )
        .await
        .unwrap();

      let srv_task = tokio::spawn(async move {
        let ex = conn.next_request().await.unwrap().unwrap();
        let (req, resp) = ex.into_parts();
        drop(resp);
        let mut buf = [0u8; 16];
        let err = req
          .into_body()
          .read(&mut buf)
          .await
          .expect_err("body after dropped responder must fail immediately");
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert!(conn.next_request().await.unwrap().is_none());
      });

      let ans = caller.answer(false).await.unwrap();
      assert_eq!(ans.status(), 500);
      caller.finish().await.unwrap();
      srv_task.await.unwrap();
    }

    // Part C: 3-request pipeline where request 2 carries Expect: 100-continue and goes unread.
    {
      let (client, server) = link(30_162, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(
          b"GET /1 HTTP/1.1\r\nHost: h\r\n\r\n\
            POST /2 HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello\
            GET /3 HTTP/1.1\r\nHost: h\r\n\r\n",
        )
        .await
        .unwrap();

      let srv_task = tokio::spawn(async move {
        let ex1 = conn.next_request().await.unwrap().unwrap();
        assert_eq!(ex1.request().head().path(), "/1");
        let (_req1, resp1) = ex1.into_parts();
        resp1
          .respond(Response::new(StatusCode::OK).with_body("first"))
          .await
          .unwrap();

        let ex2 = conn.next_request().await.unwrap().unwrap();
        assert_eq!(ex2.request().head().path(), "/2");
        let (req2, resp2) = ex2.into_parts();
        resp2
          .respond(Response::new(StatusCode::FORBIDDEN).with_body("denied"))
          .await
          .unwrap();
        let mut buf = [0u8; 16];
        let err = req2
          .into_body()
          .read(&mut buf)
          .await
          .expect_err("unread pipelined body must fail");
        assert_eq!(err.kind(), ErrorKind::Closed);

        assert!(
          conn.next_request().await.unwrap().is_none(),
          "third pipelined request must never be served behind unread Expect: 100-continue"
        );
      });

      let a1 = caller.answer(false).await.unwrap();
      assert_eq!(a1.status(), 200);
      assert_eq!(a1.body(), b"first");
      let a2 = caller.answer(false).await.unwrap();
      assert_eq!(a2.status(), 403);
      assert_eq!(a2.body(), b"denied");
      assert!(head_lower(a2.head()).contains("connection: close\r\n"));
      caller.finish().await.unwrap();
      assert_eq!(caller.end().await, Ending::Fin);
      srv_task.await.unwrap();
    }
  }

  /// RFC 9110 §10.1.1: when a client sends its request body without waiting
  /// for `100 Continue` and the server handler calls `Responder::start` before
  /// reading the request body, the full body is still delivered intact without
  /// emitting `100 Continue`.
  #[tokio::test(start_paused = true)]
  async fn server_start_before_read_delivers_whole_body_when_expect_100_client_sends_without_waiting()
   {
    let payload = b"eager-body-without-waiting";

    for send_body_after_head in [false, true] {
      let (client, server) = link(30_165 + u64::from(send_body_after_head), Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());
      let head_started = Signal::new();
      let head_started_s = head_started.clone();

      let srv_task = tokio::spawn(async move {
        let ex = conn.next_request().await.unwrap().unwrap();
        let (req, resp) = ex.into_parts();
        let mut writer = resp
          .start(
            Response::new(StatusCode::OK).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .unwrap();
        head_started_s.notify();

        let body = req.into_body().collect(256).await.unwrap();
        assert_eq!(body.as_slice(), payload);
        writer.send(body).await.unwrap();
        writer.finish(None).await.unwrap();
        assert!(conn.next_request().await.unwrap().is_none());
      });

      let head = format!(
        "POST /eager-start HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
        payload.len()
      );
      if send_body_after_head {
        caller.send(head.as_bytes()).await.unwrap();
        head_started.wait().await;
        caller.send(payload).await.unwrap();
      } else {
        let mut wire = head.into_bytes();
        wire.extend_from_slice(payload);
        caller.send(&wire).await.unwrap();
      }

      let ans = caller.answer(false).await.unwrap();
      assert_eq!(ans.status(), 200);
      assert_eq!(ans.body(), payload);
      caller.finish().await.unwrap();
      srv_task.await.unwrap();
    }
  }

  /// RFC 9112 §9.3.2: a pipelined second request carrying `Expect: 100-continue`
  /// emits `100 Continue` strictly after the first response's queued unflushed
  /// body finishes completely.
  #[tokio::test(start_paused = true)]
  async fn server_pipelined_second_expect_100_waits_for_first_response_body_completion() {
    let (client, server) = link(30_170, Plan::new().with_buffer(128));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());
    let first_body = vec![b'A'; 2048];
    let first_expected = first_body.clone();

    let srv_task = tokio::spawn(async move {
      let ex1 = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex1.request().head().path(), "/first");
      let (_req1, resp1) = ex1.into_parts();
      resp1
        .respond(Response::new(StatusCode::OK).with_body(first_body))
        .await
        .unwrap();

      let ex2 = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex2.request().head().path(), "/second");
      let (req2, resp2) = ex2.into_parts();
      let got = req2.into_body().collect(64).await.unwrap();
      assert_eq!(got, b"ping");
      resp2
        .respond(Response::new(StatusCode::OK).with_body("pong"))
        .await
        .unwrap();

      assert!(conn.next_request().await.unwrap().is_none());
    });

    // Pipeline both requests together while the link buffer is 128 bytes.
    caller
      .send(
        b"GET /first HTTP/1.1\r\nHost: h\r\n\r\n\
          POST /second HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n",
      )
      .await
      .unwrap();

    // Response 1's entire 2048-byte body arrives cleanly before any 100 Continue.
    let a1 = caller.answer(false).await.unwrap();
    assert_eq!(a1.status(), 200);
    assert_eq!(a1.body(), first_expected.as_slice());

    // 100 Continue for request 2 follows strictly after response 1 completes.
    let a100 = caller.answer(false).await.unwrap();
    assert_eq!(a100.status(), 100);

    caller.send(b"ping").await.unwrap();
    let a2 = caller.answer(false).await.unwrap();
    assert_eq!(a2.status(), 200);
    assert_eq!(a2.body(), b"pong");

    caller.finish().await.unwrap();
    srv_task.await.unwrap();
  }

  /// RFC 9110 §7.8: an Upgrade request with multi-token `Connection: keep-alive, upgrade`
  /// and a `Content-Length` request body delivers the body completely before
  /// switching protocols and leaves trailing upgraded bytes untouched.
  #[tokio::test(start_paused = true)]
  async fn server_upgrade_counted_body_and_multi_token_connection_preserves_trailing_bytes() {
    let (client, server) = link(30_180, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &ServerOptions::new());

    caller
      .send(
        b"POST /up-body HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, upgrade\r\n\
          Upgrade: proto/2\r\nContent-Length: 9\r\n\r\nreq-body!TRAILING-UPGRADED",
      )
      .await
      .unwrap();

    let ex = conn.next_request().await.unwrap().unwrap();
    assert_eq!(ex.request().head().protocol(), Some("proto/2"));
    let (req, resp) = ex.into_parts();

    // Attempting to switch before consuming the counted body fails and returns Responder.
    let early_up = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "proto/2")
      .unwrap()
      .map_body(|_| ());
    let err = resp.upgrade(early_up).await.unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    let resp = err
      .into_responder()
      .expect("responder returned while body unread");

    let body = req.into_body().collect(64).await.unwrap();
    assert_eq!(body, b"req-body!");

    let accept_up = Response::new(StatusCode::SWITCHING_PROTOCOLS)
      .with_field("upgrade", "proto/2")
      .unwrap()
      .map_body(|_| ());
    let mut upgraded = resp
      .upgrade(accept_up)
      .await
      .expect("upgrade succeeds after body");
    assert!(conn.next_request().await.unwrap().is_none());

    let ans = caller.answer(false).await.unwrap();
    assert_eq!(ans.status(), 101);

    let mut trailing = [0u8; 17];
    upgraded.read_exact(&mut trailing).await.unwrap();
    assert_eq!(&trailing, b"TRAILING-UPGRADED");

    upgraded.write_all(b"SWITCHED-OK").await.unwrap();
    upgraded.flush().await.unwrap();
    let (mut client_end, mut leftover) = caller.into_parts();
    while leftover.len() < 11 {
      let mut tmp = [0u8; 32];
      let n = client_end.read(&mut tmp).await.unwrap();
      assert!(n > 0);
      leftover.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&leftover[..11], b"SWITCHED-OK");
  }

  /// RFC 9110 §7.8: declining an Upgrade with a normal chunked final response
  /// cancels the switch, continues HTTP/1.1 framing, and permits reuse/pipelining.
  #[tokio::test(start_paused = true)]
  async fn declined_upgrade_keeps_server_and_client_http11_framing_intact() {
    // 1. Server declines pipelined Upgrade with 401 chunked and serves pipelined follow-up.
    {
      let (client, server) = link(30_190, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(
          b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: custom/1\r\n\r\n\
            GET /after HTTP/1.1\r\nHost: h\r\n\r\n",
        )
        .await
        .unwrap();

      let srv_task = tokio::spawn(async move {
        let ex1 = conn.next_request().await.unwrap().unwrap();
        let (_req1, resp1) = ex1.into_parts();
        let mut w = resp1
          .start(
            Response::new(StatusCode::UNAUTHORIZED).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .unwrap();
        w.send(b"auth-needed".to_vec()).await.unwrap();
        w.finish(None).await.unwrap();

        let ex2 = conn.next_request().await.unwrap().unwrap();
        assert_eq!(ex2.request().head().path(), "/after");
        let (_req2, resp2) = ex2.into_parts();
        resp2
          .respond(Response::new(StatusCode::OK).with_body("reused-ok"))
          .await
          .unwrap();
        assert!(conn.next_request().await.unwrap().is_none());
      });

      let a1 = caller.answer(false).await.unwrap();
      assert_eq!(a1.status(), 401);
      assert_eq!(a1.body(), b"auth-needed");
      assert!(head_lower(a1.head()).contains("transfer-encoding: chunked\r\n"));
      let a2 = caller.answer(false).await.unwrap();
      assert_eq!(a2.status(), 200);
      assert_eq!(a2.body(), b"reused-ok");
      caller.finish().await.unwrap();
      srv_task.await.unwrap();
    }

    // 2. Client `upgrade()` handles 407 chunked refusal cleanly as `Switch::Refused`.
    {
      let (c, s) = link(30_191, Plan::new());
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_chunked(
            407,
            "proxy-authenticate: Basic realm=\"p\"\r\n",
            &[b"proxy-auth".as_slice()],
            &[],
          ))
          .run(),
      );
      let conn = boxed_client(c, &ClientOptions::new());
      let req = Request::get("http://example.test/ws")
        .unwrap()
        .with_upgrade("custom/1")
        .unwrap();
      match conn.upgrade(req).await.expect("407 refusal") {
        Switch::Refused(resp) => {
          assert_eq!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
          assert_eq!(resp.into_body().collect(64).await.unwrap(), b"proxy-auth");
        }
        Switch::Switched(_, _) => panic!("expected Switch::Refused"),
      }
      let _ = server.await.unwrap();
    }
  }

  /// RFC 9110 §15.2: passing a `1xx` status code to `Responder::respond` or
  /// `Responder::start` is rejected with `InvalidMessage` without emitting `1xx`
  /// headers to the wire.
  #[tokio::test(start_paused = true)]
  async fn server_rejects_1xx_final_response_without_committing_headers() {
    for use_start in [false, true] {
      let (client, server) = link(30_200 + u64::from(use_start), Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(b"GET /bad-final HTTP/1.1\r\nHost: h\r\n\r\n")
        .await
        .unwrap();

      let srv_task = tokio::spawn(async move {
        let ex = conn.next_request().await.unwrap().unwrap();
        let (_req, resp) = ex.into_parts();
        let err = if use_start {
          resp
            .start(
              Response::new(StatusCode::CONTINUE).map_body(|_| ()),
              BodyLength::Exact(0),
            )
            .await
            .unwrap_err()
        } else {
          resp
            .respond(Response::new(StatusCode::EARLY_HINTS))
            .await
            .unwrap_err()
        };
        assert_eq!(err.kind(), ErrorKind::InvalidMessage);
        assert!(conn.next_request().await.unwrap().is_none());
      });

      // Dropping the responder after rejection emits 500, never 100 or 103.
      let ans = caller.answer(false).await.unwrap();
      assert_eq!(ans.status(), 500);
      caller.finish().await.unwrap();
      srv_task.await.unwrap();
    }
  }

  /// RFC 9110 §15.5.14: per-exchange server body limits allow `u64::MAX`, allow
  /// empty and reject non-empty bodies on `Some(0)`, return sticky limit errors,
  /// and emit `413` with `connection: close` cleanly under concurrent reader/writer tasks.
  #[tokio::test(start_paused = true)]
  async fn server_body_limit_sticky_error_zero_u64_max_and_413_connection_close() {
    // 1. Keep-alive overflow -> sticky Refused(Limit::Body) + 413 with connection: close.
    {
      let (client, server) = link(30_210, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      caller
        .send(b"POST /big HTTP/1.1\r\nHost: h\r\nContent-Length: 16\r\n\r\n0123456789abcdef")
        .await
        .unwrap();

      let srv_task = tokio::spawn(async move {
        let mut ex = conn.next_request().await.unwrap().unwrap();
        ex.set_max_body(Some(8));
        let (req, resp) = ex.into_parts();

        let reader = tokio::spawn(async move {
          let mut body = req.into_body();
          let err1 = body.data().await.unwrap().expect_err("first limit error");
          assert_eq!(err1.kind(), ErrorKind::Refused(Limit::Body));
          let err2 = body.data().await.unwrap().expect_err("sticky limit error");
          assert_eq!(err2.kind(), ErrorKind::Refused(Limit::Body));
        });
        reader.await.unwrap();

        resp
          .respond(Response::new(StatusCode::CONTENT_TOO_LARGE))
          .await
          .unwrap();
        let conn_err = conn.next_request().await.expect_err("limit fault reported");
        assert_eq!(conn_err.kind(), ErrorKind::Refused(Limit::Body));
        assert!(conn.next_request().await.unwrap().is_none());
      });

      let ans = caller.answer(false).await.unwrap();
      assert_eq!(ans.status(), 413);
      assert!(head_lower(ans.head()).contains("connection: close\r\n"));
      caller.finish().await.unwrap();
      srv_task.await.unwrap();
    }

    // 2. Zero limit allows empty chunked body, u64::MAX allows normal body, zero rejects 1-byte body.
    {
      let (client, server) = link(30_211, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = boxed_server(server, &ServerOptions::new());

      let srv_task = tokio::spawn(async move {
        // Exchange 1: zero limit with empty chunked body succeeds.
        let mut ex1 = conn.next_request().await.unwrap().unwrap();
        ex1.set_max_body(Some(0));
        let (req1, resp1) = ex1.into_parts();
        assert!(req1.into_body().collect(64).await.unwrap().is_empty());
        resp1
          .respond(Response::new(StatusCode::OK).with_body("empty-ok"))
          .await
          .unwrap();

        // Exchange 2: u64::MAX limit succeeds without overflow.
        let mut ex2 = conn.next_request().await.unwrap().unwrap();
        ex2.set_max_body(Some(u64::MAX));
        let (req2, resp2) = ex2.into_parts();
        assert_eq!(req2.into_body().collect(64).await.unwrap(), b"max-ok");
        resp2
          .respond(Response::new(StatusCode::OK).with_body("max-ok"))
          .await
          .unwrap();

        // Exchange 3: zero limit rejects 1-byte chunked body with 413 + connection: close.
        let mut ex3 = conn.next_request().await.unwrap().unwrap();
        ex3.set_max_body(Some(0));
        let (req3, resp3) = ex3.into_parts();
        let err = req3.into_body().collect(64).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
        drop(resp3);
        let conn_err = conn.next_request().await.unwrap_err();
        assert_eq!(conn_err.kind(), ErrorKind::Refused(Limit::Body));
        assert!(conn.next_request().await.unwrap().is_none());
      });

      caller
        .send(b"POST /z0 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        .await
        .unwrap();
      assert_eq!(caller.answer(false).await.unwrap().body(), b"empty-ok");

      caller
        .send(b"POST /max HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\nmax-ok")
        .await
        .unwrap();
      assert_eq!(caller.answer(false).await.unwrap().body(), b"max-ok");

      caller
        .send(
          b"POST /z1 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
      let a3 = caller.answer(false).await.unwrap();
      assert_eq!(a3.status(), 413);
      assert!(head_lower(a3.head()).contains("connection: close\r\n"));
      caller.finish().await.unwrap();
      srv_task.await.unwrap();
    }
  }

  /// RFC 9112 §9.3: server `request_head` timeout is cleared after head reception
  /// and between keep-alive exchanges so slow handlers and idle waits inside
  /// `idle` timeout survive, while exceeding `idle` closes cleanly.
  #[tokio::test(start_paused = true)]
  async fn server_request_head_timeout_cleared_for_long_handler_and_idle_timeout_closes_cleanly() {
    let opts = ServerOptions::new().with_timeouts(
      Timeouts::server()
        .with_request_head(Some(Duration::from_secs(5)))
        .with_idle(Some(Duration::from_secs(20))),
    );
    let (client, server) = link(30_220, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &opts);

    let srv_task = tokio::spawn(async move {
      let ex1 = conn.next_request().await.unwrap().unwrap();
      let (_req1, resp1) = ex1.into_parts();
      // Handler sleeps 12 s (> 5 s request_head) before responding.
      tokio::time::sleep(Duration::from_secs(12)).await;
      resp1
        .respond(Response::new(StatusCode::OK).with_body("slow-done"))
        .await
        .unwrap();

      let ex2 = conn.next_request().await.unwrap().unwrap();
      let (_req2, resp2) = ex2.into_parts();
      resp2
        .respond(Response::new(StatusCode::OK).with_body("second-ok"))
        .await
        .unwrap();

      let idle_start = TokioInstant::now();
      assert!(conn.next_request().await.unwrap().is_none());
      assert_eq!(TokioInstant::now() - idle_start, Duration::from_secs(20));
    });

    caller
      .send(b"GET /slow HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a1 = caller.answer(false).await.unwrap();
    assert_eq!(a1.status(), 200);
    assert_eq!(a1.body(), b"slow-done");

    // Idle for 12 s (> 5 s request_head, < 20 s idle) before sending request 2.
    tokio::time::sleep(Duration::from_secs(12)).await;
    caller
      .send(b"GET /second HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a2 = caller.answer(false).await.unwrap();
    assert_eq!(a2.status(), 200);
    assert_eq!(a2.body(), b"second-ok");

    // Stay idle past 20 s -> server closes cleanly with FIN (no 408 refusal).
    assert_eq!(caller.end().await, Ending::Fin);
    srv_task.await.unwrap();
  }

  /// RFC 9112 §9.6: per-exchange `Wait::Write` timeout aborts stalled
  /// backpressured response writes with a sticky `Timeout(Write)` on subsequent
  /// `BodyWriter::send` and `finish` calls, and truncates the client stream.
  #[tokio::test(start_paused = true)]
  async fn server_write_timeout_sticky_on_body_writer_and_truncates_client() {
    let opts = ServerOptions::new().with_limits(Limits::server().with_send_high_water(256));
    let (client, server) = link(30_230, Plan::new().with_buffer(256));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &opts);

    caller
      .send(b"GET /stalled HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();

    let mut ex = conn.next_request().await.unwrap().unwrap();
    ex.set_limit_for(Wait::Write, Some(Duration::from_millis(500)));
    let (_req, resp) = ex.into_parts();

    let mut writer = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();
    // First send queues past send_high_water and fills the 256-byte link buffer.
    writer.send(vec![b'x'; 512]).await.unwrap();

    let t0 = TokioInstant::now();
    let err1 = writer
      .send(vec![b'y'; 512])
      .await
      .expect_err("stalled backpressured send must time out");
    assert_eq!(err1.kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(TokioInstant::now() - t0, Duration::from_millis(500));

    // Subsequent send and finish repeat the sticky Timeout(Write) error.
    let err2 = writer
      .send(b"again".to_vec())
      .await
      .expect_err("second send must return sticky timeout");
    assert_eq!(err2.kind(), ErrorKind::Timeout(Phase::Write));

    let err3 = writer
      .finish(None)
      .await
      .expect_err("finish must return sticky timeout");
    assert_eq!(err3.kind(), ErrorKind::Timeout(Phase::Write));

    let loop_err = conn.next_request().await.unwrap_err();
    assert_eq!(loop_err.kind(), ErrorKind::Timeout(Phase::Write));
    assert!(conn.next_request().await.unwrap().is_none());

    // Client sees truncation (no complete response).
    assert!(caller.answer(false).await.is_none());
  }

  /// RFC 9112 §9.3: disabling the server write timeout (`with_write(None)`) lets
  /// backpressured writes survive past 30 s and complete across reused requests.
  #[tokio::test(start_paused = true)]
  async fn server_write_timeout_disabled_resumes_after_long_backpressure_and_reuse() {
    let opts = ServerOptions::new()
      .with_limits(Limits::server().with_send_high_water(256))
      .with_timeouts(Timeouts::server().with_write(None));
    let (client, server) = link(30_240, Plan::new().with_buffer(256));
    let mut caller = Caller::new(client);
    let mut conn = boxed_server(server, &opts);
    let payload1 = vec![b'1'; 4096];
    let payload2 = vec![b'2'; 4096];
    let p1_srv = payload1.clone();
    let p2_srv = payload2.clone();

    let srv_task = tokio::spawn(async move {
      let ex1 = conn.next_request().await.unwrap().unwrap();
      let (_req1, resp1) = ex1.into_parts();
      resp1
        .respond(Response::new(StatusCode::OK).with_body(p1_srv))
        .await
        .unwrap();

      let ex2 = conn.next_request().await.unwrap().unwrap();
      let (_req2, resp2) = ex2.into_parts();
      resp2
        .respond(Response::new(StatusCode::OK).with_body(p2_srv))
        .await
        .unwrap();

      assert!(conn.next_request().await.unwrap().is_none());
    });

    caller
      .send(b"GET /slow1 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    tokio::time::sleep(Duration::from_secs(120)).await;
    let a1 = caller.answer(false).await.unwrap();
    assert_eq!(a1.status(), 200);
    assert_eq!(a1.body(), payload1.as_slice());

    caller
      .send(b"GET /slow2 HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let a2 = caller.answer(false).await.unwrap();
    assert_eq!(a2.status(), 200);
    assert_eq!(a2.body(), payload2.as_slice());

    caller.finish().await.unwrap();
    srv_task.await.unwrap();
  }

  /// RFC 9112 §7.1: server streams multi-chunk chunked and counted responses
  /// over a transport whose `poll_flush` returns `Poll::Pending`, flushing the
  /// final `0\r\n\r\n` before resolving and never busy-spinning.
  #[tokio::test(start_paused = true)]
  async fn server_streams_chunked_and_counted_over_delayed_flush_without_spinning() {
    let (client, server) = link(30_250, Plan::new());
    let flush_polls = Arc::new(AtomicUsize::new(0));
    let flushes_completed = Arc::new(AtomicUsize::new(0));
    let delayed = DelayedFlushStream {
      inner: server,
      delay: Duration::from_millis(5),
      flush_sleep: None,
      flush_polls: Arc::clone(&flush_polls),
      flushes_completed: Arc::clone(&flushes_completed),
    };
    let mut caller = Caller::new(client);
    let mut conn = ServerConnection::<TokioNet>::new(
      NetStream::boxed(delayed, ConnectInfo::new(None)),
      &ServerOptions::new(),
    );

    let srv_task = tokio::spawn(async move {
      // 1. Small 1-byte chunked request -> multi-chunk chunked response.
      let ex1 = conn.next_request().await.unwrap().unwrap();
      let (req1, resp1) = ex1.into_parts();
      assert_eq!(req1.into_body().collect(64).await.unwrap(), b"abc");
      let mut w1 = resp1
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Unknown,
        )
        .await
        .unwrap();
      w1.send(b"p1-".to_vec()).await.unwrap();
      w1.send(b"p2-".to_vec()).await.unwrap();
      w1.send(b"p3".to_vec()).await.unwrap();
      w1.finish(None).await.unwrap();

      // 2. Multi-chunk counted response on the same reused connection.
      let ex2 = conn.next_request().await.unwrap().unwrap();
      let (_req2, resp2) = ex2.into_parts();
      let mut w2 = resp2
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Exact(12),
        )
        .await
        .unwrap();
      w2.send(b"aaaa".to_vec()).await.unwrap();
      w2.send(b"bbbb".to_vec()).await.unwrap();
      w2.send(b"cccc".to_vec()).await.unwrap();
      w2.finish(None).await.unwrap();

      assert!(conn.next_request().await.unwrap().is_none());
    });

    caller
      .send(
        b"POST /small HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n\
          1\r\na\r\n1\r\nb\r\n1\r\nc\r\n0\r\n\r\n",
      )
      .await
      .unwrap();
    let a1 = caller.answer(false).await.unwrap();
    assert_eq!(a1.status(), 200);
    assert_eq!(a1.body(), b"p1-p2-p3");

    caller
      .send(b"GET /counted HTTP/1.1\r\nHost: h\r\n\r\n")
      .await
      .unwrap();
    let a2 = caller.answer(false).await.unwrap();
    assert_eq!(a2.status(), 200);
    assert_eq!(a2.body(), b"aaaabbbbcccc");

    caller.finish().await.unwrap();
    srv_task.await.unwrap();

    let completed = flushes_completed.load(Ordering::SeqCst);
    let polls = flush_polls.load(Ordering::SeqCst);
    assert!(completed >= 2, "delayed flushes must have run: {completed}");
    assert!(
      polls <= 48,
      "poll_flush must not busy-spin: polls={polls}, completed={completed}"
    );
  }

  /// RFC 9112 §9.6: when the server half-closes its write side while a client
  /// still has an open streaming request body, the client faults promptly without
  /// busy-spinning, abandons the body once, and closes the connection.
  #[tokio::test(start_paused = true)]
  async fn client_faults_promptly_on_server_half_close_during_open_upload() {
    let t0 = TokioInstant::now();
    let (c, mut s) = link(30_260, Plan::new());
    let done = Signal::new();
    let done_s = done.clone();

    let server = tokio::spawn(async move {
      let mut got = read_until_double_crlf(&mut s).await;
      let head_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
      let mut tmp = [0u8; 256];
      while got.len() <= head_end {
        let n = s.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        got.extend_from_slice(&tmp[..n]);
      }
      // Half-close server write side (FIN) while keeping read side alive.
      s.close().await.unwrap();
      done_s.wait().await;
    });

    let (src, stats) = TrackedSource::new(
      BodyLength::Unknown,
      vec![
        SourceStep::Chunk(Bytes::copy_from_slice(b"streaming")),
        SourceStep::PendingForever,
      ],
    );
    let rec = HomeRecord::new();
    let req = Request::post("http://example.test/half-close")
      .unwrap()
      .with_body(Body::from_source(Box::new(src)));
    let polls = Arc::new(AtomicUsize::new(0));
    let fut = Box::pin(boxed_h1(c, &ClientOptions::new()).send_request(rec.home(), req, None));
    let err = PollCounter {
      inner: fut,
      polls: Arc::clone(&polls),
    }
    .await
    .expect_err("server half-close during upload must fault");

    assert_eq!(err.error().kind(), ErrorKind::Closed);
    assert_eq!(TokioInstant::now() - t0, Duration::ZERO);
    assert!(
      polls.load(Ordering::SeqCst) < 32,
      "client must not busy-spin on half-close: polls={}",
      polls.load(Ordering::SeqCst)
    );
    assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
    assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);
    assert_eq!(rec.parked(), 0);
    assert_eq!(rec.dropped_unparked(), 1);

    done.notify();
    server.await.unwrap();
  }

  /// RFC 9112 §9.6: if a caller's streaming request `BodySource::poll_data`
  /// panics during polling, the client unwinds cleanly, closes the transport
  /// without emitting `0\r\n\r\n`, and marks `ClientConnection` spent so later
  /// requests fail immediately instead of hanging.
  #[tokio::test(start_paused = true)]
  async fn client_streaming_body_source_panic_tears_down_cleanly_without_hang() {
    let (c, mut s) = link(30_270, Plan::new());
    let server = tokio::spawn(async move {
      let mut raw = Vec::new();
      let _ = s.read_to_end(&mut raw).await;
      raw
    });

    let (src, stats) = TrackedSource::new(
      BodyLength::Unknown,
      vec![
        SourceStep::Chunk(Bytes::copy_from_slice(b"before-panic")),
        SourceStep::PendingOnce,
        SourceStep::Panic,
      ],
    );
    let mut conn = boxed_client(c, &ClientOptions::new());
    let req = Request::post("http://example.test/panic")
      .unwrap()
      .with_body(Body::from_source(Box::new(src)));

    let panicked = {
      let mut fut = pin!(conn.send_request(req));
      poll_fn(|cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
          Ok(Poll::Pending) => Poll::Pending,
          Ok(Poll::Ready(_)) => Poll::Ready(false),
          Err(_) => Poll::Ready(true),
        }
      })
      .await
    };
    assert!(panicked, "expected BodySource panic to propagate cleanly");
    assert_eq!(stats.completes.load(Ordering::SeqCst), 0);
    assert_eq!(stats.abandons.load(Ordering::SeqCst), 1);

    let wire = server.await.unwrap();
    assert!(!wire.windows(5).any(|w| w == b"0\r\n\r\n"));

    // Subsequent send on the same ClientConnection must not hang and must return the request.
    let err = conn
      .send_request(Request::get("http://example.test/after-panic").unwrap())
      .await
      .expect_err("spent connection after panic must fail immediately");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::Closed);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert_eq!(
      returned.expect("untouched request returned").head().path(),
      "/after-panic"
    );
  }

  /// RFC 9112 §6.3: client omits `Content-Length` and `Transfer-Encoding` for
  /// empty `GET` bodies, and transmits `Transfer-Encoding: chunked` immediately
  /// for unknown-length `POST` bodies without probing or waiting for a first byte.
  #[tokio::test(start_paused = true)]
  async fn client_omits_framing_on_empty_get_and_streams_unknown_post_without_probing() {
    let opts = ClientOptions::new();

    // 1. Empty GET omits both Content-Length and Transfer-Encoding.
    {
      let (c, s) = link(30_280, Plan::new());
      let trace = c.trace();
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", b"ok"))
          .run(),
      );
      let mut conn = boxed_client(c, &opts);
      let resp = conn
        .send_request(Request::get("http://example.test/empty").unwrap())
        .await
        .unwrap();
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
      assert_eq!(
        trace.sent(),
        b"GET /empty HTTP/1.1\r\nhost: example.test\r\n\r\n"
      );
      drop(conn);
      let _ = server.await.unwrap();
    }

    // 2. Unknown-length POST sends chunked head at 0 ms while channel has zero bytes yet.
    {
      let t0 = TokioInstant::now();
      let (c, mut s) = link(30_281, Plan::new());
      let (mut tx, rx) = Body::channel(1024);
      let head_seen = Signal::new();
      let head_seen_s = head_seen.clone();

      let server = tokio::spawn(async move {
        let head = read_until_double_crlf(&mut s).await;
        assert_eq!(
          head,
          b"POST /stream HTTP/1.1\r\nhost: example.test\r\ntransfer-encoding: chunked\r\n\r\n"
        );
        head_seen_s.notify();

        let mut rest = Vec::new();
        let mut tmp = [0u8; 256];
        while !rest.windows(5).any(|w| w == b"0\r\n\r\n") {
          let n = s.read(&mut tmp).await.unwrap();
          assert!(n > 0);
          rest.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(rest, b"4\r\nlate\r\n0\r\n\r\n");
        s.write_all(&response_counted(200, "", b"received"))
          .await
          .unwrap();
        s.flush().await.unwrap();
      });

      let mut conn = boxed_client(c, &opts);
      let req = Request::post("http://example.test/stream")
        .unwrap()
        .with_body(rx);
      let send_task = tokio::spawn(async move {
        let resp = conn.send_request(req).await.unwrap();
        resp.into_body().collect(64).await.unwrap()
      });

      head_seen.wait().await;
      assert_eq!(TokioInstant::now() - t0, Duration::ZERO);

      tx.send(Bytes::copy_from_slice(b"late")).await.unwrap();
      tx.finish(None);
      assert_eq!(send_task.await.unwrap(), b"received");
      server.await.unwrap();
    }
  }

  /// RFC 9112 §9.3.1: when an idle pooled connection receives a peer reset
  /// before any bytes of the next request are exposed (or after exposing bytes
  /// with a known body), `SendError` returns the request intact for safe retry.
  #[tokio::test(start_paused = true)]
  async fn client_idle_pooled_peer_reset_returns_request_intact_for_retry() {
    let opts = ClientOptions::new();

    // Case A: `ClientConnection` idle-pooled peer RST detected by `poll_spoiled`.
    {
      let (c, s) = link(30_290, Plan::new());
      let arm_all = Arc::new(AtomicBool::new(false));
      let arm_ro = Arc::new(AtomicBool::new(false));
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", b"first"))
          .run(),
      );
      let stream = NetStream::boxed(
        ResettableEnd {
          inner: c,
          arm_reset_all: Arc::clone(&arm_all),
          arm_reset_read_only: Arc::clone(&arm_ro),
        },
        ConnectInfo::new(None),
      );
      let mut conn = ClientConnection::<TokioNet>::new(stream, &opts);

      let r1 = conn
        .send_request(Request::get("http://example.test/1").unwrap())
        .await
        .unwrap();
      assert_eq!(r1.into_body().collect(64).await.unwrap(), b"first");

      // Peer resets while connection is idle in the single-slot pool.
      arm_all.store(true, Ordering::SeqCst);

      let req2 = Request::post("http://example.test/retry-me")
        .unwrap()
        .with_field("x-id", "42")
        .unwrap()
        .with_body("retry-payload");
      let err = conn
        .send_request(req2)
        .await
        .expect_err("idle RST must fail send");
      let (error, returned) = err.into_parts();
      assert_eq!(error.kind(), ErrorKind::Closed);
      assert_eq!(error.retry_class(), RetryClass::Unprocessed);
      let retry_req = *returned.expect("unsent Request must come back intact");
      assert_eq!(*retry_req.head().method(), Method::POST);
      assert_eq!(retry_req.head().path(), "/retry-me");
      assert_eq!(
        retry_req.head().fields().get("x-id"),
        Some(b"42".as_slice())
      );

      // Retry the returned Request on a fresh connection and verify full payload arrives.
      let (c_fresh, s_fresh) = link(30_291, Plan::new());
      let fresh_srv = tokio::spawn(
        Script::new(s_fresh)
          .answer(response_counted(200, "", b"retried-ok"))
          .run(),
      );
      let mut fresh_conn = boxed_client(c_fresh, &opts);
      let r2 = fresh_conn.send_request(retry_req).await.unwrap();
      assert_eq!(r2.into_body().collect(64).await.unwrap(), b"retried-ok");
      drop(fresh_conn);
      let sent = fresh_srv.await.unwrap();
      assert!(sent[0].ends_with(b"retry-payload"));
      drop(conn);
      let _ = server.await.unwrap();
    }

    // Case B: `H1Connection` direct send onto a parked idle boxed connection hitting RST
    // on write classifies as `RetryClass::IdleClosed` (a boxed stream conservatively marks
    // offered bytes exposed on write failure) while still returning an untouched streamed
    // `BodySource` request intact without abandoning it.
    {
      let (c, s) = link(30_292, Plan::new());
      let arm_all = Arc::new(AtomicBool::new(false));
      let arm_ro = Arc::new(AtomicBool::new(false));
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", b"seed"))
          .run(),
      );
      let stream = NetStream::boxed(
        ResettableEnd {
          inner: c,
          arm_reset_all: Arc::clone(&arm_all),
          arm_reset_read_only: Arc::clone(&arm_ro),
        },
        ConnectInfo::new(None),
      );
      let rec = HomeRecord::new();
      let r1 = H1Connection::<TokioNet, CountingHome>::new(stream, &opts)
        .send_request(
          rec.home(),
          Request::get("http://example.test/seed").unwrap(),
          None,
        )
        .await
        .unwrap();
      assert_eq!(r1.into_body().collect(64).await.unwrap(), b"seed");
      assert_eq!(rec.parked(), 1);

      arm_all.store(true, Ordering::SeqCst);
      let parked = rec.take().expect("parked H1Connection");
      let (src, stats) = TrackedSource::new(
        BodyLength::Exact(6),
        vec![
          SourceStep::PendingOnce,
          SourceStep::Chunk(Bytes::copy_from_slice(b"stream")),
        ],
      );
      let req2 = Request::post("http://example.test/stream-retry")
        .unwrap()
        .with_body(Body::from_source(Box::new(src)));
      let err = parked
        .send_request(rec.home(), req2, None)
        .await
        .expect_err("RST before expose must fail");
      let (error, returned) = err.into_parts();
      assert_eq!(error.kind(), ErrorKind::Closed);
      assert_eq!(error.retry_class(), RetryClass::IdleClosed);
      assert_eq!(stats.abandons.load(Ordering::SeqCst), 0);

      let retry_req = *returned.expect("unused streamed request returned intact");
      let (c_fresh, s_fresh) = link(30_293, Plan::new());
      let fresh_srv = tokio::spawn(
        Script::new(s_fresh)
          .answer(response_counted(200, "", b"stream-ok"))
          .run(),
      );
      let mut fresh_conn = boxed_client(c_fresh, &opts);
      let r2 = fresh_conn.send_request(retry_req).await.unwrap();
      assert_eq!(r2.into_body().collect(64).await.unwrap(), b"stream-ok");
      assert_eq!(stats.completes.load(Ordering::SeqCst), 1);
      drop(fresh_conn);
      let sent = fresh_srv.await.unwrap();
      assert!(sent[0].ends_with(b"stream"));
      let _ = server.await.unwrap();
    }

    // Case C: Peer RST on read after bytes were exposed on a reused connection reports
    // `RetryClass::IdleClosed` while still returning a known-body Request intact.
    {
      let (c, s) = link(30_294, Plan::new());
      let arm_all = Arc::new(AtomicBool::new(false));
      let arm_ro = Arc::new(AtomicBool::new(false));
      let server = tokio::spawn(
        Script::new(s)
          .answer(response_counted(200, "", b"seed"))
          .run(),
      );
      let stream = NetStream::boxed(
        ResettableEnd {
          inner: c,
          arm_reset_all: Arc::clone(&arm_all),
          arm_reset_read_only: Arc::clone(&arm_ro),
        },
        ConnectInfo::new(None),
      );
      let rec = HomeRecord::new();
      let r1 = H1Connection::<TokioNet, CountingHome>::new(stream, &opts)
        .send_request(
          rec.home(),
          Request::get("http://example.test/seed").unwrap(),
          None,
        )
        .await
        .unwrap();
      assert_eq!(r1.into_body().collect(64).await.unwrap(), b"seed");

      arm_ro.store(true, Ordering::SeqCst);
      let parked = rec.take().expect("parked H1Connection");
      let err = parked
        .send_request(
          rec.home(),
          Request::get("http://example.test/idempotent").unwrap(),
          None,
        )
        .await
        .expect_err("RST after expose must fail");
      let (error, returned) = err.into_parts();
      assert_eq!(error.kind(), ErrorKind::Closed);
      assert_eq!(error.retry_class(), RetryClass::IdleClosed);
      assert_eq!(
        returned.expect("known-body request returned").head().path(),
        "/idempotent"
      );
      let _ = server.await.unwrap();
    }
  }
}

#[cfg(feature = "blocking")]
mod blocking_driver {
  use fulmar_h1::{
    ClientOptions, ConnectInfo, Parking, Request,
    blocking::{H1Connection, SendBody},
  };
  use fulmar_net::blocking::NetStream;
  use fulmar_proto::BodyLength;
  use std::{
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
  };

  struct RecordingHome {
    parked: Arc<Mutex<Option<H1Connection<Self>>>>,
  }

  impl Parking<H1Connection<Self>> for RecordingHome {
    fn park(self, connection: H1Connection<Self>, _hint: Option<Duration>) {
      *self.parked.lock().unwrap() = Some(connection);
    }

    fn is_reused(&self) -> bool {
      false
    }
  }

  fn read_request_head(sock: &mut TcpStream) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0, "unexpected EOF while reading request head");
      buf.extend_from_slice(&tmp[..n]);
      if buf.windows(4).any(|w| w == b"\r\n\r\n") {
        return;
      }
    }
  }

  /// RFC 9112 §6.3: blocking `BodyReader::length()` exposes `Exact(0)` for
  /// empty responses, decrements `Exact(n)` to `Exact(0)` for counted bodies,
  /// and transitions `Unknown` to `Exact(0)` at EOF for close-delimited bodies.
  #[test]
  fn blocking_body_reader_length_tracks_empty_counted_and_close_delimited_to_eof() {
    // 1. Empty 204 and Content-Length: 0 responses report Exact(0).
    for wire in [
      &b"HTTP/1.1 204 No Content\r\n\r\n"[..],
      &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
    ] {
      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      let srv = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        read_request_head(&mut sock);
        sock.write_all(wire).unwrap();
        sock.flush().unwrap();
        let mut sink = [0u8; 16];
        let _ = sock.read(&mut sink);
      });

      let tcp = TcpStream::connect(addr).unwrap();
      let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
      let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
      let parked = Arc::new(Mutex::new(None));
      let home = RecordingHome {
        parked: Arc::clone(&parked),
      };
      let req = Request::get(&format!("http://{addr}/empty"))
        .unwrap()
        .map_body(SendBody::Known);

      let resp = conn.send_request(home, req, None).unwrap();
      let mut reader = resp.into_body();
      assert_eq!(reader.length(), BodyLength::Exact(0));
      let mut buf = [0u8; 8];
      assert_eq!(reader.read(&mut buf).unwrap(), 0);
      assert_eq!(reader.length(), BodyLength::Exact(0));
      *parked.lock().unwrap() = None;
      srv.join().unwrap();
    }

    // 2. Counted Content-Length: 8 decrements to Exact(0) at EOF.
    {
      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      let srv = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        read_request_head(&mut sock);
        sock
          .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nabcdefgh")
          .unwrap();
        sock.flush().unwrap();
        let mut sink = [0u8; 16];
        let _ = sock.read(&mut sink);
      });

      let tcp = TcpStream::connect(addr).unwrap();
      let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
      let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
      let parked = Arc::new(Mutex::new(None));
      let home = RecordingHome {
        parked: Arc::clone(&parked),
      };
      let req = Request::get(&format!("http://{addr}/counted"))
        .unwrap()
        .map_body(SendBody::Known);

      let resp = conn.send_request(home, req, None).unwrap();
      let mut reader = resp.into_body();
      assert_eq!(reader.length(), BodyLength::Exact(8));

      let mut buf3 = [0u8; 3];
      reader.read_exact(&mut buf3).unwrap();
      assert_eq!(&buf3, b"abc");
      assert_eq!(reader.length(), BodyLength::Exact(5));

      let mut buf5 = [0u8; 5];
      reader.read_exact(&mut buf5).unwrap();
      assert_eq!(&buf5, b"defgh");
      assert_eq!(reader.length(), BodyLength::Exact(0));

      assert_eq!(reader.read(&mut buf3).unwrap(), 0);
      assert_eq!(reader.length(), BodyLength::Exact(0));
      *parked.lock().unwrap() = None;
      srv.join().unwrap();
    }

    // 3. Close-delimited body starts as Unknown and reaches Exact(0) at EOF.
    {
      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      let srv = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        read_request_head(&mut sock);
        sock.write_all(b"HTTP/1.1 200 OK\r\n\r\nstream").unwrap();
        sock.flush().unwrap();
        drop(sock);
      });

      let tcp = TcpStream::connect(addr).unwrap();
      let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
      let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
      let parked = Arc::new(Mutex::new(None));
      let home = RecordingHome {
        parked: Arc::clone(&parked),
      };
      let req = Request::get(&format!("http://{addr}/close-delim"))
        .unwrap()
        .map_body(SendBody::Known);

      let resp = conn.send_request(home, req, None).unwrap();
      let mut reader = resp.into_body();
      assert_eq!(reader.length(), BodyLength::Unknown);

      let mut got = Vec::new();
      reader.read_to_end(&mut got).unwrap();
      assert_eq!(got, b"stream");
      assert_eq!(reader.length(), BodyLength::Exact(0));
      assert!(parked.lock().unwrap().is_none());
      srv.join().unwrap();
    }
  }
}
