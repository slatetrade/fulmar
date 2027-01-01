use super::*;
use crate::duplex::{
  Pipe, duplex, duplex_with_capacity, duplex_with_eager_wake, duplex_with_failing_close,
  duplex_with_stalling_close, duplex_with_stalling_flush, duplex_with_wake_on_flush,
  duplex_with_write_fault,
};
use agnostic_lite::tokio::TokioRuntime;
use std::{sync::Mutex, time::Duration};

/// A waker that counts how many times it was woken — for poll-level wakeup tests.
struct CountWaker(std::sync::atomic::AtomicUsize);
impl std::task::Wake for CountWaker {
  fn wake(self: std::sync::Arc<Self>) {
    self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
  }
  fn wake_by_ref(self: &std::sync::Arc<Self>) {
    self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
  }
}

fn client_over(pipe: Pipe) -> Client {
  WebSocket::client(
    pipe,
    &Negotiated::none(),
    &ClientOptions::default(),
    Vec::new(),
  )
}
fn server_over(pipe: Pipe) -> Server {
  WebSocket::server(
    pipe,
    &Negotiated::none(),
    &AcceptOptions::default(),
    Vec::new(),
  )
}

type Client = WebSocket<TokioRuntime, ClientRole, Pipe>;
type Server = WebSocket<TokioRuntime, ServerRole, Pipe>;

fn pair() -> (Client, Server) {
  let (c, s) = duplex();
  let n = Negotiated::none();
  (
    WebSocket::client(c, &n, &ClientOptions::default(), Vec::new()),
    WebSocket::server(s, &n, &AcceptOptions::default(), Vec::new()),
  )
}

/// Runs `server` as an echo loop on a task; returns its join handle.
fn spawn_echo(mut server: Server) -> tokio::task::JoinHandle<()> {
  tokio::spawn(async move {
    while let Some(Ok(msg)) = server.next().await {
      if server.send(msg).await.is_err() {
        break;
      }
    }
  })
}

#[tokio::test]
async fn text_and_binary_roundtrip() {
  let (mut client, server) = pair();
  let echo = spawn_echo(server);
  client.send_text("hello").await.unwrap();
  assert_eq!(
    client.next().await.unwrap().unwrap(),
    Message::text("hello")
  );
  client.send_binary(&[1, 2, 3]).await.unwrap();
  assert_eq!(
    client.next().await.unwrap().unwrap(),
    Message::Binary(vec![1, 2, 3].into())
  );
  let closed = client.close(CloseCode::Normal, "bye").await.unwrap();
  assert!(closed.clean());
  let _ = echo.await;
}

#[tokio::test]
async fn split_full_duplex() {
  // The whole point of the split: read and write halves driven from two tasks at
  // once. The writer sends 16, waits until the reader has the echoes, THEN closes —
  // a realistic client reads responses before closing (a bulk-send-then-close would
  // race the peer's close-echo ahead of its data echoes, by design).
  let (client, server) = pair();
  let echo = spawn_echo(server);
  let (mut cread, mut cwrite) = client.split();
  let (done_tx, done_rx) = futures_channel::oneshot::channel::<()>();
  let writer = tokio::spawn(async move {
    for i in 0..16u8 {
      cwrite.send_binary(&[i]).await.unwrap();
    }
    let _ = done_rx.await; // the reader has the echoes; now close
    cwrite.close(CloseCode::Normal, "done").await.unwrap();
  });
  let mut got = 0u8;
  while got < 16 {
    match cread.next().await {
      Some(Ok(Message::Binary(b))) => {
        assert_eq!(b.as_ref(), &[got]);
        got += 1;
      }
      other => panic!("expected binary echo {got}, got {other:?}"),
    }
  }
  let _ = done_tx.send(()); // release the writer to close
  while cread.next().await.is_some() {} // drain to the close
  assert_eq!(got, 16);
  assert!(cread.closed().is_some());
  writer.await.unwrap();
  let _ = echo.await;
}

#[tokio::test]
async fn ping_is_auto_ponged_by_the_peer() {
  // The peer's read pump must auto-pong our ping while it is being polled.
  let (mut client, server) = pair();
  let echo = spawn_echo(server);
  client.ping(b"hi").await.unwrap();
  // Round-trip a data message to prove the connection stayed live through the ping.
  client.send_text("after-ping").await.unwrap();
  assert_eq!(
    client.next().await.unwrap().unwrap(),
    Message::text("after-ping")
  );
  let _ = client.close(CloseCode::Normal, "").await;
  let _ = echo.await;
}

#[tokio::test]
async fn close_handshake_is_clean() {
  let (mut client, server) = pair();
  let echo = spawn_echo(server);
  let closed = client.close(CloseCode::Normal, "bye").await.unwrap();
  assert!(closed.clean());
  let _ = echo.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_message_backpressured() {
  // A large send to a bounded transport completes via backpressure as the peer drains
  // it (no autonomous write deadline — caller-bounded, here unbounded).
  let (mut client, server) = {
    let (c, s) = duplex_with_capacity(4096);
    (client_over(c), server_over(s))
  };
  let big = vec![0xABu8; 256 * 1024];
  let want = big.clone();
  let recv = tokio::spawn(async move {
    let mut server = server;
    server.next().await
  }); // drains as the client sends
  client.send_binary(&big).await.unwrap();
  let got = recv.await.unwrap().unwrap().unwrap();
  assert_eq!(got, Message::Binary(want.into()));
}

#[tokio::test]
async fn send_surfaces_write_error() {
  let mut client = client_over(duplex_with_write_fault(0).0); // first transport write faults
  let err = client.send_text("x").await.unwrap_err();
  assert!(
    matches!(err, Error::Io(_)),
    "write fault surfaces as Io (got {err:?})"
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_write_does_not_block_reads() {
  // The no-head-of-line property: a write whose flush is stalled does not block the
  // read half — the peer's message still arrives.
  let (c, s) = duplex_with_stalling_flush(); // the client's poll_flush stalls forever
  let client = client_over(c);
  let mut server = server_over(s);
  let (mut cread, mut cwrite) = client.split();
  let stuck = tokio::spawn(async move { cwrite.send_text("stuck").await }); // hangs in flush
  tokio::task::yield_now().await;
  server.send_text("hello").await.unwrap();
  let got = tokio::time::timeout(Duration::from_secs(5), cread.next())
    .await
    .expect("a read must not be blocked by the stalled write")
    .unwrap()
    .unwrap();
  assert_eq!(got, Message::text("hello"));
  stuck.abort();
}

#[tokio::test]
async fn close_teardown_is_caller_bounded() {
  // The library imposes no close deadline: a transport whose shutdown (poll_close)
  // stalls makes close() hang until the CALLER's timeout fires, not the library's.
  let (c, s) = duplex_with_stalling_close(); // the client's poll_close never completes
  let mut client = client_over(c);
  let mut server = server_over(s);
  let srv = tokio::spawn(async move { while server.next().await.is_some() {} });
  let r = tokio::time::timeout(
    Duration::from_millis(200),
    client.close(CloseCode::Normal, ""),
  )
  .await;
  assert!(
    r.is_err(),
    "close teardown must be bounded by the caller, not hang"
  );
  srv.abort();
}

#[tokio::test]
async fn post_close_send_is_rejected() {
  let (mut client, server) = pair();
  let echo = spawn_echo(server);
  client.close(CloseCode::Normal, "").await.unwrap();
  let err = client.send_text("late").await.unwrap_err();
  assert!(
    matches!(err, Error::Closed),
    "a post-close send is Closed (got {err:?})"
  );
  let _ = echo.await;
}

#[tokio::test]
async fn awaited_send_before_close_is_delivered() {
  // Parity contract: await the send (or flush) before close to guarantee delivery.
  let (client, server) = pair();
  let (mut sread, _swrite) = server.split();
  let (mut cread, mut cwrite) = client.split();
  cwrite.send_binary(b"AWAITED").await.unwrap(); // awaited → flushed before close
  let got = sread.next().await.unwrap().unwrap();
  assert_eq!(got, Message::Binary(b"AWAITED".to_vec().into()));
  cwrite.close(CloseCode::Normal, "").await.unwrap();
  // Drain both halves so the handshake completes cleanly.
  while sread.next().await.is_some() {}
  while cread.next().await.is_some() {}
}

#[test]
fn reader_drain_wakes_parked_writer() {
  // No stolen wakeup (the recurring split class): a writer parked on a backpressured
  // flush is woken when the peer drains the transport — even though the read pump polls
  // the SAME write side in between. The fan-out reactor holds the transport's waker
  // slot (not a per-task waker), so it cannot be stolen; the read pump only registers
  // the reactor's READ slot, never clobbering the writer's WRITE slot.
  use futures_util::AsyncRead;
  use std::{
    pin::Pin,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
  };

  let (c, s) = duplex_with_capacity(64); // tiny transport: one flush can't drain it
  let mut s = s;
  let mut inner = client_over(c).inner; // drive Inner directly
  // Stage a message far larger than the transport window.
  let payload = [0u8; 4096];
  inner
    .encode_into_buf(payload.len(), |conn, o| conn.encode_binary(&payload, o))
    .unwrap();

  // Writer parks on the full transport (registers its task in the reactor's write slot).
  let writer = Arc::new(CountWaker(AtomicUsize::new(0)));
  let ww = Waker::from(writer.clone());
  assert!(
    inner
      .poll_flush_writer(&mut Context::from_waker(&ww))
      .is_pending(),
    "the staged message exceeds the transport window, so the flush parks"
  );
  assert_eq!(writer.0.load(Ordering::SeqCst), 0, "not woken yet");

  // The read pump polls the same (still-full) write side. Under the old single-slot
  // design this stole the writer's wakeup; here it only registers the reactor's READ
  // slot, so the writer's WRITE registration survives.
  let reader = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
  assert!(matches!(
    inner.poll_next(&mut Context::from_waker(&reader)),
    Poll::Pending
  ));

  // The peer drains the transport: its readiness fans out through the reactor and wakes
  // the parked writer.
  let noop = futures_util::task::noop_waker();
  let mut buf = [0u8; 64];
  assert!(matches!(
    Pin::new(&mut s).poll_read(&mut Context::from_waker(&noop), &mut buf),
    Poll::Ready(Ok(_))
  ));
  assert!(
    writer.0.load(Ordering::SeqCst) >= 1,
    "the peer drain must wake the parked writer via the reactor (no stolen wakeup)"
  );
}

#[tokio::test]
async fn split_close_is_retryable_after_timeout() {
  // Finding 2: a `timeout(close())` cancelled AFTER the Close was queued must be
  // resumable — a later close resumes flushing the same handshake instead of
  // rejecting it as already-closed.
  let (c, s) = duplex_with_stalling_flush(); // flush never completes → close can't finish
  let _s = s;
  let client = client_over(c);
  let (_cread, mut cwrite) = client.split();
  // First close queues the Close frame, then hangs in flush → the caller times out.
  let r1 = tokio::time::timeout(
    Duration::from_millis(100),
    cwrite.close(CloseCode::Normal, ""),
  )
  .await;
  assert!(
    r1.is_err(),
    "the stalled flush makes the first close time out"
  );
  // The retry must resume flushing (still stalled) — NOT return Error::Closed.
  let r2 = tokio::time::timeout(
    Duration::from_millis(100),
    cwrite.close(CloseCode::Normal, ""),
  )
  .await;
  match r2 {
    Err(_elapsed) => {} // resumed flushing the queued Close; still stalled — correct
    Ok(Err(Error::Closed)) => {
      panic!("retry wrongly rejected the queued close as already-closed (Finding 2)")
    }
    Ok(other) => panic!("retry resolved unexpectedly: {other:?}"),
  }
}

#[tokio::test]
async fn convenience_send_respects_backpressure_gate() {
  // Finding 3: convenience sends must wait on the soft-cap gate BEFORE encoding, so a
  // stalled transport bounds `write_buf` instead of letting each send stack another
  // frame on top of an already-over-cap buffer.
  use futures_util::sink::SinkExt;
  let (c, s) = duplex_with_stalling_flush();
  let _s = s;
  let mut client = client_over(c);
  // Preload the staged buffer past the soft cap via the Sink: `feed` runs poll_ready
  // (Ready on the empty buffer) + start_send (encodes), with NO flush.
  let big = vec![0u8; WRITE_BUF_SOFT_CAP + 1024];
  client.feed(Message::Binary(big.into())).await.unwrap();
  let before = client.inner.write_buf.len();
  assert!(
    before >= WRITE_BUF_SOFT_CAP,
    "preload must exceed the soft cap"
  );
  // A convenience send now must PARK at the gate rather than encode another frame.
  let r = tokio::time::timeout(Duration::from_millis(100), client.send_text("x")).await;
  assert!(
    r.is_err(),
    "a backpressured convenience send must park, not complete"
  );
  assert_eq!(
    before,
    client.inner.write_buf.len(),
    "the gate blocks BEFORE encoding, so write_buf does not grow (Finding 3)"
  );
}

#[test]
fn reader_gate_wakes_when_writer_drains() {
  // No lost reader wakeup: the read pump parked at the soft-cap
  // backpressure gate must be woken when a WRITER drains the shared buffer below the
  // cap — even though the writer holds (and may steal) the transport's single
  // write-waker slot. Driven at the poll level with distinct wakers.
  use futures_util::AsyncRead;
  use std::{
    pin::Pin,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Waker},
  };

  // A transport window smaller than the staged buffer, so the flush stalls with the
  // buffer still above the soft cap (tripping the read gate).
  let cap = 40 * 1024;
  let (c, s) = duplex_with_capacity(cap);
  let mut s = s;
  let mut inner = client_over(c).inner;
  // Stage a message larger than the soft cap so the gate trips.
  let payload = vec![0u8; WRITE_BUF_SOFT_CAP + 8 * 1024];
  inner
    .encode_into_buf(payload.len(), |conn, o| conn.encode_binary(&payload, o))
    .unwrap();

  // The read pump parks at the gate: poll_flush writes `cap` bytes then stalls while
  // write_buf is still at/above the soft cap.
  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  assert!(
    inner.poll_next(&mut Context::from_waker(&rw)).is_pending(),
    "the buffer is above the soft cap with a stalled flush, so the reader gates"
  );
  assert_eq!(reader.0.load(Ordering::SeqCst), 0, "not woken yet");

  // The writer polls the still-full transport FIRST: its poll_write parks too,
  // STEALING the transport's single write-waker slot from the gated reader. From here
  // the reader can be woken only via the durable read_waker, not the transport.
  let writer = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
  assert!(
    inner
      .poll_flush_writer(&mut Context::from_waker(&writer))
      .is_pending(),
    "the transport is full, so the writer parks too (stealing the slot)"
  );
  // Now drain the peer and flush to completion. Clearing the buffer below the cap must
  // wake the gated reader via the durable read_waker.
  let noop = futures_util::task::noop_waker();
  let mut buf = vec![0u8; cap];
  let mut cleared = false;
  for _ in 0..64 {
    let _ = Pin::new(&mut s).poll_read(&mut Context::from_waker(&noop), &mut buf);
    if inner
      .poll_flush_writer(&mut Context::from_waker(&writer))
      .is_ready()
    {
      cleared = true;
      break;
    }
  }
  assert!(
    cleared,
    "the writer should drain the buffer within the budget"
  );
  assert!(
    reader.0.load(Ordering::SeqCst) >= 1,
    "draining the buffer below the cap must wake the gated reader"
  );
}

#[tokio::test]
async fn unsplit_close_retry_after_flush_before_echo() {
  // A `timeout(close())` cancelled AFTER our Close flushed but BEFORE
  // the peer echo must be resumable — the retry resumes driving the handshake instead
  // of re-initiating it and being rejected as already-closing.
  let (c, s) = duplex();
  let _s = s; // peer endpoint stays open but never echoes → handshake stalls at the echo wait
  let mut client = client_over(c);
  // First close flushes our Close, then waits for the (absent) echo → caller times out.
  let r1 = tokio::time::timeout(
    Duration::from_millis(100),
    client.close(CloseCode::Normal, ""),
  )
  .await;
  assert!(r1.is_err(), "no peer echo, so the first close times out");
  // The retry must resume waiting for the echo — NOT resolve with an error.
  let r2 = tokio::time::timeout(
    Duration::from_millis(100),
    client.close(CloseCode::Normal, ""),
  )
  .await;
  match r2 {
    Err(_elapsed) => {} // resumed driving the handshake; still awaiting the echo — correct
    Ok(other) => panic!("retry must resume the pending handshake, not resolve: {other:?}"),
  }
}

#[tokio::test]
async fn split_close_retry_after_reader_cleared_pending() {
  // Split: once the read half flushes our Close and clears the transient
  // close-pending flag while awaiting the peer echo, a WriteHalf close retry must still
  // succeed (idempotent) rather than be rejected.
  let (c, s) = duplex();
  let _s = s; // peer endpoint stays open but never echoes
  let client = client_over(c);
  let (mut cread, mut cwrite) = client.split();
  // First close flushes our Close (returns Ok; the read half drives the echo).
  cwrite.close(CloseCode::Normal, "").await.unwrap();
  // The read half runs and clears the transient close_pending while awaiting the echo.
  let _ = tokio::time::timeout(Duration::from_millis(50), cread.next()).await;
  // The retry must resume (idempotent), not be rejected because the flag was cleared.
  cwrite.close(CloseCode::Normal, "").await.unwrap();
}

#[test]
fn closing_with_unflushed_echo_parks_reader_durably() {
  // No lost reader wakeup at close: after decoding a peer Close with an
  // unflushed Close echo BELOW the soft cap, the read pump must park durably (store
  // read_waker) so a concurrent writer draining the echo wakes it to publish the close
  // — it must not fall through to poll_read relying on the steal-prone transport slot.
  use futures_util::{AsyncRead, AsyncWrite};
  use std::{
    pin::Pin,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Waker},
  };

  let cap = 4; // fits the 4-byte unmasked server Close, smaller than the 8-byte masked client echo
  let (c, mut s) = duplex_with_capacity(cap);
  let mut inner = client_over(c).inner;
  let noop = futures_util::task::noop_waker();
  // Deliver a real peer Close(1000 Normal) so `decode_pending` sets `staged_close`
  // and queues the masked Close echo (8 bytes > `cap`) in `write_buf`.
  assert!(matches!(
    Pin::new(&mut s).poll_write(&mut Context::from_waker(&noop), &[0x88, 0x02, 0x03, 0xe8]),
    Poll::Ready(Ok(4))
  ));

  // The read pump decodes the peer Close, writes 4 bytes of the echo, and parks at the
  // closing-unflushed gate with 4 bytes left in `write_buf`, storing a durable read_waker.
  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  assert!(
    inner.poll_next(&mut Context::from_waker(&rw)).is_pending(),
    "closing with an unflushed echo must park the reader, not read on"
  );
  assert!(inner.staged_close.is_some());
  assert!(!inner.write_buf.is_empty());
  assert_eq!(reader.0.load(Ordering::SeqCst), 0, "not woken yet");

  // A writer steals the transport slot, then drains the echo to completion. Clearing
  // the buffer must wake the gated reader via the durable read_waker.
  let writer = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
  assert!(
    inner
      .poll_flush_writer(&mut Context::from_waker(&writer))
      .is_pending(),
    "the transport is full, so the writer parks too (stealing the slot)"
  );
  let mut buf = vec![0u8; cap];
  let mut cleared = false;
  for _ in 0..64 {
    let _ = Pin::new(&mut s).poll_read(&mut Context::from_waker(&noop), &mut buf);
    if inner
      .poll_flush_writer(&mut Context::from_waker(&writer))
      .is_ready()
    {
      cleared = true;
      break;
    }
  }
  assert!(
    cleared,
    "the writer should drain the buffer within the budget"
  );
  assert!(
    reader.0.load(Ordering::SeqCst) >= 1,
    "draining the unflushed echo must wake the closing reader"
  );
}

#[test]
fn read_eof_fails_and_wakes_parked_writer() {
  // Read-side terminal propagation: when the read pump sees transport
  // EOF, it must record a terminal state AND wake a parked writer — the write half
  // can't observe EOF on its own, so it would otherwise hang forever.
  use std::{
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Waker},
  };

  let (c, s) = duplex_with_capacity(8); // tiny window so the writer parks on flush
  let mut inner = client_over(c).inner;
  // Stage a small (sub-cap) frame and park a writer on the backpressured flush.
  let payload = [0u8; 64];
  inner
    .encode_into_buf(payload.len(), |conn, o| conn.encode_binary(&payload, o))
    .unwrap();
  let writer = Arc::new(CountWaker(AtomicUsize::new(0)));
  let ww = Waker::from(writer.clone());
  assert!(
    inner
      .poll_flush_writer(&mut Context::from_waker(&ww))
      .is_pending(),
    "the transport window is full, so the writer parks"
  );

  // The peer goes away → the client's read side hits EOF.
  drop(s);

  // The read pump observes EOF: it must surface an error, record terminal state, and
  // wake the parked writer.
  let reader = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
  match inner.poll_next(&mut Context::from_waker(&reader)) {
    std::task::Poll::Ready(Some(Err(Error::Io(_)))) => {}
    other => panic!("EOF before close must surface as an Io error, got {other:?}"),
  }
  assert!(
    writer.0.load(Ordering::SeqCst) >= 1,
    "read EOF must wake the parked writer"
  );
  // And a subsequent send sees the terminal state rather than succeeding.
  inner
    .encode_into_buf(1, |conn, o| conn.encode_text("x", o))
    .unwrap_err();
}

#[tokio::test]
async fn close_surfaces_transport_shutdown_error() {
  // A failed transport shutdown (poll_close error) must surface from
  // close(), not be swallowed and reported as a clean close.
  let (c, s) = duplex_with_failing_close();
  let mut client = client_over(c);
  let mut server = server_over(s);
  let srv = tokio::spawn(async move { while server.next().await.is_some() {} });
  let err = client.close(CloseCode::Normal, "").await.unwrap_err();
  assert!(
    matches!(err, Error::Io(_)),
    "a failed transport shutdown surfaces as Io (got {err:?})"
  );
  srv.abort();
}

#[tokio::test]
async fn close_treats_not_connected_shutdown_as_clean() {
  use futures_util::{AsyncRead, AsyncWrite};
  use std::io;

  struct NotConnectedOnClose(Pipe);

  impl AsyncRead for NotConnectedOnClose {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.0).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for NotConnectedOnClose {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)))
    }
  }

  let (c, s) = duplex();
  let mut client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
    NotConnectedOnClose(c),
    &Negotiated::none(),
    &ClientOptions::new(),
  );
  let mut server = server_over(s);
  let srv = tokio::spawn(async move { while server.next().await.is_some() {} });
  let closed = client.close(CloseCode::Normal, "bye").await.unwrap();
  assert!(closed.clean());
  assert_eq!(closed.code(), CloseCode::Normal);
  srv.abort();
}

#[tokio::test]
async fn close_treats_peer_gone_shutdown_as_clean() {
  use futures_util::{AsyncRead, AsyncWrite};
  use std::io;

  struct ErrorOnClose {
    pipe: Pipe,
    kind: io::ErrorKind,
  }

  impl AsyncRead for ErrorOnClose {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.pipe).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for ErrorOnClose {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.pipe).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Err(io::Error::from(self.kind)))
    }
  }

  for kind in [
    io::ErrorKind::ConnectionReset,
    io::ErrorKind::BrokenPipe,
    io::ErrorKind::ConnectionAborted,
  ] {
    let (c, s) = duplex();
    let mut client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      ErrorOnClose { pipe: c, kind },
      &Negotiated::none(),
      &ClientOptions::new(),
    );
    let mut server = server_over(s);
    let srv = tokio::spawn(async move { while server.next().await.is_some() {} });
    let closed = client.close(CloseCode::Normal, "bye").await.unwrap();
    assert!(closed.clean(), "shutdown kind {kind:?} must close cleanly");
    assert_eq!(closed.code(), CloseCode::Normal);
    srv.abort();
  }
}

#[tokio::test]
async fn reset_before_closing_handshake_surfaces_as_error() {
  use futures_util::{AsyncRead, AsyncWrite};
  use std::io;

  struct ResetOnRead(Pipe);

  impl AsyncRead for ResetOnRead {
    fn poll_read(
      self: Pin<&mut Self>,
      _: &mut Context<'_>,
      _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
    }
  }

  impl AsyncWrite for ResetOnRead {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.0).poll_close(cx)
    }
  }

  struct ResetOnWrite(Pipe);

  impl AsyncRead for ResetOnWrite {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.0).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for ResetOnWrite {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
      Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.0).poll_close(cx)
    }
  }

  // 1. Reset while awaiting the peer's Close echo (closing handshake incomplete).
  let (c, _s) = duplex();
  let mut client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
    ResetOnRead(c),
    &Negotiated::none(),
    &ClientOptions::new(),
  );
  let err = client.close(CloseCode::Normal, "bye").await.unwrap_err();
  assert!(
    matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::ConnectionReset),
    "reset before peer Close echo must surface as ConnectionReset, got {err:?}"
  );
  assert!(client.closed().is_none());

  // 2. Reset while flushing our Close frame (closing handshake incomplete).
  let (c, _s) = duplex();
  let mut client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
    ResetOnWrite(c),
    &Negotiated::none(),
    &ClientOptions::new(),
  );
  let err = client.close(CloseCode::Normal, "bye").await.unwrap_err();
  assert!(
    matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::ConnectionReset),
    "reset while sending Close must surface as ConnectionReset, got {err:?}"
  );
  assert!(client.closed().is_none());
}

#[test]
fn backpressured_send_fails_when_peer_close_arrives() {
  // A send parked at the soft-cap gate must observe a peer-initiated
  // close — waking promptly and returning Closed — not hang waiting for a buffer that
  // will never drain once no new frame can be accepted.
  use std::{
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
  };

  // Generate a real peer (server) Close frame to feed the client.
  let close_bytes = {
    let (_x, sp) = duplex();
    let mut srv = server_over(sp).inner;
    srv.start_close(CloseCode::Normal, "").unwrap();
    srv.drain_transmits().unwrap();
    srv.write_buf.clone()
  };

  let (c, _s) = duplex_with_capacity(8); // tiny window: the staged send can't drain
  let mut inner = client_over(c).inner;
  // Stage an over-cap message and park a sender at the backpressure gate.
  let payload = vec![0u8; WRITE_BUF_SOFT_CAP + 1024];
  inner
    .encode_into_buf(payload.len(), |conn, o| conn.encode_binary(&payload, o))
    .unwrap();
  let sender = Arc::new(CountWaker(AtomicUsize::new(0)));
  let sw = Waker::from(sender.clone());
  assert!(
    matches!(
      inner.poll_ready_writer(&mut Context::from_waker(&sw)),
      Poll::Pending
    ),
    "the over-cap buffer cannot drain, so the sender parks at the gate"
  );

  // A peer Close arrives and the read pump decodes it: this must wake the parked sender.
  inner.pending_input = close_bytes;
  inner.decode_pending().unwrap();
  assert!(
    sender.0.load(Ordering::SeqCst) >= 1,
    "decoding a peer Close must wake the parked sender"
  );

  // Re-polling the gate now rejects the send instead of waiting on the dead buffer.
  match inner.poll_ready_writer(&mut Context::from_waker(&sw)) {
    Poll::Ready(Err(Error::Closed)) => {}
    other => panic!("a send after a peer close must be rejected as Closed, got {other:?}"),
  }
}

#[test]
fn terminal_shutdown_parks_reader_durably() {
  // While the terminal transport shutdown (poll_close) is pending, the
  // read pump must park durably (store read_waker), so a split writer that steals the
  // transport write slot still wakes it (via wake_both on its flush) to finish teardown.
  use futures_util::AsyncWrite;
  use std::{
    pin::Pin,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
  };

  // A real peer (server) Close frame to drive the client to a published close.
  let close_bytes = {
    let (_x, sp) = duplex();
    let mut srv = server_over(sp).inner;
    srv.start_close(CloseCode::Normal, "").unwrap();
    srv.drain_transmits().unwrap();
    srv.write_buf.clone()
  };

  let (c, s) = duplex_with_stalling_close(); // the client's poll_close never completes
  let mut s = s;
  let mut inner = client_over(c).inner;
  // Deliver the peer Close to the client's read side.
  let noop = futures_util::task::noop_waker();
  match Pin::new(&mut s).poll_write(&mut Context::from_waker(&noop), &close_bytes) {
    Poll::Ready(Ok(n)) => assert_eq!(n, close_bytes.len()),
    other => panic!("failed to deliver peer Close: {other:?}"),
  }

  // The read pump processes the Close, echoes it, publishes `closed`, then reaches the
  // terminal poll_close which stalls — it must park in the reactor's read slot without
  // waking itself during its own echo flush.
  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  assert!(
    matches!(
      inner.poll_next(&mut Context::from_waker(&rw)),
      Poll::Pending
    ),
    "the stalled terminal shutdown leaves the read pump pending"
  );
  assert_eq!(
    reader.0.load(Ordering::SeqCst),
    0,
    "poll_next must not wake itself while flushing its Close echo"
  );

  // A split writer polling an empty flush must not disturb the reader's durable slot;
  // readiness on the transport's shared shutdown waker still wakes the parked reader
  // to re-attempt teardown.
  let writer = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
  let _ = inner.poll_flush_writer(&mut Context::from_waker(&writer));
  assert_eq!(
    reader.0.load(Ordering::SeqCst),
    0,
    "an empty writer flush does not drain anything and must not self-wake"
  );
  inner.transport_waker.wake_by_ref();
  assert!(
    reader.0.load(Ordering::SeqCst) >= 1,
    "transport readiness wakes the reader parked in terminal shutdown"
  );
}

#[test]
fn cancelled_writer_does_not_strand_parked_reader() {
  // Cancellation-safe wakeups: a reader parked at the soft-cap gate must
  // be woken when the transport drains EVEN IF a writer registered (then was cancelled)
  // on the same write side. The fan-out reactor wakes BOTH slots on transport
  // readiness, so a stale/cancelled writer waker cannot swallow the reader's wakeup.
  use futures_util::AsyncRead;
  use std::{
    pin::Pin,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
  };

  let cap = 40 * 1024;
  let (c, s) = duplex_with_capacity(cap);
  let mut s = s;
  let mut inner = client_over(c).inner;
  // Stage an over-cap message so the read pump gates and a writer flush can't drain it.
  let payload = vec![0u8; WRITE_BUF_SOFT_CAP + 8 * 1024];
  inner
    .encode_into_buf(payload.len(), |conn, o| conn.encode_binary(&payload, o))
    .unwrap();

  // Reader parks at the soft-cap gate (registers the reactor's read slot).
  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  assert!(matches!(
    inner.poll_next(&mut Context::from_waker(&rw)),
    Poll::Pending
  ));

  // A writer parks on the same full write side (registers the reactor's write slot),
  // then is "cancelled": we simply never poll it again. Its registration goes stale.
  {
    let cancelled = Waker::from(Arc::new(CountWaker(AtomicUsize::new(0))));
    assert!(
      inner
        .poll_flush_writer(&mut Context::from_waker(&cancelled))
        .is_pending()
    );
  }

  // The peer drains the transport: readiness fans out through the reactor and wakes the
  // reader, despite the stale (cancelled) writer registration on the same write side.
  let noop = futures_util::task::noop_waker();
  let mut buf = vec![0u8; cap];
  assert!(matches!(
    Pin::new(&mut s).poll_read(&mut Context::from_waker(&noop), &mut buf),
    Poll::Ready(Ok(_))
  ));
  assert!(
    reader.0.load(Ordering::SeqCst) >= 1,
    "the reader must wake on transport drain despite a cancelled writer"
  );
}

#[test]
fn writer_registers_before_poll_no_lost_wake() {
  // The reactor slot must be registered BEFORE the transport poll. With a
  // transport that signals readiness exactly at the poll (the race window), a
  // register-after-poll drops the wake (AtomicWaker has no memory of it); register-
  // before-poll catches it.
  use std::{
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Waker},
  };

  let (c, _s) = duplex_with_eager_wake(); // poll_write wakes the task, then blocks
  let mut inner = client_over(c).inner;
  let payload = [0u8; 64];
  inner
    .encode_into_buf(payload.len(), |conn, o| conn.encode_binary(&payload, o))
    .unwrap();

  let writer = Arc::new(CountWaker(AtomicUsize::new(0)));
  let ww = Waker::from(writer.clone());
  // The flush polls the transport, which wakes the fan-out waker mid-poll. Because the
  // write slot was registered first, that wake reaches this task.
  let _ = inner.poll_flush_writer(&mut Context::from_waker(&ww));
  assert!(
    writer.0.load(Ordering::SeqCst) >= 1,
    "register-before-poll must catch readiness that fires at the poll"
  );
}

#[test]
fn idle_poll_next_parks_without_self_wake() {
  // Poll_next on an idle connection (empty write buffer, nothing inbound)
  // must park WITHOUT waking its own read slot. Flushing an already-empty buffer must
  // not fire wake_both, or next() self-wakes and busy-loops.
  use std::{
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
  };

  let (c, _s) = duplex(); // idle: nothing to read, nothing staged to write
  let mut inner = client_over(c).inner;
  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  assert!(matches!(
    inner.poll_next(&mut Context::from_waker(&rw)),
    Poll::Pending
  ));
  assert_eq!(
    reader.0.load(Ordering::SeqCst),
    0,
    "an idle poll_next must park without waking its own read slot"
  );
}

#[test]
fn idle_poll_next_skips_flush_no_self_wake() {
  // Even on a transport whose poll_flush wakes its waker on an idle
  // flush, an idle poll_next must NOT self-wake — the driver skips the transport flush
  // entirely when nothing is staged.
  use std::{
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
  };

  let (c, _s) = duplex_with_wake_on_flush(); // poll_flush would wake the task if called
  let mut inner = client_over(c).inner;
  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  assert!(matches!(
    inner.poll_next(&mut Context::from_waker(&rw)),
    Poll::Pending
  ));
  assert_eq!(
    reader.0.load(Ordering::SeqCst),
    0,
    "idle poll_next must skip the transport flush, so a wake-on-flush adapter can't self-wake it"
  );
}

#[test]
fn large_send_does_not_retain_peak_capacity() {
  // After a single oversized frame drains, the write buffer must not keep
  // its peak capacity for the life of the connection.
  use std::task::Poll;

  let (c, s) = duplex(); // unbounded: the whole frame flushes in one poll
  let _s = s;
  let mut inner = client_over(c).inner;
  let big = vec![0u8; 2 * 1024 * 1024]; // 2 MiB, far above the retain cap
  inner
    .encode_into_buf(big.len(), |conn, o| conn.encode_binary(&big, o))
    .unwrap();
  assert!(
    inner.write_buf.capacity() >= big.len(),
    "staging the frame balloons the buffer"
  );
  assert!(
    matches!(inner.poll_flush(), Poll::Ready(Ok(()))),
    "the unbounded transport drains the whole frame"
  );
  assert!(
    inner.write_buf.capacity() <= 8 * WRITE_BUF_SOFT_CAP,
    "post-drain capacity must be shrunk, not retained at the multi-megabyte peak"
  );
}

#[test]
fn protocol_failure_surfaces_promptly_over_staged_data() {
  // A protocol violation must fail fast — surface an error to the reader
  // and poison (so a pending writer's send fails) — not queue the failure Close behind
  // backpressured app data and park behind it.
  use futures_util::AsyncWrite;
  use std::{
    pin::Pin,
    task::{Context, Poll},
  };

  let (c, s) = duplex_with_stalling_flush(); // the client's writes stall, so staged data sticks
  let mut s = s;
  let mut inner = client_over(c).inner;
  // Stage app data that cannot drain (the write side's flush stalls forever).
  inner
    .encode_into_buf(3, |conn, o| conn.encode_binary(b"app", o))
    .unwrap();
  // Deliver a malformed frame (reserved opcode 0x3, unmasked server frame) to the
  // client's read side.
  let noop = futures_util::task::noop_waker();
  let bad = [0x83u8, 0x00];
  assert!(matches!(
    Pin::new(&mut s).poll_write(&mut Context::from_waker(&noop), &bad),
    Poll::Ready(Ok(_))
  ));
  // The reader must surface the failure even though staged app data is stuck, and the
  // error must carry the proto close code (ProtocolError for a reserved opcode), not a
  // generic transport reset.
  match inner.poll_next(&mut Context::from_waker(&noop)) {
    Poll::Ready(Some(Err(Error::Protocol(CloseCode::ProtocolError)))) => {}
    other => panic!("a protocol failure must surface promptly with its code, got {other:?}"),
  }
  // Poisoned: a subsequent send fails rather than appearing to succeed.
  inner
    .encode_into_buf(1, |conn, o| conn.encode_text("x", o))
    .unwrap_err();
}

#[test]
fn build_config_lifts_frame_cap_to_message_cap() {
  // The per-frame cap must track the configured message cap, or an
  // unfragmented message between proto's 16 MiB frame default and the message cap is
  // wrongly rejected.
  let cap = 20 * 1024 * 1024;
  let (config, got) = build_config(Some(cap));
  assert_eq!(got, cap);
  assert_eq!(
    config.max_frame_payload(),
    cap as u64,
    "the frame cap must match the configured message cap"
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn symmetric_large_sends_do_not_deadlock() {
  // Both peers sending a large message concurrently must not deadlock.
  // The read gate must not refuse to drain inbound just because OUR app data is over the
  // soft cap (only a read-pump-driven pong/echo flood may pause reads); otherwise each
  // side refuses to drain the other and both sends hang.
  let (ca, sb) = duplex_with_capacity(4096); // bounded both directions
  let client = client_over(ca);
  let server = server_over(sb);
  let (mut cread, mut cwrite) = client.split();
  let (mut sread, mut swrite) = server.split();
  let big_c = vec![0xCDu8; 256 * 1024];
  let big_s = vec![0xABu8; 256 * 1024];
  let cw = tokio::spawn(async move { cwrite.send_binary(&big_c).await });
  let sw = tokio::spawn(async move { swrite.send_binary(&big_s).await });
  let cr = tokio::spawn(async move { cread.next().await });
  let sr = tokio::spawn(async move { sread.next().await });
  tokio::time::timeout(Duration::from_secs(10), async move {
    cw.await.unwrap().unwrap();
    sw.await.unwrap().unwrap();
    assert!(matches!(cr.await.unwrap(), Some(Ok(Message::Binary(_)))));
    assert!(matches!(sr.await.unwrap(), Some(Ok(Message::Binary(_)))));
  })
  .await
  .expect("symmetric large sends must not deadlock");
}

// `connect` sets `TCP_NODELAY` on the socket it dials, both ways: on by
// default, off when the options say so. A fresh socket starts with it off, so
// the default case is the one a missing `set_nodelay` call fails.
#[tokio::test]
async fn connect_sets_tcp_nodelay_on_the_socket_it_dials() {
  use agnostic_net::{Net, TcpListener as _};
  use std::{io, net::SocketAddr, sync::Mutex};

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = <TokioNet as Net>::TcpStream;
  type TokioListener = <TokioNet as Net>::TcpListener;

  static OBSERVED_NODELAY: Mutex<Vec<bool>> = Mutex::new(Vec::new());

  struct SpyTcpStream(TokioTcp);

  struct SpyReuniteError(<TokioTcp as agnostic_net::TcpStream>::ReuniteError);

  impl std::fmt::Debug for SpyReuniteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      std::fmt::Debug::fmt(&self.0, f)
    }
  }

  impl std::fmt::Display for SpyReuniteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      std::fmt::Display::fmt(&self.0, f)
    }
  }

  impl std::error::Error for SpyReuniteError {}

  impl agnostic_net::ReuniteError<SpyTcpStream> for SpyReuniteError {
    fn into_components(
      self,
    ) -> (
      <TokioTcp as agnostic_net::TcpStream>::OwnedReadHalf,
      <TokioTcp as agnostic_net::TcpStream>::OwnedWriteHalf,
    ) {
      agnostic_net::ReuniteError::into_components(self.0)
    }
  }

  impl TryFrom<std::net::TcpStream> for SpyTcpStream {
    type Error = io::Error;

    fn try_from(stream: std::net::TcpStream) -> io::Result<Self> {
      TokioTcp::try_from(stream).map(Self)
    }
  }

  #[cfg(unix)]
  impl agnostic_net::os::AsFd for SpyTcpStream {
    fn as_fd(&self) -> agnostic_net::os::BorrowedFd<'_> {
      agnostic_net::os::AsFd::as_fd(&self.0)
    }
  }

  #[cfg(unix)]
  impl agnostic_net::os::AsRawFd for SpyTcpStream {
    fn as_raw_fd(&self) -> agnostic_net::os::RawFd {
      agnostic_net::os::AsRawFd::as_raw_fd(&self.0)
    }
  }

  #[cfg(windows)]
  impl agnostic_net::os::AsSocket for SpyTcpStream {
    fn as_socket(&self) -> agnostic_net::os::BorrowedSocket<'_> {
      agnostic_net::os::AsSocket::as_socket(&self.0)
    }
  }

  #[cfg(windows)]
  impl agnostic_net::os::AsRawSocket for SpyTcpStream {
    fn as_raw_socket(&self) -> agnostic_net::os::RawSocket {
      agnostic_net::os::AsRawSocket::as_raw_socket(&self.0)
    }
  }

  impl futures_util::AsyncRead for SpyTcpStream {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      futures_util::AsyncRead::poll_read(Pin::new(&mut self.0), cx, buf)
    }
  }

  impl futures_util::AsyncWrite for SpyTcpStream {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      futures_util::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_write_vectored(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
      futures_util::AsyncWrite::poll_write_vectored(Pin::new(&mut self.0), cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      futures_util::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      futures_util::AsyncWrite::poll_close(Pin::new(&mut self.0), cx)
    }
  }

  impl tokio::io::AsyncRead for SpyTcpStream {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
      tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, buf)
    }
  }

  impl tokio::io::AsyncWrite for SpyTcpStream {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_write_vectored(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
      tokio::io::AsyncWrite::poll_write_vectored(Pin::new(&mut self.0), cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
      tokio::io::AsyncWrite::is_write_vectored(&self.0)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
  }

  impl agnostic_net::TcpStream for SpyTcpStream {
    type Runtime = TokioRuntime;
    type OwnedReadHalf = <TokioTcp as agnostic_net::TcpStream>::OwnedReadHalf;
    type OwnedWriteHalf = <TokioTcp as agnostic_net::TcpStream>::OwnedWriteHalf;
    type ReuniteError = SpyReuniteError;

    async fn connect<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(addr: A) -> io::Result<Self> {
      TokioTcp::connect(addr).await.map(Self)
    }

    async fn connect_timeout(addr: &SocketAddr, timeout: Duration) -> io::Result<Self> {
      TokioTcp::connect_timeout(addr, timeout).await.map(Self)
    }

    async fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
      self.0.peek(buf).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
      self.0.local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
      self.0.peer_addr()
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
      self.0.set_ttl(ttl)
    }

    fn ttl(&self) -> io::Result<u32> {
      self.0.ttl()
    }

    fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
      self.0.set_nodelay(nodelay)?;
      let actual = self.0.nodelay()?;
      OBSERVED_NODELAY.lock().unwrap().push(actual);
      Ok(())
    }

    fn nodelay(&self) -> io::Result<bool> {
      self.0.nodelay()
    }

    fn is_write_vectored(&self) -> bool {
      agnostic_net::TcpStream::is_write_vectored(&self.0)
    }

    fn into_split(self) -> (Self::OwnedReadHalf, Self::OwnedWriteHalf) {
      self.0.into_split()
    }

    fn reunite(
      read: Self::OwnedReadHalf,
      write: Self::OwnedWriteHalf,
    ) -> Result<Self, Self::ReuniteError> {
      TokioTcp::reunite(read, write)
        .map(Self)
        .map_err(SpyReuniteError)
    }
  }

  struct EmptyIncoming;

  impl Stream for EmptyIncoming {
    type Item = io::Result<SpyTcpStream>;

    fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
      Poll::Ready(None)
    }
  }

  struct SpyTcpListener(TokioListener);

  impl TryFrom<std::net::TcpListener> for SpyTcpListener {
    type Error = io::Error;

    fn try_from(listener: std::net::TcpListener) -> io::Result<Self> {
      TokioListener::try_from(listener).map(Self)
    }
  }

  #[cfg(unix)]
  impl agnostic_net::os::AsFd for SpyTcpListener {
    fn as_fd(&self) -> agnostic_net::os::BorrowedFd<'_> {
      agnostic_net::os::AsFd::as_fd(&self.0)
    }
  }

  #[cfg(unix)]
  impl agnostic_net::os::AsRawFd for SpyTcpListener {
    fn as_raw_fd(&self) -> agnostic_net::os::RawFd {
      agnostic_net::os::AsRawFd::as_raw_fd(&self.0)
    }
  }

  #[cfg(windows)]
  impl agnostic_net::os::AsSocket for SpyTcpListener {
    fn as_socket(&self) -> agnostic_net::os::BorrowedSocket<'_> {
      agnostic_net::os::AsSocket::as_socket(&self.0)
    }
  }

  #[cfg(windows)]
  impl agnostic_net::os::AsRawSocket for SpyTcpListener {
    fn as_raw_socket(&self) -> agnostic_net::os::RawSocket {
      agnostic_net::os::AsRawSocket::as_raw_socket(&self.0)
    }
  }

  impl agnostic_net::TcpListener for SpyTcpListener {
    type Runtime = TokioRuntime;
    type Stream = SpyTcpStream;
    type Incoming<'a> = EmptyIncoming;

    async fn bind<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(addr: A) -> io::Result<Self> {
      TokioListener::bind(addr).await.map(Self)
    }

    async fn accept(&self) -> io::Result<(Self::Stream, SocketAddr)> {
      self
        .0
        .accept()
        .await
        .map(|(tcp, addr)| (SpyTcpStream(tcp), addr))
    }

    fn incoming(&self) -> Self::Incoming<'_> {
      EmptyIncoming
    }

    fn into_incoming(self) -> impl Stream<Item = io::Result<Self::Stream>> + Send {
      EmptyIncoming
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
      self.0.local_addr()
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
      self.0.set_ttl(ttl)
    }

    fn ttl(&self) -> io::Result<u32> {
      self.0.ttl()
    }
  }

  struct SpyNet;

  impl Net for SpyNet {
    type Runtime = TokioRuntime;
    type TcpListener = SpyTcpListener;
    type TcpStream = SpyTcpStream;
    type UdpSocket = <TokioNet as Net>::UdpSocket;
  }

  for (options, expected) in [
    (ClientOptions::new(), true),
    (
      ClientOptions::new().with_dial(
        crate::DialOptions::new().with_tcp(crate::net::TcpOptions::new().with_nodelay(false)),
      ),
      false,
    ),
  ] {
    OBSERVED_NODELAY.lock().unwrap().clear();
    let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .unwrap();
    let url = format!("ws://{}/", listener.local_addr().unwrap());
    let server = async {
      let (tcp, _peer) = listener.accept().await.unwrap();
      crate::accept::<TokioRuntime, _>(tcp, AcceptOptions::new())
        .await
        .unwrap()
    };
    let (client, _server) = futures_util::join!(crate::connect::<SpyNet>(&url, options), server);
    let (_client, _response) = client.unwrap();
    let observed = OBSERVED_NODELAY.lock().unwrap().clone();
    assert_eq!(observed, [expected], "TCP_NODELAY on the dialed socket");
  }
}

#[tokio::test]
async fn liveness_accessors_track_feeds_and_pongs_across_handles() {
  use futures_util::AsyncWriteExt as _;

  let (client_pipe, mut raw_server) = duplex();
  let t0 = Instant::now();
  let mut ws = client_over(client_pipe);
  let t1 = Instant::now();

  // 1. Construction bounds and initial `None` pong.
  let initial_received = ws.last_received();
  assert!(t0 <= initial_received && initial_received <= t1);
  assert_eq!(ws.last_pong(), None);

  // 2. Idle pump, our own ping and text, then another pump: neither advances.
  assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
  tokio::time::timeout(Duration::from_secs(5), async {
    ws.ping(b"out").await.unwrap();
    ws.send_text("hello").await.unwrap();
  })
  .await
  .unwrap();
  assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
  assert_eq!(ws.last_received(), initial_received);
  assert_eq!(ws.last_pong(), None);

  // 3. Peer writes a Ping ([0x89, 0x00]); `last_received` advances, `last_pong` stays `None`.
  tokio::time::sleep(Duration::from_millis(10)).await;
  let mid = Instant::now();
  tokio::time::timeout(Duration::from_secs(5), async {
    raw_server.write_all(&[0x89, 0x00]).await.unwrap();
    raw_server.flush().await.unwrap();
  })
  .await
  .unwrap();
  assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
  assert!(ws.last_received() >= mid);
  assert_eq!(ws.last_pong(), None);

  // 4. Peer writes an unsolicited Pong ([0x8A, 0x00]); single clock read stamps both.
  tokio::time::sleep(Duration::from_millis(10)).await;
  tokio::time::timeout(Duration::from_secs(5), async {
    raw_server.write_all(&[0x8A, 0x00]).await.unwrap();
    raw_server.flush().await.unwrap();
  })
  .await
  .unwrap();
  assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
  let pong_instant = ws.last_received();
  assert_eq!(ws.last_pong(), Some(pong_instant));

  // 5. Peer writes one byte of a frame header (0x81); `last_received` advances, no message.
  tokio::time::sleep(Duration::from_millis(10)).await;
  tokio::time::timeout(Duration::from_secs(5), async {
    raw_server.write_all(&[0x81]).await.unwrap();
    raw_server.flush().await.unwrap();
  })
  .await
  .unwrap();
  assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
  assert!(ws.last_received() > pong_instant);
  assert_eq!(ws.last_pong(), Some(pong_instant));

  // 6. Split halves report the exact same timestamps.
  let expected_received = ws.last_received();
  let expected_pong = ws.last_pong();
  let (read_half, write_half) = ws.split();
  assert_eq!(read_half.last_received(), expected_received);
  assert_eq!(read_half.last_pong(), expected_pong);
  assert_eq!(write_half.last_received(), expected_received);
  assert_eq!(write_half.last_pong(), expected_pong);
  drop(raw_server);
}

#[tokio::test]
async fn solicited_ping_advances_last_pong() {
  let (mut client, server) = pair();
  let echo = spawn_echo(server);
  assert_eq!(client.last_pong(), None);

  tokio::time::timeout(Duration::from_secs(5), async {
    client.ping(b"probe").await.unwrap();
    client.send_text("marker").await.unwrap();
    let msg = client.next().await.unwrap().unwrap();
    assert_eq!(msg, Message::text("marker"));
    assert!(client.last_pong().is_some());
    let closed = client.close(CloseCode::Normal, "").await.unwrap();
    assert!(closed.clean());
    echo.await.unwrap();
  })
  .await
  .unwrap();
}

#[test]
fn poll_next_budgets_always_ready_ping_reads_and_wakes_once() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct EndlessPings {
    reads: usize,
  }

  impl futures_util::AsyncRead for EndlessPings {
    fn poll_read(
      mut self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
      assert!(buf.len() >= 2);
      buf[0] = 0x89;
      buf[1] = 0x00;
      self.reads += 1;
      Poll::Ready(Ok(2))
    }
  }

  impl futures_util::AsyncWrite for EndlessPings {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
      // Hold queued Pong replies unflushed (32 * 6 B << WRITE_BUF_SOFT_CAP) so
      // `poll_flush` never fires `wake_both`, isolating the budget self-wake.
      Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Pending
    }
    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  let mut inner = WebSocket::<TokioRuntime, ClientRole, EndlessPings>::client(
    EndlessPings { reads: 0 },
    &Negotiated::none(),
    &ClientOptions::default(),
    Vec::new(),
  )
  .inner;

  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  assert!(matches!(
    inner.poll_next(&mut Context::from_waker(&rw)),
    Poll::Pending
  ));
  assert_eq!(inner.stream.reads, READ_BUDGET);
  assert_eq!(reader.0.load(Ordering::SeqCst), 1);
}

#[test]
fn poll_next_with_always_writable_sink_budgets_32_pings_and_wakes_once() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct AlwaysReadyPingAndSink {
    reads: usize,
    pending_after: usize,
    written_bytes: usize,
  }

  impl futures_util::AsyncRead for AlwaysReadyPingAndSink {
    fn poll_read(
      mut self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
      if self.reads >= self.pending_after {
        return Poll::Pending;
      }
      assert!(buf.len() >= 2);
      buf[0] = 0x89;
      buf[1] = 0x00;
      self.reads += 1;
      Poll::Ready(Ok(2))
    }
  }

  impl futures_util::AsyncWrite for AlwaysReadyPingAndSink {
    fn poll_write(
      mut self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
      self.written_bytes += buf.len();
      Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  // Always-ready Ping stream + always-writable sink: 32 Pong flushes drain in-poll
  // without self-waking, and the budget triggers exactly one reader wake at 32.
  let mut inner = WebSocket::<TokioRuntime, ClientRole, AlwaysReadyPingAndSink>::client(
    AlwaysReadyPingAndSink {
      reads: 0,
      pending_after: usize::MAX,
      written_bytes: 0,
    },
    &Negotiated::none(),
    &ClientOptions::default(),
    Vec::new(),
  )
  .inner;

  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  assert!(matches!(
    inner.poll_next(&mut Context::from_waker(&rw)),
    Poll::Pending
  ));
  assert_eq!(inner.stream.reads, READ_BUDGET);
  assert_eq!(inner.stream.written_bytes, READ_BUDGET * 6);
  assert_eq!(
    reader.0.load(Ordering::SeqCst),
    1,
    "reader-driven flushes must not wake the reader; only the budget self-wakes once"
  );

  // Under-budget Poll::Pending after flushing a Pong must wake the reader zero times.
  let mut single = WebSocket::<TokioRuntime, ClientRole, AlwaysReadyPingAndSink>::client(
    AlwaysReadyPingAndSink {
      reads: 0,
      pending_after: 1,
      written_bytes: 0,
    },
    &Negotiated::none(),
    &ClientOptions::default(),
    Vec::new(),
  )
  .inner;
  let idle_reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let idle_rw = Waker::from(idle_reader.clone());
  assert!(matches!(
    single.poll_next(&mut Context::from_waker(&idle_rw)),
    Poll::Pending
  ));
  assert_eq!(single.stream.reads, 1);
  assert_eq!(single.stream.written_bytes, 6);
  assert_eq!(idle_reader.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn liveness_accessors_read_without_locking_connection_mutex() {
  use futures_util::AsyncWriteExt as _;

  let (client_pipe, mut raw_server) = duplex();
  let mut ws = client_over(client_pipe);
  tokio::time::sleep(Duration::from_millis(10)).await;
  raw_server.write_all(&[0x8A, 0x00]).await.unwrap();
  raw_server.flush().await.unwrap();
  assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());

  let expected_rx = ws.last_received();
  let expected_pong = ws.last_pong();
  assert_eq!(expected_pong, Some(expected_rx));

  let (read_half, write_half) = ws.split();
  let _held = read_half.inner.lock().unwrap();
  let (sampled_rx, sampled_pong) = std::thread::scope(|s| {
    s.spawn(move || (write_half.last_received(), write_half.last_pong()))
      .join()
      .unwrap()
  });
  assert_eq!(sampled_rx, expected_rx);
  assert_eq!(sampled_pong, expected_pong);
  assert_eq!(read_half.last_received(), expected_rx);
  assert_eq!(read_half.last_pong(), expected_pong);
  drop(raw_server);
}

struct MockTransport {
  inbound: VecDeque<u8>,
  writes: Vec<u8>,
  pings_left: usize,
  reads: usize,
}

impl MockTransport {
  fn with_pings(pings: usize) -> Self {
    Self {
      inbound: VecDeque::new(),
      writes: Vec::new(),
      pings_left: pings,
      reads: 0,
    }
  }

  fn with_inbound(bytes: &[u8]) -> Self {
    Self {
      inbound: bytes.iter().copied().collect(),
      writes: Vec::new(),
      pings_left: 0,
      reads: 0,
    }
  }
}

impl futures_util::AsyncRead for MockTransport {
  fn poll_read(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<std::io::Result<usize>> {
    if !self.inbound.is_empty() {
      let mut n = 0;
      for slot in buf.iter_mut() {
        let Some(b) = self.inbound.pop_front() else {
          break;
        };
        *slot = b;
        n += 1;
      }
      self.reads += 1;
      return Poll::Ready(Ok(n));
    }
    if self.pings_left > 0 {
      assert!(buf.len() >= 2);
      buf[0] = 0x89;
      buf[1] = 0x00;
      self.pings_left -= 1;
      self.reads += 1;
      return Poll::Ready(Ok(2));
    }
    Poll::Pending
  }
}

impl futures_util::AsyncWrite for MockTransport {
  fn poll_write(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    self.writes.extend_from_slice(buf);
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

#[test]
fn flush_ready_then_one_ping_poll_next_wakes_zero_times() {
  use futures_util::{Sink as _, Stream as _};
  use std::sync::atomic::{AtomicUsize, Ordering};

  for use_ready in [false, true] {
    let mut ws = WebSocket::<TokioRuntime, ClientRole, MockTransport>::client(
      MockTransport::with_pings(1),
      &Negotiated::none(),
      &ClientOptions::default(),
      Vec::new(),
    );
    let waker = Arc::new(CountWaker(AtomicUsize::new(0)));
    let raw = Waker::from(waker.clone());
    let mut cx = Context::from_waker(&raw);

    if use_ready {
      assert!(matches!(
        Pin::new(&mut ws).poll_ready(&mut cx),
        Poll::Ready(Ok(()))
      ));
    } else {
      assert!(matches!(
        Pin::new(&mut ws).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
      ));
    }
    assert!(matches!(
      Pin::new(&mut ws).poll_next(&mut cx),
      Poll::Pending
    ));
    assert_eq!(ws.inner.stream.reads, 1);
    assert_eq!(ws.inner.stream.writes.len(), 6);
    assert_eq!(
      waker.0.load(Ordering::SeqCst),
      0,
      "Ready writer gate must clear write waker before subsequent poll_next"
    );
  }
}

#[test]
fn flush_ready_then_32_ping_poll_next_wakes_once_at_budget() {
  use futures_util::{Sink as _, Stream as _};
  use std::sync::atomic::{AtomicUsize, Ordering};

  let mut ws = WebSocket::<TokioRuntime, ClientRole, MockTransport>::client(
    MockTransport::with_pings(usize::MAX),
    &Negotiated::none(),
    &ClientOptions::default(),
    Vec::new(),
  );
  let waker = Arc::new(CountWaker(AtomicUsize::new(0)));
  let raw = Waker::from(waker.clone());
  let mut cx = Context::from_waker(&raw);

  assert!(matches!(
    Pin::new(&mut ws).poll_flush(&mut cx),
    Poll::Ready(Ok(()))
  ));
  assert!(matches!(
    Pin::new(&mut ws).poll_next(&mut cx),
    Poll::Pending
  ));
  assert_eq!(ws.inner.stream.reads, READ_BUDGET);
  assert_eq!(ws.inner.stream.writes.len(), READ_BUDGET * 6);
  assert_eq!(
    waker.0.load(Ordering::SeqCst),
    1,
    "only READ_BUDGET self-wake may fire after Ready flush()"
  );
}

#[test]
fn split_read_ready_then_writer_drain_wakes_reader_zero_times() {
  use futures_util::{Sink as _, Stream as _};
  use std::sync::atomic::{AtomicUsize, Ordering};

  let ws = WebSocket::<TokioRuntime, ClientRole, MockTransport>::client(
    MockTransport::with_inbound(&[0x81, 0x02, b'o', b'k']),
    &Negotiated::none(),
    &ClientOptions::default(),
    Vec::new(),
  );
  let (mut rh, mut wh) = ws.split();

  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  let mut rcx = Context::from_waker(&rw);
  let msg = Pin::new(&mut rh).poll_next(&mut rcx);
  assert!(matches!(msg, Poll::Ready(Some(Ok(Message::Text(ref t)))) if t == "ok"));
  assert_eq!(reader.0.load(Ordering::SeqCst), 0);

  let writer = Arc::new(CountWaker(AtomicUsize::new(0)));
  let ww = Waker::from(writer.clone());
  let mut wcx = Context::from_waker(&ww);
  assert!(matches!(
    Pin::new(&mut wh).poll_ready(&mut wcx),
    Poll::Ready(Ok(()))
  ));
  Pin::new(&mut wh).start_send(Message::text("hi")).unwrap();
  assert!(matches!(
    Pin::new(&mut wh).poll_flush(&mut wcx),
    Poll::Ready(Ok(()))
  ));
  assert_eq!(
    reader.0.load(Ordering::SeqCst),
    0,
    "writer drain after Ready ReadHalf::next() must wake reader zero times"
  );
}

#[test]
fn writer_drain_wakes_writer_zero_times() {
  use futures_util::{Sink as _, Stream as _};
  use std::sync::atomic::{AtomicUsize, Ordering};

  // Split: a writer-driven `poll_flush` with a parked read slot wakes the reader
  // once without waking the writer itself.
  let ws = WebSocket::<TokioRuntime, ClientRole, MockTransport>::client(
    MockTransport::with_pings(0),
    &Negotiated::none(),
    &ClientOptions::default(),
    Vec::new(),
  );
  let (mut rh, mut wh) = ws.split();

  let reader = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(reader.clone());
  let mut rcx = Context::from_waker(&rw);
  assert!(matches!(
    Pin::new(&mut rh).poll_next(&mut rcx),
    Poll::Pending
  ));
  assert_eq!(reader.0.load(Ordering::SeqCst), 0);

  let writer = Arc::new(CountWaker(AtomicUsize::new(0)));
  let ww = Waker::from(writer.clone());
  let mut wcx = Context::from_waker(&ww);
  assert!(matches!(
    Pin::new(&mut wh).poll_ready(&mut wcx),
    Poll::Ready(Ok(()))
  ));
  Pin::new(&mut wh).start_send(Message::text("hi")).unwrap();
  assert!(matches!(
    Pin::new(&mut wh).poll_flush(&mut wcx),
    Poll::Ready(Ok(()))
  ));
  assert_eq!(
    writer.0.load(Ordering::SeqCst),
    0,
    "writer-driven poll_flush must wake writer zero times"
  );
  assert_eq!(
    reader.0.load(Ordering::SeqCst),
    1,
    "writer-driven poll_flush must still wake the parked read slot"
  );

  // Split: a writer-driven `poll_ready` draining past the soft cap also wakes the
  // writer zero times.
  Pin::new(&mut wh)
    .start_send(Message::Binary(vec![0u8; WRITE_BUF_SOFT_CAP + 1024].into()))
    .unwrap();
  assert!(matches!(
    Pin::new(&mut wh).poll_ready(&mut wcx),
    Poll::Ready(Ok(()))
  ));
  assert_eq!(
    writer.0.load(Ordering::SeqCst),
    0,
    "writer-driven poll_ready drain must wake writer zero times"
  );

  // Unsplit: `WebSocket::poll_flush` also wakes the writer zero times.
  let mut ws = WebSocket::<TokioRuntime, ClientRole, MockTransport>::client(
    MockTransport::with_pings(0),
    &Negotiated::none(),
    &ClientOptions::default(),
    Vec::new(),
  );
  let unsplit_writer = Arc::new(CountWaker(AtomicUsize::new(0)));
  let uww = Waker::from(unsplit_writer.clone());
  let mut uwcx = Context::from_waker(&uww);
  Pin::new(&mut ws).start_send(Message::text("hi")).unwrap();
  assert!(matches!(
    Pin::new(&mut ws).poll_flush(&mut uwcx),
    Poll::Ready(Ok(()))
  ));
  assert_eq!(
    unsplit_writer.0.load(Ordering::SeqCst),
    0,
    "unsplit writer-driven poll_flush must wake writer zero times"
  );
}

#[cfg(feature = "deflate")]
#[test]
fn encode_into_buf_oversized_hint_preflights_before_allocating() {
  use websocket_proto::connection::EncodeError;

  let mut ws = WebSocket::<TokioRuntime, ClientRole, MockTransport>::client(
    MockTransport::with_pings(0),
    &Negotiated::none(),
    &ClientOptions::default(),
    Vec::new(),
  );
  let err = ws
    .inner
    .encode_into_buf((isize::MAX as usize) + 1, |conn, out| {
      conn.encode_text_compressed("hello", out)
    })
    .unwrap_err();
  assert!(
    matches!(err, Error::Encode(EncodeError::CompressionUnavailable)),
    "expected CompressionUnavailable before allocation, got {err:?}"
  );
}

#[tokio::test]
async fn encode_into_buf_oom_returns_out_of_memory_error_without_panic() {
  use websocket_proto::{BufferTooSmallDetail, connection::EncodeError};

  let (mut client, server) = pair();
  let echo = spawn_echo(server);
  let needed = (isize::MAX as usize) + 1;
  for hint in [0, needed] {
    let err = client
      .inner
      .encode_into_buf(hint, |_, out| {
        Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
          needed,
          out.len(),
        )))
      })
      .unwrap_err();
    assert!(
      matches!(&err, Error::Io(e) if e.kind() == std::io::ErrorKind::OutOfMemory),
      "expected OutOfMemory for hint={hint}, got {err:?}"
    );
  }
  client.send_text("after-oom").await.unwrap();
  assert_eq!(
    client.next().await.unwrap().unwrap(),
    Message::text("after-oom")
  );
  let closed = client.close(CloseCode::Normal, "").await.unwrap();
  assert!(closed.clean());
  let _ = echo.await;
}

#[cfg(feature = "deflate")]
#[test]
fn encode_into_buf_oom_leaves_context_takeover_clean_for_next_send() {
  use futures_util::Stream as _;
  use std::sync::atomic::AtomicUsize;
  use websocket_proto::{
    BufferTooSmallDetail, connection::EncodeError, negotiation::DeflateParams,
  };

  let negotiated = Negotiated::none().with_deflate(Some(DeflateParams::default()));
  let mut ws = WebSocket::<TokioRuntime, ClientRole, MockTransport>::client(
    MockTransport::with_pings(0),
    &negotiated,
    &ClientOptions::default(),
    Vec::new(),
  );

  let first = "first context message ".repeat(16);
  ws.inner
    .encode_into_buf(first.len().saturating_mul(2), |conn, out| {
      conn.encode_text_compressed(&first, out)
    })
    .unwrap();
  let prefix_bytes = ws.inner.write_buf.clone();

  let needed = (isize::MAX as usize) + 1;
  let err = ws
    .inner
    .encode_into_buf(0, |_, out| {
      Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )))
    })
    .unwrap_err();
  assert!(matches!(&err, Error::Io(e) if e.kind() == std::io::ErrorKind::OutOfMemory));
  assert_eq!(ws.inner.write_buf, prefix_bytes);

  let second = "first context message second ".repeat(16);
  ws.inner
    .encode_into_buf(second.len().saturating_mul(2), |conn, out| {
      conn.encode_text_compressed(&second, out)
    })
    .unwrap();

  let wire = std::mem::take(&mut ws.inner.write_buf);
  let mut server = WebSocket::<TokioRuntime, ServerRole, MockTransport>::server(
    MockTransport::with_pings(0),
    &negotiated,
    &AcceptOptions::default(),
    wire,
  );
  let waker = Arc::new(CountWaker(AtomicUsize::new(0)));
  let raw = Waker::from(waker);
  let mut cx = Context::from_waker(&raw);
  let got1 = Pin::new(&mut server).poll_next(&mut cx);
  assert!(matches!(got1, Poll::Ready(Some(Ok(Message::Text(ref t)))) if *t == first));
  let got2 = Pin::new(&mut server).poll_next(&mut cx);
  assert!(matches!(got2, Poll::Ready(Some(Ok(Message::Text(ref t)))) if *t == second));
}

#[tokio::test]
async fn role_free_wrapper_methods_compile_without_role_bound() {
  struct NotARole;

  fn exercise(
    ws: Option<WebSocket<TokioRuntime, NotARole, Pipe>>,
    rh: Option<ReadHalf<TokioRuntime, NotARole, Pipe>>,
    wh: Option<WriteHalf<TokioRuntime, NotARole, Pipe>>,
  ) {
    if let Some(w) = ws {
      let _: Option<Closed> = w.closed();
      let _: Instant = w.last_received();
      let _: Option<Instant> = w.last_pong();
    }
    if let Some(r) = rh {
      let _: Option<Closed> = r.closed();
      let _: Instant = r.last_received();
      let _: Option<Instant> = r.last_pong();
    }
    if let Some(wr) = wh {
      let _: Instant = wr.last_received();
      let _: Option<Instant> = wr.last_pong();
    }
  }

  exercise(None, None, None);
}

#[tokio::test]
async fn generic_stream_and_sink_ext_methods_are_not_shadowed() {
  use futures_util::{
    Sink, SinkExt as _, Stream, StreamExt as _,
    stream::{SplitSink, SplitStream},
  };

  async fn check_ws<R, Ro, S>(ws: Option<WebSocket<R, Ro, S>>)
  where
    WebSocket<R, Ro, S>: Stream + Sink<Message> + Unpin,
  {
    if let Some(mut w) = ws {
      let _: Result<(), <WebSocket<R, Ro, S> as Sink<Message>>::Error> = w.flush().await;
      let (sink, stream) = w.split();
      let _: SplitSink<WebSocket<R, Ro, S>, Message> = sink;
      let _: SplitStream<WebSocket<R, Ro, S>> = stream;
    }
  }

  async fn check_write_half<R, Ro, S>(wh: Option<WriteHalf<R, Ro, S>>)
  where
    WriteHalf<R, Ro, S>: Sink<Message> + Unpin,
  {
    if let Some(mut w) = wh {
      let _: Result<(), <WriteHalf<R, Ro, S> as Sink<Message>>::Error> = w.flush().await;
    }
  }

  check_ws::<TokioRuntime, ClientRole, Pipe>(None).await;
  check_write_half::<TokioRuntime, ClientRole, Pipe>(None).await;
}

#[tokio::test]
async fn after_handshake() {
  use agnostic_net::Net;
  use futures_util::AsyncWriteExt as _;

  type TokioTcp = <agnostic_net::tokio::Net as Net>::TcpStream;

  // 1. Both roles over a pipe on which no HTTP was ever spoken.
  {
    let (c_pipe, s_pipe) = duplex();
    let mut client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      c_pipe,
      &Negotiated::none(),
      &ClientOptions::new(),
    );
    let mut server = WebSocket::<TokioRuntime, ServerRole, _>::after_handshake(
      s_pipe,
      &Negotiated::none(),
      &AcceptOptions::new(),
    );
    let echo = tokio::spawn(async move {
      while let Some(Ok(msg)) = server.next().await {
        server.send(msg).await.unwrap();
      }
      assert!(server.closed().unwrap().clean());
    });
    client.send_text("direct").await.unwrap();
    assert_eq!(
      client.next().await.unwrap().unwrap(),
      Message::text("direct")
    );
    client.send_binary(&[9, 8, 7]).await.unwrap();
    assert_eq!(
      client.next().await.unwrap().unwrap(),
      Message::Binary(vec![9, 8, 7].into())
    );
    assert!(
      client
        .close(CloseCode::Normal, "done")
        .await
        .unwrap()
        .clean()
    );
    echo.await.unwrap();
  }

  // 2. Frames that lay in the stream before `after_handshake` (including
  //    already buffered inside a `NetStream` receive window) are not lost.
  {
    // Masked client text frame carrying "early" with mask [0x11, 0x22, 0x33, 0x44].
    const CLIENT_EARLY: &[u8] = &[
      0x81,
      0x85,
      0x11,
      0x22,
      0x33,
      0x44,
      b'e' ^ 0x11,
      b'a' ^ 0x22,
      b'r' ^ 0x33,
      b'l' ^ 0x44,
      b'y' ^ 0x11,
    ];
    let (mut c_raw, s_raw) = duplex();
    c_raw.write_all(CLIENT_EARLY).await.unwrap();
    c_raw.flush().await.unwrap();
    drop(c_raw);

    let mut s_net =
      crate::NetStream::<TokioTcp>::boxed(s_raw, fulmar_proto::ConnectInfo::new(None));
    let filled = futures_util::future::poll_fn(|cx| s_net.poll_fill(cx, 64))
      .await
      .unwrap();
    assert_eq!(filled, CLIENT_EARLY.len());
    assert_eq!(s_net.filled(), CLIENT_EARLY);

    let mut server = WebSocket::<TokioRuntime, ServerRole, _>::after_handshake(
      s_net,
      &Negotiated::none(),
      &AcceptOptions::new(),
    );
    assert_eq!(
      server.next().await.unwrap().unwrap(),
      Message::text("early")
    );

    // Unmasked server text frame carrying "hello" buffered in client's stream.
    const SERVER_EARLY: &[u8] = &[0x81, 0x05, b'h', b'e', b'l', b'l', b'o'];
    let (c_raw, mut s_raw) = duplex();
    s_raw.write_all(SERVER_EARLY).await.unwrap();
    s_raw.flush().await.unwrap();
    drop(s_raw);

    let mut c_net =
      crate::NetStream::<TokioTcp>::boxed(c_raw, fulmar_proto::ConnectInfo::new(None));
    let filled = futures_util::future::poll_fn(|cx| c_net.poll_fill(cx, 64))
      .await
      .unwrap();
    assert_eq!(filled, SERVER_EARLY.len());
    assert_eq!(c_net.filled(), SERVER_EARLY);

    let mut client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      c_net,
      &Negotiated::none(),
      &ClientOptions::new(),
    );
    assert_eq!(
      client.next().await.unwrap().unwrap(),
      Message::text("hello")
    );
  }

  // 3. Deflate parameters from `Negotiated` are active on both roles.
  #[cfg(feature = "deflate")]
  {
    let negotiated =
      Negotiated::none().with_deflate(Some(websocket_proto::negotiation::DeflateParams::default()));
    let (c_pipe, s_pipe) = duplex();
    let mut client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      c_pipe,
      &negotiated,
      &ClientOptions::new(),
    );
    let mut server = WebSocket::<TokioRuntime, ServerRole, _>::after_handshake(
      s_pipe,
      &negotiated,
      &AcceptOptions::new(),
    );
    let server_task = tokio::spawn(async move {
      let msg = server.next().await.unwrap().unwrap();
      assert_eq!(msg, Message::text("compressed client"));
      server
        .send_binary_compressed(b"compressed server")
        .await
        .unwrap();
      while server.next().await.is_some() {}
    });
    client
      .send_text_compressed("compressed client")
      .await
      .unwrap();
    assert_eq!(
      client.next().await.unwrap().unwrap(),
      Message::Binary(b"compressed server".to_vec().into())
    );
    assert!(client.close(CloseCode::Normal, "").await.unwrap().clean());
    server_task.await.unwrap();
  }

  // 4. `max_message_size` is enforced on both roles.
  {
    let (c_pipe, s_pipe) = duplex();
    let mut client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      c_pipe,
      &Negotiated::none(),
      &ClientOptions::new(),
    );
    let mut server = WebSocket::<TokioRuntime, ServerRole, _>::after_handshake(
      s_pipe,
      &Negotiated::none(),
      &AcceptOptions::new().with_max_message_size(8),
    );
    client.send_text("12345678").await.unwrap();
    assert_eq!(
      server.next().await.unwrap().unwrap(),
      Message::text("12345678")
    );
    client.send_text("123456789").await.unwrap();
    let err = server.next().await.unwrap().unwrap_err();
    assert!(
      matches!(err, Error::Protocol(CloseCode::MessageTooBig)),
      "server must enforce max_message_size, got {err:?}"
    );
  }
  {
    let (c_pipe, s_pipe) = duplex();
    let mut client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      c_pipe,
      &Negotiated::none(),
      &ClientOptions::new().with_max_message_size(8),
    );
    let mut server = WebSocket::<TokioRuntime, ServerRole, _>::after_handshake(
      s_pipe,
      &Negotiated::none(),
      &AcceptOptions::new(),
    );
    server.send_text("123456789").await.unwrap();
    let err = client.next().await.unwrap().unwrap_err();
    assert!(
      matches!(err, Error::Protocol(CloseCode::MessageTooBig)),
      "client must enforce max_message_size, got {err:?}"
    );
  }
}

#[tokio::test]
async fn the_wrapping_changes_nothing() {
  use futures_util::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, Sink as _};
  use std::{
    io,
    sync::{
      Mutex,
      atomic::{AtomicBool, Ordering},
    },
  };

  struct Wrap<S>(S);

  impl<S: AsyncRead + Unpin> AsyncRead for Wrap<S> {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.0).poll_read(cx, buf)
    }
  }

  impl<S: AsyncWrite + Unpin> AsyncWrite for Wrap<S> {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Pin::new(&mut self.0).poll_close(cx)
    }
  }

  // 1. Mid-fragmented message, staged unflushed outbound bytes, and liveness
  //    timestamps all survive `map_stream`.
  {
    let (c_pipe, mut s_raw) = duplex();
    let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      c_pipe,
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    // Unsolicited server Pong + first fragment of a text message ("hello ").
    s_raw.write_all(&[0x8A, 0x02, b'o', b'k']).await.unwrap();
    s_raw
      .write_all(&[0x01, 0x06, b'h', b'e', b'l', b'l', b'o', b' '])
      .await
      .unwrap();
    s_raw.flush().await.unwrap();

    // Poll once so the Pong and the first fragment are decoded into the
    // connection state while the message is still incomplete.
    assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
    let recv_at = ws.last_received();
    let pong_at = ws.last_pong().expect("pong timestamp recorded");

    // Stage an outbound message without flushing it to the transport.
    Pin::new(&mut ws)
      .start_send(Message::text("staged-before-wrap"))
      .unwrap();
    assert!(!ws.inner.write_buf.is_empty());

    let mut ws = ws.map_stream(Wrap);
    let _wrapped_ref: &Wrap<Pipe> = ws.get_ref();
    assert_eq!(ws.last_received(), recv_at);
    assert_eq!(ws.last_pong(), Some(pong_at));

    // Send the final continuation fragment ("world").
    s_raw
      .write_all(&[0x80, 0x05, b'w', b'o', b'r', b'l', b'd'])
      .await
      .unwrap();
    s_raw.flush().await.unwrap();

    // Completing `next()` finishes the fragmented message AND flushes the
    // staged outbound message.
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::text("hello world")
    );

    let mut server = WebSocket::<TokioRuntime, ServerRole, _>::after_handshake(
      s_raw,
      &Negotiated::none(),
      &AcceptOptions::new(),
    );
    assert_eq!(
      server.next().await.unwrap().unwrap(),
      Message::text("staged-before-wrap")
    );
  }

  // 2. Half-completed peer close (peer Close decoded, our Close echo staged
  //    and blocked in flush) survives `map_stream` and finishes cleanly.
  {
    struct HoldFlushPipe {
      pipe: Pipe,
      allow_flush: Arc<AtomicBool>,
      waker: Arc<Mutex<Option<Waker>>>,
    }

    impl AsyncRead for HoldFlushPipe {
      fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_read(cx, buf)
      }
    }

    impl AsyncWrite for HoldFlushPipe {
      fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
      }

      fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.allow_flush.load(Ordering::SeqCst) {
          *self.waker.lock().unwrap() = Some(cx.waker().clone());
          return Poll::Pending;
        }
        Pin::new(&mut self.pipe).poll_flush(cx)
      }

      fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_close(cx)
      }
    }

    let (c_pipe, mut s_raw) = duplex();
    let allow_flush = Arc::new(AtomicBool::new(false));
    let flush_waker = Arc::new(Mutex::new(None::<Waker>));
    let held = HoldFlushPipe {
      pipe: c_pipe,
      allow_flush: Arc::clone(&allow_flush),
      waker: Arc::clone(&flush_waker),
    };
    let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      held,
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    // Server sends Close(1001 GoingAway, "half").
    s_raw
      .write_all(&[0x88, 0x06, 0x03, 0xe9, b'h', b'a', b'l', b'f'])
      .await
      .unwrap();
    s_raw.flush().await.unwrap();

    // Poll once: peer Close is decoded into `staged_close` and our echo is
    // queued in `write_buf`, waiting on the held flush.
    assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
    assert!(ws.closed().is_none());
    assert!(ws.inner.closing);
    assert!(ws.inner.close_pending);
    assert!(ws.inner.staged_close.is_some());

    let mut ws = ws.map_stream(Wrap);
    allow_flush.store(true, Ordering::SeqCst);
    if let Some(w) = flush_waker.lock().unwrap().take() {
      w.wake();
    }

    assert!(ws.next().await.is_none());
    let closed = ws.closed().expect("close completed after map_stream");
    assert!(closed.clean());
    assert_eq!(closed.code(), CloseCode::GoingAway);

    drop(ws);
    let mut echo = Vec::new();
    s_raw.read_to_end(&mut echo).await.unwrap();
    assert!(
      echo.len() >= 6 && echo[0] == 0x88 && (echo[1] & 0x80) != 0,
      "peer must receive our masked Close echo, got {echo:?}"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn liveness_accessors_follow_paused_runtime_clock() {
  use futures_util::AsyncWriteExt as _;

  let (client_pipe, mut raw_server) = duplex();
  let mut ws = client_over(client_pipe);
  let initial = ws.last_received();
  assert_eq!(ws.last_pong(), None);

  // Advance Tokio's paused virtual clock by 120 s while wall time barely moves.
  tokio::time::advance(Duration::from_secs(120)).await;
  raw_server.write_all(&[0x8A, 0x00]).await.unwrap();
  raw_server.flush().await.unwrap();
  assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());

  let after = ws.last_received();
  assert!(
    after.duration_since(initial) >= Duration::from_secs(120),
    "liveness must use the runtime clock, got {:?}",
    after.duration_since(initial)
  );
  assert_eq!(ws.last_pong(), Some(after));
  drop(raw_server);
}

#[tokio::test]
async fn same_seed_client_handshake_and_masked_frames_are_byte_identical() {
  use agnostic_lite::{LocalRuntimeLite, RandomError, RuntimeLite};
  use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
  use rand::{Rng as _, SeedableRng as _, rngs::StdRng};
  use std::sync::Mutex;
  use websocket_proto::handshake::{
    ExtraHeaders,
    h1::{Accept, ServerHandshake, ServerProgress},
  };

  static SEEDED_RNG: Mutex<Option<StdRng>> = Mutex::new(None);

  #[derive(Debug, Clone, Copy)]
  struct SeededRuntime;

  impl LocalRuntimeLite for SeededRuntime {
    type LocalSpawner = <TokioRuntime as LocalRuntimeLite>::LocalSpawner;
    type BlockingSpawner = <TokioRuntime as LocalRuntimeLite>::BlockingSpawner;
    type Instant = <TokioRuntime as LocalRuntimeLite>::Instant;
    type LocalInterval = <TokioRuntime as LocalRuntimeLite>::LocalInterval;
    type LocalSleep = <TokioRuntime as LocalRuntimeLite>::LocalSleep;
    type LocalDelay<F>
      = <TokioRuntime as LocalRuntimeLite>::LocalDelay<F>
    where
      F: std::future::Future;
    type LocalTimeout<F>
      = <TokioRuntime as LocalRuntimeLite>::LocalTimeout<F>
    where
      F: std::future::Future;

    fn new() -> Self {
      Self
    }

    fn name() -> &'static str {
      "seeded"
    }

    fn fqname() -> &'static str {
      "seeded"
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
      TokioRuntime::block_on(f)
    }

    fn fill_random(out: &mut [u8]) -> Result<(), RandomError> {
      let mut guard = SEEDED_RNG.lock().unwrap();
      let rng = guard.as_mut().ok_or_else(RandomError::unavailable)?;
      rng.fill_bytes(out);
      Ok(())
    }

    fn interval_local(interval: Duration) -> Self::LocalInterval {
      TokioRuntime::interval_local(interval)
    }

    fn interval_local_at(start: Self::Instant, period: Duration) -> Self::LocalInterval {
      TokioRuntime::interval_local_at(start, period)
    }

    fn sleep_local(duration: Duration) -> Self::LocalSleep {
      TokioRuntime::sleep_local(duration)
    }

    fn sleep_local_until(instant: Self::Instant) -> Self::LocalSleep {
      TokioRuntime::sleep_local_until(instant)
    }

    fn delay_local<F: std::future::Future>(duration: Duration, fut: F) -> Self::LocalDelay<F> {
      TokioRuntime::delay_local(duration, fut)
    }

    fn delay_local_at<F: std::future::Future>(
      deadline: Self::Instant,
      fut: F,
    ) -> Self::LocalDelay<F> {
      TokioRuntime::delay_local_at(deadline, fut)
    }

    fn timeout_local<F: std::future::Future>(
      duration: Duration,
      future: F,
    ) -> Self::LocalTimeout<F> {
      TokioRuntime::timeout_local(duration, future)
    }

    fn timeout_local_at<F: std::future::Future>(
      deadline: Self::Instant,
      future: F,
    ) -> Self::LocalTimeout<F> {
      TokioRuntime::timeout_local_at(deadline, future)
    }
  }

  impl RuntimeLite for SeededRuntime {
    type Spawner = <TokioRuntime as RuntimeLite>::Spawner;
    type AfterSpawner = <TokioRuntime as RuntimeLite>::AfterSpawner;
    type Interval = <TokioRuntime as RuntimeLite>::Interval;
    type Sleep = <TokioRuntime as RuntimeLite>::Sleep;
    type Delay<F>
      = <TokioRuntime as RuntimeLite>::Delay<F>
    where
      F: std::future::Future + Send;
    type Timeout<F>
      = <TokioRuntime as RuntimeLite>::Timeout<F>
    where
      F: std::future::Future + Send;

    fn yield_now() -> impl std::future::Future<Output = ()> + Send {
      TokioRuntime::yield_now()
    }

    fn interval(interval: Duration) -> Self::Interval {
      TokioRuntime::interval(interval)
    }

    fn interval_at(start: Self::Instant, period: Duration) -> Self::Interval {
      TokioRuntime::interval_at(start, period)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
      TokioRuntime::sleep(duration)
    }

    fn sleep_until(instant: Self::Instant) -> Self::Sleep {
      TokioRuntime::sleep_until(instant)
    }

    fn delay<F: std::future::Future + Send>(duration: Duration, fut: F) -> Self::Delay<F> {
      TokioRuntime::delay(duration, fut)
    }

    fn delay_at<F: std::future::Future + Send>(deadline: Self::Instant, fut: F) -> Self::Delay<F> {
      TokioRuntime::delay_at(deadline, fut)
    }

    fn timeout<F: std::future::Future + Send>(duration: Duration, future: F) -> Self::Timeout<F> {
      TokioRuntime::timeout(duration, future)
    }

    fn timeout_at<F: std::future::Future + Send>(
      deadline: Self::Instant,
      future: F,
    ) -> Self::Timeout<F> {
      TokioRuntime::timeout_at(deadline, future)
    }
  }

  async fn run_once(seed: u64) -> (Vec<u8>, Vec<u8>) {
    *SEEDED_RNG.lock().unwrap() = Some(StdRng::seed_from_u64(seed));
    let (client_pipe, mut server_pipe) = duplex();

    let client_side = async {
      let (mut ws, _resp) = crate::client::<SeededRuntime, _>(
        client_pipe,
        "example.com",
        "/chat",
        ClientOptions::new(),
      )
      .await
      .unwrap();
      ws.send_text("hello deterministic").await.unwrap();
      drop(ws);
    };

    let server_side = async {
      let mut hs = ServerHandshake::new();
      let mut req_bytes = Vec::new();
      let mut buf = [0u8; 4096];
      let head_len = loop {
        let n = server_pipe.read(&mut buf).await.unwrap();
        assert!(n > 0);
        req_bytes.extend_from_slice(&buf[..n]);
        match hs.handle(&req_bytes).unwrap() {
          ServerProgress::NeedMore => {}
          ServerProgress::Upgrade(mut pending) => {
            pending.validate_accept(&Accept::new()).unwrap();
            break req_bytes.len();
          }
          other => panic!("expected upgrade, got {other:?}"),
        }
      };
      let mut resp = [0u8; 4096];
      let (n, _) = hs.encode_response(&ExtraHeaders::new(), &mut resp).unwrap();
      server_pipe.write_all(&resp[..n]).await.unwrap();
      server_pipe.flush().await.unwrap();

      let mut frame_bytes = Vec::new();
      server_pipe.read_to_end(&mut frame_bytes).await.unwrap();
      (req_bytes[..head_len].to_vec(), frame_bytes)
    };

    let ((), captured) = futures_util::join!(client_side, server_side);
    captured
  }

  let (req_a, frame_a) = run_once(42).await;
  let (req_b, frame_b) = run_once(42).await;
  let (req_c, frame_c) = run_once(43).await;
  assert_eq!(
    req_a, req_b,
    "same seed must produce identical handshake bytes"
  );
  assert_eq!(
    frame_a, frame_b,
    "same seed must produce identical masked frame bytes"
  );
  assert!(!frame_a.is_empty());
  assert_ne!(
    req_a, req_c,
    "different seeds must produce distinct handshake keys"
  );
  assert_ne!(
    frame_a, frame_c,
    "different seeds must produce distinct frame masks"
  );
}

#[cfg(feature = "deflate")]
#[tokio::test]
async fn split_write_half_compressed_sends_and_unnegotiated_errors() {
  use websocket_proto::{connection::EncodeError, negotiation::DeflateParams};

  // 1. Negotiated deflate on split `(ReadHalf, WriteHalf)`: empty, tiny, and 65 KiB text & binary
  //    payloads round-trip concurrently, and compressed sends fail after close.
  {
    let negotiated = Negotiated::none().with_deflate(Some(DeflateParams::default()));
    let (c_pipe, s_pipe) = duplex();
    let client = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      c_pipe,
      &negotiated,
      &ClientOptions::new(),
    );
    let mut server = WebSocket::<TokioRuntime, ServerRole, _>::after_handshake(
      s_pipe,
      &negotiated,
      &AcceptOptions::new(),
    );

    let big_text = "fulmar-reactor ".repeat(4_500);
    let big_bin = vec![0x5Au8; 65_536];

    let server_task = tokio::spawn(async move {
      while let Some(res) = server.next().await {
        match res.unwrap() {
          Message::Text(t) => server.send_text_compressed(&t).await.unwrap(),
          Message::Binary(b) => server.send_binary_compressed(&b).await.unwrap(),
        }
      }
      assert!(server.closed().expect("server closed").clean());
    });

    let (mut cread, mut cwrite) = client.split();
    let (done_tx, done_rx) = futures_channel::oneshot::channel::<()>();
    let big_text_send = big_text.clone();
    let big_bin_send = big_bin.clone();
    let writer = tokio::spawn(async move {
      cwrite.send_text_compressed("").await.unwrap();
      cwrite.send_text_compressed("a").await.unwrap();
      cwrite.send_text_compressed(&big_text_send).await.unwrap();
      cwrite.send_binary_compressed(b"").await.unwrap();
      cwrite.send_binary_compressed(b"b").await.unwrap();
      cwrite.send_binary_compressed(&big_bin_send).await.unwrap();
      let _ = done_rx.await;
      cwrite.close(CloseCode::Normal, "done").await.unwrap();
      assert!(cwrite.send_text_compressed("late").await.is_err());
      assert!(cwrite.send_binary_compressed(b"late").await.is_err());
    });

    assert_eq!(cread.next().await.unwrap().unwrap(), Message::text(""));
    assert_eq!(cread.next().await.unwrap().unwrap(), Message::text("a"));
    assert_eq!(
      cread.next().await.unwrap().unwrap(),
      Message::text(&big_text)
    );
    assert_eq!(
      cread.next().await.unwrap().unwrap(),
      Message::Binary(Vec::new().into())
    );
    assert_eq!(
      cread.next().await.unwrap().unwrap(),
      Message::Binary(b"b".to_vec().into())
    );
    assert_eq!(
      cread.next().await.unwrap().unwrap(),
      Message::Binary(big_bin.into())
    );
    let _ = done_tx.send(());
    assert!(cread.next().await.is_none());
    assert!(cread.closed().expect("client closed").clean());
    writer.await.unwrap();
    server_task.await.unwrap();
  }

  // 2. Unnegotiated deflate (`Negotiated::none()`): both unsplit `WebSocket` and split `WriteHalf`
  //    return `EncodeError::CompressionUnavailable` without corrupting subsequent plain sends.
  {
    let (mut client, server) = pair();
    let echo = spawn_echo(server);

    assert!(matches!(
      client.send_text_compressed("no-deflate").await,
      Err(Error::Encode(EncodeError::CompressionUnavailable))
    ));
    assert!(matches!(
      client.send_binary_compressed(b"no-deflate").await,
      Err(Error::Encode(EncodeError::CompressionUnavailable))
    ));

    let (mut cread, mut cwrite) = client.split();
    assert!(matches!(
      cwrite.send_text_compressed("no-deflate-split").await,
      Err(Error::Encode(EncodeError::CompressionUnavailable))
    ));
    assert!(matches!(
      cwrite.send_binary_compressed(b"no-deflate-split").await,
      Err(Error::Encode(EncodeError::CompressionUnavailable))
    ));

    // Connection remains completely usable for ordinary messages after refusal.
    cwrite.send_text("still-alive").await.unwrap();
    assert_eq!(
      cread.next().await.unwrap().unwrap(),
      Message::text("still-alive")
    );
    cwrite.close(CloseCode::Normal, "ok").await.unwrap();
    assert!(cread.next().await.is_none());
    echo.await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn split_forward_large_messages_and_close_completes_cleanly() {
  use futures_util::StreamExt as _;

  // Tiny pipes both ways: `forward` stages two large messages (< WRITE_BUF_SOFT_CAP each,
  // > pipe capacity) and queues our Close at once, while the echo server blocks inside its
  // first `send` before reading the second message. Our read half must keep reading until
  // the peer's Close arrives instead of parking behind our own unflushed Close.
  let (ca, sb) = duplex_with_capacity(4096);
  let client = client_over(ca);
  let mut server = server_over(sb);

  let echo_task = tokio::spawn(async move {
    let mut echoed = 0usize;
    while let Some(res) = server.next().await {
      let msg = res.unwrap();
      server.send(msg).await.unwrap();
      echoed += 1;
    }
    let closed = server.closed().expect("server closed");
    assert!(closed.clean(), "server must observe a clean close");
    echoed
  });

  let (mut cread, cwrite) = client.split();
  // Each masked binary frame has an 8-byte header (2 + 2 ext len + 4 mask), so a 32760-byte
  // payload frames to 32768 B (8 * 4096 B). Aligning on the 4 KiB pipe boundary keeps the
  // trailing Close frame out of the same read chunk as `m2` so the echo server echoes both.
  let m1 = vec![0xAAu8; 32 * 1024 - 8];
  let m2 = vec![0xBBu8; 32 * 1024 - 8];
  let to_send = vec![
    Ok(Message::Binary(m1.clone().into())),
    Ok(Message::Binary(m2.clone().into())),
  ];

  let forward_task =
    tokio::spawn(async move { futures_util::stream::iter(to_send).forward(cwrite).await });
  let reader_task = tokio::spawn(async move {
    let mut got = Vec::new();
    while let Some(res) = cread.next().await {
      got.push(res.unwrap());
    }
    let closed = cread.closed().expect("client closed");
    assert!(closed.clean(), "client must observe a clean close");
    got
  });

  let (fwd_res, got, echoed) = tokio::time::timeout(Duration::from_secs(5), async {
    let fwd_res = forward_task.await.unwrap();
    let got = reader_task.await.unwrap();
    let echoed = echo_task.await.unwrap();
    (fwd_res, got, echoed)
  })
  .await
  .expect("forward + immediate close against blocking echo server must not deadlock");

  fwd_res.unwrap();
  assert_eq!(echoed, 2);
  assert_eq!(
    got,
    vec![Message::Binary(m1.into()), Message::Binary(m2.into())]
  );
}

#[tokio::test(start_paused = true)]
async fn close_after_timed_out_send_completes_cleanly() {
  // Tiny pipes both ways: after a timed-out `send` leaves an unflushed large message in
  // `write_buf` while the echo server is blocked sending the prior echo back, `close()`
  // queues our Close behind that message and must still read incoming messages until the
  // peer's Close completes the handshake.
  let (ca, sb) = duplex_with_capacity(4096);
  let mut client = client_over(ca);
  let mut server = server_over(sb);

  let echo_task = tokio::spawn(async move {
    let mut echoed = 0usize;
    while let Some(res) = server.next().await {
      let msg = res.unwrap();
      server.send(msg).await.unwrap();
      echoed += 1;
    }
    let closed = server.closed().expect("server closed");
    assert!(closed.clean(), "server must observe a clean close");
    echoed
  });

  // Align masked binary frames (8-byte header + 32760-byte payload = 32768 B = 8 * 4096 B)
  // on the 4 KiB pipe boundary so Close does not coalesce into the final read chunk of `m2`.
  let m1 = vec![0x11u8; 32 * 1024 - 8];
  let m2 = vec![0x22u8; 32 * 1024 - 8];

  // Server reads `m1` completely and immediately blocks inside `server.send(m1)` because
  // the client has not read the `sb -> ca` pipe yet.
  client.send_binary(&m1).await.unwrap();

  // Client stages `m2` into `write_buf`, fills the 4 KiB `ca -> sb` pipe, and times out
  // leaving the rest of `m2` buffered.
  assert!(
    tokio::time::timeout(Duration::from_millis(50), client.send_binary(&m2))
      .await
      .is_err(),
    "second large send must time out while echo server is blocked writing the first echo"
  );

  let closed = tokio::time::timeout(
    Duration::from_secs(5),
    client.close(CloseCode::Normal, "done"),
  )
  .await
  .expect("close after timed-out send must not deadlock")
  .unwrap();
  assert!(closed.clean(), "client must observe a clean close");

  let echoed = tokio::time::timeout(Duration::from_secs(5), echo_task)
    .await
    .expect("echo server must complete cleanly")
    .unwrap();
  assert_eq!(echoed, 2);
}

/// Transport that returns one unmasked 1-byte server text frame per read up to `remaining`
/// frames without ever yielding `Pending`, then EOF.
struct FloodStream {
  remaining: usize,
  read_frames: Arc<std::sync::atomic::AtomicUsize>,
}

impl futures_util::AsyncRead for FloodStream {
  fn poll_read(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<std::io::Result<usize>> {
    if self.remaining == 0 {
      return Poll::Ready(Ok(0));
    }
    const FRAME: [u8; 3] = [0x81, 0x01, b'x'];
    let n = FRAME.len().min(buf.len());
    buf[..n].copy_from_slice(&FRAME[..n]);
    self.remaining -= 1;
    self
      .read_frames
      .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Poll::Ready(Ok(n))
  }
}

impl futures_util::AsyncWrite for FloodStream {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn close_yields_under_message_flood_tokio() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  let read_frames = Arc::new(AtomicUsize::new(0));
  let stream = FloodStream {
    remaining: 100_000,
    read_frames: Arc::clone(&read_frames),
  };
  let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
    stream,
    &Negotiated::none(),
    &ClientOptions::new(),
  );

  let peer_turns = Arc::new(AtomicUsize::new(0));
  let peer_turns_t = Arc::clone(&peer_turns);
  let peer = tokio::spawn(async move {
    peer_turns_t.fetch_add(1, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(5)).await;
  });

  let res = tokio::time::timeout(Duration::from_secs(1), ws.close(CloseCode::Normal, "")).await;
  assert!(
    res.is_err(),
    "timeout around close() must fire under continuous flood"
  );
  assert!(
    peer_turns.load(Ordering::SeqCst) >= 1,
    "another task on the same thread must get a turn while close() discards messages"
  );
  let frames = read_frames.load(Ordering::SeqCst);
  assert!(
    frames < 1_000,
    "close() must yield well before draining 100,000 messages; read {frames}"
  );
  peer.await.unwrap();
}

#[test]
fn close_yields_under_message_flood_smol() {
  use agnostic_lite::smol::SmolRuntime;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let ex = smol::LocalExecutor::new();
  smol::block_on(ex.run(async {
    let read_frames = Arc::new(AtomicUsize::new(0));
    let stream = FloodStream {
      remaining: 100_000,
      read_frames: Arc::clone(&read_frames),
    };
    let mut ws = WebSocket::<SmolRuntime, ClientRole, _>::after_handshake(
      stream,
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    let peer_turns = Arc::new(AtomicUsize::new(0));
    let peer_turns_t = Arc::clone(&peer_turns);
    let peer = ex.spawn(async move {
      peer_turns_t.fetch_add(1, Ordering::SeqCst);
      // Advance real time past the 1 ms timeout on the first yield so the next poll observes it.
      std::thread::sleep(Duration::from_millis(5));
    });

    let res = SmolRuntime::timeout(Duration::from_millis(1), ws.close(CloseCode::Normal, "")).await;
    assert!(
      res.is_err(),
      "timeout around close() must fire under continuous flood on smol"
    );
    assert!(
      peer_turns.load(Ordering::SeqCst) >= 1,
      "another task on the same thread must get a turn on smol"
    );
    let frames = read_frames.load(Ordering::SeqCst);
    assert!(
      frames < 1_000,
      "close() must yield well before draining 100,000 messages on smol; read {frames}"
    );
    peer.await;
  }));
}

#[tokio::test]
async fn close_drops_unflushed_pong_behind_both_closes_even_when_writes_fail() {
  use std::sync::Mutex;

  #[derive(Clone, Copy)]
  enum WriteMode {
    Normal,
    Stall,
    Fail,
  }

  struct CloseRaceState {
    reads: VecDeque<Vec<u8>>,
    written: Vec<u8>,
    write_mode: WriteMode,
    fail_on_next_read: bool,
    read_waker: Option<Waker>,
  }

  struct CloseRaceStream(Arc<Mutex<CloseRaceState>>);

  impl futures_util::AsyncRead for CloseRaceStream {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
      let mut st = self.0.lock().unwrap();
      let Some(mut front) = st.reads.pop_front() else {
        st.read_waker = Some(cx.waker().clone());
        return Poll::Pending;
      };
      let n = front.len().min(buf.len());
      buf[..n].copy_from_slice(&front[..n]);
      if n < front.len() {
        front.drain(..n);
        st.reads.push_front(front);
      } else if st.fail_on_next_read {
        st.fail_on_next_read = false;
        st.write_mode = WriteMode::Fail;
      }
      Poll::Ready(Ok(n))
    }
  }

  impl futures_util::AsyncWrite for CloseRaceStream {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
      let mut st = self.0.lock().unwrap();
      match st.write_mode {
        WriteMode::Normal => {
          st.written.extend_from_slice(buf);
          Poll::Ready(Ok(buf.len()))
        }
        WriteMode::Stall => Poll::Pending,
        WriteMode::Fail => Poll::Ready(Err(std::io::Error::other("write failed after close"))),
      }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      let st = self.0.lock().unwrap();
      match st.write_mode {
        WriteMode::Normal => Poll::Ready(Ok(())),
        WriteMode::Stall => Poll::Pending,
        WriteMode::Fail => Poll::Ready(Err(std::io::Error::other("flush failed after close"))),
      }
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  const PING_AND_CLOSE: &[u8] = &[
    0x89, 0x02, b'h', b'i', // unmasked server Ping "hi"
    0x88, 0x02, 0x03, 0xE8, // unmasked server Close 1000 Normal
  ];
  const PING_ONLY: &[u8] = &[0x89, 0x02, b'p', b'1'];
  const CLOSE_ONLY: &[u8] = &[0x88, 0x02, 0x03, 0xE8];

  // 1. Ping and Close arriving in one read behind our own Close while every later write fails.
  {
    let state = Arc::new(Mutex::new(CloseRaceState {
      reads: VecDeque::new(),
      written: Vec::new(),
      write_mode: WriteMode::Normal,
      fail_on_next_read: false,
      read_waker: None,
    }));
    let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      CloseRaceStream(Arc::clone(&state)),
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    // Send and flush our Close; parks waiting for the peer's Close.
    assert!(futures_util::poll!(Box::pin(ws.close(CloseCode::Normal, "bye"))).is_pending());
    let close_len = state.lock().unwrap().written.len();
    assert!(close_len > 0, "our Close frame must have flushed");

    {
      let mut st = state.lock().unwrap();
      st.write_mode = WriteMode::Fail;
      st.reads.push_back(PING_AND_CLOSE.to_vec());
      if let Some(w) = st.read_waker.take() {
        w.wake();
      }
    }

    let closed = ws.close(CloseCode::Normal, "bye").await.unwrap();
    assert!(closed.clean());
    assert_eq!(closed.code(), CloseCode::Normal);
    assert_eq!(
      state.lock().unwrap().written.len(),
      close_len,
      "no Pong bytes may be written behind our Close"
    );
  }

  // 2. Stalled Pong already staged in `write_buf` when the peer's Close arrives behind ours.
  {
    let state = Arc::new(Mutex::new(CloseRaceState {
      reads: VecDeque::new(),
      written: Vec::new(),
      write_mode: WriteMode::Normal,
      fail_on_next_read: false,
      read_waker: None,
    }));
    let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      CloseRaceStream(Arc::clone(&state)),
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    assert!(futures_util::poll!(Box::pin(ws.close(CloseCode::Normal, "bye"))).is_pending());
    let close_len = state.lock().unwrap().written.len();
    assert!(close_len > 0);

    // Feed a Ping while writes stall so its Pong sits unflushed in `write_buf`.
    {
      let mut st = state.lock().unwrap();
      st.write_mode = WriteMode::Stall;
      st.reads.push_back(PING_ONLY.to_vec());
      if let Some(w) = st.read_waker.take() {
        w.wake();
      }
    }
    assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
    assert!(
      !ws.inner.write_buf.is_empty(),
      "stalled Pong must be buffered before peer Close arrives"
    );

    // Deliver the peer's Close while writes are still stalled, and fail every write once
    // that Close has been read.
    {
      let mut st = state.lock().unwrap();
      st.fail_on_next_read = true;
      st.reads.push_back(CLOSE_ONLY.to_vec());
      if let Some(w) = st.read_waker.take() {
        w.wake();
      }
    }

    let closed = ws.close(CloseCode::Normal, "bye").await.unwrap();
    assert!(closed.clean());
    assert_eq!(closed.code(), CloseCode::Normal);
    assert_eq!(
      state.lock().unwrap().written.len(),
      close_len,
      "staged Pong must be dropped once both Closes are exchanged"
    );
  }
}

#[test]
fn websocket_created_outside_paused_runtime_never_feeds_backwards_time() {
  use futures_util::AsyncWriteExt as _;

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .start_paused(true)
    .build()
    .unwrap();
  // Anchor the runtime's paused clock at T0 before advancing the OS monotonic clock.
  let paused_t0 = rt.block_on(async { LazyTimer::<TokioRuntime>::now() });

  std::thread::sleep(Duration::from_millis(10));
  let (c_pipe, mut s_pipe) = duplex();
  let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
    c_pipe,
    &Negotiated::none(),
    &ClientOptions::new(),
  );
  assert!(
    ws.last_received() > paused_t0,
    "WebSocket created outside paused runtime must start ahead of paused T0"
  );

  rt.block_on(async {
    assert!(
      LazyTimer::<TokioRuntime>::now() < ws.last_received(),
      "inside the paused runtime, raw runtime time is behind construction time"
    );
    s_pipe.write_all(&[0x81, 0x02, b'o', b'k']).await.unwrap();
    s_pipe.flush().await.unwrap();
    let msg = ws.next().await.unwrap().unwrap();
    assert_eq!(msg, Message::text("ok"));
  });
}

#[tokio::test]
async fn close_staging_defers_pongs_survives_ping_flood_and_preserves_order() {
  struct GatedCloseState {
    reads: VecDeque<Vec<u8>>,
    written: Vec<u8>,
    write_blocked: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
  }

  struct GatedCloseStream(Arc<Mutex<GatedCloseState>>);

  impl futures_util::AsyncRead for GatedCloseStream {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
      let mut st = self.0.lock().unwrap();
      let Some(mut front) = st.reads.pop_front() else {
        st.read_waker = Some(cx.waker().clone());
        return Poll::Pending;
      };
      let n = front.len().min(buf.len());
      buf[..n].copy_from_slice(&front[..n]);
      if n < front.len() {
        front.drain(..n);
        st.reads.push_front(front);
      }
      Poll::Ready(Ok(n))
    }
  }

  impl futures_util::AsyncWrite for GatedCloseStream {
    fn poll_write(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
      let mut st = self.0.lock().unwrap();
      if st.write_blocked {
        st.write_waker = Some(cx.waker().clone());
        return Poll::Pending;
      }
      st.written.extend_from_slice(buf);
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      let mut st = self.0.lock().unwrap();
      if st.write_blocked {
        st.write_waker = Some(cx.waker().clone());
        return Poll::Pending;
      }
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  fn parse_wire_frames(mut bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
      let opcode = bytes[0] & 0x0F;
      let masked = (bytes[1] & 0x80) != 0;
      let mut len = usize::from(bytes[1] & 0x7F);
      let mut pos = 2usize;
      if len == 126 {
        len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        pos = 4;
      } else if len == 127 {
        len = usize::try_from(u64::from_be_bytes(bytes[2..10].try_into().unwrap())).unwrap();
        pos = 10;
      }
      let mask = if masked {
        let m = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
        pos += 4;
        Some(m)
      } else {
        None
      };
      let mut payload = bytes[pos..pos + len].to_vec();
      if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
          *b ^= m[i & 3];
        }
      }
      frames.push((opcode, payload));
      bytes = &bytes[pos + len..];
    }
    frames
  }

  const PEER_CLOSE: &[u8] = &[0x88, 0x02, 0x03, 0xE8];

  // 1. Writes are blocked, our Close lies in the buffer, a Ping comes in a read of its own,
  //    then the peer's Close; then writes are let go. Nothing follows our Close on the wire,
  //    and `close()` gives `Ok`.
  {
    let state = Arc::new(Mutex::new(GatedCloseState {
      reads: VecDeque::new(),
      written: Vec::new(),
      write_blocked: true,
      read_waker: None,
      write_waker: None,
    }));
    let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      GatedCloseStream(Arc::clone(&state)),
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    // Stage our Close while writes are blocked.
    assert!(futures_util::poll!(Box::pin(ws.close(CloseCode::Normal, "bye"))).is_pending());
    assert!(state.lock().unwrap().written.is_empty());

    // Deliver a Ping in its own read, then the peer's Close in a second read while blocked.
    {
      let mut st = state.lock().unwrap();
      st.reads.push_back(vec![0x89, 0x04, b'p', b'i', b'n', b'g']);
      st.reads.push_back(PEER_CLOSE.to_vec());
    }
    assert!(futures_util::poll!(Box::pin(ws.close(CloseCode::Normal, "bye"))).is_pending());
    assert!(
      state.lock().unwrap().reads.is_empty(),
      "both Ping and peer Close must be read while our Close waits"
    );

    // Unblock writes: only our Close goes out on the wire, and `close()` finishes cleanly.
    {
      let mut st = state.lock().unwrap();
      st.write_blocked = false;
      if let Some(w) = st.write_waker.take() {
        w.wake();
      }
    }
    let closed = ws.close(CloseCode::Normal, "bye").await.unwrap();
    assert!(closed.clean());
    assert_eq!(closed.code(), CloseCode::Normal);
    let frames = parse_wire_frames(&state.lock().unwrap().written);
    assert_eq!(
      frames.len(),
      1,
      "nothing may follow our Close on the wire: {frames:?}"
    );
    assert_eq!(frames[0].0, 0x8);
  }

  // 2. Our Close has left, then writes are blocked; 600 Pings of 125 octets come, each in a
  //    read of its own, then the peer's Close. It is read, and the WebSocket comes to its end.
  {
    let state = Arc::new(Mutex::new(GatedCloseState {
      reads: VecDeque::new(),
      written: Vec::new(),
      write_blocked: false,
      read_waker: None,
      write_waker: None,
    }));
    let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      GatedCloseStream(Arc::clone(&state)),
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    assert!(futures_util::poll!(Box::pin(ws.close(CloseCode::Normal, "bye"))).is_pending());
    let close_len = state.lock().unwrap().written.len();
    assert!(close_len > 0, "our Close must have left the buffer");

    {
      let mut st = state.lock().unwrap();
      st.write_blocked = true;
      for i in 0..600u16 {
        let mut ping = Vec::with_capacity(127);
        ping.push(0x89);
        ping.push(125);
        ping.resize(127, (i & 0xFF) as u8);
        st.reads.push_back(ping);
      }
      st.reads.push_back(PEER_CLOSE.to_vec());
      if let Some(w) = st.read_waker.take() {
        w.wake();
      }
    }

    let closed = tokio::time::timeout(Duration::from_secs(5), ws.close(CloseCode::Normal, "bye"))
      .await
      .expect("600 Pings behind our Close must not block reading the peer Close")
      .unwrap();
    assert!(closed.clean());
    assert_eq!(closed.code(), CloseCode::Normal);
    assert_eq!(
      state.lock().unwrap().written.len(),
      close_len,
      "no Pong bytes may be written behind both Closes"
    );
  }

  // 3. As 1, but the peer's Close does not come yet: the Pong goes out behind our Close as soon
  //    as the write is free, without waiting for another octet from the peer.
  {
    let state = Arc::new(Mutex::new(GatedCloseState {
      reads: VecDeque::new(),
      written: Vec::new(),
      write_blocked: true,
      read_waker: None,
      write_waker: None,
    }));
    let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      GatedCloseStream(Arc::clone(&state)),
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    assert!(futures_util::poll!(Box::pin(ws.close(CloseCode::Normal, "bye"))).is_pending());
    {
      let mut st = state.lock().unwrap();
      st.reads.push_back(vec![0x89, 0x04, b'p', b'i', b'n', b'g']);
    }
    assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
    assert!(state.lock().unwrap().reads.is_empty());
    assert!(state.lock().unwrap().written.is_empty());

    // Free writes with no further peer input: our Close AND the held Pong must both flush now.
    {
      let mut st = state.lock().unwrap();
      st.write_blocked = false;
      if let Some(w) = st.write_waker.take() {
        w.wake();
      }
    }
    assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
    let frames = parse_wire_frames(&state.lock().unwrap().written);
    assert_eq!(
      frames.len(),
      2,
      "Close followed by the deferred Pong must flush once writes unblock: {frames:?}"
    );
    assert_eq!(frames[0].0, 0x8);
    assert_eq!(frames[1], (0xA, b"ping".to_vec()));
  }

  // 4. The peer's Close comes first, while data of ours still waits: the echo goes out behind
  //    the data.
  {
    use futures_util::SinkExt as _;

    let state = Arc::new(Mutex::new(GatedCloseState {
      reads: VecDeque::new(),
      written: Vec::new(),
      write_blocked: true,
      read_waker: None,
      write_waker: None,
    }));
    let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::after_handshake(
      GatedCloseStream(Arc::clone(&state)),
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    // Stage app data into `write_buf` while writes are blocked.
    ws.feed(Message::text("queued-data")).await.unwrap();
    assert!(state.lock().unwrap().written.is_empty());

    // Peer's Close arrives first while our data still waits in `write_buf`.
    {
      let mut st = state.lock().unwrap();
      st.reads.push_back(PEER_CLOSE.to_vec());
    }
    assert!(futures_util::poll!(Box::pin(ws.next())).is_pending());
    assert!(state.lock().unwrap().reads.is_empty());
    assert!(state.lock().unwrap().written.is_empty());

    // Unblock writes: our data must leave first, followed by our Close echo.
    {
      let mut st = state.lock().unwrap();
      st.write_blocked = false;
      if let Some(w) = st.write_waker.take() {
        w.wake();
      }
    }
    assert!(ws.next().await.is_none());
    let frames = parse_wire_frames(&state.lock().unwrap().written);
    assert_eq!(
      frames.len(),
      2,
      "queued data followed by Close echo must both flush: {frames:?}"
    );
    assert_eq!(frames[0], (0x1, b"queued-data".to_vec()));
    assert_eq!(frames[1].0, 0x8);
  }
}

#[tokio::test]
async fn close_with_leftover_ping_from_upgrade_flushes_only_close_on_exact_budget() {
  struct ExactBudgetState {
    reads: VecDeque<Vec<u8>>,
    written: Vec<u8>,
    write_budget: usize,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
  }

  struct ExactBudgetStream(Arc<Mutex<ExactBudgetState>>);

  impl futures_util::AsyncRead for ExactBudgetStream {
    fn poll_read(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
      let mut st = self.0.lock().unwrap();
      let Some(mut front) = st.reads.pop_front() else {
        st.read_waker = Some(cx.waker().clone());
        return Poll::Pending;
      };
      let n = front.len().min(buf.len());
      buf[..n].copy_from_slice(&front[..n]);
      if n < front.len() {
        front.drain(..n);
        st.reads.push_front(front);
      }
      Poll::Ready(Ok(n))
    }
  }

  impl futures_util::AsyncWrite for ExactBudgetStream {
    fn poll_write(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
      let mut st = self.0.lock().unwrap();
      if st.write_budget == 0 {
        st.write_waker = Some(cx.waker().clone());
        return Poll::Pending;
      }
      let n = buf.len().min(st.write_budget);
      st.write_budget -= n;
      st.written.extend_from_slice(&buf[..n]);
      Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  fn parse_wire_frames(mut bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
      let opcode = bytes[0] & 0x0F;
      let masked = (bytes[1] & 0x80) != 0;
      let mut len = usize::from(bytes[1] & 0x7F);
      let mut pos = 2usize;
      if len == 126 {
        len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        pos = 4;
      } else if len == 127 {
        len = usize::try_from(u64::from_be_bytes(bytes[2..10].try_into().unwrap())).unwrap();
        pos = 10;
      }
      let mask = if masked {
        let m = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
        pos += 4;
        Some(m)
      } else {
        None
      };
      let mut payload = bytes[pos..pos + len].to_vec();
      if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
          *b ^= m[i & 3];
        }
      }
      frames.push((opcode, payload));
      bytes = &bytes[pos + len..];
    }
    frames
  }

  // Masked client Close(Normal, "bye") is 2 hdr + 4 mask + 2 code + 3 reason = 11 octets.
  const CLOSE_WIRE_LEN: usize = 11;
  const LEFTOVER_PING: &[u8] = &[0x89, 0x04, b'p', b'i', b'n', b'g'];
  const PEER_CLOSE: &[u8] = &[0x88, 0x02, 0x03, 0xE8];

  // 1. Undivided WebSocket: upgrade left a Ping in the buffer, close() comes at once, transport
  //    accepts exactly our Close octets and no more, and the peer's Close arrives.
  {
    let state = Arc::new(Mutex::new(ExactBudgetState {
      reads: VecDeque::from([PEER_CLOSE.to_vec()]),
      written: Vec::new(),
      write_budget: CLOSE_WIRE_LEN,
      read_waker: None,
      write_waker: None,
    }));
    let mut ws = WebSocket::<TokioRuntime, ClientRole, _>::client(
      ExactBudgetStream(Arc::clone(&state)),
      &Negotiated::none(),
      &ClientOptions::new(),
      LEFTOVER_PING.to_vec(),
    );

    let closed = tokio::time::timeout(Duration::from_secs(5), ws.close(CloseCode::Normal, "bye"))
      .await
      .expect("close must not hang on a Pong queued behind our Close from upgrade leftover")
      .unwrap();
    assert!(closed.clean());
    assert_eq!(closed.code(), CloseCode::Normal);
    let frames = parse_wire_frames(&state.lock().unwrap().written);
    assert_eq!(
      frames.len(),
      1,
      "only our Close may go out on the wire: {frames:?}"
    );
    assert_eq!(frames[0].0, 0x8);
  }

  // 2. Split halves: upgrade left a Ping in the buffer, write.close() comes at once with exact
  //    Close write budget, and peer's Close arrives on read half.
  {
    let state = Arc::new(Mutex::new(ExactBudgetState {
      reads: VecDeque::from([PEER_CLOSE.to_vec()]),
      written: Vec::new(),
      write_budget: CLOSE_WIRE_LEN,
      read_waker: None,
      write_waker: None,
    }));
    let ws = WebSocket::<TokioRuntime, ClientRole, _>::client(
      ExactBudgetStream(Arc::clone(&state)),
      &Negotiated::none(),
      &ClientOptions::new(),
      LEFTOVER_PING.to_vec(),
    );
    let (mut read, mut write) = ws.split();

    let (w_res, ()) = tokio::time::timeout(Duration::from_secs(5), async {
      futures_util::future::join(write.close(CloseCode::Normal, "bye"), async {
        while let Some(item) = read.next().await {
          item.expect("no read error during split close");
        }
      })
      .await
    })
    .await
    .expect("split close must not hang on a Pong queued from upgrade leftover");
    w_res.unwrap();
    let closed = read.closed().expect("read half must record clean close");
    assert!(closed.clean());
    assert_eq!(closed.code(), CloseCode::Normal);
    let frames = parse_wire_frames(&state.lock().unwrap().written);
    assert_eq!(
      frames.len(),
      1,
      "only our Close may go out on the wire through split halves: {frames:?}"
    );
    assert_eq!(frames[0].0, 0x8);
  }

  // 3. Split halves with blocked write during initial close poll, read decoding the leftover Ping
  //    before writes open to exact Close budget + peer's Close arriving.
  {
    let state = Arc::new(Mutex::new(ExactBudgetState {
      reads: VecDeque::new(),
      written: Vec::new(),
      write_budget: 0,
      read_waker: None,
      write_waker: None,
    }));
    let ws = WebSocket::<TokioRuntime, ClientRole, _>::client(
      ExactBudgetStream(Arc::clone(&state)),
      &Negotiated::none(),
      &ClientOptions::new(),
      LEFTOVER_PING.to_vec(),
    );
    let (mut read, mut write) = ws.split();

    assert!(futures_util::poll!(Box::pin(write.close(CloseCode::Normal, "bye"))).is_pending());
    assert!(futures_util::poll!(Box::pin(read.next())).is_pending());

    {
      let mut st = state.lock().unwrap();
      st.write_budget = CLOSE_WIRE_LEN;
      st.reads.push_back(PEER_CLOSE.to_vec());
      if let Some(w) = st.write_waker.take() {
        w.wake();
      }
      if let Some(w) = st.read_waker.take() {
        w.wake();
      }
    }

    let (w_res, ()) = tokio::time::timeout(Duration::from_secs(5), async {
      futures_util::future::join(write.close(CloseCode::Normal, "bye"), async {
        while let Some(item) = read.next().await {
          item.expect("no read error during split close");
        }
      })
      .await
    })
    .await
    .expect("blocked split close with leftover Ping must finish cleanly");
    w_res.unwrap();
    let closed = read.closed().expect("read half must record clean close");
    assert!(closed.clean());
    assert_eq!(closed.code(), CloseCode::Normal);
    let frames = parse_wire_frames(&state.lock().unwrap().written);
    assert_eq!(
      frames.len(),
      1,
      "only our Close may go out after split close unblocks: {frames:?}"
    );
    assert_eq!(frames[0].0, 0x8);
  }
}

#[tokio::test]
async fn split_close_wakes_reader_parked_at_protocol_flood_gate() {
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct FloodCloseState {
    reads: VecDeque<Vec<u8>>,
    written: Vec<u8>,
    write_blocked: bool,
    write_waker: Option<Waker>,
  }

  struct FloodCloseStream(Arc<Mutex<FloodCloseState>>);

  impl futures_util::AsyncRead for FloodCloseStream {
    fn poll_read(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
      let mut st = self.0.lock().unwrap();
      let Some(mut front) = st.reads.pop_front() else {
        return Poll::Pending;
      };
      let n = front.len().min(buf.len());
      buf[..n].copy_from_slice(&front[..n]);
      if n < front.len() {
        front.drain(..n);
        st.reads.push_front(front);
      }
      Poll::Ready(Ok(n))
    }
  }

  impl futures_util::AsyncWrite for FloodCloseStream {
    fn poll_write(
      self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
      let mut st = self.0.lock().unwrap();
      if st.write_blocked {
        st.write_waker = Some(cx.waker().clone());
        return Poll::Pending;
      }
      st.written.extend_from_slice(buf);
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      let mut st = self.0.lock().unwrap();
      if st.write_blocked {
        st.write_waker = Some(cx.waker().clone());
        return Poll::Pending;
      }
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  const MASK: [u8; 4] = [0x12, 0x34, 0x56, 0x78];

  // One masked client Ping with 125-octet payload (131 octets on the wire);
  // the server's unmasked Pong is 127 octets.
  let mut one_ping = Vec::with_capacity(131);
  one_ping.push(0x89);
  one_ping.push(0x80 | 125);
  one_ping.extend_from_slice(&MASK);
  for i in 0..125usize {
    one_ping.push(b'p' ^ MASK[i & 3]);
  }
  assert_eq!(one_ping.len(), 131);

  // One read batch holds 17 Pings (2,227 octets < READ_CHUNK).
  let mut batch = Vec::with_capacity(17 * one_ping.len());
  for _ in 0..17 {
    batch.extend_from_slice(&one_ping);
  }

  // Masked client Close(Normal = 1000 = 0x03E8).
  let peer_close = vec![
    0x88,
    0x80 | 2,
    MASK[0],
    MASK[1],
    MASK[2],
    MASK[3],
    0x03 ^ MASK[0],
    0xE8 ^ MASK[1],
  ];

  // 31 ready batches of 17 Pings (527 unmasked Pongs = 66,929 octets >= WRITE_BUF_SOFT_CAP)
  // followed immediately by the peer's Close so the transport always has bytes ready to read.
  let mut reads = VecDeque::with_capacity(32);
  for _ in 0..31 {
    reads.push_back(batch.clone());
  }
  reads.push_back(peer_close);

  let state = Arc::new(Mutex::new(FloodCloseState {
    reads,
    written: Vec::new(),
    write_blocked: true,
    write_waker: None,
  }));

  let ws = WebSocket::<TokioRuntime, ServerRole, _>::after_handshake(
    FloodCloseStream(Arc::clone(&state)),
    &Negotiated::none(),
    &AcceptOptions::new(),
  );
  let (mut read, mut write) = ws.split();

  // First poll: consumes 31 Ping batches (under READ_BUDGET = 32), builds 66,929 octets of
  // unflushed Pongs against the blocked transport, and parks at the protocol-flood gate
  // before reading the already-queued peer Close.
  let reader_wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
  let rw = Waker::from(Arc::clone(&reader_wakes));
  let mut rcx = Context::from_waker(&rw);
  assert!(
    Pin::new(&mut read).poll_next(&mut rcx).is_pending(),
    "reader must park at the protocol-flood gate while writes are blocked"
  );
  assert_eq!(
    read.inner.lock().unwrap().protocol_unflushed,
    66_929,
    "31 * 17 unmasked 127-octet Pongs must equal 66,929 octets"
  );
  assert_eq!(
    state.lock().unwrap().reads.len(),
    1,
    "peer Close must remain unread while the reader stands at the gate"
  );
  assert_eq!(
    reader_wakes.0.load(Ordering::SeqCst),
    0,
    "reader stopped at the flood gate before READ_BUDGET, so it did not self-wake"
  );

  // Poll WriteHalf::close() once while writes remain blocked: staging our Close opens
  // the protocol-flood gate and must wake the parked reader.
  let writer_wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
  let ww = Waker::from(Arc::clone(&writer_wakes));
  let mut wcx = Context::from_waker(&ww);
  let mut close_fut = Box::pin(write.close(CloseCode::Normal, "bye"));
  assert!(
    close_fut.as_mut().poll(&mut wcx).is_pending(),
    "write close must remain pending while transport writes are blocked"
  );
  assert!(
    reader_wakes.0.load(Ordering::SeqCst) >= 1,
    "staging our Close opens the protocol-flood gate and must wake the parked reader"
  );

  // With the gate open, polling the reader while writes are still blocked reads on to
  // the peer's Close.
  assert!(
    Pin::new(&mut read).poll_next(&mut rcx).is_pending(),
    "reader parks at closing_unflushed until our Close leaves the buffer"
  );
  assert!(
    state.lock().unwrap().reads.is_empty(),
    "reader must have read on to the peer's Close once woken"
  );
  assert!(
    state.lock().unwrap().written.is_empty(),
    "writes are still blocked"
  );

  // Unblock writes: both halves must end cleanly with Ok.
  {
    let mut st = state.lock().unwrap();
    st.write_blocked = false;
    if let Some(w) = st.write_waker.take() {
      w.wake();
    }
  }

  let (write_res, ()) = tokio::time::timeout(Duration::from_secs(5), async {
    futures_util::future::join(close_fut, async {
      while let Some(item) = read.next().await {
        item.expect("no read error while completing split close");
      }
    })
    .await
  })
  .await
  .expect("both halves must complete cleanly once writes unblock");
  write_res.unwrap();
  let closed = read.closed().expect("read half must record clean close");
  assert!(closed.clean());
  assert_eq!(closed.code(), CloseCode::Normal);
  assert_eq!(
    state.lock().unwrap().written.len(),
    66_929 + 7,
    "527 unmasked Pongs (66,929) followed by our unmasked Close(Normal, \"bye\") (7)"
  );
}
