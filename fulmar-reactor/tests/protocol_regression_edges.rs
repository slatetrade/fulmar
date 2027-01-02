//! Protocol regression edge tests for `fulmar-reactor`.

use std::{
  collections::{HashSet, VecDeque},
  io,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::{Duration, Instant},
};

use agnostic_lite::tokio::TokioRuntime;
use fulmar_reactor::{
  AcceptOptions, ClientOptions, ClientRole, Error, Message, Negotiated, ServerRole, WebSocket,
  accept_pending,
  proto::frame::{Decoded, FrameHeader, Opcode, mask},
};
use futures_util::{AsyncRead, AsyncWrite, Stream};

type Rt = TokioRuntime;

const MASK_KEY: [u8; 4] = [0x37, 0xFA, 0x21, 0x3D];

const UPGRADE_REQUEST: &[u8] = b"GET /ws HTTP/1.1\r\n\
Host: example.com\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n";

fn masked_frame(opcode: Opcode, fin: bool, payload: &[u8]) -> Vec<u8> {
  let hdr = FrameHeader::new(opcode, payload.len() as u64)
    .with_fin(fin)
    .with_mask(Some(MASK_KEY));
  let mut out = vec![0u8; hdr.header_len() + payload.len()];
  let n = hdr.encode(&mut out).expect("header fits");
  out[n..].copy_from_slice(payload);
  mask(&mut out[n..], MASK_KEY, 0);
  out
}

struct CountWaker(AtomicUsize);

impl CountWaker {
  fn new() -> Arc<Self> {
    Arc::new(Self(AtomicUsize::new(0)))
  }

  fn reset(&self) -> usize {
    self.0.swap(0, Ordering::SeqCst)
  }
}

impl Wake for CountWaker {
  fn wake(self: Arc<Self>) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }
}

#[derive(Default)]
struct MockState {
  inbound: VecDeque<u8>,
  /// Repeating byte source served immediately after `inbound` drains.
  repeat_chunk: Vec<u8>,
  repeat_offset: usize,
  repeat_remaining: usize,
  /// Maximum bytes returned per `poll_read` (`0` = unbounded).
  max_read_chunk: usize,
  read_calls: usize,
  bytes_read: usize,
  eof: bool,

  outbound: Vec<u8>,
  write_calls: usize,
  write_blocked: bool,
  /// When `Some(k)`: accept `k` more bytes, then return `Ok(0)` on subsequent writes.
  write_zero_after: Option<usize>,

  read_waker: Option<Waker>,
  write_waker: Option<Waker>,
}

#[derive(Clone)]
struct MockControl {
  state: Arc<Mutex<MockState>>,
}

struct MockStream {
  state: Arc<Mutex<MockState>>,
}

fn mock_stream() -> (MockStream, MockControl) {
  let state = Arc::new(Mutex::new(MockState::default()));
  (
    MockStream {
      state: state.clone(),
    },
    MockControl { state },
  )
}

impl MockControl {
  fn push_inbound(&self, bytes: &[u8]) {
    let waker = {
      let mut s = self.state.lock().unwrap();
      s.inbound.extend(bytes);
      s.read_waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }

  fn set_repeat(&self, chunk: Vec<u8>, total_bytes: usize) {
    let waker = {
      let mut s = self.state.lock().unwrap();
      s.repeat_chunk = chunk;
      s.repeat_offset = 0;
      s.repeat_remaining = total_bytes;
      s.read_waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }

  fn set_max_read_chunk(&self, max: usize) {
    self.state.lock().unwrap().max_read_chunk = max;
  }

  fn set_write_blocked(&self, blocked: bool) {
    let waker = {
      let mut s = self.state.lock().unwrap();
      s.write_blocked = blocked;
      if !blocked { s.write_waker.take() } else { None }
    };
    if let Some(w) = waker {
      w.wake();
    }
  }

  fn set_write_zero_after(&self, after: Option<usize>) {
    self.state.lock().unwrap().write_zero_after = after;
  }

  fn bytes_read(&self) -> usize {
    self.state.lock().unwrap().bytes_read
  }

  fn read_calls(&self) -> usize {
    self.state.lock().unwrap().read_calls
  }

  fn write_calls(&self) -> usize {
    self.state.lock().unwrap().write_calls
  }

  fn has_write_waker(&self) -> bool {
    self.state.lock().unwrap().write_waker.is_some()
  }

  fn take_outbound(&self) -> Vec<u8> {
    std::mem::take(&mut self.state.lock().unwrap().outbound)
  }
}

impl AsyncRead for MockStream {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let mut s = self.state.lock().unwrap();
    let cap = if s.max_read_chunk == 0 {
      buf.len()
    } else {
      buf.len().min(s.max_read_chunk)
    };
    if cap == 0 {
      return Poll::Ready(Ok(0));
    }

    let from_inbound = cap.min(s.inbound.len());
    for slot in &mut buf[..from_inbound] {
      *slot = s.inbound.pop_front().expect("checked length");
    }
    let mut copied = from_inbound;

    while copied < cap && s.repeat_remaining > 0 && !s.repeat_chunk.is_empty() {
      let avail = s.repeat_chunk.len() - s.repeat_offset;
      let take = avail.min(cap - copied).min(s.repeat_remaining);
      buf[copied..copied + take]
        .copy_from_slice(&s.repeat_chunk[s.repeat_offset..s.repeat_offset + take]);
      copied += take;
      s.repeat_remaining -= take;
      s.repeat_offset = (s.repeat_offset + take) % s.repeat_chunk.len();
    }

    if copied > 0 {
      s.read_calls += 1;
      s.bytes_read += copied;
      return Poll::Ready(Ok(copied));
    }
    if s.eof {
      return Poll::Ready(Ok(0));
    }
    s.read_waker = Some(cx.waker().clone());
    Poll::Pending
  }
}

impl AsyncWrite for MockStream {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let mut s = self.state.lock().unwrap();
    if s.write_blocked {
      s.write_waker = Some(cx.waker().clone());
      return Poll::Pending;
    }
    s.write_calls += 1;
    if let Some(rem) = s.write_zero_after.as_mut() {
      if *rem == 0 {
        return Poll::Ready(Ok(0));
      }
      let take = buf.len().min(*rem);
      *rem -= take;
      s.outbound.extend_from_slice(&buf[..take]);
      return Poll::Ready(Ok(take));
    }
    s.outbound.extend_from_slice(buf);
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let mut s = self.state.lock().unwrap();
    if s.write_blocked {
      s.write_waker = Some(cx.waker().clone());
      return Poll::Pending;
    }
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.state.lock().unwrap().eof = true;
    Poll::Ready(Ok(()))
  }
}

// ---------------------------------------------------------------------------
// Bounded inbound buffering while waiting for accept / reject on HTTP/1.1 upgrade
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pending_accept_bounds_inbound_buffering_under_post_upgrade_flood() {
  // 1. Client streams 4 MiB of valid WebSocket frames right behind the upgrade request
  //    while the server pauses before rejecting.
  let (stream, ctl) = mock_stream();
  ctl.push_inbound(UPGRADE_REQUEST);
  ctl.set_repeat(
    masked_frame(Opcode::Binary, true, &[0x42; 512]),
    4 * 1024 * 1024,
  );

  let pending = accept_pending::<Rt, _>(stream, AcceptOptions::new())
    .await
    .expect("upgrade request parsed");
  assert_eq!(pending.request().path(), "/ws");

  let read_immediately = ctl.bytes_read();
  let calls_immediately = ctl.read_calls();
  assert!(
    read_immediately <= 8192,
    "pending accept must stop reading once the upgrade head completes (read {read_immediately} B)"
  );
  assert_eq!(calls_immediately, 1);

  // Stalling before deciding must not read any further bytes from the 4 MiB stream.
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert_eq!(ctl.bytes_read(), read_immediately);
  assert_eq!(ctl.read_calls(), calls_immediately);

  pending.reject(403, "Forbidden").await.expect("reject");
  assert_eq!(
    ctl.bytes_read(),
    read_immediately,
    "rejecting must not drain queued post-upgrade bytes"
  );
  let reply = ctl.take_outbound();
  assert!(reply.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));

  // 2. When the server accepts after stalling, pipelined frames in the initial bounded
  //    read survive intact while the remaining 4 MiB stays unread until next() runs.
  let (stream, ctl) = mock_stream();
  ctl.push_inbound(UPGRADE_REQUEST);
  ctl.push_inbound(&masked_frame(Opcode::Text, true, b"pipelined"));
  ctl.set_repeat(
    masked_frame(Opcode::Binary, true, &[0x24; 512]),
    4 * 1024 * 1024,
  );

  let pending = accept_pending::<Rt, _>(stream, AcceptOptions::new())
    .await
    .expect("upgrade request parsed");
  assert!(ctl.bytes_read() <= 8192);
  let (mut ws, _summary) = pending.accept().await.expect("accept");
  let first = ws.next().await.expect("message").expect("ok");
  assert_eq!(first, Message::text("pipelined"));
}

// ---------------------------------------------------------------------------
// Single-byte transport chunks: READ_BUDGET fairness yield and linear decoding
// ---------------------------------------------------------------------------

#[tokio::test]
async fn single_byte_transport_chunks_yield_at_read_budget_and_decode_linearly() {
  // 1. A single poll_next on a stream yielding 1 byte per poll_read must yield after
  //    READ_BUDGET (32) reads and self-wake rather than spinning through the entire frame.
  {
    let (stream, ctl) = mock_stream();
    ctl.set_max_read_chunk(1);
    let payload = "x".repeat(256);
    ctl.push_inbound(&masked_frame(Opcode::Text, true, payload.as_bytes()));

    let mut ws = WebSocket::<Rt, ServerRole, _>::after_handshake(
      stream,
      &Negotiated::none(),
      &AcceptOptions::new(),
    );

    let count_waker = CountWaker::new();
    let waker = Waker::from(count_waker.clone());
    let mut cx = Context::from_waker(&waker);

    let first_poll = Pin::new(&mut ws).poll_next(&mut cx);
    assert!(
      first_poll.is_pending(),
      "262 single-byte reads must yield at READ_BUDGET before finishing"
    );
    assert_eq!(
      ctl.read_calls(),
      32,
      "poll_next must cap ready reads per poll at READ_BUDGET=32"
    );
    assert!(
      count_waker.reset() >= 1,
      "yielding at READ_BUDGET must self-wake the task"
    );

    let msg = ws.next().await.expect("message").expect("ok");
    assert_eq!(msg, Message::text(payload.as_str()));
  }

  // 2. High volume of single-byte transport chunks decodes completely in linear time.
  {
    let (stream, ctl) = mock_stream();
    ctl.set_max_read_chunk(1);
    let count = 500usize;
    for i in 0..count {
      let body = format!("chunk-{i:04}");
      ctl.push_inbound(&masked_frame(Opcode::Text, true, body.as_bytes()));
    }
    let big = vec![0xA5u8; 4096];
    ctl.push_inbound(&masked_frame(Opcode::Binary, true, &big));

    let mut ws = WebSocket::<Rt, ServerRole, _>::after_handshake(
      stream,
      &Negotiated::none(),
      &AcceptOptions::new(),
    );

    let start = Instant::now();
    for i in 0..count {
      let msg = ws.next().await.expect("text").expect("ok");
      let expected = format!("chunk-{i:04}");
      assert_eq!(msg, Message::text(expected.as_str()));
    }
    let last = ws.next().await.expect("binary").expect("ok");
    assert_eq!(last, Message::Binary(big.into()));
    let elapsed = start.elapsed();
    assert!(
      elapsed < Duration::from_secs(5),
      "single-byte transport chunks took {elapsed:?}"
    );
    assert!(ctl.read_calls() > 10_000);
  }
}

// ---------------------------------------------------------------------------
// Bounded automatic PONG buffering and read pause under PING flood
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ping_flood_with_stalled_writes_pauses_reads_and_bounds_pong_buffer() {
  let (stream, ctl) = mock_stream();
  // Peer stops reading (outbound writes block forever) while flooding 125-byte Pings.
  // Delivering 17 Pings per read (matching proto's 1 slot + 16 overflow) builds up
  // protocol_unflushed cleanly to WRITE_BUF_SOFT_CAP (64 KiB) in 31 reads.
  let ping_125 = masked_frame(Opcode::Ping, true, &[0x5Au8; 125]);
  let mut batch_17 = Vec::with_capacity(17 * ping_125.len());
  for _ in 0..17 {
    batch_17.extend_from_slice(&ping_125);
  }
  ctl.set_max_read_chunk(batch_17.len());
  ctl.set_repeat(batch_17, 16 * 1024 * 1024);
  ctl.set_write_blocked(true);

  let mut ws = WebSocket::<Rt, ServerRole, _>::after_handshake(
    stream,
    &Negotiated::none(),
    &AcceptOptions::new(),
  );

  let count_waker = CountWaker::new();
  let waker = Waker::from(count_waker.clone());
  let mut cx = Context::from_waker(&waker);

  // Poll until the read pump durably parks (Pending with zero self-wakes).
  // Without protocol_flood backpressure it would hit READ_BUDGET and self-wake forever.
  let mut polls = 0usize;
  let mut parked_durably = false;
  for _ in 0..64 {
    count_waker.reset();
    polls += 1;
    let poll = Pin::new(&mut ws).poll_next(&mut cx);
    assert!(
      poll.is_pending(),
      "ping flood must not yield a data message"
    );
    if count_waker.reset() == 0 {
      parked_durably = true;
      break;
    }
  }
  assert!(
    parked_durably,
    "read pump must pause reads and park durably once unflushed pongs hit soft cap"
  );
  assert!(polls <= 4, "expected quick park, took {polls} polls");
  assert!(
    ctl.bytes_read() < 256 * 1024,
    "inbound reads must stop far below the 16 MiB ping flood (read {} B)",
    ctl.bytes_read()
  );
  assert!(
    ctl.has_write_waker(),
    "parked read pump must remain armed on transport writability"
  );

  // Unblocking writes flushes the bounded Pong buffer and resumes reading data frames.
  ctl.set_repeat(Vec::new(), 0);
  ctl.set_max_read_chunk(0);
  ctl.push_inbound(&masked_frame(Opcode::Text, true, b"recovered"));
  ctl.set_write_blocked(false);

  let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
    .await
    .expect("must recover after writes unblock")
    .expect("message")
    .expect("ok");
  assert_eq!(msg, Message::text("recovered"));

  let flushed = ctl.take_outbound();
  assert!(
    flushed.len() >= 64 * 1024 && flushed.len() < 128 * 1024,
    "buffered pongs should stay bounded near the 64 KiB soft cap (got {} B)",
    flushed.len()
  );
  // Every flushed frame is a valid unmasked server Pong.
  let mut offset = 0usize;
  let mut pong_frames = 0usize;
  while offset < flushed.len() {
    let Decoded::Complete(dec) = FrameHeader::decode(&flushed[offset..]).expect("pong header")
    else {
      panic!("incomplete pong frame at offset {offset}");
    };
    let hdr = dec.header();
    assert_eq!(hdr.opcode(), Opcode::Pong);
    assert!(hdr.mask().is_none());
    assert_eq!(hdr.payload_len(), 125);
    offset += dec.consumed() + 125;
    pong_frames += 1;
  }
  assert_eq!(offset, flushed.len());
  assert!(pong_frames >= 512);
}

// ---------------------------------------------------------------------------
// Fresh OS-entropy client masking keys per frame and across connections
// ---------------------------------------------------------------------------

#[tokio::test]
async fn client_generates_fresh_unpredictable_masking_keys_per_frame_and_connection() {
  async fn collect_client_frames(count: usize) -> (Vec<[u8; 4]>, Vec<Vec<u8>>) {
    let (stream, ctl) = mock_stream();
    let mut client = WebSocket::<Rt, ClientRole, _>::after_handshake(
      stream,
      &Negotiated::none(),
      &ClientOptions::new(),
    );
    for _ in 0..count {
      client.send_text("identical-payload").await.expect("send");
    }
    let wire = ctl.take_outbound();
    let mut keys = Vec::with_capacity(count);
    let mut masked_payloads = Vec::with_capacity(count);
    let mut pos = 0usize;
    while pos < wire.len() {
      let Decoded::Complete(dec) = FrameHeader::decode(&wire[pos..]).expect("frame header") else {
        panic!("incomplete client frame header");
      };
      let hdr = dec.header();
      assert_eq!(hdr.opcode(), Opcode::Text);
      let key = hdr.mask().expect("client frames must be masked");
      let payload_len = usize::try_from(hdr.payload_len()).expect("len");
      let start = pos + dec.consumed();
      let end = start + payload_len;
      let raw_payload = wire[start..end].to_vec();
      let mut unmasked = raw_payload.clone();
      mask(&mut unmasked, key, 0);
      assert_eq!(unmasked, b"identical-payload");
      keys.push(key);
      masked_payloads.push(raw_payload);
      pos = end;
    }
    assert_eq!(keys.len(), count);
    (keys, masked_payloads)
  }

  let (keys_a, payloads_a) = collect_client_frames(64).await;
  let unique_keys: HashSet<[u8; 4]> = keys_a.iter().copied().collect();
  assert!(
    unique_keys.len() >= 63,
    "64 frames should have fresh masking keys (got only {} unique)",
    unique_keys.len()
  );
  assert!(
    keys_a.iter().any(|&k| k != [0, 0, 0, 0]),
    "masking keys must not be all-zero"
  );
  let sequential = keys_a
    .windows(2)
    .all(|w| u32::from_be_bytes(w[1]) == u32::from_be_bytes(w[0]).wrapping_add(1));
  assert!(!sequential, "masking keys must not be a sequential counter");

  let unique_payloads: HashSet<&[u8]> = payloads_a.iter().map(Vec::as_slice).collect();
  assert!(
    unique_payloads.len() >= 63,
    "identical plaintext must mask to distinct wire payloads"
  );

  // Two independently constructed clients must not reuse the same RNG stream.
  let (keys_b, _) = collect_client_frames(16).await;
  assert_ne!(
    &keys_a[..16],
    &keys_b[..16],
    "distinct clients must seed fresh OS entropy"
  );
}

// ---------------------------------------------------------------------------
// Iterative processing of thousands of empty control and data frames
// ---------------------------------------------------------------------------

#[tokio::test]
async fn thousands_of_empty_control_and_data_frames_do_not_overflow_stack() {
  let (stream, ctl) = mock_stream();
  let empty_ping = masked_frame(Opcode::Ping, true, &[]);
  let empty_pong = masked_frame(Opcode::Pong, true, &[]);
  let empty_text = masked_frame(Opcode::Text, true, &[]);

  let mut burst = Vec::with_capacity(20_000 * 6 + 10_000 * 6 + 5_000 * 6 + 64);
  for _ in 0..20_000 {
    burst.extend_from_slice(&empty_ping);
  }
  for _ in 0..10_000 {
    burst.extend_from_slice(&empty_pong);
  }
  burst.extend_from_slice(&masked_frame(Opcode::Text, true, b"survived"));
  for _ in 0..5_000 {
    burst.extend_from_slice(&empty_text);
  }
  burst.extend_from_slice(&masked_frame(Opcode::Text, true, b"after-empty"));
  ctl.push_inbound(&burst);

  let mut ws = WebSocket::<Rt, ServerRole, _>::after_handshake(
    stream,
    &Negotiated::none(),
    &AcceptOptions::new(),
  );

  let first = tokio::time::timeout(Duration::from_secs(5), ws.next())
    .await
    .expect("empty control stream must complete")
    .expect("message")
    .expect("ok");
  assert_eq!(first, Message::text("survived"));
  assert!(ws.last_pong().is_some(), "empty pongs must be processed");
  assert!(
    !ctl.take_outbound().is_empty(),
    "empty pings must produce pong replies"
  );

  for _ in 0..5_000 {
    let empty = ws.next().await.expect("empty text").expect("ok");
    assert_eq!(empty, Message::text(""));
  }
  let tail = ws.next().await.expect("sentinel").expect("ok");
  assert_eq!(tail, Message::text("after-empty"));
}

// ---------------------------------------------------------------------------
// Zero-byte transport write (Ok(0)) returns terminal WriteZero without looping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn zero_byte_transport_write_returns_write_zero_and_poisons_connection() {
  // 1. Immediate Ok(0) on direct send_text.
  {
    let (stream, ctl) = mock_stream();
    ctl.set_write_zero_after(Some(0));
    let mut ws = WebSocket::<Rt, ClientRole, _>::after_handshake(
      stream,
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    let err = tokio::time::timeout(Duration::from_secs(2), ws.send_text("hello"))
      .await
      .expect("must not spin infinitely on Ok(0)")
      .expect_err("Ok(0) must fail with WriteZero");
    match err {
      Error::Io(e) => assert_eq!(e.kind(), io::ErrorKind::WriteZero),
      other => panic!("expected Error::Io(WriteZero), got {other:?}"),
    }
    assert_eq!(ctl.write_calls(), 1);

    // Connection is poisoned: later sends and reads fail immediately with WriteZero
    // without touching poll_write again.
    let err2 = ws.send_text("second").await.expect_err("poisoned send");
    assert!(matches!(err2, Error::Io(e) if e.kind() == io::ErrorKind::WriteZero));
    assert_eq!(ctl.write_calls(), 1);

    let read_err = ws.next().await.expect("poisoned read").expect_err("err");
    assert!(matches!(read_err, Error::Io(e) if e.kind() == io::ErrorKind::WriteZero));
  }

  // 2. Partial write (2 bytes) followed by Ok(0) mid-frame.
  {
    let (stream, ctl) = mock_stream();
    ctl.set_write_zero_after(Some(2));
    let mut ws = WebSocket::<Rt, ClientRole, _>::after_handshake(
      stream,
      &Negotiated::none(),
      &ClientOptions::new(),
    );

    let err = tokio::time::timeout(Duration::from_secs(2), ws.send_text("hello world"))
      .await
      .expect("must not spin infinitely after partial write")
      .expect_err("Ok(0) mid-frame must fail with WriteZero");
    assert!(matches!(err, Error::Io(e) if e.kind() == io::ErrorKind::WriteZero));
    assert_eq!(ctl.write_calls(), 2);
  }

  // 3. Ok(0) while the read pump flushes an automatic Pong reply.
  {
    let (stream, ctl) = mock_stream();
    ctl.set_write_zero_after(Some(0));
    ctl.push_inbound(&masked_frame(Opcode::Ping, true, b"ping"));
    ctl.push_inbound(&masked_frame(Opcode::Text, true, b"after"));
    let mut ws = WebSocket::<Rt, ServerRole, _>::after_handshake(
      stream,
      &Negotiated::none(),
      &AcceptOptions::new(),
    );

    let err = tokio::time::timeout(Duration::from_secs(2), ws.next())
      .await
      .expect("read pump must not loop infinitely on Ok(0) pong flush")
      .expect("error item")
      .expect_err("WriteZero expected");
    assert!(matches!(err, Error::Io(e) if e.kind() == io::ErrorKind::WriteZero));
    assert_eq!(ctl.write_calls(), 1);
  }
}
