//! Protocol regression edge tests for `fulmar-compio`.

use std::{
  cell::RefCell,
  collections::{HashSet, VecDeque},
  io,
  pin::Pin,
  rc::Rc,
  task::{Context, Poll, Waker},
  time::Duration,
};

use fulmar_compio::{
  AcceptOptions, ClientOptions, CloseCode, Error, IntoDuplex, Message, accept, accept_pending,
  client,
  proto::{
    frame::{Decoded, FrameHeader, Opcode, mask},
    handshake::{
      ExtraHeaders,
      h1::{Accept, ServerHandshake, ServerProgress},
    },
  },
};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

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

async fn yield_now() {
  let mut yielded = false;
  futures_util::future::poll_fn(|cx| {
    if yielded {
      Poll::Ready(())
    } else {
      yielded = true;
      cx.waker().wake_by_ref();
      Poll::Pending
    }
  })
  .await;
}

// ---------------------------------------------------------------------------
// Single-ended scripted mock transport (for server-side driver edge tests)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ScriptedState {
  inbound: VecDeque<u8>,
  repeat_chunk: Vec<u8>,
  repeat_offset: usize,
  repeat_remaining: usize,
  read_calls: usize,
  bytes_read: usize,
  eof: bool,

  outbound: Vec<u8>,
  write_calls: usize,
  write_blocked: bool,
  write_zero_after: Option<usize>,

  read_waker: Option<Waker>,
  write_waker: Option<Waker>,
}

#[derive(Clone)]
struct ScriptedControl {
  state: Rc<RefCell<ScriptedState>>,
}

struct ScriptedStream {
  state: Rc<RefCell<ScriptedState>>,
}

fn scripted_stream() -> (ScriptedStream, ScriptedControl) {
  let state = Rc::new(RefCell::new(ScriptedState::default()));
  (
    ScriptedStream {
      state: state.clone(),
    },
    ScriptedControl { state },
  )
}

impl ScriptedControl {
  fn push_inbound(&self, bytes: &[u8]) {
    let waker = {
      let mut s = self.state.borrow_mut();
      s.inbound.extend(bytes);
      s.read_waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }

  fn set_repeat(&self, chunk: Vec<u8>, total_bytes: usize) {
    let waker = {
      let mut s = self.state.borrow_mut();
      s.repeat_chunk = chunk;
      s.repeat_offset = 0;
      s.repeat_remaining = total_bytes;
      s.read_waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }

  fn set_write_blocked(&self, blocked: bool) {
    let waker = {
      let mut s = self.state.borrow_mut();
      s.write_blocked = blocked;
      if !blocked { s.write_waker.take() } else { None }
    };
    if let Some(w) = waker {
      w.wake();
    }
  }

  fn set_write_zero_after(&self, after: Option<usize>) {
    self.state.borrow_mut().write_zero_after = after;
  }

  fn reset_counters(&self) {
    let mut s = self.state.borrow_mut();
    s.read_calls = 0;
    s.bytes_read = 0;
    s.write_calls = 0;
    s.outbound.clear();
  }

  fn bytes_read(&self) -> usize {
    self.state.borrow().bytes_read
  }

  fn read_calls(&self) -> usize {
    self.state.borrow().read_calls
  }

  fn write_calls(&self) -> usize {
    self.state.borrow().write_calls
  }

  fn take_outbound(&self) -> Vec<u8> {
    std::mem::take(&mut self.state.borrow_mut().outbound)
  }
}

impl AsyncRead for ScriptedStream {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let mut s = self.state.borrow_mut();
    if buf.is_empty() {
      return Poll::Ready(Ok(0));
    }

    let from_inbound = buf.len().min(s.inbound.len());
    for slot in &mut buf[..from_inbound] {
      *slot = s.inbound.pop_front().expect("checked length");
    }
    let mut copied = from_inbound;

    while copied < buf.len() && s.repeat_remaining > 0 && !s.repeat_chunk.is_empty() {
      let avail = s.repeat_chunk.len() - s.repeat_offset;
      let take = avail.min(buf.len() - copied).min(s.repeat_remaining);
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

impl AsyncWrite for ScriptedStream {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let mut s = self.state.borrow_mut();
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
    let mut s = self.state.borrow_mut();
    if s.write_blocked {
      s.write_waker = Some(cx.waker().clone());
      return Poll::Pending;
    }
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.state.borrow_mut().eof = true;
    Poll::Ready(Ok(()))
  }
}

impl IntoDuplex for ScriptedStream {
  type Duplex = Self;

  fn into_duplex(self) -> Self::Duplex {
    self
  }
}

// ---------------------------------------------------------------------------
// Two-ended in-memory poll duplex (for client-side raw wire inspection tests)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct PipeDir {
  buf: VecDeque<u8>,
  closed: bool,
  read_waker: Option<Waker>,
}

struct PipeEnd {
  read: Rc<RefCell<PipeDir>>,
  write: Rc<RefCell<PipeDir>>,
}

fn pipe_pair() -> (PipeEnd, PipeEnd) {
  let a = Rc::new(RefCell::new(PipeDir::default()));
  let b = Rc::new(RefCell::new(PipeDir::default()));
  (
    PipeEnd {
      read: a.clone(),
      write: b.clone(),
    },
    PipeEnd { read: b, write: a },
  )
}

impl AsyncRead for PipeEnd {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let mut dir = self.read.borrow_mut();
    if !dir.buf.is_empty() {
      let n = buf.len().min(dir.buf.len());
      for slot in buf.iter_mut().take(n) {
        *slot = dir.buf.pop_front().expect("checked non-empty");
      }
      return Poll::Ready(Ok(n));
    }
    if dir.closed {
      return Poll::Ready(Ok(0));
    }
    dir.read_waker = Some(cx.waker().clone());
    Poll::Pending
  }
}

impl AsyncWrite for PipeEnd {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    let waker = {
      let mut dir = self.write.borrow_mut();
      if dir.closed {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
      }
      dir.buf.extend(buf);
      dir.read_waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let waker = {
      let mut dir = self.write.borrow_mut();
      dir.closed = true;
      dir.read_waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
    Poll::Ready(Ok(()))
  }
}

impl Drop for PipeEnd {
  fn drop(&mut self) {
    let waker = {
      let mut dir = self.write.borrow_mut();
      dir.closed = true;
      dir.read_waker.take()
    };
    if let Some(w) = waker {
      w.wake();
    }
  }
}

impl IntoDuplex for PipeEnd {
  type Duplex = Self;

  fn into_duplex(self) -> Self::Duplex {
    self
  }
}

/// Runs a minimal raw HTTP/1.1 WebSocket server handshake on `peer`, returning any
/// pipelined frame bytes that arrived behind the request head.
async fn raw_server_handshake(peer: &mut PipeEnd) -> Vec<u8> {
  let mut hs = ServerHandshake::new();
  let mut acc = Vec::new();
  let mut tmp = [0u8; 4096];
  let leftover = loop {
    let n = peer.read(&mut tmp).await.expect("read request");
    assert!(n > 0, "peer closed before handshake completed");
    acc.extend_from_slice(&tmp[..n]);
    match hs.handle(&acc).expect("valid client upgrade") {
      ServerProgress::NeedMore => continue,
      ServerProgress::Upgrade(mut pending) => {
        let rest = pending.leftover().to_vec();
        pending
          .validate_accept(&Accept::new())
          .expect("validate accept");
        break rest;
      }
      other => panic!("unexpected server progress: {other:?}"),
    }
  };
  let mut resp = [0u8; 512];
  let (n, _) = hs
    .encode_response(&ExtraHeaders::new(), &mut resp)
    .expect("encode 101");
  peer.write_all(&resp[..n]).await.expect("write 101");
  peer.flush().await.expect("flush 101");
  leftover
}

// ---------------------------------------------------------------------------
// Bounded inbound buffering while waiting for accept / reject on HTTP/1.1 upgrade
// ---------------------------------------------------------------------------

#[compio::test]
async fn pending_accept_bounds_inbound_buffering_under_post_upgrade_flood() {
  // 1. Client streams 4 MiB immediately after the upgrade request while the server stalls.
  let (stream, ctl) = scripted_stream();
  ctl.push_inbound(UPGRADE_REQUEST);
  ctl.set_repeat(
    masked_frame(Opcode::Binary, true, &[0x42; 512]),
    4 * 1024 * 1024,
  );

  let pending = accept_pending(stream, AcceptOptions::new())
    .await
    .expect("upgrade request parsed");
  assert_eq!(pending.request().path(), "/ws");

  let read_immediately = ctl.bytes_read();
  let calls_immediately = ctl.read_calls();
  assert!(
    read_immediately <= 8192,
    "pending accept must stop reading after the upgrade head (read {read_immediately} B)"
  );
  assert_eq!(calls_immediately, 1);

  for _ in 0..8 {
    yield_now().await;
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

  // 2. Accepting after stalling preserves pipelined bytes from the initial bounded read.
  let (stream, ctl) = scripted_stream();
  ctl.push_inbound(UPGRADE_REQUEST);
  ctl.push_inbound(&masked_frame(Opcode::Text, true, b"pipelined"));
  ctl.set_repeat(
    masked_frame(Opcode::Binary, true, &[0x24; 512]),
    4 * 1024 * 1024,
  );

  let pending = accept_pending(stream, AcceptOptions::new())
    .await
    .expect("upgrade request parsed");
  assert!(ctl.bytes_read() <= 8192);
  let (mut ws, _summary) = pending.accept().await.expect("accept");
  let first = ws.next().await.expect("message").expect("ok");
  assert_eq!(first, Message::text("pipelined"));
}

// ---------------------------------------------------------------------------
// Bounded automatic PONG buffering and read pause under PING flood
// ---------------------------------------------------------------------------

#[compio::test]
async fn ping_flood_with_stalled_writes_pauses_reads_and_bounds_pong_buffer() {
  let (stream, ctl) = scripted_stream();
  ctl.push_inbound(UPGRADE_REQUEST);
  let (mut ws, _summary) = accept(stream, AcceptOptions::new()).await.expect("accept");
  ctl.reset_counters();

  // Peer stops reading (writes park in Phase 3 FlushBound::Plain) while flooding Pings.
  // A 122-byte masked Ping is 128 bytes on the wire, dividing the 16 KiB read chunk
  // evenly (128 complete Pings per read, zero trailing partial frame bytes).
  ctl.set_write_blocked(true);
  ctl.set_repeat(
    masked_frame(Opcode::Ping, true, &[0x5Au8; 122]),
    4 * 1024 * 1024,
  );

  // First timeout window: pump reads one 16 KiB chunk, queues bounded Pongs (<= 17),
  // enters Phase 3 FlushBound::Plain, and blocks Phase 4 reads until the batch flushes.
  assert!(
    compio::time::timeout(Duration::from_millis(80), ws.next())
      .await
      .is_err(),
    "pump must park on blocked Pong flush rather than draining the Ping flood"
  );
  let calls_after_first = ctl.read_calls();
  let bytes_after_first = ctl.bytes_read();
  assert_eq!(
    calls_after_first, 1,
    "Phase 3 must halt Phase 4 reads after the first chunk while pending_write is stalled"
  );
  assert!(
    bytes_after_first <= 32 * 1024,
    "inbound reads must remain bounded to one read chunk (got {bytes_after_first} B)"
  );

  // Resuming a cancelled next() while writes remain blocked must not issue any more reads.
  assert!(
    compio::time::timeout(Duration::from_millis(40), ws.next())
      .await
      .is_err()
  );
  assert_eq!(ctl.read_calls(), calls_after_first);
  assert_eq!(ctl.bytes_read(), bytes_after_first);

  // Unblocking writes flushes the bounded Pong batch and resumes reading data frames.
  ctl.set_repeat(Vec::new(), 0);
  ctl.push_inbound(&masked_frame(Opcode::Text, true, b"recovered"));
  ctl.set_write_blocked(false);

  let msg = compio::time::timeout(Duration::from_secs(2), ws.next())
    .await
    .expect("must recover once writes unblock")
    .expect("message")
    .expect("ok");
  assert_eq!(msg, Message::text("recovered"));

  let flushed = ctl.take_outbound();
  // At most 17 Pongs (1 slot + MAX_PENDING_PONGS=16) of 124 bytes each = 2,108 bytes.
  assert!(
    !flushed.is_empty() && flushed.len() <= 17 * 124,
    "buffered pongs must stay bounded by proto's cap (got {} B)",
    flushed.len()
  );
  let mut pos = 0usize;
  while pos < flushed.len() {
    let Decoded::Complete(dec) = FrameHeader::decode(&flushed[pos..]).expect("pong header") else {
      panic!("incomplete pong frame at {pos}");
    };
    let hdr = dec.header();
    assert_eq!(hdr.opcode(), Opcode::Pong);
    assert!(hdr.mask().is_none());
    assert_eq!(hdr.payload_len(), 122);
    pos += dec.consumed() + 122;
  }
  assert_eq!(pos, flushed.len());
}

// ---------------------------------------------------------------------------
// Fresh OS-entropy client masking keys per frame and across connections
// ---------------------------------------------------------------------------

#[compio::test]
async fn client_generates_fresh_unpredictable_masking_keys_per_frame_and_connection() {
  async fn collect_client_frames(count: usize) -> (Vec<[u8; 4]>, Vec<Vec<u8>>) {
    let (client_end, mut server_end) = pipe_pair();
    let peer = compio_runtime::spawn(async move {
      let mut wire = raw_server_handshake(&mut server_end).await;
      let mut tmp = [0u8; 4096];
      loop {
        let n = server_end.read(&mut tmp).await.expect("read client frames");
        if n == 0 {
          break;
        }
        wire.extend_from_slice(&tmp[..n]);
      }
      wire
    });

    let (mut ws, _resp) = client(client_end, "localhost", "/", ClientOptions::new())
      .await
      .expect("client handshake");
    for _ in 0..count {
      ws.send_text("identical-payload").await.expect("send");
    }
    drop(ws);

    let wire = peer.await.expect("peer task");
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

  // Two independently constructed clients must not share the same RNG stream.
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

#[compio::test]
async fn thousands_of_empty_control_and_data_frames_do_not_overflow_stack() {
  let (stream, ctl) = scripted_stream();
  ctl.push_inbound(UPGRADE_REQUEST);
  let (mut ws, _summary) = accept(stream, AcceptOptions::new()).await.expect("accept");
  ctl.reset_counters();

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

  let first = compio::time::timeout(Duration::from_secs(5), ws.next())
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

#[compio::test]
async fn zero_byte_transport_write_returns_write_zero_and_poisons_connection() {
  // 1. Immediate Ok(0) on direct send_text.
  {
    let (stream, ctl) = scripted_stream();
    ctl.push_inbound(UPGRADE_REQUEST);
    let (mut ws, _summary) = accept(stream, AcceptOptions::new()).await.expect("accept");
    ctl.reset_counters();
    ctl.set_write_zero_after(Some(0));

    let err = compio::time::timeout(Duration::from_secs(2), ws.send_text("hello"))
      .await
      .expect("must not spin infinitely on Ok(0)")
      .expect_err("Ok(0) must fail with WriteZero");
    match err {
      Error::Io(e) => assert_eq!(e.kind(), io::ErrorKind::WriteZero),
      other => panic!("expected Error::Io(WriteZero), got {other:?}"),
    }
    assert_eq!(ctl.write_calls(), 1);

    // Connection is poisoned: subsequent sends and reads fail with WriteZero without
    // invoking poll_write again.
    let err2 = ws.send_text("second").await.expect_err("poisoned send");
    assert!(matches!(err2, Error::Io(e) if e.kind() == io::ErrorKind::WriteZero));
    assert_eq!(ctl.write_calls(), 1);

    let read_err = ws.next().await.expect("poisoned read").expect_err("err");
    assert!(matches!(read_err, Error::Io(e) if e.kind() == io::ErrorKind::WriteZero));
  }

  // 2. Partial write (2 bytes) followed by Ok(0) mid-frame.
  {
    let (stream, ctl) = scripted_stream();
    ctl.push_inbound(UPGRADE_REQUEST);
    let (mut ws, _summary) = accept(stream, AcceptOptions::new()).await.expect("accept");
    ctl.reset_counters();
    ctl.set_write_zero_after(Some(2));

    let err = compio::time::timeout(Duration::from_secs(2), ws.send_text("hello world"))
      .await
      .expect("must not spin infinitely after partial write")
      .expect_err("Ok(0) mid-frame must fail with WriteZero");
    assert!(matches!(err, Error::Io(e) if e.kind() == io::ErrorKind::WriteZero));
    assert_eq!(ctl.write_calls(), 2);
  }

  // 3. Ok(0) while the read pump flushes an automatic Pong reply.
  {
    let (stream, ctl) = scripted_stream();
    ctl.push_inbound(UPGRADE_REQUEST);
    let (mut ws, _summary) = accept(stream, AcceptOptions::new()).await.expect("accept");
    ctl.reset_counters();
    ctl.set_write_zero_after(Some(0));
    ctl.push_inbound(&masked_frame(Opcode::Ping, true, b"ping"));
    ctl.push_inbound(&masked_frame(Opcode::Text, true, b"after"));

    let err = compio::time::timeout(Duration::from_secs(2), ws.next())
      .await
      .expect("read pump must not spin infinitely on Ok(0) pong flush")
      .expect("error item")
      .expect_err("WriteZero expected");
    assert!(matches!(err, Error::Io(e) if e.kind() == io::ErrorKind::WriteZero));
    assert_eq!(ctl.write_calls(), 1);
  }
}

// ---------------------------------------------------------------------------
// Explicit rejection of wss:// when compiled without TLS features
// ---------------------------------------------------------------------------

#[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
#[compio::test]
async fn wss_connect_without_tls_features_fails_unsupported_scheme_without_dialing() {
  use fulmar_compio::{ConnectError, connect};

  let err = connect("wss://example.com/", ClientOptions::new())
    .await
    .expect_err("wss:// without TLS feature must fail");
  assert!(
    matches!(err, ConnectError::UnsupportedScheme),
    "expected UnsupportedScheme, got {err:?}"
  );

  // Even against a live local TCP listener and mixed-case scheme, connect must reject
  // before dialing rather than silently opening a plaintext TCP socket.
  let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
  listener.set_nonblocking(true).expect("set nonblocking");
  let addr = listener.local_addr().expect("local addr");
  let url = format!("WSS://{addr}/chat");

  let err = connect(&url, ClientOptions::new())
    .await
    .expect_err("mixed-case WSS:// without TLS feature must fail");
  assert!(
    matches!(err, ConnectError::UnsupportedScheme),
    "expected UnsupportedScheme, got {err:?}"
  );
  match listener.accept() {
    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
    other => panic!("wss:// without TLS must not open a plaintext TCP connection: {other:?}"),
  }
}

// ---------------------------------------------------------------------------
// Overflow-safe deadline arithmetic with Duration::MAX
// ---------------------------------------------------------------------------

#[compio::test]
async fn extreme_duration_max_close_and_keepalive_deadlines_do_not_panic() {
  // 1. Client with both close_timeout and keepalive set to Duration::MAX completes
  //    Close -> post-Close Ping/Pong -> peer Close -> teardown without overflowing Instant.
  {
    let (client_end, mut server_end) = pipe_pair();
    let peer = compio_runtime::spawn(async move {
      let mut acc = raw_server_handshake(&mut server_end).await;
      let mut tmp = [0u8; 64];

      // Read client's Close frame (first byte 0x88, masked).
      while acc.is_empty() {
        let n = server_end.read(&mut tmp).await.expect("read client close");
        assert!(n > 0);
        acc.extend_from_slice(&tmp[..n]);
      }
      assert_eq!(acc[0], 0x88, "expected client Close frame");

      // Send an unmasked Ping after the client's Close to force a post-Close Pong batch
      // bounded by `close_flushed_at.checked_add(Duration::MAX)`.
      server_end
        .write_all(&[0x89, 0x00])
        .await
        .expect("write ping");
      server_end.flush().await.expect("flush ping");

      // Read client's masked Pong frame (first byte 0x8A).
      let mut pong_buf = [0u8; 64];
      let m = server_end
        .read(&mut pong_buf)
        .await
        .expect("read client pong");
      assert!(m > 0);
      assert_eq!(pong_buf[0], 0x8A, "expected post-Close Pong frame");

      // Echo Close (1000 Normal) to finish the handshake and enter teardown::sleep_for(Duration::MAX).
      server_end
        .write_all(&[0x88, 0x02, 0x03, 0xE8])
        .await
        .expect("write close echo");
      server_end.flush().await.expect("flush close echo");
    });

    let opts = ClientOptions::new()
      .with_close_timeout(Duration::MAX)
      .with_keepalive(Some(Duration::MAX));
    let (ws, _resp) = client(client_end, "localhost", "/", opts)
      .await
      .expect("client handshake");
    let (mut cread, mut cwrite) = ws.split();
    let closer = compio_runtime::spawn(async move { cwrite.close(CloseCode::Normal, "bye").await });

    compio::time::timeout(Duration::from_secs(5), async {
      while let Some(item) = cread.next().await {
        item.expect("no error during Duration::MAX close handshake");
      }
    })
    .await
    .expect("handshake must complete cleanly with Duration::MAX deadlines");

    closer
      .await
      .expect("closer task")
      .expect("client close flushed");
    peer.await.expect("peer task");
    assert!(cread.closed().expect("closed recorded").clean());
  }

  // 2. Server with AcceptOptions close_timeout and keepalive set to Duration::MAX
  //    completes unsplit close + teardown without panicking.
  {
    let (stream, ctl) = scripted_stream();
    ctl.push_inbound(UPGRADE_REQUEST);
    let opts = AcceptOptions::new()
      .with_close_timeout(Duration::MAX)
      .with_keepalive(Some(Duration::MAX));
    let (ws, _summary) = accept(stream, opts).await.expect("accept");
    ctl.reset_counters();

    // Queue peer's masked Normal Close echo right away so unsplit close() completes cleanly.
    ctl.push_inbound(&masked_frame(Opcode::Close, true, &[0x03, 0xE8]));

    let closed = compio::time::timeout(Duration::from_secs(5), ws.close(CloseCode::Normal, "done"))
      .await
      .expect("server close must not hang")
      .expect("server close must succeed without panicking");
    assert!(closed.clean());
    assert_eq!(closed.code(), CloseCode::Normal);
  }
}
