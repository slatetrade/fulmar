#![cfg(feature = "tokio")]

//! Allocation verification for streamed outbound channels using `fulmar-proto`'s counting
//! global allocator (zero `unsafe` in this crate).

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use fulmar_h2::{ClientConnection, Options};
use fulmar_net::NetStream;
use fulmar_proto::{Body, Bytes, ConnectInfo, Request, StatusCode, Timeouts};
use futures_util::{AsyncRead, AsyncWrite};
use h2_proto::{Connection, HeaderField, Headers, InboundItem, Limits, Server, StreamId};
use std::{
  collections::{BTreeMap, VecDeque},
  future::Future,
  io,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker},
  thread,
  time::Duration,
};

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = agnostic_net::tokio::TcpStream;

const RING_CAP: usize = 2 * 1024 * 1024;

struct Ring {
  buf: Box<[u8]>,
  head: usize,
  len: usize,
  closed: bool,
}

impl Ring {
  fn new() -> Self {
    Self {
      buf: vec![0u8; RING_CAP].into_boxed_slice(),
      head: 0,
      len: 0,
      closed: false,
    }
  }

  fn write(&mut self, src: &[u8]) -> usize {
    let free = RING_CAP - self.len;
    let take = src.len().min(free);
    if take == 0 {
      return 0;
    }
    let tail = (self.head + self.len) % RING_CAP;
    let first = take.min(RING_CAP - tail);
    self.buf[tail..tail + first].copy_from_slice(&src[..first]);
    if take > first {
      self.buf[..take - first].copy_from_slice(&src[first..take]);
    }
    self.len += take;
    take
  }

  fn read(&mut self, dst: &mut [u8]) -> usize {
    let take = dst.len().min(self.len);
    if take == 0 {
      return 0;
    }
    let first = take.min(RING_CAP - self.head);
    dst[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
    if take > first {
      dst[first..take].copy_from_slice(&self.buf[..take - first]);
    }
    self.head = (self.head + take) % RING_CAP;
    self.len -= take;
    take
  }
}

struct RingPair {
  c2s: Ring,
  s2c: Ring,
}

struct ClientRingEnd(Arc<Mutex<RingPair>>);

impl AsyncRead for ClientRingEnd {
  fn poll_read(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let mut pair = self.0.lock().unwrap();
    let n = pair.s2c.read(buf);
    if n > 0 {
      Poll::Ready(Ok(n))
    } else if pair.s2c.closed {
      Poll::Ready(Ok(0))
    } else {
      Poll::Pending
    }
  }
}

impl AsyncWrite for ClientRingEnd {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    let mut pair = self.0.lock().unwrap();
    if pair.c2s.closed {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
    }
    let n = pair.c2s.write(buf);
    if n > 0 || buf.is_empty() {
      Poll::Ready(Ok(n))
    } else {
      Poll::Pending
    }
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.0.lock().unwrap().c2s.closed = true;
    Poll::Ready(Ok(()))
  }
}

struct StaticHeaders(&'static [(&'static [u8], &'static [u8])]);

impl Headers for StaticHeaders {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h2_proto::Error> {
    for &(k, v) in self.0 {
      f(HeaderField::new(k, v));
    }
    Ok(())
  }
}

#[test]
fn one_allocation_for_a_channel() {
  const WARM_BURST: usize = 64;
  const MAX_WARM_ROUNDS: usize = 16;
  const MEASURED_CHUNKS: usize = 1_000;
  const CHUNK_LEN: usize = 1_024;

  let pair = Arc::new(Mutex::new(RingPair {
    c2s: Ring::new(),
    s2c: Ring::new(),
  }));
  let server_pair = Arc::clone(&pair);
  let server_received = Arc::new(AtomicUsize::new(0));
  let server_received_bg = Arc::clone(&server_received);
  let stop_server = Arc::new(AtomicBool::new(false));
  let stop_server_bg = Arc::clone(&stop_server);

  // Run the HTTP/2 peer on its own OS thread so peer allocations never touch the counted thread.
  let server_thread = thread::spawn(move || {
    let limits = Limits::for_server()
      .with_connection_window_size(8 * 1024 * 1024)
      .unwrap()
      .with_initial_window_size(4 * 1024 * 1024)
      .unwrap();
    let mut conn = Connection::<Server>::new(limits);
    conn.start().unwrap();
    let mut tx_buf: VecDeque<u8> = VecDeque::new();
    let mut paths: BTreeMap<StreamId, String> = BTreeMap::new();
    let mut scratch = [0u8; 64 * 1024];

    let drain_tx = |c: &mut Connection<Server>, out: &mut VecDeque<u8>| {
      while let Some(tx) = c.poll_transmit() {
        let b = tx.bytes();
        let len = b.len();
        out.extend(b.iter().copied());
        let _ = c.consume_transmit(len);
      }
    };

    drain_tx(&mut conn, &mut tx_buf);

    while !stop_server_bg.load(Ordering::Relaxed) {
      let mut progressed = false;
      drain_tx(&mut conn, &mut tx_buf);

      // Flush outbound frames into s2c.
      if !tx_buf.is_empty() {
        let mut p = server_pair.lock().unwrap();
        while !tx_buf.is_empty() {
          let (front, _) = tx_buf.as_slices();
          let n = p.s2c.write(front);
          if n == 0 {
            break;
          }
          tx_buf.drain(..n);
          progressed = true;
        }
      }

      // Read inbound frames from c2s.
      let (read_n, closed) = {
        let mut p = server_pair.lock().unwrap();
        let n = p.c2s.read(&mut scratch);
        (n, p.c2s.closed && p.c2s.len == 0)
      };
      if read_n > 0 {
        progressed = true;
        let mut pos = 0usize;
        while pos < read_n {
          let mut to_release: Vec<(StreamId, u32)> = Vec::new();
          let mut to_answer: Vec<StreamId> = Vec::new();
          let res = conn.handle_bytes(&scratch[pos..read_n], |item| match item {
            InboundItem::HeaderField(hf) => {
              if hf.field().name() == b":path"
                && let Ok(s) = std::str::from_utf8(hf.field().value())
              {
                paths.insert(hf.stream_id(), s.to_owned());
              }
            }
            InboundItem::HeadersComplete(hc) => {
              if hc.end_stream() {
                to_answer.push(hc.stream_id());
              }
            }
            InboundItem::Data(d) => {
              let sid = d.stream_id();
              let len = d.payload().len();
              if len > 0 {
                to_release.push((sid, len as u32));
                if paths.get(&sid).map(String::as_str) == Some("/alloc") {
                  server_received_bg.fetch_add(len, Ordering::SeqCst);
                }
              }
              if d.end_stream() {
                to_answer.push(sid);
              }
            }
            _ => {}
          });
          for (sid, len) in to_release {
            if conn.release_data(sid, len) == Err(h2_proto::Error::WouldBlock) {
              drain_tx(&mut conn, &mut tx_buf);
              let _ = conn.release_data(sid, len);
            }
          }
          for sid in to_answer {
            drain_tx(&mut conn, &mut tx_buf);
            let _ = conn.send_response(sid, &StaticHeaders(&[(b":status", b"200")]), true);
            drain_tx(&mut conn, &mut tx_buf);
          }
          let mut evs = 0usize;
          while conn.poll_event().is_some() {
            evs += 1;
          }
          match res {
            Ok(taken) => {
              pos += taken;
              if taken == 0 && evs == 0 {
                break;
              }
            }
            Err(_) => break,
          }
        }
      } else if closed {
        let _ = conn.handle_eof();
        server_pair.lock().unwrap().s2c.closed = true;
        break;
      }

      if !progressed {
        thread::sleep(Duration::from_micros(50));
      }
    }
    server_pair.lock().unwrap().s2c.closed = true;
  });

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .expect("rt");
  let _guard = rt.enter();

  let opts = Options::client().with_timeouts(
    Timeouts::client()
      .with_idle(None)
      .with_write(None)
      .with_response_head(None)
      .with_body(None),
  );
  let stream =
    NetStream::<TokioTcp>::boxed(ClientRingEnd(Arc::clone(&pair)), ConnectInfo::new(None));
  let (conn, mut driver) = ClientConnection::new::<TokioNet>(stream, &opts).expect("new");
  let mut noop_cx = Context::from_waker(Waker::noop());

  // Complete handshake with one warm-up GET.
  {
    let mut warm_get =
      std::pin::pin!(conn.send_request(Request::get("http://sim.test/warm").unwrap()));
    loop {
      let _ = Pin::new(&mut driver).poll(&mut noop_cx);
      if let Poll::Ready(res) = warm_get.as_mut().poll(&mut noop_cx) {
        let resp = res.expect("warm GET");
        assert_eq!(resp.status(), StatusCode::OK);
        break;
      }
      thread::sleep(Duration::from_micros(50));
    }
  }

  {
    let chunk = Bytes::from(vec![0x42u8; CHUNK_LEN]);
    let (mut tx, body) = Body::channel(64 * 1024);
    let mut req = std::pin::pin!(
      conn.send_request(
        Request::post("http://sim.test/alloc")
          .unwrap()
          .with_body(body),
      )
    );
    assert!(req.as_mut().poll(&mut noop_cx).is_pending());
    let _ = Pin::new(&mut driver).poll(&mut noop_cx);

    // Warm up the channel, pulls inbox, outbound batch, and window updates with an initial burst
    // and full rounds until an entire round of `MEASURED_CHUNKS` allocates zero blocks.
    let mut total_chunks = 0usize;
    for _ in 0..WARM_BURST {
      let mut send_fut = std::pin::pin!(tx.send(chunk.clone()));
      loop {
        if let Poll::Ready(res) = send_fut.as_mut().poll(&mut noop_cx) {
          res.expect("warm burst send");
          break;
        }
        let _ = Pin::new(&mut driver).poll(&mut noop_cx);
        thread::yield_now();
      }
    }
    total_chunks += WARM_BURST;
    while server_received.load(Ordering::SeqCst) < total_chunks * CHUNK_LEN {
      let _ = Pin::new(&mut driver).poll(&mut noop_cx);
      thread::sleep(Duration::from_micros(50));
    }
    for _ in 0..4 {
      let _ = Pin::new(&mut driver).poll(&mut noop_cx);
      thread::sleep(Duration::from_micros(50));
    }

    let mut settled = false;
    for _ in 0..MAX_WARM_ROUNDS {
      let (warm_allocs, ()) = common::allocations(|| {
        for _ in 0..MEASURED_CHUNKS {
          let mut send_fut = std::pin::pin!(tx.send(chunk.clone()));
          loop {
            if let Poll::Ready(res) = send_fut.as_mut().poll(&mut noop_cx) {
              res.expect("warm send");
              break;
            }
            let _ = Pin::new(&mut driver).poll(&mut noop_cx);
            thread::yield_now();
          }
          let _ = Pin::new(&mut driver).poll(&mut noop_cx);
        }
      });
      total_chunks += MEASURED_CHUNKS;
      while server_received.load(Ordering::SeqCst) < total_chunks * CHUNK_LEN {
        let _ = Pin::new(&mut driver).poll(&mut noop_cx);
        thread::sleep(Duration::from_micros(50));
      }
      for _ in 0..4 {
        let _ = Pin::new(&mut driver).poll(&mut noop_cx);
        thread::sleep(Duration::from_micros(50));
      }
      if warm_allocs == 0 {
        settled = true;
        break;
      }
    }
    assert!(
      settled,
      "channel warm-up did not reach a zero-allocation round within {MAX_WARM_ROUNDS} rounds"
    );

    // Count allocations across 1,000 chunks pushed through the channel and sent by the driver.
    let (allocs, ()) = common::allocations(|| {
      for _ in 0..MEASURED_CHUNKS {
        let mut send_fut = std::pin::pin!(tx.send(chunk.clone()));
        loop {
          if let Poll::Ready(res) = send_fut.as_mut().poll(&mut noop_cx) {
            res.expect("measured send");
            break;
          }
          let _ = Pin::new(&mut driver).poll(&mut noop_cx);
          thread::yield_now();
        }
        let _ = Pin::new(&mut driver).poll(&mut noop_cx);
      }
    });
    total_chunks += MEASURED_CHUNKS;
    assert_eq!(
      allocs, 0,
      "1,000 chunks through a Body::channel must allocate 0 blocks per chunk, got {allocs}"
    );

    tx.finish(None);
    loop {
      let _ = Pin::new(&mut driver).poll(&mut noop_cx);
      if let Poll::Ready(res) = req.as_mut().poll(&mut noop_cx) {
        let resp = res.expect("alloc POST response");
        assert_eq!(resp.status(), StatusCode::OK);
        break;
      }
      thread::sleep(Duration::from_micros(50));
    }
    assert_eq!(
      server_received.load(Ordering::SeqCst),
      total_chunks * CHUNK_LEN
    );
  }

  conn.shutdown();
  drop(conn);
  loop {
    if let Poll::Ready(res) = Pin::new(&mut driver).poll(&mut noop_cx) {
      assert!(res.is_ok(), "driver ok: {res:?}");
      break;
    }
    thread::sleep(Duration::from_micros(50));
  }
  stop_server.store(true, Ordering::Relaxed);
  server_thread.join().expect("server thread");
}
