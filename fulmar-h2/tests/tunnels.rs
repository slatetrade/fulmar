#![cfg(feature = "tokio")]

//! Integration tests for HTTP/2 tunnels (`CONNECT` and RFC 8441 Extended `CONNECT`) and
//! WebSocket over HTTP/2 (`fulmar-h2`).

mod common;

use fulmar_h2::{
  ClientConnection, KeepAlive, Options, Reason, Scheduling, ServerConnection, Switch,
};
use fulmar_net::NetStream;
use fulmar_proto::{
  Body, BodyLength, ConnectInfo, ErrorKind, Fields, Limits, Method, Request, Response, RetryClass,
  StatusCode, Timeouts,
};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use h2_proto::{H2Error, Limits as CoreLimits, StreamId};
use http_sim::{
  End, Plan,
  h2::{H2Client, H2Server, PeerEvent, ScriptControl},
  link,
};
use proptest::prelude::*;
use std::{
  future::Future,
  io,
  pin::{Pin, pin},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::Duration,
};
use tokio::time::Instant as TokioInstant;

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = agnostic_net::tokio::TcpStream;

#[derive(Clone)]
struct TokioSpawner;

impl common::TaskSpawner for TokioSpawner {
  fn spawn_bg<F: Future<Output = ()> + Send + 'static>(&self, fut: F) {
    tokio::spawn(fut);
  }
}

struct FlagWaker(AtomicBool);

impl FlagWaker {
  fn new() -> (Waker, Arc<Self>) {
    let flag = Arc::new(Self(AtomicBool::new(false)));
    (Waker::from(Arc::clone(&flag)), flag)
  }
}

impl Wake for FlagWaker {
  fn wake(self: Arc<Self>) {
    self.0.store(true, Ordering::SeqCst);
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.0.store(true, Ordering::SeqCst);
  }
}

type FrameLog = Arc<Mutex<Vec<(u32, usize)>>>;
type WakerSlot = Arc<Mutex<Option<Waker>>>;
type FaultEndParts = (FaultEnd, Arc<AtomicBool>, Arc<AtomicBool>, WakerSlot);

/// Wrapper over `End` that records exact HTTP/2 `DATA` frame payload lengths sent on the wire
/// (ignoring the 24-byte client connection preface).
struct WireDataFrameSpy {
  inner: End,
  preface_left: usize,
  buf: Vec<u8>,
  data_frames: FrameLog,
}

impl WireDataFrameSpy {
  fn new(inner: End, is_client: bool) -> (Self, FrameLog) {
    let data_frames = Arc::new(Mutex::new(Vec::new()));
    (
      Self {
        inner,
        preface_left: if is_client { 24 } else { 0 },
        buf: Vec::new(),
        data_frames: Arc::clone(&data_frames),
      },
      data_frames,
    )
  }

  fn observe(&mut self, bytes: &[u8]) {
    let mut slice = bytes;
    if self.preface_left > 0 {
      let skip = self.preface_left.min(slice.len());
      self.preface_left -= skip;
      slice = &slice[skip..];
    }
    if slice.is_empty() {
      return;
    }
    self.buf.extend_from_slice(slice);
    while self.buf.len() >= 9 {
      let len =
        ((self.buf[0] as usize) << 16) | ((self.buf[1] as usize) << 8) | (self.buf[2] as usize);
      if self.buf.len() < 9 + len {
        break;
      }
      let frame_type = self.buf[3];
      let sid =
        u32::from_be_bytes([self.buf[5], self.buf[6], self.buf[7], self.buf[8]]) & 0x7FFF_FFFF;
      if frame_type == 0x00 && len > 0 {
        self.data_frames.lock().unwrap().push((sid, len));
      }
      self.buf.drain(..9 + len);
    }
  }
}

impl AsyncRead for WireDataFrameSpy {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for WireDataFrameSpy {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    match Pin::new(&mut self.inner).poll_write(cx, buf) {
      Poll::Ready(Ok(n)) => {
        self.observe(&buf[..n]);
        Poll::Ready(Ok(n))
      }
      other => other,
    }
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

/// Wrapper over `End` that withholds all inbound reads on the client side (i.e. server's initial
/// `SETTINGS` bytes) until `released` is set, while allowing writes freely.
struct GateReadEnd {
  inner: End,
  released: Arc<AtomicBool>,
  waker: WakerSlot,
}

impl GateReadEnd {
  fn new(inner: End) -> (Self, Arc<AtomicBool>, WakerSlot) {
    let released = Arc::new(AtomicBool::new(false));
    let waker = Arc::new(Mutex::new(None));
    (
      Self {
        inner,
        released: Arc::clone(&released),
        waker: Arc::clone(&waker),
      },
      released,
      waker,
    )
  }
}

impl AsyncRead for GateReadEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    if !self.released.load(Ordering::SeqCst) {
      *self.waker.lock().unwrap() = Some(cx.waker().clone());
      return Poll::Pending;
    }
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for GateReadEnd {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    Pin::new(&mut self.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

/// Wrapper over `End` that can inject a read error or a write error on demand.
struct FaultEnd {
  inner: End,
  fail_read: Arc<AtomicBool>,
  fail_write: Arc<AtomicBool>,
  read_waker: WakerSlot,
}

impl FaultEnd {
  fn new(inner: End) -> FaultEndParts {
    let fail_read = Arc::new(AtomicBool::new(false));
    let fail_write = Arc::new(AtomicBool::new(false));
    let read_waker = Arc::new(Mutex::new(None));
    (
      Self {
        inner,
        fail_read: Arc::clone(&fail_read),
        fail_write: Arc::clone(&fail_write),
        read_waker: Arc::clone(&read_waker),
      },
      fail_read,
      fail_write,
      read_waker,
    )
  }
}

impl AsyncRead for FaultEnd {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    if self.fail_read.load(Ordering::SeqCst) {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
    }
    *self.read_waker.lock().unwrap() = Some(cx.waker().clone());
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl AsyncWrite for FaultEnd {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    if self.fail_write.load(Ordering::SeqCst) {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
    }
    Pin::new(&mut self.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    if self.fail_write.load(Ordering::SeqCst) {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
    }
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Pin::new(&mut self.inner).poll_close(cx)
  }
}

fn step_server(srv: &mut H2Server) {
  let mut cx = Context::from_waker(Waker::noop());
  let mut fut = pin!(srv.run_script(|_, _| ScriptControl::Continue));
  let _ = fut.as_mut().poll(&mut cx);
}

fn step_client(cli: &mut H2Client) {
  let mut cx = Context::from_waker(Waker::noop());
  let mut fut = pin!(cli.run_script(|_, _| ScriptControl::Continue));
  let _ = fut.as_mut().poll(&mut cx);
}

async fn yield_rounds(n: usize) {
  for _ in 0..n {
    tokio::task::yield_now().await;
  }
}

// =========================================================================
// 1. an_echo (+ smol in driver_smol.rs)
// =========================================================================

#[test]
fn an_echo() {
  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();

  // Part A: property cases over `http-sim` with our own client and server (random chunking & both
  // half-close orders).
  {
    let seeds = AtomicU64::new(1);
    let mut runner =
      proptest::test_runner::TestRunner::new(proptest::test_runner::Config::with_cases(8));
    let strategy = (
      1usize..=128 * 1024,
      1usize..=128 * 1024,
      any::<u64>(),
      any::<bool>(),
    );
    runner
      .run(
        &strategy,
        |(c_len, s_len, chunk_seed, client_closes_first)| {
          let link_seed = seeds.fetch_add(1, Ordering::Relaxed);
          rt.block_on(async move {
            let (c_end, s_end) = link(link_seed, Plan::new().with_cuts());
            let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
            let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
            let (conn, driver) =
              ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
            let drv = tokio::spawn(driver);

            let srv_opts = Options::server().with_extended_connect(true);
            let mut server = ServerConnection::<TokioNet>::new(s_stream, &srv_opts).unwrap();
            let srv_task = tokio::spawn(async move {
              let mut handlers = Vec::new();
              while let Some(ex) = server.next_request().await.unwrap() {
                handlers.push(tokio::spawn(async move {
                  let (_req, responder) = ex.into_parts();
                  let tunnel = responder
                    .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
                    .await
                    .unwrap();
                  common::drive_tunnel_duplex(
                    tunnel,
                    2,
                    s_len,
                    1,
                    c_len,
                    chunk_seed ^ 0xFF,
                    !client_closes_first,
                  )
                  .await;
                }));
              }
              for h in handlers {
                h.await.unwrap();
              }
            });

            let req = Request::get("http://sim.test/echo")
              .unwrap()
              .with_upgrade("echo")
              .unwrap();
            let Switch::Switched(head, tunnel) = conn.open_tunnel(req).await.unwrap() else {
              panic!("expected Switched");
            };
            assert_eq!(head.status(), StatusCode::OK);
            common::drive_tunnel_duplex(
              tunnel,
              1,
              c_len,
              2,
              s_len,
              chunk_seed,
              client_closes_first,
            )
            .await;

            conn.shutdown();
            drop(conn);
            drv.await.unwrap().unwrap();
            srv_task.await.unwrap();
          });
          Ok(())
        },
      )
      .unwrap();
  }

  // Part B: bare `H2Server` peer echoing against our `ClientConnection`.
  rt.block_on(async {
    let (c_end, s_end) = link(11, Plan::new());
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let mut bare = H2Server::with_limits(
      s_end,
      CoreLimits::for_server().with_enable_connect_protocol(true),
    );
    let peer_task = tokio::spawn(async move {
      bare
        .run_script(|peer, ev| match ev {
          PeerEvent::Headers { stream_id, .. } => {
            peer.send_response_head(stream_id, 200, &[], false).unwrap();
            ScriptControl::Continue
          }
          PeerEvent::Data {
            stream_id,
            end_stream,
            ..
          } => {
            let chunk = peer.take_stream_data(stream_id);
            peer.push_data(stream_id, chunk, end_stream);
            ScriptControl::Continue
          }
          PeerEvent::StreamEnded(stream_id) => {
            let chunk = peer.take_stream_data(stream_id);
            peer.push_data(stream_id, chunk, true);
            ScriptControl::Continue
          }
          _ => ScriptControl::Continue,
        })
        .await;
    });

    let req = Request::get("http://sim.test/bare-srv")
      .unwrap()
      .with_upgrade("echo")
      .unwrap();
    let Switch::Switched(head, tunnel) = conn.open_tunnel(req).await.unwrap() else {
      panic!("expected Switched");
    };
    assert_eq!(head.status(), StatusCode::OK);
    common::drive_tunnel_duplex(tunnel, 31, 256 * 1024, 31, 256 * 1024, 0x3131, true).await;

    let (head2, tunnel2) = conn
      .connect_to("bare.example:443", Fields::new())
      .await
      .unwrap();
    assert_eq!(head2.status(), StatusCode::OK);
    common::drive_tunnel_duplex(tunnel2, 32, 128 * 1024, 32, 128 * 1024, 0x3232, true).await;

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    peer_task.await.unwrap();
  });

  // Part C: bare `H2Client` peer against our `ServerConnection`.
  rt.block_on(async {
    let (c_end, s_end) = link(12, Plan::new());
    let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server =
      ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
        .unwrap();
    let srv_task = tokio::spawn(async move {
      while let Some(ex) = server.next_request().await.unwrap() {
        tokio::spawn(async move {
          let (_req, responder) = ex.into_parts();
          let mut tunnel = responder
            .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
            .await
            .unwrap();
          let mut buf = vec![0u8; 16 * 1024];
          loop {
            let n = tunnel.read(&mut buf).await.unwrap();
            if n == 0 {
              break;
            }
            tunnel.write_all(&buf[..n]).await.unwrap();
          }
          tunnel.close().await.unwrap();
        });
      }
    });

    let mut bare = H2Client::new(c_end);
    let payload = common::pattern(41, 128 * 1024);
    let expected = payload.clone();
    let mut sent = false;
    let mut got_sid = None;
    bare
      .run_script(|peer, ev| match ev {
        PeerEvent::PeerSettings if !sent => {
          sent = true;
          let sid = peer
            .send_extended_connect("http", "sim.test", "/bare-cli", "echo", &[])
            .unwrap();
          got_sid = Some(sid);
          peer.push_data(sid, payload.clone(), true);
          ScriptControl::Continue
        }
        PeerEvent::StreamEnded(sid) if Some(sid) == got_sid => ScriptControl::FlushAndClose,
        _ => ScriptControl::Continue,
      })
      .await;
    let sid = got_sid.unwrap();
    let st = bare.stream(sid).unwrap();
    assert_eq!(st.status(), Some("200"));
    assert_eq!(st.data, expected);
    assert!(st.end_stream);
    assert!(st.reset_code.is_none());
    srv_task.await.unwrap();
  });

  // Part D: full 10 MB both ways + both half-close orders over loopback TCP.
  rt.block_on(common::run_an_echo_loopback::<TokioNet, _>(TokioSpawner));
}

// =========================================================================
// 2. a_clean_end_stays_clean
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_clean_end_stays_clean() {
  let last_msg = common::pattern(9, 16 * 1024);

  // Client side: 3 peers (ends within 5 s, never ends -> CANCEL after 5 s, window shut -> CANCEL after 30 s).
  for peer_kind in 0..3u8 {
    let (c_end, s_end) = link(100 + u64::from(peer_kind), Plan::new());
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let opts = Options::client()
      .with_max_concurrent_streams(1)
      .with_timeouts(
        Timeouts::client()
          .with_write(Some(Duration::from_secs(30)))
          .with_idle(Some(Duration::from_secs(60))),
      );
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &opts).unwrap();
    let drv = tokio::spawn(driver);

    let server_limits = if peer_kind == 0 {
      CoreLimits::for_server()
        .with_enable_connect_protocol(true)
        .with_initial_window_size(4 * 1024)
        .unwrap()
    } else {
      CoreLimits::for_server().with_enable_connect_protocol(true)
    };
    let mut srv = H2Server::with_limits(s_end, server_limits);
    srv.set_auto_release(false);

    // Open the tunnel.
    let open_task = tokio::spawn({
      let conn = conn.clone();
      async move {
        conn
          .open_tunnel(
            Request::get("http://sim.test/clean")
              .unwrap()
              .with_upgrade("echo")
              .unwrap(),
          )
          .await
      }
    });

    let mut sid = None;
    for _ in 0..40 {
      step_server(&mut srv);
      if sid.is_none() {
        let found = srv
          .streams()
          .iter()
          .find_map(|(&id, st)| st.headers_complete.then_some(id));
        if let Some(id) = found {
          sid = Some(id);
          srv.send_response_head(id, 200, &[], false).unwrap();
        }
      }
      step_server(&mut srv);
      yield_rounds(3).await;
      if open_task.is_finished() {
        break;
      }
    }
    let sid = sid.expect("CONNECT stream must open");
    let Switch::Switched(head, mut tunnel) = open_task.await.unwrap().unwrap() else {
      panic!("expected Switched");
    };
    assert_eq!(head.status(), StatusCode::OK);

    match peer_kind {
      0 => {
        // Peer 1: reads slowly (4 KiB window at a time), gets all of last_msg + END_STREAM, then
        // ends its half within 5 s -> NO reset.
        tunnel.write_all(&last_msg).await.unwrap();
        tunnel.close().await.unwrap();
        drop(tunnel);

        let mut released = 0usize;
        for _ in 0..8 {
          tokio::time::advance(Duration::from_millis(250)).await;
          yield_rounds(5).await;
          step_server(&mut srv);
          let got = srv.stream(sid).map_or(0, |s| s.data.len());
          if got > released {
            let delta = got - released;
            let _ = srv.release_data(sid, delta as u32);
            released = got;
          }
          step_server(&mut srv);
          if srv.stream(sid).is_some_and(|s| s.end_stream) {
            break;
          }
        }

        let st = srv.stream(sid).unwrap();
        assert_eq!(st.data, last_msg);
        assert!(st.end_stream, "peer 1 must receive END_STREAM");
        assert_eq!(st.reset_code, None, "peer 1 must not see RST_STREAM");

        // Peer ends its half at +2 s (< 5 s).
        tokio::time::advance(Duration::from_secs(2)).await;
        yield_rounds(5).await;
        srv.push_data(sid, Vec::new(), true);
        for _ in 0..10 {
          step_server(&mut srv);
          yield_rounds(3).await;
        }
        assert_eq!(
          srv.stream(sid).unwrap().reset_code,
          None,
          "clean end within 5 s must never reset"
        );
      }
      1 => {
        // Peer 2: receives all of last_msg + END_STREAM, never sends END_STREAM -> CANCEL after 5 s.
        tunnel.write_all(&last_msg).await.unwrap();
        tunnel.close().await.unwrap();
        drop(tunnel);

        for _ in 0..15 {
          step_server(&mut srv);
          yield_rounds(4).await;
        }
        let st = srv.stream(sid).unwrap();
        assert_eq!(st.data, last_msg);
        assert!(st.end_stream);
        assert_eq!(st.reset_code, None);

        // After 4 s: still no reset.
        tokio::time::advance(Duration::from_secs(4)).await;
        for _ in 0..10 {
          yield_rounds(3).await;
          step_server(&mut srv);
        }
        assert_eq!(
          srv.stream(sid).unwrap().reset_code,
          None,
          "must wait full 5 s before CANCEL"
        );

        // After 6 s total: CANCEL arrives.
        tokio::time::advance(Duration::from_secs(2)).await;
        for _ in 0..15 {
          yield_rounds(3).await;
          step_server(&mut srv);
        }
        assert_eq!(
          srv.stream(sid).unwrap().reset_code,
          Some(H2Error::Cancel),
          "peer 2 must receive CANCEL after 5 s"
        );
      }
      _ => {
        // Peer 3: stream window stays shut -> CANCEL after 30 s.
        // Fill peer's initial 65,535-byte stream window completely, then write 8 KiB more.
        let fill = vec![0x5Au8; 65_535];
        tunnel.write_all(&fill).await.unwrap();
        tunnel.flush().await.unwrap();
        for _ in 0..20 {
          yield_rounds(3).await;
          step_server(&mut srv);
        }
        assert_eq!(srv.stream(sid).unwrap().data.len(), 65_535);

        let blocked_tail = vec![0x7Bu8; 8 * 1024];
        tunnel.write_all(&blocked_tail).await.unwrap();
        tunnel.close().await.unwrap();
        drop(tunnel);

        // Drive the Released(Closed) command so the 30 s write clock starts.
        for _ in 0..10 {
          yield_rounds(3).await;
          step_server(&mut srv);
        }

        // At +29 s: still no reset (write clock is 30 s).
        tokio::time::advance(Duration::from_secs(29)).await;
        for _ in 0..10 {
          yield_rounds(3).await;
          step_server(&mut srv);
        }
        assert_eq!(
          srv.stream(sid).unwrap().reset_code,
          None,
          "must wait full 30 s write timeout"
        );

        // At +31 s total: CANCEL arrives.
        tokio::time::advance(Duration::from_secs(2)).await;
        for _ in 0..15 {
          yield_rounds(3).await;
          step_server(&mut srv);
        }
        assert_eq!(
          srv.stream(sid).unwrap().reset_code,
          Some(H2Error::Cancel),
          "peer 3 must receive CANCEL after 30 s"
        );
      }
    }

    // Slot must be free afterwards (`max_concurrent_streams == 1` allows a new request right away!).
    assert_eq!(
      conn.stats().open(),
      0,
      "slot must be free after peer {peer_kind}"
    );
    let check_task = tokio::spawn({
      let conn = conn.clone();
      async move {
        conn
          .send_request(Request::get("http://sim.test/slot-free").unwrap())
          .await
      }
    });
    for _ in 0..25 {
      yield_rounds(3).await;
      step_server(&mut srv);
      let sids: Vec<StreamId> = srv
        .streams()
        .iter()
        .filter(|(id, st)| **id != sid && st.headers_complete)
        .map(|(id, _)| *id)
        .collect();
      for id in sids {
        let _ = srv.send_response(id, 200, &[], b"ok".to_vec(), None);
      }
      step_server(&mut srv);
      if check_task.is_finished() {
        break;
      }
    }
    let resp = check_task
      .await
      .unwrap()
      .expect("slot must accept next request");
    assert_eq!(resp.head().status(), StatusCode::OK);
    assert_eq!(conn.stats().open(), 0);

    // Connection becomes idle after 60 s, sends GOAWAY + FIN, and closes cleanly once the peer
    // closes its half while `conn` is still held.
    tokio::time::advance(Duration::from_secs(61)).await;
    for _ in 0..20 {
      yield_rounds(3).await;
      step_server(&mut srv);
      if !srv.goaways().is_empty() {
        break;
      }
    }
    assert!(
      !srv.goaways().is_empty(),
      "connection must send idle GOAWAY after peer {peer_kind}"
    );
    let _ = srv.close().await;
    drop(srv);
    for _ in 0..20 {
      yield_rounds(3).await;
      if drv.is_finished() {
        break;
      }
    }
    assert!(
      drv.is_finished(),
      "connection must become idle and close after peer {peer_kind}"
    );
    drv.await.unwrap().unwrap();
    drop(conn);
  }
}

// =========================================================================
// 3. a_drop_is_a_reset
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_drop_is_a_reset() {
  // Against bare H2Server with window shut and 64 KiB waiting in OutboundCell.
  {
    let (c_end, s_end) = link(201, Plan::new());
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let mut srv = H2Server::with_limits(
      s_end,
      CoreLimits::for_server().with_enable_connect_protocol(true),
    );
    srv.set_auto_release(false);

    let open_task = tokio::spawn({
      let conn = conn.clone();
      async move {
        conn
          .open_tunnel(
            Request::get("http://sim.test/drop")
              .unwrap()
              .with_upgrade("echo")
              .unwrap(),
          )
          .await
      }
    });
    let mut sid = None;
    for _ in 0..30 {
      step_server(&mut srv);
      if sid.is_none() {
        let found = srv
          .streams()
          .iter()
          .find_map(|(&id, st)| st.headers_complete.then_some(id));
        if let Some(id) = found {
          sid = Some(id);
          srv.send_response_head(id, 200, &[], false).unwrap();
        }
      }
      step_server(&mut srv);
      yield_rounds(3).await;
      if open_task.is_finished() {
        break;
      }
    }
    let sid = sid.unwrap();
    let Switch::Switched(_, mut tunnel) = open_task.await.unwrap().unwrap() else {
      panic!("expected Switched");
    };

    // Saturate peer window (65,535) + engine high-water (32 KiB) so the next 64 KiB sits in OutboundCell.
    tunnel
      .write_all(&vec![0x11; 65_535 + 40 * 1024])
      .await
      .unwrap();
    tunnel.flush().await.unwrap();
    for _ in 0..15 {
      yield_rounds(3).await;
      step_server(&mut srv);
    }
    // Now fill 64 KiB into OutboundCell without calling `poll_close`, then drop!
    tunnel.write_all(&vec![0x22; 64 * 1024]).await.unwrap();
    drop(tunnel);

    for _ in 0..20 {
      yield_rounds(3).await;
      step_server(&mut srv);
    }
    let st = srv.stream(sid).unwrap();
    assert_eq!(st.reset_code, Some(H2Error::Cancel));
    assert!(
      !st.end_stream,
      "drop before poll_close must not send END_STREAM"
    );

    conn.shutdown();
    drop(conn);
    for _ in 0..20 {
      yield_rounds(3).await;
      step_server(&mut srv);
    }
    drv.await.unwrap().unwrap();
  }

  // Against our own ServerConnection: dropping client tunnel before poll_close causes server read
  // to fail with ConnectionReset.
  {
    let (c_end, s_end) = link(202, Plan::new());
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);
    let mut server =
      ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
        .unwrap();

    let (read_err_tx, read_err_rx) = tokio::sync::oneshot::channel::<io::ErrorKind>();
    let srv_task = tokio::spawn(async move {
      let ex = server.next_request().await.unwrap().unwrap();
      let (_req, responder) = ex.into_parts();
      let mut srv_tunnel = responder
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .unwrap();
      let handler = tokio::spawn(async move {
        let mut buf = [0u8; 64 * 1024];
        loop {
          match srv_tunnel.read(&mut buf).await {
            Ok(0) => panic!("expected ConnectionReset, got clean EOF"),
            Ok(_) => {}
            Err(err) => {
              let _ = read_err_tx.send(err.kind());
              break;
            }
          }
        }
      });
      while server.next_request().await.unwrap().is_some() {}
      handler.await.unwrap();
    });

    let Switch::Switched(_, mut cli_tunnel) = conn
      .open_tunnel(
        Request::get("http://sim.test/drop-srv")
          .unwrap()
          .with_upgrade("echo")
          .unwrap(),
      )
      .await
      .unwrap()
    else {
      panic!("expected Switched");
    };
    cli_tunnel.write_all(&vec![0x33; 64 * 1024]).await.unwrap();
    drop(cli_tunnel);

    let err_kind = read_err_rx.await.unwrap();
    assert_eq!(err_kind, io::ErrorKind::ConnectionReset);

    // Explicit `Tunnel::reset(reason)` also sends RST_STREAM with the requested reason.
    let (c_end3, s_end3) = link(203, Plan::new());
    let c_stream3 = NetStream::<TokioTcp>::boxed(c_end3, ConnectInfo::new(None));
    let (conn3, driver3) =
      ClientConnection::new::<TokioNet>(c_stream3, &Options::client()).unwrap();
    let drv3 = tokio::spawn(driver3);
    let mut srv3 = H2Server::with_limits(
      s_end3,
      CoreLimits::for_server().with_enable_connect_protocol(true),
    );
    let (sid3, mut tun3) = open_sim_tunnel(&mut srv3, &conn3, "/explicit-reset").await;
    tun3.write_all(&[0x55; 1024]).await.unwrap();
    tun3.reset(Reason::RefusedStream);
    for _ in 0..20 {
      yield_rounds(3).await;
      step_server(&mut srv3);
    }
    assert_eq!(
      srv3.stream(sid3).unwrap().reset_code,
      Some(H2Error::RefusedStream)
    );
    conn3.shutdown();
    drop(conn3);
    for _ in 0..15 {
      yield_rounds(3).await;
      step_server(&mut srv3);
    }
    drv3.await.unwrap().unwrap();

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();
  }
}

async fn open_sim_tunnel(
  srv: &mut H2Server,
  conn: &ClientConnection,
  path: &str,
) -> (StreamId, fulmar_h2::Tunnel) {
  let req = Request::get(&format!("http://sim.test{path}"))
    .unwrap()
    .with_upgrade("echo")
    .unwrap();
  let task = tokio::spawn({
    let conn = conn.clone();
    async move { conn.open_tunnel(req).await }
  });
  let mut sid = None;
  for _ in 0..30 {
    step_server(srv);
    if sid.is_none() {
      let found = srv
        .streams()
        .iter()
        .find_map(|(&id, st)| (st.headers_complete && st.path() == Some(path)).then_some(id));
      if let Some(id) = found {
        sid = Some(id);
        srv.send_response_head(id, 200, &[], false).unwrap();
      }
    }
    step_server(srv);
    yield_rounds(3).await;
    if task.is_finished() {
      break;
    }
  }
  let Switch::Switched(_, tun) = task.await.unwrap().unwrap() else {
    panic!("expected Switched");
  };
  (sid.unwrap(), tun)
}

// =========================================================================
// 4. everybody_is_answered
// =========================================================================

#[tokio::test(start_paused = true)]
async fn everybody_is_answered() {
  #[derive(Clone, Copy, Debug)]
  enum ExitMode {
    TransportEof,
    TransportReadErr,
    TransportWriteErr,
    PeerReset,
    PeerGoAwayThenEof,
    DrainTimeout,
    DriverDropped,
  }

  for (idx, mode) in [
    ExitMode::TransportEof,
    ExitMode::TransportReadErr,
    ExitMode::TransportWriteErr,
    ExitMode::PeerReset,
    ExitMode::PeerGoAwayThenEof,
    ExitMode::DrainTimeout,
    ExitMode::DriverDropped,
  ]
  .into_iter()
  .enumerate()
  {
    let (c_end, s_end) = link(300 + idx as u64, Plan::new());
    let (fault_end, fail_read, fail_write, read_waker) = FaultEnd::new(c_end);
    let c_stream = NetStream::<TokioTcp>::boxed(fault_end, ConnectInfo::new(None));
    let opts = Options::client().with_timeouts(
      Timeouts::client()
        .with_drain(Some(Duration::from_secs(2)))
        .with_write(Some(Duration::from_secs(30))),
    );
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &opts).unwrap();
    let drv = tokio::spawn(driver);

    let mut srv = H2Server::with_limits(
      s_end,
      CoreLimits::for_server().with_enable_connect_protocol(true),
    );
    srv.set_auto_release(false);

    // Tunnel 1: reading.
    let (_sid_read, mut tun_read) = open_sim_tunnel(&mut srv, &conn, "/reading").await;
    let read_task = tokio::spawn(async move {
      let mut buf = [0u8; 64];
      tun_read.read(&mut buf).await
    });

    // Tunnel 2: waiting for room in poll_write (fill 65,535 stream window + 40 KiB engine + 64 KiB OutboundCell).
    let (_sid_write, mut tun_write) = open_sim_tunnel(&mut srv, &conn, "/writing").await;
    tun_write
      .write_all(&vec![0xAA; 65_535 + 40 * 1024])
      .await
      .unwrap();
    tun_write.flush().await.unwrap();
    for _ in 0..20 {
      yield_rounds(3).await;
      step_server(&mut srv);
    }
    tun_write.write_all(&vec![0xBB; 64 * 1024]).await.unwrap();
    let write_task = tokio::spawn(async move { tun_write.write(&[0xCC]).await });

    // Tunnel 3: dropped after poll_close (draining while window is shut).
    let (_sid_closed, mut tun_closed) = open_sim_tunnel(&mut srv, &conn, "/closed").await;
    tun_closed.write_all(b"bye").await.unwrap();
    tun_closed.close().await.unwrap();
    drop(tun_closed);

    // Tunnel 4a & 4b: head awaited (`open_tunnel` and `connect_to`), server never answers them.
    let head_ext_task = tokio::spawn({
      let conn = conn.clone();
      async move {
        conn
          .open_tunnel(
            Request::get("http://sim.test/await-head")
              .unwrap()
              .with_upgrade("echo")
              .unwrap(),
          )
          .await
      }
    });
    let head_plain_task = tokio::spawn({
      let conn = conn.clone();
      async move { conn.connect_to("wait.example:443", Fields::new()).await }
    });

    // Let all 4 tasks park cleanly.
    for _ in 0..15 {
      yield_rounds(3).await;
      step_server(&mut srv);
    }
    assert!(!read_task.is_finished(), "{mode:?}: read must be sleeping");
    assert!(
      !write_task.is_finished(),
      "{mode:?}: write must be sleeping"
    );
    assert!(
      !head_ext_task.is_finished(),
      "{mode:?}: open_tunnel must be sleeping"
    );
    assert!(
      !head_plain_task.is_finished(),
      "{mode:?}: connect_to must be sleeping"
    );

    // Trigger exit mode.
    match mode {
      ExitMode::TransportEof => {
        let _ = srv.close().await;
        drop(srv);
      }
      ExitMode::TransportReadErr => {
        fail_read.store(true, Ordering::SeqCst);
        if let Some(w) = read_waker.lock().unwrap().take() {
          w.wake();
        }
      }
      ExitMode::TransportWriteErr => {
        fail_write.store(true, Ordering::SeqCst);
        conn.shutdown();
      }
      ExitMode::PeerReset => {
        let ids: Vec<StreamId> = srv.streams().keys().copied().collect();
        for id in ids {
          let _ = srv.reset_stream(id, H2Error::Cancel);
        }
        for _ in 0..15 {
          step_server(&mut srv);
          yield_rounds(3).await;
        }
        conn.shutdown();
      }
      ExitMode::PeerGoAwayThenEof => {
        srv.send_goaway(H2Error::ProtocolError, b"bye").unwrap();
        for _ in 0..10 {
          step_server(&mut srv);
          yield_rounds(3).await;
        }
        let _ = srv.close().await;
        drop(srv);
      }
      ExitMode::DrainTimeout => {
        conn.shutdown();
        for _ in 0..5 {
          yield_rounds(3).await;
          step_server(&mut srv);
        }
        tokio::time::advance(Duration::from_secs(3)).await;
      }
      ExitMode::DriverDropped => {
        drv.abort();
      }
    }

    // Drive until all sleepers resolve.
    for _ in 0..30 {
      yield_rounds(3).await;
      if read_task.is_finished()
        && write_task.is_finished()
        && head_ext_task.is_finished()
        && head_plain_task.is_finished()
      {
        break;
      }
    }

    let Err(r_err) = read_task.await.unwrap() else {
      panic!("{mode:?}: reader must fail");
    };
    assert_eq!(r_err.kind(), io::ErrorKind::ConnectionReset);

    let Err(w_err) = write_task.await.unwrap() else {
      panic!("{mode:?}: blocked writer must fail");
    };
    assert_eq!(w_err.kind(), io::ErrorKind::ConnectionReset);

    assert!(
      head_ext_task.await.unwrap().is_err(),
      "{mode:?}: awaited open_tunnel must fail"
    );
    assert!(
      head_plain_task.await.unwrap().is_err(),
      "{mode:?}: awaited connect_to must fail"
    );

    drop(conn);
    if !matches!(mode, ExitMode::DriverDropped) {
      let _ = drv.await;
    }
  }
}

// =========================================================================
// 5. flush_and_close_are_ready_at_once
// =========================================================================

#[tokio::test(start_paused = true)]
async fn flush_and_close_are_ready_at_once() {
  let (c_end, s_end) = link(401, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  let mut srv = H2Server::with_limits(
    s_end,
    CoreLimits::for_server().with_enable_connect_protocol(true),
  );
  let open_task = tokio::spawn({
    let conn = conn.clone();
    async move {
      conn
        .open_tunnel(
          Request::get("http://sim.test/ready")
            .unwrap()
            .with_upgrade("echo")
            .unwrap(),
        )
        .await
    }
  });
  for _ in 0..30 {
    step_server(&mut srv);
    let ids: Vec<StreamId> = srv
      .streams()
      .iter()
      .filter(|(_, st)| st.headers_complete)
      .map(|(id, _)| *id)
      .collect();
    for id in ids {
      let _ = srv.send_response_head(id, 200, &[], false);
    }
    step_server(&mut srv);
    yield_rounds(3).await;
    if open_task.is_finished() {
      break;
    }
  }
  let Switch::Switched(_, mut tunnel) = open_task.await.unwrap().unwrap() else {
    panic!("expected Switched");
  };

  // Peer stops reading completely.
  srv.set_stop_reading(true);
  tunnel.write_all(&[0x77; 1024]).await.unwrap();

  let mut cx = Context::from_waker(Waker::noop());
  assert!(matches!(
    Pin::new(&mut tunnel).poll_flush(&mut cx),
    Poll::Ready(Ok(()))
  ));
  assert!(matches!(
    Pin::new(&mut tunnel).poll_close(&mut cx),
    Poll::Ready(Ok(()))
  ));
  assert!(matches!(
    Pin::new(&mut tunnel).poll_close(&mut cx),
    Poll::Ready(Ok(()))
  ));

  drop(tunnel);
  conn.shutdown();
  drop(conn);
  drv.abort();
}

// =========================================================================
// 6. writes_are_joined
// =========================================================================

#[tokio::test(start_paused = true)]
async fn writes_are_joined() {
  let (c_end, s_end) = link(501, Plan::new());
  let (spy_end, data_frames) = WireDataFrameSpy::new(c_end, true);
  let c_stream = NetStream::<TokioTcp>::boxed(spy_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  let mut srv = H2Server::with_limits(
    s_end,
    CoreLimits::for_server().with_enable_connect_protocol(true),
  );
  let open_task = tokio::spawn({
    let conn = conn.clone();
    async move {
      conn
        .open_tunnel(
          Request::get("http://sim.test/batch")
            .unwrap()
            .with_upgrade("echo")
            .unwrap(),
        )
        .await
    }
  });
  let mut sid = None;
  for _ in 0..30 {
    step_server(&mut srv);
    if sid.is_none() {
      let found = srv
        .streams()
        .iter()
        .find_map(|(&id, st)| st.headers_complete.then_some(id));
      if let Some(id) = found {
        sid = Some(id);
        srv.send_response_head(id, 200, &[], false).unwrap();
      }
    }
    step_server(&mut srv);
    yield_rounds(3).await;
    if open_task.is_finished() {
      break;
    }
  }
  let sid = sid.unwrap();
  let Switch::Switched(_, mut tunnel) = open_task.await.unwrap().unwrap() else {
    panic!("expected Switched");
  };

  // Part 1: 1,000 writes of 10 octets -> 0 DATA frames before flush, then 1 DATA frame of 10,000 octets after flush.
  for _ in 0..1_000 {
    tunnel.write_all(&[0x33; 10]).await.unwrap();
  }
  yield_rounds(10).await;
  step_server(&mut srv);
  assert!(
    data_frames.lock().unwrap().is_empty(),
    "writes below 16 KiB without flush must not emit DATA frames"
  );

  tunnel.flush().await.unwrap();
  for _ in 0..15 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  {
    let frames = data_frames.lock().unwrap();
    assert_eq!(
      frames.as_slice(),
      &[(sid.get(), 10_000)],
      "1,000 x 10B + flush must produce exactly one 10,000-byte DATA frame"
    );
  }
  assert_eq!(srv.stream(sid).unwrap().data.len(), 10_000);

  // Part 2: without a flush, sends automatically at 16,384 octets.
  data_frames.lock().unwrap().clear();
  tunnel.write_all(&vec![0x44; 16_383]).await.unwrap();
  yield_rounds(10).await;
  step_server(&mut srv);
  assert!(
    data_frames.lock().unwrap().is_empty(),
    "16,383 octets without flush must still wait"
  );

  tunnel.write_all(&[0x44]).await.unwrap();
  for _ in 0..15 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  {
    let frames = data_frames.lock().unwrap();
    assert_eq!(
      frames.as_slice(),
      &[(sid.get(), 16_384)],
      "16,384th octet without flush must emit one 16,384-byte DATA frame"
    );
  }

  tunnel.close().await.unwrap();
  drop(tunnel);
  conn.shutdown();
  drop(conn);
  for _ in 0..15 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  drv.await.unwrap().unwrap();
}

// =========================================================================
// 7. a_full_tunnel_waits
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_full_tunnel_waits() {
  let (c_end, s_end) = link(601, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  let mut srv = H2Server::with_limits(
    s_end,
    CoreLimits::for_server().with_enable_connect_protocol(true),
  );
  srv.set_auto_release(false);

  let open_task = tokio::spawn({
    let conn = conn.clone();
    async move {
      conn
        .open_tunnel(
          Request::get("http://sim.test/full")
            .unwrap()
            .with_upgrade("echo")
            .unwrap(),
        )
        .await
    }
  });
  let mut sid = None;
  for _ in 0..30 {
    step_server(&mut srv);
    if sid.is_none() {
      let found = srv
        .streams()
        .iter()
        .find_map(|(&id, st)| st.headers_complete.then_some(id));
      if let Some(id) = found {
        sid = Some(id);
        srv.send_response_head(id, 200, &[], false).unwrap();
      }
    }
    step_server(&mut srv);
    yield_rounds(3).await;
    if open_task.is_finished() {
      break;
    }
  }
  let sid = sid.unwrap();
  let Switch::Switched(_, mut tunnel) = open_task.await.unwrap().unwrap() else {
    panic!("expected Switched");
  };

  // Exhaust peer's 65,535-byte stream window + fill engine queue >= 32 KiB so stream is not hungry.
  let prefill = 65_535 + 40 * 1024;
  tunnel.write_all(&vec![0x10; prefill]).await.unwrap();
  tunnel.flush().await.unwrap();
  for _ in 0..20 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  assert_eq!(srv.stream(sid).unwrap().data.len(), 65_535);

  // Fill OutboundCell to exactly 65,536 octets.
  tunnel.write_all(&vec![0x20; 65_536]).await.unwrap();

  // The 65,537th octet must return Pending and park its waker.
  let (waker, woken) = FlagWaker::new();
  let mut cx = Context::from_waker(&waker);
  assert!(
    Pin::new(&mut tunnel)
      .poll_write(&mut cx, &[0xEE])
      .is_pending()
  );
  assert!(!woken.0.load(Ordering::SeqCst));

  // Open peer's window so engine drains and becomes hungry -> wakes writer!
  srv.set_auto_release(true);
  srv.release_data(sid, 65_535).unwrap();
  for _ in 0..30 {
    step_server(&mut srv);
    yield_rounds(3).await;
    if woken.0.load(Ordering::SeqCst) {
      break;
    }
  }
  assert!(
    woken.0.load(Ordering::SeqCst),
    "owner taking from OutboundCell must wake waiting writer"
  );

  assert!(matches!(
    Pin::new(&mut tunnel).poll_write(&mut cx, &[0xEE]),
    Poll::Ready(Ok(1))
  ));
  tunnel.close().await.unwrap();

  for _ in 0..40 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if srv.stream(sid).unwrap().end_stream {
      break;
    }
  }
  let st = srv.stream(sid).unwrap();
  assert_eq!(st.data.len(), prefill + 65_536 + 1);
  assert_eq!(st.data.last(), Some(&0xEE));
  assert!(st.end_stream);

  srv.push_data(sid, Vec::new(), true);
  drop(tunnel);
  conn.shutdown();
  drop(conn);
  for _ in 0..20 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  drv.await.unwrap().unwrap();
}

// =========================================================================
// 8. it_does_not_count_as_a_body
// =========================================================================

#[tokio::test(start_paused = true)]
async fn it_does_not_count_as_a_body() {
  let (c_end, s_end) = link(701, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));

  let ka = KeepAlive::new(Duration::from_secs(30)).with_timeout(Duration::from_secs(10));
  let cli_opts = Options::client().with_keep_alive(Some(ka)).with_timeouts(
    Timeouts::client()
      .with_body(Some(Duration::from_secs(5)))
      .with_write(Some(Duration::from_secs(5)))
      .with_response_head(Some(Duration::from_secs(5))),
  );
  let srv_opts = Options::server()
    .with_extended_connect(true)
    .with_keep_alive(Some(ka))
    .with_limits(Limits::server().with_max_body_bytes(Some(1024 * 1024)))
    .with_timeouts(
      Timeouts::server()
        .with_body(Some(Duration::from_secs(5)))
        .with_write(Some(Duration::from_secs(5))),
    );

  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &cli_opts).unwrap();
  let drv = tokio::spawn(driver);
  let mut server = ServerConnection::<TokioNet>::new(s_stream, &srv_opts).unwrap();

  let (srv_got_tx, srv_got_rx) = tokio::sync::oneshot::channel::<usize>();
  let srv_task = tokio::spawn(async move {
    let ex = server.next_request().await.unwrap().unwrap();
    let (_req, responder) = ex.into_parts();
    let mut tun = responder
      .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
      .await
      .unwrap();
    let handler = tokio::spawn(async move {
      let mut ver = common::ByteStream::new(777);
      let mut buf = vec![0u8; 64 * 1024];
      let mut total = 0usize;
      loop {
        let n = tun.read(&mut buf).await.unwrap();
        if n == 0 {
          break;
        }
        ver.verify(&buf[..n]);
        total += n;
      }
      tun.write_all(b"done").await.unwrap();
      tun.close().await.unwrap();
      let _ = srv_got_tx.send(total);
    });
    while server.next_request().await.unwrap().is_some() {}
    handler.await.unwrap();
  });

  // Open with a 5 s `total` timeout; it must stop once switched.
  let req = Request::get("http://sim.test/long")
    .unwrap()
    .with_upgrade("stream")
    .unwrap()
    .with_total_timeout(Duration::from_secs(5));
  let Switch::Switched(_, mut tun) = conn.open_tunnel(req).await.unwrap() else {
    panic!("expected Switched");
  };

  // Stay completely silent for 2 hours (in 5 s steps so keepalive PINGs with 10 s timeout always
  // finish their round-trip before the clock advances past the timeout).
  for _ in 0..(2 * 60 * 12) {
    tokio::time::advance(Duration::from_secs(5)).await;
    yield_rounds(6).await;
  }

  // Send 10 MB into the server whose `max_body_bytes` is 1 MiB.
  let total_bytes = 10 * 1024 * 1024;
  let mut stream_gen = common::ByteStream::new(777);
  let mut chunk = vec![0u8; 64 * 1024];
  let mut sent = 0usize;
  while sent < total_bytes {
    let n = (total_bytes - sent).min(chunk.len());
    stream_gen.fill(&mut chunk[..n]);
    tun.write_all(&chunk[..n]).await.unwrap();
    sent += n;
  }
  tun.close().await.unwrap();

  let mut reply = Vec::new();
  tun.read_to_end(&mut reply).await.unwrap();
  assert_eq!(reply, b"done");
  assert_eq!(srv_got_rx.await.unwrap(), total_bytes);

  conn.shutdown();
  drop(conn);
  drv.await.unwrap().unwrap();
  srv_task.await.unwrap();
}

// =========================================================================
// 9. early_octets
// =========================================================================

#[tokio::test(start_paused = true)]
async fn early_octets() {
  let (c_end, s_end) = link(801, Plan::new());
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server =
    ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
      .unwrap();

  let mut cli = H2Client::new(c_end);

  // Handshake SETTINGS first so H2Client can send Extended CONNECT.
  let mut cx = Context::from_waker(Waker::noop());
  for _ in 0..10 {
    step_client(&mut cli);
    let _ = server.poll_next_request(&mut cx);
    step_client(&mut cli);
  }

  // Client sends Extended CONNECT + early DATA BEFORE server answers 200.
  let sid1 = cli
    .send_extended_connect("http", "sim.test", "/early1", "echo", &[])
    .unwrap();
  cli.push_data(sid1, b"early-ext-payload".to_vec(), false);

  // Client sends plain CONNECT + early DATA + END_STREAM BEFORE server answers 200.
  let sid2 = cli.send_connect("proxy.example:443", &[]).unwrap();
  cli.push_data(sid2, b"early-plain-eof".to_vec(), true);

  let mut exchanges = Vec::new();
  for _ in 0..20 {
    step_client(&mut cli);
    while let Poll::Ready(Ok(Some(ex))) = server.poll_next_request(&mut cx) {
      exchanges.push(ex);
    }
    step_client(&mut cli);
  }
  assert_eq!(exchanges.len(), 2);

  // Both requests must present an empty body to the application before `upgrade`.
  for ex in &exchanges {
    assert_eq!(ex.request().head().method(), &Method::CONNECT);
    assert!(ex.request().body().is_end());
  }

  // Pump one more round so early DATA frames are definitely sitting inside the server ports.
  step_client(&mut cli);
  let _ = server.poll_next_request(&mut cx);

  let srv_task = tokio::spawn(async move {
    let (_req1, resp1) = exchanges.remove(0).into_parts();
    let (_req2, resp2) = exchanges.remove(0).into_parts();

    let h1 = tokio::spawn(async move {
      let mut tun = resp1
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .unwrap();
      let mut got = [0u8; 17];
      tun.read_exact(&mut got).await.unwrap();
      assert_eq!(&got, b"early-ext-payload");
      tun.write_all(b"got-early-1").await.unwrap();
      tun.close().await.unwrap();
      let mut eof = [0u8; 8];
      assert_eq!(tun.read(&mut eof).await.unwrap(), 0);
    });

    let h2 = tokio::spawn(async move {
      let mut tun = resp2
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .unwrap();
      let mut got = Vec::new();
      tun.read_to_end(&mut got).await.unwrap();
      assert_eq!(&got, b"early-plain-eof");
      tun.write_all(b"got-early-2").await.unwrap();
      tun.close().await.unwrap();
    });

    while server.next_request().await.unwrap().is_some() {}
    h1.await.unwrap();
    h2.await.unwrap();
  });

  // Drive bare client until both replies finish.
  let mut ended1 = false;
  let mut ended2 = false;
  let mut sent_end1 = false;
  cli
    .run_script(|peer, ev| match ev {
      PeerEvent::Data { stream_id, .. } if stream_id == sid1 && !sent_end1 => {
        if peer.stream(sid1).unwrap().data == b"got-early-1" {
          sent_end1 = true;
          peer.push_data(sid1, Vec::new(), true);
        }
        ScriptControl::Continue
      }
      PeerEvent::StreamEnded(id) => {
        if id == sid1 {
          ended1 = true;
        }
        if id == sid2 {
          ended2 = true;
        }
        if ended1 && ended2 {
          ScriptControl::FlushAndClose
        } else {
          ScriptControl::Continue
        }
      }
      _ => ScriptControl::Continue,
    })
    .await;

  assert_eq!(cli.stream(sid1).unwrap().data, b"got-early-1");
  assert_eq!(cli.stream(sid2).unwrap().data, b"got-early-2");
  srv_task.await.unwrap();
}

// =========================================================================
// 10. a_server_without_the_setting
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_server_without_the_setting() {
  let (c_end, s_end) = link(901, Plan::new());
  let (gated_end, release_settings, gate_waker) = GateReadEnd::new(c_end);
  let c_stream = NetStream::<TokioTcp>::boxed(gated_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  // Bare server WITHOUT SETTINGS_ENABLE_CONNECT_PROTOCOL.
  let mut srv = H2Server::with_limits(s_end, CoreLimits::for_server());

  // Queue an Extended CONNECT BEFORE peer SETTINGS have arrived.
  let ext_req = Request::get("http://sim.test/ws")
    .unwrap()
    .with_upgrade("websocket")
    .unwrap();
  let ext_task = tokio::spawn({
    let conn = conn.clone();
    async move { conn.open_tunnel(ext_req).await }
  });
  yield_rounds(5).await;
  step_server(&mut srv);

  // Extended CONNECT must wait for peer SETTINGS, and peer must have seen NOTHING.
  assert!(
    !ext_task.is_finished(),
    "open_tunnel must wait for SETTINGS"
  );
  assert!(
    srv.streams().is_empty(),
    "peer must not see CONNECT before SETTINGS"
  );

  // A regular request queued behind it must NOT be held up by the waiting CONNECT!
  let get_task = tokio::spawn({
    let conn = conn.clone();
    async move {
      conn
        .send_request(Request::get("http://sim.test/behind").unwrap())
        .await
    }
  });
  for _ in 0..15 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  assert_eq!(
    srv.streams().len(),
    1,
    "regular GET behind CONNECT must open without waiting for SETTINGS"
  );
  let (&get_sid, get_st) = srv.streams().iter().next().unwrap();
  assert_eq!(get_st.method(), Some("GET"));
  assert_eq!(get_st.path(), Some("/behind"));
  srv
    .send_response(get_sid, 200, &[], b"went-ahead".to_vec(), None)
    .unwrap();
  step_server(&mut srv);

  // Release server bytes (initial SETTINGS without ENABLE_CONNECT_PROTOCOL + the 200 for GET).
  release_settings.store(true, Ordering::SeqCst);
  if let Some(w) = gate_waker.lock().unwrap().take() {
    w.wake();
  }

  for _ in 0..20 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if get_task.is_finished() && ext_task.is_finished() {
      break;
    }
  }

  let get_resp = get_task.await.unwrap().expect("GET must succeed");
  assert_eq!(get_resp.head().status(), StatusCode::OK);
  let get_body = get_resp.into_body().collect(1024).await.unwrap();
  assert_eq!(get_body, b"went-ahead");

  let err = match ext_task.await.unwrap() {
    Ok(_) => panic!("expected InvalidMessage"),
    Err(err) => err,
  };
  assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
  assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
  let (_, returned_req) = err.into_parts();
  let returned_req = returned_req.expect("original Request must come back");
  assert_eq!(returned_req.head().method(), &Method::GET);
  assert_eq!(returned_req.head().protocol(), Some("websocket"));

  // Peer must STILL have seen only the GET stream, never the CONNECT.
  assert_eq!(srv.streams().len(), 1);

  conn.shutdown();
  drop(conn);
  for _ in 0..15 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  drv.await.unwrap().unwrap();
}

// =========================================================================
// 11. a_refusal_keeps_its_body
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_refusal_keeps_its_body() {
  let (c_end, s_end) = link(1001, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);
  let mut server =
    ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
      .unwrap();

  let small_json = br#"{"error":"forbidden","code":403}"#.to_vec();
  let big_json = format!(
    r#"{{"error":"forbidden","pad":"{}"}}"#,
    "x".repeat(24 * 1024)
  )
  .into_bytes();
  let small_srv = small_json.clone();
  let big_srv = big_json.clone();

  let srv_task = tokio::spawn(async move {
    while let Some(ex) = server.next_request().await.unwrap() {
      let small = small_srv.clone();
      let big = big_srv.clone();
      tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        if req.head().protocol().is_none() {
          // Plain CONNECT refused with 407.
          let mut resp = Response::new(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
          resp
            .head_mut()
            .fields_mut()
            .append("proxy-authenticate", "Basic realm=\"proxy\"")
            .unwrap();
          responder
            .respond(resp.with_body("auth needed"))
            .await
            .unwrap();
        } else if req.head().path_and_query() == "/small-403" {
          let mut resp = Response::new(StatusCode::FORBIDDEN);
          resp
            .head_mut()
            .fields_mut()
            .append("content-type", "application/json")
            .unwrap();
          responder.respond(resp.with_body(small)).await.unwrap();
        } else {
          let mut resp = Response::new(StatusCode::FORBIDDEN);
          resp
            .head_mut()
            .fields_mut()
            .append("content-type", "application/json")
            .unwrap();
          responder.respond(resp.with_body(big)).await.unwrap();
        }
      });
    }
  });

  // Small inline refusal body.
  let req1 = Request::get("http://sim.test/small-403")
    .unwrap()
    .with_upgrade("websocket")
    .unwrap();
  let Switch::Refused(resp1) = conn.open_tunnel(req1).await.unwrap() else {
    panic!("expected Refused");
  };
  assert_eq!(resp1.head().status(), StatusCode::FORBIDDEN);
  assert_eq!(
    resp1.head().fields().get("content-type"),
    Some(b"application/json".as_slice())
  );
  let body1 = resp1.into_body().collect(64 * 1024).await.unwrap();
  assert_eq!(body1, small_json);

  // Large (> 16 KiB) streamed refusal body.
  let req2 = Request::get("http://sim.test/big-403")
    .unwrap()
    .with_upgrade("websocket")
    .unwrap();
  let Switch::Refused(resp2) = conn.open_tunnel(req2).await.unwrap() else {
    panic!("expected Refused");
  };
  assert_eq!(resp2.head().status(), StatusCode::FORBIDDEN);
  let body2 = resp2.into_body().collect(64 * 1024).await.unwrap();
  assert_eq!(body2, big_json);

  // Plain CONNECT refusal -> ProxyRefused carrying the response head.
  let proxy_err = conn
    .connect_to("blocked.example:443", Fields::new())
    .await
    .expect_err("expected ProxyRefused");
  assert_eq!(proxy_err.kind(), ErrorKind::ProxyRefused);
  let err_head = proxy_err.head().expect("ProxyRefused must carry head");
  assert_eq!(err_head.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
  assert_eq!(
    err_head.fields().get("proxy-authenticate"),
    Some(b"Basic realm=\"proxy\"".as_slice())
  );

  yield_rounds(5).await;
  assert_eq!(conn.stats().open(), 0, "refused streams must end cleanly");

  conn.shutdown();
  drop(conn);
  drv.await.unwrap().unwrap();
  srv_task.await.unwrap();
}

// =========================================================================
// 12. what_a_connect_must_not_have
// =========================================================================

#[tokio::test(start_paused = true)]
async fn what_a_connect_must_not_have() {
  // Driver is deliberately NEVER polled: every invalid call must resolve Ready(Err) on its very
  // first poll without touching the inbox!
  let (c_end, _s_end) = link(1101, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, _driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let mut cx = Context::from_waker(Waker::noop());

  let mut assert_open_refused = |req: Request, label: &str| {
    let mut fut = pin!(conn.open_tunnel(req));
    let Poll::Ready(Err(err)) = fut.as_mut().poll(&mut cx) else {
      panic!("{label}: must be refused before push");
    };
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage, "{label}");
    assert_eq!(
      err.error().retry_class(),
      RetryClass::Unprocessed,
      "{label}"
    );
    assert!(
      err.into_parts().1.is_some(),
      "{label}: original request must be returned"
    );
  };

  // 1. Missing `protocol()`.
  assert_open_refused(Request::get("http://sim.test/ws").unwrap(), "no protocol");

  // 2. Non-empty known body.
  assert_open_refused(
    Request::get("http://sim.test/ws")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap()
      .with_body("payload"),
    "known body",
  );

  // 3. Streaming channel body.
  let (_tx, ch_body) = Body::channel(1024);
  assert_open_refused(
    Request::get("http://sim.test/ws")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap()
      .with_body(ch_body),
    "channel body",
  );

  // 4. Each of the four reserved lines.
  for (name, val) in [
    ("content-length", "0"),
    ("transfer-encoding", "chunked"),
    ("expect", "100-continue"),
    ("upgrade", "websocket"),
  ] {
    let mut req = Request::get("http://sim.test/ws")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap();
    req.head_mut().fields_mut().append(name, val).unwrap();
    assert_open_refused(req, name);
  }

  // 5. Two `host` lines.
  let req_two_hosts = Request::get("http://sim.test/ws")
    .unwrap()
    .with_upgrade("websocket")
    .unwrap()
    .with_field("host", "a.example")
    .unwrap()
    .with_field("host", "b.example")
    .unwrap();
  assert_open_refused(req_two_hosts, "two host lines");

  // 6. Empty `host` line.
  let req_empty_host = Request::get("http://sim.test/ws")
    .unwrap()
    .with_upgrade("websocket")
    .unwrap()
    .with_field("host", "")
    .unwrap();
  assert_open_refused(req_empty_host, "empty host line");

  // 7. `connect_to`: any `host` line, reserved lines, or invalid authority refused before push.
  let mut assert_connect_refused = |authority: &str, fields: Fields, label: &str| {
    let mut fut = pin!(conn.connect_to(authority, fields));
    let Poll::Ready(Err(err)) = fut.as_mut().poll(&mut cx) else {
      panic!("{label}: connect_to must be refused before push");
    };
    assert_eq!(err.kind(), ErrorKind::InvalidMessage, "{label}");
    assert_eq!(err.retry_class(), RetryClass::Unprocessed, "{label}");
  };

  let mut with_host = Fields::new();
  with_host.append("host", "other.example:443").unwrap();
  assert_connect_refused("target.example:443", with_host, "connect_to host");

  for (name, val) in [
    ("content-length", "0"),
    ("transfer-encoding", "chunked"),
    ("expect", "100-continue"),
    ("upgrade", "websocket"),
  ] {
    let mut f = Fields::new();
    f.append(name, val).unwrap();
    assert_connect_refused("target.example:443", f, name);
  }

  assert_connect_refused("target.example", Fields::new(), "connect_to missing port");
  assert_connect_refused("target.example:0", Fields::new(), "connect_to port 0");
  assert_connect_refused("", Fields::new(), "connect_to empty authority");

  assert_eq!(conn.stats().opened(), 0);
}

// =========================================================================
// 13. a_host_of_its_own (+ smol in driver_smol.rs)
// =========================================================================

#[cfg(feature = "websocket")]
#[tokio::test]
async fn a_host_of_its_own() {
  common::run_a_host_of_its_own_loopback::<TokioNet, _>(TokioSpawner).await;
}

// =========================================================================
// 14. only_upgrade_accepts
// =========================================================================

#[tokio::test(start_paused = true)]
async fn only_upgrade_accepts() {
  let (c_end, s_end) = link(1201, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);
  let mut server =
    ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
      .unwrap();

  let srv_task = tokio::spawn(async move {
    while let Some(ex) = server.next_request().await.unwrap() {
      let (req, responder) = ex.into_parts();
      let path = req.head().path_and_query().to_owned();
      if path == "/sync-respond-200" {
        let err = server
          .respond(responder, Response::new(StatusCode::OK))
          .expect_err("ServerConnection::respond(200) on CONNECT must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidMessage);
      } else {
        tokio::spawn(async move {
          match path.as_str() {
            "/respond-200" => {
              let err = responder
                .respond(Response::new(StatusCode::OK))
                .await
                .expect_err("Responder::respond(200) on CONNECT must fail");
              assert_eq!(err.kind(), ErrorKind::InvalidMessage);
            }
            "/start-200" => {
              let err = responder
                .start(
                  Response::new(StatusCode::OK).map_body(|_| ()),
                  BodyLength::Unknown,
                )
                .await
                .expect_err("Responder::start(200) on CONNECT must fail");
              assert_eq!(err.kind(), ErrorKind::InvalidMessage);
            }
            "/normal-get" => {
              let err = responder
                .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
                .await
                .expect_err("upgrade on GET must fail");
              assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
              let responder = err
                .into_responder()
                .expect("responder must come back on GET");
              responder
                .respond(Response::new(StatusCode::OK).with_body("still-works"))
                .await
                .unwrap();
            }
            "/upgrade-400" => {
              let err = responder
                .upgrade(Response::new(StatusCode::BAD_REQUEST).map_body(|_| ()))
                .await
                .expect_err("upgrade with 400 must fail");
              assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
              let responder = err
                .into_responder()
                .expect("responder must come back on non-2xx");
              responder
                .respond(Response::new(StatusCode::FORBIDDEN).with_body("declined"))
                .await
                .unwrap();
            }
            other => panic!("unexpected path {other}"),
          }
        });
      }
    }
  });

  // 1. Responder::respond(200) to CONNECT -> 500.
  let Switch::Refused(r1) = conn
    .open_tunnel(
      Request::get("http://sim.test/respond-200")
        .unwrap()
        .with_upgrade("echo")
        .unwrap(),
    )
    .await
    .unwrap()
  else {
    panic!("expected Refused 500");
  };
  assert_eq!(r1.head().status(), StatusCode::INTERNAL_SERVER_ERROR);

  // 2. Responder::start(200) to CONNECT -> 500.
  let Switch::Refused(r2) = conn
    .open_tunnel(
      Request::get("http://sim.test/start-200")
        .unwrap()
        .with_upgrade("echo")
        .unwrap(),
    )
    .await
    .unwrap()
  else {
    panic!("expected Refused 500");
  };
  assert_eq!(r2.head().status(), StatusCode::INTERNAL_SERVER_ERROR);

  // 3. ServerConnection::respond(200) to CONNECT -> 500.
  let Switch::Refused(r3) = conn
    .open_tunnel(
      Request::get("http://sim.test/sync-respond-200")
        .unwrap()
        .with_upgrade("echo")
        .unwrap(),
    )
    .await
    .unwrap()
  else {
    panic!("expected Refused 500");
  };
  assert_eq!(r3.head().status(), StatusCode::INTERNAL_SERVER_ERROR);

  // 4. Responder::upgrade on GET -> responder comes back and answers 200.
  let r4 = conn
    .send_request(Request::get("http://sim.test/normal-get").unwrap())
    .await
    .unwrap();
  assert_eq!(r4.head().status(), StatusCode::OK);
  let b4 = r4.into_body().collect(1024).await.unwrap();
  assert_eq!(b4, b"still-works");

  // 5. Responder::upgrade with non-2xx -> responder comes back and answers 403.
  let Switch::Refused(r5) = conn
    .open_tunnel(
      Request::get("http://sim.test/upgrade-400")
        .unwrap()
        .with_upgrade("echo")
        .unwrap(),
    )
    .await
    .unwrap()
  else {
    panic!("expected Refused 403");
  };
  assert_eq!(r5.head().status(), StatusCode::FORBIDDEN);
  let b5 = r5.into_body().collect(1024).await.unwrap();
  assert_eq!(b5, b"declined");

  conn.shutdown();
  drop(conn);
  drv.await.unwrap().unwrap();
  srv_task.await.unwrap();
}

// =========================================================================
// 15. every_future_can_be_dropped
// =========================================================================

#[tokio::test(start_paused = true)]
async fn every_future_can_be_dropped() {
  let (c_end, s_end) = link(1301, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);
  let mut server =
    ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
      .unwrap();

  let srv_task = tokio::spawn(async move {
    while let Some(ex) = server.next_request().await.unwrap() {
      tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        let path = req.head().path_and_query().to_owned();
        if path == "/drop-upgrade-unpolled" {
          // Construct upgrade future and drop it before its first poll: responder drops -> 500.
          let fut = responder.upgrade(Response::new(StatusCode::OK).map_body(|_| ()));
          drop(fut);
        } else if path == "/hold" || req.head().authority() == "hold.example:443" {
          // Wait until client cancels.
          let mut r = responder;
          r.peer_closed().await;
        } else if path == "/answer-then-client-drops"
          || req.head().authority() == "answered.example:443"
        {
          if let Ok(mut tun) = responder
            .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
            .await
          {
            let mut buf = [0u8; 64];
            let _ = tun.read(&mut buf).await;
          }
        } else if req.head().method() == &Method::CONNECT {
          let mut tun = responder
            .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
            .await
            .unwrap();
          let mut buf = [0u8; 32];
          let n = tun.read(&mut buf).await.unwrap();
          tun.write_all(&buf[..n]).await.unwrap();
          tun.close().await.unwrap();
        } else {
          responder
            .respond(Response::new(StatusCode::OK).with_body("healthy"))
            .await
            .unwrap();
        }
      });
    }
  });

  let mut cx = Context::from_waker(Waker::noop());

  // 1. Drop `open_tunnel` and `connect_to` before first poll.
  {
    let f1 = conn.open_tunnel(
      Request::get("http://sim.test/never-polled")
        .unwrap()
        .with_upgrade("echo")
        .unwrap(),
    );
    drop(f1);
    let f2 = conn.connect_to("never.example:443", Fields::new());
    drop(f2);
  }

  // 2. Drop `open_tunnel` and `connect_to` right after first poll (still in inbox).
  {
    let mut f1 = pin!(
      conn.open_tunnel(
        Request::get("http://sim.test/hold")
          .unwrap()
          .with_upgrade("echo")
          .unwrap(),
      )
    );
    assert!(f1.as_mut().poll(&mut cx).is_pending());
  }
  {
    let mut f2 = pin!(conn.connect_to("hold.example:443", Fields::new()));
    assert!(f2.as_mut().poll(&mut cx).is_pending());
  }
  yield_rounds(10).await;

  // 3. Drop `open_tunnel` and `connect_to` after stream opened (waiting for response head).
  {
    let mut f1 = pin!(
      conn.open_tunnel(
        Request::get("http://sim.test/hold")
          .unwrap()
          .with_upgrade("echo")
          .unwrap(),
      )
    );
    assert!(f1.as_mut().poll(&mut cx).is_pending());
    yield_rounds(10).await;
    assert!(f1.as_mut().poll(&mut cx).is_pending());
  }
  {
    let mut f2 = pin!(conn.connect_to("hold.example:443", Fields::new()));
    assert!(f2.as_mut().poll(&mut cx).is_pending());
    yield_rounds(10).await;
    assert!(f2.as_mut().poll(&mut cx).is_pending());
  }
  yield_rounds(10).await;

  // 4. Drop `open_tunnel` and `connect_to` AFTER server answered 200 into `Reply`, before second poll.
  {
    let mut f1 = pin!(
      conn.open_tunnel(
        Request::get("http://sim.test/answer-then-client-drops")
          .unwrap()
          .with_upgrade("echo")
          .unwrap(),
      )
    );
    assert!(f1.as_mut().poll(&mut cx).is_pending());
    yield_rounds(20).await;
  }
  {
    let mut f2 = pin!(conn.connect_to("answered.example:443", Fields::new()));
    assert!(f2.as_mut().poll(&mut cx).is_pending());
    yield_rounds(20).await;
  }
  yield_rounds(15).await;

  // 5. Server drops unpolled `upgrade` future -> client gets 500 cleanly.
  let Switch::Refused(resp_500) = conn
    .open_tunnel(
      Request::get("http://sim.test/drop-upgrade-unpolled")
        .unwrap()
        .with_upgrade("echo")
        .unwrap(),
    )
    .await
    .unwrap()
  else {
    panic!("expected Refused 500 when server drops upgrade future");
  };
  assert_eq!(resp_500.head().status(), StatusCode::INTERNAL_SERVER_ERROR);

  // Connection must still be completely healthy with 0 leaked slots.
  yield_rounds(15).await;
  assert_eq!(conn.stats().open(), 0);
  let ok_resp = conn
    .send_request(Request::get("http://sim.test/ok").unwrap())
    .await
    .unwrap();
  assert_eq!(ok_resp.head().status(), StatusCode::OK);
  let Switch::Switched(_, mut tun) = conn
    .open_tunnel(
      Request::get("http://sim.test/final-tun")
        .unwrap()
        .with_upgrade("echo")
        .unwrap(),
    )
    .await
    .unwrap()
  else {
    panic!("expected Switched");
  };
  tun.write_all(b"alive").await.unwrap();
  tun.close().await.unwrap();
  let mut got = Vec::new();
  tun.read_to_end(&mut got).await.unwrap();
  assert_eq!(got, b"alive");

  conn.shutdown();
  drop(conn);
  drv.await.unwrap().unwrap();
  srv_task.await.unwrap();
}

// =========================================================================
// 16. websocket_both_roles (+ smol in driver_smol.rs)
// =========================================================================

#[cfg(feature = "websocket")]
#[tokio::test]
async fn websocket_both_roles() {
  common::run_websocket_both_roles_loopback::<TokioNet, _>(TokioSpawner).await;
}

// =========================================================================
// 17. two_doors_answer_the_same (property)
// =========================================================================

#[cfg(feature = "websocket")]
#[test]
fn two_doors_answer_the_same() {
  use fulmar_reactor::{AcceptOptions, ClientOptions};
  use websocket_proto::handshake::connect::{
    ConnectRequest, Scheme as WsScheme, validate_connect_response,
  };

  type TokioRt = agnostic_lite::tokio::TokioRuntime;

  const ALPHABET: [&str; 6] = ["alpha", "beta", "gamma", "delta", "ALPHA", "chat.v1"];

  let sub_subset = prop::collection::vec(0usize..ALPHABET.len(), 0..=4).prop_map(|indices| {
    let mut out = Vec::new();
    for idx in indices {
      let tok = ALPHABET[idx];
      if !out.contains(&tok) {
        out.push(tok);
      }
    }
    out
  });

  #[cfg(feature = "deflate")]
  let deflate_strategy = (
    any::<bool>(),
    any::<bool>(),
    any::<bool>(),
    prop_oneof![Just(None), (9u8..=15).prop_map(Some)],
    prop_oneof![Just(None), (9u8..=15).prop_map(Some)],
    any::<bool>(),
    any::<bool>(),
    any::<bool>(),
  );
  #[cfg(not(feature = "deflate"))]
  let deflate_strategy = Just(());

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  let seed_counter = AtomicU64::new(10_000);

  let mut runner =
    proptest::test_runner::TestRunner::new(proptest::test_runner::Config::with_cases(32));
  runner
    .run(
      &(sub_subset.clone(), sub_subset, deflate_strategy),
      |(client_subs, server_subs, deflate_cfg)| {
        let base_seed = seed_counter.fetch_add(2, Ordering::Relaxed);
        rt.block_on(async move {
          let make_opts = || {
            #[cfg_attr(not(feature = "deflate"), allow(unused_mut))]
            let mut c_opts = ClientOptions::new().with_subprotocols(client_subs.iter().copied());
            #[cfg_attr(not(feature = "deflate"), allow(unused_mut))]
            let mut s_opts =
              AcceptOptions::new().with_supported_subprotocols(server_subs.iter().copied());
            #[cfg(feature = "deflate")]
            {
              let (c_on, c_s_nct, c_c_nct, c_s_bits, c_c_bits, s_on, s_req_c_nct, s_s_nct) =
                deflate_cfg;
              if c_on {
                let offer = websocket_proto::negotiation::DeflateOffer::new()
                  .with_server_no_context_takeover(c_s_nct)
                  .with_client_no_context_takeover(c_c_nct)
                  .with_server_max_window_bits(c_s_bits)
                  .with_client_max_window_bits(c_c_bits);
                c_opts = c_opts.with_deflate(offer);
              }
              if s_on {
                let cfg = websocket_proto::negotiation::ServerDeflateConfig::new()
                  .with_require_client_no_context_takeover(s_req_c_nct)
                  .with_server_no_context_takeover(s_s_nct);
                s_opts = s_opts.with_deflate(cfg);
              }
            }
            #[cfg(not(feature = "deflate"))]
            let _ = deflate_cfg;
            (c_opts, s_opts)
          };

          // Door 1: HTTP/1.1 via `fulmar_reactor::accept`.
          let (c_opts_1, s_opts_1) = make_opts();
          let (c1, s1) = link(base_seed, Plan::new());
          let h1_srv = tokio::spawn(async move {
            fulmar_reactor::accept::<TokioRt, _>(s1, s_opts_1)
              .await
              .expect("h1 accept")
          });
          let (_h1_ws, h1_resp) =
            fulmar_reactor::client::<TokioRt, _>(c1, "doors.example", "/ws", c_opts_1)
              .await
              .expect("h1 client");
          let _ = h1_srv.await.unwrap();

          // Door 2: HTTP/2 via `Responder::into_websocket`.
          let (c_opts_2, s_opts_2) = make_opts();
          let (c2, s2) = link(base_seed + 1, Plan::new());
          let c_stream = NetStream::<TokioTcp>::boxed(c2, ConnectInfo::new(None));
          let s_stream = NetStream::<TokioTcp>::boxed(s2, ConnectInfo::new(None));
          let (conn, driver) =
            ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
          let drv = tokio::spawn(driver);
          let mut server = ServerConnection::<TokioNet>::new(
            s_stream,
            &Options::server().with_extended_connect(true),
          )
          .unwrap();
          let h2_srv = tokio::spawn(async move {
            if let Some(ex) = server.next_request().await.unwrap() {
              let (_req, responder) = ex.into_parts();
              let h = tokio::spawn(async move {
                let mut ws = responder
                  .into_websocket::<TokioRt>(s_opts_2)
                  .await
                  .expect("h2 into_websocket");
                // Hold the server WebSocket open until the client finishes inspecting the
                // handshake response and closes cleanly.
                let _ = ws.next().await;
              });
              while server.next_request().await.unwrap().is_some() {}
              h.await.unwrap();
            }
          });

          let (mut h2_ws, h2_head) = conn
            .connect_websocket::<TokioRt>("ws://doors.example/ws", c_opts_2.clone())
            .await
            .expect("h2 connect_websocket");

          // Derive `Negotiated` from the H2 response head with the same ConnectRequest.
          #[cfg_attr(not(feature = "deflate"), allow(unused_mut))]
          let mut creq = ConnectRequest::new(WsScheme::Http, "doors.example", "/ws")
            .with_subprotocols(&client_subs);
          #[cfg(feature = "deflate")]
          if let Some(offer) = c_opts_2.deflate() {
            creq = creq.with_deflate(offer);
          }
          let pairs: Vec<(&str, &str)> = h2_head
            .fields()
            .iter()
            .filter_map(|f| Some((f.name(), std::str::from_utf8(f.value()).ok()?)))
            .collect();
          let h2_negotiated =
            validate_connect_response(&pairs, &creq).expect("validate_connect_response");

          assert_eq!(
            h1_resp.subprotocol(),
            h2_negotiated.subprotocol(),
            "subprotocol mismatch between H1 and H2 doors"
          );
          #[cfg(feature = "deflate")]
          assert_eq!(
            h1_resp.deflate(),
            h2_negotiated.deflate(),
            "deflate mismatch between H1 and H2 doors"
          );

          let _ = h2_ws.close(fulmar_reactor::CloseCode::Normal, "").await;
          drop(h2_ws);
          conn.shutdown();
          drop(conn);
          drv.await.unwrap().unwrap();
          h2_srv.await.unwrap();
        });
        Ok(())
      },
    )
    .unwrap();
}

// =========================================================================
// 18. a_thousand_tunnels
// =========================================================================

#[tokio::test(start_paused = true)]
async fn a_thousand_tunnels() {
  const NUM_TUNNELS: usize = 1_000;
  const ROUNDS: usize = 2;

  let plan = Plan::new()
    .with_buffer(64 * 1024)
    .with_delays(Duration::from_millis(1)..Duration::from_millis(2));
  let (c_end, s_end) = link(1501, plan);
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));

  let cli_opts = Options::client()
    .with_max_concurrent_streams(1_100)
    .with_max_queued(1_100)
    .with_timeouts(Timeouts::client().with_idle(None));
  let srv_opts = Options::server()
    .with_extended_connect(true)
    .with_scheduling(Scheduling::Rfc9218)
    .with_max_concurrent_streams(1_100)
    .with_keep_alive(None)
    .with_timeouts(Timeouts::server().with_idle(None));

  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &cli_opts).unwrap();
  let drv = tokio::spawn(driver);
  let mut server = ServerConnection::<TokioNet>::new(s_stream, &srv_opts).unwrap();

  let stop_download = Arc::new(AtomicBool::new(false));
  let srv_stop = Arc::clone(&stop_download);

  let srv_task = tokio::spawn(async move {
    while let Some(ex) = server.next_request().await.unwrap() {
      let srv_stop = Arc::clone(&srv_stop);
      tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        if req.head().method() == &Method::CONNECT {
          let mut tun = responder
            .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
            .await
            .unwrap();
          let mut buf = [0u8; 64];
          loop {
            match tun.read(&mut buf).await {
              Ok(0) | Err(_) => break,
              Ok(n) => {
                if tun.write_all(&buf[..n]).await.is_err() {
                  break;
                }
                if tun.flush().await.is_err() {
                  break;
                }
              }
            }
          }
          let _ = tun.close().await;
        } else {
          // Endless download competing on the same connection.
          let mut writer = responder
            .start(
              Response::new(StatusCode::OK).map_body(|_| ()),
              BodyLength::Unknown,
            )
            .await
            .unwrap();
          let chunk = vec![0x55u8; 16 * 1024];
          while !srv_stop.load(Ordering::Relaxed) {
            if writer.send(chunk.clone()).await.is_err() {
              break;
            }
          }
          let _ = writer.finish(None).await;
        }
      });
    }
  });

  // Start the endless download FIRST (stream 1, non-incremental under RFC 9218).
  let mut dl_resp = conn
    .send_request(Request::get("http://sim.test/endless").unwrap())
    .await
    .unwrap();
  assert_eq!(dl_resp.head().status(), StatusCode::OK);
  let cli_stop = Arc::clone(&stop_download);
  let dl_task = tokio::spawn(async move {
    let mut got = 0usize;
    while !cli_stop.load(Ordering::Relaxed) {
      match dl_resp.body_mut().data().await {
        Some(Ok(chunk)) => got += chunk.len(),
        _ => break,
      }
    }
    got
  });

  // Open all 1,000 tunnels concurrently on the same connection.
  let mut open_futs = Vec::with_capacity(NUM_TUNNELS);
  for i in 0..NUM_TUNNELS {
    let conn = conn.clone();
    open_futs.push(async move {
      let req = Request::get(&format!("http://sim.test/tun/{i}"))
        .unwrap()
        .with_upgrade("ping")
        .unwrap();
      let Switch::Switched(_, tun) = conn.open_tunnel(req).await.unwrap() else {
        panic!("tunnel {i} must switch");
      };
      tun
    });
  }
  let tunnels = futures_util::future::join_all(open_futs).await;
  assert_eq!(tunnels.len(), NUM_TUNNELS);

  // Each tunnel sends a message once per second (staggered by `i` ms), asserting every echo
  // returns within 100 ms while the endless download runs beside them.
  let mut tun_tasks = Vec::with_capacity(NUM_TUNNELS);
  for (i, mut tun) in tunnels.into_iter().enumerate() {
    tun_tasks.push(tokio::spawn(async move {
      tokio::time::sleep(Duration::from_millis(i as u64)).await;
      let mut reply = [0u8; 8];
      for round in 0..ROUNDS {
        let msg = ((i as u64) << 16 | (round as u64)).to_be_bytes();
        let sent_at = TokioInstant::now();
        tun.write_all(&msg).await.unwrap();
        tun.flush().await.unwrap();
        tun.read_exact(&mut reply).await.unwrap();
        let elapsed = sent_at.elapsed();
        assert_eq!(reply, msg, "tunnel {i} round {round} payload mismatch");
        assert!(
          elapsed <= Duration::from_millis(100),
          "tunnel {i} round {round} took {elapsed:?} (> 100 ms)"
        );
        if round + 1 < ROUNDS {
          tokio::time::sleep(Duration::from_secs(1)).await;
        }
      }
      tun.close().await.unwrap();
      let mut eof = [0u8; 4];
      assert_eq!(tun.read(&mut eof).await.unwrap(), 0);
    }));
  }

  for task in tun_tasks {
    task.await.unwrap();
  }

  stop_download.store(true, Ordering::Relaxed);
  let downloaded = dl_task.await.unwrap();
  assert!(
    downloaded > 0,
    "endless download must have made progress beside the 1,000 tunnels"
  );

  conn.shutdown();
  drop(conn);
  drv.await.unwrap().unwrap();
  srv_task.await.unwrap();
}

// =========================================================================
// 19. against_hyper_tunnels (+ smol in driver_smol.rs)
// =========================================================================

#[tokio::test]
async fn against_hyper_tunnels() {
  common::run_against_hyper_tunnels::<TokioNet, _>(TokioSpawner).await;
}

// =========================================================================
// 20. orderly_client_shutdown_delivers_tunnel_tail
// =========================================================================

#[tokio::test]
async fn orderly_client_shutdown_delivers_tunnel_tail() {
  use agnostic_net::TcpListener as _;

  const TOTAL: usize = 1024 * 1024;
  const SEED: usize = 0xB1;

  let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
    .await
    .unwrap();
  let addr = listener.local_addr().unwrap();

  let (srv_count_tx, srv_count_rx) = tokio::sync::oneshot::channel::<usize>();
  let srv_task = tokio::spawn(async move {
    let (tcp, peer) = listener.accept().await.unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(peer)));
    let opts = Options::server()
      .with_extended_connect(true)
      .with_stream_window(64 * 1024);
    let mut server = ServerConnection::<TokioNet>::new(stream, &opts).unwrap();
    let mut handlers = Vec::new();
    let mut count_tx = Some(srv_count_tx);
    while let Some(ex) = server.next_request().await.unwrap() {
      let tx = count_tx.take();
      handlers.push(tokio::spawn(async move {
        let (_req, responder) = ex.into_parts();
        let mut tun = responder
          .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
          .await
          .unwrap();
        // End the server write half first, then read the client's 1 MiB slowly so trailing
        // WINDOW_UPDATE frames overlap with client close and orderly connection shutdown.
        tun.close().await.unwrap();
        let mut ver = common::ByteStream::new(SEED);
        let mut buf = vec![0u8; 8 * 1024];
        let mut got = 0usize;
        let mut since_pause = 0usize;
        loop {
          let n = tun.read(&mut buf).await.unwrap();
          if n == 0 {
            break;
          }
          ver.verify(&buf[..n]);
          got += n;
          since_pause += n;
          if since_pause >= 32 * 1024 {
            since_pause = 0;
            tokio::time::sleep(Duration::from_millis(2)).await;
          }
        }
        if let Some(tx) = tx {
          let _ = tx.send(got);
        }
      }));
    }
    for h in handlers {
      h.await.unwrap();
    }
  });

  let stream = common::connect_plain::<TokioNet>(addr).await;
  let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  let req = Request::get(&format!("http://localhost:{}/tail", addr.port()))
    .unwrap()
    .with_upgrade("tail")
    .unwrap();
  let Switch::Switched(head, mut tunnel) = conn.open_tunnel(req).await.unwrap() else {
    panic!("expected Switched");
  };
  assert_eq!(head.status(), StatusCode::OK);

  // Confirm the peer ended its write half first.
  let mut eof = [0u8; 1];
  assert_eq!(tunnel.read(&mut eof).await.unwrap(), 0);

  let mut payload = vec![0u8; TOTAL];
  common::ByteStream::new(SEED).fill(&mut payload);
  tunnel.write_all(&payload).await.unwrap();
  tunnel.close().await.unwrap();
  drop(tunnel);

  conn.shutdown();
  drop(conn);
  drv.await.unwrap().unwrap();
  srv_task.await.unwrap();
  assert_eq!(srv_count_rx.await.unwrap(), TOTAL);
}

// =========================================================================
// 21. closed_tunnel_calls_preserve_goaway_code
// =========================================================================

#[tokio::test(start_paused = true)]
async fn closed_tunnel_calls_preserve_goaway_code() {
  for (code, expected_kind) in [
    (Reason::Http11Required, ErrorKind::OtherVersion),
    (Reason::EnhanceYourCalm, ErrorKind::Closed),
  ] {
    let (c_end, s_end) = link(1600 + u64::from(code.code()), Plan::new());
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let mut srv = H2Server::with_limits(
      s_end,
      CoreLimits::for_server().with_enable_connect_protocol(true),
    );
    for _ in 0..10 {
      yield_rounds(3).await;
      step_server(&mut srv);
    }
    srv.send_goaway(code, b"goaway").unwrap();
    for _ in 0..10 {
      step_server(&mut srv);
      yield_rounds(3).await;
    }
    let _ = srv.close().await;
    drop(srv);
    drv.await.unwrap().unwrap();

    // `open_tunnel` pushed into the closed inbox must preserve ErrorKind, code(), and Request.
    let req = Request::get("http://sim.test/ws")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap();
    let err = match conn.open_tunnel(req).await {
      Ok(_) => panic!("expected open_tunnel to fail on closed inbox"),
      Err(err) => err,
    };
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), expected_kind);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert_eq!(error.code(), Some(u64::from(code.code())));
    let back = returned.expect("original Request must come back on closed inbox");
    assert_eq!(back.head().protocol(), Some("websocket"));

    // `connect_to` pushed into the closed inbox must preserve ErrorKind and code().
    let err = conn
      .connect_to("target.example:443", Fields::new())
      .await
      .expect_err("expected connect_to to fail on closed inbox");
    assert_eq!(err.kind(), expected_kind);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert_eq!(err.code(), Some(u64::from(code.code())));
  }
}

// =========================================================================
// 22. connect_silent_server_times_out_by_response_head_clock
// =========================================================================

#[tokio::test(start_paused = true)]
async fn connect_silent_server_times_out_by_response_head_clock() {
  use fulmar_proto::Phase;

  let (c_end, s_end) = link(1701, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  let mut srv = H2Server::with_limits(
    s_end,
    CoreLimits::for_server().with_enable_connect_protocol(true),
  );
  for _ in 0..10 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }

  // 1. `open_tunnel` against a silent server times out at 60 s (`response_head`), resets with
  //    CANCEL, and leaves the connection alive.
  let open_req = Request::get("http://sim.test/silent")
    .unwrap()
    .with_upgrade("echo")
    .unwrap();
  let open_task = tokio::spawn({
    let conn = conn.clone();
    async move { conn.open_tunnel(open_req).await }
  });
  for _ in 0..20 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if srv.streams().len() == 1 {
      break;
    }
  }
  let (&open_sid, open_st) = srv.streams().iter().next().expect("open_tunnel stream");
  assert_eq!(open_st.method(), Some("CONNECT"));
  assert_eq!(open_st.protocol(), Some("echo"));

  tokio::time::advance(Duration::from_secs(59)).await;
  yield_rounds(10).await;
  step_server(&mut srv);
  assert!(
    !open_task.is_finished(),
    "open_tunnel must still wait at 59 s"
  );
  assert_eq!(srv.stream(open_sid).unwrap().reset_code, None);

  tokio::time::advance(Duration::from_secs(1)).await;
  yield_rounds(10).await;
  step_server(&mut srv);
  assert!(
    open_task.is_finished(),
    "open_tunnel must end after 60 s of silence"
  );
  let err = match open_task.await.unwrap() {
    Ok(_) => panic!("expected open_tunnel timeout"),
    Err(err) => err,
  };
  assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::ResponseHead));
  assert_eq!(err.error().retry_class(), RetryClass::Unknown);
  for _ in 0..10 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if srv.stream(open_sid).unwrap().reset_code.is_some() {
      break;
    }
  }
  assert_eq!(
    srv.stream(open_sid).unwrap().reset_code,
    Some(H2Error::Cancel)
  );

  // Connection stays alive after `open_tunnel` timeout.
  let alive1 = tokio::spawn({
    let conn = conn.clone();
    async move {
      conn
        .send_request(Request::get("http://sim.test/alive-1").unwrap())
        .await
    }
  });
  let mut alive1_sid = None;
  for _ in 0..20 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if let Some((&sid, _)) = srv
      .streams()
      .iter()
      .find(|(_, st)| st.path() == Some("/alive-1"))
    {
      alive1_sid = Some(sid);
      break;
    }
  }
  let alive1_sid = alive1_sid.expect("GET /alive-1 must open on live connection");
  srv
    .send_response(alive1_sid, 200, &[], b"ok-1".to_vec(), None)
    .unwrap();
  for _ in 0..20 {
    step_server(&mut srv);
    yield_rounds(3).await;
    if alive1.is_finished() {
      break;
    }
  }
  let resp = alive1.await.unwrap().expect("alive-1 response");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(1024).await.unwrap(), b"ok-1");

  // 2. `connect_to` against a silent server times out at 60 s (`response_head`), resets with
  //    CANCEL, and leaves the connection alive.
  let connect_task = tokio::spawn({
    let conn = conn.clone();
    async move { conn.connect_to("silent.example:443", Fields::new()).await }
  });
  let mut connect_sid = None;
  for _ in 0..20 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if let Some((&sid, _)) = srv
      .streams()
      .iter()
      .find(|(_, st)| st.authority() == Some("silent.example:443"))
    {
      connect_sid = Some(sid);
      break;
    }
  }
  let connect_sid = connect_sid.expect("connect_to stream");
  assert_eq!(srv.stream(connect_sid).unwrap().method(), Some("CONNECT"));

  tokio::time::advance(Duration::from_secs(59)).await;
  yield_rounds(10).await;
  step_server(&mut srv);
  assert!(
    !connect_task.is_finished(),
    "connect_to must still wait at 59 s"
  );
  assert_eq!(srv.stream(connect_sid).unwrap().reset_code, None);

  tokio::time::advance(Duration::from_secs(1)).await;
  yield_rounds(10).await;
  step_server(&mut srv);
  assert!(
    connect_task.is_finished(),
    "connect_to must end after 60 s of silence"
  );
  let err = match connect_task.await.unwrap() {
    Ok(_) => panic!("expected connect_to timeout"),
    Err(err) => err,
  };
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::ResponseHead));
  assert_eq!(err.retry_class(), RetryClass::Unknown);
  for _ in 0..10 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if srv.stream(connect_sid).unwrap().reset_code.is_some() {
      break;
    }
  }
  assert_eq!(
    srv.stream(connect_sid).unwrap().reset_code,
    Some(H2Error::Cancel)
  );

  // Connection stays alive after `connect_to` timeout.
  let alive2 = tokio::spawn({
    let conn = conn.clone();
    async move {
      conn
        .send_request(Request::get("http://sim.test/alive-2").unwrap())
        .await
    }
  });
  let mut alive2_sid = None;
  for _ in 0..20 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if let Some((&sid, _)) = srv
      .streams()
      .iter()
      .find(|(_, st)| st.path() == Some("/alive-2"))
    {
      alive2_sid = Some(sid);
      break;
    }
  }
  let alive2_sid = alive2_sid.expect("GET /alive-2 must open on live connection");
  srv
    .send_response(alive2_sid, 200, &[], b"ok-2".to_vec(), None)
    .unwrap();
  for _ in 0..20 {
    step_server(&mut srv);
    yield_rounds(3).await;
    if alive2.is_finished() {
      break;
    }
  }
  let resp = alive2.await.unwrap().expect("alive-2 response");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(1024).await.unwrap(), b"ok-2");

  conn.shutdown();
  drop(conn);
  for _ in 0..10 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  let _ = srv.close().await;
  drop(srv);
  drv.await.unwrap().unwrap();
}

#[cfg(feature = "websocket")]
#[tokio::test(start_paused = true)]
async fn connect_websocket_silent_server_times_out_by_response_head_clock() {
  use fulmar_proto::Phase;
  use fulmar_reactor::ClientOptions;

  type TokioRt = agnostic_lite::tokio::TokioRuntime;

  let (c_end, s_end) = link(1702, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  let mut srv = H2Server::with_limits(
    s_end,
    CoreLimits::for_server().with_enable_connect_protocol(true),
  );
  for _ in 0..10 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }

  let ws_task = tokio::spawn({
    let conn = conn.clone();
    async move {
      conn
        .connect_websocket::<TokioRt>("ws://sim.test/silent-ws", ClientOptions::new())
        .await
    }
  });
  for _ in 0..20 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if srv.streams().len() == 1 {
      break;
    }
  }
  let (&ws_sid, ws_st) = srv
    .streams()
    .iter()
    .next()
    .expect("connect_websocket stream");
  assert_eq!(ws_st.method(), Some("CONNECT"));
  assert_eq!(ws_st.protocol(), Some("websocket"));

  tokio::time::advance(Duration::from_secs(59)).await;
  yield_rounds(10).await;
  step_server(&mut srv);
  assert!(
    !ws_task.is_finished(),
    "connect_websocket must still wait at 59 s"
  );
  assert_eq!(srv.stream(ws_sid).unwrap().reset_code, None);

  tokio::time::advance(Duration::from_secs(1)).await;
  yield_rounds(10).await;
  step_server(&mut srv);
  assert!(
    ws_task.is_finished(),
    "connect_websocket must end after 60 s of silence"
  );
  let err = match ws_task.await.unwrap() {
    Ok(_) => panic!("expected connect_websocket timeout"),
    Err(err) => err,
  };
  assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::ResponseHead));
  assert_eq!(err.error().retry_class(), RetryClass::Unknown);
  for _ in 0..10 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if srv.stream(ws_sid).unwrap().reset_code.is_some() {
      break;
    }
  }
  assert_eq!(
    srv.stream(ws_sid).unwrap().reset_code,
    Some(H2Error::Cancel)
  );

  // Connection stays alive after `connect_websocket` timeout.
  let alive = tokio::spawn({
    let conn = conn.clone();
    async move {
      conn
        .send_request(Request::get("http://sim.test/alive-ws").unwrap())
        .await
    }
  });
  let mut alive_sid = None;
  for _ in 0..20 {
    yield_rounds(3).await;
    step_server(&mut srv);
    if let Some((&sid, _)) = srv
      .streams()
      .iter()
      .find(|(_, st)| st.path() == Some("/alive-ws"))
    {
      alive_sid = Some(sid);
      break;
    }
  }
  let alive_sid = alive_sid.expect("GET /alive-ws must open on live connection");
  srv
    .send_response(alive_sid, 200, &[], b"ok-ws".to_vec(), None)
    .unwrap();
  for _ in 0..20 {
    step_server(&mut srv);
    yield_rounds(3).await;
    if alive.is_finished() {
      break;
    }
  }
  let resp = alive.await.unwrap().expect("alive-ws response");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(1024).await.unwrap(), b"ok-ws");

  conn.shutdown();
  drop(conn);
  for _ in 0..10 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  let _ = srv.close().await;
  drop(srv);
  drv.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn connect_2xx_at_59s_stands_two_hours_later() {
  let (c_end, s_end) = link(1703, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));

  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);
  let mut server =
    ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
      .unwrap();

  let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel::<()>();
  let (answer_tx, answer_rx) = tokio::sync::oneshot::channel::<()>();
  let srv_task = tokio::spawn(async move {
    let ex = server.next_request().await.unwrap().unwrap();
    let (_req, responder) = ex.into_parts();
    let _ = arrived_tx.send(());
    let handler = tokio::spawn(async move {
      answer_rx.await.unwrap();
      let mut tun = responder
        .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
        .await
        .unwrap();
      let mut got = [0u8; 15];
      tun.read_exact(&mut got).await.unwrap();
      assert_eq!(&got, b"after-two-hours");
      tun.write_all(b"still-alive").await.unwrap();
      tun.close().await.unwrap();
      let mut eof = [0u8; 4];
      assert_eq!(tun.read(&mut eof).await.unwrap(), 0);
    });
    while server.next_request().await.unwrap().is_some() {}
    handler.await.unwrap();
  });

  let open_req = Request::get("http://sim.test/at-59s")
    .unwrap()
    .with_upgrade("echo")
    .unwrap();
  let open_task = tokio::spawn({
    let conn = conn.clone();
    async move { conn.open_tunnel(open_req).await }
  });
  arrived_rx.await.unwrap();

  // Advance to 59 s in steps so keepalive PINGs are answered cleanly.
  for step in [10, 10, 10, 10, 10, 9] {
    tokio::time::advance(Duration::from_secs(step)).await;
    yield_rounds(6).await;
  }
  assert!(
    !open_task.is_finished(),
    "open_tunnel must still be waiting at 59 s"
  );

  // Answer 200 at 59 s -> tunnel is established.
  answer_tx.send(()).unwrap();
  let Switch::Switched(head, mut tun) = open_task.await.unwrap().unwrap() else {
    panic!("expected Switched");
  };
  assert_eq!(head.status(), StatusCode::OK);

  // Stay completely silent for two hours (720 x 10 s so server keepalive PINGs stay answered).
  for _ in 0..(2 * 60 * 6) {
    tokio::time::advance(Duration::from_secs(10)).await;
    yield_rounds(6).await;
  }

  tun.write_all(b"after-two-hours").await.unwrap();
  tun.close().await.unwrap();
  let mut reply = Vec::new();
  tun.read_to_end(&mut reply).await.unwrap();
  assert_eq!(reply, b"still-alive");

  conn.shutdown();
  drop(conn);
  drv.await.unwrap().unwrap();
  srv_task.await.unwrap();
}

// =========================================================================
// 23. connect_ignores_expect_continue_and_transfers_100kb_both_ways
// =========================================================================

#[tokio::test(start_paused = true)]
async fn connect_ignores_expect_continue_and_transfers_100kb_both_ways() {
  const SIZE: usize = 100 * 1024;

  let mut c2s_payload = vec![0u8; SIZE];
  common::ByteStream::new(0x11).fill(&mut c2s_payload);
  let mut s2c_payload = vec![0u8; SIZE];
  common::ByteStream::new(0x22).fill(&mut s2c_payload);

  let (c_end, s_end) = link(1704, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  let mut srv = H2Server::with_limits(
    s_end,
    CoreLimits::for_server().with_enable_connect_protocol(true),
  );
  let s2c_for_srv = s2c_payload.clone();
  let c2s_for_srv = c2s_payload.clone();
  let srv_task = tokio::spawn(async move {
    let mut saw_headers = false;
    let mut saw_end = false;
    srv
      .run_script(|peer, ev| match ev {
        PeerEvent::Headers {
          stream_id,
          is_trailers: false,
          ..
        } => {
          let st = peer.stream(stream_id).expect("connect stream");
          assert_eq!(st.method(), Some("CONNECT"));
          assert_eq!(st.protocol(), Some("echo"));
          assert!(
            st.header("expect").is_none(),
            "CONNECT must not send an expect header on the wire: {:?}",
            st.headers
          );
          saw_headers = true;
          peer.send_response_head(stream_id, 200, &[], false).unwrap();
          peer.push_data(stream_id, s2c_for_srv.clone(), true);
          ScriptControl::Continue
        }
        PeerEvent::StreamEnded(stream_id) => {
          assert_eq!(
            peer.stream(stream_id).expect("stream").data,
            c2s_for_srv,
            "server must receive all 100 KB from client"
          );
          saw_end = true;
          ScriptControl::FlushAndClose
        }
        _ => ScriptControl::Continue,
      })
      .await;
    assert!(saw_headers, "server must observe CONNECT headers");
    assert!(saw_end, "server must observe client END_STREAM");
  });

  let req = Request::get("http://sim.test/expect")
    .unwrap()
    .with_upgrade("echo")
    .unwrap()
    .with_expect_continue(true);
  let Switch::Switched(head, tun) = conn.open_tunnel(req).await.unwrap() else {
    panic!("expected Switched");
  };
  assert_eq!(head.status(), StatusCode::OK);

  let (mut reader, mut writer) = tun.split();
  let write_side = async {
    writer.write_all(&c2s_payload).await.unwrap();
    writer.close().await.unwrap();
  };
  let read_side = async {
    let mut got = Vec::with_capacity(SIZE);
    reader.read_to_end(&mut got).await.unwrap();
    got
  };
  let ((), got_from_srv) = tokio::join!(write_side, read_side);
  assert_eq!(
    got_from_srv, s2c_payload,
    "client must receive all 100 KB from server"
  );
  drop((reader, writer));

  conn.shutdown();
  drop(conn);
  srv_task.await.unwrap();
  drv.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn tunnel_drop_after_flush_delivers_bytes_and_eof_and_unflushed_resets() {
  let (c_end, s_end) = link(1705, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);
  let mut srv = H2Server::with_limits(
    s_end,
    CoreLimits::for_server().with_enable_connect_protocol(true),
  );

  // 1. Write, flush, then drop BEFORE the driver task runs: all octets and END_STREAM arrive.
  let (sid1, mut tun1) = open_sim_tunnel(&mut srv, &conn, "/flushed-drop").await;
  tun1.write_all(b"flushed-over-h2").await.unwrap();
  tun1.flush().await.unwrap();
  drop(tun1);

  for _ in 0..30 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  let st1 = srv.stream(sid1).unwrap();
  assert_eq!(st1.reset_code, None, "flushed drop must not reset stream");
  assert!(st1.end_stream, "flushed drop must send END_STREAM");
  assert_eq!(st1.data, b"flushed-over-h2");
  srv.push_data(sid1, Vec::new(), true);
  step_server(&mut srv);

  // 2. Write without flush, then drop: peer observes RST_STREAM(CANCEL) and no END_STREAM.
  let (sid2, mut tun2) = open_sim_tunnel(&mut srv, &conn, "/unflushed-drop").await;
  tun2.write_all(b"half-message").await.unwrap();
  drop(tun2);

  for _ in 0..30 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  let st2 = srv.stream(sid2).unwrap();
  assert_eq!(st2.reset_code, Some(H2Error::Cancel));
  assert!(!st2.end_stream, "unflushed drop must not send END_STREAM");

  conn.shutdown();
  drop(conn);
  for _ in 0..30 {
    yield_rounds(3).await;
    step_server(&mut srv);
  }
  drv.await.unwrap().unwrap();
}

#[cfg(feature = "websocket")]
#[tokio::test(start_paused = true)]
async fn websocket_over_h2_sink_close_and_drop_delivers_1000() {
  use fulmar_reactor::{AcceptOptions, ClientOptions, CloseCode, Message};
  use futures_util::SinkExt;

  type TokioRt = agnostic_lite::tokio::TokioRuntime;

  let (c_end, s_end) = link(1706, Plan::new());
  let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);
  let mut server =
    ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
      .unwrap();

  let (close_code_tx, close_code_rx) = tokio::sync::oneshot::channel::<Option<CloseCode>>();
  let srv_task = tokio::spawn(async move {
    let ex = server.next_request().await.unwrap().unwrap();
    let (_req, responder) = ex.into_parts();
    let handler = tokio::spawn(async move {
      let mut ws = responder
        .into_websocket::<TokioRt>(AcceptOptions::new())
        .await
        .expect("server into_websocket");
      let Some(Ok(Message::Text(text))) = ws.next().await else {
        panic!("expected initial text frame");
      };
      assert_eq!(text, "hello");
      ws.send_text("world").await.unwrap();
      // Drain until the peer's Close frame arrives.
      let mut saw_err = None;
      while let Some(item) = ws.next().await {
        if let Err(err) = item {
          saw_err = Some(err);
          break;
        }
      }
      assert!(saw_err.is_none(), "unexpected server ws error: {saw_err:?}");
      let _ = close_code_tx.send(ws.closed().map(|c| c.code()));
    });
    while server.next_request().await.unwrap().is_some() {}
    handler.await.unwrap();
  });

  let (mut client_ws, _head) = conn
    .connect_websocket::<TokioRt>("ws://sim.test/ws-close", ClientOptions::new())
    .await
    .expect("client connect_websocket");
  client_ws.send_text("hello").await.unwrap();
  let Some(Ok(Message::Text(reply))) = client_ws.next().await else {
    panic!("expected text reply");
  };
  assert_eq!(reply, "world");

  // `SinkExt::close` runs `WebSocket::poll_close` (encodes Close(1000) and flushes) without
  // calling `AsyncWrite::poll_close` on the underlying `Tunnel`. Dropping `client_ws` right
  // away must still deliver Close(1000) to the server.
  SinkExt::close(&mut client_ws).await.unwrap();
  drop(client_ws);

  let server_code = tokio::time::timeout(Duration::from_secs(5), close_code_rx)
    .await
    .expect("server timed out waiting for WebSocket close")
    .unwrap();
  assert_eq!(
    server_code,
    Some(CloseCode::Normal),
    "server must observe CloseCode::Normal (1000) when client closes and drops WebSocket"
  );

  conn.shutdown();
  drop(conn);
  drv.await.unwrap().unwrap();
  srv_task.await.unwrap();
}

// =========================================================================
// 24. connect_websocket_error_paths_and_bad_200_reset
// =========================================================================

#[cfg(feature = "websocket")]
#[tokio::test(start_paused = true)]
async fn connect_websocket_error_paths_and_bad_200_reset() {
  use fulmar_reactor::ClientOptions;

  type TokioRt = agnostic_lite::tokio::TokioRuntime;

  // Part 1: invalid URIs, invalid extra headers, and peer without SETTINGS_ENABLE_CONNECT_PROTOCOL.
  {
    let (c_end, s_end) = link(1705, Plan::new());
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let mut srv = H2Server::with_limits(s_end, CoreLimits::for_server());
    let srv_task = tokio::spawn(async move {
      srv.run_script(|_, _| ScriptControl::Continue).await;
    });

    for bad_uri in ["not a uri", "http://sim.test/ws", "https://sim.test/ws"] {
      let err = match conn
        .connect_websocket::<TokioRt>(bad_uri, ClientOptions::new())
        .await
      {
        Ok(_) => panic!("non-ws or malformed URI must fail"),
        Err(err) => err,
      };
      assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
      assert!(err.into_parts().1.is_none());
    }

    for (name, value) in [("bad\r\nname", "v"), ("connection", "upgrade")] {
      let err = match conn
        .connect_websocket::<TokioRt>(
          "ws://sim.test/bad-extra",
          ClientOptions::new().with_extra_header(name, value),
        )
        .await
      {
        Ok(_) => panic!("forbidden or malformed extra header must fail"),
        Err(err) => err,
      };
      assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    }

    let err = match conn
      .connect_websocket::<TokioRt>("ws://sim.test/no-ext-connect", ClientOptions::new())
      .await
    {
      Ok(_) => panic!("peer without SETTINGS_ENABLE_CONNECT_PROTOCOL must fail"),
      Err(err) => err,
    };
    assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    assert_eq!(conn.stats().open(), 0);

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();
  }

  // Part 2: non-2xx refusal and invalid 200 OK response (resets tunnel with CANCEL, connection stays alive).
  {
    let (c_end, s_end) = link(1706, Plan::new());
    let c_stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(c_stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let mut srv = H2Server::with_limits(
      s_end,
      CoreLimits::for_server().with_enable_connect_protocol(true),
    );
    let saw_cancel = Arc::new(AtomicBool::new(false));
    let saw_cancel_srv = Arc::clone(&saw_cancel);
    let srv_task = tokio::spawn(async move {
      let mut bad_ws_sid: Option<StreamId> = None;
      srv
        .run_script(|peer, ev| match ev {
          PeerEvent::Headers {
            stream_id,
            is_trailers: false,
            ..
          } => {
            let st = peer.stream(stream_id).expect("stream");
            let path = st.path().unwrap_or("");
            match path {
              "/refused" => {
                peer
                  .send_response(
                    stream_id,
                    403,
                    &[("x-reason", "denied")],
                    b"no".to_vec(),
                    None,
                  )
                  .unwrap();
              }
              "/bad-200" => {
                bad_ws_sid = Some(stream_id);
                peer
                  .send_response_head(
                    stream_id,
                    200,
                    &[("sec-websocket-protocol", "rogue")],
                    false,
                  )
                  .unwrap();
              }
              "/alive" => {
                peer
                  .send_response(stream_id, 200, &[], b"still-ok".to_vec(), None)
                  .unwrap();
              }
              other => panic!("unexpected path {other}"),
            }
            ScriptControl::Continue
          }
          PeerEvent::Reset { stream_id, code } => {
            if Some(stream_id) == bad_ws_sid && code == H2Error::Cancel {
              saw_cancel_srv.store(true, Ordering::SeqCst);
            }
            ScriptControl::Continue
          }
          _ => ScriptControl::Continue,
        })
        .await;
    });

    // Non-2xx refusal carries the response head in Error::head().
    let err = match conn
      .connect_websocket::<TokioRt>("ws://sim.test/refused", ClientOptions::new())
      .await
    {
      Ok(_) => panic!("403 must fail connect_websocket"),
      Err(err) => err,
    };
    assert_eq!(err.error().kind(), ErrorKind::Protocol);
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    let head = err
      .error()
      .head()
      .expect("refusal must carry response head");
    assert_eq!(head.status(), StatusCode::FORBIDDEN);
    assert_eq!(head.fields().get("x-reason"), Some(b"denied".as_slice()));

    // 200 OK carrying an unrequested subprotocol fails with Protocol + head and resets with CANCEL.
    let err = match conn
      .connect_websocket::<TokioRt>(
        "ws://sim.test/bad-200",
        ClientOptions::new().with_subprotocols(["chat"]),
      )
      .await
    {
      Ok(_) => panic!("unrequested subprotocol must fail connect_websocket"),
      Err(err) => err,
    };
    assert_eq!(err.error().kind(), ErrorKind::Protocol);
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
    let head = err
      .error()
      .head()
      .expect("invalid 200 must carry response head");
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(
      head.fields().get("sec-websocket-protocol"),
      Some(b"rogue".as_slice())
    );

    // Connection remains healthy after both failures and resets the rejected tunnel cleanly.
    let resp = conn
      .send_request(Request::get("http://sim.test/alive").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"still-ok");
    assert_eq!(conn.stats().open(), 0);

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();
    assert!(
      saw_cancel.load(Ordering::SeqCst),
      "invalid 200 OK must reset the opened tunnel with Reason::Cancel"
    );
  }
}
