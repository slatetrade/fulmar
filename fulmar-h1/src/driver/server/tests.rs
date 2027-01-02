//! Unit tests for the HTTP/1.1 server driver, including `idle_is_small` and
//! `cfg(fulmar_loom)` exhaustive interleaving tests.

#[cfg(all(feature = "tokio", fulmar_loom))]
mod loom;

#[cfg(all(feature = "tokio", not(fulmar_loom)))]
mod idle {
  use super::super::{
    BodyWriter, Exchange, Responder, ServerConnection, ServerOptions, UpgradeError,
    core::{Link, NetClock},
  };
  use crate::driver::sync;
  use fulmar_net::NetStream;
  use fulmar_proto::{ConnectInfo, Response, StatusCode};
  use http_sim::{Caller, Plan, link};

  type TokioNet = agnostic_net::tokio::Net;

  fn assert_send<T: Send>() {}
  fn assert_send_static<T: Send + 'static>() {}

  #[tokio::test(start_paused = true)]
  async fn idle_is_small() {
    assert_send::<ServerConnection<TokioNet>>();
    assert_send_static::<Exchange<TokioNet>>();
    assert_send_static::<Responder<TokioNet>>();
    assert_send_static::<BodyWriter<TokioNet>>();
    assert_send_static::<UpgradeError<TokioNet>>();

    let link_size = std::mem::size_of::<Link<agnostic_net::tokio::TcpStream, NetClock<TokioNet>>>();
    assert!(
      link_size <= 1024,
      "idle Arc<Link> inner size must be at most 1024 bytes, got {link_size}"
    );

    let (client, server) = link(1, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = ServerConnection::<TokioNet>::new(
      NetStream::boxed(server, ConnectInfo::new(None)),
      &ServerOptions::new(),
    );

    // Check freshly constructed idle connection holds no window memory.
    {
      let core = sync::lock(&conn.inner.link.core);
      assert_eq!(core.output.staged_capacity(), 0);
      let io_dbg = format!("{:?}", core.io);
      assert!(
        io_dbg.contains("window_capacity: 0"),
        "expected empty receive window on fresh idle connection, got {io_dbg}"
      );
    }

    // Complete one keep-alive exchange and verify both windows return to 0 capacity.
    caller
      .send(b"GET /idle HTTP/1.1\r\nHost: example.com\r\n\r\n")
      .await
      .unwrap();
    let ex = conn.next_request().await.unwrap().expect("exchange");
    let (_req, resp) = ex.into_parts();
    resp
      .respond(Response::new(StatusCode::OK).with_body("ok"))
      .await
      .unwrap();
    let ans = caller.answer(false).await.expect("answer");
    assert_eq!(ans.status(), 200);
    assert_eq!(ans.body(), b"ok");

    {
      let core = sync::lock(&conn.inner.link.core);
      assert_eq!(
        core.output.staged_capacity(),
        0,
        "staging window must have no allocated memory when idle"
      );
      let io_dbg = format!("{:?}", core.io);
      assert!(
        io_dbg.contains("window_capacity: 0"),
        "receive window must have no allocated memory when idle, got {io_dbg}"
      );
    }
  }

  #[cfg(feature = "websocket")]
  #[tokio::test(start_paused = true)]
  async fn http_arc_dropped_after_websocket_handover() {
    use fulmar_reactor::AcceptOptions;
    use std::sync::Arc;

    let (client, server) = link(2, Plan::new());
    let mut caller = Caller::new(client);
    let mut conn = ServerConnection::<TokioNet>::new(
      NetStream::boxed(server, ConnectInfo::new(None)),
      &ServerOptions::new(),
    );
    let weak = Arc::downgrade(&conn.inner.link);

    caller
      .send(
        b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
      )
      .await
      .unwrap();

    let ex = conn.next_request().await.unwrap().expect("exchange");
    let (_req, resp) = ex.into_parts();
    let _ws = resp
      .into_websocket(AcceptOptions::new())
      .await
      .expect("into_websocket");

    let ans = caller.answer(false).await.expect("101");
    assert_eq!(ans.status(), 101);

    assert!(conn.next_request().await.unwrap().is_none());
    drop(conn);
    assert!(
      weak.upgrade().is_none(),
      "HTTP connection Arc must be gone once the loop sees None and exits"
    );
  }

  /// Verifies that `output_empty()` treats `io_failed == true` as having no
  /// remaining writable output, even when `output` is empty and `io` would
  /// otherwise still report pending sealed bytes, and that `BodyState::None`
  /// with a matching exchange number fails immediately instead of hanging.
  #[tokio::test(start_paused = true)]
  async fn failed_write_and_none_body_state_do_not_hang() {
    use super::super::core::BodyState;
    use fulmar_proto::{Error, ErrorKind, RetryClass};

    // 1. `output_empty()` returns true once `io_failed` is set, and `Core::settle_turn`
    //    / `Close::Now` can finish closing instead of waiting forever.
    {
      let (client, server) = link(2, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(server, ConnectInfo::new(None)),
        &ServerOptions::new(),
      );
      caller
        .send(b"GET /fail HTTP/1.1\r\nHost: h\r\n\r\n")
        .await
        .unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      {
        let mut core = sync::lock(&conn.inner.link.core);
        core.unflushed = true;
        assert!(!core.output_empty());
        core.io_failed = true;
        assert!(core.output_empty());
        core.unflushed = false;
        let now = core.now_monotonic();
        core.engine.handle_failed(now);
        core.record_conn_error(Error::new(ErrorKind::Io, RetryClass::Unknown));
        core.write_error = Some(Error::new(ErrorKind::Io, RetryClass::Unknown));
      }
      let werr = resp
        .respond(Response::new(StatusCode::OK).with_body("x"))
        .await
        .unwrap_err();
      assert_eq!(werr.kind(), ErrorKind::Io);
      let lerr = conn.next_request().await.unwrap_err();
      assert_eq!(lerr.kind(), ErrorKind::Io);
      assert!(conn.next_request().await.unwrap().is_none());
    }

    // 2. Late first read of an unread body after `body_state` became `None`
    //    (e.g. refused next request head) returns `Err(Closed)` immediately.
    {
      let (client, server) = link(3, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(server, ConnectInfo::new(None)),
        &ServerOptions::new(),
      );
      caller
        .send(b"POST /unread HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n")
        .await
        .unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (req, resp) = ex.into_parts();
      {
        let mut core = sync::lock(&conn.inner.link.core);
        core.body_state = BodyState::None;
      }
      let err = req.into_body().collect(64).await.unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Closed);
      drop(resp);
    }
  }

  #[tokio::test(start_paused = true)]
  async fn request_head_timeout_fires_when_second_read_blocks_after_partial_head() {
    use fulmar_proto::{ErrorKind, Phase, Timeouts};
    use futures_util::{AsyncRead, AsyncWrite};
    use std::{
      io,
      pin::Pin,
      sync::{Arc, Mutex},
      task::{Context, Poll},
      time::Duration,
    };

    struct PartialHeadDuplex {
      stage: u8,
      written: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for PartialHeadDuplex {
      fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        match self.stage {
          0 => {
            let chunk = b"GET / HTTP/1.1\r\n";
            let n = chunk.len().min(buf.len());
            buf[..n].copy_from_slice(&chunk[..n]);
            self.stage = 1;
            Poll::Ready(Ok(n))
          }
          1 => {
            self.stage = 2;
            Poll::Pending
          }
          2 => {
            let chunk = b"Host: example.org\r\n\r\n";
            let n = chunk.len().min(buf.len());
            buf[..n].copy_from_slice(&chunk[..n]);
            self.stage = 3;
            Poll::Ready(Ok(n))
          }
          _ => Poll::Ready(Ok(0)),
        }
      }
    }

    impl AsyncWrite for PartialHeadDuplex {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        self.written.lock().unwrap().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    let written = Arc::new(Mutex::new(Vec::new()));
    let duplex = PartialHeadDuplex {
      stage: 0,
      written: Arc::clone(&written),
    };
    let opts = ServerOptions::new()
      .with_timeouts(Timeouts::server().with_request_head(Some(Duration::from_secs(1))));
    let mut conn =
      ServerConnection::<TokioNet>::new(NetStream::boxed(duplex, ConnectInfo::new(None)), &opts);

    tokio::time::advance(Duration::from_secs(2)).await;

    let err = conn
      .next_request()
      .await
      .expect_err("expired partial head must time out with 408");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));

    let wire = String::from_utf8(written.lock().unwrap().clone()).unwrap();
    assert!(
      wire.starts_with("HTTP/1.1 408 "),
      "client must receive 408 Request Timeout, got: {wire:?}"
    );
  }

  #[tokio::test]
  async fn writer_panic_during_first_flush_still_returns_turn_for_pipelined_request() {
    use fulmar_proto::Timeouts;
    use futures_util::{AsyncRead, AsyncWrite};
    use std::{
      collections::VecDeque,
      io,
      pin::Pin,
      sync::{Arc, Mutex, PoisonError},
      task::{Context, Poll},
      time::Duration,
    };

    struct PanicState {
      rx: VecDeque<u8>,
      panicked: bool,
      written: Vec<u8>,
    }

    struct PanicOnceWriteDuplex {
      state: Arc<Mutex<PanicState>>,
    }

    impl AsyncRead for PanicOnceWriteDuplex {
      fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.rx.is_empty() {
          return Poll::Pending;
        }
        let n = st.rx.len().min(buf.len());
        for slot in &mut buf[..n] {
          *slot = st.rx.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
      }
    }

    impl AsyncWrite for PanicOnceWriteDuplex {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !st.panicked {
          st.panicked = true;
          drop(st);
          panic!("injected transport poll_write panic");
        }
        st.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    let pipelined =
      b"GET /first HTTP/1.1\r\nHost: example.com\r\n\r\nGET /second HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let state = Arc::new(Mutex::new(PanicState {
      rx: pipelined.iter().copied().collect(),
      panicked: false,
      written: Vec::new(),
    }));
    let duplex = PanicOnceWriteDuplex {
      state: Arc::clone(&state),
    };
    let opts = ServerOptions::new().with_timeouts(
      Timeouts::server()
        .with_request_head(None)
        .with_idle(None)
        .with_body(None)
        .with_write(None)
        .with_linger(None),
    );
    let mut conn =
      ServerConnection::<TokioNet>::new(NetStream::boxed(duplex, ConnectInfo::new(None)), &opts);

    let ex1 = conn.next_request().await.unwrap().expect("first request");
    let (req1, resp1) = ex1.into_parts();
    assert_eq!(req1.head().path(), "/first");

    let writer = tokio::spawn(async move {
      resp1
        .respond(Response::new(StatusCode::OK).with_body("first"))
        .await
    });
    let join_err = writer
      .await
      .expect_err("first poll_write must unwind the writer task");
    assert!(join_err.is_panic());

    let ex2 = tokio::time::timeout(Duration::from_secs(5), conn.next_request())
      .await
      .expect("connection loop hung after writer panic")
      .unwrap()
      .expect("second request");
    let (req2, resp2) = ex2.into_parts();
    assert_eq!(req2.head().path(), "/second");
    tokio::time::timeout(
      Duration::from_secs(5),
      resp2.respond(Response::new(StatusCode::OK).with_body("second")),
    )
    .await
    .expect("second response hung")
    .unwrap();

    let wire = String::from_utf8(
      state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .written
        .clone(),
    )
    .unwrap();
    assert!(
      wire.contains("first") && wire.contains("second"),
      "expected both responses on wire, got: {wire:?}"
    );
  }

  #[tokio::test]
  async fn empty_send_fails_after_connection_goes_away() {
    use fulmar_proto::{BodyLength, Bytes, ErrorKind, Response, StatusCode};
    use futures_util::{AsyncRead, AsyncWrite};
    use std::{
      collections::VecDeque,
      io,
      pin::Pin,
      sync::Arc,
      task::{Context, Poll},
    };

    struct FailWriteDuplex {
      rx: VecDeque<u8>,
      fail_writes: Arc<std::sync::atomic::AtomicBool>,
    }

    impl AsyncRead for FailWriteDuplex {
      fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        if self.rx.is_empty() {
          return Poll::Pending;
        }
        let n = self.rx.len().min(buf.len());
        for slot in &mut buf[..n] {
          *slot = self.rx.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
      }
    }

    impl AsyncWrite for FailWriteDuplex {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        if self.fail_writes.load(std::sync::atomic::Ordering::SeqCst) {
          return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "peer gone")));
        }
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    let fail_writes = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let duplex = FailWriteDuplex {
      rx: b"GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n"
        .iter()
        .copied()
        .collect(),
      fail_writes: Arc::clone(&fail_writes),
    };
    let opts = ServerOptions::new();
    let mut conn =
      ServerConnection::<TokioNet>::new(NetStream::boxed(duplex, ConnectInfo::new(None)), &opts);
    let ex = conn.next_request().await.unwrap().expect("request");
    let (_, resp) = ex.into_parts();

    let mut writer = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();
    // Empty send succeeds while the connection is alive.
    writer.send(Bytes::new()).await.unwrap();

    // Break the transport on the next write, then verify an empty send reports the failure
    // instead of returning Ok(()).
    fail_writes.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = writer.send(Bytes::copy_from_slice(b"x")).await.unwrap_err();
    assert_eq!(first.kind(), ErrorKind::Closed);
    let err = writer
      .send(Bytes::new())
      .await
      .expect_err("empty send must fail once the connection is gone");
    assert_eq!(err.kind(), ErrorKind::Closed);
  }

  #[tokio::test]
  async fn abort_cuts_unfinished_response_and_fails_every_handle() {
    use fulmar_proto::{BodyLength, Bytes, ErrorKind, Fields};
    use futures_util::{AsyncRead, AsyncWrite};
    use std::{
      collections::VecDeque,
      io,
      pin::Pin,
      sync::{Arc, Mutex},
      task::{Context, Poll},
    };

    struct RecordState {
      rx: VecDeque<u8>,
      written: Vec<u8>,
      write_blocked: bool,
      shutdown_called: bool,
      dropped: bool,
    }

    struct RecordDuplex(Arc<Mutex<RecordState>>);

    impl AsyncRead for RecordDuplex {
      fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        let mut st = self.0.lock().unwrap();
        if st.rx.is_empty() {
          return Poll::Pending;
        }
        let n = st.rx.len().min(buf.len());
        for slot in &mut buf[..n] {
          *slot = st.rx.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
      }
    }

    impl AsyncWrite for RecordDuplex {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        let mut st = self.0.lock().unwrap();
        if st.write_blocked {
          return Poll::Pending;
        }
        st.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let st = self.0.lock().unwrap();
        if st.write_blocked {
          return Poll::Pending;
        }
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.lock().unwrap().shutdown_called = true;
        Poll::Ready(Ok(()))
      }
    }

    impl Drop for RecordDuplex {
      fn drop(&mut self) {
        self.0.lock().unwrap().dropped = true;
      }
    }

    // 1. Mid-body streaming response: abort cuts without shutdown and fails BodyWriter.
    {
      let state = Arc::new(Mutex::new(RecordState {
        rx: b"GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n"
          .iter()
          .copied()
          .collect(),
        written: Vec::new(),
        write_blocked: false,
        shutdown_called: false,
        dropped: false,
      }));
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(RecordDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
        &ServerOptions::new(),
      );
      let ex = conn.next_request().await.unwrap().expect("request");
      let (_req, resp) = ex.into_parts();
      let mut writer = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Unknown,
        )
        .await
        .unwrap();
      writer.send(Bytes::copy_from_slice(b"part1")).await.unwrap();

      conn.abort();
      {
        let st = state.lock().unwrap();
        assert!(st.dropped, "abort must drop transport immediately");
        assert!(
          !st.shutdown_called,
          "mid-body abort must cut without clean shutdown"
        );
      }

      assert_eq!(
        writer
          .send(Bytes::copy_from_slice(b"part2"))
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::Closed
      );
      assert_eq!(
        writer.send(Bytes::new()).await.unwrap_err().kind(),
        ErrorKind::Closed
      );
      writer.closed().await;
      assert_eq!(
        writer.finish(None).await.unwrap_err().kind(),
        ErrorKind::Closed
      );
      assert!(conn.next_request().await.unwrap().is_none());
      conn.abort();
    }

    // 2. Unanswered exchange with unread body: abort shuts down cleanly and fails reader + responder.
    {
      let state = Arc::new(Mutex::new(RecordState {
        rx: b"POST /wait HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\n"
          .iter()
          .copied()
          .collect(),
        written: Vec::new(),
        write_blocked: false,
        shutdown_called: false,
        dropped: false,
      }));
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(RecordDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
        &ServerOptions::new(),
      );
      let ex = conn.next_request().await.unwrap().expect("request");
      let (req, mut resp) = ex.into_parts();

      conn.abort();
      {
        let st = state.lock().unwrap();
        assert!(st.dropped, "abort must drop transport immediately");
        assert!(
          st.shutdown_called,
          "unanswered exchange with no queued output must close with shutdown"
        );
      }

      assert_eq!(
        req.into_body().collect(64).await.unwrap_err().kind(),
        ErrorKind::Closed
      );
      assert_eq!(
        resp
          .inform(StatusCode::EARLY_HINTS, &Fields::new())
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::Closed
      );
      resp.peer_closed().await;
      assert_eq!(
        resp
          .respond(Response::new(StatusCode::OK))
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::Closed
      );
    }

    // 3. Mid-flush 101 upgrade: engine is already HandedOver while io still sits in Core.
    {
      let state = Arc::new(Mutex::new(RecordState {
        rx:
          b"GET /up HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n"
            .iter()
            .copied()
            .collect(),
        written: Vec::new(),
        write_blocked: true,
        shutdown_called: false,
        dropped: false,
      }));
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(RecordDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
        &ServerOptions::new(),
      );
      let ex = conn.next_request().await.unwrap().expect("request");
      let (_req, resp) = ex.into_parts();
      let mut up_head = Response::new(StatusCode::SWITCHING_PROTOCOLS).map_body(|_| ());
      up_head
        .head_mut()
        .fields_mut()
        .append("upgrade", b"echo")
        .unwrap();
      let mut up_fut = Box::pin(resp.upgrade(up_head));
      assert!(futures_util::poll!(up_fut.as_mut()).is_pending());

      conn.abort();
      {
        let st = state.lock().unwrap();
        assert!(st.dropped, "mid-flush upgrade abort must drop transport");
        assert!(
          !st.shutdown_called,
          "unsent 101 bytes must cut without clean shutdown"
        );
      }

      let err = up_fut.await.unwrap_err();
      assert_eq!(err.error().kind(), ErrorKind::Closed);
      assert!(err.into_responder().is_none());
    }
  }

  #[tokio::test]
  async fn abort_after_whole_answer_shuts_down_without_abort() {
    use futures_util::{AsyncRead, AsyncWrite};
    use std::{
      collections::VecDeque,
      io,
      pin::Pin,
      sync::{Arc, Mutex},
      task::{Context, Poll},
    };

    struct WholeState {
      rx: VecDeque<u8>,
      written: Vec<u8>,
      shutdown_called: bool,
      dropped: bool,
    }

    struct WholeDuplex(Arc<Mutex<WholeState>>);

    impl AsyncRead for WholeDuplex {
      fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        let mut st = self.0.lock().unwrap();
        if st.rx.is_empty() {
          return Poll::Pending;
        }
        let n = st.rx.len().min(buf.len());
        for slot in &mut buf[..n] {
          *slot = st.rx.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
      }
    }

    impl AsyncWrite for WholeDuplex {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        self.0.lock().unwrap().written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.lock().unwrap().shutdown_called = true;
        Poll::Ready(Ok(()))
      }
    }

    impl Drop for WholeDuplex {
      fn drop(&mut self) {
        self.0.lock().unwrap().dropped = true;
      }
    }

    let state = Arc::new(Mutex::new(WholeState {
      rx: b"GET /whole HTTP/1.1\r\nHost: example.com\r\n\r\n"
        .iter()
        .copied()
        .collect(),
      written: Vec::new(),
      shutdown_called: false,
      dropped: false,
    }));
    let mut conn = ServerConnection::<TokioNet>::new(
      NetStream::boxed(WholeDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
      &ServerOptions::new(),
    );
    let ex = conn.next_request().await.unwrap().expect("request");
    let (_req, resp) = ex.into_parts();
    resp
      .respond(Response::new(StatusCode::OK).with_body("whole-answer"))
      .await
      .unwrap();

    // Immediately force-end after the whole response flushed: stream must see shutdown, not abort.
    conn.abort();
    {
      let st = state.lock().unwrap();
      assert!(st.dropped, "transport must be dropped on abort");
      assert!(
        st.shutdown_called,
        "a whole response must end with clean shutdown, not abort"
      );
      let wire = String::from_utf8(st.written.clone()).unwrap();
      assert!(wire.contains("whole-answer"), "got: {wire:?}");
    }
    assert!(conn.next_request().await.unwrap().is_none());
  }

  #[tokio::test]
  async fn abort_after_completed_upgrade_leaves_stream_open() {
    use futures_util::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
    use std::{
      collections::VecDeque,
      io,
      pin::Pin,
      sync::{Arc, Mutex},
      task::{Context, Poll},
    };

    struct UpState {
      rx: VecDeque<u8>,
      written: Vec<u8>,
      shutdown_called: bool,
      dropped: bool,
    }

    struct UpDuplex(Arc<Mutex<UpState>>);

    impl AsyncRead for UpDuplex {
      fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        let mut st = self.0.lock().unwrap();
        if st.rx.is_empty() {
          return Poll::Pending;
        }
        let n = st.rx.len().min(buf.len());
        for slot in &mut buf[..n] {
          *slot = st.rx.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
      }
    }

    impl AsyncWrite for UpDuplex {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        self.0.lock().unwrap().written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.lock().unwrap().shutdown_called = true;
        Poll::Ready(Ok(()))
      }
    }

    impl Drop for UpDuplex {
      fn drop(&mut self) {
        self.0.lock().unwrap().dropped = true;
      }
    }

    let state = Arc::new(Mutex::new(UpState {
      rx: b"GET /up HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n"
        .iter()
        .copied()
        .collect(),
      written: Vec::new(),
      shutdown_called: false,
      dropped: false,
    }));
    let mut conn = ServerConnection::<TokioNet>::new(
      NetStream::boxed(UpDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
      &ServerOptions::new(),
    );
    let ex = conn.next_request().await.unwrap().expect("request");
    let (_req, resp) = ex.into_parts();
    let mut up_head = Response::new(StatusCode::SWITCHING_PROTOCOLS).map_body(|_| ());
    up_head
      .head_mut()
      .fields_mut()
      .append("upgrade", b"echo")
      .unwrap();
    let mut upgraded = resp.upgrade(up_head).await.unwrap();

    conn.abort();
    {
      let st = state.lock().unwrap();
      assert!(!st.dropped, "completed upgrade stream must stay open");
      assert!(!st.shutdown_called);
    }

    upgraded.write_all(b"tunnel-data").await.unwrap();
    upgraded.flush().await.unwrap();
    assert!(state.lock().unwrap().written.ends_with(b"tunnel-data"));
  }

  #[tokio::test]
  async fn abort_wakes_waiters_even_when_transport_drop_panics() {
    use fulmar_proto::{BodyLength, ErrorKind};
    use futures_util::{AsyncRead, AsyncWrite};
    use std::{
      collections::VecDeque,
      io,
      pin::Pin,
      sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
      },
      task::{Context, Poll, Wake, Waker},
    };

    struct CountWaker(AtomicUsize);
    impl Wake for CountWaker {
      fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
      }
      fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
      }
    }

    struct PanicDropDuplex {
      rx: VecDeque<u8>,
    }

    impl AsyncRead for PanicDropDuplex {
      fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        if self.rx.is_empty() {
          return Poll::Pending;
        }
        let n = self.rx.len().min(buf.len());
        for slot in &mut buf[..n] {
          *slot = self.rx.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
      }
    }

    impl AsyncWrite for PanicDropDuplex {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    impl Drop for PanicDropDuplex {
      fn drop(&mut self) {
        panic!("injected transport Drop panic");
      }
    }

    let duplex = PanicDropDuplex {
      rx: b"POST /p HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\n"
        .iter()
        .copied()
        .collect(),
    };
    let mut conn = ServerConnection::<TokioNet>::new(
      NetStream::boxed(duplex, ConnectInfo::new(None)),
      &ServerOptions::new(),
    );
    let ex = conn.next_request().await.unwrap().expect("request");
    let (req, resp) = ex.into_parts();
    let mut writer = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        BodyLength::Unknown,
      )
      .await
      .unwrap();

    // Park both a body reader and a writer closed-waiter before calling abort().
    let reader_wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
    let rw = Waker::from(Arc::clone(&reader_wakes));
    let mut rcx = Context::from_waker(&rw);
    let mut body_fut = Box::pin(req.into_body().collect(64));
    assert!(body_fut.as_mut().poll(&mut rcx).is_pending());

    let writer_wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
    let ww = Waker::from(Arc::clone(&writer_wakes));
    let mut wcx = Context::from_waker(&ww);
    let mut closed_fut = Box::pin(writer.closed());
    assert!(closed_fut.as_mut().poll(&mut wcx).is_pending());

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      conn.abort();
    }));
    assert!(panicked.is_err(), "transport Drop must panic");
    assert!(
      reader_wakes.0.load(Ordering::SeqCst) >= 1,
      "parked body reader must still be woken when transport Drop panics"
    );
    assert!(
      writer_wakes.0.load(Ordering::SeqCst) >= 1,
      "parked writer must still be woken when transport Drop panics"
    );

    assert_eq!(body_fut.await.unwrap_err().kind(), ErrorKind::Closed);
    closed_fut.await;
  }

  mod deferred_drops {
    use super::{
      ConnectInfo, Link, NetClock, NetStream, Response, ServerConnection, ServerOptions,
      StatusCode, TokioNet,
    };
    use fulmar_proto::{Body, BodyLength, Bytes, ErrorKind, Request};
    use futures_util::{AsyncRead, AsyncWrite};
    use std::{
      collections::VecDeque,
      io,
      pin::Pin,
      sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
      },
      task::{Context, Poll, Wake, Waker},
    };

    struct ProbeOwner {
      data: Vec<u8>,
      link: Arc<Link<agnostic_net::tokio::TcpStream, NetClock<TokioNet>>>,
      lock_was_free: Arc<AtomicBool>,
      dropped: Arc<AtomicUsize>,
      reenter_req: Option<Request>,
    }

    impl AsRef<[u8]> for ProbeOwner {
      fn as_ref(&self) -> &[u8] {
        &self.data
      }
    }

    impl Drop for ProbeOwner {
      fn drop(&mut self) {
        if self.link.core.try_lock().is_ok() {
          self.lock_was_free.store(true, Ordering::SeqCst);
          // Re-enter the same connection by dropping its unread request body.
          drop(self.reenter_req.take());
        } else if let Some(req) = self.reenter_req.take() {
          // Hand off to a detached thread so a regression assertion fails instead of deadlocking.
          let _ = std::thread::spawn(move || drop(req));
        }
        self.dropped.fetch_add(1, Ordering::SeqCst);
      }
    }

    fn make_probe(
      len: usize,
      link: &Arc<Link<agnostic_net::tokio::TcpStream, NetClock<TokioNet>>>,
      reenter_req: Option<Request>,
    ) -> (Bytes, Arc<AtomicBool>, Arc<AtomicUsize>) {
      let lock_was_free = Arc::new(AtomicBool::new(false));
      let dropped = Arc::new(AtomicUsize::new(0));
      let owner = ProbeOwner {
        data: vec![b'a'; len],
        link: Arc::clone(link),
        lock_was_free: Arc::clone(&lock_was_free),
        dropped: Arc::clone(&dropped),
        reenter_req,
      };
      let bytes = Bytes::try_from_owner(owner).ok().expect("from_owner");
      (bytes, lock_was_free, dropped)
    }

    struct ControlledState {
      rx: VecDeque<u8>,
      write_blocked: bool,
      write_fail: bool,
      dropped: bool,
    }

    impl ControlledState {
      fn new(rx: &[u8]) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
          rx: rx.iter().copied().collect(),
          write_blocked: false,
          write_fail: false,
          dropped: false,
        }))
      }
    }

    struct ControlledDuplex(Arc<Mutex<ControlledState>>);

    impl AsyncRead for ControlledDuplex {
      fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        let mut st = self.0.lock().unwrap();
        if st.rx.is_empty() {
          return Poll::Pending;
        }
        let n = st.rx.len().min(buf.len());
        for slot in &mut buf[..n] {
          *slot = st.rx.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
      }
    }

    impl AsyncWrite for ControlledDuplex {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        let st = self.0.lock().unwrap();
        if st.write_fail {
          return Poll::Ready(Err(io::Error::other("injected write error")));
        }
        if st.write_blocked {
          return Poll::Pending;
        }
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let st = self.0.lock().unwrap();
        if st.write_fail {
          return Poll::Ready(Err(io::Error::other("injected flush error")));
        }
        if st.write_blocked {
          return Poll::Pending;
        }
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    impl Drop for ControlledDuplex {
      fn drop(&mut self) {
        self.0.lock().unwrap().dropped = true;
      }
    }

    #[tokio::test]
    async fn coalesced_bytes_drop_outside_core_lock() {
      let state =
        ControlledState::new(b"POST /coalesce HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n");
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(ControlledDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
        &ServerOptions::new(),
      );
      let ex = conn.next_request().await.unwrap().expect("request");
      let (req, resp) = ex.into_parts();
      let (bytes, free, dropped) = make_probe(400, &conn.inner.link, Some(req));
      resp
        .respond(Response::new(StatusCode::OK).with_body(Body::full(bytes)))
        .await
        .unwrap();
      assert_eq!(dropped.load(Ordering::SeqCst), 1);
      assert!(
        free.load(Ordering::SeqCst),
        "coalesced Bytes dropped while Link::core was locked"
      );
    }

    #[tokio::test]
    async fn advanced_bytes_drop_outside_core_lock() {
      // Single un-coalesced (> 16 KiB) chunk retired in `Output::advance`.
      {
        let state =
          ControlledState::new(b"POST /advance HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n");
        let mut conn = ServerConnection::<TokioNet>::new(
          NetStream::boxed(ControlledDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
          &ServerOptions::new(),
        );
        let ex = conn.next_request().await.unwrap().expect("request");
        let (req, resp) = ex.into_parts();
        let (bytes, free, dropped) = make_probe(20 * 1024, &conn.inner.link, Some(req));
        resp
          .respond(Response::new(StatusCode::OK).with_body(Body::full(bytes)))
          .await
          .unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(
          free.load(Ordering::SeqCst),
          "Output::advance dropped Bytes while Link::core was locked"
        );
      }

      // Three 20 KiB chunks retired in one poll (`Retired::Many`).
      {
        let state = ControlledState::new(b"GET /multi HTTP/1.1\r\nHost: h\r\n\r\n");
        let mut conn = ServerConnection::<TokioNet>::new(
          NetStream::boxed(ControlledDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
          &ServerOptions::new(),
        );
        let ex = conn.next_request().await.unwrap().expect("request");
        let (_req, resp) = ex.into_parts();
        let mut writer = resp
          .start(
            Response::new(StatusCode::OK).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .unwrap();

        state.lock().unwrap().write_blocked = true;
        let (b1, f1, d1) = make_probe(20 * 1024, &conn.inner.link, None);
        let (b2, f2, d2) = make_probe(20 * 1024, &conn.inner.link, None);
        let (b3, f3, d3) = make_probe(20 * 1024, &conn.inner.link, None);
        writer.send(b1).await.unwrap();
        writer.send(b2).await.unwrap();
        writer.send(b3).await.unwrap();
        assert_eq!(d1.load(Ordering::SeqCst), 0);
        assert_eq!(d2.load(Ordering::SeqCst), 0);
        assert_eq!(d3.load(Ordering::SeqCst), 0);

        state.lock().unwrap().write_blocked = false;
        writer.finish(None).await.unwrap();
        for (i, (free, dropped)) in [(f1, d1), (f2, d2), (f3, d3)].into_iter().enumerate() {
          assert_eq!(dropped.load(Ordering::SeqCst), 1, "chunk {i} not dropped");
          assert!(
            free.load(Ordering::SeqCst),
            "chunk {i} dropped under Link::core lock"
          );
        }
      }
    }

    #[tokio::test]
    async fn head_response_bytes_drop_outside_core_lock() {
      let state = ControlledState::new(b"HEAD /head HTTP/1.1\r\nHost: h\r\n\r\n");
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(ControlledDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
        &ServerOptions::new(),
      );
      let ex = conn.next_request().await.unwrap().expect("request");
      let (_req, resp) = ex.into_parts();
      let (bytes, free, dropped) = make_probe(20 * 1024, &conn.inner.link, None);
      resp
        .respond(Response::new(StatusCode::OK).with_body(Body::full(bytes)))
        .await
        .unwrap();
      assert_eq!(dropped.load(Ordering::SeqCst), 1);
      assert!(
        free.load(Ordering::SeqCst),
        "HEAD body Bytes dropped under Link::core lock"
      );
    }

    #[tokio::test]
    async fn close_and_fail_drop_queued_bytes_outside_core_lock() {
      // 1. `conn.abort()` (`take_io`) while `Bytes` waits in `Output`.
      {
        let state =
          ControlledState::new(b"POST /abort HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n");
        let mut conn = ServerConnection::<TokioNet>::new(
          NetStream::boxed(ControlledDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
          &ServerOptions::new(),
        );
        let ex = conn.next_request().await.unwrap().expect("request");
        let (req, resp) = ex.into_parts();
        let mut writer = resp
          .start(
            Response::new(StatusCode::OK).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .unwrap();
        state.lock().unwrap().write_blocked = true;
        let (bytes, free, dropped) = make_probe(20 * 1024, &conn.inner.link, Some(req));
        writer.send(bytes).await.unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        conn.abort();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(
          free.load(Ordering::SeqCst),
          "conn.abort() dropped queued Bytes while Link::core was locked"
        );
        drop(writer);
      }

      // 2. Mid-body writer drop (`CutSending` -> `take_and_abort`) while `Bytes` waits.
      {
        let state =
          ControlledState::new(b"POST /cut HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n");
        let mut conn = ServerConnection::<TokioNet>::new(
          NetStream::boxed(ControlledDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
          &ServerOptions::new(),
        );
        let ex = conn.next_request().await.unwrap().expect("request");
        let (req, resp) = ex.into_parts();
        let mut writer = resp
          .start(
            Response::new(StatusCode::OK).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .unwrap();
        state.lock().unwrap().write_blocked = true;
        let (bytes, free, dropped) = make_probe(20 * 1024, &conn.inner.link, Some(req));
        writer.send(bytes).await.unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        drop(writer);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(
          free.load(Ordering::SeqCst),
          "BodyWriter::drop dropped queued Bytes while Link::core was locked"
        );
      }

      // 3. `Core::fail` (`Output::clear`) on write error while `Bytes` waits.
      {
        let state = ControlledState::new(
          b"POST /fail-clear HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n",
        );
        let mut conn = ServerConnection::<TokioNet>::new(
          NetStream::boxed(ControlledDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
          &ServerOptions::new(),
        );
        let ex = conn.next_request().await.unwrap().expect("request");
        let (req, resp) = ex.into_parts();
        let mut writer = resp
          .start(
            Response::new(StatusCode::OK).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .unwrap();
        state.lock().unwrap().write_fail = true;
        let (bytes, free, dropped) = make_probe(20 * 1024, &conn.inner.link, Some(req));
        let err = writer.send(bytes).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(
          free.load(Ordering::SeqCst),
          "Core::fail Output::clear dropped Bytes while Link::core was locked"
        );
        drop(writer);
      }
    }

    #[tokio::test]
    async fn panicking_bytes_drop_does_not_poison_or_skip_wakes() {
      struct CountWaker(AtomicUsize);
      impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
          self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
          self.0.fetch_add(1, Ordering::SeqCst);
        }
      }

      struct PanicBytesOwner(Vec<u8>);
      impl AsRef<[u8]> for PanicBytesOwner {
        fn as_ref(&self) -> &[u8] {
          &self.0
        }
      }
      impl Drop for PanicBytesOwner {
        fn drop(&mut self) {
          panic!("injected application Bytes Drop panic");
        }
      }

      let state =
        ControlledState::new(b"POST /panic-bytes HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\n");
      let mut conn = ServerConnection::<TokioNet>::new(
        NetStream::boxed(ControlledDuplex(Arc::clone(&state)), ConnectInfo::new(None)),
        &ServerOptions::new(),
      );
      let ex = conn.next_request().await.unwrap().expect("request");
      let (req, resp) = ex.into_parts();
      let mut writer = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Unknown,
        )
        .await
        .unwrap();
      state.lock().unwrap().write_blocked = true;
      let bytes = Bytes::try_from_owner(PanicBytesOwner(vec![b'p'; 20 * 1024]))
        .ok()
        .expect("from_owner");
      writer.send(bytes).await.unwrap();

      let reader_wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
      let rw = Waker::from(Arc::clone(&reader_wakes));
      let mut rcx = Context::from_waker(&rw);
      let mut body_fut = Box::pin(req.into_body().collect(64));
      assert!(body_fut.as_mut().poll(&mut rcx).is_pending());

      let writer_wakes = Arc::new(CountWaker(AtomicUsize::new(0)));
      let ww = Waker::from(Arc::clone(&writer_wakes));
      let mut wcx = Context::from_waker(&ww);
      let mut closed_fut = Box::pin(writer.closed());
      assert!(closed_fut.as_mut().poll(&mut wcx).is_pending());

      let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        conn.abort();
      }));
      assert!(panicked.is_err(), "application Bytes Drop must panic");
      assert!(
        !conn.inner.link.core.is_poisoned(),
        "Link::core must not be poisoned when application Bytes Drop panics"
      );
      assert!(
        state.lock().unwrap().dropped,
        "transport must already be closed when application Bytes Drop panics"
      );
      assert!(
        reader_wakes.0.load(Ordering::SeqCst) >= 1,
        "parked body reader must still be woken when application Bytes Drop panics"
      );
      assert!(
        writer_wakes.0.load(Ordering::SeqCst) >= 1,
        "parked writer must still be woken when application Bytes Drop panics"
      );

      assert_eq!(body_fut.await.unwrap_err().kind(), ErrorKind::Closed);
      closed_fut.await;
    }
  }

  mod fail_reset {
    use super::super::super::futures::ServerConnInner;
    use super::{ConnectInfo, NetClock, NetStream, Response, ServerOptions, StatusCode, TokioNet};
    use agnostic_net::{TcpListener as _, TcpStream as _};
    use fulmar_proto::{Body, BodyLength, Bytes, ErrorKind};
    use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
    use std::{
      fmt,
      future::Future,
      io,
      net::{Ipv4Addr, SocketAddr, SocketAddrV4},
      pin::Pin,
      sync::{Arc, Mutex},
      task::{Context, Poll},
      time::Duration,
    };

    struct FailWriteState {
      write_limit: Option<usize>,
      fail_next_write: bool,
      fail_after_one_write: bool,
      fail_reads: bool,
      fail_after_one_read: bool,
      linger_calls: Vec<Option<Duration>>,
    }

    impl FailWriteState {
      fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
          write_limit: None,
          fail_next_write: false,
          fail_after_one_write: false,
          fail_reads: false,
          fail_after_one_read: false,
          linger_calls: Vec::new(),
        }))
      }
    }

    struct FailWriteTcp {
      inner: agnostic_net::tokio::TcpStream,
      state: Arc<Mutex<FailWriteState>>,
    }

    struct FailWriteReuniteError(
      <agnostic_net::tokio::TcpStream as agnostic_net::TcpStream>::OwnedReadHalf,
      <agnostic_net::tokio::TcpStream as agnostic_net::TcpStream>::OwnedWriteHalf,
    );

    impl fmt::Debug for FailWriteReuniteError {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FailWriteReuniteError")
      }
    }

    impl fmt::Display for FailWriteReuniteError {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fail write reunite error")
      }
    }

    impl std::error::Error for FailWriteReuniteError {}

    impl agnostic_net::ReuniteError<FailWriteTcp> for FailWriteReuniteError {
      fn into_components(
        self,
      ) -> (
        <agnostic_net::tokio::TcpStream as agnostic_net::TcpStream>::OwnedReadHalf,
        <agnostic_net::tokio::TcpStream as agnostic_net::TcpStream>::OwnedWriteHalf,
      ) {
        (self.0, self.1)
      }
    }

    impl TryFrom<std::net::TcpStream> for FailWriteTcp {
      type Error = io::Error;

      fn try_from(_: std::net::TcpStream) -> Result<Self, Self::Error> {
        Err(io::Error::other("FailWriteTcp::try_from"))
      }
    }

    #[cfg(unix)]
    impl agnostic_net::os::AsFd for FailWriteTcp {
      fn as_fd(&self) -> agnostic_net::os::BorrowedFd<'_> {
        agnostic_net::os::AsFd::as_fd(&self.inner)
      }
    }

    #[cfg(unix)]
    impl agnostic_net::os::AsRawFd for FailWriteTcp {
      fn as_raw_fd(&self) -> agnostic_net::os::RawFd {
        agnostic_net::os::AsRawFd::as_raw_fd(&self.inner)
      }
    }

    #[cfg(windows)]
    impl agnostic_net::os::AsSocket for FailWriteTcp {
      fn as_socket(&self) -> agnostic_net::os::BorrowedSocket<'_> {
        agnostic_net::os::AsSocket::as_socket(&self.inner)
      }
    }

    #[cfg(windows)]
    impl agnostic_net::os::AsRawSocket for FailWriteTcp {
      fn as_raw_socket(&self) -> agnostic_net::os::RawSocket {
        agnostic_net::os::AsRawSocket::as_raw_socket(&self.inner)
      }
    }

    impl futures_util::AsyncRead for FailWriteTcp {
      fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let (fail_reads, fail_after) = {
          let st = this.state.lock().unwrap();
          (st.fail_reads, st.fail_after_one_read)
        };
        if fail_reads {
          return Poll::Ready(Err(io::Error::other("injected read error")));
        }
        let poll = futures_util::AsyncRead::poll_read(Pin::new(&mut this.inner), cx, buf);
        if fail_after && matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
          let mut st = this.state.lock().unwrap();
          st.fail_reads = true;
          st.fail_after_one_read = false;
        }
        poll
      }
    }

    impl futures_util::AsyncWrite for FailWriteTcp {
      fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let (fail_next, limit, fail_after) = {
          let st = this.state.lock().unwrap();
          (st.fail_next_write, st.write_limit, st.fail_after_one_write)
        };
        if fail_next {
          return Poll::Ready(Err(io::Error::other("injected write error")));
        }
        let slice = match limit {
          Some(max) => &buf[..buf.len().min(max)],
          None => buf,
        };
        let poll = futures_util::AsyncWrite::poll_write(Pin::new(&mut this.inner), cx, slice);
        if fail_after && matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
          let mut st = this.state.lock().unwrap();
          st.fail_next_write = true;
          st.fail_after_one_write = false;
        }
        poll
      }

      fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.state.lock().unwrap().fail_next_write {
          return Poll::Ready(Err(io::Error::other("injected flush error")));
        }
        futures_util::AsyncWrite::poll_flush(Pin::new(&mut this.inner), cx)
      }

      fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_util::AsyncWrite::poll_close(Pin::new(&mut self.get_mut().inner), cx)
      }
    }

    impl tokio::io::AsyncRead for FailWriteTcp {
      fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
      ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.state.lock().unwrap().fail_reads {
          return Poll::Ready(Err(io::Error::other("injected read error")));
        }
        tokio::io::AsyncRead::poll_read(Pin::new(&mut this.inner), cx, buf)
      }
    }

    impl tokio::io::AsyncWrite for FailWriteTcp {
      fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        futures_util::AsyncWrite::poll_write(self, cx, buf)
      }

      fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_util::AsyncWrite::poll_flush(self, cx)
      }

      fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_util::AsyncWrite::poll_close(self, cx)
      }
    }

    impl agnostic_net::TcpStream for FailWriteTcp {
      type Runtime = <agnostic_net::tokio::TcpStream as agnostic_net::TcpStream>::Runtime;
      type OwnedReadHalf =
        <agnostic_net::tokio::TcpStream as agnostic_net::TcpStream>::OwnedReadHalf;
      type OwnedWriteHalf =
        <agnostic_net::tokio::TcpStream as agnostic_net::TcpStream>::OwnedWriteHalf;
      type ReuniteError = FailWriteReuniteError;

      fn connect<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(
        _: A,
      ) -> impl Future<Output = io::Result<Self>> + Send
      where
        Self: Sized,
      {
        std::future::ready(Err(io::Error::other("FailWriteTcp::connect")))
      }

      fn connect_timeout(
        _: &SocketAddr,
        _: Duration,
      ) -> impl Future<Output = io::Result<Self>> + Send
      where
        Self: Sized,
      {
        std::future::ready(Err(io::Error::other("FailWriteTcp::connect_timeout")))
      }

      fn peek(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        self.inner.peek(buf)
      }

      fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
      }

      fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
      }

      fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.inner.set_ttl(ttl)
      }

      fn ttl(&self) -> io::Result<u32> {
        self.inner.ttl()
      }

      fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.inner.set_nodelay(nodelay)
      }

      fn nodelay(&self) -> io::Result<bool> {
        self.inner.nodelay()
      }

      fn is_write_vectored(&self) -> bool {
        false
      }

      fn into_split(self) -> (Self::OwnedReadHalf, Self::OwnedWriteHalf) {
        self.inner.into_split()
      }

      fn set_linger(&self, duration: Option<Duration>) -> io::Result<()> {
        self.state.lock().unwrap().linger_calls.push(duration);
        self.inner.set_linger(duration)
      }

      fn reunite(
        r: Self::OwnedReadHalf,
        w: Self::OwnedWriteHalf,
      ) -> Result<Self, Self::ReuniteError> {
        Err(FailWriteReuniteError(r, w))
      }
    }

    async fn loopback_pair() -> (
      agnostic_net::tokio::TcpStream,
      FailWriteTcp,
      Arc<Mutex<FailWriteState>>,
    ) {
      let bind_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
      let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind(bind_v4)
        .await
        .unwrap();
      let addr = listener.local_addr().unwrap();
      let (client, (server, _)) = futures_util::future::try_join(
        <TokioNet as agnostic_net::Net>::TcpStream::connect(addr),
        listener.accept(),
      )
      .await
      .unwrap();
      let state = FailWriteState::new();
      let wrapped = FailWriteTcp {
        inner: server,
        state: Arc::clone(&state),
      };
      (client, wrapped, state)
    }

    fn new_conn(tcp: FailWriteTcp) -> ServerConnInner<FailWriteTcp, NetClock<TokioNet>> {
      let opts = ServerOptions::new();
      ServerConnInner::new(
        NetStream::plain(tcp, ConnectInfo::new(None)),
        opts.limits(),
        opts.timeouts(),
        NetClock::<TokioNet>::new(),
      )
    }

    async fn read_until_contains(
      client: &mut agnostic_net::tokio::TcpStream,
      needle: &[u8],
    ) -> Vec<u8> {
      let mut got = Vec::new();
      let mut buf = [0u8; 512];
      tokio::time::timeout(Duration::from_secs(5), async {
        loop {
          let n = client.read(&mut buf).await.unwrap();
          assert!(n > 0, "unexpected clean EOF before {needle:?}, got {got:?}");
          got.extend_from_slice(&buf[..n]);
          if got.windows(needle.len()).any(|w| w == needle) {
            return;
          }
        }
      })
      .await
      .expect("timed out waiting for initial response prefix");
      got
    }

    async fn assert_peer_sees_reset(client: &mut agnostic_net::tokio::TcpStream) {
      let mut buf = [0u8; 512];
      tokio::time::timeout(Duration::from_secs(5), async {
        loop {
          match client.read(&mut buf).await {
            Ok(0) => panic!("peer observed clean EOF (FIN) instead of TCP reset"),
            Ok(_) => continue,
            Err(_) => return,
          }
        }
      })
      .await
      .expect("timed out waiting for peer TCP reset");
    }

    #[tokio::test]
    async fn http10_streaming_write_failure_resets_transport_on_loop_close() {
      let (mut client, server_tcp, state) = loopback_pair().await;
      let mut conn = new_conn(server_tcp);

      client
        .write_all(b"GET /h10 HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
      client.flush().await.unwrap();

      let (_req, resp) = conn.next_request().await.unwrap().expect("request");
      let mut writer = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Unknown,
        )
        .await
        .unwrap();
      writer.send(Bytes::from_static(b"prefix-")).await.unwrap();

      // Confirm the client received the HTTP/1.0 head and first body prefix over TCP.
      let prefix = read_until_contains(&mut client, b"prefix-").await;
      assert!(prefix.starts_with(b"HTTP/1.0 200 OK\r\n"));

      // Inject a write failure while the underlying OS socket is still healthy.
      state.lock().unwrap().fail_next_write = true;
      let werr = writer
        .send(Bytes::from_static(b"missing-tail"))
        .await
        .unwrap_err();
      assert_eq!(werr.kind(), ErrorKind::Io);

      // Keep `writer` alive so the loop's `Close::Now` with `io_failed` closes the socket.
      let cerr = conn.next_request().await.unwrap_err();
      assert_eq!(cerr.kind(), ErrorKind::Io);

      assert_eq!(
        state.lock().unwrap().linger_calls,
        vec![Some(Duration::ZERO)],
        "Close::Now behind a failed write must reset the transport with SO_LINGER(0)"
      );
      assert_peer_sees_reset(&mut client).await;
      drop(writer);
    }

    #[tokio::test]
    async fn buffered_respond_write_failure_resets_transport_across_closers() {
      enum Closer {
        LoopClose,
        Abort,
        CoreDrop,
      }

      for closer in [Closer::LoopClose, Closer::Abort, Closer::CoreDrop] {
        let (mut client, server_tcp, state) = loopback_pair().await;
        let mut conn = new_conn(server_tcp);

        client
          .write_all(b"GET /buf HTTP/1.0\r\n\r\n")
          .await
          .unwrap();
        client.flush().await.unwrap();

        let (req, resp) = conn.next_request().await.unwrap().expect("request");
        drop(req);
        {
          let mut st = state.lock().unwrap();
          st.write_limit = Some(48);
          st.fail_after_one_write = true;
        }

        // First write sends 48 bytes; second write fails while `output` still holds the rest,
        // even though `writer_state` is already `Complete`.
        let werr = resp
          .respond(
            Response::new(StatusCode::OK).with_body(Body::full(Bytes::from(vec![b'x'; 4096]))),
          )
          .await
          .unwrap_err();
        assert_eq!(werr.kind(), ErrorKind::Io);

        let initial = read_until_contains(&mut client, b"HTTP/1.0 200 OK").await;
        assert!(!initial.is_empty());

        match closer {
          Closer::LoopClose => {
            let cerr = conn.next_request().await.unwrap_err();
            assert_eq!(cerr.kind(), ErrorKind::Io);
          }
          Closer::Abort => {
            conn.abort();
          }
          Closer::CoreDrop => {
            drop(conn);
          }
        }

        assert_eq!(
          state.lock().unwrap().linger_calls,
          vec![Some(Duration::ZERO)],
          "failed buffered response must still reset transport after Core::fail clears output"
        );
        assert_peer_sees_reset(&mut client).await;
      }
    }

    #[tokio::test]
    async fn read_failure_before_response_does_not_reset_transport() {
      let (mut client, server_tcp, state) = loopback_pair().await;
      state.lock().unwrap().fail_after_one_read = true;
      let mut conn = new_conn(server_tcp);

      client
        .write_all(b"GET /partial HTTP/1.1\r\n")
        .await
        .unwrap();
      client.flush().await.unwrap();

      let cerr = conn.next_request().await.unwrap_err();
      assert_eq!(cerr.kind(), ErrorKind::Io);
      assert!(
        state.lock().unwrap().linger_calls.is_empty(),
        "read failure before any response starts must not set SO_LINGER(0)"
      );
    }
  }
}
