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
}
