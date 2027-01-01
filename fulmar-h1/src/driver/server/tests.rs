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
  async fn response_date_follows_runtime_calendar() {
    use agnostic_lite::{LocalRuntimeLite, RuntimeLite};
    use std::{
      convert::Infallible,
      fmt,
      future::Future,
      io,
      net::{Ipv4Addr, Ipv6Addr, SocketAddr},
      pin::Pin,
      task::{Context, Poll},
      time::Duration,
    };

    type BaseRt = <TokioNet as agnostic_net::Net>::Runtime;
    type BaseTcp = <TokioNet as agnostic_net::Net>::TcpStream;

    #[derive(Clone, Copy)]
    struct FixedDateRt<const SECS: u64>;

    impl<const SECS: u64> LocalRuntimeLite for FixedDateRt<SECS> {
      type LocalSpawner = <BaseRt as LocalRuntimeLite>::LocalSpawner;
      type BlockingSpawner = <BaseRt as LocalRuntimeLite>::BlockingSpawner;
      type Instant = <BaseRt as LocalRuntimeLite>::Instant;
      type LocalInterval = <BaseRt as LocalRuntimeLite>::LocalInterval;
      type LocalSleep = <BaseRt as LocalRuntimeLite>::LocalSleep;
      type LocalDelay<F>
        = <BaseRt as LocalRuntimeLite>::LocalDelay<F>
      where
        F: Future;
      type LocalTimeout<F>
        = <BaseRt as LocalRuntimeLite>::LocalTimeout<F>
      where
        F: Future;

      fn new() -> Self {
        Self
      }

      fn name() -> &'static str {
        "fixed-date"
      }

      fn fqname() -> &'static str {
        "fixed-date"
      }

      fn block_on<F: Future>(f: F) -> F::Output {
        BaseRt::block_on(f)
      }

      fn unix_time() -> Option<Duration> {
        (SECS != u64::MAX).then_some(Duration::from_secs(SECS))
      }

      fn interval_local(interval: Duration) -> Self::LocalInterval {
        BaseRt::interval_local(interval)
      }

      fn interval_local_at(start: Self::Instant, period: Duration) -> Self::LocalInterval {
        BaseRt::interval_local_at(start, period)
      }

      fn sleep_local(duration: Duration) -> Self::LocalSleep {
        BaseRt::sleep_local(duration)
      }

      fn sleep_local_until(instant: Self::Instant) -> Self::LocalSleep {
        BaseRt::sleep_local_until(instant)
      }

      fn delay_local<F: Future>(duration: Duration, fut: F) -> Self::LocalDelay<F> {
        BaseRt::delay_local(duration, fut)
      }

      fn delay_local_at<F: Future>(deadline: Self::Instant, fut: F) -> Self::LocalDelay<F> {
        BaseRt::delay_local_at(deadline, fut)
      }

      fn timeout_local<F: Future>(duration: Duration, future: F) -> Self::LocalTimeout<F> {
        BaseRt::timeout_local(duration, future)
      }

      fn timeout_local_at<F: Future>(deadline: Self::Instant, future: F) -> Self::LocalTimeout<F> {
        BaseRt::timeout_local_at(deadline, future)
      }
    }

    impl<const SECS: u64> RuntimeLite for FixedDateRt<SECS> {
      type Spawner = <BaseRt as RuntimeLite>::Spawner;
      type AfterSpawner = <BaseRt as RuntimeLite>::AfterSpawner;
      type Interval = <BaseRt as RuntimeLite>::Interval;
      type Sleep = <BaseRt as RuntimeLite>::Sleep;
      type Delay<F>
        = <BaseRt as RuntimeLite>::Delay<F>
      where
        F: Future + Send;
      type Timeout<F>
        = <BaseRt as RuntimeLite>::Timeout<F>
      where
        F: Future + Send;

      fn yield_now() -> impl Future<Output = ()> + Send {
        BaseRt::yield_now()
      }

      fn interval(interval: Duration) -> Self::Interval {
        BaseRt::interval(interval)
      }

      fn interval_at(start: Self::Instant, period: Duration) -> Self::Interval {
        BaseRt::interval_at(start, period)
      }

      fn sleep(duration: Duration) -> Self::Sleep {
        BaseRt::sleep(duration)
      }

      fn sleep_until(instant: Self::Instant) -> Self::Sleep {
        BaseRt::sleep_until(instant)
      }

      fn delay<F: Future + Send>(duration: Duration, fut: F) -> Self::Delay<F> {
        BaseRt::delay(duration, fut)
      }

      fn delay_at<F: Future + Send>(deadline: Self::Instant, fut: F) -> Self::Delay<F> {
        BaseRt::delay_at(deadline, fut)
      }

      fn timeout<F: Future + Send>(duration: Duration, future: F) -> Self::Timeout<F> {
        BaseRt::timeout(duration, future)
      }

      fn timeout_at<F: Future + Send>(deadline: Self::Instant, future: F) -> Self::Timeout<F> {
        BaseRt::timeout_at(deadline, future)
      }
    }

    struct StubIo<const SECS: u64>(Infallible);

    #[derive(Debug)]
    struct StubReuniteErr<const SECS: u64>(Infallible);

    impl<const SECS: u64> fmt::Display for StubReuniteErr<SECS> {
      fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {}
      }
    }

    impl<const SECS: u64> std::error::Error for StubReuniteErr<SECS> {}

    impl<const SECS: u64> agnostic_net::ReuniteError<StubIo<SECS>> for StubReuniteErr<SECS> {
      fn into_components(
        self,
      ) -> (
        <StubIo<SECS> as agnostic_net::TcpStream>::OwnedReadHalf,
        <StubIo<SECS> as agnostic_net::TcpStream>::OwnedWriteHalf,
      ) {
        match self.0 {}
      }
    }

    #[cfg(unix)]
    impl<const SECS: u64> agnostic_net::os::AsFd for StubIo<SECS> {
      fn as_fd(&self) -> agnostic_net::os::BorrowedFd<'_> {
        match self.0 {}
      }
    }

    #[cfg(unix)]
    impl<const SECS: u64> agnostic_net::os::AsRawFd for StubIo<SECS> {
      fn as_raw_fd(&self) -> agnostic_net::os::RawFd {
        match self.0 {}
      }
    }

    #[cfg(windows)]
    impl<const SECS: u64> agnostic_net::os::AsSocket for StubIo<SECS> {
      fn as_socket(&self) -> agnostic_net::os::BorrowedSocket<'_> {
        match self.0 {}
      }
    }

    #[cfg(windows)]
    impl<const SECS: u64> agnostic_net::os::AsRawSocket for StubIo<SECS> {
      fn as_raw_socket(&self) -> agnostic_net::os::RawSocket {
        match self.0 {}
      }
    }

    impl<const SECS: u64> TryFrom<std::net::TcpStream> for StubIo<SECS> {
      type Error = io::Error;
      fn try_from(_: std::net::TcpStream) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
      }
    }

    impl<const SECS: u64> TryFrom<std::net::TcpListener> for StubIo<SECS> {
      type Error = io::Error;
      fn try_from(_: std::net::TcpListener) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
      }
    }

    impl<const SECS: u64> TryFrom<std::net::UdpSocket> for StubIo<SECS> {
      type Error = io::Error;
      fn try_from(_: std::net::UdpSocket) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
      }
    }

    impl<const SECS: u64> agnostic_net::io::futures_io::AsyncRead for StubIo<SECS> {
      fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        match self.0 {}
      }
    }

    impl<const SECS: u64> agnostic_net::io::futures_io::AsyncWrite for StubIo<SECS> {
      fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
      ) -> Poll<io::Result<usize>> {
        match self.0 {}
      }
      fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0 {}
      }
      fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0 {}
      }
    }

    impl<const SECS: u64> agnostic_net::io::tokio_io::AsyncRead for StubIo<SECS> {
      fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut agnostic_net::io::tokio_io::ReadBuf<'_>,
      ) -> Poll<io::Result<()>> {
        match self.0 {}
      }
    }

    impl<const SECS: u64> agnostic_net::io::tokio_io::AsyncWrite for StubIo<SECS> {
      fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
      ) -> Poll<io::Result<usize>> {
        match self.0 {}
      }
      fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0 {}
      }
      fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0 {}
      }
    }

    impl<const SECS: u64> agnostic_net::TcpStream for StubIo<SECS> {
      type Runtime = FixedDateRt<SECS>;
      type OwnedReadHalf = <BaseTcp as agnostic_net::TcpStream>::OwnedReadHalf;
      type OwnedWriteHalf = <BaseTcp as agnostic_net::TcpStream>::OwnedWriteHalf;
      type ReuniteError = StubReuniteErr<SECS>;

      async fn connect<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(_: A) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
      }
      async fn connect_timeout(_: &SocketAddr, _: Duration) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
      }
      async fn peek(&self, _: &mut [u8]) -> io::Result<usize> {
        match self.0 {}
      }
      fn local_addr(&self) -> io::Result<SocketAddr> {
        match self.0 {}
      }
      fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self.0 {}
      }
      fn set_ttl(&self, _: u32) -> io::Result<()> {
        match self.0 {}
      }
      fn ttl(&self) -> io::Result<u32> {
        match self.0 {}
      }
      fn set_nodelay(&self, _: bool) -> io::Result<()> {
        match self.0 {}
      }
      fn nodelay(&self) -> io::Result<bool> {
        match self.0 {}
      }
      fn into_split(self) -> (Self::OwnedReadHalf, Self::OwnedWriteHalf) {
        match self.0 {}
      }
      fn reunite(
        _: Self::OwnedReadHalf,
        _: Self::OwnedWriteHalf,
      ) -> Result<Self, Self::ReuniteError> {
        unreachable!("stub")
      }
    }

    struct StubIncoming<const SECS: u64>;

    impl<const SECS: u64> futures_util::stream::Stream for StubIncoming<SECS> {
      type Item = io::Result<StubIo<SECS>>;
      fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(None)
      }
    }

    impl<const SECS: u64> agnostic_net::TcpListener for StubIo<SECS> {
      type Runtime = FixedDateRt<SECS>;
      type Stream = StubIo<SECS>;
      type Incoming<'a> = StubIncoming<SECS>;

      async fn bind<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(_: A) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
      }
      async fn accept(&self) -> io::Result<(Self::Stream, SocketAddr)> {
        match self.0 {}
      }
      fn incoming(&self) -> Self::Incoming<'_> {
        StubIncoming
      }
      fn into_incoming(
        self,
      ) -> impl futures_util::stream::Stream<Item = io::Result<Self::Stream>> + Send {
        let _ = self;
        StubIncoming
      }
      fn local_addr(&self) -> io::Result<SocketAddr> {
        match self.0 {}
      }
      fn set_ttl(&self, _: u32) -> io::Result<()> {
        match self.0 {}
      }
      fn ttl(&self) -> io::Result<u32> {
        match self.0 {}
      }
    }

    impl<const SECS: u64> agnostic_net::UdpSocket for StubIo<SECS> {
      type Runtime = FixedDateRt<SECS>;

      async fn bind<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(_: A) -> io::Result<Self> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
      }
      async fn connect<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(
        &self,
        _: A,
      ) -> io::Result<()> {
        match self.0 {}
      }
      fn local_addr(&self) -> io::Result<SocketAddr> {
        match self.0 {}
      }
      fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self.0 {}
      }
      async fn recv(&self, _: &mut [u8]) -> io::Result<usize> {
        match self.0 {}
      }
      async fn recv_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self.0 {}
      }
      async fn send(&self, _: &[u8]) -> io::Result<usize> {
        match self.0 {}
      }
      async fn send_to<A: agnostic_net::ToSocketAddrs<Self::Runtime>>(
        &self,
        _: &[u8],
        _: A,
      ) -> io::Result<usize> {
        match self.0 {}
      }
      async fn peek(&self, _: &mut [u8]) -> io::Result<usize> {
        match self.0 {}
      }
      async fn peek_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self.0 {}
      }
      fn join_multicast_v4(&self, _: Ipv4Addr, _: Ipv4Addr) -> io::Result<()> {
        match self.0 {}
      }
      fn join_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        match self.0 {}
      }
      fn leave_multicast_v4(&self, _: Ipv4Addr, _: Ipv4Addr) -> io::Result<()> {
        match self.0 {}
      }
      fn leave_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        match self.0 {}
      }
      fn multicast_loop_v4(&self) -> io::Result<bool> {
        match self.0 {}
      }
      fn set_multicast_loop_v4(&self, _: bool) -> io::Result<()> {
        match self.0 {}
      }
      fn multicast_ttl_v4(&self) -> io::Result<u32> {
        match self.0 {}
      }
      fn set_multicast_ttl_v4(&self, _: u32) -> io::Result<()> {
        match self.0 {}
      }
      fn multicast_loop_v6(&self) -> io::Result<bool> {
        match self.0 {}
      }
      fn set_multicast_loop_v6(&self, _: bool) -> io::Result<()> {
        match self.0 {}
      }
      fn set_ttl(&self, _: u32) -> io::Result<()> {
        match self.0 {}
      }
      fn ttl(&self) -> io::Result<u32> {
        match self.0 {}
      }
      fn set_broadcast(&self, _: bool) -> io::Result<()> {
        match self.0 {}
      }
      fn broadcast(&self) -> io::Result<bool> {
        match self.0 {}
      }
      fn poll_recv_from(
        &self,
        _: &mut Context<'_>,
        _: &mut [u8],
      ) -> Poll<io::Result<(usize, SocketAddr)>> {
        match self.0 {}
      }
      fn poll_send_to(
        &self,
        _: &mut Context<'_>,
        _: &[u8],
        _: SocketAddr,
      ) -> Poll<io::Result<usize>> {
        match self.0 {}
      }
    }

    struct FixedDateNet<const SECS: u64>;

    impl<const SECS: u64> agnostic_net::Net for FixedDateNet<SECS> {
      type Runtime = FixedDateRt<SECS>;
      type TcpListener = StubIo<SECS>;
      type TcpStream = StubIo<SECS>;
      type UdpSocket = StubIo<SECS>;
    }

    async fn exchange_date<const SECS: u64>(seed: u64, custom_date: Option<&str>) -> String {
      let (client, server) = link(seed, Plan::new());
      let mut caller = Caller::new(client);
      let mut conn = ServerConnection::<FixedDateNet<SECS>>::new(
        NetStream::<StubIo<SECS>>::boxed(server, ConnectInfo::new(None)),
        &ServerOptions::new(),
      );
      caller
        .send(b"GET /date HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
      let ex = conn.next_request().await.unwrap().expect("exchange");
      let (_req, resp) = ex.into_parts();
      let mut response = Response::new(StatusCode::OK).with_body("ok");
      if let Some(val) = custom_date {
        response = response.with_field("date", val).unwrap();
      }
      resp.respond(response).await.unwrap();
      let ans = caller.answer(false).await.expect("answer");
      assert_eq!(ans.status(), 200);
      std::str::from_utf8(ans.head()).unwrap().to_owned()
    }

    let fixed_head = exchange_date::<784_111_777>(41, None).await;
    assert!(
      fixed_head.contains("\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n"),
      "expected fixed calendar Date header, got: {fixed_head:?}"
    );

    let no_clock_head = exchange_date::<{ u64::MAX }>(42, None).await;
    assert!(
      !no_clock_head.to_ascii_lowercase().contains("\r\ndate:"),
      "server without calendar must omit Date header, got: {no_clock_head:?}"
    );

    let custom_head =
      exchange_date::<{ u64::MAX }>(43, Some("Wed, 21 Oct 2015 07:28:00 GMT")).await;
    assert!(
      custom_head.contains("\r\ndate: Wed, 21 Oct 2015 07:28:00 GMT\r\n"),
      "handler-supplied Date must still go out without runtime calendar, got: {custom_head:?}"
    );

    // 408 Request Timeout and 431 Request Header Fields Too Large omit Date when unix_time() is None.
    {
      let (client, server) = link(44, Plan::new());
      let mut caller = Caller::new(client);
      let opts = ServerOptions::new().with_timeouts(
        fulmar_proto::Timeouts::server().with_request_head(Some(Duration::from_secs(1))),
      );
      let mut conn = ServerConnection::<FixedDateNet<{ u64::MAX }>>::new(
        NetStream::<StubIo<{ u64::MAX }>>::boxed(server, ConnectInfo::new(None)),
        &opts,
      );
      caller.send(b"GET /half HTTP/1.1\r\n").await.unwrap();
      let next = tokio::spawn(async move { conn.next_request().await });
      tokio::task::yield_now().await;
      tokio::time::advance(Duration::from_secs(2)).await;
      let err = next.await.unwrap().expect_err("expected 408 timeout");
      assert_eq!(
        err.kind(),
        fulmar_proto::ErrorKind::Timeout(fulmar_proto::Phase::RequestHead)
      );
      let ans = caller.answer(false).await.expect("408 answer");
      assert_eq!(ans.status(), 408);
      let head = std::str::from_utf8(ans.head()).unwrap();
      assert!(
        !head.to_ascii_lowercase().contains("\r\ndate:"),
        "408 without calendar must omit Date header, got: {head:?}"
      );
    }

    {
      let (client, server) = link(45, Plan::new());
      let mut caller = Caller::new(client);
      let opts =
        ServerOptions::new().with_limits(fulmar_proto::Limits::server().with_max_head_bytes(64));
      let mut conn = ServerConnection::<FixedDateNet<{ u64::MAX }>>::new(
        NetStream::<StubIo<{ u64::MAX }>>::boxed(server, ConnectInfo::new(None)),
        &opts,
      );
      let big = format!(
        "GET / HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n\r\n",
        "a".repeat(256)
      );
      caller.send(big.as_bytes()).await.unwrap();
      let _ = conn.next_request().await;
      let ans = caller.answer(false).await.expect("431 answer");
      assert_eq!(ans.status(), 431);
      let head = std::str::from_utf8(ans.head()).unwrap();
      assert!(
        !head.to_ascii_lowercase().contains("\r\ndate:"),
        "431 without calendar must omit Date header, got: {head:?}"
      );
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
}
