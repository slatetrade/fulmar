//! Shared loopback and hyper interoperability scenarios run under both
//! `tokio` and `smol`.

use bytes::Bytes as HyperBytes;
use fulmar_h1::{
  ClientConnection, ClientOptions, ConnectInfo, ErrorKind, Exclusive, H1Connection, Net, NetStream,
  Request, Switch,
};
use fulmar_net::LazyTimer;
use fulmar_proto::{Body, Bytes, Fields, Method, RetryClass, StatusCode};
use futures_util::{AsyncReadExt, AsyncWriteExt};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use hyper::{
  HeaderMap, Request as HyperRequest, Response as HyperResponse, StatusCode as HyperStatus,
  body::Incoming,
  header::{HeaderName, HeaderValue},
  server::conn::http1,
  service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{
  collections::VecDeque,
  convert::Infallible,
  future::poll_fn,
  io::{Read, Write},
  net::{SocketAddr, TcpListener as StdTcpListener},
  pin::Pin,
  sync::mpsc,
  task::{Context, Poll, Waker},
  thread,
  time::Duration,
};

async fn nap<N: Net>(dur: Duration) {
  let mut timer = LazyTimer::<N::Runtime>::new();
  let deadline = LazyTimer::<N::Runtime>::now() + dur;
  poll_fn(|cx| timer.poll(cx, LazyTimer::<N::Runtime>::now(), Some(deadline))).await;
}

async fn connect_plain<N: Net>(addr: SocketAddr) -> NetStream<N::TcpStream> {
  let tcp = <N::TcpStream as agnostic_net::TcpStream>::connect(addr)
    .await
    .expect("loopback connect");
  NetStream::plain(tcp, ConnectInfo::new(None))
}

fn read_until_double_crlf(stream: &mut std::net::TcpStream) -> Vec<u8> {
  let mut buf = Vec::new();
  let mut chunk = [0u8; 512];
  loop {
    let n = stream.read(&mut chunk).expect("peer read head");
    assert!(n > 0, "unexpected EOF while reading request head");
    buf.extend_from_slice(&chunk[..n]);
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
      return buf;
    }
  }
}

/// Tests idle `poll_spoiled` over loopback: `Pending` when idle, unchanged by an
/// empty `\r\n` line, and `Ready` on peer close, reset, or unsolicited bytes.
pub async fn run_spoiled<N: Net>() {
  // 1. Idle -> Pending, empty line `\r\n` -> still Pending, then peer clean close -> Ready.
  {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (tx, rx) = mpsc::channel::<&'static str>();

    let peer = thread::spawn(move || {
      let (mut stream, _) = listener.accept().expect("accept");
      assert_eq!(rx.recv().unwrap(), "crlf");
      stream.write_all(b"\r\n").expect("write crlf");
      stream.flush().expect("flush");
      assert_eq!(rx.recv().unwrap(), "close");
      drop(stream);
    });

    let stream = connect_plain::<N>(addr).await;
    let mut conn = H1Connection::<N, ()>::new(stream, &ClientOptions::new());

    {
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      assert!(conn.poll_spoiled(&mut cx).is_pending());
    }

    tx.send("crlf").unwrap();
    nap::<N>(Duration::from_millis(40)).await;
    {
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      assert!(
        conn.poll_spoiled(&mut cx).is_pending(),
        "empty CRLF line must not spoil idle connection"
      );
    }

    tx.send("close").unwrap();
    poll_fn(|cx| conn.poll_spoiled(cx)).await;
    peer.join().expect("peer thread");
  }

  // 2. Peer TCP reset -> Ready.
  {
    let (addr_tx, addr_rx) = mpsc::sync_channel::<SocketAddr>(1);
    let (go_tx, go_rx) = mpsc::sync_channel::<()>(1);

    let peer = thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio peer runtime");
      rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
          .await
          .expect("bind");
        addr_tx.send(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().await.expect("accept");
        go_rx.recv().unwrap();
        // SO_LINGER(0) never blocks and emits an immediate TCP RST on drop.
        #[allow(deprecated)]
        let _ = stream.set_linger(Some(Duration::ZERO));
        drop(stream);
      });
    });

    let addr = addr_rx.recv().unwrap();
    let stream = connect_plain::<N>(addr).await;
    let mut conn = H1Connection::<N, ()>::new(stream, &ClientOptions::new());

    {
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      assert!(conn.poll_spoiled(&mut cx).is_pending());
    }

    go_tx.send(()).unwrap();
    poll_fn(|cx| conn.poll_spoiled(cx)).await;
    peer.join().expect("peer thread");
  }

  // 3. Peer sends an unsolicited non-empty byte -> Ready.
  {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (tx, rx) = mpsc::channel::<&'static str>();

    let peer = thread::spawn(move || {
      let (mut stream, _) = listener.accept().expect("accept");
      assert_eq!(rx.recv().unwrap(), "byte");
      stream.write_all(b"X").expect("write byte");
      stream.flush().expect("flush");
      let _ = rx.recv();
    });

    let stream = connect_plain::<N>(addr).await;
    let mut conn = H1Connection::<N, ()>::new(stream, &ClientOptions::new());

    {
      let waker = Waker::noop();
      let mut cx = Context::from_waker(waker);
      assert!(conn.poll_spoiled(&mut cx).is_pending());
    }

    tx.send("byte").unwrap();
    poll_fn(|cx| conn.poll_spoiled(cx)).await;
    let _ = tx.send("done");
    peer.join().expect("peer thread");
  }
}

/// Tests `ClientConnection::upgrade` over loopback: 101 with early trailing
/// bytes, 200 refusal closing behind its body, request with body, and request
/// without `protocol()`.
pub async fn run_upgrade_switches_or_not<N: Net>() {
  // 1. 101 Switching Protocols with early bytes arriving right behind the head.
  {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let peer = thread::spawn(move || {
      let (mut stream, _) = listener.accept().expect("accept");
      let req = read_until_double_crlf(&mut stream);
      let req_lower = String::from_utf8_lossy(&req).to_ascii_lowercase();
      assert!(req_lower.contains("connection: upgrade"));
      assert!(req_lower.contains("upgrade: demo/1"));
      stream
        .write_all(
          b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: demo/1\r\n\r\nEARLY-BYTES",
        )
        .expect("write 101");
      stream.flush().expect("flush");

      let mut ping = [0u8; 4];
      stream.read_exact(&mut ping).expect("read ping");
      assert_eq!(&ping, b"ping");
      stream.write_all(b"pong").expect("write pong");
      stream.flush().expect("flush");
    });

    let stream = connect_plain::<N>(addr).await;
    let conn = ClientConnection::<N>::new(stream, &ClientOptions::new());
    let req = Request::get(&format!("http://{addr}/ws"))
      .unwrap()
      .with_upgrade("demo/1")
      .unwrap();
    match conn.upgrade(req).await.expect("upgrade 101") {
      Switch::Switched(head, mut upgraded) => {
        assert_eq!(head.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert!(upgraded.info().version().is_some());
        let mut early = [0u8; 11];
        upgraded.read_exact(&mut early).await.expect("read early");
        assert_eq!(&early, b"EARLY-BYTES");
        upgraded.write_all(b"ping").await.expect("write ping");
        upgraded.flush().await.expect("flush ping");
        let mut pong = [0u8; 4];
        upgraded.read_exact(&mut pong).await.expect("read pong");
        assert_eq!(&pong, b"pong");
        let _inner = upgraded.into_stream();
      }
      Switch::Refused(_) => panic!("expected Switch::Switched"),
    }
    peer.join().expect("peer thread");
  }

  // 2. 200 OK refusal: body is read and connection closes behind it.
  {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let peer = thread::spawn(move || {
      let (mut stream, _) = listener.accept().expect("accept");
      let _ = read_until_double_crlf(&mut stream);
      stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nrefused")
        .expect("write 200");
      stream.flush().expect("flush");
      let mut eof = [0u8; 8];
      let n = stream.read(&mut eof).expect("read eof");
      assert_eq!(n, 0, "connection must close behind refused upgrade body");
    });

    let stream = connect_plain::<N>(addr).await;
    let conn = ClientConnection::<N>::new(stream, &ClientOptions::new());
    let req = Request::get(&format!("http://{addr}/ws"))
      .unwrap()
      .with_upgrade("demo/1")
      .unwrap();
    match conn.upgrade(req).await.expect("upgrade refused") {
      Switch::Refused(resp) => {
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect(64).await.expect("collect refused");
        assert_eq!(body, b"refused");
      }
      Switch::Switched(_, _) => panic!("expected Switch::Refused"),
    }
    peer.join().expect("peer thread");
  }

  // 3. Upgrade request carrying a body is rejected with InvalidMessage, Unprocessed.
  {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let peer = thread::spawn(move || {
      let (mut stream, _) = listener.accept().expect("accept");
      let mut buf = [0u8; 8];
      assert_eq!(stream.read(&mut buf).unwrap(), 0);
    });

    let stream = connect_plain::<N>(addr).await;
    let conn = ClientConnection::<N>::new(stream, &ClientOptions::new());
    let req = Request::post(&format!("http://{addr}/ws"))
      .unwrap()
      .with_upgrade("demo/1")
      .unwrap()
      .with_body("nope");
    let err = conn.upgrade(req).await.expect_err("body refused");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::InvalidMessage);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert!(returned.is_some());
    peer.join().expect("peer thread");
  }

  // 4. Upgrade request without `protocol()` is rejected with InvalidMessage, Unprocessed.
  {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let peer = thread::spawn(move || {
      let (mut stream, _) = listener.accept().expect("accept");
      let mut buf = [0u8; 8];
      assert_eq!(stream.read(&mut buf).unwrap(), 0);
    });

    let stream = connect_plain::<N>(addr).await;
    let conn = ClientConnection::<N>::new(stream, &ClientOptions::new());
    let req = Request::get(&format!("http://{addr}/plain")).unwrap();
    let err = conn.upgrade(req).await.expect_err("missing protocol");
    let (error, returned) = err.into_parts();
    assert_eq!(error.kind(), ErrorKind::InvalidMessage);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert!(returned.is_some());
    peer.join().expect("peer thread");
  }
}

/// Chunked `http_body::Body` with unbounded `size_hint` so hyper emits chunked
/// transfer coding and any trailing `Frame::trailers`.
struct FramesBody {
  frames: VecDeque<Frame<HyperBytes>>,
}

impl FramesBody {
  fn from_chunks(chunks: Vec<HyperBytes>, trailers: Option<HeaderMap>) -> Self {
    let mut frames: VecDeque<_> = chunks.into_iter().map(Frame::data).collect();
    if let Some(map) = trailers {
      frames.push_back(Frame::trailers(map));
    }
    Self { frames }
  }
}

impl HttpBody for FramesBody {
  type Data = HyperBytes;
  type Error = Infallible;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
    Poll::Ready(self.frames.pop_front().map(Ok))
  }
}

async fn handle_hyper_request(
  req: HyperRequest<Incoming>,
) -> Result<HyperResponse<FramesBody>, Infallible> {
  let method = req.method().clone();
  let path = req.uri().path().to_owned();

  match (method.as_str(), path.as_str()) {
    ("GET", "/get") => Ok(
      HyperResponse::builder()
        .status(HyperStatus::OK)
        .header("content-length", "11")
        .body(FramesBody::from_chunks(
          vec![HyperBytes::from_static(b"hello hyper")],
          None,
        ))
        .unwrap(),
    ),
    ("HEAD", "/head") => Ok(
      HyperResponse::builder()
        .status(HyperStatus::OK)
        .header("content-length", "1234")
        .body(FramesBody::from_chunks(Vec::new(), None))
        .unwrap(),
    ),
    ("POST", "/echo") | ("POST", "/big") | ("POST", "/expect") => {
      let collected = req.into_body().collect().await.expect("collect req body");
      let bytes = collected.to_bytes();
      let len = bytes.len().to_string();
      Ok(
        HyperResponse::builder()
          .status(HyperStatus::OK)
          .header("content-length", len)
          .body(FramesBody::from_chunks(vec![bytes], None))
          .unwrap(),
      )
    }
    ("POST", "/trailers") => {
      let collected = req.into_body().collect().await.expect("collect trailers");
      let req_trailer = collected
        .trailers()
        .and_then(|t| t.get("x-req-trailer"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
      assert_eq!(req_trailer, "req-42");
      let body_bytes = collected.to_bytes();
      assert_eq!(&body_bytes[..], b"chunked-req-body");

      let mut resp_trailers = HeaderMap::new();
      resp_trailers.insert(
        HeaderName::from_static("x-resp-trailer"),
        HeaderValue::from_static("resp-99"),
      );
      Ok(
        HyperResponse::builder()
          .status(HyperStatus::OK)
          .header("trailer", "x-resp-trailer")
          .body(FramesBody::from_chunks(
            vec![
              HyperBytes::from_static(b"chunk-one-"),
              HyperBytes::from_static(b"chunk-two"),
            ],
            Some(resp_trailers),
          ))
          .unwrap(),
      )
    }
    ("GET", p) if p.starts_with("/seq/") => {
      let payload = format!("ok-{p}");
      let len = payload.len().to_string();
      Ok(
        HyperResponse::builder()
          .status(HyperStatus::OK)
          .header("content-length", len)
          .body(FramesBody::from_chunks(
            vec![HyperBytes::from(payload)],
            None,
          ))
          .unwrap(),
      )
    }
    _ => Ok(
      HyperResponse::builder()
        .status(HyperStatus::NOT_FOUND)
        .header("content-length", "0")
        .body(FramesBody::from_chunks(Vec::new(), None))
        .unwrap(),
    ),
  }
}

/// Drives GET, HEAD, POST, chunked both ways with trailers, 1 MiB,
/// `Expect: 100-continue`, and 100 sequential exchanges on one connection
/// against a `hyper` HTTP/1.1 server running on its own tokio runtime thread.
pub async fn run_against_hyper<N: Net>() {
  let (addr_tx, addr_rx) = mpsc::sync_channel::<SocketAddr>(1);

  let server_thread = thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .expect("hyper tokio runtime");
    rt.block_on(async move {
      let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind hyper listener");
      addr_tx.send(listener.local_addr().unwrap()).unwrap();
      let (stream, _) = listener.accept().await.expect("accept hyper conn");
      let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service_fn(handle_hyper_request))
        .await;
    });
  });

  let addr = addr_rx.recv().unwrap();
  let stream = connect_plain::<N>(addr).await;
  let mut conn = ClientConnection::<N>::new(stream, &ClientOptions::new());
  let base = format!("http://{addr}");

  // 1. GET
  let resp = conn
    .send_request(Request::get(&format!("{base}/get")).unwrap())
    .await
    .expect("GET /get");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(
    resp.into_body().collect(1024).await.unwrap(),
    b"hello hyper"
  );

  // 2. HEAD
  let resp = conn
    .send_request(Request::new(Method::HEAD, &format!("{base}/head")).unwrap())
    .await
    .expect("HEAD /head");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(
    resp.fields().get("content-length"),
    Some(b"1234".as_slice())
  );
  assert!(resp.into_body().collect(1024).await.unwrap().is_empty());

  // 3. POST
  let resp = conn
    .send_request(
      Request::post(&format!("{base}/echo"))
        .unwrap()
        .with_body("posted-payload"),
    )
    .await
    .expect("POST /echo");
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(
    resp.into_body().collect(1024).await.unwrap(),
    b"posted-payload"
  );

  // 4. Chunked both ways with trailers (`connection: te` + `te: trailers`).
  let mut req_trailers = Fields::new();
  req_trailers.append("x-req-trailer", b"req-42").unwrap();
  let req = Request::post(&format!("{base}/trailers"))
    .unwrap()
    .with_field("connection", "te")
    .unwrap()
    .with_field("te", "trailers")
    .unwrap()
    .with_body(Body::full_with_trailers(
      Bytes::copy_from_slice(b"chunked-req-body"),
      req_trailers,
    ));
  let resp = conn.send_request(req).await.expect("POST /trailers");
  assert_eq!(resp.status(), StatusCode::OK);
  let mut body = resp.into_body();
  let mut got = Vec::new();
  while let Some(chunk) = body.data().await {
    got.extend_from_slice(&chunk.expect("chunked data"));
  }
  assert_eq!(got, b"chunk-one-chunk-two");
  let resp_trailers = body.trailers().expect("response trailers from hyper");
  assert_eq!(
    resp_trailers.get("x-resp-trailer"),
    Some(b"resp-99".as_slice())
  );

  // 5. 1 MiB round-trip.
  let one_mb: Vec<u8> = (0..(1024 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
  let resp = conn
    .send_request(
      Request::post(&format!("{base}/big"))
        .unwrap()
        .with_body(one_mb.clone()),
    )
    .await
    .expect("POST /big");
  assert_eq!(resp.status(), StatusCode::OK);
  let got_big = resp
    .into_body()
    .collect(2 * 1024 * 1024)
    .await
    .expect("collect 1 MiB");
  assert_eq!(got_big, one_mb);

  // 6. Expect: 100-continue.
  let expect_body: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
  let resp = conn
    .send_request(
      Request::post(&format!("{base}/expect"))
        .unwrap()
        .with_expect_continue(true)
        .with_body(expect_body.clone()),
    )
    .await
    .expect("POST /expect");
  assert_eq!(resp.status(), StatusCode::OK);
  let got_expect = resp
    .into_body()
    .collect(8192)
    .await
    .expect("collect expect");
  assert_eq!(got_expect, expect_body);

  // 7. 100 exchanges in a row on the same connection.
  for i in 0..100u32 {
    let resp = conn
      .send_request(Request::get(&format!("{base}/seq/{i}")).unwrap())
      .await
      .expect("sequential GET");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(256).await.expect("collect seq");
    assert_eq!(body, format!("ok-/seq/{i}").into_bytes());
  }

  drop(conn);
  server_thread.join().expect("hyper server thread");
}
