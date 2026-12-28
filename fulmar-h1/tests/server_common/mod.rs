//! Shared loopback and hyper interoperability scenarios for the HTTP/1.1 server
//! driver, run under both `tokio` and `smol`.

use agnostic_net::TcpListener as _;
use bytes::Bytes as HyperBytes;
use fulmar_h1::{ConnectInfo, Limits, Net, NetStream, ServerConnection, ServerOptions};
use fulmar_proto::{Body, BodyLength, Bytes, Response, StatusCode};
use http_body::{Body as HttpBody, Frame};
use http_body_util::{BodyExt, Full};
use hyper::{
  Request as HyperRequest, StatusCode as HyperStatus,
  client::conn::http1,
  header::{HeaderName, HeaderValue},
};
use hyper_util::rt::TokioIo;
use std::{
  collections::VecDeque,
  convert::Infallible,
  future::Future,
  io::{Read, Write},
  net::{Ipv4Addr, SocketAddr, TcpStream as StdTcpStream},
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll},
  thread,
  time::Duration,
};

fn loopback_v4() -> SocketAddr {
  SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

/// Echoes an 8 MiB request body across two concurrent tasks (reader and writer)
/// over loopback TCP with a 4 KiB per-chunk flight budget, verifying zero
/// deadlock and exact byte-for-byte echo.
pub async fn run_two_tasks_echo<N, S>(spawn: S)
where
  N: Net,
  S: Fn(Pin<Box<dyn Future<Output = ()> + Send>>),
{
  const TOTAL: usize = 8 * 1024 * 1024;
  const CHUNK: usize = 4 * 1024;

  let listener = N::TcpListener::bind(loopback_v4()).await.expect("bind");
  let addr = listener.local_addr().expect("local_addr");

  let peer = thread::spawn(move || {
    let mut sock = StdTcpStream::connect(addr).expect("connect");
    let _ = sock.set_nodelay(true);
    let mut writer_sock = sock.try_clone().expect("clone sock");

    let expected: Vec<u8> = (0..TOTAL)
      .map(|i| ((i.wrapping_mul(31)) & 0xFF) as u8)
      .collect();
    let expected_send = expected.clone();

    let sender = thread::spawn(move || {
      let head = format!(
        "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {TOTAL}\r\nConnection: close\r\n\r\n"
      );
      writer_sock.write_all(head.as_bytes()).expect("write head");
      for piece in expected_send.chunks(CHUNK) {
        writer_sock.write_all(piece).expect("write body piece");
      }
      writer_sock.flush().expect("flush");
    });

    // Read response head + chunked echoed body concurrently with sender.
    let mut raw = Vec::with_capacity(TOTAL + 4096);
    sock.read_to_end(&mut raw).expect("read response");
    sender.join().expect("sender thread");

    let head_end = raw
      .windows(4)
      .position(|w| w == b"\r\n\r\n")
      .expect("response head end")
      + 4;
    let head_str = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    assert!(head_str.starts_with("http/1.1 200 ok\r\n"), "{head_str}");

    let decoded = if head_str.contains("transfer-encoding: chunked") {
      decode_chunked(&raw[head_end..])
    } else {
      raw[head_end..].to_vec()
    };
    assert_eq!(decoded.len(), TOTAL);
    assert_eq!(decoded, expected);
  });

  let (tcp, peer_addr) = listener.accept().await.expect("accept");
  let options = ServerOptions::new().with_limits(
    Limits::server()
      .with_max_body_bytes(Some(16 * 1024 * 1024))
      .with_send_high_water(CHUNK),
  );
  let mut conn =
    ServerConnection::<N>::new(NetStream::plain(tcp, ConnectInfo::new(peer_addr)), &options);

  let ex = conn
    .next_request()
    .await
    .expect("next_request")
    .expect("exchange");
  let (req, resp) = ex.into_parts();
  let (mut tx, body_out) = Body::channel(CHUNK);

  // Task 1: reader task reads request body chunks and feeds the bounded channel.
  spawn(Box::pin(async move {
    let mut body = req.into_body();
    let mut buf = vec![0u8; CHUNK];
    loop {
      let n = body.read(&mut buf).await.expect("read body");
      if n == 0 {
        break;
      }
      tx.send(Bytes::copy_from_slice(&buf[..n]))
        .await
        .expect("send channel");
    }
    tx.finish(None);
  }));

  // Task 2: writer task streams the echoed response back.
  spawn(Box::pin(async move {
    resp
      .respond(Response::new(StatusCode::OK).with_body(body_out))
      .await
      .expect("respond echo");
  }));

  assert!(conn.next_request().await.expect("drain/close").is_none());
  peer.join().expect("peer thread");
}

/// Verifies that cutting a response sends a TCP reset to the peer immediately
/// even while the application still holds the request `Body` handle (proving
/// the stream was taken out of `Core` and dropped outside the lock).
pub async fn run_an_abort_is_seen_at_once<N: Net>() {
  let listener = N::TcpListener::bind(loopback_v4()).await.expect("bind");
  let addr = listener.local_addr().expect("local_addr");
  let peer_saw_cut = Arc::new(AtomicBool::new(false));
  let peer_saw_cut_t = Arc::clone(&peer_saw_cut);

  let peer = thread::spawn(move || {
    let mut sock = StdTcpStream::connect(addr).expect("connect");
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    sock
      .write_all(b"POST /cut HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nhello")
      .expect("write req");
    sock.flush().expect("flush");

    let mut buf = [0u8; 1024];
    let mut saw_head = false;
    loop {
      match sock.read(&mut buf) {
        Ok(0) => {
          // Unexpected clean FIN for a cut 1000-byte response!
          panic!("expected transport reset/abort before body handle drops, got clean EOF");
        }
        Ok(n) => {
          if !saw_head && buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            saw_head = true;
          }
        }
        Err(err) => {
          assert!(
            matches!(
              err.kind(),
              std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
            ),
            "expected reset error, got {err:?}"
          );
          peer_saw_cut_t.store(true, Ordering::SeqCst);
          break;
        }
      }
    }
  });

  let (tcp, peer_addr) = listener.accept().await.expect("accept");
  let mut conn = ServerConnection::<N>::new(
    NetStream::plain(tcp, ConnectInfo::new(peer_addr)),
    &ServerOptions::new(),
  );

  let ex = conn
    .next_request()
    .await
    .expect("next_request")
    .expect("exchange");
  let (req, resp) = ex.into_parts();

  // Keep `req` (holding `Arc<Link>`) alive while cutting the response!
  let mut writer = resp
    .start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Exact(1000),
    )
    .await
    .expect("start");
  writer
    .send(b"partial".to_vec())
    .await
    .expect("send partial");
  drop(writer);

  // Wait for peer to observe the reset BEFORE dropping `req` or `conn`.
  peer
    .join()
    .expect("peer thread must observe reset while body handle is still alive");
  assert!(peer_saw_cut.load(Ordering::SeqCst));

  drop(req);
  assert!(conn.next_request().await.expect("over").is_none());
}

/// Interoperability against `hyper` 1's HTTP/1.1 client: GET, HEAD, POST,
/// chunked both ways, and `Expect: 100-continue`.
pub async fn run_against_hyper<N: Net>() {
  let listener = N::TcpListener::bind(loopback_v4()).await.expect("bind");
  let addr = listener.local_addr().expect("local_addr");

  let client_thread = thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .expect("tokio client runtime");
    rt.block_on(async move {
      let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("hyper connect");
      let _ = tcp.set_nodelay(true);
      let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
        .await
        .expect("hyper handshake");
      let conn_task = tokio::spawn(async move {
        let _ = conn.await;
      });

      // 1. GET
      sender.ready().await.expect("hyper ready GET");
      let req = HyperRequest::builder()
        .method("GET")
        .uri("/get")
        .header("host", "example.com")
        .body(HyperStreamBody::full(HyperBytes::new()))
        .unwrap();
      let res = sender.send_request(req).await.expect("hyper GET");
      assert_eq!(res.status(), HyperStatus::OK);
      let body = res.into_body().collect().await.unwrap().to_bytes();
      assert_eq!(&body[..], b"hello-get");

      // 2. HEAD
      sender.ready().await.expect("hyper ready HEAD");
      let req = HyperRequest::builder()
        .method("HEAD")
        .uri("/head")
        .header("host", "example.com")
        .body(HyperStreamBody::full(HyperBytes::new()))
        .unwrap();
      let res = sender.send_request(req).await.expect("hyper HEAD");
      assert_eq!(res.status(), HyperStatus::OK);
      assert_eq!(
        res
          .headers()
          .get("content-length")
          .and_then(|v| v.to_str().ok()),
        Some("1234")
      );
      let body = res.into_body().collect().await.unwrap().to_bytes();
      assert!(body.is_empty());

      // 3. POST (counted)
      sender.ready().await.expect("hyper ready POST");
      let payload = HyperBytes::from_static(b"counted-post-payload");
      let req = HyperRequest::builder()
        .method("POST")
        .uri("/post")
        .header("host", "example.com")
        .body(HyperStreamBody::full(payload.clone()))
        .unwrap();
      let res = sender.send_request(req).await.expect("hyper POST");
      assert_eq!(res.status(), HyperStatus::OK);
      let body = res.into_body().collect().await.unwrap().to_bytes();
      assert_eq!(body, payload);

      // 4. Chunked both ways (streamed request with trailers -> chunked response)
      sender.ready().await.expect("hyper ready chunked");
      let mut trailers = hyper::HeaderMap::new();
      trailers.insert(
        HeaderName::from_static("x-req-tr"),
        HeaderValue::from_static("done"),
      );
      let chunked_body = HyperStreamBody::chunks(
        vec![
          HyperBytes::from_static(b"part-one-"),
          HyperBytes::from_static(b"part-two"),
        ],
        Some(trailers),
      );
      let req = HyperRequest::builder()
        .method("POST")
        .uri("/chunked")
        .header("host", "example.com")
        .header("trailer", "x-req-tr")
        .body(chunked_body)
        .unwrap();
      let res = sender.send_request(req).await.expect("hyper chunked");
      assert_eq!(res.status(), HyperStatus::OK);
      let collected = res.into_body().collect().await.unwrap();
      assert_eq!(collected.to_bytes().as_ref(), b"part-one-part-two");

      // 5. Expect: 100-continue
      sender.ready().await.expect("hyper ready Expect");
      let req = HyperRequest::builder()
        .method("POST")
        .uri("/expect")
        .header("host", "example.com")
        .header("expect", "100-continue")
        .body(HyperStreamBody::full(HyperBytes::from_static(
          b"after-100-continue",
        )))
        .unwrap();
      let res = sender.send_request(req).await.expect("hyper Expect");
      assert_eq!(res.status(), HyperStatus::OK);
      let body = res.into_body().collect().await.unwrap().to_bytes();
      assert_eq!(&body[..], b"after-100-continue");

      drop(sender);
      let _ = conn_task.await;
    });
  });

  let (tcp, peer_addr) = listener.accept().await.expect("accept");
  let mut conn = ServerConnection::<N>::new(
    NetStream::plain(tcp, ConnectInfo::new(peer_addr)),
    &ServerOptions::new(),
  );

  while let Some(ex) = conn.next_request().await.expect("next_request") {
    let (req, resp) = ex.into_parts();
    match req.head().path() {
      "/get" => {
        resp
          .respond(Response::new(StatusCode::OK).with_body("hello-get"))
          .await
          .expect("respond get");
      }
      "/head" => {
        let answer = Response::new(StatusCode::OK)
          .with_field("content-length", "1234")
          .unwrap();
        resp.respond(answer).await.expect("respond head");
      }
      "/post" | "/expect" => {
        let data = req.into_body().collect(64 * 1024).await.expect("collect");
        resp
          .respond(Response::new(StatusCode::OK).with_body(data))
          .await
          .expect("respond post");
      }
      "/chunked" => {
        let mut body = req.into_body();
        // Begin reading the chunked request body before starting the response
        // so the server knows the body is being consumed and keeps the
        // connection persistent for the following request.
        let first = body.data().await.transpose().expect("first chunk");
        let mut writer = resp
          .start(
            Response::new(StatusCode::OK).map_body(|_| ()),
            BodyLength::Unknown,
          )
          .await
          .expect("start chunked");
        if let Some(piece) = first {
          writer.send(piece).await.expect("send first");
        }
        while let Some(piece) = body.data().await {
          writer.send(piece.expect("chunk")).await.expect("send");
        }
        assert_eq!(
          body
            .trailers()
            .and_then(|t| t.get("x-req-tr").map(|v| v.to_vec())),
          Some(b"done".to_vec())
        );
        writer.finish(None).await.expect("finish chunked");
      }
      other => panic!("unexpected path: {other}"),
    }
  }

  client_thread.join().expect("hyper client thread");
}

/// Custom `http_body::Body` supporting both known-length (`Full`) and unknown-length
/// chunked streaming with optional trailers for hyper's client.
struct HyperStreamBody {
  full: Option<Full<HyperBytes>>,
  chunks: VecDeque<HyperBytes>,
  trailers: Option<hyper::HeaderMap>,
}

impl HyperStreamBody {
  fn full(bytes: HyperBytes) -> Self {
    Self {
      full: Some(Full::new(bytes)),
      chunks: VecDeque::new(),
      trailers: None,
    }
  }

  fn chunks(chunks: Vec<HyperBytes>, trailers: Option<hyper::HeaderMap>) -> Self {
    Self {
      full: None,
      chunks: chunks.into(),
      trailers,
    }
  }
}

impl HttpBody for HyperStreamBody {
  type Data = HyperBytes;
  type Error = Infallible;

  fn poll_frame(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
    let this = self.get_mut();
    if let Some(full) = this.full.as_mut() {
      return Pin::new(full).poll_frame(cx);
    }
    if let Some(chunk) = this.chunks.pop_front() {
      return Poll::Ready(Some(Ok(Frame::data(chunk))));
    }
    if let Some(trailers) = this.trailers.take() {
      return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
    }
    Poll::Ready(None)
  }

  fn size_hint(&self) -> http_body::SizeHint {
    if let Some(full) = &self.full {
      full.size_hint()
    } else {
      http_body::SizeHint::default()
    }
  }
}

fn decode_chunked(mut raw: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  loop {
    let line_end = raw
      .windows(2)
      .position(|w| w == b"\r\n")
      .expect("chunk size CRLF");
    let size_str = std::str::from_utf8(&raw[..line_end]).unwrap().trim();
    let len = usize::from_str_radix(size_str, 16).unwrap();
    raw = &raw[line_end + 2..];
    if len == 0 {
      break;
    }
    out.extend_from_slice(&raw[..len]);
    assert_eq!(&raw[len..len + 2], b"\r\n");
    raw = &raw[len + 2..];
  }
  out
}
