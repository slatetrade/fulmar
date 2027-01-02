//! Public-API loopback integration tests for HTTP/1.1 client, server, redirect,
//! proxy, and transparent decompression edge cases.

#![cfg(feature = "tokio")]

use agnostic_net::TcpListener as _;
use fulmar_http::{
  AcceptorOptions, ClientOptions, DialOptions, ErrorKind, Method, PoolLimits, PoolStats,
  ProxyOptions, Request, Resolve, Response, RetryClass, StatusCode, serve,
  tokio::{ClientHandle, Exchange, ServeOptions, ServerOptions},
};
use std::{
  collections::HashMap,
  future::{Future, ready},
  io,
  net::SocketAddr,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};
use tokio::{
  io::{AsyncReadExt as _, AsyncWriteExt as _},
  net::{TcpListener, TcpStream},
  sync::oneshot,
  time::timeout,
};

type TokioNet = agnostic_net::tokio::Net;

/// Reads bytes from `sock` until the `\r\n\r\n` header terminator and returns the raw head.
async fn read_http_head(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
  let mut tmp = [0u8; 4096];
  let head_end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos + 4;
    }
    match sock.read(&mut tmp).await {
      Ok(0) | Err(_) => return None,
      Ok(n) => buf.extend_from_slice(&tmp[..n]),
    }
  };
  let head: Vec<u8> = buf.drain(..head_end).collect();
  Some(String::from_utf8_lossy(&head).into_owned())
}

/// Reads an HTTP/1.1 request head and its `Content-Length`-delimited body (if any).
async fn read_http_request(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<(String, Vec<u8>)> {
  let head = read_http_head(sock, buf).await?;
  let content_len: usize = header_values(&head, "content-length")
    .first()
    .and_then(|v| v.parse().ok())
    .unwrap_or(0);
  let mut tmp = [0u8; 4096];
  while buf.len() < content_len {
    match sock.read(&mut tmp).await {
      Ok(0) | Err(_) => return None,
      Ok(n) => buf.extend_from_slice(&tmp[..n]),
    }
  }
  let body: Vec<u8> = buf.drain(..content_len).collect();
  Some((head, body))
}

/// Collects trimmed values for all header lines matching `name` ASCII case-insensitively.
fn header_values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
  head
    .lines()
    .skip(1)
    .filter_map(|line| {
      let (k, v) = line.split_once(':')?;
      k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
    .collect()
}

/// Extracts the request target from an HTTP/1.1 request head.
fn request_target(head: &str) -> &str {
  head
    .lines()
    .next()
    .and_then(|line| line.split_whitespace().nth(1))
    .unwrap_or_default()
}

/// Static host-and-port resolver routing synthetic test authorities to loopback listeners.
struct StaticResolver {
  entries: HashMap<(String, u16), SocketAddr>,
}

impl StaticResolver {
  fn new(entries: impl IntoIterator<Item = ((&'static str, u16), SocketAddr)>) -> Arc<Self> {
    let entries = entries
      .into_iter()
      .map(|((host, port), addr)| ((host.to_ascii_lowercase(), port), addr))
      .collect();
    Arc::new(Self { entries })
  }
}

impl Resolve for StaticResolver {
  fn resolve(
    &self,
    host: &str,
    port: u16,
  ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
    let key = (host.to_ascii_lowercase(), port);
    let result = self.entries.get(&key).copied().map_or_else(
      || Err(io::Error::new(io::ErrorKind::NotFound, "unknown test host")),
      |addr| Ok(vec![addr]),
    );
    Box::pin(ready(result))
  }
}

// RFC 9112 §9.3: a client cleanly finishes a zero-length response when the server closes the
// keep-alive socket immediately afterwards, and transparently redials on subsequent requests
// including after a surprise close on a reused connection.
#[tokio::test]
async fn client_redials_after_zero_length_and_surprise_keep_alive_close() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_srv = Arc::clone(&accepts);

  let srv = tokio::spawn(async move {
    // Connection 1: responds with Content-Length: 0 (no Connection: close) and closes immediately.
    {
      let (mut sock, _) = listener.accept().await.unwrap();
      accepts_srv.fetch_add(1, Ordering::SeqCst);
      let mut buf = Vec::new();
      let head = read_http_head(&mut sock, &mut buf).await.unwrap();
      assert_eq!(request_target(&head), "/zero");
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
        .await
        .unwrap();
      sock.flush().await.unwrap();
      let _ = sock.shutdown().await;
    }

    // Connection 2: serves one response cleanly, then closes silently when a second request arrives
    // on the reused persistent socket.
    {
      let (mut sock, _) = listener.accept().await.unwrap();
      accepts_srv.fetch_add(1, Ordering::SeqCst);
      let mut buf = Vec::new();
      let head1 = read_http_head(&mut sock, &mut buf).await.unwrap();
      assert_eq!(request_target(&head1), "/second");
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nsecond")
        .await
        .unwrap();
      sock.flush().await.unwrap();

      let head2 = read_http_head(&mut sock, &mut buf).await.unwrap();
      assert_eq!(request_target(&head2), "/surprise");
      let _ = sock.shutdown().await;
    }

    // Connection 3: answers the automatic retry on a freshly dialed connection.
    {
      let (mut sock, _) = listener.accept().await.unwrap();
      accepts_srv.fetch_add(1, Ordering::SeqCst);
      let mut buf = Vec::new();
      let head = read_http_head(&mut sock, &mut buf).await.unwrap();
      assert_eq!(request_target(&head), "/surprise");
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nrecovered")
        .await
        .unwrap();
      sock.flush().await.unwrap();
      let _ = read_http_head(&mut sock, &mut buf).await;
    }
  });

  let client = ClientHandle::new(ClientOptions::new()).unwrap();

  let r1 = client
    .send_request(Request::get(&format!("http://{addr}/zero")).unwrap())
    .await
    .unwrap();
  assert_eq!(r1.status(), StatusCode::OK);
  assert!(r1.into_body().collect(64).await.unwrap().is_empty());

  let r2 = client
    .send_request(Request::get(&format!("http://{addr}/second")).unwrap())
    .await
    .unwrap();
  assert_eq!(r2.status(), StatusCode::OK);
  assert_eq!(r2.into_body().collect(64).await.unwrap(), b"second");

  let r3 = client
    .send_request(Request::get(&format!("http://{addr}/surprise")).unwrap())
    .await
    .unwrap();
  assert_eq!(r3.status(), StatusCode::OK);
  assert_eq!(r3.into_body().collect(64).await.unwrap(), b"recovered");

  assert_eq!(client.stats().busy(), 0);
  drop(client);
  srv.await.unwrap();
  assert_eq!(accepts.load(Ordering::SeqCst), 3);
}

// RFC 9112 §9.3: canceling an in-flight request on a reused persistent connection closes that
// connection cleanly without disrupting concurrent or subsequent exchanges on the same client.
#[tokio::test]
async fn canceled_request_on_reused_connection_is_isolated_from_exchanges() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_srv = Arc::clone(&accepts);

  let (cancel_seen_tx, cancel_seen_rx) = oneshot::channel::<()>();
  let (cancel_eof_tx, cancel_eof_rx) = oneshot::channel::<()>();
  let (concurrent_seen_tx, concurrent_seen_rx) = oneshot::channel::<()>();
  let (concurrent_release_tx, concurrent_release_rx) = oneshot::channel::<()>();

  let srv = tokio::spawn(async move {
    let cancel_seen_tx = Arc::new(Mutex::new(Some(cancel_seen_tx)));
    let cancel_eof_tx = Arc::new(Mutex::new(Some(cancel_eof_tx)));
    let concurrent_seen_tx = Arc::new(Mutex::new(Some(concurrent_seen_tx)));
    let concurrent_release_rx = Arc::new(Mutex::new(Some(concurrent_release_rx)));

    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      accepts_srv.fetch_add(1, Ordering::SeqCst);
      let cancel_seen_tx = Arc::clone(&cancel_seen_tx);
      let cancel_eof_tx = Arc::clone(&cancel_eof_tx);
      let concurrent_seen_tx = Arc::clone(&concurrent_seen_tx);
      let concurrent_release_rx = Arc::clone(&concurrent_release_rx);

      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          match request_target(&head) {
            "/warm" => {
              sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nwarm")
                .await
                .unwrap();
              sock.flush().await.unwrap();
            }
            "/cancel" => {
              if let Some(tx) = cancel_seen_tx.lock().unwrap().take() {
                let _ = tx.send(());
              }
              let mut sink = [0u8; 64];
              let _ = sock.read(&mut sink).await;
              if let Some(tx) = cancel_eof_tx.lock().unwrap().take() {
                let _ = tx.send(());
              }
              break;
            }
            "/concurrent" => {
              if let Some(tx) = concurrent_seen_tx.lock().unwrap().take() {
                let _ = tx.send(());
              }
              let release = concurrent_release_rx.lock().unwrap().take();
              if let Some(rx) = release {
                let _ = rx.await;
              }
              sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 13\r\n\r\nconcurrent-ok")
                .await
                .unwrap();
              sock.flush().await.unwrap();
            }
            "/after" => {
              sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\nafter-ok")
                .await
                .unwrap();
              sock.flush().await.unwrap();
            }
            other => panic!("unexpected target: {other}"),
          }
        }
      });
    }
  });

  let client = ClientHandle::new(ClientOptions::new()).unwrap();

  // Establish and park a reusable keep-alive connection.
  let warm = client
    .send_request(Request::get(&format!("http://{addr}/warm")).unwrap())
    .await
    .unwrap();
  assert_eq!(warm.status(), StatusCode::OK);
  assert_eq!(warm.into_body().collect(64).await.unwrap(), b"warm");
  assert_eq!(accepts.load(Ordering::SeqCst), 1);
  assert_eq!(client.stats().idle(), 1);

  // Start a request on that reused connection and pause it mid-flight after its head reaches the
  // server.
  let mut canceled_req =
    Box::pin(client.send_request(Request::get(&format!("http://{addr}/cancel")).unwrap()));
  tokio::select! {
    _ = &mut canceled_req => panic!("canceled_req must remain pending until dropped"),
    res = cancel_seen_rx => res.unwrap(),
  }
  assert_eq!(accepts.load(Ordering::SeqCst), 1);

  // Start a concurrent request on the same client; wait until it is also in flight on the server.
  let concurrent_client = client.clone();
  let concurrent_url = format!("http://{addr}/concurrent");
  let concurrent_task = tokio::spawn(async move {
    concurrent_client
      .send_request(Request::get(&concurrent_url).unwrap())
      .await
  });
  timeout(Duration::from_secs(3), concurrent_seen_rx)
    .await
    .expect("concurrent request reached server")
    .unwrap();
  assert_eq!(accepts.load(Ordering::SeqCst), 2);
  assert_eq!(client.stats().busy(), 2);

  // Cancel the in-flight request on the reused connection and confirm its TCP stream closes.
  drop(canceled_req);
  timeout(Duration::from_secs(3), cancel_eof_rx)
    .await
    .expect("canceled connection closed")
    .unwrap();

  // Release and verify the concurrent request completes cleanly.
  concurrent_release_tx.send(()).unwrap();
  let concurrent_resp = concurrent_task.await.unwrap().unwrap();
  assert_eq!(concurrent_resp.status(), StatusCode::OK);
  assert_eq!(
    concurrent_resp.into_body().collect(64).await.unwrap(),
    b"concurrent-ok"
  );

  // A subsequent request shares the healthy connection cleanly with zero cross-exchange pollution.
  let after = client
    .send_request(Request::get(&format!("http://{addr}/after")).unwrap())
    .await
    .unwrap();
  assert_eq!(after.status(), StatusCode::OK);
  assert_eq!(after.into_body().collect(64).await.unwrap(), b"after-ok");
  assert_eq!(accepts.load(Ordering::SeqCst), 2);
  assert_eq!(client.stats().busy(), 0);
  assert_eq!(client.stats().idle(), 1);

  drop(client);
  srv.abort();
}

// RFC 9110 §9.2.2: automatic idle-close retry replayability defaults strictly from RFC 9110 safe
// methods and is never inferred from the QUERY method or Idempotency-Key / X-Idempotency-Key
// headers on POST unless the caller explicitly marks the request idempotent.
#[tokio::test]
async fn query_and_idempotency_key_post_do_not_auto_retry_on_idle_close() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let attempts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
  let attempts_srv = Arc::clone(&attempts);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let attempts_conn = Arc::clone(&attempts_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some((head, _body)) = read_http_request(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          if target.starts_with("/warm") {
            sock
              .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
              .await
              .unwrap();
            sock.flush().await.unwrap();
            continue;
          }

          let seen = {
            let mut map = attempts_conn.lock().unwrap();
            let entry = map.entry(target).or_insert(0);
            *entry += 1;
            *entry
          };
          if seen == 1 {
            // Clean EOF with no response bytes on the reused socket -> RetryClass::IdleClosed.
            let _ = sock.shutdown().await;
            break;
          }
          sock
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nretried")
            .await
            .unwrap();
          sock.flush().await.unwrap();
        }
      });
    }
  });

  let client = ClientHandle::new(ClientOptions::new()).unwrap();

  let warm_up = |path: &str| {
    let c = client.clone();
    let url = format!("http://{addr}{path}");
    async move {
      let resp = c.send_request(Request::get(&url).unwrap()).await.unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(16).await.unwrap(), b"ok");
      assert_eq!(c.stats().idle(), 1);
    }
  };

  // 1. QUERY method is not automatically marked idempotent and must not auto-retry.
  warm_up("/warm-query").await;
  let query_req = Request::new(
    Method::new("QUERY").unwrap(),
    &format!("http://{addr}/query-default"),
  )
  .unwrap()
  .with_body("select=1");
  assert!(!query_req.options().is_idempotent());
  let err = client.send_request(query_req).await.unwrap_err();
  assert_eq!(err.error().kind(), ErrorKind::Closed);
  assert_eq!(err.error().retry_class(), RetryClass::IdleClosed);
  assert!(err.into_parts().1.is_some());
  assert_eq!(attempts.lock().unwrap().get("/query-default"), Some(&1));

  // 2. POST with Idempotency-Key must not auto-retry by header inference.
  warm_up("/warm-idem").await;
  let post_idem = Request::post(&format!("http://{addr}/post-idem"))
    .unwrap()
    .with_field("idempotency-key", "key-alpha-1")
    .unwrap()
    .with_body("order=1");
  assert!(!post_idem.options().is_idempotent());
  let err = client.send_request(post_idem).await.unwrap_err();
  assert_eq!(err.error().kind(), ErrorKind::Closed);
  assert_eq!(err.error().retry_class(), RetryClass::IdleClosed);
  assert!(err.into_parts().1.is_some());
  assert_eq!(attempts.lock().unwrap().get("/post-idem"), Some(&1));

  // 3. POST with X-Idempotency-Key must not auto-retry by header inference.
  warm_up("/warm-x-idem").await;
  let post_x_idem = Request::post(&format!("http://{addr}/post-x-idem"))
    .unwrap()
    .with_field("x-idempotency-key", "key-beta-2")
    .unwrap()
    .with_body("order=2");
  assert!(!post_x_idem.options().is_idempotent());
  let err = client.send_request(post_x_idem).await.unwrap_err();
  assert_eq!(err.error().kind(), ErrorKind::Closed);
  assert_eq!(err.error().retry_class(), RetryClass::IdleClosed);
  assert!(err.into_parts().1.is_some());
  assert_eq!(attempts.lock().unwrap().get("/post-x-idem"), Some(&1));

  // 4. Positive control: explicitly opting in with `with_idempotent(true)` retries on the exact
  //    same IdleClosed path and succeeds on a fresh connection.
  warm_up("/warm-explicit").await;
  let post_explicit = Request::post(&format!("http://{addr}/post-explicit"))
    .unwrap()
    .with_field("idempotency-key", "key-gamma-3")
    .unwrap()
    .with_body("order=3")
    .with_idempotent(true);
  let resp = client.send_request(post_explicit).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"retried");
  assert_eq!(attempts.lock().unwrap().get("/post-explicit"), Some(&2));

  drop(client);
  srv.abort();
}

// RFC 9112 §9.6: graceful server shutdown drops the listener so new dials fail immediately,
// closes silent new and idle keep-alive sockets promptly, and finishes in-flight exchanges and
// partially received request heads with Connection: close.
#[tokio::test]
async fn server_graceful_shutdown_stops_accepting_and_drains_cleanly() {
  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
      .await
      .unwrap();
  let addr = listener.local_addr().unwrap();

  let (stop_tx, stop_rx) = oneshot::channel::<()>();
  let (entered_tx, entered_rx) = oneshot::channel::<()>();
  let (release_tx, release_rx) = oneshot::channel::<()>();

  let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
  let release_slot = Arc::new(Mutex::new(Some(release_rx)));

  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());
  let handler = move |exchange: Exchange| {
    let entered_slot = Arc::clone(&entered_slot);
    let release_slot = Arc::clone(&release_slot);
    async move {
      let (req, resp) = exchange.into_parts();
      let body = match req.head().path() {
        "/idle-warm" => "warm",
        "/partial" => "partial",
        "/slow" => {
          if let Some(tx) = entered_slot.lock().unwrap().take() {
            let _ = tx.send(());
          }
          let rx = release_slot.lock().unwrap().take();
          if let Some(rx) = rx {
            let _ = rx.await;
          }
          "slow"
        }
        other => panic!("unexpected server path: {other}"),
      };
      resp
        .respond(Response::new(StatusCode::OK).with_body(body))
        .await
        .unwrap();
    }
  };

  let serve_task = tokio::spawn(serve::<TokioNet, _, _, _>(
    listener,
    options,
    handler,
    async move {
      let _ = stop_rx.await;
    },
  ));

  // 1. Silent new connection: connects before stop and sends zero bytes.
  let mut silent_sock = TcpStream::connect(addr).await.unwrap();

  // 2. Partial request head connection: sends an incomplete request head before stop.
  let mut partial_sock = TcpStream::connect(addr).await.unwrap();
  partial_sock
    .write_all(b"GET /partial HTTP/1.1\r\nHost: localhost\r\n")
    .await
    .unwrap();
  partial_sock.flush().await.unwrap();

  // 3. Idle keep-alive connection: completes one exchange before stop (which also confirms the
  //    accept loop has already admitted silent_sock and partial_sock ahead of it).
  let mut idle_sock = TcpStream::connect(addr).await.unwrap();
  idle_sock
    .write_all(b"GET /idle-warm HTTP/1.1\r\nHost: localhost\r\n\r\n")
    .await
    .unwrap();
  idle_sock.flush().await.unwrap();
  let mut idle_buf = Vec::new();
  let warm_head = read_http_head(&mut idle_sock, &mut idle_buf).await.unwrap();
  assert!(warm_head.starts_with("HTTP/1.1 200 OK\r\n"), "{warm_head}");
  let mut warm_body = idle_buf;
  let mut tmp = [0u8; 64];
  while warm_body.len() < 4 {
    let n = idle_sock.read(&mut tmp).await.unwrap();
    assert!(n > 0);
    warm_body.extend_from_slice(&tmp[..n]);
  }
  assert_eq!(warm_body, b"warm");

  // 4. In-flight request connection: enters the handler and blocks until release_tx fires.
  let mut inflight_sock = TcpStream::connect(addr).await.unwrap();
  inflight_sock
    .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
    .await
    .unwrap();
  inflight_sock.flush().await.unwrap();
  timeout(Duration::from_secs(3), entered_rx)
    .await
    .expect("in-flight handler entered")
    .unwrap();

  // Give partial_sock's buffered bytes time to enter the server connection's parser state.
  tokio::time::sleep(Duration::from_millis(50)).await;

  // Trigger graceful shutdown while inflight_sock is still inside its handler.
  stop_tx.send(()).unwrap();

  // Silent and idle keep-alive sockets must close promptly while inflight_sock is still draining.
  let mut eof_buf = [0u8; 16];
  assert_eq!(
    timeout(Duration::from_secs(3), silent_sock.read(&mut eof_buf))
      .await
      .expect("silent connection closed promptly")
      .unwrap(),
    0
  );
  assert_eq!(
    timeout(Duration::from_secs(3), idle_sock.read(&mut eof_buf))
      .await
      .expect("idle keep-alive connection closed promptly")
      .unwrap(),
    0
  );

  // New connections dialed after stop must be refused immediately (even before drain completes).
  assert!(
    TcpStream::connect(addr).await.is_err(),
    "new connection dialed after stop must be refused"
  );

  // Completing the partial request head finishes cleanly with Connection: close.
  partial_sock.write_all(b"\r\n").await.unwrap();
  partial_sock.flush().await.unwrap();
  let mut partial_raw = Vec::new();
  timeout(
    Duration::from_secs(3),
    partial_sock.read_to_end(&mut partial_raw),
  )
  .await
  .expect("partial head response completed")
  .unwrap();
  let partial_str = String::from_utf8_lossy(&partial_raw);
  assert!(
    partial_str.starts_with("HTTP/1.1 200 OK\r\n"),
    "{partial_str}"
  );
  assert!(
    partial_str
      .to_ascii_lowercase()
      .contains("connection: close\r\n"),
    "expected connection: close on partial head response: {partial_str}"
  );
  assert!(partial_str.ends_with("\r\n\r\npartial"), "{partial_str}");

  // Release the in-flight handler and verify it finishes with Connection: close.
  release_tx.send(()).unwrap();
  let mut inflight_raw = Vec::new();
  timeout(
    Duration::from_secs(3),
    inflight_sock.read_to_end(&mut inflight_raw),
  )
  .await
  .expect("in-flight response completed")
  .unwrap();
  let inflight_str = String::from_utf8_lossy(&inflight_raw);
  assert!(
    inflight_str.starts_with("HTTP/1.1 200 OK\r\n"),
    "{inflight_str}"
  );
  assert!(
    inflight_str
      .to_ascii_lowercase()
      .contains("connection: close\r\n"),
    "expected connection: close on in-flight response: {inflight_str}"
  );
  assert!(inflight_str.ends_with("\r\n\r\nslow"), "{inflight_str}");

  let remaining = timeout(Duration::from_secs(3), serve_task)
    .await
    .expect("serve exited cleanly")
    .unwrap();
  assert_eq!(remaining, 0);
}

// RFC 9110 §10.1.1: when a client sends an Expect: 100-continue body without waiting for 100, a
// server handler calling Responder::start before reading the request body receives the whole body.
#[tokio::test]
async fn server_start_before_read_delivers_whole_body_when_expect_100_client_sends_without_waiting()
{
  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
      .await
      .unwrap();
  let addr = listener.local_addr().unwrap();
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());
  let handler = |exchange: Exchange| async move {
    let (req, resp) = exchange.into_parts();
    let mut writer = resp
      .start(
        Response::new(StatusCode::OK).map_body(|_| ()),
        fulmar_http::BodyLength::Unknown,
      )
      .await
      .unwrap();
    let body = req.into_body().collect(256).await.unwrap();
    writer.send(body).await.unwrap();
    writer.finish(None).await.unwrap();
  };

  let serve_task = tokio::spawn(serve::<TokioNet, _, _, _>(
    listener,
    options,
    handler,
    async move {
      let _ = stop_rx.await;
    },
  ));

  let payload = b"eager-body-without-waiting";
  let mut sock = TcpStream::connect(addr).await.unwrap();
  let req = format!(
    "POST /eager-start HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
    payload.len()
  );
  sock.write_all(req.as_bytes()).await.unwrap();
  sock.write_all(payload).await.unwrap();
  sock.flush().await.unwrap();

  let mut raw = Vec::new();
  timeout(Duration::from_secs(3), sock.read_to_end(&mut raw))
    .await
    .expect("response completed")
    .unwrap();
  let text = String::from_utf8_lossy(&raw);
  assert!(
    text.starts_with("HTTP/1.1 200 OK\r\n"),
    "expected direct 200 OK without 100 Continue, got: {text:?}"
  );
  assert!(
    text.contains("eager-body-without-waiting"),
    "expected echoed whole body in response: {text:?}"
  );

  stop_tx.send(()).unwrap();
  let remaining = timeout(Duration::from_secs(3), serve_task)
    .await
    .expect("serve exited cleanly")
    .unwrap();
  assert_eq!(remaining, 0);
}

// RFC 9112 §9.3: plaintext HTTP requests routed through an HTTP forward proxy are pooled
// separately per target origin, reusing each origin's proxy socket across requests to that origin.
#[tokio::test]
async fn forward_proxy_pools_plaintext_connections_per_target_origin() {
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();

  let per_conn_targets: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
  let log_srv = Arc::clone(&per_conn_targets);

  let proxy_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = proxy_listener.accept().await else {
        break;
      };
      let conn_idx = {
        let mut guard = log_srv.lock().unwrap();
        guard.push(Vec::new());
        guard.len() - 1
      };
      let log_conn = Arc::clone(&log_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          log_conn.lock().unwrap()[conn_idx].push(target.clone());
          let reply = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{target}",
            target.len()
          );
          if sock.write_all(reply.as_bytes()).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let client = ClientHandle::new(ClientOptions::new().with_dial(
    DialOptions::new().with_proxy(ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap()),
  ))
  .unwrap();

  for url in [
    "http://origin-a.test/one",
    "http://origin-b.test/one",
    "http://origin-a.test/two",
    "http://origin-b.test/two",
  ] {
    let resp = client
      .send_request(Request::get(url).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(128).await.unwrap(), url.as_bytes());
  }

  assert_eq!(client.stats().busy(), 0);
  assert_eq!(client.stats().idle(), 2);

  let recorded = per_conn_targets.lock().unwrap().clone();
  assert_eq!(
    recorded.len(),
    2,
    "expected one pooled proxy connection per target origin, got: {recorded:?}"
  );
  assert_eq!(
    recorded[0],
    ["http://origin-a.test/one", "http://origin-a.test/two"]
  );
  assert_eq!(
    recorded[1],
    ["http://origin-b.test/one", "http://origin-b.test/two"]
  );

  drop(client);
  proxy_srv.abort();
}

// RFC 9110 §15.4: hitting the configured redirect hop limit fails with TooManyRedirects and
// retains the unfollowed 3xx ResponseHead, including its Location header.
#[tokio::test]
async fn too_many_redirects_carries_unfollowed_response_head_with_location() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_srv = Arc::clone(&seen);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let seen_conn = Arc::clone(&seen_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          seen_conn.lock().unwrap().push(target.clone());
          let reply: &[u8] = match target.as_str() {
            "/hop0" => b"HTTP/1.1 302 Found\r\nlocation: /hop1\r\ncontent-length: 0\r\n\r\n",
            "/hop1" => {
              b"HTTP/1.1 307 Temporary Redirect\r\nlocation: /hop2\r\ncontent-length: 0\r\n\r\n"
            }
            "/hop2" => {
              b"HTTP/1.1 302 Found\r\nlocation: /hop3-unfollowed\r\nx-hop: two\r\ncontent-length: 4\r\n\r\nstop"
            }
            other => panic!("redirect limit exceeded; unexpected target: {other}"),
          };
          if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let client = ClientHandle::new(ClientOptions::new().with_redirects(2)).unwrap();
  let send_err = client
    .send_request(Request::get(&format!("http://{addr}/hop0")).unwrap())
    .await
    .unwrap_err();
  assert_eq!(send_err.error().kind(), ErrorKind::TooManyRedirects);
  assert_eq!(send_err.error().retry_class(), RetryClass::Unknown);
  let head = send_err
    .error()
    .head()
    .expect("TooManyRedirects must carry the unfollowed 3xx ResponseHead");
  assert_eq!(head.status(), StatusCode::FOUND);
  assert_eq!(
    head.fields().get("location"),
    Some(b"/hop3-unfollowed".as_slice())
  );
  assert_eq!(head.fields().get("x-hop"), Some(b"two".as_slice()));
  assert_eq!(client.stats().busy(), 0);
  let seen_paths = seen.lock().unwrap().clone();
  assert_eq!(seen_paths, ["/hop0", "/hop1", "/hop2"]);

  drop(client);
  srv.abort();
}

// RFC 9110 §15.4: dropping a send_request future mid-redirect-chain aborts all remaining hops
// cleanly and releases the connection pool slot without leaking.
#[tokio::test]
async fn dropping_request_future_mid_redirect_chain_aborts_and_frees_pool_slot() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_srv = Arc::clone(&seen);

  let (step2_seen_tx, step2_seen_rx) = oneshot::channel::<()>();
  let (step2_eof_tx, step2_eof_rx) = oneshot::channel::<()>();

  let srv = tokio::spawn(async move {
    let step2_seen_tx = Arc::new(Mutex::new(Some(step2_seen_tx)));
    let step2_eof_tx = Arc::new(Mutex::new(Some(step2_eof_tx)));

    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let seen_conn = Arc::clone(&seen_srv);
      let step2_seen_tx = Arc::clone(&step2_seen_tx);
      let step2_eof_tx = Arc::clone(&step2_eof_tx);

      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          seen_conn.lock().unwrap().push(target.clone());
          match target.as_str() {
            "/step1" => {
              sock
                .write_all(b"HTTP/1.1 302 Found\r\nlocation: /step2\r\ncontent-length: 0\r\n\r\n")
                .await
                .unwrap();
              sock.flush().await.unwrap();
            }
            "/step2" => {
              if let Some(tx) = step2_seen_tx.lock().unwrap().take() {
                let _ = tx.send(());
              }
              let mut sink = [0u8; 64];
              let _ = sock.read(&mut sink).await;
              if let Some(tx) = step2_eof_tx.lock().unwrap().take() {
                let _ = tx.send(());
              }
              break;
            }
            "/healthy" => {
              sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await
                .unwrap();
              sock.flush().await.unwrap();
            }
            other => panic!("unexpected target after canceled redirect chain: {other}"),
          }
        }
      });
    }
  });

  // Bound the pool to 1 slot so any leaked permit would immediately stall the follow-up request.
  let client = ClientHandle::new(
    ClientOptions::new()
      .with_redirects(5)
      .with_pool(PoolLimits::default().with_max_connections_per_origin(1)),
  )
  .unwrap();

  let mut chain =
    Box::pin(client.send_request(Request::get(&format!("http://{addr}/step1")).unwrap()));
  tokio::select! {
    _ = &mut chain => panic!("redirect chain must stay pending on /step2"),
    res = step2_seen_rx => res.unwrap(),
  }

  // Drop the in-flight redirect future before /step2 responds.
  drop(chain);

  timeout(Duration::from_secs(3), step2_eof_rx)
    .await
    .expect("aborted redirect hop closed its socket")
    .unwrap();
  assert_eq!(client.stats(), PoolStats::default());

  // Follow-up request must acquire the sole pool slot immediately and succeed.
  let healthy = timeout(
    Duration::from_secs(3),
    client.send_request(Request::get(&format!("http://{addr}/healthy")).unwrap()),
  )
  .await
  .expect("pool slot was not leaked")
  .unwrap();
  assert_eq!(healthy.status(), StatusCode::OK);
  assert_eq!(healthy.into_body().collect(64).await.unwrap(), b"ok");
  let seen_paths = seen.lock().unwrap().clone();
  assert_eq!(seen_paths, ["/step1", "/step2", "/healthy"]);

  drop(client);
  srv.abort();
}

// RFC 9110 §4.3.1 & §15.4: redirect origin comparison normalizes ASCII host case and default
// ports, preserving credentials across same-origin redirects, stripping Authorization,
// Proxy-Authorization, Cookie, and marked-sensitive fields cross-origin, and never restoring them
// on a return hop.
#[tokio::test]
async fn redirect_normalizes_origin_case_and_default_port_and_never_restores_secrets() {
  let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr_a = listener_a.local_addr().unwrap();
  let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr_b = listener_b.local_addr().unwrap();

  let accepts_a = Arc::new(AtomicUsize::new(0));
  let accepts_a_srv = Arc::clone(&accepts_a);
  let heads_a = Arc::new(Mutex::new(Vec::<String>::new()));
  let heads_a_srv = Arc::clone(&heads_a);
  let heads_b = Arc::new(Mutex::new(Vec::<String>::new()));
  let heads_b_srv = Arc::clone(&heads_b);

  let srv_a = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener_a.accept().await else {
        break;
      };
      accepts_a_srv.fetch_add(1, Ordering::SeqCst);
      let log = Arc::clone(&heads_a_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          log.lock().unwrap().push(head);
          let reply: &[u8] = match target.as_str() {
            "/hop1" => {
              b"HTTP/1.1 302 Found\r\nlocation: http://ALPHA.TEST:80/hop2\r\ncontent-length: 0\r\n\r\n"
            }
            "/hop2" => {
              b"HTTP/1.1 302 Found\r\nlocation: http://beta.test/hop3\r\ncontent-length: 0\r\n\r\n"
            }
            "/hop4" => b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\ndone",
            other => panic!("unexpected target on origin A: {other}"),
          };
          if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let srv_b = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener_b.accept().await else {
        break;
      };
      let log = Arc::clone(&heads_b_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          log.lock().unwrap().push(head);
          assert_eq!(target, "/hop3");
          let reply =
            b"HTTP/1.1 302 Found\r\nlocation: http://alpha.test/hop4\r\ncontent-length: 0\r\n\r\n";
          if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let resolver = StaticResolver::new([(("alpha.test", 80), addr_a), (("beta.test", 80), addr_b)]);
  let client = ClientHandle::new(
    ClientOptions::new()
      .with_redirects(5)
      .with_dial(DialOptions::new().with_resolver(resolver)),
  )
  .unwrap();

  let mut req = Request::get("http://alpha.test/hop1")
    .unwrap()
    .with_field("authorization", "Bearer AUTH-SECRET-1")
    .unwrap()
    .with_field("proxy-authorization", "Basic PROXY-SECRET-2")
    .unwrap()
    .with_field("cookie", "sid=COOKIE-SECRET-3")
    .unwrap()
    .with_field("x-vault-key", "VAULT-SECRET-4")
    .unwrap()
    .with_field("x-trace", "trace-77")
    .unwrap();
  req
    .head_mut()
    .fields_mut()
    .mark_sensitive("x-vault-key")
    .unwrap();

  let resp = client.send_request(req).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.redirected_to(), Some("http://alpha.test/hop4"));
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"done");

  assert_eq!(
    accepts_a.load(Ordering::SeqCst),
    1,
    "normalized same-origin redirects and return hop should reuse origin A's pooled connection"
  );

  let reqs_a = heads_a.lock().unwrap().clone();
  let reqs_b = heads_b.lock().unwrap().clone();
  assert_eq!(reqs_a.len(), 3);
  assert_eq!(reqs_b.len(), 1);

  // Hops 1 and 2 (http://alpha.test -> http://ALPHA.TEST:80) are same-origin and keep all secrets.
  for same_origin_head in [&reqs_a[0], &reqs_a[1]] {
    assert_eq!(
      header_values(same_origin_head, "authorization"),
      ["Bearer AUTH-SECRET-1"]
    );
    assert_eq!(
      header_values(same_origin_head, "proxy-authorization"),
      ["Basic PROXY-SECRET-2"]
    );
    assert_eq!(
      header_values(same_origin_head, "cookie"),
      ["sid=COOKIE-SECRET-3"]
    );
    assert_eq!(
      header_values(same_origin_head, "x-vault-key"),
      ["VAULT-SECRET-4"]
    );
    assert_eq!(header_values(same_origin_head, "x-trace"), ["trace-77"]);
  }

  // Hop 3 (cross-origin beta.test) and hop 4 (return to alpha.test) must carry zero secrets.
  for stripped_head in [&reqs_b[0], &reqs_a[2]] {
    for secret_header in [
      "authorization",
      "proxy-authorization",
      "cookie",
      "x-vault-key",
    ] {
      assert!(
        header_values(stripped_head, secret_header).is_empty(),
        "unexpected {secret_header} leaked in:\n{stripped_head}"
      );
    }
    for secret_val in [
      "AUTH-SECRET-1",
      "PROXY-SECRET-2",
      "COOKIE-SECRET-3",
      "VAULT-SECRET-4",
    ] {
      assert!(
        !stripped_head.contains(secret_val),
        "secret value {secret_val} leaked in:\n{stripped_head}"
      );
    }
    assert_eq!(header_values(stripped_head, "x-trace"), ["trace-77"]);
  }

  drop(client);
  srv_a.abort();
  srv_b.abort();
}

// RFC 9112 §3.2 & RFC 9110 §15.4: an explicit Host header override is preserved across
// same-origin relative and absolute redirects, dropped on cross-origin redirects in favor of the
// new target authority, and never restored on a return hop.
#[tokio::test]
async fn redirect_preserves_explicit_host_override_same_origin_and_replaces_cross_origin() {
  let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr_a = listener_a.local_addr().unwrap();
  let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr_b = listener_b.local_addr().unwrap();

  let heads_a = Arc::new(Mutex::new(Vec::<String>::new()));
  let heads_a_srv = Arc::clone(&heads_a);
  let heads_b = Arc::new(Mutex::new(Vec::<String>::new()));
  let heads_b_srv = Arc::clone(&heads_b);

  let srv_a = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener_a.accept().await else {
        break;
      };
      let log = Arc::clone(&heads_a_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          log.lock().unwrap().push(head);
          let reply: &[u8] = match target.as_str() {
            "/start" => b"HTTP/1.1 302 Found\r\nlocation: /same-rel\r\ncontent-length: 0\r\n\r\n",
            "/same-rel" => {
              b"HTTP/1.1 302 Found\r\nlocation: http://alpha.test/same-abs\r\ncontent-length: 0\r\n\r\n"
            }
            "/same-abs" => {
              b"HTTP/1.1 302 Found\r\nlocation: http://beta.test/cross\r\ncontent-length: 0\r\n\r\n"
            }
            "/returned" => b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok",
            other => panic!("unexpected target on origin A: {other}"),
          };
          if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let srv_b = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener_b.accept().await else {
        break;
      };
      let log = Arc::clone(&heads_b_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          log.lock().unwrap().push(head);
          assert_eq!(target, "/cross");
          let reply =
            b"HTTP/1.1 302 Found\r\nlocation: http://alpha.test/returned\r\ncontent-length: 0\r\n\r\n";
          if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let resolver = StaticResolver::new([(("alpha.test", 80), addr_a), (("beta.test", 80), addr_b)]);
  let client = ClientHandle::new(
    ClientOptions::new()
      .with_redirects(6)
      .with_dial(DialOptions::new().with_resolver(resolver)),
  )
  .unwrap();

  let req = Request::get("http://alpha.test/start")
    .unwrap()
    .with_field("host", "vhost.override.test")
    .unwrap();
  let resp = client.send_request(req).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.redirected_to(), Some("http://alpha.test/returned"));
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");

  let reqs_a = heads_a.lock().unwrap().clone();
  let reqs_b = heads_b.lock().unwrap().clone();
  assert_eq!(reqs_a.len(), 4);
  assert_eq!(reqs_b.len(), 1);

  assert_eq!(header_values(&reqs_a[0], "host"), ["vhost.override.test"]);
  assert_eq!(header_values(&reqs_a[1], "host"), ["vhost.override.test"]);
  assert_eq!(header_values(&reqs_a[2], "host"), ["vhost.override.test"]);
  assert_eq!(header_values(&reqs_b[0], "host"), ["beta.test"]);
  assert_eq!(header_values(&reqs_a[3], "host"), ["alpha.test"]);

  drop(client);
  srv_a.abort();
  srv_b.abort();
}

// RFC 9110 §10.1.3 & §15.4: an explicit Referer header is preserved on same-origin HTTP redirects
// and stripped on cross-origin HTTP redirects (and never restored on a return hop).
#[tokio::test]
async fn redirect_preserves_explicit_referer_same_origin_and_strips_cross_origin_http() {
  let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr_a = listener_a.local_addr().unwrap();
  let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr_b = listener_b.local_addr().unwrap();

  let heads_a = Arc::new(Mutex::new(Vec::<String>::new()));
  let heads_a_srv = Arc::clone(&heads_a);
  let heads_b = Arc::new(Mutex::new(Vec::<String>::new()));
  let heads_b_srv = Arc::clone(&heads_b);

  let srv_a = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener_a.accept().await else {
        break;
      };
      let log = Arc::clone(&heads_a_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          log.lock().unwrap().push(head);
          let reply: &[u8] = match target.as_str() {
            "/r1" => b"HTTP/1.1 302 Found\r\nlocation: /r2\r\ncontent-length: 0\r\n\r\n",
            "/r2" => {
              b"HTTP/1.1 302 Found\r\nlocation: http://beta.test/r3\r\ncontent-length: 0\r\n\r\n"
            }
            "/r4" => b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok",
            other => panic!("unexpected target on origin A: {other}"),
          };
          if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let srv_b = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener_b.accept().await else {
        break;
      };
      let log = Arc::clone(&heads_b_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          log.lock().unwrap().push(head);
          assert_eq!(target, "/r3");
          let reply =
            b"HTTP/1.1 302 Found\r\nlocation: http://alpha.test/r4\r\ncontent-length: 0\r\n\r\n";
          if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let resolver = StaticResolver::new([(("alpha.test", 80), addr_a), (("beta.test", 80), addr_b)]);
  let client = ClientHandle::new(
    ClientOptions::new()
      .with_redirects(5)
      .with_dial(DialOptions::new().with_resolver(resolver)),
  )
  .unwrap();

  let req = Request::get("http://alpha.test/r1")
    .unwrap()
    .with_field("referer", "http://alpha.test/source-page")
    .unwrap();
  let resp = client.send_request(req).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");

  let reqs_a = heads_a.lock().unwrap().clone();
  let reqs_b = heads_b.lock().unwrap().clone();
  assert_eq!(reqs_a.len(), 3);
  assert_eq!(reqs_b.len(), 1);

  assert_eq!(
    header_values(&reqs_a[0], "referer"),
    ["http://alpha.test/source-page"]
  );
  assert_eq!(
    header_values(&reqs_a[1], "referer"),
    ["http://alpha.test/source-page"]
  );
  assert!(header_values(&reqs_b[0], "referer").is_empty());
  assert!(header_values(&reqs_a[2], "referer").is_empty());

  drop(client);
  srv_a.abort();
  srv_b.abort();
}

// RFC 9110 §4.3.1 & §15.4: a redirect to a subdomain is cross-origin, so Authorization, Cookie,
// and sensitive fields are stripped while non-sensitive request headers are copied across hops.
#[tokio::test]
async fn subdomain_redirect_strips_credentials_and_copies_non_sensitive_headers() {
  let listener_root = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr_root = listener_root.local_addr().unwrap();
  let listener_sub = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr_sub = listener_sub.local_addr().unwrap();

  let heads_root = Arc::new(Mutex::new(Vec::<String>::new()));
  let heads_root_srv = Arc::clone(&heads_root);
  let heads_sub = Arc::new(Mutex::new(Vec::<String>::new()));
  let heads_sub_srv = Arc::clone(&heads_sub);

  let srv_root = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener_root.accept().await else {
        break;
      };
      let log = Arc::clone(&heads_root_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          log.lock().unwrap().push(head);
          assert_eq!(target, "/entry");
          let reply =
            b"HTTP/1.1 302 Found\r\nlocation: http://sub.alpha.test/landing\r\ncontent-length: 0\r\n\r\n";
          if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let srv_sub = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener_sub.accept().await else {
        break;
      };
      let log = Arc::clone(&heads_sub_srv);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(head) = read_http_head(&mut sock, &mut buf).await {
          let target = request_target(&head).to_owned();
          log.lock().unwrap().push(head);
          assert_eq!(target, "/landing");
          let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nsub";
          if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      });
    }
  });

  let resolver = StaticResolver::new([
    (("alpha.test", 80), addr_root),
    (("sub.alpha.test", 80), addr_sub),
  ]);
  let client = ClientHandle::new(
    ClientOptions::new()
      .with_redirects(3)
      .with_dial(DialOptions::new().with_resolver(resolver)),
  )
  .unwrap();

  let mut req = Request::get("http://alpha.test/entry")
    .unwrap()
    .with_field("authorization", "Bearer SUB-AUTH-SECRET")
    .unwrap()
    .with_field("cookie", "session=SUB-COOKIE-SECRET")
    .unwrap()
    .with_field("x-api-token", "SUB-TOKEN-SECRET")
    .unwrap()
    .with_field("x-correlation-id", "corr-42")
    .unwrap()
    .with_field("accept", "application/json")
    .unwrap();
  req
    .head_mut()
    .fields_mut()
    .mark_sensitive("x-api-token")
    .unwrap();

  let resp = client.send_request(req).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.redirected_to(), Some("http://sub.alpha.test/landing"));
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"sub");

  let root_reqs = heads_root.lock().unwrap().clone();
  let sub_reqs = heads_sub.lock().unwrap().clone();
  assert_eq!(root_reqs.len(), 1);
  assert_eq!(sub_reqs.len(), 1);

  assert_eq!(
    header_values(&root_reqs[0], "authorization"),
    ["Bearer SUB-AUTH-SECRET"]
  );
  assert_eq!(
    header_values(&root_reqs[0], "cookie"),
    ["session=SUB-COOKIE-SECRET"]
  );
  assert_eq!(
    header_values(&root_reqs[0], "x-api-token"),
    ["SUB-TOKEN-SECRET"]
  );

  for secret_header in ["authorization", "cookie", "x-api-token"] {
    assert!(
      header_values(&sub_reqs[0], secret_header).is_empty(),
      "subdomain redirect leaked {secret_header}:\n{}",
      sub_reqs[0]
    );
  }
  for secret_val in ["SUB-AUTH-SECRET", "SUB-COOKIE-SECRET", "SUB-TOKEN-SECRET"] {
    assert!(
      !sub_reqs[0].contains(secret_val),
      "subdomain redirect leaked {secret_val}"
    );
  }
  assert_eq!(header_values(&sub_reqs[0], "x-correlation-id"), ["corr-42"]);
  assert_eq!(header_values(&sub_reqs[0], "accept"), ["application/json"]);

  drop(client);
  srv_root.abort();
  srv_sub.abort();
}

#[cfg(feature = "decompress")]
mod decompress_edges {
  use super::*;
  use std::error::Error as _;

  /// Standard IEEE CRC-32 for building RFC 1952 gzip fixtures.
  fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
      crc ^= u32::from(b);
      for _ in 0..8 {
        let mask = (crc & 1).wrapping_neg();
        crc = (crc >> 1) ^ (0xedb8_8320 & mask);
      }
    }
    !crc
  }

  /// Encodes `data` as a single RFC 1952 gzip member.
  fn gzip_encode(data: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(data, 6);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    out
  }

  /// Encodes `data` as an RFC 1950 zlib stream (`Content-Encoding: deflate`).
  fn zlib_encode(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
  }

  /// Formats an HTTP/1.1 200 OK response with `Content-Encoding` and `Content-Length`.
  fn coded_response(coding: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
      "HTTP/1.1 200 OK\r\ncontent-encoding: {coding}\r\ncontent-length: {}\r\n\r\n",
      body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
  }

  /// Formats a chunked HTTP/1.1 200 OK response with `Content-Encoding`.
  fn chunked_coded_response(coding: &str, chunks: &[&[u8]]) -> Vec<u8> {
    let mut wire = format!(
      "HTTP/1.1 200 OK\r\ncontent-encoding: {coding}\r\ntransfer-encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for chunk in chunks {
      wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
      wire.extend_from_slice(chunk);
      wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");
    wire
  }

  // RFC 9110 §8.4: when the caller explicitly supplies Accept-Encoding, the client forwards it
  // unmodified on the wire and leaves the encoded response untouched.
  #[tokio::test]
  async fn explicit_accept_encoding_is_forwarded_unmodified_without_decoding() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gz_body = gzip_encode(b"compressed-response-payload");
    let gz_wire = coded_response("gzip", &gz_body);
    let captured_head = Arc::new(Mutex::new(None::<String>));
    let captured_srv = Arc::clone(&captured_head);

    let srv = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let head = read_http_head(&mut sock, &mut buf).await.unwrap();
      *captured_srv.lock().unwrap() = Some(head);
      sock.write_all(&gz_wire).await.unwrap();
      sock.flush().await.unwrap();
    });

    let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();
    let resp = client
      .send_request(
        Request::get(&format!("http://{addr}/raw"))
          .unwrap()
          .with_field("accept-encoding", "gzip;q=0.7, identity")
          .unwrap(),
      )
      .await
      .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.fields().get("content-encoding"),
      Some(b"gzip".as_slice())
    );
    let expected_len = gz_body.len().to_string();
    assert_eq!(
      resp.fields().get("content-length"),
      Some(expected_len.as_bytes())
    );
    assert_eq!(resp.into_body().collect(4096).await.unwrap(), gz_body);

    drop(client);
    srv.await.unwrap();

    let head = captured_head.lock().unwrap().clone().unwrap();
    assert_eq!(
      header_values(&head, "accept-encoding"),
      ["gzip;q=0.7, identity"]
    );
  }

  // RFC 9112 §6.3 & RFC 9110 §9.3.2: under automatic decompression, HEAD requests still carry
  // Accept-Encoding on the wire, and HEAD/204/304 responses with Content-Encoding: gzip yield an
  // empty body without attempting decompression or stripping metadata headers.
  #[tokio::test]
  async fn auto_decompress_sends_accept_encoding_on_head_and_skips_bodyless_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let captured_heads = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured_srv = Arc::clone(&captured_heads);

    let srv = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let log = Arc::clone(&captured_srv);
        tokio::spawn(async move {
          let mut buf = Vec::new();
          while let Some(head) = read_http_head(&mut sock, &mut buf).await {
            let target = request_target(&head).to_owned();
            log.lock().unwrap().push(head);
            let reply: &[u8] = match target.as_str() {
              "/head" => b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 64\r\n\r\n",
              "/no-content" => b"HTTP/1.1 204 No Content\r\ncontent-encoding: gzip\r\n\r\n",
              "/not-modified" => b"HTTP/1.1 304 Not Modified\r\ncontent-encoding: gzip\r\n\r\n",
              other => panic!("unexpected target: {other}"),
            };
            if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
              break;
            }
          }
        });
      }
    });

    let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();

    let head_resp = client
      .send_request(Request::new(Method::HEAD, &format!("http://{addr}/head")).unwrap())
      .await
      .unwrap();
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
      head_resp.fields().get("content-encoding"),
      Some(b"gzip".as_slice())
    );
    assert_eq!(
      head_resp.fields().get("content-length"),
      Some(b"64".as_slice())
    );
    assert!(head_resp.into_body().collect(64).await.unwrap().is_empty());

    let no_content_resp = client
      .send_request(Request::get(&format!("http://{addr}/no-content")).unwrap())
      .await
      .unwrap();
    assert_eq!(no_content_resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(
      no_content_resp.fields().get("content-encoding"),
      Some(b"gzip".as_slice())
    );
    assert!(
      no_content_resp
        .into_body()
        .collect(64)
        .await
        .unwrap()
        .is_empty()
    );

    let not_modified_resp = client
      .send_request(Request::get(&format!("http://{addr}/not-modified")).unwrap())
      .await
      .unwrap();
    assert_eq!(not_modified_resp.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
      not_modified_resp.fields().get("content-encoding"),
      Some(b"gzip".as_slice())
    );
    assert!(
      not_modified_resp
        .into_body()
        .collect(64)
        .await
        .unwrap()
        .is_empty()
    );

    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    let heads = captured_heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 3);
    assert_eq!(
      header_values(&heads[0], "accept-encoding"),
      ["gzip, deflate"]
    );

    drop(client);
    srv.abort();
  }

  // RFC 9110 §8.4: automatic decompression decodes a single Content-Encoding: gzip layer in one
  // pass without recursing into decoded bytes that themselves form a valid gzip stream, and strips
  // Content-Encoding and Content-Length.
  #[tokio::test]
  async fn auto_decompress_decodes_nested_gzip_in_single_pass_and_strips_headers() {
    let plaintext = b"innermost-payload-must-stay-encoded-on-single-pass";
    let inner_gz = gzip_encode(plaintext);
    let outer_gz = gzip_encode(&inner_gz);
    assert!(inner_gz.starts_with(&[0x1f, 0x8b, 0x08]));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let wire_outer = coded_response("gzip", &outer_gz);
    let wire_inner = coded_response("gzip", &inner_gz);

    let srv = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = Vec::new();
      while let Some(head) = read_http_head(&mut sock, &mut buf).await {
        let reply = match request_target(&head) {
          "/nested" => &wire_outer,
          "/inner-check" => &wire_inner,
          other => panic!("unexpected target: {other}"),
        };
        if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
          break;
        }
      }
    });

    let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();

    // First response carries gzip(gzip(plaintext)): exactly one gzip layer is decoded.
    let resp = client
      .send_request(Request::get(&format!("http://{addr}/nested")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.fields().get("content-encoding").is_none());
    assert!(resp.fields().get("content-length").is_none());
    let decoded_once = resp.into_body().collect(4096).await.unwrap();
    assert_eq!(decoded_once, inner_gz);
    assert!(decoded_once.starts_with(&[0x1f, 0x8b, 0x08]));

    // Control check: the inner bytes are a valid standalone gzip stream decoding to `plaintext`.
    let check = client
      .send_request(Request::get(&format!("http://{addr}/inner-check")).unwrap())
      .await
      .unwrap();
    assert_eq!(check.into_body().collect(4096).await.unwrap(), plaintext);

    drop(client);
    srv.await.unwrap();
  }

  // RFC 9110 §8.4: transparent decompression matches Content-Encoding coding tokens ASCII
  // case-insensitively, including GZIP, x-gzip, and DEFLATE variants.
  #[tokio::test]
  async fn transparent_decompression_matches_content_encoding_case_insensitively() {
    let cases: [(&str, &str, Vec<u8>, &[u8]); 6] = [
      (
        "/upper-gzip",
        "GZIP",
        gzip_encode(b"upper-gzip-body"),
        b"upper-gzip-body",
      ),
      (
        "/mixed-gzip",
        "GzIp",
        gzip_encode(b"mixed-gzip-body"),
        b"mixed-gzip-body",
      ),
      (
        "/lower-xgzip",
        "x-gzip",
        gzip_encode(b"lower-xgzip-body"),
        b"lower-xgzip-body",
      ),
      (
        "/upper-xgzip",
        "X-GZIP",
        gzip_encode(b"upper-xgzip-body"),
        b"upper-xgzip-body",
      ),
      (
        "/upper-deflate",
        "DEFLATE",
        zlib_encode(b"upper-deflate-body"),
        b"upper-deflate-body",
      ),
      (
        "/mixed-deflate",
        "DeFlAtE",
        zlib_encode(b"mixed-deflate-body"),
        b"mixed-deflate-body",
      ),
    ];

    let responses: HashMap<String, Vec<u8>> = cases
      .iter()
      .map(|(path, coding, encoded, _)| ((*path).to_owned(), coded_response(coding, encoded)))
      .collect();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = Vec::new();
      while let Some(head) = read_http_head(&mut sock, &mut buf).await {
        let reply = responses
          .get(request_target(&head))
          .expect("known case path");
        if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
          break;
        }
      }
    });

    let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();
    for (path, coding, _encoded, expected) in &cases {
      let resp = client
        .send_request(Request::get(&format!("http://{addr}{path}")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK, "coding={coding}");
      assert!(
        resp.fields().get("content-encoding").is_none(),
        "content-encoding not stripped for {coding}"
      );
      assert!(
        resp.fields().get("content-length").is_none(),
        "content-length not stripped for {coding}"
      );
      let got = resp.into_body().collect(4096).await.unwrap();
      assert_eq!(got, *expected, "decoded body mismatch for {coding}");
    }

    drop(client);
    srv.await.unwrap();
  }

  // RFC 9112 §9.3: dropping a partially read healthy gzip-compressed chunked body drains the
  // underlying chunked HTTP/1.1 framing to the next message boundary so the connection returns to
  // the pool and is reused.
  #[tokio::test]
  async fn dropping_partially_read_chunked_gzip_body_drains_and_reuses_connection() {
    let m1 = gzip_encode(&[b'a'; 1024]);
    let m2 = gzip_encode(&[b'b'; 2048]);
    let m3 = gzip_encode(&[b'c'; 2048]);
    let chunked_gz = chunked_coded_response("gzip", &[&m1, &m2, &m3]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let srv = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let chunked_gz = chunked_gz.clone();
        tokio::spawn(async move {
          let mut buf = Vec::new();
          while let Some(head) = read_http_head(&mut sock, &mut buf).await {
            let reply: &[u8] = match request_target(&head) {
              "/chunked-gz" => &chunked_gz,
              "/reused" => b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nreused",
              other => panic!("unexpected target: {other}"),
            };
            if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
              break;
            }
          }
        });
      }
    });

    let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();

    let resp1 = client
      .send_request(Request::get(&format!("http://{addr}/chunked-gz")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert!(resp1.fields().get("content-encoding").is_none());

    // Read only a small prefix from the first gzip member while remaining chunks are still unread.
    let mut body = resp1.into_body();
    let mut prefix = [0u8; 16];
    let n = body.read(&mut prefix).await.unwrap();
    assert!(n > 0);
    assert!(prefix[..n].iter().all(|&b| b == b'a'));
    assert_eq!(client.stats().busy(), 1);
    assert_eq!(client.stats().idle(), 0);

    // Dropping the partially read decoded body must drain the remaining chunked wire stream and
    // return the connection to idle.
    drop(body);
    assert_eq!(client.stats().busy(), 0);
    assert_eq!(client.stats().idle(), 1);

    let resp2 = client
      .send_request(Request::get(&format!("http://{addr}/reused")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"reused");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    drop(client);
    srv.abort();
  }

  // RFC 9110 §8.4: transparent gzip decompression fails cleanly on an invalid gzip header without
  // panicking and latches the Decode error across subsequent data() and read() calls.
  #[tokio::test]
  async fn invalid_gzip_header_returns_sticky_decode_error_without_panicking() {
    let bad_wire = coded_response("gzip", b"NOT-A-VALID-GZIP-HEADER!");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        let wire = bad_wire.clone();
        tokio::spawn(async move {
          let mut buf = Vec::new();
          while read_http_head(&mut sock, &mut buf).await.is_some() {
            if sock.write_all(&wire).await.is_err() || sock.flush().await.is_err() {
              break;
            }
          }
        });
      }
    });

    let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();

    // First body: fail via data(), then verify sticky Decode error on repeated data() and read().
    {
      let resp = client
        .send_request(Request::get(&format!("http://{addr}/bad-data")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let mut body = resp.into_body();

      let err1 = body
        .data()
        .await
        .expect("first data() yields error")
        .unwrap_err();
      assert_eq!(err1.kind(), ErrorKind::Decode);
      assert!(err1.source().is_some());

      let err2 = body
        .data()
        .await
        .expect("second data() repeats sticky error")
        .unwrap_err();
      assert_eq!(err2.kind(), ErrorKind::Decode);

      let mut scratch = [0u8; 32];
      let err3 = body
        .read(&mut scratch)
        .await
        .expect_err("read() repeats sticky error");
      assert_eq!(err3.kind(), ErrorKind::Decode);
      drop(body);
      assert_eq!(client.stats().busy(), 0);
    }

    // Second body: fail via direct read(), then verify sticky Decode error on read() and data().
    {
      let resp = client
        .send_request(Request::get(&format!("http://{addr}/bad-read")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let mut body = resp.into_body();

      let mut scratch = [0u8; 32];
      let err1 = body
        .read(&mut scratch)
        .await
        .expect_err("first read() yields error");
      assert_eq!(err1.kind(), ErrorKind::Decode);
      assert!(err1.source().is_some());

      let err2 = body
        .read(&mut scratch)
        .await
        .expect_err("second read() repeats sticky error");
      assert_eq!(err2.kind(), ErrorKind::Decode);

      let err3 = body
        .data()
        .await
        .expect("data() repeats sticky error")
        .unwrap_err();
      assert_eq!(err3.kind(), ErrorKind::Decode);
      drop(body);
      assert_eq!(client.stats().busy(), 0);
    }

    drop(client);
    srv.abort();
  }
}

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
mod tls_edges {
  use super::*;
  use fulmar_http::{ConnectInfo, TlsClient, TlsServer, Version};
  use fulmar_net::NetStream;
  use fulmar_tls::{
    SystemClock,
    rustls::{
      ClientConfig, RootCertStore, ServerConfig,
      crypto::Identity,
      pki_types::{CertificateDer, PrivateKeyDer},
    },
  };
  use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
  use std::task::{Context, Poll};

  struct TokioCompat(TcpStream);

  impl futures_util::AsyncRead for TokioCompat {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let mut read_buf = tokio::io::ReadBuf::new(buf);
      match tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, &mut read_buf) {
        Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        Poll::Pending => Poll::Pending,
      }
    }
  }

  impl futures_util::AsyncWrite for TokioCompat {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
  }

  fn build_tls_pair(sans: &[&str]) -> (TlsClient, TlsServer) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "h1-edges-test-ca");
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let leaf_params =
      CertificateParams::new(sans.iter().copied().map(str::to_owned).collect::<Vec<_>>()).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert: CertificateDer<'static> =
      leaf_params.signed_by(&leaf_key, &issuer).unwrap().into();
    let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();

    let provider = fulmar_tls::default_provider();
    let client_cfg =
      ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
      .unwrap();

    (
      TlsClient::from_config(Arc::new(client_cfg)),
      TlsServer::from_config(server_cfg, &[Version::Http11]).unwrap(),
    )
  }

  async fn read_tls_head(
    stream: &mut NetStream<agnostic_net::tokio::TcpStream>,
    buf: &mut Vec<u8>,
  ) -> Option<String> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      match stream.read(&mut tmp).await {
        Ok(0) | Err(_) => return None,
        Ok(n) => buf.extend_from_slice(&tmp[..n]),
      }
    };
    let head: Vec<u8> = buf.drain(..head_end).collect();
    Some(String::from_utf8_lossy(&head).into_owned())
  }

  async fn spawn_tls_origin(
    tls: TlsServer,
    label: &'static [u8],
  ) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
      loop {
        let Ok((tcp, peer)) = listener.accept().await else {
          break;
        };
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let tls = tls.clone();
        tokio::spawn(async move {
          let plain = NetStream::<agnostic_net::tokio::TcpStream>::boxed(
            TokioCompat(tcp),
            ConnectInfo::new(Some(peer)),
          );
          let Ok(mut stream) = tls.accept(plain).await else {
            return;
          };
          let mut buf = Vec::new();
          let reply = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", label.len());
          while read_tls_head(&mut stream, &mut buf).await.is_some() {
            if stream.write_all(reply.as_bytes()).await.is_err()
              || stream.write_all(label).await.is_err()
              || stream.flush().await.is_err()
            {
              break;
            }
          }
        });
      }
    });
    (addr, accepts, task)
  }

  // RFC 9112 §9.6: when a TLS HTTP/1.1 server closes a keep-alive connection immediately after
  // sending a 200 response, the client delivers response 1 cleanly and redials TLS for request 2.
  #[tokio::test]
  async fn https_client_reads_response_and_redials_after_immediate_tls_close() {
    let (tls_client, tls_server) = build_tls_pair(&["127.0.0.1", "localhost"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let srv = tokio::spawn(async move {
      // Connection 1: answers /first without Connection: close and immediately closes TLS.
      {
        let (tcp, peer) = listener.accept().await.unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let plain = NetStream::<agnostic_net::tokio::TcpStream>::boxed(
          TokioCompat(tcp),
          ConnectInfo::new(Some(peer)),
        );
        let mut tls_stream = tls_server.accept(plain).await.unwrap();
        let mut buf = Vec::new();
        let head = read_tls_head(&mut tls_stream, &mut buf).await.unwrap();
        assert_eq!(request_target(&head), "/first");
        tls_stream
          .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\ntls-one")
          .await
          .unwrap();
        tls_stream.flush().await.unwrap();
        let _ = tls_stream.close().await;
      }

      // Connection 2: serves the redialed /second request over a fresh TLS handshake.
      {
        let (tcp, peer) = listener.accept().await.unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let plain = NetStream::<agnostic_net::tokio::TcpStream>::boxed(
          TokioCompat(tcp),
          ConnectInfo::new(Some(peer)),
        );
        let mut tls_stream = tls_server.accept(plain).await.unwrap();
        let mut buf = Vec::new();
        let head = read_tls_head(&mut tls_stream, &mut buf).await.unwrap();
        assert_eq!(request_target(&head), "/second");
        tls_stream
          .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\ntls-two")
          .await
          .unwrap();
        tls_stream.flush().await.unwrap();
        let _ = read_tls_head(&mut tls_stream, &mut buf).await;
      }
    });

    let client =
      ClientHandle::new(ClientOptions::new().with_dial(DialOptions::new().with_tls(tls_client)))
        .unwrap();

    let r1 = client
      .send_request(Request::get(&format!("https://127.0.0.1:{}/first", addr.port())).unwrap())
      .await
      .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.head().version(), Version::Http11);
    assert!(r1.info().and_then(|i| i.tls()).is_some());
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"tls-one");

    let r2 = client
      .send_request(Request::get(&format!("https://127.0.0.1:{}/second", addr.port())).unwrap())
      .await
      .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.head().version(), Version::Http11);
    assert!(r2.info().and_then(|i| i.tls()).is_some());
    assert_eq!(r2.into_body().collect(64).await.unwrap(), b"tls-two");

    assert_eq!(client.stats().busy(), 0);
    drop(client);
    srv.await.unwrap();
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
  }

  // RFC 9110 §4.3.1: client pool keys separate direct plaintext http and secured https
  // connections to the same host and port, and isolate https CONNECT tunnels per target origin.
  #[tokio::test]
  async fn pool_separates_http_and_https_on_same_host_and_isolates_connect_tunnels() {
    let (tls_client, tls_server) = build_tls_pair(&["127.0.0.1", "alpha.test", "beta.test"]);

    // Part 1: One host and port serving both plaintext HTTP and TLS HTTPS (distinguished by the
    // initial TLS handshake byte 0x16).
    let dual_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dual_addr = dual_listener.local_addr().unwrap();
    let plain_accepts = Arc::new(AtomicUsize::new(0));
    let tls_accepts = Arc::new(AtomicUsize::new(0));
    let plain_accepts_srv = Arc::clone(&plain_accepts);
    let tls_accepts_srv = Arc::clone(&tls_accepts);
    let dual_tls = tls_server.clone();

    let dual_srv = tokio::spawn(async move {
      loop {
        let Ok((mut sock, peer)) = dual_listener.accept().await else {
          break;
        };
        let tls = dual_tls.clone();
        let plain_cnt = Arc::clone(&plain_accepts_srv);
        let tls_cnt = Arc::clone(&tls_accepts_srv);
        tokio::spawn(async move {
          let mut first = [0u8; 1];
          let Ok(n) = sock.peek(&mut first).await else {
            return;
          };
          if n == 0 {
            return;
          }
          if first[0] == 0x16 {
            tls_cnt.fetch_add(1, Ordering::SeqCst);
            let plain = NetStream::<agnostic_net::tokio::TcpStream>::boxed(
              TokioCompat(sock),
              ConnectInfo::new(Some(peer)),
            );
            let Ok(mut tls_stream) = tls.accept(plain).await else {
              return;
            };
            let mut buf = Vec::new();
            while read_tls_head(&mut tls_stream, &mut buf).await.is_some() {
              if tls_stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhttps")
                .await
                .is_err()
                || tls_stream.flush().await.is_err()
              {
                break;
              }
            }
          } else {
            plain_cnt.fetch_add(1, Ordering::SeqCst);
            let mut buf = Vec::new();
            while read_http_head(&mut sock, &mut buf).await.is_some() {
              if sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nhttp")
                .await
                .is_err()
                || sock.flush().await.is_err()
              {
                break;
              }
            }
          }
        });
      }
    });

    let direct_client = ClientHandle::new(
      ClientOptions::new().with_dial(DialOptions::new().with_tls(tls_client.clone())),
    )
    .unwrap();
    let port = dual_addr.port();

    let p1 = direct_client
      .send_request(Request::get(&format!("http://127.0.0.1:{port}/p1")).unwrap())
      .await
      .unwrap();
    assert!(p1.info().and_then(|i| i.tls()).is_none());
    assert_eq!(p1.into_body().collect(64).await.unwrap(), b"http");
    assert_eq!(plain_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(tls_accepts.load(Ordering::SeqCst), 0);

    let t1 = direct_client
      .send_request(Request::get(&format!("https://127.0.0.1:{port}/t1")).unwrap())
      .await
      .unwrap();
    assert!(t1.info().and_then(|i| i.tls()).is_some());
    assert_eq!(t1.into_body().collect(64).await.unwrap(), b"https");
    assert_eq!(plain_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(tls_accepts.load(Ordering::SeqCst), 1);

    let p2 = direct_client
      .send_request(Request::get(&format!("http://127.0.0.1:{port}/p2")).unwrap())
      .await
      .unwrap();
    assert_eq!(p2.into_body().collect(64).await.unwrap(), b"http");
    let t2 = direct_client
      .send_request(Request::get(&format!("https://127.0.0.1:{port}/t2")).unwrap())
      .await
      .unwrap();
    assert_eq!(t2.into_body().collect(64).await.unwrap(), b"https");

    assert_eq!(plain_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(tls_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(direct_client.stats().busy(), 0);
    assert_eq!(direct_client.stats().idle(), 2);

    drop(direct_client);
    dual_srv.abort();

    // Part 2: Two distinct HTTPS origins reached through one CONNECT proxy on a single client.
    let (addr_a, accepts_a, task_a) = spawn_tls_origin(tls_server.clone(), b"origin-a").await;
    let (addr_b, accepts_b, task_b) = spawn_tls_origin(tls_server, b"origin-b").await;

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let connect_targets = Arc::new(Mutex::new(Vec::<String>::new()));
    let targets_srv = Arc::clone(&connect_targets);

    let proxy_srv = tokio::spawn(async move {
      loop {
        let Ok((mut client_sock, _)) = proxy_listener.accept().await else {
          break;
        };
        let targets = Arc::clone(&targets_srv);
        tokio::spawn(async move {
          let mut buf = Vec::new();
          let Some(head) = read_http_head(&mut client_sock, &mut buf).await else {
            return;
          };
          assert!(head.starts_with("CONNECT "), "expected CONNECT: {head}");
          let target = request_target(&head).to_owned();
          targets.lock().unwrap().push(target.clone());
          let upstream_addr = match target.as_str() {
            "alpha.test:443" => addr_a,
            "beta.test:443" => addr_b,
            other => panic!("unexpected CONNECT target: {other}"),
          };
          let mut upstream = TcpStream::connect(upstream_addr).await.unwrap();
          client_sock
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
          client_sock.flush().await.unwrap();
          if !buf.is_empty() {
            let _ = upstream.write_all(&buf).await;
          }
          let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream).await;
        });
      }
    });

    let proxied_client = ClientHandle::new(
      ClientOptions::new().with_dial(
        DialOptions::new()
          .with_proxy(ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap())
          .with_tls(tls_client),
      ),
    )
    .unwrap();

    for (url, expected) in [
      ("https://alpha.test/1", b"origin-a".as_slice()),
      ("https://beta.test/1", b"origin-b".as_slice()),
      ("https://alpha.test/2", b"origin-a".as_slice()),
      ("https://beta.test/2", b"origin-b".as_slice()),
    ] {
      let resp = proxied_client
        .send_request(Request::get(url).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), expected);
    }

    let recorded_targets = connect_targets.lock().unwrap().clone();
    assert_eq!(recorded_targets, ["alpha.test:443", "beta.test:443"]);
    assert_eq!(accepts_a.load(Ordering::SeqCst), 1);
    assert_eq!(accepts_b.load(Ordering::SeqCst), 1);
    assert_eq!(proxied_client.stats().busy(), 0);
    assert_eq!(proxied_client.stats().idle(), 2);

    drop(proxied_client);
    proxy_srv.abort();
    task_a.abort();
    task_b.abort();
  }

  // RFC 9110 §10.1.3 & §15.4: an explicit Referer header is preserved across same-origin HTTPS
  // redirects and stripped on cross-origin HTTPS->HTTPS and HTTP->HTTPS redirects.
  #[tokio::test]
  async fn redirect_preserves_explicit_referer_same_origin_and_strips_cross_origin_https() {
    let (tls_client, tls_server) = build_tls_pair(&["alpha.test", "beta.test"]);

    let plain_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_a_addr = plain_a_listener.local_addr().unwrap();
    let tls_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_a_addr = tls_a_listener.local_addr().unwrap();
    let tls_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_b_addr = tls_b_listener.local_addr().unwrap();

    let tls_a_heads = Arc::new(Mutex::new(Vec::<String>::new()));
    let tls_a_heads_srv = Arc::clone(&tls_a_heads);
    let tls_b_heads = Arc::new(Mutex::new(Vec::<String>::new()));
    let tls_b_heads_srv = Arc::clone(&tls_b_heads);

    let plain_a_srv = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = plain_a_listener.accept().await else {
          break;
        };
        tokio::spawn(async move {
          let mut buf = Vec::new();
          while let Some(head) = read_http_head(&mut sock, &mut buf).await {
            assert_eq!(request_target(&head), "/upgrade");
            let reply = b"HTTP/1.1 302 Found\r\nlocation: https://alpha.test/upgraded\r\ncontent-length: 0\r\n\r\n";
            if sock.write_all(reply).await.is_err() || sock.flush().await.is_err() {
              break;
            }
          }
        });
      }
    });

    let tls_a_cfg = tls_server.clone();
    let tls_a_srv = tokio::spawn(async move {
      loop {
        let Ok((tcp, peer)) = tls_a_listener.accept().await else {
          break;
        };
        let tls = tls_a_cfg.clone();
        let log = Arc::clone(&tls_a_heads_srv);
        tokio::spawn(async move {
          let plain = NetStream::<agnostic_net::tokio::TcpStream>::boxed(
            TokioCompat(tcp),
            ConnectInfo::new(Some(peer)),
          );
          let Ok(mut stream) = tls.accept(plain).await else {
            return;
          };
          let mut buf = Vec::new();
          while let Some(head) = read_tls_head(&mut stream, &mut buf).await {
            let target = request_target(&head).to_owned();
            log.lock().unwrap().push(head);
            let reply: &[u8] = match target.as_str() {
              "/s1" => b"HTTP/1.1 302 Found\r\nlocation: /s2\r\ncontent-length: 0\r\n\r\n",
              "/s2" => {
                b"HTTP/1.1 302 Found\r\nlocation: https://beta.test/s3\r\ncontent-length: 0\r\n\r\n"
              }
              "/upgraded" => b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\nupgraded",
              other => panic!("unexpected target on TLS origin A: {other}"),
            };
            if stream.write_all(reply).await.is_err() || stream.flush().await.is_err() {
              break;
            }
          }
        });
      }
    });

    let tls_b_srv = tokio::spawn(async move {
      loop {
        let Ok((tcp, peer)) = tls_b_listener.accept().await else {
          break;
        };
        let tls = tls_server.clone();
        let log = Arc::clone(&tls_b_heads_srv);
        tokio::spawn(async move {
          let plain = NetStream::<agnostic_net::tokio::TcpStream>::boxed(
            TokioCompat(tcp),
            ConnectInfo::new(Some(peer)),
          );
          let Ok(mut stream) = tls.accept(plain).await else {
            return;
          };
          let mut buf = Vec::new();
          while let Some(head) = read_tls_head(&mut stream, &mut buf).await {
            let target = request_target(&head).to_owned();
            log.lock().unwrap().push(head);
            assert_eq!(target, "/s3");
            let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\nhttps-cross";
            if stream.write_all(reply).await.is_err() || stream.flush().await.is_err() {
              break;
            }
          }
        });
      }
    });

    let resolver = StaticResolver::new([
      (("alpha.test", 80), plain_a_addr),
      (("alpha.test", 443), tls_a_addr),
      (("beta.test", 443), tls_b_addr),
    ]);
    let client = ClientHandle::new(
      ClientOptions::new().with_redirects(5).with_dial(
        DialOptions::new()
          .with_resolver(resolver)
          .with_tls(tls_client),
      ),
    )
    .unwrap();

    // 1. HTTPS same-origin preserves Referer; HTTPS cross-origin strips Referer.
    let resp1 = client
      .send_request(
        Request::get("https://alpha.test/s1")
          .unwrap()
          .with_field("referer", "https://alpha.test/secure-page")
          .unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(resp1.into_body().collect(64).await.unwrap(), b"https-cross");

    // 2. HTTP -> HTTPS upgrade is a scheme change (cross-origin) and strips Referer.
    let resp2 = client
      .send_request(
        Request::get("http://alpha.test/upgrade")
          .unwrap()
          .with_field("referer", "http://alpha.test/plain-page")
          .unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(resp2.into_body().collect(64).await.unwrap(), b"upgraded");

    let reqs_a = tls_a_heads.lock().unwrap().clone();
    let reqs_b = tls_b_heads.lock().unwrap().clone();
    assert_eq!(reqs_a.len(), 3);
    assert_eq!(reqs_b.len(), 1);

    assert_eq!(
      header_values(&reqs_a[0], "referer"),
      ["https://alpha.test/secure-page"]
    );
    assert_eq!(
      header_values(&reqs_a[1], "referer"),
      ["https://alpha.test/secure-page"]
    );
    assert!(header_values(&reqs_b[0], "referer").is_empty());
    assert!(header_values(&reqs_a[2], "referer").is_empty());

    drop(client);
    plain_a_srv.abort();
    tls_a_srv.abort();
    tls_b_srv.abort();
  }
}
