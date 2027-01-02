//! Clean-room edge-case integration tests for `fulmar-http`:
//! - compressed 3xx redirect bodies are dropped without decompression;
//! - client retries never happen mid-body and truncated/stalled post-retry bodies fail promptly;
//! - `Duration::MAX` drain and client timeouts never panic on clock arithmetic.

#![forbid(unsafe_code)]

#[cfg(all(feature = "decompress", any(feature = "tokio", feature = "blocking")))]
fn crc32(data: &[u8]) -> u32 {
  let mut crc: u32 = 0xffff_ffff;
  for &byte in data {
    crc ^= u32::from(byte);
    for _ in 0..8 {
      let mask = (crc & 1).wrapping_neg();
      crc = (crc >> 1) ^ (0xedb8_8320 & mask);
    }
  }
  !crc
}

#[cfg(all(feature = "decompress", any(feature = "tokio", feature = "blocking")))]
fn gzip_encode(data: &[u8]) -> Vec<u8> {
  let deflated = miniz_oxide::deflate::compress_to_vec(data, 9);
  let mut out = Vec::with_capacity(10 + deflated.len() + 8);
  out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff]);
  out.extend_from_slice(&deflated);
  out.extend_from_slice(&crc32(data).to_le_bytes());
  out.extend_from_slice(&(data.len() as u32).to_le_bytes());
  out
}

#[cfg(all(feature = "tokio", feature = "decompress"))]
mod tokio_redirect_decompress {
  use super::gzip_encode;
  use fulmar_http::{
    ClientOptions, ErrorKind, Limit, Limits, Request, StatusCode, tokio::ClientHandle,
  };
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
  };

  async fn read_head(sock: &mut tokio::net::TcpStream, buf: &mut Vec<u8>) -> Option<String> {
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

  #[tokio::test]
  async fn followed_3xx_redirect_never_decompresses_gzip_bomb_or_corrupt_body() {
    let zeros = vec![0u8; 512 * 1024];
    let bomb = Arc::new(gzip_encode(&zeros));
    let final_gz = Arc::new(gzip_encode(b"final-ok"));
    assert!(
      bomb.len() < 4 * 1024,
      "512 KiB zero payload must compress tightly ({} bytes)",
      bomb.len()
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let bomb_srv = Arc::clone(&bomb);
    let final_srv = Arc::clone(&final_gz);

    let srv = tokio::spawn(async move {
      // Handle keep-alive requests across one or more connections until client drops.
      let mut tasks = Vec::new();
      while let Ok((mut sock, _)) = listener.accept().await {
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let bomb = Arc::clone(&bomb_srv);
        let final_gz = Arc::clone(&final_srv);
        tasks.push(tokio::spawn(async move {
          let mut buf = Vec::new();
          while let Some(head) = read_head(&mut sock, &mut buf).await {
            let line = head.lines().next().unwrap_or("");
            let reply = if line.starts_with("GET /redirect-bomb ") {
              let mut r = format!(
                "HTTP/1.1 302 Found\r\nlocation: /final\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                bomb.len()
              )
              .into_bytes();
              r.extend_from_slice(&bomb);
              r
            } else if line.starts_with("GET /redirect-corrupt ") {
              let corrupt = b"not-a-valid-gzip-stream";
              let mut r = format!(
                "HTTP/1.1 301 Moved Permanently\r\nlocation: /final\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                corrupt.len()
              )
              .into_bytes();
              r.extend_from_slice(corrupt);
              r
            } else if line.starts_with("GET /final ") {
              let mut r = format!(
                "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                final_gz.len()
              )
              .into_bytes();
              r.extend_from_slice(&final_gz);
              r
            } else if line.starts_with("GET /direct-bomb ") {
              let mut r = format!(
                "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                bomb.len()
              )
              .into_bytes();
              r.extend_from_slice(&bomb);
              r
            } else {
              panic!("unexpected request line: {line}");
            };
            if sock.write_all(&reply).await.is_err() {
              break;
            }
            let _ = sock.flush().await;
          }
        }));
      }
      for t in tasks {
        let _ = t.await;
      }
    });

    let client = ClientHandle::new(
      ClientOptions::new()
        .with_redirects(3)
        .with_decompress(true)
        .with_limits(
          Limits::client()
            .with_max_decoded_bytes(Some(4_096))
            .with_max_expansion(Some(10)),
        ),
    )
    .unwrap();

    // 1. 302 carrying a 512 KiB gzip bomb is followed without triggering decompression limits.
    let resp = client
      .send_request(Request::get(&format!("http://{addr}/redirect-bomb")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.redirected_to(),
      Some(format!("http://{addr}/final").as_str())
    );
    assert_eq!(resp.into_body().collect(1024).await.unwrap(), b"final-ok");

    // 2. 301 carrying corrupt gzip bytes is also dropped without decoding.
    let resp2 = client
      .send_request(Request::get(&format!("http://{addr}/redirect-corrupt")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(resp2.into_body().collect(1024).await.unwrap(), b"final-ok");

    // 3. Control: the exact same gzip bomb on a final 200 OK MUST trip `Limit::Decoded`.
    let bomb_resp = client
      .send_request(Request::get(&format!("http://{addr}/direct-bomb")).unwrap())
      .await
      .unwrap();
    assert_eq!(bomb_resp.status(), StatusCode::OK);
    let err = bomb_resp
      .into_body()
      .collect(1024 * 1024)
      .await
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Decoded));

    assert!(accepts.load(Ordering::SeqCst) >= 1);
    drop(client);
    srv.abort();
  }
}

#[cfg(all(feature = "blocking", feature = "decompress"))]
mod blocking_redirect_decompress {
  use super::gzip_encode;
  use fulmar_http::{
    ClientOptions, ErrorKind, Limit, Limits, Request, StatusCode, blocking::Client,
  };
  use std::{
    io::{self, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    sync::{
      Arc,
      atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
  };

  fn read_head(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      match sock.read(&mut tmp) {
        Ok(0) | Err(_) => return None,
        Ok(n) => buf.extend_from_slice(&tmp[..n]),
      }
    };
    let head: Vec<u8> = buf.drain(..head_end).collect();
    Some(String::from_utf8_lossy(&head).into_owned())
  }

  #[test]
  fn blocking_followed_3xx_redirect_never_decompresses_gzip_bomb_or_corrupt_body() {
    let zeros = vec![0u8; 512 * 1024];
    let bomb = Arc::new(gzip_encode(&zeros));
    let final_gz = Arc::new(gzip_encode(b"blocking-ok"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let bomb_srv = Arc::clone(&bomb);
    let final_srv = Arc::clone(&final_gz);

    let srv = thread::spawn(move || {
      let mut workers = Vec::new();
      while !stop_srv.load(Ordering::Relaxed) {
        match listener.accept() {
          Ok((mut sock, _)) => {
            let _ = sock.set_nonblocking(false);
            let bomb = Arc::clone(&bomb_srv);
            let final_gz = Arc::clone(&final_srv);
            workers.push(thread::spawn(move || {
              let mut buf = Vec::new();
              while let Some(head) = read_head(&mut sock, &mut buf) {
                let line = head.lines().next().unwrap_or("");
                let reply = if line.starts_with("GET /redirect-bomb ") {
                  let mut r = format!(
                    "HTTP/1.1 302 Found\r\nlocation: /final\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                    bomb.len()
                  )
                  .into_bytes();
                  r.extend_from_slice(&bomb);
                  r
                } else if line.starts_with("GET /redirect-corrupt ") {
                  let corrupt = b"corrupt-gzip-payload";
                  let mut r = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nlocation: /final\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                    corrupt.len()
                  )
                  .into_bytes();
                  r.extend_from_slice(corrupt);
                  r
                } else if line.starts_with("GET /final ") {
                  let mut r = format!(
                    "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                    final_gz.len()
                  )
                  .into_bytes();
                  r.extend_from_slice(&final_gz);
                  r
                } else if line.starts_with("GET /direct-bomb ") {
                  let mut r = format!(
                    "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                    bomb.len()
                  )
                  .into_bytes();
                  r.extend_from_slice(&bomb);
                  r
                } else {
                  panic!("unexpected request line: {line}");
                };
                if sock.write_all(&reply).is_err() {
                  break;
                }
                let _ = sock.flush();
              }
            }));
          }
          Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            thread::sleep(Duration::from_millis(5));
          }
          Err(_) => break,
        }
      }
      for w in workers {
        let _ = w.join();
      }
    });

    let client = Client::new(
      ClientOptions::new()
        .with_redirects(3)
        .with_decompress(true)
        .with_limits(
          Limits::client()
            .with_max_decoded_bytes(Some(4_096))
            .with_max_expansion(Some(10)),
        ),
    )
    .unwrap();

    let resp = client
      .send_request(Request::get(&format!("http://{addr}/redirect-bomb")).unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.redirected_to(),
      Some(format!("http://{addr}/final").as_str())
    );
    assert_eq!(resp.into_body().collect(1024).unwrap(), b"blocking-ok");

    let resp2 = client
      .send_request(Request::get(&format!("http://{addr}/redirect-corrupt")).unwrap())
      .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(resp2.into_body().collect(1024).unwrap(), b"blocking-ok");

    // Control: direct 200 OK with the exact same gzip bomb fails with `Limit::Decoded`.
    let direct = client
      .send_request(Request::get(&format!("http://{addr}/direct-bomb")).unwrap())
      .unwrap();
    assert_eq!(direct.status(), StatusCode::OK);
    let err = direct.into_body().collect(1024 * 1024).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Decoded));

    drop(client);
    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
  }
}

#[cfg(feature = "tokio")]
mod tokio_retry_and_drain {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, ClientOptions, ErrorKind, Phase, Request, Response, ServeOptions,
    ServerOptions, StatusCode, Timeouts, serve, tokio::ClientHandle,
  };
  use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
      Arc, Mutex,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Poll, Waker},
    time::Duration,
  };
  use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
  };

  #[derive(Clone)]
  struct Signal {
    inner: Arc<Mutex<(bool, Option<Waker>)>>,
  }

  impl Signal {
    fn new() -> Self {
      Self {
        inner: Arc::new(Mutex::new((false, None))),
      }
    }

    fn trigger(&self) {
      let waker = {
        let mut g = self.inner.lock().unwrap();
        g.0 = true;
        g.1.take()
      };
      if let Some(w) = waker {
        w.wake();
      }
    }

    async fn wait(&self) {
      std::future::poll_fn(|cx| {
        let mut g = self.inner.lock().unwrap();
        if g.0 {
          return Poll::Ready(());
        }
        g.1 = Some(cx.waker().clone());
        Poll::Pending
      })
      .await;
    }
  }

  async fn read_head(sock: &mut tokio::net::TcpStream, buf: &mut Vec<u8>) -> Option<String> {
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

  #[tokio::test]
  async fn post_retry_mid_body_truncation_and_stall_fail_promptly_without_mid_body_retry() {
    // Exercise both `redirects == 0` (direct retry path) and `redirects > 0` (redirect-loop path).
    for redirects in [0u32, 2] {
      // Part A: reused-connection close triggers automatic retry; retry response truncates mid-body.
      {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_srv = Arc::clone(&target_hits);

        let srv = tokio::spawn(async move {
          // Connection 1: warm keep-alive, then close before response head on `/target`.
          let (mut s1, _) = listener.accept().await.unwrap();
          let mut b1 = Vec::new();
          let warm = read_head(&mut s1, &mut b1).await.unwrap();
          assert!(warm.starts_with("GET /warm "));
          s1.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nw")
            .await
            .unwrap();
          s1.flush().await.unwrap();

          let first_try = read_head(&mut s1, &mut b1).await.unwrap();
          assert!(first_try.starts_with("GET /target "));
          target_hits_srv.fetch_add(1, Ordering::SeqCst);
          drop(s1);

          // Connection 2: automatic retry lands here; send 5 of 100 bytes and close mid-body.
          let (mut s2, _) = listener.accept().await.unwrap();
          let mut b2 = Vec::new();
          let retry_try = read_head(&mut s2, &mut b2).await.unwrap();
          assert!(retry_try.starts_with("GET /target "));
          target_hits_srv.fetch_add(1, Ordering::SeqCst);
          s2.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nhello")
            .await
            .unwrap();
          s2.flush().await.unwrap();
          drop(s2);

          // Connection 3: follow-up request proves the pool stays healthy with no orphaned stream.
          let (mut s3, _) = listener.accept().await.unwrap();
          let mut b3 = Vec::new();
          let after = read_head(&mut s3, &mut b3).await.unwrap();
          assert!(after.starts_with("GET /after "));
          s3.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            .await
            .unwrap();
          s3.flush().await.unwrap();
        });

        let client = ClientHandle::new(
          ClientOptions::new()
            .with_redirects(redirects)
            .with_timeouts(Timeouts::client().with_body(Some(Duration::from_secs(2)))),
        )
        .unwrap();

        let warm_resp = client
          .send_request(Request::get(&format!("http://{addr}/warm")).unwrap())
          .await
          .unwrap();
        assert_eq!(warm_resp.into_body().collect(16).await.unwrap(), b"w");

        let resp = tokio::time::timeout(
          Duration::from_secs(3),
          client.send_request(
            Request::get(&format!("http://{addr}/target"))
              .unwrap()
              .with_retry(true),
          ),
        )
        .await
        .expect("send_request must not hang")
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body_err = tokio::time::timeout(Duration::from_secs(3), resp.into_body().collect(1024))
          .await
          .expect("truncated body after retry must not hang")
          .unwrap_err();
        assert_eq!(body_err.kind(), ErrorKind::Closed);
        assert_eq!(
          target_hits.load(Ordering::SeqCst),
          2,
          "must retry once before headers and never mid-body (redirects={redirects})"
        );

        let after_resp = client
          .send_request(Request::get(&format!("http://{addr}/after")).unwrap())
          .await
          .unwrap();
        assert_eq!(after_resp.into_body().collect(16).await.unwrap(), b"ok");
        drop(client);
        srv.await.unwrap();
      }

      // Part B: retry succeeds at headers, then server stalls mid-body; body timeout fires promptly.
      {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_srv = Arc::clone(&target_hits);
        let release_stall = Signal::new();
        let release_srv = release_stall.clone();

        let srv = tokio::spawn(async move {
          let (mut s1, _) = listener.accept().await.unwrap();
          let mut b1 = Vec::new();
          let _ = read_head(&mut s1, &mut b1).await.unwrap();
          s1.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nw")
            .await
            .unwrap();
          s1.flush().await.unwrap();

          let first_try = read_head(&mut s1, &mut b1).await.unwrap();
          assert!(first_try.starts_with("GET /stalled "));
          target_hits_srv.fetch_add(1, Ordering::SeqCst);
          drop(s1);

          let (mut s2, _) = listener.accept().await.unwrap();
          let mut b2 = Vec::new();
          let retry_try = read_head(&mut s2, &mut b2).await.unwrap();
          assert!(retry_try.starts_with("GET /stalled "));
          target_hits_srv.fetch_add(1, Ordering::SeqCst);
          s2.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nhello")
            .await
            .unwrap();
          s2.flush().await.unwrap();
          release_srv.wait().await;
          drop(s2);
        });

        let client = ClientHandle::new(
          ClientOptions::new()
            .with_redirects(redirects)
            .with_timeouts(Timeouts::client().with_body(Some(Duration::from_millis(150)))),
        )
        .unwrap();

        let warm_resp = client
          .send_request(Request::get(&format!("http://{addr}/warm")).unwrap())
          .await
          .unwrap();
        assert_eq!(warm_resp.into_body().collect(16).await.unwrap(), b"w");

        let resp = client
          .send_request(
            Request::get(&format!("http://{addr}/stalled"))
              .unwrap()
              .with_retry(true),
          )
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body_err = tokio::time::timeout(Duration::from_secs(3), resp.into_body().collect(1024))
          .await
          .expect("stalled post-retry body must hit body timeout")
          .unwrap_err();
        assert_eq!(body_err.kind(), ErrorKind::Timeout(Phase::Body));
        assert_eq!(target_hits.load(Ordering::SeqCst), 2);

        release_stall.trigger();
        drop(client);
        srv.await.unwrap();
      }
    }
  }

  #[tokio::test]
  async fn serve_drain_and_client_timeouts_with_duration_max_do_not_panic() {
    let listener = <agnostic_net::tokio::Net as agnostic_net::Net>::TcpListener::bind(
      SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .await
    .unwrap();
    let addr = listener.local_addr().unwrap();

    let server_timeouts = Timeouts::server()
      .with_request_head(Some(Duration::MAX))
      .with_body(Some(Duration::MAX))
      .with_write(Some(Duration::MAX))
      .with_idle(Some(Duration::MAX))
      .with_linger(Some(Duration::MAX))
      .with_drain(Some(Duration::MAX));
    let server_opts = ServerOptions::<agnostic_net::tokio::Net>::new(AcceptorOptions::new())
      .unwrap()
      .with_timeouts(server_timeouts);

    let entered = Signal::new();
    let release = Signal::new();
    let stop = Signal::new();

    let entered_h = entered.clone();
    let release_h = release.clone();
    let stop_srv = stop.clone();

    let serve_task = tokio::spawn(async move {
      serve::<agnostic_net::tokio::Net, _, _, _>(
        listener,
        ServeOptions::new(server_opts),
        move |exchange| {
          let entered = entered_h.clone();
          let release = release_h.clone();
          async move {
            let (_req, responder) = exchange.into_parts();
            entered.trigger();
            release.wait().await;
            let _ = responder
              .respond(Response::new(StatusCode::OK).with_body("drained"))
              .await;
          }
        },
        async move {
          stop_srv.wait().await;
        },
      )
      .await
    });

    let client_timeouts = Timeouts::client()
      .with_resolve(Some(Duration::MAX))
      .with_connect(Some(Duration::MAX))
      .with_proxy(Some(Duration::MAX))
      .with_tls(Some(Duration::MAX))
      .with_pool_wait(Some(Duration::MAX))
      .with_continue_wait(Some(Duration::MAX))
      .with_response_head(Some(Duration::MAX))
      .with_body(Some(Duration::MAX))
      .with_write(Some(Duration::MAX))
      .with_idle(Some(Duration::MAX))
      .with_linger(Some(Duration::MAX))
      .with_total(Some(Duration::MAX));
    let client = ClientHandle::new(ClientOptions::new().with_timeouts(client_timeouts)).unwrap();

    let req_task = tokio::spawn({
      let client = client.clone();
      async move {
        let resp = client
          .send_request(Request::get(&format!("http://{addr}/drain")).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.into_body().collect(64).await.unwrap()
      }
    });

    // Wait until the handler is active, trigger shutdown so `serve::drain` evaluates
    // `stopped_at.checked_add(Duration::MAX)`, then release the in-flight handler.
    entered.wait().await;
    stop.trigger();
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.trigger();

    let body = req_task.await.unwrap();
    assert_eq!(body, b"drained");
    drop(client);

    let still_open = tokio::time::timeout(Duration::from_secs(3), serve_task)
      .await
      .expect("serve must drain cleanly once connection closes")
      .unwrap();
    assert_eq!(still_open, 0);
  }
}

#[cfg(feature = "blocking")]
mod blocking_retry_and_timeouts {
  use fulmar_http::{
    ClientOptions, ErrorKind, Phase, Request, StatusCode, Timeouts, blocking::Client,
  };
  use std::{
    io::{Read as _, Write as _},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
      mpsc,
    },
    thread,
    time::Duration,
  };

  fn read_head(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      match sock.read(&mut tmp) {
        Ok(0) | Err(_) => return None,
        Ok(n) => buf.extend_from_slice(&tmp[..n]),
      }
    };
    let head: Vec<u8> = buf.drain(..head_end).collect();
    Some(String::from_utf8_lossy(&head).into_owned())
  }

  #[test]
  fn blocking_post_retry_mid_body_truncation_and_stall_fail_promptly() {
    // Part A: reused-connection close triggers automatic retry; retry truncates mid-body.
    {
      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      let target_hits = Arc::new(AtomicUsize::new(0));
      let target_hits_srv = Arc::clone(&target_hits);

      let srv = thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let mut b1 = Vec::new();
        let warm = read_head(&mut s1, &mut b1).unwrap();
        assert!(warm.starts_with("GET /warm "));
        s1.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nw")
          .unwrap();
        s1.flush().unwrap();

        let first = read_head(&mut s1, &mut b1).unwrap();
        assert!(first.starts_with("GET /target "));
        target_hits_srv.fetch_add(1, Ordering::SeqCst);
        let _ = s1.shutdown(Shutdown::Both);
        drop(s1);

        let (mut s2, _) = listener.accept().unwrap();
        let mut b2 = Vec::new();
        let retry = read_head(&mut s2, &mut b2).unwrap();
        assert!(retry.starts_with("GET /target "));
        target_hits_srv.fetch_add(1, Ordering::SeqCst);
        s2.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nhello")
          .unwrap();
        s2.flush().unwrap();
        drop(s2);
      });

      let client = Client::new(
        ClientOptions::new()
          .with_timeouts(Timeouts::client().with_body(Some(Duration::from_secs(2)))),
      )
      .unwrap();

      let warm = client
        .send_request(Request::get(&format!("http://{addr}/warm")).unwrap())
        .unwrap();
      assert_eq!(warm.into_body().collect(16).unwrap(), b"w");

      let resp = client
        .send_request(
          Request::get(&format!("http://{addr}/target"))
            .unwrap()
            .with_retry(true),
        )
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let err = resp.into_body().collect(1024).unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Closed);
      assert_eq!(target_hits.load(Ordering::SeqCst), 2);

      drop(client);
      srv.join().unwrap();
    }

    // Part B: retry succeeds at headers, then server stalls mid-body; body timeout fires promptly.
    {
      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      let target_hits = Arc::new(AtomicUsize::new(0));
      let target_hits_srv = Arc::clone(&target_hits);
      let (release_tx, release_rx) = mpsc::channel::<()>();

      let srv = thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let mut b1 = Vec::new();
        let _ = read_head(&mut s1, &mut b1).unwrap();
        s1.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nw")
          .unwrap();
        s1.flush().unwrap();

        let first = read_head(&mut s1, &mut b1).unwrap();
        assert!(first.starts_with("GET /stalled "));
        target_hits_srv.fetch_add(1, Ordering::SeqCst);
        let _ = s1.shutdown(Shutdown::Both);
        drop(s1);

        let (mut s2, _) = listener.accept().unwrap();
        let mut b2 = Vec::new();
        let retry = read_head(&mut s2, &mut b2).unwrap();
        assert!(retry.starts_with("GET /stalled "));
        target_hits_srv.fetch_add(1, Ordering::SeqCst);
        s2.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nhello")
          .unwrap();
        s2.flush().unwrap();
        let _ = release_rx.recv();
        drop(s2);
      });

      let client = Client::new(
        ClientOptions::new()
          .with_timeouts(Timeouts::client().with_body(Some(Duration::from_millis(150)))),
      )
      .unwrap();

      let warm = client
        .send_request(Request::get(&format!("http://{addr}/warm")).unwrap())
        .unwrap();
      assert_eq!(warm.into_body().collect(16).unwrap(), b"w");

      let resp = client
        .send_request(
          Request::get(&format!("http://{addr}/stalled"))
            .unwrap()
            .with_retry(true),
        )
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let err = resp.into_body().collect(1024).unwrap_err();
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
      assert_eq!(target_hits.load(Ordering::SeqCst), 2);

      let _ = release_tx.send(());
      drop(client);
      srv.join().unwrap();
    }
  }

  #[test]
  fn blocking_client_with_duration_max_timeouts_does_not_panic() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut buf = Vec::new();
      let _ = read_head(&mut sock, &mut buf).unwrap();
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nmax-ok")
        .unwrap();
      sock.flush().unwrap();
    });

    let max_timeouts = Timeouts::client()
      .with_resolve(Some(Duration::MAX))
      .with_connect(Some(Duration::MAX))
      .with_proxy(Some(Duration::MAX))
      .with_tls(Some(Duration::MAX))
      .with_pool_wait(Some(Duration::MAX))
      .with_continue_wait(Some(Duration::MAX))
      .with_response_head(Some(Duration::MAX))
      .with_body(Some(Duration::MAX))
      .with_write(Some(Duration::MAX))
      .with_idle(Some(Duration::MAX))
      .with_linger(Some(Duration::MAX))
      .with_total(Some(Duration::MAX));
    let client = Client::new(ClientOptions::new().with_timeouts(max_timeouts)).unwrap();

    let resp = client
      .send_request(Request::get(&format!("http://{addr}/max")).unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).unwrap(), b"max-ok");

    drop(client);
    srv.join().unwrap();
  }
}
