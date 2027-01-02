//! Integration tests for HTTP proxy CONNECT timeouts and Basic
//! `Proxy-Authorization` header generation.

#![cfg(all(feature = "tokio", not(fulmar_loom)))]

use agnostic_net::{Net, TcpListener as _};
use fulmar_net::{DialOptions, Dialer, Origin, ProxyOptions, Timeouts};
use fulmar_proto::{ErrorKind, Phase, RetryClass};
use futures_util::{AsyncReadExt, AsyncWriteExt};
use std::time::Duration;

type TokioNet = agnostic_net::tokio::Net;

async fn read_connect_head(sock: &mut <TokioNet as Net>::TcpStream) -> String {
  let mut buf = Vec::new();
  let mut tmp = [0u8; 256];
  while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
    let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut tmp))
      .await
      .expect("reading CONNECT head must not time out")
      .expect("reading CONNECT head must succeed");
    assert!(n > 0, "client closed before finishing CONNECT head");
    buf.extend_from_slice(&tmp[..n]);
  }
  String::from_utf8(buf).expect("CONNECT head is ASCII")
}

#[tokio::test]
async fn proxy_connect_timeout_fails_with_proxy_phase_and_closes_socket() {
  let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind loopback proxy");
  let proxy_addr = listener.local_addr().expect("local addr");

  let proxy_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept client");
    let head = read_connect_head(&mut sock).await;
    assert!(
      head.starts_with("CONNECT silent-target.example:8080 HTTP/1.1\r\n"),
      "unexpected CONNECT head: {head:?}"
    );
    // Stay silent until the client times out and closes the proxy TCP socket.
    let mut byte = [0u8; 1];
    let eof = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut byte))
      .await
      .expect("proxy socket must be closed after client proxy timeout")
      .expect("read after peer close");
    assert_eq!(eof, 0, "expected clean EOF on proxy socket after timeout");
  });

  let proxy = ProxyOptions::new(&format!("http://{proxy_addr}")).expect("proxy options");
  let timeouts = Timeouts::client().with_proxy(Some(Duration::from_millis(80)));
  let dialer =
    Dialer::<TokioNet>::new(DialOptions::new().with_proxy(proxy).with_timeouts(timeouts))
      .expect("dialer");
  let origin = Origin::parse("http://silent-target.example:8080").expect("origin");

  let err = dialer
    .dial(&origin, &[])
    .await
    .expect_err("silent proxy must time out");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Proxy));
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);

  proxy_task
    .await
    .expect("proxy task verified socket closure");
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[tokio::test]
async fn https_proxy_connect_timeout_closes_socket() {
  let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind loopback proxy");
  let proxy_addr = listener.local_addr().expect("local addr");

  let proxy_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept client");
    let head = read_connect_head(&mut sock).await;
    assert!(
      head.starts_with("CONNECT silent-tls.example:443 HTTP/1.1\r\n"),
      "unexpected HTTPS CONNECT head: {head:?}"
    );
    let mut byte = [0u8; 1];
    let eof = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut byte))
      .await
      .expect("proxy socket must close after HTTPS CONNECT timeout")
      .expect("read after peer close");
    assert_eq!(
      eof, 0,
      "expected clean EOF on proxy socket after HTTPS timeout"
    );
  });

  let proxy = ProxyOptions::new(&format!("http://{proxy_addr}")).expect("proxy options");
  let timeouts = Timeouts::client().with_proxy(Some(Duration::from_millis(80)));
  let dialer =
    Dialer::<TokioNet>::new(DialOptions::new().with_proxy(proxy).with_timeouts(timeouts))
      .expect("dialer");
  let origin = Origin::parse("https://silent-tls.example").expect("https origin");

  let err = dialer
    .dial(&origin, &[])
    .await
    .expect_err("silent proxy on HTTPS origin must time out");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Proxy));
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);

  proxy_task
    .await
    .expect("proxy task verified HTTPS proxy socket closure");
}

#[tokio::test]
async fn proxy_basic_authorization_handles_full_username_only_and_absent_userinfo() {
  let cases: &[(&str, Option<&str>)] = &[
    // Username and password containing percent-encoded special characters and ':'.
    (
      "alice%21:p%40ss%3Aword@",
      Some("Basic YWxpY2UhOnBAc3M6d29yZA=="),
    ),
    // Username-only without trailing colon encodes "user:".
    ("user@", Some("Basic dXNlcjo=")),
    // Username with explicit empty password encodes "user:".
    ("user:@", Some("Basic dXNlcjo=")),
    // Empty username with password encodes ":secret".
    (":secret@", Some("Basic OnNlY3JldA==")),
    // No userinfo omits Proxy-Authorization altogether.
    ("", None),
  ];

  let origin = Origin::parse("http://auth-target.example:8080").expect("origin");

  for &(userinfo, expected_auth) in cases {
    let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind loopback proxy");
    let proxy_addr = listener.local_addr().expect("local addr");
    let proxy_uri = format!("http://{userinfo}{proxy_addr}");
    let dialer = Dialer::<TokioNet>::new(
      DialOptions::new().with_proxy(ProxyOptions::new(&proxy_uri).expect("valid proxy uri")),
    )
    .expect("dialer");

    // 1. Forward-proxy dial exposes exact Option<Bytes> authorization.
    let accept_forward = async {
      let (_sock, _) = listener.accept().await.expect("accept forward");
    };
    let ((), forward_res) =
      futures_util::future::join(accept_forward, dialer.dial_forward(&origin)).await;
    let forward = forward_res
      .expect("dial_forward succeeds")
      .expect("origin is proxied");
    let (_stream, auth) = forward.into_parts();
    assert_eq!(
      auth.as_deref(),
      expected_auth.map(str::as_bytes),
      "dial_forward authorization mismatch for {userinfo:?}"
    );

    // 2. CONNECT tunnel emits or omits Proxy-Authorization on the wire.
    let accept_connect = async {
      let (mut sock, _) = listener.accept().await.expect("accept connect");
      let head = read_connect_head(&mut sock).await;
      let lower = head.to_ascii_lowercase();
      match expected_auth {
        Some(expected) => {
          let line = format!("proxy-authorization: {expected}\r\n");
          assert!(
            head.contains(&line),
            "expected {line:?} in CONNECT head {head:?}"
          );
        }
        None => {
          assert!(
            !lower.contains("proxy-authorization"),
            "unexpected proxy-authorization header in {head:?}"
          );
        }
      }
      sock
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .expect("write 200");
      sock.flush().await.expect("flush 200");
    };
    let ((), dial_res) =
      futures_util::future::join(accept_connect, dialer.dial(&origin, &[])).await;
    let _stream = dial_res.expect("CONNECT tunnel succeeds");
  }

  // RFC 7617 §2 refuses decoded ':' in username and ASCII control bytes in userinfo.
  assert!(ProxyOptions::new("http://a%3Ab:pass@127.0.0.1:8080").is_err());
  assert!(ProxyOptions::new("http://user%0d%0a:pass@127.0.0.1:8080").is_err());
}
