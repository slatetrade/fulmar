//! Paused-clock and simulated-network tests for [`serve`](super::serve).
//!
//! Runs over `http-sim` and a private [`AcceptSource`] on `tokio`'s paused clock so timeouts,
//! lingering slots, per-address caps, accept-error backoff, and drain expiration execute
//! deterministically to the millisecond.

use super::{
  Exchange, ServeOptions, ServerOptions,
  serve::{AcceptSource, Incoming, serve_with},
};
use fulmar_net::{AcceptorOptions, NetStream};
use fulmar_proto::{BodyLength, Bytes, ConnectInfo, Response, StatusCode};
use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use http_sim::{End, Plan, link};
use std::{
  collections::VecDeque,
  future::{pending, poll_fn},
  io,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker},
  time::Duration,
};
use tokio::sync::oneshot;

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = <TokioNet as agnostic_net::Net>::TcpStream;

struct MockAcceptInner {
  items: VecDeque<io::Result<(Incoming<TokioNet>, SocketAddr)>>,
  delivered: usize,
  waker: Option<Waker>,
}

#[derive(Clone)]
struct MockAccept {
  inner: Arc<Mutex<MockAcceptInner>>,
}

impl MockAccept {
  fn new() -> Self {
    Self {
      inner: Arc::new(Mutex::new(MockAcceptInner {
        items: VecDeque::new(),
        delivered: 0,
        waker: None,
      })),
    }
  }

  fn push(&self, item: io::Result<(Incoming<TokioNet>, SocketAddr)>) {
    let waker = {
      let mut inner = self.inner.lock().unwrap();
      inner.items.push_back(item);
      inner.waker.take()
    };
    if let Some(waker) = waker {
      waker.wake();
    }
  }

  fn push_sim(&self, addr: SocketAddr, seed: u64) -> End {
    let (client, server) = link(seed, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(server, ConnectInfo::new(Some(addr)));
    self.push(Ok((Incoming::Boxed(stream), addr)));
    client
  }

  fn delivered(&self) -> usize {
    self.inner.lock().unwrap().delivered
  }
}

impl AcceptSource<TokioNet> for MockAccept {
  async fn accept_next(&mut self) -> io::Result<(Incoming<TokioNet>, SocketAddr)> {
    poll_fn(|cx| {
      let mut inner = self.inner.lock().unwrap();
      if let Some(item) = inner.items.pop_front() {
        inner.delivered += 1;
        return Poll::Ready(item);
      }
      inner.waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await
  }
}

/// Yields enough times for spawned tasks woken by a paused clock step or in-memory write to settle
/// without blocking on I/O (which would trigger tokio's timer auto-advance).
async fn settle() {
  for _ in 0..48 {
    tokio::task::yield_now().await;
  }
}

fn try_read_now<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> Poll<io::Result<usize>> {
  let mut cx = Context::from_waker(Waker::noop());
  Pin::new(reader).poll_read(&mut cx, buf)
}

async fn ok_handler(exchange: Exchange<TokioNet>) {
  let (_req, resp) = exchange.into_parts();
  let _ = resp
    .respond(Response::new(StatusCode::OK).with_body("ok"))
    .await;
}

async fn read_to_eof_str<R: AsyncRead + Unpin>(reader: &mut R) -> String {
  let mut out = Vec::new();
  let mut buf = [0u8; 4096];
  loop {
    match reader.read(&mut buf).await {
      Ok(0) | Err(_) => break,
      Ok(n) => out.extend_from_slice(&buf[..n]),
    }
  }
  String::from_utf8_lossy(&out).into_owned()
}

async fn read_one_response<R: AsyncRead + Unpin>(reader: &mut R, body_len: usize) -> String {
  let mut out = Vec::new();
  let mut buf = [0u8; 512];
  loop {
    if let Some(pos) = out.windows(4).position(|w| w == b"\r\n\r\n")
      && out.len() >= pos + 4 + body_len
    {
      break;
    }
    let n = reader.read(&mut buf).await.unwrap();
    assert!(n > 0, "unexpected EOF while reading response");
    out.extend_from_slice(&buf[..n]);
  }
  String::from_utf8_lossy(&out).into_owned()
}

async fn write_all_and_flush<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) {
  writer.write_all(bytes).await.unwrap();
  writer.flush().await.unwrap();
}

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
fn build_tls_pair() -> (fulmar_net::TlsClient, fulmar_net::TlsServer) {
  use fulmar_net::{TlsClient, TlsServer};
  use fulmar_proto::Version;
  use fulmar_tls::{
    SystemClock,
    rustls::{
      ClientConfig, RootCertStore, ServerConfig,
      crypto::{CryptoProvider, Identity},
      pki_types::{CertificateDer, PrivateKeyDer},
    },
  };
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

  #[cfg(feature = "tls-aws-lc-rs")]
  let provider: CryptoProvider = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  let provider: CryptoProvider = fulmar_tls::rustls_ring::DEFAULT_PROVIDER;

  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "server-test-ca");
  let ca_key = KeyPair::generate().unwrap();
  let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

  let leaf_params =
    CertificateParams::new(["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
  let leaf_key = KeyPair::generate().unwrap();
  let leaf_cert: CertificateDer<'static> =
    leaf_params.signed_by(&leaf_key, &issuer).unwrap().into();
  let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

  let mut roots = RootCertStore::empty();
  roots.add(issuer.der().clone()).unwrap();

  let provider = Arc::new(provider);
  let client_cfg = ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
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

#[tokio::test(start_paused = true)]
async fn silent_clients() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);

  // 1. Plaintext: nothing sent after TCP -> closed at 30,000 ms (`request_head`), place freed.
  {
    let mock = MockAccept::new();
    let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap())
      .with_max_connections(1);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(serve_with(mock.clone(), options, ok_handler, async move {
      let _ = stop_rx.await;
    }));

    let mut silent = mock.push_sim(addr, 1);
    let mut next_client = mock.push_sim(addr, 2);
    settle().await;
    assert_eq!(mock.delivered(), 1);

    let mut buf = [0u8; 256];
    tokio::time::advance(Duration::from_millis(29_999)).await;
    settle().await;
    assert!(
      try_read_now(&mut silent, &mut buf).is_pending(),
      "silent plaintext client must stay open at 29,999 ms"
    );
    assert_eq!(mock.delivered(), 1, "place must still be held at 29,999 ms");

    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    assert!(
      matches!(
        try_read_now(&mut silent, &mut buf),
        Poll::Ready(Ok(0)) | Poll::Ready(Err(_))
      ),
      "silent plaintext client must close at 30,000 ms"
    );
    assert_eq!(
      mock.delivered(),
      2,
      "place must be free after silent plaintext client closes"
    );

    write_all_and_flush(
      &mut next_client,
      b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let resp = read_to_eof_str(&mut next_client).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.ends_with("\r\n\r\nok"), "{resp}");

    let _ = stop_tx.send(());
    assert_eq!(srv.await.unwrap(), 0);
  }

  // 2. TLS: half a ClientHello -> closed at 10,000 ms (`tls`), place freed.
  // 3. TLS: nothing sent after TLS handshake completes -> closed at 30,000 ms (`request_head`),
  //    place freed.
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  {
    use fulmar_proto::Version;

    let (tls_client, tls_server) = build_tls_pair();

    // Half a ClientHello.
    {
      let mock = MockAccept::new();
      let accept = AcceptorOptions::new().with_tls(tls_server.clone());
      let options = ServeOptions::new(ServerOptions::new(accept).unwrap()).with_max_connections(1);
      let (stop_tx, stop_rx) = oneshot::channel::<()>();
      let srv = tokio::spawn(serve_with(mock.clone(), options, ok_handler, async move {
        let _ = stop_rx.await;
      }));

      let mut half_hello = mock.push_sim(addr, 11);
      let next_raw = mock.push_sim(addr, 12);
      settle().await;
      assert_eq!(mock.delivered(), 1);

      // TLS record header claiming 64 bytes of handshake payload, with only 4 bytes delivered.
      write_all_and_flush(
        &mut half_hello,
        &[0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c],
      )
      .await;
      settle().await;

      let mut buf = [0u8; 256];
      tokio::time::advance(Duration::from_millis(9_999)).await;
      settle().await;
      assert!(
        try_read_now(&mut half_hello, &mut buf).is_pending(),
        "half ClientHello must still be open at 9,999 ms"
      );
      assert_eq!(mock.delivered(), 1);

      tokio::time::advance(Duration::from_millis(1)).await;
      settle().await;
      assert!(
        matches!(
          try_read_now(&mut half_hello, &mut buf),
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_))
        ),
        "half ClientHello must close at 10,000 ms"
      );
      assert_eq!(
        mock.delivered(),
        2,
        "place must be free after TLS handshake timeout"
      );

      let mut next_tls = tls_client
        .connect(
          NetStream::<TokioTcp>::boxed(next_raw, ConnectInfo::new(None)),
          "localhost",
          &[Version::Http11],
        )
        .await
        .unwrap();
      write_all_and_flush(
        &mut next_tls,
        b"GET /after-tls-timeout HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
      )
      .await;
      let resp = read_to_eof_str(&mut next_tls).await;
      assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");

      let _ = stop_tx.send(());
      assert_eq!(srv.await.unwrap(), 0);
    }

    // Complete TLS handshake, then send nothing -> closed at 30,000 ms (`request_head`).
    {
      let mock = MockAccept::new();
      let accept = AcceptorOptions::new().with_tls(tls_server);
      let options = ServeOptions::new(ServerOptions::new(accept).unwrap()).with_max_connections(1);
      let (stop_tx, stop_rx) = oneshot::channel::<()>();
      let srv = tokio::spawn(serve_with(mock.clone(), options, ok_handler, async move {
        let _ = stop_rx.await;
      }));

      let silent_raw = mock.push_sim(addr, 21);
      let next_raw = mock.push_sim(addr, 22);
      settle().await;
      assert_eq!(mock.delivered(), 1);

      let mut silent_tls = tls_client
        .connect(
          NetStream::<TokioTcp>::boxed(silent_raw, ConnectInfo::new(None)),
          "localhost",
          &[Version::Http11],
        )
        .await
        .unwrap();
      settle().await;

      let mut buf = [0u8; 256];
      tokio::time::advance(Duration::from_millis(29_999)).await;
      settle().await;
      assert!(
        try_read_now(&mut silent_tls, &mut buf).is_pending(),
        "silent post-TLS client must stay open at 29,999 ms"
      );
      assert_eq!(mock.delivered(), 1);

      tokio::time::advance(Duration::from_millis(1)).await;
      settle().await;
      assert!(
        matches!(
          try_read_now(&mut silent_tls, &mut buf),
          Poll::Ready(Ok(0)) | Poll::Ready(Err(_))
        ),
        "silent post-TLS client must close at 30,000 ms"
      );
      assert_eq!(
        mock.delivered(),
        2,
        "place must be free after post-TLS request_head timeout"
      );

      let mut next_tls = tls_client
        .connect(
          NetStream::<TokioTcp>::boxed(next_raw, ConnectInfo::new(None)),
          "localhost",
          &[Version::Http11],
        )
        .await
        .unwrap();
      write_all_and_flush(
        &mut next_tls,
        b"GET /after-post-tls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
      )
      .await;
      let resp = read_to_eof_str(&mut next_tls).await;
      assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");

      let _ = stop_tx.send(());
      assert_eq!(srv.await.unwrap(), 0);
    }
  }
}

#[tokio::test(start_paused = true)]
async fn the_place_is_held_until_the_socket_is_closed() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);
  let mock = MockAccept::new();
  let options =
    ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap()).with_max_connections(2);
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  // Answer `/reject` immediately without reading the request body so the server enters staged
  // close and lingers (5,000 ms) while the peer keeps its write half open.
  let handler = |exchange: Exchange<TokioNet>| async move {
    let (req, resp) = exchange.into_parts();
    if req.head().path() == "/reject" {
      let answer = Response::new(StatusCode::UNAUTHORIZED)
        .with_field("connection", "close")
        .unwrap()
        .with_body("no");
      let _ = resp.respond(answer).await;
    } else {
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body("ok"))
        .await;
    }
  };

  let srv = tokio::spawn(serve_with(mock.clone(), options, handler, async move {
    let _ = stop_rx.await;
  }));

  let mut c1 = mock.push_sim(addr, 101);
  let mut c2 = mock.push_sim(addr, 102);
  let mut c3 = mock.push_sim(addr, 103);
  settle().await;
  assert_eq!(mock.delivered(), 2, "only 2 connections fit at once");

  // Keep `c2` open as a live keep-alive connection.
  write_all_and_flush(&mut c2, b"GET /alive HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
  settle().await;
  let resp2 = read_one_response(&mut c2, 2).await;
  assert!(resp2.starts_with("HTTP/1.1 200 OK\r\n"), "{resp2}");
  assert!(resp2.ends_with("\r\n\r\nok"), "{resp2}");

  // On `c1`, send a request with an unread body and `Connection: close`, then keep `c1`'s write
  // half open after reading the full `401` answer + server FIN so the server lingers.
  write_all_and_flush(
    &mut c1,
    b"POST /reject HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\nConnection: close\r\n\r\npart",
  )
  .await;
  let resp1 = read_to_eof_str(&mut c1).await;
  assert!(
    resp1.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
    "{resp1}"
  );
  assert!(resp1.ends_with("\r\n\r\nno"), "{resp1}");
  settle().await;
  assert_eq!(
    mock.delivered(),
    2,
    "place must not be freed when the last answer is sent while lingering"
  );

  // Still lingering at 4,999 ms: `c3` must still wait.
  tokio::time::advance(Duration::from_millis(4_999)).await;
  settle().await;
  assert_eq!(
    mock.delivered(),
    2,
    "place must remain held at 4,999 ms of linger"
  );

  // At 5,000 ms, linger completes, `c1`'s socket closes, and `c3` is accepted and served.
  tokio::time::advance(Duration::from_millis(1)).await;
  settle().await;
  assert_eq!(
    mock.delivered(),
    3,
    "third client must be accepted once lingering socket closes"
  );

  write_all_and_flush(
    &mut c3,
    b"GET /third HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  let resp3 = read_to_eof_str(&mut c3).await;
  assert!(resp3.starts_with("HTTP/1.1 200 OK\r\n"), "{resp3}");
  assert!(resp3.ends_with("\r\n\r\nok"), "{resp3}");

  drop(c1);
  drop(c2);
  drop(c3);
  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn too_many_from_one_address() {
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap())
    .with_max_connections(16)
    .with_max_per_address(2);
  let (stop_tx, stop_rx) = oneshot::channel::<()>();
  let srv = tokio::spawn(serve_with(mock.clone(), options, ok_handler, async move {
    let _ = stop_rx.await;
  }));

  let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50001);
  let v4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50002);
  let v4_mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 50003);
  let v6_1 = SocketAddr::new(
    IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
    50004,
  );
  let v6_2 = SocketAddr::new(
    IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap()),
    50005,
  );
  let v6_3 = SocketAddr::new(
    IpAddr::V6("2001:db8::3".parse::<Ipv6Addr>().unwrap()),
    50006,
  );
  let v6_other_prefix = SocketAddr::new(
    IpAddr::V6("2001:db8:0:1::1".parse::<Ipv6Addr>().unwrap()),
    50007,
  );

  // Two IPv4 connections from 127.0.0.1 succeed and stay open.
  let mut c_v4_1 = mock.push_sim(v4, 201);
  let mut c_v4_2 = mock.push_sim(v4_b, 202);
  settle().await;
  for c in [&mut c_v4_1, &mut c_v4_2] {
    write_all_and_flush(c, b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    settle().await;
    let resp = read_one_response(c, 2).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
  }

  // Third from `::ffff:127.0.0.1` maps to canonical `127.0.0.1` -> closed immediately, no answer.
  let mut c_v4_mapped = mock.push_sim(v4_mapped, 203);
  settle().await;
  assert_eq!(read_to_eof_str(&mut c_v4_mapped).await, "");

  // Two IPv6 connections in `2001:db8::/64` succeed and stay open.
  let mut c_v6_1 = mock.push_sim(v6_1, 204);
  let mut c_v6_2 = mock.push_sim(v6_2, 205);
  settle().await;
  for c in [&mut c_v6_1, &mut c_v6_2] {
    write_all_and_flush(c, b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    settle().await;
    let resp = read_one_response(c, 2).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
  }

  // Third in the same `/64` (`2001:db8::3`) -> closed immediately without an answer.
  let mut c_v6_3 = mock.push_sim(v6_3, 206);
  settle().await;
  assert_eq!(read_to_eof_str(&mut c_v6_3).await, "");

  // Different `/64` (`2001:db8:0:1::1`) -> NOT blocked.
  let mut c_v6_other = mock.push_sim(v6_other_prefix, 207);
  settle().await;
  write_all_and_flush(
    &mut c_v6_other,
    b"GET /other HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  let resp_other = read_to_eof_str(&mut c_v6_other).await;
  assert!(
    resp_other.starts_with("HTTP/1.1 200 OK\r\n"),
    "{resp_other}"
  );

  // Once one `127.0.0.1` connection closes, `::ffff:127.0.0.1` is accepted again.
  drop(c_v4_1);
  settle().await;
  let mut c_v4_again = mock.push_sim(v4_mapped, 208);
  settle().await;
  write_all_and_flush(
    &mut c_v4_again,
    b"GET /again HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  let resp_again = read_to_eof_str(&mut c_v4_again).await;
  assert!(
    resp_again.starts_with("HTTP/1.1 200 OK\r\n"),
    "{resp_again}"
  );

  drop(c_v4_2);
  drop(c_v6_1);
  drop(c_v6_2);
  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn accept_errors() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41004);
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  // 1,000 aborted accepts followed by one real connection: must cost zero virtual time.
  for _ in 0..1_000 {
    mock.push(Err(io::Error::from(io::ErrorKind::ConnectionAborted)));
  }
  let mut first_client = mock.push_sim(addr, 301);

  let t0 = tokio::time::Instant::now();
  let srv = tokio::spawn(serve_with(mock.clone(), options, ok_handler, async move {
    let _ = stop_rx.await;
  }));

  write_all_and_flush(
    &mut first_client,
    b"GET /after-aborted HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  let resp1 = read_to_eof_str(&mut first_client).await;
  assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"), "{resp1}");
  assert_eq!(mock.delivered(), 1_001);
  assert_eq!(
    tokio::time::Instant::now().duration_since(t0),
    Duration::ZERO,
    "1,000 aborted accepts must cost no time"
  );

  // Ten "too many open files" errors in a row followed by one connection: must cost 10 seconds
  // and 11 calls.
  let before_emfile_calls = mock.delivered();
  let t1 = tokio::time::Instant::now();
  for _ in 0..10 {
    mock.push(Err(io::Error::other("too many open files")));
  }
  let mut second_client = mock.push_sim(addr, 302);
  settle().await;
  assert_eq!(mock.delivered() - before_emfile_calls, 1);

  // Step through the first 9 one-second backoffs so each subsequent `accept` runs at its exact
  // 1-second boundary, then verify the 10th backoff holds until 10,000 ms.
  for step in 1..=9usize {
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(
      mock.delivered() - before_emfile_calls,
      step + 1,
      "expected {} accept calls after {step}s",
      step + 1
    );
  }
  tokio::time::advance(Duration::from_millis(999)).await;
  settle().await;
  assert_eq!(
    mock.delivered() - before_emfile_calls,
    10,
    "11th accept must not run before 10 seconds have elapsed"
  );

  // At exactly 10,000 ms, the 11th accept succeeds and serves the client.
  tokio::time::advance(Duration::from_millis(1)).await;
  settle().await;
  assert_eq!(mock.delivered() - before_emfile_calls, 11);
  assert_eq!(
    tokio::time::Instant::now().duration_since(t1),
    Duration::from_secs(10)
  );

  write_all_and_flush(
    &mut second_client,
    b"GET /after-emfile HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  let resp2 = read_to_eof_str(&mut second_client).await;
  assert!(resp2.starts_with("HTTP/1.1 200 OK\r\n"), "{resp2}");

  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn drain_ends() {
  struct DropCounter(Arc<AtomicUsize>);
  impl Drop for DropCounter {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41005);
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let entered = Arc::new(AtomicUsize::new(0));
  let dropped = Arc::new(AtomicUsize::new(0));
  let entered_h = Arc::clone(&entered);
  let dropped_h = Arc::clone(&dropped);

  let handler = move |exchange: Exchange<TokioNet>| {
    let entered = Arc::clone(&entered_h);
    let dropped = Arc::clone(&dropped_h);
    async move {
      let _drop_guard = DropCounter(dropped);
      let (req, resp) = exchange.into_parts();
      entered.fetch_add(1, Ordering::SeqCst);
      if req.head().path() == "/hang" {
        // Never answers; holds `resp` until `drain` cuts it.
        let _keep = resp;
        pending::<()>().await;
      } else {
        // Writes chunked body forever until `drain` cuts it.
        let head = Response::new(StatusCode::OK).map_body(|_| ());
        let Ok(mut writer) = resp.start(head, BodyLength::Unknown).await else {
          return;
        };
        let chunk = Bytes::from(b"chunk".to_vec());
        loop {
          if writer.send(chunk.clone()).await.is_err() {
            return;
          }
          tokio::time::sleep(Duration::from_millis(500)).await;
        }
      }
    }
  };

  let srv = tokio::spawn(serve_with(mock.clone(), options, handler, async move {
    let _ = stop_rx.await;
  }));

  let mut hang_client = mock.push_sim(addr, 401);
  let mut stream_client = mock.push_sim(addr, 402);

  write_all_and_flush(
    &mut hang_client,
    b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n",
  )
  .await;
  write_all_and_flush(
    &mut stream_client,
    b"GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n",
  )
  .await;
  settle().await;
  assert_eq!(entered.load(Ordering::SeqCst), 2);

  // Drain incoming bytes on `stream_client` in a background task so the writer never stalls on
  // backpressure before `drain` expires.
  let stream_reader = tokio::spawn(async move {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
      match stream_client.read(&mut buf).await {
        Ok(0) | Err(_) => break,
        Ok(n) => out.extend_from_slice(&buf[..n]),
      }
    }
    out
  });
  settle().await;

  let t_stop = tokio::time::Instant::now();
  let _ = stop_tx.send(());
  settle().await;

  // Step through 29,999 ms after `stop` so the streaming handler keeps writing periodically, and
  // verify both handlers are still running and `serve` is still waiting at 29,999 ms.
  for _ in 0..5 {
    tokio::time::advance(Duration::from_secs(5)).await;
    settle().await;
  }
  tokio::time::advance(Duration::from_millis(4_999)).await;
  settle().await;
  assert!(!srv.is_finished(), "serve must not cut before 30,000 ms");
  assert_eq!(dropped.load(Ordering::SeqCst), 0);

  let mut buf = [0u8; 256];
  assert!(try_read_now(&mut hang_client, &mut buf).is_pending());

  // At 30,000 ms after `stop`, both are cut and `serve` returns 2.
  tokio::time::advance(Duration::from_millis(1)).await;
  settle().await;
  let still_open = srv.await.unwrap();
  assert_eq!(still_open, 2);
  assert_eq!(
    tokio::time::Instant::now().duration_since(t_stop),
    Duration::from_secs(30)
  );
  assert_eq!(dropped.load(Ordering::SeqCst), 2);

  // `hang_client` closed with no answer; `stream_client` was cut mid-chunked body.
  assert_eq!(read_to_eof_str(&mut hang_client).await, "");
  let streamed = stream_reader.await.unwrap();
  let streamed_str = String::from_utf8_lossy(&streamed);
  assert!(
    streamed_str.starts_with("HTTP/1.1 200 OK\r\n"),
    "{streamed_str}"
  );
  assert!(
    !streamed_str.ends_with("\r\n0\r\n\r\n"),
    "streamed answer must be cut without a final 0-length chunk: {streamed_str}"
  );
}

#[tokio::test(start_paused = true)]
async fn forced_over_never_polls_handler_again() {
  use std::sync::atomic::AtomicBool;

  struct TrackedWork {
    entered: Arc<AtomicBool>,
    over_published: Arc<AtomicBool>,
    polled_after_over: Arc<AtomicBool>,
    _exchange: Exchange<TokioNet>,
  }

  impl std::future::Future for TrackedWork {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
      self.entered.store(true, Ordering::SeqCst);
      if self.over_published.load(Ordering::SeqCst) {
        self.polled_after_over.store(true, Ordering::SeqCst);
      }
      Poll::Pending
    }
  }

  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41006);
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let entered = Arc::new(AtomicBool::new(false));
  let over_published = Arc::new(AtomicBool::new(false));
  let polled_after_over = Arc::new(AtomicBool::new(false));

  let entered_h = Arc::clone(&entered);
  let over_published_h = Arc::clone(&over_published);
  let polled_after_over_h = Arc::clone(&polled_after_over);

  let handler = move |exchange: Exchange<TokioNet>| TrackedWork {
    entered: Arc::clone(&entered_h),
    over_published: Arc::clone(&over_published_h),
    polled_after_over: Arc::clone(&polled_after_over_h),
    _exchange: exchange,
  };

  let srv = tokio::spawn(serve_with(mock.clone(), options, handler, async move {
    let _ = stop_rx.await;
  }));

  let mut client = mock.push_sim(addr, 501);
  write_all_and_flush(
    &mut client,
    b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n",
  )
  .await;
  settle().await;
  assert!(entered.load(Ordering::SeqCst));

  let _ = stop_tx.send(());
  settle().await;
  tokio::time::advance(Duration::from_millis(29_999)).await;
  settle().await;

  // Mark that `Over` is about to fire at 30,000 ms; once `Over` wakes the connection task, the
  // handler future must never be polled again before being dropped.
  over_published.store(true, Ordering::SeqCst);
  tokio::time::advance(Duration::from_millis(1)).await;
  settle().await;

  assert_eq!(srv.await.unwrap(), 1);
  assert!(
    !polled_after_over.load(Ordering::SeqCst),
    "handler future must not be polled again after Phase::Over is published"
  );
}

#[tokio::test(start_paused = true)]
async fn newly_admitted_buffered_request_survives_immediate_stop() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41007);
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());

  // Push a client with a complete request already buffered BEFORE `serve` polls `accept_next`,
  // and fire `stop` immediately on the very next poll of `serve` (before the spawned connection
  // task gets its first poll on this single-threaded runtime).
  let mut client = mock.push_sim(addr, 502);
  write_all_and_flush(
    &mut client,
    b"GET /buffered HTTP/1.1\r\nHost: localhost\r\n\r\n",
  )
  .await;

  let stop_calls = Arc::new(AtomicUsize::new(0));
  let stop_calls_f = Arc::clone(&stop_calls);
  let stop_after_first_accept = poll_fn(move |cx| {
    // Poll 1: `wait_for_slot` select; Poll 2: `accept_next` select (returns ready immediately on
    // our pre-queued connection); Poll 3: `place_for` select; Poll 4: next loop iteration's
    // `wait_for_slot` select -> stop now, before the spawned connection task has ever been polled!
    let n = stop_calls_f.fetch_add(1, Ordering::SeqCst);
    if n >= 3 {
      Poll::Ready(())
    } else {
      cx.waker().wake_by_ref();
      Poll::Pending
    }
  });

  let srv = tokio::spawn(serve_with(
    mock.clone(),
    options,
    ok_handler,
    stop_after_first_accept,
  ));

  let resp = read_to_eof_str(&mut client).await;
  assert!(
    resp.starts_with("HTTP/1.1 200 OK\r\n"),
    "newly admitted connection with buffered request must be answered cleanly: {resp:?}"
  );
  assert!(
    resp.to_ascii_lowercase().contains("connection: close"),
    "answer during shutdown must carry connection: close: {resp:?}"
  );
  assert!(resp.ends_with("\r\n\r\nok"), "{resp:?}");
  assert_eq!(srv.await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn silent_newly_admitted_connection_closes_immediately_on_stop() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41008);
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());

  // Client connects and sends nothing; `stop` fires immediately before the spawned connection task
  // gets its first poll. The silent connection must close at 0 ms without waiting 30 s for `drain`.
  let mut silent = mock.push_sim(addr, 503);

  let stop_calls = Arc::new(AtomicUsize::new(0));
  let stop_calls_f = Arc::clone(&stop_calls);
  let stop_after_first_accept = poll_fn(move |cx| {
    let n = stop_calls_f.fetch_add(1, Ordering::SeqCst);
    if n >= 3 {
      Poll::Ready(())
    } else {
      cx.waker().wake_by_ref();
      Poll::Pending
    }
  });

  let t0 = tokio::time::Instant::now();
  let srv = tokio::spawn(serve_with(
    mock.clone(),
    options,
    ok_handler,
    stop_after_first_accept,
  ));

  assert_eq!(read_to_eof_str(&mut silent).await, "");
  assert_eq!(srv.await.unwrap(), 0);
  assert_eq!(
    tokio::time::Instant::now().duration_since(t0),
    Duration::ZERO,
    "silent newly admitted connection must close at 0 ms on stop"
  );
}

#[tokio::test(start_paused = true)]
async fn handler_clone_panic_does_not_terminate_serve() {
  struct PanicOnceHandler {
    clones: Arc<AtomicUsize>,
  }

  impl Clone for PanicOnceHandler {
    fn clone(&self) -> Self {
      let n = self.clones.fetch_add(1, Ordering::SeqCst);
      assert!(
        n != 0,
        "intentional handler clone panic on first connection"
      );
      Self {
        clones: Arc::clone(&self.clones),
      }
    }
  }

  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41009);
  let mock = MockAccept::new();
  let options =
    ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap()).with_max_connections(1);
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let clone_state = PanicOnceHandler {
    clones: Arc::new(AtomicUsize::new(0)),
  };
  let handler = move |exchange: Exchange<TokioNet>| {
    let _keep = &clone_state;
    async move {
      let (_req, resp) = exchange.into_parts();
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body("survived"))
        .await;
    }
  };

  let srv = tokio::spawn(serve_with(mock.clone(), options, handler, async move {
    let _ = stop_rx.await;
  }));

  // First connection triggers `H::clone` panic: socket closes immediately, slot is returned, and
  // the accept loop continues to serve the second connection cleanly.
  let mut dropped_client = mock.push_sim(addr, 504);
  let mut good_client = mock.push_sim(addr, 505);
  settle().await;

  assert_eq!(read_to_eof_str(&mut dropped_client).await, "");

  write_all_and_flush(
    &mut good_client,
    b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  let resp = read_to_eof_str(&mut good_client).await;
  assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
  assert!(resp.ends_with("\r\n\r\nsurvived"), "{resp}");

  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

#[test]
fn connection_task_drops_future_before_guard_even_when_unpolled() {
  use super::serve::ConnectionTask;
  use super::signal::ServeState;

  struct CheckGuardStillHeld {
    state: Arc<ServeState>,
    saw_active_on_drop: Arc<AtomicUsize>,
  }

  impl std::future::Future for CheckGuardStillHeld {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
      Poll::Pending
    }
  }

  impl Drop for CheckGuardStillHeld {
    fn drop(&mut self) {
      self
        .saw_active_on_drop
        .store(self.state.active_count(), Ordering::SeqCst);
    }
  }

  let state = ServeState::new(1, None);
  let guard = state
    .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
    .expect("slot available");
  let task_guard = state.start_task();
  let saw_active_on_drop = Arc::new(AtomicUsize::new(99));
  let task = ConnectionTask::new(
    CheckGuardStillHeld {
      state: Arc::clone(&state),
      saw_active_on_drop: Arc::clone(&saw_active_on_drop),
    },
    guard,
    task_guard,
  );

  // Drop the task without ever polling it: the inner future (owning the socket) must drop while
  // the slot guard is still active (`active_count == 1`), and only afterward does the slot free.
  drop(task);
  assert_eq!(saw_active_on_drop.load(Ordering::SeqCst), 1);
  assert_eq!(state.active_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn zero_limits_clamp_to_one() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41010);
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap())
    .with_max_connections(0)
    .with_max_per_address(0);
  assert_eq!(options.max_connections(), 1);
  assert_eq!(options.max_per_address(), Some(1));

  let mock = MockAccept::new();
  let (stop_tx, stop_rx) = oneshot::channel::<()>();
  let srv = tokio::spawn(serve_with(mock.clone(), options, ok_handler, async move {
    let _ = stop_rx.await;
  }));

  let mut client = mock.push_sim(addr, 506);
  write_all_and_flush(
    &mut client,
    b"GET /clamped HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  let resp = read_to_eof_str(&mut client).await;
  assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
  assert!(resp.ends_with("\r\n\r\nok"), "{resp}");

  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn over_published_during_next_request_skips_handler() {
  use super::serve::run_connection;
  use super::signal::{Phase, ServeState};
  use std::sync::atomic::AtomicBool;

  /// Transport whose first read sets `Phase::Over` on `ServeState` and simultaneously delivers a
  /// complete HTTP/1.1 request, modeling another worker publishing `Over` while `next_request()`
  /// executes synchronously.
  struct OverDuringReadStream {
    state: Arc<ServeState>,
    request: Vec<u8>,
    pos: usize,
  }

  impl AsyncRead for OverDuringReadStream {
    fn poll_read(
      mut self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      self.state.set_phase(Phase::Over);
      let rem = &self.request[self.pos..];
      if rem.is_empty() {
        return Poll::Ready(Ok(0));
      }
      let n = rem.len().min(buf.len());
      buf[..n].copy_from_slice(&rem[..n]);
      self.pos += n;
      Poll::Ready(Ok(n))
    }
  }

  impl AsyncWrite for OverDuringReadStream {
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

  let state = ServeState::new(4, None);
  let stream = NetStream::<TokioTcp>::boxed(
    OverDuringReadStream {
      state: Arc::clone(&state),
      request: b"GET /never HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
      pos: 0,
    },
    ConnectInfo::new(None),
  );
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
  #[cfg(feature = "h2")]
  let options = options.with_h2_prior_knowledge(false);
  let handler_called = Arc::new(AtomicBool::new(false));
  let handler_called_c = Arc::clone(&handler_called);

  run_connection(
    Incoming::Boxed(stream),
    options,
    move |_exchange: Exchange<TokioNet>| {
      handler_called_c.store(true, Ordering::SeqCst);
      async {}
    },
    state,
  )
  .await;

  assert!(
    !handler_called.load(Ordering::SeqCst),
    "handler closure must not be invoked when Phase::Over is published during next_request()"
  );
}

#[tokio::test(start_paused = true)]
async fn self_waking_transport_on_immediate_stop_is_served() {
  /// Transport that returns `Poll::Pending` + wakes its own waker once on the first read, then
  /// delegates all subsequent reads and writes to the underlying `http_sim::End`.
  struct WakeOnceRead {
    woke_once: bool,
    inner: End,
  }

  impl AsyncRead for WakeOnceRead {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      if !self.woke_once {
        self.woke_once = true;
        cx.waker().wake_by_ref();
        return Poll::Pending;
      }
      Pin::new(&mut self.inner).poll_read(cx, buf)
    }
  }

  impl AsyncWrite for WakeOnceRead {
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

  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41011);
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());

  let (mut client, server_end) = link(507, Plan::new());
  write_all_and_flush(
    &mut client,
    b"GET /woke-once HTTP/1.1\r\nHost: localhost\r\n\r\n",
  )
  .await;
  let stream = NetStream::<TokioTcp>::boxed(
    WakeOnceRead {
      woke_once: false,
      inner: server_end,
    },
    ConnectInfo::new(Some(addr)),
  );
  mock.push(Ok((Incoming::Boxed(stream), addr)));

  let stop_calls = Arc::new(AtomicUsize::new(0));
  let stop_calls_f = Arc::clone(&stop_calls);
  let stop_after_first_accept = poll_fn(move |cx| {
    let n = stop_calls_f.fetch_add(1, Ordering::SeqCst);
    if n >= 3 {
      Poll::Ready(())
    } else {
      cx.waker().wake_by_ref();
      Poll::Pending
    }
  });

  let srv = tokio::spawn(serve_with(
    mock.clone(),
    options,
    ok_handler,
    stop_after_first_accept,
  ));

  let resp = read_to_eof_str(&mut client).await;
  assert!(
    resp.starts_with("HTTP/1.1 200 OK\r\n"),
    "self-waking transport with buffered request must be served on immediate stop: {resp:?}"
  );
  assert!(
    resp.to_ascii_lowercase().contains("connection: close"),
    "{resp:?}"
  );
  assert!(resp.ends_with("\r\n\r\nok"), "{resp:?}");
  assert_eq!(srv.await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn ready_accept_rejections_yield_to_admitted_connection() {
  /// Listener that first admits one real client, then infinitely produces immediately-ready
  /// connections from the same IP (which hit `max_per_address = 1`) until the first client closes.
  struct FloodAccept {
    first: Option<(Incoming<TokioNet>, SocketAddr)>,
    addr: SocketAddr,
    rejected: Arc<AtomicUsize>,
    next_seed: u64,
  }

  impl AcceptSource<TokioNet> for FloodAccept {
    async fn accept_next(&mut self) -> io::Result<(Incoming<TokioNet>, SocketAddr)> {
      if let Some(first) = self.first.take() {
        return Ok(first);
      }
      self.rejected.fetch_add(1, Ordering::SeqCst);
      self.next_seed += 1;
      let (_client, server) = link(self.next_seed, Plan::new());
      let stream = NetStream::<TokioTcp>::boxed(server, ConnectInfo::new(Some(self.addr)));
      Ok((Incoming::Boxed(stream), self.addr))
    }
  }

  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41012);
  let (mut admitted, server_end) = link(600, Plan::new());
  let rejected = Arc::new(AtomicUsize::new(0));
  let flood = FloodAccept {
    first: Some((
      Incoming::Boxed(NetStream::<TokioTcp>::boxed(
        server_end,
        ConnectInfo::new(Some(addr)),
      )),
      addr,
    )),
    addr,
    rejected: Arc::clone(&rejected),
    next_seed: 601,
  };

  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap())
    .with_max_connections(16)
    .with_max_per_address(1);
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let srv = tokio::spawn(serve_with(flood, options, ok_handler, async move {
    let _ = stop_rx.await;
  }));

  // Even while `FloodAccept` continuously emits immediately-ready same-IP rejections on this
  // single-threaded runtime, the accept loop yields after each ready streak so the admitted
  // connection completes its request and `stop` cleanly ends `serve`.
  write_all_and_flush(
    &mut admitted,
    b"GET /not-starved HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  let resp = read_to_eof_str(&mut admitted).await;
  assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
  assert!(resp.ends_with("\r\n\r\nok"), "{resp}");
  assert!(
    rejected.load(Ordering::SeqCst) > 0,
    "flood listener must have produced rejections"
  );

  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

#[cfg(feature = "websocket")]
#[tokio::test(start_paused = true)]
async fn into_websocket_write_timeout_ends_promptly() {
  use crate::AcceptOptions;
  use fulmar_proto::{ErrorKind, Phase, Timeouts};

  struct StalledWriteStream {
    incoming: VecDeque<u8>,
  }

  impl AsyncRead for StalledWriteStream {
    fn poll_read(
      mut self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      if self.incoming.is_empty() {
        return Poll::Pending;
      }
      let n = buf.len().min(self.incoming.len());
      for slot in buf.iter_mut().take(n) {
        *slot = self.incoming.pop_front().unwrap();
      }
      Poll::Ready(Ok(n))
    }
  }

  impl AsyncWrite for StalledWriteStream {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Pending
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Pending
    }
  }

  let req_bytes = b"GET /ws HTTP/1.1\r\n\
    Host: localhost\r\n\
    Upgrade: websocket\r\n\
    Connection: Upgrade\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Version: 13\r\n\r\n";
  let stream = NetStream::<TokioTcp>::boxed(
    StalledWriteStream {
      incoming: VecDeque::from(req_bytes.to_vec()),
    },
    ConnectInfo::new(None),
  );
  let opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
    .unwrap()
    .with_timeouts(Timeouts::server().with_write(Some(Duration::from_secs(5))));
  let mut conn = opts.accept_boxed(stream).await.unwrap();
  let ex = conn.next_request().await.unwrap().unwrap();
  let (_req, resp) = ex.into_parts();

  let t0 = tokio::time::Instant::now();
  let err = resp
    .into_websocket(AcceptOptions::new())
    .await
    .expect_err("stalled 101 Switching Protocols write must time out");
  assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Write));
  assert!(err.into_responder().is_none());
  assert_eq!(t0.elapsed(), Duration::from_secs(5));
}

#[tokio::test(start_paused = true)]
async fn buffered_plaintext_request_served_when_stopping_wins_accept() {
  use super::serve::run_connection;
  use super::signal::{Phase, ServeState};

  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41013);
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();

  // 1. `Phase::Stopping` already active before `accept_incoming` is polled.
  {
    let state = ServeState::new(4, None);
    state.set_phase(Phase::Stopping);
    let (mut client, server_end) = link(701, Plan::new());
    write_all_and_flush(
      &mut client,
      b"GET /before-accept HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;

    let stream = NetStream::<TokioTcp>::boxed(server_end, ConnectInfo::new(Some(addr)));
    let conn_task = tokio::spawn(run_connection(
      Incoming::Boxed(stream),
      options.clone(),
      ok_handler,
      state,
    ));

    let resp = read_to_eof_str(&mut client).await;
    conn_task.await.unwrap();
    assert!(
      resp.starts_with("HTTP/1.1 200 OK\r\n"),
      "buffered request must be answered when Stopping precedes accept: {resp:?}"
    );
    assert!(
      resp.to_ascii_lowercase().contains("connection: close"),
      "{resp:?}"
    );
    assert!(resp.ends_with("\r\n\r\nok"), "{resp:?}");
  }

  // 2. `Phase::Running` at entry, then `Phase::Stopping` wins the race during `accept_incoming`
  //    before the plaintext stream resolves; `probe_stopping` finishes accept on the same pinned
  //    future (including a synchronous self-wake) and serves the buffered request.
  {
    let state = ServeState::new(4, None);
    let (mut client, server_end) = link(702, Plan::new());
    write_all_and_flush(
      &mut client,
      b"GET /during-accept HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;

    let mut stream_opt = Some(NetStream::<TokioTcp>::boxed(
      server_end,
      ConnectInfo::new(Some(addr)),
    ));
    let state_for_prep = Arc::clone(&state);
    let stage = Arc::new(AtomicUsize::new(0));
    let stage_for_prep = Arc::clone(&stage);
    let prep = poll_fn(
      move |cx| match stage_for_prep.fetch_add(1, Ordering::SeqCst) {
        0 => {
          state_for_prep.set_phase(Phase::Stopping);
          Poll::Pending
        }
        1 => {
          cx.waker().wake_by_ref();
          Poll::Pending
        }
        _ => Poll::Ready(stream_opt.take().expect("stream already delivered")),
      },
    );

    let conn_task = tokio::spawn(run_connection(
      Incoming::PendingBoxed(Box::pin(prep)),
      options,
      ok_handler,
      state,
    ));

    let resp = read_to_eof_str(&mut client).await;
    conn_task.await.unwrap();
    assert_eq!(
      stage.load(Ordering::SeqCst),
      3,
      "probe_stopping must resume the same pinned accept future through its self-wake"
    );
    assert!(
      resp.starts_with("HTTP/1.1 200 OK\r\n"),
      "buffered request must be answered when Stopping interrupts accept: {resp:?}"
    );
    assert!(
      resp.to_ascii_lowercase().contains("connection: close"),
      "{resp:?}"
    );
    assert!(resp.ends_with("\r\n\r\nok"), "{resp:?}");
  }
}

#[tokio::test(start_paused = true)]
async fn silent_pending_accept_closes_immediately_on_stop() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41014);

  // 1. Simulated pending accept (runs with or without TLS features): `stop` fires before the
  //    connection task gets its first poll; external `Pending` during `probe_stopping` closes the
  //    connection at 0 ms without waiting for `drain`.
  {
    let mock = MockAccept::new();
    let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());
    mock.push(Ok((Incoming::PendingBoxed(Box::pin(pending())), addr)));

    let stop_calls = Arc::new(AtomicUsize::new(0));
    let stop_calls_f = Arc::clone(&stop_calls);
    let stop_after_first_accept = poll_fn(move |cx| {
      let n = stop_calls_f.fetch_add(1, Ordering::SeqCst);
      if n >= 3 {
        Poll::Ready(())
      } else {
        cx.waker().wake_by_ref();
        Poll::Pending
      }
    });

    let t0 = tokio::time::Instant::now();
    let srv = tokio::spawn(serve_with(
      mock.clone(),
      options,
      ok_handler,
      stop_after_first_accept,
    ));
    assert_eq!(srv.await.unwrap(), 0);
    assert_eq!(
      tokio::time::Instant::now().duration_since(t0),
      Duration::ZERO,
      "pending accept must close at 0 ms on stop without waiting for drain"
    );
  }

  // 2. Real TLS server with a silent peer: `stop` fires before the connection task gets its first
  //    poll; the silent TLS peer must close at 0 ms without waiting for the 10 s TLS handshake
  //    timeout or the 30 s drain deadline.
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  {
    let (_tls_client, tls_server) = build_tls_pair();
    let mock = MockAccept::new();
    let accept = AcceptorOptions::new().with_tls(tls_server);
    let options = ServeOptions::new(ServerOptions::new(accept).unwrap());

    let mut silent = mock.push_sim(addr, 703);

    let stop_calls = Arc::new(AtomicUsize::new(0));
    let stop_calls_f = Arc::clone(&stop_calls);
    let stop_after_first_accept = poll_fn(move |cx| {
      let n = stop_calls_f.fetch_add(1, Ordering::SeqCst);
      if n >= 3 {
        Poll::Ready(())
      } else {
        cx.waker().wake_by_ref();
        Poll::Pending
      }
    });

    let t0 = tokio::time::Instant::now();
    let srv = tokio::spawn(serve_with(
      mock.clone(),
      options,
      ok_handler,
      stop_after_first_accept,
    ));

    assert_eq!(read_to_eof_str(&mut silent).await, "");
    assert_eq!(srv.await.unwrap(), 0);
    assert_eq!(
      tokio::time::Instant::now().duration_since(t0),
      Duration::ZERO,
      "silent TLS peer must close at 0 ms on stop without waiting for handshake or drain timeout"
    );
  }
}

#[tokio::test(start_paused = true)]
async fn first_request_interrupted_by_stopping_completes_via_probe() {
  use super::serve::run_connection;
  use super::signal::{Phase, ServeState};

  /// Transport whose first `poll_read` (during `Phase::Running`) publishes `Phase::Stopping` and
  /// returns `Poll::Pending`, whose second `poll_read` (inside `probe_stopping`) synchronously
  /// wakes itself once and returns `Poll::Pending`, and whose third `poll_read` delegates to the
  /// underlying `http_sim::End` holding the buffered HTTP/1.1 request.
  struct InterruptAndSelfWakeRead {
    stage: Arc<AtomicUsize>,
    state: Arc<ServeState>,
    inner: End,
  }

  impl AsyncRead for InterruptAndSelfWakeRead {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      match self.stage.load(Ordering::SeqCst) {
        0 => {
          self.stage.store(1, Ordering::SeqCst);
          self.state.set_phase(Phase::Stopping);
          Poll::Pending
        }
        1 => {
          self.stage.store(2, Ordering::SeqCst);
          cx.waker().wake_by_ref();
          Poll::Pending
        }
        _ => Pin::new(&mut self.inner).poll_read(cx, buf),
      }
    }
  }

  impl AsyncWrite for InterruptAndSelfWakeRead {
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

  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41015);
  let state = ServeState::new(4, None);
  let stage = Arc::new(AtomicUsize::new(0));
  let (mut client, server_end) = link(704, Plan::new());
  write_all_and_flush(
    &mut client,
    b"GET /first-interrupted HTTP/1.1\r\nHost: localhost\r\n\r\n",
  )
  .await;

  let stream = NetStream::<TokioTcp>::boxed(
    InterruptAndSelfWakeRead {
      stage: Arc::clone(&stage),
      state: Arc::clone(&state),
      inner: server_end,
    },
    ConnectInfo::new(Some(addr)),
  );
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
  #[cfg(feature = "h2")]
  let options = options.with_h2_prior_knowledge(false);
  let conn_task = tokio::spawn(run_connection(
    Incoming::Boxed(stream),
    options,
    ok_handler,
    state,
  ));

  let resp = read_to_eof_str(&mut client).await;
  conn_task.await.unwrap();
  assert_eq!(
    stage.load(Ordering::SeqCst),
    2,
    "probe_stopping must advance the same pinned next_request future through its self-wake"
  );
  assert!(
    resp.starts_with("HTTP/1.1 200 OK\r\n"),
    "interrupted first request must be served via probe_stopping: {resp:?}"
  );
  assert!(
    resp.to_ascii_lowercase().contains("connection: close"),
    "answer during shutdown must carry connection: close: {resp:?}"
  );
  assert!(resp.ends_with("\r\n\r\nok"), "{resp:?}");
}

#[cfg(all(feature = "h3", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
#[tokio::test]
async fn tcp_accept_holds_socket_when_h3_takes_last_place_before_accept() {
  use super::serve::serve_with_endpoint;
  use fulmar_h3::{
    ClientOptions as H3ClientOptions, Connecting, ServerEndpoint, ServerOptions as H3ServerOptions,
    engine::ClientConfig as H3ClientConfig,
  };
  use fulmar_tls::{
    SystemClock,
    rustls::{
      ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
      crypto::{CryptoProvider, Identity},
      pki_types::{CertificateDer, PrivateKeyDer},
    },
  };
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
  use std::net::UdpSocket;

  #[cfg(feature = "tls-aws-lc-rs")]
  let provider: CryptoProvider = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  let provider: CryptoProvider = fulmar_tls::rustls_ring::DEFAULT_PROVIDER;

  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "place-for-test-ca");
  let ca_key = KeyPair::generate().unwrap();
  let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

  let leaf_params =
    CertificateParams::new(["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
  let leaf_key = KeyPair::generate().unwrap();
  let leaf_cert: CertificateDer<'static> =
    leaf_params.signed_by(&leaf_key, &issuer).unwrap().into();
  let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

  let mut roots = RootCertStore::empty();
  roots.add(issuer.der().clone()).unwrap();

  let provider = Arc::new(provider);
  let client_tls =
    RustlsClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .unwrap();
  let server_tls = RustlsServerConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_no_client_auth()
    .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
    .unwrap();

  let quic_client = Arc::new(fulmar_tls::quic_client_config(&client_tls));
  let quic_server = Arc::new(fulmar_tls::quic_server_config(&server_tls));

  let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let udp_addr = udp.local_addr().unwrap();
  let (endpoint, drivers) =
    ServerEndpoint::new::<fulmar_h3::tokio::TokioUdp>(vec![udp], H3ServerOptions::new(quic_server))
      .unwrap();
  let h3_handle = endpoint.handle();
  let mut drv_tasks = Vec::new();
  for drv in drivers {
    drv_tasks.push(tokio::spawn(drv));
  }

  let (accept_polled_tx, accept_polled_rx) = oneshot::channel::<()>();
  let (deliver_tcp_tx, deliver_tcp_rx) = oneshot::channel::<(Incoming<TokioNet>, SocketAddr)>();

  struct GatedAccept {
    polled_tx: Option<oneshot::Sender<()>>,
    deliver_rx: Option<oneshot::Receiver<(Incoming<TokioNet>, SocketAddr)>>,
  }

  impl AcceptSource<TokioNet> for GatedAccept {
    async fn accept_next(&mut self) -> io::Result<(Incoming<TokioNet>, SocketAddr)> {
      if let Some(tx) = self.polled_tx.take() {
        let _ = tx.send(());
      }
      if let Some(rx) = self.deliver_rx.take()
        && let Ok(pair) = rx.await
      {
        return Ok(pair);
      }
      pending().await
    }
  }

  let h3_entered = Arc::new(AtomicUsize::new(0));
  let h3_entered_h = Arc::clone(&h3_entered);
  let (release_h3_tx, release_h3_rx) = oneshot::channel::<()>();
  let release_h3_rx = Arc::new(Mutex::new(Some(release_h3_rx)));
  let release_h3_h = Arc::clone(&release_h3_rx);

  let (stop_tx, stop_rx) = oneshot::channel::<()>();
  let options =
    ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap()).with_max_connections(1);

  let srv = tokio::spawn(serve_with_endpoint::<TokioNet, _, _, _, _>(
    GatedAccept {
      polled_tx: Some(accept_polled_tx),
      deliver_rx: Some(deliver_tcp_rx),
    },
    Some(endpoint),
    options,
    move |ex: Exchange<TokioNet>| {
      let h3_entered = Arc::clone(&h3_entered_h);
      let release_rx = Arc::clone(&release_h3_h);
      async move {
        let (req, resp) = ex.into_parts();
        if req.head().path() == "/h3-hold" {
          h3_entered.fetch_add(1, Ordering::SeqCst);
          let rx = release_rx.lock().unwrap().take();
          if let Some(rx) = rx {
            let _ = rx.await;
          }
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("h3-done"))
            .await;
        } else {
          let _ = resp
            .respond(Response::new(StatusCode::OK).with_body("tcp-served"))
            .await;
        }
      }
    },
    async move {
      let _ = stop_rx.await;
    },
  ));

  // Wait until the TCP accept loop has passed `wait_for_slot()` and is parked inside `accept_next`.
  accept_polled_rx.await.unwrap();

  // While TCP is inside `accept_next`, HTTP/3 client 1 takes the single global place.
  let h3_cfg = H3ClientConfig::new(
    H3ClientOptions::new(Arc::clone(&quic_client))
      .with_timeouts(fulmar_proto::Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
  )
  .unwrap();
  let (h3_conn1, h3_drv1) =
    Connecting::<fulmar_h3::tokio::TokioUdp>::new(udp_addr, "localhost", Arc::clone(&h3_cfg))
      .await
      .unwrap();
  let h3_drv1_task = tokio::spawn(async move {
    let _ = h3_drv1.await;
  });
  let h3_req_url = format!("https://127.0.0.1:{}/h3-hold", udp_addr.port());
  let h3_req1 = tokio::spawn(async move {
    let resp = h3_conn1
      .send_request(fulmar_proto::Request::get(&h3_req_url).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"h3-done");
    drop(h3_conn1);
  });

  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  while h3_entered.load(Ordering::SeqCst) == 0 {
    assert!(
      tokio::time::Instant::now() < deadline,
      "H3 client 1 did not enter /h3-hold"
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
  }

  // Deliver the accepted TCP socket now while the sole place is occupied by H3 client 1.
  let tcp_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41099);
  let (mut tcp_client, tcp_server_end) = link(709, Plan::new());
  write_all_and_flush(
    &mut tcp_client,
    b"GET /tcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  let tcp_stream = NetStream::<TokioTcp>::boxed(tcp_server_end, ConnectInfo::new(Some(tcp_peer)));
  deliver_tcp_tx
    .send((Incoming::Boxed(tcp_stream), tcp_peer))
    .ok()
    .unwrap();

  // Give `run_tcp_accept_loop` a moment to register its `claim` on `place_for`.
  tokio::time::sleep(Duration::from_millis(30)).await;
  assert!(
    matches!(try_read_now(&mut tcp_client, &mut [0u8; 64]), Poll::Pending),
    "accepted TCP client must wait for a place instead of being cut off"
  );

  // Hammer the server with competing HTTP/3 connection attempts while releasing H3 client 1:
  // the freed place belongs to the waiting TCP socket, not to a competing HTTP/3 client.
  let stop_competitors = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let mut comp_tasks = Vec::new();
  for _ in 0..4 {
    let flag = Arc::clone(&stop_competitors);
    let cfg = Arc::clone(&h3_cfg);
    comp_tasks.push(tokio::spawn(async move {
      while !flag.load(Ordering::Acquire) {
        if let Ok((c, d)) =
          Connecting::<fulmar_h3::tokio::TokioUdp>::new(udp_addr, "localhost", Arc::clone(&cfg))
            .await
        {
          drop(c);
          let _ = d.await;
        }
      }
    }));
  }

  let _ = release_h3_tx.send(());
  h3_req1.await.unwrap();
  h3_drv1_task.await.unwrap();

  // Wait for TCP client to receive its 200 OK answer (not EOF / disconnect!).
  let resp = tokio::time::timeout(Duration::from_secs(5), read_to_eof_str(&mut tcp_client))
    .await
    .expect("TCP client timed out waiting for response after H3 place freed");
  assert!(
    resp.starts_with("HTTP/1.1 200 OK\r\n") && resp.ends_with("\r\n\r\ntcp-served"),
    "accepted TCP socket must be served once place returns: {resp:?}"
  );

  stop_competitors.store(true, Ordering::Release);
  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
  for t in comp_tasks {
    let _ = t.await;
  }
  for t in drv_tasks {
    t.await.unwrap();
  }
  let _ = h3_handle;
}

#[tokio::test(start_paused = true)]
async fn accept_unsupported_alpn_returns_protocol_error() {
  use super::ServerConnection;
  use fulmar_proto::{ErrorKind, RetryClass, TlsInfo, TlsVersion, Version};
  use std::error::Error as _;

  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();

  let unsupported: &[Version] = {
    #[cfg(feature = "h2")]
    {
      &[Version::H3]
    }
    #[cfg(not(feature = "h2"))]
    {
      &[Version::H2, Version::H3]
    }
  };

  for (idx, &version) in unsupported.iter().enumerate() {
    let (_client, server_end) = link(705 + idx as u64, Plan::new());
    let info = ConnectInfo::new(None)
      .with_tls(TlsInfo::new(TlsVersion::Tls13, 0x1301))
      .with_version(version);
    let stream = NetStream::<TokioTcp>::boxed(server_end, info);
    let err = match ServerConnection::from_stream(stream, &options).await {
      Ok(_) => panic!("unsupported ALPN version {version} must be rejected"),
      Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::Protocol);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(
      err.source().is_some(),
      "unsupported ALPN error must attach UnsupportedAlpn source"
    );
  }
}
