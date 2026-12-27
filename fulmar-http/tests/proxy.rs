#![cfg(feature = "tokio")]

//! Integration tests for proxy routing, secret isolation, and forward-proxy connection pooling
//! through `fulmar-http`.

use fulmar_http::{
  Bytes, ClientOptions, DialOptions, ErrorKind, Origin, ProxyOptions, Request, RetryClass,
  StatusCode, tokio::ClientHandle,
};
use fulmar_net::Dialer;
use std::{
  fmt::{Debug, Display},
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type TokioNet = agnostic_net::tokio::Net;

const USER: &str = "u_m4rker";
const MARKER: &str = "p4ssw0rd_m4rker";
// Base64 of "u_m4rker:p4ssw0rd_m4rker".
const AUTH_B64: &str = "dV9tNHJrZXI6cDRzc3cwcmRfbTRya2Vy";

struct FieldRecorder(String);

impl tracing::field::Visit for FieldRecorder {
  fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn Debug) {
    use std::fmt::Write as _;
    let _ = write!(self.0, " {}={:?}", field.name(), value);
  }

  fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
    use std::fmt::Write as _;
    let _ = write!(self.0, " {}={}", field.name(), value);
  }
}

struct RecordingSubscriber {
  events: Mutex<Vec<String>>,
  next_id: AtomicU64,
}

impl RecordingSubscriber {
  fn new() -> Self {
    Self {
      events: Mutex::new(Vec::new()),
      next_id: AtomicU64::new(1),
    }
  }

  fn snapshot(&self) -> Vec<String> {
    self.events.lock().unwrap().clone()
  }
}

impl tracing::Subscriber for RecordingSubscriber {
  fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
    true
  }

  fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
    let mut visitor = FieldRecorder(String::new());
    span.record(&mut visitor);
    self
      .events
      .lock()
      .unwrap()
      .push(format!("span:{}:{}", span.metadata().name(), visitor.0));
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    tracing::span::Id::from_u64(id)
  }

  fn record(&self, _span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
    let mut visitor = FieldRecorder(String::new());
    values.record(&mut visitor);
    self
      .events
      .lock()
      .unwrap()
      .push(format!("record:{}", visitor.0));
  }

  fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

  fn event(&self, event: &tracing::Event<'_>) {
    let mut visitor = FieldRecorder(String::new());
    event.record(&mut visitor);
    self
      .events
      .lock()
      .unwrap()
      .push(format!("event:{}:{}", event.metadata().name(), visitor.0));
  }

  fn enter(&self, _span: &tracing::span::Id) {}

  fn exit(&self, _span: &tracing::span::Id) {}
}

fn contains_secret_text(text: &str) -> bool {
  let lower = text.to_ascii_lowercase();
  let compact: String = lower.split_whitespace().collect();
  let marker_bytes: Vec<String> = MARKER.bytes().map(|b| b.to_string()).collect();
  lower.contains(&MARKER.to_ascii_lowercase())
    || lower.contains(&USER.to_ascii_lowercase())
    || text.contains(AUTH_B64)
    || compact.contains(&marker_bytes.join(","))
}

fn assert_debug_silent(value: &dyn Debug, label: &str) {
  for printed in [format!("{value:?}"), format!("{value:#?}")] {
    assert!(
      !contains_secret_text(&printed),
      "{label} leaked secret in Debug: {printed}"
    );
  }
}

fn assert_error_silent<E: Debug + Display + std::error::Error>(err: &E, label: &str) {
  assert_debug_silent(err, label);
  let disp = err.to_string();
  assert!(
    !contains_secret_text(&disp),
    "{label} leaked secret in Display: {disp}"
  );
  if let Some(src) = err.source() {
    let src_disp = src.to_string();
    assert!(
      !contains_secret_text(&src_disp),
      "{label} leaked secret in source Display: {src_disp}"
    );
  }
}

fn assert_origin_saw_no_secret(bytes: &[u8], context: &str) {
  let text = String::from_utf8_lossy(bytes);
  assert!(
    !contains_secret_text(&text),
    "origin saw proxy credential ({context}): {text}"
  );
  assert!(
    !text.to_ascii_lowercase().contains("proxy-authorization"),
    "origin saw proxy-authorization header ({context}): {text}"
  );
}

async fn read_head(sock: &mut tokio::net::TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
  let mut buf = Vec::new();
  let mut tmp = [0u8; 1024];
  let end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos + 4;
    }
    match sock.read(&mut tmp).await {
      Ok(0) | Err(_) => return None,
      Ok(n) => buf.extend_from_slice(&tmp[..n]),
    }
  };
  let rest = buf.split_off(end);
  Some((buf, rest))
}

#[tokio::test]
async fn the_password_stays_with_the_proxy() {
  let subscriber = Arc::new(RecordingSubscriber::new());
  let _trace_guard = tracing::subscriber::set_default(Arc::clone(&subscriber));

  let expected_auth_line = format!("proxy-authorization: Basic {AUTH_B64}");

  // 1. Recording plain HTTP origin: stores every received byte and answers 200 OK.
  let origin_bytes: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
  let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let origin_addr = origin_listener.local_addr().unwrap();
  let origin_log = Arc::clone(&origin_bytes);
  let origin_task = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = origin_listener.accept().await else {
        break;
      };
      let log = Arc::clone(&origin_log);
      tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
          let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
              break Some(pos + 4);
            }
            match sock.read(&mut tmp).await {
              Ok(0) | Err(_) => break None,
              Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
          };
          let Some(head_end) = head_end else {
            break;
          };
          let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
          let cl: usize = head_str
            .lines()
            .find_map(|l| {
              let (k, v) = l.split_once(':')?;
              if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
              } else {
                None
              }
            })
            .unwrap_or(0);
          while buf.len() < head_end + cl {
            match sock.read(&mut tmp).await {
              Ok(0) | Err(_) => return,
              Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
          }
          log.lock().unwrap().extend_from_slice(&buf[..head_end + cl]);
          buf.drain(..head_end + cl);
          let wants_close = head_str.lines().skip(1).any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
              k.eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case("close")
            })
          });
          if sock
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            .await
            .is_err()
            || wants_close
          {
            break;
          }
        }
      });
    }
  });

  // 2. Recording HTTP forward/CONNECT proxy:
  //    - For forward requests: records all received bytes, verifies proxy-authorization, strips it,
  //      and forwards to origin_addr.
  //    - On `/stale-trigger`: closes the connection without answering to trigger retry / SendError.
  let proxy_bytes: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
  let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let proxy_log = Arc::clone(&proxy_bytes);
  let proxy_expected_auth = expected_auth_line.clone();
  let proxy_task = tokio::spawn(async move {
    let stale_dropped = Arc::new(AtomicUsize::new(0));
    loop {
      let Ok((mut client_sock, _)) = proxy_listener.accept().await else {
        break;
      };
      let log = Arc::clone(&proxy_log);
      let dropped = Arc::clone(&stale_dropped);
      let auth_line = proxy_expected_auth.clone();
      tokio::spawn(async move {
        let mut pending = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
          let head_end = loop {
            if let Some(pos) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
              break Some(pos + 4);
            }
            match client_sock.read(&mut tmp).await {
              Ok(0) | Err(_) => break None,
              Ok(n) => pending.extend_from_slice(&tmp[..n]),
            }
          };
          let Some(head_end) = head_end else {
            break;
          };
          let head_bytes = pending[..head_end].to_vec();
          let head_str = String::from_utf8_lossy(&head_bytes).into_owned();
          let cl: usize = head_str
            .lines()
            .find_map(|l| {
              let (k, v) = l.split_once(':')?;
              if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
              } else {
                None
              }
            })
            .unwrap_or(0);
          while pending.len() < head_end + cl {
            match client_sock.read(&mut tmp).await {
              Ok(0) | Err(_) => return,
              Ok(n) => pending.extend_from_slice(&tmp[..n]),
            }
          }
          let body_bytes = pending[head_end..head_end + cl].to_vec();
          log
            .lock()
            .unwrap()
            .extend_from_slice(&pending[..head_end + cl]);
          pending.drain(..head_end + cl);

          let first_line = head_str.lines().next().unwrap_or_default();
          assert!(
            head_str.contains(&auth_line),
            "proxy expected {auth_line:?} in request head: {head_str}"
          );

          if first_line.starts_with("CONNECT ") {
            // CONNECT tunnel to the requested host:port (strip proxy-authorization, relay raw TCP).
            let target = first_line.split_whitespace().nth(1).unwrap();
            let port: u16 = target.rsplit_once(':').unwrap().1.parse().unwrap();
            let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", port))
              .await
              .unwrap();
            client_sock
              .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
              .await
              .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream).await;
            break;
          }

          if first_line.contains("/fail-once") && dropped.fetch_add(1, Ordering::SeqCst) == 0 {
            // Drop without answering to force a pooled retry.
            break;
          }
          if first_line.contains("/always-drop") {
            // Drop without answering on a POST so SendError returns the request.
            break;
          }

          // Strip proxy-authorization and rewrite request-line to origin-form before forwarding.
          let mut parts = first_line.split_whitespace();
          let method = parts.next().unwrap();
          let abs_uri = parts.next().unwrap();
          let path = abs_uri
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
            .unwrap_or("/");
          let mut fwd = format!("{method} {path} HTTP/1.1\r\n");
          for line in head_str.lines().skip(1) {
            if line.is_empty() {
              break;
            }
            if line
              .split_once(':')
              .is_some_and(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
            {
              continue;
            }
            fwd.push_str(line);
            fwd.push_str("\r\n");
          }
          fwd.push_str("connection: close\r\n\r\n");

          let mut upstream = tokio::net::TcpStream::connect(origin_addr).await.unwrap();
          upstream.write_all(fwd.as_bytes()).await.unwrap();
          upstream.write_all(&body_bytes).await.unwrap();
          let mut resp = Vec::new();
          upstream.read_to_end(&mut resp).await.unwrap();
          if client_sock.write_all(&resp).await.is_err() {
            break;
          }
        }
      });
    }
  });

  let proxy_uri = format!("http://{USER}:{MARKER}@{proxy_addr}");
  let proxy_opts = ProxyOptions::new(&proxy_uri).unwrap();
  assert_debug_silent(&proxy_opts, "ProxyOptions::new");

  let custom_auth_opts = ProxyOptions::new(&format!("http://{proxy_addr}"))
    .unwrap()
    .with_authorization(format!("Bearer {MARKER}"))
    .unwrap();
  assert_debug_silent(&custom_auth_opts, "ProxyOptions::with_authorization");

  let dial_opts = DialOptions::new().with_proxy(proxy_opts.clone());
  assert_debug_silent(&dial_opts, "DialOptions");

  let dialer = Dialer::<TokioNet>::new(dial_opts.clone()).unwrap();
  assert_debug_silent(&dialer, "Dialer");

  // Verify Forward<N> Debug redaction.
  let fwd_origin = Origin::parse(&format!("http://{origin_addr}")).unwrap();
  let fwd = dialer.dial_forward(&fwd_origin).await.unwrap().unwrap();
  assert_debug_silent(&fwd, "Forward");
  drop(fwd);

  // Verify fulmar-h1 ClientOptions and RequestStart Debug redaction.
  let h1_opts = fulmar_h1::ClientOptions::new().with_forward_proxy(Some(Bytes::copy_from_slice(
    format!("Bearer {MARKER}").as_bytes(),
  )));
  assert_debug_silent(&h1_opts, "fulmar_h1::ClientOptions");
  let req_start = fulmar_h1::engine::RequestStart::new(
    "GET",
    fulmar_h1::proto::Target::Absolute { uri: "http://h/" },
  )
  .with_proxy_authorization(MARKER.as_bytes());
  assert_debug_silent(&req_start, "RequestStart");

  // Verify OptionsError never repeats any part of a bad URI or credential.
  assert_error_silent(
    &ProxyOptions::new(&format!("socks5://{USER}:{MARKER}@127.0.0.1:1080")).unwrap_err(),
    "OptionsError(socks5)",
  );
  assert_error_silent(
    &ProxyOptions::new(&format!("http://{USER}%3A:{MARKER}@127.0.0.1:8080")).unwrap_err(),
    "OptionsError(colon user)",
  );
  assert_error_silent(
    &ProxyOptions::new("http://127.0.0.1:8080")
      .unwrap()
      .with_authorization(format!("bad\r\n{MARKER}"))
      .unwrap_err(),
    "OptionsError(authorization)",
  );
  assert_error_silent(
    &ProxyOptions::new("http://127.0.0.1:8080")
      .unwrap()
      .with_no_proxy(&format!("bad/{MARKER}"))
      .unwrap_err(),
    "OptionsError(no_proxy)",
  );

  // Build proxied ClientHandle and check Debug redaction.
  let client_opts = ClientOptions::new().with_dial(dial_opts);
  assert_debug_silent(&client_opts, "fulmar_http::ClientOptions");
  let proxied_client = ClientHandle::new(client_opts).unwrap();
  assert_debug_silent(&proxied_client, "ClientHandle");

  // 3. Direct HTTP client (no proxy) -> origin sees no secret.
  let direct_client = ClientHandle::new(ClientOptions::new()).unwrap();
  let resp = direct_client
    .send_request(Request::get(&format!("http://{origin_addr}/direct")).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  let _ = resp.into_body().collect(64).await.unwrap();
  assert_origin_saw_no_secret(&origin_bytes.lock().unwrap(), "direct");

  // 4. Proxied HTTP request + pooled retry after proxy drops idle connection -> origin sees no secret.
  let resp = proxied_client
    .send_request(Request::get(&format!("http://{origin_addr}/warm")).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  let _ = resp.into_body().collect(64).await.unwrap();

  let resp = proxied_client
    .send_request(Request::get(&format!("http://{origin_addr}/fail-once")).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  let _ = resp.into_body().collect(64).await.unwrap();
  assert_origin_saw_no_secret(&origin_bytes.lock().unwrap(), "forward+retry");
  assert!(
    String::from_utf8_lossy(&proxy_bytes.lock().unwrap()).contains(&expected_auth_line),
    "proxy must have received Basic proxy-authorization"
  );

  // 5. Failed forward-proxied request returns in SendError with NO proxy-authorization in Fields!
  let send_err = proxied_client
    .send_request(
      Request::post(&format!("http://{origin_addr}/always-drop"))
        .unwrap()
        .with_body("payload"),
    )
    .await
    .unwrap_err();
  assert_error_silent(&send_err, "SendError");
  assert_error_silent(send_err.error(), "Error");
  let (_err, returned_req) = send_err.into_parts();
  let returned_req = returned_req.expect("known-body POST must come back in SendError");
  assert!(
    !returned_req.head().fields().contains("proxy-authorization"),
    "proxy-authorization must never be written into Request::fields"
  );
  // Resending that exact returned request directly to the origin must never leak the password.
  let resp = direct_client.send_request(*returned_req).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  let _ = resp.into_body().collect(64).await.unwrap();
  assert_origin_saw_no_secret(&origin_bytes.lock().unwrap(), "resent returned request");

  // 6. Exception in `no_proxy` goes straight to origin without contacting proxy.
  let proxy_before = proxy_bytes.lock().unwrap().len();
  let bypass_client = ClientHandle::new(
    ClientOptions::new().with_dial(
      DialOptions::new().with_proxy(
        proxy_opts
          .clone()
          .with_no_proxy(&format!("127.0.0.1:{}", origin_addr.port()))
          .unwrap(),
      ),
    ),
  )
  .unwrap();
  let resp = bypass_client
    .send_request(Request::get(&format!("http://{origin_addr}/bypass")).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  let _ = resp.into_body().collect(64).await.unwrap();
  assert_eq!(
    proxy_bytes.lock().unwrap().len(),
    proxy_before,
    "no_proxy exception must not contact proxy"
  );
  assert_origin_saw_no_secret(&origin_bytes.lock().unwrap(), "no_proxy exception");

  // 7. HTTPS origin over CONNECT tunnel: proxy gets credentials on CONNECT, TLS origin never does.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  {
    use agnostic_net::TcpListener as _;
    use fulmar_http::TlsClient;
    use fulmar_net::{Acceptor, AcceptorOptions, TlsServer};
    use fulmar_tls::{
      SystemClock,
      rustls::{
        ClientConfig, RootCertStore, ServerConfig, crypto::Identity, pki_types::PrivateKeyDer,
      },
    };
    use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    let provider = fulmar_tls::default_provider();

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    let client_cfg =
      ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    let identity = Identity::from_cert_chain(vec![cert_der]).unwrap();
    let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(Arc::new(identity), key_der)
      .unwrap();
    let acceptor = Acceptor::<TokioNet>::new(
      AcceptorOptions::new()
        .with_tls(TlsServer::from_config(server_cfg, &[fulmar_http::Version::Http11]).unwrap()),
    )
    .unwrap();

    let tls_origin_bytes: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let tls_listener = <TokioNet as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_log = Arc::clone(&tls_origin_bytes);
    let tls_origin_task = tokio::spawn(async move {
      let (tcp, _) = tls_listener.accept().await.unwrap();
      let mut stream = acceptor.accept(tcp).await.unwrap();
      let mut req_buf = Vec::new();
      let mut tmp = [0u8; 1024];
      while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        req_buf.extend_from_slice(&tmp[..n]);
      }
      tls_log.lock().unwrap().extend_from_slice(&req_buf);
      stream
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\ntls")
        .await
        .unwrap();
      stream.flush().await.unwrap();
      let _ = stream.close().await;
    });

    let tls_client = ClientHandle::new(
      ClientOptions::new().with_dial(
        DialOptions::new()
          .with_proxy(proxy_opts.clone())
          .with_tls(TlsClient::from_config(Arc::new(client_cfg))),
      ),
    )
    .unwrap();
    let resp = tls_client
      .send_request(Request::get(&format!("https://localhost:{}/secret", tls_addr.port())).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(64).await.unwrap();
    assert_eq!(body, b"tls");
    tls_origin_task.await.unwrap();
    assert_origin_saw_no_secret(&tls_origin_bytes.lock().unwrap(), "https tunnel");
  }

  // 8. Check every captured tracing event contains no secret.
  let trace_events = subscriber.snapshot();
  if cfg!(feature = "tracing") {
    assert!(
      !trace_events.is_empty(),
      "expected tracing subscriber to observe events when tracing feature is enabled"
    );
  }
  for line in &trace_events {
    assert!(
      !contains_secret_text(line),
      "tracing event leaked secret: {line}"
    );
  }

  proxy_task.abort();
  origin_task.abort();
}

#[tokio::test]
async fn forwarded_connections_are_pooled() {
  // Either test can register the shared dial callsite first. Enable it on both threads
  // while keeping the recordings independent.
  let _trace_guard = tracing::subscriber::set_default(RecordingSubscriber::new());

  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = listener.local_addr().unwrap();

  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_srv = Arc::clone(&accepts);

  let proxy_task = tokio::spawn(async move {
    // Connection 1: serves /one and /two on the same keep-alive socket, then drops on /three
    // without replying so the client observes a stale pooled connection and retries.
    let (mut sock1, _) = listener.accept().await.unwrap();
    accepts_srv.fetch_add(1, Ordering::SeqCst);

    let (head1, _) = read_head(&mut sock1).await.unwrap();
    let h1 = String::from_utf8_lossy(&head1);
    assert!(h1.starts_with("GET http://origin.example:8080/one HTTP/1.1\r\n"));
    assert!(h1.contains("proxy-authorization: Basic dXNlcjpwYXNz\r\n"));
    sock1
      .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\none")
      .await
      .unwrap();

    let (head2, _) = read_head(&mut sock1).await.unwrap();
    let h2 = String::from_utf8_lossy(&head2);
    assert!(h2.starts_with("GET http://origin.example:8080/two HTTP/1.1\r\n"));
    assert!(h2.contains("proxy-authorization: Basic dXNlcjpwYXNz\r\n"));
    sock1
      .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\ntwo")
      .await
      .unwrap();

    // Third request arrives on the reused socket; close silently without answering (stale peer).
    let (head3_stale, _) = read_head(&mut sock1).await.unwrap();
    let h3s = String::from_utf8_lossy(&head3_stale);
    assert!(h3s.starts_with("GET http://origin.example:8080/three HTTP/1.1\r\n"));
    drop(sock1);

    // Connection 2: serves the automatic retry of /three.
    let (mut sock2, _) = listener.accept().await.unwrap();
    accepts_srv.fetch_add(1, Ordering::SeqCst);
    let (head3_retry, _) = read_head(&mut sock2).await.unwrap();
    let h3r = String::from_utf8_lossy(&head3_retry);
    assert!(h3r.starts_with("GET http://origin.example:8080/three HTTP/1.1\r\n"));
    assert!(h3r.contains("proxy-authorization: Basic dXNlcjpwYXNz\r\n"));
    sock2
      .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nthree")
      .await
      .unwrap();
  });

  let client = ClientHandle::new(
    ClientOptions::new().with_dial(
      DialOptions::new()
        .with_proxy(ProxyOptions::new(&format!("http://user:pass@{proxy_addr}")).unwrap()),
    ),
  )
  .unwrap();

  // Request 1 opens connection 1 and parks it.
  let r1 = client
    .send_request(Request::get("http://origin.example:8080/one").unwrap())
    .await
    .unwrap();
  assert_eq!(r1.status(), StatusCode::OK);
  assert_eq!(r1.into_body().collect(64).await.unwrap(), b"one");
  assert_eq!(accepts.load(Ordering::SeqCst), 1);

  // Request 2 reuses the exact same connection.
  let r2 = client
    .send_request(Request::get("http://origin.example:8080/two").unwrap())
    .await
    .unwrap();
  assert_eq!(r2.status(), StatusCode::OK);
  assert_eq!(r2.into_body().collect(64).await.unwrap(), b"two");
  assert_eq!(accepts.load(Ordering::SeqCst), 1);

  // Request 3 hits the stale connection, retries automatically on a fresh one, and succeeds.
  let r3 = client
    .send_request(Request::get("http://origin.example:8080/three").unwrap())
    .await
    .unwrap();
  assert_eq!(r3.status(), StatusCode::OK);
  assert_eq!(r3.into_body().collect(64).await.unwrap(), b"three");
  assert_eq!(accepts.load(Ordering::SeqCst), 2);

  // Also ensure a non-idempotent POST that fails with an error is not retried silently.
  proxy_task.await.unwrap();
  let err = client
    .send_request(Request::post("http://origin.example:8080/four").unwrap())
    .await
    .unwrap_err();
  assert!(matches!(
    err.error().kind(),
    ErrorKind::Closed | ErrorKind::Connect | ErrorKind::Io
  ));
  assert!(matches!(
    err.error().retry_class(),
    RetryClass::Unprocessed | RetryClass::IdleClosed | RetryClass::Unknown
  ));
}
