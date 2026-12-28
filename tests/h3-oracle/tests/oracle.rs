//! Interoperability tests driving `fulmar-h3`'s client against an independent `h3` + `quinn`
//! HTTP/3 server over real loopback UDP sockets.

use bytes::Buf;
use core::{
  task::{Context, Poll},
  time::Duration,
};
use fulmar_h3::{
  ClientOptions, Limits,
  engine::ClientConfig,
  tokio::{Connecting, H3},
};
use fulmar_net::{ClientPool, DialOptions, Lease, Resolve, TlsClient};
use fulmar_proto::{
  Body, BodyLength, BodySource, Bytes, Error, Fields, Method, Origin, Request, RetryClass,
  StatusCode, Timeouts, Version,
  pool::{PoolLimits, Want},
};
use fulmar_tls::rustls::{
  ClientConfig as Rustls24ClientConfig, RootCertStore as RootCertStore24, crypto::kx::NamedGroup,
  enums::ApplicationProtocol, pki_types::CertificateDer as CertDer24,
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  collections::VecDeque,
  net::{Ipv4Addr, SocketAddr},
  sync::Arc,
};

struct VecSource {
  chunks: VecDeque<Bytes>,
  trailers: Option<Fields>,
  length: BodyLength,
}

impl VecSource {
  fn new(chunks: Vec<Bytes>, trailers: Option<Fields>, exact: bool) -> Self {
    let total: u64 = chunks.iter().map(|c| c.len() as u64).sum();
    Self {
      chunks: chunks.into_iter().collect(),
      trailers,
      length: if exact {
        BodyLength::Exact(total)
      } else {
        BodyLength::Unknown
      },
    }
  }
}

impl BodySource for VecSource {
  fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    match self.chunks.pop_front() {
      Some(chunk) => {
        if let BodyLength::Exact(rem) = self.length {
          self.length = BodyLength::Exact(rem.saturating_sub(chunk.len() as u64));
        }
        Poll::Ready(Some(Ok(chunk)))
      }
      None => Poll::Ready(None),
    }
  }

  fn length(&self) -> BodyLength {
    self.length
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }
}

fn make_certs() -> (Arc<Rustls24ClientConfig>, quinn::ServerConfig) {
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

  let mut leaf_params = CertificateParams::new(["localhost".to_owned()]).unwrap();
  leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let leaf_cert = leaf_params.signed_by(&leaf_key, &ca).unwrap();

  // Client TLS (rustls 0.24 via fulmar-tls).
  let mut roots = RootCertStore24::empty();
  roots
    .add(CertDer24::from(ca.der().as_ref().to_vec()))
    .unwrap();
  let mut provider = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER.clone();
  provider
    .kx_groups
    .to_mut()
    .retain(|g| g.name() == NamedGroup::X25519);
  let mut client_tls = Rustls24ClientConfig::builder(Arc::new(provider))
    .with_root_certificates(Arc::new(roots))
    .with_no_client_auth()
    .unwrap();
  client_tls.alpn_protocols = vec![ApplicationProtocol::Http3];

  // Server TLS (rustls 0.23 via quinn).
  let cert_chain = vec![quinn::rustls::pki_types::CertificateDer::from(
    leaf_cert.der().as_ref().to_vec(),
  )];
  let key_der = quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
  let mut server_tls = quinn::rustls::ServerConfig::builder_with_provider(Arc::new(
    quinn::rustls::crypto::aws_lc_rs::default_provider(),
  ))
  .with_protocol_versions(&[&quinn::rustls::version::TLS13])
  .unwrap()
  .with_no_client_auth()
  .with_single_cert(cert_chain, key_der)
  .unwrap();
  server_tls.alpn_protocols = vec![b"h3".to_vec()];
  let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
  let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
  let mut transport = quinn::TransportConfig::default();
  transport.max_concurrent_bidi_streams(100u32.into());
  server_cfg.transport_config(Arc::new(transport));

  (Arc::new(client_tls), server_cfg)
}

async fn handle_h3_stream(
  req: http::Request<()>,
  mut stream: h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>,
) {
  let path = req.uri().path().to_owned();
  let method = req.method().clone();

  if method == http::Method::HEAD {
    let resp = http::Response::builder()
      .status(http::StatusCode::OK)
      .header("content-length", "12345")
      .body(())
      .unwrap();
    stream.send_response(resp).await.unwrap();
    stream.finish().await.unwrap();
    return;
  }

  if let Some(rest) = path.strip_prefix("/ans/") {
    let mut parts = rest.split('/');
    let size: usize = parts.next().unwrap().parse().unwrap();
    let with_cl = parts.next().unwrap() == "cl";
    let with_tr = parts.next().unwrap() == "tr";

    let mut builder = http::Response::builder().status(http::StatusCode::OK);
    if with_cl {
      builder = builder.header("content-length", size.to_string());
    }
    let resp = builder.body(()).unwrap();
    stream.send_response(resp).await.unwrap();

    if size > 0 {
      let payload: Vec<u8> = (0..size).map(|i| ((i * 29 + 13) % 251) as u8).collect();
      for piece in payload.chunks(32 * 1024) {
        stream
          .send_data(bytes::Bytes::copy_from_slice(piece))
          .await
          .unwrap();
      }
    }
    if with_tr {
      let mut tr = http::HeaderMap::new();
      tr.insert(
        "x-oracle-trailer",
        http::HeaderValue::from_str(&format!("len-{size}")).unwrap(),
      );
      stream.send_trailers(tr).await.unwrap();
    }
    stream.finish().await.unwrap();
    return;
  }

  if path.starts_with("/echo") {
    let with_tr = path.contains("tr");
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
      while chunk.has_remaining() {
        let s = chunk.chunk();
        body.extend_from_slice(s);
        let n = s.len();
        chunk.advance(n);
      }
    }
    let req_tr = stream.recv_trailers().await.unwrap();

    let mut builder = http::Response::builder().status(http::StatusCode::OK);
    if !with_tr {
      builder = builder.header("content-length", body.len().to_string());
    }
    if let Some(ref tr) = req_tr
      && let Some(val) = tr.get("x-req-tr")
    {
      builder = builder.header("x-saw-req-tr", val.clone());
    }
    let resp = builder.body(()).unwrap();
    stream.send_response(resp).await.unwrap();
    for piece in body.chunks(32 * 1024) {
      stream
        .send_data(bytes::Bytes::copy_from_slice(piece))
        .await
        .unwrap();
    }
    if with_tr {
      let mut tr = http::HeaderMap::new();
      tr.insert("x-echo-trailer", http::HeaderValue::from_static("oracle"));
      stream.send_trailers(tr).await.unwrap();
    }
    stream.finish().await.unwrap();
  }
}

#[tokio::test]
async fn exchanges_of_every_shape() {
  let (client_tls, server_cfg) = make_certs();
  let endpoint =
    quinn::Endpoint::server(server_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let server_addr = endpoint.local_addr().unwrap();

  let server_task = tokio::spawn({
    let ep = endpoint.clone();
    async move {
      while let Some(incoming) = ep.accept().await {
        let conn = match incoming.await {
          Ok(c) => c,
          Err(_) => continue,
        };
        tokio::spawn(async move {
          let mut h3_conn: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
            match h3::server::builder()
              .build(h3_quinn::Connection::new(conn))
              .await
            {
              Ok(c) => c,
              Err(_) => return,
            };
          while let Ok(Some(resolver)) = h3_conn.accept().await {
            tokio::spawn(async move {
              if let Ok((req, stream)) = resolver.resolve_request().await {
                handle_h3_stream(req, stream).await;
              }
            });
          }
        });
      }
    }
  });

  let c_cfg = ClientConfig::new(
    ClientOptions::new(client_tls)
      .with_limits(Limits::client())
      .with_timeouts(Timeouts::client()),
  )
  .unwrap();
  let (conn, driver) = tokio::time::timeout(
    Duration::from_secs(10),
    Connecting::new(server_addr, "localhost", c_cfg),
  )
  .await
  .expect("connect timeout")
  .expect("connect failed");
  let driver_task = tokio::spawn(driver);

  // 1. HEAD
  {
    let req = Request::new(Method::HEAD, "https://localhost/head").unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(10), conn.send_request(req))
      .await
      .unwrap()
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let data = resp.into_body().collect(64).await.unwrap();
    assert!(data.is_empty());
  }

  // 2. GET with answers: 0, 400 B, 16 KiB, 16 KiB + 1, 5 MB, with and without content-length & trailers.
  let sizes = [0usize, 400, 16 * 1024, 16 * 1024 + 1, 5 * 1024 * 1024];
  for &size in &sizes {
    for (with_cl, with_tr) in [(true, false), (false, true)] {
      let uri = format!(
        "https://localhost/ans/{size}/{}/{}",
        if with_cl { "cl" } else { "nocl" },
        if with_tr { "tr" } else { "notr" }
      );
      let resp = tokio::time::timeout(
        Duration::from_secs(30),
        conn.send_request(Request::get(&uri).unwrap()),
      )
      .await
      .unwrap()
      .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let mut body = resp.into_body();
      let mut got = Vec::with_capacity(size);
      while let Some(chunk) = tokio::time::timeout(Duration::from_secs(30), body.data())
        .await
        .unwrap()
      {
        got.extend_from_slice(&chunk.unwrap());
      }
      assert_eq!(got.len(), size);
      let expected: Vec<u8> = (0..size).map(|i| ((i * 29 + 13) % 251) as u8).collect();
      assert_eq!(got, expected);
      let trailers = body.trailers();
      if with_tr {
        assert_eq!(
          trailers.unwrap().get("x-oracle-trailer"),
          Some(format!("len-{size}").as_bytes())
        );
      } else {
        assert!(trailers.is_none());
      }
    }
  }

  // 3. POST with empty, known, channel, and BodySource (with trailers).
  {
    let resp = conn
      .send_request(Request::post("https://localhost/echo/empty").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"");
  }
  {
    let payload = vec![0x5Au8; 24_000];
    let mut tr = Fields::new();
    tr.append("x-req-tr", "known-v1").unwrap();
    let req = Request::post("https://localhost/echo/known-tr")
      .unwrap()
      .with_body(Body::full_with_trailers(payload.clone(), tr));
    let resp = conn.send_request(req).await.unwrap();
    assert_eq!(
      resp.fields().get("x-saw-req-tr"),
      Some(b"known-v1".as_slice())
    );
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(c) = body.data().await {
      got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(got, payload);
    assert_eq!(
      body.trailers().unwrap().get("x-echo-trailer"),
      Some(b"oracle".as_slice())
    );
  }
  {
    let (mut tx, body) = Body::channel(32 * 1024);
    let req = Request::post("https://localhost/echo/channel")
      .unwrap()
      .with_body(body);
    let sender = tokio::spawn(async move {
      let mut sent = Vec::new();
      for i in 0u8..16 {
        let chunk = vec![i.wrapping_mul(13); 16 * 1024];
        sent.extend_from_slice(&chunk);
        tx.send(Bytes::from(chunk)).await.unwrap();
      }
      let mut tr = Fields::new();
      tr.append("x-req-tr", "ch-v1").unwrap();
      tx.finish(Some(tr));
      sent
    });
    let resp = conn.send_request(req).await.unwrap();
    assert_eq!(resp.fields().get("x-saw-req-tr"), Some(b"ch-v1".as_slice()));
    let got = resp.into_body().collect(512 * 1024).await.unwrap();
    let sent = sender.await.unwrap();
    assert_eq!(got, sent);
  }
  {
    let chunks: Vec<Bytes> = (0u8..8)
      .map(|i| Bytes::from(vec![i + 7; 16 * 1024]))
      .collect();
    let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
    let mut tr = Fields::new();
    tr.append("x-req-tr", "src-v1").unwrap();
    let req = Request::post("https://localhost/echo/source")
      .unwrap()
      .with_body(Body::from_source(Box::new(VecSource::new(
        chunks,
        Some(tr),
        false,
      ))));
    let resp = conn.send_request(req).await.unwrap();
    assert_eq!(
      resp.fields().get("x-saw-req-tr"),
      Some(b"src-v1".as_slice())
    );
    let got = resp.into_body().collect(512 * 1024).await.unwrap();
    assert_eq!(got, expected);
  }

  drop(conn);
  let drv_res = tokio::time::timeout(Duration::from_secs(10), driver_task)
    .await
    .unwrap()
    .unwrap();
  assert!(
    drv_res.is_ok(),
    "client driver must end cleanly: {drv_res:?}"
  );

  endpoint.close(0u32.into(), b"done");
  server_task.abort();
}

#[tokio::test]
async fn pooled() {
  struct StaticResolver(SocketAddr);
  impl Resolve for StaticResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
    {
      let addr = self.0;
      Box::pin(std::future::ready(Ok(vec![addr])))
    }
  }

  let (client_tls, server_cfg) = make_certs();
  let endpoint =
    quinn::Endpoint::server(server_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let server_addr = endpoint.local_addr().unwrap();

  let goaway_conn = Arc::new(tokio::sync::Notify::new());
  let goaway_bg = Arc::clone(&goaway_conn);
  let conn_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let conn_count_bg = Arc::clone(&conn_count);

  let server_task = tokio::spawn({
    let ep = endpoint.clone();
    async move {
      while let Some(incoming) = ep.accept().await {
        let conn = match incoming.await {
          Ok(c) => c,
          Err(_) => continue,
        };
        let conn_idx = conn_count_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let notify = Arc::clone(&goaway_bg);
        tokio::spawn(async move {
          let mut h3_conn: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
            match h3::server::builder()
              .build(h3_quinn::Connection::new(conn))
              .await
            {
              Ok(c) => c,
              Err(_) => return,
            };
          let mut shutdown_sent = false;
          loop {
            tokio::select! {
              _ = notify.notified(), if conn_idx == 0 && !shutdown_sent => {
                shutdown_sent = true;
                let _ = h3_conn.shutdown(0).await;
              }
              accepted = h3_conn.accept() => {
                match accepted {
                  Ok(Some(resolver)) => {
                    tokio::spawn(async move {
                      if let Ok((req, stream)) = resolver.resolve_request().await {
                        handle_h3_stream(req, stream).await;
                      }
                    });
                  }
                  _ => break,
                }
              }
            }
          }
        });
      }
    }
  });

  let dial = DialOptions::new()
    .with_tls(TlsClient::from_config(client_tls))
    .with_peer_certificates(true)
    .with_resolver(Arc::new(StaticResolver(server_addr)));
  let h3 = H3::new(dial, ClientOptions::default()).unwrap();
  let pool = ClientPool::<agnostic_lite::tokio::TokioRuntime, H3>::new(
    h3,
    PoolLimits::default(),
    &Timeouts::client(),
  );
  let origin = Origin::parse(&format!("https://localhost:{}", server_addr.port())).unwrap();

  // 100 concurrent requests + 1 MiB upload and download over the pooled connection.
  let mut tasks = Vec::with_capacity(100);
  for idx in 0..100usize {
    let pool = pool.clone();
    let origin = origin.clone();
    tasks.push(tokio::spawn(async move {
      let Lease::Shared { connection, .. } =
        pool.checkout(&origin, Want::new()).await.expect("checkout");
      assert_eq!(connection.info().version(), Some(Version::H3));
      assert!(connection.info().tls().is_some());
      let uri = format!(
        "https://localhost:{}/ans/400/cl/notr?i={idx}",
        origin.port()
      );
      let resp = connection
        .send_request(Request::get(&uri).unwrap())
        .await
        .expect("pooled request");
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(4096).await.unwrap();
      assert_eq!(body.len(), 400);
    }));
  }
  for t in tasks {
    t.await.unwrap();
  }
  assert_eq!(conn_count.load(std::sync::atomic::Ordering::SeqCst), 1);

  // 1 MiB upload and download.
  {
    let Lease::Shared { connection, .. } = pool
      .checkout(&origin, Want::new())
      .await
      .expect("checkout 1MB");
    let payload: Vec<u8> = (0..(1024 * 1024))
      .map(|i| ((i * 17 + 5) % 251) as u8)
      .collect();
    let req = Request::post(&format!("https://localhost:{}/echo", origin.port()))
      .unwrap()
      .with_body(Body::from(payload.clone()));
    let resp = tokio::time::timeout(Duration::from_secs(30), connection.send_request(req))
      .await
      .unwrap()
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let got = tokio::time::timeout(
      Duration::from_secs(30),
      resp.into_body().collect(2 * 1024 * 1024),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(got, payload);
  }

  // Trigger h3 server GOAWAY on connection 0 and verify subsequent checkouts dial connection 1.
  goaway_conn.notify_one();
  let mut saw_second_conn = false;
  for attempt in 0..30usize {
    tokio::time::sleep(Duration::from_millis(20)).await;
    let Lease::Shared { connection, .. } = pool
      .checkout(&origin, Want::new())
      .await
      .expect("checkout after goaway");
    let uri = format!(
      "https://localhost:{}/ans/64/cl/notr?a={attempt}",
      origin.port()
    );
    match connection.send_request(Request::get(&uri).unwrap()).await {
      Ok(resp) => {
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect(1024).await.unwrap();
        assert_eq!(body.len(), 64);
        if conn_count.load(std::sync::atomic::Ordering::SeqCst) >= 2 {
          saw_second_conn = true;
          break;
        }
      }
      Err(send_err) => {
        assert_eq!(send_err.error().retry_class(), RetryClass::Unprocessed);
      }
    }
  }
  assert!(
    saw_second_conn,
    "pool must dial a second connection after h3 server GOAWAY"
  );

  drop(pool);
  endpoint.close(0u32.into(), b"done");
  server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thousand_exchanges() {
  use fulmar_h3::{Exchange, ServerEndpoint, ServerOptions, tokio::TokioUdp};
  use fulmar_proto::Response;
  use fulmar_tls::rustls::{
    ServerConfig as Rustls24ServerConfig, crypto::Identity, pki_types::PrivateKeyDer as KeyDer24,
  };

  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

  let mut leaf_params = CertificateParams::new(["localhost".to_owned()]).unwrap();
  leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let leaf_cert = leaf_params.signed_by(&leaf_key, &ca).unwrap();

  // Server TLS (rustls 0.24 via fulmar-tls).
  let mut provider = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER.clone();
  provider
    .kx_groups
    .to_mut()
    .retain(|g| g.name() == NamedGroup::X25519);
  let identity = Arc::new(
    Identity::from_cert_chain(vec![CertDer24::from(leaf_cert.der().as_ref().to_vec())]).unwrap(),
  );
  let mut server_tls = Rustls24ServerConfig::builder(Arc::new(provider))
    .with_no_client_auth()
    .with_single_cert(identity, KeyDer24::Pkcs8(leaf_key.serialize_der().into()))
    .unwrap();
  server_tls.alpn_protocols = vec![ApplicationProtocol::Http3];

  // Client TLS (rustls 0.23 via quinn).
  let mut roots = quinn::rustls::RootCertStore::empty();
  roots
    .add(quinn::rustls::pki_types::CertificateDer::from(
      ca.der().as_ref().to_vec(),
    ))
    .unwrap();
  let mut client_tls = quinn::rustls::ClientConfig::builder_with_provider(Arc::new(
    quinn::rustls::crypto::aws_lc_rs::default_provider(),
  ))
  .with_protocol_versions(&[&quinn::rustls::version::TLS13])
  .unwrap()
  .with_root_certificates(roots)
  .with_no_client_auth();
  client_tls.alpn_protocols = vec![b"h3".to_vec()];
  let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
  let mut quinn_ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  quinn_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

  async fn handle(exchange: Exchange) {
    let (req, responder) = exchange.into_parts();
    let method = req.head().method().clone();
    let path = req.head().path().to_owned();
    if method == Method::HEAD {
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body(Bytes::from(vec![b'h'; 400])))
        .await;
      return;
    }
    if path == "/204" {
      let _ = responder
        .respond(Response::new(StatusCode::NO_CONTENT))
        .await;
      return;
    }
    if path == "/304" {
      let _ = responder
        .respond(Response::new(StatusCode::NOT_MODIFIED))
        .await;
      return;
    }
    let mut body = req.into_body();
    let mut got = Vec::new();
    while let Some(c) = body.data().await {
      let Ok(chunk) = c else { return };
      got.extend_from_slice(&chunk);
    }
    let req_tr = body.trailers();
    match path.as_str() {
      "/known" => {
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body(Bytes::from(vec![b'k'; 400])))
          .await;
      }
      "/channel" => {
        let (mut tx, body) = Body::channel(16 * 1024);
        tokio::spawn(async move {
          for p in got.chunks(4096) {
            if tx.send(Bytes::copy_from_slice(p)).await.is_err() {
              return;
            }
          }
          let mut tr = Fields::new();
          let _ = tr.append("x-ch", "yes");
          tx.finish(Some(tr));
        });
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body(body))
          .await;
      }
      "/source" => {
        let chunks: Vec<Bytes> = got.chunks(4096).map(Bytes::copy_from_slice).collect();
        let mut tr = Fields::new();
        let _ = tr.append("x-src", "yes");
        let src = VecSource::new(chunks, Some(tr), false);
        let _ = responder
          .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
          .await;
      }
      _ => {
        let mut head = Response::new(StatusCode::OK).map_body(|_| ());
        if let Some(tr) = req_tr
          && let Some(val) = tr.get("x-req")
        {
          let _ = head.head_mut().fields_mut().append("x-saw", val);
        }
        let Ok(mut w) = responder.start(head, BodyLength::Unknown).await else {
          return;
        };
        for p in got.chunks(8192) {
          if w.send(Bytes::copy_from_slice(p)).await.is_err() {
            return;
          }
        }
        let mut tr = Fields::new();
        let _ = tr.append("x-wr", "ok");
        let _ = w.finish(Some(&tr)).await;
      }
    }
  }

  let std_sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
  let (mut server_ep, drivers) = ServerEndpoint::new::<TokioUdp>(
    vec![std_sock],
    ServerOptions::new(Arc::new(server_tls))
      .with_limits(Limits::server().with_max_request_streams(100)),
  )
  .unwrap();
  let server_addr = server_ep.local_addr();
  let server_handle = server_ep.handle();
  let drv_tasks: Vec<_> = drivers.into_iter().map(tokio::spawn).collect();

  let accept_task = tokio::spawn(async move {
    let mut conn_idx = 0usize;
    while let Some(mut conn) = server_ep.accept().await {
      let in_place = conn_idx % 2 == 1;
      conn_idx += 1;
      tokio::spawn(async move {
        while let Ok(Some(ex)) = conn.next_request().await {
          if in_place {
            handle(ex).await;
          } else {
            tokio::spawn(handle(ex));
          }
        }
      });
    }
  });

  // Two connections: conn 0 spawns handlers (500 concurrent), conn 1 awaits in place (500).
  for conn_round in 0..2 {
    let qconn = tokio::time::timeout(
      Duration::from_secs(10),
      quinn_ep.connect(server_addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut h3_drv, send_req) = h3::client::new(h3_quinn::Connection::new(qconn))
      .await
      .unwrap();
    let h3_drv_task = tokio::spawn(async move {
      let _ = std::future::poll_fn(|cx| h3_drv.poll_close(cx)).await;
    });

    let mut tasks = Vec::new();
    for i in 0..500usize {
      let mut sr = send_req.clone();
      let fut = async move {
        match i % 7 {
          0 => {
            let req = http::Request::builder()
              .method(http::Method::HEAD)
              .uri("https://localhost/head")
              .body(())
              .unwrap();
            let mut s = sr.send_request(req).await.unwrap();
            s.finish().await.unwrap();
            let resp = s.recv_response().await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            assert!(s.recv_data().await.unwrap().is_none());
          }
          1 => {
            let req = http::Request::builder()
              .uri("https://localhost/204")
              .body(())
              .unwrap();
            let mut s = sr.send_request(req).await.unwrap();
            s.finish().await.unwrap();
            let resp = s.recv_response().await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::NO_CONTENT);
            assert!(s.recv_data().await.unwrap().is_none());
          }
          2 => {
            let req = http::Request::builder()
              .uri("https://localhost/304")
              .body(())
              .unwrap();
            let mut s = sr.send_request(req).await.unwrap();
            s.finish().await.unwrap();
            let resp = s.recv_response().await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::NOT_MODIFIED);
            assert!(s.recv_data().await.unwrap().is_none());
          }
          3 => {
            let req = http::Request::builder()
              .uri("https://localhost/known")
              .body(())
              .unwrap();
            let mut s = sr.send_request(req).await.unwrap();
            s.finish().await.unwrap();
            let resp = s.recv_response().await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            let mut got = Vec::new();
            while let Some(mut c) = s.recv_data().await.unwrap() {
              while c.has_remaining() {
                let b = c.chunk();
                got.extend_from_slice(b);
                let n = b.len();
                c.advance(n);
              }
            }
            assert_eq!(got.len(), 400);
          }
          4 => {
            let payload = vec![(i % 251) as u8; 5000];
            let req = http::Request::builder()
              .method(http::Method::POST)
              .uri("https://localhost/channel")
              .body(())
              .unwrap();
            let mut s = sr.send_request(req).await.unwrap();
            s.send_data(bytes::Bytes::from(payload.clone()))
              .await
              .unwrap();
            s.finish().await.unwrap();
            let resp = s.recv_response().await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            let mut got = Vec::new();
            while let Some(mut c) = s.recv_data().await.unwrap() {
              while c.has_remaining() {
                let b = c.chunk();
                got.extend_from_slice(b);
                let n = b.len();
                c.advance(n);
              }
            }
            assert_eq!(got, payload);
            assert_eq!(
              s.recv_trailers().await.unwrap().unwrap().get("x-ch"),
              Some(&http::HeaderValue::from_static("yes"))
            );
          }
          5 => {
            let payload = vec![((i * 3) % 251) as u8; 5000];
            let req = http::Request::builder()
              .method(http::Method::POST)
              .uri("https://localhost/source")
              .body(())
              .unwrap();
            let mut s = sr.send_request(req).await.unwrap();
            s.send_data(bytes::Bytes::from(payload.clone()))
              .await
              .unwrap();
            s.finish().await.unwrap();
            let resp = s.recv_response().await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            let mut got = Vec::new();
            while let Some(mut c) = s.recv_data().await.unwrap() {
              while c.has_remaining() {
                let b = c.chunk();
                got.extend_from_slice(b);
                let n = b.len();
                c.advance(n);
              }
            }
            assert_eq!(got, payload);
            assert_eq!(
              s.recv_trailers().await.unwrap().unwrap().get("x-src"),
              Some(&http::HeaderValue::from_static("yes"))
            );
          }
          _ => {
            let payload = vec![((i * 5) % 251) as u8; 8000];
            let req = http::Request::builder()
              .method(http::Method::POST)
              .uri("https://localhost/writer")
              .body(())
              .unwrap();
            let mut s = sr.send_request(req).await.unwrap();
            s.send_data(bytes::Bytes::from(payload.clone()))
              .await
              .unwrap();
            let mut rtr = http::HeaderMap::new();
            rtr.insert(
              "x-req",
              http::HeaderValue::from_str(&format!("v{i}")).unwrap(),
            );
            s.send_trailers(rtr).await.unwrap();
            s.finish().await.unwrap();
            let resp = s.recv_response().await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            assert_eq!(
              resp.headers().get("x-saw"),
              Some(&http::HeaderValue::from_str(&format!("v{i}")).unwrap())
            );
            let mut got = Vec::new();
            while let Some(mut c) = s.recv_data().await.unwrap() {
              while c.has_remaining() {
                let b = c.chunk();
                got.extend_from_slice(b);
                let n = b.len();
                c.advance(n);
              }
            }
            assert_eq!(got, payload);
            assert_eq!(
              s.recv_trailers().await.unwrap().unwrap().get("x-wr"),
              Some(&http::HeaderValue::from_static("ok"))
            );
          }
        }
      };
      if conn_round == 0 {
        tasks.push(tokio::spawn(fut));
      } else {
        fut.await;
      }
    }
    for t in tasks {
      t.await.unwrap();
    }
    drop(send_req);
    h3_drv_task.abort();
  }

  quinn_ep.close(0u32.into(), b"done");
  let left = tokio::time::timeout(
    Duration::from_secs(10),
    server_handle.shutdown(Some(Duration::from_secs(5))),
  )
  .await
  .unwrap();
  let _ = left;
  accept_task.await.unwrap();
  for t in drv_tasks {
    t.await.unwrap();
  }
}
