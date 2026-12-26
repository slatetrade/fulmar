//! Interoperability tests against external HTTP/1.1 servers (`nginx` and `node`).
//!
//! Every test is `#[ignore]`d and runs in `.github/workflows/http-interop.yml`.

#![cfg(all(
  any(feature = "tokio", feature = "blocking"),
  feature = "decompress",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

#[cfg(all(feature = "tokio", feature = "h2"))]
use fulmar_http::Version;
#[cfg(feature = "blocking")]
use fulmar_http::blocking::Client as BlockingClient;
#[cfg(feature = "tokio")]
use fulmar_http::tokio::ClientHandle;
use fulmar_http::{ClientOptions, DialOptions, Request, StatusCode, TlsClient, TlsVersion};
use fulmar_tls::{
  SystemClock,
  rustls::{ClientConfig, RootCertStore, crypto::CryptoProvider, pki_types::CertificateDer},
};
#[cfg(feature = "blocking")]
use std::io::Read as _;
use std::{fs, io::Write as _, sync::Arc};

/// Decodes PEM-encoded X.509 certificates (`-----BEGIN CERTIFICATE-----`) into DER without
/// depending on optional PEM features of `rustls-pki-types`.
fn parse_pem_certs(pem: &str) -> Vec<CertificateDer<'static>> {
  const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
  const END: &str = "-----END CERTIFICATE-----";

  let mut certs = Vec::new();
  let mut rest = pem;
  while let Some(start) = rest.find(BEGIN) {
    let after_begin = &rest[start + BEGIN.len()..];
    let Some(end) = after_begin.find(END) else {
      break;
    };
    let b64 = &after_begin[..end];
    certs.push(CertificateDer::from(decode_base64(b64)));
    rest = &after_begin[end + END.len()..];
  }
  assert!(!certs.is_empty(), "no PEM certificates found");
  certs
}

fn decode_base64(input: &str) -> Vec<u8> {
  let mut out = Vec::with_capacity(input.len() * 3 / 4);
  let mut buf: u32 = 0;
  let mut bits: u32 = 0;
  for b in input.bytes() {
    let val = match b {
      b'A'..=b'Z' => b - b'A',
      b'a'..=b'z' => b - b'a' + 26,
      b'0'..=b'9' => b - b'0' + 52,
      b'+' => 62,
      b'/' => 63,
      b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
      other => panic!("unexpected base64 byte {other:#x}"),
    };
    buf = (buf << 6) | u32::from(val);
    bits += 6;
    if bits >= 8 {
      bits -= 8;
      out.push(((buf >> bits) & 0xff) as u8);
    }
  }
  out
}

fn load_interop_roots() -> RootCertStore {
  let ca_path = std::env::var("FULMAR_INTEROP_CA")
    .expect("FULMAR_INTEROP_CA must point to the generated interop CA PEM");
  let pem = fs::read_to_string(&ca_path).expect("read FULMAR_INTEROP_CA");
  let mut roots = RootCertStore::empty();
  for cert in parse_pem_certs(&pem) {
    roots.add(cert).expect("valid interop CA certificate");
  }
  roots
}

// Either or both crypto providers may be enabled, which `vec!` cannot express.
#[allow(clippy::vec_init_then_push)]
fn enabled_providers() -> Vec<CryptoProvider> {
  let mut providers = Vec::new();
  #[cfg(feature = "tls-aws-lc-rs")]
  providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
  #[cfg(feature = "tls-ring")]
  providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
  providers
}

fn expected_nginx_rows_json() -> Vec<u8> {
  let mut out = Vec::with_capacity(600_000);
  out.push(b'[');
  for i in 0..20_000usize {
    if i > 0 {
      out.extend_from_slice(b", ");
    }
    let _ = write!(out, r#"{{"i": {i}, "name": "row {i}"}}"#);
  }
  out.extend_from_slice(b"]\n");
  out
}

#[cfg(feature = "tokio")]
async fn run_nginx_suite(
  client: &ClientHandle,
  origin: &str,
  expected_tls: Option<TlsVersion>,
  #[cfg(feature = "h2")] expected_version: Option<Version>,
) {
  let expected_json = expected_nginx_rows_json();
  let mut first_large: Option<Vec<u8>> = None;

  for _round in 0..30 {
    // 1. /small
    let resp = client
      .send_request(Request::get(&format!("{origin}/small")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    if let Some(ver) = expected_tls {
      assert_eq!(resp.info().unwrap().tls().unwrap().version(), ver);
    }
    #[cfg(feature = "h2")]
    if let Some(ver) = expected_version {
      assert_eq!(resp.info().unwrap().version(), Some(ver));
    }
    let small = resp.into_body().collect(1024).await.unwrap();
    assert_eq!(small, b"hello");
    assert_one_connection(client);

    // 2. /large (1 MiB)
    let resp = client
      .send_request(Request::get(&format!("{origin}/large")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    if let Some(ver) = expected_tls {
      assert_eq!(resp.info().unwrap().tls().unwrap().version(), ver);
    }
    #[cfg(feature = "h2")]
    if let Some(ver) = expected_version {
      assert_eq!(resp.info().unwrap().version(), Some(ver));
    }
    let large = resp.into_body().collect(2 * 1024 * 1024).await.unwrap();
    assert_eq!(large.len(), 1_048_576);
    match &first_large {
      Some(prev) => assert_eq!(&large, prev),
      None => first_large = Some(large),
    }
    assert_one_connection(client);

    // 3. /rows.json (gzipped by nginx, transparently decoded by fulmar-http)
    let resp = client
      .send_request(Request::get(&format!("{origin}/rows.json")).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
      resp.fields().get("content-encoding").is_none(),
      "content-encoding must be stripped after decoding"
    );
    if let Some(ver) = expected_tls {
      assert_eq!(resp.info().unwrap().tls().unwrap().version(), ver);
    }
    #[cfg(feature = "h2")]
    if let Some(ver) = expected_version {
      assert_eq!(resp.info().unwrap().version(), Some(ver));
    }
    let json = resp.into_body().collect(2 * 1024 * 1024).await.unwrap();
    assert_eq!(json, expected_json);
    assert_one_connection(client);
  }
}

#[cfg(feature = "tokio")]
fn assert_one_connection(client: &ClientHandle) {
  let stats = client.stats();
  let total = stats.dialing() + stats.busy() + stats.idle() + stats.shared();
  assert!(
    total <= 1,
    "expected at most 1 pooled connection, stats={stats:?}"
  );
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn nginx_plain() {
  let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();
  run_nginx_suite(
    &client,
    "http://127.0.0.1:8080",
    None,
    #[cfg(feature = "h2")]
    None,
  )
  .await;
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn nginx_tls_12() {
  for provider in enabled_providers() {
    let roots = load_interop_roots();
    let config = ClientConfig::builder_with_details(Arc::new(provider), Arc::new(SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .unwrap();
    let tls = TlsClient::from_config(Arc::new(config));
    let client = ClientHandle::new(
      ClientOptions::new()
        .with_decompress(true)
        .with_dial(DialOptions::new().with_tls(tls)),
    )
    .unwrap();
    run_nginx_suite(
      &client,
      "https://127.0.0.1:8442",
      Some(TlsVersion::Tls12),
      #[cfg(feature = "h2")]
      None,
    )
    .await;
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn nginx_tls_13() {
  for provider in enabled_providers() {
    let roots = load_interop_roots();
    let config = ClientConfig::builder_with_details(Arc::new(provider), Arc::new(SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .unwrap();
    let tls = TlsClient::from_config(Arc::new(config));
    let client = ClientHandle::new(
      ClientOptions::new()
        .with_decompress(true)
        .with_dial(DialOptions::new().with_tls(tls)),
    )
    .unwrap();
    run_nginx_suite(
      &client,
      "https://127.0.0.1:8443",
      Some(TlsVersion::Tls13),
      #[cfg(feature = "h2")]
      None,
    )
    .await;
  }
}

#[cfg(all(feature = "tokio", feature = "h2"))]
#[tokio::test]
#[ignore]
async fn nginx_chooses_http2() {
  for provider in enabled_providers() {
    let roots = load_interop_roots();
    let config = ClientConfig::builder_with_details(Arc::new(provider), Arc::new(SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .unwrap();
    let tls = TlsClient::from_config(Arc::new(config));
    let client = ClientHandle::new(
      ClientOptions::new()
        .with_decompress(true)
        .with_dial(DialOptions::new().with_tls(tls)),
    )
    .unwrap();
    run_nginx_suite(&client, "https://127.0.0.1:8444", None, Some(Version::H2)).await;
  }
}

#[cfg(all(feature = "tokio", feature = "h2"))]
#[tokio::test]
#[ignore]
async fn nginx_with_prior_knowledge() {
  let client = ClientHandle::new(
    ClientOptions::new()
      .with_decompress(true)
      .with_h2_prior_knowledge(true),
  )
  .unwrap();
  run_nginx_suite(&client, "http://127.0.0.1:8081", None, Some(Version::H2)).await;
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn node_keeps_one_connection() {
  let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();
  let mut first_port: Option<Vec<u8>> = None;

  for i in 0..100usize {
    let len = (i * 70_000) / 99;
    let payload: Vec<u8> = (0..len).map(|b| ((b + i) & 0xff) as u8).collect();
    let req = Request::post("http://127.0.0.1:8090/echo")
      .unwrap()
      .with_body(payload.clone());
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let port = resp
      .fields()
      .get("x-port")
      .expect("node server returns x-port")
      .to_vec();
    match &first_port {
      Some(expected) => assert_eq!(&port, expected, "connection changed on POST {i}"),
      None => first_port = Some(port),
    }
    let echoed = resp.into_body().collect(128 * 1024).await.unwrap();
    assert_eq!(echoed, payload);
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn node_trailers() {
  let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();
  let payload = vec![b't'; 2_500];
  let req = Request::post("http://127.0.0.1:8090/trailers")
    .unwrap()
    .with_body(payload.clone());
  let resp = client.send_request(req).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);

  let mut body = resp.into_body();
  let mut received = Vec::new();
  while let Some(chunk) = body.data().await {
    received.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(received, payload);
  let trailers = body.trailers().expect("expected trailers from node server");
  assert_eq!(trailers.get("x-count"), Some(b"2500".as_slice()));
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn node_gzip() {
  let client = ClientHandle::new(ClientOptions::new().with_decompress(true)).unwrap();

  let plain_resp = client
    .send_request(Request::get("http://127.0.0.1:8090/json").unwrap())
    .await
    .unwrap();
  assert_eq!(plain_resp.status(), StatusCode::OK);
  let plain_body = plain_resp
    .into_body()
    .collect(2 * 1024 * 1024)
    .await
    .unwrap();
  assert!(!plain_body.is_empty());

  let gz_resp = client
    .send_request(Request::get("http://127.0.0.1:8090/gzip").unwrap())
    .await
    .unwrap();
  assert_eq!(gz_resp.status(), StatusCode::OK);
  assert!(gz_resp.fields().get("content-encoding").is_none());
  assert!(gz_resp.fields().get("content-length").is_none());
  let gz_body = gz_resp.into_body().collect(2 * 1024 * 1024).await.unwrap();
  assert_eq!(gz_body, plain_body);
}

#[cfg(feature = "blocking")]
fn run_blocking_nginx_suite(
  client: &BlockingClient,
  origin: &str,
  expected_tls: Option<TlsVersion>,
) {
  let expected_json = expected_nginx_rows_json();
  let mut first_large: Option<Vec<u8>> = None;

  for _round in 0..30 {
    let resp = client
      .send_request(Request::get(&format!("{origin}/small")).unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    if let Some(ver) = expected_tls {
      assert_eq!(resp.info().unwrap().tls().unwrap().version(), ver);
    }
    let small = resp.into_body().collect(1024).unwrap();
    assert_eq!(small, b"hello");
    assert_one_blocking_connection(client);

    let resp = client
      .send_request(Request::get(&format!("{origin}/large")).unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    if let Some(ver) = expected_tls {
      assert_eq!(resp.info().unwrap().tls().unwrap().version(), ver);
    }
    let large = resp.into_body().collect(2 * 1024 * 1024).unwrap();
    assert_eq!(large.len(), 1_048_576);
    match &first_large {
      Some(prev) => assert_eq!(&large, prev),
      None => first_large = Some(large),
    }
    assert_one_blocking_connection(client);

    let resp = client
      .send_request(Request::get(&format!("{origin}/rows.json")).unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
      resp.fields().get("content-encoding").is_none(),
      "content-encoding must be stripped after decoding"
    );
    if let Some(ver) = expected_tls {
      assert_eq!(resp.info().unwrap().tls().unwrap().version(), ver);
    }
    let json = resp.into_body().collect(2 * 1024 * 1024).unwrap();
    assert_eq!(json, expected_json);
    assert_one_blocking_connection(client);
  }
}

#[cfg(feature = "blocking")]
fn assert_one_blocking_connection(client: &BlockingClient) {
  let stats = client.stats();
  let total = stats.dialing() + stats.busy() + stats.idle();
  assert!(
    total <= 1,
    "expected at most 1 pooled connection, stats={stats:?}"
  );
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_nginx_plain() {
  let client = BlockingClient::new(ClientOptions::new().with_decompress(true)).unwrap();
  run_blocking_nginx_suite(&client, "http://127.0.0.1:8080", None);
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_nginx_tls_12() {
  for provider in enabled_providers() {
    let roots = load_interop_roots();
    let config = ClientConfig::builder_with_details(Arc::new(provider), Arc::new(SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .unwrap();
    let tls = TlsClient::from_config(Arc::new(config));
    let client = BlockingClient::new(
      ClientOptions::new()
        .with_decompress(true)
        .with_dial(DialOptions::new().with_tls(tls)),
    )
    .unwrap();
    run_blocking_nginx_suite(&client, "https://127.0.0.1:8442", Some(TlsVersion::Tls12));
  }
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_nginx_tls_13() {
  for provider in enabled_providers() {
    let roots = load_interop_roots();
    let config = ClientConfig::builder_with_details(Arc::new(provider), Arc::new(SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .unwrap();
    let tls = TlsClient::from_config(Arc::new(config));
    let client = BlockingClient::new(
      ClientOptions::new()
        .with_decompress(true)
        .with_dial(DialOptions::new().with_tls(tls)),
    )
    .unwrap();
    run_blocking_nginx_suite(&client, "https://127.0.0.1:8443", Some(TlsVersion::Tls13));
  }
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_node_keeps_one_connection() {
  let client = BlockingClient::new(ClientOptions::new().with_decompress(true)).unwrap();
  let mut first_port: Option<Vec<u8>> = None;

  for i in 0..100usize {
    let len = (i * 70_000) / 99;
    let payload: Vec<u8> = (0..len).map(|b| ((b + i) & 0xff) as u8).collect();
    let req = Request::post("http://127.0.0.1:8090/echo")
      .unwrap()
      .with_body(payload.clone());
    let resp = client.send_request(req).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let port = resp
      .fields()
      .get("x-port")
      .expect("node server returns x-port")
      .to_vec();
    match &first_port {
      Some(expected) => assert_eq!(&port, expected, "connection changed on POST {i}"),
      None => first_port = Some(port),
    }
    let echoed = resp.into_body().collect(128 * 1024).unwrap();
    assert_eq!(echoed, payload);
  }
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_node_trailers() {
  let client = BlockingClient::new(ClientOptions::new().with_decompress(true)).unwrap();
  let payload = vec![b't'; 2_500];
  let req = Request::post("http://127.0.0.1:8090/trailers")
    .unwrap()
    .with_body(payload.clone());
  let resp = client.send_request(req).unwrap();
  assert_eq!(resp.status(), StatusCode::OK);

  let mut body = resp.into_body();
  let mut received = Vec::new();
  body.read_to_end(&mut received).unwrap();
  assert_eq!(received, payload);
  let trailers = body.trailers().expect("expected trailers from node server");
  assert_eq!(trailers.get("x-count"), Some(b"2500".as_slice()));
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_node_gzip() {
  let client = BlockingClient::new(ClientOptions::new().with_decompress(true)).unwrap();

  let plain_resp = client
    .send_request(Request::get("http://127.0.0.1:8090/json").unwrap())
    .unwrap();
  assert_eq!(plain_resp.status(), StatusCode::OK);
  let plain_body = plain_resp.into_body().collect(2 * 1024 * 1024).unwrap();
  assert!(!plain_body.is_empty());

  let gz_resp = client
    .send_request(Request::get("http://127.0.0.1:8090/gzip").unwrap())
    .unwrap();
  assert_eq!(gz_resp.status(), StatusCode::OK);
  assert!(gz_resp.fields().get("content-encoding").is_none());
  assert!(gz_resp.fields().get("content-length").is_none());
  let gz_body = gz_resp.into_body().collect(2 * 1024 * 1024).unwrap();
  assert_eq!(gz_body, plain_body);
}
