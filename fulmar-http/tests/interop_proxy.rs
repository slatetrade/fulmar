//! Interoperability tests against external HTTP proxies (`tinyproxy` and `squid`) in front of
//! `nginx`.
//!
//! Every test is `#[ignore]`d and runs in `.github/workflows/http-interop.yml` (`h1-proxy`).

#![cfg(all(
  any(feature = "tokio", feature = "blocking"),
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

#[cfg(feature = "blocking")]
use fulmar_http::blocking::Client as BlockingClient;
#[cfg(feature = "tokio")]
use fulmar_http::tokio::ClientHandle;
use fulmar_http::{
  ClientOptions, DialOptions, ErrorKind, Origin, ProxyOptions, Request, RetryClass, StatusCode,
  TlsClient,
};
#[cfg(feature = "tokio")]
use fulmar_net::Dialer;
#[cfg(feature = "blocking")]
use fulmar_net::blocking::Dialer as BlockingDialer;
use fulmar_tls::{
  SystemClock,
  rustls::{ClientConfig, RootCertStore, crypto::CryptoProvider, pki_types::CertificateDer},
};
use std::{fs, sync::Arc};

#[cfg(feature = "tokio")]
type TokioNet = agnostic_net::tokio::Net;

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
    certs.push(CertificateDer::from(decode_base64(&after_begin[..end])));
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

#[allow(clippy::vec_init_then_push)]
fn enabled_providers() -> Vec<CryptoProvider> {
  let mut providers = Vec::new();
  #[cfg(feature = "tls-aws-lc-rs")]
  providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
  #[cfg(feature = "tls-ring")]
  providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
  providers
}

fn tls_client_for(provider: CryptoProvider) -> TlsClient {
  let roots = load_interop_roots();
  let config = ClientConfig::builder_with_details(Arc::new(provider), Arc::new(SystemClock))
    .with_root_certificates(roots)
    .with_no_client_auth()
    .unwrap();
  TlsClient::from_config(Arc::new(config))
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn tinyproxy_https() {
  for provider in enabled_providers() {
    let client = ClientHandle::new(
      ClientOptions::new().with_dial(
        DialOptions::new()
          .with_proxy(ProxyOptions::new("http://127.0.0.1:8888").unwrap())
          .with_tls(tls_client_for(provider)),
      ),
    )
    .unwrap();
    for _ in 0..20 {
      let resp = client
        .send_request(Request::get("https://127.0.0.1:8443/small").unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(1024).await.unwrap();
      assert_eq!(body, b"hello");
    }
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn tinyproxy_http() {
  let client =
    ClientHandle::new(ClientOptions::new().with_dial(
      DialOptions::new().with_proxy(ProxyOptions::new("http://127.0.0.1:8888").unwrap()),
    ))
    .unwrap();
  for _ in 0..20 {
    let resp = client
      .send_request(Request::get("http://127.0.0.1:8080/small").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(1024).await.unwrap();
    assert_eq!(body, b"hello");
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn squid_with_a_password() {
  let proxy = ProxyOptions::new("http://user:secret@127.0.0.1:3129").unwrap();

  for provider in enabled_providers() {
    let client = ClientHandle::new(
      ClientOptions::new().with_dial(
        DialOptions::new()
          .with_proxy(proxy.clone())
          .with_tls(tls_client_for(provider)),
      ),
    )
    .unwrap();
    for _ in 0..20 {
      let resp = client
        .send_request(Request::get("https://127.0.0.1:8443/small").unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(1024).await.unwrap();
      assert_eq!(body, b"hello");
    }
  }

  let http_client =
    ClientHandle::new(ClientOptions::new().with_dial(DialOptions::new().with_proxy(proxy)))
      .unwrap();
  for _ in 0..20 {
    let resp = http_client
      .send_request(Request::get("http://127.0.0.1:8080/small").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(1024).await.unwrap();
    assert_eq!(body, b"hello");
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn squid_with_a_wrong_password() {
  let proxy = ProxyOptions::new("http://user:wrong@127.0.0.1:3129").unwrap();
  let provider = enabled_providers().into_iter().next().unwrap();
  let client = ClientHandle::new(
    ClientOptions::new().with_dial(
      DialOptions::new()
        .with_proxy(proxy)
        .with_tls(tls_client_for(provider)),
    ),
  )
  .unwrap();

  // HTTPS through CONNECT -> ProxyRefused with 407 head and proxy-authenticate.
  let err = client
    .send_request(Request::get("https://127.0.0.1:8443/small").unwrap())
    .await
    .unwrap_err();
  assert_eq!(err.error().kind(), ErrorKind::ProxyRefused);
  assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
  let head = err.error().head().expect("407 ProxyRefused head");
  assert_eq!(head.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
  assert!(
    head.fields().contains("proxy-authenticate"),
    "407 head must carry proxy-authenticate"
  );

  // Plain HTTP in absolute-form -> 407 is returned as the HTTP response.
  let resp = client
    .send_request(Request::get("http://127.0.0.1:8080/small").unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
  assert!(resp.fields().contains("proxy-authenticate"));
}

#[cfg(feature = "tokio")]
#[tokio::test]
#[ignore]
async fn squid_forbids_a_port() {
  let proxy = ProxyOptions::new("http://user:secret@127.0.0.1:3129").unwrap();
  let dialer = Dialer::<TokioNet>::new(DialOptions::new().with_proxy(proxy.clone())).unwrap();
  let origin_8080 = Origin::parse("http://127.0.0.1:8080").unwrap();
  let err = dialer.dial(&origin_8080, &[]).await.unwrap_err();
  assert_eq!(err.kind(), ErrorKind::ProxyRefused);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    err.head().expect("403 ProxyRefused head").status(),
    StatusCode::FORBIDDEN
  );

  let provider = enabled_providers().into_iter().next().unwrap();
  let client = ClientHandle::new(
    ClientOptions::new().with_dial(
      DialOptions::new()
        .with_proxy(proxy)
        .with_tls(tls_client_for(provider)),
    ),
  )
  .unwrap();
  let err = client
    .send_request(Request::get("https://127.0.0.1:8080/small").unwrap())
    .await
    .unwrap_err();
  assert_eq!(err.error().kind(), ErrorKind::ProxyRefused);
  assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    err.error().head().expect("403 ProxyRefused head").status(),
    StatusCode::FORBIDDEN
  );
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_tinyproxy_https() {
  for provider in enabled_providers() {
    let client = BlockingClient::new(
      ClientOptions::new().with_dial(
        DialOptions::new()
          .with_proxy(ProxyOptions::new("http://127.0.0.1:8888").unwrap())
          .with_tls(tls_client_for(provider)),
      ),
    )
    .unwrap();
    for _ in 0..20 {
      let resp = client
        .send_request(Request::get("https://127.0.0.1:8443/small").unwrap())
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(1024).unwrap();
      assert_eq!(body, b"hello");
    }
  }
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_tinyproxy_http() {
  let client =
    BlockingClient::new(ClientOptions::new().with_dial(
      DialOptions::new().with_proxy(ProxyOptions::new("http://127.0.0.1:8888").unwrap()),
    ))
    .unwrap();
  for _ in 0..20 {
    let resp = client
      .send_request(Request::get("http://127.0.0.1:8080/small").unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(1024).unwrap();
    assert_eq!(body, b"hello");
  }
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_squid_with_a_password() {
  let proxy = ProxyOptions::new("http://user:secret@127.0.0.1:3129").unwrap();

  for provider in enabled_providers() {
    let client = BlockingClient::new(
      ClientOptions::new().with_dial(
        DialOptions::new()
          .with_proxy(proxy.clone())
          .with_tls(tls_client_for(provider)),
      ),
    )
    .unwrap();
    for _ in 0..20 {
      let resp = client
        .send_request(Request::get("https://127.0.0.1:8443/small").unwrap())
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      let body = resp.into_body().collect(1024).unwrap();
      assert_eq!(body, b"hello");
    }
  }

  let http_client =
    BlockingClient::new(ClientOptions::new().with_dial(DialOptions::new().with_proxy(proxy)))
      .unwrap();
  for _ in 0..20 {
    let resp = http_client
      .send_request(Request::get("http://127.0.0.1:8080/small").unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(1024).unwrap();
    assert_eq!(body, b"hello");
  }
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_squid_with_a_wrong_password() {
  let proxy = ProxyOptions::new("http://user:wrong@127.0.0.1:3129").unwrap();
  let provider = enabled_providers().into_iter().next().unwrap();
  let client = BlockingClient::new(
    ClientOptions::new().with_dial(
      DialOptions::new()
        .with_proxy(proxy)
        .with_tls(tls_client_for(provider)),
    ),
  )
  .unwrap();

  let err = client
    .send_request(Request::get("https://127.0.0.1:8443/small").unwrap())
    .unwrap_err();
  assert_eq!(err.kind(), ErrorKind::ProxyRefused);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  let head = err.head().expect("407 ProxyRefused head");
  assert_eq!(head.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
  assert!(
    head.fields().contains("proxy-authenticate"),
    "407 head must carry proxy-authenticate"
  );

  let resp = client
    .send_request(Request::get("http://127.0.0.1:8080/small").unwrap())
    .unwrap();
  assert_eq!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
  assert!(resp.fields().contains("proxy-authenticate"));
}

#[cfg(feature = "blocking")]
#[test]
#[ignore]
fn blocking_squid_forbids_a_port() {
  let proxy = ProxyOptions::new("http://user:secret@127.0.0.1:3129").unwrap();
  let dialer = BlockingDialer::new(DialOptions::new().with_proxy(proxy.clone())).unwrap();
  let origin_8080 = Origin::parse("http://127.0.0.1:8080").unwrap();
  let err = dialer.dial(&origin_8080, &[], None).unwrap_err();
  assert_eq!(err.kind(), ErrorKind::ProxyRefused);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    err.head().expect("403 ProxyRefused head").status(),
    StatusCode::FORBIDDEN
  );

  let provider = enabled_providers().into_iter().next().unwrap();
  let client = BlockingClient::new(
    ClientOptions::new().with_dial(
      DialOptions::new()
        .with_proxy(proxy)
        .with_tls(tls_client_for(provider)),
    ),
  )
  .unwrap();
  let err = client
    .send_request(Request::get("https://127.0.0.1:8080/small").unwrap())
    .unwrap_err();
  assert_eq!(err.kind(), ErrorKind::ProxyRefused);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  assert_eq!(
    err.head().expect("403 ProxyRefused head").status(),
    StatusCode::FORBIDDEN
  );
}
