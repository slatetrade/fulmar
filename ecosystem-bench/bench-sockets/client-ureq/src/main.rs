#![forbid(unsafe_code)]

use sockets_client_common::{Config, Method, Protocol, validate};
use std::sync::Arc;
use ureq::{
  http::{Version, header::CONTENT_TYPE},
  tls::{PemItem, RootCerts, TlsConfig},
};

#[cfg(feature = "count")]
#[global_allocator]
static GLOBAL: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

const POST: &[u8] = &[b'a'; 200];
const EXPECTED_TYPE: &[u8] = b"application/octet-stream";

fn run() -> Result<(), String> {
  let config = Config::parse()?;
  if config.protocol != Protocol::H1 {
    return Err("ureq supports HTTP/1.1 only".into());
  }
  let mut roots = Vec::new();
  if let Some(ca) = &config.ca {
    let bytes = std::fs::read(ca).map_err(|e| e.to_string())?;
    for item in ureq::tls::parse_pem(&bytes) {
      if let PemItem::Certificate(cert) = item.map_err(|e| e.to_string())? {
        roots.push(cert);
      }
    }
    if roots.is_empty() {
      return Err("the CA PEM contains no certificates".into());
    }
  }
  let mut provider = rustls::crypto::aws_lc_rs::default_provider();
  provider.cipher_suites = vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
  let tls = TlsConfig::builder()
    .root_certs(RootCerts::Specific(Arc::new(roots)))
    .unversioned_rustls_crypto_provider(Arc::new(provider))
    .build();
  let agent = ureq::Agent::config_builder()
    .tls_config(tls)
    .proxy(None)
    .max_redirects(0)
    .http_status_as_error(false)
    .max_idle_connections(config.concurrency)
    .max_idle_connections_per_host(config.concurrency)
    .build()
    .new_agent();
  let target = Arc::new(config.clone());
  sockets_client_common::run_blocking(config, move || {
    let mut response = match target.method {
      Method::Get => agent.get(&target.url).call(),
      Method::Post => agent.post(&target.url).send(POST),
    }
    .map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    let protocol_ok = response.version() == Version::HTTP_11;
    let content_type_ok = response
      .headers()
      .get(CONTENT_TYPE)
      .map(|value| value.as_bytes())
      == Some(EXPECTED_TYPE);
    let body = response
      .body_mut()
      .read_to_vec()
      .map_err(|e| e.to_string())?;
    validate(
      status,
      protocol_ok,
      content_type_ok.then_some(EXPECTED_TYPE),
      &body,
    )
  })
}

fn main() {
  if let Err(error) = run() {
    eprintln!("{error}");
    std::process::exit(1);
  }
}
