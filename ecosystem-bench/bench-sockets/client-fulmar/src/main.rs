#![forbid(unsafe_code)]

use fulmar_http::{ClientOptions, DialOptions, Request, TlsClient, Version, tokio::ClientHandle};
use fulmar_tls::rustls::{
  ClientConfig, RootCertStore,
  client::Resumption,
  pki_types::{CertificateDer, pem::PemObject},
};
use sockets_client_common::{Config, Method, Protocol, validate};
use std::sync::Arc;

#[cfg(feature = "count")]
#[global_allocator]
static GLOBAL: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

const POST: &[u8] = &[b'a'; 200];
const CONTENT_TYPE: &[u8] = b"application/octet-stream";

fn tls(path: &str) -> Result<TlsClient, String> {
  let mut roots = RootCertStore::empty();
  for cert in CertificateDer::pem_file_iter(path).map_err(|e| e.to_string())? {
    roots
      .add(cert.map_err(|e| e.to_string())?)
      .map_err(|e| e.to_string())?;
  }
  if roots.is_empty() {
    return Err("the CA PEM contains no certificates".into());
  }
  let mut provider = (*fulmar_tls::default_provider()).clone();
  provider.tls12_cipher_suites = Vec::new().into();
  provider.tls13_cipher_suites =
    vec![fulmar_tls::rustls_aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256].into();
  let mut config =
    ClientConfig::builder_with_details(Arc::new(provider), Arc::new(fulmar_tls::SystemClock))
      .with_root_certificates(roots)
      .with_no_client_auth()
      .map_err(|e| e.to_string())?;
  config.resumption = Resumption::disabled();
  Ok(TlsClient::from_config(Arc::new(config)))
}

fn run() -> Result<(), String> {
  let config = Config::parse()?;
  let version = match config.protocol {
    Protocol::H1 => Version::Http11,
    Protocol::H2 => Version::H2,
  };
  let mut options = ClientOptions::new()
    .with_versions(&[version])
    .with_h2_prior_knowledge(config.protocol == Protocol::H2);
  if let Some(ca) = &config.ca {
    options = options.with_dial(DialOptions::new().with_tls(tls(ca)?));
  }
  let client = ClientHandle::new(options).map_err(|e| e.to_string())?;
  let target = Arc::new(config.clone());
  sockets_client_common::run(config, move || {
    let client = client.clone();
    let target = Arc::clone(&target);
    async move {
      let request = match target.method {
        Method::Get => Request::get(&target.url),
        Method::Post => Request::post(&target.url).map(|r| r.with_body(POST)),
      }
      .map_err(|e| e.to_string())?;
      let response = client
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
      let status = response.status().code();
      let protocol_ok = response.head().version() == version;
      let content_type_ok = response.fields().get("content-type") == Some(CONTENT_TYPE);
      let body = response
        .into_body()
        .collect(4096)
        .await
        .map_err(|e| e.to_string())?;
      validate(
        status,
        protocol_ok,
        content_type_ok.then_some(CONTENT_TYPE),
        &body,
      )
    }
  })
}

fn main() {
  if let Err(error) = run() {
    eprintln!("{error}");
    std::process::exit(1);
  }
}
