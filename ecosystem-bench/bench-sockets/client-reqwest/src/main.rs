#![forbid(unsafe_code)]

use reqwest::{Version, header::CONTENT_TYPE};
use sockets_client_common::{Config, Method, Protocol, validate};
use std::sync::Arc;

#[cfg(feature = "count")]
#[global_allocator]
static GLOBAL: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

const POST: &[u8] = &[b'a'; 200];
const EXPECTED_TYPE: &[u8] = b"application/octet-stream";

fn run() -> Result<(), String> {
  let config = Config::parse()?;
  let mut tls = sockets_client_rustls::client_config(config.ca.as_deref())?;
  tls.alpn_protocols = vec![match config.protocol {
    Protocol::H1 => b"http/1.1".to_vec(),
    Protocol::H2 => b"h2".to_vec(),
  }];
  let builder = reqwest::Client::builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .pool_max_idle_per_host(config.concurrency)
    .tls_backend_preconfigured(tls);
  let client = match config.protocol {
    Protocol::H1 => builder.http1_only(),
    Protocol::H2 => builder.http2_prior_knowledge(),
  }
  .build()
  .map_err(|e| e.to_string())?;
  let target = Arc::new(config.clone());
  sockets_client_common::run(config, move || {
    let client = client.clone();
    let target = Arc::clone(&target);
    async move {
      let request = match target.method {
        Method::Get => client.get(&target.url),
        Method::Post => client.post(&target.url).body(POST),
      };
      let response = request.send().await.map_err(|e| e.to_string())?;
      let status = response.status().as_u16();
      let expected = match target.protocol {
        Protocol::H1 => Version::HTTP_11,
        Protocol::H2 => Version::HTTP_2,
      };
      let protocol_ok = response.version() == expected;
      let content_type_ok = response
        .headers()
        .get(CONTENT_TYPE)
        .map(|value| value.as_bytes())
        == Some(EXPECTED_TYPE);
      let body = response.bytes().await.map_err(|e| e.to_string())?;
      validate(
        status,
        protocol_ok,
        content_type_ok.then_some(EXPECTED_TYPE),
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
