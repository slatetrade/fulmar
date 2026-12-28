#![forbid(unsafe_code)]

use bytes::Bytes;
use http::{Request, Version, header::CONTENT_TYPE};
use http_body_util::{BodyExt, Full};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use sockets_client_common::{Config, Method, Protocol, validate};
use std::sync::Arc;

#[cfg(feature = "count")]
#[global_allocator]
static GLOBAL: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

const POST: &[u8] = &[b'a'; 200];
const EXPECTED_TYPE: &[u8] = b"application/octet-stream";

fn run() -> Result<(), String> {
  let config = Config::parse()?;
  let tls = sockets_client_rustls::client_config(config.ca.as_deref())?;
  let builder = hyper_rustls::HttpsConnectorBuilder::new()
    .with_tls_config(tls)
    .https_or_http();
  let connector = match config.protocol {
    Protocol::H1 => builder.enable_http1().build(),
    Protocol::H2 => builder.enable_http2().build(),
  };
  let mut builder = Client::builder(TokioExecutor::new());
  builder
    .http2_only(config.protocol == Protocol::H2)
    .pool_max_idle_per_host(config.concurrency);
  let client: Client<_, Full<Bytes>> = builder.build(connector);
  let target = Arc::new(config.clone());
  sockets_client_common::run(config, move || {
    let client = client.clone();
    let target = Arc::clone(&target);
    async move {
      let (method, body) = match target.method {
        Method::Get => ("GET", Bytes::new()),
        Method::Post => ("POST", Bytes::from_static(POST)),
      };
      let request = Request::builder()
        .method(method)
        .uri(&target.url)
        .body(Full::new(body))
        .map_err(|e| e.to_string())?;
      let response = client.request(request).await.map_err(|e| e.to_string())?;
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
      let body = response
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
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
