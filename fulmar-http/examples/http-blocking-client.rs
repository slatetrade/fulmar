//! Blocking pooled HTTP/1.1 client with no async runtime in the build.
//!
//! Usage:
//! `cargo run -p fulmar-http --no-default-features --features blocking --example http-blocking-client -- [http://127.0.0.1:8080]`
#![forbid(unsafe_code)]

use fulmar_http::{ClientOptions, Limits, Request, Timeouts, blocking::Client};
use std::{env, time::Duration};

const MAX_RESPONSE_BODY: usize = 4 * 1024 * 1024;

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let base = env::args()
    .nth(1)
    .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
  let base = base.trim_end_matches('/');

  let client = Client::new(
    ClientOptions::new()
      .with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(10))))
      .with_limits(Limits::client().with_max_body_bytes(Some(MAX_RESPONSE_BODY as u64))),
  )?;

  let request = Request::post(&format!("{base}/items"))?
    .with_field("content-type", "application/json")?
    .with_retry(false)
    .with_body(r#"{"ok":true}"#);

  let response = client.send_request(request)?;
  let status = response.status();
  let body = response.into_body().collect(MAX_RESPONSE_BODY)?;
  println!("POST /items -> {status} ({} bytes)", body.len());

  let stats = client.stats();
  println!("pool stats: idle={}, busy={}", stats.idle(), stats.busy());
  Ok(())
}
