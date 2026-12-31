//! Pooled async HTTP client example with explicit timeouts, body caps, and safe retry rules.
//!
//! Usage: `cargo run -p fulmar-http --example http-client -- [http://127.0.0.1:8080]`
#![forbid(unsafe_code)]

use fulmar_http::{
  ClientOptions, Error, Limits, Request, RetryClass, Timeouts, tokio::ClientHandle,
};
use std::{env, time::Duration};

const MAX_RESPONSE_BODY: usize = 4 * 1024 * 1024;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let base = env::args()
    .nth(1)
    .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
  let base = base.trim_end_matches('/');

  // Bound the whole exchange (`total` is `None` by default) alongside per-step timeouts.
  let timeouts = Timeouts::client()
    .with_connect(Some(Duration::from_secs(5)))
    .with_total(Some(Duration::from_secs(15)));

  let limits = Limits::client().with_max_body_bytes(Some(MAX_RESPONSE_BODY as u64));

  let client = ClientHandle::new(
    ClientOptions::new()
      .with_timeouts(timeouts)
      .with_limits(limits)
      .with_user_agent("fulmar-http-example/0.1")?,
  )?;

  // GET is safe (idempotent): the client may retry once on unprocessed or stale-idle failures.
  let get_resp = client
    .send_request(Request::get(&format!("{base}/health"))?)
    .await
    .map_err(Error::from)?;
  let get_status = get_resp.status();
  let get_body = get_resp.into_body().collect(MAX_RESPONSE_BODY).await?;
  println!("GET /health -> {get_status} ({} bytes)", get_body.len());

  // Non-repeatable POST: opt out of all automatic retries and inspect `RetryClass` on failure.
  let post_req = Request::post(&format!("{base}/items"))?
    .with_field("content-type", "application/json")?
    .with_retry(false)
    .with_body(r#"{"name":"sample"}"#);

  match client.send_request(post_req).await {
    Ok(resp) => {
      let status = resp.status();
      let body = resp.into_body().collect(MAX_RESPONSE_BODY).await?;
      println!("POST /items -> {status} ({} bytes)", body.len());
    }
    Err(send_err) => {
      let err = Error::from(send_err);
      let safe = matches!(err.retry_class(), RetryClass::Unprocessed);
      eprintln!(
        "POST /items failed (kind={:?}, safe_to_retry={safe}): {err}",
        err.kind()
      );
      return Err(Box::new(err));
    }
  }

  Ok(())
}
