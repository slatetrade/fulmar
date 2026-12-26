//! Example API transport built over `fulmar_http::tokio::ClientHandle`.
//!
//! Demonstrates a request envelope carrying URL, headers, and a JSON payload; default headers with
//! a sensitive credential mark; `connect` (2 s) and `total` (10 s) timeouts; disabling automatic
//! retries on POST requests; returning full responses for every status code (including 4xx/5xx);
//! and reporting whether a failed call is safe to retry.

use fulmar_http::{
  ClientOptions, Error, Fields, Method, Request, RetryClass, StatusCode, Timeouts, Version,
  tokio::ClientHandle,
};
use std::{fmt, net::SocketAddr, time::Duration};

/// Maximum response body size collected into memory by this example transport (4 MiB).
const MAX_RESPONSE_BODY: usize = 4 * 1024 * 1024;

/// Outbound API request envelope.
pub struct ApiRequest {
  /// HTTP method.
  pub method: Method,
  /// Full target URL (`http://...` or `https://...`).
  pub url: String,
  /// Caller-supplied headers sent in order.
  pub fields: Vec<(String, String)>,
  /// Optional JSON body bytes.
  pub json_body: Option<Vec<u8>>,
}

/// Complete API response returned for every HTTP status code.
pub struct ApiResponse {
  /// HTTP status code (2xx, 4xx, 5xx, etc.).
  pub status: StatusCode,
  /// Negotiated HTTP version.
  pub version: Version,
  /// Response headers.
  pub fields: Fields,
  /// Whole response body bytes.
  pub body: Vec<u8>,
  /// Remote peer socket address, if known.
  pub peer: Option<SocketAddr>,
}

/// Transport error reporting whether repeating the request is safe.
#[derive(Debug)]
pub struct ApiError {
  error: Error,
  safe_to_retry: bool,
}

impl ApiError {
  fn from_error(error: Error, idempotent: bool) -> Self {
    let safe_to_retry = match error.retry_class() {
      RetryClass::Unprocessed => true,
      RetryClass::IdleClosed => idempotent,
      RetryClass::Unknown => false,
    };
    Self {
      error,
      safe_to_retry,
    }
  }

  /// Returns `true` when the request may safely be repeated.
  pub const fn is_safe_to_retry(&self) -> bool {
    self.safe_to_retry
  }

  /// Underlying HTTP client error.
  pub const fn inner(&self) -> &Error {
    &self.error
  }
}

impl fmt::Display for ApiError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "api request failed (safe_to_retry={}): {}",
      self.safe_to_retry, self.error
    )
  }
}

impl std::error::Error for ApiError {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    Some(&self.error)
  }
}

/// Cloneable API transport wrapping one pooled [`ClientHandle`].
#[derive(Clone)]
pub struct ApiTransport {
  client: ClientHandle,
}

impl ApiTransport {
  /// Constructs the transport with a sensitive default credential header and bounded timeouts.
  pub fn new(api_key: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
    let mut defaults = Fields::new();
    defaults.append("accept", "application/json")?;
    defaults.append("x-api-key", api_key)?;
    defaults.mark_sensitive("x-api-key")?;

    let timeouts = Timeouts::client()
      .with_connect(Some(Duration::from_secs(2)))
      .with_total(Some(Duration::from_secs(10)));

    let options = ClientOptions::new()
      .with_default_fields(defaults)
      .with_timeouts(timeouts);

    let client = ClientHandle::new(options)?;
    Ok(Self { client })
  }

  /// Executes `req` and reads the complete response for any status code.
  pub async fn send(
    &self,
    req: ApiRequest,
  ) -> Result<ApiResponse, Box<dyn std::error::Error + Send + Sync>> {
    let is_post = req.method == Method::POST;
    let mut request = Request::new(req.method, &req.url)?;
    for (name, value) in &req.fields {
      request = request.with_field(name, value.as_bytes())?;
    }
    if let Some(json) = req.json_body {
      request = request
        .with_field("content-type", "application/json")?
        .with_body(json);
    }
    if is_post {
      request = request.with_retry(false);
    }
    let idempotent = request.options().is_idempotent();

    let response = self
      .client
      .send_request(request)
      .await
      .map_err(|send_err| ApiError::from_error(Error::from(send_err), idempotent))?;

    let peer = response.info().and_then(|info| info.peer());
    let (head, body, _info) = response.into_parts();
    let status = head.status();
    let version = head.version();
    let fields = head.fields().clone();
    let collected = body
      .collect(MAX_RESPONSE_BODY)
      .await
      .map_err(|err| ApiError::from_error(err, false))?;

    Ok(ApiResponse {
      status,
      version,
      fields,
      body: collected,
      peer,
    })
  }
}

/// Runs a short sequence of signed API calls against `origin` and returns the number of answers.
pub async fn run(origin: &str) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
  let base = origin.trim_end_matches('/');
  let transport = ApiTransport::new("demo-secret-key")?;
  let mut answers = 0usize;

  // 1. Read-only GET.
  let status_resp = transport
    .send(ApiRequest {
      method: Method::GET,
      url: format!("{base}/v1/status"),
      fields: vec![("x-request-id".to_owned(), "req-1".to_owned())],
      json_body: None,
    })
    .await?;
  if status_resp.status == StatusCode::OK
    && status_resp.version == Version::Http11
    && status_resp.peer.is_some()
    && !status_resp.body.is_empty()
  {
    answers += 1;
  }

  // 2. Non-retried POST with JSON body.
  let order_resp = transport
    .send(ApiRequest {
      method: Method::POST,
      url: format!("{base}/v1/submit"),
      fields: vec![("x-signature".to_owned(), "sig-abc123".to_owned())],
      json_body: Some(br#"{"symbol":"BTC-USD","qty":1}"#.to_vec()),
    })
    .await?;
  if order_resp.status == StatusCode::OK && !order_resp.body.is_empty() {
    answers += 1;
  }

  // 3. Error status (4xx) is still returned whole with status, fields, body, and peer.
  let bad_resp = transport
    .send(ApiRequest {
      method: Method::GET,
      url: format!("{base}/v1/rejected"),
      fields: Vec::new(),
      json_body: None,
    })
    .await?;
  if bad_resp.status.is_client_error() && bad_resp.fields.get("x-reason").is_some() {
    answers += 1;
  }

  Ok(answers)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let origin = std::env::args()
    .nth(1)
    .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
  match run(&origin).await {
    Ok(count) => {
      println!("received {count} answers from {origin}");
      Ok(())
    }
    Err(err) => {
      if let Some(api_err) = err.downcast_ref::<ApiError>() {
        eprintln!(
          "transport error (safe_to_retry={}, kind={:?}): {}",
          api_err.is_safe_to_retry(),
          api_err.inner().kind(),
          api_err
        );
      }
      Err(err)
    }
  }
}
