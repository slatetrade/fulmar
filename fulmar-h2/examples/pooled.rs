//! Pooled HTTP/2 client example over `fulmar_net::ClientPool` and `fulmar_h2::H2`.
//!
//! What a gRPC client adds on top of this pool:
//! - Frame each message with its 5-octet gRPC prefix (`compressed` flag + big-endian length) in
//!   `Body::full_with_trailers` for unary calls or `Body::channel` for streaming calls, setting
//!   `content-type: application/grpc` and `te: trailers`.
//! - Read `grpc-status` from `Body::trailers` after draining the response body, or from the
//!   response head fields when a server sends a Trailers-Only response (`HEADERS` with
//!   `END_STREAM`).
//! - Disable per-exchange `Wait::Body`, `Wait::Write`, and `max_body_bytes` limits on long-lived
//!   streams, configure `KeepAlive` (with `while_idle` for `PERMIT_WITHOUT_CALLS`), and map
//!   `Error::code` onto gRPC status codes.

use fulmar_h2::{H2, Options, tcp_options};
use fulmar_net::{ClientPool, DialOptions, Dialer, Lease};
use fulmar_proto::{
  Error, Origin, Request, Timeouts,
  pool::{PoolLimits, Want},
};
use futures_util::future::try_join_all;

type TokioNet = agnostic_net::tokio::Net;
type TokioRuntime = <TokioNet as agnostic_net::Net>::Runtime;

/// Checks out a pooled HTTP/2 connection to `origin`, sends one initial request, then runs 50
/// concurrent requests on clones of the handle, returning the total number of answers (`51`).
pub async fn run(origin: &str) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
  let target = Origin::parse(origin)?;
  let dial_options = DialOptions::new().with_tcp(tcp_options());
  let dialer = Dialer::<TokioNet>::new(dial_options)?;
  let protocol = H2::new(dialer, Options::client())?;
  let pool = ClientPool::<TokioRuntime, H2<TokioNet>>::new(
    protocol,
    PoolLimits::default(),
    &Timeouts::client(),
  );

  let connection = match pool.checkout(&target, Want::new()).await? {
    Lease::Shared { connection, .. } => connection,
    Lease::Exclusive { connection, .. } => match connection {},
  };

  let uri = format!("{target}/");
  let first = connection
    .send_request(Request::get(&uri)?)
    .await
    .map_err(Error::from)?;
  let _ = first.into_body().collect(1024 * 1024).await?;

  let mut requests = Vec::with_capacity(50);
  for idx in 0..50usize {
    let conn = connection.clone();
    let req_uri = format!("{target}/batch/{idx}");
    requests.push(async move {
      let resp = conn
        .send_request(Request::get(&req_uri)?)
        .await
        .map_err(Error::from)?;
      let _ = resp.into_body().collect(1024 * 1024).await?;
      Ok::<usize, Box<dyn std::error::Error + Send + Sync>>(1)
    });
  }

  let batch: usize = try_join_all(requests).await?.into_iter().sum();
  Ok(1 + batch)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let origin = std::env::args()
    .nth(1)
    .ok_or("usage: pooled <http://host:port | https://host:port>")?;
  let answers = run(&origin).await?;
  println!("{answers}");
  Ok(())
}
