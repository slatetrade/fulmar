//! Pooled HTTP/3 client example over `fulmar_net::ClientPool` and `fulmar_h3::tokio::H3`.

use fulmar_h3::{ClientOptions, tokio::H3};
use fulmar_net::{ClientPool, DialOptions, Lease};
use fulmar_proto::{
  Error, Origin, Request, Timeouts,
  pool::{PoolLimits, Want},
};

type TokioRuntime = agnostic_lite::tokio::TokioRuntime;

/// Checks out a pooled HTTP/3 connection to `origin` using `dial`, sends one initial request, then
/// runs 50 concurrent requests on clones of the handle, returning the total number of answers (`51`).
pub async fn run_with(
  origin: &str,
  dial: DialOptions,
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
  let target = Origin::parse(origin)?;
  let protocol = H3::new(dial, ClientOptions::default())?;
  let pool =
    ClientPool::<TokioRuntime, H3>::new(protocol, PoolLimits::default(), &Timeouts::client());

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

  let mut tasks = Vec::with_capacity(50);
  for idx in 0..50usize {
    let conn = connection.clone();
    let req_uri = format!("{target}/batch/{idx}");
    tasks.push(tokio::spawn(async move {
      let resp = conn
        .send_request(Request::get(&req_uri)?)
        .await
        .map_err(Error::from)?;
      let _ = resp.into_body().collect(1024 * 1024).await?;
      Ok::<usize, Box<dyn std::error::Error + Send + Sync>>(1)
    }));
  }

  let mut batch = 0usize;
  for handle in tasks {
    batch += handle.await??;
  }
  Ok(1 + batch)
}

/// Checks out a pooled HTTP/3 connection to `origin` using default dial options, returning `51`.
pub async fn run(origin: &str) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
  run_with(origin, DialOptions::new()).await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let origin = std::env::args()
    .nth(1)
    .ok_or("usage: pooled <https://host:port>")?;
  let answers = run(&origin).await?;
  println!("{answers}");
  Ok(())
}
