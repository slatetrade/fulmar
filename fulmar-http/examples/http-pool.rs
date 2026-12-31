//! Configuring the connection pool (`PoolLimits`, `Lane::Urgent`) and inspecting `PoolStats`.
//!
//! Usage: `cargo run -p fulmar-http --features tokio,h2 --example http-pool`
#![forbid(unsafe_code)]

use agnostic_net::{Net, TcpListener as _};
use fulmar_http::{
  AcceptorOptions, ClientOptions, Error, Lane, PoolLimits, Request, Response, StatusCode, Timeouts,
  serve,
  tokio::{ClientHandle, ServeOptions, ServerOptions},
};
use futures_util::future::try_join_all;
use std::{
  net::{Ipv4Addr, SocketAddr},
  time::Duration,
};
use tokio::sync::oneshot;

type TokioNet = agnostic_net::tokio::Net;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let listener =
    <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
  let addr = listener.local_addr()?;
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let serve_options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new())?);
  let server_task = tokio::spawn(serve::<TokioNet, _, _, _>(
    listener,
    serve_options,
    |exchange| async move {
      let (req, responder) = exchange.into_parts();
      let body = format!("path={}", req.head().path());
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body(body))
        .await;
    },
    async {
      let _ = stop_rx.await;
    },
  ));

  let pool = PoolLimits::default()
    .with_max_connections_per_origin(16)
    .with_urgent_reserve(2)
    .with_max_waiters_per_origin(256)
    .with_max_connections(128)
    .with_max_idle(32);

  let client = ClientHandle::new(
    ClientOptions::new().with_pool(pool).with_timeouts(
      Timeouts::client()
        .with_pool_wait(Some(Duration::from_secs(5)))
        .with_total(Some(Duration::from_secs(10))),
    ),
  )?;

  let mut calls = Vec::with_capacity(12);
  for idx in 0..12usize {
    let client = client.clone();
    let uri = format!("http://{addr}/item/{idx}");
    calls.push(async move {
      let mut req = Request::get(&uri)?;
      if idx == 0 {
        req = req.with_lane(Lane::Urgent);
      }
      let resp = client.send_request(req).await.map_err(Error::from)?;
      let body = resp.into_body().collect(64 * 1024).await?;
      Ok::<usize, Box<dyn std::error::Error + Send + Sync>>(body.len())
    });
  }

  let total_bytes: usize = try_join_all(calls).await?.into_iter().sum();
  let stats = client.stats();
  println!(
    "12 pooled requests returned {total_bytes} bytes; pool idle={}, busy={}, shared={}, waiting={}",
    stats.idle(),
    stats.busy(),
    stats.shared(),
    stats.waiting()
  );

  drop(client);
  let _ = stop_tx.send(());
  let _ = server_task.await?;
  Ok(())
}
