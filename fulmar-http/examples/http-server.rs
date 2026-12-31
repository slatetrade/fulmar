//! Unified HTTP/1.1 + HTTP/2 server using `fulmar_http::serve` with limits and graceful drain.
//!
//! Usage: `cargo run -p fulmar-http --features tokio,h2 --example http-server -- [127.0.0.1:8080]`
//!
//! Stops on `Ctrl-C` and prints how many connections remained open when `drain` finished (`0`
//! when every in-flight exchange completed within the drain window).
#![forbid(unsafe_code)]

use agnostic_net::{Net, TcpListener as _};
use fulmar_http::{
  AcceptorOptions, Limits, Response, StatusCode, Timeouts, serve,
  tokio::{Exchange, ServeOptions, ServerOptions},
};
use std::{env, net::SocketAddr, time::Duration};

type TokioNet = agnostic_net::tokio::Net;

const MAX_REQUEST_BODY: usize = 1024 * 1024;

async fn handle(exchange: Exchange) {
  let (request, responder) = exchange.into_parts();
  let answer = match (request.head().method().as_str(), request.head().path()) {
    ("GET", "/health") => Response::new(StatusCode::OK).with_body("ok\n"),
    ("POST", "/echo") => match request.into_body().collect(MAX_REQUEST_BODY).await {
      Ok(body) => Response::new(StatusCode::OK).with_body(body),
      Err(_) => Response::new(StatusCode::CONTENT_TOO_LARGE),
    },
    _ => Response::new(StatusCode::NOT_FOUND).with_body("not found\n"),
  };
  let _ = responder.respond(answer).await;
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let addr: SocketAddr = env::args()
    .nth(1)
    .unwrap_or_else(|| "127.0.0.1:8080".to_owned())
    .parse()?;

  let limits = Limits::server().with_max_body_bytes(Some(MAX_REQUEST_BODY as u64));
  let timeouts = Timeouts::server()
    .with_request_head(Some(Duration::from_secs(15)))
    .with_drain(Some(Duration::from_secs(10)));

  let server_options = ServerOptions::new(AcceptorOptions::new())?
    .with_limits(limits)
    .with_timeouts(timeouts);

  // `with_max_per_address` bounds one IPv4 or IPv6 /64 on direct internet-facing listeners.
  // Omit it when every connection arrives through a single reverse proxy.
  let serve_options = ServeOptions::new(server_options)
    .with_max_connections(4_096)
    .with_max_per_address(64);

  let listener = <TokioNet as Net>::TcpListener::bind(addr).await?;
  let bound = listener.local_addr()?;
  eprintln!("listening on http://{bound}");

  let still_open = serve::<TokioNet, _, _, _>(listener, serve_options, handle, async {
    let _ = tokio::signal::ctrl_c().await;
  })
  .await;
  println!("shutdown complete; connections still open after drain: {still_open}");
  Ok(())
}
