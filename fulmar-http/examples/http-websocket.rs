//! One-port HTTP + WebSocket server (`Responder::into_websocket`) and WebSocket client.
//!
//! Demonstrates validating `Origin` before upgrading, bounding WebSocket message sizes, and
//! wrapping WebSocket operations in explicit caller-owned timeouts.
//!
//! Usage: `cargo run -p fulmar-http --features tokio,websocket --example http-websocket`
#![forbid(unsafe_code)]

use agnostic_net::{Net, TcpListener as _};
use fulmar_http::{
  AcceptOptions, AcceptorOptions, Response, StatusCode, serve,
  tokio::{Exchange, ServeOptions, ServerOptions},
};
use fulmar_reactor::{ClientOptions as WsClientOptions, CloseCode, Message, tokio::connect};
use std::{
  net::{Ipv4Addr, SocketAddr},
  time::Duration,
};
use tokio::sync::oneshot;

type TokioNet = agnostic_net::tokio::Net;

const ALLOWED_ORIGIN: &[u8] = b"https://example.com";
const MAX_WS_MESSAGE: usize = 1024 * 1024;

async fn handle_exchange(exchange: Exchange) {
  let (request, responder) = exchange.into_parts();
  if request.head().path() == "/ws" {
    if request.head().fields().get("origin") != Some(ALLOWED_ORIGIN) {
      let _ = responder
        .respond(Response::new(StatusCode::FORBIDDEN))
        .await;
      return;
    }
    let options = AcceptOptions::new()
      .with_supported_subprotocols(["echo.v1"])
      .with_max_message_size(MAX_WS_MESSAGE);
    let mut ws = match responder.into_websocket(options).await {
      Ok(ws) => ws,
      Err(err) => {
        let answer = err.suggested_response();
        if let Some(responder) = err.into_responder() {
          let _ = responder.respond(answer).await;
        }
        return;
      }
    };
    while let Ok(Some(Ok(message))) = tokio::time::timeout(Duration::from_secs(30), ws.next()).await
    {
      if tokio::time::timeout(Duration::from_secs(10), ws.send(message))
        .await
        .is_err()
      {
        break;
      }
    }
    return;
  }

  let _ = responder
    .respond(Response::new(StatusCode::OK).with_body("plain HTTP route\n"))
    .await;
}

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
    handle_exchange,
    async {
      let _ = stop_rx.await;
    },
  ));

  let ws_options = WsClientOptions::new()
    .with_subprotocols(["echo.v1"])
    .with_extra_header("Origin", "https://example.com")
    .with_max_message_size(MAX_WS_MESSAGE);

  // `fulmar-reactor` leaves handshake, liveness, read, write, and close deadlines to the caller.
  let (mut ws, response) = tokio::time::timeout(
    Duration::from_secs(5),
    connect(&format!("ws://{addr}/ws"), ws_options),
  )
  .await??;
  println!("upgraded; subprotocol={:?}", response.subprotocol());

  tokio::time::timeout(Duration::from_secs(5), ws.send_text("hello websocket")).await??;
  if let Some(message) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await?
    && let Message::Text(text) = message?
  {
    println!("echoed: {text}");
  }
  let _ = tokio::time::timeout(Duration::from_secs(5), ws.close(CloseCode::Normal, "done")).await;

  let _ = stop_tx.send(());
  let _ = server_task.await?;
  Ok(())
}
