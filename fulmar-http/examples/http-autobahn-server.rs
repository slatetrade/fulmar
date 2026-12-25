//! Autobahn TestSuite **server** harness for `fulmar-http`.
//!
//! Listens on `127.0.0.1:9003`, accepts HTTP/1.1 connections through [`fulmar_http::serve`],
//! upgrades each exchange via `Responder::into_websocket` with a 256 MiB message cap and
//! permessage-deflate enabled, and echoes every message back (compressed when permessage-deflate
//! was negotiated and outbound compression is available).
#![forbid(unsafe_code)]

use agnostic_net::{Net, TcpListener as _};
use fulmar_http::{
  AcceptOptions, AcceptorOptions, serve,
  tokio::{Exchange, ServeOptions, ServerOptions},
};
use fulmar_reactor::{Error as WsError, Message};
use websocket_proto::{
  connection::EncodeError,
  negotiation::{ServerDeflateConfig, accept_deflate_offer},
};

type TokioNet = agnostic_net::tokio::Net;

/// Where Autobahn's `fuzzingclient` expects the `fulmar-http` echo server.
const ADDR: &str = "127.0.0.1:9003";

/// Generous message cap for the suite (it sends multi-MiB frames in §9.*).
const MAX_MESSAGE: usize = 256 * 1024 * 1024;

async fn handle_exchange(exchange: Exchange) {
  let (request, responder) = exchange.into_parts();
  let deflate_config = ServerDeflateConfig::new();
  let use_deflate = accept_deflate_offer(
    request.head().fields().get_all("sec-websocket-extensions"),
    &deflate_config,
  )
  .is_some();

  let options = AcceptOptions::new()
    .with_max_message_size(MAX_MESSAGE)
    .with_deflate(deflate_config);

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

  while let Some(result) = ws.next().await {
    let message = match result {
      Ok(message) => message,
      Err(_) => break,
    };
    if use_deflate {
      let compressed = match &message {
        Message::Text(text) => ws.send_text_compressed(text.as_ref()).await,
        Message::Binary(data) => ws.send_binary_compressed(data.as_ref()).await,
      };
      match compressed {
        Ok(()) => continue,
        Err(WsError::Encode(EncodeError::CompressionUnavailable)) => {}
        Err(_) => break,
      }
    }
    if ws.send(message).await.is_err() {
      break;
    }
  }
}

#[tokio::main]
async fn main() {
  let server_options = ServerOptions::new(AcceptorOptions::new()).expect("default ServerOptions");
  let serve_options = ServeOptions::new(server_options);
  let listener = <TokioNet as Net>::TcpListener::bind(ADDR)
    .await
    .expect("bind 127.0.0.1:9003");
  eprintln!("http-autobahn-server listening on ws://{ADDR}");

  let _ = serve::<TokioNet, _, _, _>(listener, serve_options, handle_exchange, async {
    let _ = tokio::signal::ctrl_c().await;
  })
  .await;
}
