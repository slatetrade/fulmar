//! Autobahn TestSuite **server** harness for `fulmar-reactor`.
//!
//! Listens on `127.0.0.1:9002`, accepts connections through `fulmar-net`'s
//! `Acceptor` and `fulmar_reactor::tokio::accept` with a 256 MiB message cap
//! and permessage-deflate enabled, and echoes every message back (compressed
//! when permessage-deflate was negotiated and outbound compression is
//! available).

use agnostic_net::{Net, TcpListener as _};
use fulmar_reactor::{
  AcceptOptions, Error, Message,
  net::{Acceptor, AcceptorOptions},
  proto::{
    connection::EncodeError,
    negotiation::{ServerDeflateConfig, accept_deflate_offer},
  },
  tokio::accept,
};

/// Where Autobahn's `fuzzingclient` expects the `fulmar-reactor` echo server.
const ADDR: &str = "127.0.0.1:9002";

/// Generous message cap for the suite (it sends multi-MiB frames in §9.*).
const MAX_MESSAGE: usize = 256 * 1024 * 1024;

#[tokio::main]
async fn main() {
  type N = agnostic_net::tokio::Net;

  let listener = <N as Net>::TcpListener::bind(ADDR)
    .await
    .expect("bind 127.0.0.1:9002");
  let acceptor = Acceptor::<N>::new(AcceptorOptions::new()).expect("default acceptor options");
  eprintln!("reactor-autobahn-server listening on ws://{ADDR}");

  loop {
    match listener.accept().await {
      Ok((tcp, _peer)) => {
        if let Err(err) = serve(&acceptor, tcp).await {
          eprintln!("connection ended: {err}");
        }
      }
      Err(err) => eprintln!("accept error: {err}"),
    }
  }
}

async fn serve(
  acceptor: &Acceptor<agnostic_net::tokio::Net>,
  tcp: <agnostic_net::tokio::Net as Net>::TcpStream,
) -> Result<(), Box<dyn std::error::Error>> {
  let stream = acceptor.accept(tcp).await?;
  let deflate_config = ServerDeflateConfig::new();
  let options = AcceptOptions::new()
    .with_max_message_size(MAX_MESSAGE)
    .with_deflate(deflate_config);
  let (mut ws, summary) = accept(stream, options).await?;
  let use_deflate = accept_deflate_offer(
    summary.head().view().header_all("sec-websocket-extensions"),
    &deflate_config,
  )
  .is_some();

  while let Some(result) = ws.next().await {
    let message = match result {
      Ok(message) => message,
      Err(_) => break,
    };
    if use_deflate {
      let compressed = match &message {
        Message::Text(text) => ws.send_text_compressed(text).await,
        Message::Binary(data) => ws.send_binary_compressed(data).await,
      };
      match compressed {
        Ok(()) => continue,
        Err(Error::Encode(EncodeError::CompressionUnavailable)) => {}
        Err(_) => break,
      }
    }
    if ws.send(message).await.is_err() {
      break;
    }
  }
  Ok(())
}
