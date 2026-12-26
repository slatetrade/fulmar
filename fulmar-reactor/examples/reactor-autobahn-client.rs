//! Autobahn TestSuite **client** harness for `fulmar-reactor`.
//!
//! Connects to a running Autobahn `fuzzingserver` on `127.0.0.1:9001` as agent
//! `fulmar-reactor`, asks `/getCaseCount`, runs each case with a 256 MiB
//! message cap and permessage-deflate offered (echoing compressed whenever
//! deflate was agreed and outbound compression is available), then triggers
//! `/updateReports`.

use fulmar_reactor::{
  ClientOptions, Error, Message,
  proto::{connection::EncodeError, negotiation::DeflateOffer},
  tokio::connect,
};

const HOST: &str = "127.0.0.1";
const PORT: u16 = 9001;
const AGENT: &str = "fulmar-reactor";

/// Generous message cap for the suite (it sends multi-MiB frames in §9.*).
const MAX_MESSAGE: usize = 256 * 1024 * 1024;

fn client_options() -> ClientOptions {
  ClientOptions::new()
    .with_max_message_size(MAX_MESSAGE)
    .with_deflate(DeflateOffer::new())
}

#[tokio::main]
async fn main() {
  let count = get_case_count().await.expect("getCaseCount");
  eprintln!("reactor-autobahn-client: running {count} cases against ws://{HOST}:{PORT}");

  for case in 1..=count {
    let url = format!("ws://{HOST}:{PORT}/runCase?case={case}&agent={AGENT}");
    if let Err(err) = run_case(&url).await {
      eprintln!("case {case} ended: {err}");
    }
  }

  if let Err(err) = update_reports().await {
    eprintln!("updateReports failed: {err}");
  }
  eprintln!("reactor-autobahn-client: done");
}

async fn get_case_count() -> Result<u32, Box<dyn std::error::Error>> {
  let url = format!("ws://{HOST}:{PORT}/getCaseCount");
  let (mut ws, _resp) = connect(&url, client_options()).await?;
  let mut count = 0u32;
  while let Some(result) = ws.next().await {
    match result {
      Ok(Message::Text(text)) => {
        count = text.trim().parse().unwrap_or(0);
      }
      Ok(Message::Binary(_)) => {}
      Err(_) => break,
    }
  }
  Ok(count)
}

async fn run_case(url: &str) -> Result<(), Box<dyn std::error::Error>> {
  let (mut ws, resp) = connect(url, client_options()).await?;
  let use_deflate = resp.deflate().is_some();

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

async fn update_reports() -> Result<(), Box<dyn std::error::Error>> {
  let url = format!("ws://{HOST}:{PORT}/updateReports?agent={AGENT}");
  let (mut ws, _resp) = connect(&url, client_options()).await?;
  while let Some(result) = ws.next().await {
    if result.is_err() {
      break;
    }
  }
  Ok(())
}
