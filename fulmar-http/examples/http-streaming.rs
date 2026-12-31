//! Streaming request upload (`Body::channel`), streaming response (`BodyWriter`), and trailers.
//!
//! Usage: `cargo run -p fulmar-http --example http-streaming`
#![forbid(unsafe_code)]

use agnostic_net::{Net, TcpListener as _};
use fulmar_http::{
  AcceptorOptions, Body, BodyLength, Bytes, ClientOptions, Error, Fields, Request, Response,
  StatusCode, Timeouts, serve,
  tokio::{ClientHandle, Exchange, ServeOptions, ServerOptions},
};
use std::{
  net::{Ipv4Addr, SocketAddr},
  time::Duration,
};
use tokio::sync::oneshot;

type TokioNet = agnostic_net::tokio::Net;

async fn stream_echo(exchange: Exchange) {
  let (request, responder) = exchange.into_parts();
  let mut incoming = request.into_body();

  let Ok(head) = Response::new(StatusCode::OK).with_field("trailer", "x-total-bytes") else {
    return;
  };
  let Ok(mut writer) = responder
    .start(head.map_body(|_| ()), BodyLength::Unknown)
    .await
  else {
    return;
  };

  let mut total: u64 = 0;
  while let Some(item) = incoming.data().await {
    let Ok(chunk) = item else {
      // Dropping `writer` without `finish` aborts/resets the response cleanly.
      return;
    };
    total = total.saturating_add(chunk.len() as u64);
    if writer.send(chunk).await.is_err() {
      return;
    }
  }

  let mut trailers = Fields::new();
  if trailers.append("x-total-bytes", total.to_string()).is_ok() {
    let _ = writer.finish(Some(&trailers)).await;
  } else {
    let _ = writer.finish(None).await;
  }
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
    stream_echo,
    async {
      let _ = stop_rx.await;
    },
  ));

  let client = ClientHandle::new(
    ClientOptions::new()
      .with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(10)))),
  )?;

  let (mut tx, body) = Body::channel(32 * 1024);
  let request = Request::post(&format!("http://{addr}/stream"))?.with_body(body);

  // Over HTTP/1.1 the caller drives the connection, so poll `send_request` concurrently with
  // feeding the channel.
  let send_future = client.send_request(request);
  let feed_future = async move {
    for part in [b"first-chunk\n".as_slice(), b"second-chunk\n".as_slice()] {
      if tx.send(Bytes::from(part.to_vec())).await.is_err() {
        return;
      }
    }
    tx.finish(None);
  };

  let (response, ()) = futures_util::join!(send_future, feed_future);
  let mut resp_body = response.map_err(Error::from)?.into_body();
  let mut received = Vec::new();
  while let Some(chunk) = resp_body.data().await {
    received.extend_from_slice(&chunk?);
  }
  let trailer_count = resp_body.trailers().and_then(|t| {
    t.get("x-total-bytes")
      .map(|v| String::from_utf8_lossy(v).into_owned())
  });

  println!(
    "streamed {} bytes back; trailer x-total-bytes={trailer_count:?}",
    received.len()
  );

  drop(client);
  let _ = stop_tx.send(());
  let _ = server_task.await?;
  Ok(())
}
