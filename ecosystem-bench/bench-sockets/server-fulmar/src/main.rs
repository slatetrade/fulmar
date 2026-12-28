#![forbid(unsafe_code)]

use agnostic_net::TcpListener as _;
use fulmar_http::{
  AcceptorOptions, BodyLength, Bytes, Limits, Method, Response, StatusCode, TlsServer, Version,
  serve,
  tokio::{Exchange, ServeOptions, ServerOptions},
};
use fulmar_tls::{
  rustls::{
    ServerConfig,
    crypto::Identity,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{NoServerSessionStorage, Tls13Tickets},
  },
  rustls_aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
};
use socket_server_common::{Config, DOWN, LONG_LEN, Protocol, Result, SMALL, UP_LEN, ZERO_CHUNK};
use std::{borrow::Cow, future::pending, path::Path, sync::Arc, time::Duration};

type TokioNet = agnostic_net::tokio::Net;

fn tls(cert: &Path, key: &Path, protocol: Protocol) -> Result<TlsServer> {
  let certs: Vec<CertificateDer<'static>> =
    CertificateDer::pem_file_iter(cert)?.collect::<std::result::Result<_, _>>()?;
  let key = PrivateKeyDer::from_pem_file(key)?;
  let identity = Arc::new(Identity::from_cert_chain(certs)?);
  let mut provider = (*fulmar_tls::default_provider()).clone();
  provider.tls12_cipher_suites = Cow::Borrowed(&[]);
  provider.tls13_cipher_suites = Cow::Owned(vec![TLS13_AES_128_GCM_SHA256]);
  let mut config =
    ServerConfig::builder_with_details(Arc::new(provider), Arc::new(fulmar_tls::SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, key)?;
  config.session_storage = Arc::new(NoServerSessionStorage {});
  config.ticketer = None;
  config.send_tls13_tickets = Tls13Tickets { default: 0, max: 0 };
  let version = match protocol {
    Protocol::H1 => Version::Http11,
    Protocol::H2 => Version::H2,
  };
  Ok(TlsServer::from_config(config, &[version])?)
}

fn response(body: &'static [u8]) -> Response {
  Response::new(StatusCode::OK)
    .with_field("content-type", "application/octet-stream")
    .expect("valid content type")
    .with_body(body)
}

async fn handle(exchange: Exchange) {
  if let Err(error) = respond(exchange).await {
    eprintln!("response failed: {error}");
  }
}

async fn respond(exchange: Exchange) -> std::result::Result<(), fulmar_http::Error> {
  let (request, responder) = exchange.into_parts();
  let method = request.head().method();
  let path = request.head().path();
  if method == &Method::GET && path == "/delay" {
    tokio::time::sleep(Duration::from_millis(1)).await;
    return responder.respond(response(&SMALL)).await;
  }
  if method == &Method::POST && path == "/post200" {
    let body = request.into_body().collect(201).await?;
    if body.len() == 200 && body.iter().all(|&byte| byte == b'a') {
      return responder.respond(response(&SMALL)).await;
    }
    return responder
      .respond(Response::new(StatusCode::BAD_REQUEST))
      .await;
  }
  if method == &Method::GET && path == "/small" {
    return responder.respond(response(&SMALL)).await;
  }
  if method == &Method::GET && path == "/down" {
    return responder.respond(response(&DOWN)).await;
  }
  if method == &Method::GET && path == "/long" {
    let head = Response::new(StatusCode::OK)
      .with_field("content-type", "application/octet-stream")
      .expect("valid content type")
      .map_body(|_| ());
    let mut writer = responder
      .start(head, BodyLength::Exact(LONG_LEN as u64))
      .await?;
    let zeros =
      Bytes::try_from_static(&ZERO_CHUNK).unwrap_or_else(|| Bytes::copy_from_slice(&ZERO_CHUNK));
    for _ in 0..(LONG_LEN / ZERO_CHUNK.len()) {
      writer.send(zeros.clone()).await?;
    }
    return writer.finish(None).await;
  }
  if method == &Method::POST && path == "/up" {
    let mut body = request.into_body();
    let mut received = 0usize;
    while let Some(chunk) = body.data().await {
      received = received.saturating_add(chunk?.len());
    }
    if received == UP_LEN {
      return responder.respond(response(&SMALL)).await;
    }
    return responder
      .respond(Response::new(StatusCode::BAD_REQUEST))
      .await;
  }
  responder
    .respond(Response::new(StatusCode::NOT_FOUND))
    .await
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
  let Config {
    addr,
    protocol,
    tls: tls_files,
  } = socket_server_common::arguments()?;
  let accept = match tls_files {
    Some((cert, key)) => AcceptorOptions::new().with_tls(tls(&cert, &key, protocol)?),
    None => AcceptorOptions::new(),
  };
  let options = ServerOptions::new(accept)?
    .with_h2_prior_knowledge(protocol == Protocol::H2)
    .with_limits(Limits::server().with_max_body_bytes(Some(2 * 1024 * 1024)));
  let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind(addr).await?;
  socket_server_common::start_counter();
  let _ = serve::<TokioNet, _, _, _>(listener, ServeOptions::new(options), handle, pending()).await;
  Ok(())
}
