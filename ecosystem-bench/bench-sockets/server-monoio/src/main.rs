#![forbid(unsafe_code)]

use bytes::Bytes;
use http::{Method, Response, StatusCode, Version, header::CONTENT_TYPE};
use monoio::{
  io::{AsyncReadRent, AsyncWriteRent, Split, sink::SinkExt as _, stream::Stream as _},
  net::TcpListener,
};
use monoio_http::{
  common::{body::Body as _, request::Request},
  h1::{
    codec::{ServerCodec, decoder::FillPayload as _},
    payload::{FixedPayload, Payload},
  },
};
use monoio_rustls::TlsAcceptor;
use rustls::{
  ServerConfig,
  crypto::aws_lc_rs::{cipher_suite::TLS13_AES_128_GCM_SHA256, default_provider},
  pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
  server::NoServerSessionStorage,
};
use socket_server_common::{Config, DOWN, Protocol, Result, SMALL, UP_16M_LEN, UP_LEN};
use std::{path::Path, sync::Arc};

fn tls(cert: &Path, key: &Path) -> Result<TlsAcceptor> {
  let certs: Vec<CertificateDer<'static>> =
    CertificateDer::pem_file_iter(cert)?.collect::<std::result::Result<_, _>>()?;
  let key = PrivateKeyDer::from_pem_file(key)?;
  let mut provider = default_provider();
  provider.cipher_suites = vec![TLS13_AES_128_GCM_SHA256];
  let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
  config.session_storage = Arc::new(NoServerSessionStorage {});
  config.send_tls13_tickets = 0;
  config.alpn_protocols = vec![b"http/1.1".to_vec()];
  Ok(TlsAcceptor::from(Arc::new(config)))
}

fn response(status: StatusCode, bytes: &'static [u8]) -> Response<Payload> {
  Response::builder()
    .status(status)
    .version(Version::HTTP_11)
    .header(CONTENT_TYPE, "application/octet-stream")
    .body(Payload::Fixed(FixedPayload::new(Bytes::from_static(bytes))))
    .expect("valid response")
}

async fn handle(request: Request) -> Response<Payload> {
  let method = request.method();
  let path = request.uri().path();
  if method == Method::GET && path == "/small" {
    return response(StatusCode::OK, &SMALL);
  }
  if method == Method::GET && path == "/down" {
    return response(StatusCode::OK, &DOWN);
  }
  if method == Method::GET && path == "/long" {
    return response(StatusCode::NOT_IMPLEMENTED, &[]);
  }
  if method == Method::POST && (path == "/up" || path == "/up16m") {
    let expected = if path == "/up16m" { UP_16M_LEN } else { UP_LEN };
    let mut body = request.into_body();
    let mut received = 0usize;
    while let Some(chunk) = body.next_data().await {
      match chunk {
        Ok(chunk) => received = received.saturating_add(chunk.len()),
        Err(error) => {
          eprintln!("request body failed: {error}");
          return response(StatusCode::BAD_REQUEST, &[]);
        }
      }
    }
    if received == expected {
      return response(StatusCode::OK, &SMALL);
    }
    return response(StatusCode::BAD_REQUEST, &[]);
  }
  response(StatusCode::NOT_FOUND, &[])
}

async fn connection<I>(stream: I)
where
  I: Split + AsyncReadRent + AsyncWriteRent + 'static,
{
  let mut codec = ServerCodec::new(stream);
  while let Some(request) = codec.next().await {
    let request = match request {
      Ok(request) => request,
      Err(error) => {
        eprintln!("request failed: {error}");
        return;
      }
    };
    if let Err(error) = codec.fill_payload().await {
      eprintln!("request body failed: {error}");
      return;
    }
    if let Err(error) = codec.send_and_flush(handle(request).await).await {
      eprintln!("response failed: {error}");
      return;
    }
  }
}

async fn worker() -> Result<()> {
  let Config {
    addr,
    protocol,
    tls: tls_files,
  } = socket_server_common::arguments()?;
  if protocol != Protocol::H1 {
    return Err("monoio-http benchmark supports HTTP/1.1 only".into());
  }
  let acceptor = tls_files.map(|(cert, key)| tls(&cert, &key)).transpose()?;
  let listener = TcpListener::bind(addr)?;
  #[cfg(feature = "count")]
  {
    static START: std::sync::Once = std::sync::Once::new();
    START.call_once(socket_server_common::start_counter);
  }
  loop {
    let (stream, _) = listener.accept().await?;
    stream.set_nodelay(true)?;
    let acceptor = acceptor.clone();
    monoio::spawn(async move {
      match acceptor {
        Some(acceptor) => match acceptor.accept(stream).await {
          Ok(stream) => connection(stream).await,
          Err(error) => eprintln!("TLS handshake failed: {error}"),
        },
        None => connection(stream).await,
      }
    });
  }
}

#[monoio::main(threads = 2)]
async fn main() {
  if let Err(error) = worker().await {
    eprintln!("server failed: {error}");
    std::process::exit(1);
  }
}
