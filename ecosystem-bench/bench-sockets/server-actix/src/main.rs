#![forbid(unsafe_code)]

use actix_web::{
  App, HttpRequest, HttpResponse, HttpServer,
  body::{BodySize, MessageBody},
  http::{Method, StatusCode, header::CONTENT_TYPE},
  web,
};
use bytes::Bytes;
use futures_util::StreamExt as _;
use rustls::{
  ServerConfig,
  crypto::aws_lc_rs::{cipher_suite::TLS13_AES_128_GCM_SHA256, default_provider},
  pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
  server::NoServerSessionStorage,
};
use socket_server_common::{
  Config, DOWN, LONG_LEN, Protocol, Result, SMALL, UP_16M_LEN, UP_LEN, ZERO_CHUNK,
};
use std::{
  convert::Infallible,
  path::Path,
  pin::Pin,
  sync::Arc,
  task::{Context, Poll},
};

fn tls(cert: &Path, key: &Path, protocol: Protocol) -> Result<ServerConfig> {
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
  config.alpn_protocols = vec![match protocol {
    Protocol::H1 => b"http/1.1".to_vec(),
    Protocol::H2 => b"h2".to_vec(),
  }];
  Ok(config)
}

struct ResponseBody {
  chunk: &'static [u8],
  remaining: usize,
}

impl MessageBody for ResponseBody {
  type Error = Infallible;

  fn size(&self) -> BodySize {
    BodySize::Sized(self.remaining as u64)
  }

  fn try_into_bytes(self) -> std::result::Result<Bytes, Self> {
    if self.remaining == self.chunk.len() {
      Ok(Bytes::from_static(self.chunk))
    } else {
      Err(self)
    }
  }

  fn poll_next(
    mut self: Pin<&mut Self>,
    _: &mut Context<'_>,
  ) -> Poll<Option<std::result::Result<Bytes, Infallible>>> {
    if self.remaining == 0 {
      return Poll::Ready(None);
    }
    let chunk: &'static [u8] = self.chunk;
    let size = self.remaining.min(chunk.len());
    self.remaining -= size;
    Poll::Ready(Some(Ok(Bytes::from_static(&chunk[..size]))))
  }
}

fn response(status: StatusCode, chunk: &'static [u8], length: usize) -> HttpResponse<ResponseBody> {
  HttpResponse::build(status)
    .insert_header((CONTENT_TYPE, "application/octet-stream"))
    .message_body(ResponseBody {
      chunk,
      remaining: length,
    })
    .expect("valid response")
}

async fn handle(request: HttpRequest, mut payload: web::Payload) -> HttpResponse<ResponseBody> {
  let method = request.method();
  let path = request.path();
  if method == Method::GET && path == "/small" {
    return response(StatusCode::OK, &SMALL, SMALL.len());
  }
  if method == Method::GET && path == "/down" {
    return response(StatusCode::OK, &DOWN, DOWN.len());
  }
  if method == Method::GET && path == "/long" {
    return response(StatusCode::OK, &ZERO_CHUNK, LONG_LEN);
  }
  if method == Method::POST && (path == "/up" || path == "/up16m") {
    let expected = if path == "/up16m" { UP_16M_LEN } else { UP_LEN };
    let mut received = 0usize;
    while let Some(chunk) = payload.next().await {
      match chunk {
        Ok(chunk) => received = received.saturating_add(chunk.len()),
        Err(error) => {
          eprintln!("request body failed: {error}");
          return response(StatusCode::BAD_REQUEST, &[], 0);
        }
      }
    }
    if received == expected {
      return response(StatusCode::OK, &SMALL, SMALL.len());
    }
    return response(StatusCode::BAD_REQUEST, &[], 0);
  }
  response(StatusCode::NOT_FOUND, &[], 0)
}

#[actix_web::main]
async fn main() -> Result<()> {
  let Config {
    addr,
    protocol,
    tls: tls_files,
  } = socket_server_common::arguments()?;
  let server = HttpServer::new(|| App::new().default_service(web::route().to(handle)))
    .workers(2)
    .tcp_nodelay(true)
    .auto_h2c(protocol == Protocol::H2)
    .disable_signals();
  let server = match tls_files {
    Some((cert, key)) => server.bind_rustls_0_23(addr, tls(&cert, &key, protocol)?)?,
    None => server.bind(addr)?,
  };
  socket_server_common::start_counter();
  server.run().await?;
  Ok(())
}
