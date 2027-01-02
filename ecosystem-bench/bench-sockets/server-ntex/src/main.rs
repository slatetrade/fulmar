#![forbid(unsafe_code)]

use ntex::{
  SharedCfg,
  http::{
    HttpServiceConfig, KeepAlive, Method, StatusCode,
    body::{Body, BodySize, MessageBody},
    header::CONTENT_TYPE,
  },
  time::Seconds,
  util::{Bytes, stream_recv},
  web::{self, HttpRequest, HttpResponse},
};
use rustls::{
  ServerConfig,
  crypto::aws_lc_rs::{cipher_suite::TLS13_AES_128_GCM_SHA256, default_provider},
  pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
  server::NoServerSessionStorage,
};
use socket_server_common::{Config, DOWN, LONG_LEN, Protocol, Result, SMALL, UP_LEN, ZERO_CHUNK};
use std::{
  error::Error as StdError,
  path::Path,
  rc::Rc,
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
  fn size(&self) -> BodySize {
    BodySize::Sized(self.remaining as u64)
  }

  fn poll_next_chunk(
    &mut self,
    _: &mut Context<'_>,
  ) -> Poll<Option<std::result::Result<Bytes, Rc<dyn StdError>>>> {
    if self.remaining == 0 {
      return Poll::Ready(None);
    }
    let chunk: &'static [u8] = self.chunk;
    let size = self.remaining.min(chunk.len());
    self.remaining -= size;
    Poll::Ready(Some(Ok(Bytes::from_static(&chunk[..size]))))
  }
}

fn response(status: StatusCode, chunk: &'static [u8], length: usize) -> HttpResponse {
  let mut builder = HttpResponse::builder(status);
  builder.header(CONTENT_TYPE, "application/octet-stream");
  if length == chunk.len() {
    builder.body(Bytes::from_static(chunk))
  } else {
    builder.body(Body::from_message(ResponseBody {
      chunk,
      remaining: length,
    }))
  }
}

async fn handle(request: HttpRequest, mut payload: web::types::Payload) -> HttpResponse {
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
  if method == Method::POST && path == "/up" {
    let mut received = 0usize;
    while let Some(chunk) = stream_recv(&mut payload).await {
      match chunk {
        Ok(chunk) => received = received.saturating_add(chunk.len()),
        Err(error) => {
          eprintln!("request body failed: {error}");
          return response(StatusCode::BAD_REQUEST, &[], 0);
        }
      }
    }
    if received == UP_LEN {
      return response(StatusCode::OK, &SMALL, SMALL.len());
    }
    return response(StatusCode::BAD_REQUEST, &[], 0);
  }
  response(StatusCode::NOT_FOUND, &[], 0)
}

#[ntex::main]
async fn main() -> Result<()> {
  let Config {
    addr,
    protocol,
    tls: tls_files,
  } = socket_server_common::arguments()?;
  let cfg = SharedCfg::new("http")
    .add(HttpServiceConfig::new().set_keepalive(KeepAlive::Timeout(Seconds(75))))
    .build();
  if protocol == Protocol::H2 && tls_files.is_none() {
    let server =
      ntex::server::build()
        .workers(2)
        .disable_signals()
        .bind("h2", addr, cfg, async |_| {
          ntex::http::HttpService::h2(
            web::App::<()>::new()
              .default_service(web::to(handle))
              .build(),
          )
        })?;
    socket_server_common::start_counter();
    server.run().await?;
    return Ok(());
  }
  let server =
    web::HttpServer::new(async |_| web::App::<()>::new().default_service(web::to(handle)))
      .workers(2)
      .disable_signals();
  let server = match tls_files {
    Some((cert, key)) => server.bind_rustls(addr, &tls(&cert, &key, protocol)?, cfg)?,
    None => server.bind(addr, cfg)?,
  };
  socket_server_common::start_counter();
  server.run().await?;
  Ok(())
}
