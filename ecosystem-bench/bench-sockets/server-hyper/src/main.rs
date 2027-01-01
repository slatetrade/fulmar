#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt as _;
use hyper::{
  Method, Request, Response, StatusCode, body::Incoming, header::CONTENT_TYPE, service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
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
use tokio::{
  io::{AsyncRead, AsyncWrite},
  net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

fn tls(cert: &Path, key: &Path, protocol: Protocol) -> Result<TlsAcceptor> {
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
  Ok(TlsAcceptor::from(Arc::new(config)))
}

struct ResponseBody {
  chunk: &'static [u8],
  remaining: usize,
}

impl Body for ResponseBody {
  type Data = Bytes;
  type Error = Infallible;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    _: &mut Context<'_>,
  ) -> Poll<Option<std::result::Result<Frame<Bytes>, Infallible>>> {
    if self.remaining == 0 {
      return Poll::Ready(None);
    }
    let chunk: &'static [u8] = self.chunk;
    let size = self.remaining.min(chunk.len());
    self.remaining -= size;
    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&chunk[..size])))))
  }

  fn is_end_stream(&self) -> bool {
    self.remaining == 0
  }

  fn size_hint(&self) -> SizeHint {
    SizeHint::with_exact(self.remaining as u64)
  }
}

fn response(status: StatusCode, chunk: &'static [u8], length: usize) -> Response<ResponseBody> {
  Response::builder()
    .status(status)
    .header(CONTENT_TYPE, "application/octet-stream")
    .body(ResponseBody {
      chunk,
      remaining: length,
    })
    .expect("valid response")
}

async fn handle(
  request: Request<Incoming>,
) -> std::result::Result<Response<ResponseBody>, Infallible> {
  let method = request.method();
  let path = request.uri().path();
  if method == Method::GET && path == "/small" {
    return Ok(response(StatusCode::OK, &SMALL, SMALL.len()));
  }
  if method == Method::GET && path == "/down" {
    return Ok(response(StatusCode::OK, &DOWN, DOWN.len()));
  }
  if method == Method::GET && path == "/long" {
    return Ok(response(StatusCode::OK, &ZERO_CHUNK, LONG_LEN));
  }
  if method == Method::POST && (path == "/up" || path == "/up16m") {
    let expected = if path == "/up16m" { UP_16M_LEN } else { UP_LEN };
    let mut body = request.into_body();
    let mut received = 0usize;
    while let Some(frame) = body.frame().await {
      match frame {
        Ok(frame) => {
          if let Ok(data) = frame.into_data() {
            received = received.saturating_add(data.len());
          }
        }
        Err(error) => {
          eprintln!("request body failed: {error}");
          return Ok(response(StatusCode::BAD_REQUEST, &[], 0));
        }
      }
    }
    if received == expected {
      return Ok(response(StatusCode::OK, &SMALL, SMALL.len()));
    }
    return Ok(response(StatusCode::BAD_REQUEST, &[], 0));
  }
  Ok(response(StatusCode::NOT_FOUND, &[], 0))
}

async fn connection<I>(stream: I, protocol: Protocol) -> Result<()>
where
  I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let io = TokioIo::new(stream);
  match protocol {
    Protocol::H1 => {
      hyper::server::conn::http1::Builder::new()
        .serve_connection(io, service_fn(handle))
        .await?
    }
    Protocol::H2 => {
      hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(io, service_fn(handle))
        .await?
    }
  }
  Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
  let Config {
    addr,
    protocol,
    tls: tls_files,
  } = socket_server_common::arguments()?;
  let acceptor = tls_files
    .map(|(cert, key)| tls(&cert, &key, protocol))
    .transpose()?;
  let listener = TcpListener::bind(addr).await?;
  socket_server_common::start_counter();
  loop {
    let (stream, _) = listener.accept().await?;
    stream.set_nodelay(true)?;
    let acceptor = acceptor.clone();
    tokio::spawn(async move {
      let result = match acceptor {
        Some(acceptor) => match acceptor.accept(stream).await {
          Ok(stream) => connection(stream, protocol).await,
          Err(error) => Err(error.into()),
        },
        None => connection(stream, protocol).await,
      };
      if let Err(error) = result {
        eprintln!("connection failed: {error}");
      }
    });
  }
}
