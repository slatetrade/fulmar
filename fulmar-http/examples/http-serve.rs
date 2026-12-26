//! Live HTTP echo server driving [`fulmar_http::serve`] over `tokio`.
//!
//! Usage:
//! - Plaintext: `http-serve [port]` (default port `8080`, or `$PORT`)
//! - TLS:       `http-serve <port> <cert.pem> <key.pem>` (requires `tls-ring` or `tls-aws-lc-rs`)
//!
//! Stops on `Ctrl-C` (`SIGINT`) and prints the count of connections still open at the end of
//! `drain` (`0` when every in-flight request finished cleanly) to stdout.
#![forbid(unsafe_code)]

use agnostic_net::TcpListener as _;
use fulmar_http::{
  AcceptorOptions, ErrorKind, Limits, Request, Response, StatusCode, serve,
  tokio::{Exchange, ServeOptions, ServerOptions},
};
use std::{
  env,
  net::{Ipv4Addr, SocketAddr},
};

type TokioNet = agnostic_net::tokio::Net;

const MAX_BODY: usize = 2 * 1024 * 1024;

/// Returns `true` if the request carries any `expect` field containing an empty list or any
/// expectation token other than `100-continue`.
fn has_unknown_expect(req: &Request) -> bool {
  for value in req.head().fields().get_all("expect") {
    let mut saw_any = false;
    for part in value.split(|&b| b == b',') {
      let token = part.trim_ascii();
      if token.is_empty() {
        continue;
      }
      saw_any = true;
      if !token.eq_ignore_ascii_case(b"100-continue") {
        return true;
      }
    }
    if !saw_any {
      return true;
    }
  }
  false
}

async fn handle_exchange(exchange: Exchange) {
  let (req, resp) = exchange.into_parts();

  if has_unknown_expect(&req) {
    let answer = Response::new(StatusCode::EXPECTATION_FAILED)
      .with_field("connection", "close")
      .expect("valid static connection header");
    let _ = resp.respond(answer).await;
    return;
  }

  match req.into_body().collect(MAX_BODY).await {
    Ok(body) => {
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body(body))
        .await;
    }
    Err(err) => {
      let status = match err.kind() {
        ErrorKind::Refused(_) => Some(StatusCode::CONTENT_TOO_LARGE),
        ErrorKind::Timeout(_) => Some(StatusCode::REQUEST_TIMEOUT),
        ErrorKind::Protocol => Some(StatusCode::BAD_REQUEST),
        _ => None,
      };
      if let Some(status) = status {
        let answer = Response::new(status)
          .with_field("connection", "close")
          .expect("valid static connection header");
        let _ = resp.respond(answer).await;
      } else {
        drop(resp);
      }
    }
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
fn load_tls(cert_path: &str, key_path: &str) -> fulmar_http::TlsServer {
  use fulmar_http::{TlsServer, Version};
  use fulmar_tls::rustls::{
    crypto::Identity,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
  };
  use std::sync::Arc;

  let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
    .expect("open certificate PEM")
    .collect::<Result<Vec<_>, _>>()
    .expect("parse certificate PEM");
  let key = PrivateKeyDer::from_pem_file(key_path).expect("parse private key PEM");
  let identity = Arc::new(Identity::from_cert_chain(certs).expect("valid certificate chain"));
  let config = fulmar_tls::server_config_builder()
    .with_no_client_auth()
    .with_single_cert(identity, key)
    .expect("valid TLS server certificate and key");
  #[cfg(feature = "h2")]
  let versions = [Version::H2, Version::Http11];
  #[cfg(not(feature = "h2"))]
  let versions = [Version::Http11];
  TlsServer::from_config(config, &versions).expect("valid TlsServer")
}

#[tokio::main]
async fn main() {
  let mut args = env::args().skip(1);
  let port: u16 = args
    .next()
    .or_else(|| env::var("PORT").ok())
    .unwrap_or_else(|| "8080".to_owned())
    .parse()
    .expect("valid TCP port");
  let cert_path = args.next();
  let key_path = args.next();

  let accept = match (cert_path, key_path) {
    (None, None) => AcceptorOptions::new(),
    (Some(cert), Some(key)) => {
      #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
      {
        AcceptorOptions::new().with_tls(load_tls(&cert, &key))
      }
      #[cfg(not(any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
      {
        let _ = (cert, key);
        eprintln!("TLS requires building with `tls-ring` or `tls-aws-lc-rs`");
        std::process::exit(2);
      }
    }
    _ => {
      eprintln!("usage: http-serve [port [cert.pem key.pem]]");
      std::process::exit(2);
    }
  };

  let server_options = ServerOptions::new(accept)
    .expect("valid ServerOptions")
    .with_limits(Limits::server().with_max_body_bytes(Some(MAX_BODY as u64)));
  let serve_options = ServeOptions::new(server_options);

  let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
  let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind(addr)
    .await
    .expect("bind http-serve listener");
  eprintln!("http-serve listening on {addr}");

  let open = serve::<TokioNet, _, _, _>(listener, serve_options, handle_exchange, async {
    let _ = tokio::signal::ctrl_c().await;
  })
  .await;
  println!("{open}");
}
