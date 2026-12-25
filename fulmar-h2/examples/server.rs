//! HTTP/2 server example over `fulmar_h2::ServerConnection` and `tokio`, used by the
//! `h2spec` conformance and HTTP/2 interoperability jobs.
//!
//! Usage: `server <address> [--tls]`
//!
//! - `/size/<n>`: answers with `n` octets.
//! - `/echo`: echoes the request body and sends the trailer `x-count` with its octet count.
//! - anything else: answers with `hello\n`.
#![forbid(unsafe_code)]

use agnostic_net::{Net, TcpListener as _};
use fulmar_h2::{Exchange, Options, ServerConnection};
use fulmar_net::{Acceptor, AcceptorOptions, TcpOptions};
use fulmar_proto::{BodyLength, Bytes, Fields, Response, StatusCode};
use std::{env, net::SocketAddr, sync::Arc};

type TokioNet = agnostic_net::tokio::Net;

const STREAM_CHUNK: usize = 16 * 1024;
const INLINE_SIZE_LIMIT: usize = 64 * 1024;

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
fn build_tls_server() -> fulmar_net::TlsServer {
  use fulmar_proto::Version;
  use fulmar_tls::rustls::{
    crypto::Identity,
    pki_types::{CertificateDer, PrivateKeyDer},
  };
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

  let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "fulmar-h2 example CA");
  let ca_key = KeyPair::generate().expect("ca key");
  let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca issuer");
  std::fs::write("cert.pem", issuer.pem()).expect("write cert.pem");

  let leaf_params = CertificateParams::new(["localhost".to_owned()]).expect("leaf params");
  let leaf_key = KeyPair::generate().expect("leaf key");
  let leaf_cert: CertificateDer<'static> = leaf_params
    .signed_by(&leaf_key, &issuer)
    .expect("sign localhost cert")
    .into();
  let identity = Identity::from_cert_chain(vec![leaf_cert]).expect("identity");
  let config = fulmar_tls::server_config_builder()
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), PrivateKeyDer::from(leaf_key))
    .expect("rustls server config");
  fulmar_net::TlsServer::from_config(config, &[Version::H2]).expect("TlsServer::from_config")
}

async fn handle_exchange(mut exchange: Exchange) {
  if exchange.error().is_some() {
    return;
  }
  let path = exchange.request().head().path().to_owned();

  if path == "/echo" {
    exchange.set_max_body(None);
    let (req, responder) = exchange.into_parts();
    let mut body = req.into_body();

    // Read the first piece before starting the response so `Expect: 100-continue` fires first.
    let first = match body.data().await {
      Some(Ok(chunk)) => Some(chunk),
      Some(Err(_)) => return,
      None => None,
    };

    let head = match Response::new(StatusCode::OK).with_field("trailer", "x-count") {
      Ok(resp) => resp.map_body(|_| ()),
      Err(_) => return,
    };
    let Ok(mut writer) = responder.start(head, BodyLength::Unknown).await else {
      return;
    };

    let mut count: u64 = 0;
    if let Some(chunk) = first {
      count = count.saturating_add(chunk.len() as u64);
      if writer.send(chunk).await.is_err() {
        return;
      }
      while let Some(item) = body.data().await {
        let Ok(chunk) = item else {
          return;
        };
        count = count.saturating_add(chunk.len() as u64);
        if writer.send(chunk).await.is_err() {
          return;
        }
      }
    }

    let mut trailers = Fields::new();
    if trailers.append("x-count", count.to_string()).is_ok() {
      let _ = writer.finish(Some(&trailers)).await;
    } else {
      let _ = writer.finish(None).await;
    }
    return;
  }

  let (req, responder) = exchange.into_parts();
  let mut body = req.into_body();
  while let Some(item) = body.data().await {
    if item.is_err() {
      return;
    }
  }

  if let Some(size_str) = path.strip_prefix("/size/")
    && let Ok(n) = size_str.parse::<usize>()
  {
    if n <= INLINE_SIZE_LIMIT {
      let resp = Response::new(StatusCode::OK).with_body(Bytes::from(vec![b'a'; n]));
      let _ = responder.respond(resp).await;
    } else {
      let head = Response::new(StatusCode::OK).map_body(|_| ());
      let Ok(mut writer) = responder.start(head, BodyLength::Exact(n as u64)).await else {
        return;
      };
      let chunk = Bytes::from(vec![b'a'; STREAM_CHUNK]);
      let mut rem = n;
      while rem > 0 {
        let take = rem.min(STREAM_CHUNK);
        let piece = if take == STREAM_CHUNK {
          chunk.clone()
        } else {
          Bytes::from(vec![b'a'; take])
        };
        if writer.send(piece).await.is_err() {
          return;
        }
        rem = rem.saturating_sub(take);
      }
      let _ = writer.finish(None).await;
    }
    return;
  }

  let resp = match Response::new(StatusCode::OK).with_field("content-type", "text/plain") {
    Ok(r) => r.with_body(Bytes::from(b"hello\n".to_vec())),
    Err(_) => Response::new(StatusCode::OK).with_body(Bytes::from(b"hello\n".to_vec())),
  };
  let _ = responder.respond(resp).await;
}

#[tokio::main]
async fn main() {
  let mut addr_arg: Option<String> = None;
  let mut use_tls = false;
  for arg in env::args().skip(1) {
    if arg == "--tls" {
      use_tls = true;
    } else if addr_arg.is_none() {
      addr_arg = Some(arg);
    }
  }

  let addr: SocketAddr = addr_arg
    .as_deref()
    .unwrap_or("127.0.0.1:8090")
    .parse()
    .expect("valid socket address");

  let tcp_opts = TcpOptions::new().with_notsent_lowat(Some(131_072));
  let acceptor_opts = AcceptorOptions::new().with_tcp(tcp_opts);

  #[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  let acceptor_opts = if use_tls {
    acceptor_opts.with_tls(build_tls_server())
  } else {
    acceptor_opts
  };

  #[cfg(not(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs")))]
  if use_tls {
    eprintln!("--tls requires a TLS feature (tls, tls-ring, or tls-aws-lc-rs)");
    std::process::exit(2);
  }

  let acceptor = Acceptor::<TokioNet>::new(acceptor_opts).expect("acceptor");
  let h2_options = Arc::new(Options::server());
  let listener = <TokioNet as Net>::TcpListener::bind(addr)
    .await
    .expect("bind server listener");

  let scheme = if use_tls { "https" } else { "http" };
  eprintln!("fulmar-h2 example server listening on {scheme}://{addr}");

  loop {
    let Ok((tcp, _peer)) = listener.accept().await else {
      continue;
    };
    let acceptor = acceptor.clone();
    let h2_options = Arc::clone(&h2_options);
    tokio::spawn(async move {
      let Ok(stream) = acceptor.accept(tcp).await else {
        return;
      };
      let Ok(mut conn) = ServerConnection::<TokioNet>::new(stream, &h2_options) else {
        return;
      };
      while let Ok(Some(exchange)) = conn.next_request().await {
        tokio::spawn(handle_exchange(exchange));
      }
    });
  }
}
