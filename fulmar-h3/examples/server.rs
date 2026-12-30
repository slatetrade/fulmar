//! HTTP/3 server example over `fulmar_h3::ServerEndpoint` and `tokio`.
//!
//! Usage: `server [address] [shards]`
//!
//! - `/size/<n>`: answers with `n` octets.
//! - `/echo`: echoes the request body and sends the trailer `x-count` with its octet count.
//! - anything else: answers with `hello\n`.
//!
//! Press Ctrl-C to stop gracefully within 10 s; prints the count of connections not yet ended.
#![forbid(unsafe_code)]

use core::time::Duration;
use fulmar_h3::{Exchange, ServerEndpoint, ServerOptions, bind_shards, tokio::TokioUdp};
use fulmar_proto::{BodyLength, Bytes, Fields, Response, StatusCode};
use fulmar_tls::rustls::{
  crypto::Identity,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use std::{env, net::SocketAddr, sync::Arc};

const STREAM_CHUNK: usize = 16 * 1024;
const INLINE_SIZE_LIMIT: usize = 64 * 1024;

fn build_tls_server() -> Arc<fulmar_tls::rustls::ServerConfig> {
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "fulmar-h3 example CA");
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
  Arc::new(fulmar_tls::quic_server_config(&config))
}

async fn handle_exchange(mut exchange: Exchange) {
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
  let addr: SocketAddr = env::args()
    .nth(1)
    .as_deref()
    .unwrap_or("127.0.0.1:4433")
    .parse()
    .expect("valid socket address");

  let shards: usize = env::args()
    .nth(2)
    .as_deref()
    .unwrap_or("1")
    .parse()
    .expect("valid shard count");

  let sockets = bind_shards(addr, shards).expect("bind server UDP sockets");
  let options = ServerOptions::new(build_tls_server());
  let (mut endpoint, drivers) =
    ServerEndpoint::new::<TokioUdp>(sockets, options).expect("create ServerEndpoint");
  let local_addr = endpoint.local_addr();
  let handle = endpoint.handle();

  for driver in drivers {
    tokio::spawn(driver);
  }

  eprintln!("fulmar-h3 example server listening on https://{local_addr} ({shards} shard(s))");

  let shutdown_handle = handle.clone();
  let stopper = tokio::spawn(async move {
    let _ = tokio::signal::ctrl_c().await;
    shutdown_handle
      .shutdown(Some(Duration::from_secs(10)))
      .await
  });

  while let Some(mut conn) = endpoint.accept().await {
    tokio::spawn(async move {
      while let Ok(Some(exchange)) = conn.next_request().await {
        tokio::spawn(handle_exchange(exchange));
      }
    });
  }

  drop(endpoint);
  if let Ok(left) = stopper.await {
    eprintln!("fulmar-h3 example server stopped; remaining connections: {left}");
  }
}
