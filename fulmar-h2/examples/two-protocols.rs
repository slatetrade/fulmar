//! Two protocols (`h2` and `echo/1`) on one TLS port, routed by `TlsInfo::protocol`.
#![forbid(unsafe_code)]

use agnostic_net::{Net, TcpListener as _, tokio::Net as TokioNet};
use fulmar_h2::{Options, ServerConnection};
use fulmar_net::{Acceptor, AcceptorOptions, TlsServer};
use fulmar_proto::{Bytes, Response, StatusCode};
use fulmar_tls::rustls::{crypto::Identity, pki_types::PrivateKeyDer};
use futures_util::{AsyncReadExt, AsyncWriteExt};
use std::{net::SocketAddr, sync::Arc};

fn tls_server() -> TlsServer {
  let cert = rcgen::generate_simple_self_signed(["localhost".into()]).expect("cert");
  let id = Identity::from_cert_chain(vec![cert.cert.der().clone()]).expect("identity");
  let cfg = fulmar_tls::server_config_builder()
    .with_no_client_auth()
    .with_single_cert(Arc::new(id), PrivateKeyDer::from(cert.signing_key))
    .expect("server config");
  TlsServer::from_config_names(cfg, &[b"h2", b"echo/1"]).expect("alpn")
}

#[tokio::main]
async fn main() {
  let addr: SocketAddr = "127.0.0.1:8443".parse().expect("addr");
  let acceptor =
    Acceptor::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server())).expect("acceptor");
  let listener = <TokioNet as Net>::TcpListener::bind(addr)
    .await
    .expect("bind");
  let h2 = Arc::new(Options::server());
  while let Ok((tcp, _)) = listener.accept().await {
    let (acceptor, h2) = (acceptor.clone(), Arc::clone(&h2));
    tokio::spawn(async move {
      let Ok(mut stream) = acceptor.accept(tcp).await else {
        return;
      };
      match stream.info().tls().and_then(|t| t.protocol()) {
        Some(b"h2") => {
          if let Ok(mut conn) = ServerConnection::<TokioNet>::new(stream, &h2) {
            while let Ok(Some(ex)) = conn.next_request().await {
              let resp = Response::new(StatusCode::OK).with_body(Bytes::copy_from_slice(b"ok\n"));
              tokio::spawn(async move {
                let _ = ex.into_parts().1.respond(resp).await;
              });
            }
          }
        }
        Some(b"echo/1") => {
          let mut buf = [0u8; 4096];
          while let Ok(n) = stream.read(&mut buf).await
            && n > 0
            && stream.write_all(&buf[..n]).await.is_ok()
            && stream.flush().await.is_ok()
          {}
        }
        _ => {}
      }
    });
  }
}
