//! Proves that one `fulmar-net` acceptor serves both HTTP/2 (`fulmar-h2`) and a custom protocol
//! (`echo/1`) on the same TLS port, routing each connection by `TlsInfo::protocol`.

#![cfg(all(
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]

use agnostic_net::{Net, TcpListener as _};
use fulmar_h2::{ClientConnection, Options, ServerConnection};
use fulmar_net::{Acceptor, AcceptorOptions, DialOptions, Dialer, TlsClient, TlsServer};
use fulmar_proto::{Bytes, Origin, Request, Response, StatusCode, Version};
use fulmar_tls::rustls::{
  ClientConfig, RootCertStore,
  crypto::Identity,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use futures_util::{AsyncReadExt, AsyncWriteExt};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use std::{net::SocketAddr, sync::Arc};

type TokioNet = agnostic_net::tokio::Net;

fn tls_pair(names: &[&[u8]]) -> (TlsServer, TlsClient) {
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "two-protocols test CA");
  let ca_key = KeyPair::generate().expect("ca key");
  let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca issuer");

  let leaf_params = CertificateParams::new(["127.0.0.1".to_owned()]).expect("leaf params");
  let leaf_key = KeyPair::generate().expect("leaf key");
  let leaf_cert: CertificateDer<'static> = leaf_params
    .signed_by(&leaf_key, &issuer)
    .expect("sign leaf")
    .into();
  let identity = Identity::from_cert_chain(vec![leaf_cert]).expect("identity");
  let server_cfg = fulmar_tls::server_config_builder()
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), PrivateKeyDer::from(leaf_key))
    .expect("server config");
  let server =
    TlsServer::from_config_names(server_cfg, names).expect("TlsServer::from_config_names");

  let mut roots = RootCertStore::empty();
  roots.add(issuer.der().clone()).expect("add CA");
  let client_cfg = ClientConfig::builder_with_details(
    fulmar_tls::default_provider(),
    Arc::new(fulmar_tls::SystemClock),
  )
  .with_root_certificates(roots)
  .with_no_client_auth()
  .expect("client config");
  let client = TlsClient::from_config(Arc::new(client_cfg));
  (server, client)
}

#[tokio::test]
async fn one_port_serves_h2_and_echo_by_protocol() {
  let (tls_server, tls_client) = tls_pair(&[b"h2", b"echo/1"]);
  let acceptor =
    Acceptor::<TokioNet>::new(AcceptorOptions::new().with_tls(tls_server)).expect("acceptor");
  let addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
  let listener = <TokioNet as Net>::TcpListener::bind(addr)
    .await
    .expect("bind");
  let bound = listener.local_addr().expect("local addr");
  let h2_server_opts = Arc::new(Options::server());

  let server_task = tokio::spawn(async move {
    let mut handles = Vec::with_capacity(2);
    for _ in 0..2 {
      let (tcp, _) = listener.accept().await.expect("accept tcp");
      let acceptor = acceptor.clone();
      let h2_opts = Arc::clone(&h2_server_opts);
      handles.push(tokio::spawn(async move {
        let mut stream = acceptor.accept(tcp).await.expect("accept tls");
        match stream.info().tls().and_then(|tls| tls.protocol()) {
          Some(b"h2") => {
            assert_eq!(stream.info().version(), Some(Version::H2));
            let mut conn = ServerConnection::<TokioNet>::new(stream, &h2_opts).expect("h2 server");
            while let Ok(Some(ex)) = conn.next_request().await {
              tokio::spawn(async move {
                let (_req, responder) = ex.into_parts();
                let resp =
                  Response::new(StatusCode::OK).with_body(Bytes::copy_from_slice(b"from-h2"));
                let _ = responder.respond(resp).await;
              });
            }
          }
          Some(b"echo/1") => {
            assert_eq!(stream.info().version(), None);
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.expect("read echo");
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&buf[..n]);
            stream.write_all(&out).await.expect("write echo");
            stream.flush().await.expect("flush echo");
          }
          other => panic!("unexpected ALPN protocol: {other:?}"),
        }
      }));
    }
    for handle in handles {
      handle.await.expect("connection task");
    }
  });

  let dialer = Dialer::<TokioNet>::new(DialOptions::new().with_tls(tls_client)).expect("dialer");
  let origin = Origin::parse(&format!("https://{bound}")).expect("origin");

  // 1. HTTP/2 client on the shared port.
  let h2_stream = dialer.dial(&origin, &[Version::H2]).await.expect("dial h2");
  assert_eq!(h2_stream.info().version(), Some(Version::H2));
  assert_eq!(
    h2_stream.info().tls().and_then(|tls| tls.protocol()),
    Some(b"h2".as_slice())
  );
  let (client, driver) =
    ClientConnection::new::<TokioNet>(h2_stream, &Options::client()).expect("h2 client");
  let driver_task = tokio::spawn(driver);
  let req = Request::get(&format!("https://{bound}/hello")).expect("req");
  let resp = client.send_request(req).await.expect("send h2");
  assert_eq!(resp.status(), StatusCode::OK);
  let body = resp
    .into_body()
    .collect(1024)
    .await
    .expect("collect h2 body");
  assert_eq!(body, b"from-h2");
  drop(client);
  let _ = driver_task.await;

  // 2. Custom `echo/1` client on the same port.
  let mut echo_stream = dialer
    .dial_names(&origin, &[b"echo/1"])
    .await
    .expect("dial echo/1");
  assert_eq!(echo_stream.info().version(), None);
  assert_eq!(
    echo_stream.info().tls().and_then(|tls| tls.protocol()),
    Some(b"echo/1".as_slice())
  );
  echo_stream.write_all(b"hello").await.expect("write echo");
  echo_stream.flush().await.expect("flush echo");
  let mut reply = [0u8; 10];
  echo_stream
    .read_exact(&mut reply)
    .await
    .expect("read echo reply");
  assert_eq!(&reply, b"echo:hello");

  server_task.await.expect("server task");
}
