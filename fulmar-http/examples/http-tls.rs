//! Self-contained loopback TLS server and client with ALPN negotiation.
//!
//! Usage: `cargo run -p fulmar-http --features tokio,tls,h2 --example http-tls`
#![forbid(unsafe_code)]

use agnostic_net::{Net, TcpListener as _};
use fulmar_http::{
  AcceptorOptions, ClientOptions, DialOptions, Error, Request, Response, StatusCode, Timeouts,
  TlsClient, TlsServer, Version, serve,
  tokio::{ClientHandle, ServeOptions, ServerOptions},
};
use fulmar_tls::{
  SystemClock,
  rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::Identity,
    pki_types::{CertificateDer, PrivateKeyDer},
  },
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use std::{
  net::{Ipv4Addr, SocketAddr},
  sync::Arc,
  time::Duration,
};
use tokio::sync::oneshot;

type TokioNet = agnostic_net::tokio::Net;

fn build_ephemeral_tls() -> Result<(TlsClient, TlsServer), Box<dyn std::error::Error + Send + Sync>>
{
  let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "fulmar-http example CA");
  let ca_key = KeyPair::generate()?;
  let issuer = CertifiedIssuer::self_signed(ca_params, ca_key)?;

  let leaf_params = CertificateParams::new(["localhost".to_owned()])?;
  let leaf_key = KeyPair::generate()?;
  let leaf_cert: CertificateDer<'static> = leaf_params.signed_by(&leaf_key, &issuer)?.into();
  let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert])?);

  let mut roots = RootCertStore::empty();
  roots.add(issuer.der().clone())?;

  let provider = fulmar_tls::default_provider();
  let client_cfg = ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
    .with_root_certificates(roots)
    .with_no_client_auth()?;
  let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_no_client_auth()
    .with_single_cert(identity, PrivateKeyDer::from(leaf_key))?;

  #[cfg(feature = "h2")]
  let alpn = [Version::H2, Version::Http11];
  #[cfg(not(feature = "h2"))]
  let alpn = [Version::Http11];

  Ok((
    TlsClient::from_config(Arc::new(client_cfg)),
    TlsServer::from_config(server_cfg, &alpn)?,
  ))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let (tls_client, tls_server) = build_ephemeral_tls()?;

  let accept = AcceptorOptions::new()
    .with_tls(tls_server)
    .with_tls_timeout(Some(Duration::from_secs(10)));
  let server_options = ServerOptions::new(accept)?;
  let serve_options = ServeOptions::new(server_options);

  let listener =
    <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
  let port = listener.local_addr()?.port();
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let server_task = tokio::spawn(serve::<TokioNet, _, _, _>(
    listener,
    serve_options,
    |exchange| async move {
      let (_req, responder) = exchange.into_parts();
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body("hello over TLS"))
        .await;
    },
    async {
      let _ = stop_rx.await;
    },
  ));

  let client = ClientHandle::new(
    ClientOptions::new()
      .with_dial(DialOptions::new().with_tls(tls_client))
      .with_https_only(true)
      .with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(10)))),
  )?;

  let response = client
    .send_request(Request::get(&format!("https://localhost:{port}/"))?)
    .await
    .map_err(Error::from)?;
  let version = response.head().version();
  let tls_version = response.info().and_then(|i| i.tls()).map(|t| t.version());
  let body = response.into_body().collect(64 * 1024).await?;
  println!(
    "negotiated HTTP={version:?}, TLS={tls_version:?}, body={}",
    String::from_utf8_lossy(&body)
  );

  drop(client);
  let _ = stop_tx.send(());
  let still_open = server_task.await?;
  println!("server drained cleanly; still_open={still_open}");
  Ok(())
}
