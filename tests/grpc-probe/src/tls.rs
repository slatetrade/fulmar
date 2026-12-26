//! TLS certificate generation and PEM loading for `grpc-probe`.

use crate::base64::parse_pem_blocks;
use fulmar_net::{TlsClient, TlsServer};
use fulmar_proto::Version;
use fulmar_tls::rustls::{
  ClientConfig, RootCertStore,
  crypto::Identity,
  pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
  },
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use std::{fs, path::Path, sync::Arc};

/// Generates a test CA and leaf certificate for `localhost` (plus loopback IP literals and
/// standard gRPC interop override names), writing the certificate chain to `cert_path` and
/// the leaf PKCS#8 private key to `key_path`.
pub fn generate_certificate(cert_path: &Path, key_path: &Path) -> Result<(), String> {
  let mut ca_params =
    CertificateParams::new(Vec::<String>::new()).map_err(|err| format!("ca params: {err}"))?;
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "grpc-probe test CA");
  let ca_key = KeyPair::generate().map_err(|err| format!("ca key: {err}"))?;
  let issuer =
    CertifiedIssuer::self_signed(ca_params, ca_key).map_err(|err| format!("ca issuer: {err}"))?;

  let mut leaf_params = CertificateParams::new([
    "localhost".to_owned(),
    "127.0.0.1".to_owned(),
    "::1".to_owned(),
    "x.test.example.com".to_owned(),
    "foo.test.google.fr".to_owned(),
  ])
  .map_err(|err| format!("leaf params: {err}"))?;
  leaf_params
    .distinguished_name
    .push(DnType::CommonName, "localhost");
  let leaf_key = KeyPair::generate().map_err(|err| format!("leaf key: {err}"))?;
  let leaf = leaf_params
    .signed_by(&leaf_key, &issuer)
    .map_err(|err| format!("sign leaf cert: {err}"))?;

  let cert_pem = format!("{}{}", leaf.pem(), issuer.pem());
  let key_pem = leaf_key.serialize_pem();
  fs::write(cert_path, cert_pem).map_err(|err| format!("write {}: {err}", cert_path.display()))?;
  fs::write(key_path, key_pem).map_err(|err| format!("write {}: {err}", key_path.display()))?;
  Ok(())
}

/// Loads a [`TlsServer`] offering HTTP/2 (`h2`) from PEM certificate and private key files.
pub fn load_tls_server(cert_path: &Path, key_path: &Path) -> Result<TlsServer, String> {
  let cert_pem =
    fs::read_to_string(cert_path).map_err(|err| format!("read {}: {err}", cert_path.display()))?;
  let key_pem =
    fs::read_to_string(key_path).map_err(|err| format!("read {}: {err}", key_path.display()))?;

  let cert_blocks = parse_pem_blocks(&cert_pem, "CERTIFICATE")?;
  if cert_blocks.is_empty() {
    return Err(format!("no CERTIFICATE block in {}", cert_path.display()));
  }
  let certs: Vec<CertificateDer<'static>> =
    cert_blocks.into_iter().map(CertificateDer::from).collect();
  let key = parse_private_key(&key_pem)?;

  let identity = Identity::from_cert_chain(certs).map_err(|err| format!("cert chain: {err}"))?;
  let config = fulmar_tls::server_config_builder()
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), key)
    .map_err(|err| format!("server config: {err}"))?;
  TlsServer::from_config(config, &[Version::H2]).map_err(|err| format!("TlsServer: {err}"))
}

/// Loads a [`TlsClient`] trusting the PEM certificates in `ca_path`.
pub fn load_tls_client(ca_path: &Path) -> Result<TlsClient, String> {
  let pem =
    fs::read_to_string(ca_path).map_err(|err| format!("read {}: {err}", ca_path.display()))?;
  let blocks = parse_pem_blocks(&pem, "CERTIFICATE")?;
  if blocks.is_empty() {
    return Err(format!("no CERTIFICATE block in {}", ca_path.display()));
  }
  let mut roots = RootCertStore::empty();
  for der in blocks {
    roots
      .add(CertificateDer::from(der))
      .map_err(|err| format!("add root certificate: {err}"))?;
  }
  let config = ClientConfig::builder_with_details(
    fulmar_tls::default_provider(),
    Arc::new(fulmar_tls::SystemClock),
  )
  .with_root_certificates(roots)
  .with_no_client_auth()
  .map_err(|err| format!("client config: {err}"))?;
  Ok(TlsClient::from_config(Arc::new(config)))
}

fn parse_private_key(pem: &str) -> Result<PrivateKeyDer<'static>, String> {
  let pkcs8 = parse_pem_blocks(pem, "PRIVATE KEY")?;
  if let Some(der) = pkcs8.into_iter().next() {
    return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)));
  }
  let sec1 = parse_pem_blocks(pem, "EC PRIVATE KEY")?;
  if let Some(der) = sec1.into_iter().next() {
    return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)));
  }
  let pkcs1 = parse_pem_blocks(pem, "RSA PRIVATE KEY")?;
  if let Some(der) = pkcs1.into_iter().next() {
    return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)));
  }
  Err("no supported PRIVATE KEY block found in PEM".to_owned())
}
