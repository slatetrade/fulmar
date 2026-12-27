#![forbid(unsafe_code)]

use rustls::{
  ClientConfig, RootCertStore,
  pki_types::{CertificateDer, pem::PemObject},
};
use std::sync::Arc;

pub fn client_config(ca: Option<&str>) -> Result<ClientConfig, String> {
  let mut roots = RootCertStore::empty();
  if let Some(path) = ca {
    for cert in CertificateDer::pem_file_iter(path).map_err(|e| e.to_string())? {
      roots
        .add(cert.map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    }
    if roots.is_empty() {
      return Err("the CA PEM contains no certificates".into());
    }
  }
  let mut provider = rustls::crypto::aws_lc_rs::default_provider();
  provider.cipher_suites = vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
  let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
  config.resumption = rustls::client::Resumption::disabled();
  Ok(config)
}
