//! A certificate authority for the tests with real certificates.

// Each test binary compiles this module, and uses a part of it.
#![allow(dead_code)]

use fulmar_tls::rustls::{
  RootCertStore,
  crypto::Identity,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use std::sync::Arc;

pub struct Authority(CertifiedIssuer<'static, KeyPair>);

/// A certificate, and the key that belongs to it.
pub type Certified = (Arc<Identity<'static>>, PrivateKeyDer<'static>);

impl Authority {
  pub fn new(name: &str) -> Self {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate().unwrap();
    Self(CertifiedIssuer::self_signed(params, key).unwrap())
  }

  /// A certificate for `name` that is good for a long time.
  pub fn issue(&self, name: &str) -> Certified {
    self.issue_until(name, 4_000)
  }

  /// One that ends with the year before `year`.
  pub fn issue_until(&self, name: &str, year: i32) -> Certified {
    let mut params = CertificateParams::new([name.to_owned()]).unwrap();
    params.not_after = rcgen::date_time_ymd(year, 1, 1);
    let key = KeyPair::generate().unwrap();
    let certificate: CertificateDer<'static> = params.signed_by(&key, &self.0).unwrap().into();
    let identity = Identity::from_cert_chain(vec![certificate]).unwrap();
    (Arc::new(identity), PrivateKeyDer::from(key))
  }

  /// A store that trusts this authority alone.
  pub fn roots(&self) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(self.0.der().clone()).unwrap();
    roots
  }

  pub fn pem(&self) -> String {
    self.0.pem()
  }

  /// Exposes the underlying CA issuer so tests can sign custom leaf parameters.
  pub fn issuer(&self) -> &CertifiedIssuer<'static, KeyPair> {
    &self.0
  }
}
