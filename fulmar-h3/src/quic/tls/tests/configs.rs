//! Certificates and configurations.

use fulmar_tls::rustls::{
  ClientConfig, RootCertStore, ServerConfig,
  crypto::{CipherSuite, CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
  quic,
  server::WebPkiClientVerifier,
};
use quinn_proto::{Side, transport_parameters::TransportParameters};
use rcgen::{
  BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa, KeyPair,
};
use std::sync::{
  Arc,
  atomic::{AtomicUsize, Ordering},
};

/// The name in the server's certificate.
pub(super) const NAME: &str = "localhost";

pub(super) type Certified = (Arc<Identity<'static>>, PrivateKeyDer<'static>);

/// A certificate authority.
pub(super) struct Authority(CertifiedIssuer<'static, KeyPair>);

impl Authority {
  /// Each one has another name. With the same name the issuer of a certificate would be
  /// known to whoever trusts another authority, and only its key would be wrong.
  pub(super) fn new() -> Self {
    static NUMBER: AtomicUsize = AtomicUsize::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params
      .distinguished_name
      .push(DnType::CommonName, format!("authority {number}"));
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    Self(CertifiedIssuer::self_signed(params, key).unwrap())
  }

  /// A certificate for `names`.
  pub(super) fn issue(&self, names: &[&str]) -> Certified {
    let names: Vec<String> = names.iter().map(ToString::to_string).collect();
    let mut params = CertificateParams::new(names).unwrap();
    params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
    let key = KeyPair::generate().unwrap();
    let certificate: CertificateDer<'static> = params.signed_by(&key, &self.0).unwrap().into();
    let identity = Identity::from_cert_chain(vec![certificate]).unwrap();
    (Arc::new(identity), PrivateKeyDer::from(key))
  }

  /// A store that trusts this authority alone.
  pub(super) fn roots(&self) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(self.0.der().clone()).unwrap();
    Arc::new(roots)
  }
}

/// The configurations of a client and of the server that it trusts. A copy shares their
/// sessions.
#[derive(Clone)]
pub(super) struct Configs {
  pub(super) authority: Arc<Authority>,
  pub(super) client: ClientConfig,
  pub(super) server: ServerConfig,
}

impl Configs {
  pub(super) fn new(provider: &CryptoProvider) -> Self {
    Self::with_names(provider, &[NAME])
  }

  /// With a certificate for all of `names`, which makes it as long as one likes.
  pub(super) fn with_names(provider: &CryptoProvider, names: &[&str]) -> Self {
    let authority = Authority::new();
    let provider = Arc::new(provider.clone());
    let mut client = ClientConfig::builder(provider.clone())
      .with_root_certificates(authority.roots())
      .with_no_client_auth()
      .unwrap();
    client.alpn_protocols = vec![ApplicationProtocol::Http3];
    let (identity, key) = authority.issue(names);
    let mut server = ServerConfig::builder(provider)
      .with_no_client_auth()
      .with_single_cert(identity, key)
      .unwrap();
    server.alpn_protocols = vec![ApplicationProtocol::Http3];
    Self {
      authority: Arc::new(authority),
      client,
      server,
    }
  }

  /// The server asks for a certificate, and the client has one.
  pub(super) fn with_client_auth(provider: &CryptoProvider) -> Self {
    let configs = Self::new(provider);
    let client = configs.authority.issue(&["client.example"]);
    configs.with_client(provider, client)
  }

  /// The same, but the client's is from an authority that the server does not know.
  pub(super) fn with_unknown_client(provider: &CryptoProvider) -> Self {
    let client = Authority::new().issue(&["client.example"]);
    Self::new(provider).with_client(provider, client)
  }

  fn with_client(self, provider: &CryptoProvider, (identity, key): Certified) -> Self {
    let mut configs = self;
    let shared = Arc::new(provider.clone());
    let roots = configs.authority.roots();
    let protocols = configs.client.alpn_protocols.clone();
    configs.client = ClientConfig::builder(shared.clone())
      .with_root_certificates(roots.clone())
      .with_client_auth_cert(identity, key)
      .unwrap();
    configs.client.alpn_protocols = protocols.clone();
    let verifier = WebPkiClientVerifier::builder(roots, provider)
      .build()
      .unwrap();
    let (identity, key) = configs.authority.issue(&[NAME]);
    configs.server = ServerConfig::builder(shared)
      .with_client_cert_verifier(Arc::new(verifier))
      .with_single_cert(identity, key)
      .unwrap();
    configs.server.alpn_protocols = protocols;
    configs
  }

  /// Both sides allow early data.
  pub(super) fn with_early_data(provider: &CryptoProvider) -> Self {
    let mut configs = Self::new(provider);
    configs.client.enable_early_data = true;
    configs.server.max_early_data_size = u32::MAX;
    configs
  }
}

/// `provider` with the smallest key exchange, so that a flight is short.
pub(super) fn only_x25519(provider: &CryptoProvider) -> CryptoProvider {
  let mut provider = provider.clone();
  provider
    .kx_groups
    .to_mut()
    .retain(|group| group.name() == NamedGroup::X25519);
  assert_eq!(provider.kx_groups.len(), 1);
  provider
}

/// All suites of TLS 1.3.
pub(super) fn suites(provider: &CryptoProvider) -> Vec<quic::Suite> {
  let suites: Vec<_> = provider
    .tls13_cipher_suites
    .iter()
    .map(|suite| quic::Suite::try_from(*suite).unwrap())
    .collect();
  assert_eq!(suites.len(), 3);
  suites
}

pub(super) fn suite(provider: &CryptoProvider, name: CipherSuite) -> quic::Suite {
  *suites(provider)
    .iter()
    .find(|suite| suite.inner.common.suite == name)
    .unwrap()
}

/// Transport parameters of octets. Nobody else can make some: quinn-proto has no way to
/// set one by itself.
pub(super) fn parameters(octets: &[u8]) -> TransportParameters {
  // A client reads what a server may send, which is all of it.
  TransportParameters::read(Side::Client, &mut &*octets).unwrap()
}

/// What a client or a server of these tests sends: `initial_max_data` of 1,000,000 and
/// `initial_max_streams_bidi` of 7.
pub(super) const PARAMETERS: &[u8] = &[0x04, 0x04, 0x80, 0x0f, 0x42, 0x40, 0x08, 0x01, 0x07];
