//! One description of a client and a server, and the configurations of both rustls that
//! mean it.

use crate::{Provider, Tls};
use fulmar_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn_proto::crypto;
use rcgen::{
  BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa, KeyPair,
};
use std::sync::Arc;

/// The name in the server's certificate.
pub const NAME: &str = "localhost";

pub type MakeClient = Box<dyn Fn() -> Arc<dyn crypto::ClientConfig>>;

pub struct Setup {
  pub provider: Provider,
  /// The name that the client asks for.
  pub name: &'static str,
  /// What the client offers, and what the server takes.
  pub protocols: [&'static [u8]; 2],
  /// The server knows one group alone, and the client sends no key share for it before it
  /// is asked.
  pub retries_hello: bool,
  pub early_data: bool,
  /// The client's, if the server asks for one.
  pub client: Option<Certified>,
  pub server: Certified,
  authority: CertifiedIssuer<'static, KeyPair>,
  /// The one that the client trusts.
  trusted: CertificateDer<'static>,
}

pub struct Certified {
  certificate: CertificateDer<'static>,
  key: PrivateKeyDer<'static>,
}

impl Certified {
  pub fn certificate(&self) -> &[u8] {
    &self.certificate
  }
}

/// The client's groups for the key exchange, by their numbers: X25519MLKEM768, x25519 and
/// secp384r1. It sends key shares for the first two alone, if it knows them.
const CLIENT_GROUPS: &[u16] = &[0x11ec, 0x001d, 0x0018];

impl Setup {
  /// Either groups for which the client has sent a key share, or one for which it has not.
  ///
  /// rustls 0.23 ranks the groups by itself. A server of it that knew all three would ask
  /// for a share of secp384r1, and one of 0.24 would take what is there.
  fn server_groups(&self) -> &'static [u16] {
    if self.retries_hello {
      &[0x0018]
    } else {
      &[0x11ec, 0x001d]
    }
  }
}

/// Leaves those of `wanted` that are there, in its order.
fn choose<G>(groups: &mut Vec<G>, wanted: &[u16], number: impl Fn(&G) -> u16) {
  let place = |group: &G| wanted.iter().position(|one| *one == number(group));
  groups.retain(|group| place(group).is_some());
  groups.sort_by_key(place);
}

/// With another name it is an unknown issuer, and not a known one with a wrong key.
fn authority(name: &str) -> CertifiedIssuer<'static, KeyPair> {
  let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
  params.distinguished_name = DistinguishedName::new();
  params.distinguished_name.push(DnType::CommonName, name);
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

fn issue(authority: &CertifiedIssuer<'static, KeyPair>, name: &str, last_year: i32) -> Certified {
  let key = KeyPair::generate().unwrap();
  let mut params = CertificateParams::new([name.to_owned()]).unwrap();
  params.not_before = rcgen::date_time_ymd(2_000, 1, 1);
  params.not_after = rcgen::date_time_ymd(last_year, 1, 1);
  Certified {
    certificate: params.signed_by(&key, authority).unwrap().into(),
    key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
  }
}

impl Setup {
  /// A client and a server that understand each other.
  pub fn new(provider: Provider) -> Self {
    let authority = authority("known");
    Self {
      provider,
      name: NAME,
      protocols: [b"h3"; 2],
      retries_hello: false,
      early_data: false,
      client: None,
      server: issue(&authority, NAME, 4_000),
      trusted: authority.der().clone(),
      authority,
    }
  }

  /// The server's certificate has expired.
  pub fn expire(&mut self) {
    self.server = issue(&self.authority, NAME, 2_001);
  }

  /// The client trusts somebody else.
  pub fn distrust(&mut self) {
    self.trusted = authority("unknown").der().clone();
  }

  /// The server asks for a certificate, and the client has one.
  pub fn ask_client(&mut self) {
    self.client = Some(issue(&self.authority, "client.example", 4_000));
  }

  /// The same, but the client's is from an authority that the server does not know.
  pub fn ask_unknown_client(&mut self) {
    self.client = Some(issue(&authority("unknown"), "client.example", 4_000));
  }

  /// Makes the configuration for each connect. They share their tickets.
  pub fn client_config(&self, tls: Tls) -> MakeClient {
    match tls {
      Tls::Quinn => quinn::client(self),
      Tls::Fulmar => fulmar::client(self),
    }
  }

  /// The second one has the same tickets, and takes no early data.
  pub fn server_configs(&self, tls: Tls) -> [Arc<dyn crypto::ServerConfig>; 2] {
    match tls {
      Tls::Quinn => quinn::server(self),
      Tls::Fulmar => fulmar::server(self),
    }
  }
}

mod quinn {
  use super::*;
  use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
  use rustls_023::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs, ring},
    server::WebPkiClientVerifier,
    version::TLS13,
  };

  // That of ring has no post-quantum group, and is compared all the same.
  #[expect(deprecated)]
  fn provider(provider: Provider, groups: &[u16]) -> Arc<CryptoProvider> {
    let mut provider = match provider {
      Provider::Ring => ring::default_provider(),
      Provider::AwsLcRs => aws_lc_rs::default_provider(),
    };
    choose(&mut provider.kx_groups, groups, |group| group.name().into());
    Arc::new(provider)
  }

  fn roots(root: &CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    roots
  }

  pub(super) fn client(setup: &Setup) -> MakeClient {
    let provider = provider(setup.provider, CLIENT_GROUPS);
    let builder = ClientConfig::builder_with_provider(provider)
      .with_protocol_versions(&[&TLS13])
      .unwrap()
      .with_root_certificates(roots(&setup.trusted));
    let mut config = match &setup.client {
      Some(own) => builder
        .with_client_auth_cert(vec![own.certificate.clone()], own.key.clone_key())
        .unwrap(),
      None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![setup.protocols[0].to_vec()];
    config.enable_early_data = setup.early_data;
    let config = Arc::new(QuicClientConfig::try_from(config).unwrap());
    Box::new(move || config.clone())
  }

  pub(super) fn server(setup: &Setup) -> [Arc<dyn crypto::ServerConfig>; 2] {
    let provider = provider(setup.provider, setup.server_groups());
    let builder = ServerConfig::builder_with_provider(provider.clone())
      .with_protocol_versions(&[&TLS13])
      .unwrap();
    let builder = if setup.client.is_some() {
      let roots = Arc::new(roots(setup.authority.der()));
      let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider).build();
      builder.with_client_cert_verifier(verifier.unwrap())
    } else {
      builder.with_no_client_auth()
    };
    let own = &setup.server;
    let mut config = builder
      .with_single_cert(vec![own.certificate.clone()], own.key.clone_key())
      .unwrap();
    config.alpn_protocols = vec![setup.protocols[1].to_vec()];
    config.max_early_data_size = if setup.early_data { u32::MAX } else { 0 };
    let mut without = config.clone();
    without.max_early_data_size = 0;
    [config, without].map(|config| -> Arc<dyn crypto::ServerConfig> {
      Arc::new(QuicServerConfig::try_from(config).unwrap())
    })
  }
}

mod fulmar {
  use super::*;
  use fulmar_h3::harness;
  use fulmar_tls::{
    rustls::{
      ClientConfig, RootCertStore, ServerConfig,
      crypto::{CryptoProvider, Identity},
      server::WebPkiClientVerifier,
    },
    rustls_aws_lc_rs, rustls_ring,
  };

  fn provider(provider: Provider, groups: &[u16]) -> Arc<CryptoProvider> {
    let mut provider = match provider {
      Provider::Ring => rustls_ring::DEFAULT_PROVIDER.clone(),
      Provider::AwsLcRs => rustls_aws_lc_rs::DEFAULT_PROVIDER.clone(),
    };
    let known = provider.kx_groups.to_mut();
    choose(known, groups, |group| group.name().into());
    Arc::new(provider)
  }

  fn roots(root: &CertificateDer<'static>) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    Arc::new(roots)
  }

  fn identity(own: &Certified) -> Arc<Identity<'static>> {
    Arc::new(Identity::from_cert_chain(vec![own.certificate.clone()]).unwrap())
  }

  pub(super) fn client(setup: &Setup) -> MakeClient {
    let builder = ClientConfig::builder(provider(setup.provider, CLIENT_GROUPS))
      .with_root_certificates(roots(&setup.trusted));
    let mut config = match &setup.client {
      Some(own) => builder.with_client_auth_cert(identity(own), own.key.clone_key()),
      None => builder.with_no_client_auth(),
    }
    .unwrap();
    config.alpn_protocols = vec![setup.protocols[0].into()];
    config.enable_early_data = setup.early_data;
    let config = Arc::new(config);
    Box::new(move || harness::client(config.clone()).unwrap())
  }

  pub(super) fn server(setup: &Setup) -> [Arc<dyn crypto::ServerConfig>; 2] {
    let provider = provider(setup.provider, setup.server_groups());
    let builder = ServerConfig::builder(provider.clone());
    let builder = if setup.client.is_some() {
      let roots = roots(setup.authority.der());
      let verifier = WebPkiClientVerifier::builder(roots, &provider).build();
      builder.with_client_cert_verifier(Arc::new(verifier.unwrap()))
    } else {
      builder.with_no_client_auth()
    };
    let own = &setup.server;
    let mut config = builder
      .with_single_cert(identity(own), own.key.clone_key())
      .unwrap();
    config.alpn_protocols = vec![setup.protocols[1].into()];
    config.max_early_data_size = if setup.early_data { u32::MAX } else { 0 };
    let mut without = config.clone();
    without.max_early_data_size = 0;
    [config, without].map(|config| harness::server(Arc::new(config)).unwrap())
  }
}
