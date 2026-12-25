use super::*;
use crate::{RecordIo, RxEvent, VecRx, server_config_builder};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::{
  Connection, Error, ServerSide, SliceInput, Tcp,
  crypto::Identity,
  pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use std::{borrow::ToOwned, string::String, vec, vec::Vec};

/// What the loader returns when it has found `certs`, and could read everything.
fn loaded(certs: Vec<CertificateDer<'static>>) -> CertificateResult {
  let mut loaded = CertificateResult::default();
  loaded.certs = certs;
  loaded
}

fn garbage() -> CertificateDer<'static> {
  CertificateDer::from(vec![0x30; 20])
}

type Authority = CertifiedIssuer<'static, KeyPair>;

fn authority(name: &str) -> Authority {
  let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  params.distinguished_name.push(DnType::CommonName, name);
  CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// Lets a client with `config` meet a server whose certificate is from `authority`.
fn meet(config: ClientConfig, authority: &Authority) -> Result<RxEvent, RecordIoError> {
  let key = KeyPair::generate().unwrap();
  let params = CertificateParams::new(["fulmar.example".to_owned()]).unwrap();
  let certificate = params.signed_by(&key, authority).unwrap();
  let identity = Identity::from_cert_chain(vec![certificate.into()]).unwrap();
  let server = server_config_builder()
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), PrivateKeyDer::from(key))
    .unwrap();
  let mut server = Connection::<ServerSide, Tcp>::new(Arc::new(server)).unwrap();

  let name = ServerName::try_from("fulmar.example").unwrap();
  let mut out = Vec::new();
  let mut io = RecordIo::client(&Arc::new(config), name, None, &mut out).unwrap();
  let mut flight = Vec::new();
  server
    .read_tls(&mut SliceInput::new(&mut out), &mut flight)
    .handle_all(&mut Vec::new())
    .unwrap();
  out.clear();
  let mut rx = VecRx::new();
  rx.extend_from_slice(&flight);
  io.process(&mut rx, &mut out)
}

#[test]
fn a_store_without_an_anchor_is_an_error() {
  for certs in [vec![], vec![garbage()], vec![garbage(), garbage()]] {
    let refused = trusting(loaded(certs)).err();
    assert_eq!(refused, Some(RecordIoError::NoRoots));
  }
}

#[test]
fn a_company_s_root_is_trusted_and_garbage_is_counted() {
  let company = authority("a company");
  let root = company.der().clone();
  let certs = vec![garbage(), root, garbage()];
  let anchors = Anchors::from(loaded(certs.clone()));
  assert_eq!(anchors.roots.len(), 1);
  let counts = (anchors.added, anchors.unparsable, anchors.unread);
  assert_eq!(counts, (1, 2, 0));

  let config = trusting(loaded(certs)).unwrap();
  assert_eq!(meet(config.clone(), &company), Ok(RxEvent::Established));
  let refused = meet(config, &authority("somebody else"));
  assert!(matches!(
    refused,
    Err(RecordIoError::Tls(Error::InvalidCertificate(_)))
  ));
}

/// Nothing to trust now does not mean nothing to trust later.
#[test]
fn an_empty_store_is_read_again() {
  let cache = ConfigCache::new();
  let refused = cache.get_or_try_init(|| trusting(loaded(vec![])));
  assert_eq!(refused.unwrap_err(), RecordIoError::NoRoots);
  let root = authority("a company").der().clone();
  assert!(
    cache
      .get_or_try_init(|| trusting(loaded(vec![root])))
      .is_ok()
  );
}

/// This machine may have a store or none. Both answers are right, and the first is
/// kept.
#[test]
fn the_store_of_this_machine() {
  match platform_client_config() {
    Ok(config) => {
      let again = platform_client_config().unwrap();
      assert!(Arc::ptr_eq(&config, &again));
    }
    Err(error) => assert_eq!(error, RecordIoError::NoRoots),
  }
}
