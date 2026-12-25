//! The configurations that the crate builds, and their copies for HTTP/3.
#![cfg(all(feature = "std", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]

use fulmar_tls::{
  RecordIo, RecordIoError, RxEvent, VecRx, default_client_config, default_provider,
  default_quic_client_config, quic_client_config, quic_server_config,
  rustls::{
    ClientConfig, Connection, Error, HandshakeKind, RootCertStore, ServerConfig, ServerSide,
    SliceInput, Tcp,
    client::{Resumption, WebPkiServerVerifier},
    crypto::Identity,
    enums::ApplicationProtocol,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::NoServerSessionStorage,
    time_provider::TimeProvider,
  },
  server_config_builder,
};
use std::{mem, sync::Arc};

const NAME: &str = "fulmar.example";

/// A certificate for [`NAME`] that its own key has signed.
fn certificate() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
  let certified = rcgen::generate_simple_self_signed([NAME.to_owned()]).unwrap();
  let key = PrivateKeyDer::from(certified.signing_key);
  (certified.cert.der().clone(), key)
}

fn server_config(
  certificate: &CertificateDer<'static>,
  key: &PrivateKeyDer<'static>,
) -> ServerConfig {
  let identity = Identity::from_cert_chain(vec![certificate.clone()]).unwrap();
  server_config_builder()
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), key.clone_key())
    .unwrap()
}

/// `config`, which trusts `certificate` alone in place of its roots. All else is
/// the same, the session store included.
fn trusting(config: &ClientConfig, certificate: &CertificateDer<'static>) -> ClientConfig {
  let mut roots = RootCertStore::empty();
  roots.add(certificate.clone()).unwrap();
  let verifier = WebPkiServerVerifier::builder(Arc::new(roots), &default_provider())
    .build()
    .unwrap();
  let mut config = config.clone();
  config
    .dangerous()
    .set_certificate_verifier(Arc::new(verifier));
  config
}

/// A server on the rustls of this crate, or on the drivers'.
enum Server {
  Same(Box<Connection<ServerSide, Tcp>>),
  Older(Box<rustls_0_23::ServerConnection>),
}

impl Server {
  fn new(config: &ServerConfig) -> Self {
    let config = Arc::new(config.clone());
    let server = Connection::<ServerSide, Tcp>::new(config).unwrap();
    Self::Same(Box::new(server))
  }

  /// Receives `bytes`, and returns the answer.
  fn read(&mut self, mut bytes: Vec<u8>) -> Vec<u8> {
    let mut answer = Vec::new();
    match self {
      Self::Same(server) => {
        server
          .read_tls(&mut SliceInput::new(&mut bytes), &mut answer)
          .handle_all(&mut Vec::new())
          .unwrap();
      }
      Self::Older(server) => {
        let mut input = bytes.as_slice();
        while !input.is_empty() {
          server.read_tls(&mut input).unwrap();
          server.process_new_packets().unwrap();
        }
        while server.wants_write() {
          server.write_tls(&mut answer).unwrap();
        }
      }
    }
    answer
  }
}

/// One connection up to the end of its handshake, tickets included: which kind of
/// handshake it was.
fn visit(config: &ClientConfig, mut server: Server) -> Result<HandshakeKind, RecordIoError> {
  let name = ServerName::try_from(NAME).unwrap();
  let mut out = Vec::new();
  let mut rx = VecRx::new();
  let mut io = RecordIo::client(&Arc::new(config.clone()), name, None, &mut out)?;
  // Until the client has nothing more to say. A server that asks for another key
  // share takes a round more.
  while !out.is_empty() {
    rx.extend_from_slice(&server.read(mem::take(&mut out)));
    loop {
      match io.process(&mut rx, &mut out)? {
        RxEvent::Established => {}
        RxEvent::NeedInput(_) => break,
        event => panic!("{event:?}"),
      }
    }
  }
  assert!(!io.is_handshaking());
  let outputs = io.as_tls().unwrap().outputs();
  Ok(outputs.handshake_kind().unwrap())
}

#[test]
fn aws_lc_rs_wins_when_both_providers_are_there() {
  // It alone has a group that is secure against a quantum computer.
  let post_quantum = default_provider()
    .kx_groups
    .iter()
    .any(|group| group.name().post_quantum_secure());
  assert_eq!(post_quantum, cfg!(feature = "tls-aws-lc-rs"));
}

#[test]
fn a_process_has_one_default_configuration_of_each_kind() {
  let config = default_client_config().unwrap();
  assert!(Arc::ptr_eq(&config, &default_client_config().unwrap()));
  assert!(config.alpn_protocols.is_empty());

  let copy = default_quic_client_config().unwrap();
  assert!(Arc::ptr_eq(&copy, &default_quic_client_config().unwrap()));
  assert_eq!(copy.alpn_protocols, [ApplicationProtocol::Http3]);
}

/// The second connection takes the configuration out of the cache again, and finds
/// the session of the first one there.
#[test]
fn sessions_are_resumed_through_the_default_configuration() {
  let (certificate, key) = certificate();
  let same = server_config(&certificate, &key);
  let older = Arc::new(older_config(&certificate, &key));
  let older = || {
    let server = rustls_0_23::ServerConnection::new(older.clone()).unwrap();
    Server::Older(Box::new(server))
  };
  let servers: [&dyn Fn() -> Server; 2] = [&|| Server::new(&same), &older];
  for server in servers {
    // By itself it trusts Mozilla's roots, and so not our certificate.
    let config = default_client_config().unwrap();
    let refused = visit(&config, server());
    assert!(matches!(
      refused,
      Err(RecordIoError::Tls(Error::InvalidCertificate(_)))
    ));

    let [first, second] = [(); 2].map(|()| {
      let config = default_client_config().unwrap();
      visit(&trusting(&config, &certificate), server())
    });
    // The client offers the group alone that the last server under this name has
    // taken. The older one may not have it, and then asks for another.
    assert!(
      matches!(
        first,
        Ok(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
      ),
      "{first:?}"
    );
    assert_eq!(second, Ok(HandshakeKind::Resumed));
  }
}

/// The drivers' rustls, with ring. It says that ring has no key exchange that is
/// secure against a quantum computer, which does not matter here.
#[allow(deprecated)]
fn older_config(
  certificate: &CertificateDer<'static>,
  key: &PrivateKeyDer<'static>,
) -> rustls_0_23::ServerConfig {
  let provider = rustls_0_23::crypto::ring::default_provider();
  rustls_0_23::ServerConfig::builder_with_provider(Arc::new(provider))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.clone()], key.clone_key())
    .unwrap()
}

/// A ticket does not say whether it came over TCP or over QUIC, and rustls would
/// find it under the same key in both configurations. So what one of the two has
/// stored must not be there for the other. All connections here are over TCP,
/// because the stores alone matter.
#[test]
fn a_client_s_copy_never_offers_a_session_of_its_original() {
  let (certificate, key) = certificate();
  let server = server_config(&certificate, &key);
  for copy_first in [false, true] {
    let mut config = trusting(&default_client_config().unwrap(), &certificate);
    config.resumption = Resumption::in_memory_sessions(8);
    let copy = quic_client_config(&config);
    let (first, second) = if copy_first {
      (&copy, &config)
    } else {
      (&config, &copy)
    };
    let kinds = [first, second, first, second].map(|config| visit(config, Server::new(&server)));
    let expected = [
      Ok(HandshakeKind::Full),
      Ok(HandshakeKind::Full),
      Ok(HandshakeKind::Resumed),
      Ok(HandshakeKind::Resumed),
    ];
    assert_eq!(kinds, expected);
  }
}

#[test]
fn a_server_s_copy_never_takes_a_session_of_its_original() {
  let (certificate, key) = certificate();
  let mut config = server_config(&certificate, &key);
  let copy = quic_server_config(&config);
  for (first, second) in [(&config, &copy), (&copy, &config)] {
    let mut client = trusting(&default_client_config().unwrap(), &certificate);
    client.resumption = Resumption::in_memory_sessions(8);
    let kinds = [first, first, second].map(|server| visit(&client, Server::new(server)));
    let expected = [
      Ok(HandshakeKind::Full),
      Ok(HandshakeKind::Resumed),
      Ok(HandshakeKind::Full),
    ];
    assert_eq!(kinds, expected);
  }

  config.alpn_protocols = vec![ApplicationProtocol::Http2, ApplicationProtocol::Http11];
  config.max_early_data_size = 1_024;
  let copy = quic_server_config(&config);
  assert_eq!(copy.alpn_protocols, [ApplicationProtocol::Http3]);
  assert_eq!(copy.max_early_data_size, 0);
  assert!(!Arc::ptr_eq(&copy.session_storage, &config.session_storage));
  assert!(Arc::ptr_eq(&copy.cert_resolver, &config.cert_resolver));
  assert!(Arc::ptr_eq(&copy.time_provider, &config.time_provider));
  assert!(Arc::ptr_eq(&copy.key_log, &config.key_log));

  // Resumption is on with a ticketer alone, and off with neither.
  config.session_storage = Arc::new(NoServerSessionStorage {});
  for ticketer in [true, false] {
    config.ticketer = ticketer.then(|| default_provider().ticketer_factory.ticketer().unwrap());
    let copy = quic_server_config(&config);
    assert!(copy.ticketer.is_none());
    assert_eq!(copy.session_storage.can_cache(), ticketer);
  }
}

/// What a clock before 1970 comes to: an error of the handshake, and no panic.
#[test]
fn a_clock_without_an_answer_is_an_error() {
  #[derive(Debug)]
  struct NoTime;

  impl TimeProvider for NoTime {
    fn current_time(&self) -> Option<UnixTime> {
      None
    }
  }

  let (certificate, key) = certificate();
  let mut roots = RootCertStore::empty();
  roots.add(certificate.clone()).unwrap();
  let config = ClientConfig::builder_with_details(default_provider(), Arc::new(NoTime))
    .with_root_certificates(roots)
    .with_no_client_auth()
    .unwrap();
  let refused = visit(&config, Server::new(&server_config(&certificate, &key)));
  let error = RecordIoError::Tls(Error::FailedToGetCurrentTime);
  assert_eq!(refused, Err(error));
}
