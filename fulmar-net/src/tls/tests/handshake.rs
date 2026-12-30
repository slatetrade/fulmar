//! Who meets whom, what they agree on, and what stops them.

use super::*;
use crate::testing::{ClockHandle, CountingRuntime, with_clock};
use fulmar_tls::rustls::{
  self, DistinguishedName,
  client::danger::HandshakeSignatureValid,
  crypto::{SignatureScheme, VerifiedIdentity},
  error::AlertDescription,
  server::{
    WebPkiClientVerifier,
    danger::{ClientIdentity, ClientVerifier, SignatureVerificationInput},
  },
};
use std::{
  error::Error as _,
  sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

/// Why the record layer has refused.
fn cause(error: &Error) -> &RecordIoError {
  error.source().unwrap().downcast_ref().unwrap()
}

#[test]
fn names() {
  let authority = Authority::new("fulmar's tests");
  let cases = [
    ("fulmar.example", "fulmar.example", true),
    ("FULMAR.example", "fulmar.example", true),
    ("127.0.0.1", "127.0.0.1", true),
    ("::1", "::1", true),
    ("0:0:0:0:0:0:0:1", "::1", true),
    ("fulmar.example", "other.example", false),
    ("127.0.0.1", "127.0.0.2", false),
    ("127.0.0.1", "fulmar.example", false),
    ("::1", "127.0.0.1", false),
  ];
  for version in versions() {
    let client = TlsClient::from_config(Arc::new(trusting(&version.provider, &authority)));
    for (host, certified, is_right) in cases {
      let link = Link::new();
      let mut server = testing::server(showing(&version.provider, authority.issue(certified)));
      let connecting = client.connect(over(&link), host, &[]);
      let result = meet(connecting, &link, &mut *server);
      assert_eq!(result.is_ok(), is_right, "{certified} for {host}");
      if let Err(error) = result {
        assert_eq!(error.kind(), ErrorKind::Tls);
        assert_eq!(error.retry_class(), RetryClass::Unprocessed);
        let RecordIoError::Tls(rustls::Error::InvalidCertificate(_)) = cause(&error) else {
          panic!("{error:?}");
        };
      }
    }
  }
}

/// Neither a name nor an address. Nothing has gone out then.
#[test]
fn a_host_that_is_no_name_is_refused() {
  let config = peer::client_config(suites()[0].provider.clone()).unwrap();
  let client = TlsClient::from_config(Arc::new(config));
  for host in [
    "",
    "a b",
    "ex~ample.com",
    "[::1]",
    "fulmar..example",
    "-",
    "1.2.3",
  ] {
    let link = Link::new();
    let connecting = pin!(client.connect(over(&link), host, &[]));
    let error = failed(connecting.poll(&mut context()));
    assert_eq!(error.kind(), ErrorKind::InvalidMessage, "{host}");
    assert!(link.take_sent().is_empty());
  }
}

/// What a client offers, what the server's list has, and what they agree on.
type Agreement = (
  &'static [Version],
  &'static [Version],
  Result<Option<Version>, ()>,
);

/// Each offer against each list. The server's order counts.
#[test]
fn alpn_says_the_version() {
  const H1: Version = Version::Http11;
  const H2: Version = Version::H2;
  let cases: [Agreement; 11] = [
    (&[], &[], Ok(None)),
    (&[], &[H2, H1], Ok(None)),
    (&[H2, H1], &[], Ok(None)),
    (&[H1], &[H1], Ok(Some(H1))),
    (&[H2], &[H2], Ok(Some(H2))),
    (&[H2, H1], &[H1], Ok(Some(H1))),
    (&[H1], &[H2, H1], Ok(Some(H1))),
    (&[H2, H1], &[H2, H1], Ok(Some(H2))),
    (&[H1, H2], &[H2, H1], Ok(Some(H2))),
    (&[H2], &[H1], Err(())),
    (&[H1], &[H2], Err(())),
  ];
  let ids = |versions| {
    let names = protocols(versions).unwrap();
    names
      .as_slice()
      .iter()
      .copied()
      .map(ApplicationProtocol::from)
      .collect()
  };
  for suite in suites() {
    for (offer, list, expected) in cases {
      // Our client, and a plain server.
      let config = peer::client_config(suite.provider.clone()).unwrap();
      let client = TlsClient::from_config(Arc::new(config));
      let mut config = peer::server_config(suite.provider.clone(), &[64]).unwrap();
      config.alpn_protocols = ids(list);
      let link = Link::new();
      let connecting = client.connect(over(&link), "127.0.0.1", offer);
      let result = meet(connecting, &link, &mut *testing::server(config));
      let agreed = result.as_ref().map(|stream| stream.info().version());
      assert_eq!(agreed.map_err(|_| ()), expected, "{offer:?} to {list:?}");
      if let Err(error) = result {
        assert_eq!(error.kind(), ErrorKind::OtherVersion);
        assert_eq!(error.retry_class(), RetryClass::Unprocessed);
        let alert = AlertDescription::NoApplicationProtocol;
        assert_eq!(
          cause(&error),
          &RecordIoError::Tls(rustls::Error::AlertReceived(alert))
        );
      }

      // Our server, and a plain client.
      let config = peer::server_config(suite.provider.clone(), &[64]).unwrap();
      let server = TlsServer::from_config(config, list).unwrap();
      let mut config = peer::client_config(suite.provider.clone()).unwrap();
      config.alpn_protocols = ids(offer);
      let link = Link::new();
      let mut client = testing::client(config, peer::server_name());
      let result = meet(server.accept(over(&link)), &link, &mut *client);
      let agreed = result.as_ref().map(|stream| stream.info().version());
      assert_eq!(agreed.map_err(|_| ()), expected, "{offer:?} to {list:?}");
      if let Err(error) = result {
        assert_eq!(error.kind(), ErrorKind::OtherVersion);
        assert_eq!(error.retry_class(), RetryClass::Unprocessed);
        assert_eq!(
          cause(&error),
          &RecordIoError::Tls(rustls::Error::NoApplicationProtocol)
        );
        let alert = AlertDescription::NoApplicationProtocol;
        let refused = rustls::Error::AlertReceived(alert);
        assert_eq!(client.error(), Some(&refused));
      }
    }
  }
}

/// What a client and a server under test come to when they meet.
struct Both {
  client: Result<Stream, Error>,
  client_link: Link,
  server: Result<Stream, Error>,
  server_link: Link,
}

impl Both {
  fn meet(client: &TlsClient, server: &TlsServer) -> Self {
    Self::meet_names(client, server, &[])
  }

  fn meet_names(client: &TlsClient, server: &TlsServer, offer: &[&[u8]]) -> Self {
    let (client_link, server_link) = (Link::new(), Link::new());
    let mut connecting = pin!(client.connect_names(over(&client_link), "fulmar.example", offer));
    let mut accepting = pin!(server.accept(over(&server_link)));
    let (mut connected, mut accepted) = (None, None);
    for _ in 0..1_000 {
      if connected.is_none()
        && let Poll::Ready(done) = connecting.as_mut().poll(&mut context())
      {
        connected = Some(done);
      }
      server_link.deliver(&client_link.take_sent());
      if accepted.is_none()
        && let Poll::Ready(done) = accepting.as_mut().poll(&mut context())
      {
        accepted = Some(done);
      }
      client_link.deliver(&server_link.take_sent());
      if connected.is_some() && accepted.is_some() {
        break;
      }
    }
    Self {
      client: connected.unwrap(),
      client_link,
      server: accepted.unwrap(),
      server_link,
    }
  }
}

/// The verifier of rustls, and how often it was asked who a client is.
#[derive(Debug)]
struct Counted {
  verifier: WebPkiClientVerifier,
  asked: AtomicUsize,
}

impl ClientVerifier for Counted {
  fn verify_identity<'a>(
    &self,
    identity: &ClientIdentity<'a, '_>,
  ) -> Result<VerifiedIdentity<'a>, rustls::Error> {
    self.asked.fetch_add(1, Relaxed);
    self.verifier.verify_identity(identity)
  }

  fn verify_tls12_signature(
    &self,
    input: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    self.verifier.verify_tls12_signature(input)
  }

  fn verify_tls13_signature(
    &self,
    input: &SignatureVerificationInput<'_>,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    self.verifier.verify_tls13_signature(input)
  }

  fn root_hint_subjects(&self) -> Arc<[DistinguishedName]> {
    self.verifier.root_hint_subjects()
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.verifier.supported_verify_schemes()
  }
}

fn counted(provider: &CryptoProvider, clients: &Authority) -> Arc<Counted> {
  let verifier = WebPkiClientVerifier::builder(Arc::new(clients.roots()), provider);
  Arc::new(Counted {
    verifier: verifier.build().unwrap(),
    asked: AtomicUsize::new(0),
  })
}

/// The certificate of a client, in DER.
fn der((identity, _): &Certified) -> Vec<u8> {
  let Identity::X509(chain) = &**identity else {
    panic!("not a certificate");
  };
  chain.end_entity.to_vec()
}

#[test]
fn client_certificates() {
  let servers = Authority::new("the servers'");
  let clients = Authority::new("the clients'");
  let strangers = Authority::new("somebody else's");
  for version in versions() {
    let verifier = counted(&version.provider, &clients);
    let (identity, key) = servers.issue("fulmar.example");
    let provider = Arc::new(version.provider.clone());
    let mut config = ServerConfig::builder_with_details(provider.clone(), Arc::new(SystemClock))
      .with_client_cert_verifier(verifier.clone())
      .with_single_cert(identity, key)
      .unwrap();
    // Without tickets a client of TLS 1.2 forgets its session within the second.
    config.ticketer = Some(provider.ticketer_factory.ticketer().unwrap());
    let server = TlsServer::from_config(config, &[]).unwrap();
    let client = |certified: Option<Certified>| {
      let config = ClientConfig::builder_with_details(provider.clone(), Arc::new(SystemClock))
        .with_root_certificates(servers.roots());
      let config = match certified {
        Some((identity, key)) => config.with_client_auth_cert(identity, key),
        None => config.with_no_client_auth(),
      };
      TlsClient::from_config(Arc::new(config.unwrap()))
    };

    // A bad one, and none at all. The server refuses both.
    for certified in [Some(strangers.issue("client.example")), None] {
      let mut both = Both::meet(&client(certified), &server);
      let refused = both.server.unwrap_err();
      assert_eq!(refused.kind(), ErrorKind::Tls);
      assert!(matches!(cause(&refused), RecordIoError::Tls(_)));
      // Under TLS 1.3 the client has finished its handshake before the server looks, and hears of
      // it with the first read.
      let refused = match &mut both.client {
        Ok(stream) => {
          assert!(version.is_tls13);
          failed(poll_fill(stream))
        }
        Err(error) => {
          assert!(!version.is_tls13);
          error.clone()
        }
      };
      assert_eq!(refused.kind(), ErrorKind::Tls);
      let RecordIoError::Tls(rustls::Error::AlertReceived(_)) = cause(&refused) else {
        panic!("{refused:?}");
      };
    }

    // A good one. The server knows who it is, and the client does not keep the server's.
    let certified = clients.issue("client.example");
    let der = der(&certified);
    let client = client(Some(certified));
    let asked = verifier.asked.load(Relaxed);
    for is_resumed in [false, true] {
      let both = Both::meet(&client, &server);
      let (mut connected, accepted) = (both.client.unwrap(), both.server.unwrap());
      let tls = accepted.info().tls().unwrap();
      assert_eq!(tls.is_resumed(), is_resumed);
      assert_eq!(tls.server_name(), Some("fulmar.example"));
      assert_eq!(tls.peer_certificates().len(), 1);
      assert_eq!(&tls.peer_certificates()[0][..], der);
      let tls = connected.info().tls().unwrap();
      assert_eq!(tls.is_resumed(), is_resumed);
      assert_eq!(tls.version() == TlsVersion::Tls13, version.is_tls13);
      assert_eq!(tls.server_name(), None);
      assert!(tls.peer_certificates().is_empty());
      // The client takes in its session tickets.
      assert!(poll_fill(&mut connected).is_pending());
      assert!(both.client_link.take_sent().is_empty());
      assert!(both.server_link.take_sent().is_empty());
    }
    // It was asked for the first connection, and not for the one that was resumed.
    assert_eq!(verifier.asked.load(Relaxed), asked + 1);
  }
}

/// Whoever speaks before our hello has not come through TLS.
#[test]
fn bytes_before_the_client_hello() {
  let suite = &suites()[0];
  for role in ROLES {
    let link = Link::new();
    link.deliver(b"HTTP/1.1 200 OK\r\n\r\n");
    let mut stream = over(&link);
    assert_eq!(done(poll_fill(&mut stream)), 19);
    let provider = suite.provider.clone();
    let error = match role {
      Role::Client => {
        let config = peer::client_config(provider).unwrap();
        let client = TlsClient::from_config(Arc::new(config));
        let connecting = pin!(client.connect(stream, "127.0.0.1", &[]));
        failed(connecting.poll(&mut context()))
      }
      Role::Server => {
        let config = peer::server_config(provider, &[64]).unwrap();
        let server = TlsServer::from_config(config, &[]).unwrap();
        failed(pin!(server.accept(stream)).poll(&mut context()))
      }
    };
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert_eq!(error.retry_class(), RetryClass::Unprocessed);
    assert!(link.take_sent().is_empty());
  }
}

const LIMIT: Duration = Duration::from_millis(10_000);

/// A handshake of which only the first `flights` get through, of both sides together. After them the
/// peer is silent, and the transport takes nothing.
fn stalled(
  role: Role,
  suite: &Suite,
  flights: usize,
  clock: &ClockHandle,
) -> Result<Stream, Error> {
  let link = Link::new();
  let mut peer = plain(role, suite);
  let limited = within::<CountingRuntime, _>(Some(LIMIT), handshake(role, suite, &link));
  let mut limited = pin!(limited);
  let mut passed = 0;
  while passed < flights {
    if let Poll::Ready(done) = limited.as_mut().poll(&mut context()) {
      return done;
    }
    let ours = link.take_sent();
    passed += usize::from(!ours.is_empty());
    let answer = peer.read(&ours);
    if !answer.is_empty() && passed < flights {
      link.deliver(&answer);
      passed += 1;
    }
  }
  link.set_stuck(true);
  if let Poll::Ready(done) = limited.as_mut().poll(&mut context()) {
    return done;
  }
  clock.advance(LIMIT - Duration::from_millis(1));
  assert!(limited.as_mut().poll(&mut context()).is_pending());
  clock.advance(Duration::from_millis(1));
  match limited.as_mut().poll(&mut context()) {
    Poll::Ready(done) => done,
    Poll::Pending => panic!("no end after ten seconds"),
  }
}

/// The last flight is ours in three of the four: the client's Finished, the session tickets of a
/// server, and what a client of TLS 1.2 waits for. Only when that is out, the handshake is over.
#[test]
fn a_silent_peer_at_every_flight() {
  with_clock(|clock| {
    for suite in suites() {
      for role in ROLES {
        let all = match role {
          Role::Client if suite.is_tls13 => 3,
          _ => 4,
        };
        for flights in 0..all {
          let error = stalled(role, &suite, flights, &clock).unwrap_err();
          assert_eq!(error.kind(), ErrorKind::Timeout(Phase::Tls));
          assert_eq!(error.retry_class(), RetryClass::Unprocessed);
        }
        assert!(stalled(role, &suite, all, &clock).is_ok());
      }
    }
  });
}

/// The dialler and the acceptor keep to that limit, each to its own.
#[cfg(any(feature = "tokio", feature = "smol"))]
async fn limits<N: agnostic_net::Net>() {
  use crate::{Acceptor, AcceptorOptions, DialOptions, Dialer, Origin, Timeouts};
  use agnostic_net::TcpListener as _;
  use std::{
    io::Read,
    net::{TcpListener, TcpStream},
  };

  let suite = &suites()[0];
  let limit = Some(Duration::from_millis(50));
  let phase = ErrorKind::Timeout(Phase::Tls);

  // A server that says nothing.
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let origin = format!("https://{}", listener.local_addr().unwrap());
  let config = peer::client_config(suite.provider.clone()).unwrap();
  let options = DialOptions::new()
    .with_tls(TlsClient::from_config(Arc::new(config)))
    .with_timeouts(Timeouts::client().with_tls(limit));
  let dialer = Dialer::<N>::new(options).unwrap();
  let origin = Origin::parse(&origin).unwrap();
  let error = dialer.dial(&origin, &[]).await.unwrap_err();
  assert_eq!(error.kind(), phase);

  // A client that says nothing.
  let any = "127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap();
  let listener = N::TcpListener::bind(any).await.unwrap();
  let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
  let (tcp, _) = listener.accept().await.unwrap();
  let config = peer::server_config(suite.provider.clone(), &[64]).unwrap();
  let options = AcceptorOptions::new()
    .with_tls(TlsServer::from_config(config, &[]).unwrap())
    .with_tls_timeout(limit);
  let acceptor = Acceptor::<N>::new(options).unwrap();
  let error = acceptor.accept(tcp).await.unwrap_err();
  assert_eq!(error.kind(), phase);
  // The server has said nothing either, and has closed.
  assert_eq!(client.read(&mut [0; 9]).unwrap(), 0);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_silent_peer_ends_dial_and_accept_on_tokio() {
  limits::<agnostic_net::tokio::Net>().await;
}

#[cfg(feature = "smol")]
#[test]
fn a_silent_peer_ends_dial_and_accept_on_smol() {
  smol::block_on(limits::<agnostic_net::smol::Net>());
}

/// The peer hears why, whatever the reason was.
#[test]
fn an_alert_leaves_before_the_error() {
  let (ours, theirs) = (Authority::new("ours"), Authority::new("theirs"));
  for version in versions() {
    let client = TlsClient::from_config(Arc::new(trusting(&version.provider, &ours)));
    let link = Link::new();
    let mut server = testing::server(showing(&version.provider, theirs.issue("fulmar.example")));
    let connecting = client.connect(over(&link), "fulmar.example", &[]);
    let error = meet(connecting, &link, &mut *server).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Tls);
    let alert = rustls::Error::AlertReceived(AlertDescription::UnknownCa);
    assert_eq!(server.error(), Some(&alert));
  }

  // A record that nobody has sealed.
  let mut bad = vec![23, 3, 3, 0, 40];
  bad.extend_from_slice(&[0x17; 40]);
  for suite in suites() {
    for role in ROLES {
      let Connected {
        mut stream,
        link,
        mut peer,
      } = connected(role, &suite);
      link.deliver(&peer.write(b"before"));
      link.deliver(&bad);
      assert_eq!(done(poll_fill(&mut stream)), 6);
      for _ in 0..2 {
        let error = failed(poll_fill(&mut stream));
        assert_eq!(error.kind(), ErrorKind::Tls);
        assert_eq!(error.retry_class(), RetryClass::Unknown);
        assert!(matches!(cause(&error), RecordIoError::Tls(_)));
      }
      assert!(peer.read(&link.take_sent()).is_empty());
      let alert = rustls::Error::AlertReceived(AlertDescription::BadRecordMac);
      assert_eq!(peer.error(), Some(&alert));

      // What came before is good, and can still be read.
      assert_eq!(stream.filled(), b"before");
      let mut into = [0; 9];
      let read = stream.poll_read(&mut context(), &mut into);
      assert_eq!(done(read), 6);
      assert_eq!(&into[..6], b"before");
      let read = stream.poll_read(&mut context(), &mut into);
      assert_eq!(failed(read).kind(), ErrorKind::Tls);
      assert_eq!(stream.input_end(), None);
      // And nothing more is sent: the peer does not read any more.
      assert_eq!(failed(poll_write(&mut stream, b"x")).kind(), ErrorKind::Tls);
    }
  }
}

#[test]
fn quic_has_its_own_sessions() {
  let h3 = [ApplicationProtocol::Http3];
  let provider = &suites()[0].provider;
  let config = Arc::new(peer::client_config(provider.clone()).unwrap());
  let client = TlsClient::from_config(config.clone());
  assert!(Arc::ptr_eq(client.config(), &config));
  assert_eq!(client.quic_config().alpn_protocols, h3);
  let clone = client.clone();
  assert!(Arc::ptr_eq(client.quic_config(), clone.quic_config()));

  let config = peer::server_config(provider.clone(), &[64]).unwrap();
  let server = TlsServer::from_config(config, &[Version::H2, Version::Http11]).unwrap();
  let names = [ApplicationProtocol::Http2, ApplicationProtocol::Http11];
  assert_eq!(server.config().alpn_protocols, names);
  assert_eq!(server.quic_config().alpn_protocols, h3);
  let clone = server.clone();
  assert!(Arc::ptr_eq(server.quic_config(), clone.quic_config()));
  assert!(!Arc::ptr_eq(
    &server.config().session_storage,
    &server.quic_config().session_storage
  ));
}

/// What no client could ever be served with is found when the server starts.
#[test]
fn a_configuration_is_judged_at_once() {
  let provider = &suites()[0].provider;
  let usual = || peer::server_config(provider.clone(), &[64]).unwrap();
  let refused = |config, versions: &[Version]| TlsServer::from_config(config, versions).err();

  assert!(refused(usual(), &[Version::H2]).is_none());
  let error = refused(usual(), &[Version::H2, Version::H3]).unwrap();
  assert_eq!(error.option(), "versions");

  let mut config = usual();
  config.max_early_data_size = 1;
  let error = refused(config, &[]).unwrap();
  assert_eq!(error.option(), "config");
  let source = error.source().unwrap();
  assert!(source.to_string().contains("early data"));

  let mut config = usual();
  config.max_fragment_size = Some(10);
  assert_eq!(refused(config, &[]).unwrap().option(), "config");
}

/// The default clients differ in whom they trust, and each is there once for the process.
#[test]
fn default_clients() {
  let first = TlsClient::default_roots().unwrap();
  let second = TlsClient::default_roots().unwrap();
  assert!(Arc::ptr_eq(first.config(), second.config()));
  assert!(Arc::ptr_eq(first.quic_config(), second.quic_config()));
  let h3 = [ApplicationProtocol::Http3];
  assert_eq!(first.quic_config().alpn_protocols, h3);
  assert_eq!(format!("{first:?}"), "TlsClient { .. }");
  // This machine may have a store of its own or none.
  #[cfg(feature = "platform-roots")]
  match TlsClient::platform_roots() {
    Ok(platform) => assert!(!Arc::ptr_eq(first.config(), platform.config())),
    Err(error) => assert_eq!(cause(&error), &RecordIoError::NoRoots),
  }
}

/// A transport that keeps what is written until it is flushed, as another TLS stream may do.
#[test]
fn a_transport_that_holds_back_is_flushed() {
  for suite in suites() {
    for role in ROLES {
      let link = Link::new();
      link.hold_until_flush();
      let mut peer = plain(role, &suite);
      let stream = meet(handshake(role, &suite, &link), &link, &mut *peer);
      assert!(!peer.is_handshaking());
      let mut stream = stream.unwrap();
      assert_eq!(done(poll_write(&mut stream, b"held")), 4);
      done(stream.poll_flush(&mut context()));
      peer.read(&link.take_sent());
      assert_eq!(peer.opened(), b"held");
    }
  }
}

/// A stream that has TLS already is a transport like any other.
#[test]
fn tls_over_tls() {
  for suite in suites() {
    let Connected {
      stream,
      link,
      peer: mut outer,
    } = connected(Role::Client, &suite);
    let mut inner = plain(Role::Client, &suite);
    let config = peer::client_config(suite.provider.clone()).unwrap();
    let client = TlsClient::from_config(Arc::new(config));
    let mut connecting = pin!(client.connect(stream, "127.0.0.1", &[]));
    let mut heard = 0;
    let mut exchange = |inner: &mut dyn Peer| {
      outer.read(&link.take_sent());
      let answer = inner.read(&outer.opened()[heard..]);
      heard = outer.opened().len();
      if !answer.is_empty() {
        link.deliver(&outer.write(&answer));
      }
    };
    let mut stream = loop {
      let polled = connecting.as_mut().poll(&mut context());
      exchange(&mut *inner);
      if let Poll::Ready(done) = polled {
        break done.unwrap();
      }
    };
    assert!(!inner.is_handshaking());
    assert_eq!(done(poll_write(&mut stream, b"within")), 6);
    done(stream.poll_flush(&mut context()));
    exchange(&mut *inner);
    assert_eq!(inner.opened(), b"within");
  }
}

/// Arbitrary ALPN protocol names over in-memory test streams, mixed with HTTP names, `h3`,
/// empty offers, duplicates, and mismatch (`OtherVersion`).
#[test]
fn alpn_names_over_test_streams() {
  let echo: &[u8] = b"echo/1";
  let h2: &[u8] = b"h2";
  let h1: &[u8] = b"http/1.1";
  let h3: &[u8] = b"h3";

  type Case<'a> = (
    &'a [&'a [u8]],
    &'a [&'a [u8]],
    Result<(Option<&'a [u8]>, Option<Version>), ()>,
  );

  let cases: [Case<'_>; 9] = [
    (&[echo], &[echo], Ok((Some(echo), None))),
    (&[echo, h2], &[echo, h2], Ok((Some(echo), None))),
    (&[echo, h2], &[h2, echo], Ok((Some(h2), Some(Version::H2)))),
    (&[echo, h2], &[h2], Ok((Some(h2), Some(Version::H2)))),
    (&[echo, h2], &[h1], Err(())),
    (&[], &[echo, h2], Ok((None, None))),
    (&[h3], &[h3], Ok((Some(h3), None))),
    (&[h1], &[h1], Ok((Some(h1), Some(Version::Http11)))),
    (&[echo, echo], &[echo, echo], Ok((Some(echo), None))),
  ];

  for suite in suites() {
    let client = TlsClient::from_config(Arc::new(
      peer::client_config(suite.provider.clone()).unwrap(),
    ));
    for (offer, server_list, expected) in cases {
      let cfg = peer::server_config(suite.provider.clone(), &[64]).unwrap();
      let server = TlsServer::from_config_names(cfg, server_list).unwrap();
      let both = Both::meet_names(&client, &server, offer);
      match expected {
        Ok((proto, ver)) => {
          let c = both.client.unwrap();
          let s = both.server.unwrap();
          assert_eq!(c.info().version(), ver);
          assert_eq!(s.info().version(), ver);
          assert_eq!(c.info().tls().unwrap().protocol(), proto);
          assert_eq!(s.info().tls().unwrap().protocol(), proto);
        }
        Err(()) => {
          let ce = both.client.unwrap_err();
          let se = both.server.unwrap_err();
          assert_eq!(ce.kind(), ErrorKind::OtherVersion);
          assert_eq!(ce.retry_class(), RetryClass::Unprocessed);
          assert_eq!(se.kind(), ErrorKind::OtherVersion);
          assert_eq!(se.retry_class(), RetryClass::Unprocessed);
        }
      }
    }

    // Duplicate names are deduplicated on both server config and client wire hello.
    let cfg = peer::server_config(suite.provider.clone(), &[64]).unwrap();
    let server = TlsServer::from_config_names(cfg, &[echo, h2, echo]).unwrap();
    assert_eq!(
      server.config().alpn_protocols,
      vec![
        ApplicationProtocol::from(echo.to_vec()),
        ApplicationProtocol::Http2,
      ]
    );
    let (_, hello) = ClientHandshake::new(&client, "fulmar.example", &[echo, echo])
      .unwrap()
      .start()
      .unwrap();
    let needle = b"\x06echo/1";
    let occurrences = hello.windows(needle.len()).filter(|w| *w == needle).count();
    assert_eq!(occurrences, 1, "duplicate ALPN name must go out once");

    // Existing HTTP `connect`/`from_config` door also populates `TlsInfo::protocol`.
    let cfg = peer::server_config(suite.provider.clone(), &[64]).unwrap();
    let server = TlsServer::from_config(cfg, &[Version::H2, Version::Http11]).unwrap();
    let (cl, sl) = (Link::new(), Link::new());
    let mut c_fut = pin!(client.connect(over(&cl), "fulmar.example", &[Version::H2]));
    let mut s_fut = pin!(server.accept(over(&sl)));
    let (mut c_res, mut s_res) = (None, None);
    for _ in 0..1_000 {
      if c_res.is_none()
        && let Poll::Ready(done) = c_fut.as_mut().poll(&mut context())
      {
        c_res = Some(done);
      }
      sl.deliver(&cl.take_sent());
      if s_res.is_none()
        && let Poll::Ready(done) = s_fut.as_mut().poll(&mut context())
      {
        s_res = Some(done);
      }
      cl.deliver(&sl.take_sent());
      if c_res.is_some() && s_res.is_some() {
        break;
      }
    }
    let c = c_res.unwrap().unwrap();
    let s = s_res.unwrap().unwrap();
    assert_eq!(c.info().version(), Some(Version::H2));
    assert_eq!(c.info().tls().unwrap().protocol(), Some(b"h2".as_slice()));
    assert_eq!(s.info().version(), Some(Version::H2));
    assert_eq!(s.info().tls().unwrap().protocol(), Some(b"h2".as_slice()));
  }
}

/// Name lengths of 0, 1, 255, and 256 octets, plus lists at `MAX_ALPN_BYTES` and one octet over.
#[test]
fn alpn_name_lengths_and_list_bound() {
  let suite = &suites()[0];
  let client = TlsClient::from_config(Arc::new(
    peer::client_config(suite.provider.clone()).unwrap(),
  ));
  let server_cfg = || peer::server_config(suite.provider.clone(), &[64]).unwrap();

  let one = [b'a'; 1];
  let max_name = [b'b'; 255];
  let too_long = [b'c'; 256];

  // Valid lengths: 1 and 255 octets negotiate cleanly.
  for name in [&one[..], &max_name[..]] {
    let server = TlsServer::from_config_names(server_cfg(), &[name]).unwrap();
    let both = Both::meet_names(&client, &server, &[name]);
    let c = both.client.unwrap();
    let s = both.server.unwrap();
    assert_eq!(c.info().tls().unwrap().protocol(), Some(name));
    assert_eq!(s.info().tls().unwrap().protocol(), Some(name));
    assert_eq!(c.info().version(), None);
  }

  // Invalid lengths: 0 and 256 octets are refused before sending a byte.
  for bad in [b"".as_slice(), &too_long[..]] {
    let srv_err = TlsServer::from_config_names(server_cfg(), &[bad]).unwrap_err();
    assert_eq!(srv_err.option(), "names");

    let link = Link::new();
    let offer = [bad];
    let fut = pin!(client.connect_names(over(&link), "127.0.0.1", &offer));
    let cli_err = failed(fut.poll(&mut context()));
    assert_eq!(cli_err.kind(), ErrorKind::InvalidMessage);
    assert_eq!(cli_err.retry_class(), RetryClass::Unprocessed);
    assert!(link.take_sent().is_empty());
  }

  // Encoded list bound: 4 distinct 254-byte names (4 * 255 = 1020) + "end" (4) = 1024.
  let mut pads: [[u8; 254]; 4] = [[b'p'; 254]; 4];
  for (idx, item) in pads.iter_mut().enumerate() {
    item[0] = b'0' + idx as u8;
  }
  let at_bound: [&[u8]; 5] = [&pads[0], &pads[1], &pads[2], &pads[3], b"end"];
  assert_eq!(
    at_bound.iter().map(|n| n.len() + 1).sum::<usize>(),
    fulmar_tls::MAX_ALPN_BYTES
  );
  let server = TlsServer::from_config_names(server_cfg(), &at_bound).unwrap();
  let both = Both::meet_names(&client, &server, &at_bound);
  let c = both.client.unwrap();
  let s = both.server.unwrap();
  assert_eq!(c.info().tls().unwrap().protocol(), Some(&pads[0][..]));
  assert_eq!(s.info().tls().unwrap().protocol(), Some(&pads[0][..]));

  // One octet above MAX_ALPN_BYTES (1025): refused on both client and server.
  let over_bound: [&[u8]; 5] = [&pads[0], &pads[1], &pads[2], &pads[3], b"over"];
  assert_eq!(
    over_bound.iter().map(|n| n.len() + 1).sum::<usize>(),
    fulmar_tls::MAX_ALPN_BYTES + 1
  );
  let srv_err = TlsServer::from_config_names(server_cfg(), &over_bound).unwrap_err();
  assert_eq!(srv_err.option(), "names");

  let link = Link::new();
  let fut = pin!(client.connect_names(over(&link), "127.0.0.1", &over_bound));
  let cli_err = failed(fut.poll(&mut context()));
  assert_eq!(cli_err.kind(), ErrorKind::InvalidMessage);
  assert_eq!(cli_err.retry_class(), RetryClass::Unprocessed);
  assert!(link.take_sent().is_empty());
}

/// Resuming a session with the same ALPN name and with another one: records what rustls does on
/// both TLS 1.3 and TLS 1.2 so a dependency update cannot change it silently.
#[test]
fn resumption_across_same_and_different_alpn_names() {
  let authority = Authority::new("resumption alpn");
  for version in versions() {
    let provider = Arc::new(version.provider.clone());
    let (identity, key) = authority.issue("fulmar.example");
    let mut cfg = ServerConfig::builder_with_details(provider.clone(), Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, key)
      .unwrap();
    // Without tickets a TLS 1.2 client forgets its session immediately.
    cfg.ticketer = Some(provider.ticketer_factory.ticketer().unwrap());
    let server = TlsServer::from_config_names(cfg, &[b"echo/1", b"h2"]).unwrap();
    let client = TlsClient::from_config(Arc::new(trusting(&version.provider, &authority)));

    // 1. Full handshake under `echo/1`; drain TLS 1.3 NewSessionTicket(s).
    let both = Both::meet_names(&client, &server, &[b"echo/1"]);
    let (mut c1, s1) = (both.client.unwrap(), both.server.unwrap());
    assert!(!c1.info().tls().unwrap().is_resumed());
    assert!(!s1.info().tls().unwrap().is_resumed());
    assert_eq!(
      c1.info().tls().unwrap().protocol(),
      Some(b"echo/1".as_slice())
    );
    assert_eq!(
      s1.info().tls().unwrap().protocol(),
      Some(b"echo/1".as_slice())
    );
    assert_eq!(c1.info().version(), None);
    assert!(poll_fill(&mut c1).is_pending());

    // 2. Second handshake with the same ALPN name resumes the session.
    let both = Both::meet_names(&client, &server, &[b"echo/1"]);
    let (mut c2, s2) = (both.client.unwrap(), both.server.unwrap());
    assert!(c2.info().tls().unwrap().is_resumed());
    assert!(s2.info().tls().unwrap().is_resumed());
    assert_eq!(
      c2.info().tls().unwrap().protocol(),
      Some(b"echo/1".as_slice())
    );
    assert_eq!(
      s2.info().tls().unwrap().protocol(),
      Some(b"echo/1".as_slice())
    );
    assert_eq!(c2.info().version(), None);
    assert!(poll_fill(&mut c2).is_pending());

    // 3. Third handshake with another ALPN name (`h2`): rustls keys client sessions by server
    //    name and negotiates ALPN freshly, so the session resumes under the new protocol.
    let both = Both::meet_names(&client, &server, &[b"h2"]);
    let (c3, s3) = (both.client.unwrap(), both.server.unwrap());
    assert!(c3.info().tls().unwrap().is_resumed());
    assert!(s3.info().tls().unwrap().is_resumed());
    assert_eq!(c3.info().tls().unwrap().protocol(), Some(b"h2".as_slice()));
    assert_eq!(s3.info().tls().unwrap().protocol(), Some(b"h2".as_slice()));
    assert_eq!(c3.info().version(), Some(Version::H2));
    assert_eq!(s3.info().version(), Some(Version::H2));
  }
}

/// Real-socket ALPN negotiation for `Dialer::dial_names` and `Acceptor` across tokio and smol.
#[cfg(any(feature = "tokio", feature = "smol"))]
async fn alpn_names_over_socket<N: agnostic_net::Net>() {
  use crate::{Acceptor, AcceptorOptions, DialOptions, Dialer, Origin, Resolve};
  use agnostic_net::TcpListener as _;
  use futures_util::{AsyncReadExt, AsyncWriteExt};
  use std::net::SocketAddr;

  let authority = Authority::new("socket alpn");
  let provider = &versions()[0].provider;
  let client_tls = TlsClient::from_config(Arc::new(trusting(provider, &authority)));
  let dialer = Dialer::<N>::new(DialOptions::new().with_tls(client_tls.clone())).unwrap();

  let make_acceptor = |names: &[&[u8]]| {
    let cfg = showing(provider, authority.issue("127.0.0.1"));
    let tls = TlsServer::from_config_names(cfg, names).unwrap();
    Acceptor::<N>::new(AcceptorOptions::new().with_tls(tls)).unwrap()
  };

  type Case<'a> = (
    &'a [&'a [u8]],
    &'a [&'a [u8]],
    Result<(Option<&'a [u8]>, Option<Version>), ()>,
  );

  let cases: [Case<'_>; 5] = [
    (&[b"echo/1"], &[b"echo/1"], Ok((Some(b"echo/1"), None))),
    (
      &[b"echo/1", b"h2"],
      &[b"echo/1", b"h2"],
      Ok((Some(b"echo/1"), None)),
    ),
    (
      &[b"echo/1", b"h2"],
      &[b"h2"],
      Ok((Some(b"h2"), Some(Version::H2))),
    ),
    (&[b"echo/1", b"h2"], &[b"http/1.1"], Err(())),
    (&[], &[b"echo/1", b"h2"], Ok((None, None))),
  ];

  for (offer, server_names, expected) in cases {
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = N::TcpListener::bind(any).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = Origin::parse(&format!("https://{addr}")).unwrap();
    let acceptor = make_acceptor(server_names);

    let srv_fut = async {
      let (tcp, _) = listener.accept().await.unwrap();
      acceptor.accept(tcp).await
    };
    let (srv_res, cli_res) =
      futures_util::future::join(srv_fut, dialer.dial_names(&origin, offer)).await;

    match expected {
      Ok((proto, ver)) => {
        let mut srv = srv_res.unwrap();
        let mut cli = cli_res.unwrap();
        assert_eq!(cli.info().version(), ver);
        assert_eq!(srv.info().version(), ver);
        assert_eq!(cli.info().tls().unwrap().protocol(), proto);
        assert_eq!(srv.info().tls().unwrap().protocol(), proto);

        if proto == Some(b"echo/1".as_slice()) {
          let write_side = async {
            cli.write_all(b"ping").await.unwrap();
            cli.flush().await.unwrap();
            let mut reply = [0u8; 4];
            cli.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
          };
          let read_side = async {
            let mut got = [0u8; 4];
            srv.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping");
            srv.write_all(b"pong").await.unwrap();
            srv.flush().await.unwrap();
          };
          futures_util::future::join(write_side, read_side).await;
        }
      }
      Err(()) => {
        let ce = cli_res.unwrap_err();
        let se = srv_res.unwrap_err();
        assert_eq!(ce.kind(), ErrorKind::OtherVersion);
        assert_eq!(ce.retry_class(), RetryClass::Unprocessed);
        assert_eq!(se.kind(), ErrorKind::OtherVersion);
        assert_eq!(se.retry_class(), RetryClass::Unprocessed);
      }
    }
  }

  // Plain `http` origin: `names` have no effect (even invalid names).
  let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
  let listener = N::TcpListener::bind(any).await.unwrap();
  let addr = listener.local_addr().unwrap();
  let plain_origin = Origin::parse(&format!("http://{addr}")).unwrap();
  let (accept_res, cli_res) =
    futures_util::future::join(listener.accept(), dialer.dial_names(&plain_origin, &[b""])).await;
  let _ = accept_res.unwrap();
  let plain = cli_res.unwrap();
  assert!(plain.info().tls().is_none());
  assert_eq!(plain.info().version(), None);

  // Invalid names on `https` fail before resolution.
  struct PanicResolve;
  impl Resolve for PanicResolve {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
      panic!("resolver must not be called for invalid ALPN names")
    }
  }
  let strict = Dialer::<N>::new(
    DialOptions::new()
      .with_tls(client_tls)
      .with_resolver(Arc::new(PanicResolve)),
  )
  .unwrap();
  let https_name = Origin::parse("https://never-resolved.example").unwrap();
  let err = strict.dial_names(&https_name, &[b""]).await.unwrap_err();
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn alpn_names_over_socket_on_tokio() {
  alpn_names_over_socket::<agnostic_net::tokio::Net>().await;
}

#[cfg(feature = "smol")]
#[test]
fn alpn_names_over_socket_on_smol() {
  smol::block_on(alpn_names_over_socket::<agnostic_net::smol::Net>());
}
