use super::*;

#[test]
fn a_connection_says_what_it_was_told() {
  let nothing = ConnectInfo::new(None);
  assert_eq!((nothing.peer(), nothing.local()), (None, None));
  assert_eq!(nothing.version(), None);
  assert!(nothing.tls().is_none());

  let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();
  let local: SocketAddr = "[2001:db8::1]:50000".parse().unwrap();
  let tls = TlsInfo::new(TlsVersion::Tls13, 0x1301);
  assert_eq!(
    (tls.server_name(), tls.protocol(), tls.is_resumed()),
    (None, None, false)
  );
  assert!(tls.peer_certificates().is_empty());

  let certificates = [
    Bytes::copy_from_slice(b"leaf"),
    Bytes::copy_from_slice(b"root"),
  ];
  let info = ConnectInfo::new(peer)
    .with_local(local)
    .with_version(Version::H2)
    .with_tls(
      tls
        .with_server_name("api.example")
        .with_protocol(b"h2")
        .with_resumed(true)
        .with_peer_certificates(certificates.clone()),
    );
  assert_eq!((info.peer(), info.local()), (Some(peer), Some(local)));
  assert_eq!(info.version(), Some(Version::H2));
  let tls = info.tls().unwrap();
  assert_eq!((tls.version(), tls.suite()), (TlsVersion::Tls13, 0x1301));
  assert_eq!(
    (tls.server_name(), tls.protocol(), tls.is_resumed()),
    (Some("api.example"), Some(b"h2".as_slice()), true)
  );
  assert_eq!(tls.peer_certificates(), certificates);

  for (wire, is_static) in [
    (b"http/1.1".as_slice(), true),
    (b"h2".as_slice(), true),
    (b"h3".as_slice(), true),
    (b"echo/1".as_slice(), false),
  ] {
    let info = TlsInfo::new(TlsVersion::Tls13, 0x1301).with_protocol(wire);
    assert_eq!(info.protocol(), Some(wire));
    assert_eq!(
      matches!(info.protocol, NegotiatedProtocol::Other(_)),
      !is_static
    );
  }

  let info = info
    .with_peer(None)
    .with_local(None)
    .with_version(None)
    .with_tls(None);
  assert_eq!(
    (info.peer(), info.local(), info.version()),
    (None, None, None)
  );
  assert!(info.tls().is_none());
}
