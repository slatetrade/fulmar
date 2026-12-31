//! Both sides of `RecordIo` against plain rustls, in memory. What only a server
//! has to answer for is in `server.rs`.
#![cfg(all(
  feature = "test-harness",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

mod common;

use common::{
  Client, Local, Peer, Server, connect, connected, connected_over, data, is_tls13,
  one_byte_records, serving_over,
};
use fulmar_tls::{
  Eof, MAX_TLS_PENDING_CLIENT, RecordIo, RecordIoError, RxEvent, VecRx,
  harness::peer::{client_config, frozen, server_config, server_name},
  rustls::{
    Error, HandshakeKind, SideData, SupportedCipherSuite,
    client::Resumption,
    enums::{ApplicationProtocol, ProtocolVersion},
    error::{AlertDescription, ApiMisuse, InvalidMessage},
  },
};
use std::sync::Arc;

/// Whether `events` ends with a request for more bytes.
fn wants_input(events: &[RxEvent]) -> bool {
  matches!(events.last(), Some(RxEvent::NeedInput(_)))
}

#[test]
fn every_suite_both_ways() {
  for (suite, provider) in common::suites() {
    let client = client_config(provider.clone()).unwrap();
    let server = server_config(provider, &[64]).unwrap();
    both_ways(
      suite,
      Local::new(client.clone()),
      Server::new(server.clone()),
    );
    both_ways(suite, Local::server(server), Peer::client(client));
  }
}

fn both_ways<S: SideData>(suite: SupportedCipherSuite, mut local: Local, mut peer: Peer<S>) {
  assert!(local.io.is_handshaking());
  assert_eq!(local.io.record_plaintext_limit(), None);

  let events = connect(&mut local, &mut peer);
  let established = events
    .iter()
    .filter(|event| **event == RxEvent::Established)
    .count();
  assert_eq!(established, 1, "{suite:?}");
  assert!(wants_input(&events));

  let outputs = local.io.as_tls().unwrap().outputs();
  let version = if is_tls13(suite) {
    ProtocolVersion::TLSv1_3
  } else {
    ProtocolVersion::TLSv1_2
  };
  assert_eq!(outputs.protocol_version(), Some(version));
  assert_eq!(outputs.negotiated_cipher_suite(), Some(suite));

  // To the peer, gathered out of several slices.
  let request = data(40_000);
  let (head, body) = request.split_at(700);
  let sealed = local.seal_and_send(&[head, &[], body]);
  peer.read(&sealed).unwrap();
  assert_eq!(peer.plaintext, request, "{suite:?}");

  // And back, in several records.
  let response = data(70_000);
  let sealed = peer.seal(&response);
  let events = local.read(&sealed).unwrap();
  assert!(events.contains(&RxEvent::Plaintext));
  assert!(wants_input(&events));
  assert_eq!(local.plaintext, response, "{suite:?}");
  assert_eq!(local.window_len(), 0);

  // Our close, and then the peer's.
  local.io.send_close_notify(&mut local.out).unwrap();
  let close = local.send();
  assert!(!close.is_empty());
  peer.read(&close).unwrap();
  let last = peer.seal(b"the peer may go on");
  local.read(&last).unwrap();
  assert!(local.plaintext.ends_with(b"the peer may go on"));
  assert!(!local.io.peer_closed());
  assert_eq!(local.read(&peer.close()).unwrap(), [RxEvent::PeerClosed]);
  assert!(local.io.peer_closed());
  local.rx.set_eof();
  assert_eq!(local.read(&[]).unwrap(), [RxEvent::Eof(Eof::CloseNotify)]);
}

#[test]
fn the_plaintext_of_a_full_record() {
  for (suite, provider) in common::suites() {
    let (mut client, _) = connected_over(&provider);
    let limit = client.io.record_plaintext_limit().unwrap();
    let name = format!("{suite:?}");
    let expected = if is_tls13(suite) {
      16_367
    } else if name.contains("CHACHA20") {
      16_368
    } else {
      16_360
    };
    assert_eq!(limit, expected, "{name}");

    // A full record is the largest that rustls makes, and one byte more takes a
    // second record.
    let bytes = data(limit + 1);
    let full = client.seal_and_send(&[&bytes[..limit]]);
    assert_eq!(full.len(), 5 + 16_384, "{name}");
    let more = client.seal_and_send(&[&bytes]);
    assert!(more.len() > full.len() + 5, "{name}");
    assert_eq!(
      client.io.plaintext_in(&more).plaintext(),
      limit + 1,
      "{name}"
    );
  }
}

#[test]
fn the_plaintext_of_a_small_record() {
  for (suite, provider) in common::suites() {
    let mut config = client_config(provider.clone()).unwrap();
    config.max_fragment_size = Some(1_400);
    let (mut client, mut server) = connected(config, server_config(provider, &[64]).unwrap());
    let limit = client.io.record_plaintext_limit().unwrap();

    let bytes = data(limit * 3);
    let sealed = client.seal_and_send(&[&bytes]);
    assert_eq!(sealed.len(), 3 * 1_400, "{suite:?}");
    server.read(&sealed).unwrap();
    assert_eq!(server.plaintext, bytes);
  }
}

#[test]
fn alpn_is_silent_until_the_handshake_is_complete() {
  const H2: &[u8] = b"h2";
  const HTTP11: &[u8] = b"http/1.1";
  let ids = |ids: &[&[u8]]| -> Vec<ApplicationProtocol<'static>> {
    ids
      .iter()
      .map(|id| ApplicationProtocol::from(*id).to_owned())
      .collect()
  };

  /// What the client offers in the call, what its configuration offers, what the
  /// server speaks, and what they agree on.
  type Case<'a> = (
    Option<&'a [&'a [u8]]>,
    &'a [&'a [u8]],
    &'a [&'a [u8]],
    Option<&'a [u8]>,
  );
  let cases: [Case<'_>; 7] = [
    (Some(&[H2, HTTP11]), &[], &[HTTP11], Some(HTTP11)),
    (Some(&[H2, HTTP11]), &[], &[H2, HTTP11], Some(H2)),
    (None, &[H2], &[H2], Some(H2)),
    // The list of the call replaces that of the configuration, also when it is
    // empty.
    (Some(&[HTTP11]), &[H2], &[H2, HTTP11], Some(HTTP11)),
    (Some(&[]), &[H2], &[H2], None),
    (Some(&[H2]), &[], &[], None),
    (None, &[], &[H2], None),
  ];

  for (_, provider) in common::suites() {
    for (offered, configured, spoken, agreed) in cases {
      let mut config = client_config(provider.clone()).unwrap();
      config.alpn_protocols = ids(configured);
      let mut server = server_config(provider.clone(), &[64]).unwrap();
      server.alpn_protocols = ids(spoken);

      let mut client = Client::with_alpn(config, offered);
      let mut server = Server::new(server);
      let flight = server.read(&client.send()).unwrap();
      // Byte by byte, because rustls knows the protocol long before the server is
      // authenticated.
      for byte in &flight {
        client.read(&[*byte]).unwrap();
        if client.io.is_handshaking() {
          assert_eq!(client.io.alpn(), None);
        }
      }
      let answer = server.read(&client.send()).unwrap();
      client.read(&answer).unwrap();
      assert!(!client.io.is_handshaking());
      assert_eq!(client.io.alpn(), agreed);
    }
  }
}

#[test]
fn a_list_that_cannot_be_offered_is_refused() {
  let (_, provider) = common::suites().remove(0);
  let refused = |alpn: Option<&[&[u8]]>, configured: &[&[u8]]| {
    let mut config = client_config(provider.clone()).unwrap();
    config.alpn_protocols = configured
      .iter()
      .map(|id| ApplicationProtocol::from(*id).to_owned())
      .collect();
    let mut out = b"unsent".to_vec();
    let result = RecordIo::client(&Arc::new(config), server_name(), alpn, &mut out);
    match result {
      Ok(_) => {
        assert!(out.len() > 6);
        None
      }
      Err(RecordIoError::InvalidAlpn(refused)) => {
        assert_eq!(out, b"unsent");
        Some((refused.index(), refused.len()))
      }
      Err(error) => panic!("{error}"),
    }
  };

  let long = [b'x'; 256];
  assert_eq!(refused(Some(&[b"h2", b""]), &[]), Some((1, 0)));
  assert_eq!(refused(Some(&[&long]), &[]), Some((0, 256)));
  assert_eq!(refused(Some(&[&long[..255]]), &[]), None);
  assert_eq!(refused(None, &[b"h2", &long]), Some((1, 256)));
  // The list of the configuration does not matter when the call has its own.
  assert_eq!(refused(Some(&[b"h2"]), &[b""]), None);

  // Four ids of 255 bytes fill the list exactly: 4 * 256 = 1024.
  let full = [&long[..255]; 4];
  assert_eq!(refused(Some(&full), &[]), None);
  let mut over = full.to_vec();
  over.push(b"h");
  assert_eq!(refused(Some(&over), &[]), Some((4, 1)));
}

#[test]
fn a_configuration_that_rustls_refuses() {
  let (_, provider) = common::suites().remove(0);
  let mut config = client_config(provider).unwrap();
  config.max_fragment_size = Some(10);
  let mut out = b"unsent".to_vec();
  let refused = RecordIo::client(&Arc::new(config), server_name(), None, &mut out);
  let error = RecordIoError::Tls(Error::BadMaxFragmentSize);
  assert_eq!(refused.err(), Some(error));
  assert_eq!(out, b"unsent");
}

#[test]
fn plaintext_that_comes_with_the_end_of_the_handshake() {
  for (suite, provider) in common::suites() {
    if !is_tls13(suite) {
      continue;
    }
    let mut config = server_config(provider.clone(), &[64]).unwrap();
    config.send_half_rtt_data = true;
    let mut server = Server::new(config);
    let mut client = Client::new(client_config(provider).unwrap());

    let mut flight = server.read(&client.send()).unwrap();
    flight.extend(server.seal(b"early"));
    flight.extend(server.seal(b"bird"));
    client.rx.extend_from_slice(&flight);

    // The handshake is reported first, and the plaintext by the next call.
    let process = |client: &mut Client| client.io.process(&mut client.rx, &mut client.out);
    assert_eq!(process(&mut client), Ok(RxEvent::Established));
    assert!(!client.out.is_empty());
    assert_eq!(process(&mut client), Ok(RxEvent::Plaintext));
    assert_eq!(client.io.plaintext_mut(&mut client.rx), b"early");
    // What is not consumed stays, and the next record joins it.
    client.io.consume(&mut client.rx, 2).unwrap();
    assert_eq!(process(&mut client), Ok(RxEvent::Plaintext));
    assert_eq!(client.io.plaintext_mut(&mut client.rx), b"rlybird");
    client.io.consume(&mut client.rx, 7).unwrap();
    assert!(matches!(process(&mut client), Ok(RxEvent::NeedInput(_))));
  }
}

#[test]
fn the_three_ways_a_stream_ends() {
  for (suite, provider) in common::suites() {
    let client = client_config(provider.clone()).unwrap();
    let server = server_config(provider.clone(), &[64]).unwrap();
    ends(suite, Local::new(client), || connected_over(&provider));
    ends(suite, Local::server(server), || serving_over(&provider));
  }
}

fn ends<S: SideData>(
  suite: SupportedCipherSuite,
  mut fresh: Local,
  connected: impl Fn() -> (Local, Peer<S>),
) {
  // Before the handshake is complete.
  fresh.rx.set_eof();
  let end = [RxEvent::Eof(Eof::MidHandshake)];
  assert_eq!(fresh.read(&[]).unwrap(), end, "{suite:?}");
  assert_eq!(fresh.read(&[]).unwrap(), end, "{suite:?}");

  // Without a close_notify, and in the middle of a record. What came before it is
  // still delivered first.
  let (mut local, mut peer) = connected();
  let mut sealed = peer.seal(b"complete");
  let cut = peer.seal(b"cut off");
  sealed.extend_from_slice(&cut[..cut.len() - 1]);
  local.rx.set_eof();
  let events = local.read(&sealed).unwrap();
  assert_eq!(events, [RxEvent::Plaintext, RxEvent::Eof(Eof::Truncated)]);
  assert_eq!(local.plaintext, b"complete");

  // With one, and the end of the stream reported at the same time.
  let (mut local, mut peer) = connected();
  let mut sealed = peer.seal(b"last words");
  sealed.extend(peer.close());
  local.rx.set_eof();
  let events = local.read(&sealed).unwrap();
  assert_eq!(events, [RxEvent::Plaintext, RxEvent::PeerClosed]);
  assert_eq!(local.read(&[]).unwrap(), [RxEvent::Eof(Eof::CloseNotify)]);
}

#[test]
fn what_follows_a_close_is_ignored() {
  for (_, provider) in common::suites() {
    let (mut client, mut server) = connected_over(&provider);
    let mut sealed = server.seal(b"0123456789");
    sealed.extend(server.close());
    sealed.extend_from_slice(&data(500));
    client.rx.extend_from_slice(&sealed);

    // Four bytes stay unread while the connection closes.
    assert_eq!(
      client.io.process(&mut client.rx, &mut client.out),
      Ok(RxEvent::Plaintext)
    );
    client.io.consume(&mut client.rx, 6).unwrap();
    for _ in 0..50 {
      assert_eq!(
        client.io.process(&mut client.rx, &mut client.out),
        Ok(RxEvent::PeerClosed)
      );
      assert_eq!(client.io.plaintext_mut(&mut client.rx), b"6789");
      // The window holds no more dead bytes than plaintext.
      assert!(client.window_len() <= 8);
      client.rx.extend_from_slice(&data(3_000));
    }

    // Our side is open as long as we like.
    let sealed = client.seal_and_send(&[b"goodbye"]);
    server.read(&sealed).unwrap();
    assert_eq!(server.plaintext, b"goodbye");
  }
}

#[test]
fn keys_are_renewed_from_both_sides() {
  for (suite, provider) in common::suites() {
    if is_tls13(suite) {
      renewed(connected_over(&provider));
      renewed(serving_over(&provider));
    }
  }
}

fn renewed<S: SideData>((mut local, mut peer): (Local, Peer<S>)) {
  // The peer asks. The answer waits for the next record that we send.
  let mut sealed = peer.refresh_keys();
  sealed.extend(peer.seal(b"under new keys"));
  local.read(&sealed).unwrap();
  assert_eq!(local.plaintext, b"under new keys");
  assert!(local.out.is_empty());
  let sealed = local.seal_and_send(&[b"and back"]);
  peer.read(&sealed).unwrap();
  assert_eq!(peer.plaintext, b"and back");
  local.read(&peer.seal(b"still here")).unwrap();

  // We ask.
  local.io.refresh_keys(&mut local.out).unwrap();
  let update = local.send();
  assert!(!update.is_empty());
  peer.read(&update).unwrap();
  let sealed = local.seal_and_send(&[b", under new keys"]);
  peer.read(&sealed).unwrap();
  assert_eq!(peer.plaintext, b"and back, under new keys");
  local.read(&peer.seal(b" as well")).unwrap();
  assert!(local.plaintext.ends_with(b"still here as well"));
}

#[test]
fn a_call_in_the_wrong_phase_changes_nothing() {
  for (suite, provider) in common::suites() {
    let mut client = Client::new(client_config(provider.clone()).unwrap());
    let mut server = Server::new(server_config(provider, &[64]).unwrap());
    let hello = client.send();

    let early = Error::ApiMisuse(ApiMisuse::WriteBeforeHandshakeComplete);
    assert_eq!(
      client.io.seal(&[b"too early"], &mut client.out),
      Err(RecordIoError::Tls(early))
    );
    assert_eq!(
      client.io.refresh_keys(&mut client.out),
      Err(RecordIoError::Tls(Error::HandshakeNotComplete))
    );
    assert!(client.out.is_empty());

    let flight = server.read(&hello).unwrap();
    client.read(&flight).unwrap();
    let answer = server.read(&client.send()).unwrap();
    client.read(&answer).unwrap();
    if !is_tls13(suite) {
      assert_eq!(
        client.io.refresh_keys(&mut client.out),
        Err(RecordIoError::Tls(Error::HandshakeNotComplete))
      );
      assert!(client.out.is_empty());
    }
    let sealed = client.seal_and_send(&[b"in time"]);
    server.read(&sealed).unwrap();
    assert_eq!(server.plaintext, b"in time");

    client.io.send_close_notify(&mut client.out).unwrap();
    client.send();
    let late = Error::ApiMisuse(ApiMisuse::WriteAfterSendPathClosed);
    assert_eq!(
      client.io.seal(&[b"too late"], &mut client.out),
      Err(RecordIoError::Tls(late))
    );
    // A second close is no error, and writes nothing.
    client.io.send_close_notify(&mut client.out).unwrap();
    assert!(client.out.is_empty());
  }
}

/// The server hands out its tickets after the handshake, so these are messages
/// between which application data may come.
#[test]
fn a_session_is_resumed() {
  for (suite, provider) in common::suites() {
    let mut config = client_config(provider.clone()).unwrap();
    config.resumption = Resumption::in_memory_sessions(8);
    let server = server_config(provider, &[64]).unwrap();
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
      let (mut client, mut server) = connected(config.clone(), server.clone());
      let outputs = client.io.as_tls().unwrap().outputs();
      assert_eq!(outputs.handshake_kind(), Some(kind), "{suite:?}");
      assert!(outputs.peer_identity().is_some());
      assert_eq!(client.window_len(), 0);

      let sealed = client.seal_and_send(&[b"ping"]);
      server.read(&sealed).unwrap();
      assert_eq!(server.plaintext, b"ping", "{suite:?}");
      client.read(&server.seal(b"pong")).unwrap();
      assert_eq!(client.plaintext, b"pong", "{suite:?}");
    }
  }
}

/// The length of a certificate that makes the largest handshake message rustls
/// accepts, 0xffff bytes.
fn largest_certificate(tls13: bool) -> usize {
  if tls13 {
    // An empty context, the length of the list, and for its one entry the
    // length of the certificate and no extensions (RFC 9846 section 4.5.1).
    0xffff - (1 + 3 + 3 + 2)
  } else {
    0xffff - (3 + 3)
  }
}

#[test]
fn a_handshake_message_as_large_as_rustls_takes() {
  for (suite, provider) in common::suites() {
    let largest = largest_certificate(is_tls13(suite));
    let mut client = Client::new(client_config(provider.clone()).unwrap());
    let mut server = Server::new(server_config(provider.clone(), &[largest]).unwrap());
    let flight = server.read(&client.send()).unwrap();

    // While rustls joins the message, it cannot say how much more it needs.
    let mut joining = 0;
    let mut most = 0;
    for piece in flight.chunks(100) {
      let events = client.read(piece).unwrap();
      if let Some(RxEvent::NeedInput(need)) = events.last() {
        joining += usize::from(need.min_window().is_none());
      }
      most = most.max(client.window_len());
    }
    assert!(joining > 0, "{suite:?}");
    assert!((0xffff..MAX_TLS_PENDING_CLIENT).contains(&most), "{most}");
    server.read(&client.send()).unwrap();
    assert!(!server.conn.is_handshaking(), "{suite:?}");

    // One byte more is too much for rustls.
    let mut client = Client::new(client_config(provider.clone()).unwrap());
    let mut server = Server::new(server_config(provider, &[largest + 1]).unwrap());
    let flight = server.read(&client.send()).unwrap();
    assert_eq!(
      client.read(&flight),
      Err(RecordIoError::Tls(Error::InvalidMessage(
        InvalidMessage::HandshakePayloadTooLarge
      ))),
      "{suite:?}"
    );
  }
}

#[test]
fn a_message_in_tiny_records_meets_the_cap() {
  for (suite, provider) in common::suites() {
    let mut config = server_config(provider.clone(), &[60_000]).unwrap();
    config.max_fragment_size = Some(32);
    let mut server = Server::new(config);
    let mut client = Client::new(client_config(provider).unwrap());
    let mut flight = server.read(&client.send()).unwrap();
    if !is_tls13(suite) {
      // Under TLS 1.2 the certificate is not encrypted, and a record of 32 bytes
      // carries 27 of it. That is not enough waste to meet the cap, so every
      // record is split once more, into records of one byte.
      flight = one_byte_records(&flight);
    }

    let mut refusal = None;
    for piece in flight.chunks(1_000) {
      match client.read(piece) {
        Ok(events) => assert!(wants_input(&events)),
        Err(error) => {
          refusal = Some(error);
          break;
        }
      }
    }
    let Some(RecordIoError::TlsPendingTooLarge(refused)) = &refusal else {
      panic!("{suite:?}: {refusal:?}");
    };
    assert_eq!(refused.cap(), MAX_TLS_PENDING_CLIENT);
    assert!(refused.pending() > refused.cap());
    assert!(refused.pending() <= refused.cap() + 1_000);

    // The refusal sticks. The sending side does not depend on it.
    let refusal = refusal.unwrap();
    assert_eq!(client.read(&[]), Err(refusal.clone()));
    assert_eq!(client.io.consume(&mut client.rx, 0), Err(refusal));
    assert_eq!(client.io.plaintext_len(), 0);
    client.io.send_close_notify(&mut client.out).unwrap();
    assert!(!client.out.is_empty());
  }
}

#[test]
fn an_error_of_the_peer_ends_the_receive_side_only() {
  for (suite, provider) in common::suites() {
    let (mut client, mut server) = connected_over(&provider);
    let mut wire = server.seal(b"good record");
    let mut bad = server.seal(b"bad record");
    *bad.last_mut().unwrap() ^= 1;
    wire.extend_from_slice(&bad);
    client.rx.extend_from_slice(&wire);

    assert_eq!(
      client.io.process(&mut client.rx, &mut client.out),
      Ok(RxEvent::Plaintext)
    );
    client.io.consume(&mut client.rx, 5).unwrap();
    assert!(client.out.is_empty());

    // The peer is told, once.
    let error = RecordIoError::Tls(Error::DecryptError);
    assert_eq!(
      client.io.process(&mut client.rx, &mut client.out),
      Err(error.clone())
    );
    let alert = client.send();
    assert_eq!(
      server.read(&alert),
      Err(Error::AlertReceived(AlertDescription::BadRecordMac)),
      "{suite:?}"
    );
    assert_eq!(
      client.io.process(&mut client.rx, &mut client.out),
      Err(error.clone())
    );
    assert!(client.out.is_empty());

    // The rest of the good record can still be read.
    assert_eq!(client.io.plaintext_mut(&mut client.rx), b"record");
    client.io.consume(&mut client.rx, 6).unwrap();
    assert_eq!(client.io.plaintext_len(), 0);
    assert_eq!(client.io.seal(&[b"x"], &mut client.out), Err(error));
  }
}

/// A fatal alert from the peer draws no alert from us, so the sending side can
/// still close properly, also after a `seal` that was refused.
#[test]
fn a_refused_seal_does_not_end_the_sending_side() {
  for (_, provider) in common::suites() {
    let (mut client, mut server) = connected_over(&provider);
    // The server tells us that our record was bad.
    let mut bad = client.seal_and_send(&[b"x"]);
    *bad.last_mut().unwrap() ^= 1;
    let mut alert = Vec::new();
    let mut input = bad;
    let mut slice = fulmar_tls::rustls::SliceInput::new(&mut input);
    let refused = server
      .conn
      .read_tls(&mut slice, &mut alert)
      .handle_all(&mut Vec::new());
    assert!(refused.is_err());

    let error = RecordIoError::Tls(Error::AlertReceived(AlertDescription::BadRecordMac));
    assert_eq!(client.read(&alert), Err(error.clone()));
    assert!(client.out.is_empty());
    assert_eq!(client.io.seal(&[b"x"], &mut client.out), Err(error));
    client.io.send_close_notify(&mut client.out).unwrap();
    assert!(!client.out.is_empty());
  }
}

/// A dropped connection has written nothing, whatever it was doing.
#[test]
fn dropping_writes_nothing() {
  for (suite, provider) in common::suites() {
    // Every connection of a kind says the same to this peer, so each can be
    // brought to another step of one handshake.
    let provider = frozen(&provider, suite);
    let client = client_config(provider.clone()).unwrap();
    let server = server_config(provider, &[300]).unwrap();
    dropped_at_every_step(
      suite,
      || Local::new(client.clone()),
      Server::new(server.clone()),
    );
    dropped_at_every_step(
      suite,
      || Local::server(server.clone()),
      Peer::client(client.clone()),
    );
  }
}

fn dropped_at_every_step<S: SideData>(
  suite: SupportedCipherSuite,
  start: impl Fn() -> Local,
  mut peer: Peer<S>,
) {
  let mut local = start();
  let mut wire = Vec::new();
  for _ in 0..3 {
    let answer = peer.read(&local.send()).unwrap();
    local.read(&answer).unwrap();
    wire.extend(answer);
  }
  wire.extend(peer.seal(b"response"));

  let mut answers = 0;
  for len in 0..=wire.len() {
    let mut local = start();
    let first = local.out.len();
    local.read(&wire[..len]).unwrap();
    answers += usize::from(local.out.len() > first);
    if !local.io.is_handshaking() {
      local.seal(&[b"request"]);
    }
    let written = local.out.clone();
    let Local { io, out, .. } = local;
    drop(io);
    assert_eq!(out, written, "{suite:?} after {len} bytes");
  }
  // Some were dropped before they had answered, and some after it.
  assert!((1..wire.len()).contains(&answers), "{suite:?}");
}

/// What the peer still sends after our close can be thrown away unopened, and the
/// connection behind it is in order.
#[test]
fn a_connection_dropped_after_its_close() {
  for (_, provider) in common::suites() {
    closed_and_dropped(connected_over(&provider));
    closed_and_dropped(serving_over(&provider));
  }
}

fn closed_and_dropped<S: SideData>((mut local, mut peer): (Local, Peer<S>)) {
  local.seal(&[b"the last answer"]);
  local.io.send_close_notify(&mut local.out).unwrap();
  let Local { io, out, .. } = local;
  drop(io);
  peer.read(&out).unwrap();
  assert_eq!(peer.plaintext, b"the last answer");
  assert!(!peer.seal(b"still talking").is_empty());
}

#[test]
fn a_replaced_window_is_refused_before_anyone_reads_it() {
  for (_, provider) in common::suites() {
    let (mut client, mut server) = connected_over(&provider);
    let mut wire = server.seal(b"0123456789");
    let next = server.seal(&data(300));
    wire.extend_from_slice(&next[..200]);
    client.rx.extend_from_slice(&wire);
    assert_eq!(
      client.io.process(&mut client.rx, &mut client.out),
      Ok(RxEvent::Plaintext)
    );

    // Another connection's window, of the same length.
    let mut other = VecRx::new();
    other.extend_from_slice(&data(client.window_len()));
    assert!(client.io.plaintext_mut(&mut other).is_empty());
    assert_eq!(client.io.plaintext_mut(&mut client.rx), b"0123456789");
    assert_eq!(
      client.io.consume(&mut other, 1),
      Err(RecordIoError::WindowReplaced)
    );

    // The refusal sticks, also for the right window.
    assert_eq!(client.io.plaintext_len(), 0);
    assert!(client.io.plaintext_mut(&mut client.rx).is_empty());
    assert_eq!(
      client.io.process(&mut client.rx, &mut client.out),
      Err(RecordIoError::WindowReplaced)
    );
    // And the sending side goes on.
    let sealed = client.seal_and_send(&[b"still able to say so"]);
    server.read(&sealed).unwrap();
    assert_eq!(server.plaintext, b"still able to say so");
  }
}

#[test]
fn nothing_of_the_connection_is_printed() {
  for (_, provider) in common::suites() {
    let (mut client, mut server) = connected_over(&provider);
    client.rx.extend_from_slice(&server.seal(b"SECRET"));
    let event = client.io.process(&mut client.rx, &mut client.out);
    assert_eq!(event, Ok(RxEvent::Plaintext));
    let text = format!("{:?} {:?}", client.io, client.rx);
    assert!(text.starts_with("Tls {"), "{text}");
    assert!(!text.contains("SECRET"), "{text}");
    assert!(!text.contains("83, 69, 67"), "{text}");
  }
}

#[test]
fn consume_overrun_reports_counts_and_min_window_pins_partial_record_len() {
  for (_, provider) in common::suites() {
    let (mut client, mut server) = connected_over(&provider);

    // 1. Truncated single TLS record reports exact record length via `NeedRoom::min_window()`.
    let sealed = server.seal(b"0123456789");
    assert!(sealed.len() > 6, "TLS record must exceed header + 1 byte");
    for cut in [5usize, 6, sealed.len() - 1] {
      let mut partial_client = connected_over(&provider);
      let rec = partial_client.1.seal(b"0123456789");
      let cut = cut.min(rec.len() - 1);
      partial_client.0.rx.extend_from_slice(&rec[..cut]);
      match partial_client
        .0
        .io
        .process(&mut partial_client.0.rx, &mut partial_client.0.out)
      {
        Ok(RxEvent::NeedInput(need)) => {
          assert_eq!(
            need.min_window(),
            Some(rec.len()),
            "partial record of {cut}/{} bytes must ask for exact record end",
            rec.len()
          );
        }
        other => panic!("expected NeedInput for partial record cut={cut}, got {other:?}"),
      }
      partial_client.0.rx.extend_from_slice(&rec[cut..]);
      assert_eq!(
        partial_client
          .0
          .io
          .process(&mut partial_client.0.rx, &mut partial_client.0.out),
        Ok(RxEvent::Plaintext)
      );
      assert_eq!(
        partial_client.0.io.plaintext_mut(&mut partial_client.0.rx),
        b"0123456789"
      );
    }

    // 2. Real `RecordIo::consume` overrun reports exact `requested()` and `available()` counts.
    client.rx.extend_from_slice(&sealed);
    assert_eq!(
      client.io.process(&mut client.rx, &mut client.out),
      Ok(RxEvent::Plaintext)
    );
    assert_eq!(client.io.plaintext_mut(&mut client.rx), b"0123456789");
    match client.io.consume(&mut client.rx, 11) {
      Err(RecordIoError::ConsumeOverrun(overrun)) => {
        assert_eq!(overrun.requested(), 11);
        assert_eq!(overrun.available(), 10);
      }
      other => panic!("expected ConsumeOverrun(11, 10), got {other:?}"),
    }
  }
}
