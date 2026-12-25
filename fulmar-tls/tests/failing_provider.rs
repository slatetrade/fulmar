//! What is left in `out` when a provider fails to seal a record.
//!
//! The driver sends `out` even after an error, so plaintext that stays there
//! goes out on the wire. Every test here therefore searches `out` for the
//! plaintext, and does not only look at the error.
#![cfg(all(
  feature = "test-harness",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

mod common;

use common::{
  Client, Local, Peer, Server, connected,
  failing::{
    FAULTS, Failing, Fault, SECRET, contains, fail_after, fail_once, failing, failing_server, lost,
    repair, reset, secret,
  },
  is_tls13,
};
use fulmar_tls::{
  RecordIoError, RxEvent,
  harness::peer::{client_config, server_config, with_encrypter},
  rustls::{
    CipherSuiteCommon, Error, SideData, SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite,
    crypto::{
      CryptoProvider,
      cipher::{EncodableVersion, OutboundPlain, Record, RecordEncrypter},
    },
    enums::{ContentType, ProtocolVersion},
  },
};

#[test]
fn a_failed_seal_leaves_no_plaintext() {
  for (suite, provider) in common::suites() {
    for fault in FAULTS {
      for (sealed, records) in [(0, 1), (0, 4), (2, 4), (3, 4)] {
        let case = format!("{suite:?}, {fault:?} after {sealed} of {records}");
        failed_seal(&case, fault, sealed, records, failing(&provider));
        failed_seal(&case, fault, sealed, records, failing_server(&provider));
      }
    }
  }
}

fn failed_seal<S: SideData>(
  case: &str,
  fault: Fault,
  sealed: usize,
  records: usize,
  (mut local, mut peer): (Local, Peer<S>),
) {
  let limit = local.io.record_plaintext_limit().unwrap();
  let bytes = secret(limit * records - 100);

  // An earlier record waits in the output, and is none of the call's.
  local.seal(&[b"earlier"]);
  let start = local.out.len();
  fail_after(sealed, fault);
  // The slices end inside records, so those are gathered.
  let (head, body) = bytes.split_at(1_000);
  let error = RecordIoError::Tls(Error::EncryptError);
  assert_eq!(
    local.io.seal(&[head, body], &mut local.out),
    Err(error.clone()),
    "{case}"
  );

  assert!(!contains(&local.out, SECRET), "{case}");
  // What stays are the records that were sealed. One less when the failed one
  // left nothing, because the last record is then taken for it.
  let kept = match fault {
    Fault::Part | Fault::Whole => sealed,
    Fault::Nothing => sealed.saturating_sub(1),
  };
  assert_eq!(local.out.len() - start, kept * (5 + 16_384), "{case}");

  // And the peer can open every one of them.
  let answer = peer.read(&local.send()).unwrap();
  assert!(answer.is_empty());
  let opened = peer.plaintext.strip_prefix(b"earlier").unwrap();
  assert_eq!(opened, &bytes[..kept * limit], "{case}");

  // Nothing goes out any more, although the provider would work again.
  repair();
  let mut out = Vec::new();
  assert_eq!(local.io.seal(&[b"x"], &mut out), Err(error.clone()));
  assert_eq!(local.io.seal(&[], &mut out), Err(error.clone()));
  assert_eq!(local.io.send_close_notify(&mut out), Err(error.clone()));
  assert_eq!(local.io.refresh_keys(&mut out), Err(error));
  assert!(out.is_empty(), "{case}");

  // The receive side goes on.
  local.read(&peer.seal(b"response")).unwrap();
  assert_eq!(local.plaintext, b"response", "{case}");
}

/// Of the calls that send one record, nothing stays at all.
#[test]
fn a_failed_alert_or_key_update_leaves_nothing() {
  type Call = fn(&mut Client) -> Result<(), RecordIoError>;
  let close: Call = |client| client.io.send_close_notify(&mut client.out);
  let update: Call = |client| client.io.refresh_keys(&mut client.out);

  for (suite, provider) in common::suites() {
    for fault in FAULTS {
      for call in [close, update] {
        let (mut client, _) = failing(&provider);
        client.seal(&[b"earlier"]);
        let earlier = client.out.clone();
        fail_after(0, fault);
        let result = call(&mut client);
        assert_eq!(client.out, earlier, "{suite:?} {fault:?}");
        if result == Err(RecordIoError::Tls(Error::HandshakeNotComplete)) {
          // TLS 1.2 has no key update.
          assert!(!is_tls13(suite));
          continue;
        }
        let error = Err(RecordIoError::Tls(Error::EncryptError));
        assert_eq!(result, error, "{suite:?} {fault:?}");
        assert_eq!(call(&mut client), error, "{suite:?} {fault:?}");
        assert_eq!(client.out, earlier, "{suite:?} {fault:?}");
      }
    }
  }
}

/// The answer to the peer's key update is sealed when that arrives, and waits.
/// It goes out in front of the next record, and stays when that one fails after
/// it has appended something.
#[test]
fn a_sealed_key_update_stays_in_front_of_a_failed_record() {
  for (suite, provider) in common::suites() {
    if !is_tls13(suite) {
      continue;
    }
    for fault in FAULTS {
      let (mut client, mut server) = failing(&provider);
      client.read(&server.refresh_keys()).unwrap();
      fail_after(0, fault);
      let error = Err(RecordIoError::Tls(Error::EncryptError));
      assert_eq!(client.io.seal(&[SECRET], &mut client.out), error);
      assert!(!contains(&client.out, SECRET));
      if fault == Fault::Nothing {
        assert!(client.out.is_empty(), "{suite:?}");
      } else {
        // A header, a message of five bytes, its type and a tag.
        assert_eq!(client.out.len(), 5 + 5 + 17, "{suite:?} {fault:?}");
        assert!(server.read(&client.send()).unwrap().is_empty());
      }
    }
  }
}

/// rustls closes a connection by itself when a key of TLS 1.2 is used up. That
/// `seal` fails, and its alert is no leftover.
#[test]
fn an_exhausted_key_closes_the_connection() {
  for (suite, provider) in common::suites() {
    let SupportedCipherSuite::Tls12(suite) = suite else {
      continue;
    };
    // The Finished message is the first record of the key.
    let limited: &'static Tls12CipherSuite = Box::leak(Box::new(Tls12CipherSuite {
      common: common_with_limit(&suite.common, 4),
      protocol_version: suite.protocol_version,
      prf_provider: suite.prf_provider,
      kx: suite.kx,
      sign: suite.sign,
      aead_alg: suite.aead_alg,
    }));
    let limited = CryptoProvider {
      tls12_cipher_suites: vec![limited].into(),
      ..provider.clone()
    };
    let (mut client, mut server) = connected(
      client_config(limited).unwrap(),
      server_config(provider, &[64]).unwrap(),
    );

    for _ in 0..3 {
      client.seal(&[b"."]);
    }
    let start = client.out.len();
    let error = RecordIoError::Tls(Error::EncryptError);
    assert_eq!(
      client.io.seal(&[SECRET], &mut client.out),
      Err(error.clone())
    );
    assert!(!contains(&client.out, SECRET));
    assert!(client.out.len() > start);
    assert_eq!(client.out[start], 21, "an alert");
    assert_eq!(client.io.seal(&[SECRET], &mut client.out), Err(error));

    // The peer reads the three records, and then an orderly close.
    let mut input = client.send();
    let mut slice = fulmar_tls::rustls::SliceInput::new(&mut input);
    let mut plaintext = Vec::new();
    let state = server
      .conn
      .read_tls(&mut slice, &mut Vec::new())
      .handle_all(&mut plaintext)
      .unwrap();
    assert_eq!(plaintext, b"...");
    assert!(state.peer_has_closed());
  }
}

/// Under TLS 1.3 rustls renews the key by itself, and nobody notices.
#[test]
fn a_key_of_tls13_is_renewed_before_it_is_used_up() {
  for (suite, provider) in common::suites() {
    let SupportedCipherSuite::Tls13(suite) = suite else {
      continue;
    };
    let limited: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
      common: common_with_limit(&suite.common, 5),
      protocol_version: suite.protocol_version,
      hkdf_provider: suite.hkdf_provider,
      aead_alg: suite.aead_alg,
      quic: None,
    }));
    let limited = CryptoProvider {
      tls13_cipher_suites: vec![limited].into(),
      ..provider.clone()
    };
    let (mut client, mut server) = connected(
      client_config(limited).unwrap(),
      server_config(provider, &[64]).unwrap(),
    );
    let mut sent = Vec::new();
    for turn in 0..40u8 {
      sent.push(turn);
      let sealed = client.seal_and_send(&[&[turn]]);
      server.read(&sealed).unwrap();
      // The server renews its keys in answer, in front of its next record.
      client.read(&server.seal(&[turn])).unwrap();
    }
    assert_eq!(server.plaintext, sent);
    assert_eq!(client.plaintext, sent);
  }
}

fn common_with_limit(common: &CipherSuiteCommon, limit: u64) -> CipherSuiteCommon {
  CipherSuiteCommon {
    suite: common.suite,
    hash_provider: common.hash_provider,
    confidentiality_limit: limit,
  }
}

/// Runs a handshake in which the client's first sealed record fails with
/// `error`. Returns the client and what its receive side answered.
fn handshake(
  provider: &CryptoProvider,
  fault: Fault,
  error: Error,
) -> (Client, Result<Vec<RxEvent>, RecordIoError>) {
  reset();
  let config = client_config(with_encrypter(provider, Failing::wrap)).unwrap();
  let mut client = Client::new(config);
  let mut server = Server::new(server_config(provider.clone(), &[64]).unwrap());
  let flight = server.read(&client.send()).unwrap();
  // Only this record fails, and an alert after it is sealed again.
  fail_once(fault, error);
  let result = client.read(&flight);
  (client, result)
}

/// The same on a server. Its first sealed record is in its answer to the hello
/// under TLS 1.3, and is its Finished message under TLS 1.2.
fn serve(
  provider: &CryptoProvider,
  fault: Fault,
  error: Error,
) -> (Local, Result<Vec<RxEvent>, RecordIoError>) {
  reset();
  let config = server_config(with_encrypter(provider, Failing::wrap), &[64]).unwrap();
  let mut local = Local::server(config);
  let mut peer = Peer::client(client_config(provider.clone()).unwrap());
  let hello = peer.read(&[]).unwrap();
  fail_once(fault, error);
  let mut result = local.read(&hello);
  if result.is_ok() {
    let flight = peer.read(&local.send()).unwrap();
    result = local.read(&flight);
  }
  (local, result)
}

/// The messages that were not sealed, which `out` must not hold.
fn unsealed() -> Vec<u8> {
  let lost = lost();
  let first = lost[0];
  assert!(matches!(first, 8 | 20), "EncryptedExtensions or Finished");
  lost
}

#[test]
fn a_failure_inside_a_handshake_leaves_nothing() {
  // rustls answers the second error with an alert, which it appends behind the
  // record that failed.
  let errors = [Error::EncryptError, Error::General("no".into())];
  for (suite, provider) in common::suites() {
    for error in &errors {
      for fault in FAULTS {
        if fault == Fault::Whole && *error != Error::EncryptError {
          // The next test.
          continue;
        }
        for side in [handshake, serve] {
          let case = format!("{suite:?}, {fault:?} with {error:?}");
          let (mut local, result) = side(&provider, fault, error.clone());
          let error = RecordIoError::Tls(error.clone());
          assert_eq!(result, Err(error.clone()), "{case}");
          assert!(!contains(&local.out, &unsealed()), "{case}");
          assert!(local.io.is_handshaking());

          if fault == Fault::Nothing && error != RecordIoError::Tls(Error::EncryptError) {
            // Nobody can tell this from any other error of a handshake. All that
            // was appended is whole and sealed, the alert among it.
            assert!(!local.out.is_empty(), "{case}");
            continue;
          }
          // Everything that the call had appended is gone, with the alert, and
          // the sending side with it.
          assert!(local.out.is_empty(), "{case}");
          assert_eq!(local.io.send_close_notify(&mut local.out), Err(error));
          assert!(local.out.is_empty(), "{case}");
        }
      }
    }
  }
}

/// A case that nobody can see from outside: the record looks sealed, and
/// the alert behind it is. The documentation of `RecordIo::client` puts it on the
/// provider. When this test fails, that paragraph can go.
#[test]
fn the_case_that_is_left_to_the_provider() {
  for (suite, provider) in common::suites() {
    let error = Error::General("no".into());
    let (client, result) = handshake(&provider, Fault::Whole, error.clone());
    assert_eq!(result, Err(RecordIoError::Tls(error)));
    assert!(contains(&client.out, &unsealed()), "{suite:?}");
  }
}

/// The faults of this file do what they say, or the tests above prove nothing.
#[test]
fn the_faults_leave_what_they_say() {
  /// Knows how long a sealed payload is, and is never asked for one.
  struct Overhead;

  impl RecordEncrypter for Overhead {
    fn encrypt(
      &mut self,
      _: Record<OutboundPlain<'_>>,
      _: u64,
      _: &mut Vec<u8>,
    ) -> Result<(), Error> {
      panic!("a record was sealed");
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
      payload_len + 17
    }
  }

  reset();
  let mut encrypter = Failing::wrap(Box::new(Overhead), true);
  let bytes = secret(100);
  for (fault, len) in [
    (Fault::Nothing, 0),
    (Fault::Part, 5 + 100),
    (Fault::Whole, 5 + 100 + 17),
  ] {
    let record = Record::new(
      ContentType::ApplicationData,
      EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
      OutboundPlain::from(&bytes),
    );
    let mut out = Vec::new();
    fail_after(0, fault);
    let result = encrypter.encrypt(record, 0, &mut out);
    assert_eq!(result, Err(Error::EncryptError));
    assert_eq!(out.len(), len);
    assert_eq!(contains(&out, &bytes), fault != Fault::Nothing);
  }
}
