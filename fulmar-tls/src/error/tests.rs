use super::*;
use std::format;

#[test]
fn every_refusal_has_a_text() {
  let cases = [
    (
      RecordIoError::WindowShrunk(WindowShrunk::new(10, 7)),
      "the receive window has 7 bytes where the last call left 10",
      "WindowShrunk { expected: 10, actual: 7 }",
    ),
    (
      RecordIoError::WindowReplaced,
      "the receive window was replaced between two calls",
      "WindowReplaced",
    ),
    (
      RecordIoError::ConsumeOverrun(ConsumeOverrun::new(5, 3)),
      "5 plaintext bytes consumed out of 3",
      "ConsumeOverrun { requested: 5, available: 3 }",
    ),
    (
      RecordIoError::AdvanceRefused,
      "the receive buffer did not advance inside its window",
      "AdvanceRefused",
    ),
    (
      RecordIoError::TlsPendingTooLarge(TlsPendingTooLarge::new(99_000, 98_304)),
      "99000 TLS bytes pending without progress, more than 98304",
      "TlsPendingTooLarge { pending: 99000, cap: 98304 }",
    ),
    (
      RecordIoError::ForeignPayload,
      "application data outside the bytes that rustls released",
      "ForeignPayload",
    ),
    (
      RecordIoError::InvalidAlpn(InvalidAlpn::new(2, 256)),
      "ALPN id 2 of 256 bytes cannot be offered",
      "InvalidAlpn { index: 2, len: 256 }",
    ),
    (
      RecordIoError::EarlyDataEnabled,
      "the server's configuration allows early data",
      "EarlyDataEnabled",
    ),
    (
      RecordIoError::NoRoots,
      "the system has no trust anchor that can be read",
      "NoRoots",
    ),
  ];
  for (error, display, debug) in cases {
    assert_eq!(format!("{error}"), display);
    assert_eq!(format!("{error:?}"), debug);
    assert!(core::error::Error::source(&error).is_none());
  }
}

#[test]
fn a_refusal_becomes_the_error_of_its_name() {
  let shrunk = WindowShrunk::new(2, 1);
  let overrun = ConsumeOverrun::new(2, 1);
  let pending = TlsPendingTooLarge::new(2, 1);
  let cases = [
    (
      Refusal::WindowShrunk(shrunk),
      RecordIoError::WindowShrunk(shrunk),
    ),
    (Refusal::WindowReplaced, RecordIoError::WindowReplaced),
    (
      Refusal::ConsumeOverrun(overrun),
      RecordIoError::ConsumeOverrun(overrun),
    ),
    (Refusal::AdvanceRefused, RecordIoError::AdvanceRefused),
    (
      Refusal::TlsPendingTooLarge(pending),
      RecordIoError::TlsPendingTooLarge(pending),
    ),
    (Refusal::ForeignPayload, RecordIoError::ForeignPayload),
  ];
  for (refusal, error) in cases {
    assert_eq!(RecordIoError::from(refusal), error);
  }
}

/// rustls prints the names in the peer's certificate, and what a provider or a
/// verifier put into its error. We print neither.
#[cfg(feature = "rustls")]
#[test]
fn nothing_of_the_peer_is_printed() {
  use rustls::{
    Error,
    error::{AlertDescription, CertificateError, PeerMisbehaved},
    pki_types::ServerName,
  };
  use std::{string::String, vec};

  let cases = [
    (
      Error::InvalidCertificate(CertificateError::NotValidForNameContext {
        expected: ServerName::try_from("host.example").unwrap(),
        presented: vec![String::from("secret.example")],
      }),
      "invalid certificate",
    ),
    (Error::General(String::from("secret")), "other"),
    (Error::Unreachable("secret"), "other"),
    (Error::DecryptError, "cannot decrypt"),
    (
      Error::AlertReceived(AlertDescription::HandshakeFailure),
      "alert received",
    ),
    (
      Error::PeerMisbehaved(PeerMisbehaved::TooManyEmptyFragments),
      "peer misbehaved",
    ),
  ];
  for (error, kind) in cases {
    let error = RecordIoError::Tls(error);
    assert_eq!(format!("{error}"), format!("tls: {kind}"));
    assert_eq!(format!("{error:?}"), format!("Tls({kind})"));
  }
}
