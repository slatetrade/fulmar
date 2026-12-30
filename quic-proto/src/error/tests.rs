use super::*;

#[test]
fn detail_accessors_and_display() {
  let buf = BufferTooSmallDetail::new(32, 8);
  assert_eq!((buf.needed(), buf.have()), (32, 8));
  assert_eq!(
    std::format!("{buf}"),
    "output buffer too small: needed 32 bytes, had 8"
  );

  let trunc = TruncatedDetail::new(4);
  assert_eq!(trunc.needed(), 4);
  assert_eq!(
    std::format!("{trunc}"),
    "truncated input: need at least 4 more bytes"
  );
}

#[test]
fn rfc9000_transport_error_codes_roundtrip() {
  let known = [
    (0x00, TransportError::NoError, "NO_ERROR"),
    (0x01, TransportError::InternalError, "INTERNAL_ERROR"),
    (
      0x02,
      TransportError::ConnectionRefused,
      "CONNECTION_REFUSED",
    ),
    (0x03, TransportError::FlowControlError, "FLOW_CONTROL_ERROR"),
    (0x04, TransportError::StreamLimitError, "STREAM_LIMIT_ERROR"),
    (0x05, TransportError::StreamStateError, "STREAM_STATE_ERROR"),
    (0x06, TransportError::FinalSizeError, "FINAL_SIZE_ERROR"),
    (
      0x07,
      TransportError::FrameEncodingError,
      "FRAME_ENCODING_ERROR",
    ),
    (
      0x08,
      TransportError::TransportParameterError,
      "TRANSPORT_PARAMETER_ERROR",
    ),
    (
      0x09,
      TransportError::ConnectionIdLimitError,
      "CONNECTION_ID_LIMIT_ERROR",
    ),
    (
      0x0a,
      TransportError::ProtocolViolation,
      "PROTOCOL_VIOLATION",
    ),
    (0x0b, TransportError::InvalidToken, "INVALID_TOKEN"),
    (0x0c, TransportError::ApplicationError, "APPLICATION_ERROR"),
    (
      0x0d,
      TransportError::CryptoBufferExceeded,
      "CRYPTO_BUFFER_EXCEEDED",
    ),
    (0x0e, TransportError::KeyUpdateError, "KEY_UPDATE_ERROR"),
    (0x0f, TransportError::AeadLimitReached, "AEAD_LIMIT_REACHED"),
    (0x10, TransportError::NoViablePath, "NO_VIABLE_PATH"),
  ];

  for (code, err, name) in known {
    assert_eq!(TransportError::from_code(code), Some(err));
    assert_eq!(err.code(), code);
    assert_eq!(err.as_str(), name);
    assert_eq!(err.crypto_alert(), None);
    let rendered = std::format!("{err}");
    assert!(rendered.starts_with(name), "{rendered}");
    assert!(rendered.contains(err.description()), "{rendered}");
  }

  for code in 0x11u64..0x0100 {
    assert_eq!(TransportError::from_code(code), None, "code {code:#x}");
  }
  assert_eq!(TransportError::from_code(0x0200), None);
  assert_eq!(TransportError::from_code(crate::varint::MAX), None);
  assert_eq!(TransportError::from_code(u64::MAX), None);
}

#[test]
fn crypto_error_range_0x0100_to_0x01ff() {
  for alert in 0u8..=255 {
    let code = 0x0100u64 | u64::from(alert);
    let err = TransportError::from_code(code).expect("in crypto error range");
    assert_eq!(err, TransportError::CryptoError(alert));
    assert_eq!(err.code(), code);
    assert_eq!(err.crypto_alert(), Some(alert));
    assert_eq!(err.as_str(), "CRYPTO_ERROR");
    assert!(err.is_crypto_error());
    let text = std::format!("{err}");
    assert!(text.contains("CRYPTO_ERROR"), "{text}");
    assert!(text.contains(&std::format!("{alert:#04x}")), "{text}");
  }

  assert_eq!(
    std::format!("{}", TransportError::CryptoError(40)),
    "CRYPTO_ERROR: cryptographic handshake failed (TLS alert 0x28: handshake_failure)"
  );
  assert_eq!(
    std::format!("{}", TransportError::CryptoError(120)),
    "CRYPTO_ERROR: cryptographic handshake failed (TLS alert 0x78: no_application_protocol)"
  );
  assert_eq!(
    std::format!("{}", TransportError::CryptoError(255)),
    "CRYPTO_ERROR: cryptographic handshake failed (TLS alert 0xff)"
  );
}
