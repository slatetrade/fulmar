use super::*;

#[test]
fn encode_then_decode_roundtrip() {
  let ours = Settings::for_server(); // enable_connect_protocol = true
  let mut buf = [0u8; 64];
  let n = ours.encode_payload(&mut buf).unwrap();
  let got = Settings::decode_payload(&buf[..n]).unwrap();
  assert!(got.enable_connect_protocol());
  assert_eq!(got.qpack_max_table_capacity(), 0);
}

#[test]
fn client_settings_omit_connect_protocol() {
  assert!(!Settings::for_client().enable_connect_protocol());
}

#[test]
fn server_payload_contains_enable_connect_protocol() {
  let mut buf = [0u8; 64];
  let n = Settings::for_server().encode_payload(&mut buf).unwrap();
  // ENABLE_CONNECT_PROTOCOL (0x08) = 1 (0x01), both single-byte varints.
  assert!(buf[..n].windows(2).any(|w| w == [0x08, 0x01]));
}

#[test]
fn duplicate_setting_is_error() {
  // two QPACK_MAX_TABLE_CAPACITY (0x01) entries.
  assert!(matches!(
    Settings::decode_payload(&[0x01, 0x00, 0x01, 0x00]),
    Err(SettingsError::Duplicate(_))
  ));
}

#[test]
fn unknown_setting_ignored() {
  // id 0x21 (GREASE) value 0 — ignored, leaves defaults.
  let got = Settings::decode_payload(&[0x21, 0x00]).unwrap();
  assert!(!got.enable_connect_protocol());
}

#[test]
fn reserved_http2_setting_is_error() {
  // 0x02 (HTTP/2 SETTINGS_ENABLE_PUSH) is reserved in HTTP/3.
  assert!(matches!(
    Settings::decode_payload(&[0x02, 0x00]),
    Err(SettingsError::Reserved(_))
  ));
}

#[test]
fn truncated_payload_is_error() {
  // identifier present, value missing.
  assert!(matches!(
    Settings::decode_payload(&[0x01]),
    Err(SettingsError::Truncated(_))
  ));
}

#[test]
fn decodes_max_field_section_size() {
  // id 0x06, value 0 (single-byte varint 0x00) — exercises the NonZeroU64 +1 encoding.
  let zero = Settings::decode_payload(&[0x06, 0x00]).unwrap();
  assert_eq!(zero.max_field_section_size(), Some(0));
  // id 0x06, value 63 (single-byte varint 0x3f).
  let got = Settings::decode_payload(&[0x06, 0x3f]).unwrap();
  assert_eq!(got.max_field_section_size(), Some(63));
  // id 0x06, value varint::MAX (8-byte varint 0xff..0xff) — upper boundary.
  let max =
    Settings::decode_payload(&[0x06, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).unwrap();
  assert_eq!(max.max_field_section_size(), Some(crate::varint::MAX));
}

#[test]
fn all_reserved_http2_settings_rejected() {
  for id in [0x02u8, 0x03, 0x04, 0x05] {
    assert!(
      matches!(
        Settings::decode_payload(&[id, 0x00]),
        Err(SettingsError::Reserved(_))
      ),
      "id {id:#x} should be reserved"
    );
  }
  // Boundary: 0x01 and 0x06 are valid HTTP/3 identifiers, NOT reserved.
  assert!(Settings::decode_payload(&[0x01, 0x00]).is_ok());
  assert!(Settings::decode_payload(&[0x06, 0x00]).is_ok());
}

#[test]
fn client_payload_exact_bytes() {
  // for_client encodes QPACK_MAX_TABLE_CAPACITY=0, QPACK_BLOCKED_STREAMS=0,
  // and MAX_FIELD_SECTION_SIZE=65536 (0x06, 4-byte varint 0x80_01_00_00).
  // It must NOT contain ENABLE_CONNECT_PROTOCOL (0x08).
  let mut buf = [0u8; 64];
  let n = Settings::for_client().encode_payload(&mut buf).unwrap();
  assert_eq!(
    &buf[..n],
    &[0x01, 0x00, 0x07, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00]
  );
}

#[test]
fn for_client_and_for_server_advertise_max_field_section_size() {
  // Both roles announce SETTINGS_MAX_FIELD_SECTION_SIZE = 65_536 so peers
  // know the decoded field-section limit enforced on both static and dynamic paths.
  let expected = Some(crate::qpack::MAX_DECODED_FIELD_SECTION_BYTES as u64);
  assert_eq!(Settings::for_client().max_field_section_size(), expected);
  assert_eq!(Settings::for_server().max_field_section_size(), expected);

  let mut buf = [0u8; 64];
  let n = Settings::for_client().encode_payload(&mut buf).unwrap();
  let dec_c = Settings::decode_payload(&buf[..n]).unwrap();
  assert_eq!(dec_c.max_field_section_size(), expected);

  let n = Settings::for_server().encode_payload(&mut buf).unwrap();
  let dec_s = Settings::decode_payload(&buf[..n]).unwrap();
  assert_eq!(dec_s.max_field_section_size(), expected);

  // A peer omitting SETTINGS_MAX_FIELD_SECTION_SIZE still decodes as None (unlimited).
  assert_eq!(
    Settings::decode_payload(&[])
      .unwrap()
      .max_field_section_size(),
    None
  );
}

#[test]
fn client_roundtrip_and_connect_protocol_values() {
  let mut buf = [0u8; 64];
  let n = Settings::for_client().encode_payload(&mut buf).unwrap();
  let got = Settings::decode_payload(&buf[..n]).unwrap();
  assert!(!got.enable_connect_protocol());
  assert_eq!(
    got.max_field_section_size(),
    Some(crate::qpack::MAX_DECODED_FIELD_SECTION_BYTES as u64)
  );
  // Explicit enable / disable; an out-of-range value is a connection error
  // (RFC 8441 §3 / RFC 9220: the value MUST be 0 or 1).
  assert!(
    Settings::decode_payload(&[0x08, 0x01])
      .unwrap()
      .enable_connect_protocol()
  );
  assert!(
    !Settings::decode_payload(&[0x08, 0x00])
      .unwrap()
      .enable_connect_protocol()
  );
  assert!(matches!(
    Settings::decode_payload(&[0x08, 0x02]),
    Err(SettingsError::InvalidConnectProtocol(2))
  ));
}

#[test]
fn enable_connect_protocol_rejects_invalid_value() {
  // RFC 8441 §3 (RFC 9220): ENABLE_CONNECT_PROTOCOL MUST be 0 or 1; anything
  // else is a connection error rather than the old lenient "treat as disabled".
  assert!(matches!(
    Settings::decode_payload(&[0x08, 0x02]),
    Err(SettingsError::InvalidConnectProtocol(_))
  ));
}

#[test]
fn encode_rejects_small_buffer() {
  assert!(
    Settings::for_server()
      .encode_payload(&mut [0u8; 1])
      .is_err()
  );
}

#[test]
fn duplicate_known_settings_rejected_while_duplicate_unknown_grease_ignored() {
  // Known identifiers (0x01, 0x06, 0x07, 0x08, 0x33) each reject duplicates.
  for id in [0x01u8, 0x06, 0x07, 0x08, 0x33] {
    assert_eq!(
      Settings::decode_payload(&[id, 0x00, id, 0x00]),
      Err(SettingsError::Duplicate(u64::from(id))),
      "duplicate known setting {id:#x} must fail"
    );
  }
  // Exclusion: unknown / GREASE identifiers are ignored without duplicate tracking.
  let got = Settings::decode_payload(&[0x21, 0x00, 0x21, 0x01]).unwrap();
  assert_eq!(got, Settings::wire_defaults());
}

#[test]
fn h3_datagram_setting_roundtrip_and_strict_bool_validation() {
  assert!(!Settings::for_client().enable_h3_datagram());
  assert!(!Settings::for_server().enable_h3_datagram());

  let enabled = Settings::for_client().with_h3_datagram(true);
  assert!(enabled.enable_h3_datagram());
  let mut buf = [0u8; 64];
  let n = enabled.encode_payload(&mut buf).unwrap();
  assert!(buf[..n].windows(2).any(|w| w == [0x33, 0x01]));
  let decoded = Settings::decode_payload(&buf[..n]).unwrap();
  assert!(decoded.enable_h3_datagram());

  assert!(
    !Settings::decode_payload(&[0x33, 0x00])
      .unwrap()
      .enable_h3_datagram()
  );
  assert!(
    Settings::decode_payload(&[0x33, 0x01])
      .unwrap()
      .enable_h3_datagram()
  );
  assert_eq!(
    Settings::decode_payload(&[0x33, 0x02]),
    Err(SettingsError::InvalidH3Datagram(2))
  );
  assert_eq!(
    Settings::decode_payload(&[0x33, 0x00, 0x33, 0x01]),
    Err(SettingsError::Duplicate(0x33))
  );
}
