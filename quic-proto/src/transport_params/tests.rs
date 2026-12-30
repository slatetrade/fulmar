use super::*;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

#[test]
fn defaults_roundtrip_and_emit_one_reserved_param() {
  let params = TransportParameters::new();
  assert_eq!(params.max_udp_payload_size(), 65_527);
  assert_eq!(params.ack_delay_exponent(), 3);
  assert_eq!(params.max_ack_delay(), 25);
  assert_eq!(params.active_connection_id_limit(), 2);
  assert!(!params.disable_active_migration());
  assert_eq!(params.max_datagram_frame_size(), None);

  let mut buf = [0u8; 64];
  let n = encode(&params, EndpointRole::Client, 12345, &mut buf).unwrap();
  // Exactly one reserved parameter of form 31*N + 27 must be present.
  let (id_w, id) = varint::decode(&buf[..n]).unwrap();
  assert!(is_reserved_id(id), "expected reserved ID, got {id}");
  let (len_w, val_len) = varint::decode(&buf[id_w..n]).unwrap();
  assert_eq!(id_w + len_w + (val_len as usize), n);

  let decoded = decode(&buf[..n], EndpointRole::Client).unwrap();
  assert_eq!(decoded, params);
}

#[test]
fn seeded_encoding_changes_order_and_is_deterministic() {
  let params = TransportParameters::new()
    .with_max_idle_timeout(30_000)
    .unwrap()
    .with_initial_max_data(1_048_576)
    .unwrap()
    .with_initial_max_stream_data_bidi_local(65_536)
    .unwrap()
    .with_initial_max_streams_bidi(100)
    .unwrap()
    .with_disable_active_migration(true)
    .with_max_datagram_frame_size(Some(65_535))
    .unwrap();

  let mut a1 = [0u8; 256];
  let mut a2 = [0u8; 256];
  let mut b = [0u8; 256];
  let na1 = encode(&params, EndpointRole::Client, 1, &mut a1).unwrap();
  let na2 = encode(&params, EndpointRole::Client, 1, &mut a2).unwrap();
  let nb = encode(&params, EndpointRole::Client, 2, &mut b).unwrap();

  assert_eq!(&a1[..na1], &a2[..na2]);
  assert_ne!(&a1[..na1], &b[..nb]);
  assert_eq!(decode(&a1[..na1], EndpointRole::Client).unwrap(), params);
  assert_eq!(decode(&b[..nb], EndpointRole::Client).unwrap(), params);
}

#[test]
fn duplicate_known_and_unknown_parameters_are_rejected() {
  // Duplicate known parameter (max_idle_timeout twice).
  let dup_known = [0x01, 0x01, 0x05, 0x01, 0x01, 0x06];
  let err = decode(&dup_known, EndpointRole::Client).unwrap_err();
  assert_eq!(err, TransportParamsError::DuplicateParameter(0x01));
  assert_eq!(
    err.to_transport(),
    Some(TransportError::TransportParameterError)
  );

  // Duplicate unknown parameter (0x1b twice).
  let dup_unknown = [0x1b, 0x00, 0x1b, 0x00];
  let err = decode(&dup_unknown, EndpointRole::Client).unwrap_err();
  assert_eq!(err, TransportParamsError::DuplicateParameter(0x1b));

  // Duplicate unknown parameter past the 64-entry stack cache (fallback prefix scan).
  let mut many = std::vec::Vec::new();
  let mut tmp = [0u8; 8];
  for i in 0..70u64 {
    let id = 0x1000 + i;
    let w = varint::encode(id, &mut tmp).unwrap();
    many.extend_from_slice(&tmp[..w]);
    many.push(0x00);
  }
  assert!(decode(&many, EndpointRole::Client).is_ok());
  // Repeat ID 0x1000 (the very first unknown ID) as the 71st entry.
  let w = varint::encode(0x1000, &mut tmp).unwrap();
  many.extend_from_slice(&tmp[..w]);
  many.push(0x00);
  assert_eq!(
    decode(&many, EndpointRole::Client),
    Err(TransportParamsError::DuplicateParameter(0x1000))
  );
}

#[test]
fn server_only_parameters_and_preferred_address_rules() {
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let pref = PreferredAddress::new(
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443),
    SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0),
    cid,
    [0xaau8; 16],
  )
  .unwrap();

  let server_params = TransportParameters::new()
    .with_original_destination_connection_id(Some(cid))
    .with_stateless_reset_token(Some([0x11; 16]))
    .with_preferred_address(Some(pref))
    .with_initial_source_connection_id(Some(cid))
    .with_retry_source_connection_id(Some(cid));

  let mut buf = [0u8; 256];
  let n = encode(&server_params, EndpointRole::Server, 7, &mut buf).unwrap();
  assert_eq!(
    decode(&buf[..n], EndpointRole::Server).unwrap(),
    server_params
  );

  // Decoding server-only params as Client MUST fail.
  let err = decode(&buf[..n], EndpointRole::Client).unwrap_err();
  assert!(err.is_client_sent_server_only());

  // Server advertising preferred_address with zero-length initial_source_connection_id -> error.
  let bad = TransportParameters::new()
    .with_preferred_address(Some(pref))
    .with_initial_source_connection_id(Some(ConnectionId::EMPTY));
  assert_eq!(
    encode(&bad, EndpointRole::Server, 0, &mut buf),
    Err(TransportParamsError::ZeroCidWithPreferredAddress)
  );
}
