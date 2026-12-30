//! QUIC transport parameter decoder (RFC 9000 §7.4, §18; RFC 9221 §3).

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use crate::{
  cid::{ConnectionId, MAX_CID_LEN},
  error::TruncatedDetail,
  frame::MAX_STREAMS_LIMIT,
  transport_params::{
    EndpointRole, MAX_ACK_DELAY_EXPONENT, MAX_MAX_ACK_DELAY, MIN_ACTIVE_CONNECTION_ID_LIMIT,
    MIN_MAX_UDP_PAYLOAD_SIZE, PARAM_ACK_DELAY_EXPONENT, PARAM_ACTIVE_CONNECTION_ID_LIMIT,
    PARAM_DISABLE_ACTIVE_MIGRATION, PARAM_INITIAL_MAX_DATA,
    PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
    PARAM_INITIAL_MAX_STREAM_DATA_UNI, PARAM_INITIAL_MAX_STREAMS_BIDI,
    PARAM_INITIAL_MAX_STREAMS_UNI, PARAM_INITIAL_SOURCE_CONNECTION_ID, PARAM_MAX_ACK_DELAY,
    PARAM_MAX_DATAGRAM_FRAME_SIZE, PARAM_MAX_IDLE_TIMEOUT, PARAM_MAX_UDP_PAYLOAD_SIZE,
    PARAM_ORIGINAL_DESTINATION_CONNECTION_ID, PARAM_PREFERRED_ADDRESS,
    PARAM_RETRY_SOURCE_CONNECTION_ID, PARAM_STATELESS_RESET_TOKEN, PreferredAddress,
    TransportParameters, TransportParamsError,
  },
  varint::{self, VarintError},
};

const UNKNOWN_CACHE_CAP: usize = 64;

/// Decodes and validates a `quic_transport_parameters` extension sent by
/// `sender` (RFC 9000 §7.4, §18; RFC 9221 §3).
///
/// Unknown parameter identifiers are skipped, while any duplicate identifier
/// (known or unknown) fails with [`TransportParamsError::DuplicateParameter`]
/// without allocating heap memory.
pub fn decode(
  input: &[u8],
  sender: EndpointRole,
) -> Result<TransportParameters, TransportParamsError> {
  let mut params = TransportParameters::new();
  let mut seen_known: u32 = 0;
  let mut seen_unknown = [0u64; UNKNOWN_CACHE_CAP];
  let mut seen_unknown_len: usize = 0;

  let mut pos = 0usize;
  while pos < input.len() {
    let param_start = pos;
    let (next, id) = take_varint(input, pos)?;
    let (val_start, len_u64) = take_varint(input, next)?;
    let (after_val, value) = take_varint_bytes(input, val_start, len_u64)?;
    pos = after_val;

    if let Some(bit) = known_bit(id) {
      let mask = 1u32.wrapping_shl(bit);
      if (seen_known & mask) != 0 {
        return Err(TransportParamsError::DuplicateParameter(id));
      }
      seen_known |= mask;
    } else {
      // Unknown parameter: detect duplicates against stack cache, falling back
      // to an exact scan over the already-validated prefix if more than 64
      // distinct unknown parameters appear.
      if let Some(cached) = seen_unknown.get(..seen_unknown_len)
        && cached.contains(&id)
      {
        return Err(TransportParamsError::DuplicateParameter(id));
      }
      if seen_unknown_len < UNKNOWN_CACHE_CAP {
        if let Some(slot) = seen_unknown.get_mut(seen_unknown_len) {
          *slot = id;
          seen_unknown_len = seen_unknown_len.saturating_add(1);
        }
      } else if prefix_contains_id(input.get(..param_start).unwrap_or(&[]), id) {
        return Err(TransportParamsError::DuplicateParameter(id));
      }
      continue;
    }

    match id {
      PARAM_ORIGINAL_DESTINATION_CONNECTION_ID => {
        if sender == EndpointRole::Client {
          return Err(TransportParamsError::ClientSentServerOnly(id));
        }
        let cid =
          ConnectionId::from_slice(value).map_err(|_| TransportParamsError::InvalidValue(id))?;
        params.original_destination_connection_id = Some(cid);
      }
      PARAM_MAX_IDLE_TIMEOUT => {
        params.max_idle_timeout = decode_exact_varint(value, id)?;
      }
      PARAM_STATELESS_RESET_TOKEN => {
        if sender == EndpointRole::Client {
          return Err(TransportParamsError::ClientSentServerOnly(id));
        }
        let token =
          <[u8; 16]>::try_from(value).map_err(|_| TransportParamsError::InvalidValue(id))?;
        params.stateless_reset_token = Some(token);
      }
      PARAM_MAX_UDP_PAYLOAD_SIZE => {
        let v = decode_exact_varint(value, id)?;
        if v < MIN_MAX_UDP_PAYLOAD_SIZE {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.max_udp_payload_size = v;
      }
      PARAM_INITIAL_MAX_DATA => {
        params.initial_max_data = decode_exact_varint(value, id)?;
      }
      PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
        params.initial_max_stream_data_bidi_local = decode_exact_varint(value, id)?;
      }
      PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
        params.initial_max_stream_data_bidi_remote = decode_exact_varint(value, id)?;
      }
      PARAM_INITIAL_MAX_STREAM_DATA_UNI => {
        params.initial_max_stream_data_uni = decode_exact_varint(value, id)?;
      }
      PARAM_INITIAL_MAX_STREAMS_BIDI => {
        let v = decode_exact_varint(value, id)?;
        if v > MAX_STREAMS_LIMIT {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.initial_max_streams_bidi = v;
      }
      PARAM_INITIAL_MAX_STREAMS_UNI => {
        let v = decode_exact_varint(value, id)?;
        if v > MAX_STREAMS_LIMIT {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.initial_max_streams_uni = v;
      }
      PARAM_ACK_DELAY_EXPONENT => {
        let v = decode_exact_varint(value, id)?;
        if v > u64::from(MAX_ACK_DELAY_EXPONENT) {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.ack_delay_exponent =
          u8::try_from(v).map_err(|_| TransportParamsError::InvalidValue(id))?;
      }
      PARAM_MAX_ACK_DELAY => {
        let v = decode_exact_varint(value, id)?;
        if v > u64::from(MAX_MAX_ACK_DELAY) {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.max_ack_delay =
          u16::try_from(v).map_err(|_| TransportParamsError::InvalidValue(id))?;
      }
      PARAM_DISABLE_ACTIVE_MIGRATION => {
        if !value.is_empty() {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.disable_active_migration = true;
      }
      PARAM_PREFERRED_ADDRESS => {
        if sender == EndpointRole::Client {
          return Err(TransportParamsError::ClientSentServerOnly(id));
        }
        params.preferred_address = Some(decode_preferred_address(value)?);
      }
      PARAM_ACTIVE_CONNECTION_ID_LIMIT => {
        let v = decode_exact_varint(value, id)?;
        if v < MIN_ACTIVE_CONNECTION_ID_LIMIT {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.active_connection_id_limit = v;
      }
      PARAM_INITIAL_SOURCE_CONNECTION_ID => {
        let cid =
          ConnectionId::from_slice(value).map_err(|_| TransportParamsError::InvalidValue(id))?;
        params.initial_source_connection_id = Some(cid);
      }
      PARAM_RETRY_SOURCE_CONNECTION_ID => {
        if sender == EndpointRole::Client {
          return Err(TransportParamsError::ClientSentServerOnly(id));
        }
        let cid =
          ConnectionId::from_slice(value).map_err(|_| TransportParamsError::InvalidValue(id))?;
        params.retry_source_connection_id = Some(cid);
      }
      PARAM_MAX_DATAGRAM_FRAME_SIZE => {
        let v = decode_exact_varint(value, id)?;
        params.max_datagram_frame_size = Some(v);
      }
      _ => {}
    }
  }

  // RFC 9000 §18.2: a server that chooses a zero-length connection ID MUST NOT
  // provide a preferred address.
  if params.preferred_address.is_some()
    && matches!(params.initial_source_connection_id, Some(cid) if cid.is_empty())
  {
    return Err(TransportParamsError::ZeroCidWithPreferredAddress);
  }

  Ok(params)
}

#[inline]
const fn known_bit(id: u64) -> Option<u32> {
  match id {
    0x00..=0x10 => Some(id as u32),
    PARAM_MAX_DATAGRAM_FRAME_SIZE => Some(17),
    _ => None,
  }
}

/// Scans an already-validated prefix of transport parameters for `target_id`.
fn prefix_contains_id(prefix: &[u8], target_id: u64) -> bool {
  let mut pos = 0usize;
  while pos < prefix.len() {
    let Ok((n_id, id)) = varint::decode(prefix.get(pos..).unwrap_or(&[])) else {
      return false;
    };
    if id == target_id {
      return true;
    }
    let Some(after_id) = pos.checked_add(n_id) else {
      return false;
    };
    let Ok((n_len, len_u64)) = varint::decode(prefix.get(after_id..).unwrap_or(&[])) else {
      return false;
    };
    let Ok(len) = usize::try_from(len_u64) else {
      return false;
    };
    let Some(next_pos) = after_id.checked_add(n_len).and_then(|p| p.checked_add(len)) else {
      return false;
    };
    if next_pos <= pos {
      return false;
    }
    pos = next_pos;
  }
  false
}

#[inline]
fn decode_exact_varint(value: &[u8], id: u64) -> Result<u64, TransportParamsError> {
  let (width, v) = varint::decode(value).map_err(|_| TransportParamsError::InvalidValue(id))?;
  if width != value.len() {
    return Err(TransportParamsError::InvalidValue(id));
  }
  Ok(v)
}

fn decode_preferred_address(value: &[u8]) -> Result<PreferredAddress, TransportParamsError> {
  let err = TransportParamsError::InvalidValue(PARAM_PREFERRED_ADDRESS);
  // 4 (IPv4) + 2 (port) + 16 (IPv6) + 2 (port) + 1 (cid_len) + cid(1..=20) + 16 (token) = 42..=61.
  let v4_bytes = value
    .get(0..4)
    .and_then(|s| <[u8; 4]>::try_from(s).ok())
    .ok_or(err)?;
  let v4_port_bytes = value
    .get(4..6)
    .and_then(|s| <[u8; 2]>::try_from(s).ok())
    .ok_or(err)?;
  let v6_bytes = value
    .get(6..22)
    .and_then(|s| <[u8; 16]>::try_from(s).ok())
    .ok_or(err)?;
  let v6_port_bytes = value
    .get(22..24)
    .and_then(|s| <[u8; 2]>::try_from(s).ok())
    .ok_or(err)?;
  let &cid_len_u8 = value.get(24).ok_or(err)?;
  let cid_len = usize::from(cid_len_u8);
  if cid_len == 0 || cid_len > MAX_CID_LEN {
    return Err(err);
  }
  let expected_total = 41usize.saturating_add(cid_len);
  if value.len() != expected_total {
    return Err(err);
  }
  let cid_end = 25usize.saturating_add(cid_len);
  let cid_slice = value.get(25..cid_end).ok_or(err)?;
  let cid = ConnectionId::from_slice(cid_slice).map_err(|_| err)?;
  let token_slice = value.get(cid_end..expected_total).ok_or(err)?;
  let stateless_reset_token = <[u8; 16]>::try_from(token_slice).map_err(|_| err)?;

  let ipv4 = SocketAddrV4::new(Ipv4Addr::from(v4_bytes), u16::from_be_bytes(v4_port_bytes));
  let ipv6 = SocketAddrV6::new(
    Ipv6Addr::from(v6_bytes),
    u16::from_be_bytes(v6_port_bytes),
    0,
    0,
  );
  PreferredAddress::new(ipv4, ipv6, cid, stateless_reset_token)
}

#[inline]
fn take_varint(input: &[u8], pos: usize) -> Result<(usize, u64), TransportParamsError> {
  let slice = input.get(pos..).unwrap_or(&[]);
  let (width, val) = match varint::decode(slice) {
    Ok(pair) => pair,
    Err(VarintError::Truncated(t)) => return Err(TransportParamsError::Truncated(t)),
    Err(e) => return Err(TransportParamsError::Varint(e)),
  };
  let next = pos.checked_add(width).ok_or(TruncatedDetail::new(1))?;
  Ok((next, val))
}

#[inline]
fn take_varint_bytes(
  input: &[u8],
  start: usize,
  len_u64: u64,
) -> Result<(usize, &[u8]), TransportParamsError> {
  let len = usize::try_from(len_u64).map_err(|_| {
    let remaining = input.len().saturating_sub(start) as u64;
    let missing = len_u64.saturating_sub(remaining);
    TransportParamsError::Truncated(TruncatedDetail::new(
      usize::try_from(missing).unwrap_or(usize::MAX).max(1),
    ))
  })?;
  let end = start.checked_add(len).ok_or(TruncatedDetail::new(1))?;
  let slice = input.get(start..end).ok_or_else(|| {
    TransportParamsError::Truncated(TruncatedDetail::new(end.saturating_sub(input.len())))
  })?;
  Ok((end, slice))
}
