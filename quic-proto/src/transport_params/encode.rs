//! QUIC transport parameter encoder with seeded permutation and reserved
//! parameter emission (RFC 9000 §18.1–§18.2, RFC 9221 §3).

use crate::{
  error::BufferTooSmallDetail,
  transport_params::{
    DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_ACTIVE_CONNECTION_ID_LIMIT, DEFAULT_MAX_ACK_DELAY,
    DEFAULT_MAX_UDP_PAYLOAD_SIZE, EndpointRole, PARAM_ACK_DELAY_EXPONENT,
    PARAM_ACTIVE_CONNECTION_ID_LIMIT, PARAM_DISABLE_ACTIVE_MIGRATION, PARAM_INITIAL_MAX_DATA,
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

/// Maximum number of parameters emitted in one block: 18 known + 1 reserved.
const MAX_EMITTED_PARAMS: usize = 19;

#[derive(Copy, Clone)]
enum ParamSlot {
  OriginalDestinationCid,
  MaxIdleTimeout,
  StatelessResetToken,
  MaxUdpPayloadSize,
  InitialMaxData,
  InitialMaxStreamDataBidiLocal,
  InitialMaxStreamDataBidiRemote,
  InitialMaxStreamDataUni,
  InitialMaxStreamsBidi,
  InitialMaxStreamsUni,
  AckDelayExponent,
  MaxAckDelay,
  DisableActiveMigration,
  PreferredAddress,
  ActiveConnectionIdLimit,
  InitialSourceCid,
  RetrySourceCid,
  MaxDatagramFrameSize,
  Reserved,
}

struct ReservedParam {
  id: u64,
  len: usize,
  value: [u8; 8],
}

/// Validates `params` for `sender` and computes the exact encoded byte length
/// (including the deterministically generated RFC 9000 §18.1 reserved parameter
/// derived from `seed`).
pub fn encoded_len(
  params: &TransportParameters,
  sender: EndpointRole,
  seed: u64,
) -> Result<usize, TransportParamsError> {
  validate_for_encode(params, sender)?;
  let (slots, count, reserved) = plan_params(params, seed);
  let mut total = 0usize;
  for &slot in slots.get(..count).unwrap_or(&[]) {
    let entry_len = slot_encoded_len(params, slot, &reserved);
    total = total
      .checked_add(entry_len)
      .ok_or(TransportParamsError::Varint(VarintError::TooLarge))?;
  }
  Ok(total)
}

/// Encodes `params` for `sender` into `out`, returning bytes written.
///
/// Emits every non-default or present parameter in a deterministic permutation
/// determined by `seed`, together with one RFC 9000 §18.1 reserved parameter
/// (`31 * N + 27`). Writes nothing on error (including
/// [`TransportParamsError::Buffer`]).
pub fn encode(
  params: &TransportParameters,
  sender: EndpointRole,
  seed: u64,
  out: &mut [u8],
) -> Result<usize, TransportParamsError> {
  validate_for_encode(params, sender)?;
  let (slots, count, reserved) = plan_params(params, seed);

  let mut needed = 0usize;
  for &slot in slots.get(..count).unwrap_or(&[]) {
    needed = needed
      .checked_add(slot_encoded_len(params, slot, &reserved))
      .ok_or(TransportParamsError::Varint(VarintError::TooLarge))?;
  }
  if out.len() < needed {
    return Err(TransportParamsError::Buffer(BufferTooSmallDetail::new(
      needed,
      out.len(),
    )));
  }

  let mut pos = 0usize;
  for &slot in slots.get(..count).unwrap_or(&[]) {
    pos = write_slot(params, slot, &reserved, out, pos)?;
  }
  Ok(pos)
}

fn validate_for_encode(
  params: &TransportParameters,
  sender: EndpointRole,
) -> Result<(), TransportParamsError> {
  if sender == EndpointRole::Client {
    if params.original_destination_connection_id.is_some() {
      return Err(TransportParamsError::ClientSentServerOnly(
        PARAM_ORIGINAL_DESTINATION_CONNECTION_ID,
      ));
    }
    if params.stateless_reset_token.is_some() {
      return Err(TransportParamsError::ClientSentServerOnly(
        PARAM_STATELESS_RESET_TOKEN,
      ));
    }
    if params.preferred_address.is_some() {
      return Err(TransportParamsError::ClientSentServerOnly(
        PARAM_PREFERRED_ADDRESS,
      ));
    }
    if params.retry_source_connection_id.is_some() {
      return Err(TransportParamsError::ClientSentServerOnly(
        PARAM_RETRY_SOURCE_CONNECTION_ID,
      ));
    }
  } else if params.preferred_address.is_some()
    && matches!(params.initial_source_connection_id, Some(cid) if cid.is_empty())
  {
    return Err(TransportParamsError::ZeroCidWithPreferredAddress);
  }
  Ok(())
}

/// Builds the active parameter list, derives the reserved parameter from `seed`,
/// and shuffles the order deterministically via Fisher-Yates.
fn plan_params(
  params: &TransportParameters,
  seed: u64,
) -> ([ParamSlot; MAX_EMITTED_PARAMS], usize, ReservedParam) {
  let mut slots = [ParamSlot::Reserved; MAX_EMITTED_PARAMS];
  let mut count = 0usize;

  let mut push = |slot: ParamSlot| {
    if let Some(dst) = slots.get_mut(count) {
      *dst = slot;
      count = count.saturating_add(1);
    }
  };

  if params.original_destination_connection_id.is_some() {
    push(ParamSlot::OriginalDestinationCid);
  }
  if params.max_idle_timeout != 0 {
    push(ParamSlot::MaxIdleTimeout);
  }
  if params.stateless_reset_token.is_some() {
    push(ParamSlot::StatelessResetToken);
  }
  if params.max_udp_payload_size != DEFAULT_MAX_UDP_PAYLOAD_SIZE {
    push(ParamSlot::MaxUdpPayloadSize);
  }
  if params.initial_max_data != 0 {
    push(ParamSlot::InitialMaxData);
  }
  if params.initial_max_stream_data_bidi_local != 0 {
    push(ParamSlot::InitialMaxStreamDataBidiLocal);
  }
  if params.initial_max_stream_data_bidi_remote != 0 {
    push(ParamSlot::InitialMaxStreamDataBidiRemote);
  }
  if params.initial_max_stream_data_uni != 0 {
    push(ParamSlot::InitialMaxStreamDataUni);
  }
  if params.initial_max_streams_bidi != 0 {
    push(ParamSlot::InitialMaxStreamsBidi);
  }
  if params.initial_max_streams_uni != 0 {
    push(ParamSlot::InitialMaxStreamsUni);
  }
  if params.ack_delay_exponent != DEFAULT_ACK_DELAY_EXPONENT {
    push(ParamSlot::AckDelayExponent);
  }
  if params.max_ack_delay != DEFAULT_MAX_ACK_DELAY {
    push(ParamSlot::MaxAckDelay);
  }
  if params.disable_active_migration {
    push(ParamSlot::DisableActiveMigration);
  }
  if params.preferred_address.is_some() {
    push(ParamSlot::PreferredAddress);
  }
  if params.active_connection_id_limit != DEFAULT_ACTIVE_CONNECTION_ID_LIMIT {
    push(ParamSlot::ActiveConnectionIdLimit);
  }
  if params.initial_source_connection_id.is_some() {
    push(ParamSlot::InitialSourceCid);
  }
  if params.retry_source_connection_id.is_some() {
    push(ParamSlot::RetrySourceCid);
  }
  if params.max_datagram_frame_size.is_some() {
    push(ParamSlot::MaxDatagramFrameSize);
  }
  push(ParamSlot::Reserved);

  let mut rng = seed;
  // Derive one reserved identifier `31 * N + 27` (RFC 9000 §18.1) using a
  // 25-bit N so the ID fits comfortably in <= 4 varint bytes and never collides
  // with any defined parameter ID.
  let n = splitmix64(&mut rng) & 0x01ff_ffff;
  let reserved_id = n.wrapping_mul(31).wrapping_add(27);
  let reserved_len = (splitmix64(&mut rng) & 0x07) as usize;
  let reserved_value = splitmix64(&mut rng).to_be_bytes();
  let reserved = ReservedParam {
    id: reserved_id,
    len: reserved_len,
    value: reserved_value,
  };

  // Fisher-Yates shuffle without division or panicking indexing.
  let mut i = count.saturating_sub(1);
  while i > 0 {
    let bound = (i as u64).wrapping_add(1);
    let r = splitmix64(&mut rng);
    let j = (u128::from(r).wrapping_mul(u128::from(bound)) >> 64) as usize;
    if j < i
      && let (Some(&a), Some(&b)) = (slots.get(i), slots.get(j))
    {
      if let Some(slot_i) = slots.get_mut(i) {
        *slot_i = b;
      }
      if let Some(slot_j) = slots.get_mut(j) {
        *slot_j = a;
      }
    }
    i = i.saturating_sub(1);
  }

  (slots, count, reserved)
}

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
  *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
  let mut z = *state;
  z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
  z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
  z ^ (z >> 31)
}

#[inline]
fn varint_param_len(id: u64, value: u64) -> usize {
  let val_width = varint::len_of(value);
  varint::len_of(id)
    .saturating_add(1) // val_width is 1, 2, 4, or 8 -> always a 1-byte length varint
    .saturating_add(val_width)
}

#[inline]
fn bytes_param_len(id: u64, byte_len: usize) -> usize {
  varint::len_of(id)
    .saturating_add(varint::len_of(byte_len as u64))
    .saturating_add(byte_len)
}

fn slot_encoded_len(
  params: &TransportParameters,
  slot: ParamSlot,
  reserved: &ReservedParam,
) -> usize {
  match slot {
    ParamSlot::OriginalDestinationCid => bytes_param_len(
      PARAM_ORIGINAL_DESTINATION_CONNECTION_ID,
      params
        .original_destination_connection_id
        .map_or(0, |c| c.len()),
    ),
    ParamSlot::MaxIdleTimeout => varint_param_len(PARAM_MAX_IDLE_TIMEOUT, params.max_idle_timeout),
    ParamSlot::StatelessResetToken => bytes_param_len(PARAM_STATELESS_RESET_TOKEN, 16),
    ParamSlot::MaxUdpPayloadSize => {
      varint_param_len(PARAM_MAX_UDP_PAYLOAD_SIZE, params.max_udp_payload_size)
    }
    ParamSlot::InitialMaxData => varint_param_len(PARAM_INITIAL_MAX_DATA, params.initial_max_data),
    ParamSlot::InitialMaxStreamDataBidiLocal => varint_param_len(
      PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
      params.initial_max_stream_data_bidi_local,
    ),
    ParamSlot::InitialMaxStreamDataBidiRemote => varint_param_len(
      PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
      params.initial_max_stream_data_bidi_remote,
    ),
    ParamSlot::InitialMaxStreamDataUni => varint_param_len(
      PARAM_INITIAL_MAX_STREAM_DATA_UNI,
      params.initial_max_stream_data_uni,
    ),
    ParamSlot::InitialMaxStreamsBidi => varint_param_len(
      PARAM_INITIAL_MAX_STREAMS_BIDI,
      params.initial_max_streams_bidi,
    ),
    ParamSlot::InitialMaxStreamsUni => varint_param_len(
      PARAM_INITIAL_MAX_STREAMS_UNI,
      params.initial_max_streams_uni,
    ),
    ParamSlot::AckDelayExponent => varint_param_len(
      PARAM_ACK_DELAY_EXPONENT,
      u64::from(params.ack_delay_exponent),
    ),
    ParamSlot::MaxAckDelay => {
      varint_param_len(PARAM_MAX_ACK_DELAY, u64::from(params.max_ack_delay))
    }
    ParamSlot::DisableActiveMigration => bytes_param_len(PARAM_DISABLE_ACTIVE_MIGRATION, 0),
    ParamSlot::PreferredAddress => {
      let cid_len = params.preferred_address.map_or(0, |a| a.cid().len());
      bytes_param_len(PARAM_PREFERRED_ADDRESS, 41usize.saturating_add(cid_len))
    }
    ParamSlot::ActiveConnectionIdLimit => varint_param_len(
      PARAM_ACTIVE_CONNECTION_ID_LIMIT,
      params.active_connection_id_limit,
    ),
    ParamSlot::InitialSourceCid => bytes_param_len(
      PARAM_INITIAL_SOURCE_CONNECTION_ID,
      params.initial_source_connection_id.map_or(0, |c| c.len()),
    ),
    ParamSlot::RetrySourceCid => bytes_param_len(
      PARAM_RETRY_SOURCE_CONNECTION_ID,
      params.retry_source_connection_id.map_or(0, |c| c.len()),
    ),
    ParamSlot::MaxDatagramFrameSize => varint_param_len(
      PARAM_MAX_DATAGRAM_FRAME_SIZE,
      params.max_datagram_frame_size.unwrap_or(0),
    ),
    ParamSlot::Reserved => bytes_param_len(reserved.id, reserved.len),
  }
}

fn write_slot(
  params: &TransportParameters,
  slot: ParamSlot,
  reserved: &ReservedParam,
  out: &mut [u8],
  pos: usize,
) -> Result<usize, TransportParamsError> {
  match slot {
    ParamSlot::OriginalDestinationCid => {
      let cid = params
        .original_destination_connection_id
        .unwrap_or_default();
      write_bytes_param(
        out,
        pos,
        PARAM_ORIGINAL_DESTINATION_CONNECTION_ID,
        cid.as_bytes(),
      )
    }
    ParamSlot::MaxIdleTimeout => {
      write_varint_param(out, pos, PARAM_MAX_IDLE_TIMEOUT, params.max_idle_timeout)
    }
    ParamSlot::StatelessResetToken => {
      let token = params.stateless_reset_token.unwrap_or([0u8; 16]);
      write_bytes_param(out, pos, PARAM_STATELESS_RESET_TOKEN, &token)
    }
    ParamSlot::MaxUdpPayloadSize => write_varint_param(
      out,
      pos,
      PARAM_MAX_UDP_PAYLOAD_SIZE,
      params.max_udp_payload_size,
    ),
    ParamSlot::InitialMaxData => {
      write_varint_param(out, pos, PARAM_INITIAL_MAX_DATA, params.initial_max_data)
    }
    ParamSlot::InitialMaxStreamDataBidiLocal => write_varint_param(
      out,
      pos,
      PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
      params.initial_max_stream_data_bidi_local,
    ),
    ParamSlot::InitialMaxStreamDataBidiRemote => write_varint_param(
      out,
      pos,
      PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
      params.initial_max_stream_data_bidi_remote,
    ),
    ParamSlot::InitialMaxStreamDataUni => write_varint_param(
      out,
      pos,
      PARAM_INITIAL_MAX_STREAM_DATA_UNI,
      params.initial_max_stream_data_uni,
    ),
    ParamSlot::InitialMaxStreamsBidi => write_varint_param(
      out,
      pos,
      PARAM_INITIAL_MAX_STREAMS_BIDI,
      params.initial_max_streams_bidi,
    ),
    ParamSlot::InitialMaxStreamsUni => write_varint_param(
      out,
      pos,
      PARAM_INITIAL_MAX_STREAMS_UNI,
      params.initial_max_streams_uni,
    ),
    ParamSlot::AckDelayExponent => write_varint_param(
      out,
      pos,
      PARAM_ACK_DELAY_EXPONENT,
      u64::from(params.ack_delay_exponent),
    ),
    ParamSlot::MaxAckDelay => write_varint_param(
      out,
      pos,
      PARAM_MAX_ACK_DELAY,
      u64::from(params.max_ack_delay),
    ),
    ParamSlot::DisableActiveMigration => {
      write_bytes_param(out, pos, PARAM_DISABLE_ACTIVE_MIGRATION, &[])
    }
    ParamSlot::PreferredAddress => {
      let Some(addr) = params.preferred_address else {
        return Ok(pos);
      };
      write_preferred_address(out, pos, &addr)
    }
    ParamSlot::ActiveConnectionIdLimit => write_varint_param(
      out,
      pos,
      PARAM_ACTIVE_CONNECTION_ID_LIMIT,
      params.active_connection_id_limit,
    ),
    ParamSlot::InitialSourceCid => {
      let cid = params.initial_source_connection_id.unwrap_or_default();
      write_bytes_param(out, pos, PARAM_INITIAL_SOURCE_CONNECTION_ID, cid.as_bytes())
    }
    ParamSlot::RetrySourceCid => {
      let cid = params.retry_source_connection_id.unwrap_or_default();
      write_bytes_param(out, pos, PARAM_RETRY_SOURCE_CONNECTION_ID, cid.as_bytes())
    }
    ParamSlot::MaxDatagramFrameSize => write_varint_param(
      out,
      pos,
      PARAM_MAX_DATAGRAM_FRAME_SIZE,
      params.max_datagram_frame_size.unwrap_or(0),
    ),
    ParamSlot::Reserved => {
      let slice = reserved.value.get(..reserved.len).unwrap_or(&[]);
      write_bytes_param(out, pos, reserved.id, slice)
    }
  }
}

fn write_preferred_address(
  out: &mut [u8],
  pos: usize,
  addr: &PreferredAddress,
) -> Result<usize, TransportParamsError> {
  let cid_len_u8 = u8::try_from(addr.cid().len())
    .map_err(|_| TransportParamsError::InvalidValue(PARAM_PREFERRED_ADDRESS))?;
  let body_len = 41usize.saturating_add(addr.cid().len()) as u64;
  let mut pos = write_varint(out, pos, PARAM_PREFERRED_ADDRESS)?;
  pos = write_varint(out, pos, body_len)?;
  pos = write_slice(out, pos, &addr.ipv4().ip().octets())?;
  pos = write_slice(out, pos, &addr.ipv4().port().to_be_bytes())?;
  pos = write_slice(out, pos, &addr.ipv6().ip().octets())?;
  pos = write_slice(out, pos, &addr.ipv6().port().to_be_bytes())?;
  pos = write_slice(out, pos, &[cid_len_u8])?;
  pos = write_slice(out, pos, addr.cid().as_bytes())?;
  write_slice(out, pos, addr.stateless_reset_token())
}

fn write_varint_param(
  out: &mut [u8],
  pos: usize,
  id: u64,
  value: u64,
) -> Result<usize, TransportParamsError> {
  let val_len = varint::len_of(value) as u64;
  let pos = write_varint(out, pos, id)?;
  let pos = write_varint(out, pos, val_len)?;
  write_varint(out, pos, value)
}

fn write_bytes_param(
  out: &mut [u8],
  pos: usize,
  id: u64,
  bytes: &[u8],
) -> Result<usize, TransportParamsError> {
  let len =
    u64::try_from(bytes.len()).map_err(|_| TransportParamsError::Varint(VarintError::TooLarge))?;
  let pos = write_varint(out, pos, id)?;
  let pos = write_varint(out, pos, len)?;
  write_slice(out, pos, bytes)
}

#[inline]
fn write_varint(out: &mut [u8], pos: usize, value: u64) -> Result<usize, TransportParamsError> {
  let have = out.len();
  let dst = out.get_mut(pos..).ok_or_else(|| {
    TransportParamsError::Buffer(BufferTooSmallDetail::new(
      pos.saturating_add(varint::len_of(value)),
      have,
    ))
  })?;
  let n = varint::encode(value, dst)?;
  Ok(pos.saturating_add(n))
}

#[inline]
fn write_slice(out: &mut [u8], pos: usize, src: &[u8]) -> Result<usize, TransportParamsError> {
  let end = pos
    .checked_add(src.len())
    .ok_or(TransportParamsError::Varint(VarintError::TooLarge))?;
  let have = out.len();
  let dst = out
    .get_mut(pos..)
    .and_then(|rest| rest.get_mut(..src.len()))
    .ok_or_else(|| TransportParamsError::Buffer(BufferTooSmallDetail::new(end, have)))?;
  dst.copy_from_slice(src);
  Ok(end)
}
