//! QUIC transport parameters codec (RFC 9000 §7.4, §18; RFC 9221 §3).
//!
//! Decodes and encodes all 17 RFC 9000 §18.2 transport parameters plus
//! `max_datagram_frame_size` (`0x20`, RFC 9221 §3). Unknown parameters are
//! skipped on decode while duplicate parameter identifiers (known or unknown)
//! are rejected without heap allocation (`TRANSPORT_PARAMETER_ERROR`).
//! Encoding permutes parameter order deterministically from a caller-supplied
//! seed and emits one reserved (`31 * N + 27`, RFC 9000 §18.1) parameter.

mod decode;
mod encode;

pub use decode::decode;
pub use encode::{encode, encoded_len};

use core::net::{SocketAddrV4, SocketAddrV6};
use derive_more::IsVariant;

use crate::{
  cid::ConnectionId,
  error::{BufferTooSmallDetail, TransportError, TruncatedDetail},
  frame::MAX_STREAMS_LIMIT,
  varint::{self, VarintError},
};

/// Parameter ID for `original_destination_connection_id` (RFC 9000 §18.2, server-only).
pub const PARAM_ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
/// Parameter ID for `max_idle_timeout` (RFC 9000 §18.2).
pub const PARAM_MAX_IDLE_TIMEOUT: u64 = 0x01;
/// Parameter ID for `stateless_reset_token` (RFC 9000 §18.2, server-only).
pub const PARAM_STATELESS_RESET_TOKEN: u64 = 0x02;
/// Parameter ID for `max_udp_payload_size` (RFC 9000 §18.2).
pub const PARAM_MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
/// Parameter ID for `initial_max_data` (RFC 9000 §18.2).
pub const PARAM_INITIAL_MAX_DATA: u64 = 0x04;
/// Parameter ID for `initial_max_stream_data_bidi_local` (RFC 9000 §18.2).
pub const PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
/// Parameter ID for `initial_max_stream_data_bidi_remote` (RFC 9000 §18.2).
pub const PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
/// Parameter ID for `initial_max_stream_data_uni` (RFC 9000 §18.2).
pub const PARAM_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
/// Parameter ID for `initial_max_streams_bidi` (RFC 9000 §18.2).
pub const PARAM_INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
/// Parameter ID for `initial_max_streams_uni` (RFC 9000 §18.2).
pub const PARAM_INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
/// Parameter ID for `ack_delay_exponent` (RFC 9000 §18.2).
pub const PARAM_ACK_DELAY_EXPONENT: u64 = 0x0a;
/// Parameter ID for `max_ack_delay` (RFC 9000 §18.2).
pub const PARAM_MAX_ACK_DELAY: u64 = 0x0b;
/// Parameter ID for `disable_active_migration` (RFC 9000 §18.2).
pub const PARAM_DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
/// Parameter ID for `preferred_address` (RFC 9000 §18.2, server-only).
pub const PARAM_PREFERRED_ADDRESS: u64 = 0x0d;
/// Parameter ID for `active_connection_id_limit` (RFC 9000 §18.2).
pub const PARAM_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
/// Parameter ID for `initial_source_connection_id` (RFC 9000 §18.2).
pub const PARAM_INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
/// Parameter ID for `retry_source_connection_id` (RFC 9000 §18.2, server-only).
pub const PARAM_RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
/// Parameter ID for `max_datagram_frame_size` (RFC 9221 §3).
pub const PARAM_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;

/// Default `max_udp_payload_size` when omitted (RFC 9000 §18.2).
pub const DEFAULT_MAX_UDP_PAYLOAD_SIZE: u64 = 65_527;
/// Minimum permitted `max_udp_payload_size` (RFC 9000 §18.2).
pub const MIN_MAX_UDP_PAYLOAD_SIZE: u64 = 1_200;

/// Default `ack_delay_exponent` when omitted (RFC 9000 §18.2).
pub const DEFAULT_ACK_DELAY_EXPONENT: u8 = 3;
/// Maximum permitted `ack_delay_exponent` (RFC 9000 §18.2).
pub const MAX_ACK_DELAY_EXPONENT: u8 = 20;

/// Default `max_ack_delay` in milliseconds when omitted (RFC 9000 §18.2).
pub const DEFAULT_MAX_ACK_DELAY: u16 = 25;
/// Maximum permitted `max_ack_delay` in milliseconds (`2^14 - 1`, RFC 9000 §18.2).
pub const MAX_MAX_ACK_DELAY: u16 = 16_383;

/// Default and minimum `active_connection_id_limit` (RFC 9000 §18.2).
pub const DEFAULT_ACTIVE_CONNECTION_ID_LIMIT: u64 = 2;
/// Minimum permitted `active_connection_id_limit` (RFC 9000 §18.2).
pub const MIN_ACTIVE_CONNECTION_ID_LIMIT: u64 = 2;

/// Returns `true` if `id` is a reserved transport parameter identifier of the
/// form `31 * N + 27` (RFC 9000 §18.1).
#[inline]
pub const fn is_reserved_id(id: u64) -> bool {
  matches!(id.checked_rem(31), Some(27))
}

/// Which endpoint role sent (or is sending) a set of transport parameters.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant)]
pub enum EndpointRole {
  /// Client: forbidden from sending server-only parameters (RFC 9000 §18.2).
  Client,
  /// Server: permitted to send all transport parameters.
  Server,
}

/// Server preferred address transport parameter (`0x0d`, RFC 9000 §18.2 Figure 22).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct PreferredAddress {
  ipv4: SocketAddrV4,
  ipv6: SocketAddrV6,
  cid: ConnectionId,
  stateless_reset_token: [u8; 16],
}

impl PreferredAddress {
  /// Creates a [`PreferredAddress`], rejecting a zero-length connection ID per
  /// RFC 9000 §18.2.
  #[inline]
  pub const fn new(
    ipv4: SocketAddrV4,
    ipv6: SocketAddrV6,
    cid: ConnectionId,
    stateless_reset_token: [u8; 16],
  ) -> Result<Self, TransportParamsError> {
    if cid.is_empty() {
      return Err(TransportParamsError::InvalidValue(PARAM_PREFERRED_ADDRESS));
    }
    Ok(Self {
      ipv4,
      ipv6,
      cid,
      stateless_reset_token,
    })
  }

  /// Returns the IPv4 address and port (`0.0.0.0:0` if absent).
  #[inline]
  pub const fn ipv4(&self) -> SocketAddrV4 {
    self.ipv4
  }

  /// Returns the IPv6 address and port (`[::]:0` if absent).
  #[inline]
  pub const fn ipv6(&self) -> SocketAddrV6 {
    self.ipv6
  }

  /// Returns the non-empty alternative connection ID (`1..=20` octets).
  #[inline]
  pub const fn cid(&self) -> ConnectionId {
    self.cid
  }

  /// Returns the 16-byte stateless reset token for [`cid`](Self::cid).
  #[inline]
  pub const fn stateless_reset_token(&self) -> &[u8; 16] {
    &self.stateless_reset_token
  }
}

/// Transport parameters codec error, projectable onto
/// [`TransportError::TransportParameterError`] for received wire violations.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, thiserror::Error)]
#[non_exhaustive]
pub enum TransportParamsError {
  /// The encoded extension ended before a parameter header or value completed.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// The output buffer was too small; nothing was written.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// A variable-length integer field could not be decoded or exceeded `2^62 - 1`.
  #[error(transparent)]
  Varint(#[from] VarintError),
  /// A transport parameter identifier appeared more than once (RFC 9000 §7.4).
  #[error("duplicate transport parameter identifier {0:#x}")]
  DuplicateParameter(u64),
  /// A client included a server-only transport parameter (RFC 9000 §18.2).
  #[error("client sent server-only transport parameter {0:#x}")]
  ClientSentServerOnly(u64),
  /// A transport parameter carried an invalid length or out-of-range value (RFC 9000 §18.2).
  #[error("invalid value for transport parameter {0:#x}")]
  InvalidValue(u64),
  /// A server advertised a preferred address together with a zero-length
  /// `initial_source_connection_id` (RFC 9000 §18.2).
  #[error("server advertised preferred_address with a zero-length initial_source_connection_id")]
  ZeroCidWithPreferredAddress,
}

impl TransportParamsError {
  /// Projects a received wire violation onto
  /// [`TransportError::TransportParameterError`], or returns `None` for local
  /// encode buffer/range failures.
  #[inline]
  pub const fn to_transport(self) -> Option<TransportError> {
    match self {
      Self::Buffer(_) | Self::Varint(VarintError::Buffer(_) | VarintError::TooLarge) => None,
      Self::Truncated(_)
      | Self::Varint(VarintError::Truncated(_))
      | Self::DuplicateParameter(_)
      | Self::ClientSentServerOnly(_)
      | Self::InvalidValue(_)
      | Self::ZeroCidWithPreferredAddress => Some(TransportError::TransportParameterError),
    }
  }
}

/// Decoded or outbound QUIC transport parameters (RFC 9000 §18.2, RFC 9221 §3).
///
/// Fields with an RFC default hold that default directly; fields whose absence
/// carries protocol meaning are represented as `Option`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct TransportParameters {
  original_destination_connection_id: Option<ConnectionId>,
  max_idle_timeout: u64,
  stateless_reset_token: Option<[u8; 16]>,
  max_udp_payload_size: u64,
  initial_max_data: u64,
  initial_max_stream_data_bidi_local: u64,
  initial_max_stream_data_bidi_remote: u64,
  initial_max_stream_data_uni: u64,
  initial_max_streams_bidi: u64,
  initial_max_streams_uni: u64,
  ack_delay_exponent: u8,
  max_ack_delay: u16,
  disable_active_migration: bool,
  preferred_address: Option<PreferredAddress>,
  active_connection_id_limit: u64,
  initial_source_connection_id: Option<ConnectionId>,
  retry_source_connection_id: Option<ConnectionId>,
  max_datagram_frame_size: Option<u64>,
}

impl TransportParameters {
  /// Creates a [`TransportParameters`] populated with the RFC 9000 §18.2 wire
  /// defaults and `None` for every presence-significant parameter.
  #[inline]
  pub const fn new() -> Self {
    Self {
      original_destination_connection_id: None,
      max_idle_timeout: 0,
      stateless_reset_token: None,
      max_udp_payload_size: DEFAULT_MAX_UDP_PAYLOAD_SIZE,
      initial_max_data: 0,
      initial_max_stream_data_bidi_local: 0,
      initial_max_stream_data_bidi_remote: 0,
      initial_max_stream_data_uni: 0,
      initial_max_streams_bidi: 0,
      initial_max_streams_uni: 0,
      ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
      max_ack_delay: DEFAULT_MAX_ACK_DELAY,
      disable_active_migration: false,
      preferred_address: None,
      active_connection_id_limit: DEFAULT_ACTIVE_CONNECTION_ID_LIMIT,
      initial_source_connection_id: None,
      retry_source_connection_id: None,
      max_datagram_frame_size: None,
    }
  }

  /// Returns `original_destination_connection_id` (`0x00`, server-only).
  #[inline]
  pub const fn original_destination_connection_id(&self) -> Option<ConnectionId> {
    self.original_destination_connection_id
  }

  /// Returns `max_idle_timeout` in milliseconds (`0x01`, default `0` = disabled).
  #[inline]
  pub const fn max_idle_timeout(&self) -> u64 {
    self.max_idle_timeout
  }

  /// Returns `stateless_reset_token` (`0x02`, server-only).
  #[inline]
  pub const fn stateless_reset_token(&self) -> Option<&[u8; 16]> {
    self.stateless_reset_token.as_ref()
  }

  /// Returns `max_udp_payload_size` (`0x03`, default `65527`, minimum `1200`).
  #[inline]
  pub const fn max_udp_payload_size(&self) -> u64 {
    self.max_udp_payload_size
  }

  /// Returns `initial_max_data` (`0x04`, default `0`).
  #[inline]
  pub const fn initial_max_data(&self) -> u64 {
    self.initial_max_data
  }

  /// Returns `initial_max_stream_data_bidi_local` (`0x05`, default `0`).
  #[inline]
  pub const fn initial_max_stream_data_bidi_local(&self) -> u64 {
    self.initial_max_stream_data_bidi_local
  }

  /// Returns `initial_max_stream_data_bidi_remote` (`0x06`, default `0`).
  #[inline]
  pub const fn initial_max_stream_data_bidi_remote(&self) -> u64 {
    self.initial_max_stream_data_bidi_remote
  }

  /// Returns `initial_max_stream_data_uni` (`0x07`, default `0`).
  #[inline]
  pub const fn initial_max_stream_data_uni(&self) -> u64 {
    self.initial_max_stream_data_uni
  }

  /// Returns `initial_max_streams_bidi` (`0x08`, default `0`, max `2^60`).
  #[inline]
  pub const fn initial_max_streams_bidi(&self) -> u64 {
    self.initial_max_streams_bidi
  }

  /// Returns `initial_max_streams_uni` (`0x09`, default `0`, max `2^60`).
  #[inline]
  pub const fn initial_max_streams_uni(&self) -> u64 {
    self.initial_max_streams_uni
  }

  /// Returns `ack_delay_exponent` (`0x0a`, default `3`, max `20`).
  #[inline]
  pub const fn ack_delay_exponent(&self) -> u8 {
    self.ack_delay_exponent
  }

  /// Returns `max_ack_delay` in milliseconds (`0x0b`, default `25`, max `16383`).
  #[inline]
  pub const fn max_ack_delay(&self) -> u16 {
    self.max_ack_delay
  }

  /// Returns `disable_active_migration` (`0x0c`, default `false`).
  #[inline]
  pub const fn disable_active_migration(&self) -> bool {
    self.disable_active_migration
  }

  /// Returns `preferred_address` (`0x0d`, server-only).
  #[inline]
  pub const fn preferred_address(&self) -> Option<&PreferredAddress> {
    self.preferred_address.as_ref()
  }

  /// Returns `active_connection_id_limit` (`0x0e`, default `2`, minimum `2`).
  #[inline]
  pub const fn active_connection_id_limit(&self) -> u64 {
    self.active_connection_id_limit
  }

  /// Returns `initial_source_connection_id` (`0x0f`).
  #[inline]
  pub const fn initial_source_connection_id(&self) -> Option<ConnectionId> {
    self.initial_source_connection_id
  }

  /// Returns `retry_source_connection_id` (`0x10`, server-only).
  #[inline]
  pub const fn retry_source_connection_id(&self) -> Option<ConnectionId> {
    self.retry_source_connection_id
  }

  /// Returns `max_datagram_frame_size` (`0x20`, RFC 9221 §3).
  ///
  /// `None` means the peer omitted the parameter (datagrams disabled).
  #[inline]
  pub const fn max_datagram_frame_size(&self) -> Option<u64> {
    self.max_datagram_frame_size
  }

  /// Sets `original_destination_connection_id` (`0x00`, server-only).
  #[inline]
  #[must_use]
  pub const fn with_original_destination_connection_id(
    mut self,
    cid: Option<ConnectionId>,
  ) -> Self {
    self.original_destination_connection_id = cid;
    self
  }

  /// Sets `max_idle_timeout` (`0x01`), rejecting values above `varint::MAX`.
  #[inline]
  pub const fn with_max_idle_timeout(mut self, ms: u64) -> Result<Self, TransportParamsError> {
    if ms > varint::MAX {
      return Err(TransportParamsError::Varint(VarintError::TooLarge));
    }
    self.max_idle_timeout = ms;
    Ok(self)
  }

  /// Sets `stateless_reset_token` (`0x02`, server-only).
  #[inline]
  #[must_use]
  pub const fn with_stateless_reset_token(mut self, token: Option<[u8; 16]>) -> Self {
    self.stateless_reset_token = token;
    self
  }

  /// Sets `max_udp_payload_size` (`0x03`), rejecting values below `1200` or
  /// above `varint::MAX`.
  #[inline]
  pub const fn with_max_udp_payload_size(
    mut self,
    size: u64,
  ) -> Result<Self, TransportParamsError> {
    if size < MIN_MAX_UDP_PAYLOAD_SIZE {
      return Err(TransportParamsError::InvalidValue(
        PARAM_MAX_UDP_PAYLOAD_SIZE,
      ));
    }
    if size > varint::MAX {
      return Err(TransportParamsError::Varint(VarintError::TooLarge));
    }
    self.max_udp_payload_size = size;
    Ok(self)
  }

  /// Sets `initial_max_data` (`0x04`), rejecting values above `varint::MAX`.
  #[inline]
  pub const fn with_initial_max_data(mut self, bytes: u64) -> Result<Self, TransportParamsError> {
    if bytes > varint::MAX {
      return Err(TransportParamsError::Varint(VarintError::TooLarge));
    }
    self.initial_max_data = bytes;
    Ok(self)
  }

  /// Sets `initial_max_stream_data_bidi_local` (`0x05`).
  #[inline]
  pub const fn with_initial_max_stream_data_bidi_local(
    mut self,
    bytes: u64,
  ) -> Result<Self, TransportParamsError> {
    if bytes > varint::MAX {
      return Err(TransportParamsError::Varint(VarintError::TooLarge));
    }
    self.initial_max_stream_data_bidi_local = bytes;
    Ok(self)
  }

  /// Sets `initial_max_stream_data_bidi_remote` (`0x06`).
  #[inline]
  pub const fn with_initial_max_stream_data_bidi_remote(
    mut self,
    bytes: u64,
  ) -> Result<Self, TransportParamsError> {
    if bytes > varint::MAX {
      return Err(TransportParamsError::Varint(VarintError::TooLarge));
    }
    self.initial_max_stream_data_bidi_remote = bytes;
    Ok(self)
  }

  /// Sets `initial_max_stream_data_uni` (`0x07`).
  #[inline]
  pub const fn with_initial_max_stream_data_uni(
    mut self,
    bytes: u64,
  ) -> Result<Self, TransportParamsError> {
    if bytes > varint::MAX {
      return Err(TransportParamsError::Varint(VarintError::TooLarge));
    }
    self.initial_max_stream_data_uni = bytes;
    Ok(self)
  }

  /// Sets `initial_max_streams_bidi` (`0x08`), rejecting values above `2^60`.
  #[inline]
  pub const fn with_initial_max_streams_bidi(
    mut self,
    count: u64,
  ) -> Result<Self, TransportParamsError> {
    if count > MAX_STREAMS_LIMIT {
      return Err(TransportParamsError::InvalidValue(
        PARAM_INITIAL_MAX_STREAMS_BIDI,
      ));
    }
    self.initial_max_streams_bidi = count;
    Ok(self)
  }

  /// Sets `initial_max_streams_uni` (`0x09`), rejecting values above `2^60`.
  #[inline]
  pub const fn with_initial_max_streams_uni(
    mut self,
    count: u64,
  ) -> Result<Self, TransportParamsError> {
    if count > MAX_STREAMS_LIMIT {
      return Err(TransportParamsError::InvalidValue(
        PARAM_INITIAL_MAX_STREAMS_UNI,
      ));
    }
    self.initial_max_streams_uni = count;
    Ok(self)
  }

  /// Sets `ack_delay_exponent` (`0x0a`), rejecting values above `20`.
  #[inline]
  pub const fn with_ack_delay_exponent(mut self, exp: u8) -> Result<Self, TransportParamsError> {
    if exp > MAX_ACK_DELAY_EXPONENT {
      return Err(TransportParamsError::InvalidValue(PARAM_ACK_DELAY_EXPONENT));
    }
    self.ack_delay_exponent = exp;
    Ok(self)
  }

  /// Sets `max_ack_delay` (`0x0b`), rejecting values of `2^14` (`16384`) or greater.
  #[inline]
  pub const fn with_max_ack_delay(mut self, ms: u16) -> Result<Self, TransportParamsError> {
    if ms > MAX_MAX_ACK_DELAY {
      return Err(TransportParamsError::InvalidValue(PARAM_MAX_ACK_DELAY));
    }
    self.max_ack_delay = ms;
    Ok(self)
  }

  /// Sets `disable_active_migration` (`0x0c`).
  #[inline]
  #[must_use]
  pub const fn with_disable_active_migration(mut self, disabled: bool) -> Self {
    self.disable_active_migration = disabled;
    self
  }

  /// Sets `preferred_address` (`0x0d`, server-only).
  #[inline]
  #[must_use]
  pub const fn with_preferred_address(mut self, addr: Option<PreferredAddress>) -> Self {
    self.preferred_address = addr;
    self
  }

  /// Sets `active_connection_id_limit` (`0x0e`), rejecting values below `2` or
  /// above `varint::MAX`.
  #[inline]
  pub const fn with_active_connection_id_limit(
    mut self,
    limit: u64,
  ) -> Result<Self, TransportParamsError> {
    if limit < MIN_ACTIVE_CONNECTION_ID_LIMIT {
      return Err(TransportParamsError::InvalidValue(
        PARAM_ACTIVE_CONNECTION_ID_LIMIT,
      ));
    }
    if limit > varint::MAX {
      return Err(TransportParamsError::Varint(VarintError::TooLarge));
    }
    self.active_connection_id_limit = limit;
    Ok(self)
  }

  /// Sets `initial_source_connection_id` (`0x0f`).
  #[inline]
  #[must_use]
  pub const fn with_initial_source_connection_id(mut self, cid: Option<ConnectionId>) -> Self {
    self.initial_source_connection_id = cid;
    self
  }

  /// Sets `retry_source_connection_id` (`0x10`, server-only).
  #[inline]
  #[must_use]
  pub const fn with_retry_source_connection_id(mut self, cid: Option<ConnectionId>) -> Self {
    self.retry_source_connection_id = cid;
    self
  }

  /// Sets `max_datagram_frame_size` (`0x20`, RFC 9221 §3), rejecting `Some(v)`
  /// where `v > varint::MAX`.
  #[inline]
  pub const fn with_max_datagram_frame_size(
    mut self,
    size: Option<u64>,
  ) -> Result<Self, TransportParamsError> {
    if let Some(v) = size
      && v > varint::MAX
    {
      return Err(TransportParamsError::Varint(VarintError::TooLarge));
    }
    self.max_datagram_frame_size = size;
    Ok(self)
  }
}

impl Default for TransportParameters {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests;
