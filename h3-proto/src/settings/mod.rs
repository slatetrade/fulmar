//! HTTP/3 SETTINGS frame payload (RFC 9114 §7.2.4, RFC 9204 §5, RFC 9220 §3),
//! the tunnel-relevant subset. Encodes our settings; decodes and validates the
//! peer's (rejecting duplicates and reserved HTTP/2 identifiers, ignoring
//! unknown/GREASE settings). Dynamic-table capacity is always advertised as 0.

use crate::{
  error::TruncatedDetail,
  qpack::MAX_DECODED_FIELD_SECTION_BYTES,
  varint::{self, VarintError},
};

const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const QPACK_BLOCKED_STREAMS: u64 = 0x07;
const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const H3_DATAGRAM: u64 = 0x33;

/// Default advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` (`65_536` + 1 stored
/// in `NonZeroU64`), announcing the crate's decoded field-section byte ceiling
/// for both static and dynamic QPACK decoding (RFC 9114 §7.2.4.1).
const DEFAULT_MAX_FIELD_SECTION_NZ: Option<core::num::NonZeroU64> =
  core::num::NonZeroU64::new((MAX_DECODED_FIELD_SECTION_BYTES as u64).wrapping_add(1));

/// HTTP/3 connection settings (the tunnel-relevant subset).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Settings {
  qpack_max_table_capacity: u64,
  qpack_blocked_streams: u64,
  /// Compact 8-byte `Option<u64>` storing `value + 1` in a `NonZeroU64`
  /// (valid because every decoded QUIC varint satisfies `value <= varint::MAX < u64::MAX`).
  max_field_section_size: Option<core::num::NonZeroU64>,
  enable_connect_protocol: bool,
  enable_h3_datagram: bool,
}

impl Settings {
  /// All-zero RFC 9114 §7.2.4.1 wire defaults (used as the baseline when
  /// decoding a peer's `SETTINGS` frame where an omitted
  /// `SETTINGS_MAX_FIELD_SECTION_SIZE` means unlimited).
  pub(crate) const fn wire_defaults() -> Self {
    Self {
      qpack_max_table_capacity: 0,
      qpack_blocked_streams: 0,
      max_field_section_size: None,
      enable_connect_protocol: false,
      enable_h3_datagram: false,
    }
  }

  /// Our client settings: static-only QPACK by default, does not advertise
  /// Extended CONNECT, and advertises `SETTINGS_MAX_FIELD_SECTION_SIZE`
  /// matching [`MAX_DECODED_FIELD_SECTION_BYTES`] (64 KiB) for both static and
  /// dynamic header decoding (RFC 9114 §7.2.4.1).
  pub const fn for_client() -> Self {
    Self {
      qpack_max_table_capacity: 0,
      qpack_blocked_streams: 0,
      max_field_section_size: DEFAULT_MAX_FIELD_SECTION_NZ,
      enable_connect_protocol: false,
      enable_h3_datagram: false,
    }
  }

  /// Our server settings: static-only QPACK by default, Extended CONNECT
  /// enabled (RFC 9220), and `SETTINGS_MAX_FIELD_SECTION_SIZE` matching
  /// [`MAX_DECODED_FIELD_SECTION_BYTES`] (64 KiB) for both static and dynamic
  /// header decoding (RFC 9114 §7.2.4.1).
  pub const fn for_server() -> Self {
    Self {
      qpack_max_table_capacity: 0,
      qpack_blocked_streams: 0,
      max_field_section_size: DEFAULT_MAX_FIELD_SECTION_NZ,
      enable_connect_protocol: true,
      enable_h3_datagram: false,
    }
  }

  /// The advertised QPACK dynamic-table capacity (`0` for us by default; `0` from a
  /// peer means no dynamic table).
  pub const fn qpack_max_table_capacity(&self) -> u64 {
    self.qpack_max_table_capacity
  }

  /// The advertised number of blocked streams.
  pub const fn qpack_blocked_streams(&self) -> u64 {
    self.qpack_blocked_streams
  }

  /// The peer's maximum field section size, if it sent one (`None` = unlimited).
  pub const fn max_field_section_size(&self) -> Option<u64> {
    match self.max_field_section_size {
      Some(nz) => Some(nz.get().saturating_sub(1)),
      None => None,
    }
  }

  /// Whether Extended CONNECT (RFC 9220 / RFC 8441) is enabled.
  pub const fn enable_connect_protocol(&self) -> bool {
    self.enable_connect_protocol
  }

  /// Whether RFC 9297 HTTP Datagrams (`SETTINGS_H3_DATAGRAM`, `0x33`) are
  /// enabled.
  pub const fn enable_h3_datagram(&self) -> bool {
    self.enable_h3_datagram
  }

  /// Returns a copy with `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (`0x01`) set to
  /// `capacity`.
  #[inline]
  #[must_use = "returns the updated Settings without mutating self"]
  pub const fn with_qpack_max_table_capacity(mut self, capacity: u64) -> Self {
    self.qpack_max_table_capacity = capacity;
    self
  }

  /// Returns a copy with `SETTINGS_QPACK_BLOCKED_STREAMS` (`0x07`) set to
  /// `max_blocked_streams`.
  #[inline]
  #[must_use = "returns the updated Settings without mutating self"]
  pub const fn with_qpack_blocked_streams(mut self, max_blocked_streams: u64) -> Self {
    self.qpack_blocked_streams = max_blocked_streams;
    self
  }

  /// Returns a copy with `SETTINGS_MAX_FIELD_SECTION_SIZE` (`0x06`) set to `size`, or to
  /// the largest number that a setting can carry.
  #[inline]
  #[must_use = "returns the updated Settings without mutating self"]
  pub const fn with_max_field_section_size(mut self, size: u64) -> Self {
    let size = if size > crate::varint::MAX {
      crate::varint::MAX
    } else {
      size
    };
    self.max_field_section_size = core::num::NonZeroU64::new(size.wrapping_add(1));
    self
  }

  /// Returns a copy with `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`) set to `enabled`.
  #[inline]
  #[must_use = "returns the updated Settings without mutating self"]
  pub const fn with_enable_connect_protocol(mut self, enabled: bool) -> Self {
    self.enable_connect_protocol = enabled;
    self
  }

  /// Returns a copy with `SETTINGS_H3_DATAGRAM` (`0x33`) set to `enabled`.
  #[inline]
  #[must_use = "returns the updated Settings without mutating self"]
  pub const fn with_h3_datagram(mut self, enabled: bool) -> Self {
    self.enable_h3_datagram = enabled;
    self
  }

  /// Encodes this settings set as a SETTINGS frame payload, returning bytes written.
  pub fn encode_payload(&self, out: &mut [u8]) -> Result<usize, SettingsError> {
    let mut at = put_setting(
      out,
      0,
      QPACK_MAX_TABLE_CAPACITY,
      self.qpack_max_table_capacity,
    )?;
    at = put_setting(out, at, QPACK_BLOCKED_STREAMS, self.qpack_blocked_streams)?;
    if let Some(max) = self.max_field_section_size() {
      at = put_setting(out, at, MAX_FIELD_SECTION_SIZE, max)?;
    }
    if self.enable_connect_protocol {
      at = put_setting(out, at, ENABLE_CONNECT_PROTOCOL, 1)?;
    }
    if self.enable_h3_datagram {
      at = put_setting(out, at, H3_DATAGRAM, 1)?;
    }
    Ok(at)
  }

  /// Decodes and validates a peer's SETTINGS frame payload.
  pub fn decode_payload(input: &[u8]) -> Result<Self, SettingsError> {
    let mut s = Self::wire_defaults(); // start from RFC 9114 defaults (0 / None / false)
    let (mut seen_cap, mut seen_blocked, mut seen_max, mut seen_connect, mut seen_dgram) =
      (false, false, false, false, false);
    let mut pos = 0usize;
    while pos < input.len() {
      let (n1, id) = varint::decode(input.get(pos..).unwrap_or(&[])).map_err(map_varint)?;
      pos = pos.saturating_add(n1);
      let (n2, value) = varint::decode(input.get(pos..).unwrap_or(&[])).map_err(map_varint)?;
      pos = pos.saturating_add(n2);
      match id {
        QPACK_MAX_TABLE_CAPACITY => {
          if seen_cap {
            return Err(SettingsError::Duplicate(id));
          }
          seen_cap = true;
          s.qpack_max_table_capacity = value;
        }
        QPACK_BLOCKED_STREAMS => {
          if seen_blocked {
            return Err(SettingsError::Duplicate(id));
          }
          seen_blocked = true;
          s.qpack_blocked_streams = value;
        }
        MAX_FIELD_SECTION_SIZE => {
          if seen_max {
            return Err(SettingsError::Duplicate(id));
          }
          seen_max = true;
          // Every decoded QUIC varint satisfies `value <= varint::MAX < u64::MAX`,
          // so `value + 1` is strictly non-zero and round-trips losslessly.
          s.max_field_section_size = core::num::NonZeroU64::new(value.wrapping_add(1));
        }
        ENABLE_CONNECT_PROTOCOL => {
          if seen_connect {
            return Err(SettingsError::Duplicate(id));
          }
          if value > 1 {
            return Err(SettingsError::InvalidConnectProtocol(value));
          }
          seen_connect = true;
          s.enable_connect_protocol = value == 1;
        }
        H3_DATAGRAM => {
          if seen_dgram {
            return Err(SettingsError::Duplicate(id));
          }
          if value > 1 {
            return Err(SettingsError::InvalidH3Datagram(value));
          }
          seen_dgram = true;
          s.enable_h3_datagram = value == 1;
        }
        0x02..=0x05 => return Err(SettingsError::Reserved(id)),
        _ => {} // unknown / GREASE — ignore
      }
    }
    Ok(s)
  }
}

/// Writes (id, value) as two varints at `at`, returning the new offset.
fn put_setting(out: &mut [u8], at: usize, id: u64, value: u64) -> Result<usize, SettingsError> {
  let a1 = put_varint(out, at, id)?;
  put_varint(out, a1, value)
}

fn put_varint(out: &mut [u8], at: usize, v: u64) -> Result<usize, SettingsError> {
  let slice = out.get_mut(at..).unwrap_or(&mut []);
  let n = varint::encode(v, slice).map_err(map_varint)?;
  Ok(at.saturating_add(n))
}

/// Maps a varint error: a truncated varint becomes Truncated (need more); others Varint.
fn map_varint(e: VarintError) -> SettingsError {
  match e {
    VarintError::Truncated(t) => SettingsError::Truncated(t),
    other => SettingsError::Varint(other),
  }
}

/// A SETTINGS payload error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum SettingsError {
  /// The payload ended mid-setting (identifier or value incomplete).
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// A known setting identifier occurred more than once (RFC 9114 §7.2.4.1).
  #[error("duplicate setting identifier {0:#x}")]
  Duplicate(u64),
  /// An HTTP/2-reserved setting identifier was received (RFC 9114 §7.2.4.1).
  #[error("reserved http/2 setting identifier {0:#x}")]
  Reserved(u64),
  /// SETTINGS_ENABLE_CONNECT_PROTOCOL carried a value other than 0 or 1
  /// (RFC 8441 §3 / RFC 9220).
  #[error("invalid ENABLE_CONNECT_PROTOCOL value {0}")]
  InvalidConnectProtocol(u64),
  /// SETTINGS_H3_DATAGRAM (`0x33`) carried a value other than 0 or 1
  /// (RFC 9297 §2.1.1).
  #[error("invalid H3_DATAGRAM value {0}")]
  InvalidH3Datagram(u64),
  /// A setting identifier or value varint was malformed.
  #[error(transparent)]
  Varint(#[from] VarintError),
}

#[cfg(test)]
mod tests;
