//! Cross-cutting error building blocks and RFC 9000 §20.1 transport error codes.

use core::fmt;
use derive_more::IsVariant;

/// There is no memory: the allocator has refused, or a bound is reached.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[error("no memory")]
pub struct NoMemory;

/// Detail payload: an output buffer was too small for the bytes a call needed.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[error("output buffer too small: needed {needed} bytes, had {have}")]
pub struct BufferTooSmallDetail {
  needed: usize,
  have: usize,
}

impl BufferTooSmallDetail {
  /// Creates a detail from the required and available byte counts.
  #[inline(always)]
  pub const fn new(needed: usize, have: usize) -> Self {
    Self { needed, have }
  }

  /// Bytes the call needed to write.
  #[inline(always)]
  pub const fn needed(&self) -> usize {
    self.needed
  }

  /// Bytes the destination had available.
  #[inline(always)]
  pub const fn have(&self) -> usize {
    self.have
  }
}

/// Detail payload: a decode needs more bytes than the input held.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[error("truncated input: need at least {needed} more bytes")]
pub struct TruncatedDetail {
  needed: usize,
}

impl TruncatedDetail {
  /// Creates a detail from the minimum number of further bytes required.
  #[inline(always)]
  pub const fn new(needed: usize) -> Self {
    Self { needed }
  }

  /// The minimum number of further bytes required.
  #[inline(always)]
  pub const fn needed(&self) -> usize {
    self.needed
  }
}

/// QUIC transport error codes (RFC 9000 §20.1), including `CRYPTO_ERROR`
/// (`0x0100..=0x01ff`) carrying a TLS alert byte (RFC 9001 §4.8).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant)]
#[non_exhaustive]
pub enum TransportError {
  /// `NO_ERROR` (`0x00`): connection closed in the absence of any error.
  NoError,
  /// `INTERNAL_ERROR` (`0x01`): internal implementation error.
  InternalError,
  /// `CONNECTION_REFUSED` (`0x02`): server refused to accept a new connection.
  ConnectionRefused,
  /// `FLOW_CONTROL_ERROR` (`0x03`): peer exceeded advertised flow control limits.
  FlowControlError,
  /// `STREAM_LIMIT_ERROR` (`0x04`): peer exceeded advertised stream count limits.
  StreamLimitError,
  /// `STREAM_STATE_ERROR` (`0x05`): frame received in an invalid stream state.
  StreamStateError,
  /// `FINAL_SIZE_ERROR` (`0x06`): stream final size changed or was exceeded.
  FinalSizeError,
  /// `FRAME_ENCODING_ERROR` (`0x07`): badly formatted frame or unknown frame type.
  FrameEncodingError,
  /// `TRANSPORT_PARAMETER_ERROR` (`0x08`): malformed, invalid, or forbidden transport parameters.
  TransportParameterError,
  /// `CONNECTION_ID_LIMIT_ERROR` (`0x09`): peer exceeded `active_connection_id_limit`.
  ConnectionIdLimitError,
  /// `PROTOCOL_VIOLATION` (`0x0a`): generic protocol compliance violation.
  ProtocolViolation,
  /// `INVALID_TOKEN` (`0x0b`): server received an invalid token in a client Initial packet.
  InvalidToken,
  /// `APPLICATION_ERROR` (`0x0c`): application protocol closed the connection.
  ApplicationError,
  /// `CRYPTO_BUFFER_EXCEEDED` (`0x0d`): received more `CRYPTO` data than can be buffered.
  CryptoBufferExceeded,
  /// `KEY_UPDATE_ERROR` (`0x0e`): error performing a packet protection key update.
  KeyUpdateError,
  /// `AEAD_LIMIT_REACHED` (`0x0f`): confidentiality or integrity limit reached for AEAD keys.
  AeadLimitReached,
  /// `NO_VIABLE_PATH` (`0x10`): network path cannot support QUIC minimum datagram size.
  NoViablePath,
  /// `CRYPTO_ERROR` (`0x0100..=0x01ff`): cryptographic handshake failure carrying a TLS alert.
  CryptoError(u8),
}

impl TransportError {
  /// First code in the `CRYPTO_ERROR` range (`0x0100`, RFC 9000 §20.1).
  pub const CRYPTO_ERROR_BASE: u64 = 0x0100;

  /// Last code in the `CRYPTO_ERROR` range (`0x01ff`, RFC 9000 §20.1).
  pub const CRYPTO_ERROR_MAX: u64 = 0x01ff;

  /// Returns the wire error code defined by RFC 9000 §20.1.
  #[inline]
  pub const fn code(self) -> u64 {
    match self {
      Self::NoError => 0x00,
      Self::InternalError => 0x01,
      Self::ConnectionRefused => 0x02,
      Self::FlowControlError => 0x03,
      Self::StreamLimitError => 0x04,
      Self::StreamStateError => 0x05,
      Self::FinalSizeError => 0x06,
      Self::FrameEncodingError => 0x07,
      Self::TransportParameterError => 0x08,
      Self::ConnectionIdLimitError => 0x09,
      Self::ProtocolViolation => 0x0a,
      Self::InvalidToken => 0x0b,
      Self::ApplicationError => 0x0c,
      Self::CryptoBufferExceeded => 0x0d,
      Self::KeyUpdateError => 0x0e,
      Self::AeadLimitReached => 0x0f,
      Self::NoViablePath => 0x10,
      Self::CryptoError(alert) => Self::CRYPTO_ERROR_BASE | (alert as u64),
    }
  }

  /// Decodes a wire transport error code into [`TransportError`].
  ///
  /// Returns `None` for unassigned or extension error codes outside RFC 9000 §20.1.
  #[inline]
  pub const fn from_code(code: u64) -> Option<Self> {
    Some(match code {
      0x00 => Self::NoError,
      0x01 => Self::InternalError,
      0x02 => Self::ConnectionRefused,
      0x03 => Self::FlowControlError,
      0x04 => Self::StreamLimitError,
      0x05 => Self::StreamStateError,
      0x06 => Self::FinalSizeError,
      0x07 => Self::FrameEncodingError,
      0x08 => Self::TransportParameterError,
      0x09 => Self::ConnectionIdLimitError,
      0x0a => Self::ProtocolViolation,
      0x0b => Self::InvalidToken,
      0x0c => Self::ApplicationError,
      0x0d => Self::CryptoBufferExceeded,
      0x0e => Self::KeyUpdateError,
      0x0f => Self::AeadLimitReached,
      0x10 => Self::NoViablePath,
      0x0100..=0x01ff => Self::CryptoError((code & 0xff) as u8),
      _ => return None,
    })
  }

  /// Returns the TLS alert byte if this is [`TransportError::CryptoError`].
  #[inline]
  pub const fn crypto_alert(self) -> Option<u8> {
    match self {
      Self::CryptoError(alert) => Some(alert),
      _ => None,
    }
  }

  /// Returns the canonical RFC 9000 §20.1 error mnemonic.
  #[inline]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::NoError => "NO_ERROR",
      Self::InternalError => "INTERNAL_ERROR",
      Self::ConnectionRefused => "CONNECTION_REFUSED",
      Self::FlowControlError => "FLOW_CONTROL_ERROR",
      Self::StreamLimitError => "STREAM_LIMIT_ERROR",
      Self::StreamStateError => "STREAM_STATE_ERROR",
      Self::FinalSizeError => "FINAL_SIZE_ERROR",
      Self::FrameEncodingError => "FRAME_ENCODING_ERROR",
      Self::TransportParameterError => "TRANSPORT_PARAMETER_ERROR",
      Self::ConnectionIdLimitError => "CONNECTION_ID_LIMIT_ERROR",
      Self::ProtocolViolation => "PROTOCOL_VIOLATION",
      Self::InvalidToken => "INVALID_TOKEN",
      Self::ApplicationError => "APPLICATION_ERROR",
      Self::CryptoBufferExceeded => "CRYPTO_BUFFER_EXCEEDED",
      Self::KeyUpdateError => "KEY_UPDATE_ERROR",
      Self::AeadLimitReached => "AEAD_LIMIT_REACHED",
      Self::NoViablePath => "NO_VIABLE_PATH",
      Self::CryptoError(_) => "CRYPTO_ERROR",
    }
  }

  /// Returns a concise human-readable description of the transport error.
  #[inline]
  pub const fn description(self) -> &'static str {
    match self {
      Self::NoError => "connection closed without error",
      Self::InternalError => "internal implementation error",
      Self::ConnectionRefused => "server refused connection",
      Self::FlowControlError => "flow control limit exceeded",
      Self::StreamLimitError => "too many streams opened",
      Self::StreamStateError => "frame received in invalid stream state",
      Self::FinalSizeError => "stream final size changed or exceeded",
      Self::FrameEncodingError => "malformed frame encoding",
      Self::TransportParameterError => "invalid transport parameters",
      Self::ConnectionIdLimitError => "too many connection IDs received",
      Self::ProtocolViolation => "protocol violation",
      Self::InvalidToken => "invalid address validation token",
      Self::ApplicationError => "application protocol error",
      Self::CryptoBufferExceeded => "CRYPTO data buffer overflowed",
      Self::KeyUpdateError => "invalid packet protection key update",
      Self::AeadLimitReached => "AEAD packet protection key limit reached",
      Self::NoViablePath => "no viable network path exists",
      Self::CryptoError(_) => "cryptographic handshake failed",
    }
  }
}

/// Returns the RFC 8446 §6.2 alert description name for common TLS 1.3 alerts.
const fn tls_alert_name(alert: u8) -> Option<&'static str> {
  Some(match alert {
    0 => "close_notify",
    10 => "unexpected_message",
    20 => "bad_record_mac",
    22 => "record_overflow",
    40 => "handshake_failure",
    42 => "bad_certificate",
    43 => "unsupported_certificate",
    44 => "certificate_revoked",
    45 => "certificate_expired",
    46 => "certificate_unknown",
    47 => "illegal_parameter",
    48 => "unknown_ca",
    49 => "access_denied",
    50 => "decode_error",
    51 => "decrypt_error",
    70 => "protocol_version",
    71 => "insufficient_security",
    80 => "internal_error",
    86 => "inappropriate_fallback",
    90 => "user_canceled",
    109 => "missing_extension",
    110 => "unsupported_extension",
    112 => "unrecognized_name",
    113 => "bad_certificate_status_response",
    115 => "unknown_psk_identity",
    116 => "certificate_required",
    120 => "no_application_protocol",
    _ => return None,
  })
}

impl fmt::Display for TransportError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match *self {
      Self::CryptoError(alert) => match tls_alert_name(alert) {
        Some(name) => write!(
          f,
          "CRYPTO_ERROR: cryptographic handshake failed (TLS alert {alert:#04x}: {name})"
        ),
        None => write!(
          f,
          "CRYPTO_ERROR: cryptographic handshake failed (TLS alert {alert:#04x})"
        ),
      },
      other => write!(f, "{}: {}", other.as_str(), other.description()),
    }
  }
}

impl core::error::Error for TransportError {}

#[cfg(test)]
mod tests;
