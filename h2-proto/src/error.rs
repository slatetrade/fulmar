//! Cross-cutting error building blocks, RFC 9113 §7 HTTP/2 error codes,
//! frame-layer errors, and the connection-level error taxonomy.

use derive_more::{IsVariant, TryUnwrap};

use crate::{stream_id::StreamId, validate::ValidationError};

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
  #[inline]
  pub const fn new(needed: usize, have: usize) -> Self {
    Self { needed, have }
  }

  /// Bytes the call needed to write.
  #[inline]
  pub const fn needed(&self) -> usize {
    self.needed
  }

  /// Bytes the destination had available.
  #[inline]
  pub const fn have(&self) -> usize {
    self.have
  }
}

/// Detail payload: a decode needs more bytes than the input held (the caller
/// should buffer more and retry).
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[error("truncated input: need at least {needed} more bytes")]
pub struct TruncatedDetail {
  needed: usize,
}

impl TruncatedDetail {
  /// Creates a detail from the minimum number of further bytes required.
  #[inline]
  pub const fn new(needed: usize) -> Self {
    Self { needed }
  }

  /// The minimum number of further bytes required.
  #[inline]
  pub const fn needed(&self) -> usize {
    self.needed
  }
}

/// HTTP/2 error codes (RFC 9113 §7) carried in `RST_STREAM` and `GOAWAY` frames.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant, thiserror::Error)]
#[non_exhaustive]
pub enum H2Error {
  /// `NO_ERROR` (`0x00`): graceful shutdown or normal closure.
  #[error("NO_ERROR")]
  NoError,
  /// `PROTOCOL_ERROR` (`0x01`): unspecific protocol error.
  #[error("PROTOCOL_ERROR")]
  ProtocolError,
  /// `INTERNAL_ERROR` (`0x02`): unexpected internal error.
  #[error("INTERNAL_ERROR")]
  InternalError,
  /// `FLOW_CONTROL_ERROR` (`0x03`): peer violated flow-control limits.
  #[error("FLOW_CONTROL_ERROR")]
  FlowControlError,
  /// `SETTINGS_TIMEOUT` (`0x04`): `SETTINGS` frame not acknowledged in time.
  #[error("SETTINGS_TIMEOUT")]
  SettingsTimeout,
  /// `STREAM_CLOSED` (`0x05`): frame received on a half-closed or closed stream.
  #[error("STREAM_CLOSED")]
  StreamClosed,
  /// `FRAME_SIZE_ERROR` (`0x06`): frame length invalid or exceeds `SETTINGS_MAX_FRAME_SIZE`.
  #[error("FRAME_SIZE_ERROR")]
  FrameSizeError,
  /// `REFUSED_STREAM` (`0x07`): stream not processed and safe to retry.
  #[error("REFUSED_STREAM")]
  RefusedStream,
  /// `CANCEL` (`0x08`): stream no longer needed.
  #[error("CANCEL")]
  Cancel,
  /// `COMPRESSION_ERROR` (`0x09`): HPACK compression context could not be maintained.
  #[error("COMPRESSION_ERROR")]
  CompressionError,
  /// `CONNECT_ERROR` (`0x0a`): TCP connection established for `CONNECT` reset or failed.
  #[error("CONNECT_ERROR")]
  ConnectError,
  /// `ENHANCE_YOUR_CALM` (`0x0b`): peer exhibited behavior likely to cause excessive load.
  #[error("ENHANCE_YOUR_CALM")]
  EnhanceYourCalm,
  /// `INADEQUATE_SECURITY` (`0x0c`): underlying transport lacks required security properties.
  #[error("INADEQUATE_SECURITY")]
  InadequateSecurity,
  /// `HTTP_1_1_REQUIRED` (`0x0d`): endpoint requires HTTP/1.1 rather than HTTP/2.
  #[error("HTTP_1_1_REQUIRED")]
  Http11Required,
  /// An unrecognized or extension 32-bit wire error code (RFC 9113 §7).
  #[error("UNKNOWN({0:#x})")]
  Unknown(u32),
}

impl H2Error {
  /// Decodes a 32-bit wire error code into [`H2Error`], preserving unknown codes
  /// losslessly in [`H2Error::Unknown`].
  #[inline]
  pub const fn from_code(code: u32) -> Self {
    match code {
      0x00 => Self::NoError,
      0x01 => Self::ProtocolError,
      0x02 => Self::InternalError,
      0x03 => Self::FlowControlError,
      0x04 => Self::SettingsTimeout,
      0x05 => Self::StreamClosed,
      0x06 => Self::FrameSizeError,
      0x07 => Self::RefusedStream,
      0x08 => Self::Cancel,
      0x09 => Self::CompressionError,
      0x0a => Self::ConnectError,
      0x0b => Self::EnhanceYourCalm,
      0x0c => Self::InadequateSecurity,
      0x0d => Self::Http11Required,
      other => Self::Unknown(other),
    }
  }

  /// Returns the 32-bit wire error code (RFC 9113 §7).
  #[inline]
  pub const fn code(self) -> u32 {
    match self {
      Self::NoError => 0x00,
      Self::ProtocolError => 0x01,
      Self::InternalError => 0x02,
      Self::FlowControlError => 0x03,
      Self::SettingsTimeout => 0x04,
      Self::StreamClosed => 0x05,
      Self::FrameSizeError => 0x06,
      Self::RefusedStream => 0x07,
      Self::Cancel => 0x08,
      Self::CompressionError => 0x09,
      Self::ConnectError => 0x0a,
      Self::EnhanceYourCalm => 0x0b,
      Self::InadequateSecurity => 0x0c,
      Self::Http11Required => 0x0d,
      Self::Unknown(code) => code,
    }
  }

  /// Returns the canonical RFC 9113 error name, or `"UNKNOWN"` for unrecognized
  /// codes.
  #[inline]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::NoError => "NO_ERROR",
      Self::ProtocolError => "PROTOCOL_ERROR",
      Self::InternalError => "INTERNAL_ERROR",
      Self::FlowControlError => "FLOW_CONTROL_ERROR",
      Self::SettingsTimeout => "SETTINGS_TIMEOUT",
      Self::StreamClosed => "STREAM_CLOSED",
      Self::FrameSizeError => "FRAME_SIZE_ERROR",
      Self::RefusedStream => "REFUSED_STREAM",
      Self::Cancel => "CANCEL",
      Self::CompressionError => "COMPRESSION_ERROR",
      Self::ConnectError => "CONNECT_ERROR",
      Self::EnhanceYourCalm => "ENHANCE_YOUR_CALM",
      Self::InadequateSecurity => "INADEQUATE_SECURITY",
      Self::Http11Required => "HTTP_1_1_REQUIRED",
      Self::Unknown(_) => "UNKNOWN",
    }
  }
}

/// Scope of an HTTP/2 protocol violation (RFC 9113 §5.4).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum ErrorScope {
  /// Connection error (RFC 9113 §5.4.1): terminates the entire connection with
  /// `GOAWAY`.
  Connection,
  /// Stream error (RFC 9113 §5.4.2): terminates only the identified stream with
  /// `RST_STREAM`.
  Stream(StreamId),
}

/// Detail payload for a stream-scoped HTTP/2 error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[error("stream {stream_id} error: {code}")]
pub struct StreamErrorDetail {
  stream_id: StreamId,
  code: H2Error,
}

impl StreamErrorDetail {
  /// Creates a stream-error detail from the affected stream and its RFC 9113 code.
  #[inline]
  pub const fn new(stream_id: StreamId, code: H2Error) -> Self {
    Self { stream_id, code }
  }

  /// Returns the stream identifier affected by the error.
  #[inline]
  pub const fn stream_id(&self) -> StreamId {
    self.stream_id
  }

  /// Returns the HTTP/2 error code for the stream.
  #[inline]
  pub const fn code(&self) -> H2Error {
    self.code
  }
}

/// Frame-layer codec error (RFC 9113 §4 / §6 and RFC 9218 §7.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap, thiserror::Error)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum FrameError {
  /// The input ended before a complete frame header or payload was available.
  #[error(transparent)]
  Truncated(#[from] TruncatedDetail),
  /// The caller-provided output slice was too small.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
  /// The frame length violated a fixed or minimum/maximum size rule
  /// (`FRAME_SIZE_ERROR`, RFC 9113 §4.2 / §6).
  #[error("frame size error")]
  FrameSizeError,
  /// A framing constraint such as stream-identifier association, padding bounds,
  /// setting value, or zero flow-control increment was violated
  /// (`PROTOCOL_ERROR`, RFC 9113 §6).
  #[error("frame protocol error")]
  ProtocolError,
  /// `SETTINGS_INITIAL_WINDOW_SIZE` exceeded `2^31 - 1`
  /// (`FLOW_CONTROL_ERROR`, RFC 9113 §6.5.2).
  #[error("frame flow control error")]
  FlowControlError,
  /// A frame payload length exceeded the 24-bit wire maximum (`16_777_215` bytes)
  /// or the active `SETTINGS_MAX_FRAME_SIZE`.
  #[error("frame payload length {0} exceeds maximum")]
  PayloadTooLarge(u32),
}

impl FrameError {
  /// Projects a wire framing violation onto its RFC 9113 [`H2Error`] code, or
  /// returns `None` for local buffer/truncation conditions.
  #[inline]
  pub const fn to_h2(self) -> Option<H2Error> {
    match self {
      Self::FrameSizeError | Self::PayloadTooLarge(_) => Some(H2Error::FrameSizeError),
      Self::ProtocolError => Some(H2Error::ProtocolError),
      Self::FlowControlError => Some(H2Error::FlowControlError),
      Self::Truncated(_) | Self::Buffer(_) => None,
    }
  }
}

/// Errors from the connection-level driver API.
#[derive(Debug, Clone, Eq, PartialEq, IsVariant, TryUnwrap, thiserror::Error)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum Error {
  /// The connection or stream is closed; no further frames may be sent.
  #[error("connection or stream closed")]
  Closed,
  /// An outbound queue or prerequisite handshake step is not ready; drain
  /// transmits or feed more inbound bytes and retry. The call has changed
  /// nothing.
  #[error("operation would block; drain transmits or feed inbound bytes and retry")]
  WouldBlock,
  /// A buffer of the caller is too small, or the send queue of a connection is,
  /// even when nothing waits in it.
  #[error(transparent)]
  BufferTooSmall(#[from] BufferTooSmallDetail),
  /// There is no memory for what the call needs. It has changed nothing.
  #[error("no memory")]
  NoMemory,
  /// The operation is invalid in the current connection or stream state.
  #[error("operation invalid in current state: {0}")]
  InvalidState(&'static str),
  /// The peer did not advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`
  /// (RFC 8441 §3).
  #[error("peer does not support Extended CONNECT")]
  ExtendedConnectUnsupported,
  /// The header list exceeds the peer's advertised `SETTINGS_MAX_HEADER_LIST_SIZE`.
  #[error("header list exceeds maximum size")]
  HeaderListTooLarge,
  /// The connection is shutting down (`GOAWAY` sent or received); open new
  /// requests on a fresh connection.
  #[error("connection is going away")]
  GoingAway,
  /// The connection or stream send flow-control window has no available credit.
  #[error("send flow-control window exhausted")]
  FlowControlBlocked,
  /// Opening another stream would exceed the peer's
  /// `SETTINGS_MAX_CONCURRENT_STREAMS`, or a limit of our own.
  #[error("maximum concurrent streams limit reached")]
  MaxConcurrentStreams,
  /// Outbound or inbound HTTP/2 header fields violated RFC 9113 §8 or RFC 8441
  /// semantic validation rules.
  #[error(transparent)]
  InvalidHeaders(#[from] ValidationError),
  /// A stream-scoped HTTP/2 error (the connection remains live).
  #[error(transparent)]
  Stream(#[from] StreamErrorDetail),
  /// A terminal connection-level HTTP/2 protocol violation.
  #[error(transparent)]
  Protocol(#[from] H2Error),
}

impl From<NoMemory> for Error {
  #[inline]
  fn from(_: NoMemory) -> Self {
    Self::NoMemory
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn h2_error_roundtrip_all_rfc9113_codes() {
    let known = [
      (0x00, H2Error::NoError, "NO_ERROR"),
      (0x01, H2Error::ProtocolError, "PROTOCOL_ERROR"),
      (0x02, H2Error::InternalError, "INTERNAL_ERROR"),
      (0x03, H2Error::FlowControlError, "FLOW_CONTROL_ERROR"),
      (0x04, H2Error::SettingsTimeout, "SETTINGS_TIMEOUT"),
      (0x05, H2Error::StreamClosed, "STREAM_CLOSED"),
      (0x06, H2Error::FrameSizeError, "FRAME_SIZE_ERROR"),
      (0x07, H2Error::RefusedStream, "REFUSED_STREAM"),
      (0x08, H2Error::Cancel, "CANCEL"),
      (0x09, H2Error::CompressionError, "COMPRESSION_ERROR"),
      (0x0a, H2Error::ConnectError, "CONNECT_ERROR"),
      (0x0b, H2Error::EnhanceYourCalm, "ENHANCE_YOUR_CALM"),
      (0x0c, H2Error::InadequateSecurity, "INADEQUATE_SECURITY"),
      (0x0d, H2Error::Http11Required, "HTTP_1_1_REQUIRED"),
    ];
    for (code, err, name) in known {
      assert_eq!(H2Error::from_code(code), err);
      assert_eq!(err.code(), code);
      assert_eq!(err.as_str(), name);
    }
    let unk = H2Error::from_code(0xdead_beef);
    assert_eq!(unk, H2Error::Unknown(0xdead_beef));
    assert_eq!(unk.code(), 0xdead_beef);
    assert_eq!(unk.as_str(), "UNKNOWN");
    assert!(unk.is_unknown());
  }

  #[test]
  fn details_and_frame_error_projection() {
    let b = BufferTooSmallDetail::new(16, 4);
    assert_eq!((b.needed(), b.have()), (16, 4));
    let t = TruncatedDetail::new(5);
    assert_eq!(t.needed(), 5);
    let sid = StreamId::new(3).expect("valid");
    let sd = StreamErrorDetail::new(sid, H2Error::Cancel);
    assert_eq!((sd.stream_id(), sd.code()), (sid, H2Error::Cancel));
    assert_eq!(
      FrameError::FrameSizeError.to_h2(),
      Some(H2Error::FrameSizeError)
    );
    assert_eq!(
      FrameError::ProtocolError.to_h2(),
      Some(H2Error::ProtocolError)
    );
    assert_eq!(
      FrameError::FlowControlError.to_h2(),
      Some(H2Error::FlowControlError)
    );
    assert_eq!(
      FrameError::PayloadTooLarge(20_000).to_h2(),
      Some(H2Error::FrameSizeError)
    );
    assert_eq!(FrameError::Truncated(t).to_h2(), None);
    assert_eq!(FrameError::Buffer(b).to_h2(), None);
  }

  #[cfg(feature = "std")]
  #[test]
  fn error_display_formatting() {
    assert_eq!(std::format!("{}", H2Error::ProtocolError), "PROTOCOL_ERROR");
    assert_eq!(std::format!("{}", H2Error::Unknown(0xff)), "UNKNOWN(0xff)");
    assert_eq!(
      std::format!("{}", BufferTooSmallDetail::new(14, 3)),
      "output buffer too small: needed 14 bytes, had 3"
    );
    assert_eq!(
      std::format!("{}", TruncatedDetail::new(5)),
      "truncated input: need at least 5 more bytes"
    );
    let sid = StreamId::new(7).expect("valid");
    assert_eq!(
      std::format!("{}", StreamErrorDetail::new(sid, H2Error::StreamClosed)),
      "stream 7 error: STREAM_CLOSED"
    );
  }
}
