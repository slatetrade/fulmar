//! Cross-cutting error building blocks shared by multiple modules, plus the
//! HTTP/3 / QPACK error-code enum a driver uses to close the QUIC connection.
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

/// Detail payload: a decode needs more bytes than the input held (the caller
/// should buffer more and retry).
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

/// HTTP/3 (RFC 9114 §8.1) and QPACK (RFC 9204 §6) error codes a driver uses to
/// close the QUIC connection on a protocol violation.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum H3Error {
  /// `H3_NO_ERROR` (0x0100, RFC 9114 §8.1): the code of a close, a reset or a
  /// `STOP_SENDING` for which there is no error. A connection never reports it as one.
  #[error("H3_NO_ERROR")]
  NoError,
  /// `H3_GENERAL_PROTOCOL_ERROR` (0x0101).
  #[error("H3_GENERAL_PROTOCOL_ERROR")]
  GeneralProtocol,
  /// `H3_INTERNAL_ERROR` (0x0102, RFC 9114 §8.1): the HTTP stack that sends it failed
  /// by itself. For a driver to close or to reset with. A `Tunnel` connection reports it
  /// when it cannot hold the head of its one stream, and the driver has dropped the
  /// `Frames` that would say so.
  #[error("H3_INTERNAL_ERROR")]
  InternalError,
  /// `H3_FRAME_UNEXPECTED` (0x0105).
  #[error("H3_FRAME_UNEXPECTED")]
  FrameUnexpected,
  /// `H3_FRAME_ERROR` (0x0106).
  #[error("H3_FRAME_ERROR")]
  FrameError,
  /// `H3_REQUEST_INCOMPLETE` (0x010d): a client's request stream terminated before a
  /// complete request arrived (RFC 9114 §8.1), for instance with a FIN before its
  /// request field section. The connection reports it only on a server: a client whose
  /// server ends the stream before a final response reports
  /// [`MessageError`](Self::MessageError) instead.
  /// On a CONNECT tunnel the connection is closed rather than left waiting for HEADERS
  /// that will never arrive; on a `General` connection only that stream is reset.
  #[error("H3_REQUEST_INCOMPLETE")]
  RequestIncomplete,
  /// `H3_MESSAGE_ERROR` (0x010e): a request or response message was malformed
  /// (RFC 9114 §8.1 / §4.1.2). A peer that sends tunnel DATA before the CONNECT
  /// exchange has completed — a client sending DATA before the server's 2xx, or
  /// any DATA on a request stream whose tunnel was never established — has sent a
  /// malformed message (RFC 9114 §4.4 forbids DATA ahead of the 2xx response), so
  /// the connection is closed rather than processing pre-accept tunnel bytes.
  #[error("H3_MESSAGE_ERROR")]
  MessageError,
  /// `H3_CONNECT_ERROR` (0x010f, RFC 9114 §8.1): the TCP connection behind a CONNECT
  /// request was reset or closed abnormally. For the driver of a proxy to reset the
  /// request stream with.
  #[error("H3_CONNECT_ERROR")]
  ConnectError,
  /// `H3_VERSION_FALLBACK` (0x0110, RFC 9114 §8.1): the operation cannot be served over
  /// HTTP/3, and the peer should try it again over HTTP/1.1.
  #[error("H3_VERSION_FALLBACK")]
  VersionFallback,
  /// `H3_SETTINGS_ERROR` (0x0109).
  #[error("H3_SETTINGS_ERROR")]
  SettingsError,
  /// `H3_MISSING_SETTINGS` (0x010a).
  #[error("H3_MISSING_SETTINGS")]
  MissingSettings,
  /// `H3_STREAM_CREATION_ERROR` (0x0103).
  #[error("H3_STREAM_CREATION_ERROR")]
  StreamCreation,
  /// `H3_CLOSED_CRITICAL_STREAM` (0x0104).
  #[error("H3_CLOSED_CRITICAL_STREAM")]
  ClosedCriticalStream,
  /// `H3_ID_ERROR` (0x0108): the peer used a stream id or push id it was not
  /// permitted to: a push ID beyond `MAX_PUSH_ID`, or a push unidirectional
  /// stream (type 0x01) on a client that enabled no server push. So is a GOAWAY
  /// whose identifier is larger than the peer's previous one, or one from a server
  /// that is not a client-initiated bidirectional stream ID (RFC 9114 §5.2 /
  /// §7.2.6).
  #[error("H3_ID_ERROR")]
  IdError,
  /// `H3_REQUEST_REJECTED` (0x010b): the request was rejected without being
  /// processed (RFC 9114 §4.1.1 / §8.1). A server resets a request stream with it, and the
  /// connection goes on: one at or above the identifier of its GOAWAY, one more than it
  /// has places for (`Limits::with_max_streams`), and one whose head has to wait for a
  /// buffer when the driver has dropped the `Frames` that would say so.
  #[error("H3_REQUEST_REJECTED")]
  RequestRejected,
  /// `H3_REQUEST_CANCELLED` (0x010c): the request or its response is no longer
  /// needed (RFC 9114 §8.1). Used when a client cancels an outbound request
  /// stream (RFC 9114 §4.1.1 reserves `H3_REQUEST_REJECTED` for servers).
  #[error("H3_REQUEST_CANCELLED")]
  RequestCancelled,
  /// `H3_EXCESSIVE_LOAD` (0x0107): the peer placed an implausibly large load on a
  /// bounded resource. Two cases: it opened more inbound unidirectional streams
  /// than the bounded tracking table holds (returned instead of silently dropping
  /// a stream, so a flood cannot hide a later critical stream), or it sent a
  /// control-stream SETTINGS frame whose payload exceeds the generous buffer bound
  /// (large enough for many settings plus GREASE).
  #[error("H3_EXCESSIVE_LOAD")]
  ExcessiveLoad,
  /// `H3_DATAGRAM_ERROR` (0x33, RFC 9297 §2.1 / §5.3): an HTTP Datagram was
  /// received when HTTP datagrams were not negotiated, exceeded the advertised
  /// maximum datagram frame size, or carried a malformed Quarter Stream ID.
  #[error("H3_DATAGRAM_ERROR")]
  DatagramError,
  /// `QPACK_DECOMPRESSION_FAILED` (0x0200): a field-section decode failed.
  #[error("QPACK_DECOMPRESSION_FAILED")]
  QpackDecompressionFailed,
  /// `QPACK_ENCODER_STREAM_ERROR` (0x0201): an error on the peer's QPACK encoder
  /// stream (RFC 9204 §6). We advertise `QPACK_MAX_TABLE_CAPACITY=0`, so any
  /// encoder-stream instruction the peer sends is a violation.
  #[error("QPACK_ENCODER_STREAM_ERROR")]
  QpackEncoderStreamError,
  /// `QPACK_DECODER_STREAM_ERROR` (0x0202): an error on the peer's QPACK decoder
  /// stream (RFC 9204 §6). We advertise `QPACK_MAX_TABLE_CAPACITY=0`, so any
  /// decoder-stream instruction the peer sends is a violation.
  #[error("QPACK_DECODER_STREAM_ERROR")]
  QpackDecoderStreamError,
}

impl H3Error {
  /// The wire error code (RFC 9114 §8.1 / RFC 9204 §6).
  #[inline(always)]
  pub const fn code(self) -> u64 {
    match self {
      Self::NoError => 0x0100,
      Self::GeneralProtocol => 0x0101,
      Self::InternalError => 0x0102,
      Self::FrameUnexpected => 0x0105,
      Self::FrameError => 0x0106,
      Self::RequestIncomplete => 0x010d,
      Self::RequestRejected => 0x010b,
      Self::RequestCancelled => 0x010c,
      Self::MessageError => 0x010e,
      Self::ConnectError => 0x010f,
      Self::VersionFallback => 0x0110,
      Self::SettingsError => 0x0109,
      Self::MissingSettings => 0x010a,
      Self::StreamCreation => 0x0103,
      Self::ClosedCriticalStream => 0x0104,
      Self::ExcessiveLoad => 0x0107,
      Self::IdError => 0x0108,
      Self::DatagramError => 0x33,
      Self::QpackDecompressionFailed => 0x0200,
      Self::QpackEncoderStreamError => 0x0201,
      Self::QpackDecoderStreamError => 0x0202,
    }
  }

  /// The error of the wire code `code`: the inverse of [`code`](Self::code). `None` for a
  /// code that no RFC here defines, which an endpoint takes for `H3_NO_ERROR`
  /// (RFC 9114 §8 and §9).
  pub const fn from_code(code: u64) -> Option<Self> {
    Some(match code {
      0x33 => Self::DatagramError,
      0x0100 => Self::NoError,
      0x0101 => Self::GeneralProtocol,
      0x0102 => Self::InternalError,
      0x0103 => Self::StreamCreation,
      0x0104 => Self::ClosedCriticalStream,
      0x0105 => Self::FrameUnexpected,
      0x0106 => Self::FrameError,
      0x0107 => Self::ExcessiveLoad,
      0x0108 => Self::IdError,
      0x0109 => Self::SettingsError,
      0x010a => Self::MissingSettings,
      0x010b => Self::RequestRejected,
      0x010c => Self::RequestCancelled,
      0x010d => Self::RequestIncomplete,
      0x010e => Self::MessageError,
      0x010f => Self::ConnectError,
      0x0110 => Self::VersionFallback,
      0x0200 => Self::QpackDecompressionFailed,
      0x0201 => Self::QpackEncoderStreamError,
      0x0202 => Self::QpackDecoderStreamError,
      _ => return None,
    })
  }
}

/// Errors from the connection-level driver API (e.g. a send after close).
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
  /// The tunnel is closed; no further payload can be sent.
  ///
  /// Also the answer of `Connection::handle_stream_fin` when the connection has
  /// failed, or when the message on the stream can no longer be judged (the stream
  /// was reset, found bad, rejected, cancelled, retired, or never provided).
  #[error("tunnel closed")]
  Closed,
  /// The outbound transmit queue is full; drain it with `poll_transmit` and retry.
  ///
  /// Also returned by `Connection::<Client>::open_with` when the peer's SETTINGS
  /// have not yet been received: pump more inbound bytes (so the peer's control
  /// stream SETTINGS are decoded) and retry.
  #[error("transmit queue full; drain and retry")]
  WouldBlock,
  /// The peer does not support Extended CONNECT (it did not advertise
  /// `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`), so the `:protocol` request must not
  /// be sent (RFC 8441 §3 / RFC 9220). This is a VALID refusal, not a protocol
  /// violation: the HTTP/3 connection stays healthy, but the WebSocket tunnel is
  /// unavailable and the driver should report tunnel-setup failure or fall back.
  #[error("peer does not support Extended CONNECT (SETTINGS_ENABLE_CONNECT_PROTOCOL not 1)")]
  ExtendedConnectUnsupported,
  /// The header field section's decoded size exceeds the peer's advertised
  /// `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2 / §7.2.4.1): the sum over
  /// every field of its name length + value length + 32 bytes of overhead is over
  /// the limit, so the request/response must not be sent.
  #[error("header field section exceeds the peer's advertised MAX_FIELD_SECTION_SIZE")]
  FieldSectionTooLarge,
  /// The connection is shutting down gracefully: the peer sent a GOAWAY, so no new
  /// request may be opened on it (RFC 9114 §5.2), or this endpoint sent its own with
  /// `Connection::goaway`. Requests already open continue; open the new one on a new
  /// connection. Not terminal, and not retriable on this connection.
  #[error("connection is going away (GOAWAY); open new requests on a new connection")]
  GoingAway,
  /// This client has as many requests open as `Limits::with_max_streams` allows. Nothing
  /// has changed; try again when one of them is over.
  #[error("as many requests are open as the limits allow")]
  TooManyStreams,
  /// HTTP datagrams (RFC 9297 / RFC 9221) are not negotiated for sending on this
  /// connection (the peer has not advertised both `SETTINGS_H3_DATAGRAM` enabled
  /// and a non-zero QUIC `max_datagram_frame_size`).
  #[error("HTTP datagrams are not negotiated on this connection")]
  DatagramUnsupported,
  /// The encoded HTTP datagram (Quarter Stream ID + payload) exceeds the peer's
  /// advertised QUIC `max_datagram_frame_size`, or the caller's destination buffer
  /// is too small.
  #[error("HTTP datagram exceeds maximum datagram frame size")]
  DatagramTooLarge,
  /// A field section on the stream waits: for RFC 9204 QPACK encoder-stream inserts, or
  /// for one of the buffers that heads have (`Limits::with_max_held_heads`). So
  /// `handle_stream` consumed no bytes, or `handle_stream_fin` did not
  /// take the FIN. Leave the unread bytes (and the FIN) in QUIC's receive buffer and
  /// retry once [`Event::StreamUnblocked`](crate::Event::StreamUnblocked) arrives for
  /// this stream: the bytes first, then the FIN.
  #[error("stream is blocked waiting for QPACK encoder-stream inserts or for a buffer")]
  Blocked,
  /// A connection-level HTTP/3 protocol violation (terminal).
  #[error(transparent)]
  Protocol(#[from] H3Error),
}

#[cfg(all(test, feature = "std"))]
mod tests {
  use super::*;

  #[test]
  fn detail_accessors() {
    let b = BufferTooSmallDetail::new(14, 3);
    assert_eq!((b.needed(), b.have()), (14, 3));
    assert_eq!(
      b.to_string(),
      "output buffer too small: needed 14 bytes, had 3"
    );
    let t = TruncatedDetail::new(7);
    assert_eq!(t.needed(), 7);
    assert_eq!(t.to_string(), "truncated input: need at least 7 more bytes");
  }

  #[test]
  fn h3_error_codes() {
    assert_eq!(H3Error::FrameUnexpected.code(), 0x0105);
    assert_eq!(H3Error::RequestIncomplete.code(), 0x010d);
    assert_eq!(H3Error::RequestRejected.code(), 0x010b);
    assert_eq!(H3Error::RequestCancelled.code(), 0x010c);
    assert_eq!(H3Error::MessageError.code(), 0x010e);
    assert_eq!(H3Error::StreamCreation.code(), 0x0103);
    assert_eq!(H3Error::ClosedCriticalStream.code(), 0x0104);
    assert_eq!(H3Error::ExcessiveLoad.code(), 0x0107);
    assert_eq!(H3Error::IdError.code(), 0x0108);
    assert_eq!(H3Error::DatagramError.code(), 0x33);
    assert_eq!(H3Error::QpackDecompressionFailed.code(), 0x0200);
    assert_eq!(H3Error::QpackEncoderStreamError.code(), 0x0201);
    assert_eq!(H3Error::QpackDecoderStreamError.code(), 0x0202);
  }

  #[test]
  fn codes_there_and_back() {
    // The variant after this one: a new one does not compile until it stands here.
    fn next(error: H3Error) -> Option<H3Error> {
      Some(match error {
        H3Error::NoError => H3Error::GeneralProtocol,
        H3Error::GeneralProtocol => H3Error::InternalError,
        H3Error::InternalError => H3Error::FrameUnexpected,
        H3Error::FrameUnexpected => H3Error::FrameError,
        H3Error::FrameError => H3Error::RequestIncomplete,
        H3Error::RequestIncomplete => H3Error::MessageError,
        H3Error::MessageError => H3Error::ConnectError,
        H3Error::ConnectError => H3Error::VersionFallback,
        H3Error::VersionFallback => H3Error::SettingsError,
        H3Error::SettingsError => H3Error::MissingSettings,
        H3Error::MissingSettings => H3Error::StreamCreation,
        H3Error::StreamCreation => H3Error::ClosedCriticalStream,
        H3Error::ClosedCriticalStream => H3Error::IdError,
        H3Error::IdError => H3Error::RequestRejected,
        H3Error::RequestRejected => H3Error::RequestCancelled,
        H3Error::RequestCancelled => H3Error::ExcessiveLoad,
        H3Error::ExcessiveLoad => H3Error::DatagramError,
        H3Error::DatagramError => H3Error::QpackDecompressionFailed,
        H3Error::QpackDecompressionFailed => H3Error::QpackEncoderStreamError,
        H3Error::QpackEncoderStreamError => H3Error::QpackDecoderStreamError,
        H3Error::QpackDecoderStreamError => return None,
      })
    }
    let mut count = 0;
    let mut error = Some(H3Error::NoError);
    while let Some(e) = error {
      assert_eq!(H3Error::from_code(e.code()), Some(e));
      count += 1;
      error = next(e);
    }
    // Every code has one variant, and no code has a second.
    let known = (0..0x400)
      .filter(|&code| H3Error::from_code(code).is_some())
      .count();
    assert_eq!((count, known), (21, 21));
    assert_eq!(
      [0x0100, 0x0102, 0x010f, 0x0110].map(H3Error::from_code),
      [
        Some(H3Error::NoError),
        Some(H3Error::InternalError),
        Some(H3Error::ConnectError),
        Some(H3Error::VersionFallback),
      ]
    );
    assert_eq!(H3Error::from_code(0), None);
    assert_eq!(H3Error::from_code(0x010d + 0x100), None);
    // The codes that are kept free for greasing (RFC 9114 §8.1).
    for n in 0..200u64 {
      assert_eq!(H3Error::from_code(0x1f * n + 0x21), None, "{n}");
    }
  }

  #[test]
  fn qpack_stream_error_display() {
    assert_eq!(
      H3Error::QpackEncoderStreamError.to_string(),
      "QPACK_ENCODER_STREAM_ERROR"
    );
    assert_eq!(
      H3Error::QpackDecoderStreamError.to_string(),
      "QPACK_DECODER_STREAM_ERROR"
    );
  }

  #[test]
  fn excessive_load_display() {
    assert_eq!(H3Error::ExcessiveLoad.to_string(), "H3_EXCESSIVE_LOAD");
  }

  #[test]
  fn id_error_display() {
    assert_eq!(H3Error::IdError.to_string(), "H3_ID_ERROR");
  }

  #[test]
  fn request_incomplete_display() {
    assert_eq!(
      H3Error::RequestIncomplete.to_string(),
      "H3_REQUEST_INCOMPLETE"
    );
  }

  #[test]
  fn message_error_display() {
    assert_eq!(H3Error::MessageError.to_string(), "H3_MESSAGE_ERROR");
  }

  #[test]
  fn request_rejected_code_and_display() {
    assert_eq!(H3Error::RequestRejected.code(), 0x010b);
    assert_eq!(H3Error::RequestRejected.to_string(), "H3_REQUEST_REJECTED");
  }

  #[test]
  fn request_cancelled_code_and_display() {
    assert_eq!(H3Error::RequestCancelled.code(), 0x010c);
    assert_eq!(
      H3Error::RequestCancelled.to_string(),
      "H3_REQUEST_CANCELLED"
    );
  }
}
