#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(test, deny(unsafe_code))]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]
#![cfg_attr(
  not(test),
  deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

// Aliased so heap-gated modules can name heap items via `std::` on the `std`,
// `no_std + alloc` and `no-atomic` (a heap without `std`) tiers.
#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

// Must precede any use of `cfg_heap!`.
#[macro_use]
mod macros;

/// Cross-cutting error building blocks + the HTTP/3 error-code enum.
pub mod error;
pub use error::{BufferTooSmallDetail, Error, H3Error, TruncatedDetail};

/// Storage-backend alias for outbound DATA payload bytes (tier-selected).
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
pub mod backend;

/// QUIC variable-length integer codec (RFC 9000 §16).
pub mod varint;

// `frame`, `qpack`, `origin`, `event` and `validate` also serve `connection`, which a
// build without a heap does not have: some of their private parts have no caller
// there. They are compiled and tested in that build all the same.

/// HTTP/3 frame header codec (RFC 9114 §7.1): type + length varints.
#[cfg_attr(
  not(any(feature = "alloc", feature = "std", feature = "no-atomic")),
  allow(dead_code)
)]
pub mod frame;

/// QPACK (RFC 9204) field-section compression: the static table on every tier,
/// and an optional dynamic table with a heap.
#[cfg_attr(
  not(any(feature = "alloc", feature = "std", feature = "no-atomic")),
  allow(dead_code, unused_imports)
)]
pub mod qpack;

/// HTTP/3 SETTINGS frame payload codec (RFC 9114 §7.2.4, RFC 9204 §5, RFC 9220 §3).
pub mod settings;

/// RFC 9412 HTTP/3 `ORIGIN` frame (`0x0c`) payload codec and ASCII origin validation.
#[cfg_attr(
  not(any(feature = "alloc", feature = "std", feature = "no-atomic")),
  allow(dead_code)
)]
pub mod origin;
pub use origin::{OriginError, OriginIter, PeerOrigins};

/// RFC 9114 §4.6 / §6.2.2 / §7.2.3 / §7.2.5 / §7.2.7 Server Push state tracking.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
pub(crate) mod push;
cfg_heap! {
  pub use push::MAX_TRACKED_PUSHES;
}

/// RFC 9297 HTTP Datagrams over HTTP/3 and Quarter Stream ID framing.
pub mod datagram;
pub use datagram::{DatagramError, HttpDatagram};

/// RFC 9297 §3 HTTP Capsule Protocol codec and incremental Sans-I/O decoder.
pub mod capsule;
cfg_heap! {
  pub use capsule::OwnedCapsuleBuf;
}
pub use capsule::{
  CAPSULE_PROTOCOL_HEADER, CAPSULE_TYPE_DATAGRAM, Capsule, CapsuleDecoder, CapsuleError,
  CapsuleFilter, CapsuleHeader, CapsuleItem, CapsuleItems, DefaultCapsuleBuf,
};

/// RFC 9298 Proxying UDP in HTTP (`connect-udp`) validation and Context ID `0` framing.
pub mod connect_udp;
pub use connect_udp::{ConnectUdpError, UdpPayload};

/// RFC 9484 Proxying IP in HTTP (`connect-ip`) validation, Context ID `0` framing, and capsules.
pub mod connect_ip;
pub use connect_ip::{
  AssignedAddress, ConnectIpError, IpAddressRange, IpPayload, RequestedAddress,
};

/// Driver-facing vocabulary: stream identity, transmit intents, and connection events.
#[cfg_attr(
  not(any(feature = "alloc", feature = "std", feature = "no-atomic")),
  allow(dead_code)
)]
pub mod event;
pub use event::{
  DataItem, Event, OriginInfo, PriorityTarget, PriorityUpdate, Provided, StreamId, StreamKind,
  StreamRole, Transmit,
};
pub use http_semantics::priority::{Priority, PriorityError, PriorityOverride};

/// Outbound-header supplier trait, field descriptor, and blanket slice impls.
pub mod headers;
pub use headers::{HeaderField, Headers};

/// The inbound stream FSM: leading/interim HEADERS, DATA, then optional trailers
/// (RFC 9114 §4.1/§7).
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
pub(crate) mod stream;

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
pub(crate) mod stream_store;

pub use qpack::{FieldLines as HeaderSet, Pair};

/// Role-aware HTTP/3 message semantic validation (RFC 9114 §4/§5).
#[cfg_attr(
  not(any(feature = "alloc", feature = "std", feature = "no-atomic")),
  allow(dead_code)
)]
pub mod validate;
pub use validate::MessageKind;

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
pub(crate) mod limits;

/// The state machine of an HTTP/3 connection: many requests at once, or one
/// Extended-CONNECT tunnel.
#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
)]
pub mod connection;
cfg_heap! {
  pub use connection::{
    Client, Connection, DataStart, DatagramStart, Frame, Frames, General, Mode, PushPromise, Role,
    Server, Tunnel,
  };
  pub use limits::Limits;
}

/// Internal hot-path accessors for the `no-panic` link-time test
/// (`tests/no_panic.rs`). Gated behind `test-no-panic`, doc-hidden, and exempt
/// from semver: these `pub` forwarders expose the crate's panic-free leaf entry
/// points so the test can wrap them in `#[no_panic]` shims (`varint_decode`,
/// `frame_decode_header`, `goaway_decode`, `origin_decode_entry`,
/// `priority_update_split`) or run as plain smoke tests
/// (`qpack_decode_field_section_into` — its call tree is too deep to inline into a
/// single shim). A `pub use` of a `pub(crate)` item is illegal (E0364/E0365), so
/// thin forwarders are used.
#[cfg(feature = "test-no-panic")]
#[doc(hidden)]
pub mod __no_panic_internals {
  /// Forwards to [`crate::varint::decode`].
  #[inline]
  pub fn varint_decode(input: &[u8]) -> Result<(usize, u64), crate::varint::VarintError> {
    crate::varint::decode(input)
  }

  /// Forwards to [`crate::frame::decode_header`].
  #[inline]
  pub fn frame_decode_header(
    input: &[u8],
  ) -> Result<(usize, crate::frame::FrameHeader), crate::frame::FrameError> {
    crate::frame::decode_header(input)
  }

  /// Forwards to the crate-private `frame::decode_goaway`, the GOAWAY payload
  /// decoder.
  #[inline]
  pub fn goaway_decode(payload: &[u8]) -> Result<u64, crate::error::H3Error> {
    crate::frame::decode_goaway(payload)
  }

  /// Forwards to [`crate::origin::decode_origin_entry`], the wire framing
  /// decoder for one RFC 9412 `ORIGIN` entry.
  #[inline]
  pub fn origin_decode_entry(input: &[u8]) -> Result<(usize, &[u8]), crate::origin::OriginError> {
    crate::origin::decode_origin_entry(input)
  }

  /// Forwards to the crate-private `frame::split_priority_update`, the RFC 9218
  /// `PRIORITY_UPDATE` element-ID varint splitter.
  #[inline]
  pub fn priority_update_split(payload: &[u8]) -> Result<(u64, &[u8]), crate::error::H3Error> {
    crate::frame::split_priority_update(payload)
  }

  /// Forwards to [`crate::datagram::decode_http_datagram`], the RFC 9297 HTTP
  /// Datagram Quarter Stream ID decoder.
  #[inline]
  pub fn datagram_decode(
    input: &[u8],
  ) -> Result<crate::datagram::HttpDatagram<'_>, crate::datagram::DatagramError> {
    crate::datagram::decode_http_datagram(input)
  }

  /// Forwards to [`crate::capsule::decode_capsule_header`], the RFC 9297
  /// capsule header (`type` + `length` varints) decoder.
  #[inline]
  pub fn capsule_decode_header(
    input: &[u8],
  ) -> Result<(usize, crate::capsule::CapsuleHeader), crate::capsule::CapsuleError> {
    crate::capsule::decode_capsule_header(input)
  }

  /// Forwards to [`crate::connect_udp::decode_udp_payload`], the RFC 9298
  /// Context ID + UDP payload decoder.
  #[inline]
  pub fn udp_payload_decode(
    input: &[u8],
  ) -> Result<crate::connect_udp::UdpPayload<'_>, crate::connect_udp::ConnectUdpError> {
    crate::connect_udp::decode_udp_payload(input)
  }

  /// Forwards to [`crate::connect_ip::decode_ip_payload`], the RFC 9484
  /// Context ID + IP packet payload decoder.
  #[inline]
  pub fn ip_payload_decode(
    input: &[u8],
  ) -> Result<crate::connect_ip::IpPayload<'_>, crate::connect_ip::ConnectIpError> {
    crate::connect_ip::decode_ip_payload(input)
  }

  /// Forwards to [`crate::frame::decode_cancel_push`], the RFC 9114 §7.2.3
  /// `CANCEL_PUSH` payload decoder.
  #[inline]
  pub fn cancel_push_decode(payload: &[u8]) -> Result<u64, crate::error::H3Error> {
    crate::frame::decode_cancel_push(payload)
  }

  /// Forwards to [`crate::frame::decode_max_push_id`], the RFC 9114 §7.2.7
  /// `MAX_PUSH_ID` payload decoder.
  #[inline]
  pub fn max_push_id_decode(payload: &[u8]) -> Result<u64, crate::error::H3Error> {
    crate::frame::decode_max_push_id(payload)
  }

  /// Forwards to [`crate::frame::split_push_promise`], the RFC 9114 §7.2.5
  /// `PUSH_PROMISE` Push ID splitter.
  #[inline]
  pub fn push_promise_split(payload: &[u8]) -> Result<(u64, &[u8]), crate::error::H3Error> {
    crate::frame::split_push_promise(payload)
  }

  /// Forwards to [`crate::qpack::decode_field_section_into`].
  #[inline]
  pub fn qpack_decode_field_section_into<'a>(
    input: &'a [u8],
    scratch: &'a mut [u8],
  ) -> Result<crate::qpack::FieldLines<'a>, crate::qpack::QpackError> {
    crate::qpack::decode_field_section_into(input, scratch)
  }
}
