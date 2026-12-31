#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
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

// Kept in the workspace's independent tier form so `std` and `alloc` remain
// decoupled as heap-backed state is layered on top; the wire codec itself
// allocates nothing.
#[cfg(all(not(feature = "std"), not(test), feature = "alloc"))]
#[allow(unused_extern_crates)]
extern crate alloc as std;

#[cfg(any(feature = "std", test))]
#[allow(unused_extern_crates)]
extern crate std;

// Must precede any use of `cfg_heap!`.
#[macro_use]
mod macros;

#[cfg(any(feature = "alloc", feature = "std"))]
#[allow(dead_code)]
pub(crate) mod block;

#[cfg(any(feature = "alloc", feature = "std"))]
#[allow(dead_code)]
pub(crate) mod ring;

cfg_heap! {
  pub use block::Reserved;
}

/// Cross-cutting error building blocks and RFC 9000 §20.1 transport error codes.
pub mod error;
pub use error::{BufferTooSmallDetail, NoMemory, TransportError, TruncatedDetail};

/// Monotonic driver-provided timestamps for QUIC recovery and timers.
pub mod time;
pub use time::Time;

/// Resource limits and congestion-control selection.
pub mod limits;
pub use limits::{CongestionAlgorithm, DEFAULT_MAX_ITEMS, DEFAULT_MAX_PACKETS_IN_FLIGHT, Limits};

#[allow(dead_code)]
pub(crate) mod received;

#[cfg(any(feature = "alloc", feature = "std"))]
#[allow(dead_code)]
pub(crate) mod recovery;

/// QUIC variable-length integer codec (RFC 9000 §16).
pub mod varint;

/// Inline QUIC v1 connection identifiers (up to 20 octets, RFC 9000 §17.2).
pub mod cid;
pub use cid::{CidTooLong, ConnectionId, MAX_CID_LEN};

/// Packet number truncation and recovery (RFC 9000 §17.1, Appendix A.2 and A.3).
pub mod packet_number;
pub use packet_number::{
  EncodedPacketNumber, MAX_PACKET_NUMBER, PacketNumberError, PacketNumberLen,
};

/// Two-step QUIC packet header codec and coalesced datagram iterator
/// (RFC 9000 §12.2 and §17, RFC 8999 §5–§6).
pub mod packet;
pub use packet::{
  DatagramIter, HP_SAMPLE_LEN, HP_SAMPLE_OFFSET, InitialHeader, LongHeader, LongHeaderKind,
  PacketError, PacketType, ProtectedInitial, ProtectedLong, ProtectedPacket, ProtectedShort,
  RETRY_INTEGRITY_TAG_LEN, RetryHeader, RetryPacket, ShortHeader, SupportedVersions,
  UnknownVersionPacket, UnprotectedHeader, VERSION_1, VERSION_NEGOTIATION,
  VersionNegotiationHeader, VersionNegotiationPacket, WrittenHeader,
};

/// QUIC frame codec, payload iterator, and frame classification
/// (RFC 9000 §9.1, §12.4, §13.2, §19; RFC 9221 §4–§5).
pub mod frame;
pub use frame::{
  AckFrame, AckRange, AckRanges, ConnectionCloseFrame, CryptoFrame, DataBlockedFrame,
  DatagramFrame, EcnCounts, Frame, FrameError, FrameIter, MAX_STREAMS_LIMIT, MaxDataFrame,
  MaxStreamDataFrame, MaxStreamsFrame, NewConnectionIdFrame, NewTokenFrame, PathChallengeFrame,
  PathResponseFrame, ResetStreamFrame, RetireConnectionIdFrame, StopSendingFrame,
  StreamDataBlockedFrame, StreamDir, StreamFrame, StreamsBlockedFrame,
};

/// QUIC transport parameters codec (RFC 9000 §7.4, §18; RFC 9221 §3).
pub mod transport_params;
pub use transport_params::{
  DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_ACTIVE_CONNECTION_ID_LIMIT, DEFAULT_MAX_ACK_DELAY,
  DEFAULT_MAX_UDP_PAYLOAD_SIZE, EndpointRole, MAX_ACK_DELAY_EXPONENT, MAX_MAX_ACK_DELAY,
  MIN_ACTIVE_CONNECTION_ID_LIMIT, MIN_MAX_UDP_PAYLOAD_SIZE, PreferredAddress, TransportParameters,
  TransportParamsError,
};

/// Link-time `no_panic` forwarders for `tests/no_panic.rs`. Gated behind
/// `test-no-panic`, doc-hidden, and exempt from semver.
#[cfg(feature = "test-no-panic")]
#[doc(hidden)]
pub mod no_panic_internals;

/// Fuzz harness hooks for `quic-proto/fuzz`. Gated behind `cfg(fuzzing)`,
/// doc-hidden, and exempt from semver.
#[cfg(all(fuzzing, any(feature = "alloc", feature = "std")))]
#[doc(hidden)]
#[path = "fuzz_hooks.rs"]
pub mod __fuzz;

/// Internal benchmark hooks for workspace Callgrind measurements. Doc-hidden
/// and exempt from semver.
#[cfg(any(feature = "alloc", feature = "std"))]
#[doc(hidden)]
#[path = "bench_hooks.rs"]
pub mod __bench;
