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
// `no_std + alloc`, and `no-atomic` (a no-`std` heap) tiers. `OwnedHead`'s
// boxed block is the consumer, and `cfg_heap!` compiles it on every tier this
// alias exists on, so no tier leaves the alias unused; every other path encodes
// into a caller-supplied slice.
#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

// Must precede any module that uses `cfg_heap!`.
#[macro_use]
mod macros;

/// The inbound body: the RFC 9112 §6.3 framing decision turned into an
/// incremental, zero-copy stream of body items.
pub mod body;
/// The connection state machine: the compile-time role/mode type-state, the
/// General-mode inbound FSM that turns fed transport bytes into borrowed items
/// — the RFC 9110 §7.8 switch a permitted client's own offer brings back
/// included — and its send side, and the Tunnel-mode handshake that builds such
/// a switch from scratch. Either mode hands the byte stream over.
pub mod connection;
/// Grammar-violation detail, advisory response status, and the error split.
pub mod error;
/// The driver vocabulary: the identity that correlates a keep-alive
/// connection's messages, the borrowed inbound items a connection hands out,
/// and the owned notices it queues.
pub mod event;
/// RFC 9110 field grammar, re-exported from [`http_semantics`].
///
/// The items live in `http-semantics` because their rules are RFC 9110's and
/// every HTTP version inherits them; this crate re-exports them because its own
/// documentation and README reference `grammar::` throughout and its public
/// story is a complete HTTP/1.1 core. **`http-semantics` is where the
/// documentation and the RFC citations for these items live** — a change to
/// what any of them means is made there, and this path follows it.
pub use http_semantics::grammar;
/// The message head: the RFC 9112 §3 request-line, the §4 status-line, the
/// bounded scanner over the field lines that follow, and the lazy view of a
/// scanned head.
pub mod head;
/// RFC 9110 media types and `Accept` ranges, re-exported from
/// [`http_semantics`]. See [`grammar`] for why this is a re-export and where
/// the documentation for these items lives.
pub use http_semantics::media;
/// RFC 9110 §9.2's method properties, whether a method is safe and whether it
/// is idempotent, re-exported from [`http_semantics`]. See [`grammar`] for why
/// this is a re-export and where the documentation for these items lives.
pub use http_semantics::method;
/// RFC 9110 §12.5's other four negotiation fields, `Accept-Charset`,
/// `Accept-Encoding`, `Accept-Language` and `Vary`, re-exported from
/// [`http_semantics`]. See [`grammar`] for why this is a re-export and where
/// the documentation for these items lives.
pub use http_semantics::negotiation;
/// Role-aware semantics over a scanned head: the RFC 9112 §3.2 `Host` and
/// target rules, the §6.3 body-framing decision, and the connection directives
/// a head carries.
pub mod validate;
pub use body::{
  ChunkSlice, LastChunk, ParsedChunk, ParsedChunkSize, ParsedChunkTrailers, parse_chunk,
  parse_chunk_data_end, parse_chunk_size, parse_chunk_trailers_into,
};
pub use connection::{
  BodyPlan, BodyProgress, Client, ClientTunnelOutcome, Connection, General, HeadBinding, Limits,
  Mode, NO_TRAILERS, PayloadFraming, Role, Server, ServerTunnelRequest, TransitionRefused,
  Transport, Tunnel, TunnelWithRefused,
};
pub use error::{Error, H1Error, MalformedDetail, Refusal, SuggestedStatus};
pub use event::{Event, ExchangeId, Item, Items, StartLine};
// `RequestLine`, `StatusLine` and `Version` join the root list with the tunnel
// outcomes that carry them: `ServerTunnelRequest` hands a consumer the parsed
// request-line and `ClientTunnelOutcome::Refused` the parsed status-line, so the
// types those variants are made of have to be nameable where the variants are.
// The start-line CODECS stay crate-private, since a consumer is handed what
// they produced rather than the job of running them. `TargetUri` and
// `target_uri` sit beside `Target`, since they are the RFC 9112 §3.3 rule over
// it that a server routes with.
pub use head::{
  FieldsIter, HeadView, HeaderField, HeaderSlots, Headers, MAX_HEAD_BYTES, MAX_HEADERS,
  ParseOptions, ParsedHeaders, ParsedRequestHead, ParsedResponseHead, RequestLine, ResponseContext,
  StatusLine, Target, TargetUri, Version, parse_request_head_into, parse_response_head_into,
  target_uri,
};
cfg_heap! {
  pub use head::OwnedHead;
}
pub use media::{
  MAX_TRACKED_PARAMS, MediaError, MediaRange, MediaType, Weight, accept, media_type, weight_for,
  weight_for_with,
};
pub use validate::BodyFraming;

/// Leaf-path forwarders for the `no-panic` link-time test. Gated behind
/// `test-no-panic`, doc-hidden, and exempt from semver.
// The module name carries the leading-underscore marker `h3-proto` uses for
// this same module; the FILE is named without it, so the path is spelled out.
#[cfg(feature = "test-no-panic")]
#[doc(hidden)]
#[path = "no_panic_internals.rs"]
pub mod __no_panic_internals;

/// Reader forwarders for the workspace's `transfer-coding` differential. Gated
/// behind `differential`, doc-hidden, and exempt from semver.
// The module name carries the same leading-underscore marker the forwarders
// above do, and the FILE is named without it, so the path is spelled out.
#[cfg(feature = "differential")]
#[doc(hidden)]
#[path = "differential.rs"]
pub mod __differential;

/// The index-first head reader, which nothing here calls yet. Gated behind
/// `index`, doc-hidden, and exempt from semver.
// As above: the marker is in the module's name and not in the file's.
#[cfg(feature = "index")]
#[doc(hidden)]
#[path = "index_door.rs"]
pub mod __index;

/// Reference scanner oracle forwarders for coverage-guided fuzz targets.
#[cfg(fuzzing)]
#[doc(hidden)]
#[path = "fuzz_oracle.rs"]
pub mod __fuzz_oracle;

// Test-only: the fixed-buffer formatter the `Debug` redaction tests share. It
// allocates nothing, so those tests run on the bare `no_std` tier as well.
#[cfg(test)]
mod debug_probe;
