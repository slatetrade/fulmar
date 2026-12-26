#![doc = include_str!("../README.md")]
//!
//! ## For a gRPC layer
//!
//! `fulmar-h2` carries no gRPC codec, service trait, or status type. A gRPC layer sits directly on
//! top of the public API of `fulmar-h2`, `fulmar-net`, and `fulmar-proto`, adding five-octet
//! message framing, `content-type: application/grpc`, `te: trailers`, percent-encoded
//! `grpc-message`, and Base64 `-bin` metadata.
//!
//! | What gRPC needs | Public API calls |
//! |---|---|
//! | Status in trailers | Drain the response body with `Body::data` or `Body::read` until EOF, then take `Body::trailers` (`Body::collect` discards trailers) |
//! | **Trailers-Only: status without a message** | **The status can be in the response head (`Response::fields` / `ResponseHead::fields`) with an empty body and `Body::trailers` returning `None`; always check trailers first and fall back to the head.** A server sends Trailers-Only with `Response::new(StatusCode::OK)` carrying `grpc-status` in its fields and `Body::empty()`, answered via `Responder::respond` or `ServerConnection::respond` |
//! | Unary answer (head, message, trailers) | `Body::full_with_trailers(framed_message, trailers)` passed to `Responder::respond` or on-task `ServerConnection::respond`: one write, and up to 16 KiB arrives inline on the client without an inbound cell |
//! | Bidirectional streaming | Client: `Body::channel` with `Request::with_body` and `ClientConnection::send_request` polled concurrently with `BodySender::send` (`send_request` sends nothing before its first poll). Server: `Responder::start(head, BodyLength::Unknown)` returning a `BodyWriter` (`BodyWriter::send`, `BodyWriter::finish`) while reading `Request::into_body` |
//! | Half-close ("EOS" without data) | `BodySender::finish(None)` emits an empty `DATA` frame with `END_STREAM` once queued bytes drain |
//! | Server ending a call early | Drop the unread request `Body` and answer with `Responder::respond` or `BodyWriter::finish(Some(&trailers))`; `fulmar-h2` sends trailers followed by `RST_STREAM` (`NO_ERROR`), the client's `BodySender::closed` resolves, further `BodySender::send` calls return `Err(Closed)`, and the full response stays readable |
//! | `grpc-timeout` | Client: set the `grpc-timeout` field via `Request::with_field` and match it with `Request::with_total_timeout`. Server: parse `grpc-timeout` from `RequestHead::fields`, race handler work against a timer, and answer explicitly with `grpc-status: 4` (dropping an unanswered `Responder` sends HTTP `500`, and dropping an unfinished `BodyWriter` sends `RST_STREAM` `INTERNAL_ERROR`) |
//! | Cancellation | Client drops its `send_request` future or response `Body` (`RST_STREAM` `CANCEL`). Server observes `Responder::peer_closed`, request `Body` read errors (`ErrorKind::Reset`), and `BodyWriter::send` / `BodyWriter::finish` failures (`ErrorKind::Closed`) |
//! | Peer reset or `GOAWAY` code | `Error::code()` returns the peer's 32-bit HTTP/2 error code (`Reason::code()`) on `RST_STREAM` (`ErrorKind::Reset`) and peer `GOAWAY` refusals (`ErrorKind::Closed`, for example `Reason::EnhanceYourCalm`) |
//! | **Silent calls and slow or pausing readers** | Disable per-call body caps and idle-body limits with `Exchange::set_max_body(None)` and `Exchange::set_limit_for(Wait::Body, None)` (and `Request::with_max_body(None)`, `Request::with_limit_for(Wait::Body, None)`, `Request::with_limit_for(Wait::ResponseHead, None)`). **A peer that reads slowly or pauses also needs `Wait::Write` switched off (`Exchange::set_limit_for(Wait::Write, None)` and `Request::with_limit_for(Wait::Write, None)`), or a stream whose peer window stays shut for 30 s is reset with `CANCEL`** |
//! | Keepalive in both directions | `Options::with_keep_alive(Some(KeepAlive::new(interval).with_timeout(timeout).with_while_idle(on)))` on either role (`while_idle(true)` for `PERMIT_WITHOUT_CALLS`; default client sends no keepalive `PING`s) |
//! | `MAX_CONNECTION_AGE` and grace | `Options::server().with_max_age(Some(age))` (jittered by up to 10 %) and `Timeouts::server().with_drain(Some(grace))` via `Options::with_timeouts`; in-flight calls finish inside `drain` while `ClientPool` dials a fresh connection once `ClientConnection::is_open` turns `false` |
//! | Metadata (repeated names, order, `-bin`) | `Fields::append`, `Request::with_field`, `Response::with_field`, and `Fields::get_all` keep every repeated line in order across heads and trailers; percent-encode leading or trailing ASCII spaces in `grpc-message` as `%20` so field-value whitespace validation accepts them |
//! | Messages larger than any window | With `max_body` unset, read arbitrary chunks via `Body::data` or `Body::read` and reassemble five-octet frames incrementally; flow-control credit advances as chunks are consumed and `stats().unread()` stays bounded by `Options::connection_window` |
//! | Many calls waiting for a stream | Configure `Options::server().with_max_concurrent_streams` and `Options::client().with_max_queued`; queued calls honour `Timeouts::pool_wait` and per-call `Request::with_total_timeout`, failing with `RetryClass::Unprocessed` if they expire before encoding |
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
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
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

#[cfg(feature = "net")]
mod driver;
pub mod engine;
mod options;

#[cfg(feature = "net")]
#[cfg_attr(docsrs, doc(cfg(feature = "net")))]
pub use driver::{
  BodyWriter, ClientConnection, ClientDriver, Exchange, H2, Never, Responder, ServerConnection,
  Switch, Tunnel, UpgradeError, tcp_options,
};
/// Sans-I/O HTTP/2 protocol core re-exported from [`h2_proto`].
pub use h2_proto as proto;
/// An HTTP/2 error code (RFC 9113 §7).
pub use h2_proto::H2Error as Reason;
pub use options::{KeepAlive, Options, Scheduling};

/// The version of this crate, as `Cargo.toml` declares it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reexports_h2_proto() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(proto::CLIENT_CONNECTION_PREFACE.len(), 24);
    fulmar_trace::debug!("fulmar-h2 scaffold");
  }
}
