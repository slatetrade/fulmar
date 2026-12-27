#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]

/// Sans-I/O protocol cores (`no_std`-capable).
#[cfg(any(
  feature = "http-semantics",
  feature = "h1-proto",
  feature = "h2-proto",
  feature = "h3-proto",
  feature = "formdata",
  feature = "jsonrpc-proto",
  feature = "uri",
  feature = "websocket",
))]
#[cfg_attr(
  docsrs,
  doc(cfg(any(
    feature = "http-semantics",
    feature = "h1-proto",
    feature = "h2-proto",
    feature = "h3-proto",
    feature = "formdata",
    feature = "jsonrpc-proto",
    feature = "uri",
    feature = "websocket",
  )))
)]
pub mod proto {
  /// Version-independent HTTP semantics (RFC 9110): field grammar, media types,
  /// content negotiation, dates, `Retry-After`, RFC 9110 §9.2's safe and
  /// idempotent method properties, validators, conditional/range requests,
  /// authentication fields, and status codes.
  #[cfg(feature = "http-semantics")]
  #[cfg_attr(docsrs, doc(cfg(feature = "http-semantics")))]
  pub use http_semantics;

  /// Sans-I/O HTTP/1.1 connection state machine (RFC 9110 / RFC 9112), with the
  /// request-target's parts and RFC 9112 §3.3's target URI.
  #[cfg(feature = "h1-proto")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h1-proto")))]
  pub use h1_proto as h1;

  /// Sans-I/O HTTP/2 connection state machine (RFC 9113 / RFC 7541 / RFC 8441).
  #[cfg(feature = "h2-proto")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h2-proto")))]
  pub use h2_proto as h2;

  /// Sans-I/O HTTP/3 Extended-CONNECT tunnel and request/response core
  /// (RFC 9114 / RFC 9204 / RFC 9220).
  #[cfg(feature = "h3-proto")]
  #[cfg_attr(docsrs, doc(cfg(feature = "h3-proto")))]
  pub use h3_proto as h3;

  /// Sans-I/O `multipart/form-data` reader (RFC 7578): an incremental event
  /// stream over `http-semantics`'s RFC 2046 framer, under caller-set limits.
  #[cfg(feature = "formdata")]
  #[cfg_attr(docsrs, doc(cfg(feature = "formdata")))]
  pub use formdata_proto as formdata;

  /// Sans-I/O JSON-RPC 2.0 wire layer: frame classifier, encoders, HTTP
  /// helpers, and batch correlation.
  #[cfg(feature = "jsonrpc-proto")]
  #[cfg_attr(docsrs, doc(cfg(feature = "jsonrpc-proto")))]
  pub use jsonrpc_proto as jsonrpc;

  /// Sans-I/O RFC 3986 URI parsing, HTTP(S)/WS(S) endpoints, and strict
  /// percent-encoding.
  #[cfg(feature = "uri")]
  #[cfg_attr(docsrs, doc(cfg(feature = "uri")))]
  pub use uri_proto as uri;

  /// Sans-I/O WebSocket protocol state machines
  /// (RFC 6455 / RFC 7692 / RFC 8441 / RFC 9220).
  #[cfg(feature = "websocket")]
  #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
  pub use websocket_proto as websocket;
}

/// Zero-cost tracing shim (`tracing` when the `tracing` feature is enabled,
/// type-checked no-ops otherwise).
#[cfg(feature = "trace")]
#[cfg_attr(docsrs, doc(cfg(feature = "trace")))]
pub use fulmar_trace as trace;

/// From a URI to a byte stream: name lookup, Happy Eyeballs, TCP options,
/// and the connection-pool traits.
#[cfg(feature = "net")]
#[cfg_attr(docsrs, doc(cfg(feature = "net")))]
pub use fulmar_net as net;

/// Pooled async HTTP client built over `fulmar-net` and `fulmar-h1`.
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub use fulmar_http as http;

/// Async HTTP/1.1 driver built over [`h1_proto`].
#[cfg(feature = "h1")]
#[cfg_attr(docsrs, doc(cfg(feature = "h1")))]
pub use fulmar_h1 as h1;

/// Async HTTP/2 and RFC 8441 Extended-CONNECT driver built over [`h2_proto`].
#[cfg(feature = "h2")]
#[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
pub use fulmar_h2 as h2;

/// Async HTTP/3 and RFC 9220 Extended-CONNECT driver built over [`h3_proto`].
#[cfg(feature = "h3")]
#[cfg_attr(docsrs, doc(cfg(feature = "h3")))]
pub use fulmar_h3 as h3;

/// Runtime-agnostic async WebSocket driver (`tokio` / `smol` via `agnostic-net`);
/// select the runtime with the `tokio` or `smol` feature.
#[cfg(feature = "reactor")]
#[cfg_attr(docsrs, doc(cfg(feature = "reactor")))]
pub mod reactor {
  pub use fulmar_reactor::*;
}

/// Completion-I/O (`compio`, thread-per-core) async WebSocket driver.
#[cfg(feature = "compio")]
#[cfg_attr(docsrs, doc(cfg(feature = "compio")))]
pub mod compio {
  pub use fulmar_compio::*;
}

#[cfg(test)]
mod tests {
  #[cfg(feature = "http-semantics")]
  #[test]
  fn reexports_http_semantics() {
    assert_eq!(crate::proto::http_semantics::status::Status::Ok.code(), 200);
    let stack = crate::proto::http_semantics::coding::parse_content_encoding(
      [b"gzip".as_slice()],
      crate::proto::http_semantics::coding::DEFAULT_MAX_CODING_STACK,
    )
    .expect("valid Content-Encoding");
    assert_eq!(
      stack.decode_order(),
      &[crate::proto::http_semantics::coding::Coding::Gzip]
    );
  }

  #[cfg(all(feature = "http-semantics", feature = "decompress"))]
  #[test]
  fn reexports_http_semantics_decompress() {
    use crate::proto::http_semantics::coding::{
      Coding, DecompressLimits, Decompressor, StepStatus, WINDOW_SIZE,
    };

    let mut window = [0u8; WINDOW_SIZE];
    let mut decomp =
      Decompressor::with_window(Coding::Identity, &mut window, DecompressLimits::new());
    let mut out = [0u8; 16];
    let step = decomp.feed(b"fulmar", &mut out).expect("feed");
    assert_eq!(&out[..step.written()], b"fulmar");
    assert_eq!(
      decomp.finish(&mut out).expect("finish").status(),
      StepStatus::Done
    );
  }

  #[cfg(feature = "h1-proto")]
  #[test]
  fn reexports_h1_proto() {
    let _conn: crate::proto::h1::Connection<crate::proto::h1::Client, crate::proto::h1::General> =
      crate::proto::h1::Connection::new();
  }

  #[cfg(feature = "h2-proto")]
  #[test]
  fn reexports_h2_proto() {
    assert_eq!(crate::proto::h2::CLIENT_CONNECTION_PREFACE.len(), 24);
  }

  #[cfg(feature = "h3-proto")]
  #[test]
  fn reexports_h3_proto() {
    assert_eq!(crate::proto::h3::varint::len_of(0), 1);
  }

  #[cfg(feature = "formdata")]
  #[test]
  fn reexports_formdata() {
    assert_eq!(crate::proto::formdata::Limits::new().max_parts(), 256);
  }

  #[cfg(feature = "jsonrpc-proto")]
  #[test]
  fn reexports_jsonrpc() {
    assert_eq!(
      crate::proto::jsonrpc::ErrorCode::METHOD_NOT_FOUND.get(),
      -32601
    );
  }

  #[cfg(feature = "uri")]
  #[test]
  fn reexports_uri() {
    let parsed = crate::proto::uri::Uri::parse("https://example.com/p").expect("valid URI");
    assert_eq!(parsed.scheme(), "https");
  }

  #[cfg(feature = "websocket")]
  #[test]
  fn reexports_websocket() {
    assert_eq!(
      crate::proto::websocket::frame::CloseCode::Normal.as_u16(),
      1000
    );
  }

  #[cfg(feature = "trace")]
  #[test]
  fn reexports_trace() {
    crate::trace::debug!("fulmar umbrella trace re-export");
  }

  #[cfg(feature = "net")]
  #[test]
  fn reexports_net() {
    let _opts = crate::net::DialOptions::new();
    let _watch = crate::net::Watch::new();
  }

  #[cfg(feature = "http")]
  #[test]
  fn reexports_http() {
    let _opts = crate::http::ClientOptions::new();
  }

  #[cfg(feature = "h1")]
  #[test]
  fn reexports_h1_driver() {
    assert_eq!(crate::h1::VERSION, env!("CARGO_PKG_VERSION"));
  }

  #[cfg(feature = "h2")]
  #[test]
  fn reexports_h2_driver() {
    assert_eq!(crate::h2::VERSION, env!("CARGO_PKG_VERSION"));
  }

  #[cfg(feature = "h3")]
  #[test]
  fn reexports_h3_driver() {
    assert_eq!(crate::h3::VERSION, env!("CARGO_PKG_VERSION"));
  }

  #[cfg(feature = "reactor")]
  #[test]
  fn reexports_reactor() {
    let _opts = crate::reactor::ClientOptions::new();
    let _: Option<crate::reactor::OwnedHead> = None;
    let _: Option<crate::reactor::HeadView<'_>> = None;
  }

  #[cfg(feature = "compio")]
  #[test]
  fn reexports_compio() {
    let _opts = crate::compio::ClientOptions::new();
    let _: Option<crate::compio::OwnedHead> = None;
    let _: Option<crate::compio::HeadView<'_>> = None;
  }
}
