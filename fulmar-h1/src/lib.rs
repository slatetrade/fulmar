#![doc = include_str!("../README.md")]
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
/// Sans-I/O HTTP/1.1 connection engines without sockets, clocks, locks, or allocation.
pub mod engine;

#[cfg(feature = "net")]
#[cfg_attr(docsrs, doc(cfg(feature = "net")))]
pub use agnostic_net::Net;
#[cfg(feature = "net")]
#[cfg_attr(docsrs, doc(cfg(feature = "net")))]
pub use driver::{
  BodyWriter, ClientConnection, ClientOptions, Exchange, H1Connection, Responder, ServerConnection,
  ServerOptions, Switch, UpgradeError, Upgraded,
};
#[cfg(feature = "net")]
#[cfg_attr(docsrs, doc(cfg(feature = "net")))]
pub use fulmar_net::{Duplex, Exclusive, NetStream, Parking};
#[cfg(feature = "net")]
#[cfg_attr(docsrs, doc(cfg(feature = "net")))]
pub use fulmar_proto::{
  ConnectInfo, Error, ErrorKind, Limits, Request, Response, ResponseHead, SendError, Timeouts,
};
/// Sans-I/O HTTP/1.1 protocol state machine re-exported from [`h1_proto`].
pub use h1_proto as proto;

/// The version of this crate, as `Cargo.toml` declares it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reexports_h1_proto() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    let _conn: proto::Connection<proto::Client, proto::General> = proto::Connection::new();
    fulmar_trace::debug!("fulmar-h1 scaffold");
  }
}
