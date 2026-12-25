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
