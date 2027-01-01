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
    clippy::unimplemented
  )
)]

/// Sans-I/O HTTP/3 protocol core re-exported from [`h3_proto`].
pub use h3_proto as proto;

/// RFC 9218 extensible HTTP priority parameters.
pub use http_semantics::priority::Priority;

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))))]
pub mod engine;

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[doc(hidden)]
pub use engine::{Entry, Place};

#[cfg(all(feature = "net", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
mod driver;

#[cfg(all(feature = "net", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(
    any(feature = "tokio", feature = "smol"),
    any(feature = "tls-ring", feature = "tls-aws-lc-rs")
  )))
)]
pub use driver::{
  BodyWriter, ClientConnection, ClientDriver, Connecting, Dialing, Driver, EndpointHandle,
  Exchange, H3, Never, Responder, ServerConnection, ServerEndpoint, ServerError, Switch, Tunnel,
  Udp, UdpTunnel, UpgradeError, bind_shards,
};

/// HTTP/3 driver bindings for the `tokio` runtime.
///
/// The `tokio` feature requires 64-bit atomics.
#[cfg(all(
  feature = "tokio",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(
    feature = "tokio",
    any(feature = "tls-ring", feature = "tls-aws-lc-rs")
  )))
)]
pub mod tokio {
  pub use crate::driver::udp::TokioUdp;

  /// A connection attempt driven on [`TokioUdp`].
  pub type Connecting = crate::Connecting<TokioUdp>;

  /// A client connection owner driven on [`TokioUdp`].
  pub type ClientDriver = crate::ClientDriver<TokioUdp>;

  /// Pooled HTTP/3 protocol driver on [`TokioUdp`].
  pub type H3 = crate::H3<TokioUdp>;

  /// In-flight HTTP/3 dial driven on [`TokioUdp`].
  pub type Dialing = crate::Dialing<TokioUdp>;

  /// A server driver driven on [`TokioUdp`].
  pub type Driver = crate::Driver<TokioUdp>;
}

/// HTTP/3 driver bindings for the `smol` runtime.
///
/// The `smol` feature requires 64-bit atomics.
#[cfg(all(feature = "smol", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(feature = "smol", any(feature = "tls-ring", feature = "tls-aws-lc-rs"))))
)]
pub mod smol {
  pub use crate::driver::udp::SmolUdp;

  /// A connection attempt driven on [`SmolUdp`].
  pub type Connecting = crate::Connecting<SmolUdp>;

  /// A client connection owner driven on [`SmolUdp`].
  pub type ClientDriver = crate::ClientDriver<SmolUdp>;

  /// Pooled HTTP/3 protocol driver on [`SmolUdp`].
  pub type H3 = crate::H3<SmolUdp>;

  /// In-flight HTTP/3 dial driven on [`SmolUdp`].
  pub type Dialing = crate::Dialing<SmolUdp>;

  /// A server driver driven on [`SmolUdp`].
  pub type Driver = crate::Driver<SmolUdp>;
}

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
mod options;

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))))]
pub use options::{Admission, Admit, Attempt, ClientOptions, Limits, ServerOptions};

#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
mod quic;

#[cfg(all(test, any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
mod testing;

/// The version of this crate, as `Cargo.toml` declares it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The TLS of this crate for bare quinn-proto endpoints. **For tests only:** it is
/// no part of what the API promises, and changes without notice.
#[cfg(all(
  feature = "__test-harness",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]
#[doc(hidden)]
pub mod harness {
  use crate::quic::{
    crypto,
    tls::{self, ClientTls, ServerTls},
  };
  use core::any::Any;
  use fulmar_tls::rustls::{self, pki_types::CertificateDer};
  use std::sync::Arc;

  /// For one connect.
  ///
  /// # Errors
  ///
  /// rustls's, when `config` cannot be used for QUIC.
  pub fn client(
    config: Arc<rustls::ClientConfig>,
  ) -> Result<Arc<dyn crypto::ClientConfig>, rustls::Error> {
    Ok(ClientTls::new(config)?.attempt())
  }

  /// For a server.
  ///
  /// # Errors
  ///
  /// rustls's, when `config` cannot be used for QUIC.
  pub fn server(
    config: Arc<rustls::ServerConfig>,
  ) -> Result<Arc<dyn crypto::ServerConfig>, rustls::Error> {
    Ok(ServerTls::new(config)?)
  }

  /// The protocol and the server name in what `Session::handshake_data` gave.
  pub fn handshake_data(data: Box<dyn Any>) -> Option<(Option<Vec<u8>>, Option<String>)> {
    let data = data.downcast::<tls::HandshakeData>().ok()?;
    let protocol = data.alpn().map(<[u8]>::to_vec);
    Some((protocol, data.server_name().map(str::to_owned)))
  }

  /// The certificates in what `Session::peer_identity` gave.
  pub fn certificates(identity: Box<dyn Any>) -> Option<Vec<CertificateDer<'static>>> {
    let identity = identity.downcast::<tls::PeerCertificates>().ok()?;
    Some(identity.0)
  }

  /// How many packets this process has sent as zeros because their encryption failed.
  pub fn failed_seals() -> u64 {
    tls::failed_seals()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reexports_h3_proto() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(proto::varint::len_of(0), 1);
    fulmar_trace::debug!("fulmar-h3 scaffold");
  }
}
