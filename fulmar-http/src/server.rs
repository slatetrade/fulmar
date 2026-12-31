//! Unified HTTP server connection types and [`serve`](crate::serve) helper.
//!
//! One set of server types covers every HTTP version so applications accept sockets, pull
//! [`Exchange`]s, and answer them without branching on the negotiated protocol.

mod connection;
mod options;
mod serve;
mod signal;

#[cfg(all(test, feature = "tokio", feature = "h2"))]
mod h2_tests;
#[cfg(all(test, feature = "tokio"))]
mod tests;

pub use connection::{BodyWriter, Exchange, Responder, ServerConnection, UpgradeError, Upgraded};
pub use options::{ServeOptions, ServerOptions};
pub use serve::serve;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
pub use serve::serve_with_http3;
#[cfg(all(test, feature = "tokio", feature = "h2"))]
pub(crate) use serve::{AcceptSource, Incoming, serve_with};
