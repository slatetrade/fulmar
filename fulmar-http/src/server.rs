//! Unified HTTP server connection types and [`serve`](crate::serve) helper.
//!
//! One set of server types covers every HTTP version so applications accept sockets, pull
//! [`Exchange`]s, and answer them without branching on the negotiated protocol.

mod connection;
mod options;
mod serve;
mod signal;

#[cfg(all(test, feature = "tokio"))]
mod tests;

pub use connection::{BodyWriter, Exchange, Responder, ServerConnection, UpgradeError, Upgraded};
pub use options::{ServeOptions, ServerOptions};
pub use serve::serve;
