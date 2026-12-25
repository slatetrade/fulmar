//! Caller-driven async HTTP/1.1 client and server drivers over [`fulmar_net::NetStream`].

mod client;
mod conn;
pub(crate) mod output;
mod server;
mod sync;

pub use client::{ClientConnection, ClientOptions, Switch, Upgraded};
pub use conn::H1Connection;
pub use server::{BodyWriter, Exchange, Responder, ServerConnection, ServerOptions, UpgradeError};
