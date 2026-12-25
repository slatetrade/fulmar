//! Caller-driven async HTTP/1.1 client driver over [`fulmar_net::NetStream`].

mod client;
mod conn;
pub(crate) mod output;

pub use client::{ClientConnection, ClientOptions, Switch, Upgraded};
pub use conn::H1Connection;
