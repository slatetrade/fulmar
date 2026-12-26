//! Caller-driven async HTTP/1.1 client driver over [`fulmar_net::NetStream`].

mod client;
mod conn;

pub use client::{ClientConnection, Switch, Upgraded};
pub use conn::H1Connection;
