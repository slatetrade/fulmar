//! Async HTTP/2 client connection handle, owner driver, and pool
//! [`Protocol`](fulmar_net::Protocol) over [`fulmar_net::NetStream`].

mod body;
mod client;
mod credit;
mod owner;
mod pooled;
mod ports;

#[cfg(test)]
mod tests;

pub use client::{ClientConnection, ClientDriver};
pub use pooled::{H2, Never, tcp_options};
