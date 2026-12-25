//! Async HTTP/2 client and server connection drivers and pool
//! [`Protocol`](fulmar_net::Protocol) over [`fulmar_net::NetStream`].

mod body;
mod client;
mod credit;
mod owner;
mod pooled;
mod ports;
mod server;

#[cfg(test)]
mod tests;

pub use client::{ClientConnection, ClientDriver};
pub use pooled::{H2, Never, tcp_options};
pub use server::{BodyWriter, Exchange, Responder, ServerConnection};
