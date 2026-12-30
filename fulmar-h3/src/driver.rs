//! Async HTTP/3 driver: UDP socket abstraction, per-connection owner loop, and client handles.

pub(crate) mod body;
pub(crate) mod client;
pub(crate) mod owner;
pub(crate) mod pooled;
pub(crate) mod ports;
pub(crate) mod socket;
pub(crate) mod udp;

pub use client::{ClientConnection, ClientDriver, Connecting};
pub use pooled::{Dialing, H3, Never};
pub use udp::Udp;

#[cfg(test)]
mod tests;
