//! Async HTTP/3 driver: UDP socket abstraction, socket owner loop, client and server handles.

pub(crate) mod body;
pub(crate) mod client;
pub(crate) mod datagrams;
pub(crate) mod owner;
pub(crate) mod pooled;
pub(crate) mod ports;
pub(crate) mod served;
pub(crate) mod server;
pub(crate) mod socket;
pub(crate) mod tunnel;
pub(crate) mod udp;
pub(crate) mod udp_tunnel;
#[cfg(feature = "websocket")]
mod ws;

pub use client::{ClientConnection, ClientDriver, Connecting};
pub use pooled::{Dialing, H3, Never};
pub use server::{
  BodyWriter, Driver, EndpointHandle, Exchange, Responder, ServerConnection, ServerEndpoint,
  ServerError, UpgradeError,
};
pub use socket::bind_shards;
pub use tunnel::{Switch, Tunnel};
pub use udp::Udp;
pub use udp_tunnel::UdpTunnel;

#[cfg(test)]
mod tests;
