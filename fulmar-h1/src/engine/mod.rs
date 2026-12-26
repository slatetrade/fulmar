//! Sans-I/O HTTP/1.1 connection engines.
//!
//! No sockets, no timers, no locks, and no heap allocation. The caller feeds
//! received bytes and the current [`std::time::Instant`], and the engine reports
//! parsed events, outbound framing, active deadlines, and failure retry classes.

mod client;
pub(crate) mod clock;
mod server;
mod shared;

pub use client::{ClientConnection, ClientEvent, RequestStart, ResponseView};
pub use h1_proto::{HeadView, PayloadFraming, Target, TunnelWithRefused as UpgradeRefused};
pub use server::{Close, InputFor, RequestView, ResponseStart, ServerConnection, ServerEvent};
pub use shared::{Fault, FieldList, OutError, Step, TrailerLine};

#[cfg(test)]
mod server_tests;
#[cfg(test)]
mod tests;
