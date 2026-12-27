//! Seeded in-memory network simulator and standalone HTTP/1.1 peers for tests.
//!
//! Runs over `tokio`'s paused clock so delays, stalls, buffer backpressure, cuts,
//! closes, and resets execute deterministically from a `u64` seed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod caller;
#[cfg(feature = "h2")]
pub mod h2;
mod link;
mod script;
#[cfg(test)]
mod tests;

pub use caller::{Answer, Caller, Ending};
pub use link::{End, Plan, Side, Trace, link};
pub use script::Script;
