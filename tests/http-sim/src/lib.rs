//! Seeded in-memory network simulator and scripted HTTP/1.1 peer for tests.
//!
//! Runs over `tokio`'s paused clock so delays, stalls, buffer backpressure, cuts,
//! closes, and resets execute deterministically from a `u64` seed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "h2")]
pub mod h2;
mod link;
mod script;
#[cfg(test)]
mod tests;

pub use link::{End, Plan, Side, Trace, link};
pub use script::Script;
