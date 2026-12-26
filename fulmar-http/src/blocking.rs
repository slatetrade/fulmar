//! Blocking HTTP/1.1 client for programs without an async runtime.
//!
//! Uses the same [`ClientOptions`](crate::ClientOptions), wire encoding, error kinds, retry rules,
//! and decompression limits as [`ClientHandle`](crate::ClientHandle), driving one call on the
//! caller's thread with no reactor and no background janitor thread.

mod client;
mod pool;
#[cfg(test)]
mod tests;

pub use client::Client;
pub use fulmar_h1::blocking::{BodyReader, SendBody};
