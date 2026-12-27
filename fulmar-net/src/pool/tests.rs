//! Unit tests for the async client pool.

#[cfg(fulmar_loom)]
mod loom;

#[cfg(all(feature = "smol", not(fulmar_loom)))]
mod smol;

#[cfg(all(feature = "tokio", not(fulmar_loom)))]
mod suite;
