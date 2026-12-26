//! Unit tests for `fulmar-http` (pure retry/options/redaction suites plus `http-sim` wire tests).

#[cfg(all(feature = "tokio", feature = "decompress"))]
mod decode;
#[cfg(all(feature = "tokio", feature = "h2"))]
mod h2_sim;
mod redirect;
mod retry;
#[cfg(feature = "tokio")]
mod sim;
