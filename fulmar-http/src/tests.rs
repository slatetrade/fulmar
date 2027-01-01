//! Unit tests for `fulmar-http` (pure retry/options/redaction suites plus `http-sim` wire tests).

#[cfg(all(feature = "tokio", feature = "decompress"))]
mod decode;
#[cfg(all(feature = "tokio", feature = "h2"))]
mod h2_sim;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
mod known;
#[cfg(all(
  feature = "tokio",
  feature = "h3",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
mod race;
mod redirect;
mod retry;
#[cfg(feature = "tokio")]
mod sim;
