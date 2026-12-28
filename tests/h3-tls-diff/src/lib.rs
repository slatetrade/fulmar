//! The TLS of fulmar-h3 against quinn-proto's own adapter.
//!
//! Two bare endpoints of quinn-proto talk to each other in memory. Each of them runs one
//! of the two, with configurations that mean the same.

pub mod link;
pub mod setup;
pub mod watch;

/// What one side runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls {
  /// quinn-proto's adapter, over rustls 0.23.
  Quinn,
  /// That of fulmar-h3, over rustls 0.24.
  Fulmar,
}

/// Who does the cryptography, on both sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
  Ring,
  AwsLcRs,
}
