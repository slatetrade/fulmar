//! The choice between the two crypto providers.

use rustls::crypto::CryptoProvider;
use std::sync::Arc;

/// The crypto provider of every configuration that this crate builds.
///
/// It is aws-lc-rs with the feature `tls-aws-lc-rs`, so both provider features
/// together choose it, and ring otherwise. rustls 0.24 has no default for the
/// process, so nothing that an application installs changes the answer.
pub fn default_provider() -> Arc<CryptoProvider> {
  #[cfg(feature = "tls-aws-lc-rs")]
  let provider = rustls_aws_lc_rs::DEFAULT_PROVIDER;
  #[cfg(not(feature = "tls-aws-lc-rs"))]
  let provider = rustls_ring::DEFAULT_PROVIDER;
  Arc::new(provider)
}
