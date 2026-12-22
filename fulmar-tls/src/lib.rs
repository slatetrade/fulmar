#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]

// The crate has no heap code yet, so nothing names the alias.
#[cfg(all(not(feature = "std"), feature = "alloc"))]
#[allow(unused_extern_crates)]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

/// rustls 0.24, at the version this crate pins.
#[cfg(feature = "rustls")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
pub use rustls;

/// The `aws-lc-rs` crypto provider for [`rustls`].
#[cfg(feature = "tls-aws-lc-rs")]
#[cfg_attr(docsrs, doc(cfg(feature = "tls-aws-lc-rs")))]
pub use rustls_aws_lc_rs;

/// The `ring` crypto provider for [`rustls`].
#[cfg(feature = "tls-ring")]
#[cfg_attr(docsrs, doc(cfg(feature = "tls-ring")))]
pub use rustls_ring;
