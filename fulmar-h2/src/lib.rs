#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]

/// Sans-I/O HTTP/2 protocol core re-exported from [`h2_proto`].
pub use h2_proto as proto;

/// The version of this crate, as `Cargo.toml` declares it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reexports_h2_proto() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(proto::CLIENT_CONNECTION_PREFACE.len(), 24);
    fulmar_trace::debug!("fulmar-h2 scaffold");
  }
}
