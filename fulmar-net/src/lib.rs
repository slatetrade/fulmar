#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]
#![cfg_attr(
  not(test),
  deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

mod protocol;
mod stream;
#[cfg(test)]
mod testing;
mod timer;
mod watch;

pub use fulmar_proto::{
  ConnectInfo, Error, ErrorKind, InputEnd, OptionsError, Origin, Timeouts, Version,
};
pub use protocol::{Change, Established, Exclusive, Parking, Protocol, SharedConnection};
pub use stream::{Duplex, NetStream, Progress};
pub use timer::LazyTimer;
pub use watch::Watch;
