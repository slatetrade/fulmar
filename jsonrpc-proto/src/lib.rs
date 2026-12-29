#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]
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
    clippy::integer_division,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

/// The `serde` this crate is built against. Params and outputs implement its
/// traits, and re-exporting it keeps a caller on the same version.
pub use serde;

#[cfg(all(not(feature = "std"), feature = "alloc"))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

#[macro_use]
mod macros;

cfg_alloc! {
  mod batch;
  mod classify;
  mod codec;
  mod encode;
  mod escape;
  mod http;
}
#[cfg(test)]
mod debug_probe;
mod error_code;
mod id;
mod limits;
mod method;
mod raw;
mod status;

cfg_alloc! {
  pub use batch::{
    BatchBuilder, BatchError, BatchReplyError, CallError, Correlated, Correlator, Ticket,
  };
  pub use classify::{ErrorObject, Inbound, Member, Message, Outcome, Refusal, classify};
  pub use codec::{Category, CodecError, DecodeError, EncodeError, JsonCodec, SerdeJson};
  pub use encode::{
    SuccessResponse, begin_success_response, encode_call, encode_error_response,
    encode_notification,
  };
  pub use http::{
    Reply, ResponseError, decode_http_response, decode_notification_reply, decode_response,
  };
}
pub use error_code::{ErrorCode, ErrorCodeKind};
pub use id::{Id, IdAllocator, IdNumber};
pub use limits::Limits;
pub use method::RpcMethod;
cfg_alloc! {
  pub use raw::RawJsonBuf;
}
pub use raw::{RawJson, RawStr};
pub use status::{StatusClass, classify_status};

cfg_alloc! {
  /// Appends `value` while capping exact geometric growth at `max` so
  /// non-power-of-two batch limits do not double past `max`.
  ///
  /// Precondition: callers must ensure `vec.len() < max`; calling at
  /// `vec.len() == max` falls through to ordinary `Vec::push` doubling.
  pub(crate) fn push_bounded<T>(vec: &mut std::vec::Vec<T>, value: T, max: usize) {
    if vec.len() == vec.capacity() {
      let remaining = max.saturating_sub(vec.len());
      if remaining > 0 {
        vec.reserve_exact(vec.len().max(1).min(remaining));
      }
    }
    vec.push(value);
  }
}
