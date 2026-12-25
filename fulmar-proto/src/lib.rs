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

#[macro_use]
mod macros;

mod body;
pub mod buf;
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
mod convert;
pub mod date;
mod error;
mod fields;
mod head;
mod info;
mod limits;
mod memory;
mod message;
mod method;
pub mod mux;
mod origin;
pub mod pool;
mod status;
mod sync;
#[cfg(test)]
mod testing;
mod timeouts;
mod version;

pub use body::{
  Body, BodyLength, BodyParts, BodyReceiver, BodySender, BodySource, DirectRead, RequestBody,
  ResponseBody,
};
pub use error::{
  Closed, Error, ErrorKind, InputEnd, InvalidField, InvalidFieldKind, InvalidRequest,
  InvalidRequestKind, Limit, OptionsError, Phase, Repeated, RetryClass, SendError,
};
pub use fields::{Field, Fields};
pub use head::{HeadBuilder, RequestHead, ResponseHead};
pub use info::{ConnectInfo, TlsInfo, TlsVersion};
pub use limits::Limits;
pub use message::{Request, RequestOptions, Response, Wait};
pub use method::Method;
pub use origin::Origin;
pub use status::StatusCode;
pub use timeouts::Timeouts;
pub use version::{Scheme, Version};

/// Bytes with many owners: a clone and a slice are other views of the same memory, and copy nothing.
///
/// It is as large as four machine words. The bytes never lie in it, so they stay where they are while
/// it moves. A `Vec<u8>` becomes one through `From`, and a `&'static [u8]` through `try_from_static`,
/// and neither is copied.
///
/// `A` is where the memory comes from. It lies beside the bytes and not in the handle, so that
/// every handle is of the same size. A [`Body`] holds bytes of the global heap.
// The crate names this type as `crate::Bytes` alone, so it is chosen here and nowhere else.
pub type Bytes<A = std::alloc::Global> = packvec::BytesN<0, A>;

// A driver gives the address of the bytes to the kernel, and moves the handle meanwhile.
const _: () = assert!(<Bytes>::INLINE_CAPACITY == 0);

#[cfg(test)]
mod tests;
