//! Blocking HTTP/1.1 client driver over [`fulmar_net::blocking::NetStream`], with no async
//! runtime.

mod body;
mod conn;

pub use body::{BodyReader, SendBody};
pub use conn::H1Connection;

/// Internal body-stream hook for wrapping a [`BodyReader`] with streaming decompression in
/// `fulmar-http`.
#[doc(hidden)]
pub mod __private {
  pub use super::body::BodyStream;
}
