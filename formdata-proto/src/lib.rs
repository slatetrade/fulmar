#![doc = include_str!("../README.md")]
//!
//! ## Holding a reader
//!
//! A reader owns its scratch, so an embedder holds it as an ordinary field,
//! beside the rest of its state. A cursor borrows the reader until it is
//! dropped, so each one is dropped, or goes out of scope, before the next call
//! on the reader.
//!
//! On every tier, the scratch can be an array. The default head limit is 2048
//! bytes, longer than this array, so the limit is set to fit it:
//!
//! ```
//! use formdata_proto::{Event, FormData, Limits};
//!
//! // What a server keeps for one upload: the reader, with its scratch inside
//! // it, beside the server's own state.
//! struct Upload {
//!   form: FormData<[u8; 1024]>,
//!   parts: usize,
//!   bytes: usize,
//! }
//!
//! let limits = Limits::new().with_max_part_head_bytes(1024);
//! let form = FormData::from_content_type_with_scratch(
//!   b"multipart/form-data; boundary=B",
//!   [0u8; 1024],
//!   limits,
//! )
//! .unwrap();
//! let mut upload = Upload {
//!   form,
//!   parts: 0,
//!   bytes: 0,
//! };
//!
//! // A form of two parts, arriving in three separate buffers.
//! let pieces: [&[u8]; 3] = [
//!   b"--B\r\nContent-Disposition: form-data; name=\"a\"\r",
//!   b"\n\r\nab\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ncd",
//!   b"\r\n--B--\r\n",
//! ];
//! for piece in pieces {
//!   // The cursor borrows the reader and the piece until it is dropped, at
//!   // the end of each pass.
//!   let mut events = upload.form.feed(piece);
//!   while let Some(event) = events.next() {
//!     match event.unwrap() {
//!       Event::Part(part) => {
//!         assert!(part.name().is_some());
//!         upload.parts += 1;
//!       }
//!       Event::Data(data) => upload.bytes += data.len(),
//!       Event::PartEnd | Event::End => {}
//!     }
//!   }
//! }
//! // The form ended at its close-delimiter line's CRLF, so the end of the body
//! // proves nothing more.
//! assert!(upload.form.finish().next().is_none());
//! assert_eq!((upload.parts, upload.bytes), (2, 4));
//! ```
//!
//! On the heap tiers, it can be a `Box<[u8]>`, here among the other fields of
//! a connection:
//!
//! ```
//! # #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
//! # fn main() {
//! use formdata_proto::{Event, FormData, Limits};
//!
//! // A connection's state, the reader and its boxed scratch among it.
//! struct Connection {
//!   id: u64,
//!   form: FormData<Box<[u8]>>,
//!   fields: usize,
//!   bytes: usize,
//! }
//!
//! // The scratch holds the default head limit.
//! let limits = Limits::new();
//! let scratch = vec![0u8; limits.max_part_head_bytes()].into_boxed_slice();
//! let form =
//!   FormData::from_content_type_with_scratch(b"multipart/form-data; boundary=B", scratch, limits)
//!     .unwrap();
//! let mut connection = Connection {
//!   id: 7,
//!   form,
//!   fields: 0,
//!   bytes: 0,
//! };
//!
//! let pieces: [&[u8]; 3] = [
//!   b"--B\r\nContent-Disposition: form-data; name=\"a\"\r",
//!   b"\n\r\nab\r\n--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ncd",
//!   b"\r\n--B--\r\n",
//! ];
//! for piece in pieces {
//!   let mut events = connection.form.feed(piece);
//!   while let Some(event) = events.next() {
//!     match event.unwrap() {
//!       Event::Part(_) => connection.fields += 1,
//!       Event::Data(data) => connection.bytes += data.len(),
//!       Event::PartEnd | Event::End => {}
//!     }
//!   }
//! }
//! assert!(connection.form.finish().next().is_none());
//! assert_eq!(
//!   (connection.id, connection.fields, connection.bytes),
//!   (7, 2, 4)
//! );
//! # }
//! # #[cfg(not(any(feature = "alloc", feature = "std", feature = "no-atomic")))]
//! # fn main() {}
//! ```
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![cfg_attr(not(feature = "std"), no_std)]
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
    clippy::integer_division,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

// Aliased so heap-gated items can name heap types via `std::` on the `std`,
// `no_std + alloc`, and `no-atomic` (a no-`std` heap) tiers, the spelling
// `http-semantics` and `h1-proto` use for the same reason. The `Cow` that
// `DispositionValue::to_decoded` returns is the consumer, and `cfg_heap!`
// compiles that method on every tier this alias exists on, so no tier leaves
// the alias unused.
#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

mod boundary;
mod disposition;
mod error;
mod head;
mod limits;
mod reader;
mod value;

// Test-only: the fixed-buffer formatter the `Debug` redaction tests share. It
// allocates nothing, so those tests run on the bare `no_std` tier as well.
#[cfg(test)]
mod debug_probe;

pub use boundary::{MAX_BOUNDARY, read_boundary};
pub use error::{DecodeTooLong, FormDataError, PartField};
pub use head::{Part, PartContentType};
pub use limits::Limits;
pub use reader::{Event, Events, Flavour, FormData};
pub use value::{Decoded, DispositionValue, ValueForm};
