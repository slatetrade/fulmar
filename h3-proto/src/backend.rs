//! Storage-backend alias for outbound DATA payload bytes — the refcounted
//! flavor selected by the `alloc`/`std` (native-atomic) vs `no-atomic`
//! (portable-atomic) tier.
//!
//! - **atomic** (`alloc`/`std`): `bytes::Bytes`, cheap-clone via native atomics.
//! - **no-atomic** (`no-atomic`): `portable_atomic_util::Arc<[u8]>`, cheap-clone
//!   via `portable-atomic` + a `critical-section` impl from the final binary —
//!   for cores without native atomic CAS (Cortex-M0+ / thumbv6m / RP2040).
//!
//! Both crates above are named in plain code rather than linked: each is a
//! dependency only its own tier pulls in, and an intra-doc link to an item a
//! build does not have is a rustdoc error in every build without it.
//!
//! Discipline: only the cheap-clone + `&[u8]` (+ offset) surface is used, so
//! `Arc<[u8]>` is a literal drop-in for `Bytes` (no `Bytes`-specific zero-copy
//! slicing anywhere).

// `alloc`/`std` take precedence over `no-atomic`, so `--all-features` (both on)
// resolves to one consistent atomic backend rather than mixing the two.

/// Refcounted, read-only DATA bytes (native-atomic `bytes::Bytes`).
#[cfg(any(feature = "alloc", feature = "std"))]
pub type DataBuf = bytes::Bytes;

/// Refcounted, read-only DATA bytes (portable-atomic `Arc<[u8]>`).
#[cfg(all(feature = "no-atomic", not(any(feature = "alloc", feature = "std"))))]
pub type DataBuf = portable_atomic_util::Arc<[u8]>;

/// Copies `src` into an owned, refcounted [`DataBuf`] (the tier-neutral
/// "slice → buffer" constructor — `Bytes::copy_from_slice` on the native-atomic
/// tier, `Arc::<[u8]>::from` on the portable-atomic tier). Used by the tunnel's
/// `send_data(&[u8])` wrapper, where the caller passes a borrowed slice rather
/// than an owned buffer to hold zero-copy.
#[cfg(any(feature = "alloc", feature = "std"))]
pub fn copy_from_slice(src: &[u8]) -> DataBuf {
  bytes::Bytes::copy_from_slice(src)
}

/// Copies `src` into an owned, refcounted [`DataBuf`] (portable-atomic tier).
#[cfg(all(feature = "no-atomic", not(any(feature = "alloc", feature = "std"))))]
pub fn copy_from_slice(src: &[u8]) -> DataBuf {
  portable_atomic_util::Arc::<[u8]>::from(src)
}

/// Wraps an owned `Vec<u8>` into a refcounted [`DataBuf`] without an extra copy.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) fn from_vec(buf: std::vec::Vec<u8>) -> DataBuf {
  bytes::Bytes::from(buf)
}

/// Wraps an owned `Vec<u8>` into a refcounted [`DataBuf`] (portable-atomic tier).
#[cfg(all(feature = "no-atomic", not(any(feature = "alloc", feature = "std"))))]
pub(crate) fn from_vec(buf: std::vec::Vec<u8>) -> DataBuf {
  portable_atomic_util::Arc::<[u8]>::from(buf)
}
