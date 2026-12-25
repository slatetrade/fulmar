//! The memory for sealed records.
//!
//! A batch of records needs 80 KiB while it waits for the transport, and nothing afterwards. So a
//! thread keeps a few buffers of this size, and a connection has one only while something waits.
//! What lies in such a buffer goes out on the wire as it is, so nothing in it is a secret.

use fulmar_tls::{RECORD_PLAINTEXT_TLS13, sealed_capacity};
use std::{cell::Cell, mem};

/// How many full records make a batch, which is sealed in one call.
pub(super) const BATCH: usize = 4;

/// Room for a batch under every cipher suite: 81,945 bytes. rustls asks for no more, so a buffer of
/// this size does not grow.
pub(super) const CAPACITY: usize = sealed_capacity(BATCH * RECORD_PLAINTEXT_TLS13);

/// A buffer that has grown past this is not kept.
const LARGEST: usize = 2 * CAPACITY;

/// How many buffers a thread keeps at most.
const KEPT: usize = 4;

thread_local! {
  /// The buffers of this thread that no connection has at the moment. One without memory is a place
  /// that is free.
  static BUFFERS: Cell<[Vec<u8>; KEPT]> = const { Cell::new([const { Vec::new() }; KEPT]) };
}

/// An empty buffer of the thread, or a new one if it has none. `None`: there is no memory for it.
pub(super) fn lend() -> Option<Vec<u8>> {
  // While a thread ends its list can be gone already, and then nothing is kept.
  let kept = BUFFERS.try_with(|buffers| {
    let mut list = buffers.take();
    let found = list.iter_mut().find(|buffer| buffer.capacity() != 0);
    let found = found.map(mem::take);
    buffers.set(list);
    found
  });
  if let Ok(Some(buffer)) = kept {
    return Some(buffer);
  }
  let mut buffer = Vec::new();
  buffer.try_reserve_exact(CAPACITY).ok()?;
  Some(buffer)
}

/// Takes a buffer back. One of another size, or one too many, is freed.
pub(super) fn give_back(mut buffer: Vec<u8>) {
  if !(CAPACITY..=LARGEST).contains(&buffer.capacity()) {
    return;
  }
  buffer.clear();
  let _ = BUFFERS.try_with(|buffers| {
    let mut list = buffers.take();
    if let Some(place) = list.iter_mut().find(|place| place.capacity() == 0) {
      *place = buffer;
    }
    buffers.set(list);
  });
}

#[cfg(test)]
mod tests;
