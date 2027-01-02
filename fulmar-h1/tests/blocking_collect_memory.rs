#![cfg(feature = "blocking")]

//! Allocation and capacity bounds for `fulmar_h1::blocking::BodyReader::collect`.

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;

use common::allocations;
use fulmar_h1::blocking::{__private::BodyStream, BodyReader};
use fulmar_proto::{BodyLength, Error, Fields};

static CHUNK_64K: [u8; 64 * 1024] = [b'x'; 64 * 1024];

struct StaticStream {
  announced: u64,
  remaining: usize,
  piece: usize,
}

impl StaticStream {
  fn into_reader(self) -> BodyReader {
    BodyReader::__from_source(Box::new(self))
  }
}

impl BodyStream for StaticStream {
  fn read_bytes(&mut self, into: &mut [u8]) -> Result<usize, Error> {
    if self.remaining == 0 {
      return Ok(0);
    }
    let len = self
      .remaining
      .min(self.piece)
      .min(into.len())
      .min(CHUNK_64K.len());
    into[..len].copy_from_slice(&CHUNK_64K[..len]);
    self.remaining -= len;
    Ok(len)
  }

  fn length(&self) -> BodyLength {
    BodyLength::Exact(self.announced)
  }

  fn trailers(&mut self) -> Option<Fields> {
    None
  }

  fn complete(self: Box<Self>) {}

  fn abandon(self: Box<Self>) {}
}

#[test]
fn blocking_collect_caps_initial_reservation_on_announced_length() {
  const INITIAL_ROOM: usize = 256 * 1024;
  const SIXTEEN_MIB: usize = 16 * 1024 * 1024;

  for delivered in [0usize, 1, INITIAL_ROOM - 1] {
    let reader = StaticStream {
      announced: SIXTEEN_MIB as u64,
      remaining: delivered,
      piece: 64 * 1024,
    }
    .into_reader();
    let (blocks, result) = allocations(|| reader.collect(SIXTEEN_MIB));
    let vec = result.unwrap();
    assert_eq!(vec.len(), delivered, "delivered={delivered}");
    assert_eq!(blocks, 1, "delivered={delivered}");
    assert_eq!(vec.capacity(), INITIAL_ROOM, "delivered={delivered}");
  }

  // Filling or crossing 256 KiB with 16 MiB announced grows once to min(known, 4 * 256 KiB) = 1 MiB.
  for delivered in [INITIAL_ROOM, INITIAL_ROOM + 1] {
    let reader = StaticStream {
      announced: SIXTEEN_MIB as u64,
      remaining: delivered,
      piece: 64 * 1024,
    }
    .into_reader();
    let (blocks, result) = allocations(|| reader.collect(SIXTEEN_MIB));
    let vec = result.unwrap();
    assert_eq!(vec.len(), delivered, "delivered={delivered}");
    assert_eq!(blocks, 2, "delivered={delivered}");
    assert_eq!(vec.capacity(), 1024 * 1024, "delivered={delivered}");
  }
}

#[test]
fn blocking_collect_grows_known_length_by_four_times_arrived() {
  const INITIAL_ROOM: usize = 256 * 1024;
  const ONE_MIB: usize = 1024 * 1024;
  const SIXTEEN_MIB: usize = 16 * 1024 * 1024;

  for (size, expected_blocks) in [
    (400usize, 1usize),
    (INITIAL_ROOM, 1),
    (500_000, 2),
    (ONE_MIB, 2),
    (SIXTEEN_MIB, 4),
  ] {
    let reader = StaticStream {
      announced: size as u64,
      remaining: size,
      piece: 64 * 1024,
    }
    .into_reader();
    let (blocks, result) = allocations(|| reader.collect(size));
    let vec = result.unwrap();
    assert_eq!(vec.len(), size, "size={size}");
    assert_eq!(vec.capacity(), size, "size={size}");
    assert_eq!(blocks, expected_blocks, "size={size}");
  }
}
