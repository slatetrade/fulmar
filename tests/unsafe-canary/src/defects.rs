//! The defects. Every function here has a safe signature and undefined
//! behaviour inside it: that is the defect, and it is why this module is
//! allowlisted. Each compiles only while its feature is the one canary feature
//! on (see the crate root), and only CI calls them, under the tool that has to
//! report them.

/// Reads the byte one past the end of a 16-byte heap block.
///
/// AddressSanitizer reports a `heap-buffer-overflow` and a `READ of size 1`:
/// the byte past the block lies in the redzone its allocator puts after every
/// heap block.
#[cfg(canary = "oob")]
pub fn read_past_the_end() -> u8 {
  // `Vec::from` rather than `vec![0u8; 16]`: clippy's `useless_vec` reads a
  // `vec!` used only through `as_ptr` as one that could be an array, and an
  // array would put this block on the stack, where it is not the heap
  // overflow this canary exists to be.
  let block = Vec::from([0u8; 16]);
  let start = core::hint::black_box(block.as_ptr());
  // SAFETY: none. This is the deliberate defect: `start` addresses a 16-byte
  // block, and this reads the byte at offset 16, one past its end.
  unsafe { start.add(16).read() }
}

/// Returns a word read out of a heap block nothing has written.
///
/// The read alone is reported by neither MemorySanitizer nor memcheck: both
/// carry uninitialized bits through copies, and report a USE of them, such as
/// a branch on them. The test that calls this branches on the word.
#[cfg(canary = "uninit")]
pub fn read_uninitialized() -> u64 {
  let block: Vec<u64> = Vec::with_capacity(2);
  let start = core::hint::black_box(block.as_ptr());
  // SAFETY: none. This is the deliberate defect: `with_capacity` allocated the
  // block and wrote nothing to it, so this reads uninitialized memory.
  unsafe { start.read() }
}

/// Writes through a `&mut` after a second `&mut` to the same byte was made and
/// written through.
///
/// Both of miri's aliasing models refuse it. Under Stacked Borrows, making
/// `second` pops `first` off the byte's borrow stack, so the write through
/// `first` uses a tag the stack no longer holds. Under Tree Borrows, the write
/// through `second` disables its sibling `first`, and a write through a
/// disabled reference is forbidden.
#[cfg(canary = "alias")]
pub fn write_through_an_invalidated_reference() -> u8 {
  let mut byte = 0u8;
  let raw = &raw mut byte;
  // SAFETY: none. This begins the deliberate defect: `first` is a `&mut` to
  // `byte` that the next statement invalidates while it is still in use.
  let first = unsafe { &mut *raw };
  // SAFETY: none. This is the deliberate defect: a second `&mut` to the byte
  // that `first` still points at.
  let second = unsafe { &mut *raw };
  *second = 1;
  *first = 2;
  byte
}

#[cfg(test)]
mod tests {
  #[cfg(canary = "oob")]
  #[test]
  fn oob() {
    let _ = core::hint::black_box(super::read_past_the_end());
  }

  // The `assert_ne!` is the use both tools report. It is a branch to a panic,
  // which no optimizer turns into a branch-free select, so it is still a
  // conditional jump in the release build valgrind runs. The two values are
  // equal only by a one-in-2^64 coincidence.
  #[cfg(canary = "uninit")]
  #[test]
  fn uninit() {
    assert_ne!(
      super::read_uninitialized(),
      core::hint::black_box(0x5a5a_5a5a_5a5a_5a5a)
    );
  }

  #[cfg(canary = "alias")]
  #[test]
  fn alias() {
    let _ = core::hint::black_box(super::write_through_an_invalidated_reference());
  }
}
