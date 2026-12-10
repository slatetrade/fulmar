//! The canary's fuzz target. Every input makes the one-byte read past a heap
//! block, so cargo-fuzz's AddressSanitizer build must crash on the first input
//! it runs; `fuzz-smoke` passes only if it does.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|_data: &[u8]| {
  let _ = core::hint::black_box(unsafe_canary::defects::read_past_the_end());
});
