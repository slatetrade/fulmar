//! Fuzz target exercising all calls of `Recovery` (CUBIC and NewReno) and
//! `Received` against item-settlement, `in_flight`, and wire-codec invariants.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Err(msg) = quic_proto::__fuzz::fuzz_recovery(data) {
    panic!("recovery fuzz invariant violated: {msg}");
  }
});
