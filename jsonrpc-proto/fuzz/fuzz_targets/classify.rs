//! Fuzz: `classify` never panics on arbitrary bytes and agrees with the
//! independent reference implementation under all three `Limits`.
#![no_main]

#[allow(dead_code)]
#[path = "../../../tests/jsonrpc-oracle/src/reference.rs"]
mod reference;

use jsonrpc_proto::{Limits, classify};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  for limits in [
    Limits::new(),
    Limits::new().with_reject_unknown_members(true),
    Limits::new().with_max_batch(2),
  ] {
    let actual = classify(data, &limits);
    let expected = reference::reference_classify(data, &limits);
    if expected != reference::Summary::Skip {
      assert_eq!(reference::summarize(&actual), expected);
    }
  }
});
