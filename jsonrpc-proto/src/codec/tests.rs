use std::{vec, vec::Vec};

use super::*;

#[test]
fn raw_json_decode_uses_codec() {
  let raw = crate::RawJson::from_span("[1,2,3]");
  let vals: Vec<u32> = raw.decode::<Vec<u32>, SerdeJson>().expect("decode succeeds");
  assert_eq!(vals, vec![1, 2, 3]);
}
