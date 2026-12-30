//! Fuzz target: QUIC transport parameters decoding for both roles and
//! re-encoding of every successfully decoded block.
#![no_main]

use libfuzzer_sys::fuzz_target;
use quic_proto::{EndpointRole, transport_params};

fuzz_target!(|data: &[u8]| {
  for (role, seed) in [
    (EndpointRole::Client, 0x1234_5678_9abc_def0u64),
    (EndpointRole::Server, 0xfedc_ba98_7654_3210u64),
  ] {
    if let Ok(tp) = transport_params::decode(data, role) {
      let needed = transport_params::encoded_len(&tp, role, seed)
        .expect("decoded transport parameters must be encodable");
      let mut buf = vec![0u8; needed];
      let n = transport_params::encode(&tp, role, seed, &mut buf)
        .expect("re-encode transport parameters");
      assert_eq!(n, needed);
      let re_decoded = transport_params::decode(&buf[..n], role)
        .expect("re-decoded transport parameters must succeed");
      assert_eq!(re_decoded, tp);
    }
  }
});
