//! Fuzz: `parse_response_head_into` across all `ResponseContext` variants must
//! never panic, must clear slots on `None`/`Err`, and must populate RFC 9112
//! §6.3 `BodyFraming`.
#![no_main]

use h1_proto::{
  BodyFraming, HeaderSlots, MAX_HEADERS, ParseOptions, ResponseContext, parse_response_head_into,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  for ctx in [
    ResponseContext::Ordinary,
    ResponseContext::Head,
    ResponseContext::Connect,
  ] {
    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let opts = ParseOptions::strict().with_response_context(ctx);
    match parse_response_head_into(data, &mut slots, opts) {
      Ok(Some(head)) => {
        assert!(head.consumed() <= data.len());
        let framing = head.framing();
        let code = head.status_line().code;
        if ctx == ResponseContext::Head
          || matches!(code, 100..=199 | 204 | 304)
          || (ctx == ResponseContext::Connect && matches!(code, 200..=299))
        {
          assert_eq!(framing, BodyFraming::None);
        }
        assert_eq!(head.headers().count(), head.header_count());
        for field in head.headers() {
          assert_eq!(field.name().as_bytes(), field.name_bytes());
        }
        let _ = head.header("transfer-encoding");
        let _ = head.header("content-length");
      }
      Ok(None) | Err(_) => {
        assert!(slots.is_empty());
      }
    }
  }
});
