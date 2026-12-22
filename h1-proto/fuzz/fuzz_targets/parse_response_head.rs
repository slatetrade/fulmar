//! Fuzz: `parse_response_head_into` across all `ResponseContext` and
//! `HeadValidation` modes must never panic, must clear slots on `None`/`Err`,
//! and must populate `BodyFraming` iff `HeadValidation::Strict` is active.
#![no_main]

use h1_proto::{
  BodyFraming, HeadValidation, HeaderSlots, MAX_HEADERS, ParseOptions, ResponseContext,
  parse_response_head_into,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  for ctx in [
    ResponseContext::Ordinary,
    ResponseContext::Head,
    ResponseContext::Connect,
  ] {
    let mut strict_slots = HeaderSlots::<MAX_HEADERS>::new();
    let strict_opts = ParseOptions::strict().with_response_context(ctx);
    match parse_response_head_into(data, &mut strict_slots, strict_opts) {
      Ok(Some(head)) => {
        assert!(head.consumed() <= data.len());
        assert_eq!(head.validation(), HeadValidation::Strict);
        let framing = head.framing().expect("Strict response carries BodyFraming");
        let code = head.status_line().code;
        if ctx == ResponseContext::Head
          || matches!(code, 100..=199 | 204 | 304)
          || (ctx == ResponseContext::Connect && matches!(code, 200..=299))
        {
          assert_eq!(framing, BodyFraming::None);
        }
        assert_eq!(head.headers().count(), head.header_count());
        let _ = head.header("transfer-encoding");
        let _ = head.header("content-length");
      }
      Ok(None) | Err(_) => {
        assert!(strict_slots.is_empty());
      }
    }

    let mut relaxed_slots = HeaderSlots::<MAX_HEADERS>::new();
    let relaxed_opts = ParseOptions::relaxed().with_response_context(ctx);
    match parse_response_head_into(data, &mut relaxed_slots, relaxed_opts) {
      Ok(Some(head)) => {
        assert!(head.consumed() <= data.len());
        assert_eq!(head.validation(), HeadValidation::Relaxed);
        assert_eq!(head.framing(), None);
        assert_eq!(head.headers().count(), head.header_count());
        let _ = head.header("content-length");
      }
      Ok(None) | Err(_) => {
        assert!(relaxed_slots.is_empty());
      }
    }
  }
});
