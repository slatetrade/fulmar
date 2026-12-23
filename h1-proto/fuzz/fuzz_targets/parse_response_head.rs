//! Fuzz: `parse_response_head_into` across all `ResponseContext` variants must
//! never panic, must clear slots on `None`/`Err`, must populate RFC 9112 §6.3
//! `BodyFraming`, and must hand out only bytes of its input, also under
//! arbitrary `ParseOptions`, reused slots and slot capacities of 0, 4 and 64.
#![no_main]

use core::fmt::Write;
use std::hint::black_box;

use h1_proto::{
  BodyFraming, HeaderSlots, MAX_HEADERS, ParseOptions, ParsedResponseHead, ResponseContext,
  parse_response_head_into,
};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};

/// Where the `Debug` renderings go: they run, and nothing is allocated.
struct Sink;

impl Write for Sink {
  fn write_str(&mut self, text: &str) -> core::fmt::Result {
    let _ = black_box(text.bytes().fold(0u8, |acc, b| acc.wrapping_add(b)));
    Ok(())
  }
}

fn assert_subslice(outer: &[u8], inner: &[u8]) {
  let outer_range = outer.as_ptr_range();
  let inner_range = inner.as_ptr_range();
  assert!(
    inner_range.start.addr() >= outer_range.start.addr()
      && inner_range.end.addr() <= outer_range.end.addr()
  );
}

fn exercise_parsed(input: &[u8], ctx: ResponseContext, head: &ParsedResponseHead<'_, '_>) {
  assert!(head.consumed() <= input.len());

  let line = head.status_line();
  if ctx == ResponseContext::Head
    || matches!(line.code, 100..=199 | 204 | 304)
    || (ctx == ResponseContext::Connect && matches!(line.code, 200..=299))
  {
    assert_eq!(head.framing(), BodyFraming::None);
  }
  assert_subslice(input, line.reason);

  let count = head.header_count();
  let mut walked = 0usize;
  for field in head.headers() {
    assert_eq!(field.name().as_bytes(), field.name_bytes());
    assert_subslice(input, field.name_bytes());
    assert_subslice(input, field.value());
    let _ = write!(Sink, "{field:?}");
    walked += 1;
  }
  assert_eq!(walked, count);
  assert_eq!(head.headers().rev().count(), count);
  assert!((0..count).all(|i| head.get(i).is_some()));
  assert!(head.get(count).is_none());
  let _ = black_box(head.header("transfer-encoding"));
  let _ = black_box(head.header("content-length"));
  let _ = black_box(head.header_all("set-cookie").count());
  let _ = write!(Sink, "{head:?}");
}

fn check<const N: usize>(input: &[u8], slots: &mut HeaderSlots<N>, options: ParseOptions) {
  match parse_response_head_into(input, slots, options) {
    Ok(Some(head)) => exercise_parsed(input, options.response_context(), &head),
    Ok(None) | Err(_) => assert!(slots.is_empty()),
  }
  assert_eq!(slots.clone().len(), slots.len());
}

fuzz_target!(|data: &[u8]| {
  // One set of slots throughout, so that a parse meets what the one before it
  // left.
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  for ctx in [
    ResponseContext::Ordinary,
    ResponseContext::Head,
    ResponseContext::Connect,
  ] {
    let options = ParseOptions::strict().with_response_context(ctx);
    check(data, &mut slots, options);
  }

  let mut u = Unstructured::new(data);
  if let (Ok(ctx_index), Ok(max_head), Ok(max_headers), Ok(payload)) = (
    u.int_in_range(0u8..=2),
    u.int_in_range(0usize..=70_000),
    u.int_in_range(0usize..=80),
    u.arbitrary::<&[u8]>(),
  ) {
    let ctx = match ctx_index {
      0 => ResponseContext::Ordinary,
      1 => ResponseContext::Head,
      _ => ResponseContext::Connect,
    };
    let options = ParseOptions::strict()
      .with_response_context(ctx)
      .with_max_head_bytes(max_head)
      .with_max_headers(max_headers);
    check(payload, &mut slots, options);
    check(payload, &mut HeaderSlots::<4>::new(), options);
    check(payload, &mut HeaderSlots::<0>::new(), options);
  }
});
