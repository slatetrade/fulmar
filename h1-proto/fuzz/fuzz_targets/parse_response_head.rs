//! Fuzz: `parse_response_head_into` across `Strict`, `Relaxed`, all three
//! `ResponseContext` variants, arbitrary `ParseOptions`, and fresh/reused/cloned
//! `HeaderSlots` (`N = 0, 4, 64`).
#![no_main]

use core::fmt::Write;
use std::hint::black_box;

use h1_proto::{
  HeadValidation, HeaderSlots, ParseOptions, ParsedResponseHead, ResponseContext,
  parse_response_head_into,
};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};

struct Sink;

impl Write for Sink {
  fn write_str(&mut self, text: &str) -> core::fmt::Result {
    black_box(text.bytes().fold(0u8, |acc, b| acc.wrapping_add(b)));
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

fn exercise_parsed(input: &[u8], head: &ParsedResponseHead<'_, '_>) {
  assert!(head.consumed() <= input.len());
  let line = head.status_line();
  assert_subslice(input, line.reason);
  let count = head.header_count();
  let mut fwd = 0usize;
  for field in head.headers() {
    assert_subslice(input, field.name_bytes());
    assert_subslice(input, field.value());
    let _ = black_box(field.name());
    let _ = write!(Sink, "{field:?}");
    fwd += 1;
  }
  assert_eq!(fwd, count);
  assert_eq!(head.headers().rev().count(), count);
  for i in 0..count {
    assert!(head.get(i).is_some());
  }
  assert!(head.get(count).is_none());
  let _ = black_box(head.header("content-length"));
  let _ = black_box(head.header_all("set-cookie").count());
  let _ = write!(Sink, "{head:?}");
}

fuzz_target!(|data: &[u8]| {
  let mut strict_slots = HeaderSlots::<64>::new();
  let mut relaxed_slots = HeaderSlots::<64>::new();

  // 1) All three ResponseContext variants under Strict, cross-checked against Relaxed.
  let relaxed_ok = match parse_response_head_into(data, &mut relaxed_slots, ParseOptions::relaxed())
  {
    Ok(Some(head)) => {
      exercise_parsed(data, &head);
      let line = head.status_line();
      let fields: Vec<(&[u8], &[u8])> = head
        .headers()
        .map(|f| (f.name_bytes(), f.value()))
        .collect();
      Some((
        head.consumed(),
        line.version,
        line.code,
        line.reason,
        fields,
      ))
    }
    _ => None,
  };
  if relaxed_ok.is_none() {
    assert!(relaxed_slots.is_empty());
  }
  let _ = black_box(relaxed_slots.clone());

  for ctx in [
    ResponseContext::Ordinary,
    ResponseContext::Head,
    ResponseContext::Connect,
  ] {
    let opts = ParseOptions::strict().with_response_context(ctx);
    match parse_response_head_into(data, &mut strict_slots, opts) {
      Ok(Some(head)) => {
        exercise_parsed(data, &head);
        let (consumed, version, code, reason, fields) = relaxed_ok
          .as_ref()
          .expect("Relaxed must accept every response Strict accepted");
        assert_eq!(head.consumed(), *consumed);
        let sline = head.status_line();
        assert_eq!(sline.version, *version);
        assert_eq!(sline.code, *code);
        assert_eq!(sline.reason, *reason);
        let sfields: Vec<(&[u8], &[u8])> = head
          .headers()
          .map(|f| (f.name_bytes(), f.value()))
          .collect();
        assert_eq!(&sfields, fields);
      }
      _ => assert!(strict_slots.is_empty()),
    }
    let _ = black_box(strict_slots.clone());
  }

  // 2) Arbitrary options + small/zero slot capacities.
  let mut u = Unstructured::new(data);
  if let (Ok(use_relaxed), Ok(ctx_idx), Ok(max_head), Ok(max_hdrs), Ok(payload)) = (
    u.arbitrary::<bool>(),
    u.int_in_range(0u8..=2),
    u.int_in_range(0usize..=70_000),
    u.int_in_range(0usize..=80),
    u.arbitrary::<&[u8]>(),
  ) {
    let ctx = match ctx_idx {
      0 => ResponseContext::Ordinary,
      1 => ResponseContext::Head,
      _ => ResponseContext::Connect,
    };
    let opts = ParseOptions::strict()
      .with_validation(if use_relaxed {
        HeadValidation::Relaxed
      } else {
        HeadValidation::Strict
      })
      .with_response_context(ctx)
      .with_max_head_bytes(max_head)
      .with_max_headers(max_hdrs);

    let mut small = HeaderSlots::<4>::new();
    match parse_response_head_into(payload, &mut small, opts) {
      Ok(Some(head)) => exercise_parsed(payload, &head),
      _ => assert!(small.is_empty()),
    }
    let _ = black_box(small.clone());

    let mut zero = HeaderSlots::<0>::new();
    match parse_response_head_into(payload, &mut zero, opts) {
      Ok(Some(head)) => exercise_parsed(payload, &head),
      _ => assert!(zero.is_empty()),
    }
    let _ = black_box(zero.clone());
  }
});
