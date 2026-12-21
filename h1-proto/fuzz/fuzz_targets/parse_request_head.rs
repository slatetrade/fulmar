//! Fuzz: `parse_request_head_into` across `Strict`, `Relaxed`, arbitrary
//! `ParseOptions`, fresh/reused/cloned `HeaderSlots`, and `N = 0, 4, 64` must
//! never panic, must preserve transactional clear and input provenance, and
//! must agree between `Strict` and `Relaxed` whenever `Strict` accepts.
#![no_main]

use core::fmt::Write;
use std::hint::black_box;

use h1_proto::{
  HeadValidation, HeaderSlots, ParseOptions, ParsedRequestHead, Target, parse_request_head_into,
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

fn exercise_parsed(input: &[u8], head: &ParsedRequestHead<'_, '_>) {
  assert!(head.consumed() <= input.len());
  let line = head.request_line();
  assert_subslice(input, line.method.as_bytes());
  match line.target {
    Target::Origin { path_and_query } => assert_subslice(input, path_and_query.as_bytes()),
    Target::Absolute { uri } => assert_subslice(input, uri.as_bytes()),
    Target::Authority { host_port } => assert_subslice(input, host_port.as_bytes()),
    Target::Asterisk => {}
  }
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
  let rev = head.headers().rev().count();
  assert_eq!(rev, count);
  for i in 0..count {
    assert!(head.get(i).is_some());
  }
  assert!(head.get(count).is_none());
  let _ = black_box(head.header("host"));
  let _ = black_box(head.header_all("x-a").count());
  let _ = write!(Sink, "{head:?}");
}

fuzz_target!(|data: &[u8]| {
  // 1) Raw input directly under Strict and Relaxed with fresh + reused + cloned slots.
  let mut strict_slots = HeaderSlots::<64>::new();
  let mut relaxed_slots = HeaderSlots::<64>::new();

  let strict_ok = match parse_request_head_into(data, &mut strict_slots, ParseOptions::strict()) {
    Ok(Some(head)) => {
      exercise_parsed(data, &head);
      let line = head.request_line();
      let fields: Vec<(&[u8], &[u8])> = head
        .headers()
        .map(|f| (f.name_bytes(), f.value()))
        .collect();
      Some((
        head.consumed(),
        line.method,
        line.target,
        line.version,
        fields,
      ))
    }
    _ => None,
  };
  if strict_ok.is_none() {
    assert!(strict_slots.is_empty());
  }
  let cloned_strict = strict_slots.clone();
  assert_eq!(cloned_strict.len(), strict_slots.len());

  match parse_request_head_into(data, &mut relaxed_slots, ParseOptions::relaxed()) {
    Ok(Some(head)) => {
      exercise_parsed(data, &head);
      if let Some((consumed, method, target, version, fields)) = &strict_ok {
        assert_eq!(head.consumed(), *consumed);
        let rline = head.request_line();
        assert_eq!(rline.method, *method);
        assert_eq!(rline.target, *target);
        assert_eq!(rline.version, *version);
        let rfields: Vec<(&[u8], &[u8])> = head
          .headers()
          .map(|f| (f.name_bytes(), f.value()))
          .collect();
        assert_eq!(&rfields, fields);
      }
    }
    _ => {
      assert!(
        strict_ok.is_none(),
        "Relaxed rejected or returned partial for a request Strict accepted"
      );
      assert!(relaxed_slots.is_empty());
    }
  }
  let cloned_relaxed = relaxed_slots.clone();
  assert_eq!(cloned_relaxed.len(), relaxed_slots.len());

  // 2) Reuse populated slots across arbitrary options + small/zero capacities.
  let mut u = Unstructured::new(data);
  if let (Ok(use_relaxed), Ok(max_head), Ok(max_hdrs), Ok(lead), Ok(payload)) = (
    u.arbitrary::<bool>(),
    u.int_in_range(0usize..=70_000),
    u.int_in_range(0usize..=80),
    u.int_in_range(0usize..=8),
    u.arbitrary::<&[u8]>(),
  ) {
    let opts = ParseOptions::strict()
      .with_validation(if use_relaxed {
        HeadValidation::Relaxed
      } else {
        HeadValidation::Strict
      })
      .with_max_head_bytes(max_head)
      .with_max_headers(max_hdrs)
      .with_leading_empty_lines(lead);

    match parse_request_head_into(payload, &mut strict_slots, opts) {
      Ok(Some(head)) => exercise_parsed(payload, &head),
      _ => assert!(strict_slots.is_empty()),
    }

    let mut small = HeaderSlots::<4>::new();
    match parse_request_head_into(payload, &mut small, opts) {
      Ok(Some(head)) => exercise_parsed(payload, &head),
      _ => assert!(small.is_empty()),
    }
    let _ = black_box(small.clone());

    let mut zero = HeaderSlots::<0>::new();
    match parse_request_head_into(payload, &mut zero, opts) {
      Ok(Some(head)) => exercise_parsed(payload, &head),
      _ => assert!(zero.is_empty()),
    }
    let _ = black_box(zero.clone());
  }
});
