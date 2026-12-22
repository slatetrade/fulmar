//! Rows for the index-first prototype: the fixed heads, a forced fallback, and each stage alone.

use std::hint::black_box;

use bench_common::{
  BenchCase, CaseMeta,
  fixtures::{RequestOracle, ResponseOracle},
  varied::FALLBACK_1A,
};
use bench_h1_index::{
  Storage, parse_request, parse_response,
  stages::{fields_only, index_only, line_only},
};
use h1_proto::{HeaderSlots, ParseOptions, parse_request_head_into};

use super::{target_bytes, verify_ordered_headers, version_minor};

pub(crate) const IMPLEMENTATION: &str = "h1 index-first (prototype)";
pub(crate) const VARIANT: &str = "index_first";

/// Parse and walk, as every row of `head_parse_walk` does it.
#[inline(always)]
pub(crate) fn walk_request(input: &[u8], storage: &mut Storage) -> u64 {
  let head = parse_request(input, storage).expect("a head for the fast path");
  let mut acc = head.end as u64 + head.method(input).len() as u64 + head.target(input).len() as u64;
  for span in storage.spans(head.fields) {
    let name = span.name_in(input).expect("a name inside the input");
    let value = span.value_in(input).expect("a value inside the input");
    acc = acc.wrapping_add(name.len() as u64 + value.len() as u64);
  }
  acc
}

#[inline(always)]
pub(crate) fn walk_response(input: &[u8], storage: &mut Storage) -> u64 {
  let head = parse_response(input, storage).expect("a head for the fast path");
  let mut acc = head.end as u64 + u64::from(head.code) + head.reason(input).len() as u64;
  for span in storage.spans(head.fields) {
    let name = span.name_in(input).expect("a name inside the input");
    let value = span.value_in(input).expect("a value inside the input");
    acc = acc.wrapping_add(name.len() as u64 + value.len() as u64);
  }
  acc
}

pub(crate) fn check_request(input: &[u8]) -> Result<(), String> {
  let oracle = RequestOracle::from_wire(input.to_vec());
  let mut storage = Storage::new();
  let head = parse_request(input, &mut storage).ok_or("the fast path refused the head")?;
  if head.end != input.len()
    || head.method(input) != oracle.method.as_bytes()
    || head.target(input) != oracle.target.as_bytes()
    || head.minor != oracle.minor_version
  {
    return Err(String::from("request line mismatch"));
  }
  let fields = storage.spans(head.fields).iter().map(|span| {
    (
      span.name_in(input).unwrap_or_default(),
      span.value_in(input).unwrap_or_default(),
    )
  });
  verify_ordered_headers(oracle.headers.len(), oracle.ordered_hash, fields)
}

pub(crate) fn check_response(input: &[u8]) -> Result<(), String> {
  let oracle = ResponseOracle::from_wire(input.to_vec());
  let mut storage = Storage::new();
  let head = parse_response(input, &mut storage).ok_or("the fast path refused the head")?;
  if head.end != input.len()
    || head.code != oracle.status
    || head.reason(input) != oracle.reason.as_bytes()
    || head.minor != oracle.minor_version
  {
    return Err(String::from("status line mismatch"));
  }
  let fields = storage.spans(head.fields).iter().map(|span| {
    (
      span.name_in(input).unwrap_or_default(),
      span.value_in(input).unwrap_or_default(),
    )
  });
  verify_ordered_headers(oracle.headers.len(), oracle.ordered_hash, fields)
}

/// #83's strict parser and the walk, as its own rows have them.
#[inline(always)]
fn walk_strict(input: &[u8], slots: &mut HeaderSlots<64>) -> u64 {
  let head = parse_request_head_into(input, slots, ParseOptions::strict())
    .expect("slots strict")
    .expect("complete");
  let line = head.request_line();
  let mut acc =
    head.consumed() as u64 + line.method.len() as u64 + target_bytes(line.target).len() as u64;
  for field in head.headers() {
    acc = acc.wrapping_add(field.name_bytes().len() as u64 + field.value().len() as u64);
  }
  acc
}

fn check_strict(input: &[u8]) -> Result<(), String> {
  let oracle = RequestOracle::from_wire(input.to_vec());
  let mut slots = HeaderSlots::<64>::new();
  let head = parse_request_head_into(input, &mut slots, ParseOptions::strict())
    .map_err(|e| format!("err: {e:?}"))?
    .ok_or("incomplete")?;
  let line = head.request_line();
  if head.consumed() != input.len()
    || line.method != oracle.method
    || target_bytes(line.target) != oracle.target.as_bytes()
    || version_minor(line.version) != oracle.minor_version
  {
    return Err(String::from("request line mismatch"));
  }
  let fields = head.headers().map(|f| (f.name_bytes(), f.value()));
  verify_ordered_headers(oracle.headers.len(), oracle.ordered_hash, fields)
}

fn meta(
  workload_id: &'static str,
  workload_label: &'static str,
  operation_group: &'static str,
  input: &[u8],
  implementation: &'static str,
  fulmar_variant: &'static str,
  scope_note: &'static str,
) -> CaseMeta {
  CaseMeta {
    suite_id: "suite1",
    workload_id,
    workload_label,
    operation_group,
    contender_id: "fulmar",
    input_bytes: input.len(),
    implementation,
    is_fulmar: true,
    fulmar_variant,
    is_reference_floor: false,
    scope_note,
  }
}

pub(crate) fn request_case(
  workload_id: &'static str,
  workload_label: &'static str,
  input: &'static [u8],
) -> BenchCase {
  let mut storage = Storage::new();
  BenchCase {
    meta: meta(
      workload_id,
      workload_label,
      "head_parse_walk",
      input,
      IMPLEMENTATION,
      VARIANT,
      "",
    ),
    check: Box::new(move || check_request(input)),
    run: Box::new(move || walk_request(black_box(input), &mut storage)),
  }
}

pub(crate) fn response_case(
  workload_id: &'static str,
  workload_label: &'static str,
  input: &'static [u8],
) -> BenchCase {
  let mut storage = Storage::new();
  BenchCase {
    meta: meta(
      workload_id,
      workload_label,
      "head_parse_walk",
      input,
      IMPLEMENTATION,
      VARIANT,
      "",
    ),
    check: Box::new(move || check_response(input)),
    run: Box::new(move || walk_response(black_box(input), &mut storage)),
  }
}

/// The fast path refuses the head and #83's strict parser starts again from the first byte, next to
/// #83's strict parser alone.
pub(crate) fn fallback_cases() -> Vec<BenchCase> {
  let workload_id = "1a_get_browser";
  let workload_label = "1a. get_browser with a second space (659 B, 14h)";
  let mut storage = Storage::new();
  let mut slots = HeaderSlots::<64>::new();
  let mut slots_alone = HeaderSlots::<64>::new();
  vec![
    BenchCase {
      meta: meta(
        workload_id,
        workload_label,
        "head_parse_fallback",
        FALLBACK_1A,
        "h1 index-first (prototype), then h1-proto HeaderSlots Strict (memspan)",
        "index_first_fallback",
        "both passes",
      ),
      check: Box::new(|| {
        if parse_request(FALLBACK_1A, &mut Storage::new()).is_some() {
          return Err(String::from("the fast path took the head"));
        }
        check_strict(FALLBACK_1A)
      }),
      run: Box::new(move || {
        let input = black_box(FALLBACK_1A);
        assert!(
          parse_request(input, &mut storage).is_none(),
          "the fast path took the head"
        );
        walk_strict(input, &mut slots)
      }),
    },
    BenchCase {
      meta: meta(
        workload_id,
        workload_label,
        "head_parse_fallback",
        FALLBACK_1A,
        "h1-proto HeaderSlots Strict (memspan)",
        "memspan_strict",
        "one pass",
      ),
      check: Box::new(|| check_strict(FALLBACK_1A)),
      run: Box::new(move || walk_strict(black_box(FALLBACK_1A), &mut slots_alone)),
    },
  ]
}

/// Stage 1, stage 2 and the rest, each alone on what the one before it left behind long ago, and the
/// whole without the walk. If the whole takes clearly longer than its parts, stage 2 waits for the
/// stores of stage 1.
pub(crate) fn stage_cases(
  workload_id: &'static str,
  workload_label: &'static str,
  input: &'static [u8],
) -> Vec<BenchCase> {
  let mut finished = Storage::new();
  let (end, count) = index_only(input, &mut finished).expect("a head for the fast path");
  let keys = fields_only(input, count, &mut finished).expect("a head for the fast path");
  let row = |implementation, fulmar_variant, scope_note| {
    meta(
      workload_id,
      workload_label,
      "index_stages",
      input,
      implementation,
      fulmar_variant,
      scope_note,
    )
  };
  let whole = parse_request(input, &mut Storage::new());
  let check_parts = move || -> Result<(), String> {
    let mut storage = Storage::new();
    let (end, count) = index_only(input, &mut storage).ok_or("stage 1 refused the head")?;
    let keys = fields_only(input, count, &mut storage).ok_or("stage 2 refused the head")?;
    let head = line_only(input, end, count, &keys, &storage).ok_or("the start line was refused")?;
    if whole != Some(head) {
      return Err(String::from("the parts do not give the whole"));
    }
    check_request(input)
  };

  let mut for_index = Storage::new();
  let mut for_fields = finished.clone();
  let mut for_whole = Storage::new();
  vec![
    BenchCase {
      meta: row("stage 1: the index", "index_first_stage_1", ""),
      check: Box::new(check_parts),
      run: Box::new(move || {
        let (end, count) = index_only(black_box(input), &mut for_index).expect("stage 1");
        (end + count) as u64
      }),
    },
    BenchCase {
      meta: row(
        "stage 2: the fields",
        "index_first_stage_2",
        "on a finished index",
      ),
      check: Box::new(check_parts),
      run: Box::new(move || {
        let keys = fields_only(black_box(input), black_box(count), &mut for_fields);
        u64::from(black_box(keys).is_some())
      }),
    },
    BenchCase {
      meta: row(
        "the start line, Host and framing",
        "index_first_line",
        "on finished stages",
      ),
      check: Box::new(check_parts),
      run: Box::new(move || {
        let head = line_only(black_box(input), end, black_box(count), &keys, &finished);
        head.expect("the start line").method_len as u64
      }),
    },
    BenchCase {
      meta: row("the whole", "index_first_whole", "without the walk"),
      check: Box::new(check_parts),
      run: Box::new(move || {
        let head = parse_request(black_box(input), &mut for_whole).expect("the whole");
        (head.end + head.fields) as u64
      }),
    },
  ]
}
