//! The varied group. A row that reads one buffer again and again lets the CPU learn every branch by
//! heart. Here each contender reads the heads of one shape in an order that does not repeat.
//!
//! The files in `fixtures/` are the output of `varied.py --out`, which is in the docs repository
//! under `slatetrade/fulmar/research/h1-index-first/` and says how the heads are made.

use std::hint::black_box;

use crate::{BenchCase, CaseMeta};

/// `1a` with a second space in front of its last value. Main's parser accepts it, and the
/// index-first prototype leaves it to the exact path.
pub const FALLBACK_1A: &[u8] = include_bytes!("../fixtures/fallback_1a.bin");

/// All heads of one shape.
pub struct Shape {
  pub workload_id: &'static str,
  /// Names the shape, and how many heads and KiB the set has.
  pub workload_label: &'static str,
  pub heads: &'static [&'static [u8]],
  pub mean_bytes: usize,
}

impl Shape {
  fn new(workload_id: &'static str, name: &str, file: &'static [u8]) -> Self {
    let heads = split(file);
    let label = format!(
      "{name} ({} heads, {} KiB)",
      heads.len(),
      file.len().div_ceil(1024)
    );
    Self {
      workload_id,
      workload_label: label.leak(),
      mean_bytes: file.len() / heads.len(),
      heads: heads.leak(),
    }
  }
}

/// The four request shapes.
pub fn requests() -> [Shape; 4] {
  [
    Shape::new(
      "1a_get_browser",
      "1a. get_browser",
      include_bytes!("../fixtures/varied_1a.bin"),
    ),
    Shape::new(
      "1b_request_fields",
      "1b. request_fields",
      include_bytes!("../fixtures/varied_1b.bin"),
    ),
    Shape::new(
      "1d_classic_httparse",
      "1d. Classic httparse",
      include_bytes!("../fixtures/varied_1d.bin"),
    ),
    Shape::new(
      "1e_minimal_api_get",
      "1e. Minimal API GET",
      include_bytes!("../fixtures/varied_1e.bin"),
    ),
  ]
}

/// The response shape.
pub fn responses() -> Shape {
  Shape::new(
    "1c_response",
    "1c. response",
    include_bytes!("../fixtures/varied_1c.bin"),
  )
}

/// Cuts a file into its heads. Each ends with the first empty line in it.
fn split(mut file: &'static [u8]) -> Vec<&'static [u8]> {
  const END: &[u8] = b"\r\n\r\n";
  let mut heads = Vec::new();
  while let Some(at) = file.windows(END.len()).position(|window| window == END) {
    let (head, rest) = file.split_at(at + END.len());
    heads.push(head);
    file = rest;
  }
  assert!(file.is_empty(), "bytes behind the last head");
  heads
}

/// SplitMix64 from one seed, so that all contenders read the same heads in the same order.
struct Order {
  state: u64,
  shift: u32,
}

impl Order {
  fn new(count: usize) -> Self {
    assert!(count.is_power_of_two(), "{count} heads");
    Self {
      state: 20_261_223,
      shift: u64::BITS - count.trailing_zeros(),
    }
  }

  #[inline(always)]
  fn next(&mut self) -> usize {
    self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let z = (self.state ^ self.state >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let z = (z ^ z >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ z >> 31) >> self.shift) as usize
  }
}

/// Who parses, as the fixed rows of the same contender name it.
pub struct Contender {
  pub id: &'static str,
  pub implementation: &'static str,
  /// Empty for everyone but fulmar.
  pub fulmar_variant: &'static str,
  pub scope_note: &'static str,
}

/// One contender on one shape. `check` has to pass on every head before anything is timed.
pub fn case(
  shape: &Shape,
  contender: Contender,
  mut check: impl FnMut(&'static [u8]) -> Result<(), String> + 'static,
  mut run: impl FnMut(&'static [u8]) -> u64 + 'static,
) -> BenchCase {
  let heads = shape.heads;
  let mut order = Order::new(heads.len());
  BenchCase {
    meta: CaseMeta {
      suite_id: "suite1",
      workload_id: shape.workload_id,
      workload_label: shape.workload_label,
      operation_group: "head_parse_walk_varied",
      contender_id: contender.id,
      input_bytes: shape.mean_bytes,
      implementation: contender.implementation,
      is_fulmar: contender.id == "fulmar",
      fulmar_variant: contender.fulmar_variant,
      is_reference_floor: false,
      scope_note: contender.scope_note,
    },
    check: Box::new(move || {
      for (i, head) in heads.iter().enumerate() {
        check(head).map_err(|e| format!("head {i}: {e}"))?;
      }
      Ok(())
    }),
    run: Box::new(move || run(black_box(heads[order.next()]))),
  }
}

/// What it costs to draw a head without reading it. Every other row of the shape pays it too.
pub fn floor(shape: &Shape) -> BenchCase {
  let contender = Contender {
    id: "fulmar",
    implementation: "draw a head and leave it",
    fulmar_variant: "varied_floor",
    scope_note: "in every row of this group",
  };
  let mut case = case(shape, contender, |_| Ok(()), |head| head.len() as u64);
  case.meta.is_reference_floor = true;
  case
}
