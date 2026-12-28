//! W8: h3-proto's QPACK. What a connection does is in `h3.rs`.
//!
//! - `qpack_request` and `qpack_response` decode a field section with
//!   `qpack::decode_field_section_into`, the no-allocation entry the connection itself decodes
//!   through, and walk every field line. The sections are a browser's navigation request (18
//!   lines) and an origin's response (12 lines), and `n` is how many of those lines a section
//!   keeps, in order, behind the two-byte prefix that declares no dynamic table.
//! - `qpack_static_lookup` is `h3-proto/benches/qpack_static_lookup.rs`'s
//!   `generated_encoder_choice`, folded in: for each of its fourteen cases, the exact
//!   `(name, value)` lookup an encoder tries first, then the name-only lookup it falls back to.
//!   `n` is how many cases. That bench stays where it is, and keeps its comparison against `phf`.
//!
//! The sections were encoded the way a browser's encoder writes them: a static entry where the
//! table holds the pair, a static name with a literal value where it holds the name, and a
//! literal name otherwise, every string Huffman-coded where that is shorter, which is nearly all
//! of them. Each fixture line is one encoded field line in hex, then the name and the value it
//! decodes to; before the region the section is decoded and checked against those, line by line.

use std::hint::black_box;

use h3_proto::qpack::{self, static_table};

use super::{Region, lines};

pub(super) const REQUEST: &str = include_str!("../../fixtures/qpack/request.txt");
const RESPONSE: &str = include_str!("../../fixtures/qpack/response.txt");
const STATIC_CASES: &str = include_str!("../../fixtures/qpack/static_lookup.txt");

pub(super) fn request(n: usize, region: &mut Region<'_>) {
  decode(REQUEST, n, region);
}

pub(super) fn response(n: usize, region: &mut Region<'_>) {
  decode(RESPONSE, n, region);
}

pub(super) fn static_lookup(n: usize, region: &mut Region<'_>) {
  let cases: Vec<(&str, &str)> = lines(STATIC_CASES)
    .take(n)
    .map(|line| {
      line
        .split_once('\t')
        .expect("each perf lookup case is a name, a tab and a value")
    })
    .collect();
  assert_eq!(
    cases.len(),
    n,
    "the lookup fixture holds fewer than {n} cases"
  );
  region(&mut || {
    let mut checksum = 0usize;
    for &(name, value) in &cases {
      let exact = static_table::find_name_value(black_box(name), black_box(value));
      let chosen = exact.or_else(|| static_table::find_name(black_box(name)));
      checksum = checksum.wrapping_add(chosen.unwrap_or(usize::MAX));
    }
    black_box(checksum);
  });
}

pub(super) fn build_section(fixture: &str, n: usize) -> (Vec<u8>, Vec<(&str, &str)>) {
  // Required Insert Count 0, then Delta Base 0 with its sign clear: no dynamic table.
  let mut section = vec![0x00, 0x00];
  let mut expected = Vec::with_capacity(n);
  for line in lines(fixture).take(n) {
    let mut columns = line.split('\t');
    let hex = columns.next().unwrap_or_default();
    let name = columns
      .next()
      .expect("each perf field line names its field");
    let value = columns.next().unwrap_or_default();
    section.extend(unhex(hex));
    expected.push((name, value));
  }
  assert_eq!(
    expected.len(),
    n,
    "the fixture holds fewer than {n} field lines"
  );
  (section, expected)
}

pub(super) fn wrap_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
  let mut frame = Vec::with_capacity(payload.len() + 16);
  push_varint(&mut frame, frame_type);
  push_varint(&mut frame, payload.len() as u64);
  frame.extend_from_slice(payload);
  frame
}

pub(super) fn push_varint(out: &mut Vec<u8>, value: u64) {
  if value < 64 {
    out.push(value as u8);
  } else if value < 16_384 {
    let enc = (value as u16) | 0x4000;
    out.extend_from_slice(&enc.to_be_bytes());
  } else if value < 1_073_741_824 {
    let enc = (value as u32) | 0x8000_0000;
    out.extend_from_slice(&enc.to_be_bytes());
  } else {
    let enc = value | 0xc000_0000_0000_0000;
    out.extend_from_slice(&enc.to_be_bytes());
  }
}

fn decode(fixture: &str, n: usize, region: &mut Region<'_>) {
  let (section, expected) = build_section(fixture, n);
  let mut scratch = vec![0u8; section.len() * 4 + 64];
  {
    let mut field_lines = qpack::decode_field_section_into(&section, &mut scratch)
      .expect("the perf section's prefix is static-only");
    for &(name, value) in &expected {
      let pair = field_lines
        .next()
        .expect("the perf section decodes")
        .expect("the perf section holds every line its fixture lists");
      assert_eq!((pair.name(), pair.value()), (name, value.as_bytes()));
    }
    assert!(
      field_lines
        .next()
        .expect("the perf section decodes")
        .is_none(),
      "the perf section holds no line its fixture does not list"
    );
  }
  region(&mut || {
    black_box(walk(black_box(&section), &mut scratch));
  });
}

/// Every field line of `section` decoded: the lengths of the names and values, summed.
fn walk(section: &[u8], scratch: &mut [u8]) -> usize {
  let mut field_lines =
    qpack::decode_field_section_into(section, scratch).expect("the perf section decodes");
  let mut seen = 0;
  while let Some(pair) = field_lines.next().expect("the perf section decodes") {
    seen += pair.name().len() + pair.value().len();
  }
  seen
}

/// The bytes a run of hex digits spells.
fn unhex(hex: &str) -> Vec<u8> {
  assert!(
    hex.len().is_multiple_of(2),
    "a perf field line is whole bytes"
  );
  (0..hex.len())
    .step_by(2)
    .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("a perf field line is hex"))
    .collect()
}
