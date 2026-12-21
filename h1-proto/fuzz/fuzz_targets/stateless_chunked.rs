//! Fuzz: stateless chunked parsers (`parse_chunk_size`, `parse_chunk`,
//! `parse_chunk_trailers_into`) must never panic, must preserve transactional
//! `HeaderSlots` rollback, and must stay differentially consistent with each
//! other across arbitrary inputs.
#![no_main]

use core::fmt::Write;
use std::hint::black_box;

use h1_proto::{
  HeaderSlots, ParsedChunk, ParsedChunkTrailers, parse_chunk, parse_chunk_size,
  parse_chunk_trailers_into,
};
use libfuzzer_sys::fuzz_target;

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

fn exercise_trailers(input: &[u8], trailers: &ParsedChunkTrailers<'_, '_>) {
  assert!(trailers.consumed() <= input.len());
  let count = trailers.header_count();
  assert_eq!(trailers.is_empty(), count == 0);
  let mut fwd = 0usize;
  for field in trailers.headers() {
    assert_subslice(input, field.name_bytes());
    assert_subslice(input, field.value());
    let _ = black_box(field.name());
    fwd += 1;
  }
  assert_eq!(fwd, count);
  assert_eq!(trailers.headers().rev().count(), count);
  for i in 0..count {
    assert!(trailers.get(i).is_some());
  }
  assert!(trailers.get(count).is_none());
  let _ = black_box(trailers.header("x-sum"));
  let _ = black_box(trailers.header_all("x-tag").count());
  let _ = write!(Sink, "{trailers:?}");
}

fuzz_target!(|data: &[u8]| {
  // 1) Differential consistency between `parse_chunk_size` and `parse_chunk`.
  let size_res = parse_chunk_size(data);
  let chunk_res = parse_chunk(data);

  match (&size_res, &chunk_res) {
    (Ok(Some(pcs)), Ok(Some(ParsedChunk::Last(last)))) => {
      assert!(pcs.is_last());
      assert_eq!(pcs.consumed(), last.consumed());
      assert!(last.consumed() <= data.len());
    }
    (Ok(Some(pcs)), Ok(Some(ParsedChunk::Data(slice)))) => {
      assert!(!pcs.is_last());
      assert_eq!(pcs.size(), slice.data().len() as u64);
      assert_eq!(pcs.consumed() + slice.data().len() + 2, slice.consumed());
      assert!(slice.consumed() <= data.len());
      assert_subslice(data, slice.data());
    }
    (Ok(Some(pcs)), Ok(None)) => {
      assert!(!pcs.is_last());
      assert!(pcs.consumed() <= data.len());
    }
    (Ok(Some(pcs)), Err(_)) => {
      assert!(!pcs.is_last());
    }
    (Ok(None), Ok(None)) => {}
    (Err(_), Err(_)) => {}
    other => panic!("parse_chunk_size / parse_chunk mismatch: {other:?}"),
  }

  // 2) Full chunk loop + trailer parse on the remaining tail.
  let mut rest = data;
  let mut slots = HeaderSlots::<64>::new();
  loop {
    match parse_chunk(rest) {
      Ok(Some(ParsedChunk::Data(slice))) => {
        assert!(slice.consumed() > 0 && slice.consumed() <= rest.len());
        assert_subslice(rest, slice.data());
        let _ = write!(Sink, "{slice:?}");
        rest = &rest[slice.consumed()..];
      }
      Ok(Some(ParsedChunk::Last(last))) => {
        assert!(last.consumed() > 0 && last.consumed() <= rest.len());
        let tail = &rest[last.consumed()..];
        match parse_chunk_trailers_into(tail, &mut slots) {
          Ok(Some(trailers)) => exercise_trailers(tail, &trailers),
          _ => assert!(slots.is_empty()),
        }
        let _ = black_box(slots.clone());
        break;
      }
      Ok(None) | Err(_) => break,
    }
  }

  // 3) Direct trailer-section fuzzing across fresh, reused, small, and zero slots.
  match parse_chunk_trailers_into(data, &mut slots) {
    Ok(Some(trailers)) => exercise_trailers(data, &trailers),
    _ => assert!(slots.is_empty()),
  }
  let _ = black_box(slots.clone());

  let mut small = HeaderSlots::<4>::new();
  match parse_chunk_trailers_into(data, &mut small) {
    Ok(Some(trailers)) => exercise_trailers(data, &trailers),
    _ => assert!(small.is_empty()),
  }
  let _ = black_box(small.clone());

  let mut zero = HeaderSlots::<0>::new();
  match parse_chunk_trailers_into(data, &mut zero) {
    Ok(Some(trailers)) => exercise_trailers(data, &trailers),
    _ => assert!(zero.is_empty()),
  }
  let _ = black_box(zero.clone());
});
