//! Fuzz: `parse_chunk_size`, `parse_chunk_data_end`, `parse_chunk`, and
//! `parse_chunk_trailers_into` must never panic, must enforce `max_data` and
//! trailer caps, must hand out only bytes of their input, must agree with each
//! other on a size line, and must agree across single-slice and streaming chunk
//! loops.
#![no_main]

use core::fmt::Write;
use std::hint::black_box;

use h1_proto::{
  H1Error, HeaderSlots, MAX_HEADERS, ParsedChunk, ParsedChunkTrailers, SuggestedStatus,
  parse_chunk, parse_chunk_data_end, parse_chunk_size, parse_chunk_trailers_into,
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

fn exercise_trailers(input: &[u8], trailers: &ParsedChunkTrailers<'_, '_>) {
  assert!(trailers.consumed() <= input.len());
  let count = trailers.header_count();
  assert_eq!(trailers.is_empty(), count == 0);
  let mut walked = 0usize;
  for field in trailers.headers() {
    assert_eq!(field.name().as_bytes(), field.name_bytes());
    assert_subslice(input, field.name_bytes());
    assert_subslice(input, field.value());
    walked += 1;
  }
  assert_eq!(walked, count);
  assert_eq!(trailers.headers().rev().count(), count);
  assert!((0..count).all(|i| trailers.get(i).is_some()));
  assert!(trailers.get(count).is_none());
  let _ = black_box(trailers.header("x-sum"));
  let _ = black_box(trailers.header_all("x-tag").count());
  let _ = write!(Sink, "{trailers:?}");
}

fn check_trailers<const N: usize>(input: &[u8], slots: &mut HeaderSlots<N>) {
  match parse_chunk_trailers_into(input, slots) {
    Ok(Some(trailers)) => exercise_trailers(input, &trailers),
    Ok(None) | Err(_) => assert!(slots.is_empty()),
  }
  assert_eq!(slots.clone().len(), slots.len());
}

fuzz_target!(|data: &[u8]| {
  let _ = parse_chunk_data_end(data);

  // `parse_chunk_size` and `parse_chunk` read a size line the same way. No bound
  // on the data here, so that the two can only differ over what follows it.
  let size = parse_chunk_size(data);
  let chunk = parse_chunk(data, usize::MAX);
  match (&size, &chunk) {
    (Ok(Some(sz)), Ok(Some(ParsedChunk::Last(last)))) => {
      assert!(sz.is_last());
      assert_eq!(sz.consumed(), last.consumed());
      assert!(last.consumed() <= data.len());
    }
    (Ok(Some(sz)), Ok(Some(ParsedChunk::Data(slice)))) => {
      assert!(!sz.is_last());
      assert_eq!(sz.size(), slice.data().len() as u64);
      assert_eq!(sz.consumed() + slice.data().len() + 2, slice.consumed());
      assert!(slice.consumed() <= data.len());
      assert_subslice(data, slice.data());
    }
    (Ok(Some(sz)), Ok(None)) => {
      assert!(!sz.is_last());
      assert!(sz.consumed() <= data.len());
    }
    (Ok(Some(sz)), Err(_)) => assert!(!sz.is_last()),
    (Ok(None), Ok(None)) | (Err(_), Err(_)) => {}
    other => panic!("parse_chunk_size / parse_chunk mismatch: {other:?}"),
  }

  // The chunk loop with no bound, then the trailer section behind the last chunk.
  let mut rest = data;
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  loop {
    match parse_chunk(rest, usize::MAX) {
      Ok(Some(ParsedChunk::Data(slice))) => {
        assert!(slice.consumed() > 0 && slice.consumed() <= rest.len());
        assert_subslice(rest, slice.data());
        let _ = write!(Sink, "{slice:?}");
        rest = &rest[slice.consumed()..];
      }
      Ok(Some(ParsedChunk::Last(last))) => {
        assert!(last.consumed() > 0 && last.consumed() <= rest.len());
        check_trailers(&rest[last.consumed()..], &mut slots);
        break;
      }
      Ok(None) | Err(_) => break,
    }
  }

  // The input as a trailer section, into reused, small and empty slots.
  check_trailers(data, &mut slots);
  check_trailers(data, &mut HeaderSlots::<4>::new());
  check_trailers(data, &mut HeaderSlots::<0>::new());

  let mut u = Unstructured::new(data);
  let Ok(max_data) = u.int_in_range(0usize..=4096) else {
    return;
  };
  let wire = u.take_rest();

  // Compare bounded `parse_chunk` loop with `parse_chunk_size` + `parse_chunk_data_end`.
  let mut at_chunk = 0usize;
  let mut at_stream = 0usize;
  while at_chunk <= wire.len() {
    let rest = &wire[at_chunk..];
    let chunk_res = parse_chunk(rest, max_data);
    let size_res = parse_chunk_size(&wire[at_stream..]);

    match chunk_res {
      Ok(Some(ParsedChunk::Data(slice))) => {
        assert!(slice.data().len() <= max_data);
        let sz = size_res
          .expect("parse_chunk_size agrees on valid line")
          .expect("parse_chunk_size is Some");
        assert_eq!(usize::try_from(sz.size()).ok(), Some(slice.data().len()));
        let data_start = at_stream + sz.consumed();
        let data_end = data_start + slice.data().len();
        assert_eq!(&wire[data_start..data_end], slice.data());
        assert_eq!(parse_chunk_data_end(&wire[data_end..]), Ok(Some(2)));
        at_chunk += slice.consumed();
        at_stream = data_end + 2;
        assert_eq!(at_chunk, at_stream);
      }
      Ok(Some(ParsedChunk::Last(last))) => {
        let sz = size_res
          .expect("parse_chunk_size agrees on last-chunk")
          .expect("parse_chunk_size is Some");
        assert!(sz.is_last());
        assert_eq!(sz.consumed(), last.consumed());
        at_chunk += last.consumed();
        check_trailers(&wire[at_chunk..], &mut slots);
        break;
      }
      Err(err @ H1Error::ChunkTooLarge(limit)) => {
        assert_eq!(limit, max_data);
        assert_eq!(err.suggested_status(), SuggestedStatus::ContentTooLarge);
        let sz = size_res
          .expect("ChunkTooLarge only fires after a valid size line")
          .expect("complete size line");
        assert!(usize::try_from(sz.size()).map_or(true, |n| n > max_data));
        break;
      }
      Ok(None) | Err(_) => break,
    }
  }
});
