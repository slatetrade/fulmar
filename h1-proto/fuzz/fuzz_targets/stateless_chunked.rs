//! Fuzz: `parse_chunk_size`, `parse_chunk_data_end`, `parse_chunk`, and
//! `parse_chunk_trailers_into` must never panic, must enforce `max_data` and
//! trailer caps, and must agree across single-slice and streaming chunk loops.
#![no_main]

use h1_proto::{
  H1Error, HeaderSlots, MAX_HEADERS, ParsedChunk, SuggestedStatus, parse_chunk,
  parse_chunk_data_end, parse_chunk_size, parse_chunk_trailers_into,
};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};

fuzz_target!(|data: &[u8]| {
  let _ = parse_chunk_size(data);
  let _ = parse_chunk_data_end(data);

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  match parse_chunk_trailers_into(data, &mut slots) {
    Ok(Some(trailers)) => {
      assert!(trailers.consumed() <= data.len());
      assert_eq!(trailers.headers().count(), trailers.header_count());
      let _ = trailers.header("x-sum");
    }
    Ok(None) | Err(_) => {
      assert!(slots.is_empty());
    }
  }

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
        let _ = parse_chunk_trailers_into(&wire[at_chunk..], &mut slots);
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
