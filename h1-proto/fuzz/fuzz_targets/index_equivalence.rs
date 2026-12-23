//! The index-first head reader against the exact path and the frozen scalar
//! oracle, on every tier of this CPU in one process, as a request and as a
//! response: verdict, error, offset, head end, start line, framing, spans and
//! key fields.
//!
//! Raw input rarely begins with a start line. So the same bytes are read again
//! as field lines behind a valid one, whose length the input chooses: that moves
//! them across the edges of the 64-byte blocks. Then once more with limits near
//! the head's own size and count.
#![no_main]

use h1_proto::{__fuzz_oracle::assert_index_agrees, ParseOptions};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  let strict = ParseOptions::strict();
  assert_index_agrees(data, strict);

  let Some((&[pad, kind, bytes, fields], lines)) = data.split_first_chunk() else {
    return;
  };
  let mut head = Vec::with_capacity(lines.len() + 320);
  if kind & 1 == 0 {
    head.extend_from_slice(b"GET /");
    head.resize(head.len() + usize::from(pad), b'p');
    head.extend_from_slice(b" HTTP/1.1\r\nHost: h\r\n");
  } else {
    head.extend_from_slice(b"HTTP/1.1 200 ");
    head.resize(head.len() + usize::from(pad), b'p');
    head.extend_from_slice(b"\r\n");
  }
  head.extend_from_slice(lines);
  if kind & 2 != 0 {
    head.extend_from_slice(b"\r\n\r\n");
  }
  assert_index_agrees(&head, strict);

  let options = strict
    .with_max_head_bytes((head.len() + 8).saturating_sub(usize::from(bytes)))
    .with_max_headers(usize::from(fields) % 72)
    .with_leading_empty_lines(usize::from(kind >> 5));
  assert_index_agrees(&head, options);
});
