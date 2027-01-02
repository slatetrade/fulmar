#![forbid(unsafe_code)]

use formdata_proto::{Event, FormData, FormDataError, Limits};
use http_semantics::multipart::MultipartError;
use std::time::{Duration, Instant};

struct StackBuf<const N: usize> {
  buf: [u8; N],
  len: usize,
}

impl<const N: usize> StackBuf<N> {
  const fn new() -> Self {
    Self {
      buf: [0u8; N],
      len: 0,
    }
  }

  fn push_bytes(&mut self, bytes: &[u8]) {
    let end = self.len + bytes.len();
    assert!(end <= N, "stack buffer overflow");
    self.buf[self.len..end].copy_from_slice(bytes);
    self.len = end;
  }

  fn push_usize(&mut self, mut n: usize) {
    if n == 0 {
      self.push_bytes(b"0");
      return;
    }
    let mut digits = [0u8; 20];
    let mut pos = digits.len();
    while n > 0 {
      pos -= 1;
      digits[pos] = b'0' + (n % 10) as u8;
      n /= 10;
    }
    self.push_bytes(&digits[pos..]);
  }

  fn as_slice(&self) -> &[u8] {
    &self.buf[..self.len]
  }
}

#[test]
fn formdata_parses_many_unused_rfc2231_continuations_on_stack_without_alloc() {
  let count = if cfg!(miri) { 256usize } else { 4_096usize };

  let mut ct = StackBuf::<49_152>::new();
  ct.push_bytes(b"multipart/form-data; boundary=B");
  for i in 0..count {
    ct.push_bytes(b"; p*");
    ct.push_usize(i);
    ct.push_bytes(b"=a");
  }

  let mut body = StackBuf::<49_152>::new();
  body.push_bytes(b"--B\r\nContent-Disposition: form-data; name=\"field\"; filename=\"doc.txt\"");
  for i in 0..count {
    body.push_bytes(b"; p*");
    body.push_usize(i);
    body.push_bytes(b"=a");
  }
  body.push_bytes(b"\r\n\r\npayload\r\n--B--\r\n");

  let limits = Limits::new().with_max_part_head_bytes(49_152);

  // Contiguous path: zero heap allocation, borrowed head directly from stack input.
  let mut contiguous =
    FormData::from_content_type(ct.as_slice(), limits).expect("valid Content-Type");
  let mut got_part = false;
  let mut got_part_end = false;
  let mut got_end = false;
  let mut data_buf = StackBuf::<32>::new();
  {
    let mut events = contiguous.feed(body.as_slice());
    while let Some(ev) = events.next() {
      match ev.expect("valid contiguous form event") {
        Event::Part(part) => {
          assert!(!got_part);
          assert_eq!(part.name().expect("part name").raw(), b"field");
          assert_eq!(part.filename().expect("part filename").raw(), b"doc.txt");
          got_part = true;
        }
        Event::Data(chunk) => data_buf.push_bytes(chunk),
        Event::PartEnd => got_part_end = true,
        Event::End => got_end = true,
      }
    }
  }
  assert!(contiguous.finish().next().is_none());
  assert!(got_part && got_part_end && got_end);
  assert_eq!(data_buf.as_slice(), b"payload");

  // Discontiguous path with stack-owned scratch buffer fed in 1 KiB pieces.
  let mut streamed = FormData::from_content_type_with_scratch(ct.as_slice(), [0u8; 49_152], limits)
    .expect("valid Content-Type with stack scratch");
  let mut got_part = false;
  let mut got_part_end = false;
  let mut got_end = false;
  let mut data_buf = StackBuf::<32>::new();
  for piece in body.as_slice().chunks(1_024) {
    let mut events = streamed.feed(piece);
    while let Some(ev) = events.next() {
      match ev.expect("valid streamed form event") {
        Event::Part(part) => {
          assert!(!got_part);
          assert_eq!(part.name().expect("part name").raw(), b"field");
          assert_eq!(part.filename().expect("part filename").raw(), b"doc.txt");
          got_part = true;
        }
        Event::Data(chunk) => data_buf.push_bytes(chunk),
        Event::PartEnd => got_part_end = true,
        Event::End => got_end = true,
      }
    }
  }
  assert!(streamed.finish().next().is_none());
  assert!(got_part && got_part_end && got_end);
  assert_eq!(data_buf.as_slice(), b"payload");

  // Repeated RFC 2231 filename continuations are rejected cleanly without allocating.
  let mut bad =
    FormData::from_content_type(b"multipart/form-data; boundary=B", Limits::new()).expect("valid");
  let bad_body =
    b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename*0=\"a\"; filename*1=\"b\"\r\n\r\nx\r\n--B--\r\n";
  let err = bad
    .feed(bad_body)
    .next()
    .expect("error event expected")
    .unwrap_err();
  assert_eq!(err, FormDataError::RepeatedFilename);
}

#[test]
fn formdata_content_type_and_disposition_parsing_is_linear_time() {
  let n = if cfg!(miri) { 256usize } else { 16_384usize };
  let semis = if cfg!(miri) { 512usize } else { 32_768usize };

  // Crafted Content-Type with thousands of quoted parameters carrying semicolons and escapes.
  let mut ct_quoted = Vec::with_capacity(n * 24 + 48);
  ct_quoted.extend_from_slice(b"multipart/form-data");
  for i in 0..n {
    ct_quoted.extend_from_slice(b"; p");
    ct_quoted.extend_from_slice(i.to_string().as_bytes());
    ct_quoted.extend_from_slice(b"=\"a;b;\\\"c\\\\;d\"");
  }
  ct_quoted.extend_from_slice(b"; boundary=B");

  // Content-Type packed with thousands of empty semicolon slots.
  let mut ct_semis = Vec::with_capacity(semis + 48);
  ct_semis.extend_from_slice(b"multipart/form-data");
  ct_semis.resize(ct_semis.len() + semis, b';');
  ct_semis.extend_from_slice(b"boundary=B");

  // Content-Disposition with thousands of quoted parameters containing semicolons and escapes.
  let mut disp_quoted_body = Vec::with_capacity(n * 24 + 128);
  disp_quoted_body.extend_from_slice(b"--B\r\nContent-Disposition: form-data");
  for i in 0..n {
    disp_quoted_body.extend_from_slice(b"; p");
    disp_quoted_body.extend_from_slice(i.to_string().as_bytes());
    disp_quoted_body.extend_from_slice(b"=\"a;b;\\\"c\\\\;d\"");
  }
  disp_quoted_body
    .extend_from_slice(b"; name=\"target\"; filename=\"report.txt\"\r\n\r\nbody\r\n--B--\r\n");

  // Content-Disposition with thousands of short semicolon-delimited parameters.
  let mut disp_many_semis_body = Vec::with_capacity(n * 6 + 96);
  disp_many_semis_body.extend_from_slice(b"--B\r\nContent-Disposition: form-data");
  for _ in 0..n {
    disp_many_semis_body.extend_from_slice(b"; a=1");
  }
  disp_many_semis_body.extend_from_slice(b"; name=\"k\"\r\n\r\nv\r\n--B--\r\n");

  // Malformed Content-Disposition ending with an unterminated quote after thousands of params.
  let mut disp_unterminated_body = Vec::with_capacity(n * 24 + 96);
  disp_unterminated_body.extend_from_slice(b"--B\r\nContent-Disposition: form-data");
  for i in 0..n {
    disp_unterminated_body.extend_from_slice(b"; p");
    disp_unterminated_body.extend_from_slice(i.to_string().as_bytes());
    disp_unterminated_body.extend_from_slice(b"=\"a;b;\\\"c\\\\;d\"");
  }
  disp_unterminated_body.extend_from_slice(b"; name=\"unclosed\r\n\r\nbody\r\n--B--\r\n");

  let tiny_body = b"--B\r\nContent-Disposition: form-data; name=\"ok\"\r\n\r\nhi\r\n--B--\r\n";
  let big_limits = Limits::new().with_max_part_head_bytes(usize::MAX);

  let start = Instant::now();

  let mut f1 =
    FormData::from_content_type(&ct_quoted, Limits::new()).expect("quoted Content-Type parses");
  assert!(matches!(
    f1.feed(tiny_body).next(),
    Some(Ok(Event::Part(_)))
  ));

  let mut f2 =
    FormData::from_content_type(&ct_semis, Limits::new()).expect("semicolon Content-Type parses");
  assert!(matches!(
    f2.feed(tiny_body).next(),
    Some(Ok(Event::Part(_)))
  ));

  let mut f3 = FormData::from_content_type(b"multipart/form-data; boundary=B", big_limits)
    .expect("valid form");
  let mut saw_part = false;
  let mut saw_data = false;
  let mut saw_end = false;
  {
    let mut events = f3.feed(&disp_quoted_body);
    while let Some(ev) = events.next() {
      match ev.expect("valid quoted disposition event") {
        Event::Part(part) => {
          assert_eq!(part.name().expect("name").raw(), b"target");
          assert_eq!(part.filename().expect("filename").raw(), b"report.txt");
          saw_part = true;
        }
        Event::Data(data) => {
          assert_eq!(data, b"body");
          saw_data = true;
        }
        Event::PartEnd => {}
        Event::End => saw_end = true,
      }
    }
  }
  assert!(saw_part && saw_data && saw_end);

  let mut f4 = FormData::from_content_type(b"multipart/form-data; boundary=B", big_limits)
    .expect("valid form");
  match f4.feed(&disp_many_semis_body).next() {
    Some(Ok(Event::Part(part))) => assert_eq!(part.name().expect("name").raw(), b"k"),
    other => panic!("expected Part for many semicolon params, got {other:?}"),
  }

  let mut f5 = FormData::from_content_type(b"multipart/form-data; boundary=B", big_limits)
    .expect("valid form");
  let err = f5
    .feed(&disp_unterminated_body)
    .next()
    .expect("error expected for unterminated quote")
    .unwrap_err();
  assert_eq!(err, FormDataError::MalformedDisposition);

  if !cfg!(miri) {
    let elapsed = start.elapsed();
    assert!(
      elapsed < Duration::from_secs(2),
      "formdata parsing exceeded linear time bound: {elapsed:?}"
    );
  }
}

#[test]
fn formdata_rejects_structured_syntax_suffix_and_empty_boundary() {
  let limits = Limits::new().with_max_part_head_bytes(256);

  // Subtypes carrying a structured syntax suffix (RFC 9110 §8.3.1 / RFC 6838) are not form-data.
  for bad_subtype in [
    b"multipart/form-data+json; boundary=x".as_slice(),
    b"multipart/form-data+xml; boundary=x",
    b"MULTIPART/FORM-DATA+JSON; boundary=x",
    b"multipart/form-data+cbor; boundary=\"x\"",
    b"multipart/form-data-extra; boundary=x",
  ] {
    assert_eq!(
      FormData::from_content_type(bad_subtype, limits).unwrap_err(),
      FormDataError::NotFormData,
      "contiguous reader must reject {bad_subtype:?}"
    );
    assert_eq!(
      FormData::from_content_type_with_scratch(bad_subtype, [0u8; 256], limits).unwrap_err(),
      FormDataError::NotFormData,
      "scratch reader must reject {bad_subtype:?}"
    );
  }

  // Empty, whitespace-only, missing-value, and duplicate-empty boundary parameters are rejected.
  for (bad_boundary, expected) in [
    (
      b"multipart/form-data; boundary=\"\"".as_slice(),
      FormDataError::Framing(MultipartError::InvalidBoundary),
    ),
    (
      b"multipart/form-data; boundary=\" \"",
      FormDataError::Framing(MultipartError::InvalidBoundary),
    ),
    (
      b"multipart/form-data; boundary=",
      FormDataError::ContentType,
    ),
    (b"multipart/form-data; boundary", FormDataError::ContentType),
    (
      b"multipart/form-data; boundary=x; boundary=\"\"",
      FormDataError::RepeatedBoundary,
    ),
  ] {
    assert_eq!(
      FormData::from_content_type(bad_boundary, limits).unwrap_err(),
      expected,
      "contiguous reader must reject {bad_boundary:?}"
    );
    assert_eq!(
      FormData::from_content_type_with_scratch(bad_boundary, [0u8; 256], limits).unwrap_err(),
      expected,
      "scratch reader must reject {bad_boundary:?}"
    );
  }

  // Positive control: plain multipart/form-data with a non-empty boundary reads cleanly.
  let mut ok =
    FormData::from_content_type(b"multipart/form-data; boundary=x", limits).expect("valid header");
  let body = b"--x\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--x--\r\n";
  let mut saw_part = false;
  let mut saw_data = false;
  let mut saw_end = false;
  {
    let mut events = ok.feed(body);
    while let Some(ev) = events.next() {
      match ev.expect("valid event") {
        Event::Part(part) => {
          assert_eq!(part.name().expect("name").raw(), b"k");
          saw_part = true;
        }
        Event::Data(data) => {
          assert_eq!(data, b"v");
          saw_data = true;
        }
        Event::PartEnd => {}
        Event::End => saw_end = true,
      }
    }
  }
  assert!(ok.finish().next().is_none());
  assert!(saw_part && saw_data && saw_end);
}
