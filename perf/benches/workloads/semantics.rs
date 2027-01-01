//! W3 and W4: http-semantics' field grammar, and its multipart framer.
//!
//! # W3
//!
//! - `field_value_long` validates one long field value, a 4096-byte `Cookie` header's worth of
//!   name-value pairs, with `grammar::validate_field_value`; `n` is how many of its bytes.
//! - `accept_ranges` walks an `Accept` value of `n` media ranges through `media::accept`, every
//!   range's parameters and weight included. The ranges carry `q` weights and quoted parameter
//!   values, one of them holding a comma.
//! - `cache_control` reads a `Cache-Control` value of `n` directives. http-semantics has no
//!   reader of that field, so this is the reader a consumer writes over its grammar: the list
//!   split, then each directive's token, then its token or quoted-string value.
//! - `content_type` reads `n` `Content-Type` values through `media::media_type`, every
//!   parameter included.
//!
//! The lists are committed one member a line under `perf/fixtures/semantics/`, and joined with a
//! comma and a space as a sender writes them.
//!
//! # W4
//!
//! `multipart_binary` frames a `multipart/form-data` body of one file part whose content is `n`
//! bytes of the binary block, tiled: about one CR in every 256 bytes, each a place the framer
//! stops to ask whether a delimiter starts there, as it does on every compressed or encrypted
//! upload. Before the region the framer is checked to deliver all `n` bytes and end the body, so a
//! delimiter found inside the content would stop the row rather than shorten it.

use std::hint::black_box;

use http_semantics::{
  grammar::{self, ParamValue, QuotedScan},
  media, multipart,
};

use super::{BINARY, Region, join, lines, tile};

const LONG_VALUE: &[u8] = include_bytes!("../../fixtures/semantics/long_value.txt");
const ACCEPT: &str = include_str!("../../fixtures/semantics/accept.txt");
const CACHE_CONTROL: &str = include_str!("../../fixtures/semantics/cache_control.txt");
const CONTENT_TYPE: &str = include_str!("../../fixtures/semantics/content_type.txt");

/// A boundary as Chrome writes one.
const BOUNDARY: &[u8] = b"----WebKitFormBoundaryq2HkVQ8iB3dM4fXr";

/// A heap-backed byte slice aligned to a 64-byte cache-line boundary so
/// measurements do not drift with `.rodata` or allocator placement.
struct AlignedBytes {
  buf: Vec<u8>,
  start: usize,
  len: usize,
}

impl AlignedBytes {
  const ALIGN: usize = 64;

  fn from_slice(src: &[u8]) -> Self {
    let mut buf = vec![0u8; src.len() + Self::ALIGN];
    let addr = buf.as_ptr().addr();
    let start = (Self::ALIGN - (addr & (Self::ALIGN - 1))) & (Self::ALIGN - 1);
    buf[start..start + src.len()].copy_from_slice(src);
    let out = Self {
      buf,
      start,
      len: src.len(),
    };
    assert_eq!(out.as_slice().as_ptr().addr() % Self::ALIGN, 0);
    out
  }

  fn as_slice(&self) -> &[u8] {
    &self.buf[self.start..self.start + self.len]
  }
}

pub(super) fn field_value_long(n: usize, region: &mut Region<'_>) {
  let value = LONG_VALUE.trim_ascii_end();
  assert!(value.len() >= n, "the long value is {} bytes", value.len());
  let aligned = AlignedBytes::from_slice(&value[..n]);
  let value = aligned.as_slice();
  assert_eq!(grammar::validate_field_value(value), Ok(()));
  region(&mut || {
    black_box(grammar::validate_field_value(black_box(value)).is_ok());
  });
}

pub(super) fn accept_ranges(n: usize, region: &mut Region<'_>) {
  let aligned = AlignedBytes::from_slice(&join(ACCEPT, n, ", "));
  let value = aligned.as_slice();
  assert_eq!(read_accept(value).0, n);
  region(&mut || {
    black_box(read_accept(black_box(value)));
  });
}

pub(super) fn cache_control(n: usize, region: &mut Region<'_>) {
  let aligned = AlignedBytes::from_slice(&join(CACHE_CONTROL, n, ", "));
  let value = aligned.as_slice();
  assert_eq!(read_cache_control(value).0, n);
  region(&mut || {
    black_box(read_cache_control(black_box(value)));
  });
}

pub(super) fn content_type(n: usize, region: &mut Region<'_>) {
  let owned: Vec<AlignedBytes> = lines(CONTENT_TYPE)
    .take(n)
    .map(|line| AlignedBytes::from_slice(line.as_bytes()))
    .collect();
  let values: Vec<&[u8]> = owned.iter().map(AlignedBytes::as_slice).collect();
  assert_eq!(values.len(), n);
  assert!(read_content_types(&values) > 0);
  region(&mut || {
    black_box(read_content_types(black_box(&values)));
  });
}

pub(super) fn multipart_binary(n: usize, region: &mut Region<'_>) {
  let mut raw = Vec::with_capacity(n + 256);
  raw.extend_from_slice(b"--");
  raw.extend_from_slice(BOUNDARY);
  raw.extend_from_slice(
    b"\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"capture.bin\"\r\n\
      Content-Type: application/octet-stream\r\n\r\n",
  );
  raw.extend_from_slice(&tile(BINARY, n));
  raw.extend_from_slice(b"\r\n--");
  raw.extend_from_slice(BOUNDARY);
  raw.extend_from_slice(b"--\r\n");
  let aligned = AlignedBytes::from_slice(&raw);
  let body = aligned.as_slice();
  assert_eq!(
    frame(body),
    n,
    "the framer delivers the whole payload as one part's content"
  );
  region(&mut || {
    black_box(frame(black_box(body)));
  });
}

/// The ranges `value` holds, and the lengths of everything read out of them, summed.
fn read_accept(value: &[u8]) -> (usize, usize) {
  let mut ranges = 0;
  let mut seen = 0;
  for range in media::accept([value]) {
    let range = range.expect("the perf Accept value is one http-semantics reads");
    ranges += 1;
    seen += range.ty().map_or(1, str::len)
      + range.subtype().map_or(1, str::len)
      + usize::from(range.weight().thousandths());
    for param in range.params() {
      let (name, value) = param.expect("the perf Accept parameters are well formed");
      seen += name.len() + param_len(value);
    }
  }
  (ranges, seen)
}

/// The directives `value` holds, and the lengths of their names and values, summed.
fn read_cache_control(value: &[u8]) -> (usize, usize) {
  let mut directives = 0;
  let mut seen = 0;
  for directive in grammar::list_elements(value) {
    let name = grammar::token_end(directive, 0).expect("every perf directive opens with a token");
    let end = match directive.get(name) {
      None => name,
      Some(b'=') => {
        let at = name + 1;
        if directive.get(at) == Some(&b'"') {
          match grammar::scan_quoted(directive, at + 1, false) {
            QuotedScan::Closed(end) => end,
            other => panic!("a perf directive's quoted value reads as {other:?}"),
          }
        } else {
          grammar::token_end(directive, at).expect("a perf directive's value is a token")
        }
      }
      Some(_) => panic!("a perf directive's name is followed by something other than `=`"),
    };
    assert_eq!(
      end,
      directive.len(),
      "a perf directive holds nothing after its value"
    );
    directives += 1;
    seen += end;
  }
  (directives, seen)
}

/// The lengths of everything read out of `values`, each a `Content-Type` value, summed.
fn read_content_types(values: &[&[u8]]) -> usize {
  let mut seen = 0;
  for &value in values {
    let media = media::media_type(value).expect("the perf Content-Type values are media types");
    seen += media.ty().len() + media.subtype().len();
    for param in media.params() {
      let (name, value) = param.expect("the perf Content-Type parameters are well formed");
      seen += name.len() + param_len(value);
    }
  }
  seen
}

/// A parameter value's length as sent.
fn param_len(value: ParamValue<'_>) -> usize {
  match value {
    ParamValue::Token(bytes) | ParamValue::Quoted(bytes) => bytes.len(),
    _ => 0,
  }
}

/// The content bytes the framer delivers out of `body`; panics unless the body ends.
fn frame(body: &[u8]) -> usize {
  let mut framer = multipart::Framer::new(BOUNDARY, 1024).expect("the perf boundary is valid");
  let mut events = framer.feed(body);
  let mut content = 0;
  let mut ended = false;
  while let Some(event) = events.next() {
    match event.expect("the perf multipart body frames") {
      multipart::Event::Data(data) => content += data.len(),
      multipart::Event::End => ended = true,
      _ => {}
    }
  }
  assert!(ended, "the perf multipart body ends at its close-delimiter");
  content
}
