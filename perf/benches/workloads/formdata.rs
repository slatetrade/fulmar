//! W5: formdata-proto reads a whole `multipart/form-data` body.
//!
//! Each region builds a reader from the request's `Content-Type`, as a server does per request,
//! feeds it the whole body in one buffer, and walks every event. For each part it decodes the
//! name and the filename into chunks, which is where the escapes are undone; for each piece of
//! content it takes the length.
//!
//! - `form_dispositions` is `n` parts, each with one of the sixteen `Content-Disposition` values
//!   committed in `perf/fixtures/formdata/dispositions.txt`, and five bytes of content. The
//!   values are what the encoders in use write: quoted names, a token name, filenames with
//!   backslash escapes, with percent escapes for a quote and a line break, a Windows path, an
//!   empty filename, a `name*` in RFC 8187 form, and the `filename` and `filename*` pair .NET
//!   writes.
//! - `form_fields_and_file` is `n` text fields from `perf/fixtures/formdata/fields.txt`, and
//!   after every eighth of them a 2 KiB file part from the binary block: a form a person filled in
//!   and attached a scan to.

use std::hint::black_box;

use formdata_proto::{Event, FormData, Limits};

use super::{BINARY, Region, lines, tile};

const DISPOSITIONS: &str = include_str!("../../fixtures/formdata/dispositions.txt");
const FIELDS: &str = include_str!("../../fixtures/formdata/fields.txt");

/// The request's `Content-Type`, with a boundary as Chrome writes one.
const CONTENT_TYPE: &[u8] = b"multipart/form-data; boundary=----WebKitFormBoundaryq2HkVQ8iB3dM4fXr";
const BOUNDARY: &[u8] = b"----WebKitFormBoundaryq2HkVQ8iB3dM4fXr";

/// The size of each file part in `form_fields_and_file`.
const FILE: usize = 2048;

pub(super) fn form_dispositions(n: usize, region: &mut Region<'_>) {
  let mut body = Vec::new();
  let mut parts = 0;
  for disposition in lines(DISPOSITIONS).take(n) {
    let content_type = disposition
      .contains("filename")
      .then_some(b"application/octet-stream".as_slice());
    push_part(&mut body, disposition.as_bytes(), content_type, b"value");
    parts += 1;
  }
  assert_eq!(
    parts, n,
    "the dispositions fixture holds fewer than {n} lines"
  );
  push_close(&mut body);
  assert_eq!(read_form(&body).0, n);
  region(&mut || {
    black_box(read_form(black_box(&body)));
  });
}

pub(super) fn form_fields_and_file(n: usize, region: &mut Region<'_>) {
  let file = tile(BINARY, FILE);
  let mut body = Vec::new();
  let mut parts = 0;
  for (index, line) in lines(FIELDS).take(n).enumerate() {
    let (name, value) = line
      .split_once('\t')
      .expect("each perf form field is a name, a tab and a value");
    let disposition = format!("form-data; name=\"{name}\"");
    push_part(&mut body, disposition.as_bytes(), None, value.as_bytes());
    parts += 1;
    if (index + 1).is_multiple_of(8) {
      let disposition = format!("form-data; name=\"scan\"; filename=\"scan-{index:02}.bin\"");
      push_part(
        &mut body,
        disposition.as_bytes(),
        Some(b"application/octet-stream".as_slice()),
        &file,
      );
      parts += 1;
    }
  }
  push_close(&mut body);
  assert_eq!(read_form(&body).0, parts);
  region(&mut || {
    black_box(read_form(black_box(&body)));
  });
}

/// The parts `body` holds, and the lengths of their decoded names and filenames and of their
/// content, summed; panics unless the form ends.
fn read_form(body: &[u8]) -> (usize, usize) {
  let mut form =
    FormData::from_content_type(CONTENT_TYPE, Limits::new()).expect("the perf Content-Type reads");
  let mut events = form.feed(body);
  let mut parts = 0;
  let mut seen = 0;
  let mut ended = false;
  while let Some(event) = events.next() {
    match event.expect("the perf form is one formdata-proto reads") {
      Event::Part(part) => {
        parts += 1;
        for value in [part.name(), part.filename()].into_iter().flatten() {
          seen += value.decoded().map(<[u8]>::len).sum::<usize>();
        }
      }
      Event::Data(data) => seen += data.len(),
      Event::End => ended = true,
      _ => {}
    }
  }
  assert!(ended, "the perf form ends at its close-delimiter");
  (parts, seen)
}

/// Appends one part: its delimiter line, its head, and its content.
fn push_part(body: &mut Vec<u8>, disposition: &[u8], content_type: Option<&[u8]>, content: &[u8]) {
  body.extend_from_slice(b"--");
  body.extend_from_slice(BOUNDARY);
  body.extend_from_slice(b"\r\nContent-Disposition: ");
  body.extend_from_slice(disposition);
  body.extend_from_slice(b"\r\n");
  if let Some(content_type) = content_type {
    body.extend_from_slice(b"Content-Type: ");
    body.extend_from_slice(content_type);
    body.extend_from_slice(b"\r\n");
  }
  body.extend_from_slice(b"\r\n");
  body.extend_from_slice(content);
  body.extend_from_slice(b"\r\n");
}

/// Appends the close-delimiter line.
fn push_close(body: &mut Vec<u8>) {
  body.extend_from_slice(b"--");
  body.extend_from_slice(BOUNDARY);
  body.extend_from_slice(b"--\r\n");
}
