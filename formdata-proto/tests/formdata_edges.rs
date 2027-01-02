//! Integration tests for RFC 7578 `multipart/form-data` Content-Type checking,
//! boundary validation, Content-Disposition parsing and escaping, raw part
//! payload preservation, and resource limit edges.

#![forbid(unsafe_code)]

use formdata_proto::{Event, Flavour, FormData, FormDataError, Limits, PartContentType};
use http_semantics::{grammar::ParamValue, multipart::MultipartError};

fn decode_val(val: formdata_proto::DispositionValue<'_>) -> Vec<u8> {
  let mut buf = vec![0u8; val.raw().len() + 16];
  let out = val.decode_into(&mut buf).expect("decode_into");
  out.to_vec()
}

#[test]
fn content_type_rejects_empty_unquoted_boundary_non_multipart_and_structured_subtypes() {
  let limits = Limits::new().with_max_part_head_bytes(256);

  for bad_ct in [
    b"multipart/form-data; boundary=".as_slice(),
    b"multipart/form-data; boundary=a; boundary=".as_slice(),
  ] {
    assert_eq!(
      FormData::from_content_type_with_scratch(bad_ct, [0u8; 256], limits).unwrap_err(),
      FormDataError::ContentType,
      "empty unquoted boundary in {:?} must fail with ContentType",
      core::str::from_utf8(bad_ct)
    );
  }

  for non_form in [
    b"text/plain; boundary=abc".as_slice(),
    b"text/form-data; boundary=abc".as_slice(),
    b"multipart/form-data+json; boundary=abc".as_slice(),
    b"multipart/form-data+xml; boundary=a; boundary=b".as_slice(),
  ] {
    assert_eq!(
      FormData::from_content_type_with_scratch(non_form, [0u8; 256], limits).unwrap_err(),
      FormDataError::NotFormData,
      "non-form-data media type {:?} must fail with NotFormData",
      core::str::from_utf8(non_form)
    );
  }
}

#[test]
fn boundary_rejects_separate_cr_lf_non_ascii_and_invalid_bchars() {
  let limits = Limits::new().with_max_part_head_bytes(256);

  for bad in [
    b"a\rb".as_slice(),
    b"a\nb".as_slice(),
    b"a\x00b".as_slice(),
    b"a\x7fb".as_slice(),
    b"a\x80b".as_slice(),
    b"a\xffb".as_slice(),
    b"a!b".as_slice(),
    b"a\"b".as_slice(),
    b"a;b".as_slice(),
    b"a<b>c".as_slice(),
    b"a@b".as_slice(),
    b"a[b]".as_slice(),
    b"a\\b".as_slice(),
  ] {
    assert_eq!(
      FormData::from_boundary_with_scratch(bad, Flavour::Form, [0u8; 256], limits).unwrap_err(),
      FormDataError::Framing(MultipartError::InvalidBoundary),
      "boundary {bad:?} must be rejected"
    );
  }
}

#[test]
fn content_disposition_accepts_mixed_and_uppercase_lone_filename_parameter() {
  let limits = Limits::new().with_max_part_head_bytes(256);
  let mut form = FormData::from_content_type_with_scratch(
    b"multipart/form-data; boundary=B",
    [0u8; 256],
    limits,
  )
  .expect("valid form");

  let body = concat!(
    "--B\r\n",
    "Content-Disposition: form-data; name=\"up1\"; FILENAME=\"report.txt\"\r\n",
    "\r\n",
    "one\r\n",
    "--B\r\n",
    "Content-Disposition: form-data; NAME=\"up2\"; FileName=\"Mixed.bin\"\r\n",
    "\r\n",
    "two\r\n",
    "--B--\r\n",
  );

  let mut seen: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
  let mut ended = false;
  let mut events = form.feed(body.as_bytes());
  while let Some(ev) = events.next() {
    match ev.expect("valid part") {
      Event::Part(part) => {
        let name = decode_val(part.name().expect("name"));
        let filename = part.filename().map(decode_val);
        seen.push((name, filename));
      }
      Event::End => ended = true,
      Event::Data(_) | Event::PartEnd => {}
    }
  }
  drop(events);
  assert!(form.finish().next().is_none());
  assert!(ended);
  assert_eq!(
    seen,
    vec![
      (b"up1".to_vec(), Some(b"report.txt".to_vec())),
      (b"up2".to_vec(), Some(b"Mixed.bin".to_vec())),
    ]
  );
}

#[test]
fn content_disposition_unescapes_consecutive_quotes_and_escapes_in_name() {
  let limits = Limits::new().with_max_part_head_bytes(256);
  let mut form = FormData::from_content_type_with_scratch(
    b"multipart/form-data; boundary=B",
    [0u8; 256],
    limits,
  )
  .expect("valid form");

  let body = concat!(
    "--B\r\n",
    "Content-Disposition: form-data; name=\"a\\\"\\\"b\"; filename=\"x\\\"\\\"y.txt\"\r\n",
    "\r\n",
    "1\r\n",
    "--B\r\n",
    "Content-Disposition: form-data; name=\"dir\\\\file\"; filename=\"e\\\\\\\"f.txt\"\r\n",
    "\r\n",
    "2\r\n",
    "--B--\r\n",
  );

  let mut seen: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
  let mut events = form.feed(body.as_bytes());
  while let Some(ev) = events.next() {
    if let Event::Part(part) = ev.expect("valid escapes") {
      seen.push((
        decode_val(part.name().expect("name")),
        decode_val(part.filename().expect("filename")),
      ));
    }
  }
  drop(events);
  assert!(form.finish().next().is_none());
  assert_eq!(
    seen,
    vec![
      (b"a\"\"b".to_vec(), b"x\"\"y.txt".to_vec()),
      (b"dir\\file".to_vec(), b"e\\\"f.txt".to_vec()),
    ]
  );
}

#[test]
fn content_disposition_rejects_identical_duplicate_name_parameters() {
  let limits = Limits::new().with_max_part_head_bytes(256);

  for disp in [
    b"Content-Disposition: form-data; name=\"a\"; name=\"a\"".as_slice(),
    b"Content-Disposition: form-data; name=\"a\"; NAME=\"a\"".as_slice(),
  ] {
    let mut form = FormData::from_content_type_with_scratch(
      b"multipart/form-data; boundary=B",
      [0u8; 256],
      limits,
    )
    .expect("valid form");
    let mut body = Vec::new();
    body.extend_from_slice(b"--B\r\n");
    body.extend_from_slice(disp);
    body.extend_from_slice(b"\r\n\r\nhi\r\n--B--\r\n");

    let mut events = form.feed(&body);
    assert!(matches!(
      events.next(),
      Some(Err(FormDataError::RepeatedName))
    ));
  }
}

#[test]
fn lone_filename_preserves_unix_and_windows_directory_paths_verbatim() {
  let limits = Limits::new().with_max_part_head_bytes(256);
  let mut form = FormData::from_content_type_with_scratch(
    b"multipart/form-data; boundary=B",
    [0u8; 256],
    limits,
  )
  .expect("valid form");

  let body = concat!(
    "--B\r\n",
    "Content-Disposition: form-data; name=\"f1\"; filename=\"/tmp/file.txt\"\r\n\r\na\r\n",
    "--B\r\n",
    "Content-Disposition: form-data; name=\"f2\"; filename=\"relative/dir/1k_c.dat\"\r\n\r\nb\r\n",
    "--B\r\n",
    "Content-Disposition: form-data; name=\"f3\"; filename=\"../usr/foobar.txt/\"\r\n\r\nc\r\n",
    "--B\r\n",
    "Content-Disposition: form-data; name=\"f4\"; filename=\"C:\\\\files\\\\file.txt\"\r\n\r\nd\r\n",
    "--B--\r\n",
  );

  let mut filenames: Vec<Vec<u8>> = Vec::new();
  let mut events = form.feed(body.as_bytes());
  while let Some(ev) = events.next() {
    if let Event::Part(part) = ev.expect("valid path filename") {
      filenames.push(decode_val(part.filename().expect("filename")));
    }
  }
  drop(events);
  assert!(form.finish().next().is_none());
  assert_eq!(
    filenames,
    vec![
      b"/tmp/file.txt".to_vec(),
      b"relative/dir/1k_c.dat".to_vec(),
      b"../usr/foobar.txt/".to_vec(),
      b"C:\\files\\file.txt".to_vec(),
    ]
  );
}

#[test]
fn text_plain_without_filename_is_non_file_and_transfer_encoding_payload_is_raw() {
  let limits = Limits::new().with_max_part_head_bytes(512);
  let mut form = FormData::from_content_type_with_scratch(
    b"multipart/form-data; boundary=B",
    [0u8; 512],
    limits,
  )
  .expect("valid form");

  let body = concat!(
    "--B\r\n",
    "Content-Disposition: form-data; name=\"note\"\r\n",
    "Content-Type: text/plain; charset=UTF-8\r\n",
    "Content-Transfer-Encoding: Quoted-Printable\r\n",
    "X-Unrecognized: ignored\r\n",
    "\r\n",
    "hello=3Dworld=\r\nnext\r\n",
    "--B\r\n",
    "Content-Disposition: form-data; name=\"b64\"\r\n",
    "Content-Transfer-Encoding: base64\r\n",
    "\r\n",
    "YWJj\r\n",
    "--B--\r\n",
  );

  let mut part_idx = 0usize;
  let mut payloads: Vec<Vec<u8>> = Vec::new();
  let mut events = form.feed(body.as_bytes());
  while let Some(ev) = events.next() {
    match ev.expect("valid part") {
      Event::Part(part) => {
        assert!(part.filename().is_none(), "text part must remain non-file");
        if part_idx == 0 {
          assert_eq!(
            part.transfer_encoding(),
            Some(b"Quoted-Printable".as_slice())
          );
          match part.content_type() {
            PartContentType::Parsed(mt) => {
              assert_eq!(mt.ty(), "text");
              assert_eq!(mt.subtype(), "plain");
              let params: Vec<(&[u8], ParamValue<'_>)> =
                mt.params().map(|r| r.expect("param")).collect();
              assert!(matches!(
                params.as_slice(),
                [(b"charset", ParamValue::Token(b"UTF-8"))]
              ));
            }
            other => panic!("expected Parsed text/plain, got {other:?}"),
          }
        } else {
          assert_eq!(part.transfer_encoding(), Some(b"base64".as_slice()));
        }
        part_idx += 1;
        payloads.push(Vec::new());
      }
      Event::Data(d) => payloads.last_mut().expect("in part").extend_from_slice(d),
      Event::PartEnd | Event::End => {}
    }
  }
  drop(events);
  assert!(form.finish().next().is_none());
  assert_eq!(
    payloads,
    vec![b"hello=3Dworld=\r\nnext".to_vec(), b"YWJj".to_vec()]
  );
}

#[test]
fn unterminated_part_head_fails_immediately_with_head_too_large() {
  let limits = Limits::new().with_max_part_head_bytes(32);
  let mut form =
    FormData::from_content_type_with_scratch(b"multipart/form-data; boundary=B", [0u8; 32], limits)
      .expect("valid form");

  assert!(form.feed(b"--B\r\n").next().is_none());
  let long_unterminated = b"Content-Disposition: form-data; name=\"exceeds_32_byte_head_limit\"";
  let mut events = form.feed(long_unterminated);
  assert!(matches!(
    events.next(),
    Some(Err(FormDataError::Framing(MultipartError::HeadTooLarge)))
  ));
}

#[test]
fn endless_delimiter_free_preamble_is_bounded_by_max_total_bytes() {
  let limits = Limits::new()
    .with_max_part_head_bytes(64)
    .with_max_total_bytes(128);
  let mut form =
    FormData::from_content_type_with_scratch(b"multipart/form-data; boundary=B", [0u8; 64], limits)
      .expect("valid form");

  let block = [b'p'; 64];
  assert!(form.feed(&block).next().is_none());
  assert!(form.feed(&block).next().is_none());
  // Byte 129 trips TotalTooLarge immediately without buffering preamble.
  let mut over = form.feed(b"!");
  assert!(matches!(
    over.next(),
    Some(Err(FormDataError::TotalTooLarge))
  ));
  drop(over);
  assert!(form.finish().next().is_none());
}

#[test]
fn u64_max_total_bytes_and_usize_max_parts_accept_valid_multipart_form() {
  let limits = Limits::new()
    .with_max_part_head_bytes(256)
    .with_max_total_bytes(u64::MAX)
    .with_max_parts(usize::MAX);

  let body = concat!(
    "--B\r\n",
    "Content-Disposition: form-data; name=\"field\"\r\n",
    "\r\n",
    "value\r\n",
    "--B\r\n",
    "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n",
    "Content-Type: text/plain\r\n",
    "\r\n",
    "payload\r\n",
    "--B--\r\n",
  );

  for chunk_size in [body.len(), 1] {
    let mut form = FormData::from_content_type_with_scratch(
      b"multipart/form-data; boundary=B",
      [0u8; 256],
      limits,
    )
    .expect("u64::MAX and usize::MAX limits must be accepted");

    let mut parts = 0usize;
    let mut payload_bytes = Vec::new();
    let mut ended = false;
    for chunk in body.as_bytes().chunks(chunk_size) {
      let mut events = form.feed(chunk);
      while let Some(ev) = events.next() {
        match ev.expect("ceiling limits must not overflow or fail") {
          Event::Part(_) => parts += 1,
          Event::Data(d) => payload_bytes.extend_from_slice(d),
          Event::PartEnd => {}
          Event::End => ended = true,
        }
      }
    }
    assert!(form.finish().next().is_none());
    assert!(ended);
    assert_eq!(parts, 2);
    assert_eq!(payload_bytes, b"valuepayload");
  }
}
