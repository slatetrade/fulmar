//! Frozen scalar reference head scanner from `main` (`ea08a85`), kept under
//! `cfg(any(test, fuzzing))` as an independent differential oracle against the
//! single-pass SWAR / `memspan` head scanners.

use super::{
  Field, LineEnd, malformed,
  scan::{BARE_CR_OR_LF, FieldSpan, KeyFields, MAX_HEAD_BYTES, MAX_HEADERS},
  stateless::{
    HeaderSlots, HeaderSpan, ParseOptions, parse_request_head_strict, parse_response_head_strict,
  },
  view::HeadView,
};
use crate::{
  error::{H1Error, MalformedDetail},
  grammar::{eq_ignore_ascii, is_token_byte, skip_ows, token_end, trim_ows, validate_field_value},
};

const RESUME_OVERLAP: usize = 3;

/// Reference scalar line delimiter (`ea08a85`).
pub(crate) fn delimit_line(rest: &[u8]) -> LineEnd<'_> {
  let Some(at) = rest.iter().position(|&b| b == b'\r' || b == b'\n') else {
    return LineEnd::Partial;
  };
  let Some((body, terminator)) = rest.split_at_checked(at) else {
    return LineEnd::Partial;
  };
  match terminator {
    [b'\r'] => LineEnd::Partial,
    [b'\r', b'\n', ..] => LineEnd::Crlf {
      body,
      end: at.saturating_add(2),
    },
    _ => LineEnd::Bare(at),
  }
}

fn split_field(body: &[u8]) -> Option<Field<'_>> {
  let colon = body.iter().position(|&b| b == b':')?;
  let (name, rest) = body.split_at_checked(colon)?;
  let (_colon, raw) = rest.split_first()?;
  let lead = raw
    .iter()
    .position(|&b| b != b' ' && b != b'\t')
    .unwrap_or(raw.len());
  Some(Field {
    name,
    value: trim_ows(raw),
    value_at: colon.saturating_add(1).saturating_add(lead),
  })
}

/// Reference scalar field-line validator (`ea08a85`).
pub(crate) fn validate_field_line(
  body: &[u8],
  at: usize,
  first: bool,
) -> Result<Field<'_>, H1Error> {
  if matches!(body.first(), Some(b' ' | b'\t')) {
    return Err(malformed(
      at,
      if first {
        "whitespace between the start-line and the first field line"
      } else {
        "obsolete line folding"
      },
    ));
  }

  let Some(field) = split_field(body) else {
    return Err(malformed(
      at.saturating_add(body.len()),
      "field line has no colon",
    ));
  };

  let Some((&last, _)) = field.name.split_last() else {
    return Err(malformed(at, "empty field name"));
  };
  if last == b' ' || last == b'\t' {
    return Err(malformed(
      at.saturating_add(field.name.len()).saturating_sub(1),
      "whitespace between the field name and colon",
    ));
  }
  if let Some(offset) = field.name.iter().position(|&b| !is_token_byte(b)) {
    return Err(malformed(
      at.saturating_add(offset),
      "field name is not a token",
    ));
  }

  if let Err(offset) = validate_field_value(field.value) {
    return Err(malformed(
      at.saturating_add(field.value_at).saturating_add(offset),
      "control byte in the field value",
    ));
  }
  Ok(field)
}

fn resume_point(input: &[u8], resume: usize) -> (usize, bool) {
  let previous = resume.checked_sub(1).and_then(|i| input.get(i)).copied();
  match (previous, input.get(resume).copied()) {
    (None, _) => (resume, true),
    (Some(b'\r'), Some(b'\n')) => (resume.saturating_add(1), true),
    (Some(b'\n'), _) => (resume, true),
    _ => (resume, false),
  }
}

fn cap_error(scanned: &[u8], max_head_bytes: usize) -> H1Error {
  if scanned.windows(2).any(|pair| pair == b"\r\n") {
    H1Error::HeadTooLarge(max_head_bytes)
  } else {
    H1Error::RequestLineTooLong(max_head_bytes)
  }
}

/// Reference scalar `find_head_end` (`ea08a85`) with configurable byte cap.
pub(crate) fn find_head_end_capped(
  input: &[u8],
  from: usize,
  max_head_bytes: usize,
) -> Result<Option<usize>, H1Error> {
  let limit = input.len().min(max_head_bytes);
  let resume = from.min(input.len()).saturating_sub(RESUME_OVERLAP);
  let (mut at, mut line_start) = resume_point(input, resume);

  while let Some(rest) = input.get(at..limit) {
    match delimit_line(rest) {
      LineEnd::Crlf { body, end } => {
        if line_start && body.is_empty() {
          return Ok(Some(at.saturating_add(end)));
        }
        at = at.saturating_add(end);
        line_start = true;
      }
      LineEnd::Partial => break,
      LineEnd::Bare(offset) => return Err(malformed(at.saturating_add(offset), BARE_CR_OR_LF)),
    }
  }

  if input.len() >= max_head_bytes {
    return Err(cap_error(
      input.get(..limit).unwrap_or(input),
      max_head_bytes,
    ));
  }
  Ok(None)
}

/// Reference scalar `find_head_end` (`ea08a85`).
pub(crate) fn find_head_end(input: &[u8], from: usize) -> Result<Option<usize>, H1Error> {
  find_head_end_capped(input, from, MAX_HEAD_BYTES)
}

pub(crate) fn skip_leading_empty_lines_capped(
  input: &[u8],
  max_lines: usize,
) -> Result<usize, H1Error> {
  if max_lines == 0 {
    return Ok(0);
  }
  let mut at = 0usize;
  let mut lines = 0usize;
  while input
    .get(at..)
    .is_some_and(|rest| rest.starts_with(b"\r\n"))
  {
    lines = lines.saturating_add(1);
    if lines > max_lines {
      return Err(malformed(at, "too many empty lines before the start-line"));
    }
    at = at.saturating_add(2);
  }
  Ok(at)
}

fn fold_connection_options(key: &mut KeyFields, value: &[u8]) {
  let mut at = 0usize;
  loop {
    at = skip_ows(value, at);
    let start = at;
    if !matches!(value.get(at), None | Some(b',')) {
      let Some(end) = token_end(value, at) else {
        key.connection_malformed = true;
        return;
      };
      at = skip_ows(value, end);
      if !matches!(value.get(at), None | Some(b',')) {
        key.connection_malformed = true;
        return;
      }
      let option = value.get(start..end).unwrap_or_default();
      key.connection_close |= eq_ignore_ascii(option, "close");
      key.connection_keep_alive |= eq_ignore_ascii(option, "keep-alive");
      key.connection_upgrade |= eq_ignore_ascii(option, "upgrade");
    }
    if value.get(at).is_none() {
      return;
    }
    at = at.saturating_add(1);
  }
}

fn record_key_field(name: &[u8], value: &[u8], span: FieldSpan, key: &mut KeyFields) {
  if eq_ignore_ascii(name, "host") {
    key.host.get_or_insert(span);
    key.host_count = key.host_count.saturating_add(1);
  } else if eq_ignore_ascii(name, "content-length") {
    key.content_length.get_or_insert(span);
    key.content_length_count = key.content_length_count.saturating_add(1);
  } else if eq_ignore_ascii(name, "transfer-encoding") {
    key.transfer_encoding.get_or_insert(span);
    key.transfer_encoding_count = key.transfer_encoding_count.saturating_add(1);
  } else if eq_ignore_ascii(name, "connection") {
    fold_connection_options(key, value);
  } else if eq_ignore_ascii(name, "upgrade") {
    key.has_upgrade_field = true;
  } else if eq_ignore_ascii(name, "expect") {
    key.expect.push(value);
  }
}

/// Reference scalar `scan_head` (`ea08a85`) with configurable caps and field
/// callback so bare `no_std` callers need no heap allocation.
pub(crate) fn scan_head_with<'a>(
  head: &'a [u8],
  max_head_bytes: usize,
  max_headers: usize,
  mut on_field: impl FnMut(&'a [u8], &'a [u8], usize),
) -> Result<HeadView<'a>, H1Error> {
  if head.len() > max_head_bytes {
    return Err(H1Error::HeadTooLarge(max_head_bytes));
  }

  let start_line_end = match delimit_line(head) {
    LineEnd::Crlf { body: [], .. } => {
      return Err(malformed(0, "head begins with an empty line"));
    }
    LineEnd::Crlf { end, .. } => end,
    LineEnd::Partial => return Err(malformed(head.len(), "head has no start-line")),
    LineEnd::Bare(at) => return Err(malformed(at, BARE_CR_OR_LF)),
  };

  let mut at = start_line_end;
  let mut field_count: usize = 0;
  let mut key = KeyFields::default();

  loop {
    let Some(rest) = head.get(at..) else {
      return Err(malformed(
        head.len(),
        "head does not end with an empty line",
      ));
    };
    let (body, end) = match delimit_line(rest) {
      LineEnd::Crlf { body, end } => (body, end),
      LineEnd::Partial => {
        return Err(malformed(
          head.len(),
          "head does not end with an empty line",
        ));
      }
      LineEnd::Bare(offset) => return Err(malformed(at.saturating_add(offset), BARE_CR_OR_LF)),
    };

    if body.is_empty() {
      let end_of_head = at.saturating_add(end);
      if end_of_head != head.len() {
        return Err(malformed(end_of_head, "trailing bytes after the head"));
      }
      let Ok(start_line_end_u32) = u32::try_from(start_line_end) else {
        return Err(H1Error::HeadTooLarge(max_head_bytes));
      };
      return Ok(HeadView::new(
        head,
        start_line_end_u32,
        field_count,
        key,
        None,
      ));
    }

    field_count = field_count.saturating_add(1);
    if field_count > max_headers {
      return Err(H1Error::TooManyHeaders(max_headers));
    }
    let field = validate_field_line(body, at, field_count == 1)?;
    let value_at = at.saturating_add(field.value_at);
    let Ok(start_u32) = u32::try_from(value_at) else {
      return Err(H1Error::HeadTooLarge(max_head_bytes));
    };
    let Ok(len_u32) = u32::try_from(field.value.len()) else {
      return Err(H1Error::HeadTooLarge(max_head_bytes));
    };
    let span = FieldSpan::from_bounded(start_u32 as usize, len_u32 as usize);
    on_field(field.name, field.value, value_at);
    record_key_field(field.name, field.value, span, &mut key);
    at = at.saturating_add(end);
  }
}

/// Reference scalar `scan_head` (`ea08a85`).
pub(crate) fn scan_head(head: &[u8]) -> Result<HeadView<'_>, H1Error> {
  scan_head_with(head, MAX_HEAD_BYTES, MAX_HEADERS, |_, _, _| {})
}

pub(super) fn assert_key_fields_eq(block: &[u8], got: &KeyFields, expected: &KeyFields) {
  assert_eq!(
    got.host.map(|s| (s.value_at(), s.value_in(block))),
    expected.host.map(|s| (s.value_at(), s.value_in(block))),
  );
  assert_eq!(got.host_count, expected.host_count);
  assert_eq!(
    got
      .content_length
      .map(|s| (s.value_at(), s.value_in(block))),
    expected
      .content_length
      .map(|s| (s.value_at(), s.value_in(block))),
  );
  assert_eq!(got.content_length_count, expected.content_length_count);
  assert_eq!(
    got
      .transfer_encoding
      .map(|s| (s.value_at(), s.value_in(block))),
    expected
      .transfer_encoding
      .map(|s| (s.value_at(), s.value_in(block))),
  );
  assert_eq!(
    got.transfer_encoding_count,
    expected.transfer_encoding_count
  );
  assert_eq!(got.connection_close, expected.connection_close);
  assert_eq!(got.connection_keep_alive, expected.connection_keep_alive);
  assert_eq!(got.connection_upgrade, expected.connection_upgrade);
  assert_eq!(got.has_upgrade_field, expected.has_upgrade_field);
  assert_eq!(got.connection_malformed, expected.connection_malformed);
  assert_eq!(
    got.expect.expects_continue(),
    expected.expect.expects_continue()
  );
  assert_eq!(got.expect.has_other(), expected.expect.has_other());
}

/// What a view answers by the places of its fields, if it has them, against a walk over
/// the same head: every field, and all lines of its name.
pub(super) fn assert_table_agrees(view: &HeadView<'_>) {
  if view.places() == 0 {
    return;
  }
  assert_eq!(view.places(), view.field_count());
  let mut walked = *view;
  walked.set_spans(&[]);
  let place =
    |(name, value): (&str, &[u8])| (name.as_ptr(), name.len(), value.as_ptr(), value.len());
  assert!(view.headers().map(place).eq(walked.headers().map(place)));
  for (name, _) in walked.headers() {
    assert!(view.header_all(name).eq(walked.header_all(name)), "{name}");
  }
}

/// Room for the places of all fields, with places in it that no field has.
const NO_PLACES: [HeaderSpan; MAX_HEADERS] = [HeaderSpan::from_bounded(1, 0, 1, 0); MAX_HEADERS];

/// The places that a scanner has written beside its view.
fn assert_places_agree(view: &HeadView<'_>, spans: &[HeaderSpan]) {
  let mut placed = *view;
  placed.set_spans(spans.get(..view.field_count()).unwrap_or_default());
  assert_eq!(placed.places(), view.field_count());
  assert_table_agrees(&placed);
}

pub(super) fn assert_views_eq(block: &[u8], got: &HeadView<'_>, expected: &HeadView<'_>) {
  assert_eq!(got.start_line_bytes(), expected.start_line_bytes());
  assert_eq!(got.field_count(), expected.field_count());
  assert_key_fields_eq(block, got.key_fields(), expected.key_fields());

  let mut got_iter = got.headers();
  let check = scan_head_with(block, MAX_HEAD_BYTES, MAX_HEADERS, |name, value, _| {
    let Some((got_name, got_val)) = got_iter.next() else {
      panic!("HeadView yielded fewer fields than oracle");
    };
    assert_eq!(got_name.as_bytes(), name);
    assert_eq!(got_val, value);
  });
  assert!(check.is_ok());
  assert_eq!(got_iter.next(), None);
}

const fn rebase_oracle_err(err: H1Error, skip: usize) -> H1Error {
  match err {
    H1Error::Malformed(detail) if skip > 0 => H1Error::Malformed(MalformedDetail::new(
      detail.at().saturating_add(skip),
      detail.what(),
    )),
    other => other,
  }
}

/// Compares the new head scanners (`find_head_end`, `scan_head`,
/// `scan_head_from_buffer`, and the exact paths of `parse_request_head_into` and
/// `parse_response_head_into`) against the frozen `ea08a85` scalar oracle for
/// verdict, error kind, byte offset, fields, and head end.
pub(crate) fn assert_scanner_matches_oracle(
  input: &[u8],
  splits: &[usize],
  max_head_bytes: usize,
  max_headers: usize,
  leading_empty_lines: usize,
) {
  // 1) Direct complete-block `scan_head` parity (including trailing-bytes,
  // missing-empty-line, bare CR/LF, and cap errors).
  let direct_oracle = scan_head(input);
  let (mut direct_view, mut direct_places) = (HeadView::empty(), NO_PLACES);
  let direct_new = super::scan::scan_head(input, &mut direct_places, &mut direct_view);
  match (&direct_new, &direct_oracle) {
    (Ok(()), Ok(exp_view)) => {
      assert_views_eq(input, &direct_view, exp_view);
      assert_places_agree(&direct_view, &direct_places);
    }
    (Err(got_err), Err(exp_err)) => assert_eq!(got_err, exp_err),
    _ => {
      panic!("direct scan_head mismatch on {input:?}: new={direct_new:?}, oracle={direct_oracle:?}")
    }
  }

  // 2) Two-step `find_head_end` + `scan_head` AND fused `scan_head_from_buffer`.
  let oracle_end = find_head_end(input, 0);
  let new_end = super::scan::find_head_end(input, 0);
  assert_eq!(
    new_end, oracle_end,
    "find_head_end(0) mismatch on {input:?}"
  );

  // Incremental watermarked feeds across caller-supplied split points.
  let mut watermark = 0usize;
  for &raw_cut in splits {
    let cut = raw_cut.min(input.len());
    if cut < watermark {
      continue;
    }
    let prefix = input.get(..cut).unwrap_or(input);
    let o_step = find_head_end(prefix, watermark);
    let n_step = super::scan::find_head_end(prefix, watermark);
    assert_eq!(
      n_step, o_step,
      "watermarked find_head_end mismatch at cut={cut} watermark={watermark}"
    );
    match o_step {
      Ok(None) => watermark = cut,
      Ok(Some(_)) | Err(_) => break,
    }
  }

  let (mut f_view, mut fused_places) = (HeadView::empty(), NO_PLACES);
  let fused_new = super::scan::scan_head_from_buffer(input, &mut fused_places, &mut f_view);
  match oracle_end {
    Ok(None) => {
      assert!(
        matches!(fused_new, Ok(false)),
        "expected fused Ok(false), got {fused_new:?}"
      );
    }
    Err(ref exp_err) => {
      assert_eq!(
        fused_new.as_ref().err(),
        Some(exp_err),
        "fused error mismatch on {input:?}"
      );
    }
    Ok(Some(end)) => {
      let block = input.get(..end).unwrap_or_default();
      let o_scan = scan_head(block);
      let n_scan = super::scan::by_value::scan_head(block);
      match (&n_scan, &o_scan, &fused_new) {
        (Ok(n_view), Ok(o_view), Ok(true)) => {
          assert_eq!(f_view.block().len(), end);
          assert_views_eq(block, n_view, o_view);
          assert_views_eq(block, &f_view, o_view);
          assert_places_agree(&f_view, &fused_places);
        }
        (Err(n_err), Err(o_err), Err(f_err)) => {
          assert_eq!(n_err, o_err);
          assert_eq!(f_err, o_err);
        }
        _ => panic!(
          "two-step / fused scan mismatch at end={end}: two_step={n_scan:?}, fused={fused_new:?}, oracle={o_scan:?}"
        ),
      }
    }
  }

  // 3) Stateless strict request and response scanner parity under configured
  // caps (clamped to `u16::MAX` and `MAX_HEADERS` slot capacity, matching
  // `ParseOptions::with_max_head_bytes` and `HeaderSlots<MAX_HEADERS>`).
  let opts = ParseOptions::strict()
    .with_max_head_bytes(max_head_bytes)
    .with_max_headers(max_headers)
    .with_leading_empty_lines(leading_empty_lines);
  let eff_bytes = opts.max_head_bytes();
  let eff_headers = opts.max_headers().min(MAX_HEADERS);

  let mut req_slots = HeaderSlots::<MAX_HEADERS>::new();
  let req_got = parse_request_head_strict(input, &mut req_slots, opts);
  match skip_leading_empty_lines_capped(input, leading_empty_lines) {
    Err(exp_err) => assert_eq!(req_got.err(), Some(exp_err)),
    Ok(skip) => {
      let region = input.get(skip..).unwrap_or_default();
      match find_head_end_capped(region, 0, eff_bytes) {
        Ok(None) => assert!(matches!(req_got, Ok(None))),
        Err(exp_err) => assert_eq!(req_got.err(), Some(rebase_oracle_err(exp_err, skip))),
        Ok(Some(end)) => {
          let block = region.get(..end).unwrap_or_default();
          let mut field_idx = 0usize;
          let oracle_block = scan_head_with(block, eff_bytes, eff_headers, |_, _, _| {});
          match (oracle_block, req_got) {
            (Err(exp_err), got) => {
              assert_eq!(got.err(), Some(rebase_oracle_err(exp_err, skip)));
            }
            (Ok(_), Ok(Some(parsed))) => {
              assert_eq!(parsed.consumed(), skip.saturating_add(end));
              let _ = scan_head_with(block, eff_bytes, eff_headers, |name, value, _| {
                let field = parsed
                  .get(field_idx)
                  .expect("stateless parsed field count matches oracle");
                assert_eq!(field.name_bytes(), name);
                assert_eq!(field.value(), value);
                field_idx = field_idx.saturating_add(1);
              });
              assert_eq!(parsed.header_count(), field_idx);
            }
            // Start-line or semantic validation rejected a syntactically scanned
            // head: every `Malformed` offset must still sit at or after `skip`.
            (Ok(_), Err(H1Error::Malformed(detail))) => {
              assert!(detail.at() >= skip);
            }
            (Ok(_), Err(_)) => {}
            (Ok(_), Ok(None)) => panic!("stateless returned None on complete head"),
          }
        }
      }
    }
  }

  let mut resp_slots = HeaderSlots::<MAX_HEADERS>::new();
  let resp_got = parse_response_head_strict(input, &mut resp_slots, opts);
  match find_head_end_capped(input, 0, eff_bytes) {
    Ok(None) => assert!(matches!(resp_got, Ok(None))),
    Err(exp_err) => assert_eq!(resp_got.err(), Some(exp_err)),
    Ok(Some(end)) => {
      let block = input.get(..end).unwrap_or_default();
      let mut field_idx = 0usize;
      let oracle_block = scan_head_with(block, eff_bytes, eff_headers, |_, _, _| {});
      match (oracle_block, resp_got) {
        (Err(exp_err), got) => assert_eq!(got.err(), Some(exp_err)),
        (Ok(_), Ok(Some(parsed))) => {
          assert_eq!(parsed.consumed(), end);
          let _ = scan_head_with(block, eff_bytes, eff_headers, |name, value, _| {
            let field = parsed
              .get(field_idx)
              .expect("stateless response field count matches oracle");
            assert_eq!(field.name_bytes(), name);
            assert_eq!(field.value(), value);
            field_idx = field_idx.saturating_add(1);
          });
          assert_eq!(parsed.header_count(), field_idx);
        }
        (Ok(_), Err(_)) => {}
        (Ok(_), Ok(None)) => panic!("stateless response returned None on complete head"),
      }
    }
  }

  // 4) The index-first reader against the exact paths and against this oracle, on
  // every tier.
  #[cfg(feature = "memspan")]
  super::index_oracle::assert_index_agrees(input, opts);
}

#[cfg(test)]
mod tests {
  use super::{super::scan::MAX_LEADING_EMPTY_LINES, *};

  #[test]
  fn oracle_parity_on_window_crossings_and_error_precedence() {
    let samples: &[&[u8]] = &[
      b"",
      b"\r",
      b"\r\n",
      b"\r\n\r\nGET /a HTTP/1.1\r\nHost : h\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long-Field-Name-Crossing-Peel-Window: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\n",
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\nextra",
      b"GET / HTTP/1.1\r\nHost: h\r\nX-Bad-Value: 0123456789abcdef0123456789abcdef\x00tail\r\n\r\n",
      b"GET / HTTP/1.1\r\nBad Name: 1\r\nLater-Bare-Lf: 0123456789abcdef0123456789abcdef\n\r\n",
      b"GET / HTTP/1.1\r\n obs-fold-first: x\r\n\r\n",
      b"GET / HTTP/1.1\r\nHost: a\r\n\tobs-fold-second: x\r\n\r\n",
    ];
    for &sample in samples {
      let mut splits = [0usize; 16];
      for (i, slot) in splits.iter_mut().enumerate() {
        *slot = sample.len().saturating_mul(i) / 15;
      }
      assert_scanner_matches_oracle(
        sample,
        &splits,
        MAX_HEAD_BYTES,
        MAX_HEADERS,
        MAX_LEADING_EMPTY_LINES,
      );
      assert_scanner_matches_oracle(sample, &splits, 48, 2, 1);
    }
  }
}

#[cfg(all(test, feature = "std"))]
mod prop_tests {
  use super::*;
  use proptest::prelude::*;

  fn oracle_proptest_config() -> ProptestConfig {
    #[cfg(miri)]
    {
      ProptestConfig {
        cases: 8,
        ..ProptestConfig::default()
      }
    }
    #[cfg(not(miri))]
    {
      ProptestConfig {
        cases: 256,
        ..ProptestConfig::default()
      }
    }
  }

  fn atom_strategy() -> impl Strategy<Value = std::vec::Vec<u8>> {
    prop_oneof![
      Just(b"GET / HTTP/1.1\r\n".to_vec()),
      Just(b"HTTP/1.1 200 OK\r\n".to_vec()),
      Just(b"Host: example.com\r\n".to_vec()),
      Just(b"Content-Length: 5, 5\r\n".to_vec()),
      Just(b"Transfer-Encoding: chunked\r\n".to_vec()),
      Just(b"Connection: keep-alive, Upgrade\r\n".to_vec()),
      Just(b"Expect: 100-continue\r\n".to_vec()),
      Just(b"\r\n".to_vec()),
      Just(b"\r".to_vec()),
      Just(b"\n".to_vec()),
      // Values and names long enough to cross the shrunk windows (4/8/16/24 B).
      prop::collection::vec(
        prop_oneof![
          Just(b'a'),
          Just(b'Z'),
          Just(b'-'),
          Just(b':'),
          Just(b' '),
          Just(b'\t'),
          Just(b'\r'),
          Just(b'\n'),
          Just(0x00u8),
          Just(0x7Fu8),
          Just(0xC3u8),
          Just(0xA9u8),
          Just(0xFFu8),
        ],
        0..=72,
      ),
    ]
  }

  /// A `token` that no framing rule reads: `x` and up to 40 more `tchar`s.
  fn name_strategy() -> impl Strategy<Value = std::vec::Vec<u8>> {
    prop::collection::vec(prop::sample::select(&b"abXY09-_.!"[..]), 0..=40)
      .prop_map(|tail| [&b"x"[..], &tail[..]].concat())
  }

  /// Field content that may be empty, or end in the whitespace a parser trims.
  fn value_strategy() -> impl Strategy<Value = std::vec::Vec<u8>> {
    prop::collection::vec(prop::sample::select(&b"aZ09 \t,;=\""[..]), 0..=72)
  }

  /// A field line that the scanners accept.
  fn good_line_strategy() -> impl Strategy<Value = std::vec::Vec<u8>> {
    (
      name_strategy(),
      prop::collection::vec(prop::sample::select(&b" \t"[..]), 0..=3),
      value_strategy(),
    )
      .prop_map(|(name, ows, value)| {
        [&name[..], &b":"[..], &ows[..], &value[..], &b"\r\n"[..]].concat()
      })
  }

  /// What is unusual about one field line. Every kind is refused except an
  /// `obs-text` octet in a value, which sits on the same boundary and passes.
  #[derive(Clone, Copy, Debug)]
  enum Fault {
    /// An octet in the name that is no `tchar`.
    NameOctet(u8),
    EmptyName,
    SpaceBeforeColon(u8),
    NoColon,
    /// A bare CR or LF, a control octet, DEL or `obs-text` inside the value.
    ValueOctet(u8),
    /// A line that begins with SP or HTAB.
    LeadingSpace(u8),
  }

  fn fault_strategy() -> impl Strategy<Value = Fault> {
    prop_oneof![
      prop::sample::select(&b"{}()<>@,;\\\"/[]?= \t\x00\x1f\x7f\x80\xc3\xff"[..])
        .prop_map(Fault::NameOctet),
      Just(Fault::EmptyName),
      prop::sample::select(&b" \t"[..]).prop_map(Fault::SpaceBeforeColon),
      Just(Fault::NoColon),
      Just(Fault::ValueOctet(b'\r')),
      Just(Fault::ValueOctet(b'\n')),
      prop::sample::select(&b"\x00\x01\x08\x0b\x0c\x0e\x1f"[..]).prop_map(Fault::ValueOctet),
      Just(Fault::ValueOctet(0x7F)),
      prop::sample::select(&b"\x80\xc3\xff"[..]).prop_map(Fault::ValueOctet),
      prop::sample::select(&b" \t"[..]).prop_map(Fault::LeadingSpace),
    ]
  }

  /// One field line with a [`Fault`]. The names and values around it vary in
  /// length, so the fault falls on either side of a window's border.
  fn faulty_line_strategy() -> impl Strategy<Value = std::vec::Vec<u8>> {
    (
      fault_strategy(),
      name_strategy(),
      name_strategy(),
      value_strategy(),
      value_strategy(),
    )
      .prop_map(|(fault, name, name_tail, before, after)| match fault {
        Fault::NameOctet(octet) => [
          &name[..],
          &[octet][..],
          &name_tail[..],
          &b": "[..],
          &before[..],
          &b"\r\n"[..],
        ]
        .concat(),
        Fault::EmptyName => [&b": "[..], &before[..], &b"\r\n"[..]].concat(),
        Fault::SpaceBeforeColon(space) => [
          &name[..],
          &[space][..],
          &b": "[..],
          &before[..],
          &b"\r\n"[..],
        ]
        .concat(),
        Fault::NoColon => [&name[..], &name_tail[..], &b"\r\n"[..]].concat(),
        Fault::ValueOctet(octet) => [
          &name[..],
          &b": "[..],
          &before[..],
          &[octet][..],
          &after[..],
          &b"\r\n"[..],
        ]
        .concat(),
        Fault::LeadingSpace(space) => [
          &[space][..],
          &name[..],
          &b": "[..],
          &before[..],
          &b"\r\n"[..],
        ]
        .concat(),
      })
  }

  fn start_line_strategy() -> impl Strategy<Value = std::vec::Vec<u8>> {
    prop_oneof![
      Just(b"GET / HTTP/1.1\r\n".to_vec()),
      name_strategy().prop_map(|path| [&b"POST /"[..], &path[..], &b" HTTP/1.1\r\n"[..]].concat()),
      Just(b"HTTP/1.1 200 OK\r\n".to_vec()),
      value_strategy()
        .prop_map(|reason| [&b"HTTP/1.1 404 "[..], &reason[..], &b"\r\n"[..]].concat()),
    ]
  }

  /// Where the input of a generated head stops.
  #[derive(Clone, Debug)]
  enum Stop {
    /// After the empty line.
    Complete,
    /// After the last field line.
    Open,
    /// Inside a faulty line: the second one if asked for and present.
    Inside(bool, prop::sample::Index),
  }

  fn stop_strategy() -> impl Strategy<Value = Stop> {
    prop_oneof![
      2 => Just(Stop::Complete),
      1 => Just(Stop::Open),
      1 => (any::<bool>(), any::<prop::sample::Index>())
        .prop_map(|(second, at)| Stop::Inside(second, at)),
    ]
  }

  /// A start line and field lines, one or two of them faulty, at any position
  /// among the good ones. `Host` comes last, so that a faulty line can be the
  /// first.
  fn faulty_head_strategy() -> impl Strategy<Value = std::vec::Vec<u8>> {
    (
      prop_oneof![3 => Just(0usize), 1 => 1usize..=2],
      start_line_strategy(),
      prop::collection::vec(good_line_strategy(), 0..=2),
      faulty_line_strategy(),
      prop::collection::vec(good_line_strategy(), 0..=2),
      prop::option::of(faulty_line_strategy()),
      prop::collection::vec(good_line_strategy(), 0..=1),
      stop_strategy(),
    )
      .prop_map(
        |(empty_lines, start_line, lead, fault, middle, second_fault, tail, stop)| {
          let mut input = b"\r\n".repeat(empty_lines);
          input.extend_from_slice(&start_line);
          input.extend_from_slice(&lead.concat());
          let first_at = input.len()..input.len().saturating_add(fault.len());
          input.extend_from_slice(&fault);
          input.extend_from_slice(&middle.concat());
          let second_at = second_fault.map(|line| {
            let at = input.len()..input.len().saturating_add(line.len());
            input.extend_from_slice(&line);
            at
          });
          input.extend_from_slice(&tail.concat());
          input.extend_from_slice(b"Host: h\r\n");
          match stop {
            Stop::Complete => input.extend_from_slice(b"\r\nbody"),
            Stop::Open => {}
            Stop::Inside(second, cut) => {
              let line = second_at.filter(|_| second).unwrap_or(first_at);
              input.truncate(line.start.saturating_add(cut.index(line.len())));
            }
          }
          input
        },
      )
  }

  proptest! {
    #![proptest_config(oracle_proptest_config())]

    #[test]
    fn new_scanners_match_ea08a85_oracle_across_arbitrary_inputs_and_caps(
      atoms in prop::collection::vec(atom_strategy(), 0..=10),
      splits in prop::collection::vec(0usize..=512, 0..=8),
      max_head_bytes in prop_oneof![Just(MAX_HEAD_BYTES), 0usize..=256],
      max_headers in prop_oneof![Just(MAX_HEADERS), 0usize..=8],
      leading_empty in 0usize..=6,
    ) {
      let mut input = std::vec::Vec::new();
      for atom in atoms {
        input.extend_from_slice(&atom);
      }
      let mut sorted_splits = splits;
      sorted_splits.sort_unstable();
      assert_scanner_matches_oracle(
        &input,
        &sorted_splits,
        max_head_bytes,
        max_headers,
        leading_empty,
      );
    }

    #[test]
    fn new_scanners_match_ea08a85_oracle_on_faulty_field_lines(
      input in faulty_head_strategy(),
      splits in prop::collection::vec(0usize..=512, 0..=8),
      max_head_bytes in prop_oneof![3 => Just(MAX_HEAD_BYTES), 1 => 0usize..=256],
      max_headers in prop_oneof![3 => Just(MAX_HEADERS), 1 => 0usize..=8],
      leading_empty in prop_oneof![3 => Just(4usize), 1 => 0usize..=6],
    ) {
      let mut sorted_splits = splits;
      sorted_splits.sort_unstable();
      assert_scanner_matches_oracle(
        &input,
        &sorted_splits,
        max_head_bytes,
        max_headers,
        leading_empty,
      );
    }
  }
}
