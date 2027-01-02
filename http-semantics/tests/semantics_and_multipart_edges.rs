//! Integration tests for RFC 9110 field grammar, media types, HTTP dates,
//! byte ranges, conditional preconditions, entity tags, and RFC 2046 multipart
//! framing edges.

#![forbid(unsafe_code)]

use http_semantics::{
  conditional::{Method, Preconditions, Recipient, Verdict},
  date::parse_http_date,
  grammar::{ParamValue, is_token, list_elements, token_list_contains},
  media::{Weight, media_type, weight_for},
  multipart::{Event, Framer, MultipartError},
  range::{RangeError, RangesSpecifier, Resolved},
  validator::{EntityTag, Selected},
};

const NOW_2027: i64 = 1_798_848_000;

fn is_rfc2046_bcharsnospace(b: u8) -> bool {
  b.is_ascii_alphanumeric()
    || matches!(
      b,
      b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
    )
}

#[test]
fn list_elements_preserves_case_ignores_empty_and_token_list_matches_case_insensitively() {
  let empty: Vec<&[u8]> = list_elements(b"").collect();
  assert!(empty.is_empty());

  let commas_only: Vec<&[u8]> = list_elements(b",,,").collect();
  assert!(commas_only.is_empty());

  let ows_commas: Vec<&[u8]> = list_elements(b" , \t , ").collect();
  assert!(ows_commas.is_empty());

  let mixed: Vec<&[u8]> = list_elements(b" , Keep-Alive , , X-MixedCase , \t").collect();
  assert_eq!(
    mixed,
    vec![b"Keep-Alive".as_slice(), b"X-MixedCase".as_slice()]
  );

  assert!(token_list_contains(b", Keep-Alive, UPGRADE", "keep-alive"));
  assert!(token_list_contains(b", Keep-Alive, UPGRADE", "upgrade"));
  assert!(!token_list_contains(b",,,", "a"));
  assert!(!token_list_contains(b"", "a"));
}

#[test]
fn is_token_rejects_invalid_byte_at_every_lane_beyond_64_bytes() {
  let valid = [b'a'; 80];
  assert!(is_token(&valid));

  for invalid in [0x00u8, b' ', b'\t', b':', b'/', 0x7F, 0x80, 0xFF] {
    for pos in 0..valid.len() {
      let mut buf = valid;
      buf[pos] = invalid;
      assert!(
        !is_token(&buf),
        "is_token must reject 0x{invalid:02x} at offset {pos}"
      );
    }
  }
}

#[test]
fn media_type_rejects_empty_unquoted_parameter_values() {
  for input in [
    b"multipart/form-data; boundary=".as_slice(),
    b"multipart/form-data; boundary=a; boundary=".as_slice(),
    b"text/plain; charset=".as_slice(),
    b"text/plain; charset=; foo=bar".as_slice(),
    b"text/plain; charset= ".as_slice(),
  ] {
    assert!(
      media_type(input).is_err(),
      "media_type must reject empty unquoted parameter value in {:?}",
      core::str::from_utf8(input)
    );
  }
}

#[test]
fn media_type_keeps_starred_charset_parameters_distinct_from_charset() {
  let starred = media_type(b"text/plain; charset*=utf-8''utf-8").expect("valid token parameter");
  let params: Vec<(&[u8], ParamValue<'_>)> = starred
    .params()
    .map(|r| r.expect("valid parameter"))
    .collect();
  assert!(matches!(
    params.as_slice(),
    [(b"charset*", ParamValue::Token(b"utf-8''utf-8"))]
  ));

  let cont = media_type(b"text/plain; charset*0=utf-8").expect("valid token parameter");
  let cont_params: Vec<(&[u8], ParamValue<'_>)> =
    cont.params().map(|r| r.expect("valid parameter")).collect();
  assert!(matches!(
    cont_params.as_slice(),
    [(b"charset*0", ParamValue::Token(b"utf-8"))]
  ));

  // An Accept range requiring `charset=utf-8` does not match `charset*` or `charset*0`.
  assert_eq!(
    weight_for(&starred, [b"text/plain; charset=utf-8".as_slice()]).expect("weight"),
    Weight::ZERO
  );
  assert_eq!(
    weight_for(&cont, [b"text/plain; charset=utf-8".as_slice()]).expect("weight"),
    Weight::ZERO
  );
}

#[test]
fn multipart_boundary_rejects_bare_cr_bare_lf_non_ascii_and_full_256_byte_sweep() {
  for bad in [
    b"a\rb".as_slice(),
    b"a\nb".as_slice(),
    b"a\x80b".as_slice(),
    b"a\xffb".as_slice(),
    b"a!b".as_slice(),
    b"a\"b".as_slice(),
    b"a;b".as_slice(),
    b"a\tb".as_slice(),
  ] {
    assert_eq!(
      Framer::with_scratch(bad, [0u8; 64], 64).unwrap_err(),
      MultipartError::InvalidBoundary,
      "boundary {bad:?} must be rejected"
    );
  }

  for byte in 0u8..=255 {
    let interior = [b'a', byte, b'b'];
    let allow_interior = is_rfc2046_bcharsnospace(byte) || byte == b' ';
    let got_interior = Framer::with_scratch(&interior, [0u8; 64], 64);
    assert_eq!(
      got_interior.is_ok(),
      allow_interior,
      "interior boundary byte 0x{byte:02x}"
    );
    if !allow_interior {
      assert_eq!(got_interior.unwrap_err(), MultipartError::InvalidBoundary);
    }

    let trailing = [b'a', byte];
    let allow_trailing = is_rfc2046_bcharsnospace(byte);
    let got_trailing = Framer::with_scratch(&trailing, [0u8; 64], 64);
    assert_eq!(
      got_trailing.is_ok(),
      allow_trailing,
      "trailing boundary byte 0x{byte:02x}"
    );
    if !allow_trailing {
      assert_eq!(got_trailing.unwrap_err(), MultipartError::InvalidBoundary);
    }
  }
}

#[test]
fn multipart_preamble_ignores_boundary_after_bare_cr_or_bare_lf() {
  for sep in [b"\r".as_slice(), b"\n".as_slice()] {
    let mut body = Vec::new();
    body.extend_from_slice(b"preamble");
    body.extend_from_slice(sep);
    body.extend_from_slice(b"--B\r\n\r\nfake\r\n--B\r\nX: 1\r\n\r\nreal\r\n--B--\r\n");

    for chunk_size in [body.len(), 1] {
      let mut framer = Framer::with_scratch(b"B", [0u8; 128], 128).expect("valid boundary");
      let mut parts: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
      let mut ended = false;

      for chunk in body.chunks(chunk_size) {
        let mut events = framer.feed(chunk);
        while let Some(ev) = events.next() {
          match ev.expect("valid multipart") {
            Event::PartStart(head) => {
              let x = head.header(b"x").unwrap_or_default().to_vec();
              parts.push((x, Vec::new()));
            }
            Event::Data(d) => parts.last_mut().expect("in part").1.extend_from_slice(d),
            Event::PartEnd => {}
            Event::End => ended = true,
          }
        }
      }
      assert!(framer.finish().next().is_none());
      assert!(ended);
      assert_eq!(parts, vec![(b" 1".to_vec(), b"real".to_vec())]);
    }

    // A close-delimiter preceded only by bare CR or bare LF in preamble is never a delimiter.
    let mut only_fake = Vec::new();
    only_fake.extend_from_slice(b"text");
    only_fake.extend_from_slice(sep);
    only_fake.extend_from_slice(b"--B--\r\n");
    let mut framer = Framer::with_scratch(b"B", [0u8; 64], 64).expect("valid boundary");
    {
      let mut events = framer.feed(&only_fake);
      assert!(events.next().is_none());
    }
    let mut fin = framer.finish();
    assert_eq!(fin.next(), Some(Err(MultipartError::Unterminated)));
  }
}

#[test]
fn multipart_unterminated_part_head_fails_immediately_when_exceeding_max_head() {
  let prefix = b"--B\r\n";
  let unterminated_header = b"X-Long: 0123456789abcdef0123456789abcdef";

  for one_byte in [false, true] {
    let mut framer = Framer::with_scratch(b"B", [0u8; 16], 16).expect("valid boundary");
    let mut got_err = None;

    if one_byte {
      for &b in prefix.iter().chain(unterminated_header.iter()) {
        let mut events = framer.feed(core::slice::from_ref(&b));
        while let Some(ev) = events.next() {
          if let Err(e) = ev {
            got_err = Some(e);
            break;
          }
        }
        if got_err.is_some() {
          break;
        }
      }
    } else {
      assert!(framer.feed(prefix).next().is_none());
      let mut events = framer.feed(unterminated_header);
      got_err = match events.next() {
        Some(Err(e)) => Some(e),
        other => panic!("expected HeadTooLarge during feed, got {other:?}"),
      };
    }

    assert_eq!(got_err, Some(MultipartError::HeadTooLarge));
  }
}

#[test]
fn multipart_endless_delimiter_free_preamble_uses_bounded_memory() {
  let chunk = [b'x'; 4096];

  // Stream 1 MiB of line-break-free preamble with a tiny 64-byte stack scratch.
  let mut framer = Framer::with_scratch(b"B", [0u8; 64], 64).expect("valid boundary");
  for _ in 0..256 {
    let mut events = framer.feed(&chunk);
    assert!(events.next().is_none());
    assert_eq!(events.consumed(), chunk.len());
  }
  let mut fin = framer.finish();
  assert_eq!(fin.next(), Some(Err(MultipartError::Unterminated)));

  // After a long delimiter-free preamble, a real CRLF-prefixed delimiter still frames cleanly.
  let mut framer = Framer::with_scratch(b"B", [0u8; 64], 64).expect("valid boundary");
  for _ in 0..32 {
    let mut events = framer.feed(&chunk);
    assert!(events.next().is_none());
    assert_eq!(events.consumed(), chunk.len());
  }
  let mut saw_data = Vec::new();
  let mut saw_end = false;
  let mut events = framer.feed(b"\r\n--B\r\n\r\nok\r\n--B--\r\n");
  while let Some(ev) = events.next() {
    match ev.expect("valid tail") {
      Event::Data(d) => saw_data.extend_from_slice(d),
      Event::End => saw_end = true,
      Event::PartStart(_) | Event::PartEnd => {}
    }
  }
  assert!(saw_end);
  assert_eq!(saw_data, b"ok");
}

#[test]
fn http_date_rejects_iso8601_and_rfc3339_timestamps() {
  for input in [
    b"1994-11-06T08:49:37Z".as_slice(),
    b"1994-11-06T08:49:37Z00:00".as_slice(),
    b"1994-11-06T08:49:37+00:00".as_slice(),
    b"1994-11-06 08:49:37 GMT".as_slice(),
  ] {
    assert!(
      parse_http_date(input).is_err(),
      "ISO 8601 timestamp {:?} must be rejected as HTTP-date",
      core::str::from_utf8(input)
    );
  }
}

#[test]
fn single_byte_inclusive_range_parses_and_resolves_to_single_octet() {
  let r0 = RangesSpecifier::parse(b"bytes=0-0").expect("valid single-byte range 0-0");
  assert_eq!(r0.len(), 1);
  assert_eq!(r0.resolve(0, 10), Some(Resolved::Range(0, 0)));
  assert_eq!(r0.resolve(0, 1), Some(Resolved::Range(0, 0)));
  assert_eq!(r0.resolve(0, 0), Some(Resolved::Unsatisfiable));

  let r2 = RangesSpecifier::parse(b"bytes=2-2").expect("valid single-byte range 2-2");
  assert_eq!(r2.resolve(0, 10), Some(Resolved::Range(2, 2)));
  assert_eq!(r2.resolve(0, 2), Some(Resolved::Unsatisfiable));

  let tag = EntityTag::parse(b"\"v1\"").expect("strong tag");
  let mut pre = Preconditions::new(NOW_2027);
  pre.push(b"If-Range", b"\"v1\"");
  pre.push(b"Range", b"bytes=0-0");
  let selected = Selected::present()
    .with_etag(tag)
    .with_complete_length(10)
    .build();
  assert!(matches!(
    pre.evaluate(&selected, Method::Get, Recipient::OriginServer),
    Verdict::RangeApplies { .. }
  ));
}

#[test]
fn multi_spec_range_partially_satisfiable_evaluates_as_range_applies() {
  let tag = EntityTag::parse(b"\"v1\"").expect("strong tag");
  let selected = Selected::present()
    .with_etag(tag)
    .with_complete_length(1000)
    .build();

  // First spec is unsatisfiable while second spec overlaps the representation.
  for range_hdr in [
    b"bytes=99999-,0-499".as_slice(),
    b"bytes=0-499,99999-".as_slice(),
  ] {
    let mut pre = Preconditions::new(NOW_2027);
    pre.push(b"If-Range", b"\"v1\"");
    pre.push(b"Range", range_hdr);
    assert!(
      matches!(
        pre.evaluate(&selected, Method::Get, Recipient::OriginServer),
        Verdict::RangeApplies { .. }
      ),
      "partially satisfiable range {:?} must yield RangeApplies",
      core::str::from_utf8(range_hdr)
    );
  }

  // When every spec in a multi-spec range is unsatisfiable, evaluate returns 416.
  let mut unsat = Preconditions::new(NOW_2027);
  unsat.push(b"If-Range", b"\"v1\"");
  unsat.push(b"Range", b"bytes=99999-,50000-60000");
  assert!(matches!(
    unsat.evaluate(&selected, Method::Get, Recipient::OriginServer),
    Verdict::RangeNotSatisfiable { .. }
  ));
}

#[test]
fn bytes_range_rejects_whitespace_only_comma_only_spaces_around_hyphen_and_bare_digits() {
  for bad in [
    b"bytes=   ".as_slice(),
    b"bytes= , , , ".as_slice(),
    b"bytes=,".as_slice(),
    b"bytes=1 -2".as_slice(),
    b"bytes=4- 5".as_slice(),
    b"bytes=7 - 8".as_slice(),
    b"bytes=- 5".as_slice(),
    b"bytes=5 -".as_slice(),
    b"bytes=7".as_slice(),
    b"bytes= 7 ".as_slice(),
    b"bytes=0-1, 7".as_slice(),
  ] {
    assert_eq!(
      RangesSpecifier::parse(bad).unwrap_err(),
      RangeError::MalformedSpecifier,
      "malformed byte range {:?} must be rejected",
      core::str::from_utf8(bad)
    );
  }
}

#[test]
fn zero_suffix_byte_range_against_non_empty_representation_is_unsatisfiable() {
  let spec = RangesSpecifier::parse(b"bytes=-0").expect("bytes=-0 parses per RFC 9110");
  for len in [1u64, 10, 1000] {
    assert_eq!(spec.resolve(0, len), Some(Resolved::Unsatisfiable));
    assert!(!spec.is_satisfiable(len));
  }

  let tag = EntityTag::parse(b"\"v1\"").expect("strong tag");
  let mut pre = Preconditions::new(NOW_2027);
  pre.push(b"If-Range", b"\"v1\"");
  pre.push(b"Range", b"bytes=-0");
  let selected = Selected::present()
    .with_etag(tag)
    .with_complete_length(10)
    .build();
  match pre.evaluate(&selected, Method::Get, Recipient::OriginServer) {
    Verdict::RangeNotSatisfiable { content_range, .. } => {
      let cr = content_range.expect("unsatisfied Content-Range");
      assert!(cr.is_unsatisfied());
      assert_eq!(cr.complete_length(), Some(10));
    }
    other => panic!("expected RangeNotSatisfiable for bytes=-0 on len=10, got {other:?}"),
  }
}

#[test]
fn overlapping_and_repeated_byte_ranges_exceeding_length_resolve_individually_within_spec_cap() {
  let spec = RangesSpecifier::parse(b"bytes=0-,1-,2-,3-,4-").expect("5 overlapping specs parse");
  assert_eq!(spec.len(), 5);
  let mut summed_bytes = 0u64;
  for (i, start) in (0u64..5).enumerate() {
    let expected = Resolved::Range(start, 9);
    assert_eq!(spec.resolve(i, 10), Some(expected));
    summed_bytes += 10 - start;
  }
  assert!(summed_bytes > 10);

  let tag = EntityTag::parse(b"\"v1\"").expect("strong tag");
  let mut pre = Preconditions::new(NOW_2027);
  pre.push(b"If-Range", b"\"v1\"");
  pre.push(b"Range", b"bytes=0-,1-,2-,3-,4-");
  let selected = Selected::present()
    .with_etag(tag)
    .with_complete_length(10)
    .build();
  assert!(matches!(
    pre.evaluate(&selected, Method::Get, Recipient::OriginServer),
    Verdict::RangeApplies { .. }
  ));

  // Exceeding MAX_RANGE_SPECS (8) is rejected during parsing.
  assert_eq!(
    RangesSpecifier::parse(b"bytes=0-0,0-0,0-0,0-0,0-0,0-0,0-0,0-0,0-0").unwrap_err(),
    RangeError::TooManySpecs
  );
}

#[test]
fn comma_only_if_none_match_proceeds_and_etag_rejects_embedded_space() {
  let selected = Selected::present()
    .with_etag(EntityTag::parse(b"\"abc\"").expect("valid etag"))
    .build();

  for hdr in [b",".as_slice(), b" , , ".as_slice(), b"".as_slice()] {
    let mut pre = Preconditions::new(NOW_2027);
    pre.push(b"If-None-Match", hdr);
    assert!(
      matches!(
        pre.evaluate(&selected, Method::Get, Recipient::OriginServer),
        Verdict::Proceed
      ),
      "empty/comma-only If-None-Match {:?} must proceed",
      core::str::from_utf8(hdr)
    );
  }

  for bad_etag in [
    b"\"spaced etag\"".as_slice(),
    b"\" \"".as_slice(),
    b"W/\"a b\"".as_slice(),
  ] {
    assert!(
      EntityTag::parse(bad_etag).is_err(),
      "ETag with SP {:?} must be rejected",
      core::str::from_utf8(bad_etag)
    );
  }
}
