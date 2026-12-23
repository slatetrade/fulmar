//! Integration and property tests for stateless HTTP/1.1 chunked decoding:
//! `parse_chunk_size`, `parse_chunk_data_end`, `parse_chunk`,
//! `parse_chunk_trailers_into`, split-byte stability, cap enforcement,
//! transactional `HeaderSlots` clearing, and differential equivalence against
//! `Connection::handle`.

use h1_proto::{
  Connection, Error, General, H1Error, HeaderSlots, Item, MAX_HEAD_BYTES, MAX_HEADERS, ParsedChunk,
  Server, SuggestedStatus, parse_chunk, parse_chunk_data_end, parse_chunk_size,
  parse_chunk_trailers_into,
};
use proptest::prelude::*;

const MAX_CHUNK_EXT_BYTES: usize = 256;
const MAX_CHUNK_LINE_BYTES: usize = 16 + MAX_CHUNK_EXT_BYTES;
const CHUNKED_REQ_HEAD: &[u8] =
  b"POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";

#[derive(Debug, Eq, PartialEq)]
enum BodyOutcome {
  Partial,
  Complete {
    data: Vec<u8>,
    trailers: Vec<(String, Vec<u8>)>,
    consumed: usize,
  },
  Err,
}

fn conn_decode_chunked_body(body: &[u8]) -> BodyOutcome {
  let mut wire = Vec::with_capacity(CHUNKED_REQ_HEAD.len() + body.len());
  wire.extend_from_slice(CHUNKED_REQ_HEAD);
  wire.extend_from_slice(body);

  let mut conn = Connection::<Server, General>::new();
  let mut items = conn.handle(&wire);
  let mut data = Vec::new();
  let mut trailers = Vec::new();
  let mut saw_head = false;
  let mut finished = false;

  loop {
    match items.next() {
      Ok(Some(Item::Head { .. })) => saw_head = true,
      Ok(Some(Item::BodyChunk { data: chunk, .. })) => data.extend_from_slice(chunk),
      Ok(Some(Item::Trailer { name, value, .. })) => {
        trailers.push((name.to_owned(), value.to_vec()));
      }
      Ok(Some(Item::ExchangeComplete { .. })) => {
        finished = true;
        break;
      }
      Ok(Some(other)) => panic!("unexpected connection item: {other:?}"),
      Ok(None) => break,
      Err(Error::Protocol(_)) => return BodyOutcome::Err,
      Err(other) => panic!("unexpected connection error: {other:?}"),
    }
  }

  assert!(saw_head, "request head must be parsed");
  if finished {
    let consumed = items.consumed() - CHUNKED_REQ_HEAD.len();
    BodyOutcome::Complete {
      data,
      trailers,
      consumed,
    }
  } else {
    BodyOutcome::Partial
  }
}

fn stateless_decode_chunked_body<const N: usize>(body: &[u8]) -> BodyOutcome {
  let mut at = 0usize;
  let mut data = Vec::new();
  let mut slots = HeaderSlots::<N>::new();

  // Seed slots before parsing to verify transactional clear on Partial/Err.
  let seed = parse_chunk_trailers_into(b"X-Seed: 1\r\n\r\n", &mut slots);
  if N > 0 {
    assert!(seed.is_ok());
    assert_eq!(slots.len(), 1);
  }

  loop {
    let rest = &body[at..];
    match parse_chunk(rest, 1 << 20) {
      Ok(Some(ParsedChunk::Data(slice))) => {
        // Verify zero-copy borrowing directly from `body`.
        let outer = body.as_ptr_range();
        let inner = slice.data().as_ptr_range();
        assert!(
          inner.start.addr() >= outer.start.addr() && inner.end.addr() <= outer.end.addr(),
          "ChunkSlice::data must borrow from input"
        );
        data.extend_from_slice(slice.data());
        at += slice.consumed();
      }
      Ok(Some(ParsedChunk::Last(last))) => {
        at += last.consumed();
        break;
      }
      Ok(None) => return BodyOutcome::Partial,
      Err(_) => return BodyOutcome::Err,
    }
  }

  match parse_chunk_trailers_into(&body[at..], &mut slots) {
    Ok(Some(parsed)) => {
      let trailers: Vec<(String, Vec<u8>)> = parsed
        .headers()
        .map(|f| (f.name().to_owned(), f.value().to_vec()))
        .collect();
      assert_eq!(trailers.len(), parsed.header_count());
      assert_eq!(parsed.is_empty(), trailers.is_empty());
      for (i, (name, value)) in trailers.iter().enumerate() {
        let field = parsed.get(i).expect("index within header_count");
        assert_eq!(field.name(), name.as_str());
        assert_eq!(field.name_bytes(), name.as_bytes());
        assert_eq!(field.value(), value.as_slice());
      }
      assert_eq!(parsed.get(parsed.header_count()), None);
      let consumed = at + parsed.consumed();
      assert_eq!(slots.len(), trailers.len());
      BodyOutcome::Complete {
        data,
        trailers,
        consumed,
      }
    }
    Ok(None) => {
      assert!(slots.is_empty(), "slots must clear on Partial");
      BodyOutcome::Partial
    }
    Err(_) => {
      assert!(slots.is_empty(), "slots must clear on Err");
      BodyOutcome::Err
    }
  }
}

fn streaming_size_decode_chunked_body(body: &[u8]) -> BodyOutcome {
  let mut at = 0usize;
  let mut data = Vec::new();
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();

  loop {
    let rest = &body[at..];
    match parse_chunk_size(rest) {
      Ok(Some(sz)) => {
        at += sz.consumed();
        if sz.is_last() {
          break;
        }
        let Ok(len) = usize::try_from(sz.size()) else {
          return BodyOutcome::Partial;
        };
        let Some(data_end) = at.checked_add(len) else {
          return BodyOutcome::Partial;
        };
        if body.len() < data_end {
          return BodyOutcome::Partial;
        }
        data.extend_from_slice(&body[at..data_end]);
        match parse_chunk_data_end(&body[data_end..]) {
          Ok(Some(crlf_len)) => at = data_end + crlf_len,
          Ok(None) => return BodyOutcome::Partial,
          Err(_) => return BodyOutcome::Err,
        }
      }
      Ok(None) => return BodyOutcome::Partial,
      Err(_) => return BodyOutcome::Err,
    }
  }

  match parse_chunk_trailers_into(&body[at..], &mut slots) {
    Ok(Some(parsed)) => {
      let trailers = parsed
        .headers()
        .map(|f| (f.name().to_owned(), f.value().to_vec()))
        .collect();
      BodyOutcome::Complete {
        data,
        trailers,
        consumed: at + parsed.consumed(),
      }
    }
    Ok(None) => BodyOutcome::Partial,
    Err(_) => BodyOutcome::Err,
  }
}

#[test]
fn parse_chunk_size_covers_valid_partial_overflow_ext_and_caps() {
  // Single and multi-digit hex, both cases, 16-digit u64::MAX, and >16-digit
  // leading-zero padding.
  for (input, size, consumed, is_last) in [
    (b"0\r\n".as_slice(), 0u64, 3usize, true),
    (b"0000\r\n", 0, 6, true),
    (b"00000000000000000\r\n", 0, 19, true),
    (b"a\r\n", 0xa, 3, false),
    (b"A\r\n", 0xa, 3, false),
    (b"deadBEEF\r\nrest", 0xdead_beef, 10, false),
    (b"ffffffffffffffff\r\n", u64::MAX, 18, false),
    (b"FFFFFFFFFFFFFFFF\r\n", u64::MAX, 18, false),
    (b"0000000000000000ffffffffffffffff\r\n", u64::MAX, 34, false),
    (b"000000000000000001\r\n", 1, 20, false),
    (b"5;ext\r\n", 5, 7, false),
    (b"5;a=1;b=\"x;\\\"y\"\r\n", 5, 17, false),
    (b"5 ; a = \"q s\" ; b = tok\r\n", 5, 25, false),
    (b"0;last=\"ok\"\r\n\r\n", 0, 13, true),
  ] {
    // Every strict prefix before the full line must return Ok(None).
    for cut in 0..consumed {
      assert_eq!(
        parse_chunk_size(&input[..cut]).unwrap(),
        None,
        "prefix cut={cut} on {input:?}"
      );
    }
    let parsed = parse_chunk_size(input).unwrap().unwrap();
    assert_eq!(parsed.size(), size, "{input:?}");
    assert_eq!(parsed.consumed(), consumed, "{input:?}");
    assert_eq!(parsed.is_last(), is_last, "{input:?}");
  }

  // Exact MAX_CHUNK_EXT_BYTES and MAX_CHUNK_LINE_BYTES boundaries, including
  // split-CR stability right at the cap.
  let at_ext_cap = format!("1;x={}\r\n", "y".repeat(MAX_CHUNK_EXT_BYTES - 3));
  assert_eq!(
    parse_chunk_size(&at_ext_cap.as_bytes()[..at_ext_cap.len() - 1]).unwrap(),
    None
  );
  let parsed_ext = parse_chunk_size(at_ext_cap.as_bytes()).unwrap().unwrap();
  assert_eq!(parsed_ext.size(), 1);
  assert_eq!(parsed_ext.consumed(), at_ext_cap.len());

  let over_ext_cap = format!("1;x={}\r\n", "y".repeat(MAX_CHUNK_EXT_BYTES - 2));
  assert!(parse_chunk_size(over_ext_cap.as_bytes()).is_err());

  let at_line_cap = format!("{}\r\n", "0".repeat(MAX_CHUNK_LINE_BYTES));
  assert_eq!(
    parse_chunk_size(&at_line_cap.as_bytes()[..MAX_CHUNK_LINE_BYTES]).unwrap(),
    None
  );
  assert_eq!(
    parse_chunk_size(&at_line_cap.as_bytes()[..MAX_CHUNK_LINE_BYTES + 1]).unwrap(),
    None
  );
  let parsed_line = parse_chunk_size(at_line_cap.as_bytes()).unwrap().unwrap();
  assert!(parsed_line.is_last());
  assert_eq!(parsed_line.consumed(), MAX_CHUNK_LINE_BYTES + 2);

  let over_line_unterminated = "0".repeat(MAX_CHUNK_LINE_BYTES + 1);
  assert!(parse_chunk_size(over_line_unterminated.as_bytes()).is_err());
  let over_line_terminated = format!("{over_line_unterminated}\r\n");
  assert!(parse_chunk_size(over_line_terminated.as_bytes()).is_err());

  // Bare CR/LF at exact MAX_CHUNK_LINE_BYTES reports bare CR/LF, while a bare
  // LF past MAX_CHUNK_LINE_BYTES prioritizes the length violation at offset
  // MAX_CHUNK_LINE_BYTES without scanning past the cap.
  let bare_lf_at_cap = format!("{}\n", "0".repeat(MAX_CHUNK_LINE_BYTES));
  assert!(matches!(
    parse_chunk_size(bare_lf_at_cap.as_bytes()),
    Err(H1Error::Malformed(d)) if d.at() == MAX_CHUNK_LINE_BYTES && d.what().contains("bare CR or LF")
  ));
  let bare_cr_at_cap = format!("{}\rX", "0".repeat(MAX_CHUNK_LINE_BYTES));
  assert!(matches!(
    parse_chunk_size(bare_cr_at_cap.as_bytes()),
    Err(H1Error::Malformed(d)) if d.at() == MAX_CHUNK_LINE_BYTES && d.what().contains("bare CR or LF")
  ));
  for past_len in [MAX_CHUNK_LINE_BYTES + 1, MAX_CHUNK_LINE_BYTES + 1024] {
    let bare_lf_past_cap = format!("{}\n", "0".repeat(past_len));
    assert!(matches!(
      parse_chunk_size(bare_lf_past_cap.as_bytes()),
      Err(H1Error::Malformed(d)) if d.at() == MAX_CHUNK_LINE_BYTES && d.what().contains("too long")
    ));
  }

  // Malformed chunk-size lines: bare CR/LF, missing hex, non-hex, leading/trailing
  // whitespace without `;`, overflow, malformed chunk-ext.
  for bad in [
    b"\r\n".as_slice(),
    b"5\n",
    b"5\rx",
    b" 5\r\n",
    b"5 \r\n",
    b"0 \r\n",
    b"+5\r\n",
    b"-5\r\n",
    b"0x5\r\n",
    b"zz\r\n",
    b"10000000000000000\r\n",
    b"ffffffffffffffff0\r\n",
    b"5;\r\n",
    b"5;a=\r\n",
    b"5;bad ext\r\n",
    b"5;a=\"unterminated\r\n",
    b"5;a=\"bad\\\x00esc\"\r\n",
    b"5;a=1;\r\n",
  ] {
    assert!(parse_chunk_size(bad).is_err(), "expected error on {bad:?}");
  }
}

#[test]
fn parse_chunk_data_end_matches_connection_on_all_endings() {
  for suffix in [
    b"".as_slice(),
    b"\r",
    b"\r\n",
    b"\r\n0\r\n\r\n",
    b"\rX",
    b"\r\r",
    b"\n",
    b"XX",
    b" \r\n",
  ] {
    let got = parse_chunk_data_end(suffix);

    let mut conn = Connection::<Server, General>::new();
    let mut prefix = CHUNKED_REQ_HEAD.to_vec();
    prefix.extend_from_slice(b"5\r\nhello");
    {
      let mut items = conn.handle(&prefix);
      assert!(matches!(items.next(), Ok(Some(Item::Head { .. }))));
      assert!(matches!(
        items.next(),
        Ok(Some(Item::BodyChunk { data: b"hello", .. }))
      ));
      assert!(matches!(items.next(), Ok(None)));
      assert_eq!(items.consumed(), prefix.len());
    }

    let mut next_items = conn.handle(suffix);
    let step = next_items.next();
    match got {
      Ok(Some(2)) => {
        // Valid CRLF advances past DataCrlf without error (consuming 2 bytes,
        // or completing the body if `0\r\n\r\n` followed).
        assert!(
          step.is_ok(),
          "Connection failed on valid suffix {suffix:?}: {step:?}"
        );
        assert!(next_items.consumed() >= 2, "suffix={suffix:?}");
      }
      Ok(Some(other)) => panic!("unexpected consumed count {other}"),
      Ok(None) => {
        assert!(matches!(step, Ok(None)), "suffix={suffix:?}");
        assert_eq!(next_items.consumed(), 0, "suffix={suffix:?}");
      }
      Err(err) => match step {
        Err(Error::Protocol(conn_err)) => {
          assert_eq!(
            conn_err, err,
            "Connection error mismatch on suffix {suffix:?}"
          );
        }
        other => {
          panic!("expected Connection protocol error {err:?} on {suffix:?}, got {other:?}")
        }
      },
    }
  }
}

#[test]
fn parse_chunk_early_crlf_rejection_binary_data_and_max_data_limits() {
  // Binary payload containing CRLFCRLF survives untouched.
  let bin = b"8\r\na\r\n\r\n\x00\xffb\r\nTRAILING";
  for cut in 0..13 {
    assert_eq!(
      parse_chunk(&bin[..cut], 8).unwrap(),
      None,
      "partial cut={cut}"
    );
  }
  let parsed = parse_chunk(bin, 8).unwrap().unwrap();
  match parsed {
    ParsedChunk::Data(slice) => {
      assert_eq!(slice.data(), b"a\r\n\r\n\x00\xffb");
      assert_eq!(slice.consumed(), 13);
    }
    ParsedChunk::Last(_) => panic!("expected Data"),
  }
  assert_eq!(parsed.consumed(), 13);

  // Oversized announcement is rejected IMMEDIATELY on the call that delivers
  // its size line, before any payload bytes arrive, with H1Error::ChunkTooLarge
  // and SuggestedStatus::ContentTooLarge (413).
  assert_eq!(parse_chunk(b"9", 8), Ok(None));
  assert_eq!(parse_chunk(b"9\r", 8), Ok(None));
  let over_err = parse_chunk(b"9\r\n", 8).unwrap_err();
  assert_eq!(over_err, H1Error::ChunkTooLarge(8));
  assert_eq!(
    over_err.suggested_status(),
    SuggestedStatus::ContentTooLarge
  );
  assert_eq!(over_err.suggested_status().code(), 413);

  // Syntax errors on the size line still take precedence over `max_data`.
  assert!(matches!(
    parse_chunk(b"9;bad ext\r\n", 8),
    Err(H1Error::Malformed(_))
  ));

  // `max_data = 0` rejects any positive chunk on its size line and accepts
  // `last-chunk`.
  assert_eq!(parse_chunk(b"1\r\n", 0), Err(H1Error::ChunkTooLarge(0)));
  assert_eq!(
    parse_chunk(b"000;ext=1\r\n", 0)
      .unwrap()
      .unwrap()
      .consumed(),
    11
  );

  // Early malformed trailing data-CRLF detection: reports error as soon as the
  // bad byte is present, without waiting for a second byte.
  let bad_first = parse_chunk(b"5\r\nhelloX", 16).unwrap_err();
  assert!(matches!(bad_first, H1Error::Malformed(d) if d.at() == 8));
  let bad_lf = parse_chunk(b"5\r\nhello\n", 16).unwrap_err();
  assert!(matches!(bad_lf, H1Error::Malformed(d) if d.at() == 8));
  let bad_second = parse_chunk(b"5\r\nhello\rX", 16).unwrap_err();
  assert!(matches!(bad_second, H1Error::Malformed(d) if d.at() == 9));
  let bad_cr_cr = parse_chunk(b"5\r\nhello\r\r", 16).unwrap_err();
  assert!(matches!(bad_cr_cr, H1Error::Malformed(d) if d.at() == 9));

  // With chunk-ext, the error offset still points at the exact wire byte.
  let bad_ext_first = parse_chunk(b"5;a=b\r\nhello!", 16).unwrap_err();
  assert!(matches!(bad_ext_first, H1Error::Malformed(d) if d.at() == 12));
  let bad_ext_second = parse_chunk(b"5;a=b\r\nhello\r!", 16).unwrap_err();
  assert!(matches!(bad_ext_second, H1Error::Malformed(d) if d.at() == 13));

  // Lone CR after chunk-data is partial, not an error.
  assert_eq!(parse_chunk(b"5\r\nhello\r", 5).unwrap(), None);

  // Announcements above `max_data` or unaddressable in a single `&[u8]` slice
  // (`u64::MAX`, `usize::MAX`, `usize::MAX - 2`) fail immediately on the size
  // line with `H1Error::ChunkTooLarge` rather than returning `Ok(None)`.
  for huge in [
    format!("{:x}\r\nabc", u64::MAX),
    format!("{:x}\r\nabc", usize::MAX),
    format!("{:x}\r\nabc", usize::MAX - 2),
  ] {
    assert_eq!(
      parse_chunk(huge.as_bytes(), usize::MAX),
      Err(H1Error::ChunkTooLarge(usize::MAX)),
      "{huge:?}"
    );
  }
  let half_plus = format!("{:x}\r\nabc", (usize::MAX / 2) + 1);
  assert_eq!(
    parse_chunk(half_plus.as_bytes(), usize::MAX / 2),
    Err(H1Error::ChunkTooLarge(usize::MAX / 2)),
  );

  // Last chunk with extension consumes only the last-chunk line, leaving the
  // trailer section untouched.
  let last = parse_chunk(b"000;ext=1\r\nX-T: v\r\n\r\n", 16)
    .unwrap()
    .unwrap();
  match last {
    ParsedChunk::Last(l) => assert_eq!(l.consumed(), 11),
    ParsedChunk::Data(_) => panic!("expected Last"),
  }
  assert_eq!(last.consumed(), 11);
}

#[test]
fn parse_chunk_trailers_into_caps_boundaries_and_transactional_slots() {
  // Effective cap = MAX_HEADERS.min(N): test N=0, N=2, N=64, N=80.
  let mut zero = HeaderSlots::<0>::new();
  let empty = parse_chunk_trailers_into(b"\r\n", &mut zero)
    .unwrap()
    .unwrap();
  assert!(empty.is_empty());
  assert_eq!(empty.header_count(), 0);
  assert_eq!(empty.consumed(), 2);
  assert_eq!(
    parse_chunk_trailers_into(b"X-A: 1\r\n\r\n", &mut zero).unwrap_err(),
    H1Error::TooManyHeaders(0)
  );
  // Bare LF on overflow line takes precedence over TooManyHeaders.
  assert!(matches!(
    parse_chunk_trailers_into(b"X-A: 1\n", &mut zero),
    Err(H1Error::Malformed(_))
  ));
  // Bare LF on a subsequent line after an overflow line takes precedence over
  // TooManyHeaders.
  assert!(matches!(
    parse_chunk_trailers_into(b"X:a\r\n\n", &mut zero),
    Err(H1Error::Malformed(d)) if d.at() == 5 && d.what().contains("bare CR or LF")
  ));
  // Incomplete overflow section (including after a complete overflow line)
  // returns Ok(None) until the terminating empty line arrives.
  assert!(
    parse_chunk_trailers_into(b"X-A: 1", &mut zero)
      .unwrap()
      .is_none()
  );
  assert!(
    parse_chunk_trailers_into(b"X:a\r\n", &mut zero)
      .unwrap()
      .is_none()
  );
  assert!(
    parse_chunk_trailers_into(b"X:a\r\n\r", &mut zero)
      .unwrap()
      .is_none()
  );
  // Excess field ending exactly at MAX_HEAD_BYTES (missing closing CRLF)
  // reports HeadTooLarge rather than TooManyHeaders.
  let mut overflow_exact = b"X:".to_vec();
  overflow_exact.resize(MAX_HEAD_BYTES - 2, b'a');
  overflow_exact.extend_from_slice(b"\r\n");
  assert_eq!(overflow_exact.len(), MAX_HEAD_BYTES);
  assert_eq!(
    parse_chunk_trailers_into(&overflow_exact, &mut zero).unwrap_err(),
    H1Error::HeadTooLarge(MAX_HEAD_BYTES)
  );
  // Syntax errors are deferred until the terminating empty line so incomplete
  // sections return Ok(None) and subsequent bare CR/LF or HeadTooLarge win.
  let mut syntax_slots = HeaderSlots::<4>::new();
  assert!(
    parse_chunk_trailers_into(b"Bad Name: x\r\n", &mut syntax_slots)
      .unwrap()
      .is_none()
  );
  assert!(matches!(
    parse_chunk_trailers_into(b"Bad Name: x\r\nFoo: bar\n\r\n", &mut syntax_slots),
    Err(H1Error::Malformed(d)) if d.at() == 21 && d.what().contains("bare CR or LF")
  ));
  let mut bad_then_huge = b"Bad Name: x\r\nX-Pad: ".to_vec();
  bad_then_huge.resize(MAX_HEAD_BYTES, b'p');
  assert_eq!(
    parse_chunk_trailers_into(&bad_then_huge, &mut syntax_slots).unwrap_err(),
    H1Error::HeadTooLarge(MAX_HEAD_BYTES)
  );
  assert!(matches!(
    parse_chunk_trailers_into(b"Bad Name: x\r\n\r\n", &mut syntax_slots),
    Err(H1Error::Malformed(d)) if d.at() == 3
  ));

  let mut small = HeaderSlots::<2>::new();
  let two = b"X-1: a\r\nX-2: b\r\n\r\n";
  let three = b"X-1: a\r\nX-2: b\r\nX-3: c\r\n\r\n";
  assert_eq!(
    parse_chunk_trailers_into(two, &mut small)
      .unwrap()
      .unwrap()
      .header_count(),
    2
  );
  assert_eq!(small.len(), 2);
  assert_eq!(
    parse_chunk_trailers_into(three, &mut small).unwrap_err(),
    H1Error::TooManyHeaders(2)
  );
  assert!(small.is_empty(), "slots must clear on TooManyHeaders");

  // N > MAX_HEADERS still enforces MAX_HEADERS.
  let mut wide = HeaderSlots::<80>::new();
  let mut at_max = Vec::new();
  for i in 0..MAX_HEADERS {
    at_max.extend_from_slice(format!("X-H{i}: v{i}\r\n").as_bytes());
  }
  at_max.extend_from_slice(b"\r\n");
  assert_eq!(
    parse_chunk_trailers_into(&at_max, &mut wide)
      .unwrap()
      .unwrap()
      .header_count(),
    MAX_HEADERS
  );
  let mut over_max = Vec::new();
  for i in 0..=MAX_HEADERS {
    over_max.extend_from_slice(format!("X-H{i}: v{i}\r\n").as_bytes());
  }
  over_max.extend_from_slice(b"\r\n");
  assert_eq!(
    parse_chunk_trailers_into(&over_max, &mut wide).unwrap_err(),
    H1Error::TooManyHeaders(MAX_HEADERS)
  );
  assert!(wide.is_empty());

  // Exact MAX_HEAD_BYTES boundary: a section of that length succeeds, its
  // prefixes return Ok(None), and one byte more returns HeadTooLarge.
  const PREFIX: &[u8] = b"X-Pad: ";
  const SUFFIX: &[u8] = b"\r\n\r\n";
  let pad_len = MAX_HEAD_BYTES - PREFIX.len() - SUFFIX.len();
  let mut at_bytes = Vec::with_capacity(MAX_HEAD_BYTES);
  at_bytes.extend_from_slice(PREFIX);
  at_bytes.resize(PREFIX.len() + pad_len, b'p');
  at_bytes.extend_from_slice(SUFFIX);
  assert_eq!(at_bytes.len(), MAX_HEAD_BYTES);

  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  for cut in [
    0,
    1,
    2,
    63,
    64,
    65,
    4096,
    MAX_HEAD_BYTES - 2,
    MAX_HEAD_BYTES - 1,
  ] {
    assert!(
      parse_chunk_trailers_into(&at_bytes[..cut], &mut slots)
        .unwrap()
        .is_none(),
      "cut={cut}"
    );
    assert!(slots.is_empty());
  }
  let parsed = parse_chunk_trailers_into(&at_bytes, &mut slots)
    .unwrap()
    .unwrap();
  assert_eq!(parsed.consumed(), MAX_HEAD_BYTES);
  assert_eq!(parsed.header_count(), 1);
  assert_eq!(parsed.get(0).unwrap().value().len(), pad_len);

  let mut over_bytes = Vec::with_capacity(MAX_HEAD_BYTES + 1);
  over_bytes.extend_from_slice(PREFIX);
  over_bytes.resize(PREFIX.len() + pad_len + 1, b'p');
  over_bytes.extend_from_slice(SUFFIX);
  assert_eq!(
    parse_chunk_trailers_into(&over_bytes, &mut slots).unwrap_err(),
    H1Error::HeadTooLarge(MAX_HEAD_BYTES)
  );
  assert!(slots.is_empty());

  // Unterminated MAX_HEAD_BYTES buffer fails with HeadTooLarge.
  let unterminated = vec![b'a'; MAX_HEAD_BYTES];
  assert_eq!(
    parse_chunk_trailers_into(&unterminated, &mut slots).unwrap_err(),
    H1Error::HeadTooLarge(MAX_HEAD_BYTES)
  );
  assert!(slots.is_empty());

  // DoubleEndedIterator & ExactSizeIterator on ParsedChunkTrailers::headers().
  let multi = b"X-A: one\r\nX-B: \ttwo \t\r\nX-C:\r\nX-Obs: \x80\xff\r\n\r\n";
  let t = parse_chunk_trailers_into(multi, &mut slots)
    .unwrap()
    .unwrap();
  let mut iter = t.headers();
  assert_eq!(iter.len(), 4);
  assert_eq!(iter.next_back().unwrap().value(), b"\x80\xff");
  assert_eq!(iter.next().unwrap().name(), "X-A");
  assert_eq!(iter.next_back().unwrap().value(), b"");
  assert_eq!(iter.next().unwrap().value(), b"two");
  assert_eq!(iter.next(), None);
  assert_eq!(iter.next_back(), None);
}

#[test]
fn differential_equivalence_against_connection_on_valid_partial_and_malformed_corpus() {
  let samples: &[&[u8]] = &[
    // Valid bodies.
    b"0\r\n\r\n",
    b"0\r\n\r\nNEXT_MSG",
    b"5\r\nhello\r\n0\r\n\r\n",
    b"4\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n",
    b"4;ext=1\r\nwiki\r\n5;a=\"x;\\\"y\";b=c\r\npedia\r\n000;z=1\r\n\r\n",
    b"6\r\na\r\n\r\nb\r\n0\r\n\r\n",
    b"1\r\na\r\n0\r\nX-Sum: sha256=ok\r\nX-Tag: \tone \r\nx-tag: two\r\nX-Empty:\r\n\r\n",
    b"1\r\na\r\n0\r\nContent-Length: 99\r\nX-Obs: caf\xC3\xA9\xFF\r\n\r\nNEXT",
    // Trailers crossing the 64-byte SIMD dispatch threshold.
    b"2\r\nhi\r\n0\r\nX-Long-One: 0123456789abcdef0123456789abcdef\r\nX-Long-Two: fedcba9876543210\r\n\r\n",
    // Partial bodies.
    b"",
    b"5",
    b"5\r",
    b"5\r\n",
    b"5\r\nhel",
    b"5\r\nhello",
    b"5\r\nhello\r",
    b"5\r\nhello\r\n",
    b"5\r\nhello\r\n0",
    b"5\r\nhello\r\n0\r",
    b"5\r\nhello\r\n0\r\n",
    b"5\r\nhello\r\n0\r\n\r",
    b"5\r\nhello\r\n0\r\nX-Sum: ok\r\n",
    b"5\r\nhello\r\n0\r\nX-Sum: ok\r\n\r",
    // Malformed bodies.
    b"zz\r\nhello\r\n0\r\n\r\n",
    b"5\nhello\r\n0\r\n\r\n",
    b"5\rhello\r\n0\r\n\r\n",
    b"5 \r\nhello\r\n0\r\n\r\n",
    b"5;bad ext\r\nhello\r\n0\r\n\r\n",
    b"10000000000000000\r\n",
    b"5\r\nhelloXX",
    b"5\r\nhello\rX",
    b"5\r\nhello\n",
    b"0\r\n\n",
    b"0\r\n\rX",
    b"0\r\n X-Sum: ok\r\n\r\n",
    b"0\r\nX-Sum: ok\r\n folded\r\n\r\n",
    b"0\r\nX-Sum : ok\r\n\r\n",
    b"0\r\n: ok\r\n\r\n",
    b"0\r\nNoColon\r\n\r\n",
    b"0\r\nBad{}Name: ok\r\n\r\n",
    b"0\r\nX-Sum: o\x00k\r\n\r\n",
    b"0\r\nX-Sum: ok\n\r\n",
  ];

  for &sample in samples {
    let via_conn = conn_decode_chunked_body(sample);
    let via_chunk = stateless_decode_chunked_body::<MAX_HEADERS>(sample);
    let via_size = streaming_size_decode_chunked_body(sample);

    assert_eq!(via_chunk, via_conn, "parse_chunk mismatch on {sample:?}");
    assert_eq!(
      via_size, via_conn,
      "parse_chunk_size mismatch on {sample:?}"
    );
  }
}

#[test]
fn every_prefix_of_valid_multi_chunk_and_trailer_body_is_partial_until_complete() {
  let body = b"4;a=\"x;y\"\r\nwiki\r\n5\r\npe\r\na\r\n0\r\nX-First: alpha\r\nX-Second: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\nNEXT";
  let end = body.len() - b"NEXT".len();

  for cut in 0..end {
    assert_eq!(
      stateless_decode_chunked_body::<MAX_HEADERS>(&body[..cut]),
      BodyOutcome::Partial,
      "parse_chunk cut={cut}"
    );
    assert_eq!(
      streaming_size_decode_chunked_body(&body[..cut]),
      BodyOutcome::Partial,
      "parse_chunk_size cut={cut}"
    );
  }

  let expected = conn_decode_chunked_body(body);
  assert_eq!(stateless_decode_chunked_body::<MAX_HEADERS>(body), expected);
  assert_eq!(streaming_size_decode_chunked_body(body), expected);
}

fn trailer_name_strategy() -> impl Strategy<Value = String> {
  prop::collection::vec(
    prop_oneof![
      Just(b'a'),
      Just(b'z'),
      Just(b'A'),
      Just(b'Z'),
      Just(b'0'),
      Just(b'9'),
      Just(b'-'),
      Just(b'_'),
    ],
    1..=12,
  )
  .prop_map(|bytes| {
    let mut name = String::from("X-");
    name.push_str(core::str::from_utf8(&bytes).expect("ASCII token"));
    name
  })
}

fn trailer_value_strategy() -> impl Strategy<Value = Vec<u8>> {
  prop::collection::vec(
    prop_oneof![
      Just(b'a'),
      Just(b'Z'),
      Just(b'0'),
      Just(b' '),
      Just(b'\t'),
      Just(b';'),
      Just(b'='),
      Just(0xC3u8),
      Just(0xA9u8),
    ],
    0..=24,
  )
}

fn ows_strategy() -> impl Strategy<Value = Vec<u8>> {
  prop::collection::vec(prop_oneof![Just(b' '), Just(b'\t')], 0..=2)
}

const MAX_PROP_CHUNKS: usize = if cfg!(miri) { 3 } else { 8 };
const MAX_PROP_PAYLOAD: usize = if cfg!(miri) { 16 } else { 48 };
const MAX_PROP_TRAILERS: usize = if cfg!(miri) { 3 } else { 10 };

fn chunked_proptest_config() -> ProptestConfig {
  #[cfg(miri)]
  {
    ProptestConfig {
      cases: 4,
      ..ProptestConfig::default()
    }
  }
  #[cfg(not(miri))]
  {
    ProptestConfig::default()
  }
}

proptest! {
  #![proptest_config(chunked_proptest_config())]

  #[test]
  fn random_chunked_bodies_match_connection_and_stay_partial_on_prefixes(
    chunks in prop::collection::vec(
      (
        prop::collection::vec(any::<u8>(), 1..=MAX_PROP_PAYLOAD),
        any::<bool>(),
        0usize..=4,
        prop_oneof![Just(""), Just(";ext=1"), Just(";a=\"x;\\\"y\"")],
      ),
      0..=MAX_PROP_CHUNKS,
    ),
    last_zeros in 1usize..=4,
    last_ext in prop_oneof![Just(""), Just(";final=ok")],
    trailers in prop::collection::vec(
      (trailer_name_strategy(), ows_strategy(), trailer_value_strategy(), ows_strategy()),
      0..=MAX_PROP_TRAILERS,
    ),
    pipelined in prop::collection::vec(any::<u8>(), 0..=16),
  ) {
    let mut raw = Vec::new();
    let mut expected_data = Vec::new();
    for (payload, upper, pad_zeros, ext) in &chunks {
      raw.extend(core::iter::repeat_n(b'0', *pad_zeros));
      if *upper {
        raw.extend_from_slice(format!("{:X}", payload.len()).as_bytes());
      } else {
        raw.extend_from_slice(format!("{:x}", payload.len()).as_bytes());
      }
      raw.extend_from_slice(ext.as_bytes());
      raw.extend_from_slice(b"\r\n");
      raw.extend_from_slice(payload);
      raw.extend_from_slice(b"\r\n");
      expected_data.extend_from_slice(payload);
    }
    raw.extend(core::iter::repeat_n(b'0', last_zeros));
    raw.extend_from_slice(last_ext.as_bytes());
    raw.extend_from_slice(b"\r\n");
    for (name, lead, val, trail) in &trailers {
      raw.extend_from_slice(name.as_bytes());
      raw.push(b':');
      raw.extend_from_slice(lead);
      raw.extend_from_slice(val);
      raw.extend_from_slice(trail);
      raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    let body_end = raw.len();
    raw.extend_from_slice(&pipelined);

    let via_conn = conn_decode_chunked_body(&raw);
    let via_chunk = stateless_decode_chunked_body::<MAX_HEADERS>(&raw);
    let via_size = streaming_size_decode_chunked_body(&raw);

    prop_assert_eq!(&via_chunk, &via_conn);
    prop_assert_eq!(&via_size, &via_conn);

    let BodyOutcome::Complete {
      data,
      trailers: decoded_trailers,
      consumed,
    } = via_chunk
    else {
      return Err(TestCaseError::fail("expected Complete body"));
    };
    prop_assert_eq!(data, expected_data);
    prop_assert_eq!(decoded_trailers.len(), trailers.len());
    prop_assert_eq!(consumed, body_end);

    // Sample interior cuts (including the last byte before completion) stay
    // Partial rather than falsely completing or erroring.
    for cut in [0, body_end / 3, (body_end * 2) / 3, body_end - 1] {
      prop_assert_eq!(
        stateless_decode_chunked_body::<MAX_HEADERS>(&raw[..cut]),
        BodyOutcome::Partial
      );
      prop_assert_eq!(
        streaming_size_decode_chunked_body(&raw[..cut]),
        BodyOutcome::Partial
      );
    }
  }
}
