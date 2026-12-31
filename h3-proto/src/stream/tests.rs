use super::*;
use crate::{
  frame::{FrameType, encode_header},
  qpack::encode_field_section,
};

/// One parsed item, borrowed from the current [`Stream::handle`] call.
enum StreamItem<'a> {
  Headers {
    kind: HeadersKind,
    headers: HeaderSet<'a>,
  },
  Data(&'a [u8]),
}

/// A stream that shares its buffers for heads with nobody.
struct Alone {
  fsm: Stream,
  heads: HeadBuffers,
}

impl Alone {
  const fn new() -> Self {
    Self::with(1)
  }

  /// With so many buffers.
  const fn with(buffers: u32) -> Self {
    Self {
      fsm: Stream::new(),
      heads: HeadBuffers::new(buffers),
    }
  }

  /// All of `bytes`, under the limits that a connection has unless told otherwise.
  fn feed<'a>(&'a mut self, bytes: &'a [u8], scratch: &'a mut [u8]) -> Items<'a> {
    self.under(SectionLimits::DEFAULT, bytes, scratch)
  }

  /// All of `bytes`, under `limits`.
  fn under<'a>(
    &'a mut self,
    limits: SectionLimits,
    bytes: &'a [u8],
    scratch: &'a mut [u8],
  ) -> Items<'a> {
    self.fsm.handle(bytes, 0, scratch, limits, &mut self.heads)
  }
}

impl core::ops::Deref for Alone {
  type Target = Stream;

  fn deref(&self) -> &Stream {
    &self.fsm
  }
}

impl core::ops::DerefMut for Alone {
  fn deref_mut(&mut self) -> &mut Stream {
    &mut self.fsm
  }
}

impl Items<'_> {
  /// Whether the lines of `section` are cached.
  fn is_cached(&self, section: Section) -> bool {
    self.headers_cached_for(section.octets(self.input, &self.fsm.held).len())
  }

  /// One step of a stream that is no tunnel, takes no promise and has no dynamic
  /// table.
  fn step(&mut self) -> Result<Option<Advanced>, AdvanceError> {
    self.advance(false, false, None)
  }

  /// The next item these bytes complete, or `Ok(None)` when they are exhausted.
  fn next(&mut self) -> Result<Option<StreamItem<'_>>, H3Error> {
    let advanced = loop {
      match self.step() {
        Ok(None) => return Ok(None),
        Ok(Some(Advanced::DataHeader(0))) => return Ok(Some(StreamItem::Data(&[]))),
        Ok(Some(Advanced::DataHeader(_))) => continue,
        Ok(Some(other)) => break other,
        Err(AdvanceError::Protocol(e)) => return Err(e),
        Err(AdvanceError::PushPromise) => return Err(H3Error::IdError),
        Err(AdvanceError::TooLarge { .. }) => return Err(H3Error::ExcessiveLoad),
        Err(AdvanceError::InvalidFieldName | AdvanceError::Blocked(_)) => {
          return Err(H3Error::QpackDecompressionFailed);
        }
        Err(AdvanceError::NoBuffer { .. }) => panic!("nobody else has a buffer"),
      }
    };
    match advanced {
      Advanced::Headers { section, kind } => Ok(Some(StreamItem::Headers {
        kind,
        headers: self.decode_section(section)?,
      })),
      Advanced::Data { start, end } => Ok(Some(StreamItem::Data(&self.input()[start..end]))),
      _ => panic!("a stream without push and without a dynamic table"),
    }
  }
}

fn headers_frame(headers: &[(&str, &str)]) -> std::vec::Vec<u8> {
  let mut payload = [0u8; 256];
  let plen = encode_field_section(headers.iter().copied(), &mut payload).unwrap();
  let mut out = std::vec::Vec::new();
  let mut hdr = [0u8; 16];
  let hn = encode_header(FrameType::Headers, plen as u64, &mut hdr).unwrap();
  out.extend_from_slice(&hdr[..hn]);
  out.extend_from_slice(&payload[..plen]);
  out
}

fn data_frame(payload: &[u8]) -> std::vec::Vec<u8> {
  let mut out = std::vec::Vec::new();
  let mut hdr = [0u8; 16];
  let hn = encode_header(FrameType::Data, payload.len() as u64, &mut hdr).unwrap();
  out.extend_from_slice(&hdr[..hn]);
  out.extend_from_slice(payload);
  out
}

#[test]
fn reads_headers_then_data() {
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let req = headers_frame(&[(":method", "CONNECT"), (":protocol", "websocket")]);
  {
    let mut items = s.feed(&req, &mut scratch);
    match items.next().unwrap().unwrap() {
      StreamItem::Headers {
        headers: mut hs, ..
      } => {
        let p = hs.next().unwrap().unwrap();
        assert_eq!((p.name(), p.value()), (":method", b"CONNECT".as_slice()));
        let p = hs.next().unwrap().unwrap();
        assert_eq!(
          (p.name(), p.value()),
          (":protocol", b"websocket".as_slice())
        );
        assert!(hs.next().unwrap().is_none());
      }
      _ => panic!("expected Headers"),
    }
    assert!(items.next().unwrap().is_none());
  }
  let data = data_frame(b"hi");
  let mut items = s.feed(&data, &mut scratch);
  match items.next().unwrap().unwrap() {
    StreamItem::Data(chunk) => assert_eq!(chunk, b"hi"),
    _ => panic!("expected Data"),
  }
  assert!(items.next().unwrap().is_none());
}

#[test]
fn split_reads_reassemble() {
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let req = headers_frame(&[(":method", "CONNECT")]);
  let mut saw = false;
  for b in &req {
    let mut items = s.feed(core::slice::from_ref(b), &mut scratch);
    while let Some(item) = items.next().unwrap() {
      if let StreamItem::Headers {
        headers: mut hs, ..
      } = item
      {
        assert_eq!(hs.next().unwrap().unwrap().name(), ":method");
        saw = true;
      }
    }
  }
  assert!(saw);
}

#[test]
fn fragmented_headers_decode_with_fresh_scratch_each_call() {
  // A HEADERS field section that arrives fragmented across many `handle` calls must
  // decode correctly even when the caller passes a DIFFERENT, freshly-zeroed scratch
  // on every call. The in-progress field section is owned by the FSM, so the caller's
  // scratch is only transient Huffman-output space and need not be preserved across
  // calls: accumulating the partial section into the caller scratch instead would
  // make a fresh buffer on the next call decode stale/zeroed bytes → corruption /
  // QPACK error.
  let expected: [(&str, &str); 5] = [
    (":method", "CONNECT"),
    (":scheme", "https"),
    (":path", "/chat"),
    (":authority", "example.com"),
    (":protocol", "websocket"),
  ];
  let req = headers_frame(&expected);
  let mut s = Alone::new();
  // Each decoded (name, value) pair must match `expected` in order. We compare
  // borrowed `&str`s directly (no owned String) so this works on the alloc tier
  // too. Collect into a fixed-size record of "did pair i match" flags.
  let mut idx = 0usize;
  // Feed one byte at a time, each time with a brand-new zeroed scratch buffer.
  for b in &req {
    let mut scratch = [0u8; 512]; // fresh, distinct buffer per call
    let mut items = s.feed(core::slice::from_ref(b), &mut scratch);
    while let Some(item) = items.next().unwrap() {
      if let StreamItem::Headers {
        headers: mut hs, ..
      } = item
      {
        while let Some(p) = hs.next().unwrap() {
          let want = expected.get(idx).expect("more pairs than expected");
          assert_eq!(
            (p.name(), p.value()),
            (want.0, want.1.as_bytes()),
            "pair {idx} mismatch"
          );
          idx = idx.saturating_add(1);
        }
      }
    }
  }
  assert_eq!(idx, expected.len(), "not all header pairs were decoded");
}

#[test]
fn fragmented_huffman_headers_decode_with_fresh_scratch_each_call() {
  // Huffman variant: the same fresh-scratch fragmentation, but with a Huffman-coded
  // value (:authority + Huffman("www.example.com")).
  // This exercises the completion path's use of the caller scratch as
  // Huffman-output space while the encoded section comes from FSM-owned storage.
  let fs: [u8; 16] = [
    0x00, 0x00, 0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
  ];
  let mut frame = std::vec::Vec::new();
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(crate::frame::FrameType::Headers, fs.len() as u64, &mut hdr)
    .unwrap();
  frame.extend_from_slice(&hdr[..hn]);
  frame.extend_from_slice(&fs);
  let mut s = Alone::new();
  let mut saw = false;
  for b in &frame {
    let mut scratch = [0u8; 512]; // fresh per call
    let mut items = s.feed(core::slice::from_ref(b), &mut scratch);
    while let Some(item) = items.next().unwrap() {
      if let StreamItem::Headers {
        headers: mut hs, ..
      } = item
      {
        let p = hs.next().unwrap().unwrap();
        assert_eq!(
          (p.name(), p.value()),
          (":authority", b"www.example.com".as_slice())
        );
        saw = true;
      }
    }
  }
  assert!(saw);
}

#[test]
fn a_section_over_the_limit_is_refused_at_its_header() {
  // One octet more than the limit is refused as soon as the header is here, and nothing of
  // it is held. The limit itself is no promise either: only what has arrived is held.
  let limits = SectionLimits {
    bytes: 1024,
    lines: 16,
  };
  let header = |len: u64| {
    let mut hdr = [0u8; 16];
    let n = encode_header(FrameType::Headers, len, &mut hdr).unwrap();
    hdr[..n].to_vec()
  };
  let mut scratch = [0u8; 512];
  for len in [1025, 16_384, 1 << 60] {
    let mut s = Alone::new();
    let bytes = header(len);
    let mut items = s.under(limits, &bytes, &mut scratch);
    assert!(matches!(
      items.step(),
      Err(AdvanceError::TooLarge { leading: true })
    ));
    assert_eq!(s.held_capacity(), 0);
    assert_eq!(s.fin(), Err(H3Error::ExcessiveLoad));
  }
  let mut s = Alone::new();
  let mut bytes = header(1024);
  assert!(matches!(
    s.under(limits, &bytes, &mut scratch).step(),
    Ok(None)
  ));
  assert_eq!(s.held_capacity(), 0, "a length is no promise");
  bytes = std::vec![0u8; 100];
  assert!(matches!(
    s.under(limits, &bytes, &mut scratch).step(),
    Ok(None)
  ));
  assert!((100..=200).contains(&s.held_capacity()));
}

#[test]
fn malformed_later_field_line_errors_without_draining_headers() {
  // A HEADERS frame whose field section has a VALID first field line (`:status 200`,
  // indexed static) followed by an INVALID one (an
  // indexed line with T=0 = a dynamic-table reference, which this static-only
  // decoder rejects) must make `handle`'s item iterator return the QPACK-mapped
  // error EAGERLY — before the caller pulls a single header out of the yielded
  // set. The FSM validates the whole section up front, so the error surfaces even
  // though the driver never drains the `HeaderSet`.
  //
  // Field section: prefix 0x00 0x00 (RIC=0, base=0); 0xd9 = indexed static line
  // for index 25 (`:status 200`); 0x80 = indexed line with the T (static) bit
  // clear, i.e. a dynamic-table reference -> DynamicReference -> QPACK error.
  let fs = [0x00u8, 0x00, 0xd9, 0x80];
  let mut frame = std::vec::Vec::new();
  let mut hdr = [0u8; 16];
  let hn = encode_header(FrameType::Headers, fs.len() as u64, &mut hdr).unwrap();
  frame.extend_from_slice(&hdr[..hn]);
  frame.extend_from_slice(&fs);
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let mut items = s.feed(&frame, &mut scratch);
  // The very first `next()` must be the error — NOT a `Headers` item the caller
  // would then have to drain to discover the fault.
  assert!(matches!(
    items.next(),
    Err(crate::error::H3Error::QpackDecompressionFailed)
  ));
}

#[test]
fn data_before_headers_is_unexpected() {
  let mut scratch = [0u8; 64];
  let mut s = Alone::new();
  let data = data_frame(b"");
  let mut items = s.feed(&data, &mut scratch);
  assert!(matches!(
    items.next(),
    Err(crate::error::H3Error::FrameUnexpected)
  ));
}

#[test]
fn second_leading_headers_is_a_second_initial_section() {
  // A second HEADERS section with no intervening DATA is not an FSM-level
  // placement error (it is an interim-1xx repeat candidate): the FSM stays in the
  // leading-HEADERS phase and tags it `Initial` again, leaving the
  // "only one final response" decision to the connection/validator (decided by
  // `:status`).
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let req = headers_frame(&[(":method", "CONNECT")]);
  {
    let mut items = s.feed(&req, &mut scratch);
    while items.next().unwrap().is_some() {}
  }
  let second = headers_frame(&[(":status", "200")]);
  let mut items = s.feed(&second, &mut scratch);
  assert!(matches!(
    items.next().unwrap().unwrap(),
    StreamItem::Headers {
      kind: HeadersKind::Initial,
      ..
    }
  ));
}

#[test]
fn settings_on_request_stream_is_unexpected() {
  let mut scratch = [0u8; 64];
  let mut s = Alone::new();
  let mut hdr = [0u8; 16];
  let hn = encode_header(FrameType::Settings, 0, &mut hdr).unwrap();
  let mut items = s.feed(&hdr[..hn], &mut scratch);
  assert!(matches!(
    items.next(),
    Err(crate::error::H3Error::FrameUnexpected)
  ));
}

#[test]
fn reserved_frame_on_request_stream_is_unexpected() {
  // An HTTP/2-reserved frame type (0x02, length 0) is forbidden on HTTP/3
  // (RFC 9114 §7.2.8): H3_FRAME_UNEXPECTED, not silently skipped.
  let mut scratch = [0u8; 64];
  let mut s = Alone::new();
  let mut items = s.feed(&[0x02, 0x00], &mut scratch);
  assert!(matches!(
    items.next(),
    Err(crate::error::H3Error::FrameUnexpected)
  ));
}

#[test]
fn goaway_frame_on_request_stream_is_unexpected() {
  // GOAWAY (0x07) is a control-stream frame; on the request stream it is
  // misplaced (RFC 9114 §7.2.6): H3_FRAME_UNEXPECTED.
  let mut scratch = [0u8; 64];
  let mut s = Alone::new();
  let mut items = s.feed(&[0x07, 0x00], &mut scratch);
  assert!(matches!(
    items.next(),
    Err(crate::error::H3Error::FrameUnexpected)
  ));
}

#[test]
fn push_promise_on_request_stream_is_id_error() {
  // PUSH_PROMISE (0x05) on the request stream carries a push id, but this crate
  // never enables server push (it never sends MAX_PUSH_ID, so the max push id
  // stays 0). The push id was never granted, so this is H3_ID_ERROR (RFC 9114
  // §7.2.5 / §8.1) — distinct from the FrameUnexpected placement errors.
  let mut scratch = [0u8; 64];
  let mut s = Alone::new();
  let mut items = s.feed(&[0x05, 0x00], &mut scratch);
  assert!(matches!(items.next(), Err(crate::error::H3Error::IdError)));
}

#[test]
fn unknown_frame_is_skipped() {
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let mut buf = std::vec::Vec::new();
  buf.extend_from_slice(&[0x21, 0x02, 0xaa, 0xbb]); // GREASE type 0x21, len 2, payload
  buf.extend_from_slice(&headers_frame(&[(":method", "CONNECT")]));
  let mut items = s.feed(&buf, &mut scratch);
  match items.next().unwrap().unwrap() {
    StreamItem::Headers {
      headers: mut hs, ..
    } => {
      assert_eq!(hs.next().unwrap().unwrap().name(), ":method")
    }
    _ => panic!("expected Headers after skipping GREASE"),
  }
}

#[test]
fn fin_after_leading_headers_without_complete_signal_is_request_incomplete() {
  // A completed leading HEADERS section alone does NOT make a FIN clean: the FSM stays in
  // `Phase::Headers` until the connection signals the leading message complete
  // (`complete_leading`, fired only on the final response / request, never on an interim
  // 1xx). A FIN here — the shape of `[interim 1xx] FIN`, where no `complete_leading` ran —
  // is `RequestIncomplete`, NOT a clean half-close. The clean case requires the signal;
  // see `complete_leading_then_fin_is_clean_half_close`.
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let req = headers_frame(&[(":method", "CONNECT")]);
  {
    let mut items = s.feed(&req, &mut scratch);
    while items.next().unwrap().is_some() {}
  }
  assert_eq!(
    s.fin(),
    Err(H3Error::RequestIncomplete),
    "a leading HEADERS without complete_leading (only interims seen) is incomplete on FIN"
  );
}

#[test]
fn fin_mid_frame_is_error() {
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let req = headers_frame(&[(":method", "CONNECT")]);
  {
    let mut items = s.feed(&req[..1], &mut scratch);
    while items.next().unwrap().is_some() {}
  }
  assert_eq!(s.fin(), Err(H3Error::FrameError));
}

#[test]
fn fin_before_headers_is_request_incomplete() {
  // A clean frame-boundary FIN that arrives BEFORE the mandatory CONNECT HEADERS
  // (the FSM never left AwaitingHeaders) is an incomplete request, not a graceful
  // half-close: the field section never arrived (RFC 9114 §8.1).
  let s = Alone::new();
  assert_eq!(s.fin(), Err(H3Error::RequestIncomplete));
}

#[test]
fn zero_length_data_frame_yields_one_empty_occurrence() {
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let req = headers_frame(&[(":method", "CONNECT")]);
  {
    let mut items = s.feed(&req, &mut scratch);
    while items.next().unwrap().is_some() {}
  }
  // A zero-length DATA frame (header only, no payload) is a real DATA occurrence: it
  // yields exactly ONE empty `StreamItem::Data` rather than being silently skipped,
  // so the connection's establishment gate sees every DATA frame. The next call
  // resumes at a clean frame boundary (no stuck `Cur::Data`).
  let empty = data_frame(b"");
  {
    let mut items = s.feed(&empty, &mut scratch);
    match items.next().unwrap() {
      Some(StreamItem::Data(chunk)) => assert!(chunk.is_empty(), "one empty DATA occurrence"),
      other => panic!(
        "expected one empty Data occurrence, got {:?}",
        other.is_some()
      ),
    }
    assert!(
      items.next().unwrap().is_none(),
      "exactly one occurrence, then the boundary"
    );
  }
  // ... and the stream is left at a clean boundary.
  assert!(s.fin().is_ok());
}

#[test]
fn zero_length_then_nonempty_data_yields_both_occurrences() {
  // The empty DATA occurrence must not stall the FSM: a length-0 DATA frame followed by
  // a non-empty one yields the empty occurrence first, then the non-empty chunk — so a
  // connection skipping the empty still reaches the next real frame.
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let req = headers_frame(&[(":method", "CONNECT")]);
  {
    let mut items = s.feed(&req, &mut scratch);
    while items.next().unwrap().is_some() {}
  }
  let mut buf = std::vec::Vec::new();
  buf.extend_from_slice(&data_frame(b""));
  buf.extend_from_slice(&data_frame(b"tail"));
  let mut chunks: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();
  {
    let mut items = s.feed(&buf, &mut scratch);
    while let Some(item) = items.next().unwrap() {
      if let StreamItem::Data(c) = item {
        chunks.push(c.to_vec());
      }
    }
  }
  assert_eq!(
    chunks,
    std::vec![std::vec::Vec::new(), b"tail".to_vec()],
    "an empty occurrence then the non-empty chunk"
  );
  assert!(s.fin().is_ok());
}

#[test]
fn multiple_data_frames_in_one_buffer() {
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let req = headers_frame(&[(":method", "CONNECT")]);
  {
    let mut items = s.feed(&req, &mut scratch);
    while items.next().unwrap().is_some() {}
  }
  let mut buf = std::vec::Vec::new();
  buf.extend_from_slice(&data_frame(b"aa"));
  buf.extend_from_slice(&data_frame(b"bb"));
  let mut chunks: std::vec::Vec<std::vec::Vec<u8>> = std::vec::Vec::new();
  let mut items = s.feed(&buf, &mut scratch);
  while let Some(item) = items.next().unwrap() {
    if let StreamItem::Data(c) = item {
      chunks.push(c.to_vec());
    }
  }
  assert_eq!(chunks, std::vec![b"aa".to_vec(), b"bb".to_vec()]);
}

#[test]
fn data_frame_split_across_calls() {
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let req = headers_frame(&[(":method", "CONNECT")]);
  {
    let mut items = s.feed(&req, &mut scratch);
    while items.next().unwrap().is_some() {}
  }
  let data = data_frame(b"hello");
  let mid = data.len() - 2;
  let mut collected = std::vec::Vec::new();
  {
    let mut items = s.feed(&data[..mid], &mut scratch);
    while let Some(item) = items.next().unwrap() {
      if let StreamItem::Data(c) = item {
        collected.extend_from_slice(c);
      }
    }
  }
  {
    let mut items = s.feed(&data[mid..], &mut scratch);
    while let Some(item) = items.next().unwrap() {
      if let StreamItem::Data(c) = item {
        collected.extend_from_slice(c);
      }
    }
  }
  assert_eq!(collected, b"hello");
}

#[test]
fn decodes_huffman_value_through_fsm() {
  // A HEADERS frame whose field section is name-ref :authority + Huffman("www.example.com").
  let fs: [u8; 16] = [
    0x00, 0x00, 0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
  ];
  let mut frame = std::vec::Vec::new();
  let mut hdr = [0u8; 16];
  let hn = crate::frame::encode_header(crate::frame::FrameType::Headers, fs.len() as u64, &mut hdr)
    .unwrap();
  frame.extend_from_slice(&hdr[..hn]);
  frame.extend_from_slice(&fs);
  let mut scratch = [0u8; 512];
  let mut s = Alone::new();
  let mut items = s.feed(&frame, &mut scratch);
  match items.next().unwrap().unwrap() {
    StreamItem::Headers {
      headers: mut hs, ..
    } => {
      let p = hs.next().unwrap().unwrap();
      assert_eq!(
        (p.name(), p.value()),
        (":authority", b"www.example.com".as_slice())
      );
    }
    _ => panic!("expected Headers"),
  }
}

// A field section after a DATA frame is a trailers section, tagged Trailers.
#[test]
fn headers_then_data_then_trailers_are_tagged() {
  // HEADERS(0x01) len=3 [0x00,0x00,0xd1 = :method: GET], DATA(0x00) len=2 [b"hi"],
  // HEADERS(0x01) len=3 [trailers field section: indexed static :status not valid
  // for trailers, but the FSM only checks PLACEMENT here, so reuse 0x00,0x00,0xd1].
  let mut s = Alone::new();
  let bytes = [
    0x01, 0x03, 0x00, 0x00, 0xd1, // HEADERS (final, per placement = first)
    0x00, 0x02, b'h', b'i', // DATA
    0x01, 0x03, 0x00, 0x00, 0xd1, // HEADERS after DATA = trailers
  ];
  let mut scratch = [0u8; 256];
  let mut items = s.feed(&bytes, &mut scratch);
  // First item: a header section, placement-kind Initial.
  let first = items.next().expect("ok").expect("some");
  let StreamItem::Headers { kind, .. } = first else {
    panic!("expected Headers, got Data");
  };
  assert_eq!(kind, HeadersKind::Initial);
  // Second item: the DATA chunk.
  assert!(matches!(items.next().expect("ok").expect("some"), StreamItem::Data(b) if b == b"hi"));
  // Third item: a trailers section.
  let third = items.next().expect("ok").expect("some");
  let StreamItem::Headers { kind, .. } = third else {
    panic!("expected trailers Headers");
  };
  assert_eq!(kind, HeadersKind::Trailers);
  assert!(items.next().expect("ok").is_none());
}

// A second non-trailers HEADERS with no intervening DATA is still allowed at the
// FSM level (interim 1xx are repeated HEADERS); the FSM tags both Initial and lets
// the connection/validator decide interim-vs-final by status.
#[test]
fn repeated_initial_headers_before_data_are_allowed() {
  let mut s = Alone::new();
  let bytes = [
    0x01, 0x03, 0x00, 0x00, 0xd1, // HEADERS #1 (interim candidate)
    0x01, 0x03, 0x00, 0x00, 0xd1, // HEADERS #2 (final candidate)
  ];
  let mut scratch = [0u8; 256];
  let mut items = s.feed(&bytes, &mut scratch);
  assert!(matches!(
    items.next().expect("ok").expect("some"),
    StreamItem::Headers {
      kind: HeadersKind::Initial,
      ..
    }
  ));
  assert!(matches!(
    items.next().expect("ok").expect("some"),
    StreamItem::Headers {
      kind: HeadersKind::Initial,
      ..
    }
  ));
  assert!(items.next().expect("ok").is_none());
}

// After the connection signals the leading message complete (`complete_leading`), a
// HEADERS section with NO intervening DATA is the trailing section (bodyless trailers,
// RFC 9114 §4.1) — tagged `Trailers`, not `Initial`. Without the signal the same two
// sections are both `Initial` (see `repeated_initial_headers_before_data_are_allowed`),
// so this pins that the signal is what flips the second to trailers.
#[test]
fn complete_leading_makes_next_headers_bodyless_trailers() {
  let mut s = Alone::new();
  // First feed: the leading HEADERS section (tagged Initial).
  {
    let bytes = [0x01, 0x03, 0x00, 0x00, 0xd1]; // HEADERS (leading)
    let mut scratch = [0u8; 256];
    let mut items = s.feed(&bytes, &mut scratch);
    assert!(matches!(
      items.next().expect("ok").expect("some"),
      StreamItem::Headers {
        kind: HeadersKind::Initial,
        ..
      }
    ));
    assert!(items.next().expect("ok").is_none());
  }
  // The connection signals the leading message complete (request / final response).
  s.complete_leading();
  // Second feed: a HEADERS section with NO DATA in between — now BODYLESS trailers.
  {
    let bytes = [0x01, 0x03, 0x00, 0x00, 0xd1]; // HEADERS (bodyless trailers)
    let mut scratch = [0u8; 256];
    let mut items = s.feed(&bytes, &mut scratch);
    assert!(matches!(
      items.next().expect("ok").expect("some"),
      StreamItem::Headers {
        kind: HeadersKind::Trailers,
        ..
      }
    ));
    assert!(items.next().expect("ok").is_none());
  }
  // A frame-boundary FIN after bodyless trailers is a clean half-close.
  assert!(s.fin().is_ok());
}

// `complete_leading` leaves the FSM in a clean-FIN state even with NO trailers and NO
// DATA: a bodyless final response / request then FIN is a clean half-close (the message
// is complete), not `RequestIncomplete`.
#[test]
fn complete_leading_then_fin_is_clean_half_close() {
  let mut s = Alone::new();
  {
    let bytes = [0x01, 0x03, 0x00, 0x00, 0xd1]; // HEADERS (leading)
    let mut scratch = [0u8; 256];
    let mut items = s.feed(&bytes, &mut scratch);
    let _ = items.next().expect("ok").expect("some");
  }
  s.complete_leading();
  assert!(
    s.fin().is_ok(),
    "a bodyless leading message then FIN is clean"
  );
}

// After `complete_leading`, a DATA frame still begins the body (LeadingDone -> Body), and a
// HEADERS section after that DATA is trailers — the post-leading state funnels into the
// existing body/trailers path identically.
#[test]
fn complete_leading_then_data_then_trailers() {
  let mut s = Alone::new();
  {
    let bytes = [0x01, 0x03, 0x00, 0x00, 0xd1]; // HEADERS (leading)
    let mut scratch = [0u8; 256];
    let _ = s
      .feed(&bytes, &mut scratch)
      .next()
      .expect("ok")
      .expect("some");
  }
  s.complete_leading();
  let bytes = [
    0x00, 0x02, b'h', b'i', // DATA
    0x01, 0x03, 0x00, 0x00, 0xd1, // HEADERS after DATA = trailers
  ];
  let mut scratch = [0u8; 256];
  let mut items = s.feed(&bytes, &mut scratch);
  assert!(matches!(items.next().expect("ok").expect("some"), StreamItem::Data(b) if b == b"hi"));
  assert!(matches!(
    items.next().expect("ok").expect("some"),
    StreamItem::Headers {
      kind: HeadersKind::Trailers,
      ..
    }
  ));
  assert!(items.next().expect("ok").is_none());
}

// A HEADERS after trailers is a frame-placement error (nothing follows trailers).
#[test]
fn data_after_trailers_is_frame_unexpected() {
  let mut s = Alone::new();
  let bytes = [
    0x01, 0x03, 0x00, 0x00, 0xd1, // HEADERS (initial)
    0x00, 0x01, b'x', // DATA
    0x01, 0x03, 0x00, 0x00, 0xd1, // trailers
    0x00, 0x01, b'y', // DATA after trailers — illegal
  ];
  let mut scratch = [0u8; 256];
  let mut items = s.feed(&bytes, &mut scratch);
  let _ = items.next(); // Initial
  let _ = items.next(); // Data
  let _ = items.next(); // Trailers
  // `StreamItem` does not implement `Debug` (its `HeaderSet` holds borrowed Huffman
  // scratch), so match the error rather than `unwrap_err()` (which needs `Ok: Debug`).
  assert!(matches!(items.next(), Err(H3Error::FrameUnexpected)));
}

#[test]
fn unknown_frame_is_skipped_in_leading_done_body_and_after_trailers() {
  // Exclusion: GREASE / unknown extension frames (e.g. type 0x21) are skipped in every
  // phase — including LeadingDone (after complete_leading, before DATA), Body, and
  // Trailers (where DATA and HEADERS are forbidden).
  let mut s = Alone::new();
  let mut scratch = [0u8; 256];

  // Leading HEADERS -> complete_leading() puts FSM in Phase::LeadingDone.
  let initial = [0x01, 0x03, 0x00, 0x00, 0xd1];
  {
    let mut items = s.feed(&initial, &mut scratch);
    assert!(matches!(
      items.next().expect("ok").expect("some"),
      StreamItem::Headers {
        kind: HeadersKind::Initial,
        ..
      }
    ));
    assert!(items.next().expect("ok").is_none());
  }
  s.complete_leading();

  // Unknown frame in LeadingDone, then DATA, then unknown in Body, then Trailers,
  // then unknown in Trailers.
  let wire = [
    0x21, 0x02, 0xaa, 0xbb, // GREASE in LeadingDone
    0x00, 0x02, b'o', b'k', // DATA (moves to Body)
    0x21, 0x01, 0xcc, // GREASE in Body
    0x01, 0x03, 0x00, 0x00, 0xd1, // Trailers (moves to Trailers)
    0x21, 0x03, 0x01, 0x02,
    0x03, // GREASE after Trailers (excluded from nothing-after-trailers)
  ];
  {
    let mut items = s.feed(&wire, &mut scratch);
    assert!(matches!(
      items.next().expect("ok").expect("some"),
      StreamItem::Data(b) if b == b"ok"
    ));
    assert!(matches!(
      items.next().expect("ok").expect("some"),
      StreamItem::Headers {
        kind: HeadersKind::Trailers,
        ..
      }
    ));
    assert!(items.next().expect("ok").is_none());
  }
  assert_eq!(s.fin(), Ok(()));
}

#[test]
fn non_first_headers_excluded_from_eager_qpack_validation_in_advance() {
  // Exclusion: `Items::advance` eager-validates the first HEADERS section, but skips
  // eager QPACK decode on subsequent sections (`headers_seen == true`) so higher layers
  // can enforce placement rules before decoding the payload.
  let mut scratch = [0u8; 256];
  // Malformed QPACK section: RIC=1 (dynamic table reference).
  let bad_headers = [0x01, 0x02, 0x01, 0x00];

  // Control: as the FIRST HEADERS section, `advance` rejects it eagerly.
  {
    let mut s = Alone::new();
    let mut items = s.feed(&bad_headers, &mut scratch);
    assert!(matches!(
      items.step(),
      Err(AdvanceError::Protocol(H3Error::QpackDecompressionFailed))
    ));
  }

  // Excluded case 1: repeated leading HEADERS (second Initial) defers QPACK decode.
  {
    let mut s = Alone::new();
    let mut wire = std::vec::Vec::new();
    wire.extend_from_slice(&[0x01, 0x03, 0x00, 0x00, 0xd1]); // valid first Initial
    wire.extend_from_slice(&bad_headers); // malformed second Initial
    let mut items = s.feed(&wire, &mut scratch);
    assert!(matches!(
      items.step(),
      Ok(Some(Advanced::Headers {
        kind: HeadersKind::Initial,
        ..
      }))
    ));
    let section = match items.step() {
      Ok(Some(Advanced::Headers {
        section,
        kind: HeadersKind::Initial,
      })) => section,
      _ => panic!("second Initial HEADERS must defer QPACK validation past advance"),
    };
    assert!(matches!(
      items.decode_section(section),
      Err(H3Error::QpackDecompressionFailed)
    ));
  }

  // Excluded case 2: trailing HEADERS after DATA also defers QPACK decode past advance.
  {
    let mut s = Alone::new();
    let mut wire = std::vec::Vec::new();
    wire.extend_from_slice(&[0x01, 0x03, 0x00, 0x00, 0xd1]); // valid Initial
    wire.extend_from_slice(&[0x00, 0x01, b'a']); // DATA
    wire.extend_from_slice(&bad_headers); // malformed Trailers
    let mut items = s.feed(&wire, &mut scratch);
    assert!(matches!(items.step(), Ok(Some(Advanced::Headers { .. }))));
    assert!(matches!(items.step(), Ok(Some(Advanced::DataHeader(1)))));
    assert!(matches!(items.step(), Ok(Some(Advanced::Data { .. }))));
    let section = match items.step() {
      Ok(Some(Advanced::Headers {
        section,
        kind: HeadersKind::Trailers,
      })) => section,
      _ => panic!("Trailers HEADERS must defer QPACK validation past advance"),
    };
    assert!(matches!(
      items.decode_section(section),
      Err(H3Error::QpackDecompressionFailed)
    ));
  }
}

#[test]
fn buffered_headers_cached_on_first_section_and_invalidated_on_next_headers() {
  let first_qpack: &[u8] = &[
    0x00, 0x00, // prefix
    0xcf, // :method: CONNECT
    0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff, 0x25, b'x',
    b'-', b'r', b'a', b'w', 0x02, b'o', b'k',
  ];
  let trailers_qpack: &[u8] = &[
    0x00, 0x00, // prefix
    0x26, b'x', b'-', b't', b'r', b'l', b'r', 0x84, 0x18, 0xc6, 0x31, 0x8f,
  ];
  let mut wire = std::vec::Vec::new();
  let mut hdr = [0u8; 16];
  let hn = encode_header(FrameType::Headers, first_qpack.len() as u64, &mut hdr).unwrap();
  wire.extend_from_slice(&hdr[..hn]);
  wire.extend_from_slice(first_qpack);
  wire.extend_from_slice(&data_frame(b"body"));
  let tn = encode_header(FrameType::Headers, trailers_qpack.len() as u64, &mut hdr).unwrap();
  wire.extend_from_slice(&hdr[..tn]);
  wire.extend_from_slice(trailers_qpack);

  let mut scratch = [0u8; 256];
  let mut s = Alone::new();
  let mut items = s.feed(&wire, &mut scratch);

  let first = match items.step() {
    Ok(Some(Advanced::Headers {
      section,
      kind: HeadersKind::Initial,
    })) => section,
    _ => panic!("expected Initial HEADERS"),
  };
  assert!(items.is_cached(first));
  for _ in 0..2 {
    let mut hs = items.decode_section(first).expect("cached");
    let p0 = hs.next().unwrap().unwrap();
    assert_eq!((p0.name(), p0.value()), (":method", b"CONNECT".as_slice()));
    let p1 = hs.next().unwrap().unwrap();
    assert_eq!(
      (p1.name(), p1.value()),
      (":authority", b"www.example.com".as_slice())
    );
    let p2 = hs.next().unwrap().unwrap();
    assert_eq!((p2.name(), p2.value()), ("x-raw", b"ok".as_slice()));
    assert!(hs.next().unwrap().is_none());
  }

  assert!(matches!(items.step(), Ok(Some(Advanced::DataHeader(_)))));
  assert!(matches!(items.step(), Ok(Some(Advanced::Data { .. }))));

  let trailers = match items.step() {
    Ok(Some(Advanced::Headers {
      section,
      kind: HeadersKind::Trailers,
    })) => section,
    _ => panic!("expected Trailers HEADERS"),
  };
  assert!(!items.is_cached(trailers));
  {
    let mut hs = items.decode_section(trailers).expect("streaming trailers");
    let p = hs.next().unwrap().unwrap();
    assert_eq!((p.name(), p.value()), ("x-trlr", b"aaaaaa".as_slice()));
    assert!(hs.next().unwrap().is_none());
  }
  assert!(matches!(items.step(), Ok(None)));
}

#[test]
fn stream_handles_cumulative_scratch_fallback_and_over_cap_headers() {
  // Case 1: 3 Huffman values (6 bytes each = 18 B cumulative) with an 8-byte scratch.
  let huff_qpack: &[u8] = &[
    0x00, 0x00, // prefix
    0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, 0x50, 0x84, 0x18, 0xc6, 0x31, 0x8f, 0x50, 0x84, 0x18, 0xc6,
    0x31, 0x8f,
  ];
  let mut wire = std::vec::Vec::new();
  let mut hdr = [0u8; 16];
  let hn = encode_header(FrameType::Headers, huff_qpack.len() as u64, &mut hdr).unwrap();
  wire.extend_from_slice(&hdr[..hn]);
  wire.extend_from_slice(huff_qpack);

  let mut small_scratch = [0u8; 8];
  let mut s = Alone::new();
  {
    let mut items = s.feed(&wire, &mut small_scratch);
    match items.next().expect("fallback ok").expect("headers") {
      StreamItem::Headers {
        kind: HeadersKind::Initial,
        headers: mut hs,
      } => {
        for _ in 0..3 {
          let p = hs.next().unwrap().unwrap();
          assert_eq!((p.name(), p.value()), (":authority", b"aaaaaa".as_slice()));
        }
        assert!(hs.next().unwrap().is_none());
      }
      _ => panic!("expected Initial Headers"),
    }
    assert!(items.next().unwrap().is_none());
  }

  // Case 2: SECTION_CACHE_CAP + 5 indexed headers exceed inline cache capacity.
  let count = crate::qpack::SECTION_CACHE_CAP + 5;
  let mut many_qpack = std::vec::Vec::with_capacity(count + 2);
  many_qpack.extend_from_slice(&[0x00, 0x00]);
  many_qpack.resize(count + 2, 0xcf);
  let mut many_wire = std::vec::Vec::new();
  let mn = encode_header(FrameType::Headers, many_qpack.len() as u64, &mut hdr).unwrap();
  many_wire.extend_from_slice(&hdr[..mn]);
  many_wire.extend_from_slice(&many_qpack);

  let mut scratch = [0u8; 64];
  let mut s2 = Alone::new();
  let mut items = s2.feed(&many_wire, &mut scratch);
  match items
    .next()
    .expect("over-cap fallback ok")
    .expect("headers")
  {
    StreamItem::Headers {
      kind: HeadersKind::Initial,
      headers: mut hs,
    } => {
      let mut seen = 0usize;
      while let Some(p) = hs.next().unwrap() {
        assert_eq!((p.name(), p.value()), (":method", b"CONNECT".as_slice()));
        seen += 1;
      }
      assert_eq!(seen, count);
    }
    _ => panic!("expected Initial Headers"),
  }
  assert!(items.next().unwrap().is_none());
}

#[test]
fn stream_cache_stays_empty_on_fragmented_headers_and_data_only_reads() {
  let req_qpack: &[u8] = &[0x00, 0x00, 0xcf]; // :method: CONNECT
  let mut req_frame = std::vec::Vec::new();
  let mut hdr = [0u8; 16];
  let rn = encode_header(FrameType::Headers, req_qpack.len() as u64, &mut hdr).unwrap();
  req_frame.extend_from_slice(&hdr[..rn]);
  req_frame.extend_from_slice(req_qpack);

  let data_wire = data_frame(b"hello");

  let mut s = Alone::new();
  let mut scratch = [0u8; 64];

  // Fragmented first HEADERS: cache stays empty (`None`) while incomplete.
  {
    let mut items = s.feed(&req_frame[..req_frame.len() - 1], &mut scratch);
    assert!(items.cache_is_empty());
    assert!(matches!(items.step(), Ok(None)));
    assert!(items.cache_is_empty());
  }

  // Final byte completes the first HEADERS section and populates the cache.
  {
    let mut items = s.feed(&req_frame[req_frame.len() - 1..], &mut scratch);
    assert!(items.cache_is_empty());
    let section = match items.step() {
      Ok(Some(Advanced::Headers {
        section,
        kind: HeadersKind::Initial,
      })) => section,
      _ => panic!("expected Initial HEADERS"),
    };
    assert!(!items.cache_is_empty());
    assert!(items.is_cached(section));
    let mut hs = items.decode_section(section).unwrap();
    let p = hs.next().unwrap().unwrap();
    assert_eq!((p.name(), p.value()), (":method", b"CONNECT".as_slice()));
    assert!(hs.next().unwrap().is_none());
  }

  // Subsequent DATA-only reads never populate the cache.
  let mut got = std::vec::Vec::new();
  for chunk in data_wire.chunks(1) {
    let mut items = s.feed(chunk, &mut scratch);
    assert!(items.cache_is_empty());
    loop {
      match items.step() {
        Ok(Some(Advanced::DataHeader(_))) => {}
        Ok(Some(Advanced::Data { start, end })) => {
          got.extend_from_slice(&items.input()[start..end]);
        }
        Ok(None) => break,
        _ => panic!("expected DATA or Ok(None)"),
      }
    }
    assert!(items.cache_is_empty());
  }
  assert_eq!(got, b"hello");
}

#[test]
fn stream_latches_first_wire_error_across_next_handle_and_fin() {
  // `00 04 01 02 00 00` on a fresh stream -> DATA before
  // HEADERS is FrameUnexpected. A second `next()`, a new `handle()` call, and
  // `fin()` must all return that latched FrameUnexpected rather than parsing
  // the DATA payload `01 02 00 00` as a HEADERS frame.
  let mut scratch = [0u8; 64];
  let mut s = Alone::new();
  {
    let mut items = s.feed(&[0x00, 0x04, 0x01, 0x02, 0x00, 0x00], &mut scratch);
    assert!(matches!(items.next(), Err(H3Error::FrameUnexpected)));
    assert!(matches!(items.next(), Err(H3Error::FrameUnexpected)));
  }
  assert_eq!(s.fin(), Err(H3Error::FrameUnexpected));
  {
    let mut items2 = s.feed(&[0x01, 0x02, 0x00, 0x00], &mut scratch);
    assert!(matches!(items2.next(), Err(H3Error::FrameUnexpected)));
  }

  // Refused first HEADERS section also latches its error so subsequent bytes
  // are never appended to the refused section.
  let mut s2 = Alone::new();
  let bad_hdr = [0x01u8, 0x02, 0x01, 0x00]; // RIC=1 -> QpackDecompressionFailed
  {
    let mut items = s2.feed(&bad_hdr, &mut scratch);
    assert!(matches!(
      items.next(),
      Err(H3Error::QpackDecompressionFailed)
    ));
    assert!(matches!(
      items.next(),
      Err(H3Error::QpackDecompressionFailed)
    ));
  }
  assert_eq!(s2.fin(), Err(H3Error::QpackDecompressionFailed));
  {
    let mut items2 = s2.feed(&[0x00, 0x00], &mut scratch);
    assert!(matches!(
      items2.next(),
      Err(H3Error::QpackDecompressionFailed)
    ));
  }
}

#[test]
fn a_section_has_a_buffer_while_it_is_under_way() {
  let frame = headers_frame(&[(":status", "200")]);
  let mut scratch = [0u8; 64];
  let mut s = Alone::new();
  // The header of a frame alone needs none, nor does a section that comes whole behind it.
  let (header, section) = frame.split_at(2);
  assert!(matches!(s.feed(header, &mut scratch).step(), Ok(None)));
  assert_eq!((s.buffer(), s.heads.away()), (HeadBuffer::None, 0));
  let mut items = s.feed(section, &mut scratch);
  assert!(matches!(
    items.step(),
    Ok(Some(Advanced::Headers {
      section: Section::Input { .. },
      ..
    }))
  ));
  assert!(matches!(items.step(), Ok(None)));
  assert_eq!((s.buffer(), s.heads.away()), (HeadBuffer::None, 0));
  // One that comes in pieces has one from its first octet on, until it has been read.
  let (first, last) = frame.split_at(3);
  assert!(matches!(s.feed(first, &mut scratch).step(), Ok(None)));
  assert_eq!((s.buffer(), s.heads.away()), (HeadBuffer::Held, 1));
  let mut items = s.feed(last, &mut scratch);
  assert!(matches!(
    items.step(),
    Ok(Some(Advanced::Headers {
      section: Section::Held { .. },
      ..
    }))
  ));
  assert!(matches!(items.step(), Ok(None)));
  assert_eq!((s.buffer(), s.heads.away()), (HeadBuffer::None, 0));
}

#[test]
fn without_a_buffer_the_cursor_stays_in_front_of_the_section() {
  let frame = headers_frame(&[(":status", "200")]);
  let mut scratch = [0u8; 64];
  let mut s = Alone::with(0);
  let mut items = s.feed(&frame[..frame.len() - 1], &mut scratch);
  for _ in 0..2 {
    assert!(matches!(
      items.step(),
      Err(AdvanceError::NoBuffer { leading: true })
    ));
    assert_eq!(items.taken(), 2, "the header of the frame alone");
  }
  assert_eq!((s.held_capacity(), s.fin()), (0, Err(H3Error::FrameError)));
  // Nothing is latched: with one the section is read.
  s.heads = HeadBuffers::new(1);
  let mut items = s.feed(&frame[2..4], &mut scratch);
  assert!(matches!(items.step(), Ok(None)));
  assert_eq!(items.taken(), 2);
  assert!(matches!(
    s.feed(&frame[4..], &mut scratch).step(),
    Ok(Some(Advanced::Headers { .. }))
  ));
}
