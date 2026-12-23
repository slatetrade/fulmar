//! The stateless head parsers, for the suites that hold a corpus of heads. In a
//! build with `memspan` and `differential` each call also asks the exact path alone,
//! and the index in front of it must change nothing.

#![allow(dead_code)]

use h1_proto::{H1Error, HeaderSlots, ParseOptions, ParsedRequestHead, ParsedResponseHead};

/// Slots that an earlier head has left behind, as a caller hands them in again.
#[cfg(all(feature = "memspan", feature = "differential"))]
fn used_slots<const N: usize>() -> HeaderSlots<N> {
  let mut slots = HeaderSlots::new();
  let earlier = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  let earlier = h1_proto::parse_request_head_into(earlier, &mut slots, ParseOptions::strict());
  assert!(matches!(earlier, Ok(Some(_))));
  slots
}

pub fn parse_request_head_into<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  #[cfg(all(feature = "memspan", feature = "differential"))]
  {
    let mut exact_slots = HeaderSlots::<N>::new();
    let exact =
      h1_proto::__differential::parse_request_head_exactly(input, &mut exact_slots, options);
    let mut slots = used_slots::<N>();
    let indexed = h1_proto::parse_request_head_into(input, &mut slots, options);
    match (&indexed, &exact) {
      (Ok(Some(indexed)), Ok(Some(exact))) => {
        assert_eq!(indexed.consumed(), exact.consumed());
        let (line, want) = (indexed.request_line(), exact.request_line());
        assert_eq!(line.method, want.method);
        assert_eq!(line.target, want.target);
        assert_eq!(line.version, want.version);
        assert_eq!(indexed.method_bytes(), exact.method_bytes());
        assert_eq!(indexed.target_bytes(), exact.target_bytes());
        assert_eq!(indexed.version(), exact.version());
        assert_eq!(indexed.framing(), exact.framing());
        assert!(indexed.headers().eq(exact.headers()));
      }
      (Ok(None), Ok(None)) => {}
      (Err(indexed), Err(exact)) => assert_eq!(indexed, exact),
      _ => panic!("the index says {indexed:?}, and the exact path {exact:?}"),
    }
    if !matches!(exact, Ok(Some(_))) {
      assert!(slots.is_empty());
    }
  }
  h1_proto::parse_request_head_into(input, slots, options)
}

pub fn parse_response_head_into<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  #[cfg(all(feature = "memspan", feature = "differential"))]
  {
    let mut exact_slots = HeaderSlots::<N>::new();
    let exact =
      h1_proto::__differential::parse_response_head_exactly(input, &mut exact_slots, options);
    let mut slots = used_slots::<N>();
    let indexed = h1_proto::parse_response_head_into(input, &mut slots, options);
    match (&indexed, &exact) {
      (Ok(Some(indexed)), Ok(Some(exact))) => {
        assert_eq!(indexed.consumed(), exact.consumed());
        let (line, want) = (indexed.status_line(), exact.status_line());
        assert_eq!(line.version, want.version);
        assert_eq!(line.code, want.code);
        assert_eq!(line.reason, want.reason);
        assert_eq!(indexed.framing(), exact.framing());
        assert!(indexed.headers().eq(exact.headers()));
      }
      (Ok(None), Ok(None)) => {}
      (Err(indexed), Err(exact)) => assert_eq!(indexed, exact),
      _ => panic!("the index says {indexed:?}, and the exact path {exact:?}"),
    }
    if !matches!(exact, Ok(Some(_))) {
      assert!(slots.is_empty());
    }
  }
  h1_proto::parse_response_head_into(input, slots, options)
}
