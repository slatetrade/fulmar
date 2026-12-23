//! The stateless head parsers, for the suites that hold a corpus of heads. In a
//! build with `index` each call also runs with the index-first reader in front,
//! and that must change nothing.

#![allow(dead_code)]

use h1_proto::{H1Error, HeaderSlots, ParseOptions, ParsedRequestHead, ParsedResponseHead};

/// Slots that an earlier head has left behind, as a caller hands them in again.
#[cfg(feature = "index")]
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
  let exact = h1_proto::parse_request_head_into(input, slots, options);
  #[cfg(feature = "index")]
  {
    use h1_proto::__index;

    let mut slots = used_slots::<N>();
    let mut scratch = __index::Scratch::new();
    let indexed = __index::parse_request_head_into(input, &mut slots, &mut scratch, options);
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
  exact
}

pub fn parse_response_head_into<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  let exact = h1_proto::parse_response_head_into(input, slots, options);
  #[cfg(feature = "index")]
  {
    use h1_proto::__index;

    let mut slots = used_slots::<N>();
    let mut scratch = __index::Scratch::new();
    let indexed = __index::parse_response_head_into(input, &mut slots, &mut scratch, options);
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
  exact
}
