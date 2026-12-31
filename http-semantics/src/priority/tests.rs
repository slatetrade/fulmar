use super::*;

#[test]
fn defaults_and_constructors() {
  let d = Priority::DEFAULT;
  assert_eq!(d, Priority::default());
  assert_eq!(d.urgency(), 3);
  assert!(!d.incremental());
  assert!(d.is_default());
  assert_eq!(d.encoded_len(), 0);

  for u in MIN_URGENCY..=MAX_URGENCY {
    let p = Priority::new(u, true).expect("valid urgency");
    assert_eq!(p.urgency(), u);
    assert!(p.incremental());
    assert!(!p.is_default());
  }

  assert_eq!(
    Priority::new(8, false),
    Err(PriorityError::InvalidUrgency(8))
  );
  assert_eq!(
    Priority::new(255, true),
    Err(PriorityError::InvalidUrgency(255))
  );

  let updated = Priority::DEFAULT
    .with_urgency(0)
    .expect("valid urgency")
    .with_incremental(true);
  assert_eq!(updated.urgency(), 0);
  assert!(updated.incremental());
  assert_eq!(
    Priority::DEFAULT.with_urgency(9),
    Err(PriorityError::InvalidUrgency(9))
  );
}

#[test]
fn format_into_and_roundtrip_all_combinations() {
  for u in MIN_URGENCY..=MAX_URGENCY {
    for inc in [false, true] {
      let p = Priority::new(u, inc).expect("valid");
      let mut buf = [0u8; MAX_ENCODED_LEN];
      let n = p.format_into(&mut buf).expect("fits MAX_ENCODED_LEN");
      assert_eq!(n, p.encoded_len());
      let parsed = Priority::parse(&buf[..n]).expect("formatted value must parse");
      assert_eq!(parsed, p);

      if n > 0 {
        let mut short = [0u8; MAX_ENCODED_LEN];
        assert_eq!(
          p.format_into(&mut short[..n - 1]),
          Err(PriorityError::BufferTooSmall)
        );
      }
    }
  }

  let mut buf = [0u8; MAX_ENCODED_LEN];
  assert_eq!(Priority::DEFAULT.format_into(&mut buf), Ok(0));

  let n = Priority::new(3, true)
    .unwrap()
    .format_into(&mut buf)
    .unwrap();
  assert_eq!(&buf[..n], b"i");

  let n = Priority::new(0, false)
    .unwrap()
    .format_into(&mut buf)
    .unwrap();
  assert_eq!(&buf[..n], b"u=0");

  let n = Priority::new(7, true)
    .unwrap()
    .format_into(&mut buf)
    .unwrap();
  assert_eq!(&buf[..n], b"u=7, i");
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn display_and_from_str() {
  use std::string::ToString;

  assert_eq!(Priority::DEFAULT.to_string(), "");
  assert_eq!(Priority::new(3, true).unwrap().to_string(), "i");
  assert_eq!(Priority::new(1, false).unwrap().to_string(), "u=1");
  assert_eq!(Priority::new(2, true).unwrap().to_string(), "u=2, i");

  assert_eq!("u=0, i".parse::<Priority>(), Priority::new(0, true));
  assert_eq!("".parse::<Priority>(), Ok(Priority::DEFAULT));
  assert!("u=0,".parse::<Priority>().is_err());
}

#[test]
fn parse_valid_rfc9218_examples() {
  assert_eq!(Priority::parse(b""), Ok(Priority::DEFAULT));
  assert_eq!(Priority::parse(b"   "), Ok(Priority::DEFAULT));
  assert_eq!(Priority::parse(b"u=0"), Priority::new(0, false));
  assert_eq!(Priority::parse(b"u=7, i"), Priority::new(7, true));
  assert_eq!(Priority::parse(b"  u=1,  i=?1  "), Priority::new(1, true));
  assert_eq!(Priority::parse(b"u=2,\ti=?0"), Priority::new(2, false));
  assert_eq!(Priority::parse(b"i"), Priority::new(3, true));
  assert_eq!(Priority::parse(b"i=?1"), Priority::new(3, true));
  assert_eq!(Priority::parse(b"i=?0"), Priority::new(3, false));
  assert_eq!(Priority::parse(b"i, u=5"), Priority::new(5, true));
}

#[test]
fn parse_ignores_unknown_keys_and_member_parameters() {
  let input = concat!(
    "u=1;foo=bar;baz, ",
    "x-int=-42, ",
    "x-dec=-12.345, ",
    "x-str=\"hello \\\"world\\\\\", ",
    "x-tok=foo/bar:baz, ",
    "x-bin=:YWJj:, ",
    "x-bin-empty=::, ",
    "x-list=(1 \"a\" ?0;p=1), ",
    "x-empty=(), ",
    "*star, ",
    "i;ext=?0"
  );
  assert_eq!(Priority::parse(input.as_bytes()), Priority::new(1, true));
}

#[test]
fn parse_ignores_out_of_range_and_wrong_type_members() {
  // Out-of-range urgency ignored -> default 3; sibling valid `i` preserved.
  assert_eq!(Priority::parse(b"u=-1, i"), Priority::new(3, true));
  assert_eq!(Priority::parse(b"u=8, i"), Priority::new(3, true));
  assert_eq!(Priority::parse(b"u=999999999999999"), Ok(Priority::DEFAULT));
  // Wrong-typed `u` ignored.
  assert_eq!(Priority::parse(b"u=1.0"), Ok(Priority::DEFAULT));
  assert_eq!(Priority::parse(b"u=\"1\""), Ok(Priority::DEFAULT));
  assert_eq!(Priority::parse(b"u=?1"), Ok(Priority::DEFAULT));
  assert_eq!(Priority::parse(b"u"), Ok(Priority::DEFAULT));
  assert_eq!(Priority::parse(b"u=(1)"), Ok(Priority::DEFAULT));
  assert_eq!(Priority::parse(b"u=:AA==:"), Ok(Priority::DEFAULT));
  // Wrong-typed `i` ignored; sibling valid `u` preserved.
  assert_eq!(Priority::parse(b"u=2, i=1"), Priority::new(2, false));
  assert_eq!(Priority::parse(b"u=2, i=\"true\""), Priority::new(2, false));
  assert_eq!(Priority::parse(b"u=2, i=(?1)"), Priority::new(2, false));
  assert_eq!(Priority::parse(b"u=2, i=true"), Priority::new(2, false));
}

#[test]
fn parse_duplicate_keys_last_wins() {
  assert_eq!(Priority::parse(b"u=0, u=6"), Priority::new(6, false));
  assert_eq!(Priority::parse(b"u=0, u=9"), Ok(Priority::DEFAULT));
  assert_eq!(Priority::parse(b"u=9, u=2"), Priority::new(2, false));
  assert_eq!(Priority::parse(b"i, i=?0"), Ok(Priority::DEFAULT));
  assert_eq!(Priority::parse(b"i=?0, i"), Priority::new(3, true));
  assert_eq!(Priority::parse(b"i, i=1"), Ok(Priority::DEFAULT));
}

#[test]
fn parse_rejects_malformed_structured_field_syntax() {
  assert_eq!(Priority::parse(b"u=1\x80"), Err(PriorityError::NonAscii));
  assert_eq!(Priority::parse(&[0xff]), Err(PriorityError::NonAscii));

  for bad in [
    b",".as_slice(),
    b"u=1,",
    b"u=1, ",
    b"U=1",
    b"1u=1",
    b"\tu=1",
    b"u=1\r\n",
    b"u=",
    b"u=-",
    b"u=1.",
    b"u=1.2345",
    b"u=1234567890123.1",
    b"u=1234567890123456",
    b"u=\"unterminated",
    b"u=\"bad\\escape\"",
    b"u=\"ctl\x01\"",
    b"u=?2",
    b"u=?",
    b"u=:bad!:",
    b"u=:a:",
    b"u=:a=a=:",
    b"u=:a===:",
    b"u=:ab=:",
    b"u=(1",
    b"u=(1 2",
    b"u=((1))",
    b"u=(1,2)",
    b"u=1;BAD=1",
    b"u=1;",
    b"u=1 i",
  ] {
    assert_eq!(
      Priority::parse(bad),
      Err(PriorityError::MalformedDictionary),
      "expected MalformedDictionary for {:?}",
      core::str::from_utf8(bad)
    );
    assert_eq!(Priority::parse_lenient(bad), Priority::DEFAULT);
  }
}

#[test]
fn parse_accepts_unpadded_and_padded_byte_sequences() {
  assert_eq!(Priority::parse(b"b=:YQ==:, u=4"), Priority::new(4, false));
  assert_eq!(Priority::parse(b"b=:YQ:, u=4"), Priority::new(4, false));
  assert_eq!(Priority::parse(b"b=:YWI=:, u=4"), Priority::new(4, false));
  assert_eq!(Priority::parse(b"b=:YWI:, u=4"), Priority::new(4, false));
}

#[test]
fn priority_override_preserves_explicit_response_defaults_and_merges() {
  // RFC 9218 §8: response `u=1` leaves client's `i` unchanged; `u=1, i=?0`
  // explicitly overrides `i` to false; `u=3` explicitly overrides urgency back to 3.
  let req = Priority::new(5, true).unwrap();

  let ov_u1 = PriorityOverride::parse(b"u=1").unwrap();
  assert_eq!(ov_u1.urgency(), Some(1));
  assert_eq!(ov_u1.incremental(), None);
  assert_eq!(req.apply_override(ov_u1), Priority::new(1, true).unwrap());

  let ov_u1_i0 = PriorityOverride::parse(b"u=1, i=?0").unwrap();
  assert_eq!(ov_u1_i0.urgency(), Some(1));
  assert_eq!(ov_u1_i0.incremental(), Some(false));
  assert_eq!(
    req.apply_override(ov_u1_i0),
    Priority::new(1, false).unwrap()
  );

  let ov_u3 = PriorityOverride::parse(b"u=3").unwrap();
  assert_eq!(ov_u3.urgency(), Some(3));
  assert_eq!(ov_u3.incremental(), None);
  assert_eq!(req.apply_override(ov_u3), Priority::new(3, true).unwrap());

  // Duplicate key overwritten by out-of-range value becomes omitted (`None`).
  let ov_dup = PriorityOverride::parse(b"u=1, u=9, i=?0").unwrap();
  assert_eq!(ov_dup.urgency(), None);
  assert_eq!(ov_dup.incremental(), Some(false));
  assert_eq!(req.apply_override(ov_dup), Priority::new(5, false).unwrap());

  // Lenient fallback on malformed response dictionary yields EMPTY (leaves request unchanged).
  assert_eq!(
    PriorityOverride::parse_lenient(b"u=1,"),
    PriorityOverride::EMPTY
  );
  assert_eq!(
    req.apply_override(PriorityOverride::parse_lenient(b"u=1,")),
    req
  );

  // Full roundtrip across every (Option<u8>, Option<bool>) combination.
  for u in [None, Some(0), Some(3), Some(7)] {
    for inc in [None, Some(false), Some(true)] {
      let ov = PriorityOverride::new(u, inc).unwrap();
      let mut buf = [0u8; MAX_OVERRIDE_ENCODED_LEN];
      let n = ov.format_into(&mut buf).unwrap();
      assert_eq!(n, ov.encoded_len());
      assert_eq!(PriorityOverride::parse(&buf[..n]), Ok(ov));
      if n > 0 {
        assert_eq!(
          ov.format_into(&mut buf[..n - 1]),
          Err(PriorityError::BufferTooSmall)
        );
      }
    }
  }
  assert_eq!(
    PriorityOverride::new(Some(8), None),
    Err(PriorityError::InvalidUrgency(8))
  );
  let mut buf = [0u8; MAX_OVERRIDE_ENCODED_LEN];
  let n = PriorityOverride::new(Some(3), Some(false))
    .unwrap()
    .format_into(&mut buf)
    .unwrap();
  assert_eq!(&buf[..n], b"u=3, i=?0");
  let n = PriorityOverride::new(None, Some(false))
    .unwrap()
    .format_into(&mut buf)
    .unwrap();
  assert_eq!(&buf[..n], b"i=?0");
}

#[test]
fn priority_override_apply_to_matches_apply_override_for_all_combinations() {
  for base_u in 0..=7u8 {
    for base_i in [false, true] {
      let base = Priority::new(base_u, base_i).unwrap();
      for ov_u in [None, Some(0), Some(3), Some(7)] {
        for ov_i in [None, Some(false), Some(true)] {
          let ov = PriorityOverride::new(ov_u, ov_i).unwrap();
          let merged = ov.apply_to(base);
          assert_eq!(merged, base.apply_override(ov));
          assert_eq!(merged.urgency(), ov_u.unwrap_or(base_u));
          assert_eq!(merged.incremental(), ov_i.unwrap_or(base_i));
        }
      }
    }
  }
}
