use super::*;

#[test]
fn priority_parse_and_format_canonical() {
  assert_eq!(Priority::parse(b""), Ok(Priority::DEFAULT));
  assert_eq!(
    Priority::parse(b"u=0, i"),
    Ok(Priority::new(0, true).expect("valid"))
  );
  assert_eq!(
    Priority::parse(b"u=7, i=?0"),
    Ok(Priority::new(7, false).expect("valid"))
  );
  assert_eq!(
    Priority::parse(b"i=?1, u=1;foo=bar, ext=(1 2), x=\"a, u=6\""),
    Ok(Priority::new(1, true).expect("valid"))
  );

  // Out-of-range u or wrong type ignored per RFC 9218 §4; duplicate key last-wins.
  assert_eq!(
    Priority::parse(b"u=8, i"),
    Ok(Priority::new(3, true).expect("valid"))
  );
  assert_eq!(
    Priority::parse(b"u=-1"),
    Ok(Priority::new(3, false).expect("valid"))
  );
  assert_eq!(
    Priority::parse(b"u=1, u=5"),
    Ok(Priority::new(5, false).expect("valid"))
  );
  assert_eq!(
    Priority::parse(b"u=1, u=9"),
    Ok(Priority::new(3, false).expect("valid"))
  );
  assert_eq!(
    Priority::parse(b"i, i=42"),
    Ok(Priority::new(3, false).expect("valid"))
  );

  // Invalid SF syntax -> MalformedFieldValue in strict parse, DEFAULT in parse_lenient.
  assert_eq!(
    Priority::parse(b"u=1,"),
    Err(PriorityError::MalformedFieldValue)
  );
  assert_eq!(Priority::parse_lenient(b"u=1,"), Priority::DEFAULT);
  assert_eq!(
    Priority::parse(b"U=1"),
    Err(PriorityError::MalformedFieldValue)
  );

  // Canonical minimal wire formatting.
  let mut buf = [0u8; MAX_ENCODED_LEN];
  assert_eq!(Priority::DEFAULT.format_into(&mut buf), Ok(0));
  let p = Priority::new(0, true).expect("valid");
  assert_eq!(p.format_into(&mut buf), Ok(6));
  assert_eq!(&buf[..6], b"u=0, i");
  assert_eq!(
    Priority::new(3, true).expect("valid").format_into(&mut buf),
    Ok(1)
  );
  assert_eq!(&buf[..1], b"i");
  assert_eq!(
    Priority::new(2, false)
      .expect("valid")
      .format_into(&mut buf),
    Ok(3)
  );
  assert_eq!(&buf[..3], b"u=2");

  // Buffer too small leaves buffer unchanged.
  let mut small = [0xaa; 2];
  assert_eq!(
    p.format_into(&mut small),
    Err(PriorityError::Buffer(BufferTooSmallDetail::new(6, 2)))
  );
  assert_eq!(small, [0xaa; 2]);
}

#[test]
fn priority_override_merges_and_formats_explicit_false() {
  let base = Priority::new(1, true).expect("base");
  let ov = PriorityOverride::new()
    .with_urgency(5)
    .expect("u")
    .with_incremental(false);
  assert_eq!(ov.apply_to(base), Priority::new(5, false).expect("merged"));

  let mut buf = [0u8; MAX_OVERRIDE_ENCODED_LEN];
  assert_eq!(ov.format_into(&mut buf), Ok(9));
  assert_eq!(&buf[..9], b"u=5, i=?0");

  let only_false = PriorityOverride::new().with_incremental(false);
  assert_eq!(only_false.format_into(&mut buf), Ok(4));
  assert_eq!(&buf[..4], b"i=?0");

  assert_eq!(
    Priority::new(8, false),
    Err(PriorityError::InvalidUrgency(8))
  );
  assert_eq!(
    PriorityOverride::new().with_urgency(8),
    Err(PriorityError::InvalidUrgency(8))
  );
}
