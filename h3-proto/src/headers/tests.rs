use super::*;

#[test]
fn slice_headers_visits_pairs_in_order() {
  let pairs = [(":method", "CONNECT"), (":path", "/")];
  let expected: [(&str, &[u8]); 2] = [(":method", b"CONNECT"), (":path", b"/")];
  let mut i = 0usize;
  Headers::for_each(&pairs[..], &mut |field| {
    assert_eq!((field.name(), field.value()), expected[i]);
    assert!(!field.never_index());
    i += 1;
  })
  .unwrap();
  assert_eq!(i, 2);

  let raw_pairs: [(&str, &[u8]); 1] = [("etag", &[0x80, 0xff])];
  let mut saw_obs = false;
  Headers::for_each(&raw_pairs, &mut |field| {
    if field.name() == "etag" && field.value() == [0x80, 0xff] && !field.never_index() {
      saw_obs = true;
    }
  })
  .unwrap();
  assert!(saw_obs);
}

#[test]
fn header_field_slice_preserves_never_index_and_redacts_debug() {
  let fields = [
    HeaderField::new(":method", b"GET"),
    HeaderField::never_indexed("x-api-key", b"SECRET-MARKER-99"),
    HeaderField::with_never_index("x-fwd", &[0x80, 0xfe], true),
  ];
  let mut flags = [false; 3];
  let mut i = 0usize;
  Headers::for_each(&fields, &mut |f| {
    flags[i] = f.never_index();
    i += 1;
  })
  .unwrap();
  assert_eq!(flags, [false, true, true]);
  assert_eq!(fields[2].value(), &[0x80, 0xfe]);

  #[cfg(any(feature = "std", feature = "alloc"))]
  {
    let compact = std::format!("{:?}", fields[1]);
    let pretty = std::format!("{:#?}", fields[1]);
    assert!(!compact.contains("x-api-key") && !compact.contains("SECRET-MARKER-99"));
    assert!(!pretty.contains("x-api-key") && !pretty.contains("SECRET-MARKER-99"));
    assert!(compact.contains("never_index: true"));
  }
}
