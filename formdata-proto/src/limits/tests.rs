use super::Limits;

// The arithmetic `Limits`' documentation gives for each default, redone here
// from the configuration it is chosen for rather than from the defaults.
#[test]
fn the_defaults_admit_smears_configuration() {
  let limits = Limits::new();

  assert_eq!(limits, Limits::default());
  assert_eq!(limits.max_total_bytes(), 1 << 30);
  assert_eq!(limits.max_parts(), 256);
  assert_eq!(limits.max_part_head_bytes(), 2048);

  // 64 file parts, one text field for each file, and GraphQL's `operations`
  // and `map`.
  let parts = 64 + 64 + 2;
  assert_eq!(parts, 130);
  assert!(parts <= limits.max_parts());
  assert!(
    parts > limits.max_parts() / 2,
    "256 is the next power of two"
  );

  // The worst head: a 255-byte name and a 255-byte filename, each written as
  // `%XX` escapes, behind the field syntax and a `Content-Type` line. Each
  // line ends in its CRLF, which a head's length counts.
  let escaped_name = 255 * 3;
  let head = b"Content-Disposition: form-data; name*=UTF-8''".len()
    + escaped_name
    + b"; filename*=UTF-8''".len()
    + escaped_name
    + b"\r\nContent-Type: application/octet-stream\r\n".len();
  assert!(head <= limits.max_part_head_bytes(), "{head} bytes");
  assert!(head > 1024, "{head} bytes: the bound is not merely loose");
}

#[test]
fn zero_is_a_limit_not_unlimited() {
  let zero = Limits::new()
    .with_max_parts(0)
    .with_max_part_head_bytes(0)
    .with_max_total_bytes(0);
  assert_eq!(zero.max_parts(), 0);
  assert_eq!(zero.max_part_head_bytes(), 0);
  assert_eq!(zero.max_total_bytes(), 0);

  // Each setter moves its own field and no other.
  let defaults = Limits::new();
  let parts = defaults.with_max_parts(0);
  assert_eq!(parts.max_parts(), 0);
  assert_eq!(parts.max_part_head_bytes(), defaults.max_part_head_bytes());
  assert_eq!(parts.max_total_bytes(), defaults.max_total_bytes());
  let head = defaults.with_max_part_head_bytes(0);
  assert_eq!(head.max_parts(), defaults.max_parts());
  assert_eq!(head.max_part_head_bytes(), 0);
  assert_eq!(head.max_total_bytes(), defaults.max_total_bytes());
  let total = defaults.with_max_total_bytes(0);
  assert_eq!(total.max_parts(), defaults.max_parts());
  assert_eq!(total.max_part_head_bytes(), defaults.max_part_head_bytes());
  assert_eq!(total.max_total_bytes(), 0);

  // No limit is the type's maximum, stored as given.
  let none = Limits::new()
    .with_max_parts(usize::MAX)
    .with_max_part_head_bytes(usize::MAX)
    .with_max_total_bytes(u64::MAX);
  assert_eq!(none.max_parts(), usize::MAX);
  assert_eq!(none.max_part_head_bytes(), usize::MAX);
  assert_eq!(none.max_total_bytes(), u64::MAX);
  assert_ne!(zero, none);
}
