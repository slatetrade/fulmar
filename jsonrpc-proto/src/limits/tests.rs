use super::*;

#[test]
fn limits_new_is_128_64k_and_lenient() {
  let new = Limits::new();
  let default = Limits::default();
  for limits in [new, default] {
    assert_eq!(limits.max_batch(), 128);
    assert_eq!(limits.max_error_body(), 65_536);
    assert!(!limits.reject_unknown_members());
  }
  assert_eq!(new, default);
}

#[test]
fn limits_builders_set_only_their_field() {
  let batch = Limits::new().with_max_batch(16);
  assert_eq!(batch.max_batch(), 16);
  assert_eq!(batch.max_error_body(), 65_536);
  assert!(!batch.reject_unknown_members());

  let error_body = Limits::new().with_max_error_body(1024);
  assert_eq!(error_body.max_batch(), 128);
  assert_eq!(error_body.max_error_body(), 1024);
  assert!(!error_body.reject_unknown_members());

  let strict = Limits::new().with_reject_unknown_members(true);
  assert_eq!(strict.max_batch(), 128);
  assert_eq!(strict.max_error_body(), 65_536);
  assert!(strict.reject_unknown_members());
}
