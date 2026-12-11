use super::*;

#[test]
fn the_first_three_ids() {
  let mut ids = IdAllocator::new();
  assert_eq!(ids.next(), Some(1));
  assert_eq!(ids.next(), Some(2));
  assert_eq!(ids.next(), Some(3));
}

#[test]
fn default_starts_at_one() {
  assert_eq!(IdAllocator::default().next(), Some(1));
}

#[test]
fn exhaustion_is_final() {
  let mut ids = IdAllocator::starting_at(u64::MAX - 1);
  assert_eq!(ids.next(), Some(u64::MAX - 1));
  assert_eq!(ids.next(), Some(u64::MAX));
  assert_eq!(ids.next(), None);
  assert_eq!(ids.next(), None);
  assert_eq!(IdAllocator::starting_at(0).next(), None);
}

#[test]
fn id_number_as_u64_grammar() {
  assert_eq!(IdNumber::from_token("0").as_u64(), Some(0));
  assert_eq!(
    IdNumber::from_token("18446744073709551615").as_u64(),
    Some(u64::MAX)
  );
  for token in ["18446744073709551616", "-0", "-1", "1.0", "1e0", "1E0"] {
    assert_eq!(
      IdNumber::from_token(token).as_u64(),
      None,
      "token {token:?} should be None"
    );
  }
  assert_eq!(Id::Null.as_u64(), None);
  assert_eq!(Id::Str(RawStr::from_escaped("1")).as_u64(), None);
  assert_eq!(Id::Number(IdNumber::from_token("42")).as_u64(), Some(42));
}

#[test]
fn debug_redacts_peer_bytes() {
  let marker = "PEER-MARKER";
  let num = IdNumber::from_token(marker);
  assert!(num.as_str().contains(marker));
  crate::debug_probe::assert_withholds_all(&num, num.as_bytes(), &[marker]);

  let id_num = Id::Number(num);
  crate::debug_probe::assert_withholds_all(&id_num, num.as_bytes(), &[marker]);

  let raw = RawStr::from_escaped(marker);
  let id_str = Id::Str(raw);
  crate::debug_probe::assert_withholds_all(&id_str, raw.as_bytes(), &[marker]);
}
