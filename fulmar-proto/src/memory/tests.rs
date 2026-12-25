use super::*;
use proptest::{collection::vec, prelude::*};

proptest! {
  #[test]
  fn splice_is_what_a_vec_does(
    text in vec(any::<u8>(), 0..40),
    new in vec(any::<u8>(), 0..40),
    (one, other) in (0usize..=40, 0usize..=40),
  ) {
    let (one, other) = (one.min(text.len()), other.min(text.len()));
    let range = one.min(other)..one.max(other);
    let mut expected = text.clone();
    expected.splice(range.clone(), new.iter().copied());

    let mut spliced = text;
    splice(&mut spliced, range, &new).unwrap();
    prop_assert_eq!(spliced, expected);
  }
}

#[test]
fn too_much_is_refused_and_changes_nothing() {
  let mut text = b"abc".to_vec();
  assert!(reserve(&mut text, usize::MAX).is_err());
  assert_eq!(text, b"abc");
  assert!(reserve(&mut text, 0).is_ok());
}
