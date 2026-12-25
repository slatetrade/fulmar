use super::*;
use std::collections::HashSet;

#[test]
fn stream_key_identity_and_parts() {
  let k1 = StreamKey::new(3, 0);
  let k2 = StreamKey::new(3, 1);
  let k3 = StreamKey::new(4, 0);
  assert_eq!(k1.index(), 3);
  assert_eq!(k1.generation(), 0);
  assert_eq!(k2.index(), 3);
  assert_eq!(k2.generation(), 1);
  assert_ne!(k1, k2);
  assert_ne!(k1, k3);

  let mut set = HashSet::new();
  assert!(set.insert(k1));
  assert!(!set.insert(StreamKey::new(3, 0)));
  assert!(set.insert(k2));
  assert!(set.insert(k3));
  assert_eq!(set.len(), 3);

  let dbg = format!("{k1:?}");
  assert!(dbg.contains("StreamKey"));
}
