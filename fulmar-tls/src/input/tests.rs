use super::*;

#[test]
fn a_discard_moves_the_front_and_never_past_the_end() {
  let mut region = *b"0123456789";
  let mut input = Input::new(&mut region, false);
  assert_eq!(input.slice_mut(), b"0123456789");
  input.discard(3);
  input.discard(1);
  assert_eq!(input.slice_mut(), b"456789");
  assert_eq!(input.released(), 4);
  input.discard(usize::MAX);
  assert_eq!(input.slice_mut(), b"");
  assert_eq!(input.released(), 10);
}

#[test]
fn flags_go_through() {
  let mut input = Input::new(&mut [], true);
  assert!(input.has_seen_eof());
  assert!(!input.closed());
  input.received_close_notify();
  assert!(input.closed());
  assert!(!Input::new(&mut [], false).has_seen_eof());
}

#[test]
fn only_released_bytes_are_located() {
  let mut region = [0u8; 100];
  let base = region.as_ptr().addr();
  let elsewhere = [0u8; 100];
  let mut input = Input::new(&mut region, false);
  assert_eq!(input.locate(base, 0), Some(0..0));
  assert_eq!(input.locate(base, 1), None);
  input.discard(50);
  assert_eq!(input.locate(base + 5, 30), Some(5..35));
  assert_eq!(input.locate(base + 5, 45), Some(5..50));
  // One byte that rustls still holds, a byte before the region, another buffer,
  // and a length that overflows.
  assert_eq!(input.locate(base + 5, 46), None);
  assert_eq!(input.locate(base - 1, 1), None);
  assert_eq!(input.locate(elsewhere.as_ptr().addr(), 10), None);
  assert_eq!(input.locate(base + 5, usize::MAX), None);
}
