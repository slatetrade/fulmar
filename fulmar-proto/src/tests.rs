use super::*;
use std::alloc::Global;

#[test]
fn sizes() {
  const WORD: usize = size_of::<usize>();
  assert_eq!(size_of::<Error>(), WORD);
  assert_eq!(size_of::<Option<Error>>(), WORD);
  assert_eq!(size_of::<Result<(), Error>>(), WORD);
  assert!(size_of::<Fields>() <= 7 * WORD);
  assert_eq!(size_of::<Bytes>(), 4 * WORD);
  assert_eq!(size_of::<Bytes<&'static Global>>(), 4 * WORD);
}

/// What an async task that may move between threads needs of them.
#[test]
fn everything_can_be_shared_between_threads() {
  fn check<T: Send + Sync + Unpin + 'static>() {}
  check::<Request>();
  check::<Response>();
  check::<Body>();
  check::<Fields>();
  check::<HeadBuilder>();
  check::<ConnectInfo>();
  check::<Origin>();
  check::<Error>();
  check::<SendError>();
  check::<OptionsError>();
}
