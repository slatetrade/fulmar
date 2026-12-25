use super::*;
use std::{
  panic::{AssertUnwindSafe, catch_unwind},
  sync::{
    Barrier,
    atomic::{AtomicUsize, Ordering},
  },
  thread,
  time::Duration,
  vec::Vec,
};

fn empty() -> Result<ClientConfig, Error> {
  client_config(RootCertStore::empty())
}

#[test]
fn a_hundred_threads_build_once() {
  let cache = ConfigCache::new();
  let builds = AtomicUsize::new(0);
  let together = Barrier::new(100);
  let configs: Vec<_> = thread::scope(|scope| {
    let threads: Vec<_> = (0..100)
      .map(|_| {
        scope.spawn(|| {
          together.wait();
          let built = cache.get_or_try_init(|| {
            builds.fetch_add(1, Ordering::Relaxed);
            // Long enough for the others to come and wait.
            thread::sleep(Duration::from_millis(50));
            empty()
          });
          built.unwrap()
        })
      })
      .collect();
    threads
      .into_iter()
      .map(|thread| thread.join().unwrap())
      .collect()
  });
  assert_eq!(builds.into_inner(), 1);
  assert_eq!(configs.len(), 100);
  assert!(
    configs
      .iter()
      .all(|config| Arc::ptr_eq(config, &configs[0]))
  );
}

/// Neither an error is kept nor a panic, and a success is.
#[test]
fn a_failed_build_is_not_kept() {
  let cache = ConfigCache::new();
  let error = Error::NoSuitableCertificate;
  let failed = cache.get_or_try_init(|| Err(error.clone()));
  assert_eq!(failed.unwrap_err(), error);
  let panicked = catch_unwind(AssertUnwindSafe(|| {
    cache.get_or_try_init(|| -> Result<_, Error> { panic!("on purpose") })
  }));
  assert!(panicked.is_err());

  let built = cache.get_or_try_init(empty).unwrap();
  let kept = cache.get_or_try_init(|| Err(error)).unwrap();
  assert!(Arc::ptr_eq(&built, &kept));
}

#[test]
fn a_clock_before_1970_has_no_answer() {
  let second = Duration::from_secs(1);
  assert_eq!(unix_time(UNIX_EPOCH - second), None);
  let after = Some(UnixTime::since_unix_epoch(second));
  assert_eq!(unix_time(UNIX_EPOCH + second), after);
  assert!(SystemClock.current_time().is_some());
}
