use std::sync::Barrier;

use super::*;

/// A provider's cipher suites, by identifier and in preference order.
#[cfg(all(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
fn cipher_suites(provider: &CryptoProvider) -> Vec<rustls::CipherSuite> {
  provider
    .cipher_suites
    .iter()
    .map(|suite| suite.suite())
    .collect()
}

/// A provider's key-exchange groups, by name and in preference order.
#[cfg(all(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
fn kx_groups(provider: &CryptoProvider) -> Vec<rustls::NamedGroup> {
  provider
    .kx_groups
    .iter()
    .map(|group| group.name())
    .collect()
}

// One configuration per process: every call hands out the same allocation, so
// every default connection shares its session store and TLS 1.3 resumes across
// reconnects.
#[test]
fn the_default_config_is_built_once_and_shared() {
  let first = default_client_config().expect("the default configuration builds");
  let second = default_client_config().expect("the default configuration builds");
  assert!(
    Arc::ptr_eq(&first, &second),
    "two calls built two configurations"
  );
}

// With both provider features on and no process default, the default
// configuration takes aws-lc-rs. `ClientConfig::builder()` panics in exactly
// this build, because it cannot choose between the two.
#[cfg(all(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#[test]
fn both_provider_features_choose_aws_lc_rs() {
  assert!(
    CryptoProvider::get_default().is_none(),
    "the precondition: no test in this binary installs a process default"
  );
  let config = default_client_config().expect("the default configuration builds");
  let chosen = config.crypto_provider();
  let aws_lc_rs = rustls::crypto::aws_lc_rs::default_provider();
  #[allow(deprecated)]
  let ring = rustls::crypto::ring::default_provider();

  assert_eq!(cipher_suites(chosen), cipher_suites(&aws_lc_rs));
  // The suites alone cannot tell the providers apart: in rustls 0.23.48 ring
  // offers the same ones in the same order, and `SupportedCipherSuite`
  // compares identifiers only. The key-exchange groups can: aws-lc-rs leads
  // with X25519MLKEM768, which ring does not have.
  assert_ne!(
    kx_groups(&aws_lc_rs),
    kx_groups(&ring),
    "the control: the groups tell aws-lc-rs from ring"
  );
  assert_eq!(kx_groups(chosen), kx_groups(&aws_lc_rs));
}

// Concurrent calls to `default_client_config` build the configuration once and
// hand every caller the same cached `Arc`.
#[test]
fn concurrent_first_calls_build_the_default_config_once() {
  const THREADS: usize = 8;
  let barrier = Barrier::new(THREADS);
  let configs: Vec<Arc<ClientConfig>> = std::thread::scope(|scope| {
    let handles: Vec<_> = (0..THREADS)
      .map(|_| {
        scope.spawn(|| {
          barrier.wait();
          default_client_config().expect("the default configuration builds")
        })
      })
      .collect();
    handles
      .into_iter()
      .map(|handle| handle.join().expect("worker thread did not panic"))
      .collect()
  });

  let cached = default_client_config().expect("the default configuration builds");
  assert_eq!(
    BUILD_COUNT.load(Ordering::SeqCst),
    1,
    "default_client_config built the configuration more than once"
  );
  for config in &configs {
    assert!(
      Arc::ptr_eq(config, &cached),
      "a concurrent caller received a distinct ClientConfig"
    );
  }
}

// On a cold `ConfigCache`, 8 threads released together still invoke the
// builder exactly once and all receive clones of the same `Arc`.
#[test]
fn cold_cache_serializes_concurrent_misses() {
  const THREADS: usize = 8;
  let cache = ConfigCache::new();
  let builds = AtomicUsize::new(0);
  let barrier = Barrier::new(THREADS);
  let configs: Vec<Arc<ClientConfig>> = std::thread::scope(|scope| {
    let handles: Vec<_> = (0..THREADS)
      .map(|_| {
        scope.spawn(|| {
          barrier.wait();
          cache
            .get_or_try_init(|| {
              builds.fetch_add(1, Ordering::SeqCst);
              build_client_config()
            })
            .expect("the default configuration builds")
        })
      })
      .collect();
    handles
      .into_iter()
      .map(|handle| handle.join().expect("worker thread did not panic"))
      .collect()
  });

  let cached = cache
    .get_or_try_init(|| unreachable!("hit path must not rebuild"))
    .expect("the cached configuration is returned on hits");
  assert_eq!(
    builds.load(Ordering::SeqCst),
    1,
    "a cold cache built the configuration more than once under contention"
  );
  for config in &configs {
    assert!(
      Arc::ptr_eq(config, &cached),
      "a concurrent caller received a distinct ClientConfig"
    );
  }
}

// A failed build surfaces its `rustls::Error` and leaves the cache empty so
// a later call retries rather than caching the failure.
#[test]
fn failed_build_leaves_cache_empty_for_retry() {
  let cache = ConfigCache::new();
  let attempts = AtomicUsize::new(0);

  let err = cache
    .get_or_try_init(|| {
      attempts.fetch_add(1, Ordering::SeqCst);
      Err(rustls::Error::General("simulated provider error".into()))
    })
    .expect_err("a failing build returns its rustls error");
  assert_eq!(
    err,
    rustls::Error::General("simulated provider error".into())
  );
  assert!(
    cache.config.get().is_none(),
    "a failed build must not populate the cache"
  );

  let built = cache
    .get_or_try_init(|| {
      attempts.fetch_add(1, Ordering::SeqCst);
      build_client_config()
    })
    .expect("a retry after failure builds and caches the configuration");
  let cached = cache
    .get_or_try_init(|| unreachable!("hit path must not rebuild"))
    .expect("the cached configuration is returned on hits");
  assert_eq!(attempts.load(Ordering::SeqCst), 2);
  assert!(Arc::ptr_eq(&built, &cached));
}

// A panic while building poisons the miss-path mutex without populating the
// cache; the next caller recovers the lock without panicking and builds.
#[test]
fn poisoned_init_lock_recovers_and_retries() {
  let cache = ConfigCache::new();

  let panicked = std::thread::scope(|scope| {
    scope
      .spawn(|| {
        let _ = cache.get_or_try_init(|| panic!("simulated build panic"));
      })
      .join()
  });
  assert!(
    panicked.is_err(),
    "the precondition: the first build panicked"
  );
  assert!(
    cache.init.is_poisoned(),
    "the precondition: the init mutex is poisoned"
  );
  assert!(
    cache.config.get().is_none(),
    "a panicking build must not populate the cache"
  );

  let built = cache
    .get_or_try_init(build_client_config)
    .expect("a poisoned init lock is recovered without panicking");
  let cached = cache
    .get_or_try_init(|| unreachable!("hit path must not rebuild"))
    .expect("subsequent calls hit the cached configuration");
  assert!(Arc::ptr_eq(&built, &cached));
}
