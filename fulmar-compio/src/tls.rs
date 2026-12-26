//! The default `wss://` client configuration: the webpki (Mozilla) roots, a
//! crypto provider this crate chooses itself, and one configuration per
//! process.

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rustls::{ClientConfig, RootCertStore, crypto::CryptoProvider};

/// Counts builds of [`default_client_config`] in unit tests.
#[cfg(test)]
static BUILD_COUNT: AtomicUsize = AtomicUsize::new(0);

/// A connector over [`default_client_config`], for `connect` when the options
/// carry none.
///
/// # Errors
///
/// [`default_client_config`]'s error, as an I/O error of kind
/// [`Other`](std::io::ErrorKind::Other), which
/// [`ConnectError::Io`](crate::ConnectError::Io) carries.
pub(crate) fn default_tls_connector() -> std::io::Result<compio_tls::TlsConnector> {
  default_client_config()
    .map(compio_tls::TlsConnector::from)
    .map_err(std::io::Error::other)
}

/// The configuration of every `wss://` connection whose options carry no
/// connector: the webpki (Mozilla) roots, with no read of the platform
/// certificate store, over the crypto provider [`provider`] chooses.
///
/// Built once on the first call and handed out as clones of one `Arc` after it.
/// Sharing one configuration shares its in-memory session store (rustls's
/// default), so TLS 1.3 resumption works across reconnects. The cache belongs
/// to this crate: `fulmar-reactor` uses `fulmar-tls`'s cache through
/// `fulmar-net`, so a process using both holds two configs and two TLS session
/// stores. It also fixes
/// the provider at the first call: a process default installed after it is not
/// picked up. A caller that wants isolated sessions or another provider passes
/// its own connector through
/// [`ClientOptions::with_tls_connector`](crate::ClientOptions::with_tls_connector).
///
/// # Errors
///
/// The provider's error when its cipher suites and key-exchange groups cannot
/// make a TLS 1.3 or TLS 1.2 configuration. Neither provider this crate
/// compiles in fails that way; a process default the application installed
/// can. A failure is not cached, so the next call builds again.
pub(crate) fn default_client_config() -> Result<Arc<ClientConfig>, rustls::Error> {
  static CACHE: ConfigCache = ConfigCache::new();
  CACHE.get_or_try_init(build_default_client_config)
}

/// Process-local cache for the default [`ClientConfig`]: lock-free on hits,
/// serialized on misses so concurrent first connections build at most once,
/// and unpopulated on build failure so a later call retries.
struct ConfigCache {
  config: OnceLock<Arc<ClientConfig>>,
  init: Mutex<()>,
}

impl ConfigCache {
  const fn new() -> Self {
    Self {
      config: OnceLock::new(),
      init: Mutex::new(()),
    }
  }

  fn get_or_try_init<F>(&self, build: F) -> Result<Arc<ClientConfig>, rustls::Error>
  where
    F: FnOnce() -> Result<ClientConfig, rustls::Error>,
  {
    if let Some(config) = self.config.get() {
      return Ok(Arc::clone(config));
    }
    // Serialize cache misses so concurrent first connections do not build
    // twice; the hit path above stays lock-free. The mutex guards no mutable
    // state of its own, so a poisoned lock is recovered without panicking and
    // an unwinding build leaves `config` empty for the next caller.
    let _guard = self.init.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(config) = self.config.get() {
      return Ok(Arc::clone(config));
    }
    let built = Arc::new(build()?);
    Ok(Arc::clone(self.config.get_or_init(|| built)))
  }
}

fn build_default_client_config() -> Result<ClientConfig, rustls::Error> {
  #[cfg(test)]
  BUILD_COUNT.fetch_add(1, Ordering::SeqCst);
  build_client_config()
}

fn build_client_config() -> Result<ClientConfig, rustls::Error> {
  let mut roots = RootCertStore::empty();
  roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
  Ok(
    ClientConfig::builder_with_provider(provider())
      .with_safe_default_protocol_versions()?
      .with_root_certificates(roots)
      .with_no_client_auth(),
  )
}

/// The default configuration's crypto provider, the first of:
///
/// 1. the process default, when the application installed one: an explicit
///    process-wide choice, a FIPS provider say, is respected, and this crate
///    never installs one itself;
/// 2. aws-lc-rs, when the `tls-aws-lc-rs` feature is on, so both provider
///    features together choose aws-lc-rs, rustls's own default;
/// 3. ring.
///
/// Never `ClientConfig::builder()`. With no process default installed, it
/// falls back to rustls's crate features only when exactly one of `ring` and
/// `aws_lc_rs` is on, and panics when both are, which feature unification
/// brings about as soon as anything else in the build turns the other one on.
fn provider() -> Arc<CryptoProvider> {
  match CryptoProvider::get_default() {
    Some(installed) => Arc::clone(installed),
    None => Arc::new(compiled_provider()),
  }
}

/// aws-lc-rs, under `tls-aws-lc-rs`.
#[cfg(feature = "tls-aws-lc-rs")]
fn compiled_provider() -> CryptoProvider {
  rustls::crypto::aws_lc_rs::default_provider()
}

/// ring, under `tls-ring` without `tls-aws-lc-rs`.
///
/// rustls 0.23.48 deprecates this constructor because ring offers no
/// post-quantum key exchange. `tls-ring` asks for ring by name, so the
/// deprecation is allowed here; a build that wants post-quantum key exchange
/// turns on `tls-aws-lc-rs` (or `tls`, its alias), which takes precedence.
#[cfg(not(feature = "tls-aws-lc-rs"))]
#[allow(deprecated)]
fn compiled_provider() -> CryptoProvider {
  rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests;
