//! The configurations that this crate builds: which provider, which roots, which
//! clock and which session store a connection has when nobody says otherwise.

#[cfg(feature = "platform-roots")]
pub(crate) mod platform;

use crate::{provider::default_provider, quic::quic_client_config};
use rustls::{
  ClientConfig, ConfigBuilder, Error, RootCertStore, ServerConfig, WantsVerifier,
  pki_types::UnixTime, time_provider::TimeProvider,
};
use std::{
  sync::{Arc, Mutex, OnceLock, PoisonError},
  time::{SystemTime, UNIX_EPOCH},
};

/// The clock of every configuration that this crate builds: the system's.
///
/// When that stands before 1970, the handshake fails with rustls's
/// `FailedToGetCurrentTime`. The clock that rustls takes by default panics.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl TimeProvider for SystemClock {
  fn current_time(&self) -> Option<UnixTime> {
    unix_time(SystemTime::now())
  }
}

fn unix_time(now: SystemTime) -> Option<UnixTime> {
  let since = now.duration_since(UNIX_EPOCH).ok()?;
  Some(UnixTime::since_unix_epoch(since))
}

/// The configuration of a client that has no wishes of its own.
///
/// - **It trusts Mozilla's roots,** as the crate `webpki-roots` has them, and does
///   not look at the system's.
/// - It takes [`default_provider`] and [`SystemClock`], speaks TLS 1.2 and 1.3,
///   and shows no certificate.
/// - It offers no protocol. Name yours in the call of
///   [`RecordIo::client`](crate::RecordIo::client). So one configuration serves
///   every protocol over TCP.
///
/// It is built once for the process. All connections share its session store, so
/// they resume across reconnects. The store remembers 32 servers. A process that
/// talks to more builds a configuration of its own, with a larger one.
///
/// # Errors
///
/// The error of rustls, when it refuses the provider. It refuses neither of the
/// two that this crate re-exports. A failure is not kept: the next call tries
/// again.
pub fn default_client_config() -> Result<Arc<ClientConfig>, Error> {
  static CACHE: ConfigCache = ConfigCache::new();
  CACHE.get_or_try_init(|| {
    let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned();
    client_config(roots.collect())
  })
}

/// The copy that [`quic_client_config`] makes of [`default_client_config`], built
/// once for the process.
///
/// # Errors
///
/// Those of [`default_client_config`].
pub fn default_quic_client_config() -> Result<Arc<ClientConfig>, Error> {
  static CACHE: ConfigCache = ConfigCache::new();
  CACHE.get_or_try_init(|| default_client_config().map(|config| quic_client_config(&config)))
}

/// What every client configuration of this crate has beside its roots.
fn client_config(roots: RootCertStore) -> Result<ClientConfig, Error> {
  ClientConfig::builder_with_details(default_provider(), Arc::new(SystemClock))
    .with_root_certificates(roots)
    .with_no_client_auth()
}

/// Begins the configuration of a server, with [`default_provider`] and
/// [`SystemClock`]. Only the caller has the certificate, so only the caller can
/// finish it.
///
/// What rustls sets behind it: 256 sessions in memory behind one lock, two tickets
/// for each handshake of TLS 1.3, no early data, and `AlpnPolicy::Lax`.
///
/// A server with many new connections should set a `ticketer`, which needs no
/// store. **One ticketer for each configuration,** unless two of them have the same
/// verifier and the same certificates.
pub fn server_config_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
  ServerConfig::builder_with_details(default_provider(), Arc::new(SystemClock))
}

/// One configuration for the process. A hit takes no lock. Misses wait for one
/// another, so that it is built once, and a build that fails leaves nothing
/// behind.
struct ConfigCache {
  config: OnceLock<Arc<ClientConfig>>,
  building: Mutex<()>,
}

impl ConfigCache {
  const fn new() -> Self {
    Self {
      config: OnceLock::new(),
      building: Mutex::new(()),
    }
  }

  fn get_or_try_init<E>(
    &self,
    build: impl FnOnce() -> Result<ClientConfig, E>,
  ) -> Result<Arc<ClientConfig>, E> {
    if let Some(config) = self.config.get() {
      return Ok(Arc::clone(config));
    }
    // The lock guards no data of its own. A build that panicked has left `config`
    // empty, so a poisoned lock is as good as another.
    let _building = self.building.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(config) = self.config.get() {
      return Ok(Arc::clone(config));
    }
    let built = Arc::new(build()?);
    Ok(Arc::clone(self.config.get_or_init(|| built)))
  }
}

#[cfg(test)]
mod tests;
