//! A client's configuration with the trust anchors of the system.

use super::{ConfigCache, client_config};
use crate::error::RecordIoError;
use fulmar_trace::{debug, warn};
use rustls::{ClientConfig, RootCertStore};
use rustls_native_certs::CertificateResult;
use std::{env, sync::Arc};

/// The configuration of a client that trusts the anchors of the system, and no
/// others. **When `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, what they name takes
/// the place of the system's store,** on every system, as with OpenSSL, curl and
/// Go. So whoever sets the environment of the process says whom it trusts.
///
/// All but the roots is as in
/// [`default_client_config`](crate::default_client_config), which is the same with
/// the feature `platform-roots` and without it. The two have a session store each.
///
/// It is built once, and a success is kept for the life of the process: **a root
/// that the system removes later stays trusted until a restart.** A failure is not
/// kept, and the next call reads the store again.
///
/// Certificates that cannot be read are counted and logged, and the others are
/// used. On Windows, only the roots that lie on the disk are read. Windows itself
/// fetches others when it needs them.
///
/// # Errors
///
/// - [`NoRoots`](RecordIoError::NoRoots) when there is not one certificate that
///   can be an anchor.
/// - [`Tls`](RecordIoError::Tls) as in `default_client_config`.
pub fn platform_client_config() -> Result<Arc<ClientConfig>, RecordIoError> {
  static CACHE: ConfigCache = ConfigCache::new();
  CACHE.get_or_try_init(|| {
    debug!(
      from_environment = named_by_environment(),
      "reading the trust anchors of the system"
    );
    trusting(rustls_native_certs::load_native_certs())
  })
}

/// Whether the environment names the anchors. The loader asks the same question,
/// and does not say how it was answered.
fn named_by_environment() -> bool {
  let dirs = env::var_os("SSL_CERT_DIR").unwrap_or_default();
  env::var_os("SSL_CERT_FILE").is_some()
    || env::split_paths(&dirs).any(|dir| !dir.as_os_str().is_empty())
}

/// What the loader's certificates come to.
struct Anchors {
  roots: RootCertStore,
  /// How many of them are in `roots`.
  added: usize,
  /// How many do not parse.
  unparsable: usize,
  /// How often the loader could not read something.
  unread: usize,
}

impl From<CertificateResult> for Anchors {
  fn from(loaded: CertificateResult) -> Self {
    let mut roots = RootCertStore::empty();
    let (added, unparsable) = roots.add_parsable_certificates(loaded.certs);
    Self {
      roots,
      added,
      unparsable,
      unread: loaded.errors.len(),
    }
  }
}

/// Makes a configuration out of what the loader found.
///
/// The machine has one store and the process one environment, for all tests
/// together. So the tests begin here.
fn trusting(loaded: CertificateResult) -> Result<ClientConfig, RecordIoError> {
  let Anchors {
    roots,
    added,
    unparsable,
    unread,
  } = Anchors::from(loaded);
  // Numbers alone. A path or a certificate would say more about the machine than
  // belongs into a log.
  if unparsable != 0 || unread != 0 {
    warn!(
      added = added,
      unparsable = unparsable,
      unread = unread,
      "some trust anchors of the system cannot be used"
    );
  }
  if added == 0 {
    return Err(RecordIoError::NoRoots);
  }
  client_config(roots).map_err(RecordIoError::Tls)
}

#[cfg(test)]
mod tests;
