//! Copies of a configuration for HTTP/3, which runs over QUIC and not over
//! `RecordIo`. They share all that says whom to trust, and no session.

use rustls::{
  ClientConfig, ServerConfig,
  client::Resumption,
  enums::ApplicationProtocol,
  server::{NoServerSessionStorage, ServerSessionMemoryCache},
};
use std::{sync::Arc, vec};

/// How many sessions a copy remembers. It is rustls's own number.
const SESSIONS: usize = 256;

/// A copy of `config` for HTTP/3. **It has a session store of its own, also when
/// `config` has none,** because rustls does not show whether it has. If you turned
/// resumption off, set `resumption = Resumption::disabled()` on the copy as well.
///
/// The two never share a store: a stored ticket does not say whether it came over
/// TCP or over QUIC, and is given out once.
///
/// The copy offers the protocol `h3` and no other. All else is as in `config`: the
/// provider, the verifier, the roots, the clock, the certificates, the key log, and
/// whether early data is sent.
pub fn quic_client_config(config: &ClientConfig) -> ClientConfig {
  let mut copy = config.clone();
  copy.alpn_protocols = vec![ApplicationProtocol::Http3];
  copy.resumption = Resumption::in_memory_sessions(SESSIONS);
  copy
}

/// A copy of `config` for HTTP/3.
///
/// It speaks the protocol `h3` alone, and accepts no early data. It has no
/// ticketer, because with one a ticket could be used twice. It has a session store
/// of its own, or none when `config` has resumption off, which means no ticketer
/// and a store that keeps nothing.
///
/// All else is as in `config`: the provider, the verifier, the clock, the
/// certificates and the key log.
pub fn quic_server_config(config: &ServerConfig) -> ServerConfig {
  let resumes = config.ticketer.is_some() || config.session_storage.can_cache();
  let mut copy = config.clone();
  copy.alpn_protocols = vec![ApplicationProtocol::Http3];
  copy.max_early_data_size = 0;
  copy.ticketer = None;
  copy.session_storage = if resumes {
    ServerSessionMemoryCache::new(SESSIONS)
  } else {
    Arc::new(NoServerSessionStorage {})
  };
  copy
}
