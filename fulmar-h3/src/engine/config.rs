//! Validated endpoint configurations shared across connections and server shards.

#[cfg(any(test, feature = "test-harness"))]
use crate::quic::{FixedTimeSource, SeededTokenKey};
use crate::{
  Admission, ClientOptions, Limits, ServerOptions,
  engine::keys::{CidKey, ResetKey, Secret},
  quic::{
    IdleTimeout, QuicServerConfig, TransportConfig, VarInt,
    tls::{ClientTls, ServerTls},
  },
};
use core::fmt;
use fulmar_proto::{OptionsError, Timeouts};
use std::sync::Arc;

/// Validated client configuration shared across [`Engine<Client>`](crate::engine::Engine)
/// instances.
pub struct ClientConfig {
  pub(crate) tls: Arc<ClientTls>,
  pub(crate) transport: Arc<TransportConfig>,
  pub(crate) limits: Limits,
  pub(crate) timeouts: Timeouts,
  pub(crate) rng_seed: Option<[u8; 32]>,
  pub(crate) isolate_panics: bool,
}

impl ClientConfig {
  /// Validates `options` and constructs a shared client configuration.
  ///
  /// Early data is always disabled on the validated TLS configuration.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming the rejected option if any limit, timeout, or TLS setting is
  /// invalid for QUIC.
  pub fn new(options: ClientOptions) -> Result<Arc<Self>, OptionsError> {
    let transport = build_transport(options.limits, options.timeouts)?;
    let mut tls_config = options.tls;
    if tls_config.enable_early_data {
      Arc::make_mut(&mut tls_config).enable_early_data = false;
    }
    let tls =
      ClientTls::new(tls_config).map_err(|error| OptionsError::new("tls").with_source(error))?;
    Ok(Arc::new(Self {
      tls,
      transport,
      limits: options.limits,
      timeouts: options.timeouts,
      rng_seed: options.rng_seed,
      isolate_panics: options.isolate_panics,
    }))
  }

  /// Returns the validated [`Limits`].
  pub const fn limits(&self) -> Limits {
    self.limits
  }

  /// Returns the validated [`Timeouts`].
  pub const fn timeouts(&self) -> Timeouts {
    self.timeouts
  }
}

impl fmt::Debug for ClientConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientConfig")
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .finish_non_exhaustive()
  }
}

/// Validated server configuration shared by every [`Engine<Server>`](crate::engine::Engine) shard
/// so they share connection-ID keys, reset keys, and Retry token keys.
pub struct ServerConfig {
  pub(crate) tls: Arc<ServerTls>,
  pub(crate) quic: QuicServerConfig,
  pub(crate) cid_key: Arc<CidKey>,
  pub(crate) reset_key: Arc<ResetKey>,
  pub(crate) admission: Option<Arc<dyn Admission>>,
  pub(crate) stateless_resets: bool,
  pub(crate) limits: Limits,
  pub(crate) timeouts: Timeouts,
  pub(crate) rng_seed: Option<[u8; 32]>,
  pub(crate) isolate_panics: bool,
}

impl ServerConfig {
  /// Validates `options` and constructs a shared server configuration.
  ///
  /// Early data is always disabled on the validated TLS configuration.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming the rejected option if any limit, timeout, secret source, or
  /// TLS setting is invalid for QUIC.
  pub fn new(options: ServerOptions) -> Result<Arc<Self>, OptionsError> {
    let transport = build_transport(options.limits, options.timeouts)?;
    let mut tls_config = options.tls;
    if tls_config.max_early_data_size != 0 {
      Arc::make_mut(&mut tls_config).max_early_data_size = 0;
    }
    let tls =
      ServerTls::new(tls_config).map_err(|error| OptionsError::new("tls").with_source(error))?;

    let stateless_resets = options.stateless_resets.unwrap_or(options.secret.is_none());
    let secret = match options.secret {
      Some(secret) => secret,
      None => match options.rng_seed {
        Some(seed) => Arc::new(Secret::from_bytes(seed)),
        None => Arc::new(Secret::random(tls.random()).map_err(|_| OptionsError::new("secret"))?),
      },
    };
    let cid_key = Arc::new(CidKey::new(&secret, tls.hkdf()));
    let reset_key = Arc::new(ResetKey::new(&secret, tls.hkdf()));

    #[cfg(any(test, feature = "test-harness"))]
    let mut quic = match options.rng_seed {
      Some(seed) => {
        let token_key = Arc::new(SeededTokenKey::new(seed, tls.hkdf()));
        let mut cfg = QuicServerConfig::new(tls.clone(), token_key);
        cfg.time_source(Arc::new(FixedTimeSource));
        cfg
      }
      None => QuicServerConfig::with_crypto(tls.clone()),
    };
    #[cfg(not(any(test, feature = "test-harness")))]
    let mut quic = QuicServerConfig::with_crypto(tls.clone());
    quic.transport_config(transport);
    #[cfg(test)]
    quic.max_incoming(8);

    Ok(Arc::new(Self {
      tls,
      quic,
      cid_key,
      reset_key,
      admission: options.admission,
      stateless_resets,
      limits: options.limits,
      timeouts: options.timeouts,
      rng_seed: options.rng_seed,
      isolate_panics: options.isolate_panics,
    }))
  }

  /// Returns the validated [`Limits`].
  pub const fn limits(&self) -> Limits {
    self.limits
  }

  /// Returns the validated [`Timeouts`].
  pub const fn timeouts(&self) -> Timeouts {
    self.timeouts
  }

  /// Returns whether stateless resets are enabled for unrecognized valid connection IDs.
  pub const fn stateless_resets(&self) -> bool {
    self.stateless_resets
  }
}

impl fmt::Debug for ServerConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerConfig")
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("has_admission", &self.admission.is_some())
      .field("stateless_resets", &self.stateless_resets)
      .finish_non_exhaustive()
  }
}

fn build_transport(
  limits: Limits,
  timeouts: Timeouts,
) -> Result<Arc<TransportConfig>, OptionsError> {
  if limits.max_connections() == 0 {
    return Err(OptionsError::new("max_connections"));
  }
  if limits.max_handshakes() == 0 {
    return Err(OptionsError::new("max_handshakes"));
  }
  let stream_window =
    VarInt::from_u64(limits.stream_window()).map_err(|_| OptionsError::new("stream_window"))?;
  let connection_window = VarInt::from_u64(limits.connection_window())
    .map_err(|_| OptionsError::new("connection_window"))?;
  let _ = VarInt::from_u64(limits.send_window()).map_err(|_| OptionsError::new("send_window"))?;

  let idle_timeout = match timeouts.idle() {
    None => None,
    Some(duration) => {
      if duration.as_millis() == 0 {
        return Err(OptionsError::new("idle"));
      }
      Some(IdleTimeout::try_from(duration).map_err(|_| OptionsError::new("idle"))?)
    }
  };

  let mut transport = TransportConfig::default();
  transport
    .max_concurrent_bidi_streams(VarInt::from_u32(limits.max_request_streams()))
    .max_concurrent_uni_streams(VarInt::from_u32(limits.max_uni_streams()))
    .stream_receive_window(stream_window)
    .receive_window(connection_window)
    .send_window(limits.send_window())
    .max_idle_timeout(idle_timeout)
    .keep_alive_interval(None)
    .datagram_receive_buffer_size(None);

  Ok(Arc::new(transport))
}
