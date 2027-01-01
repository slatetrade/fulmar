//! Validated endpoint configurations shared across connections and server shards.

#[cfg(any(test, feature = "__test-harness"))]
use crate::quic::{FixedTimeSource, SeededTokenKey};
use crate::{
  Admission, ClientOptions, Limits, ServerOptions,
  engine::keys::{CidKey, ResetKey, Secret},
  quic::{
    IdleTimeout, QuicServerConfig, TransportConfig, VarInt,
    tls::{ClientTls, ServerTls},
  },
};
use core::{fmt, time::Duration};
use fulmar_proto::{OptionsError, Timeouts};
use std::{
  net::{IpAddr, SocketAddr},
  sync::{Arc, OnceLock},
};

/// The place of one connection among those that a server counts. Everybody who has a part in the
/// connection holds it, and it is free again when the last one lets go.
#[doc(hidden)]
pub trait Place: Send + Sync {
  /// The peer has proven that it is at `addr`. `false`: this address has its share already, and the
  /// connection is closed.
  fn proven(&self, addr: SocketAddr) -> bool;
}

/// What a server that counts says to the first packet of a connection.
#[doc(hidden)]
pub enum Entry {
  /// There is room.
  Place(Arc<dyn Place>),
  /// Room is short: the peer proves its address first, with a Retry.
  Prove,
  /// There is none.
  Full,
}

/// Asked once for each connection. `true`: the peer has proven its address already.
pub(crate) type Gate = Arc<dyn Fn(bool) -> Entry + Send + Sync>;

/// Validated client configuration shared across [`Engine<Client>`](crate::engine::Engine)
/// instances.
pub struct ClientConfig {
  pub(crate) tls: Arc<ClientTls>,
  pub(crate) transport: Arc<TransportConfig>,
  pub(crate) limits: Limits,
  pub(crate) timeouts: Timeouts,
  pub(crate) keep_alive: Option<Duration>,
  pub(crate) local_address: Option<IpAddr>,
  pub(crate) rng_seed: Option<[u8; 32]>,
  pub(crate) isolate_panics: bool,
  #[cfg(feature = "__interop")]
  pub(crate) use_hq: bool,
  #[cfg(test)]
  pub(crate) max_core_events: Option<usize>,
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
    if options.keep_alive.is_some_and(|d| d.is_zero()) {
      return Err(OptionsError::new("keep_alive"));
    }
    let mut tls_config = options.tls.ok_or_else(|| OptionsError::new("tls"))?;
    #[cfg(feature = "__interop")]
    let use_hq = select_hq_alpn(&tls_config.alpn_protocols)?;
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
      keep_alive: options.keep_alive,
      local_address: options.local_address,
      rng_seed: options.rng_seed,
      isolate_panics: options.isolate_panics,
      #[cfg(feature = "__interop")]
      use_hq,
      #[cfg(test)]
      max_core_events: options.max_core_events,
    }))
  }

  pub(crate) fn h3_limits(&self) -> h3_proto::Limits {
    build_h3_limits(
      self.limits,
      #[cfg(test)]
      self.max_core_events,
    )
  }

  /// Returns the validated [`Limits`].
  pub const fn limits(&self) -> Limits {
    self.limits
  }

  /// Returns the validated [`Timeouts`].
  pub const fn timeouts(&self) -> Timeouts {
    self.timeouts
  }

  /// Returns the active keep-alive `PING` interval, if enabled.
  pub const fn keep_alive(&self) -> Option<Duration> {
    self.keep_alive
  }

  /// Returns the configured local bind IP address, if any.
  pub const fn local_address(&self) -> Option<IpAddr> {
    self.local_address
  }
}

impl fmt::Debug for ClientConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientConfig")
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("keep_alive", &self.keep_alive)
      .field("local_address", &self.local_address)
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
  pub(crate) gate: OnceLock<Gate>,
  pub(crate) stateless_resets: bool,
  pub(crate) extended_connect: bool,
  pub(crate) shards: usize,
  pub(crate) limits: Limits,
  pub(crate) timeouts: Timeouts,
  pub(crate) rng_seed: Option<[u8; 32]>,
  pub(crate) isolate_panics: bool,
  #[cfg(feature = "__interop")]
  pub(crate) use_hq: bool,
  #[cfg(test)]
  pub(crate) max_core_events: Option<usize>,
}

/// Maximum number of server shards addressable by [`ShardId`](crate::engine::ShardId).
const MAX_SHARDS: usize = 256;

/// Maximum TLS session count accepted by [`ServerOptions::with_session_memory`].
const MAX_SESSION_MEMORY: usize = 1_048_576;

impl ServerConfig {
  /// Validates `options` and constructs a single-shard server configuration.
  ///
  /// Early data is always disabled on the validated TLS configuration.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming the rejected option if any limit, timeout, secret source, or
  /// TLS setting is invalid for QUIC.
  pub fn new(options: ServerOptions) -> Result<Arc<Self>, OptionsError> {
    Self::with_shards(options, 1)
  }

  /// Validates `options` and `shards` (in `1..=256`) and constructs a shared server configuration.
  ///
  /// Datagrams naming a shard at or above `shards` are handled locally rather than queued for
  /// forwarding. Early data is always disabled on the validated TLS configuration.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming `"shards"` if `shards` is outside `1..=256`, or naming any
  /// invalid limit, timeout, secret source, or TLS setting.
  pub fn with_shards(options: ServerOptions, shards: usize) -> Result<Arc<Self>, OptionsError> {
    if !(1..=MAX_SHARDS).contains(&shards) {
      return Err(OptionsError::new("shards"));
    }
    let transport = build_transport(options.limits, options.timeouts)?;
    if options
      .session_memory
      .is_some_and(|n| n == 0 || n > MAX_SESSION_MEMORY)
    {
      return Err(OptionsError::new("session_memory"));
    }
    let mut tls_config = options.tls;
    #[cfg(feature = "__interop")]
    let use_hq = select_hq_alpn(&tls_config.alpn_protocols)?;
    let needs_early_off = tls_config.max_early_data_size != 0;
    let replace_sessions = options
      .session_memory
      .filter(|_| tls_config.session_storage.can_cache());
    if needs_early_off || replace_sessions.is_some() {
      let cfg = Arc::make_mut(&mut tls_config);
      cfg.max_early_data_size = 0;
      if let Some(n) = replace_sessions {
        cfg.session_storage = fulmar_tls::rustls::server::ServerSessionMemoryCache::new(n);
      }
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

    #[cfg(any(test, feature = "__test-harness"))]
    let mut quic = match options.rng_seed {
      Some(seed) => {
        let token_key = Arc::new(SeededTokenKey::new(seed, tls.hkdf()));
        let mut cfg = QuicServerConfig::new(tls.clone(), token_key);
        cfg.time_source(Arc::new(FixedTimeSource));
        cfg
      }
      None => QuicServerConfig::with_crypto(tls.clone()),
    };
    #[cfg(not(any(test, feature = "__test-harness")))]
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
      gate: OnceLock::new(),
      stateless_resets,
      extended_connect: options.extended_connect,
      shards,
      limits: options.limits,
      timeouts: options.timeouts,
      rng_seed: options.rng_seed,
      isolate_panics: options.isolate_panics,
      #[cfg(feature = "__interop")]
      use_hq,
      #[cfg(test)]
      max_core_events: options.max_core_events,
    }))
  }

  pub(crate) fn h3_limits(&self) -> h3_proto::Limits {
    build_h3_limits(
      self.limits,
      #[cfg(test)]
      self.max_core_events,
    )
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

  /// Returns whether `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220 §3) is advertised to peers.
  pub const fn extended_connect(&self) -> bool {
    self.extended_connect
  }

  /// Returns the number of shards sharing this configuration.
  pub const fn shards(&self) -> usize {
    self.shards
  }

  /// Installs the shared pre-handshake admission gate at most once.
  ///
  /// Returns `false` if a gate was already installed.
  #[cfg(feature = "net")]
  pub(crate) fn set_gate(&self, gate: Gate) -> bool {
    self.gate.set(gate).is_ok()
  }
}

impl fmt::Debug for ServerConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServerConfig")
      .field("limits", &self.limits)
      .field("timeouts", &self.timeouts)
      .field("has_admission", &self.admission.is_some())
      .field("stateless_resets", &self.stateless_resets)
      .field("extended_connect", &self.extended_connect)
      .field("shards", &self.shards)
      .finish_non_exhaustive()
  }
}

const MAX_QPACK_TABLE: usize = 65_536;

/// Selects HTTP/0.9 (`hq-interop`) when `hq-interop` is the sole configured ALPN.
/// Refuses configurations that mix `hq-interop` with any other ALPN protocol.
#[cfg(feature = "__interop")]
fn select_hq_alpn(
  alpns: &[fulmar_tls::rustls::enums::ApplicationProtocol<'_>],
) -> Result<bool, OptionsError> {
  let has_hq = alpns.iter().any(|p| p.as_ref() == crate::engine::hq::ALPN);
  if has_hq {
    if alpns.len() != 1 {
      return Err(OptionsError::new("tls"));
    }
    return Ok(true);
  }
  Ok(false)
}
const MAX_QPACK_BLOCKED: u64 = 256;
const MAX_FIELD_SECTION_BYTES: usize = 1_048_576;
const MAX_COMMON_FIELDS: usize = 4_091;
const PSEUDO_FIELD_ALLOWANCE: usize = 5;
const FIELD_OVERHEAD: usize = 32;
const CRITICAL_WINDOW_RESERVE: u128 = 65_536;

pub(crate) fn field_section_bytes(limits: Limits) -> usize {
  let common = limits.common();
  common.max_head_bytes().saturating_add(
    FIELD_OVERHEAD.saturating_mul(common.max_fields().saturating_add(PSEUDO_FIELD_ALLOWANCE)),
  )
}

pub(crate) fn scratch_bytes(limits: Limits) -> usize {
  let common = limits.common();
  common
    .max_head_bytes()
    .saturating_add(FIELD_OVERHEAD.saturating_mul(common.max_fields()))
}

fn build_h3_limits(
  limits: Limits,
  #[cfg(test)] max_core_events: Option<usize>,
) -> h3_proto::Limits {
  let common = limits.common();
  let lines = common.max_fields().saturating_add(PSEUDO_FIELD_ALLOWANCE);
  let bytes = field_section_bytes(limits);
  let table = limits.qpack_table();
  let h3 = h3_proto::Limits::new()
    .with_max_field_section(bytes, lines)
    .with_qpack(table, limits.qpack_blocked(), table);
  #[cfg(test)]
  let h3 = match max_core_events {
    Some(places) => h3.with_max_events(places),
    None => h3,
  };
  h3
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
  if limits.qpack_table() > MAX_QPACK_TABLE {
    return Err(OptionsError::new("qpack_table"));
  }
  if limits.qpack_blocked() > MAX_QPACK_BLOCKED {
    return Err(OptionsError::new("qpack_blocked"));
  }
  let common = limits.common();
  if common.max_fields() > MAX_COMMON_FIELDS {
    return Err(OptionsError::new("max_fields"));
  }
  if field_section_bytes(limits) > MAX_FIELD_SECTION_BYTES {
    return Err(OptionsError::new("max_head_bytes"));
  }
  let datagram_buffer = limits.datagram_buffer();
  if datagram_buffer != 0 && datagram_buffer < 2_048 {
    return Err(OptionsError::new("datagram_buffer"));
  }
  let stream_window =
    VarInt::from_u64(limits.stream_window()).map_err(|_| OptionsError::new("stream_window"))?;
  let connection_window = VarInt::from_u64(limits.connection_window())
    .map_err(|_| OptionsError::new("connection_window"))?;
  let _ = VarInt::from_u64(limits.send_window()).map_err(|_| OptionsError::new("send_window"))?;

  // 7/8 * connection_window >= blocked * stream_window + 65_536
  let usable_x8 = u128::from(limits.connection_window()).saturating_mul(7);
  let needed_x8 = u128::from(limits.qpack_blocked())
    .saturating_mul(u128::from(limits.stream_window()))
    .saturating_add(CRITICAL_WINDOW_RESERVE)
    .saturating_mul(8);
  if usable_x8 < needed_x8 {
    return Err(OptionsError::new("connection_window"));
  }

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
    .keep_alive_interval(None);
  if datagram_buffer != 0 {
    transport
      .datagram_receive_buffer_size(Some(1_048_576))
      .datagram_send_buffer_size(16_384);
  } else {
    transport.datagram_receive_buffer_size(None);
  }

  Ok(Arc::new(transport))
}
