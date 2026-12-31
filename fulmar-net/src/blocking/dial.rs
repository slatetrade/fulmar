//! Blocking name resolution, sequential address dialling, `CONNECT` tunnels, and TLS handshakes.

use super::stream::{NetStream, timeout_error};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use crate::tls::{ClientHandshake, TlsClient, protocols};
use crate::{
  dial::{ConnectFailed, earlier_deadline, family_label, unprocessed},
  eyeballs::{Eyeballs, Next},
  options::{DialOptions, DialParts, Family, TcpOptions},
  proxy::{
    ProxyOptions,
    connect::{Connect, Reply},
  },
};
use fulmar_proto::{
  Bytes, ConnectInfo, Error, ErrorKind, OptionsError, Origin, Phase, RetryClass, Version,
};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use std::sync::OnceLock;
use std::{
  fmt,
  io::{self, IoSlice},
  net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
  sync::{Arc, Condvar, Mutex, PoisonError, mpsc},
  thread,
  time::{Duration, Instant},
};

/// Maximum concurrent system name-lookup threads per [`Dialer`].
const MAX_RESOLVE_THREADS: usize = 4;

/// Maximum candidate addresses tried for one dial.
const MAX_ADDRESSES: usize = 8;

/// Upper bound on each connection attempt except the last.
const PER_ADDRESS_LIMIT: Duration = Duration::from_secs(1);

/// Internal seam for blocking name resolution so tests can inject hanging or scripted resolvers.
pub(super) trait BlockingResolve: Send + Sync + 'static {
  fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// Internal seam for opening one blocking TCP socket so tests can simulate dead addresses.
pub(super) trait BlockingOpen: Send + Sync + 'static {
  fn open(&self, addr: SocketAddr, timeout: Option<Duration>) -> io::Result<TcpStream>;
}

struct StdResolve;

impl BlockingResolve for StdResolve {
  fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    (host, port).to_socket_addrs().map(Iterator::collect)
  }
}

struct StdOpen;

impl BlockingOpen for StdOpen {
  fn open(&self, addr: SocketAddr, timeout: Option<Duration>) -> io::Result<TcpStream> {
    match timeout {
      Some(limit) => TcpStream::connect_timeout(&addr, limit),
      None => TcpStream::connect(addr),
    }
  }
}

/// Counting semaphore bounding live lookup threads to [`MAX_RESOLVE_THREADS`].
///
/// Permits belong to the spawned lookup thread and are released only when that thread finishes,
/// never when a caller times out early.
struct ResolveSlots {
  active: Mutex<usize>,
  ready: Condvar,
}

struct ResolvePermit {
  slots: Arc<ResolveSlots>,
}

impl ResolveSlots {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      active: Mutex::new(0),
      ready: Condvar::new(),
    })
  }

  fn acquire(self: &Arc<Self>, deadline: Option<Instant>) -> Option<ResolvePermit> {
    let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
      if *active < MAX_RESOLVE_THREADS {
        *active = active.saturating_add(1);
        return Some(ResolvePermit {
          slots: Arc::clone(self),
        });
      }
      match deadline {
        Some(at) => {
          let now = Instant::now();
          let remains = at.checked_duration_since(now)?;
          if remains.is_zero() {
            return None;
          }
          let (guard, wait) = self
            .ready
            .wait_timeout(active, remains)
            .unwrap_or_else(PoisonError::into_inner);
          active = guard;
          if wait.timed_out() && *active >= MAX_RESOLVE_THREADS && Instant::now() >= at {
            return None;
          }
        }
        None => {
          active = self
            .ready
            .wait(active)
            .unwrap_or_else(PoisonError::into_inner);
        }
      }
    }
  }

  #[cfg(test)]
  pub(super) fn active_count(&self) -> usize {
    *self.active.lock().unwrap_or_else(PoisonError::into_inner)
  }
}

impl Drop for ResolvePermit {
  fn drop(&mut self) {
    let mut active = self
      .slots
      .active
      .lock()
      .unwrap_or_else(PoisonError::into_inner);
    *active = active.saturating_sub(1);
    self.slots.ready.notify_one();
  }
}

struct DialerInner {
  tcp: TcpOptions,
  resolver: Arc<dyn BlockingResolve>,
  opener: Arc<dyn BlockingOpen>,
  resolve_slots: Arc<ResolveSlots>,
  proxy: Option<ProxyOptions>,
  family: Family,
  resolve_timeout: Option<Duration>,
  connect_timeout: Option<Duration>,
  proxy_timeout: Option<Duration>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls: OnceLock<TlsClient>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls_timeout: Option<Duration>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  peer_certificates: bool,
}

/// Blocking dialer turning an [`Origin`] into a configured [`NetStream`].
///
/// Cloning shares the lookup-thread semaphore (at most 4 concurrent system lookups per dialer)
/// and any lazily initialized TLS configuration.
#[derive(Clone)]
pub struct Dialer {
  inner: Arc<DialerInner>,
}

impl fmt::Debug for Dialer {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut f = f.debug_struct("Dialer");
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    f.field("tls_timeout", &self.inner.tls_timeout)
      .field("peer_certificates", &self.inner.peer_certificates);
    f.field("tcp", &self.inner.tcp)
      .field("has_proxy", &self.inner.proxy.is_some())
      .field("family", &self.inner.family)
      .field("resolve_timeout", &self.inner.resolve_timeout)
      .field("connect_timeout", &self.inner.connect_timeout)
      .field("proxy_timeout", &self.inner.proxy_timeout)
      .finish()
  }
}

impl Dialer {
  /// Creates a blocking dialer with the validated `options`.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming `"resolver"` if a custom async resolver is installed on
  /// `options`, or naming any invalid timeout, keepalive, or dial option.
  pub fn new(options: DialOptions) -> Result<Self, OptionsError> {
    if options.resolver().is_some() {
      return Err(OptionsError::new("resolver"));
    }
    Self::with_seams(options, Arc::new(StdResolve), Arc::new(StdOpen))
  }

  pub(super) fn with_seams(
    options: DialOptions,
    resolver: Arc<dyn BlockingResolve>,
    opener: Arc<dyn BlockingOpen>,
  ) -> Result<Self, OptionsError> {
    options.validate()?;
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    let tls = options
      .tls()
      .cloned()
      .map_or_else(OnceLock::new, OnceLock::from);
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    let peer_certificates = options.peer_certificates();
    let DialParts {
      tcp,
      resolver: _async_resolver,
      proxy,
      family,
      attempt_delay: _,
      timeouts,
    } = options.into_parts();
    Ok(Self {
      inner: Arc::new(DialerInner {
        tcp,
        resolver,
        opener,
        resolve_slots: ResolveSlots::new(),
        proxy,
        family,
        resolve_timeout: timeouts.resolve(),
        connect_timeout: timeouts.connect(),
        proxy_timeout: timeouts.proxy(),
        #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
        tls,
        #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
        tls_timeout: timeouts.tls(),
        #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
        peer_certificates,
      }),
    })
  }

  #[cfg(test)]
  pub(super) fn active_resolve_threads(&self) -> usize {
    self.inner.resolve_slots.active_count()
  }

  /// Connects to `to` and returns a configured [`NetStream`], with TLS for an `https` origin.
  ///
  /// When a proxy stands before `to`, dials the proxy and opens a `CONNECT` tunnel. `until`
  /// bounds the entire dial across resolution, TCP connect, proxy tunnel, and TLS handshake, in
  /// addition to each step's own timeout.
  ///
  /// Every failure returned by `dial` has retry class [`RetryClass::Unprocessed`].
  pub fn dial(
    &self,
    to: &Origin,
    offer: &[Version],
    until: Option<Instant>,
  ) -> Result<NetStream, Error> {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if to.is_tls() {
      let offer = protocols(offer)
        .ok_or_else(|| Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed))?;
      return self.dial_names(to, offer.as_slice(), until);
    }
    #[cfg(not(any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    let _ = offer;
    self.dial_names(to, &[], until)
  }

  /// Connects to `to` and returns a configured [`NetStream`], offering raw ALPN protocol `names`
  /// (best one first) for an `https` origin.
  ///
  /// For a plain `http` origin `names` has no effect, just as `offer` in [`dial`](Self::dial).
  /// Each name must be 1 to 255 octets long and the deduplicated list must fit within
  /// `fulmar_tls::MAX_ALPN_BYTES` encoded octets; repeated names are sent once. `until` bounds
  /// the entire dial across resolution, TCP connect, proxy tunnel, and TLS handshake, in addition
  /// to each step's own timeout.
  ///
  /// Nothing is resolved for an `https` origin that is refused with [`ErrorKind::InvalidMessage`].
  /// Every failure returned by `dial_names` has retry class [`RetryClass::Unprocessed`].
  pub fn dial_names(
    &self,
    to: &Origin,
    names: &[&[u8]],
    until: Option<Instant>,
  ) -> Result<NetStream, Error> {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    let handshake = if to.is_tls() {
      Some(ClientHandshake::new(self.tls()?, to.host(), names)?)
    } else {
      None
    };
    #[cfg(not(any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    {
      let _ = names;
      if to.is_tls() {
        return Err(Error::new(
          ErrorKind::InvalidMessage,
          RetryClass::Unprocessed,
        ));
      }
    }

    let stream = if let Some(proxy) = self.inner.proxy.as_ref().and_then(|p| p.route(to)) {
      let mut stream = self.connect_host(proxy.host(), proxy.port(), until)?;
      tunnel_connect(
        &mut stream,
        to,
        proxy.authorization(),
        self.inner.proxy_timeout,
        until,
      )?;
      if to.is_tls() && !stream.filled().is_empty() {
        return Err(Error::new(ErrorKind::Protocol, RetryClass::Unprocessed));
      }
      stream
    } else {
      self.connect_host(to.host(), to.port(), until)?
    };

    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(handshake) = handshake {
      let now = Instant::now();
      if until.is_some_and(|total| now >= total) {
        return Err(Error::new(
          ErrorKind::Timeout(Phase::Total),
          RetryClass::Unprocessed,
        ));
      }
      // Start the TLS step clock before `handshake.start()` so client keygen and ClientHello
      // construction count toward `tls_timeout`, matching the async dialer.
      let step_deadline = self
        .inner
        .tls_timeout
        .and_then(|limit| now.checked_add(limit));
      let (io, hello) = handshake.start()?;
      return stream.secure(
        io,
        hello,
        self.inner.peer_certificates,
        step_deadline,
        until,
      );
    }
    Ok(stream)
  }

  /// For HTTP/1.1 to a plain `http` origin routed through a proxy: connects to the proxy itself
  /// so requests can be sent in absolute-form (RFC 9112 §3.2.2).
  ///
  /// Returns `Ok(None)` for `https` origins and for origins not routed through a proxy. Every
  /// failure carries [`RetryClass::Unprocessed`].
  pub fn dial_forward(
    &self,
    to: &Origin,
    until: Option<Instant>,
  ) -> Result<Option<Forward>, Error> {
    if to.is_tls() {
      return Ok(None);
    }
    let Some(proxy) = self.inner.proxy.as_ref().and_then(|p| p.route(to)) else {
      return Ok(None);
    };
    let stream = self.connect_host(proxy.host(), proxy.port(), until)?;
    Ok(Some(Forward::new(stream, proxy.authorization_bytes())))
  }

  fn connect_host(
    &self,
    host: &str,
    port: u16,
    until: Option<Instant>,
  ) -> Result<NetStream, Error> {
    let mut addrs = self.resolve_host(host, port, until)?;
    addrs.retain(|addr| self.inner.family.matches(*addr));
    if addrs.is_empty() {
      return Err(Error::new(ErrorKind::Resolve, RetryClass::Unprocessed));
    }

    let tcp = self.connect_addresses(addrs, until)?;
    self.inner.tcp.apply_std(&tcp);
    let info = connect_info(&tcp);
    Ok(NetStream::plain(tcp, info))
  }

  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  fn tls(&self) -> Result<&TlsClient, Error> {
    if let Some(tls) = self.inner.tls.get() {
      return Ok(tls);
    }
    let tls = TlsClient::default_roots()?;
    Ok(self.inner.tls.get_or_init(|| tls))
  }

  fn resolve_host(
    &self,
    host: &str,
    port: u16,
    until: Option<Instant>,
  ) -> Result<Vec<SocketAddr>, Error> {
    if let Ok(ip) = host.parse::<IpAddr>() {
      return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let now = Instant::now();
    if until.is_some_and(|total| now >= total) {
      return Err(Error::new(
        ErrorKind::Timeout(Phase::Total),
        RetryClass::Unprocessed,
      ));
    }
    let step_deadline = self
      .inner
      .resolve_timeout
      .and_then(|limit| now.checked_add(limit));
    let deadline = earlier_deadline(step_deadline, until);

    let Some(permit) = self.inner.resolve_slots.acquire(deadline) else {
      fulmar_trace::debug!(phase = "resolve", "dial timed out waiting for lookup slot");
      return Err(timeout_error(Phase::Resolve, step_deadline, until));
    };

    let (tx, rx) = mpsc::sync_channel::<io::Result<Vec<SocketAddr>>>(1);
    let resolver = Arc::clone(&self.inner.resolver);
    let host_owned = host.to_owned();
    let spawned = thread::Builder::new()
      .name(String::from("fulmar-resolve"))
      .spawn(move || {
        // The permit belongs to this thread and is released only when the lookup completes.
        let _permit = permit;
        let result = resolver.resolve(&host_owned, port);
        let _ = tx.send(result);
      });
    if let Err(err) = spawned {
      fulmar_trace::debug!(error = ?err.kind(), "failed to spawn lookup thread");
      return Err(Error::new(ErrorKind::Resolve, RetryClass::Unprocessed).with_source(err));
    }

    let resolved = match deadline {
      Some(at) => loop {
        let now = Instant::now();
        let Some(remains) = at.checked_duration_since(now) else {
          fulmar_trace::debug!(phase = "resolve", "dial timed out");
          return Err(timeout_error(Phase::Resolve, step_deadline, until));
        };
        if remains.is_zero() {
          fulmar_trace::debug!(phase = "resolve", "dial timed out");
          return Err(timeout_error(Phase::Resolve, step_deadline, until));
        }
        match rx.recv_timeout(remains) {
          Ok(res) => break res,
          Err(mpsc::RecvTimeoutError::Timeout) => {
            if Instant::now() >= at {
              fulmar_trace::debug!(phase = "resolve", "dial timed out");
              return Err(timeout_error(Phase::Resolve, step_deadline, until));
            }
          }
          Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err(Error::new(ErrorKind::Resolve, RetryClass::Unprocessed));
          }
        }
      },
      None => match rx.recv() {
        Ok(res) => res,
        Err(_) => return Err(Error::new(ErrorKind::Resolve, RetryClass::Unprocessed)),
      },
    };

    resolved.map_err(|err| {
      fulmar_trace::debug!(error = ?err.kind(), "name lookup failed");
      Error::new(ErrorKind::Resolve, RetryClass::Unprocessed).with_source(err)
    })
  }

  fn connect_addresses(
    &self,
    addrs: Vec<SocketAddr>,
    until: Option<Instant>,
  ) -> Result<TcpStream, Error> {
    let ordered = order_addresses(addrs);
    if ordered.is_empty() {
      return Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
    }

    let started = Instant::now();
    if until.is_some_and(|total| started >= total) {
      return Err(Error::new(
        ErrorKind::Timeout(Phase::Total),
        RetryClass::Unprocessed,
      ));
    }
    let step_deadline = self
      .inner
      .connect_timeout
      .and_then(|limit| started.checked_add(limit));
    let deadline = earlier_deadline(step_deadline, until);

    let mut attempts: usize = 0;
    let mut first_error: Option<io::Error> = None;

    for (idx, &addr) in ordered.iter().enumerate() {
      let is_last = idx.saturating_add(1) == ordered.len();
      let attempt_timeout = match deadline {
        Some(at) => {
          let now = Instant::now();
          let Some(remains) = at.checked_duration_since(now) else {
            fulmar_trace::debug!(phase = "connect", attempts, "dial timed out");
            return Err(timeout_error(Phase::Connect, step_deadline, until));
          };
          if remains.is_zero() {
            fulmar_trace::debug!(phase = "connect", attempts, "dial timed out");
            return Err(timeout_error(Phase::Connect, step_deadline, until));
          }
          if is_last {
            Some(remains)
          } else {
            Some(remains.min(PER_ADDRESS_LIMIT))
          }
        }
        None => (!is_last).then_some(PER_ADDRESS_LIMIT),
      };

      attempts = attempts.saturating_add(1);
      fulmar_trace::debug!(
        attempt = attempts,
        family = family_label(addr),
        "starting blocking connect attempt"
      );

      match self.inner.opener.open(addr, attempt_timeout) {
        Ok(tcp) => return Ok(tcp),
        Err(err) => {
          fulmar_trace::debug!(
            attempt = attempts,
            family = family_label(addr),
            error = ?err.kind(),
            "blocking connect attempt failed"
          );
          let err_kind = err.kind();
          if first_error.is_none() {
            first_error = Some(err);
          }
          if deadline.is_some_and(|at| Instant::now() >= at)
            || (is_last && err_kind == io::ErrorKind::TimedOut && deadline.is_some())
          {
            fulmar_trace::debug!(phase = "connect", attempts, "dial timed out");
            return Err(timeout_error(Phase::Connect, step_deadline, until));
          }
        }
      }
    }

    Err(
      Error::new(ErrorKind::Connect, RetryClass::Unprocessed).with_source(ConnectFailed {
        attempts,
        first: first_error,
      }),
    )
  }
}

/// Orders up to [`MAX_ADDRESSES`] unique candidate addresses using [`Eyeballs`] (RFC 8305 §4).
fn order_addresses(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
  let mut ordered = Vec::with_capacity(MAX_ADDRESSES);
  let mut clock = Instant::now();
  let mut eyeballs = Eyeballs::new(addrs, Duration::from_millis(10), clock);
  loop {
    match eyeballs.poll(clock) {
      Next::Start(addr) => {
        ordered.push(addr);
        if ordered.len() == MAX_ADDRESSES {
          break;
        }
      }
      Next::Wait(Some(when)) => clock = when,
      Next::Wait(None) | Next::Failed => break,
    }
  }
  ordered
}

fn connect_info(tcp: &TcpStream) -> ConnectInfo {
  ConnectInfo::new(tcp.peer_addr().ok()).with_local(tcp.local_addr().ok())
}

fn tunnel_connect(
  stream: &mut NetStream,
  to: &Origin,
  authorization: Option<&[u8]>,
  proxy_timeout: Option<Duration>,
  until: Option<Instant>,
) -> Result<(), Error> {
  let now = Instant::now();
  if until.is_some_and(|total| now >= total) {
    return Err(Error::new(
      ErrorKind::Timeout(Phase::Total),
      RetryClass::Unprocessed,
    ));
  }
  let step_deadline = proxy_timeout.and_then(|limit| now.checked_add(limit));
  let deadline = earlier_deadline(step_deadline, until);

  let mut request = Vec::new();
  let mut connect = Connect::request(to, authorization, &mut request)?;
  let mut written = 0usize;

  while written < request.len() {
    let rest = request.get(written..).unwrap_or_default();
    match stream.write(&[IoSlice::new(rest)], deadline) {
      Ok(None) => {
        if deadline.is_some_and(|at| Instant::now() >= at) {
          fulmar_trace::debug!(phase = "proxy", "dial timed out");
          return Err(timeout_error(Phase::Proxy, step_deadline, until));
        }
      }
      Ok(Some(0)) => {
        return Err(Error::new(ErrorKind::Closed, RetryClass::Unprocessed));
      }
      Ok(Some(n)) => {
        written = written.saturating_add(n);
      }
      Err(err) => return Err(unprocessed(err)),
    }
  }

  loop {
    match stream.flush(deadline) {
      Ok(Some(())) => break,
      Ok(None) => {
        if deadline.is_some_and(|at| Instant::now() >= at) {
          fulmar_trace::debug!(phase = "proxy", "dial timed out");
          return Err(timeout_error(Phase::Proxy, step_deadline, until));
        }
      }
      Err(err) => return Err(unprocessed(err)),
    }
  }

  loop {
    match connect.answer(stream.filled()) {
      Ok(Reply::Open(consumed)) => {
        stream.consume(consumed);
        stream.settle();
        return Ok(());
      }
      Ok(Reply::Interim(consumed)) => {
        stream.consume(consumed);
      }
      Ok(Reply::Need) => match stream.fill(usize::MAX, deadline) {
        Ok(None) => {
          if deadline.is_some_and(|at| Instant::now() >= at) {
            stream.settle();
            fulmar_trace::debug!(phase = "proxy", "dial timed out");
            return Err(timeout_error(Phase::Proxy, step_deadline, until));
          }
        }
        Ok(Some(0)) => {
          stream.settle();
          return Err(connect.eof());
        }
        Ok(Some(_)) => {}
        Err(err) => {
          stream.settle();
          return Err(unprocessed(err));
        }
      },
      Err(err) => {
        stream.settle();
        return Err(err);
      }
    }
  }
}

/// A blocking connection that ends at an HTTP forward proxy for plain `http` origins.
///
/// Every request sent over its stream goes out in absolute-form (RFC 9112 §3.2.2) with the
/// optional authorization value as `proxy-authorization`. `Debug` never prints credentials.
pub struct Forward {
  stream: NetStream,
  authorization: Option<Bytes>,
}

impl Forward {
  pub(crate) const fn new(stream: NetStream, authorization: Option<Bytes>) -> Self {
    Self {
      stream,
      authorization,
    }
  }

  /// Unwraps the proxy stream and its optional `Proxy-Authorization` field value.
  pub fn into_parts(self) -> (NetStream, Option<Bytes>) {
    (self.stream, self.authorization)
  }
}

impl fmt::Debug for Forward {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Forward")
      .field("stream", &self.stream)
      .field("has_authorization", &self.authorization.is_some())
      .finish()
  }
}
