//! HTTP/3 [`Protocol`] for [`fulmar_net::ClientPool`], plus [`Never`] and [`Dialing`].

use crate::{
  ClientOptions,
  driver::{
    client::{ClientConnection, Connecting},
    udp::{Udp, sealed::Udp as SealedUdp},
  },
  engine::ClientConfig,
};
#[cfg(not(fulmar_loom))]
use crate::{
  driver::owner::{Command, Hub},
  engine::Client,
};
use agnostic_lite::RuntimeLite;
use core::{
  fmt,
  future::Future,
  mem,
  pin::Pin,
  task::{Context, Poll},
  time::Duration,
};
use fulmar_net::{
  DialOptions, Dialer, Established, Exclusive, Eyeballs, Family, LazyTimer, Next, Protocol,
  Resolve, SystemResolver, TlsClient,
};
#[cfg(not(fulmar_loom))]
use fulmar_proto::mux::Threads;
use fulmar_proto::{Error, ErrorKind, OptionsError, Origin, Phase, RetryClass, Version};
use fulmar_tls::rustls::pki_types::ServerName;
#[cfg(not(fulmar_loom))]
use std::sync::{Mutex, PoisonError, Weak};
use std::{
  io,
  net::{IpAddr, SocketAddr},
  sync::Arc,
  time::Instant,
};

#[cfg(test)]
type SocketFactory<U> =
  Arc<dyn Fn(SocketAddr) -> io::Result<<U as SealedUdp>::Socket> + Send + Sync>;

/// A type without values: HTTP/3 has no exclusive connections.
pub enum Never {}

impl Exclusive for Never {
  fn poll_spoiled(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
    match *self {}
  }
}

impl fmt::Debug for Never {
  fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match *self {}
  }
}

struct H3Inner<U: Udp> {
  dialer: Dialer<U::Net>,
  resolver: Arc<dyn Resolve>,
  family: Family,
  attempt_delay: Duration,
  resolve_timeout: Option<Duration>,
  connect_timeout: Option<Duration>,
  peer_certificates: bool,
  config: Arc<ClientConfig>,
  #[cfg(not(fulmar_loom))]
  hubs: Mutex<Vec<Weak<Hub<Client, Threads>>>>,
  #[cfg(test)]
  socket_factory: Option<SocketFactory<U>>,
}

/// HTTP/3 for [`fulmar_net::ClientPool`].
///
/// It dials HTTP/3 and nothing else. An `http` origin is refused, and so is one that a proxy
/// stands before: no packet goes past a proxy.
pub struct H3<U: Udp> {
  inner: Arc<H3Inner<U>>,
}

impl<U: Udp> Clone for H3<U> {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
    }
  }
}

impl<U: Udp> fmt::Debug for H3<U> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("H3")
      .field("dialer", &self.inner.dialer)
      .field("config", &self.inner.config)
      .finish_non_exhaustive()
  }
}

impl<U: Udp> H3<U> {
  /// Creates an HTTP/3 protocol driver for [`fulmar_net::ClientPool`].
  ///
  /// `dial`: how a host is found and reached: its resolver, family, delay between two addresses,
  /// the times `resolve` and `connect`, whether the server's certificates are kept, and its TLS.
  /// TLS in `options` goes before that of `dial`; with neither it is [`TlsClient::default_roots`].
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `dial`, `options`, or default root resolution fails validation.
  pub fn new(dial: DialOptions, mut options: ClientOptions) -> Result<Self, OptionsError> {
    let dialer = Dialer::<U::Net>::new(dial.clone())?;
    let tls_cfg = match options.tls.take() {
      Some(cfg) => cfg,
      None => match dial.tls() {
        Some(tls) => Arc::clone(tls.quic_config()),
        None => {
          let default_tls =
            TlsClient::default_roots().map_err(|err| OptionsError::new("tls").with_source(err))?;
          Arc::clone(default_tls.quic_config())
        }
      },
    };
    options.tls = Some(tls_cfg);
    let config = ClientConfig::new(options)?;
    let resolver: Arc<dyn Resolve> = dial
      .resolver()
      .cloned()
      .unwrap_or_else(|| Arc::new(SystemResolver::<U::Net>::new()));
    Ok(Self {
      inner: Arc::new(H3Inner {
        dialer,
        resolver,
        family: dial.family(),
        attempt_delay: dial.attempt_delay(),
        resolve_timeout: dial.timeouts().resolve(),
        connect_timeout: dial.timeouts().connect(),
        peer_certificates: dial.peer_certificates(),
        config,
        #[cfg(not(fulmar_loom))]
        hubs: Mutex::new(Vec::new()),
        #[cfg(test)]
        socket_factory: None,
      }),
    })
  }

  /// A dial that its caller polls, inside of the runtime: the driver of the connection that wins
  /// is spawned there.
  pub fn dial(&self, to: &Origin) -> Dialing<U> {
    Dialing {
      state: DialingState::Init {
        inner: Arc::clone(&self.inner),
        to: to.clone(),
      },
      heard: false,
    }
  }

  /// The same as [`ClientConnection::network_changed`] for every connection that was dialled here.
  pub fn network_changed(&self) {
    #[cfg(not(fulmar_loom))]
    {
      let live: Vec<Arc<Hub<Client, Threads>>> = {
        let mut guard = self
          .inner
          .hubs
          .lock()
          .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|w| w.strong_count() > 0);
        guard.iter().filter_map(Weak::upgrade).collect()
      };
      for hub in live {
        let _ = hub.inbox.push(Command::NetworkChanged, None);
      }
    }
  }

  #[cfg(test)]
  pub(crate) fn test_hubs_len(&self) -> usize {
    #[cfg(not(fulmar_loom))]
    {
      self
        .inner
        .hubs
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .len()
    }
    #[cfg(fulmar_loom)]
    {
      0
    }
  }

  #[cfg(test)]
  pub(crate) fn with_socket_factory(
    self,
    factory: impl Fn(SocketAddr) -> io::Result<<U as SealedUdp>::Socket> + Send + Sync + 'static,
  ) -> Self {
    let inner = H3Inner {
      dialer: self.inner.dialer.clone(),
      resolver: Arc::clone(&self.inner.resolver),
      family: self.inner.family,
      attempt_delay: self.inner.attempt_delay,
      resolve_timeout: self.inner.resolve_timeout,
      connect_timeout: self.inner.connect_timeout,
      peer_certificates: self.inner.peer_certificates,
      config: Arc::clone(&self.inner.config),
      #[cfg(not(fulmar_loom))]
      hubs: Mutex::new(Vec::new()),
      socket_factory: Some(Arc::new(factory)),
    };
    Self {
      inner: Arc::new(inner),
    }
  }
}

impl<U: Udp> Protocol for H3<U> {
  type Exclusive = Never;
  type Shared = ClientConnection;

  fn connect(
    &self,
    to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    if at_most < Version::H3 {
      return Box::pin(std::future::ready(Err(Error::new(
        ErrorKind::OtherVersion,
        RetryClass::Unprocessed,
      ))));
    }
    let dialing = self.dial(to);
    Box::pin(async move { Ok(Established::Shared(dialing.await?)) })
  }
}

type ResolveFuture = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;

enum DialingState<U: Udp> {
  Init {
    inner: Arc<H3Inner<U>>,
    to: Origin,
  },
  Resolving {
    inner: Arc<H3Inner<U>>,
    host: String,
    fut: ResolveFuture,
    deadline: Option<Instant>,
    timer: LazyTimer<U::Runtime>,
  },
  Racing {
    inner: Arc<H3Inner<U>>,
    host: String,
    eyes: Eyeballs,
    until: Option<Instant>,
    timer: LazyTimer<U::Runtime>,
    attempts: Vec<(SocketAddr, Connecting<U>)>,
    kept_error: Option<(Error, bool)>,
  },
  Done,
}

/// An in-flight HTTP/3 dial polled by its caller. Dropped before its end, it closes what it has
/// begun.
pub struct Dialing<U: Udp> {
  state: DialingState<U>,
  heard: bool,
}

impl<U: Udp> Dialing<U> {
  /// Whether anything has come back on one of its attempts, as of its last poll. It is a hint for
  /// a race with TCP, and proves nothing.
  pub fn heard(&self) -> bool {
    self.heard
  }
}

impl<U: Udp> fmt::Debug for Dialing<U> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let stage = match &self.state {
      DialingState::Init { .. } => "init",
      DialingState::Resolving { .. } => "resolving",
      DialingState::Racing { .. } => "racing",
      DialingState::Done => "done",
    };
    f.debug_struct("Dialing")
      .field("stage", &stage)
      .field("heard", &self.heard)
      .finish_non_exhaustive()
  }
}

fn family_matches(family: Family, addr: SocketAddr) -> bool {
  match family {
    Family::Ipv4 => addr.is_ipv4(),
    Family::Ipv6 => addr.is_ipv6(),
    _ => true,
  }
}

fn filter_addresses(
  mut addrs: Vec<SocketAddr>,
  family: Family,
  local_address: Option<IpAddr>,
) -> Vec<SocketAddr> {
  addrs.retain(|addr| {
    family_matches(family, *addr)
      && local_address.is_none_or(|local| local.is_ipv4() == addr.is_ipv4())
  });
  addrs
}

fn start_racing<U: Udp>(
  inner: Arc<H3Inner<U>>,
  host: String,
  addrs: Vec<SocketAddr>,
) -> Result<DialingState<U>, Error> {
  let addrs = filter_addresses(addrs, inner.family, inner.config.local_address());
  if addrs.is_empty() {
    return Err(Error::new(ErrorKind::Resolve, RetryClass::Unprocessed));
  }
  let now = LazyTimer::<U::Runtime>::now();
  let until = inner.connect_timeout.and_then(|d| now.checked_add(d));
  let eyes = Eyeballs::new(addrs, inner.attempt_delay, now);
  Ok(DialingState::Racing {
    inner,
    host,
    eyes,
    until,
    timer: LazyTimer::new(),
    attempts: Vec::new(),
    kept_error: None,
  })
}

fn make_attempt<U: Udp>(inner: &H3Inner<U>, address: SocketAddr, host: &str) -> Connecting<U> {
  #[cfg(test)]
  if let Some(factory) = &inner.socket_factory {
    return match factory(address) {
      Ok(sock) => Connecting::with_socket_and_certs(
        address,
        host,
        Arc::clone(&inner.config),
        sock,
        inner.peer_certificates,
      ),
      Err(err) => Connecting::failing(
        Error::new(ErrorKind::Connect, RetryClass::Unprocessed).with_source(err),
      ),
    };
  }
  Connecting::for_pool(
    address,
    host,
    Arc::clone(&inner.config),
    inner.peer_certificates,
  )
}

impl<U: Udp> Future for Dialing<U> {
  type Output = Result<ClientConnection, Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    // A dial lives in the future of whoever dials. It leaves nothing behind but the driver of
    // the winner.
    let this = self.get_mut();
    loop {
      match &mut this.state {
        DialingState::Init { .. } => {
          let DialingState::Init { inner, to } = mem::replace(&mut this.state, DialingState::Done)
          else {
            return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unprocessed)));
          };
          if !to.is_tls() {
            return Poll::Ready(Err(Error::new(
              ErrorKind::InvalidMessage,
              RetryClass::Unprocessed,
            )));
          }
          if inner.dialer.is_proxied(&to) {
            return Poll::Ready(Err(Error::new(
              ErrorKind::OtherVersion,
              RetryClass::Unprocessed,
            )));
          }
          if ServerName::try_from(to.host()).is_err() {
            return Poll::Ready(Err(Error::new(
              ErrorKind::InvalidMessage,
              RetryClass::Unprocessed,
            )));
          }
          if let Ok(ip) = to.host().parse::<IpAddr>() {
            match start_racing(
              inner,
              to.host().to_owned(),
              vec![SocketAddr::new(ip, to.port())],
            ) {
              Ok(next_state) => {
                this.state = next_state;
              }
              Err(err) => return Poll::Ready(Err(err)),
            }
          } else {
            let now = LazyTimer::<U::Runtime>::now();
            let fut = inner.resolver.resolve(to.host(), to.port());
            let deadline = inner.resolve_timeout.and_then(|d| now.checked_add(d));
            this.state = DialingState::Resolving {
              inner,
              host: to.host().to_owned(),
              fut,
              deadline,
              timer: LazyTimer::new(),
            };
          }
        }
        DialingState::Resolving {
          fut,
          deadline,
          timer,
          ..
        } => {
          if let Poll::Ready(res) = fut.as_mut().poll(cx) {
            let DialingState::Resolving { inner, host, .. } =
              mem::replace(&mut this.state, DialingState::Done)
            else {
              return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unprocessed)));
            };
            let addrs = match res {
              Ok(addrs) => addrs,
              Err(err) => {
                fulmar_trace::debug!(error = ?err.kind(), "http3 name lookup failed");
                return Poll::Ready(Err(
                  Error::new(ErrorKind::Resolve, RetryClass::Unprocessed).with_source(err),
                ));
              }
            };
            match start_racing(inner, host, addrs) {
              Ok(next_state) => {
                this.state = next_state;
              }
              Err(err) => return Poll::Ready(Err(err)),
            }
          } else {
            let now = LazyTimer::<U::Runtime>::now();
            if timer.poll(cx, now, *deadline).is_ready() {
              this.state = DialingState::Done;
              fulmar_trace::debug!(phase = "resolve", "http3 dial timed out");
              return Poll::Ready(Err(Error::new(
                ErrorKind::Timeout(Phase::Resolve),
                RetryClass::Unprocessed,
              )));
            }
            return Poll::Pending;
          }
        }
        DialingState::Racing {
          inner,
          host,
          eyes,
          until,
          timer,
          attempts,
          kept_error,
        } => {
          let now = LazyTimer::<U::Runtime>::now();
          let mut idx = 0usize;
          while idx < attempts.len() {
            let (polled, attempt_heard) = match attempts.get_mut(idx) {
              Some((_, attempt)) => {
                let res = Pin::new(&mut *attempt).poll(cx);
                (res, attempt.heard())
              }
              None => break,
            };
            if attempt_heard {
              this.heard = true;
            }
            match polled {
              Poll::Ready(Ok((connection, driver))) => {
                #[cfg(not(fulmar_loom))]
                {
                  let mut guard = inner.hubs.lock().unwrap_or_else(PoisonError::into_inner);
                  guard.retain(|w| w.strong_count() > 0);
                  guard.push(Arc::downgrade(connection.hub()));
                }
                <U as SealedUdp>::Runtime::spawn_detach(async move {
                  match driver.await {
                    Ok(()) => {
                      fulmar_trace::debug!("pooled http3 client driver finished");
                    }
                    Err(err) => {
                      fulmar_trace::debug!(
                        kind = ?err.kind(),
                        "pooled http3 client driver ended with error"
                      );
                    }
                  }
                });
                this.state = DialingState::Done;
                return Poll::Ready(Ok(connection));
              }
              Poll::Ready(Err(error)) => {
                let (addr, _) = attempts.remove(idx);
                eyes.failed(now, addr);
                match kept_error {
                  None => *kept_error = Some((error, attempt_heard)),
                  Some((_, prev_heard)) if attempt_heard && !*prev_heard => {
                    *kept_error = Some((error, true));
                  }
                  _ => {}
                }
              }
              Poll::Pending => {
                idx = idx.saturating_add(1);
              }
            }
          }

          if until.is_some_and(|dl| now >= dl) {
            this.state = DialingState::Done;
            fulmar_trace::debug!(phase = "connect", "http3 dial timed out");
            return Poll::Ready(Err(Error::new(
              ErrorKind::Timeout(Phase::Connect),
              RetryClass::Unprocessed,
            )));
          }

          match eyes.poll(now) {
            Next::Start(address) => {
              let attempt = make_attempt(inner, address, host);
              attempts.push((address, attempt));
            }
            Next::Failed => {
              let err = kept_error.take().map_or_else(
                || Error::new(ErrorKind::Connect, RetryClass::Unprocessed),
                |(e, _)| e,
              );
              this.state = DialingState::Done;
              return Poll::Ready(Err(err));
            }
            Next::Wait(at) => {
              let earliest = match (at, *until) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
              };
              if timer.poll(cx, now, earliest).is_pending() {
                return Poll::Pending;
              }
            }
          }
        }
        DialingState::Done => {
          return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unprocessed)));
        }
      }
    }
  }
}
