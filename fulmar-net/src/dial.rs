//! Client dialling and server socket acceptance.

use crate::{
  eyeballs::{Eyeballs, Next},
  options::{AcceptorOptions, DialOptions, Family, TcpOptions},
  resolve::{Resolve, SystemResolver},
  stream::NetStream,
  timer::LazyTimer,
};
use agnostic_net::Net;
use fulmar_proto::{
  ConnectInfo, Error, ErrorKind, OptionsError, Origin, Phase, RetryClass, Version,
};
use std::{
  fmt,
  future::{Future, poll_fn},
  io,
  marker::PhantomData,
  net::{IpAddr, SocketAddr},
  pin::Pin,
  sync::Arc,
  task::Poll,
  time::{Duration, Instant},
};

/// Internal seam for opening one TCP socket to a concrete address, so tests can drive arbitrary
/// delays, hangs, and failures without a network.
trait Open<T>: Send + Sync + 'static {
  fn open(&self, to: SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;
}

/// Default socket opener backed by `N::TcpStream::connect`.
struct TcpOpen<N: Net>(PhantomData<fn() -> N>);

impl<N: Net> Open<N::TcpStream> for TcpOpen<N> {
  fn open(&self, to: SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<N::TcpStream>> + Send>> {
    Box::pin(async move { <N::TcpStream as agnostic_net::TcpStream>::connect(to).await })
  }
}

/// Source error attached to [`ErrorKind::Connect`] when every connection attempt failed.
struct ConnectFailed {
  attempts: usize,
  first: Option<io::Error>,
}

impl fmt::Debug for ConnectFailed {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ConnectFailed")
      .field("attempts", &self.attempts)
      .field("first_kind", &self.first.as_ref().map(io::Error::kind))
      .finish()
  }
}

impl fmt::Display for ConnectFailed {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if self.attempts == 1 {
      f.write_str("connect failed after 1 attempt")
    } else {
      write!(f, "connect failed after {} attempts", self.attempts)
    }
  }
}

impl std::error::Error for ConnectFailed {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    self
      .first
      .as_ref()
      .map(|err| err as &(dyn std::error::Error + 'static))
  }
}

struct DialerInner<N: Net> {
  tcp: TcpOptions,
  resolver: Arc<dyn Resolve>,
  opener: Arc<dyn Open<N::TcpStream>>,
  family: Family,
  attempt_delay: Duration,
  resolve_timeout: Option<Duration>,
  connect_timeout: Option<Duration>,
}

/// Turns an [`Origin`] into a [`NetStream`] via name lookup, Happy Eyeballs, and TCP options.
pub struct Dialer<N: Net> {
  inner: Arc<DialerInner<N>>,
}

impl<N: Net> Clone for Dialer<N> {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
    }
  }
}

impl<N: Net> fmt::Debug for Dialer<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Dialer")
      .field("tcp", &self.inner.tcp)
      .field("family", &self.inner.family)
      .field("attempt_delay", &self.inner.attempt_delay)
      .field("resolve_timeout", &self.inner.resolve_timeout)
      .field("connect_timeout", &self.inner.connect_timeout)
      .finish()
  }
}

impl<N: Net> Dialer<N> {
  /// Creates a dialer with the validated `options`.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `attempt_delay` is below 10 ms, if `resolve` or `connect` timeout
  /// is zero, or if `keepalive` has a zero duration or count.
  pub fn new(options: DialOptions) -> Result<Self, OptionsError> {
    Self::with_opener(options, Arc::new(TcpOpen::<N>(PhantomData)))
  }

  fn with_opener(
    options: DialOptions,
    opener: Arc<dyn Open<N::TcpStream>>,
  ) -> Result<Self, OptionsError> {
    options.validate()?;
    let (tcp, resolver, family, attempt_delay, timeouts) = options.into_parts();
    let resolver = resolver.unwrap_or_else(|| Arc::new(SystemResolver::<N>::new()));
    Ok(Self {
      inner: Arc::new(DialerInner {
        tcp,
        resolver,
        opener,
        family,
        attempt_delay,
        resolve_timeout: timeouts.resolve(),
        connect_timeout: timeouts.connect(),
      }),
    })
  }

  /// Connects to `to` and returns a configured [`NetStream`].
  ///
  /// `offer` is for ALPN, and has no effect without TLS. An `https` origin is refused with
  /// [`ErrorKind::InvalidMessage`] before anything is resolved.
  ///
  /// Every failure returned by `dial` has retry class [`RetryClass::Unprocessed`].
  pub async fn dial(
    &self,
    to: &Origin,
    offer: &[Version],
  ) -> Result<NetStream<N::TcpStream>, Error> {
    let _ = offer;
    if to.is_tls() {
      return Err(Error::new(
        ErrorKind::InvalidMessage,
        RetryClass::Unprocessed,
      ));
    }

    let mut addrs = self.resolve_origin(to).await?;
    addrs.retain(|addr| self.inner.family.matches(*addr));
    if addrs.is_empty() {
      return Err(Error::new(ErrorKind::Resolve, RetryClass::Unprocessed));
    }

    let tcp = self.connect_addresses(addrs).await?;
    self.inner.tcp.apply(&tcp);
    let info = connect_info(&tcp);
    Ok(NetStream::plain(tcp, info))
  }

  async fn resolve_origin(&self, to: &Origin) -> Result<Vec<SocketAddr>, Error> {
    if let Ok(ip) = to.host().parse::<IpAddr>() {
      return Ok(vec![SocketAddr::new(ip, to.port())]);
    }

    let mut resolve_fut = self.inner.resolver.resolve(to.host(), to.port());
    let deadline = self
      .inner
      .resolve_timeout
      .and_then(|limit| LazyTimer::<N::Runtime>::now().checked_add(limit));
    let mut timer = LazyTimer::<N::Runtime>::new();

    let resolved = poll_fn(|cx| {
      if let Poll::Ready(res) = resolve_fut.as_mut().poll(cx) {
        return Poll::Ready(Ok(res));
      }
      let now = LazyTimer::<N::Runtime>::now();
      if timer.poll(cx, now, deadline).is_ready() {
        fulmar_trace::debug!(phase = "resolve", "dial timed out");
        return Poll::Ready(Err(Error::new(
          ErrorKind::Timeout(Phase::Resolve),
          RetryClass::Unprocessed,
        )));
      }
      Poll::Pending
    })
    .await?;

    resolved.map_err(|err| {
      fulmar_trace::debug!(error = ?err.kind(), "name lookup failed");
      Error::new(ErrorKind::Resolve, RetryClass::Unprocessed).with_source(err)
    })
  }

  async fn connect_addresses(&self, addrs: Vec<SocketAddr>) -> Result<N::TcpStream, Error> {
    let start_now = LazyTimer::<N::Runtime>::now();
    let connect_deadline = self
      .inner
      .connect_timeout
      .and_then(|limit| start_now.checked_add(limit));
    let mut eyeballs = Eyeballs::new(addrs, self.inner.attempt_delay, start_now);
    let mut timer = LazyTimer::<N::Runtime>::new();
    let mut attempts: Vec<Attempt<N::TcpStream>> = Vec::new();
    let mut started: usize = 0;
    let mut first_error: Option<io::Error> = None;

    poll_fn(|cx| {
      loop {
        let now = LazyTimer::<N::Runtime>::now();

        // Poll all currently running attempts; the first one to connect wins and drops the rest.
        let mut idx = 0usize;
        while idx < attempts.len() {
          let poll = match attempts.get_mut(idx) {
            Some(attempt) => attempt.fut.as_mut().poll(cx),
            None => break,
          };
          match poll {
            Poll::Ready(Ok(tcp)) => return Poll::Ready(Ok(tcp)),
            Poll::Ready(Err(err)) => {
              let attempt = attempts.swap_remove(idx);
              fulmar_trace::debug!(
                attempt = attempt.number,
                family = family_label(attempt.addr),
                error = ?err.kind(),
                "connect attempt failed"
              );
              if first_error.is_none() {
                first_error = Some(err);
              }
              eyeballs.failed(now, attempt.addr);
            }
            Poll::Pending => {
              idx = idx.saturating_add(1);
            }
          }
        }

        if connect_deadline.is_some_and(|deadline| now >= deadline) {
          fulmar_trace::debug!(phase = "connect", attempts = started, "dial timed out");
          return Poll::Ready(Err(Error::new(
            ErrorKind::Timeout(Phase::Connect),
            RetryClass::Unprocessed,
          )));
        }

        let next_start = loop {
          match eyeballs.poll(now) {
            Next::Start(addr) => {
              started = started.saturating_add(1);
              fulmar_trace::debug!(
                attempt = started,
                family = family_label(addr),
                "starting connect attempt"
              );
              let mut fut = self.inner.opener.open(addr);
              match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(tcp)) => return Poll::Ready(Ok(tcp)),
                Poll::Ready(Err(err)) => {
                  fulmar_trace::debug!(
                    attempt = started,
                    family = family_label(addr),
                    error = ?err.kind(),
                    "connect attempt failed"
                  );
                  if first_error.is_none() {
                    first_error = Some(err);
                  }
                  eyeballs.failed(now, addr);
                }
                Poll::Pending => {
                  attempts.push(Attempt {
                    number: started,
                    addr,
                    fut,
                  });
                }
              }
            }
            Next::Failed => {
              return Poll::Ready(Err(
                Error::new(ErrorKind::Connect, RetryClass::Unprocessed).with_source(
                  ConnectFailed {
                    attempts: started,
                    first: first_error.take(),
                  },
                ),
              ));
            }
            Next::Wait(when) => break when,
          }
        };

        let deadline = earlier_deadline(connect_deadline, next_start);
        if timer.poll(cx, now, deadline).is_pending() {
          return Poll::Pending;
        }
      }
    })
    .await
  }
}

struct Attempt<T> {
  number: usize,
  addr: SocketAddr,
  fut: Pin<Box<dyn Future<Output = io::Result<T>> + Send>>,
}

fn earlier_deadline(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
  match (a, b) {
    (Some(a), Some(b)) => Some(a.min(b)),
    (Some(a), None) => Some(a),
    (None, Some(b)) => Some(b),
    (None, None) => None,
  }
}

const fn family_label(addr: SocketAddr) -> &'static str {
  match addr {
    SocketAddr::V4(_) => "ipv4",
    SocketAddr::V6(_) => "ipv6",
  }
}

fn connect_info<T: agnostic_net::TcpStream>(tcp: &T) -> ConnectInfo {
  ConnectInfo::new(agnostic_net::TcpStream::peer_addr(tcp).ok())
    .with_local(agnostic_net::TcpStream::local_addr(tcp).ok())
}

struct AcceptorInner {
  tcp: TcpOptions,
}

/// The server's side: turns an accepted TCP socket into a configured [`NetStream`].
pub struct Acceptor<N: Net> {
  inner: Arc<AcceptorInner>,
  _net: PhantomData<fn() -> N>,
}

impl<N: Net> Clone for Acceptor<N> {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
      _net: PhantomData,
    }
  }
}

impl<N: Net> fmt::Debug for Acceptor<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Acceptor")
      .field("tcp", &self.inner.tcp)
      .finish()
  }
}

impl<N: Net> Acceptor<N> {
  /// Creates an acceptor with the validated `options`.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `keepalive` has a zero duration or count.
  pub fn new(options: AcceptorOptions) -> Result<Self, OptionsError> {
    options.tcp().validate()?;
    Ok(Self {
      inner: Arc::new(AcceptorInner {
        tcp: *options.tcp(),
      }),
      _net: PhantomData,
    })
  }

  /// Applies TCP options to `tcp` and wraps it in a [`NetStream`].
  pub async fn accept(&self, tcp: N::TcpStream) -> Result<NetStream<N::TcpStream>, Error> {
    self.inner.tcp.apply(&tcp);
    let info = connect_info(&tcp);
    Ok(NetStream::plain(tcp, info))
  }
}

#[cfg(test)]
mod tests;
