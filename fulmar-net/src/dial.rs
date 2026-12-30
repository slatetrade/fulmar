//! Client dialling and server socket acceptance.

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use crate::tls::{ClientHandshake, TlsClient, TlsServer, protocols, within};
use crate::{
  eyeballs::{Eyeballs, Next},
  options::{AcceptorOptions, DialOptions, DialParts, Family, TcpOptions},
  proxy::{
    Forward, ProxyOptions,
    connect::{Connect, Reply},
  },
  resolve::{Resolve, SystemResolver},
  stream::NetStream,
  timer::LazyTimer,
};
use agnostic_lite::RuntimeLite;
use agnostic_net::Net;
use fulmar_proto::{
  ConnectInfo, Error, ErrorKind, OptionsError, Origin, Phase, RetryClass, Version,
};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use std::sync::OnceLock;
use std::{
  fmt,
  future::{Future, poll_fn},
  io::{self, IoSlice},
  marker::PhantomData,
  net::{IpAddr, SocketAddr},
  pin::{Pin, pin},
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
pub(crate) struct ConnectFailed {
  pub(crate) attempts: usize,
  pub(crate) first: Option<io::Error>,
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
  proxy: Option<ProxyOptions>,
  family: Family,
  attempt_delay: Duration,
  resolve_timeout: Option<Duration>,
  connect_timeout: Option<Duration>,
  proxy_timeout: Option<Duration>,
  /// Empty until the first `https` origin is dialled, if the options had none.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls: OnceLock<TlsClient>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls_timeout: Option<Duration>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  peer_certificates: bool,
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
    let mut f = f.debug_struct("Dialer");
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    f.field("tls_timeout", &self.inner.tls_timeout)
      .field("peer_certificates", &self.inner.peer_certificates);
    f.field("tcp", &self.inner.tcp)
      .field("has_proxy", &self.inner.proxy.is_some())
      .field("family", &self.inner.family)
      .field("attempt_delay", &self.inner.attempt_delay)
      .field("resolve_timeout", &self.inner.resolve_timeout)
      .field("connect_timeout", &self.inner.connect_timeout)
      .field("proxy_timeout", &self.inner.proxy_timeout)
      .finish()
  }
}

impl<N: Net> Dialer<N> {
  /// Creates a dialer with the validated `options`.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `attempt_delay` is below 10 ms, if the `resolve`, `connect`,
  /// `proxy`, or `tls` timeout is zero, or if `keepalive` has a zero duration or count.
  pub fn new(options: DialOptions) -> Result<Self, OptionsError> {
    Self::with_opener(options, Arc::new(TcpOpen::<N>(PhantomData)))
  }

  fn with_opener(
    options: DialOptions,
    opener: Arc<dyn Open<N::TcpStream>>,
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
      resolver,
      proxy,
      family,
      attempt_delay,
      timeouts,
    } = options.into_parts();
    let resolver = resolver.unwrap_or_else(|| Arc::new(SystemResolver::<N>::new()));
    Ok(Self {
      inner: Arc::new(DialerInner {
        tcp,
        resolver,
        opener,
        proxy,
        family,
        attempt_delay,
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

  /// Connects to `to` and returns a configured [`NetStream`], with TLS for an `https` origin.
  ///
  /// When a proxy stands before `to`, dials the proxy and opens a `CONNECT` tunnel (for plain
  /// `http` origins too, so any protocol can run over it). [`ConnectInfo::peer`] reports the
  /// proxy's address in that case.
  ///
  /// `offer` is what the server may choose from by ALPN, the best one first, and has no effect
  /// without TLS. The version that was agreed on is in the stream's [`info`](NetStream::info).
  ///
  /// Nothing is resolved for an `https` origin that is refused with [`ErrorKind::InvalidMessage`]:
  /// if no certificate can be for its host, if `offer` has a version that does not run over TLS and
  /// TCP, or if this crate was built without the features `tls-aws-lc-rs` and `tls-ring`.
  ///
  /// Every failure returned by `dial` has retry class [`RetryClass::Unprocessed`].
  pub async fn dial(
    &self,
    to: &Origin,
    offer: &[Version],
  ) -> Result<NetStream<N::TcpStream>, Error> {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if to.is_tls() {
      let offer = protocols(offer)
        .ok_or_else(|| Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed))?;
      return self.dial_names(to, offer.as_slice()).await;
    }
    #[cfg(not(any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    let _ = offer;
    self.dial_names(to, &[]).await
  }

  /// Connects to `to` and returns a configured [`NetStream`], offering raw ALPN protocol `names`
  /// (best one first) for an `https` origin.
  ///
  /// For a plain `http` origin `names` has no effect, just as `offer` in [`dial`](Self::dial).
  /// Each name must be 1 to 255 octets long and the deduplicated list must fit within
  /// `fulmar_tls::MAX_ALPN_BYTES` encoded octets; repeated names are sent once. The agreed
  /// protocol is reported by [`TlsInfo::protocol`](fulmar_proto::TlsInfo::protocol), while
  /// [`ConnectInfo::version`] is `Some` for `http/1.1` and `h2` alone.
  ///
  /// Nothing is resolved for an `https` origin that is refused with [`ErrorKind::InvalidMessage`]:
  /// if no certificate can be for its host, if `names` is invalid, or if this crate was built
  /// without the features `tls-aws-lc-rs` and `tls-ring`.
  ///
  /// Every failure returned by `dial_names` has retry class [`RetryClass::Unprocessed`].
  pub async fn dial_names(
    &self,
    to: &Origin,
    names: &[&[u8]],
  ) -> Result<NetStream<N::TcpStream>, Error> {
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
      let mut stream = self.connect_host(proxy.host(), proxy.port()).await?;
      let tunnel = tunnel_connect(&mut stream, to, proxy.authorization());
      within_proxy::<N::Runtime, _>(self.inner.proxy_timeout, tunnel).await?;
      // A TLS server never speaks first; plaintext bytes buffered behind the 2xx head must not
      // pass as TLS input. For plain `http` origins they belong to the tunnel and stay in place.
      if to.is_tls() && !stream.filled().is_empty() {
        return Err(Error::new(ErrorKind::Protocol, RetryClass::Unprocessed));
      }
      stream
    } else {
      self.connect_host(to.host(), to.port()).await?
    };

    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(handshake) = handshake {
      let secured = handshake.run(stream, self.inner.peer_certificates);
      return within::<N::Runtime, _>(self.inner.tls_timeout, secured).await;
    }
    Ok(stream)
  }

  /// For HTTP/1.1 to a plain `http` origin routed through a proxy: connects to the proxy itself
  /// so requests can be sent in absolute-form (RFC 9112 §3.2.2).
  ///
  /// Returns `Ok(None)` for `https` origins and for origins not routed through a proxy; callers
  /// use [`dial`](Self::dial) in those cases.
  ///
  /// Every failure returned by `dial_forward` has retry class [`RetryClass::Unprocessed`].
  pub async fn dial_forward(&self, to: &Origin) -> Result<Option<Forward<N>>, Error> {
    if to.is_tls() {
      return Ok(None);
    }
    let Some(proxy) = self.inner.proxy.as_ref().and_then(|p| p.route(to)) else {
      return Ok(None);
    };
    let stream = self.connect_host(proxy.host(), proxy.port()).await?;
    Ok(Some(Forward::new(stream, proxy.authorization_bytes())))
  }

  /// Whether a proxy stands before `to`. HTTP/3 is not tried when this returns `true`.
  pub fn is_proxied(&self, to: &Origin) -> bool {
    self
      .inner
      .proxy
      .as_ref()
      .is_some_and(|proxy| proxy.route(to).is_some())
  }

  async fn connect_host(&self, host: &str, port: u16) -> Result<NetStream<N::TcpStream>, Error> {
    let mut addrs = self.resolve_host(host, port).await?;
    addrs.retain(|addr| self.inner.family.matches(*addr));
    if addrs.is_empty() {
      return Err(Error::new(ErrorKind::Resolve, RetryClass::Unprocessed));
    }

    let tcp = self.connect_addresses(addrs).await?;
    self.inner.tcp.apply(&tcp);
    let info = connect_info(&tcp);
    Ok(NetStream::plain(tcp, info))
  }

  /// What `https` origins are dialled with.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  fn tls(&self) -> Result<&TlsClient, Error> {
    if let Some(tls) = self.inner.tls.get() {
      return Ok(tls);
    }
    let tls = TlsClient::default_roots()?;
    Ok(self.inner.tls.get_or_init(|| tls))
  }

  async fn resolve_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, Error> {
    if let Ok(ip) = host.parse::<IpAddr>() {
      return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let mut resolve_fut = self.inner.resolver.resolve(host, port);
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

pub(crate) fn earlier_deadline(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
  match (a, b) {
    (Some(a), Some(b)) => Some(a.min(b)),
    (Some(a), None) => Some(a),
    (None, Some(b)) => Some(b),
    (None, None) => None,
  }
}

pub(crate) const fn family_label(addr: SocketAddr) -> &'static str {
  match addr {
    SocketAddr::V4(_) => "ipv4",
    SocketAddr::V6(_) => "ipv6",
  }
}

fn connect_info<T: agnostic_net::TcpStream>(tcp: &T) -> ConnectInfo {
  ConnectInfo::new(agnostic_net::TcpStream::peer_addr(tcp).ok())
    .with_local(agnostic_net::TcpStream::local_addr(tcp).ok())
}

async fn tunnel_connect<T: agnostic_net::TcpStream>(
  stream: &mut NetStream<T>,
  to: &Origin,
  authorization: Option<&[u8]>,
) -> Result<(), Error> {
  let mut request = Vec::new();
  let mut connect = Connect::request(to, authorization, &mut request)?;
  let mut written = 0usize;
  let mut flushed = false;

  poll_fn(|cx| {
    while written < request.len() {
      let rest = request.get(written..).unwrap_or_default();
      match stream.poll_write(cx, &[IoSlice::new(rest)]) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Ok(0)) => {
          return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unprocessed)));
        }
        Poll::Ready(Ok(n)) => {
          written = written.saturating_add(n);
        }
        Poll::Ready(Err(err)) => {
          return Poll::Ready(Err(unprocessed(err)));
        }
      }
    }

    if !flushed {
      match stream.poll_flush(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Ok(())) => flushed = true,
        Poll::Ready(Err(err)) => {
          return Poll::Ready(Err(unprocessed(err)));
        }
      }
    }

    loop {
      match connect.answer(stream.filled()) {
        Ok(Reply::Open(consumed)) => {
          stream.consume(consumed);
          stream.settle();
          return Poll::Ready(Ok(()));
        }
        Ok(Reply::Interim(consumed)) => {
          stream.consume(consumed);
        }
        Ok(Reply::Need) => match stream.poll_fill(cx, usize::MAX) {
          Poll::Pending => {
            stream.settle();
            return Poll::Pending;
          }
          Poll::Ready(Ok(0)) => {
            stream.settle();
            return Poll::Ready(Err(connect.eof()));
          }
          Poll::Ready(Ok(_)) => {}
          Poll::Ready(Err(err)) => {
            stream.settle();
            return Poll::Ready(Err(unprocessed(err)));
          }
        },
        Err(err) => {
          stream.settle();
          return Poll::Ready(Err(err));
        }
      }
    }
  })
  .await
}

async fn within_proxy<R: RuntimeLite, T>(
  limit: Option<Duration>,
  future: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
  let deadline = limit.and_then(|limit| LazyTimer::<R>::now().checked_add(limit));
  let mut timer = LazyTimer::<R>::new();
  let mut future = pin!(future);
  poll_fn(|cx| {
    if let Poll::Ready(done) = future.as_mut().poll(cx) {
      return Poll::Ready(done);
    }
    if timer.poll(cx, LazyTimer::<R>::now(), deadline).is_ready() {
      fulmar_trace::debug!(phase = "proxy", "dial timed out");
      return Poll::Ready(Err(Error::new(
        ErrorKind::Timeout(Phase::Proxy),
        RetryClass::Unprocessed,
      )));
    }
    Poll::Pending
  })
  .await
}

pub(crate) fn unprocessed(err: Error) -> Error {
  if err.retry_class() == RetryClass::Unprocessed {
    return err;
  }
  Error::new(err.kind(), RetryClass::Unprocessed).with_source(err)
}

struct AcceptorInner {
  tcp: TcpOptions,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls: Option<TlsServer>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls_timeout: Option<Duration>,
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
    let mut f = f.debug_struct("Acceptor");
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    f.field("has_tls", &self.inner.tls.is_some())
      .field("tls_timeout", &self.inner.tls_timeout);
    f.field("tcp", &self.inner.tcp).finish()
  }
}

impl<N: Net> Acceptor<N> {
  /// Creates an acceptor with the validated `options`.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `keepalive` has a zero duration or count, or if `tls_timeout` is
  /// zero.
  pub fn new(options: AcceptorOptions) -> Result<Self, OptionsError> {
    options.tcp().validate()?;
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if options.tls_timeout().is_some_and(|limit| limit.is_zero()) {
      return Err(OptionsError::new("tls_timeout"));
    }
    Ok(Self {
      inner: Arc::new(AcceptorInner {
        tcp: *options.tcp(),
        #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
        tls: options.tls().cloned(),
        #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
        tls_timeout: options.tls_timeout(),
      }),
      _net: PhantomData,
    })
  }

  /// Applies TCP options to `tcp` and wraps it in a [`NetStream`]. If the options have TLS, it is
  /// ready when the handshake is over and all that it had to say is out, session tickets included.
  ///
  /// It limits the time of a handshake and not their number: whoever accepts connections counts them,
  /// and those in a handshake count too.
  ///
  /// # Errors
  ///
  /// [`ErrorKind::Tls`] if the handshake fails, and [`ErrorKind::Timeout`] if it takes too long.
  pub async fn accept(&self, tcp: N::TcpStream) -> Result<NetStream<N::TcpStream>, Error> {
    self.inner.tcp.apply(&tcp);
    let info = connect_info(&tcp);
    let stream = NetStream::plain(tcp, info);
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(tls) = &self.inner.tls {
      return within::<N::Runtime, _>(self.inner.tls_timeout, tls.accept(stream)).await;
    }
    Ok(stream)
  }
}

#[cfg(test)]
mod tests;
