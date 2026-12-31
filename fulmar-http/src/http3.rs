//! What a client has for HTTP/3: the origins that speak it, its dials, and what becomes of one that
//! is ready behind TCP.

use crate::{
  known::{Known, Target},
  race::{QuicDial, counts},
};
use agnostic_lite::RuntimeLite;
use agnostic_net::Net;
use fulmar_h3::{ClientConnection, ClientOptions, Dialing, H3, Udp};
use fulmar_net::{DialOptions, LazyTimer};
use fulmar_proto::{Error, ErrorKind, OptionsError, Origin, Phase, RetryClass, pool::Shared as _};
use std::{
  any::TypeId,
  collections::HashMap,
  future::{Future, poll_fn},
  pin::Pin,
  sync::{
    Arc, Mutex, MutexGuard, OnceLock, PoisonError,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll, ready},
  time::{Duration, Instant},
};

/// How long a dial goes on behind TCP if the client has no limit for a connection.
const LATE: Duration = Duration::from_secs(10);

/// A dial over HTTP/3 that has an entry in [`Attempts`].
type Attempted = Pin<Box<dyn QuicDial<ClientConnection>>>;

/// Gives a connection to the pool for which nobody has asked.
type Offer = Box<dyn Fn(&Origin, ClientConnection, Arc<Found>) + Send + Sync>;

/// Per-connection HTTP/3 provenance kept beside `SharedClient::H3`.
pub(crate) struct Found {
  pub(crate) alt_used: Option<Box<str>>,
  answered: AtomicBool,
  pub(crate) network: u32,
}

impl Found {
  pub(crate) fn new(to: &Origin, target: Target) -> Arc<Self> {
    let alt_used = target.is_alternative.then(|| {
      let host = to.host();
      let (o, c) = if host.contains(':') {
        ("[", "]")
      } else {
        ("", "")
      };
      if target.port == 443 {
        format!("{o}{host}{c}").into_boxed_str()
      } else {
        format!("{o}{host}{c}:{}", target.port).into_boxed_str()
      }
    });
    Arc::new(Self {
      alt_used,
      answered: AtomicBool::new(false),
      network: target.network,
    })
  }

  pub(crate) fn is_answered(&self) -> bool {
    self.answered.load(Ordering::Acquire)
  }

  pub(crate) fn mark_answered(&self) -> bool {
    !self.answered.swap(true, Ordering::AcqRel)
  }
}

/// Exchange guard held from [`Wire::begin`](crate::wire::Wire::begin) until
/// [`Wire::end`](crate::wire::Wire::end) (or request drop).
pub(crate) struct Beside {
  pub(crate) connection: ClientConnection,
  pub(crate) found: Arc<Found>,
  pub(crate) origin: Origin,
  pub(crate) known: Arc<Known>,
  pub(crate) now: fn() -> Instant,
  pub(crate) armed: bool,
}

impl Beside {
  pub(crate) fn may_retry_421(&self) -> bool {
    !self.found.is_answered() && self.found.alt_used.is_some()
  }
}

impl Drop for Beside {
  fn drop(&mut self) {
    if self.armed && !self.found.is_answered() && !self.connection.is_open() {
      self
        .known
        .failed(&self.origin, (self.now)(), self.found.network);
    }
  }
}

/// What a client has for HTTP/3.
///
/// `Http` has none if neither `with_http3` nor `with_http3_at` is set: then nothing here runs, and
/// no UDP socket is made.
pub(crate) struct Http3 {
  dialer: Arc<dyn QuicDialer>,
  pub(crate) known: Arc<Known>,
  attempts: Attempts,
  pub(crate) discover: bool,
  /// How long a dial goes on behind TCP.
  late: Duration,
  /// Where a late connection goes. Set once, when the pool is there.
  offer: OnceLock<Offer>,
}

impl Http3 {
  /// For a client on the network `N`. `None` if neither `discover` nor `origins` is enabled.
  ///
  /// # Errors
  ///
  /// The option `http3_at` if one of the origins is not https, `http3` or `http3_at` if there is
  /// no HTTP/3 on `N`, and whatever [`H3::new`] refuses.
  pub(crate) fn new<N: Net>(
    discover: bool,
    origins: Vec<Origin>,
    dial: &DialOptions,
    options: ClientOptions,
  ) -> Result<Option<Arc<Self>>, OptionsError> {
    if !discover && origins.is_empty() {
      return Ok(None);
    }
    if !origins.iter().all(Origin::is_tls) {
      return Err(OptionsError::new("http3_at"));
    }
    let option = if origins.is_empty() {
      "http3"
    } else {
      "http3_at"
    };
    let dialer = dialer::<N>(dial, options)?.ok_or(OptionsError::new(option))?;
    Ok(Some(Arc::new(Self {
      dialer,
      known: Arc::new(Known::new(origins)),
      attempts: Attempts::default(),
      discover,
      late: dial.timeouts().connect().unwrap_or(LATE),
      offer: OnceLock::new(),
    })))
  }

  /// Over any dialer. `connect` is the client's limit for a connection.
  #[cfg(test)]
  pub(crate) fn over(
    dialer: Arc<dyn QuicDialer>,
    origins: Vec<Origin>,
    connect: Option<Duration>,
  ) -> Self {
    Self {
      dialer,
      known: Arc::new(Known::new(origins)),
      attempts: Attempts::default(),
      discover: false,
      late: connect.unwrap_or(LATE),
      offer: OnceLock::new(),
    }
  }

  /// Sets where a late connection goes.
  pub(crate) fn offer_to(
    &self,
    offer: impl Fn(&Origin, ClientConnection, Arc<Found>) + Send + Sync + 'static,
  ) {
    let _ = self.offer.set(Box::new(offer));
  }

  /// Begins a dial to an https origin that no proxy stands before, and says whether HTTP/3 has a
  /// start. `None` if HTTP/3 is not to be tried there, or is being tried.
  pub(crate) fn dial<R: RuntimeLite>(
    &self,
    to: &Origin,
    beside: bool,
  ) -> Option<(Attempted, bool, Target)> {
    let now = LazyTimer::<R>::now();
    let target = self.known.lookup(to, now, beside)?;
    let (attempt, has_start) = self.attempts.begin(to)?;
    if beside {
      self.known.note_tried(to, now, target.network);
    }
    let dial = self.dialer.dial(to, target.port);
    Some((Box::pin(WithAttempt { dial, attempt }), has_start, target))
  }

  #[cfg(test)]
  pub(crate) fn has_failed<R: RuntimeLite>(&self, to: &Origin) -> bool {
    self.known.is_blocked(to, LazyTimer::<R>::now())
  }

  pub(crate) fn network_changed(&self) {
    self.known.network_changed();
    self.attempts.clear_dropped();
  }

  /// Goes on with a dial when TCP was first. It has no request, and nobody waits for it. So it has a
  /// clock of its own, or it could stay for ever.
  pub(crate) async fn late<R: RuntimeLite>(
    self: Arc<Self>,
    mut quic: Attempted,
    to: Origin,
    target: Target,
  ) {
    let until = LazyTimer::<R>::now().checked_add(self.late);
    let mut timer = LazyTimer::<R>::new();
    let end = poll_fn(|cx| {
      if let Poll::Ready(end) = quic.as_mut().poll(cx) {
        return Poll::Ready(end);
      }
      ready!(timer.poll(cx, LazyTimer::<R>::now(), until));
      Poll::Ready(Err(Error::new(
        ErrorKind::Timeout(Phase::Connect),
        RetryClass::Unprocessed,
      )))
    })
    .await;
    let now = LazyTimer::<R>::now();
    match end {
      Ok(connection)
        if self.known.is_blocked(&to, now) || self.known.network() != target.network =>
      {
        drop(connection);
      }
      Ok(connection) => {
        if let Some(offer) = self.offer.get() {
          offer(&to, connection, Found::new(&to, target));
        }
      }
      Err(error) if counts(quic.heard(), &error) => {
        self.known.failed(&to, now, target.network);
      }
      Err(_) => {}
    }
    // The attempt ends behind that, so that nobody begins another one in between.
    drop(quic);
  }
}

/// [`H3::dial_at`] for the network of a client.
pub(crate) trait QuicDialer: Send + Sync {
  fn dial(&self, to: &Origin, port: u16) -> Pin<Box<dyn QuicDial<ClientConnection>>>;
}

impl<U: Udp> QuicDialer for H3<U> {
  fn dial(&self, to: &Origin, port: u16) -> Pin<Box<dyn QuicDial<ClientConnection>>> {
    Box::pin(H3::dial_at(self, to, port))
  }
}

impl<U: Udp> QuicDial<ClientConnection> for Dialing<U> {
  fn heard(&self) -> bool {
    Dialing::heard(self)
  }
}

/// The driver on the network `N`. `None` if there is none.
#[cfg_attr(not(any(feature = "tokio", feature = "smol")), allow(unused_variables))]
fn dialer<N: Net>(
  dial: &DialOptions,
  options: ClientOptions,
) -> Result<Option<Arc<dyn QuicDialer>>, OptionsError> {
  let network = TypeId::of::<N>();
  #[cfg(feature = "tokio")]
  if network == TypeId::of::<agnostic_net::tokio::Net>() {
    let h3 = fulmar_h3::tokio::H3::new(dial.clone(), options)?;
    return Ok(Some(Arc::new(h3)));
  }
  #[cfg(feature = "smol")]
  if network == TypeId::of::<agnostic_net::smol::Net>() {
    let h3 = fulmar_h3::smol::H3::new(dial.clone(), options)?;
    return Ok(Some(Arc::new(h3)));
  }
  Ok(None)
}

/// The origins where the last attempt has not brought a connection.
#[derive(Clone, Default)]
struct Attempts(Arc<Mutex<HashMap<Origin, Unended>>>);

/// What became of an attempt that has not brought one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unended {
  UnderWay,
  /// Its caller has given up, and the pool could not go on with the dial: on another runtime of
  /// tokio than that of its task, or without a permit or a place for another dial. Or it has
  /// failed. The start of HTTP/3 belongs to the origin and not to the dial: until an attempt has
  /// brought a connection there, TCP begins at once. If each dial gave HTTP/3 a start of its own,
  /// TCP would never be ready for callers who all give up before that.
  Dropped,
}

impl Attempts {
  /// Also says whether HTTP/3 has a start. `None` if an attempt is under way.
  fn begin(&self, to: &Origin) -> Option<(Attempt, bool)> {
    let last = self.lock().insert(to.clone(), Unended::UnderWay);
    if last == Some(Unended::UnderWay) {
      return None;
    }
    let attempt = Attempt {
      attempts: self.clone(),
      to: to.clone(),
      is_ready: false,
    };
    Some((attempt, last.is_none()))
  }

  fn clear_dropped(&self) {
    self.lock().retain(|_, state| *state == Unended::UnderWay);
  }

  fn lock(&self) -> MutexGuard<'_, HashMap<Origin, Unended>> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }
}

/// An entry in [`Attempts`]. Its drop takes the origin out if the dial has brought a connection.
struct Attempt {
  attempts: Attempts,
  to: Origin,
  is_ready: bool,
}

impl Drop for Attempt {
  fn drop(&mut self) {
    let mut attempts = self.attempts.lock();
    if self.is_ready {
      attempts.remove(&self.to);
    } else if let Some(attempt) = attempts.get_mut(&self.to) {
      *attempt = Unended::Dropped;
    }
  }
}

/// A dial, and its entry, which goes with it: also if it was never polled.
struct WithAttempt {
  dial: Pin<Box<dyn QuicDial<ClientConnection>>>,
  attempt: Attempt,
}

impl Future for WithAttempt {
  type Output = Result<ClientConnection, Error>;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let end = self.dial.as_mut().poll(cx);
    self.attempt.is_ready = matches!(end, Poll::Ready(Ok(_)));
    end
  }
}

impl QuicDial<ClientConnection> for WithAttempt {
  fn heard(&self) -> bool {
    self.dial.heard()
  }
}
