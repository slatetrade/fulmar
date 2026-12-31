//! What a client has for HTTP/3: the origins that speak it, its dials, and what becomes of one that
//! is ready behind TCP.

use crate::race::{QuicDial, counts};
use agnostic_lite::RuntimeLite;
use agnostic_net::Net;
use fulmar_h3::{ClientConnection, ClientOptions, Dialing, H3, Udp};
use fulmar_net::{DialOptions, LazyTimer};
use fulmar_proto::{Error, ErrorKind, OptionsError, Origin, Phase, RetryClass};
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

/// How long an attempt takes marked requests along. Behind that there is no round trip to save: its
/// handshake is over soon, or not at all.
const EARLY: Duration = Duration::from_millis(100);

/// A dial over HTTP/3 that has an entry in [`Attempts`].
type Attempted = Pin<Box<dyn QuicDial<ClientConnection>>>;

/// Gives a connection to the pool for which nobody has asked.
type Offer = Box<dyn Fn(&Origin, ClientConnection) + Send + Sync>;

/// What a client has for HTTP/3.
///
/// `Http` has none if nobody has named an origin: then nothing here runs, and no UDP socket is made.
pub(crate) struct Http3 {
  dialer: Arc<dyn QuicDialer>,
  known: Known,
  attempts: Attempts,
  /// How long a dial goes on behind TCP.
  late: Duration,
  /// Where a late connection goes. Set once, when the pool is there.
  offer: OnceLock<Offer>,
  /// The clock of the client's runtime.
  now: fn() -> Instant,
}

impl Http3 {
  /// For a client on the network `N`. `None` if no origin is named.
  ///
  /// # Errors
  ///
  /// The option `http3_at` if one of the origins is not https, or if there is no HTTP/3 on `N`, and
  /// whatever [`H3::new`] refuses.
  pub(crate) fn new<N: Net>(
    origins: Vec<Origin>,
    dial: &DialOptions,
    options: ClientOptions,
  ) -> Result<Option<Arc<Self>>, OptionsError> {
    if origins.is_empty() {
      return Ok(None);
    }
    if !origins.iter().all(Origin::is_tls) {
      return Err(OptionsError::new("http3_at"));
    }
    let dialer = dialer::<N>(dial, options)?.ok_or(OptionsError::new("http3_at"))?;
    let connect = dial.timeouts().connect();
    let h3 = Self::over::<N::Runtime>(dialer, origins, connect);
    Ok(Some(Arc::new(h3)))
  }

  /// Over any dialer. `connect` is the client's limit for a connection.
  pub(crate) fn over<R: RuntimeLite>(
    dialer: Arc<dyn QuicDialer>,
    origins: Vec<Origin>,
    connect: Option<Duration>,
  ) -> Self {
    let known = origins.into_iter().map(|to| (to, AtomicBool::new(false)));
    Self {
      dialer,
      known: Known(known.collect()),
      attempts: Attempts::default(),
      late: connect.unwrap_or(LATE),
      offer: OnceLock::new(),
      now: LazyTimer::<R>::now,
    }
  }

  /// Sets where a late connection goes.
  pub(crate) fn offer_to(&self, offer: impl Fn(&Origin, ClientConnection) + Send + Sync + 'static) {
    let _ = self.offer.set(Box::new(offer));
  }

  /// Begins a dial to an https origin that no proxy stands before, and says whether HTTP/3 has a
  /// start. `None` if HTTP/3 is not to be tried there, or is being tried.
  pub(crate) fn dial(&self, to: &Origin) -> Option<(Attempted, bool)> {
    if !self.known.speaks(to) {
      return None;
    }
    let (attempt, has_start) = self.attempts.begin(to)?;
    let dial = self.dialer.dial(to);
    let attempted: Attempted = Box::pin(WithAttempt {
      dial,
      attempt,
      has_early: false,
      now: self.now,
    });
    Some((attempted, has_start))
  }

  /// The connection of an attempt that has just begun, for marked requests, whoever runs it.
  pub(crate) fn early(&self, to: &Origin) -> Option<ClientConnection> {
    self.attempts.early(to, (self.now)())
  }

  /// HTTP/3 has failed at this origin. It is not tried there again.
  pub(crate) fn failed(&self, to: &Origin) {
    self.known.failed(to);
  }

  /// Whether it has.
  pub(crate) fn has_failed(&self, to: &Origin) -> bool {
    self.known.has_failed(to)
  }

  /// Goes on with a dial when TCP was first. It has no request, and nobody waits for it. So it has a
  /// clock of its own, or it could stay for ever.
  pub(crate) async fn late<R: RuntimeLite>(self: Arc<Self>, mut quic: Attempted, to: Origin) {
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
    match end {
      // HTTP/3 has failed there meanwhile, on another connection. Nobody would get this one.
      Ok(connection) if self.has_failed(&to) => drop(connection),
      Ok(connection) => {
        if let Some(offer) = self.offer.get() {
          offer(&to, connection);
        }
      }
      Err(error) if counts(quic.heard(), &error) => self.failed(&to),
      Err(_) => {}
    }
    // The attempt ends behind that, so that nobody begins another one in between.
    drop(quic);
  }
}

/// [`H3::dial`] for the network of a client.
pub(crate) trait QuicDialer: Send + Sync {
  fn dial(&self, to: &Origin) -> Pin<Box<dyn QuicDial<ClientConnection>>>;
}

impl<U: Udp> QuicDialer for H3<U> {
  fn dial(&self, to: &Origin) -> Pin<Box<dyn QuicDial<ClientConnection>>> {
    Box::pin(H3::dial(self, to))
  }
}

impl<U: Udp> QuicDial<ClientConnection> for Dialing<U> {
  fn heard(&self) -> bool {
    Dialing::heard(self)
  }

  fn early(&self) -> Option<ClientConnection> {
    Dialing::early(self)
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

/// The origins that speak HTTP/3, and whether it has failed there.
struct Known(HashMap<Origin, AtomicBool>);

impl Known {
  fn speaks(&self, to: &Origin) -> bool {
    let known = self.0.get(to);
    known.is_some_and(|failed| !failed.load(Ordering::Relaxed))
  }

  fn has_failed(&self, to: &Origin) -> bool {
    let known = self.0.get(to);
    known.is_some_and(|failed| failed.load(Ordering::Relaxed))
  }

  fn failed(&self, to: &Origin) {
    if let Some(failed) = self.0.get(to) {
      failed.store(true, Ordering::Relaxed);
    }
  }
}

/// The origins where the last attempt has not brought a connection.
#[derive(Clone, Default)]
struct Attempts(Arc<Mutex<HashMap<Origin, Unended>>>);

/// What became of an attempt that has not brought one.
enum Unended {
  /// With its connection if it takes marked requests, and since when that is here.
  UnderWay(Option<(ClientConnection, Instant)>),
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
    let mut attempts = self.lock();
    let has_start = match attempts.get(to) {
      Some(Unended::UnderWay(_)) => return None,
      Some(Unended::Dropped) => false,
      None => true,
    };
    attempts.insert(to.clone(), Unended::UnderWay(None));
    let attempt = Attempt {
      attempts: self.clone(),
      to: to.clone(),
      is_ready: false,
    };
    Some((attempt, has_start))
  }

  fn early(&self, to: &Origin, now: Instant) -> Option<ClientConnection> {
    match self.lock().get(to)? {
      Unended::UnderWay(Some((connection, since)))
        if now.saturating_duration_since(*since) <= EARLY =>
      {
        Some(connection.clone())
      }
      _ => None,
    }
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

impl Attempt {
  /// Marked requests may go out over `connection` from now on.
  fn takes_early(&self, connection: ClientConnection, now: Instant) {
    let under_way = Unended::UnderWay(Some((connection, now)));
    self.attempts.lock().insert(self.to.clone(), under_way);
  }
}

impl Drop for Attempt {
  fn drop(&mut self) {
    let mut attempts = self.attempts.lock();
    let last = if self.is_ready {
      attempts.remove(&self.to)
    } else {
      attempts.insert(self.to.clone(), Unended::Dropped)
    };
    // The drop of a connection wakes its owner, which must not happen under the lock.
    drop(attempts);
    drop(last);
  }
}

/// A dial, and its entry, which goes with it: also if it was never polled.
struct WithAttempt {
  dial: Pin<Box<dyn QuicDial<ClientConnection>>>,
  attempt: Attempt,
  /// Its entry has the connection that takes marked requests.
  has_early: bool,
  now: fn() -> Instant,
}

impl Future for WithAttempt {
  type Output = Result<ClientConnection, Error>;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let end = self.dial.as_mut().poll(cx);
    self.attempt.is_ready = matches!(end, Poll::Ready(Ok(_)));
    if end.is_pending()
      && !self.has_early
      && let Some(connection) = self.dial.early()
    {
      self.attempt.takes_early(connection, (self.now)());
      self.has_early = true;
    }
    end
  }
}

impl QuicDial<ClientConnection> for WithAttempt {
  fn heard(&self) -> bool {
    self.dial.heard()
  }

  fn early(&self) -> Option<ClientConnection> {
    self.dial.early()
  }
}
