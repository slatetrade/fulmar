//! What a client has for HTTP/3: the origins that speak it, its dials, and what becomes of one that
//! is ready behind TCP.

use crate::{
  known::{Known, Target},
  race::{QuicDial, counts},
};
use agnostic_lite::RuntimeLite;
use agnostic_net::Net;
use fulmar_h3::{ClientConnection, ClientOptions, Dialing, H3, Udp};
use fulmar_net::{DialOptions, LazyTimer, Reservation};
use fulmar_proto::{Error, ErrorKind, OptionsError, Origin, Phase, RetryClass, pool::Shared as _};
use std::{
  any::TypeId,
  collections::HashSet,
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

#[cfg(test)]
type BoxedQuicDial<Q> = Pin<Box<dyn QuicDial<Q>>>;

/// Gives a connection to the pool for which nobody has asked, together with its reservation.
type Offer = Box<dyn Fn(&Origin, ClientConnection, Arc<Found>, Reservation) + Send + Sync>;

/// Reserves a connection slot from the pool before starting a background dial.
type Reserve = Box<dyn Fn() -> Option<Reservation> + Send + Sync>;

/// Per-connection HTTP/3 provenance kept beside `SharedClient::H3`.
pub(crate) struct Found {
  pub(crate) alt_used: Option<Box<str>>,
  answered: AtomicBool,
  pub(crate) port: u16,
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
      port: target.port,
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
  pub(crate) speaks: bool,
  pub(crate) armed: bool,
}

impl Beside {
  pub(crate) fn may_retry_421(&self) -> bool {
    self.speaks && !self.found.is_answered() && self.found.alt_used.is_some()
  }
}

impl Drop for Beside {
  fn drop(&mut self) {
    if self.armed && !self.found.is_answered() && !self.connection.is_open() {
      self.known.failed(
        &self.origin,
        (self.now)(),
        self.found.network,
        self.found.port,
      );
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
  /// Reserves a pool connection slot before starting a background dial. Set once with `offer`.
  reserve: OnceLock<Reserve>,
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
      reserve: OnceLock::new(),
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
      reserve: OnceLock::new(),
    }
  }

  /// Sets where a late connection goes and how background dials reserve a pool slot.
  pub(crate) fn offer_to(
    &self,
    offer: impl Fn(&Origin, ClientConnection, Arc<Found>, Reservation) + Send + Sync + 'static,
    reserve: impl Fn() -> Option<Reservation> + Send + Sync + 'static,
  ) {
    let _ = self.offer.set(Box::new(offer));
    let _ = self.reserve.set(Box::new(reserve));
  }

  /// Reserves one connection slot from the pool for a dial that runs without a waiting request.
  pub(crate) fn try_reserve(&self) -> Option<Reservation> {
    self.reserve.get()?()
  }

  /// Begins a dial to an https origin that no proxy stands before, and says whether HTTP/3 has a
  /// start. `None` if HTTP/3 is not to be tried there, is being tried, or (for a background dial
  /// beside a request) no pool reservation is free.
  pub(crate) fn dial<R: RuntimeLite>(
    &self,
    to: &Origin,
    beside: bool,
  ) -> Option<(Attempted, bool, Target, Option<Reservation>)> {
    let now = LazyTimer::<R>::now();
    let target = self.known.lookup(to, now, beside)?;
    let reservation = if beside {
      Some(self.try_reserve()?)
    } else {
      None
    };
    let attempt = self.attempts.begin(to, Arc::clone(&self.known), target)?;
    let has_start = self.known.has_start(to);
    if beside {
      self.known.note_tried(to, now, target.network);
    }
    let dial = self.dialer.dial(to, target.port);
    Some((
      Box::pin(WithAttempt {
        dial,
        attempt,
        now: LazyTimer::<R>::now,
        is_unwanted: false,
      }),
      has_start,
      target,
      reservation,
    ))
  }

  /// Wraps a generic `QuicDial<Q>` with `WithAttempt` judging, for unit tests without sockets.
  #[cfg(test)]
  pub(crate) fn judge_dial<R: RuntimeLite, Q: Send + 'static>(
    &self,
    to: &Origin,
    dial: BoxedQuicDial<Q>,
  ) -> Option<(BoxedQuicDial<Q>, Target)> {
    let now = LazyTimer::<R>::now();
    let target = self.known.lookup(to, now, false)?;
    let attempt = self.attempts.begin(to, Arc::clone(&self.known), target)?;
    Some((
      Box::pin(WithAttempt {
        dial,
        attempt,
        now: LazyTimer::<R>::now,
        is_unwanted: false,
      }),
      target,
    ))
  }

  #[cfg(test)]
  pub(crate) fn has_failed<R: RuntimeLite>(&self, to: &Origin) -> bool {
    self.known.is_blocked(to, None, LazyTimer::<R>::now())
  }

  #[cfg(test)]
  pub(crate) fn in_flight_attempts(&self) -> usize {
    self.attempts.len()
  }

  pub(crate) fn network_changed(&self) {
    self.known.network_changed();
  }

  /// Goes on with a dial when TCP was first or beside a request. It has no request, and nobody
  /// waits for it. So it has a clock of its own, or it could stay for ever.
  pub(crate) async fn late<R: RuntimeLite>(
    self: Arc<Self>,
    mut quic: Attempted,
    to: Origin,
    target: Target,
    reservation: Reservation,
  ) {
    self
      .late_inner::<R>(&mut quic, &to, target, Some(reservation))
      .await;
    // The attempt ends behind that, so that nobody begins another one in between.
    drop(quic);
  }

  #[cfg(test)]
  pub(crate) async fn late_for_test<R: RuntimeLite>(
    self: Arc<Self>,
    mut quic: Attempted,
    to: Origin,
    target: Target,
  ) {
    self.late_inner::<R>(&mut quic, &to, target, None).await;
    drop(quic);
  }

  async fn late_inner<R: RuntimeLite>(
    &self,
    quic: &mut Attempted,
    to: &Origin,
    target: Target,
    reservation: Option<Reservation>,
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
      Ok(connection) => {
        if let (Some(offer), Some(reservation)) = (self.offer.get(), reservation) {
          offer(to, connection, Found::new(to, target), reservation);
        }
      }
      Err(error) if counts(quic.heard(), &error) => {
        drop(reservation);
        self.known.failed(to, now, target.network, target.port);
      }
      Err(_) => {
        drop(reservation);
      }
    }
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

/// Origins with a dial currently under way. Failure/drop history lives inside bounded [`Known`].
#[derive(Clone, Default)]
struct Attempts(Arc<Mutex<HashSet<Origin>>>);

impl Attempts {
  /// Marks `to` as having an in-flight dial, returning `None` if one is already under way.
  fn begin(&self, to: &Origin, known: Arc<Known>, target: Target) -> Option<Attempt> {
    if !self.lock().insert(to.clone()) {
      return None;
    }
    Some(Attempt {
      attempts: self.clone(),
      known,
      to: to.clone(),
      target,
      is_ready: false,
    })
  }

  #[cfg(test)]
  fn len(&self) -> usize {
    self.lock().len()
  }

  fn lock(&self) -> MutexGuard<'_, HashSet<Origin>> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }
}

/// An in-flight entry in [`Attempts`]. Dropping removes it from `Attempts` and records in
/// [`Known`] whether the dial brought a connection (only if the network generation is unchanged).
struct Attempt {
  attempts: Attempts,
  known: Arc<Known>,
  to: Origin,
  target: Target,
  is_ready: bool,
}

impl Drop for Attempt {
  fn drop(&mut self) {
    self
      .known
      .note_attempt(&self.to, self.is_ready, self.target.network);
    self.attempts.lock().remove(&self.to);
  }
}

/// A dial, and its entry, which goes with it: also if it was never polled.
///
/// Judges whether `Known` still names the dial's place when it finishes, both for a race and for
/// a late dial: if the place has gone or changed, returns an uncounted `Connect` error so a race
/// continues with TCP immediately.
struct WithAttempt<Q = ClientConnection> {
  dial: Pin<Box<dyn QuicDial<Q>>>,
  attempt: Attempt,
  now: fn() -> Instant,
  is_unwanted: bool,
}

impl<Q> Future for WithAttempt<Q> {
  type Output = Result<Q, Error>;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = &mut *self;
    let end = ready!(this.dial.as_mut().poll(cx));
    let Attempt {
      known,
      to,
      target,
      is_ready,
      ..
    } = &mut this.attempt;
    *is_ready = end.is_ok();
    if end.is_ok() && !known.still_same_place(to, (this.now)(), *target) {
      this.is_unwanted = true;
      return Poll::Ready(Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed)));
    }
    Poll::Ready(end)
  }
}

impl<Q: Send> QuicDial<Q> for WithAttempt<Q> {
  fn heard(&self) -> bool {
    !self.is_unwanted && self.dial.heard()
  }
}
