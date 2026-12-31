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
  time::Duration,
};

/// How long a dial goes on behind TCP if the client has no limit for a connection.
const LATE: Duration = Duration::from_secs(10);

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
    Ok(Some(Arc::new(Self::over(dialer, origins, connect))))
  }

  /// Over any dialer. `connect` is the client's limit for a connection.
  pub(crate) fn over(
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
    let attempted: Attempted = Box::pin(WithAttempt { dial, attempt });
    Some((attempted, has_start))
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
