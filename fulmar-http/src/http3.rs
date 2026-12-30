//! What a client has for HTTP/3: the origins that speak it, its dials, and what becomes of one that
//! is ready behind TCP.

use crate::race::{QuicDial, counts};
use agnostic_net::Net;
use fulmar_h3::{ClientConnection, ClientOptions, Dialing, H3, Udp};
use fulmar_net::DialOptions;
use fulmar_proto::{Error, OptionsError, Origin};
use std::{
  any::TypeId,
  collections::{HashMap, HashSet},
  future::Future,
  pin::Pin,
  sync::{
    Arc, Mutex, MutexGuard, OnceLock, PoisonError,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll},
};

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
    Ok(Some(Arc::new(Self::over(dialer, origins))))
  }

  /// Over any dialer.
  pub(crate) fn over(dialer: Arc<dyn QuicDialer>, origins: Vec<Origin>) -> Self {
    let known = origins.into_iter().map(|to| (to, AtomicBool::new(false)));
    Self {
      dialer,
      known: Known(known.collect()),
      attempts: Attempts::default(),
      offer: OnceLock::new(),
    }
  }

  /// Sets where a late connection goes.
  pub(crate) fn offer_to(&self, offer: impl Fn(&Origin, ClientConnection) + Send + Sync + 'static) {
    let _ = self.offer.set(Box::new(offer));
  }

  /// Begins a dial to an https origin that no proxy stands before. `None` if HTTP/3 is not to be
  /// tried there, or is being tried.
  pub(crate) fn dial(&self, to: &Origin) -> Option<Attempted> {
    if !self.known.speaks(to) {
      return None;
    }
    let attempt = self.attempts.begin(to)?;
    let dial = self.dialer.dial(to);
    Some(Box::pin(WithAttempt {
      dial,
      _attempt: attempt,
    }))
  }

  /// HTTP/3 has failed at this origin. It is not tried there again.
  pub(crate) fn failed(&self, to: &Origin) {
    self.known.failed(to);
  }

  /// Whether it has.
  pub(crate) fn has_failed(&self, to: &Origin) -> bool {
    self.known.has_failed(to)
  }

  /// Goes on with a dial when TCP was first. It has no request.
  pub(crate) async fn late(self: Arc<Self>, mut quic: Attempted, to: Origin) {
    match quic.as_mut().await {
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

/// The origins with an attempt under way.
#[derive(Clone, Default)]
struct Attempts(Arc<Mutex<HashSet<Origin>>>);

impl Attempts {
  /// `None` if there is one.
  fn begin(&self, to: &Origin) -> Option<Attempt> {
    let is_first = self.lock().insert(to.clone());
    is_first.then(|| Attempt {
      attempts: self.clone(),
      to: to.clone(),
    })
  }

  fn lock(&self) -> MutexGuard<'_, HashSet<Origin>> {
    self.0.lock().unwrap_or_else(PoisonError::into_inner)
  }
}

/// An entry in [`Attempts`]. Its drop takes the origin out.
struct Attempt {
  attempts: Attempts,
  to: Origin,
}

impl Drop for Attempt {
  fn drop(&mut self) {
    self.attempts.lock().remove(&self.to);
  }
}

/// A dial, and its entry, which ends with it: also if it was never polled.
struct WithAttempt {
  dial: Pin<Box<dyn QuicDial<ClientConnection>>>,
  _attempt: Attempt,
}

impl Future for WithAttempt {
  type Output = Result<ClientConnection, Error>;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    self.dial.as_mut().poll(cx)
  }
}

impl QuicDial<ClientConnection> for WithAttempt {
  fn heard(&self) -> bool {
    self.dial.heard()
  }
}
