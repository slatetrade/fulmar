//! A dial over HTTP/3 and one over TCP, for one connection.
//!
//! **A race does no request twice, and calls none failed that was done.** It makes connections, and
//! never sees a request:
//!
//! 1. [`Protocol::connect`](fulmar_net::Protocol::connect) gets an origin. The request lies in the
//!    future of `Client::send_request` until the pool has given out one lease.
//! 2. `Wire::exchange` takes the lease and the request by value. So one connection has the request,
//!    or none.
//! 3. A second connection gets it only when the first exchange has ended with an error that has the
//!    request in it, and `retry::again` says so. That is asked once: `attempt` is 0 the first time
//!    and 1 from then on.
//! 4. Whoever gives a request back as `Unprocessed` will send no octet of it any more, or has the
//!    server's own word that nothing was done with it. Each driver vouches for that, and the race
//!    changes nothing in it.

use agnostic_lite::RuntimeLite;
use fulmar_net::LazyTimer;
use fulmar_proto::{Error, ErrorKind};
use std::{
  future::Future,
  pin::Pin,
  task::{Context, Poll},
  time::{Duration, Instant},
};

/// How long HTTP/3 is alone if nothing has come back from it.
const SILENT: Duration = Duration::from_millis(100);
/// The same, if something has.
const HEARD: Duration = Duration::from_millis(200);

pub(crate) type Dial<T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send>>;

/// A dial over HTTP/3.
pub(crate) trait QuicDial<Q>: Future<Output = Result<Q, Error>> + Send {
  /// Whether anything has come back, as of its last poll.
  fn heard(&self) -> bool;

  /// The connection while its handshake goes on, if it takes early data. The race does not ask.
  fn early(&self) -> Option<Q> {
    None
  }
}

/// Two dials for one connection. It knows no origin and no request.
///
/// The first that is ready is the result, and HTTP/3 if both are. If both have failed, the error is
/// that of TCP: the one that there would have been without HTTP/3.
pub(crate) struct Race<R: RuntimeLite, Q, T, F> {
  quic: Option<Pin<Box<dyn QuicDial<Q>>>>,
  /// Begins the dial over TCP. `None`: it has begun.
  start: Option<F>,
  tcp: Option<Dial<T>>,
  /// TCP has failed while HTTP/3 was under way.
  tcp_error: Option<Error>,
  /// HTTP/3 has failed, and that counts against the origin.
  failed: bool,
  since: Instant,
  timer: LazyTimer<R>,
}

impl<R: RuntimeLite, Q, T, F: FnOnce() -> Dial<T>> Race<R, Q, T, F> {
  /// HTTP/3 has a start from now on.
  pub(crate) fn new(quic: Pin<Box<dyn QuicDial<Q>>>, start: F) -> Self {
    Self {
      quic: Some(quic),
      start: Some(start),
      tcp: None,
      tcp_error: None,
      failed: false,
      since: LazyTimer::<R>::now(),
      timer: LazyTimer::new(),
    }
  }

  /// HTTP/3 has had its start already: TCP begins in the first poll.
  pub(crate) fn without_start(mut self) -> Self {
    // `None` if the clock itself is younger than that. Then HTTP/3 has a start once more.
    if let Some(since) = self.since.checked_sub(HEARD) {
      self.since = since;
    }
    self
  }
}

pub(crate) enum Won<Q, T> {
  Quic(Q),
  Tcp(T, Other<Q>),
}

/// What became of HTTP/3 when TCP was first.
pub(crate) enum Other<Q> {
  /// It has failed in a way that says nothing about the origin.
  Nothing,
  Failed,
  UnderWay(Pin<Box<dyn QuicDial<Q>>>),
}

/// Whether a failed attempt counts against its origin. Nothing was heard, and it could not connect:
/// our own system has refused, or an ICMP message has said so, which anybody can send.
pub(crate) fn counts(heard: bool, error: &Error) -> bool {
  heard || error.kind() != ErrorKind::Connect
}

// Whenever it is pending, HTTP/3 is under way, or TCP is, or the timer runs. Each dial ends by a
// clock of its own, so nobody waits for ever.
impl<R: RuntimeLite, Q, T, F: FnOnce() -> Dial<T> + Unpin> Future for Race<R, Q, T, F> {
  type Output = Result<Won<Q, T>, Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    // HTTP/3 is asked first: if both are ready, it is taken.
    if let Some(quic) = &mut this.quic {
      match quic.as_mut().poll(cx) {
        Poll::Pending => {}
        Poll::Ready(Ok(connection)) => {
          (this.quic, this.tcp, this.start) = (None, None, None);
          return Poll::Ready(Ok(Won::Quic(connection)));
        }
        Poll::Ready(Err(error)) => {
          this.failed = counts(quic.heard(), &error);
          this.quic = None;
          if let Some(error) = this.tcp_error.take() {
            return Poll::Ready(Err(error));
          }
        }
      }
    }
    if let Some(start) = this.start.take() {
      let now = LazyTimer::<R>::now();
      let alone = match &this.quic {
        None => Duration::ZERO,
        Some(quic) if quic.heard() => HEARD,
        Some(_) => SILENT,
      };
      let at = this.since.checked_add(alone).filter(|at| *at > now);
      if at.is_some() {
        this.start = Some(start);
        if this.timer.poll(cx, now, at).is_ready() {
          cx.waker().wake_by_ref();
        }
      } else {
        this.tcp = Some(start());
      }
    }
    if let Some(tcp) = &mut this.tcp {
      match tcp.as_mut().poll(cx) {
        Poll::Pending => {}
        Poll::Ready(Ok(connection)) => {
          this.tcp = None;
          let other = match this.quic.take() {
            Some(quic) => Other::UnderWay(quic),
            None if this.failed => Other::Failed,
            None => Other::Nothing,
          };
          return Poll::Ready(Ok(Won::Tcp(connection, other)));
        }
        Poll::Ready(Err(error)) => {
          this.tcp = None;
          if this.quic.is_none() {
            return Poll::Ready(Err(error));
          }
          this.tcp_error = Some(error);
        }
      }
    }
    Poll::Pending
  }
}
