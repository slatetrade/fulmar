//! A request that goes out before the handshake of its connection has ended.
//!
//! `Request::with_early_data(true)` says: **this request may reach the server more than once.** Only
//! such a request goes early, only if its method is safe and it has no body, and only once. If its
//! first copy brings no answer it is sent a second time, over a handshake that has ended, and never
//! a third time.

use crate::{
  client::checkout_with_total,
  retry::{is_stream_refusal, lower_version},
  wire::Wire,
};
use fulmar_net::{ClientPool, Lease, Parking};
use fulmar_proto::{
  BodyLength, Error, ErrorKind, Origin, Phase, Request, Response, RetryClass, SendError,
  StatusCode, Version,
  pool::{Shared, Want},
};
use futures_util::future::Either;
use std::{
  future::{Future, poll_fn},
  task::Poll,
  time::Instant,
};

/// Whether a request may go out before the handshake has ended. The engine looks at the mark, the
/// method and the body once more, and at the trailers alone.
pub(crate) fn may_go(request: &Request) -> bool {
  let options = request.options();
  options.early_data()
    && options.retries()
    && options.is_idempotent()
    && request.head().method().is_safe()
    && request.body().length() == BodyLength::Exact(0)
}

/// What became of a request that may go out early.
pub(crate) enum Went<P: Wire> {
  /// No copy has left. This is what the pool has said, as to any request.
  Nowhere(Result<Lease<P>, Error>, Request),
  /// One copy or two have left, and this is the end.
  Over(Result<Response, SendError>),
}

/// Whether a first copy that has failed like this leaves room for a second one: the connection is
/// gone, the server wants another version, or nothing was done.
fn follows(error: &Error) -> bool {
  match error.kind() {
    ErrorKind::Connect
    | ErrorKind::Tls
    | ErrorKind::Timeout(Phase::Connect)
    | ErrorKind::OtherVersion
    | ErrorKind::Closed
    | ErrorKind::Io => true,
    ErrorKind::Reset | ErrorKind::PoolFull => error.retry_class() == RetryClass::Unprocessed,
    _ => false,
  }
}

/// Two copies at most, and no loop. The first goes early. The second is without the mark, over a
/// lease of the pool, whose handshake has ended.
pub(crate) async fn send<P: Wire>(
  pool: &ClientPool<P::Runtime, P>,
  versions: &[Version],
  to: &Origin,
  mut want: Want,
  total: Option<Instant>,
  request: Request,
) -> Went<P> {
  let mut checkout = Box::pin(checkout_with_total(pool, to, want, total));
  // An open connection wins. Else an attempt that has just begun takes the request along, whoever
  // runs it.
  let taken = poll_fn(|cx| match checkout.as_mut().poll(cx) {
    Poll::Ready(said) => Poll::Ready(Either::Left(said)),
    Poll::Pending => pool
      .protocol()
      .early(to)
      .map_or(Poll::Pending, |early| Poll::Ready(Either::Right(early))),
  });
  let connection = match taken.await {
    Either::Left(said) => return Went::Nowhere(said, request),
    Either::Right(connection) => connection,
  };
  let Some(copy) = request.try_clone() else {
    return Went::Nowhere(checkout.await, request);
  };

  let lease = Lease::Shared {
    connection: connection.clone(),
    reused: false,
  };
  let mut first = Box::pin(P::exchange(lease, copy, total));
  let mut checkout = Some(checkout);
  let over = poll_fn(|cx| {
    if let Poll::Ready(ended) = first.as_mut().poll(cx) {
      return Poll::Ready(Either::Left(ended));
    }
    if let Some(asks) = &mut checkout
      && let Poll::Ready(said) = asks.as_mut().poll(cx)
    {
      checkout = None;
      // That was the last clock here. In its handshake the first copy has none that is sure to run:
      // maybe nobody polls its connection.
      if !connection.is_open() {
        return Poll::Ready(Either::Right(said));
      }
      // It is not needed. A shared one is in the pool anyway.
      if let Ok(Lease::Exclusive { connection, home }) = said {
        home.park(connection, None);
      }
    }
    Poll::Pending
  })
  .await;
  // From here on nobody waits for the first copy. What of it has left has left.
  drop(first);

  let mut after_refusal = false;
  let (class, said) = match over {
    Either::Right(said) => (RetryClass::Unknown, Some(said)),
    Either::Left(Ok(answer)) if answer.status() != StatusCode::TOO_EARLY => {
      return Went::Over(Ok(answer));
    }
    Either::Left(Ok(_)) => (RetryClass::Unprocessed, None),
    Either::Left(Err(failed)) if !follows(failed.error()) => return Went::Over(Err(failed)),
    Either::Left(Err(failed)) => {
      if failed.error().kind() == ErrorKind::OtherVersion {
        pool.protocol().other_version(to);
        checkout = None;
        want = want.with_at_most(lower_version(Version::H3, versions).unwrap_or(Version::Http11));
      }
      after_refusal = is_stream_refusal(failed.error());
      (failed.error().retry_class(), None)
    }
  };
  let mut said = match (said, checkout) {
    (Some(said), _) => said,
    (None, Some(checkout)) => checkout.await,
    (None, None) => checkout_with_total(pool, to, want, total).await,
  };
  // Not over a connection that takes no requests any more: it may be the one that has just refused
  // the first copy.
  if matches!(&said, Ok(Lease::Shared { connection, .. }) if !connection.is_open()) {
    said = checkout_with_total(pool, to, want, total).await;
  }
  let mut request = request.with_early_data(false);
  request.options_mut().set_after_refusal(after_refusal);
  let done = match said {
    Ok(lease) => P::exchange(lease, request, total).await,
    Err(error) => Err(SendError::new(error, Some(Box::new(request)))),
  };
  Went::Over(done.map_err(|failed| {
    let (error, request) = failed.into_parts();
    SendError::new(
      error.with_worse_class(class),
      request.map(|request| Box::new((*request).with_early_data(true))),
    )
  }))
}
