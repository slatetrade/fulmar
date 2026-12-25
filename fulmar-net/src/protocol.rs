//! The traits through which each HTTP version meets the connection pool.

use fulmar_proto::{Error, Origin, Version};
use std::{
  fmt,
  future::Future,
  pin::Pin,
  task::{Context, Poll},
  time::Duration,
};

/// One HTTP version, or several, as the pool sees them.
pub trait Protocol: Send + Sync + 'static {
  /// A connection that carries one request at a time (HTTP/1.1).
  type Exclusive: Exclusive;
  /// A connection that many requests share (HTTP/2 or HTTP/3). HTTP/1.1 alone uses an uninhabited
  /// type here.
  type Shared: SharedConnection;

  /// Dials and establishes one connection, with no version above `at_most`.
  ///
  /// The protocol owns its dialer, so HTTP/3 can race UDP against TCP here.
  fn connect(
    &self,
    to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>>;

  /// Returns `true` if `to` can only give an exclusive connection: HTTP/1.1 alone is offered, or
  /// there is no TLS to choose a version in.
  fn only_exclusive(&self, to: &Origin) -> bool {
    let _ = to;
    false
  }
}

/// The connection that [`Protocol::connect`] has established.
pub enum Established<P: Protocol + ?Sized> {
  /// A connection that carries one request at a time.
  Exclusive(P::Exclusive),
  /// A connection that many requests share.
  Shared(P::Shared),
}

impl<P: Protocol + ?Sized> fmt::Debug for Established<P> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Exclusive(_) => f.write_str("Established::Exclusive"),
      Self::Shared(_) => f.write_str("Established::Shared"),
    }
  }
}

/// A connection that carries one request at a time, as the pool watches it while idle.
pub trait Exclusive: Send + 'static {
  /// Polls an idle connection.
  ///
  /// Ready means: closed, failed, or the peer sent something it should not. The connection stores
  /// `cx`'s waker in its [`Watch`](crate::Watch) first, and polls its socket with the watch's own
  /// waker and no other.
  fn poll_spoiled(&mut self, cx: &mut Context<'_>) -> Poll<()>;
}

/// Where an exclusive connection goes when its exchange is over.
///
/// The pool's handle is one. Dropped without calling [`park`](Self::park): the connection has
/// closed, and its place is free. So the connection closes first, and then this value is dropped.
pub trait Parking<C>: Send + 'static {
  /// Returns the connection because it can carry another request.
  ///
  /// `hint` is how long the server said it will keep the connection idle.
  fn park(self, connection: C, hint: Option<Duration>);

  /// Returns `true` if the connection has carried an exchange before this one.
  fn is_reused(&self) -> bool;
}

/// A connection that many requests share, as the pool's janitor watches its state.
pub trait SharedConnection: fulmar_proto::pool::Shared + Send + Sync + 'static {
  /// Ready when the connection is not in the state that this call reported last.
  ///
  /// The first call compares with [`Change::Open`], so a change before it is not lost. After
  /// [`Change::Ended`] it is never called again. It registers one waker, the janitor's.
  fn poll_change(&self, cx: &mut Context<'_>) -> Poll<Change>;
}

/// The state of a [`SharedConnection`] as reported by [`SharedConnection::poll_change`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change {
  /// The connection takes new requests.
  Open,
  /// The connection takes no new requests (for example after GOAWAY or while its path is in doubt).
  NotOpen,
  /// The socket is closed. That can be long after [`NotOpen`](Self::NotOpen).
  Ended,
}

#[cfg(test)]
mod tests;
