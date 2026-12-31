//! The async connection pool for a client on a work-stealing runtime.
//!
//! [`ClientPool`] keeps one [`fulmar_proto::pool::Pool`] per [`Origin`], driving checkouts and
//! dials directly on the caller's task and running a single background janitor task per pool to
//! close spoiled or expired connections, and to finish the dials whose callers have gone.

mod checkout;
mod janitor;
mod state;
mod sync;

#[cfg(test)]
mod tests;

use crate::{Established, LazyTimer, Parking, Protocol};
use agnostic_lite::RuntimeLite;
use checkout::{PoolCore, WeakPoolCore, close_exclusive_in_slot, park_exclusive};
use fulmar_proto::{
  Error, Origin, Timeouts,
  pool::{PoolLimits, PoolStats, Want},
};
use state::{Mark, Permit};
use std::{
  any::Any,
  fmt,
  future::Future,
  marker::PhantomData,
  pin::Pin,
  sync::{Arc, Weak},
  task::{Context, Poll},
  time::{Duration, Instant},
};

/// Runtime operations required by the pool.
///
/// Implemented for every [`RuntimeLite`] through [`RuntimeTasks`], and by hand in `loom` tests.
pub(crate) trait Tasks: Send + Sync + 'static {
  /// Sleep future completing at a target instant.
  type Sleep: Future<Output = ()> + Send;

  /// Current time on the runtime's clock.
  fn now() -> Instant;

  /// Creates a sleep future that completes at `at`.
  fn sleep_until(at: Instant) -> Self::Sleep;

  /// Spawns a detached background task.
  fn spawn(task: impl Future<Output = ()> + Send + 'static);

  /// The runtime that this is called on, if what was made on it must not be polled once it is gone.
  /// `None` if that does no harm.
  fn runtime() -> Option<RuntimeId>;
}

/// Tells one runtime from another.
#[cfg(feature = "tokio")]
pub(crate) type RuntimeId = tokio::runtime::Id;
/// No runtime needs one.
#[cfg(not(feature = "tokio"))]
pub(crate) type RuntimeId = std::convert::Infallible;

/// Adapter implementing [`Tasks`] for any [`RuntimeLite`].
pub(crate) struct RuntimeTasks<R>(PhantomData<fn() -> R>);

/// Wrapper turning a runtime's `AsyncSleep` (which outputs `R::Instant`) into `Future<Output = ()>`.
pub(crate) struct RuntimeSleep<R: RuntimeLite>(Pin<Box<R::Sleep>>);

impl<R: RuntimeLite> Future for RuntimeSleep<R> {
  type Output = ();

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    self.0.as_mut().poll(cx).map(|_| ())
  }
}

impl<R: RuntimeLite> Tasks for RuntimeTasks<R> {
  type Sleep = RuntimeSleep<R>;

  fn now() -> Instant {
    LazyTimer::<R>::now()
  }

  fn sleep_until(at: Instant) -> Self::Sleep {
    RuntimeSleep(Box::pin(R::sleep_until(at.into())))
  }

  fn spawn(task: impl Future<Output = ()> + Send + 'static) {
    R::spawn_detach(task);
  }

  fn runtime() -> Option<RuntimeId> {
    // A sleep of tokio panics when it is polled after the end of its runtime. `R` does not say
    // whether it stands on tokio: an application can have one of its own.
    #[cfg(feature = "tokio")]
    {
      let current = tokio::runtime::Handle::try_current();
      current.ok().map(|handle| handle.id())
    }
    #[cfg(not(feature = "tokio"))]
    None
  }
}

/// A connection pool for a client on a work-stealing runtime, shared across HTTP versions.
///
/// Cloning is cheap (one `Arc`). Dropping the last handle closes all idle connections and ends
/// the background janitor task while letting in-flight leases finish.
pub struct ClientPool<R: RuntimeLite, P: Protocol> {
  core: PoolCore<RuntimeTasks<R>, P>,
}

impl<R: RuntimeLite, P: Protocol> Clone for ClientPool<R, P> {
  fn clone(&self) -> Self {
    Self {
      core: self.core.clone(),
    }
  }
}

impl<R: RuntimeLite, P: Protocol> ClientPool<R, P> {
  /// Creates a pool with `protocol`, `limits`, and the `pool_wait` and `idle` values of
  /// `timeouts`.
  pub fn new(protocol: P, limits: PoolLimits, timeouts: &Timeouts) -> Self {
    Self {
      core: PoolCore::new(protocol, limits, timeouts),
    }
  }

  /// Checks out a connection for `to`.
  ///
  /// The returned future is `Send` and must be polled inside the runtime `R`. Dropping it loses
  /// nothing. If it was making a connection the pool goes on with that, for 10 s at most, so that
  /// callers who all wait for less than a connection takes get one in the end.
  ///
  /// A task of the pool does that. The first checkout starts it on its own runtime, and when that
  /// has ended the next one does. On any other runtime of tokio a connection that is being made
  /// ends with its request. Where only `block_on` drives the runtime, nobody drives the task
  /// between two calls of it, and the connection keeps its place until the next one.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::PoolFull`](fulmar_proto::ErrorKind::PoolFull),
  /// [`ErrorKind::Timeout`](fulmar_proto::ErrorKind::Timeout) with
  /// [`Phase::PoolWait`](fulmar_proto::Phase::PoolWait) (both
  /// [`RetryClass::Unprocessed`](fulmar_proto::RetryClass::Unprocessed)), or any error returned by
  /// [`Protocol::connect`].
  pub async fn checkout(&self, to: &Origin, want: Want) -> Result<Lease<P>, Error> {
    self.core.checkout(to, want).await
  }

  /// Accepts a connection established beside the pool, such as the late winner of a race or an
  /// `Alt-Svc` connection.
  ///
  /// New requests use it at once when its version is higher than what is already open. A surplus
  /// connection, one without a free permit, or an exclusive connection is closed immediately.
  pub fn offer(&self, to: &Origin, connection: Established<P>) {
    self.core.offer(to, connection);
  }

  /// Acquires one connection permit without blocking, for a background dial beside a request.
  #[doc(hidden)]
  pub fn __try_acquire_permit(&self) -> Option<PoolPermit> {
    self.core.try_acquire_permit().map(PoolPermit)
  }

  /// Offers a shared connection together with a permit acquired from [`Self::__try_acquire_permit`].
  #[doc(hidden)]
  pub fn __offer_with_permit(&self, to: &Origin, connection: P::Shared, permit: PoolPermit) {
    self.core.offer_with_permit(to, connection, permit.0);
  }

  /// Creates a weak handle to this pool for callers that may call [`offer`](Self::offer) later
  /// without keeping the pool alive.
  pub fn downgrade(&self) -> WeakClientPool<R, P> {
    WeakClientPool {
      core: self.core.downgrade(),
    }
  }

  /// Returns a reference to the pool's protocol implementation.
  pub fn protocol(&self) -> &P {
    self.core.protocol()
  }

  /// Returns the sum of connection and waiter counts across all origins.
  pub fn stats(&self) -> PoolStats {
    self.core.stats()
  }
}

impl<R: RuntimeLite, P: Protocol> fmt::Debug for ClientPool<R, P> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let stats = self.stats();
    f.debug_struct("ClientPool")
      .field("dialing", &stats.dialing())
      .field("busy", &stats.busy())
      .field("idle", &stats.idle())
      .field("shared", &stats.shared())
      .field("draining", &stats.draining())
      .field("waiting", &stats.waiting())
      .finish()
  }
}

/// Connection permit held across a background dial and handed on with the established connection.
#[doc(hidden)]
pub struct PoolPermit(Permit);

impl fmt::Debug for PoolPermit {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PoolPermit").finish_non_exhaustive()
  }
}

/// A weak handle to a [`ClientPool`] that does not keep idle connections or the janitor alive.
pub struct WeakClientPool<R: RuntimeLite, P: Protocol> {
  core: WeakPoolCore<RuntimeTasks<R>, P>,
}

impl<R: RuntimeLite, P: Protocol> Clone for WeakClientPool<R, P> {
  fn clone(&self) -> Self {
    Self {
      core: self.core.clone(),
    }
  }
}

impl<R: RuntimeLite, P: Protocol> WeakClientPool<R, P> {
  /// Upgrades to a [`ClientPool`] if at least one strong handle still exists.
  pub fn upgrade(&self) -> Option<ClientPool<R, P>> {
    self.core.upgrade().map(|core| ClientPool { core })
  }
}

impl<R: RuntimeLite, P: Protocol> fmt::Debug for WeakClientPool<R, P> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("WeakClientPool")
      .field("strong_count", &self.core.inner.strong_count())
      .finish()
  }
}

/// A connection checked out from a [`ClientPool`].
///
/// For [`Exclusive`](Self::Exclusive), [`Parking::is_reused`] reports whether the connection has
/// carried an exchange or waited idle in the pool before. For [`Shared`](Self::Shared), `reused`
/// reports whether the connection was already in the pool before this checkout began.
pub enum Lease<P: Protocol> {
  /// An exclusive connection (one request at a time) together with its pool [`Home`].
  Exclusive {
    /// The checked-out exclusive connection.
    connection: P::Exclusive,
    /// The place this connection holds in the pool.
    home: Home<P>,
  },
  /// A shared connection (many concurrent requests).
  Shared {
    /// A handle to the shared connection.
    connection: P::Shared,
    /// Whether the connection was already in the pool before this checkout began.
    reused: bool,
  },
}

impl<P: Protocol> fmt::Debug for Lease<P> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Exclusive { home, .. } => f
        .debug_struct("Lease::Exclusive")
        .field("reused", &home.used)
        .finish(),
      Self::Shared { reused, .. } => f
        .debug_struct("Lease::Shared")
        .field("reused", reused)
        .finish(),
    }
  }
}

/// The place that a checked-out exclusive connection holds in the pool.
///
/// Dropping a [`Home`] without calling [`Parking::park`] releases the connection's permit and
/// frees its place in the pool, so the connection itself must be closed first.
pub struct Home<P: Protocol> {
  slot: Option<Weak<dyn Any + Send + Sync>>,
  permit: Option<Permit>,
  used: bool,
  hint: Option<Duration>,
  mark: Arc<Mark>,
  _protocol: PhantomData<fn() -> P>,
}

impl<P: Protocol> Home<P> {
  fn new(
    slot: Weak<dyn Any + Send + Sync>,
    permit: Permit,
    used: bool,
    hint: Option<Duration>,
    mark: Arc<Mark>,
  ) -> Self {
    Self {
      slot: Some(slot),
      permit: Some(permit),
      used,
      hint,
      mark,
      _protocol: PhantomData,
    }
  }
}

impl<P: Protocol> Parking<P::Exclusive> for Home<P> {
  fn park(mut self, connection: P::Exclusive, hint: Option<Duration>) {
    let Some(permit) = self.permit.take() else {
      drop(connection);
      return;
    };
    let Some(slot) = self.slot.take() else {
      drop(connection);
      drop(permit);
      return;
    };
    let effective_hint = hint.or(self.hint);
    park_exclusive::<P>(&slot, connection, permit, effective_hint, &self.mark);
  }

  fn is_reused(&self) -> bool {
    self.used
  }
}

impl<P: Protocol> Drop for Home<P> {
  fn drop(&mut self) {
    let Some(permit) = self.permit.take() else {
      return;
    };
    // Release the permit first, then notify the slot that the busy connection closed.
    drop(permit);
    if let Some(slot) = self.slot.take() {
      close_exclusive_in_slot::<P>(&slot);
    }
  }
}

impl<P: Protocol> fmt::Debug for Home<P> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Home")
      .field("reused", &self.used)
      .field("has_hint", &self.hint.is_some())
      .finish()
  }
}
