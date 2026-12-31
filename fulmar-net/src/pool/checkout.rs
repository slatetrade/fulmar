//! Core checkout, dial, park, drop, and offer logic parameterized over [`Tasks`].

use super::{
  Home, Lease, Tasks,
  state::{
    AfterLock, Entry, Inner, Kept, Machine, Mark, Permit, PoolGo, Pooled, Slot, State, finish_cs,
    park_waker, tell_waiter, tell_waiter_fresh,
  },
  sync::Ordering,
};
use crate::{Established, Exclusive, Protocol};
use fulmar_proto::{
  Error, ErrorKind, Origin, Phase, RetryClass, Timeouts,
  pool::{Checkout, Dialed, Go, PoolLimits, PoolStats, WaitsFor, Want},
};
use std::{
  any::Any,
  future::Future,
  marker::PhantomData,
  mem,
  pin::Pin,
  sync::{Arc, Weak},
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

#[cfg(all(test, fulmar_loom))]
use super::state::Faults;

/// Boxed connection-establishment future returned by [`Protocol::connect`].
type BoxConnect<P> = Pin<Box<dyn Future<Output = Result<Established<P>, Error>> + Send>>;

/// How long a dial goes on without its request, whatever its own clocks are.
pub(super) const LATE: Duration = Duration::from_secs(10);

/// Internal pool handle generic over [`Tasks`] so both real runtimes and `loom` tests drive the
/// exact same code.
pub(super) struct PoolCore<T: Tasks, P: Protocol> {
  pub(super) inner: Arc<Inner<P>>,
  _tasks: PhantomData<fn() -> T>,
}

impl<T: Tasks, P: Protocol> Clone for PoolCore<T, P> {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
      _tasks: PhantomData,
    }
  }
}

impl<T: Tasks, P: Protocol> PoolCore<T, P> {
  /// Creates a pool core using `T::now` as its clock.
  pub(super) fn new(protocol: P, limits: PoolLimits, timeouts: &Timeouts) -> Self {
    Self {
      inner: Inner::new(
        protocol,
        limits,
        timeouts.pool_wait(),
        timeouts.idle(),
        T::now,
        #[cfg(all(test, fulmar_loom))]
        Faults::default(),
      ),
      _tasks: PhantomData,
    }
  }

  /// Creates a pool core with `loom` fault-injection switches enabled.
  #[cfg(all(test, fulmar_loom))]
  pub(super) fn new_with_faults(
    protocol: P,
    limits: PoolLimits,
    timeouts: &Timeouts,
    faults: Faults,
  ) -> Self {
    Self {
      inner: Inner::new(
        protocol,
        limits,
        timeouts.pool_wait(),
        timeouts.idle(),
        T::now,
        faults,
      ),
      _tasks: PhantomData,
    }
  }

  /// Checks out a connection for `to`.
  pub(super) fn checkout<'a>(&'a self, to: &'a Origin, want: Want) -> CheckoutFuture<'a, T, P> {
    CheckoutFuture {
      inner: &self.inner,
      to,
      want,
      started: None,
      deadline: None,
      sleep: None,
      sleep_fired: false,
      state: CheckoutState::Start,
    }
  }

  /// Acquires one permit from the pool's global connection limit without blocking.
  pub(super) fn try_acquire_permit(&self) -> Option<Permit> {
    self.inner.permits.try_acquire()
  }

  /// Offers a connection established beside the pool.
  ///
  /// Exclusive connections and shared connections that have no permit or are surplus are closed.
  pub(super) fn offer(&self, to: &Origin, connection: Established<P>) {
    let Established::Shared(handle) = connection else {
      drop(connection);
      return;
    };
    let Some(permit) = self.inner.permits.try_acquire() else {
      drop(handle);
      return;
    };
    self.offer_with_permit(to, handle, permit);
  }

  /// Offers a shared connection together with a permit already acquired from this pool.
  pub(super) fn offer_with_permit(&self, to: &Origin, handle: P::Shared, permit: Permit) {
    if !Arc::ptr_eq(&permit.permits, &self.inner.permits) {
      drop(handle);
      drop(permit);
      return;
    }
    let now = T::now();
    let born_epoch = self.inner.next_shared_epoch();
    let mark = Mark::new_set(Arc::clone(&self.inner.janitor));
    let mut kept = Some(Kept {
      handle,
      permit: Arc::new(permit),
      born: now,
      born_epoch,
      mark,
    });

    loop {
      let slot = self.inner.lookup_slot(to);
      let mut after = AfterLock::new();
      let outcome = {
        let mut guard = slot.lock_state();
        let state = &mut *guard;
        if state.retired {
          None
        } else {
          let idle_before = state.pool.idle();
          let rejected = if let Some(candidate) = kept.take() {
            let mut tell =
              |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after, &self.inner);
            state.pool.offer(now, candidate, &mut tell)
          } else {
            None
          };
          finish_cs(state, &self.inner, now, idle_before, &mut after);
          Some(rejected)
        }
      };

      let Some(rejected) = outcome else {
        continue;
      };

      let accepted = rejected.is_none();
      if let Some(surplus) = rejected {
        after.close_shared.push(surplus);
      }
      after.run(&slot, &self.inner);
      if accepted {
        self.inner.janitor.wake();
      }
      return;
    }
  }

  /// Creates a weak reference to this pool.
  pub(super) fn downgrade(&self) -> WeakPoolCore<T, P> {
    WeakPoolCore {
      inner: Arc::downgrade(&self.inner),
      _tasks: PhantomData,
    }
  }

  /// Borrows the underlying protocol.
  pub(super) fn protocol(&self) -> &P {
    &self.inner.protocol
  }

  /// Sums pool counts across all origins.
  pub(super) fn stats(&self) -> PoolStats {
    self.inner.stats()
  }
}

/// Weak counterpart to [`PoolCore`].
pub(super) struct WeakPoolCore<T: Tasks, P: Protocol> {
  pub(super) inner: Weak<Inner<P>>,
  _tasks: PhantomData<fn() -> T>,
}

impl<T: Tasks, P: Protocol> Clone for WeakPoolCore<T, P> {
  fn clone(&self) -> Self {
    Self {
      inner: Weak::clone(&self.inner),
      _tasks: PhantomData,
    }
  }
}

impl<T: Tasks, P: Protocol> WeakPoolCore<T, P> {
  /// Upgrades to a strong [`PoolCore`] if at least one handle is still alive.
  pub(super) fn upgrade(&self) -> Option<PoolCore<T, P>> {
    self.inner.upgrade().map(|inner| PoolCore {
      inner,
      _tasks: PhantomData,
    })
  }
}

/// Action decided under a slot lock and executed after unlocking.
enum NextAction<P: Protocol> {
  /// Verify the exclusive connection with `poll_spoiled` outside all locks.
  CheckExclusive(Pooled<P::Exclusive>),
  /// Return the shared connection immediately.
  ReadyShared(Kept<P::Shared>),
  /// Wait in the slot's queue under `key`.
  Wait { key: usize },
  /// Establish a new connection under `key`, closing `replaced` and reusing its permit if present.
  Dial {
    key: usize,
    beside: bool,
    replaced: Option<Pooled<P::Exclusive>>,
  },
  /// Fail the checkout with the given error.
  Fail(Error),
}

/// Suspended state of [`CheckoutFuture`].
enum CheckoutState<P: Protocol> {
  /// Not yet polled.
  Start,
  /// Waiting in `slot`'s queue under `key`.
  Waiting { slot: Arc<Slot<P>>, key: usize },
  /// Actively dialling; field drop order drops `connect` before `guard`.
  Dialing {
    connect: BoxConnect<P>,
    guard: DialGuard<P>,
    slot: Arc<Slot<P>>,
    beside: bool,
  },
  /// Finished or already cleaned up.
  Done,
}

/// Future returned by [`PoolCore::checkout`].
///
/// Dropping it at any point cancels its queue entry, re-parks any gifted exclusive connection, and
/// reports `gave_up` for a dial order. A dial that is in flight goes on in the janitor if it may, and
/// ends with `gave_up` otherwise.
pub(super) struct CheckoutFuture<'a, T: Tasks, P: Protocol> {
  inner: &'a Arc<Inner<P>>,
  to: &'a Origin,
  want: Want,
  started: Option<(Instant, usize)>,
  deadline: Option<Instant>,
  sleep: Option<Pin<Box<T::Sleep>>>,
  sleep_fired: bool,
  state: CheckoutState<P>,
}

impl<T: Tasks, P: Protocol> Drop for CheckoutFuture<'_, T, P> {
  fn drop(&mut self) {
    match mem::replace(&mut self.state, CheckoutState::Done) {
      CheckoutState::Start | CheckoutState::Done => {}
      CheckoutState::Waiting { slot, key } => {
        drop_waiter(&slot, self.inner, self.want, key);
      }
      CheckoutState::Dialing {
        connect,
        mut guard,
        slot,
        ..
      } => {
        // Nothing may be spawned here: this can be a thread without a runtime.
        if guard.goes_on(&slot, self.inner) {
          let dial = LateDial::new(connect, guard, self.inner);
          self.inner.hand_over(dial);
          return;
        }
        // Drop the dial attempt first, then the guard (which releases the permit and runs
        // `gave_up`), and only then the strong slot reference.
        drop(connect);
        drop(guard);
        drop(slot);
      }
    }
  }
}

/// Result of inspecting an exclusive connection outside of all locks.
enum CheckResult<P: Protocol> {
  /// The connection is healthy and ready to lease.
  Ready(Lease<P>),
  /// The connection was dead; `pool.again` gave a new action.
  Again(Arc<Slot<P>>, NextAction<P>),
}

/// Outcome of one poll while in `CheckoutState::Waiting`.
enum WaitStep<P: Protocol> {
  /// Still waiting for a gift or timeout.
  Pending(Arc<Slot<P>>, usize),
  /// Timed out with no gift.
  TimedOut,
  /// Received a gift and transitioned out of `Waiting`.
  Next(Arc<Slot<P>>, NextAction<P>),
}

/// Outcome of one poll while in `CheckoutState::Dialing`.
enum DialStep<P: Protocol> {
  /// Dial is still in flight.
  Pending {
    connect: BoxConnect<P>,
    guard: DialGuard<P>,
    slot: Arc<Slot<P>>,
    beside: bool,
  },
  /// Either received a gift (and detached the dial) or settled the finished dial.
  Next(Arc<Slot<P>>, NextAction<P>),
}

impl<T: Tasks, P: Protocol> CheckoutFuture<'_, T, P> {
  /// Returns whether a shared connection was already in the pool before this checkout began.
  fn is_shared_reused(&self, kept: &Kept<P::Shared>) -> bool {
    let Some((started, epoch)) = self.started else {
      return false;
    };
    kept.born < started || (kept.born == started && kept.born_epoch <= epoch)
  }

  /// Looks up the origin slot (retrying if retired) and runs `pool.checkout` together with any
  /// required `pool.wait` in one critical section.
  fn step_ask(&self, now: Instant, waker: &Waker) -> (Arc<Slot<P>>, NextAction<P>) {
    loop {
      let slot = self.inner.lookup_slot(self.to);
      let mut after = AfterLock::new();
      let action = {
        let mut guard = slot.lock_state();
        let state = &mut *guard;
        if state.retired {
          None
        } else {
          let idle_before = state.pool.idle();
          let mut answer = state.pool.checkout(now, self.want);
          if let Checkout::Go(Go::Take(pooled)) = &mut answer {
            pooled.used = true;
          }
          let action =
            handle_checkout_in_lock(state, None, self.want, answer, None, waker, &mut after);
          finish_cs(state, self.inner, now, idle_before, &mut after);
          Some(action)
        }
      };
      if let Some(action) = action {
        after.run(&slot, self.inner);
        return (slot, action);
      }
    }
  }

  /// Locks the slot to inspect the waiter entry, stores the waker if empty, and checks
  /// `pool_wait` outside of the lock.
  fn step_wait(&mut self, slot: Arc<Slot<P>>, key: usize, cx: &mut Context<'_>) -> WaitStep<P> {
    let now = T::now();
    let mut after = AfterLock::new();
    let gift = {
      let mut guard = slot.lock_state();
      let state = &mut *guard;
      let idle_before = state.pool.idle();
      let taken = state.entries.get_mut(key).and_then(|entry| {
        let go = entry.given.take()?;
        let err = entry.error.take();
        Some((go, err))
      });
      let gift = if let Some((go, err)) = taken {
        Some(handle_checkout_in_lock(
          state,
          Some(key),
          self.want,
          Checkout::Go(go),
          err,
          cx.waker(),
          &mut after,
        ))
      } else {
        if let Some(entry) = state.entries.get_mut(key) {
          park_waker(&mut entry.waker, cx.waker(), &mut after.dropped_wakers);
        }
        None
      };
      finish_cs(state, self.inner, now, idle_before, &mut after);
      gift
    };
    after.run(&slot, self.inner);

    if let Some(action) = gift {
      return WaitStep::Next(slot, action);
    }

    self.check_wait_timeout(slot, key, cx)
  }

  /// Polls `pool_wait` outside of any lock; on expiry, locks the slot, cancels `key`, and checks
  /// the entry once more so a gift arriving at the timeout instant is never lost.
  fn check_wait_timeout(
    &mut self,
    slot: Arc<Slot<P>>,
    key: usize,
    cx: &mut Context<'_>,
  ) -> WaitStep<P> {
    let Some(deadline) = self.deadline else {
      return WaitStep::Pending(slot, key);
    };
    if !self.sleep_fired {
      let sleep = self
        .sleep
        .get_or_insert_with(|| Box::pin(T::sleep_until(deadline)));
      if sleep.as_mut().poll(cx).is_pending() {
        return WaitStep::Pending(slot, key);
      }
      self.sleep = None;
      self.sleep_fired = true;
    }

    let now = T::now();
    let mut after = AfterLock::new();
    let gift = {
      let mut guard = slot.lock_state();
      let state = &mut *guard;
      let idle_before = state.pool.idle();
      state.pool.cancel(key);
      let taken = state.entries.get_mut(key).and_then(|entry| {
        let go = entry.given.take()?;
        let err = entry.error.take();
        Some((go, err))
      });
      let gift = if let Some((go, err)) = taken {
        Some(handle_checkout_in_lock(
          state,
          Some(key),
          self.want,
          Checkout::Go(go),
          err,
          cx.waker(),
          &mut after,
        ))
      } else {
        if let Some(entry) = state.entries.try_remove(key)
          && let Some(waker) = entry.waker
        {
          after.dropped_wakers.push(waker);
        }
        None
      };
      finish_cs(state, self.inner, now, idle_before, &mut after);
      gift
    };
    after.run(&slot, self.inner);

    match gift {
      Some(action) => WaitStep::Next(slot, action),
      None => WaitStep::TimedOut,
    }
  }

  /// Polls an exclusive connection once outside of all locks; if spoiled, closes it, frees its
  /// permit, and calls `pool.again` so this request keeps its turn.
  fn step_check_exclusive(
    &self,
    slot: Arc<Slot<P>>,
    mut pooled: Pooled<P::Exclusive>,
    cx: &mut Context<'_>,
  ) -> CheckResult<P> {
    if pooled.connection.poll_spoiled(cx).is_pending() {
      let Pooled {
        connection,
        permit,
        used,
        hint,
        mark,
      } = pooled;
      // Clear any stale mark set before this checkout inspected the socket.
      let _ = mark.take();
      let home = Home::new(Weak::clone(&slot.self_any), permit, used, hint, mark);
      return CheckResult::Ready(Lease::Exclusive { connection, home });
    }

    // Dead: close connection first, then return permit, then call `pool.again`.
    pooled.close();

    let now = T::now();
    let mut after = AfterLock::new();
    let action = {
      let mut guard = slot.lock_state();
      let state = &mut *guard;
      let idle_before = state.pool.idle();
      let mut answer = {
        let mut tell =
          |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after, self.inner);
        state.pool.again(now, self.want, &mut tell)
      };
      if let Checkout::Go(Go::Take(pooled)) = &mut answer {
        pooled.used = true;
      }
      let action =
        handle_checkout_in_lock(state, None, self.want, answer, None, cx.waker(), &mut after);
      finish_cs(state, self.inner, now, idle_before, &mut after);
      action
    };
    after.run(&slot, self.inner);
    CheckResult::Again(slot, action)
  }

  /// Obtains a permit (from `replaced` or `acquire_permit`), starts `Protocol::connect`, or
  /// settles a permit shortage (`PoolFull`) as a failed dial.
  fn enter_dial(
    &mut self,
    slot: Arc<Slot<P>>,
    key: usize,
    beside: bool,
    replaced: Option<Pooled<P::Exclusive>>,
    cx: &mut Context<'_>,
  ) -> Option<(Arc<Slot<P>>, NextAction<P>)> {
    let mut guard = DialGuard::new(Arc::downgrade(&slot), self.want, Some(key), None);
    let permit = if let Some(pooled) = replaced {
      let Pooled {
        connection, permit, ..
      } = pooled;
      drop(connection);
      Some(permit)
    } else {
      let now = T::now();
      self.inner.acquire_permit(now)
    };

    let Some(permit) = permit else {
      let err = Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed);
      let action = settle_dial_owner::<T, P>(&slot, self.inner, guard, Err(err), cx.waker());
      return Some((slot, action));
    };

    guard.permit = Some(permit);
    guard.janitor = self.inner.janitor_here::<T>();
    let connect = self.inner.protocol.connect(self.to, self.want.at_most());
    self.state = CheckoutState::Dialing {
      connect,
      guard,
      slot,
      beside,
    };
    None
  }

  /// Checks the `Beside` waiter entry (detaching the dial if a gift arrived) and polls the
  /// in-flight connect future.
  fn step_dial(
    &self,
    mut connect: BoxConnect<P>,
    mut guard: DialGuard<P>,
    slot: Arc<Slot<P>>,
    beside: bool,
    cx: &mut Context<'_>,
  ) -> DialStep<P> {
    if beside && let Some(key) = guard.key {
      let now = T::now();
      let mut after = AfterLock::new();
      let gift = {
        let mut state_guard = slot.lock_state();
        let state = &mut *state_guard;
        let idle_before = state.pool.idle();
        let taken = state.entries.get_mut(key).and_then(|entry| {
          let go = entry.given.take()?;
          let err = entry.error.take();
          Some((go, err))
        });
        let gift = if let Some((go, err)) = taken {
          Some(handle_checkout_in_lock(
            state,
            Some(key),
            self.want,
            Checkout::Go(go),
            err,
            cx.waker(),
            &mut after,
          ))
        } else {
          if let Some(entry) = state.entries.get_mut(key) {
            park_waker(&mut entry.waker, cx.waker(), &mut after.dropped_wakers);
          }
          None
        };
        finish_cs(state, self.inner, now, idle_before, &mut after);
        gift
      };
      after.run(&slot, self.inner);

      if let Some(action) = gift {
        // A connection arrived while this request dialled: move the dial to its own task holding
        // the slot weakly, and continue with what was given.
        guard.key = None;
        T::spawn(LooseDial::new(connect, guard));
        return DialStep::Next(slot, action);
      }
    }

    match connect.as_mut().poll(cx) {
      Poll::Pending => DialStep::Pending {
        connect,
        guard,
        slot,
        beside,
      },
      Poll::Ready(result) => {
        drop(connect);
        let action = settle_dial_owner::<T, P>(&slot, self.inner, guard, result, cx.waker());
        DialStep::Next(slot, action)
      }
    }
  }
}

impl<T: Tasks, P: Protocol> Future for CheckoutFuture<'_, T, P> {
  type Output = Result<Lease<P>, Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    let mut pending_action: Option<(Arc<Slot<P>>, NextAction<P>)> = None;

    loop {
      if let Some((slot, action)) = pending_action.take() {
        match action {
          NextAction::CheckExclusive(pooled) => match this.step_check_exclusive(slot, pooled, cx) {
            CheckResult::Ready(lease) => {
              this.state = CheckoutState::Done;
              return Poll::Ready(Ok(lease));
            }
            CheckResult::Again(slot, next) => {
              pending_action = Some((slot, next));
              continue;
            }
          },
          NextAction::ReadyShared(kept) => {
            let reused = this.is_shared_reused(&kept);
            let connection = kept.handle;
            this.state = CheckoutState::Done;
            return Poll::Ready(Ok(Lease::Shared { connection, reused }));
          }
          NextAction::Wait { key } => match this.check_wait_timeout(slot, key, cx) {
            WaitStep::Pending(slot, key) => {
              this.state = CheckoutState::Waiting { slot, key };
              return Poll::Pending;
            }
            WaitStep::TimedOut => {
              this.state = CheckoutState::Done;
              return Poll::Ready(Err(Error::new(
                ErrorKind::Timeout(Phase::PoolWait),
                RetryClass::Unprocessed,
              )));
            }
            WaitStep::Next(slot, next) => {
              pending_action = Some((slot, next));
              continue;
            }
          },
          NextAction::Dial {
            key,
            beside,
            replaced,
          } => {
            if let Some((slot, next)) = this.enter_dial(slot, key, beside, replaced, cx) {
              pending_action = Some((slot, next));
            }
            continue;
          }
          NextAction::Fail(err) => {
            this.state = CheckoutState::Done;
            return Poll::Ready(Err(err));
          }
        }
      }

      match mem::replace(&mut this.state, CheckoutState::Done) {
        CheckoutState::Start => {
          let now = T::now();
          let epoch = this.inner.shared_epoch();
          this.started = Some((now, epoch));
          this.deadline = this.inner.pool_wait.and_then(|d| now.checked_add(d));
          this.inner.ensure_janitor::<T>();
          let (slot, action) = this.step_ask(now, cx.waker());
          pending_action = Some((slot, action));
        }
        CheckoutState::Waiting { slot, key } => match this.step_wait(slot, key, cx) {
          WaitStep::Pending(slot, key) => {
            this.state = CheckoutState::Waiting { slot, key };
            return Poll::Pending;
          }
          WaitStep::TimedOut => {
            return Poll::Ready(Err(Error::new(
              ErrorKind::Timeout(Phase::PoolWait),
              RetryClass::Unprocessed,
            )));
          }
          WaitStep::Next(slot, action) => {
            pending_action = Some((slot, action));
          }
        },
        CheckoutState::Dialing {
          connect,
          guard,
          slot,
          beside,
        } => match this.step_dial(connect, guard, slot, beside, cx) {
          DialStep::Pending {
            connect,
            guard,
            slot,
            beside,
          } => {
            this.state = CheckoutState::Dialing {
              connect,
              guard,
              slot,
              beside,
            };
            return Poll::Pending;
          }
          DialStep::Next(slot, action) => {
            pending_action = Some((slot, action));
          }
        },
        CheckoutState::Done => {
          return Poll::Ready(Err(Error::new(
            ErrorKind::Internal,
            RetryClass::Unprocessed,
          )));
        }
      }
    }
  }
}

/// Guard answering for an in-flight dial on drop, both inside [`CheckoutFuture`] and after moving
/// to [`LooseDial`].
struct DialGuard<P: Protocol> {
  slot: Weak<Slot<P>>,
  want: Want,
  key: Option<usize>,
  permit: Option<Permit>,
  /// The number of the janitor that may run the dial, or 0. It is on the same runtime.
  janitor: u32,
  stage: Stage,
}

/// What a dial counts as in the machine.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
  UnderWay,
  Late,
  Over,
}

impl<P: Protocol> DialGuard<P> {
  fn new(slot: Weak<Slot<P>>, want: Want, key: Option<usize>, permit: Option<Permit>) -> Self {
    Self {
      slot,
      want,
      key,
      permit,
      janitor: 0,
      stage: Stage::UnderWay,
    }
  }

  /// The request has gone. Whether its dial goes on for the pool: if the janitor can run it, and if
  /// there is room for another dial beside it.
  fn goes_on(&mut self, slot: &Arc<Slot<P>>, inner: &Inner<P>) -> bool {
    self.janitor != 0
      && inner.permits.is_one_left()
      && self.tell_machine(slot, inner, |pool, now, want, tell| {
        pool.goes_on(now, want, tell).then_some(Stage::Late)
      })
  }

  /// Takes the request's entry out of its slot, gives back what was in it, and says what becomes of
  /// the dial. `false`: the machine wants nothing of that, and the dial is what it was.
  fn tell_machine(
    &mut self,
    slot: &Arc<Slot<P>>,
    inner: &Inner<P>,
    tells: impl FnOnce(
      &mut Machine<P>,
      Instant,
      Want,
      &mut dyn FnMut(usize, PoolGo<P>),
    ) -> Option<Stage>,
  ) -> bool {
    let now = (inner.now)();
    let mut after = AfterLock::new();
    let mut k3: Option<(Arc<Mark>, Option<Instant>)> = None;

    let stage = {
      let mut guard = slot.lock_state();
      let state = &mut *guard;
      let idle_before = state.pool.idle();

      if let Some(key) = self.key.take() {
        state.pool.cancel(key);
        k3 = cleanup_entry_in_lock(state, inner, now, self.want, key, &mut after);
      }

      let stage = {
        let mut tell =
          |waiter, go| tell_waiter(&mut state.entries, waiter, go, None, &mut after, inner);
        tells(&mut state.pool, now, self.want, &mut tell)
      };

      finish_cs(state, inner, now, idle_before, &mut after);
      if let Some((mark, _)) = &k3 {
        if state.pool.idle() == 0 || after.will_close_mark(mark) {
          k3 = None;
        } else {
          k3 = Some((Arc::clone(mark), state.pool.deadline()));
        }
      }
      stage
    };
    if let Some(stage) = stage {
      self.stage = stage;
    }

    after.run(slot, inner);
    if let Some((mark, deadline)) = k3 {
      after_park_idle(inner, now, &mark, deadline);
    }
    stage.is_some()
  }

  /// Disarms the guard when the dial finishes and hands out its fields.
  fn disarm(mut self) -> (Weak<Slot<P>>, Want, Option<usize>, Option<Permit>) {
    self.stage = Stage::Over;
    (
      mem::take(&mut self.slot),
      self.want,
      self.key.take(),
      self.permit.take(),
    )
  }
}

impl<P: Protocol> Drop for DialGuard<P> {
  fn drop(&mut self) {
    let stage = mem::replace(&mut self.stage, Stage::Over);
    if stage == Stage::Over {
      return;
    }
    // Return the permit before locking the slot so woken waiters see it immediately.
    drop(self.permit.take());

    let Some(slot) = self.slot.upgrade() else {
      return;
    };
    let Some(inner) = slot.inner.upgrade() else {
      return;
    };
    self.tell_machine(&slot, &inner, |pool, now, want, tell| {
      if stage == Stage::Late {
        // Nobody gets a connection here, so none can come back.
        let _ = pool.late_dialed(now, want, Dialed::Failed, tell);
      } else {
        pool.gave_up(now, want, tell);
      }
      Some(Stage::Over)
    });
  }
}

/// A dial without a request: a task of its own if the request has got something else meanwhile, and
/// inside of a [`LateDial`] if it has gone.
///
/// The two are not run in the same way. Of the first kind there can be as many as there are
/// requests, and each is under way for those who wait. The janitor would have to do their handshakes
/// one after another.
struct LooseDial<P: Protocol> {
  connect: Option<BoxConnect<P>>,
  guard: Option<DialGuard<P>>,
}

impl<P: Protocol> LooseDial<P> {
  fn new(connect: BoxConnect<P>, guard: DialGuard<P>) -> Self {
    Self {
      connect: Some(connect),
      guard: Some(guard),
    }
  }
}

impl<P: Protocol> Future for LooseDial<P> {
  type Output = ();

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    let this = self.get_mut();
    let Some(connect) = this.connect.as_mut() else {
      return Poll::Ready(());
    };
    match connect.as_mut().poll(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(result) => {
        // Drop the finished connect future before settling the dial under the slot lock.
        this.connect = None;
        if let Some(guard) = this.guard.take() {
          settle_loose_dial::<P>(guard, result);
        }
        Poll::Ready(())
      }
    }
  }
}

/// A dial that goes on for the pool after its request has gone. The janitor runs it.
///
/// If it is dropped the dial ends, and nobody hears of that.
pub(super) struct LateDial<P: Protocol> {
  dial: LooseDial<P>,
  /// The janitor that may run it.
  janitor: u32,
  until: Option<Instant>,
  /// Its waker. Set from the start, so that the janitor polls it once.
  mark: Arc<Mark>,
}

impl<P: Protocol> LateDial<P> {
  fn new(connect: BoxConnect<P>, guard: DialGuard<P>, inner: &Inner<P>) -> Self {
    Self {
      janitor: guard.janitor,
      dial: LooseDial::new(connect, guard),
      until: (inner.now)().checked_add(LATE),
      mark: Mark::new_set(Arc::clone(&inner.janitor)),
    }
  }

  /// The number of the janitor that may run it.
  pub(super) fn janitor(&self) -> u32 {
    self.janitor
  }

  /// When its time is over.
  pub(super) fn until(&self) -> Option<Instant> {
    self.until
  }

  /// Polls it if it was woken. `true`: it is over, by itself or by its clock, and is to be dropped.
  pub(super) fn poll(&mut self, now: Instant) -> bool {
    if self.mark.take() {
      let waker = Waker::from(Arc::clone(&self.mark));
      let mut cx = Context::from_waker(&waker);
      if Pin::new(&mut self.dial).poll(&mut cx).is_ready() {
        return true;
      }
    }
    self.until.is_some_and(|until| until <= now)
  }
}

/// Processes a `Checkout` answer inside the slot's critical section.
fn handle_checkout_in_lock<P: Protocol>(
  state: &mut State<P>,
  existing_key: Option<usize>,
  want: Want,
  answer: Checkout<Pooled<P::Exclusive>, Kept<P::Shared>>,
  error: Option<Error>,
  waker: &Waker,
  after: &mut AfterLock<P>,
) -> NextAction<P> {
  let remove_entry = |entries: &mut slab::Slab<Entry<P>>, dropped: &mut Vec<Waker>| {
    if let Some(key) = existing_key
      && let Some(entry) = entries.try_remove(key)
      && let Some(old) = entry.waker
    {
      dropped.push(old);
    }
  };

  match answer {
    Checkout::Go(Go::Take(pooled)) => {
      remove_entry(&mut state.entries, &mut after.dropped_wakers);
      NextAction::CheckExclusive(pooled)
    }
    Checkout::Go(Go::Share(kept)) => {
      remove_entry(&mut state.entries, &mut after.dropped_wakers);
      NextAction::ReadyShared(kept)
    }
    Checkout::Go(go @ (Go::Dial | Go::Replace(_))) => {
      let replaced = match go {
        Go::Replace(pooled) => Some(pooled),
        _ => None,
      };
      let beside = state.pool.is_exclusive(want);
      let key = match existing_key {
        Some(key) => {
          if let Some(entry) = state.entries.get_mut(key) {
            if beside {
              park_waker(&mut entry.waker, waker, &mut after.dropped_wakers);
            } else if let Some(old) = entry.waker.take() {
              after.dropped_wakers.push(old);
            }
          }
          key
        }
        None => {
          let initial_waker = beside.then(|| waker.clone());
          state.entries.insert(Entry::new(initial_waker))
        }
      };
      if beside {
        state.pool.wait(want, WaitsFor::Beside, key);
      }
      NextAction::Dial {
        key,
        beside,
        replaced,
      }
    }
    Checkout::Go(Go::Fail) => {
      remove_entry(&mut state.entries, &mut after.dropped_wakers);
      let err = error.unwrap_or_else(|| Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
      NextAction::Fail(err)
    }
    Checkout::Wait(reason) => {
      let key = match existing_key {
        Some(key) => {
          if let Some(entry) = state.entries.get_mut(key) {
            park_waker(&mut entry.waker, waker, &mut after.dropped_wakers);
          }
          key
        }
        None => state.entries.insert(Entry::new(Some(waker.clone()))),
      };
      state.pool.wait(want, reason, key);
      NextAction::Wait { key }
    }
    Checkout::Full => {
      remove_entry(&mut state.entries, &mut after.dropped_wakers);
      NextAction::Fail(Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed))
    }
  }
}

/// Prepared dial outcome ready to pass into `pool.dialed` under the slot lock.
struct PreparedDial<P: Protocol> {
  outcome: Dialed<Pooled<P::Exclusive>, Kept<P::Shared>>,
  error: Option<Error>,
  exclusive_mark: Option<Arc<Mark>>,
  is_shared: bool,
}

/// Polls an exclusive connection once outside of all locks with its `mark` as the waker so the
/// runtime monitors the socket for peer closure (RFC 9112 §9.5:
/// "Implementations SHOULD constantly monitor open connections for a received closure signal").
///
/// Returns `true` if the connection is already spoiled.
pub(super) fn poll_spoiled_with_mark<X: Exclusive>(connection: &mut X, mark: &Arc<Mark>) -> bool {
  let waker = Waker::from(Arc::clone(mark));
  let mut cx = Context::from_waker(&waker);
  connection.poll_spoiled(&mut cx).is_ready()
}

/// Prepares a completed dial result outside of all locks (returning the permit on failure,
/// registering the mark on an exclusive connection, and marking a shared connection).
fn prepare_dial_outcome<P: Protocol>(
  inner: &Inner<P>,
  now: Instant,
  permit: Option<Permit>,
  result: Result<Established<P>, Error>,
) -> PreparedDial<P> {
  match result {
    Err(err) => {
      drop(permit);
      PreparedDial {
        outcome: Dialed::Failed,
        error: Some(err),
        exclusive_mark: None,
        is_shared: false,
      }
    }
    Ok(Established::Exclusive(mut connection)) => {
      let Some(permit) = permit else {
        drop(connection);
        return PreparedDial {
          outcome: Dialed::Failed,
          error: Some(Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed)),
          exclusive_mark: None,
          is_shared: false,
        };
      };
      let mark = Mark::new(Arc::clone(&inner.janitor));
      if poll_spoiled_with_mark(&mut connection, &mark) {
        drop(connection);
        drop(permit);
        return PreparedDial {
          outcome: Dialed::Failed,
          error: Some(Error::new(ErrorKind::Closed, RetryClass::Unprocessed)),
          exclusive_mark: None,
          is_shared: false,
        };
      }
      PreparedDial {
        outcome: Dialed::Exclusive(Pooled {
          connection,
          permit,
          used: false,
          hint: None,
          mark: Arc::clone(&mark),
        }),
        error: None,
        exclusive_mark: Some(mark),
        is_shared: false,
      }
    }
    Ok(Established::Shared(handle)) => {
      let Some(permit) = permit else {
        drop(handle);
        return PreparedDial {
          outcome: Dialed::Failed,
          error: Some(Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed)),
          exclusive_mark: None,
          is_shared: false,
        };
      };
      let born_epoch = inner.next_shared_epoch();
      let mark = Mark::new_set(Arc::clone(&inner.janitor));
      PreparedDial {
        outcome: Dialed::Shared(Kept {
          handle,
          permit: Arc::new(permit),
          born: now,
          born_epoch,
          mark,
        }),
        error: None,
        exclusive_mark: None,
        is_shared: true,
      }
    }
  }
}

/// Settles a finished dial for the originating checkout future.
fn settle_dial_owner<T: Tasks, P: Protocol>(
  slot: &Arc<Slot<P>>,
  inner: &Inner<P>,
  guard: DialGuard<P>,
  result: Result<Established<P>, Error>,
  waker: &Waker,
) -> NextAction<P> {
  let (_slot_weak, want, key, permit) = guard.disarm();
  let now = T::now();
  let prepared = prepare_dial_outcome(inner, now, permit, result);

  let mut after = AfterLock::new();
  let mut wake_janitor_for_shared = false;
  let mut k3: Option<(Arc<Mark>, Option<Instant>)> = None;

  let action = {
    let mut state_guard = slot.lock_state();
    let state = &mut *state_guard;
    let idle_before = state.pool.idle();

    let given_meanwhile = key.and_then(|k| {
      let entry = state.entries.get_mut(k)?;
      let go = entry.given.take()?;
      let err = entry.error.take();
      Some((k, go, err))
    });

    let was_exclusive = matches!(prepared.outcome, Dialed::Exclusive(_));
    let action = if let Some((k, go, err)) = given_meanwhile {
      let mut fresh_exclusive = was_exclusive;
      let mut settled = {
        let mut tell = |waiter, order| {
          if fresh_exclusive && matches!(order, Go::Take(_)) {
            fresh_exclusive = false;
            tell_waiter_fresh(
              &mut state.entries,
              waiter,
              order,
              prepared.error.as_ref(),
              &mut after,
              inner,
            );
          } else {
            tell_waiter(
              &mut state.entries,
              waiter,
              order,
              prepared.error.as_ref(),
              &mut after,
              inner,
            );
          }
        };
        state
          .pool
          .dialed(now, want, None, prepared.outcome, &mut tell)
      };
      if let Some(surplus) = settled.surplus() {
        after.close_shared.push(surplus);
      } else if prepared.is_shared {
        wake_janitor_for_shared = true;
      }
      if state.pool.idle() > idle_before
        && let Some(mark) = prepared.exclusive_mark
      {
        k3 = Some((mark, None));
      }
      handle_checkout_in_lock(
        state,
        Some(k),
        want,
        Checkout::Go(go),
        err,
        waker,
        &mut after,
      )
    } else {
      let mut settled = {
        let mut tell = |waiter, order| {
          tell_waiter(
            &mut state.entries,
            waiter,
            order,
            prepared.error.as_ref(),
            &mut after,
            inner,
          );
        };
        state
          .pool
          .dialed(now, want, key, prepared.outcome, &mut tell)
      };
      if let Some(surplus) = settled.surplus() {
        after.close_shared.push(surplus);
      } else if prepared.is_shared {
        wake_janitor_for_shared = true;
      }
      if state.pool.idle() > idle_before
        && let Some(mark) = prepared.exclusive_mark
      {
        k3 = Some((mark, None));
      }
      match settled.next() {
        Some(mut next) => {
          if !was_exclusive && let Checkout::Go(Go::Take(pooled)) = &mut next {
            pooled.used = true;
          }
          handle_checkout_in_lock(state, key, want, next, prepared.error, waker, &mut after)
        }
        None => {
          if let Some(k) = key
            && let Some(entry) = state.entries.try_remove(k)
            && let Some(old) = entry.waker
          {
            after.dropped_wakers.push(old);
          }
          NextAction::Fail(
            prepared
              .error
              .unwrap_or_else(|| Error::new(ErrorKind::Internal, RetryClass::Unprocessed)),
          )
        }
      }
    };

    finish_cs(state, inner, now, idle_before, &mut after);
    if let Some((mark, _)) = &k3 {
      if state.pool.idle() == 0 || after.will_close_mark(mark) {
        k3 = None;
      } else {
        k3 = Some((Arc::clone(mark), state.pool.deadline()));
      }
    }
    action
  };

  after.run(slot, inner);
  if wake_janitor_for_shared {
    inner.janitor.wake();
  }
  if let Some((mark, deadline)) = k3 {
    after_park_idle(inner, now, &mark, deadline);
  }
  action
}

/// Settles a dial without a request.
fn settle_loose_dial<P: Protocol>(guard: DialGuard<P>, result: Result<Established<P>, Error>) {
  let is_late = guard.stage == Stage::Late;
  let (slot_weak, want, _key, permit) = guard.disarm();
  let Some(slot) = slot_weak.upgrade() else {
    drop(result);
    drop(permit);
    return;
  };
  let Some(inner) = slot.inner.upgrade() else {
    drop(result);
    drop(permit);
    return;
  };

  let now = (inner.now)();
  let prepared = prepare_dial_outcome(&inner, now, permit, result);

  let mut after = AfterLock::new();
  let mut wake_janitor_for_shared = false;
  let mut k3: Option<(Arc<Mark>, Option<Instant>)> = None;

  {
    let mut state_guard = slot.lock_state();
    let state = &mut *state_guard;
    let idle_before = state.pool.idle();

    let mut fresh_exclusive = matches!(prepared.outcome, Dialed::Exclusive(_));
    let surplus = {
      let mut tell = |waiter, order| {
        if fresh_exclusive && matches!(order, Go::Take(_)) {
          fresh_exclusive = false;
          tell_waiter_fresh(
            &mut state.entries,
            waiter,
            order,
            prepared.error.as_ref(),
            &mut after,
            &inner,
          );
        } else {
          tell_waiter(
            &mut state.entries,
            waiter,
            order,
            prepared.error.as_ref(),
            &mut after,
            &inner,
          );
        }
      };
      let pool = &mut state.pool;
      if is_late {
        pool.late_dialed(now, want, prepared.outcome, &mut tell)
      } else {
        pool
          .dialed(now, want, None, prepared.outcome, &mut tell)
          .surplus()
      }
    };
    if let Some(surplus) = surplus {
      after.close_shared.push(surplus);
    } else if prepared.is_shared {
      wake_janitor_for_shared = true;
    }
    if state.pool.idle() > idle_before
      && let Some(mark) = prepared.exclusive_mark
    {
      k3 = Some((mark, None));
    }

    finish_cs(state, &inner, now, idle_before, &mut after);
    if let Some((mark, _)) = &k3 {
      if state.pool.idle() == 0 || after.will_close_mark(mark) {
        k3 = None;
      } else {
        k3 = Some((Arc::clone(mark), state.pool.deadline()));
      }
    }
  }

  after.run(&slot, &inner);
  if wake_janitor_for_shared {
    inner.janitor.wake();
  }
  if let Some((mark, deadline)) = k3 {
    after_park_idle(&inner, now, &mark, deadline);
  }
}

/// Cancels a dropped waiter and returns any gift found in its entry.
fn drop_waiter<P: Protocol>(slot: &Arc<Slot<P>>, inner: &Inner<P>, want: Want, key: usize) {
  let now = (inner.now)();
  let mut after = AfterLock::new();

  let post_park = {
    let mut guard = slot.lock_state();
    let state = &mut *guard;
    let idle_before = state.pool.idle();

    state.pool.cancel(key);
    let mut post_park = cleanup_entry_in_lock(state, inner, now, want, key, &mut after);

    finish_cs(state, inner, now, idle_before, &mut after);
    if let Some((mark, _)) = &post_park {
      if state.pool.idle() == 0 || after.will_close_mark(mark) {
        post_park = None;
      } else {
        post_park = Some((Arc::clone(mark), state.pool.deadline()));
      }
    }
    post_park
  };

  after.run(slot, inner);
  if let Some((mark, deadline)) = post_park {
    after_park_idle(inner, now, &mark, deadline);
  }
}

/// Removes `key` from `state.entries` and hands back any gift left inside it.
fn cleanup_entry_in_lock<P: Protocol>(
  state: &mut State<P>,
  inner: &Inner<P>,
  now: Instant,
  want: Want,
  key: usize,
  after: &mut AfterLock<P>,
) -> Option<(Arc<Mark>, Option<Instant>)> {
  let entry = state.entries.try_remove(key)?;
  if let Some(waker) = entry.waker {
    after.dropped_wakers.push(waker);
  }
  let given = entry.given?;

  #[cfg(all(test, fulmar_loom))]
  if inner.faults.drop_forgets_entry {
    match given {
      Go::Take(pooled) | Go::Replace(pooled) => after.close_exclusive.push(pooled),
      Go::Share(kept) => after.close_shared.push(kept),
      Go::Dial | Go::Fail => {}
    }
    return None;
  }

  match given {
    Go::Take(mut pooled) => {
      // No `poll_spoiled` re-registration is needed: nobody has polled this connection since it
      // was parked or dialled. Once re-parked, treat it as reused for the next checkout.
      pooled.used = true;
      let mark = Arc::clone(&pooled.mark);
      let hint = pooled.hint;
      let idle_before_park = state.pool.idle();
      let back = {
        let mut tell = |waiter, go| tell_waiter(&mut state.entries, waiter, go, None, after, inner);
        state.pool.park(now, pooled, hint, &mut tell)
      };
      if let Some(rejected) = back {
        after.close_exclusive.push(rejected);
        None
      } else if state.pool.idle() > idle_before_park {
        Some((mark, None))
      } else {
        None
      }
    }
    Go::Dial => {
      let mut tell = |waiter, go| tell_waiter(&mut state.entries, waiter, go, None, after, inner);
      state.pool.gave_up(now, want, &mut tell);
      None
    }
    Go::Replace(pooled) => {
      after.close_exclusive.push(pooled);
      let mut tell = |waiter, go| tell_waiter(&mut state.entries, waiter, go, None, after, inner);
      state.pool.gave_up(now, want, &mut tell);
      None
    }
    Go::Share(kept) => {
      after.close_shared.push(kept);
      None
    }
    Go::Fail => None,
  }
}

/// Parks a healthy exclusive connection back into its slot, or closes it if spoiled or if the pool
/// is gone.
pub(super) fn park_exclusive<P: Protocol>(
  slot_any: &Weak<dyn Any + Send + Sync>,
  mut connection: P::Exclusive,
  permit: Permit,
  hint: Option<Duration>,
  mark: &Arc<Mark>,
) {
  // Monitor the socket with its mark as waker before taking any lock.
  if poll_spoiled_with_mark(&mut connection, mark) {
    drop(connection);
    drop(permit);
    close_exclusive_in_slot::<P>(slot_any);
    return;
  }

  let Some(slot) = upgrade_slot::<P>(slot_any) else {
    drop(connection);
    drop(permit);
    return;
  };
  let Some(inner) = slot.inner.upgrade() else {
    drop(connection);
    drop(permit);
    return;
  };

  let now = (inner.now)();
  let pooled = Pooled {
    connection,
    permit,
    used: true,
    hint,
    mark: Arc::clone(mark),
  };

  // Park under the slot lock.
  let mut after = AfterLock::new();
  let post_park = {
    let mut guard = slot.lock_state();
    let state = &mut *guard;
    let idle_before = state.pool.idle();
    let back = {
      let mut tell =
        |waiter, go| tell_waiter(&mut state.entries, waiter, go, None, &mut after, &inner);
      state.pool.park(now, pooled, hint, &mut tell)
    };
    let went_idle = back.is_none() && state.pool.idle() > idle_before;
    if let Some(rejected) = back {
      after.close_exclusive.push(rejected);
    }
    finish_cs(state, &inner, now, idle_before, &mut after);
    if went_idle && state.pool.idle() > 0 && !after.will_close_mark(mark) {
      Some(state.pool.deadline())
    } else {
      None
    }
  };

  after.run(&slot, &inner);

  // Wake the janitor if needed and enforce global `max_idle`.
  if let Some(deadline) = post_park {
    after_park_idle(&inner, now, mark, deadline);
  }
}

/// Notifies the slot that a busy exclusive connection has closed (after the connection and its
/// permit have already been dropped).
pub(super) fn close_exclusive_in_slot<P: Protocol>(slot_any: &Weak<dyn Any + Send + Sync>) {
  let Some(slot) = upgrade_slot::<P>(slot_any) else {
    return;
  };
  let Some(inner) = slot.inner.upgrade() else {
    return;
  };

  let now = (inner.now)();
  let mut after = AfterLock::new();
  {
    let mut guard = slot.lock_state();
    let state = &mut *guard;
    let idle_before = state.pool.idle();
    {
      let mut tell =
        |waiter, go| tell_waiter(&mut state.entries, waiter, go, None, &mut after, &inner);
      state.pool.closed(now, &mut tell);
    }
    finish_cs(state, &inner, now, idle_before, &mut after);
  }
  after.run(&slot, &inner);
}

/// Runs after an exclusive connection has become idle in a slot: wakes the janitor if the mark
/// fired meanwhile or the deadline moved earlier, and enforces global `max_idle`.
fn after_park_idle<P: Protocol>(
  inner: &Inner<P>,
  now: Instant,
  mark: &Arc<Mark>,
  slot_deadline: Option<Instant>,
) {
  if mark.is_set() || inner.janitor.should_wake_for(slot_deadline) {
    inner.janitor.wake();
  }
  while inner.idle.load(Ordering::Acquire) > inner.limits.max_idle() {
    if !inner.evict_oldest_idle(now) {
      break;
    }
  }
}

/// Upgrades a type-erased weak slot pointer stored in [`Home`].
fn upgrade_slot<P: Protocol>(slot_any: &Weak<dyn Any + Send + Sync>) -> Option<Arc<Slot<P>>> {
  slot_any.upgrade()?.downcast::<Slot<P>>().ok()
}
