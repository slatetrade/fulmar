//! The background janitor task that monitors marked connections and enforces idle deadlines.

use super::{
  Tasks,
  state::{AfterLock, Inner, JanitorGuard, Mark, Slot, finish_cs, tell_waiter},
  sync::Ordering,
};
use crate::{Change, Exclusive, Protocol, SharedConnection};
use std::{
  future::Future,
  marker::PhantomData,
  pin::Pin,
  sync::{Arc, Weak},
  task::{Context, Poll, Waker},
  time::Instant,
};

impl<P: Protocol> Inner<P> {
  /// Starts the janitor task if none is running yet.
  pub(super) fn ensure_janitor<T: Tasks>(self: &Arc<Self>) {
    if !self.janitor.running.load(Ordering::Acquire)
      && self
        .janitor
        .running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
      let guard = JanitorGuard::new(Arc::clone(&self.janitor));
      T::spawn(JanitorFuture::<T, P>::new(Arc::downgrade(self), guard));
    }
  }
}

/// Long-lived task that closes spoiled or expired idle connections and processes shared connection
/// state transitions.
///
/// Holds the pool only weakly, upgrading for the duration of each sweep round so dropping the last
/// pool handle immediately closes idle connections and ends this task.
pub(super) struct JanitorFuture<T: Tasks, P: Protocol> {
  pool: Weak<Inner<P>>,
  sleep: Option<(Instant, Pin<Box<T::Sleep>>)>,
  guard: JanitorGuard,
  _tasks: PhantomData<fn() -> T>,
}

impl<T: Tasks, P: Protocol> JanitorFuture<T, P> {
  /// Creates a janitor future holding `pool` weakly and carrying `guard` to clear the running flag
  /// on completion or drop.
  pub(super) fn new(pool: Weak<Inner<P>>, guard: JanitorGuard) -> Self {
    Self {
      pool,
      sleep: None,
      guard,
      _tasks: PhantomData,
    }
  }

  /// Sweeps one origin slot: checks marked idle connections with `look`, expires overdue ones,
  /// polls marked shared connections outside of any lock, and returns the slot's earliest idle
  /// deadline.
  fn sweep_slot(slot: &Arc<Slot<P>>, inner: &Inner<P>, now: Instant) -> Option<Instant> {
    let mut marked_shared: Vec<(P::Shared, Arc<Mark>)> = Vec::new();
    let mut after = AfterLock::new();
    let mut deadline = {
      let mut guard = slot.lock_state();
      let state = &mut *guard;
      let idle_before = state.pool.idle();

      // Poll only idle connections whose mark is set, always passing the connection's own mark as
      // the waker so its `Watch` keeps notifying this mark on later events.
      loop {
        let spoiled = {
          let mut tell =
            |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after, inner);
          state.pool.look(
            now,
            |pooled| {
              if !pooled.mark.take() {
                return false;
              }
              let waker = Waker::from(Arc::clone(&pooled.mark));
              let mut mark_cx = Context::from_waker(&waker);
              pooled.connection.poll_spoiled(&mut mark_cx).is_ready()
            },
            &mut tell,
          )
        };
        match spoiled {
          Some(pooled) => after.close_exclusive.push(pooled),
          None => break,
        }
      }

      finish_cs(state, inner, now, idle_before, &mut after);

      for kept in state.pool.shared() {
        if kept.mark.take() {
          marked_shared.push((kept.handle.clone(), Arc::clone(&kept.mark)));
        }
      }

      state.pool.deadline()
    };

    after.run(slot, inner);

    if !marked_shared.is_empty() {
      deadline = Self::poll_marked_shared(slot, inner, marked_shared, deadline);
    }

    deadline
  }

  /// Polls each marked shared connection outside of all locks using its own mark as the waker,
  /// applying `Open`/`NotOpen` via `changed` and `Ended` via `ended`.
  fn poll_marked_shared(
    slot: &Arc<Slot<P>>,
    inner: &Inner<P>,
    marked: Vec<(P::Shared, Arc<Mark>)>,
    mut deadline: Option<Instant>,
  ) -> Option<Instant> {
    for (handle, mark) in marked {
      let waker = Waker::from(Arc::clone(&mark));
      let mut mark_cx = Context::from_waker(&waker);
      loop {
        match handle.poll_change(&mut mark_cx) {
          Poll::Pending => break,
          Poll::Ready(Change::Open | Change::NotOpen) => {
            let now = T::now();
            let mut after = AfterLock::new();
            deadline = {
              let mut guard = slot.lock_state();
              let state = &mut *guard;
              let idle_before = state.pool.idle();
              {
                let mut tell =
                  |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after, inner);
                state.pool.changed(now, &mut tell);
              }
              finish_cs(state, inner, now, idle_before, &mut after);
              state.pool.deadline()
            };
            after.run(slot, inner);
          }
          Poll::Ready(Change::Ended) => {
            let now = T::now();
            let mut after = AfterLock::new();
            deadline = {
              let mut guard = slot.lock_state();
              let state = &mut *guard;
              let idle_before = state.pool.idle();
              let ended = {
                let mut tell =
                  |key, go| tell_waiter(&mut state.entries, key, go, None, &mut after, inner);
                state
                  .pool
                  .ended(now, |kept| Arc::ptr_eq(&kept.mark, &mark), &mut tell)
              };
              if let Some(ended) = ended {
                after.close_shared.push(ended);
              }
              finish_cs(state, inner, now, idle_before, &mut after);
              state.pool.deadline()
            };
            after.run(slot, inner);
            // After `Ended`, `poll_change` is never called again.
            break;
          }
        }
      }
    }
    deadline
  }
}

impl<T: Tasks, P: Protocol> Future for JanitorFuture<T, P> {
  type Output = ();

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    let this = self.get_mut();
    loop {
      // Register the task waker and publish a wake-for-anything deadline before looking at any
      // slot, so a connection parked mid-round is never measured against a stale deadline.
      let janitor = &this.guard.janitor;
      janitor.waker.register_by_ref(cx.waker());
      janitor.publish_any();

      let Some(inner) = this.pool.upgrade() else {
        return Poll::Ready(());
      };

      #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
      janitor.note_round();

      let now = T::now();
      let slots = inner.snapshot_slots();
      let mut earliest: Option<Instant> = None;

      for slot in slots {
        if let Some(at) = Self::sweep_slot(&slot, &inner, now) {
          earliest = Some(earliest.map_or(at, |best| best.min(at)));
        }
      }

      janitor.publish_sleeping(earliest);
      drop(inner);

      if this.pool.strong_count() == 0 {
        return Poll::Ready(());
      }

      match earliest {
        Some(at) => {
          let needs_new = this.sleep.as_ref().is_none_or(|(target, _)| *target != at);
          if needs_new {
            this.sleep = Some((at, Box::pin(T::sleep_until(at))));
          }
          if let Some((_, sleep)) = &mut this.sleep
            && sleep.as_mut().poll(cx).is_ready()
          {
            this.sleep = None;
            continue;
          }
          return Poll::Pending;
        }
        None => {
          this.sleep = None;
          return Poll::Pending;
        }
      }
    }
  }
}
