//! The background janitor task that monitors marked connections, enforces idle deadlines, and runs
//! the dials whose requests have gone.

use super::{
  RuntimeId, Tasks,
  checkout::LateDial,
  state::{AfterLock, Inner, JanitorGuard, Mark, Slot, finish_cs, tell_waiter},
  sync::{self, Ordering},
};
use crate::{Change, Exclusive, Protocol, SharedConnection};
use std::{
  future::Future,
  marker::PhantomData,
  mem,
  pin::Pin,
  sync::{Arc, Weak},
  task::{Context, Poll, Waker},
  time::Instant,
};

/// The way of a dial `D` whose request has gone to the janitor. It is open as long as one runs.
///
/// A dial has the number of the janitor on whose runtime it was begun, and no other one takes it: on
/// tokio a dial of a runtime that has ended panics when it is polled.
pub(super) struct Handover<D> {
  /// The number of the last janitor. The first one is 1.
  janitor: u32,
  runtime: Option<RuntimeId>,
  is_open: bool,
  dials: Vec<D>,
}

impl<D> Handover<D> {
  pub(super) fn new() -> Self {
    Self {
      janitor: 0,
      runtime: None,
      is_open: false,
      dials: Vec::new(),
    }
  }
}

impl<P: Protocol> Inner<P> {
  /// The number of the janitor if one runs on this runtime, and 0 otherwise.
  pub(super) fn janitor_here<T: Tasks>(&self) -> u32 {
    let here = T::runtime();
    let handover = sync::lock(&self.handover);
    if handover.is_open && handover.runtime == here {
      handover.janitor
    } else {
      0
    }
  }

  /// Gives a dial to its janitor. If that one has ended meanwhile, the dial ends here.
  pub(super) fn hand_over(&self, dial: LateDial<P>) {
    let mut handover = sync::lock(&self.handover);
    if handover.is_open && handover.janitor == dial.janitor() {
      handover.dials.push(dial);
      drop(handover);
      self.janitor.wake();
    } else {
      drop(handover);
      drop(dial);
    }
  }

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
      let here = T::runtime();
      {
        let mut handover = sync::lock(&self.handover);
        handover.janitor = handover.janitor.wrapping_add(1).max(1);
        handover.runtime = here;
        handover.is_open = true;
      }
      T::spawn(JanitorFuture::<T, P>::new(Arc::downgrade(self), guard));
    }
  }
}

/// Long-lived task that closes spoiled or expired idle connections, processes shared connection
/// state transitions, and runs late dials.
///
/// Holds the pool only weakly, upgrading for the duration of each sweep round so dropping the last
/// pool handle immediately closes idle connections and ends this task. The late dials end with it.
pub(super) struct JanitorFuture<T: Tasks, P: Protocol> {
  pool: Weak<Inner<P>>,
  sleep: Option<(Instant, Pin<Box<T::Sleep>>)>,
  late: Vec<LateDial<P>>,
  guard: JanitorGuard,
  _tasks: PhantomData<fn() -> T>,
}

impl<T: Tasks, P: Protocol> Drop for JanitorFuture<T, P> {
  fn drop(&mut self) {
    if let Some(inner) = self.pool.upgrade() {
      // Before the next janitor can start: that needs the guard to be gone.
      let left = {
        let mut handover = sync::lock(&inner.handover);
        handover.is_open = false;
        mem::take(&mut handover.dials)
      };
      drop(left);
    }
  }
}

impl<T: Tasks, P: Protocol> JanitorFuture<T, P> {
  /// Creates a janitor future holding `pool` weakly and carrying `guard` to clear the running flag
  /// on completion or drop.
  pub(super) fn new(pool: Weak<Inner<P>>, guard: JanitorGuard) -> Self {
    Self {
      pool,
      sleep: None,
      late: Vec::new(),
      guard,
      _tasks: PhantomData,
    }
  }

  /// Takes over the dials that have come, polls those that were woken, and ends those whose time is
  /// over. Returns when the next one's is.
  fn run_late(&mut self, inner: &Inner<P>, now: Instant) -> Option<Instant> {
    self.late.append(&mut sync::lock(&inner.handover).dials);
    self.late.retain_mut(|dial| !dial.poll(now));
    self.late.iter().filter_map(LateDial::until).min()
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
      this.guard.janitor.waker.register_by_ref(cx.waker());
      this.guard.janitor.publish_any();

      let Some(inner) = this.pool.upgrade() else {
        return Poll::Ready(());
      };

      #[cfg(all(test, not(fulmar_loom), any(feature = "tokio", feature = "smol")))]
      this.guard.janitor.note_round();

      let now = T::now();
      let mut earliest = this.run_late(&inner, now);
      let slots = inner.snapshot_slots();

      for slot in slots {
        if let Some(at) = Self::sweep_slot(&slot, &inner, now) {
          earliest = Some(earliest.map_or(at, |best| best.min(at)));
        }
      }

      this.guard.janitor.publish_sleeping(earliest);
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
