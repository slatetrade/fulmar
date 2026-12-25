//! How a task that owns a connection takes work from many handles, and answers them.
//!
//! The owner of an HTTP/2 or HTTP/3 connection shares an [`Inbox`] with its handles. A handle pushes
//! what it wants, with a [`Reply`] in it if it waits for an answer. The lock is a parameter:
//! [`Threads`] for handles on any thread, and [`Local`] for those that stay on the owner's.

use crate::sync::{Arc, AtomicBool, Mutex};
use std::{
  cell::{Cell, RefCell},
  fmt, mem,
  ops::Deref,
  rc::Rc,
  sync::{PoisonError, TryLockError, atomic::Ordering},
  task::{Context, Poll, Waker},
};

/// What an owner and its handles share state with.
pub trait Sharing: 'static {
  /// A counted reference to what they share.
  type Ref<T: 'static>: Clone + Deref<Target = T> + From<T> + 'static;

  /// A lock around a value.
  type Lock<T: 'static>: Lock<T> + 'static;

  /// A flag that is looked at without a lock.
  type Flag: Flag + 'static;
}

/// A lock around a value.
pub trait Lock<T> {
  /// A lock that nobody holds.
  fn new(value: T) -> Self;

  /// Calls `f` with the value, as soon as nobody else has it.
  ///
  /// `f` calls no waker, takes no other lock and runs no code of the application, and to drop a
  /// value of the application is to run its code. A lock whose holder panicked is taken all the
  /// same.
  fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R;

  /// [`with`](Self::with), if nobody else has the value at the moment. `None`: somebody does, and
  /// `f` was not called. A lock for one thread never answers that.
  fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R>;
}

/// A flag that is looked at without a lock.
///
/// It orders nothing else. So it is a hint, and whoever has to be sure takes the lock that the flag
/// is set under.
pub trait Flag {
  /// A flag in this state.
  fn new(on: bool) -> Self;

  /// The state that this thread knows of.
  fn get(&self) -> bool;

  /// Sets the state.
  fn set(&self, on: bool);
}

/// Handles on any thread: `Arc`, `Mutex` and `AtomicBool`.
#[derive(Debug, Clone, Copy)]
pub enum Threads {}

/// Handles that never leave the thread of the owner: `Rc`, `RefCell` and `Cell<bool>`.
#[derive(Debug, Clone, Copy)]
pub enum Local {}

impl Sharing for Threads {
  type Ref<T: 'static> = Arc<T>;
  type Lock<T: 'static> = Mutex<T>;
  type Flag = AtomicBool;
}

impl Sharing for Local {
  type Ref<T: 'static> = Rc<T>;
  type Lock<T: 'static> = RefCell<T>;
  type Flag = Cell<bool>;
}

impl<T> Lock<T> for Mutex<T> {
  fn new(value: T) -> Self {
    Mutex::new(value)
  }

  fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
    f(&mut self.lock().unwrap_or_else(PoisonError::into_inner))
  }

  fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
    match self.try_lock() {
      Ok(mut value) => Some(f(&mut value)),
      Err(TryLockError::Poisoned(error)) => Some(f(&mut error.into_inner())),
      Err(TryLockError::WouldBlock) => None,
    }
  }
}

impl<T> Lock<T> for RefCell<T> {
  fn new(value: T) -> Self {
    RefCell::new(value)
  }

  // It cannot be borrowed twice, because `f` takes no lock.
  fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
    f(&mut self.borrow_mut())
  }

  fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
    Some(self.with(f))
  }
}

impl Flag for AtomicBool {
  fn new(on: bool) -> Self {
    AtomicBool::new(on)
  }

  fn get(&self) -> bool {
    self.load(Ordering::Relaxed)
  }

  fn set(&self, on: bool) {
    self.store(on, Ordering::Relaxed);
  }
}

impl Flag for Cell<bool> {
  fn new(on: bool) -> Self {
    Cell::new(on)
  }

  fn get(&self) -> bool {
    Cell::get(self)
  }

  fn set(&self, on: bool) {
    Cell::set(self, on);
  }
}

/// Puts a waker into its place, unless one for the same task is there. The one that it replaces
/// comes back, because dropping it can run code of the application: that has to wait until the lock
/// is free.
#[must_use]
pub(crate) fn park(place: &mut Option<Waker>, waker: &Waker) -> Option<Waker> {
  match place {
    Some(known) if known.will_wake(waker) => None,
    _ => place.replace(waker.clone()),
  }
}

/// Wakes a task that was parked. Never under a lock.
pub(crate) fn wake(parked: Option<Waker>) {
  if let Some(waker) = parked {
    waker.wake();
  }
}

/// Work for one taker, from any handle.
///
/// A push takes the lock once, and so does taking everything that waits. To find that nothing waits
/// takes no lock.
///
/// The taker does this in a loop: it [takes](Self::take) what is there and does the work, and if
/// there was none it [parks](Self::poll_park). It never sleeps while something waits, because the
/// last look and the parking are one critical section.
pub struct Inbox<T: 'static, S: Sharing = Threads> {
  /// Whether something waits. It is set under the lock, and [`take`](Self::take) looks at it
  /// without one.
  has_items: S::Flag,
  queue: S::Lock<Queue<T>>,
}

struct Queue<T> {
  items: Vec<T>,
  /// How many of the items were pushed with a limit.
  limited: usize,
  /// The taker, if it sleeps.
  taker: Option<Waker>,
  is_closed: bool,
}

impl<T: 'static, S: Sharing> Inbox<T, S> {
  /// An empty one.
  pub fn new() -> Self {
    Self {
      has_items: Flag::new(false),
      queue: Lock::new(Queue {
        items: Vec::new(),
        limited: 0,
        taker: None,
        is_closed: false,
      }),
    }
  }

  /// Adds an item behind all others, and wakes the taker if it sleeps.
  ///
  /// With `most: None` the item is taken in any case, and counts for nobody. With `Some(n)` it is
  /// refused while `n` items wait that were pushed with a limit.
  ///
  /// # Errors
  ///
  /// [`PushError::Closed`] if the taker is gone, and [`PushError::Full`] at the limit. Both give the
  /// item back.
  pub fn push(&self, item: T, most: Option<usize>) -> Result<(), PushError<T>> {
    let taker = self.queue.with(|queue| {
      if queue.is_closed {
        return Err(PushError::Closed(item));
      }
      if let Some(most) = most {
        if queue.limited >= most {
          return Err(PushError::Full(item));
        }
        queue.limited = queue.limited.saturating_add(1);
      }
      queue.items.push(item);
      self.has_items.set(true);
      Ok(queue.taker.take())
    })?;
    wake(taker);
    Ok(())
  }

  /// Moves everything that waits into `into`, in the order in which it was pushed.
  ///
  /// An empty `into` only changes places with the queue, which then goes on with its memory. In one
  /// that is not empty the items come behind those that it has.
  pub fn take(&self, into: &mut Vec<T>) {
    // An item that this look misses is found under the lock by `poll_park`, and by the next look
    // after that.
    if !self.has_items.get() {
      return;
    }
    self.queue.with(|queue| {
      if into.is_empty() {
        mem::swap(&mut queue.items, into);
      } else {
        into.append(&mut queue.items);
      }
      queue.limited = 0;
      self.has_items.set(false);
    });
  }

  /// Puts the taker to sleep until something is pushed. Ready if something waits already, or if the
  /// inbox is closed.
  pub fn poll_park(&self, cx: &mut Context<'_>) -> Poll<()> {
    let (state, _replaced) = self.queue.with(|queue| {
      if queue.is_closed || !queue.items.is_empty() {
        (Poll::Ready(()), None)
      } else {
        (Poll::Pending, park(&mut queue.taker, cx.waker()))
      }
    });
    state
  }

  /// The taker ends. It gets what was left, and from now on every push is refused.
  pub fn close(&self) -> Vec<T> {
    let (rest, taker) = self.queue.with(|queue| {
      queue.is_closed = true;
      queue.limited = 0;
      self.has_items.set(false);
      (mem::take(&mut queue.items), queue.taker.take())
    });
    wake(taker);
    rest
  }
}

impl<T: 'static, S: Sharing> Default for Inbox<T, S> {
  fn default() -> Self {
    Self::new()
  }
}

impl<T: 'static, S: Sharing> fmt::Debug for Inbox<T, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Inbox")
      .field("has_items", &self.has_items.get())
      .finish_non_exhaustive()
  }
}

/// Why an [`Inbox`] did not take an item. It gives the item back.
///
/// `Debug` does not print the item.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PushError<T> {
  /// The taker is gone.
  Closed(T),
  /// As many items wait as may.
  Full(T),
}

impl<T> fmt::Debug for PushError<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Closed(_) => "Closed(..)",
      Self::Full(_) => "Full(..)",
    })
  }
}

impl<T> fmt::Display for PushError<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Closed(_) => "nobody takes work any more",
      Self::Full(_) => "too much work waits already",
    })
  }
}

impl<T> std::error::Error for PushError<T> {}

/// One value from an owner to one waiter.
pub struct Reply<T: 'static, S: Sharing = Threads> {
  state: S::Lock<Answer<T>>,
}

struct Answer<T> {
  value: Option<T>,
  /// The waiter, if it sleeps.
  waiter: Option<Waker>,
  /// Whether the waiter is gone.
  is_unwanted: bool,
}

impl<T: 'static, S: Sharing> Reply<T, S> {
  /// One for which nobody waits yet.
  pub fn new() -> S::Ref<Self> {
    Self::with_waiter(None)
  }

  /// One for which the task of this waker waits already. No wakeup can be lost: the waker is there
  /// before anybody else knows the reply.
  pub fn waiting(waker: &Waker) -> S::Ref<Self> {
    Self::with_waiter(Some(waker.clone()))
  }

  fn with_waiter(waiter: Option<Waker>) -> S::Ref<Self> {
    <S::Ref<Self>>::from(Self {
      state: Lock::new(Answer {
        value: None,
        waiter,
        is_unwanted: false,
      }),
    })
  }

  /// Puts the value there, and gives the waker of the waiter if it sleeps. The caller wakes it, after
  /// its own locks are free.
  ///
  /// The value is dropped if the waiter has [given up](Self::give_up). A second value takes the place
  /// of one that nobody has taken yet.
  #[must_use = "the waiter sleeps until somebody wakes it"]
  pub fn put(&self, value: T) -> Option<Waker> {
    let (waiter, _unused) = self.state.with(|state| {
      if state.is_unwanted {
        (None, Some(value))
      } else {
        (state.waiter.take(), state.value.replace(value))
      }
    });
    waiter
  }

  /// Takes the value, or sleeps until it is there. It comes once.
  pub fn poll_take(&self, cx: &mut Context<'_>) -> Poll<T> {
    let (value, _replaced) = self.state.with(|state| match state.value.take() {
      Some(value) => (Poll::Ready(value), state.waiter.take()),
      None => (Poll::Pending, park(&mut state.waiter, cx.waker())),
    });
    value
  }

  /// The waiter is gone, and no value is wanted any more. One that was already there comes back.
  pub fn give_up(&self) -> Option<T> {
    let (value, _waiter) = self.state.with(|state| {
      state.is_unwanted = true;
      (state.value.take(), state.waiter.take())
    });
    value
  }
}

impl<T: 'static, S: Sharing> fmt::Debug for Reply<T, S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Reply").finish_non_exhaustive()
  }
}

#[cfg(test)]
mod tests;
