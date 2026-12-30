//! One lazy sleep per connection.

use agnostic_lite::{RuntimeLite, time::AsyncSleep as _};
use std::{
  fmt,
  future::Future,
  pin::Pin,
  task::{Context, Poll, ready},
  time::Instant,
};

/// One sleep for each connection, made on first use. A later deadline leaves it alone.
///
/// Only a deadline earlier than the armed sleep resets it. When the sleep fires earlier than the
/// current deadline, it is reset to that deadline; so a busy connection whose deadline keeps moving
/// later never touches the timer wheel.
pub struct LazyTimer<R: RuntimeLite> {
  sleep: Option<Pin<Box<R::Sleep>>>,
  /// When the sleep fires. `None` when the sleep has not been set or has already fired.
  at: Option<Instant>,
}

impl<R: RuntimeLite> LazyTimer<R> {
  /// Creates a timer that allocates no sleep until a future deadline is polled.
  pub const fn new() -> Self {
    Self {
      sleep: None,
      at: None,
    }
  }

  /// The runtime's clock.
  ///
  /// Every driver takes the time from here, and never from `Instant::now()`: under tokio's paused
  /// clock the two differ.
  pub fn now() -> Instant {
    R::now().into()
  }

  /// Instant for which the internal sleep is currently armed, if any.
  pub const fn armed_at(&self) -> Option<Instant> {
    self.at
  }

  /// Polls the timer for `deadline` at `now`.
  ///
  /// Returns `Poll::Ready(())` once `deadline` has passed, and `Poll::Pending` when `deadline` is
  /// `None` or still in the future.
  pub fn poll(
    &mut self,
    cx: &mut Context<'_>,
    now: Instant,
    deadline: Option<Instant>,
  ) -> Poll<()> {
    let Some(deadline) = deadline else {
      return Poll::Pending;
    };
    if deadline <= now {
      return Poll::Ready(());
    }
    loop {
      match &mut self.sleep {
        Some(sleep) => match self.at {
          Some(at) if at <= deadline => {
            // Polled in every call so the runtime keeps the current waker rather than an older one.
            let _ = ready!(sleep.as_mut().poll(cx));
            // The sleep has fired and must not be polled again before it is reset.
            self.at = None;
            if at >= deadline {
              return Poll::Ready(());
            }
          }
          _ => {
            sleep.as_mut().reset(deadline.into());
            self.at = Some(deadline);
          }
        },
        None => {
          self.sleep = Some(Box::pin(R::sleep_until(deadline.into())));
          self.at = Some(deadline);
        }
      }
    }
  }
}

impl<R: RuntimeLite> Default for LazyTimer<R> {
  fn default() -> Self {
    Self::new()
  }
}

impl<R: RuntimeLite> fmt::Debug for LazyTimer<R> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("LazyTimer")
      .field("allocated", &self.sleep.is_some())
      .field("armed", &self.at.is_some())
      .finish()
  }
}

#[cfg(test)]
mod tests;
