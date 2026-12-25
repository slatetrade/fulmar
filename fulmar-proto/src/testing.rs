//! Tasks for tests: a waker that counts, and a way to run a future on this thread.

use crate::Bytes;
use std::{
  pin::pin,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
};

/// How often a task was woken.
#[derive(Default)]
pub(crate) struct Bell(AtomicUsize);

impl Wake for Bell {
  fn wake(self: Arc<Self>) {
    self.0.fetch_add(1, Ordering::Relaxed);
  }
}

impl Bell {
  /// How often it has rung since the last question.
  pub(crate) fn rung(&self) -> usize {
    self.0.swap(0, Ordering::Relaxed)
  }

  pub(crate) fn has_rung(&self) -> bool {
    self.rung() > 0
  }
}

/// A task that can sleep: its bell, and a waker that rings it.
pub(crate) fn task() -> (Arc<Bell>, Waker) {
  let bell = Arc::new(Bell::default());
  (bell.clone(), Waker::from(bell))
}

/// Runs a future, and fails if it sleeps and nobody has woken it.
pub(crate) fn run<F: Future>(future: F) -> F::Output {
  let (bell, waker) = task();
  let mut cx = Context::from_waker(&waker);
  let mut future = pin!(future);
  loop {
    match future.as_mut().poll(&mut cx) {
      Poll::Ready(output) => return output,
      Poll::Pending => assert!(bell.has_rung(), "it sleeps for ever"),
    }
  }
}

/// These bytes, as a chunk.
pub(crate) fn fixed(data: &'static [u8]) -> Bytes {
  Bytes::try_from_static(data).unwrap()
}
