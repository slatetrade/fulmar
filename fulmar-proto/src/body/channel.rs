//! A body that another task sends, chunk by chunk.

use super::BodyLength;
use crate::{
  Bytes, Closed, Error, ErrorKind, Fields, RetryClass,
  mux::{Lock, park, wake},
  sync::{Arc, Mutex},
};
use std::{
  collections::VecDeque,
  fmt,
  future::poll_fn,
  mem,
  task::{Context, Poll, Waker},
};

/// What the two halves share.
struct Channel {
  /// The chunks that wait. None of them is empty.
  chunks: VecDeque<Bytes>,
  /// How many bytes they have.
  bytes: usize,
  /// How many bytes may wait before a sender has to.
  most: usize,
  /// How the body ends, as soon as the sender has said it.
  end: Option<End>,
  is_read: bool,
  /// The reader, if it sleeps.
  reader: Option<Waker>,
  /// A `send` that waits for room.
  sender: Option<Waker>,
  /// A `closed` that waits for the reader's end.
  watcher: Option<Waker>,
  /// A reader waiting only for the sender to fail (not chunks or a clean end).
  fail_watcher: Option<Waker>,
}

enum End {
  Clean(Option<Box<Fields>>),
  Failed(Error),
}

impl Channel {
  /// Whether one more chunk may come, however large it is.
  fn has_room(&self) -> bool {
    self.chunks.is_empty() || self.bytes < self.most
  }
}

/// The two halves of a body that holds back its sender while `most` bytes or more wait.
pub(super) fn channel(most: usize) -> (BodySender, BodyReceiver) {
  let channel = Arc::new(Mutex::new(Channel {
    chunks: VecDeque::new(),
    bytes: 0,
    most,
    end: None,
    is_read: true,
    reader: None,
    sender: None,
    watcher: None,
    fail_watcher: None,
  }));
  let sender = BodySender {
    channel: channel.clone(),
    has_ended: false,
  };
  (sender, BodyReceiver { channel })
}

/// The half that sends the bytes of a [`Body::channel`](crate::Body::channel).
///
/// A body ends well with [`finish`](Self::finish) alone. If the sender is dropped without it, the
/// reader gets an error of the kind [`ErrorKind::BodySource`], and never a clean end.
pub struct BodySender {
  channel: Arc<Mutex<Channel>>,
  /// Whether `finish` or `fail` was called.
  has_ended: bool,
}

impl BodySender {
  /// Sends a chunk. It waits while as many bytes wait as the channel was made for, or more. If none
  /// wait, a chunk of any size goes in at once. An empty one is forgotten.
  ///
  /// **A `send` that is dropped while it waits has sent nothing,** and its chunk is gone with it.
  ///
  /// # Errors
  ///
  /// [`Closed`] if nobody reads the body any more.
  pub async fn send(&mut self, data: Bytes) -> Result<(), Closed> {
    if data.is_empty() {
      let is_read = self.channel.with(|channel| channel.is_read);
      return if is_read { Ok(()) } else { Err(Closed) };
    }
    let mut data = Some(data);
    poll_fn(|cx| self.poll_send(cx, &mut data)).await
  }

  fn poll_send(
    &mut self,
    cx: &mut Context<'_>,
    data: &mut Option<Bytes>,
  ) -> Poll<Result<(), Closed>> {
    let mut replaced = None;
    let sent = self.channel.with(|channel| {
      if !channel.is_read {
        return Poll::Ready(Err(Closed));
      }
      if !channel.has_room() {
        replaced = park(&mut channel.sender, cx.waker());
        return Poll::Pending;
      }
      if let Some(data) = data.take() {
        channel.bytes = channel.bytes.saturating_add(data.len());
        channel.chunks.push_back(data);
      }
      Poll::Ready(Ok(channel.reader.take()))
    });
    drop(replaced);
    sent.map_ok(wake)
  }

  /// The body has ended well, with these trailers if there are any.
  pub fn finish(mut self, trailers: Option<Fields>) {
    self.end(End::Clean(trailers.map(Box::new)));
  }

  /// The body cannot go on. The reader gets this error behind the chunks that wait.
  pub fn fail(mut self, error: Error) {
    self.end(End::Failed(error));
  }

  fn end(&mut self, end: End) {
    self.has_ended = true;
    let is_failed = matches!(end, End::Failed(_));
    let (reader, fail_watcher, _own, _replaced) = self.channel.with(|channel| {
      // A `send` or a `closed` that was dropped has left its waker, which holds the memory of its
      // task.
      let own = (channel.sender.take(), channel.watcher.take());
      (
        channel.reader.take(),
        channel.fail_watcher.take(),
        own,
        channel.end.replace(end),
      )
    });
    wake(reader);
    if is_failed {
      wake(fail_watcher);
    }
  }

  /// Waits until nobody reads the body any more, for a sender that would do its work in vain then.
  pub async fn closed(&mut self) {
    poll_fn(|cx| self.poll_closed(cx)).await
  }

  fn poll_closed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    let (state, _replaced) = self.channel.with(|channel| {
      if channel.is_read {
        (Poll::Pending, park(&mut channel.watcher, cx.waker()))
      } else {
        (Poll::Ready(()), None)
      }
    });
    state
  }
}

impl Drop for BodySender {
  fn drop(&mut self) {
    if !self.has_ended {
      let error = Error::new(ErrorKind::BodySource, RetryClass::Unknown);
      self.end(End::Failed(error));
    }
  }
}

impl fmt::Debug for BodySender {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BodySender").finish_non_exhaustive()
  }
}

/// The half that gets the bytes of a [`Body::channel`](crate::Body::channel), out of
/// [`Body::into_parts`](crate::Body::into_parts). For drivers.
///
/// To poll it runs no code of the application. Dropping it tells the sender that nobody reads.
pub struct BodyReceiver {
  channel: Arc<Mutex<Channel>>,
}

impl BodyReceiver {
  /// The next chunk, or `None` at the end. No chunk is empty. An error stays: every later call gives
  /// it again.
  pub fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    let mut replaced = None;
    let mut sender = None;
    let data = self.channel.with(|channel| {
      if let Some(chunk) = channel.chunks.pop_front() {
        channel.bytes = channel.bytes.saturating_sub(chunk.len());
        if channel.has_room() {
          sender = channel.sender.take();
        }
        return Poll::Ready(Some(Ok(chunk)));
      }
      match &channel.end {
        Some(End::Clean(_)) => Poll::Ready(None),
        Some(End::Failed(error)) => Poll::Ready(Some(Err(error.clone()))),
        None => {
          replaced = park(&mut channel.reader, cx.waker());
          Poll::Pending
        }
      }
    });
    drop(replaced);
    wake(sender);
    data
  }

  /// Ready with the error once the sender has failed or been dropped without
  /// [`BodySender::finish`].
  ///
  /// Parks a waker that is woken only when the sender fails (never on chunks or a clean end),
  /// so a backpressured driver can detect a dropped sender even while it stops pulling chunks.
  pub fn poll_failed(&mut self, cx: &mut Context<'_>) -> Poll<Error> {
    let mut replaced = None;
    let failed = self.channel.with(|channel| match &channel.end {
      Some(End::Failed(error)) => Poll::Ready(error.clone()),
      Some(End::Clean(_)) => Poll::Pending,
      None => {
        replaced = park(&mut channel.fail_watcher, cx.waker());
        Poll::Pending
      }
    });
    drop(replaced);
    failed
  }

  /// The trailers, once, behind the last chunk. `None` if there are none.
  pub fn trailers(&mut self) -> Option<Fields> {
    let trailers = self.channel.with(|channel| match &mut channel.end {
      Some(End::Clean(trailers)) if channel.chunks.is_empty() => trailers.take(),
      _ => None,
    });
    trailers.map(|trailers| *trailers)
  }

  /// How much is still to come. It is known once the sender has finished without trailers.
  pub(super) fn length(&self) -> BodyLength {
    self.channel.with(|channel| match &channel.end {
      Some(End::Clean(None)) => BodyLength::Exact(channel.bytes as u64),
      Some(End::Clean(Some(trailers))) if trailers.is_empty() => {
        BodyLength::Exact(channel.bytes as u64)
      }
      _ => BodyLength::Unknown,
    })
  }

  /// Puts what was taken and not used in front of all chunks.
  pub(super) fn put_back(&mut self, data: Bytes) {
    if !data.is_empty() {
      self.channel.with(|channel| {
        channel.bytes = channel.bytes.saturating_add(data.len());
        channel.chunks.push_front(data);
      });
    }
  }
}

impl Drop for BodyReceiver {
  fn drop(&mut self) {
    let (_own, sender, watcher) = self.channel.with(|channel| {
      channel.is_read = false;
      channel.bytes = 0;
      // The waker of the reader holds the memory of its task, as the chunks hold theirs.
      let own = (
        mem::take(&mut channel.chunks),
        channel.reader.take(),
        channel.fail_watcher.take(),
      );
      (own, channel.sender.take(), channel.watcher.take())
    });
    wake(sender);
    wake(watcher);
  }
}

impl fmt::Debug for BodyReceiver {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BodyReceiver")
      .field("length", &self.length())
      .finish()
  }
}
