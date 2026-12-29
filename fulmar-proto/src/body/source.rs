//! Where the bytes of a body come from.

use super::{Body, BodyLength, BodyReceiver, Rest};
use crate::{Bytes, Error, Fields};
use std::{
  fmt, mem,
  sync::{Mutex, PoisonError},
  task::{Context, Poll},
};

/// Where the bytes of a [`Body`] come from: a connection, a stream of one, or the application.
///
/// The body asks for the next chunk only when somebody wants it. So a source stops its peer by
/// doing nothing until it is polled.
///
/// Exactly one of [`complete`](Self::complete) and [`abandon`](Self::abandon) is the last call. Both
/// come from the task that reads the body, or that drops it, and must not wait for anything.
pub trait BodySource: Send {
  /// The next chunk. `None` is the end, and an error is one too: neither is followed by another
  /// call of this. An empty chunk is not the end, and the body skips it.
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>>;

  /// The source itself, if it can fill the caller's memory in fewer steps than chunk by chunk.
  ///
  /// It is asked before each read, and the answer may change. Chunks and direct reads may follow
  /// each other in any order, and each byte comes once.
  fn direct(&mut self) -> Option<&mut dyn DirectRead> {
    None
  }

  /// Gathers everything that is still to come by itself, and is at its end then. `None`: it cannot,
  /// and nothing has changed.
  ///
  /// More than `limit` bytes are an error of the kind
  /// [`Refused(Limit::Collect)`](crate::ErrorKind::Refused).
  fn poll_collect(
    &mut self,
    cx: &mut Context<'_>,
    limit: usize,
  ) -> Option<Poll<Result<Vec<u8>, Error>>> {
    let _ = (cx, limit);
    None
  }

  /// How many bytes are still to come. It is asked when the body is made and after every other call,
  /// and [`Body::length`] gives the last answer.
  ///
  /// Nobody counts whether that many come. A source whose peer has ended too early says so with an
  /// error, and never with the end. Over HTTP/1.1, a sender stops asking a source with
  /// [`BodyLength::Exact`] once that many bytes have been taken; a piece longer than what is left,
  /// or an earlier end, is an error.
  fn length(&self) -> BodyLength {
    BodyLength::Unknown
  }

  /// The trailers. This is called once, after the end and before [`complete`](Self::complete).
  fn trailers(&mut self) -> Option<Fields> {
    None
  }

  /// The body was read to its end. A connection goes back to its pool here.
  fn complete(self: Box<Self>) {}

  /// The body has failed, or it was dropped before its end.
  fn abandon(self: Box<Self>) {}
}

/// A source that can write into the caller's memory.
pub trait DirectRead {
  /// Writes the next bytes into the front of `into`, and says how many. `into` is never empty, and 0
  /// is the end.
  fn poll_read(&mut self, cx: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>>;
}

/// A source that hears how it has ended, whatever becomes of the body.
pub(super) struct Source {
  /// Nobody takes this lock: it is only opened through `&mut` and by value. It makes a source that
  /// is `Send` and not `Sync` part of a body that is both.
  source: Mutex<Box<dyn BodySource>>,
  /// What the source has said last. It cannot be asked through a shared reference.
  length: BodyLength,
}

impl Source {
  pub(super) fn new(source: Box<dyn BodySource>) -> Self {
    Self {
      length: source.length(),
      source: Mutex::new(source),
    }
  }

  pub(super) const fn length(&self) -> BodyLength {
    self.length
  }

  /// Asks the source for something, and notes what is still to come after that.
  pub(super) fn ask<R>(&mut self, f: impl FnOnce(&mut dyn BodySource) -> R) -> R {
    let source = self
      .source
      .get_mut()
      .unwrap_or_else(PoisonError::into_inner);
    let answer = f(&mut **source);
    self.length = source.length();
    answer
  }

  /// The source has said that it is at its end.
  pub(super) fn complete(mut self) {
    self.take().complete();
  }

  /// The source, and nobody tells it anything.
  pub(super) fn take(&mut self) -> Box<dyn BodySource> {
    mem::replace(&mut self.source, Mutex::new(Box::new(Nothing)))
      .into_inner()
      .unwrap_or_else(PoisonError::into_inner)
  }
}

impl Drop for Source {
  fn drop(&mut self) {
    self.take().abandon();
  }
}

/// What stands in the place of a source that was taken out.
struct Nothing;

impl BodySource for Nothing {
  fn poll_data(&mut self, _: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    Poll::Ready(None)
  }
}

/// A body as a source again.
pub(super) fn whole(body: Body) -> Box<dyn BodySource> {
  Box::new(Whole(body))
}

/// It leaves `complete` and `abandon` as they are: the body tells its own source how it has ended.
struct Whole(Body);

impl BodySource for Whole {
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    self.0.poll_data(cx)
  }

  fn direct(&mut self) -> Option<&mut dyn DirectRead> {
    if self.0.is_direct() { Some(self) } else { None }
  }

  fn poll_collect(
    &mut self,
    cx: &mut Context<'_>,
    limit: usize,
  ) -> Option<Poll<Result<Vec<u8>, Error>>> {
    self.0.poll_collect(cx, limit)
  }

  fn length(&self) -> BodyLength {
    self.0.length()
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.0.trailers()
  }
}

impl DirectRead for Whole {
  fn poll_read(&mut self, cx: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    self.0.poll_read(cx, into)
  }
}

/// What a [`Body`] is made of, for a driver that moves it by itself.
///
/// `Debug` prints which part it is and how much is still to come, and not what.
#[non_exhaustive]
pub enum BodyParts {
  /// Bytes that are here already. The empty body is one of these too.
  Known {
    /// The bytes.
    data: Bytes,
    /// The trailers behind them.
    trailers: Option<Fields>,
  },
  /// The end of a [`Body::channel`]. To poll it runs no code of the application.
  Channel(BodyReceiver),
  /// Any other source. To poll it can run code of the application. Whoever takes it calls
  /// [`BodySource::complete`] or [`BodySource::abandon`] in the end.
  Source(Box<dyn BodySource>),
}

impl BodyParts {
  /// Any part as a source: the way out for a driver that meets one that it does not know.
  pub fn into_source(self) -> Box<dyn BodySource> {
    match self {
      Self::Known { data, trailers } => whole(Body::known(data, trailers.map(Box::new))),
      Self::Channel(receiver) => whole(Body::with_rest(Rest::Channel(receiver))),
      Self::Source(source) => source,
    }
  }
}

impl fmt::Debug for BodyParts {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Known { data, trailers } => f
        .debug_struct("Known")
        .field("len", &data.len())
        .field("trailers", trailers)
        .finish(),
      Self::Channel(receiver) => f.debug_tuple("Channel").field(receiver).finish(),
      Self::Source(source) => f
        .debug_struct("Source")
        .field("length", &source.length())
        .finish(),
    }
  }
}
