//! How an async transport drives a [`Layer`].
//!
//! The functions have the names and the contracts of `NetStream`'s own. Each does what the layer asks
//! for, and holds no state.

use super::layer::{Layer, Next, WriteWaiter};
use fulmar_proto::{Error, ErrorKind};
use futures_util::io::{AsyncRead, AsyncWrite};
use std::{
  io::{self, IoSlice},
  pin::Pin,
  task::{Context, Poll, ready},
};

/// How often one call reads at most if that brings no plaintext. A peer that sends nothing but
/// session tickets must not hold the thread.
const READS: usize = 4;

impl Layer {
  /// Runs the handshake until all that it has to say is out.
  ///
  /// **Ready before that would stop a client of TLS 1.2,** which waits for our last flight, and would
  /// leave the session tickets of a server behind.
  pub(crate) fn poll_handshake<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
  ) -> Poll<Result<(), Error>>
  where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
  {
    let handshake = self.poll_established(stream, cx);
    // Many handshakes can wait at a time, and nobody else gives the thread's memory back for them.
    self.settle();
    ready!(handshake)?;
    self.begin();
    Poll::Ready(Ok(()))
  }

  fn poll_established<S>(&mut self, stream: &mut S, cx: &mut Context<'_>) -> Poll<Result<(), Error>>
  where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
  {
    while self.is_handshaking() {
      match self.poll_open(stream, cx, usize::MAX) {
        Poll::Ready(Ok(Next::Established)) => {}
        Poll::Ready(Ok(Next::End)) => {
          let end = io::ErrorKind::UnexpectedEof.into();
          return Poll::Ready(Err(self.receive_failed(end)));
        }
        Poll::Ready(Ok(Next::Filled(_) | Next::Read(_))) => {
          return Poll::Ready(Err(self.error(ErrorKind::Internal)));
        }
        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
        // A peer that refuses us says why and closes, so what it says is read before a write that
        // failed is reported. But if it says nothing, nothing will come.
        Poll::Pending => {
          return match self.write_error() {
            Some(error) => Poll::Ready(Err(error.clone())),
            None => Poll::Pending,
          };
        }
      }
    }
    self.poll_flush(stream, cx)
  }

  pub(crate) fn poll_fill<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
    room: usize,
  ) -> Poll<Result<usize, Error>>
  where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
  {
    if room == 0 {
      return Poll::Ready(Err(self.error(ErrorKind::Internal)));
    }
    match ready!(self.poll_open(stream, cx, room))? {
      Next::Filled(new) => Poll::Ready(Ok(new.get())),
      Next::End => Poll::Ready(Ok(0)),
      // A handshake ends once, and that was before the stream was given to anybody.
      Next::Established | Next::Read(_) => Poll::Ready(Err(self.error(ErrorKind::Internal))),
    }
  }

  pub(crate) fn poll_read<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
    into: &mut [u8],
  ) -> Poll<Result<usize, Error>>
  where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
  {
    if into.is_empty() {
      return Poll::Ready(Ok(0));
    }
    // The window takes all that it has room for, whatever the caller's memory is: a record has to be
    // here as a whole, and a small `into` would cost several reads for each.
    if self.filled().is_empty() && ready!(self.poll_fill(stream, cx, usize::MAX))? == 0 {
      return Poll::Ready(Ok(0));
    }
    let filled = self.filled();
    let len = filled.len().min(into.len());
    if let (Some(to), Some(from)) = (into.get_mut(..len), filled.get(..len)) {
      to.copy_from_slice(from);
    }
    self.consume(len);
    Poll::Ready(Ok(len))
  }

  /// Opens the next record, and reads if none is here. It never says [`Next::Read`].
  fn poll_open<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
    room: usize,
  ) -> Poll<Result<Next, Error>>
  where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
  {
    let mut reads = 0usize;
    loop {
      let next = self.open(room);
      // During the handshake every flight (and a buffered transport) is flushed before waiting for
      // the peer. Once open, any record queued by `open` itself (a key update or alert) is flushed
      // here, and any waiting writer is woken because flushing may take the transport's write
      // readiness.
      let is_read = matches!(next, Ok(Next::Read(_)));
      if self.should_flush_on_read(is_read, next.is_err()) {
        let _ = self.poll_flush_as(stream, cx, WriteWaiter::Reader);
        if next.is_err() {
          self.fail_write_waiters(WriteWaiter::Reader);
        }
      }
      let len = match next? {
        Next::Read(len) => len,
        opened => return Poll::Ready(Ok(opened)),
      };
      if reads == READS {
        cx.waker().wake_by_ref();
        return Poll::Pending;
      }
      reads = reads.saturating_add(1);
      ready!(self.poll_receive(stream, cx, len))?;
    }
  }

  /// One read into the window.
  fn poll_receive<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
    len: usize,
  ) -> Poll<Result<(), Error>>
  where
    S: AsyncRead + Unpin + ?Sized,
  {
    let spare = self.spare(len);
    if spare.is_empty() {
      return Poll::Ready(Err(self.error(ErrorKind::Internal)));
    }
    Poll::Ready(match ready!(Pin::new(stream).poll_read(cx, spare)) {
      Ok(n) => self.received(n),
      Err(error) => Err(self.receive_failed(error)),
    })
  }

  pub(crate) fn poll_write<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
    parts: &[IoSlice<'_>],
  ) -> Poll<Result<usize, Error>>
  where
    S: AsyncWrite + Unpin + ?Sized,
  {
    if parts.iter().all(|part| part.is_empty()) {
      return Poll::Ready(Ok(0));
    }
    // One batch waits and no more. So `seal` is called only when nothing waits.
    match self.poll_send(stream, cx, WriteWaiter::Writer) {
      Poll::Pending => {
        self.record_write_pending(WriteWaiter::Writer, cx.waker());
        return Poll::Pending;
      }
      Poll::Ready(Err(error)) => {
        self.fail_write_waiters(WriteWaiter::Writer);
        return Poll::Ready(Err(error));
      }
      Poll::Ready(Ok(())) => {}
    }
    let sealed = self.seal(parts);
    // The bytes are taken, whatever the transport says now. If it has failed, the next call says so.
    // And if `seal` has failed, what it has left goes out here or never.
    match self.poll_unsent(stream, cx, WriteWaiter::Writer) {
      Poll::Pending => self.record_write_pending(WriteWaiter::Writer, cx.waker()),
      Poll::Ready(Ok(())) => self.finish_write_partial(),
      Poll::Ready(Err(_)) => self.fail_write_waiters(WriteWaiter::Writer),
    }
    Poll::Ready(sealed)
  }

  /// Ready: the transport has everything, and has passed it on.
  pub(crate) fn poll_flush<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
  ) -> Poll<Result<(), Error>>
  where
    S: AsyncWrite + Unpin + ?Sized,
  {
    self.poll_flush_as(stream, cx, WriteWaiter::Writer)
  }

  /// Flushes queued records and the transport on behalf of `who`.
  fn poll_flush_as<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
    who: WriteWaiter,
  ) -> Poll<Result<(), Error>>
  where
    S: AsyncWrite + Unpin + ?Sized,
  {
    match self.poll_send(stream, cx, who) {
      Poll::Pending => {
        self.record_write_pending(who, cx.waker());
        return Poll::Pending;
      }
      Poll::Ready(Err(error)) => {
        self.fail_write_waiters(who);
        return Poll::Ready(Err(error));
      }
      Poll::Ready(Ok(())) => {}
    }
    let combined = self.transport_write_waker(who, cx.waker());
    let mut write_cx = combined.as_ref().map(Context::from_waker);
    let poll = match &mut write_cx {
      Some(wcx) => Pin::new(stream).poll_flush(wcx),
      None => Pin::new(stream).poll_flush(cx),
    };
    match poll {
      Poll::Pending => {
        self.record_write_pending(who, cx.waker());
        Poll::Pending
      }
      Poll::Ready(Ok(())) => {
        self.finish_write_flush(who);
        Poll::Ready(Ok(()))
      }
      Poll::Ready(Err(error)) => {
        let err = self.send_failed(error);
        self.fail_write_waiters(who);
        Poll::Ready(Err(err))
      }
    }
  }

  /// Our closure alert behind what waits, and then the end of the transport's side.
  pub(crate) fn poll_shutdown<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
  ) -> Poll<Result<(), Error>>
  where
    S: AsyncWrite + Unpin + ?Sized,
  {
    self.close();
    ready!(self.poll_flush(stream, cx))?;
    let combined = self.transport_write_waker(WriteWaiter::Writer, cx.waker());
    let mut write_cx = combined.as_ref().map(Context::from_waker);
    let poll = match &mut write_cx {
      Some(wcx) => Pin::new(stream).poll_close(wcx),
      None => Pin::new(stream).poll_close(cx),
    };
    match poll {
      Poll::Pending => {
        self.record_write_pending(WriteWaiter::Writer, cx.waker());
        Poll::Pending
      }
      Poll::Ready(Ok(())) => {
        self.finish_write_flush(WriteWaiter::Writer);
        Poll::Ready(Ok(()))
      }
      Poll::Ready(Err(error)) => {
        let err = self.send_failed(error);
        self.fail_write_waiters(WriteWaiter::Writer);
        Poll::Ready(Err(err))
      }
    }
  }

  /// Sends what waits, unless our side has failed.
  fn poll_send<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
    who: WriteWaiter,
  ) -> Poll<Result<(), Error>>
  where
    S: AsyncWrite + Unpin + ?Sized,
  {
    match self.write_error() {
      Some(error) => Poll::Ready(Err(error.clone())),
      None => self.poll_unsent(stream, cx, who),
    }
  }

  /// Sends what waits. Ready: the transport has all of it.
  fn poll_unsent<S>(
    &mut self,
    stream: &mut S,
    cx: &mut Context<'_>,
    who: WriteWaiter,
  ) -> Poll<Result<(), Error>>
  where
    S: AsyncWrite + Unpin + ?Sized,
  {
    if self.unsent().is_empty() {
      return Poll::Ready(Ok(()));
    }
    let combined = self.transport_write_waker(who, cx.waker());
    let mut write_cx = combined.as_ref().map(Context::from_waker);
    while !self.unsent().is_empty() {
      let poll = match &mut write_cx {
        Some(wcx) => Pin::new(&mut *stream).poll_write(wcx, self.unsent()),
        None => Pin::new(&mut *stream).poll_write(cx, self.unsent()),
      };
      match ready!(poll) {
        Ok(0) => {
          let error = io::ErrorKind::WriteZero.into();
          return Poll::Ready(Err(self.send_failed(error)));
        }
        Ok(n) => self.sent(n)?,
        Err(error) => return Poll::Ready(Err(self.send_failed(error))),
      }
    }
    Poll::Ready(Ok(()))
  }
}
