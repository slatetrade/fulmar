//! Read/write halves over the shared connection state.
//!
//! The split works for ANY stream type (no `Clone` bound): the write half
//! never touches the stream. It encodes under a short borrow, enqueues the
//! frame, and rings the doorbell; the read half's pump flushes the queue.
//! Consequence (documented on every send): a split writer's sends progress
//! only while the read half is being polled.

use std::{
  cell::{Cell, RefCell},
  rc::Rc,
};

use event_listener::Event as Doorbell;
use websocket_proto::{
  connection::{Closed, role},
  frame::CloseCode,
  message::Message,
};

use super::{FrameState, Inner, OutboundFrame, encode_with, next_message};
use crate::error::Error;

/// The read half: the pump. Owns `next()` and the connection outcome.
pub struct ReadHalf<Ro, S> {
  pub(crate) inner: Rc<RefCell<Inner<Ro, S>>>,
  pub(crate) doorbell: Rc<Doorbell>,
}

/// The write half: enqueues frames for the read half's pump.
pub struct WriteHalf<Ro, S> {
  pub(crate) inner: Rc<RefCell<Inner<Ro, S>>>,
  pub(crate) doorbell: Rc<Doorbell>,
  pub(crate) last_queued: Option<Rc<Cell<FrameState>>>,
}

pub(crate) fn pair<Ro, S>(
  inner: Rc<RefCell<Inner<Ro, S>>>,
  doorbell: Rc<Doorbell>,
) -> (ReadHalf<Ro, S>, WriteHalf<Ro, S>) {
  (
    ReadHalf {
      inner: inner.clone(),
      doorbell: doorbell.clone(),
    },
    WriteHalf {
      inner,
      doorbell,
      last_queued: None,
    },
  )
}

impl<Ro, S> std::fmt::Debug for ReadHalf<Ro, S> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ReadHalf").finish_non_exhaustive()
  }
}

impl<Ro, S> std::fmt::Debug for WriteHalf<Ro, S> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("WriteHalf").finish_non_exhaustive()
  }
}

impl<Ro, S> ReadHalf<Ro, S> {
  /// How the connection ended, once [`next`](Self::next) has returned `None`.
  ///
  /// On a peer protocol violation, once any earlier completed messages have
  /// been handed out and the failure Close has reached the wire,
  /// [`next`](Self::next) returns `None` and `closed()` returns `Some` with
  /// the failure [`CloseCode`] and [`Closed::clean`] set to `false`; if
  /// flushing that Close fails or exhausts the close budget before draining,
  /// [`next`](Self::next) returns the transport error instead and `closed()`
  /// stays `None`. An expired close-handshake deadline also reports
  /// `!clean()`, and is told from a peer protocol failure by [`Closed::code`],
  /// which on a deadline carries the code this side sent.
  pub fn closed(&self) -> Option<Closed> {
    self.inner.borrow().closed
  }

  /// When inbound bytes from the peer were last fed to the protocol, whether
  /// or not a frame completed (initialized to the connection's construction
  /// [`Instant`](std::time::Instant)).
  ///
  /// - Stamped when bytes are **fed** to the protocol, not when they arrive on
  ///   the socket: the two differ for leftover bytes read during the opening
  ///   handshake and for bytes buffered across a cancelled
  ///   [`next`](Self::next).
  /// - Advances **only while [`next`](Self::next) is polled**; a reader that
  ///   stops polling looks like a silent peer.
  /// - **Freezes** once the connection closes (or once this [`ReadHalf`] is
  ///   dropped).
  pub fn last_received(&self) -> std::time::Instant {
    self.inner.borrow().last_received
  }

  /// When a Pong frame was last decoded, or `None` before the first Pong.
  ///
  /// Any Pong counts, solicited or not — RFC 6455 §5.5.3:
  /// "A Pong frame MAY be sent unsolicited. This serves as a unidirectional
  /// heartbeat."
  ///
  /// - Stamped with the feed pass's [`Instant`](std::time::Instant) when the
  ///   bytes carrying the Pong are **fed** to the protocol, not when they
  ///   arrive on the socket (they differ for handshake leftover bytes and for
  ///   bytes kept across a cancelled [`next`](Self::next)).
  /// - Advances **only while [`next`](Self::next) is polled**; a reader that
  ///   stops polling looks like a silent peer.
  /// - **Freezes** once the connection closes (or once this [`ReadHalf`] is
  ///   dropped).
  pub fn last_pong(&self) -> Option<std::time::Instant> {
    self.inner.borrow().last_pong
  }
}

impl<Ro: role::Role, S: crate::into_duplex::Duplex> ReadHalf<Ro, S> {
  /// The next data message, or `None` once the connection has closed.
  ///
  /// This is the connection's pump: queued writes from the
  /// [`WriteHalf`], pong echoes, keepalive pings, and the close handshake
  /// all progress inside it.
  ///
  /// On a peer protocol violation, once the protocol's failure Close reaches
  /// the wire, any messages completed before the failure are handed out first,
  /// then `next()` returns `None` and [`closed`](Self::closed) reports the
  /// failure code with [`Closed::clean`] set to `false`. If that Close cannot
  /// be flushed (a transport write error, or the close budget expiring before
  /// it drains), any buffered messages are dropped, `next()` returns the
  /// transport error, and [`closed`](Self::closed) stays `None`. A
  /// close-handshake deadline also yields `!clean()`, and is told apart by
  /// [`Closed::code`], which on a deadline reports the code this side sent.
  pub async fn next(&mut self) -> Option<Result<Message, Error>> {
    next_message(&self.inner, &self.doorbell).await
  }
}

impl<Ro, S> Drop for ReadHalf<Ro, S> {
  fn drop(&mut self) {
    let mut inner = self.inner.borrow_mut();
    inner.read_half_alive = false;
    // The same fact one type over: with the pump gone, nothing will read what
    // an inbound byte would assemble. Set beside the flag it follows from, so
    // "no reader exists" is written wherever it becomes true rather than
    // argued from `read_half_alive` at the point of use. Nothing reads on this
    // path today — the transport goes below — so it is a totality, not a
    // reachable saving.
    inner.inbound_unread = true;
    // And nothing will read what is already held: the folder's partial and
    // every complete message behind it are unreachable the moment this half
    // is gone, so they are dropped here rather than kept alive by whatever
    // still holds the shared state.
    inner.assembler.reset();
    inner.ready.clear();
    // Nothing will ever pump these; fail the waiting senders loudly.
    while let Some(frame) = inner.outbound.pop_front() {
      frame.state.set(FrameState::Orphaned);
    }
    // A cancelled pump may have parked an in-progress batch with senders
    // still waiting on it; orphan those too.
    if let Some(pending) = inner.pending_write.take() {
      for state in &pending.states {
        state.set(FrameState::Orphaned);
      }
    }
    // The pump is gone for good: drop the transport so the peer sees EOF
    // instead of a silently parked connection. (Synchronous best effort —
    // no close_notify; Drop cannot await.)
    drop(inner.stream.take());
    drop(inner);
    self.doorbell.notify(usize::MAX);
  }
}

impl<Ro: role::Role, S: crate::into_duplex::Duplex> WriteHalf<Ro, S> {
  /// Sends a whole data message (pumped by the read half).
  pub async fn send(&mut self, message: Message) -> Result<(), Error> {
    match &message {
      Message::Text(text) => self.send_text(text.as_ref()).await,
      Message::Binary(data) => self.send_binary(data.as_ref()).await,
    }
  }

  /// Sends a whole text message (pumped by the read half).
  pub async fn send_text(&mut self, text: &str) -> Result<(), Error> {
    let inner = self.inner.clone();
    self
      .send_encoded(false, || {
        encode_with(&inner, text.len(), |conn, out| conn.encode_text(text, out))
      })
      .await
  }

  /// Sends a whole binary message (pumped by the read half).
  pub async fn send_binary(&mut self, data: &[u8]) -> Result<(), Error> {
    let inner = self.inner.clone();
    self
      .send_encoded(false, || {
        encode_with(&inner, data.len(), |conn, out| {
          conn.encode_binary(data, out)
        })
      })
      .await
  }

  /// Sends a Ping (pumped by [`ReadHalf::next`], which consumes the peer's
  /// Pong and updates [`last_pong`](Self::last_pong) and
  /// [`last_received`](Self::last_received)).
  pub async fn ping(&mut self, payload: &[u8]) -> Result<(), Error> {
    let inner = self.inner.clone();
    self
      .send_encoded(true, || {
        encode_with(&inner, payload.len(), |conn, out| {
          conn.encode_ping(payload, out)
        })
      })
      .await
  }

  /// Sends a whole text message compressed with permessage-deflate (pumped by
  /// the read half).
  ///
  /// Fails with [`EncodeError::CompressionUnavailable`] when deflate was not
  /// negotiated (RFC-legal fallback: send plain). It is also returned if the
  /// compressor fails, which happens only when the buffer for its output
  /// cannot grow. Nothing was sent and the compressor was dropped, so the
  /// next compressed message starts a fresh one with no history; this one may
  /// be sent plain.
  ///
  /// [`EncodeError::CompressionUnavailable`]: websocket_proto::connection::EncodeError::CompressionUnavailable
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  pub async fn send_text_compressed(&mut self, text: &str) -> Result<(), Error> {
    let inner = self.inner.clone();
    self
      .send_encoded(false, || {
        encode_with(&inner, text.len().saturating_mul(2), |conn, out| {
          conn.encode_text_compressed(text, out)
        })
      })
      .await
  }

  /// Sends a whole binary message compressed with permessage-deflate (pumped by
  /// the read half).
  ///
  /// Fails with [`EncodeError::CompressionUnavailable`] under the same
  /// conditions as [`send_text_compressed`](Self::send_text_compressed).
  ///
  /// [`EncodeError::CompressionUnavailable`]: websocket_proto::connection::EncodeError::CompressionUnavailable
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  pub async fn send_binary_compressed(&mut self, data: &[u8]) -> Result<(), Error> {
    let inner = self.inner.clone();
    self
      .send_encoded(false, || {
        encode_with(&inner, data.len().saturating_mul(2), |conn, out| {
          conn.encode_binary_compressed(data, out)
        })
      })
      .await
  }
}

impl<Ro, S> WriteHalf<Ro, S> {
  /// When inbound bytes from the peer were last fed to the protocol, whether
  /// or not a frame completed (initialized to the connection's construction
  /// [`Instant`](std::time::Instant)).
  ///
  /// Exposed on [`WriteHalf`] so a task holding it can check peer liveness
  /// while the reader task is parked in [`ReadHalf::next`].
  ///
  /// - Stamped when bytes are **fed** to the protocol, not when they arrive on
  ///   the socket: the two differ for leftover bytes read during the opening
  ///   handshake and for bytes buffered across a cancelled [`ReadHalf::next`].
  /// - Advances **only while [`ReadHalf::next`] is polled**; a reader that
  ///   stops polling looks like a silent peer.
  /// - **Freezes** once the connection closes (or once [`ReadHalf`] is
  ///   dropped).
  pub fn last_received(&self) -> std::time::Instant {
    self.inner.borrow().last_received
  }

  /// When a Pong frame was last decoded, or `None` before the first Pong.
  ///
  /// Exposed on [`WriteHalf`] so a ping loop holding it can observe replies
  /// while the reader task is parked in [`ReadHalf::next`]. Any Pong counts,
  /// solicited or not — RFC 6455 §5.5.3:
  /// "A Pong frame MAY be sent unsolicited. This serves as a unidirectional
  /// heartbeat."
  ///
  /// - Stamped with the feed pass's [`Instant`](std::time::Instant) when the
  ///   bytes carrying the Pong are **fed** to the protocol, not when they
  ///   arrive on the socket (they differ for handshake leftover bytes and for
  ///   bytes kept across a cancelled [`ReadHalf::next`]).
  /// - Advances **only while [`ReadHalf::next`] is polled**; a reader that
  ///   stops polling looks like a silent peer.
  /// - **Freezes** once the connection closes (or once [`ReadHalf`] is
  ///   dropped).
  pub fn last_pong(&self) -> Option<std::time::Instant> {
    self.inner.borrow().last_pong
  }

  /// Starts the close handshake and resolves once the Close frame is on the
  /// wire.
  ///
  /// - **Resolves only while [`ReadHalf::next`] is polled:** this half never
  ///   touches the transport; it only queues the Close frame and waits for
  ///   the read half's pump to write it.
  /// - **Poll [`ReadHalf::next`] concurrently, or bound this call yourself:**
  ///   awaiting `close` to completion before polling `next` on a single task
  ///   never resolves, and the close timeout does not bound that wait because
  ///   close timers run inside the same pump.
  /// - **`Ok(())` means the Close was written, not that the handshake
  ///   finished:** keep polling [`ReadHalf::next`] until it returns `None`,
  ///   then inspect [`ReadHalf::closed`] for the outcome.
  /// - **Dropping the future does not withdraw the Close:** a second call
  ///   returns [`EncodeError::Closing`], or [`Error::Closed`] once the
  ///   handshake has completed, and does not wait again.
  /// - **Gone reader:** returns [`Error::ReadHalfGone`] if the [`ReadHalf`]
  ///   is dropped first.
  ///
  /// [`EncodeError::Closing`]: websocket_proto::connection::EncodeError::Closing
  pub async fn close(&mut self, code: CloseCode, reason: &str) -> Result<(), Error> {
    {
      let mut inner = self.inner.borrow_mut();
      if let Some(kind) = inner.poisoned {
        return Err(Error::Io(kind.into()));
      }
      if inner.closed.is_some() {
        return Err(Error::Closed);
      }
      inner.conn.close(code, reason)?;
      inner.close_owed.get_or_insert(std::time::Instant::now());
    }
    // Empty marker frame: the pump coalesces the queue and the protocol
    // transmits into one write, so its `Written` transition means the write
    // that also carried the Close frame reached the wire.
    self.enqueue(Vec::new()).await
  }

  fn send_gate_error(&self, allow_during_local_close: bool) -> Option<Error> {
    let inner = self.inner.borrow();
    if let Some(kind) = inner.poisoned {
      return Some(Error::Io(kind.into()));
    }
    if inner.closed.is_some() {
      return Some(Error::Closed);
    }
    if !inner.read_half_alive {
      return Some(Error::ReadHalfGone);
    }
    if inner.conn.is_terminal()
      || inner.staged_close.is_some()
      || (!allow_during_local_close
        && (inner.conn.close_sent()
          || inner.close_owed.is_some()
          || inner.close_flushed_at.is_some()
          || inner
            .pending_write
            .as_ref()
            .is_some_and(|w| w.carries_close)))
    {
      return Some(websocket_proto::connection::EncodeError::Closing.into());
    }
    None
  }

  async fn send_encoded(
    &mut self,
    allow_during_local_close: bool,
    encode: impl FnOnce() -> Result<Vec<u8>, Error>,
  ) -> Result<(), Error> {
    if let Some(err) = self.send_gate_error(allow_during_local_close) {
      return Err(err);
    }

    // Hold at most one of this half's frames in `outbound`: wait until any
    // frame an earlier cancelled send left queued has been settled by the pump
    // before encoding the next one.
    if let Some(prev) = &self.last_queued {
      while prev.get() == FrameState::Queued {
        let listener = self.doorbell.listen();
        if prev.get() != FrameState::Queued {
          break;
        }
        listener.await;
      }
      self.last_queued = None;
    }

    // Encode and enqueue in one synchronous step (no `.await` between them).
    if let Some(err) = self.send_gate_error(allow_during_local_close) {
      return Err(err);
    }
    let state = {
      let frame = encode()?;
      let state = Rc::new(Cell::new(FrameState::Queued));
      self.inner.borrow_mut().outbound.push_back(OutboundFrame {
        bytes: frame,
        state: state.clone(),
      });
      self.last_queued = Some(state.clone());
      state
    };
    self.doorbell.notify(usize::MAX);
    self.wait_settled(state).await
  }

  async fn enqueue(&self, frame: Vec<u8>) -> Result<(), Error> {
    let state = Rc::new(Cell::new(FrameState::Queued));
    {
      let mut inner = self.inner.borrow_mut();
      if let Some(kind) = inner.poisoned {
        return Err(Error::Io(kind.into()));
      }
      if !inner.read_half_alive {
        return Err(Error::ReadHalfGone);
      }
      // The protocol's `Terminal` refusal covers the ENCODE step that ran
      // before this one; this covers the QUEUE. Nothing put here after the
      // handshake completed would ever be written — §5.5.1 (line 2023 of
      // `.rfc-cache/rfc6455.txt`) — so it is refused rather than parked on a
      // pump that will not pick it up.
      if inner.closed.is_some() {
        return Err(Error::Closed);
      }
      inner.outbound.push_back(OutboundFrame {
        bytes: frame,
        state: state.clone(),
      });
    }
    self.doorbell.notify(usize::MAX);
    self.wait_settled(state).await
  }

  async fn wait_settled(&self, state: Rc<Cell<FrameState>>) -> Result<(), Error> {
    loop {
      match state.get() {
        FrameState::Queued => {}
        FrameState::Written => return Ok(()),
        FrameState::Failed(kind) => return Err(Error::Io(kind.into())),
        FrameState::Orphaned => return Err(Error::ReadHalfGone),
        // Not `Io` (the transport is fine) and not `ReadHalfGone` (the pump
        // is alive and just finished the handshake): the connection closed
        // under a frame that was legal when it was encoded.
        FrameState::ClosedBeforeWrite => return Err(Error::Closed),
      }
      let listener = self.doorbell.listen();
      if state.get() != FrameState::Queued {
        continue;
      }
      listener.await;
    }
  }

  #[cfg(test)]
  pub(crate) fn queued_frames(&self) -> usize {
    self
      .inner
      .borrow()
      .outbound
      .iter()
      .filter(|f| {
        self
          .last_queued
          .as_ref()
          .is_some_and(|mine| Rc::ptr_eq(&f.state, mine))
      })
      .count()
  }

  #[cfg(test)]
  pub(crate) fn outbound_len(&self) -> usize {
    self.inner.borrow().outbound.len()
  }

  #[cfg(all(test, feature = "deflate"))]
  pub(crate) fn outbound_capacity(&self) -> usize {
    self
      .inner
      .borrow()
      .outbound
      .iter()
      .map(|f| f.bytes.capacity())
      .sum()
  }
}
