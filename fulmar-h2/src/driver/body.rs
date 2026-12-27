//! Streamed inbound body reader (`Received`), outbound `BodySource` pump, and stream pull waker.

use crate::{
  driver::{
    credit,
    owner::{DriverRole, Hub},
  },
  engine::StreamKey,
};
use fulmar_proto::{
  BodyLength, BodySender, BodySource, Bytes, Error, ErrorKind, Fields, Limit, RetryClass,
  mux::{InboundCell, Inbox, PushError, Reply, Sharing, Threads},
};
use std::{
  collections::VecDeque,
  future::{Future, poll_fn},
  mem,
  pin::{Pin, pin},
  sync::Arc,
  task::{Context, Poll, Wake, Waker},
};

/// Maximum consecutive empty chunks skipped by the pump before yielding once.
const MAX_EMPTY_CHUNKS: usize = 32;

/// Answer delivered through a collector's [`Reply`].
pub(crate) type CollectAnswer = Result<(Vec<u8>, Option<Fields>), Error>;

/// How a body reader, response writer, or tunnel finished with its stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseKind {
  /// Completed cleanly.
  Whole,
  /// Abandoned, failed, or dropped before its end.
  Cut,
  /// Tunnel dropped after `poll_close`: drain queued outbound bytes, `finish`, then `release`.
  Closed,
}

/// Request sent from [`Received::poll_collect`] to ask the owner to gather the rest of a body
/// directly into one vector.
pub(crate) struct Collect<S: Sharing> {
  pub(crate) key: StreamKey,
  pub(crate) limit: usize,
  pub(crate) have: VecDeque<Bytes>,
  pub(crate) reply: S::Ref<Reply<CollectAnswer, S>>,
}

/// Boxed caller-side future pumping chunks from an application [`BodySource`] into a
/// [`BodySender`].
pub(crate) type Pump = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Builds the error returned when a collected body exceeds its caller-specified limit.
pub(crate) fn refused_collect() -> Error {
  Error::new(ErrorKind::Refused(Limit::Collect), RetryClass::Unknown)
}

/// RAII wrapper ensuring `BodySource::complete` or `BodySource::abandon` runs exactly once.
struct SourceGuard(Option<Box<dyn BodySource>>);

impl SourceGuard {
  fn new(source: Box<dyn BodySource>) -> Self {
    Self(Some(source))
  }

  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    match self.0.as_mut() {
      Some(source) => source.poll_data(cx),
      None => Poll::Ready(None),
    }
  }

  fn finish_complete(mut self) -> Option<Fields> {
    let mut source = self.0.take()?;
    let trailers = source.trailers();
    source.complete();
    trailers
  }

  fn abandon_now(mut self) {
    if let Some(source) = self.0.take() {
      source.abandon();
    }
  }
}

impl Drop for SourceGuard {
  fn drop(&mut self) {
    if let Some(source) = self.0.take() {
      source.abandon();
    }
  }
}

/// Pumps chunks from `source` into `sender` until the source ends, fails, or the receiver closes.
///
/// Used by server `Responder::respond` when the application hands over a `BodySource`, so the
/// source is polled strictly on the handler's task and never on the connection owner.
pub(crate) async fn pump_source_to_sender(
  source: Box<dyn BodySource>,
  mut sender: BodySender,
) -> Result<(), Error> {
  let mut source = SourceGuard::new(source);
  let mut empty_in_a_row: usize = 0;
  loop {
    let next = {
      let mut closed = pin!(sender.closed());
      poll_fn(|cx| match source.poll_data(cx) {
        Poll::Ready(item) => Poll::Ready(Some(item)),
        Poll::Pending => {
          if closed.as_mut().poll(cx).is_ready() {
            Poll::Ready(None)
          } else {
            Poll::Pending
          }
        }
      })
      .await
    };
    let Some(item) = next else {
      source.abandon_now();
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    };
    match item {
      Some(Ok(chunk)) if chunk.is_empty() => {
        empty_in_a_row = empty_in_a_row.saturating_add(1);
        if empty_in_a_row >= MAX_EMPTY_CHUNKS {
          empty_in_a_row = 0;
          let mut yielded = false;
          poll_fn(|cx| {
            if yielded {
              Poll::Ready(())
            } else {
              yielded = true;
              cx.waker().wake_by_ref();
              Poll::Pending
            }
          })
          .await;
        }
      }
      Some(Ok(chunk)) => {
        empty_in_a_row = 0;
        if sender.send(chunk).await.is_err() {
          source.abandon_now();
          return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
        }
      }
      Some(Err(err)) => {
        source.abandon_now();
        sender.fail(err.clone());
        return Err(err);
      }
      None => {
        let trailers = source.finish_complete();
        sender.finish(trailers);
        return Ok(());
      }
    }
  }
}

/// Creates a caller-polled pump forwarding chunks from `source` into `sender`.
///
/// The owner never polls application code; the caller's request future and then the response
/// body poll this future until it finishes or is dropped.
pub(crate) fn make_pump(source: Box<dyn BodySource>, sender: BodySender) -> Pump {
  Box::pin(async move {
    let _ = pump_source_to_sender(source, sender).await;
  })
}

/// Stream-specific waker pushing `key` into the owner's `pulls` inbox whenever the outbound
/// [`BodyReceiver`](fulmar_proto::BodyReceiver) becomes readable.
struct PullWaker {
  key: StreamKey,
  pulls: Arc<Inbox<StreamKey, Threads>>,
}

impl Wake for PullWaker {
  fn wake(self: Arc<Self>) {
    let _ = self.pulls.push(self.key, None);
  }

  fn wake_by_ref(self: &Arc<Self>) {
    let _ = self.pulls.push(self.key, None);
  }
}

/// Allocates one stream waker backed by `pulls`.
pub(crate) fn make_pull_waker(key: StreamKey, pulls: &Arc<Inbox<StreamKey, Threads>>) -> Waker {
  Waker::from(Arc::new(PullWaker {
    key,
    pulls: Arc::clone(pulls),
  }))
}

/// State of an in-progress [`Received::poll_collect`].
enum CollectState<S: Sharing> {
  /// Owner accepted `Collect` and will deliver the completed vector through this reply.
  Waiting(S::Ref<Reply<CollectAnswer, S>>),
  /// `Collect` push was refused because the owner ended; drain remaining chunks and the end
  /// directly from the cell.
  FromCell { have: Vec<u8>, limit: usize },
}

/// Reader half of a streamed inbound HTTP/2 body.
///
/// Implements [`BodySource`] for every `S: Sharing` for which `Self: Send`, and is shared
/// between client and server roles.
pub(crate) struct Received<Ro: DriverRole<S>, S: Sharing> {
  hub: S::Ref<Hub<Ro, S>>,
  key: StreamKey,
  cell: S::Ref<InboundCell<S>>,
  tell_at: usize,
  taken: VecDeque<Bytes>,
  length: BodyLength,
  trailers: Option<Fields>,
  end: Option<Result<(), Error>>,
  pump: Option<Pump>,
  collecting: Option<CollectState<S>>,
  needs_begin: bool,
  released: bool,
}

impl<Ro: DriverRole<S>, S: Sharing> Received<Ro, S> {
  /// Creates a reader bound to `key`, `cell`, and the initial reporting threshold `tell_at`.
  pub(crate) fn new(
    hub: S::Ref<Hub<Ro, S>>,
    key: StreamKey,
    cell: S::Ref<InboundCell<S>>,
    tell_at: usize,
    length: BodyLength,
  ) -> Self {
    Self::with_begin(hub, key, cell, tell_at, length, false)
  }

  /// Creates a server request body reader that pushes `Begin(key)` on its first poll.
  pub(crate) fn new_server(
    hub: S::Ref<Hub<Ro, S>>,
    key: StreamKey,
    cell: S::Ref<InboundCell<S>>,
    tell_at: usize,
    length: BodyLength,
  ) -> Self {
    Self::with_begin(hub, key, cell, tell_at, length, true)
  }

  fn with_begin(
    hub: S::Ref<Hub<Ro, S>>,
    key: StreamKey,
    cell: S::Ref<InboundCell<S>>,
    tell_at: usize,
    length: BodyLength,
    needs_begin: bool,
  ) -> Self {
    Self {
      hub,
      key,
      cell,
      tell_at: tell_at.max(1),
      taken: VecDeque::new(),
      length,
      trailers: None,
      end: None,
      pump: None,
      collecting: None,
      needs_begin,
      released: false,
    }
  }

  fn send_begin(&mut self) {
    if self.needs_begin {
      self.needs_begin = false;
      if let Some(cmd) = Ro::begin_cmd(self.key) {
        let _ = self.hub.inbox.push(cmd, None);
      }
    }
  }

  /// Attaches an unfinished caller-side request [`Pump`] so subsequent body polls drive it.
  pub(crate) fn attach_pump(&mut self, pump: Option<Pump>) {
    self.pump = pump;
  }

  fn poll_pump(&mut self, cx: &mut Context<'_>) {
    if let Some(pump) = self.pump.as_mut()
      && pump.as_mut().poll(cx).is_ready()
    {
      self.pump = None;
    }
  }

  fn consume_length(&mut self, bytes: usize) {
    if let BodyLength::Exact(rem) = self.length {
      self.length = BodyLength::Exact(rem.saturating_sub(bytes as u64));
    }
  }

  fn release(&mut self, kind: ReleaseKind) {
    if self.released {
      return;
    }
    self.released = true;
    let had_unfinished_pump = self.pump.take().is_some();
    if let Some(CollectState::Waiting(reply)) = self.collecting.take() {
      let _ = reply.give_up();
    }
    let effective_kind = if had_unfinished_pump {
      ReleaseKind::Cut
    } else {
      kind
    };
    let _ = self
      .hub
      .inbox
      .push(Ro::released_cmd(self.key, effective_kind), None);
  }

  fn poll_collect_from_cell(&mut self, cx: &mut Context<'_>) -> Poll<Result<Vec<u8>, Error>> {
    loop {
      let Poll::Ready(taken) = self.cell.poll_take(cx, &mut self.taken, usize::MAX) else {
        return Poll::Pending;
      };
      let Some(CollectState::FromCell { have, limit }) = self.collecting.as_mut() else {
        return Poll::Ready(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown)));
      };
      let lim = *limit;
      while let Some(chunk) = self.taken.pop_front() {
        if have.len().checked_add(chunk.len()).is_none_or(|n| n > lim)
          || have.try_reserve(chunk.len()).is_err()
        {
          self.collecting = None;
          self.taken.clear();
          self.end = Some(Err(refused_collect()));
          self.length = BodyLength::Unknown;
          return Poll::Ready(Err(refused_collect()));
        }
        have.extend_from_slice(&chunk);
      }
      if let Some(end) = taken.into_end() {
        let buf = match self.collecting.take() {
          Some(CollectState::FromCell { have, .. }) => have,
          _ => Vec::new(),
        };
        return match end {
          Ok(trailers) => {
            if trailers.is_some() {
              self.trailers = trailers;
            }
            self.end = Some(Ok(()));
            self.length = BodyLength::Exact(0);
            Poll::Ready(Ok(buf))
          }
          Err(err) => {
            self.end = Some(Err(err.clone()));
            self.length = BodyLength::Unknown;
            Poll::Ready(Err(err))
          }
        };
      }
    }
  }
}

impl<Ro: DriverRole<S>, S: Sharing> Drop for Received<Ro, S> {
  fn drop(&mut self) {
    self.release(ReleaseKind::Cut);
  }
}

impl<Ro: DriverRole<S>, S: Sharing> BodySource for Received<Ro, S>
where
  Self: Send,
{
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    self.send_begin();
    self.poll_pump(cx);

    if let Some(chunk) = self.taken.pop_front() {
      self.consume_length(chunk.len());
      return Poll::Ready(Some(Ok(chunk)));
    }
    if let Some(end) = self.end.as_ref() {
      return match end {
        Ok(()) => {
          self.length = BodyLength::Exact(0);
          Poll::Ready(None)
        }
        Err(err) => {
          self.length = BodyLength::Unknown;
          Poll::Ready(Some(Err(err.clone())))
        }
      };
    }

    let Poll::Ready((taken, should_tell)) = credit::reader_poll_take(
      &self.cell,
      &self.hub.low,
      self.tell_at,
      cx,
      &mut self.taken,
      1,
    ) else {
      return Poll::Pending;
    };

    if should_tell {
      let _ = self.hub.inbox.push(Ro::credit_cmd(self.key), None);
    }

    if let Some(end) = taken.into_end() {
      match end {
        Ok(trailers) => {
          if trailers.is_some() {
            self.trailers = trailers;
          }
          self.end = Some(Ok(()));
        }
        Err(err) => {
          self.end = Some(Err(err));
        }
      }
    }

    if let Some(chunk) = self.taken.pop_front() {
      self.consume_length(chunk.len());
      return Poll::Ready(Some(Ok(chunk)));
    }
    match self.end.as_ref() {
      Some(Ok(())) => {
        self.length = BodyLength::Exact(0);
        Poll::Ready(None)
      }
      Some(Err(err)) => {
        self.length = BodyLength::Unknown;
        Poll::Ready(Some(Err(err.clone())))
      }
      None => {
        cx.waker().wake_by_ref();
        Poll::Pending
      }
    }
  }

  fn poll_collect(
    &mut self,
    cx: &mut Context<'_>,
    limit: usize,
  ) -> Option<Poll<Result<Vec<u8>, Error>>> {
    self.send_begin();
    self.poll_pump(cx);

    if let Some(state) = self.collecting.as_ref() {
      return match state {
        CollectState::Waiting(reply) => match reply.poll_take(cx) {
          Poll::Pending => Some(Poll::Pending),
          Poll::Ready(Ok((vec, trailers))) => {
            self.collecting = None;
            if trailers.is_some() {
              self.trailers = trailers;
            }
            self.end = Some(Ok(()));
            self.length = BodyLength::Exact(0);
            Some(Poll::Ready(Ok(vec)))
          }
          Poll::Ready(Err(err)) => {
            self.collecting = None;
            self.end = Some(Err(err.clone()));
            self.length = BodyLength::Unknown;
            Some(Poll::Ready(Err(err)))
          }
        },
        CollectState::FromCell { .. } => Some(self.poll_collect_from_cell(cx)),
      };
    }

    if let Some(end) = self.end.as_ref() {
      return match end {
        Ok(()) => {
          self.length = BodyLength::Exact(0);
          Some(Poll::Ready(assemble_chunks(&mut self.taken, limit)))
        }
        Err(err) => {
          self.taken.clear();
          self.length = BodyLength::Unknown;
          Some(Poll::Ready(Err(err.clone())))
        }
      };
    }

    // Take everything currently in the cell once without registering a wakeup on an empty cell.
    let mut noop_cx = Context::from_waker(Waker::noop());
    if let Poll::Ready(taken) = self
      .cell
      .poll_take(&mut noop_cx, &mut self.taken, usize::MAX)
      && let Some(end) = taken.into_end()
    {
      return match end {
        Ok(trailers) => {
          if trailers.is_some() {
            self.trailers = trailers;
          }
          self.end = Some(Ok(()));
          self.length = BodyLength::Exact(0);
          Some(Poll::Ready(assemble_chunks(&mut self.taken, limit)))
        }
        Err(err) => {
          self.taken.clear();
          self.end = Some(Err(err.clone()));
          self.length = BodyLength::Unknown;
          Some(Poll::Ready(Err(err)))
        }
      };
    }

    let have = mem::take(&mut self.taken);
    let have_bytes = have
      .iter()
      .fold(0usize, |acc, b| acc.saturating_add(b.len()));
    if have_bytes > limit {
      self.end = Some(Err(refused_collect()));
      self.length = BodyLength::Unknown;
      return Some(Poll::Ready(Err(refused_collect())));
    }

    let reply = Reply::<CollectAnswer, S>::waiting(cx.waker());
    let cmd = Ro::collect_cmd(Box::new(Collect {
      key: self.key,
      limit,
      have,
      reply: reply.clone(),
    }));
    match self.hub.inbox.push(cmd, None) {
      Ok(()) => {
        self.collecting = Some(CollectState::Waiting(reply));
        Some(Poll::Pending)
      }
      Err(PushError::Closed(cmd) | PushError::Full(cmd)) => {
        let mut recovered = Ro::into_collect(cmd)
          .map(|boxed| boxed.have)
          .unwrap_or_default();
        let buf = match assemble_chunks(&mut recovered, limit) {
          Ok(buf) => buf,
          Err(err) => {
            self.end = Some(Err(err.clone()));
            self.length = BodyLength::Unknown;
            return Some(Poll::Ready(Err(err)));
          }
        };
        self.collecting = Some(CollectState::FromCell { have: buf, limit });
        Some(self.poll_collect_from_cell(cx))
      }
    }
  }

  fn length(&self) -> BodyLength {
    self.length
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }

  fn complete(mut self: Box<Self>) {
    self.release(ReleaseKind::Whole);
  }

  fn abandon(mut self: Box<Self>) {
    self.release(ReleaseKind::Cut);
  }
}

/// Concatenates `chunks` into one vector if their total length does not exceed `limit`.
fn assemble_chunks(chunks: &mut VecDeque<Bytes>, limit: usize) -> Result<Vec<u8>, Error> {
  let mut total = 0usize;
  for chunk in chunks.iter() {
    total = total
      .checked_add(chunk.len())
      .filter(|&n| n <= limit)
      .ok_or_else(refused_collect)?;
  }
  if chunks.is_empty() {
    return Ok(Vec::new());
  }
  if chunks.len() == 1
    && let Some(only) = chunks.pop_front()
  {
    return Ok(Vec::from(only));
  }
  let mut out = Vec::new();
  out
    .try_reserve_exact(total)
    .map_err(|_| refused_collect())?;
  for chunk in chunks.drain(..) {
    out.extend_from_slice(&chunk);
  }
  Ok(out)
}
