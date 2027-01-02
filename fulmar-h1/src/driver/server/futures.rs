//! Async operations and cancellation guards for the HTTP/1.1 server driver.
//!
//! All types here are generic over `(T: TcpStream, C: Clock)` so the production
//! driver and `cfg(fulmar_loom)` tests exercise the exact same state machine.

#[cfg(feature = "websocket")]
use crate::driver::server::core::WsStageError;
use crate::{
  driver::{
    output::StageError,
    server::{
      body::ServerBodySource,
      core::{
        Clock, Core, Link, Party, PumpGoal, PumpOutcome, TakenIo, Turn, UpgradeStageError,
        WriterState,
      },
    },
    sync,
  },
  engine::{FieldList, ResponseStart},
};
use fulmar_net::NetStream;
use fulmar_proto::{
  Body, BodyLength, BodyParts, Bytes, ConnectInfo, Error, ErrorKind, Fields, Limits, Request,
  RequestOptions, Response, RetryClass, StatusCode, Timeouts, Wait, date,
};
use std::{
  fmt,
  future::{Future, poll_fn},
  pin::{Pin, pin},
  sync::Arc,
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

/// Maximum streaming source-poll rounds in one `respond` poll before yielding.
const MAX_STREAM_ROUNDS: usize = 32;

/// Suggested HTTP refusal status recorded alongside a failed upgrade so
/// `UpgradeError::suggested_response` can build an RFC 6455 answer without
/// downcasting or inspecting connection state.
#[cfg(feature = "websocket")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SuggestedStatus {
  /// Client sent a malformed or absent upgrade offer (`400 Bad Request`).
  BadRequest,
  /// Client requested an unsupported `Sec-WebSocket-Version` (`426 Upgrade Required`).
  UpgradeRequired,
  /// This server's own options failed or an internal fault occurred (`500 Internal Server Error`).
  InternalServerError,
}

/// Internal error returned by [`ResponderInner::upgrade`] and `ResponderInner::into_websocket`.
pub(super) struct UpgradeInnerErr<T: agnostic_net::TcpStream, C: Clock> {
  pub(super) error: Error,
  pub(super) responder: Option<ResponderInner<T, C>>,
  #[cfg(feature = "websocket")]
  pub(super) suggestion: SuggestedStatus,
}

impl<T: agnostic_net::TcpStream, C: Clock> fmt::Debug for UpgradeInnerErr<T, C> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UpgradeInnerErr")
      .field("error", &self.error)
      .field("has_responder", &self.responder.is_some())
      .finish()
  }
}

/// Clears `fan.connection` if a loop future (`next_request` or `drive_with`) is
/// dropped while pending.
struct LoopSlotGuard<'a, T: agnostic_net::TcpStream, C: Clock> {
  link: &'a Arc<Link<T, C>>,
  armed: bool,
}

impl<T: agnostic_net::TcpStream, C: Clock> Drop for LoopSlotGuard<'_, T, C> {
  fn drop(&mut self) {
    if !self.armed {
      return;
    }
    let taken = {
      let mut core = sync::lock(&self.link.core);
      let bit = Party::Loop.bit();
      core.waiting &= !bit;
      if (core.has_waker & bit) != 0 {
        core.has_waker &= !bit;
        self.link.fan().slot(Party::Loop).take()
      } else {
        None
      }
    };
    drop(taken);
  }
}

/// Clears `fan.writer` if a non-consuming writer future (`inform`, `send`) is
/// dropped while pending.
struct WriterSlotGuard<'a, T: agnostic_net::TcpStream, C: Clock> {
  link: &'a Arc<Link<T, C>>,
  exchange_no: u64,
  armed: bool,
}

impl<T: agnostic_net::TcpStream, C: Clock> Drop for WriterSlotGuard<'_, T, C> {
  fn drop(&mut self) {
    if !self.armed {
      return;
    }
    let taken = {
      let mut core = sync::lock(&self.link.core);
      if core.exchange_no == self.exchange_no {
        let bit = Party::Writer.bit();
        core.waiting &= !bit;
        if (core.has_waker & bit) != 0 {
          core.has_waker &= !bit;
          self.link.fan().slot(Party::Writer).take()
        } else {
          None
        }
      } else {
        None
      }
    };
    drop(taken);
  }
}

/// Tracks an active `peer_closed` future so dropping it resets
/// `core.peer_closed_waiter` and clears `fan.writer`.
struct PeerClosedGuard<'a, T: agnostic_net::TcpStream, C: Clock> {
  link: &'a Arc<Link<T, C>>,
  exchange_no: u64,
  active: bool,
}

impl<T: agnostic_net::TcpStream, C: Clock> Drop for PeerClosedGuard<'_, T, C> {
  fn drop(&mut self) {
    if !self.active {
      return;
    }
    let taken = {
      let mut core = sync::lock(&self.link.core);
      if core.exchange_no == self.exchange_no {
        core.peer_closed_waiter = false;
        let bit = Party::Writer.bit();
        core.waiting &= !bit;
        if (core.has_waker & bit) != 0 {
          core.has_waker &= !bit;
          self.link.fan().slot(Party::Writer).take()
        } else {
          None
        }
      } else {
        None
      }
    };
    drop(taken);
  }
}

async fn wait_peer_closed<T: agnostic_net::TcpStream, C: Clock>(
  link: &Arc<Link<T, C>>,
  exchange_no: u64,
) {
  let mut guard = PeerClosedGuard {
    link,
    exchange_no,
    active: false,
  };
  #[cfg(fulmar_loom)]
  let faults = link.faults;

  poll_fn(|cx| {
    guard.active = true;
    link.poll_party(Party::Writer, cx, |core, waker| {
      if core.exchange_no != exchange_no {
        guard.active = false;
        return (Some(()), None, false);
      }
      core.peer_closed_waiter = true;
      let (out, drop_io, wake_self) = core.pump(
        Party::Writer,
        waker,
        PumpGoal::PeerClosed,
        #[cfg(fulmar_loom)]
        faults,
      );
      let ready = match out {
        PumpOutcome::Pending => None,
        _ => {
          core.peer_closed_waiter = false;
          guard.active = false;
          Some(())
        }
      };
      (ready, drop_io, wake_self)
    })
  })
  .await;
}

/// Drop disposition for a responder or consuming writer future.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WriterDropMode {
  /// Completed or handed off; nothing to do on drop.
  Done,
  /// Responder was dropped before an answer was given; cut the exchange via `give_up`.
  GiveUp,
  /// Whole response is already queued; mark `writer_done = true` and wake the loop.
  CompleteQueued,
  /// Response head was queued with a body still in flight; cut the response via `give_up`.
  CutSending,
  /// `101 Switching Protocols` was queued; close the socket and mark the turn `Gone`.
  AbortUpgrade,
}

/// Runs the writer drop cleanup for `mode`, shared by [`ResponderInner`] and
/// [`ConsumingWriterGuard`].
fn drop_writer<T: agnostic_net::TcpStream, C: Clock>(
  link: &Link<T, C>,
  exchange_no: u64,
  mode: WriterDropMode,
) {
  if mode == WriterDropMode::Done {
    return;
  }
  link.drop_party(Party::Writer, |core| {
    if core.exchange_no != exchange_no {
      return (false, false, None);
    }
    match mode {
      WriterDropMode::Done => (false, false, None),
      WriterDropMode::GiveUp => {
        let now = core.now_monotonic();
        core.engine.give_up(now);
        core.writer_done = true;
        core.rare = core.rare.wrapping_add(1);
        // No answer will come: clear any lent bytes and tell a waiting reader `Closed`.
        core.lent = 0;
        core.fail_active_body(Error::new(ErrorKind::Closed, RetryClass::Unknown));
        (true, true, None)
      }
      WriterDropMode::CompleteQueued => {
        core.writer_done = true;
        (true, true, None)
      }
      WriterDropMode::CutSending => {
        let now = core.now_monotonic();
        core.engine.give_up(now);
        core.writer_done = true;
        core.rare = core.rare.wrapping_add(1);
        core.lent = 0;
        core.fail_active_body(Error::new(ErrorKind::Closed, RetryClass::Unknown));
        let drop_io = core.take_and_abort().map(TakenIo::aborted);
        (true, true, drop_io)
      }
      WriterDropMode::AbortUpgrade => {
        core.turn = Turn::Gone;
        core.writer_done = true;
        core.closed = true;
        core.rare = core.rare.wrapping_add(1);
        let drop_io = if core.io_failed || !core.output_empty() {
          core.take_and_abort().map(TakenIo::aborted)
        } else {
          core.io.take().map(TakenIo::shutdown)
        };
        (true, true, drop_io)
      }
    }
  });
}

/// Ensures that dropping a consuming writer future after it disarms `Responder`
/// or `BodyWriter` always notifies the loop and leaves the connection in a
/// consistent state.
struct ConsumingWriterGuard<T: agnostic_net::TcpStream, C: Clock> {
  link: Arc<Link<T, C>>,
  exchange_no: u64,
  mode: WriterDropMode,
}

impl<T: agnostic_net::TcpStream, C: Clock> ConsumingWriterGuard<T, C> {
  fn new(link: Arc<Link<T, C>>, exchange_no: u64) -> Self {
    Self {
      link,
      exchange_no,
      mode: WriterDropMode::Done,
    }
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> Drop for ConsumingWriterGuard<T, C> {
  fn drop(&mut self) {
    drop_writer(&self.link, self.exchange_no, self.mode);
  }
}

/// Internal server connection handle generic over `(T, C)`.
pub(super) struct ServerConnInner<T: agnostic_net::TcpStream, C: Clock> {
  pub(super) link: Arc<Link<T, C>>,
}

impl<T: agnostic_net::TcpStream, C: Clock> ServerConnInner<T, C> {
  pub(super) fn new(stream: NetStream<T>, limits: &Limits, timeouts: &Timeouts, clock: C) -> Self {
    Self {
      link: Link::new(stream, limits, timeouts, clock),
    }
  }

  pub(super) fn new_at(
    stream: NetStream<T>,
    limits: &Limits,
    timeouts: &Timeouts,
    clock: C,
    accepted_at: Instant,
  ) -> Self {
    Self {
      link: Link::new_at(stream, limits, timeouts, clock, accepted_at),
    }
  }

  #[cfg(all(test, feature = "tokio", fulmar_loom))]
  pub(super) fn with_faults(
    stream: NetStream<T>,
    limits: &Limits,
    timeouts: &Timeouts,
    clock: C,
    faults: crate::driver::server::core::FaultSwitches,
  ) -> Self {
    Self {
      link: Link::with_faults(stream, limits, timeouts, clock, faults),
    }
  }

  pub(super) fn next_request(&mut self) -> NextRequestFuture<'_, T, C> {
    NextRequestFuture {
      guard: LoopSlotGuard {
        link: &self.link,
        armed: false,
      },
      woken_once: false,
    }
  }

  pub(super) async fn drive_with<F: Future>(&mut self, work: F) -> F::Output {
    let mut work = pin!(work);
    let mut guard = LoopSlotGuard {
      link: &self.link,
      armed: false,
    };
    #[cfg(fulmar_loom)]
    let faults = self.link.faults;

    poll_fn(|cx| {
      let work_poll = work.as_mut().poll(cx);
      if work_poll.is_ready() && !guard.armed && self.link.is_drive_idle() {
        return work_poll;
      }
      guard.armed = true;
      let drive_poll = self.link.poll_party(Party::Loop, cx, |core, waker| {
        let (out, drop_io, wake_self) = core.pump(
          Party::Loop,
          waker,
          PumpGoal::Drive,
          #[cfg(fulmar_loom)]
          faults,
        );
        let ready = match out {
          PumpOutcome::Pending => None,
          other => Some(other),
        };
        (ready, drop_io, wake_self)
      });
      if drive_poll.is_ready() {
        guard.armed = false;
      }
      work_poll
    })
    .await
  }

  pub(super) fn shutdown(&mut self) {
    self.link.drop_party(Party::Loop, |core| {
      let now = core.now_monotonic();
      core.engine.begin_shutdown(now);
      core.rare = core.rare.wrapping_add(1);
      (true, false, None)
    });
  }

  pub(super) fn abort(&mut self) {
    self.link.drop_party(Party::Loop, |core| {
      if core.turn == Turn::Gone || core.closed {
        return (false, false, None);
      }
      let cut = core.is_cut();
      core.engine.abort();
      let drop_io = core.take_io().map(|mut stream| {
        if cut {
          stream.abort();
          TakenIo::aborted(stream)
        } else {
          TakenIo::shutdown(stream)
        }
      });
      (true, true, drop_io)
    });
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> Drop for ServerConnInner<T, C> {
  fn drop(&mut self) {
    self.link.drop_party(Party::Loop, |core| {
      let now = core.now_monotonic();
      core.engine.begin_shutdown(now);
      core.rare = core.rare.wrapping_add(1);
      (true, true, None)
    });
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> fmt::Debug for ServerConnInner<T, C> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let core = sync::lock(&self.link.core);
    f.debug_struct("ServerConnection")
      .field("info", &self.link.info)
      .field("core", &*core)
      .finish()
  }
}

/// Internal responder handle generic over `(T, C)`.
pub(super) struct ResponderInner<T: agnostic_net::TcpStream, C: Clock> {
  pub(super) link: Arc<Link<T, C>>,
  pub(super) exchange_no: u64,
  on_drop: WriterDropMode,
}

impl<T: agnostic_net::TcpStream, C: Clock> ResponderInner<T, C> {
  pub(super) fn new(link: Arc<Link<T, C>>, exchange_no: u64) -> Self {
    Self {
      link,
      exchange_no,
      on_drop: WriterDropMode::GiveUp,
    }
  }

  pub(super) fn info(&self) -> &ConnectInfo {
    &self.link.info
  }

  pub(super) fn set_limit_for(&mut self, wait: Wait, limit: Option<Duration>) {
    let mut core = sync::lock(&self.link.core);
    if core.exchange_no == self.exchange_no {
      let now = core.now_monotonic();
      core.engine.set_limit_for(now, wait, limit);
      if wait == Wait::Write {
        core.write_timeout = limit;
      }
    }
  }

  pub(super) fn set_max_body(&mut self, bytes: Option<u64>) {
    let mut core = sync::lock(&self.link.core);
    if core.exchange_no == self.exchange_no {
      core.engine.set_max_body(bytes);
    }
  }

  pub(super) async fn inform(&mut self, status: StatusCode, fields: &Fields) -> Result<(), Error> {
    if !status.is_informational()
      || status == StatusCode::CONTINUE
      || status == StatusCode::SWITCHING_PROTOCOLS
    {
      return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown));
    }

    let mut guard = WriterSlotGuard {
      link: &self.link,
      exchange_no: self.exchange_no,
      armed: false,
    };
    let mut queued = false;
    #[cfg(fulmar_loom)]
    let faults = self.link.faults;

    poll_fn(|cx| {
      guard.armed = true;
      let poll = self.link.poll_party(Party::Writer, cx, |core, waker| {
        if !queued {
          if core.closed
            || core.io_failed
            || core.turn == Turn::Gone
            || core.exchange_no != self.exchange_no
          {
            return (Some(Err(core.write_error_or_closed())), None, false);
          }
          if core.writer_state != WriterState::Owed {
            return (
              Some(Err(Error::new(
                ErrorKind::InvalidMessage,
                RetryClass::Unknown,
              ))),
              None,
              false,
            );
          }
          let now = core.now_monotonic();
          let list = FieldList::from(fields);
          match core
            .output
            .write_with(|buf| core.engine.inform(now, status, list, buf))
          {
            Ok(()) => {
              queued = true;
            }
            Err(err) => {
              return (Some(Err(stage_to_error(err, core))), None, false);
            }
          }
        }

        let (out, drop_io, wake_self) = core.pump(
          Party::Writer,
          waker,
          PumpGoal::WriteFlush,
          #[cfg(fulmar_loom)]
          faults,
        );
        let ready = match out {
          PumpOutcome::Pending => None,
          PumpOutcome::WriteReady => Some(Ok(())),
          PumpOutcome::WriteErr(err) => Some(Err(err)),
          _ => Some(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))),
        };
        (ready, drop_io, wake_self)
      });
      if poll.is_ready() {
        guard.armed = false;
      }
      poll
    })
    .await
  }

  pub(super) async fn peer_closed(&mut self) {
    wait_peer_closed(&self.link, self.exchange_no).await;
  }

  pub(super) fn respond(self, response: Response) -> RespondFuture<T, C> {
    RespondFuture {
      state: RespondState::Init(Some((self, response))),
    }
  }

  async fn respond_streamed(
    mut self,
    head: fulmar_proto::ResponseHead,
    parts: BodyParts,
  ) -> Result<(), Error> {
    let body = Body::from(parts);
    let expected = body.length();
    let mut body = Some(body);
    let has_trailers = matches!(expected, BodyLength::Unknown);
    let mut guard = ConsumingWriterGuard::new(Arc::clone(&self.link), self.exchange_no);

    #[cfg(fulmar_loom)]
    let faults = self.link.faults;
    #[cfg(fulmar_loom)]
    let early_turn = faults.early_turn;
    #[cfg(not(fulmar_loom))]
    let early_turn = false;

    enum StreamStage {
      BeforeHead,
      Streaming {
        takes_body: bool,
        send_high_water: usize,
        sent: u64,
      },
      Flushing,
    }

    let mut stage = StreamStage::BeforeHead;
    let mut head_opt = Some(head);

    poll_fn(|cx| {
      // Phase 1: queue response head in one critical section.
      if matches!(stage, StreamStage::BeforeHead) {
        let Some(head) = head_opt.take() else {
          return Poll::Ready(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown)));
        };

        let init = self.link.poll_party(Party::Writer, cx, |core, _waker| {
          if core.closed
            || core.io_failed
            || core.turn == Turn::Gone
            || core.exchange_no != self.exchange_no
          {
            self.on_drop = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            return (Some(Err(core.write_error_or_closed())), None, false);
          }

          let now = core.now_monotonic();
          let status = head.status();
          let start = ResponseStart::new(status)
            .with_fields(FieldList::from(head.fields()))
            .with_body(expected)
            .with_trailers(has_trailers);

          let head_res = date::with_date(|d| {
            core
              .output
              .write_with(|buf| core.engine.respond(now, start.with_date(d), buf))
          });

          if let Err(err) = head_res {
            let error = stage_to_error(err, core);
            return (Some(Err(error)), None, false);
          }

          let takes_body = core.engine.takes_body();
          let forbids_body = core.req_is_head
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED
            || (!takes_body && expected != BodyLength::Exact(0));
          let send_high_water = core.send_high_water;

          self.on_drop = WriterDropMode::Done;
          if takes_body {
            guard.mode = WriterDropMode::CutSending;
            core.writer_state = WriterState::Sending;
          } else {
            guard.mode = WriterDropMode::CompleteQueued;
            core.writer_state = WriterState::Complete;
            core.detach_unread_body(now);
          }
          (
            Some(Ok((forbids_body, takes_body, send_high_water))),
            None,
            false,
          )
        });

        match init {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
          Poll::Ready(Ok((forbids_body, takes_body, send_high_water))) => {
            if forbids_body {
              // Drop the application's body source outside the lock.
              drop(body.take());
              stage = StreamStage::Flushing;
            } else if !takes_body {
              if let Some(done) = body.take() {
                complete_body(done);
              }
              stage = StreamStage::Flushing;
            } else {
              stage = StreamStage::Streaming {
                takes_body,
                send_high_water,
                sent: 0,
              };
            }
          }
        }
      }

      // Phase 2: pull pieces outside the lock and queue/pump in bounded rounds.
      if let StreamStage::Streaming {
        takes_body,
        send_high_water,
        sent,
      } = &mut stage
      {
        let mut hit_round_limit = false;
        let mut transitioned_to_flushing = false;

        for _ in 0..MAX_STREAM_ROUNDS {
          // Ensure output is below the high-water mark before pulling more from the source.
          let room_poll = self.link.poll_party(Party::Writer, cx, |core, waker| {
            let (out, drop_io, wake_self) = core.pump(
              Party::Writer,
              waker,
              PumpGoal::WriteRoom,
              #[cfg(fulmar_loom)]
              faults,
            );
            match out {
              PumpOutcome::Pending => (None, drop_io, wake_self),
              PumpOutcome::WriteReady => {
                (Some(Ok(core.output_waiting_bytes())), drop_io, wake_self)
              }
              PumpOutcome::WriteErr(err) => {
                guard.mode = WriterDropMode::Done;
                core.writer_done = true;
                let now = core.now_monotonic();
                core.settle_turn(now, early_turn);
                (Some(Err(err)), drop_io, wake_self)
              }
              _ => {
                guard.mode = WriterDropMode::Done;
                core.writer_done = true;
                let now = core.now_monotonic();
                core.settle_turn(now, early_turn);
                (
                  Some(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))),
                  drop_io,
                  wake_self,
                )
              }
            }
          });

          let waiting_now = match room_poll {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => {
              drop(body.take());
              return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(w)) => w,
          };

          // Poll the application's body source OUTSIDE the lock with the writer's own waker.
          let budget = send_high_water.saturating_sub(waiting_now);
          let mut batch: Vec<Bytes> = Vec::new();
          let mut batch_bytes: usize = 0;
          let mut source_done = false;
          let mut source_more = false;
          let mut source_err: Option<Error> = None;
          let mut length_err = false;

          if let Some(src) = body.as_mut() {
            loop {
              match src.poll_data(cx) {
                Poll::Pending => break,
                Poll::Ready(Some(Err(err))) => {
                  source_err = Some(err);
                  break;
                }
                Poll::Ready(Some(Ok(piece))) => {
                  let piece_u64 = u64::try_from(piece.len()).unwrap_or(u64::MAX);
                  let projected = sent
                    .saturating_add(u64::try_from(batch_bytes).unwrap_or(u64::MAX))
                    .saturating_add(piece_u64);
                  if let BodyLength::Exact(max) = expected
                    && projected > max
                  {
                    length_err = true;
                    break;
                  }
                  batch_bytes = batch_bytes.saturating_add(piece.len());
                  batch.push(piece);
                  if let BodyLength::Exact(max) = expected
                    && projected == max
                  {
                    source_done = true;
                    break;
                  }
                  if batch_bytes >= budget {
                    source_more = true;
                    break;
                  }
                }
                Poll::Ready(None) => {
                  let projected =
                    sent.saturating_add(u64::try_from(batch_bytes).unwrap_or(u64::MAX));
                  if let BodyLength::Exact(max) = expected
                    && projected < max
                  {
                    length_err = true;
                    break;
                  }
                  source_done = true;
                  break;
                }
              }
            }
          } else {
            source_done = true;
          }

          let trailers = if source_done && has_trailers {
            body.as_mut().and_then(Body::trailers)
          } else {
            None
          };

          // Queue the batch (or handle source/length failure) under one lock and pump.
          enum BatchStep {
            GoFlushing,
            MoreBelowMark,
            Failed(Error),
          }

          let step = self.link.poll_party(Party::Writer, cx, |core, waker| {
            let now = core.now_monotonic();

            if let Some(err) = source_err.take() {
              let wrapped = Error::new(ErrorKind::BodySource, RetryClass::Unknown).with_source(err);
              guard.mode = WriterDropMode::Done;
              core.record_conn_error(wrapped.clone());
              core.engine.give_up(now);
              core.writer_done = true;
              let drop_io = core.take_and_abort();
              core.settle_turn(now, early_turn);
              return (Some(BatchStep::Failed(wrapped)), drop_io, false);
            }

            if length_err {
              let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown);
              guard.mode = WriterDropMode::Done;
              core.engine.give_up(now);
              core.writer_done = true;
              let drop_io = core.take_and_abort();
              core.settle_turn(now, early_turn);
              return (Some(BatchStep::Failed(err)), drop_io, false);
            }

            if core.closed || core.io_failed || core.turn == Turn::Gone {
              guard.mode = WriterDropMode::Done;
              core.writer_done = true;
              core.settle_turn(now, early_turn);
              return (
                Some(BatchStep::Failed(core.write_error_or_closed())),
                None,
                false,
              );
            }

            let coalesce = core.io.as_ref().is_none_or(|io| !io.is_write_vectored());
            if *takes_body {
              for piece in batch.drain(..) {
                let len = u64::try_from(piece.len()).unwrap_or(u64::MAX);
                if let Err(err) = core
                  .output
                  .frame_and_push(piece, coalesce, |buf| core.engine.frame_data(len, buf))
                {
                  guard.mode = WriterDropMode::Done;
                  core.engine.give_up(now);
                  core.writer_done = true;
                  let drop_io = core.take_and_abort();
                  core.settle_turn(now, early_turn);
                  return (
                    Some(BatchStep::Failed(stage_to_error(err, core))),
                    drop_io,
                    false,
                  );
                }
                *sent = sent.saturating_add(len);
              }
            }

            if source_done || core.engine.body_is_full() {
              let list = trailers
                .as_ref()
                .map_or(FieldList::default(), FieldList::from);
              if let Err(err) = core
                .output
                .write_with(|buf| core.engine.finish(now, list, buf))
              {
                guard.mode = WriterDropMode::Done;
                core.engine.give_up(now);
                core.writer_done = true;
                let drop_io = core.take_and_abort();
                core.settle_turn(now, early_turn);
                return (
                  Some(BatchStep::Failed(stage_to_error(err, core))),
                  drop_io,
                  false,
                );
              }
              guard.mode = WriterDropMode::CompleteQueued;
              core.writer_state = WriterState::Complete;
              core.detach_unread_body(now);
              return (Some(BatchStep::GoFlushing), None, false);
            }

            let (out, drop_io, wake_self) = core.pump(
              Party::Writer,
              waker,
              PumpGoal::WriteOnce,
              #[cfg(fulmar_loom)]
              faults,
            );
            match out {
              PumpOutcome::WriteErr(err) => {
                guard.mode = WriterDropMode::Done;
                core.writer_done = true;
                core.settle_turn(now, early_turn);
                (Some(BatchStep::Failed(err)), drop_io, wake_self)
              }
              _ => {
                let waiting_after = core.output_waiting_bytes();
                if source_more && waiting_after < *send_high_water {
                  (Some(BatchStep::MoreBelowMark), drop_io, wake_self)
                } else {
                  // Keep `fan.writer` registered when output is at/above the mark
                  // or waiting on the socket.
                  (None, drop_io, wake_self)
                }
              }
            }
          });

          match step {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(BatchStep::Failed(err)) => {
              drop(body.take());
              return Poll::Ready(Err(err));
            }
            Poll::Ready(BatchStep::GoFlushing) => {
              if let Some(done) = body.take() {
                complete_body(done);
              }
              transitioned_to_flushing = true;
              break;
            }
            Poll::Ready(BatchStep::MoreBelowMark) => {
              hit_round_limit = true;
            }
          }
        }

        if transitioned_to_flushing {
          stage = StreamStage::Flushing;
        } else if hit_round_limit {
          cx.waker().wake_by_ref();
          return Poll::Pending;
        }
      }

      // Phase 3: wait until the kernel has the entire response.
      self.link.poll_party(Party::Writer, cx, |core, waker| {
        let (out, drop_io, wake_self) = core.pump(
          Party::Writer,
          waker,
          PumpGoal::WriteFlush,
          #[cfg(fulmar_loom)]
          faults,
        );
        match out {
          PumpOutcome::Pending => (None, drop_io, wake_self),
          PumpOutcome::WriteReady => {
            guard.mode = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            (Some(Ok(())), drop_io, wake_self)
          }
          PumpOutcome::WriteErr(err) => {
            guard.mode = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            (Some(Err(err)), drop_io, wake_self)
          }
          _ => {
            guard.mode = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            (
              Some(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))),
              drop_io,
              wake_self,
            )
          }
        }
      })
    })
    .await
  }

  pub(super) async fn start(
    mut self,
    response: Response<()>,
    length: BodyLength,
  ) -> Result<BodyWriterInner<T, C>, Error> {
    let mut guard = ConsumingWriterGuard::new(Arc::clone(&self.link), self.exchange_no);
    let mut response_opt = Some(response);
    let mut writer_meta: Option<(bool, bool)> = None;

    #[cfg(fulmar_loom)]
    let faults = self.link.faults;
    #[cfg(fulmar_loom)]
    let early_turn = faults.early_turn;
    #[cfg(not(fulmar_loom))]
    let early_turn = false;

    poll_fn(|cx| {
      self.link.poll_party(Party::Writer, cx, |core, waker| {
        if let Some(response) = response_opt.take() {
          if core.closed
            || core.io_failed
            || core.turn == Turn::Gone
            || core.exchange_no != self.exchange_no
          {
            self.on_drop = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            return (Some(Err(core.write_error_or_closed())), None, false);
          }

          let now = core.now_monotonic();
          let status = response.status();
          let start = ResponseStart::new(status)
            .with_fields(FieldList::from(response.fields()))
            .with_body(length);

          let head_res = date::with_date(|d| {
            core
              .output
              .write_with(|buf| core.engine.respond(now, start.with_date(d), buf))
          });

          if let Err(err) = head_res {
            let error = stage_to_error(err, core);
            return (Some(Err(error)), None, false);
          }

          let takes_body = core.engine.takes_body();
          let forbids_body = core.req_is_head
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED
            || (!takes_body && length != BodyLength::Exact(0));

          self.on_drop = WriterDropMode::Done;
          guard.mode = if takes_body {
            WriterDropMode::CutSending
          } else {
            WriterDropMode::CompleteQueued
          };
          core.writer_state = if takes_body {
            WriterState::Sending
          } else {
            WriterState::Complete
          };
          writer_meta = Some((forbids_body, takes_body));
        }

        let (out, drop_io, wake_self) = core.pump(
          Party::Writer,
          waker,
          PumpGoal::WriteFlush,
          #[cfg(fulmar_loom)]
          faults,
        );
        match out {
          PumpOutcome::Pending => (None, drop_io, wake_self),
          PumpOutcome::WriteReady => {
            guard.mode = WriterDropMode::Done;
            let (forbids_body, takes_body) = writer_meta.unwrap_or((false, false));
            (
              Some(Ok(BodyWriterInner {
                link: Arc::clone(&self.link),
                exchange_no: self.exchange_no,
                expected: length,
                sent: 0,
                response_forbids_body: forbids_body,
                takes_body,
                armed: true,
              })),
              drop_io,
              wake_self,
            )
          }
          PumpOutcome::WriteErr(err) => {
            guard.mode = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            (Some(Err(err)), drop_io, wake_self)
          }
          _ => {
            guard.mode = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            (
              Some(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))),
              drop_io,
              wake_self,
            )
          }
        }
      })
    })
    .await
  }

  pub(super) async fn upgrade(
    mut self,
    response: Response<()>,
  ) -> Result<(NetStream<T>, Arc<ConnectInfo>), UpgradeInnerErr<T, C>> {
    if response.status() != StatusCode::SWITCHING_PROTOCOLS
      || !response.fields().contains("upgrade")
    {
      return Err(UpgradeInnerErr {
        error: Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown),
        responder: Some(self),
        #[cfg(feature = "websocket")]
        suggestion: SuggestedStatus::InternalServerError,
      });
    }

    let mut guard = ConsumingWriterGuard::new(Arc::clone(&self.link), self.exchange_no);
    let mut response_opt = Some(response);

    #[cfg(fulmar_loom)]
    let faults = self.link.faults;
    #[cfg(fulmar_loom)]
    let early_turn = faults.early_turn;
    #[cfg(not(fulmar_loom))]
    let early_turn = false;

    enum UpgradePoll<T: agnostic_net::TcpStream> {
      Switched(NetStream<T>),
      Recoverable { error: Error, client_fault: bool },
      Fatal(Error),
    }

    let result = poll_fn(|cx| {
      self.link.poll_party(Party::Writer, cx, |core, waker| {
        if let Some(response) = response_opt.take() {
          if core.closed
            || core.io_failed
            || core.turn == Turn::Gone
            || core.exchange_no != self.exchange_no
          {
            self.on_drop = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            return (
              Some(UpgradePoll::Fatal(core.write_error_or_closed())),
              None,
              false,
            );
          }

          match core.stage_upgrade(response.fields()) {
            Ok(()) => {
              self.on_drop = WriterDropMode::Done;
              guard.mode = WriterDropMode::AbortUpgrade;
            }
            Err(UpgradeStageError::NoMemory) => {
              let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
              return (
                Some(UpgradePoll::Recoverable {
                  error: err,
                  client_fault: false,
                }),
                None,
                false,
              );
            }
            Err(UpgradeStageError::Invalid(h1_err)) => {
              let err =
                Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_source(h1_err);
              return (
                Some(UpgradePoll::Recoverable {
                  error: err,
                  client_fault: false,
                }),
                None,
                false,
              );
            }
            Err(UpgradeStageError::Transition) => {
              if core.engine.closing().is_none() {
                let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown);
                return (
                  Some(UpgradePoll::Recoverable {
                    error: err,
                    client_fault: true,
                  }),
                  None,
                  false,
                );
              }
              self.on_drop = WriterDropMode::Done;
              core.writer_done = true;
              let now = core.now_monotonic();
              core.settle_turn(now, early_turn);
              let err = Error::new(ErrorKind::Closed, RetryClass::Unknown);
              return (Some(UpgradePoll::Fatal(err)), None, false);
            }
          }
        }

        let (out, drop_io, wake_self) = core.pump(
          Party::Writer,
          waker,
          PumpGoal::UpgradeFlush,
          #[cfg(fulmar_loom)]
          faults,
        );
        match out {
          PumpOutcome::Pending => (None, drop_io, wake_self),
          PumpOutcome::WriteReady => {
            guard.mode = WriterDropMode::Done;
            core.turn = Turn::Gone;
            core.writer_done = true;
            core.rare = core.rare.wrapping_add(1);
            if let Some(mut stream) = core.io.take() {
              stream.settle();
              (Some(UpgradePoll::Switched(stream)), drop_io, wake_self)
            } else {
              (
                Some(UpgradePoll::Fatal(Error::new(
                  ErrorKind::Closed,
                  RetryClass::Unknown,
                ))),
                drop_io,
                wake_self,
              )
            }
          }
          PumpOutcome::WriteErr(err) => {
            guard.mode = WriterDropMode::Done;
            core.turn = Turn::Gone;
            core.writer_done = true;
            let extra_drop = if drop_io.is_none() {
              core.take_and_abort()
            } else {
              drop_io
            };
            (Some(UpgradePoll::Fatal(err)), extra_drop, wake_self)
          }
          _ => {
            guard.mode = WriterDropMode::Done;
            core.turn = Turn::Gone;
            core.writer_done = true;
            let extra_drop = if drop_io.is_none() {
              core.take_and_abort()
            } else {
              drop_io
            };
            (
              Some(UpgradePoll::Fatal(Error::new(
                ErrorKind::Internal,
                RetryClass::Unknown,
              ))),
              extra_drop,
              wake_self,
            )
          }
        }
      })
    })
    .await;

    match result {
      UpgradePoll::Switched(stream) => Ok((stream, Arc::clone(&self.link.info))),
      UpgradePoll::Recoverable {
        error,
        client_fault,
      } => {
        #[cfg(not(feature = "websocket"))]
        let _ = client_fault;
        Err(UpgradeInnerErr {
          error,
          responder: Some(self),
          #[cfg(feature = "websocket")]
          suggestion: if client_fault {
            SuggestedStatus::BadRequest
          } else {
            SuggestedStatus::InternalServerError
          },
        })
      }
      UpgradePoll::Fatal(error) => Err(UpgradeInnerErr {
        error,
        responder: None,
        #[cfg(feature = "websocket")]
        suggestion: SuggestedStatus::InternalServerError,
      }),
    }
  }

  #[cfg(feature = "websocket")]
  pub(super) async fn into_websocket(
    mut self,
    options: &fulmar_reactor::AcceptOptions,
  ) -> Result<(NetStream<T>, websocket_proto::Negotiated), UpgradeInnerErr<T, C>> {
    use h1_proto::TransitionRefused;
    use websocket_proto::handshake::h1::ServerHandshakeError;

    let mut guard = ConsumingWriterGuard::new(Arc::clone(&self.link), self.exchange_no);
    let mut negotiated: Option<websocket_proto::Negotiated> = None;

    #[cfg(fulmar_loom)]
    let faults = self.link.faults;
    #[cfg(fulmar_loom)]
    let early_turn = faults.early_turn;
    #[cfg(not(fulmar_loom))]
    let early_turn = false;

    enum WsPoll<T: agnostic_net::TcpStream> {
      Switched(NetStream<T>),
      Recoverable(Error, SuggestedStatus),
      Fatal(Error),
    }

    let result = poll_fn(|cx| {
      self.link.poll_party(Party::Writer, cx, |core, waker| {
        if negotiated.is_none() {
          if core.closed
            || core.io_failed
            || core.turn == Turn::Gone
            || core.exchange_no != self.exchange_no
          {
            self.on_drop = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            return (
              Some(WsPoll::Fatal(core.write_error_or_closed())),
              None,
              false,
            );
          }

          match core.stage_websocket(options) {
            Ok(agreed) => {
              negotiated = Some(agreed);
              self.on_drop = WriterDropMode::Done;
              guard.mode = WriterDropMode::AbortUpgrade;
            }
            Err(WsStageError::NoOffer) => {
              let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown);
              return (
                Some(WsPoll::Recoverable(err, SuggestedStatus::BadRequest)),
                None,
                false,
              );
            }
            Err(WsStageError::Offer(hs_err)) => {
              let suggestion = if matches!(hs_err, ServerHandshakeError::UnsupportedVersion) {
                SuggestedStatus::UpgradeRequired
              } else {
                SuggestedStatus::BadRequest
              };
              let err =
                Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_source(hs_err);
              return (Some(WsPoll::Recoverable(err, suggestion)), None, false);
            }
            Err(WsStageError::Transition(refused)) => {
              if core.engine.closing().is_none() {
                let suggestion = if refused == TransitionRefused::NO_UPGRADE_OFFERED
                  || refused == TransitionRefused::NOT_OPEN
                  || refused == TransitionRefused::READ_CLOSED
                  || refused == TransitionRefused::REQUEST_INCOMPLETE
                {
                  SuggestedStatus::BadRequest
                } else {
                  SuggestedStatus::InternalServerError
                };
                let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown);
                return (Some(WsPoll::Recoverable(err, suggestion)), None, false);
              }
              self.on_drop = WriterDropMode::Done;
              core.writer_done = true;
              let now = core.now_monotonic();
              core.settle_turn(now, early_turn);
              let err = Error::new(ErrorKind::Closed, RetryClass::Unknown);
              return (Some(WsPoll::Fatal(err)), None, false);
            }
            Err(WsStageError::Step(hs_err)) => {
              let err =
                Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_source(hs_err);
              return (
                Some(WsPoll::Recoverable(
                  err,
                  SuggestedStatus::InternalServerError,
                )),
                None,
                false,
              );
            }
            Err(WsStageError::Internal) => {
              let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
              return (
                Some(WsPoll::Recoverable(
                  err,
                  SuggestedStatus::InternalServerError,
                )),
                None,
                false,
              );
            }
            Err(WsStageError::Fatal(err)) => {
              self.on_drop = WriterDropMode::Done;
              core.turn = Turn::Gone;
              core.writer_done = true;
              let drop_io = core.take_and_abort();
              return (Some(WsPoll::Fatal(err)), drop_io, false);
            }
          }
        }

        let (out, drop_io, wake_self) = core.pump(
          Party::Writer,
          waker,
          PumpGoal::UpgradeFlush,
          #[cfg(fulmar_loom)]
          faults,
        );
        match out {
          PumpOutcome::Pending => (None, drop_io, wake_self),
          PumpOutcome::WriteReady => {
            guard.mode = WriterDropMode::Done;
            core.turn = Turn::Gone;
            core.writer_done = true;
            core.rare = core.rare.wrapping_add(1);
            if let Some(mut stream) = core.io.take() {
              stream.settle();
              (Some(WsPoll::Switched(stream)), drop_io, wake_self)
            } else {
              (
                Some(WsPoll::Fatal(Error::new(
                  ErrorKind::Closed,
                  RetryClass::Unknown,
                ))),
                drop_io,
                wake_self,
              )
            }
          }
          PumpOutcome::WriteErr(err) => {
            guard.mode = WriterDropMode::Done;
            core.turn = Turn::Gone;
            core.writer_done = true;
            let extra_drop = if drop_io.is_none() {
              core.take_and_abort()
            } else {
              drop_io
            };
            (Some(WsPoll::Fatal(err)), extra_drop, wake_self)
          }
          _ => {
            guard.mode = WriterDropMode::Done;
            core.turn = Turn::Gone;
            core.writer_done = true;
            let extra_drop = if drop_io.is_none() {
              core.take_and_abort()
            } else {
              drop_io
            };
            (
              Some(WsPoll::Fatal(Error::new(
                ErrorKind::Internal,
                RetryClass::Unknown,
              ))),
              extra_drop,
              wake_self,
            )
          }
        }
      })
    })
    .await;

    match result {
      WsPoll::Switched(stream) => match negotiated {
        Some(agreed) => Ok((stream, agreed)),
        None => Err(UpgradeInnerErr {
          error: Error::new(ErrorKind::Internal, RetryClass::Unknown),
          responder: None,
          suggestion: SuggestedStatus::InternalServerError,
        }),
      },
      WsPoll::Recoverable(error, suggestion) => Err(UpgradeInnerErr {
        error,
        responder: Some(self),
        suggestion,
      }),
      WsPoll::Fatal(error) => Err(UpgradeInnerErr {
        error,
        responder: None,
        suggestion: SuggestedStatus::InternalServerError,
      }),
    }
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> Drop for ResponderInner<T, C> {
  fn drop(&mut self) {
    drop_writer(&self.link, self.exchange_no, self.on_drop);
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> fmt::Debug for ResponderInner<T, C> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Responder")
      .field("exchange_no", &self.exchange_no)
      .field("on_drop", &self.on_drop)
      .finish_non_exhaustive()
  }
}

/// Internal streaming response body writer generic over `(T, C)`.
pub(super) struct BodyWriterInner<T: agnostic_net::TcpStream, C: Clock> {
  link: Arc<Link<T, C>>,
  exchange_no: u64,
  expected: BodyLength,
  sent: u64,
  response_forbids_body: bool,
  takes_body: bool,
  armed: bool,
}

impl<T: agnostic_net::TcpStream, C: Clock> BodyWriterInner<T, C> {
  pub(super) async fn closed(&mut self) {
    wait_peer_closed(&self.link, self.exchange_no).await;
  }

  pub(super) async fn send(&mut self, data: Bytes) -> Result<(), Error> {
    if data.is_empty() || self.response_forbids_body {
      let core = sync::lock(&self.link.core);
      if core.is_writer_gone(self.exchange_no) {
        return Err(core.write_error_or_closed());
      }
      return Ok(());
    }

    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if let BodyLength::Exact(max) = self.expected
      && self.sent.saturating_add(len) > max
    {
      return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown));
    }

    let mut guard = WriterSlotGuard {
      link: &self.link,
      exchange_no: self.exchange_no,
      armed: false,
    };
    let mut piece = Some(data);
    #[cfg(fulmar_loom)]
    let faults = self.link.faults;

    poll_fn(|cx| {
      guard.armed = true;
      let poll = self.link.poll_party(Party::Writer, cx, |core, waker| {
        if core.is_writer_gone(self.exchange_no) {
          return (Some(Err(core.write_error_or_closed())), None, false);
        }

        if piece.is_some() && core.output_waiting_bytes() >= core.send_high_water {
          let (out, drop_io, wake_self) = core.pump(
            Party::Writer,
            waker,
            PumpGoal::WriteRoom,
            #[cfg(fulmar_loom)]
            faults,
          );
          match out {
            PumpOutcome::Pending => return (None, drop_io, wake_self),
            PumpOutcome::WriteReady => {}
            PumpOutcome::WriteErr(err) => return (Some(Err(err)), drop_io, wake_self),
            _ => {
              return (
                Some(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))),
                drop_io,
                wake_self,
              );
            }
          }
        }

        if let Some(chunk) = piece.take() {
          let coalesce = core.io.as_ref().is_none_or(|io| !io.is_write_vectored());
          let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
          if let Err(err) = core.output.frame_and_push(chunk, coalesce, |buf| {
            core.engine.frame_data(chunk_len, buf)
          }) {
            return (Some(Err(stage_to_error(err, core))), None, false);
          }
          self.sent = self.sent.saturating_add(chunk_len);
        }

        let (out, drop_io, wake_self) = core.pump(
          Party::Writer,
          waker,
          PumpGoal::WriteOnce,
          #[cfg(fulmar_loom)]
          faults,
        );
        match out {
          PumpOutcome::WriteErr(err) => (Some(Err(err)), drop_io, wake_self),
          _ if wake_self => (None, drop_io, true),
          _ => (Some(Ok(())), drop_io, false),
        }
      });
      if poll.is_ready() {
        guard.armed = false;
      }
      poll
    })
    .await
  }

  pub(super) async fn finish(mut self, trailers: Option<&Fields>) -> Result<(), Error> {
    if !self.response_forbids_body
      && let BodyLength::Exact(max) = self.expected
      && self.sent < max
    {
      // End before the declared length: cut the answer immediately and report `InvalidMessage`.
      self.armed = false;
      let exchange_no = self.exchange_no;
      self.link.drop_party(Party::Writer, |core| {
        if core.exchange_no != exchange_no {
          return (false, false, None);
        }
        let now = core.now_monotonic();
        core.engine.give_up(now);
        core.writer_done = true;
        core.rare = core.rare.wrapping_add(1);
        core.lent = 0;
        core.fail_active_body(Error::new(ErrorKind::Closed, RetryClass::Unknown));
        let drop_io = core.take_and_abort().map(TakenIo::aborted);
        (true, true, drop_io)
      });
      return Err(Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown));
    }

    let mut guard = ConsumingWriterGuard::new(Arc::clone(&self.link), self.exchange_no);
    let mut queued = false;

    #[cfg(fulmar_loom)]
    let faults = self.link.faults;
    #[cfg(fulmar_loom)]
    let early_turn = faults.early_turn;
    #[cfg(not(fulmar_loom))]
    let early_turn = false;

    poll_fn(|cx| {
      self.link.poll_party(Party::Writer, cx, |core, waker| {
        if !queued {
          if core.closed
            || core.io_failed
            || core.turn == Turn::Gone
            || core.exchange_no != self.exchange_no
          {
            self.armed = false;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            return (Some(Err(core.write_error_or_closed())), None, false);
          }

          let now = core.now_monotonic();
          let list = if self.takes_body && !self.response_forbids_body {
            trailers.map_or(FieldList::default(), FieldList::from)
          } else {
            FieldList::default()
          };
          if let Err(err) = core
            .output
            .write_with(|buf| core.engine.finish(now, list, buf))
          {
            self.armed = false;
            core.engine.give_up(now);
            core.writer_done = true;
            let drop_io = core.take_and_abort();
            core.settle_turn(now, early_turn);
            return (Some(Err(stage_to_error(err, core))), drop_io, false);
          }

          queued = true;
          self.armed = false;
          guard.mode = WriterDropMode::CompleteQueued;
          core.writer_state = WriterState::Complete;
          core.detach_unread_body(now);
        }

        let (out, drop_io, wake_self) = core.pump(
          Party::Writer,
          waker,
          PumpGoal::WriteFlush,
          #[cfg(fulmar_loom)]
          faults,
        );
        match out {
          PumpOutcome::Pending => (None, drop_io, wake_self),
          PumpOutcome::WriteReady => {
            guard.mode = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            (Some(Ok(())), drop_io, wake_self)
          }
          PumpOutcome::WriteErr(err) => {
            guard.mode = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            (Some(Err(err)), drop_io, wake_self)
          }
          _ => {
            guard.mode = WriterDropMode::Done;
            core.writer_done = true;
            let now = core.now_monotonic();
            core.settle_turn(now, early_turn);
            (
              Some(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))),
              drop_io,
              wake_self,
            )
          }
        }
      })
    })
    .await
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> Drop for BodyWriterInner<T, C> {
  fn drop(&mut self) {
    if !self.armed {
      return;
    }
    let exchange_no = self.exchange_no;
    let takes_body = self.takes_body;
    self.link.drop_party(Party::Writer, |core| {
      if core.exchange_no != exchange_no {
        return (false, false, None);
      }
      if takes_body {
        let now = core.now_monotonic();
        core.engine.give_up(now);
        core.writer_done = true;
        core.rare = core.rare.wrapping_add(1);
        core.lent = 0;
        core.fail_active_body(Error::new(ErrorKind::Closed, RetryClass::Unknown));
        let drop_io = core.take_and_abort().map(TakenIo::aborted);
        (true, true, drop_io)
      } else {
        core.writer_done = true;
        let now = core.now_monotonic();
        core.detach_unread_body(now);
        (true, true, None)
      }
    });
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> fmt::Debug for BodyWriterInner<T, C> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BodyWriter")
      .field("exchange_no", &self.exchange_no)
      .field("expected", &self.expected)
      .field("sent", &self.sent)
      .field("armed", &self.armed)
      .finish_non_exhaustive()
  }
}

/// Marks a finished `Body` complete without polling its source again.
fn complete_body(body: Body) {
  if let BodyParts::Source(source) = body.into_parts() {
    source.complete();
  }
}

fn stage_to_error<T: agnostic_net::TcpStream, C: Clock>(
  err: StageError,
  core: &Core<T, C>,
) -> Error {
  match err {
    StageError::NoMemory => Error::new(ErrorKind::Internal, RetryClass::Unknown),
    StageError::Refused(h1_err) => {
      if core.closed || core.io_failed || core.engine.closing().is_some() {
        Error::new(ErrorKind::Closed, RetryClass::Unknown).with_source(h1_err)
      } else {
        Error::new(ErrorKind::InvalidMessage, RetryClass::Unknown).with_source(h1_err)
      }
    }
  }
}

/// Named future for [`ServerConnInner::next_request`], avoiding intermediate
/// coroutine moves of [`PumpOutcome`] and [`Request`].
pub(super) struct NextRequestFuture<'a, T: agnostic_net::TcpStream, C: Clock> {
  guard: LoopSlotGuard<'a, T, C>,
  woken_once: bool,
}

impl<T: agnostic_net::TcpStream, C: Clock> Future for NextRequestFuture<'_, T, C> {
  type Output = Result<Option<(Request, ResponderInner<T, C>)>, Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    let link = this.guard.link;
    this.guard.armed = true;
    #[cfg(fulmar_loom)]
    let faults = link.faults;

    let step = |core: &mut Core<T, C>, waker: &Waker| {
      let (out, drop_io, wake_self) = core.pump(
        Party::Loop,
        waker,
        PumpGoal::NextRequest,
        #[cfg(fulmar_loom)]
        faults,
      );
      let ready = match out {
        PumpOutcome::Pending => None,
        other => Some(other),
      };
      (ready, drop_io, wake_self)
    };
    let outcome = if this.woken_once && link.is_drive_idle() {
      link.poll_party_try_first(Party::Loop, cx, step)
    } else {
      link.poll_party(Party::Loop, cx, step)
    };

    match outcome {
      Poll::Pending => {
        this.woken_once = true;
        Poll::Pending
      }
      Poll::Ready(out) => {
        this.guard.armed = false;
        match out {
          PumpOutcome::Request {
            head,
            exchange_no,
            body_len,
            has_body,
          } => {
            let body = if has_body {
              Body::from_source(Box::new(ServerBodySource::new(
                Arc::clone(link),
                exchange_no,
                body_len,
              )))
            } else {
              Body::empty()
            };
            let request = Request::from_parts(head, body, RequestOptions::default());
            let responder = ResponderInner::new(Arc::clone(link), exchange_no);
            Poll::Ready(Ok(Some((request, responder))))
          }
          PumpOutcome::ConnOver(Some(err)) => Poll::Ready(Err(err)),
          PumpOutcome::ConnOver(None) => Poll::Ready(Ok(None)),
          _ => Poll::Ready(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))),
        }
      }
    }
  }
}

/// Named future for [`ResponderInner::respond`]: holds `(ResponderInner, Response)`
/// once, keeps the cold streamed state boxed off the fast-path frame, and skips
/// allocating [`ConsumingWriterGuard`] when a known body flushes on its first poll.
pub(super) struct RespondFuture<T: agnostic_net::TcpStream, C: Clock> {
  state: RespondState<T, C>,
}

enum RespondState<T: agnostic_net::TcpStream, C: Clock> {
  Init(Option<(ResponderInner<T, C>, Response)>),
  FlushKnown(ConsumingWriterGuard<T, C>),
  Streamed(Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>),
}

impl<T: agnostic_net::TcpStream, C: Clock> Future for RespondFuture<T, C> {
  type Output = Result<(), Error>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    match &mut this.state {
      RespondState::Init(slot) => {
        let Some((mut responder, response)) = slot.take() else {
          return Poll::Ready(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown)));
        };
        let (head, body, _info) = response.into_parts();
        match body.into_parts() {
          BodyParts::Known { data, trailers } => {
            #[cfg(fulmar_loom)]
            let faults = responder.link.faults;
            #[cfg(fulmar_loom)]
            let early_turn = faults.early_turn;
            #[cfg(not(fulmar_loom))]
            let early_turn = false;

            let mut staged = Some((head, data, trailers));
            let ResponderInner {
              link,
              exchange_no,
              on_drop,
            } = &mut responder;
            let exchange_no = *exchange_no;
            let poll = link.poll_party_try_first(Party::Writer, cx, |core, waker| {
              if let Some((head, data, trailers)) = staged.take() {
                if core.closed
                  || core.io_failed
                  || core.turn == Turn::Gone
                  || core.exchange_no != exchange_no
                {
                  *on_drop = WriterDropMode::Done;
                  core.writer_done = true;
                  let now = core.now_monotonic();
                  core.settle_turn(now, early_turn);
                  return (Some(Err(core.write_error_or_closed())), None, false);
                }

                let now = core.now_monotonic();
                let body_len = BodyLength::Exact(u64::try_from(data.len()).unwrap_or(u64::MAX));
                let has_trailers = trailers.as_ref().is_some_and(|t| !t.is_empty());
                let start = ResponseStart::new(head.status())
                  .with_fields(FieldList::from(head.fields()))
                  .with_body(body_len)
                  .with_trailers(has_trailers);

                let head_res = date::with_date(|d| {
                  core
                    .output
                    .write_with(|buf| core.engine.respond(now, start.with_date(d), buf))
                });

                if let Err(err) = head_res {
                  let error = stage_to_error(err, core);
                  return (Some(Err(error)), None, false);
                }

                if core.engine.takes_body() {
                  let coalesce = core.io.as_ref().is_none_or(|io| !io.is_write_vectored());
                  if !data.is_empty() {
                    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    if let Err(err) = core
                      .output
                      .frame_and_push(data, coalesce, |buf| core.engine.frame_data(len, buf))
                    {
                      *on_drop = WriterDropMode::Done;
                      core.engine.give_up(now);
                      core.writer_done = true;
                      let drop_io = core.take_and_abort();
                      core.settle_turn(now, early_turn);
                      return (Some(Err(stage_to_error(err, core))), drop_io, false);
                    }
                  }
                  let list = trailers
                    .as_ref()
                    .map_or(FieldList::default(), FieldList::from);
                  if let Err(err) = core
                    .output
                    .write_with(|buf| core.engine.finish(now, list, buf))
                  {
                    *on_drop = WriterDropMode::Done;
                    core.engine.give_up(now);
                    core.writer_done = true;
                    let drop_io = core.take_and_abort();
                    core.settle_turn(now, early_turn);
                    return (Some(Err(stage_to_error(err, core))), drop_io, false);
                  }
                }

                *on_drop = WriterDropMode::CompleteQueued;
                core.writer_state = WriterState::Complete;
                core.detach_unread_body(now);
              }

              let (out, drop_io, wake_self) = core.pump(
                Party::Writer,
                waker,
                PumpGoal::WriteFlush,
                #[cfg(fulmar_loom)]
                faults,
              );
              match out {
                PumpOutcome::Pending => (None, drop_io, wake_self),
                PumpOutcome::WriteReady => {
                  *on_drop = WriterDropMode::Done;
                  core.writer_done = true;
                  let now = core.now_monotonic();
                  core.settle_turn(now, early_turn);
                  (Some(Ok(())), drop_io, wake_self)
                }
                PumpOutcome::WriteErr(err) => {
                  *on_drop = WriterDropMode::Done;
                  core.writer_done = true;
                  let now = core.now_monotonic();
                  core.settle_turn(now, early_turn);
                  (Some(Err(err)), drop_io, wake_self)
                }
                _ => {
                  *on_drop = WriterDropMode::Done;
                  core.writer_done = true;
                  let now = core.now_monotonic();
                  core.settle_turn(now, early_turn);
                  (
                    Some(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))),
                    drop_io,
                    wake_self,
                  )
                }
              }
            });

            match poll {
              Poll::Ready(res) => Poll::Ready(res),
              Poll::Pending => {
                let mut guard =
                  ConsumingWriterGuard::new(Arc::clone(&responder.link), responder.exchange_no);
                guard.mode = WriterDropMode::CompleteQueued;
                responder.on_drop = WriterDropMode::Done;
                this.state = RespondState::FlushKnown(guard);
                Poll::Pending
              }
            }
          }
          other => {
            let mut streamed: Pin<Box<dyn Future<Output = Result<(), Error>> + Send>> =
              Box::pin(responder.respond_streamed(head, other));
            let poll = streamed.as_mut().poll(cx);
            if poll.is_pending() {
              this.state = RespondState::Streamed(streamed);
            }
            poll
          }
        }
      }
      RespondState::FlushKnown(guard) => {
        #[cfg(fulmar_loom)]
        let faults = guard.link.faults;
        #[cfg(fulmar_loom)]
        let early_turn = faults.early_turn;
        #[cfg(not(fulmar_loom))]
        let early_turn = false;

        guard.link.poll_party(Party::Writer, cx, |core, waker| {
          let (out, drop_io, wake_self) = core.pump(
            Party::Writer,
            waker,
            PumpGoal::WriteFlush,
            #[cfg(fulmar_loom)]
            faults,
          );
          match out {
            PumpOutcome::Pending => (None, drop_io, wake_self),
            PumpOutcome::WriteReady => {
              guard.mode = WriterDropMode::Done;
              core.writer_done = true;
              let now = core.now_monotonic();
              core.settle_turn(now, early_turn);
              (Some(Ok(())), drop_io, wake_self)
            }
            PumpOutcome::WriteErr(err) => {
              guard.mode = WriterDropMode::Done;
              core.writer_done = true;
              let now = core.now_monotonic();
              core.settle_turn(now, early_turn);
              (Some(Err(err)), drop_io, wake_self)
            }
            _ => {
              guard.mode = WriterDropMode::Done;
              core.writer_done = true;
              let now = core.now_monotonic();
              core.settle_turn(now, early_turn);
              (
                Some(Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))),
                drop_io,
                wake_self,
              )
            }
          }
        })
      }
      RespondState::Streamed(streamed) => streamed.as_mut().poll(cx),
    }
  }
}
