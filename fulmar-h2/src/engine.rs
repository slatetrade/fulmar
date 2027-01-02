//! Sans-I/O HTTP/2 connection engine and its internal building blocks.

pub(crate) mod clocks;
pub(crate) mod key;
pub(crate) mod memory;
pub(crate) mod out;
pub(crate) mod sched;
pub(crate) mod streams;

mod client;
mod flow;
mod head;
mod recv;
mod server;
mod slot;
mod time;
mod types;
mod walk;

#[cfg(test)]
mod server_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod whole_tests;

pub use h2_proto::{Client, Role, Server};
pub use key::StreamKey;
pub use out::{Outbound, WriteOverrun};
pub use types::{
  BodyRule, Fault, Inbound, InboundData, InboundRequest, InboundResponse, InboundTrailers,
  InvalidHead, OpenRefused, RequestSettings, SendRefused, Stage, Stats, StreamFailure,
};

mod sealed {
  use crate::{Options, engine::Engine};
  use fulmar_proto::OptionsError;
  use std::{alloc::Allocator, time::Instant};

  pub trait Sealed: h2_proto::Role + Sized {
    fn new_engine<B: AsRef<[u8]>, A: Allocator + Clone>(
      options: &Options,
      now: Instant,
      alloc: A,
    ) -> Result<Engine<Self, B, A>, OptionsError>;
  }
}

/// Sealed constructor dispatch for HTTP/2 engine [`Role`] markers ([`Client`] and [`Server`]).
pub trait EngineRole: Role + sealed::Sealed {}

impl sealed::Sealed for Client {
  fn new_engine<B: AsRef<[u8]>, A: Allocator + Clone>(
    options: &Options,
    now: Instant,
    alloc: A,
  ) -> Result<Engine<Self, B, A>, OptionsError> {
    Engine::<Client, B, A>::new_client_in(options, now, alloc)
  }
}

impl sealed::Sealed for Server {
  fn new_engine<B: AsRef<[u8]>, A: Allocator + Clone>(
    options: &Options,
    now: Instant,
    alloc: A,
  ) -> Result<Engine<Self, B, A>, OptionsError> {
    Engine::<Server, B, A>::new_server_in(options, now, alloc)
  }
}

impl EngineRole for Client {}
impl EngineRole for Server {}

use crate::{
  Options, Reason,
  engine::{
    clocks::{Clock, Clocks},
    head::HeadSizes,
    memory::Belt,
    sched::Scheduler,
    slot::{
      FLAG_BODY_TOO_LONG, FLAG_END_WITH_NO_ERROR, FLAG_IN_PENDING_FAILURES,
      FLAG_PENDING_BODY_TOO_LONG, QueueEntry, RecvState, SendState, Slot,
    },
    streams::Streams,
    walk::Walk,
  },
};
use fulmar_proto::{Bytes, Fields, HeadBuilder, OptionsError, Scheme, Wait};
use h2_proto::{Connection, StreamId};
use http_semantics::priority::Priority;
use std::{
  alloc::{Allocator, Global},
  fmt,
  num::NonZeroUsize,
  time::{Duration, Instant},
};

/// State of the connection keepalive state machine.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum KeepAliveState {
  Off,
  Quiet,
  Waiting { started: Instant },
}

/// Deferred connection-level `GOAWAY` or graceful-shutdown operation owed to the core.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum OwedGoAway {
  /// Immediate `core.go_away(code, &[])` (client shutdown or fatal connection error).
  Immediate(Reason),
  /// Server phase-1 graceful shutdown (`GOAWAY(MAX_STREAM_ID, NO_ERROR)` + `PING(opaque)`).
  BeginGraceful([u8; 8]),
  /// Server phase-2 graceful shutdown (`GOAWAY(last_peer_stream_id, NO_ERROR)` on `drain` expiry).
  FinishGraceful,
}

/// Result of attempting to flush one deferred server head inside `settle`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum HeadStep {
  /// Slot had no pending head to send.
  None,
  /// Head was sent, failed, or cleared; `settle` made progress.
  Progress,
  /// Core returned `WouldBlock`; head remains in the slot and `settle` pauses.
  Blocked,
  /// Fatal connection error ended the connection.
  Fatal,
}

/// Role-dispatched hook to send a `PRIORITY_UPDATE` frame on the client engine.
pub(crate) type SendPriorityFn<Ro, B, A> =
  fn(&mut Engine<Ro, B, A>, StreamId, h2_proto::Priority) -> Result<(), h2_proto::Error>;

/// Role-dispatched hook to flush a deferred server response head inside `settle`.
pub(crate) type SendHeadFn<Ro, B, A> =
  fn(&mut Engine<Ro, B, A>, StreamKey, StreamId, Option<Instant>) -> HeadStep;
/// One HTTP/2 connection without I/O.
///
/// `B`: a chunk of an outbound body. It need not be `Clone`. `A`: where the engine's own memory
/// comes from, and that of the heads it gives out.
pub struct Engine<Ro: Role, B = Bytes, A: Allocator = Global> {
  pub(crate) options: Options,
  pub(crate) core: Connection<Ro, A>,
  pub(crate) streams: Streams<Slot<A>, A>,
  pub(crate) scheduler: Scheduler<A>,
  pub(crate) out: Outbound<B, A>,
  pub(crate) walk: Walk,
  pub(crate) head_builder: HeadBuilder<A>,
  pub(crate) head_stream: Option<StreamId>,
  pub(crate) head_fields: usize,
  pub(crate) head_bytes: usize,
  pub(crate) head_sizes: HeadSizes,
  pub(crate) head_over_limit: bool,
  pub(crate) head_saw_authority: bool,
  pub(crate) head_saw_scheme: bool,
  pub(crate) queue: Belt<QueueEntry, A>,
  pub(crate) owing: Belt<StreamKey, A>,
  pub(crate) hungry: Belt<StreamKey, A>,
  pub(crate) ended: Belt<StreamKey, A>,
  pub(crate) round_discards: Belt<StreamKey, A>,
  pub(crate) round_looks: Belt<StreamKey, A>,
  pub(crate) round_attaches: Belt<StreamKey, A>,
  pub(crate) pending_failures: Belt<StreamKey, A>,
  pub(crate) early_priorities: Belt<(StreamId, Priority), A>,
  pub(crate) clocks: Clocks,
  pub(crate) handshake: Clock,
  pub(crate) conn_write: Clock,
  pub(crate) conn_window_clock: Clock,
  pub(crate) idle: Clock,
  pub(crate) shrink: Clock,
  pub(crate) drain: Clock,
  pub(crate) request_head: Clock,
  pub(crate) request_head_stream: Option<StreamId>,
  pub(crate) frame_or_block_completed: bool,
  pub(crate) pending_write_clock: bool,
  pub(crate) max_age: Clock,
  pub(crate) ka_state: KeepAliveState,
  pub(crate) last_recv: Instant,
  pub(crate) last_now: Instant,
  pub(crate) ping_in_flight: Option<([u8; 8], Instant)>,
  pub(crate) owes_ping: Option<[u8; 8]>,
  pub(crate) owes_goaway: Option<OwedGoAway>,
  pub(crate) next_ping_seq: u64,
  pub(crate) next_queue_seq: u64,
  pub(crate) exposed: u64,
  /// So many octets were taken and are flushed.
  pub(crate) flushed: u64,
  pub(crate) unflushed: bool,
  pub(crate) wire: u64,
  pub(crate) conn_write_wire_base: u64,
  pub(crate) data_end: u64,
  /// Where a batch begins whose `DATA` is all that of whole answers.
  pub(crate) batch_from: Option<u64>,
  pub(crate) record_size: Option<NonZeroUsize>,
  pub(crate) max_slot_index: u32,
  pub(crate) streams_with_octets: usize,
  pub(crate) counted_streams: usize,
  pub(crate) waiting_refusals: usize,
  pub(crate) date: Option<[u8; 29]>,
  pub(crate) server_scheme: Scheme,
  pub(crate) stage: Stage,
  /// Whether [`Stage::Closed`] came at once, and what was still to go out was dropped.
  pub(crate) is_silent: bool,
  pub(crate) settings_acked: bool,
  pub(crate) local_shutdown: bool,
  pub(crate) carried: bool,
  pub(crate) is_quiet: bool,
  pub(crate) tables_shrunk: bool,
  pub(crate) shrink_epoch: u64,
  pub(crate) prio_signaled: bool,
  pub(crate) refuse_reason: Option<Fault>,
  pub(crate) fatal_fault: Option<Fault>,
  pub(crate) fatal_fault_due: bool,
  /// Whether an answer went out in one step and [`settle_all`](Self::settle_all) has not run since.
  pub(crate) owes_settle: bool,
  pub(crate) stats: Stats,
  pub(crate) open: fn(&mut Engine<Ro, B, A>, Instant) -> bool,
  pub(crate) send_priority: SendPriorityFn<Ro, B, A>,
  pub(crate) send_head: SendHeadFn<Ro, B, A>,
  #[cfg(test)]
  pub(crate) bite: Option<usize>,
  #[cfg(test)]
  pub(crate) busy: Option<(usize, h2_proto::Error)>,
  /// No answer goes out in one step.
  #[cfg(test)]
  pub(crate) step_by_step: bool,
  #[cfg(test)]
  pub(crate) settings_walks: usize,
  #[cfg(test)]
  pub(crate) look_slots_checked: usize,
  #[cfg(test)]
  pub(crate) refusal_queue_scans: usize,
}

impl<Ro: Role, B, A: Allocator> fmt::Debug for Engine<Ro, B, A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Engine")
      .field("is_client", &Ro::IS_CLIENT)
      .field("stage", &self.stage)
      .field("is_silent", &self.is_silent)
      .field("streams", &self.streams.len())
      .field("queued", &self.queue.len())
      .field("outbound", &self.out)
      .field("exposed", &self.exposed)
      .field("wire", &self.wire)
      .field("fatal_fault", &self.fatal_fault)
      .finish()
  }
}

impl<Ro: EngineRole, B: AsRef<[u8]>> Engine<Ro, B> {
  /// Constructs an HTTP/2 engine on the global allocator, queueing initial `SETTINGS` (and the
  /// client preface for [`Client`]) into [`outbound`](Self::outbound).
  pub fn new(options: &Options, now: Instant) -> Result<Self, OptionsError> {
    Self::new_in(options, now, Global)
  }
}

impl<Ro: EngineRole, B: AsRef<[u8]>, A: Allocator + Clone> Engine<Ro, B, A> {
  /// Constructs an HTTP/2 engine backed by `alloc`, queueing initial `SETTINGS` (and the client
  /// preface for [`Client`]) into [`outbound`](Self::outbound).
  pub fn new_in(options: &Options, now: Instant, alloc: A) -> Result<Self, OptionsError> {
    Ro::new_engine(options, now, alloc)
  }
}

impl<Ro: Role, B: AsRef<[u8]>, A: Allocator + Clone> Engine<Ro, B, A> {
  /// Feeds inbound octets cut anywhere. All of `input` is consumed unless the connection fails.
  pub fn receive<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    now: Instant,
    input: &[u8],
    on: F,
  ) -> Result<(), Fault> {
    self.receive_impl(now, input, on)
  }

  /// Notifies the engine that the transport has ended.
  ///
  /// `failed` distinguishes a transport I/O error from a clean EOF. Every stream fails and
  /// nothing more goes out.
  pub fn receive_end<F: FnMut(Inbound<'_, A>)>(&mut self, now: Instant, failed: bool, on: F) {
    self.receive_end_impl(now, failed, on);
  }

  /// Adds `DATA` frames to [`outbound`](Self::outbound), behind what already lies there.
  ///
  /// Call this before every write. It adds no `DATA` while `DATA` from the previous call still
  /// waits in the batch, or while the transport has not yet exposed all octets it has taken.
  pub fn fill(&mut self, now: Instant) {
    self.fill_impl(now);
  }

  /// Current outbound write batch.
  #[inline]
  pub fn outbound(&self) -> &Outbound<B, A> {
    &self.out
  }

  /// Reports that the transport took `octets` from the front of [`outbound`](Self::outbound).
  ///
  /// Those octets are forgotten from the batch. Always call [`written`](Self::written) behind it,
  /// also after `taken(0)`: `written` updates `exposed` before settling queued frames.
  pub fn taken(&mut self, octets: usize) -> Result<(), WriteOverrun> {
    self.taken_impl(octets)
  }

  /// Reports how far the transport has progressed since this connection began.
  ///
  /// `exposed`: the peer may have read at most this many octets. `wire`: any monotonic count that
  /// grows whenever the socket accepts octets. Without TLS both equal the number of octets taken.
  /// Always call this behind [`taken`](Self::taken), also after `taken(0)`, and after every write
  /// and flush **including after one that failed**: failure retry classification and settling
  /// queued frames rest on it. A transport that keeps octets until a flush needs
  /// [`set_unflushed`](Self::set_unflushed) in front of it.
  pub fn written(&mut self, now: Instant, exposed: u64, wire: u64) {
    self.written_impl(now, exposed, wire);
  }

  /// Says whether the transport still holds octets that it took, because no flush is done yet.
  ///
  /// Such octets count like those that wait in [`outbound`](Self::outbound): the connection's
  /// `write` clock runs for them, and [`Stage::Closing`] does not become [`Stage::Closed`] before
  /// they are flushed. [`written`](Self::written) looks at it. A transport that passes on at once
  /// what it takes needs no such call.
  #[inline]
  pub fn set_unflushed(&mut self, yes: bool) {
    self.unflushed = yes;
  }

  /// Configures the plaintext size carried by one TLS record so `DATA` frames align with record
  /// boundaries.
  #[inline]
  pub fn set_record_size(&mut self, octets: Option<NonZeroUsize>) {
    self.record_size = octets;
  }

  /// Selects whether outbound large chunks are kept as separate slices (`true`, default) or copied
  /// into the single contiguous batch buffer (`false`) for transports that write one slice at a
  /// time.
  #[inline]
  pub fn set_vectored(&mut self, yes: bool) {
    self.out.set_vectored(yes);
  }

  /// Next instant at which [`handle_deadline`](Self::handle_deadline) should be called, if any.
  pub fn deadline(&self) -> Option<Instant> {
    self.deadline_impl()
  }

  /// Drives expired clocks and delivers any failures recorded during calls without a callback.
  ///
  /// A fatal connection fault is returned at most once; subsequent calls while [`Stage::Closing`]
  /// continue to drive the connection write clock and return `Ok(())` even when that clock moves
  /// the engine to [`Stage::Closed`]. Always inspect [`stage`](Self::stage) after every call.
  /// Harmless when called before [`deadline`](Self::deadline).
  pub fn handle_deadline<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    now: Instant,
    on: F,
  ) -> Result<(), Fault> {
    self.handle_deadline_impl(now, on)
  }

  /// Queues a body chunk for `stream`.
  ///
  /// Returns `Ok(true)` when fewer than 32 KiB of this stream wait queued so the caller may send
  /// more, or `Ok(false)` once 32 KiB or more wait.
  pub fn send(&mut self, now: Instant, stream: StreamKey, chunk: B) -> Result<bool, SendRefused> {
    self.send_impl(now, stream, chunk)
  }

  /// Marks the outbound body of `stream` complete, with optional trailing fields.
  pub fn finish(
    &mut self,
    now: Instant,
    stream: StreamKey,
    trailers: Option<Fields<A>>,
  ) -> Result<(), SendRefused> {
    self.finish_impl(now, stream, trailers)
  }

  /// Returns a stream whose queued outbound body has dropped below 32 KiB after [`send`](Self::send)
  /// previously returned `Ok(false)`. Each crossing is reported once.
  pub fn next_hungry(&mut self) -> Option<StreamKey> {
    self.next_hungry_impl()
  }

  /// Resets `stream` with `reason`.
  ///
  /// No [`Inbound::Failed`] is emitted because the caller initiated the reset. A queued request
  /// simply leaves the queue.
  pub fn reset(&mut self, now: Instant, stream: StreamKey, reason: Reason) {
    self.reset_impl(now, stream, reason);
  }

  /// Reports that the application has consumed `octets` of `stream`'s inbound body.
  ///
  /// `caught_up` indicates that nothing further remains buffered for the application to read.
  pub fn consumed(&mut self, now: Instant, stream: StreamKey, octets: usize, caught_up: bool) {
    self.consumed_impl(now, stream, octets, caught_up);
  }

  /// Discards any unread and future inbound body octets for `stream` back to the connection window
  /// without replenishing the stream window.
  ///
  /// On a client it does nothing before the final response head: call it behind
  /// [`Inbound::Response`].
  pub fn stop_reading(&mut self, now: Instant, stream: StreamKey) {
    self.stop_reading_impl(now, stream);
  }

  /// Lets the clocks know of the answers that went out in one step since the last call of
  /// [`written`](Self::written) or [`fill`](Self::fill). Does nothing if there is none.
  #[doc(hidden)]
  pub fn settle_now(&mut self, now: Instant) {
    if self.owes_settle {
      self.last_now = now;
      self.settle_all(now);
    }
  }

  /// Restarts the [`Wait::Body`] clock of `stream` from `from` in answer to [`Inbound::BodyLate`].
  pub fn wait_longer(&mut self, stream: StreamKey, from: Instant) {
    self.wait_longer_impl(stream, from);
  }

  /// Releases the application's handle to `stream`.
  ///
  /// Every issued [`StreamKey`] must eventually be released. An exchange that has not ended is
  /// reset with `CANCEL`, and unread octets are returned to the connection window.
  pub fn release(&mut self, now: Instant, stream: StreamKey) {
    self.release_impl(now, stream);
  }

  /// Updates the RFC 9218 priority of `stream` in the scheduler or request queue, and queues a
  /// `PRIORITY_UPDATE` frame if the stream is already open.
  pub fn set_priority(&mut self, stream: StreamKey, priority: Priority) {
    self.set_priority_impl(stream, priority);
  }

  /// Overrides one per-wait timeout for `stream`, preserving any running clock's start instant.
  pub fn set_limit_for(
    &mut self,
    now: Instant,
    stream: StreamKey,
    wait: Wait,
    limit: Option<Duration>,
  ) {
    self.set_limit_for_impl(now, stream, wait, limit);
  }

  /// Overrides the maximum inbound body length in octets for `stream`.
  ///
  /// On a server, octets already received count against the new limit: if they already exceed it,
  /// [`Inbound::BodyTooLong`] follows from [`handle_deadline`](Self::handle_deadline), which
  /// becomes due at once.
  pub fn set_max_body(&mut self, stream: StreamKey, octets: Option<u64>) {
    let id = self.streams.id(stream);
    let mut discard_total = 0u64;
    let mut need_owing = false;
    let mut queue_pending = false;

    if let Some(slot) = self.streams.get_mut(stream)
      && !slot.is_dead()
    {
      slot.max_body = octets;
      if !Ro::IS_CLIENT
        && let Some(limit) = octets
        && slot.recv_bytes > limit
        && !slot.flag(FLAG_BODY_TOO_LONG)
      {
        slot.set_flag(FLAG_BODY_TOO_LONG, true);
        slot.set_flag(FLAG_PENDING_BODY_TOO_LONG, true);
        if !slot.flag(FLAG_IN_PENDING_FAILURES) {
          slot.set_flag(FLAG_IN_PENDING_FAILURES, true);
          queue_pending = true;
        }
        let unread = slot.unread;
        let pending = u64::from(slot.pending_credit);
        slot.unread = 0;
        slot.pending_credit = 0;
        self.stats.unread = self.stats.unread.saturating_sub(unread);
        discard_total = unread.saturating_add(pending);
        if slot.recv_state == RecvState::Body {
          slot.recv_state = RecvState::Discard;
          slot.body.stop();
          if slot.send_state == SendState::Ended
            && !slot.is_terminated()
            && slot.pending_reset.is_none()
          {
            slot.pending_reset = Some(Reason::NoError);
            slot.set_flag(FLAG_END_WITH_NO_ERROR, true);
            need_owing = true;
          }
        }
      }
    }

    if discard_total > 0
      && let Some(id) = id
    {
      flow::discard_data_u64(&mut self.core, id, discard_total);
    }
    if need_owing {
      self.push_owing(stream);
    }
    if queue_pending {
      let _ = self.pending_failures.push(stream);
    }
    if discard_total > 0 || need_owing {
      self.settle(None);
      self.note_pending_write_clock();
    }
  }

  /// Returns `true` when the peer has less than half of the connection receive window left.
  pub fn window_is_low(&self) -> bool {
    let half = i64::from(self.options.connection_window().checked_div(2).unwrap_or(0));
    self.core.conn_recv_window_available() < half
  }

  /// Begins graceful shutdown: queues `GOAWAY(NO_ERROR)`, fails queued requests with `ShutDown`,
  /// and starts the `drain` clock for open streams.
  pub fn shutdown(&mut self, now: Instant) {
    self.shutdown_impl(now);
  }

  /// Ends the connection immediately: silences all outbound bytes and fails every stream with
  /// `Closed`.
  pub fn abort<F: FnMut(Inbound<'_, A>)>(&mut self, on: F) {
    self.abort_impl(on);
  }

  /// Current lifecycle stage of the connection.
  #[inline]
  pub fn stage(&self) -> Stage {
    self.stage
  }

  /// Monotonic counter incremented each time the idle shrink timer fires.
  #[cfg(feature = "net")]
  #[inline]
  pub(crate) const fn shrink_epoch(&self) -> u64 {
    self.shrink_epoch
  }

  /// Snapshot of connection counters and measurements.
  pub fn stats(&self) -> Stats {
    let open = (self.core.active_local_streams() as usize)
      .saturating_add(self.core.active_peer_streams() as usize);
    Stats {
      open,
      queued: self.queue.len(),
      sent: self.out.taken(),
      ..self.stats
    }
  }
}
