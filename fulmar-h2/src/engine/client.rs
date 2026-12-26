//! Client-role constructors, request queueing, concurrency limits, and stream opening.

#[cfg(feature = "net")]
use crate::engine::slot::{GATE_CLAIMED, GATE_CLAIMING, GATE_QUEUED};
use crate::{
  Options,
  engine::{
    Client, Engine, HeadStep, KeepAliveState,
    clocks::{Clock, Clocks},
    head::{RequestHeaders, check_request_head},
    key::StreamKey,
    memory::Belt,
    out::{Outbound, Queue},
    sched::Scheduler,
    slot::{
      End, FLAG_END_ANNOUNCED, FLAG_EXPECTS_CONTINUE, FLAG_HELD_FOR_CONTINUE,
      FLAG_IS_EXTENDED_CONNECT, FLAG_REQ_ANY_CONNECT, FLAG_REQ_METHOD_HEAD, FLAG_SHARES,
      QueueEntry, RecvState, RefusalState, SendState, Slot, SlotHead,
    },
    streams::Streams,
    types::{Fault, InvalidHead, OpenRefused, RequestSettings, Stage, Stats},
    walk::Walk,
  },
};
use fulmar_proto::{
  BodyLength, ErrorKind, HeadBuilder, Method, OptionsError, Phase, RequestHead, RetryClass, Scheme,
  Version, Wait, pool::Lane,
};
use h2_proto::{Connection, Limits as CoreLimits, MAX_STREAM_ID, StreamId};
#[cfg(feature = "net")]
use std::sync::{
  Arc,
  atomic::{AtomicU8, Ordering},
};
use std::{alloc::Allocator, time::Instant};

/// Client connections retire once fewer than this many odd stream IDs remain.
const MIN_REMAINING_STREAM_IDS: u32 = 65_536;

/// RFC 9113 §6.5.2 recommended stream limit before the server's initial `SETTINGS` arrive.
const PRE_SETTINGS_MAX_STREAMS: usize = 100;

/// Per-field HPACK overhead added into `SETTINGS_MAX_HEADER_LIST_SIZE` (RFC 9113 §6.5.2).
const HEADER_FIELD_OVERHEAD: usize = 32;

#[cfg(feature = "net")]
impl<B: AsRef<[u8]>> Engine<Client, B> {
  /// Constructs a client HTTP/2 engine on the global allocator from options that have already
  /// passed [`Options::check`].
  pub(crate) fn new_checked(options: &Options, now: Instant) -> Self {
    Self::new_checked_in(options, now, std::alloc::Global)
  }
}
impl<B: AsRef<[u8]>, A: Allocator + Clone> Engine<Client, B, A> {
  /// Constructs a client HTTP/2 engine backed by `alloc`, queueing the client preface and initial
  /// `SETTINGS` into [`outbound`](Self::outbound).
  pub(super) fn new_client_in(
    options: &Options,
    now: Instant,
    alloc: A,
  ) -> Result<Self, OptionsError> {
    options.check()?;
    Ok(Self::new_checked_in(options, now, alloc))
  }

  /// Constructs a client HTTP/2 engine backed by `alloc` from options that have already passed
  /// [`Options::check`].
  pub(crate) fn new_checked_in(options: &Options, now: Instant, alloc: A) -> Self {
    let head_list = options
      .limits()
      .max_fields()
      .checked_mul(HEADER_FIELD_OVERHEAD)
      .and_then(|overhead| options.limits().max_head_bytes().checked_add(overhead))
      .and_then(|total| u32::try_from(total).ok())
      .unwrap_or(u32::MAX);

    let stream_win = options.stream_window();
    let conn_win = options.connection_window();
    let mut core_limits = CoreLimits::for_client()
      .with_enable_push(false)
      .with_max_header_list_size(head_list)
      .with_stream_update_threshold(stream_win.checked_div(4).unwrap_or(1))
      .with_connection_update_threshold(conn_win.checked_div(4).unwrap_or(1))
      .with_max_local_streams(options.max_concurrent_streams());
    if let Ok(updated) = core_limits.with_initial_window_size(stream_win) {
      core_limits = updated;
    }
    if let Ok(updated) = core_limits.with_connection_window_size(conn_win) {
      core_limits = updated;
    }

    let core = Connection::<Client, A>::new_in(core_limits, alloc.clone());
    let mut handshake = Clock::new(options.handshake());
    handshake.start(now);
    let mut idle = Clock::new(options.timeouts().idle());
    idle.start(now);

    let ka_state = if options.keep_alive().is_some() {
      KeepAliveState::Quiet
    } else {
      KeepAliveState::Off
    };

    let mut engine = Self {
      options: options.clone(),
      core,
      streams: Streams::new_in(alloc.clone()),
      scheduler: Scheduler::new_in(false, alloc.clone()),
      out: Outbound::new_in(alloc.clone()),
      walk: Walk::new(true),
      head_builder: HeadBuilder::new_in(Version::H2, alloc.clone()).with_capacity(1_024, 24),
      head_stream: None,
      head_fields: 0,
      head_bytes: 0,
      head_over_limit: false,
      head_saw_authority: false,
      head_saw_scheme: false,
      queue: Belt::new_in(alloc.clone()),
      owing: Belt::new_in(alloc.clone()),
      hungry: Belt::new_in(alloc.clone()),
      ended: Belt::new_in(alloc.clone()),
      round_discards: Belt::new_in(alloc.clone()),
      round_attaches: Belt::new_in(alloc.clone()),
      pending_failures: Belt::new_in(alloc.clone()),
      early_priorities: Belt::new_in(alloc),
      clocks: Clocks::new(),
      handshake,
      conn_write: Clock::new(options.timeouts().write()),
      conn_window_clock: Clock::new(options.timeouts().write()),
      idle,
      drain: Clock::new(options.timeouts().drain()),
      request_head: Clock::new(None),
      request_head_stream: None,
      frame_or_block_completed: false,
      pending_write_clock: false,
      max_age: Clock::new(None),
      ka_state,
      last_recv: now,
      last_now: now,
      ping_in_flight: None,
      owes_ping: None,
      owes_goaway: None,
      next_ping_seq: 1,
      next_queue_seq: 0,
      exposed: 0,
      wire: 0,
      conn_write_wire_base: 0,
      data_end: 0,
      record_size: None,
      max_slot_index: 0,
      streams_with_octets: 0,
      counted_streams: 0,
      date: None,
      server_scheme: Scheme::Https,
      stage: Stage::Handshake,
      settings_acked: false,
      local_shutdown: false,
      carried: false,
      is_quiet: false,
      prio_signaled: false,
      refuse_reason: None,
      fatal_fault: None,
      fatal_fault_due: false,
      stats: Stats::default(),
      open: Self::open_next,
      send_priority: Self::send_priority_client,
      send_head: Self::send_head_client_noop,
      #[cfg(feature = "net")]
      shutdown_flag: None,
      #[cfg(test)]
      bite: None,
      #[cfg(test)]
      busy: None,
      #[cfg(test)]
      settings_walks: 0,
    };

    if engine.core.start().is_err() {
      engine.fail_no_memory();
      return engine;
    }

    engine.settle(Some(now));
    if engine.stage != Stage::Closed {
      engine.update_conn_write_clock(now);
      engine.clocks.note(engine.handshake.end());
      engine.clocks.note(engine.idle.end());
      engine.clocks.note(engine.keepalive_deadline());
    }
    engine
  }

  /// Queues a request. It opens when there is a stream for it.
  ///
  /// `length` gives the `content-length`. `end`: neither octets nor trailers follow.
  #[allow(clippy::result_large_err)] // OpenRefused returns RequestHead by value per API contract without heap allocation
  pub fn request(
    &mut self,
    now: Instant,
    head: RequestHead<A>,
    length: BodyLength,
    end: bool,
    settings: RequestSettings,
  ) -> Result<StreamKey, OpenRefused<A>> {
    self.request_inner(
      now,
      head,
      length,
      end,
      settings,
      #[cfg(feature = "net")]
      None,
    )
  }

  /// Queues a request with an optional atomic cancellation gate checked right before encoding.
  #[cfg(feature = "net")]
  #[allow(clippy::result_large_err)] // OpenRefused returns RequestHead by value per API contract without heap allocation
  pub(crate) fn request_with_gate(
    &mut self,
    now: Instant,
    head: RequestHead<A>,
    length: BodyLength,
    end: bool,
    settings: RequestSettings,
    open_gate: Option<Arc<AtomicU8>>,
  ) -> Result<StreamKey, OpenRefused<A>> {
    self.request_inner(now, head, length, end, settings, open_gate)
  }

  #[allow(clippy::result_large_err)] // OpenRefused returns RequestHead by value per API contract without heap allocation
  fn request_inner(
    &mut self,
    now: Instant,
    head: RequestHead<A>,
    length: BodyLength,
    end: bool,
    settings: RequestSettings,
    #[cfg(feature = "net")] open_gate: Option<Arc<AtomicU8>>,
  ) -> Result<StreamKey, OpenRefused<A>> {
    self.last_now = now;

    // 1. Head validation before anything is encoded.
    if let Err(cause) = check_request_head(&head) {
      let fault = Fault::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed, None);
      return Err(OpenRefused::new(fault, Some(cause), head));
    }

    // 2. Deadline already passed.
    if settings.deadline().is_some_and(|d| now >= d) {
      let fault = Fault::new(
        ErrorKind::Timeout(Phase::Total),
        RetryClass::Unprocessed,
        None,
      );
      return Err(OpenRefused::new(fault, None, head));
    }

    // 3. Connection takes no more requests.
    if !self.is_open() {
      let fault = self
        .refuse_reason
        .unwrap_or_else(|| Fault::new(ErrorKind::Closed, RetryClass::Unprocessed, None));
      return Err(OpenRefused::new(fault, None, head));
    }

    // 4. Queue capacity check.
    if self.queue.len() >= self.options.max_queued() {
      let fault = Fault::new(ErrorKind::PoolFull, RetryClass::Unprocessed, None);
      return Err(OpenRefused::new(fault, None, head));
    }

    let lane = settings.lane();
    let lane_rank = match lane {
      Lane::Urgent => 0,
      _ => 1,
    };
    let urgency = match settings.priority() {
      Some(p) => p.urgency(),
      None => match lane {
        Lane::Urgent => 1,
        _ => 3,
      },
    };
    let shares = settings
      .priority()
      .is_some_and(http_semantics::priority::Priority::incremental);

    let is_head = head.method() == &Method::HEAD;
    let is_connect = head.method() == &Method::CONNECT;
    let is_ext_connect = is_connect && head.protocol().is_some();

    let mut flags = 0u32;
    if end {
      flags |= FLAG_END_ANNOUNCED;
    }
    if settings.expects_continue() && !end {
      flags |= FLAG_EXPECTS_CONTINUE;
    }
    if shares {
      flags |= FLAG_SHARES;
    }
    if is_head {
      flags |= FLAG_REQ_METHOD_HEAD;
    }
    if is_connect {
      flags |= FLAG_REQ_ANY_CONNECT;
    }
    if is_ext_connect {
      flags |= FLAG_IS_EXTENDED_CONNECT;
    }

    let timeouts = self.options.timeouts();
    let slot = Slot {
      head: SlotHead::None,
      trailers: None,
      queue: Queue::default(),
      head_end: None,
      length,
      total_deadline: settings.deadline(),
      tunnel_end: None,
      wait_start: Some(now),
      response_head: Clock::new(
        settings
          .limit_for(Wait::ResponseHead)
          .unwrap_or(timeouts.response_head()),
      ),
      body: Clock::new(settings.limit_for(Wait::Body).unwrap_or(timeouts.body())),
      write: Clock::new(settings.limit_for(Wait::Write).unwrap_or(timeouts.write())),
      max_body: settings
        .max_body()
        .unwrap_or(self.options.limits().max_body_bytes()),
      recv_bytes: 0,
      unread: 0,
      arrived_since_growth: 0,
      recv_window: self.options.stream_window(),
      pending_credit: 0,
      pending_discard: 0,
      interim_count: 0,
      pending_reset: None,
      pending_priority: None,
      req_priority: settings.priority(),
      pending_failure: None,
      recv_state: RecvState::Head,
      send_state: if end {
        SendState::Ended
      } else {
        SendState::Body
      },
      is_encoded: false,
      is_answered: false,
      urgency,
      flags,
      #[cfg(feature = "net")]
      open_gate,
    };

    let key = match self.streams.insert(slot) {
      Ok(key) => key,
      Err(_) => {
        let fault = Fault::new(ErrorKind::PoolFull, RetryClass::Unprocessed, None);
        return Err(OpenRefused::new(fault, None, head));
      }
    };

    // Reserve every per-stream structure up front so no later operation on this slot can fail
    // for want of memory (except outbound chunks, received heads, and the write batch).
    let slot_count = self.streams.len();
    let sched_need = (key.index() as usize).saturating_add(1).max(slot_count);
    let reserved = self
      .scheduler
      .reserve(sched_need)
      .and_then(|()| self.queue.reserve(slot_count))
      .and_then(|()| self.owing.reserve(slot_count))
      .and_then(|()| self.hungry.reserve(slot_count))
      .and_then(|()| self.ended.reserve(slot_count))
      .and_then(|()| self.round_discards.reserve(slot_count))
      .and_then(|()| self.pending_failures.reserve(slot_count));

    if reserved.is_err() {
      let _ = self.streams.remove(key);
      self.maybe_shrink();
      let fault = Fault::new(ErrorKind::PoolFull, RetryClass::Unprocessed, None);
      return Err(OpenRefused::new(fault, None, head));
    }

    if let Some(slot) = self.streams.get_mut(key) {
      slot.head = SlotHead::Request(head);
    }

    self.max_slot_index = self.max_slot_index.max(key.index().saturating_add(1));

    let seq = self.next_queue_seq;
    self.next_queue_seq = self.next_queue_seq.saturating_add(1);
    let refusal = if settings.after_refusal() {
      RefusalState::WaitingRefusal
    } else {
      RefusalState::Normal
    };
    let entry = QueueEntry {
      lane_rank,
      urgency,
      seq,
      key,
      refusal,
    };
    let pos = self
      .queue
      .items()
      .partition_point(|item| item.order_key() <= entry.order_key());
    let _ = self.queue.insert(pos, entry);

    // Clocks: `pool_wait` and `total` start; `idle` stops.
    self.idle.stop();
    if let Some(pool_wait_limit) = self.options.timeouts().pool_wait() {
      self.clocks.note(now.checked_add(pool_wait_limit));
    }
    self.clocks.note(settings.deadline());

    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_idle_clock(now);
    Ok(key)
  }

  /// Whether this client connection still accepts new requests.
  pub fn is_open(&self) -> bool {
    matches!(self.stage, Stage::Handshake | Stage::Open)
      && self.remaining_local_stream_ids() >= MIN_REMAINING_STREAM_IDS
  }

  /// How many more requests could open immediately without waiting in the queue.
  pub fn free_streams(&self) -> usize {
    if !self.is_open() {
      return 0;
    }
    self
      .max_open_streams()
      .saturating_sub(self.core.active_local_streams() as usize)
      .saturating_sub(self.queue.len())
  }

  /// Number of requests currently waiting in the queue for a stream.
  #[inline]
  pub fn queued(&self) -> usize {
    self.queue.len()
  }

  /// Remaining unused odd client stream identifiers.
  pub(crate) fn remaining_local_stream_ids(&self) -> u32 {
    let last = self.core.last_local_stream_id().get();
    if last == 0 {
      MAX_STREAM_ID.checked_div(2).unwrap_or(0).saturating_add(1)
    } else {
      MAX_STREAM_ID
        .saturating_sub(last)
        .checked_div(2)
        .unwrap_or(0)
    }
  }

  /// Effective concurrent stream cap: the smaller of our configured limit and the peer's limit
  /// (or 100 before the peer's initial `SETTINGS` arrive).
  pub(crate) fn max_open_streams(&self) -> usize {
    let local_cap = self.options.max_concurrent_streams() as usize;
    let peer_cap = if self.core.peer_settings_received() {
      self
        .core
        .peer_settings()
        .max_concurrent_streams()
        .map_or(usize::MAX, |n| n as usize)
    } else {
      PRE_SETTINGS_MAX_STREAMS
    };
    local_cap.min(peer_cap)
  }

  /// Function-pointer target for [`Engine::set_priority`] in the client role.
  fn send_priority_client(
    &mut self,
    id: StreamId,
    priority: h2_proto::Priority,
  ) -> Result<(), h2_proto::Error> {
    self.ask(|core| core.send_priority_update(id, priority))
  }

  /// Function-pointer target for deferred server heads (no-op on client).
  fn send_head_client_noop(
    &mut self,
    _key: StreamKey,
    _id: StreamId,
    _now: Option<Instant>,
  ) -> HeadStep {
    HeadStep::None
  }

  #[cfg(feature = "net")]
  #[inline]
  fn is_shutdown_requested(&self) -> bool {
    self
      .shutdown_flag
      .as_ref()
      .is_some_and(|flag| flag.load(Ordering::Acquire))
  }

  /// Function-pointer target for opening queued client requests inside `settle`.
  ///
  /// Attempts to open the next eligible queued request and returns `true` when progress was made
  /// (either a stream opened or a queued request failed and left the queue).
  fn open_next(&mut self, now: Instant) -> bool {
    if !matches!(self.stage, Stage::Handshake | Stage::Open) {
      return false;
    }
    #[cfg(feature = "net")]
    if self.is_shutdown_requested() {
      return false;
    }
    if (self.core.active_local_streams() as usize) >= self.max_open_streams() {
      return false;
    }

    // Open already-released refusal retries and ordinary requests first. Lift the gate on
    // remaining waiting refusals only when no stream is open and nothing else is eligible, so a
    // batch of clean completions in one `receive` call does not release more retries than ended.
    let mut pos = self.pick_openable_queue_index(now);
    if pos.is_none() && self.core.active_local_streams() == 0 {
      for entry in self.queue.items_mut() {
        if entry.refusal == RefusalState::WaitingRefusal {
          entry.refusal = RefusalState::ReleasedRefusal;
        }
      }
      pos = self.pick_openable_queue_index(now);
    }
    let Some(pos) = pos else {
      return false;
    };
    let Some(entry) = self.queue.items().get(pos).copied() else {
      return false;
    };
    let key = entry.key;

    #[cfg(feature = "net")]
    let gate = self
      .streams
      .get(key)
      .and_then(|slot| slot.open_gate.clone());
    #[cfg(feature = "net")]
    if let Some(gate) = &gate
      && gate
        .compare_exchange(
          GATE_QUEUED,
          GATE_CLAIMING,
          Ordering::AcqRel,
          Ordering::Acquire,
        )
        .is_err()
    {
      let _ = self.queue.remove(pos);
      self.cancel_queued_slot(key);
      return true;
    }
    #[cfg(feature = "net")]
    if self.is_shutdown_requested() {
      if let Some(gate) = &gate
        && gate
          .compare_exchange(
            GATE_CLAIMING,
            GATE_QUEUED,
            Ordering::AcqRel,
            Ordering::Acquire,
          )
          .is_err()
      {
        let _ = self.queue.remove(pos);
        self.cancel_queued_slot(key);
        return true;
      }
      return false;
    }

    let Some(slot) = self.streams.get_mut(key) else {
      let _ = self.queue.remove(pos);
      return true;
    };
    let Some(head) = slot.head.take_request() else {
      #[cfg(feature = "net")]
      if let Some(gate) = &gate {
        let _ = gate.compare_exchange(
          GATE_CLAIMING,
          GATE_CLAIMED,
          Ordering::AcqRel,
          Ordering::Acquire,
        );
      }
      let _ = self.queue.remove(pos);
      return true;
    };
    let length = slot.length;
    let end = slot.flag(FLAG_END_ANNOUNCED);
    let expects_continue = slot.flag(FLAG_EXPECTS_CONTINUE);
    let req_priority = slot.req_priority;
    let urgency = slot.urgency;
    let shares = slot.flag(FLAG_SHARES);
    let was_idle = self.core.active_local_streams() == 0;

    let headers = RequestHeaders::new(&head, length, end, expects_continue, req_priority);
    let res = self.ask(|core| core.send_request(&headers, end));

    // Always restore `head` to the slot immediately before inspecting `res`.
    if let Some(slot) = self.streams.get_mut(key) {
      slot.head = SlotHead::Request(head);
    }

    match res {
      Ok(id) => {
        #[cfg(feature = "net")]
        if let Some(gate) = &gate {
          let _ = gate.compare_exchange(
            GATE_CLAIMING,
            GATE_CLAIMED,
            Ordering::AcqRel,
            Ordering::Acquire,
          );
        }
        let _ = self.queue.remove(pos);
        if was_idle && self.carried {
          self.is_quiet = true;
        }
        self.streams.bind(key, id);
        let _ = self.core.attach(id, key.index());
        let _ = self.scheduler.open(key.index(), id, urgency, shares);
        self.stats.opened = self.stats.opened.saturating_add(1);

        let mut start_resp_head = None;
        let mut start_cont_wait = None;
        let mut needs_look = false;
        let mut needs_ended = false;
        if let Some(slot) = self.streams.get_mut(key) {
          slot.is_encoded = true;
          slot.wait_start = None;
          if end {
            slot.send_state = SendState::Ended;
            slot.response_head.start(now);
            start_resp_head = slot.response_head.end();
          } else if expects_continue {
            slot.set_flag(FLAG_HELD_FOR_CONTINUE, true);
            slot.wait_start = Some(now);
            start_cont_wait = self
              .options
              .timeouts()
              .continue_wait()
              .and_then(|d| now.checked_add(d));
          } else {
            needs_look = true;
            if slot.send_state == SendState::Flush && slot.queue.is_empty() {
              needs_ended = true;
            }
          }
        }
        self.clocks.note(start_resp_head);
        self.clocks.note(start_cont_wait);
        if needs_look {
          self.look_at_stream(now, key);
        }
        if needs_ended {
          self.push_ended(key);
        }
        self.clocks.note(self.keepalive_deadline());

        if self.remaining_local_stream_ids() < MIN_REMAINING_STREAM_IDS
          && matches!(self.stage, Stage::Handshake | Stage::Open)
        {
          self.begin_shutdown(now, ErrorKind::Closed);
        }
        true
      }
      Err(
        h2_proto::Error::MaxConcurrentStreams
        | h2_proto::Error::WouldBlock
        | h2_proto::Error::GoingAway
        | h2_proto::Error::Closed,
      ) => {
        #[cfg(feature = "net")]
        if let Some(gate) = &gate
          && gate
            .compare_exchange(
              GATE_CLAIMING,
              GATE_QUEUED,
              Ordering::AcqRel,
              Ordering::Acquire,
            )
            .is_err()
        {
          let _ = self.queue.remove(pos);
          self.cancel_queued_slot(key);
          return true;
        }
        false
      }
      Err(h2_proto::Error::NoMemory) => {
        #[cfg(feature = "net")]
        if let Some(gate) = &gate {
          let _ = gate.compare_exchange(
            GATE_CLAIMING,
            GATE_CLAIMED,
            Ordering::AcqRel,
            Ordering::Acquire,
          );
        }
        let _ = self.queue.remove(pos);
        self.fail_stream_deferred(key, ErrorKind::Internal, End::Other, None, None, None);
        true
      }
      Err(h2_proto::Error::Protocol(code)) => {
        #[cfg(feature = "net")]
        if let Some(gate) = &gate {
          let _ = gate.compare_exchange(
            GATE_CLAIMING,
            GATE_CLAIMED,
            Ordering::AcqRel,
            Ordering::Acquire,
          );
        }
        self.fail_protocol_no_on(Some(now), code);
        false
      }
      Err(other) => {
        #[cfg(feature = "net")]
        if let Some(gate) = &gate {
          let _ = gate.compare_exchange(
            GATE_CLAIMING,
            GATE_CLAIMED,
            Ordering::AcqRel,
            Ordering::Acquire,
          );
        }
        let _ = self.queue.remove(pos);
        self.fail_stream_deferred(
          key,
          ErrorKind::InvalidMessage,
          End::Other,
          None,
          Some(InvalidHead::Core(other)),
          None,
        );
        true
      }
    }
  }

  /// Selects the next queued request that may open at `now`: released refusal retries go ahead of
  /// ordinary requests (oldest first); expired requests and extended CONNECT before peer
  /// `SETTINGS` are passed over without holding up requests behind them.
  pub(crate) fn pick_openable_queue_index(&self, now: Instant) -> Option<usize> {
    let peer_settings_here = self.core.peer_settings_received();
    let pool_wait_limit = self.options.timeouts().pool_wait();

    let is_eligible = |entry: &QueueEntry| -> bool {
      let Some(slot) = self.streams.get(entry.key) else {
        return false;
      };
      if slot.is_dead() {
        return false;
      }
      if slot.total_deadline.is_some_and(|d| now >= d) {
        return false;
      }
      if let (Some(start), Some(limit)) = (slot.wait_start, pool_wait_limit)
        && start.checked_add(limit).is_some_and(|end| now >= end)
      {
        return false;
      }
      !(slot.flag(FLAG_IS_EXTENDED_CONNECT) && !peer_settings_here)
    };

    // First look for the oldest ReleasedRefusal entry.
    let mut best_refusal: Option<(usize, u64)> = None;
    for (idx, entry) in self.queue.items().iter().enumerate() {
      if entry.refusal == RefusalState::ReleasedRefusal && is_eligible(entry) {
        match best_refusal {
          None => best_refusal = Some((idx, entry.seq)),
          Some((_, best_seq)) if entry.seq < best_seq => best_refusal = Some((idx, entry.seq)),
          _ => {}
        }
      }
    }
    if let Some((idx, _)) = best_refusal {
      return Some(idx);
    }

    // Otherwise pick the first eligible Normal entry (queue is sorted by lane, urgency, age).
    self
      .queue
      .items()
      .iter()
      .position(|entry| entry.refusal == RefusalState::Normal && is_eligible(entry))
  }
}
