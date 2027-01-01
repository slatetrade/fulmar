//! Server-role constructors, response and interim sending, concurrency slot bounds, early
//! `PRIORITY_UPDATE` storage, and deferred response head flushing.

use crate::{
  Options, Reason, Scheduling,
  engine::{
    Engine, HeadStep, KeepAliveState, Server,
    clocks::{Clock, Clocks},
    flow::{GoAwayStep, SHRINK_IDLE_DELAY},
    head::{AutoResponseHeaders, Continue100Headers, HeadSizes, InterimHeaders, ResponseHeaders},
    key::StreamKey,
    memory::{Belt, NoMemory},
    out::Outbound,
    sched::Scheduler,
    slot::{
      End, FLAG_ALWAYS_SHARES, FLAG_COUNTED_CONCURRENCY, FLAG_END_ANNOUNCED, FLAG_IN_OWING,
      FLAG_IS_TUNNEL, FLAG_OMIT_BODY, FLAG_PENDING_100, FLAG_REQ_ANY_CONNECT, FLAG_REQ_METHOD_HEAD,
      FLAG_RESPONDED, FLAG_SHARES, SendState, SlotHead,
    },
    streams::Streams,
    types::{BodyRule, InvalidHead, SendRefused, Stage, Stats},
    walk::Walk,
  },
};
use fulmar_proto::{
  BodyLength, ErrorKind, HeadBuilder, OptionsError, ResponseHead, Scheme, StatusCode, Version,
};
use h2_proto::{Connection, Limits as CoreLimits, StreamId};
use http_semantics::{
  forwarding::{MessageSide, is_connection_specific},
  priority::{Priority, PriorityOverride},
};
use std::{alloc::Allocator, time::Instant};

/// Per-field HPACK overhead added into `SETTINGS_MAX_HEADER_LIST_SIZE` (RFC 9113 §6.5.2).
const HEADER_FIELD_OVERHEAD: usize = 32;

/// Initial request-field byte room before a server connection has seen a request.
const INITIAL_SERVER_HEAD_BYTES: usize = 256;

/// Initial request-field line room before a server connection has seen a request.
const INITIAL_SERVER_HEAD_FIELDS: usize = 8;

/// Initial request-target byte room before a server connection has seen a request.
const INITIAL_SERVER_TARGET_BYTES: usize = 64;

/// A slot whose reset waits is open for the core. So there are at most
/// `2 * max_concurrent_streams` slots, beside those of handlers that have answered and still hold
/// a body that they had begun to read.
pub(super) const fn slots_at_most(options: &Options) -> usize {
  (options.max_concurrent_streams() as usize).saturating_mul(2)
}

impl<B: AsRef<[u8]>, A: Allocator + Clone> Engine<Server, B, A> {
  /// Constructs a server HTTP/2 engine backed by `alloc`, queueing initial `SETTINGS` into
  /// [`outbound`](Self::outbound).
  pub(super) fn new_server_in(
    options: &Options,
    now: Instant,
    alloc: A,
  ) -> Result<Self, OptionsError> {
    options.check()?;

    let head_list = options
      .limits()
      .max_fields()
      .checked_mul(HEADER_FIELD_OVERHEAD)
      .and_then(|overhead| options.limits().max_head_bytes().checked_add(overhead))
      .and_then(|total| u32::try_from(total).ok())
      .ok_or_else(|| OptionsError::new("limits"))?;

    let stream_win = options.stream_window();
    let conn_win = options.connection_window();
    let core_limits = CoreLimits::for_server()
      .with_max_concurrent_streams(options.max_concurrent_streams())
      .with_enable_connect_protocol(options.extended_connect())
      .with_max_header_list_size(head_list)
      .with_initial_window_size(stream_win)
      .map_err(|_| OptionsError::new("stream_window"))?
      .with_connection_window_size(conn_win)
      .map_err(|_| OptionsError::new("connection_window"))?
      .with_stream_update_threshold(stream_win.checked_div(4).unwrap_or(1))
      .with_connection_update_threshold(conn_win.checked_div(4).unwrap_or(1));

    let core = Connection::<Server, A>::new_in(core_limits, alloc.clone());
    let rfc9218 = matches!(options.scheduling(), Scheduling::Rfc9218);

    let mut handshake = Clock::new(options.handshake());
    handshake.start(now);
    let mut idle = Clock::new(options.timeouts().idle());
    idle.start(now);
    let mut max_age = Clock::new(options.max_age());
    max_age.start(now);

    let ka_state = if options.keep_alive().is_some() {
      KeepAliveState::Quiet
    } else {
      KeepAliveState::Off
    };

    let mut head_builder = HeadBuilder::new_in(Version::H2, alloc.clone());
    head_builder.set_capacity(INITIAL_SERVER_HEAD_BYTES, INITIAL_SERVER_HEAD_FIELDS);
    head_builder.set_target_capacity(INITIAL_SERVER_TARGET_BYTES);

    let mut engine = Self {
      options: options.clone(),
      core,
      streams: Streams::new_in(alloc.clone()),
      scheduler: Scheduler::new_in(rfc9218, alloc.clone()),
      out: Outbound::new_in(alloc.clone()),
      walk: Walk::new(false),
      head_builder,
      head_stream: None,
      head_fields: 0,
      head_bytes: 0,
      head_sizes: HeadSizes::default(),
      head_over_limit: false,
      head_saw_authority: false,
      head_saw_scheme: false,
      queue: Belt::new_in(alloc.clone()),
      owing: Belt::new_in(alloc.clone()),
      hungry: Belt::new_in(alloc.clone()),
      ended: Belt::new_in(alloc.clone()),
      round_discards: Belt::new_in(alloc.clone()),
      round_looks: Belt::new_in(alloc.clone()),
      round_attaches: Belt::new_in(alloc.clone()),
      pending_failures: Belt::new_in(alloc.clone()),
      early_priorities: Belt::new_in(alloc),
      clocks: Clocks::new(),
      handshake,
      conn_write: Clock::new(options.timeouts().write()),
      conn_window_clock: Clock::new(options.timeouts().write()),
      idle,
      shrink: Clock::new(Some(SHRINK_IDLE_DELAY)),
      drain: Clock::new(options.timeouts().drain()),
      request_head: Clock::new(options.timeouts().request_head()),
      request_head_stream: None,
      frame_or_block_completed: false,
      pending_write_clock: false,
      max_age,
      ka_state,
      last_recv: now,
      last_now: now,
      ping_in_flight: None,
      owes_ping: None,
      owes_goaway: None,
      next_ping_seq: 1,
      next_queue_seq: 0,
      exposed: 0,
      flushed: 0,
      unflushed: false,
      wire: 0,
      conn_write_wire_base: 0,
      data_end: 0,
      record_size: None,
      max_slot_index: 0,
      streams_with_octets: 0,
      counted_streams: 0,
      waiting_refusals: 0,
      date: None,
      server_scheme: Scheme::Https,
      stage: Stage::Handshake,
      is_silent: false,
      settings_acked: false,
      local_shutdown: false,
      carried: false,
      is_quiet: false,
      tables_shrunk: true,
      shrink_epoch: 0,
      prio_signaled: false,
      refuse_reason: None,
      fatal_fault: None,
      fatal_fault_due: false,
      stats: Stats::default(),
      open: Self::open_server_noop,
      send_priority: Self::send_priority_server_noop,
      send_head: Self::send_head_server,
      #[cfg(test)]
      bite: None,
      #[cfg(test)]
      busy: None,
      #[cfg(test)]
      settings_walks: 0,
      #[cfg(test)]
      look_slots_checked: 0,
      #[cfg(test)]
      refusal_queue_scans: 0,
    };

    if engine.core.start().is_err() {
      engine.fail_no_memory();
      return Ok(engine);
    }

    engine.settle(Some(now));
    if engine.stage != Stage::Closed {
      engine.update_conn_write_clock(now);
      engine.clocks.note(engine.handshake.end());
      engine.clocks.note(engine.idle.end());
      engine.clocks.note(engine.max_age.end());
      engine.clocks.note(engine.keepalive_deadline());
    }
    Ok(engine)
  }

  /// `length` gives the `content-length`. `end`: neither body nor trailers follow. The head comes
  /// by value, because it may have to wait.
  ///
  /// If the peer reads slowly, this head may have to wait before HPACK takes it. Fields that it
  /// refuses then end the stream with `INTERNAL_ERROR`, although this call has said yes.
  /// `Invalid`: nothing has changed, and another answer may be given.
  pub fn respond(
    &mut self,
    now: Instant,
    stream: StreamKey,
    head: ResponseHead<A>,
    length: BodyLength,
    end: bool,
  ) -> Result<BodyRule, SendRefused> {
    self.last_now = now;

    let id = self.streams.id(stream);
    let (is_req_head, is_any_connect, cur_urgency, cur_shares, cur_always_shares) =
      match self.streams.get(stream) {
        Some(slot) => {
          if slot.is_dead() || slot.send_state == SendState::Ended {
            return Err(SendRefused::Gone);
          }
          if slot.flag(FLAG_RESPONDED) {
            return Err(SendRefused::NotNow);
          }
          (
            slot.flag(FLAG_REQ_METHOD_HEAD),
            slot.flag(FLAG_REQ_ANY_CONNECT),
            slot.urgency,
            slot.flag(FLAG_SHARES),
            slot.flag(FLAG_ALWAYS_SHARES),
          )
        }
        None => return Err(SendRefused::Gone),
      };

    let status = head.status();
    if status.is_informational() {
      return Err(SendRefused::Invalid);
    }

    // RFC 9113 §8.5 / RFC 9110 §8.6: any 2xx response to CONNECT (plain or extended) establishes
    // a bidirectional tunnel (`BodyRule::Send`, never `Omit`) and must not carry `content-length`.
    let is_connect_success = is_any_connect && status.is_success();
    let rule = if is_connect_success {
      BodyRule::Send
    } else if is_req_head || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED
    {
      BodyRule::Omit
    } else {
      BodyRule::Send
    };

    if end
      && rule == BodyRule::Send
      && !matches!(length, BodyLength::Exact(0))
      && !(is_connect_success && length == BodyLength::Unknown)
    {
      return Err(SendRefused::Invalid);
    }

    let Some(id) = id else {
      return Err(SendRefused::Gone);
    };

    let wire_end = end || rule == BodyRule::Omit;
    let effective_length = if is_connect_success {
      BodyLength::Unknown
    } else {
      length
    };

    // Derive updated priority from response `priority` header lines (RFC 9218 §8) and the
    // CONNECT 2xx sharing rule before moving `head`.
    let mut prio = Priority::new(cur_urgency, cur_shares).unwrap_or(Priority::DEFAULT);
    for val in head.fields().get_all("priority") {
      if let Ok(ov) = PriorityOverride::parse(val) {
        prio = ov.apply_to(prio);
      }
    }
    let always_shares = cur_always_shares || is_connect_success;
    let new_urgency = prio.urgency();
    let new_shares = prio.incremental() || always_shares;

    if matches!(self.flush_owed_goaway(Some(now)), GoAwayStep::Fatal) {
      return Err(SendRefused::Gone);
    }
    // Do not bypass queued GOAWAY or other slots in `owing`: keep `core.tx` draining
    // monotonically so waiting 431s, deferred heads, and resets cannot be starved while
    // preserving outbound batch backpressure.
    let mut blocked_by_owing = self.owes_goaway.is_some()
      || self.owing.items().iter().any(|&k| k != stream)
      || (self.out.len() >= self.options.write_burst()
        && self
          .streams
          .get(stream)
          .is_some_and(|s| s.pending_credit > 0));
    if blocked_by_owing && self.out.len() < self.options.write_burst() {
      self.settle(Some(now));
      if self.stage == Stage::Closed
        || self
          .streams
          .get(stream)
          .is_none_or(|s| s.is_dead() || s.send_state == SendState::Ended)
      {
        return Err(SendRefused::Gone);
      }
      blocked_by_owing = self.owes_goaway.is_some()
        || self.owing.items().iter().any(|&k| k != stream)
        || (self.out.len() >= self.options.write_burst()
          && self
            .streams
            .get(stream)
            .is_some_and(|s| s.pending_credit > 0));
    }

    let res = if blocked_by_owing {
      Err(h2_proto::Error::WouldBlock)
    } else {
      let adapter = ResponseHeaders::new(&head, self.date, effective_length, rule, is_req_head);
      self.ask(|core| core.send_response(id, &adapter, wire_end))
    };

    match res {
      Ok(()) => {
        let mut drop_owing = false;
        if let Some(slot) = self.streams.get_mut(stream) {
          slot.set_flag(FLAG_RESPONDED, true);
          slot.set_flag(FLAG_OMIT_BODY, rule == BodyRule::Omit);
          slot.set_flag(FLAG_END_ANNOUNCED, wire_end);
          slot.set_flag(FLAG_PENDING_100, false);
          slot.set_flag(FLAG_ALWAYS_SHARES, always_shares);
          slot.set_flag(FLAG_SHARES, new_shares);
          if is_connect_success {
            slot.set_flag(FLAG_IS_TUNNEL, true);
            slot.total_deadline = None;
            slot.max_body = None;
          }
          slot.urgency = new_urgency;
          slot.length = effective_length;
          slot.head.clear();
          if !wire_end {
            slot.send_state = SendState::Body;
          }
          if slot.flag(FLAG_IN_OWING) && !slot.owes_work() {
            slot.set_flag(FLAG_IN_OWING, false);
            drop_owing = true;
          }
        }
        if drop_owing && let Some(pos) = self.owing.items().iter().position(|&k| k == stream) {
          let _ = self.owing.remove(pos);
        }
        self
          .scheduler
          .priority(stream.index(), new_urgency, new_shares);
        if wire_end {
          self.on_send_half_ended(now, stream);
        }
        self.settle(Some(now));
        self.update_conn_write_clock(now);
        self.update_idle_clock(now);
        self.update_request_head_clock(now);
        Ok(rule)
      }
      Err(h2_proto::Error::WouldBlock) => {
        if let Some(slot) = self.streams.get_mut(stream) {
          slot.set_flag(FLAG_RESPONDED, true);
          slot.set_flag(FLAG_OMIT_BODY, rule == BodyRule::Omit);
          slot.set_flag(FLAG_END_ANNOUNCED, wire_end);
          slot.set_flag(FLAG_PENDING_100, false);
          slot.set_flag(FLAG_ALWAYS_SHARES, always_shares);
          slot.set_flag(FLAG_SHARES, new_shares);
          if is_connect_success {
            slot.set_flag(FLAG_IS_TUNNEL, true);
            slot.total_deadline = None;
            slot.max_body = None;
          }
          slot.urgency = new_urgency;
          slot.length = effective_length;
          slot.head = SlotHead::Response(head);
          slot.send_state = if wire_end {
            SendState::Flush
          } else {
            SendState::Body
          };
        }
        self
          .scheduler
          .priority(stream.index(), new_urgency, new_shares);
        self.push_owing(stream);
        self.settle(Some(now));
        self.update_conn_write_clock(now);
        self.update_idle_clock(now);
        self.update_request_head_clock(now);
        Ok(rule)
      }
      Err(h2_proto::Error::NoMemory) => {
        self.fail_stream_deferred(
          stream,
          ErrorKind::Internal,
          End::Other,
          None,
          None,
          Some(Reason::InternalError),
        );
        self.settle(Some(now));
        self.update_conn_write_clock(now);
        self.update_idle_clock(now);
        self.update_request_head_clock(now);
        Err(SendRefused::Gone)
      }
      Err(h2_proto::Error::Closed) => Err(SendRefused::Gone),
      Err(h2_proto::Error::Protocol(code)) => {
        self.fail_protocol_no_on(Some(now), code);
        Err(SendRefused::Gone)
      }
      Err(_) => Err(SendRefused::Invalid),
    }
  }

  /// Sends an informational (`1xx`, excluding `101`) response head, up to `max_interim` per
  /// stream.
  ///
  /// If the core cannot take it immediately (`WouldBlock`), non-`100` heads are dropped (counted
  /// in [`Stats::interim_dropped`]) and the call succeeds, while `100 Continue` (including any
  /// retained header fields) is remembered and sent as soon as room opens unless a final response
  /// supersedes it. While a deferred `100 Continue` is waiting for core room, further `inform`
  /// calls return [`SendRefused::NotNow`] without consuming `max_interim`.
  pub fn inform(&mut self, stream: StreamKey, head: &ResponseHead<A>) -> Result<(), SendRefused> {
    let id = self.streams.id(stream);
    let max_interim = self.options.limits().max_interim();
    match self.streams.get(stream) {
      Some(slot) => {
        if slot.is_dead() {
          return Err(SendRefused::Gone);
        }
        if slot.flag(FLAG_RESPONDED)
          || slot.send_state == SendState::Ended
          || slot.flag(FLAG_PENDING_100)
        {
          return Err(SendRefused::NotNow);
        }
        let status = head.status();
        if !status.is_informational()
          || status == StatusCode::SWITCHING_PROTOCOLS
          || slot.interim_count >= max_interim
        {
          return Err(SendRefused::Invalid);
        }
      }
      None => return Err(SendRefused::Gone),
    }

    let Some(id) = id else {
      return Err(SendRefused::Gone);
    };

    let status = head.status();
    let goaway_step = self.flush_owed_goaway(None);
    if matches!(goaway_step, GoAwayStep::Fatal) {
      self.note_pending_write_clock();
      return Err(SendRefused::Gone);
    }
    let mut settled_owing = false;
    let mut blocked_by_owing = self.owes_goaway.is_some()
      || self.owing.items().iter().any(|&k| k != stream)
      || (self.out.len() >= self.options.write_burst()
        && self
          .streams
          .get(stream)
          .is_some_and(|s| s.pending_credit > 0));
    if blocked_by_owing && self.out.len() < self.options.write_burst() {
      self.settle(None);
      settled_owing = true;
      if self.stage == Stage::Closed
        || self
          .streams
          .get(stream)
          .is_none_or(|s| s.is_dead() || s.flag(FLAG_RESPONDED) || s.send_state == SendState::Ended)
      {
        self.note_pending_write_clock();
        return Err(SendRefused::Gone);
      }
      blocked_by_owing = self.owes_goaway.is_some()
        || self.owing.items().iter().any(|&k| k != stream)
        || (self.out.len() >= self.options.write_burst()
          && self
            .streams
            .get(stream)
            .is_some_and(|s| s.pending_credit > 0));
    }
    let res = if blocked_by_owing {
      Err(h2_proto::Error::WouldBlock)
    } else {
      let adapter = InterimHeaders::new(head);
      self.ask(|core| core.send_response(id, &adapter, false))
    };
    match res {
      Ok(()) => {
        if let Some(slot) = self.streams.get_mut(stream) {
          slot.interim_count = slot.interim_count.saturating_add(1);
          if status == StatusCode::CONTINUE {
            slot.set_flag(FLAG_PENDING_100, false);
            let _ = slot.head.take_interim_100();
          }
        }
        self.settle(None);
        self.note_pending_write_clock();
        Ok(())
      }
      Err(h2_proto::Error::WouldBlock) => {
        if status == StatusCode::CONTINUE {
          let alloc = self.owing.allocator().clone();
          let saved = match copy_interim_100(head, alloc) {
            Ok(saved) => saved,
            Err(_) => {
              self.fail_stream_deferred(
                stream,
                ErrorKind::Internal,
                End::Other,
                None,
                None,
                Some(Reason::InternalError),
              );
              self.settle(None);
              self.note_pending_write_clock();
              return Err(SendRefused::Gone);
            }
          };
          if let Some(slot) = self.streams.get_mut(stream) {
            slot.interim_count = slot.interim_count.saturating_add(1);
            slot.set_flag(FLAG_PENDING_100, true);
            slot.head = match saved {
              Some(head) => SlotHead::Interim100(head),
              None => SlotHead::None,
            };
          }
          self.push_owing(stream);
        } else {
          if let Some(slot) = self.streams.get_mut(stream) {
            slot.interim_count = slot.interim_count.saturating_add(1);
          }
          self.stats.interim_dropped = self.stats.interim_dropped.saturating_add(1);
        }
        if matches!(goaway_step, GoAwayStep::Done) || settled_owing {
          self.settle(None);
          self.note_pending_write_clock();
        }
        Ok(())
      }
      Err(h2_proto::Error::NoMemory) => {
        self.fail_stream_deferred(
          stream,
          ErrorKind::Internal,
          End::Other,
          None,
          None,
          Some(Reason::InternalError),
        );
        self.settle(None);
        self.note_pending_write_clock();
        Err(SendRefused::Gone)
      }
      Err(h2_proto::Error::Closed) => Err(SendRefused::Gone),
      Err(h2_proto::Error::Protocol(code)) => {
        self.fail_protocol_no_on(None, code);
        self.note_pending_write_clock();
        Err(SendRefused::Gone)
      }
      Err(_) => Err(SendRefused::Invalid),
    }
  }

  /// The `date` of answers that have none. Without it (`None`) they go out without one.
  #[inline]
  pub fn set_date(&mut self, date: Option<[u8; 29]>) {
    self.date = date;
  }

  /// Whether this connection uses TLS: the scheme of a `CONNECT`, which HTTP/2 does not send.
  /// [`Scheme::Https`] at first.
  #[inline]
  pub fn set_scheme(&mut self, scheme: Scheme) {
    self.server_scheme = scheme;
  }

  fn open_server_noop(&mut self, _now: Instant) -> bool {
    false
  }

  fn send_priority_server_noop(
    &mut self,
    _id: StreamId,
    _priority: h2_proto::Priority,
  ) -> Result<(), h2_proto::Error> {
    Ok(())
  }

  /// Function-pointer target for flushing a deferred server `100 Continue`, application response
  /// head, or engine-generated response (`431`, `501`, `400`) inside `settle`.
  fn send_head_server(&mut self, key: StreamKey, id: StreamId, now: Option<Instant>) -> HeadStep {
    let (terminated, responded, pending_100, auto_status) = match self.streams.get(key) {
      Some(slot) => {
        let auto = match slot.head {
          SlotHead::Auto(status) => Some(status),
          _ => None,
        };
        (
          slot.is_terminated(),
          slot.flag(FLAG_RESPONDED),
          slot.flag(FLAG_PENDING_100),
          auto,
        )
      }
      None => return HeadStep::None,
    };

    if terminated || self.core.stream(id).is_none() {
      if let Some(slot) = self.streams.get_mut(key) {
        slot.set_flag(FLAG_PENDING_100, false);
        slot.head.clear();
      }
      return HeadStep::None;
    }

    // 1. Deferred 100 Continue (only before a final response has been given).
    if pending_100 {
      if responded {
        if let Some(slot) = self.streams.get_mut(key) {
          slot.set_flag(FLAG_PENDING_100, false);
          let _ = slot.head.take_interim_100();
        }
      } else {
        let interim = self
          .streams
          .get_mut(key)
          .and_then(|slot| slot.head.take_interim_100());
        let res = match &interim {
          Some(head) => {
            let adapter = InterimHeaders::new(head);
            self.ask(|core| core.send_response(id, &adapter, false))
          }
          None => self.ask(|core| core.send_response(id, &Continue100Headers, false)),
        };
        match res {
          Ok(()) => {
            if let Some(slot) = self.streams.get_mut(key) {
              slot.set_flag(FLAG_PENDING_100, false);
            }
            return HeadStep::Progress;
          }
          Err(h2_proto::Error::WouldBlock) => {
            if let Some(head) = interim
              && let Some(slot) = self.streams.get_mut(key)
            {
              slot.head = SlotHead::Interim100(head);
            }
            return HeadStep::Blocked;
          }
          Err(h2_proto::Error::NoMemory) => {
            if let Some(slot) = self.streams.get_mut(key) {
              slot.set_flag(FLAG_PENDING_100, false);
            }
            self.fail_stream_deferred(
              key,
              ErrorKind::Internal,
              End::Other,
              None,
              None,
              Some(Reason::InternalError),
            );
            return HeadStep::Progress;
          }
          Err(h2_proto::Error::Protocol(code)) => {
            self.fail_protocol_no_on(now, code);
            return HeadStep::Fatal;
          }
          Err(h2_proto::Error::Closed) => {
            if let Some(slot) = self.streams.get_mut(key) {
              slot.set_flag(FLAG_PENDING_100, false);
            }
            return HeadStep::Progress;
          }
          Err(other) => {
            if let Some(slot) = self.streams.get_mut(key) {
              slot.set_flag(FLAG_PENDING_100, false);
            }
            self.fail_stream_deferred(
              key,
              ErrorKind::InvalidMessage,
              End::Other,
              None,
              Some(InvalidHead::Core(other)),
              Some(Reason::InternalError),
            );
            return HeadStep::Progress;
          }
        }
      }
    }

    // 2. Deferred engine-generated response (431, 501, or 400).
    if let Some(status) = auto_status {
      let adapter = AutoResponseHeaders::new(status, self.date);
      return match self.ask(|core| core.send_response(id, &adapter, true)) {
        Ok(()) => {
          if let Some(slot) = self.streams.get_mut(key) {
            slot.head.clear();
            slot.send_state = SendState::Ended;
          }
          HeadStep::Progress
        }
        Err(h2_proto::Error::WouldBlock) => HeadStep::Blocked,
        Err(h2_proto::Error::NoMemory) => {
          if let Some(slot) = self.streams.get_mut(key) {
            slot.head.clear();
            slot.pending_reset = Some(Reason::InternalError);
          }
          HeadStep::Progress
        }
        Err(h2_proto::Error::Protocol(code)) => {
          self.fail_protocol_no_on(now, code);
          HeadStep::Fatal
        }
        Err(_) => {
          if let Some(slot) = self.streams.get_mut(key) {
            slot.head.clear();
            slot.pending_reset = Some(Reason::InternalError);
          }
          HeadStep::Progress
        }
      };
    }

    // 3. Deferred application response head.
    let (head, length, wire_end, is_req_head, rule) = match self.streams.get_mut(key) {
      Some(slot) => {
        let Some(head) = slot.head.take_response() else {
          return HeadStep::None;
        };
        let rule = if slot.flag(FLAG_OMIT_BODY) {
          BodyRule::Omit
        } else {
          BodyRule::Send
        };
        (
          head,
          slot.length,
          slot.flag(FLAG_END_ANNOUNCED),
          slot.flag(FLAG_REQ_METHOD_HEAD),
          rule,
        )
      }
      None => return HeadStep::None,
    };

    let res = {
      let adapter = ResponseHeaders::new(&head, self.date, length, rule, is_req_head);
      self.ask(|core| core.send_response(id, &adapter, wire_end))
    };
    match res {
      Ok(()) => {
        let t = now.unwrap_or(self.last_now);
        if wire_end {
          self.on_send_half_ended(t, key);
        } else {
          self.look_at_stream(t, key);
          let need_ended = self.streams.get(key).is_some_and(|slot| {
            !slot.is_terminated() && slot.send_state == SendState::Flush && slot.queue.is_empty()
          });
          if need_ended {
            self.push_ended(key);
          }
        }
        HeadStep::Progress
      }
      Err(h2_proto::Error::WouldBlock) => {
        if let Some(slot) = self.streams.get_mut(key) {
          slot.head = SlotHead::Response(head);
        }
        HeadStep::Blocked
      }
      Err(h2_proto::Error::NoMemory) => {
        self.fail_stream_deferred(
          key,
          ErrorKind::Internal,
          End::Other,
          None,
          None,
          Some(Reason::InternalError),
        );
        HeadStep::Progress
      }
      Err(h2_proto::Error::Protocol(code)) => {
        self.fail_protocol_no_on(now, code);
        HeadStep::Fatal
      }
      Err(h2_proto::Error::Closed) => HeadStep::Progress,
      Err(other) => {
        self.fail_stream_deferred(
          key,
          ErrorKind::InvalidMessage,
          End::Other,
          None,
          Some(InvalidHead::Core(other)),
          Some(Reason::InternalError),
        );
        HeadStep::Progress
      }
    }
  }
}

impl<Ro: h2_proto::Role, B: AsRef<[u8]>, A: Allocator + Clone> Engine<Ro, B, A> {
  /// Marks a server priority signal as observed, switching [`Scheduling::Auto`] to RFC 9218
  /// ordering once.
  pub(crate) fn note_priority_signal(&mut self) {
    if !Ro::IS_CLIENT && self.options.scheduling() == Scheduling::Auto && !self.prio_signaled {
      self.prio_signaled = true;
      self.scheduler.signal();
    }
  }

  /// Stores a `PRIORITY_UPDATE` for a peer stream that has not yet opened, bounded by
  /// `max_concurrent_streams` in a `Belt` sorted by `StreamId`. On allocation failure, drops it.
  pub(crate) fn record_early_priority(&mut self, sid: StreamId, priority: Priority) {
    if Ro::IS_CLIENT {
      return;
    }
    if sid.get() <= self.core.last_peer_stream_id().get() {
      return;
    }
    match self
      .early_priorities
      .items()
      .binary_search_by_key(&sid, |&(id, _)| id)
    {
      Ok(pos) => {
        if let Some(entry) = self.early_priorities.items_mut().get_mut(pos) {
          entry.1 = priority;
        }
      }
      Err(pos) => {
        if self.early_priorities.len() < (self.options.max_concurrent_streams() as usize) {
          let _ = self.early_priorities.insert(pos, (sid, priority));
        }
      }
    }
  }

  /// Decrements the engine's server concurrency count for `key` if it was still counted.
  pub(crate) fn uncount_server_slot(&mut self, key: StreamKey) {
    if !Ro::IS_CLIENT
      && let Some(slot) = self.streams.get_mut(key)
      && slot.flag(FLAG_COUNTED_CONCURRENCY)
    {
      slot.set_flag(FLAG_COUNTED_CONCURRENCY, false);
      self.counted_streams = self.counted_streams.saturating_sub(1);
    }
  }

  /// Checks the server slot upper-bound invariant in debug builds.
  #[inline]
  pub(crate) fn check_server_slot_bound(&self) {
    if !Ro::IS_CLIENT {
      debug_assert!(self.counted_streams <= slots_at_most(&self.options));
    }
  }

  #[cfg(test)]
  pub(crate) fn slow_counted_streams(&self) -> usize {
    self
      .streams
      .iter()
      .filter(|(_, slot)| slot.server_counts())
      .count()
  }

  #[cfg(test)]
  pub(crate) fn reserve_for_slots(
    &mut self,
    slots: usize,
  ) -> Result<(), crate::engine::memory::NoMemory> {
    self.streams.reserve(slots)?;
    self.scheduler.reserve(slots)?;
    self.owing.reserve(slots)?;
    self.hungry.reserve(slots)?;
    self.ended.reserve(slots)?;
    self.round_discards.reserve(slots)?;
    self.round_looks.reserve(slots)?;
    self.round_attaches.reserve(slots)?;
    self.pending_failures.reserve(slots)?;
    self
      .early_priorities
      .reserve(self.options.max_concurrent_streams() as usize)?;
    Ok(())
  }
}

/// Fallibly copies fields of a `100 Continue` head that survive interim filtering into a fresh
/// [`ResponseHead`] backed by `alloc`, returning `Ok(None)` without allocating when none remain.
fn copy_interim_100<A: Allocator + Clone>(
  head: &ResponseHead<A>,
  alloc: A,
) -> Result<Option<ResponseHead<A>>, NoMemory> {
  let fields = head.fields();
  if fields.is_empty() {
    return Ok(None);
  }
  let mut saved = ResponseHead::new_in(StatusCode::CONTINUE, alloc);
  let mut any = false;
  for field in fields.iter() {
    let name = field.name();
    if name.eq_ignore_ascii_case("content-length") {
      continue;
    }
    if is_connection_specific(
      MessageSide::Response,
      name,
      field.value(),
      fields.get_all("connection"),
    ) {
      continue;
    }
    any = true;
    saved
      .fields_mut()
      .append(name, field.value())
      .map_err(|_| NoMemory)?;
    if field.is_sensitive() {
      saved
        .fields_mut()
        .mark_sensitive(name)
        .map_err(|_| NoMemory)?;
    }
  }
  Ok(any.then_some(saved))
}
