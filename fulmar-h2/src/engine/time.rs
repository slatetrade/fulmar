//! Connection and per-stream clocks, keepalive, `written`, `shutdown`, and `handle_deadline`.

use crate::{
  Reason,
  engine::{
    Engine, KeepAliveState, OwedGoAway,
    flow::MIN_WINDOW_OPEN,
    key::StreamKey,
    slot::{End, FLAG_COUNTS_WAITING, FLAG_HELD_FOR_CONTINUE, FailSpec, RecvState, SendState},
    types::{Fault, Inbound, Stage},
  },
};
use fulmar_proto::{ErrorKind, Phase, RetryClass, Wait};
use h2_proto::{H2Error, InboundState, Role};
use std::{
  alloc::Allocator,
  time::{Duration, Instant},
};

/// Minimum growth in `wire` before the connection's `write` clock restarts.
const WIRE_PROGRESS_THRESHOLD: u64 = 1_024;

impl<Ro: Role, B: AsRef<[u8]>, A: Allocator + Clone> Engine<Ro, B, A> {
  pub(crate) fn deadline_impl(&self) -> Option<Instant> {
    if !self.pending_failures.is_empty() || self.fatal_fault_due {
      return Some(self.last_now);
    }
    if self.stage == Stage::Closed {
      return None;
    }
    if self.pending_write_clock && self.options.timeouts().write().is_some() {
      return Some(self.last_now);
    }
    self.clocks.deadline()
  }

  pub(crate) fn written_impl(&mut self, now: Instant, exposed: u64, wire: u64) {
    self.last_now = now;
    // Monotonic; never clamped to `out.taken()`.
    self.exposed = self.exposed.max(exposed);
    self.wire = self.wire.max(wire);

    // Check connection write progress BEFORE `settle` so an empty batch resets the clock before
    // `settle` queues fresh bytes.
    self.update_conn_write_on_written(now);
    self.settle(Some(now));
    if self.streams.is_empty() && self.out.is_empty() {
      self.out.shrink();
    }
    self.update_conn_write_clock(now);
    self.update_conn_window_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
    self.maybe_transition_closing_to_closed();
  }

  pub(crate) fn shutdown_impl(&mut self, now: Instant) {
    self.last_now = now;
    if matches!(self.stage, Stage::Closing | Stage::Closed) {
      return;
    }
    self.begin_shutdown(now, ErrorKind::ShutDown);
    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_request_head_clock(now);
  }

  /// Begins graceful shutdown with the drain timer anchored at `requested_at.min(now)`.
  #[cfg(feature = "net")]
  pub(crate) fn shutdown_at(&mut self, now: Instant, requested_at: Instant) {
    self.last_now = now;
    if matches!(self.stage, Stage::Closing | Stage::Closed) {
      return;
    }
    let drain_start = requested_at.min(now);
    let was_local = self.local_shutdown;
    self.begin_shutdown(now, ErrorKind::ShutDown);
    if !was_local || self.drain.since().is_some_and(|cur| drain_start < cur) {
      self.drain.start(drain_start);
      self.clocks.note(self.drain.end());
    }
    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_request_head_clock(now);
  }

  /// Transitions to `Draining`, queues `GOAWAY(NO_ERROR)` (client) or two-step graceful shutdown
  /// `GOAWAY(MAX_STREAM_ID) + PING` (server), starts `drain`, and fails queued requests (deferred)
  /// with `reason_kind`.
  pub(crate) fn begin_shutdown(&mut self, now: Instant, reason_kind: ErrorKind) {
    self
      .refuse_reason
      .get_or_insert_with(|| Fault::new(reason_kind, RetryClass::Unprocessed, None));
    self.idle.stop();
    self.max_age.stop();
    if matches!(self.stage, Stage::Handshake | Stage::Open) {
      self.stage = Stage::Draining;
    }
    if !self.local_shutdown {
      self.local_shutdown = true;
      if Ro::IS_CLIENT {
        self
          .owes_goaway
          .get_or_insert(OwedGoAway::Immediate(H2Error::NoError));
      } else {
        // High bit distinguishes graceful-shutdown PINGs from keepalive PINGs (high bit 0).
        let seq = (self.next_ping_seq & 0x7FFF_FFFF_FFFF_FFFF) | 0x8000_0000_0000_0000;
        self.next_ping_seq = self.next_ping_seq.saturating_add(1);
        self
          .owes_goaway
          .get_or_insert(OwedGoAway::BeginGraceful(seq.to_be_bytes()));
      }
      self.drain.start(now);
      self.clocks.note(self.drain.end());
    }
    while let Some(entry) = self.queue.items().first().copied() {
      self.queue.drop_front(1);
      self.fail_stream_deferred(entry.key, reason_kind, End::Other, None, None, None);
    }
  }

  pub(crate) fn wait_longer_impl(&mut self, stream: StreamKey, from: Instant) {
    if let Some(slot) = self.streams.get_mut(stream)
      && !slot.is_dead()
      && slot.recv_state == RecvState::Body
    {
      slot.body.start(from);
      self.clocks.note(slot.body.end());
    }
  }

  pub(crate) fn set_limit_for_impl(
    &mut self,
    now: Instant,
    stream: StreamKey,
    wait: Wait,
    limit: Option<Duration>,
  ) {
    self.last_now = now;
    let Some(slot) = self.streams.get_mut(stream) else {
      return;
    };
    if slot.is_dead() {
      return;
    }
    let end = match wait {
      Wait::ResponseHead => {
        if Ro::IS_CLIENT {
          slot.response_head.set_limit(limit);
          slot.response_head.end()
        } else {
          None
        }
      }
      Wait::Body => {
        slot.body.set_limit(limit);
        slot.body.end()
      }
      Wait::Write => {
        slot.write.set_limit(limit);
        slot.write.end()
      }
      _ => None,
    };
    self.clocks.note(end);
  }

  pub(crate) fn handle_deadline_impl<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    now: Instant,
    mut on: F,
  ) -> Result<(), Fault> {
    self.last_now = now;
    self.flush_pending_write_clock(now);

    // Always deliver failures queued by calls without `on`.
    self.drain_pending_failures(&mut on);

    if self.fatal_fault_due
      && let Some(fault) = self.fatal_fault
    {
      self.fatal_fault_due = false;
      return Err(fault);
    }
    if self.stage == Stage::Closed {
      return Ok(());
    }
    if !self.clocks.is_due(now) {
      return Ok(());
    }

    self.clocks.begin_walk();

    // 1. Fatal silent connection clocks: connection `write`, then `Closing` guard, then keepalive.
    if self.conn_write.has_ended(now) {
      let already_fatal = self.fatal_fault.is_some();
      let fault = self.fail_silent_clock(Phase::Write, &mut on);
      if already_fatal {
        return Ok(());
      }
      return Err(fault);
    }

    if self.stage == Stage::Closing {
      // Only connection write timeout may fire while draining final GOAWAY frames; re-note it
      // and return without firing keepalive/handshake/idle/max_age/drain/stream clocks again.
      self.clocks.note(self.conn_write.end());
      return Ok(());
    }

    if let KeepAliveState::Waiting { started } = self.ka_state
      && let Some(ka) = self.options.keep_alive()
      && started
        .checked_add(ka.timeout())
        .is_some_and(|end| now >= end)
    {
      let fault = self.fail_silent_clock(Phase::KeepAlive, &mut on);
      return Err(fault);
    }

    // 2. Handshake clock: GOAWAY(SETTINGS_TIMEOUT), `Closing`, `End::Other`.
    if self.handshake.has_ended(now) {
      let fault = self.fail_connection_with_on(
        now,
        H2Error::SettingsTimeout,
        ErrorKind::Timeout(Phase::Handshake),
        true,
        &mut on,
      );
      return Err(fault);
    }

    // 2b. Server `request_head` clock: GOAWAY(ENHANCE_YOUR_CALM), `Closing`, `Timeout(RequestHead)`.
    if !Ro::IS_CLIENT && self.request_head.has_ended(now) {
      let fault = self.fail_connection_with_on(
        now,
        H2Error::EnhanceYourCalm,
        ErrorKind::Timeout(Phase::RequestHead),
        true,
        &mut on,
      );
      return Err(fault);
    }

    // 3. Keepalive quiet interval expiry: transition to `Waiting` and owe at most one PING.
    if self.ka_state == KeepAliveState::Quiet
      && let Some(ka) = self.options.keep_alive()
      && !matches!(self.stage, Stage::Closing | Stage::Closed)
      && (ka.while_idle() || self.has_open_stream())
      && self
        .last_recv
        .checked_add(ka.interval())
        .is_some_and(|end| now >= end)
    {
      self.ka_state = KeepAliveState::Waiting { started: now };
      if self.ping_in_flight.is_none() && self.owes_ping.is_none() {
        // High bit 0 keeps keepalive PING payloads disjoint from graceful-shutdown PINGs.
        let seq = self.next_ping_seq & 0x7FFF_FFFF_FFFF_FFFF;
        self.next_ping_seq = self.next_ping_seq.saturating_add(1);
        self.owes_ping = Some(seq.to_be_bytes());
      }
    }

    // 4. Idle and server `max_age` timeouts: graceful shutdown with `Closed` reason.
    if self.idle.has_ended(now) && matches!(self.stage, Stage::Handshake | Stage::Open) {
      self.begin_shutdown(now, ErrorKind::Closed);
      self.drain_pending_failures(&mut on);
    }
    if !Ro::IS_CLIENT
      && self.max_age.has_ended(now)
      && matches!(self.stage, Stage::Handshake | Stage::Open | Stage::Draining)
      && !self.local_shutdown
    {
      self.max_age.stop();
      self.begin_shutdown(now, ErrorKind::Closed);
      self.drain_pending_failures(&mut on);
    }

    // 5. Drain timeout: server finishes graceful shutdown, reset remaining streams with CANCEL,
    //    and enter `Closing`.
    let drain_expired = self.drain.has_ended(now);
    if drain_expired {
      self.drain.stop();
      self.handshake.stop();
      self.idle.stop();
      self.conn_window_clock.stop();
      self.max_age.stop();
      self.request_head.stop();
      self.request_head_stream = None;
      self.frame_or_block_completed = false;
      self.ka_state = KeepAliveState::Off;
      self.owes_ping = None;
      self.stage = Stage::Closing;
      if !Ro::IS_CLIENT {
        self.owes_goaway = Some(OwedGoAway::FinishGraceful);
      }
    }

    // 6. Connection send-window clock: fail every stream that has octets waiting.
    let conn_window_expired = self.conn_window_clock.has_ended(now);
    if conn_window_expired {
      self.conn_window_clock.stop();
    }

    // 7. Single walk over all slots: act on expired per-stream clocks and re-note running ones.
    let pool_wait_limit = self.options.timeouts().pool_wait();
    let continue_wait_limit = self.options.timeouts().continue_wait();
    let limit = self.max_slot_index;

    for idx in 0..limit {
      let Some(key) = self.streams.at(idx) else {
        continue;
      };
      let action = {
        let Some(slot) = self.streams.get(key) else {
          continue;
        };
        if slot.is_over() {
          continue;
        }
        if drain_expired {
          SlotClockAction::Fail(Phase::Drain)
        } else if slot.total_deadline.is_some_and(|d| now >= d) {
          SlotClockAction::Fail(Phase::Total)
        } else if !slot.is_encoded
          && let (Some(start), Some(lim)) = (slot.wait_start, pool_wait_limit)
          && start.checked_add(lim).is_some_and(|end| now >= end)
        {
          SlotClockAction::Fail(Phase::PoolWait)
        } else if slot.response_head.has_ended(now) {
          SlotClockAction::Fail(Phase::ResponseHead)
        } else if slot.write.has_ended(now)
          || (conn_window_expired && slot.flag(FLAG_COUNTS_WAITING) && slot.write.has_limit())
        {
          SlotClockAction::Fail(Phase::Write)
        } else if slot.tunnel_end.is_some_and(|d| now >= d) {
          SlotClockAction::TunnelEnd
        } else if slot.is_encoded
          && slot.flag(FLAG_HELD_FOR_CONTINUE)
          && let (Some(start), Some(lim)) = (slot.wait_start, continue_wait_limit)
          && start.checked_add(lim).is_some_and(|end| now >= end)
        {
          SlotClockAction::ReleaseContinue
        } else if slot.body.has_ended(now) {
          SlotClockAction::BodyLate
        } else {
          SlotClockAction::None
        }
      };

      match action {
        SlotClockAction::Fail(phase) => {
          let is_encoded = self.streams.get(key).is_some_and(|s| s.is_encoded);
          let send_reset = is_encoded.then_some(Reason::Cancel);
          self.fail_stream_with_on(
            key,
            FailSpec {
              kind: ErrorKind::Timeout(phase),
              end: End::Other,
              code: None,
              cause: None,
              send_reset,
            },
            &mut on,
          );
          continue;
        }
        SlotClockAction::TunnelEnd => {
          if let Some(slot) = self.streams.get_mut(key) {
            slot.tunnel_end = None;
          }
          self.fail_stream_with_on(
            key,
            FailSpec {
              kind: ErrorKind::Closed,
              end: End::Other,
              code: None,
              cause: None,
              send_reset: Some(Reason::Cancel),
            },
            &mut on,
          );
          continue;
        }
        SlotClockAction::ReleaseContinue => {
          let mut push_ended = false;
          if let Some(slot) = self.streams.get_mut(key) {
            slot.set_flag(FLAG_HELD_FOR_CONTINUE, false);
            slot.wait_start = None;
            if slot.send_state == SendState::Flush && slot.queue.is_empty() {
              push_ended = true;
            }
          }
          self.look_at_stream(now, key);
          if push_ended {
            self.push_ended(key);
          }
        }
        SlotClockAction::BodyLate => {
          let mut emit_late = false;
          if let Some(slot) = self.streams.get_mut(key) {
            slot.body.stop();
            emit_late = slot.recv_state == RecvState::Body;
          }
          if emit_late {
            on(Inbound::BodyLate(key));
          }
        }
        SlotClockAction::None => {}
      }

      // Note all still-running clocks on this live slot (including released server answers whose
      // `write` clock still protects against slow-reading peers).
      if let Some(slot) = self.streams.get(key)
        && !slot.is_terminated()
      {
        self.clocks.note(slot.total_deadline);
        if !slot.is_encoded {
          if let (Some(start), Some(lim)) = (slot.wait_start, pool_wait_limit) {
            self.clocks.note(start.checked_add(lim));
          }
        } else if slot.flag(FLAG_HELD_FOR_CONTINUE)
          && let (Some(start), Some(lim)) = (slot.wait_start, continue_wait_limit)
        {
          self.clocks.note(start.checked_add(lim));
        }
        self.clocks.note(slot.response_head.end());
        self.clocks.note(slot.body.end());
        self.clocks.note(slot.write.end());
        self.clocks.note(slot.tunnel_end);
      }
    }

    // 8. Settle owed frames and open any newly eligible requests.
    self.settle(Some(now));
    self.drain_pending_failures(&mut on);

    if self.fatal_fault_due
      && let Some(fault) = self.fatal_fault
    {
      self.fatal_fault_due = false;
      return Err(fault);
    }

    // 9. Re-note all still-running connection clocks.
    self.update_conn_write_clock(now);
    self.update_conn_window_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
    self.clocks.note(self.handshake.end());
    self.clocks.note(self.conn_write.end());
    self.clocks.note(self.conn_window_clock.end());
    self.clocks.note(self.idle.end());
    self.clocks.note(self.drain.end());
    self.clocks.note(self.request_head.end());
    self.clocks.note(self.max_age.end());
    self.clocks.note(self.keepalive_deadline());

    Ok(())
  }

  fn fail_silent_clock<F: FnMut(Inbound<'_, A>)>(&mut self, phase: Phase, on: &mut F) -> Fault {
    self.silence();
    self
      .refuse_reason
      .get_or_insert_with(|| Fault::new(ErrorKind::Closed, RetryClass::Unprocessed, None));
    let kind = ErrorKind::Timeout(phase);
    let conn_fault = Fault::new(kind, RetryClass::Unknown, None);
    self.fatal_fault = Some(conn_fault);
    self.fatal_fault_due = false;
    self.owes_goaway = None;
    self.owes_ping = None;
    self.stop_all_connection_clocks();

    let limit = self.max_slot_index;
    for idx in 0..limit {
      let Some(key) = self.streams.at(idx) else {
        continue;
      };
      self.fail_stream_with_on(
        key,
        FailSpec {
          kind,
          end: End::Silent { transport: false },
          code: None,
          cause: None,
          send_reset: None,
        },
        on,
      );
    }
    self.clear_aux_lists_after_silence();
    conn_fault
  }

  /// Records that a call without a `now` argument queued outbound bytes while `conn_write` is not
  /// yet running, so the next timestamped entry point arms `conn_write` from fresh `now`.
  pub(crate) fn note_pending_write_clock(&mut self) {
    if self.stage == Stage::Closed {
      self.pending_write_clock = false;
      self.conn_write.stop();
      return;
    }
    let needs_write = !self.out.is_empty() || self.exposed < self.out.taken();
    if needs_write {
      if !self.conn_write.runs() {
        self.pending_write_clock = true;
      }
    } else {
      self.pending_write_clock = false;
      self.conn_write.stop();
    }
  }

  /// Arms `conn_write` from fresh `now` if a non-timestamped call (`inform`, `set_max_body`,
  /// `set_priority`) queued bytes while `conn_write` was stopped.
  pub(crate) fn flush_pending_write_clock(&mut self, now: Instant) {
    if self.pending_write_clock {
      self.pending_write_clock = false;
      self.update_conn_write_clock(now);
    }
  }

  pub(crate) fn update_conn_write_on_written(&mut self, now: Instant) {
    self.pending_write_clock = false;
    if self.stage == Stage::Closed {
      self.conn_write.stop();
      return;
    }
    let needs_write = !self.out.is_empty() || self.exposed < self.out.taken();
    if !needs_write {
      self.conn_write.stop();
      return;
    }
    if !self.conn_write.runs() {
      self.conn_write.start(now);
      self.conn_write_wire_base = self.wire;
      self.clocks.note(self.conn_write.end());
    } else if self.wire.saturating_sub(self.conn_write_wire_base) >= WIRE_PROGRESS_THRESHOLD {
      self.conn_write.start(now);
      self.conn_write_wire_base = self.wire;
    }
  }

  pub(crate) fn update_conn_write_clock(&mut self, now: Instant) {
    self.pending_write_clock = false;
    if self.stage == Stage::Closed {
      self.conn_write.stop();
      return;
    }
    let needs_write = !self.out.is_empty() || self.exposed < self.out.taken();
    if needs_write {
      if !self.conn_write.runs() {
        self.conn_write.start(now);
        self.conn_write_wire_base = self.wire;
        self.clocks.note(self.conn_write.end());
      }
    } else {
      self.conn_write.stop();
    }
  }

  pub(crate) fn update_conn_window_clock(&mut self, now: Instant) {
    let blocked = matches!(self.stage, Stage::Handshake | Stage::Open | Stage::Draining)
      && (self.core.conn_send_window_available() as usize) < MIN_WINDOW_OPEN
      && self.streams_with_octets > 0;
    if blocked {
      if !self.conn_window_clock.runs() {
        self.conn_window_clock.start(now);
        self.clocks.note(self.conn_window_clock.end());
      }
    } else {
      self.conn_window_clock.stop();
    }
  }

  pub(crate) fn update_idle_clock(&mut self, now: Instant) {
    let is_idle = matches!(self.stage, Stage::Handshake | Stage::Open)
      && !self.has_open_stream()
      && self.queue.is_empty();
    if is_idle {
      if !self.idle.runs() {
        self.idle.start(now);
        self.clocks.note(self.idle.end());
      }
    } else {
      self.idle.stop();
    }
  }

  #[inline]
  pub(crate) fn has_open_stream(&self) -> bool {
    self.core.active_local_streams() > 0 || self.core.active_peer_streams() > 0
  }

  pub(crate) fn keepalive_deadline(&self) -> Option<Instant> {
    if matches!(self.stage, Stage::Closing | Stage::Closed) {
      return None;
    }
    let ka = self.options.keep_alive()?;
    match self.ka_state {
      KeepAliveState::Off => None,
      KeepAliveState::Quiet => {
        if ka.while_idle() || self.has_open_stream() {
          self.last_recv.checked_add(ka.interval())
        } else {
          None
        }
      }
      KeepAliveState::Waiting { started } => started.checked_add(ka.timeout()),
    }
  }

  pub(crate) fn update_request_head_clock(&mut self, now: Instant) {
    let completed = std::mem::replace(&mut self.frame_or_block_completed, false);
    if Ro::IS_CLIENT {
      return;
    }
    if !matches!(self.stage, Stage::Handshake | Stage::Open | Stage::Draining) {
      self.request_head.stop();
      self.request_head_stream = None;
      return;
    }
    match self.core.inbound_state() {
      InboundState::InFieldBlock(sid) => {
        if completed
          || !self.request_head.runs()
          || self.request_head_stream.is_some_and(|prev| prev != sid)
        {
          self.request_head.start(now);
          self.clocks.note(self.request_head.end());
        }
        self.request_head_stream = Some(sid);
      }
      InboundState::InFrame => {
        if !self.has_open_stream() {
          if completed || !self.request_head.runs() || self.request_head_stream.is_some() {
            self.request_head.start(now);
            self.request_head_stream = None;
            self.clocks.note(self.request_head.end());
          }
        } else {
          self.request_head.stop();
          self.request_head_stream = None;
        }
      }
      InboundState::Boundary => {
        self.request_head.stop();
        self.request_head_stream = None;
      }
    }
  }

  pub(crate) fn stop_all_connection_clocks(&mut self) {
    self.clocks.begin_walk();
    self.pending_write_clock = false;
    self.handshake.stop();
    self.conn_write.stop();
    self.conn_window_clock.stop();
    self.idle.stop();
    self.drain.stop();
    self.request_head.stop();
    self.request_head_stream = None;
    self.frame_or_block_completed = false;
    self.max_age.stop();
    self.ka_state = KeepAliveState::Off;
  }
}

enum SlotClockAction {
  None,
  Fail(Phase),
  TunnelEnd,
  ReleaseContinue,
  BodyLate,
}
