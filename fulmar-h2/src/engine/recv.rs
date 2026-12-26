//! Inbound processing (`receive`, `receive_end`, `abort`), `silence`, and retry classification
//! (`class`).

use crate::{
  Options, Reason, Scheduling,
  engine::{
    Engine, KeepAliveState, OwedGoAway,
    clocks::{Clock, Clocks},
    flow::discard_data_u64,
    head::feed_header_field,
    key::StreamKey,
    memory::Belt,
    out::{Outbound, Queue},
    sched::Scheduler,
    slot::{
      End, FLAG_ALWAYS_SHARES, FLAG_BODY_TOO_LONG, FLAG_CANCEL_ON_RECV_END,
      FLAG_COUNTED_CONCURRENCY, FLAG_COUNTED_ENDED, FLAG_COUNTS_WAITING, FLAG_END_ANNOUNCED,
      FLAG_END_WITH_NO_ERROR, FLAG_FAILED, FLAG_HELD_FOR_CONTINUE, FLAG_IN_OWING,
      FLAG_IN_PENDING_FAILURES, FLAG_IN_ROUND_DISCARDS, FLAG_INTERNAL_SLOT, FLAG_IS_TUNNEL,
      FLAG_NEEDS_LOOK, FLAG_PENDING_100, FLAG_PENDING_BODY_TOO_LONG, FLAG_RELEASED,
      FLAG_REQ_ANY_CONNECT, FLAG_REQ_METHOD_HEAD, FLAG_SHARES, FailSpec, RecvState, SendState,
      Slot, SlotHead,
    },
    streams::Streams,
    types::{
      Fault, Inbound, InboundData, InboundRequest, InboundResponse, InboundTrailers, Stage, Stats,
      StreamFailure,
    },
  },
};
use fulmar_proto::{
  BodyLength, ErrorKind, HeadBuilder, InvalidRequestKind, Limit, RetryClass, Scheme, StatusCode,
};
use h2_proto::{Event, H2Error, InboundItem, Role, StreamId};
use http_semantics::{
  grammar::Expectations,
  priority::{Priority, PriorityOverride},
};
use std::{alloc::Allocator, time::Instant};

impl<Ro: Role, B: AsRef<[u8]>, A: Allocator + Clone> Engine<Ro, B, A> {
  /// From here on nothing goes out. It is called before the first class of a silent end is
  /// decided, in the same call.
  pub(crate) fn silence(&mut self) {
    self.stage = Stage::Closed;
    self.out.drop_batch();
  }

  /// What a failure proves about a request. Asked once for each, when it fails.
  pub(crate) fn class(&self, slot: &Slot<A>, end: End) -> RetryClass {
    if !Ro::IS_CLIENT {
      return RetryClass::Unknown;
    }
    if !slot.is_encoded {
      return RetryClass::Unprocessed; // K1
    }
    match end {
      End::Refused if !slot.is_answered => RetryClass::Unprocessed, // K2
      // A peer can act on a header block only when it has all of it. `None`: its end lies in the core.
      End::Silent { .. } if slot.head_end.is_none_or(|end| self.exposed < end) => {
        RetryClass::Unprocessed // K3
      }
      End::Silent { transport: true } if self.is_quiet => RetryClass::IdleClosed, // K4
      _ => RetryClass::Unknown,                                                   // K5, K6
    }
  }

  pub(crate) fn receive_impl<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    now: Instant,
    input: &[u8],
    mut on: F,
  ) -> Result<(), Fault> {
    self.last_now = now;
    self.flush_pending_write_clock(now);
    if let Some(fault) = self.fatal_fault {
      self.fatal_fault_due = false;
      return Err(fault);
    }
    if matches!(self.stage, Stage::Closing | Stage::Closed) {
      return Ok(());
    }
    if input.is_empty() {
      return Ok(());
    }

    // First line on non-empty input: connection is no longer quiet, and keepalive saw an octet.
    self.is_quiet = false;
    self.last_recv = now;
    if self.ka_state != KeepAliveState::Off {
      self.ka_state = KeepAliveState::Quiet;
      self.owes_ping = None;
    }

    let mut pos: usize = 0;
    let mut peer_settings_changed = false;
    let mut last_peer_init_win = self.core.peer_settings().initial_window_size();

    while pos < input.len() {
      let remaining = input.get(pos..).unwrap_or_default();
      #[cfg(test)]
      let chunk = match self.bite {
        Some(limit) => remaining
          .get(..limit.min(remaining.len()))
          .unwrap_or(remaining),
        None => remaining,
      };
      #[cfg(not(test))]
      let chunk = remaining;

      let mut stray_discards: [(StreamId, u32); 8] = [(StreamId::ZERO, 0); 8];
      let mut stray_len: usize = 0;
      let mut round_ended_count: usize = 0;
      let mut round_oom = false;

      // Step 1: feed `chunk` into `core.handle_bytes` while disjointly borrowing the rest of
      // `Engine`.
      let handle_res = {
        let mut ctx = RecvCtx {
          is_client: Ro::IS_CLIENT,
          now,
          base_offset: pos,
          server_scheme: self.server_scheme,
          options: &self.options,
          streams: &mut self.streams,
          scheduler: &mut self.scheduler,
          out: &mut self.out,
          clocks: &mut self.clocks,
          head_builder: &mut self.head_builder,
          head_stream: &mut self.head_stream,
          head_fields: &mut self.head_fields,
          head_bytes: &mut self.head_bytes,
          head_over_limit: &mut self.head_over_limit,
          head_saw_authority: &mut self.head_saw_authority,
          head_saw_scheme: &mut self.head_saw_scheme,
          owing: &mut self.owing,
          hungry: &mut self.hungry,
          ended: &mut self.ended,
          round_discards: &mut self.round_discards,
          round_looks: &mut self.round_looks,
          round_attaches: &mut self.round_attaches,
          pending_failures: &mut self.pending_failures,
          early_priorities: &mut self.early_priorities,
          max_slot_index: &mut self.max_slot_index,
          streams_with_octets: &mut self.streams_with_octets,
          counted_streams: &mut self.counted_streams,
          carried: &mut self.carried,
          prio_signaled: &mut self.prio_signaled,
          stats: &mut self.stats,
          stray_discards: &mut stray_discards,
          stray_len: &mut stray_len,
          round_ended_count: &mut round_ended_count,
          round_oom: &mut round_oom,
          frame_or_block_completed: &mut self.frame_or_block_completed,
        };
        self
          .core
          .handle_bytes(chunk, |item| ctx.on_item(item, &mut on))
      };

      // Step 1b: if a server slot could not be allocated during `handle_bytes`, fail the
      // connection silently so no stream open in `core` is forgotten.
      if round_oom {
        self.fail_no_memory();
        self.drain_pending_failures(&mut on);
        if let Some(fault) = self.fatal_fault {
          self.fatal_fault_due = false;
          return Err(fault);
        }
      }

      // Step 2a: attach newly peer-opened stream indices to the core now that `handle_bytes`
      // has released its borrow.
      while let Some(&key) = self.round_attaches.items().first() {
        self.round_attaches.drop_front(1);
        if let Some(id) = self.streams.id(key) {
          let _ = self.core.attach(id, key.index());
        }
      }

      // Step 2b: immediately discard octets for bodies nobody reads.
      while let Some(&key) = self.round_discards.items().first() {
        self.round_discards.drop_front(1);
        let id = self.streams.id(key);
        let amount = if let Some(slot) = self.streams.get_mut(key) {
          slot.set_flag(FLAG_IN_ROUND_DISCARDS, false);
          let n = slot.pending_discard;
          slot.pending_discard = 0;
          n
        } else {
          0
        };
        if amount > 0
          && let Some(id) = id
        {
          let _ = self.core.discard_data(id, amount);
        }
      }
      for &(sid, amount) in stray_discards.get(..stray_len).unwrap_or_default() {
        if amount > 0 {
          let _ = self.core.discard_data(sid, amount);
        }
      }

      if Ro::IS_CLIENT {
        for _ in 0..round_ended_count {
          self.on_non_refused_stream_ended();
        }
      }
      if self.streams_with_octets == 0 {
        self.conn_window_clock.stop();
      }

      // Step 3: drain all events queued by the core before `round_looks` can retire released
      // slots that still have a batched `RstStream` or `StreamError` event queued in `core`.
      let mut events_taken: usize = 0;
      while let Some(event) = self.core.poll_event() {
        events_taken = events_taken.saturating_add(1);
        self.frame_or_block_completed = true;
        self.handle_event(
          now,
          event,
          &mut peer_settings_changed,
          &mut last_peer_init_win,
          &mut on,
        );
      }

      if self.streams_with_octets == 0 {
        self.conn_window_clock.stop();
      }
      while let Some(key) = self.round_looks.items().first().copied() {
        self.round_looks.drop_front(1);
        #[cfg(test)]
        {
          self.look_slots_checked = self.look_slots_checked.saturating_add(1);
        }
        let check_core_gone = self.streams.get(key).is_some_and(|slot| {
          slot.flag(FLAG_NEEDS_LOOK) && slot.flag(FLAG_INTERNAL_SLOT) && !slot.has_pending_head()
        });
        let core_gone = check_core_gone
          && self
            .streams
            .id(key)
            .is_none_or(|id| self.core.stream(id).is_none());
        let (needs_look, needs_ended, closed_in_sched) = match self.streams.get_mut(key) {
          Some(slot) if slot.flag(FLAG_NEEDS_LOOK) => {
            slot.set_flag(FLAG_NEEDS_LOOK, false);
            if core_gone {
              slot.pending_reset = None;
            }
            let ended = !slot.is_terminated()
              && !slot.has_pending_head()
              && !slot.flag(FLAG_HELD_FOR_CONTINUE)
              && slot.send_state == SendState::Flush
              && slot.queue.is_empty();
            let close_sched = slot.is_terminated() || slot.send_state == SendState::Ended;
            (true, ended, close_sched)
          }
          _ => (false, false, false),
        };
        if needs_look {
          if closed_in_sched {
            self.scheduler.close(key.index());
          } else {
            self.look_at_stream(now, key);
          }
          if needs_ended {
            self.push_ended(key);
          }
          self.try_retire(key);
        }
      }

      // Step 4: check progress and handle core errors.
      match handle_res {
        Ok(taken) => {
          pos = pos.saturating_add(taken);
          self.stats.received = self.stats.received.saturating_add(taken as u64);
          if self.fatal_fault.is_some() {
            break;
          }
          if pos >= input.len() {
            break;
          }
          if taken == 0 && events_taken == 0 {
            let fault = self.fail_connection_with_on(
              now,
              H2Error::InternalError,
              ErrorKind::Internal,
              true,
              &mut on,
            );
            return Err(fault);
          }
        }
        Err(err) => {
          if let Some(fault) = self.fatal_fault {
            self.settle(Some(now));
            self.update_conn_write_clock(now);
            self.fatal_fault_due = false;
            return Err(fault);
          }
          let (code, kind) = match err {
            h2_proto::Error::Protocol(c) => {
              let k = if c == H2Error::InternalError {
                ErrorKind::Internal
              } else {
                ErrorKind::Protocol
              };
              (c, k)
            }
            _ => (H2Error::InternalError, ErrorKind::Internal),
          };
          let fault = self.fail_connection_with_on(now, code, kind, false, &mut on);
          return Err(fault);
        }
      }
    }

    if peer_settings_changed && !matches!(self.stage, Stage::Closed | Stage::Closing) {
      #[cfg(test)]
      {
        self.settings_walks = self.settings_walks.saturating_add(1);
      }
      let limit = self.max_slot_index;
      for idx in 0..limit {
        let Some(key) = self.streams.at(idx) else {
          continue;
        };
        let has_octets = self.streams.get(key).is_some_and(|slot| {
          !slot.is_terminated()
            && slot.is_encoded
            && !slot.has_pending_head()
            && !slot.queue.is_empty()
        });
        if has_octets {
          self.look_at_stream(now, key);
        }
      }
    }

    if self.streams_with_octets == 0 {
      self.conn_window_clock.stop();
    }
    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_conn_window_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
    self.clocks.note(self.keepalive_deadline());
    self.check_server_slot_bound();

    if let Some(fault) = self.fatal_fault {
      self.fatal_fault_due = false;
      return Err(fault);
    }
    Ok(())
  }

  fn handle_event<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    now: Instant,
    event: Event,
    peer_settings_changed: &mut bool,
    last_peer_init_win: &mut u32,
    on: &mut F,
  ) {
    match event {
      Event::PeerSettings(ev) => {
        if self.stage == Stage::Handshake {
          self.stage = Stage::Open;
        }
        if self.settings_acked {
          self.handshake.stop();
        }
        let init_win = ev.peer_settings().initial_window_size();
        if init_win != *last_peer_init_win {
          *last_peer_init_win = init_win;
          *peer_settings_changed = true;
        }
      }
      Event::SettingsAck => {
        self.settings_acked = true;
        if self.core.peer_settings_received() {
          self.handshake.stop();
        }
      }
      Event::WindowUpdate(ev) => {
        if ev.stream_id().is_zero() {
          self.update_conn_window_clock(now);
        } else if let Some(key) = resolve_stream(&self.streams, ev.stream_id(), ev.attached()) {
          self.look_at_stream(now, key);
        }
      }
      Event::PriorityUpdate(ev) => {
        if Ro::IS_CLIENT {
          return;
        }
        self.note_priority_signal();
        let prio = Priority::new(ev.priority().urgency(), ev.priority().incremental())
          .unwrap_or(Priority::DEFAULT);
        if let Some(key) = resolve_stream(&self.streams, ev.stream_id(), ev.attached()) {
          let updated = if let Some(slot) = self.streams.get_mut(key) {
            if !slot.is_terminated() && !slot.flag(FLAG_INTERNAL_SLOT) {
              let shares = prio.incremental() || slot.flag(FLAG_ALWAYS_SHARES);
              slot.urgency = prio.urgency();
              slot.set_flag(FLAG_SHARES, shares);
              Some((prio.urgency(), shares))
            } else {
              None
            }
          } else {
            None
          };
          if let Some((urg, shares)) = updated {
            self.scheduler.priority(key.index(), urg, shares);
          }
        } else {
          self.record_early_priority(ev.stream_id(), prio);
        }
      }
      Event::Ping(ev) => {
        if ev.is_ack()
          && let Some((opaque, sent_at)) = self.ping_in_flight
          && ev.opaque_data() == &opaque
        {
          self.stats.round_trip = Some(now.saturating_duration_since(sent_at));
          self.ping_in_flight = None;
        }
      }
      Event::RstStream(ev) => {
        let Some(key) = resolve_stream(&self.streams, ev.stream_id(), ev.attached()) else {
          return;
        };
        let code = ev.error_code();
        let is_refused = code == H2Error::RefusedStream;
        let Some(slot) = self.streams.get(key) else {
          return;
        };
        if slot.flag(FLAG_INTERNAL_SLOT) {
          if let Some(slot) = self.streams.get_mut(key) {
            slot.head.clear();
            slot.pending_reset = None;
            slot.pending_credit = 0;
            slot.set_flag(FLAG_FAILED, true);
            slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
            let unread = slot.unread;
            slot.unread = 0;
            self.stats.unread = self.stats.unread.saturating_sub(unread);
          }
          self.try_retire(key);
          return;
        }
        if slot.is_terminated() {
          let mut count_end = false;
          if let Some(slot) = self.streams.get_mut(key) {
            if slot.pending_failure.is_none() {
              slot.head.clear();
            } else {
              let _ = slot.head.take_response();
            }
            slot.pending_reset = None;
            slot.pending_credit = 0;
            slot.set_flag(FLAG_PENDING_100, false);
            slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
            let unread = slot.unread;
            slot.unread = 0;
            self.stats.unread = self.stats.unread.saturating_sub(unread);
            if Ro::IS_CLIENT && !is_refused && !slot.flag(FLAG_COUNTED_ENDED) {
              slot.set_flag(FLAG_COUNTED_ENDED, true);
              count_end = true;
            }
          }
          if count_end {
            self.on_non_refused_stream_ended();
          }
          self.try_retire(key);
          return;
        }

        // Client: peer answered in full and sent RST_STREAM(NO_ERROR): `Stopped`, not a failure.
        if Ro::IS_CLIENT && slot.recv_state == RecvState::Ended && code == H2Error::NoError {
          let released = slot.flag(FLAG_RELEASED);
          let mut count_end = false;
          if let Some(slot) = self.streams.get_mut(key) {
            self.out.clear(&mut slot.queue);
            slot.trailers = None;
            slot.pending_priority = None;
            slot.pending_reset = None;
            slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
            slot.send_state = SendState::Ended;
            slot.stop_clocks();
            if slot.flag(FLAG_COUNTS_WAITING) {
              slot.set_flag(FLAG_COUNTS_WAITING, false);
              self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
            }
            if self.streams_with_octets == 0 {
              self.conn_window_clock.stop();
            }
            if !slot.flag(FLAG_COUNTED_ENDED) {
              slot.set_flag(FLAG_COUNTED_ENDED, true);
              count_end = true;
            }
          }
          self.carried = true;
          self.scheduler.close(key.index());
          if count_end {
            self.on_non_refused_stream_ended();
          }
          if !released {
            on(Inbound::Stopped(key));
          }
          self.try_retire(key);
          return;
        }

        // Server: answer was already whole and reading had stopped; peer reset with NO_ERROR
        // completes the exchange cleanly without emitting a failure.
        if !Ro::IS_CLIENT
          && slot.send_state == SendState::Ended
          && slot.recv_state == RecvState::Discard
          && code == H2Error::NoError
        {
          if let Some(slot) = self.streams.get_mut(key) {
            slot.pending_reset = None;
            slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
            slot.recv_state = RecvState::Ended;
            slot.stop_clocks();
          }
          self.uncount_server_slot(key);
          self.try_retire(key);
          return;
        }

        let (kind, end) = match code {
          H2Error::RefusedStream => {
            self.stats.refused = self.stats.refused.saturating_add(1);
            (ErrorKind::Reset, End::Refused)
          }
          H2Error::Http11Required => (ErrorKind::OtherVersion, End::Other),
          _ => (ErrorKind::Reset, End::Other),
        };
        if let Some(slot) = self.streams.get_mut(key) {
          slot.pending_reset = None;
          slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
        }
        let mut count_end = false;
        if Ro::IS_CLIENT
          && !is_refused
          && let Some(slot) = self.streams.get_mut(key)
          && !slot.flag(FLAG_COUNTED_ENDED)
        {
          slot.set_flag(FLAG_COUNTED_ENDED, true);
          count_end = true;
        }
        self.fail_stream_with_on(
          key,
          FailSpec {
            kind,
            end,
            code: Some(code),
            cause: None,
            send_reset: None,
          },
          on,
        );
        if count_end {
          self.on_non_refused_stream_ended();
        }
        self.try_retire(key);
      }
      Event::StreamGoAway(ev) => {
        let Some(key) = resolve_stream(&self.streams, ev.stream_id(), ev.attached()) else {
          return;
        };
        let code = ev.error_code();
        let kind = if code == H2Error::Http11Required {
          ErrorKind::OtherVersion
        } else {
          ErrorKind::Closed
        };
        if let Some(slot) = self.streams.get_mut(key) {
          slot.pending_reset = None;
          slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
        }
        self.fail_stream_with_on(
          key,
          FailSpec {
            kind,
            end: End::Refused,
            code: Some(code),
            cause: None,
            send_reset: None,
          },
          on,
        );
        self.try_retire(key);
      }
      Event::GoAway(ev) => {
        let code = ev.error_code();
        let kind = if code == H2Error::Http11Required {
          ErrorKind::OtherVersion
        } else {
          ErrorKind::Closed
        };
        self
          .refuse_reason
          .get_or_insert_with(|| Fault::new(kind, RetryClass::Unprocessed, Some(code)));
        if matches!(self.stage, Stage::Handshake | Stage::Open) {
          self.stage = Stage::Draining;
          self.idle.stop();
          if Ro::IS_CLIENT {
            self.max_age.stop();
          }
        }
        self.fail_queued_with_on(kind, Some(code), on);
      }
      Event::StreamError(ev) => {
        let Some(key) = resolve_stream(&self.streams, ev.stream_id(), ev.attached()) else {
          if !Ro::IS_CLIENT && ev.error_code() == H2Error::RefusedStream {
            self.stats.refused = self.stats.refused.saturating_add(1);
          }
          return;
        };
        if self
          .streams
          .get(key)
          .is_some_and(|slot| slot.flag(FLAG_INTERNAL_SLOT))
        {
          if let Some(slot) = self.streams.get_mut(key) {
            slot.head.clear();
            slot.pending_reset = None;
            slot.pending_credit = 0;
            slot.set_flag(FLAG_FAILED, true);
            slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
            let unread = slot.unread;
            slot.unread = 0;
            self.stats.unread = self.stats.unread.saturating_sub(unread);
          }
          self.try_retire(key);
          return;
        }
        let kind = if ev.error_code() == H2Error::EnhanceYourCalm {
          ErrorKind::Refused(Limit::Head)
        } else {
          ErrorKind::Protocol
        };
        if let Some(slot) = self.streams.get_mut(key) {
          slot.pending_reset = None;
          slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
        }
        let mut count_end = false;
        if Ro::IS_CLIENT
          && ev.error_code() != H2Error::RefusedStream
          && let Some(slot) = self.streams.get_mut(key)
          && !slot.flag(FLAG_COUNTED_ENDED)
        {
          slot.set_flag(FLAG_COUNTED_ENDED, true);
          count_end = true;
        }
        self.fail_stream_with_on(
          key,
          FailSpec {
            kind,
            end: End::Other,
            code: None,
            cause: None,
            send_reset: None,
          },
          on,
        );
        if count_end {
          self.on_non_refused_stream_ended();
        }
        self.try_retire(key);
      }
      Event::ConnError(ev) => {
        let kind = if ev.error_code() == H2Error::InternalError {
          ErrorKind::Internal
        } else {
          ErrorKind::Protocol
        };
        let _ = self.fail_connection_with_on(now, ev.error_code(), kind, false, on);
      }
      _ => {}
    }
  }

  /// Fails the connection with `ConnError` semantics (`Stage::Closing`, batch + GOAWAY still go
  /// out) and reports every live/queued stream to `on`.
  pub(crate) fn fail_connection_with_on<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    now: Instant,
    code: H2Error,
    kind: ErrorKind,
    queue_goaway: bool,
    on: &mut F,
  ) -> Fault {
    let conn_fault = Fault::new(kind, RetryClass::Unknown, None);
    self
      .refuse_reason
      .get_or_insert_with(|| Fault::new(ErrorKind::Closed, RetryClass::Unprocessed, None));
    self.fatal_fault = Some(conn_fault);
    self.fatal_fault_due = false;
    if self.stage != Stage::Closed {
      self.stage = Stage::Closing;
    }
    self.handshake.stop();
    self.idle.stop();
    self.drain.stop();
    self.max_age.stop();
    self.request_head.stop();
    self.request_head_stream = None;
    self.frame_or_block_completed = false;
    self.conn_window_clock.stop();
    self.ka_state = KeepAliveState::Off;
    self.owes_ping = None;
    self.owes_goaway = queue_goaway.then_some(OwedGoAway::Immediate(code));
    self.head_builder.clear();
    self.head_stream = None;
    self.head_fields = 0;
    self.head_bytes = 0;
    self.head_over_limit = false;
    self.head_saw_authority = false;
    self.head_saw_scheme = false;

    self.drain_pending_failures(on);
    let limit = self.max_slot_index;
    for idx in 0..limit {
      let Some(key) = self.streams.at(idx) else {
        continue;
      };
      self.fail_stream_with_on(
        key,
        FailSpec {
          kind,
          end: End::Other,
          code: None,
          cause: None,
          send_reset: None,
        },
        on,
      );
    }
    self.queue_clear();
    self.ended.drop_front(self.ended.len());
    self.hungry.drop_front(self.hungry.len());

    self.settle(Some(now));
    self.clocks.begin_walk();
    self.update_conn_write_clock(now);
    self.clocks.note(self.conn_write.end());
    conn_fault
  }

  pub(crate) fn receive_end_impl<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    now: Instant,
    failed: bool,
    mut on: F,
  ) {
    self.last_now = now;
    self.silence();
    self
      .refuse_reason
      .get_or_insert_with(|| Fault::new(ErrorKind::Closed, RetryClass::Unprocessed, None));
    self.owes_goaway = None;
    self.owes_ping = None;
    self.stop_all_connection_clocks();

    self.drain_pending_failures(&mut on);
    let kind = if failed {
      ErrorKind::Io
    } else {
      ErrorKind::Closed
    };
    let limit = self.max_slot_index;
    for idx in 0..limit {
      let Some(key) = self.streams.at(idx) else {
        continue;
      };
      self.fail_stream_with_on(
        key,
        FailSpec {
          kind,
          end: End::Silent { transport: true },
          code: None,
          cause: None,
          send_reset: None,
        },
        &mut on,
      );
    }
    self.clear_aux_lists_after_silence();
  }

  pub(crate) fn abort_impl<F: FnMut(Inbound<'_, A>)>(&mut self, mut on: F) {
    self.silence();
    self
      .refuse_reason
      .get_or_insert_with(|| Fault::new(ErrorKind::Closed, RetryClass::Unprocessed, None));
    self.owes_goaway = None;
    self.owes_ping = None;
    self.stop_all_connection_clocks();

    self.drain_pending_failures(&mut on);
    let limit = self.max_slot_index;
    for idx in 0..limit {
      let Some(key) = self.streams.at(idx) else {
        continue;
      };
      self.fail_stream_with_on(
        key,
        FailSpec {
          kind: ErrorKind::Closed,
          end: End::Silent { transport: false },
          code: None,
          cause: None,
          send_reset: None,
        },
        &mut on,
      );
    }
    self.clear_aux_lists_after_silence();
  }

  /// Delivers every queued deferred stream failure (or server `BodyTooLong`) to `on`.
  pub(crate) fn drain_pending_failures<F: FnMut(Inbound<'_, A>)>(&mut self, on: &mut F) {
    while let Some(&key) = self.pending_failures.items().first() {
      self.pending_failures.drop_front(1);
      let mut emit_body_too_long = false;
      let item = if let Some(slot) = self.streams.get_mut(key) {
        slot.set_flag(FLAG_IN_PENDING_FAILURES, false);
        if slot.flag(FLAG_RELEASED) {
          slot.set_flag(FLAG_PENDING_BODY_TOO_LONG, false);
          slot.pending_failure = None;
          let _ = slot.head.take_request();
          None
        } else {
          let pf = slot.pending_failure.take();
          if pf.is_none() && slot.flag(FLAG_PENDING_BODY_TOO_LONG) && !slot.is_terminated() {
            slot.set_flag(FLAG_PENDING_BODY_TOO_LONG, false);
            emit_body_too_long = true;
            None
          } else {
            slot.set_flag(FLAG_PENDING_BODY_TOO_LONG, false);
            pf.map(|pf| StreamFailure::new(key, pf.fault, pf.cause, slot.head.take_request()))
          }
        }
      } else {
        None
      };
      if emit_body_too_long {
        on(Inbound::BodyTooLong(key));
      }
      if let Some(failure) = item {
        on(Inbound::Failed(failure));
      }
      self.try_retire(key);
    }
  }

  /// Delivers any already-queued deferred failures (for example from `shutdown()` or `send()`)
  /// without evaluating timeout clocks.
  #[cfg(feature = "net")]
  pub(crate) fn flush_pending_failures<F: FnMut(Inbound<'_, A>)>(&mut self, mut on: F) {
    self.drain_pending_failures(&mut on);
  }

  /// Fails every currently queued request immediately via `on` (all are `Unprocessed`).
  pub(crate) fn fail_queued_with_on<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    kind: ErrorKind,
    code: Option<Reason>,
    on: &mut F,
  ) {
    while let Some(entry) = self.queue_pop_front() {
      self.fail_stream_with_on_inner(
        entry.key,
        FailSpec {
          kind,
          end: End::Other,
          code,
          cause: None,
          send_reset: None,
        },
        false,
        on,
      );
    }
  }

  /// Fails every currently queued request with `ShutDown` / `Unprocessed` via `on`, recording
  /// `ShutDown` as `refuse_reason` if no earlier refusal reason is already set.
  #[cfg(feature = "net")]
  pub(crate) fn fail_queued_shutdown<F: FnMut(Inbound<'_, A>)>(&mut self, mut on: F) {
    self
      .refuse_reason
      .get_or_insert_with(|| Fault::new(ErrorKind::ShutDown, RetryClass::Unprocessed, None));
    self.fail_queued_with_on(ErrorKind::ShutDown, None, &mut on);
  }

  /// Fails one stream immediately and delivers `Inbound::Failed` to `on` if not released.
  pub(crate) fn fail_stream_with_on<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    key: StreamKey,
    spec: FailSpec,
    on: &mut F,
  ) {
    self.fail_stream_with_on_inner(key, spec, true, on);
  }

  fn fail_stream_with_on_inner<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    key: StreamKey,
    spec: FailSpec,
    remove_from_queue: bool,
    on: &mut F,
  ) {
    let FailSpec {
      kind,
      end,
      code,
      cause,
      send_reset,
    } = spec;
    let class = match self.streams.get(key) {
      Some(slot) if !slot.is_terminated() && !slot.is_complete() => self.class(slot, end),
      _ => return,
    };
    let fault = Fault::new(kind, class, code);
    let id = self.streams.id(key);
    let mut need_owing = false;
    let mut discard_total = 0u64;
    let mut emit = None;
    let mut was_queued = false;

    if let Some(slot) = self.streams.get_mut(key) {
      slot.set_flag(FLAG_FAILED, true);
      slot.set_flag(FLAG_PENDING_100, false);
      slot.set_flag(FLAG_PENDING_BODY_TOO_LONG, false);
      slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
      if !slot.flag(FLAG_INTERNAL_SLOT) {
        self.stats.failed = self.stats.failed.saturating_add(1);
      }
      if !slot.is_encoded {
        was_queued = true;
      }
      slot.stop_clocks();
      self.out.clear(&mut slot.queue);
      slot.trailers = None;
      slot.pending_priority = None;
      slot.send_state = SendState::Failed;
      slot.recv_state = RecvState::Failed;
      if slot.flag(FLAG_COUNTS_WAITING) {
        slot.set_flag(FLAG_COUNTS_WAITING, false);
        self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
      }
      if self.streams_with_octets == 0 {
        self.conn_window_clock.stop();
      }

      let unread = slot.unread;
      let pending_credit = u64::from(slot.pending_credit);
      slot.unread = 0;
      slot.pending_credit = 0;
      self.stats.unread = self.stats.unread.saturating_sub(unread);
      if send_reset.is_some() {
        discard_total = unread.saturating_add(pending_credit);
      }

      if let Some(reason) = send_reset
        && slot.is_encoded
      {
        slot.pending_reset = Some(reason);
        need_owing = true;
      }

      let head = slot.head.take_request();
      slot.head.clear();
      if !slot.flag(FLAG_RELEASED) {
        emit = Some(StreamFailure::new(key, fault, cause, head));
      }
    }

    if was_queued && remove_from_queue {
      self.remove_from_queue(key);
    }
    if discard_total > 0
      && let Some(id) = id
    {
      discard_data_u64(&mut self.core, id, discard_total);
    }
    self.scheduler.close(key.index());
    if need_owing {
      self.push_owing(key);
    }
    if let Some(failure) = emit {
      on(Inbound::Failed(failure));
    }
    self.try_retire(key);
  }
}

/// Resolves an inbound item or event to its live slot using `attached()` with an ID match check,
/// falling back to `Streams::find`.
pub(crate) fn resolve_stream<A: Allocator>(
  streams: &Streams<Slot<A>, A>,
  id: StreamId,
  attached: Option<u32>,
) -> Option<StreamKey> {
  if let Some(index) = attached
    && let Some(key) = streams.at(index)
    && streams.id(key) == Some(id)
  {
    return Some(key);
  }
  streams.find(id)
}

/// Disjoint borrow view of `Engine` fields while `core.handle_bytes` holds `&mut self.core`.
struct RecvCtx<'e, B, A: Allocator> {
  is_client: bool,
  now: Instant,
  base_offset: usize,
  server_scheme: Scheme,
  options: &'e Options,
  streams: &'e mut Streams<Slot<A>, A>,
  scheduler: &'e mut Scheduler<A>,
  out: &'e mut Outbound<B, A>,
  clocks: &'e mut Clocks,
  head_builder: &'e mut HeadBuilder<A>,
  head_stream: &'e mut Option<StreamId>,
  head_fields: &'e mut usize,
  head_bytes: &'e mut usize,
  head_over_limit: &'e mut bool,
  head_saw_authority: &'e mut bool,
  head_saw_scheme: &'e mut bool,
  owing: &'e mut Belt<StreamKey, A>,
  hungry: &'e mut Belt<StreamKey, A>,
  ended: &'e mut Belt<StreamKey, A>,
  round_discards: &'e mut Belt<StreamKey, A>,
  round_looks: &'e mut Belt<StreamKey, A>,
  round_attaches: &'e mut Belt<StreamKey, A>,
  pending_failures: &'e mut Belt<StreamKey, A>,
  early_priorities: &'e mut Belt<(StreamId, Priority), A>,
  max_slot_index: &'e mut u32,
  streams_with_octets: &'e mut usize,
  counted_streams: &'e mut usize,
  carried: &'e mut bool,
  prio_signaled: &'e mut bool,
  stats: &'e mut Stats,
  stray_discards: &'e mut [(StreamId, u32); 8],
  stray_len: &'e mut usize,
  round_ended_count: &'e mut usize,
  round_oom: &'e mut bool,
  frame_or_block_completed: &'e mut bool,
}

impl<B: AsRef<[u8]>, A: Allocator + Clone> RecvCtx<'_, B, A> {
  fn reset_head_state(&mut self) {
    self.head_builder.clear();
    *self.head_stream = None;
    *self.head_fields = 0;
    *self.head_bytes = 0;
    *self.head_over_limit = false;
    *self.head_saw_authority = false;
    *self.head_saw_scheme = false;
  }

  /// Drops all stored early `PRIORITY_UPDATE` entries with ID `<= sid` and returns the one for
  /// `sid` if present.
  fn take_early_priority(&mut self, sid: StreamId) -> Option<Priority> {
    let items = self.early_priorities.items();
    let drop_count = items.partition_point(|&(id, _)| id <= sid);
    if drop_count == 0 {
      return None;
    }
    let found = drop_count
      .checked_sub(1)
      .and_then(|pos| items.get(pos))
      .and_then(|&(id, prio)| (id == sid).then_some(prio));
    self.early_priorities.drop_front(drop_count);
    found
  }

  /// Inserts a server slot, reserves all per-stream structures upfront, binds `sid`, and notes it
  /// for `core.attach` once `handle_bytes` returns. Sets `round_oom` on allocation failure.
  fn insert_server_slot(&mut self, sid: StreamId, slot: Slot<A>) -> Option<StreamKey> {
    let Ok(key) = self.streams.insert(slot) else {
      *self.round_oom = true;
      return None;
    };
    let slot_count = self.streams.len();
    let sched_need = (key.index() as usize).saturating_add(1).max(slot_count);
    let reserved = self
      .scheduler
      .reserve(sched_need)
      .and_then(|()| self.owing.reserve(slot_count))
      .and_then(|()| self.hungry.reserve(slot_count))
      .and_then(|()| self.ended.reserve(slot_count))
      .and_then(|()| self.round_discards.reserve(slot_count))
      .and_then(|()| self.round_looks.reserve(slot_count))
      .and_then(|()| self.round_attaches.reserve(slot_count))
      .and_then(|()| self.pending_failures.reserve(slot_count));
    if reserved.is_err() {
      let _ = self.streams.remove(key);
      *self.round_oom = true;
      return None;
    }
    self.streams.bind(key, sid);
    let _ = self.round_attaches.push(key);
    *self.max_slot_index = (*self.max_slot_index).max(key.index().saturating_add(1));
    *self.counted_streams = self.counted_streams.saturating_add(1);
    Some(key)
  }

  /// Creates an internal server slot that refuses `sid` with `REFUSED_STREAM`.
  fn open_internal_refused(&mut self, sid: StreamId) {
    self.stats.refused = self.stats.refused.saturating_add(1);
    let slot = Slot {
      head: SlotHead::None,
      trailers: None,
      queue: Queue::default(),
      head_end: None,
      length: BodyLength::Exact(0),
      total_deadline: None,
      tunnel_end: None,
      wait_start: None,
      response_head: Clock::new(None),
      body: Clock::new(None),
      write: Clock::new(None),
      max_body: None,
      recv_bytes: 0,
      unread: 0,
      arrived_since_growth: 0,
      recv_window: self.options.stream_window(),
      pending_credit: 0,
      pending_discard: 0,
      interim_count: 0,
      pending_reset: Some(Reason::RefusedStream),
      pending_priority: None,
      req_priority: None,
      pending_failure: None,
      recv_state: RecvState::Failed,
      send_state: SendState::Failed,
      is_encoded: true,
      is_answered: false,
      urgency: Priority::DEFAULT.urgency(),
      flags: FLAG_INTERNAL_SLOT | FLAG_RELEASED | FLAG_FAILED | FLAG_COUNTED_CONCURRENCY,
    };
    if let Some(key) = self.insert_server_slot(sid, slot) {
      self.push_owing(key);
    }
  }

  /// Creates an internal server slot that answers `sid` with `status` (`431`, `501`, or `400`),
  /// `content-length: 0`, `END_STREAM`, and (when `!end_stream`) `RST_STREAM(NO_ERROR)` behind it.
  fn open_internal_auto(&mut self, sid: StreamId, status: StatusCode, end_stream: bool) {
    let slot = Slot {
      head: SlotHead::Auto(status),
      trailers: None,
      queue: Queue::default(),
      head_end: None,
      length: BodyLength::Exact(0),
      total_deadline: None,
      tunnel_end: None,
      wait_start: None,
      response_head: Clock::new(None),
      body: Clock::new(None),
      write: Clock::new(None),
      max_body: None,
      recv_bytes: 0,
      unread: 0,
      arrived_since_growth: 0,
      recv_window: self.options.stream_window(),
      pending_credit: 0,
      pending_discard: 0,
      interim_count: 0,
      pending_reset: (!end_stream).then_some(Reason::NoError),
      pending_priority: None,
      req_priority: None,
      pending_failure: None,
      recv_state: if end_stream {
        RecvState::Ended
      } else {
        RecvState::Discard
      },
      send_state: SendState::Head,
      is_encoded: true,
      is_answered: false,
      urgency: Priority::DEFAULT.urgency(),
      flags: FLAG_INTERNAL_SLOT | FLAG_RELEASED | FLAG_END_ANNOUNCED | FLAG_COUNTED_CONCURRENCY,
    };
    if let Some(key) = self.insert_server_slot(sid, slot) {
      self.push_owing(key);
    }
  }

  fn queue_discard(&mut self, key: StreamKey, amount: u32) {
    if amount == 0 {
      return;
    }
    if let Some(slot) = self.streams.get_mut(key) {
      slot.pending_discard = slot.pending_discard.saturating_add(amount);
      if !slot.flag(FLAG_IN_ROUND_DISCARDS) {
        slot.set_flag(FLAG_IN_ROUND_DISCARDS, true);
        let _ = self.round_discards.push(key);
      }
    }
  }

  fn push_owing(&mut self, key: StreamKey) {
    if let Some(slot) = self.streams.get_mut(key)
      && !slot.flag(FLAG_IN_OWING)
    {
      slot.set_flag(FLAG_IN_OWING, true);
      let _ = self.owing.push(key);
    }
  }

  fn mark_needs_look(&mut self, key: StreamKey) {
    if let Some(slot) = self.streams.get_mut(key)
      && !slot.flag(FLAG_NEEDS_LOOK)
    {
      slot.set_flag(FLAG_NEEDS_LOOK, true);
      let _ = self.round_looks.push(key);
    }
  }

  fn fail_in_recv<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    key: StreamKey,
    kind: ErrorKind,
    reset_reason: Reason,
    on: &mut F,
  ) {
    let mut emit = None;
    let mut need_owing = false;
    let mut discard_amount = 0u32;

    if let Some(slot) = self.streams.get_mut(key) {
      if slot.is_terminated() || slot.is_complete() {
        return;
      }
      slot.set_flag(FLAG_FAILED, true);
      slot.set_flag(FLAG_PENDING_100, false);
      slot.set_flag(FLAG_PENDING_BODY_TOO_LONG, false);
      slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
      if !slot.flag(FLAG_INTERNAL_SLOT) {
        self.stats.failed = self.stats.failed.saturating_add(1);
      }
      slot.stop_clocks();
      self.out.clear(&mut slot.queue);
      slot.trailers = None;
      slot.pending_priority = None;
      slot.send_state = SendState::Failed;
      slot.recv_state = RecvState::Failed;
      if slot.flag(FLAG_COUNTS_WAITING) {
        slot.set_flag(FLAG_COUNTS_WAITING, false);
        *self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
      }

      let unread = slot.unread;
      let pending_credit = u64::from(slot.pending_credit);
      slot.unread = 0;
      slot.pending_credit = 0;
      self.stats.unread = self.stats.unread.saturating_sub(unread);
      discard_amount = u32::try_from(unread.saturating_add(pending_credit)).unwrap_or(u32::MAX);

      if slot.is_encoded {
        slot.pending_reset = Some(reset_reason);
        need_owing = true;
      }

      let class = if !self.is_client || slot.is_encoded {
        RetryClass::Unknown
      } else {
        RetryClass::Unprocessed
      };
      let fault = Fault::new(kind, class, None);
      let head = slot.head.take_request();
      slot.head.clear();
      if !slot.flag(FLAG_RELEASED) {
        emit = Some(StreamFailure::new(key, fault, None, head));
      }
    }

    self.queue_discard(key, discard_amount);
    self.mark_needs_look(key);
    if need_owing {
      self.push_owing(key);
    }
    if let Some(failure) = emit {
      on(Inbound::Failed(failure));
    }
  }

  fn on_recv_half_ended(&mut self, key: StreamKey) {
    let mut owe_cancel = false;
    let mut move_credit = 0u32;

    if let Some(slot) = self.streams.get_mut(key) {
      slot.recv_state = RecvState::Ended;
      slot.body.stop();
      slot.tunnel_end = None;
      if slot.pending_credit > 0 {
        move_credit = slot.pending_credit;
        slot.pending_credit = 0;
      }
      if slot.flag(FLAG_END_WITH_NO_ERROR) {
        slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
        slot.pending_reset = None;
      }
      if slot.flag(FLAG_CANCEL_ON_RECV_END) {
        slot.set_flag(FLAG_CANCEL_ON_RECV_END, false);
        slot.pending_reset = Some(Reason::Cancel);
        owe_cancel = true;
      } else if !slot.is_terminated()
        && !slot.flag(FLAG_INTERNAL_SLOT)
        && slot.send_state == SendState::Ended
      {
        slot.stop_clocks();
        *self.carried = true;
        if !self.is_client && slot.flag(FLAG_COUNTED_CONCURRENCY) {
          slot.set_flag(FLAG_COUNTED_CONCURRENCY, false);
          *self.counted_streams = self.counted_streams.saturating_sub(1);
        }
        if !slot.flag(FLAG_COUNTED_ENDED) {
          slot.set_flag(FLAG_COUNTED_ENDED, true);
          *self.round_ended_count = self.round_ended_count.saturating_add(1);
        }
      }
    }
    if move_credit > 0 {
      self.queue_discard(key, move_credit);
    }
    if owe_cancel {
      self.push_owing(key);
    }
    self.mark_needs_look(key);
  }

  fn on_item<F: FnMut(Inbound<'_, A>)>(&mut self, item: InboundItem<'_>, on: &mut F) {
    if *self.round_oom {
      return;
    }
    match item {
      InboundItem::HeaderField(hf) => {
        if *self.head_stream != Some(hf.stream_id()) {
          self.reset_head_state();
          *self.head_stream = Some(hf.stream_id());
        }
        let existing = resolve_stream(self.streams, hf.stream_id(), hf.attached());
        let is_new_server_req = !self.is_client && existing.is_none();

        if let Some(key) = existing {
          let skip = match self.streams.get_mut(key) {
            Some(slot) => {
              if slot.is_terminated()
                || slot.flag(FLAG_INTERNAL_SLOT)
                || slot.pending_reset.is_some()
                || slot.recv_state == RecvState::Discard
              {
                true
              } else {
                if self.is_client
                  && matches!(slot.recv_state, RecvState::Head | RecvState::HeadDiscard)
                {
                  slot.is_answered = true;
                }
                false
              }
            }
            None => true,
          };
          if skip {
            return;
          }
        } else if self.is_client {
          return;
        }

        if *self.head_over_limit {
          return;
        }
        let field = hf.field();
        *self.head_fields = self.head_fields.saturating_add(1);
        let line_bytes = field.name().len().saturating_add(field.value().len());
        *self.head_bytes = self.head_bytes.saturating_add(line_bytes);
        let limits = self.options.limits();
        if *self.head_fields > limits.max_fields() || *self.head_bytes > limits.max_head_bytes() {
          *self.head_over_limit = true;
          return;
        }
        feed_header_field(
          self.head_builder,
          field,
          is_new_server_req,
          self.head_saw_authority,
          self.head_saw_scheme,
        );
      }
      InboundItem::HeadersTooLarge(htl) => {
        *self.frame_or_block_completed = true;
        self.reset_head_state();
        if self.is_client {
          return;
        }
        let sid = htl.stream_id();
        let _ = self.take_early_priority(sid);
        if *self.counted_streams >= (self.options.max_concurrent_streams() as usize) {
          self.open_internal_refused(sid);
        } else {
          self.open_internal_auto(
            sid,
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            htl.end_stream(),
          );
        }
      }
      InboundItem::HeadersComplete(hc) => {
        *self.frame_or_block_completed = true;
        let over_limit = *self.head_over_limit;
        if !self.is_client && !hc.is_trailers() {
          let sid = hc.stream_id();
          let early_prio = self.take_early_priority(sid);

          // 1. Concurrency admission check before building or delivering the request.
          if *self.counted_streams >= (self.options.max_concurrent_streams() as usize) {
            self.reset_head_state();
            self.open_internal_refused(sid);
            return;
          }

          // 2. Engine head field / byte limits -> 431.
          if over_limit {
            self.reset_head_state();
            self.open_internal_auto(
              sid,
              StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
              hc.end_stream(),
            );
            return;
          }

          // 3. Plain CONNECT carries no `:scheme`; supply the connection's scheme.
          if !*self.head_saw_scheme && hc.meta().is_connect() {
            let scheme_bytes: &[u8] = match self.server_scheme {
              Scheme::Http => b"http",
              Scheme::Https => b"https",
              _ => b"https",
            };
            self.head_builder.scheme(scheme_bytes);
          }

          // 4. Validate built request head; refuse on OOM, 501 on long method, 400 otherwise.
          let (expects_continue, prio, saw_prio_signal) = match self.head_builder.request() {
            Ok(req_head) => {
              let expects_continue = if hc.end_stream() {
                false
              } else {
                let mut exp = Expectations::new();
                for val in req_head.fields().get_all("expect") {
                  exp.push(val);
                }
                exp.expects_continue()
              };

              let mut prio = Priority::DEFAULT;
              let mut saw_signal = early_prio.is_some();
              for val in req_head.fields().get_all("priority") {
                if let Ok(ov) = PriorityOverride::parse(val) {
                  prio = ov.apply_to(prio);
                  saw_signal = true;
                }
              }
              if let Some(frame_prio) = early_prio {
                prio = frame_prio;
              }
              (expects_continue, prio, saw_signal)
            }
            Err(err) => {
              let kind = err.kind();
              self.reset_head_state();
              match kind {
                InvalidRequestKind::NoMemory => self.open_internal_refused(sid),
                InvalidRequestKind::Method => {
                  self.open_internal_auto(sid, StatusCode::NOT_IMPLEMENTED, hc.end_stream())
                }
                _ => self.open_internal_auto(sid, StatusCode::BAD_REQUEST, hc.end_stream()),
              }
              return;
            }
          };

          if saw_prio_signal
            && self.options.scheduling() == Scheduling::Auto
            && !*self.prio_signaled
          {
            *self.prio_signaled = true;
            self.scheduler.signal();
          }

          let mut flags = FLAG_COUNTED_CONCURRENCY;
          if prio.incremental() {
            flags |= FLAG_SHARES;
          }
          if hc.meta().method_head() {
            flags |= FLAG_REQ_METHOD_HEAD;
          }
          if hc.meta().is_any_connect() {
            flags |= FLAG_REQ_ANY_CONNECT;
          }

          let timeouts = self.options.timeouts();
          let mut body_clock = Clock::new(timeouts.body());
          let start_body_end = if hc.end_stream() {
            None
          } else {
            body_clock.start(self.now);
            body_clock.end()
          };

          let slot = Slot {
            head: SlotHead::None,
            trailers: None,
            queue: Queue::default(),
            head_end: None,
            length: BodyLength::Unknown,
            total_deadline: None,
            tunnel_end: None,
            wait_start: None,
            response_head: Clock::new(None),
            body: body_clock,
            write: Clock::new(timeouts.write()),
            max_body: self.options.limits().max_body_bytes(),
            recv_bytes: 0,
            unread: 0,
            arrived_since_growth: 0,
            recv_window: self.options.stream_window(),
            pending_credit: 0,
            pending_discard: 0,
            interim_count: 0,
            pending_reset: None,
            pending_priority: None,
            req_priority: None,
            pending_failure: None,
            recv_state: if hc.end_stream() {
              RecvState::Ended
            } else {
              RecvState::Body
            },
            send_state: SendState::Head,
            is_encoded: true,
            is_answered: false,
            urgency: prio.urgency(),
            flags,
          };

          let Some(key) = self.insert_server_slot(sid, slot) else {
            self.reset_head_state();
            return;
          };
          let _ = self
            .scheduler
            .open(key.index(), sid, prio.urgency(), prio.incremental());
          self.stats.opened = self.stats.opened.saturating_add(1);
          self.clocks.note(start_body_end);

          on(Inbound::Request(InboundRequest::new(
            key,
            hc.end_stream(),
            expects_continue,
            self.head_builder,
          )));
          self.reset_head_state();
          return;
        }

        let key = resolve_stream(self.streams, hc.stream_id(), hc.attached());
        let Some(key) = key else {
          self.reset_head_state();
          return;
        };
        let is_dead_or_discard = match self.streams.get(key) {
          Some(slot) => {
            slot.is_terminated()
              || slot.flag(FLAG_INTERNAL_SLOT)
              || slot.pending_reset.is_some()
              || slot.recv_state == RecvState::Discard
          }
          None => true,
        };
        if is_dead_or_discard {
          if hc.meta().is_interim() {
            self.stats.interim_dropped = self.stats.interim_dropped.saturating_add(1);
          } else if hc.is_trailers() || hc.end_stream() {
            let was_discard = self.streams.get(key).is_some_and(|slot| {
              !slot.is_terminated()
                && !slot.flag(FLAG_INTERNAL_SLOT)
                && slot.recv_state == RecvState::Discard
            });
            if was_discard {
              self.on_recv_half_ended(key);
            } else {
              self.mark_needs_look(key);
            }
          }
          self.reset_head_state();
          return;
        }

        if let Some(slot) = self.streams.get_mut(key) {
          slot.is_answered = true;
        }

        if over_limit {
          self.reset_head_state();
          let reset = if self.is_client {
            Reason::Cancel
          } else {
            Reason::EnhanceYourCalm
          };
          self.fail_in_recv(key, ErrorKind::Refused(Limit::Head), reset, on);
          return;
        }

        if hc.is_trailers() {
          if self.head_builder.fields().is_err() {
            self.reset_head_state();
            let reset = if self.is_client {
              Reason::Cancel
            } else {
              Reason::InternalError
            };
            self.fail_in_recv(key, ErrorKind::Refused(Limit::Head), reset, on);
            return;
          }
          on(Inbound::Trailers(InboundTrailers::new(
            key,
            self.head_builder,
          )));
          self.reset_head_state();
          self.on_recv_half_ended(key);
          return;
        }

        if hc.meta().is_interim() {
          let max_interim = self.options.limits().max_interim();
          let over_interim = if let Some(slot) = self.streams.get_mut(key) {
            slot.interim_count = slot.interim_count.saturating_add(1);
            slot.interim_count > max_interim
          } else {
            false
          };
          if over_interim {
            self.reset_head_state();
            self.fail_in_recv(key, ErrorKind::Protocol, Reason::Cancel, on);
            return;
          }
          if self.head_builder.response().is_err() {
            self.reset_head_state();
            self.fail_in_recv(key, ErrorKind::Refused(Limit::Head), Reason::Cancel, on);
            return;
          }
          if hc.meta().status_code() == Some(100) {
            let released_hold = if let Some(slot) = self.streams.get_mut(key)
              && slot.flag(FLAG_HELD_FOR_CONTINUE)
            {
              slot.set_flag(FLAG_HELD_FOR_CONTINUE, false);
              slot.wait_start = None;
              true
            } else {
              false
            };
            if released_hold {
              self.mark_needs_look(key);
            }
            self.reset_head_state();
            return;
          }
          on(Inbound::Interim(InboundResponse::new(
            key,
            false,
            self.head_builder,
          )));
          self.reset_head_state();
          return;
        }

        // Final response head (client only: 2xx..=5xx).
        if self.head_builder.response().is_err() {
          self.reset_head_state();
          self.fail_in_recv(key, ErrorKind::Refused(Limit::Head), Reason::Cancel, on);
          return;
        }

        let mut req_head_method = false;
        let mut req_any_connect = false;
        let mut max_body = None;
        let mut start_body_end = None;
        let mut released_hold_for_final = false;
        let mut slot_released = false;
        let mut discard_body = false;
        let mut tunnel_urgency = None;
        let is_success = hc
          .meta()
          .status_code()
          .is_some_and(|code| (200..300).contains(&code));

        if let Some(slot) = self.streams.get_mut(key) {
          slot_released = slot.flag(FLAG_RELEASED);
          discard_body = slot.recv_state == RecvState::HeadDiscard;
          slot.response_head.stop();
          slot.head.clear();
          req_head_method = slot.flag(FLAG_REQ_METHOD_HEAD);
          req_any_connect = slot.flag(FLAG_REQ_ANY_CONNECT);
          if req_any_connect && is_success {
            slot.set_flag(FLAG_IS_TUNNEL, true);
            slot.set_flag(FLAG_ALWAYS_SHARES, true);
            slot.set_flag(FLAG_SHARES, true);
            slot.total_deadline = None;
            slot.max_body = None;
            tunnel_urgency = Some(slot.urgency);
          }
          max_body = slot.max_body;

          if slot.flag(FLAG_HELD_FOR_CONTINUE) {
            slot.set_flag(FLAG_HELD_FOR_CONTINUE, false);
            slot.wait_start = None;
            self.out.clear(&mut slot.queue);
            slot.trailers = None;
            slot.send_state = SendState::Ended;
            slot.set_flag(FLAG_CANCEL_ON_RECV_END, true);
            if slot.flag(FLAG_COUNTS_WAITING) {
              slot.set_flag(FLAG_COUNTS_WAITING, false);
              *self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
            }
            released_hold_for_final = true;
          }

          if hc.end_stream() {
            slot.recv_state = RecvState::Ended;
          } else if discard_body {
            slot.recv_state = RecvState::Discard;
          } else {
            slot.recv_state = RecvState::Body;
            slot.body.start(self.now);
            start_body_end = slot.body.end();
          }
        }
        if let Some(urgency) = tunnel_urgency {
          self.scheduler.priority(key.index(), urgency, true);
        }
        if released_hold_for_final {
          self.mark_needs_look(key);
        }
        self.clocks.note(start_body_end);

        // Emit `Response` before checking announced `Content-Length` against `max_body`.
        on(Inbound::Response(InboundResponse::new(
          key,
          hc.end_stream(),
          self.head_builder,
        )));
        self.reset_head_state();

        if !discard_body
          && let Some(limit) = max_body
          && let Some(cl) = hc.meta().content_length()
          && !hc
            .meta()
            .ignores_content_length(req_head_method, req_any_connect)
          && cl > limit
        {
          self.fail_in_recv(key, ErrorKind::Refused(Limit::Body), Reason::Cancel, on);
          return;
        }

        if released_hold_for_final && !slot_released {
          on(Inbound::Stopped(key));
        }

        if hc.end_stream() {
          self.on_recv_half_ended(key);
        }
      }
      InboundItem::HeadersRejected(ev) => {
        *self.frame_or_block_completed = true;
        self.reset_head_state();
        if let Some(key) = resolve_stream(self.streams, ev.stream_id(), ev.attached())
          && let Some(slot) = self.streams.get_mut(key)
        {
          slot.is_answered = true;
        }
      }
      InboundItem::Data(data) => {
        if data.end_stream() {
          *self.frame_or_block_completed = true;
        }
        let payload = data.payload();
        let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let Some(key) = resolve_stream(self.streams, data.stream_id(), data.attached()) else {
          if len_u32 > 0
            && let Some(slot) = self.stray_discards.get_mut(*self.stray_len)
          {
            *slot = (data.stream_id(), len_u32);
            *self.stray_len = self.stray_len.saturating_add(1);
          }
          return;
        };

        let drop_and_discard = match self.streams.get(key) {
          Some(slot) => {
            slot.is_terminated()
              || slot.flag(FLAG_INTERNAL_SLOT)
              || slot.flag(FLAG_RELEASED)
              || slot.pending_reset.is_some()
              || slot.recv_state == RecvState::Discard
          }
          None => true,
        };
        if drop_and_discard {
          self.queue_discard(key, len_u32);
          if data.end_stream() {
            let was_discard = self.streams.get(key).is_some_and(|slot| {
              !slot.is_terminated()
                && !slot.flag(FLAG_INTERNAL_SLOT)
                && slot.recv_state == RecvState::Discard
            });
            if was_discard {
              self.on_recv_half_ended(key);
            } else {
              self.mark_needs_look(key);
            }
          }
          return;
        }

        // Check `max_body` before delivering this piece.
        let over_body = self.streams.get(key).is_some_and(|slot| {
          slot
            .max_body
            .is_some_and(|limit| slot.recv_bytes.saturating_add(payload.len() as u64) > limit)
        });
        if over_body {
          self.queue_discard(key, len_u32);
          if self.is_client {
            self.fail_in_recv(key, ErrorKind::Refused(Limit::Body), Reason::Cancel, on);
          } else {
            let mut extra_discard = 0u32;
            let mut emit_too_long = false;
            let mut owe_no_error = false;
            if let Some(slot) = self.streams.get_mut(key) {
              slot.recv_state = RecvState::Discard;
              slot.body.stop();
              let unread = slot.unread;
              let pending = u64::from(slot.pending_credit);
              slot.unread = 0;
              slot.pending_credit = 0;
              self.stats.unread = self.stats.unread.saturating_sub(unread);
              extra_discard = u32::try_from(unread.saturating_add(pending)).unwrap_or(u32::MAX);
              if !slot.flag(FLAG_BODY_TOO_LONG) {
                slot.set_flag(FLAG_BODY_TOO_LONG, true);
                emit_too_long = true;
              }
              if !data.end_stream()
                && slot.send_state == SendState::Ended
                && !slot.is_terminated()
                && slot.pending_reset.is_none()
              {
                slot.pending_reset = Some(Reason::NoError);
                slot.set_flag(FLAG_END_WITH_NO_ERROR, true);
                owe_no_error = true;
              }
            }
            self.queue_discard(key, extra_discard);
            if owe_no_error {
              self.push_owing(key);
            }
            if emit_too_long {
              on(Inbound::BodyTooLong(key));
            }
            if data.end_stream() {
              self.on_recv_half_ended(key);
            }
          }
          return;
        }

        let mut next_body_end = None;
        if let Some(slot) = self.streams.get_mut(key) {
          let len_u64 = payload.len() as u64;
          slot.recv_bytes = slot.recv_bytes.saturating_add(len_u64);
          slot.arrived_since_growth = slot.arrived_since_growth.saturating_add(len_u64);
          slot.unread = slot.unread.saturating_add(len_u64);
          self.stats.unread = self.stats.unread.saturating_add(len_u64);
          if data.end_stream() {
            slot.body.stop();
          } else {
            slot.body.start(self.now);
            next_body_end = slot.body.end();
          }
        }
        self.clocks.note(next_body_end);

        let offset = self.base_offset.saturating_add(data.place().start);
        on(Inbound::Data(InboundData::new(
          key,
          payload,
          offset,
          data.end_stream(),
        )));

        if data.end_stream() {
          self.on_recv_half_ended(key);
        }
      }
      InboundItem::GoAway(_) => {
        *self.frame_or_block_completed = true;
      }
      // Future variants need no callback action here.
      _ => {}
    }
  }
}
