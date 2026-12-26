//! Inbound processing (`receive`, `receive_end`, `abort`), `silence`, and retry classification
//! (`class`).

use crate::{
  Options, Reason,
  engine::{
    Engine, KeepAliveState,
    clocks::Clocks,
    flow::discard_data_u64,
    head::feed_header_field,
    key::StreamKey,
    memory::Belt,
    out::Outbound,
    slot::{
      End, FLAG_CANCEL_ON_RECV_END, FLAG_COUNTED_ENDED, FLAG_COUNTS_WAITING, FLAG_FAILED,
      FLAG_HELD_FOR_CONTINUE, FLAG_IN_OWING, FLAG_IN_ROUND_DISCARDS, FLAG_NEEDS_LOOK,
      FLAG_RELEASED, FLAG_REQ_ANY_CONNECT, FLAG_REQ_METHOD_HEAD, FLAG_USER_RESET, FailSpec,
      RecvState, SendState, Slot,
    },
    streams::Streams,
    types::{
      Fault, Inbound, InboundData, InboundResponse, InboundTrailers, Stage, Stats, StreamFailure,
    },
  },
};
use fulmar_proto::{ErrorKind, HeadBuilder, Limit, RetryClass};
use h2_proto::{Event, H2Error, InboundItem, Role, StreamId};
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
      let mut round_needs_look = false;

      // Step 1: feed `chunk` into `core.handle_bytes` while disjointly borrowing the rest of
      // `Engine`.
      let handle_res = {
        let mut ctx = RecvCtx {
          now,
          base_offset: pos,
          options: &self.options,
          streams: &mut self.streams,
          out: &mut self.out,
          clocks: &mut self.clocks,
          head_builder: &mut self.head_builder,
          head_stream: &mut self.head_stream,
          head_fields: &mut self.head_fields,
          head_bytes: &mut self.head_bytes,
          head_over_limit: &mut self.head_over_limit,
          owing: &mut self.owing,
          round_discards: &mut self.round_discards,
          streams_with_octets: &mut self.streams_with_octets,
          carried: &mut self.carried,
          stats: &mut self.stats,
          stray_discards: &mut stray_discards,
          stray_len: &mut stray_len,
          round_ended_count: &mut round_ended_count,
          round_needs_look: &mut round_needs_look,
        };
        self
          .core
          .handle_bytes(chunk, |item| ctx.on_item(item, &mut on))
      };

      // Step 2: immediately discard octets for bodies nobody reads.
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

      for _ in 0..round_ended_count {
        self.on_non_refused_stream_ended();
      }
      if round_needs_look {
        let limit = self.max_slot_index;
        for idx in 0..limit {
          let Some(key) = self.streams.at(idx) else {
            continue;
          };
          let (needs_look, needs_ended, closed_in_sched) = match self.streams.get_mut(key) {
            Some(slot) if slot.flag(FLAG_NEEDS_LOOK) => {
              slot.set_flag(FLAG_NEEDS_LOOK, false);
              let ended = !slot.is_dead()
                && !slot.flag(FLAG_HELD_FOR_CONTINUE)
                && slot.send_state == SendState::Flush
                && slot.queue.is_empty();
              let close_sched = slot.is_dead() || slot.send_state == SendState::Ended;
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
      }

      // Step 3: drain all events queued by the core.
      let mut events_taken: usize = 0;
      while let Some(event) = self.core.poll_event() {
        events_taken = events_taken.saturating_add(1);
        self.handle_event(now, event, &mut peer_settings_changed, &mut on);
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
      let limit = self.max_slot_index;
      for idx in 0..limit {
        let Some(key) = self.streams.at(idx) else {
          continue;
        };
        let has_octets = self
          .streams
          .get(key)
          .is_some_and(|slot| !slot.is_dead() && slot.is_encoded && !slot.queue.is_empty());
        if has_octets {
          self.look_at_stream(now, key);
        }
      }
    }

    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_conn_window_clock(now);
    self.update_idle_clock(now);
    self.clocks.note(self.keepalive_deadline());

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
    on: &mut F,
  ) {
    match event {
      Event::PeerSettings(_) => {
        if self.stage == Stage::Handshake {
          self.stage = Stage::Open;
        }
        if self.settings_acked {
          self.handshake.stop();
        }
        *peer_settings_changed = true;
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
        if slot.flag(FLAG_FAILED | FLAG_USER_RESET) {
          let mut count_end = false;
          if let Some(slot) = self.streams.get_mut(key) {
            slot.pending_reset = None;
            slot.pending_credit = 0;
            let unread = slot.unread;
            slot.unread = 0;
            self.stats.unread = self.stats.unread.saturating_sub(unread);
            if !is_refused && !slot.flag(FLAG_COUNTED_ENDED) {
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

        // Peer answered in full and sent RST_STREAM(NO_ERROR): `Stopped`, not a failure.
        if slot.recv_state == RecvState::Ended && code == H2Error::NoError {
          let released = slot.flag(FLAG_RELEASED);
          let mut count_end = false;
          if let Some(slot) = self.streams.get_mut(key) {
            self.out.clear(&mut slot.queue);
            slot.trailers = None;
            slot.pending_priority = None;
            slot.send_state = SendState::Ended;
            slot.stop_clocks();
            if slot.flag(FLAG_COUNTS_WAITING) {
              slot.set_flag(FLAG_COUNTS_WAITING, false);
              self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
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

        let (kind, end) = match code {
          H2Error::RefusedStream => {
            self.stats.refused = self.stats.refused.saturating_add(1);
            (ErrorKind::Reset, End::Refused)
          }
          H2Error::Http11Required => (ErrorKind::OtherVersion, End::Other),
          _ => (ErrorKind::Reset, End::Other),
        };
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
        if !is_refused {
          let mut count_end = false;
          if let Some(slot) = self.streams.get_mut(key)
            && !slot.flag(FLAG_COUNTED_ENDED)
          {
            slot.set_flag(FLAG_COUNTED_ENDED, true);
            count_end = true;
          }
          if count_end {
            self.on_non_refused_stream_ended();
          }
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
        }
        self.fail_queued_with_on(kind, Some(code), on);
      }
      Event::StreamError(ev) => {
        let Some(key) = resolve_stream(&self.streams, ev.stream_id(), ev.attached()) else {
          return;
        };
        let kind = if ev.error_code() == H2Error::EnhanceYourCalm {
          ErrorKind::Refused(Limit::Head)
        } else {
          ErrorKind::Protocol
        };
        if let Some(slot) = self.streams.get_mut(key) {
          slot.pending_reset = None;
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
        let mut count_end = false;
        if let Some(slot) = self.streams.get_mut(key)
          && !slot.flag(FLAG_COUNTED_ENDED)
        {
          slot.set_flag(FLAG_COUNTED_ENDED, true);
          count_end = true;
        }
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
    self.conn_window_clock.stop();
    self.owes_ping = None;
    self.owes_goaway = queue_goaway.then_some(code);
    self.head_builder.clear();
    self.head_stream = None;
    self.head_fields = 0;
    self.head_bytes = 0;
    self.head_over_limit = false;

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
    self.queue.drop_front(self.queue.len());
    self.ended.drop_front(self.ended.len());
    self.hungry.drop_front(self.hungry.len());

    self.settle(Some(now));
    self.update_conn_write_clock(now);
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

  /// Delivers every queued deferred stream failure to `on`.
  pub(crate) fn drain_pending_failures<F: FnMut(Inbound<'_, A>)>(&mut self, on: &mut F) {
    while let Some(&key) = self.pending_failures.items().first() {
      self.pending_failures.drop_front(1);
      let item = if let Some(slot) = self.streams.get_mut(key) {
        slot.set_flag(crate::engine::slot::FLAG_IN_PENDING_FAILURES, false);
        if slot.flag(FLAG_RELEASED) {
          slot.pending_failure = None;
          slot.head = None;
          None
        } else {
          slot
            .pending_failure
            .take()
            .map(|pf| StreamFailure::new(key, pf.fault, pf.cause, slot.head.take()))
        }
      } else {
        None
      };
      if let Some(failure) = item {
        on(Inbound::Failed(failure));
      }
      self.try_retire(key);
    }
  }

  /// Fails every currently queued request immediately via `on` (all are `Unprocessed`).
  pub(crate) fn fail_queued_with_on<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    kind: ErrorKind,
    code: Option<Reason>,
    on: &mut F,
  ) {
    while let Some(entry) = self.queue.items().first().copied() {
      self.queue.drop_front(1);
      self.fail_stream_with_on(
        entry.key,
        FailSpec {
          kind,
          end: End::Other,
          code,
          cause: None,
          send_reset: None,
        },
        on,
      );
    }
  }

  /// Fails every unencoded queued request with `ShutDown` / `Unprocessed` and its intact head.
  #[cfg(feature = "net")]
  pub(crate) fn fail_queued_shutdown<F: FnMut(Inbound<'_, A>)>(&mut self, mut on: F) {
    self.fail_queued_with_on(ErrorKind::ShutDown, None, &mut on);
  }

  /// Fails one stream immediately and delivers `Inbound::Failed` to `on` if not released.
  pub(crate) fn fail_stream_with_on<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    key: StreamKey,
    spec: FailSpec,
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
      Some(slot) if !slot.flag(FLAG_FAILED | FLAG_USER_RESET) && !slot.is_complete() => {
        self.class(slot, end)
      }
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
      self.stats.failed = self.stats.failed.saturating_add(1);
      if slot.is_encoded {
        self.carried = true;
      } else {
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

      let head = slot.head.take();
      if !slot.flag(FLAG_RELEASED) {
        emit = Some(StreamFailure::new(key, fault, cause, head));
      }
    }

    if was_queued {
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
  now: Instant,
  base_offset: usize,
  options: &'e Options,
  streams: &'e mut Streams<Slot<A>, A>,
  out: &'e mut Outbound<B, A>,
  clocks: &'e mut Clocks,
  head_builder: &'e mut HeadBuilder<A>,
  head_stream: &'e mut Option<StreamId>,
  head_fields: &'e mut usize,
  head_bytes: &'e mut usize,
  head_over_limit: &'e mut bool,
  owing: &'e mut Belt<StreamKey, A>,
  round_discards: &'e mut Belt<StreamKey, A>,
  streams_with_octets: &'e mut usize,
  carried: &'e mut bool,
  stats: &'e mut Stats,
  stray_discards: &'e mut [(StreamId, u32); 8],
  stray_len: &'e mut usize,
  round_ended_count: &'e mut usize,
  round_needs_look: &'e mut bool,
}

impl<B: AsRef<[u8]>, A: Allocator + Clone> RecvCtx<'_, B, A> {
  fn reset_head_state(&mut self) {
    self.head_builder.clear();
    *self.head_stream = None;
    *self.head_fields = 0;
    *self.head_bytes = 0;
    *self.head_over_limit = false;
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
    if let Some(slot) = self.streams.get_mut(key) {
      slot.set_flag(FLAG_NEEDS_LOOK, true);
      *self.round_needs_look = true;
    }
  }

  fn fail_in_recv<F: FnMut(Inbound<'_, A>)>(
    &mut self,
    key: StreamKey,
    kind: ErrorKind,
    on: &mut F,
  ) {
    let mut emit = None;
    let mut need_owing = false;
    let mut discard_amount = 0u32;

    if let Some(slot) = self.streams.get_mut(key) {
      if slot.flag(FLAG_FAILED | FLAG_USER_RESET) || slot.is_complete() {
        return;
      }
      slot.set_flag(FLAG_FAILED, true);
      self.stats.failed = self.stats.failed.saturating_add(1);
      if slot.is_encoded {
        *self.carried = true;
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
        slot.pending_reset = Some(Reason::Cancel);
        need_owing = true;
      }

      // Stream is encoded and failure is `End::Other`, so retry class is `Unknown`.
      let class = if slot.is_encoded {
        RetryClass::Unknown
      } else {
        RetryClass::Unprocessed
      };
      let fault = Fault::new(kind, class, None);
      let head = slot.head.take();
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
      if slot.pending_credit > 0 {
        move_credit = slot.pending_credit;
        slot.pending_credit = 0;
      }
      if slot.flag(FLAG_CANCEL_ON_RECV_END) {
        slot.set_flag(FLAG_CANCEL_ON_RECV_END, false);
        slot.pending_reset = Some(Reason::Cancel);
        owe_cancel = true;
      } else if slot.send_state == SendState::Ended {
        slot.stop_clocks();
        *self.carried = true;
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
    match item {
      InboundItem::HeaderField(hf) => {
        if *self.head_stream != Some(hf.stream_id()) {
          self.reset_head_state();
          *self.head_stream = Some(hf.stream_id());
        }
        let Some(key) = resolve_stream(self.streams, hf.stream_id(), hf.attached()) else {
          return;
        };
        let skip = match self.streams.get_mut(key) {
          Some(slot) => {
            if slot.is_dead()
              || slot.pending_reset.is_some()
              || slot.recv_state == RecvState::Discard
            {
              true
            } else {
              if slot.recv_state == RecvState::Head {
                slot.is_answered = true;
              }
              false
            }
          }
          None => true,
        };
        if skip || *self.head_over_limit {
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
        feed_header_field(self.head_builder, field);
      }
      InboundItem::HeadersComplete(hc) => {
        let key = resolve_stream(self.streams, hc.stream_id(), hc.attached());
        let over_limit = *self.head_over_limit;
        let Some(key) = key else {
          self.reset_head_state();
          return;
        };
        let is_dead_or_discard = match self.streams.get(key) {
          Some(slot) => {
            slot.is_dead() || slot.pending_reset.is_some() || slot.recv_state == RecvState::Discard
          }
          None => true,
        };
        if is_dead_or_discard {
          if hc.meta().is_interim() {
            self.stats.interim_dropped = self.stats.interim_dropped.saturating_add(1);
          } else if hc.is_trailers() || hc.end_stream() {
            let was_discard = self
              .streams
              .get(key)
              .is_some_and(|slot| !slot.is_dead() && slot.recv_state == RecvState::Discard);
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
          self.fail_in_recv(key, ErrorKind::Refused(Limit::Head), on);
          return;
        }

        if hc.is_trailers() {
          if self.head_builder.fields().is_err() {
            self.reset_head_state();
            self.fail_in_recv(key, ErrorKind::Refused(Limit::Head), on);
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
            self.fail_in_recv(key, ErrorKind::Protocol, on);
            return;
          }
          if self.head_builder.response().is_err() {
            self.reset_head_state();
            self.fail_in_recv(key, ErrorKind::Refused(Limit::Head), on);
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

        // Final response head (2xx..=5xx).
        if self.head_builder.response().is_err() {
          self.reset_head_state();
          self.fail_in_recv(key, ErrorKind::Refused(Limit::Head), on);
          return;
        }

        let mut req_head_method = false;
        let mut req_any_connect = false;
        let mut max_body = None;
        let mut start_body_end = None;
        let mut released_hold_for_final = false;

        if let Some(slot) = self.streams.get_mut(key) {
          slot.response_head.stop();
          slot.head = None;
          req_head_method = slot.flag(FLAG_REQ_METHOD_HEAD);
          req_any_connect = slot.flag(FLAG_REQ_ANY_CONNECT);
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
          } else {
            slot.recv_state = RecvState::Body;
            slot.body.start(self.now);
            start_body_end = slot.body.end();
          }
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

        if let Some(limit) = max_body
          && let Some(cl) = hc.meta().content_length()
          && !hc
            .meta()
            .ignores_content_length(req_head_method, req_any_connect)
          && cl > limit
        {
          self.fail_in_recv(key, ErrorKind::Refused(Limit::Body), on);
          return;
        }

        if hc.end_stream() {
          self.on_recv_half_ended(key);
        }
      }
      InboundItem::HeadersRejected(ev) => {
        self.reset_head_state();
        if let Some(key) = resolve_stream(self.streams, ev.stream_id(), ev.attached())
          && let Some(slot) = self.streams.get_mut(key)
        {
          slot.is_answered = true;
        }
      }
      InboundItem::Data(data) => {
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
            slot.is_dead() || slot.pending_reset.is_some() || slot.recv_state == RecvState::Discard
          }
          None => true,
        };
        if drop_and_discard {
          self.queue_discard(key, len_u32);
          if data.end_stream() {
            let was_discard = self
              .streams
              .get(key)
              .is_some_and(|slot| !slot.is_dead() && slot.recv_state == RecvState::Discard);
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
          self.fail_in_recv(key, ErrorKind::Refused(Limit::Body), on);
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
      // `InboundItem::GoAway` and any future variants need no callback action here.
      _ => {}
    }
  }
}
