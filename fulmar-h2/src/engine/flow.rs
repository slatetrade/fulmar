//! Outbound batch settling, `DATA` frame filling, stream scheduling, credit management, window
//! growth, and stream lifecycle operations.

use crate::{
  Reason,
  engine::{
    Engine, HeadStep, KeepAliveState, OwedGoAway,
    head::TrailerHeaders,
    key::StreamKey,
    out::WriteOverrun,
    slot::{
      End, FLAG_ALWAYS_SHARES, FLAG_COUNTED_CONCURRENCY, FLAG_COUNTED_ENDED, FLAG_COUNTS_WAITING,
      FLAG_END_ANNOUNCED, FLAG_END_WITH_NO_ERROR, FLAG_FAILED, FLAG_HELD_FOR_CONTINUE,
      FLAG_IN_ENDED, FLAG_IN_HUNGRY, FLAG_IN_OWING, FLAG_IN_PENDING_FAILURES, FLAG_INTERNAL_SLOT,
      FLAG_IS_EXTENDED_CONNECT, FLAG_IS_TUNNEL, FLAG_OMIT_BODY, FLAG_OMIT_FINISHED,
      FLAG_PENDING_100, FLAG_PENDING_BODY_TOO_LONG, FLAG_RELEASED, FLAG_SHARES,
      FLAG_TUNNEL_CLOSING, FLAG_USER_RESET, FLAG_WAS_FULL, PendingFailure, QueueEntry, RecvState,
      RefusalState, SendState,
    },
    types::{Fault, InvalidHead, SendRefused, Stage},
  },
};
use fulmar_proto::{ErrorKind, Fields, RetryClass};
use h2_proto::{Connection, FRAME_HEADER_LEN, H2Error, StreamId};
use http_semantics::priority::Priority;
use std::{
  alloc::Allocator,
  time::{Duration, Instant},
};

/// Grace period for the peer's `END_STREAM` after a released tunnel has framed its own.
pub(crate) const TUNNEL_END_TIMEOUT: Duration = Duration::from_secs(5);

/// Below this queued payload size a stream is considered hungry for more chunks.
const HUNGRY_LIMIT: usize = 32 * 1024;

/// Maximum per-stream table capacity kept warm when the last slot retires.
pub(crate) const RETAIN_SLOTS: usize = 8;

/// Maximum `DATA` payload octets emitted in one HTTP/2 frame.
const MAX_DATA_FRAME_PAYLOAD: usize = 16_384;

/// Minimum remaining burst size (and minimum record-aligned payload size) before starting a new
/// `DATA` frame, unless the frame carries the entire remainder of the stream's queue.
const MIN_FRAME_BURST_LEFT: usize = 1_024;

/// Stream and connection send-window floor below which the respective `write` clock runs.
pub(crate) const MIN_WINDOW_OPEN: usize = 1_024;

impl<Ro: h2_proto::Role, B: AsRef<[u8]>, A: Allocator + Clone> Engine<Ro, B, A> {
  /// Reset code used for local faults (body length mismatch, rejected trailers, chunk OOM,
  /// incomplete release): `CANCEL` on clients, `INTERNAL_ERROR` on servers.
  #[inline]
  pub(crate) const fn own_fault_reset() -> Reason {
    if Ro::IS_CLIENT {
      Reason::Cancel
    } else {
      Reason::InternalError
    }
  }

  /// Runs one outbound call against the protocol core, honouring the test `busy` injection hook.
  pub(crate) fn ask<T>(
    &mut self,
    call: impl FnOnce(&mut Connection<Ro, A>) -> Result<T, h2_proto::Error>,
  ) -> Result<T, h2_proto::Error> {
    #[cfg(test)]
    if let Some((left, err)) = &mut self.busy
      && *left > 0
    {
      *left = left.saturating_sub(1);
      let injected = err.clone();
      if *left == 0 {
        self.busy = None;
      }
      return Err(injected);
    }
    call(&mut self.core)
  }

  /// Drains pending octets from `core` into `out` up to `write_burst`, walking every copied octet
  /// through [`Walk`](super::walk::Walk) to record the end position of each request header block.
  pub(crate) fn drain_core_tx(&mut self) -> DrainResult {
    let burst = self.options.write_burst();
    let mut drained_any = false;
    while self.out.len() < burst {
      let avail = burst.saturating_sub(self.out.len());
      let copied = {
        let Some(tx) = self.core.poll_transmit() else {
          break;
        };
        let run = tx.bytes();
        let n = run.len().min(avail);
        if n == 0 {
          break;
        }
        let piece = run.get(..n).unwrap_or_default();
        let at = self.out.end();
        if self.out.copy(piece).is_err() {
          None
        } else {
          if Ro::IS_CLIENT {
            let streams = &mut self.streams;
            let end_headers_end = &mut self.end_headers_end;
            let pending_end_headers = &mut self.pending_end_headers;
            self.walk.go(at, piece, |id, end_pos, ends_stream| {
              if ends_stream {
                *pending_end_headers = pending_end_headers.saturating_sub(1);
                *end_headers_end = (*end_headers_end).max(end_pos);
              }
              if let Some(key) = streams.find(id)
                && let Some(slot) = streams.get_mut(key)
                && slot.head_end.is_none()
              {
                slot.head_end = Some(end_pos);
              }
            });
          }
          Some(n)
        }
      };
      let Some(n) = copied else {
        self.fail_no_memory();
        return DrainResult::NoMemory;
      };
      let _ = self.core.consume_transmit(n);
      drained_any = true;
    }
    if drained_any {
      DrainResult::Drained
    } else {
      DrainResult::Empty
    }
  }

  /// Attempts to hand any owed `GOAWAY` (or server graceful-shutdown step) to the protocol core,
  /// independent of whether the outbound batch is currently at `write_burst`.
  pub(crate) fn flush_owed_goaway(&mut self, now: Option<Instant>) -> GoAwayStep {
    let Some(goaway) = self.owes_goaway else {
      return GoAwayStep::None;
    };
    let res = match goaway {
      OwedGoAway::Immediate(code) => self.ask(|core| core.go_away(code, &[])),
      OwedGoAway::BeginGraceful(opaque) => self.ask(|core| core.begin_graceful_shutdown(opaque)),
      OwedGoAway::FinishGraceful => self.ask(|core| core.finish_graceful_shutdown()),
    };
    match res {
      Ok(()) => {
        self.owes_goaway = None;
        GoAwayStep::Done
      }
      Err(h2_proto::Error::WouldBlock) => GoAwayStep::Blocked,
      Err(h2_proto::Error::NoMemory) => {
        self.fail_no_memory();
        GoAwayStep::Fatal
      }
      Err(h2_proto::Error::Protocol(err_code)) => {
        self.fail_protocol_no_on(now, err_code);
        GoAwayStep::Fatal
      }
      Err(_) => {
        self.owes_goaway = None;
        GoAwayStep::Done
      }
    }
  }

  /// Moves queued frames from `core` into `out`, flushes connection-level and per-stream owed
  /// control frames, and (when `now` is known) opens eligible queued requests while `out` stays
  /// below `write_burst`.
  pub(crate) fn settle(&mut self, now: Option<Instant>) {
    if self.stage == Stage::Closed {
      return;
    }

    // Always attempt an owed GOAWAY into `core` even while `out` is at `write_burst`, so
    // sustained header-only responses with partial writes cannot starve graceful shutdown.
    let mut goaway_blocked = match self.flush_owed_goaway(now) {
      GoAwayStep::None | GoAwayStep::Done => false,
      GoAwayStep::Blocked => true,
      GoAwayStep::Fatal => return,
    };

    let burst = self.options.write_burst();
    while self.out.len() < burst {
      if self.stage == Stage::Closed {
        return;
      }

      // 1. Drain whatever the core already has queued.
      match self.drain_core_tx() {
        DrainResult::Drained => {
          goaway_blocked = false;
          continue;
        }
        DrainResult::NoMemory => return,
        DrainResult::Empty => {}
      }

      // 2. Connection-level owed GOAWAY (retry once `drain_core_tx` freed room) or PING.
      if self.owes_goaway.is_some() {
        if goaway_blocked {
          break;
        }
        match self.flush_owed_goaway(now) {
          GoAwayStep::None => {}
          GoAwayStep::Done => continue,
          GoAwayStep::Blocked => break,
          GoAwayStep::Fatal => return,
        }
      }

      if let Some(opaque) = self.owes_ping {
        if self.stage == Stage::Closing {
          self.owes_ping = None;
          continue;
        }
        match self.ask(|core| core.send_ping(opaque)) {
          Ok(()) => {
            self.owes_ping = None;
            self.ping_in_flight = Some((opaque, now.unwrap_or(self.last_now)));
            continue;
          }
          Err(h2_proto::Error::WouldBlock) => break,
          Err(h2_proto::Error::NoMemory) => {
            self.fail_no_memory();
            return;
          }
          Err(h2_proto::Error::Protocol(err_code)) => {
            self.fail_protocol_no_on(now, err_code);
            return;
          }
          Err(_) => {
            self.owes_ping = None;
            continue;
          }
        }
      }

      // 3. Oldest slot in `owing`: credit, priority, then reset.
      if let Some(&key) = self.owing.items().first() {
        match self.settle_one_owing(key, now) {
          OwingStep::Progress => continue,
          OwingStep::Blocked => break,
          OwingStep::Fatal => return,
        }
      }

      // 4. Open a queued request if `now` is known.
      if let Some(now) = now {
        let open = self.open;
        if open(self, now) {
          continue;
        }
      }

      break;
    }

    self.maybe_transition_draining_to_closing();
  }

  fn settle_one_owing(&mut self, key: StreamKey, now: Option<Instant>) -> OwingStep {
    let id = self.streams.id(key);
    let Some(slot) = self.streams.get_mut(key) else {
      self.owing.drop_front(1);
      return OwingStep::Progress;
    };

    let Some(id) = id else {
      slot.pending_credit = 0;
      slot.set_flag(FLAG_PENDING_100, false);
      slot.pending_priority = None;
      slot.pending_reset = None;
      slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
      slot.set_flag(FLAG_IN_OWING, false);
      self.owing.drop_front(1);
      self.try_retire(key);
      return OwingStep::Progress;
    };

    // 3a. Credit (`release_data`), dropped if reset is owed or stream is terminated.
    let credit = if slot.pending_reset.is_some() || slot.is_terminated() {
      slot.pending_credit = 0;
      0
    } else {
      slot.pending_credit
    };
    if credit > 0 {
      match self.ask(|core| core.release_data(id, credit)) {
        Ok(()) => {
          let mut done_owing = false;
          if let Some(slot) = self.streams.get_mut(key) {
            slot.pending_credit = 0;
            if !slot.owes_work() {
              slot.set_flag(FLAG_IN_OWING, false);
              done_owing = true;
            }
          }
          if done_owing {
            self.owing.drop_front(1);
            self.try_retire(key);
          }
          return OwingStep::Progress;
        }
        Err(h2_proto::Error::WouldBlock) => return OwingStep::Blocked,
        Err(h2_proto::Error::NoMemory) => {
          self.fail_no_memory();
          return OwingStep::Fatal;
        }
        Err(h2_proto::Error::Protocol(code)) => {
          self.fail_protocol_no_on(now, code);
          return OwingStep::Fatal;
        }
        Err(_) => {
          if let Some(slot) = self.streams.get_mut(key) {
            slot.pending_credit = 0;
          }
          return OwingStep::Progress;
        }
      }
    }

    // 3b. Deferred head (`send_response` on server: 100 Continue, application head, or 431/501/400).
    let send_head = self.send_head;
    match send_head(self, key, id, now) {
      HeadStep::None => {}
      HeadStep::Progress => {
        let mut done_owing = false;
        if let Some(slot) = self.streams.get_mut(key)
          && !slot.owes_work()
        {
          slot.set_flag(FLAG_IN_OWING, false);
          done_owing = true;
        }
        if done_owing {
          if self.owing.items().first() == Some(&key) {
            self.owing.drop_front(1);
          }
          self.try_retire(key);
        }
        return OwingStep::Progress;
      }
      HeadStep::Blocked => return OwingStep::Blocked,
      HeadStep::Fatal => return OwingStep::Fatal,
    }

    // 3c. Priority (`send_priority_update`, client only), dropped if reset is owed or stream is dead.
    let prio = if let Some(slot) = self.streams.get_mut(key) {
      if slot.pending_reset.is_some() || slot.is_dead() {
        slot.pending_priority = None;
        None
      } else {
        slot.pending_priority
      }
    } else {
      None
    };
    if let Some(p) = prio {
      let h2_prio = h2_proto::Priority::new(p.urgency(), p.incremental()).unwrap_or_default();
      let send_priority = self.send_priority;
      match send_priority(self, id, h2_prio) {
        Ok(()) => {
          let mut done_owing = false;
          if let Some(slot) = self.streams.get_mut(key) {
            slot.pending_priority = None;
            if !slot.owes_work() {
              slot.set_flag(FLAG_IN_OWING, false);
              done_owing = true;
            }
          }
          if done_owing {
            self.owing.drop_front(1);
            self.try_retire(key);
          }
          return OwingStep::Progress;
        }
        Err(h2_proto::Error::WouldBlock) => return OwingStep::Blocked,
        Err(h2_proto::Error::NoMemory) => {
          self.fail_no_memory();
          return OwingStep::Fatal;
        }
        Err(h2_proto::Error::Protocol(code)) => {
          self.fail_protocol_no_on(now, code);
          return OwingStep::Fatal;
        }
        Err(_) => {
          // `InvalidState`, `Closed`, etc.: drop silently.
          if let Some(slot) = self.streams.get_mut(key) {
            slot.pending_priority = None;
          }
          return OwingStep::Progress;
        }
      }
    }

    // 3d. Reset (`reset_stream`): dropped ONLY if `core.stream(id)` is `None`.
    let reset = self.streams.get(key).and_then(|s| s.pending_reset);
    if let Some(reason) = reset {
      if self.core.stream(id).is_none() {
        let mut count_end = false;
        let mut completed_clean = false;
        if let Some(slot) = self.streams.get_mut(key) {
          slot.pending_reset = None;
          if slot.flag(FLAG_END_WITH_NO_ERROR) {
            slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
            if !slot.is_terminated() && slot.send_state == SendState::Ended {
              slot.recv_state = RecvState::Ended;
              slot.stop_clocks();
              completed_clean = true;
            }
          }
          if Ro::IS_CLIENT && !slot.flag(FLAG_COUNTED_ENDED) {
            slot.set_flag(FLAG_COUNTED_ENDED, true);
            count_end = true;
          }
        }
        if completed_clean {
          self.uncount_server_slot(key);
        }
        if count_end {
          self.on_non_refused_stream_ended();
        }
      } else {
        match self.ask(|core| core.reset_stream(id, reason)) {
          Ok(()) => {
            let mut count_end = false;
            let mut completed_clean = false;
            let mut done_owing = false;
            if let Some(slot) = self.streams.get_mut(key) {
              slot.pending_reset = None;
              if slot.flag(FLAG_END_WITH_NO_ERROR) {
                slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
                if !slot.is_terminated() && slot.send_state == SendState::Ended {
                  slot.recv_state = RecvState::Ended;
                  slot.stop_clocks();
                  completed_clean = true;
                }
              }
              if Ro::IS_CLIENT && !slot.flag(FLAG_COUNTED_ENDED) {
                slot.set_flag(FLAG_COUNTED_ENDED, true);
                count_end = true;
              }
              if !slot.owes_work() {
                slot.set_flag(FLAG_IN_OWING, false);
                done_owing = true;
              }
            }
            if done_owing {
              self.owing.drop_front(1);
            }
            if completed_clean {
              self.uncount_server_slot(key);
            }
            if count_end {
              self.on_non_refused_stream_ended();
            }
            self.try_retire(key);
            return OwingStep::Progress;
          }
          Err(h2_proto::Error::WouldBlock) => return OwingStep::Blocked,
          Err(h2_proto::Error::NoMemory) => {
            self.fail_no_memory();
            return OwingStep::Fatal;
          }
          Err(h2_proto::Error::Protocol(code)) => {
            self.fail_protocol_no_on(now, code);
            return OwingStep::Fatal;
          }
          Err(_) => {
            let mut completed_clean = false;
            if let Some(slot) = self.streams.get_mut(key) {
              slot.pending_reset = None;
              if slot.flag(FLAG_END_WITH_NO_ERROR) {
                slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
                if !slot.is_terminated() && slot.send_state == SendState::Ended {
                  slot.recv_state = RecvState::Ended;
                  slot.stop_clocks();
                  completed_clean = true;
                }
              }
            }
            if completed_clean {
              self.uncount_server_slot(key);
            }
          }
        }
      }
    }

    // Nothing left owed on this slot.
    if let Some(slot) = self.streams.get_mut(key) {
      slot.set_flag(FLAG_IN_OWING, false);
    }
    if self.owing.items().first() == Some(&key) {
      self.owing.drop_front(1);
    }
    self.try_retire(key);
    OwingStep::Progress
  }

  /// Adds `DATA` frames (and body-end trailers / empty `END_STREAM` frames) to `out`.
  pub(crate) fn fill_impl(&mut self, now: Instant) {
    self.last_now = now;
    if self.stage == Stage::Closed {
      return;
    }
    self.flush_pending_write_clock(now);
    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_conn_window_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
    if matches!(self.stage, Stage::Closed | Stage::Closing) {
      return;
    }
    let burst = self.options.write_burst();
    if self.out.len() >= burst || self.owes_goaway.is_some() || self.core.poll_transmit().is_some()
    {
      return;
    }
    if self.data_end > self.out.taken() || self.exposed < self.out.taken() {
      return;
    }

    let mut any_data_frame = false;

    // 1. Streams whose body has ended and whose queue is empty: trailers or empty END_STREAM DATA.
    while let Some(&key) = self.ended.items().first() {
      if matches!(self.stage, Stage::Closed | Stage::Closing) {
        return;
      }
      if self.out.len() >= burst || self.core.poll_transmit().is_some() {
        break;
      }
      let (eligible, has_trailers) = match self.streams.get(key) {
        Some(slot)
          if !slot.is_terminated()
            && slot.is_encoded
            && !slot.has_pending_head()
            && !slot.flag(FLAG_HELD_FOR_CONTINUE)
            && slot.send_state == SendState::Flush
            && slot.queue.is_empty() =>
        {
          (true, slot.trailers.is_some())
        }
        _ => (false, false),
      };
      if !eligible {
        if let Some(slot) = self.streams.get_mut(key) {
          slot.set_flag(FLAG_IN_ENDED, false);
        }
        if self.ended.items().first() == Some(&key) {
          self.ended.drop_front(1);
        }
        continue;
      }
      let Some(id) = self.streams.id(key) else {
        if let Some(slot) = self.streams.get_mut(key) {
          slot.set_flag(FLAG_IN_ENDED, false);
        }
        if self.ended.items().first() == Some(&key) {
          self.ended.drop_front(1);
        }
        continue;
      };

      if has_trailers {
        match self.send_stream_trailers(now, key, id) {
          TrailerOutcome::Sent => {
            if let Some(slot) = self.streams.get_mut(key) {
              slot.set_flag(FLAG_IN_ENDED, false);
            }
            if self.ended.items().first() == Some(&key) {
              self.ended.drop_front(1);
            }
            if matches!(self.drain_core_tx(), DrainResult::NoMemory) {
              return;
            }
          }
          TrailerOutcome::WouldBlock => break,
          TrailerOutcome::DoneOrFailed => {
            if let Some(slot) = self.streams.get_mut(key) {
              slot.set_flag(FLAG_IN_ENDED, false);
            }
            if self.ended.items().first() == Some(&key) {
              self.ended.drop_front(1);
            }
          }
          TrailerOutcome::Fatal => return,
        }
      } else {
        // Empty DATA frame with END_STREAM.
        let room_ok = self
          .streams
          .get(key)
          .is_some_and(|slot| self.out.make_room(FRAME_HEADER_LEN, &slot.queue, 0).is_ok());
        if !room_ok {
          self.fail_no_memory();
          return;
        }
        match self.core.start_data(id, 0, true) {
          Ok(start) => {
            if let Some(slot) = self.streams.get_mut(key) {
              let _ = self.out.frame(start.header(), &mut slot.queue, 0);
              slot.set_flag(FLAG_IN_ENDED, false);
            }
            if self.ended.items().first() == Some(&key) {
              self.ended.drop_front(1);
            }
            any_data_frame = true;
            self.on_send_half_ended(now, key);
          }
          Err(h2_proto::Error::WouldBlock) => break,
          Err(h2_proto::Error::NoMemory) => {
            self.fail_no_memory();
            return;
          }
          Err(h2_proto::Error::Protocol(code)) => {
            self.fail_protocol_no_on(Some(now), code);
            return;
          }
          Err(h2_proto::Error::InvalidState(_)) => {
            if let Some(slot) = self.streams.get_mut(key) {
              slot.set_flag(FLAG_IN_ENDED, false);
            }
            if self.ended.items().first() == Some(&key) {
              self.ended.drop_front(1);
            }
            self.fail_stream_deferred(
              key,
              ErrorKind::BodySource,
              End::Other,
              None,
              None,
              Some(Self::own_fault_reset()),
            );
          }
          Err(_) => {
            if let Some(slot) = self.streams.get_mut(key) {
              slot.set_flag(FLAG_IN_ENDED, false);
            }
            if self.ended.items().first() == Some(&key) {
              self.ended.drop_front(1);
            }
          }
        }
      }
    }

    // 2. Scheduled DATA frames while burst, connection window, and ready streams remain.
    while !matches!(self.stage, Stage::Closed | Stage::Closing)
      && self.out.len() < burst
      && self.core.poll_transmit().is_none()
      && self.core.conn_send_window_available() > 0
      && !self.scheduler.is_empty()
    {
      let Some(slot_idx) = self.scheduler.next() else {
        break;
      };
      let Some(key) = self.streams.at(slot_idx) else {
        self.scheduler.close(slot_idx);
        continue;
      };
      let Some(id) = self.streams.id(key) else {
        self.scheduler.close(slot_idx);
        continue;
      };
      let (queued, is_flushing, has_trailers) = match self.streams.get(key) {
        Some(slot)
          if !slot.is_terminated()
            && slot.is_encoded
            && !slot.has_pending_head()
            && !slot.flag(FLAG_HELD_FOR_CONTINUE)
            && matches!(slot.send_state, SendState::Body | SendState::Flush)
            && !slot.queue.is_empty() =>
        {
          (
            slot.queue.octets(),
            slot.send_state == SendState::Flush,
            slot.trailers.is_some(),
          )
        }
        _ => {
          self.scheduler.sleep(slot_idx);
          continue;
        }
      };

      let burst_left = burst.saturating_sub(self.out.len());
      let payload_room = burst_left.saturating_sub(FRAME_HEADER_LEN);
      if payload_room == 0 || (burst_left < MIN_FRAME_BURST_LEFT && queued > payload_room) {
        break;
      }

      let peer_max_frame = usize::try_from(self.core.peer_settings().max_frame_size())
        .unwrap_or(MAX_DATA_FRAME_PAYLOAD);
      let mut n = queued
        .min(payload_room)
        .min(peer_max_frame)
        .min(MAX_DATA_FRAME_PAYLOAD);
      if let Some(rec) = self.record_size {
        n = n.min(record_bound(self.out.len(), rec.get()));
      }
      if n == 0 {
        break;
      }

      let room_ok = self
        .streams
        .get(key)
        .is_some_and(|slot| self.out.make_room(FRAME_HEADER_LEN, &slot.queue, n).is_ok());
      if !room_ok {
        self.fail_no_memory();
        return;
      }

      let want_end = is_flushing && !has_trailers && n == queued;
      match self.core.start_data(id, n, want_end) {
        Ok(start) => {
          let sent_len = start.len();
          let mut became_hungry = false;
          let mut queue_now_empty = false;
          if let Some(slot) = self.streams.get_mut(key) {
            let _ = self.out.frame(start.header(), &mut slot.queue, sent_len);
            let rem = slot.queue.octets();
            queue_now_empty = rem == 0;
            if !slot.is_dead()
              && slot.flag(FLAG_WAS_FULL)
              && rem < HUNGRY_LIMIT
              && slot.send_state == SendState::Body
            {
              slot.set_flag(FLAG_WAS_FULL, false);
              became_hungry = true;
            }
          }
          any_data_frame = true;

          if became_hungry {
            self.push_hungry(key);
          }

          let stream_win = self
            .core
            .stream(id)
            .map_or(0u32, |view| view.send_window_available());
          let more = !start.end_stream() && !queue_now_empty && stream_win > 0;
          let sent_u32 = u32::try_from(sent_len).unwrap_or(u32::MAX);
          self.scheduler.sent(slot_idx, sent_u32, more);

          if start.end_stream() {
            self.on_send_half_ended(now, key);
          } else {
            self.look_at_stream(now, key);
            if is_flushing && queue_now_empty && has_trailers {
              match self.send_stream_trailers(now, key, id) {
                TrailerOutcome::Sent => {
                  if matches!(self.drain_core_tx(), DrainResult::NoMemory) {
                    return;
                  }
                }
                TrailerOutcome::WouldBlock => {
                  self.push_ended(key);
                  break;
                }
                TrailerOutcome::DoneOrFailed => {}
                TrailerOutcome::Fatal => return,
              }
            }
          }
        }
        Err(h2_proto::Error::FlowControlBlocked) => {
          self.look_at_stream(now, key);
        }
        Err(h2_proto::Error::InvalidState(_)) => {
          self.fail_stream_deferred(
            key,
            ErrorKind::BodySource,
            End::Other,
            None,
            None,
            Some(Self::own_fault_reset()),
          );
        }
        Err(h2_proto::Error::Closed) => {
          self.scheduler.sleep(slot_idx);
        }
        Err(h2_proto::Error::WouldBlock) => break,
        Err(h2_proto::Error::NoMemory) => {
          self.fail_no_memory();
          return;
        }
        Err(h2_proto::Error::Protocol(code)) => {
          self.fail_protocol_no_on(Some(now), code);
          return;
        }
        Err(_) => {
          self.scheduler.sleep(slot_idx);
        }
      }
    }

    if any_data_frame {
      self.data_end = self.out.end();
    }

    // Flush any resets queued by deferred stream failures discovered in `fill`.
    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_conn_window_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
  }

  fn send_stream_trailers(&mut self, now: Instant, key: StreamKey, id: StreamId) -> TrailerOutcome {
    let Some(trailers_fields) = self.streams.get_mut(key).and_then(|s| s.trailers.take()) else {
      return TrailerOutcome::DoneOrFailed;
    };
    let adapter = TrailerHeaders::new(&trailers_fields);
    let res = self.ask(|core| core.send_trailers(id, &adapter));
    match res {
      Ok(()) => {
        if Ro::IS_CLIENT {
          self.pending_end_headers = self.pending_end_headers.saturating_add(1);
        }
        self.on_send_half_ended(now, key);
        TrailerOutcome::Sent
      }
      Err(h2_proto::Error::WouldBlock) => {
        if let Some(slot) = self.streams.get_mut(key) {
          slot.trailers = Some(trailers_fields);
        }
        TrailerOutcome::WouldBlock
      }
      Err(h2_proto::Error::NoMemory) => {
        self.fail_no_memory();
        TrailerOutcome::Fatal
      }
      Err(h2_proto::Error::Protocol(code)) => {
        self.fail_protocol_no_on(Some(now), code);
        TrailerOutcome::Fatal
      }
      Err(h2_proto::Error::InvalidState(_)) => {
        self.fail_stream_deferred(
          key,
          ErrorKind::BodySource,
          End::Other,
          None,
          None,
          Some(Self::own_fault_reset()),
        );
        TrailerOutcome::DoneOrFailed
      }
      Err(h2_proto::Error::Closed) => {
        if let Some(slot) = self.streams.get_mut(key) {
          slot.send_state = SendState::Ended;
        }
        self.scheduler.close(key.index());
        TrailerOutcome::DoneOrFailed
      }
      Err(other) => {
        self.fail_stream_deferred(
          key,
          ErrorKind::InvalidMessage,
          End::Other,
          None,
          Some(InvalidHead::Core(other)),
          Some(Self::own_fault_reset()),
        );
        TrailerOutcome::DoneOrFailed
      }
    }
  }

  /// Marks the local sending half ended, starting `response_head` (client), queueing
  /// `RST_STREAM(NO_ERROR)` when a server stopped reading an ongoing request (RFC 9113 §8.1),
  /// or finishing the exchange when the remote half has already ended.
  pub(crate) fn on_send_half_ended(&mut self, now: Instant, key: StreamKey) {
    let mut start_resp_head = None;
    let mut start_tunnel_end = None;
    let mut exchange_over = false;
    let mut owe_no_error = false;
    if let Some(slot) = self.streams.get_mut(key) {
      slot.send_state = SendState::Ended;
      slot.write.stop();
      if slot.flag(FLAG_COUNTS_WAITING) {
        slot.set_flag(FLAG_COUNTS_WAITING, false);
        self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
      }
      if self.streams_with_octets == 0 {
        self.conn_window_clock.stop();
      }
      match slot.recv_state {
        RecvState::Head | RecvState::HeadDiscard => {
          if Ro::IS_CLIENT {
            slot.response_head.start(now);
            start_resp_head = slot.response_head.end();
          }
        }
        RecvState::Ended => {
          slot.stop_clocks();
          exchange_over = !slot.flag(FLAG_COUNTED_ENDED);
          slot.set_flag(FLAG_COUNTED_ENDED, true);
        }
        RecvState::Discard => {
          if slot.flag(FLAG_TUNNEL_CLOSING) {
            let end = now.checked_add(TUNNEL_END_TIMEOUT);
            slot.tunnel_end = end;
            start_tunnel_end = end;
          } else if !Ro::IS_CLIENT && !slot.is_terminated() && slot.pending_reset.is_none() {
            slot.pending_reset = Some(Reason::NoError);
            slot.set_flag(FLAG_END_WITH_NO_ERROR, true);
            owe_no_error = true;
          }
        }
        RecvState::Body | RecvState::Failed => {}
      }
    }
    self.scheduler.close(key.index());
    self.clocks.note(start_resp_head);
    self.clocks.note(start_tunnel_end);
    if owe_no_error {
      self.push_owing(key);
    }
    if exchange_over {
      self.carried = true;
      self.uncount_server_slot(key);
      if Ro::IS_CLIENT {
        self.on_non_refused_stream_ended();
      }
      self.try_retire(key);
    }
    self.update_conn_window_clock(now);
  }

  pub(crate) fn taken_impl(&mut self, octets: usize) -> Result<(), WriteOverrun> {
    self.out.advance(octets)?;
    Ok(())
  }

  pub(crate) fn send_impl(
    &mut self,
    now: Instant,
    stream: StreamKey,
    chunk: B,
  ) -> Result<bool, SendRefused> {
    self.last_now = now;
    let Some(slot) = self.streams.get_mut(stream) else {
      return Err(SendRefused::Gone);
    };
    if slot.is_dead() {
      return Err(SendRefused::Gone);
    }
    if slot.send_state == SendState::Head {
      return Err(SendRefused::NotNow);
    }
    if slot.flag(FLAG_OMIT_BODY) {
      if slot.flag(FLAG_OMIT_FINISHED) {
        return Err(SendRefused::Gone);
      }
      drop(chunk);
      return Ok(true);
    }
    if slot.flag(FLAG_END_ANNOUNCED) {
      return Err(SendRefused::NotNow);
    }
    if slot.send_state != SendState::Body {
      return Err(SendRefused::Gone);
    }
    let was_encoded = slot.is_encoded;
    if self.out.push(&mut slot.queue, chunk).is_err() {
      if !was_encoded {
        self.remove_from_queue(stream);
      }
      self.fail_stream_deferred(
        stream,
        ErrorKind::Internal,
        End::Other,
        None,
        None,
        Some(Self::own_fault_reset()),
      );
      self.update_conn_window_clock(now);
      self.settle(Some(now));
      self.update_conn_write_clock(now);
      self.update_conn_window_clock(now);
      self.update_idle_clock(now);
      self.update_request_head_clock(now);
      return Err(SendRefused::Gone);
    }
    let hungry = slot.queue.octets() < HUNGRY_LIMIT;
    if !hungry {
      slot.set_flag(FLAG_WAS_FULL, true);
    }
    let can_schedule = slot.is_encoded && !slot.has_pending_head();
    if can_schedule {
      self.look_at_stream(now, stream);
    }
    Ok(hungry)
  }

  pub(crate) fn finish_impl(
    &mut self,
    now: Instant,
    stream: StreamKey,
    trailers: Option<Fields<A>>,
  ) -> Result<(), SendRefused> {
    self.last_now = now;
    let Some(slot) = self.streams.get_mut(stream) else {
      return Err(SendRefused::Gone);
    };
    if slot.is_dead() {
      return Err(SendRefused::Gone);
    }
    if slot.send_state == SendState::Head {
      return Err(SendRefused::NotNow);
    }
    if slot.flag(FLAG_OMIT_BODY) {
      if slot.flag(FLAG_OMIT_FINISHED) {
        return Err(SendRefused::Gone);
      }
      slot.set_flag(FLAG_OMIT_FINISHED, true);
      drop(trailers);
      return Ok(());
    }
    if slot.send_state != SendState::Body {
      return Err(SendRefused::Gone);
    }
    slot.send_state = SendState::Flush;
    slot.trailers = trailers;
    let ready_to_end = slot.is_encoded
      && !slot.has_pending_head()
      && !slot.flag(FLAG_HELD_FOR_CONTINUE)
      && slot.queue.is_empty();
    if ready_to_end {
      self.push_ended(stream);
    }
    Ok(())
  }

  pub(crate) fn next_hungry_impl(&mut self) -> Option<StreamKey> {
    while let Some(&key) = self.hungry.items().first() {
      self.hungry.drop_front(1);
      if let Some(slot) = self.streams.get_mut(key) {
        slot.set_flag(FLAG_IN_HUNGRY, false);
        if !slot.is_dead()
          && slot.send_state == SendState::Body
          && slot.queue.octets() < HUNGRY_LIMIT
        {
          return Some(key);
        }
      }
    }
    None
  }

  pub(crate) fn reset_impl(&mut self, now: Instant, stream: StreamKey, reason: Reason) {
    self.last_now = now;
    let id = self.streams.id(stream);
    let Some(slot) = self.streams.get_mut(stream) else {
      return;
    };
    if slot.is_dead() || slot.is_complete() {
      return;
    }
    slot.set_flag(FLAG_USER_RESET, true);
    slot.set_flag(FLAG_PENDING_100, false);
    slot.set_flag(FLAG_PENDING_BODY_TOO_LONG, false);
    slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
    slot.stop_clocks();
    self.out.clear(&mut slot.queue);
    slot.head.clear();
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

    let is_encoded = slot.is_encoded;
    if !is_encoded {
      self.remove_from_queue(stream);
    } else {
      let discard_total = unread.saturating_add(pending_credit);
      if discard_total > 0
        && let Some(id) = id
      {
        discard_data_u64(&mut self.core, id, discard_total);
      }
      if id.is_some_and(|id| self.core.stream(id).is_some()) {
        if let Some(slot) = self.streams.get_mut(stream) {
          slot.pending_reset = Some(reason);
        }
        self.push_owing(stream);
      }
    }

    self.scheduler.close(stream.index());
    if self.streams_with_octets == 0 {
      self.conn_window_clock.stop();
    }
    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_conn_window_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
  }

  pub(crate) fn consumed_impl(
    &mut self,
    now: Instant,
    stream: StreamKey,
    octets: usize,
    caught_up: bool,
  ) {
    self.last_now = now;
    let id = self.streams.id(stream);
    let Some(slot) = self.streams.get_mut(stream) else {
      return;
    };
    if slot.is_dead() {
      return;
    }

    let take = (octets as u64).min(slot.unread);
    slot.unread = slot.unread.saturating_sub(take);
    self.stats.unread = self.stats.unread.saturating_sub(take);

    let is_discard = slot.recv_state == RecvState::Discard;
    let peer_cannot_send = matches!(slot.recv_state, RecvState::Ended | RecvState::Discard)
      || id.is_none_or(|id| self.core.stream(id).is_none());

    if let Some(id) = id
      && slot.pending_reset.is_none()
    {
      if peer_cannot_send {
        let total = take.saturating_add(u64::from(slot.pending_credit));
        slot.pending_credit = 0;
        if total > 0 {
          if is_discard {
            discard_data_u64(&mut self.core, id, total);
          } else {
            release_data_u64(&mut self.core, id, total);
          }
        }
      } else if take > 0 {
        let take_u32 = u32::try_from(take).unwrap_or(u32::MAX);
        slot.pending_credit = slot.pending_credit.saturating_add(take_u32);
        self.push_owing(stream);
      }
    }

    // Flush credit to the core before checking whether the stream window may double.
    self.settle(Some(now));

    if caught_up
      && !matches!(self.stage, Stage::Closed | Stage::Closing)
      && let Some(id) = id
    {
      let can_grow = match self.streams.get(stream) {
        Some(slot)
          if !slot.is_dead()
            && slot.pending_reset.is_none()
            && slot.recv_state == RecvState::Body =>
        {
          let win = slot.recv_window;
          let half_win = u64::from(win.checked_div(2).unwrap_or(0));
          let conn_avail = u64::try_from(self.core.conn_recv_window_available()).unwrap_or(0);
          let conn_free = conn_avail.saturating_add(self.core.conn_recv_window_pending_update());
          let half_conn_free = conn_free.checked_div(2).unwrap_or(0);
          slot.arrived_since_growth >= half_win
            && win.checked_mul(2).is_some_and(|doubled| {
              doubled <= self.options.max_stream_window() && u64::from(doubled) <= half_conn_free
            })
        }
        _ => false,
      };

      if can_grow && let Some(win) = self.streams.get(stream).map(|s| s.recv_window) {
        match self.ask(|core| core.grant_stream_window(id, win)) {
          Ok(()) => {
            if let Some(slot) = self.streams.get_mut(stream) {
              slot.recv_window = slot.recv_window.saturating_mul(2);
              slot.arrived_since_growth = 0;
            }
            self.settle(Some(now));
          }
          Err(h2_proto::Error::WouldBlock | h2_proto::Error::NoMemory) => {
            // Retry on the next `consumed` call.
          }
          Err(h2_proto::Error::Protocol(code)) => {
            self.fail_protocol_no_on(Some(now), code);
          }
          Err(_) => {}
        }
      }
    }

    self.update_conn_write_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
  }

  pub(crate) fn stop_reading_impl(&mut self, now: Instant, stream: StreamKey) {
    self.last_now = now;
    let id = self.streams.id(stream);
    let mut owe_no_error = false;
    let total;
    {
      let Some(slot) = self.streams.get_mut(stream) else {
        return;
      };
      if slot.is_dead() || matches!(slot.recv_state, RecvState::Discard | RecvState::HeadDiscard) {
        return;
      }
      if Ro::IS_CLIENT && slot.recv_state == RecvState::Head {
        slot.recv_state = RecvState::HeadDiscard;
        return;
      }
      let already_ended = slot.recv_state == RecvState::Ended;
      if !already_ended {
        slot.recv_state = RecvState::Discard;
      }
      slot.body.stop();
      let unread = slot.unread;
      let pending = u64::from(slot.pending_credit);
      slot.unread = 0;
      slot.pending_credit = 0;
      self.stats.unread = self.stats.unread.saturating_sub(unread);
      total = unread.saturating_add(pending);
      if !already_ended
        && !Ro::IS_CLIENT
        && slot.send_state == SendState::Ended
        && !slot.is_terminated()
        && slot.pending_reset.is_none()
      {
        slot.pending_reset = Some(Reason::NoError);
        slot.set_flag(FLAG_END_WITH_NO_ERROR, true);
        owe_no_error = true;
      }
    }
    if total > 0
      && let Some(id) = id
    {
      discard_data_u64(&mut self.core, id, total);
    }
    if owe_no_error {
      self.push_owing(stream);
    }
    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
  }

  pub(crate) fn release_impl(&mut self, now: Instant, stream: StreamKey) {
    self.last_now = now;
    let id = self.streams.id(stream);
    let mut need_owing = false;
    let mut close_sched = false;
    let mut remove_queued = false;
    let mut need_look_tunnel = false;
    let mut note_tunnel_end = None;
    let mut discard_total = 0u64;

    {
      let Some(slot) = self.streams.get_mut(stream) else {
        return;
      };
      if slot.flag(FLAG_RELEASED) {
        return;
      }
      slot.set_flag(FLAG_RELEASED, true);
      slot.pending_failure = None;
      slot.set_flag(FLAG_PENDING_BODY_TOO_LONG, false);

      let unread = slot.unread;
      let pending_credit = u64::from(slot.pending_credit);
      slot.unread = 0;
      slot.pending_credit = 0;
      self.stats.unread = self.stats.unread.saturating_sub(unread);

      let was_encoded = slot.is_encoded;
      let already_terminated = slot.is_terminated();

      if slot.flag(FLAG_IS_TUNNEL) {
        if already_terminated || slot.is_complete() {
          slot.stop_clocks();
          self.out.clear(&mut slot.queue);
          slot.head.clear();
          slot.trailers = None;
          slot.pending_priority = None;
          if slot.flag(FLAG_COUNTS_WAITING) {
            slot.set_flag(FLAG_COUNTS_WAITING, false);
            self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
          }
          if !already_terminated {
            discard_total = unread.saturating_add(pending_credit);
          }
          close_sched = true;
        } else if was_encoded && matches!(slot.send_state, SendState::Flush | SendState::Ended) {
          // Clean end of a tunnel after `finish`: drain the queue and END_STREAM with the
          // connection's write timeout re-enabled, discard incoming octets to the connection
          // window alone, then give the peer 5 s for its own END_STREAM before resetting.
          slot.set_flag(FLAG_TUNNEL_CLOSING, true);
          slot.body.stop();
          slot.response_head.stop();
          slot.total_deadline = None;
          slot.pending_priority = None;
          discard_total = unread.saturating_add(pending_credit);
          if slot.recv_state == RecvState::Body {
            slot.recv_state = RecvState::Discard;
          }
          if slot.send_state == SendState::Flush {
            slot.write.stop();
            slot.write.set_limit(self.options.timeouts().write());
            need_look_tunnel = true;
          } else {
            close_sched = true;
            if slot.recv_state != RecvState::Ended {
              let end = now.checked_add(TUNNEL_END_TIMEOUT);
              slot.tunnel_end = end;
              note_tunnel_end = end;
            }
          }
        } else {
          // Dropped before `finish`: reset with CANCEL (RFC 8441 §5).
          slot.stop_clocks();
          self.out.clear(&mut slot.queue);
          slot.head.clear();
          slot.trailers = None;
          slot.pending_priority = None;
          slot.set_flag(FLAG_PENDING_100 | FLAG_END_WITH_NO_ERROR, false);
          if slot.flag(FLAG_COUNTS_WAITING) {
            slot.set_flag(FLAG_COUNTS_WAITING, false);
            self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
          }
          close_sched = true;
          if !was_encoded {
            remove_queued = true;
          } else {
            discard_total = unread.saturating_add(pending_credit);
            slot.set_flag(FLAG_USER_RESET, true);
            slot.send_state = SendState::Failed;
            slot.recv_state = RecvState::Failed;
            if id.is_some_and(|id| self.core.stream(id).is_some()) {
              slot.pending_reset = Some(Reason::Cancel);
              need_owing = true;
            }
          }
        }
      } else if Ro::IS_CLIENT {
        slot.stop_clocks();
        self.out.clear(&mut slot.queue);
        slot.head.clear();
        slot.trailers = None;
        slot.pending_priority = None;
        if slot.flag(FLAG_COUNTS_WAITING) {
          slot.set_flag(FLAG_COUNTS_WAITING, false);
          self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
        }
        close_sched = true;

        let exchange_over = already_terminated
          || (slot.send_state == SendState::Ended
            && matches!(slot.recv_state, RecvState::Ended | RecvState::Failed));

        if !was_encoded {
          remove_queued = true;
        } else {
          if !already_terminated {
            discard_total = unread.saturating_add(pending_credit);
          }
          if !exchange_over && id.is_some_and(|id| self.core.stream(id).is_some()) {
            slot.set_flag(FLAG_USER_RESET, true);
            slot.pending_reset = Some(Reason::Cancel);
            slot.send_state = SendState::Failed;
            slot.recv_state = RecvState::Failed;
            need_owing = true;
          }
        }
      } else {
        // Server role:
        // - An answer that was never whole is reset with INTERNAL_ERROR.
        // - A whole answer continues draining on the wire (head, chunks, trailers, write clock);
        //   if the request is still coming, it acts as `stop_reading` (discard + NO_ERROR).
        slot.body.stop();
        if !already_terminated {
          discard_total = unread.saturating_add(pending_credit);
        }
        let answer_whole = matches!(slot.send_state, SendState::Ended | SendState::Flush)
          || slot.flag(FLAG_END_ANNOUNCED | FLAG_OMIT_BODY);

        if already_terminated {
          close_sched = true;
        } else if answer_whole {
          if slot.recv_state == RecvState::Body {
            slot.recv_state = RecvState::Discard;
            if slot.send_state == SendState::Ended && slot.pending_reset.is_none() {
              slot.pending_reset = Some(Reason::NoError);
              slot.set_flag(FLAG_END_WITH_NO_ERROR, true);
              need_owing = true;
            }
          }
        } else {
          slot.stop_clocks();
          self.out.clear(&mut slot.queue);
          slot.head.clear();
          slot.trailers = None;
          slot.set_flag(FLAG_PENDING_100, false);
          slot.set_flag(FLAG_END_WITH_NO_ERROR, false);
          if slot.flag(FLAG_COUNTS_WAITING) {
            slot.set_flag(FLAG_COUNTS_WAITING, false);
            self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
          }
          slot.set_flag(FLAG_USER_RESET, true);
          slot.send_state = SendState::Failed;
          slot.recv_state = RecvState::Failed;
          close_sched = true;
          if id.is_some_and(|id| self.core.stream(id).is_some()) {
            slot.pending_reset = Some(Reason::InternalError);
            need_owing = true;
          }
        }
      }
    }

    if remove_queued {
      self.remove_from_queue(stream);
    }
    if discard_total > 0
      && let Some(id) = id
    {
      discard_data_u64(&mut self.core, id, discard_total);
    }
    if need_owing {
      self.push_owing(stream);
    }
    if close_sched {
      self.scheduler.close(stream.index());
    }
    self.clocks.note(note_tunnel_end);
    if self.streams_with_octets == 0 {
      self.conn_window_clock.stop();
    }
    if need_look_tunnel {
      self.look_at_stream(now, stream);
    }
    self.try_retire(stream);
    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_conn_window_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
  }

  pub(crate) fn set_priority_impl(&mut self, stream: StreamKey, priority: Priority) {
    let shares;
    let is_encoded;
    {
      let Some(slot) = self.streams.get_mut(stream) else {
        return;
      };
      if slot.is_dead() {
        return;
      }
      shares = priority.incremental() || slot.flag(FLAG_ALWAYS_SHARES);
      slot.urgency = priority.urgency();
      slot.set_flag(FLAG_SHARES, shares);
      slot.req_priority = Some(priority);
      is_encoded = slot.is_encoded;
    }

    if !is_encoded {
      // Reposition inside the request queue preserving lane and age.
      if let Some(pos) = self.queue.items().iter().position(|e| e.key == stream)
        && let Some(mut entry) = self.queue.remove(pos)
      {
        entry.urgency = priority.urgency();
        let new_pos = self
          .queue
          .items()
          .partition_point(|item| item.order_key() <= entry.order_key());
        let _ = self.queue.insert(new_pos, entry);
      }
      return;
    }

    self
      .scheduler
      .priority(stream.index(), priority.urgency(), shares);
    if Ro::IS_CLIENT {
      if let Some(slot) = self.streams.get_mut(stream) {
        slot.pending_priority = Some(priority);
      }
      self.push_owing(stream);
      self.settle(None);
      self.note_pending_write_clock();
    }
  }

  /// Single control point for one stream's readiness in the scheduler and its `write` clock.
  pub(crate) fn look_at_stream(&mut self, now: Instant, key: StreamKey) {
    let id = self.streams.id(key);
    let stream_win = id
      .and_then(|id| self.core.stream(id))
      .map_or(0u32, |view| view.send_window_available()) as usize;

    let Some(slot) = self.streams.get_mut(key) else {
      return;
    };
    let active = !slot.is_terminated()
      && slot.is_encoded
      && !slot.has_pending_head()
      && matches!(slot.send_state, SendState::Body | SendState::Flush);
    let held = slot.flag(FLAG_HELD_FOR_CONTINUE);
    let waits = slot.queue.octets();

    let ready = active && !held && waits > 0 && stream_win > 0;
    let now_waiting = active && !held && waits > 0;
    let was_waiting = slot.flag(FLAG_COUNTS_WAITING);
    if now_waiting != was_waiting {
      slot.set_flag(FLAG_COUNTS_WAITING, now_waiting);
      if now_waiting {
        self.streams_with_octets = self.streams_with_octets.saturating_add(1);
      } else {
        self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
      }
    }

    let blocked = active && !held && stream_win.min(waits) < waits.min(MIN_WINDOW_OPEN);
    let mut note_end = None;
    if blocked {
      if !slot.write.runs() {
        slot.write.start(now);
        note_end = slot.write.end();
      }
    } else {
      slot.write.stop();
    }

    if ready {
      self.scheduler.wake(key.index());
    } else {
      self.scheduler.sleep(key.index());
    }
    self.clocks.note(note_end);
    self.update_conn_window_clock(now);
  }

  /// Returns `true` when queued request `entry` is still live, within its deadlines, and allowed
  /// to open at `now`.
  pub(crate) fn is_queue_entry_eligible(&self, entry: &QueueEntry, now: Instant) -> bool {
    let Some(slot) = self.streams.get(entry.key) else {
      return false;
    };
    if slot.is_dead() {
      return false;
    }
    if slot.total_deadline.is_some_and(|d| now >= d) {
      return false;
    }
    if let (Some(start), Some(limit)) = (slot.wait_start, self.options.timeouts().pool_wait())
      && start.checked_add(limit).is_some_and(|end| now >= end)
    {
      return false;
    }
    !(slot.flag(FLAG_IS_EXTENDED_CONNECT) && !self.core.peer_settings_received())
  }

  /// Releases the oldest eligible `WaitingRefusal` request (if any) when a non-refused stream
  /// ends, or defers the turn while [`defer_open`](Self::defer_open) holds back batched opens.
  pub(crate) fn on_non_refused_stream_ended(&mut self) {
    #[cfg(feature = "net")]
    if self.defer_open {
      self.deferred_refusal_releases = self.deferred_refusal_releases.saturating_add(1);
      return;
    }
    let _ = self.on_non_refused_stream_ended_now();
  }

  fn on_non_refused_stream_ended_now(&mut self) -> bool {
    if self.waiting_refusals == 0 {
      return false;
    }
    #[cfg(test)]
    {
      self.refusal_queue_scans = self.refusal_queue_scans.saturating_add(1);
    }
    let now = self.last_now;
    let mut oldest: Option<(usize, u64)> = None;
    for (idx, entry) in self.queue.items().iter().enumerate() {
      if entry.refusal == RefusalState::WaitingRefusal && self.is_queue_entry_eligible(entry, now) {
        match oldest {
          None => oldest = Some((idx, entry.seq)),
          Some((_, best_seq)) if entry.seq < best_seq => oldest = Some((idx, entry.seq)),
          _ => {}
        }
      }
    }
    if let Some((idx, _)) = oldest
      && let Some(entry) = self.queue.items_mut().get_mut(idx)
    {
      entry.refusal = RefusalState::ReleasedRefusal;
      self.waiting_refusals = self.waiting_refusals.saturating_sub(1);
      return true;
    }
    false
  }

  pub(crate) fn queue_remove_at(&mut self, pos: usize) -> Option<crate::engine::slot::QueueEntry> {
    let entry = self.queue.remove(pos)?;
    if entry.refusal == RefusalState::WaitingRefusal {
      self.waiting_refusals = self.waiting_refusals.saturating_sub(1);
    }
    Some(entry)
  }

  pub(crate) fn queue_pop_front(&mut self) -> Option<crate::engine::slot::QueueEntry> {
    let entry = self.queue.items().first().copied()?;
    self.queue.drop_front(1);
    if entry.refusal == RefusalState::WaitingRefusal {
      self.waiting_refusals = self.waiting_refusals.saturating_sub(1);
    }
    Some(entry)
  }

  pub(crate) fn queue_clear(&mut self) {
    self.queue.drop_front(self.queue.len());
    self.waiting_refusals = 0;
  }

  pub(crate) fn push_owing(&mut self, key: StreamKey) {
    if let Some(slot) = self.streams.get_mut(key)
      && !slot.flag(FLAG_IN_OWING)
    {
      slot.set_flag(FLAG_IN_OWING, true);
      let _ = self.owing.push(key);
    }
  }

  pub(crate) fn push_hungry(&mut self, key: StreamKey) {
    if let Some(slot) = self.streams.get_mut(key)
      && !slot.flag(FLAG_IN_HUNGRY)
    {
      slot.set_flag(FLAG_IN_HUNGRY, true);
      let _ = self.hungry.push(key);
    }
  }

  pub(crate) fn push_ended(&mut self, key: StreamKey) {
    if let Some(slot) = self.streams.get_mut(key)
      && !slot.flag(FLAG_IN_ENDED)
    {
      slot.set_flag(FLAG_IN_ENDED, true);
      let _ = self.ended.push(key);
    }
  }

  pub(crate) fn remove_from_queue(&mut self, key: StreamKey) {
    if let Some(pos) = self.queue.items().iter().position(|e| e.key == key) {
      let _ = self.queue_remove_at(pos);
    }
  }

  /// Removes a released slot once it owes nothing and the core has forgotten its stream.
  pub(crate) fn try_retire(&mut self, key: StreamKey) {
    let can_remove = match self.streams.get(key) {
      Some(slot) if slot.flag(FLAG_RELEASED) => {
        let owes_nothing =
          !slot.owes_work() && slot.pending_discard == 0 && slot.pending_failure.is_none();
        let core_gone = self
          .streams
          .id(key)
          .is_none_or(|id| self.core.stream(id).is_none());
        owes_nothing && core_gone
      }
      _ => false,
    };
    if can_remove {
      if let Some(mut slot) = self.streams.remove(key) {
        if slot.flag(FLAG_COUNTS_WAITING) {
          slot.set_flag(FLAG_COUNTS_WAITING, false);
          self.streams_with_octets = self.streams_with_octets.saturating_sub(1);
          if self.streams_with_octets == 0 {
            self.conn_window_clock.stop();
          }
        }
        if !Ro::IS_CLIENT && slot.flag(FLAG_COUNTED_CONCURRENCY) {
          self.counted_streams = self.counted_streams.saturating_sub(1);
        }
        if slot.flag(FLAG_IN_OWING)
          && let Some(pos) = self.owing.items().iter().position(|&k| k == key)
        {
          let _ = self.owing.remove(pos);
        }
        if slot.flag(FLAG_IN_HUNGRY)
          && let Some(pos) = self.hungry.items().iter().position(|&k| k == key)
        {
          let _ = self.hungry.remove(pos);
        }
        if slot.flag(FLAG_IN_ENDED)
          && let Some(pos) = self.ended.items().iter().position(|&k| k == key)
        {
          let _ = self.ended.remove(pos);
        }
        if slot.flag(FLAG_IN_PENDING_FAILURES)
          && let Some(pos) = self.pending_failures.items().iter().position(|&k| k == key)
        {
          let _ = self.pending_failures.remove(pos);
        }
        self.out.clear(&mut slot.queue);
      }
      self.scheduler.close(key.index());
      self.maybe_shrink();
      self.check_server_slot_bound();
    }
  }

  /// Releases backing memory of empty tables that grew beyond [`RETAIN_SLOTS`].
  pub(crate) fn maybe_shrink(&mut self) {
    if self.streams.is_empty() {
      self.max_slot_index = 0;
      self.streams.shrink_if_over(RETAIN_SLOTS);
      self.scheduler.shrink_if_over(RETAIN_SLOTS);
      self.out.shrink_if_large(RETAIN_SLOTS);
      self.queue.shrink_if_over(RETAIN_SLOTS);
      self.owing.shrink_if_over(RETAIN_SLOTS);
      self.hungry.shrink_if_over(RETAIN_SLOTS);
      self.ended.shrink_if_over(RETAIN_SLOTS);
      self.round_discards.shrink_if_over(RETAIN_SLOTS);
      self.round_looks.shrink_if_over(RETAIN_SLOTS);
      self.round_attaches.shrink_if_over(RETAIN_SLOTS);
      self.pending_failures.shrink_if_over(RETAIN_SLOTS);
      if self.early_priorities.is_empty() {
        self.early_priorities.shrink_if_over(RETAIN_SLOTS);
      }
    }
  }

  /// Moves `Draining` to `Closing` once no stream remains and the core's shutdown is complete,
  /// and directly to `Closed` if every outbound octet has already been exposed.
  pub(crate) fn maybe_transition_draining_to_closing(&mut self) {
    if self.stage == Stage::Draining
      && self.core.active_local_streams() == 0
      && self.core.active_peer_streams() == 0
      && self.queue.is_empty()
      && self.owes_goaway.is_none()
      && (!Ro::IS_CLIENT || self.owes_ping.is_none())
      && self.owing.is_empty()
      && self.core.is_shutdown_complete()
    {
      self.stage = Stage::Closing;
      self.ka_state = KeepAliveState::Off;
      self.owes_ping = None;
      self.handshake.stop();
      self.idle.stop();
      self.conn_window_clock.stop();
      self.drain.stop();
      self.max_age.stop();
      self.request_head.stop();
      self.request_head_stream = None;
      self.frame_or_block_completed = false;
    }
    self.maybe_transition_closing_to_closed();
  }

  /// Moves `Closing` to `Closed` once every outbound octet has been exposed and no control frame
  /// remains queued.
  pub(crate) fn maybe_transition_closing_to_closed(&mut self) {
    if self.stage == Stage::Closing
      && self.out.is_empty()
      && self.exposed >= self.out.taken()
      && self.owes_goaway.is_none()
      && self.owing.is_empty()
      && self.core.poll_transmit().is_none()
    {
      self.stage = Stage::Closed;
      self.stop_all_connection_clocks();
    }
  }

  /// Fails one stream during a call without an `on` callback; `deadline()` becomes `last_now`.
  pub(crate) fn fail_stream_deferred(
    &mut self,
    key: StreamKey,
    kind: ErrorKind,
    end: End,
    code: Option<Reason>,
    cause: Option<InvalidHead>,
    send_reset: Option<Reason>,
  ) {
    let class = match self.streams.get(key) {
      Some(slot) if !slot.is_terminated() && !slot.is_complete() => self.class(slot, end),
      _ => return,
    };
    let fault = Fault::new(kind, class, code);
    let id = self.streams.id(key);
    let mut need_owing = false;
    let mut discard_total = 0u64;
    let mut queue_pending = false;

    if let Some(slot) = self.streams.get_mut(key) {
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

      if !slot.flag(FLAG_RELEASED) {
        slot.pending_failure = Some(PendingFailure { fault, cause });
        if !slot.flag(FLAG_IN_PENDING_FAILURES) {
          slot.set_flag(FLAG_IN_PENDING_FAILURES, true);
          queue_pending = true;
        }
        if !Ro::IS_CLIENT {
          slot.head.clear();
        }
      } else {
        slot.head.clear();
      }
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
    if queue_pending {
      let _ = self.pending_failures.push(key);
    }
    self.try_retire(key);
  }

  /// Fails the whole connection with `Internal` on outbound memory exhaustion.
  pub(crate) fn fail_no_memory(&mut self) {
    self.silence();
    self
      .refuse_reason
      .get_or_insert_with(|| Fault::new(ErrorKind::Closed, RetryClass::Unprocessed, None));
    let conn_fault = Fault::new(ErrorKind::Internal, RetryClass::Unknown, None);
    self.fatal_fault = Some(conn_fault);
    self.fatal_fault_due = true;
    self.owes_goaway = None;
    self.owes_ping = None;
    self.stop_all_connection_clocks();

    self.fail_all_live_deferred(ErrorKind::Internal, End::Silent { transport: false });
    self.clear_aux_lists_after_silence();
  }

  /// Ends the connection after a core call in `settle` or `fill` returned `Error::Protocol(code)`.
  pub(crate) fn fail_protocol_no_on(&mut self, now: Option<Instant>, code: H2Error) {
    let kind = if code == H2Error::InternalError {
      ErrorKind::Internal
    } else {
      ErrorKind::Protocol
    };
    let conn_fault = Fault::new(kind, RetryClass::Unknown, None);
    self
      .refuse_reason
      .get_or_insert_with(|| Fault::new(ErrorKind::Closed, RetryClass::Unprocessed, None));
    self.fatal_fault = Some(conn_fault);
    self.fatal_fault_due = true;
    if self.stage != Stage::Closed {
      self.stage = Stage::Closing;
    }
    self.owes_goaway = None;
    self.owes_ping = None;
    self.ka_state = KeepAliveState::Off;
    self.handshake.stop();
    self.idle.stop();
    self.drain.stop();
    self.max_age.stop();
    self.request_head.stop();
    self.request_head_stream = None;
    self.frame_or_block_completed = false;
    self.conn_window_clock.stop();

    self.fail_all_live_deferred(kind, End::Other);
    self.queue_clear();
    self.ended.drop_front(self.ended.len());
    self.hungry.drop_front(self.hungry.len());

    if self.stage != Stage::Closed {
      let _ = self.drain_core_tx();
      if let Some(now) = now {
        self.update_conn_write_clock(now);
        self.clocks.note(self.conn_write.end());
      }
    }
  }

  fn fail_all_live_deferred(&mut self, kind: ErrorKind, end: End) {
    let limit = self.max_slot_index;
    for idx in 0..limit {
      let Some(key) = self.streams.at(idx) else {
        continue;
      };
      self.fail_stream_deferred(key, kind, end, None, None, None);
    }
  }

  pub(crate) fn clear_aux_lists_after_silence(&mut self) {
    self.queue_clear();
    self.owing.drop_front(self.owing.len());
    self.hungry.drop_front(self.hungry.len());
    self.ended.drop_front(self.ended.len());
    self.round_discards.drop_front(self.round_discards.len());
    self.round_looks.drop_front(self.round_looks.len());
    self.round_attaches.drop_front(self.round_attaches.len());
    self
      .early_priorities
      .drop_front(self.early_priorities.len());
    self.head_builder.clear();
    self.head_stream = None;
    self.head_fields = 0;
    self.head_bytes = 0;
    self.head_over_limit = false;
    self.head_saw_authority = false;
    self.head_saw_scheme = false;
    self.pending_end_headers = 0;
    self.defer_open = false;
    #[cfg(feature = "net")]
    {
      self.deferred_refusal_releases = 0;
    }
  }

  /// Clears [`defer_open`](Self::defer_open) and any deferred refusal-retry releases without
  /// settling queued requests.
  #[cfg(feature = "net")]
  pub(crate) fn clear_defer_open(&mut self) {
    self.defer_open = false;
    self.deferred_refusal_releases = 0;
  }

  /// Clears [`defer_open`](Self::defer_open), applies deferred refusal-retry turns, and settles
  /// queued requests and clocks.
  #[cfg(feature = "net")]
  pub(crate) fn resume_open(&mut self, now: Instant) {
    if !self.defer_open {
      return;
    }
    self.defer_open = false;
    let releases = std::mem::take(&mut self.deferred_refusal_releases);
    if self.stage == Stage::Closed {
      return;
    }
    self.last_now = now;
    for _ in 0..releases {
      if !self.on_non_refused_stream_ended_now() {
        break;
      }
    }
    self.settle(Some(now));
    self.update_conn_write_clock(now);
    self.update_conn_window_clock(now);
    self.update_idle_clock(now);
    self.update_request_head_clock(now);
  }
}

pub(crate) enum DrainResult {
  Empty,
  Drained,
  NoMemory,
}

pub(crate) enum GoAwayStep {
  None,
  Done,
  Blocked,
  Fatal,
}

enum OwingStep {
  Progress,
  Blocked,
  Fatal,
}

enum TrailerOutcome {
  Sent,
  WouldBlock,
  DoneOrFailed,
  Fatal,
}

/// Smallest `n >= 1_024` such that `(out_len + 9) + n` is a multiple of `record`.
pub(crate) fn record_bound(out_len: usize, record: usize) -> usize {
  let p = out_len.saturating_add(FRAME_HEADER_LEN);
  let min_end = p.saturating_add(MIN_FRAME_BURST_LEFT);
  let rem = min_end.checked_rem(record).unwrap_or(0);
  let target = if rem == 0 {
    min_end
  } else {
    min_end.saturating_add(record.saturating_sub(rem))
  };
  target.saturating_sub(p)
}

/// Passes `total` octets to `core.discard_data` in `u32` chunks.
pub(crate) fn discard_data_u64<Ro: h2_proto::Role, A: Allocator>(
  core: &mut Connection<Ro, A>,
  id: StreamId,
  mut total: u64,
) {
  while total > 0 {
    let part = u32::try_from(total).unwrap_or(u32::MAX);
    let _ = core.discard_data(id, part);
    total = total.saturating_sub(u64::from(part));
  }
}

/// Passes `total` octets to `core.release_data` in `u32` chunks.
pub(crate) fn release_data_u64<Ro: h2_proto::Role, A: Allocator>(
  core: &mut Connection<Ro, A>,
  id: StreamId,
  mut total: u64,
) {
  while total > 0 {
    let part = u32::try_from(total).unwrap_or(u32::MAX);
    let _ = core.release_data(id, part);
    total = total.saturating_sub(u64::from(part));
  }
}
