//! Engine-side RFC 9297 HTTP/3 datagram state, bounded per-stream queues, round-robin
//! scheduling, and QUIC/HTTP/3 counter synchronization.

use crate::{
  engine::{
    Conn,
    h3::Scratch,
    stream::{EV_DATAGRAM, TxState},
    types::{DatagramError, Stage, Stats},
  },
  quic::{QuicBytes, SendDatagramError, h3_stream_id},
};
use core::time::Duration;
use fulmar_proto::Bytes;
use h3_proto::{Error as H3ProtoError, Role};
use std::{collections::VecDeque, time::Instant};

/// Fixed per-entry accounting overhead added to each queued datagram payload length.
pub(crate) const ENTRY_OVERHEAD: usize = 64;

/// Maximum time `STREAM(FIN)` waits behind queued QUIC datagrams before going out anyway.
const DATAGRAM_FINISH_TIMEOUT: Duration = Duration::from_secs(2);

/// Returns whether `:protocol` names an HTTP/3 datagram-capable Extended CONNECT protocol
/// (`"connect-udp"` or `"connect-ip"`, ASCII case-insensitive).
#[inline]
pub(crate) fn is_datagram_protocol(protocol: Option<&str>) -> bool {
  protocol
    .is_some_and(|p| p.eq_ignore_ascii_case("connect-udp") || p.eq_ignore_ascii_case("connect-ip"))
}

/// Immediate datagram sendability for one stream, distinguishing "not known yet" from "never".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaySend {
  Max(usize),
  NotYet,
  Never,
  Closed,
}

/// Per-connection HTTP/3 datagram scheduler and counter sync state, allocated only when
/// `Limits::datagram_buffer` is nonzero.
pub(crate) struct ConnDatagrams {
  pub(crate) ring: VecDeque<u32>,
  pub(crate) arrived: bool,
  pub(crate) blocked: bool,
  pub(crate) max: Option<usize>,
  pub(crate) agreed: bool,
  pub(crate) peer_settings_seen: bool,
  pub(crate) rx_seen: u64,
  pub(crate) tx_seen: u64,
  pub(crate) rx_taken: u64,
  pub(crate) empty_send_space: usize,
  pub(crate) tx_queued: u64,
  pub(crate) yield_to_streams: bool,
  pub(crate) single_next: bool,
  pub(crate) finish_waiters: Vec<(u32, u64, Instant)>,
}

impl ConnDatagrams {
  pub(crate) fn new(empty_send_space: usize) -> Self {
    Self {
      ring: VecDeque::new(),
      arrived: false,
      blocked: false,
      max: None,
      agreed: false,
      peer_settings_seen: false,
      rx_seen: 0,
      tx_seen: 0,
      rx_taken: 0,
      empty_send_space,
      tx_queued: 0,
      yield_to_streams: false,
      single_next: false,
      finish_waiters: Vec::new(),
    }
  }
}

/// Per-stream inbound and outbound datagram queues, allocated lazily on first datagram.
#[derive(Default)]
pub(crate) struct StreamDatagrams {
  pub(crate) out: VecDeque<Bytes>,
  pub(crate) out_bytes: usize,
  pub(crate) in_q: VecDeque<Bytes>,
  pub(crate) in_bytes: usize,
  pub(crate) on_ring: bool,
}

impl StreamDatagrams {
  fn pop_out(&mut self) -> (Option<Bytes>, bool) {
    let item = self.out.pop_front();
    if let Some(ref b) = item {
      self.out_bytes = self
        .out_bytes
        .saturating_sub(b.len().saturating_add(ENTRY_OVERHEAD));
    }
    let more = !self.out.is_empty();
    self.on_ring = more;
    (item, more)
  }
}

/// Appends `payload` to `queue` bounded by `limit` (each entry counts as `len + 64`),
/// evicting the oldest entries first and returning how many entries were dropped.
fn push_bounded(
  queue: &mut VecDeque<Bytes>,
  used: &mut usize,
  payload: Bytes,
  limit: usize,
) -> u64 {
  let weight = payload.len().saturating_add(ENTRY_OVERHEAD);
  let mut dropped = 0u64;
  while !queue.is_empty() && used.saturating_add(weight) > limit {
    if let Some(old) = queue.pop_front() {
      *used = used.saturating_sub(old.len().saturating_add(ENTRY_OVERHEAD));
      dropped = dropped.saturating_add(1);
    }
  }
  if used.saturating_add(weight) <= limit {
    *used = used.saturating_add(weight);
    queue.push_back(payload);
  } else {
    dropped = dropped.saturating_add(1);
  }
  dropped
}

impl<Ro: Role> Conn<Ro> {
  pub(crate) fn may_send_datagram(&self, slot: u32) -> MaySend {
    let Some(s) = self.streams.get(slot) else {
      return MaySend::Closed;
    };
    if self.datagrams.is_none() || !s.takes_datagrams {
      return MaySend::Never;
    }
    if matches!(self.stage, Stage::Closing | Stage::Closed)
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
      || s.raw.end
      || matches!(
        s.tx,
        TxState::Idle | TxState::Ending | TxState::Sent | TxState::Done | TxState::Held(_)
      )
    {
      return MaySend::Closed;
    }
    let Some(id) = s.id else {
      return MaySend::NotYet;
    };
    let h3_id = h3_stream_id(id);
    match self.core.start_datagram(h3_id, 0) {
      Ok(_) => self
        .core
        .max_datagram_payload_size(h3_id)
        .map_or(MaySend::Closed, MaySend::Max),
      Err(H3ProtoError::WouldBlock) => MaySend::NotYet,
      Err(H3ProtoError::DatagramUnsupported | H3ProtoError::DatagramTooLarge) => MaySend::Never,
      Err(_) => MaySend::Closed,
    }
  }

  pub(crate) fn send_datagram(
    &mut self,
    slot: u32,
    payload: Bytes,
    sc: &mut Scratch<'_>,
  ) -> Result<(), DatagramError> {
    // Sending never waits. What does not go out now lies in the queue of its tunnel, and when
    // that is full its oldest one goes.
    match self.may_send_datagram(slot) {
      MaySend::Never => return Err(DatagramError::Unsupported),
      MaySend::Closed => return Err(DatagramError::Closed),
      MaySend::Max(limit) if payload.len() > limit => return Err(DatagramError::TooLarge),
      MaySend::Max(_) | MaySend::NotYet => {}
    }
    let limit = sc.limits.datagram_buffer();
    let Some(s) = self.streams.get_mut(slot) else {
      return Err(DatagramError::Closed);
    };
    let sdg = s
      .datagrams
      .get_or_insert_with(|| Box::new(StreamDatagrams::default()));
    let dropped = push_bounded(&mut sdg.out, &mut sdg.out_bytes, payload, limit);
    sc.stats.http_datagrams_dropped_out =
      sc.stats.http_datagrams_dropped_out.saturating_add(dropped);
    if !sdg.on_ring {
      sdg.on_ring = true;
      if let Some(cdg) = self.datagrams.as_deref_mut() {
        cdg.ring.push_back(slot);
      }
    }
    self.fresh = true;
    Ok(())
  }

  pub(crate) fn take_datagram(&mut self, slot: u32) -> Option<Bytes> {
    let sdg = self.streams.get_mut(slot)?.datagrams.as_deref_mut()?;
    let payload = sdg.in_q.pop_front()?;
    sdg.in_bytes = sdg
      .in_bytes
      .saturating_sub(payload.len().saturating_add(ENTRY_OVERHEAD));
    Some(payload)
  }

  pub(crate) fn sync_datagrams(&mut self, sc: &mut Scratch<'_>) {
    // How long one may be is looked at in every turn, and every tunnel hears when it changes.
    let Some(cdg) = self.datagrams.as_deref_mut() else {
      return;
    };
    let q = self.quic.stats();
    let (rx, tx) = (q.frame_rx.datagram, q.frame_tx.datagram);
    sc.stats.http_datagrams_in = sc
      .stats
      .http_datagrams_in
      .saturating_add(rx.saturating_sub(cdg.rx_seen));
    sc.stats.http_datagrams_out = sc
      .stats
      .http_datagrams_out
      .saturating_add(tx.saturating_sub(cdg.tx_seen));
    cdg.rx_seen = rx;
    cdg.tx_seen = tx;

    let max = self.quic.datagrams().max_size();
    let mut changed = false;
    if max != cdg.max {
      cdg.max = max;
      self
        .core
        .set_peer_max_datagram_size(max.map(|n| n.saturating_add(1)));
      changed = true;
    }
    let agreed = self.core.can_send_datagrams();
    if agreed != cdg.agreed {
      cdg.agreed = agreed;
      changed = true;
    }
    if self.core.peer_settings_received() && !cdg.peer_settings_seen {
      cdg.peer_settings_seen = true;
      changed = true;
    }
    if changed {
      if !cdg.ring.is_empty() {
        self.fresh = true;
      }
      for slot in self.streams.all_indices() {
        if self
          .streams
          .get(slot)
          .is_some_and(|s| s.takes_datagrams && s.id.is_some())
        {
          self.mark_stream(slot, EV_DATAGRAM);
        }
      }
    }
    if self.datagram_finish_ready(sc.now) {
      self.fresh = true;
    }
  }

  pub(crate) fn sync_datagrams_out(&mut self, stats: &mut Stats) {
    if let Some(cdg) = self.datagrams.as_deref_mut() {
      let tx = self.quic.stats().frame_tx.datagram;
      stats.http_datagrams_out = stats
        .http_datagrams_out
        .saturating_add(tx.saturating_sub(cdg.tx_seen));
      cdg.tx_seen = tx;
    }
  }

  pub(crate) fn read_datagrams(&mut self, sc: &mut Scratch<'_>) -> bool {
    let arrived = self
      .datagrams
      .as_deref_mut()
      .is_some_and(|cdg| core::mem::replace(&mut cdg.arrived, false));
    if !arrived {
      return false;
    }
    self.drain_datagrams_in(sc)
  }

  /// Drains any inbound QUIC datagrams buffered in `self.quic` into their tunnel queues.
  pub(crate) fn drain_datagrams_in(&mut self, sc: &mut Scratch<'_>) -> bool {
    if matches!(self.stage, Stage::Closing | Stage::Closed) {
      return false;
    }
    if let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.arrived = false;
    }
    let limit = sc.limits.datagram_buffer();
    let mut did = false;
    let mut failed = false;
    while let Some(frame) = self.quic.datagrams().recv() {
      did = true;
      if let Some(cdg) = self.datagrams.as_deref_mut() {
        cdg.rx_taken = cdg.rx_taken.saturating_add(1);
      }
      match self.core.handle_datagram(&frame) {
        Ok(Some(d)) => {
          let sid = d.stream_id().get();
          let payload = Bytes::from(d.payload().to_vec());
          if let Some(slot) = self.streams.slot_of_id(sid)
            && let Some(s) = self.streams.get_mut(slot)
            && !s.released
          {
            let sdg = s
              .datagrams
              .get_or_insert_with(|| Box::new(StreamDatagrams::default()));
            let dropped = push_bounded(&mut sdg.in_q, &mut sdg.in_bytes, payload, limit);
            sc.stats.http_datagrams_dropped_in =
              sc.stats.http_datagrams_dropped_in.saturating_add(dropped);
            self.mark_stream(slot, EV_DATAGRAM);
          } else {
            sc.stats.http_datagrams_dropped_in =
              sc.stats.http_datagrams_dropped_in.saturating_add(1);
          }
        }
        Ok(None) => {
          sc.stats.http_datagrams_dropped_in = sc.stats.http_datagrams_dropped_in.saturating_add(1);
        }
        Err(_) => {
          failed = true;
          break;
        }
      }
    }
    self.flush(sc);
    // What arrived or was handed over, and was thrown away here, is counted once, wherever that
    // happened.
    if !failed && let Some(cdg) = self.datagrams.as_deref_mut() {
      let quic_dropped = self
        .quic
        .stats()
        .frame_rx
        .datagram
        .saturating_sub(cdg.rx_taken);
      cdg.rx_taken = cdg.rx_taken.saturating_add(quic_dropped);
      sc.stats.http_datagrams_dropped_in = sc
        .stats
        .http_datagrams_dropped_in
        .saturating_add(quic_dropped);
    }
    did
  }

  fn finish_front_out(&mut self, slot: u32, count_dropped: bool, sc: &mut Scratch<'_>) {
    let (dropped, more) = self
      .streams
      .get_mut(slot)
      .and_then(|s| s.datagrams.as_deref_mut())
      .map_or((false, false), |sdg| {
        let (item, more) = sdg.pop_out();
        (item.is_some(), more)
      });
    if count_dropped && dropped {
      sc.stats.http_datagrams_dropped_out = sc.stats.http_datagrams_dropped_out.saturating_add(1);
    }
    if more && let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.ring.push_back(slot);
    }
  }

  /// Returns `true` when QUIC's outgoing datagram queue currently holds no datagrams.
  pub(crate) fn datagram_queue_empty(&mut self) -> bool {
    let Some(empty) = self.datagrams.as_deref().map(|cdg| cdg.empty_send_space) else {
      return true;
    };
    self.quic.datagrams().send_buffer_space() >= empty
  }

  pub(crate) fn serve_datagrams(&mut self, sc: &mut Scratch<'_>) -> bool {
    // The engine's queues decide who is next: one datagram for each tunnel that has some, in turn.
    // When any QUIC send stream is open, datagrams and stream octets take turns: at most two
    // datagrams lie in QUIC's queue at once, and it is not refilled until it has run empty and one
    // `poll_transmit` has run with it empty. Without open send streams, fill QUIC's 16 KiB buffer.
    let share = self.quic.streams().send_streams() > 0;
    if self
      .datagrams
      .as_deref()
      .is_none_or(|cdg| cdg.blocked || cdg.ring.is_empty() || (share && cdg.yield_to_streams))
    {
      return false;
    }
    let single = self
      .datagrams
      .as_deref_mut()
      .is_some_and(|cdg| core::mem::replace(&mut cdg.single_next, false));
    let cap = share.then_some(if single { 1u64 } else { 2u64 });
    let empty_space = self
      .datagrams
      .as_deref()
      .map_or(0, |cdg| cdg.empty_send_space);
    let sent = self.quic.stats().frame_tx.datagram;
    let mut in_quic = if self.quic.datagrams().send_buffer_space() >= empty_space {
      if let Some(cdg) = self.datagrams.as_deref_mut() {
        cdg.tx_queued = sent;
      }
      0u64
    } else {
      self
        .datagrams
        .as_deref()
        .map_or(0, |cdg| cdg.tx_queued.saturating_sub(sent))
    };
    if let Some(limit) = cap
      && in_quic >= limit
    {
      if let Some(cdg) = self.datagrams.as_deref_mut() {
        cdg.yield_to_streams = true;
      }
      return false;
    }
    let mut moved = false;
    let mut deferred = Vec::new();
    while let Some(slot) = self
      .datagrams
      .as_deref_mut()
      .and_then(|cdg| cdg.ring.pop_front())
    {
      let Some((id, payload_len)) = self.streams.get(slot).and_then(|s| {
        let len = s.datagrams.as_deref()?.out.front()?.len();
        Some((s.id, len))
      }) else {
        if let Some(sdg) = self
          .streams
          .get_mut(slot)
          .and_then(|s| s.datagrams.as_deref_mut())
        {
          sdg.on_ring = false;
        }
        continue;
      };
      let Some(id) = id else {
        deferred.push(slot);
        continue;
      };
      match self.core.start_datagram(h3_stream_id(id), payload_len) {
        Ok(start) => {
          let hdr = start.header();
          let Some(payload) = self
            .streams
            .get(slot)
            .and_then(|s| s.datagrams.as_deref()?.out.front().cloned())
          else {
            continue;
          };
          let mut buf = Vec::with_capacity(hdr.len().saturating_add(payload.len()));
          buf.extend_from_slice(hdr);
          buf.extend_from_slice(&payload);
          if self.quic.datagrams().send_buffer_space() >= empty_space {
            let sent = self.quic.stats().frame_tx.datagram;
            if let Some(cdg) = self.datagrams.as_deref_mut() {
              cdg.tx_queued = sent;
            }
            in_quic = 0;
          }
          match self.quic.datagrams().send(QuicBytes::from(buf), false) {
            Ok(()) => {
              if let Some(cdg) = self.datagrams.as_deref_mut() {
                cdg.tx_queued = cdg.tx_queued.saturating_add(1);
              }
              in_quic = in_quic.saturating_add(1);
              moved = true;
              self.finish_front_out(slot, false, sc);
              if let Some(limit) = cap
                && in_quic >= limit
              {
                if let Some(cdg) = self.datagrams.as_deref_mut() {
                  cdg.yield_to_streams = true;
                }
                break;
              }
            }
            Err(SendDatagramError::Blocked(_)) => {
              if let Some(cdg) = self.datagrams.as_deref_mut() {
                cdg.blocked = true;
                cdg.ring.push_front(slot);
              }
              break;
            }
            Err(_) => self.finish_front_out(slot, true, sc),
          }
        }
        Err(H3ProtoError::WouldBlock) => {
          if let Some(cdg) = self.datagrams.as_deref_mut() {
            cdg.ring.push_front(slot);
          }
          break;
        }
        Err(H3ProtoError::DatagramTooLarge) => self.finish_front_out(slot, true, sc),
        Err(_) => {
          self.drop_out_datagrams(slot, sc);
          self.mark_stream(slot, EV_DATAGRAM);
        }
      }
    }
    if let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.ring.extend(deferred);
    }
    moved
  }

  /// Moves queued outbound datagrams for `slot` alone into QUIC's send buffer before closing its
  /// send half, stopping on backpressure or protocol refusal.
  fn flush_slot_datagrams(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    if self.datagrams.as_deref().is_none_or(|cdg| cdg.blocked) {
      return;
    }
    let empty_space = self
      .datagrams
      .as_deref()
      .map_or(0, |cdg| cdg.empty_send_space);
    while let Some((id, payload_len)) = self.streams.get(slot).and_then(|s| {
      let len = s.datagrams.as_deref()?.out.front()?.len();
      Some((s.id?, len))
    }) {
      match self.core.start_datagram(h3_stream_id(id), payload_len) {
        Ok(start) => {
          let hdr = start.header();
          let Some(payload) = self
            .streams
            .get(slot)
            .and_then(|s| s.datagrams.as_deref()?.out.front().cloned())
          else {
            break;
          };
          let mut buf = Vec::with_capacity(hdr.len().saturating_add(payload.len()));
          buf.extend_from_slice(hdr);
          buf.extend_from_slice(&payload);
          if self.quic.datagrams().send_buffer_space() >= empty_space {
            let sent = self.quic.stats().frame_tx.datagram;
            if let Some(cdg) = self.datagrams.as_deref_mut() {
              cdg.tx_queued = sent;
            }
          }
          match self.quic.datagrams().send(QuicBytes::from(buf), false) {
            Ok(()) => {
              if let Some(cdg) = self.datagrams.as_deref_mut() {
                cdg.tx_queued = cdg.tx_queued.saturating_add(1);
              }
              if let Some(sdg) = self
                .streams
                .get_mut(slot)
                .and_then(|s| s.datagrams.as_deref_mut())
              {
                let _ = sdg.pop_out();
              }
            }
            Err(SendDatagramError::Blocked(_)) => {
              if let Some(cdg) = self.datagrams.as_deref_mut() {
                cdg.blocked = true;
              }
              break;
            }
            Err(_) => {
              if let Some(sdg) = self
                .streams
                .get_mut(slot)
                .and_then(|s| s.datagrams.as_deref_mut())
                && sdg.pop_out().0.is_some()
              {
                sc.stats.http_datagrams_dropped_out =
                  sc.stats.http_datagrams_dropped_out.saturating_add(1);
              }
            }
          }
        }
        Err(H3ProtoError::DatagramTooLarge) => {
          if let Some(sdg) = self
            .streams
            .get_mut(slot)
            .and_then(|s| s.datagrams.as_deref_mut())
            && sdg.pop_out().0.is_some()
          {
            sc.stats.http_datagrams_dropped_out =
              sc.stats.http_datagrams_dropped_out.saturating_add(1);
          }
        }
        Err(_) => break,
      }
    }
  }

  /// Flushes queued HTTP datagrams for `slot` into QUIC before `h3-proto` closes its send side,
  /// drops any remainder that did not fit, and arms a watermark so `STREAM(FIN)` waits until QUIC
  /// has transmitted those queued datagrams.
  pub(crate) fn flush_datagrams_for_finish(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    if self
      .streams
      .get(slot)
      .and_then(|s| s.datagrams.as_deref())
      .is_some_and(|sdg| !sdg.out.is_empty())
    {
      self.flush_slot_datagrams(slot, sc);
    }
    self.drop_out_datagrams(slot, sc);
    let takes_dg = self.streams.get(slot).is_some_and(|s| s.takes_datagrams);
    if takes_dg
      && let Some(empty) = self.datagrams.as_deref().map(|cdg| cdg.empty_send_space)
      && self.quic.datagrams().send_buffer_space() < empty
      && let Some(cdg) = self.datagrams.as_deref_mut()
    {
      let target = cdg.tx_queued;
      let deadline = sc
        .now
        .checked_add(DATAGRAM_FINISH_TIMEOUT)
        .unwrap_or(sc.now);
      let arm = if let Some(entry) = cdg.finish_waiters.iter_mut().find(|(s, _, _)| *s == slot) {
        entry.1 = target;
        entry.2
      } else {
        cdg.finish_waiters.push((slot, target, deadline));
        deadline
      };
      self.note_next_opt(Some(arm));
    }
  }

  /// Clears any pending post-datagram `STREAM(FIN)` wait for `slot`.
  pub(crate) fn clear_datagram_finish_waiter(&mut self, slot: u32) {
    if let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.finish_waiters.retain(|&(s, _, _)| s != slot);
    }
  }

  /// Earliest deadline across any stream waiting to send `STREAM(FIN)` behind queued datagrams.
  pub(crate) fn datagram_finish_deadline(&self) -> Option<Instant> {
    self
      .datagrams
      .as_deref()?
      .finish_waiters
      .iter()
      .map(|&(_, _, deadline)| deadline)
      .min()
  }

  /// Returns `true` while `slot`'s `STREAM(FIN)` must wait for previously queued QUIC datagrams to
  /// leave QUIC's outgoing queue, clearing the waiter once ready or after 2 seconds.
  pub(crate) fn datagram_finish_blocked(&mut self, slot: u32, now: Instant) -> bool {
    let Some((empty, target, deadline)) = self.datagrams.as_deref().and_then(|cdg| {
      cdg
        .finish_waiters
        .iter()
        .find(|&&(s, _, _)| s == slot)
        .map(|&(_, target, deadline)| (cdg.empty_send_space, target, deadline))
    }) else {
      return false;
    };
    let sent = self.quic.stats().frame_tx.datagram;
    if now >= deadline || sent >= target || self.quic.datagrams().send_buffer_space() >= empty {
      self.clear_datagram_finish_waiter(slot);
      false
    } else {
      true
    }
  }

  /// Returns `true` if any stream waiting to transmit `STREAM(FIN)` after queued datagrams is now
  /// unblocked (or past its 2-second wait deadline).
  pub(crate) fn datagram_finish_ready(&mut self, now: Instant) -> bool {
    let Some(empty) = self
      .datagrams
      .as_deref()
      .and_then(|cdg| (!cdg.finish_waiters.is_empty()).then_some(cdg.empty_send_space))
    else {
      return false;
    };
    if self.quic.datagrams().send_buffer_space() >= empty {
      return true;
    }
    let sent = self.quic.stats().frame_tx.datagram;
    self.datagrams.as_deref().is_some_and(|cdg| {
      cdg
        .finish_waiters
        .iter()
        .any(|&(_, target, deadline)| now >= deadline || sent >= target)
    })
  }

  pub(crate) fn drop_out_datagrams(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let dropped = self
      .streams
      .get_mut(slot)
      .and_then(|s| s.datagrams.as_deref_mut())
      .map_or(0u64, |sdg| {
        let n = sdg.out.len() as u64;
        sdg.out.clear();
        sdg.out_bytes = 0;
        sdg.on_ring = false;
        n
      });
    if let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.ring.retain(|&entry| entry != slot);
    }
    sc.stats.http_datagrams_dropped_out =
      sc.stats.http_datagrams_dropped_out.saturating_add(dropped);
  }

  pub(crate) fn drop_in_datagrams(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let dropped = self
      .streams
      .get_mut(slot)
      .and_then(|s| s.datagrams.as_deref_mut())
      .map_or(0u64, |sdg| {
        let n = sdg.in_q.len() as u64;
        sdg.in_q.clear();
        sdg.in_bytes = 0;
        n
      });
    sc.stats.http_datagrams_dropped_in = sc.stats.http_datagrams_dropped_in.saturating_add(dropped);
  }
}
