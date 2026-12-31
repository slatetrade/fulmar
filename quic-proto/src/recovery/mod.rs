//! QUIC loss detection, round-trip estimation, ECN validation, congestion
//! control, and pacing (RFC 9002, RFC 9000 §13.4.2, RFC 9438).

pub(crate) mod congestion;
pub(crate) mod pace;

use core::time::Duration;
use std::alloc::{Allocator, Global};

use crate::{
  error::{NoMemory, TransportError},
  frame::{AckFrame, AckRange, EcnCounts},
  limits::{Limits, PACKET_RECORD_BYTES},
  received::Space,
  ring::Ring,
  time::Time,
};

use self::{
  congestion::Congestion,
  pace::{Pacer, duration_from_ns},
};

/// Initial maximum datagram payload size in octets (RFC 9000 §14.1).
pub(crate) const INITIAL_DATAGRAM: u64 = 1_200;

/// Initial smoothed RTT before the first sample (RFC 9002 §6.2.2).
pub(crate) const INITIAL_RTT: Duration = Duration::from_millis(333);

/// Initial RTT variance before the first sample (half of 333 ms).
pub(crate) const INITIAL_RTT_VAR: Duration = Duration::from_nanos(166_500_000);

/// Default peer maximum ACK delay (RFC 9000 §18.2).
pub(crate) const DEFAULT_PEER_MAX_ACK_DELAY: Duration = Duration::from_millis(25);

const GRANULARITY: Duration = Duration::from_millis(1);
const PACKET_THRESHOLD: u64 = 3;
const MAX_PTO_BACKOFF: u8 = 16;
const MIN_ITEM_ROOM: usize = 32;
const PERSISTENT_CONGESTION_THRESHOLD: u32 = 3;
const ECN_MAX_PTOS_WITHOUT_ACK: u8 = 3;

const FLAG_ELICITING: u8 = 1 << 0;
const FLAG_IN_FLIGHT: u8 = 1 << 1;
const FLAG_ECN: u8 = 1 << 2;
const FLAG_PATH_PROBE: u8 = 1 << 3;
const FLAG_CURRENT_PATH: u8 = 1 << 4;
const FLAG_SETTLED: u8 = 1 << 5;
const FLAG_JUST_ACKED: u8 = 1 << 6;
const FLAG_JUST_LOST: u8 = 1 << 7;

/// Per-packet record stored in flight (24 octets).
#[derive(Debug, Copy, Clone, Default)]
struct Packet {
  number: u64,
  at: Time,
  first_item: u32,
  items: u8,
  flags: u8,
  size: u16,
}

const _: () = assert!(size_of::<Packet>() == PACKET_RECORD_BYTES);

impl Packet {
  #[inline]
  const fn has(self, flag: u8) -> bool {
    (self.flags & flag) != 0
  }
}

/// Outcome delivered once per tracked item when its packet is resolved.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Fate {
  /// The packet (or its key space) was acknowledged or discarded.
  Acked,
  /// The packet was declared lost, evicted, retried, or stolen for a probe.
  Lost,
}

/// Metadata for a transmitted packet recorded by [`Recovery::sent`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Sent {
  /// Protected QUIC packet length in octets.
  pub(crate) size: u16,
  /// Whether the packet contained at least one ack-eliciting frame.
  pub(crate) eliciting: bool,
  /// Whether the packet contained a `PADDING` frame.
  pub(crate) padded: bool,
  /// Whether the packet was sent with an ECT(0) IP marking.
  pub(crate) ecn: bool,
  /// Whether this packet is an MTU / path probe (loss ignored by congestion).
  pub(crate) path_probe: bool,
}

/// Transmission permission returned by [`Recovery::room`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Room {
  /// Up to `n` octets may be placed in flight.
  Octets(u64),
  /// Blocked by the congestion window.
  Window,
  /// Blocked by the pacer until the returned timestamp.
  Pace(Time),
  /// Blocked by ring capacity or memory exhaustion.
  Full,
}

/// Connection-level handshake and amplification state consulted by the clock.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct View {
  /// `true` for the client endpoint, `false` for the server.
  pub(crate) client: bool,
  /// `true` once the handshake is confirmed (RFC 9001 §4.1.2).
  pub(crate) confirmed: bool,
  /// Whether send keys are currently installed for `[Initial, Handshake, Data]`.
  pub(crate) keys: [bool; 3],
  /// Earliest time unsent frames have been waiting in `[Initial, Handshake]`.
  pub(crate) waiting: [Option<Time>; 2],
  /// Timestamp of the last datagram received from the peer.
  pub(crate) heard: Time,
  /// `false` while an unvalidated server is blocked by the 3x amplification cap.
  pub(crate) may_send: bool,
}

/// Number of PTO probe packets owed in each packet number space.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub(crate) struct Owed {
  counts: [u8; 3],
}

impl Owed {
  /// No probes owed in any space.
  pub(crate) const NONE: Self = Self { counts: [0, 0, 0] };

  /// Returns the number of probes owed in `space`.
  #[inline]
  pub(crate) const fn get(self, space: Space) -> u8 {
    let [init, hs, data] = self.counts;
    match space {
      Space::Initial => init,
      Space::Handshake => hs,
      Space::Data => data,
    }
  }

  /// Returns `true` if no probes are owed in any space.
  #[inline]
  pub(crate) const fn is_empty(self) -> bool {
    let [init, hs, data] = self.counts;
    init == 0 && hs == 0 && data == 0
  }
}

/// Per-space in-flight tracking state.
struct InSpace<T, A: Allocator> {
  packets: Ring<Packet, A>,
  items: Ring<T, A>,
  items_head: u32,
  items_tail: u32,
  pending_first: u32,
  pending_items: u8,
  next: u64,
  largest_acked: Option<u64>,
  last_eliciting: Option<Time>,
  loss_at: Option<Time>,
  eliciting: u32,
  skipped: Option<u64>,
  quiet: Option<(u64, Time, bool)>,
  marked: u64,
  counted: EcnCounts,
}

impl<T: Copy + Default, A: Allocator> InSpace<T, A> {
  fn new_in(pkt_cap: usize, item_cap: usize, alloc_pkt: A, alloc_item: A) -> Self {
    Self {
      packets: Ring::new_in(pkt_cap, alloc_pkt),
      items: Ring::new_in(item_cap, alloc_item),
      items_head: 0,
      items_tail: 0,
      pending_first: 0,
      pending_items: 0,
      next: 0,
      largest_acked: None,
      last_eliciting: None,
      loss_at: None,
      eliciting: 0,
      skipped: None,
      quiet: None,
      marked: 0,
      counted: EcnCounts::ZERO,
    }
  }

  fn upper_bound(&self, target: u64) -> usize {
    let (mut lo, mut hi) = (0usize, self.packets.len());
    while lo < hi {
      let mid = lo.saturating_add(hi.saturating_sub(lo) >> 1);
      if self.packets.get(mid).is_some_and(|p| p.number <= target) {
        lo = mid.saturating_add(1);
      } else {
        hi = mid;
      }
    }
    lo
  }

  fn settle_packet_items(&self, pkt: Packet, fate: Fate, settle: &mut impl FnMut(T, Fate)) {
    let base = pkt.first_item.wrapping_sub(self.items_head) as usize;
    for k in 0..usize::from(pkt.items) {
      if let Some(&item) = self.items.get(base.saturating_add(k)) {
        settle(item, fate);
      }
    }
  }

  fn drain_settled(&mut self) {
    while self.packets.get(0).is_some_and(|p| p.has(FLAG_SETTLED)) {
      let _ = self.packets.pop_front();
    }
    let target_head = match self.packets.get(0) {
      Some(front) => front.first_item,
      None if self.pending_items > 0 => self.pending_first,
      None => self.items_tail,
    };
    for _ in 0..(target_head.wrapping_sub(self.items_head) as usize) {
      if self.items.pop_front().is_none() {
        break;
      }
    }
    self.items_head = target_head;
  }

  fn clear_with_fate(&mut self, fate: Fate, settle: &mut impl FnMut(T, Fate)) -> u64 {
    let mut removed_in_flight = 0u64;
    for idx in 0..self.packets.len() {
      if let Some(&pkt) = self.packets.get(idx)
        && !pkt.has(FLAG_SETTLED)
      {
        self.settle_packet_items(pkt, fate, settle);
        if pkt.has(FLAG_IN_FLIGHT) && pkt.has(FLAG_CURRENT_PATH) {
          removed_in_flight = removed_in_flight.saturating_add(u64::from(pkt.size));
        }
      }
    }
    let base = self.pending_first.wrapping_sub(self.items_head) as usize;
    for k in 0..usize::from(self.pending_items) {
      if let Some(&item) = self.items.get(base.saturating_add(k)) {
        settle(item, fate);
      }
    }
    self.pending_items = 0;
    while self.packets.pop_front().is_some() {}
    while self.items.pop_front().is_some() {}
    self.items_head = self.items_tail;
    self.eliciting = 0;
    self.last_eliciting = None;
    self.loss_at = None;
    self.quiet = None;
    removed_in_flight
  }
}

/// QUIC loss recovery, RTT estimation, ECN validation, congestion control, and
/// pacing state across all three packet number spaces.
pub(crate) struct Recovery<T: Copy + Default, A: Allocator = Global> {
  spaces: [InSpace<T, A>; 3],
  client: bool,
  datagram: u64,
  peer_max_ack_delay: Duration,
  in_flight: u64,
  has_sent: bool,
  has_rtt_sample: bool,
  first_rtt_sample: Option<Time>,
  latest_rtt: Duration,
  min_rtt: Duration,
  smoothed_rtt: Duration,
  rtt_var: Duration,
  pto_count: u8,
  handshake_acked: bool,
  ecn_capable: bool,
  ecn_validated: bool,
  ecn_pto_count: u8,
  last_now: Option<Time>,
  congestion: Congestion,
  pace: Pacer,
}

impl<T: Copy + Default> Recovery<T, Global> {
  /// Creates a lazily growing recovery instance on the global allocator.
  pub(crate) fn new(client: bool, limits: Limits) -> Self {
    Self::new_in(client, limits, Global)
  }
}

impl<T: Copy + Default, A: Allocator + Clone> Recovery<T, A> {
  /// Creates a lazily growing recovery instance backed by `alloc`.
  pub(crate) fn new_in(client: bool, limits: Limits, alloc: A) -> Self {
    let (hs_p, hs_i) = (limits.handshake_packet_cap(), limits.handshake_item_cap());
    let (d_p, d_i) = (limits.max_packets_in_flight(), limits.data_item_cap());
    Self {
      spaces: [
        InSpace::new_in(hs_p, hs_i, alloc.clone(), alloc.clone()),
        InSpace::new_in(hs_p, hs_i, alloc.clone(), alloc.clone()),
        InSpace::new_in(d_p, d_i, alloc.clone(), alloc),
      ],
      client,
      datagram: INITIAL_DATAGRAM,
      peer_max_ack_delay: DEFAULT_PEER_MAX_ACK_DELAY,
      in_flight: 0,
      has_sent: false,
      has_rtt_sample: false,
      first_rtt_sample: None,
      latest_rtt: Duration::ZERO,
      min_rtt: Duration::MAX,
      smoothed_rtt: INITIAL_RTT,
      rtt_var: INITIAL_RTT_VAR,
      pto_count: 0,
      handshake_acked: false,
      ecn_capable: true,
      ecn_validated: false,
      ecn_pto_count: 0,
      last_now: None,
      congestion: Congestion::new(limits.congestion(), INITIAL_DATAGRAM),
      pace: Pacer::new(INITIAL_DATAGRAM),
    }
  }

  /// Pre-allocates every packet and item ring up to `limits`.
  pub(crate) fn with_reserved(client: bool, limits: Limits, alloc: A) -> Result<Self, NoMemory> {
    let mut rec = Self::new_in(client, limits, alloc);
    for sp in &mut rec.spaces {
      sp.packets.take_all()?;
      sp.items.take_all()?;
    }
    Ok(rec)
  }
}

impl<T: Copy + Default, A: Allocator> Recovery<T, A> {
  #[inline]
  fn space(&self, space: Space) -> &InSpace<T, A> {
    let [init, hs, data] = &self.spaces;
    match space {
      Space::Initial => init,
      Space::Handshake => hs,
      Space::Data => data,
    }
  }

  #[inline]
  fn space_mut(&mut self, space: Space) -> &mut InSpace<T, A> {
    let [init, hs, data] = &mut self.spaces;
    match space {
      Space::Initial => init,
      Space::Handshake => hs,
      Space::Data => data,
    }
  }

  #[inline]
  fn record_now(&mut self, now: Time) {
    self.last_now = Some(self.last_now.map_or(now, |prev| prev.max(now)));
  }

  fn reset_path_state(&mut self) {
    self.in_flight = 0;
    self.has_rtt_sample = false;
    self.first_rtt_sample = None;
    self.latest_rtt = Duration::ZERO;
    self.min_rtt = Duration::MAX;
    self.smoothed_rtt = INITIAL_RTT;
    self.rtt_var = INITIAL_RTT_VAR;
    self.ecn_capable = true;
    self.ecn_validated = false;
    self.ecn_pto_count = 0;
    self.congestion.reset(self.datagram);
    self.pace.reset(self.datagram);
  }

  /// Returns the current smoothed RTT estimate.
  #[inline]
  pub(crate) const fn rtt(&self) -> Duration {
    self.smoothed_rtt
  }

  /// Returns the minimum observed RTT, or `None` before the first sample.
  #[inline]
  pub(crate) const fn min_rtt(&self) -> Option<Duration> {
    if self.has_rtt_sample {
      Some(self.min_rtt)
    } else {
      None
    }
  }

  /// Returns the current RTT variance estimate.
  #[inline]
  pub(crate) const fn rtt_var(&self) -> Duration {
    self.rtt_var
  }

  /// Returns the most recent RTT sample (zero before the first sample).
  #[inline]
  pub(crate) const fn latest_rtt(&self) -> Duration {
    self.latest_rtt
  }

  /// Returns the octets currently in flight on the active path.
  #[inline]
  pub(crate) const fn in_flight(&self) -> u64 {
    self.in_flight
  }

  /// Returns the current congestion window in octets.
  #[inline]
  pub(crate) const fn window(&self) -> u64 {
    self.congestion.window()
  }

  /// Returns whether outgoing packets on the current path should carry ECT(0).
  #[inline]
  pub(crate) const fn ecn_capable(&self) -> bool {
    self.ecn_capable
  }

  /// Returns the next packet number to be assigned in `space`.
  #[inline]
  pub(crate) fn next_packet_number(&self, space: Space) -> u64 {
    self.space(space).next
  }

  /// Returns the largest packet number acknowledged in `space`, if any.
  #[inline]
  pub(crate) fn largest_acked(&self, space: Space) -> Option<u64> {
    self.space(space).largest_acked
  }

  /// Returns the current PTO backoff counter.
  #[inline]
  pub(crate) const fn pto_count(&self) -> u8 {
    self.pto_count
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn ring_packets_len(&self, space: Space) -> usize {
    self.space(space).packets.len()
  }

  #[cfg(test)]
  #[inline]
  pub(crate) const fn ssthresh(&self) -> u64 {
    self.congestion.ssthresh()
  }

  #[cfg(test)]
  pub(crate) fn debug_in_flight_sum(&self) -> u64 {
    let mut sum = 0u64;
    for sp in &self.spaces {
      for idx in 0..sp.packets.len() {
        if let Some(&pkt) = sp.packets.get(idx)
          && !pkt.has(FLAG_SETTLED)
          && pkt.has(FLAG_IN_FLIGHT)
          && pkt.has(FLAG_CURRENT_PATH)
        {
          sum = sum.saturating_add(u64::from(pkt.size));
        }
      }
    }
    sum
  }

  /// Updates the maximum datagram payload size in octets.
  pub(crate) fn set_datagram(&mut self, datagram: u64) {
    let clamped = datagram.clamp(1, u64::from(u16::MAX));
    self.datagram = clamped;
    let before_traffic = !self.has_sent;
    self.congestion.set_datagram(clamped, before_traffic);
    if before_traffic {
      self.pace.reset(clamped);
    }
  }

  /// Updates the peer's `max_ack_delay` transport parameter.
  #[inline]
  pub(crate) const fn set_peer_max_ack_delay(&mut self, delay: Duration) {
    self.peer_max_ack_delay = delay;
  }

  /// Skips the next packet number in `space` to detect optimistic ACKs
  /// (RFC 9000 §12.3), returning the skipped number.
  pub(crate) fn skip_next(&mut self, space: Space) -> u64 {
    let sp = self.space_mut(space);
    let skipped = sp.next;
    sp.skipped = Some(skipped);
    sp.next = sp.next.saturating_add(1);
    skipped
  }

  /// Reserves room for one more item in the packet being assembled for `space`
  /// (at most 255). Must be called before writing the corresponding frame.
  pub(crate) fn item(&mut self, space: Space, item: T) -> bool {
    let sp = self.space_mut(space);
    if sp.pending_items == u8::MAX || !sp.packets.has_places(1) || !sp.items.has_places(1) {
      return false;
    }
    if !sp.items.push_back(item) {
      return false;
    }
    if sp.pending_items == 0 {
      sp.pending_first = sp.items_tail;
    }
    sp.items_tail = sp.items_tail.wrapping_add(1);
    sp.pending_items = sp.pending_items.saturating_add(1);
    true
  }

  /// Records a transmitted packet in `space` and returns its packet number.
  pub(crate) fn sent(&mut self, now: Time, space: Space, info: Sent) -> u64 {
    self.record_now(now);
    self.has_sent = true;

    let in_flight = info.eliciting || info.padded;
    let sp = self.space_mut(space);
    let number = sp.next;
    sp.next = sp.next.saturating_add(1);
    if info.ecn {
      sp.marked = sp.marked.saturating_add(1);
    }

    let pending_count = sp.pending_items;
    if !in_flight && pending_count == 0 {
      sp.quiet = Some((number, now, info.ecn));
      return number;
    }

    let first_item = if pending_count > 0 {
      sp.pending_first
    } else {
      sp.items_tail
    };
    let flags = FLAG_CURRENT_PATH
      | if info.eliciting { FLAG_ELICITING } else { 0 }
      | if in_flight { FLAG_IN_FLIGHT } else { 0 }
      | if info.ecn { FLAG_ECN } else { 0 }
      | if info.path_probe { FLAG_PATH_PROBE } else { 0 };
    let record = Packet {
      number,
      at: now,
      first_item,
      items: pending_count,
      flags,
      size: info.size,
    };
    if sp.packets.push_back(record) {
      sp.pending_items = 0;
      if info.eliciting {
        sp.eliciting = sp.eliciting.saturating_add(1);
        sp.last_eliciting = Some(now);
      }
      if in_flight {
        let size = u64::from(info.size);
        self.in_flight = self.in_flight.saturating_add(size);
        let window = self.congestion.window();
        self
          .pace
          .on_sent(now, size, window, self.smoothed_rtt, self.datagram);
      }
    }
    number
  }

  /// Queries whether `space` may send a non-probe, non-ACK-only packet at `now`.
  pub(crate) fn room(&mut self, now: Time, space: Space, confirmed: bool) -> Room {
    self.record_now(now);
    let sp = self.space_mut(space);
    if !sp.packets.has_places(1) || !sp.items.has_places(MIN_ITEM_ROOM) {
      self.congestion.set_idle(Some(now));
      return Room::Full;
    }
    let base_window = self.congestion.window();
    let eff_window = if !confirmed && space == Space::Data {
      base_window.saturating_sub(self.datagram.saturating_mul(2))
    } else {
      base_window
    };
    if self.in_flight.saturating_add(self.datagram) > eff_window {
      self.congestion.clear_idle(now);
      return Room::Window;
    }
    if let Some(until) = self
      .pace
      .check(now, base_window, self.smoothed_rtt, self.datagram)
    {
      self.congestion.clear_idle(now);
      return Room::Pace(until);
    }
    Room::Octets(eff_window.saturating_sub(self.in_flight))
  }

  /// Marks the sender as idle (had room to send, but no data available).
  #[inline]
  pub(crate) fn idle(&mut self) {
    self.congestion.set_idle(self.last_now);
  }

  /// Prepares `space` before sending an owed PTO probe.
  pub(crate) fn probe(&mut self, space: Space, waits: bool, mut settle: impl FnMut(T, Fate)) {
    loop {
      let sp = self.space_mut(space);
      if sp.packets.has_places(1) && sp.items.has_places(1) {
        break;
      }
      let Some(&front) = sp.packets.get(0) else {
        break;
      };
      if !front.has(FLAG_SETTLED) {
        sp.settle_packet_items(front, Fate::Lost, &mut settle);
        if let Some(slot) = sp.packets.get_mut(0) {
          slot.items = 0;
          slot.flags |= FLAG_SETTLED;
        }
        if front.has(FLAG_ELICITING) {
          sp.eliciting = sp.eliciting.saturating_sub(1);
        }
        if front.has(FLAG_IN_FLIGHT) && front.has(FLAG_CURRENT_PATH) {
          self.in_flight = self.in_flight.saturating_sub(u64::from(front.size));
        }
      }
      self.space_mut(space).drain_settled();
    }

    if waits {
      return;
    }
    let sp = self.space_mut(space);
    for idx in 0..sp.packets.len() {
      let Some(&pkt) = sp.packets.get(idx) else {
        break;
      };
      if !pkt.has(FLAG_SETTLED) && pkt.items > 0 {
        sp.settle_packet_items(pkt, Fate::Lost, &mut settle);
        let at_head = pkt.first_item == sp.items_head;
        if let Some(slot) = sp.packets.get_mut(idx) {
          slot.items = 0;
        }
        if at_head {
          let mut popped = 0u32;
          for _ in 0..usize::from(pkt.items) {
            if sp.items.pop_front().is_none() {
              break;
            }
            popped = popped.saturating_add(1);
          }
          sp.items_head = sp.items_head.wrapping_add(popped);
          let new_head = sp.items_head;
          for j in 0..=idx {
            if let Some(slot) = sp.packets.get_mut(j) {
              slot.first_item = new_head;
            }
          }
        }
        break;
      }
    }
  }

  /// Processes an incoming `ACK` frame in `space` (RFC 9002 Appendix A.7,
  /// RFC 9000 §13.4.2).
  pub(crate) fn handle_ack(
    &mut self,
    now: Time,
    space: Space,
    ack: &AckFrame<'_>,
    delay: Duration,
    confirmed: bool,
    mut settle: impl FnMut(T, Fate),
  ) -> Result<(), TransportError> {
    self.record_now(now);

    // 1. Validate before any state mutation.
    let ack_largest = ack.largest_acked();
    let (next, skipped, prev_largest) = {
      let sp = self.space(space);
      (sp.next, sp.skipped, sp.largest_acked)
    };
    if ack_largest >= next {
      return Err(TransportError::ProtocolViolation);
    }
    if let Some(skip) = skipped {
      for range in ack.ranges() {
        if range.smallest() <= skip && skip <= range.largest() {
          return Err(TransportError::ProtocolViolation);
        }
        if range.largest() < skip {
          break;
        }
      }
    }

    let new_largest = prev_largest.map_or(ack_largest, |prev| prev.max(ack_largest));
    let raised_largest = prev_largest.is_none_or(|prev| ack_largest > prev);

    // 2. Single descending walk over records <= new_largest and ACK ranges.
    let mut largest_newly_acked_at: Option<(Time, bool)> = None;
    let mut any_record_acked = false;
    let mut any_eliciting_acked = false;
    let mut newly_acked_marked = 0u64;
    let mut waiting = [0usize; 2];
    let mut waiting_len = 0usize;
    let mut any_lost = false;
    let mut quiet_acked = false;

    let end_idx = {
      let sp = self.space_mut(space);
      let end = sp.upper_bound(new_largest);
      let quiet = sp.quiet;
      let mut ranges = ack.ranges();
      let mut cur_range = ranges.next();

      for idx in (0..end).rev() {
        let Some(&pkt) = sp.packets.get(idx) else {
          break;
        };
        if pkt.has(FLAG_SETTLED) {
          continue;
        }
        while let Some(r) = cur_range {
          if r.smallest() > pkt.number {
            check_quiet_range(
              quiet,
              r,
              ack_largest,
              &mut quiet_acked,
              &mut largest_newly_acked_at,
              &mut newly_acked_marked,
            );
            cur_range = ranges.next();
          } else {
            break;
          }
        }
        if cur_range.is_some_and(|r| pkt.number <= r.largest()) {
          if let Some(slot) = sp.packets.get_mut(idx) {
            slot.flags |= FLAG_JUST_ACKED;
          }
          any_record_acked = true;
          if pkt.has(FLAG_ELICITING) {
            any_eliciting_acked = true;
          }
          if pkt.has(FLAG_ECN) {
            newly_acked_marked = newly_acked_marked.saturating_add(1);
          }
          if pkt.number == ack_largest {
            largest_newly_acked_at = Some((pkt.at, pkt.has(FLAG_CURRENT_PATH)));
          }
        } else if new_largest >= pkt.number.saturating_add(PACKET_THRESHOLD) {
          if let Some(slot) = sp.packets.get_mut(idx) {
            slot.flags |= FLAG_JUST_LOST;
          }
          any_lost = true;
        } else if let Some(slot) = waiting.get_mut(waiting_len) {
          *slot = idx;
          waiting_len = waiting_len.saturating_add(1);
        }
      }

      if let Some((q_num, _, _)) = quiet
        && !quiet_acked
      {
        while let Some(r) = cur_range {
          check_quiet_range(
            quiet,
            r,
            ack_largest,
            &mut quiet_acked,
            &mut largest_newly_acked_at,
            &mut newly_acked_marked,
          );
          if quiet_acked || r.largest() < q_num {
            break;
          }
          cur_range = ranges.next();
        }
      }
      end
    };

    if !any_record_acked && !raised_largest {
      return Ok(());
    }

    {
      let sp = self.space_mut(space);
      sp.largest_acked = Some(new_largest);
      if quiet_acked {
        sp.quiet = None;
      }
    }

    // 3. Round-trip sample (RFC 9002 §5.3).
    if let Some((sent_at, current_path)) = largest_newly_acked_at
      && current_path
      && any_eliciting_acked
    {
      self.update_rtt(now, space, now.since(sent_at), delay, confirmed);
    }

    // 4. ECN validation (RFC 9000 §13.4.2), only when largest_acked rose.
    if raised_largest && self.ecn_capable {
      self.process_ecn(
        now,
        space,
        ack.ecn(),
        newly_acked_marked,
        largest_newly_acked_at,
      );
    }

    // 5. Time-threshold losses (with the updated RTT), congestion event, then
    //    persistent congestion.
    let loss_delay = self.loss_delay();
    {
      let sp = self.space_mut(space);
      sp.loss_at = None;
      for &pkt_idx in waiting.get(..waiting_len).unwrap_or(&[]) {
        if let Some(&pkt) = sp.packets.get(pkt_idx) {
          if now.since(pkt.at) >= loss_delay {
            if let Some(slot) = sp.packets.get_mut(pkt_idx) {
              slot.flags |= FLAG_JUST_LOST;
            }
            any_lost = true;
          } else {
            let at = pkt.at.saturating_add(loss_delay);
            sp.loss_at = Some(sp.loss_at.map_or(at, |prev| prev.min(at)));
          }
        }
      }
    }
    if any_lost {
      self.settle_lost(now, space, end_idx, true, &mut settle);
    }

    // 6. Settle newly acknowledged records and grow the congestion window.
    if any_record_acked {
      for idx in 0..end_idx {
        let Some(&pkt) = self.space(space).packets.get(idx) else {
          break;
        };
        if pkt.has(FLAG_JUST_ACKED) {
          {
            let sp = self.space_mut(space);
            sp.settle_packet_items(pkt, Fate::Acked, &mut settle);
            if let Some(slot) = sp.packets.get_mut(idx) {
              slot.items = 0;
              slot.flags = (slot.flags & !FLAG_JUST_ACKED) | FLAG_SETTLED;
            }
            if pkt.has(FLAG_ELICITING) {
              sp.eliciting = sp.eliciting.saturating_sub(1);
            }
          }
          if pkt.has(FLAG_IN_FLIGHT) && pkt.has(FLAG_CURRENT_PATH) {
            let size = u64::from(pkt.size);
            self.in_flight = self.in_flight.saturating_sub(size);
            self.congestion.on_ack(size, pkt.at, now, self.smoothed_rtt);
          }
        }
      }
    }

    // 7. Reset PTO backoff once peer address validation is done, and drain.
    if space == Space::Handshake {
      self.handshake_acked = true;
    }
    if !self.client || self.handshake_acked || confirmed {
      self.pto_count = 0;
    }
    self.space_mut(space).drain_settled();
    Ok(())
  }

  fn update_rtt(
    &mut self,
    now: Time,
    space: Space,
    latest: Duration,
    delay: Duration,
    confirmed: bool,
  ) {
    self.latest_rtt = latest;
    if !self.has_rtt_sample {
      self.has_rtt_sample = true;
      self.first_rtt_sample = Some(now);
      self.min_rtt = latest;
      self.smoothed_rtt = latest;
      self.rtt_var = duration_from_ns(latest.as_nanos() >> 1);
      return;
    }
    if latest < self.min_rtt {
      self.min_rtt = latest;
    }
    let ack_delay = match space {
      Space::Initial => Duration::ZERO,
      Space::Handshake => delay,
      Space::Data if confirmed => delay.min(self.peer_max_ack_delay),
      Space::Data => delay,
    };
    let adjusted = match latest.checked_sub(ack_delay) {
      Some(rest) if rest >= self.min_rtt => rest,
      _ => latest,
    };
    let diff_ns = self.smoothed_rtt.abs_diff(adjusted).as_nanos();
    let var_ns = self
      .rtt_var
      .as_nanos()
      .saturating_mul(3)
      .saturating_add(diff_ns)
      >> 2;
    let smoothed_ns = self
      .smoothed_rtt
      .as_nanos()
      .saturating_mul(7)
      .saturating_add(adjusted.as_nanos())
      >> 3;
    self.rtt_var = duration_from_ns(var_ns);
    self.smoothed_rtt = duration_from_ns(smoothed_ns);
  }

  fn process_ecn(
    &mut self,
    now: Time,
    space: Space,
    ecn: Option<EcnCounts>,
    newly_acked_marked: u64,
    largest_at: Option<(Time, bool)>,
  ) {
    let Some(counts) = ecn else {
      if newly_acked_marked > 0 {
        self.ecn_capable = false;
      }
      return;
    };
    let sp = self.space_mut(space);
    let prev = sp.counted;
    if counts.ect1() > 0
      || counts.ect0() < prev.ect0()
      || counts.ect1() < prev.ect1()
      || counts.ecn_ce() < prev.ecn_ce()
      || counts.ect0() > sp.marked
    {
      self.ecn_capable = false;
      return;
    }
    let d_ect0 = counts.ect0().saturating_sub(prev.ect0());
    let d_ce = counts.ecn_ce().saturating_sub(prev.ecn_ce());
    if d_ect0.saturating_add(d_ce) < newly_acked_marked {
      self.ecn_capable = false;
      return;
    }
    sp.counted = counts;
    if newly_acked_marked > 0 {
      self.ecn_validated = true;
    }
    if d_ce > 0 {
      match largest_at {
        Some((sent_at, true)) => self.congestion.on_congestion_event(sent_at, now),
        Some((_, false)) => {}
        None => self.congestion.on_congestion_event(now, now),
      }
    }
  }

  #[inline]
  fn loss_delay(&self) -> Duration {
    let base_ns = self.latest_rtt.max(self.smoothed_rtt).as_nanos();
    duration_from_ns((base_ns.saturating_mul(9) >> 3).max(GRANULARITY.as_nanos()))
  }

  #[inline]
  fn base_pto(&self) -> Duration {
    self
      .smoothed_rtt
      .saturating_add(self.rtt_var.saturating_mul(4).max(GRANULARITY))
  }

  fn settle_lost(
    &mut self,
    now: Time,
    space: Space,
    end_idx: usize,
    check_persistent: bool,
    settle: &mut impl FnMut(T, Fate),
  ) {
    let pc_duration = self
      .base_pto()
      .saturating_add(self.peer_max_ack_delay)
      .saturating_mul(PERSISTENT_CONGESTION_THRESHOLD);
    let first_sample = self.first_rtt_sample;
    let mut newest_lost_for_cc: Option<Time> = None;
    let mut run_first_at: Option<Time> = None;
    let mut persistent = false;

    for idx in 0..end_idx {
      let Some(&pkt) = self.space(space).packets.get(idx) else {
        break;
      };
      if pkt.has(FLAG_JUST_LOST) {
        {
          let sp = self.space_mut(space);
          sp.settle_packet_items(pkt, Fate::Lost, settle);
          if let Some(slot) = sp.packets.get_mut(idx) {
            slot.items = 0;
            slot.flags = (slot.flags & !FLAG_JUST_LOST) | FLAG_SETTLED;
          }
          if pkt.has(FLAG_ELICITING) {
            sp.eliciting = sp.eliciting.saturating_sub(1);
          }
        }
        if pkt.has(FLAG_IN_FLIGHT) && pkt.has(FLAG_CURRENT_PATH) {
          self.in_flight = self.in_flight.saturating_sub(u64::from(pkt.size));
          if !pkt.has(FLAG_PATH_PROBE) {
            newest_lost_for_cc = Some(newest_lost_for_cc.map_or(pkt.at, |prev| prev.max(pkt.at)));
          }
        }
        if check_persistent
          && pkt.has(FLAG_ELICITING)
          && pkt.has(FLAG_CURRENT_PATH)
          && !pkt.has(FLAG_PATH_PROBE)
          && first_sample.is_some_and(|first| pkt.at > first)
        {
          match run_first_at {
            None => run_first_at = Some(pkt.at),
            Some(first_at) if pkt.at.since(first_at) > pc_duration => persistent = true,
            Some(_) => {}
          }
        }
      } else if pkt.has(FLAG_SETTLED) || pkt.has(FLAG_JUST_ACKED) {
        run_first_at = None;
      }
    }

    if let Some(sent_at) = newest_lost_for_cc {
      self.congestion.on_congestion_event(sent_at, now);
    }
    if persistent {
      self.congestion.on_persistent_congestion();
    }
  }

  fn earliest_loss(&self) -> Option<(Time, Space)> {
    let mut best: Option<(Time, Space)> = None;
    for space in Space::ALL {
      if let Some(at) = self.space(space).loss_at
        && best.is_none_or(|(b, _)| at < b)
      {
        best = Some((at, space));
      }
    }
    best
  }

  fn pto_deadline(&self, view: &View) -> Option<Time> {
    if !view.may_send {
      return None;
    }
    let mult = 1u32 << u32::from(self.pto_count.min(MAX_PTO_BACKOFF));
    let base = self.base_pto().saturating_mul(mult);
    let [k_init, k_hs, _] = view.keys;
    let [w_init, w_hs] = view.waiting;

    if !view.confirmed {
      let mut best: Option<Time> = None;
      for (space, has_keys, waiting) in [
        (Space::Initial, k_init, w_init),
        (Space::Handshake, k_hs, w_hs),
      ] {
        if !has_keys {
          continue;
        }
        let sp = self.space(space);
        let anchor = if sp.eliciting > 0 {
          sp.last_eliciting
        } else {
          waiting.map(|w| sp.last_eliciting.map_or(w, |last| last.max(w)))
        };
        if let Some(a) = anchor {
          let due = a.saturating_add(base);
          if best.is_none_or(|b| due < b) {
            best = Some(due);
          }
        }
      }
      if best.is_some() {
        return best;
      }
      if view.client && !self.handshake_acked && (k_init || k_hs) {
        let mut anchor = view.heard;
        for space in Space::ALL {
          if let Some(last) = self.space(space).last_eliciting {
            anchor = anchor.max(last);
          }
        }
        return Some(anchor.saturating_add(base));
      }
      return None;
    }

    let data = self.space(Space::Data);
    if data.eliciting > 0
      && let Some(last) = data.last_eliciting
    {
      let delay = self.peer_max_ack_delay.saturating_mul(mult);
      return Some(last.saturating_add(base).saturating_add(delay));
    }
    None
  }

  /// Returns the next loss-detection or PTO timer deadline, if any.
  pub(crate) fn deadline(&self, view: &View) -> Option<Time> {
    self
      .earliest_loss()
      .map(|(at, _)| at)
      .or_else(|| self.pto_deadline(view))
  }

  /// Fires the loss-detection or PTO timer at `now`, returning any probes owed.
  pub(crate) fn handle_deadline(
    &mut self,
    now: Time,
    view: &View,
    mut settle: impl FnMut(T, Fate),
  ) -> Owed {
    self.record_now(now);
    if let Some((due, space)) = self.earliest_loss() {
      if now >= due {
        self.expire_loss_timer(now, space, &mut settle);
      }
      return Owed::NONE;
    }

    let Some(due) = self.pto_deadline(view) else {
      return Owed::NONE;
    };
    if now < due {
      return Owed::NONE;
    }

    self.pto_count = self.pto_count.saturating_add(1);
    let [init, hs, data] = &self.spaces;
    let any_marked = init.marked > 0 || hs.marked > 0 || data.marked > 0;
    if self.ecn_capable && !self.ecn_validated && any_marked {
      self.ecn_pto_count = self.ecn_pto_count.saturating_add(1);
      if self.ecn_pto_count >= ECN_MAX_PTOS_WITHOUT_ACK {
        self.ecn_capable = false;
      }
    }

    if view.confirmed {
      return Owed { counts: [0, 0, 2] };
    }
    let [k_init, k_hs, _] = view.keys;
    let [w_init, w_hs] = view.waiting;
    let has_init = k_init && (self.space(Space::Initial).eliciting > 0 || w_init.is_some());
    let has_hs = k_hs && (self.space(Space::Handshake).eliciting > 0 || w_hs.is_some());
    match (has_init, has_hs) {
      (true, true) => Owed { counts: [1, 1, 0] },
      (true, false) => Owed { counts: [2, 0, 0] },
      (false, true) => Owed { counts: [0, 2, 0] },
      (false, false) if k_hs => Owed { counts: [0, 1, 0] },
      (false, false) if k_init => Owed { counts: [1, 0, 0] },
      (false, false) => Owed::NONE,
    }
  }

  fn expire_loss_timer(&mut self, now: Time, space: Space, settle: &mut impl FnMut(T, Fate)) {
    let Some(largest) = self.space(space).largest_acked else {
      self.space_mut(space).loss_at = None;
      return;
    };
    let loss_delay = self.loss_delay();
    let mut any_lost = false;
    let end_idx = {
      let sp = self.space_mut(space);
      sp.loss_at = None;
      let end = sp.upper_bound(largest);
      for idx in 0..end {
        let Some(&pkt) = sp.packets.get(idx) else {
          break;
        };
        if !pkt.has(FLAG_SETTLED) {
          if largest >= pkt.number.saturating_add(PACKET_THRESHOLD)
            || now.since(pkt.at) >= loss_delay
          {
            if let Some(slot) = sp.packets.get_mut(idx) {
              slot.flags |= FLAG_JUST_LOST;
            }
            any_lost = true;
          } else {
            let at = pkt.at.saturating_add(loss_delay);
            sp.loss_at = Some(sp.loss_at.map_or(at, |prev| prev.min(at)));
          }
        }
      }
      end
    };
    if any_lost {
      self.settle_lost(now, space, end_idx, false, settle);
    }
    self.space_mut(space).drain_settled();
  }

  /// Discards all in-flight state in `space`, settling items as [`Fate::Acked`].
  pub(crate) fn discard(&mut self, space: Space, mut settle: impl FnMut(T, Fate)) {
    let removed = self
      .space_mut(space)
      .clear_with_fate(Fate::Acked, &mut settle);
    self.in_flight = self.in_flight.saturating_sub(removed);
    if space != Space::Data {
      let sp = self.space_mut(space);
      sp.largest_acked = None;
      sp.skipped = None;
      self.pto_count = 0;
    }
  }

  /// Resets recovery state upon receiving a `Retry` packet (RFC 9002 §6.3).
  pub(crate) fn retry(&mut self, mut settle: impl FnMut(T, Fate)) {
    for space in Space::ALL {
      let sp = self.space_mut(space);
      let _ = sp.clear_with_fate(Fate::Lost, &mut settle);
      sp.largest_acked = None;
    }
    self.pto_count = 0;
    self.handshake_acked = false;
    self.reset_path_state();
  }

  /// Starts a new network path while retaining older records for item
  /// settlement only.
  pub(crate) fn new_path(&mut self) {
    for sp in &mut self.spaces {
      for idx in 0..sp.packets.len() {
        if let Some(slot) = sp.packets.get_mut(idx) {
          slot.flags &= !FLAG_CURRENT_PATH;
        }
      }
      sp.quiet = None;
    }
    self.reset_path_state();
  }
  /// Resets in-place for repeatable zero-allocation benchmarking while keeping
  /// pre-allocated ring buffers intact.
  #[cfg(any(feature = "alloc", feature = "std"))]
  pub(crate) fn reset_for_bench(&mut self) {
    for sp in &mut self.spaces {
      while sp.packets.pop_front().is_some() {}
      while sp.items.pop_front().is_some() {}
      sp.items_head = 0;
      sp.items_tail = 0;
      sp.pending_first = 0;
      sp.pending_items = 0;
      sp.next = 0;
      sp.largest_acked = None;
      sp.last_eliciting = None;
      sp.loss_at = None;
      sp.eliciting = 0;
      sp.skipped = None;
      sp.quiet = None;
      sp.marked = 0;
      sp.counted = EcnCounts::ZERO;
    }
    self.pto_count = 0;
    self.handshake_acked = false;
    self.reset_path_state();
  }
}

#[inline]
fn check_quiet_range(
  quiet: Option<(u64, Time, bool)>,
  range: AckRange,
  ack_largest: u64,
  quiet_acked: &mut bool,
  largest_newly_acked_at: &mut Option<(Time, bool)>,
  newly_acked_marked: &mut u64,
) {
  if let Some((q_num, q_at, q_ecn)) = quiet
    && !*quiet_acked
    && range.smallest() <= q_num
    && q_num <= range.largest()
  {
    *quiet_acked = true;
    if q_num == ack_largest {
      *largest_newly_acked_at = Some((q_at, true));
    }
    if q_ecn {
      *newly_acked_marked = newly_acked_marked.saturating_add(1);
    }
  }
}

#[cfg(test)]
mod tests;
