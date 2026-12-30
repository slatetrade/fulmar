//! Received packet number tracking and ACK generation (RFC 9000 §13.2, §13.4.1).
//!
//! Tracks up to 32 disjoint packet-number ranges inline per packet number space,
//! highest range first, with zero heap allocation.

use core::time::Duration;

use crate::{
  frame::{AckRange, EcnCounts, encode_ack},
  packet_number::MAX_PACKET_NUMBER,
  time::Time,
  transport_params::DEFAULT_ACK_DELAY_EXPONENT,
  varint,
};

/// Maximum number of disjoint received packet-number ranges tracked per space.
pub(crate) const MAX_RANGES: usize = 32;

/// Default maximum delay before acknowledging an in-order ack-eliciting packet
/// in Application Data (RFC 9000 §18.2).
pub(crate) const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// QUIC packet number spaces (RFC 9000 §12.3, RFC 9002 Appendix A.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[repr(u8)]
pub(crate) enum Space {
  /// Initial packet number space.
  Initial = 0,
  /// Handshake packet number space.
  Handshake = 1,
  /// Application Data (0-RTT and 1-RTT) packet number space.
  Data = 2,
}

impl Space {
  /// All three spaces in ascending encryption-level order.
  pub(crate) const ALL: [Self; 3] = [Self::Initial, Self::Handshake, Self::Data];

  /// Array index (`0..3`) for per-space tables.
  #[inline]
  pub(crate) const fn index(self) -> usize {
    self as usize
  }
}

/// IP ECN codepoint observed on a received UDP datagram (RFC 9000 §13.4.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub(crate) enum EcnCodepoint {
  /// Not-ECT (`0b00`).
  #[default]
  NotEct,
  /// ECT(0) (`0b10`).
  Ect0,
  /// ECT(1) (`0b01`).
  Ect1,
  /// Congestion Experienced (`0b11`).
  Ce,
}

/// Whether and when an ACK frame is due for a packet number space.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum AckDue {
  /// No ACK is owed (only non-ack-eliciting packets or nothing new received).
  None,
  /// Send an ACK no later than this timestamp (unless accelerated sooner).
  Delayed(Time),
  /// Send an ACK on the next transmit turn.
  Immediate,
}

/// Per-space tracker for received packet numbers, ECN counts, and ACK timing.
#[derive(Debug, Clone)]
pub(crate) struct Received {
  space: Space,
  ranges: [AckRange; MAX_RANGES],
  len: usize,
  floor: u64,
  largest_seen: Option<u64>,
  largest_at: Time,
  ack_due: AckDue,
  eliciting_since_ack: u32,
  max_ack_delay: Duration,
  ack_delay_exponent: u8,
  ect0: u64,
  ect1: u64,
  ce: u64,
  has_ecn: bool,
}

impl Received {
  /// Creates an empty tracker for `space`.
  #[inline]
  pub(crate) const fn new(space: Space) -> Self {
    Self {
      space,
      ranges: [AckRange::ZERO; MAX_RANGES],
      len: 0,
      floor: 0,
      largest_seen: None,
      largest_at: Time::from_nanos(0),
      ack_due: AckDue::None,
      eliciting_since_ack: 0,
      max_ack_delay: DEFAULT_MAX_ACK_DELAY,
      ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
      ect0: 0,
      ect1: 0,
      ce: 0,
      has_ecn: false,
    }
  }

  /// Overrides the local maximum ACK delay for Application Data packets.
  #[inline]
  pub(crate) const fn set_max_ack_delay(&mut self, delay: Duration) {
    self.max_ack_delay = delay;
  }

  /// Overrides the ACK delay exponent used when encoding the ACK Delay field.
  #[inline]
  pub(crate) const fn set_ack_delay_exponent(&mut self, exponent: u8) {
    self.ack_delay_exponent = if exponent > 20 { 20 } else { exponent };
  }

  /// Returns `true` if `number` has not been received yet and is not below the
  /// duplicate-suppression floor (RFC 9000 §12.3, §13.2.3).
  #[inline]
  pub(crate) fn is_new(&self, number: u64) -> bool {
    if number > MAX_PACKET_NUMBER || number < self.floor {
      return false;
    }
    if let Some(first) = self.ranges.first()
      && self.len > 0
      && number > first.largest()
    {
      return true;
    }
    let Some(active) = self.ranges.get(..self.len) else {
      return false;
    };
    for range in active {
      if number > range.largest() {
        return true;
      }
      if number >= range.smallest() {
        return false;
      }
    }
    true
  }

  /// Records a newly authenticated and fully processed packet (RFC 9000 §13.1).
  ///
  /// Returns `false` and leaves all state unchanged if `number` is a duplicate
  /// or below the floor.
  pub(crate) fn insert(
    &mut self,
    now: Time,
    number: u64,
    eliciting: bool,
    ecn: EcnCodepoint,
  ) -> bool {
    if !self.is_new(number) {
      return false;
    }

    match ecn {
      EcnCodepoint::NotEct => {}
      EcnCodepoint::Ect0 => {
        self.ect0 = self.ect0.saturating_add(1);
        self.has_ecn = true;
      }
      EcnCodepoint::Ect1 => {
        self.ect1 = self.ect1.saturating_add(1);
        self.has_ecn = true;
      }
      EcnCodepoint::Ce => {
        self.ce = self.ce.saturating_add(1);
        self.has_ecn = true;
      }
    }

    if eliciting {
      match self.space {
        Space::Initial | Space::Handshake => {
          self.ack_due = AckDue::Immediate;
        }
        Space::Data => {
          self.eliciting_since_ack = self.eliciting_since_ack.saturating_add(1);
          let out_of_order = self.largest_seen.is_some_and(|prev| number < prev);
          let new_gap = self
            .largest_seen
            .map_or(number > 0, |prev| number > prev.saturating_add(1));
          if self.eliciting_since_ack >= 2 || out_of_order || new_gap || ecn == EcnCodepoint::Ce {
            self.ack_due = AckDue::Immediate;
          } else if matches!(self.ack_due, AckDue::None) {
            self.ack_due = AckDue::Delayed(now.saturating_add(self.max_ack_delay));
          }
        }
      }
    }

    if self.largest_seen.is_none_or(|prev| number > prev) {
      self.largest_seen = Some(number);
      self.largest_at = now;
    }

    self.insert_range(number);
    true
  }

  /// Inserts `number` into the descending disjoint range array, merging
  /// adjacent ranges and evicting the lowest range on a 33rd range.
  fn insert_range(&mut self, number: u64) {
    // Fast path: in-order packet extending the highest range.
    if self.len > 0
      && let Some(first) = self.ranges.first_mut()
    {
      if first.largest().saturating_add(1) == number {
        if let Ok(merged) = AckRange::new(first.smallest(), number) {
          *first = merged;
        }
        return;
      }
    }

    let mut pos = 0usize;
    while pos < self.len {
      let Some(range) = self.ranges.get(pos) else {
        break;
      };
      if range.largest() < number {
        break;
      }
      pos = pos.saturating_add(1);
    }

    let merge_hi = pos > 0
      && self
        .ranges
        .get(pos.saturating_sub(1))
        .is_some_and(|hi| hi.smallest() == number.saturating_add(1));
    let merge_lo = pos < self.len
      && self
        .ranges
        .get(pos)
        .is_some_and(|lo| lo.largest().saturating_add(1) == number);

    match (merge_hi, merge_lo) {
      (true, true) => {
        let hi_idx = pos.saturating_sub(1);
        let merged = self
          .ranges
          .get(hi_idx)
          .copied()
          .zip(self.ranges.get(pos).copied())
          .and_then(|(hi, lo)| AckRange::new(lo.smallest(), hi.largest()).ok());
        if let Some(m) = merged
          && let Some(slot) = self.ranges.get_mut(hi_idx)
        {
          *slot = m;
        }
        // Shift ranges[pos + 1..self.len] left by one.
        let mut i = pos;
        let last = self.len.saturating_sub(1);
        while i < last {
          let next = i.saturating_add(1);
          if let Some(&val) = self.ranges.get(next)
            && let Some(dst) = self.ranges.get_mut(i)
          {
            *dst = val;
          }
          i = next;
        }
        self.len = last;
      }
      (true, false) => {
        let hi_idx = pos.saturating_sub(1);
        if let Some(slot) = self.ranges.get_mut(hi_idx)
          && let Ok(ext) = AckRange::new(number, slot.largest())
        {
          *slot = ext;
        }
      }
      (false, true) => {
        if let Some(slot) = self.ranges.get_mut(pos)
          && let Ok(ext) = AckRange::new(slot.smallest(), number)
        {
          *slot = ext;
        }
      }
      (false, false) => {
        let Ok(single) = AckRange::new(number, number) else {
          return;
        };
        if self.len == MAX_RANGES {
          if pos >= MAX_RANGES {
            // The new singleton would be the 33rd (lowest) range: drop it and
            // advance the floor above it.
            self.floor = self.floor.max(number.saturating_add(1));
            return;
          }
          // Evict the lowest stored range and raise the floor above it.
          if let Some(&dropped) = self.ranges.get(MAX_RANGES.saturating_sub(1)) {
            self.floor = self.floor.max(dropped.largest().saturating_add(1));
          }
          let mut i = MAX_RANGES.saturating_sub(1);
          while i > pos {
            let prev = i.saturating_sub(1);
            if let Some(&val) = self.ranges.get(prev)
              && let Some(dst) = self.ranges.get_mut(i)
            {
              *dst = val;
            }
            i = prev;
          }
          if let Some(slot) = self.ranges.get_mut(pos) {
            *slot = single;
          }
        } else {
          let mut i = self.len;
          while i > pos {
            let prev = i.saturating_sub(1);
            if let Some(&val) = self.ranges.get(prev)
              && let Some(dst) = self.ranges.get_mut(i)
            {
              *dst = val;
            }
            i = prev;
          }
          if let Some(slot) = self.ranges.get_mut(pos) {
            *slot = single;
          }
          self.len = self.len.saturating_add(1);
        }
      }
    }
  }

  /// Returns `true` if an ACK frame should be emitted at `now`.
  #[inline]
  pub(crate) fn should_ack(&self, now: Time) -> bool {
    if self.len == 0 {
      return false;
    }
    match self.ack_due {
      AckDue::None => false,
      AckDue::Immediate => true,
      AckDue::Delayed(at) => now >= at,
    }
  }

  /// Returns the timer deadline for a delayed ACK, if one is armed.
  #[inline]
  pub(crate) const fn ack_deadline(&self) -> Option<Time> {
    if self.len == 0 {
      return None;
    }
    match self.ack_due {
      AckDue::Delayed(at) => Some(at),
      AckDue::None | AckDue::Immediate => None,
    }
  }

  /// Returns the current ACK-due state.
  #[inline]
  pub(crate) const fn ack_due(&self) -> AckDue {
    self.ack_due
  }

  /// Returns the largest packet number ever processed in this space (retained
  /// even after ranges are pruned by [`ack_acked`](Self::ack_acked)).
  #[inline]
  pub(crate) const fn largest_seen(&self) -> Option<u64> {
    self.largest_seen
  }

  /// Returns the current duplicate-suppression floor.
  #[inline]
  pub(crate) const fn floor(&self) -> u64 {
    self.floor
  }

  /// Returns the number of tracked disjoint ranges (`0..=32`).
  #[inline]
  pub(crate) const fn range_count(&self) -> usize {
    self.len
  }

  /// Returns the cumulative ECN counts if any ECN-marked packet was received.
  #[inline]
  pub(crate) const fn ecn_counts(&self) -> Option<EcnCounts> {
    if !self.has_ecn {
      return None;
    }
    let ect0 = if self.ect0 > varint::MAX {
      varint::MAX
    } else {
      self.ect0
    };
    let ect1 = if self.ect1 > varint::MAX {
      varint::MAX
    } else {
      self.ect1
    };
    let ce = if self.ce > varint::MAX {
      varint::MAX
    } else {
      self.ce
    };
    match EcnCounts::new(ect0, ect1, ce) {
      Ok(counts) => Some(counts),
      Err(_) => None,
    }
  }

  /// Encodes an `ACK` frame carrying the highest ranges that fit into `room`
  /// octets of `out`, the delay since the largest packet arrived, and any ECN
  /// counts.
  ///
  /// Returns `Some((bytes_written, largest_acknowledged))` on success and clears
  /// the ACK-due state. Returns `None` without modifying `out` if nothing is
  /// tracked or even the highest range does not fit.
  pub(crate) fn write(&mut self, now: Time, room: usize, out: &mut [u8]) -> Option<(usize, u64)> {
    if self.len == 0 {
      return None;
    }
    let cap = room.min(out.len());
    let first = *self.ranges.first()?;
    let largest = first.largest();

    let delay_us = now
      .since(self.largest_at)
      .as_nanos()
      .checked_div(1_000)
      .unwrap_or(0);
    let shift = u32::from(self.ack_delay_exponent.min(20));
    let delay_ticks_u128 = delay_us.checked_shr(shift).unwrap_or(0);
    let delay_ticks = u64::try_from(delay_ticks_u128)
      .unwrap_or(varint::MAX)
      .min(varint::MAX);

    let ecn = self.ecn_counts();
    let ecn_len = match ecn {
      Some(c) => varint::len_of(c.ect0())
        .saturating_add(varint::len_of(c.ect1()))
        .saturating_add(varint::len_of(c.ecn_ce())),
      None => 0,
    };

    // Since MAX_RANGES == 32, ack_range_count is in 0..=31 and always encodes
    // in exactly 1 varint octet.
    let first_range = largest.saturating_sub(first.smallest());
    let mut total = 1usize
      .saturating_add(varint::len_of(largest))
      .saturating_add(varint::len_of(delay_ticks))
      .saturating_add(1)
      .saturating_add(varint::len_of(first_range))
      .saturating_add(ecn_len);

    if total > cap {
      return None;
    }

    let mut fit = 1usize;
    let mut prev_smallest = first.smallest();
    while fit < self.len {
      let Some(range) = self.ranges.get(fit) else {
        break;
      };
      let gap = prev_smallest
        .saturating_sub(range.largest())
        .saturating_sub(2);
      let span = range.largest().saturating_sub(range.smallest());
      let extra = varint::len_of(gap).saturating_add(varint::len_of(span));
      let next_total = total.saturating_add(extra);
      if next_total > cap {
        break;
      }
      total = next_total;
      prev_smallest = range.smallest();
      fit = fit.saturating_add(1);
    }

    let ranges = self.ranges.get(..fit)?;
    let dest = out.get_mut(..cap)?;
    let written = encode_ack(delay_ticks, ranges, ecn, dest).ok()?;
    self.ack_due = AckDue::None;
    self.eliciting_since_ack = 0;
    Some((written, largest))
  }

  /// Drops all tracked packet numbers up to `largest` and raises the floor
  /// above `largest` once an outgoing packet carrying an ACK with `largest` is
  /// itself acknowledged (RFC 9000 §13.2.4).
  pub(crate) fn ack_acked(&mut self, largest: u64) {
    let new_floor = largest.saturating_add(1);
    if new_floor <= self.floor {
      return;
    }
    self.floor = new_floor;

    let mut keep = 0usize;
    while keep < self.len {
      let Some(range) = self.ranges.get(keep).copied() else {
        break;
      };
      if range.largest() < new_floor {
        break;
      }
      if range.smallest() < new_floor {
        if let Ok(trimmed) = AckRange::new(new_floor, range.largest())
          && let Some(slot) = self.ranges.get_mut(keep)
        {
          *slot = trimmed;
        }
        keep = keep.saturating_add(1);
        break;
      }
      keep = keep.saturating_add(1);
    }
    self.len = keep;
  }
}

#[cfg(test)]
mod tests;
