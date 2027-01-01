//! Outbound HTTP/2 `DATA` frame scheduler.
//!
//! Each urgency `0..=7` has two classes: class `2 * u` is `first` (streams still within their
//! initial 32,000-octet share) and class `2 * u + 1` is the rest of urgency `u`, split between
//! `sequence` (ascending stream ID order under RFC 9218 for non-incremental streams) and `ring`
//! (round-robin sharing). A starvation floor serves waiting classes in round-robin order once
//! 256,000 octets pass them by.

use crate::engine::memory::{self, Belt, NoMemory};
use h2_proto::StreamId;
use std::alloc::{Allocator, Global};

const MAX_URGENCY: u8 = 7;
const URGENCIES: usize = 8;
const FIRST_SHARE: u64 = 32_000;
const RENEW_AFTER: u64 = 1 << 20;
const FLOOR_AFTER: u64 = 256_000;
const NONE: u32 = u32::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Place {
  None,
  First,
  Ring,
  Sequence,
}

#[derive(Clone, Copy)]
struct Node {
  open: bool,
  id: StreamId,
  urgency: u8,
  shares: bool,
  place: Place,
  given: u32,
  renewed: u64,
  prev: u32,
  next: u32,
}

const EMPTY_NODE: Node = Node {
  open: false,
  id: StreamId::ZERO,
  urgency: 0,
  shares: false,
  place: Place::None,
  given: 0,
  renewed: 0,
  prev: NONE,
  next: NONE,
};

#[derive(Clone, Copy)]
struct Chain {
  head: u32,
  tail: u32,
}

const EMPTY_CHAIN: Chain = Chain {
  head: NONE,
  tail: NONE,
};

/// Schedules ready streams for outbound `DATA` frames without allocating after [`open`](Self::open)
/// or [`reserve`](Self::reserve).
pub(crate) struct Scheduler<A: Allocator = Global> {
  rfc9218: bool,
  nodes: Vec<Node, A>,
  open_count: usize,
  /// The open streams of each urgency, listed or not.
  open_by_urgency: [u32; URGENCIES],
  /// Bit `u` is set while `open_by_urgency[u]` is above 0.
  open_mask: u8,
  first: [Chain; URGENCIES],
  ring: [Chain; URGENCIES],
  sequence: Belt<(u8, StreamId, u32), A>,
  seq_counts: [u32; URGENCIES],
  /// Bit `2 * u` is set while `first[u]` is non-empty; bit `2 * u + 1` is set while `ring[u]` or
  /// `sequence` at urgency `u` is non-empty.
  mask: u16,
  /// Bit `u` is set when `ring[u]` goes before `sequence` at urgency `u` next.
  ring_next: u8,
  total: u64,
  passed: u64,
  turn: u8,
}

impl Scheduler {
  /// Creates an empty scheduler on the global allocator.
  #[allow(dead_code)] // the server's engine uses it
  pub(crate) fn new(rfc9218: bool) -> Self {
    Self::new_in(rfc9218, Global)
  }
}

impl<A: Allocator + Clone> Scheduler<A> {
  /// Creates an empty scheduler backed by `alloc`.
  pub(crate) fn new_in(rfc9218: bool, alloc: A) -> Self {
    Self {
      rfc9218,
      nodes: Vec::new_in(alloc.clone()),
      open_count: 0,
      open_by_urgency: [0; URGENCIES],
      open_mask: 0,
      first: [EMPTY_CHAIN; URGENCIES],
      ring: [EMPTY_CHAIN; URGENCIES],
      sequence: Belt::new_in(alloc),
      seq_counts: [0; URGENCIES],
      mask: 0,
      ring_next: 0,
      total: 0,
      passed: 0,
      turn: 0,
    }
  }
}

impl<A: Allocator> Scheduler<A> {
  /// Reserves storage for every slot index below `streams` and for up to `streams` concurrent
  /// entries in `sequence`.
  pub(crate) fn reserve(&mut self, streams: usize) -> Result<(), NoMemory> {
    let more_nodes = streams.saturating_sub(self.nodes.len());
    memory::reserve(&mut self.nodes, more_nodes)?;
    self.sequence.reserve(streams)
  }

  /// Registers a stream at slot `at` and reserves all memory it may ever need here.
  ///
  /// If `at` is already open, closes the previous stream there first. Leaves the scheduler
  /// unchanged on [`NoMemory`]. Urgencies above 7 are clamped to 7.
  pub(crate) fn open(
    &mut self,
    at: u32,
    id: StreamId,
    urgency: u8,
    shares: bool,
  ) -> Result<(), NoMemory> {
    if at == NONE {
      return Err(NoMemory);
    }
    let urgency = urgency.min(MAX_URGENCY);
    let idx = usize::try_from(at).map_err(|_| NoMemory)?;
    let already_open = self.nodes.get(idx).is_some_and(|node| node.open);
    if already_open {
      self.close(at);
    } else {
      let need_len = idx.checked_add(1).ok_or(NoMemory)?;
      let new_open = self.open_count.checked_add(1).ok_or(NoMemory)?;
      self.sequence.reserve(new_open)?;
      if need_len > self.nodes.len() {
        let more = need_len.saturating_sub(self.nodes.len());
        memory::reserve(&mut self.nodes, more)?;
        self.nodes.resize(need_len, EMPTY_NODE);
      }
    }
    if let Some(node) = self.nodes.get_mut(idx) {
      *node = Node {
        open: true,
        id,
        urgency,
        shares,
        place: Place::None,
        given: 0,
        renewed: self.total,
        prev: NONE,
        next: NONE,
      };
      self.open_count = self.open_count.saturating_add(1);
      self.count_open(urgency);
    }
    Ok(())
  }

  /// Removes stream `at` from any list and closes its slot. Does nothing if `at` is not open.
  pub(crate) fn close(&mut self, at: u32) {
    let Ok(idx) = usize::try_from(at) else {
      return;
    };
    let urgency = match self.nodes.get(idx) {
      Some(node) if node.open => node.urgency,
      _ => return,
    };
    self.sleep(at);
    if let Some(node) = self.nodes.get_mut(idx) {
      *node = EMPTY_NODE;
    }
    self.open_count = self.open_count.saturating_sub(1);
    self.uncount_open(urgency);
  }

  /// Marks stream `at` as ready to send. Renews its initial share if at least 1 MiB has been sent
  /// since its share began and it was not already listed.
  pub(crate) fn wake(&mut self, at: u32) {
    let Ok(idx) = usize::try_from(at) else {
      return;
    };
    let Some(node) = self.nodes.get_mut(idx) else {
      return;
    };
    if !node.open || node.place != Place::None {
      return;
    }
    if self.total.saturating_sub(node.renewed) >= RENEW_AFTER {
      node.given = 0;
      node.renewed = self.total;
    }
    self.put(at);
  }

  /// Removes stream `at` from its ready list. Does nothing if `at` is not open or not listed.
  pub(crate) fn sleep(&mut self, at: u32) {
    let Ok(idx) = usize::try_from(at) else {
      return;
    };
    let (place, urgency, id) = match self.nodes.get(idx) {
      Some(node) if node.open && node.place != Place::None => (node.place, node.urgency, node.id),
      _ => return,
    };
    let u_idx = usize::from(urgency);
    match place {
      Place::First => {
        if let Some(chain) = self.first.get_mut(u_idx) {
          unlink_chain(&mut self.nodes, chain, at);
        }
      }
      Place::Ring => {
        if let Some(chain) = self.ring.get_mut(u_idx) {
          unlink_chain(&mut self.nodes, chain, at);
        }
      }
      Place::Sequence => {
        let entry = (urgency, id, at);
        if let Ok(pos) = self.sequence.items().binary_search(&entry) {
          let _ = self.sequence.remove(pos);
          if let Some(count) = self.seq_counts.get_mut(u_idx) {
            *count = count.saturating_sub(1);
          }
        }
      }
      Place::None => return,
    }
    if let Some(node) = self.nodes.get_mut(idx) {
      node.place = Place::None;
      node.prev = NONE;
      node.next = NONE;
    }
    self.update_mask(urgency);
  }

  /// Updates stream `at`'s urgency and `shares` flag. Does nothing if neither changed or `at` is
  /// not open. Urgencies above 7 are clamped to 7.
  pub(crate) fn priority(&mut self, at: u32, urgency: u8, shares: bool) {
    let urgency = urgency.min(MAX_URGENCY);
    let Ok(idx) = usize::try_from(at) else {
      return;
    };
    let (ready, before) = match self.nodes.get(idx) {
      Some(node) if node.open => {
        if node.urgency == urgency && node.shares == shares {
          return;
        }
        (node.place != Place::None, node.urgency)
      }
      _ => return,
    };
    self.sleep(at);
    if let Some(node) = self.nodes.get_mut(idx) {
      node.urgency = urgency;
      node.shares = shares;
    }
    self.uncount_open(before);
    self.count_open(urgency);
    if ready {
      self.put(at);
    }
  }

  /// Notes that the client has sent its first priority signal, enabling RFC 9218 `sequence`
  /// placement the next time non-sharing streams are placed.
  pub(crate) fn signal(&mut self) {
    self.rfc9218 = true;
  }

  /// Returns the slot index that should send the next `DATA` frame without mutating any state.
  pub(crate) fn next(&self) -> Option<u32> {
    if self.mask == 0 {
      return None;
    }
    let first_class = self.mask.trailing_zeros() as u8;
    let others = self.mask & !1u16.wrapping_shl(u32::from(first_class));
    let chosen = if others != 0 && self.passed >= FLOOR_AFTER {
      let above = if self.turn >= 15 {
        0u16
      } else {
        let shift = u32::from(self.turn).saturating_add(1);
        others & (!0u16).wrapping_shl(shift)
      };
      if above != 0 {
        above.trailing_zeros() as u8
      } else {
        others.trailing_zeros() as u8
      }
    } else {
      first_class
    };
    let urgency = chosen / 2;
    let u_idx = usize::from(urgency);
    if chosen.is_multiple_of(2) {
      self
        .first
        .get(u_idx)
        .and_then(|chain| (chain.head != NONE).then_some(chain.head))
    } else {
      let has_seq = self.seq_counts.get(u_idx).is_some_and(|&n| n > 0);
      let has_ring = self.ring.get(u_idx).is_some_and(|chain| chain.head != NONE);
      let ring_turn = (self.ring_next & 1u8.wrapping_shl(u32::from(urgency))) != 0;
      if has_seq && has_ring {
        if ring_turn {
          self
            .ring
            .get(u_idx)
            .and_then(|chain| (chain.head != NONE).then_some(chain.head))
        } else {
          self.first_in_sequence(urgency)
        }
      } else if has_seq {
        self.first_in_sequence(urgency)
      } else {
        self
          .ring
          .get(u_idx)
          .and_then(|chain| (chain.head != NONE).then_some(chain.head))
      }
    }
  }

  /// Accounts for a `DATA` frame of `octets` sent by stream `at`.
  ///
  /// If `at` is not open, does nothing. If `at` is open but not currently listed, counts its
  /// octets and leaves all lists and floor state untouched.
  pub(crate) fn sent(&mut self, at: u32, octets: u32, more: bool) {
    let Ok(idx) = usize::try_from(at) else {
      return;
    };
    let (place, urgency) = match self.nodes.get(idx) {
      Some(node) if node.open => (node.place, node.urgency),
      _ => return,
    };
    if place == Place::None {
      self.total = self.total.saturating_add(u64::from(octets));
      if let Some(node) = self.nodes.get_mut(idx) {
        node.given = node.given.saturating_add(octets);
      }
      return;
    }

    let mine = urgency
      .wrapping_mul(2)
      .wrapping_add(u8::from(place != Place::First));
    let lowest = self.mask.trailing_zeros() as u8;
    let others = self.mask & !1u16.wrapping_shl(u32::from(lowest));
    if mine != lowest {
      self.passed = 0;
      self.turn = mine;
    } else if others != 0 {
      self.passed = self.passed.saturating_add(u64::from(octets));
    } else {
      self.passed = 0;
    }

    let u_idx = usize::from(urgency);
    let has_seq = self.seq_counts.get(u_idx).is_some_and(|&n| n > 0);
    let has_ring = self.ring.get(u_idx).is_some_and(|chain| chain.head != NONE);
    if place != Place::First && has_seq && has_ring {
      let bit = 1u8.wrapping_shl(u32::from(urgency));
      if place == Place::Sequence {
        self.ring_next |= bit;
      } else {
        self.ring_next &= !bit;
      }
    }

    self.total = self.total.saturating_add(u64::from(octets));
    let Some(node) = self.nodes.get_mut(idx) else {
      return;
    };
    node.given = node.given.saturating_add(octets);
    let given = node.given;

    if !more {
      self.sleep(at);
    } else if place == Place::Ring || (place == Place::First && u64::from(given) >= FIRST_SHARE) {
      self.sleep(at);
      self.put(at);
    }
  }

  /// Accounts for a `DATA` frame of `octets` that went out while no stream was listed: what
  /// [`sent`](Self::sent) does for a stream that is alone in the lists.
  pub(crate) fn sent_alone(&mut self, octets: u32) {
    self.total = self.total.saturating_add(u64::from(octets));
    self.passed = 0;
  }

  /// The lowest urgency value, so the most urgent one, among the open streams, listed or not.
  #[inline]
  pub(crate) fn most_urgent_open(&self) -> Option<u8> {
    (self.open_mask != 0).then(|| self.open_mask.trailing_zeros() as u8)
  }

  fn count_open(&mut self, urgency: u8) {
    if let Some(count) = self.open_by_urgency.get_mut(usize::from(urgency)) {
      *count = count.saturating_add(1);
      self.open_mask |= 1u8.wrapping_shl(u32::from(urgency));
    }
  }

  fn uncount_open(&mut self, urgency: u8) {
    if let Some(count) = self.open_by_urgency.get_mut(usize::from(urgency)) {
      *count = count.saturating_sub(1);
      if *count == 0 {
        self.open_mask &= !1u8.wrapping_shl(u32::from(urgency));
      }
    }
  }

  /// Whether no stream is currently ready to send.
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.mask == 0
  }

  /// Releases backing memory if no stream is open.
  pub(crate) fn shrink(&mut self) {
    if self.open_count == 0 {
      self.nodes.clear();
      self.nodes.shrink_to_fit();
      self.sequence.shrink();
    }
  }

  /// Whether storage grew past `keep_slots`.
  #[inline]
  pub(crate) fn is_over(&self, keep_slots: usize) -> bool {
    self.nodes.capacity() > keep_slots || self.sequence.is_over(keep_slots)
  }

  /// Releases backing memory when no stream is open if storage grew past `keep_slots`.
  pub(crate) fn shrink_if_over(&mut self, keep_slots: usize) {
    if self.open_count == 0 && self.is_over(keep_slots) {
      self.shrink();
    }
  }

  fn put(&mut self, at: u32) {
    let Ok(idx) = usize::try_from(at) else {
      return;
    };
    let (given, shares, urgency, id) = match self.nodes.get(idx) {
      Some(node) if node.open && node.place == Place::None => {
        (node.given, node.shares, node.urgency, node.id)
      }
      _ => return,
    };
    let place = if u64::from(given) < FIRST_SHARE {
      Place::First
    } else if self.rfc9218 && !shares {
      Place::Sequence
    } else {
      Place::Ring
    };
    let u_idx = usize::from(urgency);
    match place {
      Place::First => {
        if let Some(chain) = self.first.get_mut(u_idx) {
          push_chain(&mut self.nodes, chain, at);
        }
      }
      Place::Ring => {
        if let Some(chain) = self.ring.get_mut(u_idx) {
          push_chain(&mut self.nodes, chain, at);
        }
      }
      Place::Sequence => {
        let entry = (urgency, id, at);
        let pos = self.sequence.items().partition_point(|&item| item < entry);
        let inserted = self.sequence.insert(pos, entry);
        debug_assert!(inserted.is_ok(), "sequence room was reserved during open");
        if let Some(count) = self.seq_counts.get_mut(u_idx) {
          *count = count.saturating_add(1);
        }
      }
      Place::None => return,
    }
    if let Some(node) = self.nodes.get_mut(idx) {
      node.place = place;
    }
    self.update_mask(urgency);
  }

  fn first_in_sequence(&self, urgency: u8) -> Option<u32> {
    let pos = self
      .sequence
      .items()
      .partition_point(|&(urg, _, _)| urg < urgency);
    self
      .sequence
      .items()
      .get(pos)
      .and_then(|&(urg, _, at)| (urg == urgency).then_some(at))
  }

  fn update_mask(&mut self, urgency: u8) {
    let u_idx = usize::from(urgency);
    let has_first = self
      .first
      .get(u_idx)
      .is_some_and(|chain| chain.head != NONE);
    let has_rest = self.ring.get(u_idx).is_some_and(|chain| chain.head != NONE)
      || self.seq_counts.get(u_idx).is_some_and(|&n| n > 0);
    let first_bit = 1u16.wrapping_shl(u32::from(urgency).wrapping_mul(2));
    let rest_bit = first_bit.wrapping_shl(1);
    if has_first {
      self.mask |= first_bit;
    } else {
      self.mask &= !first_bit;
    }
    if has_rest {
      self.mask |= rest_bit;
    } else {
      self.mask &= !rest_bit;
    }
  }

  #[cfg(test)]
  pub(crate) fn capacities(&self) -> (usize, usize) {
    (self.nodes.capacity(), self.sequence.capacity())
  }

  #[cfg(test)]
  pub(crate) fn open_count(&self) -> usize {
    self.open_count
  }

  #[cfg(test)]
  pub(crate) fn sequence_len(&self) -> usize {
    self.sequence.len()
  }
}

fn push_chain(nodes: &mut [Node], chain: &mut Chain, at: u32) {
  let Ok(idx) = usize::try_from(at) else {
    return;
  };
  let old_tail = chain.tail;
  if let Some(node) = nodes.get_mut(idx) {
    node.prev = old_tail;
    node.next = NONE;
  }
  if old_tail == NONE {
    chain.head = at;
    chain.tail = at;
  } else {
    if let Some(tail_node) = usize::try_from(old_tail)
      .ok()
      .and_then(|tail_idx| nodes.get_mut(tail_idx))
    {
      tail_node.next = at;
    }
    chain.tail = at;
  }
}

fn unlink_chain(nodes: &mut [Node], chain: &mut Chain, at: u32) {
  let Ok(idx) = usize::try_from(at) else {
    return;
  };
  let (prev, next) = match nodes.get(idx) {
    Some(node) => (node.prev, node.next),
    None => return,
  };
  if prev == NONE {
    chain.head = next;
  } else if let Some(prev_node) = usize::try_from(prev)
    .ok()
    .and_then(|prev_idx| nodes.get_mut(prev_idx))
  {
    prev_node.next = next;
  }
  if next == NONE {
    chain.tail = prev;
  } else if let Some(next_node) = usize::try_from(next)
    .ok()
    .and_then(|next_idx| nodes.get_mut(next_idx))
  {
    next_node.prev = prev;
  }
  if let Some(node) = nodes.get_mut(idx) {
    node.prev = NONE;
    node.next = NONE;
  }
}

#[cfg(test)]
mod tests;
