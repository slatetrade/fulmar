//! Fuzz harness hooks for private `recovery` and `received` modules.
//! Gated behind `cfg(fuzzing)`, doc-hidden, and exempt from semver.

use core::time::Duration;
use std::{alloc::Global, collections::BTreeSet, vec::Vec};

use crate::{
  frame::{AckRange, EcnCounts, Frame, decode_frame, encode_ack},
  limits::{CongestionAlgorithm, Limits},
  received::{EcnCodepoint, Received, Space},
  recovery::{Recovery, Room, Sent, View},
  time::Time,
};

#[inline]
const fn space_of(b: u8) -> Space {
  match b & 3 {
    0 => Space::Initial,
    1 => Space::Handshake,
    _ => Space::Data,
  }
}

#[inline]
const fn ecn_of(b: u8) -> EcnCodepoint {
  match b & 3 {
    0 => EcnCodepoint::NotEct,
    1 => EcnCodepoint::Ect0,
    2 => EcnCodepoint::Ect1,
    _ => EcnCodepoint::Ce,
  }
}

struct Cursor<'a> {
  data: &'a [u8],
  pos: usize,
}

impl<'a> Cursor<'a> {
  const fn new(data: &'a [u8]) -> Self {
    Self { data, pos: 0 }
  }

  fn u8(&mut self) -> Option<u8> {
    let &b = self.data.get(self.pos)?;
    self.pos = self.pos.saturating_add(1);
    Some(b)
  }

  fn u16(&mut self) -> Option<u16> {
    let hi = self.u8()?;
    let lo = self.u8()?;
    Some(u16::from_be_bytes([hi, lo]))
  }
}

struct FuzzTracker {
  live_items: BTreeSet<u32>,
  settled_items: BTreeSet<u32>,
  invariant_err: Option<&'static str>,
}

impl FuzzTracker {
  fn new() -> Self {
    Self {
      live_items: BTreeSet::new(),
      settled_items: BTreeSet::new(),
      invariant_err: None,
    }
  }

  fn settle(&mut self, id: u32) {
    if !self.live_items.remove(&id) {
      self.invariant_err = Some("settled an item that was not live");
    } else if !self.settled_items.insert(id) {
      self.invariant_err = Some("settled an item more than once");
    }
  }
}

/// Drives every operation of `Recovery` and `Received` from raw fuzz bytes,
/// verifying item-settlement and wire-decoding invariants.
pub fn fuzz_recovery(data: &[u8]) -> Result<(), &'static str> {
  let mut cur = Cursor::new(data);
  let Some(cfg) = cur.u8() else {
    return Ok(());
  };
  let client = (cfg & 1) != 0;
  let alg = if (cfg & 2) != 0 {
    CongestionAlgorithm::Cubic
  } else {
    CongestionAlgorithm::NewReno
  };
  let reserved = (cfg & 4) != 0;
  let max_pkts = usize::from(cfg >> 3).max(4);
  let limits = Limits::new()
    .with_congestion(alg)
    .with_max_packets_in_flight(max_pkts)
    .with_max_items(max_pkts.saturating_mul(2));

  let mut rec = if reserved {
    match Recovery::<u32, Global>::with_reserved(client, limits, Global) {
      Ok(r) => r,
      Err(_) => return Ok(()),
    }
  } else {
    Recovery::<u32, Global>::new(client, limits)
  };
  let mut rx = [
    Received::new(Space::Initial),
    Received::new(Space::Handshake),
    Received::new(Space::Data),
  ];

  let mut now_ns: u64 = 1_000_000;
  let mut confirmed = false;
  let mut keys = [true, (cfg & 8) != 0, (cfg & 16) != 0];
  let mut may_send = true;
  let mut next_item = 1u32;
  let mut tracker = FuzzTracker::new();
  let mut sent_pns: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];

  while let Some(op) = cur.u8() {
    let dt_ms = u64::from(op >> 4);
    now_ns = now_ns.saturating_add(dt_ms.saturating_mul(1_000_000));
    let now = Time::from_nanos(now_ns);

    match op & 0x0f {
      0..=2 => {
        // Send packet (with optional items).
        let Some(flags) = cur.u8() else { break };
        let Some(size) = cur.u16() else { break };
        let sp = space_of(flags);
        let eliciting = (flags & 0x04) != 0;
        let padded = (flags & 0x08) != 0;
        let ecn = (flags & 0x10) != 0;
        let path_probe = (flags & 0x20) != 0;
        let item_count = usize::from((flags >> 6) & 3);
        let in_flight = eliciting || padded;
        if in_flight {
          if item_count == 0 {
            let _ = rec.room(now, sp, confirmed);
          } else {
            for _ in 0..item_count {
              let id = next_item;
              if rec.item(sp, id) {
                next_item = next_item.saturating_add(1);
                tracker.live_items.insert(id);
              }
            }
          }
        }
        let pn = rec.sent(
          now,
          sp,
          Sent {
            size,
            eliciting,
            padded,
            ecn,
            path_probe,
          },
        );
        if let Some(list) = sent_pns.get_mut(sp.index()) {
          list.push(pn);
        }
      }
      3..=5 => {
        // Build and process an ACK frame (from sent history or raw).
        let Some(sel) = cur.u8() else { break };
        let Some(mask) = cur.u16() else { break };
        let sp = space_of(sel);
        let delay = Duration::from_millis(u64::from(sel >> 2));
        let Some(pool) = sent_pns.get(sp.index()) else {
          continue;
        };
        if pool.is_empty() {
          continue;
        }
        let mut chosen: Vec<u64> = Vec::new();
        for (bit, &n) in pool.iter().rev().take(16).enumerate() {
          if (mask & (1u16 << (bit & 15))) != 0 {
            chosen.push(n);
          }
        }
        if chosen.is_empty()
          && let Some(&last) = pool.last()
        {
          chosen.push(last);
        }
        chosen.sort_unstable();
        chosen.dedup();
        let mut ranges: Vec<AckRange> = Vec::new();
        for &n in chosen.iter().rev() {
          if let Some(last) = ranges.last_mut()
            && last.smallest() == n.saturating_add(1)
            && let Ok(merged) = AckRange::new(n, last.largest())
          {
            *last = merged;
          } else if let Ok(single) = AckRange::new(n, n) {
            ranges.push(single);
          }
        }
        let ecn = if (sel & 0x80) != 0 {
          EcnCounts::new(
            u64::from(mask & 0x1f),
            u64::from((mask >> 5) & 3),
            u64::from((mask >> 7) & 7),
          )
          .ok()
        } else {
          None
        };
        let mut wire = [0u8; 256];
        if let Ok(len) = encode_ack(0, &ranges, ecn, &mut wire)
          && let Some(slice) = wire.get(..len)
          && let Ok((_, Frame::Ack(ack))) = decode_frame(slice)
        {
          let _ = rec.handle_ack(now, sp, &ack, delay, confirmed, |id, _| tracker.settle(id));
        }
      }
      6 => {
        let Some(b) = cur.u8() else { break };
        let sp = space_of(b);
        let r = rec.room(now, sp, confirmed);
        if matches!(r, Room::Octets(_)) && (b & 0x80) != 0 {
          rec.idle();
        }
      }
      7 => {
        let Some(b) = cur.u8() else { break };
        rec.probe(space_of(b), (b & 0x80) != 0, |id, _| tracker.settle(id));
      }
      8 => {
        let Some(b) = cur.u8() else { break };
        may_send = (b & 1) != 0;
        let waiting = [((b & 2) != 0).then_some(now), ((b & 4) != 0).then_some(now)];
        let view = View {
          client,
          confirmed,
          keys,
          waiting,
          heard: now,
          may_send,
        };
        if let Some(due) = rec.deadline(&view) {
          let fire_at = if (b & 8) != 0 && due >= now {
            now_ns = due.as_nanos();
            due
          } else {
            now
          };
          let _ = rec.handle_deadline(fire_at, &view, |id, _| tracker.settle(id));
        }
      }
      9 => {
        let Some(b) = cur.u8() else { break };
        let sp = space_of(b);
        rec.discard(sp, |id, _| tracker.settle(id));
        if let Some(list) = sent_pns.get_mut(sp.index()) {
          list.clear();
        }
      }
      10 => {
        rec.retry(|id, _| tracker.settle(id));
        for list in &mut sent_pns {
          list.clear();
        }
      }
      11 => {
        rec.new_path();
        if rec.in_flight() != 0 {
          return Err("in_flight not zero after new_path");
        }
      }
      12 => {
        let Some(d) = cur.u16() else { break };
        rec.set_datagram(u64::from(d));
        rec.set_peer_max_ack_delay(Duration::from_millis(u64::from(d & 0xff)));
        confirmed = confirmed || (d & 1) != 0;
        let [k0, k1, k2] = keys;
        keys = [(d & 2) != 0 || k0, (d & 4) != 0 || k1, (d & 8) != 0 || k2];
      }
      13 => {
        let Some(b) = cur.u8() else { break };
        let _ = rec.skip_next(space_of(b));
      }
      14 | 15 => {
        // Exercise `Received`: is_new, insert, should_ack, ack_deadline, write, ack_acked.
        let Some(b) = cur.u8() else { break };
        let Some(pn_raw) = cur.u16() else { break };
        let sp = space_of(b);
        let eliciting = (b & 0x04) != 0;
        let ecn = ecn_of(b >> 3);
        let pn = u64::from(pn_raw);
        if let Some(tracker) = rx.get_mut(sp.index()) {
          let was_new = tracker.is_new(pn);
          let inserted = tracker.insert(now, pn, eliciting, ecn);
          if was_new != inserted {
            return Err("Received::is_new disagreed with insert");
          }
          let _ = tracker.should_ack(now);
          let _ = tracker.ack_deadline();
          let room = usize::from(b).saturating_add(1);
          let mut out = [0u8; 256];
          if let Some((written, largest)) = tracker.write(now, room, &mut out) {
            let Some(slice) = out.get(..written) else {
              return Err("Received::write exceeded buffer");
            };
            let Ok((used, Frame::Ack(ack))) = decode_frame(slice) else {
              return Err("Received::write produced undecodable ACK");
            };
            if used != written || ack.largest_acked() != largest {
              return Err("Received::write decoded length or largest mismatch");
            }
            if (b & 0x80) != 0 {
              tracker.ack_acked(largest);
            }
          }
        }
      }
      _ => {}
    }

    if let Some(err) = tracker.invariant_err {
      return Err(err);
    }
    let _ = (
      rec.rtt(),
      rec.min_rtt(),
      rec.window(),
      rec.in_flight(),
      rec.ecn_capable(),
    );
  }

  for sp in Space::ALL {
    rec.discard(sp, |id, _| tracker.settle(id));
  }
  if let Some(err) = tracker.invariant_err {
    return Err(err);
  }
  if !tracker.live_items.is_empty() {
    return Err("leaked unsettled items after draining all spaces");
  }
  if rec.in_flight() != 0 {
    return Err("in_flight non-zero after draining all spaces");
  }
  Ok(())
}
