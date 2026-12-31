//! Leaf-path forwarders for `tests/no_panic.rs`. Gated behind
//! `test-no-panic`, doc-hidden, and exempt from semver.

use core::time::Duration;
use std::alloc::Global;

use crate::{
  frame::{Frame, decode_frame},
  limits::Limits,
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, Recovery, Sent, View},
  time::Time,
};

/// Opaque pre-reserved [`Recovery`] wrapper constructed outside `#[no_panic]`
/// shims and passed by mutable reference through `black_box`.
pub struct NoPanicRecovery(Recovery<u32, Global>);

impl NoPanicRecovery {
  /// Constructs a pre-reserved instance so subsequent non-allocating calls
  /// can be verified panic-free at link time.
  pub fn new(client: bool, limits: Limits) -> Option<Self> {
    Recovery::with_reserved(client, limits, Global)
      .ok()
      .map(Self)
  }

  /// Reserves an item in `space` outside the `#[no_panic]` shim so `handle_ack`
  /// and `handle_deadline` exercise item settlement paths too.
  pub fn push_item(&mut self, space: u8, item: u32) -> bool {
    self.0.item(space_of(space), item)
  }
}

#[inline]
const fn space_of(code: u8) -> Space {
  match code & 3 {
    0 => Space::Initial,
    1 => Space::Handshake,
    _ => Space::Data,
  }
}

#[inline]
const fn ecn_of(code: u8) -> EcnCodepoint {
  match code & 3 {
    0 => EcnCodepoint::NotEct,
    1 => EcnCodepoint::Ect0,
    2 => EcnCodepoint::Ect1,
    _ => EcnCodepoint::Ce,
  }
}

/// Forwards to [`Received::is_new`], [`Received::insert`], [`Received::should_ack`],
/// [`Received::ack_deadline`], [`Received::write`], and [`Received::ack_acked`].
#[inline]
pub fn received_insert_and_write(
  space: u8,
  now_ns: u64,
  pn0: u64,
  pn1: u64,
  flags: u8,
  room: usize,
  out: &mut [u8],
) -> usize {
  let eliciting = (flags & 1) != 0;
  let ecn = flags >> 1;
  let mut rx = Received::new(space_of(space));
  let t0 = Time::from_nanos(now_ns);
  let t1 = t0.saturating_add(Duration::from_millis(2));
  let mut acc = usize::from(rx.is_new(pn0));
  acc = acc.wrapping_add(usize::from(rx.insert(t0, pn0, eliciting, ecn_of(ecn))));
  acc = acc.wrapping_add(usize::from(rx.insert(t1, pn1, eliciting, ecn_of(ecn))));
  acc = acc.wrapping_add(usize::from(rx.should_ack(t1)));
  if let Some(dl) = rx.ack_deadline() {
    acc = acc.wrapping_add(dl.as_nanos() as usize);
  }
  if let Some((len, largest)) = rx.write(t1, room, out) {
    acc = acc.wrapping_add(len).wrapping_add(largest as usize);
    rx.ack_acked(largest);
  }
  acc.wrapping_add(rx.range_count())
}

/// Forwards to [`Recovery::sent`].
#[inline]
pub fn recovery_sent(
  rec: &mut NoPanicRecovery,
  now_ns: u64,
  space: u8,
  size: u16,
  flags: u8,
) -> u64 {
  let pn = rec.0.sent(
    Time::from_nanos(now_ns),
    space_of(space),
    Sent {
      size,
      eliciting: (flags & 1) != 0,
      padded: (flags & 2) != 0,
      ecn: (flags & 4) != 0,
      path_probe: (flags & 8) != 0,
    },
  );
  pn.wrapping_add(rec.0.in_flight())
}

/// Forwards to [`Recovery::handle_ack`].
#[inline]
pub fn recovery_handle_ack(
  rec: &mut NoPanicRecovery,
  now_ns: u64,
  space: u8,
  ack_wire: &[u8],
  delay_ns: u64,
  confirmed: bool,
) -> u64 {
  let Ok((_, Frame::Ack(ack))) = decode_frame(ack_wire) else {
    return 0;
  };
  let mut settled = 0u64;
  let res = rec.0.handle_ack(
    Time::from_nanos(now_ns),
    space_of(space),
    &ack,
    Duration::from_nanos(delay_ns),
    confirmed,
    |id, fate| {
      let tag = match fate {
        Fate::Acked => 1u64,
        Fate::Lost => 2u64,
      };
      settled = settled.wrapping_add(u64::from(id)).wrapping_add(tag);
    },
  );
  let code = match res {
    Ok(()) => 1u64,
    Err(err) => err.code(),
  };
  settled
    .wrapping_add(code)
    .wrapping_add(rec.0.window())
    .wrapping_add(rec.0.in_flight())
    .wrapping_add(rec.0.rtt().as_nanos() as u64)
}

/// Forwards to [`Recovery::deadline`] and [`Recovery::handle_deadline`].
#[inline]
pub fn recovery_handle_deadline(
  rec: &mut NoPanicRecovery,
  now_ns: u64,
  client: bool,
  confirmed: bool,
  keys: [bool; 3],
  has_waiting: bool,
  may_send: bool,
) -> u64 {
  let now = Time::from_nanos(now_ns);
  let view = View {
    client,
    confirmed,
    keys,
    waiting: if has_waiting {
      [Some(now), None]
    } else {
      [None, None]
    },
    heard: now,
    may_send,
  };
  let mut acc = rec.0.deadline(&view).map_or(0u64, Time::as_nanos);
  let owed = rec.0.handle_deadline(now, &view, |id, _| {
    acc = acc.wrapping_add(u64::from(id));
  });
  acc
    .wrapping_add(u64::from(owed.get(Space::Initial)))
    .wrapping_add(u64::from(owed.get(Space::Handshake)))
    .wrapping_add(u64::from(owed.get(Space::Data)))
    .wrapping_add(u64::from(rec.0.pto_count()))
}

/// Forwards to non-allocating [`Recovery`] lifecycle and configuration calls.
#[inline]
pub fn recovery_lifecycle_ops(
  rec: &mut NoPanicRecovery,
  space: u8,
  datagram: u64,
  delay_ms: u64,
  mode: u8,
) -> u64 {
  rec.0.set_datagram(datagram);
  rec
    .0
    .set_peer_max_ack_delay(Duration::from_millis(delay_ms));
  rec.0.idle();
  let skipped = rec.0.skip_next(space_of(space));
  let mut acc = skipped
    .wrapping_add(rec.0.window())
    .wrapping_add(rec.0.in_flight())
    .wrapping_add(u64::from(rec.0.ecn_capable()))
    .wrapping_add(rec.0.min_rtt().map_or(0, |d| d.as_nanos() as u64));
  match mode & 3 {
    0 => rec.0.discard(space_of(space), |id, _| {
      acc = acc.wrapping_add(u64::from(id));
    }),
    1 => rec.0.retry(|id, _| {
      acc = acc.wrapping_add(u64::from(id));
    }),
    _ => rec.0.new_path(),
  }
  acc
}
