//! Driver-side bounded datagram lists shared between [`Tunnel`](crate::Tunnel) and its owner.

use crate::{
  driver::owner::park_waker,
  engine::{DatagramError, ENTRY_OVERHEAD, Engine, MaySend, Role, StreamKey},
};
use core::{
  mem,
  sync::atomic::{AtomicUsize, Ordering},
  task::{Context, Poll, Waker},
};
use fulmar_proto::{
  Bytes, Error, ErrorKind, RetryClass,
  mux::{Lock, Sharing, Threads},
};
use std::{collections::VecDeque, time::Instant};

struct ListState {
  queue: VecDeque<Bytes>,
  bytes: usize,
  limit: usize,
  dropped: u64,
  told: bool,
  ended: bool,
  waker: Option<Waker>,
}

/// Bounded FIFO list of HTTP datagrams shared between one [`Tunnel`](crate::Tunnel) and its owner.
///
/// One type serves both directions: outbound (`push_out` / `take_all` / `end_out`) and inbound
/// (`push_in` / `poll_pop` / `end_in`). No waker or payload is ever dropped under the lock.
pub(crate) struct DatagramList<S: Sharing = Threads> {
  state: S::Lock<ListState>,
}

impl<S: Sharing> DatagramList<S> {
  pub(crate) fn new(limit: usize) -> Self {
    Self {
      state: Lock::new(ListState {
        queue: VecDeque::new(),
        bytes: 0,
        limit,
        dropped: 0,
        told: false,
        ended: false,
        waker: None,
      }),
    }
  }

  fn push_bounded(st: &mut ListState, payload: Bytes, evicted: &mut Vec<Bytes>) -> u64 {
    let weight = payload.len().saturating_add(ENTRY_OVERHEAD);
    let mut dropped = 0u64;
    while !st.queue.is_empty() && st.bytes.saturating_add(weight) > st.limit {
      if let Some(old) = st.queue.pop_front() {
        st.bytes = st
          .bytes
          .saturating_sub(old.len().saturating_add(ENTRY_OVERHEAD));
        evicted.push(old);
        dropped = dropped.saturating_add(1);
      }
    }
    if st.bytes.saturating_add(weight) <= st.limit {
      st.bytes = st.bytes.saturating_add(weight);
      st.queue.push_back(payload);
    } else {
      evicted.push(payload);
      dropped = dropped.saturating_add(1);
    }
    dropped
  }

  /// Checks end/size against `max` and enqueues an outbound datagram, returning whether the owner
  /// needs `Command::Datagrams`.
  pub(crate) fn push_out(&self, payload: Bytes, max: &AtomicUsize) -> Result<bool, DatagramError> {
    let mut evicted = Vec::new();
    let res = self.state.with(|st| {
      if st.ended {
        evicted.push(payload);
        return Err(DatagramError::Closed);
      }
      let limit = max.load(Ordering::Acquire);
      if limit == 0 {
        evicted.push(payload);
        return Err(DatagramError::Unsupported);
      }
      if limit != usize::MAX && payload.len() > limit {
        evicted.push(payload);
        return Err(DatagramError::TooLarge);
      }
      let dropped = Self::push_bounded(st, payload, &mut evicted);
      st.dropped = st.dropped.saturating_add(dropped);
      let tell = !st.told;
      if tell {
        st.told = true;
      }
      Ok(tell)
    });
    drop(evicted);
    res
  }

  /// Checks whether an outbound datagram of `len` octets would be accepted right now without
  /// enqueueing it.
  pub(crate) fn preflight_out(&self, len: usize, max: &AtomicUsize) -> Result<(), DatagramError> {
    self.state.with(|st| {
      if st.ended {
        return Err(DatagramError::Closed);
      }
      let limit = max.load(Ordering::Acquire);
      if limit == 0 {
        return Err(DatagramError::Unsupported);
      }
      if limit != usize::MAX && len > limit {
        return Err(DatagramError::TooLarge);
      }
      Ok(())
    })
  }

  /// Owner-side drain of the outbound list; clears `told` and returns the drop count accumulated
  /// since the previous take.
  pub(crate) fn take_all(&self, out: &mut VecDeque<Bytes>) -> u64 {
    self.state.with(|st| {
      out.append(&mut st.queue);
      st.bytes = 0;
      st.told = false;
      mem::take(&mut st.dropped)
    })
  }

  /// Owner-side push of arrived inbound datagrams; returns `(dropped, waker_to_wake)`.
  pub(crate) fn push_in(&self, items: &mut VecDeque<Bytes>) -> (u64, Option<Waker>) {
    if items.is_empty() {
      return (0, None);
    }
    let mut evicted = Vec::new();
    let out = self.state.with(|st| {
      if st.ended {
        let n = items.len() as u64;
        evicted.extend(items.drain(..));
        return (n, None);
      }
      let mut dropped = 0u64;
      for payload in items.drain(..) {
        dropped = dropped.saturating_add(Self::push_bounded(st, payload, &mut evicted));
      }
      let waker = (!st.queue.is_empty()).then(|| st.waker.take()).flatten();
      (dropped, waker)
    });
    drop(evicted);
    out
  }

  /// Reader-side pop; returns `Closed` only once empty and ended.
  pub(crate) fn poll_pop(&self, cx: &mut Context<'_>) -> Poll<Result<Bytes, Error>> {
    let (poll, replaced) = self.state.with(|st| {
      if let Some(payload) = st.queue.pop_front() {
        st.bytes = st
          .bytes
          .saturating_sub(payload.len().saturating_add(ENTRY_OVERHEAD));
        return (Poll::Ready(Ok(payload)), None);
      }
      if st.ended {
        return (
          Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown))),
          None,
        );
      }
      (Poll::Pending, park_waker(&mut st.waker, cx.waker()))
    });
    drop(replaced);
    poll
  }

  /// Marks the inbound list ended while leaving already-queued payloads for the reader to drain.
  #[must_use]
  pub(crate) fn end_in(&self) -> Option<Waker> {
    self.state.with(|st| {
      st.ended = true;
      st.waker.take()
    })
  }

  /// Marks the outbound list ended, discards unsent payloads outside the lock, and returns how
  /// many outbound datagrams were dropped (previous evictions plus newly discarded ones).
  #[must_use]
  pub(crate) fn end_out(&self) -> u64 {
    let (dropped, discarded) = self.state.with(|st| {
      st.ended = true;
      st.told = false;
      let disc = mem::take(&mut st.queue);
      st.bytes = 0;
      let n = mem::take(&mut st.dropped).saturating_add(disc.len() as u64);
      (n, disc)
    });
    drop(discarded);
    dropped
  }
}

/// Shared inbound/outbound datagram queues and live max payload length for one datagram-capable
/// tunnel. Allocated only when `Limits::datagram_buffer` is nonzero and the tunnel's protocol is
/// `connect-udp` or `connect-ip`.
pub(crate) struct TunnelDatagrams<S: Sharing = Threads> {
  pub(crate) inbound: DatagramList<S>,
  pub(crate) outbound: DatagramList<S>,
  max: AtomicUsize,
}

impl<S: Sharing> TunnelDatagrams<S> {
  pub(crate) fn new(limit: usize) -> S::Ref<Self> {
    <S::Ref<Self>>::from(Self {
      inbound: DatagramList::new(limit),
      outbound: DatagramList::new(limit),
      // Starts at `usize::MAX` ("not known yet"): a server that sends right after `upgrade` must
      // not hear `Unsupported` before the owner processes `Upgrade` or client SETTINGS arrive.
      max: AtomicUsize::new(usize::MAX),
    })
  }

  #[inline]
  pub(crate) fn max_datagram(&self) -> Option<usize> {
    match self.max.load(Ordering::Acquire) {
      0 | usize::MAX => None,
      n => Some(n),
    }
  }

  #[inline]
  pub(crate) fn set_max(&self, may: MaySend) {
    let v = match may {
      MaySend::Max(n) => n,
      MaySend::NotYet => usize::MAX,
      MaySend::Never | MaySend::Closed => 0,
    };
    self.max.store(v, Ordering::Release);
  }

  pub(crate) fn send(&self, payload: Bytes) -> Result<bool, DatagramError> {
    self.outbound.push_out(payload, &self.max)
  }

  pub(crate) fn preflight(&self, len: usize) -> Result<(), DatagramError> {
    self.outbound.preflight_out(len, &self.max)
  }

  pub(crate) fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<Bytes, Error>> {
    self.inbound.poll_pop(cx)
  }

  #[must_use]
  pub(crate) fn end_in(&self) -> Option<Waker> {
    self.inbound.end_in()
  }

  #[must_use]
  pub(crate) fn end_out(&self) -> u64 {
    self.outbound.end_out()
  }

  #[must_use]
  pub(crate) fn end_both(&self) -> (u64, Option<Waker>) {
    self.max.store(0, Ordering::Release);
    (self.outbound.end_out(), self.inbound.end_in())
  }
}

/// Drains arrived engine datagrams into `dg.inbound`, records any drops, updates `dg.max`, and
/// collects any reader waker to wake outside locks.
pub(crate) fn drain_engine_datagrams<Ro: Role, S: Sharing>(
  key: StreamKey,
  dg: &TunnelDatagrams<S>,
  engine: &mut Engine<Ro>,
  wake: &mut Vec<Waker>,
) {
  let mut items = VecDeque::new();
  while let Some(d) = engine.take_datagram(key) {
    items.push_back(d);
  }
  let (dropped, waker) = dg.inbound.push_in(&mut items);
  engine.note_datagrams_dropped_in(dropped);
  dg.set_max(engine.may_send(key));
  if let Some(w) = waker {
    wake.push(w);
  }
}

/// Drains arrived engine datagrams into `dg.inbound`, ends both lists, records every drop, and
/// collects any reader waker.
pub(crate) fn end_engine_datagrams<Ro: Role, S: Sharing>(
  key: StreamKey,
  dg: &TunnelDatagrams<S>,
  engine: &mut Engine<Ro>,
  wake: &mut Vec<Waker>,
) {
  drain_engine_datagrams(key, dg, engine, wake);
  let (dropped, w) = dg.end_both();
  engine.note_datagrams_dropped_out(dropped);
  if let Some(w) = w {
    wake.push(w);
  }
}

/// Moves queued outbound datagrams from `dg.outbound` into `engine`, recording every drop once.
pub(crate) fn flush_outbound_datagrams<Ro: Role, S: Sharing>(
  key: StreamKey,
  dg: &TunnelDatagrams<S>,
  engine: &mut Engine<Ro>,
  now: Instant,
) {
  let mut items = VecDeque::new();
  let list_dropped = dg.outbound.take_all(&mut items);
  engine.note_datagrams_dropped_out(list_dropped);
  while let Some(payload) = items.pop_front() {
    if let Err(err) = engine.send_datagram(now, key, payload) {
      engine.note_datagrams_dropped_out(1);
      match err {
        DatagramError::Closed => {
          let rem = items.len() as u64;
          items.clear();
          let more = dg.end_out();
          engine.note_datagrams_dropped_out(rem.saturating_add(more));
          break;
        }
        DatagramError::Unsupported => {
          dg.set_max(MaySend::Never);
        }
        DatagramError::TooLarge => {}
      }
    }
  }
}
