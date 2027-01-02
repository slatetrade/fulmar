//! Deterministic false UDP socket (`SimUdp` / `SimSocket`) built over `quic_sim::SimNet` and
//! tokio's paused clock.

use crate::driver::udp::{
  Udp,
  sealed::{Udp as SealedUdp, UdpIo},
};
use core::{
  future::Future,
  pin::Pin,
  task::{Context, Poll, Waker},
  time::Duration,
};
use fulmar_net::LazyTimer;
use quic_sim::{Arrival, Plan, SimNet};
use std::{
  collections::{HashMap, VecDeque},
  io::{self, IoSliceMut},
  net::SocketAddr,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
  time::Instant,
};

pub(super) enum SendFault {
  Error(io::Error),
  GsoDisable(io::Error),
  Panic,
}

pub(super) struct EndpointSlot {
  pub(super) rx: VecDeque<Arrival>,
  pub(super) recv_waker: Option<Waker>,
  pub(super) writable: bool,
  pub(super) write_waker: Option<Waker>,
  pub(super) drain_at: Option<Instant>,
  pub(super) max_send_segments: usize,
  pub(super) receive_segments: usize,
  pub(super) may_fragment: bool,
  pub(super) max_recv_batch: usize,
  pub(super) random_short_batch: bool,
  pub(super) random_would_block_pct: u32,
  pub(super) scripted_recv_errs: VecDeque<io::Error>,
  pub(super) always_recv_err: Option<fn() -> io::Error>,
  pub(super) recv_err_count: usize,
  pub(super) scripted_send_faults: VecDeque<SendFault>,
  pub(super) sent_log: Vec<(SocketAddr, Option<usize>, Vec<u8>)>,
  pub(super) record_sent: bool,
  pub(super) socket_wakes: usize,
  pub(super) pacing_send_times: Vec<Instant>,
  pub(super) record_send_times: bool,
  pub(super) hold_rx: bool,
  pub(super) recv_batches: usize,
  pub(super) datagrams_delivered: usize,
  pub(super) spurious_writable: bool,
  pub(super) wake_pending_writable: bool,
  pub(super) try_send_calls: usize,
  pub(super) refused_sends: usize,
  pub(super) gso_disable_on_multi: bool,
  pub(super) block_after_gso_disable: Option<usize>,
  pub(super) block_after_sends: Option<usize>,
  pub(super) block_sends_remaining: Option<usize>,
  pub(super) room_opened_at: Option<Instant>,
  pub(super) sent_after_open_at: Option<Instant>,
  pub(super) drop_outgoing_after: Option<usize>,
  pub(super) refuse_every: Option<usize>,
  pub(super) refuse_every_count: usize,
}

impl EndpointSlot {
  fn new() -> Self {
    Self {
      rx: VecDeque::new(),
      recv_waker: None,
      writable: true,
      write_waker: None,
      drain_at: None,
      max_send_segments: 10,
      receive_segments: 1,
      may_fragment: false,
      max_recv_batch: 8,
      random_short_batch: false,
      random_would_block_pct: 0,
      scripted_recv_errs: VecDeque::new(),
      always_recv_err: None,
      recv_err_count: 0,
      scripted_send_faults: VecDeque::new(),
      sent_log: Vec::new(),
      record_sent: false,
      socket_wakes: 0,
      pacing_send_times: Vec::new(),
      record_send_times: false,
      hold_rx: false,
      recv_batches: 0,
      datagrams_delivered: 0,
      spurious_writable: false,
      wake_pending_writable: false,
      try_send_calls: 0,
      refused_sends: 0,
      gso_disable_on_multi: false,
      block_after_gso_disable: None,
      block_after_sends: None,
      block_sends_remaining: None,
      room_opened_at: None,
      sent_after_open_at: None,
      drop_outgoing_after: None,
      refuse_every: None,
      refuse_every_count: 0,
    }
  }
}

pub(super) type GroupRouter = Box<dyn FnMut(SocketAddr, &[usize]) -> usize + Send>;

pub(super) struct EndpointGroup {
  pub(super) members: Vec<Option<EndpointSlot>>,
  router: GroupRouter,
}

pub(super) struct SimWorld {
  pub(super) net: SimNet,
  pub(super) endpoints: HashMap<SocketAddr, EndpointSlot>,
  pub(super) groups: HashMap<SocketAddr, EndpointGroup>,
  pub(super) pump_waker: Option<Waker>,
  rng: u64,
}

impl SimWorld {
  pub(super) fn new(seed: u64, start: Instant) -> Arc<Mutex<Self>> {
    Arc::new(Mutex::new(Self {
      net: SimNet::new(seed, start),
      endpoints: HashMap::new(),
      groups: HashMap::new(),
      pump_waker: None,
      rng: seed ^ 0x9e37_79b9_7f4a_7c15,
    }))
  }

  fn slot(&self, addr: SocketAddr, member: Option<usize>) -> Option<&EndpointSlot> {
    match member {
      None => self.endpoints.get(&addr),
      Some(idx) => self
        .groups
        .get(&addr)
        .and_then(|g| g.members.get(idx))
        .and_then(Option::as_ref),
    }
  }

  fn slot_mut(&mut self, addr: SocketAddr, member: Option<usize>) -> Option<&mut EndpointSlot> {
    match member {
      None => self.endpoints.get_mut(&addr),
      Some(idx) => self
        .groups
        .get_mut(&addr)
        .and_then(|g| g.members.get_mut(idx))
        .and_then(Option::as_mut),
    }
  }

  pub(super) fn group_slot_mut(
    &mut self,
    addr: SocketAddr,
    member: usize,
  ) -> Option<&mut EndpointSlot> {
    self.slot_mut(addr, Some(member))
  }

  fn next_u32(&mut self) -> u32 {
    let mut x = self.rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.rng = x;
    (x >> 32) as u32
  }

  pub(super) fn set_plan(&mut self, plan: Plan) {
    self.net.set_plan(plan);
  }

  pub(super) fn wake_pump(&mut self) -> Option<Waker> {
    self.pump_waker.take()
  }

  /// Advances `SimNet` to `now`, delivering all due arrivals and scheduled writable drains.
  pub(super) fn advance_to(&mut self, now: Instant) -> Vec<Waker> {
    let arrivals = self.net.advance(now);
    let mut wakers = Vec::new();
    for a in arrivals {
      if let Some(slot) = self.endpoints.get_mut(&a.to()) {
        slot.rx.push_back(a);
        if !slot.hold_rx
          && let Some(wk) = slot.recv_waker.take()
        {
          slot.socket_wakes += 1;
          wakers.push(wk);
        }
      } else if let Some(group) = self.groups.get_mut(&a.to()) {
        let live: Vec<usize> = group
          .members
          .iter()
          .enumerate()
          .filter_map(|(i, s)| s.is_some().then_some(i))
          .collect();
        if !live.is_empty() {
          let chosen = (group.router)(a.from(), &live);
          if let Some(slot) = group.members.get_mut(chosen).and_then(Option::as_mut) {
            slot.rx.push_back(a);
            if !slot.hold_rx
              && let Some(wk) = slot.recv_waker.take()
            {
              slot.socket_wakes += 1;
              wakers.push(wk);
            }
          }
        }
      }
    }
    for slot in self.endpoints.values_mut().chain(
      self
        .groups
        .values_mut()
        .flat_map(|g| g.members.iter_mut().flatten()),
    ) {
      if let Some(at) = slot.drain_at
        && at <= now
      {
        slot.drain_at = None;
        slot.writable = true;
        if slot.room_opened_at.is_none() {
          slot.room_opened_at = Some(now);
        }
        if let Some(wk) = slot.write_waker.take() {
          slot.socket_wakes += 1;
          wakers.push(wk);
        }
      }
    }
    wakers
  }

  pub(super) fn next_event_time(&self) -> Option<Instant> {
    let next_net = self.net.next();
    let next_drain = self
      .endpoints
      .values()
      .chain(
        self
          .groups
          .values()
          .flat_map(|g| g.members.iter().flatten()),
      )
      .filter_map(|s| s.drain_at)
      .min();
    match (next_net, next_drain) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (a, b) => a.or(b),
    }
  }

  pub(super) fn set_writable(&mut self, addr: SocketAddr, writable: bool) -> Option<Waker> {
    let slot = self.endpoints.get_mut(&addr)?;
    slot.writable = writable;
    if writable {
      slot.drain_at = None;
      slot.socket_wakes += 1;
      slot.write_waker.take()
    } else {
      None
    }
  }

  pub(super) fn push_rx_error(&mut self, addr: SocketAddr, err: io::Error) -> Option<Waker> {
    let slot = self.endpoints.get_mut(&addr)?;
    slot.scripted_recv_errs.push_back(err);
    slot.socket_wakes += 1;
    slot.recv_waker.take()
  }
}

/// Marker type for tests running `Owner` over `SimNet` and tokio's paused clock.
pub(super) enum SimUdp {}

impl SealedUdp for SimUdp {
  type Runtime = agnostic_lite::tokio::TokioRuntime;
  type Net = agnostic_net::tokio::Net;
  type Socket = SimSocket;
}

impl Udp for SimUdp {}

pub(super) struct SimSocket {
  addr: SocketAddr,
  group_member: Option<usize>,
  world: Arc<Mutex<SimWorld>>,
  dropped: Option<Arc<AtomicBool>>,
}

impl SimSocket {
  pub(super) fn bind(world: Arc<Mutex<SimWorld>>, addr: SocketAddr) -> Self {
    world
      .lock()
      .unwrap()
      .endpoints
      .insert(addr, EndpointSlot::new());
    Self {
      addr,
      group_member: None,
      world,
      dropped: None,
    }
  }

  pub(super) fn bind_group(
    world: Arc<Mutex<SimWorld>>,
    addr: SocketAddr,
    n: usize,
    router: impl FnMut(SocketAddr, &[usize]) -> usize + Send + 'static,
  ) -> Vec<Self> {
    let members = (0..n).map(|_| Some(EndpointSlot::new())).collect();
    world.lock().unwrap().groups.insert(
      addr,
      EndpointGroup {
        members,
        router: Box::new(router),
      },
    );
    (0..n)
      .map(|idx| Self {
        addr,
        group_member: Some(idx),
        world: world.clone(),
        dropped: None,
      })
      .collect()
  }

  pub(super) fn with_drop_flag(mut self, flag: Arc<AtomicBool>) -> Self {
    self.dropped = Some(flag);
    self
  }
}

impl Drop for SimSocket {
  fn drop(&mut self) {
    if let Some(flag) = &self.dropped {
      flag.store(true, Ordering::Release);
    }
    if let Ok(mut w) = self.world.lock() {
      match self.group_member {
        None => {
          w.endpoints.remove(&self.addr);
        }
        Some(idx) => {
          if let Some(group) = w.groups.get_mut(&self.addr) {
            if let Some(slot) = group.members.get_mut(idx) {
              *slot = None;
            }
            if group.members.iter().all(Option::is_none) {
              w.groups.remove(&self.addr);
            }
          }
        }
      }
    }
  }
}

fn ecn_to_bits(ecn: Option<quinn_udp::EcnCodepoint>) -> u8 {
  match ecn {
    Some(quinn_udp::EcnCodepoint::Ect1) => 0b01,
    Some(quinn_udp::EcnCodepoint::Ect0) => 0b10,
    Some(quinn_udp::EcnCodepoint::Ce) => 0b11,
    None => 0,
  }
}

fn bits_to_ecn(bits: u8) -> Option<quinn_udp::EcnCodepoint> {
  match bits & 0b11 {
    0b01 => Some(quinn_udp::EcnCodepoint::Ect1),
    0b10 => Some(quinn_udp::EcnCodepoint::Ect0),
    0b11 => Some(quinn_udp::EcnCodepoint::Ce),
    _ => None,
  }
}

impl UdpIo for SimSocket {
  fn from_std(_socket: std::net::UdpSocket, _buffer_bytes: usize) -> io::Result<Self> {
    Err(io::Error::new(
      io::ErrorKind::Unsupported,
      "SimSocket must be constructed via SimSocket::bind",
    ))
  }

  fn local_addr(&self) -> io::Result<SocketAddr> {
    Ok(self.addr)
  }

  fn poll_recv(
    &self,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn_udp::RecvMeta],
  ) -> Poll<io::Result<usize>> {
    let mut w = self.world.lock().unwrap();
    let short_rand = w.next_u32();
    let Some(slot) = w.slot_mut(self.addr, self.group_member) else {
      return Poll::Pending;
    };

    if let Some(err) = slot.scripted_recv_errs.pop_front() {
      slot.recv_err_count += 1;
      return Poll::Ready(Err(err));
    }
    if let Some(make_err) = slot.always_recv_err {
      slot.recv_err_count += 1;
      return Poll::Ready(Err(make_err()));
    }

    if slot.hold_rx || slot.rx.is_empty() {
      slot.recv_waker = Some(cx.waker().clone());
      return Poll::Pending;
    }

    let cap = bufs.len().min(meta.len()).min(slot.max_recv_batch).max(1);
    let limit = if slot.random_short_batch {
      ((short_rand as usize) % cap) + 1
    } else {
      cap
    };

    let mut count = 0usize;
    while count < limit {
      let Some(arrival) = slot.rx.pop_front() else {
        break;
      };
      let data = arrival.data();
      let copy_len = data.len().min(bufs[count].len());
      bufs[count][..copy_len].copy_from_slice(&data[..copy_len]);
      let stride = arrival.stride().unwrap_or(copy_len);
      let mut m = quinn_udp::RecvMeta::default();
      m.addr = arrival.from();
      m.len = copy_len;
      m.stride = stride;
      m.ecn = bits_to_ecn(arrival.ecn());
      m.dst_ip = Some(self.addr.ip());
      meta[count] = m;
      count += 1;
    }

    if count > 0 {
      slot.recv_batches += 1;
      slot.datagrams_delivered += count;
    }
    Poll::Ready(Ok(count))
  }

  fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let mut w = self.world.lock().unwrap();
    let Some(slot) = w.slot_mut(self.addr, self.group_member) else {
      return Poll::Pending;
    };
    if slot.writable || slot.spurious_writable {
      Poll::Ready(Ok(()))
    } else if slot.wake_pending_writable {
      cx.waker().wake_by_ref();
      Poll::Pending
    } else {
      slot.write_waker = Some(cx.waker().clone());
      Poll::Pending
    }
  }

  fn try_send(&self, transmit: &quinn_udp::Transmit<'_>) -> io::Result<()> {
    let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
    let (res, wake_list) = {
      let mut w = self.world.lock().unwrap();
      let mut wake_list = w.advance_to(now);
      let roll = w.next_u32() % 100;
      let Some(slot) = w.slot_mut(self.addr, self.group_member) else {
        drop(w);
        for wk in wake_list {
          wk.wake();
        }
        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "socket closed"));
      };
      slot.try_send_calls += 1;

      if slot.gso_disable_on_multi
        && transmit
          .segment_size
          .is_some_and(|seg| seg > 0 && seg < transmit.contents.len())
      {
        slot.gso_disable_on_multi = false;
        slot.max_send_segments = 1;
        slot.block_after_sends = slot.block_after_gso_disable.take();
        drop(w);
        for wk in wake_list {
          wk.wake();
        }
        return Err(io::Error::other("simulated GSO EIO"));
      }

      if let Some(every) = slot.refuse_every
        && every > 0
      {
        slot.refuse_every_count = slot.refuse_every_count.saturating_add(1);
        if slot.refuse_every_count.is_multiple_of(every) {
          drop(w);
          for wk in wake_list {
            wk.wake();
          }
          return Err(io::Error::from(io::ErrorKind::HostUnreachable));
        }
      }

      if let Some(fault) = slot.scripted_send_faults.pop_front() {
        let out = match fault {
          SendFault::Error(err) => Err(err),
          SendFault::GsoDisable(err) => {
            slot.max_send_segments = 1;
            Err(err)
          }
          SendFault::Panic => {
            drop(w);
            for wk in wake_list {
              wk.wake();
            }
            panic!("scripted try_send panic");
          }
        };
        drop(w);
        for wk in wake_list {
          wk.wake();
        }
        return out;
      }

      if let Some(rem) = slot.block_sends_remaining
        && rem > 0
      {
        let next = rem - 1;
        slot.block_sends_remaining = Some(next);
        if next == 0 {
          slot.room_opened_at = Some(now);
          slot.writable = true;
        }
        drop(w);
        for wk in wake_list {
          wk.wake();
        }
        return Err(io::Error::from(io::ErrorKind::WouldBlock));
      }

      if !slot.writable {
        slot.refused_sends += 1;
        drop(w);
        for wk in wake_list {
          wk.wake();
        }
        return Err(io::Error::from(io::ErrorKind::WouldBlock));
      }

      if slot.random_would_block_pct > 0 && roll < slot.random_would_block_pct {
        slot.writable = false;
        slot.drain_at = Some(now + Duration::from_micros(500));
        if let Some(wk) = w.wake_pump() {
          wake_list.push(wk);
        }
        (Err(io::Error::from(io::ErrorKind::WouldBlock)), wake_list)
      } else {
        if slot.room_opened_at.is_some() && slot.sent_after_open_at.is_none() {
          slot.sent_after_open_at = Some(now);
        }
        if let Some(left) = slot.block_after_sends {
          if left == 0 {
            slot.block_after_sends = None;
            slot.writable = false;
            slot.drain_at = Some(now + Duration::from_millis(5));
            if let Some(wk) = w.wake_pump() {
              wake_list.push(wk);
            }
            drop(w);
            for wk in wake_list {
              wk.wake();
            }
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
          }
          slot.block_after_sends = Some(left - 1);
        }
        if slot.record_sent {
          slot.sent_log.push((
            transmit.destination,
            transmit.segment_size,
            transmit.contents.to_vec(),
          ));
        }
        if slot.record_send_times {
          slot.pacing_send_times.push(now);
        }
        if let Some(left) = slot.drop_outgoing_after {
          if left == 0 {
            drop(w);
            for wk in wake_list {
              wk.wake();
            }
            return Ok(());
          }
          slot.drop_outgoing_after = Some(left - 1);
        }
        let ecn = ecn_to_bits(transmit.ecn);
        w.net.send(
          self.addr,
          transmit.destination,
          ecn,
          transmit.segment_size,
          transmit.contents,
        );
        if let Some(wk) = w.wake_pump() {
          wake_list.push(wk);
        }
        (Ok(()), wake_list)
      }
    };
    for wk in wake_list {
      wk.wake();
    }
    res
  }

  fn max_send_segments(&self) -> usize {
    self
      .world
      .lock()
      .unwrap()
      .slot(self.addr, self.group_member)
      .map_or(1, |s| s.max_send_segments)
  }

  fn receive_segments(&self) -> usize {
    self
      .world
      .lock()
      .unwrap()
      .slot(self.addr, self.group_member)
      .map_or(1, |s| s.receive_segments)
  }

  fn may_fragment(&self) -> bool {
    self
      .world
      .lock()
      .unwrap()
      .slot(self.addr, self.group_member)
      .is_some_and(|s| s.may_fragment)
  }
}

/// Drives `SimNet` delivery and scheduled socket drains against tokio's paused clock.
pub(super) fn spawn_sim_pump(
  world: Arc<Mutex<SimWorld>>,
) -> (Arc<AtomicBool>, ::tokio::task::JoinHandle<()>) {
  let stop = Arc::new(AtomicBool::new(false));
  let stop_bg = stop.clone();
  let handle = ::tokio::spawn(async move {
    let mut sleep: Option<Pin<Box<::tokio::time::Sleep>>> = None;
    let mut armed_at: Option<Instant> = None;

    while !stop_bg.load(Ordering::Acquire) {
      let now = LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now();
      let (next_at, wakers) = {
        let mut w = world.lock().unwrap();
        let wakers = w.advance_to(now);
        let next_at = w.next_event_time();
        (next_at, wakers)
      };

      for wk in wakers {
        wk.wake();
      }

      if next_at.is_some_and(|at| at <= LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now()) {
        ::tokio::task::yield_now().await;
        continue;
      }

      // Park until either `next_at` fires or `try_send` wakes `pump_waker`.
      core::future::poll_fn(|cx| {
        if stop_bg.load(Ordering::Acquire) {
          return Poll::Ready(());
        }
        let current_next = {
          let mut w = world.lock().unwrap();
          let cur = w.next_event_time();
          if cur != next_at {
            return Poll::Ready(());
          }
          w.pump_waker = Some(cx.waker().clone());
          cur
        };

        if let Some(target) = current_next {
          if target <= LazyTimer::<agnostic_lite::tokio::TokioRuntime>::now() {
            return Poll::Ready(());
          }
          match (&mut sleep, armed_at) {
            (Some(sl), Some(prev)) if prev == target => {
              if sl.as_mut().poll(cx).is_ready() {
                armed_at = None;
                return Poll::Ready(());
              }
            }
            (Some(sl), _) => {
              sl.as_mut().reset(target.into());
              armed_at = Some(target);
              if sl.as_mut().poll(cx).is_ready() {
                armed_at = None;
                return Poll::Ready(());
              }
            }
            (None, _) => {
              let mut sl = Box::pin(::tokio::time::sleep_until(target.into()));
              armed_at = Some(target);
              if sl.as_mut().poll(cx).is_ready() {
                armed_at = None;
                return Poll::Ready(());
              }
              sleep = Some(sl);
            }
          }
        }

        Poll::Pending
      })
      .await;
    }
  });
  (stop, handle)
}

/// Counting waker wrapper forwarding wakeups to an inner waker while recording every wake.
pub(super) struct CountingWaker {
  pub(super) wakes: AtomicUsize,
  inner: Mutex<Option<Waker>>,
}

impl CountingWaker {
  pub(super) fn new() -> Arc<Self> {
    Arc::new(Self {
      wakes: AtomicUsize::new(0),
      inner: Mutex::new(None),
    })
  }

  pub(super) fn set_inner(&self, waker: &Waker) {
    *self.inner.lock().unwrap() = Some(waker.clone());
  }

  pub(super) fn count(&self) -> usize {
    self.wakes.load(Ordering::Acquire)
  }
}

impl std::task::Wake for CountingWaker {
  fn wake(self: Arc<Self>) {
    self.wakes.fetch_add(1, Ordering::AcqRel);
    if let Some(w) = self.inner.lock().unwrap().as_ref() {
      w.wake_by_ref();
    }
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.wakes.fetch_add(1, Ordering::AcqRel);
    if let Some(w) = self.inner.lock().unwrap().as_ref() {
      w.wake_by_ref();
    }
  }
}
