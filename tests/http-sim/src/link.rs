use futures_util::{AsyncRead, AsyncWrite};
use std::{
  collections::VecDeque,
  fmt,
  future::Future,
  io,
  ops::Range,
  pin::Pin,
  sync::{Arc, Mutex, PoisonError},
  task::{Context, Poll, Waker},
  time::Duration,
};
use tokio::time::{Instant as TokioInstant, Sleep, sleep_until};

/// Default per-direction in-flight buffer limit: 64 KiB.
const DEFAULT_BUFFER: usize = 64 * 1024;

/// Which end of a simulated [`link`] an event applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
  /// The first end returned by [`link`].
  Left,
  /// The second end returned by [`link`].
  Right,
}

impl Side {
  const fn index(self) -> usize {
    match self {
      Self::Left => 0,
      Self::Right => 1,
    }
  }

  const fn other(self) -> Self {
    match self {
      Self::Left => Self::Right,
      Self::Right => Self::Left,
    }
  }
}

/// Fault, timing, and buffering configuration for [`link`].
///
/// Without any `with_*` call: no cuts, no delays, and at most 64 KiB in flight
/// in each direction.
#[derive(Clone, Debug)]
pub struct Plan {
  cuts: bool,
  delays: Option<Range<Duration>>,
  buffer: usize,
  stall: [Option<(u64, Duration)>; 2],
  half_close: [Option<u64>; 2],
  close: [Option<u64>; 2],
  reset: [Option<u64>; 2],
  stop_and_eof: [Option<u64>; 2],
  write_error: [Option<u64>; 2],
}

impl Default for Plan {
  fn default() -> Self {
    Self::new()
  }
}

impl Plan {
  /// Creates a clean plan: no cuts, no delays, and a 64 KiB buffer per direction.
  pub fn new() -> Self {
    Self {
      cuts: false,
      delays: None,
      buffer: DEFAULT_BUFFER,
      stall: [None, None],
      half_close: [None, None],
      close: [None, None],
      reset: [None, None],
      stop_and_eof: [None, None],
      write_error: [None, None],
    }
  }

  /// Splits each read and write to a seeded size (at least 1 byte), with one call
  /// in four returning `Poll::Pending` first and waking its task immediately.
  #[must_use]
  pub fn with_cuts(mut self) -> Self {
    self.cuts = true;
    self
  }

  /// Delays delivery of written bytes by a seeded duration in `range`, keeping
  /// delivery strictly in write order.
  #[must_use]
  pub fn with_delays(mut self, range: Range<Duration>) -> Self {
    self.delays = Some(range);
    self
  }

  /// Caps the bytes in flight in each direction at `bytes`.
  ///
  /// Writes into a full direction return `Poll::Pending` until the peer reads.
  #[must_use]
  pub fn with_buffer(mut self, bytes: usize) -> Self {
    self.buffer = bytes.max(1);
    self
  }

  /// Stalls writes from `side` for `duration` once `side` has written `at` bytes.
  #[must_use]
  pub fn with_stall(mut self, side: Side, at: u64, duration: Duration) -> Self {
    self.stall[side.index()] = Some((at, duration));
    self
  }

  /// Half-closes `side`'s write direction once `side` has written `at` bytes, as
  /// if `side` had called `poll_close`.
  #[must_use]
  pub fn with_half_close(mut self, side: Side, at: u64) -> Self {
    self.half_close[side.index()] = Some(at);
    self
  }

  /// Closes the connection cleanly without a reset once `side` has written `at`
  /// bytes. The peer still reads all bytes written before the close, then EOF.
  #[must_use]
  pub fn with_close(mut self, side: Side, at: u64) -> Self {
    self.close[side.index()] = Some(at);
    self
  }

  /// Resets the connection once `side` has written `at` bytes: unread bytes are
  /// lost and every call at both ends returns `ConnectionReset`.
  #[must_use]
  pub fn with_reset(mut self, side: Side, at: u64) -> Self {
    self.reset[side.index()] = Some(at);
    self
  }

  /// Stops accepting writes from `side` once `side` has written `at` bytes
  /// (`poll_write` returns `Poll::Pending`, never an error) and closes the
  /// peer's write half so `side`'s `poll_read` sees EOF behind any bytes
  /// already sent. The peer still reads all `at` bytes, then EOF.
  #[must_use]
  pub fn with_stop_and_eof(mut self, side: Side, at: u64) -> Self {
    self.stop_and_eof[side.index()] = Some(at);
    self
  }

  /// Fails further writes from `side` with `BrokenPipe` once `side` has
  /// written `at` bytes, without closing `side`'s read direction or resetting
  /// bytes in flight from the peer.
  #[must_use]
  pub fn with_write_error(mut self, side: Side, at: u64) -> Self {
    self.write_error[side.index()] = Some(at);
    self
  }
}

/// Deterministic splitmix64 PRNG so simulations depend only on `seed`.
struct Rng {
  state: u64,
}

impl Rng {
  fn new(seed: u64) -> Self {
    Self {
      state: seed ^ 0x9E37_79B9_7F4A_7C15,
    }
  }

  fn next_u64(&mut self) -> u64 {
    self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }

  fn cut(&mut self, max: usize) -> usize {
    if max <= 1 {
      return max;
    }
    // Exercise small framing splits often while still moving larger blocks quickly.
    let bound = if (self.next_u64() & 3) == 0 {
      max.min(32)
    } else {
      max
    };
    1 + (self.next_u64() as usize % bound)
  }

  fn delay(&mut self, range: &Range<Duration>) -> Duration {
    let start_ns = range.start.as_nanos();
    let end_ns = range.end.as_nanos();
    if end_ns <= start_ns {
      return range.start;
    }
    let span = end_ns - start_ns;
    let offset = (u128::from(self.next_u64()) % span) as u64;
    range.start + Duration::from_nanos(offset)
  }
}

struct Packet {
  deliver_at: TokioInstant,
  data: Vec<u8>,
  pos: usize,
}

impl Packet {
  fn remaining(&self) -> &[u8] {
    &self.data[self.pos..]
  }
}

struct Direction {
  queue: VecDeque<Packet>,
  in_flight: usize,
  written: u64,
  last_deliver_at: Option<TokioInstant>,
  write_closed: bool,
  stop_writes: bool,
  fail_writes: bool,
  full_close_arrives_at: Option<TokioInstant>,
  stall_until: Option<TokioInstant>,
  stall_done: bool,
  read_waker: Option<Waker>,
  write_waker: Option<Waker>,
}

impl Direction {
  const fn new() -> Self {
    Self {
      queue: VecDeque::new(),
      in_flight: 0,
      written: 0,
      last_deliver_at: None,
      write_closed: false,
      stop_writes: false,
      fail_writes: false,
      full_close_arrives_at: None,
      stall_until: None,
      stall_done: false,
      read_waker: None,
      write_waker: None,
    }
  }
}

#[derive(Default)]
struct TraceData {
  sent: Vec<u8>,
  writes: Vec<usize>,
  read_into: Vec<(usize, usize)>,
}

struct LinkState {
  plan: Plan,
  rng: Rng,
  dirs: [Direction; 2],
  traces: [TraceData; 2],
  reset: bool,
}

impl LinkState {
  fn push_waker(slot: &mut [Option<Waker>; 4], waker: Option<Waker>) {
    if let Some(w) = waker {
      for entry in slot.iter_mut() {
        if entry.is_none() {
          *entry = Some(w);
          return;
        }
      }
    }
  }

  fn trigger_reset(&mut self, to_wake: &mut [Option<Waker>; 4]) {
    if self.reset {
      return;
    }
    self.reset = true;
    for dir in &mut self.dirs {
      dir.queue.clear();
      dir.in_flight = 0;
      dir.write_closed = true;
      Self::push_waker(to_wake, dir.read_waker.take());
      Self::push_waker(to_wake, dir.write_waker.take());
    }
  }

  fn trigger_full_close(
    &mut self,
    sender: Side,
    arrives_at: TokioInstant,
    to_wake: &mut [Option<Waker>; 4],
  ) {
    let s = sender.index();
    let p = sender.other().index();
    self.dirs[s].write_closed = true;
    self.dirs[s].full_close_arrives_at = Some(match self.dirs[s].full_close_arrives_at {
      Some(prev) => prev.min(arrives_at),
      None => arrives_at,
    });
    Self::push_waker(to_wake, self.dirs[s].read_waker.take());
    Self::push_waker(to_wake, self.dirs[p].read_waker.take());
    Self::push_waker(to_wake, self.dirs[p].write_waker.take());
    Self::push_waker(to_wake, self.dirs[s].write_waker.take());
  }

  /// Smallest positive distance from `written` to any upcoming write threshold
  /// configured for `side`.
  fn next_write_cap(&self, side: Side) -> usize {
    let idx = side.index();
    let written = self.dirs[idx].written;
    let mut cap = usize::MAX;
    if !self.dirs[idx].stall_done
      && let Some((at, _)) = self.plan.stall[idx]
      && at > written
    {
      cap = cap.min(usize::try_from(at - written).unwrap_or(usize::MAX));
    }
    for maybe_at in [
      self.plan.half_close[idx],
      self.plan.close[idx],
      self.plan.reset[idx],
      self.plan.stop_and_eof[idx],
      self.plan.write_error[idx],
    ] {
      if let Some(at) = maybe_at
        && at > written
      {
        cap = cap.min(usize::try_from(at - written).unwrap_or(usize::MAX));
      }
    }
    cap
  }

  fn apply_post_write_faults(
    &mut self,
    side: Side,
    deliver_at: TokioInstant,
    to_wake: &mut [Option<Waker>; 4],
  ) {
    let idx = side.index();
    let written = self.dirs[idx].written;
    if self.plan.reset[idx].is_some_and(|at| written >= at) {
      self.trigger_reset(to_wake);
    } else if self.plan.close[idx].is_some_and(|at| written >= at) {
      self.trigger_full_close(side, deliver_at, to_wake);
    } else if self.plan.stop_and_eof[idx].is_some_and(|at| written >= at) {
      let peer_idx = side.other().index();
      self.dirs[idx].stop_writes = true;
      self.dirs[peer_idx].write_closed = true;
      Self::push_waker(to_wake, self.dirs[idx].read_waker.take());
      Self::push_waker(to_wake, self.dirs[peer_idx].read_waker.take());
    } else if self.plan.write_error[idx].is_some_and(|at| written >= at) {
      self.dirs[idx].fail_writes = true;
    } else if self.plan.half_close[idx].is_some_and(|at| written >= at) {
      self.dirs[idx].write_closed = true;
      Self::push_waker(to_wake, self.dirs[idx].read_waker.take());
    }
  }
}

/// Live view of the traffic recorded for one [`End`].
///
/// Can be cloned and inspected while the [`End`] is still in use.
#[derive(Clone)]
pub struct Trace {
  side: Side,
  shared: Arc<Mutex<LinkState>>,
}

impl Trace {
  /// Every byte that the link has accepted from this end, in write order.
  pub fn sent(&self) -> Vec<u8> {
    let state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
    state.traces[self.side.index()].sent.clone()
  }

  /// Number of bytes accepted in each non-empty write call on this end.
  pub fn writes(&self) -> Vec<usize> {
    let state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
    state.traces[self.side.index()].writes.clone()
  }

  /// Address and filled byte count `(ptr, len)` of each buffer that a read on
  /// this end has filled.
  pub fn read_into(&self) -> Vec<(usize, usize)> {
    let state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
    state.traces[self.side.index()].read_into.clone()
  }
}

impl fmt::Debug for Trace {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
    let data = &state.traces[self.side.index()];
    f.debug_struct("Trace")
      .field("side", &self.side)
      .field("sent_len", &data.sent.len())
      .field("write_calls", &data.writes.len())
      .field("read_calls", &data.read_into.len())
      .finish()
  }
}

/// One end of a simulated stream created by [`link`].
///
/// Implements `futures_util`'s `AsyncRead` and `AsyncWrite`, and is `Unpin + Send`.
/// Dropping an end closes the link, or resets it if bytes for this end lie unread.
pub struct End {
  side: Side,
  shared: Arc<Mutex<LinkState>>,
  read_sleep: Option<Pin<Box<Sleep>>>,
  write_sleep: Option<Pin<Box<Sleep>>>,
  read_just_yielded: bool,
  write_just_yielded: bool,
}

impl End {
  /// Returns a [`Trace`] handle observing this end's reads and writes.
  pub fn trace(&self) -> Trace {
    Trace {
      side: self.side,
      shared: Arc::clone(&self.shared),
    }
  }
}

impl fmt::Debug for End {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("End").field("side", &self.side).finish()
  }
}

impl Drop for End {
  fn drop(&mut self) {
    let mut to_wake = [const { None }; 4];
    {
      let mut state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
      if !state.reset {
        let peer = self.side.other();
        if state.dirs[peer.index()].in_flight > 0 {
          state.trigger_reset(&mut to_wake);
        } else {
          let arrives_at = state.dirs[self.side.index()]
            .queue
            .back()
            .map(|pkt| pkt.deliver_at)
            .unwrap_or_else(TokioInstant::now);
          state.trigger_full_close(self.side, arrives_at, &mut to_wake);
        }
      }
    }
    for waker in to_wake.into_iter().flatten() {
      waker.wake();
    }
  }
}

fn poll_sleep_slot(
  slot: &mut Option<Pin<Box<Sleep>>>,
  deadline: TokioInstant,
  cx: &mut Context<'_>,
) -> Poll<()> {
  match slot {
    Some(sleep) => {
      if sleep.deadline() != deadline {
        sleep.as_mut().reset(deadline);
      }
      sleep.as_mut().poll(cx)
    }
    None => {
      let mut sleep = Box::pin(sleep_until(deadline));
      let poll = sleep.as_mut().poll(cx);
      *slot = Some(sleep);
      poll
    }
  }
}

impl AsyncRead for End {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    let side = this.side;
    let peer = side.other();

    loop {
      let wait_until;
      {
        let mut state = this.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if state.reset {
          return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        let now = TokioInstant::now();
        let peer_idx = peer.index();

        if let Some(front) = state.dirs[peer_idx].queue.front() {
          if front.deliver_at > now {
            wait_until = front.deliver_at;
            state.dirs[peer_idx].read_waker = Some(cx.waker().clone());
          } else {
            if buf.is_empty() {
              return Poll::Ready(Ok(0));
            }
            let peer_closed_arrived = state.dirs[peer_idx]
              .full_close_arrives_at
              .is_some_and(|arrives_at| now >= arrives_at);
            if state.plan.cuts
              && !peer_closed_arrived
              && !this.read_just_yielded
              && (state.rng.next_u64() & 3) == 0
            {
              this.read_just_yielded = true;
              drop(state);
              cx.waker().wake_by_ref();
              return Poll::Pending;
            }
            this.read_just_yielded = false;

            let mut ready_avail = 0usize;
            for pkt in &state.dirs[peer_idx].queue {
              if pkt.deliver_at > now || ready_avail >= buf.len() {
                break;
              }
              ready_avail = ready_avail
                .saturating_add(pkt.remaining().len())
                .min(buf.len());
            }

            let take = if state.plan.cuts {
              state.rng.cut(ready_avail)
            } else {
              ready_avail
            };

            let mut copied = 0usize;
            while copied < take {
              let Some(front) = state.dirs[peer_idx].queue.front_mut() else {
                break;
              };
              let rem = front.remaining();
              let n = rem.len().min(take - copied);
              buf[copied..copied + n].copy_from_slice(&rem[..n]);
              front.pos += n;
              copied += n;
              if front.pos >= front.data.len() {
                state.dirs[peer_idx].queue.pop_front();
              }
            }
            state.dirs[peer_idx].in_flight -= copied;
            state.traces[side.index()]
              .read_into
              .push((buf.as_ptr() as usize, copied));
            let peer_write_waker = state.dirs[peer_idx].write_waker.take();
            drop(state);
            if let Some(waker) = peer_write_waker {
              waker.wake();
            }
            return Poll::Ready(Ok(copied));
          }
        } else if state.dirs[peer_idx].write_closed
          || state.dirs[peer_idx].stop_writes
          || state.dirs[side.index()].full_close_arrives_at.is_some()
        {
          return Poll::Ready(Ok(0));
        } else {
          state.dirs[peer_idx].read_waker = Some(cx.waker().clone());
          return Poll::Pending;
        }
      }

      if poll_sleep_slot(&mut this.read_sleep, wait_until, cx).is_pending() {
        return Poll::Pending;
      }
    }
  }
}

impl AsyncWrite for End {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    let side = this.side;
    let peer = side.other();
    let side_idx = side.index();
    let peer_idx = peer.index();

    loop {
      {
        let mut state = this.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if state.reset {
          return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        if state.dirs[side_idx].write_closed || state.dirs[side_idx].fail_writes {
          return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if state.dirs[side_idx].stop_writes {
          state.dirs[side_idx].write_waker = Some(cx.waker().clone());
          return Poll::Pending;
        }

        let now = TokioInstant::now();

        // Check whether a full close from the peer has already reached this end.
        let peer_closing = match state.dirs[peer_idx].full_close_arrives_at {
          Some(arrives_at) if now >= arrives_at => {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
          }
          Some(_) => true,
          None => false,
        };

        // Check stall on this side.
        if !state.dirs[side_idx].stall_done
          && let Some((at, dur)) = state.plan.stall[side_idx]
          && state.dirs[side_idx].written >= at
        {
          if dur.is_zero() {
            state.dirs[side_idx].stall_done = true;
          } else {
            let end = *state.dirs[side_idx]
              .stall_until
              .get_or_insert_with(|| now + dur);
            if now < end {
              state.dirs[side_idx].write_waker = Some(cx.waker().clone());
              drop(state);
              if poll_sleep_slot(&mut this.write_sleep, end, cx).is_pending() {
                return Poll::Pending;
              }
              continue;
            }
            state.dirs[side_idx].stall_done = true;
          }
        }

        if buf.is_empty() {
          return Poll::Ready(Ok(0));
        }

        // If the peer's full close is still in flight, accept writes and discard them.
        if peer_closing {
          if state.plan.cuts && !this.write_just_yielded && (state.rng.next_u64() & 3) == 0 {
            this.write_just_yielded = true;
            drop(state);
            cx.waker().wake_by_ref();
            return Poll::Pending;
          }
          this.write_just_yielded = false;

          let cap = buf.len().min(state.next_write_cap(side));
          let take = if state.plan.cuts {
            state.rng.cut(cap)
          } else {
            cap
          };
          state.dirs[side_idx].written += take as u64;
          state.traces[side_idx].sent.extend_from_slice(&buf[..take]);
          state.traces[side_idx].writes.push(take);
          let mut to_wake = [const { None }; 4];
          state.apply_post_write_faults(side, now, &mut to_wake);
          drop(state);
          for waker in to_wake.into_iter().flatten() {
            waker.wake();
          }
          return Poll::Ready(Ok(take));
        }

        let space = state
          .plan
          .buffer
          .saturating_sub(state.dirs[side_idx].in_flight);
        if space == 0 {
          state.dirs[side_idx].write_waker = Some(cx.waker().clone());
          return Poll::Pending;
        }

        if state.plan.cuts && !this.write_just_yielded && (state.rng.next_u64() & 3) == 0 {
          this.write_just_yielded = true;
          drop(state);
          cx.waker().wake_by_ref();
          return Poll::Pending;
        }
        this.write_just_yielded = false;

        let cap = buf.len().min(space).min(state.next_write_cap(side));
        let take = if state.plan.cuts {
          state.rng.cut(cap)
        } else {
          cap
        };

        let delay = match state.plan.delays.clone() {
          Some(range) => state.rng.delay(&range),
          None => Duration::ZERO,
        };
        let target = now + delay;
        let deliver_at = state.dirs[side_idx]
          .last_deliver_at
          .map_or(target, |prev| prev.max(target));
        state.dirs[side_idx].last_deliver_at = Some(deliver_at);

        state.dirs[side_idx].queue.push_back(Packet {
          deliver_at,
          data: buf[..take].to_vec(),
          pos: 0,
        });
        state.dirs[side_idx].in_flight += take;
        state.dirs[side_idx].written += take as u64;
        state.traces[side_idx].sent.extend_from_slice(&buf[..take]);
        state.traces[side_idx].writes.push(take);

        let mut to_wake = [const { None }; 4];
        LinkState::push_waker(&mut to_wake, state.dirs[side_idx].read_waker.take());
        state.apply_post_write_faults(side, deliver_at, &mut to_wake);
        drop(state);
        for waker in to_wake.into_iter().flatten() {
          waker.wake();
        }
        return Poll::Ready(Ok(take));
      }
    }
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
    if state.reset {
      return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
    }
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let read_waker = {
      let mut state = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
      if state.reset {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
      }
      let idx = self.side.index();
      state.dirs[idx].write_closed = true;
      state.dirs[idx].read_waker.take()
    };
    if let Some(waker) = read_waker {
      waker.wake();
    }
    Poll::Ready(Ok(()))
  }
}

/// Two ends of a stream over a simulated network that `seed` and `plan` control.
///
/// The clock is `tokio`'s paused clock.
pub fn link(seed: u64, plan: Plan) -> (End, End) {
  let mut state = LinkState {
    plan,
    rng: Rng::new(seed),
    dirs: [Direction::new(), Direction::new()],
    traces: [TraceData::default(), TraceData::default()],
    reset: false,
  };
  let mut unused_wakers = [const { None }; 4];
  let now = TokioInstant::now();
  for side in [Side::Left, Side::Right] {
    let idx = side.index();
    if state.plan.reset[idx] == Some(0) {
      state.trigger_reset(&mut unused_wakers);
    } else if state.plan.close[idx] == Some(0) {
      state.trigger_full_close(side, now, &mut unused_wakers);
    } else if state.plan.stop_and_eof[idx] == Some(0) {
      let peer_idx = side.other().index();
      state.dirs[idx].stop_writes = true;
      state.dirs[peer_idx].write_closed = true;
    } else if state.plan.write_error[idx] == Some(0) {
      state.dirs[idx].fail_writes = true;
    } else if state.plan.half_close[idx] == Some(0) {
      state.dirs[idx].write_closed = true;
    }
  }
  let shared = Arc::new(Mutex::new(state));
  let left = End {
    side: Side::Left,
    shared: Arc::clone(&shared),
    read_sleep: None,
    write_sleep: None,
    read_just_yielded: false,
    write_just_yielded: false,
  };
  let right = End {
    side: Side::Right,
    shared,
    read_sleep: None,
    write_sleep: None,
    read_just_yielded: false,
    write_just_yielded: false,
  };
  (left, right)
}
