//! Lock-free diagnostic probes for tracing stalled async streams and wakers.

use std::{
  cell::Cell,
  collections::BTreeMap,
  fmt::Write as _,
  sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering},
  },
  task::{Context, Poll},
  time::Instant,
};

/// Result code: no call recorded yet.
pub const RES_NONE: u8 = 0;
/// Result code: `Poll::Pending`.
pub const RES_PENDING: u8 = 1;
/// Result code: `Poll::Ready(Ok(_))`.
pub const RES_OK: u8 = 2;
/// Result code: `Poll::Ready(Err(_))`.
pub const RES_ERR: u8 = 3;

/// Number of recent events kept in each stream's lock-free ring buffer.
const RING_LEN: usize = 32;

thread_local! {
  /// Caller tag propagated from `Layer` methods into `Transport` trait calls.
  static TLS_CALLER: Cell<u8> = const { Cell::new(0) };
}

/// RAII guard restoring the previous `TLS_CALLER` tag on drop.
pub(crate) struct TlsCallerGuard(u8);

impl Drop for TlsCallerGuard {
  fn drop(&mut self) {
    TLS_CALLER.with(|cell| cell.set(self.0));
  }
}

/// Marks the active `Layer` entry point for transport probe attribution.
pub(crate) fn enter_tls_caller(tag: u8) -> TlsCallerGuard {
  let prev = TLS_CALLER.with(|cell| cell.replace(tag));
  TlsCallerGuard(prev)
}

/// Reads the current `Layer` caller tag, or `0` outside TLS calls.
pub(crate) fn current_tls_caller() -> u8 {
  TLS_CALLER.with(Cell::get)
}

/// Milliseconds elapsed since process probe epoch.
pub fn epoch_ms() -> u64 {
  static START: OnceLock<Instant> = OnceLock::new();
  let start = START.get_or_init(Instant::now);
  u64::try_from(Instant::now().saturating_duration_since(*start).as_millis()).unwrap_or(u64::MAX)
}

/// Optional `SO_SNDBUF` override (in bytes) applied to client sockets; `0` means unset.
static SO_SNDBUF_OVERRIDE: AtomicUsize = AtomicUsize::new(0);
/// Most recently observed actual kernel `SO_SNDBUF` after applying options.
static LAST_ACTUAL_SO_SNDBUF: AtomicUsize = AtomicUsize::new(0);

/// Sets or clears the client `SO_SNDBUF` override used by the stall matrix.
pub fn set_so_sndbuf(bytes: Option<usize>) {
  SO_SNDBUF_OVERRIDE.store(bytes.unwrap_or(0), Ordering::Relaxed);
  LAST_ACTUAL_SO_SNDBUF.store(0, Ordering::Relaxed);
}

/// Returns the active client `SO_SNDBUF` override, if any.
pub(crate) fn so_sndbuf_override() -> Option<usize> {
  let val = SO_SNDBUF_OVERRIDE.load(Ordering::Relaxed);
  (val > 0).then_some(val)
}

/// Records the kernel-reported `SO_SNDBUF` of a freshly dialled socket.
pub(crate) fn record_actual_so_sndbuf(bytes: usize) {
  LAST_ACTUAL_SO_SNDBUF.store(bytes, Ordering::Relaxed);
}

/// Returns the most recently recorded kernel `SO_SNDBUF` value.
pub fn last_actual_so_sndbuf() -> usize {
  LAST_ACTUAL_SO_SNDBUF.load(Ordering::Relaxed)
}

/// Atomic snapshot of one operation's most recent call.
pub struct OpSlot {
  /// Monotonic call count.
  pub seq: AtomicU64,
  /// Timestamp (`epoch_ms`) of the most recent call.
  pub ms: AtomicU64,
  /// Caller tag (operation-specific).
  pub caller: AtomicU8,
  /// Result code (`RES_*`).
  pub res: AtomicU8,
  /// Byte count or auxiliary value.
  pub val: AtomicUsize,
  /// `cx.waker().data() as usize`.
  pub waker_data: AtomicUsize,
  /// `cx.waker().vtable() as *const _ as usize`.
  pub waker_vtable: AtomicUsize,
}

impl OpSlot {
  const fn new() -> Self {
    Self {
      seq: AtomicU64::new(0),
      ms: AtomicU64::new(0),
      caller: AtomicU8::new(0),
      res: AtomicU8::new(RES_NONE),
      val: AtomicUsize::new(0),
      waker_data: AtomicUsize::new(0),
      waker_vtable: AtomicUsize::new(0),
    }
  }

  fn record(&self, ms: u64, caller: u8, res: u8, val: usize, cx: &Context<'_>) {
    self.seq.fetch_add(1, Ordering::Relaxed);
    self.ms.store(ms, Ordering::Relaxed);
    self.caller.store(caller, Ordering::Relaxed);
    self.res.store(res, Ordering::Relaxed);
    self.val.store(val, Ordering::Relaxed);
    self
      .waker_data
      .store(cx.waker().data() as usize, Ordering::Relaxed);
    self.waker_vtable.store(
      std::ptr::from_ref(cx.waker().vtable()) as usize,
      Ordering::Relaxed,
    );
  }

  fn fmt_into(&self, label: &str, now_ms: u64, out: &mut String) {
    let seq = self.seq.load(Ordering::Relaxed);
    let ms = self.ms.load(Ordering::Relaxed);
    let age = now_ms.saturating_sub(ms);
    let caller = self.caller.load(Ordering::Relaxed);
    let res = res_name(self.res.load(Ordering::Relaxed));
    let val = self.val.load(Ordering::Relaxed);
    let wd = self.waker_data.load(Ordering::Relaxed);
    let wv = self.waker_vtable.load(Ordering::Relaxed);
    let _ = writeln!(
      out,
      "    {label}: seq={seq} age={age}ms caller={caller} res={res} val={val} waker=({wd:#x},{wv:#x})"
    );
  }
}

fn res_name(code: u8) -> &'static str {
  match code {
    RES_PENDING => "Pending",
    RES_OK => "Ok",
    RES_ERR => "Err",
    _ => "None",
  }
}

fn event_op_name(op: u8) -> &'static str {
  match op {
    1 => "ns_write",
    2 => "ns_flush",
    3 => "ns_fill",
    4 => "tx_write",
    5 => "tx_flush",
    6 => "tx_read",
    7 => "ns_read",
    _ => "op?",
  }
}

fn pack_event(ms: u64, op: u8, caller: u8, res: u8, val: usize) -> u64 {
  let t = (ms & 0x00ff_ffff) << 40;
  let o = u64::from(op & 0x0f) << 36;
  let c = u64::from(caller & 0x0f) << 32;
  let r = u64::from(res & 0x0f) << 28;
  let v = u64::try_from(val).unwrap_or(u64::MAX) & 0x0fff_ffff;
  t | o | c | r | v
}

/// Live telemetry for one `NetStream`.
pub struct StreamProbe {
  /// Unique monotonic stream id.
  pub id: u64,
  /// Local TCP port, if known.
  pub local_port: u16,
  /// Peer TCP port, if known.
  pub peer_port: u16,
  /// Whether the stream uses `Transport::Boxed`.
  pub is_boxed: bool,
  /// Whether TLS is active on this stream.
  pub has_tls: AtomicBool,
  /// Timestamp of last forward progress (`wire` advance or `read > 0`).
  pub last_progress_ms: AtomicU64,
  /// Timestamp of last poll call of any kind.
  pub last_activity_ms: AtomicU64,
  /// Last `last_progress_ms` value already dumped by the watchdog.
  pub dumped_progress_ms: AtomicU64,
  /// Bytes currently unsent in TLS `Layer::output`.
  pub tls_unsent: AtomicUsize,
  /// Plaintext bytes currently buffered in TLS `Layer::filled`.
  pub tls_filled: AtomicUsize,
  /// `Progress::taken`.
  pub progress_taken: AtomicU64,
  /// `Progress::exposed`.
  pub progress_exposed: AtomicU64,
  /// `Progress::wire`.
  pub progress_wire: AtomicU64,
  /// Last `NetStream::poll_write`.
  pub ns_write: OpSlot,
  /// Last `NetStream::poll_flush`.
  pub ns_flush: OpSlot,
  /// Last `NetStream::poll_fill`.
  pub ns_fill: OpSlot,
  /// Last `NetStream::poll_read`.
  pub ns_read: OpSlot,
  /// Last `Transport::poll_write` / `poll_write_vectored`.
  pub tx_write: OpSlot,
  /// Last `Transport::poll_flush`.
  pub tx_flush: OpSlot,
  /// Last `Transport::poll_read`.
  pub tx_read: OpSlot,
  ring_idx: AtomicUsize,
  ring: [AtomicU64; RING_LEN],
}

impl StreamProbe {
  fn push_ring(&self, ms: u64, op: u8, caller: u8, res: u8, val: usize) {
    let idx = self.ring_idx.fetch_add(1, Ordering::Relaxed) & (RING_LEN.saturating_sub(1));
    if let Some(slot) = self.ring.get(idx) {
      slot.store(pack_event(ms, op, caller, res, val), Ordering::Relaxed);
    }
  }

  /// Updates TLS buffer & progress counters.
  pub(crate) fn update_state(
    &self,
    has_tls: bool,
    unsent: usize,
    filled: usize,
    taken: u64,
    exposed: u64,
    wire: u64,
  ) {
    self.has_tls.store(has_tls, Ordering::Relaxed);
    self.tls_unsent.store(unsent, Ordering::Relaxed);
    self.tls_filled.store(filled, Ordering::Relaxed);
    self.progress_taken.store(taken, Ordering::Relaxed);
    self.progress_exposed.store(exposed, Ordering::Relaxed);
    let prev_wire = self.progress_wire.swap(wire, Ordering::Relaxed);
    if wire > prev_wire {
      self.last_progress_ms.store(epoch_ms(), Ordering::Relaxed);
    }
  }

  /// Records a `NetStream::poll_write` result.
  pub(crate) fn record_ns_write<E>(&self, cx: &Context<'_>, poll: &Poll<Result<usize, E>>) {
    let ms = epoch_ms();
    self.last_activity_ms.store(ms, Ordering::Relaxed);
    let (res, val) = poll_usize_code(poll);
    self.ns_write.record(ms, 0, res, val, cx);
    self.push_ring(ms, 1, 0, res, val);
  }

  /// Records a `NetStream::poll_flush` result.
  pub(crate) fn record_ns_flush<E>(&self, cx: &Context<'_>, poll: &Poll<Result<(), E>>) {
    let ms = epoch_ms();
    self.last_activity_ms.store(ms, Ordering::Relaxed);
    let res = poll_unit_code(poll);
    self.ns_flush.record(ms, 0, res, 0, cx);
    self.push_ring(ms, 2, 0, res, 0);
  }

  /// Records a `NetStream::poll_fill` result.
  pub(crate) fn record_ns_fill<E>(&self, cx: &Context<'_>, poll: &Poll<Result<usize, E>>) {
    let ms = epoch_ms();
    self.last_activity_ms.store(ms, Ordering::Relaxed);
    let (res, val) = poll_usize_code(poll);
    if res == RES_OK && val > 0 {
      self.last_progress_ms.store(ms, Ordering::Relaxed);
    }
    self.ns_fill.record(ms, 0, res, val, cx);
    self.push_ring(ms, 3, 0, res, val);
  }

  /// Records a `NetStream::poll_read` result.
  pub(crate) fn record_ns_read<E>(&self, cx: &Context<'_>, poll: &Poll<Result<usize, E>>) {
    let ms = epoch_ms();
    self.last_activity_ms.store(ms, Ordering::Relaxed);
    let (res, val) = poll_usize_code(poll);
    if res == RES_OK && val > 0 {
      self.last_progress_ms.store(ms, Ordering::Relaxed);
    }
    self.ns_read.record(ms, 0, res, val, cx);
    self.push_ring(ms, 7, 0, res, val);
  }

  /// Records a `Transport` write call result.
  pub(crate) fn record_tx_write<E>(
    &self,
    caller: u8,
    cx: &Context<'_>,
    poll: &Poll<Result<usize, E>>,
  ) {
    let ms = epoch_ms();
    self.last_activity_ms.store(ms, Ordering::Relaxed);
    let (res, val) = poll_usize_code(poll);
    if res == RES_OK && val > 0 {
      self.last_progress_ms.store(ms, Ordering::Relaxed);
    }
    self.tx_write.record(ms, caller, res, val, cx);
    self.push_ring(ms, 4, caller, res, val);
  }

  /// Records a `Transport` flush call result.
  pub(crate) fn record_tx_flush<E>(
    &self,
    caller: u8,
    cx: &Context<'_>,
    poll: &Poll<Result<(), E>>,
  ) {
    let ms = epoch_ms();
    self.last_activity_ms.store(ms, Ordering::Relaxed);
    let res = poll_unit_code(poll);
    self.tx_flush.record(ms, caller, res, 0, cx);
    self.push_ring(ms, 5, caller, res, 0);
  }

  /// Records a `Transport` read call result.
  pub(crate) fn record_tx_read<E>(
    &self,
    caller: u8,
    cx: &Context<'_>,
    poll: &Poll<Result<usize, E>>,
  ) {
    let ms = epoch_ms();
    self.last_activity_ms.store(ms, Ordering::Relaxed);
    let (res, val) = poll_usize_code(poll);
    if res == RES_OK && val > 0 {
      self.last_progress_ms.store(ms, Ordering::Relaxed);
    }
    self.tx_read.record(ms, caller, res, val, cx);
    self.push_ring(ms, 6, caller, res, val);
  }
}

fn poll_usize_code<E>(poll: &Poll<Result<usize, E>>) -> (u8, usize) {
  match poll {
    Poll::Pending => (RES_PENDING, 0),
    Poll::Ready(Ok(n)) => (RES_OK, *n),
    Poll::Ready(Err(_)) => (RES_ERR, 0),
  }
}

fn poll_unit_code<E>(poll: &Poll<Result<(), E>>) -> u8 {
  match poll {
    Poll::Pending => RES_PENDING,
    Poll::Ready(Ok(())) => RES_OK,
    Poll::Ready(Err(_)) => RES_ERR,
  }
}

/// Live telemetry for one `Watch`.
pub struct WatchProbe {
  /// Stable `Watch::waker().data() as usize`.
  pub watch_waker_data: usize,
  /// Last registered task waker `data`.
  pub registered_data: AtomicUsize,
  /// Last registered task waker `vtable`.
  pub registered_vtable: AtomicUsize,
  /// Total `Watch::register` calls.
  pub register_count: AtomicU64,
  /// Total `Slot::wake` / `wake_by_ref` calls.
  pub wake_count: AtomicU64,
  /// Total `Watch::clear` calls.
  pub clear_count: AtomicU64,
  /// Timestamp of last `register`.
  pub last_register_ms: AtomicU64,
  /// Timestamp of last `wake`.
  pub last_wake_ms: AtomicU64,
}

/// Live telemetry for one HTTP/1.1 client `Conn`.
pub struct ConnProbe {
  /// Stable `Watch::waker().data() as usize` linking `Conn` to its `NetStream` calls.
  pub watch_waker_data: usize,
  /// Local TCP port of the stream, if known.
  pub local_port: u16,
  /// Peer TCP port of the stream, if known.
  pub peer_port: u16,
  /// Whether an exchange is currently active on this connection.
  pub in_exchange: AtomicBool,
  /// Total `Conn::pump` invocations.
  pub pump_polls: AtomicU64,
  /// Timestamp of last `Conn::pump` exit.
  pub last_pump_ms: AtomicU64,
  /// Timestamp of last progress observed in `Conn::pump`.
  pub last_progress_ms: AtomicU64,
  /// `output.len()` at last pump exit.
  pub output_len: AtomicUsize,
  /// `*unflushed` at last pump exit.
  pub unflushed: AtomicU8,
  /// `io.waiting()` at last pump exit.
  pub io_waiting: AtomicUsize,
  /// Remaining unsent request body bytes at last pump exit.
  pub sending_rem: AtomicUsize,
  /// `engine.wants_read()` at last pump exit.
  pub wants_read: AtomicU8,
  /// `engine.may_send_body()` at last pump exit.
  pub may_send_body: AtomicU8,
  /// `*final_head` at last pump exit.
  pub final_head: AtomicU8,
  /// Last `PumpExit` tag (`1=Pending,2=Response,3=Switched,4=Bytes,5=Direct,6=End,7=Err`).
  pub last_exit: AtomicU8,
  /// `engine.deadline()` relative to `now` in ms (`i64::MIN` if `None`).
  pub deadline_rel_ms: AtomicI64,
  /// `timer.armed_at()` relative to `now` in ms (`i64::MIN` if `None`).
  pub timer_at_rel_ms: AtomicI64,
  /// Count of `timer.poll` returning `Ready(())`.
  pub timer_ready_count: AtomicU64,
  /// Timestamp of last `timer.poll` returning `Ready(())`.
  pub last_timer_ready_ms: AtomicU64,
  /// Count of `Phase::Write` timeouts reported by the engine.
  pub write_timeout_count: AtomicU64,
  /// Count of `poll_spoiled` calls on this connection.
  pub spoiled_polls: AtomicU64,
  /// Last `poll_spoiled` timestamp.
  pub last_spoiled_ms: AtomicU64,
}

static NEXT_STREAM_ID: AtomicU64 = AtomicU64::new(1);

fn streams_map() -> &'static Mutex<BTreeMap<u64, Arc<StreamProbe>>> {
  static MAP: OnceLock<Mutex<BTreeMap<u64, Arc<StreamProbe>>>> = OnceLock::new();
  MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn watches_map() -> &'static Mutex<BTreeMap<usize, Arc<WatchProbe>>> {
  static MAP: OnceLock<Mutex<BTreeMap<usize, Arc<WatchProbe>>>> = OnceLock::new();
  MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn conns_map() -> &'static Mutex<BTreeMap<usize, Arc<ConnProbe>>> {
  static MAP: OnceLock<Mutex<BTreeMap<usize, Arc<ConnProbe>>>> = OnceLock::new();
  MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Registers a new `StreamProbe`.
pub(crate) fn register_stream(local_port: u16, peer_port: u16, is_boxed: bool) -> Arc<StreamProbe> {
  let id = NEXT_STREAM_ID.fetch_add(1, Ordering::Relaxed);
  let now = epoch_ms();
  let probe = Arc::new(StreamProbe {
    id,
    local_port,
    peer_port,
    is_boxed,
    has_tls: AtomicBool::new(false),
    last_progress_ms: AtomicU64::new(now),
    last_activity_ms: AtomicU64::new(now),
    dumped_progress_ms: AtomicU64::new(0),
    tls_unsent: AtomicUsize::new(0),
    tls_filled: AtomicUsize::new(0),
    progress_taken: AtomicU64::new(0),
    progress_exposed: AtomicU64::new(0),
    progress_wire: AtomicU64::new(0),
    ns_write: OpSlot::new(),
    ns_flush: OpSlot::new(),
    ns_fill: OpSlot::new(),
    ns_read: OpSlot::new(),
    tx_write: OpSlot::new(),
    tx_flush: OpSlot::new(),
    tx_read: OpSlot::new(),
    ring_idx: AtomicUsize::new(0),
    ring: [const { AtomicU64::new(0) }; RING_LEN],
  });
  if let Ok(mut map) = streams_map().lock() {
    map.insert(id, Arc::clone(&probe));
  }
  probe
}

/// Removes a dropped `NetStream` from the registry.
pub(crate) fn unregister_stream(id: u64) {
  if let Ok(mut map) = streams_map().lock() {
    map.remove(&id);
  }
}

/// Registers a new `WatchProbe`.
pub(crate) fn register_watch(watch_waker_data: usize) -> Arc<WatchProbe> {
  let probe = Arc::new(WatchProbe {
    watch_waker_data,
    registered_data: AtomicUsize::new(0),
    registered_vtable: AtomicUsize::new(0),
    register_count: AtomicU64::new(0),
    wake_count: AtomicU64::new(0),
    clear_count: AtomicU64::new(0),
    last_register_ms: AtomicU64::new(0),
    last_wake_ms: AtomicU64::new(0),
  });
  if let Ok(mut map) = watches_map().lock() {
    map.insert(watch_waker_data, Arc::clone(&probe));
  }
  probe
}

/// Removes a dropped `Watch` from the registry.
pub(crate) fn unregister_watch(watch_waker_data: usize) {
  if let Ok(mut map) = watches_map().lock() {
    map.remove(&watch_waker_data);
  }
}

/// Registers a new HTTP/1.1 `ConnProbe`.
pub fn register_conn(watch_waker_data: usize, local_port: u16, peer_port: u16) -> Arc<ConnProbe> {
  let now = epoch_ms();
  let probe = Arc::new(ConnProbe {
    watch_waker_data,
    local_port,
    peer_port,
    in_exchange: AtomicBool::new(false),
    pump_polls: AtomicU64::new(0),
    last_pump_ms: AtomicU64::new(now),
    last_progress_ms: AtomicU64::new(now),
    output_len: AtomicUsize::new(0),
    unflushed: AtomicU8::new(0),
    io_waiting: AtomicUsize::new(0),
    sending_rem: AtomicUsize::new(0),
    wants_read: AtomicU8::new(0),
    may_send_body: AtomicU8::new(0),
    final_head: AtomicU8::new(0),
    last_exit: AtomicU8::new(0),
    deadline_rel_ms: AtomicI64::new(i64::MIN),
    timer_at_rel_ms: AtomicI64::new(i64::MIN),
    timer_ready_count: AtomicU64::new(0),
    last_timer_ready_ms: AtomicU64::new(0),
    write_timeout_count: AtomicU64::new(0),
    spoiled_polls: AtomicU64::new(0),
    last_spoiled_ms: AtomicU64::new(0),
  });
  if let Ok(mut map) = conns_map().lock() {
    map.insert(watch_waker_data, Arc::clone(&probe));
  }
  probe
}

/// Removes a dropped `Conn` from the registry.
pub fn unregister_conn(watch_waker_data: usize) {
  if let Ok(mut map) = conns_map().lock() {
    map.remove(&watch_waker_data);
  }
}

/// Global counter for `LazyTimer::poll` returning `Ready(())` across all client connections.
static TOTAL_TIMER_READIES: AtomicU64 = AtomicU64::new(0);
/// Global counter for `Phase::Write` timeouts reported by the engine.
static TOTAL_WRITE_TIMEOUTS: AtomicU64 = AtomicU64::new(0);

/// Increments the global timer-ready counter.
pub fn bump_timer_ready() {
  TOTAL_TIMER_READIES.fetch_add(1, Ordering::Relaxed);
}

/// Increments the global write-timeout counter.
pub fn bump_write_timeout() {
  TOTAL_WRITE_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
}

/// Reads `(total_timer_readies, total_write_timeouts)`.
pub fn global_timer_stats() -> (u64, u64) {
  (
    TOTAL_TIMER_READIES.load(Ordering::Relaxed),
    TOTAL_WRITE_TIMEOUTS.load(Ordering::Relaxed),
  )
}

/// Formats diagnostic dumps for every stream that has made no progress for at least `threshold_ms`
/// while holding unsent bytes or an active exchange. Returns `(dump_count, formatted_report,
/// stalled_ports)` where `stalled_ports` is a list of `(local_port, peer_port)` for matching
/// server-side probes and `/proc/net/tcp`.
pub fn collect_stall_dumps(threshold_ms: u64) -> (usize, String, Vec<(u16, u16)>) {
  let now = epoch_ms();
  let streams: Vec<Arc<StreamProbe>> = match streams_map().lock() {
    Ok(map) => map.values().cloned().collect(),
    Err(_) => return (0, String::new(), Vec::new()),
  };
  let watches: BTreeMap<usize, Arc<WatchProbe>> = match watches_map().lock() {
    Ok(map) => map.clone(),
    Err(_) => BTreeMap::new(),
  };
  let conns: BTreeMap<usize, Arc<ConnProbe>> = match conns_map().lock() {
    Ok(map) => map.clone(),
    Err(_) => BTreeMap::new(),
  };

  let mut out = String::new();
  let mut count = 0usize;
  let mut ports = Vec::new();

  for s in &streams {
    let lp = s.last_progress_ms.load(Ordering::Relaxed);
    let stalled_ms = now.saturating_sub(lp);
    if stalled_ms < threshold_ms {
      continue;
    }

    // Match conn probe either by write waker or read waker.
    let ww = s.tx_write.waker_data.load(Ordering::Relaxed);
    let rw = s.tx_read.waker_data.load(Ordering::Relaxed);
    let nsw = s.ns_write.waker_data.load(Ordering::Relaxed);
    let nsf = s.ns_fill.waker_data.load(Ordering::Relaxed);
    let conn = conns
      .get(&ww)
      .or_else(|| conns.get(&rw))
      .or_else(|| conns.get(&nsw))
      .or_else(|| conns.get(&nsf));

    let unsent = s.tls_unsent.load(Ordering::Relaxed);
    let active_conn = conn.is_some_and(|c| c.in_exchange.load(Ordering::Relaxed));
    // Skip idle pooled connections that have nothing unsent and no active exchange.
    if unsent == 0 && !active_conn && s.tx_write.res.load(Ordering::Relaxed) != RES_PENDING {
      continue;
    }

    let prev_dumped = s.dumped_progress_ms.swap(lp, Ordering::Relaxed);
    if prev_dumped == lp {
      continue;
    }

    count = count.saturating_add(1);
    ports.push((s.local_port, s.peer_port));

    let _ = writeln!(
      out,
      "=== STALL DUMP stream#{} (local={} peer={} boxed={} tls={}) stalled={}ms (now={}ms last_progress={}ms last_act={}ms) ===",
      s.id,
      s.local_port,
      s.peer_port,
      s.is_boxed,
      s.has_tls.load(Ordering::Relaxed),
      stalled_ms,
      now,
      lp,
      s.last_activity_ms.load(Ordering::Relaxed),
    );
    let _ = writeln!(
      out,
      "  TLS/Stream: unsent={} filled={} progress(taken={}, exposed={}, wire={})",
      unsent,
      s.tls_filled.load(Ordering::Relaxed),
      s.progress_taken.load(Ordering::Relaxed),
      s.progress_exposed.load(Ordering::Relaxed),
      s.progress_wire.load(Ordering::Relaxed),
    );
    s.ns_write.fmt_into("NetStream::poll_write", now, &mut out);
    s.ns_flush.fmt_into("NetStream::poll_flush", now, &mut out);
    s.ns_fill.fmt_into("NetStream::poll_fill ", now, &mut out);
    s.ns_read.fmt_into("NetStream::poll_read ", now, &mut out);
    s.tx_write.fmt_into("Transport::poll_write", now, &mut out);
    s.tx_flush.fmt_into("Transport::poll_flush", now, &mut out);
    s.tx_read.fmt_into("Transport::poll_read ", now, &mut out);

    // Dump recent event ring in chronological order.
    let head = s.ring_idx.load(Ordering::Relaxed);
    let _ = write!(out, "  Recent events (oldest->newest):");
    for offset in 0..RING_LEN {
      let idx = head.wrapping_add(offset) & (RING_LEN.saturating_sub(1));
      let word = s.ring.get(idx).map_or(0, |a| a.load(Ordering::Relaxed));
      if word == 0 {
        continue;
      }
      let ems = (word >> 40) & 0x00ff_ffff;
      let op = u8::try_from((word >> 36) & 0x0f).unwrap_or(0);
      let caller = u8::try_from((word >> 32) & 0x0f).unwrap_or(0);
      let res = u8::try_from((word >> 28) & 0x0f).unwrap_or(0);
      let val = word & 0x0fff_ffff;
      let _ = write!(
        out,
        " [{ems}ms {} c{caller}={}({val})]",
        event_op_name(op),
        res_name(res)
      );
    }
    let _ = writeln!(out);

    // Dump associated Watch(es).
    let mut seen_watches = [0usize; 4];
    let mut seen_len = 0usize;
    for candidate in [ww, rw, nsw, nsf] {
      if candidate == 0 {
        continue;
      }
      let already = seen_watches
        .get(..seen_len)
        .is_some_and(|slice| slice.contains(&candidate));
      if already {
        continue;
      }
      if let Some(slot) = seen_watches.get_mut(seen_len) {
        *slot = candidate;
        seen_len = seen_len.saturating_add(1);
      }
      if let Some(w) = watches.get(&candidate) {
        let _ = writeln!(
          out,
          "  Watch({candidate:#x}): reg_waker=({:#x},{:#x}) reg_cnt={} wake_cnt={} clear_cnt={} last_reg_age={}ms last_wake_age={}ms",
          w.registered_data.load(Ordering::Relaxed),
          w.registered_vtable.load(Ordering::Relaxed),
          w.register_count.load(Ordering::Relaxed),
          w.wake_count.load(Ordering::Relaxed),
          w.clear_count.load(Ordering::Relaxed),
          now.saturating_sub(w.last_register_ms.load(Ordering::Relaxed)),
          now.saturating_sub(w.last_wake_ms.load(Ordering::Relaxed)),
        );
      }
    }

    if let Some(c) = conn {
      let _ = writeln!(
        out,
        "  Conn: in_ex={} polls={} last_pump_age={}ms out_len={} unflushed={} io_wait={} send_rem={} wants_rd={} may_send={} fin_head={} exit={} deadline_rel={}ms timer_at_rel={}ms timer_ready={} (age={}ms) write_to={} spoiled={} (age={}ms)",
        c.in_exchange.load(Ordering::Relaxed),
        c.pump_polls.load(Ordering::Relaxed),
        now.saturating_sub(c.last_pump_ms.load(Ordering::Relaxed)),
        c.output_len.load(Ordering::Relaxed),
        c.unflushed.load(Ordering::Relaxed),
        c.io_waiting.load(Ordering::Relaxed),
        c.sending_rem.load(Ordering::Relaxed),
        c.wants_read.load(Ordering::Relaxed),
        c.may_send_body.load(Ordering::Relaxed),
        c.final_head.load(Ordering::Relaxed),
        c.last_exit.load(Ordering::Relaxed),
        c.deadline_rel_ms.load(Ordering::Relaxed),
        c.timer_at_rel_ms.load(Ordering::Relaxed),
        c.timer_ready_count.load(Ordering::Relaxed),
        now.saturating_sub(c.last_timer_ready_ms.load(Ordering::Relaxed)),
        c.write_timeout_count.load(Ordering::Relaxed),
        c.spoiled_polls.load(Ordering::Relaxed),
        now.saturating_sub(c.last_spoiled_ms.load(Ordering::Relaxed)),
      );
    }
  }

  (count, out, ports)
}
