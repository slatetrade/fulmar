//! Blocking byte stream over [`std::net::TcpStream`], driving the same TLS record layer as the
//! async stream.

use crate::stream::{Progress, closed_error, internal_error, io_error};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use crate::{
  dial::earlier_deadline,
  tls::{Layer, LayerNext, agreed},
};
use fulmar_proto::{ConnectInfo, Error, ErrorKind, InputEnd, Phase, RetryClass, buf::Window};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use fulmar_tls::RecordIo;
use std::{
  fmt,
  io::{self, IoSlice, Read as _, Write as _},
  net::{Shutdown, TcpStream},
  num::NonZeroUsize,
  sync::Arc,
  time::{Duration, Instant},
};

/// Maximum number of `IoSlice` parts inspected in one vectored write.
const MAX_WRITE_PARTS: usize = 64;

/// Step size for rounding socket timeouts up so repeated exchanges avoid redundant syscalls.
const TIMEOUT_STEP: Duration = Duration::from_millis(10);

/// `TIMEOUT_STEP` expressed in nanoseconds.
const TIMEOUT_STEP_NANOS: u32 = 10_000_000;

/// Maximum consecutive reads without plaintext in one TLS `fill` call.
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
const TLS_MAX_NO_PLAINTEXT_READS: usize = 4;

/// Restores blocking mode on drop so the socket is never left nonblocking on any exit path.
struct NonblockingGuard<'a>(&'a mut TcpStream);

impl Drop for NonblockingGuard<'_> {
  fn drop(&mut self) {
    let _ = self.0.set_nonblocking(false);
  }
}

/// Decides whether the socket timeout needs to be updated for `remains`.
///
/// Returns `None` when `set` already lies in `[remains, remains + 10 ms]`, avoiding redundant
/// `setsockopt` calls on kept connections. Otherwise returns `remains` rounded up to the next
/// 10 ms step (and never [`Duration::ZERO`]).
pub(crate) fn timeout_to_set(set: Option<Duration>, remains: Duration) -> Option<Duration> {
  let max_set = remains.saturating_add(TIMEOUT_STEP);
  if let Some(current) = set
    && !current.is_zero()
    && current >= remains
    && current <= max_set
  {
    return None;
  }
  Some(round_up_10ms(remains))
}

fn round_up_10ms(duration: Duration) -> Duration {
  if duration.is_zero() {
    return TIMEOUT_STEP;
  }
  let secs = duration.as_secs();
  let nanos = duration.subsec_nanos();
  let rem = nanos.checked_rem(TIMEOUT_STEP_NANOS).unwrap_or(0);
  if rem == 0 {
    return duration;
  }
  let add = TIMEOUT_STEP_NANOS.saturating_sub(rem);
  let new_nanos = nanos.saturating_add(add);
  if new_nanos >= 1_000_000_000 {
    match secs.checked_add(1) {
      Some(new_secs) => Duration::new(new_secs, 0),
      None => Duration::MAX,
    }
  } else {
    Duration::new(secs, new_nanos)
  }
}

/// Chooses between a step timeout and an enclosing total timeout once their earlier deadline fires.
pub(super) fn timeout_error(
  step_phase: Phase,
  step_deadline: Option<Instant>,
  total_deadline: Option<Instant>,
) -> Error {
  let is_total = match (step_deadline, total_deadline) {
    (Some(step), Some(total)) => total <= step,
    (None, Some(_)) => true,
    (_, None) => false,
  };
  let phase = if is_total { Phase::Total } else { step_phase };
  Error::new(ErrorKind::Timeout(phase), RetryClass::Unprocessed)
}

/// Blocking byte stream over [`std::net::TcpStream`] with the same contracts as
/// [`crate::NetStream`].
///
/// In place of an async `Context`, each I/O call takes `until: Option<Instant>`: it waits until
/// that instant at most and returns `Ok(None)` when the time has come (or on an early OS wakeup,
/// after which the caller checks its clock). A deadline that has already passed looks once in
/// nonblocking mode without waiting and always restores blocking mode before returning.
pub struct NetStream {
  tcp: TcpStream,
  info: Arc<ConnectInfo>,
  read_timeout: Option<Duration>,
  write_timeout: Option<Duration>,
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls: Option<Box<Layer>>,
  window: Window,
  input_end: Option<InputEnd>,
  read_error: Option<Error>,
  write_error: Option<Error>,
  write_stopped: bool,
  closed: bool,
  aborted: bool,
  progress: Progress,
}

impl fmt::Debug for NetStream {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut f = f.debug_struct("NetStream");
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &self.tls {
      return f
        .field("tls", layer)
        .field("write_stopped", &self.write_stopped)
        .field("closed", &self.closed)
        .field("aborted", &self.aborted)
        .finish();
    }
    f.field("filled_len", &self.window.len())
      .field("window_capacity", &self.window.capacity())
      .field("input_end", &self.input_end)
      .field("has_read_error", &self.read_error.is_some())
      .field("has_write_error", &self.write_error.is_some())
      .field("write_stopped", &self.write_stopped)
      .field("closed", &self.closed)
      .field("aborted", &self.aborted)
      .field("progress", &self.progress)
      .finish()
  }
}

impl NetStream {
  /// Wraps a plain [`TcpStream`] with its connection facts.
  pub fn plain(tcp: TcpStream, info: ConnectInfo) -> Self {
    let read_timeout = tcp.read_timeout().ok().flatten();
    let write_timeout = tcp.write_timeout().ok().flatten();
    Self {
      tcp,
      info: Arc::new(info),
      read_timeout,
      write_timeout,
      #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
      tls: None,
      window: Window::new(),
      input_end: None,
      read_error: None,
      write_error: None,
      write_stopped: false,
      closed: false,
      aborted: false,
      progress: Progress::zero(),
    }
  }

  /// What is known about this connection.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    &self.info
  }

  /// Adds plaintext to [`filled`](Self::filled) and reports how many bytes arrived.
  ///
  /// Returns `Ok(Some(0))` at end-of-stream (see [`input_end`](Self::input_end)) and `Ok(None)`
  /// when `until` expires or a nonblocking look finds nothing. A `room` of `0`, or a full window,
  /// returns [`ErrorKind::Internal`].
  pub fn fill(&mut self, room: usize, until: Option<Instant>) -> Result<Option<usize>, Error> {
    if self.aborted {
      return Err(closed_error());
    }
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      return tls_fill(
        layer,
        &mut self.tcp,
        &mut self.read_timeout,
        &mut self.write_timeout,
        room,
        until,
        !self.write_stopped,
      );
    }
    if let Some(err) = &self.read_error {
      return Err(err.clone());
    }
    if room == 0 {
      return Err(internal_error());
    }
    if self.input_end.is_some() {
      return Ok(Some(0));
    }

    let spare = self.window.spare();
    let limit = spare.len().min(room);
    let Some(dst) = spare.get_mut(..limit) else {
      return Err(internal_error());
    };
    if dst.is_empty() {
      return Err(internal_error());
    }

    match socket_read(&mut self.tcp, &mut self.read_timeout, dst, until) {
      Ok(None) => Ok(None),
      Ok(Some(0)) => {
        self.input_end = Some(InputEnd::Clean);
        Ok(Some(0))
      }
      Ok(Some(n)) => {
        if n > limit {
          let err = internal_error();
          self.read_error = Some(err.clone());
          return Err(err);
        }
        self.window.commit(n);
        Ok(Some(n))
      }
      Err(err) => {
        let err = io_error(err);
        self.read_error = Some(err.clone());
        Err(err)
      }
    }
  }

  /// What is buffered in the receive window and not consumed yet.
  pub fn filled(&mut self) -> &mut [u8] {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      return layer.filled();
    }
    self.window.filled_mut()
  }

  /// Drops `bytes` from the front of [`filled`](Self::filled).
  pub fn consume(&mut self, bytes: usize) {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      layer.consume(bytes);
      return;
    }
    self.window.consume(bytes);
  }

  /// Fills `into` out of the window if bytes wait there (or with TLS), and otherwise straight from
  /// the socket without touching the window.
  ///
  /// An empty `into` returns `Ok(Some(0))` without touching the socket. Returns `Ok(None)` when
  /// `until` expires or a nonblocking look finds nothing.
  pub fn read(&mut self, into: &mut [u8], until: Option<Instant>) -> Result<Option<usize>, Error> {
    if self.aborted {
      return Err(closed_error());
    }
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      return tls_read(
        layer,
        &mut self.tcp,
        &mut self.read_timeout,
        &mut self.write_timeout,
        into,
        until,
        !self.write_stopped,
      );
    }
    if let Some(err) = &self.read_error {
      return Err(err.clone());
    }
    if into.is_empty() {
      return Ok(Some(0));
    }

    if !self.window.is_empty() {
      let available = self.window.filled();
      let n = available.len().min(into.len());
      if let (Some(src), Some(dst)) = (available.get(..n), into.get_mut(..n)) {
        dst.copy_from_slice(src);
        self.window.consume(n);
        return Ok(Some(n));
      }
      return Err(internal_error());
    }

    if self.input_end.is_some() {
      return Ok(Some(0));
    }

    let limit = into.len();
    match socket_read(&mut self.tcp, &mut self.read_timeout, into, until) {
      Ok(None) => Ok(None),
      Ok(Some(0)) => {
        self.input_end = Some(InputEnd::Clean);
        Ok(Some(0))
      }
      Ok(Some(n)) => {
        if n > limit {
          let err = internal_error();
          self.read_error = Some(err.clone());
          return Err(err);
        }
        Ok(Some(n))
      }
      Err(err) => {
        let err = io_error(err);
        self.read_error = Some(err.clone());
        Err(err)
      }
    }
  }

  /// Returns `true` if the next [`read`](Self::read) reads directly into the caller's buffer
  /// without copying through the receive window.
  pub fn reads_directly(&self) -> bool {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if self.tls.is_some() {
      return false;
    }
    self.window.is_empty()
  }

  /// How the peer's input side ended, once observed.
  pub fn input_end(&self) -> Option<InputEnd> {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &self.tls {
      return layer.input_end();
    }
    self.input_end
  }

  /// Gives the thread's receive buffer (and empty TLS staging buffer) back.
  pub fn settle(&mut self) {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      layer.settle();
      return;
    }
    self.window.settle();
  }

  /// Takes bytes from the front of `parts` and reports how many were accepted.
  ///
  /// Inspects at most the first 64 non-empty parts. Empty input returns `Ok(Some(0))` without
  /// touching the socket. Returns `Ok(None)` when `until` expires before anything could be taken.
  pub fn write(
    &mut self,
    parts: &[IoSlice<'_>],
    until: Option<Instant>,
  ) -> Result<Option<usize>, Error> {
    if self.aborted {
      return Err(closed_error());
    }
    if let Some(err) = &self.write_error {
      return Err(err.clone());
    }
    if self.closed || self.write_stopped {
      return Err(closed_error());
    }
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      return tls_write(layer, &mut self.tcp, &mut self.write_timeout, parts, until);
    }

    let mut bufs = [IoSlice::new(&[]); MAX_WRITE_PARTS];
    let mut count = 0usize;
    let mut total = 0usize;
    for part in parts {
      if part.is_empty() {
        continue;
      }
      let Some(slot) = bufs.get_mut(count) else {
        break;
      };
      *slot = *part;
      count = count.saturating_add(1);
      total = total.saturating_add(part.len());
    }
    if count == 0 {
      return Ok(Some(0));
    }

    let slice = bufs.get(..count).unwrap_or_default();
    match socket_write(&mut self.tcp, &mut self.write_timeout, slice, until) {
      Ok(None) => Ok(None),
      Ok(Some(0)) => {
        let err = closed_error();
        self.write_error = Some(err.clone());
        Err(err)
      }
      Ok(Some(n)) => {
        if n > total {
          let err = internal_error();
          self.write_error = Some(err.clone());
          return Err(err);
        }
        self.progress.record_sent(n);
        Ok(Some(n))
      }
      Err(err) => {
        let err = io_error(err);
        self.write_error = Some(err.clone());
        Err(err)
      }
    }
  }

  /// Flushes waiting sealed records to the socket.
  ///
  /// Returns `Ok(Some(()))` once the socket has everything written so far, or `Ok(None)` when
  /// `until` expires before all waiting bytes were taken.
  pub fn flush(&mut self, until: Option<Instant>) -> Result<Option<()>, Error> {
    if self.aborted || self.write_stopped {
      return Err(closed_error());
    }
    if let Some(err) = &self.write_error {
      return Err(err.clone());
    }
    if self.closed {
      return Ok(Some(()));
    }
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      return tls_flush(layer, &mut self.tcp, &mut self.write_timeout, until);
    }

    match socket_flush(&mut self.tcp, &mut self.write_timeout, until) {
      Ok(done) => Ok(done),
      Err(err) => {
        let err = io_error(err);
        self.write_error = Some(err.clone());
        Err(err)
      }
    }
  }

  /// How many plaintext bytes one full TLS record carries. `None` without TLS.
  pub fn record_plaintext(&self) -> Option<NonZeroUsize> {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &self.tls {
      return layer.record_plaintext();
    }
    None
  }

  /// Sealed bytes waiting in the stream that the socket has not taken yet. `0` without TLS.
  pub fn waiting(&self) -> usize {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &self.tls {
      return layer.unsent().len();
    }
    0
  }

  /// How far outbound writing has progressed.
  pub fn progress(&self) -> Progress {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &self.tls {
      return layer.progress();
    }
    self.progress
  }

  /// Suppresses all further outbound writes on this stream while still allowing reads to drain.
  ///
  /// After this is called, [`write`](Self::write) and [`flush`](Self::flush) return
  /// [`ErrorKind::Closed`], reads do not flush pending sealed TLS records, and
  /// [`close`](Self::close) aborts instead of transmitting unsent ciphertext.
  pub fn stop_writing(&mut self) {
    self.write_stopped = true;
  }

  /// Sends the closure alert and FIN, as far as the socket takes them at once without blocking.
  pub fn close(&mut self) {
    if self.aborted || self.closed {
      return;
    }
    if self.write_stopped {
      if self.waiting() > 0 {
        self.abort();
      } else {
        self.closed = true;
        let _ = self.tcp.shutdown(Shutdown::Write);
      }
      return;
    }
    self.closed = true;

    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      layer.close();
      if self.tcp.set_nonblocking(true).is_ok() {
        let guard = NonblockingGuard(&mut self.tcp);
        while !layer.unsent().is_empty() {
          match guard.0.write(layer.unsent()) {
            Ok(0) => break,
            Ok(n) => {
              if layer.sent(n).is_err() {
                break;
              }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
          }
        }
        if layer.unsent().is_empty() && layer.write_error().is_none() {
          let _ = guard.0.shutdown(Shutdown::Write);
        }
      }
      layer.settle();
      return;
    }

    let _ = self.tcp.shutdown(Shutdown::Write);
  }

  /// Aborts the stream: nothing waiting is ever written, and the drop that follows resets the TCP
  /// connection so the kernel discards unsent data.
  pub fn abort(&mut self) {
    if self.aborted {
      return;
    }
    self.aborted = true;
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      layer.abort();
      layer.settle();
    }
    let buffered = self.window.len();
    if buffered > 0 {
      self.window.consume(buffered);
    }
    self.window.settle();
    #[cfg(any(unix, windows))]
    {
      let sock = socket2::SockRef::from(&self.tcp);
      if let Err(err) = sock.set_linger(Some(Duration::ZERO)) {
        fulmar_trace::warn!(error = %err, "could not set SO_LINGER(0) on abort");
      }
    }
  }

  /// Runs a TLS handshake over this stream bounded by `step_deadline` and `until`.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  pub(crate) fn secure(
    mut self,
    io: RecordIo,
    flight: Vec<u8>,
    keeps_certificates: bool,
    step_deadline: Option<Instant>,
    until: Option<Instant>,
  ) -> Result<Self, Error> {
    let refused = |kind| Err(Error::new(kind, RetryClass::Unprocessed));
    if !self.filled().is_empty() {
      return refused(ErrorKind::Protocol);
    }
    if self.aborted
      || self.input_end().is_some()
      || self.closed
      || self.read_error.is_some()
      || self.write_error.is_some()
    {
      return refused(ErrorKind::Closed);
    }
    if self.tls.is_some() {
      return refused(ErrorKind::Internal);
    }

    let deadline = earlier_deadline(step_deadline, until);
    if deadline.is_some_and(|at| Instant::now() >= at) {
      return Err(timeout_error(Phase::Tls, step_deadline, until));
    }

    self.window.settle();
    let mut layer = Box::new(Layer::new(io, flight, self.progress, false));
    let handshake_res = tls_handshake(
      &mut layer,
      &mut self.tcp,
      &mut self.read_timeout,
      &mut self.write_timeout,
      step_deadline,
      until,
      deadline,
    );
    layer.settle();
    handshake_res?;
    layer.begin();

    let Some((version, tls)) = layer
      .record_io()
      .and_then(|io| agreed(io, keeps_certificates))
    else {
      return refused(ErrorKind::Internal);
    };
    self.tls = Some(layer);
    let info = ConnectInfo::clone(&self.info);
    self.info = Arc::new(info.with_version(version).with_tls(tls));
    Ok(self)
  }
}

/// Performs one blocking or nonblocking read on `tcp` bounded by `until`.
fn socket_read(
  tcp: &mut TcpStream,
  cached_timeout: &mut Option<Duration>,
  dst: &mut [u8],
  until: Option<Instant>,
) -> Result<Option<usize>, io::Error> {
  loop {
    let nonblocking = prepare_read_timeout(tcp, cached_timeout, until)?;
    let res = if nonblocking {
      tcp.set_nonblocking(true)?;
      let guard = NonblockingGuard(&mut *tcp);
      guard.0.read(dst)
    } else {
      tcp.read(dst)
    };
    match res {
      Ok(n) => return Ok(Some(n)),
      Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
      Err(err)
        if matches!(
          err.kind(),
          io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ) =>
      {
        return Ok(None);
      }
      Err(err) => return Err(err),
    }
  }
}

/// Performs one write on `tcp` bounded by `until`.
#[cfg(not(windows))]
fn socket_write(
  tcp: &mut TcpStream,
  cached_timeout: &mut Option<Duration>,
  bufs: &[IoSlice<'_>],
  until: Option<Instant>,
) -> Result<Option<usize>, io::Error> {
  loop {
    let nonblocking = prepare_write_timeout(tcp, cached_timeout, until)?;
    let res = if nonblocking {
      tcp.set_nonblocking(true)?;
      let guard = NonblockingGuard(&mut *tcp);
      write_slices(guard.0, bufs)
    } else {
      write_slices(tcp, bufs)
    };
    match res {
      Ok(n) => return Ok(Some(n)),
      Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
      Err(err)
        if matches!(
          err.kind(),
          io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ) =>
      {
        return Ok(None);
      }
      Err(err) => return Err(err),
    }
  }
}

/// Performs one write on `tcp` bounded by `until` without `SO_SNDTIMEO`.
///
/// Winsock leaves a socket in an indeterminate state after a `SO_SNDTIMEO` timeout and may have
/// copied bytes into the kernel send buffer, so retrying a timed-out blocking write can duplicate
/// bytes on the wire. Write in nonblocking mode instead and sleep 1 ms on `WouldBlock` until
/// `until` passes, restoring blocking mode on every exit.
#[cfg(windows)]
fn socket_write(
  tcp: &mut TcpStream,
  cached_timeout: &mut Option<Duration>,
  bufs: &[IoSlice<'_>],
  until: Option<Instant>,
) -> Result<Option<usize>, io::Error> {
  let _ = cached_timeout;
  tcp.set_nonblocking(true)?;
  let guard = NonblockingGuard(&mut *tcp);
  loop {
    match write_slices(guard.0, bufs) {
      Ok(n) => return Ok(Some(n)),
      Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
      Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
        if let Some(deadline) = until {
          let now = Instant::now();
          let Some(remains) = deadline.checked_duration_since(now) else {
            return Ok(None);
          };
          if remains.is_zero() {
            return Ok(None);
          }
          std::thread::sleep(remains.min(Duration::from_millis(1)));
        } else {
          std::thread::sleep(Duration::from_millis(1));
        }
      }
      Err(err) => return Err(err),
    }
  }
}

/// Flushes `tcp` bounded by `until`.
#[cfg(not(windows))]
fn socket_flush(
  tcp: &mut TcpStream,
  cached_timeout: &mut Option<Duration>,
  until: Option<Instant>,
) -> Result<Option<()>, io::Error> {
  loop {
    let nonblocking = prepare_write_timeout(tcp, cached_timeout, until)?;
    let res = if nonblocking {
      tcp.set_nonblocking(true)?;
      let guard = NonblockingGuard(&mut *tcp);
      guard.0.flush()
    } else {
      tcp.flush()
    };
    match res {
      Ok(()) => return Ok(Some(())),
      Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
      Err(err)
        if matches!(
          err.kind(),
          io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ) =>
      {
        return Ok(None);
      }
      Err(err) => return Err(err),
    }
  }
}

/// `TcpStream::flush` is a no-op; return immediately on Windows without toggling nonblocking mode.
#[cfg(windows)]
fn socket_flush(
  _tcp: &mut TcpStream,
  _cached_timeout: &mut Option<Duration>,
  _until: Option<Instant>,
) -> Result<Option<()>, io::Error> {
  Ok(Some(()))
}

fn write_slices(tcp: &mut TcpStream, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
  if let [single] = bufs {
    tcp.write(single)
  } else {
    tcp.write_vectored(bufs)
  }
}

fn prepare_read_timeout(
  tcp: &TcpStream,
  cached: &mut Option<Duration>,
  until: Option<Instant>,
) -> Result<bool, io::Error> {
  match until {
    Some(deadline) => {
      let now = Instant::now();
      match deadline.checked_duration_since(now) {
        Some(remains) if !remains.is_zero() => {
          if let Some(to_set) = timeout_to_set(*cached, remains) {
            tcp.set_read_timeout(Some(to_set))?;
            *cached = Some(to_set);
          }
          Ok(false)
        }
        _ => Ok(true),
      }
    }
    None => {
      if cached.is_some() {
        tcp.set_read_timeout(None)?;
        *cached = None;
      }
      Ok(false)
    }
  }
}

#[cfg(not(windows))]
fn prepare_write_timeout(
  tcp: &TcpStream,
  cached: &mut Option<Duration>,
  until: Option<Instant>,
) -> Result<bool, io::Error> {
  match until {
    Some(deadline) => {
      let now = Instant::now();
      match deadline.checked_duration_since(now) {
        Some(remains) if !remains.is_zero() => {
          if let Some(to_set) = timeout_to_set(*cached, remains) {
            tcp.set_write_timeout(Some(to_set))?;
            *cached = Some(to_set);
          }
          Ok(false)
        }
        _ => Ok(true),
      }
    }
    None => {
      if cached.is_some() {
        tcp.set_write_timeout(None)?;
        *cached = None;
      }
      Ok(false)
    }
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
enum OpenWait {
  Ready(LayerNext),
  Wait,
  Yield,
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
fn tls_handshake(
  layer: &mut Layer,
  tcp: &mut TcpStream,
  read_timeout: &mut Option<Duration>,
  write_timeout: &mut Option<Duration>,
  step_deadline: Option<Instant>,
  total_deadline: Option<Instant>,
  deadline: Option<Instant>,
) -> Result<(), Error> {
  while layer.is_handshaking() {
    match tls_open(
      layer,
      tcp,
      read_timeout,
      write_timeout,
      usize::MAX,
      deadline,
      true,
    ) {
      Ok(OpenWait::Ready(LayerNext::Established)) => {}
      Ok(OpenWait::Ready(LayerNext::End)) => {
        let end = io::ErrorKind::UnexpectedEof.into();
        return Err(layer.receive_failed(end));
      }
      Ok(OpenWait::Ready(LayerNext::Filled(_) | LayerNext::Read(_))) => {
        return Err(Error::new(ErrorKind::Internal, RetryClass::Unprocessed));
      }
      Err(err) => return Err(err),
      Ok(OpenWait::Yield) => {
        if deadline.is_some_and(|at| Instant::now() >= at) {
          return Err(timeout_error(Phase::Tls, step_deadline, total_deadline));
        }
      }
      Ok(OpenWait::Wait) => {
        if let Some(err) = layer.write_error() {
          return Err(err.clone());
        }
        if deadline.is_some_and(|at| Instant::now() >= at) {
          return Err(timeout_error(Phase::Tls, step_deadline, total_deadline));
        }
      }
    }
  }

  loop {
    match tls_flush(layer, tcp, write_timeout, deadline)? {
      Some(()) => return Ok(()),
      None => {
        if deadline.is_some_and(|at| Instant::now() >= at) {
          return Err(timeout_error(Phase::Tls, step_deadline, total_deadline));
        }
      }
    }
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
fn tls_fill(
  layer: &mut Layer,
  tcp: &mut TcpStream,
  read_timeout: &mut Option<Duration>,
  write_timeout: &mut Option<Duration>,
  room: usize,
  until: Option<Instant>,
  flush_unsent: bool,
) -> Result<Option<usize>, Error> {
  if room == 0 {
    return Err(internal_error());
  }
  match tls_open(
    layer,
    tcp,
    read_timeout,
    write_timeout,
    room,
    until,
    flush_unsent,
  )? {
    OpenWait::Ready(LayerNext::Filled(new)) => Ok(Some(new.get())),
    OpenWait::Ready(LayerNext::End) => Ok(Some(0)),
    OpenWait::Wait | OpenWait::Yield => Ok(None),
    OpenWait::Ready(LayerNext::Established | LayerNext::Read(_)) => Err(internal_error()),
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
fn tls_read(
  layer: &mut Layer,
  tcp: &mut TcpStream,
  read_timeout: &mut Option<Duration>,
  write_timeout: &mut Option<Duration>,
  into: &mut [u8],
  until: Option<Instant>,
  flush_unsent: bool,
) -> Result<Option<usize>, Error> {
  if into.is_empty() {
    return Ok(Some(0));
  }
  if layer.filled().is_empty() {
    match tls_fill(
      layer,
      tcp,
      read_timeout,
      write_timeout,
      usize::MAX,
      until,
      flush_unsent,
    )? {
      None => return Ok(None),
      Some(0) => return Ok(Some(0)),
      Some(_) => {}
    }
  }
  let filled = layer.filled();
  let len = filled.len().min(into.len());
  if let (Some(to), Some(from)) = (into.get_mut(..len), filled.get(..len)) {
    to.copy_from_slice(from);
  }
  layer.consume(len);
  Ok(Some(len))
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
fn tls_open(
  layer: &mut Layer,
  tcp: &mut TcpStream,
  read_timeout: &mut Option<Duration>,
  write_timeout: &mut Option<Duration>,
  room: usize,
  until: Option<Instant>,
  flush_unsent: bool,
) -> Result<OpenWait, Error> {
  let mut reads = 0usize;
  loop {
    let next = layer.open(room);
    if flush_unsent && !layer.unsent().is_empty() {
      // During a handshake, flush flights with `until`. Once open, never block a read waiting on a
      // stalled write buffer (for example an early 413 behind an upload).
      let flush_until = if layer.is_handshaking() {
        until
      } else {
        Some(Instant::now())
      };
      let _ = tls_flush(layer, tcp, write_timeout, flush_until);
    }
    let len = match next? {
      LayerNext::Read(len) => len,
      opened => return Ok(OpenWait::Ready(opened)),
    };
    if reads == TLS_MAX_NO_PLAINTEXT_READS {
      return Ok(OpenWait::Yield);
    }
    reads = reads.saturating_add(1);
    let spare = layer.spare(len);
    if spare.is_empty() {
      return Err(internal_error());
    }
    match socket_read(tcp, read_timeout, spare, until) {
      Ok(Some(n)) => layer.received(n)?,
      Ok(None) => return Ok(OpenWait::Wait),
      Err(err) => return Err(layer.receive_failed(err)),
    }
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
fn tls_write(
  layer: &mut Layer,
  tcp: &mut TcpStream,
  write_timeout: &mut Option<Duration>,
  parts: &[IoSlice<'_>],
  until: Option<Instant>,
) -> Result<Option<usize>, Error> {
  if parts.iter().all(|part| part.is_empty()) {
    return Ok(Some(0));
  }
  if tls_send(layer, tcp, write_timeout, until)?.is_none() {
    return Ok(None);
  }
  let sealed = layer.seal(parts);
  let _ = tls_unsent(layer, tcp, write_timeout, until);
  sealed.map(Some)
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
fn tls_flush(
  layer: &mut Layer,
  tcp: &mut TcpStream,
  write_timeout: &mut Option<Duration>,
  until: Option<Instant>,
) -> Result<Option<()>, Error> {
  if tls_send(layer, tcp, write_timeout, until)?.is_none() {
    return Ok(None);
  }
  match socket_flush(tcp, write_timeout, until) {
    Ok(done) => Ok(done),
    Err(err) => Err(layer.send_failed(err)),
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
fn tls_send(
  layer: &mut Layer,
  tcp: &mut TcpStream,
  write_timeout: &mut Option<Duration>,
  until: Option<Instant>,
) -> Result<Option<()>, Error> {
  match layer.write_error() {
    Some(err) => Err(err.clone()),
    None => tls_unsent(layer, tcp, write_timeout, until),
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
fn tls_unsent(
  layer: &mut Layer,
  tcp: &mut TcpStream,
  write_timeout: &mut Option<Duration>,
  until: Option<Instant>,
) -> Result<Option<()>, Error> {
  while !layer.unsent().is_empty() {
    let slice = [IoSlice::new(layer.unsent())];
    match socket_write(tcp, write_timeout, &slice, until) {
      Ok(None) => return Ok(None),
      Ok(Some(0)) => {
        let err = io::ErrorKind::WriteZero.into();
        return Err(layer.send_failed(err));
      }
      Ok(Some(n)) => layer.sent(n)?,
      Err(err) => return Err(layer.send_failed(err)),
    }
  }
  Ok(Some(()))
}
