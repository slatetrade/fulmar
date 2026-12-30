//! Byte streams and output progress accounting.

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use crate::probe::current_tls_caller;
use crate::probe::{StreamProbe, register_stream, unregister_stream};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use crate::tls::{Layer, agreed};
use fulmar_proto::{ConnectInfo, Error, ErrorKind, InputEnd, RetryClass, buf::Window};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use fulmar_tls::RecordIo;
use futures_util::{AsyncRead, AsyncWrite};
use std::{
  fmt,
  io::{self, IoSlice},
  num::NonZeroUsize,
  pin::Pin,
  sync::Arc,
  task::{Context, Poll},
  time::Duration,
};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
use std::{future::poll_fn, task::ready};

/// Maximum number of `IoSlice` parts inspected in one vectored write.
const MAX_WRITE_PARTS: usize = 64;

/// Hands a call over to the record layer, if the stream has one. Without TLS it is nothing.
macro_rules! through_tls {
  ($layer:ident = $tls:expr => $call:expr) => {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some($layer) = $tls {
      return $call;
    }
  };
}

/// Any byte stream. Implemented for everything that fits, as `fulmar_reactor::Duplex` is today.
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Duplex for T {}

/// How far the output of a [`NetStream`] has come.
///
/// Each stream counts what it has taken itself. So one that is made over another, with
/// [`NetStream::boxed`] or by TLS over TLS, begins at zero.
///
/// The three counts only grow. **Always `exposed <= taken`, and they are equal whenever
/// [`NetStream::waiting`] is 0.** Only after an [`abort`](NetStream::abort) over TLS nothing waits and
/// they can differ: what waited is thrown away, and the peer never reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
  pub(crate) taken: u64,
  pub(crate) exposed: u64,
  pub(crate) wire: u64,
}

impl Progress {
  pub(crate) const fn zero() -> Self {
    Self {
      taken: 0,
      exposed: 0,
      wire: 0,
    }
  }

  /// Plaintext bytes that [`NetStream::poll_write`] has taken.
  pub const fn taken(&self) -> u64 {
    self.taken
  }

  /// Plaintext bytes that the peer may have read, and cannot have read more than.
  pub const fn exposed(&self) -> u64 {
    self.exposed
  }

  /// Bytes that the underlying socket has taken, records and all: the `write` timeout watches it.
  pub const fn wire(&self) -> u64 {
    self.wire
  }

  pub(crate) fn record_sent(&mut self, bytes: usize) {
    let n = u64::try_from(bytes).unwrap_or(u64::MAX);
    self.taken = self.taken.saturating_add(n);
    self.exposed = self.exposed.saturating_add(n);
    self.wire = self.wire.saturating_add(n);
  }

  /// A boxed stream failed after being offered `offered` bytes: it may have sent some of them and
  /// lost the count, so `taken` and `exposed` both rise by `offered` while `wire` does not.
  fn record_failed_boxed(&mut self, offered: usize) {
    let n = u64::try_from(offered).unwrap_or(u64::MAX);
    self.taken = self.taken.saturating_add(n);
    self.exposed = self.exposed.saturating_add(n);
  }
}

/// Underlying transport variant held by a [`NetStream`].
enum TransportInner<T> {
  Tcp(T),
  Boxed(Box<dyn Duplex>),
}

/// Underlying transport and its live diagnostic probe.
struct Transport<T> {
  inner: TransportInner<T>,
  probe: Arc<StreamProbe>,
}

/// What the record layer sees of the transport.
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
impl<T: agnostic_net::TcpStream> AsyncRead for Transport<T> {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let caller = current_tls_caller().max(3);
    poll_transport_read(self.get_mut(), cx, buf, caller)
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
impl<T: agnostic_net::TcpStream> AsyncWrite for Transport<T> {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    let caller = current_tls_caller().max(4);
    let res = match &mut this.inner {
      TransportInner::Tcp(tcp) => AsyncWrite::poll_write(Pin::new(tcp), cx, buf),
      TransportInner::Boxed(stream) => AsyncWrite::poll_write(Pin::new(stream.as_mut()), cx, buf),
    };
    this.probe.record_tx_write(caller, cx, &res);
    res
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let caller = current_tls_caller().max(5);
    poll_transport_flush(self.get_mut(), cx, caller)
  }

  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    poll_transport_close(self.get_mut(), cx)
  }
}

/// Progress of the outbound shutdown sequence.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteEnd {
  Open,
  Flushing,
  Closing,
  Done,
}

/// A dialled or accepted stream, and what is known about it.
///
/// The HTTP drivers take this and nothing else, and never ask what lies below it. `T` is the
/// runtime's TCP stream.
pub struct NetStream<T> {
  transport: Transport<T>,
  info: Arc<ConnectInfo>,
  /// The record layer. While it opens records, it has the window, the counts and the errors, and
  /// those below are not used.
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  tls: Option<Box<Layer>>,
  window: Window,
  input_end: Option<InputEnd>,
  read_error: Option<Error>,
  write_error: Option<Error>,
  write_end: WriteEnd,
  aborted: bool,
  progress: Progress,
}

impl<T> Drop for NetStream<T> {
  fn drop(&mut self) {
    unregister_stream(self.transport.probe.id);
  }
}

impl<T> fmt::Debug for NetStream<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut f = f.debug_struct("NetStream");
    f.field(
      "is_boxed",
      &matches!(self.transport.inner, TransportInner::Boxed(_)),
    );
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &self.tls {
      return f
        .field("tls", layer)
        .field("shutdown", &(self.write_end == WriteEnd::Done))
        .field("aborted", &self.aborted)
        .finish();
    }
    f.field("filled_len", &self.window.len())
      .field("window_capacity", &self.window.capacity())
      .field("input_end", &self.input_end)
      .field("has_read_error", &self.read_error.is_some())
      .field("has_write_error", &self.write_error.is_some())
      .field("shutdown", &(self.write_end == WriteEnd::Done))
      .field("aborted", &self.aborted)
      .field("progress", &self.progress)
      .finish()
  }
}

impl<T: agnostic_net::TcpStream> NetStream<T> {
  /// Wraps a plain TCP stream with its connection facts.
  pub fn plain(tcp: T, info: ConnectInfo) -> Self {
    Self::with_transport(TransportInner::Tcp(tcp), info)
  }

  /// Wraps any [`Duplex`] stream (unix sockets, tests, tunnels) with its connection facts.
  pub fn boxed(stream: impl Duplex, info: ConnectInfo) -> Self {
    Self::with_transport(TransportInner::Boxed(Box::new(stream)), info)
  }

  fn with_transport(inner: TransportInner<T>, info: ConnectInfo) -> Self {
    let local_port = info.local().map_or(0, |a| a.port());
    let peer_port = info.peer().map_or(0, |a| a.port());
    let is_boxed = matches!(inner, TransportInner::Boxed(_));
    let probe = register_stream(local_port, peer_port, is_boxed);
    Self {
      transport: Transport { inner, probe },
      info: Arc::new(info),
      #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
      tls: None,
      window: Window::new(),
      input_end: None,
      read_error: None,
      write_error: None,
      write_end: WriteEnd::Open,
      aborted: false,
      progress: Progress::zero(),
    }
  }

  fn sync_probe(&self) {
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &self.tls {
      let progress = layer.progress();
      self.transport.probe.update_state(
        true,
        layer.unsent().len(),
        layer.filled_len(),
        progress.taken(),
        progress.exposed(),
        progress.wire(),
      );
      return;
    }
    self.transport.probe.update_state(
      false,
      0,
      self.window.len(),
      self.progress.taken(),
      self.progress.exposed(),
      self.progress.wire(),
    );
  }

  /// What is known about this connection.
  pub fn info(&self) -> &Arc<ConnectInfo> {
    &self.info
  }

  /// Adds plaintext to [`filled`](Self::filled) and says how much.
  ///
  /// Returns `Ok(0)` at the end of the stream (see [`input_end`](Self::input_end)), and always
  /// returns `Ok(0)` from then on without asking the underlying stream.
  ///
  /// Reads at most `room` bytes (with TLS, never less than the record at the front needs). A
  /// `room` of `0`, or a window that is already full, is a fault of the driver
  /// ([`ErrorKind::Internal`]) and never looks like the end.
  ///
  /// Performs at most one read that brought plaintext. With TLS, after 4 reads that brought no
  /// plaintext it wakes the task and returns `Poll::Pending`.
  pub fn poll_fill(&mut self, cx: &mut Context<'_>, room: usize) -> Poll<Result<usize, Error>> {
    let res = self.poll_fill_inner(cx, room);
    self.sync_probe();
    self.transport.probe.record_ns_fill(cx, &res);
    res
  }

  fn poll_fill_inner(&mut self, cx: &mut Context<'_>, room: usize) -> Poll<Result<usize, Error>> {
    if self.aborted {
      return Poll::Ready(Err(closed_error()));
    }
    through_tls!(layer = &mut self.tls => layer.poll_fill(&mut self.transport, cx, room));
    if let Some(err) = &self.read_error {
      return Poll::Ready(Err(err.clone()));
    }
    if room == 0 {
      return Poll::Ready(Err(internal_error()));
    }
    if self.input_end.is_some() {
      return Poll::Ready(Ok(0));
    }

    let spare = self.window.spare();
    let limit = spare.len().min(room);
    let Some(dst) = spare.get_mut(..limit) else {
      return Poll::Ready(Err(internal_error()));
    };
    if dst.is_empty() {
      return Poll::Ready(Err(internal_error()));
    }

    match poll_transport_read(&mut self.transport, cx, dst, 1) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(0)) => {
        self.input_end = Some(InputEnd::Clean);
        Poll::Ready(Ok(0))
      }
      Poll::Ready(Ok(n)) => {
        if n > limit {
          let err = internal_error();
          self.read_error = Some(err.clone());
          return Poll::Ready(Err(err));
        }
        self.window.commit(n);
        Poll::Ready(Ok(n))
      }
      Poll::Ready(Err(err)) => {
        let err = io_error(err);
        self.read_error = Some(err.clone());
        Poll::Ready(Err(err))
      }
    }
  }

  /// What is buffered in the receive window and not consumed yet.
  ///
  /// Mutable so callers such as WebSocket can unmask payload bytes in place.
  pub fn filled(&mut self) -> &mut [u8] {
    through_tls!(layer = &mut self.tls => layer.filled());
    self.window.filled_mut()
  }

  /// Drops `bytes` from the front of [`filled`](Self::filled).
  pub fn consume(&mut self, bytes: usize) {
    through_tls!(layer = &mut self.tls => layer.consume(bytes));
    self.window.consume(bytes);
  }

  /// Fills the caller's memory: out of the window if something waits there (or if the stream is
  /// TLS), and otherwise straight from the underlying stream without touching the window.
  ///
  /// An empty `into` returns `Ok(0)` without asking the stream and does not mark the end.
  pub fn poll_read(&mut self, cx: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    let res = self.poll_read_inner(cx, into);
    self.sync_probe();
    self.transport.probe.record_ns_read(cx, &res);
    res
  }

  fn poll_read_inner(
    &mut self,
    cx: &mut Context<'_>,
    into: &mut [u8],
  ) -> Poll<Result<usize, Error>> {
    if self.aborted {
      return Poll::Ready(Err(closed_error()));
    }
    through_tls!(layer = &mut self.tls => layer.poll_read(&mut self.transport, cx, into));
    if let Some(err) = &self.read_error {
      return Poll::Ready(Err(err.clone()));
    }
    if into.is_empty() {
      return Poll::Ready(Ok(0));
    }

    if !self.window.is_empty() {
      let available = self.window.filled();
      let n = available.len().min(into.len());
      if let (Some(src), Some(dst)) = (available.get(..n), into.get_mut(..n)) {
        dst.copy_from_slice(src);
        self.window.consume(n);
        return Poll::Ready(Ok(n));
      }
      return Poll::Ready(Err(internal_error()));
    }

    if self.input_end.is_some() {
      return Poll::Ready(Ok(0));
    }

    let limit = into.len();
    match poll_transport_read(&mut self.transport, cx, into, 2) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(0)) => {
        self.input_end = Some(InputEnd::Clean);
        Poll::Ready(Ok(0))
      }
      Poll::Ready(Ok(n)) => {
        if n > limit {
          let err = internal_error();
          self.read_error = Some(err.clone());
          return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(n))
      }
      Poll::Ready(Err(err)) => {
        let err = io_error(err);
        self.read_error = Some(err.clone());
        Poll::Ready(Err(err))
      }
    }
  }

  /// Returns `true` if the next [`poll_read`](Self::poll_read) reads directly into the caller's
  /// buffer without copying through the receive window.
  pub fn reads_directly(&self) -> bool {
    through_tls!(_layer = &self.tls => false);
    self.window.is_empty()
  }

  /// How the peer's input side ended, once observed.
  pub fn input_end(&self) -> Option<InputEnd> {
    through_tls!(layer = &self.tls => layer.input_end());
    self.input_end
  }

  /// Gives the thread's receive buffer back.
  ///
  /// Call this before your poll returns. Forgetting it costs memory and nothing else.
  pub fn settle(&mut self) {
    through_tls!(layer = &mut self.tls => layer.settle());
    self.window.settle();
  }

  /// Takes bytes from the front of `parts` and says how many.
  ///
  /// The caller need not keep the bytes once taken. Inspects at most the first 64 non-empty parts
  /// when the stream supports vectored writes, and otherwise writes the first non-empty part.
  /// Empty input returns `Ok(0)` without asking the stream. A stream that takes 0 bytes of
  /// non-empty input fails with [`ErrorKind::Closed`].
  pub fn poll_write(
    &mut self,
    cx: &mut Context<'_>,
    parts: &[IoSlice<'_>],
  ) -> Poll<Result<usize, Error>> {
    let res = self.poll_write_inner(cx, parts);
    self.sync_probe();
    self.transport.probe.record_ns_write(cx, &res);
    res
  }

  fn poll_write_inner(
    &mut self,
    cx: &mut Context<'_>,
    parts: &[IoSlice<'_>],
  ) -> Poll<Result<usize, Error>> {
    if self.aborted {
      return Poll::Ready(Err(closed_error()));
    }
    if let Some(err) = &self.write_error {
      return Poll::Ready(Err(err.clone()));
    }
    if self.write_end != WriteEnd::Open {
      return Poll::Ready(Err(closed_error()));
    }
    through_tls!(layer = &mut self.tls => layer.poll_write(&mut self.transport, cx, parts));

    match &mut self.transport.inner {
      TransportInner::Tcp(tcp) if agnostic_net::TcpStream::is_write_vectored(tcp) => {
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
          return Poll::Ready(Ok(0));
        }
        let slice = bufs.get(..count).unwrap_or_default();
        let res = AsyncWrite::poll_write_vectored(Pin::new(tcp), cx, slice);
        self.transport.probe.record_tx_write(1, cx, &res);
        match res {
          Poll::Pending => Poll::Pending,
          Poll::Ready(Ok(0)) => {
            let err = closed_error();
            self.write_error = Some(err.clone());
            Poll::Ready(Err(err))
          }
          Poll::Ready(Ok(n)) => {
            if n > total {
              let err = internal_error();
              self.write_error = Some(err.clone());
              return Poll::Ready(Err(err));
            }
            self.progress.record_sent(n);
            Poll::Ready(Ok(n))
          }
          Poll::Ready(Err(err)) => {
            let err = io_error(err);
            self.write_error = Some(err.clone());
            Poll::Ready(Err(err))
          }
        }
      }
      TransportInner::Tcp(tcp) => {
        let Some(first) = parts.iter().find(|part| !part.is_empty()) else {
          return Poll::Ready(Ok(0));
        };
        let offered = first.len();
        let res = AsyncWrite::poll_write(Pin::new(tcp), cx, first);
        self.transport.probe.record_tx_write(2, cx, &res);
        match res {
          Poll::Pending => Poll::Pending,
          Poll::Ready(Ok(0)) => {
            let err = closed_error();
            self.write_error = Some(err.clone());
            Poll::Ready(Err(err))
          }
          Poll::Ready(Ok(n)) => {
            if n > offered {
              let err = internal_error();
              self.write_error = Some(err.clone());
              return Poll::Ready(Err(err));
            }
            self.progress.record_sent(n);
            Poll::Ready(Ok(n))
          }
          Poll::Ready(Err(err)) => {
            let err = io_error(err);
            self.write_error = Some(err.clone());
            Poll::Ready(Err(err))
          }
        }
      }
      TransportInner::Boxed(stream) => {
        let Some(first) = parts.iter().find(|part| !part.is_empty()) else {
          return Poll::Ready(Ok(0));
        };
        let offered = first.len();
        let res = AsyncWrite::poll_write(Pin::new(stream.as_mut()), cx, first);
        self.transport.probe.record_tx_write(3, cx, &res);
        match res {
          Poll::Pending => Poll::Pending,
          Poll::Ready(Ok(0)) => {
            let err = closed_error();
            self.write_error = Some(err.clone());
            Poll::Ready(Err(err))
          }
          Poll::Ready(Ok(n)) => {
            if n > offered {
              self.progress.record_failed_boxed(offered);
              let err = internal_error();
              self.write_error = Some(err.clone());
              return Poll::Ready(Err(err));
            }
            self.progress.record_sent(n);
            Poll::Ready(Ok(n))
          }
          Poll::Ready(Err(err)) => {
            self.progress.record_failed_boxed(offered);
            let err = io_error(err);
            self.write_error = Some(err.clone());
            Poll::Ready(Err(err))
          }
        }
      }
    }
  }

  /// Flushes the stream. Ready means the socket has everything written so far.
  pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    let res = self.poll_flush_inner(cx);
    self.sync_probe();
    self.transport.probe.record_ns_flush(cx, &res);
    res
  }

  fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    if self.aborted {
      return Poll::Ready(Err(closed_error()));
    }
    if let Some(err) = &self.write_error {
      return Poll::Ready(Err(err.clone()));
    }
    if self.write_end == WriteEnd::Done {
      return Poll::Ready(Ok(()));
    }
    through_tls!(layer = &mut self.tls => layer.poll_flush(&mut self.transport, cx));

    match poll_transport_flush(&mut self.transport, cx, 1) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
      Poll::Ready(Err(err)) => {
        let err = io_error(err);
        self.write_error = Some(err.clone());
        Poll::Ready(Err(err))
      }
    }
  }

  /// Returns `true` if one [`poll_write`](Self::poll_write) call passes multiple parts to the
  /// underlying stream in one system call. Always `true` with TLS, `false` for a boxed stream.
  pub fn is_write_vectored(&self) -> bool {
    through_tls!(_layer = &self.tls => true);
    match &self.transport.inner {
      TransportInner::Tcp(tcp) => agnostic_net::TcpStream::is_write_vectored(tcp),
      TransportInner::Boxed(_) => false,
    }
  }

  /// How many plaintext bytes one full TLS record carries. `None` without TLS.
  pub fn record_plaintext(&self) -> Option<NonZeroUsize> {
    through_tls!(layer = &self.tls => layer.record_plaintext());
    None
  }

  /// Sealed bytes waiting in the stream that the socket has not taken yet. `0` without TLS.
  pub fn waiting(&self) -> usize {
    through_tls!(layer = &self.tls => layer.unsent().len());
    0
  }

  /// How far outbound writing has progressed.
  pub fn progress(&self) -> Progress {
    through_tls!(layer = &self.tls => layer.progress());
    self.progress
  }

  /// Flushes any waiting output and shuts down our write side (sending a FIN on TCP, and a
  /// closure alert first with TLS).
  ///
  /// After this begins, [`poll_write`](Self::poll_write) returns [`ErrorKind::Closed`]. Once
  /// this has returned `Ok(())`, later calls return `Ok(())` without asking the stream again.
  pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    if self.aborted {
      return Poll::Ready(Err(closed_error()));
    }
    if let Some(err) = &self.write_error {
      return Poll::Ready(Err(err.clone()));
    }
    through_tls!(layer = &mut self.tls => {
      if self.write_end != WriteEnd::Done {
        self.write_end = WriteEnd::Closing;
        ready!(layer.poll_shutdown(&mut self.transport, cx))?;
        self.write_end = WriteEnd::Done;
      }
      Poll::Ready(Ok(()))
    });

    loop {
      match self.write_end {
        WriteEnd::Open | WriteEnd::Flushing => {
          self.write_end = WriteEnd::Flushing;
          match poll_transport_flush(&mut self.transport, cx, 8) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => self.write_end = WriteEnd::Closing,
            Poll::Ready(Err(err)) => {
              let err = io_error(err);
              self.write_error = Some(err.clone());
              return Poll::Ready(Err(err));
            }
          }
        }
        WriteEnd::Closing => match poll_transport_close(&mut self.transport, cx) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(Ok(())) => {
            self.write_end = WriteEnd::Done;
            return Poll::Ready(Ok(()));
          }
          Poll::Ready(Err(err)) => {
            let err = io_error(err);
            self.write_error = Some(err.clone());
            return Poll::Ready(Err(err));
          }
        },
        WriteEnd::Done => return Poll::Ready(Ok(())),
      }
    }
  }

  /// Once [`poll_shutdown`](Self::poll_shutdown) has begun: reads and throws away incoming bytes
  /// without opening TLS records.
  ///
  /// **While our side is open this is a fault of the driver,** [`ErrorKind::Internal`], and nothing is
  /// read or thrown away. Over TLS no closure alert could follow it, and the peer would have to take
  /// our last bytes for cut. It is refused without TLS too, so that a driver finds the mistake there.
  ///
  /// First discards any bytes still buffered in the window and reports how many were there, then
  /// reads into spare memory without committing. Returns `Ok(0)` once the peer has closed, and
  /// settles the receive window before returning.
  pub fn poll_discard(&mut self, cx: &mut Context<'_>) -> Poll<Result<usize, Error>> {
    if self.aborted {
      self.window.settle();
      return Poll::Ready(Err(closed_error()));
    }
    if self.can_send() {
      return Poll::Ready(Err(internal_error()));
    }
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(rest) = self.tls.as_mut().and_then(|layer| layer.discard()) {
      // Nothing is opened from here on. What is left is thrown away as it is.
      self.window = rest.window;
      self.input_end = rest.has_ended.then_some(InputEnd::Clean);
      self.read_error = rest.error;
    }
    if let Some(err) = &self.read_error {
      self.window.settle();
      return Poll::Ready(Err(err.clone()));
    }

    let buffered = self.window.len();
    if buffered > 0 {
      self.window.consume(buffered);
      self.window.settle();
      return Poll::Ready(Ok(buffered));
    }

    if self.input_end.is_some() {
      self.window.settle();
      return Poll::Ready(Ok(0));
    }

    let spare = self.window.spare();
    let limit = spare.len();
    let result = poll_transport_read(&mut self.transport, cx, spare, 9);
    self.window.settle();
    match result {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(0)) => {
        self.input_end = Some(InputEnd::Clean);
        Poll::Ready(Ok(0))
      }
      Poll::Ready(Ok(n)) => {
        if n > limit {
          let err = internal_error();
          self.read_error = Some(err.clone());
          return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(n))
      }
      Poll::Ready(Err(err)) => {
        let err = io_error(err);
        self.read_error = Some(err.clone());
        Poll::Ready(Err(err))
      }
    }
  }

  /// Whether our side is open: nobody has begun to shut it, and it has not failed.
  fn can_send(&self) -> bool {
    let is_open = self.write_end == WriteEnd::Open && self.write_error.is_none();
    through_tls!(layer = &self.tls => is_open && layer.write_error().is_none());
    is_open
  }

  /// Aborts the stream: nothing waiting is ever written, and the drop that follows resets the TCP
  /// connection so the kernel discards unsent data.
  ///
  /// Sets `SO_LINGER` to zero on TCP streams (no closure alert, no FIN). A boxed stream is only
  /// marked aborted and dropped normally. From then on every fallible call returns
  /// [`ErrorKind::Closed`].
  pub fn abort(&mut self) {
    if self.aborted {
      return;
    }
    self.aborted = true;
    #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
    if let Some(layer) = &mut self.tls {
      layer.abort();
    }
    let buffered = self.window.len();
    if buffered > 0 {
      self.window.consume(buffered);
    }
    self.window.settle();
    if let TransportInner::Tcp(tcp) = &self.transport.inner
      && let Err(err) = agnostic_net::TcpStream::set_linger(tcp, Some(Duration::ZERO))
    {
      fulmar_trace::warn!(error = %err, "could not set SO_LINGER(0) on abort");
    }
  }

  #[cfg(test)]
  pub(crate) const fn window_capacity(&self) -> usize {
    self.window.capacity()
  }
}

/// TLS between the transport and whoever has the stream.
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
impl<T: agnostic_net::TcpStream> NetStream<T> {
  /// Runs the handshake of `io` over this stream, which carries its records from then on.
  ///
  /// `flight` is what `io` has to say already. `keeps_certificates`: whether the peer's certificates
  /// go into [`info`](Self::info).
  pub(crate) async fn secure(
    mut self,
    io: RecordIo,
    flight: Vec<u8>,
    keeps_certificates: bool,
  ) -> Result<Self, Error> {
    let refused = |kind| Err(Error::new(kind, RetryClass::Unprocessed));
    // It was received in plaintext, and must not pass for something that came through TLS.
    if !self.filled().is_empty() {
      return refused(ErrorKind::Protocol);
    }
    if self.aborted
      || self.input_end().is_some()
      || self.write_end != WriteEnd::Open
      || self.read_error.is_some()
      || self.write_error.is_some()
    {
      return refused(ErrorKind::Closed);
    }
    if self.tls.is_some() {
      // A second layer goes over the whole of the first one, as over any other stream.
      let info = ConnectInfo::clone(&self.info);
      self = Self::boxed(self, info);
    }

    self.window.settle();
    let loses_count = matches!(self.transport.inner, TransportInner::Boxed(_));
    let layer = Layer::new(io, flight, self.progress, loses_count);
    self.tls = Some(Box::new(layer));
    poll_fn(|cx| match &mut self.tls {
      Some(layer) => layer.poll_handshake(&mut self.transport, cx),
      None => Poll::Ready(Err(internal_error())),
    })
    .await?;

    let io = self.tls.as_ref().and_then(|layer| layer.record_io());
    let Some((version, tls)) = io.and_then(|io| agreed(io, keeps_certificates)) else {
      return refused(ErrorKind::Internal);
    };
    let info = ConnectInfo::clone(&self.info);
    self.info = Arc::new(info.with_version(version).with_tls(tls));
    Ok(self)
  }
}

impl<T: agnostic_net::TcpStream> AsyncRead for NetStream<T> {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    match this.poll_read(cx, buf) {
      Poll::Pending => {
        this.settle();
        Poll::Pending
      }
      Poll::Ready(Ok(0)) if buf.is_empty() => Poll::Ready(Ok(0)),
      Poll::Ready(Ok(0)) => {
        this.settle();
        // Whoever reads through this trait cannot ask how the input has ended.
        Poll::Ready(match this.input_end() {
          Some(InputEnd::Truncated) => Err(io::ErrorKind::UnexpectedEof.into()),
          _ => Ok(0),
        })
      }
      Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
      Poll::Ready(Err(err)) => {
        this.settle();
        Poll::Ready(Err(error_to_io(err)))
      }
    }
  }
}

impl<T: agnostic_net::TcpStream> AsyncWrite for NetStream<T> {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self
      .get_mut()
      .poll_write(cx, &[IoSlice::new(buf)])
      .map(|res| res.map_err(error_to_io))
  }

  fn poll_write_vectored(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    self
      .get_mut()
      .poll_write(cx, bufs)
      .map(|res| res.map_err(error_to_io))
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let this = self.get_mut();
    match this.poll_flush(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(())) => {
        this.settle();
        Poll::Ready(Ok(()))
      }
      Poll::Ready(Err(err)) => Poll::Ready(Err(error_to_io(err))),
    }
  }

  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let this = self.get_mut();
    match this.poll_shutdown(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(())) => {
        this.settle();
        Poll::Ready(Ok(()))
      }
      Poll::Ready(Err(err)) => Poll::Ready(Err(error_to_io(err))),
    }
  }
}

fn poll_transport_read<T: agnostic_net::TcpStream>(
  transport: &mut Transport<T>,
  cx: &mut Context<'_>,
  dst: &mut [u8],
  caller: u8,
) -> Poll<io::Result<usize>> {
  let res = match &mut transport.inner {
    TransportInner::Tcp(tcp) => AsyncRead::poll_read(Pin::new(tcp), cx, dst),
    TransportInner::Boxed(stream) => AsyncRead::poll_read(Pin::new(stream.as_mut()), cx, dst),
  };
  transport.probe.record_tx_read(caller, cx, &res);
  res
}

fn poll_transport_flush<T: agnostic_net::TcpStream>(
  transport: &mut Transport<T>,
  cx: &mut Context<'_>,
  caller: u8,
) -> Poll<io::Result<()>> {
  let res = match &mut transport.inner {
    TransportInner::Tcp(tcp) => AsyncWrite::poll_flush(Pin::new(tcp), cx),
    TransportInner::Boxed(stream) => AsyncWrite::poll_flush(Pin::new(stream.as_mut()), cx),
  };
  transport.probe.record_tx_flush(caller, cx, &res);
  res
}

fn poll_transport_close<T: agnostic_net::TcpStream>(
  transport: &mut Transport<T>,
  cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
  match &mut transport.inner {
    TransportInner::Tcp(tcp) => AsyncWrite::poll_close(Pin::new(tcp), cx),
    TransportInner::Boxed(stream) => AsyncWrite::poll_close(Pin::new(stream.as_mut()), cx),
  }
}

pub(crate) fn closed_error() -> Error {
  Error::new(ErrorKind::Closed, RetryClass::Unknown)
}

pub(crate) fn internal_error() -> Error {
  Error::new(ErrorKind::Internal, RetryClass::Unknown)
}

/// Converts a transport `io::Error` into a [`Error`] with class [`RetryClass::Unknown`].
pub(crate) fn io_error(err: io::Error) -> Error {
  let kind = match err.kind() {
    io::ErrorKind::ConnectionReset
    | io::ErrorKind::ConnectionAborted
    | io::ErrorKind::BrokenPipe
    | io::ErrorKind::NotConnected
    | io::ErrorKind::UnexpectedEof => ErrorKind::Closed,
    _ => ErrorKind::Io,
  };
  Error::new(kind, RetryClass::Unknown).with_source(err)
}

/// Maps a [`Error`] back to an `io::Error` for `AsyncRead` and `AsyncWrite`.
fn error_to_io(err: Error) -> io::Error {
  if let Some(source) =
    std::error::Error::source(&err).and_then(|src| src.downcast_ref::<io::Error>())
  {
    return io::Error::new(source.kind(), err);
  }
  io::Error::other(err)
}

#[cfg(test)]
mod tests;
