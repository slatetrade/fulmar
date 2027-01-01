//! Bidirectional HTTP/3 tunnel byte stream ([`Tunnel`]), outbound write cell ([`OutboundCell`]),
//! and [`Switch`] outcome for RFC 9220 Extended `CONNECT`.

use crate::{
  driver::{
    body::HowRead,
    datagrams::TunnelDatagrams,
    owner::{Command, Hub, park_waker},
  },
  engine::{self, Client, Code, DatagramError, Server, StreamKey},
};
use fulmar_proto::{
  Bytes, Error, ErrorKind, Response, ResponseHead, RetryClass,
  mux::{InboundCell, Lock, Sharing, Threads},
};
use futures_util::{AsyncRead, AsyncWrite};
use std::{
  collections::VecDeque,
  fmt,
  io::{self, IoSlice},
  mem,
  pin::Pin,
  task::{Context, Poll, Waker},
};

// `OutboundCell` and its constants mirror `fulmar-h2/src/driver/tunnel.rs` word for word.

/// Maximum outbound octets buffered in [`OutboundCell`] before `poll_write` returns `Pending`.
pub(crate) const OUTBOUND_CAP: usize = 64 * 1024;

/// Buffered octet threshold at which `poll_write` notifies the owner without waiting for flush.
pub(crate) const OUTBOUND_NOTIFY_AT: usize = 16 * 1024;

/// Extra capacity reserved on fresh outbound buffers so `Bytes::from(Vec<u8>)` avoids copying.
const PACKVEC_HEADER_ROOM: usize = 64;

/// State held inside [`OutboundCell`] under one `S::Lock`.
struct OutboundState {
  buf: Vec<u8>,
  ended: bool,
  failed: bool,
  told: bool,
  writer: Option<Waker>,
}

/// Chunk, end flag, and waiting writer waker drained from an [`OutboundCell`].
pub(crate) struct OutboundTaken {
  pub(crate) data: Vec<u8>,
  pub(crate) ended: bool,
  pub(crate) waker: Option<Waker>,
}

/// Outbound byte cell between a [`Tunnel`] writer and the connection owner.
pub(crate) struct OutboundCell<S: Sharing = Threads> {
  state: S::Lock<OutboundState>,
}

impl<S: Sharing> OutboundCell<S> {
  /// Creates an empty, open outbound cell.
  pub(crate) fn new() -> S::Ref<Self> {
    <S::Ref<Self>>::from(Self {
      state: Lock::new(OutboundState {
        buf: Vec::new(),
        ended: false,
        failed: false,
        told: false,
        writer: None,
      }),
    })
  }

  /// Copies up to available room from `src`, returning `(poll_result, should_tell_owner)`.
  pub(crate) fn poll_write(
    &self,
    cx: &mut Context<'_>,
    src: &[u8],
  ) -> (Poll<io::Result<usize>>, bool) {
    let (poll, tell, replaced) = self.state.with(|st| {
      if st.failed {
        return (
          Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset))),
          false,
          None,
        );
      }
      if st.ended {
        return (
          Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
          false,
          None,
        );
      }
      if src.is_empty() {
        return (Poll::Ready(Ok(0)), false, None);
      }
      let room = OUTBOUND_CAP.saturating_sub(st.buf.len());
      if room == 0 {
        let tell = !st.told;
        st.told = true;
        let replaced = park_waker(&mut st.writer, cx.waker());
        return (Poll::Pending, tell, replaced);
      }
      let n = src.len().min(room);
      if let Some(piece) = src.get(..n) {
        if st.buf.is_empty() {
          st.buf.reserve(n.saturating_add(PACKVEC_HEADER_ROOM));
        }
        st.buf.extend_from_slice(piece);
      }
      let tell = if st.buf.len() >= OUTBOUND_NOTIFY_AT && !st.told {
        st.told = true;
        true
      } else {
        false
      };
      (Poll::Ready(Ok(n)), tell, None)
    });
    drop(replaced);
    (poll, tell)
  }

  /// Vectored form of [`poll_write`](Self::poll_write), taking the lock once.
  pub(crate) fn poll_write_vectored(
    &self,
    cx: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
  ) -> (Poll<io::Result<usize>>, bool) {
    let (poll, tell, replaced) = self.state.with(|st| {
      if st.failed {
        return (
          Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset))),
          false,
          None,
        );
      }
      if st.ended {
        return (
          Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
          false,
          None,
        );
      }
      let total = bufs
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.len()));
      if total == 0 {
        return (Poll::Ready(Ok(0)), false, None);
      }
      let room = OUTBOUND_CAP.saturating_sub(st.buf.len());
      if room == 0 {
        let tell = !st.told;
        st.told = true;
        let replaced = park_waker(&mut st.writer, cx.waker());
        return (Poll::Pending, tell, replaced);
      }
      let target = total.min(room);
      if st.buf.is_empty() {
        st.buf.reserve(target.saturating_add(PACKVEC_HEADER_ROOM));
      }
      let mut left = target;
      for slice in bufs {
        if left == 0 {
          break;
        }
        let take = slice.len().min(left);
        if let Some(piece) = slice.get(..take) {
          st.buf.extend_from_slice(piece);
        }
        left = left.saturating_sub(take);
      }
      let written = target.saturating_sub(left);
      let tell = if st.buf.len() >= OUTBOUND_NOTIFY_AT && !st.told {
        st.told = true;
        true
      } else {
        false
      };
      (Poll::Ready(Ok(written)), tell, None)
    });
    drop(replaced);
    (poll, tell)
  }

  /// Tells the owner if any buffered bytes have not yet been reported. Always ready at once.
  pub(crate) fn poll_flush(&self) -> (Poll<io::Result<()>>, bool) {
    self.state.with(|st| {
      if st.failed {
        return (
          Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset))),
          false,
        );
      }
      let tell = !st.buf.is_empty() && !st.told;
      if tell {
        st.told = true;
      }
      (Poll::Ready(Ok(())), tell)
    })
  }

  /// Notes the clean end of our write half and tells the owner once. Always ready at once.
  pub(crate) fn poll_close(&self) -> (Poll<io::Result<()>>, bool) {
    self.state.with(|st| {
      if st.ended {
        return (Poll::Ready(Ok(())), false);
      }
      if st.failed {
        return (
          Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset))),
          false,
        );
      }
      st.ended = true;
      let tell = !st.told;
      st.told = true;
      (Poll::Ready(Ok(())), tell)
    })
  }

  /// Owner-side drain called from `feed`.
  ///
  /// When `hungry` is `true`, takes the whole buffer, clears "told", and returns any parked writer
  /// waker. When `hungry` is `false`, takes nothing unless the buffer is empty and `poll_close`
  /// has already ended our half (so the FIN can be armed without adding bytes).
  pub(crate) fn take(&self, hungry: bool) -> Option<OutboundTaken> {
    self.state.with(|st| {
      if hungry {
        st.told = false;
        let data = mem::take(&mut st.buf);
        let ended = st.ended;
        let waker = st.writer.take();
        Some(OutboundTaken { data, ended, waker })
      } else if st.buf.is_empty() && st.ended {
        st.told = false;
        let waker = st.writer.take();
        Some(OutboundTaken {
          data: Vec::new(),
          ended: true,
          waker,
        })
      } else {
        None
      }
    })
  }

  /// Unconditionally drains remaining bytes when a tunnel is dropped after `poll_close`.
  pub(crate) fn drain_for_close(&self) -> OutboundTaken {
    self.state.with(|st| {
      st.told = false;
      st.ended = true;
      let data = mem::take(&mut st.buf);
      let waker = st.writer.take();
      OutboundTaken {
        data,
        ended: true,
        waker,
      }
    })
  }

  /// Marks the cell failed, discards buffered bytes outside the lock, and returns any parked
  /// writer waker so the caller can wake it outside any lock.
  #[must_use]
  pub(crate) fn fail(&self) -> Option<Waker> {
    let (dropped_buf, waker) = self.state.with(|st| {
      st.failed = true;
      st.told = false;
      let buf = mem::take(&mut st.buf);
      (buf, st.writer.take())
    });
    drop(dropped_buf);
    waker
  }

  /// Discards buffered bytes immediately on local reset or drop before `poll_close`.
  pub(crate) fn discard(&self) {
    let (dropped_buf, waker) = self.state.with(|st| {
      st.failed = true;
      let buf = mem::take(&mut st.buf);
      (buf, st.writer.take())
    });
    drop(dropped_buf);
    drop(waker);
  }
}

/// Role-erased handle to either the client or server connection hub.
enum TunnelPeer<S: Sharing> {
  Client(S::Ref<Hub<Client, S>>),
  Server(S::Ref<Hub<Server, S>>),
}

impl<S: Sharing> TunnelPeer<S> {
  fn push_room(&self, key: StreamKey) {
    match self {
      Self::Client(hub) => {
        let _ = hub.inbox.push(Command::Room(key), None);
      }
      Self::Server(hub) => {
        let _ = hub.inbox.push(Command::Room(key), None);
      }
    }
  }

  fn push_wrote(&self, key: StreamKey) {
    match self {
      Self::Client(hub) => {
        let _ = hub.inbox.push(Command::Wrote(key), None);
      }
      Self::Server(hub) => {
        let _ = hub.inbox.push(Command::Wrote(key), None);
      }
    }
  }

  fn push_released(&self, key: StreamKey, how: HowRead) {
    match self {
      Self::Client(hub) => {
        let _ = hub.inbox.push(Command::Released(key, how), None);
      }
      Self::Server(hub) => {
        let _ = hub.inbox.push(Command::Released(key, how), None);
      }
    }
  }

  fn push_reset(&self, key: StreamKey, code: Code) {
    match self {
      Self::Client(hub) => {
        let _ = hub.inbox.push(Command::Reset(key, code), None);
      }
      Self::Server(hub) => {
        let _ = hub.inbox.push(Command::Reset(key, code), None);
      }
    }
  }

  fn push_datagrams(&self, key: StreamKey) {
    match self {
      Self::Client(hub) => {
        let _ = hub.inbox.push(Command::Datagrams(key), None);
      }
      Self::Server(hub) => {
        let _ = hub.inbox.push(Command::Datagrams(key), None);
      }
    }
  }
}

/// Generic internal tunnel state parameterized by [`Sharing`].
pub(crate) struct TunnelInner<S: Sharing> {
  peer: TunnelPeer<S>,
  key: StreamKey,
  inbound: S::Ref<InboundCell<S>>,
  outbound: S::Ref<OutboundCell<S>>,
  datagrams: Option<S::Ref<TunnelDatagrams<S>>>,
  taken: VecDeque<Bytes>,
  current: Bytes,
  offset: usize,
  read_end: Option<Result<(), (io::ErrorKind, Error)>>,
  closed: bool,
  unflushed: bool,
  released: bool,
}

impl<S: Sharing> TunnelInner<S> {
  pub(crate) fn new_client(
    hub: S::Ref<Hub<Client, S>>,
    key: StreamKey,
    inbound: S::Ref<InboundCell<S>>,
    outbound: S::Ref<OutboundCell<S>>,
    datagrams: Option<S::Ref<TunnelDatagrams<S>>>,
  ) -> Self {
    Self::new(TunnelPeer::Client(hub), key, inbound, outbound, datagrams)
  }

  pub(crate) fn new_server(
    hub: S::Ref<Hub<Server, S>>,
    key: StreamKey,
    inbound: S::Ref<InboundCell<S>>,
    outbound: S::Ref<OutboundCell<S>>,
    datagrams: Option<S::Ref<TunnelDatagrams<S>>>,
  ) -> Self {
    Self::new(TunnelPeer::Server(hub), key, inbound, outbound, datagrams)
  }

  fn new(
    peer: TunnelPeer<S>,
    key: StreamKey,
    inbound: S::Ref<InboundCell<S>>,
    outbound: S::Ref<OutboundCell<S>>,
    datagrams: Option<S::Ref<TunnelDatagrams<S>>>,
  ) -> Self {
    Self {
      peer,
      key,
      inbound,
      outbound,
      datagrams,
      taken: VecDeque::new(),
      current: Bytes::new(),
      offset: 0,
      read_end: None,
      closed: false,
      unflushed: false,
      released: false,
    }
  }

  fn copy_from_current(&mut self, buf: &mut [u8]) -> usize {
    let rem = self.current.len().saturating_sub(self.offset);
    if rem == 0 {
      return 0;
    }
    let n = rem.min(buf.len());
    let end = self.offset.saturating_add(n);
    if let (Some(src), Some(dst)) = (self.current.get(self.offset..end), buf.get_mut(..n)) {
      dst.copy_from_slice(src);
    }
    self.offset = end;
    if self.offset >= self.current.len() {
      self.current = Bytes::new();
      self.offset = 0;
    }
    n
  }

  pub(crate) fn poll_read(
    &mut self,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    if self.offset < self.current.len() {
      if buf.is_empty() {
        return Poll::Ready(Ok(0));
      }
      return Poll::Ready(Ok(self.copy_from_current(buf)));
    }
    while let Some(chunk) = self.taken.pop_front() {
      if !chunk.is_empty() {
        self.current = chunk;
        self.offset = 0;
        if buf.is_empty() {
          return Poll::Ready(Ok(0));
        }
        return Poll::Ready(Ok(self.copy_from_current(buf)));
      }
    }
    if let Some(ref end) = self.read_end {
      return match end {
        Ok(()) => Poll::Ready(Ok(0)),
        Err((kind, _)) => Poll::Ready(Err(io::Error::from(*kind))),
      };
    }
    if buf.is_empty() {
      return Poll::Ready(Ok(0));
    }

    let Poll::Ready(taken) = self.inbound.poll_take(cx, &mut self.taken, usize::MAX) else {
      return Poll::Pending;
    };
    let had_stopped = taken.owner_had_stopped();
    let end = taken.into_end();
    if had_stopped && end.is_none() {
      self.peer.push_room(self.key);
    }
    if let Some(end) = end {
      self.read_end = Some(match end {
        Ok(_) => Ok(()),
        Err(err) => Err((io::ErrorKind::ConnectionReset, err)),
      });
    }

    while let Some(chunk) = self.taken.pop_front() {
      if !chunk.is_empty() {
        self.current = chunk;
        self.offset = 0;
        return Poll::Ready(Ok(self.copy_from_current(buf)));
      }
    }

    match &self.read_end {
      Some(Ok(())) => Poll::Ready(Ok(0)),
      Some(Err((kind, _))) => Poll::Ready(Err(io::Error::from(*kind))),
      None => {
        cx.waker().wake_by_ref();
        Poll::Pending
      }
    }
  }

  pub(crate) fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    let (poll, tell) = self.outbound.poll_write(cx, buf);
    if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
      self.unflushed = true;
    }
    if tell {
      self.peer.push_wrote(self.key);
    }
    poll
  }

  pub(crate) fn poll_write_vectored(
    &mut self,
    cx: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    let (poll, tell) = self.outbound.poll_write_vectored(cx, bufs);
    if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
      self.unflushed = true;
    }
    if tell {
      self.peer.push_wrote(self.key);
    }
    poll
  }

  pub(crate) fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let (poll, tell) = self.outbound.poll_flush();
    if matches!(poll, Poll::Ready(Ok(()))) {
      self.unflushed = false;
    }
    if tell {
      self.peer.push_wrote(self.key);
    }
    poll
  }

  pub(crate) fn poll_close(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let (poll, tell) = self.outbound.poll_close();
    if matches!(poll, Poll::Ready(Ok(()))) {
      self.closed = true;
      self.unflushed = false;
    }
    if tell {
      self.peer.push_wrote(self.key);
    }
    poll
  }

  pub(crate) fn send_datagram(&self, payload: Bytes) -> Result<(), DatagramError> {
    let Some(dg) = self.datagrams.as_deref() else {
      return Err(DatagramError::Unsupported);
    };
    if self.closed || self.released {
      return Err(DatagramError::Closed);
    }
    let tell = dg.send(payload)?;
    if tell {
      self.peer.push_datagrams(self.key);
    }
    Ok(())
  }

  pub(crate) fn preflight_datagram(&self, len: usize) -> Result<(), DatagramError> {
    let Some(dg) = self.datagrams.as_deref() else {
      return Err(DatagramError::Unsupported);
    };
    if self.closed || self.released {
      return Err(DatagramError::Closed);
    }
    dg.preflight(len)
  }

  pub(crate) fn poll_recv_datagram(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, Error>> {
    let Some(dg) = self.datagrams.as_deref() else {
      return Poll::Ready(Err(Error::new(ErrorKind::Closed, RetryClass::Unknown)));
    };
    dg.poll_recv(cx)
  }

  pub(crate) fn max_datagram(&self) -> Option<usize> {
    if self.closed || self.released {
      return None;
    }
    self.datagrams.as_deref()?.max_datagram()
  }

  pub(crate) fn datagrams_agreed(&self) -> bool {
    self
      .datagrams
      .as_deref()
      .is_some_and(TunnelDatagrams::datagrams_agreed)
  }

  pub(crate) fn read_error(&self) -> Option<Error> {
    match self.read_end.as_ref()? {
      Ok(()) => None,
      Err((_, err)) => Some(err.clone()),
    }
  }

  pub(crate) fn reset_in_place(&mut self, code: Code) {
    if self.released {
      return;
    }
    self.released = true;
    self.outbound.discard();
    self.peer.push_reset(self.key, code);
  }

  pub(crate) fn reset(mut self, code: Code) {
    self.reset_in_place(code);
  }
}

// A drop with nothing written since the last flush (or after `poll_close`) is a clean end that
// the engine carries out alone; a drop with unflushed bytes is a reset.
impl<S: Sharing> Drop for TunnelInner<S> {
  fn drop(&mut self) {
    if self.released {
      return;
    }
    self.released = true;
    if self.closed || !self.unflushed {
      self.peer.push_released(self.key, HowRead::Closed);
    } else {
      self.outbound.discard();
      self.peer.push_reset(self.key, Code::REQUEST_CANCELLED);
    }
  }
}

impl<S: Sharing> fmt::Debug for TunnelInner<S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Tunnel")
      .field("slot", &self.key.index)
      .field("closed", &self.closed)
      .field("read_ended", &self.read_end.is_some())
      .finish()
  }
}

/// One stream as a byte stream: `CONNECT` (RFC 9114 §4.4), or a protocol over RFC 9220.
///
/// `Tunnel` is `Unpin + Send + 'static`, so it implements [`fulmar_net::Duplex`] and can carry
/// `fulmar-reactor`'s WebSocket driver directly. A lost packet holds up this tunnel alone.
///
/// **Writes below 16 KiB are buffered until `poll_flush` or `poll_close` (or until 16 KiB is
/// reached).** Unlike a raw TCP socket, calling `write_all` on a short message and then waiting to
/// read the peer's reply without flushing will wait forever, and helpers such as
/// `futures_util::io::copy` flush only at EOF. Flush after every message that expects a reply.
///
/// Dropping a `Tunnel` with nothing written since the last `poll_flush` (or after `poll_close`)
/// ends cleanly like a `TcpStream`: queued outbound octets and our FIN drain (bounded by the
/// connection's `write` timeout), remaining peer octets are discarded, and the engine waits up to
/// 5 s behind our FIN for the peer's FIN before sending `STOP_SENDING(H3_REQUEST_CANCELLED)`.
/// Dropping a `Tunnel` while unflushed octets remain sends `RESET_STREAM` and `STOP_SENDING` with
/// [`Code::REQUEST_CANCELLED`] and discards buffered outbound octets so the peer never mistakes a
/// partial message for a complete one (RFC 9220 §3). What was flushed before may be lost with it,
/// if the peer does not have it yet. The last octets written on a tunnel are with the peer only
/// once the connection driver has resolved.
pub struct Tunnel {
  inner: TunnelInner<Threads>,
}

impl Tunnel {
  pub(crate) const fn from_inner(inner: TunnelInner<Threads>) -> Self {
    Self { inner }
  }

  /// Sends `RESET_STREAM` and `STOP_SENDING` with `code` and discards any buffered outbound
  /// octets.
  pub fn reset(self, code: engine::Code) {
    self.inner.reset(code);
  }

  /// Sends one HTTP datagram payload over this tunnel without waiting (RFC 9297).
  ///
  /// **It is sent or lost, and never waits.** `connect-udp` and `connect-ip` tunnels support
  /// datagrams when [`Limits::datagram_buffer`](crate::Limits::datagram_buffer) is nonzero and
  /// negotiated; other tunnels return [`engine::DatagramError::Unsupported`]. A payload counts
  /// with its length, and a slice keeps its whole buffer until it is sent.
  ///
  /// # Errors
  ///
  /// Returns [`engine::DatagramError::Unsupported`] if datagrams are not available on this tunnel,
  /// [`engine::DatagramError::Closed`] if `poll_close` was called or the tunnel has failed, or
  /// [`engine::DatagramError::TooLarge`] if `payload` exceeds [`max_datagram`](Self::max_datagram).
  pub fn send_datagram(&self, payload: Bytes) -> Result<(), engine::DatagramError> {
    self.inner.send_datagram(payload)
  }

  /// Receives the next inbound HTTP datagram payload (RFC 9297). Safe to cancel.
  ///
  /// Octets that nobody reads hide the end that lies behind them. Datagrams that arrive in the
  /// same turn as the peer's `CONNECTION_CLOSE` are dropped and counted.
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] once no more datagrams will arrive on this tunnel.
  pub async fn recv_datagram(&mut self) -> Result<Bytes, Error> {
    core::future::poll_fn(|cx| self.poll_recv_datagram(cx)).await
  }

  /// Single-poll form of [`recv_datagram`](Self::recv_datagram).
  ///
  /// # Errors
  ///
  /// Returns [`ErrorKind::Closed`] once no more datagrams will arrive on this tunnel.
  pub fn poll_recv_datagram(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, Error>> {
    self.inner.poll_recv_datagram(cx)
  }

  /// Current maximum HTTP datagram payload length in octets, or `None` if datagrams are not
  /// supported on this tunnel or negotiation is not yet complete.
  pub fn max_datagram(&self) -> Option<usize> {
    self.inner.max_datagram()
  }

  pub(crate) fn datagrams_agreed(&self) -> bool {
    self.inner.datagrams_agreed()
  }

  pub(crate) fn preflight_datagram(&self, len: usize) -> Result<(), engine::DatagramError> {
    self.inner.preflight_datagram(len)
  }

  pub(crate) fn read_error(&self) -> Option<Error> {
    self.inner.read_error()
  }

  pub(crate) fn reset_in_place(&mut self, code: engine::Code) {
    self.inner.reset_in_place(code);
  }

  pub(crate) fn close_clean(mut self) {
    let mut cx = Context::from_waker(Waker::noop());
    let _ = self.inner.poll_close(&mut cx);
  }
}

impl AsyncRead for Tunnel {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    self.get_mut().inner.poll_read(cx, buf)
  }
}

impl AsyncWrite for Tunnel {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.get_mut().inner.poll_write(cx, buf)
  }

  fn poll_write_vectored(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    bufs: &[IoSlice<'_>],
  ) -> Poll<io::Result<usize>> {
    self.get_mut().inner.poll_write_vectored(cx, bufs)
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.get_mut().inner.poll_flush(cx)
  }

  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    self.get_mut().inner.poll_close(cx)
  }
}

impl fmt::Debug for Tunnel {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.inner.fmt(f)
  }
}

/// Outcome of [`ClientConnection::open_tunnel`](crate::ClientConnection::open_tunnel).
///
/// Exhaustive. [`Refused`](Self::Refused) means the server did not switch protocols and returned
/// an ordinary HTTP response with its body.
pub enum Switch {
  /// The server accepted the tunnel with a `2xx` status.
  Switched(ResponseHead, Tunnel),
  /// The server declined the switch and answered with a regular HTTP response.
  Refused(Response),
}

impl fmt::Debug for Switch {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Switched(head, tunnel) => f.debug_tuple("Switched").field(head).field(tunnel).finish(),
      Self::Refused(response) => f.debug_tuple("Refused").field(response).finish(),
    }
  }
}
