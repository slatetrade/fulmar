//! Bidirectional HTTP/2 tunnel byte stream ([`Tunnel`]), outbound write cell ([`OutboundCell`]),
//! and [`Switch`] outcome for RFC 8441 extended `CONNECT`.

use crate::{
  Reason,
  driver::{
    body::ReleaseKind,
    client::Command,
    credit,
    owner::{Hub, park_waker},
    server::ServerCommand,
  },
  engine::{Client, Server, StreamKey},
};
use fulmar_proto::{
  Bytes, Response, ResponseHead,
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
  /// has already ended our half (so `END_STREAM` can be armed without adding bytes).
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
  #[inline]
  fn low(&self) -> &S::Flag {
    match self {
      Self::Client(hub) => &hub.low,
      Self::Server(hub) => &hub.low,
    }
  }

  fn push_credit(&self, key: StreamKey) {
    match self {
      Self::Client(hub) => {
        let _ = hub.inbox.push(Command::Credit(key), None);
      }
      Self::Server(hub) => {
        let _ = hub.inbox.push(ServerCommand::Credit(key), None);
      }
    }
  }

  fn push_wrote(&self, key: StreamKey) {
    match self {
      Self::Client(hub) => {
        let _ = hub.inbox.push(Command::Wrote(key), None);
      }
      Self::Server(hub) => {
        let _ = hub.inbox.push(ServerCommand::Wrote(key), None);
      }
    }
  }

  fn push_released(&self, key: StreamKey, kind: ReleaseKind) {
    match self {
      Self::Client(hub) => {
        let _ = hub.inbox.push(Command::Released(key, kind), None);
      }
      Self::Server(hub) => {
        let _ = hub.inbox.push(ServerCommand::Released(key, kind), None);
      }
    }
  }

  fn push_reset(&self, key: StreamKey, reason: Reason) {
    match self {
      Self::Client(hub) => {
        let _ = hub.inbox.push(Command::Reset(key, reason), None);
      }
      Self::Server(hub) => {
        let _ = hub.inbox.push(ServerCommand::Reset(key, reason), None);
      }
    }
  }
}

/// Generic internal tunnel state parameterized by [`Sharing`] so unit tests can inject counting
/// locks.
pub(crate) struct TunnelInner<S: Sharing> {
  peer: TunnelPeer<S>,
  key: StreamKey,
  inbound: S::Ref<InboundCell<S>>,
  outbound: S::Ref<OutboundCell<S>>,
  tell_at: usize,
  taken: VecDeque<Bytes>,
  current: Bytes,
  offset: usize,
  read_end: Option<Result<(), io::ErrorKind>>,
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
    tell_at: usize,
  ) -> Self {
    Self::new(TunnelPeer::Client(hub), key, inbound, outbound, tell_at)
  }

  pub(crate) fn new_server(
    hub: S::Ref<Hub<Server, S>>,
    key: StreamKey,
    inbound: S::Ref<InboundCell<S>>,
    outbound: S::Ref<OutboundCell<S>>,
    tell_at: usize,
  ) -> Self {
    Self::new(TunnelPeer::Server(hub), key, inbound, outbound, tell_at)
  }

  fn new(
    peer: TunnelPeer<S>,
    key: StreamKey,
    inbound: S::Ref<InboundCell<S>>,
    outbound: S::Ref<OutboundCell<S>>,
    tell_at: usize,
  ) -> Self {
    Self {
      peer,
      key,
      inbound,
      outbound,
      tell_at: tell_at.max(1),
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
    if let Some(end) = self.read_end {
      return match end {
        Ok(()) => Poll::Ready(Ok(0)),
        Err(kind) => Poll::Ready(Err(io::Error::from(kind))),
      };
    }
    if buf.is_empty() {
      return Poll::Ready(Ok(0));
    }

    let Poll::Ready((taken, should_tell)) = credit::reader_poll_take(
      &self.inbound,
      self.peer.low(),
      self.tell_at,
      cx,
      &mut self.taken,
      1,
    ) else {
      return Poll::Pending;
    };

    if should_tell {
      self.peer.push_credit(self.key);
    }

    if let Some(end) = taken.into_end() {
      self.read_end = Some(match end {
        Ok(_) => Ok(()),
        Err(_) => Err(io::ErrorKind::ConnectionReset),
      });
    }

    if let Some(chunk) = self.taken.pop_front() {
      self.current = chunk;
      self.offset = 0;
      return Poll::Ready(Ok(self.copy_from_current(buf)));
    }

    match self.read_end {
      Some(Ok(())) => Poll::Ready(Ok(0)),
      Some(Err(kind)) => Poll::Ready(Err(io::Error::from(kind))),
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

  pub(crate) fn reset(mut self, reason: Reason) {
    if self.released {
      return;
    }
    self.released = true;
    self.outbound.discard();
    self.peer.push_reset(self.key, reason);
  }
}

impl<S: Sharing> Drop for TunnelInner<S> {
  fn drop(&mut self) {
    if self.released {
      return;
    }
    self.released = true;
    if self.closed || !self.unflushed {
      self.peer.push_released(self.key, ReleaseKind::Closed);
    } else {
      self.outbound.discard();
      self.peer.push_released(self.key, ReleaseKind::Cut);
    }
  }
}

impl<S: Sharing> fmt::Debug for TunnelInner<S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Tunnel")
      .field("slot", &self.key.index())
      .field("closed", &self.closed)
      .field("read_ended", &self.read_end.is_some())
      .finish()
  }
}

/// One stream as a byte stream: `CONNECT` (RFC 9113 §8.5), or a protocol over RFC 8441.
///
/// `Tunnel` is `Unpin + Send + 'static`, so it implements [`fulmar_net::Duplex`] and can carry
/// `fulmar-reactor`'s WebSocket driver directly.
///
/// **Writes below 16 KiB are buffered until `poll_flush` or `poll_close` (or until 16 KiB is
/// reached).** Unlike a raw TCP socket, calling `write_all` on a short message and then waiting to
/// read the peer's reply without flushing will wait forever, and helpers such as
/// `futures_util::io::copy` flush only at EOF. Flush after every message that expects a reply.
///
/// Dropping a `Tunnel` with nothing written since the last `poll_flush` (or after `poll_close`)
/// ends cleanly like a `TcpStream`: queued outbound octets and `END_STREAM` drain (bounded by the
/// connection's `write` timeout), remaining peer octets are discarded to the connection window,
/// and the engine waits up to 5 s for the peer's `END_STREAM` before resetting with
/// [`Reason::Cancel`]. Dropping a `Tunnel` while unwritten-to-flush octets remain sends
/// `RST_STREAM(CANCEL)` and discards buffered outbound octets so the peer never mistakes a partial
/// message for a complete one (RFC 8441 §5). What was flushed before may be lost with it, if the
/// peer does not have it yet. The last octets written on a tunnel are with the peer only once the
/// connection driver has resolved.
///
/// **WebSocket over HTTP/2 cost:** every message takes one hand-over between tasks between the
/// tunnel caller and the HTTP/2 connection owner. A latency-sensitive client that counts
/// microseconds should keep a WebSocket on a connection of its own.
pub struct Tunnel {
  inner: TunnelInner<Threads>,
}

impl Tunnel {
  pub(crate) const fn from_inner(inner: TunnelInner<Threads>) -> Self {
    Self { inner }
  }

  /// Sends `RST_STREAM` with `reason` and discards any buffered outbound octets.
  pub fn reset(self, reason: Reason) {
    self.inner.reset(reason);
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
