//! Request [`BodySource`] and [`DirectRead`] implementation for the HTTP/1.1 server driver.

use crate::{
  driver::{
    server::core::{BodyState, Clock, Link, Party, PumpGoal, PumpOutcome, Turn},
    sync,
  },
  engine::ServerEvent,
};
use fulmar_proto::{
  BodyLength, BodySource, Bytes, DirectRead, Error, ErrorKind, Fields, RetryClass,
};
#[cfg(not(fulmar_loom))]
use std::cell::Cell;
use std::{
  alloc::Global,
  sync::Arc,
  task::{Context, Poll},
};

/// Overhead of `Arc<[u8]>` reference counts (`strong` + `weak`) beside the slice payload.
const ARC_OVERHEAD: usize = 2 * std::mem::size_of::<usize>();

/// Reusable buffer size for direct request body reads (`16 KiB`).
/// Matches HTTP/1.1 initial body prefixes and 16 KiB TLS records, keeping every
/// `>= 8,200`-byte piece within `2x` of its backing block (`16,400` bytes on 64-bit).
const CHUNK_BUF: usize = 16 * 1024;

/// Minimum piece length that may share a `CHUNK_BUF` `Arc<[u8]>` without keeping
/// a backing block larger than `2x` the piece (`16,400 / 2 = 8,200` bytes on 64-bit).
const MIN_PIECE: usize = (CHUNK_BUF + ARC_OVERHEAD).div_ceil(2);

/// Minimum declared request body length that uses the reusable direct-read chunk
/// buffer. Smaller bodies keep the exact-sized `BodyBytes` path.
const DIRECT_CHUNK_MIN: u64 = 16 * 1024;

/// Number of reusable `16 KiB` body chunk buffers cached per worker thread.
#[cfg(not(fulmar_loom))]
const KEPT_CHUNKS: usize = 4;

#[cfg(not(fulmar_loom))]
thread_local! {
  /// Per-thread cache of uniquely-owned `CHUNK_BUF` (`16 KiB`) buffers for direct
  /// request body reads. Each worker thread keeps at most `KEPT_CHUNKS` (`4`)
  /// buffers, or `64 KiB` per thread.
  static CHUNK_BUFS: Cell<[Option<Arc<[u8]>>; KEPT_CHUNKS]> =
    const { Cell::new([const { None }; KEPT_CHUNKS]) };
}

/// Borrows a uniquely-owned `CHUNK_BUF` buffer from the current thread's cache,
/// or allocates one if the cache is empty.
///
/// Before allocating a new `Arc<[u8]>`, probes with a fallible `Vec`
/// reservation of `CHUNK_BUF + ARC_OVERHEAD` bytes so an allocation refusal
/// returns `None` instead of aborting; another thread can still take the last
/// available memory between the probe and the `Arc` allocation.
fn lend_chunk_buf() -> Option<Arc<[u8]>> {
  #[cfg(not(fulmar_loom))]
  {
    let kept = CHUNK_BUFS.try_with(|bufs| {
      let mut list = bufs.take();
      let found = list.iter_mut().find_map(Option::take);
      bufs.set(list);
      found
    });
    if let Ok(Some(buf)) = kept {
      return Some(buf);
    }
  }
  let mut probe = Vec::<u8>::new();
  if probe.try_reserve_exact(CHUNK_BUF + ARC_OVERHEAD).is_err() {
    return None;
  }
  let _ = std::hint::black_box(&probe);
  drop(probe);
  Some(std::iter::repeat_n(0u8, CHUNK_BUF).collect())
}

/// Returns `buf` to the current thread's cache only when no other owner holds it.
#[cfg(not(fulmar_loom))]
fn give_back_chunk_buf(mut buf: Arc<[u8]>) {
  if buf.len() != CHUNK_BUF || Arc::get_mut(&mut buf).is_none() {
    return;
  }
  let _ = CHUNK_BUFS.try_with(|bufs| {
    let mut list = bufs.take();
    if let Some(place) = list.iter_mut().find(|place| place.is_none()) {
      *place = Some(buf);
    }
    bufs.set(list);
  });
}

#[cfg(fulmar_loom)]
fn give_back_chunk_buf(_buf: Arc<[u8]>) {}

/// Server-side request body source implementing [`BodySource`] and [`DirectRead`].
///
/// Shares the connection [`Link`] as the `Reader` party. On its first poll,
/// before registering any waker in the reader slot, it checks under the lock
/// whether its exchange is still the current one and has not been detached.
pub(super) struct ServerBodySource<T: agnostic_net::TcpStream, C: Clock> {
  link: Arc<Link<T, C>>,
  exchange_no: u64,
  begun: bool,
  large_body: bool,
  chunk_retained: bool,
  to_come: BodyLength,
  chunk_buf: Option<Arc<[u8]>>,
  trailers: Option<Fields>,
  failed: Option<Error>,
  finished: bool,
}

impl<T: agnostic_net::TcpStream, C: Clock> ServerBodySource<T, C> {
  pub(super) fn new(link: Arc<Link<T, C>>, exchange_no: u64, length: BodyLength) -> Self {
    Self {
      link,
      exchange_no,
      begun: false,
      large_body: matches!(length, BodyLength::Exact(n) if n >= DIRECT_CHUNK_MIN),
      chunk_retained: false,
      to_come: length,
      chunk_buf: None,
      trailers: None,
      failed: None,
      finished: false,
    }
  }

  /// Acquires a uniquely-owned buffer for a direct body read, reusing the
  /// previous chunk's buffer once the caller drops it. If the remaining body is
  /// too small to satisfy the `<= 2x` backing-size bound or the caller retained
  /// an earlier chunk across polls, returns `None` so exact-sized `BodyBytes`
  /// handles the read.
  fn take_reusable_buf(&mut self) -> Option<Arc<[u8]>> {
    if !self.large_body || self.chunk_retained {
      return None;
    }
    let min_piece = u64::try_from(MIN_PIECE).unwrap_or(u64::MAX);
    let enough = matches!(self.to_come, BodyLength::Exact(rem) if rem >= min_piece);

    if let Some(mut buf) = self.chunk_buf.take() {
      if Arc::get_mut(&mut buf).is_some() {
        if enough {
          return Some(buf);
        }
        give_back_chunk_buf(buf);
        return None;
      }
      drop(buf);
      self.chunk_retained = true;
      return None;
    }
    if !enough {
      return None;
    }
    lend_chunk_buf()
  }

  fn release_chunk_buf(&mut self) {
    if let Some(mut buf) = self.chunk_buf.take() {
      if Arc::get_mut(&mut buf).is_none() {
        self.chunk_retained = true;
        return;
      }
      give_back_chunk_buf(buf);
    }
  }

  /// Checks under the lock before the first read whether this exchange is still
  /// current and marks `body_begun = true`, without touching the reader waker
  /// slot if the body has already been detached or superseded.
  ///
  /// The engine is told under the same lock. If a response were completed in between, the engine
  /// would drain a body for which a reader waits.
  fn ensure_begun(&mut self) -> Result<(), Error> {
    if self.begun {
      return Ok(());
    }

    #[cfg(fulmar_loom)]
    if self.link.faults.blind_first_read {
      self.begun = true;
      return Ok(());
    }

    let check = {
      let mut core = sync::lock(&self.link.core);
      if core.exchange_no != self.exchange_no
        || matches!(core.body_state, BodyState::Detached | BodyState::None)
        || core.turn == Turn::Gone
      {
        Err(Error::new(ErrorKind::Closed, RetryClass::Unknown))
      } else if core.body_state == BodyState::Failed && (core.lent == 0 || core.io.is_none()) {
        Err(
          core
            .body_error
            .clone()
            .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
        )
      } else if core.closed && (core.lent == 0 || core.io.is_none()) {
        Err(
          core
            .body_error
            .clone()
            .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
        )
      } else {
        core.body_begun = true;
        let now = core.now_monotonic();
        core.engine.want_body(now);
        Ok(())
      }
    };

    match check {
      Ok(()) => {
        self.begun = true;
        Ok(())
      }
      Err(err) => {
        self.failed = Some(err.clone());
        Err(err)
      }
    }
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> Drop for ServerBodySource<T, C> {
  fn drop(&mut self) {
    self.release_chunk_buf();
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> BodySource for ServerBodySource<T, C> {
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if let Some(err) = &self.failed {
      return Poll::Ready(Some(Err(err.clone())));
    }
    if self.finished {
      return Poll::Ready(None);
    }
    if let Err(err) = self.ensure_begun() {
      return Poll::Ready(Some(Err(err)));
    }

    let exchange_no = self.exchange_no;
    #[cfg(fulmar_loom)]
    let faults = self.link.faults;

    if let Some(mut buf) = self.take_reusable_buf() {
      let to_come = &mut self.to_come;
      let outcome = {
        let Some(into) = Arc::get_mut(&mut buf) else {
          give_back_chunk_buf(buf);
          let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
          self.failed = Some(err.clone());
          return Poll::Ready(Some(Err(err)));
        };
        self.link.poll_party(Party::Reader, cx, |core, waker| {
          let (out, drop_io, wake_self) = core.pump(
            Party::Reader,
            waker,
            PumpGoal::BodyDirect {
              exchange_no,
              into,
              to_come,
            },
            #[cfg(fulmar_loom)]
            faults,
          );
          let ready = match out {
            PumpOutcome::Pending => None,
            PumpOutcome::BodyEnd => {
              let trailers = if core.exchange_no == exchange_no {
                core.body_trailers.take().map(|boxed| *boxed)
              } else {
                None
              };
              Some((PumpOutcome::BodyEnd, trailers))
            }
            other => Some((other, None)),
          };
          (ready, drop_io, wake_self)
        })
      };

      return match outcome {
        Poll::Pending => {
          give_back_chunk_buf(buf);
          Poll::Pending
        }
        Poll::Ready((PumpOutcome::BodyDirect(n), _)) => {
          if n >= MIN_PIECE {
            let bytes = match Bytes::try_from_arc(Arc::clone(&buf)) {
              Ok(mut bytes) => {
                bytes.truncate(n);
                bytes
              }
              Err(_) => {
                match Bytes::try_copy_from_slice_in(buf.get(..n).unwrap_or_default(), Global) {
                  Ok(bytes) => bytes,
                  Err(_) => {
                    give_back_chunk_buf(buf);
                    let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
                    self.failed = Some(err.clone());
                    return Poll::Ready(Some(Err(err)));
                  }
                }
              }
            };
            self.chunk_buf = Some(buf);
            Poll::Ready(Some(Ok(bytes)))
          } else {
            // Piece is smaller than half the backing block: copy into an exact-sized
            // handle so a caller retaining a small piece never pins > 2x its size.
            let copied = Bytes::try_copy_from_slice_in(buf.get(..n).unwrap_or_default(), Global);
            self.chunk_buf = Some(buf);
            match copied {
              Ok(bytes) => Poll::Ready(Some(Ok(bytes))),
              Err(_) => {
                self.release_chunk_buf();
                let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
                self.failed = Some(err.clone());
                Poll::Ready(Some(Err(err)))
              }
            }
          }
        }
        Poll::Ready((PumpOutcome::BodyEnd, trailers)) => {
          give_back_chunk_buf(buf);
          self.finished = true;
          self.to_come = BodyLength::Exact(0);
          if trailers.is_some() {
            self.trailers = trailers;
          }
          Poll::Ready(None)
        }
        Poll::Ready((PumpOutcome::BodyErr(err), _)) => {
          give_back_chunk_buf(buf);
          self.failed = Some(err.clone());
          Poll::Ready(Some(Err(err)))
        }
        Poll::Ready(_) => {
          give_back_chunk_buf(buf);
          let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
          self.failed = Some(err.clone());
          Poll::Ready(Some(Err(err)))
        }
      };
    }

    let to_come = &mut self.to_come;

    let outcome = self.link.poll_party(Party::Reader, cx, |core, waker| {
      let (out, drop_io, wake_self) = core.pump(
        Party::Reader,
        waker,
        PumpGoal::BodyBytes {
          exchange_no,
          to_come,
        },
        #[cfg(fulmar_loom)]
        faults,
      );
      let ready = match out {
        PumpOutcome::Pending => None,
        PumpOutcome::BodyEnd => {
          let trailers = if core.exchange_no == exchange_no {
            core.body_trailers.take().map(|boxed| *boxed)
          } else {
            None
          };
          Some((PumpOutcome::BodyEnd, trailers))
        }
        other => Some((other, None)),
      };
      (ready, drop_io, wake_self)
    });

    match outcome {
      Poll::Pending => Poll::Pending,
      Poll::Ready((PumpOutcome::BodyBytes(bytes), _)) => Poll::Ready(Some(Ok(bytes))),
      Poll::Ready((PumpOutcome::BodyEnd, trailers)) => {
        self.finished = true;
        self.to_come = BodyLength::Exact(0);
        if trailers.is_some() {
          self.trailers = trailers;
        }
        Poll::Ready(None)
      }
      Poll::Ready((PumpOutcome::BodyErr(err), _)) => {
        self.failed = Some(err.clone());
        Poll::Ready(Some(Err(err)))
      }
      Poll::Ready(_) => {
        let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
        self.failed = Some(err.clone());
        Poll::Ready(Some(Err(err)))
      }
    }
  }

  fn direct(&mut self) -> Option<&mut dyn DirectRead> {
    Some(self)
  }

  fn length(&self) -> BodyLength {
    self.to_come
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }

  fn complete(self: Box<Self>) {
    // The reader already took its waker out and settled turn on `BodyEnd`.
  }

  fn abandon(self: Box<Self>) {
    let exchange_no = self.exchange_no;
    let began = self.begun;
    let to_come = self.to_come;

    self.link.drop_party(Party::Reader, |core| {
      // Only touch `Core` and `fan.reader` if our exchange is still active.
      // A body that was already detached must not clear the next exchange's slot.
      if core.exchange_no != exchange_no
        || matches!(core.body_state, BodyState::Detached | BodyState::None)
      {
        return (false, false, None);
      }
      // Consume any lent bytes first so the receive window stays aligned with
      // `h1-proto` before draining or reading the next pipelined request.
      let had_lent = core.lent > 0;
      core.consume_lent();
      if core.body_state == BodyState::Comes {
        let now = core.now_monotonic();
        let mut ended = false;
        if had_lent || to_come == BodyLength::Exact(0) {
          // If the final body bytes were already parsed into `h1-proto` (e.g.
          // held in `lent` or read directly), harvest `End` without touching
          // any following pipelined request bytes in the window.
          core.engine.want_body(now);
          match core.engine.handle(now, &[]) {
            Ok(step) if matches!(step.into_event(), Some(ServerEvent::End)) => {
              core.body_state = BodyState::Ended;
              ended = true;
            }
            Ok(_) => {}
            Err(fault) => {
              let err = Error::from(fault);
              core.record_conn_error(err.clone());
              core.fail_active_body(err);
              core.rare = core.rare.wrapping_add(1);
              ended = true;
            }
          }
        }
        if !ended {
          core.body_state = BodyState::Abandoned;
          core.engine.abandon_body(now);
        }
      }
      (true, began, None)
    });
  }
}

impl<T: agnostic_net::TcpStream, C: Clock> DirectRead for ServerBodySource<T, C> {
  fn poll_read(&mut self, cx: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    if into.is_empty() {
      return Poll::Ready(Ok(0));
    }
    self.release_chunk_buf();
    if let Some(err) = &self.failed {
      return Poll::Ready(Err(err.clone()));
    }
    if self.finished {
      return Poll::Ready(Ok(0));
    }
    if let Err(err) = self.ensure_begun() {
      return Poll::Ready(Err(err));
    }

    let exchange_no = self.exchange_no;
    let to_come = &mut self.to_come;
    #[cfg(fulmar_loom)]
    let faults = self.link.faults;

    let outcome = self.link.poll_party(Party::Reader, cx, |core, waker| {
      let (out, drop_io, wake_self) = core.pump(
        Party::Reader,
        waker,
        PumpGoal::BodyDirect {
          exchange_no,
          into,
          to_come,
        },
        #[cfg(fulmar_loom)]
        faults,
      );
      let ready = match out {
        PumpOutcome::Pending => None,
        PumpOutcome::BodyEnd => {
          let trailers = if core.exchange_no == exchange_no {
            core.body_trailers.take().map(|boxed| *boxed)
          } else {
            None
          };
          Some((PumpOutcome::BodyEnd, trailers))
        }
        other => Some((other, None)),
      };
      (ready, drop_io, wake_self)
    });

    match outcome {
      Poll::Pending => Poll::Pending,
      Poll::Ready((PumpOutcome::BodyDirect(n), _)) => Poll::Ready(Ok(n)),
      Poll::Ready((PumpOutcome::BodyEnd, trailers)) => {
        self.finished = true;
        self.to_come = BodyLength::Exact(0);
        if trailers.is_some() {
          self.trailers = trailers;
        }
        Poll::Ready(Ok(0))
      }
      Poll::Ready((PumpOutcome::BodyErr(err), _)) => {
        self.failed = Some(err.clone());
        Poll::Ready(Err(err))
      }
      Poll::Ready(_) => {
        let err = Error::new(ErrorKind::Internal, RetryClass::Unknown);
        self.failed = Some(err.clone());
        Poll::Ready(Err(err))
      }
    }
  }
}

#[cfg(all(test, feature = "tokio", not(fulmar_loom)))]
mod tests {
  use super::{ARC_OVERHEAD, CHUNK_BUF, MIN_PIECE};
  use crate::driver::server::{ServerConnection, ServerOptions};
  use fulmar_net::NetStream;
  use fulmar_proto::{Bytes, ConnectInfo, Response, StatusCode};
  use futures_util::{AsyncRead, AsyncWrite};
  use std::{
    alloc::Global,
    io,
    pin::Pin,
    task::{Context, Poll, Waker},
  };

  type TokioNet = agnostic_net::tokio::Net;

  struct PacedStream {
    input: Vec<u8>,
    pos: usize,
    step: usize,
    pause_after: Option<usize>,
    reads: usize,
  }

  impl PacedStream {
    fn new(input: Vec<u8>, step: usize) -> Self {
      Self {
        input,
        pos: 0,
        step,
        pause_after: None,
        reads: 0,
      }
    }

    fn with_pause_after(mut self, reads: usize) -> Self {
      self.pause_after = Some(reads);
      self
    }
  }

  impl AsyncRead for PacedStream {
    fn poll_read(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let this = self.get_mut();
      if let Some(limit) = this.pause_after
        && this.reads >= limit
      {
        this.pause_after = None;
        return Poll::Pending;
      }
      let rem = this.input.get(this.pos..).unwrap_or_default();
      if rem.is_empty() {
        return Poll::Ready(Ok(0));
      }
      let n = rem.len().min(this.step).min(buf.len());
      if let (Some(src), Some(dst)) = (rem.get(..n), buf.get_mut(..n)) {
        dst.copy_from_slice(src);
      }
      this.pos = this.pos.saturating_add(n);
      this.reads = this.reads.saturating_add(1);
      Poll::Ready(Ok(n))
    }
  }

  impl AsyncWrite for PacedStream {
    fn poll_write(
      self: Pin<&mut Self>,
      _cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      Poll::Ready(Ok(()))
    }
  }

  fn post_wire(body: &[u8]) -> Vec<u8> {
    let mut out = format!(
      "POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
      body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
  }

  fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
      .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 8)) as u8))
      .collect()
  }

  fn assert_exact_owned_chunk(chunk: Bytes, label: &str) -> Vec<u8> {
    let len = chunk.len();
    let vec = chunk
      .try_into_vec()
      .unwrap_or_else(|_| panic!("{label}: {len}-byte piece pinned an Arc slab"));
    let baseline = Bytes::try_copy_from_slice_in(&vec, Global)
      .unwrap()
      .try_into_vec()
      .unwrap()
      .capacity();
    assert_eq!(
      vec.capacity(),
      baseline,
      "{label}: {len}-byte piece held capacity {} instead of exact-copy baseline {baseline}",
      vec.capacity()
    );
    vec
  }

  #[tokio::test(flavor = "current_thread")]
  async fn large_counted_body_reuses_direct_chunk_buffer() {
    let body1 = pattern(200 * 1024 + 500, 1);
    let body2 = pattern(150 * 1024, 7);
    let mut wire = post_wire(&body1);
    wire.extend_from_slice(&post_wire(&body2));

    let stream = NetStream::boxed(PacedStream::new(wire, 12 * 1024), ConnectInfo::new(None));
    let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());

    for expected in [&body1, &body2] {
      let (req, resp) = conn.next_request().await.unwrap().unwrap().into_parts();
      let mut body = req.into_body();
      let mut got = Vec::with_capacity(expected.len());
      let mut ptrs = Vec::new();
      let mut saw_small_tail = false;
      while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        assert!(chunk.len() <= CHUNK_BUF);
        got.extend_from_slice(&chunk);
        if chunk.len() >= MIN_PIECE {
          assert!(CHUNK_BUF + ARC_OVERHEAD <= chunk.len() * 2);
          ptrs.push(chunk.as_ptr() as usize);
        } else {
          saw_small_tail = true;
          let _ = assert_exact_owned_chunk(chunk, "small tail");
        }
      }
      assert_eq!(got, *expected);
      assert!(
        ptrs.len() >= 10,
        "expected multiple chunks, got {}",
        ptrs.len()
      );
      assert!(
        ptrs.windows(2).all(|pair| pair[0] == pair[1]),
        "streaming chunks should reuse the same backing buffer: {ptrs:?}"
      );
      if expected.len() == body2.len() {
        assert!(saw_small_tail, "expected exact-sized small tail on body2");
      }
      resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    }
  }

  #[tokio::test(flavor = "current_thread")]
  async fn small_piece_from_large_body_never_pins_oversized_block() {
    for step in [100usize, 4 * 1024, 8 * 1024] {
      let expected = pattern(64 * 1024, (step & 0xff) as u8);
      let wire = post_wire(&expected);

      let stream = NetStream::boxed(PacedStream::new(wire, step), ConnectInfo::new(None));
      let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());
      let (req, resp) = conn.next_request().await.unwrap().unwrap().into_parts();
      let mut body = req.into_body();

      let mut got = Vec::with_capacity(expected.len());
      let mut kept_small = Vec::new();
      while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        got.extend_from_slice(&chunk);
        if chunk.len() < MIN_PIECE {
          // Small piece must match exact-copy storage, never a 16 KiB Arc slab.
          let vec = assert_exact_owned_chunk(chunk, &format!("step={step}"));
          kept_small.push(vec);
        }
      }
      assert_eq!(got, expected);
      assert!(!kept_small.is_empty());
      resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    }
  }

  #[tokio::test(flavor = "current_thread")]
  async fn retained_large_chunks_stay_intact_and_fall_back() {
    let expected = pattern(200 * 1024, 19);
    let wire = post_wire(&expected);

    let stream = NetStream::boxed(PacedStream::new(wire, 16 * 1024), ConnectInfo::new(None));
    let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());
    let (req, resp) = conn.next_request().await.unwrap().unwrap().into_parts();
    let mut body = req.into_body();

    let mut kept: Vec<Bytes> = Vec::new();
    while let Some(chunk) = body.data().await {
      kept.push(chunk.unwrap());
    }
    assert!(kept.len() >= 4);

    let joined: Vec<u8> = kept.iter().flat_map(|c| c.iter().copied()).collect();
    assert_eq!(joined, expected);

    // Every retained chunk must point to distinct storage so no later read overwrote an earlier one.
    for i in 0..kept.len() {
      for j in (i + 1)..kept.len() {
        assert_ne!(
          kept[i].as_ptr(),
          kept[j].as_ptr(),
          "retained chunks {i} and {j} aliased"
        );
      }
    }

    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
  }

  #[tokio::test(flavor = "current_thread")]
  async fn pending_and_abandon_release_chunk_buffer_safely() {
    let expected = pattern(96 * 1024, 43);
    let wire = post_wire(&expected);
    // Read 1 brings head + body prefix, read 2 pauses with Pending so the buffer
    // returns to the thread cache, and read 3 delivers the next direct chunk.
    let stream = NetStream::boxed(
      PacedStream::new(wire, 16 * 1024).with_pause_after(1),
      ConnectInfo::new(None),
    );
    let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());
    let (req, resp) = conn.next_request().await.unwrap().unwrap().into_parts();
    let mut body = req.into_body();

    let first = body.data().await.unwrap().unwrap();
    let first_ptr = first.as_ptr() as usize;
    assert_eq!(first.as_ref(), &expected[..first.len()]);
    let first_len = first.len();
    drop(first);

    // Next poll hits Pending on the direct path and gives the buffer back to the cache.
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(body.poll_data(&mut cx).is_pending());

    // Subsequent read reuses the cached buffer, and retaining it across drop(body) stays intact.
    let second = body.data().await.unwrap().unwrap();
    assert_eq!(second.as_ptr() as usize, first_ptr);
    let second_copy = second.to_vec();
    assert_eq!(
      second.as_ref(),
      &expected[first_len..first_len + second.len()]
    );

    drop(body);
    assert_eq!(second.as_ref(), second_copy.as_slice());

    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
  }

  #[tokio::test(flavor = "current_thread")]
  async fn mixed_data_and_direct_read_on_large_body() {
    let expected = pattern(100 * 1024, 91);
    let wire = post_wire(&expected);

    let stream = NetStream::boxed(PacedStream::new(wire, 16 * 1024), ConnectInfo::new(None));
    let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());
    let (req, resp) = conn.next_request().await.unwrap().unwrap().into_parts();
    let mut body = req.into_body();

    let mut got = Vec::with_capacity(expected.len());
    let first = body.data().await.unwrap().unwrap();
    got.extend_from_slice(&first);
    drop(first);

    let mut scratch = [0u8; 12 * 1024];
    let n = body.read(&mut scratch).await.unwrap();
    assert!(n > 0);
    got.extend_from_slice(&scratch[..n]);

    while let Some(chunk) = body.data().await {
      got.extend_from_slice(&chunk.unwrap());
    }

    assert_eq!(got, expected);
    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
  }

  #[tokio::test(flavor = "current_thread")]
  async fn retained_chunk_then_direct_read_falls_back_to_exact_chunks() {
    for pause_direct in [false, true] {
      let expected = pattern(100 * 1024, if pause_direct { 109 } else { 103 });
      let wire = post_wire(&expected);

      let stream = if pause_direct {
        PacedStream::new(wire, 16 * 1024).with_pause_after(1)
      } else {
        PacedStream::new(wire, 16 * 1024)
      };
      let stream = NetStream::boxed(stream, ConnectInfo::new(None));
      let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());
      let (req, resp) = conn.next_request().await.unwrap().unwrap().into_parts();
      let mut body = req.into_body();

      let mut got = Vec::with_capacity(expected.len());

      let kept = body.data().await.unwrap().unwrap();
      assert!(
        kept.len() >= MIN_PIECE,
        "pause_direct={pause_direct}: first chunk {} < MIN_PIECE {MIN_PIECE}",
        kept.len()
      );
      let kept_copy = kept.to_vec();
      got.extend_from_slice(&kept);

      let mut scratch = [0u8; 16 * 1024];
      if pause_direct {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(body.poll_read(&mut cx, &mut scratch).is_pending());
      } else {
        let n = body.read(&mut scratch).await.unwrap();
        assert!(n > 0);
        got.extend_from_slice(&scratch[..n]);
      }

      let next = body.data().await.unwrap().unwrap();
      assert!(
        next.len() >= MIN_PIECE,
        "pause_direct={pause_direct}: next chunk {} < MIN_PIECE {MIN_PIECE}",
        next.len()
      );
      let next_vec = assert_exact_owned_chunk(
        next,
        &format!("after direct read (pause_direct={pause_direct})"),
      );
      got.extend_from_slice(&next_vec);

      while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let vec = assert_exact_owned_chunk(
          chunk,
          &format!("trailing chunk (pause_direct={pause_direct})"),
        );
        got.extend_from_slice(&vec);
      }

      assert_eq!(kept.as_ref(), kept_copy.as_slice());
      assert_eq!(got, expected);
      resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    }
  }
}
