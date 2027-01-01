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

/// Steady-state buffer size for reusable direct-read request body chunks (`16 KiB`).
/// Matches HTTP/1.1 initial body prefixes and 16 KiB TLS records, keeping every
/// `>= 8,200`-byte piece within `2x` of its backing block (`16,400` bytes on 64-bit).
const SMALL_CHUNK_BUF: usize = 16 * 1024;

/// Promoted buffer size matching `BODY_READ_ROOM` (`64 KiB`), used after consecutive
/// full `SMALL_CHUNK_BUF` reads without `Pending` on plain streams.
#[cfg(trial16b_both)]
const LARGE_CHUNK_BUF: usize = 64 * 1024;

/// Minimum piece length that may share a `SMALL_CHUNK_BUF` `Arc<[u8]>` without keeping
/// a backing block larger than `2x` the piece (`16,400 / 2 = 8,200` bytes on 64-bit).
const SMALL_MIN_PIECE: usize = (SMALL_CHUNK_BUF + ARC_OVERHEAD).div_ceil(2);

/// Minimum piece length that may share a `LARGE_CHUNK_BUF` `Arc<[u8]>` without keeping
/// a backing block larger than `2x` the piece (`65,552 / 2 = 32,776` bytes on 64-bit).
#[cfg(trial16b_both)]
const LARGE_MIN_PIECE: usize = (LARGE_CHUNK_BUF + ARC_OVERHEAD).div_ceil(2);

/// Consecutive full `SMALL_CHUNK_BUF` reads without `Pending` required before promoting
/// to `LARGE_CHUNK_BUF`.
#[cfg(trial16b_both)]
const PROMOTE_STREAK: u8 = 3;

/// Minimum declared request body length that uses the reusable direct-read chunk
/// buffer. Smaller bodies keep the exact-sized `BodyBytes` path.
const DIRECT_CHUNK_MIN: u64 = 16 * 1024;

/// Number of reusable body chunk buffers cached per worker thread (`64 KiB` per thread).
#[cfg(not(fulmar_loom))]
const KEPT_CHUNKS: usize = 4;

#[cfg(not(fulmar_loom))]
thread_local! {
  /// Reusable uniquely-owned `SMALL_CHUNK_BUF` (`16 KiB`) buffers (`64 KiB` per thread).
  static SMALL_CHUNK_BUFS: Cell<[Option<Arc<[u8]>>; KEPT_CHUNKS]> =
    const { Cell::new([const { None }; KEPT_CHUNKS]) };
  /// Reusable uniquely-owned `LARGE_CHUNK_BUF` (`64 KiB`) buffers for sustained large reads.
  #[cfg(trial16b_both)]
  static LARGE_CHUNK_BUFS: Cell<[Option<Arc<[u8]>>; KEPT_CHUNKS]> =
    const { Cell::new([const { None }; KEPT_CHUNKS]) };
}

/// Borrows a uniquely-owned buffer from the current thread's cache, or allocates one.
#[cfg(trial16b_both)]
fn lend_chunk_buf(large: bool) -> Arc<[u8]> {
  let size = if large {
    LARGE_CHUNK_BUF
  } else {
    SMALL_CHUNK_BUF
  };
  #[cfg(not(fulmar_loom))]
  {
    let pool = if large {
      &LARGE_CHUNK_BUFS
    } else {
      &SMALL_CHUNK_BUFS
    };
    let kept = pool.try_with(|bufs| {
      let mut list = bufs.take();
      let found = list.iter_mut().find_map(Option::take);
      bufs.set(list);
      found
    });
    if let Ok(Some(buf)) = kept {
      return buf;
    }
  }
  std::iter::repeat_n(0u8, size).collect()
}

/// Borrows a uniquely-owned 16 KiB buffer from the current thread's cache, or allocates one.
#[cfg(not(trial16b_both))]
fn lend_chunk_buf() -> Arc<[u8]> {
  #[cfg(not(fulmar_loom))]
  {
    let kept = SMALL_CHUNK_BUFS.try_with(|bufs| {
      let mut list = bufs.take();
      let found = list.iter_mut().find_map(Option::take);
      bufs.set(list);
      found
    });
    if let Ok(Some(buf)) = kept {
      return buf;
    }
  }
  std::iter::repeat_n(0u8, SMALL_CHUNK_BUF).collect()
}

/// Returns `buf` to the current thread's cache only when no other owner holds it.
#[cfg(not(fulmar_loom))]
fn give_back_chunk_buf(mut buf: Arc<[u8]>) {
  if Arc::get_mut(&mut buf).is_none() {
    return;
  }
  #[cfg(trial16b_both)]
  let pool = match buf.len() {
    SMALL_CHUNK_BUF => &SMALL_CHUNK_BUFS,
    LARGE_CHUNK_BUF => &LARGE_CHUNK_BUFS,
    _ => return,
  };
  #[cfg(not(trial16b_both))]
  let pool = {
    if buf.len() != SMALL_CHUNK_BUF {
      return;
    }
    &SMALL_CHUNK_BUFS
  };
  let _ = pool.try_with(|bufs| {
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
  #[cfg(trial16b_both)]
  allow_large: bool,
  #[cfg(trial16b_both)]
  want_large: bool,
  #[cfg(trial16b_both)]
  full_streak: u8,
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
      #[cfg(trial16b_both)]
      allow_large: true,
      #[cfg(trial16b_both)]
      want_large: false,
      #[cfg(trial16b_both)]
      full_streak: 0,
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
    let small_min = u64::try_from(SMALL_MIN_PIECE).unwrap_or(u64::MAX);
    let enough_for_small = matches!(self.to_come, BodyLength::Exact(rem) if rem >= small_min);
    #[cfg(trial16b_both)]
    let use_large = {
      let large_min = u64::try_from(LARGE_MIN_PIECE).unwrap_or(u64::MAX);
      self.allow_large
        && self.want_large
        && matches!(self.to_come, BodyLength::Exact(rem) if rem >= large_min)
    };
    #[cfg(trial16b_both)]
    let want_len = if use_large {
      LARGE_CHUNK_BUF
    } else {
      SMALL_CHUNK_BUF
    };

    if let Some(mut buf) = self.chunk_buf.take() {
      if Arc::get_mut(&mut buf).is_some() {
        if !enough_for_small {
          give_back_chunk_buf(buf);
          return None;
        }
        #[cfg(trial16b_both)]
        if buf.len() == want_len {
          return Some(buf);
        }
        #[cfg(trial16b_both)]
        give_back_chunk_buf(buf);
        #[cfg(not(trial16b_both))]
        return Some(buf);
      } else {
        drop(buf);
        self.chunk_retained = true;
        return None;
      }
    }
    if !enough_for_small {
      return None;
    }
    #[cfg(trial16b_both)]
    {
      Some(lend_chunk_buf(use_large))
    }
    #[cfg(not(trial16b_both))]
    {
      Some(lend_chunk_buf())
    }
  }

  fn release_chunk_buf(&mut self) {
    if let Some(buf) = self.chunk_buf.take() {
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
        #[cfg(trial16b_both)]
        let is_tls = core
          .io
          .as_ref()
          .is_some_and(|io| io.record_plaintext().is_some());
        #[cfg(trial16b_both)]
        {
          Ok(is_tls)
        }
        #[cfg(not(trial16b_both))]
        {
          Ok(())
        }
      }
    };

    match check {
      #[cfg(trial16b_both)]
      Ok(is_tls) => {
        self.begun = true;
        if is_tls {
          self.allow_large = false;
        }
        Ok(())
      }
      #[cfg(not(trial16b_both))]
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
          #[cfg(trial16b_both)]
          {
            self.full_streak = 0;
            self.want_large = false;
          }
          give_back_chunk_buf(buf);
          Poll::Pending
        }
        Poll::Ready((PumpOutcome::BodyDirect(n), _)) => {
          #[cfg(trial16b_both)]
          let buf_len = buf.len();
          #[cfg(trial16b_both)]
          let min_piece = if buf_len == LARGE_CHUNK_BUF {
            LARGE_MIN_PIECE
          } else {
            SMALL_MIN_PIECE
          };
          #[cfg(not(trial16b_both))]
          let min_piece = SMALL_MIN_PIECE;
          if n >= min_piece {
            #[cfg(trial16b_both)]
            if buf_len == SMALL_CHUNK_BUF {
              if n == SMALL_CHUNK_BUF && self.allow_large {
                self.full_streak = self.full_streak.saturating_add(1);
                if self.full_streak >= PROMOTE_STREAK {
                  self.want_large = true;
                }
              } else {
                self.full_streak = 0;
              }
            }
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
            #[cfg(trial16b_both)]
            {
              self.full_streak = 0;
              if buf_len == LARGE_CHUNK_BUF {
                self.want_large = false;
                self.allow_large = false;
                give_back_chunk_buf(buf);
              } else {
                self.chunk_buf = Some(buf);
              }
            }
            #[cfg(not(trial16b_both))]
            {
              self.chunk_buf = Some(buf);
            }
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
  use super::{ARC_OVERHEAD, SMALL_CHUNK_BUF, SMALL_MIN_PIECE};
  #[cfg(trial16b_both)]
  use super::{LARGE_CHUNK_BUF, LARGE_MIN_PIECE};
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
    steps: Vec<usize>,
    pause_after: Option<usize>,
    reads: usize,
  }

  impl PacedStream {
    fn new(input: Vec<u8>, step: usize) -> Self {
      Self {
        input,
        pos: 0,
        step,
        steps: Vec::new(),
        pause_after: None,
        reads: 0,
      }
    }

    fn with_steps(input: Vec<u8>, steps: Vec<usize>, tail_step: usize) -> Self {
      Self {
        input,
        pos: 0,
        step: tail_step,
        steps,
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
      let limit = this.steps.get(this.reads).copied().unwrap_or(this.step);
      let n = rem.len().min(limit).min(buf.len());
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
    let body1 = pattern(200 * 1024, 1);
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
      while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        assert!(chunk.len() <= SMALL_CHUNK_BUF);
        if chunk.len() >= SMALL_MIN_PIECE {
          assert!(SMALL_CHUNK_BUF + ARC_OVERHEAD <= chunk.len() * 2);
          ptrs.push(chunk.as_ptr() as usize);
        }
        got.extend_from_slice(&chunk);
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
      resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    }
  }

  #[cfg(trial16b_both)]
  #[tokio::test(flavor = "current_thread")]
  async fn sustained_large_reads_promote_to_64k_and_obey_two_x_bound() {
    let expected = pattern(400 * 1024, 13);
    let wire = post_wire(&expected);

    let stream = NetStream::boxed(PacedStream::new(wire, 64 * 1024), ConnectInfo::new(None));
    let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());
    let (req, resp) = conn.next_request().await.unwrap().unwrap().into_parts();
    let mut body = req.into_body();

    let mut got = Vec::with_capacity(expected.len());
    let mut large_ptrs = Vec::new();
    let mut saw_small_tail = false;
    while let Some(chunk) = body.data().await {
      let chunk = chunk.unwrap();
      got.extend_from_slice(&chunk);
      if chunk.len() > SMALL_CHUNK_BUF {
        assert!(chunk.len() >= LARGE_MIN_PIECE);
        assert!(LARGE_CHUNK_BUF + ARC_OVERHEAD <= chunk.len() * 2);
        large_ptrs.push(chunk.as_ptr() as usize);
      } else if chunk.len() < SMALL_MIN_PIECE {
        saw_small_tail = true;
        let _ = assert_exact_owned_chunk(chunk, "small tail");
      } else {
        assert!(SMALL_CHUNK_BUF + ARC_OVERHEAD <= chunk.len() * 2);
      }
    }
    assert_eq!(got, expected);
    assert!(saw_small_tail, "expected exact-sized small tail");
    assert!(
      large_ptrs.len() >= 3,
      "expected promotion to 64 KiB buffer, got {} large chunks",
      large_ptrs.len()
    );
    assert!(
      large_ptrs.windows(2).all(|pair| pair[0] == pair[1]),
      "promoted 64 KiB chunks should reuse the same buffer: {large_ptrs:?}"
    );
    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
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
        if chunk.len() < SMALL_MIN_PIECE {
          // Small piece must match exact-copy storage, never a 16/64 KiB Arc slab.
          let vec = assert_exact_owned_chunk(chunk, &format!("step={step}"));
          kept_small.push(vec);
        }
      }
      assert_eq!(got, expected);
      assert!(!kept_small.is_empty());
      resp.respond(Response::new(StatusCode::OK)).await.unwrap();
    }
  }

  #[cfg(trial16b_both)]
  #[tokio::test(flavor = "current_thread")]
  async fn large_mode_copies_and_demotes_when_piece_shrinks() {
    let expected = pattern(300 * 1024, 29);
    let wire = post_wire(&expected);
    // Read 1 brings head + prefix; reads 2..=4 fill 16 KiB to promote to 64 KiB;
    // read 5 fills 64 KiB; read 6 drops to 12 KiB (< LARGE_MIN_PIECE), read 7 drops
    // to 100 B (< SMALL_MIN_PIECE), and remaining reads arrive in 12 KiB pieces.
    let steps = vec![
      16 * 1024,
      16 * 1024,
      16 * 1024,
      16 * 1024,
      64 * 1024,
      12 * 1024,
      100,
    ];
    let stream = NetStream::boxed(
      PacedStream::with_steps(wire, steps, 12 * 1024),
      ConnectInfo::new(None),
    );
    let mut conn = ServerConnection::<TokioNet>::new(stream, &ServerOptions::new());
    let (req, resp) = conn.next_request().await.unwrap().unwrap().into_parts();
    let mut body = req.into_body();

    let mut got = Vec::with_capacity(expected.len());
    let mut saw_large = false;
    let mut saw_demoted_12k = false;
    let mut saw_100b = false;
    let mut post_demote_small_ptrs = Vec::new();
    while let Some(chunk) = body.data().await {
      let chunk = chunk.unwrap();
      let len = chunk.len();
      got.extend_from_slice(&chunk);
      if len > SMALL_CHUNK_BUF {
        assert!(!saw_demoted_12k, "must not re-promote after demotion");
        assert!(len >= LARGE_MIN_PIECE);
        saw_large = true;
      } else if saw_large && !saw_demoted_12k {
        assert_eq!(len, 12 * 1024);
        // Read occurred into a 64 KiB buffer, so it must have been copied to an exact Vec.
        let _ = assert_exact_owned_chunk(chunk, "demoted 12 KiB");
        saw_demoted_12k = true;
      } else if len < SMALL_MIN_PIECE {
        let _ = assert_exact_owned_chunk(chunk, "post-demote small piece");
        if len == 100 {
          saw_100b = true;
        }
      } else if saw_demoted_12k && len >= SMALL_MIN_PIECE {
        assert!(SMALL_CHUNK_BUF + ARC_OVERHEAD <= len * 2);
        post_demote_small_ptrs.push(chunk.as_ptr() as usize);
      }
    }
    assert_eq!(got, expected);
    assert!(saw_large && saw_demoted_12k && saw_100b);
    assert!(post_demote_small_ptrs.len() >= 4);
    assert!(
      post_demote_small_ptrs.windows(2).all(|p| p[0] == p[1]),
      "post-demotion 12 KiB chunks should reuse 16 KiB buffer: {post_demote_small_ptrs:?}"
    );
    resp.respond(Response::new(StatusCode::OK)).await.unwrap();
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
}
