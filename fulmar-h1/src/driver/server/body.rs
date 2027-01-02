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
fn lend_chunk_buf() -> Arc<[u8]> {
  #[cfg(not(fulmar_loom))]
  {
    let kept = CHUNK_BUFS.try_with(|bufs| {
      let mut list = bufs.take();
      let found = list.iter_mut().find_map(Option::take);
      bufs.set(list);
      found
    });
    if let Ok(Some(buf)) = kept {
      return buf;
    }
  }
  std::iter::repeat_n(0u8, CHUNK_BUF).collect()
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
    Some(lend_chunk_buf())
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
