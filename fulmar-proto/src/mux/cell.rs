//! What lies between the owner of a connection and the reader of one body.

use super::{Lock, Sharing, Threads, park};
use crate::{Bytes, Error, Fields};
use std::{
  collections::VecDeque,
  fmt, mem,
  task::{Context, Poll, Waker},
  time::Instant,
};

/// Pieces below this size are joined until together they have it.
const JOINED: usize = 4 * 1024;

/// What a joined chunk has free behind its bytes. The count of its handles fits there, so that it
/// needs no memory of its own when a reader takes the chunk.
const FREE: usize = 64;

/// Body bytes on their way from an owner to one reader.
///
/// The owner [pushes](Self::push) what has arrived, says how the body [ends](Self::end), and wakes
/// the reader with the waker that both give back. The reader [takes](Self::poll_take) whole chunks,
/// and sleeps if there is none.
///
/// **The owner waits for the lock in [`collect`](Self::collect) and `end`, and never in `push`.** A
/// reader holds it for a few instructions.
///
/// **A `push` that was refused makes the owner's round count as work:** it comes back at once, with
/// the same bytes, and does not park.
///
/// The cell has two ways to hold back a peer, and an owner uses the one that its protocol has:
///
/// - **A count of what was taken.** The reader adds to it, and the owner [collects](Self::collect)
///   it, to give the peer as much credit again.
/// - **A limit on what may wait.** The owner stops when there is [no room](Pushed::room) left, and
///   the reader hears that [it had stopped](Taken::owner_had_stopped). Then the reader tells the
///   owner, once.
///
/// **There is one reader.** A second task that sleeps here takes the place of the first, and nobody
/// wakes that one any more.
///
/// `Debug` prints no byte.
pub struct InboundCell<S: Sharing = Threads> {
  limit: usize,
  clock: fn() -> Instant,
  pub(super) state: S::Lock<Inbound>,
}

#[derive(Default)]
pub(super) struct Inbound {
  /// Whole chunks in their order. None is empty.
  chunks: VecDeque<Chunk>,
  /// Small pieces, copied one behind the other. If there are any they are the last chunk, and have
  /// less than [`JOINED`] bytes together.
  joined: Vec<u8>,
  /// What the joined pieces keep alive beside their bytes.
  joined_extra: usize,
  /// What everything here keeps alive.
  held: usize,
  /// How many bytes were taken, and not collected yet.
  taken: usize,
  /// How the body ends. The trailers leave with the first who hears of it.
  end: Option<Result<Option<Fields>, Error>>,
  owner_has_stopped: bool,
  /// The reader, if it sleeps, and since when.
  reader: Option<Waker>,
  since: Option<Instant>,
}

struct Chunk {
  data: Bytes,
  /// What it keeps alive beside its bytes.
  extra: usize,
  /// Whether nothing else here keeps that alive: all other pieces of its push were copied, or it
  /// had none.
  is_alone: bool,
}

impl<S: Sharing> InboundCell<S> {
  /// An empty cell.
  ///
  /// - `limit`: how many bytes may wait here. 0 counts as 1, because nothing would ever come
  ///   otherwise. `usize::MAX` for an owner that goes by what it collects.
  /// - `clock`: the time of the runtime, for [`waiting_since`](Self::waiting_since). It is asked
  ///   under the lock, and only reads the time.
  pub fn new(limit: usize, clock: fn() -> Instant) -> S::Ref<Self> {
    <S::Ref<Self>>::from(Self {
      limit: limit.max(1),
      clock,
      state: Lock::new(Inbound::default()),
    })
  }

  /// The owner moves all of `from` into the cell. A reader can take it as soon as this returns.
  ///
  /// Pieces of less than 4 KiB that come behind one another are joined to chunks of 4 KiB, so that
  /// a peer that sends single bytes does not make each of them cost a chunk. A small piece that
  /// stays alone is not copied.
  ///
  /// `held` is what these pieces keep alive, if that is more than their length: the buffer that
  /// they were cut out of. [`Pushed::room`] goes by that.
  ///
  /// `None`: a reader has the lock at the moment. Nothing was moved, and `from` is as it was. The
  /// owner comes back in its next round.
  #[must_use = "it has the waker of the reader, or says that nothing was moved"]
  pub fn push(&self, from: &mut VecDeque<Bytes>, held: usize) -> Option<Pushed> {
    let pushed = self.state.try_with(|state| {
      let has_come = state.add(from, held);
      let room = self.limit.saturating_sub(state.held);
      state.owner_has_stopped |= room == 0;
      Pushed {
        room,
        collected: mem::take(&mut state.taken),
        waker: if has_come { state.wakes() } else { None },
      }
    })?;
    // What was copied is still in there, and is let go now that the lock is free.
    from.clear();
    Some(pushed)
  }

  /// The owner asks how many bytes were taken since it last asked, here or in [`push`](Self::push).
  ///
  /// **This waits for the lock.** A reader tells the owner once when it has taken enough, so an
  /// answer of 0 for a cell that is busy would leave its bytes uncollected for ever.
  pub fn collect(&self) -> usize {
    self.state.with(|state| mem::take(&mut state.taken))
  }

  /// The owner says how the body ends: with trailers, without, or with an error. Nothing is pushed
  /// after it, and it is said once: a second end changes nothing.
  ///
  /// The waker of the reader comes back if it sleeps. This waits for the lock.
  #[must_use = "the reader sleeps until somebody wakes it"]
  pub fn end(&self, end: Result<Option<Fields>, Error>) -> Option<Waker> {
    let (waker, _unused) = self.state.with(|state| {
      if state.end.is_some() {
        return (None, Some(end));
      }
      state.end = Some(end);
      (state.wakes(), None)
    });
    waker
  }

  /// The reader takes whole chunks from the front, until it has `most` bytes or more, or nothing is
  /// left. With `usize::MAX` it takes everything, and with 1 a single chunk. They come behind those
  /// that `into` has.
  ///
  /// In the same critical section their length is added to the count that the owner collects.
  ///
  /// It sleeps if there is nothing, and never behind the end: that is said again and again, the
  /// trailers once.
  pub fn poll_take(
    &self,
    cx: &mut Context<'_>,
    into: &mut VecDeque<Bytes>,
    most: usize,
  ) -> Poll<Taken> {
    let (taken, _replaced) = self.state.with(|state| {
      let bytes = state.take(into, most);
      let end = state.next_end();
      if bytes == 0 && end.is_none() {
        // A reader that is polled again while it waits has waited since the first time.
        state.since.get_or_insert_with(self.clock);
        return (Poll::Pending, park(&mut state.reader, cx.waker()));
      }
      let taken = Taken {
        bytes,
        uncollected: state.taken,
        owner_had_stopped: mem::take(&mut state.owner_has_stopped),
        end,
      };
      (Poll::Ready(taken), state.wakes())
    });
    taken
  }

  /// Since when a reader waits. `None`: nobody does.
  pub fn waiting_since(&self) -> Option<Instant> {
    self.state.with(|state| state.since)
  }
}

impl<S: Sharing> fmt::Debug for InboundCell<S> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("InboundCell")
      .field("limit", &self.limit)
      .finish_non_exhaustive()
  }
}

/// What the owner hears after a [`push`](InboundCell::push).
#[derive(Debug)]
#[must_use = "the reader sleeps until somebody wakes it"]
pub struct Pushed {
  room: usize,
  collected: usize,
  waker: Option<Waker>,
}

impl Pushed {
  /// How many bytes more fit under the limit. With 0 the owner stops, and the cell has noted that:
  /// the reader hears it with what it takes next.
  ///
  /// A push is taken whole also if it is more than that.
  pub fn room(&self) -> usize {
    self.room
  }

  /// How many bytes were taken since the owner last asked, as with
  /// [`collect`](InboundCell::collect).
  pub fn collected(&self) -> usize {
    self.collected
  }

  /// The waker of the reader, if it slept. The owner wakes it, when its own locks are free.
  pub fn into_waker(self) -> Option<Waker> {
    self.waker
  }
}

/// What the reader hears with the chunks that it has [taken](InboundCell::poll_take).
#[derive(Debug)]
pub struct Taken {
  bytes: usize,
  uncollected: usize,
  owner_had_stopped: bool,
  end: Option<Result<Option<Fields>, Error>>,
}

impl Taken {
  /// How many bytes these chunks have.
  pub fn bytes(&self) -> usize {
    self.bytes
  }

  /// How many bytes the owner has not collected yet, with these.
  pub fn uncollected(&self) -> usize {
    self.uncollected
  }

  /// Whether the owner had stopped for want of [room](Pushed::room). It has to be told that there
  /// is some again, and only by this call: the note is gone now.
  pub fn owner_had_stopped(&self) -> bool {
    self.owner_had_stopped
  }

  /// How the body has ended, if nothing is behind these chunks.
  pub fn into_end(self) -> Option<Result<Option<Fields>, Error>> {
    self.end
  }
}

impl Inbound {
  /// Takes all pieces in, and says whether there was a byte.
  ///
  /// What was copied, and what is empty, stays in `from`: its last handle may run code of others
  /// when it is dropped, and that must not happen under the lock.
  fn add(&mut self, from: &mut VecDeque<Bytes>, held: usize) -> bool {
    let mut bytes = 0usize;
    // The pieces that are here as they came, and not copied: how many, and their bytes. They are
    // the last chunks.
    let (mut whole, mut whole_bytes) = (0usize, 0usize);
    for _ in 0..from.len() {
      let Some(piece) = from.pop_front() else {
        break;
      };
      if piece.is_empty() {
        from.push_back(piece);
        continue;
      }
      let len = piece.len();
      let is_small = len < JOINED;
      bytes = bytes.saturating_add(len);
      self.held = self.held.saturating_add(len);
      if is_small && let Some(last) = self.small_last() {
        // Two small ones meet, and both are copied. What becomes of the memory of the first?
        let last_len = last.data.len();
        self.join(&last.data);
        if whole > 0 {
          // It came with this push, which is counted below.
          whole = whole.saturating_sub(1);
          whole_bytes = whole_bytes.saturating_sub(last_len);
        } else if last.is_alone {
          self.held = self.held.saturating_sub(last.extra);
        } else {
          // Others of its push are here, and with them all of it, its own place too.
          let extra = last.extra.saturating_add(last_len);
          self.joined_extra = self.joined_extra.saturating_add(extra);
          self.held = self.held.saturating_add(last_len);
        }
        from.push_back(last.data);
      }
      if is_small && !self.joined.is_empty() {
        self.join(&piece);
        from.push_back(piece);
        if self.joined.len() >= JOINED {
          self.finish_joined();
        }
      } else {
        self.finish_joined();
        self.chunks.push_back(Chunk {
          data: piece,
          extra: 0,
          is_alone: false,
        });
        whole = whole.saturating_add(1);
        whole_bytes = whole_bytes.saturating_add(len);
      }
    }
    // The memory behind this push is alive as long as one of its pieces is here as it came. What is
    // not in those pieces counts for the last chunk, which leaves after all of them.
    if whole > 0 {
      let extra = held.max(bytes).saturating_sub(whole_bytes);
      self.held = self.held.saturating_add(extra);
      if !self.joined.is_empty() {
        self.joined_extra = self.joined_extra.saturating_add(extra);
      } else if let Some(last) = self.chunks.back_mut() {
        last.extra = last.extra.saturating_add(extra);
        last.is_alone = whole == 1;
      }
    }
    bytes > 0
  }

  /// Takes the last chunk out if it is small and not joined yet.
  fn small_last(&mut self) -> Option<Chunk> {
    let last = self.chunks.back()?;
    let is_small = self.joined.is_empty() && last.data.len() < JOINED;
    is_small.then(|| self.chunks.pop_back()).flatten()
  }

  /// Copies a piece behind the joined ones.
  fn join(&mut self, piece: &[u8]) {
    self.joined.reserve(piece.len().saturating_add(FREE));
    self.joined.extend_from_slice(piece);
  }

  /// The joined pieces as a chunk, if there are any.
  fn take_joined(&mut self) -> Option<Chunk> {
    let is_there = !self.joined.is_empty();
    is_there.then(|| Chunk {
      data: Bytes::from(mem::take(&mut self.joined)),
      extra: mem::take(&mut self.joined_extra),
      is_alone: false,
    })
  }

  fn finish_joined(&mut self) {
    let joined = self.take_joined();
    self.chunks.extend(joined);
  }

  /// Moves chunks into `into`, and says how many bytes they have. At least one goes if there is
  /// one.
  fn take(&mut self, into: &mut VecDeque<Bytes>, most: usize) -> usize {
    let mut bytes = 0usize;
    while let Some(chunk) = self.chunks.pop_front().or_else(|| self.take_joined()) {
      let len = chunk.data.len();
      self.held = self.held.saturating_sub(len.saturating_add(chunk.extra));
      bytes = bytes.saturating_add(len);
      into.push_back(chunk.data);
      if bytes >= most {
        break;
      }
    }
    self.taken = self.taken.saturating_add(bytes);
    bytes
  }

  /// How the body ends, if nothing is in front of the end.
  fn next_end(&mut self) -> Option<Result<Option<Fields>, Error>> {
    if !self.chunks.is_empty() || !self.joined.is_empty() {
      return None;
    }
    Some(match self.end.as_mut()? {
      Ok(trailers) => Ok(trailers.take()),
      Err(error) => Err(error.clone()),
    })
  }

  /// The reader does not wait any more.
  fn wakes(&mut self) -> Option<Waker> {
    self.since = None;
    self.reader.take()
  }
}
