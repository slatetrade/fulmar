//! Outbound chunk store, per-stream queues, and vectored write batch.

use crate::engine::memory::{self, Belt, NoMemory};
use std::{
  alloc::{Allocator, Global},
  fmt,
  io::IoSlice,
};

const SMALL_LIMIT: usize = 2_048;
const NONE: u32 = u32::MAX;

/// The transport reported taking more octets than the batch currently holds.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct WriteOverrun;

impl fmt::Display for WriteOverrun {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("advanced past the end of the outbound batch")
  }
}

impl std::error::Error for WriteOverrun {}

/// Per-stream chain of queued outbound chunks inside an [`Outbound`] store.
///
/// Dropping a non-empty `Queue` leaves its chunks pinned in the store; its owner must call
/// [`Outbound::clear`] before discarding it.
pub(crate) struct Queue {
  head: u32,
  tail: u32,
  offset: usize,
  octets: usize,
}

impl Queue {
  /// Number of octets currently waiting in this queue.
  #[inline]
  pub(crate) fn octets(&self) -> usize {
    self.octets
  }

  /// Whether no octets wait in this queue.
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.octets == 0
  }
}

impl Default for Queue {
  fn default() -> Self {
    Self {
      head: NONE,
      tail: NONE,
      offset: 0,
      octets: 0,
    }
  }
}

enum Place<B> {
  Occupied {
    chunk: B,
    len: usize,
    next: u32,
    refs: usize,
  },
  Vacant {
    next_free: u32,
  },
}

#[derive(Clone, Copy)]
enum Part {
  /// Next `len` octets in `Outbound::small`, in batch order.
  Small(usize),
  /// Byte range `start..end` inside `Outbound::places[place]`.
  Chunk {
    place: u32,
    start: usize,
    end: usize,
  },
}

/// Shared store of queued body chunks and the ordered outbound write batch.
///
/// Small pieces (under 2 KiB, or all pieces when vectored writes are off) are copied into one
/// contiguous buffer so neighboring headers and small payloads form a single [`IoSlice`]. Large
/// chunks are referenced in place and dropped as soon as neither their `Queue` nor any batch
/// part refers to them.
///
/// `Debug` prints only lengths and counts, never payload octets.
pub struct Outbound<B, A: Allocator = Global> {
  places: Vec<Place<B>, A>,
  free_head: u32,
  live_chunks: usize,
  small: Belt<u8, A>,
  parts: Belt<Part, A>,
  batch_len: usize,
  taken: u64,
  vectored: bool,
  #[cfg(test)]
  pub(crate) fail_next_push: bool,
}

impl<B: AsRef<[u8]>> Outbound<B> {
  /// Creates an empty outbound store on the global allocator with vectored writes enabled.
  #[allow(dead_code)] // the server's engine uses it
  pub(crate) fn new() -> Self {
    Self::new_in(Global)
  }
}

impl<B: AsRef<[u8]>, A: Allocator + Clone> Outbound<B, A> {
  /// Creates an empty outbound store backed by `alloc` with vectored writes enabled.
  pub(crate) fn new_in(alloc: A) -> Self {
    Self {
      places: Vec::new_in(alloc.clone()),
      free_head: NONE,
      live_chunks: 0,
      small: Belt::new_in(alloc.clone()),
      parts: Belt::new_in(alloc),
      batch_len: 0,
      taken: 0,
      vectored: true,
      #[cfg(test)]
      fail_next_push: false,
    }
  }
}

impl<B: AsRef<[u8]>, A: Allocator> Outbound<B, A> {
  /// Number of octets currently queued in the write batch (excluding stream queues).
  #[inline]
  pub fn len(&self) -> usize {
    self.batch_len
  }

  /// Whether the write batch is empty.
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.batch_len == 0
  }

  /// Fills `out` with the leading [`IoSlice`]s of the batch and returns how many were written.
  pub fn slices<'a>(&'a self, out: &mut [IoSlice<'a>]) -> usize {
    let small = self.small.items();
    let mut small_pos: usize = 0;
    let mut written: usize = 0;
    for (slot, part) in out.iter_mut().zip(self.parts.items().iter()) {
      match *part {
        Part::Small(len) => {
          let end = small_pos.saturating_add(len);
          let bytes = small.get(small_pos..end).unwrap_or_default();
          small_pos = end;
          *slot = IoSlice::new(bytes);
        }
        Part::Chunk { place, start, end } => {
          let bytes = usize::try_from(place)
            .ok()
            .and_then(|idx| self.places.get(idx))
            .and_then(|entry| match entry {
              Place::Occupied { chunk, .. } => {
                let raw = chunk.as_ref();
                let s = start.min(raw.len());
                let e = end.min(raw.len());
                raw.get(s..e)
              }
              Place::Vacant { .. } => None,
            })
            .unwrap_or_default();
          *slot = IoSlice::new(bytes);
        }
      }
      written = written.saturating_add(1);
    }
    written
  }

  /// Reserves storage so no operation allocates while the batch holds at most `batch` octets
  /// (`copied` of them small, including [`make_room`](Self::make_room) worst-case slack) and at
  /// most `chunks` chunks live across all queues and the batch.
  #[allow(dead_code)] // the server's engine uses it
  pub(crate) fn reserve(
    &mut self,
    batch: usize,
    copied: usize,
    chunks: usize,
  ) -> Result<(), NoMemory> {
    let more_places = chunks.saturating_sub(self.places.len());
    memory::reserve(&mut self.places, more_places)?;
    self.small.reserve(copied)?;
    let max_parts = if batch == 0 && copied == 0 {
      0
    } else {
      // Up to `batch / SMALL_LIMIT` full chunk parts, one leading chunk part shortened by
      // `advance`, and alternating runs of small octets between/behind them.
      batch
        .checked_div(SMALL_LIMIT)
        .unwrap_or(0)
        .saturating_mul(2)
        .saturating_add(2)
    };
    self.parts.reserve(max_parts)
  }

  /// Selects whether pieces of 2 KiB or more are emitted as separate slices (`true`, default) or
  /// copied into the single contiguous small buffer (`false`). Affects only data added later.
  pub(crate) fn set_vectored(&mut self, yes: bool) {
    self.vectored = yes;
  }

  /// Appends `chunk` to the back of `queue`.
  ///
  /// An empty chunk is dropped immediately and changes nothing. Returns `Err(chunk)` unchanged on
  /// [`NoMemory`].
  pub(crate) fn push(&mut self, queue: &mut Queue, chunk: B) -> Result<(), B> {
    #[cfg(test)]
    if self.fail_next_push {
      self.fail_next_push = false;
      return Err(chunk);
    }
    let len = chunk.as_ref().len();
    if len == 0 {
      drop(chunk);
      return Ok(());
    }
    let idx = self.occupy(chunk, len)?;
    if queue.tail == NONE {
      queue.head = idx;
      queue.tail = idx;
      queue.offset = 0;
    } else {
      if let Some(Place::Occupied { next, .. }) = usize::try_from(queue.tail)
        .ok()
        .and_then(|tail_pos| self.places.get_mut(tail_pos))
      {
        *next = idx;
      }
      queue.tail = idx;
    }
    queue.octets = queue.octets.saturating_add(len);
    Ok(())
  }

  /// Puts `chunk` of `len` octets into the store, with one reference to it. Returns `Err(chunk)`
  /// unchanged on [`NoMemory`].
  fn occupy(&mut self, chunk: B, len: usize) -> Result<u32, B> {
    let idx = if self.free_head != NONE {
      let idx = self.free_head;
      let Ok(pos) = usize::try_from(idx) else {
        return Err(chunk);
      };
      let Some(entry) = self.places.get_mut(pos) else {
        return Err(chunk);
      };
      let next_free = match entry {
        Place::Vacant { next_free } => *next_free,
        Place::Occupied { .. } => return Err(chunk),
      };
      self.free_head = next_free;
      *entry = Place::Occupied {
        chunk,
        len,
        next: NONE,
        refs: 1,
      };
      idx
    } else {
      let Ok(idx) = u32::try_from(self.places.len()) else {
        return Err(chunk);
      };
      if idx == NONE || memory::reserve(&mut self.places, 1).is_err() {
        return Err(chunk);
      }
      self.places.push(Place::Occupied {
        chunk,
        len,
        next: NONE,
        refs: 1,
      });
      idx
    };
    self.live_chunks = self.live_chunks.saturating_add(1);
    Ok(idx)
  }

  /// Whether a whole chunk of `len` octets stays where it is, and is not copied.
  #[inline]
  fn stays(&self, len: usize) -> bool {
    self.vectored && len >= SMALL_LIMIT
  }

  /// Gets the memory for one [`push_whole`](Self::push_whole) with at most `front` octets in front
  /// of `len`. Leaves the batch unchanged on [`NoMemory`].
  pub(crate) fn make_room_for_whole(&mut self, front: usize, len: usize) -> Result<(), NoMemory> {
    // Stays set: the caller goes on to `push`, which fails as well.
    #[cfg(test)]
    if self.fail_next_push {
      return Err(NoMemory);
    }
    let stays = self.stays(len);
    let copied = if stays {
      front
    } else {
      front.saturating_add(len)
    };
    let parts = usize::from(!self.ends_with_small()).saturating_add(usize::from(stays));
    self.small.ensure_spare(copied)?;
    self.parts.ensure_spare(parts)?;
    if stays && self.free_head == NONE {
      memory::reserve(&mut self.places, 1)?;
    }
    Ok(())
  }

  /// Appends `front` and the first `len` octets of `chunk` behind it to the back of the write
  /// batch, without a [`Queue`]. [`make_room_for_whole`](Self::make_room_for_whole) comes first.
  ///
  /// The batch is what [`push`](Self::push) and [`frame`](Self::frame) of so many octets would have
  /// made of it. An `AsRef` may give another slice each time: returns `Err(chunk)`, with the batch
  /// unchanged, if there are fewer than `len` to copy now.
  pub(crate) fn push_whole(&mut self, front: &[u8], chunk: B, len: usize) -> Result<(), B> {
    let memory = self.capacities();
    if self.stays(len) {
      let place = self.occupy(chunk, len)?;
      push_small_infallible(&mut self.small, &mut self.parts, &mut self.batch_len, front);
      let ok = self.parts.push(Part::Chunk {
        place,
        start: 0,
        end: len,
      });
      debug_assert!(ok.is_ok(), "parts buffer spare was reserved upfront");
      self.batch_len = self.batch_len.saturating_add(len);
    } else {
      let Some(octets) = chunk.as_ref().get(..len) else {
        return Err(chunk);
      };
      for octets in [front, octets] {
        push_small_infallible(
          &mut self.small,
          &mut self.parts,
          &mut self.batch_len,
          octets,
        );
      }
    }
    debug_assert_eq!(self.capacities(), memory, "the room was made before");
    Ok(())
  }

  /// Empties `queue`, dropping chunks that no batch part references while keeping any payload
  /// already promised to the batch alive.
  pub(crate) fn clear(&mut self, queue: &mut Queue) {
    let mut cur = queue.head;
    while cur != NONE {
      let next = usize::try_from(cur)
        .ok()
        .and_then(|pos| self.places.get_mut(pos))
        .map_or(NONE, |entry| match entry {
          Place::Occupied { next, .. } => {
            let following = *next;
            *next = NONE;
            following
          }
          Place::Vacant { .. } => NONE,
        });
      self.release_place(cur);
      cur = next;
    }
    queue.head = NONE;
    queue.tail = NONE;
    queue.offset = 0;
    queue.octets = 0;
  }

  /// Appends `octets` to the back of the write batch in the small buffer. Leaves the batch
  /// unchanged on [`NoMemory`].
  pub(crate) fn copy(&mut self, octets: &[u8]) -> Result<(), NoMemory> {
    if octets.is_empty() {
      return Ok(());
    }
    let need_parts = usize::from(!self.ends_with_small());
    self.small.ensure_spare(octets.len())?;
    self.parts.ensure_spare(need_parts)?;
    push_small_infallible(
      &mut self.small,
      &mut self.parts,
      &mut self.batch_len,
      octets,
    );
    Ok(())
  }

  /// Reserves worst-case room in the batch so that a subsequent [`frame`](Self::frame) call on
  /// `queue` with a header of at most `header` octets and any payload length up to `len` cannot
  /// fail with [`NoMemory`].
  pub(crate) fn make_room(
    &mut self,
    header: usize,
    queue: &Queue,
    len: usize,
  ) -> Result<(), NoMemory> {
    let take_total = len.min(queue.octets);
    let (worst_small, worst_parts) = if !self.vectored {
      let bytes = header.checked_add(take_total).ok_or(NoMemory)?;
      let parts = usize::from(bytes > 0 && !self.ends_with_small());
      (bytes, parts)
    } else {
      let ends_small = self.ends_with_small();
      let mut small_so_far: usize = 0;
      let mut max_payload_small: usize = 0;
      let mut last_is_small = ends_small || header > 0;
      let mut parts_added = usize::from(!ends_small && header > 0);
      let mut max_parts = parts_added;

      let mut cur = queue.head;
      let mut offset = queue.offset;
      let mut rem = take_total;
      while rem > 0 && cur != NONE {
        let Some((chunk_len, next)) = usize::try_from(cur)
          .ok()
          .and_then(|pos| self.places.get(pos))
          .and_then(|entry| match entry {
            Place::Occupied { len, next, .. } => Some((*len, *next)),
            Place::Vacant { .. } => None,
          })
        else {
          break;
        };
        let avail = chunk_len.saturating_sub(offset);
        let take = rem.min(avail);
        if take > 0 {
          if take >= SMALL_LIMIT {
            // A shorter grant cutting inside this large piece copies up to `SMALL_LIMIT - 1`
            // octets and adds a `Small` part if the preceding part was not already `Small`.
            let cut_small = small_so_far
              .checked_add(SMALL_LIMIT.saturating_sub(1))
              .ok_or(NoMemory)?;
            max_payload_small = max_payload_small.max(cut_small);
            let cut_parts = parts_added.saturating_add(usize::from(!last_is_small));
            max_parts = max_parts.max(cut_parts);

            parts_added = parts_added.saturating_add(1);
            last_is_small = false;
            max_parts = max_parts.max(parts_added);
          } else {
            small_so_far = small_so_far.checked_add(take).ok_or(NoMemory)?;
            max_payload_small = max_payload_small.max(small_so_far);
            if !last_is_small {
              parts_added = parts_added.saturating_add(1);
              last_is_small = true;
              max_parts = max_parts.max(parts_added);
            }
          }
        }
        rem = rem.saturating_sub(take);
        if offset.saturating_add(take) >= chunk_len {
          cur = next;
          offset = 0;
        } else {
          break;
        }
      }
      let bytes = header.checked_add(max_payload_small).ok_or(NoMemory)?;
      (bytes, max_parts)
    };

    self.small.ensure_spare(worst_small)?;
    self.parts.ensure_spare(worst_parts)?;
    Ok(())
  }

  /// Appends `header` and `len` octets taken from the front of `queue` to the write batch.
  ///
  /// Pieces shorter than 2 KiB (or all pieces when vectored writes are off) are copied behind the
  /// header; larger pieces reference their chunk in place. Leaves both the batch and `queue`
  /// unchanged on [`NoMemory`].
  pub(crate) fn frame(
    &mut self,
    header: &[u8],
    queue: &mut Queue,
    len: usize,
  ) -> Result<(), NoMemory> {
    debug_assert!(len <= queue.octets, "frame length exceeds queued octets");
    let take_total = len.min(queue.octets);

    // Pass 1: compute the exact small-buffer bytes and new parts required before mutating.
    let mut need_small = header.len();
    let mut last_is_small = self.ends_with_small();
    let mut need_parts: usize = 0;
    if !header.is_empty() && !last_is_small {
      need_parts = need_parts.saturating_add(1);
      last_is_small = true;
    }
    let mut cur = queue.head;
    let mut offset = queue.offset;
    let mut rem = take_total;
    while rem > 0 && cur != NONE {
      let Some((chunk_len, next)) = usize::try_from(cur)
        .ok()
        .and_then(|pos| self.places.get(pos))
        .and_then(|entry| match entry {
          Place::Occupied { len, next, .. } => Some((*len, *next)),
          Place::Vacant { .. } => None,
        })
      else {
        break;
      };
      let avail = chunk_len.saturating_sub(offset);
      let take = rem.min(avail);
      if take > 0 {
        if !self.vectored || take < SMALL_LIMIT {
          need_small = need_small.checked_add(take).ok_or(NoMemory)?;
          if !last_is_small {
            need_parts = need_parts.saturating_add(1);
            last_is_small = true;
          }
        } else {
          need_parts = need_parts.saturating_add(1);
          last_is_small = false;
        }
      }
      rem = rem.saturating_sub(take);
      if offset.saturating_add(take) >= chunk_len {
        cur = next;
        offset = 0;
      } else {
        break;
      }
    }

    self.small.ensure_spare(need_small)?;
    self.parts.ensure_spare(need_parts)?;

    // Pass 2: infallible mutation of the batch and queue.
    push_small_infallible(
      &mut self.small,
      &mut self.parts,
      &mut self.batch_len,
      header,
    );
    let mut rem = take_total;
    while rem > 0 && queue.head != NONE {
      let idx = queue.head;
      let Ok(pos) = usize::try_from(idx) else {
        break;
      };
      let Some((chunk_len, next)) = self.places.get(pos).and_then(|entry| match entry {
        Place::Occupied { len, next, .. } => Some((*len, *next)),
        Place::Vacant { .. } => None,
      }) else {
        break;
      };
      let start = queue.offset;
      let avail = chunk_len.saturating_sub(start);
      let take = rem.min(avail);
      let end = start.saturating_add(take);

      if take > 0 {
        if !self.vectored || take < SMALL_LIMIT {
          if let Some(Place::Occupied { chunk, .. }) = self.places.get(pos) {
            let raw = chunk.as_ref();
            let s = start.min(raw.len());
            let e = end.min(raw.len());
            let piece = raw.get(s..e).unwrap_or_default();
            push_small_infallible(&mut self.small, &mut self.parts, &mut self.batch_len, piece);
          }
        } else {
          if let Some(Place::Occupied { refs, .. }) = self.places.get_mut(pos) {
            *refs = refs.saturating_add(1);
          }
          let ok = self.parts.push(Part::Chunk {
            place: idx,
            start,
            end,
          });
          debug_assert!(ok.is_ok(), "parts buffer spare was reserved upfront");
          self.batch_len = self.batch_len.saturating_add(take);
        }
      }

      rem = rem.saturating_sub(take);
      queue.octets = queue.octets.saturating_sub(take);
      if end >= chunk_len {
        queue.head = next;
        queue.offset = 0;
        if queue.head == NONE {
          queue.tail = NONE;
        }
        if let Some(Place::Occupied { next: link, .. }) = self.places.get_mut(pos) {
          *link = NONE;
        }
        self.release_place(idx);
      } else {
        queue.offset = end;
      }
    }
    Ok(())
  }

  /// Drops `octets` from the front of the write batch and advances [`taken`](Self::taken).
  ///
  /// Returns [`WriteOverrun`] without changing anything if `octets` exceeds [`len`](Self::len).
  pub(crate) fn advance(&mut self, octets: usize) -> Result<(), WriteOverrun> {
    if octets > self.batch_len {
      return Err(WriteOverrun);
    }
    if octets == 0 {
      return Ok(());
    }
    self.batch_len = self.batch_len.saturating_sub(octets);
    self.taken = self.taken.saturating_add(octets as u64);

    let mut rem = octets;
    while rem > 0 {
      let Some(front) = self.parts.items_mut().first_mut() else {
        break;
      };
      match front {
        Part::Small(len) => {
          if rem >= *len {
            let drop_n = *len;
            self.small.drop_front(drop_n);
            self.parts.drop_front(1);
            rem = rem.saturating_sub(drop_n);
          } else {
            *len = len.saturating_sub(rem);
            self.small.drop_front(rem);
            rem = 0;
          }
        }
        Part::Chunk { place, start, end } => {
          let part_len = end.saturating_sub(*start);
          if rem >= part_len {
            let idx = *place;
            self.parts.drop_front(1);
            self.release_place(idx);
            rem = rem.saturating_sub(part_len);
          } else {
            *start = start.saturating_add(rem);
            rem = 0;
          }
        }
      }
    }
    Ok(())
  }

  /// Total octets consumed through [`advance`](Self::advance) since creation.
  #[inline]
  pub(crate) fn taken(&self) -> u64 {
    self.taken
  }

  /// Stream position immediately behind the last octet in the batch (`taken() + len()`).
  #[inline]
  pub(crate) fn end(&self) -> u64 {
    self.taken.saturating_add(self.batch_len as u64)
  }

  /// Discards the entire write batch and releases its chunk references without advancing
  /// [`taken`](Self::taken).
  pub(crate) fn drop_batch(&mut self) {
    while let Some(part) = self.parts.items().first().copied() {
      self.parts.drop_front(1);
      if let Part::Chunk { place, .. } = part {
        self.release_place(place);
      }
    }
    let small_len = self.small.len();
    self.small.drop_front(small_len);
    self.batch_len = 0;
  }

  /// Releases backing memory if both the batch and all queues are empty.
  #[cfg(test)]
  pub(crate) fn shrink(&mut self) {
    if self.batch_len == 0 && self.live_chunks == 0 {
      self.small.shrink();
      self.parts.shrink();
      self.places.clear();
      self.places.shrink_to_fit();
      self.free_head = NONE;
    }
  }

  /// Whether a backing buffer grew beyond a table of `keep_slots` streams.
  #[inline]
  pub(crate) fn is_large(&self, keep_slots: usize) -> bool {
    self.small.capacity() > keep_slots.saturating_mul(SMALL_LIMIT)
      || self.parts.capacity() > keep_slots.saturating_mul(4)
      || self.places.capacity() > keep_slots
  }

  /// Releases empty backing buffers that grew beyond a table of `keep_slots` streams.
  pub(crate) fn shrink_if_large(&mut self, keep_slots: usize) {
    if self.batch_len == 0 && self.live_chunks == 0 {
      if self.small.capacity() > keep_slots.saturating_mul(SMALL_LIMIT) {
        self.small.shrink();
      }
      if self.parts.capacity() > keep_slots.saturating_mul(4) {
        self.parts.shrink();
      }
      if self.places.capacity() > keep_slots {
        self.places.clear();
        self.places.shrink_to_fit();
        self.free_head = NONE;
      }
    }
  }

  #[inline]
  fn ends_with_small(&self) -> bool {
    matches!(self.parts.items().last(), Some(Part::Small(_)))
  }

  fn release_place(&mut self, idx: u32) {
    let Ok(pos) = usize::try_from(idx) else {
      return;
    };
    let Some(entry) = self.places.get_mut(pos) else {
      return;
    };
    let drop_now = match entry {
      Place::Occupied { refs, .. } => {
        *refs = refs.saturating_sub(1);
        *refs == 0
      }
      Place::Vacant { .. } => false,
    };
    if drop_now {
      *entry = Place::Vacant {
        next_free: self.free_head,
      };
      self.free_head = idx;
      self.live_chunks = self.live_chunks.saturating_sub(1);
    }
  }

  pub(crate) fn capacities(&self) -> (usize, usize, usize) {
    (
      self.places.capacity(),
      self.small.capacity(),
      self.parts.capacity(),
    )
  }

  #[cfg(test)]
  pub(crate) fn memory_bytes(&self) -> (usize, usize, usize) {
    (
      self.small.capacity() * std::mem::size_of::<u8>(),
      self.parts.capacity() * std::mem::size_of::<Part>(),
      self.places.capacity() * std::mem::size_of::<Place<B>>(),
    )
  }

  #[cfg(test)]
  pub(crate) fn parts_len(&self) -> usize {
    self.parts.len()
  }

  #[cfg(test)]
  pub(crate) fn small_len(&self) -> usize {
    self.small.len()
  }

  #[cfg(test)]
  pub(crate) fn live_chunks(&self) -> usize {
    self.live_chunks
  }
}

fn push_small_infallible<A: Allocator>(
  small: &mut Belt<u8, A>,
  parts: &mut Belt<Part, A>,
  batch_len: &mut usize,
  bytes: &[u8],
) {
  if bytes.is_empty() {
    return;
  }
  let ok = small.append(bytes);
  debug_assert!(ok.is_ok(), "small buffer spare was reserved upfront");
  if let Some(Part::Small(len)) = parts.items_mut().last_mut() {
    *len = len.saturating_add(bytes.len());
  } else {
    let ok = parts.push(Part::Small(bytes.len()));
    debug_assert!(ok.is_ok(), "parts buffer spare was reserved upfront");
  }
  *batch_len = batch_len.saturating_add(bytes.len());
}

impl<B, A: Allocator> fmt::Debug for Outbound<B, A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Outbound")
      .field("len", &self.batch_len)
      .field("parts", &self.parts.len())
      .field("small_octets", &self.small.len())
      .field("live_chunks", &self.live_chunks)
      .field("vectored", &self.vectored)
      .field("taken", &self.taken)
      .finish()
  }
}

#[cfg(test)]
mod tests;
