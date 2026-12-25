//! Memory for what a connection receives. It follows its content.
//!
//! A [`Window`] is a buffer with content somewhere in it: `[gap][content][spare]`. Bytes are
//! received into the spare part, and used up from the front of the content.
//!
//! - **An idle window has no memory.** What it reads next goes into a large buffer that the thread
//!   keeps and lends.
//! - **A window that waits with a rest in it gives that buffer back.** The rest goes into one of its
//!   own, the smallest that has room for it and for one more read.
//! - **A buffer of its own grows when a read has filled it,** because more is waiting then: up to
//!   68 KiB, and to 132 KiB for content that needs so much. It does not shrink, and is freed when the
//!   window is empty.
//!
//! So a server has to reckon with nothing for a connection that is idle, and with 8 to 132 KiB for
//! one that waits in the middle of something.
//!
//! ```
//! use fulmar_proto::buf::Window;
//! use std::io::{self, Read};
//!
//! /// The next line that the peer has sent. `None` is the end of the stream.
//! fn line(socket: &mut impl Read, window: &mut Window) -> io::Result<Option<String>> {
//!   loop {
//!     let content = window.filled();
//!     if let Some(len) = content.iter().position(|&byte| byte == b'\n') {
//!       let line = String::from_utf8_lossy(&content[..len]).into_owned();
//!       window.consume(len + 1);
//!       return Ok(Some(line));
//!     }
//!     let spare = window.spare();
//!     if spare.is_empty() {
//!       // The line is longer than the largest window. A read would say 0 now, as at the end.
//!       return Err(io::ErrorKind::InvalidData.into());
//!     }
//!     match socket.read(spare)? {
//!       0 => return Ok(None),
//!       read => window.commit(read),
//!     }
//!   }
//! }
//!
//! let mut socket = &b"first\nsecond\nthi"[..];
//! let mut window = Window::new();
//! assert_eq!(line(&mut socket, &mut window)?.as_deref(), Some("first"));
//! assert_eq!(line(&mut socket, &mut window)?.as_deref(), Some("second"));
//!
//! // The connection waits now, and the rest needs little memory.
//! window.settle();
//! assert_eq!((window.filled(), window.capacity()), (&b"thi"[..], 8 * 1024));
//! # Ok::<(), io::Error>(())
//! ```
//!
//! A window is for reads that are over when the call returns. The kernel must not go on writing
//! into it after that, as it does with `io_uring`: such a read needs a buffer that belongs to it.
//!
//! **A buffer is not wiped when it goes from one window to the next.** Its bytes are initialised,
//! but outside of the content they are old: from an earlier read, and often from another
//! connection. Nobody may look at them, and [`Window::commit`] is what keeps them apart: it makes
//! content only of bytes that the last [`spare`](Window::spare) has offered, and only once. That
//! rests on its caller, who commits the count of the read that has just written there, and nothing
//! else.

use std::{cell::Cell, fmt, mem};

const KIB: usize = 1024;

/// The room that a window offers at least, unless it has its largest size.
const LEAST: usize = 4 * KIB;

/// The sizes of a buffer that belongs to a window. The three in the middle have room for one, two
/// and four full records of TLS, of 16,406 bytes each, and for a rest of nearly 4 KiB.
const SIZES: [usize; 5] = [8 * KIB, 20 * KIB, 36 * KIB, 68 * KIB, Window::LARGEST];

/// The size of the buffers that a thread keeps.
const LENT: usize = 68 * KIB;

/// How many of them a thread keeps at most.
const KEPT: usize = 4;

thread_local! {
  /// The buffers of this thread that no window has at the moment.
  static BUFFERS: Cell<[Option<Box<[u8]>>; KEPT]> = const { Cell::new([const { None }; KEPT]) };
}

/// A buffer of the thread, or a new one if it has none.
fn lend() -> Box<[u8]> {
  // While a thread ends its list can be gone already, and then nothing is kept.
  let kept = BUFFERS.try_with(|buffers| {
    let mut list = buffers.take();
    let found = list.iter_mut().find_map(Option::take);
    buffers.set(list);
    found
  });
  kept.ok().flatten().unwrap_or_else(|| zeroed(LENT))
}

/// Gives such a buffer to the thread. It is freed if the thread has enough of them, or ends.
fn give_back(buffer: Box<[u8]>) {
  let _ = BUFFERS.try_with(|buffers| {
    let mut list = buffers.take();
    if let Some(place) = list.iter_mut().find(|place| place.is_none()) {
      *place = Some(buffer);
    }
    buffers.set(list);
  });
}

/// A new buffer. This is the only time that its bytes are set to zero.
fn zeroed(size: usize) -> Box<[u8]> {
  vec![0; size].into_boxed_slice()
}

/// Received bytes, and room for more behind them.
///
/// One round of a driver is: [`spare`](Self::spare), a read into it, [`commit`](Self::commit) with
/// the count of that read, then a look at [`filled`](Self::filled) and [`consume`](Self::consume)
/// for what was used. At the end of a poll it calls [`settle`](Self::settle).
///
/// The content stays the same bytes in the same order, whatever happens to the memory below it.
/// When it moves it moves whole. So a borrow of `filled` ends before the next call, and an offset
/// into it counts from the front.
///
/// A window may change its thread at any moment, as its connection does when another worker of the
/// runtime polls it. A buffer that it was lent goes to the thread that settles it.
///
/// `Debug` prints how much there is and in how much memory, and not a byte.
#[derive(Default)]
pub struct Window {
  /// All of it is initialised. `None`: the window has no memory.
  buffer: Option<Box<[u8]>>,
  /// The content is `start..end`: `start <= end`, and `end` is at most the length of the buffer.
  start: usize,
  end: usize,
  /// Whether the buffer is one of those that a thread keeps, and not the window's own.
  is_lent: bool,
  /// Whether everything behind the content was offered, and nothing was committed since.
  is_offered: bool,
}

impl Window {
  /// The most that a window can hold: 132 KiB. Something of which no part can be used before all of
  /// it is there, as the head of a message, can be no longer.
  pub const LARGEST: usize = 132 * KIB;

  /// A window without memory.
  pub const fn new() -> Self {
    Self {
      buffer: None,
      start: 0,
      end: 0,
      is_lent: false,
      is_offered: false,
    }
  }

  /// How many bytes of content there are.
  pub const fn len(&self) -> usize {
    self.end.saturating_sub(self.start)
  }

  /// Whether there is no content.
  pub const fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// How much memory the window has, whoever it belongs to. 0: none.
  pub const fn capacity(&self) -> usize {
    match &self.buffer {
      Some(buffer) => buffer.len(),
      None => 0,
    }
  }

  /// The content: what was committed and not consumed yet, oldest first.
  pub fn filled(&self) -> &[u8] {
    let buffer = self.buffer.as_deref().unwrap_or_default();
    buffer.get(self.start..self.end).unwrap_or_default()
  }

  /// The content, to change it where it lies.
  pub fn filled_mut(&mut self) -> &mut [u8] {
    let buffer = self.buffer.as_deref_mut().unwrap_or_default();
    buffer.get_mut(self.start..self.end).unwrap_or_default()
  }

  /// The memory behind the content, to receive into: at least 4 KiB of it, unless the window has
  /// its largest size.
  ///
  /// **It is empty if the window is full, and then nobody may read into it:** a read without room
  /// says 0, and that looks like the end of the stream.
  ///
  /// **It holds old bytes, of other connections too.** Write to it, and do not read it. What was
  /// written at its front becomes content with [`commit`](Self::commit).
  pub fn spare(&mut self) -> &mut [u8] {
    if self.is_empty() {
      if !self.is_lent {
        // This frees the window's own buffer, if it has one.
        self.buffer = Some(lend());
        self.is_lent = true;
      }
      (self.start, self.end) = (0, 0);
    } else if self.capacity().saturating_sub(self.end) < LEAST {
      self.make_room();
    }
    self.is_offered = true;
    let buffer = self.buffer.as_deref_mut().unwrap_or_default();
    buffer.get_mut(self.end..).unwrap_or_default()
  }

  /// Makes content of the first `n` bytes of the last [`spare`](Self::spare).
  ///
  /// **`n` is the count of the read that has just written there, and nothing else.** No window can
  /// check that, and with a larger number old bytes of another connection become content. More than
  /// was offered counts as all of it.
  ///
  /// The offer is over then. A second `commit` adds nothing, and neither does one without a
  /// `spare`, or after [`settle`](Self::settle).
  pub fn commit(&mut self, n: usize) {
    if mem::replace(&mut self.is_offered, false) {
      self.end = self.end.saturating_add(n).min(self.capacity());
    }
  }

  /// Drops the first `n` bytes of the content. More than there are counts as all of them. It moves
  /// nothing, and an offer stays as it is.
  pub fn consume(&mut self, n: usize) {
    self.start = self.start.saturating_add(n).min(self.end);
  }

  /// Gives a buffer of the thread back. Call it at the end of a poll: until then the connection has
  /// memory that others could use. To forget it costs that memory, and nothing else.
  ///
  /// Afterwards an empty window has no memory. Content that lay in a buffer of the thread is in one
  /// of the window's own, which has 4 KiB to spare, or the largest size. A buffer that was its own
  /// before stays as it is: it can be larger than its content needs, and it can be full.
  pub fn settle(&mut self) {
    self.is_offered = false;
    if self.is_empty() {
      self.release();
    } else if self.is_lent {
      let needed = self.len().saturating_add(LEAST);
      let size = SIZES.into_iter().find(|&size| size >= needed);
      self.move_content(Some(size.unwrap_or(Self::LARGEST)));
    }
  }

  /// Makes room behind the content, as much as there can be.
  fn make_room(&mut self) {
    let capacity = self.capacity();
    let closing_does = capacity.saturating_sub(self.len()) >= LEAST;
    // The last read has filled the buffer, so more is waiting. A thread's buffer is large enough.
    let is_too_small = !self.is_lent && self.end == capacity && capacity < LENT;
    let next = SIZES.into_iter().find(|&size| size > capacity);
    self.move_content(next.filter(|_| is_too_small || !closing_does));
  }

  /// Moves the content to the front of a new buffer of this size, which is the window's own.
  /// `None`: to the front of the buffer that it is in.
  ///
  /// This is the only place where content moves. It moves whole and in order.
  fn move_content(&mut self, size: Option<usize>) {
    if size.is_none() && self.start == 0 {
      // It stands there already. A window that is nearly full comes here with every `spare`.
      return;
    }
    let content = self.start..self.end;
    let len = self.len();
    #[cfg(test)]
    tests::MOVED.set(tests::MOVED.get().saturating_add(len));
    if let Some(size) = size {
      let mut new = zeroed(size);
      if let Some(front) = new.get_mut(..len) {
        front.copy_from_slice(self.filled());
      }
      self.exchange(Some(new));
    } else if let Some(buffer) = &mut self.buffer {
      buffer.copy_within(content, 0);
    }
    (self.start, self.end) = (0, len);
  }

  /// Lets the memory go, and the content with it.
  fn release(&mut self) {
    self.exchange(None);
    (self.start, self.end) = (0, 0);
  }

  /// Takes a buffer for its own, or none, and lets the old one go: to the thread, if it was lent.
  fn exchange(&mut self, new: Option<Box<[u8]>>) {
    let old = mem::replace(&mut self.buffer, new);
    if mem::replace(&mut self.is_lent, false)
      && let Some(old) = old
    {
      give_back(old);
    }
  }
}

impl Drop for Window {
  fn drop(&mut self) {
    self.release();
  }
}

impl fmt::Debug for Window {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Window")
      .field("len", &self.len())
      .field("capacity", &self.capacity())
      .finish()
  }
}

#[cfg(test)]
mod tests;
