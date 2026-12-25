use super::*;
use proptest::{collection::vec, prelude::*};
use std::{cell::RefCell, sync::mpsc, thread};

thread_local! {
  /// How many bytes the windows of this thread have moved.
  pub(super) static MOVED: Cell<usize> = const { Cell::new(0) };
}

/// Bytes that count on, so one that is lost, or comes twice, or changes its place, shows.
fn counting(from: usize, len: usize) -> Vec<u8> {
  (from..from + len).map(|at| (at % 251) as u8).collect()
}

/// What every window keeps to, whatever was done to it.
fn check_state(window: &Window) {
  let capacity = window.capacity();
  assert!(window.start <= window.end && window.end <= capacity);
  assert!(capacity == 0 || SIZES.contains(&capacity), "{capacity}");
  assert!(!window.is_lent || capacity == LENT);
}

/// Offers room, writes `bytes` into it as far as they fit, and gives the whole offer as it is then.
fn offer(window: &mut Window, bytes: &[u8]) -> Vec<u8> {
  let spare = window.spare();
  let len = bytes.len().min(spare.len());
  spare[..len].copy_from_slice(&bytes[..len]);
  let spare = spare.to_vec();
  assert!(spare.len() >= LEAST || window.capacity() == Window::LARGEST);
  spare
}

/// Receives all of `bytes`, in as many rounds as it takes. The window has to have the room.
fn receive(window: &mut Window, mut bytes: &[u8]) {
  while !bytes.is_empty() {
    let len = offer(window, bytes).len().min(bytes.len());
    assert!(len > 0, "the window is full");
    window.commit(len);
    bytes = &bytes[len..];
  }
}

/// A window with a buffer of its own of `size` bytes, and `len` bytes of content at its front.
fn own(size: usize, len: usize) -> Window {
  let mut window = Window::new();
  let bytes = counting(0, len);
  let (first, rest) = bytes.split_at(len.min(LENT));
  receive(&mut window, first);
  window.settle();
  receive(&mut window, rest);
  assert_eq!((window.capacity(), window.start), (size, 0));
  assert!(!window.is_lent);
  window
}

#[derive(Clone, Debug)]
enum Op {
  /// Offers room and writes so many bytes.
  Spare(usize),
  /// Commits so many, whatever was offered and written.
  Commit(usize),
  Consume(usize),
  Settle,
  /// Goes to another thread and comes back. There it settles, or offers room.
  OtherThread(bool),
}

/// Few bytes, about the least room, about a record of TLS, about a whole buffer, and far too many.
fn amount() -> impl Strategy<Value = usize> {
  prop_oneof![
    3 => 0..40usize,
    3 => LEAST - 3..LEAST + 4,
    3 => 16_000..17_000usize,
    2 => 60_000..70_000usize,
    1 => Just(usize::MAX),
  ]
}

fn op() -> impl Strategy<Value = Op> {
  prop_oneof![
    6 => amount().prop_map(Op::Spare),
    6 => amount().prop_map(Op::Commit),
    4 => amount().prop_map(Op::Consume),
    2 => Just(Op::Settle),
    1 => any::<bool>().prop_map(Op::OtherThread),
  ]
}

proptest! {
  #[test]
  fn a_window_is_a_vec(ops in vec(op(), 0..60)) {
    let mut window = Window::new();
    let mut plain = Vec::new();
    // What the last `spare` offered, as long as it can be committed.
    let mut offered = Vec::new();
    let mut written = 0;
    for op in ops {
      match op {
        Op::Spare(len) => {
          let bytes = counting(written, len.min(LENT));
          written += bytes.len();
          offered = offer(&mut window, &bytes);
        }
        Op::Commit(len) => {
          window.commit(len);
          plain.extend_from_slice(&offered[..len.min(offered.len())]);
          offered.clear();
        }
        Op::Consume(len) => {
          window.consume(len);
          plain.drain(..len.min(plain.len()));
        }
        Op::Settle => {
          window.settle();
          offered.clear();
        }
        Op::OtherThread(settles) => {
          let there = thread::spawn(move || {
            let mut offered = Vec::new();
            if settles {
              window.settle();
            } else {
              offered = window.spare().to_vec();
            }
            (window, offered)
          });
          (window, offered) = there.join().unwrap();
        }
      }
      check_state(&window);
      assert_eq!(window.len(), plain.len());
      assert_eq!(window.is_empty(), plain.is_empty());
      assert!(window.filled() == plain, "the content is another");
      assert!(window.filled_mut() == plain);
    }
  }
}

/// What is done to one of several windows.
#[derive(Clone, Debug)]
enum Turn {
  Receive(usize),
  Consume(usize),
  Settle,
  Replace,
}

fn turn() -> impl Strategy<Value = Turn> {
  prop_oneof![
    6 => amount().prop_map(Turn::Receive),
    3 => amount().prop_map(Turn::Consume),
    3 => Just(Turn::Settle),
    1 => Just(Turn::Replace),
  ]
}

/// A thread that does what it is told to the windows that it is sent, and sends them back.
fn worker() -> (mpsc::Sender<(Window, Turn, u8)>, mpsc::Receiver<Window>) {
  let (jobs, inbox) = mpsc::channel::<(Window, Turn, u8)>();
  let (outbox, done) = mpsc::channel();
  thread::spawn(move || {
    for (mut window, turn, kind) in inbox {
      match turn {
        Turn::Receive(len) => {
          let spare = window.spare();
          let len = len.min(spare.len());
          spare[..len].fill(kind);
          window.commit(len);
        }
        Turn::Consume(len) => window.consume(len),
        Turn::Settle => window.settle(),
        Turn::Replace => window = Window::new(),
      }
      outbox.send(window).unwrap();
    }
  });
  (jobs, done)
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(64))]

  #[test]
  fn no_two_windows_share_a_buffer(turns in vec((0..8usize, 0..2usize, turn()), 0..80)) {
    let workers = [worker(), worker()];
    let mut windows: [Window; 8] = Default::default();
    let mut lens = [0usize; 8];
    for (at, thread, turn) in turns {
      let window = mem::take(&mut windows[at]);
      let (jobs, done) = &workers[thread];
      jobs.send((window, turn.clone(), at as u8 + 1)).unwrap();
      windows[at] = done.recv().unwrap();
      lens[at] = match turn {
        // All that was to come has come, or the window has no room any more.
        Turn::Receive(len) => {
          let more = windows[at].len() - lens[at];
          let is_full = windows[at].end == windows[at].capacity();
          assert!(more == len || (more < len && is_full));
          lens[at] + more
        }
        Turn::Consume(len) => lens[at] - len.min(lens[at]),
        Turn::Settle => lens[at],
        Turn::Replace => 0,
      };

      let mut places = Vec::new();
      for (at, window) in windows.iter().enumerate() {
        check_state(window);
        assert_eq!(window.len(), lens[at]);
        let is_mine = |&byte: &u8| usize::from(byte) == at + 1;
        assert!(window.filled().iter().all(is_mine), "a byte of another window");
        places.extend(window.buffer.as_ref().map(|buffer| buffer.as_ptr_range()));
      }
      places.sort_by_key(|place| place.start);
      let mut pairs = places.windows(2);
      assert!(pairs.all(|pair| pair[0].end <= pair[1].start), "two buffers overlap");
    }
  }
}

/// How many buffers this thread keeps.
fn kept() -> usize {
  BUFFERS.with(|buffers| {
    let list = buffers.take();
    let count = list.iter().flatten().count();
    buffers.set(list);
    count
  })
}

/// Runs `test` on a thread of its own, whose list of buffers is empty.
fn on_a_new_thread(test: impl FnOnce() + Send + 'static) {
  thread::spawn(test).join().unwrap();
}

const MARKER: u8 = 0xA5;

/// Fills as many buffers as the thread keeps with the marker.
fn mark_the_kept() {
  let mut windows = [const { Window::new() }; KEPT];
  for window in &mut windows {
    window.spare().fill(MARKER);
  }
  drop(windows);
  assert_eq!(kept(), KEPT);
}

#[test]
fn old_bytes_never_become_content() {
  on_a_new_thread(|| {
    mark_the_kept();
    // The marker is where a wrong commit would find it.
    let mut window = Window::new();
    assert!(window.spare().iter().all(|&byte| byte == MARKER));
    drop(window);

    // Without a `spare`, for a window without memory and for one with content.
    let mut window = Window::new();
    window.commit(100);
    assert!(window.is_empty());
    receive(&mut window, &[1; 10]);
    window.commit(100);
    assert_eq!(window.filled(), [1; 10]);

    // After `settle`, with content and without.
    window.spare();
    window.settle();
    window.commit(100);
    assert_eq!(window.filled(), [1; 10]);
    window.consume(10);
    window.spare();
    window.settle();
    window.commit(100);
    assert!(window.is_empty());

    // Twice, also with a `consume` in between.
    offer(&mut window, &[2; 10]);
    window.commit(10);
    window.commit(100);
    assert_eq!(window.filled(), [2; 10]);
    window.consume(4);
    window.commit(100);
    assert_eq!(window.filled(), [2; 6]);
    drop(window);

    // Too much, after all of the offer was written.
    let mut window = Window::new();
    window.spare().fill(3);
    for _ in 0..2 {
      window.commit(usize::MAX);
      assert_eq!(window.len(), LENT);
      assert!(window.filled().iter().all(|&byte| byte == 3));
    }
  });
}

#[test]
fn each_size_at_its_edges() {
  for (size, next) in SIZES.into_iter().zip(SIZES.into_iter().skip(1)) {
    let most = size - LEAST;
    for (len, expected) in [(most - 1, size), (most, size), (most + 1, next)] {
      let bytes = counting(0, len);
      let mut window = Window::new();
      receive(&mut window, &bytes);
      assert!(window.is_lent && window.capacity() == LENT);
      window.settle();
      assert_eq!(window.capacity(), expected, "{len}");
      assert!(!window.is_lent && window.filled() == bytes);

      // It has the room that it was made for, and nothing moves for that.
      let place = window.filled().as_ptr();
      assert_eq!(window.spare().len(), expected - len);
      assert_eq!(window.capacity(), expected);
      assert_eq!(window.filled().as_ptr(), place);

      // One byte more in it, and the room behind it is just enough or too little.
      offer(&mut window, &[9]);
      window.commit(1);
      assert!(window.spare().len() >= LEAST);
      let is_too_little = expected - len - 1 < LEAST;
      assert_eq!(window.capacity() > expected, is_too_little, "{len}");
      assert!(window.filled()[..len] == bytes && window.filled()[len..] == [9]);
    }
  }

  // The largest size, up to its last byte.
  let mut window = Window::new();
  let bytes = counting(0, Window::LARGEST);
  receive(&mut window, &bytes);
  assert!(window.filled() == bytes);
  assert!(window.spare().is_empty());
  window.commit(1);
  assert_eq!(window.len(), Window::LARGEST);
  window.consume(1);
  assert_eq!(window.spare().len(), 1);
  offer(&mut window, &[9]);
  window.commit(1);
  assert!(window.filled()[..Window::LARGEST - 1] == bytes[1..]);
  assert_eq!(window.filled().last(), Some(&9));
  window.settle();
  assert_eq!(window.len(), Window::LARGEST);
  assert_eq!(window.capacity(), Window::LARGEST);
}

#[test]
fn a_filled_window_grows_and_a_gap_closes() {
  let [small, second, .., largest] = SIZES;

  // Its own buffer, and a read has filled it: the next size, although closing the gap would do.
  let mut window = own(small, LEAST);
  receive(&mut window, &counting(LEAST, small - LEAST));
  window.consume(LEAST + 10);
  window.spare();
  assert_eq!((window.capacity(), window.start), (second, 0));
  assert!(window.filled() == counting(LEAST + 10, small - LEAST - 10));

  // Its own buffer, and the last read has not filled it: the gap closes.
  let mut window = own(small, LEAST);
  receive(&mut window, &counting(LEAST, 100));
  window.consume(200);
  assert_eq!(window.spare().len(), small - LEAST + 100);
  assert_eq!((window.capacity(), window.start), (small, 0));
  assert!(window.filled() == counting(200, LEAST - 100));

  // The same without enough of a gap: the next size.
  let mut window = own(small, LEAST);
  receive(&mut window, &counting(LEAST, 100));
  window.consume(99);
  window.spare();
  assert_eq!((window.capacity(), window.start), (second, 0));
  assert!(window.filled() == counting(99, LEAST + 1));

  // A thread's buffer that a read has filled: the gap closes, and it stays the thread's.
  let mut window = Window::new();
  receive(&mut window, &counting(0, LENT));
  window.consume(LEAST);
  assert_eq!(window.spare().len(), LEAST);
  assert!(window.is_lent && window.start == 0);
  assert!(window.filled() == counting(LEAST, LENT - LEAST));
  // Without enough of a gap the content goes into the largest size, and the thread has its buffer.
  let before = kept();
  receive(&mut window, &counting(LENT, LEAST));
  window.consume(LEAST - 1);
  window.spare();
  assert!(!window.is_lent && window.capacity() == largest);
  assert_eq!(kept(), before + 1);
  assert!(window.filled() == counting(2 * LEAST - 1, LENT - LEAST + 1));

  // Its own buffer of 68 KiB that a read has filled does not grow if closing the gap does.
  let mut window = own(LENT, LENT - LEAST);
  receive(&mut window, &counting(LENT - LEAST, LEAST));
  window.consume(LEAST);
  window.spare();
  assert_eq!((window.capacity(), window.start), (LENT, 0));

  // The largest size closes whatever gap there is.
  let mut window = own(largest, largest);
  window.consume(5);
  assert_eq!(window.spare().len(), 5);
  assert!(window.filled() == counting(5, largest - 5));
}

#[test]
fn content_that_stands_at_the_front_does_not_move() {
  // The largest size, and less than 4 KiB to spare. A peer that sends byte by byte asks for room
  // with each of them.
  let mut window = own(Window::LARGEST, Window::LARGEST - 100);
  let moved = MOVED.get();
  for _ in 0..100 {
    offer(&mut window, &[9]);
    window.commit(1);
  }
  assert_eq!(window.len(), Window::LARGEST);
  assert_eq!(MOVED.get(), moved);

  // A gap closes, and once.
  window.consume(1);
  for _ in 0..2 {
    assert_eq!(window.spare().len(), 1);
    assert_eq!(MOVED.get() - moved, Window::LARGEST - 1);
  }
}

#[test]
fn a_thread_keeps_four() {
  on_a_new_thread(|| {
    assert_eq!(kept(), 0);
    let mut windows = [const { Window::new() }; KEPT + 2];
    for window in &mut windows {
      window.spare();
    }
    assert_eq!(kept(), 0);
    for (at, window) in windows.iter_mut().enumerate() {
      window.settle();
      assert_eq!(kept(), (at + 1).min(KEPT));
    }
    // They are lent again, and a dropped window gives its buffer back as well.
    windows[0].spare();
    windows[1].spare();
    assert_eq!(kept(), KEPT - 2);
    drop(windows);
    assert_eq!(kept(), KEPT);
  });
}

#[test]
fn a_buffer_moves_with_its_window() {
  on_a_new_thread(|| {
    let mut window = Window::new();
    receive(&mut window, &[7; 100]);
    // The other thread gets the buffer, and this one does not miss it.
    let there = thread::spawn(move || {
      window.settle();
      assert_eq!(kept(), 1);
      window
    });
    let window = there.join().unwrap();
    assert_eq!(window.filled(), [7; 100]);
    assert_eq!(kept(), 0);
  });
}

/// Uses its window once more while its thread ends.
struct Late(Window);

impl Drop for Late {
  fn drop(&mut self) {
    receive(&mut self.0, &[1; 5_000]);
    self.0.settle();
    receive(&mut self.0, &[1; 5_000]);
    assert!(self.0.filled() == [1; 10_000]);
  }
}

#[test]
fn nothing_panics_when_a_thread_ends() {
  thread_local! {
    static LATE: RefCell<Option<Late>> = const { RefCell::new(None) };
  }
  // The destructors of a thread run in the order of the first uses, or in the reverse one. So each
  // of the two comes first once.
  for buffers_first in [false, true] {
    on_a_new_thread(move || {
      let mut window = Window::new();
      if buffers_first {
        window.spare();
      }
      LATE.with_borrow_mut(|late| *late = Some(Late(Window::new())));
      window.spare();
    });
  }
}

#[test]
fn an_idle_window_has_no_memory() {
  assert_eq!(Window::new().capacity(), 0);
  // A buffer of the thread, used and not used.
  let mut window = Window::new();
  window.spare();
  window.settle();
  assert_eq!(window.capacity(), 0);
  receive(&mut window, &[1; 100]);
  window.consume(100);
  assert_eq!(window.capacity(), LENT);
  window.settle();
  assert_eq!(window.capacity(), 0);
  // One of its own.
  let mut window = own(SIZES[0], 100);
  window.consume(usize::MAX);
  assert_eq!(window.capacity(), SIZES[0]);
  window.settle();
  assert_eq!(window.capacity(), 0);
  // An empty one takes the thread's buffer for its next read, whatever it had.
  let mut window = own(SIZES[0], 100);
  window.consume(100);
  window.spare();
  assert!(window.is_lent && window.capacity() == LENT);
}

#[test]
fn a_window_prints_no_byte() {
  let mut window = Window::new();
  receive(&mut window, b"a secret");
  let printed = format!("{window:?}");
  assert_eq!(printed, "Window { len: 8, capacity: 69632 }");
}

#[test]
fn sizes() {
  assert!(size_of::<Window>() <= 5 * size_of::<usize>());
}

/// One answer of 500 KB over TLS 1.3: a head of 300 bytes, and records of 16 KiB, which have 22
/// bytes more each. Every record is used up as soon as it is whole.
///
/// `arriving`: how many bytes come between two polls. The result is the number of polls and of
/// reads, how many bytes the window has moved, and the largest buffer of its own between two polls.
fn receive_an_answer(arriving: usize) -> (usize, usize, usize, usize) {
  let mut left = 500_300usize;
  let mut ends = Vec::new();
  let mut total = 0;
  while left > 0 {
    let len = left.min(16_384);
    total += len + 22;
    ends.push(total);
    left -= len;
  }

  let mut window = Window::new();
  let (mut got, mut sent, mut used) = (0, 0, 0);
  let (mut polls, mut reads, mut largest) = (0, 0, 0);
  let moved = MOVED.get();
  while got < total {
    polls += 1;
    sent = (sent + arriving).min(total);
    loop {
      let room = window.spare().len();
      let len = room.min(sent - got);
      if len == 0 {
        break;
      }
      offer(&mut window, &counting(got, len));
      window.commit(len);
      reads += 1;
      got += len;
      let end = ends.iter().rev().find(|&&end| end <= got);
      let whole = end.map_or(0, |end| end - used);
      assert!(window.filled()[..whole] == counting(used, whole));
      window.consume(whole);
      used += whole;
      if len < room {
        break;
      }
    }
    window.settle();
    largest = largest.max(window.capacity());
  }
  assert!(window.is_empty());
  (polls, reads, MOVED.get() - moved, largest)
}

#[test]
fn the_model_was_right() {
  for (arriving, expected) in [
    (1_448, (346, 346, 22_442, 20_480)),
    (4_344, (116, 116, 64_434, 20_480)),
    (8_688, (58, 62, 37_692, 69_632)),
    (16_384, (31, 39, 48_558, 69_632)),
    (32_768, (16, 24, 48_536, 69_632)),
    (65_536, (8, 16, 48_492, 69_632)),
    (131_072, (4, 12, 48_404, 69_632)),
    (500_982, (1, 8, 28_056, 0)),
  ] {
    assert_eq!(receive_an_answer(arriving), expected, "{arriving}");
  }
}
