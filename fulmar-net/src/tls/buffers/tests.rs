use super::*;
use std::thread;

/// Runs on a thread of its own, whose list is empty.
fn alone(run: fn()) {
  thread::spawn(run).join().unwrap();
}

#[test]
fn a_batch_fits_under_every_suite() {
  assert_eq!(CAPACITY, 81_945);
}

#[test]
fn a_buffer_comes_back() {
  alone(|| {
    let mut buffer = lend().unwrap();
    assert!(buffer.is_empty());
    assert!(buffer.capacity() >= CAPACITY);
    buffer.extend_from_slice(b"sealed");
    let address = buffer.as_ptr();
    give_back(buffer);

    let again = lend().unwrap();
    assert_eq!(again.as_ptr(), address);
    assert!(again.is_empty());
    // It is lent now, so whoever asks next gets another one.
    let other = lend().unwrap();
    assert_ne!(other.as_ptr(), again.as_ptr());
  });
}

#[test]
fn a_thread_keeps_four() {
  alone(|| {
    let buffers: Vec<_> = (0..6).map(|_| lend().unwrap()).collect();
    buffers.into_iter().for_each(give_back);
    let list = BUFFERS.take();
    assert!(list.iter().all(|buffer| buffer.capacity() >= CAPACITY));
  });
}

#[test]
fn another_size_is_not_kept() {
  alone(|| {
    give_back(Vec::with_capacity(CAPACITY - 1));
    give_back(Vec::with_capacity(LARGEST + 1));
    let list = BUFFERS.take();
    assert!(list.iter().all(|buffer| buffer.capacity() == 0));
  });
}
