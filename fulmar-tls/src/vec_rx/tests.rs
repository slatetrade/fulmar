use super::*;
use std::{format, vec};

#[test]
fn an_advance_past_the_window_changes_nothing() {
  let mut rx = VecRx::new();
  rx.extend_from_slice(b"abc");
  assert_eq!(rx.advance(1), Ok(()));
  assert_eq!(rx.advance(3), Err(AdvanceRefused));
  assert_eq!(rx.advance(usize::MAX), Err(AdvanceRefused));
  assert_eq!(rx.window(), b"bc");
  assert_eq!(rx.advance(2), Ok(()));
  assert_eq!(rx.window(), b"");
  assert_eq!(rx.advance(0), Ok(()));
  assert_eq!(rx.advance(1), Err(AdvanceRefused));
}

/// The space in front of the window is used again, so a connection that keeps up
/// needs no more room than its largest window.
#[test]
fn a_window_that_keeps_moving_does_not_grow() {
  let mut rx = VecRx::new();
  rx.extend_from_slice(&[1; 1_000]);
  let capacity = rx.bytes.capacity();
  for turn in 0..100u8 {
    rx.advance(600).unwrap();
    rx.extend_from_slice(&[turn; 600]);
    assert_eq!(rx.window().len(), 1_000);
    assert_eq!(rx.window()[400..], [turn; 600]);
    assert_eq!(rx.bytes.capacity(), capacity);
  }
}

#[test]
fn compacting_keeps_the_window() {
  let mut rx = VecRx::new();
  rx.extend_from_slice(b"0123456789");
  rx.advance(4).unwrap();
  rx.compact();
  assert_eq!(rx.head, 0);
  assert_eq!(rx.window(), b"456789");
}

#[test]
fn debug_prints_no_byte() {
  let mut rx = VecRx {
    bytes: vec![0xab; 9],
    head: 2,
    eof: false,
  };
  rx.set_eof();
  assert!(rx.eof());
  let capacity = rx.bytes.capacity();
  assert_eq!(
    format!("{rx:?}"),
    format!("VecRx {{ head: 2, len: 9, capacity: {capacity}, eof: true }}")
  );
}

#[cfg(feature = "std")]
#[test]
fn filling_from_a_reader() {
  use std::io::{self, Read};

  /// Returns two short reads, then an error, and then the end.
  struct Source(u8);

  impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
      self.0 += 1;
      match self.0 {
        1 | 2 => {
          assert_eq!(buf.len(), READ);
          buf[..3].copy_from_slice(&[self.0; 3]);
          Ok(3)
        }
        3 => Err(io::ErrorKind::WouldBlock.into()),
        _ => Ok(0),
      }
    }
  }

  let mut rx = VecRx::new();
  let mut source = Source(0);
  assert_eq!(rx.fill_from(&mut source).unwrap(), 3);
  assert_eq!(rx.fill_from(&mut source).unwrap(), 3);
  assert_eq!(rx.window(), [1, 1, 1, 2, 2, 2]);
  let error = rx.fill_from(&mut source).unwrap_err();
  assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
  assert_eq!(rx.window().len(), 6);
  assert!(!rx.eof());
  assert_eq!(rx.fill_from(&mut source).unwrap(), 0);
  assert_eq!(rx.window().len(), 6);
  assert!(rx.eof());
}
