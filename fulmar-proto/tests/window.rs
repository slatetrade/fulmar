//! Recorded TLS servers, played to a client whose receive window is a [`Window`].
//!
//! The harness cuts what each server has sent at every byte, and moves the window and uses up its
//! plaintext at arbitrary moments. The plaintext, and what the client sends, must not depend on
//! that.

use fulmar_proto::buf::Window;
use fulmar_tls::{
  AdvanceRefused, RxBuf,
  harness::{self, Manager, Session},
  rustls_ring::DEFAULT_PROVIDER,
};
use std::{collections::VecDeque, mem, thread};

/// A window, and what plays the socket behind it: bytes that have arrived and that nobody has read.
#[derive(Default)]
struct Bench {
  window: Window,
  socket: VecDeque<u8>,
  /// Whether the server has closed its side behind these bytes.
  has_ended: bool,
}

impl Bench {
  /// Reads until the socket is empty or the window is full.
  fn read(&mut self) {
    loop {
      let spare = self.window.spare();
      let len = spare.len().min(self.socket.len());
      if len == 0 {
        return;
      }
      for (to, byte) in spare.iter_mut().zip(self.socket.drain(..len)) {
        *to = byte;
      }
      self.window.commit(len);
    }
  }
}

impl RxBuf for Bench {
  fn window(&mut self) -> &mut [u8] {
    self.window.filled_mut()
  }

  fn advance(&mut self, n: usize) -> Result<(), AdvanceRefused> {
    if n > self.window.len() {
      return Err(AdvanceRefused);
    }
    self.window.consume(n);
    Ok(())
  }

  fn eof(&self) -> bool {
    self.has_ended && self.socket.is_empty()
  }
}

impl Manager for Bench {
  fn receive(&mut self, bytes: &[u8]) {
    self.socket.extend(bytes);
    self.read();
  }

  fn finish(&mut self) {
    self.has_ended = true;
    self.read();
  }

  fn rearrange(&mut self, choice: u32) {
    match choice % 16 {
      // The end of a poll, on this thread or on another one that has taken the connection over.
      0 => {
        let mut window = mem::take(&mut self.window);
        let there = thread::spawn(move || {
          window.settle();
          window
        });
        self.window = there.join().unwrap();
      }
      1..=5 => self.window.settle(),
      // Room is offered, and nothing is read.
      6..=10 => {
        self.window.spare();
      }
      // Another connection uses the buffers of this thread.
      _ => {
        let mut other = Window::new();
        let spare = other.spare();
        spare.fill(0xCC);
        let len = spare.len();
        other.commit(len);
      }
    }
  }
}

#[test]
fn gate_2() {
  let sessions = Session::record_all(&DEFAULT_PROVIDER).unwrap();
  harness::check(&sessions, Bench::default).unwrap();
}
