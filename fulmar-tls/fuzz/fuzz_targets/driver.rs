//! Fuzz: a driver that breaks the contract of the window between two calls.
//!
//! rustls keeps offsets into the window, and indexing with them panics when the
//! window is not what it was. The checks of `RecordIo` have to refuse such a
//! window first. So this run asks for nothing but a typed answer.
#![no_main]

#[path = "../common.rs"]
mod common;

use common::{Choices, SESSIONS};
use fulmar_tls::{AdvanceRefused, RxBuf, VecRx, harness::Manager};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};

/// A window that is moved wrongly.
struct Careless(VecRx);

impl RxBuf for Careless {
  fn window(&mut self) -> &mut [u8] {
    self.0.window()
  }

  fn advance(&mut self, n: usize) -> Result<(), AdvanceRefused> {
    self.0.advance(n)
  }

  fn eof(&self) -> bool {
    self.0.eof()
  }
}

impl Manager for Careless {
  fn receive(&mut self, bytes: &[u8]) {
    self.0.receive(bytes);
  }

  fn finish(&mut self) {
    self.0.finish();
  }

  fn rearrange(&mut self, choice: u32) {
    let len = self.0.window().len();
    let number = (choice >> 8) as usize;
    match choice % 8 {
      // The front is lost, or the end.
      0 => {
        let _ = self.0.advance(number % (len + 1));
      }
      1 => {
        let kept = self.0.window()[..number % (len + 1)].to_vec();
        self.0 = VecRx::new();
        self.0.extend_from_slice(&kept);
      }
      // A byte changes, wherever it is.
      2 | 3 if len != 0 => self.0.window()[number % len] ^= (choice >> 3) as u8 | 1,
      // Bytes that nobody received.
      4 => self.0.extend_from_slice(&vec![0x17; number % 100]),
      // Another window of the same length.
      5 => self.0.window().fill(0x16),
      _ => self.0.rearrange(choice),
    }
  }
}

fuzz_target!(|data: &[u8]| {
  let mut u = Unstructured::new(data);
  if let Ok(session) = u.choose(&SESSIONS) {
    let mut window = Careless(VecRx::new());
    let _ = session.play(session.wire(), &mut window, &mut Choices(&mut u));
  }
});
