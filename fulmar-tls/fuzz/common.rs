//! What the targets share: the recorded sessions, and a script that takes its
//! decisions from the fuzzer.

use fulmar_tls::{
  harness::{Script, Session},
  rustls_ring::DEFAULT_PROVIDER,
};
use libfuzzer_sys::arbitrary::Unstructured;
use std::sync::LazyLock;

/// Recorded once in each process.
pub static SESSIONS: LazyLock<Vec<Session>> =
  LazyLock::new(|| Session::record_all(&DEFAULT_PROVIDER).expect("the servers can be recorded"));

/// Decides as the input says, and in the simplest way once that has ended.
#[derive(Debug)]
pub struct Choices<'a, 'b>(pub &'a mut Unstructured<'b>);

impl Choices<'_, '_> {
  fn up_to(&mut self, most: usize) -> usize {
    self.0.int_in_range(0..=most).unwrap_or(0)
  }
}

impl Script for Choices<'_, '_> {
  fn receive(&mut self, missing: Option<usize>, left: usize) -> usize {
    match self.up_to(4) {
      0 => left,
      1 => missing.unwrap_or(1),
      2 => self.up_to(16),
      _ => self.up_to(3_000),
    }
  }

  fn consume(&mut self, len: usize) -> usize {
    match self.up_to(2) {
      0 => len,
      1 => 0,
      _ => self.up_to(len),
    }
  }

  fn rearrange(&mut self) -> Option<u32> {
    (self.up_to(3) == 1).then(|| self.0.arbitrary().unwrap_or(0))
  }
}
