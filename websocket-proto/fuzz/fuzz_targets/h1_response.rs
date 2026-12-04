//! Fuzz: PendingClientHandshake::handle must never panic on arbitrary response
//! bytes (fixed deterministic nonce), and neither may reading the head it hands
//! over or formatting the outcome.
#![no_main]

use core::fmt::Write;
use libfuzzer_sys::fuzz_target;
use std::hint::black_box;
use websocket_proto::{
  h1_proto::HeadView,
  handshake::h1::{ClientHandshake, ClientOptions, ClientProgress},
};

struct ZeroRng;

impl rand_core::TryRng for ZeroRng {
  type Error = core::convert::Infallible;
  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    Ok(0)
  }
  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    Ok(0)
  }
  fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
    dest.fill(0);
    Ok(())
  }
}

fuzz_target!(|data: &[u8]| {
  let options = ClientOptions::new("example.com", "/").with_subprotocols(&["chat"]);
  let hs = ClientHandshake::new(options, &mut ZeroRng).expect("static options are valid");
  // The connection reads a response only for a handshake it opened.
  let mut request = [0u8; 512];
  let (_, mut hs) = hs
    .encode_request(&mut request)
    .map_err(|(_, error)| error)
    .expect("static options encode");
  let outcome = hs.handle(data);
  // The hand-written `Debug` runs under arbitrary bytes, and what it formats
  // goes nowhere.
  let _ = write!(Sink, "{outcome:?}");
  // Every outcome that consumed a head says how far it reached, and that can
  // never be past what was offered. The head it hands over is read in full.
  match &outcome {
    Ok(ClientProgress::Complete { complete, head }) => {
      assert!(complete.consumed() <= data.len());
      walk(head);
    }
    Ok(ClientProgress::Interim { head, consumed, .. })
    | Ok(ClientProgress::Refused { head, consumed, .. }) => {
      assert!(*consumed <= data.len());
      walk(head);
    }
    _ => {}
  }
});

/// A `fmt::Write` that reads every byte it is given and keeps none.
struct Sink;

impl Write for Sink {
  fn write_str(&mut self, text: &str) -> core::fmt::Result {
    black_box(text.bytes().fold(0u8, |sum, byte| sum.wrapping_add(byte)));
    Ok(())
  }
}

/// Touches each name and each value of the head, so the view the outcome handed
/// over is read under the sanitizers.
fn walk(head: &HeadView<'_>) {
  for (name, value) in head.headers() {
    black_box(
      name
        .bytes()
        .chain(value.iter().copied())
        .fold(0u8, |sum, byte| sum.wrapping_add(byte)),
    );
  }
}
