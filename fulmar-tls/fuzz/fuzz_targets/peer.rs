//! Fuzz: a peer, server or client, whose bytes were changed on their way, and a
//! driver that cuts them, consumes and moves its window as it likes.
//!
//! `RecordIo` may refuse, with a typed error. It never panics, and never hands out
//! a byte that the peer did not send, or one out of its order.
#![no_main]

#[path = "../common.rs"]
mod common;

use common::{Choices, SESSIONS};
use fulmar_tls::{VecRx, harness::End};
use libfuzzer_sys::{
  arbitrary::{Result, Unstructured},
  fuzz_target,
};

fuzz_target!(|data: &[u8]| {
  let mut u = Unstructured::new(data);
  let _ = run(&mut u);
});

fn run(u: &mut Unstructured<'_>) -> Result<()> {
  let session = u.choose(&SESSIONS)?;
  let mut wire = session.wire().to_vec();
  for _ in 0..u.int_in_range(0..=3)? {
    edit(&mut wire, u)?;
  }

  let outcome = session.play(&wire, &mut VecRx::new(), &mut Choices(u));
  assert!(
    session.plaintext().starts_with(&outcome.plaintext),
    "{} handed out something else than was sent",
    session.name()
  );
  assert!(
    !matches!(outcome.end, End::Broken(_)),
    "{}: {:?}",
    session.name(),
    outcome.end
  );
  Ok(())
}

/// Changes, loses, inserts or repeats some bytes.
fn edit(wire: &mut Vec<u8>, u: &mut Unstructured<'_>) -> Result<()> {
  if wire.is_empty() {
    return Ok(());
  }
  let at = u.choose_index(wire.len())?;
  let end = (at + u.int_in_range(1..=64)?).min(wire.len());
  match u.int_in_range(0..=4)? {
    0 => wire[at] ^= u.int_in_range(1..=255)?,
    1 => wire.truncate(at),
    2 => drop(wire.drain(at..end)),
    3 => {
      let bytes = u.bytes(u.len().min(end - at))?.to_vec();
      drop(wire.splice(at..at, bytes));
    }
    _ => {
      let again = wire[at..end].to_vec();
      drop(wire.splice(at..at, again));
    }
  }
  Ok(())
}
