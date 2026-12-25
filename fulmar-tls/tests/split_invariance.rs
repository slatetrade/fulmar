//! What a connection comes to does not depend on how its bytes arrive, on how
//! much of the plaintext is consumed at a time, or on where the window lies.
#![cfg(all(
  feature = "test-harness",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]

mod common;

use fulmar_tls::{
  RxBuf, VecRx,
  harness::{self, End, Manager, Pace, Random, Session},
};

#[test]
fn every_session_with_every_script() {
  for provider in common::providers() {
    let sessions = Session::record_all(&provider).unwrap();
    // Four conversations for each of the three record formats, once with a server
    // as the peer and once with a client.
    assert_eq!(sessions.len(), 24);
    harness::check(&sessions, VecRx::new).unwrap();
  }
}

/// A window whose moves lose what the contract says they keep.
struct Careless {
  rx: VecRx,
  /// What to do wrong at the next move.
  fault: fn(&mut VecRx),
}

impl RxBuf for Careless {
  fn window(&mut self) -> &mut [u8] {
    self.rx.window()
  }

  fn advance(&mut self, n: usize) -> Result<(), fulmar_tls::AdvanceRefused> {
    self.rx.advance(n)
  }

  fn eof(&self) -> bool {
    self.rx.eof()
  }
}

impl Manager for Careless {
  fn receive(&mut self, bytes: &[u8]) {
    self.rx.receive(bytes);
  }

  fn finish(&mut self) {
    self.rx.finish();
  }

  fn rearrange(&mut self, _: u32) {
    (self.fault)(&mut self.rx);
  }
}

/// The harness is only worth something if it notices a window that is wrong.
#[test]
fn a_window_that_breaks_the_contract_fails() {
  let faults: [fn(&mut VecRx); 4] = [
    // The front is advanced behind the connection's back.
    |rx| {
      let _ = rx.advance(1);
    },
    // A move that forgets the last byte.
    |rx| {
      let window = rx.window().to_vec();
      let mut moved = VecRx::new();
      moved.extend_from_slice(&window[..window.len().saturating_sub(1)]);
      *rx = moved;
    },
    // A byte that nobody received.
    |rx| rx.extend_from_slice(&[0]),
    // Another buffer of the same length.
    |rx| {
      let len = rx.window().len();
      let mut other = VecRx::new();
      other.extend_from_slice(&vec![0x17; len]);
      *rx = other;
    },
  ];
  for provider in common::providers() {
    let sessions = Session::record_all(&provider).unwrap();
    for (index, fault) in faults.into_iter().enumerate() {
      for session in &sessions {
        let noticed = (0..98).any(|seed| {
          let mut window = Careless {
            rx: VecRx::new(),
            fault,
          };
          session.check(&mut window, &mut Random::new(seed)).is_err()
        });
        assert!(noticed, "fault {index} in {}", session.name());
      }
    }
  }
}

/// Whatever is done to the bytes on their way, `RecordIo` accepts nothing that the
/// peer did not send, in the order in which it was sent.
#[test]
fn a_changed_wire_never_changes_the_plaintext() {
  for provider in common::providers() {
    for session in Session::record_all(&provider).unwrap() {
      // Dense at the front, where the handshake is, and then further apart.
      let positions = (0..600).chain((600..session.wire().len()).step_by(997));
      for at in positions.take_while(|at| *at < session.wire().len()) {
        let mut wire = session.wire().to_vec();
        wire[at] ^= 0x01;
        let outcome = session.play(&wire, &mut VecRx::new(), &mut Pace::Whole);
        assert!(
          session.plaintext().starts_with(&outcome.plaintext),
          "{} with byte {at} changed",
          session.name()
        );
        assert!(
          !matches!(outcome.end, End::Broken(_)),
          "{} with byte {at} changed: {:?}",
          session.name(),
          outcome.end
        );
      }
    }
  }
}

/// The same with a wire that ends early, or that lost a part in the middle.
#[test]
fn a_shortened_wire_never_changes_the_plaintext() {
  for provider in common::providers() {
    for session in Session::record_all(&provider).unwrap() {
      let wire = session.wire();
      for step in 0..30 {
        let from = wire.len() * step / 30;
        for lost in [1, 5, 24, 300, wire.len()] {
          let mut short = wire[..from].to_vec();
          short.extend_from_slice(wire.get(from + lost..).unwrap_or_default());
          let outcome = session.play(&short, &mut VecRx::new(), &mut Random::new(step as u64));
          assert!(
            session.plaintext().starts_with(&outcome.plaintext),
            "{} without {lost} bytes at {from}",
            session.name()
          );
          assert!(!matches!(outcome.end, End::Broken(_)));
        }
      }
    }
  }
}
