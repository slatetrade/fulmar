use super::*;
use crate::vec_rx::VecRx;
use proptest::prelude::*;
use std::{format, vec, vec::Vec};

fn window(bytes: &[u8]) -> VecRx {
  let mut rx = VecRx::new();
  rx.extend_from_slice(bytes);
  rx
}

proptest! {
  /// A plan is carried out as it says, or refused when it does not lie in the
  /// window. The cursor makes none of the second kind.
  #[test]
  fn a_plan_is_carried_out_or_refused(
    len in 0usize..50,
    shift in prop::option::of((0usize..60, 0usize..60, 0usize..60, any::<bool>())),
    advance in 0usize..60,
  ) {
    let bytes: Vec<u8> = (0..len as u8).collect();
    let mut rx = window(&bytes);
    let mut expected = bytes.clone();
    let mut refused = None;
    let shift = shift.map(|(start, end, count, to_end)| {
      let span = Span { start, end, count };
      if start > end || end > len || count > end - start {
        refused = Some(Refusal::WindowShrunk(WindowShrunk::new(end, len)));
      } else if to_end {
        expected[end - count..end].copy_from_slice(&bytes[start..start + count]);
      } else {
        expected[start..start + count].copy_from_slice(&bytes[end - count..end]);
      }
      if to_end { Shift::ToEnd(span) } else { Shift::ToFront(span) }
    });
    if refused.is_none() && advance > len {
      refused = Some(Refusal::AdvanceRefused);
    }

    let result = apply(&mut rx, Plan { shift, advance });
    match refused {
      Some(refusal) => assert_eq!(result, Err(refusal)),
      None => {
        assert_eq!(result, Ok(()));
        assert_eq!(rx.window(), &expected[advance..]);
      }
    }
  }

  /// A passthrough is its window, however that arrives and is consumed.
  #[test]
  fn a_passthrough_is_its_window(steps in prop::collection::vec((0usize..20, 0usize..20), 0..40)) {
    let mut io = RecordIo::passthrough();
    let mut rx = VecRx::new();
    let mut out = Vec::new();
    let mut expected: Vec<u8> = Vec::new();
    let mut next = 0u8;
    for (received, consumed) in steps {
      let bytes: Vec<u8> = (0..received).map(|_| { next = next.wrapping_add(1); next }).collect();
      rx.extend_from_slice(&bytes);
      expected.extend_from_slice(&bytes);
      let event = if received == 0 {
        RxEvent::NeedInput(NeedInput::new(None))
      } else {
        RxEvent::Plaintext
      };
      assert_eq!(io.process(&mut rx, &mut out), Ok(event));
      assert_eq!(io.plaintext_len(), expected.len());
      assert_eq!(io.plaintext_mut(&mut rx), expected);
      let consumed = consumed.min(expected.len());
      io.consume(&mut rx, consumed).unwrap();
      expected.drain(..consumed);
      assert_eq!(io.plaintext_mut(&mut rx), expected);
    }
    assert!(out.is_empty());
  }
}

#[test]
fn a_passthrough_answers_for_a_connection_without_tls() {
  let mut io = RecordIo::passthrough();
  let mut out = b"earlier".to_vec();
  assert_eq!(io.seal(&[b"plain"], &mut out), Ok(Sealed::Passthrough));
  assert_eq!(io.send_close_notify(&mut out), Ok(()));
  assert_eq!(io.refresh_keys(&mut out), Ok(()));
  assert_eq!(out, b"earlier");
  assert_eq!(io.alpn(), None);
  assert!(!io.is_handshaking());
  assert!(!io.peer_closed());
  assert_eq!(io.record_plaintext_limit(), None);
  // Every byte can be read by itself, whatever it looks like.
  let walked = io.plaintext_in(&[23, 3, 3, 0, 9, 1]);
  assert_eq!((walked.plaintext(), walked.wire_len()), (6, 6));
  assert_eq!(format!("{io:?}"), "Passthrough { len: 0, refused: None }");
}

#[test]
fn a_passthrough_ends_with_its_stream() {
  let mut io = RecordIo::passthrough();
  let mut out = Vec::new();
  let mut rx = window(b"last");
  rx.set_eof();
  assert_eq!(io.process(&mut rx, &mut out), Ok(RxEvent::Plaintext));
  io.consume(&mut rx, 1).unwrap();
  // What is left can still be read after the end.
  let end = Ok(RxEvent::Eof(Eof::Plain));
  assert_eq!(io.process(&mut rx, &mut out), end);
  assert_eq!(io.plaintext_mut(&mut rx), b"ast");
  io.consume(&mut rx, 3).unwrap();
  assert_eq!(io.process(&mut rx, &mut out), end);
}

/// Checks that `error` ended the receive side of `io` for good.
fn assert_refused(io: &mut RecordIo, error: RecordIoError) {
  let mut rx = window(&[0; 100]);
  assert_eq!(io.plaintext_len(), 0);
  assert!(io.plaintext_mut(&mut rx).is_empty());
  assert_eq!(io.process(&mut rx, &mut Vec::new()), Err(error.clone()));
  assert_eq!(io.consume(&mut rx, 0), Err(error));
}

#[test]
fn a_passthrough_refuses_a_shorter_window() {
  let mut io = RecordIo::passthrough();
  let mut rx = window(b"0123456789");
  assert_eq!(io.process(&mut rx, &mut Vec::new()), Ok(RxEvent::Plaintext));
  let error = RecordIoError::WindowShrunk(WindowShrunk::new(10, 7));
  let mut shorter = window(b"0123456");
  assert!(io.plaintext_mut(&mut shorter).is_empty());
  assert_eq!(io.consume(&mut shorter, 1), Err(error.clone()));
  assert_refused(&mut io, error);
}

#[test]
fn a_passthrough_refuses_to_consume_too_much() {
  let mut io = RecordIo::passthrough();
  let mut rx = window(b"0123456789");
  assert_eq!(io.process(&mut rx, &mut Vec::new()), Ok(RxEvent::Plaintext));
  // What arrived since the last `process` has not been handed out.
  rx.extend_from_slice(b"ab");
  let error = RecordIoError::ConsumeOverrun(ConsumeOverrun::new(11, 10));
  assert_eq!(io.consume(&mut rx, 11), Err(error.clone()));
  assert_refused(&mut io, error);
}

/// A buffer that says it advances, and does not.
struct Liar(Vec<u8>);

impl RxBuf for Liar {
  fn window(&mut self) -> &mut [u8] {
    &mut self.0
  }

  fn advance(&mut self, _: usize) -> Result<(), AdvanceRefused> {
    Ok(())
  }
}

/// A buffer that never advances, and says so.
struct Stubborn(Vec<u8>);

impl RxBuf for Stubborn {
  fn window(&mut self) -> &mut [u8] {
    &mut self.0
  }

  fn advance(&mut self, _: usize) -> Result<(), AdvanceRefused> {
    Err(AdvanceRefused)
  }
}

#[test]
fn a_buffer_that_does_not_advance_is_refused() {
  fn run<B: RxBuf>(mut buf: B) {
    let mut io = RecordIo::passthrough();
    assert_eq!(
      io.process(&mut buf, &mut Vec::new()),
      Ok(RxEvent::Plaintext)
    );
    assert_eq!(io.consume(&mut buf, 0), Ok(()));
    let error = RecordIoError::AdvanceRefused;
    assert_eq!(io.consume(&mut buf, 3), Err(error.clone()));
    assert_refused(&mut io, error);
  }

  run(Liar(vec![7; 10]));
  run(Stubborn(vec![7; 10]));
}

/// A driver may hold its window behind a trait object.
#[test]
fn a_window_behind_a_trait_object() {
  let mut io = RecordIo::passthrough();
  let mut rx = window(b"dyn");
  let buf: &mut dyn RxBuf = &mut rx;
  assert_eq!(io.process(buf, &mut Vec::new()), Ok(RxEvent::Plaintext));
  assert_eq!(io.plaintext_mut(buf), b"dyn");
  io.consume(buf, 3).unwrap();
  assert!(buf.window().is_empty());
  assert!(!buf.eof());
}
