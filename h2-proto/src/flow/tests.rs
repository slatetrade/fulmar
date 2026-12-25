use super::*;
use crate::error::H2Error;

#[test]
fn send_window_negative_via_settings_delta_and_recovery() {
  // RFC 9113 §6.9.2 example: send 60 KiB from 65_535, peer reduces initial window to 16 KiB.
  let mut w = SendWindow::default_initial();
  assert_eq!(w.size(), 65_535);
  assert_eq!(w.available(), 65_535);
  w.consume(61_440).expect("consume 60 KiB");
  assert_eq!(w.size(), 4_095);

  w.apply_settings_delta(65_535, 16_384).expect("delta");
  assert_eq!(w.size(), 4_095 - (65_535 - 16_384));
  assert!(w.is_negative());
  assert_eq!(w.available(), 0);

  // Zero-byte DATA allowed while negative ONLY with END_STREAM (RFC 9113 §6.9.1 / §6.9.2).
  assert_eq!(w.consume(0).unwrap_err(), FlowError::InsufficientSendWindow);
  assert_eq!(
    w.consume_data(0, false).unwrap_err(),
    FlowError::InsufficientSendWindow
  );
  w.consume_data(0, true)
    .expect("empty DATA with END_STREAM permitted while negative");
  assert_eq!(w.consume(1).unwrap_err(), FlowError::InsufficientSendWindow);

  // Partial WINDOW_UPDATE keeps window negative; second restores positive.
  w.apply_window_update(40_000).expect("first update");
  assert!(w.is_negative());
  assert_eq!(w.available(), 0);
  w.apply_window_update(10_000).expect("second update");
  assert!(!w.is_negative());
  assert_eq!(w.available(), 4_944);
  w.consume(4_944).expect("consume restored window");
  assert_eq!(w.available(), 0);
}

#[test]
fn send_window_overflow_and_zero_increment_errors() {
  let mut w = SendWindow::new(MAX_WINDOW_SIZE).expect("max initial");
  assert_eq!(
    SendWindow::new(MAX_WINDOW_SIZE + 1).unwrap_err(),
    FlowError::InvalidInitialWindowSize
  );

  // Zero increment -> PROTOCOL_ERROR.
  let err = w.apply_window_update(0).unwrap_err();
  assert_eq!(err, FlowError::ZeroIncrement);
  assert_eq!(err.to_h2(), Some(H2Error::ProtocolError));

  // Overflow past 2^31 - 1 -> FLOW_CONTROL_ERROR, leaving window unchanged.
  let err = w.apply_window_update(1).unwrap_err();
  assert_eq!(err, FlowError::Overflow);
  assert_eq!(err.to_h2(), Some(H2Error::FlowControlError));
  assert_eq!(w.size(), i64::from(MAX_WINDOW_SIZE));

  // SETTINGS increase overflowing 2^31 - 1 -> distinct SettingsWindowOverflow, unchanged.
  assert_eq!(
    w.apply_settings_delta(100, 101).unwrap_err(),
    FlowError::SettingsWindowOverflow
  );
  assert_eq!(w.size(), i64::from(MAX_WINDOW_SIZE));

  // Local RecvWindow::new out-of-range -> InvalidLocalUpdate (to_h2() == None).
  let bad_recv = RecvWindow::new(MAX_WINDOW_SIZE + 1).unwrap_err();
  assert_eq!(bad_recv, FlowError::InvalidLocalUpdate);
  assert_eq!(bad_recv.to_h2(), None);

  // Extreme negative bound: -(2^31 - 1) then recover to 2^31 - 1 in two updates.
  w.consume(MAX_WINDOW_SIZE).expect("drain");
  w.apply_settings_delta(MAX_WINDOW_SIZE, 0)
    .expect("extreme negative");
  assert_eq!(w.size(), -i64::from(MAX_WINDOW_SIZE));
  w.apply_window_update(MAX_WINDOW_SIZE).expect("back to 0");
  assert_eq!(w.size(), 0);
  w.apply_window_update(MAX_WINDOW_SIZE).expect("back to max");
  assert_eq!(w.size(), i64::from(MAX_WINDOW_SIZE));
}

#[test]
fn recv_window_accounting_release_and_replenishment() {
  let mut r = RecvWindow::default_initial();
  assert_eq!(r.available(), 65_535);
  assert_eq!(r.unconsumed(), 0);
  assert_eq!(r.pending_update(), 0);

  // Receive 1000 bytes.
  r.receive(1_000).expect("recv 1000");
  assert_eq!(r.available(), 64_535);
  assert_eq!(r.unconsumed(), 1_000);

  // Exceeding window fails atomically with FLOW_CONTROL_ERROR.
  let err = r.receive(64_536).unwrap_err();
  assert_eq!(err, FlowError::Underflow);
  assert_eq!(err.to_h2(), Some(H2Error::FlowControlError));
  assert_eq!(r.available(), 64_535);

  // Release them in two parts.
  r.release(100).expect("release 100");
  assert_eq!(r.take_window_update(500), None);
  r.release(900).expect("release 900");
  assert_eq!(r.release(1).unwrap_err(), FlowError::ExcessiveRelease);

  let inc = r.take_window_update(500).expect("replenish");
  assert_eq!(inc, 1_000);
  assert_eq!(r.available(), 65_535);
  assert_eq!(r.pending_update(), 0);
  assert_eq!(r.take_window_update(1), None);

  // Explicit initial connection window boost (local-only errors have to_h2() == None).
  let grant_zero = r.grant(0).unwrap_err();
  assert_eq!(grant_zero, FlowError::InvalidLocalUpdate);
  assert_eq!(grant_zero.to_h2(), None);
  assert_eq!(r.grant(1_000_000).expect("boost"), 1_000_000);
  assert_eq!(r.available(), 1_065_535);
  let grant_ov = r.grant(MAX_WINDOW_SIZE).unwrap_err();
  assert_eq!(grant_ov, FlowError::InvalidLocalUpdate);
  assert_eq!(grant_ov.to_h2(), None);
}

#[test]
fn recv_window_negative_local_settings_caps_single_update_to_max_window() {
  let mut r = RecvWindow::new(MAX_WINDOW_SIZE).expect("max");
  r.receive(MAX_WINDOW_SIZE).expect("fill");
  r.release(MAX_WINDOW_SIZE).expect("release all");
  r.apply_local_settings_delta(MAX_WINDOW_SIZE, 0)
    .expect("reduce to 0");
  assert_eq!(r.available(), -i64::from(MAX_WINDOW_SIZE));
  assert_eq!(r.receive(0).unwrap_err(), FlowError::Underflow);
  assert_eq!(r.charge(0, false).unwrap_err(), FlowError::Underflow);
  r.charge(0, true)
    .expect("empty DATA(END_STREAM) permitted while recv window negative");

  // Single WINDOW_UPDATE never exceeds 2^31 - 1.
  let inc = r.take_window_update(1).expect("clamped inc");
  assert_eq!(inc, MAX_WINDOW_SIZE);
  assert_eq!(r.available(), 0);
  assert_eq!(r.pending_update(), 0);
}

#[test]
fn a_frame_is_charged_at_once_and_lent_in_pieces() {
  // 1,000 octets, 900 of them payload.
  let mut r = RecvWindow::default_initial();
  assert_eq!(r.charge(65_536, false).unwrap_err(), FlowError::Underflow);
  r.charge(1_000, false).expect("charge");
  assert_eq!(r.available(), 64_535);
  assert_eq!(r.unconsumed(), 0);
  r.lend(400);
  assert_eq!(r.release(401).unwrap_err(), FlowError::ExcessiveRelease);
  r.release(400).expect("the first piece");
  r.lend(500);
  r.pass_over(100);
  assert_eq!(r.available(), 64_535);
  assert_eq!(r.unconsumed(), 500);
  assert_eq!(r.pending_update(), 500);
}

#[test]
fn discarded_octets_are_no_credit() {
  let mut r = RecvWindow::default_initial();
  r.receive(1_000).expect("receive");
  r.release(300).expect("release");
  assert_eq!(r.discard(701).unwrap_err(), FlowError::ExcessiveRelease);
  assert_eq!(r.unconsumed(), 700);
  r.discard(700).expect("discard");
  assert_eq!(r.unconsumed(), 0);
  assert_eq!(r.available(), 64_535);
  assert_eq!(r.pending_update(), 300);
}
