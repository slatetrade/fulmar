//! What the link proofs in `tests/no_panic.rs` call. Each function forwards to
//! the crate's own.

use crate::{
  cursor::{Cursor, Plan},
  error::Refusal,
  record_io::apply,
  rx::RxBuf,
  tls, wire,
};
use core::ops::Range;
use std::vec::Vec;

/// A cursor in any state, also in one that no call leaves behind.
pub struct AnyCursor(Cursor);

impl AnyCursor {
  /// The cursor whose plaintext, TLS region and window end at these offsets.
  pub const fn new(plaintext: usize, tls: usize, len: usize) -> Self {
    Self(Cursor::at(plaintext, tls, len))
  }

  /// Begins a call.
  #[inline]
  pub fn enter(&mut self, window: &[u8]) -> bool {
    self.0.enter(window).is_ok()
  }

  /// Places a plaintext, and carries the plan out.
  #[inline]
  pub fn place<B: RxBuf>(&mut self, buf: &mut B, payload: Range<usize>, released: usize) -> bool {
    let plan = self.0.place(payload, released);
    self.carry_out(buf, plan)
  }

  /// Gives up bytes without plaintext, and carries the plan out.
  #[inline]
  pub fn settle<B: RxBuf>(&mut self, buf: &mut B, released: usize) -> bool {
    let plan = self.0.settle(released);
    self.carry_out(buf, plan)
  }

  /// Consumes plaintext, and carries the plan out.
  #[inline]
  pub fn consume<B: RxBuf>(&mut self, buf: &mut B, count: usize) -> bool {
    let plan = self.0.consume(count);
    self.carry_out(buf, plan)
  }

  #[inline]
  fn carry_out<B: RxBuf>(&mut self, buf: &mut B, plan: Result<Plan, Refusal>) -> bool {
    plan
      .and_then(|plan| apply(buf, plan))
      .and_then(|()| self.0.leave(buf.window()))
      .is_ok()
  }
}

/// Cuts off what a failed call of the sending side left behind the first `start`
/// bytes of `out`, and returns the length that stays.
#[inline]
pub fn cut_after_failure(out: &mut Vec<u8>, start: usize, closes: bool) -> usize {
  let appended = out.get(start..).unwrap_or_default();
  let sealed = wire::sealed_prefix(appended, closes);
  tls::cut(out, start.saturating_add(sealed));
  out.len()
}

/// Whether `bytes` are whole records.
#[inline]
pub fn is_whole(bytes: &[u8]) -> bool {
  wire::is_whole(bytes)
}

/// The two numbers of `plaintext_in`, for a suite with this overhead.
#[inline]
pub fn plaintext_in(sealed: &[u8], overhead: usize) -> (usize, usize) {
  let walked = wire::plaintext_in(sealed, overhead);
  (walked.plaintext(), walked.wire_len())
}
