//! The bookkeeping of a TLS receive window, without rustls and without the
//! bytes.
//!
//! ```text
//! 0                 P                  T                          L
//! |   plaintext     |   dead bytes     |   TLS region (rustls's)  |
//!   the caller's      headers, tags      unprocessed or retained
//! ```
//!
//! rustls decrypts a record where it lies, inside the TLS region, and releases
//! it. The [`Cursor`] decides how that plaintext joins the plaintext at the
//! window's front. It answers with a [`Plan`], and `apply` in `record_io`
//! carries the plan out.
//!
//! These hold between two calls:
//!
//! - **I1.** `P <= T <= L`.
//! - **I2.** `P == 0` implies `T == 0`: dead bytes are never at the front.
//! - **I3.** `T - P <= P`, after `consume` and after a `process` that placed
//!   nothing. So dead bytes never take more room than the plaintext before them,
//!   apart from those of the records placed since.
//! - **I4.** The window is never shorter than the last call left it.
//! - **I5.** The crate writes below `T` only. The TLS region is rustls's.
//! - **I6.** The plaintext is the payloads of the application data, in the order
//!   of their records, without what the caller consumed.
//! - **I7.** The first bytes of the TLS region, up to [`KEPT`] of them, are those
//!   that the last call left there.
//!
//! I4 and I7 are the caller's part, and [`Cursor::enter`] refuses a window that
//! breaks one of them before rustls sees it. rustls indexes its region with
//! offsets it kept from earlier calls, so a shorter window would make it panic.

use crate::error::{ConsumeOverrun, Refusal, WindowShrunk};
use core::{fmt, ops::Range};

/// How many bytes of the TLS region's front are compared from call to call: the
/// record header and eleven bytes of ciphertext.
///
/// The header alone would not tell two connections apart, because every full
/// record of TLS 1.3 begins with the same five bytes. Their ciphertext differs,
/// because their keys do.
const KEPT: usize = 16;

/// Where the plaintext and the TLS region lie in the window.
#[derive(Clone)]
pub(crate) struct Cursor {
  /// `P`.
  plaintext: usize,
  /// `T`.
  tls: usize,
  /// `L`.
  len: usize,
  /// The first `min(KEPT, L - T)` bytes of the TLS region. The others mean
  /// nothing.
  kept: [u8; KEPT],
}

impl Cursor {
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      plaintext: 0,
      tls: 0,
      len: 0,
      kept: [0; KEPT],
    }
  }

  /// A cursor in the state that the arguments say, for the tests and the link
  /// proofs. It need not be one that a call leaves behind.
  #[cfg(any(test, feature = "test-no-panic"))]
  pub(crate) const fn at(plaintext: usize, tls: usize, len: usize) -> Self {
    Self {
      plaintext,
      tls,
      len,
      kept: [0; KEPT],
    }
  }

  /// The length of the plaintext, `P`.
  #[inline]
  pub(crate) const fn plaintext(&self) -> usize {
    self.plaintext
  }

  /// Where the TLS region begins, `T`.
  #[inline]
  pub(crate) const fn tls(&self) -> usize {
    self.tls
  }

  /// The length of the TLS region, `L - T`.
  #[inline]
  pub(crate) const fn pending(&self) -> usize {
    self.len.saturating_sub(self.tls)
  }

  /// Whether `window` is the one that the last call left, with nothing done to
  /// it but bytes added at its end (I4, I7).
  #[inline]
  pub(crate) fn check(&self, window: &[u8]) -> Result<(), Refusal> {
    if window.len() < self.len {
      return Err(Refusal::WindowShrunk(WindowShrunk::new(
        self.len,
        window.len(),
      )));
    }
    let kept = self.kept.get(..self.pending()).unwrap_or(&self.kept);
    match window.get(self.tls..) {
      Some(region) if region.starts_with(kept) => Ok(()),
      _ => Err(Refusal::WindowReplaced),
    }
  }

  /// Begins a call: checks the window, and takes in what was added to it.
  #[inline]
  pub(crate) fn enter(&mut self, window: &[u8]) -> Result<(), Refusal> {
    self.check(window)?;
    self.note(window);
    Ok(())
  }

  /// Ends a call whose plans were carried out.
  ///
  /// A window of another length than the plans leave was not advanced as they
  /// asked. The bytes at its front are then not the plaintext.
  #[inline]
  pub(crate) fn leave(&mut self, window: &[u8]) -> Result<(), Refusal> {
    if window.len() != self.len {
      return Err(Refusal::AdvanceRefused);
    }
    self.note(window);
    Ok(())
  }

  /// Takes `window` for the one that the next call has to find.
  #[inline]
  fn note(&mut self, window: &[u8]) {
    self.len = window.len();
    let region = window.get(self.tls..).unwrap_or_default();
    for (kept, byte) in self.kept.iter_mut().zip(region) {
      *kept = *byte;
    }
  }

  /// Places the plaintext of one record behind the plaintext before it.
  ///
  /// `payload` is where it lies, and `released` how much rustls released, both
  /// counted from the front of the TLS region.
  ///
  /// The smaller side moves: the plaintext that is left over goes forward to the
  /// record's, or the record's goes back to it. When nothing is left over,
  /// nothing moves at all.
  #[inline]
  pub(crate) fn place(&mut self, payload: Range<usize>, released: usize) -> Result<Plan, Refusal> {
    let start = self.tls.saturating_add(payload.start);
    let end = self.tls.saturating_add(payload.end);
    let tls = self.tls.saturating_add(released);
    if start > end || end > tls || tls > self.len {
      return Err(Refusal::ForeignPayload);
    }
    if start == end {
      return self.settle(released);
    }

    // From here on `P <= T <= start <= end <= tls <= L`, so no difference below
    // saturates, and no sum exceeds `L`.
    let left = self.plaintext;
    let count = end.saturating_sub(start);
    let plan = if left == 0 {
      Plan::advance(start)
    } else if left <= count {
      Plan {
        shift: Some(Shift::ToEnd(Span {
          start: 0,
          end: start,
          count: left,
        })),
        advance: start.saturating_sub(left),
      }
    } else {
      Plan {
        shift: Some(Shift::ToFront(Span {
          start: left,
          end,
          count,
        })),
        advance: 0,
      }
    };
    self.follow(plan, left.saturating_add(count), tls);
    Ok(plan)
  }

  /// Gives up `released` bytes at the front of the TLS region that hold no
  /// plaintext, and restores I2 and I3.
  #[inline]
  pub(crate) fn settle(&mut self, released: usize) -> Result<Plan, Refusal> {
    let tls = self.tls.saturating_add(released);
    if tls > self.len {
      return Err(Refusal::ForeignPayload);
    }
    Ok(self.tidy(0, self.plaintext, tls))
  }

  /// Drops the first `count` plaintext bytes, and restores I2 and I3.
  #[inline]
  pub(crate) fn consume(&mut self, count: usize) -> Result<Plan, Refusal> {
    let Some(left) = self.plaintext.checked_sub(count) else {
      return Err(Refusal::ConsumeOverrun(ConsumeOverrun::new(
        count,
        self.plaintext,
      )));
    };
    Ok(self.tidy(count, left, self.tls))
  }

  /// Keeps the `left` plaintext bytes that follow the first `gone`, in front of
  /// a TLS region at `tls`.
  ///
  /// Dead bytes are squeezed out only here, where the caller has seen the
  /// plaintext and kept it. So a record that is consumed whole never moves,
  /// whatever its size. A squeeze moves `left` bytes and reclaims more than
  /// that, which bounds what a peer can cost with empty records.
  #[inline]
  fn tidy(&mut self, gone: usize, left: usize, tls: usize) -> Plan {
    // `gone + left <= P <= T <= tls`, so no difference below saturates.
    let dead = tls.saturating_sub(gone).saturating_sub(left);
    let plan = if left == 0 {
      Plan::advance(tls)
    } else if dead > left {
      Plan {
        shift: Some(Shift::ToEnd(Span {
          start: gone,
          end: tls,
          count: left,
        })),
        advance: tls.saturating_sub(left),
      }
    } else {
      Plan::advance(gone)
    };
    self.follow(plan, left, tls);
    plan
  }

  /// Takes `plan` as carried out, with the plaintext and the TLS region given as
  /// they are before its advance.
  #[inline]
  fn follow(&mut self, plan: Plan, plaintext: usize, tls: usize) {
    // No plan advances past the dead bytes, so `advance <= tls <= L`.
    self.plaintext = plaintext;
    self.tls = tls.saturating_sub(plan.advance);
    self.len = self.len.saturating_sub(plan.advance);
  }
}

/// The offsets, and never a byte.
impl fmt::Debug for Cursor {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Cursor")
      .field("plaintext", &self.plaintext)
      .field("tls", &self.tls)
      .field("len", &self.len)
      .finish()
  }
}

/// What to do to the window: the move, then the advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Plan {
  /// The move, if there is one.
  pub(crate) shift: Option<Shift>,
  /// How many bytes then leave the window's front.
  pub(crate) advance: usize,
}

impl Plan {
  /// An advance without a move.
  #[inline]
  pub(crate) const fn advance(advance: usize) -> Self {
    Self {
      shift: None,
      advance,
    }
  }
}

/// A move from one end of a part of the window to its other end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shift {
  /// The first bytes of the span go to its end.
  ToEnd(Span),
  /// The last bytes of the span go to its front.
  ToFront(Span),
}

/// `window[start..end]`, and how many of its bytes move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Span {
  pub(crate) start: usize,
  pub(crate) end: usize,
  pub(crate) count: usize,
}

#[cfg(test)]
mod tests;
