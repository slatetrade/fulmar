//! RFC 9113 §5.2 / §6.9 exact HTTP/2 flow-control windows.
//!
//! Models both connection-level and per-stream flow control with checked `i64`
//! window arithmetic:
//! - [`SendWindow`] supports temporary negative stream send windows caused by a
//!   peer reducing `SETTINGS_INITIAL_WINDOW_SIZE` (RFC 9113 §6.9.2), rejects
//!   zero `WINDOW_UPDATE` increments with [`FlowError::ZeroIncrement`]
//!   ([`H2Error::ProtocolError`]), and rejects window overflows above `2^31 - 1`
//!   with [`FlowError::Overflow`] ([`H2Error::FlowControlError`]).
//! - [`RecvWindow`] enforces incoming `DATA` flow-control bounds over the full
//!   wire payload length including padding (RFC 9113 §6.9.1), tracks consumed
//!   bytes awaiting `WINDOW_UPDATE` replenishment, and supports local
//!   `SETTINGS_INITIAL_WINDOW_SIZE` adjustments without overflow.

use crate::{DEFAULT_INITIAL_WINDOW_SIZE, error::H2Error};

#[cfg(test)]
mod tests;

/// Maximum legal HTTP/2 flow-control window size (`2^31 - 1`, RFC 9113 §6.9.1).
pub const MAX_WINDOW_SIZE: u32 = 0x7fff_ffff;

const MAX_WINDOW_SIZE_I64: i64 = MAX_WINDOW_SIZE as i64;

/// Errors from HTTP/2 flow-control window updates and consumption.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum FlowError {
  /// A `WINDOW_UPDATE` carried an increment of `0` (`PROTOCOL_ERROR`, RFC 9113 §6.9).
  #[error("WINDOW_UPDATE increment must be non-zero")]
  ZeroIncrement,
  /// A `WINDOW_UPDATE` pushed a flow-control window past `2^31 - 1`
  /// (`FLOW_CONTROL_ERROR`, RFC 9113 §6.9.1).
  #[error("flow-control window overflowed 2^31 - 1")]
  Overflow,
  /// A peer `SETTINGS_INITIAL_WINDOW_SIZE` adjustment pushed a stream send
  /// window past `2^31 - 1` (connection-scoped `FLOW_CONTROL_ERROR`,
  /// RFC 9113 §6.9.2).
  #[error("SETTINGS_INITIAL_WINDOW_SIZE adjustment overflowed 2^31 - 1")]
  SettingsWindowOverflow,
  /// Inbound flow-controlled `DATA` octets exceeded the available receive
  /// window (`FLOW_CONTROL_ERROR`, RFC 9113 §6.9).
  #[error("inbound DATA exceeded flow-control receive window")]
  Underflow,
  /// A peer initial window size exceeded `2^31 - 1` (connection-scoped
  /// `FLOW_CONTROL_ERROR`, RFC 9113 §6.5.2).
  #[error("initial window size exceeded 2^31 - 1")]
  InvalidInitialWindowSize,
  /// Local caller attempted to send more octets than the current send window
  /// permits.
  #[error("send flow-control window has insufficient credit")]
  InsufficientSendWindow,
  /// Local caller attempted to release more bytes than currently unconsumed.
  #[error("released byte count exceeds unconsumed received data")]
  ExcessiveRelease,
  /// Local caller attempted an invalid local receive-window initialization,
  /// window grant, or local settings update (zero increment, out-of-range
  /// initial window, or `2^31 - 1` overflow).
  #[error("invalid local flow-control update")]
  InvalidLocalUpdate,
}

impl FlowError {
  /// Projects wire-triggered flow-control violations onto their RFC 9113
  /// [`H2Error`] code, returning `None` for local caller-side errors.
  #[inline]
  pub const fn to_h2(self) -> Option<H2Error> {
    match self {
      Self::ZeroIncrement => Some(H2Error::ProtocolError),
      Self::Overflow
      | Self::SettingsWindowOverflow
      | Self::Underflow
      | Self::InvalidInitialWindowSize => Some(H2Error::FlowControlError),
      Self::InsufficientSendWindow | Self::ExcessiveRelease | Self::InvalidLocalUpdate => None,
    }
  }
}

/// Outbound (send-side) HTTP/2 flow-control window (RFC 9113 §6.9.1 / §6.9.2).
///
/// Uses signed 64-bit internal arithmetic so a peer decreasing
/// `SETTINGS_INITIAL_WINDOW_SIZE` can legally drive an active stream's send
/// window temporarily negative down to `-(2^31 - 1)` without overflow.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct SendWindow {
  size: i64,
}

impl Default for SendWindow {
  #[inline]
  fn default() -> Self {
    Self::default_initial()
  }
}

impl SendWindow {
  /// Creates a send window initialized to the RFC 9113 §6.9.2 default
  /// (`65_535` octets).
  #[inline]
  pub const fn default_initial() -> Self {
    Self {
      size: DEFAULT_INITIAL_WINDOW_SIZE as i64,
    }
  }

  /// Creates a send window with `initial` octets (`<= 2^31 - 1`).
  #[inline]
  pub const fn new(initial: u32) -> Result<Self, FlowError> {
    if initial > MAX_WINDOW_SIZE {
      return Err(FlowError::InvalidInitialWindowSize);
    }
    Ok(Self {
      size: initial as i64,
    })
  }

  /// Returns the exact signed window size (may be negative after a peer
  /// reduces `SETTINGS_INITIAL_WINDOW_SIZE`).
  #[inline]
  pub const fn size(&self) -> i64 {
    self.size
  }

  /// Returns the non-negative number of octets currently sendable (`0` when
  /// the signed window is zero or negative).
  #[inline]
  pub const fn available(&self) -> u32 {
    if self.size <= 0 {
      0
    } else if self.size >= MAX_WINDOW_SIZE_I64 {
      MAX_WINDOW_SIZE
    } else {
      self.size as u32
    }
  }

  /// Returns `true` when the send window is temporarily negative.
  #[cfg(test)]
  #[inline]
  pub const fn is_negative(&self) -> bool {
    self.size < 0
  }

  /// Consumes `bytes` of send credit for an outbound `DATA` frame.
  ///
  /// Equivalent to [`SendWindow::consume_data`] with `end_stream = false`:
  /// rejects non-terminal frames (including zero-length `DATA` without
  /// `END_STREAM`) while the signed window is negative (RFC 9113 §6.9.2).
  #[cfg(any(test, feature = "test-no-panic"))]
  #[inline]
  pub const fn consume(&mut self, bytes: u32) -> Result<(), FlowError> {
    self.consume_data(bytes, false)
  }

  /// Consumes `bytes` of send credit for an outbound `DATA` frame, applying
  /// the RFC 9113 §6.9.1 exception that permits a zero-length `DATA` frame
  /// carrying `END_STREAM` even when the signed window is zero or negative.
  #[inline]
  pub const fn consume_data(&mut self, bytes: u32, end_stream: bool) -> Result<(), FlowError> {
    if bytes == 0 && end_stream {
      return Ok(());
    }
    let delta = bytes as i64;
    if delta > self.size {
      return Err(FlowError::InsufficientSendWindow);
    }
    self.size = self.size.saturating_sub(delta);
    Ok(())
  }

  /// Restores send credit for an unsent queued `DATA` frame suppressed before
  /// hitting the wire (for example, when `RST_STREAM` cancels queued `DATA`),
  /// clamping at `2^31 - 1`.
  #[inline]
  pub(crate) const fn restore_unsent(&mut self, bytes: u32) {
    let restored = self.size.saturating_add(bytes as i64);
    self.size = if restored > MAX_WINDOW_SIZE_I64 {
      MAX_WINDOW_SIZE_I64
    } else {
      restored
    };
  }

  /// Applies an inbound `WINDOW_UPDATE` increment (`1..=2^31 - 1`), rejecting
  /// `0` with [`FlowError::ZeroIncrement`] and sums above `2^31 - 1` with
  /// [`FlowError::Overflow`] without mutating the window.
  #[inline]
  pub const fn apply_window_update(&mut self, increment: u32) -> Result<(), FlowError> {
    if increment == 0 {
      return Err(FlowError::ZeroIncrement);
    }
    if increment > MAX_WINDOW_SIZE {
      return Err(FlowError::Overflow);
    }
    let Some(next) = self.size.checked_add(increment as i64) else {
      return Err(FlowError::Overflow);
    };
    if next > MAX_WINDOW_SIZE_I64 {
      return Err(FlowError::Overflow);
    }
    self.size = next;
    Ok(())
  }

  /// Adjusts a stream send window by `new_initial - old_initial` on receipt of
  /// a peer `SETTINGS_INITIAL_WINDOW_SIZE` change (RFC 9113 §6.9.2).
  ///
  /// May drive the window temporarily negative; returns
  /// [`FlowError::SettingsWindowOverflow`] without mutating the window if the
  /// resulting size exceeds `2^31 - 1`.
  #[inline]
  pub const fn apply_settings_delta(
    &mut self,
    old_initial: u32,
    new_initial: u32,
  ) -> Result<(), FlowError> {
    if old_initial > MAX_WINDOW_SIZE || new_initial > MAX_WINDOW_SIZE {
      return Err(FlowError::InvalidInitialWindowSize);
    }
    let delta = (new_initial as i64).saturating_sub(old_initial as i64);
    let Some(next) = self.size.checked_add(delta) else {
      return Err(FlowError::SettingsWindowOverflow);
    };
    if next > MAX_WINDOW_SIZE_I64 {
      return Err(FlowError::SettingsWindowOverflow);
    }
    self.size = next;
    Ok(())
  }
}

/// Inbound (receive-side) HTTP/2 flow-control window (RFC 9113 §6.9.1 / §6.9.3).
///
/// Tracks the advertised receive credit (`available`), bytes received but not
/// yet released by the local application (`unconsumed`), and released bytes
/// ready to be advertised back to the peer via `WINDOW_UPDATE`
/// (`pending_update`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RecvWindow {
  available: i64,
  unconsumed: u64,
  pending_update: u64,
}

impl Default for RecvWindow {
  #[inline]
  fn default() -> Self {
    Self::default_initial()
  }
}

impl RecvWindow {
  /// Creates a receive window initialized to `65_535` octets (RFC 9113 §6.9.2).
  #[inline]
  pub const fn default_initial() -> Self {
    Self {
      available: DEFAULT_INITIAL_WINDOW_SIZE as i64,
      unconsumed: 0,
      pending_update: 0,
    }
  }

  /// Creates a receive window initialized to `initial` octets (`<= 2^31 - 1`),
  /// returning [`FlowError::InvalidLocalUpdate`] (a local-only configuration
  /// error with `to_h2() == None`) if `initial > 2^31 - 1`.
  #[inline]
  pub const fn new(initial: u32) -> Result<Self, FlowError> {
    if initial > MAX_WINDOW_SIZE {
      return Err(FlowError::InvalidLocalUpdate);
    }
    Ok(Self {
      available: initial as i64,
      unconsumed: 0,
      pending_update: 0,
    })
  }

  /// Returns the exact signed receive window currently advertised to the peer.
  #[inline]
  pub const fn available(&self) -> i64 {
    self.available
  }

  /// Returns the number of received bytes not yet released by the application.
  #[inline]
  pub const fn unconsumed(&self) -> u64 {
    self.unconsumed
  }

  /// Returns the number of released bytes awaiting transmission in a
  /// `WINDOW_UPDATE` frame.
  #[inline]
  pub const fn pending_update(&self) -> u64 {
    self.pending_update
  }

  /// Charges the window for a frame that is there as a whole, and lends all of
  /// it.
  #[cfg(any(test, feature = "test-no-panic"))]
  #[inline]
  pub const fn receive(&mut self, flow_controlled_len: u32) -> Result<(), FlowError> {
    if let Err(e) = self.charge(flow_controlled_len, false) {
      return Err(e);
    }
    self.lend(flow_controlled_len);
    Ok(())
  }

  /// Takes the length of an inbound `DATA` frame out of the window, with its
  /// `Pad Length` and `Padding` (RFC 9113 §6.9.1). That is done when the header
  /// of the frame is there. Its octets follow through [`RecvWindow::lend`] and
  /// [`RecvWindow::pass_over`].
  ///
  /// Returns [`FlowError::Underflow`] (`FLOW_CONTROL_ERROR`) without mutating
  /// the window if `flow_controlled_len` exceeds `available`. That holds for an
  /// empty frame while `available` is negative (RFC 9113 §6.9.2), but not for one
  /// that carries `END_STREAM` (RFC 9113 §6.9.1).
  #[inline]
  pub const fn charge(
    &mut self,
    flow_controlled_len: u32,
    end_stream: bool,
  ) -> Result<(), FlowError> {
    if flow_controlled_len == 0 && end_stream {
      return Ok(());
    }
    let len = flow_controlled_len as i64;
    if len > self.available {
      return Err(FlowError::Underflow);
    }
    self.available = self.available.saturating_sub(len);
    Ok(())
  }

  /// Notes `bytes` of a charged frame that the application was given, and has to
  /// release.
  #[inline]
  pub const fn lend(&mut self, bytes: u32) {
    self.unconsumed = self.unconsumed.saturating_add(bytes as u64);
  }

  /// Notes `bytes` of a charged frame that the application never sees, such as
  /// its padding. They become eligible for `WINDOW_UPDATE` replenishment at once.
  #[inline]
  pub const fn pass_over(&mut self, bytes: u32) {
    self.pending_update = self.pending_update.saturating_add(bytes as u64);
  }

  /// Marks `bytes` of previously received data as consumed so they become
  /// eligible for `WINDOW_UPDATE` replenishment.
  #[inline]
  pub const fn release(&mut self, bytes: u32) -> Result<(), FlowError> {
    self.release_u64(bytes as u64)
  }

  /// Marks `bytes` (`u64`) of previously received data as consumed so they
  /// become eligible for `WINDOW_UPDATE` replenishment.
  #[inline]
  pub(crate) const fn release_u64(&mut self, bytes: u64) -> Result<(), FlowError> {
    if bytes > self.unconsumed {
      return Err(FlowError::ExcessiveRelease);
    }
    self.unconsumed = self.unconsumed.saturating_sub(bytes);
    self.pending_update = self.pending_update.saturating_add(bytes);
    Ok(())
  }

  /// Marks `bytes` of previously received data as consumed and gives no credit
  /// for them: the window stays as small as they have left it.
  #[inline]
  pub const fn discard(&mut self, bytes: u32) -> Result<(), FlowError> {
    let bytes = bytes as u64;
    if bytes > self.unconsumed {
      return Err(FlowError::ExcessiveRelease);
    }
    self.unconsumed = self.unconsumed.saturating_sub(bytes);
    Ok(())
  }

  /// Claims a valid non-zero `WINDOW_UPDATE` increment when `pending_update`
  /// reaches at least `min_threshold`, capping the returned increment so
  /// `available` never exceeds `2^31 - 1`.
  ///
  /// Returns `None` if `pending_update` is zero, below `min_threshold`, or if
  /// `available` is already at `2^31 - 1`.
  #[inline]
  pub const fn take_window_update(&mut self, min_threshold: u32) -> Option<u32> {
    if self.pending_update == 0 || self.pending_update < (min_threshold as u64) {
      return None;
    }
    let headroom_i64 = MAX_WINDOW_SIZE_I64.saturating_sub(self.available);
    if headroom_i64 <= 0 {
      return None;
    }
    // Clamp headroom to MAX_WINDOW_SIZE (2^31 - 1) so even if `available` is
    // negative after a local SETTINGS reduction, one WINDOW_UPDATE frame never
    // exceeds the 31-bit wire maximum increment.
    let max_frame_inc = if headroom_i64 > MAX_WINDOW_SIZE_I64 {
      MAX_WINDOW_SIZE_I64 as u64
    } else {
      headroom_i64 as u64
    };
    let inc_u64 = if self.pending_update < max_frame_inc {
      self.pending_update
    } else {
      max_frame_inc
    };
    if inc_u64 == 0 {
      return None;
    }
    let inc = inc_u64 as u32;
    self.available = self.available.saturating_add(inc as i64);
    self.pending_update = self.pending_update.saturating_sub(inc_u64);
    Some(inc)
  }

  /// Explicitly grants an additional receive-window increment (for example,
  /// boosting the connection receive window above `65_535` right after
  /// handshake) and returns the increment to send in a `WINDOW_UPDATE` frame.
  ///
  /// Returns [`FlowError::InvalidLocalUpdate`] (a local-only error with
  /// `to_h2() == None`) if `increment` is `0`, exceeds `2^31 - 1`, or would
  /// push `available` above `2^31 - 1`.
  #[inline]
  pub const fn grant(&mut self, increment: u32) -> Result<u32, FlowError> {
    if increment == 0 || increment > MAX_WINDOW_SIZE {
      return Err(FlowError::InvalidLocalUpdate);
    }
    let Some(next) = self.available.checked_add(increment as i64) else {
      return Err(FlowError::InvalidLocalUpdate);
    };
    if next > MAX_WINDOW_SIZE_I64 {
      return Err(FlowError::InvalidLocalUpdate);
    }
    self.available = next;
    Ok(increment)
  }

  /// Adjusts a stream receive window by `new_initial - old_initial` after the
  /// peer acknowledges a local `SETTINGS_INITIAL_WINDOW_SIZE` change
  /// (RFC 9113 §6.9.2 / §6.9.3).
  ///
  /// Returns [`FlowError::InvalidLocalUpdate`] (a local-only error with
  /// `to_h2() == None`) if either initial value exceeds `2^31 - 1` or the
  /// resulting window overflows `2^31 - 1`.
  #[inline]
  pub const fn apply_local_settings_delta(
    &mut self,
    old_initial: u32,
    new_initial: u32,
  ) -> Result<(), FlowError> {
    if old_initial > MAX_WINDOW_SIZE || new_initial > MAX_WINDOW_SIZE {
      return Err(FlowError::InvalidLocalUpdate);
    }
    let delta = (new_initial as i64).saturating_sub(old_initial as i64);
    let Some(next) = self.available.checked_add(delta) else {
      return Err(FlowError::InvalidLocalUpdate);
    };
    if next > MAX_WINDOW_SIZE_I64 {
      return Err(FlowError::InvalidLocalUpdate);
    }
    self.available = next;
    Ok(())
  }
}
