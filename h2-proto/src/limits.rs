//! HTTP/2 connection configuration and explicit resource / rate protection
//! budgets ([`Limits`]).
//!
//! Configures both RFC 9113 §6.5.2 / RFC 8441 / RFC 9218 local `SETTINGS`
//! advertised to the peer and explicit defensive bounds against HTTP/2 control
//! and framing abuse (`RST_STREAM` bursts, `CONTINUATION` streams, `PING`
//! bursts, `SETTINGS` bursts, empty-frame floods, and outbound control-queue
//! saturation).

use crate::{
  DEFAULT_HEADER_TABLE_SIZE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE,
  MAX_MAX_FRAME_SIZE,
  continuation::{DEFAULT_MAX_CONTINUATION_FRAMES, DEFAULT_MAX_HEADER_BLOCK_BYTES},
  error::FrameError,
  flow::MAX_WINDOW_SIZE,
  frame::Settings,
};

/// Default `SETTINGS_MAX_CONCURRENT_STREAMS` advertised locally (`128`).
pub const DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 128;

/// Default `SETTINGS_MAX_HEADER_LIST_SIZE` advertised locally (`64 KiB`).
pub const DEFAULT_MAX_HEADER_LIST_SIZE_U32: u32 = 65_536;

/// Default peer `RST_STREAM` burst budget before closing with
/// `ENHANCE_YOUR_CALM`.
pub const DEFAULT_MAX_RAPID_RESETS: u32 = 100;

/// Default peer `PING` burst budget before closing with `ENHANCE_YOUR_CALM`.
pub const DEFAULT_MAX_PING_BURST: u32 = 64;

/// Default cap on parameters per inbound `SETTINGS` frame (`64`).
pub const DEFAULT_MAX_SETTINGS_PARAMS_PER_FRAME: u32 = 64;

/// Default peer non-ACK `SETTINGS` burst budget (`64`).
pub const DEFAULT_MAX_SETTINGS_BURST: u32 = 64;

/// Default cap on consecutive zero-progress / empty frames (`32`).
pub const DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES: u32 = 32;

/// Default cap on pending peer-triggered control responses (`128`).
pub const DEFAULT_MAX_PENDING_CONTROL_FRAMES: u32 = 128;

/// Default cap on queued outbound stream frames on heap tiers (`128`).
pub const DEFAULT_MAX_OUTBOUND_FRAMES: usize = 128;

/// Default threshold in octets at which `release_data` automatically queues a
/// `WINDOW_UPDATE` frame (`32 KiB`).
pub const DEFAULT_AUTO_WINDOW_UPDATE_THRESHOLD: u32 = 32_768;

/// Connection-level HTTP/2 settings and resource-protection budgets.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Limits {
  header_table_size: u32,
  enable_push: bool,
  max_concurrent_streams: u32,
  initial_window_size: u32,
  max_frame_size: u32,
  max_header_list_size: u32,
  enable_connect_protocol: bool,
  no_rfc7540_priorities: bool,
  max_header_block_bytes: usize,
  max_continuation_frames: u32,
  max_rapid_resets: u32,
  max_ping_burst: u32,
  max_settings_params_per_frame: u32,
  max_settings_burst: u32,
  max_consecutive_empty_frames: u32,
  max_pending_control_frames: u32,
  max_outbound_frames: usize,
  auto_window_update_threshold: u32,
}

impl Default for Limits {
  #[inline]
  fn default() -> Self {
    Self::for_client()
  }
}

impl Limits {
  /// Recommended client defaults: `ENABLE_PUSH = 0`, `ENABLE_CONNECT_PROTOCOL`
  /// off, `NO_RFC7540_PRIORITIES = 1`, 128 concurrent streams, 64 KiB header
  /// list cap, and full rate/frame-flood budgets.
  #[inline]
  pub const fn for_client() -> Self {
    Self {
      header_table_size: DEFAULT_HEADER_TABLE_SIZE,
      enable_push: false,
      max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
      initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
      max_frame_size: DEFAULT_MAX_FRAME_SIZE,
      max_header_list_size: DEFAULT_MAX_HEADER_LIST_SIZE_U32,
      enable_connect_protocol: false,
      no_rfc7540_priorities: true,
      max_header_block_bytes: DEFAULT_MAX_HEADER_BLOCK_BYTES,
      max_continuation_frames: DEFAULT_MAX_CONTINUATION_FRAMES,
      max_rapid_resets: DEFAULT_MAX_RAPID_RESETS,
      max_ping_burst: DEFAULT_MAX_PING_BURST,
      max_settings_params_per_frame: DEFAULT_MAX_SETTINGS_PARAMS_PER_FRAME,
      max_settings_burst: DEFAULT_MAX_SETTINGS_BURST,
      max_consecutive_empty_frames: DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES,
      max_pending_control_frames: DEFAULT_MAX_PENDING_CONTROL_FRAMES,
      max_outbound_frames: DEFAULT_MAX_OUTBOUND_FRAMES,
      auto_window_update_threshold: DEFAULT_AUTO_WINDOW_UPDATE_THRESHOLD,
    }
  }

  /// Recommended server defaults: advertises RFC 8441 `ENABLE_CONNECT_PROTOCOL = 1`
  /// and `NO_RFC7540_PRIORITIES = 1`, omits `SETTINGS_ENABLE_PUSH` on the wire
  /// (RFC 9113 §6.5.2), 128 concurrent streams, 64 KiB header list cap, and
  /// full rate/frame-flood budgets.
  #[inline]
  pub const fn for_server() -> Self {
    Self {
      header_table_size: DEFAULT_HEADER_TABLE_SIZE,
      enable_push: true,
      max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
      initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
      max_frame_size: DEFAULT_MAX_FRAME_SIZE,
      max_header_list_size: DEFAULT_MAX_HEADER_LIST_SIZE_U32,
      enable_connect_protocol: true,
      no_rfc7540_priorities: true,
      max_header_block_bytes: DEFAULT_MAX_HEADER_BLOCK_BYTES,
      max_continuation_frames: DEFAULT_MAX_CONTINUATION_FRAMES,
      max_rapid_resets: DEFAULT_MAX_RAPID_RESETS,
      max_ping_burst: DEFAULT_MAX_PING_BURST,
      max_settings_params_per_frame: DEFAULT_MAX_SETTINGS_PARAMS_PER_FRAME,
      max_settings_burst: DEFAULT_MAX_SETTINGS_BURST,
      max_consecutive_empty_frames: DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES,
      max_pending_control_frames: DEFAULT_MAX_PENDING_CONTROL_FRAMES,
      max_outbound_frames: DEFAULT_MAX_OUTBOUND_FRAMES,
      auto_window_update_threshold: DEFAULT_AUTO_WINDOW_UPDATE_THRESHOLD,
    }
  }

  /// Builds the wire [`Settings`] corresponding to these limits for the given
  /// endpoint role.
  ///
  /// For the server role, `enable_push` is always kept at `true` so
  /// [`Settings::encode_payload`] omits `SETTINGS_ENABLE_PUSH` on the wire
  /// (RFC 9113 §6.5.2 forbids servers from sending `ENABLE_PUSH = 1`).
  #[inline]
  pub const fn to_settings(&self, is_client: bool) -> Settings {
    let base = Settings::new()
      .with_header_table_size(self.header_table_size)
      .with_enable_push(if is_client { self.enable_push } else { true })
      .with_max_concurrent_streams(Some(self.max_concurrent_streams))
      .with_max_header_list_size(Some(self.max_header_list_size))
      .with_enable_connect_protocol(self.enable_connect_protocol)
      .with_no_rfc7540_priorities(self.no_rfc7540_priorities);
    let with_win = match base.with_initial_window_size(self.initial_window_size) {
      Ok(s) => s,
      Err(_) => base,
    };
    match with_win.with_max_frame_size(self.max_frame_size) {
      Ok(s) => s,
      Err(_) => with_win,
    }
  }

  /// Sets local `SETTINGS_HEADER_TABLE_SIZE`.
  #[must_use]
  #[inline]
  pub const fn with_header_table_size(mut self, size: u32) -> Self {
    self.header_table_size = size;
    self
  }

  /// Sets local `SETTINGS_ENABLE_PUSH` (clients only; default `false`).
  #[must_use]
  #[inline]
  pub const fn with_enable_push(mut self, enable: bool) -> Self {
    self.enable_push = enable;
    self
  }

  /// Sets local `SETTINGS_MAX_CONCURRENT_STREAMS`.
  #[must_use]
  #[inline]
  pub const fn with_max_concurrent_streams(mut self, max: u32) -> Self {
    self.max_concurrent_streams = max;
    self
  }

  /// Sets local `SETTINGS_INITIAL_WINDOW_SIZE` (`<= 2^31 - 1`).
  #[inline]
  pub const fn with_initial_window_size(mut self, size: u32) -> Result<Self, FrameError> {
    if size > MAX_WINDOW_SIZE {
      return Err(FrameError::FlowControlError);
    }
    self.initial_window_size = size;
    Ok(self)
  }

  /// Sets local `SETTINGS_MAX_FRAME_SIZE` (`16_384..=16_777_215`).
  #[inline]
  pub const fn with_max_frame_size(mut self, size: u32) -> Result<Self, FrameError> {
    if size < DEFAULT_MAX_FRAME_SIZE || size > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::ProtocolError);
    }
    self.max_frame_size = size;
    Ok(self)
  }

  /// Sets local `SETTINGS_MAX_HEADER_LIST_SIZE`.
  #[must_use]
  #[inline]
  pub const fn with_max_header_list_size(mut self, size: u32) -> Self {
    self.max_header_list_size = size;
    self
  }

  /// Sets local `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441 §3).
  #[must_use]
  #[inline]
  pub const fn with_enable_connect_protocol(mut self, enable: bool) -> Self {
    self.enable_connect_protocol = enable;
    self
  }

  /// Sets local `SETTINGS_NO_RFC7540_PRIORITIES` (RFC 9218 §5.1).
  #[must_use]
  #[inline]
  pub const fn with_no_rfc7540_priorities(mut self, disable: bool) -> Self {
    self.no_rfc7540_priorities = disable;
    self
  }

  /// Sets the maximum compressed field-block bytes accumulated across
  /// `CONTINUATION` frames.
  #[must_use]
  #[inline]
  pub const fn with_max_header_block_bytes(mut self, max: usize) -> Self {
    self.max_header_block_bytes = max;
    self
  }

  /// Sets the maximum `CONTINUATION` frames allowed per header block.
  #[must_use]
  #[inline]
  pub const fn with_max_continuation_frames(mut self, max: u32) -> Self {
    self.max_continuation_frames = max;
    self
  }

  /// Sets the peer `RST_STREAM` burst budget.
  #[must_use]
  #[inline]
  pub const fn with_max_rapid_resets(mut self, max: u32) -> Self {
    self.max_rapid_resets = max;
    self
  }

  /// Sets the peer non-ACK `PING` burst budget.
  #[must_use]
  #[inline]
  pub const fn with_max_ping_burst(mut self, max: u32) -> Self {
    self.max_ping_burst = max;
    self
  }

  /// Sets the maximum parameters allowed in a single inbound `SETTINGS` frame.
  #[must_use]
  #[inline]
  pub const fn with_max_settings_params_per_frame(mut self, max: u32) -> Self {
    self.max_settings_params_per_frame = max;
    self
  }

  /// Sets the peer non-ACK `SETTINGS` burst budget.
  #[must_use]
  #[inline]
  pub const fn with_max_settings_burst(mut self, max: u32) -> Self {
    self.max_settings_burst = max;
    self
  }

  /// Sets the maximum consecutive zero-progress / empty frames allowed.
  #[must_use]
  #[inline]
  pub const fn with_max_consecutive_empty_frames(mut self, max: u32) -> Self {
    self.max_consecutive_empty_frames = max;
    self
  }

  /// Sets the maximum queued peer-triggered control responses before closing
  /// with `ENHANCE_YOUR_CALM`.
  #[must_use]
  #[inline]
  pub const fn with_max_pending_control_frames(mut self, max: u32) -> Self {
    self.max_pending_control_frames = max;
    self
  }

  /// Sets the maximum queued outbound stream frames on heap tiers.
  #[must_use]
  #[inline]
  pub const fn with_max_outbound_frames(mut self, max: usize) -> Self {
    self.max_outbound_frames = max;
    self
  }

  /// Sets the automatic `WINDOW_UPDATE` emission threshold in octets (`1`
  /// emits on every release).
  #[must_use]
  #[inline]
  pub const fn with_auto_window_update_threshold(mut self, threshold: u32) -> Self {
    self.auto_window_update_threshold = if threshold == 0 { 1 } else { threshold };
    self
  }

  /// Returns `SETTINGS_HEADER_TABLE_SIZE`.
  #[inline]
  pub const fn header_table_size(&self) -> u32 {
    self.header_table_size
  }

  /// Returns `SETTINGS_ENABLE_PUSH`.
  #[inline]
  pub const fn enable_push(&self) -> bool {
    self.enable_push
  }

  /// Returns `SETTINGS_MAX_CONCURRENT_STREAMS`.
  #[inline]
  pub const fn max_concurrent_streams(&self) -> u32 {
    self.max_concurrent_streams
  }

  /// Returns `SETTINGS_INITIAL_WINDOW_SIZE`.
  #[inline]
  pub const fn initial_window_size(&self) -> u32 {
    self.initial_window_size
  }

  /// Returns `SETTINGS_MAX_FRAME_SIZE`.
  #[inline]
  pub const fn max_frame_size(&self) -> u32 {
    self.max_frame_size
  }

  /// Returns `SETTINGS_MAX_HEADER_LIST_SIZE`.
  #[inline]
  pub const fn max_header_list_size(&self) -> u32 {
    self.max_header_list_size
  }

  /// Returns `SETTINGS_ENABLE_CONNECT_PROTOCOL`.
  #[inline]
  pub const fn enable_connect_protocol(&self) -> bool {
    self.enable_connect_protocol
  }

  /// Returns `SETTINGS_NO_RFC7540_PRIORITIES`.
  #[inline]
  pub const fn no_rfc7540_priorities(&self) -> bool {
    self.no_rfc7540_priorities
  }

  /// Returns the compressed header-block byte cap.
  #[inline]
  pub const fn max_header_block_bytes(&self) -> usize {
    self.max_header_block_bytes
  }

  /// Returns the per-block `CONTINUATION` frame cap.
  #[inline]
  pub const fn max_continuation_frames(&self) -> u32 {
    self.max_continuation_frames
  }

  /// Returns the peer `RST_STREAM` burst budget.
  #[inline]
  pub const fn max_rapid_resets(&self) -> u32 {
    self.max_rapid_resets
  }

  /// Returns the peer `PING` burst budget.
  #[inline]
  pub const fn max_ping_burst(&self) -> u32 {
    self.max_ping_burst
  }

  /// Returns the per-frame `SETTINGS` parameter count cap.
  #[inline]
  pub const fn max_settings_params_per_frame(&self) -> u32 {
    self.max_settings_params_per_frame
  }

  /// Returns the peer non-ACK `SETTINGS` burst budget.
  #[inline]
  pub const fn max_settings_burst(&self) -> u32 {
    self.max_settings_burst
  }

  /// Returns the consecutive empty-frame cap.
  #[inline]
  pub const fn max_consecutive_empty_frames(&self) -> u32 {
    self.max_consecutive_empty_frames
  }

  /// Returns the pending peer-triggered control-response cap.
  #[inline]
  pub const fn max_pending_control_frames(&self) -> u32 {
    self.max_pending_control_frames
  }

  /// Returns the heap outbound stream-frame queue cap.
  #[inline]
  pub const fn max_outbound_frames(&self) -> usize {
    self.max_outbound_frames
  }

  /// Returns the automatic `WINDOW_UPDATE` emission threshold in octets.
  #[inline]
  pub const fn auto_window_update_threshold(&self) -> u32 {
    self.auto_window_update_threshold
  }
}
