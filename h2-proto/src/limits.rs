//! HTTP/2 connection configuration and explicit resource / rate protection
//! budgets ([`Limits`]).
//!
//! Configures both RFC 9113 §6.5.2 / RFC 8441 / RFC 9218 local `SETTINGS`
//! advertised to the peer and explicit defensive bounds against HTTP/2 control
//! and framing abuse (`CONTINUATION` limits, peer-provoked stream errors, and
//! outbound control-queue saturation).

use crate::{
  DEFAULT_HEADER_TABLE_SIZE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE,
  MAX_MAX_FRAME_SIZE,
  continuation::DEFAULT_MAX_CONTINUATION_FRAMES,
  error::{Error, FrameError},
  flow::MAX_WINDOW_SIZE,
  frame::Settings,
  hpack::HEADER_LIST_OVERRUN_FACTOR,
};

/// Default `SETTINGS_MAX_CONCURRENT_STREAMS` advertised locally (`128`).
pub const DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 128;

/// Default `SETTINGS_MAX_HEADER_LIST_SIZE` advertised locally (`64 KiB`).
pub const DEFAULT_MAX_HEADER_LIST_SIZE_U32: u32 = 65_536;

/// Default cap on parameters per inbound `SETTINGS` frame (`64`).
pub const DEFAULT_MAX_SETTINGS_PARAMS_PER_FRAME: u32 = 64;

/// Default cap on pending peer-triggered control responses (`1_024`).
pub const DEFAULT_MAX_PENDING_CONTROL_FRAMES: u32 = 1_024;

/// Default connection-lifetime cap on stream errors caused by bad peer frames (`1_024`).
pub const DEFAULT_MAX_PEER_STREAM_ERRORS: u32 = 1_024;

/// Default cap on queued outbound stream frames on heap tiers (`128`).
pub const DEFAULT_MAX_OUTBOUND_FRAMES: usize = 128;

/// Default threshold in octets at which `release_data` automatically queues a
/// `WINDOW_UPDATE` frame (`32 KiB`).
pub const DEFAULT_AUTO_WINDOW_UPDATE_THRESHOLD: u32 = 32_768;

/// Default connection-level receive window size on heap tiers (`1 MiB`).
///
/// Larger than the RFC 9113 §6.9.2 baseline (`65_535`) so a single unread
/// stream cannot stall all other streams on the same connection. Bare `no_std`
/// connections keep `65_535` unless configured explicitly via
/// [`Limits::with_connection_window_size`].
pub const DEFAULT_CONNECTION_WINDOW_SIZE: u32 = 1_048_576;

/// Connection-level HTTP/2 settings and resource-protection budgets.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Limits {
  header_table_size: u32,
  encoder_table_size: u32,
  enable_push: bool,
  max_concurrent_streams: u32,
  initial_window_size: u32,
  connection_window_size: Option<u32>,
  max_frame_size: u32,
  max_header_list_size: u32,
  enable_connect_protocol: bool,
  no_rfc7540_priorities: bool,
  max_header_block_bytes: Option<usize>,
  max_continuation_frames: Option<u32>,
  max_settings_params_per_frame: u32,
  max_pending_control_frames: u32,
  max_peer_stream_errors: u32,
  max_outbound_frames: usize,
  auto_window_update_threshold: u32,
}

impl Limits {
  /// Recommended client defaults: `ENABLE_PUSH = 0`, `ENABLE_CONNECT_PROTOCOL`
  /// off, `NO_RFC7540_PRIORITIES = 1`, 128 concurrent streams, 64 KiB header
  /// list cap, 4 KiB encoder/decoder dynamic tables, 1 MiB heap connection
  /// receive window (65,535 on bare `no_std`), and full resource-protection
  /// budgets.
  #[inline]
  pub const fn for_client() -> Self {
    Self {
      header_table_size: DEFAULT_HEADER_TABLE_SIZE,
      encoder_table_size: DEFAULT_HEADER_TABLE_SIZE,
      enable_push: false,
      max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
      initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
      connection_window_size: None,
      max_frame_size: DEFAULT_MAX_FRAME_SIZE,
      max_header_list_size: DEFAULT_MAX_HEADER_LIST_SIZE_U32,
      enable_connect_protocol: false,
      no_rfc7540_priorities: true,
      max_header_block_bytes: None,
      max_continuation_frames: None,
      max_settings_params_per_frame: DEFAULT_MAX_SETTINGS_PARAMS_PER_FRAME,
      max_pending_control_frames: DEFAULT_MAX_PENDING_CONTROL_FRAMES,
      max_peer_stream_errors: DEFAULT_MAX_PEER_STREAM_ERRORS,
      max_outbound_frames: DEFAULT_MAX_OUTBOUND_FRAMES,
      auto_window_update_threshold: DEFAULT_AUTO_WINDOW_UPDATE_THRESHOLD,
    }
  }

  /// Recommended server defaults: advertises `NO_RFC7540_PRIORITIES = 1`,
  /// leaves RFC 8441 `ENABLE_CONNECT_PROTOCOL` opt-in (`false`; call
  /// [`Limits::with_enable_connect_protocol`] to advertise it), omits
  /// `SETTINGS_ENABLE_PUSH` on the wire (RFC 9113 §6.5.2), 128 concurrent
  /// streams, 64 KiB header list cap, 4 KiB encoder/decoder dynamic tables,
  /// 1 MiB heap connection receive window (65,535 on bare `no_std`), and
  /// resource-protection bounds.
  #[inline]
  pub const fn for_server() -> Self {
    Self {
      header_table_size: DEFAULT_HEADER_TABLE_SIZE,
      encoder_table_size: DEFAULT_HEADER_TABLE_SIZE,
      enable_push: true,
      max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
      initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
      connection_window_size: None,
      max_frame_size: DEFAULT_MAX_FRAME_SIZE,
      max_header_list_size: DEFAULT_MAX_HEADER_LIST_SIZE_U32,
      enable_connect_protocol: false,
      no_rfc7540_priorities: true,
      max_header_block_bytes: None,
      max_continuation_frames: None,
      max_settings_params_per_frame: DEFAULT_MAX_SETTINGS_PARAMS_PER_FRAME,
      max_pending_control_frames: DEFAULT_MAX_PENDING_CONTROL_FRAMES,
      max_peer_stream_errors: DEFAULT_MAX_PEER_STREAM_ERRORS,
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

  /// Sets local inbound `SETTINGS_HEADER_TABLE_SIZE` advertised to the peer.
  ///
  /// Does not change the local outbound HPACK encoder's table cap; configure
  /// that separately with [`Limits::with_encoder_table_size`].
  #[must_use]
  #[inline]
  pub const fn with_header_table_size(mut self, size: u32) -> Self {
    self.header_table_size = size;
    self
  }

  /// Sets the local HPACK encoder dynamic table size cap in octets (defaults
  /// to `4_096`, clamped at runtime to the peer's advertised
  /// `SETTINGS_HEADER_TABLE_SIZE`).
  #[must_use]
  #[inline]
  pub const fn with_encoder_table_size(mut self, size: u32) -> Self {
    self.encoder_table_size = size;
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

  /// Sets the initial connection-level receive window size in octets
  /// (`65_535..=2^31 - 1`, RFC 9113 §6.9.2).
  ///
  /// When above `65_535`, `Connection::start` queues an initial connection
  /// `WINDOW_UPDATE` immediately after `SETTINGS` so a single unread stream
  /// cannot stall all other streams on the connection. When left unset, heap
  /// tiers default to [`DEFAULT_CONNECTION_WINDOW_SIZE`] (`1 MiB`) and bare
  /// `no_std` connections default to `65_535`.
  #[inline]
  pub const fn with_connection_window_size(mut self, size: u32) -> Result<Self, FrameError> {
    if size < DEFAULT_INITIAL_WINDOW_SIZE || size > MAX_WINDOW_SIZE {
      return Err(FrameError::FlowControlError);
    }
    self.connection_window_size = Some(size);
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
  /// `CONTINUATION` frames, overriding the derived cap (four times
  /// `max_header_list_size` on heap tiers, the continuation buffer on bare
  /// `no_std`). A block over the cap ends the connection with
  /// `ENHANCE_YOUR_CALM`.
  ///
  /// Refuses values smaller than the advertised `max_header_list_size` so the
  /// assembler never rejects blocks advertised as acceptable.
  #[inline]
  pub const fn with_max_header_block_bytes(mut self, max: usize) -> Result<Self, Error> {
    if max < self.min_header_block_bytes() {
      return Err(Error::InvalidState(
        "max_header_block_bytes smaller than max_header_list_size",
      ));
    }
    self.max_header_block_bytes = Some(max);
    Ok(self)
  }

  /// Sets the maximum `CONTINUATION` frames allowed per header block.
  ///
  /// Refuses values too small to carry the advertised `max_header_list_size` in
  /// frames of `16_384` octets, the size peers may keep using whatever our
  /// `SETTINGS_MAX_FRAME_SIZE` is.
  #[inline]
  pub const fn with_max_continuation_frames(mut self, max: u32) -> Result<Self, Error> {
    if max < self.min_continuation_frames() {
      return Err(Error::InvalidState(
        "max_continuation_frames too small for max_header_list_size",
      ));
    }
    self.max_continuation_frames = Some(max);
    Ok(self)
  }

  /// Sets the maximum parameters allowed in a single inbound `SETTINGS` frame.
  #[must_use]
  #[inline]
  pub const fn with_max_settings_params_per_frame(mut self, max: u32) -> Self {
    self.max_settings_params_per_frame = max;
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

  /// Sets the connection-lifetime cap on stream errors caused by bad peer
  /// frames before closing with `ENHANCE_YOUR_CALM`.
  #[must_use]
  #[inline]
  pub const fn with_max_peer_stream_errors(mut self, max: u32) -> Self {
    self.max_peer_stream_errors = max;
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

  /// Returns local inbound `SETTINGS_HEADER_TABLE_SIZE`.
  #[inline]
  pub const fn header_table_size(&self) -> u32 {
    self.header_table_size
  }

  /// Returns the local HPACK encoder dynamic table size cap in octets.
  #[inline]
  pub const fn encoder_table_size(&self) -> u32 {
    self.encoder_table_size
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

  /// Returns the explicitly configured initial connection receive window size,
  /// or `None` to use the tier default (`1 MiB` on heap tiers, `65_535` on
  /// bare `no_std`).
  #[inline]
  pub const fn connection_window_size(&self) -> Option<u32> {
    self.connection_window_size
  }

  /// Returns the effective initial connection receive window size for heap
  /// (`is_heap == true`) or bare `no_std` (`is_heap == false`) connections.
  #[inline]
  pub(crate) const fn effective_connection_window_size(&self, is_heap: bool) -> u32 {
    match self.connection_window_size {
      Some(size) => size,
      None if is_heap => DEFAULT_CONNECTION_WINDOW_SIZE,
      None => DEFAULT_INITIAL_WINDOW_SIZE,
    }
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

  /// Returns the minimum compressed header-block cap required for
  /// `max_header_list_size`.
  #[inline]
  pub(crate) const fn min_header_block_bytes(&self) -> usize {
    min_header_block_bytes_for(self.max_header_list_size)
  }

  /// Returns the minimum `CONTINUATION` frame cap required to transport
  /// `max_header_list_size` octets in frames of `16_384` octets.
  #[inline]
  pub(crate) const fn min_continuation_frames(&self) -> u32 {
    continuation_frames_for(min_header_block_bytes_for(self.max_header_list_size))
  }

  /// Returns the smallest continuation buffer a bare `no_std` connection
  /// accepts: the explicit [`Limits::with_max_header_block_bytes`] cap, or
  /// `max_header_list_size`.
  #[inline]
  pub(crate) const fn bare_min_header_block_bytes(&self) -> usize {
    let min = self.min_header_block_bytes();
    match self.max_header_block_bytes {
      Some(v) if v > min => v,
      _ => min,
    }
  }

  /// Returns the compressed header-block byte cap of heap tiers: the explicit
  /// [`Limits::with_max_header_block_bytes`] cap, or four times
  /// `max_header_list_size`. On bare `no_std` the continuation buffer sets the
  /// cap unless an explicit one is given.
  #[inline]
  pub const fn max_header_block_bytes(&self) -> usize {
    block_cap_for(self.max_header_block_bytes, self.max_header_list_size, None)
  }

  /// Returns the per-block `CONTINUATION` frame cap of heap tiers: the explicit
  /// [`Limits::with_max_continuation_frames`] cap, or the frames of `16_384`
  /// octets that [`Limits::max_header_block_bytes`] needs (at least `32`).
  #[inline]
  pub const fn max_continuation_frames(&self) -> u32 {
    self
      .continuation_caps_for(Some(self.max_header_list_size), None)
      .1
  }

  /// Computes the continuation assembler caps (block bytes, `CONTINUATION`
  /// frames) for an acknowledged `max_header_list_size` (`None` falls back to
  /// the configured one) on a heap tier (`bare_buffer == None`) or a bare tier
  /// with a continuation buffer of `bare_buffer` octets.
  ///
  /// Explicit caller caps win. Otherwise the block cap is four times the list
  /// size on heap tiers and the buffer on bare `no_std`, and the frame cap is
  /// derived from the block cap with frames of `16_384` octets, whatever our
  /// `SETTINGS_MAX_FRAME_SIZE` is.
  #[inline]
  pub(crate) const fn continuation_caps_for(
    &self,
    list_size: Option<u32>,
    bare_buffer: Option<usize>,
  ) -> (usize, u32) {
    let ls = match list_size {
      Some(v) => v,
      None => self.max_header_list_size,
    };
    let block_bytes = block_cap_for(self.max_header_block_bytes, ls, bare_buffer);
    let cont_frames = match self.max_continuation_frames {
      Some(v) => {
        let min_cont = continuation_frames_for(min_header_block_bytes_for(ls));
        if v > min_cont { v } else { min_cont }
      }
      None => {
        let derived = continuation_frames_for(block_bytes);
        if derived > DEFAULT_MAX_CONTINUATION_FRAMES {
          derived
        } else {
          DEFAULT_MAX_CONTINUATION_FRAMES
        }
      }
    };
    (block_bytes, cont_frames)
  }

  /// Returns the per-frame `SETTINGS` parameter count cap.
  #[inline]
  pub const fn max_settings_params_per_frame(&self) -> u32 {
    self.max_settings_params_per_frame
  }

  /// Returns the pending peer-triggered control-response cap.
  #[inline]
  pub const fn max_pending_control_frames(&self) -> u32 {
    self.max_pending_control_frames
  }

  /// Returns the connection-lifetime cap on stream errors caused by bad peer
  /// frames.
  #[inline]
  pub const fn max_peer_stream_errors(&self) -> u32 {
    self.max_peer_stream_errors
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

#[inline]
const fn min_header_block_bytes_for(list_size: u32) -> usize {
  list_size as usize
}

/// The compressed header-block cap: an explicit cap (never below the list
/// size), else the bare continuation buffer, else four times the list size.
#[inline]
const fn block_cap_for(
  explicit: Option<usize>,
  list_size: u32,
  bare_buffer: Option<usize>,
) -> usize {
  let min = min_header_block_bytes_for(list_size);
  match (explicit, bare_buffer) {
    (Some(v), _) => {
      if v > min {
        v
      } else {
        min
      }
    }
    (None, Some(buffer)) => buffer,
    (None, None) => min.saturating_mul(HEADER_LIST_OVERRUN_FACTOR),
  }
}

/// `CONTINUATION` frames needed to carry `block_bytes` in frames of `16_384`
/// octets (the frame size every peer may use, RFC 9113 §4.2).
#[inline]
const fn continuation_frames_for(block_bytes: usize) -> u32 {
  let frames = block_bytes.div_ceil(DEFAULT_MAX_FRAME_SIZE as usize);
  if frames > u32::MAX as usize {
    u32::MAX
  } else {
    frames as u32
  }
}
