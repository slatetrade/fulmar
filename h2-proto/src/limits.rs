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

/// Default cap on queued outbound header blocks (`128`).
pub const DEFAULT_MAX_OUTBOUND_FRAMES: usize = 128;

/// Default cap on the octets of our own frames that wait in the send queue
/// (`64 KiB`), and with it the largest header block that can go out.
pub const DEFAULT_MAX_OUTBOUND_OCTETS: usize = 65_536;

/// Least cap on the octets of our own frames: the client's preface, `SETTINGS`
/// and `WINDOW_UPDATE` of `Connection::start` fit into it.
const MIN_MAX_OUTBOUND_OCTETS: usize = 128;

/// Default cap on the streams that a client has open at once (`256`).
pub const DEFAULT_MAX_LOCAL_STREAMS: u32 = 256;

/// Default cap on the events that wait for the driver (`256`).
pub const DEFAULT_MAX_EVENTS: usize = 256;

/// Default cap on the `PING` frames of ours that wait for their answer (`16`).
pub const DEFAULT_MAX_PENDING_PINGS: usize = 16;

/// Default of both thresholds at which released octets become a `WINDOW_UPDATE`
/// frame (`32 KiB`).
const DEFAULT_UPDATE_THRESHOLD: u32 = 32_768;

/// Default connection-level receive window size (`1 MiB`).
///
/// Larger than the RFC 9113 §6.9.2 baseline (`65_535`) so a single unread
/// stream cannot stall all other streams on the same connection.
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
  max_outbound_octets: usize,
  max_local_streams: u32,
  max_events: usize,
  max_pending_pings: usize,
  stream_update_threshold: u32,
  connection_update_threshold: u32,
}

impl Limits {
  /// Recommended client defaults: `ENABLE_PUSH = 0`, `ENABLE_CONNECT_PROTOCOL`
  /// off, `NO_RFC7540_PRIORITIES = 1`, 128 concurrent streams, 64 KiB header
  /// list cap, 4 KiB encoder/decoder dynamic tables, 1 MiB connection receive
  /// window, and full resource-protection budgets.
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
      max_outbound_octets: DEFAULT_MAX_OUTBOUND_OCTETS,
      max_local_streams: DEFAULT_MAX_LOCAL_STREAMS,
      max_events: DEFAULT_MAX_EVENTS,
      max_pending_pings: DEFAULT_MAX_PENDING_PINGS,
      stream_update_threshold: DEFAULT_UPDATE_THRESHOLD,
      connection_update_threshold: DEFAULT_UPDATE_THRESHOLD,
    }
  }

  /// Recommended server defaults: advertises `NO_RFC7540_PRIORITIES = 1`,
  /// leaves RFC 8441 `ENABLE_CONNECT_PROTOCOL` opt-in (`false`; call
  /// [`Limits::with_enable_connect_protocol`] to advertise it), omits
  /// `SETTINGS_ENABLE_PUSH` on the wire (RFC 9113 §6.5.2), 128 concurrent
  /// streams, 64 KiB header list cap, 4 KiB encoder/decoder dynamic tables,
  /// 1 MiB connection receive window, and resource-protection bounds.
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
      max_outbound_octets: DEFAULT_MAX_OUTBOUND_OCTETS,
      max_local_streams: 0,
      max_events: DEFAULT_MAX_EVENTS,
      max_pending_pings: DEFAULT_MAX_PENDING_PINGS,
      stream_update_threshold: DEFAULT_UPDATE_THRESHOLD,
      connection_update_threshold: DEFAULT_UPDATE_THRESHOLD,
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
  /// cannot stall all other streams on the connection. Defaults to
  /// [`DEFAULT_CONNECTION_WINDOW_SIZE`] (`1 MiB`).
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
  /// `max_header_list_size`). A block over the cap ends the connection with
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
  ///
  /// Some of them go in front of what waits in the send queue, which moves it.
  /// What all of them move does not grow with this number times the length of the
  /// queue: see [`Limits::with_max_outbound_octets`].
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

  /// Sets the maximum queued outbound header blocks.
  #[must_use]
  #[inline]
  pub const fn with_max_outbound_frames(mut self, max: usize) -> Self {
    self.max_outbound_frames = max;
    self
  }

  /// Sets how many octets of our own frames may wait in the send queue (default
  /// `64 KiB`; less than `128` counts as `128`). A call that finds no room for its
  /// frame answers [`Error::WouldBlock`]. So does the 257th control frame of ours
  /// that would wait, whatever this number is.
  ///
  /// It is also the largest header block that can go out, with the headers of its
  /// frames. A larger one is [`Error::BufferTooSmall`].
  ///
  /// The connection keeps room for its replies on top of this, so that no frame
  /// of the peer has to wait for ours: 17 octets for each of
  /// [`Limits::max_pending_control_frames`], 64 `WINDOW_UPDATE` frames of 13, and a
  /// last `GOAWAY` of 17. So the queue never holds more than this number and
  /// 18,257 octets, if `max_pending_control_frames` is the default: 83,793 with
  /// both defaults, or a little less than 82 KiB.
  ///
  /// A `PING ACK`, a `WINDOW_UPDATE` and a `RST_STREAM` go in front of what waits,
  /// and the octets behind them move on. The peer says how often, so that has a
  /// budget of this number of octets, and what the transport takes gives as much
  /// of it back. While it is used up, every frame goes behind all that waits. So
  /// the queue never moves more octets than the transport has taken, this number,
  /// and once more all that it holds, however many frames the peer sends.
  #[must_use]
  #[inline]
  pub const fn with_max_outbound_octets(mut self, max: usize) -> Self {
    self.max_outbound_octets = if max < MIN_MAX_OUTBOUND_OCTETS {
      MIN_MAX_OUTBOUND_OCTETS
    } else {
      max
    };
    self
  }

  /// Sets how many streams of our own may be open at once, whatever more the peer
  /// allows (default `256` for a client). One more is
  /// [`Error::MaxConcurrentStreams`]. A stream that has only a priority so far
  /// (`Connection::send_priority_update`) counts too when the next one gets one.
  ///
  /// A server opens no streams, and has no use for it.
  #[must_use]
  #[inline]
  pub const fn with_max_local_streams(mut self, max: u32) -> Self {
    self.max_local_streams = max;
    self
  }

  /// Sets how many events may wait for `Connection::poll_event` (default `256`).
  /// When no place is left, `Connection::handle_bytes` stops in front of the next
  /// frame that needs one.
  ///
  /// A `GOAWAY` can end every stream of ours, with an event for each and one for
  /// itself. So a number below [`Limits::max_local_streams`] and one more counts as
  /// that.
  #[must_use]
  #[inline]
  pub const fn with_max_events(mut self, max: usize) -> Self {
    self.max_events = max;
    self
  }

  /// Sets how many `PING` frames of ours may wait for their answer (default
  /// `16`). One more is [`Error::WouldBlock`]. The `PING` of
  /// `Connection::begin_graceful_shutdown` has a place of its own.
  #[must_use]
  #[inline]
  pub const fn with_max_pending_pings(mut self, max: usize) -> Self {
    self.max_pending_pings = max;
    self
  }

  /// Sets how many released octets of one stream become a `WINDOW_UPDATE` for
  /// it (default `32 KiB`; `0` counts as `1`, which sends one on every release).
  ///
  /// The credit goes out earlier when it reaches half of the stream's window,
  /// and at once when that window is empty.
  #[must_use]
  #[inline]
  pub const fn with_stream_update_threshold(mut self, octets: u32) -> Self {
    self.stream_update_threshold = if octets == 0 { 1 } else { octets };
    self
  }

  /// Sets how many released octets of all streams together become a
  /// `WINDOW_UPDATE` for the connection. Its default and its two exceptions are
  /// those of [`Limits::with_stream_update_threshold`].
  #[must_use]
  #[inline]
  pub const fn with_connection_update_threshold(mut self, octets: u32) -> Self {
    self.connection_update_threshold = if octets == 0 { 1 } else { octets };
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
  /// or `None` to use [`DEFAULT_CONNECTION_WINDOW_SIZE`].
  #[inline]
  pub const fn connection_window_size(&self) -> Option<u32> {
    self.connection_window_size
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

  /// Returns the compressed header-block byte cap: the explicit
  /// [`Limits::with_max_header_block_bytes`] cap, or four times
  /// `max_header_list_size`.
  #[inline]
  pub const fn max_header_block_bytes(&self) -> usize {
    block_cap_for(self.max_header_block_bytes, self.max_header_list_size)
  }

  /// Returns the per-block `CONTINUATION` frame cap: the explicit
  /// [`Limits::with_max_continuation_frames`] cap, or the frames of `16_384`
  /// octets that [`Limits::max_header_block_bytes`] needs (at least `32`).
  #[inline]
  pub const fn max_continuation_frames(&self) -> u32 {
    self
      .continuation_caps_for(Some(self.max_header_list_size))
      .1
  }

  /// Computes the continuation assembler caps (block bytes, `CONTINUATION`
  /// frames) for an acknowledged `max_header_list_size` (`None` falls back to
  /// the configured one).
  ///
  /// Explicit caller caps win. Otherwise the block cap is four times the list
  /// size, and the frame cap is derived from the block cap with frames of
  /// `16_384` octets, whatever our `SETTINGS_MAX_FRAME_SIZE` is.
  #[inline]
  pub(crate) const fn continuation_caps_for(&self, list_size: Option<u32>) -> (usize, u32) {
    let ls = match list_size {
      Some(v) => v,
      None => self.max_header_list_size,
    };
    let block_bytes = block_cap_for(self.max_header_block_bytes, ls);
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
  ///
  /// Streams refused for exceeding `SETTINGS_MAX_CONCURRENT_STREAMS` do not
  /// count: they cost less than accepted requests, pending replies are already
  /// bounded by [`Limits::max_pending_control_frames`], and local open-stream
  /// accounting can temporarily exceed the peer's during resets or
  /// `PRIORITY_UPDATE`.
  #[inline]
  pub const fn max_peer_stream_errors(&self) -> u32 {
    self.max_peer_stream_errors
  }

  /// Returns the outbound header-block queue cap.
  #[inline]
  pub const fn max_outbound_frames(&self) -> usize {
    self.max_outbound_frames
  }

  /// Returns how many octets of our own frames may wait in the send queue.
  #[inline]
  pub const fn max_outbound_octets(&self) -> usize {
    self.max_outbound_octets
  }

  /// Returns how many streams of our own may be open at once.
  #[inline]
  pub const fn max_local_streams(&self) -> u32 {
    self.max_local_streams
  }

  /// Returns how many events may wait, at least one more than
  /// [`Limits::max_local_streams`].
  #[inline]
  pub const fn max_events(&self) -> usize {
    let least = (self.max_local_streams as usize).saturating_add(1);
    if self.max_events < least {
      least
    } else {
      self.max_events
    }
  }

  /// Returns how many `PING` frames of ours may wait for their answer.
  #[inline]
  pub const fn max_pending_pings(&self) -> usize {
    self.max_pending_pings
  }

  /// Returns the `WINDOW_UPDATE` threshold of a stream in octets.
  #[inline]
  pub const fn stream_update_threshold(&self) -> u32 {
    self.stream_update_threshold
  }

  /// Returns the `WINDOW_UPDATE` threshold of the connection in octets.
  #[inline]
  pub const fn connection_update_threshold(&self) -> u32 {
    self.connection_update_threshold
  }
}

#[inline]
const fn min_header_block_bytes_for(list_size: u32) -> usize {
  list_size as usize
}

/// The compressed header-block cap: an explicit cap (never below the list
/// size), else four times the list size.
#[inline]
const fn block_cap_for(explicit: Option<usize>, list_size: u32) -> usize {
  let min = min_header_block_bytes_for(list_size);
  match explicit {
    Some(v) => {
      if v > min {
        v
      } else {
        min
      }
    }
    None => min.saturating_mul(HEADER_LIST_OVERRUN_FACTOR),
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
