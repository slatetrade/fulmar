//! HTTP/2 `SETTINGS` parameters (RFC 9113 §6.5.2, RFC 8441 §3, RFC 9218 §5.1).

use core::fmt;

use crate::{
  DEFAULT_HEADER_TABLE_SIZE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE,
  MAX_MAX_FRAME_SIZE,
  error::{BufferTooSmallDetail, FrameError},
  stream_id::MAX_STREAM_ID,
};

/// Wire length in octets of a single `SETTINGS` parameter (`id: u16` + `value: u32`).
pub const SETTING_LEN: usize = 6;

/// `SETTINGS_HEADER_TABLE_SIZE` (`0x01`, RFC 9113 §6.5.2).
pub const SETTING_HEADER_TABLE_SIZE: u16 = 0x01;
/// `SETTINGS_ENABLE_PUSH` (`0x02`, RFC 9113 §6.5.2).
pub const SETTING_ENABLE_PUSH: u16 = 0x02;
/// `SETTINGS_MAX_CONCURRENT_STREAMS` (`0x03`, RFC 9113 §6.5.2).
pub const SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x03;
/// `SETTINGS_INITIAL_WINDOW_SIZE` (`0x04`, RFC 9113 §6.5.2).
pub const SETTING_INITIAL_WINDOW_SIZE: u16 = 0x04;
/// `SETTINGS_MAX_FRAME_SIZE` (`0x05`, RFC 9113 §6.5.2).
pub const SETTING_MAX_FRAME_SIZE: u16 = 0x05;
/// `SETTINGS_MAX_HEADER_LIST_SIZE` (`0x06`, RFC 9113 §6.5.2).
pub const SETTING_MAX_HEADER_LIST_SIZE: u16 = 0x06;
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, RFC 8441 §3).
pub const SETTING_ENABLE_CONNECT_PROTOCOL: u16 = 0x08;
/// `SETTINGS_NO_RFC7540_PRIORITIES` (`0x09`, RFC 9218 §5.1).
pub const SETTING_NO_RFC7540_PRIORITIES: u16 = 0x09;

/// A single raw `(identifier, value)` parameter carried inside a `SETTINGS` frame
/// (RFC 9113 §6.5.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct Setting {
  id: u16,
  value: u32,
}

impl Setting {
  /// Constructs a raw `SETTINGS` parameter pair.
  #[inline]
  pub const fn new(id: u16, value: u32) -> Self {
    Self { id, value }
  }

  /// Returns the 16-bit setting identifier.
  #[inline]
  pub const fn id(&self) -> u16 {
    self.id
  }

  /// Returns the 32-bit setting value.
  #[inline]
  pub const fn value(&self) -> u32 {
    self.value
  }

  /// Validates this parameter against role-independent RFC 9113 §6.5.2,
  /// RFC 8441 §3, and RFC 9218 §5.1 value constraints.
  ///
  /// Unknown setting identifiers are always accepted.
  #[inline]
  pub const fn validate(&self) -> Result<(), FrameError> {
    match self.id {
      SETTING_ENABLE_PUSH | SETTING_ENABLE_CONNECT_PROTOCOL | SETTING_NO_RFC7540_PRIORITIES
        if self.value > 1 =>
      {
        Err(FrameError::ProtocolError)
      }
      SETTING_INITIAL_WINDOW_SIZE if self.value > MAX_STREAM_ID => {
        Err(FrameError::FlowControlError)
      }
      SETTING_MAX_FRAME_SIZE
        if self.value < DEFAULT_MAX_FRAME_SIZE || self.value > MAX_MAX_FRAME_SIZE =>
      {
        Err(FrameError::ProtocolError)
      }
      _ => Ok(()),
    }
  }
}

/// Zero-allocation iterator over the 6-octet `(identifier, value)` entries of a
/// validated `SETTINGS` frame payload (RFC 9113 §6.5.1).
#[derive(Clone)]
pub struct SettingsIter<'a> {
  chunks: core::slice::Iter<'a, [u8; SETTING_LEN]>,
}

impl fmt::Debug for SettingsIter<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SettingsIter")
      .field("remaining", &self.chunks.len())
      .finish_non_exhaustive()
  }
}

impl<'a> SettingsIter<'a> {
  pub(crate) fn new(payload: &'a [u8]) -> Self {
    let (chunks, _) = payload.as_chunks::<SETTING_LEN>();
    Self {
      chunks: chunks.iter(),
    }
  }
}

impl Iterator for SettingsIter<'_> {
  type Item = Setting;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let [i0, i1, v0, v1, v2, v3] = *self.chunks.next()?;
    Some(Setting {
      id: u16::from_be_bytes([i0, i1]),
      value: u32::from_be_bytes([v0, v1, v2, v3]),
    })
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    self.chunks.size_hint()
  }
}

impl ExactSizeIterator for SettingsIter<'_> {}

/// Validated HTTP/2 connection settings (RFC 9113 §6.5.2, RFC 8441 §3,
/// RFC 9218 §5.1).
///
/// Every field is held within its RFC-defined legal range:
/// `initial_window_size <= 2^31 - 1` and
/// `16_384 <= max_frame_size <= 16_777_215`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Settings {
  header_table_size: u32,
  enable_push: bool,
  max_concurrent_streams: Option<u32>,
  initial_window_size: u32,
  max_frame_size: u32,
  max_header_list_size: Option<u32>,
  enable_connect_protocol: bool,
  no_rfc7540_priorities: bool,
}

impl Default for Settings {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl Settings {
  /// Returns the RFC 9113 §6.5.2 initial settings baseline (table size 4096,
  /// push enabled, unlimited concurrent streams, window 65535, max frame size
  /// 16384, unlimited header list size, Extended CONNECT off, RFC 7540
  /// priorities enabled).
  #[inline]
  pub const fn new() -> Self {
    Self {
      header_table_size: DEFAULT_HEADER_TABLE_SIZE,
      enable_push: true,
      max_concurrent_streams: None,
      initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
      max_frame_size: DEFAULT_MAX_FRAME_SIZE,
      max_header_list_size: None,
      enable_connect_protocol: false,
      no_rfc7540_priorities: false,
    }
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

  /// Returns `SETTINGS_MAX_CONCURRENT_STREAMS` (`None` means unlimited).
  #[inline]
  pub const fn max_concurrent_streams(&self) -> Option<u32> {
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

  /// Returns `SETTINGS_MAX_HEADER_LIST_SIZE` (`None` means unlimited).
  #[inline]
  pub const fn max_header_list_size(&self) -> Option<u32> {
    self.max_header_list_size
  }

  /// Returns `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441 §3).
  #[inline]
  pub const fn enable_connect_protocol(&self) -> bool {
    self.enable_connect_protocol
  }

  /// Returns `SETTINGS_NO_RFC7540_PRIORITIES` (RFC 9218 §5.1).
  #[inline]
  pub const fn no_rfc7540_priorities(&self) -> bool {
    self.no_rfc7540_priorities
  }

  /// Sets `SETTINGS_HEADER_TABLE_SIZE`.
  #[must_use]
  #[inline]
  pub const fn with_header_table_size(mut self, size: u32) -> Self {
    self.header_table_size = size;
    self
  }

  /// Sets `SETTINGS_ENABLE_PUSH`.
  #[must_use]
  #[inline]
  pub const fn with_enable_push(mut self, enable: bool) -> Self {
    self.enable_push = enable;
    self
  }

  /// Sets `SETTINGS_MAX_CONCURRENT_STREAMS`.
  #[must_use]
  #[inline]
  pub const fn with_max_concurrent_streams(mut self, max: Option<u32>) -> Self {
    self.max_concurrent_streams = max;
    self
  }

  /// Sets `SETTINGS_INITIAL_WINDOW_SIZE`, rejecting values above `2^31 - 1`
  /// with [`FrameError::FlowControlError`] (RFC 9113 §6.5.2).
  #[inline]
  pub const fn with_initial_window_size(mut self, size: u32) -> Result<Self, FrameError> {
    if size > MAX_STREAM_ID {
      return Err(FrameError::FlowControlError);
    }
    self.initial_window_size = size;
    Ok(self)
  }

  /// Sets `SETTINGS_MAX_FRAME_SIZE`, rejecting values outside
  /// `16_384..=16_777_215` with [`FrameError::ProtocolError`] (RFC 9113 §6.5.2).
  #[inline]
  pub const fn with_max_frame_size(mut self, size: u32) -> Result<Self, FrameError> {
    if size < DEFAULT_MAX_FRAME_SIZE || size > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::ProtocolError);
    }
    self.max_frame_size = size;
    Ok(self)
  }

  /// Sets `SETTINGS_MAX_HEADER_LIST_SIZE`.
  #[must_use]
  #[inline]
  pub const fn with_max_header_list_size(mut self, size: Option<u32>) -> Self {
    self.max_header_list_size = size;
    self
  }

  /// Sets `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441 §3).
  #[must_use]
  #[inline]
  pub const fn with_enable_connect_protocol(mut self, enable: bool) -> Self {
    self.enable_connect_protocol = enable;
    self
  }

  /// Sets `SETTINGS_NO_RFC7540_PRIORITIES` (RFC 9218 §5.1).
  #[must_use]
  #[inline]
  pub const fn with_no_rfc7540_priorities(mut self, disable: bool) -> Self {
    self.no_rfc7540_priorities = disable;
    self
  }

  /// Validates and applies one raw [`Setting`] parameter (RFC 9113 §6.5.2).
  ///
  /// Unknown setting identifiers are ignored. Duplicate identifiers are
  /// permitted by HTTP/2 and applied in wire order (last value wins).
  #[inline]
  pub fn apply_setting(&mut self, setting: Setting) -> Result<(), FrameError> {
    setting.validate()?;
    match setting.id {
      SETTING_HEADER_TABLE_SIZE => {
        self.header_table_size = setting.value;
      }
      SETTING_ENABLE_PUSH => {
        self.enable_push = setting.value == 1;
      }
      SETTING_MAX_CONCURRENT_STREAMS => {
        self.max_concurrent_streams = Some(setting.value);
      }
      SETTING_INITIAL_WINDOW_SIZE => {
        self.initial_window_size = setting.value;
      }
      SETTING_MAX_FRAME_SIZE => {
        self.max_frame_size = setting.value;
      }
      SETTING_MAX_HEADER_LIST_SIZE => {
        self.max_header_list_size = Some(setting.value);
      }
      SETTING_ENABLE_CONNECT_PROTOCOL => {
        if self.enable_connect_protocol && setting.value == 0 {
          return Err(FrameError::ProtocolError);
        }
        self.enable_connect_protocol = setting.value == 1;
      }
      SETTING_NO_RFC7540_PRIORITIES => {
        self.no_rfc7540_priorities = setting.value == 1;
      }
      // RFC 9113 §6.5.2: unknown setting identifiers MUST be ignored.
      _ => {}
    }
    Ok(())
  }

  /// Decodes and validates a raw `SETTINGS` payload from the RFC 9113 §6.5.2
  /// default baseline, returning the resulting [`Settings`].
  ///
  /// Rejects payloads whose length is not a multiple of 6 octets with
  /// [`FrameError::FrameSizeError`].
  #[inline]
  pub fn decode_payload(payload: &[u8]) -> Result<Self, FrameError> {
    let (_, remainder) = payload.as_chunks::<SETTING_LEN>();
    if !remainder.is_empty() {
      return Err(FrameError::FrameSizeError);
    }
    let mut settings = Self::new();
    for setting in SettingsIter::new(payload) {
      settings.apply_setting(setting)?;
    }
    Ok(settings)
  }

  /// Returns the exact payload length in octets that [`encode_payload`] will
  /// write for this settings set.
  ///
  /// [`encode_payload`]: Self::encode_payload
  #[inline]
  pub const fn encoded_len(&self) -> usize {
    let mut len = 0usize;
    if self.header_table_size != DEFAULT_HEADER_TABLE_SIZE {
      len = len.saturating_add(SETTING_LEN);
    }
    if !self.enable_push {
      len = len.saturating_add(SETTING_LEN);
    }
    if self.max_concurrent_streams.is_some() {
      len = len.saturating_add(SETTING_LEN);
    }
    if self.initial_window_size != DEFAULT_INITIAL_WINDOW_SIZE {
      len = len.saturating_add(SETTING_LEN);
    }
    if self.max_frame_size != DEFAULT_MAX_FRAME_SIZE {
      len = len.saturating_add(SETTING_LEN);
    }
    if self.max_header_list_size.is_some() {
      len = len.saturating_add(SETTING_LEN);
    }
    if self.enable_connect_protocol {
      len = len.saturating_add(SETTING_LEN);
    }
    if self.no_rfc7540_priorities {
      len = len.saturating_add(SETTING_LEN);
    }
    len
  }

  /// Encodes all settings that differ from the RFC 9113 §6.5.2 default baseline
  /// as 6-octet `(id, value)` pairs into `out`, returning the bytes written.
  ///
  /// Rejects undersized destinations before writing any bytes and reports the
  /// complete required length in [`BufferTooSmallDetail::needed`].
  #[inline]
  pub fn encode_payload(&self, out: &mut [u8]) -> Result<usize, FrameError> {
    let needed = self.encoded_len();
    if out.len() < needed {
      return Err(FrameError::Buffer(BufferTooSmallDetail::new(
        needed,
        out.len(),
      )));
    }
    let mut at = 0usize;
    if self.header_table_size != DEFAULT_HEADER_TABLE_SIZE {
      at = write_setting(out, at, SETTING_HEADER_TABLE_SIZE, self.header_table_size)?;
    }
    if !self.enable_push {
      at = write_setting(out, at, SETTING_ENABLE_PUSH, 0)?;
    }
    if let Some(max) = self.max_concurrent_streams {
      at = write_setting(out, at, SETTING_MAX_CONCURRENT_STREAMS, max)?;
    }
    if self.initial_window_size != DEFAULT_INITIAL_WINDOW_SIZE {
      at = write_setting(
        out,
        at,
        SETTING_INITIAL_WINDOW_SIZE,
        self.initial_window_size,
      )?;
    }
    if self.max_frame_size != DEFAULT_MAX_FRAME_SIZE {
      at = write_setting(out, at, SETTING_MAX_FRAME_SIZE, self.max_frame_size)?;
    }
    if let Some(max) = self.max_header_list_size {
      at = write_setting(out, at, SETTING_MAX_HEADER_LIST_SIZE, max)?;
    }
    if self.enable_connect_protocol {
      at = write_setting(out, at, SETTING_ENABLE_CONNECT_PROTOCOL, 1)?;
    }
    if self.no_rfc7540_priorities {
      at = write_setting(out, at, SETTING_NO_RFC7540_PRIORITIES, 1)?;
    }
    Ok(at)
  }
}

/// Partial set of local HTTP/2 `SETTINGS` parameter changes for
/// `Connection::update_settings` (RFC 9113 §6.5.2 / §6.5.3).
///
/// Any parameter left unset preserves its latest queued (or active) value, so
/// consecutive `update_settings` calls before a peer `SETTINGS ACK` compose
/// cleanly without reverting earlier changes.
///
/// `SETTINGS_NO_RFC7540_PRIORITIES` is intentionally absent because RFC 9218
/// §2.1 forbids changing it after the initial `SETTINGS` frame.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub struct SettingsUpdate {
  header_table_size: Option<u32>,
  enable_push: Option<bool>,
  max_concurrent_streams: Option<Option<u32>>,
  initial_window_size: Option<u32>,
  max_frame_size: Option<u32>,
  max_header_list_size: Option<Option<u32>>,
  enable_connect_protocol: Option<bool>,
}

impl SettingsUpdate {
  /// Creates an empty settings update that leaves every parameter unchanged.
  #[inline]
  pub const fn new() -> Self {
    Self {
      header_table_size: None,
      enable_push: None,
      max_concurrent_streams: None,
      initial_window_size: None,
      max_frame_size: None,
      max_header_list_size: None,
      enable_connect_protocol: None,
    }
  }

  /// Returns `true` when no parameters are scheduled to change.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.header_table_size.is_none()
      && self.enable_push.is_none()
      && self.max_concurrent_streams.is_none()
      && self.initial_window_size.is_none()
      && self.max_frame_size.is_none()
      && self.max_header_list_size.is_none()
      && self.enable_connect_protocol.is_none()
  }

  /// Updates `SETTINGS_HEADER_TABLE_SIZE`.
  #[must_use]
  #[inline]
  pub const fn with_header_table_size(mut self, size: u32) -> Self {
    self.header_table_size = Some(size);
    self
  }

  /// Updates `SETTINGS_ENABLE_PUSH`.
  #[must_use]
  #[inline]
  pub const fn with_enable_push(mut self, enable: bool) -> Self {
    self.enable_push = Some(enable);
    self
  }

  /// Updates `SETTINGS_MAX_CONCURRENT_STREAMS` (`None` removes the cap by
  /// advertising `u32::MAX` on the wire).
  #[must_use]
  #[inline]
  pub const fn with_max_concurrent_streams(mut self, max: Option<u32>) -> Self {
    self.max_concurrent_streams = Some(max);
    self
  }

  /// Updates `SETTINGS_INITIAL_WINDOW_SIZE`, rejecting values above `2^31 - 1`
  /// with [`FrameError::FlowControlError`] (RFC 9113 §6.5.2).
  #[inline]
  pub const fn with_initial_window_size(mut self, size: u32) -> Result<Self, FrameError> {
    if size > MAX_STREAM_ID {
      return Err(FrameError::FlowControlError);
    }
    self.initial_window_size = Some(size);
    Ok(self)
  }

  /// Updates `SETTINGS_MAX_FRAME_SIZE`, rejecting values outside
  /// `16_384..=16_777_215` with [`FrameError::ProtocolError`] (RFC 9113 §6.5.2).
  #[inline]
  pub const fn with_max_frame_size(mut self, size: u32) -> Result<Self, FrameError> {
    if size < DEFAULT_MAX_FRAME_SIZE || size > MAX_MAX_FRAME_SIZE {
      return Err(FrameError::ProtocolError);
    }
    self.max_frame_size = Some(size);
    Ok(self)
  }

  /// Updates `SETTINGS_MAX_HEADER_LIST_SIZE` (`None` removes the cap by
  /// advertising `u32::MAX` on the wire).
  #[must_use]
  #[inline]
  pub const fn with_max_header_list_size(mut self, size: Option<u32>) -> Self {
    self.max_header_list_size = Some(size);
    self
  }

  /// Updates `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441 §3).
  #[must_use]
  #[inline]
  pub const fn with_enable_connect_protocol(mut self, enable: bool) -> Self {
    self.enable_connect_protocol = Some(enable);
    self
  }

  /// Returns the requested `SETTINGS_HEADER_TABLE_SIZE` change, if any.
  #[inline]
  pub const fn header_table_size(&self) -> Option<u32> {
    self.header_table_size
  }

  /// Returns the requested `SETTINGS_ENABLE_PUSH` change, if any.
  #[inline]
  pub const fn enable_push(&self) -> Option<bool> {
    self.enable_push
  }

  /// Returns the requested `SETTINGS_MAX_CONCURRENT_STREAMS` change, if any.
  #[inline]
  pub const fn max_concurrent_streams(&self) -> Option<Option<u32>> {
    self.max_concurrent_streams
  }

  /// Returns the requested `SETTINGS_INITIAL_WINDOW_SIZE` change, if any.
  #[inline]
  pub const fn initial_window_size(&self) -> Option<u32> {
    self.initial_window_size
  }

  /// Returns the requested `SETTINGS_MAX_FRAME_SIZE` change, if any.
  #[inline]
  pub const fn max_frame_size(&self) -> Option<u32> {
    self.max_frame_size
  }

  /// Returns the requested `SETTINGS_MAX_HEADER_LIST_SIZE` change, if any.
  #[inline]
  pub const fn max_header_list_size(&self) -> Option<Option<u32>> {
    self.max_header_list_size
  }

  /// Returns the requested `SETTINGS_ENABLE_CONNECT_PROTOCOL` change, if any.
  #[inline]
  pub const fn enable_connect_protocol(&self) -> Option<bool> {
    self.enable_connect_protocol
  }

  /// Applies all explicitly set changes onto `base`, leaving unnamed settings
  /// untouched.
  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[inline]
  pub(crate) const fn apply_to(self, mut base: Settings) -> Settings {
    if let Some(v) = self.header_table_size {
      base.header_table_size = v;
    }
    if let Some(v) = self.enable_push {
      base.enable_push = v;
    }
    if let Some(v) = self.max_concurrent_streams {
      base.max_concurrent_streams = v;
    }
    if let Some(v) = self.initial_window_size {
      base.initial_window_size = v;
    }
    if let Some(v) = self.max_frame_size {
      base.max_frame_size = v;
    }
    if let Some(v) = self.max_header_list_size {
      base.max_header_list_size = v;
    }
    if let Some(v) = self.enable_connect_protocol {
      base.enable_connect_protocol = v;
    }
    base
  }
}

/// Validates an ordered sequence of `SETTINGS` parameters against per-entry
/// bounds ([`Setting::validate`]) and RFC 8441 §3 ordering rules (forbidding a
/// `1` to `0` downgrade on [`SETTING_ENABLE_CONNECT_PROTOCOL`]).
///
/// Unknown identifiers, equal duplicates, and `0` to `1` transitions are
/// preserved in wire order.
#[inline]
pub(crate) fn validate_settings_sequence(
  params: impl IntoIterator<Item = Setting>,
) -> Result<(), FrameError> {
  let mut connect_enabled = false;
  for setting in params {
    setting.validate()?;
    if setting.id == SETTING_ENABLE_CONNECT_PROTOCOL {
      if setting.value == 1 {
        connect_enabled = true;
      } else if connect_enabled {
        return Err(FrameError::ProtocolError);
      }
    }
  }
  Ok(())
}

/// Writes one 6-octet setting entry into `out` at `at`, returning `at + 6`.
#[inline]
pub(crate) fn write_setting(
  out: &mut [u8],
  at: usize,
  id: u16,
  value: u32,
) -> Result<usize, FrameError> {
  let have = out.len();
  let needed = at.saturating_add(SETTING_LEN);
  let Some(rest) = out.get_mut(at..) else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(needed, have)));
  };
  let Some((dst, _)) = rest.split_first_chunk_mut::<SETTING_LEN>() else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(needed, have)));
  };
  let [i0, i1] = id.to_be_bytes();
  let [v0, v1, v2, v3] = value.to_be_bytes();
  *dst = [i0, i1, v0, v1, v2, v3];
  Ok(needed)
}
