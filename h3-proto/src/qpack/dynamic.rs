//! RFC 9204 QPACK dynamic field-section codec, encoder/decoder state machines,
//! blocked-stream tracking, and outbound encoder/decoder stream buffering.
//!
//! Used only when `Connection::configure_qpack` enables dynamic-table support
//! on heap tiers (`std` / `alloc` / `no-atomic`). Bare `no_std` and default
//! static-only connections leave `HeapExtras::qpack` as `None` with zero heap
//! allocation and zero overhead.

use std::{collections::VecDeque, string::String, vec::Vec};

use super::{
  QpackError,
  dynamic_table::{
    DynamicTable, MAX_DYNAMIC_TABLE_CAPACITY, MAX_QPACK_STRING_LEN, decode_required_insert_count,
    encode_required_insert_count, entry_size,
  },
  encode::EncodeError,
  huffman,
  int::{decode_int, encode_int},
  static_table,
  stream_codec::{
    DecoderInstruction, DecoderStreamDecoder, EncoderInstruction, EncoderStreamDecoder,
    push_insert_count_increment, push_insert_literal, push_insert_name_ref, push_section_ack,
    push_set_capacity, push_stream_cancellation,
  },
};
use crate::{
  error::{BufferTooSmallDetail, H3Error, TruncatedDetail},
  event::StreamId,
};

/// Upper bound on buffered post-HEADERS stream bytes held while a stream is
/// blocked waiting for QPACK encoder-stream instructions (64 KiB per stream).
pub const MAX_BLOCKED_TAIL_BYTES: usize = 65_536;

/// Upper bound on pending outbound bytes queued for either the QPACK encoder
/// stream (`0x02`) or decoder stream (`0x03`) (128 KiB).
pub const MAX_QPACK_OUT_BYTES: usize = 131_072;

/// Upper bound on distinct unacknowledged sections tracked per stream on the
/// QPACK encoder.
const MAX_UNACKED_SECTIONS_PER_STREAM: usize = 64;

/// Decoded RFC 9204 §4.5.1 QPACK field-section prefix.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct DynamicPrefix {
  ric: u64,
  base: u64,
  body_offset: usize,
}

impl DynamicPrefix {
  /// Reconstructed Required Insert Count (RFC 9204 §4.5.1.1).
  #[inline]
  pub const fn ric(self) -> u64 {
    self.ric
  }

  /// Reconstructed Base index (RFC 9204 §4.5.1.2).
  #[inline]
  pub const fn base(self) -> u64 {
    self.base
  }

  /// Byte offset of the first field line representation after the prefix.
  #[inline]
  pub const fn body_offset(self) -> usize {
    self.body_offset
  }
}

/// Outcome error of decoding a QPACK field section with dynamic-table support.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum DynamicDecodeError {
  /// The section references entries beyond the decoder's current `insert_count`
  /// and must wait until `insert_count >= ric` (RFC 9204 §2.1.2).
  Blocked(u64),
  /// A wire QPACK decompression violation (`QPACK_DECOMPRESSION_FAILED`).
  Protocol(QpackError),
  /// A local representation limit (non-UTF-8 octets or outbound ack buffer
  /// saturation) with no wire QPACK error anywhere in the section.
  LocalLimit,
}

/// Parses an RFC 9204 §4.5.1 QPACK field-section prefix against
/// `max_table_capacity` and the decoder's `total_insert_count`.
pub fn parse_dynamic_prefix(
  input: &[u8],
  max_table_capacity: usize,
  total_insert_count: u64,
) -> Result<DynamicPrefix, QpackError> {
  let (ric_n, encoded_ric) = decode_int(input, 8)?;
  let ric = decode_required_insert_count(encoded_ric, max_table_capacity, total_insert_count)?;
  let rest = input
    .get(ric_n..)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  let &sign_byte = rest
    .first()
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  let sign = (sign_byte & 0x80) != 0;
  let (base_n, delta_base) = decode_int(rest, 7)?;
  let base = if sign {
    ric
      .checked_sub(delta_base)
      .and_then(|v| v.checked_sub(1))
      .ok_or(QpackError::BadDynamicIndex)?
  } else {
    ric.checked_add(delta_base).ok_or(QpackError::BadInteger)?
  };
  Ok(DynamicPrefix {
    ric,
    base,
    body_offset: ric_n.saturating_add(base_n),
  })
}

/// Decodes a prefixed string (raw or Huffman-coded) from `input[*pos..]`,
/// advancing `*pos`. Returns raw decoded octets so wire Huffman validation
/// always precedes UTF-8 representation checks.
fn decode_string_bytes(
  input: &[u8],
  pos: &mut usize,
  prefix_bits: u32,
  huff_mask: u8,
) -> Result<Vec<u8>, QpackError> {
  let &b = input
    .get(*pos)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  let huff = (b & huff_mask) != 0;
  let rest = input
    .get(*pos..)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  let (consumed, len) = decode_int(rest, prefix_bits)?;
  *pos = pos.saturating_add(consumed);
  let len = usize::try_from(len).map_err(|_| QpackError::BadInteger)?;
  let end = pos
    .checked_add(len)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  let raw = input
    .get(*pos..end)
    .ok_or(QpackError::Truncated(TruncatedDetail::new(1)))?;
  *pos = end;
  if !huff {
    return Ok(raw.to_vec());
  }
  if raw.is_empty() {
    return Ok(Vec::new());
  }
  let bound = raw
    .len()
    .saturating_add(raw.len().wrapping_shr(1))
    .saturating_add(raw.len().wrapping_shr(3))
    .saturating_add(1);
  let mut decoded = std::vec![0u8; bound];
  let written = huffman::decode(raw, &mut decoded)?;
  decoded.truncate(written);
  Ok(decoded)
}

/// Decodes an entire RFC 9204 §4.5 field section using `table` (supporting all
/// five field-line representations: static/dynamic Indexed, Post-Base Indexed,
/// static/dynamic Literal With Name Ref, Post-Base Literal With Name Ref, and
/// Literal With Literal Name), appending UTF-8 `(name, value)` pairs into `out`
/// and returning the decoded `Required Insert Count`.
///
/// Preserves wire-over-local error precedence: if a line contains non-UTF-8
/// octets, remaining lines are still wire-validated so a subsequent wire QPACK
/// violation always reports [`DynamicDecodeError::Protocol`].
pub fn decode_field_section_dynamic(
  input: &[u8],
  table: &DynamicTable,
  out: &mut Vec<(String, String)>,
) -> Result<u64, DynamicDecodeError> {
  out.clear();
  let prefix = parse_dynamic_prefix(input, table.max_capacity(), table.insert_count())
    .map_err(DynamicDecodeError::Protocol)?;
  if prefix.ric > table.insert_count() {
    return Err(DynamicDecodeError::Blocked(prefix.ric));
  }
  let mut pos = prefix.body_offset;
  let mut local_err = false;
  while pos < input.len() {
    let &b = input
      .get(pos)
      .ok_or(DynamicDecodeError::Protocol(QpackError::Truncated(
        TruncatedDetail::new(1),
      )))?;
    let rest = input
      .get(pos..)
      .ok_or(DynamicDecodeError::Protocol(QpackError::Truncated(
        TruncatedDetail::new(1),
      )))?;
    if b & 0x80 != 0 {
      // RFC 9204 §4.5.2: Indexed Field Line (1 T Index(6+)).
      let is_static = (b & 0x40) != 0;
      let (n, idx) = decode_int(rest, 6).map_err(DynamicDecodeError::Protocol)?;
      pos = pos.saturating_add(n);
      if is_static {
        let sidx = usize::try_from(idx)
          .map_err(|_| DynamicDecodeError::Protocol(QpackError::BadStaticIndex))?;
        let (name, value) = static_table::entry(sidx)
          .ok_or(DynamicDecodeError::Protocol(QpackError::BadStaticIndex))?;
        if !local_err {
          out.push((String::from(name), String::from(value)));
        }
      } else {
        let (name_b, value_b) = table
          .get_pre_base(prefix.base, prefix.ric, idx)
          .map_err(DynamicDecodeError::Protocol)?;
        push_bytes_pair(name_b, value_b, out, &mut local_err);
      }
    } else if b & 0x40 != 0 {
      // RFC 9204 §4.5.4: Literal Field Line With Name Reference (0 1 N T Index(4+)).
      let is_static = (b & 0x10) != 0;
      let (n, idx) = decode_int(rest, 4).map_err(DynamicDecodeError::Protocol)?;
      pos = pos.saturating_add(n);
      let name_bytes: &[u8] = if is_static {
        let sidx = usize::try_from(idx)
          .map_err(|_| DynamicDecodeError::Protocol(QpackError::BadStaticIndex))?;
        static_table::entry(sidx)
          .ok_or(DynamicDecodeError::Protocol(QpackError::BadStaticIndex))?
          .0
          .as_bytes()
      } else {
        table
          .get_pre_base(prefix.base, prefix.ric, idx)
          .map_err(DynamicDecodeError::Protocol)?
          .0
      };
      let val_bytes =
        decode_string_bytes(input, &mut pos, 7, 0x80).map_err(DynamicDecodeError::Protocol)?;
      push_bytes_pair(name_bytes, &val_bytes, out, &mut local_err);
    } else if b & 0x20 != 0 {
      // RFC 9204 §4.5.6: Literal Field Line With Literal Name (0 0 1 N H NameLen(3+)).
      let name_bytes =
        decode_string_bytes(input, &mut pos, 3, 0x08).map_err(DynamicDecodeError::Protocol)?;
      let val_bytes =
        decode_string_bytes(input, &mut pos, 7, 0x80).map_err(DynamicDecodeError::Protocol)?;
      push_bytes_pair(&name_bytes, &val_bytes, out, &mut local_err);
    } else if b & 0x10 != 0 {
      // RFC 9204 §4.5.3: Indexed Field Line With Post-Base Index (0 0 0 1 Index(4+)).
      let (n, idx) = decode_int(rest, 4).map_err(DynamicDecodeError::Protocol)?;
      pos = pos.saturating_add(n);
      let (name_b, value_b) = table
        .get_post_base(prefix.base, prefix.ric, idx)
        .map_err(DynamicDecodeError::Protocol)?;
      push_bytes_pair(name_b, value_b, out, &mut local_err);
    } else {
      // RFC 9204 §4.5.5: Literal Field Line With Post-Base Name Reference (0 0 0 0 N Index(3+)).
      let (n, idx) = decode_int(rest, 3).map_err(DynamicDecodeError::Protocol)?;
      pos = pos.saturating_add(n);
      let (name_b, _) = table
        .get_post_base(prefix.base, prefix.ric, idx)
        .map_err(DynamicDecodeError::Protocol)?;
      let val_bytes =
        decode_string_bytes(input, &mut pos, 7, 0x80).map_err(DynamicDecodeError::Protocol)?;
      push_bytes_pair(name_b, &val_bytes, out, &mut local_err);
    }
  }
  if local_err {
    out.clear();
    return Err(DynamicDecodeError::LocalLimit);
  }
  Ok(prefix.ric)
}

fn push_bytes_pair(
  name_b: &[u8],
  value_b: &[u8],
  out: &mut Vec<(String, String)>,
  local_err: &mut bool,
) {
  if *local_err {
    return;
  }
  match (core::str::from_utf8(name_b), core::str::from_utf8(value_b)) {
    (Ok(n), Ok(v)) => out.push((String::from(n), String::from(v))),
    _ => *local_err = true,
  }
}

/// Writes a dynamic field-section prefix (`EncodedInsertCount` + `Sign` +
/// `DeltaBase`) into `out`, returning bytes written.
fn write_dynamic_prefix(
  out: &mut [u8],
  ric: u64,
  base: u64,
  max_table_capacity: usize,
) -> Result<usize, QpackError> {
  let enc_ric = encode_required_insert_count(ric, max_table_capacity)?;
  let at = encode_int(out, 0, enc_ric, 8, 0x00)?;
  if base >= ric {
    let delta = base.saturating_sub(ric);
    encode_int(out, at, delta, 7, 0x00)
  } else {
    let delta = ric
      .checked_sub(base)
      .and_then(|v| v.checked_sub(1))
      .ok_or(QpackError::BadInteger)?;
    encode_int(out, at, delta, 7, 0x80)
  }
}

fn encode_raw_str(
  out: &mut [u8],
  at: usize,
  s: &str,
  prefix_bits: u32,
  flags: u8,
) -> Result<usize, QpackError> {
  let bytes = s.as_bytes();
  let len = u64::try_from(bytes.len()).map_err(|_| QpackError::BadInteger)?;
  let body_at = encode_int(out, at, len, prefix_bits, flags)?;
  let have = out.len();
  let end = body_at
    .checked_add(bytes.len())
    .ok_or_else(|| QpackError::Buffer(BufferTooSmallDetail::new(body_at, have)))?;
  let dst = out
    .get_mut(body_at..end)
    .ok_or_else(|| QpackError::Buffer(BufferTooSmallDetail::new(end, have)))?;
  dst.copy_from_slice(bytes);
  Ok(end)
}

/// Planned wire encoding for one field line after dynamic-table lookup/insertion.
enum PlannedLine {
  StaticIndexed(usize),
  DynamicIndexed(u64),
  StaticNameRef(usize),
  DynamicNameRef(u64),
  Literal,
}

/// Contiguous outbound byte queue for a single QPACK unidirectional stream
/// (`QpackEncOut` or `QpackDecOut`) matching `GoAwayTx`'s poll-advances and
/// `consume_transmit` partial-write contract.
pub(crate) struct QpackOutBuf {
  buf: Vec<u8>,
  head: usize,
  in_flight: usize,
  consume_seen: bool,
  stalled: bool,
}

impl QpackOutBuf {
  pub(crate) const fn new() -> Self {
    Self {
      buf: Vec::new(),
      head: 0,
      in_flight: 0,
      consume_seen: false,
      stalled: false,
    }
  }

  #[inline]
  pub(crate) fn pending_len(&self) -> usize {
    self.buf.len().saturating_sub(self.head)
  }

  #[inline]
  pub(crate) fn has_pending(&self) -> bool {
    self.pending_len() > 0
  }

  #[inline]
  pub(crate) const fn is_stalled(&self) -> bool {
    self.stalled
  }

  #[inline]
  pub(crate) fn clear_stall(&mut self) {
    self.stalled = false;
  }

  pub(crate) fn clear(&mut self) {
    self.buf.clear();
    self.head = 0;
    self.in_flight = 0;
    self.consume_seen = false;
    self.stalled = false;
  }

  pub(crate) fn has_room(&self, extra: usize) -> bool {
    self.pending_len().saturating_add(extra) <= MAX_QPACK_OUT_BYTES
  }

  pub(crate) fn extend(&mut self, bytes: &[u8]) -> bool {
    if !self.has_room(bytes.len()) {
      return false;
    }
    self.buf.extend_from_slice(bytes);
    true
  }

  pub(crate) fn reclaim(&mut self) {
    if self.in_flight == 0 {
      return;
    }
    if !self.consume_seen {
      self.head = self.head.saturating_add(self.in_flight).min(self.buf.len());
    }
    self.in_flight = 0;
    self.consume_seen = false;
    self.compact();
  }

  pub(crate) fn consume(&mut self, n: usize) {
    if self.in_flight == 0 {
      return;
    }
    let taken = n.min(self.in_flight);
    self.head = self.head.saturating_add(taken).min(self.buf.len());
    self.in_flight = self.in_flight.saturating_sub(taken);
    self.consume_seen = true;
    self.stalled = taken == 0 && self.has_pending();
    self.compact();
  }

  pub(crate) fn poll(&mut self) -> Option<&[u8]> {
    let slice = self.buf.get(self.head..)?;
    if slice.is_empty() {
      return None;
    }
    self.in_flight = slice.len();
    self.consume_seen = false;
    Some(slice)
  }

  fn compact(&mut self) {
    if self.head >= self.buf.len() {
      self.buf.clear();
      self.head = 0;
    } else if self.head >= 4096 {
      let _ = self.buf.drain(..self.head);
      self.head = 0;
    }
  }
}

/// One unacknowledged encoded field section tracked on the QPACK encoder.
struct UnackedSection {
  ric: u64,
  refs: Vec<u64>,
}

/// Stateful RFC 9204 QPACK encoder with dynamic table, encoder-stream emission,
/// reference-count eviction protection, deadlock-free blocked-stream budgeting,
/// and decoder-stream consumption (`SectionAck`, `StreamCancellation`,
/// `InsertCountIncrement`).
pub struct QpackEncoder {
  table: DynamicTable,
  local_max_cap: usize,
  peer_max_blocked_streams: u64,
  peer_configured: bool,
  dec_stream: DecoderStreamDecoder,
  unacked: Vec<(StreamId, VecDeque<UnackedSection>)>,
  pub(crate) out: QpackOutBuf,
}

impl QpackEncoder {
  /// Constructs an encoder capped at `local_max_cap` (clamped to
  /// `MAX_DYNAMIC_TABLE_CAPACITY`); remains inactive until peer `SETTINGS` are
  /// applied via [`configure_peer`](Self::configure_peer).
  pub fn new(local_max_cap: usize) -> Self {
    let cap = local_max_cap.min(MAX_DYNAMIC_TABLE_CAPACITY);
    Self {
      table: DynamicTable::new(0),
      local_max_cap: cap,
      peer_max_blocked_streams: 0,
      peer_configured: false,
      dec_stream: DecoderStreamDecoder::new(),
      unacked: Vec::new(),
      out: QpackOutBuf::new(),
    }
  }

  /// Active encoder dynamic-table capacity (`0` until peer `SETTINGS` enable it).
  #[inline]
  pub const fn active_capacity(&self) -> usize {
    self.table.capacity()
  }

  /// Read-only view of the encoder's dynamic table.
  #[inline]
  pub const fn table(&self) -> &DynamicTable {
    &self.table
  }

  /// Applies the peer's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` and
  /// `SETTINGS_QPACK_BLOCKED_STREAMS`, emitting `Set Dynamic Table Capacity` on
  /// the encoder stream when a non-zero capacity is negotiated.
  pub fn configure_peer(&mut self, peer_max_cap: u64, peer_max_blocked_streams: u64) {
    if self.peer_configured {
      return;
    }
    self.peer_configured = true;
    self.peer_max_blocked_streams = peer_max_blocked_streams;
    let peer_cap = usize::try_from(peer_max_cap)
      .unwrap_or(usize::MAX)
      .min(MAX_DYNAMIC_TABLE_CAPACITY);
    self.table = DynamicTable::new(peer_cap);
    let active_cap = self.local_max_cap.min(peer_cap);
    if active_cap > 0
      && self.table.set_capacity(active_cap).is_ok()
      && let Ok(cap_u64) = u64::try_from(active_cap)
    {
      let mut tmp = Vec::with_capacity(10);
      if push_set_capacity(&mut tmp, cap_u64).is_ok() {
        let _ = self.out.extend(&tmp);
      }
    }
  }

  /// Feeds inbound peer decoder-stream (`0x03`) bytes, processing `SectionAck`,
  /// `StreamCancellation`, and `InsertCountIncrement`.
  pub fn feed_decoder_stream(&mut self, bytes: &[u8]) -> Result<(), H3Error> {
    let table = &mut self.table;
    let unacked = &mut self.unacked;
    self
      .dec_stream
      .feed(bytes, |instr| match instr {
        DecoderInstruction::SectionAck(id) => {
          let Some(pos) = unacked.iter().position(|(sid, _)| *sid == id) else {
            return Err(H3Error::QpackDecoderStreamError);
          };
          let Some((_, queue)) = unacked.get_mut(pos) else {
            return Err(H3Error::QpackDecoderStreamError);
          };
          let Some(sec) = queue.pop_front() else {
            return Err(H3Error::QpackDecoderStreamError);
          };
          for abs in sec.refs {
            table.release_ref(abs);
          }
          table.note_acknowledged_ric(sec.ric);
          if queue.is_empty() {
            let _ = unacked.swap_remove(pos);
          }
          Ok(())
        }
        DecoderInstruction::StreamCancellation(id) => {
          if let Some(pos) = unacked.iter().position(|(sid, _)| *sid == id) {
            let (_, queue) = unacked.swap_remove(pos);
            for sec in queue {
              for abs in sec.refs {
                table.release_ref(abs);
              }
            }
          }
          Ok(())
        }
        DecoderInstruction::InsertCountIncrement(inc) => table
          .increment_known_received(inc)
          .map_err(|_| H3Error::QpackDecoderStreamError),
      })
      .map_err(|e| match e {
        Ok(_) => H3Error::QpackDecoderStreamError,
        Err(h3) => h3,
      })
  }

  /// Releases any tracked unacknowledged sections for a cancelled local stream
  /// (e.g. if stream registration failed after encoding).
  pub fn cancel_stream(&mut self, id: StreamId) {
    if let Some(pos) = self.unacked.iter().position(|(sid, _)| *sid == id) {
      let (_, queue) = self.unacked.swap_remove(pos);
      for sec in queue {
        for abs in sec.refs {
          self.table.release_ref(abs);
        }
      }
    }
  }

  /// Counts distinct streams currently holding an unacknowledged section whose
  /// `ric > known_received_count` (potentially blocked at the peer decoder).
  fn risky_stream_count(&self) -> u64 {
    let krc = self.table.known_received_count();
    let mut count = 0u64;
    for (_, queue) in &self.unacked {
      if queue.iter().any(|s| s.ric > krc) {
        count = count.saturating_add(1);
      }
    }
    count
  }

  /// Whether `id` may reference entries at or above `known_received_count`
  /// without exceeding the peer's `SETTINGS_QPACK_BLOCKED_STREAMS` budget.
  fn can_risk_block(&self, id: StreamId) -> bool {
    if self.peer_max_blocked_streams == 0 {
      return false;
    }
    let krc = self.table.known_received_count();
    if self
      .unacked
      .iter()
      .any(|(sid, q)| *sid == id && q.iter().any(|s| s.ric > krc))
    {
      return true;
    }
    self.risky_stream_count() < self.peer_max_blocked_streams
  }

  /// Whether inserting one more entry into the dynamic table respects the RFC
  /// 9204 §4.5.1.1 `MaxEntries` wrap-around window (`insert_count - krc < MaxEntries`).
  fn can_insert_within_window(&self) -> bool {
    let max_entries = self.table.max_entries();
    if max_entries == 0 {
      return false;
    }
    self
      .table
      .insert_count()
      .saturating_sub(self.table.known_received_count())
      < max_entries
  }

  /// Encodes a pre-validated slice of `(name, value)` pairs into `out` using
  /// the dynamic table when active and stream-safe, returning bytes written.
  ///
  /// Any dynamic insertions are emitted onto `self.out` (`QpackEncOut`). Entry
  /// reference counts and `UnackedSection` tracking are committed ONLY if the
  /// full field section fits in `out` (so a `BufferExhausted` refusal leaves no
  /// leaked references).
  pub fn encode_pairs(
    &mut self,
    stream_id: Option<StreamId>,
    pairs: &[(String, String)],
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    let Some(id) = stream_id.filter(|_| self.table.capacity() > 0) else {
      return super::encode::encode_field_section(
        pairs.iter().map(|(n, v)| (n.as_str(), v.as_str())),
        out,
      )
      .map_err(|e| match e {
        QpackError::Buffer(_) => EncodeError::BufferExhausted,
        other => EncodeError::Qpack(other),
      });
    };

    // Guard per-stream unacked depth; fall back to static-only if saturated.
    let stream_unacked_len = self
      .unacked
      .iter()
      .find(|(sid, _)| *sid == id)
      .map_or(0, |(_, q)| q.len());
    if stream_unacked_len >= MAX_UNACKED_SECTIONS_PER_STREAM {
      return super::encode::encode_field_section(
        pairs.iter().map(|(n, v)| (n.as_str(), v.as_str())),
        out,
      )
      .map_err(|e| match e {
        QpackError::Buffer(_) => EncodeError::BufferExhausted,
        other => EncodeError::Qpack(other),
      });
    }

    let allow_risky = self.can_risk_block(id);
    let max_ref_exclusive = if allow_risky {
      u64::MAX
    } else {
      self.table.known_received_count()
    };

    // Pass 1: choose representation per line and optionally insert worthwhile
    // non-static pairs into the dynamic table (only when unreferenced eviction
    // succeeds, within the MaxEntries window, and within MAX_QPACK_OUT_BYTES).
    let mut plan: Vec<PlannedLine> = Vec::with_capacity(pairs.len());
    let mut referenced_abs: Vec<u64> = Vec::new();
    let mut max_abs: Option<u64> = None;

    for (name, value) in pairs {
      let nb = name.as_bytes();
      let vb = value.as_bytes();
      if let Some(sidx) = static_table::find_name_value(name, value) {
        plan.push(PlannedLine::StaticIndexed(sidx));
        continue;
      }
      if let Some(abs) = self.table.find_name_value(nb, vb, max_ref_exclusive) {
        plan.push(PlannedLine::DynamicIndexed(abs));
        referenced_abs.push(abs);
        max_abs = Some(max_abs.map_or(abs, |m| m.max(abs)));
        continue;
      }
      // Consider inserting into the dynamic table if it fits comfortably
      // (`<= capacity / 2` to avoid thrashing single-entry evictions) and
      // is not a huge string.
      let static_name = static_table::find_name(name);
      let half_cap = self.table.capacity().wrapping_shr(1);
      let can_try_insert = nb.len() <= MAX_QPACK_STRING_LEN
        && vb.len() <= MAX_QPACK_STRING_LEN
        && entry_size(nb.len(), vb.len()).is_some_and(|sz| sz <= half_cap)
        && self.can_insert_within_window()
        && self
          .out
          .has_room(nb.len().saturating_add(vb.len()).saturating_add(24));

      let mut inserted_abs: Option<u64> = None;
      if can_try_insert && !is_sensitive_header(name) {
        let mut enc_tmp = Vec::with_capacity(nb.len().saturating_add(vb.len()).saturating_add(16));
        let wire_ok = if let Some(sidx) = static_name {
          u64::try_from(sidx)
            .ok()
            .is_some_and(|idx| push_insert_name_ref(&mut enc_tmp, true, idx, vb).is_ok())
        } else {
          push_insert_literal(&mut enc_tmp, nb, vb).is_ok()
        };
        if wire_ok
          && self.out.has_room(enc_tmp.len())
          && let Ok(abs) = self.table.insert(nb, vb)
        {
          let _ = self.out.extend(&enc_tmp);
          inserted_abs = Some(abs);
        }
      }

      if let Some(abs) = inserted_abs
        && allow_risky
      {
        plan.push(PlannedLine::DynamicIndexed(abs));
        referenced_abs.push(abs);
        max_abs = Some(max_abs.map_or(abs, |m| m.max(abs)));
        continue;
      }
      if let Some(sidx) = static_name {
        plan.push(PlannedLine::StaticNameRef(sidx));
      } else if let Some(abs) = self.table.find_name(nb, max_ref_exclusive) {
        plan.push(PlannedLine::DynamicNameRef(abs));
        referenced_abs.push(abs);
        max_abs = Some(max_abs.map_or(abs, |m| m.max(abs)));
      } else {
        plan.push(PlannedLine::Literal);
      }
    }

    // Check that every planned dynamic reference is still live (an insertion
    // later in the same pass could have evicted an earlier unreferenced entry
    // in the same section — if so, degrade that line safely to static/literal).
    let mut final_max_abs: Option<u64> = None;
    let mut final_refs: Vec<u64> = Vec::with_capacity(referenced_abs.len());
    for (idx, item) in plan.iter_mut().enumerate() {
      match *item {
        PlannedLine::DynamicIndexed(abs) => {
          if self.table.get_abs(abs).is_ok() {
            final_refs.push(abs);
            final_max_abs = Some(final_max_abs.map_or(abs, |m| m.max(abs)));
          } else if let Some((name, _)) = pairs.get(idx)
            && let Some(sidx) = static_table::find_name(name)
          {
            *item = PlannedLine::StaticNameRef(sidx);
          } else {
            *item = PlannedLine::Literal;
          }
        }
        PlannedLine::DynamicNameRef(abs) => {
          if self.table.get_abs(abs).is_ok() {
            final_refs.push(abs);
            final_max_abs = Some(final_max_abs.map_or(abs, |m| m.max(abs)));
          } else if let Some((name, _)) = pairs.get(idx)
            && let Some(sidx) = static_table::find_name(name)
          {
            *item = PlannedLine::StaticNameRef(sidx);
          } else {
            *item = PlannedLine::Literal;
          }
        }
        _ => {}
      }
    }

    let ric = final_max_abs.map_or(0, |m| m.saturating_add(1));
    // Using Base = RIC lets every referenced entry (abs < RIC == Base) use
    // compact pre-base relative indices `Base - 1 - abs`.
    let base = ric;
    let map_err = |e: QpackError| match e {
      QpackError::Buffer(_) => EncodeError::BufferExhausted,
      other => EncodeError::Qpack(other),
    };

    let mut at =
      write_dynamic_prefix(out, ric, base, self.table.max_capacity()).map_err(map_err)?;
    for (item, (name, value)) in plan.iter().zip(pairs.iter()) {
      at = match *item {
        PlannedLine::StaticIndexed(sidx) => {
          let idx = u64::try_from(sidx).map_err(|_| EncodeError::Qpack(QpackError::BadInteger))?;
          encode_int(out, at, idx, 6, 0b1100_0000).map_err(map_err)?
        }
        PlannedLine::DynamicIndexed(abs) => {
          let rel = base
            .checked_sub(1)
            .and_then(|top| top.checked_sub(abs))
            .ok_or(EncodeError::Qpack(QpackError::BadDynamicIndex))?;
          encode_int(out, at, rel, 6, 0b1000_0000).map_err(map_err)?
        }
        PlannedLine::StaticNameRef(sidx) => {
          let idx = u64::try_from(sidx).map_err(|_| EncodeError::Qpack(QpackError::BadInteger))?;
          let at = encode_int(out, at, idx, 4, 0b0101_0000).map_err(map_err)?;
          encode_raw_str(out, at, value, 7, 0x00).map_err(map_err)?
        }
        PlannedLine::DynamicNameRef(abs) => {
          let rel = base
            .checked_sub(1)
            .and_then(|top| top.checked_sub(abs))
            .ok_or(EncodeError::Qpack(QpackError::BadDynamicIndex))?;
          let at = encode_int(out, at, rel, 4, 0b0100_0000).map_err(map_err)?;
          encode_raw_str(out, at, value, 7, 0x00).map_err(map_err)?
        }
        PlannedLine::Literal => {
          let at = encode_raw_str(out, at, name, 3, 0b0010_0000).map_err(map_err)?;
          encode_raw_str(out, at, value, 7, 0x00).map_err(map_err)?
        }
      };
    }

    // Commit reference counts and unacked-section tracking ONLY after the full
    // field section fit into `out`.
    if ric > 0 {
      for &abs in &final_refs {
        let _ = self.table.add_ref(abs);
      }
      let sec = UnackedSection {
        ric,
        refs: final_refs,
      };
      if let Some((_, queue)) = self.unacked.iter_mut().find(|(sid, _)| *sid == id) {
        queue.push_back(sec);
      } else {
        let mut queue = VecDeque::new();
        queue.push_back(sec);
        self.unacked.push((id, queue));
      }
    }
    Ok(at)
  }
}

/// Headers that carry secrets or high-cardinality unique values and should not
/// be inserted into the dynamic table (RFC 9204 §7.1).
fn is_sensitive_header(name: &str) -> bool {
  matches!(
    name,
    "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
  )
}

/// Parked state for a stream blocked waiting for `insert_count >= ric`.
pub(crate) struct BlockedEntry {
  pub(crate) id: StreamId,
  pub(crate) ric: u64,
  pub(crate) tail: Vec<u8>,
  pub(crate) deferred_fin: bool,
  pub(crate) signalled: bool,
}

/// Stateful RFC 9204 QPACK decoder with dynamic table, encoder-stream
/// consumption, bounded blocked-stream tracking, and decoder-stream emission
/// (`SectionAck`, `StreamCancellation`, `InsertCountIncrement`).
pub struct QpackDecoder {
  table: DynamicTable,
  max_blocked_streams: u64,
  enc_stream: EncoderStreamDecoder,
  decoder_known_received: u64,
  blocked: Vec<BlockedEntry>,
  /// Guaranteed-delivery FIFO of newly unblocked stream IDs awaiting
  /// `Connection::poll_event()` (bounded by `max_blocked_streams` and
  /// deduplicated by `StreamId`, so bursts of `> EVENT_CAP` unblocked streams
  /// are never silently dropped).
  pending_unblocked: VecDeque<StreamId>,
  pub(crate) deferred_retire: Vec<(StreamId, bool)>,
  pub(crate) deferred_uni_free: Vec<StreamId>,
  pub(crate) out: QpackOutBuf,
}

impl QpackDecoder {
  /// Constructs a decoder configured with local `SETTINGS_QPACK_MAX_TABLE_CAPACITY`
  /// and `SETTINGS_QPACK_BLOCKED_STREAMS`.
  pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
    Self {
      table: DynamicTable::new(max_table_capacity.min(MAX_DYNAMIC_TABLE_CAPACITY)),
      max_blocked_streams,
      enc_stream: EncoderStreamDecoder::new(),
      decoder_known_received: 0,
      blocked: Vec::new(),
      pending_unblocked: VecDeque::new(),
      deferred_retire: Vec::new(),
      deferred_uni_free: Vec::new(),
      out: QpackOutBuf::new(),
    }
  }

  /// Queues a guaranteed-delivery `Event::StreamUnblocked(id)` notification
  /// (deduplicated by `StreamId`).
  pub(crate) fn push_unblocked(&mut self, id: StreamId) {
    if !self.pending_unblocked.contains(&id) {
      self.pending_unblocked.push_back(id);
    }
  }

  /// Pops the next queued unblocked stream ID in FIFO order.
  pub(crate) fn pop_unblocked(&mut self) -> Option<StreamId> {
    self.pending_unblocked.pop_front()
  }

  /// Read-only view of the decoder's dynamic table.
  #[inline]
  pub const fn table(&self) -> &DynamicTable {
    &self.table
  }

  /// Configured `SETTINGS_QPACK_BLOCKED_STREAMS` ceiling.
  #[inline]
  pub const fn max_blocked_streams(&self) -> u64 {
    self.max_blocked_streams
  }

  /// Number of streams currently parked waiting on encoder-stream inserts.
  #[inline]
  pub fn blocked_count(&self) -> usize {
    self.blocked.len()
  }

  /// Whether `id` currently has a parked blocked entry (either still waiting
  /// or ready to replay on the next `handle_stream`).
  pub fn is_blocked(&self, id: StreamId) -> bool {
    self.blocked.iter().any(|b| b.id == id)
  }

  /// Whether `id` is parked AND its `ric <= table.insert_count()` (ready for
  /// replay).
  pub fn is_ready_to_unblock(&self, id: StreamId) -> bool {
    let ic = self.table.insert_count();
    self.blocked.iter().any(|b| b.id == id && b.ric <= ic)
  }

  /// Appends late bytes received while `id` is still blocked. Returns `false`
  /// if appending would exceed [`MAX_BLOCKED_TAIL_BYTES`].
  pub fn append_blocked_tail(&mut self, id: StreamId, bytes: &[u8]) -> bool {
    let Some(entry) = self.blocked.iter_mut().find(|b| b.id == id) else {
      return true;
    };
    if entry.tail.len().saturating_add(bytes.len()) > MAX_BLOCKED_TAIL_BYTES {
      return false;
    }
    entry.tail.extend_from_slice(bytes);
    true
  }

  /// Records a peer FIN received while `id` is blocked/awaiting replay.
  pub fn set_deferred_fin(&mut self, id: StreamId) -> bool {
    let Some(entry) = self.blocked.iter_mut().find(|b| b.id == id) else {
      return false;
    };
    entry.deferred_fin = true;
    true
  }

  /// Takes `id`'s parked entry once it is ready to replay (`ric <= insert_count`).
  pub(crate) fn take_ready(&mut self, id: StreamId) -> Option<BlockedEntry> {
    let ic = self.table.insert_count();
    let pos = self
      .blocked
      .iter()
      .position(|b| b.id == id && b.ric <= ic)?;
    Some(self.blocked.swap_remove(pos))
  }

  /// Parks stream `id` waiting for `ric`, enforcing `max_blocked_streams`
  /// (`QPACK_DECOMPRESSION_FAILED`, RFC 9204 §2.1.2) and `MAX_BLOCKED_TAIL_BYTES`
  /// (`H3_EXCESSIVE_LOAD`).
  pub(crate) fn park_blocked(
    &mut self,
    id: StreamId,
    ric: u64,
    tail: &[u8],
    deferred_fin: bool,
  ) -> Result<(), H3Error> {
    if tail.len() > MAX_BLOCKED_TAIL_BYTES {
      return Err(H3Error::ExcessiveLoad);
    }
    if let Some(existing) = self.blocked.iter_mut().find(|b| b.id == id) {
      existing.ric = ric;
      existing.tail.clear();
      existing.tail.extend_from_slice(tail);
      existing.deferred_fin |= deferred_fin;
      existing.signalled = false;
      return Ok(());
    }
    let current = u64::try_from(self.blocked.len()).unwrap_or(u64::MAX);
    if current >= self.max_blocked_streams {
      return Err(H3Error::QpackDecompressionFailed);
    }
    self.blocked.push(BlockedEntry {
      id,
      ric,
      tail: tail.to_vec(),
      deferred_fin,
      signalled: false,
    });
    Ok(())
  }

  /// Feeds inbound peer encoder-stream (`0x02`) bytes, applying all instructions
  /// to the dynamic table, invoking `on_unblocked` for every newly unblocked
  /// stream, and emitting `InsertCountIncrement` when unacknowledged inserts
  /// are not covered by a pending blocked stream's imminent `SectionAck`.
  pub fn feed_encoder_stream(
    &mut self,
    bytes: &[u8],
    mut on_unblocked: impl FnMut(StreamId),
  ) -> Result<(), H3Error> {
    let table = &mut self.table;
    self
      .enc_stream
      .feed(bytes, |instr| apply_encoder_instruction(table, instr))
      .map_err(|e| match e {
        Ok(_) => H3Error::QpackEncoderStreamError,
        Err(h3) => h3,
      })?;
    let ic = self.table.insert_count();
    for entry in &mut self.blocked {
      if !entry.signalled && entry.ric <= ic {
        entry.signalled = true;
        on_unblocked(entry.id);
      }
    }
    self.maybe_emit_insert_count_increment()?;
    Ok(())
  }

  /// Decodes a dynamic field section on `stream_id` into `out` and queues
  /// `SectionAck(stream_id)` on the decoder stream when `ric > 0`.
  pub fn decode_section(
    &mut self,
    stream_id: StreamId,
    input: &[u8],
    out: &mut Vec<(String, String)>,
  ) -> Result<(), DynamicDecodeError> {
    let ric = decode_field_section_dynamic(input, &self.table, out)?;
    if ric > 0 {
      let mut tmp = Vec::with_capacity(10);
      if push_section_ack(&mut tmp, stream_id).is_err() || !self.out.extend(&tmp) {
        out.clear();
        return Err(DynamicDecodeError::LocalLimit);
      }
      if ric > self.decoder_known_received {
        self.decoder_known_received = ric;
      }
    }
    Ok(())
  }

  /// Handles cancellation/reset of inbound stream `id`: removes any parked
  /// blocked state or pending unblocked notification, emits
  /// `StreamCancellation(id)` on the decoder stream, and flushes an
  /// `InsertCountIncrement` if unacknowledged inserts remain. Returns
  /// `Err(H3Error::ExcessiveLoad)` if the outbound decoder buffer is full so
  /// `StreamCancellation` is never silently dropped.
  pub fn on_stream_cancelled(&mut self, id: StreamId) -> Result<(), H3Error> {
    if let Some(pos) = self.blocked.iter().position(|b| b.id == id) {
      let _ = self.blocked.swap_remove(pos);
    }
    self.pending_unblocked.retain(|&sid| sid != id);
    if self.table.max_capacity() > 0 {
      let mut tmp = Vec::with_capacity(10);
      push_stream_cancellation(&mut tmp, id).map_err(|_| H3Error::QpackDecoderStreamError)?;
      if !self.out.extend(&tmp) {
        return Err(H3Error::ExcessiveLoad);
      }
      self.maybe_emit_insert_count_increment()?;
    }
    Ok(())
  }

  fn maybe_emit_insert_count_increment(&mut self) -> Result<(), H3Error> {
    let ic = self.table.insert_count();
    if ic <= self.decoder_known_received {
      return Ok(());
    }
    // RFC 9204 §2.2.2.3: omit InsertCountIncrement only when an already-ready
    // stream (`ric == ic`) is about to acknowledge `ic` via SectionAck AND the
    // unacknowledged delta has not reached `MaxEntries`. Never suppress when
    // only still-blocked streams (`ric > ic`) exist, which would deadlock an
    // encoder waiting for KnownReceivedCount to advance.
    let ready_exact = self.blocked.iter().any(|b| b.ric == ic);
    let window_full =
      ic.saturating_sub(self.decoder_known_received) >= self.table.max_entries().max(1);
    if ready_exact && !window_full {
      return Ok(());
    }
    let delta = ic.saturating_sub(self.decoder_known_received);
    let mut tmp = Vec::with_capacity(10);
    push_insert_count_increment(&mut tmp, delta).map_err(|_| H3Error::QpackEncoderStreamError)?;
    if !self.out.extend(&tmp) {
      return Err(H3Error::ExcessiveLoad);
    }
    self.decoder_known_received = ic;
    Ok(())
  }
}

fn apply_encoder_instruction(
  table: &mut DynamicTable,
  instr: EncoderInstruction,
) -> Result<(), H3Error> {
  match instr {
    EncoderInstruction::SetCapacity(cap) => {
      let cap = usize::try_from(cap).map_err(|_| H3Error::QpackEncoderStreamError)?;
      table
        .set_capacity(cap)
        .map_err(|_| H3Error::QpackEncoderStreamError)
    }
    EncoderInstruction::InsertWithNameRef(payload) => {
      if payload.is_static() {
        let idx = usize::try_from(payload.index()).map_err(|_| H3Error::QpackEncoderStreamError)?;
        let (name, _) = static_table::entry(idx).ok_or(H3Error::QpackEncoderStreamError)?;
        table
          .insert(name.as_bytes(), payload.value())
          .map_err(|_| H3Error::QpackEncoderStreamError)?;
      } else {
        // Clone name BEFORE insert so evicting the referenced entry during
        // insertion stays valid (RFC 9204 §3.2.2).
        let name_copy = table
          .get_encoder_relative(payload.index())
          .map_err(|_| H3Error::QpackEncoderStreamError)?
          .0
          .to_vec();
        table
          .insert(&name_copy, payload.value())
          .map_err(|_| H3Error::QpackEncoderStreamError)?;
      }
      Ok(())
    }
    EncoderInstruction::InsertWithLiteralName(payload) => {
      table
        .insert(payload.name(), payload.value())
        .map_err(|_| H3Error::QpackEncoderStreamError)?;
      Ok(())
    }
    EncoderInstruction::Duplicate(rel) => {
      table
        .duplicate(rel)
        .map_err(|_| H3Error::QpackEncoderStreamError)?;
      Ok(())
    }
  }
}

/// Connection-owned bundle of RFC 9204 QPACK dynamic encoder, dynamic decoder,
/// and transient single-call replay/decoded buffers (boxed behind `Option` on
/// `Connection` so idle/static-only connections pay zero heap allocation).
pub struct DynamicQpack {
  pub(crate) encoder: QpackEncoder,
  pub(crate) decoder: QpackDecoder,
  /// Transient buffer holding replayed tail bytes + new input while an
  /// unblocked stream drains inside one `Connection::handle_stream` call.
  pub(crate) replay_buf: Vec<u8>,
  /// Transient buffer holding the decoded UTF-8 field lines of the most recent
  /// dynamically decoded HEADERS / PUSH_PROMISE section.
  pub(crate) decoded: Vec<(String, String)>,
}

impl DynamicQpack {
  /// Constructs a dynamic QPACK pair with local decoder ceiling
  /// `max_table_capacity` (also used as the encoder's local capacity ceiling)
  /// and `max_blocked_streams`.
  pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
    Self {
      encoder: QpackEncoder::new(max_table_capacity),
      decoder: QpackDecoder::new(max_table_capacity, max_blocked_streams),
      replay_buf: Vec::new(),
      decoded: Vec::new(),
    }
  }

  /// Read-only view of the QPACK encoder.
  #[inline]
  pub const fn encoder(&self) -> &QpackEncoder {
    &self.encoder
  }

  /// Read-only view of the QPACK decoder.
  #[inline]
  pub const fn decoder(&self) -> &QpackDecoder {
    &self.decoder
  }

  /// Configures the encoder once peer `SETTINGS` arrive.
  pub fn configure_peer(&mut self, peer_max_cap: u64, peer_max_blocked_streams: u64) {
    self
      .encoder
      .configure_peer(peer_max_cap, peer_max_blocked_streams);
  }

  /// Drops queued outbound encoder/decoder stream bytes and pending unblocked
  /// notifications when the connection fails.
  pub(crate) fn clear_outbound(&mut self) {
    self.encoder.out.clear();
    self.decoder.out.clear();
    self.decoder.pending_unblocked.clear();
  }
}

/// Collects a [`Headers`](crate::headers::Headers) supplier in a single traversal into `(pairs, decoded_size)`
/// while enforcing `max_decoded` (`MAX_FIELD_SECTION_SIZE`, RFC 9114 §4.2.2) before
/// dynamic encoding.
pub(crate) fn collect_headers_with_limit<H: crate::headers::Headers + ?Sized>(
  headers: &H,
  max_decoded: Option<usize>,
) -> Result<(Vec<(String, String)>, usize), EncodeError> {
  let mut pairs = Vec::new();
  let mut decoded_size = 0usize;
  let mut enc_err: Option<EncodeError> = None;
  headers
    .for_each(&mut |n, v| {
      if enc_err.is_some() {
        return;
      }
      decoded_size = decoded_size
        .saturating_add(n.len())
        .saturating_add(v.len())
        .saturating_add(32);
      if let Some(limit) = max_decoded
        && decoded_size > limit
      {
        enc_err = Some(EncodeError::TooLarge);
        return;
      }
      pairs.push((String::from(n), String::from(v)));
    })
    .map_err(EncodeError::Supplier)?;
  if let Some(err) = enc_err {
    return Err(err);
  }
  Ok((pairs, decoded_size))
}
