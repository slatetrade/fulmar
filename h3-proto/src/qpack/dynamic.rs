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
    DynamicTable, ENTRY_OVERHEAD, InsertJournal, MAX_DYNAMIC_TABLE_CAPACITY, MAX_QPACK_STRING_LEN,
    decode_required_insert_count, encode_required_insert_count, entry_size,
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

/// Upper bound on aggregate decoded field-section bytes (sum of
/// `name.len() + value.len() + 32` per line, RFC 9114 §4.2.2) accepted by
/// [`decode_field_section_dynamic`] (64 KiB) to prevent indexed-line memory
/// amplification.
pub const MAX_DECODED_FIELD_SECTION_BYTES: usize = 65_536;

/// Upper bound on the number of field lines accepted in one dynamically
/// decoded QPACK field section.
pub const MAX_DECODED_FIELD_LINES: usize = 512;

/// Upper bound on distinct unacknowledged sections tracked per stream on the
/// QPACK encoder.
const MAX_UNACKED_SECTIONS_PER_STREAM: usize = 64;

/// Connection-wide ceiling on distinct streams with unacknowledged dynamic
/// sections on the QPACK encoder.
const MAX_UNACKED_STREAMS: usize = 64;

/// Connection-wide ceiling on total unacknowledged dynamic sections tracked on
/// the QPACK encoder.
const MAX_TOTAL_UNACKED_SECTIONS: usize = 256;

/// Connection-wide ceiling on total dynamic table references held across all
/// unacknowledged sections on the QPACK encoder.
const MAX_TOTAL_UNACKED_REFS: usize = 2048;

/// Local ceiling on ready-to-replay parked streams awaiting driver replay
/// calls, kept separate from the protocol `SETTINGS_QPACK_BLOCKED_STREAMS`
/// budget.
const MAX_READY_PARKED_STREAMS: usize = 64;

/// Upper bound on decoder-stream instructions held pending confirmation of an
/// unconsumed in-flight encoder or field-section transmit (RFC 9204 §4.4).
const MAX_DEFERRED_DECODER_INSTRS: usize = 256;

/// Bounded FIFO of recently peer-cancelled stream IDs remembered by
/// [`QpackEncoder`] so subsequent encodes on those streams avoid dynamic
/// references even outside a live `Connection` stream entry (RFC 9204 §2.2.2.2).
const MAX_CANCELLED_STREAMS_MEMO: usize = 64;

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

/// Parses an RFC 9204 §4.5.1 QPACK field-section prefix against the full
/// advertised `max_table_capacity` and the decoder's `total_insert_count`.
pub fn parse_dynamic_prefix(
  input: &[u8],
  max_table_capacity: u64,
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

/// Outcome of decoding one QPACK string literal within a remaining decoded-byte
/// budget, avoiding oversized temporary allocations while still validating
/// wire Huffman coding.
enum DecodedString<'a> {
  Borrowed(&'a [u8]),
  Owned(Vec<u8>),
  /// Wire-valid literal that exceeded the remaining local decoded budget (or
  /// arrived after an earlier local limit).
  OverBudget,
}

impl DecodedString<'_> {
  fn as_bytes(&self) -> Option<&[u8]> {
    match self {
      Self::Borrowed(s) => Some(s),
      Self::Owned(v) => Some(v.as_slice()),
      Self::OverBudget => None,
    }
  }
}

/// Remaining byte budget for the next literal string inside
/// [`decode_field_section_body`], or `None` once a local limit has already
/// triggered or the fixed per-line / name overhead leaves no room.
#[inline]
fn remaining_string_budget(
  local_err: bool,
  line_count: usize,
  decoded_bytes: usize,
  overhead: usize,
) -> Option<usize> {
  if local_err || line_count >= MAX_DECODED_FIELD_LINES {
    return None;
  }
  let used = decoded_bytes.checked_add(overhead)?;
  MAX_DECODED_FIELD_SECTION_BYTES.checked_sub(used)
}

/// Decodes a prefixed string (raw or Huffman-coded) from `input[*pos..]`,
/// advancing `*pos`. Borrows raw literals directly from `input` with zero
/// allocation and caps Huffman output materialization by `max_bytes` while
/// continuing full wire Huffman validation so protocol errors retain
/// precedence over [`DynamicDecodeError::LocalLimit`].
fn decode_string_bounded<'a>(
  input: &'a [u8],
  pos: &mut usize,
  prefix_bits: u32,
  huff_mask: u8,
  max_bytes: Option<usize>,
) -> Result<DecodedString<'a>, QpackError> {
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
    if max_bytes.is_none_or(|budget| raw.len() > budget) {
      return Ok(DecodedString::OverBudget);
    }
    return Ok(DecodedString::Borrowed(raw));
  }
  if raw.is_empty() {
    return Ok(DecodedString::Borrowed(&[]));
  }
  let Some(budget) = max_bytes.filter(|&b| b > 0) else {
    return match huffman::decode(raw, &mut []) {
      Ok(_) | Err(QpackError::Buffer(_)) => Ok(DecodedString::OverBudget),
      Err(err) => Err(err),
    };
  };
  let est = raw
    .len()
    .saturating_add(raw.len().wrapping_shr(1))
    .saturating_add(raw.len().wrapping_shr(3))
    .saturating_add(1);
  let mut decoded = std::vec![0u8; est.min(budget)];
  match huffman::decode(raw, &mut decoded) {
    Ok(written) => {
      decoded.truncate(written);
      Ok(DecodedString::Owned(decoded))
    }
    Err(QpackError::Buffer(_)) => Ok(DecodedString::OverBudget),
    Err(err) => Err(err),
  }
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
  let max_cap_u64 = u64::try_from(table.max_capacity()).unwrap_or(u64::MAX);
  let prefix = parse_dynamic_prefix(input, max_cap_u64, table.insert_count())
    .map_err(DynamicDecodeError::Protocol)?;
  if prefix.ric > table.insert_count() {
    return Err(DynamicDecodeError::Blocked(prefix.ric));
  }
  decode_field_section_body(input, prefix, table, out)
}

fn decode_field_section_body(
  input: &[u8],
  prefix: DynamicPrefix,
  table: &DynamicTable,
  out: &mut Vec<(String, String)>,
) -> Result<u64, DynamicDecodeError> {
  out.clear();
  if input.len() < prefix.body_offset {
    return Err(DynamicDecodeError::Protocol(QpackError::Truncated(
      TruncatedDetail::new(1),
    )));
  }
  let mut pos = prefix.body_offset;
  let mut local_err = false;
  let mut decoded_bytes = 0usize;
  let mut line_count = 0usize;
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
        push_bytes_pair(
          name.as_bytes(),
          value.as_bytes(),
          out,
          &mut decoded_bytes,
          &mut line_count,
          &mut local_err,
        );
      } else {
        let (name_b, value_b) = table
          .get_pre_base(prefix.base, prefix.ric, idx)
          .map_err(DynamicDecodeError::Protocol)?;
        push_bytes_pair(
          name_b,
          value_b,
          out,
          &mut decoded_bytes,
          &mut line_count,
          &mut local_err,
        );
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
      let val_budget = remaining_string_budget(
        local_err,
        line_count,
        decoded_bytes,
        ENTRY_OVERHEAD.saturating_add(name_bytes.len()),
      );
      let val = decode_string_bounded(input, &mut pos, 7, 0x80, val_budget)
        .map_err(DynamicDecodeError::Protocol)?;
      if let Some(val_bytes) = val.as_bytes() {
        push_bytes_pair(
          name_bytes,
          val_bytes,
          out,
          &mut decoded_bytes,
          &mut line_count,
          &mut local_err,
        );
      } else {
        local_err = true;
        out.clear();
      }
    } else if b & 0x20 != 0 {
      // RFC 9204 §4.5.6: Literal Field Line With Literal Name (0 0 1 N H NameLen(3+)).
      let name_budget =
        remaining_string_budget(local_err, line_count, decoded_bytes, ENTRY_OVERHEAD);
      let name = decode_string_bounded(input, &mut pos, 3, 0x08, name_budget)
        .map_err(DynamicDecodeError::Protocol)?;
      let val_budget = name.as_bytes().and_then(|nb| {
        remaining_string_budget(
          local_err,
          line_count,
          decoded_bytes,
          ENTRY_OVERHEAD.saturating_add(nb.len()),
        )
      });
      let val = decode_string_bounded(input, &mut pos, 7, 0x80, val_budget)
        .map_err(DynamicDecodeError::Protocol)?;
      if let (Some(name_bytes), Some(val_bytes)) = (name.as_bytes(), val.as_bytes()) {
        push_bytes_pair(
          name_bytes,
          val_bytes,
          out,
          &mut decoded_bytes,
          &mut line_count,
          &mut local_err,
        );
      } else {
        local_err = true;
        out.clear();
      }
    } else if b & 0x10 != 0 {
      // RFC 9204 §4.5.3: Indexed Field Line With Post-Base Index (0 0 0 1 Index(4+)).
      let (n, idx) = decode_int(rest, 4).map_err(DynamicDecodeError::Protocol)?;
      pos = pos.saturating_add(n);
      let (name_b, value_b) = table
        .get_post_base(prefix.base, prefix.ric, idx)
        .map_err(DynamicDecodeError::Protocol)?;
      push_bytes_pair(
        name_b,
        value_b,
        out,
        &mut decoded_bytes,
        &mut line_count,
        &mut local_err,
      );
    } else {
      // RFC 9204 §4.5.5: Literal Field Line With Post-Base Name Reference (0 0 0 0 N Index(3+)).
      let (n, idx) = decode_int(rest, 3).map_err(DynamicDecodeError::Protocol)?;
      pos = pos.saturating_add(n);
      let (name_b, _) = table
        .get_post_base(prefix.base, prefix.ric, idx)
        .map_err(DynamicDecodeError::Protocol)?;
      let val_budget = remaining_string_budget(
        local_err,
        line_count,
        decoded_bytes,
        ENTRY_OVERHEAD.saturating_add(name_b.len()),
      );
      let val = decode_string_bounded(input, &mut pos, 7, 0x80, val_budget)
        .map_err(DynamicDecodeError::Protocol)?;
      if let Some(val_bytes) = val.as_bytes() {
        push_bytes_pair(
          name_b,
          val_bytes,
          out,
          &mut decoded_bytes,
          &mut line_count,
          &mut local_err,
        );
      } else {
        local_err = true;
        out.clear();
      }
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
  decoded_bytes: &mut usize,
  line_count: &mut usize,
  local_err: &mut bool,
) {
  if *local_err {
    return;
  }
  let Some(next_lines) = line_count.checked_add(1) else {
    *local_err = true;
    out.clear();
    return;
  };
  let Some(cost) = entry_size(name_b.len(), value_b.len()) else {
    *local_err = true;
    out.clear();
    return;
  };
  let Some(next_bytes) = decoded_bytes.checked_add(cost) else {
    *local_err = true;
    out.clear();
    return;
  };
  if next_lines > MAX_DECODED_FIELD_LINES || next_bytes > MAX_DECODED_FIELD_SECTION_BYTES {
    *local_err = true;
    out.clear();
    return;
  }
  match (core::str::from_utf8(name_b), core::str::from_utf8(value_b)) {
    (Ok(n), Ok(v)) => {
      *line_count = next_lines;
      *decoded_bytes = next_bytes;
      out.push((String::from(n), String::from(v)));
    }
    _ => {
      *local_err = true;
      out.clear();
    }
  }
}

/// Writes a dynamic field-section prefix (`EncodedInsertCount` + `Sign` +
/// `DeltaBase`) into `out`, returning bytes written.
fn write_dynamic_prefix(
  out: &mut [u8],
  ric: u64,
  base: u64,
  max_table_capacity: u64,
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
  total_enqueued: u64,
  total_written: u64,
}

impl QpackOutBuf {
  pub(crate) const fn new() -> Self {
    Self {
      buf: Vec::new(),
      head: 0,
      in_flight: 0,
      consume_seen: false,
      stalled: false,
      total_enqueued: 0,
      total_written: 0,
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

  #[inline]
  pub(crate) const fn total_enqueued(&self) -> u64 {
    self.total_enqueued
  }

  /// Cumulative bytes confirmed written to the transport (via explicit
  /// `consume` or implicit completion on `reclaim`), excluding any unconsumed
  /// in-flight poll slice.
  #[inline]
  pub(crate) const fn total_written(&self) -> u64 {
    self.total_written
  }

  /// Captures the current append position so staged encoder-stream writes can
  /// be reverted cleanly if field-section framing fails.
  #[inline]
  pub(crate) fn snapshot(&self) -> (usize, u64) {
    (self.buf.len(), self.total_enqueued)
  }

  /// Reverts unstaged appends written since [`snapshot`](Self::snapshot).
  #[inline]
  pub(crate) fn rollback_to(&mut self, (buf_len, total_enqueued): (usize, u64)) {
    self.buf.truncate(buf_len);
    self.total_enqueued = total_enqueued;
  }

  /// Cumulative bytes written to the transport, including an unconsumed
  /// in-flight poll under the poll-advances contract.
  #[inline]
  pub(crate) fn effective_written(&self) -> u64 {
    if self.in_flight > 0 && !self.consume_seen {
      self
        .total_written
        .saturating_add(u64::try_from(self.in_flight).unwrap_or(u64::MAX))
    } else {
      self.total_written
    }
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
    self.total_enqueued = self
      .total_enqueued
      .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    true
  }

  /// Reclaims the previously yielded slice, returning `true` if an implicit
  /// full write (no intervening `consume`) made forward progress.
  pub(crate) fn reclaim(&mut self) -> bool {
    if self.in_flight == 0 {
      return false;
    }
    let implicit_ack = !self.consume_seen;
    if implicit_ack {
      let advance = self.in_flight;
      self.head = self.head.saturating_add(advance).min(self.buf.len());
      self.total_written = self
        .total_written
        .saturating_add(u64::try_from(advance).unwrap_or(u64::MAX));
    }
    self.in_flight = 0;
    self.consume_seen = false;
    self.compact();
    implicit_ack
  }

  pub(crate) fn consume(&mut self, n: usize) {
    if self.in_flight == 0 {
      return;
    }
    let taken = n.min(self.in_flight);
    self.head = self.head.saturating_add(taken).min(self.buf.len());
    self.in_flight = self.in_flight.saturating_sub(taken);
    self.total_written = self
      .total_written
      .saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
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
  token: u16,
  /// Whether this field section has completed transmission on the wire (`true`
  /// immediately for standalone `encode_pairs`; flips `true` once `TxRing`
  /// completes transmission when driven by `Connection`).
  transmitted: bool,
  refs: Vec<u64>,
}

/// Stateful RFC 9204 QPACK encoder with dynamic table, encoder-stream emission,
/// reference-count eviction protection, deadlock-free blocked-stream budgeting,
/// and decoder-stream consumption (`SectionAck`, `StreamCancellation`,
/// `InsertCountIncrement`).
pub struct QpackEncoder {
  table: DynamicTable,
  local_max_cap: usize,
  peer_wire_max_cap: u64,
  peer_max_blocked_streams: u64,
  peer_configured: bool,
  dec_stream: DecoderStreamDecoder,
  unacked: Vec<(StreamId, VecDeque<UnackedSection>)>,
  total_unacked_sections: usize,
  total_unacked_refs: usize,
  next_section_token: u16,
  /// Cumulative `QpackOutBuf::total_enqueued` end offset for each inserted
  /// dynamic entry not yet confirmed transmitted to the transport.
  pending_insert_ends: VecDeque<u64>,
  /// Number of encoder-stream insert instructions confirmed transmitted (via
  /// explicit consumption or implicit full-write completion).
  tx_insert_count: u64,
  /// FIFO of decoder-stream instructions awaiting confirmation of an unconsumed
  /// in-flight encoder or field-section transmit before mutating encoder state
  /// (RFC 9204 §4.4).
  pending_decoder_instrs: VecDeque<DecoderInstruction>,
  /// Aggregate `InsertCountIncrement` delta currently waiting in
  /// `pending_decoder_instrs`.
  pending_decoder_inc: u64,
  /// Fatal decoder-stream error detected when explicit consumption or purge
  /// disproved a previously deferred provisional acknowledgment.
  deferred_decoder_error: Option<H3Error>,
  /// Bounded FIFO of peer-cancelled stream IDs remembered so subsequent encodes
  /// on those streams fall back to static-only encoding (RFC 9204 §2.2.2.2).
  cancelled_streams: VecDeque<StreamId>,
  pub(crate) out: QpackOutBuf,
}

impl QpackEncoder {
  /// Constructs an encoder capped at `local_max_cap` (clamped to
  /// `MAX_DYNAMIC_TABLE_CAPACITY`); remains inactive until peer `SETTINGS` are
  /// applied via [`configure_peer`](Self::configure_peer).
  pub fn new(local_max_cap: usize) -> Self {
    let cap = local_max_cap.min(MAX_DYNAMIC_TABLE_CAPACITY);
    Self {
      table: DynamicTable::new_encoder(0),
      local_max_cap: cap,
      peer_wire_max_cap: 0,
      peer_max_blocked_streams: 0,
      peer_configured: false,
      dec_stream: DecoderStreamDecoder::new(),
      unacked: Vec::new(),
      total_unacked_sections: 0,
      total_unacked_refs: 0,
      next_section_token: 1,
      pending_insert_ends: VecDeque::new(),
      tx_insert_count: 0,
      pending_decoder_instrs: VecDeque::new(),
      pending_decoder_inc: 0,
      deferred_decoder_error: None,
      cancelled_streams: VecDeque::new(),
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

  /// Number of pending outbound QPACK encoder-stream (`0x02`) bytes awaiting
  /// transmission.
  #[inline]
  pub fn pending_encoder_bytes(&self) -> usize {
    self.out.pending_len()
  }

  /// Lends the next slice of pending QPACK encoder-stream (`0x02`) instruction
  /// bytes, or `None` if empty.
  ///
  /// Follows the poll-advances contract: calling `poll_encoder_stream` again
  /// without an intervening [`consume_encoder_stream`](Self::consume_encoder_stream)
  /// acknowledges the previously yielded slice as fully written.
  pub fn poll_encoder_stream(&mut self) -> Option<&[u8]> {
    let _ = self.out.reclaim();
    self.commit_tx_insert_count();
    let _ = self.flush_deferred_decoder_instrs(None, |_| {});
    self.out.poll()
  }

  /// Records that `n` bytes of the slice last lent by
  /// [`poll_encoder_stream`](Self::poll_encoder_stream) were written to the
  /// transport.
  pub fn consume_encoder_stream(&mut self, n: usize) {
    self.consume_encoder_stream_with(n, |_| {});
  }

  /// Crate-internal twin of [`consume_encoder_stream`](Self::consume_encoder_stream)
  /// that notifies `on_cancel` for any deferred `StreamCancellation` flushed on
  /// confirmation.
  pub(crate) fn consume_encoder_stream_with(&mut self, n: usize, on_cancel: impl FnMut(StreamId)) {
    self.out.consume(n);
    self.commit_tx_insert_count();
    let _ = self.flush_deferred_decoder_instrs(None, on_cancel);
  }

  /// Explicitly acknowledges the slice last lent by
  /// [`poll_encoder_stream`](Self::poll_encoder_stream) as fully written
  /// without lending a new slice.
  pub fn ack_encoder_stream(&mut self) {
    let _ = self.out.reclaim();
    self.commit_tx_insert_count();
    let _ = self.flush_deferred_decoder_instrs(None, |_| {});
  }

  /// Fatal decoder-stream error detected when explicit consumption or purge
  /// disproved a previously deferred provisional acknowledgment.
  #[inline]
  pub const fn decoder_stream_error(&self) -> Option<H3Error> {
    self.deferred_decoder_error
  }

  /// Takes any pending fatal decoder-stream error recorded during transmit
  /// consumption or purge.
  #[inline]
  pub(crate) fn take_decoder_stream_error(&mut self) -> Option<H3Error> {
    self.deferred_decoder_error.take()
  }

  /// Whether peer `StreamCancellation(id)` was recorded in the encoder's
  /// recent-cancellation memo.
  #[inline]
  pub(crate) fn is_stream_cancelled(&self, id: StreamId) -> bool {
    self.cancelled_streams.contains(&id)
  }

  /// Advances committed `tx_insert_count` across every queued insert
  /// instruction whose final wire byte has been confirmed written to the
  /// transport (via explicit `consume` or implicit `reclaim`). Never discards
  /// offsets for an unconsumed in-flight poll slice.
  pub(crate) fn commit_tx_insert_count(&mut self) {
    let written = self.out.total_written();
    while let Some(&end) = self.pending_insert_ends.front() {
      if end <= written {
        let _ = self.pending_insert_ends.pop_front();
        self.tx_insert_count = self.tx_insert_count.saturating_add(1);
      } else {
        break;
      }
    }
  }

  /// Provisional transmitted insert count including inserts sitting in an
  /// unconsumed in-flight encoder-stream poll (poll-advances model), computed
  /// without discarding `pending_insert_ends` so a subsequent `consume(0)`
  /// revokes provisional credit cleanly (RFC 9204 §4.4.3).
  fn effective_tx_insert_count(&self) -> u64 {
    let written = self.out.effective_written();
    let mut count = self.tx_insert_count;
    for &end in &self.pending_insert_ends {
      if end <= written {
        count = count.saturating_add(1);
      } else {
        break;
      }
    }
    count
  }

  /// Applies the peer's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` and
  /// `SETTINGS_QPACK_BLOCKED_STREAMS`, emitting `Set Dynamic Table Capacity` on
  /// the encoder stream when a non-zero capacity is negotiated.
  pub fn configure_peer(&mut self, peer_max_cap: u64, peer_max_blocked_streams: u64) {
    if self.peer_configured {
      return;
    }
    self.peer_configured = true;
    self.peer_wire_max_cap = peer_max_cap;
    self.peer_max_blocked_streams = peer_max_blocked_streams;
    let peer_storage_cap = usize::try_from(peer_max_cap)
      .unwrap_or(usize::MAX)
      .min(MAX_DYNAMIC_TABLE_CAPACITY);
    self.table = DynamicTable::new_encoder(peer_storage_cap);
    let active_cap = self.local_max_cap.min(peer_storage_cap);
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
  ///
  /// Feedback that depends on an unconsumed in-flight encoder-stream poll is
  /// deferred in FIFO order until explicit consumption or re-poll confirms
  /// transmission, and turns into [`H3Error::QpackDecoderStreamError`] if a
  /// zero/short write disproves completion (RFC 9204 §4.4).
  pub fn feed_decoder_stream(&mut self, bytes: &[u8]) -> Result<(), H3Error> {
    self.feed_decoder_stream_with_provisional(bytes, None, |_| {})
  }

  /// Crate-internal twin of [`feed_decoder_stream`](Self::feed_decoder_stream)
  /// accepting an optional provisional `(stream_id, token)` for an unconsumed
  /// in-flight `TxRing` dynamic field section under the poll-advances contract
  /// and notifying `on_cancel` whenever a `StreamCancellation` executes.
  pub(crate) fn feed_decoder_stream_with_provisional(
    &mut self,
    bytes: &[u8],
    provisional_section: Option<(StreamId, u16)>,
    mut on_cancel: impl FnMut(StreamId),
  ) -> Result<(), H3Error> {
    if let Some(err) = self.deferred_decoder_error {
      return Err(err);
    }
    self.commit_tx_insert_count();
    self.flush_deferred_decoder_instrs(provisional_section, &mut on_cancel)?;
    let mut dec = core::mem::replace(&mut self.dec_stream, DecoderStreamDecoder::new());
    let res = dec
      .feed(bytes, |instr| {
        self.process_decoder_instruction(instr, provisional_section, &mut on_cancel)
      })
      .map_err(|e| match e {
        Ok(_) => H3Error::QpackDecoderStreamError,
        Err(h3) => h3,
      });
    self.dec_stream = dec;
    res
  }

  fn apply_section_ack_front(&mut self, id: StreamId) -> Result<(), H3Error> {
    let Some(pos) = self.unacked.iter().position(|(sid, _)| *sid == id) else {
      return Err(H3Error::QpackDecoderStreamError);
    };
    let Some((_, queue)) = self.unacked.get_mut(pos) else {
      return Err(H3Error::QpackDecoderStreamError);
    };
    let Some(sec) = queue.pop_front() else {
      return Err(H3Error::QpackDecoderStreamError);
    };
    self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
    self.total_unacked_refs = self.total_unacked_refs.saturating_sub(sec.refs.len());
    for abs in sec.refs {
      self.table.release_ref(abs);
    }
    self.table.note_acknowledged_ric(sec.ric);
    if queue.is_empty() {
      let _ = self.unacked.swap_remove(pos);
    }
    Ok(())
  }

  fn apply_stream_cancellation(&mut self, id: StreamId, on_cancel: &mut impl FnMut(StreamId)) {
    if let Some(pos) = self.unacked.iter().position(|(sid, _)| *sid == id) {
      let (_, queue) = self.unacked.swap_remove(pos);
      self.total_unacked_sections = self.total_unacked_sections.saturating_sub(queue.len());
      for sec in queue {
        self.total_unacked_refs = self.total_unacked_refs.saturating_sub(sec.refs.len());
        for abs in sec.refs {
          self.table.release_ref(abs);
        }
      }
    }
    if !self.cancelled_streams.contains(&id) {
      if self.cancelled_streams.len() >= MAX_CANCELLED_STREAMS_MEMO {
        let _ = self.cancelled_streams.pop_front();
      }
      self.cancelled_streams.push_back(id);
    }
    on_cancel(id);
  }

  fn process_decoder_instruction(
    &mut self,
    instr: DecoderInstruction,
    provisional_section: Option<(StreamId, u16)>,
    on_cancel: &mut impl FnMut(StreamId),
  ) -> Result<(), H3Error> {
    let committed_tx_ic = self.tx_insert_count;
    let provisional_tx_ic = self.effective_tx_insert_count();
    let ceiling = provisional_tx_ic.min(self.table.insert_count());

    if !self.pending_decoder_instrs.is_empty() {
      if let DecoderInstruction::InsertCountIncrement(inc) = instr {
        if inc == 0 {
          return Err(H3Error::QpackDecoderStreamError);
        }
        let next_pending = self
          .pending_decoder_inc
          .checked_add(inc)
          .ok_or(H3Error::QpackDecoderStreamError)?;
        let next_total = self
          .table
          .known_received_count()
          .checked_add(next_pending)
          .ok_or(H3Error::QpackDecoderStreamError)?;
        if next_total > ceiling {
          return Err(H3Error::QpackDecoderStreamError);
        }
        if self.pending_decoder_instrs.len() >= MAX_DEFERRED_DECODER_INSTRS {
          return Err(H3Error::ExcessiveLoad);
        }
        self.pending_decoder_inc = next_pending;
        self.pending_decoder_instrs.push_back(instr);
        return Ok(());
      }
      if self.pending_decoder_instrs.len() >= MAX_DEFERRED_DECODER_INSTRS {
        return Err(H3Error::ExcessiveLoad);
      }
      self.pending_decoder_instrs.push_back(instr);
      return Ok(());
    }

    match instr {
      DecoderInstruction::StreamCancellation(id) => {
        self.apply_stream_cancellation(id, on_cancel);
        Ok(())
      }
      DecoderInstruction::InsertCountIncrement(inc) => {
        if inc == 0 {
          return Err(H3Error::QpackDecoderStreamError);
        }
        let next = self
          .table
          .known_received_count()
          .checked_add(inc)
          .ok_or(H3Error::QpackDecoderStreamError)?;
        if next > ceiling {
          return Err(H3Error::QpackDecoderStreamError);
        }
        if next <= committed_tx_ic {
          self
            .table
            .increment_known_received_up_to(inc, committed_tx_ic)
            .map_err(|_| H3Error::QpackDecoderStreamError)
        } else {
          self.pending_decoder_inc = self.pending_decoder_inc.saturating_add(inc);
          self.pending_decoder_instrs.push_back(instr);
          Ok(())
        }
      }
      DecoderInstruction::SectionAck(id) => {
        let Some((_, queue)) = self.unacked.iter().find(|(sid, _)| *sid == id) else {
          return Err(H3Error::QpackDecoderStreamError);
        };
        let Some(front) = queue.front() else {
          return Err(H3Error::QpackDecoderStreamError);
        };
        let confirmed = front.transmitted && front.ric <= committed_tx_ic;
        let provisional = (front.transmitted || provisional_section == Some((id, front.token)))
          && front.ric <= provisional_tx_ic;
        if !provisional {
          return Err(H3Error::QpackDecoderStreamError);
        }
        if confirmed {
          self.apply_section_ack_front(id)
        } else {
          self.pending_decoder_instrs.push_back(instr);
          Ok(())
        }
      }
    }
  }

  /// Flushes any deferred decoder-stream instructions whose underlying
  /// encoder-stream or `TxRing` transmits have now been confirmed, or records
  /// [`H3Error::QpackDecoderStreamError`] if explicit consumption or purge
  /// disproved a provisional transmit.
  pub(crate) fn flush_deferred_decoder_instrs(
    &mut self,
    provisional_section: Option<(StreamId, u16)>,
    mut on_cancel: impl FnMut(StreamId),
  ) -> Result<(), H3Error> {
    if let Some(err) = self.deferred_decoder_error {
      return Err(err);
    }
    if self.pending_decoder_instrs.is_empty() {
      return Ok(());
    }
    self.commit_tx_insert_count();
    let committed_tx_ic = self.tx_insert_count;
    let provisional_tx_ic = self.effective_tx_insert_count();
    let ceiling = provisional_tx_ic.min(self.table.insert_count());

    while let Some(&instr) = self.pending_decoder_instrs.front() {
      match instr {
        DecoderInstruction::StreamCancellation(id) => {
          let _ = self.pending_decoder_instrs.pop_front();
          self.apply_stream_cancellation(id, &mut on_cancel);
        }
        DecoderInstruction::InsertCountIncrement(inc) => {
          let next = self.table.known_received_count().checked_add(inc);
          let Some(next) = next.filter(|&n| inc > 0 && n <= ceiling) else {
            self.pending_decoder_instrs.clear();
            self.pending_decoder_inc = 0;
            self.deferred_decoder_error = Some(H3Error::QpackDecoderStreamError);
            return Err(H3Error::QpackDecoderStreamError);
          };
          if next <= committed_tx_ic {
            let _ = self.pending_decoder_instrs.pop_front();
            self.pending_decoder_inc = self.pending_decoder_inc.saturating_sub(inc);
            let _ = self
              .table
              .increment_known_received_up_to(inc, committed_tx_ic);
          } else {
            break;
          }
        }
        DecoderInstruction::SectionAck(id) => {
          let Some(front) = self
            .unacked
            .iter()
            .find(|(sid, _)| *sid == id)
            .and_then(|(_, q)| q.front())
          else {
            self.pending_decoder_instrs.clear();
            self.pending_decoder_inc = 0;
            self.deferred_decoder_error = Some(H3Error::QpackDecoderStreamError);
            return Err(H3Error::QpackDecoderStreamError);
          };
          let confirmed = front.transmitted && front.ric <= committed_tx_ic;
          let provisional = (front.transmitted || provisional_section == Some((id, front.token)))
            && front.ric <= provisional_tx_ic;
          if !provisional {
            self.pending_decoder_instrs.clear();
            self.pending_decoder_inc = 0;
            self.deferred_decoder_error = Some(H3Error::QpackDecoderStreamError);
            return Err(H3Error::QpackDecoderStreamError);
          }
          if confirmed {
            let _ = self.pending_decoder_instrs.pop_front();
            let _ = self.apply_section_ack_front(id);
          } else {
            break;
          }
        }
      }
    }
    Ok(())
  }

  /// Rolls back any wholly unstarted (not yet transmitted) dynamic field
  /// sections queued for local stream `id`, releasing their table references
  /// while preserving transmitted sections so referenced entries remain
  /// protected until the peer sends `SectionAck` or `StreamCancellation`
  /// (RFC 9204 §2.1.1).
  pub fn cancel_stream(&mut self, id: StreamId) {
    let Some(pos) = self.unacked.iter().position(|(sid, _)| *sid == id) else {
      return;
    };
    let Some((_, queue)) = self.unacked.get_mut(pos) else {
      return;
    };
    let mut kept = VecDeque::with_capacity(queue.len());
    while let Some(sec) = queue.pop_front() {
      if sec.transmitted {
        kept.push_back(sec);
      } else {
        self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
        self.total_unacked_refs = self.total_unacked_refs.saturating_sub(sec.refs.len());
        for abs in sec.refs {
          self.table.release_ref(abs);
        }
      }
    }
    if kept.is_empty() {
      let _ = self.unacked.swap_remove(pos);
    } else {
      *queue = kept;
    }
  }

  /// Marks the queued dynamic field section identified by `(id, token)` as
  /// transmitted on the wire so a subsequent `SectionAck(id)` may release it.
  pub(crate) fn mark_section_transmitted(&mut self, id: StreamId, token: u16) {
    if token == 0 {
      return;
    }
    if let Some((_, queue)) = self.unacked.iter_mut().find(|(sid, _)| *sid == id)
      && let Some(sec) = queue.iter_mut().find(|s| s.token == token)
    {
      sec.transmitted = true;
    }
  }

  /// Rolls back a specific unstarted queued dynamic field section identified by
  /// `token` on `id`, releasing its references while preserving every other
  /// transmitted or still-queued section on `id` in FIFO order.
  pub(crate) fn rollback_section(&mut self, id: StreamId, token: u16) {
    if token == 0 {
      return;
    }
    let Some(pos) = self.unacked.iter().position(|(sid, _)| *sid == id) else {
      return;
    };
    let Some((_, queue)) = self.unacked.get_mut(pos) else {
      return;
    };
    let Some(sec_idx) = queue.iter().position(|s| s.token == token) else {
      return;
    };
    if let Some(sec) = queue.remove(sec_idx) {
      self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
      self.total_unacked_refs = self.total_unacked_refs.saturating_sub(sec.refs.len());
      for abs in sec.refs {
        self.table.release_ref(abs);
      }
    }
    if queue.is_empty() {
      let _ = self.unacked.swap_remove(pos);
    }
  }

  /// Allocates a non-zero `u16` rollback token not currently used by any live
  /// unacknowledged section.
  fn alloc_section_token(&mut self) -> u16 {
    for _ in 0..u16::MAX {
      let candidate = if self.next_section_token == 0 {
        1
      } else {
        self.next_section_token
      };
      self.next_section_token = candidate.wrapping_add(1);
      if self.next_section_token == 0 {
        self.next_section_token = 1;
      }
      let used = self
        .unacked
        .iter()
        .any(|(_, q)| q.iter().any(|s| s.token == candidate));
      if !used {
        return candidate;
      }
    }
    1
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
    let wire_max_entries = self.peer_wire_max_cap.wrapping_shr(5);
    let max_entries = self.table.max_entries().min(wire_max_entries);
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
  /// Any dynamic insertions are emitted onto the encoder stream (draining via
  /// [`poll_encoder_stream`](Self::poll_encoder_stream)). Entry reference
  /// counts and unacknowledged-section tracking are committed ONLY if the full
  /// field section fits in `out`.
  pub fn encode_pairs(
    &mut self,
    stream_id: Option<StreamId>,
    pairs: &[(String, String)],
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    let (written, _) = self.encode_pairs_inner(stream_id, pairs, out, true)?;
    Ok(written)
  }

  /// Internal tracked twin of [`encode_pairs`](Self::encode_pairs) returning
  /// `(bytes_written, rollback_token)` (`0` when no dynamic section was
  /// committed, non-zero when an unstarted `UnackedSection` awaiting `TxRing`
  /// completion was appended for `stream_id`).
  pub(crate) fn encode_pairs_tracked(
    &mut self,
    stream_id: Option<StreamId>,
    pairs: &[(String, String)],
    out: &mut [u8],
  ) -> Result<(usize, u16), EncodeError> {
    self.encode_pairs_inner(stream_id, pairs, out, false)
  }

  fn encode_pairs_inner(
    &mut self,
    stream_id: Option<StreamId>,
    pairs: &[(String, String)],
    out: &mut [u8],
    initially_transmitted: bool,
  ) -> Result<(usize, u16), EncodeError> {
    let encode_static = |out: &mut [u8]| {
      super::encode::encode_field_section(pairs.iter().map(|(n, v)| (n.as_str(), v.as_str())), out)
        .map(|n| (n, 0u16))
        .map_err(|e| match e {
          QpackError::Buffer(_) => EncodeError::BufferExhausted,
          other => EncodeError::Qpack(other),
        })
    };

    let Some(id) = stream_id.filter(|id| {
      self.table.capacity() > 0
        && self.deferred_decoder_error.is_none()
        && !self.cancelled_streams.contains(id)
    }) else {
      return encode_static(out);
    };

    // Enforce both per-stream and connection-wide unacked bounds; fall back
    // cleanly to static-only encoding at saturation.
    if self.total_unacked_sections >= MAX_TOTAL_UNACKED_SECTIONS
      || self.total_unacked_refs >= MAX_TOTAL_UNACKED_REFS
    {
      return encode_static(out);
    }
    let existing_len = self
      .unacked
      .iter()
      .find(|(sid, _)| *sid == id)
      .map(|(_, q)| q.len());
    let stream_saturated = match existing_len {
      Some(n) => n >= MAX_UNACKED_SECTIONS_PER_STREAM,
      None => self.unacked.len() >= MAX_UNACKED_STREAMS,
    };
    if stream_saturated {
      return encode_static(out);
    }

    let ref_budget = MAX_TOTAL_UNACKED_REFS.saturating_sub(self.total_unacked_refs);
    let allow_risky = self.can_risk_block(id);
    let max_ref_exclusive = if allow_risky {
      u64::MAX
    } else {
      self.table.known_received_count()
    };

    // Stage dynamic table insertions and encoder-stream bytes so any Pass 2
    // framing failure (e.g. BufferExhausted) leaves encoder state unchanged.
    let out_snap = self.out.snapshot();
    let pending_ends_before = self.pending_insert_ends.len();
    let mut journal = InsertJournal::new();

    // Pass 1: choose representation per line and optionally insert worthwhile
    // non-static pairs into the dynamic table (only when unreferenced and
    // known-received eviction succeeds, within the MaxEntries window, and
    // within MAX_QPACK_OUT_BYTES).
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
      if referenced_abs.len() < ref_budget
        && let Some(abs) = self.table.find_name_value(nb, vb, max_ref_exclusive)
      {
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
          && let Ok(abs) = self.table.insert_staged(nb, vb, &mut journal)
        {
          if self.out.extend(&enc_tmp) {
            self
              .pending_insert_ends
              .push_back(self.out.total_enqueued());
          }
          inserted_abs = Some(abs);
        }
      }

      if let Some(abs) = inserted_abs
        && allow_risky
        && referenced_abs.len() < ref_budget
      {
        plan.push(PlannedLine::DynamicIndexed(abs));
        referenced_abs.push(abs);
        max_abs = Some(max_abs.map_or(abs, |m| m.max(abs)));
        continue;
      }
      if let Some(sidx) = static_name {
        plan.push(PlannedLine::StaticNameRef(sidx));
      } else if referenced_abs.len() < ref_budget
        && let Some(abs) = self.table.find_name(nb, max_ref_exclusive)
      {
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

    let write_res: Result<usize, EncodeError> = (|| {
      let mut at = write_dynamic_prefix(out, ric, base, self.peer_wire_max_cap).map_err(map_err)?;
      for (item, (name, value)) in plan.iter().zip(pairs.iter()) {
        at = match *item {
          PlannedLine::StaticIndexed(sidx) => {
            let idx =
              u64::try_from(sidx).map_err(|_| EncodeError::Qpack(QpackError::BadInteger))?;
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
            let idx =
              u64::try_from(sidx).map_err(|_| EncodeError::Qpack(QpackError::BadInteger))?;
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
      Ok(at)
    })();
    let at = match write_res {
      Ok(at) => at,
      Err(err) => {
        self.table.rollback_staged(journal);
        self.out.rollback_to(out_snap);
        self.pending_insert_ends.truncate(pending_ends_before);
        return Err(err);
      }
    };

    // Commit reference counts and unacked-section tracking ONLY after the full
    // field section fit into `out`.
    let token = if ric > 0 {
      let tok = self.alloc_section_token();
      for &abs in &final_refs {
        let _ = self.table.add_ref(abs);
      }
      self.total_unacked_sections = self.total_unacked_sections.saturating_add(1);
      self.total_unacked_refs = self.total_unacked_refs.saturating_add(final_refs.len());
      let sec = UnackedSection {
        ric,
        token: tok,
        transmitted: initially_transmitted,
        refs: final_refs,
      };
      if let Some((_, queue)) = self.unacked.iter_mut().find(|(sid, _)| *sid == id) {
        queue.push_back(sec);
      } else {
        let mut queue = VecDeque::new();
        queue.push_back(sec);
        self.unacked.push((id, queue));
      }
      tok
    } else {
      0
    };
    Ok((at, token))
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
  /// Resolved field-section prefix captured when the section first blocked, so
  /// replay never re-parses `EncodedInsertCount` against a wrapped `insert_count`.
  pub(crate) prefix: Option<DynamicPrefix>,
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
  /// Prefix captured on the most recent `DynamicDecodeError::Blocked` return so
  /// `park_blocked` can preserve the exact original `(ric, base, body_offset)`.
  last_blocked_prefix: Option<DynamicPrefix>,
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
  ///
  /// Honors the exact `max_table_capacity` supplied by the caller for both
  /// `Set Dynamic Table Capacity` validation and Required Insert Count prefix
  /// reconstruction (RFC 9204 §4.5.1.1). `Connection::configure_qpack` enforces
  /// [`MAX_DYNAMIC_TABLE_CAPACITY`] separately before constructing this decoder.
  pub fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
    Self {
      table: DynamicTable::new(max_table_capacity),
      max_blocked_streams,
      enc_stream: EncoderStreamDecoder::new(),
      decoder_known_received: 0,
      last_blocked_prefix: None,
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

  /// Number of pending outbound QPACK decoder-stream (`0x03`) bytes awaiting
  /// transmission.
  #[inline]
  pub fn pending_decoder_bytes(&self) -> usize {
    self.out.pending_len()
  }

  /// Lends the next slice of pending QPACK decoder-stream (`0x03`) feedback
  /// bytes, or `None` if empty.
  ///
  /// Follows the poll-advances contract: calling `poll_decoder_stream` again
  /// without an intervening [`consume_decoder_stream`](Self::consume_decoder_stream)
  /// acknowledges the previously yielded slice as fully written.
  pub fn poll_decoder_stream(&mut self) -> Option<&[u8]> {
    let _ = self.out.reclaim();
    self.out.poll()
  }

  /// Records that `n` bytes of the slice last lent by
  /// [`poll_decoder_stream`](Self::poll_decoder_stream) were written to the
  /// transport.
  pub fn consume_decoder_stream(&mut self, n: usize) {
    self.out.consume(n);
  }

  /// Explicitly acknowledges the slice last lent by
  /// [`poll_decoder_stream`](Self::poll_decoder_stream) as fully written
  /// without lending a new slice.
  pub fn ack_decoder_stream(&mut self) {
    let _ = self.out.reclaim();
  }

  /// Number of streams currently blocked waiting for encoder-stream inserts
  /// (`ric > table.insert_count()`, RFC 9204 §2.2.1).
  #[inline]
  pub fn blocked_count(&self) -> usize {
    let ic = self.table.insert_count();
    self.blocked.iter().filter(|b| b.ric > ic).count()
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

  /// Whether `id` currently has a parked blocked entry carrying a deferred
  /// peer FIN (`deferred_fin == true`).
  pub(crate) fn has_deferred_fin(&self, id: StreamId) -> bool {
    self.blocked.iter().any(|b| b.id == id && b.deferred_fin)
  }

  /// Takes `id`'s parked entry once it is ready to replay (`ric <= insert_count`),
  /// removing any stale queued unblock notification for `id`.
  pub(crate) fn take_ready(&mut self, id: StreamId) -> Option<BlockedEntry> {
    let ic = self.table.insert_count();
    let pos = self
      .blocked
      .iter()
      .position(|b| b.id == id && b.ric <= ic)?;
    self.pending_unblocked.retain(|&sid| sid != id);
    Some(self.blocked.swap_remove(pos))
  }

  /// Parks stream `id` waiting for `ric`, enforcing `max_blocked_streams`
  /// (`QPACK_DECOMPRESSION_FAILED`, RFC 9204 §2.1.2 / §2.2.1) BEFORE local
  /// `MAX_BLOCKED_TAIL_BYTES` and ready-queue storage caps (`H3_EXCESSIVE_LOAD`)
  /// so protocol errors are invariant to chunking.
  pub(crate) fn park_blocked(
    &mut self,
    id: StreamId,
    ric: u64,
    tail: &[u8],
    deferred_fin: bool,
  ) -> Result<(), H3Error> {
    self.park_blocked_parts(id, ric, tail, &[], deferred_fin)
  }

  /// Two-segment twin of [`park_blocked`](Self::park_blocked) for chained
  /// replay buffers (`tail_head || tail_next`), enforcing the combined
  /// [`MAX_BLOCKED_TAIL_BYTES`] cap before allocating.
  pub(crate) fn park_blocked_parts(
    &mut self,
    id: StreamId,
    ric: u64,
    tail_head: &[u8],
    tail_next: &[u8],
    deferred_fin: bool,
  ) -> Result<(), H3Error> {
    let prefix = self.last_blocked_prefix.take().filter(|p| p.ric == ric);
    let total_tail = tail_head.len().saturating_add(tail_next.len());
    let ic = self.table.insert_count();
    if let Some(pos) = self.blocked.iter().position(|b| b.id == id) {
      let was_blocked = self.blocked.get(pos).is_some_and(|b| b.ric > ic);
      if !was_blocked && ric > ic {
        let currently_blocked = u64::try_from(self.blocked_count()).unwrap_or(u64::MAX);
        if currently_blocked >= self.max_blocked_streams {
          return Err(H3Error::QpackDecompressionFailed);
        }
      }
      if total_tail > MAX_BLOCKED_TAIL_BYTES {
        return Err(H3Error::ExcessiveLoad);
      }
      if let Some(existing) = self.blocked.get_mut(pos) {
        existing.ric = ric;
        existing.prefix = prefix;
        existing.tail.clear();
        existing.tail.reserve(total_tail);
        existing.tail.extend_from_slice(tail_head);
        existing.tail.extend_from_slice(tail_next);
        existing.deferred_fin |= deferred_fin;
        existing.signalled = false;
      }
      return Ok(());
    }
    if ric > ic {
      let currently_blocked = u64::try_from(self.blocked_count()).unwrap_or(u64::MAX);
      if currently_blocked >= self.max_blocked_streams {
        return Err(H3Error::QpackDecompressionFailed);
      }
    }
    if total_tail > MAX_BLOCKED_TAIL_BYTES {
      return Err(H3Error::ExcessiveLoad);
    }
    let max_total = usize::try_from(self.max_blocked_streams.min(256))
      .unwrap_or(256)
      .saturating_add(MAX_READY_PARKED_STREAMS);
    if self.blocked.len() >= max_total {
      return Err(H3Error::ExcessiveLoad);
    }
    let mut tail = Vec::with_capacity(total_tail);
    tail.extend_from_slice(tail_head);
    tail.extend_from_slice(tail_next);
    self.blocked.push(BlockedEntry {
      id,
      ric,
      prefix,
      tail,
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
  ///
  /// When a section blocks (`ric > insert_count`), retains the resolved
  /// [`DynamicPrefix`] for `stream_id`, enforces `max_blocked_streams`
  /// (returning [`DynamicDecodeError::Protocol`]`(`[`QpackError::BlockedStreamsExceeded`]`)`
  /// when exceeded), fires `on_unblocked` in
  /// [`feed_encoder_stream`](Self::feed_encoder_stream) once `insert_count >= ric`,
  /// and replays using that exact original prefix on retry so insert-count
  /// wrap-around never resolves evicted references to newer entries
  /// (RFC 9204 §2.2.3).
  pub fn decode_section(
    &mut self,
    stream_id: StreamId,
    input: &[u8],
    out: &mut Vec<(String, String)>,
  ) -> Result<(), DynamicDecodeError> {
    let ic = self.table.insert_count();
    if let Some(existing) = self.blocked.iter().find(|b| b.id == stream_id)
      && existing.ric > ic
    {
      return Err(DynamicDecodeError::Blocked(existing.ric));
    }
    let pre_parsed = self.take_ready(stream_id).and_then(|b| b.prefix);
    match self.decode_section_replayed(stream_id, input, pre_parsed, out) {
      Ok(()) => Ok(()),
      Err(DynamicDecodeError::Blocked(ric)) => {
        match self.park_blocked(stream_id, ric, &[], false) {
          Ok(()) => Err(DynamicDecodeError::Blocked(ric)),
          Err(H3Error::QpackDecompressionFailed) => Err(DynamicDecodeError::Protocol(
            QpackError::BlockedStreamsExceeded,
          )),
          Err(_) => Err(DynamicDecodeError::LocalLimit),
        }
      }
      Err(e) => Err(e),
    }
  }

  /// Internal replay-aware twin of [`decode_section`](Self::decode_section):
  /// when `pre_parsed` carries the [`DynamicPrefix`] captured when this
  /// section originally blocked, decodes using that exact `(ric, base,
  /// body_offset)` rather than re-decoding `EncodedInsertCount` against a
  /// potentially wrapped `insert_count`.
  pub(crate) fn decode_section_replayed(
    &mut self,
    stream_id: StreamId,
    input: &[u8],
    pre_parsed: Option<DynamicPrefix>,
    out: &mut Vec<(String, String)>,
  ) -> Result<(), DynamicDecodeError> {
    let prefix = match pre_parsed {
      Some(p) => p,
      None => {
        let max_cap_u64 = u64::try_from(self.table.max_capacity()).unwrap_or(u64::MAX);
        parse_dynamic_prefix(input, max_cap_u64, self.table.insert_count())
          .map_err(DynamicDecodeError::Protocol)?
      }
    };
    if prefix.ric > self.table.insert_count() {
      self.last_blocked_prefix = Some(prefix);
      return Err(DynamicDecodeError::Blocked(prefix.ric));
    }
    let ric = decode_field_section_body(input, prefix, &self.table, out)?;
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
  /// Round-robin cursor (`0..4`) across stalled transmit channels
  /// (`GoAway`, `QpackEnc`, `QpackDec`, `Ring`) so no stalled stream starves
  /// independent writable streams.
  pub(crate) stall_rr: u8,
  /// Count of consecutive QPACK stream transmits while `TxRing` is also
  /// unstalled and writable, bounded by `QPACK_TX_BURST` so continuous peer
  /// insertions cannot starve queued application traffic.
  pub(crate) qpack_tx_streak: u8,
  /// Count of consecutive `QpackEncOut` transmits while `QpackDecOut` is also
  /// unstalled and writable, bounded by `QPACK_ENC_DEC_BURST` independently of
  /// `TxRing` turns so continuous encoder writes cannot starve decoder feedback.
  pub(crate) qpack_enc_streak: u8,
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
      stall_rr: 0,
      qpack_tx_streak: 0,
      qpack_enc_streak: 0,
    }
  }

  /// Read-only view of the QPACK encoder.
  #[inline]
  pub const fn encoder(&self) -> &QpackEncoder {
    &self.encoder
  }

  /// Mutable reference to the QPACK encoder for standalone encoding and
  /// encoder-stream draining.
  #[inline]
  pub fn encoder_mut(&mut self) -> &mut QpackEncoder {
    &mut self.encoder
  }

  /// Read-only view of the QPACK decoder.
  #[inline]
  pub const fn decoder(&self) -> &QpackDecoder {
    &self.decoder
  }

  /// Mutable reference to the QPACK decoder for standalone decoding and
  /// decoder-stream draining.
  #[inline]
  pub fn decoder_mut(&mut self) -> &mut QpackDecoder {
    &mut self.decoder
  }

  /// Configures the encoder once peer `SETTINGS` arrive.
  pub fn configure_peer(&mut self, peer_max_cap: u64, peer_max_blocked_streams: u64) {
    self
      .encoder
      .configure_peer(peer_max_cap, peer_max_blocked_streams);
  }

  /// Drops queued outbound encoder/decoder stream bytes, pending unblocked
  /// notifications, and transient replay/decode buffers when the connection
  /// fails.
  pub(crate) fn clear_outbound(&mut self) {
    self.encoder.out.clear();
    self.decoder.out.clear();
    self.decoder.pending_unblocked.clear();
    self.replay_buf.clear();
    self.decoded.clear();
  }
}

/// Local ceiling on aggregate outbound field-section bytes (`name.len() +
/// value.len() + 32` per line) cloned by [`collect_headers_with_limit`] when
/// the peer omits or advertises a larger `SETTINGS_MAX_FIELD_SECTION_SIZE`.
const MAX_ENCODE_HEADER_BYTES: usize = MAX_DECODED_FIELD_SECTION_BYTES;

/// Local ceiling on the number of field lines cloned by
/// [`collect_headers_with_limit`].
const MAX_ENCODE_HEADER_LINES: usize = MAX_DECODED_FIELD_LINES;

/// Collects a [`Headers`](crate::headers::Headers) supplier in a single traversal into `(pairs, decoded_size)`
/// while enforcing both `max_decoded` (`MAX_FIELD_SECTION_SIZE`, RFC 9114 §4.2.2)
/// and independent local byte/line ceilings before cloning each pair.
pub(crate) fn collect_headers_with_limit<H: crate::headers::Headers + ?Sized>(
  headers: &H,
  max_decoded: Option<usize>,
) -> Result<(Vec<(String, String)>, usize), EncodeError> {
  let byte_ceiling =
    max_decoded.map_or(MAX_ENCODE_HEADER_BYTES, |l| l.min(MAX_ENCODE_HEADER_BYTES));
  let mut pairs = Vec::new();
  let mut decoded_size = 0usize;
  let mut enc_err: Option<EncodeError> = None;
  headers
    .for_each(&mut |n, v| {
      if enc_err.is_some() {
        return;
      }
      if pairs.len() >= MAX_ENCODE_HEADER_LINES {
        enc_err = Some(EncodeError::TooLarge);
        return;
      }
      let Some(cost) = entry_size(n.len(), v.len()) else {
        enc_err = Some(EncodeError::TooLarge);
        return;
      };
      let Some(next) = decoded_size.checked_add(cost) else {
        enc_err = Some(EncodeError::TooLarge);
        return;
      };
      if next > byte_ceiling {
        enc_err = Some(EncodeError::TooLarge);
        return;
      }
      decoded_size = next;
      pairs.push((String::from(n), String::from(v)));
    })
    .map_err(EncodeError::Supplier)?;
  if let Some(err) = enc_err {
    return Err(err);
  }
  Ok((pairs, decoded_size))
}
