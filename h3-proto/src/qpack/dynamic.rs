//! RFC 9204 QPACK dynamic field-section codec, encoder/decoder state machines,
//! blocked-stream tracking, and outbound encoder/decoder stream buffering.
//!
//! Used only when a connection's `Limits` ask for a dynamic table, on heap tiers
//! (`std` / `alloc` / `no-atomic`). Bare `no_std` and default
//! static-only connections leave `HeapExtras::qpack` as `None` with zero heap
//! allocation and zero overhead.

use std::{collections::VecDeque, vec::Vec};

#[cfg(all(test, any(feature = "std", feature = "alloc")))]
use super::OwnedHeaderField;
use super::{
  FieldTag, QpackError, SectionLimits,
  dynamic_table::{
    DynamicTable, ENTRY_OVERHEAD, InsertJournal, MAX_DYNAMIC_TABLE_CAPACITY,
    decode_required_insert_count, encode_required_insert_count, entry_size,
  },
  encode::EncodeError,
  huffman,
  int::{decode_int, encode_int},
  is_sensitive_header, static_table,
  stream_codec::{
    DecoderInstruction, DecoderStreamDecoder, EncoderInstruction, EncoderStreamDecoder,
    StreamDecodeError, push_duplicate, push_insert_literal, push_insert_name_ref,
    push_set_capacity,
  },
};
use crate::{
  error::{BufferTooSmallDetail, H3Error, TruncatedDetail},
  event::StreamId,
};

/// Upper bound on `SETTINGS_QPACK_BLOCKED_STREAMS` that `Limits` take, so advertised
/// capacity never exceeds what the decoder can park.
pub const MAX_QPACK_BLOCKED_STREAMS: u64 = 256;

/// Upper bound on pending outbound bytes queued for either the QPACK encoder
/// stream (`0x02`) or decoder stream (`0x03`) (128 KiB).
pub(crate) const MAX_QPACK_OUT_BYTES: usize = 131_072;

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

/// Local ceiling on parked streams that could go on, but that the driver has not
/// taken up yet, kept separate from the protocol `SETTINGS_QPACK_BLOCKED_STREAMS`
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
pub(crate) struct DynamicPrefix {
  ric: u64,
  base: u64,
  body_offset: usize,
}

#[cfg(all(test, any(feature = "std", feature = "alloc")))]
impl DynamicPrefix {
  /// Reconstructed Required Insert Count (RFC 9204 §4.5.1.1).
  #[inline]
  pub(crate) const fn ric(self) -> u64 {
    self.ric
  }
}

/// Outcome error of decoding a QPACK field section with dynamic-table support.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum DynamicDecodeError {
  /// The section references entries beyond the decoder's current `insert_count`
  /// and must wait until `insert_count >= ric` (RFC 9204 §2.1.2).
  Blocked(u64),
  /// A wire QPACK decompression violation (`QPACK_DECOMPRESSION_FAILED`).
  Protocol(QpackError),
  /// A local representation limit (decoded field-section byte/line ceiling or
  /// outbound ack buffer saturation) with no wire QPACK error anywhere in the
  /// section.
  LocalLimit,
  /// A field name contained non-UTF-8 octets (malformed HTTP field name) with
  /// no wire QPACK error anywhere in the section.
  InvalidFieldName,
}

/// Parses an RFC 9204 §4.5.1 QPACK field-section prefix against the full
/// advertised `max_table_capacity` and the decoder's `total_insert_count`.
pub(crate) fn parse_dynamic_prefix(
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

/// Compact offset/length descriptor for one decoded field inside [`DecodedSection`].
#[derive(Clone, Copy)]
struct DecodedField {
  name_start: usize,
  name_len: usize,
  value_start: usize,
  value_len: usize,
  never_index: bool,
  tag: FieldTag,
}

/// Reusable contiguous buffer for dynamically decoded QPACK field sections.
///
/// Packs all field names into `names`, all raw field values into `values`, and
/// per-line spans into `lines`, reusing capacity across sections so repeated
/// dynamic QPACK decodes perform zero per-field heap allocations. Also owns
/// `huff_scratch` for Huffman-coded literals during dynamic decode.
pub(crate) struct DecodedSection {
  names: std::string::String,
  values: Vec<u8>,
  lines: Vec<DecodedField>,
  huff_scratch: Vec<u8>,
}

/// Empty shared [`DecodedSection`] fallback when no dynamic buffer is borrowed.
pub(crate) static EMPTY_DECODED: DecodedSection = DecodedSection::new();

/// Maximum retained byte capacity per buffer inside [`DecodedSection`] once a
/// section is drained and dropped.
const MAX_RETAINED_DECODED_BYTES: usize = 16_384;

/// Maximum retained line capacity inside [`DecodedSection`] once a section is
/// drained and dropped.
const MAX_RETAINED_DECODED_LINES: usize = 64;

impl DecodedSection {
  pub(crate) const fn new() -> Self {
    Self {
      names: std::string::String::new(),
      values: Vec::new(),
      lines: Vec::new(),
      huff_scratch: Vec::new(),
    }
  }

  #[inline]
  pub(crate) fn clear(&mut self) {
    self.names.clear();
    self.values.clear();
    self.lines.clear();
  }

  pub(crate) fn clear_and_trim(&mut self) {
    self.clear();
    if self.names.capacity() > MAX_RETAINED_DECODED_BYTES {
      self.names.shrink_to(MAX_RETAINED_DECODED_BYTES);
    }
    if self.values.capacity() > MAX_RETAINED_DECODED_BYTES {
      self.values.shrink_to(MAX_RETAINED_DECODED_BYTES);
    }
    if self.lines.capacity() > MAX_RETAINED_DECODED_LINES {
      self.lines.shrink_to(MAX_RETAINED_DECODED_LINES);
    }
    if self.huff_scratch.capacity() > MAX_RETAINED_DECODED_BYTES {
      self.huff_scratch.clear();
      self.huff_scratch.shrink_to(MAX_RETAINED_DECODED_BYTES);
    }
  }

  #[inline]
  pub(crate) fn get(&self, index: usize) -> Option<(&str, &[u8], bool, FieldTag)> {
    let field = self.lines.get(index)?;
    let name_end = field.name_start.saturating_add(field.name_len);
    let value_end = field.value_start.saturating_add(field.value_len);
    let name = self.names.get(field.name_start..name_end)?;
    let value = self.values.get(field.value_start..value_end)?;
    Some((name, value, field.never_index, field.tag))
  }

  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  fn copy_into_owned(&self, out: &mut Vec<OwnedHeaderField>) {
    out.clear();
    out.reserve(self.lines.len());
    for index in 0..self.lines.len() {
      if let Some((name, value, never_index, _)) = self.get(index) {
        out.push(OwnedHeaderField::new(name, value, never_index));
      }
    }
  }
}

/// Outcome of decoding one QPACK string literal within a remaining decoded-byte
/// budget, avoiding oversized temporary allocations while still validating
/// wire Huffman coding.
#[derive(Clone, Copy)]
enum DecodedString<'a> {
  Borrowed(&'a [u8]),
  Scratch {
    start: usize,
    len: usize,
  },
  /// Wire-valid literal that exceeded the remaining local decoded budget (or
  /// arrived after an earlier local limit).
  OverBudget,
}

impl<'a> DecodedString<'a> {
  #[inline]
  fn resolve(self, scratch: &'a [u8]) -> Option<&'a [u8]> {
    match self {
      Self::Borrowed(s) => Some(s),
      Self::Scratch { start, len } => scratch.get(start..start.saturating_add(len)),
      Self::OverBudget => None,
    }
  }

  #[inline]
  const fn decoded_len(self) -> Option<usize> {
    match self {
      Self::Borrowed(s) => Some(s.len()),
      Self::Scratch { len, .. } => Some(len),
      Self::OverBudget => None,
    }
  }

  #[inline]
  const fn scratch_end(self) -> usize {
    match self {
      Self::Scratch { start, len } => start.saturating_add(len),
      Self::Borrowed(_) | Self::OverBudget => 0,
    }
  }
}

/// Remaining byte budget for the next literal string inside
/// [`decode_field_section_body`], or `None` once a local limit has already
/// triggered or the fixed per-line / name overhead leaves no room.
#[inline]
fn remaining_string_budget(
  limits: SectionLimits,
  local_err: bool,
  line_count: usize,
  decoded_bytes: usize,
  overhead: usize,
) -> Option<usize> {
  if local_err || line_count >= limits.lines {
    return None;
  }
  let used = decoded_bytes.checked_add(overhead)?;
  limits.bytes.checked_sub(used)
}

/// Decodes a prefixed string (raw or Huffman-coded) from `input[*pos..]`,
/// advancing `*pos`. Borrows raw literals directly from `input` with zero
/// allocation and decodes Huffman output into `scratch[scratch_start..]` capped
/// by `max_bytes` while continuing full wire Huffman validation so protocol
/// errors retain precedence over [`DynamicDecodeError::LocalLimit`].
fn decode_string_bounded<'a>(
  input: &'a [u8],
  pos: &mut usize,
  prefix_bits: u32,
  huff_mask: u8,
  max_bytes: Option<usize>,
  scratch: &mut Vec<u8>,
  scratch_start: usize,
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
    return huffman::decoded_len(raw).map(|_| DecodedString::OverBudget);
  };
  let est = raw
    .len()
    .saturating_add(raw.len().wrapping_shr(1))
    .saturating_add(raw.len().wrapping_shr(3))
    .saturating_add(1);
  let need = est.min(budget);
  let Some(scratch_end) = scratch_start.checked_add(need) else {
    return huffman::decoded_len(raw).map(|_| DecodedString::OverBudget);
  };
  if scratch.len() < scratch_end {
    scratch.resize(scratch_end, 0);
  }
  let dst = scratch
    .get_mut(scratch_start..scratch_end)
    .ok_or(QpackError::BadInteger)?;
  match huffman::decode(raw, dst) {
    Ok(written) => Ok(DecodedString::Scratch {
      start: scratch_start,
      len: written,
    }),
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
#[cfg(all(test, any(feature = "std", feature = "alloc")))]
pub(crate) fn decode_field_section_dynamic(
  input: &[u8],
  table: &DynamicTable,
  out: &mut Vec<OwnedHeaderField>,
) -> Result<u64, DynamicDecodeError> {
  out.clear();
  let max_cap_u64 = u64::try_from(table.max_capacity()).unwrap_or(u64::MAX);
  let prefix = parse_dynamic_prefix(input, max_cap_u64, table.insert_count())
    .map_err(DynamicDecodeError::Protocol)?;
  if prefix.ric > table.insert_count() {
    return Err(DynamicDecodeError::Blocked(prefix.ric));
  }
  let mut decoded = DecodedSection::new();
  let ric = decode_field_section_body(input, prefix, table, SectionLimits::DEFAULT, &mut decoded)?;
  decoded.copy_into_owned(out);
  Ok(ric)
}

fn decode_field_section_body(
  input: &[u8],
  prefix: DynamicPrefix,
  table: &DynamicTable,
  limits: SectionLimits,
  out: &mut DecodedSection,
) -> Result<u64, DynamicDecodeError> {
  out.clear();
  if input.len() < prefix.body_offset {
    return Err(DynamicDecodeError::Protocol(QpackError::Truncated(
      TruncatedDetail::new(1),
    )));
  }
  let mut pos = prefix.body_offset;
  let mut stream_err: Option<DynamicDecodeError> = None;
  let mut decoded_bytes = 0usize;
  let mut line_count = 0usize;
  let DecodedSection {
    names,
    values,
    lines,
    huff_scratch,
  } = out;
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
          limits,
          name.as_bytes(),
          value.as_bytes(),
          false,
          static_table::tag(sidx),
          names,
          values,
          lines,
          &mut decoded_bytes,
          &mut line_count,
          &mut stream_err,
        );
      } else {
        let (name_b, value_b, tag) = table
          .get_pre_base_tagged(prefix.base, prefix.ric, idx)
          .map_err(DynamicDecodeError::Protocol)?;
        push_bytes_pair(
          limits,
          name_b,
          value_b,
          false,
          tag,
          names,
          values,
          lines,
          &mut decoded_bytes,
          &mut line_count,
          &mut stream_err,
        );
      }
    } else if b & 0x40 != 0 {
      // RFC 9204 §4.5.4: Literal Field Line With Name Reference (0 1 N T Index(4+)).
      let never_index = (b & 0x20) != 0;
      let is_static = (b & 0x10) != 0;
      let (n, idx) = decode_int(rest, 4).map_err(DynamicDecodeError::Protocol)?;
      pos = pos.saturating_add(n);
      let (name_bytes, name_tag): (&[u8], FieldTag) = if is_static {
        let sidx = usize::try_from(idx)
          .map_err(|_| DynamicDecodeError::Protocol(QpackError::BadStaticIndex))?;
        let (name, _) = static_table::entry(sidx)
          .ok_or(DynamicDecodeError::Protocol(QpackError::BadStaticIndex))?;
        (name.as_bytes(), static_table::name_tag(sidx))
      } else {
        let (name_b, _, tag) = table
          .get_pre_base_tagged(prefix.base, prefix.ric, idx)
          .map_err(DynamicDecodeError::Protocol)?;
        (name_b, tag.name_only())
      };
      let val_budget = remaining_string_budget(
        limits,
        stream_err.is_some(),
        line_count,
        decoded_bytes,
        ENTRY_OVERHEAD.saturating_add(name_bytes.len()),
      );
      let val = decode_string_bounded(input, &mut pos, 7, 0x80, val_budget, huff_scratch, 0)
        .map_err(DynamicDecodeError::Protocol)?;
      if let Some(val_bytes) = val.resolve(huff_scratch) {
        push_bytes_pair(
          limits,
          name_bytes,
          val_bytes,
          never_index,
          name_tag,
          names,
          values,
          lines,
          &mut decoded_bytes,
          &mut line_count,
          &mut stream_err,
        );
      } else {
        stream_err.get_or_insert(DynamicDecodeError::LocalLimit);
        names.clear();
        values.clear();
        lines.clear();
      }
    } else if b & 0x20 != 0 {
      // RFC 9204 §4.5.6: Literal Field Line With Literal Name (0 0 1 N H NameLen(3+)).
      let never_index = (b & 0x10) != 0;
      let name_budget = remaining_string_budget(
        limits,
        stream_err.is_some(),
        line_count,
        decoded_bytes,
        ENTRY_OVERHEAD,
      );
      let name = decode_string_bounded(input, &mut pos, 3, 0x08, name_budget, huff_scratch, 0)
        .map_err(DynamicDecodeError::Protocol)?;
      let val_budget = name.decoded_len().and_then(|nlen| {
        remaining_string_budget(
          limits,
          stream_err.is_some(),
          line_count,
          decoded_bytes,
          ENTRY_OVERHEAD.saturating_add(nlen),
        )
      });
      let val = decode_string_bounded(
        input,
        &mut pos,
        7,
        0x80,
        val_budget,
        huff_scratch,
        name.scratch_end(),
      )
      .map_err(DynamicDecodeError::Protocol)?;
      if let (Some(name_bytes), Some(val_bytes)) =
        (name.resolve(huff_scratch), val.resolve(huff_scratch))
      {
        push_bytes_pair(
          limits,
          name_bytes,
          val_bytes,
          never_index,
          FieldTag::UNKNOWN,
          names,
          values,
          lines,
          &mut decoded_bytes,
          &mut line_count,
          &mut stream_err,
        );
      } else {
        stream_err.get_or_insert(DynamicDecodeError::LocalLimit);
        names.clear();
        values.clear();
        lines.clear();
      }
    } else if b & 0x10 != 0 {
      // RFC 9204 §4.5.3: Indexed Field Line With Post-Base Index (0 0 0 1 Index(4+)).
      let (n, idx) = decode_int(rest, 4).map_err(DynamicDecodeError::Protocol)?;
      pos = pos.saturating_add(n);
      let (name_b, value_b, tag) = table
        .get_post_base_tagged(prefix.base, prefix.ric, idx)
        .map_err(DynamicDecodeError::Protocol)?;
      push_bytes_pair(
        limits,
        name_b,
        value_b,
        false,
        tag,
        names,
        values,
        lines,
        &mut decoded_bytes,
        &mut line_count,
        &mut stream_err,
      );
    } else {
      // RFC 9204 §4.5.5: Literal Field Line With Post-Base Name Reference (0 0 0 0 N Index(3+)).
      let never_index = (b & 0x08) != 0;
      let (n, idx) = decode_int(rest, 3).map_err(DynamicDecodeError::Protocol)?;
      pos = pos.saturating_add(n);
      let (name_b, _, tag) = table
        .get_post_base_tagged(prefix.base, prefix.ric, idx)
        .map_err(DynamicDecodeError::Protocol)?;
      let val_budget = remaining_string_budget(
        limits,
        stream_err.is_some(),
        line_count,
        decoded_bytes,
        ENTRY_OVERHEAD.saturating_add(name_b.len()),
      );
      let val = decode_string_bounded(input, &mut pos, 7, 0x80, val_budget, huff_scratch, 0)
        .map_err(DynamicDecodeError::Protocol)?;
      if let Some(val_bytes) = val.resolve(huff_scratch) {
        push_bytes_pair(
          limits,
          name_b,
          val_bytes,
          never_index,
          tag.name_only(),
          names,
          values,
          lines,
          &mut decoded_bytes,
          &mut line_count,
          &mut stream_err,
        );
      } else {
        stream_err.get_or_insert(DynamicDecodeError::LocalLimit);
        names.clear();
        values.clear();
        lines.clear();
      }
    }
  }
  if let Some(err) = stream_err {
    names.clear();
    values.clear();
    lines.clear();
    return Err(err);
  }
  Ok(prefix.ric)
}

#[allow(clippy::too_many_arguments)]
fn push_bytes_pair(
  limits: SectionLimits,
  name_b: &[u8],
  value_b: &[u8],
  never_index: bool,
  tag: FieldTag,
  names: &mut std::string::String,
  values: &mut Vec<u8>,
  lines: &mut Vec<DecodedField>,
  decoded_bytes: &mut usize,
  line_count: &mut usize,
  stream_err: &mut Option<DynamicDecodeError>,
) {
  if stream_err.is_some() {
    return;
  }
  let Some(next_lines) = line_count.checked_add(1) else {
    *stream_err = Some(DynamicDecodeError::LocalLimit);
    names.clear();
    values.clear();
    lines.clear();
    return;
  };
  let Some(cost) = entry_size(name_b.len(), value_b.len()) else {
    *stream_err = Some(DynamicDecodeError::LocalLimit);
    names.clear();
    values.clear();
    lines.clear();
    return;
  };
  let Some(next_bytes) = decoded_bytes.checked_add(cost) else {
    *stream_err = Some(DynamicDecodeError::LocalLimit);
    names.clear();
    values.clear();
    lines.clear();
    return;
  };
  if next_lines > limits.lines || next_bytes > limits.bytes {
    *stream_err = Some(DynamicDecodeError::LocalLimit);
    names.clear();
    values.clear();
    lines.clear();
    return;
  }
  match core::str::from_utf8(name_b) {
    Ok(n) => {
      *line_count = next_lines;
      *decoded_bytes = next_bytes;
      let name_start = names.len();
      names.push_str(n);
      let value_start = values.len();
      values.extend_from_slice(value_b);
      lines.push(DecodedField {
        name_start,
        name_len: n.len(),
        value_start,
        value_len: value_b.len(),
        never_index,
        tag,
      });
    }
    Err(_) => {
      *stream_err = Some(DynamicDecodeError::InvalidFieldName);
      names.clear();
      values.clear();
      lines.clear();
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

fn encode_raw_bytes(
  out: &mut [u8],
  at: usize,
  bytes: &[u8],
  prefix_bits: u32,
  flags: u8,
) -> Result<usize, QpackError> {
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
  StaticNameRef { idx: usize, never_index: bool },
  DynamicNameRef { abs: u64, never_index: bool },
  Literal { never_index: bool },
}

/// Byte offsets of one header field staged inside [`QpackEncoder`]'s reusable
/// staging buffers.
#[derive(Clone, Copy)]
struct StagedField {
  name_start: usize,
  name_end: usize,
  val_start: usize,
  val_end: usize,
  never_index: bool,
}

/// Capacity ceiling kept warm on [`QpackEncoder`]'s reusable staging and scratch
/// buffers so one oversized field section does not pin memory permanently.
const MAX_SCRATCH_CAP: usize = 16_384;

/// Maximum `free_refs` vector capacity kept warm for recycling across
/// [`UnackedSection`] lifetimes.
const MAX_RECYCLED_REFS_CAP: usize = 64;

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
pub(crate) struct QpackEncoder {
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
  /// Reusable contiguous header staging and per-section scratch buffers to
  /// avoid per-field and per-section heap allocations during dynamic encoding.
  staged_names: std::string::String,
  staged_values: Vec<u8>,
  staged_fields: Vec<StagedField>,
  plan_buf: Vec<PlannedLine>,
  refs_buf: Vec<u64>,
  enc_tmp: Vec<u8>,
  free_refs: Vec<u64>,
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
      staged_names: std::string::String::new(),
      staged_values: Vec::new(),
      staged_fields: Vec::new(),
      plan_buf: Vec::new(),
      refs_buf: Vec::new(),
      enc_tmp: Vec::new(),
      free_refs: Vec::new(),
      out: QpackOutBuf::new(),
    }
  }

  /// Active encoder dynamic-table capacity (`0` until peer `SETTINGS` enable it).
  #[inline]
  pub(crate) const fn active_capacity(&self) -> usize {
    self.table.capacity()
  }

  /// Read-only view of the encoder's dynamic table.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) const fn table(&self) -> &DynamicTable {
    &self.table
  }

  /// Number of pending outbound QPACK encoder-stream (`0x02`) bytes awaiting
  /// transmission.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) fn pending_encoder_bytes(&self) -> usize {
    self.out.pending_len()
  }

  /// Lends the next slice of pending QPACK encoder-stream (`0x02`) instruction
  /// bytes, or `None` if empty.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn poll_encoder_stream(&mut self) -> Option<&[u8]> {
    let _ = self.out.reclaim();
    self.commit_tx_insert_count();
    let _ = self.flush_deferred_decoder_instrs(None, |_| {});
    self.out.poll()
  }

  /// Records that `n` bytes of the slice last lent by
  /// [`poll_encoder_stream`](Self::poll_encoder_stream) were written to the
  /// transport.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn consume_encoder_stream(&mut self, n: usize) {
    self.consume_encoder_stream_with(n, |_| {});
  }

  /// Crate-internal twin of `consume_encoder_stream` that notifies `on_cancel`
  /// for any deferred `StreamCancellation` flushed on confirmation.
  pub(crate) fn consume_encoder_stream_with(&mut self, n: usize, on_cancel: impl FnMut(StreamId)) {
    self.out.consume(n);
    self.commit_tx_insert_count();
    let _ = self.flush_deferred_decoder_instrs(None, on_cancel);
  }

  /// Explicitly acknowledges the slice last lent by
  /// [`poll_encoder_stream`](Self::poll_encoder_stream) as fully written
  /// without lending a new slice.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn ack_encoder_stream(&mut self) {
    let _ = self.out.reclaim();
    self.commit_tx_insert_count();
    let _ = self.flush_deferred_decoder_instrs(None, |_| {});
  }

  /// Fatal decoder-stream error detected when explicit consumption or purge
  /// disproved a previously deferred provisional acknowledgment.
  #[inline]
  pub(crate) const fn decoder_stream_error(&self) -> Option<H3Error> {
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
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn feed_decoder_stream(&mut self, bytes: &[u8]) -> Result<(), H3Error> {
    self.feed_decoder_stream_with_provisional(bytes, None, |_| {})
  }

  /// Crate-internal twin of `feed_decoder_stream` accepting an optional
  /// provisional `(stream_id, token)` for an unconsumed in-flight `TxRing`
  /// dynamic field section under the poll-advances contract and notifying
  /// `on_cancel` whenever a `StreamCancellation` executes. Poisons the encoder
  /// permanently on its first decoder-stream error.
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
    let mut dec = core::mem::take(&mut self.dec_stream);
    let res = dec
      .feed(bytes, |instr| {
        self.process_decoder_instruction(instr, provisional_section, &mut on_cancel)
      })
      .map_err(|e| match e {
        StreamDecodeError::Codec(_) => H3Error::QpackDecoderStreamError,
        StreamDecodeError::Callback(h3) => h3,
      });
    self.dec_stream = dec;
    if let Err(err) = res {
      self.deferred_decoder_error = Some(err);
    }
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
    for &abs in &sec.refs {
      self.table.release_ref(abs);
    }
    let queue_empty = queue.is_empty();
    recycle_refs(&mut self.free_refs, sec.refs);
    self.table.note_acknowledged_ric(sec.ric);
    if queue_empty {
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
        for &abs in &sec.refs {
          self.table.release_ref(abs);
        }
        recycle_refs(&mut self.free_refs, sec.refs);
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
        if let Some(DecoderInstruction::InsertCountIncrement(last)) =
          self.pending_decoder_instrs.back_mut()
        {
          *last = last
            .checked_add(inc)
            .ok_or(H3Error::QpackDecoderStreamError)?;
          self.pending_decoder_inc = next_pending;
          return Ok(());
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
    let removed_refs = if let Some(sec) = queue.remove(sec_idx) {
      self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
      self.total_unacked_refs = self.total_unacked_refs.saturating_sub(sec.refs.len());
      for &abs in &sec.refs {
        self.table.release_ref(abs);
      }
      Some(sec.refs)
    } else {
      None
    };
    let queue_empty = queue.is_empty();
    if let Some(refs) = removed_refs {
      recycle_refs(&mut self.free_refs, refs);
    }
    if queue_empty {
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

  /// Stages a [`Headers`](crate::headers::Headers) supplier in a single traversal
  /// into the encoder's reusable contiguous buffers while enforcing `max_decoded`
  /// (`MAX_FIELD_SECTION_SIZE`, RFC 9114 §4.2.2) and our own ceiling, then asks
  /// `check` to validate the staged head. Any refusal clears and trims the
  /// staging buffers so rejected octets are never retained.
  pub(crate) fn stage_checked<H, T, E>(
    &mut self,
    headers: &H,
    max_decoded: Option<usize>,
    map_encode: impl FnOnce(EncodeError) -> E,
    check: impl FnOnce() -> Result<T, E>,
  ) -> Result<T, E>
  where
    H: crate::headers::Headers + ?Sized,
  {
    let _ = self
      .stage_headers_with_limit(headers, max_decoded)
      .map_err(map_encode)?;
    match check() {
      Ok(val) => Ok(val),
      Err(err) => {
        self.clear_and_trim_staging();
        Err(err)
      }
    }
  }

  /// Stages a [`Headers`](crate::headers::Headers) supplier in a single traversal
  /// into the encoder's reusable contiguous buffers while enforcing `max_decoded`
  /// (`MAX_FIELD_SECTION_SIZE`, RFC 9114 §4.2.2) and our own ceiling.
  pub(crate) fn stage_headers_with_limit<H: crate::headers::Headers + ?Sized>(
    &mut self,
    headers: &H,
    max_decoded: Option<usize>,
  ) -> Result<usize, EncodeError> {
    let byte_ceiling = max_decoded.map_or(MAX_SENT_FIELD_SECTION_BYTES, |l| {
      l.min(MAX_SENT_FIELD_SECTION_BYTES)
    });
    self.staged_names.clear();
    self.staged_values.clear();
    self.staged_fields.clear();
    let mut decoded_size = 0usize;
    let mut enc_err: Option<EncodeError> = None;
    let staged_names = &mut self.staged_names;
    let staged_values = &mut self.staged_values;
    let staged_fields = &mut self.staged_fields;
    let res = headers.for_each(&mut |field| {
      if enc_err.is_some() {
        return;
      }
      let n = field.name();
      let v = field.value();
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
      let name_start = staged_names.len();
      staged_names.push_str(n);
      let name_end = staged_names.len();
      let val_start = staged_values.len();
      staged_values.extend_from_slice(v);
      let val_end = staged_values.len();
      staged_fields.push(StagedField {
        name_start,
        name_end,
        val_start,
        val_end,
        never_index: field.never_index(),
      });
    });
    if let Err(err) = res {
      self.clear_and_trim_staging();
      return Err(EncodeError::Supplier(err));
    }
    if let Some(err) = enc_err {
      self.clear_and_trim_staging();
      return Err(err);
    }
    Ok(decoded_size)
  }

  /// Conservative upper bound on the wire bytes needed to encode the currently
  /// staged field section (a literal for every line plus the prefix).
  pub(crate) fn staged_max_wire_len(&self) -> usize {
    self.staged_fields.iter().fold(24usize, |room, field| {
      room
        .saturating_add(field.name_end.saturating_sub(field.name_start))
        .saturating_add(field.val_end.saturating_sub(field.val_start))
        .saturating_add(24)
    })
  }

  pub(crate) fn clear_and_trim_staging(&mut self) {
    self.staged_names.clear();
    self.staged_values.clear();
    self.staged_fields.clear();
    if self.staged_names.capacity() > MAX_SCRATCH_CAP {
      self.staged_names.shrink_to(MAX_SCRATCH_CAP);
    }
    if self.staged_values.capacity() > MAX_SCRATCH_CAP {
      self.staged_values.shrink_to(MAX_SCRATCH_CAP);
    }
    if self.staged_fields.capacity() > 256 {
      self.staged_fields.shrink_to(256);
    }
  }

  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn staged_usage(&self) -> (usize, usize) {
    let used = self
      .staged_names
      .len()
      .saturating_add(self.staged_values.len())
      .saturating_add(self.staged_fields.len());
    let max_cap = self
      .staged_names
      .capacity()
      .max(self.staged_values.capacity());
    (used, max_cap)
  }

  fn trim_scratch(&mut self) {
    self.clear_and_trim_staging();
    self.plan_buf.clear();
    self.refs_buf.clear();
    self.enc_tmp.clear();
    if self.plan_buf.capacity() > 256 {
      self.plan_buf.shrink_to(256);
    }
    if self.refs_buf.capacity() > 256 {
      self.refs_buf.shrink_to(256);
    }
    if self.enc_tmp.capacity() > MAX_SCRATCH_CAP {
      self.enc_tmp.shrink_to(MAX_SCRATCH_CAP);
    }
  }

  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  fn stage_pairs(&mut self, pairs: &[OwnedHeaderField]) {
    self.staged_names.clear();
    self.staged_values.clear();
    self.staged_fields.clear();
    for f in pairs {
      let name_start = self.staged_names.len();
      self.staged_names.push_str(&f.name);
      let name_end = self.staged_names.len();
      let val_start = self.staged_values.len();
      self.staged_values.extend_from_slice(&f.value);
      let val_end = self.staged_values.len();
      self.staged_fields.push(StagedField {
        name_start,
        name_end,
        val_start,
        val_end,
        never_index: f.never_index,
      });
    }
  }

  /// Encodes a pre-validated slice of [`OwnedHeaderField`]s into `out` using
  /// the dynamic table when active and stream-safe, returning bytes written.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn encode_pairs(
    &mut self,
    stream_id: Option<StreamId>,
    pairs: &[OwnedHeaderField],
    out: &mut [u8],
  ) -> Result<usize, EncodeError> {
    self.stage_pairs(pairs);
    let (written, _) = self.encode_staged_inner(stream_id, out, true)?;
    Ok(written)
  }

  /// Tracked test twin of [`encode_pairs`](Self::encode_pairs) returning
  /// `(bytes_written, rollback_token)`.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn encode_pairs_tracked(
    &mut self,
    stream_id: Option<StreamId>,
    pairs: &[OwnedHeaderField],
    out: &mut [u8],
  ) -> Result<(usize, u16), EncodeError> {
    self.stage_pairs(pairs);
    self.encode_staged_inner(stream_id, out, false)
  }

  /// Internal tracked twin encoding headers previously staged via
  /// [`stage_headers_with_limit`](Self::stage_headers_with_limit), returning
  /// `(bytes_written, rollback_token)` (`0` when no dynamic section was
  /// committed, non-zero when an unstarted `UnackedSection` awaiting `TxRing`
  /// completion was appended for `stream_id`).
  pub(crate) fn encode_staged_tracked(
    &mut self,
    stream_id: Option<StreamId>,
    out: &mut [u8],
  ) -> Result<(usize, u16), EncodeError> {
    self.encode_staged_inner(stream_id, out, false)
  }

  fn encode_staged_static(&self, out: &mut [u8]) -> Result<(usize, u16), EncodeError> {
    let map_q = |e: QpackError| match e {
      QpackError::Buffer(_) => EncodeError::BufferExhausted,
      other => EncodeError::Qpack(other),
    };
    let mut at = super::encode::encode_prefix(out).map_err(map_q)?;
    for f in &self.staged_fields {
      let name = self
        .staged_names
        .get(f.name_start..f.name_end)
        .unwrap_or("");
      let value = self
        .staged_values
        .get(f.val_start..f.val_end)
        .unwrap_or(&[]);
      at = super::encode::encode_line(out, at, name, value, f.never_index).map_err(map_q)?;
    }
    Ok((at, 0u16))
  }

  fn encode_staged_inner(
    &mut self,
    stream_id: Option<StreamId>,
    out: &mut [u8],
    initially_transmitted: bool,
  ) -> Result<(usize, u16), EncodeError> {
    let res = self.encode_staged_body(stream_id, out, initially_transmitted);
    self.trim_scratch();
    res
  }

  fn encode_staged_body(
    &mut self,
    stream_id: Option<StreamId>,
    out: &mut [u8],
    initially_transmitted: bool,
  ) -> Result<(usize, u16), EncodeError> {
    let Some(id) = stream_id.filter(|id| {
      self.table.capacity() > 0
        && self.deferred_decoder_error.is_none()
        && !self.cancelled_streams.contains(id)
    }) else {
      return self.encode_staged_static(out);
    };

    // Enforce both per-stream and connection-wide unacked bounds; fall back
    // cleanly to static-only encoding at saturation.
    if self.total_unacked_sections >= MAX_TOTAL_UNACKED_SECTIONS
      || self.total_unacked_refs >= MAX_TOTAL_UNACKED_REFS
    {
      return self.encode_staged_static(out);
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
      return self.encode_staged_static(out);
    }

    let ref_budget = MAX_TOTAL_UNACKED_REFS.saturating_sub(self.total_unacked_refs);
    let allow_risky = self.can_risk_block(id);
    let max_ref_exclusive = if allow_risky {
      u64::MAX
    } else {
      self.table.known_received_count()
    };
    let peer_wire_max_cap = self.peer_wire_max_cap;

    // Stage dynamic table insertions and encoder-stream bytes so any Pass 2
    // framing failure (e.g. BufferExhausted) leaves encoder state unchanged.
    let out_snap = self.out.snapshot();
    let pending_ends_before = self.pending_insert_ends.len();
    let mut journal = InsertJournal::new();

    // Pass 1: choose representation per line and optionally insert/duplicate
    // worthwhile non-static pairs into the dynamic table.
    let Self {
      table,
      out: enc_out,
      pending_insert_ends,
      staged_names,
      staged_values,
      staged_fields,
      plan_buf,
      refs_buf,
      enc_tmp,
      free_refs,
      ..
    } = self;
    plan_buf.clear();
    refs_buf.clear();
    let half_cap = table.capacity().wrapping_shr(1);

    for field in staged_fields.iter() {
      let name = staged_names
        .get(field.name_start..field.name_end)
        .unwrap_or("");
      let nb = name.as_bytes();
      let vb = staged_values
        .get(field.val_start..field.val_end)
        .unwrap_or(&[]);
      let static_name = static_table::find_name(name);
      let no_index = field.never_index || is_sensitive_header(name);

      if no_index {
        // RFC 9204 §7.1.3: never-indexed fields and built-in sensitive names
        // MUST use a literal representation with N=1 and MUST NOT be inserted.
        if let Some(sidx) = static_name {
          plan_buf.push(PlannedLine::StaticNameRef {
            idx: sidx,
            never_index: true,
          });
        } else if refs_buf.len() < ref_budget
          && let Some(abs) = table.find_name(nb, max_ref_exclusive)
          && !table.is_draining(abs)
        {
          plan_buf.push(PlannedLine::DynamicNameRef {
            abs,
            never_index: true,
          });
          refs_buf.push(abs);
        } else {
          plan_buf.push(PlannedLine::Literal { never_index: true });
        }
        continue;
      }

      if let Ok(val_str) = core::str::from_utf8(vb)
        && let Some(sidx) = static_table::find_name_value(name, val_str)
      {
        plan_buf.push(PlannedLine::StaticIndexed(sidx));
        continue;
      }

      // Check the entire live table first (without the known_received_count
      // limit) so an already-present unacknowledged pair is NOT re-inserted.
      if let Some(abs) = table.find_name_value(nb, vb, u64::MAX) {
        if abs < max_ref_exclusive {
          if !table.is_draining(abs) {
            if refs_buf.len() < ref_budget {
              plan_buf.push(PlannedLine::DynamicIndexed(abs));
              refs_buf.push(abs);
              continue;
            }
          } else {
            // RFC 9204 §2.1.1.1: entry is in the oldest quarter of active
            // capacity. Duplicate it so the old slot can drain and be evicted,
            // instead of extending its reference lifetime and freezing the table.
            let can_dup = table.entry_size_at(abs).is_some_and(|sz| sz <= half_cap)
              && can_insert_within_window(peer_wire_max_cap, table)
              && enc_out.has_room(16);
            let mut dup_abs: Option<u64> = None;
            if can_dup
              && let Some(rel) = table
                .insert_count()
                .checked_sub(1)
                .and_then(|top| top.checked_sub(abs))
            {
              enc_tmp.clear();
              if push_duplicate(enc_tmp, rel).is_ok()
                && enc_out.has_room(enc_tmp.len())
                && let Ok(new_abs) = table.duplicate_staged(rel, &mut journal)
              {
                if enc_out.extend(enc_tmp) {
                  pending_insert_ends.push_back(enc_out.total_enqueued());
                }
                dup_abs = Some(new_abs);
              }
            }
            if let Some(new_abs) = dup_abs
              && allow_risky
              && refs_buf.len() < ref_budget
            {
              plan_buf.push(PlannedLine::DynamicIndexed(new_abs));
              refs_buf.push(new_abs);
              continue;
            }
          }
        }
        // Entry exists in table (either unacknowledged under blocked_streams=0
        // or draining without immediate risky ref): emit a literal without
        // re-inserting a duplicate.
        if let Some(sidx) = static_name {
          plan_buf.push(PlannedLine::StaticNameRef {
            idx: sidx,
            never_index: false,
          });
        } else if refs_buf.len() < ref_budget
          && let Some(name_abs) = table.find_name(nb, max_ref_exclusive)
          && !table.is_draining(name_abs)
        {
          plan_buf.push(PlannedLine::DynamicNameRef {
            abs: name_abs,
            never_index: false,
          });
          refs_buf.push(name_abs);
        } else {
          plan_buf.push(PlannedLine::Literal { never_index: false });
        }
        continue;
      }

      // Pair is not in the table: consider inserting if it fits comfortably
      // (`<= capacity / 2` to avoid thrashing single-entry evictions).
      let can_try_insert = entry_size(nb.len(), vb.len()).is_some_and(|sz| sz <= half_cap)
        && can_insert_within_window(peer_wire_max_cap, table)
        && enc_out.has_room(nb.len().saturating_add(vb.len()).saturating_add(24));

      let mut inserted_abs: Option<u64> = None;
      if can_try_insert {
        enc_tmp.clear();
        let wire_ok = if let Some(sidx) = static_name {
          u64::try_from(sidx)
            .ok()
            .is_some_and(|idx| push_insert_name_ref(enc_tmp, true, idx, vb).is_ok())
        } else {
          push_insert_literal(enc_tmp, nb, vb).is_ok()
        };
        if wire_ok
          && enc_out.has_room(enc_tmp.len())
          && let Ok(abs) = table.insert_staged(nb, vb, &mut journal)
        {
          if enc_out.extend(enc_tmp) {
            pending_insert_ends.push_back(enc_out.total_enqueued());
          }
          inserted_abs = Some(abs);
        }
      }

      if let Some(abs) = inserted_abs
        && allow_risky
        && refs_buf.len() < ref_budget
      {
        plan_buf.push(PlannedLine::DynamicIndexed(abs));
        refs_buf.push(abs);
        continue;
      }
      if let Some(sidx) = static_name {
        plan_buf.push(PlannedLine::StaticNameRef {
          idx: sidx,
          never_index: false,
        });
      } else if refs_buf.len() < ref_budget
        && let Some(abs) = table.find_name(nb, max_ref_exclusive)
        && !table.is_draining(abs)
      {
        plan_buf.push(PlannedLine::DynamicNameRef {
          abs,
          never_index: false,
        });
        refs_buf.push(abs);
      } else {
        plan_buf.push(PlannedLine::Literal { never_index: false });
      }
    }

    // Check that every planned dynamic reference is still live (an insertion
    // later in the same pass could have evicted an earlier unreferenced entry
    // in the same section — if so, degrade that line safely to static/literal,
    // preserving its `never_index` flag).
    let mut final_max_abs: Option<u64> = None;
    let mut final_refs = core::mem::take(free_refs);
    final_refs.clear();
    for (idx, item) in plan_buf.iter_mut().enumerate() {
      match *item {
        PlannedLine::DynamicIndexed(abs) => {
          if table.get_abs(abs).is_ok() {
            final_refs.push(abs);
            final_max_abs = Some(final_max_abs.map_or(abs, |m| m.max(abs)));
          } else if let Some(field) = staged_fields.get(idx)
            && let Some(sidx) = static_table::find_name(
              staged_names
                .get(field.name_start..field.name_end)
                .unwrap_or(""),
            )
          {
            *item = PlannedLine::StaticNameRef {
              idx: sidx,
              never_index: false,
            };
          } else {
            *item = PlannedLine::Literal { never_index: false };
          }
        }
        PlannedLine::DynamicNameRef { abs, never_index } => {
          if table.get_abs(abs).is_ok() {
            final_refs.push(abs);
            final_max_abs = Some(final_max_abs.map_or(abs, |m| m.max(abs)));
          } else if let Some(field) = staged_fields.get(idx)
            && let Some(sidx) = static_table::find_name(
              staged_names
                .get(field.name_start..field.name_end)
                .unwrap_or(""),
            )
          {
            *item = PlannedLine::StaticNameRef {
              idx: sidx,
              never_index,
            };
          } else {
            *item = PlannedLine::Literal { never_index };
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
      let mut at = write_dynamic_prefix(out, ric, base, peer_wire_max_cap).map_err(map_err)?;
      for (item, field) in plan_buf.iter().zip(staged_fields.iter()) {
        let name = staged_names
          .get(field.name_start..field.name_end)
          .unwrap_or("");
        let value = staged_values
          .get(field.val_start..field.val_end)
          .unwrap_or(&[]);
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
          PlannedLine::StaticNameRef {
            idx: sidx,
            never_index,
          } => {
            let idx =
              u64::try_from(sidx).map_err(|_| EncodeError::Qpack(QpackError::BadInteger))?;
            let flags = if never_index {
              0b0111_0000
            } else {
              0b0101_0000
            };
            let at = encode_int(out, at, idx, 4, flags).map_err(map_err)?;
            encode_raw_bytes(out, at, value, 7, 0x00).map_err(map_err)?
          }
          PlannedLine::DynamicNameRef { abs, never_index } => {
            let rel = base
              .checked_sub(1)
              .and_then(|top| top.checked_sub(abs))
              .ok_or(EncodeError::Qpack(QpackError::BadDynamicIndex))?;
            let flags = if never_index {
              0b0110_0000
            } else {
              0b0100_0000
            };
            let at = encode_int(out, at, rel, 4, flags).map_err(map_err)?;
            encode_raw_bytes(out, at, value, 7, 0x00).map_err(map_err)?
          }
          PlannedLine::Literal { never_index } => {
            let flags = if never_index {
              0b0011_0000
            } else {
              0b0010_0000
            };
            let at = encode_raw_bytes(out, at, name.as_bytes(), 3, flags).map_err(map_err)?;
            encode_raw_bytes(out, at, value, 7, 0x00).map_err(map_err)?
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
        recycle_refs(&mut self.free_refs, final_refs);
        return Err(err);
      }
    };
    drop(journal);
    self.table.maybe_compact(0);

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
      recycle_refs(&mut self.free_refs, final_refs);
      0
    };
    Ok((at, token))
  }
}

fn recycle_refs(slot: &mut Vec<u64>, mut refs: Vec<u64>) {
  if slot.capacity() == 0 && refs.capacity() <= MAX_RECYCLED_REFS_CAP {
    refs.clear();
    *slot = refs;
  }
}

/// Whether inserting one more entry into the dynamic table respects the RFC
/// 9204 §4.5.1.1 `MaxEntries` wrap-around window (`insert_count - krc < MaxEntries`).
fn can_insert_within_window(peer_wire_max_cap: u64, table: &DynamicTable) -> bool {
  let wire_max_entries = peer_wire_max_cap.wrapping_shr(5);
  let max_entries = table.max_entries().min(wire_max_entries);
  if max_entries == 0 {
    return false;
  }
  table
    .insert_count()
    .saturating_sub(table.known_received_count())
    < max_entries
}

/// A stream blocked waiting for `insert_count >= ric`. The stream itself holds the
/// section.
struct BlockedEntry {
  id: StreamId,
  ric: u64,
  /// Resolved field-section prefix captured when the section first blocked, so
  /// that `EncodedInsertCount` is never re-parsed against a wrapped `insert_count`.
  prefix: Option<DynamicPrefix>,
  signalled: bool,
}

/// Stateful RFC 9204 QPACK decoder with dynamic table, encoder-stream
/// consumption, bounded blocked-stream tracking, and decoder-stream emission
/// (`SectionAck`, `StreamCancellation`, `InsertCountIncrement`).
///
/// Poisons permanently on its first wire error so subsequent calls cannot
/// corrupt table state or yield mismatched headers.
pub(crate) struct QpackDecoder {
  table: DynamicTable,
  /// The largest field section that is decoded.
  pub(crate) limits: SectionLimits,
  max_blocked_streams: u64,
  enc_stream: EncoderStreamDecoder,
  decoder_known_received: u64,
  failed: Option<H3Error>,
  /// Prefix captured on the most recent `DynamicDecodeError::Blocked` return so
  /// `park_blocked` can preserve the exact original `(ric, base, body_offset)`.
  last_blocked_prefix: Option<DynamicPrefix>,
  blocked: Vec<BlockedEntry>,
  /// Guaranteed-delivery FIFO of newly unblocked stream IDs awaiting
  /// `Connection::poll_event()` (bounded by `max_blocked_streams` and
  /// deduplicated by `StreamId`, so bursts of unblocked streams
  /// are never silently dropped).
  pending_unblocked: VecDeque<StreamId>,
  pub(crate) out: QpackOutBuf,
}

impl QpackDecoder {
  /// Constructs a decoder configured with local `SETTINGS_QPACK_MAX_TABLE_CAPACITY`
  /// and `SETTINGS_QPACK_BLOCKED_STREAMS`.
  pub(crate) fn new(max_table_capacity: usize, max_blocked_streams: u64) -> Self {
    Self {
      table: DynamicTable::new(max_table_capacity),
      limits: SectionLimits::DEFAULT,
      max_blocked_streams,
      enc_stream: EncoderStreamDecoder::with_max_string_len(max_table_capacity),
      decoder_known_received: 0,
      failed: None,
      last_blocked_prefix: None,
      blocked: Vec::new(),
      pending_unblocked: VecDeque::new(),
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
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) const fn table(&self) -> &DynamicTable {
    &self.table
  }

  /// Lends the next slice of pending QPACK decoder-stream (`0x03`) feedback
  /// bytes, or `None` if empty.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn poll_decoder_stream(&mut self) -> Option<&[u8]> {
    let _ = self.out.reclaim();
    self.out.poll()
  }

  /// Explicitly acknowledges the slice last lent by
  /// [`poll_decoder_stream`](Self::poll_decoder_stream) as fully written
  /// without lending a new slice.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn ack_decoder_stream(&mut self) {
    let _ = self.out.reclaim();
  }

  /// Number of streams currently blocked waiting for encoder-stream inserts
  /// (`ric > table.insert_count()`, RFC 9204 §2.2.1).
  #[inline]
  pub(crate) fn blocked_count(&self) -> usize {
    let ic = self.table.insert_count();
    self.blocked.iter().filter(|b| b.ric > ic).count()
  }

  /// Whether `id` currently has a parked blocked entry (either still waiting
  /// or ready to go on with the next `handle_stream`).
  pub(crate) fn is_blocked(&self, id: StreamId) -> bool {
    self.blocked.iter().any(|b| b.id == id)
  }

  /// Whether `id` is parked AND its `ric <= table.insert_count()` (it can go on).
  pub(crate) fn is_ready_to_unblock(&self, id: StreamId) -> bool {
    let ic = self.table.insert_count();
    self.blocked.iter().any(|b| b.id == id && b.ric <= ic)
  }

  /// Takes `id`'s parked entry out once it can go on (`ric <= insert_count`), and the
  /// notification for `id` that nobody has polled. Returns the prefix of the section that
  /// waited.
  pub(crate) fn take_ready(&mut self, id: StreamId) -> Option<DynamicPrefix> {
    let ic = self.table.insert_count();
    let pos = self
      .blocked
      .iter()
      .position(|b| b.id == id && b.ric <= ic)?;
    self.pending_unblocked.retain(|&sid| sid != id);
    self.blocked.swap_remove(pos).prefix
  }

  /// Parks stream `id` waiting for `ric`, enforcing `max_blocked_streams`
  /// (`QPACK_DECOMPRESSION_FAILED`, RFC 9204 §2.1.2 / §2.2.1) before the local
  /// ready-queue storage cap (`H3_EXCESSIVE_LOAD`) so protocol errors remain
  /// invariant to chunking.
  pub(crate) fn park_blocked(&mut self, id: StreamId, ric: u64) -> Result<(), H3Error> {
    let prefix = self.last_blocked_prefix.take().filter(|p| p.ric == ric);
    let ic = self.table.insert_count();
    if let Some(pos) = self.blocked.iter().position(|b| b.id == id) {
      let was_blocked = self.blocked.get(pos).is_some_and(|b| b.ric > ic);
      if !was_blocked && ric > ic {
        let currently_blocked = u64::try_from(self.blocked_count()).unwrap_or(u64::MAX);
        if currently_blocked >= self.max_blocked_streams {
          return Err(H3Error::QpackDecompressionFailed);
        }
      }
      if let Some(existing) = self.blocked.get_mut(pos) {
        existing.ric = ric;
        existing.prefix = prefix;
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
    let max_total = usize::try_from(self.max_blocked_streams.min(MAX_QPACK_BLOCKED_STREAMS))
      .unwrap_or(256)
      .saturating_add(MAX_READY_PARKED_STREAMS);
    if self.blocked.len() >= max_total {
      return Err(H3Error::ExcessiveLoad);
    }
    self.blocked.push(BlockedEntry {
      id,
      ric,
      prefix,
      signalled: false,
    });
    Ok(())
  }

  /// Feeds inbound peer encoder-stream (`0x02`) bytes, applying all instructions
  /// to the dynamic table, invoking `on_unblocked` for every newly unblocked
  /// stream, and emitting `InsertCountIncrement` when unacknowledged inserts
  /// are not covered by a pending blocked stream's imminent `SectionAck`.
  /// Poisons permanently on its first wire error.
  pub(crate) fn feed_encoder_stream(
    &mut self,
    bytes: &[u8],
    mut on_unblocked: impl FnMut(StreamId),
  ) -> Result<(), H3Error> {
    if let Some(err) = self.failed {
      return Err(err);
    }
    let table = &mut self.table;
    if let Err(err) = self
      .enc_stream
      .feed(bytes, |instr| apply_encoder_instruction(table, instr))
      .map_err(|e| match e {
        StreamDecodeError::Codec(_) => H3Error::QpackEncoderStreamError,
        StreamDecodeError::Callback(h3) => h3,
      })
    {
      self.failed = Some(err);
      return Err(err);
    }
    let ic = self.table.insert_count();
    for entry in &mut self.blocked {
      if !entry.signalled && entry.ric <= ic {
        entry.signalled = true;
        on_unblocked(entry.id);
      }
    }
    if let Err(err) = self.maybe_emit_insert_count_increment() {
      self.failed = Some(err);
      return Err(err);
    }
    Ok(())
  }

  /// Decodes a dynamic field section on `stream_id` into `out` and queues
  /// `SectionAck(stream_id)` on the decoder stream when `ric > 0`.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) fn decode_section(
    &mut self,
    stream_id: StreamId,
    input: &[u8],
    out: &mut Vec<OwnedHeaderField>,
  ) -> Result<(), DynamicDecodeError> {
    if self.failed.is_some() {
      out.clear();
      return Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex));
    }
    let ic = self.table.insert_count();
    if let Some(existing) = self.blocked.iter().find(|b| b.id == stream_id)
      && existing.ric > ic
    {
      return Err(DynamicDecodeError::Blocked(existing.ric));
    }
    let pre_parsed = self.take_ready(stream_id);
    let mut decoded = DecodedSection::new();
    match self.decode_section_replayed(stream_id, input, pre_parsed, &mut decoded) {
      Ok(()) => {
        decoded.copy_into_owned(out);
        Ok(())
      }
      Err(DynamicDecodeError::Blocked(ric)) => match self.park_blocked(stream_id, ric) {
        Ok(()) => Err(DynamicDecodeError::Blocked(ric)),
        Err(H3Error::QpackDecompressionFailed) => {
          self.failed = Some(H3Error::QpackDecompressionFailed);
          Err(DynamicDecodeError::Protocol(
            QpackError::BlockedStreamsExceeded,
          ))
        }
        Err(_) => Err(DynamicDecodeError::LocalLimit),
      },
      Err(e) => {
        out.clear();
        Err(e)
      }
    }
  }

  /// Internal replay-aware decoder: when `pre_parsed` carries the
  /// [`DynamicPrefix`] captured when this section originally blocked, decodes
  /// using that exact `(ric, base, body_offset)` rather than re-decoding
  /// `EncodedInsertCount` against a potentially wrapped `insert_count`.
  pub(crate) fn decode_section_replayed(
    &mut self,
    stream_id: StreamId,
    input: &[u8],
    pre_parsed: Option<DynamicPrefix>,
    out: &mut DecodedSection,
  ) -> Result<(), DynamicDecodeError> {
    if self.failed.is_some() {
      out.clear();
      return Err(DynamicDecodeError::Protocol(QpackError::BadDynamicIndex));
    }
    let prefix = match pre_parsed {
      Some(p) => p,
      None => {
        let max_cap_u64 = u64::try_from(self.table.max_capacity()).unwrap_or(u64::MAX);
        match parse_dynamic_prefix(input, max_cap_u64, self.table.insert_count()) {
          Ok(p) => p,
          Err(err) => {
            self.failed = Some(H3Error::QpackDecompressionFailed);
            return Err(DynamicDecodeError::Protocol(err));
          }
        }
      }
    };
    if prefix.ric > self.table.insert_count() {
      self.last_blocked_prefix = Some(prefix);
      return Err(DynamicDecodeError::Blocked(prefix.ric));
    }
    let ric = match decode_field_section_body(input, prefix, &self.table, self.limits, out) {
      Ok(r) => r,
      Err(err) => {
        if matches!(err, DynamicDecodeError::Protocol(_)) {
          self.failed = Some(H3Error::QpackDecompressionFailed);
        }
        return Err(err);
      }
    };
    if ric > 0 {
      let mut buf = [0u8; 10];
      let Ok(len) = encode_int(&mut buf, 0, stream_id.get(), 7, 0x80) else {
        out.clear();
        return Err(DynamicDecodeError::LocalLimit);
      };
      let Some(encoded) = buf.get(..len) else {
        out.clear();
        return Err(DynamicDecodeError::LocalLimit);
      };
      if !self.out.extend(encoded) {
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
  pub(crate) fn on_stream_cancelled(&mut self, id: StreamId) -> Result<(), H3Error> {
    if let Some(pos) = self.blocked.iter().position(|b| b.id == id) {
      let _ = self.blocked.swap_remove(pos);
    }
    self.pending_unblocked.retain(|&sid| sid != id);
    if self.table.max_capacity() > 0 {
      let mut buf = [0u8; 10];
      let len =
        encode_int(&mut buf, 0, id.get(), 6, 0x40).map_err(|_| H3Error::QpackDecoderStreamError)?;
      let encoded = buf.get(..len).ok_or(H3Error::QpackDecoderStreamError)?;
      if !self.out.extend(encoded) {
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
    let mut buf = [0u8; 10];
    let len =
      encode_int(&mut buf, 0, delta, 6, 0x00).map_err(|_| H3Error::QpackEncoderStreamError)?;
    let encoded = buf.get(..len).ok_or(H3Error::QpackEncoderStreamError)?;
    if !self.out.extend(encoded) {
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
          .insert_with_static_name(idx, name.as_bytes(), payload.value())
          .map_err(|_| H3Error::QpackEncoderStreamError)?;
      } else {
        // The new entry shares the referenced entry's name buffer: no name byte is
        // copied, and evicting the referenced entry during the insert stays valid
        // (RFC 9204 §3.2.2).
        table
          .insert_with_name_ref(payload.index(), payload.value())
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
/// and the transient buffer of decoded lines (boxed behind `Option` on
/// `Connection` so idle/static-only connections pay zero heap allocation).
pub(crate) struct DynamicQpack {
  pub(crate) encoder: QpackEncoder,
  pub(crate) decoder: QpackDecoder,
  /// Transient reusable buffer holding the decoded UTF-8 field lines of the
  /// most recent dynamically decoded HEADERS / PUSH_PROMISE section.
  pub(crate) decoded: DecodedSection,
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
  /// Constructs a dynamic QPACK pair with independent decoder and encoder
  /// table capacity ceilings (`0` disables dynamic table usage in that
  /// direction) and `max_blocked_streams`. The decoder takes field sections up to
  /// `limits`.
  pub(crate) fn new(
    decoder_max_table_capacity: usize,
    max_blocked_streams: u64,
    encoder_max_table_capacity: usize,
    limits: SectionLimits,
  ) -> Self {
    let mut decoder = QpackDecoder::new(decoder_max_table_capacity, max_blocked_streams);
    decoder.limits = limits;
    Self {
      encoder: QpackEncoder::new(encoder_max_table_capacity),
      decoder,
      decoded: DecodedSection::new(),
      stall_rr: 0,
      qpack_tx_streak: 0,
      qpack_enc_streak: 0,
    }
  }

  /// Read-only view of the QPACK encoder.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) const fn encoder(&self) -> &QpackEncoder {
    &self.encoder
  }

  /// Read-only view of the QPACK decoder.
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  #[inline]
  pub(crate) const fn decoder(&self) -> &QpackDecoder {
    &self.decoder
  }

  /// Configures the encoder once peer `SETTINGS` arrive.
  pub(crate) fn configure_peer(&mut self, peer_max_cap: u64, peer_max_blocked_streams: u64) {
    self
      .encoder
      .configure_peer(peer_max_cap, peer_max_blocked_streams);
  }

  /// Drops queued outbound encoder/decoder stream bytes, pending unblocked
  /// notifications, and the decoded lines when the connection fails.
  pub(crate) fn clear_outbound(&mut self) {
    self.encoder.out.clear();
    self.decoder.out.clear();
    self.decoder.pending_unblocked.clear();
    self.decoded.clear();
  }
}

/// The largest decoded field section that we send (`name.len() + value.len() + 32` per
/// line), whatever the peer allows.
pub(crate) const MAX_SENT_FIELD_SECTION_BYTES: usize = 1_048_576;

/// Collects a [`Headers`](crate::headers::Headers) supplier in a single traversal into `(fields, decoded_size)`
/// while enforcing `max_decoded` (`MAX_FIELD_SECTION_SIZE`, RFC 9114 §4.2.2) and our own
/// ceiling before cloning each field.
#[cfg(all(test, any(feature = "std", feature = "alloc")))]
pub(crate) fn collect_headers_with_limit<H: crate::headers::Headers + ?Sized>(
  headers: &H,
  max_decoded: Option<usize>,
) -> Result<(Vec<OwnedHeaderField>, usize), EncodeError> {
  let byte_ceiling = max_decoded.map_or(MAX_SENT_FIELD_SECTION_BYTES, |l| {
    l.min(MAX_SENT_FIELD_SECTION_BYTES)
  });
  let mut fields = Vec::new();
  let mut decoded_size = 0usize;
  let mut enc_err: Option<EncodeError> = None;
  headers
    .for_each(&mut |field| {
      if enc_err.is_some() {
        return;
      }
      let n = field.name();
      let v = field.value();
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
      fields.push(OwnedHeaderField::new(n, v, field.never_index()));
    })
    .map_err(EncodeError::Supplier)?;
  if let Some(err) = enc_err {
    return Err(err);
  }
  Ok((fields, decoded_size))
}
