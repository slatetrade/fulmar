//! RFC 9204 §4.3 QPACK Encoder Stream (`0x02`) and §4.4 Decoder Stream (`0x03`)
//! incremental, chunk-invariant instruction codecs.

use core::fmt;
use std::vec::Vec;

#[cfg(all(test, any(feature = "std", feature = "alloc")))]
use super::dynamic_table::MAX_DYNAMIC_TABLE_CAPACITY;
use super::{QpackError, huffman, int::encode_int};
use crate::{event::StreamId, varint};

/// Named outcome error from [`EncoderStreamDecoder::feed`] and
/// [`DecoderStreamDecoder::feed`], separating codec framing violations from
/// downstream callback failures.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum StreamDecodeError<E> {
  /// The QPACK stream bytes violated wire framing or limits.
  Codec(QpackError),
  /// The caller's instruction callback returned an error.
  Callback(E),
}

/// Payload for [`EncoderInstruction::InsertWithNameRef`] (RFC 9204 §4.3.2).
///
/// `Debug` prints lengths and flags only, never raw field value bytes.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct InsertNameRef {
  is_static: bool,
  index: u64,
  value: Vec<u8>,
}

impl fmt::Debug for InsertNameRef {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("InsertNameRef")
      .field("is_static", &self.is_static)
      .field("index", &self.index)
      .field("value_len", &self.value.len())
      .finish_non_exhaustive()
  }
}

impl InsertNameRef {
  /// Constructs a name-reference insertion payload.
  pub(crate) fn new(is_static: bool, index: u64, value: Vec<u8>) -> Self {
    Self {
      is_static,
      index,
      value,
    }
  }

  /// `true` for the static table (`T` bit set), `false` for dynamic (`T` bit cleared).
  #[inline]
  pub(crate) const fn is_static(&self) -> bool {
    self.is_static
  }

  /// Static table index or dynamic encoder-relative index.
  #[inline]
  pub(crate) const fn index(&self) -> u64 {
    self.index
  }

  /// Decoded field value bytes.
  #[inline]
  pub(crate) fn value(&self) -> &[u8] {
    &self.value
  }
}

/// Payload for [`EncoderInstruction::InsertWithLiteralName`] (RFC 9204 §4.3.3).
///
/// `Debug` prints lengths only, never raw field names or values.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct InsertLiteral {
  name: Vec<u8>,
  value: Vec<u8>,
}

impl fmt::Debug for InsertLiteral {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("InsertLiteral")
      .field("name_len", &self.name.len())
      .field("value_len", &self.value.len())
      .finish_non_exhaustive()
  }
}

impl InsertLiteral {
  /// Constructs a literal-name insertion payload.
  pub(crate) fn new(name: Vec<u8>, value: Vec<u8>) -> Self {
    Self { name, value }
  }

  /// Decoded field name bytes.
  #[inline]
  pub(crate) fn name(&self) -> &[u8] {
    &self.name
  }

  /// Decoded field value bytes.
  #[inline]
  pub(crate) fn value(&self) -> &[u8] {
    &self.value
  }
}

/// A decoded RFC 9204 §4.3 QPACK encoder-stream instruction.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum EncoderInstruction {
  /// Set Dynamic Table Capacity (`001` + 5-bit prefixed integer, §4.3.1).
  SetCapacity(u64),
  /// Insert With Name Reference (`1 T` + 6-bit index + value string, §4.3.2).
  InsertWithNameRef(InsertNameRef),
  /// Insert With Literal Name (`01 H` + 5-bit name + value string, §4.3.3).
  InsertWithLiteralName(InsertLiteral),
  /// Duplicate (`000` + 5-bit encoder-relative index, §4.3.4).
  Duplicate(u64),
}

/// A decoded RFC 9204 §4.4 QPACK decoder-stream instruction.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum DecoderInstruction {
  /// Section Acknowledgement (`1` + 7-bit QUIC stream ID, §4.4.1).
  SectionAck(StreamId),
  /// Stream Cancellation (`01` + 6-bit QUIC stream ID, §4.4.2).
  StreamCancellation(StreamId),
  /// Insert Count Increment (`00` + 6-bit increment, §4.4.3).
  InsertCountIncrement(u64),
}

/// Incremental prefixed-integer state shared by encoder and decoder streams.
#[derive(Clone, Copy)]
struct IntAcc {
  value: u64,
  shift: u32,
  done: bool,
}

impl IntAcc {
  fn start(first: u8, prefix_bits: u32) -> Self {
    let max = 1u64.wrapping_shl(prefix_bits).wrapping_sub(1);
    let prefix = u64::from(first) & max;
    if prefix < max {
      Self {
        value: prefix,
        shift: 0,
        done: true,
      }
    } else {
      Self {
        value: max,
        shift: 0,
        done: false,
      }
    }
  }

  fn push(&mut self, b: u8) -> Result<bool, QpackError> {
    if self.done {
      return Ok(true);
    }
    let chunk = u64::from(b & 0x7f);
    let room = u64::MAX
      .checked_sub(self.value)
      .and_then(|free| free.checked_shr(self.shift))
      .ok_or(QpackError::BadInteger)?;
    if chunk > room {
      return Err(QpackError::BadInteger);
    }
    let add = chunk
      .checked_shl(self.shift)
      .ok_or(QpackError::BadInteger)?;
    self.value = self.value.checked_add(add).ok_or(QpackError::BadInteger)?;
    if b & 0x80 == 0 {
      self.done = true;
      Ok(true)
    } else {
      self.shift = self.shift.checked_add(7).ok_or(QpackError::BadInteger)?;
      if self.shift >= 64 {
        return Err(QpackError::BadInteger);
      }
      Ok(false)
    }
  }
}

/// Decodes a completed raw or Huffman-coded encoder-stream string into owned
/// bytes, enforcing `max_string_len` on both wire and decoded lengths.
fn finish_string(raw: Vec<u8>, huff: bool, max_string_len: usize) -> Result<Vec<u8>, QpackError> {
  if !huff {
    return Ok(raw);
  }
  let bound = raw
    .len()
    .saturating_add(raw.len().wrapping_shr(1))
    .saturating_add(raw.len().wrapping_shr(3))
    .saturating_add(1)
    .min(max_string_len);
  let mut out = std::vec![0u8; bound];
  let written = huffman::decode(&raw, &mut out)?;
  out.truncate(written);
  Ok(out)
}

enum EncState {
  Idle,
  SetCapacity(IntAcc),
  Duplicate(IntAcc),
  NameRefIndex {
    is_static: bool,
    int: IntAcc,
  },
  NameRefValLenStart {
    is_static: bool,
    index: u64,
  },
  NameRefValLen {
    is_static: bool,
    index: u64,
    huff: bool,
    int: IntAcc,
  },
  NameRefValBytes {
    is_static: bool,
    index: u64,
    huff: bool,
    remaining: usize,
    buf: Vec<u8>,
  },
  LiteralNameLen {
    huff: bool,
    int: IntAcc,
  },
  LiteralNameBytes {
    huff: bool,
    remaining: usize,
    buf: Vec<u8>,
  },
  LiteralValLenStart {
    name: Vec<u8>,
  },
  LiteralValLen {
    name: Vec<u8>,
    huff: bool,
    int: IntAcc,
  },
  LiteralValBytes {
    name: Vec<u8>,
    huff: bool,
    remaining: usize,
    buf: Vec<u8>,
  },
}

/// Incremental, chunk-invariant RFC 9204 §4.3 QPACK encoder-stream decoder.
///
/// Poisons on its first codec or callback error so subsequent `feed` calls
/// cannot reinterpret trailing bytes as fresh instructions.
pub(crate) struct EncoderStreamDecoder {
  state: EncState,
  max_string_len: usize,
  poisoned: Option<QpackError>,
}

impl EncoderStreamDecoder {
  /// Constructs a fresh encoder-stream decoder positioned at an instruction
  /// boundary with default string bound [`MAX_DYNAMIC_TABLE_CAPACITY`].
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) const fn new() -> Self {
    Self::with_max_string_len(MAX_DYNAMIC_TABLE_CAPACITY)
  }

  /// Constructs a fresh encoder-stream decoder whose maximum string length
  /// follows the dynamic table's configured maximum capacity.
  pub(crate) const fn with_max_string_len(max_string_len: usize) -> Self {
    Self {
      state: EncState::Idle,
      max_string_len,
      poisoned: None,
    }
  }

  /// Whether the decoder is currently at an instruction boundary (no partial
  /// instruction buffered).
  #[cfg(all(test, any(feature = "std", feature = "alloc")))]
  pub(crate) const fn is_idle(&self) -> bool {
    matches!(self.state, EncState::Idle) && self.poisoned.is_none()
  }

  /// Feeds `bytes` and invokes `on_instruction` for each decoded
  /// [`EncoderInstruction`], latching the first error permanently.
  pub(crate) fn feed<E>(
    &mut self,
    bytes: &[u8],
    on_instruction: impl FnMut(EncoderInstruction) -> Result<(), E>,
  ) -> Result<(), StreamDecodeError<E>> {
    if let Some(err) = self.poisoned {
      return Err(StreamDecodeError::Codec(err));
    }
    let res = self.feed_inner(bytes, on_instruction);
    if let Err(ref err) = res {
      self.state = EncState::Idle;
      self.poisoned = Some(match err {
        StreamDecodeError::Codec(q) => *q,
        StreamDecodeError::Callback(_) => QpackError::BadInteger,
      });
    }
    res
  }

  fn feed_inner<E>(
    &mut self,
    bytes: &[u8],
    mut on_instruction: impl FnMut(EncoderInstruction) -> Result<(), E>,
  ) -> Result<(), StreamDecodeError<E>> {
    let max_string_len = self.max_string_len;
    let mut pos = 0usize;
    while let Some(&b) = bytes.get(pos) {
      let state = core::mem::replace(&mut self.state, EncState::Idle);
      match state {
        EncState::Idle => {
          pos = pos.saturating_add(1);
          if b & 0x80 != 0 {
            let is_static = (b & 0x40) != 0;
            let int = IntAcc::start(b, 6);
            self.state = if int.done {
              EncState::NameRefValLenStart {
                is_static,
                index: int.value,
              }
            } else {
              EncState::NameRefIndex { is_static, int }
            };
          } else if b & 0x40 != 0 {
            let huff = (b & 0x20) != 0;
            let int = IntAcc::start(b, 5);
            if int.done {
              let len = usize::try_from(int.value)
                .ok()
                .filter(|&n| n <= max_string_len)
                .ok_or(StreamDecodeError::Codec(QpackError::EntryTooLarge))?;
              if len == 0 {
                self.state = EncState::LiteralValLenStart { name: Vec::new() };
              } else {
                self.state = EncState::LiteralNameBytes {
                  huff,
                  remaining: len,
                  buf: Vec::with_capacity(len.min(256)),
                };
              }
            } else {
              self.state = EncState::LiteralNameLen { huff, int };
            }
          } else if b & 0x20 != 0 {
            let int = IntAcc::start(b, 5);
            if int.done {
              on_instruction(EncoderInstruction::SetCapacity(int.value))
                .map_err(StreamDecodeError::Callback)?;
              self.state = EncState::Idle;
            } else {
              self.state = EncState::SetCapacity(int);
            }
          } else {
            let int = IntAcc::start(b, 5);
            if int.done {
              on_instruction(EncoderInstruction::Duplicate(int.value))
                .map_err(StreamDecodeError::Callback)?;
              self.state = EncState::Idle;
            } else {
              self.state = EncState::Duplicate(int);
            }
          }
        }
        EncState::SetCapacity(mut int) => {
          pos = pos.saturating_add(1);
          if int.push(b).map_err(StreamDecodeError::Codec)? {
            on_instruction(EncoderInstruction::SetCapacity(int.value))
              .map_err(StreamDecodeError::Callback)?;
            self.state = EncState::Idle;
          } else {
            self.state = EncState::SetCapacity(int);
          }
        }
        EncState::Duplicate(mut int) => {
          pos = pos.saturating_add(1);
          if int.push(b).map_err(StreamDecodeError::Codec)? {
            on_instruction(EncoderInstruction::Duplicate(int.value))
              .map_err(StreamDecodeError::Callback)?;
            self.state = EncState::Idle;
          } else {
            self.state = EncState::Duplicate(int);
          }
        }
        EncState::NameRefIndex { is_static, mut int } => {
          pos = pos.saturating_add(1);
          if int.push(b).map_err(StreamDecodeError::Codec)? {
            self.state = EncState::NameRefValLenStart {
              is_static,
              index: int.value,
            };
          } else {
            self.state = EncState::NameRefIndex { is_static, int };
          }
        }
        EncState::NameRefValLenStart { is_static, index } => {
          pos = pos.saturating_add(1);
          let huff = (b & 0x80) != 0;
          let int = IntAcc::start(b, 7);
          if int.done {
            let len = usize::try_from(int.value)
              .ok()
              .filter(|&n| n <= max_string_len)
              .ok_or(StreamDecodeError::Codec(QpackError::EntryTooLarge))?;
            if len == 0 {
              on_instruction(EncoderInstruction::InsertWithNameRef(InsertNameRef::new(
                is_static,
                index,
                Vec::new(),
              )))
              .map_err(StreamDecodeError::Callback)?;
              self.state = EncState::Idle;
            } else {
              self.state = EncState::NameRefValBytes {
                is_static,
                index,
                huff,
                remaining: len,
                buf: Vec::with_capacity(len.min(256)),
              };
            }
          } else {
            self.state = EncState::NameRefValLen {
              is_static,
              index,
              huff,
              int,
            };
          }
        }
        EncState::NameRefValLen {
          is_static,
          index,
          huff,
          mut int,
        } => {
          pos = pos.saturating_add(1);
          if int.push(b).map_err(StreamDecodeError::Codec)? {
            let len = usize::try_from(int.value)
              .ok()
              .filter(|&n| n <= max_string_len)
              .ok_or(StreamDecodeError::Codec(QpackError::EntryTooLarge))?;
            if len == 0 {
              on_instruction(EncoderInstruction::InsertWithNameRef(InsertNameRef::new(
                is_static,
                index,
                Vec::new(),
              )))
              .map_err(StreamDecodeError::Callback)?;
              self.state = EncState::Idle;
            } else {
              self.state = EncState::NameRefValBytes {
                is_static,
                index,
                huff,
                remaining: len,
                buf: Vec::with_capacity(len.min(256)),
              };
            }
          } else {
            self.state = EncState::NameRefValLen {
              is_static,
              index,
              huff,
              int,
            };
          }
        }
        EncState::NameRefValBytes {
          is_static,
          index,
          huff,
          remaining,
          mut buf,
        } => {
          let avail = bytes.len().saturating_sub(pos);
          let take = remaining.min(avail);
          let end = pos.saturating_add(take);
          if let Some(chunk) = bytes.get(pos..end) {
            buf.extend_from_slice(chunk);
          }
          pos = end;
          let rem = remaining.saturating_sub(take);
          if rem == 0 {
            let value =
              finish_string(buf, huff, max_string_len).map_err(StreamDecodeError::Codec)?;
            on_instruction(EncoderInstruction::InsertWithNameRef(InsertNameRef::new(
              is_static, index, value,
            )))
            .map_err(StreamDecodeError::Callback)?;
            self.state = EncState::Idle;
          } else {
            self.state = EncState::NameRefValBytes {
              is_static,
              index,
              huff,
              remaining: rem,
              buf,
            };
          }
        }
        EncState::LiteralNameLen { huff, mut int } => {
          pos = pos.saturating_add(1);
          if int.push(b).map_err(StreamDecodeError::Codec)? {
            let len = usize::try_from(int.value)
              .ok()
              .filter(|&n| n <= max_string_len)
              .ok_or(StreamDecodeError::Codec(QpackError::EntryTooLarge))?;
            if len == 0 {
              self.state = EncState::LiteralValLenStart { name: Vec::new() };
            } else {
              self.state = EncState::LiteralNameBytes {
                huff,
                remaining: len,
                buf: Vec::with_capacity(len.min(256)),
              };
            }
          } else {
            self.state = EncState::LiteralNameLen { huff, int };
          }
        }
        EncState::LiteralNameBytes {
          huff,
          remaining,
          mut buf,
        } => {
          let avail = bytes.len().saturating_sub(pos);
          let take = remaining.min(avail);
          let end = pos.saturating_add(take);
          if let Some(chunk) = bytes.get(pos..end) {
            buf.extend_from_slice(chunk);
          }
          pos = end;
          let rem = remaining.saturating_sub(take);
          if rem == 0 {
            let name =
              finish_string(buf, huff, max_string_len).map_err(StreamDecodeError::Codec)?;
            self.state = EncState::LiteralValLenStart { name };
          } else {
            self.state = EncState::LiteralNameBytes {
              huff,
              remaining: rem,
              buf,
            };
          }
        }
        EncState::LiteralValLenStart { name } => {
          pos = pos.saturating_add(1);
          let huff = (b & 0x80) != 0;
          let int = IntAcc::start(b, 7);
          if int.done {
            let len = usize::try_from(int.value)
              .ok()
              .filter(|&n| n <= max_string_len)
              .ok_or(StreamDecodeError::Codec(QpackError::EntryTooLarge))?;
            if len == 0 {
              on_instruction(EncoderInstruction::InsertWithLiteralName(
                InsertLiteral::new(name, Vec::new()),
              ))
              .map_err(StreamDecodeError::Callback)?;
              self.state = EncState::Idle;
            } else {
              self.state = EncState::LiteralValBytes {
                name,
                huff,
                remaining: len,
                buf: Vec::with_capacity(len.min(256)),
              };
            }
          } else {
            self.state = EncState::LiteralValLen { name, huff, int };
          }
        }
        EncState::LiteralValLen {
          name,
          huff,
          mut int,
        } => {
          pos = pos.saturating_add(1);
          if int.push(b).map_err(StreamDecodeError::Codec)? {
            let len = usize::try_from(int.value)
              .ok()
              .filter(|&n| n <= max_string_len)
              .ok_or(StreamDecodeError::Codec(QpackError::EntryTooLarge))?;
            if len == 0 {
              on_instruction(EncoderInstruction::InsertWithLiteralName(
                InsertLiteral::new(name, Vec::new()),
              ))
              .map_err(StreamDecodeError::Callback)?;
              self.state = EncState::Idle;
            } else {
              self.state = EncState::LiteralValBytes {
                name,
                huff,
                remaining: len,
                buf: Vec::with_capacity(len.min(256)),
              };
            }
          } else {
            self.state = EncState::LiteralValLen { name, huff, int };
          }
        }
        EncState::LiteralValBytes {
          name,
          huff,
          remaining,
          mut buf,
        } => {
          let avail = bytes.len().saturating_sub(pos);
          let take = remaining.min(avail);
          let end = pos.saturating_add(take);
          if let Some(chunk) = bytes.get(pos..end) {
            buf.extend_from_slice(chunk);
          }
          pos = end;
          let rem = remaining.saturating_sub(take);
          if rem == 0 {
            let value =
              finish_string(buf, huff, max_string_len).map_err(StreamDecodeError::Codec)?;
            on_instruction(EncoderInstruction::InsertWithLiteralName(
              InsertLiteral::new(name, value),
            ))
            .map_err(StreamDecodeError::Callback)?;
            self.state = EncState::Idle;
          } else {
            self.state = EncState::LiteralValBytes {
              name,
              huff,
              remaining: rem,
              buf,
            };
          }
        }
      }
    }
    Ok(())
  }
}

#[derive(Clone, Copy)]
enum DecKind {
  SectionAck,
  StreamCancellation,
  InsertCountIncrement,
}

/// Incremental, chunk-invariant RFC 9204 §4.4 QPACK decoder-stream decoder.
///
/// Poisons on its first codec or callback error so subsequent `feed` calls
/// cannot reinterpret trailing bytes as fresh instructions.
pub(crate) struct DecoderStreamDecoder {
  active: Option<(DecKind, IntAcc)>,
  poisoned: Option<QpackError>,
}

impl Default for DecoderStreamDecoder {
  fn default() -> Self {
    Self::new()
  }
}

impl DecoderStreamDecoder {
  /// Constructs a fresh decoder-stream parser positioned at an instruction boundary.
  pub(crate) const fn new() -> Self {
    Self {
      active: None,
      poisoned: None,
    }
  }

  /// Feeds `bytes` and invokes `on_instruction` for each decoded
  /// [`DecoderInstruction`], latching the first error permanently. Enforces the
  /// 62-bit QUIC stream ID range on `SectionAck` and `StreamCancellation` and
  /// rejects `InsertCountIncrement(0)`.
  pub(crate) fn feed<E>(
    &mut self,
    bytes: &[u8],
    on_instruction: impl FnMut(DecoderInstruction) -> Result<(), E>,
  ) -> Result<(), StreamDecodeError<E>> {
    if let Some(err) = self.poisoned {
      return Err(StreamDecodeError::Codec(err));
    }
    let res = self.feed_inner(bytes, on_instruction);
    if let Err(ref err) = res {
      self.active = None;
      self.poisoned = Some(match err {
        StreamDecodeError::Codec(q) => *q,
        StreamDecodeError::Callback(_) => QpackError::BadInteger,
      });
    }
    res
  }

  fn feed_inner<E>(
    &mut self,
    bytes: &[u8],
    mut on_instruction: impl FnMut(DecoderInstruction) -> Result<(), E>,
  ) -> Result<(), StreamDecodeError<E>> {
    for &b in bytes {
      let (kind, int) = match self.active.take() {
        None => {
          if b & 0x80 != 0 {
            (DecKind::SectionAck, IntAcc::start(b, 7))
          } else if b & 0x40 != 0 {
            (DecKind::StreamCancellation, IntAcc::start(b, 6))
          } else {
            (DecKind::InsertCountIncrement, IntAcc::start(b, 6))
          }
        }
        Some((k, mut acc)) => {
          acc.push(b).map_err(StreamDecodeError::Codec)?;
          (k, acc)
        }
      };
      if int.done {
        let instr = match kind {
          DecKind::SectionAck => {
            if int.value > varint::MAX {
              return Err(StreamDecodeError::Codec(QpackError::BadInteger));
            }
            DecoderInstruction::SectionAck(StreamId::new(int.value))
          }
          DecKind::StreamCancellation => {
            if int.value > varint::MAX {
              return Err(StreamDecodeError::Codec(QpackError::BadInteger));
            }
            DecoderInstruction::StreamCancellation(StreamId::new(int.value))
          }
          DecKind::InsertCountIncrement => {
            if int.value == 0 {
              return Err(StreamDecodeError::Codec(QpackError::BadInteger));
            }
            DecoderInstruction::InsertCountIncrement(int.value)
          }
        };
        on_instruction(instr).map_err(StreamDecodeError::Callback)?;
      } else {
        self.active = Some((kind, int));
      }
    }
    Ok(())
  }
}

// ── Wire encoders for encoder-stream and decoder-stream instructions ─────────

fn push_prefixed_int(
  out: &mut Vec<u8>,
  value: u64,
  prefix_bits: u32,
  flags: u8,
) -> Result<(), QpackError> {
  let mut tmp = [0u8; 16];
  let n = encode_int(&mut tmp, 0, value, prefix_bits, flags)?;
  if let Some(slice) = tmp.get(..n) {
    out.extend_from_slice(slice);
  }
  Ok(())
}

/// Appends a `Set Dynamic Table Capacity` instruction (`001` + 5-bit int) to `out`.
pub(crate) fn push_set_capacity(out: &mut Vec<u8>, capacity: u64) -> Result<(), QpackError> {
  push_prefixed_int(out, capacity, 5, 0x20)
}

/// Appends an `Insert With Name Reference` instruction (`1 T` + 6-bit index +
/// raw value string) to `out`.
pub(crate) fn push_insert_name_ref(
  out: &mut Vec<u8>,
  is_static: bool,
  index: u64,
  value: &[u8],
) -> Result<(), QpackError> {
  let flags = if is_static { 0xc0 } else { 0x80 };
  push_prefixed_int(out, index, 6, flags)?;
  let vlen = u64::try_from(value.len()).map_err(|_| QpackError::BadInteger)?;
  push_prefixed_int(out, vlen, 7, 0x00)?;
  out.extend_from_slice(value);
  Ok(())
}

/// Appends an `Insert With Literal Name` instruction (`01 0` + 5-bit name +
/// raw value string) to `out`.
pub(crate) fn push_insert_literal(
  out: &mut Vec<u8>,
  name: &[u8],
  value: &[u8],
) -> Result<(), QpackError> {
  let nlen = u64::try_from(name.len()).map_err(|_| QpackError::BadInteger)?;
  push_prefixed_int(out, nlen, 5, 0x40)?;
  out.extend_from_slice(name);
  let vlen = u64::try_from(value.len()).map_err(|_| QpackError::BadInteger)?;
  push_prefixed_int(out, vlen, 7, 0x00)?;
  out.extend_from_slice(value);
  Ok(())
}

/// Appends a `Duplicate` instruction (`000` + 5-bit encoder-relative index) to `out`.
pub(crate) fn push_duplicate(out: &mut Vec<u8>, rel_index: u64) -> Result<(), QpackError> {
  push_prefixed_int(out, rel_index, 5, 0x00)
}

/// Appends a `Section Acknowledgement` instruction (`1` + 7-bit stream ID) to `out`.
#[cfg(all(test, any(feature = "std", feature = "alloc")))]
pub(crate) fn push_section_ack(out: &mut Vec<u8>, id: StreamId) -> Result<(), QpackError> {
  push_prefixed_int(out, id.get(), 7, 0x80)
}

/// Appends a `Stream Cancellation` instruction (`01` + 6-bit stream ID) to `out`.
#[cfg(all(test, any(feature = "std", feature = "alloc")))]
pub(crate) fn push_stream_cancellation(out: &mut Vec<u8>, id: StreamId) -> Result<(), QpackError> {
  push_prefixed_int(out, id.get(), 6, 0x40)
}

/// Appends an `Insert Count Increment` instruction (`00` + 6-bit increment) to `out`.
#[cfg(all(test, any(feature = "std", feature = "alloc")))]
pub(crate) fn push_insert_count_increment(out: &mut Vec<u8>, inc: u64) -> Result<(), QpackError> {
  if inc == 0 {
    return Err(QpackError::BadInteger);
  }
  push_prefixed_int(out, inc, 6, 0x00)
}
