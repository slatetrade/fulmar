//! Stage 2: from the positions to the fields. Every check goes into one flag, which is tested once.

use crate::index::MAX_FIELDS;

const CRLF: u16 = u16::from_le_bytes(*b"\r\n");

/// Where a field's name and value stand in the input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
  pub name: u16,
  pub name_len: u16,
  pub value: u16,
  pub value_len: u16,
}

impl Span {
  /// The name, if the span lies inside `input`.
  #[inline]
  pub fn name_in<'a>(&self, input: &'a [u8]) -> Option<&'a [u8]> {
    let start = usize::from(self.name);
    input.get(start..start + usize::from(self.name_len))
  }

  /// The value, if the span lies inside `input`.
  #[inline]
  pub fn value_in<'a>(&self, input: &'a [u8]) -> Option<&'a [u8]> {
    let start = usize::from(self.value);
    input.get(start..start + usize::from(self.value_len))
  }
}

/// The fields that decide whether main accepts a head: how often each came, and its last value.
#[derive(Clone, Copy, Debug, Default)]
pub struct Keys {
  pub(crate) hosts: u32,
  pub(crate) host: usize,
  pub(crate) host_len: usize,
  pub(crate) lengths: u32,
  pub(crate) length: usize,
  pub(crate) length_len: usize,
  pub(crate) codings: u32,
}

/// `positions` holds two for each line. Of the start line only the CRLF is checked here.
///
/// The loop runs on after a failed check. From then on a delimiter can stand in front of its line's
/// start, so the lengths wrap, and nothing is read through them without a bounds check.
#[inline(always)]
pub(crate) fn fields<const REQUEST: bool>(
  data: &[u8],
  positions: &[u16],
  spans: &mut [Span; MAX_FIELDS],
) -> Option<Keys> {
  let (lines, _) = positions.as_chunks::<2>();
  let (&[_, end], lines) = lines.split_first()?;
  let end = usize::from(end);
  let mut wrong = u32::from(u16::from_le_bytes(pair(data, end)?) ^ CRLF);
  let mut start = end + 2;
  let mut keys = Keys::default();

  for (&[delimiter, end], span) in lines.iter().zip(spans.iter_mut()) {
    let delimiter = usize::from(delimiter);
    let end = usize::from(end);
    let [colon, space] = pair(data, delimiter)?;
    let value = delimiter + 1 + usize::from(space == b' ');
    let name_len = delimiter.wrapping_sub(start);
    let value_len = end.wrapping_sub(value);

    wrong |= u32::from(colon ^ b':');
    wrong |= u32::from(name_len == 0);
    wrong |= u32::from(u16::from_le_bytes(pair(data, end)?) ^ CRLF);
    // Below 0x21 only a space or a tab can stand inside P. An empty value has no edges.
    let first = *data.get(value)?;
    let last = *data.get(end.wrapping_sub(1))?;
    wrong |= u32::from((value != end) & ((first < 0x21) | (last < 0x21)));

    *span = Span {
      name: start as u16,
      name_len: name_len as u16,
      value: value as u16,
      value_len: value_len as u16,
    };
    if has_key_length::<REQUEST>(name_len) {
      keys.note::<REQUEST>(data, start, name_len, value, value_len);
    }
    start = end + 2;
  }
  (wrong == 0).then_some(keys)
}

#[inline(always)]
fn pair(data: &[u8], at: usize) -> Option<[u8; 2]> {
  data.get(at..at + 2)?.first_chunk().copied()
}

/// Whether a name of this length may be `Host`, `Content-Length` or `Transfer-Encoding`.
#[inline(always)]
fn has_key_length<const REQUEST: bool>(name_len: usize) -> bool {
  const HOST: u32 = 1 << 4;
  const FRAMING: u32 = 1 << 14 | 1 << 17;
  let lengths = if REQUEST { HOST | FRAMING } else { FRAMING };
  name_len < 32 && lengths >> name_len & 1 != 0
}

/// Eight bytes of a name in lower case, and the case bit of each letter among them. A `-` has no
/// such bit, so a CR cannot pass for one.
#[derive(Clone, Copy)]
struct Word {
  bytes: u64,
  case: u64,
}

const CONTENT: Word = word(*b"content-");
const LENGTH: Word = word(*b"t-length");
const TRANSFER: Word = word(*b"transfer");
const ENCODING: Word = word(*b"encoding");

const fn word(lower_case: [u8; 8]) -> Word {
  let mut case = [0; 8];
  let mut i = 0;
  while i < 8 {
    if lower_case[i].is_ascii_alphabetic() {
      case[i] = 0x20;
    }
    i += 1;
  }
  Word {
    bytes: u64::from_le_bytes(lower_case),
    case: u64::from_le_bytes(case),
  }
}

#[inline(always)]
fn is(name: &[u8; 8], word: Word) -> bool {
  u64::from_le_bytes(*name) | word.case == word.bytes
}

impl Keys {
  #[inline(always)]
  fn note<const REQUEST: bool>(
    &mut self,
    data: &[u8],
    name: usize,
    name_len: usize,
    value: usize,
    value_len: usize,
  ) {
    let Some(name) = data.get(name..) else {
      return;
    };
    match name_len {
      4 if REQUEST => {
        if let Some(name) = name.first_chunk::<4>()
          && u32::from_le_bytes(*name) | 0x2020_2020 == u32::from_le_bytes(*b"host")
        {
          self.hosts += 1;
          self.host = value;
          self.host_len = value_len;
        }
      }
      14 => {
        if let Some(name) = name.first_chunk::<14>()
          && let (Some(first), Some(last)) = (name.first_chunk(), name.last_chunk())
          && is(first, CONTENT)
          && is(last, LENGTH)
        {
          self.lengths += 1;
          self.length = value;
          self.length_len = value_len;
        }
      }
      17 => {
        if let Some(name) = name.first_chunk::<17>()
          && let (Some(first), Some(last)) = (name.first_chunk(), name.last_chunk())
          && is(first, TRANSFER)
          && name[8] == b'-'
          && is(last, ENCODING)
        {
          self.codings += 1;
        }
      }
      _ => {}
    }
  }
}
