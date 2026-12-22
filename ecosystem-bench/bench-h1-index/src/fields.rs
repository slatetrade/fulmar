//! Stage 2: from the positions to the fields. Every check goes into one flag, which is tested once.

use crate::{index::MAX_FIELDS, variant::Variant};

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
pub(crate) fn fields<V: Variant, const REQUEST: bool>(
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
    let edges = if V::LEAN {
      edges_of_a_slice(data, delimiter, end)?
    } else if V::TWO_LOADS {
      edges_by_two_loads(data, delimiter, end)?
    } else {
      edges_by_four_loads(data, delimiter, end)?
    };
    let value = edges.value;
    let name_len = delimiter.wrapping_sub(start);
    let value_len = end.wrapping_sub(value);
    wrong |= edges.wrong;
    if !V::LEAN {
      wrong |= u32::from(name_len == 0);
    }

    *span = Span {
      name: start as u16,
      name_len: name_len as u16,
      value: value as u16,
      value_len: value_len as u16,
    };
    if may_be_key::<V, REQUEST>(data, start, name_len) {
      keys.note::<REQUEST>(data, start, name_len, value, value_len);
    }
    start = end + 2;
  }
  (wrong == 0).then_some(keys)
}

/// What stands around the two positions of a field line.
struct Edges {
  /// Where the value begins.
  value: usize,
  /// Not zero unless a colon, at most one space, a value without blanks at its ends and a CRLF stand
  /// there. Below 0x21 only a space or a tab can be inside `P`, and an empty value has no ends.
  wrong: u32,
}

#[inline(always)]
fn edges_by_four_loads(data: &[u8], delimiter: usize, end: usize) -> Option<Edges> {
  let [colon, space] = pair(data, delimiter)?;
  let value = delimiter + 1 + usize::from(space == b' ');
  let mut wrong = u32::from(colon ^ b':');
  wrong |= u32::from(u16::from_le_bytes(pair(data, end)?) ^ CRLF);
  let first = *data.get(value)?;
  let last = *data.get(end.wrapping_sub(1))?;
  wrong |= u32::from((value != end) & ((first < 0x21) | (last < 0x21)));
  Some(Edges { value, wrong })
}

/// One slice from the colon to the LF, so that one check of its length does for all six bytes. Even
/// the line of an empty value has three of them.
#[inline(always)]
fn edges_of_a_slice(data: &[u8], delimiter: usize, end: usize) -> Option<Edges> {
  let line = data.get(delimiter..end + 2)?;
  let (&[colon, second, third], &[last, cr, lf]) = (line.first_chunk()?, line.last_chunk()?);
  let has_space = second == b' ';
  let value = delimiter + 1 + usize::from(has_space);
  let first = if has_space { third } else { second };
  let mut wrong = u32::from(colon ^ b':');
  wrong |= u32::from(u16::from_le_bytes([cr, lf]) ^ CRLF);
  wrong |= u32::from((value != end) & ((first < 0x21) | (last < 0x21)));
  Some(Edges { value, wrong })
}

/// The first load has the colon and the value's first byte, behind a space or not. The second has the
/// value's last byte and the CRLF. A valid head has room for both: an empty line ends it.
#[inline(always)]
fn edges_by_two_loads(data: &[u8], delimiter: usize, end: usize) -> Option<Edges> {
  let front = u32::from_le_bytes(four(data, delimiter)?);
  let back = u32::from_le_bytes(four(data, end.wrapping_sub(1))?);
  let has_space = front >> 8 & 0xFF == u32::from(b' ');
  let value = delimiter + 1 + usize::from(has_space);
  let first = front >> (8 + 8 * u32::from(has_space)) & 0xFF;
  let last = back & 0xFF;
  let mut wrong = front & 0xFF ^ u32::from(b':');
  wrong |= back >> 8 & 0xFFFF ^ u32::from(CRLF);
  wrong |= u32::from((value != end) & ((first < 0x21) | (last < 0x21)));
  Some(Edges { value, wrong })
}

#[inline(always)]
fn pair(data: &[u8], at: usize) -> Option<[u8; 2]> {
  data.get(at..at + 2)?.first_chunk().copied()
}

#[inline(always)]
fn four(data: &[u8], at: usize) -> Option<[u8; 4]> {
  data.get(at..)?.first_chunk().copied()
}

/// Whether a name may be `Host`, `Content-Length` or `Transfer-Encoding`. Every name that is one
/// passes, and few others do.
#[inline(always)]
pub(crate) fn may_be_key<V: Variant, const REQUEST: bool>(
  data: &[u8],
  name: usize,
  name_len: usize,
) -> bool {
  if V::FIRST_LETTER {
    let letters = if REQUEST {
      &REQUEST_LETTERS
    } else {
      &RESPONSE_LETTERS
    };
    let first = data.get(name).copied().unwrap_or_default();
    first | 0x20 == letters[name_len & 31]
  } else {
    const HOST: u32 = 1 << 4;
    const FRAMING: u32 = 1 << 14 | 1 << 17;
    let lengths = if REQUEST { HOST | FRAMING } else { FRAMING };
    name_len < 32 && lengths >> name_len & 1 != 0
  }
}

static REQUEST_LETTERS: [u8; 32] = letters(true);
static RESPONSE_LETTERS: [u8; 32] = letters(false);

/// The first letter that a name of each length needs, in lower case. No byte passes for a zero.
const fn letters(request: bool) -> [u8; 32] {
  let mut letters = [0; 32];
  if request {
    letters[4] = b'h';
  }
  letters[14] = b'c';
  letters[17] = b't';
  letters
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
  pub(crate) fn note<const REQUEST: bool>(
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
