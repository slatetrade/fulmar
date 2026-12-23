//! Stage two of the index-first head reader: from the positions of a head to its
//! start line, the spans of its fields and its key fields.
//!
//! [`index`](super::index) has classified every byte of the head and gives two
//! positions for each line. What it leaves open about a field line are the few
//! bytes around them: a colon, no more than one SP behind it, no blank at either
//! end of the value, and CRLF.
//!
//! The answer is a head that the exact path accepts too, with the same end, the
//! same spans and the same record, or none: then the exact path has to be asked.
//! So nothing here reports an error, and nothing says that a head is incomplete.

use core::marker::PhantomData;

use memspan::{Class, ClassSpec, Scanner, Tier, TierKind, WithTier};

use super::{
  index::{FieldContent, Index, Input, Positions, Printable, class, index},
  request_line::{RequestLine, Target},
  scan::{FieldSpan, INBOUND_KEY_FIELDS, KeyFields, MAX_HEADERS, record_key_field},
  stateless::HeaderSpan,
  status_line::StatusLine,
  swar::{is_origin_fast_byte, is_origin_fast_bytes, is_reg_name_fast_byte},
  version::Version,
};

const CRLF: u16 = u16::from_le_bytes(*b"\r\n");

/// The bytes of an origin-form target without a `%` (RFC 9112 §3.2.1).
struct OriginForm;

impl ClassSpec for OriginForm {
  const CLASS: Class = class(b"!$=_~", &[(b'&', b';'), (b'?', b'Z'), (b'a', b'z')]);
}

/// The bytes of a `reg-name` without a `%` (RFC 3986 §3.2.2).
struct RegName;

impl ClassSpec for RegName {
  const CLASS: Class = class(
    b"!$;=_~",
    &[(b'&', b'.'), (b'0', b'9'), (b'A', b'Z'), (b'a', b'z')],
  );
}

// The classes against the tables that the exact path reads.
const _: () = {
  let mut b = 0u8;
  loop {
    assert!(OriginForm::CLASS.contains(b) == is_origin_fast_byte(b));
    assert!(RegName::CLASS.contains(b) == is_reg_name_fast_byte(b));
    if b == u8::MAX {
      break;
    }
    b = b.wrapping_add(1);
  }
};

/// For each length the first letter of the key field whose name has it, in lower
/// case, and zero where none has. No two key fields have names of one length.
static KEY_LETTERS: [u8; 32] = {
  let mut letters = [0; 32];
  let mut len = 0usize;
  let mut rest: &mut [u8] = &mut letters;
  while let [letter, tail @ ..] = rest {
    *letter = key_letter(len);
    len = len.wrapping_add(1);
    rest = tail;
  }
  letters
};

const fn key_letter(len: usize) -> u8 {
  let mut names = INBOUND_KEY_FIELDS;
  while let [name, rest @ ..] = names {
    assert!(name.len() < 32);
    if let [first, ..] = name.as_bytes()
      && name.len() == len
    {
      return first.to_ascii_lowercase();
    }
    names = rest;
  }
  0
}

// One bit for each field line.
const _: () = assert!(MAX_HEADERS <= u64::BITS as usize);

/// A head that the index has read.
pub(crate) struct IndexedHead<L> {
  /// The start line, when it has the plain form. The line's codec reads any
  /// other.
  pub(crate) line: Option<L>,
  /// Offset just past the start line's CRLF.
  pub(crate) start_line_end: usize,
  /// Offset just past the head, its empty line included.
  pub(crate) end: usize,
  /// How many spans were written.
  pub(crate) field_count: usize,
  /// `Host` came once, and its value is a `reg-name` with or without a port.
  pub(crate) host_is_plain: bool,
}

/// Reads the head at the start of `input`, which is all that the exact path may
/// look at too. `None` means that the exact path has to be asked: also when the
/// head has more fields than `spans` has places, or ends behind `u16::MAX`.
///
/// `key` must be empty. It is written only for a head that is returned.
#[inline(always)]
pub(crate) fn read_head<'a, L: PlainLine<'a>>(
  tier: Tier,
  input: &'a [u8],
  positions: &mut Positions,
  spans: &mut [HeaderSpan],
  key: &mut KeyFields,
) -> Option<IndexedHead<L>> {
  let task = ReadHead::<L, false> {
    input,
    positions,
    spans,
    key,
    line: PhantomData,
  };
  match tier.dispatch(task) {
    Answer::Head(head) => Some(head),
    Answer::Wider => read_wide_head(tier, input, positions, spans, key),
    Answer::Exact => None,
  }
}

/// The second pass over a head that the first one could not read, for the values
/// that hold HTAB or `obs-text` and for those with more than one blank around
/// them.
#[cold]
#[inline(never)]
fn read_wide_head<'a, L: PlainLine<'a>>(
  tier: Tier,
  input: &'a [u8],
  positions: &mut Positions,
  spans: &mut [HeaderSpan],
  key: &mut KeyFields,
) -> Option<IndexedHead<L>> {
  let task = ReadHead::<L, true> {
    input,
    positions,
    spans,
    key,
    line: PhantomData,
  };
  match tier.dispatch(task) {
    Answer::Head(head) => Some(head),
    Answer::Wider | Answer::Exact => None,
  }
}

/// How the first pass alone answers. The tests ask, because the second pass hides
/// what the first one leaves to it.
#[cfg(any(test, fuzzing))]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum FirstPass {
  Head,
  Wider,
  Exact,
}

/// Asks the first pass alone.
#[cfg(any(test, fuzzing))]
pub(crate) fn first_pass<'a, L: PlainLine<'a>>(
  tier: Tier,
  input: &'a [u8],
  positions: &mut Positions,
  spans: &mut [HeaderSpan],
) -> FirstPass {
  let task = ReadHead::<L, false> {
    input,
    positions,
    spans,
    key: &mut KeyFields::default(),
    line: PhantomData,
  };
  match tier.dispatch(task) {
    Answer::Head(_) => FirstPass::Head,
    Answer::Wider => FirstPass::Wider,
    Answer::Exact => FirstPass::Exact,
  }
}

struct ReadHead<'a, 'o, L, const WIDE: bool> {
  input: &'a [u8],
  positions: &'o mut Positions,
  spans: &'o mut [HeaderSpan],
  key: &'o mut KeyFields,
  line: PhantomData<L>,
}

enum Answer<L> {
  Head(IndexedHead<L>),
  /// The second pass may accept what this one did not.
  Wider,
  Exact,
}

impl<'a, L: PlainLine<'a>, const WIDE: bool> WithTier for ReadHead<'a, '_, L, WIDE> {
  type Output = Answer<L>;

  #[inline(always)]
  fn call<S: Scanner>(self, scan: S) -> Answer<L> {
    // Without vectors two masks for each block cost more than they save.
    if scan.kind() == TierKind::Scalar {
      return Answer::Exact;
    }
    let pad;
    let data = if self.input.len() < 64 {
      pad = padded(self.input);
      pad.as_slice()
    } else {
      self.input
    };
    let input = Input {
      data,
      len: self.input.len(),
    };
    let found = if WIDE {
      index::<S, FieldContent>(scan, input, self.positions)
    } else {
      index::<S, Printable>(scan, input, self.positions)
    };
    let (end, count) = match found {
      Index::Head { end, positions } => (end, positions),
      Index::Wider => return Answer::Wider,
      Index::Exact => return Answer::Exact,
    };
    let Some(positions) = self.positions.first(count) else {
      return Answer::Exact;
    };
    let Some(lines) = read_lines::<WIDE>(data, positions, self.spans) else {
      return Answer::Wider;
    };

    record_keys(self.input, self.spans, lines.candidates, self.key);
    let head = self.input.get(..end).unwrap_or_default();
    let line_end = lines.start_line_end.wrapping_sub(2);
    Answer::Head(IndexedHead {
      line: L::read(scan, head, data, lines.delimiter, line_end),
      start_line_end: lines.start_line_end,
      end,
      field_count: lines.field_count,
      host_is_plain: L::HAS_HOST && is_host_plain(scan, self.input, data, self.key),
    })
  }
}

/// A copy of fewer than 64 bytes with zeros behind them. No line holds a zero.
#[inline(never)]
fn padded(input: &[u8]) -> [u8; 64] {
  let mut data = [0; 64];
  for (to, from) in data.iter_mut().zip(input) {
    *to = *from;
  }
  data
}

/// What the lines of a head gave beside the spans.
struct Lines {
  /// The start line's first byte that is no `tchar`.
  delimiter: usize,
  start_line_end: usize,
  field_count: usize,
  /// A bit for each field whose name has the length and the first letter of a key
  /// field.
  candidates: u64,
}

/// Checks the bytes around the two positions of every line, and writes the span
/// of every field.
///
/// Each check goes into one flag, which is tested once behind the loop. After a
/// check that failed, a delimiter can stand in front of its line's start, so the
/// lengths wrap. Nothing is read through them.
#[inline(always)]
fn read_lines<const WIDE: bool>(
  data: &[u8],
  positions: &[u16],
  spans: &mut [HeaderSpan],
) -> Option<Lines> {
  let (lines, _) = positions.as_chunks::<2>();
  let (&[delimiter, end], lines) = lines.split_first()?;
  let start_line_end = usize::from(end).wrapping_add(2);
  let &[cr, lf] = data.get(usize::from(end)..start_line_end)?.first_chunk()?;
  let mut wrong = u32::from(u16::from_le_bytes([cr, lf]) ^ CRLF);
  let mut candidates = 0u64;
  let mut start = start_line_end;
  let spans = spans.get_mut(..lines.len())?;

  for (i, (&[delimiter, end], span)) in lines.iter().zip(spans).enumerate() {
    let delimiter = usize::from(delimiter);
    let end = usize::from(end);
    // From the colon to the LF, so that one check of its length does for all six
    // bytes. Even the line of an empty value has three of them.
    let edges = data.get(delimiter..end.wrapping_add(2))?;
    let (&[colon, second, third], &[last, cr, lf]) = (edges.first_chunk()?, edges.last_chunk()?);
    wrong |= u32::from(colon ^ b':');
    wrong |= u32::from(u16::from_le_bytes([cr, lf]) ^ CRLF);

    let has_space = second == b' ';
    let first = if has_space { third } else { second };
    let mut value = delimiter
      .wrapping_add(1)
      .wrapping_add(usize::from(has_space));
    let mut value_end = end;
    // Below 0x21 a line holds SP and HTAB only, and an empty value has no ends.
    let has_blank = (value != end) & ((first < 0x21) | (last < 0x21));
    if !WIDE {
      wrong |= u32::from(has_blank);
    } else if has_blank {
      (value, value_end) = trimmed(data, value, end);
    }

    let name_len = delimiter.wrapping_sub(start);
    let value_len = value_end.wrapping_sub(value);
    *span = HeaderSpan::from_bounded(start, name_len, value, value_len);
    // Many names have the length of a key field, and hardly any its first letter
    // too. Each one that is let through costs a branch that nobody can foretell.
    let initial = data.get(start).copied().unwrap_or_default();
    let letter = KEY_LETTERS.get(name_len & 31).copied().unwrap_or_default();
    candidates |= u64::from(initial | 0x20 == letter).wrapping_shl(i as u32);
    start = end.wrapping_add(2);
  }

  (wrong == 0).then_some(Lines {
    delimiter: usize::from(delimiter),
    start_line_end,
    field_count: lines.len(),
    candidates,
  })
}

/// The value at `from..to` without the OWS around it (RFC 9110 §5.6.3).
fn trimmed(data: &[u8], mut from: usize, mut to: usize) -> (usize, usize) {
  let is_blank = |at: usize| matches!(data.get(at), Some(b' ' | b'\t'));
  while from < to && is_blank(from) {
    from = from.wrapping_add(1);
  }
  while from < to && is_blank(to.wrapping_sub(1)) {
    to = to.wrapping_sub(1);
  }
  (from, to)
}

/// Folds the key fields among the `candidates` into `key`, in arrival order. Bit
/// `i` stands for the field of `spans[i]`.
///
/// Out of line, and behind the loop over the lines: that loop needs every
/// register for itself, and only few of its fields are key fields.
#[inline(never)]
fn record_keys(input: &[u8], spans: &[HeaderSpan], mut candidates: u64, key: &mut KeyFields) {
  while candidates != 0 {
    let i = candidates.trailing_zeros() as usize;
    candidates &= candidates.wrapping_sub(1);
    if let Some(span) = spans.get(i)
      && let (Some(name), Some(value)) = (span.name_in(input), span.value_in(input))
    {
      let span = FieldSpan::from_bounded(usize::from(span.value_start), value.len());
      record_key_field(name, value, span, key);
    }
  }
}

/// A request line with an origin-form target, as offsets into its head. A class has
/// proved every byte of the method and of the target, and the method is not
/// CONNECT: so neither rule about a method and its target (RFC 9112 §3.2.3, §3.2.4)
/// has anything to say about it.
///
/// It stays bytes because a `str` takes a walk over them.
#[derive(Copy, Clone)]
pub(crate) struct PlainRequestLine {
  /// Length of the method. One SP stands behind it.
  method_len: u16,
  /// Offset just past the target.
  target_end: u16,
  version: Version,
}

impl PlainRequestLine {
  pub(crate) const fn version(&self) -> Version {
    self.version
  }

  pub(crate) fn method<'a>(&self, head: &'a [u8]) -> &'a [u8] {
    head.get(..usize::from(self.method_len)).unwrap_or_default()
  }

  pub(crate) fn target<'a>(&self, head: &'a [u8]) -> &'a [u8] {
    let start = usize::from(self.method_len).wrapping_add(1);
    head
      .get(start..usize::from(self.target_end))
      .unwrap_or_default()
  }

  /// The line as text.
  #[inline]
  pub(crate) fn text<'a>(&self, head: &'a [u8]) -> RequestLine<'a> {
    let method_len = usize::from(self.method_len);
    let end = usize::from(self.target_end);
    let text = text_from(head, end).unwrap_or_default();
    let target = text.get(method_len.wrapping_add(1)..end);
    RequestLine {
      method: text.get(..method_len).unwrap_or_default(),
      target: Target::Origin {
        path_and_query: target.unwrap_or_default(),
      },
      version: self.version,
    }
  }
}

/// A start line with a plain form that most messages have, and that needs no more
/// than a look at a class mask.
pub(crate) trait PlainLine<'a>: Sized {
  /// Whether the message is a request, where `Host` matters.
  const HAS_HOST: bool;

  /// The line `head[..end]`, when it has the plain form. `delimiter` is its first
  /// byte that is no `tchar`, and `data` is as in [`Input`].
  fn read<S: Scanner>(
    scan: S,
    head: &'a [u8],
    data: &[u8],
    delimiter: usize,
    end: usize,
  ) -> Option<Self>;
}

impl<'a> PlainLine<'a> for PlainRequestLine {
  const HAS_HOST: bool = true;

  /// Any method but CONNECT, a path without a `%`, and HTTP/1.1 or HTTP/1.0.
  #[inline(always)]
  fn read<S: Scanner>(
    scan: S,
    head: &'a [u8],
    data: &[u8],
    delimiter: usize,
    end: usize,
  ) -> Option<Self> {
    let (rest, &[name @ .., minor]) = head.get(..end)?.split_last_chunk::<9>()?;
    let version = match minor {
      b'1' => Version::Http11,
      b'0' => Version::Http10,
      _ => return None,
    };
    let (method, [b' ', target @ ..]) = rest.split_at_checked(delimiter)? else {
      return None;
    };
    if name != *b" HTTP/1." || target.first() != Some(&b'/') || method == b"CONNECT" {
      return None;
    }
    // SSE2 has no byte shuffle, and its compares cost more than the exact path's
    // table.
    let is_plain = if scan.kind() == TierKind::Sse2 {
      is_origin_fast_bytes(target)
    } else {
      let at = delimiter.wrapping_add(1);
      run::<S, OriginForm>(scan, data, at, target.len()) == target.len()
    };
    is_plain.then_some(Self {
      method_len: delimiter as u16,
      target_end: rest.len() as u16,
      version,
    })
  }
}

impl<'a> PlainLine<'a> for StatusLine<'a> {
  const HAS_HOST: bool = false;

  /// HTTP/1.1 or HTTP/1.0, a code, and any reason: a line holds no byte that a
  /// reason may not have.
  #[inline(always)]
  fn read<S: Scanner>(_: S, head: &'a [u8], _: &[u8], _: usize, end: usize) -> Option<Self> {
    let (&[version @ .., before, a, b, c, behind], reason) =
      head.get(..end)?.split_first_chunk::<13>()?;
    let version = match &version {
      b"HTTP/1.1" => Version::Http11,
      b"HTTP/1.0" => Version::Http10,
      _ => return None,
    };
    let [a, b, c] = [a, b, c].map(|digit| digit.wrapping_sub(b'0'));
    if (before != b' ') | (behind != b' ') | (a > 9) | (b > 9) | (c > 9) {
      return None;
    }
    let code = u16::from(a)
      .wrapping_mul(100)
      .wrapping_add(u16::from(b).wrapping_mul(10))
      .wrapping_add(u16::from(c));
    Some(Self {
      version,
      code,
      reason,
    })
  }
}

/// The start of `head` as text, `end` bytes of it and perhaps some more.
///
/// `from_utf8` reads 16 bytes at a time from an aligned address on, and what is left
/// of its input one by one. So it gets the whole blocks that `end` lies in. In most
/// heads the bytes behind `end` are ASCII too. In another one a block can hold bytes
/// that are no UTF-8, and then the text is read again without them.
#[inline(always)]
fn text_from(head: &[u8], end: usize) -> Option<&str> {
  let aligned = head.as_ptr().align_offset(size_of::<usize>());
  let blocks = end.wrapping_sub(aligned).wrapping_add(15) & !15;
  let whole = head.get(..aligned.wrapping_add(blocks)).unwrap_or(head);
  match core::str::from_utf8(whole) {
    Ok(whole) => Some(whole),
    Err(_) => core::str::from_utf8(head.get(..end)?).ok(),
  }
}

/// Whether `Host` came once, with a value that is valid at a look: empty, or a
/// `reg-name` without a `%`, with or without a port.
#[inline(always)]
fn is_host_plain<S: Scanner>(scan: S, input: &[u8], data: &[u8], key: &KeyFields) -> bool {
  // SSE2: as for the target, the exact path's table is cheaper.
  if key.host_count != 1 || scan.kind() == TierKind::Sse2 {
    return false;
  }
  let Some(span) = key.host else {
    return false;
  };
  let Some(value) = span.value_in(input) else {
    return false;
  };
  let name = run::<S, RegName>(scan, data, span.value_at(), value.len());
  match value.get(name..) {
    Some([]) => true,
    Some([b':', port @ ..]) => name != 0 && port.iter().all(u8::is_ascii_digit),
    _ => false,
  }
}

/// How many of the `len` bytes from `at` on stand in front of the first one that
/// is not in `C`.
#[inline(always)]
fn run<S: Scanner, C: ClassSpec>(scan: S, data: &[u8], at: usize, len: usize) -> usize {
  // Half a block is enough for most paths and hosts, and saves half of the work
  // where a vector has 16 bytes.
  let half = matches!(scan.kind(), TierKind::Neon | TierKind::Simd128);
  let mut done = 0usize;
  while done < len {
    let from = at.wrapping_add(done);
    let (members, width) = if half {
      let Some((block, shift)) = window::<32>(data, from) else {
        return done;
      };
      let members = scan.class_mask_32::<C>(block);
      (u64::from(members.wrapping_shr(shift)), 32)
    } else {
      let Some((block, shift)) = window::<64>(data, from) else {
        return done;
      };
      (scan.class_mask::<C>(block).wrapping_shr(shift), 64)
    };
    let here = members.trailing_ones() as usize;
    if here < width {
      return done.wrapping_add(here).min(len);
    }
    done = done.wrapping_add(width);
  }
  len
}

/// The `N` bytes from `at` on, or the last `N` of `data` where fewer are left. A
/// mask of them has bit 0 for the byte at `at` once it is shifted right by the
/// second value.
#[inline(always)]
fn window<const N: usize>(data: &[u8], at: usize) -> Option<(&[u8; N], u32)> {
  let start = at.min(data.len().checked_sub(N)?);
  let shift = at.wrapping_sub(start);
  if shift >= N {
    return None;
  }
  Some((data.get(start..)?.first_chunk()?, shift as u32))
}
