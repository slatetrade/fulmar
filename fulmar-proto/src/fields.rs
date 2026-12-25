//! The field lines of a message.

use crate::{
  error::{InvalidField, InvalidFieldKind, Repeated},
  memory::{reserve, splice},
};
use http_semantics::grammar;
use memspan::ascii_str;
use std::{
  alloc::{Allocator, Global},
  fmt,
  ops::Range,
  slice,
};

/// The names that are sensitive without a mark.
const SENSITIVE: [&[u8]; 4] = [
  b"authorization",
  b"proxy-authorization",
  COOKIE,
  b"set-cookie",
];

/// The field whose lines HTTP/2 and HTTP/3 may split.
pub(crate) const COOKIE: &[u8] = b"cookie";

/// What stands between the parts of a cookie. It is shorter than the name of the field.
const BETWEEN_COOKIES: &[u8] = b"; ";

/// The field lines of a message, in order.
///
/// Names are kept in lower case, and every call that takes a name takes it in any case. A value is
/// kept byte for byte. It is no `str`, because it may have bytes above 0x7F (RFC 9110 §5.5). One
/// that begins or ends with a space or a tab is refused, because it would not arrive that way.
///
/// **A sensitive mark belongs to a name.** Every line of that name has it, those that come later
/// too. `authorization`, `proxy-authorization`, `cookie` and `set-cookie` have it from the start,
/// and [`mark_sensitive`](Self::mark_sensitive) gives it to others. HTTP/2 and HTTP/3 send such a
/// line so that nobody on the way may index it.
///
/// **Memory** comes from `A`: the global heap, or what [`new_in`](Self::new_in) was given. There
/// are two blocks of it, one for the text of all lines and one for an index, and both have no gaps,
/// whatever was taken out. A call that needs more than there is says so and has changed nothing.
/// Only `Clone` cannot say it: it aborts, as that of a `Vec` does.
///
/// `Debug` prints counts, and never a name or a value.
#[derive(Clone)]
pub struct Fields<A: Allocator = Global> {
  /// The names in lower case and the values of all entries, one behind the other, and nothing else.
  text: Vec<u8, A>,
  /// The entries, in the order of the text.
  index: Vec<Entry, A>,
  /// How many entries are of the kind [`Kind::Mark`].
  marks: usize,
}

/// How long a name and the value behind it are.
#[derive(Clone, Copy)]
struct Entry {
  value_len: u32,
  name_len: u16,
  kind: Kind,
  is_sensitive: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
  /// A line of the message.
  Line,
  /// No line, but a name that was marked by hand. It has no value.
  Mark,
  /// A piece of a value on its way into another line. There is none but while cookies are joined.
  Piece,
}

impl Entry {
  /// An entry for a name and a value of these lengths, if the index can count them.
  fn new(kind: Kind, name: usize, value: usize) -> Result<Self, InvalidField> {
    let too_long = |last| InvalidField::new(InvalidFieldKind::TooLong, last);
    Ok(Self {
      value_len: u32::try_from(value).map_err(|_| too_long(u32::MAX as usize))?,
      name_len: u16::try_from(name).map_err(|_| too_long(u16::MAX as usize))?,
      kind,
      is_sensitive: kind == Kind::Mark,
    })
  }

  /// How many bytes of the text are its own. All of them together are no more than a vector can
  /// have, so no sum of these wraps.
  const fn len(&self) -> usize {
    (self.name_len as usize).wrapping_add(self.value_len as usize)
  }
}

impl Fields {
  /// No lines, and no memory.
  pub const fn new() -> Self {
    Self {
      text: Vec::new(),
      index: Vec::new(),
      marks: 0,
    }
  }

  /// [`with_capacity_in`](Self::with_capacity_in) on the global heap.
  pub fn with_capacity(bytes: usize, fields: usize) -> Self {
    Self::with_capacity_in(bytes, fields, Global)
  }
}

impl Default for Fields {
  fn default() -> Self {
    Self::new()
  }
}

impl<A: Allocator + Clone> Fields<A> {
  /// No lines, and no memory yet. It will come from `alloc`.
  pub fn new_in(alloc: A) -> Self {
    Self {
      text: Vec::new_in(alloc.clone()),
      index: Vec::new_in(alloc),
      marks: 0,
    }
  }

  /// No lines, and room for `fields` of them whose names and values have `bytes` bytes together.
  ///
  /// If `alloc` does not have that much, there is less room or none, and the call that needs it
  /// will say so.
  pub fn with_capacity_in(bytes: usize, fields: usize, alloc: A) -> Self {
    let mut this = Self::new_in(alloc);
    this.make_room(bytes, fields);
    this
  }
}

impl<A: Allocator> Fields<A> {
  /// How many lines there are.
  pub fn len(&self) -> usize {
    self.index.len().saturating_sub(self.marks)
  }

  /// Whether there is no line.
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }

  /// The value of the first line with this name.
  pub fn get(&self, name: &str) -> Option<&[u8]> {
    let (_, value) = self.first(Kind::Line, name.as_bytes())?;
    self.text.get(value)
  }

  /// The values of all lines with this name, in their order.
  pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    self
      .iter()
      .filter(move |line| line.is_named(name.as_bytes()))
      .map(|line| line.value)
  }

  /// The value of the only line with this name, for a field like `authorization` that a second
  /// line would make ambiguous.
  ///
  /// # Errors
  ///
  /// [`Repeated`] if there is more than one.
  pub fn get_single(&self, name: &str) -> Result<Option<&[u8]>, Repeated> {
    let mut lines = self.iter().filter(|line| line.is_named(name.as_bytes()));
    match (lines.next(), lines.next()) {
      (_, Some(_)) => Err(Repeated),
      (line, None) => Ok(line.map(|line| line.value)),
    }
  }

  /// Whether there is a line with this name.
  pub fn contains(&self, name: &str) -> bool {
    self.first(Kind::Line, name.as_bytes()).is_some()
  }

  /// The lines, in their order.
  pub fn iter(&self) -> impl ExactSizeIterator<Item = Field<'_>> + Clone {
    Lines {
      text: &self.text,
      index: self.index.iter(),
      left: self.len(),
    }
  }

  /// Adds a line behind all others.
  ///
  /// # Errors
  ///
  /// [`InvalidField`] if the name is no token, if the value is none that a field can have, or if
  /// there is no memory. Nothing has changed then.
  pub fn append(&mut self, name: &str, value: impl AsRef<[u8]>) -> Result<(), InvalidField> {
    let (name, value) = (name.as_bytes(), value.as_ref());
    check_name(name)?;
    check_value(value)?;
    self.push(name, value)
  }

  /// Gives a name this value and no other. The line stands where the first one of that name stood,
  /// or behind all others if there was none.
  ///
  /// It needs memory for what the value is longer than the first one, and otherwise none.
  ///
  /// # Errors
  ///
  /// As [`append`](Self::append), and nothing has changed then either.
  pub fn set(&mut self, name: &str, value: impl AsRef<[u8]>) -> Result<(), InvalidField> {
    let (name, value) = (name.as_bytes(), value.as_ref());
    check_name(name)?;
    check_value(value)?;
    let Some((first, old)) = self.first(Kind::Line, name) else {
      return self.push(name, value);
    };
    let Entry { value_len, .. } = Entry::new(Kind::Line, name.len(), value.len())?;
    splice(&mut self.text, old, value)?;
    if let Some(entry) = self.index.get_mut(first) {
      entry.value_len = value_len;
    }
    let mut at = 0usize;
    self.retain(|entry, known| {
      let is_behind = at > first;
      at = at.saturating_add(1);
      !(is_behind && entry.kind == Kind::Line && known.eq_ignore_ascii_case(name))
    });
    Ok(())
  }

  /// Takes out every line with this name, and says how many there were. It needs no memory.
  pub fn remove(&mut self, name: &str) -> usize {
    let before = self.index.len();
    self.retain(|entry, known| {
      entry.kind == Kind::Mark || !known.eq_ignore_ascii_case(name.as_bytes())
    });
    before.saturating_sub(self.index.len())
  }

  /// Marks a name as sensitive: all lines that it has, and all that it will have. The mark
  /// outlasts [`set`](Self::set) and [`remove`](Self::remove), and only [`clear`](Self::clear)
  /// takes it away.
  ///
  /// # Errors
  ///
  /// [`InvalidField`] if `name` is no token, or if there is no memory to remember it. Nothing has
  /// changed then, so the lines of that name have no mark.
  pub fn mark_sensitive(&mut self, name: &str) -> Result<(), InvalidField> {
    check_name(name.as_bytes())?;
    self.mark(name.as_bytes())
  }

  /// Takes out all lines and all marks, and keeps the memory.
  pub fn clear(&mut self) {
    self.text.clear();
    self.index.clear();
    self.marks = 0;
  }

  /// Makes room for `fields` more lines, if there is memory for them.
  pub(crate) fn make_room(&mut self, bytes: usize, fields: usize) {
    let _ = self.text.try_reserve_exact(bytes);
    let _ = self.index.try_reserve_exact(fields);
  }

  /// Whether it has no memory yet, so that the first line has to ask for it.
  pub(crate) fn has_no_memory(&self) -> bool {
    self.index.capacity() == 0
  }

  pub(crate) fn allocator(&self) -> &A {
    self.text.allocator()
  }

  /// [`append`](Self::append), for a caller that has checked the name and the value.
  pub(crate) fn push(&mut self, name: &[u8], value: &[u8]) -> Result<(), InvalidField> {
    let entry = Entry::new(Kind::Line, name.len(), value.len())?;
    let is_sensitive = self.is_sensitive(name);
    self.add(
      Entry {
        is_sensitive,
        ..entry
      },
      name,
      value,
    )
  }

  /// [`mark_sensitive`](Self::mark_sensitive), for a name that was checked.
  pub(crate) fn mark(&mut self, name: &[u8]) -> Result<(), InvalidField> {
    if self.is_sensitive(name) {
      return Ok(());
    }
    self.add(Entry::new(Kind::Mark, name.len(), 0)?, name, b"")?;
    self.marks = self.marks.saturating_add(1);
    let mut start = 0usize;
    for entry in &mut self.index {
      let known = start..start.saturating_add(entry.name_len as usize);
      entry.is_sensitive |= is_named(&self.text, known, name);
      start = start.saturating_add(entry.len());
    }
    Ok(())
  }

  /// Makes one line of all `cookie` lines, in the place of the first. It needs no memory, and its
  /// time is in proportion to the text and the logarithm of the number of lines, however the lines
  /// are mixed with others.
  ///
  /// A line without a value adds nothing, no separator either: the value would end with a space
  /// otherwise, and be none.
  pub(crate) fn join_cookies(&mut self) -> Result<(), InvalidField> {
    let Some((first, value)) = self.first(Kind::Line, COOKIE) else {
      return Ok(());
    };
    let len = self.get_all("cookie").fold(0usize, |len, value| {
      let between = if len == 0 || value.is_empty() {
        0
      } else {
        BETWEEN_COOKIES.len()
      };
      len.saturating_add(between).saturating_add(value.len())
    });
    let Entry { value_len, .. } = Entry::new(Kind::Line, COOKIE.len(), len)?;

    let Self { text, index, .. } = self;
    let behind = index.get_mut(first.saturating_add(1)..).unwrap_or_default();
    // Of each later line only the value stays, with the separator in front of it. That is shorter
    // than the name was, so nothing is written over that was not read yet.
    let mut has_value = !value.is_empty();
    let mut from = value.end;
    let mut to = value.end;
    for entry in &mut *behind {
      let end = from.saturating_add(entry.len());
      let name_end = from.saturating_add(entry.name_len as usize);
      if entry.kind == Kind::Line && is_named(text, from..name_end, COOKIE) {
        from = name_end;
        entry.kind = Kind::Piece;
        entry.name_len = 0;
        if has_value && entry.value_len > 0 {
          let separator = to..to.saturating_add(BETWEEN_COOKIES.len());
          to = separator.end;
          entry.name_len = BETWEEN_COOKIES.len() as u16;
          if let Some(place) = text.get_mut(separator) {
            place.copy_from_slice(BETWEEN_COOKIES);
          }
        }
        has_value |= entry.value_len > 0;
      }
      text.copy_within(from..end, to);
      to = to.saturating_add(end.saturating_sub(from));
      from = end;
    }
    text.truncate(to);
    gather(text.get_mut(value.end..).unwrap_or_default(), behind);

    if let Some(entry) = index.get_mut(first) {
      entry.value_len = value_len;
    }
    index.retain(|entry| entry.kind != Kind::Piece);
    Ok(())
  }

  /// The first entry of this kind with this name: its place in the index, and that of its value in
  /// the text.
  fn first(&self, kind: Kind, name: &[u8]) -> Option<(usize, Range<usize>)> {
    let mut start = 0usize;
    for (at, entry) in self.index.iter().enumerate() {
      let end = start.wrapping_add(entry.len());
      // Most entries are passed by their length, and nobody looks at their text.
      if entry.name_len as usize == name.len() && entry.kind == kind {
        let value = start.wrapping_add(name.len());
        if is_named(&self.text, start..value, name) {
          return Some((at, value..end));
        }
      }
      start = end;
    }
    None
  }

  fn is_sensitive(&self, name: &[u8]) -> bool {
    SENSITIVE
      .iter()
      .any(|known| known.eq_ignore_ascii_case(name))
      || (self.marks > 0 && self.first(Kind::Mark, name).is_some())
  }

  /// Adds an entry behind all others.
  fn add(&mut self, entry: Entry, name: &[u8], value: &[u8]) -> Result<(), InvalidField> {
    // Both blocks are asked for before anything is written, so a refusal changes nothing.
    reserve(&mut self.text, entry.len())?;
    reserve(&mut self.index, 1)?;
    push_lower_case(&mut self.text, name);
    self.text.extend_from_slice(value);
    self.index.push(entry);
    Ok(())
  }

  /// Keeps the entries for which `keep` says so. It gets each entry with its name.
  fn retain(&mut self, mut keep: impl FnMut(&Entry, &[u8]) -> bool) {
    let Self { text, index, .. } = self;
    let mut from = 0usize;
    let mut to = 0usize;
    index.retain(|entry| {
      let name = from..from.saturating_add(entry.name_len as usize);
      let whole = from..from.saturating_add(entry.len());
      from = whole.end;
      let stays = keep(entry, text.get(name).unwrap_or_default());
      if stays {
        if whole.start != to {
          text.copy_within(whole, to);
        }
        to = to.saturating_add(entry.len());
      }
      stays
    });
    text.truncate(to);
  }
}

impl<A: Allocator> fmt::Debug for Fields<A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let bytes: usize = self
      .iter()
      .map(|line| line.name.len().saturating_add(line.value.len()))
      .sum();
    f.debug_struct("Fields")
      .field("lines", &self.len())
      .field(
        "sensitive",
        &self.iter().filter(|line| line.is_sensitive).count(),
      )
      .field("bytes", &bytes)
      .finish()
  }
}

/// Goes over the entries that are lines.
#[derive(Clone)]
struct Lines<'a> {
  /// The text of the entries that are left.
  text: &'a [u8],
  index: slice::Iter<'a, Entry>,
  left: usize,
}

impl<'a> Iterator for Lines<'a> {
  type Item = Field<'a>;

  #[inline]
  fn next(&mut self) -> Option<Field<'a>> {
    loop {
      let entry = self.index.next()?;
      let (line, behind) = self.text.split_at_checked(entry.len())?;
      self.text = behind;
      if entry.kind == Kind::Line {
        let (name, value) = line.split_at_checked(entry.name_len as usize)?;
        self.left = self.left.saturating_sub(1);
        return Some(Field {
          name,
          value,
          is_sensitive: entry.is_sensitive,
        });
      }
    }
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    (self.left, Some(self.left))
  }
}

impl ExactSizeIterator for Lines<'_> {}

/// One line of [`Fields`].
///
/// `Debug` prints lengths, and neither the name nor the value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Field<'a> {
  name: &'a [u8],
  value: &'a [u8],
  is_sensitive: bool,
}

impl<'a> Field<'a> {
  /// The name, in lower case.
  #[inline]
  pub fn name(&self) -> &'a str {
    // A name is a token, and so it is ASCII.
    ascii_str(self.name).unwrap_or_default()
  }

  /// The value, byte for byte as it was given.
  #[inline]
  pub const fn value(&self) -> &'a [u8] {
    self.value
  }

  /// Whether the name of this line has the sensitive mark.
  #[inline]
  pub const fn is_sensitive(&self) -> bool {
    self.is_sensitive
  }

  #[inline]
  fn is_named(&self, name: &[u8]) -> bool {
    is_same(self.name, name)
  }
}

impl fmt::Debug for Field<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Field")
      .field("name_len", &self.name.len())
      .field("value_len", &self.value.len())
      .field("is_sensitive", &self.is_sensitive)
      .finish()
  }
}

/// Whether `name` stands in this place of the text, in any case.
#[inline]
fn is_named(text: &[u8], place: Range<usize>, name: &[u8]) -> bool {
  text.get(place).is_some_and(|known| is_same(known, name))
}

/// Whether two names are the same, in any case. Nearly everybody writes a name as it is kept, and
/// that is found out by one comparison of memory.
#[inline]
fn is_same(known: &[u8], name: &[u8]) -> bool {
  known == name || known.eq_ignore_ascii_case(name)
}

/// Appends a name in lower case, eight bytes at a time. There is room for it.
///
/// It reads the name and never what it has just written: a load that covers two fresh stores waits
/// until both have reached the cache.
fn push_lower_case<A: Allocator>(text: &mut Vec<u8, A>, name: &[u8]) {
  let (words, rest) = name.as_chunks::<8>();
  for word in words {
    text.extend_from_slice(&lower_case(*word));
  }
  match name.last_chunk::<8>() {
    None => text.extend(rest.iter().map(u8::to_ascii_lowercase)),
    // The last eight bytes once more, and of those the ones that are still missing.
    Some(last) => {
      let known = last.len().saturating_sub(rest.len());
      text.extend_from_slice(lower_case(*last).get(known..).unwrap_or_default());
    }
  }
}

/// Eight bytes with their letters in lower case.
const fn lower_case(bytes: [u8; 8]) -> [u8; 8] {
  const EACH: u64 = u64::MAX / 0xFF;
  const TOP: u64 = EACH * 0x80;
  /// Lifts a byte below 0x80 into the top bit if it is `A` or greater.
  const FROM_A: u64 = EACH * (0x80 - b'A' as u64);
  /// The same, if it is greater than `Z`.
  const PAST_Z: u64 = EACH * (0x7F - b'Z' as u64);
  let word = u64::from_ne_bytes(bytes);
  // The top bits are off, so no sum carries into the next byte.
  let low = word & !TOP;
  let capitals = low.wrapping_add(FROM_A) & !low.wrapping_add(PAST_Z) & !word & TOP;
  // 0x20 is what a small letter has more than its capital.
  (word | (capitals >> 2)).to_ne_bytes()
}

/// Brings the pieces in `text` to its front, and says how many bytes they have. Their order stays,
/// and so does that of everything else.
fn gather(text: &mut [u8], entries: &[Entry]) -> usize {
  let (left, right) = match entries {
    [] => return 0,
    [entry] if entry.kind == Kind::Piece => return entry.len(),
    [_] => return 0,
    _ => entries.split_at(entries.len() / 2),
  };
  let middle: usize = left.iter().map(Entry::len).sum();
  let Some((before, behind)) = text.split_at_mut_checked(middle) else {
    return 0;
  };
  let pieces = gather(before, left);
  let more = gather(behind, right);
  // Pieces, others, more pieces, more others: the two in the middle change places.
  if let Some(both) = text.get_mut(pieces..middle.saturating_add(more)) {
    both.rotate_right(more);
  }
  pieces.saturating_add(more)
}

/// Refuses what is no name of a field, with the offset of the first byte that is to blame.
fn check_name(name: &[u8]) -> Result<(), InvalidField> {
  if grammar::is_token(name) {
    return Ok(());
  }
  let at = name.iter().position(|&byte| !grammar::is_token_byte(byte));
  Err(InvalidField::new(
    InvalidFieldKind::Name,
    at.unwrap_or_default(),
  ))
}

/// Refuses what is no value of a field, with the offset of the first byte that is to blame.
pub(crate) fn check_value(value: &[u8]) -> Result<(), InvalidField> {
  if value.first().is_some_and(|&byte| is_space(byte)) {
    return Err(InvalidField::new(InvalidFieldKind::Space, 0));
  }
  grammar::validate_field_value(value)
    .map_err(|at| InvalidField::new(InvalidFieldKind::Value, at))?;
  if value.last().is_some_and(|&byte| is_space(byte)) {
    let last = value.len().saturating_sub(1);
    return Err(InvalidField::new(InvalidFieldKind::Space, last));
  }
  Ok(())
}

const fn is_space(byte: u8) -> bool {
  matches!(byte, b' ' | b'\t')
}

#[cfg(test)]
mod tests;
