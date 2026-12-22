//! An index-first HTTP/1.1 head parser: an experiment that ships nowhere.
//!
//! Stage 1 (`index`) turns 64 bytes at a time into two masks, and stores where each line's first
//! delimiter and its CR stand. Stage 2 (`fields`) walks these positions and checks the bytes around
//! them. Then come the start line, `Host` and the framing fields (`line`).
//!
//! The parser may only accept. `None` means "use the exact path": it reports no error, and it never
//! says that a head is incomplete. Whatever it accepts, main's strict parser accepts too, with the
//! same start line and the same spans. `tests/oracle.rs` holds it to that.
//!
//! The design, its proof and the Python model that this code follows are in the docs repository,
//! under `slatetrade/fulmar/specs/2026-12-22-h1-index-first-parser-design.md` and
//! `slatetrade/fulmar/research/h1-index-first/`.

#![deny(unsafe_code)]

mod fields;
mod index;
mod line;
mod mask_space;
#[allow(unsafe_code)]
mod masks;
pub mod stages;
pub mod variant;

use core::marker::PhantomData;

use memspan::{Scanner, WithTier};

pub use memspan::{Tier, TierKind};

pub use crate::fields::Span;
use crate::{
  fields::{Keys, fields},
  index::{ENOUGH_SLOTS, Index, MAX_FIELDS, MAX_HEAD_BYTES, SLOTS, index},
  variant::Variant,
};

/// What the parser writes. The caller keeps one and hands it over again and again: nothing in it is
/// cleared between two heads.
#[derive(Clone, Debug)]
pub struct Storage {
  index: Index,
  spans: [Span; MAX_FIELDS],
}

impl Storage {
  pub const fn new() -> Self {
    const EMPTY: Span = Span {
      name: 0,
      name_len: 0,
      value: 0,
      value_len: 0,
    };
    Self {
      index: Index([0; SLOTS]),
      spans: [EMPTY; MAX_FIELDS],
    }
  }

  /// The first `count` spans, which is what an accepted head with that many fields left here.
  #[inline]
  pub fn spans(&self, count: usize) -> &[Span] {
    self.spans.get(..count).unwrap_or_default()
  }
}

impl Default for Storage {
  fn default() -> Self {
    Self::new()
  }
}

/// An accepted request head. Its fields are in the [`Storage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestHead {
  /// Where the head ends, its empty line included.
  pub end: usize,
  pub fields: usize,
  pub method_len: usize,
  pub target_len: usize,
  /// 1 for HTTP/1.1 and 0 for HTTP/1.0.
  pub minor: u8,
}

impl RequestHead {
  /// The method, out of the input that this head was parsed from.
  #[inline]
  pub fn method<'a>(&self, input: &'a [u8]) -> &'a [u8] {
    input.get(..self.method_len).unwrap_or_default()
  }

  /// The target, out of the input that this head was parsed from.
  #[inline]
  pub fn target<'a>(&self, input: &'a [u8]) -> &'a [u8] {
    let start = self.method_len + 1;
    input
      .get(start..start + self.target_len)
      .unwrap_or_default()
  }
}

/// An accepted response head. Its fields are in the [`Storage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseHead {
  /// Where the head ends, its empty line included.
  pub end: usize,
  pub fields: usize,
  pub reason_len: usize,
  pub code: u16,
  /// 1 for HTTP/1.1 and 0 for HTTP/1.0.
  pub minor: u8,
}

impl ResponseHead {
  /// The reason phrase, out of the input that this head was parsed from.
  #[inline]
  pub fn reason<'a>(&self, input: &'a [u8]) -> &'a [u8] {
    input
      .get(line::REASON_AT..line::REASON_AT + self.reason_len)
      .unwrap_or_default()
  }
}

/// Parses the request head at the start of `input`, or answers `None`: use the exact path.
///
/// On aarch64 the region that `memspan` enters is inlined, so this function carries the emitted code.
#[cfg_attr(not(target_arch = "aarch64"), inline)]
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn parse_request<V: Variant>(input: &[u8], out: &mut Storage) -> Option<RequestHead> {
  memspan::dispatch(ParseRequest::<V> {
    input,
    out,
    variant: PhantomData,
  })
}

/// Parses the response head at the start of `input`, or answers `None`: use the exact path.
#[cfg_attr(not(target_arch = "aarch64"), inline)]
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn parse_response<V: Variant>(input: &[u8], out: &mut Storage) -> Option<ResponseHead> {
  memspan::dispatch(ParseResponse::<V> {
    input,
    out,
    variant: PhantomData,
  })
}

/// [`parse_request`] on a tier of the caller's choice.
pub fn parse_request_at<V: Variant>(
  tier: Tier,
  input: &[u8],
  out: &mut Storage,
) -> Option<RequestHead> {
  tier.dispatch(ParseRequest::<V> {
    input,
    out,
    variant: PhantomData,
  })
}

/// [`parse_response`] on a tier of the caller's choice.
pub fn parse_response_at<V: Variant>(
  tier: Tier,
  input: &[u8],
  out: &mut Storage,
) -> Option<ResponseHead> {
  tier.dispatch(ParseResponse::<V> {
    input,
    out,
    variant: PhantomData,
  })
}

struct ParseRequest<'i, 'o, V> {
  input: &'i [u8],
  out: &'o mut Storage,
  variant: PhantomData<V>,
}

impl<V: Variant> WithTier for ParseRequest<'_, '_, V> {
  type Output = Option<RequestHead>;

  #[inline(always)]
  fn call<S: Scanner>(self, scan: S) -> Self::Output {
    let input = capped(self.input);
    let pad;
    let data = if input.len() < 64 {
      pad = padded(input);
      &pad[..]
    } else {
      input
    };
    let lines = first_stage::<S, V, true>(scan, data, input.len(), &mut self.out.index)?;
    let keys = second_stage::<S, V, true>(scan, data, &lines, self.out)?;
    request::<S, V>(scan, data, &lines, &keys)
  }
}

/// What stage 1 knows about a head, beside the positions that it stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lines {
  /// Where the head ends, its empty line included.
  end: usize,
  /// How many lines it has, the start line included.
  count: usize,
  /// The start line's first delimiter, and its CR.
  first: [u16; 2],
}

impl Lines {
  /// Where the head ends, its empty line included.
  pub fn end(&self) -> usize {
    self.end
  }

  /// How many lines it has, the start line included.
  pub fn count(&self) -> usize {
    self.count
  }
}

#[inline(always)]
fn first_stage<S: Scanner, V: Variant, const STORE: bool>(
  scan: S,
  data: &[u8],
  len: usize,
  out: &mut Index,
) -> Option<Lines> {
  let Index(out) = out;
  if V::FRESH_INDEX
    && let Some(used) = out.first_chunk_mut::<ENOUGH_SLOTS>()
  {
    *used = [0; ENOUGH_SLOTS];
  }
  if V::MASK_SPACE && scan.kind() == TierKind::Avx512 {
    let found = mask_space::index::<S, STORE>(scan, data, len, out)?;
    return Some(Lines {
      end: found.end,
      count: found.lines,
      first: found.first,
    });
  }
  let found = if V::SHORT != 0 && scan.kind() == TierKind::Avx512 && len <= V::SHORT {
    index::<S, V, STORE, true>(scan, data, len, out)?
  } else {
    index::<S, V, STORE, false>(scan, data, len, out)?
  };
  // Two loads, as stage 1 made two stores.
  let &[delimiter, line_end] = out.first_chunk()?;
  Some(Lines {
    end: found.end,
    count: found.count / 2,
    first: [delimiter, line_end],
  })
}

#[inline(always)]
fn second_stage<S: Scanner, V: Variant, const REQUEST: bool>(
  scan: S,
  data: &[u8],
  lines: &Lines,
  out: &mut Storage,
) -> Option<Keys> {
  if V::MASK_SPACE && scan.kind() == TierKind::Avx512 {
    return mask_space::fields::<V, REQUEST>(data, &out.index.0, lines.count, &mut out.spans);
  }
  let positions = out.index.0.get(..2 * lines.count)?;
  fields::<V, REQUEST>(data, positions, &mut out.spans)
}

/// The start line, `Host` and the framing fields of a request whose lines are all well formed.
#[inline(always)]
fn request<S: Scanner, V: Variant>(
  scan: S,
  data: &[u8],
  lines: &Lines,
  keys: &Keys,
) -> Option<RequestHead> {
  let [delimiter, line_end] = lines.first;
  let line = line::request_line::<S, V>(scan, data, usize::from(delimiter), usize::from(line_end))?;
  // HTTP/1.1 needs exactly one `Host`, and HTTP/1.0 may have one.
  let hosts_are_right = keys.hosts == 1 || keys.hosts == 0 && line.minor == 0;
  if !hosts_are_right
    || !line::is_host::<S, V>(scan, data, keys.host, keys.host_len)
    || !is_framed(data, keys)
  {
    return None;
  }
  Some(RequestHead {
    end: lines.end,
    fields: lines.count - 1,
    method_len: line.method_len,
    target_len: line.target_len,
    minor: line.minor,
  })
}

struct ParseResponse<'i, 'o, V> {
  input: &'i [u8],
  out: &'o mut Storage,
  variant: PhantomData<V>,
}

impl<V: Variant> WithTier for ParseResponse<'_, '_, V> {
  type Output = Option<ResponseHead>;

  #[inline(always)]
  fn call<S: Scanner>(self, scan: S) -> Self::Output {
    let input = capped(self.input);
    let pad;
    let data = if input.len() < 64 {
      pad = padded(input);
      &pad[..]
    } else {
      input
    };
    let lines = first_stage::<S, V, true>(scan, data, input.len(), &mut self.out.index)?;
    let keys = second_stage::<S, V, false>(scan, data, &lines, self.out)?;
    let [_, line_end] = lines.first;
    let line = line::status_line(data, usize::from(line_end))?;
    if !is_framed(data, &keys) {
      return None;
    }
    Some(ResponseHead {
      end: lines.end,
      fields: lines.count - 1,
      reason_len: line.reason_len,
      code: line.code,
      minor: line.minor,
    })
  }
}

/// No `Transfer-Encoding`, and at most one `Content-Length`, which is a plain number.
#[inline(always)]
fn is_framed(data: &[u8], keys: &Keys) -> bool {
  keys.codings == 0
    && (keys.lengths == 0
      || keys.lengths == 1 && line::is_length(data, keys.length, keys.length_len))
}

/// Nothing behind the limit is looked at.
#[inline(always)]
fn capped(input: &[u8]) -> &[u8] {
  input.get(..MAX_HEAD_BYTES).unwrap_or(input)
}

/// A copy of fewer than 64 bytes with zeros behind them. A zero is in no class and ends no line.
#[inline(never)]
fn padded(input: &[u8]) -> [u8; 64] {
  let mut block = [0; 64];
  for (to, from) in block.iter_mut().zip(input) {
    *to = *from;
  }
  block
}
