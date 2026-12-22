//! The parts of [`parse_request`](crate::parse_request), each behind an entry of its own. The
//! benchmark times them alone, to show which one is to blame for a slow whole.
//!
//! The input must have at least 64 bytes and at most 16,384. Every other input gets `None`.

use memspan::{Scanner, Tier, WithTier};

pub use crate::fields::Keys;
use crate::{
  RequestHead, Storage,
  fields::fields,
  index::{MAX_HEAD_BYTES, index},
  request,
};

#[inline(always)]
fn is_measurable(input: &[u8]) -> bool {
  (64..=MAX_HEAD_BYTES).contains(&input.len())
}

/// Stage 1 alone. Answers where the head ends, and how many positions the index now holds.
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn index_only(input: &[u8], out: &mut Storage) -> Option<(usize, usize)> {
  memspan::dispatch(IndexOnly::<true> { input, out })
}

/// Stage 1 without its writes: the masks of every block, and how many positions they hold.
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn masks_only(input: &[u8], out: &mut Storage) -> Option<(usize, usize)> {
  memspan::dispatch(IndexOnly::<false> { input, out })
}

/// [`index_only`] on a tier of the caller's choice.
pub fn index_only_at(tier: Tier, input: &[u8], out: &mut Storage) -> Option<(usize, usize)> {
  tier.dispatch(IndexOnly::<true> { input, out })
}

/// [`masks_only`] on a tier of the caller's choice.
pub fn masks_only_at(tier: Tier, input: &[u8], out: &mut Storage) -> Option<(usize, usize)> {
  tier.dispatch(IndexOnly::<false> { input, out })
}

struct IndexOnly<'i, 'o, const STORE: bool> {
  input: &'i [u8],
  out: &'o mut Storage,
}

impl<const STORE: bool> WithTier for IndexOnly<'_, '_, STORE> {
  type Output = Option<(usize, usize)>;

  #[inline(always)]
  fn call<S: Scanner>(self, scan: S) -> Self::Output {
    if !is_measurable(self.input) {
      return None;
    }
    let found = index::<_, STORE>(scan, self.input, self.input.len(), &mut self.out.index)?;
    Some((found.end, found.count))
  }
}

/// Stage 2 alone, on the `count` positions that [`index_only`] left in `out`.
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn fields_only(input: &[u8], count: usize, out: &mut Storage) -> Option<Keys> {
  memspan::dispatch(FieldsOnly { input, count, out })
}

struct FieldsOnly<'i, 'o> {
  input: &'i [u8],
  count: usize,
  out: &'o mut Storage,
}

impl WithTier for FieldsOnly<'_, '_> {
  type Output = Option<Keys>;

  #[inline(always)]
  fn call<S: Scanner>(self, _scan: S) -> Self::Output {
    let positions = self.out.index.get(..self.count)?;
    fields::<true>(self.input, positions, &mut self.out.spans)
  }
}

/// The start line, `Host` and the framing fields alone, on what the first two stages left behind.
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn line_only(
  input: &[u8],
  end: usize,
  count: usize,
  keys: &Keys,
  out: &Storage,
) -> Option<RequestHead> {
  memspan::dispatch(LineOnly {
    input,
    end,
    count,
    keys,
    out,
  })
}

struct LineOnly<'i, 'o> {
  input: &'i [u8],
  end: usize,
  count: usize,
  keys: &'o Keys,
  out: &'o Storage,
}

impl WithTier for LineOnly<'_, '_> {
  type Output = Option<RequestHead>;

  #[inline(always)]
  fn call<S: Scanner>(self, scan: S) -> Self::Output {
    let positions = self.out.index.get(..self.count)?;
    request(scan, self.input, positions, self.end, self.keys)
  }
}
