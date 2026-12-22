//! The parts of [`parse_request`](crate::parse_request), each behind an entry of its own. The
//! benchmark times them alone, to show which one is to blame for a slow whole.
//!
//! The input must have at least 64 bytes and at most 16,384. Every other input gets `None`.

use core::marker::PhantomData;

use memspan::{Scanner, Tier, WithTier};

pub use crate::fields::Keys;
use crate::{
  Lines, RequestHead, Storage, first_stage, index::MAX_HEAD_BYTES, request, second_stage,
  variant::Variant,
};

#[inline(always)]
fn is_measurable(input: &[u8]) -> bool {
  (64..=MAX_HEAD_BYTES).contains(&input.len())
}

/// Stage 1 alone. It leaves its positions in `out`.
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn index_only<V: Variant>(input: &[u8], out: &mut Storage) -> Option<Lines> {
  memspan::dispatch(IndexOnly::<V, true> {
    input,
    out,
    variant: PhantomData,
  })
}

/// Stage 1 without its writes: the masks of every block. Answers where the head ends, and how many
/// lines it has.
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn masks_only<V: Variant>(input: &[u8], out: &mut Storage) -> Option<(usize, usize)> {
  let lines = memspan::dispatch(IndexOnly::<V, false> {
    input,
    out,
    variant: PhantomData,
  })?;
  Some((lines.end, lines.count))
}

/// [`index_only`] on a tier of the caller's choice.
pub fn index_only_at<V: Variant>(tier: Tier, input: &[u8], out: &mut Storage) -> Option<Lines> {
  tier.dispatch(IndexOnly::<V, true> {
    input,
    out,
    variant: PhantomData,
  })
}

/// [`masks_only`] on a tier of the caller's choice.
pub fn masks_only_at<V: Variant>(
  tier: Tier,
  input: &[u8],
  out: &mut Storage,
) -> Option<(usize, usize)> {
  let lines = tier.dispatch(IndexOnly::<V, false> {
    input,
    out,
    variant: PhantomData,
  })?;
  Some((lines.end, lines.count))
}

struct IndexOnly<'i, 'o, V, const STORE: bool> {
  input: &'i [u8],
  out: &'o mut Storage,
  variant: PhantomData<V>,
}

impl<V: Variant, const STORE: bool> WithTier for IndexOnly<'_, '_, V, STORE> {
  type Output = Option<Lines>;

  #[inline(always)]
  fn call<S: Scanner>(self, scan: S) -> Self::Output {
    if !is_measurable(self.input) {
      return None;
    }
    first_stage::<S, V, STORE>(scan, self.input, self.input.len(), &mut self.out.index)
  }
}

/// Stage 2 alone, on the positions that [`index_only`] left in `out`.
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn fields_only<V: Variant>(input: &[u8], lines: &Lines, out: &mut Storage) -> Option<Keys> {
  memspan::dispatch(FieldsOnly::<V> {
    input,
    lines,
    out,
    variant: PhantomData,
  })
}

struct FieldsOnly<'i, 'o, V> {
  input: &'i [u8],
  lines: &'o Lines,
  out: &'o mut Storage,
  variant: PhantomData<V>,
}

impl<V: Variant> WithTier for FieldsOnly<'_, '_, V> {
  type Output = Option<Keys>;

  #[inline(always)]
  fn call<S: Scanner>(self, scan: S) -> Self::Output {
    second_stage::<S, V, true>(scan, self.input, self.lines, self.out)
  }
}

/// The start line, `Host` and the framing fields alone, on what the first two stages answered.
#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn line_only<V: Variant>(input: &[u8], lines: &Lines, keys: &Keys) -> Option<RequestHead> {
  memspan::dispatch(LineOnly::<V> {
    input,
    lines,
    keys,
    variant: PhantomData,
  })
}

struct LineOnly<'i, 'o, V> {
  input: &'i [u8],
  lines: &'o Lines,
  keys: &'o Keys,
  variant: PhantomData<V>,
}

impl<V: Variant> WithTier for LineOnly<'_, '_, V> {
  type Output = Option<RequestHead>;

  #[inline(always)]
  fn call<S: Scanner>(self, scan: S) -> Self::Output {
    if !is_measurable(self.input) {
      return None;
    }
    request::<S, V>(scan, self.input, self.lines, self.keys)
  }
}
