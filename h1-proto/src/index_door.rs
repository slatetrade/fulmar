//! The stateless head parsers with the index in front of the exact path, for the
//! benchmarks and the `no-panic` link.
//!
//! Gated behind `index`, doc-hidden, and exempt from semver. Nothing in the crate
//! calls the index-first reader yet, and this door goes when the public functions
//! do. Each function here answers exactly as its public namesake.
//!
//! Names below are plain code spans rather than intra-doc links for the reason
//! `__no_panic_internals` gives.

use crate::{
  H1Error, HeaderSlots, ParseOptions, ParsedRequestHead, ParsedResponseHead,
  head::{
    index::Positions,
    stateless::{parse_request_head_indexed, parse_response_head_indexed},
  },
};

/// Where the index keeps the positions of the head at hand. A caller keeps one
/// for all its heads.
#[derive(Clone)]
pub struct Scratch(Positions);

impl Scratch {
  /// Scratch space for heads of up to `MAX_HEADERS` fields.
  #[inline]
  #[must_use]
  pub const fn new() -> Self {
    Self(Positions::new())
  }
}

impl Default for Scratch {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl core::fmt::Debug for Scratch {
  /// The name alone: the positions say where a peer's fields stand.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Scratch").finish_non_exhaustive()
  }
}

/// As the public `parse_request_head_into`.
///
/// # Errors
///
/// As there.
#[inline]
pub fn parse_request_head_into<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  scratch: &mut Scratch,
  options: ParseOptions,
) -> Result<Option<ParsedRequestHead<'a, 's>>, H1Error> {
  let tier = memspan::Tier::current();
  parse_request_head_indexed(tier, input, slots, &mut scratch.0, options)
}

/// As the public `parse_response_head_into`.
///
/// # Errors
///
/// As there.
#[inline]
pub fn parse_response_head_into<'a, 's, const N: usize>(
  input: &'a [u8],
  slots: &'s mut HeaderSlots<N>,
  scratch: &mut Scratch,
  options: ParseOptions,
) -> Result<Option<ParsedResponseHead<'a, 's>>, H1Error> {
  let tier = memspan::Tier::current();
  parse_response_head_indexed(tier, input, slots, &mut scratch.0, options)
}
