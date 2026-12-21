//! RFC 9218 Extensible Prioritization Scheme for HTTP (`Priority` header field
//! and `PRIORITY_UPDATE` frame payload codec).
//!
//! Operates in a single linear pass with zero allocation and zero panics across
//! all four capability tiers (`std`, `alloc`, `no-atomic`, and bare `no_std`).
//! Uses the crate's RFC 8941 §4.2.2 Structured Fields Dictionary parser so
//! `PRIORITY_UPDATE` frame framing and semantic priority decoding share one
//! exact grammar.

use core::{fmt, str::FromStr};

use derive_more::{IsVariant, TryUnwrap};

use crate::{
  error::BufferTooSmallDetail,
  frame::sf::{SfValue, visit_dictionary},
};

#[cfg(test)]
mod tests;

/// Default RFC 9218 §4.1 urgency level (`3`).
pub const DEFAULT_URGENCY: u8 = 3;

/// Highest priority (minimum numeric) RFC 9218 §4.1 urgency level (`0`).
pub const MIN_URGENCY: u8 = 0;

/// Lowest priority (maximum numeric) RFC 9218 §4.1 urgency level (`7`).
pub const MAX_URGENCY: u8 = 7;

/// Default RFC 9218 §4.2 incremental flag (`false`).
pub const DEFAULT_INCREMENTAL: bool = false;

/// Maximum wire length of a canonically formatted [`Priority`] (`"u=0, i"`).
pub const MAX_ENCODED_LEN: usize = 6;

/// Maximum wire length of a canonically formatted [`PriorityOverride`]
/// (`"u=0, i=?0"`).
pub const MAX_OVERRIDE_ENCODED_LEN: usize = 9;

/// Errors from constructing, parsing, or formatting RFC 9218 priorities.
#[derive(Debug, Copy, Clone, Eq, PartialEq, IsVariant, TryUnwrap, thiserror::Error)]
#[try_unwrap(ref, ref_mut)]
#[non_exhaustive]
pub enum PriorityError {
  /// An urgency value was outside the legal RFC 9218 §4.1 range `0..=7`.
  #[error("priority urgency {0} outside 0..=7")]
  InvalidUrgency(u8),
  /// Input violated RFC 8941 §4.2.2 Structured Fields Dictionary syntax.
  #[error("malformed RFC 8941 priority field value")]
  MalformedFieldValue,
  /// Caller-supplied output slice was too small for the formatted value.
  #[error(transparent)]
  Buffer(#[from] BufferTooSmallDetail),
}

/// Validated RFC 9218 §4 HTTP stream priority (`urgency` `0..=7`,
/// `incremental` boolean).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct Priority {
  urgency: u8,
  incremental: bool,
}

impl Default for Priority {
  #[inline]
  fn default() -> Self {
    Self::DEFAULT
  }
}

impl Priority {
  /// The RFC 9218 §4 default priority (`u=3, i=?0`).
  pub const DEFAULT: Self = Self {
    urgency: DEFAULT_URGENCY,
    incremental: DEFAULT_INCREMENTAL,
  };

  /// Constructs a validated priority, rejecting `urgency > 7` with
  /// [`PriorityError::InvalidUrgency`].
  #[inline]
  pub const fn new(urgency: u8, incremental: bool) -> Result<Self, PriorityError> {
    if urgency > MAX_URGENCY {
      return Err(PriorityError::InvalidUrgency(urgency));
    }
    Ok(Self {
      urgency,
      incremental,
    })
  }

  /// Returns a copy with urgency set to `urgency` (`0..=7`).
  #[inline]
  pub const fn with_urgency(mut self, urgency: u8) -> Result<Self, PriorityError> {
    if urgency > MAX_URGENCY {
      return Err(PriorityError::InvalidUrgency(urgency));
    }
    self.urgency = urgency;
    Ok(self)
  }

  /// Returns a copy with incremental delivery set to `incremental`.
  #[must_use]
  #[inline]
  pub const fn with_incremental(mut self, incremental: bool) -> Self {
    self.incremental = incremental;
    self
  }

  /// Returns the urgency level (`0` highest priority ..= `7` lowest priority).
  #[inline]
  pub const fn urgency(&self) -> u8 {
    self.urgency
  }

  /// Returns whether incremental response processing is requested.
  #[inline]
  pub const fn incremental(&self) -> bool {
    self.incremental
  }

  /// Parses an RFC 9218 Priority field value from an RFC 8941 §4.2.2
  /// Structured Fields Dictionary.
  ///
  /// Per RFC 9218 §4 and RFC 8941 §4.2.2:
  /// - Rejects syntactically invalid RFC 8941 Dictionaries with
  ///   [`PriorityError::MalformedFieldValue`].
  /// - Unknown dictionary members, member parameters, out-of-range `u` values,
  ///   and wrong-typed `u`/`i` values are ignored (reverting to defaults if a
  ///   duplicate key overwrites an earlier valid value).
  #[inline]
  pub fn parse(input: &[u8]) -> Result<Self, PriorityError> {
    let mut urgency = DEFAULT_URGENCY;
    let mut incremental = DEFAULT_INCREMENTAL;
    let valid = visit_dictionary(input, |key, val| match key {
      b"u" => {
        if let SfValue::Integer(n) = val
          && (i64::from(MIN_URGENCY)..=i64::from(MAX_URGENCY)).contains(&n)
        {
          urgency = n as u8;
        } else {
          // RFC 8941 §4.2.2: duplicate keys overwrite earlier entries; an
          // invalid/out-of-range final value is ignored per RFC 9218 §4.1.
          urgency = DEFAULT_URGENCY;
        }
      }
      b"i" => {
        if let SfValue::Boolean(b) = val {
          incremental = b;
        } else {
          incremental = DEFAULT_INCREMENTAL;
        }
      }
      _ => {}
    });
    if !valid {
      return Err(PriorityError::MalformedFieldValue);
    }
    Ok(Self {
      urgency,
      incremental,
    })
  }

  /// Parses an RFC 9218 Priority field value leniently, returning
  /// [`Priority::DEFAULT`] on any RFC 8941 syntax error (RFC 9218 §4 / §7).
  #[inline]
  pub fn parse_lenient(input: &[u8]) -> Self {
    Self::parse(input).unwrap_or(Self::DEFAULT)
  }

  /// Returns the exact canonical encoded length (`0..=6` octets), omitting
  /// parameters equal to their RFC 9218 defaults.
  #[inline]
  pub const fn encoded_len(&self) -> usize {
    let has_u = self.urgency != DEFAULT_URGENCY;
    let has_i = self.incremental != DEFAULT_INCREMENTAL;
    match (has_u, has_i) {
      (false, false) => 0,
      (true, false) => 3,
      (false, true) => 1,
      (true, true) => 6,
    }
  }

  /// Formats the priority in canonical minimal RFC 9218 wire form into `out`,
  /// returning the octets written (`0..=6`). Leaves `out` unchanged on error.
  #[inline]
  pub fn format_into(&self, out: &mut [u8]) -> Result<usize, PriorityError> {
    let mut tmp = [0u8; MAX_ENCODED_LEN];
    let len = self.format_to_array(&mut tmp);
    let Some(src) = tmp.get(..len) else {
      return Ok(0);
    };
    let have = out.len();
    let Some((dst, _)) = out.split_at_mut_checked(src.len()) else {
      return Err(PriorityError::Buffer(BufferTooSmallDetail::new(
        src.len(),
        have,
      )));
    };
    dst.copy_from_slice(src);
    Ok(src.len())
  }

  #[inline]
  fn format_to_array(&self, out: &mut [u8; MAX_ENCODED_LEN]) -> usize {
    let has_u = self.urgency != DEFAULT_URGENCY;
    let has_i = self.incremental != DEFAULT_INCREMENTAL;
    let digit = b'0'.wrapping_add(self.urgency);
    match (has_u, has_i) {
      (false, false) => 0,
      (true, false) => {
        *out = [b'u', b'=', digit, 0, 0, 0];
        3
      }
      (false, true) => {
        *out = [b'i', 0, 0, 0, 0, 0];
        1
      }
      (true, true) => {
        *out = [b'u', b'=', digit, b',', b' ', b'i'];
        6
      }
    }
  }
}

impl fmt::Display for Priority {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut buf = [0u8; MAX_ENCODED_LEN];
    let len = self.format_to_array(&mut buf);
    if let Some(slice) = buf.get(..len)
      && let Ok(s) = core::str::from_utf8(slice)
    {
      return f.write_str(s);
    }
    Ok(())
  }
}

impl FromStr for Priority {
  type Err = PriorityError;

  #[inline]
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s.as_bytes())
  }
}

/// Partial RFC 9218 §5 priority override (for server response `Priority`
/// headers or explicit parameter overrides where `i=?0` must be emitted
/// explicitly).
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, Hash)]
pub struct PriorityOverride {
  urgency: Option<u8>,
  incremental: Option<bool>,
}

impl PriorityOverride {
  /// Creates an empty override (changes neither urgency nor incremental).
  #[inline]
  pub const fn new() -> Self {
    Self {
      urgency: None,
      incremental: None,
    }
  }

  /// Sets an urgency override (`0..=7`).
  #[inline]
  pub const fn with_urgency(mut self, urgency: u8) -> Result<Self, PriorityError> {
    if urgency > MAX_URGENCY {
      return Err(PriorityError::InvalidUrgency(urgency));
    }
    self.urgency = Some(urgency);
    Ok(self)
  }

  /// Sets an incremental delivery override (`Some(true)` or `Some(false)`).
  #[must_use]
  #[inline]
  pub const fn with_incremental(mut self, incremental: bool) -> Self {
    self.incremental = Some(incremental);
    self
  }

  /// Returns the urgency override, if set.
  #[inline]
  pub const fn urgency(&self) -> Option<u8> {
    self.urgency
  }

  /// Returns the incremental override, if set.
  #[inline]
  pub const fn incremental(&self) -> Option<bool> {
    self.incremental
  }

  /// Applies this override on top of `base` (RFC 9218 §5).
  #[inline]
  pub const fn apply_to(&self, base: Priority) -> Priority {
    Priority {
      urgency: match self.urgency {
        Some(u) => u,
        None => base.urgency,
      },
      incremental: match self.incremental {
        Some(i) => i,
        None => base.incremental,
      },
    }
  }

  /// Formats the override into `out` (`0..=9` octets), emitting `i=?0`
  /// explicitly when `incremental == Some(false)`.
  #[inline]
  pub fn format_into(&self, out: &mut [u8]) -> Result<usize, PriorityError> {
    let mut tmp = [0u8; MAX_OVERRIDE_ENCODED_LEN];
    let len = self.format_to_array(&mut tmp);
    let Some(src) = tmp.get(..len) else {
      return Ok(0);
    };
    let have = out.len();
    let Some((dst, _)) = out.split_at_mut_checked(src.len()) else {
      return Err(PriorityError::Buffer(BufferTooSmallDetail::new(
        src.len(),
        have,
      )));
    };
    dst.copy_from_slice(src);
    Ok(src.len())
  }

  fn format_to_array(&self, out: &mut [u8; MAX_OVERRIDE_ENCODED_LEN]) -> usize {
    match (self.urgency, self.incremental) {
      (None, None) => 0,
      (Some(u), None) => {
        *out = [b'u', b'=', b'0'.wrapping_add(u), 0, 0, 0, 0, 0, 0];
        3
      }
      (None, Some(true)) => {
        *out = [b'i', 0, 0, 0, 0, 0, 0, 0, 0];
        1
      }
      (None, Some(false)) => {
        *out = [b'i', b'=', b'?', b'0', 0, 0, 0, 0, 0];
        4
      }
      (Some(u), Some(true)) => {
        *out = [b'u', b'=', b'0'.wrapping_add(u), b',', b' ', b'i', 0, 0, 0];
        6
      }
      (Some(u), Some(false)) => {
        *out = [
          b'u',
          b'=',
          b'0'.wrapping_add(u),
          b',',
          b' ',
          b'i',
          b'=',
          b'?',
          b'0',
        ];
        9
      }
    }
  }
}

impl fmt::Display for PriorityOverride {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut buf = [0u8; MAX_OVERRIDE_ENCODED_LEN];
    let len = self.format_to_array(&mut buf);
    if let Some(slice) = buf.get(..len)
      && let Ok(s) = core::str::from_utf8(slice)
    {
      return f.write_str(s);
    }
    Ok(())
  }
}
