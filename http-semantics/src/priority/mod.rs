//! RFC 9218 Extensible Prioritization Scheme for HTTP over raw bytes.
//!
//! Parses and formats HTTP `Priority` field values (RFC 9218 §4–§5) and
//! `PRIORITY_UPDATE` Priority Field Values (RFC 9218 §7) using the RFC 8941
//! Structured Field Dictionary grammar. Version-independent and shared by both
//! `h2-proto` and `h3-proto`: `no_std`, zero-allocation, and panic-free.
//!
//! # Parameters
//!
//! RFC 9218 §4 defines two dictionary members:
//!
//! - `u` (urgency): an RFC 8941 Integer in `0..=7`, where `0` is highest
//!   priority and `7` is lowest. Defaults to [`DEFAULT_URGENCY`] (`3`).
//! - `i` (incremental): an RFC 8941 Boolean indicating whether partial
//!   responses can be processed incrementally. Defaults to
//!   [`DEFAULT_INCREMENTAL`] (`false`).
//!
//! # Receiver semantics
//!
//! [`Priority::parse`] validates RFC 8941 Structured Field Dictionary syntax
//! strictly and applies RFC 9218 §4 receiver rules to the parsed members:
//!
//! - Unknown dictionary keys and member parameters are parsed and ignored.
//! - Duplicate keys follow RFC 8941 §4.2.2 last-value-wins semantics before
//!   member validation.
//! - A `u` member whose value is not an integer or lies outside `0..=7` is
//!   ignored (reverting urgency to [`DEFAULT_URGENCY`]).
//! - An `i` member whose value is not a boolean is ignored (reverting
//!   incremental to [`DEFAULT_INCREMENTAL`]).
//! - Non-ASCII bytes and malformed RFC 8941 syntax return [`PriorityError`].
//!
//! [`Priority::parse_lenient`] applies RFC 9218 §5 fallback semantics,
//! returning [`Priority::DEFAULT`] when dictionary parsing fails.
//!
//! # Formatting
//!
//! [`Priority::format_into`] and [`core::fmt::Display`] emit the canonical
//! minimal RFC 9218 dictionary serialization: default values are omitted,
//! boolean true is written as bare `i`, and at most [`MAX_ENCODED_LEN`] (`6`)
//! bytes are written.
//!
//! # Panic-freedom
//!
//! Every scan uses bounds-checked slice access and checked/saturating integer
//! arithmetic with zero recursion. `tests/no_panic.rs` holds link-time proofs
//! over [`Priority::parse`] and [`Priority::format_into`].

use core::{fmt, str::FromStr};

use crate::grammar::is_token_byte;

/// Default RFC 9218 §4.1 urgency level (`3`).
pub const DEFAULT_URGENCY: u8 = 3;

/// Highest RFC 9218 §4.1 urgency level (`0`).
pub const MIN_URGENCY: u8 = 0;

/// Lowest RFC 9218 §4.1 urgency level (`7`).
pub const MAX_URGENCY: u8 = 7;

/// Default RFC 9218 §4.2 incremental delivery flag (`false`).
pub const DEFAULT_INCREMENTAL: bool = false;

/// Maximum byte length of a canonical formatted [`Priority`] (`u=0, i`).
pub const MAX_ENCODED_LEN: usize = 6;

/// Maximum byte length of a canonical formatted [`PriorityOverride`]
/// (`u=0, i=?0`).
pub const MAX_OVERRIDE_ENCODED_LEN: usize = 9;

/// Maximum number of digits in an RFC 8941 §3.3.1 integer.
const MAX_SF_INT_DIGITS: usize = 15;

/// Maximum number of integer digits before the decimal point in an RFC 8941
/// §3.3.2 decimal.
const MAX_SF_DEC_INT_DIGITS: usize = 12;

/// Maximum number of fractional digits in an RFC 8941 §3.3.2 decimal.
const MAX_SF_DEC_FRAC_DIGITS: usize = 3;

/// Parsed or constructed RFC 9218 HTTP priority parameters.
///
/// Always satisfies the invariant `urgency <= MAX_URGENCY` (`0..=7`).
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct Priority {
  /// Urgency level in `0..=7` (`0` = highest, `7` = lowest).
  urgency: u8,
  /// Whether the response can be processed incrementally as bytes arrive.
  incremental: bool,
}

impl Priority {
  /// The RFC 9218 default priority (urgency 3, incremental false).
  pub const DEFAULT: Self = Self {
    urgency: DEFAULT_URGENCY,
    incremental: DEFAULT_INCREMENTAL,
  };

  /// Constructs a [`Priority`] from an urgency level (`0..=7`) and an
  /// incremental flag.
  ///
  /// # Errors
  ///
  /// Returns [`PriorityError::InvalidUrgency`] when `urgency > MAX_URGENCY`.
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

  /// Returns the urgency level (`0..=7`, where `0` is highest priority).
  #[inline]
  pub const fn urgency(self) -> u8 {
    self.urgency
  }

  /// Returns whether incremental delivery is requested.
  #[inline]
  pub const fn incremental(self) -> bool {
    self.incremental
  }

  /// Returns `true` when both fields match [`Priority::DEFAULT`].
  #[inline]
  pub const fn is_default(self) -> bool {
    self.urgency == DEFAULT_URGENCY && self.incremental == DEFAULT_INCREMENTAL
  }

  /// Returns a copy with `urgency` replaced.
  ///
  /// # Errors
  ///
  /// Returns [`PriorityError::InvalidUrgency`] when `urgency > MAX_URGENCY`.
  #[inline]
  #[must_use = "returns the updated Priority without mutating self"]
  pub const fn with_urgency(self, urgency: u8) -> Result<Self, PriorityError> {
    if urgency > MAX_URGENCY {
      return Err(PriorityError::InvalidUrgency(urgency));
    }
    Ok(Self {
      urgency,
      incremental: self.incremental,
    })
  }

  /// Returns a copy with `incremental` replaced.
  #[inline]
  #[must_use = "returns the updated Priority without mutating self"]
  pub const fn with_incremental(self, incremental: bool) -> Self {
    Self {
      urgency: self.urgency,
      incremental,
    }
  }

  /// Applies a response-side [`PriorityOverride`] onto `self` (RFC 9218 §8):
  /// explicitly present parameters replace the corresponding field in `self`,
  /// while omitted parameters preserve `self`'s value.
  #[inline]
  #[must_use = "returns the merged Priority without mutating self"]
  pub const fn apply_override(self, override_: PriorityOverride) -> Self {
    override_.apply_to(self)
  }

  /// Exact byte length that [`format_into`](Self::format_into) will write.
  ///
  /// Returns `0` for [`Priority::DEFAULT`], `1` for `(3, true)`, `3` for
  /// `(u, false)` with `u != 3`, and `6` for `(u, true)` with `u != 3`.
  #[inline]
  pub const fn encoded_len(self) -> usize {
    match (self.urgency != DEFAULT_URGENCY, self.incremental) {
      (false, false) => 0,
      (false, true) => 1,
      (true, false) => 3,
      (true, true) => 6,
    }
  }

  /// Writes the canonical RFC 9218 / RFC 8941 dictionary encoding into `out`,
  /// returning the number of bytes written (at most [`MAX_ENCODED_LEN`]).
  ///
  /// Default values are omitted: `(3, false)` writes zero bytes, `(3, true)`
  /// writes `i`, `(u, false)` writes `u=<digit>`, and `(u, true)` writes
  /// `u=<digit>, i`.
  ///
  /// # Errors
  ///
  /// Returns [`PriorityError::BufferTooSmall`] when `out.len() < self.encoded_len()`.
  pub fn format_into(self, out: &mut [u8]) -> Result<usize, PriorityError> {
    let digit = b'0'.wrapping_add(self.urgency);
    let len = self.encoded_len();
    let dst = out.get_mut(..len).ok_or(PriorityError::BufferTooSmall)?;
    match (self.urgency != DEFAULT_URGENCY, self.incremental) {
      (false, false) => {}
      (false, true) => dst.copy_from_slice(b"i"),
      (true, false) => dst.copy_from_slice(&[b'u', b'=', digit]),
      (true, true) => dst.copy_from_slice(&[b'u', b'=', digit, b',', b' ', b'i']),
    }
    Ok(len)
  }

  /// Parses an RFC 9218 Priority Field Value as an RFC 8941 Structured Field
  /// Dictionary.
  ///
  /// RFC 8941 dictionary syntax is enforced strictly; unknown keys, member
  /// parameters, and out-of-range or wrong-typed `u`/`i` values are ignored per
  /// RFC 9218 §4, with duplicate keys resolved last-value-wins per RFC 8941
  /// §4.2.2. An empty or space-only value yields [`Priority::DEFAULT`].
  ///
  /// # Errors
  ///
  /// Returns [`PriorityError::NonAscii`] if `input` contains a byte above
  /// `0x7f`, or [`PriorityError::MalformedDictionary`] if `input` violates RFC
  /// 8941 dictionary syntax.
  pub fn parse(input: &[u8]) -> Result<Self, PriorityError> {
    PriorityOverride::parse(input).map(PriorityOverride::resolve)
  }

  /// Parses an RFC 9218 `Priority` field value leniently, returning
  /// [`Priority::DEFAULT`] if RFC 8941 dictionary parsing fails (RFC 9218 §5).
  #[inline]
  pub fn parse_lenient(input: &[u8]) -> Self {
    Self::parse(input).unwrap_or(Self::DEFAULT)
  }
}

/// Presence-preserving RFC 9218 priority parameters for HTTP responses
/// (RFC 9218 §8).
///
/// Unlike [`Priority`], which resolves omitted parameters to RFC 9218 defaults
/// (for request `Priority` headers and `PRIORITY_UPDATE` frames),
/// `PriorityOverride` distinguishes omitted parameters (`None`, leave the
/// request's value unchanged) from explicitly specified defaults
/// (`Some(DEFAULT_URGENCY)` or `Some(false)`, override the request's value).
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Default)]
pub struct PriorityOverride {
  /// Explicit urgency override (`0..=7`), or `None` when omitted.
  urgency: Option<u8>,
  /// Explicit incremental override, or `None` when omitted.
  incremental: Option<bool>,
}

impl PriorityOverride {
  /// An empty override carrying neither `u` nor `i`.
  pub const EMPTY: Self = Self {
    urgency: None,
    incremental: None,
  };

  /// Constructs a [`PriorityOverride`] from optional `urgency` (`0..=7`) and
  /// `incremental` fields.
  ///
  /// # Errors
  ///
  /// Returns [`PriorityError::InvalidUrgency`] when `urgency` is `Some(u)` with
  /// `u > MAX_URGENCY`.
  #[inline]
  pub const fn new(urgency: Option<u8>, incremental: Option<bool>) -> Result<Self, PriorityError> {
    if let Some(u) = urgency
      && u > MAX_URGENCY
    {
      return Err(PriorityError::InvalidUrgency(u));
    }
    Ok(Self {
      urgency,
      incremental,
    })
  }

  /// Returns the explicitly specified urgency (`0..=7`), or `None` if omitted.
  #[inline]
  pub const fn urgency(self) -> Option<u8> {
    self.urgency
  }

  /// Returns the explicitly specified incremental flag, or `None` if omitted.
  #[inline]
  pub const fn incremental(self) -> Option<bool> {
    self.incremental
  }

  /// Returns `true` when neither `u` nor `i` was specified.
  #[inline]
  pub const fn is_empty(self) -> bool {
    self.urgency.is_none() && self.incremental.is_none()
  }

  /// Returns a copy with `urgency` replaced.
  ///
  /// # Errors
  ///
  /// Returns [`PriorityError::InvalidUrgency`] when `urgency` is `Some(u)` with
  /// `u > MAX_URGENCY`.
  #[inline]
  #[must_use = "returns the updated PriorityOverride without mutating self"]
  pub const fn with_urgency(self, urgency: Option<u8>) -> Result<Self, PriorityError> {
    if let Some(u) = urgency
      && u > MAX_URGENCY
    {
      return Err(PriorityError::InvalidUrgency(u));
    }
    Ok(Self {
      urgency,
      incremental: self.incremental,
    })
  }

  /// Returns a copy with `incremental` replaced.
  #[inline]
  #[must_use = "returns the updated PriorityOverride without mutating self"]
  pub const fn with_incremental(self, incremental: Option<bool>) -> Self {
    Self {
      urgency: self.urgency,
      incremental,
    }
  }

  /// Resolves omitted parameters to RFC 9218 defaults ([`DEFAULT_URGENCY`] and
  /// [`DEFAULT_INCREMENTAL`]).
  #[inline]
  pub const fn resolve(self) -> Priority {
    Priority {
      urgency: match self.urgency {
        Some(u) => u,
        None => DEFAULT_URGENCY,
      },
      incremental: match self.incremental {
        Some(i) => i,
        None => DEFAULT_INCREMENTAL,
      },
    }
  }

  /// Merges this response-side override onto a request's [`Priority`] per
  /// RFC 9218 §8: explicitly specified members override `base`, while omitted
  /// members keep `base`'s values.
  #[inline]
  pub const fn apply_to(self, base: Priority) -> Priority {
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

  /// Exact byte length that [`format_into`](Self::format_into) will write
  /// (at most [`MAX_OVERRIDE_ENCODED_LEN`]).
  #[inline]
  pub const fn encoded_len(self) -> usize {
    match (self.urgency, self.incremental) {
      (None, None) => 0,
      (None, Some(true)) => 1,
      (None, Some(false)) => 4,
      (Some(_), None) => 3,
      (Some(_), Some(true)) => 6,
      (Some(_), Some(false)) => 9,
    }
  }

  /// Writes the presence-preserving canonical RFC 8941 dictionary encoding into
  /// `out`, returning the number of bytes written (at most
  /// [`MAX_OVERRIDE_ENCODED_LEN`]).
  ///
  /// Explicit defaults are preserved (`u=3`, `i=?0`), while omitted members are
  /// not emitted.
  ///
  /// # Errors
  ///
  /// Returns [`PriorityError::BufferTooSmall`] when `out.len() < self.encoded_len()`.
  pub fn format_into(self, out: &mut [u8]) -> Result<usize, PriorityError> {
    let len = self.encoded_len();
    let dst = out.get_mut(..len).ok_or(PriorityError::BufferTooSmall)?;
    match (self.urgency, self.incremental) {
      (None, None) => {}
      (None, Some(true)) => dst.copy_from_slice(b"i"),
      (None, Some(false)) => dst.copy_from_slice(b"i=?0"),
      (Some(u), None) => dst.copy_from_slice(&[b'u', b'=', b'0'.wrapping_add(u)]),
      (Some(u), Some(true)) => {
        dst.copy_from_slice(&[b'u', b'=', b'0'.wrapping_add(u), b',', b' ', b'i'])
      }
      (Some(u), Some(false)) => dst.copy_from_slice(&[
        b'u',
        b'=',
        b'0'.wrapping_add(u),
        b',',
        b' ',
        b'i',
        b'=',
        b'?',
        b'0',
      ]),
    }
    Ok(len)
  }

  /// Parses an RFC 9218 `Priority` field value as an RFC 8941 Structured Field
  /// Dictionary while preserving member presence for response merging
  /// (RFC 9218 §8).
  ///
  /// # Errors
  ///
  /// Returns [`PriorityError::NonAscii`] if `input` contains a byte above
  /// `0x7f`, or [`PriorityError::MalformedDictionary`] if `input` violates RFC
  /// 8941 dictionary syntax.
  pub fn parse(input: &[u8]) -> Result<Self, PriorityError> {
    if !input.is_ascii() {
      return Err(PriorityError::NonAscii);
    }
    let mut parser = Parser::new(input);
    parser.parse_dictionary()
  }

  /// Parses an RFC 9218 response `Priority` field value leniently, returning
  /// [`PriorityOverride::EMPTY`] if RFC 8941 dictionary parsing fails
  /// (RFC 9218 §5 / §8).
  #[inline]
  pub fn parse_lenient(input: &[u8]) -> Self {
    Self::parse(input).unwrap_or(Self::EMPTY)
  }
}

impl fmt::Display for PriorityOverride {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut buf = [0u8; MAX_OVERRIDE_ENCODED_LEN];
    let len = self.format_into(&mut buf).map_err(|_| fmt::Error)?;
    let bytes = buf.get(..len).ok_or(fmt::Error)?;
    let text = core::str::from_utf8(bytes).map_err(|_| fmt::Error)?;
    f.write_str(text)
  }
}

impl FromStr for PriorityOverride {
  type Err = PriorityError;

  #[inline]
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s.as_bytes())
  }
}

impl Default for Priority {
  #[inline]
  fn default() -> Self {
    Self::DEFAULT
  }
}

impl fmt::Display for Priority {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut buf = [0u8; MAX_ENCODED_LEN];
    let len = self.format_into(&mut buf).map_err(|_| fmt::Error)?;
    let bytes = buf.get(..len).ok_or(fmt::Error)?;
    let text = core::str::from_utf8(bytes).map_err(|_| fmt::Error)?;
    f.write_str(text)
  }
}

impl FromStr for Priority {
  type Err = PriorityError;

  #[inline]
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s.as_bytes())
  }
}

/// Errors returned while constructing, parsing, or formatting a [`Priority`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum PriorityError {
  /// The requested urgency is outside the RFC 9218 range `0..=7`.
  #[error("priority urgency {0} is outside 0..=7")]
  InvalidUrgency(u8),
  /// The input contains a byte outside the 7-bit ASCII range (RFC 8941 §4.2).
  #[error("priority field value contains non-ASCII byte")]
  NonAscii,
  /// The input is not a valid RFC 8941 Structured Field Dictionary.
  #[error("malformed RFC 8941 structured field dictionary")]
  MalformedDictionary,
  /// The destination buffer is shorter than [`Priority::encoded_len`].
  #[error("output buffer too small for formatted priority")]
  BufferTooSmall,
}

/// Parsed RFC 8941 bare item projection needed by RFC 9218 parameter extraction.
#[derive(Clone, Copy)]
enum BareItem {
  /// An RFC 8941 Integer value.
  Int(i64),
  /// An RFC 8941 Boolean value.
  Bool(bool),
  /// Any other valid RFC 8941 bare item (Decimal, String, Token, Byte Sequence).
  Other,
}

/// Cursor for iterative, zero-allocation RFC 8941 Structured Field Dictionary
/// parsing.
struct Parser<'a> {
  /// Input ASCII bytes.
  bytes: &'a [u8],
  /// Current read offset into `bytes`.
  pos: usize,
}

impl<'a> Parser<'a> {
  /// Creates a parser at the start of `bytes`.
  #[inline]
  const fn new(bytes: &'a [u8]) -> Self {
    Self { bytes, pos: 0 }
  }

  /// Peeks the current byte without advancing.
  #[inline]
  fn peek(&self) -> Option<u8> {
    self.bytes.get(self.pos).copied()
  }

  /// Reads the current byte and advances by one.
  #[inline]
  fn bump(&mut self) -> Option<u8> {
    let byte = self.bytes.get(self.pos).copied()?;
    self.pos = self.pos.saturating_add(1);
    Some(byte)
  }

  /// Discards zero or more ASCII SP (`0x20`) bytes.
  fn skip_sp(&mut self) {
    while self.peek() == Some(b' ') {
      self.pos = self.pos.saturating_add(1);
    }
  }

  /// Discards zero or more HTTP OWS (`SP` or `HTAB`) bytes.
  fn skip_ows(&mut self) {
    while matches!(self.peek(), Some(b' ' | b'\t')) {
      self.pos = self.pos.saturating_add(1);
    }
  }

  /// Parses an RFC 8941 §4.2 dictionary and extracts RFC 9218 `u` and `i` while
  /// preserving presence.
  fn parse_dictionary(&mut self) -> Result<PriorityOverride, PriorityError> {
    // RFC 8941 §4.2 step 2: discard leading SP.
    self.skip_sp();
    if self.peek().is_none() {
      return Ok(PriorityOverride::EMPTY);
    }

    let mut urgency: Option<u8> = None;
    let mut incremental: Option<bool> = None;

    loop {
      let key = self.parse_key()?;
      let value = if self.peek() == Some(b'=') {
        self.pos = self.pos.saturating_add(1);
        if self.peek() == Some(b'(') {
          self.parse_inner_list()?;
          BareItem::Other
        } else {
          let item = self.parse_bare_item()?;
          self.parse_parameters()?;
          item
        }
      } else {
        // RFC 8941 §4.2.2 step 3: omitted `=value` means boolean true.
        self.parse_parameters()?;
        BareItem::Bool(true)
      };

      // RFC 8941 §4.2.2 step 4: duplicate keys overwrite the previous value.
      // RFC 9218 §4: out-of-range or wrong-typed values are ignored.
      if key == b"u" {
        urgency = match value {
          BareItem::Int(v) if (i64::from(MIN_URGENCY)..=i64::from(MAX_URGENCY)).contains(&v) => {
            u8::try_from(v).ok()
          }
          _ => None,
        };
      } else if key == b"i" {
        incremental = match value {
          BareItem::Bool(flag) => Some(flag),
          _ => None,
        };
      }

      self.skip_ows();
      match self.peek() {
        None => break,
        Some(b',') => {
          self.pos = self.pos.saturating_add(1);
          self.skip_ows();
          // RFC 8941 §4.2.2 step 7: trailing comma is a parse error.
          if self.peek().is_none() {
            return Err(PriorityError::MalformedDictionary);
          }
        }
        Some(_) => return Err(PriorityError::MalformedDictionary),
      }
    }

    Ok(PriorityOverride {
      urgency,
      incremental,
    })
  }

  /// Parses an RFC 8941 §4.2.3.3 key: `(lcalpha / '*') *(lcalpha / DIGIT / '_' / '-' / '.' / '*')`.
  fn parse_key(&mut self) -> Result<&'a [u8], PriorityError> {
    let start = self.pos;
    let first = self.bump().ok_or(PriorityError::MalformedDictionary)?;
    if !matches!(first, b'a'..=b'z' | b'*') {
      return Err(PriorityError::MalformedDictionary);
    }
    while let Some(b) = self.peek() {
      if matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*') {
        self.pos = self.pos.saturating_add(1);
      } else {
        break;
      }
    }
    self
      .bytes
      .get(start..self.pos)
      .ok_or(PriorityError::MalformedDictionary)
  }

  /// Parses an RFC 8941 §4.2.3.1 bare item.
  fn parse_bare_item(&mut self) -> Result<BareItem, PriorityError> {
    match self.peek() {
      Some(b'-' | b'0'..=b'9') => self.parse_number(),
      Some(b'"') => {
        self.parse_string()?;
        Ok(BareItem::Other)
      }
      Some(b'a'..=b'z' | b'A'..=b'Z' | b'*') => {
        self.parse_token()?;
        Ok(BareItem::Other)
      }
      Some(b':') => {
        self.parse_byte_sequence()?;
        Ok(BareItem::Other)
      }
      Some(b'?') => self.parse_boolean().map(BareItem::Bool),
      _ => Err(PriorityError::MalformedDictionary),
    }
  }

  /// Parses an RFC 8941 §4.2.4 integer or decimal.
  fn parse_number(&mut self) -> Result<BareItem, PriorityError> {
    let negative = if self.peek() == Some(b'-') {
      self.pos = self.pos.saturating_add(1);
      true
    } else {
      false
    };

    let mut int_digits: usize = 0;
    let mut magnitude: i64 = 0;
    while let Some(b) = self.peek() {
      if !b.is_ascii_digit() {
        break;
      }
      self.pos = self.pos.saturating_add(1);
      int_digits = int_digits.saturating_add(1);
      if int_digits > MAX_SF_INT_DIGITS {
        return Err(PriorityError::MalformedDictionary);
      }
      let digit = i64::from(b.wrapping_sub(b'0'));
      magnitude = magnitude
        .checked_mul(10)
        .and_then(|v| v.checked_add(digit))
        .ok_or(PriorityError::MalformedDictionary)?;
    }

    if int_digits == 0 {
      return Err(PriorityError::MalformedDictionary);
    }

    if self.peek() == Some(b'.') {
      // RFC 8941 §4.2.4: decimal has at most 12 integer digits and 1..=3
      // fractional digits.
      if int_digits > MAX_SF_DEC_INT_DIGITS {
        return Err(PriorityError::MalformedDictionary);
      }
      self.pos = self.pos.saturating_add(1);
      let mut frac_digits: usize = 0;
      while let Some(b) = self.peek() {
        if !b.is_ascii_digit() {
          break;
        }
        self.pos = self.pos.saturating_add(1);
        frac_digits = frac_digits.saturating_add(1);
        if frac_digits > MAX_SF_DEC_FRAC_DIGITS {
          return Err(PriorityError::MalformedDictionary);
        }
      }
      if frac_digits == 0 {
        return Err(PriorityError::MalformedDictionary);
      }
      return Ok(BareItem::Other);
    }

    let value = if negative {
      magnitude
        .checked_neg()
        .ok_or(PriorityError::MalformedDictionary)?
    } else {
      magnitude
    };
    Ok(BareItem::Int(value))
  }

  /// Parses an RFC 8941 §4.2.5 string (`DQUOTE *(unescaped / escaped) DQUOTE`).
  fn parse_string(&mut self) -> Result<(), PriorityError> {
    if self.bump() != Some(b'"') {
      return Err(PriorityError::MalformedDictionary);
    }
    loop {
      let b = self.bump().ok_or(PriorityError::MalformedDictionary)?;
      if b == b'\\' {
        let escaped = self.bump().ok_or(PriorityError::MalformedDictionary)?;
        if escaped != b'"' && escaped != b'\\' {
          return Err(PriorityError::MalformedDictionary);
        }
      } else if b == b'"' {
        return Ok(());
      } else if !(0x20..=0x7e).contains(&b) {
        return Err(PriorityError::MalformedDictionary);
      }
    }
  }

  /// Parses an RFC 8941 §4.2.6 token.
  fn parse_token(&mut self) -> Result<(), PriorityError> {
    let first = self.bump().ok_or(PriorityError::MalformedDictionary)?;
    if !first.is_ascii_alphabetic() && first != b'*' {
      return Err(PriorityError::MalformedDictionary);
    }
    while let Some(b) = self.peek() {
      if is_token_byte(b) || b == b':' || b == b'/' {
        self.pos = self.pos.saturating_add(1);
      } else {
        break;
      }
    }
    Ok(())
  }

  /// Parses an RFC 8941 §4.2.7 byte sequence (`:base64:`).
  fn parse_byte_sequence(&mut self) -> Result<(), PriorityError> {
    if self.bump() != Some(b':') {
      return Err(PriorityError::MalformedDictionary);
    }
    let mut data_len: usize = 0;
    let mut pad_len: usize = 0;
    loop {
      let b = self.bump().ok_or(PriorityError::MalformedDictionary)?;
      if b == b':' {
        break;
      }
      if b == b'=' {
        pad_len = pad_len.saturating_add(1);
        if pad_len > 2 {
          return Err(PriorityError::MalformedDictionary);
        }
      } else if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' {
        if pad_len > 0 {
          return Err(PriorityError::MalformedDictionary);
        }
        data_len = data_len.saturating_add(1);
      } else {
        return Err(PriorityError::MalformedDictionary);
      }
    }
    // A base64 payload cannot have 1 data character mod 4, and padded input
    // must be a multiple of 4 characters.
    if (data_len & 3) == 1 {
      return Err(PriorityError::MalformedDictionary);
    }
    if pad_len > 0 && (data_len.saturating_add(pad_len) & 3) != 0 {
      return Err(PriorityError::MalformedDictionary);
    }
    Ok(())
  }

  /// Parses an RFC 8941 §4.2.8 boolean (`?0` or `?1`).
  fn parse_boolean(&mut self) -> Result<bool, PriorityError> {
    if self.bump() != Some(b'?') {
      return Err(PriorityError::MalformedDictionary);
    }
    match self.bump() {
      Some(b'0') => Ok(false),
      Some(b'1') => Ok(true),
      _ => Err(PriorityError::MalformedDictionary),
    }
  }

  /// Parses RFC 8941 §4.2.3.2 parameters (`*( ';' *SP key [ '=' bare-item ] )`).
  fn parse_parameters(&mut self) -> Result<(), PriorityError> {
    while self.peek() == Some(b';') {
      self.pos = self.pos.saturating_add(1);
      self.skip_sp();
      let _ = self.parse_key()?;
      if self.peek() == Some(b'=') {
        self.pos = self.pos.saturating_add(1);
        let _ = self.parse_bare_item()?;
      }
    }
    Ok(())
  }

  /// Parses an RFC 8941 §4.2.1.2 inner list plus its trailing parameters.
  fn parse_inner_list(&mut self) -> Result<(), PriorityError> {
    if self.bump() != Some(b'(') {
      return Err(PriorityError::MalformedDictionary);
    }
    loop {
      self.skip_sp();
      if self.peek() == Some(b')') {
        self.pos = self.pos.saturating_add(1);
        break;
      }
      let _ = self.parse_bare_item()?;
      self.parse_parameters()?;
      match self.peek() {
        Some(b')') => {
          self.pos = self.pos.saturating_add(1);
          break;
        }
        Some(b' ') => {}
        _ => return Err(PriorityError::MalformedDictionary),
      }
    }
    self.parse_parameters()
  }
}

#[cfg(test)]
mod tests;
