use core::fmt;
use std::vec::Vec;

use serde::{Deserialize, Serialize};

/// The payload codec seam.
///
/// A codec encodes outbound parameter leaves (`params`) and decodes inbound
/// payloads (`result`, `params`, `error.data`); it never sees a JSON-RPC
/// envelope. On decode, each codec bounds its own recursion depth
/// ([`SerdeJson`] uses `serde_json`'s default recursion limit of 128); outbound
/// encoding imposes no nesting bound beyond the caller-built value.
pub trait JsonCodec {
  /// Appends the JSON encoding of `value` to `out`. Used only for `params`.
  ///
  /// On `Err`, the bytes appended to `out` are unspecified for third-party
  /// codecs, and [`SerdeJson`] appends none.
  fn encode<T: Serialize + ?Sized>(value: &T, out: &mut Vec<u8>) -> Result<(), CodecError>;

  /// Decodes a `T` from `json`, one complete JSON value this crate captured.
  fn decode<'a, T: Deserialize<'a>>(json: &'a str) -> Result<T, DecodeError>;
}

/// The default payload codec backed by `serde_json`.
///
/// Uses `serde_json::to_writer` on `std`, `serde_json::to_vec` plus
/// `Vec::extend_from_slice` on `alloc`, and `serde_json::from_str` for decoding
/// (with `serde_json`'s recursion limit of 128).
#[derive(Clone, Copy, Debug, Default)]
pub struct SerdeJson;

impl JsonCodec for SerdeJson {
  fn encode<T: Serialize + ?Sized>(value: &T, out: &mut Vec<u8>) -> Result<(), CodecError> {
    #[cfg(feature = "std")]
    {
      let start = out.len();
      if let Err(err) = serde_json::to_writer(&mut *out, value) {
        out.truncate(start);
        return Err(CodecError::from_serde_json(&err));
      }
      Ok(())
    }
    #[cfg(not(feature = "std"))]
    {
      let encoded = serde_json::to_vec(value).map_err(|err| CodecError::from_serde_json(&err))?;
      out.extend_from_slice(&encoded);
      Ok(())
    }
  }

  fn decode<'a, T: Deserialize<'a>>(json: &'a str) -> Result<T, DecodeError> {
    serde_json::from_str(json).map_err(|err| DecodeError::from_serde_json(&err))
  }
}

/// The kind of failure reported by a [`JsonCodec`] in [`DecodeError`] or
/// [`CodecError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Category {
  /// Input is not syntactically valid JSON, or a codec limit such as recursion
  /// depth was exceeded.
  Syntax,
  /// Data is semantically invalid for the target Rust type.
  Data,
  /// Unexpected end of JSON input.
  Eof,
}

impl Category {
  fn from_serde_json(cat: serde_json::error::Category) -> Self {
    match cat {
      serde_json::error::Category::Syntax => Self::Syntax,
      serde_json::error::Category::Data | serde_json::error::Category::Io => Self::Data,
      serde_json::error::Category::Eof => Self::Eof,
    }
  }
}

impl fmt::Display for Category {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Syntax => "syntax",
      Self::Data => "data",
      Self::Eof => "end of input",
    })
  }
}

/// An error returned by [`JsonCodec::decode`] without retaining peer bytes or
/// underlying error messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a {category} error at line {line}, column {column}")]
pub struct DecodeError {
  category: Category,
  line: usize,
  column: usize,
}

impl DecodeError {
  /// Constructs a decode error from its category and 1-based position.
  #[must_use]
  #[inline]
  pub const fn new(category: Category, line: usize, column: usize) -> Self {
    Self {
      category,
      line,
      column,
    }
  }

  fn from_serde_json(err: &serde_json::Error) -> Self {
    Self::new(
      Category::from_serde_json(err.classify()),
      err.line(),
      err.column(),
    )
  }

  /// The failure category.
  #[must_use]
  #[inline]
  pub const fn category(&self) -> Category {
    self.category
  }

  /// The 1-based line number reported by the codec.
  #[must_use]
  #[inline]
  pub const fn line(&self) -> usize {
    self.line
  }

  /// The 1-based column number reported by the codec.
  #[must_use]
  #[inline]
  pub const fn column(&self) -> usize {
    self.column
  }
}

/// An error returned by [`JsonCodec::encode`] without retaining peer bytes or
/// underlying error messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a {category} error at line {line}, column {column}")]
pub struct CodecError {
  category: Category,
  line: usize,
  column: usize,
}

impl CodecError {
  /// Constructs a codec encode error from its category and 1-based position.
  #[must_use]
  #[inline]
  pub const fn new(category: Category, line: usize, column: usize) -> Self {
    Self {
      category,
      line,
      column,
    }
  }

  fn from_serde_json(err: &serde_json::Error) -> Self {
    Self::new(
      Category::from_serde_json(err.classify()),
      err.line(),
      err.column(),
    )
  }

  /// The failure category.
  #[must_use]
  #[inline]
  pub const fn category(&self) -> Category {
    self.category
  }

  /// The 1-based line number reported by the codec.
  #[must_use]
  #[inline]
  pub const fn line(&self) -> usize {
    self.line
  }

  /// The 1-based column number reported by the codec.
  #[must_use]
  #[inline]
  pub const fn column(&self) -> usize {
    self.column
  }
}

/// An error returned when encoding an outbound JSON-RPC request or
/// notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EncodeError {
  /// `params` did not encode to a JSON array, object, or `null`.
  #[error("params did not serialize to a JSON array, object, or null")]
  ParamsNotStructured,
  /// The payload codec failed while serializing `params`.
  #[error("payload codec failed: {0}")]
  Codec(#[from] CodecError),
}

#[cfg(test)]
mod tests;
