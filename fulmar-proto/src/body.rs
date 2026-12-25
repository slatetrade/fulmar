//! The body of a message.

use crate::{Bytes, Fields};
use std::fmt;

/// The body of a request or an answer: nothing, or bytes that are here already.
///
/// Trailers can follow the bytes. `Debug` prints how much there is, and not what.
pub struct Body {
  data: Bytes,
  trailers: Option<Box<Fields>>,
}

/// The body of a request. It is the same type as that of an answer.
pub type RequestBody = Body;

/// The body of an answer. It is the same type as that of a request.
pub type ResponseBody = Body;

/// How much of a body is still to come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyLength {
  /// This many bytes.
  Exact(u64),
  /// Nobody knows before the end.
  Unknown,
}

impl Body {
  /// No body.
  pub const fn empty() -> Self {
    Self {
      data: Bytes::new(),
      trailers: None,
    }
  }

  /// These bytes, and they are not copied. A `String`, a `&'static str` and a `&'static [u8]` become
  /// a body through `From`, and are not copied either.
  pub fn full(data: impl Into<Bytes>) -> Self {
    Self {
      data: data.into(),
      trailers: None,
    }
  }

  /// These bytes, and trailers behind them.
  pub fn full_with_trailers(data: impl Into<Bytes>, trailers: Fields) -> Self {
    Self {
      data: data.into(),
      trailers: Some(Box::new(trailers)),
    }
  }

  /// How many bytes are still to come, without the trailers.
  pub const fn length(&self) -> BodyLength {
    BodyLength::Exact(self.data.len() as u64)
  }

  /// Whether no byte is to come any more. Trailers may be.
  pub const fn is_end(&self) -> bool {
    matches!(self.length(), BodyLength::Exact(0))
  }

  /// The same body once more. The bytes are shared, and not copied.
  pub(crate) fn try_clone(&self) -> Option<Self> {
    Some(Self {
      data: self.data.clone(),
      trailers: self.trailers.clone(),
    })
  }
}

impl Default for Body {
  fn default() -> Self {
    Self::empty()
  }
}

impl From<Bytes> for Body {
  fn from(data: Bytes) -> Self {
    Self::full(data)
  }
}

impl From<Vec<u8>> for Body {
  fn from(data: Vec<u8>) -> Self {
    Self::full(data)
  }
}

impl From<String> for Body {
  fn from(data: String) -> Self {
    Self::from(data.into_bytes())
  }
}

impl From<&'static str> for Body {
  fn from(data: &'static str) -> Self {
    Self::from(data.as_bytes())
  }
}

impl From<&'static [u8]> for Body {
  fn from(data: &'static [u8]) -> Self {
    // Every slice fits into a handle of this size, so nothing is copied.
    Self::full(Bytes::try_from_static(data).unwrap_or_else(|| Bytes::copy_from_slice(data)))
  }
}

#[cfg(feature = "bytes")]
#[cfg_attr(docsrs, doc(cfg(feature = "bytes")))]
impl From<bytes::Bytes> for Body {
  /// Nothing is copied. One block of memory holds on to `data`.
  fn from(data: bytes::Bytes) -> Self {
    if data.is_empty() {
      return Self::empty();
    }
    // As with a slice that is `'static`.
    Self::full(Bytes::try_from_owner(data).unwrap_or_else(|data| Bytes::copy_from_slice(&data)))
  }
}

impl fmt::Debug for Body {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Body")
      .field("length", &self.length())
      .field("trailers", &self.trailers)
      .finish()
  }
}

#[cfg(test)]
mod tests;
