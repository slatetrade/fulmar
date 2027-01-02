//! Blocking request and response body types (`SendBody` and `BodyReader`).

use fulmar_proto::{Body, BodyLength, Bytes, Error, ErrorKind, Fields, Limit, RetryClass};
use std::{fmt, io, mem};

/// Initial chunk size when collecting a response body of unknown length.
const FIRST_STEP: usize = 8 * 1024;

/// Initial zero-filled prefix when collecting a response body of known length.
const FIRST_OF_KNOWN: usize = 64 * 1024;

/// Maximum room reserved upfront from an announced length before body bytes arrive.
const MAX_INITIAL_ROOM: usize = 256 * 1024;

/// Internal trait implemented by an HTTP/1.1 connection box (and any streaming decoder over it)
/// behind [`BodyReader`].
pub trait BodyStream: Send + 'static {
  /// Reads the next response body bytes into `into`, returning `Ok(0)` at end-of-stream.
  fn read_bytes(&mut self, into: &mut [u8]) -> Result<usize, Error>;

  /// Remaining declared body length, or [`BodyLength::Unknown`].
  fn length(&self) -> BodyLength;

  /// Trailing headers received after the end of a chunked body, taken once.
  fn trailers(&mut self) -> Option<Fields>;

  /// Called once when the response body has been read completely to its end.
  fn complete(self: Box<Self>);

  /// Called once when the response body failed or was dropped before reaching its end.
  fn abandon(self: Box<Self>);
}

/// Request body for the blocking HTTP/1.1 client.
///
/// [`Known`](Self::Known) accepts what [`Body::empty`], [`Body::full`], and
/// [`Body::full_with_trailers`] build. A channel or async stream source inside `Known` is refused
/// with [`ErrorKind::InvalidMessage`], because no async runtime polls it here.
///
/// [`Reader`](Self::Reader) streams a synchronous [`std::io::Read`] in 16 KiB pieces. No timeout
/// covers how long `Read::read` itself blocks on the reader.
pub enum SendBody {
  /// In-memory body (empty, full bytes, or full bytes with trailers).
  Known(Body),
  /// Synchronous reader streamed during the exchange with the declared [`BodyLength`].
  ///
  /// With [`BodyLength::Exact`], the reader is asked for at most the remaining bytes and is not
  /// read again once that many have been taken.
  Reader(Box<dyn io::Read + Send>, BodyLength),
}

impl Default for SendBody {
  fn default() -> Self {
    Self::Known(Body::empty())
  }
}

impl From<Body> for SendBody {
  fn from(body: Body) -> Self {
    Self::Known(body)
  }
}

impl From<Bytes> for SendBody {
  fn from(data: Bytes) -> Self {
    Self::Known(Body::from(data))
  }
}

impl From<Vec<u8>> for SendBody {
  fn from(data: Vec<u8>) -> Self {
    Self::Known(Body::from(data))
  }
}

impl From<String> for SendBody {
  fn from(data: String) -> Self {
    Self::Known(Body::from(data))
  }
}

impl From<&'static str> for SendBody {
  fn from(data: &'static str) -> Self {
    Self::Known(Body::from(data))
  }
}

impl From<&'static [u8]> for SendBody {
  fn from(data: &'static [u8]) -> Self {
    Self::Known(Body::from(data))
  }
}

impl fmt::Debug for SendBody {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Known(body) => f.debug_tuple("Known").field(body).finish(),
      Self::Reader(_, length) => f
        .debug_struct("Reader")
        .field("length", length)
        .finish_non_exhaustive(),
    }
  }
}

/// State of a [`BodyReader`].
enum State {
  Live(Box<dyn BodyStream>),
  End(Option<Box<Fields>>),
  Failed(Error),
}

/// Blocking response body owning its underlying HTTP/1.1 connection.
///
/// Implements [`std::io::Read`], [`Send`], and `'static`. Dropping it before the end drains up to
/// the configured limit of bytes already buffered in the socket and parks the connection if the
/// response finished; otherwise it closes the connection.
///
/// # Error handling
///
/// [`std::io::Read::read`] wraps protocol, timeout, and transport errors in [`std::io::Error`]
/// whose inner error is our [`Error`]. Reach it through [`std::io::Error::get_ref`] or
/// `std::io::Error::into_inner`:
///
/// ```no_run
/// use std::io::Read;
/// use fulmar_h1::Error;
/// use fulmar_h1::blocking::BodyReader;
///
/// fn read_one(body: &mut BodyReader, buf: &mut [u8]) {
///   if let Err(io_err) = body.read(buf) {
///     if let Some(err) = io_err.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
///       let _ = (err.kind(), err.retry_class());
///     }
///   }
/// }
/// ```
///
/// [`collect`](Self::collect) returns `Result<Vec<u8>, Error>` directly without wrapping.
pub struct BodyReader {
  state: State,
}

impl BodyReader {
  /// Creates an already-completed empty body reader (used for bodiless responses whose connection
  /// was already parked or closed).
  pub(crate) const fn empty() -> Self {
    Self {
      state: State::End(None),
    }
  }

  /// Wraps a type-erased `BodyStream`.
  #[doc(hidden)]
  pub fn __from_source(source: Box<dyn BodyStream>) -> Self {
    Self {
      state: State::Live(source),
    }
  }

  /// Reads bytes directly into `into`, returning our [`Error`] without wrapping in `io::Error`.
  #[doc(hidden)]
  pub fn __read_error(&mut self, into: &mut [u8]) -> Result<usize, Error> {
    self.read_inner(into)
  }

  /// How many bytes are still to come, without trailers.
  pub fn length(&self) -> BodyLength {
    match &self.state {
      State::Live(source) => source.length(),
      State::End(_) => BodyLength::Exact(0),
      State::Failed(_) => BodyLength::Unknown,
    }
  }

  /// Trailing headers received behind the end of the body, taken once.
  ///
  /// Returns `None` before the end of the body or when the response carried no trailers.
  pub fn trailers(&mut self) -> Option<Fields> {
    let State::End(trailers) = &mut self.state else {
      return None;
    };
    trailers.take().map(|boxed| *boxed)
  }

  /// Reads the entire remaining body into one [`Vec`], failing with [`ErrorKind::Refused`]
  /// and [`Limit::Collect`] if more than `limit` bytes arrive (or are declared in advance).
  /// Trailers are discarded.
  ///
  /// Unlike [`std::io::Read::read`], returns [`Error`] directly.
  pub fn collect(mut self, limit: usize) -> Result<Vec<u8>, Error> {
    let known = match self.length() {
      BodyLength::Exact(length) => match usize::try_from(length) {
        Ok(length) if length <= limit => Some(length),
        _ => return Err(too_much()),
      },
      BodyLength::Unknown => None,
    };
    if matches!(self.state, State::End(_)) {
      return Ok(Vec::new());
    }

    let mut all = Vec::new();
    make_room(&mut all, known.map_or(0, |k| k.min(MAX_INITIAL_ROOM)))?;
    let first = known.map_or(FIRST_STEP, |_| FIRST_OF_KNOWN);
    let mut filled = 0usize;

    loop {
      if filled == all.len() {
        let most = known.filter(|&k| k >= filled).unwrap_or(limit);
        if filled == most {
          let mut one = [0u8; 1];
          if self.read_inner(&mut one)? == 0 {
            return Ok(all);
          }
          if filled == limit {
            return Err(too_much());
          }
          make_room(&mut all, 1)?;
          all.extend_from_slice(&one);
          filled = all.len();
          continue;
        }
        let next = filled.saturating_mul(2).max(first).min(most);
        if next > all.capacity() {
          let target = match known.filter(|&k| k > filled) {
            Some(k) => k.min(filled.saturating_mul(4)).max(next),
            None => next,
          };
          make_room(&mut all, target.saturating_sub(filled))?;
        }
        all.resize(next, 0);
      }
      let read = self.read_inner(all.get_mut(filled..).unwrap_or_default())?;
      if read == 0 {
        all.truncate(filled);
        return Ok(all);
      }
      filled = filled.saturating_add(read);
    }
  }

  fn read_inner(&mut self, into: &mut [u8]) -> Result<usize, Error> {
    if into.is_empty() {
      return Ok(0);
    }
    match &mut self.state {
      State::End(_) => Ok(0),
      State::Failed(err) => Err(err.clone()),
      State::Live(source) => match source.read_bytes(into) {
        Ok(0) => {
          let trailers = source.trailers();
          let prev = mem::replace(&mut self.state, State::End(trailers.map(Box::new)));
          if let State::Live(done) = prev {
            done.complete();
          }
          Ok(0)
        }
        Ok(n) => Ok(n.min(into.len())),
        Err(err) => {
          let prev = mem::replace(&mut self.state, State::Failed(err.clone()));
          if let State::Live(broken) = prev {
            broken.abandon();
          }
          Err(err)
        }
      },
    }
  }
}

impl io::Read for BodyReader {
  fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
    self.read_inner(buf).map_err(error_to_io)
  }
}

impl Drop for BodyReader {
  fn drop(&mut self) {
    if let State::Live(source) = mem::replace(&mut self.state, State::End(None)) {
      source.abandon();
    }
  }
}

impl fmt::Debug for BodyReader {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut out = f.debug_struct("BodyReader");
    out.field("length", &self.length());
    match &self.state {
      State::Live(_) => {}
      State::End(trailers) => {
        out.field("trailers", trailers);
      }
      State::Failed(err) => {
        out.field("error", err);
      }
    }
    out.finish()
  }
}

fn make_room(all: &mut Vec<u8>, more: usize) -> Result<(), Error> {
  all.try_reserve_exact(more).map_err(|_| too_much())
}

fn too_much() -> Error {
  Error::new(ErrorKind::Refused(Limit::Collect), RetryClass::Unknown)
}

/// Wraps our [`Error`] inside [`io::Error`] while preserving a descriptive [`io::ErrorKind`].
fn error_to_io(err: Error) -> io::Error {
  let kind = match err.kind() {
    ErrorKind::Timeout(_) => io::ErrorKind::TimedOut,
    ErrorKind::Closed | ErrorKind::Reset => io::ErrorKind::UnexpectedEof,
    _ => std::error::Error::source(&err)
      .and_then(|src| src.downcast_ref::<io::Error>())
      .map_or(io::ErrorKind::Other, io::Error::kind),
  };
  io::Error::new(kind, err)
}
