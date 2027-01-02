//! The body of a message.

mod channel;
mod source;

pub use channel::{BodyReceiver, BodySender};
pub use source::{BodyParts, BodySource, DirectRead};

use crate::{Bytes, Error, ErrorKind, Fields, Limit, RetryClass};
use source::Source;
use std::{
  fmt,
  future::poll_fn,
  mem,
  task::{Context, Poll, ready},
};

/// The body of a request or an answer: nothing, bytes that are here already, or a stream of them.
///
/// It is read chunk by chunk with [`data`](Self::data), into the caller's memory with
/// [`read`](Self::read), or as a whole with [`collect`](Self::collect). The first two can be mixed:
/// each byte comes once, and in order. Trailers can follow the bytes.
///
/// Nothing is read before somebody asks for it. So a reader that is slow, or that stops, holds the
/// sender back. A body that is dropped before its end lets its source know, which gives up on what
/// is left.
///
/// **An error stays.** Every later call gives it again, and none says that the body has ended.
///
/// `Debug` prints how much is still to come, and not what.
pub struct Body {
  /// Bytes that come before those of `rest`: a known body, or what `read` has left of a chunk.
  data: Bytes,
  rest: Rest,
}

/// Where the bytes behind those come from.
enum Rest {
  /// There are none. The trailers stay until somebody takes them.
  End(Option<Box<Fields>>),
  Channel(BodyReceiver),
  Source(Source),
  Failed(Error),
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

/// How many empty chunks in a row one poll skips, before it lets other tasks run.
const EMPTY_CHUNKS: usize = 32;

/// How many bytes `collect` reads at most in its first step, if nobody knows how many come. Each step
/// after that is twice as large.
const FIRST_STEP: usize = 8 * 1024;

/// The same for a length that the peer has promised. The room for it is reserved incrementally and
/// filled with zeros step by step: a peer that promises much and sends little does not make us
/// reserve or touch all of it.
const FIRST_OF_KNOWN: usize = 64 * 1024;

/// Maximum room `collect` reserves upfront from an announced length before body bytes arrive.
const MAX_INITIAL_ROOM: usize = 256 * 1024;

impl Body {
  /// No body.
  pub const fn empty() -> Self {
    Self::known(Bytes::new(), None)
  }

  /// These bytes, and they are not copied. A `String`, a `&'static str` and a `&'static [u8]` become
  /// a body through `From`, and are not copied either.
  pub fn full(data: impl Into<Bytes>) -> Self {
    Self::known(data.into(), None)
  }

  /// These bytes, and trailers behind them.
  pub fn full_with_trailers(data: impl Into<Bytes>, trailers: Fields) -> Self {
    Self::known(data.into(), Some(Box::new(trailers)))
  }

  /// The bytes of a source, which is polled when somebody reads them.
  pub fn from_source(source: Box<dyn BodySource>) -> Self {
    Self::with_rest(Rest::Source(Source::new(source)))
  }

  /// A body that another task sends. The sender waits while `max_buffered` bytes or more wait here.
  /// With 0 there is one chunk at a time.
  pub fn channel(max_buffered: usize) -> (BodySender, Self) {
    let (sender, receiver) = channel::channel(max_buffered);
    (sender, Self::with_rest(Rest::Channel(receiver)))
  }

  const fn known(data: Bytes, trailers: Option<Box<Fields>>) -> Self {
    Self {
      data,
      rest: Rest::End(trailers),
    }
  }

  const fn with_rest(rest: Rest) -> Self {
    Self {
      data: Bytes::new(),
      rest,
    }
  }

  /// How many bytes are still to come, without the trailers.
  pub fn length(&self) -> BodyLength {
    let rest = match &self.rest {
      Rest::End(_) => BodyLength::Exact(0),
      Rest::Channel(receiver) => receiver.length(),
      Rest::Source(source) => source.length(),
      Rest::Failed(_) => BodyLength::Unknown,
    };
    match rest {
      BodyLength::Exact(rest) => BodyLength::Exact(rest.saturating_add(self.data.len() as u64)),
      BodyLength::Unknown => BodyLength::Unknown,
    }
  }

  /// Whether it is known that no byte is to come any more. Trailers may be.
  ///
  /// This is information only. A source is at its end when it says so itself, and for that somebody
  /// has to read until `None`. A connection, for example, can carry another exchange only then.
  pub fn is_end(&self) -> bool {
    self.length() == BodyLength::Exact(0)
  }

  /// Whether nothing is to come any more, not even trailers.
  #[cfg(feature = "http")]
  pub(crate) fn is_over(&self) -> bool {
    self.data.is_empty() && matches!(self.rest, Rest::End(None))
  }

  /// The next bytes, as many as are there. `None` is the end. What comes is never empty.
  pub async fn data(&mut self) -> Option<Result<Bytes, Error>> {
    poll_fn(|cx| self.poll_data(cx)).await
  }

  /// [`data`](Self::data), for one poll.
  pub fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if !self.data.is_empty() {
      return Poll::Ready(Some(Ok(mem::take(&mut self.data))));
    }
    for _ in 0..EMPTY_CHUNKS {
      let data = match &mut self.rest {
        Rest::End(_) => return Poll::Ready(None),
        Rest::Failed(error) => return Poll::Ready(Some(Err(error.clone()))),
        Rest::Channel(receiver) => ready!(receiver.poll_data(cx)),
        Rest::Source(source) => ready!(source.ask(|source| source.poll_data(cx))),
      };
      match data {
        Some(Ok(data)) if data.is_empty() => {}
        Some(Ok(data)) => return Poll::Ready(Some(Ok(data))),
        Some(Err(error)) => return Poll::Ready(Some(Err(self.fail(error)))),
        None => {
          self.finish();
          return Poll::Ready(None);
        }
      }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
  }

  /// Copies the next bytes into the front of `into`, and says how many. 0 is the end.
  ///
  /// With an empty `into` it says 0 at once and asks nobody, and that is not the end.
  ///
  /// # Errors
  ///
  /// What the source of the body has failed with.
  pub async fn read(&mut self, into: &mut [u8]) -> Result<usize, Error> {
    poll_fn(|cx| self.poll_read(cx, into)).await
  }

  /// [`read`](Self::read), for one poll.
  ///
  /// # Errors
  ///
  /// As [`read`](Self::read).
  pub fn poll_read(&mut self, cx: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    if into.is_empty() {
      return Poll::Ready(Ok(0));
    }
    if self.data.is_empty() {
      if let Rest::Source(source) = &mut self.rest
        && let Some(read) = source.ask(|source| {
          let direct = source.direct()?;
          Some(direct.poll_read(cx, into))
        })
      {
        return Poll::Ready(match ready!(read) {
          Ok(0) => {
            self.finish();
            Ok(0)
          }
          Ok(read) => Ok(read.min(into.len())),
          Err(error) => Err(self.fail(error)),
        });
      }
      match ready!(self.poll_data(cx)) {
        Some(Ok(data)) => self.data = data,
        Some(Err(error)) => return Poll::Ready(Err(error)),
        None => return Poll::Ready(Ok(0)),
      }
    }
    Poll::Ready(Ok(self.copy_kept(into)))
  }

  /// The trailers, once, behind the last byte. `None` if there are none.
  pub fn trailers(&mut self) -> Option<Fields> {
    if !self.data.is_empty() {
      return None;
    }
    let Rest::End(trailers) = &mut self.rest else {
      return None;
    };
    trailers.take().map(|trailers| *trailers)
  }

  /// Everything that is still to come, in one piece. The trailers are lost.
  ///
  /// # Errors
  ///
  /// [`ErrorKind::Refused`] with [`Limit::Collect`] for more than `limit` bytes, and before anything
  /// is read if it is known that more come. Otherwise what the source of the body has failed with.
  pub async fn collect(mut self, limit: usize) -> Result<Vec<u8>, Error> {
    let known = match self.length() {
      BodyLength::Exact(length) => match usize::try_from(length) {
        Ok(length) if length <= limit => Some(length),
        _ => return Err(too_much()),
      },
      BodyLength::Unknown => None,
    };
    if let Rest::End(_) = self.rest {
      return Ok(Vec::from(self.data));
    }
    let by_itself = poll_fn(|cx| {
      let gathered = self.poll_collect(cx, limit);
      gathered.map_or(Poll::Ready(None), |poll| poll.map(Some))
    });
    if let Some(all) = by_itself.await {
      return all;
    }
    if self.is_direct() {
      self.read_all(known, limit).await
    } else {
      self.join_all(known, limit).await
    }
  }

  /// Reads to the end, and throws everything away. A connection can carry another exchange then.
  ///
  /// # Errors
  ///
  /// As [`collect`](Self::collect).
  pub async fn discard(mut self, limit: u64) -> Result<(), Error> {
    if let BodyLength::Exact(length) = self.length()
      && length > limit
    {
      return Err(too_much());
    }
    let mut left = limit;
    while let Some(data) = self.data().await {
      left = left.checked_sub(data?.len() as u64).ok_or_else(too_much)?;
    }
    Ok(())
  }

  /// Takes the body apart, for a driver that moves it by itself. What [`read`](Self::read) has left
  /// of a chunk comes first: a source is wrapped in one that hands it out before its own bytes.
  pub fn into_parts(self) -> BodyParts {
    let Self { data, rest } = self;
    match rest {
      Rest::End(trailers) => BodyParts::Known {
        data,
        trailers: trailers.map(|trailers| *trailers),
      },
      Rest::Channel(mut receiver) => {
        receiver.put_back(data);
        BodyParts::Channel(receiver)
      }
      Rest::Source(mut source) if data.is_empty() => BodyParts::Source(source.take()),
      rest => BodyParts::Source(source::whole(Self { data, rest })),
    }
  }

  /// The same body once more. The bytes are shared, and not copied. `None` for a body whose bytes
  /// come from somebody else.
  pub(crate) fn try_clone(&self) -> Option<Self> {
    let Rest::End(trailers) = &self.rest else {
      return None;
    };
    Some(Self {
      data: self.data.clone(),
      rest: Rest::End(trailers.clone()),
    })
  }

  /// Copies as many of the kept bytes as fit.
  fn copy_kept(&mut self, into: &mut [u8]) -> usize {
    let len = self.data.len().min(into.len());
    if let (Some(into), Some(from)) = (into.get_mut(..len), self.data.get(..len)) {
      into.copy_from_slice(from);
    }
    if len == self.data.len() {
      // The memory of the chunk goes back now, and not with the next one.
      self.data = Bytes::new();
    } else {
      self.data.advance(len);
    }
    len
  }

  /// Whether the source writes into the caller's memory by itself.
  fn is_direct(&mut self) -> bool {
    match &mut self.rest {
      Rest::Source(source) => source.ask(|source| source.direct().is_some()),
      _ => false,
    }
  }

  /// Lets the source gather everything that is left. `None` if it cannot, or if some bytes are here.
  fn poll_collect(
    &mut self,
    cx: &mut Context<'_>,
    limit: usize,
  ) -> Option<Poll<Result<Vec<u8>, Error>>> {
    if !self.data.is_empty() {
      return None;
    }
    let Rest::Source(source) = &mut self.rest else {
      return None;
    };
    let gathered = source.ask(|source| source.poll_collect(cx, limit))?;
    Some(gathered.map(|gathered| match gathered {
      Ok(all) if all.len() > limit => Err(self.fail(too_much())),
      Ok(all) => {
        self.finish();
        Ok(all)
      }
      Err(error) => Err(self.fail(error)),
    }))
  }

  /// Reads until the end into one vector, with no chunk in between.
  async fn read_all(&mut self, known: Option<usize>, limit: usize) -> Result<Vec<u8>, Error> {
    let mut all = Vec::new();
    make_room(
      &mut all,
      known.map_or(0, |known| known.min(MAX_INITIAL_ROOM)),
    )?;
    let first = known.map_or(FIRST_STEP, |_| FIRST_OF_KNOWN);
    let mut filled = 0usize;
    loop {
      if filled == all.len() {
        let most = known.filter(|&known| known >= filled).unwrap_or(limit);
        if filled == most {
          // Nothing more is expected. One byte of room shows whether that is so.
          let mut one = [0];
          if self.read(&mut one).await? == 0 {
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
          let target = match known.filter(|&known| known > filled) {
            Some(known) => known.min(filled.saturating_mul(4)).max(next),
            None => next,
          };
          make_room(&mut all, target.saturating_sub(filled))?;
        }
        all.resize(next, 0);
      }
      let read = self.read(all.get_mut(filled..).unwrap_or_default()).await?;
      if read == 0 {
        all.truncate(filled);
        return Ok(all);
      }
      filled = filled.saturating_add(read);
    }
  }

  /// Puts chunk behind chunk until the end.
  async fn join_all(&mut self, known: Option<usize>, limit: usize) -> Result<Vec<u8>, Error> {
    let mut all = Vec::new();
    while let Some(data) = self.data().await {
      let data = data?;
      if data.len() > limit.saturating_sub(all.len()) {
        return Err(too_much());
      }
      let need = all.len().saturating_add(data.len());
      if need > all.capacity() {
        if let Some(known) = known.filter(|&known| known > all.len()) {
          let cap = if all.is_empty() {
            known.min(MAX_INITIAL_ROOM)
          } else {
            known.min(need.saturating_mul(4))
          };
          let more = cap.max(need).saturating_sub(all.len());
          make_room(&mut all, more)?;
        } else {
          all.try_reserve(data.len()).map_err(|_| too_much())?;
        }
      }
      all.extend_from_slice(&data);
    }
    Ok(all)
  }

  /// The source has no more bytes. Its trailers stay here, and then it is let go.
  fn finish(&mut self) {
    let trailers = match &mut self.rest {
      Rest::Channel(receiver) => receiver.trailers(),
      Rest::Source(source) => source.ask(|source| source.trailers()),
      Rest::End(_) | Rest::Failed(_) => return,
    };
    let rest = mem::replace(&mut self.rest, Rest::End(trailers.map(Box::new)));
    if let Rest::Source(source) = rest {
      source.complete();
    }
  }

  /// The body has failed for good. Its source is dropped, and abandoned with that.
  pub(crate) fn fail(&mut self, error: Error) -> Error {
    let rest = mem::replace(&mut self.rest, Rest::Failed(error.clone()));
    drop(rest);
    error
  }
}

/// Room for exactly so many bytes more. Without memory for them it is as if they were too many.
fn make_room(all: &mut Vec<u8>, more: usize) -> Result<(), Error> {
  all.try_reserve_exact(more).map_err(|_| too_much())
}

/// More bytes than the caller wants to hold.
fn too_much() -> Error {
  Error::new(ErrorKind::Refused(Limit::Collect), RetryClass::Unknown)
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

impl From<BodyParts> for Body {
  fn from(parts: BodyParts) -> Self {
    match parts {
      BodyParts::Known { data, trailers } => Self::known(data, trailers.map(Box::new)),
      BodyParts::Channel(receiver) => Self::with_rest(Rest::Channel(receiver)),
      BodyParts::Source(source) => Self::from_source(source),
    }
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
    Self::full(adopt(data))
  }
}

/// The same bytes in our own handle. One block of memory holds on to them, and nothing is copied.
#[cfg(feature = "bytes")]
pub(crate) fn adopt(data: bytes::Bytes) -> Bytes {
  if data.is_empty() {
    return Bytes::new();
  }
  // As with a slice that is `'static`: a handle of this size takes all of them.
  Bytes::try_from_owner(data).unwrap_or_else(|data| Bytes::copy_from_slice(&data))
}

impl fmt::Debug for Body {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut out = f.debug_struct("Body");
    out.field("length", &self.length());
    match &self.rest {
      Rest::End(trailers) => {
        out.field("trailers", trailers);
      }
      Rest::Failed(error) => {
        out.field("error", error);
      }
      Rest::Channel(_) | Rest::Source(_) => {}
    }
    out.finish()
  }
}

#[cfg(test)]
mod tests;
