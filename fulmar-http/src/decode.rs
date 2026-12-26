//! Bounded streaming response decompression (`gzip` and `deflate`).
//!
//! [`Decoder`] holds the pure Sans-I/O decompression state without any async I/O so a blocking
//! client can drive it directly; [`DecodeSource`] is a thin async [`BodySource`] over it.

use fulmar_proto::{
  Body, BodyLength, BodySource, Bytes, DirectRead, Error, ErrorKind, Fields, Limit, Limits, Phase,
  Response, ResponseHead, RetryClass,
};
use http_semantics::coding::{
  Coding, DecompressError, DecompressLimits, Decompressor, PartialContentPolicy, ResponseAction,
  ResponseCodingPlan, StepStatus, WINDOW_SIZE,
};
use std::{
  num::NonZeroU32,
  task::{Context, Poll, ready},
  time::Instant,
};

/// Upper bound on decoded chunk size returned by [`BodySource::poll_data`] (32 KiB).
const DECODE_CHUNK_LEN: usize = 32 * 1024;

/// Builds [`DecompressLimits`] from client [`Limits`].
///
/// `Limits::max_decoded_bytes` of `None` maps to `u64::MAX`, overriding `DecompressLimits`'s
/// 16 MiB default. `max_coding_stack` remains `1` and `ratio_floor_bytes` remains 64 KiB.
pub(crate) fn decompress_limits(limits: &Limits) -> DecompressLimits {
  let max_output = limits.max_decoded_bytes().unwrap_or(u64::MAX);
  let max_ratio = limits.max_expansion().and_then(NonZeroU32::new);
  DecompressLimits::new()
    .with_max_output_bytes(max_output)
    .with_max_expansion_ratio(max_ratio)
}

/// Plans response decompression and strips `content-encoding` and `content-length` when decoding.
fn plan_decode(
  head: &mut ResponseHead,
  method: &str,
  limits: &Limits,
) -> Option<(Coding, DecompressLimits)> {
  let limits = decompress_limits(limits);
  let plan = ResponseCodingPlan::plan(
    method,
    head.status().code(),
    head.fields().get_all("content-encoding"),
    PartialContentPolicy::PreserveEncoded,
    &limits,
  )
  .ok()?;
  let ResponseAction::Decode(stack) = plan.action() else {
    return None;
  };
  let &coding = stack.decode_order().first()?;
  if plan.should_strip_content_encoding() {
    head.fields_mut().remove("content-encoding");
  }
  if plan.should_strip_content_length() {
    head.fields_mut().remove("content-length");
  }
  Some((coding, limits))
}

/// Wraps `response` in a streaming decoder when [`ResponseCodingPlan`] selects
/// [`ResponseAction::Decode`], stripping `content-encoding` and `content-length`.
///
/// Any other action or planning error returns `response` untouched with its original fields.
#[inline(never)]
pub(crate) fn maybe_decode(
  mut response: Response,
  method: &str,
  limits: &Limits,
  total: Option<Instant>,
  now: fn() -> Instant,
) -> Response {
  let Some((coding, limits)) = plan_decode(response.head_mut(), method, limits) else {
    return response;
  };
  response.map_body(|body| Body::from_source(build_decode_source(body, coding, limits, total, now)))
}

/// Blocking counterpart of [`maybe_decode`], driving the same [`Decoder`] over a
/// [`fulmar_h1::blocking::BodyReader`].
#[cfg(feature = "blocking")]
pub(crate) fn maybe_decode_blocking(
  mut response: Response<fulmar_h1::blocking::BodyReader>,
  method: &str,
  limits: &Limits,
  total: Option<Instant>,
) -> Response<fulmar_h1::blocking::BodyReader> {
  let Some((coding, limits)) = plan_decode(response.head_mut(), method, limits) else {
    return response;
  };
  response.map_body(|body| {
    fulmar_h1::blocking::BodyReader::__from_source(Box::new(DecodeBodyStream::new(
      body, coding, limits, total,
    )))
  })
}

/// Allocates the boxed [`DecodeSource`] out-of-line so the ~10 KiB inline [`Decompressor`] is
/// never stored inside `send_request`'s async future.
#[inline(never)]
fn build_decode_source(
  body: Body,
  coding: Coding,
  limits: DecompressLimits,
  total: Option<Instant>,
  now: fn() -> Instant,
) -> Box<dyn BodySource> {
  Box::new(DecodeSource::new(body, coding, limits, total, now))
}

/// Outcome of one synchronous [`Decoder::decode`] call.
pub(crate) enum DecodeStep {
  /// Wrote `n > 0` decoded bytes into the front of the caller's buffer.
  Written(usize),
  /// Needs more compressed input from the underlying transport before producing more output or
  /// finishing.
  NeedInput,
  /// Underlying transport reached clean EOF and [`Decompressor::finish`] returned
  /// [`StepStatus::Done`].
  Done,
}

/// Pure, I/O-free streaming decoder state pairing a [`Decompressor`] with any unconsumed tail of
/// the last input chunk.
pub(crate) struct Decoder {
  decompressor: Decompressor<Box<[u8; WINDOW_SIZE]>>,
  leftover: Bytes,
  pending_output: bool,
  input_eof: bool,
  finished: bool,
}

impl Decoder {
  /// Creates a new decoder for `coding` enforcing `limits`.
  pub(crate) fn new(coding: Coding, limits: DecompressLimits) -> Self {
    Self {
      decompressor: Decompressor::new(coding, limits),
      leftover: Bytes::new(),
      pending_output: false,
      input_eof: false,
      finished: false,
    }
  }

  /// Returns `true` once both transport EOF and decompressor completion have been observed.
  pub(crate) const fn is_finished(&self) -> bool {
    self.finished
  }

  /// Returns `true` when the decoder must receive another compressed chunk (or EOF) before it can
  /// make further progress.
  pub(crate) fn needs_input(&self) -> bool {
    !self.finished && !self.input_eof && self.leftover.is_empty() && !self.pending_output
  }

  /// Supplies the next non-empty compressed chunk from the underlying body.
  pub(crate) fn push_input(&mut self, chunk: Bytes) {
    if !chunk.is_empty() {
      self.leftover = chunk;
    }
  }

  /// Records that the underlying transport reported clean EOF.
  pub(crate) const fn mark_eof(&mut self) {
    self.input_eof = true;
  }

  /// Drops buffered input and marks the decoder finished after a fatal error such as timeout.
  pub(crate) fn abort(&mut self) {
    self.leftover = Bytes::new();
    self.pending_output = false;
    self.input_eof = true;
    self.finished = true;
  }

  /// Decodes into `output` (which must be non-empty).
  ///
  /// Never returns [`DecodeStep::Done`] until [`mark_eof`](Self::mark_eof) has been called, so
  /// the underlying body is always drained to its own end and any trailing bytes after a finished
  /// stream are caught as [`ErrorKind::Decode`].
  pub(crate) fn decode(&mut self, output: &mut [u8]) -> Result<DecodeStep, Error> {
    if output.is_empty() {
      return Err(Error::new(ErrorKind::Internal, RetryClass::Unknown));
    }

    loop {
      if self.finished {
        return Ok(DecodeStep::Done);
      }

      if self.input_eof {
        let step = self
          .decompressor
          .finish(output)
          .map_err(map_decompress_error)?;
        return match step.status() {
          StepStatus::Done => {
            self.finished = true;
            if step.written() > 0 {
              Ok(DecodeStep::Written(step.written()))
            } else {
              Ok(DecodeStep::Done)
            }
          }
          StepStatus::OutputFull | StepStatus::NeedsInput => {
            if step.written() > 0 {
              Ok(DecodeStep::Written(step.written()))
            } else {
              Err(Error::new(ErrorKind::Internal, RetryClass::Unknown))
            }
          }
          _ => Err(Error::new(ErrorKind::Internal, RetryClass::Unknown)),
        };
      }

      if !self.pending_output && self.leftover.is_empty() {
        return Ok(DecodeStep::NeedInput);
      }

      let step = self
        .decompressor
        .feed(&self.leftover, output)
        .map_err(map_decompress_error)?;
      let consumed = step.consumed();
      if consumed >= self.leftover.len() {
        self.leftover = Bytes::new();
      } else if consumed > 0 {
        self.leftover.advance(consumed);
      }
      self.pending_output = step.status() == StepStatus::OutputFull;

      if step.written() > 0 {
        return Ok(DecodeStep::Written(step.written()));
      }

      match step.status() {
        StepStatus::NeedsInput => {
          if self.leftover.is_empty() {
            return Ok(DecodeStep::NeedInput);
          }
          if consumed == 0 {
            return Err(Error::new(ErrorKind::Internal, RetryClass::Unknown));
          }
        }
        StepStatus::OutputFull => {
          if consumed == 0 {
            return Err(Error::new(ErrorKind::Internal, RetryClass::Unknown));
          }
        }
        StepStatus::Done => {
          // Wait for transport EOF so the inner connection returns to the pool cleanly and any
          // trailing compressed bytes after a single-stream coding (such as zlib) trigger
          // `TrailingData`.
          if self.leftover.is_empty() {
            return Ok(DecodeStep::NeedInput);
          }
        }
        _ => return Err(Error::new(ErrorKind::Internal, RetryClass::Unknown)),
      }
    }
  }
}

/// Thin async [`BodySource`] and [`DirectRead`] layer over [`Decoder`].
struct DecodeSource {
  /// Dropped immediately upon any decode error so the underlying connection closes instead of
  /// being reused.
  inner: Option<Body>,
  trailers: Option<Fields>,
  total: Option<Instant>,
  now: fn() -> Instant,
  decoder: Decoder,
}

impl DecodeSource {
  fn new(
    inner: Body,
    coding: Coding,
    limits: DecompressLimits,
    total: Option<Instant>,
    now: fn() -> Instant,
  ) -> Self {
    Self {
      inner: Some(inner),
      trailers: None,
      total,
      now,
      decoder: Decoder::new(coding, limits),
    }
  }

  /// Fails with `Timeout(Total)` if `self.total` has already elapsed, before draining any
  /// buffered compressed or decompressed bytes.
  fn check_total(&mut self) -> Result<(), Error> {
    if let Some(deadline) = self.total
      && (self.now)() >= deadline
    {
      self.inner = None;
      self.trailers = None;
      self.decoder.abort();
      return Err(Error::new(
        ErrorKind::Timeout(Phase::Total),
        RetryClass::Unknown,
      ));
    }
    Ok(())
  }

  /// Pulls the next chunk or EOF from `self.inner` into `self.decoder`.
  ///
  /// Transport errors surface directly without calling `finish`, so a truncated connection reports
  /// `Closed` rather than `Decode`.
  fn poll_inner(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
    let Some(inner) = self.inner.as_mut() else {
      self.decoder.mark_eof();
      return Poll::Ready(Ok(()));
    };
    match ready!(inner.poll_data(cx)) {
      Some(Ok(chunk)) => {
        self.decoder.push_input(chunk);
        Poll::Ready(Ok(()))
      }
      Some(Err(err)) => {
        self.inner = None;
        Poll::Ready(Err(err))
      }
      None => {
        self.trailers = inner.trailers();
        self.inner = None;
        self.decoder.mark_eof();
        Poll::Ready(Ok(()))
      }
    }
  }
}

impl BodySource for DecodeSource {
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    if let Err(err) = self.check_total() {
      return Poll::Ready(Some(Err(err)));
    }
    let mut buf = Vec::new();
    loop {
      if self.decoder.is_finished() {
        return Poll::Ready(None);
      }
      if self.decoder.needs_input() {
        match ready!(self.poll_inner(cx)) {
          Ok(()) => {}
          Err(err) => return Poll::Ready(Some(Err(err))),
        }
      }

      if buf.is_empty() {
        if buf.try_reserve_exact(DECODE_CHUNK_LEN).is_err() {
          self.inner = None;
          return Poll::Ready(Some(Err(Error::new(
            ErrorKind::Internal,
            RetryClass::Unknown,
          ))));
        }
        buf.resize(DECODE_CHUNK_LEN, 0);
      }

      match self.decoder.decode(&mut buf) {
        Ok(DecodeStep::Written(n)) => {
          buf.truncate(n);
          return Poll::Ready(Some(Ok(Bytes::from(buf))));
        }
        Ok(DecodeStep::NeedInput) => {}
        Ok(DecodeStep::Done) => return Poll::Ready(None),
        Err(err) => {
          self.inner = None;
          return Poll::Ready(Some(Err(err)));
        }
      }
    }
  }

  fn direct(&mut self) -> Option<&mut dyn DirectRead> {
    Some(self)
  }

  fn length(&self) -> BodyLength {
    BodyLength::Unknown
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }

  fn complete(self: Box<Self>) {}

  fn abandon(mut self: Box<Self>) {
    self.inner = None;
  }
}

impl DirectRead for DecodeSource {
  fn poll_read(&mut self, cx: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    if into.is_empty() {
      return Poll::Ready(Ok(0));
    }
    if let Err(err) = self.check_total() {
      return Poll::Ready(Err(err));
    }
    loop {
      if self.decoder.is_finished() {
        return Poll::Ready(Ok(0));
      }
      if self.decoder.needs_input() {
        match ready!(self.poll_inner(cx)) {
          Ok(()) => {}
          Err(err) => return Poll::Ready(Err(err)),
        }
      }

      match self.decoder.decode(into) {
        Ok(DecodeStep::Written(n)) => return Poll::Ready(Ok(n)),
        Ok(DecodeStep::NeedInput) => {}
        Ok(DecodeStep::Done) => return Poll::Ready(Ok(0)),
        Err(err) => {
          self.inner = None;
          return Poll::Ready(Err(err));
        }
      }
    }
  }
}

/// Thin blocking `fulmar_h1::blocking::__private::BodyStream` layer over [`Decoder`].
#[cfg(feature = "blocking")]
struct DecodeBodyStream {
  inner: Option<fulmar_h1::blocking::BodyReader>,
  trailers: Option<Fields>,
  total: Option<Instant>,
  decoder: Decoder,
}

#[cfg(feature = "blocking")]
impl DecodeBodyStream {
  fn new(
    inner: fulmar_h1::blocking::BodyReader,
    coding: Coding,
    limits: DecompressLimits,
    total: Option<Instant>,
  ) -> Self {
    Self {
      inner: Some(inner),
      trailers: None,
      total,
      decoder: Decoder::new(coding, limits),
    }
  }

  fn check_total(&mut self) -> Result<(), Error> {
    if let Some(deadline) = self.total
      && Instant::now() >= deadline
    {
      self.inner = None;
      self.trailers = None;
      self.decoder.abort();
      return Err(Error::new(
        ErrorKind::Timeout(Phase::Total),
        RetryClass::Unknown,
      ));
    }
    Ok(())
  }

  fn pull_inner(&mut self) -> Result<(), Error> {
    let Some(inner) = self.inner.as_mut() else {
      self.decoder.mark_eof();
      return Ok(());
    };
    let mut chunk_buf = Vec::new();
    if chunk_buf.try_reserve_exact(16 * 1024).is_err() {
      self.inner = None;
      return Err(Error::new(ErrorKind::Internal, RetryClass::Unknown));
    }
    chunk_buf.resize(16 * 1024, 0);
    match inner.__read_error(&mut chunk_buf) {
      Ok(0) => {
        self.trailers = inner.trailers();
        self.inner = None;
        self.decoder.mark_eof();
        Ok(())
      }
      Ok(n) => {
        chunk_buf.truncate(n);
        self.decoder.push_input(Bytes::from(chunk_buf));
        Ok(())
      }
      Err(err) => {
        self.inner = None;
        Err(err)
      }
    }
  }
}

#[cfg(feature = "blocking")]
impl fulmar_h1::blocking::__private::BodyStream for DecodeBodyStream {
  fn read_bytes(&mut self, into: &mut [u8]) -> Result<usize, Error> {
    if into.is_empty() {
      return Ok(0);
    }
    self.check_total()?;
    loop {
      if self.decoder.is_finished() {
        return Ok(0);
      }
      if self.decoder.needs_input() {
        self.pull_inner()?;
      }
      match self.decoder.decode(into) {
        Ok(DecodeStep::Written(n)) => return Ok(n),
        Ok(DecodeStep::NeedInput) => {}
        Ok(DecodeStep::Done) => return Ok(0),
        Err(err) => {
          self.decoder.abort();
          self.inner = None;
          return Err(err);
        }
      }
    }
  }

  fn length(&self) -> BodyLength {
    BodyLength::Unknown
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }

  fn complete(self: Box<Self>) {}

  fn abandon(mut self: Box<Self>) {
    self.inner = None;
  }
}

fn map_decompress_error(err: DecompressError) -> Error {
  let kind = if err.is_limit_exceeded() {
    ErrorKind::Refused(Limit::Decoded)
  } else {
    ErrorKind::Decode
  };
  Error::new(kind, RetryClass::Unknown).with_source(err)
}
