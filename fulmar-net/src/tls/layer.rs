//! All that a stream does with TLS records, without its transport.
//!
//! A [`Layer`] has the record layer of one connection, the window in which that opens records, and
//! the sealed bytes that wait for the transport. It makes no call to the transport. Whoever has one
//! does what the layer asks for:
//!
//! ```text
//! open(room)   Filled(n)     `filled` has n bytes more
//!              Read(len)     read once into `spare(len)`, and say `received(n)`
//!              Established   the handshake is done. When all that waits is out, say `begin`
//!              End           `input_end` says how
//!              an error      it stays
//!
//!              Each can leave something in `unsent`: a flight of the handshake, or an alert.
//!              That is to be sent at once, as far as the transport takes it.
//!
//! seal(parts)  n             the first n bytes of `parts` are in records now, which wait
//! unsent()                   what waits. `sent(n)`: the transport says that it has taken n bytes
//! ```
//!
//! # What makes plaintext of the peer's bytes
//!
//! The front of the window is authenticated plaintext because the record layer has opened it there.
//! Three rules keep that true, and each has one place in this file:
//!
//! - The record layer alone moves the front of the window: [`RxBuf::advance`].
//! - Only what a read has just written is added at its end: [`Input::received`].
//! - Nobody sees more of the window than the plaintext: [`Layer::filled`].
//!
//! Between two calls the window may move to other memory, because it moves whole.
//!
//! # What the peer can have read
//!
//! A request may be sent again only if the peer cannot have read a byte of it, so `exposed` must
//! never be too small. The peer can open a record when it has the record's last byte, and no part of
//! it before that (RFC 9846 §5.2). [`Output`] walks what the transport has taken record by record.

use super::buffers::{self, BATCH};
use crate::stream::Progress;
use fulmar_proto::{Error, ErrorKind, InputEnd, RetryClass, buf::Window};
use fulmar_tls::{
  AdvanceRefused, Eof, RECORD_PLAINTEXT_TLS13, RecordIo, RecordIoError, RxBuf, RxEvent, Sealed,
  rustls::{self, error::AlertDescription},
};
use std::{
  fmt,
  io::{self, IoSlice},
  mem,
  num::NonZeroUsize,
  sync::Arc,
  task::{Wake, Waker},
};

/// Which direction is polling the transport's write side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteWaiter {
  Writer,
  Reader,
}

struct BothWakers(Waker, Waker);

impl Wake for BothWakers {
  fn wake(self: Arc<Self>) {
    self.0.wake_by_ref();
    self.1.wake_by_ref();
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.0.wake_by_ref();
    self.1.wake_by_ref();
  }
}

/// How many parts of a write go into one batch at most.
const PARTS: usize = 64;

/// What [`Layer::open`] came to, and what is to be done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Next {
  /// [`Layer::filled`] has this many bytes more.
  Filled(NonZeroUsize),
  /// No whole record is here, and this many bytes are to be read.
  Read(usize),
  /// The handshake is done on this side. It is over when what waits is out.
  Established,
  /// The peer sends nothing more. [`Layer::input_end`] says how it ended.
  End,
}

/// What the peer has sent and nobody has used up: plaintext in front, and sealed bytes behind it.
#[derive(Default)]
pub(super) struct Input {
  window: Window,
  /// How much memory the last [`spare`](Self::spare) has given out.
  offered: usize,
  /// The transport has no more bytes than those in the window.
  has_ended: bool,
}

/// What is left of the input once nothing is opened any more.
pub(crate) struct Rest {
  /// Plaintext that nobody has consumed, and sealed bytes behind it.
  pub(crate) window: Window,
  /// The peer has closed its side behind that.
  pub(crate) has_ended: bool,
  /// Or the transport has failed there.
  pub(crate) error: Option<Error>,
}

impl Input {
  /// Memory for one read of at most `len` bytes.
  ///
  /// **It is empty if the window is full, and then nobody may read into it:** a read without room
  /// says 0, as at the peer's end.
  pub(super) fn spare(&mut self, len: usize) -> &mut [u8] {
    let spare = self.window.spare();
    self.offered = len.min(spare.len());
    spare.get_mut(..self.offered).unwrap_or_default()
  }

  /// The read into the last [`spare`](Self::spare) has said `n`. 0 is the peer's end.
  ///
  /// False if no read can have said that: it had less memory, or none. The window is then as it was.
  #[must_use]
  pub(super) fn received(&mut self, n: usize) -> bool {
    let offered = mem::take(&mut self.offered);
    if offered == 0 || n > offered {
      return false;
    }
    if n == 0 {
      self.has_ended = true;
    } else {
      self.window.commit(n);
    }
    true
  }

  /// Gives the thread's memory back, and moves what is left into memory of the window's own.
  pub(super) fn settle(&mut self) {
    self.offered = 0;
    self.window.settle();
  }
}

impl RxBuf for Input {
  fn window(&mut self) -> &mut [u8] {
    self.window.filled_mut()
  }

  fn advance(&mut self, n: usize) -> Result<(), AdvanceRefused> {
    if n > self.window.len() {
      return Err(AdvanceRefused);
    }
    self.window.consume(n);
    Ok(())
  }

  fn eof(&self) -> bool {
    self.has_ended
  }
}

/// What waits for the transport, and how much of it the peer can have read.
struct Output {
  /// Whole records, in the order in which they go out.
  sealed: Vec<u8>,
  /// The transport has the first `sent` bytes of `sealed`.
  sent: usize,
  /// The records before this offset are in `progress.exposed`. A record begins here, always.
  counted: usize,
  progress: Progress,
}

impl Output {
  fn unsent(&self) -> &[u8] {
    self.sealed.get(self.sent..).unwrap_or_default()
  }

  /// The transport has `n` bytes more, or may have them.
  ///
  /// The records of a handshake are walked like the others. While it goes on `exposed` is as large as
  /// `taken`, so they add nothing. A key update and an alert count as if they were data: until the
  /// batch is out that can make `exposed` too large by a few bytes, and never too small.
  fn advance(&mut self, n: usize, io: Option<&RecordIo>) {
    self.sent = self.sent.saturating_add(n).min(self.sealed.len());
    let progress = &mut self.progress;
    if self.sent == self.sealed.len() {
      progress.exposed = progress.taken;
      self.sealed.clear();
      (self.sent, self.counted) = (0, 0);
      return;
    }
    let Some(io) = io else {
      // Nobody can tell the records apart any more.
      progress.exposed = progress.taken;
      return;
    };
    let uncounted = self.sealed.get(self.counted..self.sent);
    let whole = io.plaintext_in(uncounted.unwrap_or_default());
    self.counted = self.counted.saturating_add(whole.wire_len());
    let exposed = progress.exposed;
    let exposed = exposed.saturating_add(as_count(whole.plaintext()));
    progress.exposed = exposed.min(progress.taken);
  }
}

/// The records of one connection.
///
/// `Debug` prints lengths and flags, and not a byte.
pub(crate) struct Layer {
  /// `None`: nothing is opened or sealed any more.
  io: Option<RecordIo>,
  input: Input,
  /// How much plaintext at the front of the window was reported, and not consumed.
  filled: usize,
  input_end: Option<InputEnd>,
  output: Output,
  /// The errors that ended the two directions. They stay.
  read_error: Option<Error>,
  write_error: Option<Error>,
  /// `read_error` is the transport's.
  has_lost_input: bool,
  /// Our closure alert is in `output`, or out.
  is_closed: bool,
  /// The handshake is over, and all of it is out.
  is_open: bool,
  /// `open` queued a post-handshake record (key update or alert) that is not flushed yet.
  protocol_flush: bool,
  /// Waiting writer's waker when transport writes block.
  writer_waker: Option<Waker>,
  /// Waiting reader's waker when a read-side protocol flush blocks on transport writes.
  reader_waker: Option<Waker>,
  /// The transport does not say how much it has sent when it fails.
  loses_count: bool,
}

impl Layer {
  /// `flight` is what `io` has to say already: the hello of a client. `progress` is how far the stream
  /// had come without TLS. `loses_count`: when the transport fails, it may have sent a part of what it
  /// was given, and does not say how much.
  pub(crate) fn new(io: RecordIo, flight: Vec<u8>, progress: Progress, loses_count: bool) -> Self {
    Self {
      io: Some(io),
      input: Input::default(),
      filled: 0,
      input_end: None,
      output: Output {
        sealed: flight,
        sent: 0,
        counted: 0,
        progress,
      },
      read_error: None,
      write_error: None,
      has_lost_input: false,
      is_closed: false,
      is_open: false,
      protocol_flush: false,
      writer_waker: None,
      reader_waker: None,
      loses_count,
    }
  }

  /// Opens the next record, if all of it is here. A call opens one record of data at most.
  ///
  /// `room` is how many bytes the caller would have read. It is asked to read more if the record at
  /// the front needs more.
  pub(crate) fn open(&mut self, room: usize) -> Result<Next, Error> {
    if let Some(error) = &self.read_error {
      return Err(error.clone());
    }
    if self.input_end.is_some() {
      return Ok(Next::End);
    }
    let Some(io) = &mut self.io else {
      return Err(self.fail_read(ErrorKind::Closed));
    };
    let before = self.output.sealed.len();
    let event = io.process(&mut self.input, &mut self.output.sealed);
    if self.is_closed {
      // rustls answers a bad record after our closure alert as well. The peer would ignore that
      // (RFC 9846 §6.1), and the transport may be shut.
      self.output.sealed.truncate(before);
    }
    if self.is_open && self.output.sealed.len() > before {
      self.protocol_flush = true;
    }
    match event {
      Ok(RxEvent::Plaintext) => {
        // Plaintext that came with the end of the handshake was here before this call. So what is
        // new is what has not been reported.
        let filled = io.plaintext_len();
        let new = filled.saturating_sub(self.filled);
        self.filled = filled;
        match NonZeroUsize::new(new) {
          Some(new) => Ok(Next::Filled(new)),
          None => Err(self.fail_read(ErrorKind::Internal)),
        }
      }
      Ok(RxEvent::NeedInput(need)) => {
        let needed = need.min_window().unwrap_or_default();
        let missing = needed.saturating_sub(self.input.window.len());
        Ok(Next::Read(missing.max(room)))
      }
      Ok(RxEvent::Established) => Ok(Next::Established),
      Ok(RxEvent::PeerClosed | RxEvent::Eof(Eof::CloseNotify)) => {
        self.input_end = Some(InputEnd::Clean);
        Ok(Next::End)
      }
      Ok(RxEvent::Eof(_)) => {
        self.input_end = Some(InputEnd::Truncated);
        Ok(Next::End)
      }
      Ok(_) => Err(self.fail_read(ErrorKind::Internal)),
      Err(error) => {
        let kind = match &error {
          RecordIoError::Tls(
            rustls::Error::AlertReceived(AlertDescription::NoApplicationProtocol)
            | rustls::Error::NoApplicationProtocol,
          ) if !self.is_open => ErrorKind::OtherVersion,
          _ => ErrorKind::Tls,
        };
        let error = self.error(kind).with_source(error);
        Err(self.read_error.insert(error).clone())
      }
    }
  }

  /// Memory for the read that [`Next::Read`] asks for, and never more than `len` bytes.
  ///
  /// It is empty if the window is full, because nobody consumes. Then nobody may read into it.
  pub(crate) fn spare(&mut self, len: usize) -> &mut [u8] {
    self.input.spare(len)
  }

  /// That read has said `n`. 0: the peer has closed its side.
  pub(crate) fn received(&mut self, n: usize) -> Result<(), Error> {
    if self.input.received(n) {
      Ok(())
    } else {
      Err(self.fail_read(ErrorKind::Internal))
    }
  }

  /// That read has failed, and no other follows.
  pub(crate) fn receive_failed(&mut self, error: io::Error) -> Error {
    self.has_lost_input = true;
    let error = self.transport_error(error);
    self.read_error.insert(error).clone()
  }

  /// The plaintext that [`open`](Self::open) has reported, less what was consumed.
  pub(crate) fn filled(&mut self) -> &mut [u8] {
    let Some(io) = &self.io else {
      return &mut [];
    };
    let plaintext = io.plaintext_mut(&mut self.input);
    plaintext.get_mut(..self.filled).unwrap_or_default()
  }

  /// Drops the first `n` bytes of [`filled`](Self::filled). More than there are counts as all.
  pub(crate) fn consume(&mut self, n: usize) {
    let n = n.min(self.filled);
    let Some(io) = &mut self.io else { return };
    match io.consume(&mut self.input, n) {
      Ok(()) => self.filled = self.filled.saturating_sub(n),
      Err(error) => {
        self.filled = 0;
        let error = self.error(ErrorKind::Tls).with_source(error);
        self.read_error = Some(error);
      }
    }
  }

  pub(crate) const fn input_end(&self) -> Option<InputEnd> {
    self.input_end
  }

  /// Seals bytes from the front of `parts` into one batch, and says how many: four full records at
  /// most, out of the first 64 parts that are not empty.
  ///
  /// **The bytes are the stream's then.** Their records have their numbers, and cannot be taken back.
  /// What an earlier batch has left is to be sent first, so that one batch waits and no more.
  pub(crate) fn seal(&mut self, parts: &[IoSlice<'_>]) -> Result<usize, Error> {
    if let Some(error) = &self.write_error {
      return Err(error.clone());
    }
    if self.is_closed {
      return Err(self.error(ErrorKind::Closed));
    }
    let Some(io) = &mut self.io else {
      return Err(self.fail_write(ErrorKind::Closed));
    };

    let mut slices: [&[u8]; PARTS] = [&[]; PARTS];
    let mut used = 0usize;
    let mut len = 0usize;
    let record = io.record_plaintext_limit();
    let mut room = record
      .unwrap_or(RECORD_PLAINTEXT_TLS13)
      .saturating_mul(BATCH);
    let parts = parts.iter().filter(|part| !part.is_empty());
    for (slice, part) in slices.iter_mut().zip(parts) {
      let part: &[u8] = part;
      *slice = part.get(..room).unwrap_or(part);
      used = used.saturating_add(1);
      len = len.saturating_add(slice.len());
      room = room.saturating_sub(slice.len());
      if room == 0 {
        break;
      }
    }
    let slices = slices.get(..used).unwrap_or_default();
    if slices.is_empty() {
      return Ok(0);
    }

    let output = &mut self.output;
    if output.sealed.is_empty() && output.sealed.capacity() < buffers::CAPACITY {
      let Some(buffer) = buffers::lend() else {
        return Err(self.fail_write(ErrorKind::Internal));
      };
      output.sealed = buffer;
    }
    let before = output.sealed.len();
    let sealed = io.seal(slices, &mut output.sealed);
    if output.sealed.len() != before {
      // Also if it has failed: then the records that are left can hold a part of it.
      let taken = &mut output.progress.taken;
      *taken = taken.saturating_add(as_count(len));
    }
    match sealed {
      Ok(Sealed::Encrypted) => Ok(len),
      Ok(_) => Err(self.fail_write(ErrorKind::Internal)),
      Err(error) => {
        let error = self.error(ErrorKind::Tls).with_source(error);
        Err(self.write_error.insert(error).clone())
      }
    }
  }

  /// What waits for the transport.
  pub(crate) fn unsent(&self) -> &[u8] {
    self.output.unsent()
  }

  /// The transport has taken the first `n` bytes of [`unsent`](Self::unsent).
  ///
  /// If it says more than there were, nobody knows what it has done with them. So all of them count
  /// as sent, and our side is over.
  pub(crate) fn sent(&mut self, n: usize) -> Result<(), Error> {
    let offered = self.unsent().len();
    self.output.advance(n, self.io.as_ref());
    if n > offered {
      return Err(self.fail_write(ErrorKind::Internal));
    }
    let wire = &mut self.output.progress.wire;
    *wire = wire.saturating_add(as_count(n));
    Ok(())
  }

  /// The transport has failed while it had all of [`unsent`](Self::unsent), and gets nothing more.
  pub(crate) fn send_failed(&mut self, error: io::Error) -> Error {
    if self.loses_count {
      let offered = self.unsent().len();
      self.output.advance(offered, self.io.as_ref());
    }
    let error = self.transport_error(error);
    self.write_error.insert(error).clone()
  }

  /// The error that ended our side. Nothing more is sent after it.
  pub(crate) const fn write_error(&self) -> Option<&Error> {
    self.write_error.as_ref()
  }

  /// Ends our side: puts the closure alert behind what waits, and nothing comes behind that. A
  /// second call does nothing.
  pub(crate) fn close(&mut self) {
    if mem::replace(&mut self.is_closed, true) {
      return;
    }
    let Some(io) = &mut self.io else { return };
    if let Err(error) = io.send_close_notify(&mut self.output.sealed) {
      let error = self.error(ErrorKind::Tls).with_source(error);
      self.write_error.get_or_insert(error);
    }
  }

  /// Opens nothing from now on, and gives away what is left of the input. `None` if that was done
  /// before.
  pub(crate) fn discard(&mut self) -> Option<Rest> {
    self.io.take()?;
    self.filled = 0;
    let input = mem::take(&mut self.input);
    Some(Rest {
      window: input.window,
      has_ended: input.has_ended,
      error: self.read_error.take().filter(|_| self.has_lost_input),
    })
  }

  /// Ends the connection: what waits is thrown away, and not a byte more goes out.
  ///
  /// The counts stay as they are: `exposed` is what the peer may have read until now, also if that is
  /// less than was taken.
  pub(crate) fn abort(&mut self) {
    self.io = None;
    self.input = Input::default();
    self.filled = 0;
    self.output.sealed = Vec::new();
    (self.output.sent, self.output.counted) = (0, 0);
    self.protocol_flush = false;
    self.writer_waker = None;
    self.reader_waker = None;
    let error = self.error(ErrorKind::Closed);
    self.read_error = Some(error.clone());
    self.write_error = Some(error);
  }

  /// Gives the thread's memory back.
  pub(crate) fn settle(&mut self) {
    self.input.settle();
    if self.output.sealed.is_empty() {
      buffers::give_back(mem::take(&mut self.output.sealed));
    }
  }

  pub(crate) fn is_handshaking(&self) -> bool {
    self.io.as_ref().is_some_and(RecordIo::is_handshaking)
  }

  /// The handshake is over: [`Next::Established`] has come, and nothing waits.
  pub(crate) fn begin(&mut self) {
    self.is_open = true;
    self.protocol_flush = false;
    self.writer_waker = None;
    self.reader_waker = None;
  }

  /// Whether `poll_open` should flush the transport after an [`open`](Self::open) step.
  ///
  /// During the handshake every flight (and a buffered transport) is flushed before waiting for
  /// the peer. Once open, any record queued by `open` itself (a key update or alert) is flushed
  /// here.
  pub(super) fn should_flush_on_read(&self, is_read: bool, is_err: bool) -> bool {
    if self.is_open {
      self.protocol_flush
    } else {
      !self.unsent().is_empty() || is_read || is_err
    }
  }

  /// Returns a combined waker when the other direction waits with a distinct task waker; returns
  /// `None` when the caller's own waker can be handed directly to the transport without allocation.
  #[inline]
  pub(super) fn transport_write_waker(&self, who: WriteWaiter, current: &Waker) -> Option<Waker> {
    let other = match who {
      WriteWaiter::Writer => self.reader_waker.as_ref(),
      WriteWaiter::Reader => self.writer_waker.as_ref(),
    };
    match other {
      Some(other) if !other.will_wake(current) => Some(Waker::from(Arc::new(BothWakers(
        current.clone(),
        other.clone(),
      )))),
      _ => None,
    }
  }

  #[inline]
  pub(super) fn record_write_pending(&mut self, who: WriteWaiter, waker: &Waker) {
    let slot = match who {
      WriteWaiter::Writer => &mut self.writer_waker,
      WriteWaiter::Reader => &mut self.reader_waker,
    };
    match slot {
      Some(saved) => saved.clone_from(waker),
      None => *slot = Some(waker.clone()),
    }
  }

  #[inline]
  pub(super) fn finish_write_flush(&mut self, who: WriteWaiter) {
    self.protocol_flush = false;
    if self.reader_waker.is_some() {
      self.reader_waker = None;
    }
    let writer = self.writer_waker.take();
    if matches!(who, WriteWaiter::Reader)
      && let Some(waker) = writer
    {
      waker.wake();
    }
  }

  #[inline]
  pub(super) fn finish_write_partial(&mut self) {
    if self.writer_waker.is_some() {
      self.writer_waker = None;
    }
    if self.protocol_flush
      && let Some(waker) = self.reader_waker.take()
    {
      waker.wake();
    }
  }

  pub(super) fn fail_write_waiters(&mut self, who: WriteWaiter) {
    self.protocol_flush = false;
    let writer = self.writer_waker.take();
    let reader = self.reader_waker.take();
    let other = match who {
      WriteWaiter::Writer => reader,
      WriteWaiter::Reader => writer,
    };
    if let Some(waker) = other {
      waker.wake();
    }
  }

  /// `None` once nothing is opened any more.
  pub(crate) const fn record_io(&self) -> Option<&RecordIo> {
    self.io.as_ref()
  }

  /// How much plaintext one full record carries, if the cipher suite is known.
  pub(crate) fn record_plaintext(&self) -> Option<NonZeroUsize> {
    NonZeroUsize::new(self.io.as_ref()?.record_plaintext_limit()?)
  }

  pub(crate) const fn progress(&self) -> Progress {
    self.output.progress
  }

  /// Until the handshake is over no request has gone out, so another connection may carry it.
  pub(super) fn error(&self, kind: ErrorKind) -> Error {
    let class = if self.is_open {
      RetryClass::Unknown
    } else {
      RetryClass::Unprocessed
    };
    Error::new(kind, class)
  }

  /// A handshake that the transport ends has failed like any other.
  fn transport_error(&self, error: io::Error) -> Error {
    let kind = if self.is_open {
      transport_kind(error.kind())
    } else {
      ErrorKind::Tls
    };
    self.error(kind).with_source(error)
  }

  fn fail_read(&mut self, kind: ErrorKind) -> Error {
    let error = self.error(kind);
    self.read_error.insert(error).clone()
  }

  fn fail_write(&mut self, kind: ErrorKind) -> Error {
    let error = self.error(kind);
    self.write_error.insert(error).clone()
  }
}

impl fmt::Debug for Layer {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Layer")
      .field("io", &self.io)
      .field("window", &self.input.window)
      .field("filled", &self.filled)
      .field("input_end", &self.input_end)
      .field("waiting", &self.unsent().len())
      .field("progress", &self.output.progress)
      .field("read_failed", &self.read_error.is_some())
      .field("write_failed", &self.write_error.is_some())
      .field("is_closed", &self.is_closed)
      .field("is_open", &self.is_open)
      .finish()
  }
}

/// What a failure of the transport is for its stream.
fn transport_kind(kind: io::ErrorKind) -> ErrorKind {
  match kind {
    io::ErrorKind::ConnectionReset
    | io::ErrorKind::ConnectionAborted
    | io::ErrorKind::BrokenPipe
    | io::ErrorKind::NotConnected
    | io::ErrorKind::UnexpectedEof
    | io::ErrorKind::WriteZero => ErrorKind::Closed,
    _ => ErrorKind::Io,
  }
}

fn as_count(len: usize) -> u64 {
  u64::try_from(len).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
