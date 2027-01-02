//! Blocking HTTP/1.1 client connection driver (`H1Connection` and `Conn`).
//!
//! Drives the same Sans-I/O [`engine::ClientConnection`] and [`Output`] as the async driver over
//! [`fulmar_net::blocking::NetStream`], with no async runtime, no waker, and no round cap.

use super::body::{BodyReader, BodyStream, SendBody};
use crate::{
  common::{
    DIRECT_CHUNK_MIN, HandleOutcome, MAX_SPOILED_READS, RESERVED_FIELDS, earlier_instant,
    encode_request_head, handle_engine_step, resolve_connect_info, stage_body_error,
  },
  engine::{self, ClientEvent, FieldList},
  options::ClientOptions,
  output::{Output, StageError},
};
use fulmar_net::{Parking, blocking::NetStream};
use fulmar_proto::{
  Body, BodyLength, BodyParts, Bytes, ConnectInfo, Error, ErrorKind, Fields, InputEnd, Phase,
  Request, RequestHead, RequestOptions, Response, ResponseHead, RetryClass,
};
use std::{
  fmt, io, mem,
  sync::Arc,
  time::{Duration, Instant},
};

/// Maximum write wait slice while a request body is being uploaded so early responses and full
/// duplex traffic are checked after every batch.
const BODY_WRITE_SLICE: Duration = Duration::from_millis(50);

/// Chunk size read from a synchronous [`SendBody::Reader`] per pull.
const READER_CHUNK: usize = 16 * 1024;

/// Return type of [`H1Connection::send_request`] on failure: the error together with the original
/// request whenever it can still be sent again.
type SendFailure = (Error, Option<Box<Request<SendBody>>>);

/// A blocking HTTP/1.1 client connection as a connection pool holds it.
///
/// Stored behind one pointer (`Box`). `H` is where the connection returns when an exchange ends
/// cleanly.
pub struct H1Connection<H> {
  inner: Box<Conn<H>>,
}

impl<H> H1Connection<H> {
  /// Wraps a dialled blocking [`NetStream`] in an HTTP/1.1 client connection using `options`.
  pub fn new(stream: NetStream, options: &ClientOptions) -> Self {
    Self {
      inner: Box::new(Conn::new(stream, options)),
    }
  }

  /// Looks without waiting: returns `true` if the peer has closed, failed, or sent bytes that
  /// nobody asked for.
  pub fn is_spoiled(&mut self) -> bool {
    self.inner.is_spoiled()
  }
}

impl<H: Parking<Self>> H1Connection<H> {
  /// Sends `request` on this connection and returns the final response head together with a
  /// [`BodyReader`] owning the connection.
  ///
  /// Gives the request back with the error if the body was known or nothing of a reader was used.
  /// `total` bounds the whole exchange, including reading the response body.
  ///
  /// A final response can come before the request is completely sent. With `Connection: close` it
  /// discards the remaining request body at once. Otherwise the upload goes on while the response
  /// body is read, and what is left at its end is discarded. Neither is an error, and the server may
  /// have only a part of the request body.
  pub fn send_request(
    self,
    home: H,
    request: Request<SendBody>,
    total: Option<Instant>,
  ) -> Result<Response<BodyReader>, SendFailure> {
    let mut conn = self.inner.begin(home, request, total)?;
    match conn.pump(Goal::Head) {
      PumpExit::Response(head) => conn.finish_response_head(head),
      PumpExit::Err(err) => {
        let recovered = conn.take_recoverable_request();
        Err((err, recovered))
      }
      PumpExit::Direct(_) | PumpExit::End => {
        let recovered = conn.take_recoverable_request();
        let err = Error::new(ErrorKind::Protocol, conn.engine.retry_class());
        Err((err, recovered))
      }
    }
  }
}

impl<H> fmt::Debug for H1Connection<H> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("H1Connection")
      .field("inner", &self.inner)
      .finish()
  }
}

/// Outbound request body state during a blocking exchange.
enum Sending {
  Known {
    data: Bytes,
    trailers: Option<Fields>,
  },
  Reader {
    reader: Box<dyn io::Read + Send>,
    length: BodyLength,
    used: bool,
  },
}

/// Saved request components for handing back an unconsumed request on failure.
enum SavedRequest {
  Known {
    head: RequestHead,
    options: RequestOptions,
    data: Bytes,
    trailers: Option<Fields>,
  },
  Reader {
    head: RequestHead,
    options: RequestOptions,
  },
}

/// What a single pump call is driving toward.
enum Goal<'a> {
  Head,
  Direct(&'a mut [u8]),
}

/// Outcome of one [`Conn::pump`] call.
enum PumpExit {
  Response(ResponseHead),
  Direct(usize),
  End,
  Err(Error),
}

/// Single-owner blocking HTTP/1.1 connection state behind [`H1Connection`]'s `Box`.
struct Conn<H> {
  engine: engine::ClientConnection,
  io: Option<NetStream>,
  output: Output,
  info: Arc<ConnectInfo>,
  send_high_water: usize,
  max_drain: u64,
  forward_proxy: bool,
  proxy_authorization: Option<Bytes>,
  // Current exchange state:
  sending: Option<Sending>,
  saved: Option<SavedRequest>,
  mark: u64,
  failed: Option<Error>,
  unflushed: bool,
  final_head: bool,
  has_request_body: bool,
  lent: usize,
  to_come: BodyLength,
  trailers: Option<Fields>,
  total: Option<Instant>,
  home: Option<H>,
}

impl<H> Conn<H> {
  fn new(stream: NetStream, options: &ClientOptions) -> Self {
    let info = resolve_connect_info(stream.info());
    let limits = options.limits();
    let timeouts = options.timeouts();
    Self {
      engine: engine::ClientConnection::new(limits, timeouts),
      io: Some(stream),
      output: Output::new(),
      info,
      send_high_water: limits.send_high_water().max(1),
      max_drain: limits.max_drain_bytes(),
      forward_proxy: options.is_forward_proxy(),
      proxy_authorization: options.proxy_authorization(),
      sending: None,
      saved: None,
      mark: 0,
      failed: None,
      unflushed: false,
      final_head: false,
      has_request_body: false,
      lent: 0,
      to_come: BodyLength::Exact(0),
      trailers: None,
      total: None,
      home: None,
    }
  }

  fn clear_exchange(&mut self) {
    self.sending = None;
    self.saved = None;
    self.mark = 0;
    self.failed = None;
    self.unflushed = false;
    self.final_head = false;
    self.has_request_body = false;
    self.lent = 0;
    self.to_come = BodyLength::Exact(0);
    self.trailers = None;
    self.total = None;
  }

  fn take_recoverable_request(&mut self) -> Option<Box<Request<SendBody>>> {
    match self.saved.take()? {
      SavedRequest::Known {
        head,
        options,
        data,
        trailers,
      } => {
        let body = match trailers {
          Some(trailers) => Body::full_with_trailers(data, trailers),
          None => Body::full(data),
        };
        Some(Box::new(Request::from_parts(
          head,
          SendBody::Known(body),
          options,
        )))
      }
      SavedRequest::Reader { head, options } => {
        if let Some(Sending::Reader { used: false, .. }) = self.sending
          && let Some(Sending::Reader { reader, length, .. }) = self.sending.take()
        {
          return Some(Box::new(Request::from_parts(
            head,
            SendBody::Reader(reader, length),
            options,
          )));
        }
        None
      }
    }
  }

  /// Looks without waiting: returns `true` if the idle connection has closed, failed, or received
  /// unsolicited bytes.
  fn is_spoiled(&mut self) -> bool {
    let Self { engine, io, .. } = self;
    let Some(io) = io.as_mut() else {
      return true;
    };
    if !engine.is_reusable() {
      io.settle();
      return true;
    }

    let now = Instant::now();
    let mut reads = 0u8;

    loop {
      if !io.filled().is_empty() {
        let handled = engine
          .handle(now, io.filled())
          .map(|step| (step.consumed(), step.into_event().is_some()));
        match handled {
          Ok((consumed, has_event)) => {
            io.consume(consumed);
            if has_event || !io.filled().is_empty() {
              io.settle();
              return true;
            }
          }
          Err(_) => {
            io.settle();
            return true;
          }
        }
      }

      // Past deadline performs one nonblocking look and restores blocking mode on exit.
      match io.fill(usize::MAX, Some(now)) {
        Ok(None) => {
          io.settle();
          return false;
        }
        Ok(Some(0)) => {
          engine.handle_eof(now, io.input_end().unwrap_or(InputEnd::Clean));
          io.settle();
          return true;
        }
        Ok(Some(_)) => {
          reads = reads.saturating_add(1);
          if reads > MAX_SPOILED_READS {
            io.settle();
            return true;
          }
        }
        Err(_) => {
          engine.handle_failed(now, false);
          io.settle();
          return true;
        }
      }
    }
  }

  /// Drives outbound sending, inbound parsing, and timeouts synchronously until `goal` finishes.
  ///
  /// One thread serves both directions, and three rules keep them out of each other's way:
  ///
  /// 1. **The answer goes first.** What is here of it, its end included, is handed out before
  ///    anything is done for the upload. If a read call finds nothing to hand out, the upload has
  ///    its turn, but the first write takes only what fits into the socket at once.
  /// 2. **The upload's reader is asked for more only when all before it is out,** the request's head
  ///    included: it may block for as long as it likes, and this thread with it.
  /// 3. **The final head decides whether the upload goes on.** If the engine has cancelled it, what
  ///    waits here is thrown away and nothing more is written. Only records that TLS has sealed
  ///    already may still leave with a read. An upload that goes on ends with the answer.
  fn pump(&mut self, mut goal: Goal<'_>) -> PumpExit {
    let Self {
      engine,
      io,
      output,
      send_high_water,
      sending,
      mark,
      failed,
      unflushed,
      final_head,
      has_request_body,
      lent,
      to_come,
      trailers,
      total,
      ..
    } = self;

    let Some(io) = io.as_mut() else {
      return PumpExit::Err(Error::new(ErrorKind::Closed, engine.retry_class()));
    };

    let is_body_goal = matches!(goal, Goal::Direct(_));
    if is_body_goal {
      let now = Instant::now();
      if let Some(total_at) = *total
        && total_at <= now
      {
        let class = if io.progress().exposed() > *mark {
          RetryClass::Unknown
        } else {
          RetryClass::Unprocessed
        };
        let err = Error::new(ErrorKind::Timeout(Phase::Total), class);
        if failed.is_none() {
          *failed = Some(err.clone());
        }
        output.settle();
        io.settle();
        return PumpExit::Err(err);
      }
      engine.want_body(now);
    }

    let mut is_first_write = is_body_goal;
    let mut just_read = is_body_goal;

    let exit = loop {
      let now = Instant::now();
      let only_reads = mem::take(&mut just_read);

      if !only_reads {
        // 0. Request body.
        if sending.is_some() && failed.is_none() {
          let coalesce = !cfg!(unix) && io.record_plaintext().is_none();
          match sending.as_mut() {
            Some(Sending::Known {
              data,
              trailers: req_trailers,
            }) => {
              let mut stage_err = None;
              while engine.may_send_body() && output.len() < *send_high_water {
                if !data.is_empty() {
                  let take = data.len().min((*send_high_water).max(1));
                  let piece = data.split_to(take);
                  let piece_len = u64::try_from(piece.len()).unwrap_or(u64::MAX);
                  if let Err(err) =
                    output.frame_and_push(piece, coalesce, |buf| engine.frame_data(piece_len, buf))
                  {
                    stage_err = Some(stage_body_error(err, engine.retry_class()));
                    break;
                  }
                  if engine.body_is_full() {
                    if let Err(err) =
                      output.write_with(|buf| engine.finish(now, FieldList::default(), buf))
                    {
                      stage_err = Some(stage_body_error(err, engine.retry_class()));
                      break;
                    }
                    *sending = None;
                    break;
                  }
                } else {
                  let list = req_trailers
                    .as_ref()
                    .map_or(FieldList::default(), FieldList::from);
                  if let Err(err) = output.write_with(|buf| engine.finish(now, list, buf)) {
                    stage_err = Some(stage_body_error(err, engine.retry_class()));
                    break;
                  }
                  *sending = None;
                  break;
                }
              }
              if let Some(err) = stage_err {
                break PumpExit::Err(err);
              }
            }
            Some(Sending::Reader {
              reader,
              length,
              used,
            }) => {
              if matches!(length, BodyLength::Exact(0)) {
                if let Err(err) =
                  output.write_with(|buf| engine.finish(now, FieldList::default(), buf))
                {
                  break PumpExit::Err(stage_body_error(err, engine.retry_class()));
                }
                *sending = None;
              } else {
                let is_all_out = output.is_empty() && io.waiting() == 0 && !*unflushed;
                if is_all_out && engine.may_send_body() {
                  *used = true;
                  let max_read = match engine.body_left() {
                    Some(left) => usize::try_from(left)
                      .unwrap_or(READER_CHUNK)
                      .min(READER_CHUNK),
                    None => READER_CHUNK,
                  };
                  match read_reader_chunk(reader.as_mut(), max_read) {
                    Err(err) => {
                      break PumpExit::Err(
                        Error::new(ErrorKind::BodySource, engine.retry_class()).with_source(err),
                      );
                    }
                    Ok(Some(piece)) => {
                      let piece_len = u64::try_from(piece.len()).unwrap_or(u64::MAX);
                      if let Err(err) = output
                        .frame_and_push(piece, coalesce, |buf| engine.frame_data(piece_len, buf))
                      {
                        break PumpExit::Err(stage_body_error(err, engine.retry_class()));
                      }
                      if engine.body_is_full() {
                        if let Err(err) =
                          output.write_with(|buf| engine.finish(now, FieldList::default(), buf))
                        {
                          break PumpExit::Err(stage_body_error(err, engine.retry_class()));
                        }
                        *sending = None;
                      }
                    }
                    Ok(None) => {
                      if let Err(err) =
                        output.write_with(|buf| engine.finish(now, FieldList::default(), buf))
                      {
                        break PumpExit::Err(stage_body_error(err, engine.retry_class()));
                      }
                      *sending = None;
                    }
                  }
                }
              }
            }
            None => {}
          }
        }

        // 1. Output.
        if failed.is_none()
          && !engine.upload_cancelled()
          && (!output.is_empty() || io.waiting() > 0 || *unflushed)
        {
          let wire_before = io.progress().wire();
          let mut write_err: Option<Error> = None;
          let deadline = earlier_instant(engine.deadline(), *total);
          // While a request body is on its way, cap each write wait to 50 ms so an early answer or
          // duplex response is heard promptly instead of blocking for the whole write timeout.
          let write_until = if mem::take(&mut is_first_write) {
            Some(now)
          } else if *has_request_body {
            earlier_instant(Instant::now().checked_add(BODY_WRITE_SLICE), deadline)
          } else {
            deadline
          };

          if !output.is_empty() {
            match output.write_blocking(io, write_until) {
              Ok(None) => {}
              Ok(Some(n)) => {
                if n > 0 {
                  *unflushed = true;
                }
              }
              Err(err) => {
                write_err = Some(err);
              }
            }
          }

          if write_err.is_none() && (*unflushed || io.waiting() > 0) {
            match io.flush(write_until) {
              Ok(None) => {}
              Ok(Some(())) => {
                *unflushed = false;
              }
              Err(err) => {
                write_err = Some(err);
              }
            }
          }

          let progress = io.progress();
          let sent =
            usize::try_from(progress.wire().saturating_sub(wire_before)).unwrap_or(usize::MAX);
          // When a write fails behind the final head, nothing more will be sent: tell the engine
          // `left = 0` so the `write` clock stops and does not kill an ongoing response body read.
          let left = if write_err.is_some() && *final_head {
            0
          } else {
            output.len().saturating_add(io.waiting())
          };
          let exposed = progress.exposed() > *mark;
          engine.handle_sent(Instant::now(), sent, left, exposed);

          if let Some(err) = write_err {
            *failed = Some(err);
            output.clear();
            let keep_for_recovery =
              !*final_head && matches!(sending, Some(Sending::Reader { used: false, .. }));
            if !keep_for_recovery {
              *sending = None;
            }
          }
        }
      }

      // 2. Input.
      if *lent > 0
        && let Goal::Direct(into) = &mut goal
      {
        let take = (*lent).min(into.len());
        if let (Some(src), Some(dst)) = (io.filled().get(..take), into.get_mut(..take)) {
          dst.copy_from_slice(src);
        }
        io.consume(take);
        *lent = lent.saturating_sub(take);
        if let BodyLength::Exact(rem) = to_come {
          *rem = rem.saturating_sub(u64::try_from(take).unwrap_or(u64::MAX));
        }
        engine.body_paused();
        break PumpExit::Direct(take);
      }

      match handle_engine_step(engine, Instant::now(), io.filled(), trailers) {
        HandleOutcome::Fault(err) => break PumpExit::Err(err),
        HandleOutcome::Response {
          consumed,
          length,
          head,
        } => {
          io.consume(consumed);
          *final_head = true;
          *to_come = length;
          if engine.upload_cancelled() {
            *sending = None;
            output.clear();
            *unflushed = false;
          }
          break match head {
            Ok(head) => PumpExit::Response(head),
            Err(kind) => PumpExit::Err(Error::new(kind, engine.retry_class())),
          };
        }
        HandleOutcome::Data { prefix, data_len } => {
          io.consume(prefix);
          *lent = data_len;
          just_read = true;
          continue;
        }
        HandleOutcome::Trailer { consumed, err } => {
          io.consume(consumed);
          if let Some(kind) = err {
            break PumpExit::Err(Error::new(kind, engine.retry_class()));
          }
          just_read = true;
          continue;
        }
        HandleOutcome::Interim { consumed } => {
          io.consume(consumed);
          just_read = !io.filled().is_empty();
          continue;
        }
        HandleOutcome::End { consumed } => {
          io.consume(consumed);
          *to_come = BodyLength::Exact(0);
          break PumpExit::End;
        }
        HandleOutcome::Switched { consumed, .. } => {
          io.consume(consumed);
          break PumpExit::Err(Error::new(ErrorKind::Protocol, engine.retry_class()));
        }
        HandleOutcome::NeedMore { consumed } => {
          io.consume(consumed);
          if consumed == 0 && io.input_end().is_some() {
            break PumpExit::Err(Error::new(ErrorKind::Internal, engine.retry_class()));
          }

          let wants_write = failed.is_none()
            && !engine.upload_cancelled()
            && (!output.is_empty()
              || io.waiting() > 0
              || *unflushed
              || (sending.is_some() && engine.may_send_body()));
          // The window may hold no more than a chunk's line end, and the next chunk may be here
          // already. The upload has its turn before that.
          if only_reads && wants_write && is_first_write {
            continue;
          }

          if engine.wants_read() {
            let deadline = earlier_instant(engine.deadline(), *total);
            let read_until = if wants_write || (!*final_head && failed.is_some()) {
              Some(Instant::now())
            } else {
              deadline
            };

            let window_empty = io.filled().is_empty();
            let can_direct = window_empty && io.reads_directly();
            let direct_limit = if can_direct
              && let Goal::Direct(into) = &goal
              && !into.is_empty()
              && let Some(n) = engine.readable_directly()
              && (n >= DIRECT_CHUNK_MIN || matches!(to_come, BodyLength::Exact(_)))
            {
              Some(usize::try_from(n).unwrap_or(usize::MAX).min(into.len()))
            } else {
              None
            };

            if let Some(limit) = direct_limit
              && let Goal::Direct(into) = &mut goal
            {
              let dst = into.get_mut(..limit).unwrap_or_default();
              match io.read(dst, read_until) {
                Ok(Some(0)) => {
                  engine.handle_eof(Instant::now(), io.input_end().unwrap_or(InputEnd::Clean));
                  just_read = true;
                  continue;
                }
                Ok(Some(read)) => {
                  let now = Instant::now();
                  let mut offset = 0usize;
                  let mut direct_err = None;
                  while offset < read {
                    let slice = dst.get(offset..read).unwrap_or_default();
                    match engine.handle(now, slice) {
                      Err(fault) => {
                        direct_err = Some(Error::from(fault));
                        break;
                      }
                      Ok(step) => {
                        let used = step.consumed();
                        match step.into_event() {
                          Some(ClientEvent::Data(data)) if used > 0 && data.len() == used => {
                            offset = offset.saturating_add(used);
                          }
                          _ => {
                            direct_err =
                              Some(Error::new(ErrorKind::Internal, engine.retry_class()));
                            break;
                          }
                        }
                      }
                    }
                  }
                  if let Some(err) = direct_err {
                    break PumpExit::Err(err);
                  }
                  if let BodyLength::Exact(rem) = to_come {
                    *rem = rem.saturating_sub(u64::try_from(read).unwrap_or(u64::MAX));
                  }
                  engine.body_paused();
                  break PumpExit::Direct(read);
                }
                Err(err) => {
                  engine.handle_failed(Instant::now(), io.progress().exposed() > *mark);
                  break PumpExit::Err(
                    Error::new(err.kind(), engine.retry_class()).with_source(err),
                  );
                }
                Ok(None) => {}
              }
            } else {
              let fill = if cfg!(windows)
                && engine.awaiting_continue()
                && let Some(deadline) = read_until
              {
                fill_without_rcvtimeo(io, deadline)
              } else {
                io.fill(usize::MAX, read_until)
              };
              // A read over TLS flushes first, so the request may have gone out in it. A failure
              // can be judged before the next write reports that.
              engine.note_exposed(io.progress().exposed() > *mark);
              match fill {
                Ok(Some(0)) => {
                  engine.handle_eof(Instant::now(), io.input_end().unwrap_or(InputEnd::Clean));
                  just_read = true;
                  continue;
                }
                Ok(Some(_)) => {
                  // Process newly arrived bytes immediately before checking timeouts so an answer
                  // arriving in the last millisecond is never timed out.
                  just_read = true;
                  continue;
                }
                Err(err) => {
                  engine.handle_failed(Instant::now(), io.progress().exposed() > *mark);
                  break PumpExit::Err(
                    Error::new(err.kind(), engine.retry_class()).with_source(err),
                  );
                }
                Ok(None) => {
                  if !*final_head && let Some(write_err) = failed.clone() {
                    engine.handle_failed(Instant::now(), io.progress().exposed() > *mark);
                    break PumpExit::Err(
                      Error::new(write_err.kind(), engine.retry_class()).with_source(write_err),
                    );
                  }
                }
              }
            }
          } else if !*final_head && let Some(write_err) = failed.clone() {
            engine.handle_failed(Instant::now(), io.progress().exposed() > *mark);
            break PumpExit::Err(
              Error::new(write_err.kind(), engine.retry_class()).with_source(write_err),
            );
          }

          // The `write` clock may be over only because nobody has tried to write for so long.
          if only_reads && wants_write {
            continue;
          }
        }
      }

      // 3. Time.
      let deadline = earlier_instant(engine.deadline(), *total);
      if let Some(d) = deadline {
        let now = Instant::now();
        if d <= now {
          if let Some(total_at) = *total
            && total_at <= now
          {
            let class = if io.progress().exposed() > *mark {
              RetryClass::Unknown
            } else {
              RetryClass::Unprocessed
            };
            break PumpExit::Err(Error::new(ErrorKind::Timeout(Phase::Total), class));
          }
          match engine.handle_timeout(now.max(d)) {
            Some(Phase::Continue) => {
              continue;
            }
            Some(phase) => {
              break PumpExit::Err(Error::new(ErrorKind::Timeout(phase), engine.retry_class()));
            }
            None => {}
          }
        }
      }
    };

    // Latch terminal body errors so a subsequent `abandon` never drains and parks.
    if let PumpExit::Err(ref err) = exit
      && is_body_goal
      && failed.is_none()
    {
      *failed = Some(err.clone());
    }

    output.settle();
    let handed_out = matches!(exit, PumpExit::Response(_) | PumpExit::Direct(_));
    if !handed_out || io.filled().is_empty() {
      io.settle();
    }

    exit
  }
}

impl<H: Parking<H1Connection<H>>> Conn<H> {
  /// The single place that parks a blocking connection back into its [`Parking`] home.
  fn park(mut self: Box<Self>) {
    self.output.settle();
    if let Some(io) = self.io.as_mut() {
      io.settle();
    }
    self.clear_exchange();
    if let Some(home) = self.home.take() {
      home.park(H1Connection { inner: self }, None);
    }
  }

  /// Parks the connection if all reuse conditions hold; otherwise drops (closes) it.
  fn complete_exchange(self: Box<Self>) {
    let reusable = self.engine.is_reusable()
      && self.failed.is_none()
      && !self.unflushed
      && self.output.is_empty()
      && self.sending.is_none()
      && self.io.as_ref().is_some_and(|io| io.waiting() == 0);
    if reusable {
      self.park();
    }
  }

  /// Validates the request, checks for unsolicited buffered bytes, and encodes the request head.
  fn begin(
    mut self: Box<Self>,
    home: H,
    request: Request<SendBody>,
    total: Option<Instant>,
  ) -> Result<Box<Self>, SendFailure> {
    self.home = Some(home);
    self.clear_exchange();
    self.total = total;

    if let Some(total_at) = total
      && Instant::now() >= total_at
    {
      self.park();
      return Err((
        Error::new(ErrorKind::Timeout(Phase::Total), RetryClass::Unprocessed),
        Some(Box::new(request)),
      ));
    }

    let has_reserved = RESERVED_FIELDS
      .iter()
      .any(|name| request.head().fields().contains(name));
    if has_reserved || request.head().protocol().is_some() {
      self.park();
      return Err((
        Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed),
        Some(Box::new(request)),
      ));
    }

    let (head, send_body, options) = request.into_parts();

    // Refuse async channels or stream sources inside `SendBody::Known`.
    let parsed_body = match send_body {
      SendBody::Known(body) => match body.into_parts() {
        BodyParts::Known { data, trailers } => ParsedBody::Known { data, trailers },
        other => {
          let rebuilt = Body::from(other);
          let req = Request::from_parts(head, SendBody::Known(rebuilt), options);
          self.park();
          return Err((
            Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed),
            Some(Box::new(req)),
          ));
        }
      },
      SendBody::Reader(reader, length) => ParsedBody::Reader { reader, length },
    };

    // Bytes already in the receive window came before this request.
    let io_state = self
      .io
      .as_mut()
      .map(|io| (!io.filled().is_empty(), io.progress().taken()));
    let Some((has_buffered, taken)) = io_state else {
      let req = parsed_body.into_request(head, options);
      return Err((
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        Some(Box::new(req)),
      ));
    };
    if has_buffered {
      let req = parsed_body.into_request(head, options);
      drop(self);
      return Err((
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        Some(Box::new(req)),
      ));
    }

    self.mark = taken;
    let now = Instant::now();

    let (body_len, has_trailers, has_request_body, sending, saved) = match parsed_body {
      ParsedBody::Known { data, trailers } => {
        let len = BodyLength::Exact(u64::try_from(data.len()).unwrap_or(u64::MAX));
        let has_t = trailers.as_ref().is_some_and(|t| !t.is_empty());
        let has_body = !data.is_empty() || has_t;
        let saved = SavedRequest::Known {
          head,
          options,
          data: data.clone(),
          trailers: trailers.clone(),
        };
        let sending = if has_body {
          Some(Sending::Known { data, trailers })
        } else {
          None
        };
        (len, has_t, has_body, sending, saved)
      }
      ParsedBody::Reader { reader, length } => {
        let has_body = !matches!(length, BodyLength::Exact(0));
        let saved = SavedRequest::Reader { head, options };
        let sending = Some(Sending::Reader {
          reader,
          length,
          used: false,
        });
        (length, false, has_body, sending, saved)
      }
    };

    self.has_request_body = has_request_body;
    self.sending = sending;
    self.saved = Some(saved);

    let stage_result = {
      let Self {
        engine,
        output,
        saved,
        forward_proxy,
        proxy_authorization,
        ..
      } = &mut *self;
      let (head_ref, options_ref) = match saved.as_ref() {
        Some(SavedRequest::Known { head, options, .. })
        | Some(SavedRequest::Reader { head, options }) => (head, options),
        None => {
          return Err((
            Error::new(ErrorKind::Internal, RetryClass::Unprocessed),
            None,
          ));
        }
      };

      encode_request_head(
        engine,
        output,
        now,
        head_ref,
        options_ref,
        body_len,
        has_trailers,
        *forward_proxy,
        proxy_authorization.as_ref().map(Bytes::as_slice),
      )
    };

    if let Err(err) = stage_result {
      let recovered = self.take_recoverable_request();
      self.park();
      let error = match err {
        StageError::NoMemory => Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed),
        StageError::Refused(h1_err) => {
          Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed).with_source(h1_err)
        }
      };
      return Err((error, recovered));
    }

    Ok(self)
  }

  /// Finalizes an exchange after receiving a final response head, parking or closing bodiless
  /// responses before returning the [`Response`].
  fn finish_response_head(
    mut self: Box<Self>,
    head: ResponseHead,
  ) -> Result<Response<BodyReader>, SendFailure> {
    if self.failed.is_some() {
      self.sending = None;
    }

    if self.to_come == BodyLength::Exact(0) {
      let now = Instant::now();
      let end_res = {
        let Some(io) = self.io.as_mut() else {
          let recovered = self.take_recoverable_request();
          return Err((
            Error::new(ErrorKind::Closed, self.engine.retry_class()),
            recovered,
          ));
        };
        let handled = self.engine.handle(now, io.filled()).map(|step| {
          (
            step.consumed(),
            matches!(step.into_event(), Some(ClientEvent::End)),
          )
        });
        match handled {
          Ok((consumed, is_end)) => {
            io.consume(consumed);
            Ok(is_end)
          }
          Err(fault) => Err(Error::from(fault)),
        }
      };

      match end_res {
        Ok(true) => {
          self.saved = None;
          let info = Arc::clone(&self.info);
          self.complete_exchange();
          return Ok(Response::from_parts(head, BodyReader::empty(), Some(info)));
        }
        Ok(false) => {
          self.saved = None;
          let info = Arc::clone(&self.info);
          let body = BodyReader::__from_source(self);
          return Ok(Response::from_parts(head, body, Some(info)));
        }
        Err(err) => {
          let recovered = self.take_recoverable_request();
          return Err((err, recovered));
        }
      }
    }

    self.saved = None;
    let info = Arc::clone(&self.info);
    let body = BodyReader::__from_source(self);
    Ok(Response::from_parts(head, body, Some(info)))
  }
}

/// The single place that closes a blocking client connection.
///
/// Aborts the stream if sealed bytes still wait (otherwise sends the closure alert and FIN without
/// blocking), drops the stream first, and then drops `home`.
impl<H> Drop for Conn<H> {
  fn drop(&mut self) {
    if let Some(mut io) = self.io.take() {
      if io.waiting() > 0 {
        io.abort();
      } else {
        io.close();
      }
      drop(io);
    }
    drop(self.home.take());
  }
}

impl<H: Parking<H1Connection<H>>> BodyStream for Conn<H> {
  fn read_bytes(&mut self, into: &mut [u8]) -> Result<usize, Error> {
    if into.is_empty() {
      return Ok(0);
    }
    match self.pump(Goal::Direct(into)) {
      PumpExit::Direct(n) => Ok(n),
      PumpExit::End => Ok(0),
      PumpExit::Err(err) => Err(err),
      PumpExit::Response(_) => Err(Error::new(ErrorKind::Internal, self.engine.retry_class())),
    }
  }

  fn length(&self) -> BodyLength {
    self.to_come
  }

  fn trailers(&mut self) -> Option<Fields> {
    self.trailers.take()
  }

  fn complete(self: Box<Self>) {
    self.complete_exchange();
  }

  fn abandon(mut self: Box<Self>) {
    if self.failed.is_some()
      || self.unflushed
      || !self.output.is_empty()
      || self.sending.is_some()
      || self.home.is_none()
      || self.io.as_ref().is_none_or(|io| io.waiting() > 0)
    {
      return;
    }

    let now = Instant::now();
    self.engine.want_body(now);
    let mut budget = self.max_drain;

    loop {
      enum DrainStep {
        End,
        Continue,
        Stop,
      }

      let step = {
        let Some(io) = self.io.as_mut() else {
          return;
        };
        if self.lent > 0 {
          let lent_u64 = u64::try_from(self.lent).unwrap_or(u64::MAX);
          if lent_u64 > budget {
            return;
          }
          io.consume(self.lent);
          budget = budget.saturating_sub(lent_u64);
          self.lent = 0;
          DrainStep::Continue
        } else {
          enum HandleDrain {
            End(usize),
            Consume(usize),
            NeedMore(usize),
            Stop,
          }
          let handled = match self.engine.handle(now, io.filled()) {
            Err(_) => HandleDrain::Stop,
            Ok(step) => {
              let consumed = step.consumed();
              match step.into_event() {
                Some(ClientEvent::End) => HandleDrain::End(consumed),
                Some(ClientEvent::Data(_)) | Some(ClientEvent::Trailer(_)) => {
                  HandleDrain::Consume(consumed)
                }
                Some(_) => HandleDrain::Stop,
                None => HandleDrain::NeedMore(consumed),
              }
            }
          };
          match handled {
            HandleDrain::End(consumed) => {
              io.consume(consumed);
              DrainStep::End
            }
            HandleDrain::Consume(consumed) => {
              let consumed_u64 = u64::try_from(consumed).unwrap_or(u64::MAX);
              if consumed_u64 > budget {
                DrainStep::Stop
              } else {
                io.consume(consumed);
                budget = budget.saturating_sub(consumed_u64);
                DrainStep::Continue
              }
            }
            HandleDrain::NeedMore(consumed) => {
              if consumed > 0 {
                let consumed_u64 = u64::try_from(consumed).unwrap_or(u64::MAX);
                if consumed_u64 > budget {
                  DrainStep::Stop
                } else {
                  io.consume(consumed);
                  budget = budget.saturating_sub(consumed_u64);
                  DrainStep::Continue
                }
              } else if !self.engine.wants_read() || budget == 0 {
                DrainStep::Stop
              } else {
                let room = usize::try_from(budget).unwrap_or(usize::MAX);
                // Past deadline: look without waiting so dropping a body never blocks.
                match io.fill(room, Some(now)) {
                  Ok(Some(0)) => {
                    self
                      .engine
                      .handle_eof(now, io.input_end().unwrap_or(InputEnd::Clean));
                    DrainStep::Stop
                  }
                  Ok(Some(_)) => DrainStep::Continue,
                  Ok(None) | Err(_) => DrainStep::Stop,
                }
              }
            }
            HandleDrain::Stop => DrainStep::Stop,
          }
        }
      };

      match step {
        DrainStep::End => {
          self.to_come = BodyLength::Exact(0);
          self.complete_exchange();
          return;
        }
        DrainStep::Continue => {}
        DrainStep::Stop => return,
      }
    }
  }
}

impl<H> fmt::Debug for Conn<H> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Conn")
      .field("engine", &self.engine)
      .field("has_io", &self.io.is_some())
      .field("output", &self.output)
      .field("info", &self.info)
      .field("forward_proxy", &self.forward_proxy)
      .field(
        "has_proxy_authorization",
        &self.proxy_authorization.is_some(),
      )
      .field("unflushed", &self.unflushed)
      .field("final_head", &self.final_head)
      .field("lent", &self.lent)
      .field("to_come", &self.to_come)
      .field("has_home", &self.home.is_some())
      .finish_non_exhaustive()
  }
}

enum ParsedBody {
  Known {
    data: Bytes,
    trailers: Option<Fields>,
  },
  Reader {
    reader: Box<dyn io::Read + Send>,
    length: BodyLength,
  },
}

impl ParsedBody {
  fn into_request(self, head: RequestHead, options: RequestOptions) -> Request<SendBody> {
    let body = match self {
      Self::Known { data, trailers } => SendBody::Known(match trailers {
        Some(trailers) => Body::full_with_trailers(data, trailers),
        None => Body::full(data),
      }),
      Self::Reader { reader, length } => SendBody::Reader(reader, length),
    };
    Request::from_parts(head, body, options)
  }
}

/// Waits for inbound bytes up to `deadline` using nonblocking looks and 1 ms sleeps, avoiding
/// `SO_RCVTIMEO` while awaiting `100 Continue` on Windows.
fn fill_without_rcvtimeo(io: &mut NetStream, deadline: Instant) -> Result<Option<usize>, Error> {
  loop {
    match io.fill(usize::MAX, Some(Instant::now())) {
      Ok(None) => {
        let Some(remains) = deadline.checked_duration_since(Instant::now()) else {
          return Ok(None);
        };
        if remains.is_zero() {
          return Ok(None);
        }
        std::thread::sleep(remains.min(Duration::from_millis(1)));
      }
      other => return other,
    }
  }
}

/// Reads up to `max_bytes` (capped at 16 KiB) from `reader`, retrying on `Interrupted`. Returns
/// `Ok(None)` at EOF.
fn read_reader_chunk(reader: &mut dyn io::Read, max_bytes: usize) -> io::Result<Option<Bytes>> {
  let limit = max_bytes.min(READER_CHUNK);
  let mut buf = Vec::new();
  buf.try_reserve_exact(limit).map_err(|_| {
    io::Error::new(
      io::ErrorKind::OutOfMemory,
      "failed to allocate reader chunk",
    )
  })?;
  buf.resize(limit, 0);
  loop {
    match reader.read(&mut buf) {
      Ok(0) => return Ok(None),
      Ok(n) => {
        buf.truncate(n);
        return Ok(Some(Bytes::from(buf)));
      }
      Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
      Err(err) => return Err(err),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::{
    io::Read as _,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
      Mutex,
      atomic::{AtomicBool, Ordering},
      mpsc,
    },
    thread,
  };

  struct RecordingHome {
    parked: Arc<Mutex<Option<H1Connection<Self>>>>,
  }

  impl Parking<H1Connection<Self>> for RecordingHome {
    fn park(self, connection: H1Connection<Self>, _hint: Option<Duration>) {
      *self.parked.lock().unwrap() = Some(connection);
    }

    fn is_reused(&self) -> bool {
      false
    }
  }

  /// The other end of one connection, on a thread of its own. It reads the head of a request and
  /// sends `answer`. After that it does only what the test asks for.
  struct Peer {
    addr: SocketAddr,
    orders: mpsc::Sender<Order>,
    done: mpsc::Receiver<()>,
    thread: thread::JoinHandle<()>,
  }

  enum Order {
    /// Read so much of the body.
    Read(usize),
    /// Read all of the body that is here.
    ReadAll,
    /// Send this.
    Send(&'static [u8]),
    /// Send this in a tenth of a second.
    SendSoon(&'static [u8]),
  }

  impl Peer {
    fn answering(answer: Vec<u8>) -> Self {
      use std::io::Write as _;

      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      let (orders, given) = mpsc::channel();
      let (is_done, done) = mpsc::channel();
      let thread = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
          assert!(sock.read(&mut byte).unwrap() > 0);
          head.push(byte[0]);
        }
        // The answer may be larger than what the two sockets hold.
        let mut writer = sock.try_clone().unwrap();
        let answering = thread::spawn(move || {
          let _ = writer.write_all(&answer);
        });
        while let Ok(order) = given.recv() {
          match order {
            Order::Read(len) => sock.read_exact(&mut vec![0u8; len]).unwrap(),
            Order::ReadAll => {
              let quiet = Some(Duration::from_millis(50));
              sock.set_read_timeout(quiet).unwrap();
              while matches!(sock.read(&mut [0u8; 16 * 1024]), Ok(n) if n > 0) {}
            }
            Order::Send(bytes) => sock.write_all(bytes).unwrap(),
            Order::SendSoon(_) => {}
          }
          is_done.send(()).unwrap();
          if let Order::SendSoon(bytes) = order {
            thread::sleep(Duration::from_millis(100));
            sock.write_all(bytes).unwrap();
          }
        }
        answering.join().unwrap();
      });
      Self {
        addr,
        orders,
        done,
        thread,
      }
    }

    fn give(&self, order: Order) {
      self.orders.send(order).unwrap();
      self.done.recv().unwrap();
    }

    /// Closes `conn` first, which ends an answer that nobody reads any more.
    fn finish(self, conn: Box<Conn<RecordingHome>>) {
      drop(conn);
      drop(self.orders);
      self.thread.join().unwrap();
    }
  }

  /// A connection to `addr` whose request head is out, and nothing of `reader` was asked for.
  fn upload_to(
    addr: SocketAddr,
    reader: impl io::Read + Send + 'static,
  ) -> Box<Conn<RecordingHome>> {
    let tcp = TcpStream::connect(addr).unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let home = RecordingHome {
      parked: Arc::new(Mutex::new(None)),
    };
    let req = Request::post(&format!("http://{addr}/upload"))
      .unwrap()
      .map_body(|_| SendBody::Reader(Box::new(reader), BodyLength::Unknown));
    let Ok(mut conn) = Box::new(Conn::new(stream, &ClientOptions::new())).begin(home, req, None)
    else {
      panic!("the request must be staged");
    };
    write_out(&mut conn);
    conn
  }

  /// Writes all that is staged, beside the pump.
  fn write_out(conn: &mut Conn<RecordingHome>) {
    let Conn { io, output, .. } = conn;
    let io = io.as_mut().unwrap();
    while !output.is_empty() {
      output.write_blocking(io, None).unwrap();
    }
    io.flush(None).unwrap();
  }

  /// Stages one more piece of the upload.
  fn stage_piece(conn: &mut Conn<RecordingHome>) {
    let Conn { engine, output, .. } = conn;
    let piece = Bytes::from(vec![b'u'; READER_CHUNK]);
    let len = u64::try_from(piece.len()).unwrap();
    let staged = output.frame_and_push(piece, false, |buf| engine.frame_data(len, buf));
    assert!(staged.is_ok());
  }

  /// Writes piece after piece of the upload until the socket has taken nothing across two
  /// consecutive write windows while at least one full piece stays buffered in `output`.
  ///
  /// How much fits is the system's affair, and no single write shows it: Windows takes one of any
  /// size as long as there is some room, and macOS can grow loopback buffers after a first stall.
  fn fill_socket(conn: &mut Conn<RecordingHome>) {
    loop {
      if conn.output.is_empty() {
        stage_piece(conn);
      }
      let Conn { io, output, .. } = &mut *conn;
      let io = io.as_mut().unwrap();
      let until = Some(Instant::now() + Duration::from_millis(100));
      if output.write_blocking(io, until).unwrap().is_none() {
        if output.len() < READER_CHUNK {
          stage_piece(conn);
        }
        let Conn { io, output, .. } = &mut *conn;
        let io = io.as_mut().unwrap();
        let confirm = Some(Instant::now() + Duration::from_millis(100));
        if output.write_blocking(io, confirm).unwrap().is_none() {
          return;
        }
      }
    }
  }

  fn read_answer_head(conn: &mut Conn<RecordingHome>) {
    let PumpExit::Response(head) = conn.pump(Goal::Head) else {
      panic!("expected the head of the answer");
    };
    assert_eq!(head.status(), fulmar_proto::StatusCode::OK);
  }

  /// Reads 1 KiB of the answer.
  fn read_answer(conn: &mut Conn<RecordingHome>) {
    let mut chunk = [0u8; 1024];
    let exit = conn.pump(Goal::Direct(&mut chunk));
    assert!(matches!(exit, PumpExit::Direct(n) if n > 0));
  }

  /// How long 24 reads of the answer take that find nothing in the receive window, with
  /// `before_each` left out.
  fn time_of_reads(conn: &mut Conn<RecordingHome>, before_each: impl Fn()) -> Duration {
    while conn.lent > 0 || !conn.io.as_mut().unwrap().filled().is_empty() {
      read_answer(conn);
    }
    let mut time = Duration::ZERO;
    for _ in 0..24 {
      before_each();
      let start = Instant::now();
      read_answer(conn);
      time += start.elapsed();
    }
    time
  }

  /// An answer that is long enough for `time_of_reads`.
  fn long_answer() -> Vec<u8> {
    let mut answer = b"HTTP/1.1 200 OK\r\nContent-Length: 262144\r\n\r\n".to_vec();
    answer.extend(std::iter::repeat_n(b'r', 262_144));
    answer
  }

  #[test]
  fn expired_total_before_send_does_not_write_and_parks_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let saw_bytes = Arc::new(AtomicBool::new(false));
    let saw_bytes_srv = Arc::clone(&saw_bytes);

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
      let mut buf = [0u8; 64];
      if matches!(sock.read(&mut buf), Ok(n) if n > 0) {
        saw_bytes_srv.store(true, Ordering::SeqCst);
      }
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };

    let expired = Instant::now()
      .checked_sub(Duration::from_millis(1))
      .unwrap_or_else(Instant::now);
    let req = Request::post(&format!("http://{addr}/orders"))
      .unwrap()
      .with_body("order=1")
      .map_body(SendBody::Known);

    let (err, returned) = conn.send_request(home, req, Some(expired)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(returned.is_some(), "request must be returned unprocessed");
    assert!(
      parked.lock().unwrap().is_some(),
      "clean connection must be parked back into home"
    );

    // Drop parked connection so the server finishes cleanly, then confirm nothing was sent.
    *parked.lock().unwrap() = None;
    srv.join().unwrap();
    assert!(
      !saw_bytes.load(Ordering::SeqCst),
      "no request byte may be transmitted after total has already expired"
    );
  }

  /// A read over TLS sends what is sealed before it reads, and no write step reports that. Here the
  /// request goes out beside the pump, which then has nothing to write.
  #[test]
  fn a_request_that_goes_out_in_a_read_is_not_unprocessed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut buf = [0u8; 1024];
      assert!(sock.read(&mut buf).unwrap() > 0, "the request must arrive");
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let home = RecordingHome {
      parked: Arc::new(Mutex::new(None)),
    };
    let req = Request::post(&format!("http://{addr}/orders"))
      .unwrap()
      .map_body(SendBody::Known);
    let Ok(mut conn) = Box::new(Conn::new(stream, &ClientOptions::new())).begin(home, req, None)
    else {
      panic!("the request must be staged");
    };

    write_out(&mut conn);

    let PumpExit::Err(err) = conn.pump(Goal::Head) else {
      panic!("nobody answers");
    };
    assert_eq!(err.kind(), ErrorKind::Closed);
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    srv.join().unwrap();
  }

  /// While the peer takes nothing of the upload, no read of the answer waits for it.
  #[test]
  fn stalled_duplex_reads_do_not_wait_every_second_call() {
    let peer = Peer::answering(long_answer());
    let mut conn = upload_to(peer.addr, io::repeat(b'u'));
    fill_socket(&mut conn);
    read_answer_head(&mut conn);

    let time = time_of_reads(&mut conn, || {});
    assert!(
      time < Duration::from_millis(500),
      "24 reads beside a stuck upload took {time:?}"
    );
    assert!(!conn.output.is_empty(), "the upload must be stuck");
    peer.finish(conn);
  }

  /// A peer that takes the upload slowly makes room for a part of what waits. No read of the answer
  /// waits for the rest, and the upload goes on beside the reads.
  #[test]
  fn duplex_reads_do_not_wait_while_the_upload_trickles() {
    let peer = Peer::answering(long_answer());
    let mut conn = upload_to(peer.addr, io::repeat(b'u'));
    fill_socket(&mut conn);
    // More than the peer is going to take.
    for _ in 0..256 {
      stage_piece(&mut conn);
    }
    read_answer_head(&mut conn);

    let wire = conn.io.as_ref().unwrap().progress().wire();
    let time = time_of_reads(&mut conn, || peer.give(Order::Read(64 * 1024)));
    assert!(
      time < Duration::from_millis(500),
      "24 reads beside a slow upload took {time:?}"
    );
    assert!(!conn.output.is_empty());
    assert!(conn.io.as_ref().unwrap().progress().wire() > wire);
    peer.finish(conn);
  }

  /// The caller pauses for longer than the `write` limit, and the peer makes room meanwhile. The next
  /// read finds a piece of the answer that is not whole, and nothing behind it. It has to write
  /// before it asks the clock.
  #[test]
  fn a_pause_of_the_caller_is_no_stall_of_the_peer() {
    let peer = Peer::answering(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5".to_vec());
    let mut conn = upload_to(peer.addr, io::repeat(b'u'));
    fill_socket(&mut conn);
    let left = conn.output.len();
    let limit = Some(Duration::from_secs(1));
    conn.engine.handle_sent(Instant::now(), 1, left, true);
    conn
      .engine
      .set_limit_for(Instant::now(), fulmar_proto::Wait::Write, limit);
    read_answer_head(&mut conn);
    assert_eq!(conn.io.as_mut().unwrap().filled(), b"5");

    thread::sleep(Duration::from_millis(1100));
    peer.give(Order::ReadAll);
    peer.give(Order::SendSoon(b"\r\nhello\r\n0\r\n\r\n"));
    let mut chunk = [0u8; 8];
    let PumpExit::Direct(n) = conn.pump(Goal::Direct(&mut chunk)) else {
      panic!("the peer has taken the upload, so no clock is over");
    };
    assert_eq!(&chunk[..n], b"hello");
    peer.finish(conn);
  }

  /// Each chunk of the answer is here before it is read, and its line end stays in the receive
  /// window. The upload has its turn in every read all the same.
  #[test]
  fn an_upload_has_its_turn_beside_a_chunked_answer() {
    let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let peer = Peer::answering(head.to_vec());
    let mut conn = upload_to(peer.addr, io::repeat(b'u'));
    read_answer_head(&mut conn);
    // So that there is room for the pieces that follow.
    peer.give(Order::ReadAll);

    for _ in 0..4 {
      peer.give(Order::Send(b"5\r\nhello\r\n"));
      let wire = conn.io.as_ref().unwrap().progress().wire();
      let mut chunk = [0u8; 8];
      let PumpExit::Direct(n) = conn.pump(Goal::Direct(&mut chunk)) else {
        panic!("expected a chunk of the answer");
      };
      assert_eq!(&chunk[..n], b"hello");
      assert!(conn.io.as_ref().unwrap().progress().wire() > wire);
    }
    peer.finish(conn);
  }

  /// The answer is whole, and the reader of the upload fails as soon as it is asked for more. The
  /// caller gets the answer and its end.
  #[test]
  fn a_reader_that_fails_does_not_touch_a_whole_answer() {
    struct Upload {
      fails: Arc<AtomicBool>,
    }

    impl io::Read for Upload {
      fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.fails.load(Ordering::SeqCst) {
          return Err(io::Error::other("the upload has failed"));
        }
        buf[..64].fill(b'u');
        Ok(64)
      }
    }

    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let peer = Peer::answering(answer.to_vec());
    let fails = Arc::new(AtomicBool::new(false));
    let upload = Upload {
      fails: Arc::clone(&fails),
    };
    let mut conn = upload_to(peer.addr, upload);
    read_answer_head(&mut conn);

    fails.store(true, Ordering::SeqCst);
    let mut body = [0u8; 8];
    let PumpExit::Direct(n) = conn.pump(Goal::Direct(&mut body)) else {
      panic!("expected the body of the answer");
    };
    assert_eq!(&body[..n], b"hello");
    assert!(matches!(conn.pump(Goal::Direct(&mut body)), PumpExit::End));
    peer.finish(conn);
  }

  #[test]
  fn fill_without_rcvtimeo_avoids_so_rcvtimeo_and_reads_on_arrival() {
    use std::io::Write as _;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (send_tx, send_rx) = std::sync::mpsc::channel::<()>();

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      send_rx.recv().unwrap();
      thread::sleep(Duration::from_millis(15));
      sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
      sock.flush().unwrap();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let probe = tcp.try_clone().unwrap();
    let mut stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));

    // Silence until deadline returns `Ok(None)` without setting `SO_RCVTIMEO`.
    let deadline = Instant::now() + Duration::from_millis(25);
    assert_eq!(fill_without_rcvtimeo(&mut stream, deadline).unwrap(), None);
    assert_eq!(
      probe.read_timeout().unwrap(),
      None,
      "polling without SO_RCVTIMEO must never set a socket read timeout"
    );

    // Bytes arriving before the next deadline are read without `SO_RCVTIMEO` either.
    send_tx.send(()).unwrap();
    let n = fill_without_rcvtimeo(&mut stream, Instant::now() + Duration::from_secs(2))
      .unwrap()
      .expect("expected 100 Continue bytes");
    assert_eq!(n, b"HTTP/1.1 100 Continue\r\n\r\n".len());
    assert_eq!(stream.filled(), b"HTTP/1.1 100 Continue\r\n\r\n");
    assert_eq!(probe.read_timeout().unwrap(), None);

    stream.close();
    srv.join().unwrap();
  }

  #[test]
  fn expect_continue_timeout_sends_body_and_reads_response() {
    use std::io::Write as _;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut buf = Vec::new();
      let mut byte = [0u8; 1];
      while !buf.ends_with(b"\r\n\r\n") {
        let n = sock.read(&mut byte).unwrap();
        assert!(n > 0);
        buf.push(byte[0]);
      }
      // Do not send `100 Continue`; wait for the client to send the body after `continue_wait`.
      let mut body = [0u8; 7];
      sock.read_exact(&mut body).unwrap();
      assert_eq!(&body, b"payload");
      sock
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .unwrap();
      sock.flush().unwrap();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let timeouts =
      fulmar_proto::Timeouts::client().with_continue_wait(Some(Duration::from_millis(40)));
    let options = ClientOptions::new().with_timeouts(timeouts);
    let conn = H1Connection::new(stream, &options);
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::post(&format!("http://{addr}/upload"))
      .unwrap()
      .with_expect_continue(true)
      .with_body("payload")
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    assert_eq!(resp.status(), fulmar_proto::StatusCode::OK);
    let mut reader = resp.into_body();
    let mut reply = String::new();
    reader.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "ok");
    drop(reader);
    assert!(parked.lock().unwrap().is_some());
    *parked.lock().unwrap() = None;
    srv.join().unwrap();
  }

  /// When the engine has already finished framing a request body (`sending.is_none()`) while tail
  /// bytes remain buffered in `output`, an early final answer carrying `Connection: close` must
  /// discard the remaining `output` instead of continuing to write it.
  #[test]
  fn early_close_response_discards_buffered_finished_upload_tail() {
    let answer = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\ndone";
    let peer = Peer::answering(answer.to_vec());
    let mut conn = upload_to(peer.addr, io::empty());
    fill_socket(&mut conn);
    {
      let Conn {
        engine,
        output,
        sending,
        ..
      } = &mut *conn;
      let end = output.write_with(|buf| engine.finish(Instant::now(), FieldList::default(), buf));
      assert!(end.is_ok());
      *sending = None;
    }

    read_answer_head(&mut conn);
    assert!(
      conn.engine.upload_cancelled(),
      "engine must cancel the upload on an early Connection: close response"
    );
    assert!(
      conn.output.is_empty(),
      "blocking client must discard remaining buffered upload tail on early Connection: close"
    );

    let wire = conn.io.as_ref().unwrap().progress().wire();
    let mut body = [0u8; 8];
    let PumpExit::Direct(n) = conn.pump(Goal::Direct(&mut body)) else {
      panic!("expected response body bytes");
    };
    assert_eq!(&body[..n], b"done");
    assert!(matches!(conn.pump(Goal::Direct(&mut body)), PumpExit::End));
    assert_eq!(conn.io.as_ref().unwrap().progress().wire(), wire);
    peer.finish(conn);
  }

  /// The head of the answer has been read, its body lies in the receive window, and the reader of the
  /// upload would block until the caller has it. Whatever `stage` leaves of the upload, the next reads
  /// hand out the body and its end, and do not ask the reader.
  fn buffered_response_goes_before_blocking_reader(stage: impl FnOnce(&mut Conn<RecordingHome>)) {
    use std::io::Write as _;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (resp_sent_tx, resp_sent_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let mut head = Vec::new();
      let mut byte = [0u8; 1];
      while !head.ends_with(b"\r\n\r\n") {
        let n = sock.read(&mut byte).unwrap();
        assert!(n > 0);
        head.push(byte[0]);
      }
      // Send a keep-alive response head + body immediately without draining the upload.
      sock
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
        .unwrap();
      sock.flush().unwrap();
      let _ = resp_sent_tx.send(());
      let _ = done_rx.recv();
    });

    struct GatedReader {
      resp_sent: Option<std::sync::mpsc::Receiver<()>>,
      gate_armed: Arc<std::sync::atomic::AtomicBool>,
      gate: std::sync::mpsc::Receiver<()>,
      pulls_after_arm: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl io::Read for GatedReader {
      fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.gate_armed.load(Ordering::SeqCst) {
          if let Some(rx) = self.resp_sent.take() {
            let _ = rx.recv();
          } else {
            thread::sleep(Duration::from_millis(1));
          }
          let take = buf.len().min(64);
          buf[..take].fill(b'a');
          return Ok(take);
        }
        self.pulls_after_arm.fetch_add(1, Ordering::SeqCst);
        // Pulling after the stall gate is armed blocks until the caller receives response bytes.
        self
          .gate
          .recv_timeout(Duration::from_secs(2))
          .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "deadlocked waiting for response")
          })?;
        Ok(0)
      }
    }

    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let gate_armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pulls_after_arm = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reader = GatedReader {
      resp_sent: Some(resp_sent_rx),
      gate_armed: Arc::clone(&gate_armed),
      gate: gate_rx,
      pulls_after_arm: Arc::clone(&pulls_after_arm),
    };

    let tcp = TcpStream::connect(addr).unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let home = RecordingHome {
      parked: Arc::new(Mutex::new(None)),
    };
    let req = Request::post(&format!("http://{addr}/gated-duplex"))
      .unwrap()
      .map_body(|_| SendBody::Reader(Box::new(reader), BodyLength::Unknown));
    let Ok(mut conn) = Box::new(Conn::new(stream, &ClientOptions::new())).begin(home, req, None)
    else {
      panic!("request must stage");
    };

    // Flush the head so the server replies `200 OK` + `hello`, then receive the head.
    let PumpExit::Response(head) = conn.pump(Goal::Head) else {
      panic!("expected 200 response head");
    };
    assert_eq!(head.status(), fulmar_proto::StatusCode::OK);

    stage(&mut conn);
    gate_armed.store(true, Ordering::SeqCst);

    // Next pump MUST deliver the buffered response bytes without calling `GatedReader::read` (which
    // would block for 2 s waiting on `gate_tx`).
    let mut out = [0u8; 5];
    let PumpExit::Direct(n) = conn.pump(Goal::Direct(&mut out)) else {
      panic!("expected buffered response bytes without blocking on upload reader");
    };
    assert_eq!(&out[..n], b"hello");
    assert!(matches!(conn.pump(Goal::Direct(&mut out)), PumpExit::End));
    assert_eq!(
      pulls_after_arm.load(Ordering::SeqCst),
      0,
      "the pump must not pull the blocking upload reader before delivering buffered input"
    );

    let _ = gate_tx.send(());
    let _ = done_tx.send(());
    drop(conn);
    srv.join().unwrap();
  }

  /// A short chunk is staged, and the socket has not taken it.
  #[test]
  fn stalled_duplex_probe_delivers_buffered_response_before_blocking_reader() {
    buffered_response_goes_before_blocking_reader(|conn| {
      let chunk = Bytes::from(vec![b'a'; 64]);
      let staged = conn
        .output
        .frame_and_push(chunk, false, |buf| conn.engine.frame_data(64, buf));
      assert!(staged.is_ok());
    });
  }

  /// `output` is empty, and the flush behind it has not come to its end.
  #[test]
  fn stalled_unflushed_empty_output_delivers_buffered_response_before_blocking_reader() {
    buffered_response_goes_before_blocking_reader(|conn| {
      conn.output.clear();
      conn.unflushed = true;
    });
  }

  /// All that was staged is out, so that the reader's turn has come.
  #[test]
  fn idle_output_delivers_buffered_response_before_blocking_reader() {
    buffered_response_goes_before_blocking_reader(|conn| {
      conn.output.clear();
      conn.unflushed = false;
    });
  }

  /// Under TLS backpressure, `tls_write` can seal an entire chunk into `io.waiting()` while
  /// leaving `output` empty. Subsequent pump iterations must keep retrying `io.flush` instead of
  /// blocking on a producer waiting for the peer to receive the previous chunk.
  #[cfg(feature = "tokio")]
  #[test]
  fn stalled_tls_upload_retries_sealed_bytes_before_blocking_reader() {
    use agnostic_net::TcpListener as _;
    use fulmar_net::{
      Acceptor, AcceptorOptions, DialOptions, TlsClient, TlsServer, blocking::Dialer,
    };
    use fulmar_proto::{Origin, Scheme, Version};
    use fulmar_tls::{harness::peer, rustls_ring::DEFAULT_PROVIDER};
    use std::{future::poll_fn, io::IoSlice};

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (head_seen_tx, head_seen_rx) = std::sync::mpsc::channel::<()>();
    let (start_drain_tx, start_drain_rx) = std::sync::mpsc::channel::<usize>();
    let (sealed_delivered_tx, sealed_delivered_rx) = std::sync::mpsc::channel::<()>();

    let srv = thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
      rt.block_on(async move {
        let listener =
          <agnostic_net::tokio::Net as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        addr_tx.send(addr).unwrap();

        let srv_cfg = peer::server_config(DEFAULT_PROVIDER, &[64]).unwrap();
        let tls_server = TlsServer::from_config(srv_cfg, &[Version::Http11]).unwrap();
        let acceptor =
          Acceptor::<agnostic_net::tokio::Net>::new(AcceptorOptions::new().with_tls(tls_server))
            .unwrap();

        let (tcp, _) = listener.accept().await.unwrap();
        let mut server = acceptor.accept(tcp).await.unwrap();

        let mut received = Vec::new();
        let mut buf = [0u8; 8192];
        let head_end = loop {
          let n = poll_fn(|cx| server.poll_read(cx, &mut buf)).await.unwrap();
          assert!(n > 0);
          received.extend_from_slice(&buf[..n]);
          if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
          }
        };
        let _ = head_seen_tx.send(());

        // Hold back reading until the client fills the TLS socket buffer, then pause briefly so
        // the client's first zero-wait probe stalls and enters the second pump iteration.
        let target_body_bytes = start_drain_rx.recv().unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        while received.len().saturating_sub(head_end) < target_body_bytes {
          let n = poll_fn(|cx| server.poll_read(cx, &mut buf)).await.unwrap();
          assert!(n > 0);
          received.extend_from_slice(&buf[..n]);
        }
        // Release the producer only AFTER every sealed TLS byte has been delivered to the server.
        let _ = sealed_delivered_tx.send(());

        while !received[head_end..].ends_with(b"0\r\n\r\n") {
          let n = poll_fn(|cx| server.poll_read(cx, &mut buf)).await.unwrap();
          assert!(n > 0);
          received.extend_from_slice(&buf[..n]);
        }

        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let mut written = 0usize;
        while written < resp.len() {
          let slices = [IoSlice::new(&resp[written..])];
          let n = poll_fn(|cx| server.poll_write(cx, &slices)).await.unwrap();
          assert!(n > 0);
          written += n;
        }
        poll_fn(|cx| server.poll_flush(cx)).await.unwrap();
      });
    });

    struct WaitForPeerReader {
      delivered: std::sync::mpsc::Receiver<()>,
    }

    impl io::Read for WaitForPeerReader {
      fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        self
          .delivered
          .recv_timeout(Duration::from_secs(3))
          .map_err(|_| {
            io::Error::new(
              io::ErrorKind::TimedOut,
              "deadlocked: reader pulled before sealed TLS bytes were flushed",
            )
          })?;
        Ok(0)
      }
    }

    let addr = addr_rx.recv().unwrap();
    let cli_cfg = peer::client_config(DEFAULT_PROVIDER).unwrap();
    let tls_client = TlsClient::from_config(Arc::new(cli_cfg));
    let dialer = Dialer::new(DialOptions::new().with_tls(tls_client)).unwrap();
    let origin = Origin::new(Scheme::Https, "127.0.0.1", addr.port()).unwrap();
    let stream = dialer.dial(&origin, &[Version::Http11], None).unwrap();

    let home = RecordingHome {
      parked: Arc::new(Mutex::new(None)),
    };
    let reader = WaitForPeerReader {
      delivered: sealed_delivered_rx,
    };
    let req = Request::post(&format!("https://127.0.0.1:{}/tls-stall", addr.port()))
      .unwrap()
      .map_body(|_| SendBody::Reader(Box::new(reader), BodyLength::Unknown));
    let Ok(mut conn) = Box::new(Conn::new(stream, &ClientOptions::new())).begin(home, req, None)
    else {
      panic!("request must stage");
    };

    // Flush the request head so the server pauses before reading body bytes.
    {
      let Conn { io, output, .. } = &mut *conn;
      let io = io.as_mut().unwrap();
      while !output.is_empty() {
        output.write_blocking(io, None).unwrap();
      }
      io.flush(None).unwrap();
    }
    head_seen_rx.recv().unwrap();

    // Seal 4 KiB chunks into TLS until socket backpressure leaves `output` empty and
    // `io.waiting() > 0` with a stalled flush.
    let mut staged_body_wire = 0usize;
    let payload = Bytes::from(vec![b't'; 4096]);
    let mut stalled_tls = false;
    for _ in 0..4096 {
      let before = conn.output.len();
      assert!(
        conn
          .output
          .frame_and_push(payload.clone(), false, |buf| {
            conn.engine.frame_data(4096, buf)
          })
          .is_ok()
      );
      staged_body_wire += conn.output.len() - before;

      let now = Instant::now();
      let Conn { io, output, .. } = &mut *conn;
      let io = io.as_mut().unwrap();
      let _ = output.write_blocking(io, Some(now)).unwrap();
      if output.is_empty() && io.waiting() > 0 {
        let flushed = io.flush(Some(now)).unwrap();
        if flushed.is_none() && io.waiting() > 0 {
          stalled_tls = true;
          break;
        }
      }
    }
    assert!(
      stalled_tls,
      "expected TLS backpressure to leave output empty with io.waiting() > 0"
    );
    assert!(conn.output.is_empty());
    assert!(conn.io.as_ref().unwrap().waiting() > 0);
    conn.unflushed = true;

    start_drain_tx.send(staged_body_wire).unwrap();

    // Pump MUST flush all sealed TLS bytes before pulling `WaitForPeerReader` (which blocks until
    // the server confirms receipt of every sealed byte).
    let PumpExit::Response(head) = conn.pump(Goal::Head) else {
      panic!("expected 200 OK after flushing sealed TLS bytes");
    };
    assert_eq!(head.status(), fulmar_proto::StatusCode::OK);
    let mut body = Vec::new();
    let mut chunk = [0u8; 8];
    while body.len() < 2 {
      match conn.pump(Goal::Direct(&mut chunk)) {
        PumpExit::Direct(n) if n > 0 => body.extend_from_slice(&chunk[..n]),
        PumpExit::Err(err) => panic!("expected 2-byte response body, got error: {err}"),
        _ => panic!("expected 2-byte response body"),
      }
    }
    assert_eq!(body, b"ok");
    drop(conn);
    srv.join().unwrap();
  }

  /// An answer with `close` cuts the upload in the middle, while nothing waits to go out. The
  /// connection still ends with the closure alert, and nobody uses it again.
  #[cfg(feature = "tokio")]
  #[test]
  fn a_cut_tls_upload_ends_with_the_closure_alert() {
    use agnostic_net::TcpListener as _;
    use fulmar_net::{
      Acceptor, AcceptorOptions, DialOptions, TlsClient, TlsServer, blocking::Dialer,
    };
    use fulmar_proto::{Origin, Scheme, Version};
    use fulmar_tls::{harness::peer, rustls_ring::DEFAULT_PROVIDER};
    use std::{future::poll_fn, io::IoSlice};

    let (addr_tx, addr_rx) = mpsc::channel();
    let (answered, has_answered) = mpsc::channel::<()>();
    let srv = thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
      rt.block_on(async move {
        let listener =
          <agnostic_net::tokio::Net as agnostic_net::Net>::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        addr_tx.send(listener.local_addr().unwrap()).unwrap();
        let config = peer::server_config(DEFAULT_PROVIDER, &[64]).unwrap();
        let tls_server = TlsServer::from_config(config, &[Version::Http11]).unwrap();
        let acceptor =
          Acceptor::<agnostic_net::tokio::Net>::new(AcceptorOptions::new().with_tls(tls_server))
            .unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let mut server = acceptor.accept(tcp).await.unwrap();

        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        while !received.windows(4).any(|w| w == b"\r\n\r\n") {
          let n = poll_fn(|cx| server.poll_read(cx, &mut buf)).await.unwrap();
          assert!(n > 0);
          received.extend_from_slice(&buf[..n]);
        }
        let answer =
          b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 7\r\n\r\ntoo big";
        let mut written = 0usize;
        while written < answer.len() {
          let slices = [IoSlice::new(&answer[written..])];
          written += poll_fn(|cx| server.poll_write(cx, &slices)).await.unwrap();
        }
        poll_fn(|cx| server.poll_flush(cx)).await.unwrap();
        drop(answered);

        while poll_fn(|cx| server.poll_read(cx, &mut buf)).await.unwrap() > 0 {}
        server.input_end()
      })
    });

    /// Gives one piece at once, and the others when the answer is out. It never ends.
    struct Upload {
      is_first: bool,
      has_answered: mpsc::Receiver<()>,
    }

    impl io::Read for Upload {
      fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !mem::take(&mut self.is_first) {
          // It says that the other end is gone, and that is the sign.
          let _ = self.has_answered.recv();
        }
        buf[..64].fill(b'u');
        Ok(64)
      }
    }

    let addr = addr_rx.recv().unwrap();
    let config = peer::client_config(DEFAULT_PROVIDER).unwrap();
    let tls_client = TlsClient::from_config(Arc::new(config));
    let dialer = Dialer::new(DialOptions::new().with_tls(tls_client)).unwrap();
    let origin = Origin::new(Scheme::Https, "127.0.0.1", addr.port()).unwrap();
    let stream = dialer.dial(&origin, &[Version::Http11], None).unwrap();
    let conn = H1Connection::new(stream, &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let upload = Upload {
      is_first: true,
      has_answered,
    };
    let req = Request::post(&format!("https://127.0.0.1:{}/upload", addr.port()))
      .unwrap()
      .map_body(|_| SendBody::Reader(Box::new(upload), BodyLength::Unknown));

    let resp = conn.send_request(home, req, None).unwrap();
    assert_eq!(resp.status(), fulmar_proto::StatusCode::CONTENT_TOO_LARGE);
    let mut body = String::new();
    resp.into_body().read_to_string(&mut body).unwrap();
    assert_eq!(body, "too big");

    assert_eq!(srv.join().unwrap(), Some(InputEnd::Clean));
    assert!(parked.lock().unwrap().is_none());
  }

  fn read_exact_request(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Vec<u8> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0, "unexpected EOF waiting for request head");
      buf.extend_from_slice(&tmp[..n]);
    };
    let head_str = std::str::from_utf8(&buf[..head_end]).unwrap();
    let cl: usize = head_str
      .lines()
      .find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.eq_ignore_ascii_case("content-length")
          .then(|| v.trim().parse::<usize>().unwrap())
      })
      .unwrap_or(0);
    while buf.len() < head_end + cl {
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0, "unexpected EOF waiting for request body");
      buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[head_end..head_end + cl].to_vec();
    buf.drain(..head_end + cl);
    body
  }

  /// Blocking `Known` with `send_high_water(0)`: the last byte triggers `engine.finish` in the
  /// same step so an answer that arrives immediately parks and reuses the connection.
  #[test]
  fn blocking_known_counted_finishes_at_last_byte_and_reuses() {
    use std::io::Write as _;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      sock.set_nodelay(true).unwrap();

      // Request 1: read the request head, send the `200 OK` answer immediately so it is already
      // in the client's receive buffer when the 1-byte body is staged, then read that 1 byte.
      let mut buf = Vec::new();
      let mut tmp = [0u8; 256];
      let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos + 4;
        }
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      };
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
        .unwrap();
      sock.flush().unwrap();
      while buf.len() < head_end + 1 {
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      }
      assert_eq!(&buf[head_end..head_end + 1], b"x");
      buf.drain(..head_end + 1);

      // Request 2 on the same connection.
      let body2 = read_exact_request(&mut sock, &mut buf);
      assert_eq!(body2, b"second");
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        .unwrap();
      sock.flush().unwrap();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_nodelay(true).unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let opts =
      ClientOptions::new().with_limits(fulmar_proto::Limits::client().with_send_high_water(0));

    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req1 = Request::post(&format!("http://{addr}/k1"))
      .unwrap()
      .map_body(|_| SendBody::Known(Body::from("x")));
    let Ok(mut conn) = Box::new(Conn::new(stream, &opts)).begin(home, req1, None) else {
      panic!("request 1 must stage");
    };

    // Flush ONLY the request head so `output` is empty while `sending` still holds `Known("x")`.
    write_out(&mut conn);
    // Pull the server's `200 OK` into the receive window before `pump(Goal::Head)` runs so step 2
    // of iteration 1 deterministically completes the response right after step 0 stages `"x"`.
    while !conn.io.as_mut().unwrap().filled().ends_with(b"\r\n\r\n") {
      assert!(
        conn
          .io
          .as_mut()
          .unwrap()
          .fill(usize::MAX, None)
          .unwrap()
          .unwrap()
          > 0
      );
    }

    let PumpExit::Response(head1) = conn.pump(Goal::Head) else {
      panic!("expected 200 response head");
    };
    let resp1 = conn.finish_response_head(head1).unwrap();
    assert_eq!(resp1.status(), fulmar_proto::StatusCode::OK);
    assert!(resp1.into_body().collect(64).unwrap().is_empty());

    // Connection MUST have parked for reuse; send request 2 on it.
    let conn2 = parked
      .lock()
      .unwrap()
      .take()
      .expect("blocking Known must park connection for reuse at last byte");
    let home2 = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req2 = Request::post(&format!("http://{addr}/k2"))
      .unwrap()
      .map_body(|_| SendBody::Known(Body::from("second")));
    let resp2 = conn2.send_request(home2, req2, None).unwrap();
    assert_eq!(resp2.into_body().collect(64).unwrap(), b"ok");
    drop(parked.lock().unwrap().take());
    srv.join().unwrap();
  }

  /// Blocking `Reader` with `Exact(n)`: a peer that answers at the last byte and a reader that
  /// panics if asked again succeed, and the connection is reused for the next request.
  #[test]
  fn blocking_reader_counted_finishes_at_last_byte_without_reasking() {
    use std::io::Write as _;

    struct OnceOrPanicReader {
      payload: &'static [u8],
      calls: usize,
    }

    impl io::Read for OnceOrPanicReader {
      fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        assert_eq!(self.calls, 1, "counted reader must not be asked again");
        assert!(
          buf.len() <= self.payload.len(),
          "reader must be asked for at most remaining bytes, got {}",
          buf.len()
        );
        let n = buf.len().min(self.payload.len());
        buf[..n].copy_from_slice(&self.payload[..n]);
        Ok(n)
      }
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      sock.set_nodelay(true).unwrap();
      let mut buf = Vec::new();
      for expected in [b"hello".as_slice(), b"world".as_slice()] {
        let got = read_exact_request(&mut sock, &mut buf);
        assert_eq!(got, expected);
        let reply = format!(
          "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
          expected.len()
        );
        sock.write_all(reply.as_bytes()).unwrap();
        sock.write_all(expected).unwrap();
        sock.flush().unwrap();
      }
    });

    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_nodelay(true).unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let opts =
      ClientOptions::new().with_limits(fulmar_proto::Limits::client().with_send_high_water(0));
    let conn = H1Connection::new(stream, &opts);

    let parked = Arc::new(Mutex::new(None));
    let req1 = Request::post(&format!("http://{addr}/r1"))
      .unwrap()
      .map_body(|_| {
        SendBody::Reader(
          Box::new(OnceOrPanicReader {
            payload: b"hello",
            calls: 0,
          }),
          BodyLength::Exact(5),
        )
      });
    let resp1 = conn
      .send_request(
        RecordingHome {
          parked: Arc::clone(&parked),
        },
        req1,
        None,
      )
      .unwrap();
    assert_eq!(resp1.into_body().collect(64).unwrap(), b"hello");

    let conn2 = parked
      .lock()
      .unwrap()
      .take()
      .expect("blocking Reader must park connection for reuse at last byte");
    let req2 = Request::post(&format!("http://{addr}/r2"))
      .unwrap()
      .map_body(|_| {
        SendBody::Reader(
          Box::new(OnceOrPanicReader {
            payload: b"world",
            calls: 0,
          }),
          BodyLength::Exact(5),
        )
      });
    let resp2 = conn2
      .send_request(
        RecordingHome {
          parked: Arc::clone(&parked),
        },
        req2,
        None,
      )
      .unwrap();
    assert_eq!(resp2.into_body().collect(64).unwrap(), b"world");
    drop(parked.lock().unwrap().take());
    srv.join().unwrap();
  }

  /// Blocking `Reader` asks for no more than what is left: a growing/oversized reader is cut at its
  /// declared length, `Exact(0)` never asks its reader, and a short reader remains `InvalidMessage`.
  #[test]
  fn blocking_reader_caps_reads_to_declared_length() {
    use std::io::{Cursor, Write as _};

    struct NeverAskReader;
    impl io::Read for NeverAskReader {
      fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("Exact(0) reader must not be read");
      }
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      sock.set_nodelay(true).unwrap();
      let mut buf = Vec::new();
      // Request 1: Exact(100) from a 200-byte reader -> 100 bytes on the wire.
      let b1 = read_exact_request(&mut sock, &mut buf);
      assert_eq!(b1, vec![b'g'; 100]);
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\n100")
        .unwrap();
      sock.flush().unwrap();

      // Request 2: Exact(0) with a panicking reader -> 0 bytes on the wire.
      let b2 = read_exact_request(&mut sock, &mut buf);
      assert!(b2.is_empty());
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\n0")
        .unwrap();
      sock.flush().unwrap();

      // Request 3 (on a second connection): short reader aborts before completing.
      let (mut sock2, _) = listener.accept().unwrap();
      let mut sink = Vec::new();
      let _ = sock2.read_to_end(&mut sink);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let conn = H1Connection::new(stream, &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));

    let req1 = Request::post(&format!("http://{addr}/grow"))
      .unwrap()
      .map_body(|_| {
        SendBody::Reader(
          Box::new(Cursor::new(vec![b'g'; 200])),
          BodyLength::Exact(100),
        )
      });
    let resp1 = conn
      .send_request(
        RecordingHome {
          parked: Arc::clone(&parked),
        },
        req1,
        None,
      )
      .unwrap();
    assert_eq!(resp1.into_body().collect(64).unwrap(), b"100");

    let conn2 = parked.lock().unwrap().take().unwrap();
    let req2 = Request::post(&format!("http://{addr}/zero"))
      .unwrap()
      .map_body(|_| SendBody::Reader(Box::new(NeverAskReader), BodyLength::Exact(0)));
    let resp2 = conn2
      .send_request(
        RecordingHome {
          parked: Arc::clone(&parked),
        },
        req2,
        None,
      )
      .unwrap();
    assert_eq!(resp2.into_body().collect(64).unwrap(), b"0");
    drop(parked.lock().unwrap().take());

    let tcp3 = TcpStream::connect(addr).unwrap();
    let stream3 = NetStream::plain(tcp3, ConnectInfo::new(Some(addr)));
    let conn3 = H1Connection::new(stream3, &ClientOptions::new());
    let req3 = Request::post(&format!("http://{addr}/short"))
      .unwrap()
      .map_body(|_| {
        SendBody::Reader(
          Box::new(Cursor::new(vec![b's'; 40])),
          BodyLength::Exact(100),
        )
      });
    let (err, _) = conn3
      .send_request(
        RecordingHome {
          parked: Arc::clone(&parked),
        },
        req3,
        None,
      )
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    srv.join().unwrap();
  }

  /// Connection death after the last byte is framed (and `engine.finish` runs) and before it is
  /// flushed preserves `retry_class` for both blocking `Known` and blocking `Reader`.
  #[test]
  fn blocking_known_and_reader_retry_class_after_last_byte_before_flush() {
    use std::{
      io::{Cursor, Write as _},
      net::Shutdown,
      sync::atomic::AtomicUsize,
    };

    struct CountingReader {
      inner: Cursor<Vec<u8>>,
      reads: Arc<AtomicUsize>,
    }

    impl io::Read for CountingReader {
      fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read(buf)
      }
    }

    // 1. Blocking Known, unexposed (0 bytes written before death) -> Unprocessed + recoverable.
    for reused in [false, true] {
      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      let (done_tx, done_rx) = mpsc::channel::<()>();
      let srv = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        if reused {
          let mut buf = Vec::new();
          let _ = read_exact_request(&mut sock, &mut buf);
          sock
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .unwrap();
          sock.flush().unwrap();
        }
        let _ = done_rx.recv();
      });

      let tcp = TcpStream::connect(addr).unwrap();
      let killer = tcp.try_clone().unwrap();
      let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
      let opts =
        ClientOptions::new().with_limits(fulmar_proto::Limits::client().with_send_high_water(256));
      let parked = Arc::new(Mutex::new(None));
      let mut h1 = H1Connection::new(stream, &opts);
      if reused {
        let warm = h1
          .send_request(
            RecordingHome {
              parked: Arc::clone(&parked),
            },
            Request::get(&format!("http://{addr}/warm"))
              .unwrap()
              .map_body(|_| SendBody::default()),
            None,
          )
          .unwrap();
        assert!(warm.into_body().collect(64).unwrap().is_empty());
        h1 = parked.lock().unwrap().take().expect("warm conn parked");
      }

      let req = Request::post(&format!("http://{addr}/die-unexposed"))
        .unwrap()
        .map_body(|_| SendBody::Known(Body::full(vec![b'k'; 256])));
      let Ok(mut conn) = h1.inner.begin(
        RecordingHome {
          parked: Arc::clone(&parked),
        },
        req,
        None,
      ) else {
        panic!("request must stage");
      };
      killer.shutdown(Shutdown::Write).unwrap();
      let PumpExit::Err(err) = conn.pump(Goal::Head) else {
        panic!("write must fail after shutdown");
      };
      assert!(
        matches!(err.kind(), ErrorKind::Closed | ErrorKind::Io),
        "unexpected error kind: {:?}",
        err.kind()
      );
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
      assert!(conn.sending.is_none());
      assert!(conn.take_recoverable_request().is_some());
      drop(conn);
      let _ = done_tx.send(());
      srv.join().unwrap();
    }

    // 2. Blocking Known & Reader, head already exposed -> Unknown on fresh, IdleClosed on reused.
    for is_reader in [false, true] {
      for (reused, expected) in [(false, RetryClass::Unknown), (true, RetryClass::IdleClosed)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let srv = thread::spawn(move || {
          let (mut sock, _) = listener.accept().unwrap();
          if reused {
            let mut buf = Vec::new();
            let _ = read_exact_request(&mut sock, &mut buf);
            sock
              .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
              .unwrap();
            sock.flush().unwrap();
          }
          let _ = done_rx.recv();
        });

        let tcp = TcpStream::connect(addr).unwrap();
        let killer = tcp.try_clone().unwrap();
        let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
        let opts =
          ClientOptions::new().with_limits(fulmar_proto::Limits::client().with_send_high_water(0));
        let parked = Arc::new(Mutex::new(None));
        let mut h1 = H1Connection::new(stream, &opts);
        if reused {
          let warm = h1
            .send_request(
              RecordingHome {
                parked: Arc::clone(&parked),
              },
              Request::get(&format!("http://{addr}/warm"))
                .unwrap()
                .map_body(|_| SendBody::default()),
              None,
            )
            .unwrap();
          assert!(warm.into_body().collect(64).unwrap().is_empty());
          h1 = parked.lock().unwrap().take().expect("warm conn parked");
        }

        let reads = Arc::new(AtomicUsize::new(0));
        let req = if is_reader {
          let r = CountingReader {
            inner: Cursor::new(b"hello".to_vec()),
            reads: Arc::clone(&reads),
          };
          Request::post(&format!("http://{addr}/die-reader"))
            .unwrap()
            .map_body(|_| SendBody::Reader(Box::new(r), BodyLength::Exact(5)))
        } else {
          Request::post(&format!("http://{addr}/die-known"))
            .unwrap()
            .map_body(|_| SendBody::Known(Body::from("hello")))
        };
        let Ok(mut conn) = h1.inner.begin(
          RecordingHome {
            parked: Arc::clone(&parked),
          },
          req,
          None,
        ) else {
          panic!("request must stage");
        };
        // Flush only the request head so the request is exposed while body bytes remain unstaged.
        {
          let Conn { io, output, .. } = &mut *conn;
          let io = io.as_mut().unwrap();
          while !output.is_empty() {
            output.write_blocking(io, None).unwrap();
          }
          io.flush(None).unwrap();
        }
        let exposed_now = conn.io.as_ref().unwrap().progress().exposed() > conn.mark;
        assert!(exposed_now);
        conn.engine.handle_sent(Instant::now(), 1, 0, true);

        killer.shutdown(Shutdown::Write).unwrap();
        let PumpExit::Err(err) = conn.pump(Goal::Head) else {
          panic!("body write must fail after shutdown");
        };
        assert!(
          matches!(err.kind(), ErrorKind::Closed | ErrorKind::Io),
          "unexpected error kind: {:?}",
          err.kind()
        );
        assert_eq!(
          err.retry_class(),
          expected,
          "is_reader={is_reader}, reused={reused}"
        );
        assert!(conn.sending.is_none());
        if is_reader {
          assert_eq!(reads.load(Ordering::SeqCst), 1);
        }
        drop(conn);
        let _ = done_tx.send(());
        srv.join().unwrap();
      }
    }
  }
}
