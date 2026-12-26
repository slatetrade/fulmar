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
  fmt, io,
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
  /// `total` bounds the whole exchange, including reading the response body. A final response
  /// carrying `Connection: close` before the request is completely sent discards the remaining
  /// request body.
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
  head_sent: bool,
  abandoned_send: bool,
  write_stalled: bool,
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
      head_sent: false,
      abandoned_send: false,
      write_stalled: false,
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
    self.head_sent = false;
    self.abandoned_send = false;
    self.write_stalled = false;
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
      head_sent,
      abandoned_send,
      write_stalled,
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

    // When the previous write took nothing during a duplex transfer, probe the first write round
    // with `now` (no wait) instead of 50 ms so buffered response reads drain without pausing while
    // still advancing the upload as soon as socket room appears.
    let mut instant_write = *write_stalled;
    let mut just_read = false;

    let exit = loop {
      let now = Instant::now();

      if !just_read {
        // 0. Request body.
        if engine.upload_cancelled() {
          *sending = None;
          output.clear();
          *unflushed = false;
          *abandoned_send = true;
          io.stop_writing();
        } else if sending.is_some() && failed.is_none() {
          if *final_head && !engine.may_send_body() {
            let expected_zero = matches!(
              sending,
              Some(Sending::Reader {
                length: BodyLength::Exact(0),
                ..
              })
            );
            *sending = None;
            if !expected_zero {
              output.clear();
              *unflushed = false;
              *abandoned_send = true;
              io.stop_writing();
            }
          } else {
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
                    if let Err(err) = output
                      .frame_and_push(piece, coalesce, |buf| engine.frame_data(piece_len, buf))
                    {
                      stage_err = Some(stage_body_error(err, engine.retry_class()));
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
                  match read_reader_chunk(reader.as_mut()) {
                    Err(err) => {
                      *used = true;
                      break PumpExit::Err(
                        Error::new(ErrorKind::BodySource, engine.retry_class()).with_source(err),
                      );
                    }
                    Ok(None) => {
                      *used = true;
                      if let Err(err) =
                        output.write_with(|buf| engine.finish(now, FieldList::default(), buf))
                      {
                        break PumpExit::Err(stage_body_error(err, engine.retry_class()));
                      }
                      *sending = None;
                    }
                    Ok(Some(piece)) => {
                      *used = true;
                      let piece_len = u64::try_from(piece.len()).unwrap_or(u64::MAX);
                      if let Err(err) = output
                        .frame_and_push(piece, coalesce, |buf| engine.frame_data(piece_len, buf))
                      {
                        break PumpExit::Err(stage_body_error(err, engine.retry_class()));
                      }
                    }
                  }
                } else if !*head_sent
                  || instant_write
                  || !output.is_empty()
                  || io.waiting() > 0
                  || *unflushed
                {
                  // Finish writing and flushing the request head and any previously pulled chunk
                  // (plaintext, sealed TLS bytes, or an outstanding flush) before calling a
                  // potentially blocking reader again.
                } else if engine.may_send_body() && output.len() < *send_high_water {
                  // Pull one piece per round so slow readers stream steadily instead of stalling
                  // until the staging queue reaches `send_high_water`.
                  match read_reader_chunk(reader.as_mut()) {
                    Err(err) => {
                      *used = true;
                      break PumpExit::Err(
                        Error::new(ErrorKind::BodySource, engine.retry_class()).with_source(err),
                      );
                    }
                    Ok(Some(piece)) => {
                      *used = true;
                      let piece_len = u64::try_from(piece.len()).unwrap_or(u64::MAX);
                      if let Err(err) = output
                        .frame_and_push(piece, coalesce, |buf| engine.frame_data(piece_len, buf))
                      {
                        break PumpExit::Err(stage_body_error(err, engine.retry_class()));
                      }
                    }
                    Ok(None) => {
                      *used = true;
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
              None => {}
            }
          }
        }

        // 1. Output.
        if failed.is_none()
          && !*abandoned_send
          && !engine.upload_cancelled()
          && (!output.is_empty() || io.waiting() > 0 || *unflushed)
        {
          let wire_before = io.progress().wire();
          let mut write_err: Option<Error> = None;
          let deadline = earlier_instant(engine.deadline(), *total);
          // While a request body is on its way, cap each write wait to 50 ms so an early answer or
          // duplex response is heard promptly instead of blocking for the whole write timeout.
          // After a stalled write, give the first round of the next pump call no wait time.
          let write_until = if instant_write {
            earlier_instant(Some(now), deadline)
          } else if *has_request_body {
            earlier_instant(Instant::now().checked_add(BODY_WRITE_SLICE), deadline)
          } else {
            deadline
          };
          instant_write = false;

          let mut took_nothing = false;
          if !output.is_empty() {
            match output.write_blocking(io, write_until) {
              Ok(None) => {
                took_nothing = true;
              }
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
              Ok(None) => {
                took_nothing = true;
              }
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
          *write_stalled = write_err.is_none() && took_nothing && sent == 0;
          if write_err.is_none() && output.is_empty() && io.waiting() == 0 && !*unflushed {
            *head_sent = true;
          }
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
        } else {
          *write_stalled = false;
          instant_write = false;
        }
      }
      just_read = false;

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
            *abandoned_send = true;
            io.stop_writing();
          } else if !engine.may_send_body() && sending.is_some() {
            let expected_zero = matches!(
              sending,
              Some(Sending::Reader {
                length: BodyLength::Exact(0),
                ..
              })
            );
            *sending = None;
            if !expected_zero {
              output.clear();
              *unflushed = false;
              *abandoned_send = true;
              io.stop_writing();
            }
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

          if engine.wants_read() {
            let wants_write = failed.is_none()
              && !*abandoned_send
              && !engine.upload_cancelled()
              && (!output.is_empty()
                || io.waiting() > 0
                || *unflushed
                || (sending.is_some() && engine.may_send_body()));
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

/// Reads up to 16 KiB from `reader`, retrying on `Interrupted`. Returns `Ok(None)` at EOF.
fn read_reader_chunk(reader: &mut dyn io::Read) -> io::Result<Option<Bytes>> {
  let mut buf = Vec::new();
  buf.try_reserve_exact(READER_CHUNK).map_err(|_| {
    io::Error::new(
      io::ErrorKind::OutOfMemory,
      "failed to allocate reader chunk",
    )
  })?;
  buf.resize(READER_CHUNK, 0);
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
    net::{TcpListener, TcpStream},
    sync::{
      Mutex,
      atomic::{AtomicBool, Ordering},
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
  /// request goes out beside the pump, whose first round then only reads.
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

    let Conn { io, output, .. } = &mut *conn;
    let io = io.as_mut().unwrap();
    while !output.is_empty() {
      output.write_blocking(io, None).unwrap();
    }
    conn.write_stalled = true;

    let PumpExit::Err(err) = conn.pump(Goal::Head) else {
      panic!("nobody answers");
    };
    assert_eq!(err.kind(), ErrorKind::Closed);
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    srv.join().unwrap();
  }

  /// After a stalled write during a duplex exchange, every following read probes the socket write
  /// without waiting 50 ms until a write actually makes progress.
  #[test]
  fn stalled_duplex_reads_do_not_wait_every_second_call() {
    use std::io::Write as _;

    const BODY_LEN: usize = 64 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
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
      // Stop reading the request body so the client's send buffer fills up, and send the response.
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {BODY_LEN}\r\n\r\n");
      sock.write_all(resp.as_bytes()).unwrap();
      sock.write_all(&vec![b'r'; BODY_LEN]).unwrap();
      sock.flush().unwrap();
      let _ = done_rx.recv();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let limits = fulmar_proto::Limits::client().with_send_high_water(16 * 1024 * 1024);
    let options = ClientOptions::new().with_limits(limits);
    let home = RecordingHome {
      parked: Arc::new(Mutex::new(None)),
    };

    // Large upload body with high water above loopback buffer so the first pump stalls writes.
    let upload = vec![b'u'; 12 * 1024 * 1024];
    let req = Request::post(&format!("http://{addr}/duplex"))
      .unwrap()
      .map_body(|_| SendBody::Known(Body::from(upload)));
    let Ok(mut conn) = Box::new(Conn::new(stream, &options)).begin(home, req, None) else {
      panic!("request must stage");
    };

    let PumpExit::Response(head) = conn.pump(Goal::Head) else {
      panic!("expected 200 response head");
    };
    assert_eq!(head.status(), fulmar_proto::StatusCode::OK);

    // Ensure the first write stall has occurred (at most one 50 ms slice), then read 12 consecutive
    // 1 KiB chunks. Without instant write probes, every second read would stall for 50 ms (>= 300 ms).
    let mut chunk = [0u8; 1024];
    let mut total_read = 0usize;
    while !conn.write_stalled && total_read < BODY_LEN - 12 * 1024 {
      match conn.pump(Goal::Direct(&mut chunk)) {
        PumpExit::Direct(n) if n > 0 => total_read += n,
        other => panic!(
          "unexpected pump exit before stall: {}",
          matches!(other, PumpExit::Err(_))
        ),
      }
    }
    assert!(
      conn.write_stalled,
      "send buffer should stall while server stops reading the upload"
    );

    let start = Instant::now();
    for _ in 0..12 {
      match conn.pump(Goal::Direct(&mut chunk)) {
        PumpExit::Direct(n) if n > 0 => {
          total_read += n;
          assert!(
            conn.write_stalled,
            "write_stalled must remain set while socket accepts 0 bytes"
          );
        }
        _ => panic!("expected response chunk during stalled duplex read"),
      }
    }
    let elapsed = start.elapsed();
    assert!(
      elapsed < Duration::from_millis(200),
      "12 reads after a stalled write took {elapsed:?}; every second read must not wait 50 ms"
    );
    assert!(total_read >= 12 * 1024);

    let _ = done_tx.send(());
    drop(conn);
    srv.join().unwrap();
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
    use std::io::Write as _;

    const UPLOAD_LEN: usize = 12 * 1024 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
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
      // Stop reading the request body so the client's loopback send buffer fills and leaves tail
      // bytes in `output`, then reply with `200 OK` and `Connection: close`.
      sock
        .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\ndone")
        .unwrap();
      sock.flush().unwrap();
      let _ = done_rx.recv();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let limits = fulmar_proto::Limits::client().with_send_high_water(16 * 1024 * 1024);
    let options = ClientOptions::new().with_limits(limits);
    let home = RecordingHome {
      parked: Arc::new(Mutex::new(None)),
    };

    let req = Request::post(&format!("http://{addr}/early-close"))
      .unwrap()
      .map_body(|_| SendBody::Known(Body::from(vec![b'u'; UPLOAD_LEN])));
    let Ok(mut conn) = Box::new(Conn::new(stream, &options)).begin(home, req, None) else {
      panic!("request must stage");
    };

    let PumpExit::Response(head) = conn.pump(Goal::Head) else {
      panic!("expected early 200 response head");
    };
    assert_eq!(head.status(), fulmar_proto::StatusCode::OK);
    assert!(
      conn.sending.is_none(),
      "whole body must have been framed into output before the response arrived"
    );
    assert!(
      conn.engine.upload_cancelled(),
      "engine must cancel the upload on an early Connection: close response"
    );
    assert!(
      conn.output.is_empty() && conn.abandoned_send,
      "blocking client must discard remaining buffered upload tail on early Connection: close"
    );

    let mut body = [0u8; 8];
    let PumpExit::Direct(n) = conn.pump(Goal::Direct(&mut body)) else {
      panic!("expected response body bytes");
    };
    assert_eq!(&body[..n], b"done");
    assert!(matches!(conn.pump(Goal::Direct(&mut body)), PumpExit::End));

    let _ = done_tx.send(());
    drop(conn);
    srv.join().unwrap();
  }

  /// During a stalled duplex write with a `SendBody::Reader` whose staged output is still below
  /// `send_high_water`, the zero-wait write probe must not block in `read_reader_chunk` before
  /// delivering buffered response bytes to the caller.
  #[test]
  fn stalled_duplex_probe_delivers_buffered_response_before_blocking_reader() {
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

    // Flush the head so the server replies `200 OK` + `hello`, then receive the head and stage a
    // short 64-byte chunk (`output.len() < send_high_water`) with `write_stalled = true`.
    let PumpExit::Response(head) = conn.pump(Goal::Head) else {
      panic!("expected 200 response head");
    };
    assert_eq!(head.status(), fulmar_proto::StatusCode::OK);

    // Stage a 64-byte chunk into `output` without writing it, mark `write_stalled`, and arm the
    // blocking upload gate to reproduce a stalled socket with `output.len() < send_high_water`
    // and buffered response bytes.
    let mut short_chunk = [0u8; 64];
    short_chunk.fill(b'a');
    let chunk_bytes = Bytes::copy_from_slice(&short_chunk);
    assert!(
      conn
        .output
        .frame_and_push(chunk_bytes, false, |buf| conn.engine.frame_data(64, buf))
        .is_ok()
    );
    conn.head_sent = true;
    conn.write_stalled = true;
    gate_armed.store(true, Ordering::SeqCst);

    // Next pump MUST deliver the buffered response bytes without calling `GatedReader::read` (which
    // would block for 2 s waiting on `gate_tx`).
    let mut out = [0u8; 5];
    let PumpExit::Direct(n) = conn.pump(Goal::Direct(&mut out)) else {
      panic!("expected buffered response bytes without blocking on upload reader");
    };
    assert_eq!(&out[..n], b"hello");
    assert_eq!(
      pulls_after_arm.load(Ordering::SeqCst),
      0,
      "stalled-write probe must not pull the blocking upload reader before delivering buffered input"
    );

    let _ = gate_tx.send(());
    let _ = done_tx.send(());
    drop(conn);
    srv.join().unwrap();
  }

  /// When a stalled write leaves `output` empty while `*unflushed` is still set, the pump must
  /// not block on a slow reader before retrying the pending flush and delivering buffered input.
  #[test]
  fn stalled_unflushed_empty_output_delivers_buffered_response_before_blocking_reader() {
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
      sock
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
        .unwrap();
      sock.flush().unwrap();
      let _ = resp_sent_tx.send(());
      let _ = done_rx.recv();
    });

    struct GatedReader {
      resp_sent: Option<std::sync::mpsc::Receiver<()>>,
      gate_armed: Arc<AtomicBool>,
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
        self
          .gate
          .recv_timeout(Duration::from_secs(2))
          .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "blocked waiting on reader"))?;
        Ok(0)
      }
    }

    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let gate_armed = Arc::new(AtomicBool::new(false));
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
    let req = Request::post(&format!("http://{addr}/unflushed-empty"))
      .unwrap()
      .map_body(|_| SendBody::Reader(Box::new(reader), BodyLength::Unknown));
    let Ok(mut conn) = Box::new(Conn::new(stream, &ClientOptions::new())).begin(home, req, None)
    else {
      panic!("request must stage");
    };

    let PumpExit::Response(head) = conn.pump(Goal::Head) else {
      panic!("expected 200 response head");
    };
    assert_eq!(head.status(), fulmar_proto::StatusCode::OK);

    // Clear `output` and simulate a stalled flush (`output.is_empty() && unflushed && write_stalled`).
    conn.output.clear();
    assert!(conn.output.is_empty());
    conn.head_sent = true;
    conn.unflushed = true;
    conn.write_stalled = true;
    gate_armed.store(true, Ordering::SeqCst);

    let mut out = [0u8; 5];
    let PumpExit::Direct(n) = conn.pump(Goal::Direct(&mut out)) else {
      panic!("expected buffered response bytes without blocking on upload reader");
    };
    assert_eq!(&out[..n], b"hello");
    assert_eq!(
      pulls_after_arm.load(Ordering::SeqCst),
      0,
      "pending flush with empty output must not pull the blocking reader"
    );

    let _ = gate_tx.send(());
    let _ = done_tx.send(());
    drop(conn);
    srv.join().unwrap();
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
    conn.head_sent = true;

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
    conn.write_stalled = true;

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

  #[cfg(feature = "tokio")]
  #[test]
  fn cancelled_tls_upload_does_not_flush_sealed_bytes_during_response_body_read() {
    use agnostic_net::TcpListener as _;
    use fulmar_net::{
      Acceptor, AcceptorOptions, DialOptions, TlsClient, TlsServer, blocking::Dialer,
    };
    use fulmar_proto::{Origin, Scheme, Version};
    use fulmar_tls::{harness::peer, rustls_ring::DEFAULT_PROVIDER};
    use std::{future::poll_fn, io::IoSlice, sync::mpsc};

    let (addr_tx, addr_rx) = mpsc::channel();
    let (head_seen_tx, head_seen_rx) = mpsc::channel();
    let (sent_413_head_tx, sent_413_head_rx) = mpsc::channel();
    let (head_413_seen_tx, head_413_seen_rx) = mpsc::channel();

    let srv = std::thread::spawn(move || {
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

        let srv_cfg = peer::server_config(DEFAULT_PROVIDER, &[64]).unwrap();
        let tls_server = TlsServer::from_config(srv_cfg, &[Version::Http11]).unwrap();
        let acceptor =
          Acceptor::<agnostic_net::tokio::Net>::new(AcceptorOptions::new().with_tls(tls_server))
            .unwrap();

        let (tcp, _) = listener.accept().await.unwrap();
        let mut server = acceptor.accept(tcp).await.unwrap();

        let mut received = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
          let n = poll_fn(|cx| server.poll_read(cx, &mut buf)).await.unwrap();
          assert!(n > 0);
          received.extend_from_slice(&buf[..n]);
          if received.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
          }
        }
        let _ = head_seen_tx.send(());

        // Send ONLY the 413 response headers first without reading any request body bytes so the
        // client can fill the socket buffer and immediately read 413 while `io.waiting() > 0`.
        let resp_head =
          b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 16\r\n\r\n";
        let mut written = 0usize;
        while written < resp_head.len() {
          let slices = [IoSlice::new(&resp_head[written..])];
          let n = poll_fn(|cx| server.poll_write(cx, &slices)).await.unwrap();
          assert!(n > 0);
          written += n;
        }
        poll_fn(|cx| server.poll_flush(cx)).await.unwrap();
        let _ = sent_413_head_tx.send(());

        // Wait until the client has processed the 413 head, then drain kernel buffers so socket
        // write capacity returns BEFORE sending the 16-byte response body separately.
        head_413_seen_rx.recv().unwrap();
        while let Ok(Ok(n)) = tokio::time::timeout(
          Duration::from_millis(50),
          poll_fn(|cx| server.poll_read(cx, &mut buf)),
        )
        .await
        {
          if n == 0 {
            break;
          }
        }

        let resp_body = b"payload too big!";
        let mut written = 0usize;
        while written < resp_body.len() {
          let slices = [IoSlice::new(&resp_body[written..])];
          let n = poll_fn(|cx| server.poll_write(cx, &slices)).await.unwrap();
          assert!(n > 0);
          written += n;
        }
        poll_fn(|cx| server.poll_flush(cx)).await.unwrap();
      });
    });

    let addr = addr_rx.recv().unwrap();
    let cli_cfg = peer::client_config(DEFAULT_PROVIDER).unwrap();
    let tls_client = TlsClient::from_config(Arc::new(cli_cfg));
    let dialer = Dialer::new(DialOptions::new().with_tls(tls_client)).unwrap();
    let origin = Origin::new(Scheme::Https, "127.0.0.1", addr.port()).unwrap();
    let stream = dialer.dial(&origin, &[Version::Http11], None).unwrap();

    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::post(&format!("https://127.0.0.1:{}/tls-413", addr.port()))
      .unwrap()
      .map_body(|_| {
        SendBody::Reader(
          Box::new(io::repeat(b'z')),
          BodyLength::Exact(16 * 1024 * 1024),
        )
      });
    let Ok(mut conn) = Box::new(Conn::new(stream, &ClientOptions::new())).begin(home, req, None)
    else {
      panic!("request must stage");
    };

    // Flush the request head so the server pauses before reading request body bytes.
    {
      let Conn { io, output, .. } = &mut *conn;
      let io = io.as_mut().unwrap();
      while !output.is_empty() {
        output.write_blocking(io, None).unwrap();
      }
      io.flush(None).unwrap();
    }
    head_seen_rx.recv().unwrap();
    sent_413_head_rx.recv().unwrap();
    conn.head_sent = true;

    // Fill TLS backpressure AFTER the 413 head is already waiting on the socket so `io.waiting()`
    // is non-empty when `pump(Goal::Head)` receives 413 on its very first round.
    let payload = Bytes::from(vec![b't'; 16_384]);
    let mut stalled_tls = false;
    for _ in 0..4096 {
      assert!(
        conn
          .output
          .frame_and_push(payload.clone(), false, |buf| {
            conn.engine.frame_data(16_384, buf)
          })
          .is_ok()
      );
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
    assert!(stalled_tls, "expected stalled TLS upload with waiting > 0");
    conn.unflushed = true;
    conn.write_stalled = true;

    // Receive the 413 head; this cancels the upload and suppresses further TLS writes.
    let PumpExit::Response(head) = conn.pump(Goal::Head) else {
      panic!("expected early 413 response head");
    };
    assert_eq!(head.status(), fulmar_proto::StatusCode::CONTENT_TOO_LARGE);
    let wire_at_413 = conn.io.as_ref().unwrap().progress().wire();
    let waiting_at_413 = conn.io.as_ref().unwrap().waiting();
    assert!(waiting_at_413 > 0, "sealed TLS bytes must still wait");

    // Let the server drain its socket buffer and then send the 16-byte response body separately.
    head_413_seen_tx.send(()).unwrap();
    let mut body = Vec::new();
    let mut chunk = [0u8; 32];
    while body.len() < 16 {
      match conn.pump(Goal::Direct(&mut chunk)) {
        PumpExit::Direct(n) if n > 0 => body.extend_from_slice(&chunk[..n]),
        PumpExit::Err(err) => panic!("expected 413 response body, got error: {err}"),
        _ => panic!("expected 413 response body"),
      }
    }
    assert_eq!(body, b"payload too big!");
    assert_eq!(
      conn.io.as_ref().unwrap().progress().wire(),
      wire_at_413,
      "response body reads after cancelled upload must not transmit pending TLS records"
    );
    assert_eq!(
      conn.io.as_ref().unwrap().waiting(),
      waiting_at_413,
      "sealed upload records must remain unsent until abort on drop"
    );

    conn.complete_exchange();
    assert!(
      parked.lock().unwrap().is_none(),
      "connection with cancelled TLS upload must not be reused"
    );
    srv.join().unwrap();
  }
}
