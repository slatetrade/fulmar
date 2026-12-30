//! Core HTTP/1.1 client connection state machine (`H1Connection` and `Conn`).
//!
//! One party drives a connection at a time: first the request future, then the
//! response body. There is one place that parks a connection back into its
//! [`Parking`] home and one place (`Drop` for `Conn`) that closes it.

use crate::{
  common::{
    DIRECT_CHUNK_MIN, HandleOutcome, MAX_SPOILED_READS, RESERVED_FIELDS, earlier_instant,
    encode_request_head, handle_engine_step, resolve_connect_info, stage_body_error,
  },
  driver::client::{Switch, Upgraded},
  engine::{self, ClientEvent, FieldList},
  options::ClientOptions,
  output::{Output, StageError},
};
use agnostic_net::Net;
use fulmar_net::{
  __probe::{
    ConnProbe, bump_timer_ready, bump_write_timeout, epoch_ms, register_conn, unregister_conn,
  },
  Exclusive, LazyTimer, NetStream, Parking, Watch,
};
use fulmar_proto::{
  Body, BodyLength, BodyParts, BodySource, Bytes, ConnectInfo, DirectRead, Error, ErrorKind,
  Fields, InputEnd, Limit, Phase, Request, RequestHead, RequestOptions, Response, ResponseHead,
  RetryClass, SendError,
};
use std::{
  alloc::Global,
  fmt,
  future::Future,
  pin::Pin,
  sync::{Arc, atomic::Ordering},
  task::{Context, Poll, Waker},
  time::{Duration, Instant},
};

/// Maximum pump rounds in a single poll before yielding back to the executor.
const MAX_ROUNDS: usize = 32;

/// Maximum time to wait for an early response after an outbound write fails
/// before the final response head has arrived.
const FAILED_WRITE_READ_WAIT: Duration = Duration::from_secs(1);
/// An HTTP/1.1 client connection as a connection pool holds it.
///
/// Stored behind one pointer (`Box`). `H` is where the connection returns when
/// an exchange ends cleanly (for example a pool's `Home`). Implements
/// [`Exclusive`] for every `H: Send + 'static` so pool types can name each other.
pub struct H1Connection<N: Net, H> {
  inner: Box<Conn<N, H>>,
}

impl<N: Net, H> H1Connection<N, H> {
  /// Wraps a dialled [`NetStream`] in an HTTP/1.1 client connection using `options`.
  pub fn new(stream: NetStream<N::TcpStream>, options: &ClientOptions) -> Self {
    Self {
      inner: Box::new(Conn::new(stream, options)),
    }
  }
}

impl<N: Net, H: Parking<Self>> H1Connection<N, H> {
  /// Sends `request` on this connection and resolves with the final response head.
  ///
  /// The response's [`Body`] takes ownership of the connection and parks it in
  /// `home` when the response completes cleanly. `total` bounds the whole
  /// exchange, including reading the response body. Dropping this future before
  /// the final head arrives closes the connection.
  ///
  /// A final response can come before the request is completely sent. With
  /// `Connection: close` it discards the remaining request body at once.
  /// Otherwise the upload goes on while the response body is read, and what is
  /// left at its end is discarded. Neither is an error, and the server may have
  /// only a part of the request body.
  pub async fn send_request(
    self,
    home: H,
    request: Request,
    total: Option<Instant>,
  ) -> Result<Response, SendError> {
    ExchangeFuture::new(self.inner, home, request, total).await
  }

  /// Sends an upgrade request (`Request::with_upgrade`) and consumes the connection.
  ///
  /// On `101 Switching Protocols`, yields [`Switch::Switched`] with the underlying
  /// stream holding any early bytes behind the 101 head. Any other final answer
  /// yields [`Switch::Refused`], and the connection closes behind its body.
  pub(crate) async fn upgrade(
    self,
    request: Request,
    total: Option<Instant>,
  ) -> Result<Switch<N>, SendError> {
    UpgradeFuture::new(self.inner, request, total).await
  }
}

impl<N: Net, H: Send + 'static> Exclusive for H1Connection<N, H> {
  fn poll_spoiled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    self.inner.poll_spoiled(cx)
  }
}

impl<N: Net, H> fmt::Debug for H1Connection<N, H> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("H1Connection")
      .field("inner", &self.inner)
      .finish()
  }
}

/// Whether an exchange expects a normal HTTP response or a protocol upgrade.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExchangeMode {
  Request,
  Upgrade,
}

/// Outbound request body state during an exchange.
enum Sending {
  Known {
    data: Bytes,
    trailers: Option<Fields>,
  },
  Streamed {
    body: Body,
    has_trailers: bool,
    used: bool,
  },
}

/// Marks a finished `Body` complete without polling its source again.
fn complete_body(body: Body) {
  if let BodyParts::Source(source) = body.into_parts() {
    source.complete();
  }
}

/// Saved request components for returning an unconsumed request inside [`SendError`].
enum SavedRequest {
  Known {
    head: RequestHead,
    options: RequestOptions,
    data: Bytes,
    trailers: Option<Fields>,
  },
  Streamed {
    head: RequestHead,
    options: RequestOptions,
  },
}

/// What a single pump call is driving toward.
enum Goal<'a> {
  Head,
  Bytes,
  Direct(&'a mut [u8]),
}

/// Outcome of one [`Conn::pump`] invocation.
enum PumpExit {
  Pending,
  Response(ResponseHead),
  Switched(ResponseHead),
  Bytes(Bytes),
  Direct(usize),
  End,
  Err(Error),
}

/// Single-owner HTTP/1.1 connection state behind [`H1Connection`]'s `Box`.
struct Conn<N: Net, H> {
  engine: engine::ClientConnection,
  io: Option<NetStream<N::TcpStream>>,
  output: Output,
  timer: LazyTimer<N::Runtime>,
  watch: Watch,
  probe: Arc<ConnProbe>,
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
  failed_read_until: Option<Instant>,
  unflushed: bool,
  final_head: bool,
  lent: usize,
  to_come: BodyLength,
  trailers: Option<Fields>,
  total: Option<Instant>,
  home: Option<H>,
}

impl<N: Net, H> Conn<N, H> {
  fn new(stream: NetStream<N::TcpStream>, options: &ClientOptions) -> Self {
    let info = resolve_connect_info(stream.info());
    let limits = options.limits();
    let timeouts = options.timeouts();
    let watch = Watch::new();
    let local_port = info.local().map_or(0, |a| a.port());
    let peer_port = info.peer().map_or(0, |a| a.port());
    let probe = register_conn(watch.waker().data() as usize, local_port, peer_port);
    Self {
      engine: engine::ClientConnection::new(limits, timeouts),
      io: Some(stream),
      output: Output::new(),
      timer: LazyTimer::new(),
      watch,
      probe,
      info,
      send_high_water: limits.send_high_water().max(1),
      max_drain: limits.max_drain_bytes(),
      forward_proxy: options.is_forward_proxy(),
      proxy_authorization: options.proxy_authorization(),
      sending: None,
      saved: None,
      mark: 0,
      failed: None,
      failed_read_until: None,
      unflushed: false,
      final_head: false,
      lent: 0,
      to_come: BodyLength::Exact(0),
      trailers: None,
      total: None,
      home: None,
    }
  }

  /// Clears all per-exchange fields before parking this connection for reuse.
  fn clear_exchange(&mut self) {
    self.probe.in_exchange.store(false, Ordering::Relaxed);
    self.sending = None;
    self.saved = None;
    self.mark = 0;
    self.failed = None;
    self.failed_read_until = None;
    self.unflushed = false;
    self.final_head = false;
    self.lent = 0;
    self.to_come = BodyLength::Exact(0);
    self.trailers = None;
    self.total = None;
  }

  /// Reconstructs the request for [`SendError`] if the body was known or no piece
  /// of a streamed body was taken yet.
  fn take_recoverable_request(&mut self) -> Option<Box<Request>> {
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
        Some(Box::new(Request::from_parts(head, body, options)))
      }
      SavedRequest::Streamed { head, options } => {
        if let Some(Sending::Streamed { used: false, .. }) = self.sending
          && let Some(Sending::Streamed { body, .. }) = self.sending.take()
        {
          return Some(Box::new(Request::from_parts(head, body, options)));
        }
        None
      }
    }
  }

  /// Checks whether an idle connection has closed, failed, or received unsolicited bytes.
  fn poll_spoiled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
    self.probe.spoiled_polls.fetch_add(1, Ordering::Relaxed);
    self
      .probe
      .last_spoiled_ms
      .store(epoch_ms(), Ordering::Relaxed);
    self.watch.register(cx.waker());
    let Self {
      engine, io, watch, ..
    } = self;
    let Some(io) = io.as_mut() else {
      return Poll::Ready(());
    };
    if !engine.is_reusable() {
      io.settle();
      return Poll::Ready(());
    }

    let now = LazyTimer::<N::Runtime>::now();
    let mut wcx = Context::from_waker(watch.waker());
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
              return Poll::Ready(());
            }
          }
          Err(_) => {
            io.settle();
            return Poll::Ready(());
          }
        }
      }

      match io.poll_fill(&mut wcx, usize::MAX) {
        Poll::Pending => {
          io.settle();
          return Poll::Pending;
        }
        Poll::Ready(Ok(0)) => {
          engine.handle_eof(now, io.input_end().unwrap_or(InputEnd::Clean));
          io.settle();
          return Poll::Ready(());
        }
        Poll::Ready(Ok(_)) => {
          reads = reads.saturating_add(1);
          if reads > MAX_SPOILED_READS {
            io.settle();
            return Poll::Ready(());
          }
        }
        Poll::Ready(Err(_)) => {
          engine.handle_failed(now, false);
          io.settle();
          return Poll::Ready(());
        }
      }
    }
  }

  /// Drives both directions and deadlines for one poll toward `goal`.
  fn pump(&mut self, cx: &mut Context<'_>, mut goal: Goal<'_>) -> PumpExit {
    self.watch.register(cx.waker());

    let Self {
      engine,
      io,
      output,
      timer,
      watch,
      probe,
      send_high_water,
      sending,
      mark,
      failed,
      failed_read_until,
      unflushed,
      final_head,
      lent,
      to_come,
      trailers,
      total,
      ..
    } = self;

    let Some(io) = io.as_mut() else {
      return PumpExit::Err(Error::new(ErrorKind::Closed, engine.retry_class()));
    };

    let mut wcx = Context::from_waker(watch.waker());
    let now = LazyTimer::<N::Runtime>::now();
    let is_body_goal = matches!(goal, Goal::Bytes | Goal::Direct(_));
    if let Some(total_at) = *total
      && total_at <= now
    {
      let class = if io.progress().exposed() > *mark {
        RetryClass::Unknown
      } else {
        RetryClass::Unprocessed
      };
      let err = Error::new(ErrorKind::Timeout(Phase::Total), class);
      if is_body_goal && failed.is_none() {
        *failed = Some(err.clone());
      }
      output.settle();
      io.settle();
      return PumpExit::Err(err);
    }
    if is_body_goal {
      engine.want_body(now);
    }

    let mut result = None;
    // A read of the body asks the engine first: it knows the end of a whole
    // answer without another byte, and a request body that fails must not hide it.
    let mut skip_outbound_for_input = is_body_goal || !io.filled().is_empty();

    for _ in 0..MAX_ROUNDS {
      let levels_before = (
        engine.may_send_body(),
        engine.wants_read(),
        engine.readable_directly(),
      );
      let mut moved = false;

      // 0. Request body.
      // When unread input is waiting in the receive window, defer outbound
      // staging and writing until step 2 hands those bytes to the engine so an
      // early rejection (e.g. 413) cancels the upload before polling `sending` or
      // writing another batch.
      let defer_outbound = skip_outbound_for_input;
      skip_outbound_for_input = false;

      if engine.upload_cancelled() {
        if sending.take().is_some() {
          moved = true;
        }
        if !output.is_empty() {
          output.clear();
          moved = true;
        }
        *unflushed = false;
      } else if !defer_outbound && sending.is_some() && failed.is_none() {
        if *final_head && !engine.may_send_body() {
          let full = engine.body_is_full();
          if let Some(Sending::Streamed { body, .. }) = sending.take()
            && full
          {
            complete_body(body);
          }
          if !full {
            output.clear();
          }
          moved = true;
        } else {
          let coalesce = !io.is_write_vectored();
          match sending.as_mut() {
            Some(Sending::Known {
              data,
              trailers: req_trailers,
            }) => {
              while engine.may_send_body() && output.len() < *send_high_water {
                if !data.is_empty() {
                  let take = data.len().min(*send_high_water);
                  let piece = data.split_to(take);
                  let piece_len = u64::try_from(piece.len()).unwrap_or(u64::MAX);
                  if let Err(err) =
                    output.frame_and_push(piece, coalesce, |buf| engine.frame_data(piece_len, buf))
                  {
                    result = Some(PumpExit::Err(stage_body_error(err, engine.retry_class())));
                    break;
                  }
                  moved = true;
                  if engine.body_is_full() {
                    if let Err(err) =
                      output.write_with(|buf| engine.finish(now, FieldList::default(), buf))
                    {
                      result = Some(PumpExit::Err(stage_body_error(err, engine.retry_class())));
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
                    result = Some(PumpExit::Err(stage_body_error(err, engine.retry_class())));
                    break;
                  }
                  *sending = None;
                  moved = true;
                  break;
                }
              }
            }
            Some(Sending::Streamed {
              body,
              has_trailers,
              used,
            }) => {
              if engine.body_is_full() {
                if let Err(err) =
                  output.write_with(|buf| engine.finish(now, FieldList::default(), buf))
                {
                  result = Some(PumpExit::Err(stage_body_error(err, engine.retry_class())));
                } else {
                  if let Some(Sending::Streamed { body, .. }) = sending.take() {
                    complete_body(body);
                  }
                  moved = true;
                }
              } else {
                while engine.may_send_body() && output.len() < *send_high_water {
                  match body.poll_data(&mut wcx) {
                    Poll::Pending => break,
                    Poll::Ready(Some(Err(err))) => {
                      *used = true;
                      result = Some(PumpExit::Err(
                        Error::new(ErrorKind::BodySource, engine.retry_class()).with_source(err),
                      ));
                      break;
                    }
                    Poll::Ready(Some(Ok(piece))) => {
                      *used = true;
                      moved = true;
                      let piece_len = u64::try_from(piece.len()).unwrap_or(u64::MAX);
                      if let Err(err) = output
                        .frame_and_push(piece, coalesce, |buf| engine.frame_data(piece_len, buf))
                      {
                        result = Some(PumpExit::Err(stage_body_error(err, engine.retry_class())));
                        break;
                      }
                      if engine.body_is_full() {
                        if let Err(err) =
                          output.write_with(|buf| engine.finish(now, FieldList::default(), buf))
                        {
                          result = Some(PumpExit::Err(stage_body_error(err, engine.retry_class())));
                          break;
                        }
                        if let Some(Sending::Streamed { body, .. }) = sending.take() {
                          complete_body(body);
                        }
                        break;
                      }
                    }
                    Poll::Ready(None) => {
                      *used = true;
                      moved = true;
                      let req_trailers = body.trailers();
                      let list = if *has_trailers {
                        req_trailers
                          .as_ref()
                          .map_or(FieldList::default(), FieldList::from)
                      } else {
                        if let Some(dropped) = &req_trailers
                          && !dropped.is_empty()
                        {
                          fulmar_trace::warn!(
                            trailers = dropped.len(),
                            "dropping trailers from counted HTTP/1.1 request body"
                          );
                        }
                        FieldList::default()
                      };
                      if let Err(err) = output.write_with(|buf| engine.finish(now, list, buf)) {
                        result = Some(PumpExit::Err(stage_body_error(err, engine.retry_class())));
                        break;
                      }
                      *sending = None;
                      break;
                    }
                  }
                }
              }
            }
            None => {}
          }
        }
      }

      if result.is_some() {
        break;
      }

      // 1. Output.
      if !defer_outbound
        && failed.is_none()
        && !engine.upload_cancelled()
        && (!output.is_empty() || io.waiting() > 0 || *unflushed)
      {
        let wire_before = io.progress().wire();
        let mut write_err: Option<Error> = None;

        if !output.is_empty() {
          match output.poll_write(io, &mut wcx) {
            Poll::Pending => {}
            Poll::Ready(Ok(n)) => {
              if n > 0 {
                *unflushed = true;
                moved = true;
              }
            }
            Poll::Ready(Err(err)) => {
              write_err = Some(err);
            }
          }
        }

        if write_err.is_none() && (*unflushed || io.waiting() > 0) {
          match io.poll_flush(&mut wcx) {
            Poll::Pending => {}
            Poll::Ready(Ok(())) => {
              if *unflushed {
                *unflushed = false;
                moved = true;
              }
            }
            Poll::Ready(Err(err)) => {
              write_err = Some(err);
            }
          }
        }

        let progress = io.progress();
        let sent =
          usize::try_from(progress.wire().saturating_sub(wire_before)).unwrap_or(usize::MAX);
        if sent > 0 {
          moved = true;
        }
        let exposed = progress.exposed() > *mark;

        if let Some(err) = write_err {
          *failed = Some(err);
          output.clear();
          *unflushed = false;
          let keep_for_recovery =
            !*final_head && matches!(sending, Some(Sending::Streamed { used: false, .. }));
          if !keep_for_recovery {
            *sending = None;
          }
          // Behind the final head the upload is abandoned; tell the engine `left = 0` so
          // the write clock stops and cannot abort an ongoing response body read.
          // Before the final head we are no longer writing either, so clear `left` as well
          // and let `failed_read_until` / `response_head` / `total` bound the read wait.
          engine.handle_sent(now, sent, 0, exposed);
          moved = true;
        } else {
          let left = output.len().saturating_add(io.waiting());
          engine.handle_sent(now, sent, left, exposed);
        }
      }

      // 2. Input.
      if *lent > 0 {
        match &mut goal {
          Goal::Bytes => {
            let available = *lent;
            let copy_res = {
              let slice = io.filled().get(..available).unwrap_or_default();
              Bytes::try_copy_from_slice_in(slice, Global)
            };
            match copy_res {
              Ok(bytes) => {
                io.consume(available);
                *lent = 0;
                if let BodyLength::Exact(rem) = to_come {
                  *rem = rem.saturating_sub(u64::try_from(available).unwrap_or(u64::MAX));
                }
                engine.body_paused();
                result = Some(PumpExit::Bytes(bytes));
                break;
              }
              Err(_) => {
                result = Some(PumpExit::Err(Error::new(
                  ErrorKind::Internal,
                  engine.retry_class(),
                )));
                break;
              }
            }
          }
          Goal::Direct(into) => {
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
            result = Some(PumpExit::Direct(take));
            break;
          }
          Goal::Head => {}
        }
      }

      let outcome = handle_engine_step(engine, now, io.filled(), trailers);

      match outcome {
        HandleOutcome::Fault(err) => {
          result = Some(PumpExit::Err(err));
          break;
        }
        HandleOutcome::Response {
          consumed,
          length,
          head,
        } => {
          io.consume(consumed);
          *final_head = true;
          *failed_read_until = None;
          *to_come = length;
          if engine.upload_cancelled() {
            *sending = None;
            output.clear();
            *unflushed = false;
          } else if !engine.may_send_body() && sending.is_some() {
            let full = engine.body_is_full();
            if let Some(Sending::Streamed { body, .. }) = sending.take()
              && full
            {
              complete_body(body);
            }
            if !full {
              output.clear();
            }
          }
          if failed.is_some() {
            engine.handle_sent(now, 0, 0, io.progress().exposed() > *mark);
          }
          result = Some(match head {
            Ok(head) => PumpExit::Response(head),
            Err(kind) => PumpExit::Err(Error::new(kind, engine.retry_class())),
          });
          break;
        }
        HandleOutcome::Data { prefix, data_len } => {
          io.consume(prefix);
          *lent = data_len;
          skip_outbound_for_input = true;
          continue;
        }
        HandleOutcome::Trailer { consumed, err } => {
          io.consume(consumed);
          if let Some(kind) = err {
            result = Some(PumpExit::Err(Error::new(kind, engine.retry_class())));
            break;
          }
          skip_outbound_for_input = true;
          continue;
        }
        HandleOutcome::Interim { consumed } => {
          io.consume(consumed);
          if !io.filled().is_empty() {
            skip_outbound_for_input = true;
          }
          continue;
        }
        HandleOutcome::End { consumed } => {
          io.consume(consumed);
          *to_come = BodyLength::Exact(0);
          result = Some(PumpExit::End);
          break;
        }
        HandleOutcome::Switched { consumed, head } => {
          io.consume(consumed);
          result = Some(match head {
            Ok(head) => PumpExit::Switched(head),
            Err(kind) => PumpExit::Err(Error::new(kind, engine.retry_class())),
          });
          break;
        }
        HandleOutcome::NeedMore { consumed } => {
          io.consume(consumed);
          if consumed > 0 {
            moved = true;
          } else if io.input_end().is_some() {
            // After EOF, the engine must either produce an event/fault or consume bytes.
            result = Some(PumpExit::Err(Error::new(
              ErrorKind::Internal,
              engine.retry_class(),
            )));
            break;
          }

          // The window may hold no more than a chunk's line end, and the next
          // chunk may be here already. The upload has its turn before that.
          if defer_outbound
            && is_body_goal
            && (sending.is_some() || !output.is_empty() || *unflushed)
          {
            continue;
          }

          if engine.wants_read() {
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
              match io.poll_read(&mut wcx, dst) {
                Poll::Ready(Ok(0)) => {
                  engine.handle_eof(now, io.input_end().unwrap_or(InputEnd::Clean));
                  continue;
                }
                Poll::Ready(Ok(read)) => {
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
                    result = Some(PumpExit::Err(err));
                  } else {
                    if let BodyLength::Exact(rem) = to_come {
                      *rem = rem.saturating_sub(u64::try_from(read).unwrap_or(u64::MAX));
                    }
                    engine.body_paused();
                    result = Some(PumpExit::Direct(read));
                  }
                  break;
                }
                Poll::Ready(Err(err)) => {
                  engine.handle_failed(now, io.progress().exposed() > *mark);
                  result = Some(PumpExit::Err(
                    Error::new(err.kind(), engine.retry_class()).with_source(err),
                  ));
                  break;
                }
                Poll::Pending => {}
              }
            } else {
              let fill = io.poll_fill(&mut wcx, usize::MAX);
              // A read over TLS flushes first, so the request may have gone out in it. A failure
              // can be judged before the next write reports that.
              engine.note_exposed(io.progress().exposed() > *mark);
              match fill {
                Poll::Ready(Ok(0)) => {
                  engine.handle_eof(now, io.input_end().unwrap_or(InputEnd::Clean));
                  skip_outbound_for_input = true;
                  continue;
                }
                Poll::Ready(Ok(_)) => {
                  skip_outbound_for_input = true;
                  continue;
                }
                Poll::Ready(Err(err)) => {
                  engine.handle_failed(now, io.progress().exposed() > *mark);
                  result = Some(PumpExit::Err(
                    Error::new(err.kind(), engine.retry_class()).with_source(err),
                  ));
                  break;
                }
                Poll::Pending => {
                  if !*final_head && let Some(write_err) = failed.clone() {
                    if let Some(until) = *failed_read_until {
                      if now >= until {
                        engine.handle_failed(now, io.progress().exposed() > *mark);
                        result = Some(PumpExit::Err(
                          Error::new(write_err.kind(), engine.retry_class()).with_source(write_err),
                        ));
                        break;
                      }
                    } else if let Some(until) = now.checked_add(FAILED_WRITE_READ_WAIT) {
                      *failed_read_until = Some(until);
                    } else {
                      engine.handle_failed(now, io.progress().exposed() > *mark);
                      result = Some(PumpExit::Err(
                        Error::new(write_err.kind(), engine.retry_class()).with_source(write_err),
                      ));
                      break;
                    }
                  }
                }
              }
            }
          } else if !*final_head && let Some(write_err) = failed.clone() {
            engine.handle_failed(now, io.progress().exposed() > *mark);
            result = Some(PumpExit::Err(
              Error::new(write_err.kind(), engine.retry_class()).with_source(write_err),
            ));
            break;
          }
        }
      }

      // 3. Time.
      // If buffered input deferred steps 0–1 this round and step 2 has now
      // inspected the buffered bytes without filling more, run one more round
      // with outbound enabled before timing out or yielding `Pending`.
      if defer_outbound
        && failed.is_none()
        && !engine.upload_cancelled()
        && (sending.is_some() || !output.is_empty() || io.waiting() > 0 || *unflushed)
      {
        continue;
      }
      let levels_after = (
        engine.may_send_body(),
        engine.wants_read(),
        engine.readable_directly(),
      );
      let round_moved = moved || levels_before != levels_after;
      let deadline = earlier_instant(
        earlier_instant(engine.deadline(), *total),
        if !*final_head {
          *failed_read_until
        } else {
          None
        },
      );

      // Check expired deadlines immediately; arm the runtime sleep only when
      // nothing moved so synchronous exchanges never touch or allocate a timer.
      if let Some(d) = deadline
        && (d <= now || !round_moved)
        && timer.poll(&mut wcx, now, Some(d)).is_ready()
      {
        probe.timer_ready_count.fetch_add(1, Ordering::Relaxed);
        probe
          .last_timer_ready_ms
          .store(epoch_ms(), Ordering::Relaxed);
        bump_timer_ready();
        let at = now.max(d);
        if let Some(total_at) = *total
          && total_at <= at
        {
          let class = if io.progress().exposed() > *mark {
            RetryClass::Unknown
          } else {
            RetryClass::Unprocessed
          };
          result = Some(PumpExit::Err(Error::new(
            ErrorKind::Timeout(Phase::Total),
            class,
          )));
          break;
        }
        if !*final_head
          && let Some(until) = *failed_read_until
          && until <= at
          && let Some(write_err) = failed.clone()
        {
          engine.handle_failed(at, io.progress().exposed() > *mark);
          result = Some(PumpExit::Err(
            Error::new(write_err.kind(), engine.retry_class()).with_source(write_err),
          ));
          break;
        }
        match engine.handle_timeout(at) {
          Some(Phase::Continue) => {
            continue;
          }
          Some(phase) => {
            if phase == Phase::Write {
              probe.write_timeout_count.fetch_add(1, Ordering::Relaxed);
              bump_write_timeout();
            }
            result = Some(PumpExit::Err(Error::new(
              ErrorKind::Timeout(phase),
              engine.retry_class(),
            )));
            break;
          }
          None => {}
        }
      }

      if !round_moved {
        result = Some(PumpExit::Pending);
        break;
      }
    }

    let exit = match result {
      Some(exit) => exit,
      None => {
        watch.waker().wake_by_ref();
        PumpExit::Pending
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
    let handed_out = matches!(
      exit,
      PumpExit::Response(_) | PumpExit::Bytes(_) | PumpExit::Direct(_)
    );
    if !handed_out || io.filled().is_empty() {
      io.settle();
    }

    let exit_tag = match &exit {
      PumpExit::Pending => 1,
      PumpExit::Response(_) => 2,
      PumpExit::Switched(_) => 3,
      PumpExit::Bytes(_) => 4,
      PumpExit::Direct(_) => 5,
      PumpExit::End => 6,
      PumpExit::Err(_) => 7,
    };
    let send_rem = match sending {
      Some(Sending::Known { data, .. }) => data.len(),
      Some(Sending::Streamed { .. }) => usize::MAX,
      None => 0,
    };
    let rel_ms = |inst: Option<Instant>| -> i64 {
      let Some(inst) = inst else {
        return i64::MIN;
      };
      if inst >= now {
        i64::try_from(inst.saturating_duration_since(now).as_millis()).unwrap_or(i64::MAX)
      } else {
        let neg =
          i64::try_from(now.saturating_duration_since(inst).as_millis()).unwrap_or(i64::MAX);
        neg.saturating_neg()
      }
    };
    probe.pump_polls.fetch_add(1, Ordering::Relaxed);
    probe.last_pump_ms.store(epoch_ms(), Ordering::Relaxed);
    probe.output_len.store(output.len(), Ordering::Relaxed);
    probe
      .unflushed
      .store(u8::from(*unflushed), Ordering::Relaxed);
    probe.io_waiting.store(io.waiting(), Ordering::Relaxed);
    probe.sending_rem.store(send_rem, Ordering::Relaxed);
    probe
      .wants_read
      .store(u8::from(engine.wants_read()), Ordering::Relaxed);
    probe
      .may_send_body
      .store(u8::from(engine.may_send_body()), Ordering::Relaxed);
    probe
      .final_head
      .store(u8::from(*final_head), Ordering::Relaxed);
    probe.last_exit.store(exit_tag, Ordering::Relaxed);
    probe
      .deadline_rel_ms
      .store(rel_ms(engine.deadline()), Ordering::Relaxed);
    probe
      .timer_at_rel_ms
      .store(rel_ms(timer.armed_at()), Ordering::Relaxed);

    exit
  }
}

impl<N: Net, H: Parking<H1Connection<N, H>>> Conn<N, H> {
  /// The single place that parks a client connection back into its [`Parking`] home.
  fn park(mut self: Box<Self>) {
    self.output.settle();
    if let Some(io) = self.io.as_mut() {
      io.settle();
    }
    self.watch.clear();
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

  /// Validates the request, checks for unsolicited buffered bytes, and encodes
  /// the request head synchronously on the first poll of an exchange.
  fn begin(
    mut self: Box<Self>,
    home: Option<H>,
    request: Request,
    total: Option<Instant>,
    mode: ExchangeMode,
  ) -> Result<Box<Self>, SendError> {
    self.home = home;
    self.clear_exchange();
    self.total = total;
    if self.home.as_ref().is_some_and(Parking::is_reused) {
      self.engine.mark_reused();
    }

    // Validate reserved header lines, protocol offer, and body presence for upgrades.
    let has_reserved = RESERVED_FIELDS
      .iter()
      .any(|name| request.head().fields().contains(name));
    let protocol_bad = match mode {
      ExchangeMode::Request => request.head().protocol().is_some(),
      ExchangeMode::Upgrade => request.head().protocol().is_none(),
    };
    if has_reserved || protocol_bad {
      self.park();
      return Err(SendError::new(
        Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed),
        Some(Box::new(request)),
      ));
    }

    let (head, body, options) = request.into_parts();
    let parts = body.into_parts();

    if mode == ExchangeMode::Upgrade {
      let bodiless = matches!(
        &parts,
        BodyParts::Known { data, trailers } if data.is_empty() && trailers.is_none()
      );
      if !bodiless {
        let req = reconstruct_request_from_parts(head, parts, options);
        self.park();
        return Err(SendError::new(
          Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed),
          Some(Box::new(req)),
        ));
      }
    }

    // Bytes already in the receive window came before this request.
    let io_state = self
      .io
      .as_mut()
      .map(|io| (!io.filled().is_empty(), io.progress().taken()));
    let Some((has_buffered, taken)) = io_state else {
      let req = reconstruct_request_from_parts(head, parts, options);
      return Err(SendError::new(
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        Some(Box::new(req)),
      ));
    };
    if has_buffered {
      let req = reconstruct_request_from_parts(head, parts, options);
      drop(self);
      return Err(SendError::new(
        Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
        Some(Box::new(req)),
      ));
    }

    // Note progress mark, check `total` before staging, encode the request head,
    // and apply per-exchange options.
    self.mark = taken;
    let now = LazyTimer::<N::Runtime>::now();
    if let Some(total_at) = total
      && total_at <= now
    {
      let req = reconstruct_request_from_parts(head, parts, options);
      self.park();
      return Err(SendError::new(
        Error::new(ErrorKind::Timeout(Phase::Total), RetryClass::Unprocessed),
        Some(Box::new(req)),
      ));
    }

    let (body_len, has_trailers, sending, saved) = match parts {
      BodyParts::Known { data, trailers } => {
        let len = BodyLength::Exact(u64::try_from(data.len()).unwrap_or(u64::MAX));
        let has_t = trailers.as_ref().is_some_and(|t| !t.is_empty());
        let saved = SavedRequest::Known {
          head,
          options,
          data: data.clone(),
          trailers: trailers.clone(),
        };
        let sending = if data.is_empty() && !has_t {
          None
        } else {
          Some(Sending::Known { data, trailers })
        };
        (len, has_t, sending, saved)
      }
      other => {
        let body = Body::from(other);
        let len = body.length();
        let has_t = matches!(len, BodyLength::Unknown);
        let saved = SavedRequest::Streamed { head, options };
        let sending = Some(Sending::Streamed {
          body,
          has_trailers: has_t,
          used: false,
        });
        (len, has_t, sending, saved)
      }
    };

    self.sending = sending;
    self.saved = Some(saved);
    self.probe.in_exchange.store(true, Ordering::Relaxed);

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
        | Some(SavedRequest::Streamed { head, options }) => (head, options),
        None => {
          return Err(SendError::new(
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
      return Err(SendError::new(error, recovered));
    }

    Ok(self)
  }

  /// Finalizes an exchange after receiving a final response head, parking or
  /// closing bodiless responses before returning the [`Response`].
  fn finish_response_head(mut self: Box<Self>, head: ResponseHead) -> Result<Response, SendError> {
    if self.failed.is_some() {
      self.sending = None;
    }

    if self.to_come == BodyLength::Exact(0) {
      let now = LazyTimer::<N::Runtime>::now();
      let end_res = {
        let Some(io) = self.io.as_mut() else {
          let recovered = self.take_recoverable_request();
          return Err(SendError::new(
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
          return Ok(Response::from_parts(head, Body::empty(), Some(info)));
        }
        Ok(false) => {
          // Unexpected for Exact(0), but hand out as BodySource rather than panicking.
          self.saved = None;
          let info = Arc::clone(&self.info);
          let body = Body::from_source(self);
          return Ok(Response::from_parts(head, body, Some(info)));
        }
        Err(err) => {
          let recovered = self.take_recoverable_request();
          return Err(SendError::new(err, recovered));
        }
      }
    }

    self.saved = None;
    let info = Arc::clone(&self.info);
    let body = Body::from_source(self);
    Ok(Response::from_parts(head, body, Some(info)))
  }
}

/// The single place that closes a client's connection.
///
/// Clears the watch, aborts the stream if sealed bytes still wait (otherwise polls
/// shutdown once with a no-op waker), drops the stream first, and then drops `home`.
impl<N: Net, H> Drop for Conn<N, H> {
  fn drop(&mut self) {
    unregister_conn(self.watch.waker().data() as usize);
    self.watch.clear();
    if let Some(mut io) = self.io.take() {
      if io.waiting() > 0 {
        io.abort();
      } else {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let _ = io.poll_shutdown(&mut cx);
      }
      drop(io);
    }
    drop(self.home.take());
  }
}

impl<N: Net, H: Parking<H1Connection<N, H>>> BodySource for Conn<N, H> {
  fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
    match self.pump(cx, Goal::Bytes) {
      PumpExit::Pending => Poll::Pending,
      PumpExit::Bytes(bytes) => Poll::Ready(Some(Ok(bytes))),
      PumpExit::End => Poll::Ready(None),
      PumpExit::Err(err) => Poll::Ready(Some(Err(err))),
      PumpExit::Response(_) | PumpExit::Switched(_) | PumpExit::Direct(_) => Poll::Ready(Some(
        Err(Error::new(ErrorKind::Internal, self.engine.retry_class())),
      )),
    }
  }

  fn direct(&mut self) -> Option<&mut dyn DirectRead> {
    Some(self)
  }

  fn poll_collect(
    &mut self,
    _cx: &mut Context<'_>,
    _limit: usize,
  ) -> Option<Poll<Result<Vec<u8>, Error>>> {
    if let BodyLength::Exact(len) = self.to_come
      && let Some(max) = self.engine.max_body()
      && len > max
    {
      let now = LazyTimer::<N::Runtime>::now();
      let err = match self.engine.handle(now, &[]) {
        Err(fault) => Error::from(fault),
        Ok(_) => Error::new(ErrorKind::Refused(Limit::Body), self.engine.retry_class()),
      };
      if self.failed.is_none() {
        self.failed = Some(err.clone());
      }
      self.output.settle();
      if let Some(io) = self.io.as_mut() {
        io.settle();
      }
      return Some(Poll::Ready(Err(err)));
    }
    None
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
    self.watch.clear();
    if self.failed.is_some()
      || self.unflushed
      || !self.output.is_empty()
      || self.sending.is_some()
      || self.home.is_none()
      || self.io.as_ref().is_none_or(|io| io.waiting() > 0)
    {
      return;
    }

    // Never touch the runtime timer here: `abandon` may run on a plain thread
    // without an active async runtime.
    let now = Instant::now();
    self.engine.want_body(now);
    let mut budget = self.max_drain;
    let waker = self.watch.waker().clone();
    let mut wcx = Context::from_waker(&waker);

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
                match io.poll_fill(&mut wcx, room) {
                  Poll::Ready(Ok(0)) => {
                    self
                      .engine
                      .handle_eof(now, io.input_end().unwrap_or(InputEnd::Clean));
                    DrainStep::Stop
                  }
                  Poll::Ready(Ok(_)) => DrainStep::Continue,
                  Poll::Ready(Err(_)) | Poll::Pending => DrainStep::Stop,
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

impl<N: Net, H: Parking<H1Connection<N, H>>> DirectRead for Conn<N, H> {
  fn poll_read(&mut self, cx: &mut Context<'_>, into: &mut [u8]) -> Poll<Result<usize, Error>> {
    if into.is_empty() {
      return Poll::Ready(Ok(0));
    }
    match self.pump(cx, Goal::Direct(into)) {
      PumpExit::Pending => Poll::Pending,
      PumpExit::Direct(n) => Poll::Ready(Ok(n)),
      PumpExit::End => Poll::Ready(Ok(0)),
      PumpExit::Err(err) => Poll::Ready(Err(err)),
      PumpExit::Response(_) | PumpExit::Switched(_) | PumpExit::Bytes(_) => Poll::Ready(Err(
        Error::new(ErrorKind::Internal, self.engine.retry_class()),
      )),
    }
  }
}

impl<N: Net, H> fmt::Debug for Conn<N, H> {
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

/// Future driving a regular HTTP/1.1 request until the final response head arrives.
struct ExchangeFuture<N: Net, H> {
  conn: Option<Box<Conn<N, H>>>,
  start: Option<(Request, Option<Instant>)>,
}

impl<N: Net, H> ExchangeFuture<N, H> {
  fn new(mut conn: Box<Conn<N, H>>, home: H, request: Request, total: Option<Instant>) -> Self {
    conn.home = Some(home);
    Self {
      conn: Some(conn),
      start: Some((request, total)),
    }
  }
}

impl<N: Net, H: Parking<H1Connection<N, H>>> Future for ExchangeFuture<N, H> {
  type Output = Result<Response, SendError>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    let Some(mut conn) = this.conn.take() else {
      return Poll::Ready(Err(SendError::new(
        Error::new(ErrorKind::Internal, RetryClass::Unknown),
        None,
      )));
    };
    if let Some((request, total)) = this.start.take() {
      let home = conn.home.take();
      conn = match conn.begin(home, request, total, ExchangeMode::Request) {
        Ok(conn) => conn,
        Err(err) => return Poll::Ready(Err(err)),
      };
    }
    match conn.pump(cx, Goal::Head) {
      PumpExit::Pending => {
        this.conn = Some(conn);
        Poll::Pending
      }
      PumpExit::Response(head) => Poll::Ready(conn.finish_response_head(head)),
      PumpExit::Err(err) => {
        let recovered = conn.take_recoverable_request();
        Poll::Ready(Err(SendError::new(err, recovered)))
      }
      PumpExit::Switched(_) | PumpExit::Bytes(_) | PumpExit::Direct(_) | PumpExit::End => {
        let recovered = conn.take_recoverable_request();
        let err = Error::new(ErrorKind::Protocol, conn.engine.retry_class());
        Poll::Ready(Err(SendError::new(err, recovered)))
      }
    }
  }
}

/// Future driving an upgrade request until `101 Switching Protocols` or a final refusal.
struct UpgradeFuture<N: Net, H> {
  conn: Option<Box<Conn<N, H>>>,
  start: Option<(Request, Option<Instant>)>,
}

impl<N: Net, H> UpgradeFuture<N, H> {
  fn new(conn: Box<Conn<N, H>>, request: Request, total: Option<Instant>) -> Self {
    Self {
      conn: Some(conn),
      start: Some((request, total)),
    }
  }
}

impl<N: Net, H: Parking<H1Connection<N, H>>> Future for UpgradeFuture<N, H> {
  type Output = Result<Switch<N>, SendError>;

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    let Some(mut conn) = this.conn.take() else {
      return Poll::Ready(Err(SendError::new(
        Error::new(ErrorKind::Internal, RetryClass::Unknown),
        None,
      )));
    };
    if let Some((request, total)) = this.start.take() {
      conn = match conn.begin(None, request, total, ExchangeMode::Upgrade) {
        Ok(conn) => conn,
        Err(err) => return Poll::Ready(Err(err)),
      };
    }
    match conn.pump(cx, Goal::Head) {
      PumpExit::Pending => {
        this.conn = Some(conn);
        Poll::Pending
      }
      PumpExit::Switched(head) => {
        conn.saved = None;
        let Some(mut stream) = conn.io.take() else {
          let err = Error::new(ErrorKind::Internal, conn.engine.retry_class());
          return Poll::Ready(Err(SendError::new(err, None)));
        };
        stream.settle();
        let info = Arc::clone(&conn.info);
        Poll::Ready(Ok(Switch::Switched(head, Upgraded::new(stream, info))))
      }
      PumpExit::Response(head) => Poll::Ready(conn.finish_response_head(head).map(Switch::Refused)),
      PumpExit::Err(err) => {
        let recovered = conn.take_recoverable_request();
        Poll::Ready(Err(SendError::new(err, recovered)))
      }
      PumpExit::Bytes(_) | PumpExit::Direct(_) | PumpExit::End => {
        let recovered = conn.take_recoverable_request();
        let err = Error::new(ErrorKind::Internal, conn.engine.retry_class());
        Poll::Ready(Err(SendError::new(err, recovered)))
      }
    }
  }
}

fn reconstruct_request_from_parts(
  head: RequestHead,
  parts: BodyParts,
  options: RequestOptions,
) -> Request {
  Request::from_parts(head, Body::from(parts), options)
}
