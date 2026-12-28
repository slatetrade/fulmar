//! HTTP/3 stream state machine bridging `quinn-proto` streams and `h3-proto` connections.
//!
//! Functions keep the names and step order of the HTTP/3 engine specification:
//! `read_one`, `pump_in`, `give`, `settle`, `answer_alone`, `unblocked`, `over`, `peer_reset`,
//! `read_body`, `stop_reading`, `surprise`, `pump_uni`, `core_events`, `flush`, `queue`, `serve`,
//! `offer`, `stopped`, `end_out`, `stop_in`, `cancel`, `fail_all`, `lost`, `release`, `finished`,
//! `free`, `request`, `refill_ids`, `open_queued`, `one_may_go`, `let_go`, `never_send`,
//! `fail_waiting`, `send`, `finish`, `inform`, `respond`, and `reset`.

use crate::{
  Limits,
  engine::{
    Conn,
    headers::{
      AutoResponseHeaders, DecodeHeadError, RequestHeaders, ResponseHeaders, TrailerHeaders,
      apply_override, decode_request_head, decode_response_head, decode_trailers,
      response_priority_override, validate_request_head,
    },
    stream::{
      COALESCE_LIMIT, EV_FAILED, EV_HEAD, EV_READABLE, EV_SENT, EV_STOPPED, EV_WRITABLE,
      MAX_PREOPENED_IDS, Piece, RxState, SEND_HIGH_WATER, STREAM_CHUNK_LIMIT, SchedMember,
      SchedPlace, Stream, TxState,
    },
    types::{
      BodyRead, BodyRule, Code, Event, InboundRequest, InboundResponse, InvalidHead, OpenRefused,
      RequestSettings, SendRefused, Stage, Stats, StreamKey,
    },
  },
  quic::{
    ClosedStream, Connection, Dir, FinishError, QuicBytes, ReadError, ReadableError, StreamEvent,
    StreamId, VarInt, WriteError, Written, bytes_to_quic, h3_stream_id, may_recv, may_send,
  },
};
use core::mem;
use fulmar_proto::{
  BodyLength, Bytes, Error, ErrorKind, Fields, HeadBuilder, InvalidRequestKind, Limit, Method,
  Phase, RequestHead, ResponseHead, RetryClass, StatusCode,
};
use h3_proto::{Event as H3Event, Frame, PriorityTarget, Provided, Role, StreamKind, StreamRole};
use http_semantics::{forwarding::MessageSide, priority::Priority};
use std::{collections::VecDeque, time::Instant};

/// Maximum `DataItem` slices gathered into one `read_body` chunk before materializing.
const MAX_GATHER_SLICES: usize = 64;

/// Shared engine scratchpad passed into connection-scoped HTTP/3 operations.
pub(crate) struct Scratch<'a> {
  pub(crate) head_builder: &'a mut HeadBuilder,
  pub(crate) scratch: &'a mut Vec<u8>,
  pub(crate) scratch_len: usize,
  pub(crate) out_buf: &'a mut Vec<u8>,
  pub(crate) date: Option<[u8; 29]>,
  pub(crate) limits: Limits,
  pub(crate) now: Instant,
  pub(crate) stats: &'a mut Stats,
  pub(crate) events: &'a mut VecDeque<Event>,
  #[cfg(test)]
  pub(crate) faults: crate::engine::stream::PlantedMistakes,
}

impl Scratch<'_> {
  fn ensure_scratch(&mut self) -> &mut [u8] {
    if self.scratch.len() < self.scratch_len {
      self.scratch.resize(self.scratch_len, 0);
    }
    self.scratch.as_mut_slice()
  }
}

/// Destination for body bytes collected during `read_body` or `read_body_into`.
pub(crate) enum BodySink<'a> {
  Chunks {
    out: &'a mut VecDeque<Bytes>,
    pending: Vec<QuicBytes>,
    pending_bytes: usize,
  },
  Buffer {
    out: &'a mut Vec<u8>,
  },
}

impl BodySink<'_> {
  fn push_kept(&mut self, chunk: Bytes) {
    if chunk.is_empty() {
      return;
    }
    self.flush_pending();
    match self {
      Self::Chunks { out, .. } => out.push_back(chunk),
      Self::Buffer { out } => out.extend_from_slice(&chunk),
    }
  }

  fn push_slice(&mut self, slice: QuicBytes) {
    if slice.is_empty() {
      return;
    }
    match self {
      Self::Chunks {
        pending,
        pending_bytes,
        ..
      } => {
        if pending.len() >= MAX_GATHER_SLICES
          || pending_bytes.saturating_add(slice.len()) > STREAM_CHUNK_LIMIT
        {
          self.flush_pending();
        }
        if let Self::Chunks {
          pending,
          pending_bytes,
          ..
        } = self
        {
          *pending_bytes = pending_bytes.saturating_add(slice.len());
          pending.push(slice);
          if pending.len() >= MAX_GATHER_SLICES || *pending_bytes >= STREAM_CHUNK_LIMIT {
            self.flush_pending();
          }
        }
      }
      Self::Buffer { out } => out.extend_from_slice(&slice),
    }
  }

  pub(crate) fn flush_pending(&mut self) {
    if let Self::Chunks {
      out,
      pending,
      pending_bytes,
    } = self
    {
      let sum = *pending_bytes;
      if sum == 0 {
        pending.clear();
        return;
      }
      let mut buf = Vec::with_capacity(sum);
      for piece in pending.drain(..) {
        buf.extend_from_slice(&piece);
      }
      *pending_bytes = 0;
      out.push_back(Bytes::from(buf));
    }
  }
}

/// Optional application read request passed into `pump_in` / `give`.
pub(crate) struct Ask<'a, 'b> {
  pub(crate) room: usize,
  pub(crate) sink: &'a mut BodySink<'b>,
}

/// Outcome of `read_one`, the sole reader of `quinn-proto` receive streams.
enum Read {
  Piece(QuicBytes),
  Waits,
  End,
  Reset(u64),
  Nothing,
  Gone,
}

/// Deferred actions noted during `give` while `Frames` borrows `conn.core`.
#[derive(Default)]
struct Late {
  let_go: bool,
  never_send: bool,
  head_too_large: bool,
  bad_head: Option<InvalidRequestKind>,
  bad_trailers: bool,
  too_many_interim: bool,
  trailers_too_large: bool,
  body_too_long: bool,
}

/// Result of `offer`, writing up to 16 KiB of one stream to QUIC.
enum Offer {
  More { wrote: bool },
  Refused { wrote: bool },
  Held { wrote: bool },
  Empty { wrote: bool },
  Gone { wrote: bool },
}

/// Maps an outbound `h3_proto::StreamRole` to its `0..3` critical-stream array slot.
fn critical_index(role: StreamRole) -> Option<usize> {
  match role {
    StreamRole::ControlOut => Some(0),
    StreamRole::QpackEncOut => Some(1),
    StreamRole::QpackDecOut => Some(2),
    _ => None,
  }
}

/// The sole function that calls `recv_stream(id).read(true)`.
///
/// Calls `finalize()` on every exit so QUIC flow-control credit is returned here and nowhere else.
fn read_one(quic: &mut Connection, id: StreamId, most: usize) -> Read {
  let mut recv = quic.recv_stream(id);
  let mut chunks = match recv.read(true) {
    Ok(chunks) => chunks,
    Err(ReadableError::ClosedStream | ReadableError::IllegalOrderedRead) => return Read::Gone,
  };
  let result = chunks.next(most);
  let _ = chunks.finalize();
  match result {
    Ok(Some(chunk)) if chunk.bytes.is_empty() => Read::Waits,
    Ok(Some(chunk)) => Read::Piece(chunk.bytes),
    Ok(None) => Read::End,
    Err(ReadError::Blocked) => Read::Nothing,
    Err(ReadError::Reset(code)) => Read::Reset(code.into_inner()),
  }
}

impl<Ro: Role> Conn<Ro> {
  /// Returns whether `self.core` has started.
  pub(crate) fn start_core(&mut self, sc: &mut Scratch<'_>) {
    if self.core_started {
      return;
    }
    self.core_started = true;
    let _ = self.core.start();
    self.flush(sc);
    self.open_critical(sc);
  }

  /// Tries to open any of the three critical unidirectional streams not yet open.
  pub(crate) fn open_critical(&mut self, sc: &mut Scratch<'_>) -> bool {
    if !self.core_started || self.stage == Stage::Closing || self.drained_from_quic {
      return false;
    }
    let mut moved = false;
    for idx in 0..3 {
      let already_open = self.critical.get(idx).is_some_and(|c| c.id.is_some());
      if already_open {
        continue;
      }
      if let Some(id) = self.quic.streams().open(Dir::Uni) {
        let _ = self.quic.send_stream(id).set_priority(i32::MAX);
        if let Some(crit) = self.critical.get_mut(idx) {
          let role = crit.role;
          crit.id = Some(id);
          self.critical_open_count = self.critical_open_count.saturating_add(1);
          let _ = self.core.provide_stream(role, h3_stream_id(id));
          self.flush(sc);
          self.fresh = true;
          moved = true;
        }
      }
    }
    self.maybe_finish_setup(sc);
    moved
  }

  /// Transitions `Handshake` -> `Open` once QUIC is connected and all three critical streams are
  /// open.
  pub(crate) fn maybe_finish_setup(&mut self, sc: &mut Scratch<'_>) {
    if self.setup && self.stage == Stage::Handshake && self.critical_open_count == 3 {
      self.stage = Stage::Open;
      self.was_connected = true;
      self.next = None;
      sc.events.push_back(Event::Connected(self.id));
    }
  }

  /// Marks an event bit on `slot` (suppressing non-`Head` bits on unhanded server streams).
  pub(crate) fn mark_stream(&mut self, slot: u32, bit: u8) {
    let Some(s) = self.streams.get_mut(slot) else {
      return;
    };
    if s.released {
      return;
    }
    if !Ro::IS_CLIENT && !s.handed && bit != EV_HEAD {
      return;
    }
    s.events |= bit;
    if !s.on_told {
      s.on_told = true;
      self.told.push_back(slot);
    }
  }

  /// Returns whether this connection has at least one deliverable stream event waiting.
  pub(crate) fn has_told_events(&self) -> bool {
    !self.told.is_empty()
  }

  /// Pops the next stream [`Event`] from this connection in enum order (`Head` .. `Failed`).
  pub(crate) fn pop_stream_event(&mut self) -> Option<Event> {
    while let Some(&slot) = self.told.front() {
      let Some(s) = self.streams.get_mut(slot) else {
        let _ = self.told.pop_front();
        continue;
      };
      if s.released || s.events == 0 {
        s.on_told = false;
        let _ = self.told.pop_front();
        continue;
      }
      let mask = if !Ro::IS_CLIENT && !s.handed {
        s.events & EV_HEAD
      } else {
        s.events
      };
      if mask == 0 {
        s.on_told = false;
        let _ = self.told.pop_front();
        continue;
      }
      let key = StreamKey {
        conn: self.id,
        index: s.slot_index,
        generation: s.generation,
      };
      let (bit, ev) = if (mask & EV_HEAD) != 0 {
        (EV_HEAD, Event::Head(key))
      } else if (mask & EV_READABLE) != 0 {
        (EV_READABLE, Event::Readable(key))
      } else if (mask & EV_WRITABLE) != 0 {
        (EV_WRITABLE, Event::Writable(key))
      } else if (mask & EV_SENT) != 0 {
        (EV_SENT, Event::Sent(key))
      } else if (mask & EV_STOPPED) != 0 {
        (EV_STOPPED, Event::Stopped(key))
      } else {
        (EV_FAILED, Event::Failed(key))
      };
      s.events &= !bit;
      if s.events == 0 {
        s.on_told = false;
        let _ = self.told.pop_front();
      }
      return Some(ev);
    }
    None
  }

  /// Handles one QUIC [`StreamEvent`].
  pub(crate) fn handle_stream_event(&mut self, event: StreamEvent, sc: &mut Scratch<'_>) {
    match event {
      StreamEvent::Opened { dir } => match dir {
        Dir::Bi => {
          while let Some(id) = self.quic.streams().accept(Dir::Bi) {
            if Ro::IS_CLIENT {
              // RFC 9114 §6.1: server-initiated bidirectional streams are a connection error.
              let class = if self.stage == Stage::Handshake {
                RetryClass::Unprocessed
              } else {
                RetryClass::Unknown
              };
              let err =
                Error::new(ErrorKind::Protocol, class).with_code(Code::STREAM_CREATION_ERROR.get());
              self.close_conn_error(err, Code::STREAM_CREATION_ERROR, sc);
              return;
            }
            let (slot, gen_num) = self.streams.alloc_index();
            let stream = Stream::new_server(id, slot, gen_num);
            self.streams.insert(stream);
            sc.stats.opened = sc.stats.opened.saturating_add(1);
            // Slot is created before provide_stream so any immediate abort has a slot (A4).
            let provided = self
              .core
              .provide_stream(StreamRole::Request, h3_stream_id(id));
            self.flush(sc);
            if matches!(provided, Provided::Registered)
              && let Some(prio) = self.core.stream_priority(h3_stream_id(id))
            {
              self.has_priority_signal = true;
              if let Some(s) = self.streams.get_mut(slot) {
                s.frame_priority = Some(prio);
                s.priority = prio;
              }
            }
            self.pump_in(slot, None, sc);
          }
        }
        Dir::Uni => {
          while let Some(id) = self.quic.streams().accept(Dir::Uni) {
            self.pump_uni(id, sc);
          }
        }
      },
      StreamEvent::Readable { id } => {
        if let Some(slot) = self.streams.slot_of_id(u64::from(id)) {
          self.pump_in(slot, None, sc);
        } else if id.dir() == Dir::Uni {
          self.pump_uni(id, sc);
        }
      }
      StreamEvent::Writable { .. } => {
        // A8: turn calls `serve()` whenever step 1 did something.
        self.fresh = true;
      }
      StreamEvent::Finished { id } => {
        if let Some(slot) = self.streams.slot_of_id(u64::from(id)) {
          self.finished(slot, sc);
        }
      }
      StreamEvent::Stopped { id, error_code } => {
        if let Some(slot) = self.streams.slot_of_id(u64::from(id)) {
          self.stopped(slot, Code::new(error_code.into_inner()), sc);
        } else {
          // A10: critical outbound stream stopped by peer -> notify core (produces ConnError).
          self.core.handle_stop_sending(h3_stream_id(id));
          self.flush(sc);
        }
      }
      StreamEvent::Available { dir } => match dir {
        Dir::Uni => {
          self.open_critical(sc);
        }
        Dir::Bi => {
          if Ro::IS_CLIENT {
            self.refill_ids();
          }
        }
      },
    }
  }

  /// Pumps inbound QUIC bytes for request stream `slot` into `h3-proto`.
  pub(crate) fn pump_in(&mut self, slot: u32, mut ask: Option<Ask<'_, '_>>, sc: &mut Scratch<'_>) {
    if let Some(s) = self.streams.get_mut(slot) {
      s.waits = false;
    } else {
      return;
    }

    loop {
      let (rx, blocked, id) = {
        let Some(s) = self.streams.get(slot) else {
          return;
        };
        let Some(id) = s.id else {
          return;
        };
        (s.rx, s.blocked, id)
      };

      if matches!(rx, RxState::End | RxState::Over) {
        return;
      }

      #[cfg(test)]
      let read_on_blocked = sc.faults.read_on_blocked && rx == RxState::Head;
      #[cfg(not(test))]
      let read_on_blocked = false;

      if blocked && !read_on_blocked {
        #[cfg(test)]
        let skip_lost = sc.faults.lost_pump_waits;
        #[cfg(not(test))]
        let skip_lost = false;
        if !skip_lost && let Some(err) = self.lost.clone() {
          let stream_err = self.stream_conn_error(slot, err);
          self.over(slot, stream_err, false, sc);
          self.free(slot, sc);
          return;
        }
        match self.quic.recv_stream(id).received_reset() {
          Ok(Some(code)) => self.peer_reset(slot, Code::new(code.into_inner()), sc),
          Ok(None) => {}
          Err(ClosedStream { .. }) => self.surprise(slot, sc),
        }
        return;
      }

      let room = if rx == RxState::Head {
        STREAM_CHUNK_LIMIT
      } else {
        ask.as_ref().map_or(0, |a| a.room)
      };

      match read_one(&mut self.quic, id, room.min(STREAM_CHUNK_LIMIT)) {
        Read::Piece(piece) => {
          self.give(slot, piece, ask.as_mut(), sc);
        }
        Read::Waits => {
          if let Some(s) = self.streams.get_mut(slot) {
            s.waits = true;
          }
          if ask.is_none() {
            self.mark_stream(slot, EV_READABLE);
          }
          return;
        }
        Read::End => {
          let fin_res = self.core.handle_stream_fin(h3_stream_id(id));
          #[cfg(test)]
          let fin_blind = sc.faults.fin_blind;
          #[cfg(not(test))]
          let fin_blind = false;

          match fin_res {
            Ok(()) => {
              if let Some(s) = self.streams.get_mut(slot) {
                s.rx = RxState::End;
              }
              self.mark_stream(slot, EV_READABLE);
              if Ro::IS_CLIENT {
                self.one_may_go();
              }
            }
            Err(_) if fin_blind => {
              if let Some(s) = self.streams.get_mut(slot) {
                s.rx = RxState::End;
              }
              self.mark_stream(slot, EV_READABLE);
              if Ro::IS_CLIENT {
                self.one_may_go();
              }
            }
            Err(h3_proto::Error::Protocol(h3_err)) => {
              let class = self.stream_retry_class(slot);
              self.over(
                slot,
                Error::new(ErrorKind::Protocol, class).with_code(h3_err.code()),
                false,
                sc,
              );
            }
            Err(h3_proto::Error::Closed) => {
              let class = self.stream_retry_class(slot);
              self.over(slot, Error::new(ErrorKind::Closed, class), false, sc);
            }
            Err(_) => {
              self.surprise(slot, sc);
            }
          }
          self.flush(sc);
          self.free(slot, sc);
          return;
        }
        Read::Reset(code) => {
          self.peer_reset(slot, Code::new(code), sc);
          return;
        }
        Read::Nothing => {
          #[cfg(test)]
          let skip_lost = sc.faults.lost_pump_waits;
          #[cfg(not(test))]
          let skip_lost = false;
          if !skip_lost && let Some(err) = self.lost.clone() {
            let stream_err = self.stream_conn_error(slot, err);
            self.over(slot, stream_err, false, sc);
            self.free(slot, sc);
          }
          return;
        }
        Read::Gone => {
          self.surprise(slot, sc);
          return;
        }
      }
    }
  }

  /// Feeds one piece of QUIC bytes into `h3-proto`.
  pub(crate) fn give(
    &mut self,
    slot: u32,
    piece: QuicBytes,
    mut ask: Option<&mut Ask<'_, '_>>,
    sc: &mut Scratch<'_>,
  ) {
    #[cfg(test)]
    if let Some(s) = self.streams.get_mut(slot)
      && s.panic_at_give
    {
      s.panic_at_give = false;
      panic!("injected give panic");
    }

    let Some(id) = self.streams.get(slot).and_then(|s| s.id) else {
      return;
    };
    let h3_id = h3_stream_id(id);
    let max_fields = sc.limits.common().max_fields();
    let max_head_bytes = sc.limits.common().max_head_bytes();
    let max_interim = sc.limits.common().max_interim();

    let mut late = Late::default();
    let mut taken: usize = 0;
    let mut kept_slices: Vec<QuicBytes> = Vec::new();
    let mut kept_sum: usize = 0;
    let mut decoded_req: Option<(
      RequestHead,
      bool,
      Option<http_semantics::priority::PriorityOverride>,
    )> = None;
    let mut decoded_resps: Vec<(ResponseHead, bool)> = Vec::new();
    let mut decoded_trailers: Option<Fields> = None;
    let mut body_bytes_added: u64 = 0;
    let mut got_final_head = false;
    let mut got_interim_event = false;

    let mut stream_blocked_err = false;
    let mut handle_err = false;
    let mut frame_err = false;

    let (max_body, current_body, current_interim, held_back) = match self.streams.get(slot) {
      Some(s) => (s.max_body, s.body_received, s.interim_received, s.held_back),
      None => return,
    };
    let mut body_so_far = current_body;
    let mut interim_so_far = current_interim;
    let mut held_so_far = held_back;

    {
      if sc.scratch.len() < sc.scratch_len {
        sc.scratch.resize(sc.scratch_len, 0);
      }
      let scratch_slice = sc.scratch.as_mut_slice();
      let head_builder = &mut *sc.head_builder;
      match self.core.handle_stream(h3_id, &piece, scratch_slice) {
        Err(h3_proto::Error::Blocked) => {
          stream_blocked_err = true;
        }
        Err(_) => {
          handle_err = true;
        }
        Ok(mut frames) => {
          loop {
            match frames.next() {
              Ok(None) => break,
              Err(_) => {
                frame_err = true;
                break;
              }
              Ok(Some(Frame::Request(lines))) => {
                match decode_request_head(head_builder, lines, max_fields, max_head_bytes) {
                  Ok(res) => {
                    decoded_req = Some(res);
                    got_final_head = true;
                  }
                  Err(DecodeHeadError::TooLarge) => {
                    late.head_too_large = true;
                    break;
                  }
                  Err(DecodeHeadError::BadHead(kind)) => {
                    late.bad_head = Some(kind);
                    break;
                  }
                }
              }
              Ok(Some(Frame::Response { interim, headers })) => {
                match decode_response_head(head_builder, headers, max_fields, max_head_bytes) {
                  Ok(head) => {
                    if interim {
                      interim_so_far = interim_so_far.saturating_add(1);
                      if interim_so_far > max_interim {
                        late.too_many_interim = true;
                        late.let_go = false;
                        late.never_send = false;
                        break;
                      } else if head.status() == StatusCode::CONTINUE {
                        if held_so_far {
                          held_so_far = false;
                          late.let_go = true;
                        }
                      } else {
                        decoded_resps.push((head, true));
                        got_interim_event = true;
                      }
                    } else {
                      decoded_resps.push((head, false));
                      got_final_head = true;
                      if held_so_far {
                        held_so_far = false;
                        late.never_send = true;
                      }
                    }
                  }
                  Err(DecodeHeadError::TooLarge) => {
                    late.head_too_large = true;
                    late.let_go = false;
                    late.never_send = false;
                    break;
                  }
                  Err(DecodeHeadError::BadHead(kind)) => {
                    late.bad_head = Some(kind);
                    late.let_go = false;
                    late.never_send = false;
                    break;
                  }
                }
              }
              Ok(Some(Frame::HeadersTooLarge)) => {
                late.head_too_large = true;
                late.let_go = false;
                late.never_send = false;
                break;
              }
              Ok(Some(Frame::Data(item))) => {
                let len = item.payload().len();
                body_so_far = body_so_far.saturating_add(len as u64);
                if max_body.is_some_and(|limit| body_so_far > limit) {
                  late.body_too_long = true;
                  continue;
                }
                body_bytes_added = body_bytes_added.saturating_add(len as u64);
                let slice = piece.slice(item.place());
                if let Some(ask_ref) = ask.as_deref_mut() {
                  ask_ref.room = ask_ref.room.saturating_sub(len);
                  ask_ref.sink.push_slice(slice);
                } else {
                  kept_sum = kept_sum.saturating_add(len);
                  kept_slices.push(slice);
                }
              }
              Ok(Some(Frame::Trailers(lines))) => {
                match decode_trailers(head_builder, lines, max_fields, max_head_bytes) {
                  Ok(fields) => decoded_trailers = Some(fields),
                  Err(DecodeHeadError::TooLarge) => {
                    late.trailers_too_large = true;
                    break;
                  }
                  Err(DecodeHeadError::BadHead(_)) => {
                    late.bad_trailers = true;
                    break;
                  }
                }
              }
              Ok(Some(Frame::PushPromise(_))) => {}
              Ok(Some(_)) => {}
            }
          }
          taken = frames.taken();
        }
      }
    }

    if stream_blocked_err {
      #[cfg(test)]
      if sc.faults.read_on_blocked {
        if let Some(s) = self.streams.get_mut(slot) {
          s.rest = piece;
        }
        return;
      }
      self.surprise(slot, sc);
      return;
    }

    if handle_err || frame_err {
      self.flush(sc);
      return;
    }

    let now_blocked = self.core.is_stream_blocked(h3_id);
    let core_prio = if decoded_req.is_some() {
      self.core.stream_priority(h3_id)
    } else {
      None
    };

    sc.stats.body_in = sc.stats.body_in.saturating_add(body_bytes_added);

    if let Some(s) = self.streams.get_mut(slot) {
      s.body_received = body_so_far;
      s.interim_received = interim_so_far;
      s.held_back = held_so_far;
      s.blocked = now_blocked;

      if let Some((req_head, expects_continue, prio_override)) = decoded_req {
        s.req_is_head = req_head.method() == &Method::HEAD;
        let mut req_prio = Priority::DEFAULT;
        if let Some(over) = prio_override {
          self.has_priority_signal = true;
          req_prio = apply_override(req_prio, over);
        }
        s.req_priority = req_prio;
        if let Some(cp) = core_prio {
          self.has_priority_signal = true;
          s.frame_priority = Some(cp);
        }
        let effective = if let Some(local) = s.local_priority {
          local
        } else {
          let base = s.frame_priority.unwrap_or(s.req_priority);
          match s.resp_priority {
            Some(resp_over) => apply_override(base, resp_over),
            None => base,
          }
        };
        s.priority = effective;
        s.inbound_req = Some(InboundRequest::new(req_head, expects_continue, false));
      }

      for (resp_head, is_interim) in decoded_resps {
        if !is_interim {
          // client keeps request head until final answer arrives.
          s.head = None;
        }
        s.inbound_resps
          .push_back(InboundResponse::new(resp_head, is_interim, false));
      }

      if let Some(trailers) = decoded_trailers {
        s.trailers = Some(trailers);
      }

      if got_final_head {
        s.rx = RxState::Body;
      }

      if kept_sum > 0 {
        let mut buf = Vec::with_capacity(kept_sum);
        for slice in kept_slices {
          buf.extend_from_slice(&slice);
        }
        s.kept_bytes = s.kept_bytes.saturating_add(kept_sum);
        debug_assert!(s.kept_bytes <= STREAM_CHUNK_LIMIT);
        s.kept.push_back(Bytes::from(buf));
      }
    }

    if got_final_head || got_interim_event {
      self.mark_stream(slot, EV_HEAD);
    }
    if Ro::IS_CLIENT && kept_sum > 0 {
      self.mark_stream(slot, EV_READABLE);
    }

    self.flush(sc);
    self.settle(slot, late, sc);

    let (rx, blocked) = match self.streams.get(slot) {
      Some(s) => (s.rx, s.blocked),
      None => return,
    };

    if matches!(rx, RxState::End | RxState::Over) || taken >= piece.len() {
      return;
    }

    if blocked {
      #[cfg(test)]
      let drop_rest = sc.faults.drop_rest;
      #[cfg(not(test))]
      let drop_rest = false;

      if !drop_rest && let Some(s) = self.streams.get_mut(slot) {
        s.rest = piece.slice(taken..);
        debug_assert!(s.rest.len() <= STREAM_CHUNK_LIMIT);
      }
    } else {
      self.surprise(slot, sc);
    }
  }

  /// Applies deferred notes collected during `give` in deterministic order.
  fn settle(&mut self, slot: u32, late: Late, sc: &mut Scratch<'_>) {
    if late.let_go {
      self.let_go(slot, sc);
    }
    if late.never_send {
      self.never_send(slot);
    }
    if self
      .streams
      .get(slot)
      .is_none_or(|s| matches!(s.rx, RxState::Over))
    {
      return;
    }

    if late.head_too_large {
      if !Ro::IS_CLIENT {
        self.answer_alone(slot, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, sc);
      } else {
        let class = self.stream_retry_class(slot);
        if let Some(s) = self.streams.get_mut(slot) {
          s.rx_error = Some(Error::new(ErrorKind::Refused(Limit::Head), class));
        }
        self.cancel(slot, Code::REQUEST_CANCELLED, sc);
      }
      return;
    }

    if let Some(kind) = late.bad_head {
      if !Ro::IS_CLIENT {
        let status = if kind == InvalidRequestKind::Method {
          StatusCode::NOT_IMPLEMENTED
        } else {
          StatusCode::BAD_REQUEST
        };
        self.answer_alone(slot, status, sc);
      } else {
        let class = self.stream_retry_class(slot);
        if let Some(s) = self.streams.get_mut(slot) {
          s.rx_error = Some(Error::new(ErrorKind::Protocol, class));
        }
        self.cancel(slot, Code::MESSAGE_ERROR, sc);
      }
      return;
    }

    if late.bad_trailers {
      let class = self.stream_retry_class(slot);
      if let Some(s) = self.streams.get_mut(slot) {
        s.rx_error = Some(Error::new(ErrorKind::Protocol, class));
      }
      self.cancel(slot, Code::MESSAGE_ERROR, sc);
      return;
    }

    if late.too_many_interim {
      let class = self.stream_retry_class(slot);
      if let Some(s) = self.streams.get_mut(slot) {
        s.rx_error = Some(Error::new(ErrorKind::Protocol, class));
      }
      self.cancel(slot, Code::MESSAGE_ERROR, sc);
      return;
    }

    if late.trailers_too_large {
      let class = self.stream_retry_class(slot);
      if let Some(s) = self.streams.get_mut(slot) {
        s.rx_error = Some(Error::new(ErrorKind::Refused(Limit::Head), class));
      }
      self.cancel(slot, Code::EXCESSIVE_LOAD, sc);
      return;
    }

    if late.body_too_long {
      let class = self.stream_retry_class(slot);
      if let Some(s) = self.streams.get_mut(slot) {
        s.rx_error = Some(Error::new(ErrorKind::Refused(Limit::Body), class));
      }
      if !Ro::IS_CLIENT {
        if let Some(id) = self.streams.get(slot).and_then(|s| s.id) {
          self
            .core
            .stop_receiving(h3_stream_id(id), Code::NO_ERROR.get());
          self.flush(sc);
          self.stop_in(slot, Code::NO_ERROR, sc);
        }
      } else {
        self.cancel(slot, Code::REQUEST_CANCELLED, sc);
      }
    }
  }

  /// Sends a server-synthesized response (`400`, `431`, `501`) without involving the application
  ///.
  fn answer_alone(&mut self, slot: u32, status: StatusCode, sc: &mut Scratch<'_>) {
    let Some(id) = self.streams.get(slot).and_then(|s| s.id) else {
      return;
    };
    let h3_id = h3_stream_id(id);
    let headers = AutoResponseHeaders::new(status, sc.date.as_ref());
    sc.out_buf.clear();
    let encoded_head = self
      .core
      .send_response_into(h3_id, &headers, true, sc.out_buf);
    self.flush(sc);
    if encoded_head.is_err() {
      self.cancel(slot, Code::REQUEST_REJECTED, sc);
      return;
    }
    let started = self.core.start_data(h3_id, 0, true);
    self.flush(sc);
    if started.is_err() {
      self.cancel(slot, Code::REQUEST_REJECTED, sc);
      return;
    }
    let bytes = mem::take(sc.out_buf);
    self.queue_piece(slot, Piece::from_owned(bytes, true));
    if let Some(s) = self.streams.get_mut(slot) {
      s.tx = TxState::Ending;
      s.inbound_req = None;
      s.events = 0;
    }
    self.ensure_listed(slot);
    self.core.stop_receiving(h3_id, Code::NO_ERROR.get());
    self.flush(sc);
    self.stop_in(slot, Code::NO_ERROR, sc);
  }

  /// Handles `Event::StreamUnblocked(id)`.
  pub(crate) fn unblocked(&mut self, id: h3_proto::StreamId, sc: &mut Scratch<'_>) {
    let Some(slot) = self.streams.slot_of_id(id.get()) else {
      return;
    };
    let rest = match self.streams.get_mut(slot) {
      Some(s) if !matches!(s.rx, RxState::End | RxState::Over) && s.blocked => {
        s.blocked = false;
        mem::take(&mut s.rest)
      }
      _ => return,
    };

    #[cfg(test)]
    if sc.faults.rest_last {
      self.pump_in(slot, None, sc);
      if self
        .streams
        .get(slot)
        .is_some_and(|s| !matches!(s.rx, RxState::End | RxState::Over))
      {
        self.give(slot, rest, None, sc);
      }
      return;
    }

    // Feed `rest` (even if empty, so the waiting head decodes) BEFORE reading anything else.
    self.give(slot, rest, None, sc);
    self.pump_in(slot, None, sc);
  }

  /// Ends the receiving half of stream `slot` with `error`.
  pub(crate) fn over(
    &mut self,
    slot: u32,
    error: Error,
    by_application: bool,
    sc: &mut Scratch<'_>,
  ) {
    let (had_stream, server_rejected, already_over) = match self.streams.get_mut(slot) {
      Some(s) => {
        let already = matches!(s.rx, RxState::Over);
        s.rx = RxState::Over;
        s.blocked = false;
        s.rest = QuicBytes::new();
        if s.rx_error.is_none() {
          s.rx_error = Some(error.clone());
        }
        if Ro::IS_CLIENT && !by_application && s.failure.is_none() {
          s.failure = Some(s.rx_error.clone().unwrap_or(error));
        }
        (s.id.is_some(), s.server_rejected, already)
      }
      None => return,
    };

    self.mark_stream(slot, EV_READABLE);
    if Ro::IS_CLIENT && !by_application {
      self.mark_failed_once(slot, sc);
    }
    if !already_over && Ro::IS_CLIENT && had_stream {
      #[cfg(test)]
      let trigger_on_refused = sc.faults.refused_triggers_one_may_go;
      #[cfg(not(test))]
      let trigger_on_refused = false;

      if !server_rejected || trigger_on_refused {
        self.one_may_go();
      }
    }
    self.free(slot, sc);
  }

  /// Handles peer `RESET_STREAM(code)` on stream `slot`.
  fn peer_reset(&mut self, slot: u32, code: Code, sc: &mut Scratch<'_>) {
    let Some(id) = self.streams.get(slot).and_then(|s| s.id) else {
      return;
    };
    if code == Code::REQUEST_REJECTED
      && let Some(s) = self.streams.get_mut(slot)
    {
      s.server_rejected = true;
    }
    let class = self.stream_retry_class(slot);
    let err = Error::new(ErrorKind::Reset, class).with_code(code.get());
    self.over(slot, err, false, sc);
    self.core.handle_stream_reset(h3_stream_id(id), code.get());
    self.flush(sc);
    self.free(slot, sc);
  }

  /// Moves body octets out of QUIC for stream `slot`.
  pub(crate) fn read_body(
    &mut self,
    slot: u32,
    mut room: usize,
    sink: &mut BodySink<'_>,
    sc: &mut Scratch<'_>,
  ) -> Result<BodyRead, Error> {
    // First drain `s.kept` (body bytes that arrived with the head).
    while let Some(chunk) = self.streams.get_mut(slot).and_then(|s| s.kept.pop_front()) {
      let len = chunk.len();
      if let Some(s) = self.streams.get_mut(slot) {
        s.kept_bytes = s.kept_bytes.saturating_sub(len);
      }
      room = room.saturating_sub(len);
      sink.push_kept(chunk);
    }

    if self
      .streams
      .get(slot)
      .is_some_and(|s| s.rx == RxState::Body)
    {
      self.pump_in(slot, Some(Ask { room, sink }), sc);
    }
    sink.flush_pending();

    let Some(s) = self.streams.get(slot) else {
      return Err(Error::new(ErrorKind::Closed, RetryClass::Unknown));
    };
    match s.rx {
      RxState::Head => Ok(BodyRead::Wait),
      RxState::Body => {
        if s.waits {
          Ok(BodyRead::More)
        } else {
          Ok(BodyRead::Wait)
        }
      }
      RxState::End => Ok(BodyRead::End),
      RxState::Over => Err(
        s.rx_error
          .clone()
          .unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown)),
      ),
    }
  }

  /// Stops receiving the remainder of the peer's body.
  pub(crate) fn stop_reading(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    if self.lost.is_some() || self.ended_local || self.drained_from_quic {
      return;
    }
    let Some((id, rx)) = self.streams.get(slot).and_then(|s| Some((s.id?, s.rx))) else {
      return;
    };
    if Ro::IS_CLIENT && rx == RxState::Head {
      return;
    }
    let code = if Ro::IS_CLIENT {
      Code::REQUEST_CANCELLED
    } else {
      Code::NO_ERROR
    };
    self.stop_in_inner(slot, code, true, sc);
    self.core.stop_receiving(h3_stream_id(id), code.get());
    self.flush(sc);
  }

  /// Records an unexpected protocol/QUIC answer.
  fn surprise(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    sc.stats.surprises = sc.stats.surprises.saturating_add(1);
    #[cfg(not(test))]
    debug_assert!(false, "unexpected QUIC/HTTP3 state");
    let class = self.stream_retry_class(slot);
    if let Some(s) = self.streams.get_mut(slot)
      && s.rx_error.is_none()
    {
      s.rx_error = Some(Error::new(ErrorKind::Internal, class));
    }
    self.cancel(slot, Code::INTERNAL_ERROR, sc);
  }

  /// Reads an inbound peer unidirectional stream.
  pub(crate) fn pump_uni(&mut self, id: StreamId, sc: &mut Scratch<'_>) {
    let h3_id = h3_stream_id(id);
    loop {
      if self.stage == Stage::Closing {
        return;
      }
      match read_one(&mut self.quic, id, STREAM_CHUNK_LIMIT) {
        Read::Piece(mut piece) => {
          while !piece.is_empty() {
            let (err_seen, taken) = {
              let scratch_slice = sc.ensure_scratch();
              match self.core.handle_stream(h3_id, &piece, scratch_slice) {
                Ok(mut frames) => {
                  let mut frame_failed = false;
                  loop {
                    match frames.next() {
                      Ok(None) => break,
                      Ok(Some(_)) => {}
                      Err(_) => {
                        frame_failed = true;
                        break;
                      }
                    }
                  }
                  (frame_failed, frames.taken())
                }
                Err(_) => (true, 0),
              }
            };
            self.flush(sc);
            if err_seen {
              return;
            }
            if taken >= piece.len() {
              break;
            }
            piece = piece.slice(taken..);
            // Control stream stopped because the core's event queue was full: drain events now.
            #[cfg(test)]
            let skip_events = sc.faults.control_no_events;
            #[cfg(not(test))]
            let skip_events = false;

            let drained = if skip_events {
              false
            } else {
              self.core_events(sc)
            };
            if self.stage == Stage::Closing {
              return;
            }
            if !drained {
              sc.stats.surprises = sc.stats.surprises.saturating_add(1);
              #[cfg(not(test))]
              debug_assert!(false, "core stopped short on uni stream with no event");
              self.close_conn_error(
                Error::new(ErrorKind::Internal, RetryClass::Unknown)
                  .with_code(Code::INTERNAL_ERROR.get()),
                Code::INTERNAL_ERROR,
                sc,
              );
              return;
            }
          }
        }
        Read::End => {
          let _ = self.core.handle_stream_fin(h3_id);
          self.flush(sc);
          return;
        }
        Read::Reset(code) => {
          self.core.handle_stream_reset(h3_id, code);
          self.flush(sc);
          return;
        }
        Read::Nothing | Read::Waits | Read::Gone => return,
      }
    }
  }

  /// Drains `h3-proto` events.
  ///
  /// Returns whether at least one event was drained.
  pub(crate) fn core_events(&mut self, sc: &mut Scratch<'_>) -> bool {
    let mut saw_any = false;
    while let Some(event) = self.core.poll_event() {
      saw_any = true;
      if self.stage == Stage::Closing {
        continue;
      }
      match event {
        H3Event::StreamUnblocked(id) => {
          self.unblocked(id, sc);
        }
        H3Event::ConnError(h3_err) => {
          let class = if self.was_connected {
            RetryClass::Unknown
          } else {
            RetryClass::Unprocessed
          };
          let code = Code::new(h3_err.code());
          let err = Error::new(ErrorKind::Protocol, class).with_code(code.get());
          self.close_conn_error(err, code, sc);
        }
        H3Event::PriorityUpdate(update) => {
          if !Ro::IS_CLIENT {
            self.has_priority_signal = true;
            if let h3_proto::PriorityTarget::Request(target_id) = update.target()
              && let Some(slot) = self.streams.slot_of_id(target_id.get())
            {
              if let Some(s) = self.streams.get_mut(slot) {
                s.frame_priority = Some(update.priority());
              }
              self.recompute_server_priority(slot);
            }
          }
        }
        H3Event::Established => {
          self.peer_settings_received = true;
        }
        H3Event::GoAway(_)
        | H3Event::Origin(_)
        | H3Event::MaxPushId(_)
        | H3Event::CancelPush(_)
        | H3Event::PushStream(_)
        | H3Event::PeerClosed
        | H3Event::Reset(_)
        | _ => {}
      }
    }
    saw_any
  }

  /// Drains `core.poll_transmit()` into critical stream queues and stream aborts.
  pub(crate) fn flush(&mut self, sc: &mut Scratch<'_>) {
    let mut resets: Vec<(h3_proto::StreamId, Code)> = Vec::new();
    let mut stops: Vec<(h3_proto::StreamId, Code)> = Vec::new();

    while let Some(t) = self.core.poll_transmit() {
      let len = t.len();
      let kind = t.kind();
      if self.stage != Stage::Closing {
        match kind {
          StreamKind::OpenUni(role) => {
            if let Some(idx) = critical_index(role)
              && let Some(crit) = self.critical.get_mut(idx)
            {
              for seg in t.segments() {
                crit.push(seg);
              }
              self.fresh = true;
            }
          }
          StreamKind::Existing(id) => {
            if let Some(crit) = self
              .critical
              .iter_mut()
              .find(|c| c.id.is_some_and(|cid| u64::from(cid) == id.get()))
            {
              for seg in t.segments() {
                crit.push(seg);
              }
              self.fresh = true;
            }
          }
          StreamKind::ResetStream { id, code } => {
            resets.push((id, Code::new(code)));
          }
          StreamKind::StopSending { id, code } => {
            stops.push((id, Code::new(code)));
          }
          _ => {}
        }
      }
      self.core.consume_transmit(len);
    }

    if self.stage == Stage::Closing {
      return;
    }

    for (id, code) in resets {
      if !may_send(Ro::IS_CLIENT, id) {
        debug_assert!(false, "core emitted ResetStream on non-send stream");
        continue;
      }
      if let Some(slot) = self.streams.slot_of_id(id.get()) {
        self.end_out(slot, code, sc);
      }
    }
    for (id, code) in stops {
      if !may_recv(Ro::IS_CLIENT, id) {
        debug_assert!(false, "core emitted StopSending on non-recv stream");
        continue;
      }
      if let Some(slot) = self.streams.slot_of_id(id.get()) {
        self.stop_in(slot, code, sc);
      }
    }
  }

  /// Appends outbound bytes onto stream `slot`'s piece queue.
  fn queue_piece(&mut self, slot: u32, piece: Piece) {
    let len = piece.len();
    if len == 0 {
      return;
    }
    if let Some(s) = self.streams.get_mut(slot) {
      let is_head = piece.is_head();
      let coalesced = if !is_head
        && len <= COALESCE_LIMIT
        && let Some(Piece::Owned { buf, pos, .. }) = s.queue.back_mut()
        && buf.len().saturating_sub(*pos).saturating_add(len) <= STREAM_CHUNK_LIMIT
      {
        match &piece {
          Piece::Owned {
            buf: src,
            pos: src_pos,
            ..
          } => {
            if let Some(slice) = src.get(*src_pos..) {
              buf.extend_from_slice(slice);
            }
          }
          Piece::Shared { bytes, .. } => buf.extend_from_slice(bytes),
        }
        true
      } else {
        false
      };
      if !coalesced {
        s.queue.push_back(piece);
      }
      s.queued = s.queued.saturating_add(len);
    }
    self.ensure_listed(slot);
    self.fresh = true;
  }

  /// Ensures stream `slot` is on its scheduling list (`ring[u]` or `seq[u]`) and updates its QUIC
  /// stream priority rank for QUIC stream scheduling.
  fn ensure_listed(&mut self, slot: u32) {
    let Some((sched, prio, id)) = self.streams.get(slot).map(|s| (s.sched, s.priority, s.id))
    else {
      return;
    };
    if sched != SchedPlace::None {
      return;
    }
    let Some(id) = id else {
      return;
    };
    let u = prio.urgency().min(7);
    let use_seq = !Ro::IS_CLIENT && !prio.incremental() && self.has_priority_signal;
    let new_place = if use_seq {
      self.sched.add_seq(u, slot, u64::from(id), &self.streams);
      SchedPlace::Seq(u)
    } else {
      self.sched.add_ring(u, slot);
      SchedPlace::Ring(u)
    };
    if let Some(s) = self.streams.get_mut(slot) {
      s.sched = new_place;
    }
    self.sync_stream_rank(slot, u);
  }

  /// Updates QUIC `set_priority` for `slot` (raised once, never lowered
  /// unless urgency changes).
  fn sync_stream_rank(&mut self, slot: u32, u: u8) {
    let is_head_of_seq = self
      .sched
      .seq
      .get(u as usize)
      .and_then(|q| q.front().copied())
      == Some(slot);
    let Some(s) = self.streams.get_mut(slot) else {
      return;
    };
    let Some(id) = s.id else {
      return;
    };
    let high = match s.sched {
      SchedPlace::Ring(_) => true,
      SchedPlace::Seq(_) => is_head_of_seq,
      SchedPlace::None => return,
    };
    let wanted = Stream::rank_for(u, high);
    let new_rank = match s.quic_rank {
      Some((prev_u, prev_rank)) if prev_u == u => prev_rank.max(wanted),
      _ => wanted,
    };
    if s.quic_rank != Some((u, new_rank)) {
      s.quic_rank = Some((u, new_rank));
      let _ = self.quic.send_stream(id).set_priority(new_rank);
    }
  }

  /// Recomputes a server stream's effective priority (request lines ->
  /// `PRIORITY_UPDATE` frame -> response line) and relocates its scheduling list if needed.
  fn recompute_server_priority(&mut self, slot: u32) {
    let Some(effective) = self.streams.get(slot).map(|s| {
      if let Some(local) = s.local_priority {
        return local;
      }
      let base = s.frame_priority.unwrap_or(s.req_priority);
      match s.resp_priority {
        Some(over) => apply_override(base, over),
        None => base,
      }
    }) else {
      return;
    };
    self.apply_stream_priority(slot, effective);
  }

  /// Updates priority on stream `slot`, relocating between `ring` and `seq` if currently listed
  /// and refreshing its QUIC rank on urgency changes while its send half remains live.
  pub(crate) fn apply_stream_priority(&mut self, slot: u32, priority: Priority) {
    let (old_place, live_id, prev_rank) = match self.streams.get_mut(slot) {
      Some(s) => {
        s.priority = priority;
        let live = !matches!(s.tx, TxState::Done | TxState::Held(_) | TxState::Waiting);
        (s.sched, if live { s.id } else { None }, s.quic_rank)
      }
      None => return,
    };
    if old_place != SchedPlace::None {
      let old_u = match old_place {
        SchedPlace::Ring(u) | SchedPlace::Seq(u) => u,
        SchedPlace::None => 3,
      };
      self.sched.remove(slot, old_place);
      if let Some(s) = self.streams.get_mut(slot) {
        s.sched = SchedPlace::None;
      }
      if let Some(&next_head) = self.sched.seq.get(old_u as usize).and_then(|q| q.front()) {
        self.sync_stream_rank(next_head, old_u);
      }
      self.ensure_listed(slot);
      self.fresh = true;
    } else if let Some(id) = live_id
      && let Some((prev_u, _)) = prev_rank
    {
      let new_u = priority.urgency().min(7);
      if new_u != prev_u {
        let high = Ro::IS_CLIENT
          || priority.incremental()
          || !self.has_priority_signal
          || self
            .sched
            .seq
            .get(new_u as usize)
            .is_none_or(VecDeque::is_empty);
        let new_rank = Stream::rank_for(new_u, high);
        if let Some(s) = self.streams.get_mut(slot) {
          s.quic_rank = Some((new_u, new_rank));
        }
        let _ = self.quic.send_stream(id).set_priority(new_rank);
      }
    }
  }

  /// Writes queued bytes of critical streams and request streams to QUIC.
  pub(crate) fn serve(&mut self, sc: &mut Scratch<'_>) -> bool {
    if self.stage == Stage::Closing || self.drained_from_quic {
      return false;
    }
    let mut moved = false;

    // 1. Critical streams: control, QPACK encoder, QPACK decoder.
    for idx in 0..3 {
      let Some(id) = self.critical.get(idx).and_then(|c| c.id) else {
        continue;
      };
      loop {
        let Some(front) = self
          .critical
          .get(idx)
          .and_then(|c| c.queue.front().cloned())
        else {
          break;
        };
        let mut slice = [front];
        match self.quic.send_stream(id).write_chunks(&mut slice) {
          Ok(written) => {
            if written.bytes == 0 {
              break;
            }
            moved = true;
            if let Some(crit) = self.critical.get_mut(idx) {
              crit.queued = crit.queued.saturating_sub(written.bytes);
              if let Some(head) = crit.queue.front_mut() {
                let take = written.bytes.min(head.len());
                let _ = head.split_to(take);
                if head.is_empty() {
                  let _ = crit.queue.pop_front();
                }
              }
            }
          }
          Err(WriteError::Blocked) => break,
          Err(WriteError::Stopped(_)) => {
            self.core.handle_stop_sending(h3_stream_id(id));
            self.flush(sc);
            break;
          }
          Err(WriteError::ClosedStream) => break,
        }
      }
    }

    if self.stage == Stage::Closing {
      return moved;
    }

    // Hold heads behind our QPACK encoder stream while encoder bytes still wait (RFC 9204 §2.1.3).
    let hold = self.critical.get(1).is_some_and(|enc| enc.queued > 0);

    // 2. Request streams by strict urgency 0..=7; within each urgency, ring streams and the head
    // of `seq[u]` share persistent round-robin order in 16 KiB turns.
    for u in 0u8..8 {
      let Some(mut round_members) = self.sched.ring.get(u as usize).cloned() else {
        continue;
      };

      while let Some(member) = round_members.pop_front() {
        let slot = match member {
          SchedMember::Stream(s) => s,
          SchedMember::Seq => match self
            .sched
            .seq
            .get(u as usize)
            .and_then(|q| q.front().copied())
          {
            Some(s) => {
              self.sync_stream_rank(s, u);
              s
            }
            None => continue,
          },
        };

        let Some((tx, next_is_head, place)) = self
          .streams
          .get(slot)
          .map(|s| (s.tx, s.queue.front().is_some_and(Piece::is_head), s.sched))
        else {
          self.sched.remove(
            slot,
            match member {
              SchedMember::Stream(_) => SchedPlace::Ring(u),
              SchedMember::Seq => SchedPlace::Seq(u),
            },
          );
          continue;
        };

        if matches!(tx, TxState::Done | TxState::Held(_) | TxState::Sent) {
          self.remove_from_sched(slot, place);
          if member == SchedMember::Seq
            && self
              .sched
              .seq
              .get(u as usize)
              .is_some_and(|q| !q.is_empty())
          {
            round_members.push_back(SchedMember::Seq);
          }
          continue;
        }

        if hold && next_is_head {
          #[cfg(test)]
          if sc.faults.drop_held_head_from_list {
            self.remove_from_sched(slot, place);
          }
          // Stay on the list; encoder stream's `Writable` will trigger the next `serve`.
          continue;
        }

        #[cfg(test)]
        if let Some(s) = self.streams.get_mut(slot)
          && s.panic_at_serve
        {
          s.panic_at_serve = false;
          panic!("injected serve panic");
        }

        let outcome = self.offer(slot, STREAM_CHUNK_LIMIT, hold, sc);
        match outcome {
          Offer::More { wrote } => {
            moved |= wrote;
            self.sched.rotate_member_to_back(u, member);
            round_members.push_back(member);
          }
          Offer::Refused { wrote } | Offer::Held { wrote } => {
            moved |= wrote;
            if wrote {
              self.sched.rotate_member_to_back(u, member);
            }
          }
          Offer::Empty { wrote } | Offer::Gone { wrote } => {
            moved |= wrote;
            self.remove_from_sched(slot, place);
            if member == SchedMember::Seq
              && self
                .sched
                .seq
                .get(u as usize)
                .is_some_and(|q| !q.is_empty())
            {
              if wrote {
                self.sched.rotate_member_to_back(u, SchedMember::Seq);
              }
              round_members.push_back(SchedMember::Seq);
            }
          }
        }

        if let Some(s) = self.streams.get_mut(slot)
          && s.refused
          && s.waiting_bytes() < SEND_HIGH_WATER
          && matches!(s.tx, TxState::Open | TxState::Waiting)
        {
          s.refused = false;
          self.mark_stream(slot, EV_WRITABLE);
        }

        if self.stage == Stage::Closing {
          return moved;
        }
      }
    }

    moved
  }

  fn remove_from_sched(&mut self, slot: u32, place: SchedPlace) {
    self.sched.remove(slot, place);
    if let Some(s) = self.streams.get_mut(slot) {
      s.sched = SchedPlace::None;
    }
    if let SchedPlace::Seq(u) = place
      && let Some(&next_head) = self.sched.seq.get(u as usize).and_then(|q| q.front())
    {
      self.sync_stream_rank(next_head, u);
      self.fresh = true;
    }
  }

  /// Writes up to `most` bytes from stream `slot`'s piece queue to QUIC.
  fn offer(&mut self, slot: u32, most: usize, hold: bool, sc: &mut Scratch<'_>) -> Offer {
    let Some(id) = self.streams.get(slot).and_then(|s| s.id) else {
      return Offer::Gone { wrote: false };
    };
    let mut left = most;
    let mut wrote_any = false;

    while let Some((front_len, front_is_head)) = self
      .streams
      .get(slot)
      .and_then(|s| s.queue.front().map(|p| (p.len(), p.is_head())))
    {
      if hold && front_is_head {
        return Offer::Held { wrote: wrote_any };
      }
      if left == 0 {
        return Offer::More { wrote: wrote_any };
      }
      let Some(bytes) = self.streams.get_mut(slot).and_then(|s| {
        let front = s.queue.front_mut()?;
        let frozen = front.freeze();
        let take = left.min(front_len).min(frozen.len());
        Some(frozen.slice(..take))
      }) else {
        break;
      };
      if bytes.is_empty() {
        if let Some(s) = self.streams.get_mut(slot) {
          let _ = s.queue.pop_front();
        }
        continue;
      }

      let mut slice = [bytes];
      match self.quic.send_stream(id).write_chunks(&mut slice) {
        Ok(Written { bytes: n, .. }) => {
          if n == 0 {
            return Offer::Refused { wrote: wrote_any };
          }
          wrote_any = true;
          left = left.saturating_sub(n);
          if let Some(s) = self.streams.get_mut(slot) {
            s.sent_any_byte = true;
            s.queued = s.queued.saturating_sub(n);
            if let Some(front) = s.queue.front_mut() {
              front.advance(n);
              if front.is_empty() {
                let _ = s.queue.pop_front();
              }
            }
          }
        }
        Err(WriteError::Blocked) => return Offer::Refused { wrote: wrote_any },
        Err(WriteError::Stopped(code)) => {
          self.stopped(slot, Code::new(code.into_inner()), sc);
          return Offer::Gone { wrote: true };
        }
        Err(WriteError::ClosedStream) => {
          self.surprise(slot, sc);
          if let Some(s) = self.streams.get_mut(slot) {
            s.tx = TxState::Done;
          }
          return Offer::Gone { wrote: true };
        }
      }
    }

    if self
      .streams
      .get(slot)
      .is_some_and(|s| s.tx == TxState::Ending)
    {
      match self.quic.send_stream(id).finish() {
        Ok(()) => {
          if let Some(s) = self.streams.get_mut(slot) {
            s.tx = TxState::Sent;
          }
          return Offer::Empty { wrote: true };
        }
        Err(FinishError::Stopped(code)) => {
          self.stopped(slot, Code::new(code.into_inner()), sc);
          return Offer::Gone { wrote: true };
        }
        Err(FinishError::ClosedStream) => {
          self.surprise(slot, sc);
          if let Some(s) = self.streams.get_mut(slot) {
            s.tx = TxState::Done;
          }
          return Offer::Gone { wrote: true };
        }
      }
    }

    Offer::Empty { wrote: wrote_any }
  }

  /// Handles peer `STOP_SENDING(code)` on request stream `slot`.
  fn stopped(&mut self, slot: u32, code: Code, sc: &mut Scratch<'_>) {
    let Some((id, tx)) = self.streams.get(slot).map(|s| (s.id, s.tx)) else {
      return;
    };
    if matches!(tx, TxState::Done | TxState::Held(_)) {
      return;
    }
    if let Some(id) = id {
      self.core.handle_stop_sending(h3_stream_id(id));
      self.flush(sc);
    }
    if code == Code::REQUEST_REJECTED
      && let Some(s) = self.streams.get_mut(slot)
    {
      s.server_rejected = true;
    }
    self.end_out(slot, code, sc);
    if Ro::IS_CLIENT {
      self.mark_stream(slot, EV_STOPPED);
      #[cfg(test)]
      if sc.faults.client_stop_kills_both {
        self.stop_in(slot, code, sc);
      }
    }
  }

  /// Ends the sending half of request stream `slot`.
  ///
  /// The ONLY place (beside `release`) that issues `send_stream(id).reset(code)` for a request.
  fn end_out(&mut self, slot: u32, code: Code, sc: &mut Scratch<'_>) {
    let Some((id, tx, holds, handed, place)) = self
      .streams
      .get(slot)
      .map(|s| (s.id, s.tx, s.holds(), s.handed, s.sched))
    else {
      return;
    };
    if matches!(tx, TxState::Done | TxState::Held(_)) {
      return;
    }

    if let Some(s) = self.streams.get_mut(slot) {
      s.clear_queue();
      s.raw.chunks.clear();
      s.raw.trailers = None;
      s.raw.end = false;
    }
    self.remove_from_sched(slot, place);

    #[cfg(test)]
    let reset_immediately = sc.faults.stop_sending_resets_immediately;
    #[cfg(not(test))]
    let reset_immediately = false;

    if !Ro::IS_CLIENT && holds && !reset_immediately {
      if let Some(s) = self.streams.get_mut(slot) {
        s.tx = TxState::Held(code);
        if s.failure.is_none() {
          s.failure = Some(Error::new(ErrorKind::Reset, RetryClass::Unknown).with_code(code.get()));
        }
      }
    } else {
      if let Some(id) = id {
        let qcode = VarInt::from_u64(code.get()).unwrap_or(VarInt::MAX);
        let _ = self.quic.send_stream(id).reset(qcode);
      }
      if let Some(s) = self.streams.get_mut(slot) {
        s.tx = TxState::Done;
        if !Ro::IS_CLIENT && s.failure.is_none() {
          s.failure = Some(Error::new(ErrorKind::Reset, RetryClass::Unknown).with_code(code.get()));
        }
      }
    }

    if !Ro::IS_CLIENT {
      self.mark_failed_once(slot, sc);
      if !handed {
        #[cfg(test)]
        let keep_rx = sc.faults.early_end_keeps_rx;
        #[cfg(not(test))]
        let keep_rx = false;

        if !keep_rx {
          if let Some(id) = id {
            self
              .core
              .stop_receiving(h3_stream_id(id), Code::REQUEST_REJECTED.get());
            self.flush(sc);
          }
          self.stop_in(slot, Code::REQUEST_REJECTED, sc);
        }
        if let Some(s) = self.streams.get_mut(slot) {
          s.events = 0;
          s.inbound_req = None;
        }
      }
    }

    self.free(slot, sc);
  }

  /// Stops the receiving half of stream `slot`.
  fn stop_in(&mut self, slot: u32, code: Code, sc: &mut Scratch<'_>) {
    self.stop_in_inner(slot, code, false, sc);
  }

  fn stop_in_inner(&mut self, slot: u32, code: Code, by_application: bool, sc: &mut Scratch<'_>) {
    let Some((id, rx)) = self.streams.get(slot).map(|s| (s.id, s.rx)) else {
      return;
    };
    if matches!(rx, RxState::Head | RxState::Body) {
      if let Some(id) = id {
        let qcode = VarInt::from_u64(code.get()).unwrap_or(VarInt::MAX);
        let _ = self.quic.recv_stream(id).stop(qcode);
      }
      let class = self.stream_retry_class(slot);
      let err = Error::new(ErrorKind::Protocol, class).with_code(code.get());
      self.over(slot, err, by_application, sc);
    }
  }

  /// Cancels both halves of stream `slot`.
  pub(crate) fn cancel(&mut self, slot: u32, code: Code, sc: &mut Scratch<'_>) {
    let Some((id, tx)) = self.streams.get(slot).map(|s| (s.id, s.tx)) else {
      return;
    };
    if tx == TxState::Waiting {
      self.wait_queue.remove_slot(slot);
      if let Some(s) = self.streams.get_mut(slot) {
        s.in_wait_queue = false;
        s.raw.chunks.clear();
        s.raw.trailers = None;
        s.rx = RxState::Over;
        s.tx = TxState::Done;
        s.blocked = false;
        s.rest = QuicBytes::new();
      }
      self.free(slot, sc);
      return;
    }

    if let Some(id) = id {
      self.core.reset_stream(h3_stream_id(id), code.get());
      self.flush(sc);
    }
    self.end_out(slot, code, sc);
    self.stop_in(slot, code, sc);
  }

  /// Fails all streams on local close.
  pub(crate) fn fail_all(&mut self, error: Error, sc: &mut Scratch<'_>) {
    self.ended_local = true;
    self.ids.clear();
    for crit in &mut self.critical {
      crit.clear();
    }
    let waiting = self.wait_queue.drain_all();
    for slot in waiting {
      let stream_err = self.stream_conn_error(slot, error.clone());
      self.fail_waiting(slot, stream_err, sc);
    }

    let indices = self.streams.all_indices();
    for slot in indices {
      let Some((rx, tx, place)) = self.streams.get(slot).map(|s| (s.rx, s.tx, s.sched)) else {
        continue;
      };
      let stream_err = self.stream_conn_error(slot, error.clone());
      if matches!(rx, RxState::Head | RxState::Body) {
        self.over(slot, stream_err.clone(), false, sc);
      }
      if tx != TxState::Done {
        if let Some(s) = self.streams.get_mut(slot) {
          s.clear_queue();
          s.tx = TxState::Done;
          if !Ro::IS_CLIENT && s.failure.is_none() {
            s.failure = Some(stream_err);
          }
        }
        self.remove_from_sched(slot, place);
        if !Ro::IS_CLIENT {
          self.mark_failed_once(slot, sc);
        } else {
          self.mark_stream(slot, EV_STOPPED);
        }
      }
      self.free(slot, sc);
    }
    self.reclaim_freed();
  }

  /// Handles QUIC `ConnectionLost`: preserves already-buffered inbound bodies.
  pub(crate) fn lost(&mut self, error: Error, sc: &mut Scratch<'_>) {
    #[cfg(test)]
    let skip_core_events = sc.faults.lost_skip_core_events;
    #[cfg(not(test))]
    let skip_core_events = false;

    if !skip_core_events {
      // Drain core events first (before stage becomes Closing) so table inserts in the same batch
      // unblock waiting heads.
      self.core_events(sc);
    }

    self.lost = Some(error.clone());
    self.stage = Stage::Closing;
    self.next = None;
    self.ids.clear();
    for crit in &mut self.critical {
      crit.clear();
    }

    let waiting = self.wait_queue.drain_all();
    for slot in waiting {
      let stream_err = self.stream_conn_error(slot, error.clone());
      self.fail_waiting(slot, stream_err, sc);
    }

    #[cfg(test)]
    let fail_at_once = sc.faults.lost_fail_at_once;
    #[cfg(not(test))]
    let fail_at_once = false;

    let indices = self.streams.all_indices();
    for slot in indices {
      let Some((rx, tx, blocked, handed, place)) = self
        .streams
        .get(slot)
        .map(|s| (s.rx, s.tx, s.blocked, s.handed, s.sched))
      else {
        continue;
      };
      let stream_err = self.stream_conn_error(slot, error.clone());

      if tx != TxState::Done {
        if let Some(s) = self.streams.get_mut(slot) {
          s.clear_queue();
          s.tx = TxState::Done;
          if !Ro::IS_CLIENT && s.failure.is_none() {
            s.failure = Some(stream_err.clone());
          }
        }
        self.remove_from_sched(slot, place);
        if !Ro::IS_CLIENT {
          self.mark_failed_once(slot, sc);
        } else {
          self.mark_stream(slot, EV_STOPPED);
        }
      }

      if !Ro::IS_CLIENT && !handed {
        self.over(slot, stream_err, false, sc);
        if let Some(s) = self.streams.get_mut(slot) {
          s.events = 0;
          s.inbound_req = None;
        }
      } else if rx == RxState::Head || (rx == RxState::Body && (fail_at_once || blocked)) {
        self.over(slot, stream_err, false, sc);
      } else if rx == RxState::Body {
        self.pump_in(slot, None, sc);
      }
      self.free(slot, sc);
    }
    self.reclaim_freed();
  }

  /// Releases application ownership of stream `slot`.
  pub(crate) fn release(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let Some((id, rx, tx)) = self.streams.get_mut(slot).map(|s| {
      s.released = true;
      s.events = 0;
      (s.id, s.rx, s.tx)
    }) else {
      return;
    };

    if self.lost.is_some() || self.ended_local || self.drained_from_quic {
      if matches!(rx, RxState::Head | RxState::Body)
        && let Some(s) = self.streams.get_mut(slot)
      {
        s.rx = RxState::Over;
        s.blocked = false;
        s.rest = QuicBytes::new();
      }
      self.free(slot, sc);
      self.reclaim_freed();
      return;
    }

    if !Ro::IS_CLIENT {
      match tx {
        TxState::Held(code) => {
          if let Some(id) = id {
            let qcode = VarInt::from_u64(code.get()).unwrap_or(VarInt::MAX);
            let _ = self.quic.send_stream(id).reset(qcode);
          }
          if let Some(s) = self.streams.get_mut(slot) {
            s.tx = TxState::Done;
          }
        }
        TxState::Idle | TxState::Open => {
          self.cancel(slot, Code::INTERNAL_ERROR, sc);
        }
        TxState::Ending | TxState::Sent | TxState::Done | TxState::Waiting => {}
      }
      if self
        .streams
        .get(slot)
        .is_some_and(|s| matches!(s.rx, RxState::Head | RxState::Body))
        && let Some(id) = id
      {
        self
          .core
          .stop_receiving(h3_stream_id(id), Code::NO_ERROR.get());
        self.flush(sc);
        self.stop_in_inner(slot, Code::NO_ERROR, true, sc);
      }
    } else {
      #[cfg(test)]
      let noop = sc.faults.client_release_noop;
      #[cfg(not(test))]
      let noop = false;

      if !noop {
        if matches!(rx, RxState::End | RxState::Over) && matches!(tx, TxState::Sent | TxState::Done)
        {
          // Both halves are already complete or acknowledged.
        } else {
          self.cancel(slot, Code::REQUEST_CANCELLED, sc);
        }
      }
    }

    self.free(slot, sc);
    self.reclaim_freed();
  }

  /// Handles QUIC `StreamEvent::Finished`.
  fn finished(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    if let Some(s) = self.streams.get_mut(slot)
      && s.tx == TxState::Sent
    {
      s.tx = TxState::Done;
      self.mark_stream(slot, EV_SENT);
      self.free(slot, sc);
    }
  }

  /// Schedules `slot` for deferred reclamation once both halves are over and unheld.
  pub(crate) fn free(&mut self, slot: u32, _sc: &mut Scratch<'_>) {
    if self.streams.get(slot).is_some_and(Stream::can_free) && !self.to_free.contains(&slot) {
      self.to_free.push(slot);
    }
  }

  /// Reclaims all slots scheduled by `free`.
  pub(crate) fn reclaim_freed(&mut self) {
    let pending = mem::take(&mut self.to_free);
    for slot in pending {
      if self.streams.get(slot).is_some_and(Stream::can_free) {
        let place = self.streams.get(slot).map_or(SchedPlace::None, |s| s.sched);
        self.remove_from_sched(slot, place);
        self.wait_queue.remove_slot(slot);
        let _ = self.streams.remove(slot);
      }
    }
    if self.to_free.capacity() > 8 && self.to_free.is_empty() {
      self.to_free.shrink_to(8);
    }
  }

  /// Queues a new client request.
  pub(crate) fn request(
    &mut self,
    head: RequestHead,
    length: BodyLength,
    end: bool,
    settings: RequestSettings,
    sc: &mut Scratch<'_>,
  ) -> Result<StreamKey, OpenRefused> {
    if let Err(reason) = validate_request_head(&head) {
      let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed).with_source(reason);
      return Err(OpenRefused::new(err, head));
    }
    if let Some(deadline) = settings.deadline()
      && deadline <= sc.now
    {
      let err = Error::new(ErrorKind::Timeout(Phase::Total), RetryClass::Unprocessed);
      return Err(OpenRefused::new(err, head));
    }
    if matches!(self.stage, Stage::Draining | Stage::Closing | Stage::Closed)
      || self.lost.is_some()
      || self.ended_local
    {
      let err = Error::new(ErrorKind::Closed, RetryClass::Unprocessed);
      return Err(OpenRefused::new(err, head));
    }
    if self.wait_queue.len() >= sc.limits.max_queued() {
      let err = Error::new(ErrorKind::PoolFull, RetryClass::Unprocessed);
      return Err(OpenRefused::new(err, head));
    }

    let (slot, gen_num) = self.streams.alloc_index();
    let lane = settings.lane();
    let after_refusal = settings.after_refusal();
    let deadline = settings.deadline();
    let mut stream = Stream::new_client(slot, gen_num, head, length, end, settings);
    let urgency = stream.priority.urgency().min(7);
    stream.in_wait_queue = true;
    self.streams.insert(stream);
    self
      .wait_queue
      .push(slot, lane, urgency, after_refusal, deadline);
    sc.stats.opened = sc.stats.opened.saturating_add(1);

    Ok(StreamKey {
      conn: self.id,
      index: slot,
      generation: gen_num,
    })
  }

  /// Pre-opens up to 128 bidirectional QUIC stream IDs on a client.
  pub(crate) fn refill_ids(&mut self) -> bool {
    if !Ro::IS_CLIENT || !self.was_connected || self.stage == Stage::Closing {
      return false;
    }
    let mut moved = false;
    while self.ids.len() < MAX_PREOPENED_IDS {
      match self.quic.streams().open(Dir::Bi) {
        Some(id) => {
          self.ids.push_back(id);
          moved = true;
        }
        None => break,
      }
    }
    moved
  }

  /// Returns whether at least one client request stream is currently open on QUIC (its response
  /// half has not yet reached `End` or `Over`).
  pub(crate) fn has_open_client_stream(&self) -> bool {
    if self.streams.live() <= self.wait_queue.len() {
      return false;
    }
    self
      .streams
      .iter()
      .any(|s| s.id.is_some() && matches!(s.rx, RxState::Head | RxState::Body))
  }

  /// Opens queued client requests onto pre-opened stream IDs.
  pub(crate) fn open_queued(&mut self, sc: &mut Scratch<'_>) -> bool {
    if !Ro::IS_CLIENT || self.wait_queue.is_empty() || self.ids.is_empty() {
      return false;
    }
    #[cfg(test)]
    let ignore_after_refusal = sc.faults.ignore_after_refusal;
    #[cfg(not(test))]
    let ignore_after_refusal = false;

    let has_open_ours = if !ignore_after_refusal && self.wait_queue.after_refusal_count() > 0 {
      self.has_open_client_stream()
    } else {
      false
    };

    if has_open_ours && self.wait_queue.after_refusal_count() == self.wait_queue.len() {
      return false;
    }

    let snapshot: Vec<(u32, bool, Option<Instant>)> = self
      .wait_queue
      .entries()
      .iter()
      .map(|e| (e.slot, e.after_refusal, e.deadline))
      .collect();

    let mut moved = false;
    for (slot, after_refusal, deadline) in snapshot {
      if self.ids.is_empty() {
        break;
      }

      #[cfg(test)]
      let open_expired = sc.faults.open_expired_request;
      #[cfg(not(test))]
      let open_expired = false;

      if !open_expired
        && let Some(dl) = deadline
        && dl <= sc.now
      {
        self.wait_queue.remove_slot(slot);
        self.fail_waiting(
          slot,
          Error::new(ErrorKind::Timeout(Phase::Total), RetryClass::Unprocessed),
          sc,
        );
        moved = true;
        continue;
      }

      if self.stage != Stage::Open {
        continue;
      }

      if !ignore_after_refusal && after_refusal && has_open_ours {
        continue;
      }

      let Some(id) = self.ids.pop_front() else {
        break;
      };
      let h3_id = h3_stream_id(id);
      sc.out_buf.clear();
      let encode_res = {
        let Some(s) = self.streams.get(slot) else {
          self.ids.push_front(id);
          continue;
        };
        let Some(head) = s.head.as_ref() else {
          self.ids.push_front(id);
          continue;
        };
        let host_override = validate_request_head(head).ok().flatten();
        let headers = RequestHeaders::new(
          head,
          host_override,
          s.req_length,
          s.req_end,
          &s.req_settings,
        );
        self.core.open_request_into(h3_id, &headers, sc.out_buf)
      };
      self.flush(sc);

      match encode_res {
        Ok(()) => {
          self.wait_queue.remove_slot(slot);
          self.streams.bind_id(slot, id);
          let (waits_100, pending_prio) = if let Some(s) = self.streams.get_mut(slot) {
            s.id = Some(id);
            s.tx = TxState::Open;
            s.in_wait_queue = false;
            (
              s.req_settings.expects_continue() && !s.req_end,
              s.pending_priority_update.take(),
            )
          } else {
            (false, None)
          };
          let bytes = mem::take(sc.out_buf);
          self.queue_piece(slot, Piece::from_owned(bytes, true));
          if let Some(prio) = pending_prio {
            let _ = self
              .core
              .send_priority_update(PriorityTarget::Request(h3_id), prio);
            self.flush(sc);
          }
          if waits_100 {
            if let Some(s) = self.streams.get_mut(slot) {
              s.held_back = true;
            }
          } else {
            self.let_go(slot, sc);
          }
          moved = true;
        }
        Err(h3_proto::Error::WouldBlock) => {
          #[cfg(test)]
          let drop_id = sc.faults.drop_unused_id;
          #[cfg(not(test))]
          let drop_id = false;
          if !drop_id {
            self.ids.push_front(id);
          }
        }
        Err(h3_proto::Error::GoingAway | h3_proto::Error::Closed) => {
          self.ids.push_front(id);
          self.wait_queue.remove_slot(slot);
          self.fail_waiting(
            slot,
            Error::new(ErrorKind::Closed, RetryClass::Unprocessed),
            sc,
          );
          moved = true;
        }
        Err(other) => {
          self.ids.push_front(id);
          self.wait_queue.remove_slot(slot);
          let err = Error::new(ErrorKind::InvalidMessage, RetryClass::Unprocessed)
            .with_source(InvalidHead::Core(other));
          self.fail_waiting(slot, err, sc);
          moved = true;
        }
      }
    }
    moved
  }

  /// Promotes one queued `after_refusal` client request after a non-refused stream finishes
  ///.
  fn one_may_go(&mut self) {
    if !Ro::IS_CLIENT || self.wait_queue.after_refusal_count() == 0 {
      return;
    }
    let _ = self.wait_queue.promote_one_after_refusal();
  }

  /// Releases held-back request body chunks and FIN into QUIC framing.
  fn let_go(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let (chunks, end, trailers) = match self.streams.get_mut(slot) {
      Some(s) => {
        s.held_back = false;
        let chunks = mem::take(&mut s.raw.chunks);
        let end = mem::take(&mut s.raw.end);
        let trailers = s.raw.trailers.take();
        (chunks, end, trailers)
      }
      None => return,
    };

    for chunk in chunks {
      if self.send(slot, chunk, sc).is_err() {
        return;
      }
    }
    if end || trailers.is_some() {
      let _ = self.finish(slot, trailers, sc);
    }
    if let Some(s) = self.streams.get_mut(slot)
      && s.refused
      && s.waiting_bytes() < SEND_HIGH_WATER
    {
      s.refused = false;
      self.mark_stream(slot, EV_WRITABLE);
    }
  }

  /// Drops held-back request body when a final response arrives before 100 Continue
  ///.
  fn never_send(&mut self, slot: u32) {
    if let Some(s) = self.streams.get_mut(slot) {
      s.held_back = false;
      s.never_send = true;
      s.raw.chunks.clear();
      s.raw.end = false;
      s.raw.trailers = None;
    }
    self.mark_stream(slot, EV_STOPPED);
  }

  /// Fails a queued client request before it ever acquired a stream.
  fn fail_waiting(&mut self, slot: u32, error: Error, sc: &mut Scratch<'_>) {
    if let Some(s) = self.streams.get_mut(slot) {
      s.in_wait_queue = false;
      s.raw.chunks.clear();
      s.raw.end = false;
      s.raw.trailers = None;
      s.tx = TxState::Done;
    }
    self.over(slot, error, false, sc);
  }

  /// Enqueues an outbound body chunk on stream `slot`.
  pub(crate) fn send(
    &mut self,
    slot: u32,
    chunk: Bytes,
    sc: &mut Scratch<'_>,
  ) -> Result<bool, SendRefused> {
    let Some((id, tx, omit_body, held_back, never_send, raw_end)) =
      self.streams.get(slot).map(|s| {
        (
          s.id,
          s.tx,
          s.omit_body,
          s.held_back,
          s.never_send,
          s.raw.end,
        )
      })
    else {
      return Err(SendRefused::Gone);
    };
    if tx == TxState::Idle {
      return Err(SendRefused::NotNow);
    }
    if omit_body {
      return Ok(true);
    }
    if never_send || raw_end || !matches!(tx, TxState::Waiting | TxState::Open) {
      return Err(SendRefused::Gone);
    }

    if !chunk.is_empty() {
      let len = chunk.len();
      if tx == TxState::Waiting || held_back {
        if let Some(s) = self.streams.get_mut(slot) {
          s.raw.chunks.push_back(chunk);
        }
      } else {
        let Some(id) = id else {
          return Err(SendRefused::Gone);
        };
        let started = self.core.start_data(h3_stream_id(id), len, false);
        self.flush(sc);
        match started {
          Ok(start) => {
            sc.stats.body_out = sc.stats.body_out.saturating_add(len as u64);
            let hdr = start.header();
            if !hdr.is_empty() {
              self.queue_piece(slot, Piece::from_owned(hdr.to_vec(), false));
            }
            self.queue_piece(slot, Piece::from_shared(bytes_to_quic(chunk), false));
          }
          Err(_) => {
            let class = self.stream_retry_class(slot);
            if let Some(s) = self.streams.get_mut(slot) {
              s.rx_error = Some(Error::new(ErrorKind::BodySource, class));
            }
            self.cancel(slot, Code::INTERNAL_ERROR, sc);
            return Err(SendRefused::Gone);
          }
        }
      }
    }

    let Some(s) = self.streams.get_mut(slot) else {
      return Err(SendRefused::Gone);
    };
    if s.waiting_bytes() < SEND_HIGH_WATER {
      Ok(true)
    } else {
      s.refused = true;
      Ok(false)
    }
  }

  /// Finishes our sending half of stream `slot`, optionally with trailers.
  pub(crate) fn finish(
    &mut self,
    slot: u32,
    trailers: Option<Fields>,
    sc: &mut Scratch<'_>,
  ) -> Result<(), SendRefused> {
    let Some((id, tx, omit_body, held_back, never_send, raw_end)) =
      self.streams.get(slot).map(|s| {
        (
          s.id,
          s.tx,
          s.omit_body,
          s.held_back,
          s.never_send,
          s.raw.end,
        )
      })
    else {
      return Err(SendRefused::Gone);
    };
    if tx == TxState::Idle {
      return Err(SendRefused::NotNow);
    }
    if never_send || raw_end || !matches!(tx, TxState::Waiting | TxState::Open) {
      return Err(SendRefused::Gone);
    }

    if tx == TxState::Waiting || held_back {
      if let Some(s) = self.streams.get_mut(slot) {
        s.raw.end = true;
        s.raw.trailers = trailers;
      }
      return Ok(());
    }

    let Some(id) = id else {
      return Err(SendRefused::Gone);
    };
    let h3_id = h3_stream_id(id);

    if !omit_body && let Some(fields) = trailers {
      let side = if Ro::IS_CLIENT {
        MessageSide::Request
      } else {
        MessageSide::Response
      };
      let adapter = TrailerHeaders::new(side, &fields);
      sc.out_buf.clear();
      let res = self.core.send_trailers_into(h3_id, &adapter, sc.out_buf);
      self.flush(sc);
      if res.is_err() {
        let class = self.stream_retry_class(slot);
        if let Some(s) = self.streams.get_mut(slot) {
          s.rx_error = Some(Error::new(ErrorKind::BodySource, class));
        }
        self.cancel(slot, Code::INTERNAL_ERROR, sc);
        return Err(SendRefused::Gone);
      }
      let bytes = mem::take(sc.out_buf);
      self.queue_piece(slot, Piece::from_owned(bytes, true));
    }

    let started = self.core.start_data(h3_id, 0, true);
    self.flush(sc);
    match started {
      Ok(_) => {
        if let Some(s) = self.streams.get_mut(slot) {
          s.tx = TxState::Ending;
        }
        self.ensure_listed(slot);
        self.fresh = true;
        Ok(())
      }
      Err(_) => {
        let class = self.stream_retry_class(slot);
        if let Some(s) = self.streams.get_mut(slot) {
          s.rx_error = Some(Error::new(ErrorKind::BodySource, class));
        }
        self.cancel(slot, Code::INTERNAL_ERROR, sc);
        Err(SendRefused::Gone)
      }
    }
  }

  /// Sends a `1xx` interim response head on a server stream.
  pub(crate) fn inform(
    &mut self,
    slot: u32,
    head: &ResponseHead,
    sc: &mut Scratch<'_>,
  ) -> Result<(), SendRefused> {
    let Some((id, tx, interim_sent)) = self.streams.get(slot).map(|s| (s.id, s.tx, s.interim_sent))
    else {
      return Err(SendRefused::Gone);
    };
    match tx {
      TxState::Idle => {}
      TxState::Held(_) | TxState::Done => return Err(SendRefused::Gone),
      _ => return Err(SendRefused::NotNow),
    }

    let status = head.status().code();
    let max_interim = sc.limits.common().max_interim();
    if status == 101 || !(100..200).contains(&status) || interim_sent >= max_interim {
      return Err(SendRefused::Invalid);
    }

    let Some(id) = id else {
      return Err(SendRefused::Gone);
    };
    let adapter = ResponseHeaders::new(head, None, None, BodyRule::Omit, false);
    sc.out_buf.clear();
    let res = self
      .core
      .send_response_into(h3_stream_id(id), &adapter, false, sc.out_buf);
    self.flush(sc);
    if res.is_err() {
      return Err(SendRefused::Invalid);
    }
    let bytes = mem::take(sc.out_buf);
    self.queue_piece(slot, Piece::from_owned(bytes, true));
    if let Some(s) = self.streams.get_mut(slot) {
      s.interim_sent = s.interim_sent.saturating_add(1);
    }
    Ok(())
  }

  /// Sends the final response head on a server stream.
  pub(crate) fn respond(
    &mut self,
    slot: u32,
    head: &ResponseHead,
    length: BodyLength,
    end: bool,
    sc: &mut Scratch<'_>,
  ) -> Result<BodyRule, SendRefused> {
    let Some((id, tx, req_is_head)) = self.streams.get(slot).map(|s| (s.id, s.tx, s.req_is_head))
    else {
      return Err(SendRefused::Gone);
    };
    match tx {
      TxState::Idle => {}
      TxState::Held(_) | TxState::Done => return Err(SendRefused::Gone),
      _ => return Err(SendRefused::NotNow),
    }

    let status = head.status().code();
    if status < 200 {
      return Err(SendRefused::Invalid);
    }
    let omit = req_is_head || status == 204 || status == 304;
    let rule = if omit { BodyRule::Omit } else { BodyRule::Send };
    if end && !omit && length != BodyLength::Exact(0) {
      return Err(SendRefused::Invalid);
    }

    let Some(id) = id else {
      return Err(SendRefused::Gone);
    };
    let keep_caller_cl = req_is_head || status == 304;
    let adapter = ResponseHeaders::new(head, sc.date.as_ref(), Some(length), rule, keep_caller_cl);
    sc.out_buf.clear();
    let res = self
      .core
      .send_response_into(h3_stream_id(id), &adapter, true, sc.out_buf);
    self.flush(sc);
    if res.is_err() {
      return Err(SendRefused::Invalid);
    }

    // Apply any RFC 9218 response Priority override.
    if let Some(over) = response_priority_override(head) {
      if let Some(s) = self.streams.get_mut(slot) {
        s.resp_priority = Some(over);
      }
      self.recompute_server_priority(slot);
    }

    let bytes = mem::take(sc.out_buf);
    self.queue_piece(slot, Piece::from_owned(bytes, true));
    if let Some(s) = self.streams.get_mut(slot) {
      s.tx = TxState::Open;
      s.omit_body = omit;
    }
    if end || omit {
      let _ = self.finish(slot, None, sc);
    }
    Ok(rule)
  }

  /// Aborts both halves of stream `slot`.
  pub(crate) fn reset(&mut self, slot: u32, code: Code, sc: &mut Scratch<'_>) {
    if self.lost.is_some() || self.ended_local || self.drained_from_quic {
      return;
    }
    let class = self.stream_retry_class(slot);
    if let Some(s) = self.streams.get_mut(slot)
      && s.rx_error.is_none()
    {
      s.rx_error = Some(Error::new(ErrorKind::Closed, class).with_code(code.get()));
    }
    self.cancel(slot, code, sc);
    self.reclaim_freed();
  }

  /// Closes the QUIC connection on a terminal `Event::ConnError`.
  fn close_conn_error(&mut self, why: Error, code: Code, sc: &mut Scratch<'_>) {
    if self.stage == Stage::Closing {
      return;
    }
    if self.why.is_none() {
      self.why = Some(why.clone());
    }
    self.stage = Stage::Closing;
    self.next = None;
    let qcode = VarInt::from_u64(code.get()).unwrap_or(VarInt::MAX);
    self.quic.close(sc.now, qcode, QuicBytes::new());
    self.fail_all(why, sc);
  }

  /// Updates stream priority and (on a client with an open stream) sends `PRIORITY_UPDATE`.
  pub(crate) fn set_priority(&mut self, slot: u32, priority: Priority, sc: &mut Scratch<'_>) {
    if self.lost.is_some() || self.ended_local || self.drained_from_quic {
      return;
    }
    let (in_wait, stream_id) = if let Some(s) = self.streams.get_mut(slot) {
      let in_wait = if Ro::IS_CLIENT {
        s.req_settings = s.req_settings.clone().with_priority(Some(priority));
        if s.id.is_none() {
          s.pending_priority_update = Some(priority);
        }
        s.in_wait_queue
      } else {
        s.local_priority = Some(priority);
        false
      };
      (in_wait, s.id)
    } else {
      return;
    };
    if in_wait {
      self.wait_queue.update_urgency(slot, priority.urgency());
    }
    self.apply_stream_priority(slot, priority);
    if Ro::IS_CLIENT
      && let Some(id) = stream_id
    {
      let _ = self
        .core
        .send_priority_update(PriorityTarget::Request(h3_stream_id(id)), priority);
      self.flush(sc);
    }
  }

  /// Preserves `RetryClass::Unprocessed` for client exchanges that have not written to QUIC.
  fn stream_conn_error(&self, slot: u32, conn_err: Error) -> Error {
    if !Ro::IS_CLIENT || conn_err.retry_class() == RetryClass::Unprocessed {
      return conn_err;
    }
    if self.stream_retry_class(slot) == RetryClass::Unprocessed {
      let mut err = Error::new(conn_err.kind(), RetryClass::Unprocessed);
      if let Some(code) = conn_err.code() {
        err = err.with_code(code);
      }
      return err;
    }
    conn_err
  }

  /// Returns `Unprocessed` for a client request of which no octet has gone to QUIC, else `Unknown`
  ///.
  fn stream_retry_class(&self, slot: u32) -> RetryClass {
    if !Ro::IS_CLIENT {
      return RetryClass::Unknown;
    }
    match self.streams.get(slot) {
      Some(s) if !s.sent_any_byte => RetryClass::Unprocessed,
      _ => RetryClass::Unknown,
    }
  }

  fn mark_failed_once(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let should_mark = match self.streams.get_mut(slot) {
      Some(s) if !s.failed_marked => {
        s.failed_marked = true;
        true
      }
      _ => false,
    };
    if should_mark {
      sc.stats.failed = sc.stats.failed.saturating_add(1);
      self.mark_stream(slot, EV_FAILED);
    }
  }
}
