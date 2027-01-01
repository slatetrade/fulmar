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
    Conn, Doubt, PathTrack, class, closed_error,
    datagrams::{MaySend, is_datagram_protocol},
    facts::{End, Facts},
    headers::{
      AutoResponseHeaders, DecodeHeadError, RequestHeaders, ResponseHeaders, TrailerHeaders,
      apply_override, decode_request_head, decode_response_head, decode_trailers,
      response_priority_override, validate_request_head,
    },
    stream::{
      COALESCE_LIMIT, CRITICAL_LIMIT, EV_BODY_LATE, EV_DATAGRAM, EV_FAILED, EV_HEAD, EV_READABLE,
      EV_SENT, EV_STOPPED, EV_WRITABLE, GoAwayStep, IDLE_THRESHOLD, MAX_PREOPENED_IDS, Piece,
      RxState, SEND_HIGH_WATER, STREAM_CHUNK_LIMIT, SchedMember, SchedPlace, Stream,
      TUNNEL_END_TIMEOUT, TxState, WRITE_PROGRESS_THRESHOLD,
    },
    types::{
      BodyRead, BodyRule, Code, Event, InboundRequest, InboundResponse, InvalidHead, OpenRefused,
      RequestSettings, SendRefused, Stage, Stats, StreamKey,
    },
  },
  quic::{
    ClosedStream, Connection, Dir, FinishError, QuicBytes, ReadError, ReadableError, StreamEvent,
    StreamId, VarInt, WriteError, Written, bytes_to_quic, frame_rx_heard, frame_tx_asks,
    h3_stream_id, may_recv, may_send,
  },
};
use core::{mem, time::Duration};
use fulmar_proto::{
  BodyLength, Bytes, Error, ErrorKind, Fields, HeadBuilder, InvalidRequestKind, Limit, Method,
  Phase, RequestHead, ResponseHead, RetryClass, StatusCode, Timeouts, Wait,
};
use h3_proto::{Event as H3Event, Frame, PriorityTarget, Provided, Role, StreamKind, StreamRole};
use http_semantics::{forwarding::MessageSide, priority::Priority};
use std::{collections::VecDeque, time::Instant};

/// Maximum `DataItem` slices gathered into one `read_body` chunk before materializing.
const MAX_GATHER_SLICES: usize = 64;

/// The engine makes it a tunnel, at the 2xx to a CONNECT, and nobody else does.
/// From then on no clock of a body, of an answer or of `total` runs, no `max_body` counts, and it
/// always shares its turns.
fn becomes_a_tunnel(s: &mut Stream) {
  s.tunnel = true;
  s.total_deadline = None;
  s.max_body = None;
  s.limit_response_head = None;
  s.limit_body = None;
  s.limit_write = None;
  s.clear_body_clock();
}

/// Computes `last_call`: two round trips, at least 50 ms and at most 1 s.
pub(crate) fn last_call_duration(rtt: Duration) -> Duration {
  rtt
    .saturating_mul(2)
    .clamp(Duration::from_millis(50), Duration::from_secs(1))
}

/// Builds a stream [`Error`] from judged [`Facts`].
///
/// Client failures keep the class from [`class::judge`]; server failures always carry
/// [`RetryClass::Unknown`].
fn judge_error(facts: &Facts, is_client: bool, source: Option<Error>) -> Error {
  let verdict = class::judge(facts);
  let class = if is_client {
    verdict.class
  } else {
    RetryClass::Unknown
  };
  let mut err = Error::new(verdict.kind, class);
  if let Some(code) = verdict.code {
    err = err.with_code(code);
  }
  if let Some(src) = source {
    err = err.with_source(src);
  }
  err
}

/// Judges a client request that never handed an octet to QUIC (`fail_waiting` or refused
/// `request`), substituting [`End::Transport`] for `End::OwnClose(ErrorKind::Protocol)` so the
/// caller sees `Closed` with the connection's reason as its source.
fn judge_not_sent(end: End, source: Option<Error>) -> (Facts, Error) {
  let effective = match end {
    End::OwnClose(ErrorKind::Protocol) => End::Transport,
    other => other,
  };
  let facts = Facts {
    end: effective,
    to_quic: false,
    answered: false,
    was_idle: false,
    heard: false,
  };
  let err = judge_error(&facts, true, source);
  (facts, err)
}

/// Shared engine scratchpad passed into connection-scoped HTTP/3 operations.
pub(crate) struct Scratch<'a> {
  pub(crate) head_builder: &'a mut HeadBuilder,
  pub(crate) scratch: &'a mut Vec<u8>,
  pub(crate) scratch_len: usize,
  pub(crate) out_buf: &'a mut Vec<u8>,
  pub(crate) date: Option<[u8; 29]>,
  pub(crate) limits: Limits,
  pub(crate) timeouts: Timeouts,
  pub(crate) keep_alive: Option<Duration>,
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

  /// Tries to open any of the critical unidirectional streams not yet open.
  pub(crate) fn open_critical(&mut self, sc: &mut Scratch<'_>) -> bool {
    if !self.core_started || self.stage == Stage::Closing || self.drained_from_quic {
      return false;
    }
    let mut moved = false;
    for idx in 0..self.core.critical_streams() {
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

  /// Transitions `Handshake` -> `Open` (or `Draining` if a peer GOAWAY arrived early) once QUIC
  /// is connected and all required critical streams are open.
  pub(crate) fn maybe_finish_setup(&mut self, sc: &mut Scratch<'_>) {
    if self.setup
      && self.stage == Stage::Handshake
      && usize::from(self.critical_open_count) == self.core.critical_streams()
    {
      self.stage = if self.peer_goaway_id.is_some() {
        Stage::Draining
      } else {
        Stage::Open
      };
      self.was_connected = true;
      self.clk_connect = None;
      self.note_streams_have();
      if self
        .datagrams
        .as_deref()
        .is_some_and(|d| !d.ring.is_empty())
      {
        self.fresh = true;
      }
      match &mut self.path {
        PathTrack::Client { asked_sum, .. } => *asked_sum = frame_tx_asks(&self.quic),
        PathTrack::Server { peer } => *peer = self.quic.remote_address(),
      }
      sc.events.push_back(Event::Connected(self.id));
    }
  }

  /// Records the first [`End`] that closed this connection to new requests.
  pub(crate) fn record_closed_end(&mut self, end: End) {
    if self.closed_end.is_none() {
      self.closed_end = Some(end);
    }
  }

  /// Tightens `self.next` so it is never later than `at`.
  pub(crate) fn note_next(&mut self, at: Instant) {
    if self.stage == Stage::Closing
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
    {
      return;
    }
    self.next = Some(match self.next {
      Some(prev) => prev.min(at),
      None => at,
    });
  }

  /// Tightens `self.next` when `at` is `Some`.
  pub(crate) fn note_next_opt(&mut self, at: Option<Instant>) {
    if let Some(t) = at {
      self.note_next(t);
    }
  }

  /// Clears all connection-level clocks and `self.next` once the connection is closing or lost.
  pub(crate) fn clear_clocks(&mut self) {
    self.next = None;
    self.clk_connect = None;
    self.clk_critical = None;
    self.critical_progress_bytes = 0;
    self.clk_drain = None;
    self.clk_last_call = None;
    self.goaway_target_sent = None;
    self.clk_keep_alive = None;
    self.clk_quiet = None;
    if let PathTrack::Client { asked_at, .. } = &mut self.path {
      *asked_at = None;
    }
  }

  /// Current client silence start, if a question is unanswered.
  pub(crate) fn asked_at(&self) -> Option<Instant> {
    match self.path {
      PathTrack::Client { asked_at, .. } => asked_at,
      PathTrack::Server { .. } => None,
    }
  }

  /// How long a client waits for a sign of life. 99 % of the answers of nine addresses in ten are
  /// there within 3 s (Padmanabhan et al., IMC 2015, table 2).
  fn silence(&self) -> Duration {
    self
      .quic
      .rtt()
      .saturating_mul(4)
      .max(Duration::from_secs(3))
  }

  /// Behind each datagram that a client's connection gives out (`poll_send`, in front of `rearm`).
  pub(crate) fn note_asked(&mut self, now: Instant) {
    if self.stage != Stage::Open {
      return;
    }
    let PathTrack::Client {
      asked_at,
      asked_sum,
    } = &mut self.path
    else {
      return;
    };
    if asked_at.is_some() {
      return;
    }
    let sum = frame_tx_asks(&self.quic);
    if sum > *asked_sum {
      *asked_sum = sum;
      *asked_at = Some(now);
      let dl = now.checked_add(self.silence());
      self.note_next_opt(dl);
    }
  }

  /// Marks this open client connection as in path doubt (`twice = true`) and returns queued
  /// requests as `Unprocessed`. Does nothing if already in doubt; a prior suspicion keeps its own
  /// `empty`.
  pub(crate) fn begin_doubt(&mut self, given: Option<Instant>, empty: bool, sc: &mut Scratch<'_>) {
    if self.doubt.is_some_and(|d| d.twice) {
      return;
    }
    for slot in self.wait_queue.drain_all() {
      self.fail_waiting_end(slot, End::Transport, None, sc);
    }
    self.reclaim_freed(sc.stats);
    let keep_empty = self.doubt.map_or(empty, |prev| prev.empty);
    self.doubt = Some(Doubt {
      twice: true,
      empty: keep_empty,
      given,
      more: false,
    });
  }

  fn silent(&mut self, sc: &mut Scratch<'_>) {
    let since = match &mut self.path {
      PathTrack::Client { asked_at, .. } => asked_at.take(),
      PathTrack::Server { .. } => None,
    };
    self.begin_doubt(since, true, sc);
    if self.has_active_exchange() {
      self.quic.ping();
      if let PathTrack::Client { asked_at, .. } = &mut self.path {
        *asked_at = Some(sc.now);
      }
    }
  }

  /// Whether this connection accepts new client requests.
  pub(crate) fn is_open(&self) -> bool {
    self.stage == Stage::Open
      && self.lost.is_none()
      && !self.ended_local
      && !self.doubt.is_some_and(|d| d.twice)
  }

  /// Effective `quiet` deadline duration: `min(our_idle, peer_idle)` minus `min(2 s, half)`.
  pub(crate) fn quiet_limit(&self, our_idle: Option<Duration>) -> Option<Duration> {
    let effective = match (our_idle, self.peer_idle_timeout) {
      (Some(a), Some(b)) => a.min(b),
      (Some(a), None) | (None, Some(a)) => a,
      (None, None) => return None,
    };
    let half = effective.checked_div(2).unwrap_or(Duration::ZERO);
    let margin = Duration::from_secs(2).min(half);
    Some(effective.saturating_sub(margin))
  }

  /// Observes any newly received QUIC frame other than `CONNECTION_CLOSE` on a client connection.
  pub(crate) fn note_heard(&mut self, now: Instant) {
    let heard_sum = crate::quic::frame_rx_heard(&self.quic);
    if heard_sum > self.last_heard_sum {
      self.last_heard_sum = heard_sum;
      self.last_heard_at = Some(now);
      // What went out until now is not asked about again, or the next lone ACK would look like a
      // question.
      let asked = frame_tx_asks(&self.quic);
      if let PathTrack::Client {
        asked_at,
        asked_sum,
      } = &mut self.path
      {
        *asked_at = None;
        *asked_sum = asked;
      }
      if self.clk_keep_alive.is_some() {
        self.clk_keep_alive = Some(now);
      }
      if self.clk_quiet.is_some() {
        self.clk_quiet = Some(now);
      }
      // What lay in the socket at a refused send says nothing about the path.
      if let Some(d) = self.doubt
        && d.empty
      {
        if !d.twice {
          self.doubt = None;
        } else if let Some(at) = d.given {
          let min_rtt = self.quic.stats().path.min_rtt;
          if at.checked_add(min_rtt).is_some_and(|until| now >= until) {
            self.doubt = None;
          }
        }
      }
    }
  }

  /// Whether any stream on this connection still has an active receive or send half.
  pub(crate) fn has_active_exchange(&self) -> bool {
    self
      .streams
      .iter()
      .any(|s| matches!(s.rx, RxState::Head | RxState::Body) || s.tx != TxState::Done)
  }

  /// Starts and stops per-stream clocks for `slot` according to the current stream state.
  pub(crate) fn look(&mut self, slot: u32, now: Instant, timeouts: Timeouts) {
    if self.stage == Stage::Closing
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
    {
      return;
    }
    let Some(s) = self.streams.get_mut(slot) else {
      return;
    };

    let mut earliest: Option<Instant> = None;
    let mut note = |at: Option<Instant>| {
      if let Some(t) = at {
        earliest = Some(match earliest {
          Some(prev) => prev.min(t),
          None => t,
        });
      }
    };

    // total: from `request` until both halves have ended.
    if s.total_ended() {
      s.total_deadline = None;
    } else if let Some(dl) = s.total_deadline {
      note(Some(dl));
    }

    // pool_wait: client while `s.tx` is `Waiting`.
    if Ro::IS_CLIENT && s.tx == TxState::Waiting {
      if s.clk_pool_wait.is_none() {
        s.clk_pool_wait = Some(now);
        note(timeouts.pool_wait().and_then(|d| now.checked_add(d)));
      }
    } else {
      s.clk_pool_wait = None;
    }

    // request_head: server while `s.rx` is `Head` (also while blocked on the QPACK table).
    if !Ro::IS_CLIENT && s.rx == RxState::Head {
      if s.clk_request_head.is_none() {
        s.clk_request_head = Some(now);
        note(timeouts.request_head().and_then(|d| now.checked_add(d)));
      }
    } else {
      s.clk_request_head = None;
    }

    // continue_wait: client while `s.held_back` and QUIC has the whole head (`s.queue` empty).
    if Ro::IS_CLIENT && s.held_back && s.tx == TxState::Open && s.queue.is_empty() {
      if s.clk_continue_wait.is_none() {
        s.clk_continue_wait = Some(now);
        note(timeouts.continue_wait().and_then(|d| now.checked_add(d)));
      }
    } else {
      s.clk_continue_wait = None;
    }

    // response_head: client while `s.rx` is `Head` and either our send half has ended (`Sent` or
    // `Done`) or this is a `CONNECT` whose head QUIC has taken (`Open` with an empty queue).
    if Ro::IS_CLIENT
      && s.rx == RxState::Head
      && (matches!(s.tx, TxState::Sent | TxState::Done)
        || (s.connect && s.tx == TxState::Open && s.queue.is_empty()))
    {
      if s.clk_response_head.is_none() {
        s.clk_response_head = Some(now);
        note(s.limit_response_head.and_then(|d| now.checked_add(d)));
      }
    } else {
      s.clk_response_head = None;
    }

    // body: tracks elapsed wait while `s.rx` is `Body` and held; expiry is suppressed while bytes
    // wait to be read (`s.waits || !s.kept.is_empty()`), and the interval only restarts on actual
    // body octets or `wait_longer`. Tunnels have no body clock.
    let mut renotify_body_late = false;
    if s.rx == RxState::Body && s.holds() && !s.tunnel {
      if !s.waits && s.kept.is_empty() {
        if s.clk_body.is_none() && !s.body_late_sent {
          s.clk_body = Some(now);
        }
        note(s.body_deadline());
        if (s.events & EV_BODY_LATE) != 0 && !s.on_told && !s.released {
          s.on_told = true;
          renotify_body_late = true;
        }
      }
    } else {
      s.clear_body_clock();
    }

    // write: while octets or the FIN wait in `s.queue` (a head too), not body held for a 100.
    if matches!(s.tx, TxState::Idle | TxState::Open | TxState::Ending)
      && (!s.queue.is_empty() || s.tx == TxState::Ending)
    {
      if s.clk_write.is_none() {
        s.clk_write = Some(now);
        s.write_progress_bytes = 0;
        s.excused_at = None;
        note(s.limit_write.and_then(|d| now.checked_add(d)));
      }
    } else {
      s.clk_write = None;
      s.write_progress_bytes = 0;
      s.excused_at = None;
    }

    // A clean end has an end. As long as our FIN is not with QUIC the `write` clock of the
    // connection's options runs, and from our FIN on the peer has 5 s for its own.
    if s.released
      && s.tunnel
      && s.rx == RxState::Body
      && matches!(s.tx, TxState::Sent | TxState::Done)
    {
      if s.tunnel_end.is_none() {
        s.tunnel_end = Some(now);
        note(now.checked_add(TUNNEL_END_TIMEOUT));
      }
    } else {
      s.tunnel_end = None;
    }

    note(s.ending_until);

    if renotify_body_late {
      self.told.push_back(slot);
    }
    self.note_next_opt(earliest);

    // Server place accounting: QUIC releases a bidi stream slot as soon as both QUIC halves close,
    // even while an application handler still holds the stream. Lower QUIC's max concurrent bidi
    // streams by one for every held stream whose send half QUIC already received.
    if !Ro::IS_CLIENT {
      let update = self.streams.get_mut(slot).and_then(|s| {
        let should_count = s.given && s.holds() && s.rx != RxState::Body;
        if should_count != s.counted_kept {
          s.counted_kept = should_count;
          Some(should_count)
        } else {
          None
        }
      });
      if let Some(inc) = update {
        if inc {
          self.kept = self.kept.saturating_add(1);
        } else {
          self.kept = self.kept.saturating_sub(1);
        }
        let allowed = self.max_request_streams.saturating_sub(self.kept);
        self
          .quic
          .set_max_concurrent_streams(Dir::Bi, VarInt::from_u32(allowed));
      }
    }
  }

  /// Keeps the client `keep_alive` and `quiet` clocks aligned with open exchanges.
  pub(crate) fn sync_keep_alive(
    &mut self,
    now: Instant,
    timeouts: Timeouts,
    keep_alive: Option<Duration>,
  ) {
    if !Ro::IS_CLIENT
      || !matches!(self.stage, Stage::Open | Stage::Draining)
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
    {
      self.clk_keep_alive = None;
      self.clk_quiet = None;
      return;
    }
    let active = self.has_active_exchange();
    if let Some(every) = keep_alive {
      if active {
        if self.clk_keep_alive.is_none() {
          self.clk_keep_alive = Some(now);
          self.note_next_opt(now.checked_add(every));
        }
      } else {
        self.clk_keep_alive = None;
      }
    } else {
      self.clk_keep_alive = None;
    }

    // A client ends a quiet connection itself, shortly before the server forgets it.
    if self.stage == Stage::Open
      && !active
      && self.wait_queue.is_empty()
      && let Some(limit) = self.quiet_limit(timeouts.idle())
    {
      let from = self.last_heard_at.unwrap_or(now);
      self.clk_quiet = Some(from);
      self.note_next_opt(from.checked_add(limit));
    } else {
      self.clk_quiet = None;
    }
  }

  /// Restarts the `body` clock for `slot` from `from` (possibly in the past).
  pub(crate) fn wait_longer(&mut self, slot: u32, from: Instant) {
    if self.stage == Stage::Closing
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
    {
      return;
    }
    let next_end = {
      let Some(s) = self.streams.get_mut(slot) else {
        return;
      };
      if s.rx != RxState::Body || !s.holds() || s.tunnel {
        return;
      }
      s.body_late_sent = false;
      s.events &= !EV_BODY_LATE;
      s.clk_body = Some(from);
      s.body_deadline()
    };
    self.note_next_opt(next_end);
  }

  /// Overrides one per-exchange timeout limit for `slot` without changing a running clock's start.
  pub(crate) fn set_limit_for(&mut self, slot: u32, wait: Wait, limit: Option<Duration>) {
    let next_end = {
      let Some(s) = self.streams.get_mut(slot) else {
        return;
      };
      match wait {
        Wait::ResponseHead => {
          s.limit_response_head = limit;
          s.clk_response_head
            .zip(limit)
            .and_then(|(st, d)| st.checked_add(d))
        }
        Wait::Body => {
          s.limit_body = limit;
          s.body_deadline()
        }
        Wait::Write => {
          s.limit_write = limit;
          s.write_deadline()
        }
        _ => None,
      }
    };
    self.note_next_opt(next_end);
  }

  /// Sets the per-exchange body byte limit for `slot`, enforcing it immediately on bytes already
  /// received (including when the body already reached [`RxState::End`] or [`RxState::Over`]).
  pub(crate) fn set_max_body(&mut self, slot: u32, bytes: Option<u64>, sc: &mut Scratch<'_>) {
    let (rx, id, exceeded) = match self.streams.get_mut(slot) {
      Some(s) => {
        s.max_body = bytes;
        let over_limit = bytes.is_some_and(|limit| s.body_received > limit);
        if over_limit && s.rx == RxState::Over {
          s.kept.clear();
          s.kept_bytes = 0;
        }
        let exceeded = over_limit && matches!(s.rx, RxState::Head | RxState::Body | RxState::End);
        (s.rx, s.id, exceeded)
      }
      None => return,
    };

    if exceeded {
      let end = End::AnswerRefused(ErrorKind::Refused(Limit::Body));
      let (facts, err) = self.judge_stream(slot, end, None);
      if let Some(s) = self.streams.get_mut(slot) {
        s.kept.clear();
        s.kept_bytes = 0;
        if s.end_reason.is_none() {
          s.end_reason = Some(end);
        }
        s.rx_error = Some(err.clone());
        if Ro::IS_CLIENT {
          if s.failure.is_none() {
            s.failure = Some(err);
          }
          if s.facts.is_none() {
            s.facts = facts;
          }
        }
      }
      let conn_live = self.lost.is_none() && !self.ended_local && !self.drained_from_quic;
      if rx == RxState::End || !conn_live {
        self.over_with_end(slot, end, None, false, sc);
        if Ro::IS_CLIENT
          && conn_live
          && self
            .streams
            .get(slot)
            .is_some_and(|s| s.tx != TxState::Done)
        {
          if let Some(id) = id {
            self
              .core
              .reset_stream(h3_stream_id(id), Code::REQUEST_CANCELLED.get());
            self.flush_with_stream_error(sc, Some((slot, end, None)));
          }
          self.end_out(slot, Code::REQUEST_CANCELLED, sc);
        }
      } else if !Ro::IS_CLIENT {
        if let Some(id) = id {
          self
            .core
            .stop_receiving(h3_stream_id(id), Code::NO_ERROR.get());
          self.flush_with_stream_error(sc, Some((slot, end, None)));
          self.stop_in_with_end(slot, Code::NO_ERROR, end, false, sc);
        }
      } else {
        self.cancel_with_end(slot, Code::REQUEST_CANCELLED, end, sc);
      }
    }

    self.look(slot, sc.now, sc.timeouts);
    self.reclaim_freed(sc.stats);
  }

  /// Begins graceful shutdown on an `Open` or `Draining` connection.
  pub(crate) fn shutdown(&mut self, sc: &mut Scratch<'_>) {
    if self.local_shutdown
      || self.stage == Stage::Closing
      || self.stage == Stage::Closed
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
    {
      return;
    }
    self.local_shutdown = true;
    self.stage = Stage::Draining;
    self.record_closed_end(End::ShutDown);
    self.clk_drain = Some(sc.now);
    self.note_next_opt(sc.timeouts.drain().and_then(|d| sc.now.checked_add(d)));

    if Ro::IS_CLIENT {
      self.ids.clear();
      let waiting = self.wait_queue.drain_all();
      for slot in waiting {
        self.fail_waiting_end(slot, End::ShutDown, None, sc);
      }
    } else {
      let _ = self.core.announce_goaway();
      self.flush(sc);
      if self.stage == Stage::Closing {
        return;
      }
      let target = self
        .critical
        .first()
        .map_or(0, |c| c.sent_bytes.saturating_add(c.queued as u64));
      self.goaway_step = GoAwayStep::Announced;
      self.goaway_target_sent = Some(target);
      self.clk_last_call = None;
      self.fresh = true;
      self.sync_goaway_last_call(sc.now);
    }
    self.reclaim_freed(sc.stats);
  }

  /// Starts the pending server `last_call` timer once QUIC has accepted the queued GOAWAY bytes.
  fn sync_goaway_last_call(&mut self, now: Instant) {
    if !Ro::IS_CLIENT
      && self.stage == Stage::Draining
      && self.lost.is_none()
      && !self.ended_local
      && !self.drained_from_quic
      && let Some(target) = self.goaway_target_sent
      && self
        .critical
        .first()
        .is_some_and(|c| c.sent_bytes >= target)
    {
      self.goaway_target_sent = None;
      let dl = now.checked_add(last_call_duration(self.quic.rtt()));
      self.clk_last_call = dl;
      self.note_next_opt(dl);
    }
  }

  /// Keeps the connection `critical` write clock aligned with queued critical-stream bytes,
  /// restarting it only once `WRITE_PROGRESS_THRESHOLD` octets have been accepted by QUIC.
  fn sync_critical_clock(&mut self, now: Instant, timeouts: Timeouts, written_bytes: usize) {
    if self.stage == Stage::Closing
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
    {
      self.clk_critical = None;
      self.critical_progress_bytes = 0;
      return;
    }
    let any_crit_waiting = self.critical.iter().any(|c| c.queued > 0);
    if !any_crit_waiting {
      self.clk_critical = None;
      self.critical_progress_bytes = 0;
    } else if self.clk_critical.is_none() {
      self.clk_critical = Some(now);
      self.critical_progress_bytes = 0;
      self.note_next_opt(timeouts.write().and_then(|d| now.checked_add(d)));
    } else if written_bytes > 0 {
      self.critical_progress_bytes = self.critical_progress_bytes.saturating_add(written_bytes);
      if self.critical_progress_bytes >= WRITE_PROGRESS_THRESHOLD {
        self.critical_progress_bytes = 0;
        self.clk_critical = Some(now);
      }
    }
  }

  /// Handles peer `Event::GoAway(id)` on a client connection.
  fn on_peer_goaway(&mut self, id: u64, sc: &mut Scratch<'_>) {
    if !Ro::IS_CLIENT || self.stage == Stage::Closing || self.lost.is_some() || self.ended_local {
      return;
    }
    self.record_closed_end(End::GoAway);
    let effective = match self.peer_goaway_id {
      Some(prev) => prev.min(id),
      None => id,
    };
    self.peer_goaway_id = Some(effective);
    if self.stage == Stage::Open {
      self.stage = Stage::Draining;
    }
    self.ids.clear();

    let waiting = self.wait_queue.drain_all();
    for slot in waiting {
      self.fail_waiting_end(slot, End::GoAway, None, sc);
    }

    let indices = self.streams.all_indices();
    for slot in indices {
      let Some(tx) = self.streams.get(slot).and_then(|s| {
        ((matches!(s.rx, RxState::Head | RxState::Body) || s.tx != TxState::Done)
          && s.id.is_some_and(|sid| u64::from(sid) >= effective))
        .then_some(s.tx)
      }) else {
        continue;
      };
      self.cancel_with_end(slot, Code::REQUEST_CANCELLED, End::GoAway, sc);
      if tx != TxState::Done {
        self.mark_stream(slot, EV_STOPPED);
      }
    }
    self.reclaim_freed(sc.stats);
  }

  /// Closes a draining connection once no exchange, queued request, pending QUIC ack, or
  /// post-GOAWAY `last_call` remains.
  pub(crate) fn end_if_done(&mut self, sc: &mut Scratch<'_>) {
    if self.stage != Stage::Draining
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
    {
      return;
    }
    if !self.wait_queue.is_empty() || self.has_active_exchange() {
      return;
    }
    if !Ro::IS_CLIENT {
      if self.quic.streams().send_streams() > usize::from(self.critical_open_count) {
        return;
      }
      if self.goaway_step != GoAwayStep::ReadyToClose
        || self.goaway_target_sent.is_some()
        || self.critical.first().is_some_and(|c| c.queued > 0)
      {
        return;
      }
    }
    let (why, end) = if self.local_shutdown {
      (
        Error::new(ErrorKind::ShutDown, RetryClass::Unknown),
        End::ShutDown,
      )
    } else if self.closed_end == Some(End::IdleTimeout) {
      (
        Error::new(ErrorKind::Timeout(Phase::Idle), RetryClass::Unknown),
        End::IdleTimeout,
      )
    } else {
      (
        Error::new(ErrorKind::Closed, RetryClass::Unknown).with_code(Code::NO_ERROR.get()),
        End::GoAway,
      )
    };
    self.close_local(why, end, Code::NO_ERROR, sc);
  }

  /// Walks all connection and stream clocks when `self.next <= now`, fires expired ones, and
  /// recomputes `self.next` from every surviving clock.
  pub(crate) fn walk_clocks(&mut self, handshakes: &mut usize, sc: &mut Scratch<'_>) {
    if self.stage == Stage::Closing
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
    {
      self.clear_clocks();
      return;
    }
    self.next = None;

    // 1. Connection-level clocks first (so critical-stream stalls close the connection before
    // timing out a held request stream).
    if self.stage == Stage::Handshake && self.clk_connect.is_some_and(|dl| dl <= sc.now) {
      if self.in_handshakes {
        self.in_handshakes = false;
        *handshakes = handshakes.saturating_sub(1);
        sc.stats.handshakes_failed = sc.stats.handshakes_failed.saturating_add(1);
      }
      let why = closed_error(ErrorKind::Timeout(Phase::Connect), false);
      self.close_local(
        why,
        End::Attempt(ErrorKind::Timeout(Phase::Connect)),
        Code::NO_ERROR,
        sc,
      );
      return;
    }

    if let Some(start) = self.clk_drain
      && let Some(lim) = sc.timeouts.drain()
      && start.checked_add(lim).is_some_and(|dl| dl <= sc.now)
    {
      let why = closed_error(ErrorKind::Timeout(Phase::Drain), self.was_connected);
      self.close_local(why, End::Clock(Phase::Drain), Code::NO_ERROR, sc);
      return;
    }

    if let Some(start) = self.clk_critical
      && let Some(lim) = sc.timeouts.write()
      && start.checked_add(lim).is_some_and(|dl| dl <= sc.now)
    {
      self.close_critical_load(handshakes, sc);
      return;
    }

    if !Ro::IS_CLIENT && self.clk_last_call.is_some_and(|dl| dl <= sc.now) {
      match self.goaway_step {
        GoAwayStep::Announced => {
          let _ = self.core.goaway();
          self.flush(sc);
          if self.stage == Stage::Closing {
            return;
          }
          let target = self
            .critical
            .first()
            .map_or(0, |c| c.sent_bytes.saturating_add(c.queued as u64));
          self.goaway_step = GoAwayStep::Final;
          self.goaway_target_sent = Some(target);
          self.clk_last_call = None;
          self.fresh = true;
          self.sync_goaway_last_call(sc.now);
        }
        GoAwayStep::Final => {
          self.goaway_step = GoAwayStep::ReadyToClose;
          self.clk_last_call = None;
        }
        GoAwayStep::None | GoAwayStep::ReadyToClose => {
          self.clk_last_call = None;
        }
      }
    }

    if Ro::IS_CLIENT
      && let Some(start) = self.clk_keep_alive
      && let Some(every) = sc.keep_alive
      && start.checked_add(every).is_some_and(|dl| dl <= sc.now)
    {
      if self.has_active_exchange() {
        // A PING restarts QUIC's probe timer (RFC 9002 §6.2.1), so after many unanswered probes it
        // stands in the place of the next one.
        self.quic.ping();
        self.clk_keep_alive = Some(sc.now);
      } else {
        self.clk_keep_alive = None;
      }
    }

    if Ro::IS_CLIENT
      && self.stage == Stage::Open
      && let Some(start) = self.asked_at()
      && start
        .checked_add(self.silence())
        .is_some_and(|dl| dl <= sc.now)
    {
      self.silent(sc);
    }

    if Ro::IS_CLIENT
      && self.stage == Stage::Open
      && !self.has_active_exchange()
      && self.wait_queue.is_empty()
      && let Some(start) = self.clk_quiet
      && let Some(lim) = self.quiet_limit(sc.timeouts.idle())
      && start.checked_add(lim).is_some_and(|dl| dl <= sc.now)
    {
      self.record_closed_end(End::IdleTimeout);
      self.stage = Stage::Draining;
      self.ids.clear();
      self.clk_quiet = None;
      self.end_if_done(sc);
      return;
    }

    // 2. Per-stream clocks, once per live slot.
    let indices = self.streams.all_indices();
    for slot in indices {
      if self.stage == Stage::Closing {
        return;
      }
      let Some((
        id,
        rx,
        tx,
        connect,
        tunnel,
        released,
        queue_empty,
        held_back,
        total_ended,
        total_dl,
        clk_pool_wait,
        clk_request_head,
        clk_continue_wait,
        clk_response_head,
        limit_response_head,
        write_dl,
        body_dl,
        tunnel_end_dl,
      )) = self.streams.get(slot).map(|s| {
        (
          s.id,
          s.rx,
          s.tx,
          s.connect,
          s.tunnel,
          s.released,
          s.queue.is_empty(),
          s.held_back,
          s.total_ended(),
          s.total_deadline,
          s.clk_pool_wait,
          s.clk_request_head,
          s.clk_continue_wait,
          s.clk_response_head,
          s.limit_response_head,
          s.write_deadline(),
          s.body_deadline(),
          s.tunnel_end_deadline(),
        )
      })
      else {
        continue;
      };

      // total
      if !total_ended && total_dl.is_some_and(|dl| dl <= sc.now) {
        if tx == TxState::Waiting {
          self.wait_queue.remove_slot(slot);
          self.fail_waiting_end(slot, End::Clock(Phase::Total), None, sc);
        } else {
          self.fail_stream_clock(slot, Phase::Total, Code::REQUEST_CANCELLED, sc);
        }
        continue;
      }

      // pool_wait
      if Ro::IS_CLIENT
        && tx == TxState::Waiting
        && let Some(start) = clk_pool_wait
        && let Some(lim) = sc.timeouts.pool_wait()
        && start.checked_add(lim).is_some_and(|dl| dl <= sc.now)
      {
        self.wait_queue.remove_slot(slot);
        self.fail_waiting_end(slot, End::Clock(Phase::PoolWait), None, sc);
        continue;
      }

      // request_head
      if !Ro::IS_CLIENT
        && rx == RxState::Head
        && let Some(start) = clk_request_head
        && let Some(lim) = sc.timeouts.request_head()
        && start.checked_add(lim).is_some_and(|dl| dl <= sc.now)
      {
        self.cancel_with_end(
          slot,
          Code::REQUEST_REJECTED,
          End::Clock(Phase::RequestHead),
          sc,
        );
        continue;
      }

      // continue_wait
      if Ro::IS_CLIENT
        && held_back
        && let Some(start) = clk_continue_wait
        && let Some(lim) = sc.timeouts.continue_wait()
        && start.checked_add(lim).is_some_and(|dl| dl <= sc.now)
      {
        self.let_go(slot, sc);
      }

      // response_head
      if Ro::IS_CLIENT
        && rx == RxState::Head
        && (matches!(tx, TxState::Sent | TxState::Done)
          || (connect && tx == TxState::Open && queue_empty))
        && let Some(start) = clk_response_head
        && let Some(lim) = limit_response_head
        && start.checked_add(lim).is_some_and(|dl| dl <= sc.now)
      {
        self.fail_stream_clock(slot, Phase::ResponseHead, Code::REQUEST_CANCELLED, sc);
        continue;
      }

      // write
      if write_dl.is_some_and(|dl| dl <= sc.now) {
        self.fail_stream_clock(slot, Phase::Write, Code::REQUEST_CANCELLED, sc);
        continue;
      }

      // tunnel_end
      if released
        && tunnel
        && rx == RxState::Body
        && matches!(tx, TxState::Sent | TxState::Done)
        && tunnel_end_dl.is_some_and(|dl| dl <= sc.now)
      {
        self.stop_in_with_end(slot, Code::REQUEST_CANCELLED, End::OwnReset, true, sc);
        if let Some(id) = id {
          self
            .core
            .stop_receiving(h3_stream_id(id), Code::REQUEST_CANCELLED.get());
          self.flush(sc);
        }
        continue;
      }

      // body
      if body_dl.is_some_and(|dl| dl <= sc.now) {
        if let Some(s) = self.streams.get_mut(slot) {
          s.clk_body = None;
          s.body_late_sent = true;
        }
        self.mark_stream(slot, EV_BODY_LATE);
      }
    }

    self.settle_endings(sc);

    self.reclaim_freed(sc.stats);
    self.sync_keep_alive(sc.now, sc.timeouts, sc.keep_alive);
    self.recompute_next(sc.timeouts, sc.keep_alive);
  }

  /// Recomputes `self.next` as the earliest deadline of every running connection and stream clock.
  pub(crate) fn recompute_next(&mut self, timeouts: Timeouts, keep_alive: Option<Duration>) {
    if self.stage == Stage::Closing
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
    {
      self.next = None;
      return;
    }
    let mut earliest: Option<Instant> = None;
    let mut note = |at: Option<Instant>| {
      if let Some(t) = at {
        earliest = Some(match earliest {
          Some(prev) => prev.min(t),
          None => t,
        });
      }
    };

    if self.stage == Stage::Handshake {
      note(self.clk_connect);
    }
    note(
      self
        .clk_drain
        .zip(timeouts.drain())
        .and_then(|(s, d)| s.checked_add(d)),
    );
    note(
      self
        .clk_critical
        .zip(timeouts.write())
        .and_then(|(s, d)| s.checked_add(d)),
    );
    note(self.clk_last_call);
    note(
      self
        .clk_keep_alive
        .zip(keep_alive)
        .and_then(|(s, d)| s.checked_add(d)),
    );
    if Ro::IS_CLIENT && self.stage == Stage::Open {
      note(self.asked_at().and_then(|s| s.checked_add(self.silence())));
    }
    note(
      self
        .clk_quiet
        .zip(self.quiet_limit(timeouts.idle()))
        .and_then(|(s, d)| s.checked_add(d)),
    );
    if let Some(cdg) = self.datagrams.as_deref() {
      for &slot in &cdg.endings {
        note(self.streams.get(slot).and_then(|s| s.ending_until));
      }
    }

    for s in self.streams.iter() {
      if !s.total_ended() {
        note(s.total_deadline);
      }
      note(
        s.clk_pool_wait
          .zip(timeouts.pool_wait())
          .and_then(|(st, d)| st.checked_add(d)),
      );
      note(
        s.clk_request_head
          .zip(timeouts.request_head())
          .and_then(|(st, d)| st.checked_add(d)),
      );
      note(
        s.clk_continue_wait
          .zip(timeouts.continue_wait())
          .and_then(|(st, d)| st.checked_add(d)),
      );
      note(
        s.clk_response_head
          .zip(s.limit_response_head)
          .and_then(|(st, d)| st.checked_add(d)),
      );
      note(s.body_deadline());
      note(s.write_deadline());
      note(s.tunnel_end_deadline());
    }
    self.next = earliest;
  }

  /// Closes the connection with `H3_EXCESSIVE_LOAD` when a critical stream stalls or exceeds 64 KiB.
  fn close_critical_load(&mut self, handshakes: &mut usize, sc: &mut Scratch<'_>) {
    if self.in_handshakes {
      self.in_handshakes = false;
      *handshakes = handshakes.saturating_sub(1);
      sc.stats.handshakes_failed = sc.stats.handshakes_failed.saturating_add(1);
    }
    let why =
      closed_error(ErrorKind::Protocol, self.was_connected).with_code(Code::EXCESSIVE_LOAD.get());
    let end = if self.was_connected {
      End::OwnClose(ErrorKind::Protocol)
    } else {
      End::Attempt(ErrorKind::Protocol)
    };
    self.close_local(why, end, Code::EXCESSIVE_LOAD, sc);
  }

  /// Fails stream `slot` due to a stream clock (`Total`, `ResponseHead`, `Write`), recording
  /// facts even when the response half already reached `End`.
  fn fail_stream_clock(&mut self, slot: u32, phase: Phase, code: Code, sc: &mut Scratch<'_>) {
    let end = End::Clock(phase);
    let (facts, err) = self.judge_stream(slot, end, None);
    if let Some(s) = self.streams.get_mut(slot) {
      if s.end_reason.is_none() {
        s.end_reason = Some(end);
      }
      if s.rx_error.is_none() && matches!(s.rx, RxState::Head | RxState::Body) {
        s.rx_error = Some(err.clone());
      }
      if s.failure.is_none() {
        s.failure = Some(err);
      }
      if s.facts.is_none() {
        s.facts = facts;
      }
    }
    self.cancel_with_end(slot, code, end, sc);
    if self.streams.get(slot).is_some_and(Stream::holds) {
      self.mark_failed_once(slot, sc);
    }
  }

  /// Captures failure [`Facts`] for client stream `slot`, reading fresh `frame_rx` counters.
  fn take_facts_for(&self, slot: u32, end: End) -> Option<Facts> {
    if !Ro::IS_CLIENT {
      return None;
    }
    let s = self.streams.get(slot)?;
    let heard = s.to_quic && frame_rx_heard(&self.quic) > s.heard_at_first_octet;
    Some(Facts {
      end,
      to_quic: s.to_quic,
      answered: s.answered,
      was_idle: s.was_idle,
      heard,
    })
  }

  /// Captures facts (on a client) and builds the judged stream [`Error`] via [`class::judge`].
  fn judge_stream(&self, slot: u32, end: End, source: Option<Error>) -> (Option<Facts>, Error) {
    if Ro::IS_CLIENT {
      let mut facts = self
        .streams
        .get(slot)
        .and_then(|s| s.facts)
        .or_else(|| self.take_facts_for(slot, end))
        .unwrap_or(Facts {
          end,
          to_quic: false,
          answered: false,
          was_idle: false,
          heard: false,
        });
      if !facts.to_quic && matches!(facts.end, End::OwnClose(ErrorKind::Protocol)) {
        facts.end = End::Transport;
      }
      let err = judge_error(&facts, true, source);
      (Some(facts), err)
    } else {
      let facts = Facts {
        end,
        to_quic: false,
        answered: false,
        was_idle: false,
        heard: false,
      };
      let err = judge_error(&facts, false, source);
      (None, err)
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
      let mut mask = if !Ro::IS_CLIENT && !s.handed {
        s.events & EV_HEAD
      } else {
        s.events
      };
      if s.waits || !s.kept.is_empty() {
        mask &= !EV_BODY_LATE;
      }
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
      } else if (mask & EV_BODY_LATE) != 0 {
        (EV_BODY_LATE, Event::BodyLate(key))
      } else if (mask & EV_DATAGRAM) != 0 {
        (EV_DATAGRAM, Event::Datagram(key))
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
              let err = closed_error(ErrorKind::Protocol, self.was_connected)
                .with_code(Code::STREAM_CREATION_ERROR.get());
              self.close_conn_error(err, Code::STREAM_CREATION_ERROR, sc);
              return;
            }
            let (slot, gen_num) = self.streams.alloc_index();
            let stream = Stream::new_server(id, slot, gen_num, sc.limits, sc.timeouts);
            self.streams.insert(stream);
            sc.stats.opened = sc.stats.opened.saturating_add(1);
            // Slot is created before provide_stream so any immediate abort has a slot (A4).
            let provided = self
              .core
              .provide_stream(StreamRole::Request, h3_stream_id(id));
            self.flush(sc);
            match provided {
              Provided::Registered => {
                if let Some(prio) = self.core.stream_priority(h3_stream_id(id)) {
                  self.has_priority_signal = true;
                  if let Some(s) = self.streams.get_mut(slot) {
                    s.frame_priority = Some(prio);
                    s.priority = prio;
                  }
                }
                self.look(slot, sc.now, sc.timeouts);
                self.pump_in(slot, None, sc);
              }
              Provided::Rejected => {
                // Ensure the slot closes even if the core dropped its best-effort abort.
                self.end_out(slot, Code::REQUEST_REJECTED, sc);
                self.stop_in_with_end(
                  slot,
                  Code::REQUEST_REJECTED,
                  End::OwnClose(ErrorKind::Closed),
                  false,
                  sc,
                );
              }
              Provided::Failed => {}
            }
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

    let mut drained_dg = false;
    loop {
      let (rx, blocked, released, takes_datagrams, id) = {
        let Some(s) = self.streams.get(slot) else {
          return;
        };
        let Some(id) = s.id else {
          return;
        };
        (s.rx, s.blocked, s.released, s.takes_datagrams, id)
      };

      if matches!(rx, RxState::End | RxState::Over) {
        return;
      }

      if !drained_dg
        && rx == RxState::Body
        && takes_datagrams
        && !matches!(self.stage, Stage::Closing | Stage::Closed)
      {
        drained_dg = true;
        self.sync_datagrams(sc);
        self.drain_datagrams_in(sc);
        if matches!(self.stage, Stage::Closing | Stage::Closed) {
          return;
        }
        continue;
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
        if !skip_lost && let Some((err, end)) = self.lost.clone() {
          self.over_with_end(slot, end, Some(err), false, sc);
          self.free(slot, sc);
          return;
        }
        match self.quic.recv_stream(id).received_reset() {
          Ok(Some(code)) => self.peer_reset(slot, Code::new(code.into_inner()), sc),
          Ok(None) => self.look(slot, sc.now, sc.timeouts),
          Err(ClosedStream { .. }) => self.surprise(slot, sc),
        }
        return;
      }

      // What nobody will read any more is read by us and thrown away, so that the peer's credit
      // does not run out before its FIN.
      let room = if rx == RxState::Head || (rx == RxState::Body && released) {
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
          self.look(slot, sc.now, sc.timeouts);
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
          #[cfg(test)]
          let fin_flush_late = sc.faults.fin_flush_after_match;
          #[cfg(not(test))]
          let fin_flush_late = false;

          if !fin_flush_late {
            self.flush(sc);
            if self
              .streams
              .get(slot)
              .is_none_or(|s| matches!(s.rx, RxState::End | RxState::Over))
            {
              return;
            }
          }

          match fin_res {
            Ok(()) => {
              if let Some(s) = self.streams.get_mut(slot) {
                s.rx = RxState::End;
                s.clear_body_clock();
              }
              self.look(slot, sc.now, sc.timeouts);
              self.mark_stream(slot, EV_READABLE);
              if takes_datagrams {
                self.mark_stream(slot, EV_DATAGRAM);
              }
              if Ro::IS_CLIENT {
                self.one_may_go();
              }
            }
            Err(_) if fin_blind => {
              if let Some(s) = self.streams.get_mut(slot) {
                s.rx = RxState::End;
                s.clear_body_clock();
              }
              self.look(slot, sc.now, sc.timeouts);
              self.mark_stream(slot, EV_READABLE);
              if takes_datagrams {
                self.mark_stream(slot, EV_DATAGRAM);
              }
              if Ro::IS_CLIENT {
                self.one_may_go();
              }
            }
            Err(h3_proto::Error::Protocol(_)) => {
              let end = End::AnswerRefused(ErrorKind::Protocol);
              self.over_with_end(slot, end, None, false, sc);
            }
            Err(h3_proto::Error::Closed) => {
              let end = End::OwnClose(ErrorKind::Protocol);
              self.over_with_end(slot, end, self.why.clone(), false, sc);
            }
            Err(_) => {
              self.surprise(slot, sc);
            }
          }
          if fin_flush_late {
            self.flush(sc);
          }
          if Ro::IS_CLIENT
            && self.streams.get(slot).is_some_and(|s| {
              s.rx == RxState::Over && matches!(s.tx, TxState::Open | TxState::Ending)
            })
          {
            self.end_out(slot, Code::REQUEST_CANCELLED, sc);
          }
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
          if !skip_lost && let Some((err, end)) = self.lost.clone() {
            self.over_with_end(slot, end, Some(err), false, sc);
            self.free(slot, sc);
          } else {
            self.look(slot, sc.now, sc.timeouts);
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
    let mut saw_answer = false;

    let mut stream_blocked_err = false;
    let mut handle_err = false;
    let mut frame_err_code: Option<u64> = None;

    let (mut max_body, current_body, current_interim, held_back, is_connect, is_released) =
      match self.streams.get(slot) {
        Some(s) => (
          s.max_body,
          s.body_received,
          s.interim_received,
          s.held_back,
          s.connect,
          s.released,
        ),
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
        Err(h3_proto::Error::Protocol(h3_err)) => {
          handle_err = true;
          frame_err_code = Some(h3_err.code());
        }
        Err(_) => {
          handle_err = true;
        }
        Ok(mut frames) => {
          loop {
            match frames.next() {
              Ok(None) => break,
              Err(h3_err) => {
                frame_err_code = Some(h3_err.code());
                break;
              }
              Ok(Some(Frame::Request(lines))) => {
                match decode_request_head(head_builder, lines, max_fields, max_head_bytes) {
                  Ok(res) => {
                    if res.0.method() == &Method::CONNECT {
                      max_body = None;
                    }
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
                saw_answer = true;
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
                      if is_connect && head.status().is_success() {
                        max_body = None;
                      }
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
                if Ro::IS_CLIENT {
                  saw_answer = true;
                }
                late.head_too_large = true;
                late.let_go = false;
                late.never_send = false;
                break;
              }
              Ok(Some(Frame::Data(item))) => {
                let len = item.payload().len();
                body_so_far = body_so_far.saturating_add(len as u64);
                if is_released {
                  body_bytes_added = body_bytes_added.saturating_add(len as u64);
                  continue;
                }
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

    if handle_err || frame_err_code.is_some() {
      if saw_answer && let Some(s) = self.streams.get_mut(slot) {
        s.answered = true;
      }
      self.flush_with_stream_error(
        sc,
        Some((
          slot,
          End::AnswerRefused(ErrorKind::Protocol),
          frame_err_code,
        )),
      );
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
      if saw_answer || (Ro::IS_CLIENT && now_blocked && s.rx == RxState::Head) {
        s.answered = true;
      }
      s.body_received = body_so_far;
      s.interim_received = interim_so_far;
      s.held_back = held_so_far;
      s.blocked = now_blocked;

      if body_bytes_added > 0 {
        s.body_late_sent = false;
        s.events &= !EV_BODY_LATE;
        if s.clk_body.is_some() {
          s.clk_body = Some(sc.now);
        }
      }

      if let Some((req_head, expects_continue, prio_override)) = decoded_req {
        s.req_is_head = req_head.method() == &Method::HEAD;
        s.connect = req_head.method() == &Method::CONNECT;
        s.takes_datagrams = s.connect && is_datagram_protocol(req_head.protocol());
        if s.connect {
          s.max_body = None;
        }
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
          if s.connect && resp_head.status().is_success() {
            becomes_a_tunnel(s);
          }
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

      if kept_sum > 0 && !late.body_too_long {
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
    if Ro::IS_CLIENT && kept_sum > 0 && !late.body_too_long {
      self.mark_stream(slot, EV_READABLE);
    }

    self.flush(sc);
    self.settle(slot, late, sc);
    self.look(slot, sc.now, sc.timeouts);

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
      self.never_send(slot, sc);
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
        let end = End::AnswerRefused(ErrorKind::Refused(Limit::Head));
        self.cancel_with_end(slot, Code::REQUEST_CANCELLED, end, sc);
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
        let end = End::AnswerRefused(ErrorKind::Protocol);
        self.cancel_with_end(slot, Code::MESSAGE_ERROR, end, sc);
      }
      return;
    }

    if late.bad_trailers {
      let end = End::AnswerRefused(ErrorKind::Protocol);
      self.cancel_with_end(slot, Code::MESSAGE_ERROR, end, sc);
      return;
    }

    if late.too_many_interim {
      let end = End::AnswerRefused(ErrorKind::Protocol);
      self.cancel_with_end(slot, Code::MESSAGE_ERROR, end, sc);
      return;
    }

    if late.trailers_too_large {
      let end = End::AnswerRefused(ErrorKind::Refused(Limit::Head));
      self.cancel_with_end(slot, Code::EXCESSIVE_LOAD, end, sc);
      return;
    }

    if late.body_too_long {
      let end = End::AnswerRefused(ErrorKind::Refused(Limit::Body));
      if let Some(s) = self.streams.get_mut(slot) {
        s.kept.clear();
        s.kept_bytes = 0;
      }
      if !Ro::IS_CLIENT {
        if let Some(id) = self.streams.get(slot).and_then(|s| s.id) {
          self
            .core
            .stop_receiving(h3_stream_id(id), Code::NO_ERROR.get());
          self.flush_with_stream_error(sc, Some((slot, end, None)));
          self.stop_in_with_end(slot, Code::NO_ERROR, end, false, sc);
        }
      } else {
        self.cancel_with_end(slot, Code::REQUEST_CANCELLED, end, sc);
      }
    }
  }

  /// Sends a server-synthesized response (`400`, `431`, `501`) without involving the application.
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
      self.cancel_with_end(
        slot,
        Code::REQUEST_REJECTED,
        End::OwnClose(ErrorKind::Closed),
        sc,
      );
      return;
    }
    self.drop_out_datagrams(slot, sc);

    let started = self.core.start_data(h3_id, 0, true);
    self.flush(sc);
    if started.is_err() {
      self.cancel_with_end(
        slot,
        Code::REQUEST_REJECTED,
        End::OwnClose(ErrorKind::Closed),
        sc,
      );
      return;
    }
    let bytes = mem::take(sc.out_buf);
    self.queue_piece(slot, Piece::from_owned(bytes, true), sc);
    if let Some(s) = self.streams.get_mut(slot) {
      s.tx = TxState::Ending;
      s.inbound_req = None;
      s.events = 0;
    }
    self.ensure_listed(slot);
    self.core.stop_receiving(h3_id, Code::NO_ERROR.get());
    self.flush(sc);
    self.stop_in_with_end(
      slot,
      Code::NO_ERROR,
      End::AnswerRefused(ErrorKind::Protocol),
      false,
      sc,
    );
    self.look(slot, sc.now, sc.timeouts);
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

  /// Ends the receiving half of stream `slot` with failure reason `end`.
  pub(crate) fn over_with_end(
    &mut self,
    slot: u32,
    end: End,
    source: Option<Error>,
    by_application: bool,
    sc: &mut Scratch<'_>,
  ) {
    let chosen_end = self
      .streams
      .get(slot)
      .and_then(|s| s.end_reason)
      .unwrap_or(end);
    let need_judge = self.streams.get(slot).is_some_and(|s| {
      s.rx_error.is_none() || (!by_application && Ro::IS_CLIENT && s.facts.is_none())
    });
    let (facts, judged_err) = if need_judge {
      let (f, e) = self.judge_stream(slot, chosen_end, source);
      if by_application {
        // Application-initiated receive-only stops leave the send half live, so never classify the
        // read error as `Unprocessed` or `IdleClosed`.
        let mut err = Error::new(e.kind(), RetryClass::Unknown);
        if let Some(code) = e.code() {
          err = err.with_code(code);
        }
        (None, Some(err))
      } else {
        (f, Some(e))
      }
    } else {
      (None, None)
    };

    let (had_stream, server_rejected, rx_already_ended, takes_datagrams) =
      match self.streams.get_mut(slot) {
        Some(s) => {
          let already = matches!(s.rx, RxState::End | RxState::Over);
          s.rx = RxState::Over;
          s.clear_body_clock();
          s.blocked = false;
          s.rest = QuicBytes::new();
          if s.end_reason.is_none() {
            s.end_reason = Some(chosen_end);
          }
          let resolved_err = if let Some(existing) = s.rx_error.clone() {
            existing
          } else {
            let built =
              judged_err.unwrap_or_else(|| Error::new(ErrorKind::Closed, RetryClass::Unknown));
            s.rx_error = Some(built.clone());
            built
          };
          if Ro::IS_CLIENT && !by_application {
            if s.failure.is_none() {
              s.failure = Some(resolved_err);
            }
            if s.facts.is_none() {
              s.facts = facts;
            }
          }
          (
            s.id.is_some(),
            s.server_rejected,
            already,
            s.takes_datagrams,
          )
        }
        None => return,
      };

    self.look(slot, sc.now, sc.timeouts);
    self.mark_stream(slot, EV_READABLE);
    if takes_datagrams {
      self.mark_stream(slot, EV_DATAGRAM);
    }
    if Ro::IS_CLIENT && !by_application {
      self.mark_failed_once(slot, sc);
    }
    if !rx_already_ended && Ro::IS_CLIENT && had_stream {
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
    let end = End::StreamReset(code.get());
    self.over_with_end(slot, end, None, false, sc);
    self.core.handle_stream_reset(h3_stream_id(id), code.get());
    self.flush(sc);
    if Ro::IS_CLIENT
      && self
        .streams
        .get(slot)
        .is_some_and(|s| matches!(s.tx, TxState::Open | TxState::Ending))
    {
      // `h3-proto` skips emitting `ResetStream` once `finish()` put its send state in `Closed`,
      // even while encoded frames still sit in `s.queue` (`TxState::Ending`). Drop the queue and
      // reset the send half here so a request reported `Unprocessed` can never be written later.
      self.end_out(slot, Code::REQUEST_CANCELLED, sc);
    } else if !Ro::IS_CLIENT
      && self
        .streams
        .get(slot)
        .is_some_and(|s| s.tunnel && s.tx == TxState::Open)
    {
      // RFC 9114 §4.4: cancelling a tunnel's read half with a code outside the client-abort set
      // still ends an open server send half, while an `Ending` send half finishes cleanly.
      self.cancel_with_end(slot, Code::REQUEST_CANCELLED, end, sc);
    }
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
    let mut drained_kept = 0usize;
    while let Some(chunk) = self.streams.get_mut(slot).and_then(|s| s.kept.pop_front()) {
      let len = chunk.len();
      drained_kept = drained_kept.saturating_add(len);
      if let Some(s) = self.streams.get_mut(slot) {
        s.kept_bytes = s.kept_bytes.saturating_sub(len);
      }
      room = room.saturating_sub(len);
      sink.push_kept(chunk);
    }
    if drained_kept > 0
      && let Some(s) = self.streams.get_mut(slot)
    {
      s.body_late_sent = false;
      s.events &= !EV_BODY_LATE;
      if s.clk_body.is_some() {
        s.clk_body = Some(sc.now);
      }
    }

    if self
      .streams
      .get(slot)
      .is_some_and(|s| s.rx == RxState::Body)
    {
      self.pump_in(slot, Some(Ask { room, sink }), sc);
    }
    self.look(slot, sc.now, sc.timeouts);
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
    if let Some(s) = self.streams.get_mut(slot) {
      s.kept.clear();
      s.kept_bytes = 0;
    }
    self.stop_in_with_end(slot, code, End::OwnReset, true, sc);
    self.core.stop_receiving(h3_stream_id(id), code.get());
    self.flush(sc);
  }

  /// Records an unexpected protocol/QUIC answer.
  fn surprise(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    sc.stats.surprises = sc.stats.surprises.saturating_add(1);
    #[cfg(not(test))]
    debug_assert!(false, "unexpected QUIC/HTTP3 state");
    let end = End::AnswerRefused(ErrorKind::Internal);
    self.cancel_with_end(slot, Code::INTERNAL_ERROR, end, sc);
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

  /// Closes the connection if `self.core` has failed, returning whether the core is failed.
  fn core_is_over(&mut self, sc: &mut Scratch<'_>) -> bool {
    if !self.core.is_failed() {
      return false;
    }
    if !matches!(self.stage, Stage::Closing | Stage::Closed) {
      self.core_events(sc);
    }
    true
  }

  /// Drains `h3-proto` events.
  ///
  /// Returns whether at least one event was drained.
  pub(crate) fn core_events(&mut self, sc: &mut Scratch<'_>) -> bool {
    let mut saw_any = false;
    while let Some(event) = self.core.poll_event() {
      saw_any = true;
      if matches!(self.stage, Stage::Closing | Stage::Closed) {
        continue;
      }
      match event {
        H3Event::StreamUnblocked(id) => {
          if !self.core.is_failed() {
            self.unblocked(id, sc);
          }
        }
        H3Event::ConnError(h3_err) => {
          let code = Code::new(h3_err.code());
          let err = closed_error(ErrorKind::Protocol, self.was_connected).with_code(code.get());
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
        H3Event::GoAway(id) => {
          self.on_peer_goaway(id, sc);
        }
        H3Event::Origin(_)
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
    self.flush_with_stream_error(sc, None);
  }

  fn flush_with_stream_error(
    &mut self,
    sc: &mut Scratch<'_>,
    core_stream_err: Option<(u32, End, Option<u64>)>,
  ) {
    let mut resets: Vec<(h3_proto::StreamId, Code)> = Vec::new();
    let mut stops: Vec<(h3_proto::StreamId, Code)> = Vec::new();
    let mut added_critical = false;
    let mut crit_overflow = false;

    while let Some(t) = self.core.poll_transmit() {
      let len = t.len();
      let kind = t.kind();
      if self.stage != Stage::Closing && !crit_overflow {
        let crit_idx = match kind {
          StreamKind::OpenUni(role) => critical_index(role),
          StreamKind::Existing(id) => self
            .critical
            .iter()
            .position(|c| c.id.is_some_and(|cid| u64::from(cid) == id.get())),
          StreamKind::ResetStream { id, code } => {
            resets.push((id, Code::new(code)));
            None
          }
          StreamKind::StopSending { id, code } => {
            stops.push((id, Code::new(code)));
            None
          }
          _ => None,
        };
        if let Some(idx) = crit_idx
          && let Some(crit) = self.critical.get_mut(idx)
        {
          if crit.queued.saturating_add(len) > CRITICAL_LIMIT {
            crit_overflow = true;
          } else {
            let before = crit.queued;
            for seg in t.segments() {
              crit.push(seg);
            }
            if crit.queued > before {
              added_critical = true;
            }
            self.fresh = true;
          }
        }
      }
      self.core.consume_transmit(len);
    }

    #[cfg(test)]
    let check_core_over = !sc.faults.skip_flush_core_over;
    #[cfg(not(test))]
    let check_core_over = true;

    if check_core_over && self.core_is_over(sc) {
      return;
    }

    if self.stage == Stage::Closing {
      return;
    }

    if crit_overflow {
      let why =
        closed_error(ErrorKind::Protocol, self.was_connected).with_code(Code::EXCESSIVE_LOAD.get());
      self.close_conn_error(why, Code::EXCESSIVE_LOAD, sc);
      return;
    }

    if added_critical {
      self.sync_critical_clock(sc.now, sc.timeouts, 0);
    }

    for (id, code) in resets {
      if !may_send(Ro::IS_CLIENT, id) {
        debug_assert!(false, "core emitted ResetStream on non-send stream");
        continue;
      }
      if let Some(slot) = self.streams.slot_of_id(id.get()) {
        if let Some((err_slot, end, _err_code)) = core_stream_err
          && err_slot == slot
        {
          let (facts, err) = self.judge_stream(slot, end, None);
          if let Some(s) = self.streams.get_mut(slot) {
            if s.end_reason.is_none() {
              s.end_reason = Some(end);
            }
            if s.rx_error.is_none() {
              s.rx_error = Some(err.clone());
            }
            if Ro::IS_CLIENT {
              if s.failure.is_none() {
                s.failure = Some(err);
              }
              if s.facts.is_none() {
                s.facts = facts;
              }
            }
          }
        }
        self.end_out(slot, code, sc);
      }
    }
    for (id, code) in stops {
      if !may_recv(Ro::IS_CLIENT, id) {
        debug_assert!(false, "core emitted StopSending on non-recv stream");
        continue;
      }
      if let Some(slot) = self.streams.slot_of_id(id.get()) {
        let end = match core_stream_err {
          Some((err_slot, e, _err_code)) if err_slot == slot => e,
          _ => End::AnswerRefused(ErrorKind::Protocol),
        };
        self.stop_in_with_end(slot, code, end, false, sc);
      }
    }
  }

  /// Appends outbound bytes onto stream `slot`'s piece queue.
  fn queue_piece(&mut self, slot: u32, piece: Piece, sc: &Scratch<'_>) {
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
    self.look(slot, sc.now, sc.timeouts);
    self.fresh = true;
  }

  /// Ensures stream `slot` is on its scheduling list (`ring[u]` or `seq[u]`) and updates its QUIC
  /// stream priority rank for QUIC stream scheduling.
  fn ensure_listed(&mut self, slot: u32) {
    let Some((sched, prio, id, tunnel)) = self
      .streams
      .get(slot)
      .map(|s| (s.sched, s.priority, s.id, s.tunnel))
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
    let use_seq = !Ro::IS_CLIENT && !(prio.incremental() || tunnel) && self.has_priority_signal;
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
    let (old_place, live_id, prev_rank, tunnel) = match self.streams.get_mut(slot) {
      Some(s) => {
        s.priority = priority;
        let live = !matches!(s.tx, TxState::Done | TxState::Held(_) | TxState::Waiting);
        (
          s.sched,
          if live { s.id } else { None },
          s.quic_rank,
          s.tunnel,
        )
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
          || tunnel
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
    let mut crit_written: usize = 0;
    let start = self.given;
    let mut room = false;

    #[cfg(test)]
    let ignore_critical_givers = sc.faults.write_ignore_critical_givers;
    #[cfg(not(test))]
    let ignore_critical_givers = false;

    // 1. Critical streams: control, QPACK encoder, QPACK decoder.
    // Critical streams draw on the same QUIC connection send limit as request streams, so they
    // participate as givers in the same `(given, room)` write-clock excuse rule.
    for idx in 0..3 {
      let Some(id) = self.critical.get(idx).and_then(|c| c.id) else {
        continue;
      };
      let mut crit_wrote = false;
      let mut crit_blocked = false;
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
              crit_blocked = true;
              break;
            }
            moved = true;
            crit_wrote = true;
            self.note_streams_have();
            crit_written = crit_written.saturating_add(written.bytes);
            if !ignore_critical_givers {
              self.given = self.given.saturating_add(written.bytes as u64);
            }
            if let Some(crit) = self.critical.get_mut(idx) {
              crit.queued = crit.queued.saturating_sub(written.bytes);
              crit.sent_bytes = crit.sent_bytes.saturating_add(written.bytes as u64);
              if let Some(head) = crit.queue.front_mut() {
                let take = written.bytes.min(head.len());
                let _ = head.split_to(take);
                if head.is_empty() {
                  let _ = crit.queue.pop_front();
                }
              }
            }
          }
          Err(WriteError::Blocked) => {
            crit_blocked = true;
            break;
          }
          Err(WriteError::ClosedStream) => break,
          Err(WriteError::Stopped(_)) => {
            self.core.handle_stop_sending(h3_stream_id(id));
            self.flush(sc);
            break;
          }
        }
      }
      if crit_wrote && !ignore_critical_givers {
        room = !crit_blocked;
      }
      if self.stage == Stage::Closing {
        return moved;
      }
    }
    self.sync_goaway_last_call(sc.now);

    // Hold heads behind our QPACK encoder stream while encoder bytes still wait (RFC 9204 §2.1.3).
    let hold = self.critical.get(1).is_some_and(|enc| enc.queued > 0);
    let mut refused_slots: Vec<(u32, u64, u64, bool)> = Vec::new();
    let mut held_slots: Vec<u32> = Vec::new();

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
          held_slots.push(slot);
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

        let before_given = self.given;
        let before_room = room;
        let outcome = self.offer(slot, STREAM_CHUNK_LIMIT, hold, sc);
        if self.given > before_given {
          // Only a giver that empties its queue without blocking indicates spare connection credit;
          // `Offer::More` stays in `round_members` and proves room via `self.given > after_given`
          // only if it actually writes again on a later turn.
          room = matches!(outcome, Offer::Empty { .. });
        }
        match outcome {
          Offer::More { wrote } => {
            moved |= wrote;
            self.sched.rotate_member_to_back(u, member);
            round_members.push_back(member);
          }
          Offer::Refused { wrote } => {
            moved |= wrote;
            if wrote {
              self.sched.rotate_member_to_back(u, member);
            }
            refused_slots.push((slot, before_given, self.given, before_room));
          }
          Offer::Held { wrote } => {
            moved |= wrote;
            if wrote {
              self.sched.rotate_member_to_back(u, member);
            }
            held_slots.push(slot);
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

    // 3. Excuse refused streams only when the connection moved and may have been full behind
    // another refused giver. If the streams above empty and leave less than 1 KiB without hitting
    // `Blocked`, that single pass does not excuse a refused stream behind them; a false reset
    // would require the streams above to empty and leave less than 1 KiB on every pass for the
    // entire `write` timeout.
    #[cfg(test)]
    let excuse_despite_room = sc.faults.write_excuse_despite_room;
    #[cfg(not(test))]
    let excuse_despite_room = false;
    #[cfg(test)]
    let never_excuse = sc.faults.write_never_excuse;
    #[cfg(not(test))]
    let never_excuse = false;

    if !never_excuse {
      if self.given > start {
        for slot in held_slots {
          if let Some(s) = self.streams.get_mut(slot)
            && s.clk_write.is_some()
          {
            s.excused_at = Some(sc.now);
          }
        }
        // Sequential followers behind the active head of `seq[u]` are withheld by the scheduler
        // rather than refused by QUIC; excuse them while the connection moves.
        for seq in &self.sched.seq {
          for &slot in seq.iter().skip(1) {
            if let Some(s) = self.streams.get_mut(slot)
              && s.clk_write.is_some()
            {
              s.excused_at = Some(sc.now);
            }
          }
        }
      }
      for (slot, before_given, after_given, noted_room) in refused_slots {
        let own_window_shut = self.given > after_given || (noted_room && !excuse_despite_room);
        if !own_window_shut
          && before_given > start
          && let Some(s) = self.streams.get_mut(slot)
          && s.clk_write.is_some()
        {
          s.excused_at = Some(sc.now);
        }
      }
    }

    // 4. Critical stream byte bound (64 KiB each) and `critical` clock state.
    if self.critical.iter().any(|c| c.queued > CRITICAL_LIMIT) {
      let why =
        closed_error(ErrorKind::Protocol, self.was_connected).with_code(Code::EXCESSIVE_LOAD.get());
      self.close_conn_error(why, Code::EXCESSIVE_LOAD, sc);
      return moved;
    }

    self.sync_critical_clock(sc.now, sc.timeouts, crit_written);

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
    debug_assert!(
      !Ro::IS_CLIENT || self.streams.get(slot).is_none_or(|s| s.facts.is_none()),
      "a client request that has been judged must not send any more"
    );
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
        self.look(slot, sc.now, sc.timeouts);
        return Offer::Held { wrote: wrote_any };
      }
      if left == 0 {
        self.look(slot, sc.now, sc.timeouts);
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
            self.look(slot, sc.now, sc.timeouts);
            return Offer::Refused { wrote: wrote_any };
          }
          wrote_any = true;
          self.note_streams_have();
          left = left.saturating_sub(n);
          self.given = self.given.saturating_add(n as u64);

          let first_octet = self.streams.get(slot).is_some_and(|s| !s.to_quic);
          let (was_idle, heard_now) = if first_octet && Ro::IS_CLIENT {
            let other_open = self.streams.iter().any(|other| {
              other.slot_index != slot
                && other.to_quic
                && (matches!(other.rx, RxState::Head | RxState::Body) || other.tx != TxState::Done)
            });
            let quiet_for_1s = self
              .last_heard_at
              .is_some_and(|at| sc.now.saturating_duration_since(at) >= IDLE_THRESHOLD);
            (!other_open && quiet_for_1s, frame_rx_heard(&self.quic))
          } else {
            (false, 0)
          };

          if let Some(s) = self.streams.get_mut(slot) {
            if first_octet {
              s.to_quic = true;
              if Ro::IS_CLIENT {
                s.was_idle = was_idle;
                s.heard_at_first_octet = heard_now;
              }
            }
            s.queued = s.queued.saturating_sub(n);
            s.write_progress_bytes = s.write_progress_bytes.saturating_add(n);
            if s.write_progress_bytes >= WRITE_PROGRESS_THRESHOLD {
              s.write_progress_bytes = 0;
              if s.clk_write.is_some() {
                s.clk_write = Some(sc.now);
                s.excused_at = None;
              }
            }
            if let Some(front) = s.queue.front_mut() {
              front.advance(n);
              if front.is_empty() {
                let _ = s.queue.pop_front();
              }
            }
          }
        }
        Err(WriteError::Blocked) => {
          self.look(slot, sc.now, sc.timeouts);
          return Offer::Refused { wrote: wrote_any };
        }
        Err(WriteError::Stopped(code)) => {
          self.stopped(slot, Code::new(code.into_inner()), sc);
          return Offer::Gone { wrote: true };
        }
        Err(WriteError::ClosedStream) => {
          self.surprise(slot, sc);
          if let Some(s) = self.streams.get_mut(slot) {
            s.tx = TxState::Done;
          }
          self.look(slot, sc.now, sc.timeouts);
          return Offer::Gone { wrote: true };
        }
      }
    }

    if self
      .streams
      .get(slot)
      .is_some_and(|s| s.tx == TxState::Ending)
    {
      if self
        .streams
        .get(slot)
        .is_some_and(|s| s.ending_until.is_some())
      {
        self.look(slot, sc.now, sc.timeouts);
        return Offer::Held { wrote: wrote_any };
      }
      match self.quic.send_stream(id).finish() {
        Ok(()) => {
          self.note_streams_have();
          if let Some(s) = self.streams.get_mut(slot) {
            s.tx = TxState::Sent;
            s.given = true;
          }
          self.look(slot, sc.now, sc.timeouts);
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
          self.look(slot, sc.now, sc.timeouts);
          return Offer::Gone { wrote: true };
        }
      }
    }

    self.look(slot, sc.now, sc.timeouts);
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
        self.stop_in_with_end(slot, code, End::StreamReset(code.get()), false, sc);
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
      s.held_back = false;
      s.ending_until = None;
      s.raw.chunks.clear();
      s.raw.trailers = None;
      s.raw.end = false;
    }
    self.drop_out_datagrams(slot, sc);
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

    self.look(slot, sc.now, sc.timeouts);

    if !Ro::IS_CLIENT {
      self.mark_failed_once(slot, sc);
      if !handed {
        #[cfg(test)]
        let keep_rx = sc.faults.early_end_keeps_rx;
        #[cfg(not(test))]
        let keep_rx = false;

        if !keep_rx {
          let end = End::OwnClose(ErrorKind::Closed);
          if let Some(id) = id {
            self
              .core
              .stop_receiving(h3_stream_id(id), Code::REQUEST_REJECTED.get());
            self.flush_with_stream_error(sc, Some((slot, end, None)));
          }
          self.stop_in_with_end(slot, Code::REQUEST_REJECTED, end, false, sc);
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
  fn stop_in_with_end(
    &mut self,
    slot: u32,
    code: Code,
    end: End,
    by_application: bool,
    sc: &mut Scratch<'_>,
  ) {
    let Some((id, rx)) = self.streams.get(slot).map(|s| (s.id, s.rx)) else {
      return;
    };
    if matches!(rx, RxState::Head | RxState::Body) {
      if let Some(id) = id {
        let qcode = VarInt::from_u64(code.get()).unwrap_or(VarInt::MAX);
        let _ = self.quic.recv_stream(id).stop(qcode);
      }
      self.over_with_end(slot, end, None, by_application, sc);
    }
  }

  /// Cancels both halves of stream `slot` with failure reason `end`.
  pub(crate) fn cancel_with_end(&mut self, slot: u32, code: Code, end: End, sc: &mut Scratch<'_>) {
    let Some((id, tx)) = self.streams.get(slot).map(|s| (s.id, s.tx)) else {
      return;
    };
    if tx == TxState::Waiting {
      self.wait_queue.remove_slot(slot);
      if let Some(s) = self.streams.get_mut(slot) {
        s.in_wait_queue = false;
        s.ending_until = None;
        s.raw.chunks.clear();
        s.raw.trailers = None;
        s.rx = RxState::Over;
        s.tx = TxState::Done;
        s.blocked = false;
        s.rest = QuicBytes::new();
      }
      self.drop_out_datagrams(slot, sc);
      self.look(slot, sc.now, sc.timeouts);
      self.free(slot, sc);
      return;
    }

    if let Some(id) = id {
      self.core.reset_stream(h3_stream_id(id), code.get());
      self.flush_with_stream_error(sc, Some((slot, end, None)));
    }
    self.end_out(slot, code, sc);
    self.stop_in_with_end(slot, code, end, false, sc);
  }

  /// Fails all streams on local close.
  pub(crate) fn fail_all_with_end(&mut self, error: Error, end: End, sc: &mut Scratch<'_>) {
    self.ended_local = true;
    self.count_gone(true, sc.stats);
    self.clear_clocks();
    self.record_closed_end(end);
    self.ids.clear();
    for crit in &mut self.critical {
      crit.clear();
    }
    let waiting = self.wait_queue.drain_all();
    for slot in waiting {
      self.fail_waiting_end(slot, end, Some(error.clone()), sc);
    }

    let indices = self.streams.all_indices();
    for slot in indices {
      if let Some(s) = self.streams.get_mut(slot) {
        s.clear_body_clock();
      }
      let Some((rx, tx, holds, place)) = self
        .streams
        .get(slot)
        .map(|s| (s.rx, s.tx, s.holds(), s.sched))
      else {
        continue;
      };
      if matches!(rx, RxState::Head | RxState::Body) {
        self.over_with_end(slot, end, Some(error.clone()), false, sc);
      }
      if tx != TxState::Done || (!Ro::IS_CLIENT && holds) {
        let server_err = if !Ro::IS_CLIENT {
          Some(self.judge_stream(slot, end, Some(error.clone())).1)
        } else {
          None
        };
        if let Some(s) = self.streams.get_mut(slot) {
          if tx != TxState::Done {
            s.clear_queue();
            s.held_back = false;
            s.ending_until = None;
            s.tx = TxState::Done;
          }
          if let Some(err) = server_err
            && s.failure.is_none()
          {
            s.failure = Some(err);
          }
        }
        if tx != TxState::Done {
          self.drop_out_datagrams(slot, sc);
          self.remove_from_sched(slot, place);
        }
        if !Ro::IS_CLIENT {
          self.mark_failed_once(slot, sc);
        } else {
          self.mark_stream(slot, EV_STOPPED);
        }
      }
      self.free(slot, sc);
    }
    self.reclaim_freed(sc.stats);
  }

  /// Handles QUIC `ConnectionLost`: preserves already-buffered inbound bodies.
  pub(crate) fn lost(&mut self, error: Error, end: End, sc: &mut Scratch<'_>) {
    #[cfg(test)]
    let skip_core_events = sc.faults.lost_skip_core_events;
    #[cfg(not(test))]
    let skip_core_events = false;

    if !skip_core_events {
      // Drain core events first (before stage becomes Closing) so table inserts in the same batch
      // unblock waiting heads.
      self.core_events(sc);
    }

    self.record_closed_end(end);
    self.count_gone(true, sc.stats);
    self.lost = Some((error.clone(), end));
    self.stage = Stage::Closing;
    self.clear_clocks();
    self.ids.clear();
    for crit in &mut self.critical {
      crit.clear();
    }

    let waiting = self.wait_queue.drain_all();
    for slot in waiting {
      self.fail_waiting_end(slot, end, Some(error.clone()), sc);
    }

    #[cfg(test)]
    let fail_at_once = sc.faults.lost_fail_at_once;
    #[cfg(not(test))]
    let fail_at_once = false;

    let indices = self.streams.all_indices();
    for slot in indices {
      if let Some(s) = self.streams.get_mut(slot) {
        s.clear_body_clock();
      }
      let Some((rx, tx, holds, blocked, handed, place)) = self
        .streams
        .get(slot)
        .map(|s| (s.rx, s.tx, s.holds(), s.blocked, s.handed, s.sched))
      else {
        continue;
      };
      if tx != TxState::Done || (!Ro::IS_CLIENT && holds) {
        let server_err = if !Ro::IS_CLIENT {
          Some(self.judge_stream(slot, end, Some(error.clone())).1)
        } else {
          None
        };
        if let Some(s) = self.streams.get_mut(slot) {
          if tx != TxState::Done {
            s.clear_queue();
            s.held_back = false;
            s.ending_until = None;
            s.tx = TxState::Done;
          }
          if let Some(err) = server_err
            && s.failure.is_none()
          {
            s.failure = Some(err);
          }
        }
        if tx != TxState::Done {
          self.drop_out_datagrams(slot, sc);
          self.remove_from_sched(slot, place);
        }
        if !Ro::IS_CLIENT {
          self.mark_failed_once(slot, sc);
        } else {
          self.mark_stream(slot, EV_STOPPED);
        }
      }

      if !Ro::IS_CLIENT && !handed {
        self.over_with_end(slot, end, Some(error.clone()), false, sc);
        if let Some(s) = self.streams.get_mut(slot) {
          s.events = 0;
          s.inbound_req = None;
        }
      } else if rx == RxState::Head || (rx == RxState::Body && (fail_at_once || blocked)) {
        self.over_with_end(slot, end, Some(error.clone()), false, sc);
      } else if rx == RxState::Body {
        self.pump_in(slot, None, sc);
      }
      if self.streams.get(slot).is_some_and(|s| s.takes_datagrams) {
        self.mark_stream(slot, EV_DATAGRAM);
      }
      self.free(slot, sc);
    }
    self.reclaim_freed(sc.stats);
  }

  /// Releases application ownership of stream `slot`.
  pub(crate) fn release(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let Some((id, rx, tx, tunnel)) = self.streams.get_mut(slot).map(|s| {
      s.released = true;
      s.events = 0;
      (s.id, s.rx, s.tx, s.tunnel)
    }) else {
      return;
    };
    self.drop_in_datagrams(slot, sc);

    if self.lost.is_some() || self.ended_local || self.drained_from_quic {
      self.drop_out_datagrams(slot, sc);
      if let Some(s) = self.streams.get_mut(slot) {
        s.ending_until = None;
        s.datagrams = None;
        s.clear_body_clock();
        if matches!(rx, RxState::Head | RxState::Body) {
          s.rx = RxState::Over;
          s.blocked = false;
          s.rest = QuicBytes::new();
        }
      }
      self.free(slot, sc);
      self.reclaim_freed(sc.stats);
      return;
    }

    if tx != TxState::Ending {
      self.drop_out_datagrams(slot, sc);
      if let Some(s) = self.streams.get_mut(slot) {
        s.ending_until = None;
        s.datagrams = None;
      }
    }

    if tunnel && matches!(tx, TxState::Ending | TxState::Sent | TxState::Done) {
      if let Some(s) = self.streams.get_mut(slot) {
        s.kept.clear();
        s.kept_bytes = 0;
        // Clear `clk_write` before restoring `limit_write` so a tunnel that previously stalled
        // before a shut window gets a fresh write budget behind its clean drop.
        s.clk_write = None;
        s.write_progress_bytes = 0;
        s.excused_at = None;
        s.limit_write = sc.timeouts.write();
      }
      if rx == RxState::Body {
        self.pump_in(slot, None, sc);
      }
    } else if !Ro::IS_CLIENT {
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
          self.cancel_with_end(slot, Code::INTERNAL_ERROR, End::OwnReset, sc);
        }
        TxState::Ending | TxState::Sent | TxState::Done | TxState::Waiting => {}
      }
      if self
        .streams
        .get(slot)
        .is_some_and(|s| matches!(s.rx, RxState::Head | RxState::Body))
        && let Some(id) = id
      {
        self.stop_in_with_end(slot, Code::NO_ERROR, End::OwnReset, true, sc);
        self
          .core
          .stop_receiving(h3_stream_id(id), Code::NO_ERROR.get());
        self.flush(sc);
      }
    } else {
      #[cfg(test)]
      let cancel = !sc.faults.client_release_noop
        && !if sc.faults.client_release_keeps_over_ending {
          matches!(rx, RxState::End | RxState::Over)
            && matches!(tx, TxState::Ending | TxState::Sent | TxState::Done)
        } else if sc.faults.client_release_cancels_end_ending {
          matches!(rx, RxState::End | RxState::Over) && matches!(tx, TxState::Sent | TxState::Done)
        } else {
          (rx == RxState::End && matches!(tx, TxState::Ending | TxState::Sent | TxState::Done))
            || (rx == RxState::Over && matches!(tx, TxState::Sent | TxState::Done))
        };
      #[cfg(not(test))]
      let cancel = !((rx == RxState::End
        && matches!(tx, TxState::Ending | TxState::Sent | TxState::Done))
        || (rx == RxState::Over && matches!(tx, TxState::Sent | TxState::Done)));

      if cancel {
        self.cancel_with_end(slot, Code::REQUEST_CANCELLED, End::OwnReset, sc);
      }
    }

    self.look(slot, sc.now, sc.timeouts);
    self.free(slot, sc);
    self.reclaim_freed(sc.stats);
  }

  /// Handles QUIC `StreamEvent::Finished`.
  fn finished(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    if let Some(s) = self.streams.get_mut(slot)
      && s.tx == TxState::Sent
    {
      s.tx = TxState::Done;
      self.look(slot, sc.now, sc.timeouts);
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

  /// Reclaims all slots scheduled by `free`, charging any unread inbound datagrams before removal.
  pub(crate) fn reclaim_freed(&mut self, stats: &mut Stats) {
    let pending = mem::take(&mut self.to_free);
    for slot in pending {
      if self.streams.get(slot).is_some_and(Stream::can_free) {
        let place = self.streams.get(slot).map_or(SchedPlace::None, |s| s.sched);
        let unread = self
          .streams
          .get(slot)
          .and_then(|s| s.datagrams.as_deref())
          .map_or(0u64, |sdg| sdg.in_q.len() as u64);
        stats.http_datagrams_dropped_in = stats.http_datagrams_dropped_in.saturating_add(unread);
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
      || self.peer_goaway_id.is_some()
      || self.lost.is_some()
      || self.ended_local
    {
      let end = self.closed_end.unwrap_or(End::OwnClose(ErrorKind::Closed));
      let (_, err) = judge_not_sent(end, self.why.clone());
      return Err(OpenRefused::new(err, head));
    }
    if self.doubt.is_some_and(|d| d.twice) {
      let (_, err) = judge_not_sent(End::Transport, None);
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
    let mut stream = Stream::new_client(
      (slot, gen_num),
      head,
      length,
      end,
      settings,
      sc.limits,
      sc.timeouts,
    );
    let urgency = stream.priority.urgency().min(7);
    stream.in_wait_queue = true;
    self.streams.insert(stream);
    self
      .wait_queue
      .push(slot, lane, urgency, after_refusal, deadline);
    self.look(slot, sc.now, sc.timeouts);
    sc.stats.opened = sc.stats.opened.saturating_add(1);

    Ok(StreamKey {
      conn: self.id,
      index: slot,
      generation: gen_num,
    })
  }

  /// Pre-opens up to 128 bidirectional QUIC stream IDs on a client.
  pub(crate) fn refill_ids(&mut self) -> bool {
    if !Ro::IS_CLIENT || !self.was_connected || self.stage != Stage::Open {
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
        self.fail_waiting_end(slot, End::Clock(Phase::Total), None, sc);
        moved = true;
        continue;
      }

      if !open_expired
        && let Some(start) = self.streams.get(slot).and_then(|s| s.clk_pool_wait)
        && let Some(lim) = sc.timeouts.pool_wait()
        && start.checked_add(lim).is_some_and(|dl| dl <= sc.now)
      {
        self.wait_queue.remove_slot(slot);
        self.fail_waiting_end(slot, End::Clock(Phase::PoolWait), None, sc);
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
      if self.stage == Stage::Closing {
        return moved;
      }

      match encode_res {
        Ok(()) => {
          self.wait_queue.remove_slot(slot);
          self.streams.bind_id(slot, id);
          let (waits_100, pending_prio, takes_datagrams) =
            if let Some(s) = self.streams.get_mut(slot) {
              s.id = Some(id);
              s.tx = TxState::Open;
              s.in_wait_queue = false;
              (
                s.req_settings.expects_continue() && !s.req_end,
                s.pending_priority_update.take(),
                s.takes_datagrams,
              )
            } else {
              (false, None, false)
            };
          if takes_datagrams && matches!(self.may_send_datagram(slot), MaySend::Max(_)) {
            self.mark_stream(slot, EV_DATAGRAM);
          }
          let bytes = mem::take(sc.out_buf);
          self.queue_piece(slot, Piece::from_owned(bytes, true), sc);
          if let Some(prio) = pending_prio {
            let _ = self
              .core
              .send_priority_update(PriorityTarget::Request(h3_id), prio);
            self.flush(sc);
            if self.stage == Stage::Closing {
              return moved;
            }
          }
          if waits_100 {
            if let Some(s) = self.streams.get_mut(slot) {
              s.held_back = true;
            }
            self.look(slot, sc.now, sc.timeouts);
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
          let end = self.closed_end.unwrap_or(End::OwnClose(ErrorKind::Closed));
          self.fail_waiting_end(slot, end, self.why.clone(), sc);
          moved = true;
        }
        Err(other) => {
          self.ids.push_front(id);
          self.wait_queue.remove_slot(slot);
          let (facts, base) = judge_not_sent(End::HeadRefused, None);
          let err = base.with_source(InvalidHead::Core(other));
          if let Some(s) = self.streams.get_mut(slot) {
            s.in_wait_queue = false;
            s.raw.chunks.clear();
            s.raw.end = false;
            s.raw.trailers = None;
            s.ending_until = None;
            s.tx = TxState::Done;
            s.end_reason = Some(facts.end);
            s.rx_error = Some(err.clone());
            s.failure = Some(err);
            s.facts = Some(facts);
          }
          self.drop_out_datagrams(slot, sc);
          self.over_with_end(slot, End::HeadRefused, None, false, sc);
          moved = true;
        }
      }
    }
    moved
  }

  /// Promotes one queued `after_refusal` client request after a non-refused stream finishes.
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
    self.look(slot, sc.now, sc.timeouts);
    if let Some(s) = self.streams.get_mut(slot)
      && s.refused
      && s.waiting_bytes() < SEND_HIGH_WATER
    {
      s.refused = false;
      self.mark_stream(slot, EV_WRITABLE);
    }
  }

  /// Drops held-back request body and terminates the suppressed sending half when a final response
  /// arrives before 100 Continue.
  fn never_send(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let (id, had_live_tx) = match self.streams.get_mut(slot) {
      Some(s) => {
        s.held_back = false;
        s.never_send = true;
        s.raw.chunks.clear();
        s.raw.end = false;
        s.raw.trailers = None;
        (s.id, !matches!(s.tx, TxState::Done | TxState::Held(_)))
      }
      None => return,
    };
    if had_live_tx {
      if let Some(id) = id {
        self.core.handle_stop_sending(h3_stream_id(id));
        self.flush(sc);
      }
      self.end_out(slot, Code::REQUEST_CANCELLED, sc);
      self.mark_stream(slot, EV_STOPPED);
    } else {
      self.look(slot, sc.now, sc.timeouts);
    }
  }

  /// Fails a queued client request before it ever acquired a stream.
  pub(crate) fn fail_waiting_end(
    &mut self,
    slot: u32,
    end: End,
    source: Option<Error>,
    sc: &mut Scratch<'_>,
  ) {
    let (facts, err) = judge_not_sent(end, source);
    if let Some(s) = self.streams.get_mut(slot) {
      s.in_wait_queue = false;
      s.ending_until = None;
      s.raw.chunks.clear();
      s.raw.end = false;
      s.raw.trailers = None;
      s.tx = TxState::Done;
      s.end_reason = Some(facts.end);
      s.rx_error = Some(err.clone());
      s.failure = Some(err);
      s.facts = Some(facts);
    }
    self.drop_out_datagrams(slot, sc);
    self.over_with_end(slot, facts.end, None, false, sc);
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
        if self.stage == Stage::Closing {
          return Err(SendRefused::Gone);
        }
        match started {
          Ok(start) => {
            #[cfg(all(test, feature = "tokio"))]
            if let Some(log) = self.data_frames_sent.as_mut() {
              log.push(len);
            }
            sc.stats.body_out = sc.stats.body_out.saturating_add(len as u64);
            let hdr = start.header();
            if !hdr.is_empty() {
              self.queue_piece(slot, Piece::from_owned(hdr.to_vec(), false), sc);
            }
            self.queue_piece(slot, Piece::from_shared(bytes_to_quic(chunk), false), sc);
          }
          Err(_) => {
            self.fail_body_wrong(slot, sc);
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

  fn fail_body_wrong(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let end = End::BodyWrong;
    let (facts, err) = self.judge_stream(slot, end, None);
    if let Some(s) = self.streams.get_mut(slot) {
      if s.end_reason.is_none() {
        s.end_reason = Some(end);
      }
      if s.rx_error.is_none() && matches!(s.rx, RxState::Head | RxState::Body) {
        s.rx_error = Some(err.clone());
      }
      if s.failure.is_none() {
        s.failure = Some(err);
      }
      if s.facts.is_none() {
        s.facts = facts;
      }
    }
    self.cancel_with_end(slot, Code::INTERNAL_ERROR, end, sc);
    if self.streams.get(slot).is_some_and(Stream::holds) {
      self.mark_failed_once(slot, sc);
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
      if self.stage == Stage::Closing {
        return Err(SendRefused::Gone);
      }
      if res.is_err() {
        self.fail_body_wrong(slot, sc);
        return Err(SendRefused::Gone);
      }
      let bytes = mem::take(sc.out_buf);
      self.queue_piece(slot, Piece::from_owned(bytes, true), sc);
    }

    if let Some(s) = self.streams.get_mut(slot) {
      s.tx = TxState::Ending;
    }
    if self.waits_for_datagrams(slot) {
      let deadline = sc
        .now
        .checked_add(super::datagrams::DATAGRAM_FINISH_TIMEOUT)
        .unwrap_or(sc.now);
      if let Some(s) = self.streams.get_mut(slot) {
        s.ending_until = Some(deadline);
      }
      if let Some(d) = self.datagrams.as_deref_mut() {
        d.endings.push(slot);
      }
      self.note_next_opt(Some(deadline));
      self.fresh = true;
      return Ok(());
    }
    self.end_now(slot, sc)
  }

  /// Tells `h3-proto` the sending half of `slot` has ended and schedules `STREAM(FIN)`.
  pub(crate) fn end_now(&mut self, slot: u32, sc: &mut Scratch<'_>) -> Result<(), SendRefused> {
    let Some(id) = self.streams.get(slot).and_then(|s| s.id) else {
      return Err(SendRefused::Gone);
    };
    let started = self.core.start_data(h3_stream_id(id), 0, true);
    self.flush(sc);
    if self.stage == Stage::Closing {
      return Err(SendRefused::Gone);
    }
    match started {
      Ok(_) => {
        if let Some(s) = self.streams.get_mut(slot) {
          s.tx = TxState::Ending;
        }
        self.ensure_listed(slot);
        self.look(slot, sc.now, sc.timeouts);
        self.fresh = true;
        Ok(())
      }
      Err(_) => {
        self.fail_body_wrong(slot, sc);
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
    if self.stage == Stage::Closing {
      return Err(SendRefused::Gone);
    }
    if res.is_err() {
      return Err(SendRefused::Invalid);
    }
    let bytes = mem::take(sc.out_buf);
    self.queue_piece(slot, Piece::from_owned(bytes, true), sc);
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
    let Some((id, tx, req_is_head, is_connect)) = self
      .streams
      .get(slot)
      .map(|s| (s.id, s.tx, s.req_is_head, s.connect))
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
    let is_tunnel = is_connect && head.status().is_success();
    let omit = !is_tunnel && (req_is_head || status == 204 || status == 304);
    let rule = if omit { BodyRule::Omit } else { BodyRule::Send };
    if end && !omit && length != BodyLength::Exact(0) {
      return Err(SendRefused::Invalid);
    }

    let Some(id) = id else {
      return Err(SendRefused::Gone);
    };
    let keep_caller_cl = !is_tunnel && (req_is_head || status == 304);
    let header_length = if is_tunnel { None } else { Some(length) };
    let adapter = ResponseHeaders::new(head, sc.date.as_ref(), header_length, rule, keep_caller_cl);
    sc.out_buf.clear();
    let res = self
      .core
      .send_response_into(h3_stream_id(id), &adapter, true, sc.out_buf);
    self.flush(sc);
    if self.stage == Stage::Closing {
      return Err(SendRefused::Gone);
    }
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
    let prio = if let Some(s) = self.streams.get_mut(slot) {
      s.tx = TxState::Open;
      s.omit_body = omit;
      if is_tunnel {
        becomes_a_tunnel(s);
      }
      Some(s.priority)
    } else {
      None
    };
    self.queue_piece(slot, Piece::from_owned(bytes, true), sc);
    if is_tunnel && let Some(prio) = prio {
      self.apply_stream_priority(slot, prio);
    }
    if is_tunnel
      && self.streams.get(slot).is_some_and(|s| s.takes_datagrams)
      && matches!(self.may_send_datagram(slot), MaySend::Max(_))
    {
      self.mark_stream(slot, EV_DATAGRAM);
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
    let end = End::OwnReset;
    let (facts, err) = self.judge_stream(slot, end, None);
    if let Some(s) = self.streams.get_mut(slot) {
      if s.end_reason.is_none() {
        s.end_reason = Some(end);
      }
      if s.rx_error.is_none() && matches!(s.rx, RxState::Head | RxState::Body) {
        s.rx_error = Some(err.clone());
      }
      if Ro::IS_CLIENT {
        if s.failure.is_none() {
          s.failure = Some(err);
        }
        if s.facts.is_none() {
          s.facts = facts;
        }
      }
    }
    self.cancel_with_end(slot, code, end, sc);
    self.reclaim_freed(sc.stats);
  }

  /// Closes the QUIC connection on a terminal `Event::ConnError` or critical-stream overflow.
  fn close_conn_error(&mut self, why: Error, code: Code, sc: &mut Scratch<'_>) {
    let end = if self.was_connected {
      End::OwnClose(why.kind())
    } else {
      End::Attempt(why.kind())
    };
    self.close_local(why, end, code, sc);
  }

  /// Closes the QUIC connection locally with `why`, failure reason `end`, and application `code`.
  pub(crate) fn close_local(&mut self, why: Error, end: End, code: Code, sc: &mut Scratch<'_>) {
    if self.stage == Stage::Closing {
      return;
    }
    self.record_closed_end(end);
    if self.why.is_none() {
      self.why = Some(why.clone());
    }
    self.stage = Stage::Closing;
    self.clear_clocks();
    let qcode = VarInt::from_u64(code.get()).unwrap_or(VarInt::MAX);
    self.quic.close(sc.now, qcode, QuicBytes::new());
    self.fail_all_with_end(why, end, sc);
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
