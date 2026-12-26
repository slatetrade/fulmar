//! Per-stream slot state, request queue entries, and failure-end classification tags.

use crate::{
  Reason,
  engine::{
    clocks::Clock,
    key::StreamKey,
    out::Queue,
    types::{Fault, InvalidHead},
  },
};
use fulmar_proto::{BodyLength, Fields, RequestHead};
use http_semantics::priority::Priority;
#[cfg(feature = "net")]
use std::sync::{Arc, atomic::AtomicU8};
use std::{alloc::Allocator, time::Instant};

/// Gate state: request is queued and has not started opening.
#[cfg(feature = "net")]
pub(crate) const GATE_QUEUED: u8 = 0;

/// Gate state: owner is actively attempting to open the request in `core.send_request`.
#[cfg(feature = "net")]
pub(crate) const GATE_CLAIMING: u8 = 1;

/// Gate state: request was opened and assigned a wire stream ID.
#[cfg(feature = "net")]
pub(crate) const GATE_CLAIMED: u8 = 2;

/// Gate state: caller canceled the request (or open failed permanently) before claiming.
#[cfg(feature = "net")]
pub(crate) const GATE_CANCELLED: u8 = 3;

/// Inbound half state of one stream.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum RecvState {
  /// Waiting for the final response head (interims may still arrive).
  Head,
  /// Final response head arrived without `END_STREAM`; receiving `DATA` or trailers.
  Body,
  /// Application stopped reading; incoming `DATA` is discarded back to the connection window.
  Discard,
  /// Peer ended its half (`END_STREAM` on head, `DATA`, or trailers).
  Ended,
  /// Stream failed or was reset.
  Failed,
}

/// Outbound half state of one stream.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum SendState {
  /// Accepting chunks via `send` until `finish`.
  Body,
  /// `finish` was called; draining queued chunks and optional trailers, then `END_STREAM`.
  Flush,
  /// Peer stopped our upload early (via `RST_STREAM(NO_ERROR)` or final head during 100 hold),
  /// or our `END_STREAM` has been framed.
  Ended,
  /// Stream failed or was reset.
  Failed,
}

/// How an exchange has ended, as far as its retry class goes.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum End {
  /// `RST_STREAM` with `REFUSED_STREAM`, or a `GOAWAY` whose last stream ID is below this one.
  Refused,
  /// `silence` was called. `transport`: because the transport has ended or failed by itself.
  Silent { transport: bool },
  /// Anything else: a reset of either side, a clock, an error of the connection that we raise.
  Other,
}

/// Parameters describing a single stream failure.
pub(crate) struct FailSpec {
  pub(crate) kind: fulmar_proto::ErrorKind,
  pub(crate) end: End,
  pub(crate) code: Option<Reason>,
  pub(crate) cause: Option<InvalidHead>,
  pub(crate) send_reset: Option<Reason>,
}

/// A failure detected during a call that takes no callback, queued until `handle_deadline`,
/// `receive_end`, or `abort`.
pub(crate) struct PendingFailure {
  pub(crate) fault: Fault,
  pub(crate) cause: Option<InvalidHead>,
}

/// Refusal-gating status of a queued client request.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum RefusalState {
  /// Ordinary request ordered by `(lane, urgency, seq)`.
  Normal,
  /// Retry after refusal waiting for a non-refused stream to end (or zero open streams).
  WaitingRefusal,
  /// Retry after refusal cleared to open ahead of ordinary requests, oldest first.
  ReleasedRefusal,
}

/// One queued client request awaiting a stream slot.
#[derive(Copy, Clone, Debug)]
pub(crate) struct QueueEntry {
  pub(crate) lane_rank: u8,
  pub(crate) urgency: u8,
  pub(crate) seq: u64,
  pub(crate) key: StreamKey,
  pub(crate) refusal: RefusalState,
}

impl QueueEntry {
  #[inline]
  pub(crate) const fn order_key(&self) -> (u8, u8, u64) {
    (self.lane_rank, self.urgency, self.seq)
  }
}

pub(crate) const FLAG_END_ANNOUNCED: u32 = 1 << 0;
pub(crate) const FLAG_EXPECTS_CONTINUE: u32 = 1 << 1;
pub(crate) const FLAG_HELD_FOR_CONTINUE: u32 = 1 << 2;
pub(crate) const FLAG_SHARES: u32 = 1 << 3;
pub(crate) const FLAG_REQ_METHOD_HEAD: u32 = 1 << 4;
pub(crate) const FLAG_REQ_ANY_CONNECT: u32 = 1 << 5;
pub(crate) const FLAG_IS_EXTENDED_CONNECT: u32 = 1 << 6;
pub(crate) const FLAG_FAILED: u32 = 1 << 7;
pub(crate) const FLAG_USER_RESET: u32 = 1 << 8;
pub(crate) const FLAG_RELEASED: u32 = 1 << 9;
pub(crate) const FLAG_WAS_FULL: u32 = 1 << 10;
pub(crate) const FLAG_IN_OWING: u32 = 1 << 11;
pub(crate) const FLAG_IN_HUNGRY: u32 = 1 << 12;
pub(crate) const FLAG_IN_ENDED: u32 = 1 << 13;
pub(crate) const FLAG_IN_ROUND_DISCARDS: u32 = 1 << 14;
pub(crate) const FLAG_IN_PENDING_FAILURES: u32 = 1 << 15;
pub(crate) const FLAG_COUNTS_WAITING: u32 = 1 << 16;
pub(crate) const FLAG_NEEDS_LOOK: u32 = 1 << 17;
pub(crate) const FLAG_CANCEL_ON_RECV_END: u32 = 1 << 18;
pub(crate) const FLAG_COUNTED_ENDED: u32 = 1 << 19;

/// State held for one HTTP/2 exchange in the engine's stream table.
pub(crate) struct Slot<A: Allocator> {
  pub(crate) head: Option<RequestHead<A>>,
  pub(crate) trailers: Option<Fields<A>>,
  pub(crate) queue: Queue,
  pub(crate) head_end: Option<u64>,
  pub(crate) length: BodyLength,
  pub(crate) total_deadline: Option<Instant>,
  /// Start of `pool_wait` while queued, or `continue_wait` while held for `100 Continue`.
  pub(crate) wait_start: Option<Instant>,
  pub(crate) response_head: Clock,
  pub(crate) body: Clock,
  pub(crate) write: Clock,
  pub(crate) max_body: Option<u64>,
  pub(crate) recv_bytes: u64,
  pub(crate) unread: u64,
  pub(crate) arrived_since_growth: u64,
  pub(crate) recv_window: u32,
  pub(crate) pending_credit: u32,
  pub(crate) pending_discard: u32,
  pub(crate) interim_count: u32,
  pub(crate) pending_reset: Option<Reason>,
  pub(crate) pending_priority: Option<Priority>,
  pub(crate) req_priority: Option<Priority>,
  pub(crate) pending_failure: Option<PendingFailure>,
  pub(crate) recv_state: RecvState,
  pub(crate) send_state: SendState,
  pub(crate) is_encoded: bool,
  pub(crate) is_answered: bool,
  pub(crate) urgency: u8,
  pub(crate) flags: u32,
  #[cfg(feature = "net")]
  pub(crate) open_gate: Option<Arc<AtomicU8>>,
}

impl<A: Allocator> Slot<A> {
  #[inline]
  pub(crate) const fn flag(&self, bit: u32) -> bool {
    (self.flags & bit) != 0
  }

  #[inline]
  pub(crate) fn set_flag(&mut self, bit: u32, yes: bool) {
    if yes {
      self.flags |= bit;
    } else {
      self.flags &= !bit;
    }
  }

  /// Stops every per-stream clock on this slot.
  pub(crate) fn stop_clocks(&mut self) {
    self.total_deadline = None;
    self.wait_start = None;
    self.response_head.stop();
    self.body.stop();
    self.write.stop();
  }

  /// Whether this slot is dead (failed, reset by the caller, or released).
  #[inline]
  pub(crate) const fn is_dead(&self) -> bool {
    self.flag(FLAG_FAILED | FLAG_USER_RESET | FLAG_RELEASED)
  }

  /// Whether both halves of this exchange have completed cleanly.
  #[inline]
  pub(crate) const fn is_complete(&self) -> bool {
    matches!(self.send_state, SendState::Ended)
      && matches!(self.recv_state, RecvState::Ended)
      && !self.flag(FLAG_CANCEL_ON_RECV_END)
  }

  /// Whether this exchange is no longer active (dead or completed cleanly).
  #[inline]
  pub(crate) const fn is_over(&self) -> bool {
    self.is_dead() || self.is_complete()
  }

  /// Whether this slot owes any deferred call to the protocol core.
  #[inline]
  pub(crate) const fn owes_work(&self) -> bool {
    self.pending_credit > 0 || self.pending_priority.is_some() || self.pending_reset.is_some()
  }
}
