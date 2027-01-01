//! Engine-side RFC 9297 HTTP/3 datagram state, bounded per-stream queues, round-robin
//! scheduling, and QUIC/HTTP/3 counter synchronization.

use crate::{
  engine::{
    Conn,
    h3::Scratch,
    stream::{EV_DATAGRAM, TxState},
    types::{DatagramError, Stage, Stats},
  },
  quic::{QuicBytes, SendDatagramError, h3_stream_id},
};
use core::time::Duration;
use fulmar_proto::Bytes;
use h3_proto::{Error as H3ProtoError, Role};
use std::collections::VecDeque;

/// Fixed per-entry accounting overhead added to each queued datagram payload length.
pub(crate) const ENTRY_OVERHEAD: usize = 64;

/// Maximum time `STREAM(FIN)` waits behind queued QUIC datagrams before going out anyway.
pub(crate) const DATAGRAM_FINISH_TIMEOUT: Duration = Duration::from_secs(2);

/// Flags, the longest connection ID, packet number, tag, the frame's own head, and room for an
/// ACK frame with its ECN counts and a range or two.
const LONGEST_OVERHEAD: usize = 1 + 20 + 4 + 16 + 9 + 32;

/// Outgoing packets sent with QUIC datagrams queued and none leaving before evicting the front.
const STALLED_PASSES: u32 = 8;

/// The most packets of one turn, and of one batch while datagrams wait. QUIC's queue of 16 KiB
/// holds the datagrams of about ten full packets, whatever their length.
const TURN_PACKETS: usize = 10;

/// What QUIC had sent when the streams were asked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Asked {
  streams: u64,
  pings: u64,
  path: u64,
}

/// Who may fill the next packet while QUIC holds stream octets that may not have left yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Turn {
  /// Datagrams of this many octets may still go to QUIC. The first of a turn goes whatever its length.
  Datagrams { room: usize, begun: bool },
  /// No datagram goes to QUIC until a packet has left in which stream octets could have gone.
  Streams,
}

/// Returns whether `:protocol` names an HTTP/3 datagram-capable Extended CONNECT protocol
/// (`"connect-udp"` or `"connect-ip"`, ASCII case-insensitive).
#[inline]
pub(crate) fn is_datagram_protocol(protocol: Option<&str>) -> bool {
  protocol
    .is_some_and(|p| p.eq_ignore_ascii_case("connect-udp") || p.eq_ignore_ascii_case("connect-ip"))
}

/// Immediate datagram sendability for one stream, distinguishing "not known yet" from "never".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaySend {
  Max(usize),
  NotYet,
  Never,
  Closed,
}

/// Per-connection HTTP/3 datagram scheduler and counter sync state, allocated only when
/// `Limits::datagram_buffer` is nonzero.
pub(crate) struct ConnDatagrams {
  pub(crate) ring: VecDeque<u32>,
  pub(crate) arrived: bool,
  pub(crate) blocked: bool,
  pub(crate) max: Option<usize>,
  pub(crate) agreed: bool,
  pub(crate) peer_settings_seen: bool,
  pub(crate) rx_seen: u64,
  pub(crate) tx_seen: u64,
  pub(crate) rx_taken: u64,
  pub(crate) empty_send_space: usize,
  pub(crate) turn: Turn,
  /// Stream octets were given to QUIC, or were lost, since it was last seen to have none left.
  pub(crate) streams_have: bool,
  pub(crate) lost_seen: u64,
  /// Datagrams given to QUIC, and those of them that have left it: sent, or thrown away by it.
  pub(crate) given: u64,
  pub(crate) gone: u64,
  /// Consecutive outgoing packets sent while QUIC held datagrams and transmitted none.
  pub(crate) passed_over: u32,
  /// Streams whose end waits for their datagrams.
  pub(crate) endings: Vec<u32>,
}

impl ConnDatagrams {
  pub(crate) fn new(empty_send_space: usize) -> Self {
    Self {
      ring: VecDeque::new(),
      arrived: false,
      blocked: false,
      max: None,
      agreed: false,
      peer_settings_seen: false,
      rx_seen: 0,
      tx_seen: 0,
      rx_taken: 0,
      empty_send_space,
      turn: Turn::Datagrams {
        room: 1_200,
        begun: false,
      },
      streams_have: true,
      lost_seen: 0,
      given: 0,
      gone: 0,
      passed_over: 0,
      endings: Vec::new(),
    }
  }
}

/// Per-stream inbound and outbound datagram queues, allocated lazily on first datagram.
#[derive(Default)]
pub(crate) struct StreamDatagrams {
  pub(crate) out: VecDeque<Bytes>,
  pub(crate) out_bytes: usize,
  pub(crate) in_q: VecDeque<Bytes>,
  pub(crate) in_bytes: usize,
  pub(crate) on_ring: bool,
  pub(crate) mark: u64,
}

impl StreamDatagrams {
  fn pop_out(&mut self) -> (Option<Bytes>, bool) {
    let item = self.out.pop_front();
    if let Some(ref b) = item {
      self.out_bytes = self
        .out_bytes
        .saturating_sub(b.len().saturating_add(ENTRY_OVERHEAD));
    }
    let more = !self.out.is_empty();
    self.on_ring = more;
    (item, more)
  }
}

/// Appends `payload` to `queue` bounded by `limit` (each entry counts as `len + 64`),
/// evicting the oldest entries first and returning how many entries were dropped.
fn push_bounded(
  queue: &mut VecDeque<Bytes>,
  used: &mut usize,
  payload: Bytes,
  limit: usize,
) -> u64 {
  let weight = payload.len().saturating_add(ENTRY_OVERHEAD);
  if weight > limit {
    return 1;
  }
  let mut dropped = 0u64;
  while !queue.is_empty() && used.saturating_add(weight) > limit {
    if let Some(old) = queue.pop_front() {
      *used = used.saturating_sub(old.len().saturating_add(ENTRY_OVERHEAD));
      dropped = dropped.saturating_add(1);
    }
  }
  if used.saturating_add(weight) <= limit {
    *used = used.saturating_add(weight);
    queue.push_back(payload);
  } else {
    dropped = dropped.saturating_add(1);
  }
  dropped
}

impl<Ro: Role> Conn<Ro> {
  /// Nothing more is sent or received over this connection.
  pub(crate) fn has_ended(&self) -> bool {
    matches!(self.stage, Stage::Closing | Stage::Closed)
      || self.lost.is_some()
      || self.ended_local
      || self.drained_from_quic
  }

  pub(crate) fn may_send_datagram(&self, slot: u32) -> MaySend {
    let Some(s) = self.streams.get(slot) else {
      return MaySend::Closed;
    };
    let Some(cdg) = self.datagrams.as_deref() else {
      return MaySend::Never;
    };
    if !s.takes_datagrams {
      return MaySend::Never;
    }
    if cdg.peer_settings_seen && !cdg.agreed {
      return MaySend::Never;
    }
    if self.has_ended()
      || s.raw.end
      || matches!(
        s.tx,
        TxState::Idle | TxState::Ending | TxState::Sent | TxState::Done | TxState::Held(_)
      )
    {
      return MaySend::Closed;
    }
    let Some(id) = s.id else {
      return MaySend::NotYet;
    };
    let h3_id = h3_stream_id(id);
    match self.core.start_datagram(h3_id, 0) {
      Ok(_) => self
        .core
        .max_datagram_payload_size(h3_id)
        .map_or(MaySend::Closed, MaySend::Max),
      Err(H3ProtoError::WouldBlock) => MaySend::NotYet,
      Err(H3ProtoError::DatagramUnsupported | H3ProtoError::DatagramTooLarge) => MaySend::Never,
      Err(_) => MaySend::Closed,
    }
  }

  pub(crate) fn send_datagram(
    &mut self,
    slot: u32,
    payload: Bytes,
    sc: &mut Scratch<'_>,
  ) -> Result<(), DatagramError> {
    // Sending never waits. What does not go out now lies in the queue of its tunnel, and when
    // that is full its oldest one goes.
    match self.may_send_datagram(slot) {
      MaySend::Never => return Err(DatagramError::Unsupported),
      MaySend::Closed => return Err(DatagramError::Closed),
      MaySend::Max(limit) if payload.len() > limit => return Err(DatagramError::TooLarge),
      MaySend::Max(_) | MaySend::NotYet => {}
    }
    let limit = sc.limits.datagram_buffer();
    let Some(s) = self.streams.get_mut(slot) else {
      return Err(DatagramError::Closed);
    };
    let sdg = s
      .datagrams
      .get_or_insert_with(|| Box::new(StreamDatagrams::default()));
    let dropped = push_bounded(&mut sdg.out, &mut sdg.out_bytes, payload, limit);
    sc.stats.http_datagrams_dropped_out =
      sc.stats.http_datagrams_dropped_out.saturating_add(dropped);
    if !sdg.on_ring {
      sdg.on_ring = true;
      if let Some(cdg) = self.datagrams.as_deref_mut() {
        cdg.ring.push_back(slot);
      }
    }
    self.fresh = true;
    Ok(())
  }

  pub(crate) fn take_datagram(&mut self, slot: u32) -> Option<Bytes> {
    let sdg = self.streams.get_mut(slot)?.datagrams.as_deref_mut()?;
    let payload = sdg.in_q.pop_front()?;
    sdg.in_bytes = sdg
      .in_bytes
      .saturating_sub(payload.len().saturating_add(ENTRY_OVERHEAD));
    Some(payload)
  }

  /// Marks that QUIC may hold stream octets that have not left yet.
  #[inline]
  pub(crate) fn note_streams_have(&mut self) {
    if let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.streams_have = true;
    }
  }

  /// Counts datagrams transmitted by QUIC and, when the queue is empty or the connection has ended,
  /// any datagrams QUIC discarded or will never transmit; on connection end also settles inbound
  /// receipt and drop counts for frames still in QUIC.
  pub(crate) fn count_gone(&mut self, over: bool, stats: &mut Stats) {
    if self.datagrams.is_none() {
      return;
    }
    let empty = !over && self.datagram_queue_empty();
    let q = self.quic.stats();
    let sent = q.frame_tx.datagram;
    let rx = q.frame_rx.datagram;
    let Some(cdg) = self.datagrams.as_deref_mut() else {
      return;
    };
    let delta = sent.saturating_sub(cdg.tx_seen);
    stats.http_datagrams_out = stats.http_datagrams_out.saturating_add(delta);
    cdg.gone = cdg.gone.saturating_add(delta);
    cdg.tx_seen = sent;
    if over || empty {
      let dropped = cdg.given.saturating_sub(cdg.gone);
      stats.http_datagrams_dropped_out = stats.http_datagrams_dropped_out.saturating_add(dropped);
      cdg.gone = cdg.given;
    }
    if over {
      stats.http_datagrams_in = stats
        .http_datagrams_in
        .saturating_add(rx.saturating_sub(cdg.rx_seen));
      cdg.rx_seen = rx;
      stats.http_datagrams_dropped_in = stats
        .http_datagrams_dropped_in
        .saturating_add(rx.saturating_sub(cdg.rx_taken));
      cdg.rx_taken = rx;
    }
  }

  pub(crate) fn sync_datagrams(&mut self, sc: &mut Scratch<'_>) {
    // How long one may be is looked at in every turn, and every tunnel hears when it changes.
    if self.datagrams.is_none() {
      return;
    }
    self.count_gone(false, sc.stats);
    let q = self.quic.stats();
    let rx = q.frame_rx.datagram;
    let lost = q.path.lost_packets;
    let max = self
      .quic
      .datagrams()
      .max_size()
      .map(|n| n.min(usize::from(self.quic.current_mtu()).saturating_sub(LONGEST_OVERHEAD)));
    let Some(cdg) = self.datagrams.as_deref_mut() else {
      return;
    };
    sc.stats.http_datagrams_in = sc
      .stats
      .http_datagrams_in
      .saturating_add(rx.saturating_sub(cdg.rx_seen));
    cdg.rx_seen = rx;
    if lost > cdg.lost_seen {
      cdg.lost_seen = lost;
      cdg.streams_have = true;
    }

    let mut changed = false;
    if max != cdg.max {
      cdg.max = max;
      self
        .core
        .set_peer_max_datagram_size(max.map(|n| n.saturating_add(1)));
      changed = true;
    }
    if !matches!(self.stage, Stage::Closing | Stage::Closed) {
      let agreed = self.core.can_send_datagrams();
      if agreed != cdg.agreed {
        cdg.agreed = agreed;
        changed = true;
      }
    }
    if self.core.peer_settings_received() && !cdg.peer_settings_seen {
      cdg.peer_settings_seen = true;
      changed = true;
    }
    if changed {
      if !cdg.ring.is_empty() {
        self.fresh = true;
      }
      for slot in self.streams.all_indices() {
        if self
          .streams
          .get(slot)
          .is_some_and(|s| s.takes_datagrams && s.id.is_some())
        {
          self.mark_stream(slot, EV_DATAGRAM);
        }
      }
    }
    self.settle_endings(sc);
  }

  /// How many packets the next `poll_transmit` may make where its caller allows `most`. While
  /// datagrams wait for their next turn beside streams, those that QUIC still holds are the turn
  /// before, and the batch ends with them: what it made behind them would carry streams alone,
  /// and no turn would count it.
  pub(crate) fn batch_limit(&mut self, most: usize) -> usize {
    let Some(d) = self.datagrams.as_deref().filter(|d| !d.ring.is_empty()) else {
      return most;
    };
    let (empty, streams_have) = (d.empty_send_space, d.streams_have);
    let most = most.min(TURN_PACKETS);
    let held = empty.saturating_sub(self.quic.datagrams().send_buffer_space());
    if !streams_have || held == 0 {
      return most;
    }
    most.min(held.div_ceil(usize::from(self.quic.current_mtu()).max(1)))
  }

  /// Before each `poll_transmit`. `None` if nobody waits for the streams' turn to end, and as long
  /// as QUIC still holds datagrams of the turn before: beside one of them the streams get the tail
  /// of a packet, and a tail is no turn.
  pub(crate) fn ask_streams(&mut self) -> Option<Asked> {
    let d = self.datagrams.as_deref()?;
    if d.ring.is_empty() || !d.streams_have || d.turn != Turn::Streams {
      return None;
    }
    let (empty, stalled) = (d.empty_send_space, d.passed_over >= STALLED_PASSES);
    if self.quic.datagrams().send_buffer_space() < empty && !stalled {
      return None;
    }
    self.quic.ping();
    let f = self.quic.stats().frame_tx;
    Some(Asked {
      streams: f.stream,
      pings: f.ping,
      path: f.path_challenge.saturating_add(f.path_response),
    })
  }

  /// After each packet, or batch of packets, that left. `packets` is the number of datagrams
  /// transmitted in the batch, and `last` is the length of the last one. Returns whether the
  /// connection has to be looked at again.
  pub(crate) fn after_sending(
    &mut self,
    before: Option<Asked>,
    packets: u64,
    last: usize,
    stats: &mut Stats,
  ) -> bool {
    let Some(tx_before) = self.datagrams.as_deref().map(|d| d.tx_seen) else {
      return false;
    };
    self.count_gone(false, stats);
    let empty = self.datagram_queue_empty();
    let f = self.quic.stats().frame_tx;
    let mtu = usize::from(self.quic.current_mtu());
    let Some(d) = self.datagrams.as_deref_mut() else {
      return false;
    };
    if f.datagram > tx_before || empty {
      d.passed_over = 0;
      d.blocked = false;
    } else {
      d.passed_over = d.passed_over.saturating_add(1);
      if d.passed_over >= STALLED_PASSES {
        d.blocked = false;
      }
    }
    if let Some(before) = before {
      let had = f.stream > before.streams;
      let filled_up = f.path_challenge.saturating_add(f.path_response) > before.path;
      if f.ping > before.pings && (last.saturating_add(64) <= 1_200 || (filled_up && !had)) {
        // It had room left, or was filled up for a path and no stream frame is in it: the streams
        // have nothing more.
        d.streams_have = false;
        d.turn = Turn::Datagrams {
          room: mtu,
          begun: false,
        };
      } else if had {
        let packets = usize::try_from(packets).map_or(TURN_PACKETS, |n| n.min(TURN_PACKETS));
        d.turn = Turn::Datagrams {
          room: packets.saturating_mul(mtu),
          begun: false,
        };
      }
    }
    let may_go = !d.ring.is_empty() && !(d.streams_have && d.turn == Turn::Streams);
    if may_go || !d.endings.is_empty() {
      self.fresh = true;
      return true;
    }
    false
  }

  pub(crate) fn read_datagrams(&mut self, sc: &mut Scratch<'_>) -> bool {
    let arrived = self
      .datagrams
      .as_deref_mut()
      .is_some_and(|cdg| core::mem::replace(&mut cdg.arrived, false));
    if !arrived {
      return false;
    }
    self.drain_datagrams_in(sc)
  }

  /// Drains any inbound QUIC datagrams buffered in `self.quic` into their tunnel queues.
  pub(crate) fn drain_datagrams_in(&mut self, sc: &mut Scratch<'_>) -> bool {
    if matches!(self.stage, Stage::Closing | Stage::Closed) {
      return false;
    }
    if let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.arrived = false;
    }
    let limit = sc.limits.datagram_buffer();
    let mut did = false;
    let mut failed = false;
    while let Some(frame) = self.quic.datagrams().recv() {
      did = true;
      if let Some(cdg) = self.datagrams.as_deref_mut() {
        cdg.rx_taken = cdg.rx_taken.saturating_add(1);
      }
      match self.core.handle_datagram(&frame) {
        Ok(Some(d)) => {
          let sid = d.stream_id().get();
          let payload = Bytes::from(d.payload().to_vec());
          if let Some(slot) = self.streams.slot_of_id(sid)
            && let Some(s) = self.streams.get_mut(slot)
            && !s.released
          {
            let sdg = s
              .datagrams
              .get_or_insert_with(|| Box::new(StreamDatagrams::default()));
            let dropped = push_bounded(&mut sdg.in_q, &mut sdg.in_bytes, payload, limit);
            sc.stats.http_datagrams_dropped_in =
              sc.stats.http_datagrams_dropped_in.saturating_add(dropped);
            self.mark_stream(slot, EV_DATAGRAM);
          } else {
            sc.stats.http_datagrams_dropped_in =
              sc.stats.http_datagrams_dropped_in.saturating_add(1);
          }
        }
        Ok(None) => {
          sc.stats.http_datagrams_dropped_in = sc.stats.http_datagrams_dropped_in.saturating_add(1);
        }
        Err(_) => {
          sc.stats.http_datagrams_dropped_in = sc.stats.http_datagrams_dropped_in.saturating_add(1);
          failed = true;
          break;
        }
      }
    }
    if !did {
      return false;
    }
    self.flush(sc);
    // What arrived or was handed over, and was thrown away here, is counted once, wherever that
    // happened.
    if !failed && let Some(cdg) = self.datagrams.as_deref_mut() {
      let quic_dropped = self
        .quic
        .stats()
        .frame_rx
        .datagram
        .saturating_sub(cdg.rx_taken);
      cdg.rx_taken = cdg.rx_taken.saturating_add(quic_dropped);
      sc.stats.http_datagrams_dropped_in = sc
        .stats
        .http_datagrams_dropped_in
        .saturating_add(quic_dropped);
    }
    did
  }

  fn finish_front_out(&mut self, slot: u32, count_dropped: bool, sc: &mut Scratch<'_>) {
    let (dropped, more) = self
      .streams
      .get_mut(slot)
      .and_then(|s| s.datagrams.as_deref_mut())
      .map_or((false, false), |sdg| {
        let (item, more) = sdg.pop_out();
        (item.is_some(), more)
      });
    if count_dropped && dropped {
      sc.stats.http_datagrams_dropped_out = sc.stats.http_datagrams_dropped_out.saturating_add(1);
    }
    if more && let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.ring.push_back(slot);
    }
  }

  /// Returns `true` when QUIC's outgoing datagram queue currently holds no datagrams.
  pub(crate) fn datagram_queue_empty(&mut self) -> bool {
    let Some(empty) = self.datagrams.as_deref().map(|cdg| cdg.empty_send_space) else {
      return true;
    };
    self.quic.datagrams().send_buffer_space() >= empty
  }

  pub(crate) fn serve_datagrams(&mut self, sc: &mut Scratch<'_>) -> bool {
    // Nothing before the handshake is over, nothing while QUIC's buffer is full.
    if self.stage == Stage::Handshake
      || self.datagrams.as_deref().is_none_or(|d| {
        d.blocked || d.ring.is_empty() || (d.streams_have && d.turn == Turn::Streams)
      })
    {
      return false;
    }
    let mut moved = false;
    let mut deferred = Vec::new();
    while let Some(slot) = self
      .datagrams
      .as_deref_mut()
      .and_then(|cdg| cdg.ring.pop_front())
    {
      let Some((id, payload_len)) = self.streams.get(slot).and_then(|s| {
        let len = s.datagrams.as_deref()?.out.front()?.len();
        Some((s.id, len))
      }) else {
        if let Some(sdg) = self
          .streams
          .get_mut(slot)
          .and_then(|s| s.datagrams.as_deref_mut())
        {
          sdg.on_ring = false;
        }
        continue;
      };
      let Some(id) = id else {
        deferred.push(slot);
        continue;
      };
      match self.core.start_datagram(h3_stream_id(id), payload_len) {
        Ok(start) => {
          let hdr = start.header();
          let len = hdr.len().saturating_add(payload_len);
          let end_turn = self.datagrams.as_deref_mut().is_some_and(|d| {
            if d.streams_have
              && let Turn::Datagrams { room, begun } = d.turn
              && begun
              && len > room
            {
              d.turn = Turn::Streams;
              d.ring.push_front(slot);
              true
            } else {
              false
            }
          });
          if end_turn {
            break;
          }
          let Some(payload) = self
            .streams
            .get(slot)
            .and_then(|s| s.datagrams.as_deref()?.out.front().cloned())
          else {
            continue;
          };
          let mut buf = Vec::with_capacity(len);
          buf.extend_from_slice(hdr);
          buf.extend_from_slice(&payload);
          let drop = self
            .datagrams
            .as_deref()
            .is_some_and(|d| d.passed_over >= STALLED_PASSES);
          let evicted = drop && self.quic.datagrams().send_buffer_space() < len;
          match self.quic.datagrams().send(QuicBytes::from(buf), drop) {
            Ok(()) => {
              let mark = if let Some(d) = self.datagrams.as_deref_mut() {
                d.given = d.given.saturating_add(1);
                if d.streams_have
                  && let Turn::Datagrams { room, .. } = d.turn
                {
                  d.turn = Turn::Datagrams {
                    room: room.saturating_sub(len),
                    begun: true,
                  };
                }
                if evicted {
                  d.blocked = true;
                }
                d.given
              } else {
                0
              };
              if let Some(sdg) = self
                .streams
                .get_mut(slot)
                .and_then(|s| s.datagrams.as_deref_mut())
              {
                sdg.mark = mark;
              }
              moved = true;
              self.finish_front_out(slot, false, sc);
              if evicted {
                break;
              }
            }
            Err(SendDatagramError::Blocked(_)) => {
              if let Some(cdg) = self.datagrams.as_deref_mut() {
                cdg.blocked = true;
                cdg.ring.push_front(slot);
              }
              break;
            }
            Err(_) => self.finish_front_out(slot, true, sc),
          }
        }
        Err(H3ProtoError::WouldBlock) => {
          if let Some(cdg) = self.datagrams.as_deref_mut() {
            cdg.ring.push_front(slot);
          }
          break;
        }
        Err(H3ProtoError::DatagramTooLarge) => self.finish_front_out(slot, true, sc),
        Err(_) => {
          self.drop_out_datagrams(slot, sc);
          self.mark_stream(slot, EV_DATAGRAM);
        }
      }
    }
    if let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.ring.extend(deferred);
    }
    moved
  }

  /// Returns whether `slot` still has outbound datagrams queued in the engine or in QUIC.
  pub(crate) fn waits_for_datagrams(&self, slot: u32) -> bool {
    let Some(sdg) = self.streams.get(slot).and_then(|s| s.datagrams.as_deref()) else {
      return false;
    };
    if !sdg.out.is_empty() {
      return true;
    }
    self
      .datagrams
      .as_deref()
      .is_some_and(|cdg| cdg.gone < sdg.mark)
  }

  /// Finishes any stream whose `STREAM(FIN)` waited for its datagrams once they have left or after
  /// two seconds, dropping and counting any remainder that is past its deadline.
  pub(crate) fn settle_endings(&mut self, sc: &mut Scratch<'_>) {
    let mut i = 0;
    while let Some(&slot) = self.datagrams.as_deref().and_then(|d| d.endings.get(i)) {
      let Some(deadline) = self.streams.get(slot).and_then(|s| s.ending_until) else {
        if let Some(d) = self.datagrams.as_deref_mut() {
          let _ = d.endings.swap_remove(i);
        }
        continue;
      };
      let late = sc.now >= deadline;
      if late {
        self.drop_out_datagrams(slot, sc);
      }
      if late || !self.waits_for_datagrams(slot) {
        if let Some(s) = self.streams.get_mut(slot) {
          s.ending_until = None;
        }
        if let Some(d) = self.datagrams.as_deref_mut() {
          let _ = d.endings.swap_remove(i);
        }
        let _ = self.end_now(slot, sc);
        self.fresh = true;
        continue;
      }
      i = i.saturating_add(1);
    }
  }

  pub(crate) fn drop_out_datagrams(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let dropped = self
      .streams
      .get_mut(slot)
      .and_then(|s| s.datagrams.as_deref_mut())
      .map_or(0u64, |sdg| {
        let n = sdg.out.len() as u64;
        sdg.out.clear();
        sdg.out_bytes = 0;
        sdg.on_ring = false;
        n
      });
    if let Some(cdg) = self.datagrams.as_deref_mut() {
      cdg.ring.retain(|&entry| entry != slot);
    }
    sc.stats.http_datagrams_dropped_out =
      sc.stats.http_datagrams_dropped_out.saturating_add(dropped);
  }

  pub(crate) fn drop_in_datagrams(&mut self, slot: u32, sc: &mut Scratch<'_>) {
    let dropped = self
      .streams
      .get_mut(slot)
      .and_then(|s| s.datagrams.as_deref_mut())
      .map_or(0u64, |sdg| {
        let n = sdg.in_q.len() as u64;
        sdg.in_q.clear();
        sdg.in_bytes = 0;
        n
      });
    sc.stats.http_datagrams_dropped_in = sc.stats.http_datagrams_dropped_in.saturating_add(dropped);
  }
}

#[cfg(test)]
mod tests {
  use super::{ENTRY_OVERHEAD, push_bounded};
  use fulmar_proto::Bytes;
  use std::collections::VecDeque;

  #[test]
  fn oversized_payload_does_not_evict_queued_datagrams() {
    let limit = 300;
    let mut queue = VecDeque::new();
    let mut used = 0usize;

    for payload in [&b"one"[..], &b"two"[..], &b"three"[..]] {
      assert_eq!(
        push_bounded(
          &mut queue,
          &mut used,
          Bytes::copy_from_slice(payload),
          limit
        ),
        0
      );
    }
    let used_before = used;
    assert_eq!(used_before, 3 + 3 + 5 + 3 * ENTRY_OVERHEAD);

    let dropped = push_bounded(&mut queue, &mut used, Bytes::from(vec![0xaa; limit]), limit);
    assert_eq!(dropped, 1);
    assert_eq!(used, used_before);
    let remaining: Vec<&[u8]> = queue.iter().map(Bytes::as_ref).collect();
    assert_eq!(remaining, vec![&b"one"[..], &b"two"[..], &b"three"[..]]);
  }
}
