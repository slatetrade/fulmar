//! White-box unit, property, attack, flood, hook, OOM, and redaction tests for
//! `fulmar_h2::engine::Engine<Server>`.

use super::tests::peer::{
  ClientPeer, hpack_literal_new, minimal_get_block, minimal_post_block, raw_headers_frame,
  raw_padded_data_frame, raw_ping, raw_priority_update, raw_rst_stream, raw_settings,
  raw_settings_empty, raw_window_update, raw_window_update_zero,
};
use crate::{
  Options, Reason,
  engine::{
    BodyRule, Engine, Inbound, SendRefused, Server, Stage, StreamKey,
    flow::SHRINK_IDLE_DELAY,
    memory,
    server::slots_at_most,
    slot::{FLAG_INTERNAL_SLOT, FLAG_RELEASED, SendState},
  },
};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Limits as ProtoLimits, Phase, ResponseHead, RetryClass,
  StatusCode, Timeouts,
};
use h2_proto::{
  CLIENT_CONNECTION_PREFACE, FRAME_HEADER_LEN, H2Error, Setting, StreamId,
  frame::{FrameHeader, FrameType, SETTING_INITIAL_WINDOW_SIZE, decode_header, encode_header},
};
use proptest::prelude::*;
use std::{
  io::IoSlice,
  time::{Duration, Instant},
};

fn read_out<B: AsRef<[u8]>>(engine: &Engine<Server, B>) -> Vec<u8> {
  let mut buf = Vec::with_capacity(engine.outbound().len());
  let mut slices = [IoSlice::new(&[]); 64];
  let n = engine.outbound().slices(&mut slices);
  for s in &slices[..n] {
    buf.extend_from_slice(s);
  }
  buf
}

fn take_and_write<B: AsRef<[u8]>>(
  engine: &mut Engine<Server, B>,
  now: Instant,
  exposed: &mut u64,
) -> Vec<u8> {
  let bytes = read_out(engine);
  if !bytes.is_empty() {
    engine.taken(bytes.len()).expect("taken");
    *exposed += bytes.len() as u64;
    engine.written(now, *exposed, *exposed);
  }
  bytes
}

fn flush_to_client(
  engine: &mut Engine<Server, Bytes>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
) {
  loop {
    engine.fill(now);
    let bytes = take_and_write(engine, now, exposed);
    if bytes.is_empty() {
      break;
    }
    client.feed(&bytes).expect("client feed");
  }
}

fn handshake(
  engine: &mut Engine<Server, Bytes>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
) {
  let cli = client.take_tx();
  engine.receive(now, &cli, |_| {}).expect("hs recv");
  flush_to_client(engine, client, now, exposed);
  let ack = client.take_tx();
  if !ack.is_empty() {
    engine.receive(now, &ack, |_| {}).expect("hs ack");
  }
  flush_to_client(engine, client, now, exposed);
  assert_eq!(engine.stage(), Stage::Open);
}

fn raw_handshake(engine: &mut Engine<Server, Bytes>, now: Instant, exposed: &mut u64) {
  let mut hs = Vec::from(CLIENT_CONNECTION_PREFACE);
  hs.extend_from_slice(&raw_settings_empty(false));
  hs.extend_from_slice(&raw_settings_empty(true));
  engine.receive(now, &hs, |_| {}).expect("raw hs");
  let _ = take_and_write(engine, now, exposed);
  assert_eq!(engine.stage(), Stage::Open);
}

/// Counts frames currently queued in `engine.core` without mutating `core.tx` during an attack:
/// concatenates `engine.out` + drained `engine.core.poll_transmit()` at the end of the run so
/// frames split across the batch/core boundary align cleanly.
fn count_core_frames_at_end(engine: &mut Engine<Server, Bytes>) -> (usize, usize, Option<u32>) {
  let batch = read_out(engine);
  let batch_len = batch.len();
  let mut combined = batch;
  while let Some(tx) = engine.core.poll_transmit() {
    let bytes = tx.bytes().to_vec();
    let n = bytes.len();
    combined.extend_from_slice(&bytes);
    let _ = engine.core.consume_transmit(n);
  }
  let mut pos = 0usize;
  let mut core_frames = 0usize;
  let mut goaway_code = None;
  while pos + FRAME_HEADER_LEN <= combined.len() {
    let hdr = decode_header(&combined[pos..pos + FRAME_HEADER_LEN]).expect("hdr");
    let end = pos + FRAME_HEADER_LEN + hdr.length() as usize;
    if end > combined.len() {
      break;
    }
    if end > batch_len {
      core_frames += 1;
    }
    if hdr.frame_type() == FrameType::GoAway && hdr.length() >= 8 {
      let p = &combined[pos + FRAME_HEADER_LEN..pos + FRAME_HEADER_LEN + 8];
      goaway_code = Some(u32::from_be_bytes([p[4], p[5], p[6], p[7]]));
    }
    pos = end;
  }
  (batch_len, core_frames, goaway_code)
}

// =========================================================================
// 1. never_more_than_the_limit (property)
// =========================================================================

#[derive(Clone, Debug)]
enum ServerOp {
  OpenGet,
  OpenPost,
  OpenBad501,
  ClientData {
    idx: u8,
    len: u8,
    end: bool,
  },
  ClientReset {
    idx: u8,
  },
  ClientBadFrame {
    idx: u8,
  },
  Respond {
    idx: u8,
    body_len: u16,
    end: bool,
    omit_204: bool,
  },
  SendChunk {
    idx: u8,
    len: u16,
  },
  Finish {
    idx: u8,
  },
  StopReading {
    idx: u8,
  },
  ServerReset {
    idx: u8,
  },
  Release {
    idx: u8,
  },
  DrainBatch {
    partial: bool,
  },
  Tick(u8),
}

fn server_op_strategy() -> impl Strategy<Value = ServerOp> {
  prop_oneof![
    4 => Just(ServerOp::OpenGet),
    3 => Just(ServerOp::OpenPost),
    1 => Just(ServerOp::OpenBad501),
    2 => (any::<u8>(), 0u8..=128u8, any::<bool>())
      .prop_map(|(idx, len, end)| ServerOp::ClientData { idx, len, end }),
    3 => any::<u8>().prop_map(|idx| ServerOp::ClientReset { idx }),
    1 => any::<u8>().prop_map(|idx| ServerOp::ClientBadFrame { idx }),
    4 => (any::<u8>(), 0u16..=4096u16, any::<bool>(), any::<bool>())
      .prop_map(|(idx, body_len, end, omit_204)| ServerOp::Respond {
        idx,
        body_len,
        end,
        omit_204,
      }),
    2 => (any::<u8>(), 1u16..=2048u16).prop_map(|(idx, len)| ServerOp::SendChunk { idx, len }),
    2 => any::<u8>().prop_map(|idx| ServerOp::Finish { idx }),
    1 => any::<u8>().prop_map(|idx| ServerOp::StopReading { idx }),
    1 => any::<u8>().prop_map(|idx| ServerOp::ServerReset { idx }),
    3 => any::<u8>().prop_map(|idx| ServerOp::Release { idx }),
    2 => any::<bool>().prop_map(|partial| ServerOp::DrainBatch { partial }),
    1 => (1u8..=10u8).prop_map(ServerOp::Tick),
  ]
}

fn assert_server_concurrency_invariants(engine: &Engine<Server, Bytes>, opts: &Options) {
  let slow = engine.slow_counted_streams();
  assert_eq!(
    engine.counted_streams, slow,
    "counted_streams ({}) diverged from slow walk ({slow})",
    engine.counted_streams
  );
  assert!(
    engine.counted_streams <= slots_at_most(opts),
    "counted_streams ({}) exceeded slots_at_most ({})",
    engine.counted_streams,
    slots_at_most(opts)
  );
  let app_held_unended = engine
    .streams
    .iter()
    .filter(|(_, s)| !s.flag(FLAG_RELEASED) && !s.flag(FLAG_INTERNAL_SLOT) && !s.is_complete())
    .count();
  assert!(
    app_held_unended <= opts.max_concurrent_streams() as usize,
    "application holds {app_held_unended} unended exchanges, exceeding limit {}",
    opts.max_concurrent_streams()
  );
  assert!(
    engine.stats().unread() <= u64::from(opts.connection_window()),
    "unread {} exceeded connection_window {}",
    engine.stats().unread(),
    opts.connection_window()
  );
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(64))]

  #[test]
  fn never_more_than_the_limit(
    max_conc in 1u32..=12u32,
    ops in prop::collection::vec(server_op_strategy(), 1..=120),
  ) {
    let mut now = Instant::now();
    let opts = Options::server()
      .with_max_concurrent_streams(max_conc)
      .with_write_burst(16_384)
      .with_keep_alive(None);
    let mut engine = Engine::<Server, Bytes>::new(&opts, now).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, now, &mut exposed);

    let get_block = minimal_get_block();
    let post_block = minimal_post_block();
    let mut b501 = Vec::new();
    hpack_literal_new(&mut b501, b":method", b"METHODLONGERTHAN23BYTESX");
    hpack_literal_new(&mut b501, b":scheme", b"https");
    hpack_literal_new(&mut b501, b":authority", b"a.example");
    hpack_literal_new(&mut b501, b":path", b"/");

    let mut next_sid = 1u32;
    let mut open_sids: Vec<StreamId> = Vec::new();
    let mut app_keys: Vec<StreamKey> = Vec::new();

    for op in ops {
      if matches!(engine.stage(), Stage::Closing | Stage::Closed) {
        break;
      }
      match op {
        ServerOp::OpenGet => {
          let sid = StreamId::new(next_sid).expect("sid");
          next_sid += 2;
          open_sids.push(sid);
          let w = raw_headers_frame(sid, &get_block, true, true);
          let _ = engine.receive(now, &w, |item| {
            if let Inbound::Request(r) = item {
              app_keys.push(r.key());
            }
          });
        }
        ServerOp::OpenPost => {
          let sid = StreamId::new(next_sid).expect("sid");
          next_sid += 2;
          open_sids.push(sid);
          let w = raw_headers_frame(sid, &post_block, false, true);
          let _ = engine.receive(now, &w, |item| {
            if let Inbound::Request(r) = item {
              app_keys.push(r.key());
            }
          });
        }
        ServerOp::OpenBad501 => {
          let sid = StreamId::new(next_sid).expect("sid");
          next_sid += 2;
          let w = raw_headers_frame(sid, &b501, true, true);
          let _ = engine.receive(now, &w, |_| {});
        }
        ServerOp::ClientData { idx, len, end } => {
          if !open_sids.is_empty() {
            let sid = open_sids[idx as usize % open_sids.len()];
            if engine.core.stream(sid).is_some() {
              let flags = if end {
                h2_proto::frame::Flags::EMPTY.with(h2_proto::frame::Flags::END_STREAM)
              } else {
                h2_proto::frame::Flags::EMPTY
              };
              let hdr = FrameHeader::new(u32::from(len), FrameType::Data, flags, sid).expect("dh");
              let mut frame = vec![b'd'; FRAME_HEADER_LEN + len as usize];
              encode_header(hdr, &mut frame[..FRAME_HEADER_LEN]).expect("enc");
              let _ = engine.receive(now, &frame, |_| {});
            }
          }
        }
        ServerOp::ClientReset { idx } => {
          if !open_sids.is_empty() {
            let sid = open_sids[idx as usize % open_sids.len()];
            let w = raw_rst_stream(sid, H2Error::Cancel);
            let _ = engine.receive(now, &w, |_| {});
          }
        }
        ServerOp::ClientBadFrame { idx } => {
          if !open_sids.is_empty() {
            let sid = open_sids[idx as usize % open_sids.len()];
            if engine.core.stream(sid).is_some() {
              let w = raw_window_update_zero(sid);
              let _ = engine.receive(now, &w, |_| {});
            }
          }
        }
        ServerOp::Respond {
          idx,
          body_len,
          end,
          omit_204,
        } => {
          if !app_keys.is_empty() {
            let k = app_keys[idx as usize % app_keys.len()];
            let status = if omit_204 {
              StatusCode::NO_CONTENT
            } else {
              StatusCode::OK
            };
            let length = if end || omit_204 {
              BodyLength::Exact(0)
            } else {
              BodyLength::Unknown
            };
            if let Ok(BodyRule::Send) = engine.respond(now, k, ResponseHead::new(status), length, end)
              && !end
              && body_len > 0
            {
              let _ = engine.send(now, k, Bytes::from(vec![b'a'; body_len as usize]));
            }
          }
        }
        ServerOp::SendChunk { idx, len } => {
          if !app_keys.is_empty() {
            let k = app_keys[idx as usize % app_keys.len()];
            let _ = engine.send(now, k, Bytes::from(vec![b's'; len as usize]));
          }
        }
        ServerOp::Finish { idx } => {
          if !app_keys.is_empty() {
            let k = app_keys[idx as usize % app_keys.len()];
            let _ = engine.finish(now, k, None);
          }
        }
        ServerOp::StopReading { idx } => {
          if !app_keys.is_empty() {
            let k = app_keys[idx as usize % app_keys.len()];
            engine.stop_reading(now, k);
          }
        }
        ServerOp::ServerReset { idx } => {
          if !app_keys.is_empty() {
            let k = app_keys[idx as usize % app_keys.len()];
            engine.reset(now, k, Reason::InternalError);
          }
        }
        ServerOp::Release { idx } => {
          if !app_keys.is_empty() {
            let k = app_keys[idx as usize % app_keys.len()];
            engine.release(now, k);
          }
        }
        ServerOp::DrainBatch { partial } => {
          engine.fill(now);
          let len = engine.outbound().len();
          if len > 0 {
            let take = if partial { (len / 2).max(1) } else { len };
            engine.taken(take).expect("taken");
            exposed += take as u64;
            engine.written(now, exposed, exposed);
          }
        }
        ServerOp::Tick(secs) => {
          now += Duration::from_secs(u64::from(secs));
          let _ = engine.handle_deadline(now, |_| {});
        }
      }
      assert_server_concurrency_invariants(&engine, &opts);
    }
  }
}

// =========================================================================
// 2. a_peer_that_asks_and_never_reads (all 7 attacks + trickle + extras)
// =========================================================================

#[derive(Copy, Clone, Debug)]
enum NonReaderAttack {
  Body400,
  Large40k,
  Bare,
  Mixed,
  Rapid,
  Refused,
  Padding,
  Auto431,
  Trailers,
  Interims,
  Streaming,
}

impl NonReaderAttack {
  fn name(self) -> &'static str {
    match self {
      Self::Body400 => "body",
      Self::Large40k => "large",
      Self::Bare => "bare",
      Self::Mixed => "mixed",
      Self::Rapid => "rapid",
      Self::Refused => "refused",
      Self::Padding => "padding",
      Self::Auto431 => "431s",
      Self::Trailers => "trailers",
      Self::Interims => "interims",
      Self::Streaming => "streaming",
    }
  }
}

fn run_nonreader_attack(attack: NonReaderAttack, total_frames: usize) {
  let t0 = Instant::now();
  let burst = 65_536usize;
  let opts = Options::server()
    .with_max_concurrent_streams(128)
    .with_write_burst(burst)
    .with_keep_alive(None)
    .with_limits(
      ProtoLimits::server()
        .with_max_head_bytes(2_048)
        .with_max_fields(6),
    );
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  let get_block = minimal_get_block();
  let post_block = minimal_post_block();
  let mut big_431_block = minimal_get_block();
  let val_512 = [b'X'; 512];
  for i in 0..12 {
    hpack_literal_new(&mut big_431_block, format!("x-b-{i}").as_bytes(), &val_512);
  }
  let body_400 = Bytes::from(vec![b'B'; 400]);
  let body_40k = Bytes::from(vec![b'L'; 40_000]);

  let mut sid = 1u32;
  let mut sent_frames = 0usize;
  let mut shown = 0usize;
  let mut max_app_at_once = 0usize;
  let mut max_heads_in_slots = 0usize;
  let mut max_answers_waiting = 0usize;
  let mut max_batch = 0usize;
  let mut ended_err: Option<ErrorKind> = None;

  if matches!(attack, NonReaderAttack::Padding) {
    let s1 = StreamId::new(1).expect("s1");
    let w = raw_headers_frame(s1, &post_block, false, true);
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(_) = item {
          shown += 1;
        }
      })
      .expect("padding post");
    let mut left = 65_534usize;
    while left > 0 {
      let n = left.min(16_384);
      let hdr =
        FrameHeader::new(n as u32, FrameType::Data, h2_proto::frame::Flags::EMPTY, s1).expect("dh");
      let mut df = vec![b'p'; FRAME_HEADER_LEN + n];
      encode_header(hdr, &mut df[..FRAME_HEADER_LEN]).expect("enc");
      engine.receive(t0, &df, |_| {}).expect("fill window");
      left -= n;
    }
  }

  let mut chunk = Vec::with_capacity(8_192);
  let mut new_keys: Vec<StreamKey> = Vec::with_capacity(128);
  let mut seq = 0u64;

  while sent_frames < total_frames && !matches!(engine.stage(), Stage::Closing | Stage::Closed) {
    chunk.clear();
    new_keys.clear();
    for _ in 0..100 {
      match attack {
        NonReaderAttack::Padding => {
          let s1 = StreamId::new(1).expect("s1");
          chunk.extend_from_slice(&raw_padded_data_frame(s1, &[], 0, false));
          sent_frames += 1;
        }
        NonReaderAttack::Auto431 => {
          let s = StreamId::new(sid).expect("sid");
          sid += 2;
          chunk.extend_from_slice(&raw_headers_frame(s, &big_431_block, true, true));
          sent_frames += 1;
        }
        NonReaderAttack::Mixed => {
          let s = StreamId::new(sid).expect("sid");
          sid += 2;
          seq += 1;
          chunk.extend_from_slice(&raw_headers_frame(s, &get_block, true, true));
          chunk.extend_from_slice(&raw_ping(seq.to_be_bytes(), false));
          chunk.extend_from_slice(&raw_settings_empty(false));
          sent_frames += 3;
        }
        NonReaderAttack::Rapid => {
          let s = StreamId::new(sid).expect("sid");
          sid += 2;
          chunk.extend_from_slice(&raw_headers_frame(s, &get_block, true, true));
          chunk.extend_from_slice(&raw_rst_stream(s, H2Error::Cancel));
          sent_frames += 2;
        }
        NonReaderAttack::Refused => {
          let s = StreamId::new(sid).expect("sid");
          let send_rst = sid < 256;
          sid += 2;
          chunk.extend_from_slice(&raw_headers_frame(s, &get_block, true, true));
          sent_frames += 1;
          if send_rst {
            chunk.extend_from_slice(&raw_rst_stream(s, H2Error::Cancel));
            sent_frames += 1;
          }
        }
        NonReaderAttack::Body400
        | NonReaderAttack::Large40k
        | NonReaderAttack::Bare
        | NonReaderAttack::Trailers
        | NonReaderAttack::Interims
        | NonReaderAttack::Streaming => {
          let s = StreamId::new(sid).expect("sid");
          sid += 2;
          chunk.extend_from_slice(&raw_headers_frame(s, &get_block, true, true));
          sent_frames += 1;
        }
      }
    }

    let recv_res = engine.receive(t0, &chunk, |item| {
      if let Inbound::Request(r) = item {
        shown += 1;
        new_keys.push(r.key());
      }
    });

    let app_now = engine
      .streams
      .iter()
      .filter(|(_, s)| !s.flag(FLAG_RELEASED) && !s.flag(FLAG_INTERNAL_SLOT) && !s.is_complete())
      .count();
    max_app_at_once = max_app_at_once.max(app_now);

    for &k in &new_keys {
      match attack {
        NonReaderAttack::Body400 => {
          if engine
            .respond(
              t0,
              k,
              ResponseHead::new(StatusCode::OK),
              BodyLength::Exact(400),
              false,
            )
            .is_ok()
          {
            let _ = engine.send(t0, k, body_400.clone());
            let _ = engine.finish(t0, k, None);
            engine.release(t0, k);
          }
        }
        NonReaderAttack::Large40k => {
          if engine
            .respond(
              t0,
              k,
              ResponseHead::new(StatusCode::OK),
              BodyLength::Exact(40_000),
              false,
            )
            .is_ok()
          {
            let _ = engine.send(t0, k, body_40k.clone());
            let _ = engine.finish(t0, k, None);
            engine.release(t0, k);
          }
        }
        NonReaderAttack::Bare | NonReaderAttack::Mixed => {
          let _ = engine.respond(
            t0,
            k,
            ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          );
          engine.release(t0, k);
        }
        NonReaderAttack::Trailers => {
          if engine
            .respond(
              t0,
              k,
              ResponseHead::new(StatusCode::OK),
              BodyLength::Unknown,
              false,
            )
            .is_ok()
          {
            let mut tr = Fields::new();
            tr.append("x-tr", b"1").expect("tr");
            let _ = engine.finish(t0, k, Some(tr));
            engine.release(t0, k);
          }
        }
        NonReaderAttack::Interims => {
          let _ = engine.inform(k, &ResponseHead::new(StatusCode::EARLY_HINTS));
          let _ = engine.respond(
            t0,
            k,
            ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          );
          engine.release(t0, k);
        }
        NonReaderAttack::Streaming => {
          if engine
            .respond(
              t0,
              k,
              ResponseHead::new(StatusCode::OK),
              BodyLength::Unknown,
              false,
            )
            .is_ok()
          {
            let _ = engine.send(t0, k, body_400.clone());
          }
        }
        NonReaderAttack::Rapid
        | NonReaderAttack::Refused
        | NonReaderAttack::Padding
        | NonReaderAttack::Auto431 => {}
      }
    }

    engine.fill(t0);
    max_batch = max_batch.max(engine.outbound().len());

    let heads_in_slots = engine
      .streams
      .iter()
      .filter(|(_, s)| s.has_pending_head())
      .count();
    let answers_waiting = engine
      .streams
      .iter()
      .filter(|(_, s)| {
        !s.is_terminated()
          && !s.queue.is_empty()
          && matches!(s.send_state, SendState::Body | SendState::Flush)
      })
      .count();
    max_heads_in_slots = max_heads_in_slots.max(heads_in_slots);
    max_answers_waiting = max_answers_waiting.max(answers_waiting);

    if let Err(fault) = recv_res {
      ended_err = Some(fault.kind());
      break;
    }
  }

  let (final_batch, core_frames, goaway_code) = count_core_frames_at_end(&mut engine);
  eprintln!(
    "5.15 {:10} frames_in={:6} shown={:6} app_peak={:3} batch={:6} core_frames={:4} heads_in_slots={:3} answers_wait={:3} end={:?} goaway={:?}",
    attack.name(),
    sent_frames,
    shown,
    max_app_at_once,
    final_batch,
    core_frames,
    max_heads_in_slots,
    max_answers_waiting,
    ended_err,
    goaway_code,
  );

  // Non-reader buffering and slot bounds:
  assert!(
    max_app_at_once <= 128,
    "{}: app held {max_app_at_once} > 128",
    attack.name()
  );
  assert!(
    max_heads_in_slots <= 128,
    "{}: heads in slots {max_heads_in_slots} > 128",
    attack.name()
  );
  assert!(
    max_answers_waiting <= 128,
    "{}: answers waiting {max_answers_waiting} > 128",
    attack.name()
  );
  assert!(
    max_batch <= burst + 16_384 + FRAME_HEADER_LEN,
    "{}: batch {max_batch} exceeded burst + one frame",
    attack.name()
  );
  assert!(
    core_frames <= 1_200,
    "{}: core queued {core_frames} frames > 1,200",
    attack.name()
  );

  match attack {
    NonReaderAttack::Rapid => {
      assert_eq!(shown, 128);
      assert_eq!(ended_err, None);
    }
    NonReaderAttack::Padding => {
      assert_eq!(shown, 1);
      assert!(core_frames <= 100, "padding core frames {core_frames}");
    }
    NonReaderAttack::Auto431 => {
      assert_eq!(shown, 0);
      assert_eq!(goaway_code, Some(H2Error::EnhanceYourCalm.code()));
    }
    _ => {
      assert_eq!(
        goaway_code,
        Some(H2Error::EnhanceYourCalm.code()),
        "{}: expected GOAWAY(ENHANCE_YOUR_CALM)",
        attack.name()
      );
    }
  }
}

/// Runs the 1-octet-every-20s trickle beside each attack and proves the connection ends silently
/// at 30s (`Timeout(Write)`).
fn run_nonreader_trickle(attack: NonReaderAttack) {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_max_concurrent_streams(128)
    .with_write_burst(65_536)
    .with_keep_alive(None)
    .with_timeouts(Timeouts::server().with_write(Some(Duration::from_secs(30))))
    .with_limits(
      ProtoLimits::server()
        .with_max_head_bytes(2_048)
        .with_max_fields(6),
    );
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  let get_block = minimal_get_block();
  let post_block = minimal_post_block();
  let mut big_431_block = minimal_get_block();
  for i in 0..12 {
    hpack_literal_new(
      &mut big_431_block,
      format!("x-b-{i}").as_bytes(),
      &[b'X'; 512],
    );
  }

  // Trigger at least 2 KiB of outbound bytes so the connection `write` clock runs at t0.
  let mut wire = Vec::new();
  match attack {
    NonReaderAttack::Padding => {
      let s1 = StreamId::new(1).expect("s1");
      wire.extend_from_slice(&raw_headers_frame(s1, &post_block, false, true));
      let mut left = 65_534usize;
      while left > 0 {
        let n = left.min(16_384);
        let hdr = FrameHeader::new(n as u32, FrameType::Data, h2_proto::frame::Flags::EMPTY, s1)
          .expect("dh");
        let mut df = vec![b'p'; FRAME_HEADER_LEN + n];
        encode_header(hdr, &mut df[..FRAME_HEADER_LEN]).expect("enc");
        wire.extend_from_slice(&df);
        left -= n;
      }
      for _ in 0..20 {
        wire.extend_from_slice(&raw_padded_data_frame(s1, &[], 0, false));
      }
      // Queue a PING too so outbound definitely exceeds 1 KiB.
      for seq in 1u64..=100 {
        wire.extend_from_slice(&raw_ping(seq.to_be_bytes(), false));
      }
    }
    NonReaderAttack::Rapid => {
      for i in 0u32..128 {
        let s = StreamId::new(1 + i * 2).expect("s");
        wire.extend_from_slice(&raw_headers_frame(s, &get_block, true, true));
        wire.extend_from_slice(&raw_rst_stream(s, H2Error::Cancel));
      }
      for seq in 1u64..=100 {
        wire.extend_from_slice(&raw_ping(seq.to_be_bytes(), false));
      }
    }
    NonReaderAttack::Auto431 => {
      for i in 0u32..200 {
        let s = StreamId::new(1 + i * 2).expect("s");
        wire.extend_from_slice(&raw_headers_frame(s, &big_431_block, true, true));
      }
    }
    _ => {
      for i in 0u32..200 {
        let s = StreamId::new(1 + i * 2).expect("s");
        wire.extend_from_slice(&raw_headers_frame(s, &get_block, true, true));
      }
    }
  }

  let mut keys = Vec::new();
  engine
    .receive(t0, &wire, |item| {
      if let Inbound::Request(r) = item {
        keys.push(r.key());
      }
    })
    .expect("trickle initial recv");
  for &k in &keys {
    if !matches!(attack, NonReaderAttack::Rapid | NonReaderAttack::Padding) {
      let _ = engine.respond(
        t0,
        k,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(400),
        false,
      );
      let _ = engine.send(t0, k, Bytes::from(vec![b'T'; 400]));
      let _ = engine.finish(t0, k, None);
      engine.release(t0, k);
    }
  }
  engine.fill(t0);
  assert!(
    engine.outbound().len() >= 1_024,
    "{} trickle setup needed >= 1 KiB outbound, got {}",
    attack.name(),
    engine.outbound().len()
  );

  // At t0 + 20s: peer reads just 1 octet (< 1 KiB threshold!).
  engine.taken(1).expect("take 1");
  exposed += 1;
  engine.written(t0 + Duration::from_secs(20), exposed, exposed);
  assert_eq!(engine.stage(), Stage::Open);

  // At t0 + 30s: connection write clock ends the connection silently!
  let err = engine
    .handle_deadline(t0 + Duration::from_secs(30), |_| {})
    .expect_err("trickle must end at 30s");
  assert_eq!(
    err.kind(),
    ErrorKind::Timeout(Phase::Write),
    "{}",
    attack.name()
  );
  assert_eq!(engine.stage(), Stage::Closed, "{}", attack.name());
  assert!(engine.outbound().is_empty(), "{}", attack.name());
}

#[test]
fn a_peer_that_asks_and_never_reads() {
  for attack in [
    NonReaderAttack::Body400,
    NonReaderAttack::Large40k,
    NonReaderAttack::Bare,
    NonReaderAttack::Mixed,
    NonReaderAttack::Rapid,
    NonReaderAttack::Refused,
    NonReaderAttack::Padding,
    NonReaderAttack::Auto431,
    NonReaderAttack::Trailers,
    NonReaderAttack::Interims,
    NonReaderAttack::Streaming,
  ] {
    run_nonreader_attack(attack, 60_000);
    run_nonreader_trickle(attack);
  }
}

// =========================================================================
// 3. the_number_of_slots
// =========================================================================

#[test]
fn the_number_of_slots() {
  let t0 = Instant::now();
  let burst = 16_384;
  let opts = Options::server()
    .with_max_concurrent_streams(128)
    .with_write_burst(burst)
    .with_keep_alive(None);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let cap_target = slots_at_most(&opts);
  assert_eq!(cap_target, 256);
  engine.reserve_for_slots(cap_target).expect("reserve");

  let caps_streams = engine.streams.capacities();
  let caps_sched = engine.scheduler.capacities();
  let cap_owing = engine.owing.capacity();
  let cap_hungry = engine.hungry.capacity();
  let cap_ended = engine.ended.capacity();
  let cap_discards = engine.round_discards.capacity();
  let cap_attaches = engine.round_attaches.capacity();
  let cap_pending = engine.pending_failures.capacity();
  let cap_early = engine.early_priorities.capacity();

  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  let get_block = minimal_get_block();

  // 1. Open 128 handlers that are reset by peer and NEVER released.
  //    Also fill the outbound batch to `>= burst` using pings so resets wait in slots.
  let mut sid = 1u32;
  let mut handlers = 0usize;
  for _ in 0..128 {
    let s = StreamId::new(sid).expect("s");
    sid += 2;
    let mut w = raw_headers_frame(s, &get_block, true, true);
    w.extend_from_slice(&raw_rst_stream(s, H2Error::Cancel));
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(_) = item {
          handlers += 1;
        }
      })
      .expect("open rapid");
  }
  assert_eq!(handlers, 128);
  assert_eq!(engine.streams.len(), 128);

  // Fill outbound batch to `>= burst` with PINGs (each PING ACK is 17 bytes -> 1,000 PINGs = 17 KiB).
  let mut ping_wire = Vec::new();
  for i in 1u64..=1_000 {
    ping_wire.extend_from_slice(&raw_ping(i.to_be_bytes(), false));
  }
  engine.receive(t0, &ping_wire, |_| {}).expect("fill pings");
  assert!(engine.outbound().len() >= burst);

  // 2. Now send 500 refused GETs into the full batch!
  //    Exactly 128 get refused slots (bringing total slots to 256 == `slots_at_most(&opts)`),
  //    and NOT ONE MORE: the remaining 372 are refused directly by `core`.
  for _ in 0..500 {
    let s = StreamId::new(sid).expect("s");
    sid += 2;
    let w = raw_headers_frame(s, &get_block, true, true);
    let _ = engine.receive(t0, &w, |_| panic!("refused request shown to app"));
    assert!(
      engine.streams.len() <= cap_target,
      "slots {} exceeded slots_at_most {}",
      engine.streams.len(),
      cap_target
    );
    assert_eq!(engine.counted_streams, engine.slow_counted_streams());
  }
  assert_eq!(
    engine.streams.len(),
    cap_target,
    "worst case must hit exactly slots_at_most (256)"
  );

  // After `reserve_for_slots(slots_at_most(&opts))`, NONE of the per-slot tables grew!
  assert_eq!(engine.streams.capacities(), caps_streams);
  assert_eq!(engine.scheduler.capacities(), caps_sched);
  assert_eq!(engine.owing.capacity(), cap_owing);
  assert_eq!(engine.hungry.capacity(), cap_hungry);
  assert_eq!(engine.ended.capacity(), cap_ended);
  assert_eq!(engine.round_discards.capacity(), cap_discards);
  assert_eq!(engine.round_attaches.capacity(), cap_attaches);
  assert_eq!(engine.pending_failures.capacity(), cap_pending);
  assert_eq!(engine.early_priorities.capacity(), cap_early);
}

// =========================================================================
// 4. settings_floods (1,000,000 15-octet SETTINGS frames, 128 streams)
// =========================================================================

#[test]
fn settings_floods() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_max_concurrent_streams(128)
    .with_keep_alive(None);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  // Open 128 streams with queued response octets so window changes walk them.
  let get_block = minimal_get_block();
  let mut keys = Vec::with_capacity(128);
  let mut open_wire = Vec::new();
  for i in 0u32..128 {
    let sid = StreamId::new(1 + i * 2).expect("sid");
    open_wire.extend_from_slice(&raw_headers_frame(sid, &get_block, true, true));
  }
  engine
    .receive(t0, &open_wire, |item| {
      if let Inbound::Request(r) = item {
        keys.push(r.key());
      }
    })
    .expect("open 128");
  for &k in &keys {
    let _ = engine
      .respond(
        t0,
        k,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(1_024),
        false,
      )
      .expect("resp");
    let _ = engine
      .send(t0, k, Bytes::from(vec![b'S'; 1_024]))
      .expect("send");
  }
  let _ = take_and_write(&mut engine, t0, &mut exposed);

  // Build one chunk of 500 15-octet SETTINGS frames (9 hdr + 6 INITIAL_WINDOW_SIZE = 15 octets),
  // alternating window values so every single frame changes `initial_window_size`.
  let f_a = raw_settings(&[Setting::new(SETTING_INITIAL_WINDOW_SIZE, 32_768)]);
  let f_b = raw_settings(&[Setting::new(SETTING_INITIAL_WINDOW_SIZE, 65_535)]);
  assert_eq!(f_a.len(), 15);
  assert_eq!(f_b.len(), 15);
  let mut chunk = Vec::with_capacity(500 * 15);
  for i in 0..500 {
    chunk.extend_from_slice(if (i & 1) == 0 { &f_a } else { &f_b });
  }

  let walks_before = engine.settings_walks;
  let mut receive_calls = 0usize;
  let mut sent = 0usize;
  while sent < 1_000_000 {
    engine.receive(t0, &chunk, |_| {}).expect("settings flood");
    receive_calls += 1;
    sent += 500;
    // Drain SETTINGS ACKs so peer does not hit owed-reply cap during the 1M flood.
    let _ = take_and_write(&mut engine, t0, &mut exposed);
  }
  let walks = engine.settings_walks - walks_before;
  assert_eq!(sent, 1_000_000);
  assert_eq!(receive_calls, 2_000);
  assert!(
    walks <= receive_calls,
    "rule 3 violated: {walks} stream walks across {receive_calls} receive calls"
  );
  for k in keys {
    engine.release(t0, k);
  }
}

// =========================================================================
// 5. server_a_core_that_stops_short (`bite` hook)
// =========================================================================

#[test]
fn server_a_core_that_stops_short() {
  let t0 = Instant::now();
  let opts = Options::server().with_limits(
    ProtoLimits::server()
      .with_max_head_bytes(2_048)
      .with_max_fields(6),
  );

  #[derive(Debug, Eq, PartialEq)]
  struct BiteRun {
    body: Vec<u8>,
    trailers: Vec<(String, Vec<u8>)>,
    saw_two: bool,
  }

  // Record valid client wire: POST with body + trailers, GET, and a 431 request.
  let run_with_bite = |bite: Option<usize>| -> BiteRun {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let post_hdrs = [
      (b":method".to_vec(), b"POST".to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/bite".to_vec()),
    ];
    let _s1 = client
      .send_request(
        &post_hdrs,
        b"chunked-body-payload",
        Some(&[("x-tr", "val")]),
      )
      .expect("s1");
    let _s3 = client.send_get("/two", &[]);
    let mut wire = client.take_tx();
    // Append a 431 request on stream 5.
    let mut b431 = minimal_get_block();
    for i in 0..12 {
      hpack_literal_new(&mut b431, format!("x-l-{i}").as_bytes(), &[b'Z'; 512]);
    }
    wire.extend_from_slice(&raw_headers_frame(
      StreamId::new(5).expect("s5"),
      &b431,
      true,
      true,
    ));

    engine.bite = bite;
    let mut body = Vec::new();
    let mut trailers = Vec::new();
    let mut saw_two = false;
    engine
      .receive(t0, &wire, |item| match item {
        Inbound::Request(mut r) => {
          if r.head().is_some_and(|h| h.path() == "/two") {
            saw_two = true;
          }
        }
        Inbound::Data(d) => {
          assert_eq!(&wire[d.place()], d.payload());
          body.extend_from_slice(d.payload());
        }
        Inbound::Trailers(mut t) => {
          for f in t.fields().expect("tr").iter() {
            trailers.push((f.name().to_string(), f.value().to_vec()));
          }
        }
        _ => {}
      })
      .expect("bite recv");
    BiteRun {
      body,
      trailers,
      saw_two,
    }
  };

  let baseline = run_with_bite(None);
  assert_eq!(baseline.body, b"chunked-body-payload");
  assert_eq!(baseline.trailers, [("x-tr".to_string(), b"val".to_vec())]);
  assert!(baseline.saw_two);
  for bite in [Some(1), Some(7), Some(64)] {
    assert_eq!(run_with_bite(bite), baseline, "bite={bite:?} diverged");
  }

  // `bite = Some(0)` makes zero progress -> connection fails with Internal (never hangs).
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);
  engine.bite = Some(0);
  let req = raw_headers_frame(
    StreamId::new(1).expect("s1"),
    &minimal_get_block(),
    true,
    true,
  );
  let err = engine
    .receive(t0, &req, |_| {})
    .expect_err("bite 0 must fail");
  assert_eq!(err.kind(), ErrorKind::Internal);
  assert_eq!(engine.stage(), Stage::Closing);
}

// =========================================================================
// 6. server_a_core_that_is_full (`busy(WouldBlock)` hook)
// =========================================================================

#[test]
fn server_a_core_that_is_full() {
  let t0 = Instant::now();
  let opts = Options::server().with_limits(
    ProtoLimits::server()
      .with_max_head_bytes(2_048)
      .with_max_fields(6),
  );
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  // 1. `inform(100)`, `inform(103)`, `respond`, `send_trailers`, credit, and `reset` all survive
  //    `WouldBlock` and complete once the core has room.
  let post_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/busy".to_vec()),
    (b"expect".to_vec(), b"100-continue".to_vec()),
  ];
  let s1 = client.send_request_head(&post_hdrs, false).expect("s1");
  let w = client.take_tx();
  let mut k1 = None;
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        k1 = Some(r.key());
      }
    })
    .expect("recv s1");
  let k1 = k1.expect("k1");

  // `WouldBlock` on `inform(103)` drops it (+1 interim_dropped); on `inform(100)` remembers it.
  engine.busy = Some((2, h2_proto::Error::WouldBlock));
  assert_eq!(
    engine.inform(k1, &ResponseHead::new(StatusCode::EARLY_HINTS)),
    Ok(())
  );
  assert_eq!(engine.stats().interim_dropped(), 1);
  assert_eq!(
    engine.inform(k1, &ResponseHead::new(StatusCode::CONTINUE)),
    Ok(())
  );
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  assert_eq!(client.streams.get(&s1).expect("s1").interims.len(), 1);
  assert_eq!(
    client.streams.get(&s1).expect("s1").interims[0][0].value,
    b"100"
  );

  // `WouldBlock` on `respond`, then on `send_trailers`.
  engine.busy = Some((1, h2_proto::Error::WouldBlock));
  assert_eq!(
    engine.respond(
      t0,
      k1,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    ),
    Ok(BodyRule::Send)
  );
  let _ = engine
    .send(t0, k1, Bytes::from(b"ok".to_vec()))
    .expect("send");
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);

  let mut tr = Fields::new();
  tr.append("x-end", b"yes").expect("tr");
  engine.finish(t0, k1, Some(tr)).expect("finish");
  engine.busy = Some((1, h2_proto::Error::WouldBlock));
  engine.fill(t0);
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  let st = client.streams.get(&s1).expect("s1");
  assert_eq!(st.data, b"ok");
  assert!(st.trailers_complete);

  // `WouldBlock` on `release_data` credit and `reset_stream`.
  client
    .send_data_chunk(s1, b"body-credit", false)
    .expect("d");
  let wd = client.take_tx();
  engine.receive(t0, &wd, |_| {}).expect("recv d");
  engine.busy = Some((1, h2_proto::Error::WouldBlock));
  engine.consumed(t0, k1, 11, true);
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);

  engine.busy = Some((1, h2_proto::Error::WouldBlock));
  engine.reset(t0, k1, Reason::InternalError);
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  assert_eq!(
    client.streams.get(&s1).and_then(|s| s.reset_code),
    Some(H2Error::InternalError)
  );
  engine.release(t0, k1);

  // `WouldBlock` on a 431 auto-answer.
  let s_431 = client
    .send_request_head(
      &[
        (b":method".to_vec(), b"GET".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"a.example".to_vec()),
        (b":path".to_vec(), b"/431".to_vec()),
        (b"x-1".to_vec(), b"a".to_vec()),
        (b"x-2".to_vec(), b"b".to_vec()),
        (b"x-3".to_vec(), b"c".to_vec()),
      ],
      true,
    )
    .expect("s_431");
  let w431 = client.take_tx();
  engine.busy = Some((1, h2_proto::Error::WouldBlock));
  engine
    .receive(t0, &w431, |_| panic!("app must not see 431"))
    .expect("recv 431");
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  assert_eq!(
    client.streams.get(&s_431).expect("431").headers[0].value,
    b"431"
  );

  // `WouldBlock` on `begin_graceful_shutdown` and `finish_graceful_shutdown`.
  engine.busy = Some((1, h2_proto::Error::WouldBlock));
  engine.shutdown(t0);
  assert_eq!(engine.stage(), Stage::Draining);
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  assert!(!client.goaways_received.is_empty());

  engine.busy = Some((1, h2_proto::Error::WouldBlock));
  engine
    .handle_deadline(t0 + Duration::from_secs(30), |_| {})
    .expect("drain");
  assert_eq!(engine.stage(), Stage::Closing);
  flush_to_client(
    &mut engine,
    &mut client,
    t0 + Duration::from_secs(30),
    &mut exposed,
  );
  assert_eq!(engine.stage(), Stage::Closed);
}

// =========================================================================
// 7. server_without_memory & server_a_core_without_memory
// =========================================================================

#[test]
fn server_without_memory() {
  let _guard = memory::AllowOnDrop;
  let t0 = Instant::now();
  let opts = Options::server().with_keep_alive(None);

  // Pre-record client wire for handshake + POST with body + GET.
  let mut client = ClientPeer::new();
  let hs_wire = client.take_tx();
  let mut twin = Engine::<Server, Bytes>::new(&opts, t0).expect("twin");
  let mut twin_exp = 0u64;
  twin.receive(t0, &hs_wire, |_| {}).expect("twin hs");
  flush_to_client(&mut twin, &mut client, t0, &mut twin_exp);
  let ack_wire = client.take_tx();
  twin.receive(t0, &ack_wire, |_| {}).expect("twin ack");

  let post_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/oom".to_vec()),
  ];
  let _ = client
    .send_request(&post_hdrs, b"oom-body", None)
    .expect("post");
  let _ = client.send_get("/oom2", &[]);
  let req_wire = client.take_tx();

  for n in 0..=80 {
    memory::refuse_after(n);
    let Ok(mut engine) = Engine::<Server, Bytes>::new(&opts, t0) else {
      memory::allow_all();
      continue;
    };
    let mut exposed = 0u64;
    let _ = take_and_write(&mut engine, t0, &mut exposed);
    let _ = engine.receive(t0, &hs_wire, |_| {});
    let _ = take_and_write(&mut engine, t0, &mut exposed);
    let _ = engine.receive(t0, &ack_wire, |_| {});
    let mut keys = Vec::new();
    let _ = engine.receive(t0, &req_wire, |item| {
      if let Inbound::Request(r) = item {
        keys.push(r.key());
      }
    });
    for &k in &keys {
      if engine
        .respond(
          t0,
          k,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(5),
          false,
        )
        .is_ok()
      {
        let _ = engine.send(t0, k, Bytes::from(b"hello".to_vec()));
        let _ = engine.finish(t0, k, None);
      }
      engine.fill(t0);
      let _ = take_and_write(&mut engine, t0, &mut exposed);
      engine.release(t0, k);
    }
    engine.shutdown(t0);
    let _ = engine.handle_deadline(t0 + Duration::from_secs(30), |_| {});
    engine.abort(|_| {});
    assert_eq!(engine.stage(), Stage::Closed);
    assert!(engine.outbound().is_empty());
    memory::allow_all();
  }
}

#[test]
fn server_a_core_without_memory() {
  let t0 = Instant::now();
  let opts = Options::server();

  // `Error::NoMemory` from `send_response` resets the stream with
  // INTERNAL_ERROR, fails it with `Internal`, and `respond` returns `Err(SendRefused::Gone)`
  // (NOT `Invalid`), while leaving the connection open for other streams!
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let s1 = client.send_get("/nomem", &[]);
    let s3 = client.send_get("/survivor", &[]);
    let w = client.take_tx();
    let mut keys = Vec::new();
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          keys.push(r.key());
        }
      })
      .expect("recv");
    let (k1, k3) = (keys[0], keys[1]);

    engine.busy = Some((1, h2_proto::Error::NoMemory));
    assert_eq!(
      engine.respond(
        t0,
        k1,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      ),
      Err(SendRefused::Gone),
      "NoMemory from send_response must return Gone, not Invalid"
    );

    let mut saw_internal = false;
    engine
      .handle_deadline(t0, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k1
        {
          assert_eq!(f.fault().kind(), ErrorKind::Internal);
          assert_eq!(f.fault().retry_class(), RetryClass::Unknown);
          saw_internal = true;
        }
      })
      .expect("dl");
    assert!(saw_internal);
    engine.release(t0, k1);

    // Stream 3 survives on the open connection.
    assert_eq!(
      engine.respond(
        t0,
        k3,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      ),
      Ok(BodyRule::Send)
    );
    engine.release(t0, k3);
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert_eq!(
      client.streams.get(&s1).and_then(|s| s.reset_code),
      Some(H2Error::InternalError)
    );
    assert!(
      client
        .streams
        .get(&s3)
        .is_some_and(|s| s.headers_end_stream)
    );
    assert_eq!(engine.stage(), Stage::Open);
  }

  // `Error::NoMemory` from `begin_graceful_shutdown` closes connection silently with `Internal`.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);
    engine.busy = Some((1, h2_proto::Error::NoMemory));
    engine.shutdown(t0);
    assert_eq!(engine.stage(), Stage::Closed);
    assert!(engine.outbound().is_empty());
    let err = engine.handle_deadline(t0, |_| {}).expect_err("internal");
    assert_eq!(err.kind(), ErrorKind::Internal);
  }
}

// =========================================================================
// 8. server_nothing_secret_is_printed
// =========================================================================

#[test]
fn server_nothing_secret_is_printed() {
  let t0 = Instant::now();
  let secret_host = "top-secret-host-9911.example";
  let secret_path = "/secret-path-8822";
  let secret_name = "x-secret-hdr-7733";
  let secret_val = "bearer-secret-6644";
  let secret_body = "super-secret-body-5555";

  let check_redacted = |label: &str, text: &str| {
    for needle in [
      secret_host,
      secret_path,
      secret_name,
      secret_val,
      secret_body,
    ] {
      assert!(
        !text.contains(needle),
        "{label} leaked secret {needle:?} in Debug output: {text}"
      );
    }
  };

  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  let hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), secret_host.as_bytes().to_vec()),
    (b":path".to_vec(), secret_path.as_bytes().to_vec()),
    (
      secret_name.as_bytes().to_vec(),
      secret_val.as_bytes().to_vec(),
    ),
  ];
  let _ = client
    .send_request(&hdrs, secret_body.as_bytes(), None)
    .expect("req");
  let wire = client.take_tx();

  let mut key = None;
  engine
    .receive(t0, &wire, |item| {
      check_redacted("Inbound", &format!("{item:?}"));
      if let Inbound::Request(r) = item {
        check_redacted("InboundRequest", &format!("{r:?}"));
        key = Some(r.key());
      }
    })
    .expect("recv");
  check_redacted("Engine<Server>", &format!("{engine:?}"));
  check_redacted("BodyRule", &format!("{:?}", BodyRule::Send));

  let key = key.expect("key");
  let mut resp = ResponseHead::new(StatusCode::OK);
  resp
    .fields_mut()
    .append(secret_name, secret_val.as_bytes())
    .expect("resp field");
  let _ = engine
    .respond(
      t0,
      key,
      resp,
      BodyLength::Exact(secret_body.len() as u64),
      false,
    )
    .expect("respond");
  let _ = engine
    .send(t0, key, Bytes::copy_from_slice(secret_body.as_bytes()))
    .expect("send");
  engine.finish(t0, key, None).expect("finish");
  check_redacted("Engine<Server> after respond", &format!("{engine:?}"));

  engine.release(t0, key);
}

#[test]
fn server_send_enqueue_failure_arms_request_head_clock_on_partial_frame() {
  let t0 = Instant::now();
  let opts = Options::server().with_timeouts(
    Timeouts::server()
      .with_request_head(Some(Duration::from_secs(5)))
      .with_write(Some(Duration::from_secs(30)))
      .with_idle(None),
  );
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  let hdrs = [
    (b":method".to_vec(), b"GET".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"example.com".to_vec()),
    (b":path".to_vec(), b"/".to_vec()),
  ];
  let _ = client.send_request(&hdrs, b"", None).expect("req");
  let wire = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &wire, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("recv req");
  let key = key.expect("key");

  let _ = engine
    .respond(
      t0,
      key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    )
    .expect("respond");
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);

  // Feed a partial next frame header while stream 1 is still active: `inbound_state` is
  // `InFrame`, but `request_head` does not run while an open stream exists.
  let partial_ping = raw_ping([1, 2, 3, 4, 5, 6, 7, 8], false);
  engine
    .receive(t0, &partial_ping[..4], |_| {})
    .expect("recv partial frame");
  assert!(
    !engine.request_head.runs(),
    "request_head must stay stopped while stream 1 is active"
  );

  // Enqueue failure resets the last active server stream; post-settlement clock refresh must
  // immediately arm `request_head` for the partial frame.
  engine.out.fail_next_push = true;
  assert_eq!(
    engine.send(t0, key, Bytes::from(vec![b'x'; 16])),
    Err(SendRefused::Gone)
  );
  assert!(
    engine.request_head.runs(),
    "resetting the last active server stream on send enqueue failure must arm request_head"
  );

  let mut saw_failed = false;
  engine
    .handle_deadline(t0, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == key
      {
        saw_failed = true;
      }
    })
    .expect("drain stream failure at t0");
  assert!(saw_failed);

  let err = engine
    .handle_deadline(t0 + Duration::from_secs(5), |_| {})
    .expect_err("armed request_head deadline must fire at t0+5s");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
  engine.release(t0 + Duration::from_secs(5), key);
}

/// Opens `count` streams from `first` on in one read, answers each with the chunks of `body`, and
/// lets the transport take everything.
fn serve(
  engine: &mut Engine<Server, Bytes>,
  now: Instant,
  exposed: &mut u64,
  first: u32,
  count: u32,
  body: &[Bytes],
) {
  let mut wire = Vec::new();
  for n in 0..count {
    let sid = StreamId::new(first + 2 * n).expect("sid");
    wire.extend_from_slice(&raw_headers_frame(sid, &minimal_get_block(), true, true));
  }
  let mut keys = Vec::new();
  engine
    .receive(now, &wire, |item| {
      if let Inbound::Request(request) = item {
        keys.push(request.key());
      }
    })
    .expect("requests");
  assert_eq!(keys.len(), count as usize);

  let length = body.iter().map(|chunk| chunk.len() as u64).sum();
  for key in keys {
    let head = ResponseHead::new(StatusCode::OK);
    engine
      .respond(now, key, head, BodyLength::Exact(length), false)
      .expect("respond");
    for chunk in body {
      engine.send(now, key, chunk.clone()).expect("send");
    }
    engine.finish(now, key, None).expect("finish");
    engine.release(now, key);
  }
  loop {
    engine.fill(now);
    if take_and_write(engine, now, exposed).is_empty() {
      break;
    }
  }
  assert!(engine.streams.is_empty());
}

fn open_server(options: &Options, now: Instant, exposed: &mut u64) -> Engine<Server, Bytes> {
  let mut engine = Engine::<Server, Bytes>::new(options, now).expect("server");
  raw_handshake(&mut engine, now, exposed);
  engine
}

#[test]
fn small_answers_one_after_another_stay_warm_then_idle_second_shrinks() {
  let t0 = Instant::now();
  let mut exposed = 0;
  let mut engine = open_server(&Options::server(), t0, &mut exposed);
  let body = [Bytes::copy_from_slice(b"ok")];
  let mut last = t0;
  for n in 0..1_000 {
    last = t0 + Duration::from_millis(u64::from(n));
    serve(&mut engine, last, &mut exposed, 2 * n + 1, 1, &body);
    assert!(
      engine.streams.capacities().0 > 0,
      "request {n} must keep stream table warm during active traffic"
    );
    assert!(!engine.tables_shrunk, "request {n}");
  }

  engine
    .handle_deadline(last + SHRINK_IDLE_DELAY, |_| {})
    .expect("idle shrink");
  assert_eq!(engine.streams.capacities(), (0, 0));
  assert!(!engine.has_grown());
  assert!(!engine.shrink.runs());
}

#[test]
fn a_burst_gives_its_memory_back_also_behind_one_more_request() {
  let t0 = Instant::now();
  let mut exposed = 0;
  let mut engine = open_server(&Options::server(), t0, &mut exposed);
  let body = [Bytes::copy_from_slice(b"ok")];
  serve(&mut engine, t0, &mut exposed, 1, 100, &body);
  assert!(engine.has_grown() && engine.shrink.runs());

  // This one alone would need no memory that stays.
  let t1 = t0 + SHRINK_IDLE_DELAY / 2;
  serve(&mut engine, t1, &mut exposed, 201, 1, &body);
  engine
    .handle_deadline(t0 + SHRINK_IDLE_DELAY, |_| {})
    .expect("less than a second of quiet");
  assert!(engine.has_grown() && engine.shrink.runs());

  let t2 = t1 + SHRINK_IDLE_DELAY;
  assert!(engine.deadline().is_some_and(|deadline| deadline <= t2));
  engine
    .handle_deadline(t2, |_| {})
    .expect("a second of quiet");
  assert!(!engine.has_grown());
  assert!(!engine.shrink.runs());
}

/// Nothing gives the batch of the outbound octets back while answers that fill it follow one
/// another, or each of them would allocate it anew.
#[test]
fn large_answers_one_after_another_keep_the_batch() {
  let t0 = Instant::now();
  let mut exposed = 0;
  let mut engine = open_server(&Options::server(), t0, &mut exposed);
  let mut windows = raw_settings(&[Setting::new(SETTING_INITIAL_WINDOW_SIZE, 1 << 20)]);
  windows.extend_from_slice(&raw_window_update(StreamId::ZERO, 1 << 24));
  engine.receive(t0, &windows, |_| {}).expect("windows");

  let body = vec![Bytes::from(vec![b'x'; 2_048]); 40];
  for n in 0..20 {
    serve(&mut engine, t0, &mut exposed, 2 * n + 1, 1, &body);
    assert!(engine.out.is_large(0), "answer {n}");
  }

  engine
    .handle_deadline(t0 + SHRINK_IDLE_DELAY, |_| {})
    .expect("a second of quiet");
  assert!(!engine.has_grown());
}

/// What cannot be given back does not start the clock again.
#[test]
fn a_table_that_stays_full_starts_one_shrink_clock() {
  let t0 = Instant::now();
  let mut exposed = 0;
  let mut engine = open_server(&Options::server(), t0, &mut exposed);
  let mut updates = Vec::new();
  for n in 0..40 {
    let sid = StreamId::new(1_001 + 2 * n).expect("sid");
    updates.extend_from_slice(&raw_priority_update(sid, b"u=1"));
  }
  engine.receive(t0, &updates, |_| {}).expect("updates");
  serve(
    &mut engine,
    t0,
    &mut exposed,
    1,
    1,
    &[Bytes::copy_from_slice(b"ok")],
  );
  assert!(engine.shrink.runs());

  for seconds in 1..4 {
    engine
      .handle_deadline(t0 + seconds * SHRINK_IDLE_DELAY, |_| {})
      .expect("quiet");
    assert_eq!(engine.early_priorities.len(), 40);
    assert!(engine.early_priorities.is_over(0));
    assert!(!engine.shrink.runs(), "after {seconds} s");
  }
}

// RFC 9110 §6.6.1: an origin server without a clock MUST NOT generate a Date
// header field.
#[test]
fn server_without_date_omits_date_header() {
  const DATE: [u8; 29] = *b"Thu, 01 Jan 1970 00:00:00 GMT";

  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  // Without set_date, the response head omits `date`.
  let sid1 = client.send_get("/no-date", &[]);
  let wire1 = client.take_tx();
  let mut key1 = None;
  engine
    .receive(t0, &wire1, |item| {
      if let Inbound::Request(r) = item {
        key1 = Some(r.key());
      }
    })
    .expect("recv req 1");
  let key1 = key1.expect("key 1");
  let _ = engine
    .respond(
      t0,
      key1,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .expect("respond 1");
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  engine.release(t0, key1);

  let s1 = client.streams.get(&sid1).expect("stream 1");
  assert!(s1.headers_complete);
  assert!(
    !s1.headers.iter().any(|f| f.name == b"date"),
    "server without clock must omit date header: {:?}",
    s1.headers
  );

  // Control: calling set_date emits `date` on subsequent responses.
  engine.set_date(DATE);
  let sid2 = client.send_get("/with-date", &[]);
  let wire2 = client.take_tx();
  let mut key2 = None;
  engine
    .receive(t0, &wire2, |item| {
      if let Inbound::Request(r) = item {
        key2 = Some(r.key());
      }
    })
    .expect("recv req 2");
  let key2 = key2.expect("key 2");
  let _ = engine
    .respond(
      t0,
      key2,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .expect("respond 2");
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  engine.release(t0, key2);

  let s2 = client.streams.get(&sid2).expect("stream 2");
  assert!(s2.headers_complete);
  assert!(
    s2.headers
      .iter()
      .any(|f| f.name == b"date" && f.value == DATE),
    "server with clock must emit date header: {:?}",
    s2.headers
  );
}
