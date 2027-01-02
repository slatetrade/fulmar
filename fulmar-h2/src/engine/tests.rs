//! Unit, hook, OOM, redaction, size, and property tests for `fulmar_h2::engine`.

#[path = "../../tests/peer/mod.rs"]
pub(super) mod peer;

use crate::{
  KeepAlive, Options, Reason, Scheduling,
  engine::{
    Client, Engine, Fault, Inbound, InvalidHead, RequestSettings, SendRefused, Stage, StreamKey,
    memory, slot::Slot, walk::Walk,
  },
};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, HeadBuilder, Phase, Request, RequestHead, RetryClass,
  Timeouts, Version, Wait, pool::Lane,
};
use h2_proto::{
  CLIENT_CONNECTION_PREFACE, FRAME_HEADER_LEN, H2Error, StreamId,
  frame::{Flags, FrameHeader, FrameType, encode_header},
};
use http_semantics::priority::Priority;
use peer::{Peer, raw_ping};
use proptest::prelude::*;
use std::{
  alloc::Global,
  io::IoSlice,
  num::NonZeroUsize,
  time::{Duration, Instant},
};

fn read_out<B: AsRef<[u8]>>(engine: &Engine<Client, B>) -> Vec<u8> {
  let mut buf = Vec::with_capacity(engine.outbound().len());
  let mut slices = [IoSlice::new(&[]); 64];
  let n = engine.outbound().slices(&mut slices);
  for s in &slices[..n] {
    buf.extend_from_slice(s);
  }
  buf
}

fn take_and_write<B: AsRef<[u8]>>(
  engine: &mut Engine<Client, B>,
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

fn flush_to_peer(
  engine: &mut Engine<Client, Bytes>,
  peer: &mut Peer,
  now: Instant,
  exposed: &mut u64,
) {
  loop {
    engine.fill(now);
    let bytes = take_and_write(engine, now, exposed);
    if bytes.is_empty() {
      break;
    }
    peer.feed(&bytes).expect("peer feed");
  }
}

fn handshake(engine: &mut Engine<Client, Bytes>, peer: &mut Peer, now: Instant, exposed: &mut u64) {
  flush_to_peer(engine, peer, now, exposed);
  let srv = peer.take_tx();
  engine.receive(now, &srv, |_| {}).expect("handshake recv");
  flush_to_peer(engine, peer, now, exposed);
  let srv2 = peer.take_tx();
  if !srv2.is_empty() {
    engine
      .receive(now, &srv2, |_| {})
      .expect("handshake recv 2");
  }
}

fn get_head(uri: &str) -> RequestHead {
  Request::get(uri).expect("req").into_parts().0
}

fn post_head(uri: &str) -> RequestHead {
  Request::post(uri).expect("req").into_parts().0
}

type HeaderPairs = Vec<(String, Vec<u8>)>;
type InterimList = Vec<(u16, HeaderPairs)>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedOutcome {
  interims: InterimList,
  status: Option<u16>,
  headers: HeaderPairs,
  body: Vec<u8>,
  trailers: Option<HeaderPairs>,
  stopped: bool,
  failed: Option<Fault>,
}

impl RecordedOutcome {
  fn new() -> Self {
    Self {
      interims: Vec::new(),
      status: None,
      headers: Vec::new(),
      body: Vec::new(),
      trailers: None,
      stopped: false,
      failed: None,
    }
  }
}

/// Builds 12 distinct recorded server responses (wire bytes behind the initial handshake) along
/// with whether the request had a body (`end = false`) so the client engine expects matching frames.
fn build_twelve_recorded_answers() -> Vec<(bool, Vec<u8>)> {
  let mut cases: Vec<(bool, Vec<u8>)> = Vec::new();
  let t0 = Instant::now();

  let record = |with_body: bool, script: &dyn Fn(&mut Peer, StreamId)| -> (bool, Vec<u8>) {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);

    let head = if with_body {
      post_head("https://a.example/upload")
    } else {
      get_head("https://a.example/item")
    };
    let len = if with_body {
      BodyLength::Unknown
    } else {
      BodyLength::Exact(0)
    };
    let _k = engine
      .request(t0, head, len, !with_body, RequestSettings::default())
      .expect("req");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let _ = peer.take_tx();

    let sid = StreamId::new(1).expect("sid");
    script(&mut peer, sid);
    let wire = peer.take_tx();
    (with_body, wire)
  };

  // 1. 204 No Content (head with END_STREAM).
  cases.push(record(false, &|p, sid| {
    p.send_response(sid, "204", &[], b"", None);
  }));

  // 2. 200 small body.
  cases.push(record(false, &|p, sid| {
    p.send_response(sid, "200", &[("x-case", "small")], b"hello world", None);
  }));

  // 3. 200 multi-frame body (40 KiB -> 3 DATA frames).
  cases.push(record(false, &|p, sid| {
    let body = vec![b'A'; 40_000];
    p.send_response(sid, "200", &[("content-length", "40000")], &body, None);
  }));

  // 4. 103 Early Hints + 200 + body.
  cases.push(record(false, &|p, sid| {
    p.send_interim(sid, "103", &[("link", "</a.css>; rel=preload")]);
    p.send_response(
      sid,
      "200",
      &[("content-type", "text/html")],
      b"<html>",
      None,
    );
  }));

  // 5. 100 Continue + 103 + 200 + body.
  cases.push(record(true, &|p, sid| {
    p.send_interim(sid, "100", &[]);
    p.send_interim(sid, "103", &[("link", "</b.js>; rel=preload")]);
    p.send_response(sid, "200", &[], b"continued", None);
  }));

  // 6. 200 + body + trailers.
  cases.push(record(false, &|p, sid| {
    p.send_response(
      sid,
      "200",
      &[("content-type", "application/grpc")],
      b"payload-bytes",
      Some(&[("grpc-status", "0"), ("grpc-message", "ok")]),
    );
  }));

  // 7. 200 empty body + trailers.
  cases.push(record(false, &|p, sid| {
    p.send_response(
      sid,
      "200",
      &[("x-empty", "yes")],
      b"",
      Some(&[("x-trailer", "done")]),
    );
  }));

  // 8. 200 with multiple chunks sent separately + empty final DATA(END_STREAM).
  cases.push(record(false, &|p, sid| {
    p.send_response_head(sid, "200", &[("x-stream", "1")]);
    p.send_data_chunk(sid, b"part1-", false).expect("d1");
    p.send_data_chunk(sid, b"part2-", false).expect("d2");
    p.send_data_chunk(sid, b"part3", false).expect("d3");
    p.send_data_chunk(sid, b"", true).expect("d4");
  }));

  // 9. 200 with repeated headers and split cookies.
  cases.push(record(false, &|p, sid| {
    p.send_response(
      sid,
      "200",
      &[
        ("set-cookie", "a=1"),
        ("set-cookie", "b=2"),
        ("x-dup", "one"),
        ("x-dup", "two"),
      ],
      b"cookies-body",
      None,
    );
  }));

  // 10. 404 with body and custom header.
  cases.push(record(false, &|p, sid| {
    p.send_response(sid, "404", &[("x-err", "missing")], b"not found", None);
  }));

  // 11. 200 interleaved with server PING and body chunks.
  cases.push(record(false, &|p, sid| {
    p.send_response_head(sid, "200", &[("x-ping", "mid")]);
    p.send_data_chunk(sid, b"before-ping", false).expect("d1");
    p.send_ping(*b"12345678");
    p.send_data_chunk(sid, b"after-ping", true).expect("d2");
  }));

  // 12. 200 full answer + RST_STREAM(NO_ERROR) on request with body -> Stopped.
  cases.push(record(true, &|p, sid| {
    p.send_response(sid, "200", &[("x-early", "1")], b"early-done", None);
    p.reset(sid, H2Error::NoError);
  }));

  assert_eq!(cases.len(), 12);
  cases
}

// =========================================================================
// 1. a_walk_does_not_depend_on_the_cuts (property)
// =========================================================================

#[derive(Clone, Debug)]
struct GenFrame {
  kind: u8,
  stream_id: u32,
  payload_len: usize,
  cont_lens: Vec<usize>,
}

fn gen_frames_strategy() -> impl Strategy<Value = (u64, Vec<GenFrame>, Vec<usize>)> {
  let frame = (
    0u8..9u8,
    1u32..50u32,
    prop_oneof![Just(0usize), 1usize..64usize, 64usize..512usize],
    prop::collection::vec(prop_oneof![Just(0usize), 1usize..64usize], 0..=3),
  )
    .prop_map(|(kind, sid_raw, payload_len, cont_lens)| GenFrame {
      kind,
      stream_id: (sid_raw * 2) | 1,
      payload_len,
      cont_lens,
    });
  (
    0u64..10_000u64,
    prop::collection::vec(frame, 1..=40),
    prop::collection::vec(1usize..128usize, 1..=64),
  )
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(128))]

  #[test]
  fn a_walk_does_not_depend_on_the_cuts(
    (base_at, frames, cuts) in gen_frames_strategy()
  ) {
    let mut wire = Vec::new();
    wire.extend_from_slice(CLIENT_CONNECTION_PREFACE);
    let mut expected: Vec<(StreamId, u64)> = Vec::new();

    for f in &frames {
      let sid = StreamId::new(f.stream_id).expect("odd sid");
      match f.kind {
        // Header block in 1..=4 frames (HEADERS + 0..=3 CONTINUATIONs).
        0..=3 => {
          let total_parts = 1 + f.cont_lens.len();
          for part_idx in 0..total_parts {
            let is_first = part_idx == 0;
            let is_last = part_idx + 1 == total_parts;
            let len = if is_first {
              f.payload_len
            } else {
              f.cont_lens[part_idx - 1]
            };
            let ftype = if is_first {
              FrameType::Headers
            } else {
              FrameType::Continuation
            };
            let flags = if is_last {
              Flags::from_bits(Flags::END_HEADERS)
            } else {
              Flags::EMPTY
            };
            let hdr = FrameHeader::new(len as u32, ftype, flags, sid).expect("hdr");
            let mut hbuf = [0u8; FRAME_HEADER_LEN];
            encode_header(hdr, &mut hbuf).expect("encode");
            wire.extend_from_slice(&hbuf);
            wire.resize(wire.len() + len, 0xAB);
            if is_last {
              expected.push((sid, base_at + wire.len() as u64));
            }
          }
        }
        // Non-header frames (DATA, SETTINGS, PING, WINDOW_UPDATE, RST_STREAM).
        other => {
          let (ftype, fsid, len) = match other {
            4 => (FrameType::Data, sid, f.payload_len),
            5 => (FrameType::Settings, StreamId::ZERO, 0),
            6 => (FrameType::Ping, StreamId::ZERO, 8),
            7 => (FrameType::WindowUpdate, sid, 4),
            _ => (FrameType::RstStream, sid, 4),
          };
          let hdr = FrameHeader::new(len as u32, ftype, Flags::EMPTY, fsid).expect("hdr");
          let mut hbuf = [0u8; FRAME_HEADER_LEN];
          encode_header(hdr, &mut hbuf).expect("encode");
          wire.extend_from_slice(&hbuf);
          wire.resize(wire.len() + len, 0xCD);
        }
      }
    }

    // 1. Whole stream in one piece (explicitly tests head_end != end of piece when frames follow).
    let mut whole_found = Vec::new();
    let mut w1 = Walk::new(true);
    w1.go(base_at, &wire, |id, pos| whole_found.push((id, pos)));
    prop_assert_eq!(&whole_found, &expected);

    // 2. Octet by octet.
    let mut byte_found = Vec::new();
    let mut w2 = Walk::new(true);
    for (i, b) in wire.iter().enumerate() {
      w2.go(base_at + i as u64, std::slice::from_ref(b), |id, pos| {
        byte_found.push((id, pos));
      });
    }
    prop_assert_eq!(&byte_found, &expected);

    // 3. Random cuts.
    let mut cut_found = Vec::new();
    let mut w3 = Walk::new(true);
    let mut pos = 0usize;
    let mut ci = 0usize;
    while pos < wire.len() {
      let step = cuts[ci % cuts.len()];
      ci += 1;
      let end = (pos + step).min(wire.len());
      w3.go(base_at + pos as u64, &wire[pos..end], |id, end_pos| {
        cut_found.push((id, end_pos));
      });
      pos = end;
    }
    prop_assert_eq!(&cut_found, &expected);
  }
}

// =========================================================================
// 2. a_core_that_stops_short
// =========================================================================

#[test]
fn a_core_that_stops_short() {
  let answers = build_twelve_recorded_answers();
  let t0 = Instant::now();

  for (case_idx, (with_body, wire)) in answers.iter().enumerate() {
    let mut baseline: Option<(RecordedOutcome, i64, Option<i64>)> = None;

    for bite in [None, Some(1), Some(9), Some(10), Some(100)] {
      let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
      let mut peer = Peer::new();
      let mut exposed = 0u64;
      handshake(&mut engine, &mut peer, t0, &mut exposed);

      let head = if *with_body {
        post_head("https://a.example/upload")
      } else {
        get_head("https://a.example/item")
      };
      let len = if *with_body {
        BodyLength::Unknown
      } else {
        BodyLength::Exact(0)
      };
      let key = engine
        .request(t0, head, len, !with_body, RequestSettings::default())
        .expect("req");
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

      engine.bite = bite;
      let mut out = RecordedOutcome::new();
      engine
        .receive(t0, wire, |item| match item {
          Inbound::Interim(mut resp) => {
            let h = resp.head().expect("interim head");
            let fs = h
              .fields()
              .iter()
              .map(|f| (f.name().to_string(), f.value().to_vec()))
              .collect();
            out.interims.push((h.status().code(), fs));
          }
          Inbound::Response(mut resp) => {
            let h = resp.head().expect("resp head");
            out.status = Some(h.status().code());
            out.headers = h
              .fields()
              .iter()
              .map(|f| (f.name().to_string(), f.value().to_vec()))
              .collect();
          }
          Inbound::Data(d) => {
            assert_eq!(d.key(), key);
            assert_eq!(
              &wire[d.place()],
              d.payload(),
              "case {case_idx} bite {bite:?}: place mismatch"
            );
            out.body.extend_from_slice(d.payload());
          }
          Inbound::Trailers(mut tr) => {
            let fs = tr
              .fields()
              .expect("trailers")
              .iter()
              .map(|f| (f.name().to_string(), f.value().to_vec()))
              .collect();
            out.trailers = Some(fs);
          }
          Inbound::Stopped(k) => {
            assert_eq!(k, key);
            out.stopped = true;
          }
          Inbound::Failed(f) => {
            out.failed = Some(f.fault());
          }
          _ => {}
        })
        .expect("receive");

      let conn_win = engine.core.conn_recv_window_available();
      let stream_win = engine
        .core
        .stream(StreamId::new(1).expect("sid"))
        .map(|v| v.recv_window_available());

      if let Some((ref base_out, base_conn, base_stream)) = baseline {
        assert_eq!(&out, base_out, "case {case_idx} bite {bite:?}: outcome");
        assert_eq!(
          conn_win, base_conn,
          "case {case_idx} bite {bite:?}: conn win"
        );
        assert_eq!(
          stream_win, base_stream,
          "case {case_idx} bite {bite:?}: stream win"
        );
      } else {
        baseline = Some((out, conn_win, stream_win));
      }
    }
  }

  // `bite = Some(0)` -> core consumes 0 bytes and emits 0 events -> Internal fault, returns.
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);
  let k = engine
    .request(
      t0,
      get_head("https://a.example/stall"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("req");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  engine.bite = Some(0);
  let mut failed = None;
  let err = engine
    .receive(t0, &answers[1].1, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == k
      {
        failed = Some(f.fault());
      }
    })
    .expect_err("bite=0 must fail with Internal");
  assert_eq!(err.kind(), ErrorKind::Internal);
  assert_eq!(failed.expect("stream failed").kind(), ErrorKind::Internal);
}

// =========================================================================
// 3. a_core_that_is_full
// =========================================================================

#[test]
fn a_core_that_is_full() {
  let t0 = Instant::now();

  for count in [1usize, 2, 5] {
    // 1. Request (`send_request`).
    {
      let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
      let mut peer = Peer::new();
      let mut exposed = 0u64;
      handshake(&mut engine, &mut peer, t0, &mut exposed);

      // Single request with exact `count` WouldBlocks.
      engine.busy = Some((count, h2_proto::Error::WouldBlock));
      let k1 = engine
        .request(
          t0,
          get_head("https://a.example/req1"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("req1");
      assert_eq!(engine.queued(), 1);
      for _ in 1..count {
        engine.written(t0, exposed, exposed);
        assert_eq!(engine.queued(), 1);
      }
      engine.written(t0, exposed, exposed);
      assert_eq!(engine.queued(), 0);

      // Second request behind it goes out in order.
      engine.busy = Some((count, h2_proto::Error::WouldBlock));
      let k2 = engine
        .request(
          t0,
          get_head("https://a.example/req2"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("req2");
      assert_eq!(engine.queued(), 1);
      for _ in 0..count {
        engine.written(t0, exposed, exposed);
      }
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      assert_eq!(engine.queued(), 0);
      assert!(peer.streams.contains_key(&StreamId::new(1).expect("s1")));
      assert!(peer.streams.contains_key(&StreamId::new(3).expect("s3")));
      assert_eq!(
        peer.streams[&StreamId::new(1).expect("s1")]
          .headers
          .iter()
          .find(|f| f.name == b":path")
          .expect("path")
          .value,
        b"/req1"
      );
      assert_eq!(
        peer.streams[&StreamId::new(3).expect("s3")]
          .headers
          .iter()
          .find(|f| f.name == b":path")
          .expect("path")
          .value,
        b"/req2"
      );
      engine.release(t0, k1);
      engine.release(t0, k2);
    }

    // 2. Reset (`reset_stream`).
    {
      let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
      let mut peer = Peer::new();
      let mut exposed = 0u64;
      handshake(&mut engine, &mut peer, t0, &mut exposed);
      let k = engine
        .request(
          t0,
          post_head("https://a.example/rst"),
          BodyLength::Unknown,
          false,
          RequestSettings::default(),
        )
        .expect("req");
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

      engine.busy = Some((count, h2_proto::Error::WouldBlock));
      engine.reset(t0, k, Reason::Cancel);
      for _ in 0..=count {
        engine.written(t0, exposed, exposed);
      }
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      assert_eq!(
        peer.streams[&StreamId::new(1).expect("s1")].reset_code,
        Some(H2Error::Cancel)
      );
      let rst_events = peer
        .events
        .iter()
        .filter(|e| matches!(e, h2_proto::Event::RstStream(_)))
        .count();
      assert_eq!(rst_events, 1);
    }

    // 3. PRIORITY_UPDATE (`send_priority_update`).
    {
      let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
      let mut peer = Peer::new();
      let mut exposed = 0u64;
      handshake(&mut engine, &mut peer, t0, &mut exposed);
      let k = engine
        .request(
          t0,
          get_head("https://a.example/prio"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("req");
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

      engine.busy = Some((count, h2_proto::Error::WouldBlock));
      let p = Priority::new(1, true).expect("prio");
      engine.set_priority(k, p);
      for _ in 0..=count {
        engine.written(t0, exposed, exposed);
      }
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      let prios = &peer.streams[&StreamId::new(1).expect("s1")].priorities;
      assert_eq!(prios.len(), 1);
      assert_eq!(prios[0].urgency(), 1);
      assert!(prios[0].incremental());
    }

    // 4. PING (`send_ping`).
    {
      let opts = Options::client()
        .with_keep_alive(Some(
          KeepAlive::new(Duration::from_secs(10))
            .with_timeout(Duration::from_secs(5))
            .with_while_idle(true),
        ))
        .with_timeouts(Timeouts::client().with_idle(None));
      let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
      let mut peer = Peer::new();
      let mut exposed = 0u64;
      handshake(&mut engine, &mut peer, t0, &mut exposed);

      engine.busy = Some((count, h2_proto::Error::WouldBlock));
      let t1 = t0 + Duration::from_secs(10);
      engine.handle_deadline(t1, |_| {}).expect("ka");
      for _ in 0..=count {
        engine.written(t1, exposed, exposed);
      }
      flush_to_peer(&mut engine, &mut peer, t1, &mut exposed);
      let client_pings = peer
        .pings_received
        .iter()
        .filter(|(_, is_ack)| !*is_ack)
        .count();
      assert_eq!(client_pings, 1);
    }

    // 5. GOAWAY (`go_away`).
    {
      let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
      let mut peer = Peer::new();
      let mut exposed = 0u64;
      handshake(&mut engine, &mut peer, t0, &mut exposed);

      engine.busy = Some((count, h2_proto::Error::WouldBlock));
      engine.shutdown(t0);
      for _ in 0..=count {
        engine.written(t0, exposed, exposed);
      }
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      assert_eq!(peer.goaways_received.len(), 1);
      assert_eq!(peer.goaways_received[0].1, H2Error::NoError);
    }

    // 6. Credit (`release_data` + `grant_stream_window`).
    {
      let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
      let mut peer = Peer::new();
      let mut exposed = 0u64;
      handshake(&mut engine, &mut peer, t0, &mut exposed);
      let k = engine
        .request(
          t0,
          get_head("https://a.example/credit"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("req");
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      let sid = StreamId::new(1).expect("s1");
      peer.send_response_head(sid, "200", &[]);
      let chunk = vec![b'X'; 16_384];
      for _ in 0..32 {
        peer.send_data_chunk(sid, &chunk, false).expect("chunk");
      }
      let wire = peer.take_tx();
      engine.receive(t0, &wire, |_| {}).expect("recv 512k");

      // Busy on `release_data`.
      engine.busy = Some((count, h2_proto::Error::WouldBlock));
      engine.consumed(t0, k, 524_288, false);
      for _ in 0..=count {
        engine.written(t0, exposed, exposed);
      }
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      assert_eq!(engine.stats().unread(), 0);

      // Now busy on `grant_stream_window`.
      engine.busy = Some((count, h2_proto::Error::WouldBlock));
      for _ in 0..=count {
        engine.consumed(t0, k, 0, true);
      }
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      let swin = peer
        .conn
        .stream(sid)
        .expect("srv stream")
        .send_window_available();
      assert_eq!(swin, 2 * 1024 * 1024);
    }

    // 7. Trailers (`send_trailers`).
    {
      let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
      let mut peer = Peer::new();
      let mut exposed = 0u64;
      handshake(&mut engine, &mut peer, t0, &mut exposed);
      let k = engine
        .request(
          t0,
          post_head("https://a.example/tr"),
          BodyLength::Unknown,
          false,
          RequestSettings::default(),
        )
        .expect("req");
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      let mut tr = Fields::new();
      tr.append("x-end", b"yes").expect("append");
      engine.finish(t0, k, Some(tr)).expect("finish");

      engine.busy = Some((count, h2_proto::Error::WouldBlock));
      for _ in 0..=count {
        engine.fill(t0);
      }
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
      let pst = &peer.streams[&StreamId::new(1).expect("s1")];
      assert!(pst.trailers_complete);
      assert_eq!(pst.trailers.len(), 1);
      assert_eq!(pst.trailers[0].name, b"x-end");
      assert_eq!(pst.trailers[0].value, b"yes");
    }
  }
}

// =========================================================================
// 4. a_core_without_memory
// =========================================================================

#[test]
fn a_core_without_memory() {
  let t0 = Instant::now();

  // 1. `send_request` -> ONLY that request fails (Internal, Unprocessed, no cause); connection
  //    stays Open and the request behind it goes out right.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);

    engine.busy = Some((1, h2_proto::Error::NoMemory));
    let k1 = engine
      .request(
        t0,
        get_head("https://a.example/oom-req"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k1 queued");
    let k2 = engine
      .request(
        t0,
        get_head("https://a.example/good-req"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k2 queued");
    assert_eq!(engine.stage(), Stage::Open);
    assert!(engine.deadline().is_some_and(|d| d <= t0));

    let mut failed_k1 = None;
    engine
      .handle_deadline(t0, |item| {
        if let Inbound::Failed(mut f) = item
          && f.key() == k1
        {
          failed_k1 = Some((f.fault(), f.cause().cloned(), f.take_head().is_some()));
        }
      })
      .expect("conn stays alive");
    let (fault, cause, got_head) = failed_k1.expect("k1 failed");
    assert_eq!(fault.kind(), ErrorKind::Internal);
    assert_eq!(fault.retry_class(), RetryClass::Unprocessed);
    assert!(cause.is_none());
    assert!(got_head);

    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let sid = StreamId::new(1).expect("s1");
    assert!(peer.streams[&sid].headers_complete);
    assert_eq!(
      peer.streams[&sid]
        .headers
        .iter()
        .find(|f| f.name == b":path")
        .expect("path")
        .value,
      b"/good-req"
    );
    engine.release(t0, k1);
    engine.release(t0, k2);
  }

  // 2. `grant_stream_window` -> treated as WouldBlock; connection lives, next credit grows window,
  //    and a request behind it goes out right.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);
    let k1 = engine
      .request(
        t0,
        get_head("https://a.example/grow"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k1");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let sid = StreamId::new(1).expect("s1");
    peer.send_response_head(sid, "200", &[]);
    let chunk = vec![b'G'; 16_384];
    for _ in 0..32 {
      peer.send_data_chunk(sid, &chunk, false).expect("chunk");
    }
    let wire = peer.take_tx();
    engine.receive(t0, &wire, |_| {}).expect("recv 512k");
    engine.consumed(t0, k1, 524_288, false);
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

    // Inject NoMemory into `grant_stream_window`.
    engine.busy = Some((1, h2_proto::Error::NoMemory));
    engine.consumed(t0, k1, 0, true);
    assert_eq!(engine.stage(), Stage::Open);
    assert_eq!(
      peer.conn.stream(sid).expect("s1").send_window_available(),
      1024 * 1024
    );

    // Next credit succeeds and grows the window; new request goes out right.
    engine.consumed(t0, k1, 0, true);
    let k2 = engine
      .request(
        t0,
        get_head("https://a.example/after-grow"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k2");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert_eq!(
      peer.conn.stream(sid).expect("s1").send_window_available(),
      2 * 1024 * 1024
    );
    assert!(peer.streams[&StreamId::new(3).expect("s3")].headers_complete);
    engine.release(t0, k1);
    engine.release(t0, k2);
  }

  // 3. All other calls (`reset_stream`, `send_priority_update`, `send_ping`, `go_away`,
  //    `release_data`, `send_trailers`) -> Closed, empty outbound, Internal.
  let assert_silent_oom = |engine: &mut Engine<Client, Bytes>, open_key: Option<StreamKey>| {
    assert_eq!(engine.stage(), Stage::Closed);
    assert!(engine.outbound().is_empty());
    assert!(engine.deadline().is_some_and(|d| d <= t0));
    let mut saw_stream_fail = None;
    let err = engine
      .handle_deadline(t0, |item| {
        if let Inbound::Failed(f) = item
          && open_key == Some(f.key())
        {
          saw_stream_fail = Some(f.fault());
        }
      })
      .expect_err("fatal Internal");
    assert_eq!(err.kind(), ErrorKind::Internal);
    if open_key.is_some() {
      assert_eq!(
        saw_stream_fail.expect("stream failed").kind(),
        ErrorKind::Internal
      );
    }
  };

  // 3a. reset_stream.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);
    let k = engine
      .request(
        t0,
        post_head("https://a.example/r"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    engine.busy = Some((1, h2_proto::Error::NoMemory));
    engine.reset(t0, k, Reason::Cancel);
    assert_silent_oom(&mut engine, None);
  }

  // 3b. send_priority_update.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);
    let k = engine
      .request(
        t0,
        get_head("https://a.example/p"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    engine.busy = Some((1, h2_proto::Error::NoMemory));
    engine.set_priority(k, Priority::new(1, false).expect("prio"));
    assert_silent_oom(&mut engine, Some(k));
  }

  // 3c. send_ping.
  {
    let opts = Options::client()
      .with_keep_alive(Some(
        KeepAlive::new(Duration::from_secs(10))
          .with_timeout(Duration::from_secs(5))
          .with_while_idle(true),
      ))
      .with_timeouts(Timeouts::client().with_idle(None));
    let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);
    let k = engine
      .request(
        t0,
        get_head("https://a.example/ping"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    engine.busy = Some((1, h2_proto::Error::NoMemory));
    let t1 = t0 + Duration::from_secs(10);
    let mut saw_k = None;
    let err = engine
      .handle_deadline(t1, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k
        {
          saw_k = Some(f.fault());
        }
      })
      .expect_err("ping NoMemory");
    assert_eq!(err.kind(), ErrorKind::Internal);
    assert_eq!(engine.stage(), Stage::Closed);
    assert!(engine.outbound().is_empty());
    assert_eq!(saw_k.expect("k failed").kind(), ErrorKind::Internal);
  }

  // 3d. go_away.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);
    let k = engine
      .request(
        t0,
        get_head("https://a.example/ga"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    engine.busy = Some((1, h2_proto::Error::NoMemory));
    engine.shutdown(t0);
    assert_silent_oom(&mut engine, Some(k));
  }

  // 3e. release_data.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);
    let k = engine
      .request(
        t0,
        get_head("https://a.example/rd"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let sid = StreamId::new(1).expect("s1");
    peer.send_response_head(sid, "200", &[]);
    peer.send_data_chunk(sid, b"hello", false).expect("d");
    let wire = peer.take_tx();
    engine.receive(t0, &wire, |_| {}).expect("recv");
    engine.busy = Some((1, h2_proto::Error::NoMemory));
    engine.consumed(t0, k, 5, false);
    assert_silent_oom(&mut engine, Some(k));
  }

  // 3f. send_trailers.
  {
    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
    let mut peer = Peer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);
    let k = engine
      .request(
        t0,
        post_head("https://a.example/tr"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let mut tr = Fields::new();
    tr.append("x-t", b"1").expect("append");
    engine.finish(t0, k, Some(tr)).expect("finish");
    engine.busy = Some((1, h2_proto::Error::NoMemory));
    engine.fill(t0);
    assert_silent_oom(&mut engine, Some(k));
  }
}

// =========================================================================
// 5. a_ping_without_an_answer
// =========================================================================

#[test]
fn a_ping_without_an_answer() {
  let t0 = Instant::now();
  let opts = Options::client()
    .with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(60))
        .with_timeout(Duration::from_secs(20))
        .with_while_idle(true),
    ))
    // An answer may take as long as it likes here: its limit of 60 s would end the request first.
    .with_timeouts(Timeouts::client().with_idle(None).with_response_head(None));

  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let mut now = t0;
  let mut client_pings_sent = 0usize;

  // 40 rounds: peer never answers our PING, and sends one of its own 5 s after each of ours
  // would be due.
  for round in 0u64..40 {
    now += Duration::from_secs(60);
    engine.handle_deadline(now, |_| {}).expect("ka interval");

    let out = take_and_write(&mut engine, now, &mut exposed);
    // Count outgoing PING frames (type 0x06, non-ACK) without feeding them to `Peer` so `Peer`
    // never sends a PING ACK back.
    let mut p = 0;
    while p + FRAME_HEADER_LEN <= out.len() {
      let hdr = h2_proto::frame::decode_header(&out[p..p + FRAME_HEADER_LEN]).expect("hdr");
      if hdr.frame_type() == FrameType::Ping && !hdr.flags().contains(Flags::ACK) {
        client_pings_sent += 1;
      }
      p += FRAME_HEADER_LEN + hdr.length() as usize;
    }

    // 5 s later, peer sends its own PING (not an ACK).
    now += Duration::from_secs(5);
    let peer_ping = raw_ping(round.to_be_bytes(), false);
    engine
      .receive(now, &peer_ping, |_| {})
      .expect("peer ping received");
    // Drain our PING ACK out of outbound.
    let _ = take_and_write(&mut engine, now, &mut exposed);
  }

  assert_eq!(
    client_pings_sent, 1,
    "at most one unacknowledged PING of ours may go out"
  );
  assert_eq!(engine.stage(), Stage::Open);

  // A new request goes out at once (not blocked behind 16 unacknowledged PINGs).
  let k = engine
    .request(
      now,
      get_head("https://a.example/after-40-rounds"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("request opens at once");
  assert_eq!(engine.queued(), 0);
  let req_wire = take_and_write(&mut engine, now, &mut exposed);
  assert!(!req_wire.is_empty(), "request must go out at once");

  // Peer falls silent after `now` (its last octet): Timeout(KeepAlive) 80 s later.
  let last_octet = now;
  let at_60 = last_octet + Duration::from_secs(60);
  engine
    .handle_deadline(at_60, |_| {})
    .expect("alive at 60 s");
  assert_eq!(engine.stage(), Stage::Open);
  assert_eq!(
    engine.deadline(),
    Some(last_octet + Duration::from_secs(80))
  );

  let at_79 = last_octet + Duration::from_secs(79);
  engine
    .handle_deadline(at_79, |_| {})
    .expect("alive at 79 s");
  assert_eq!(engine.stage(), Stage::Open);

  let at_80 = last_octet + Duration::from_secs(80);
  let mut stream_fault = None;
  let err = engine
    .handle_deadline(at_80, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == k
      {
        stream_fault = Some(f.fault());
      }
    })
    .expect_err("must time out at 80 s");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::KeepAlive));
  assert_eq!(engine.stage(), Stage::Closed);
  assert!(engine.outbound().is_empty());
  assert_eq!(
    stream_fault.expect("stream failed").kind(),
    ErrorKind::Timeout(Phase::KeepAlive)
  );
}

// =========================================================================
// 6. without_memory
// =========================================================================

#[test]
fn without_memory() {
  let _guard = memory::AllowOnDrop;
  let t0 = Instant::now();

  let mut reached_clean_run = false;

  for refuse_at in 0usize..400 {
    memory::refuse_after(refuse_at);

    let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("new");
    let mut peer = Peer::new();
    let mut exposed = 0u64;

    if engine.stage() == Stage::Closed {
      assert!(engine.outbound().is_empty());
      let err = engine.handle_deadline(t0, |_| {}).expect_err("oom start");
      assert_eq!(err.kind(), ErrorKind::Internal);
      continue;
    }

    // Complete handshake.
    let mut conn_failed = false;
    let init_bytes = take_and_write(&mut engine, t0, &mut exposed);
    if !init_bytes.is_empty() {
      peer.feed(&init_bytes).expect("peer init");
    }
    let srv_init = peer.take_tx();
    if engine.receive(t0, &srv_init, |_| {}).is_err() {
      assert_eq!(engine.stage(), Stage::Closed);
      assert!(engine.outbound().is_empty());
      continue;
    }

    // 10 exchanges: GETs, POSTs with bodies both ways, trailers, and one reset.
    let mut keys: Vec<(StreamKey, bool, Vec<u8>)> = Vec::new();
    let mut any_refusal = false;

    for i in 0usize..10 {
      if engine.stage() == Stage::Closed {
        conn_failed = true;
        any_refusal = true;
        break;
      }
      let has_req_body = i % 3 == 1;
      let has_req_trailers = i == 4;
      let will_reset = i == 7;
      let head = if has_req_body || has_req_trailers {
        post_head(&format!("https://a.example/oom/{i}"))
      } else {
        get_head(&format!("https://a.example/oom/{i}"))
      };
      let end = !has_req_body && !has_req_trailers;
      match engine.request(
        t0,
        head,
        BodyLength::Unknown,
        end,
        RequestSettings::default(),
      ) {
        Ok(k) => {
          if has_req_body {
            let chunk = Bytes::from(vec![b'a' + (i as u8); 128]);
            match engine.send(t0, k, chunk) {
              Ok(_) => {
                let _ = engine.finish(t0, k, None);
              }
              Err(SendRefused::Gone) => {
                any_refusal = true;
                keys.push((k, true, Vec::new()));
                continue;
              }
              Err(other) => panic!("unexpected send err: {other:?}"),
            }
          } else if has_req_trailers {
            let mut tr = Fields::new();
            tr.append("x-tr", b"v").expect("tr");
            let _ = engine.finish(t0, k, Some(tr));
          }
          if will_reset {
            engine.reset(t0, k, Reason::Cancel);
          }
          keys.push((k, will_reset, Vec::new()));
        }
        Err(refused) => {
          any_refusal = true;
          assert_eq!(refused.fault().retry_class(), RetryClass::Unprocessed);
          assert!(matches!(
            refused.fault().kind(),
            ErrorKind::PoolFull | ErrorKind::Closed
          ));
        }
      }
    }

    // Drive client <-> peer until quiescent or Closed, bounded so it never hangs.
    let mut failed_keys: Vec<StreamKey> = Vec::new();
    let mut responded_keys: Vec<StreamKey> = Vec::new();

    for _step in 0..80 {
      if engine.stage() == Stage::Closed {
        conn_failed = true;
        any_refusal = true;
        break;
      }
      engine.fill(t0);
      if engine.stage() == Stage::Closed {
        conn_failed = true;
        any_refusal = true;
        break;
      }
      let out = take_and_write(&mut engine, t0, &mut exposed);
      if !out.is_empty() {
        peer.feed(&out).expect("peer feed");
      }

      // Server answers every complete non-reset request once.
      let ready_sids: Vec<StreamId> = peer
        .streams
        .iter()
        .filter(|(_, st)| st.end_stream && st.reset_code.is_none())
        .map(|(sid, _)| *sid)
        .collect();
      for sid in ready_sids {
        if peer.conn.stream(sid).is_some() {
          let payload = format!("resp-{}", sid.get()).into_bytes();
          let tr = if sid.get() % 4 == 1 {
            Some([("x-s-tr", "ok")].as_slice())
          } else {
            None
          };
          peer.send_response(sid, "200", &[("x-ok", "1")], &payload, tr);
        }
      }

      let srv_bytes = peer.take_tx();
      let mut progressed = !out.is_empty() || !srv_bytes.is_empty();
      if !srv_bytes.is_empty() {
        let res = engine.receive(t0, &srv_bytes, |item| match item {
          Inbound::Response(mut r) => {
            assert_eq!(r.head().expect("h").status().code(), 200);
            responded_keys.push(r.key());
          }
          Inbound::Data(d) => {
            if let Some(entry) = keys.iter_mut().find(|e| e.0 == d.key()) {
              entry.2.extend_from_slice(d.payload());
            }
          }
          Inbound::Failed(f) => {
            failed_keys.push(f.key());
          }
          _ => {}
        });
        if res.is_err() {
          conn_failed = true;
          any_refusal = true;
          break;
        }
      }
      if engine.deadline().is_some_and(|d| d <= t0) {
        progressed = true;
        let res = engine.handle_deadline(t0, |item| {
          if let Inbound::Failed(f) = item {
            failed_keys.push(f.key());
          }
        });
        if res.is_err() {
          conn_failed = true;
          any_refusal = true;
          break;
        }
      }
      if !progressed {
        break;
      }
    }

    if conn_failed {
      assert_eq!(engine.stage(), Stage::Closed);
      assert!(engine.outbound().is_empty());
      let _ = engine.handle_deadline(t0, |item| {
        if let Inbound::Failed(f) = item {
          failed_keys.push(f.key());
        }
      });
    } else {
      // Every non-reset, non-failed stream got its right response and body.
      for (k, was_reset, body) in &keys {
        if !was_reset && !failed_keys.contains(k) {
          assert!(
            responded_keys.contains(k),
            "refuse_at={refuse_at}: missing response"
          );
          assert!(
            body.starts_with(b"resp-"),
            "refuse_at={refuse_at}: bad body"
          );
        }
      }
    }

    for (k, _, _) in &keys {
      engine.release(t0, *k);
    }

    if !any_refusal && !conn_failed {
      reached_clean_run = true;
      break;
    }
  }

  memory::allow_all();
  assert!(
    reached_clean_run,
    "program did not finish cleanly within 400 growing allocations"
  );
}

// =========================================================================
// 7. sizes
// =========================================================================

#[test]
fn sizes() {
  let slot_size = std::mem::size_of::<Slot<Global>>();
  assert!(
    slot_size <= 640,
    "Slot<Global> is {slot_size} bytes, exceeding the 640-byte budget"
  );
}

// =========================================================================
// 8. nothing_secret_is_printed
// =========================================================================

#[test]
fn nothing_secret_is_printed() {
  let secret_name = "x-secret-name-sentinel";
  let secret_val = "secret-value-sentinel-9911";
  let secret_path = "/secret-path-sentinel";
  let secret_query = "secret-query-sentinel=1";
  let secret_host = "secret-host.example";
  let secret_body = "SECRET-BODY-OCTETS-SENTINEL";
  let sentinels = [
    secret_name,
    secret_val,
    secret_path,
    secret_query,
    secret_host,
    secret_body,
  ];

  let check_redacted = |label: &str, text: &str| {
    for s in sentinels {
      assert!(
        !text.contains(s),
        "{label} leaked sentinel `{s}` in Debug output: {text}"
      );
    }
  };

  let t0 = Instant::now();
  let opts = Options::client().with_keep_alive(Some(KeepAlive::new(Duration::from_secs(30))));
  check_redacted("Options", &format!("{opts:?}"));
  check_redacted("KeepAlive", &format!("{:?}", opts.keep_alive()));
  check_redacted("Scheduling", &format!("{:?}", Scheduling::Auto));

  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  // OpenRefused with secret head.
  let mut bad_req = Request::get(&format!(
    "https://{secret_host}{secret_path}?{secret_query}"
  ))
  .expect("req")
  .into_parts()
  .0;
  bad_req
    .fields_mut()
    .append("content-length", b"5")
    .expect("cl");
  bad_req
    .fields_mut()
    .append(secret_name, secret_val.as_bytes())
    .expect("sf");
  let open_refused = engine
    .request(
      t0,
      bad_req,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect_err("reserved refused");
  check_redacted("OpenRefused", &format!("{open_refused:?}"));

  // Live request with secret head, body, trailers, interim, response, data, failure.
  let mut req = Request::post(&format!(
    "https://{secret_host}{secret_path}?{secret_query}"
  ))
  .expect("req")
  .into_parts()
  .0;
  req
    .fields_mut()
    .append(secret_name, secret_val.as_bytes())
    .expect("sf");
  let settings = RequestSettings::default()
    .with_lane(Lane::Urgent)
    .with_priority(Priority::new(2, true).expect("prio"))
    .with_deadline(t0 + Duration::from_secs(60));
  check_redacted("RequestSettings", &format!("{settings:?}"));

  let k = engine
    .request(t0, req, BodyLength::Unknown, false, settings)
    .expect("k");
  check_redacted("StreamKey", &format!("{k:?}"));
  let _ = engine
    .send(t0, k, Bytes::from(secret_body.as_bytes().to_vec()))
    .expect("send");
  check_redacted("Engine", &format!("{engine:?}"));
  check_redacted("Outbound", &format!("{:?}", engine.outbound()));
  check_redacted("Stats", &format!("{:?}", engine.stats()));
  check_redacted("Stage", &format!("{:?}", engine.stage()));
  check_redacted(
    "WriteOverrun",
    &format!("{:?}", engine.taken(usize::MAX).expect_err("overrun")),
  );
  check_redacted("SendRefused", &format!("{:?}", SendRefused::NotNow));
  check_redacted(
    "InvalidHead",
    &format!(
      "{:?} {:?} {:?} {:?}",
      InvalidHead::Reserved,
      InvalidHead::Host,
      InvalidHead::Protocol,
      InvalidHead::Core(h2_proto::Error::Closed)
    ),
  );

  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let sid = StreamId::new(1).expect("s1");
  peer.send_interim(sid, "103", &[(secret_name, secret_val)]);
  peer.send_response(
    sid,
    "200",
    &[(secret_name, secret_val)],
    secret_body.as_bytes(),
    Some(&[(secret_name, secret_val)]),
  );
  let srv_wire = peer.take_tx();
  engine
    .receive(t0, &srv_wire, |item| {
      check_redacted("Inbound", &format!("{item:?}"));
      match item {
        Inbound::Interim(r) | Inbound::Response(r) => {
          check_redacted("InboundResponse", &format!("{r:?}"));
        }
        Inbound::Data(d) => {
          check_redacted("InboundData", &format!("{d:?}"));
        }
        Inbound::Trailers(t) => {
          check_redacted("InboundTrailers", &format!("{t:?}"));
        }
        _ => {}
      }
    })
    .expect("recv");

  // StreamFailure with secret head still attached (queued request aborted).
  let mut req2 = Request::get(&format!(
    "https://{secret_host}{secret_path}?{secret_query}"
  ))
  .expect("req2")
  .into_parts()
  .0;
  req2
    .fields_mut()
    .append(secret_name, secret_val.as_bytes())
    .expect("sf2");
  let _k2 = engine
    .request(
      t0,
      req2,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k2");
  engine.abort(|item| {
    check_redacted("Inbound::Failed", &format!("{item:?}"));
    if let Inbound::Failed(f) = item {
      check_redacted("StreamFailure", &format!("{f:?}"));
      check_redacted("Fault", &format!("{:?}", f.fault()));
    }
  });
}

// =========================================================================
// 9. random_calls_never_hang (property)
// =========================================================================

#[derive(Clone, Debug)]
enum Op {
  Request {
    end: bool,
    with_deadline: bool,
  },
  Receive(Vec<u8>),
  Fill,
  Taken {
    fraction: u8,
    expose_all: bool,
  },
  AdvanceTime(u8),
  HandleDeadline,
  Send {
    idx: u8,
    len: u16,
  },
  Finish {
    idx: u8,
    with_trailers: bool,
  },
  NextHungry,
  Reset(u8),
  Consumed {
    idx: u8,
    octets: u16,
    caught_up: bool,
  },
  StopReading(u8),
  WaitLonger(u8),
  Release(u8),
  SetPriority {
    idx: u8,
    urgency: u8,
    inc: bool,
  },
  SetLimit(u8),
  SetMaxBody {
    idx: u8,
    cap: Option<u16>,
  },
  SetRecordSize(Option<u16>),
  SetVectored(bool),
  Shutdown,
  ReceiveEnd(bool),
  Abort,
}

fn op_strategy() -> impl Strategy<Value = Op> {
  prop_oneof![
    (any::<bool>(), any::<bool>())
      .prop_map(|(end, with_deadline)| Op::Request { end, with_deadline }),
    prop::collection::vec(any::<u8>(), 0..=48).prop_map(Op::Receive),
    Just(Op::Fill),
    (any::<u8>(), any::<bool>()).prop_map(|(fraction, expose_all)| Op::Taken {
      fraction,
      expose_all,
    }),
    (0u8..=40u8).prop_map(Op::AdvanceTime),
    Just(Op::HandleDeadline),
    (any::<u8>(), 0u16..=4096u16).prop_map(|(idx, len)| Op::Send { idx, len }),
    (any::<u8>(), any::<bool>()).prop_map(|(idx, with_trailers)| Op::Finish { idx, with_trailers }),
    Just(Op::NextHungry),
    any::<u8>().prop_map(Op::Reset),
    (any::<u8>(), any::<u16>(), any::<bool>()).prop_map(|(idx, octets, caught_up)| Op::Consumed {
      idx,
      octets,
      caught_up,
    }),
    any::<u8>().prop_map(Op::StopReading),
    any::<u8>().prop_map(Op::WaitLonger),
    any::<u8>().prop_map(Op::Release),
    (any::<u8>(), 0u8..=7u8, any::<bool>()).prop_map(|(idx, urgency, inc)| Op::SetPriority {
      idx,
      urgency,
      inc,
    }),
    any::<u8>().prop_map(Op::SetLimit),
    (any::<u8>(), prop::option::of(0u16..=4096u16))
      .prop_map(|(idx, cap)| Op::SetMaxBody { idx, cap }),
    prop::option::of(1024u16..=16_384u16).prop_map(Op::SetRecordSize),
    any::<bool>().prop_map(Op::SetVectored),
    Just(Op::Shutdown),
    any::<bool>().prop_map(Op::ReceiveEnd),
    Just(Op::Abort),
  ]
}

fn assert_engine_never_hangs(engine: &mut Engine<Client, Bytes>, now: Instant) {
  engine.fill(now);
  if engine.stage() == Stage::Closed {
    return;
  }
  if !engine.outbound().is_empty() {
    return;
  }
  if engine.deadline().is_some_and(|d| d <= now) {
    return;
  }
  // If transport has not exposed what it has taken, `fill` intentionally withholds DATA.
  if engine.exposed < engine.out.taken() {
    return;
  }
  // Otherwise, nothing the engine can do by itself may still be pending.
  assert!(
    engine.core.poll_transmit().is_none(),
    "outbound empty yet core has queued transmit"
  );
  assert!(
    engine.owes_goaway.is_none(),
    "outbound empty yet GOAWAY still owed"
  );
  assert!(
    engine.owing.is_empty(),
    "outbound empty yet per-stream work still owed"
  );
  if matches!(engine.stage(), Stage::Handshake | Stage::Open)
    && (engine.core.active_local_streams() as usize) < engine.max_open_streams()
  {
    assert!(
      engine.pick_openable_queue_index(now).is_none(),
      "outbound empty yet an eligible queued request did not open"
    );
  }
  if engine.stage() != Stage::Closing && engine.core.conn_send_window_available() > 0 {
    assert!(
      engine.scheduler.is_empty(),
      "outbound empty with open connection window yet ready streams wait in scheduler"
    );
  }
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(64))]

  #[test]
  fn random_calls_never_hang(ops in prop::collection::vec(op_strategy(), 1..=60)) {
    let mut now = Instant::now();
    let opts = Options::client()
      .with_max_concurrent_streams(8)
      .with_max_queued(16)
      .with_keep_alive(Some(
        KeepAlive::new(Duration::from_secs(20))
          .with_timeout(Duration::from_secs(10))
          .with_while_idle(true),
      ));
    let mut engine = Engine::<Client, Bytes>::new(&opts, now).expect("engine");
    let mut keys: Vec<StreamKey> = Vec::new();
    let mut exposed = 0u64;
    let mut wire = 0u64;

    for op in ops {
      match op {
        Op::Request { end, with_deadline } => {
          let mut b = HeadBuilder::new(Version::H2);
          b.method(if end { b"GET" } else { b"POST" });
          b.scheme(b"https");
          b.authority(b"a.example");
          b.path(b"/rand");
          let head = b.take_request().expect("head");
          let mut settings = RequestSettings::default();
          if with_deadline {
            settings = settings.with_deadline(now + Duration::from_secs(15));
          }
          if let Ok(k) = engine.request(now, head, BodyLength::Unknown, end, settings) {
            keys.push(k);
          }
        }
        Op::Receive(bytes) => {
          let _ = engine.receive(now, &bytes, |_| {});
        }
        Op::Fill => {
          engine.fill(now);
        }
        Op::Taken { fraction, expose_all } => {
          let len = engine.outbound().len();
          if len > 0 {
            let take = ((len * (fraction as usize + 1)) / 256).max(1).min(len);
            engine.taken(take).expect("taken");
            wire += take as u64;
            if expose_all {
              exposed = engine.out.taken();
            } else {
              exposed = exposed.max(engine.out.taken().saturating_sub(1));
            }
            engine.written(now, exposed, wire);
          }
        }
        Op::AdvanceTime(secs) => {
          now += Duration::from_secs(u64::from(secs));
        }
        Op::HandleDeadline => {
          let _ = engine.handle_deadline(now, |_| {});
        }
        Op::Send { idx, len } => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1)) {
            let _ = engine.send(now, k, Bytes::from(vec![b'z'; len as usize]));
          }
        }
        Op::Finish { idx, with_trailers } => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1)) {
            let tr = if with_trailers {
              let mut f = Fields::new();
              let _ = f.append("x-t", b"1");
              Some(f)
            } else {
              None
            };
            let _ = engine.finish(now, k, tr);
          }
        }
        Op::NextHungry => {
          let _ = engine.next_hungry();
        }
        Op::Reset(idx) => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1)) {
            engine.reset(now, k, Reason::Cancel);
          }
        }
        Op::Consumed { idx, octets, caught_up } => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1)) {
            engine.consumed(now, k, octets as usize, caught_up);
          }
        }
        Op::StopReading(idx) => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1)) {
            engine.stop_reading(now, k);
          }
        }
        Op::WaitLonger(idx) => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1)) {
            engine.wait_longer(k, now);
          }
        }
        Op::Release(idx) => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1)) {
            engine.release(now, k);
          }
        }
        Op::SetPriority { idx, urgency, inc } => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1))
            && let Ok(p) = Priority::new(urgency, inc)
          {
            engine.set_priority(k, p);
          }
        }
        Op::SetLimit(idx) => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1)) {
            engine.set_limit_for(now, k, Wait::Body, Some(Duration::from_secs(5)));
          }
        }
        Op::SetMaxBody { idx, cap } => {
          if let Some(&k) = keys.get(idx as usize % keys.len().max(1)) {
            engine.set_max_body(k, cap.map(u64::from));
          }
        }
        Op::SetRecordSize(sz) => {
          engine.set_record_size(sz.and_then(|v| NonZeroUsize::new(v as usize)));
        }
        Op::SetVectored(yes) => {
          engine.set_vectored(yes);
        }
        Op::Shutdown => {
          engine.shutdown(now);
        }
        Op::ReceiveEnd(failed) => {
          engine.receive_end(now, failed, |_| {});
        }
        Op::Abort => {
          engine.abort(|_| {});
        }
      }
      assert_engine_never_hangs(&mut engine, now);
    }
  }
}

#[test]
fn taken_does_not_settle_before_written_raises_exposed() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k1 = engine
    .request(
      t0,
      get_head("https://a.example/r1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("r1");
  let k2 = engine
    .request(
      t0,
      post_head("https://a.example/r2"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("r2");
  let _ = engine
    .send(t0, k2, Bytes::from(b"payload".to_vec()))
    .expect("send r2");
  engine.fill(t0);
  let out_len = engine.outbound().len();
  assert!(out_len > 0);

  // Force `reset(k2)` to leave `k2` queued in `owing`.
  engine.busy = Some((1, h2_proto::Error::WouldBlock));
  engine.reset(t0, k2, Reason::Cancel);

  // Next `settle` call hits `NoMemory` when flushing `k2`'s pending reset.
  engine.busy = Some((1, h2_proto::Error::NoMemory));
  engine.taken(out_len).expect("taken");
  exposed += out_len as u64;
  engine.written(t0, exposed, exposed);

  let mut r1_class = None;
  let _ = engine.handle_deadline(t0, |item| {
    if let Inbound::Failed(f) = item
      && f.key() == k1
    {
      r1_class = Some(f.fault().retry_class());
    }
  });
  assert_eq!(
    r1_class,
    Some(RetryClass::Unknown),
    "R1 was already exposed by written() before settle hit NoMemory, so it must be Unknown"
  );
  engine.release(t0, k1);
  engine.release(t0, k2);
}

#[test]
fn receive_ending_one_stream_among_thousand_looks_at_one_slot() {
  let t0 = Instant::now();
  let opts = Options::client().with_max_concurrent_streams(1_000);
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::with_limits(
    h2_proto::Limits::for_server()
      .with_max_concurrent_streams(1_000)
      .with_max_events(2_048),
  );
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let mut keys = Vec::with_capacity(1_000);
  for i in 0..1_000u32 {
    let k = engine
      .request(
        t0,
        get_head("https://a.example/item"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("open request");
    keys.push(k);
    if i % 32 == 31 {
      flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    }
  }
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let _ = peer.take_tx();

  engine.look_slots_checked = 0;
  engine.refusal_queue_scans = 0;

  // Complete just stream 1 out of 1,000 open requests.
  peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"", None);
  let wire = peer.take_tx();
  let mut got_response = false;
  engine
    .receive(t0, &wire, |item| {
      if let Inbound::Response(r) = item
        && r.key() == keys[0]
      {
        got_response = true;
      }
    })
    .expect("receive");
  assert!(got_response);
  assert_eq!(
    engine.look_slots_checked, 1,
    "ending one stream among 1,000 must inspect only that one slot"
  );
  assert_eq!(
    engine.refusal_queue_scans, 0,
    "ending a stream with no queued refusal retry must not scan the queue"
  );
}

#[test]
fn waiting_refusal_counter_skips_queue_scan_when_zero() {
  let t0 = Instant::now();
  let opts = Options::client().with_max_concurrent_streams(2);
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::with_limits(h2_proto::Limits::for_server().with_max_concurrent_streams(2));
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k1 = engine
    .request(
      t0,
      get_head("https://a.example/1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k1");
  let k2 = engine
    .request(
      t0,
      get_head("https://a.example/2"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k2");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Queue an ordinary request and a refusal retry, then cancel the refusal retry.
  let k_norm = engine
    .request(
      t0,
      get_head("https://a.example/norm"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("norm");
  let k_ref1 = engine
    .request(
      t0,
      get_head("https://a.example/ref1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_after_refusal(true),
    )
    .expect("ref1");
  assert_eq!(engine.waiting_refusals, 1);
  engine.reset(t0, k_ref1, Reason::Cancel);
  engine.release(t0, k_ref1);
  assert_eq!(engine.waiting_refusals, 0);

  engine.refusal_queue_scans = 0;
  peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"", None);
  let wire1 = peer.take_tx();
  engine.receive(t0, &wire1, |_| {}).expect("recv 1");
  engine.release(t0, k1);
  assert_eq!(
    engine.refusal_queue_scans, 0,
    "queue scan must be skipped once waiting_refusals dropped to 0"
  );
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Queue another refusal retry; now completing k2 scans once and decrements back to 0.
  let k_ref2 = engine
    .request(
      t0,
      get_head("https://a.example/ref2"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_after_refusal(true),
    )
    .expect("ref2");
  assert_eq!(engine.waiting_refusals, 1);
  peer.send_response(StreamId::new(3).expect("s3"), "200", &[], b"", None);
  let wire2 = peer.take_tx();
  engine.receive(t0, &wire2, |_| {}).expect("recv 2");
  assert_eq!(engine.refusal_queue_scans, 1);
  assert_eq!(engine.waiting_refusals, 0);

  engine.release(t0, k2);
  engine.release(t0, k_norm);
  engine.release(t0, k_ref2);
}

#[test]
fn tables_up_to_eight_slots_stay_warm_and_larger_tables_shrink() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  // Up to 8 concurrent slots stay allocated when all 8 retire.
  let mut keys = Vec::new();
  for i in 0..8u32 {
    let k = engine
      .request(
        t0,
        get_head("https://a.example/small"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req");
    keys.push((StreamId::new(1 + i * 2).expect("sid"), k));
  }
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  for &(sid, _) in &keys {
    peer.send_response(sid, "200", &[], b"", None);
  }
  let wire = peer.take_tx();
  engine.receive(t0, &wire, |_| {}).expect("recv 8");
  for &(_, k) in &keys {
    engine.release(t0, k);
  }
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let (slots_cap, by_id_cap) = engine.streams.capacities();
  assert!(
    slots_cap > 0 && slots_cap <= 8,
    "table of <= 8 slots must stay warm immediately after retiring (got slots_cap={slots_cap})"
  );
  assert!(
    by_id_cap > 0 && by_id_cap <= 16,
    "by_id for <= 8 slots must stay warm immediately after retiring (got by_id_cap={by_id_cap})"
  );
  // After 1 full second without open streams, even a small table gives its memory back.
  let t0_idle = t0 + Duration::from_secs(1);
  engine
    .handle_deadline(t0_idle, |_| {})
    .expect("small idle shrink");
  assert_eq!(
    engine.streams.capacities(),
    (0, 0),
    "small table must release memory after 1 second without open streams"
  );
  let t0 = t0_idle;

  // A burst of 16 concurrent slots exceeds 8: it stays warm across a short pause and a second
  // burst, then shrinks back once the connection has been without a stream for a full second.
  keys.clear();
  for i in 0..16u32 {
    let k = engine
      .request(
        t0,
        get_head("https://a.example/burst1"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("burst1 req");
    keys.push((StreamId::new(17 + i * 2).expect("sid"), k));
  }
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  for &(sid, _) in &keys {
    peer.send_response(sid, "200", &[], b"", None);
  }
  let wire = peer.take_tx();
  engine.receive(t0, &wire, |_| {}).expect("recv 16");
  for &(_, k) in &keys {
    engine.release(t0, k);
  }
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert!(
    engine.streams.capacities().0 >= 16,
    "table larger than 8 slots must stay warm immediately after a burst"
  );

  // Short pause (< 1 s): still warm.
  let t1 = t0 + Duration::from_millis(500);
  engine.handle_deadline(t1, |_| {}).expect("short pause");
  assert!(
    engine.streams.capacities().0 >= 16,
    "table larger than 8 slots must stay warm during a short pause"
  );

  // Second burst resets the idle shrink timer.
  keys.clear();
  for i in 0..16u32 {
    let k = engine
      .request(
        t1,
        get_head("https://a.example/burst2"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("burst2 req");
    keys.push((StreamId::new(49 + i * 2).expect("sid"), k));
  }
  flush_to_peer(&mut engine, &mut peer, t1, &mut exposed);
  for &(sid, _) in &keys {
    peer.send_response(sid, "200", &[], b"", None);
  }
  let wire = peer.take_tx();
  engine.receive(t1, &wire, |_| {}).expect("recv burst2");
  for &(_, k) in &keys {
    engine.release(t1, k);
  }
  flush_to_peer(&mut engine, &mut peer, t1, &mut exposed);

  // 1 s after burst 1 (only 500 ms after burst 2): still warm.
  let t2 = t0 + Duration::from_secs(1);
  engine.handle_deadline(t2, |_| {}).expect("mid pause");
  assert!(
    engine.streams.capacities().0 >= 16,
    "second burst must delay the idle shrink timer"
  );

  // 1 full second after burst 2 ended: shrinks back to resting size.
  let t3 = t1 + Duration::from_secs(1);
  assert!(engine.deadline().is_some_and(|d| d <= t3));
  engine.handle_deadline(t3, |_| {}).expect("idle shrink");
  assert_eq!(
    engine.streams.capacities(),
    (0, 0),
    "table larger than 8 slots must release memory after 1 second without open streams"
  );
}

#[test]
fn final_head_while_held_for_continue_emits_stopped() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k = engine
    .request(
      t0,
      post_head("https://a.example/upload"),
      BodyLength::Exact(64 * 1024),
      false,
      RequestSettings::default().with_expects_continue(true),
    )
    .expect("req");
  let hungry = engine
    .send(t0, k, Bytes::from(vec![b'a'; 64 * 1024]))
    .expect("send held body");
  assert!(!hungry);
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Server rejects with 413 without ever sending 100 Continue.
  peer.send_response(StreamId::new(1).expect("s1"), "413", &[], b"", None);
  let wire = peer.take_tx();
  let mut got_response = false;
  let mut got_stopped = false;
  engine
    .receive(t0, &wire, |item| match item {
      Inbound::Response(r) if r.key() == k => got_response = true,
      Inbound::Stopped(sk) if sk == k => got_stopped = true,
      _ => {}
    })
    .expect("recv 413");
  assert!(got_response, "413 head must arrive");
  assert!(
    got_stopped,
    "final head while held for 100-continue must emit Inbound::Stopped"
  );
  engine.release(t0, k);
}

#[test]
fn client_stop_reading_before_final_head_is_noop() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k = engine
    .request(
      t0,
      get_head("https://a.example/head"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("req");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Calling stop_reading before the final head arrives must do nothing on a client.
  engine.stop_reading(t0, k);

  peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"hi", None);
  let wire = peer.take_tx();
  let mut got_response = false;
  engine
    .receive(t0, &wire, |item| {
      if let Inbound::Response(r) = item
        && r.key() == k
      {
        got_response = true;
      }
    })
    .expect("recv");
  assert!(
    got_response,
    "client stop_reading in Head state must not swallow the response head"
  );
  engine.release(t0, k);
}

#[test]
fn carried_is_not_set_after_reset_or_timeout_only() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  // First request is cancelled before completing cleanly; connection has not served a request.
  let k1 = engine
    .request(
      t0,
      get_head("https://a.example/cancelled"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k1");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  engine.reset(t0, k1, Reason::Cancel);
  engine.release(t0, k1);
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Second request opens on the connection and is exposed, then the transport closes silently.
  let k2 = engine
    .request(
      t0,
      get_head("https://a.example/second"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k2");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  let mut class = None;
  engine.receive_end(t0, false, |item| {
    if let Inbound::Failed(f) = item
      && f.key() == k2
    {
      class = Some(f.fault().retry_class());
    }
  });
  assert_eq!(
    class,
    Some(RetryClass::Unknown),
    "connection that never completed an exchange must not classify a silent close as IdleClosed"
  );
  engine.release(t0, k2);
}

#[test]
fn dropped_reset_for_closed_core_stream_releases_waiting_refusal() {
  let t0 = Instant::now();
  let opts = Options::client().with_max_concurrent_streams(2);
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::with_limits(h2_proto::Limits::for_server().with_max_concurrent_streams(2));
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k1 = engine
    .request(
      t0,
      get_head("https://a.example/1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k1");
  let k2 = engine
    .request(
      t0,
      get_head("https://a.example/2"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k2");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  let k_ref = engine
    .request(
      t0,
      get_head("https://a.example/ref"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_after_refusal(true),
    )
    .expect("k_ref");
  assert_eq!(engine.waiting_refusals, 1);

  // Hold k1's reset in `owing` via WouldBlock, then let the peer end stream 1 first so the core
  // has already removed stream 1 when `settle` retries the pending reset.
  engine.busy = Some((1, h2_proto::Error::WouldBlock));
  engine.reset(t0, k1, Reason::Cancel);
  engine.busy = None;

  peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"", None);
  let wire = peer.take_tx();
  engine.receive(t0, &wire, |_| {}).expect("recv peer end");
  assert_eq!(
    engine.waiting_refusals, 0,
    "dropping a queued reset for a core-closed stream must count the end and release the refusal retry"
  );
  assert_eq!(engine.queued(), 0, "released refusal retry must open");

  engine.release(t0, k1);
  engine.release(t0, k2);
  engine.release(t0, k_ref);
}

#[test]
fn refusal_gate_lifts_at_zero_open_streams_even_with_ordinary_queued() {
  let t0 = Instant::now();
  let opts = Options::client().with_max_concurrent_streams(1);
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::with_limits(h2_proto::Limits::for_server().with_max_concurrent_streams(1));
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  // Open one active stream so both an ordinary request and a refusal retry wait in the queue.
  let k_open = engine
    .request(
      t0,
      get_head("https://a.example/open"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k_open");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let open_sid = engine.streams.id(k_open).expect("open sid");

  let k_norm = engine
    .request(
      t0,
      get_head("https://a.example/norm"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k_norm");
  let k_ref = engine
    .request(
      t0,
      get_head("https://a.example/ref"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_after_refusal(true),
    )
    .expect("k_ref");
  assert_eq!(engine.queued(), 2);
  assert_eq!(engine.waiting_refusals, 1);

  // Peer refuses the only open stream (not a non-refused completion, so active streams hit 0 with
  // 0 already-released refusals). `settle` inside `receive` must lift the refusal gate at 0 open
  // streams and open `k_ref` ahead of `k_norm`.
  peer.reset(open_sid, H2Error::RefusedStream);
  let wire = peer.take_tx();
  engine.receive(t0, &wire, |_| {}).expect("recv reset");
  assert_eq!(engine.waiting_refusals, 0);
  assert!(
    engine.streams.id(k_ref).is_some(),
    "refusal retry must open at 0 open streams even when an ordinary request is also queued"
  );
  assert!(engine.streams.id(k_norm).is_none());

  engine.release(t0, k_open);
  engine.release(t0, k_ref);
  engine.release(t0, k_norm);
}

#[test]
fn protocol_error_inside_handle_deadline_keeps_conn_write_clock() {
  let t0 = Instant::now();
  let opts = Options::client().with_timeouts(
    Timeouts::client()
      .with_write(Some(Duration::from_secs(30)))
      .with_response_head(Some(Duration::from_secs(5))),
  );
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  // Leave outbound bytes unconsumed so `conn_write` is already running before `handle_deadline`.
  let k = engine
    .request(
      t0,
      get_head("https://a.example/m1"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k");
  assert!(!engine.outbound().is_empty());
  let write_end = t0 + Duration::from_secs(30);

  // At t0 + 5s, response_head expires and its reset triggers `settle` inside `handle_deadline`.
  // Inject a core Protocol error so `fail_protocol_no_on` runs while `conn_write` is already on.
  engine.busy = Some((1, h2_proto::Error::Protocol(H2Error::ProtocolError)));
  let res = engine.handle_deadline(t0 + Duration::from_secs(5), |_| {});
  assert!(res.is_err(), "fatal protocol fault must be returned once");
  assert_eq!(engine.stage(), Stage::Closing);
  assert_eq!(
    engine.deadline(),
    Some(write_end),
    "conn_write deadline must stay noted after fail_protocol_no_on inside handle_deadline"
  );

  // Past `write_end`, handle_deadline drives conn_write to Closed and returns Ok(()).
  assert!(engine.handle_deadline(write_end, |_| {}).is_ok());
  assert_eq!(engine.stage(), Stage::Closed);
  engine.release(write_end, k);
}

#[test]
fn send_enqueue_failure_defers_failed_with_class_and_request() {
  let t0 = Instant::now();
  let opts = Options::client().with_max_concurrent_streams(1);
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::with_limits(h2_proto::Limits::for_server().with_max_concurrent_streams(1));
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  // Occupy the single stream slot so k2 remains queued (unencoded).
  let k1 = engine
    .request(
      t0,
      post_head("https://a.example/s1"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k1");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  let k2 = engine
    .request(
      t0,
      post_head("https://a.example/s2"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k2");
  assert_eq!(engine.queued(), 1);

  // Enqueue failure on queued k2 must defer `Inbound::Failed` with Unprocessed + intact head.
  engine.out.fail_next_push = true;
  assert_eq!(
    engine.send(t0, k2, Bytes::from(vec![b'x'; 4096])),
    Err(SendRefused::Gone)
  );
  assert_eq!(engine.queued(), 0);
  let mut got_k2 = None;
  engine
    .handle_deadline(t0, |item| {
      if let Inbound::Failed(mut f) = item
        && f.key() == k2
      {
        got_k2 = Some((
          f.fault().kind(),
          f.fault().retry_class(),
          f.take_head().is_some(),
        ));
      }
    })
    .expect("deadline k2");
  assert_eq!(
    got_k2,
    Some((ErrorKind::Internal, RetryClass::Unprocessed, true))
  );

  // Enqueue failure on already-exposed k1 must defer `Inbound::Failed` with Unknown.
  engine.out.fail_next_push = true;
  assert_eq!(
    engine.send(t0, k1, Bytes::from(vec![b'y'; 4096])),
    Err(SendRefused::Gone)
  );
  let mut got_k1 = None;
  engine
    .handle_deadline(t0, |item| {
      if let Inbound::Failed(mut f) = item
        && f.key() == k1
      {
        got_k1 = Some((
          f.fault().kind(),
          f.fault().retry_class(),
          f.take_head().is_some(),
        ));
      }
    })
    .expect("deadline k1");
  assert_eq!(
    got_k1,
    Some((ErrorKind::Internal, RetryClass::Unknown, true))
  );

  engine.release(t0, k1);
  engine.release(t0, k2);
}

#[test]
fn expired_released_retry_does_not_block_waiting_refusal_ahead_of_new_open() {
  // Part A: concurrency limit 1 with an already-ReleasedRefusal B expired at `t1` while A ends
  // with REFUSED_STREAM (so `active_local_streams` hits 0 without calling
  // `on_non_refused_stream_ended`): the idle fallback must ignore ineligible B, lift C, and open
  // C ahead of ordinary D.
  let t0 = Instant::now();
  let t1 = t0 + Duration::from_secs(1);
  let opts = Options::client().with_max_concurrent_streams(1);
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::with_limits(h2_proto::Limits::for_server().with_max_concurrent_streams(1));
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k_a = engine
    .request(
      t0,
      get_head("https://a.example/a"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k_a");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let sid_a = engine.streams.id(k_a).expect("sid_a");

  let k_b = engine
    .request(
      t0,
      get_head("https://a.example/b"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default()
        .with_after_refusal(true)
        .with_deadline(t1),
    )
    .expect("k_b");
  let k_c = engine
    .request(
      t0,
      get_head("https://a.example/c"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default()
        .with_after_refusal(true)
        .with_deadline(t0 + Duration::from_secs(10)),
    )
    .expect("k_c");
  // Mark B as already ReleasedRefusal (as if an earlier end released it before `t1`).
  for entry in engine.queue.items_mut() {
    if entry.key == k_b {
      entry.refusal = crate::engine::slot::RefusalState::ReleasedRefusal;
      engine.waiting_refusals = engine.waiting_refusals.saturating_sub(1);
    }
  }

  peer.reset(sid_a, H2Error::RefusedStream);
  let wire = peer.take_tx();
  engine.receive(t1, &wire, |_| {}).expect("recv reset");
  let k_d = engine
    .request(
      t1,
      get_head("https://a.example/d"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k_d");

  assert!(
    engine.streams.id(k_c).is_some(),
    "waiting refusal C must open when the only ReleasedRefusal B has expired"
  );
  assert!(engine.streams.id(k_b).is_none());
  assert!(
    engine.streams.id(k_d).is_none(),
    "ordinary request D must not jump ahead of eligible refusal retry C"
  );
  engine.release(t1, k_a);
  engine.release(t1, k_b);
  engine.release(t1, k_c);
  engine.release(t1, k_d);

  // Part B: concurrency limit 2 with active A and long-lived E; at B's deadline `t1`, releasing A
  // before `handle_deadline` must skip expired WaitingRefusal B and release/open C ahead of D.
  let opts2 = Options::client().with_max_concurrent_streams(2);
  let mut engine2 = Engine::<Client, Bytes>::new(&opts2, t0).expect("engine2");
  let mut peer2 = Peer::with_limits(h2_proto::Limits::for_server().with_max_concurrent_streams(2));
  let mut exposed2 = 0u64;
  handshake(&mut engine2, &mut peer2, t0, &mut exposed2);

  let ka = engine2
    .request(
      t0,
      get_head("https://a.example/a"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("ka");
  let ke = engine2
    .request(
      t0,
      get_head("https://a.example/e"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("ke");
  flush_to_peer(&mut engine2, &mut peer2, t0, &mut exposed2);

  let kb = engine2
    .request(
      t0,
      get_head("https://a.example/b"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default()
        .with_after_refusal(true)
        .with_deadline(t1),
    )
    .expect("kb");
  let kc = engine2
    .request(
      t0,
      get_head("https://a.example/c"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default()
        .with_after_refusal(true)
        .with_deadline(t0 + Duration::from_secs(10)),
    )
    .expect("kc");

  engine2.release(t1, ka);
  let kd = engine2
    .request(
      t1,
      get_head("https://a.example/d"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("kd");

  assert!(
    engine2.streams.id(kc).is_some(),
    "ending A with long-lived E active must skip expired WaitingRefusal B and open C"
  );
  assert!(engine2.streams.id(kb).is_none());
  assert!(engine2.streams.id(kd).is_none());
  engine2.release(t1, ke);
  engine2.release(t1, kb);
  engine2.release(t1, kc);
  engine2.release(t1, kd);
}

#[test]
fn send_enqueue_failure_stops_conn_window_clock_for_next_sender() {
  let t0 = Instant::now();
  let opts = Options::client().with_timeouts(
    Timeouts::client()
      .with_write(Some(Duration::from_secs(10)))
      .with_response_head(None)
      .with_body(None)
      .with_idle(None),
  );
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::with_limits(
    h2_proto::Limits::for_server()
      .with_connection_window_size(65_535)
      .expect("conn win"),
  );
  peer.auto_release = false;
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k_a = engine
    .request(
      t0,
      post_head("https://a.example/a"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k_a");
  let k_b = engine
    .request(
      t0,
      post_head("https://a.example/b"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k_b");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // Deplete the 65,535-octet connection send window using stream A alone so A is the sole waiter
  // and starts `conn_window_clock` at `t0` (deadline `t0 + 10s`).
  let _ = engine
    .send(t0, k_a, Bytes::from(vec![b'a'; 65_535 + 4_096]))
    .expect("send a");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(engine.core.conn_send_window_available(), 0);
  assert_eq!(engine.streams_with_octets, 1);
  assert!(engine.conn_window_clock.runs());

  // After 9s, trigger a recoverable outbound enqueue failure on A, clearing A's queued octets.
  let t1 = t0 + Duration::from_secs(9);
  engine.out.fail_next_push = true;
  assert_eq!(
    engine.send(t1, k_a, Bytes::from(vec![b'x'; 64])),
    Err(SendRefused::Gone)
  );
  assert_eq!(engine.streams_with_octets, 0);
  assert!(
    !engine.conn_window_clock.runs(),
    "removing the sole connection-window waiter on enqueue failure must stop conn_window_clock"
  );

  let mut saw_a_failed = false;
  engine
    .handle_deadline(t1, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == k_a
      {
        saw_a_failed = true;
      }
    })
    .expect("handle_deadline at t1");
  assert!(saw_a_failed);
  flush_to_peer(&mut engine, &mut peer, t1, &mut exposed);

  // Immediately queue data on stream B at `t1`: B must receive a fresh 10s write deadline
  // (`t1 + 10s`), not A's expired `t0 + 10s` deadline.
  let _ = engine
    .send(t1, k_b, Bytes::from(vec![b'b'; 4_096]))
    .expect("send b");
  assert_eq!(engine.streams_with_octets, 1);
  assert!(engine.conn_window_clock.runs());

  let mut b_failed_early = false;
  engine
    .handle_deadline(t0 + Duration::from_secs(11), |item| {
      if let Inbound::Failed(f) = item
        && f.key() == k_b
      {
        b_failed_early = true;
      }
    })
    .expect("handle_deadline at t0+11s");
  assert!(
    !b_failed_early,
    "B must not inherit A's t0+10s connection-window deadline"
  );
  assert!(engine.conn_window_clock.runs());

  let mut b_failed_kind = None;
  engine
    .handle_deadline(t1 + Duration::from_secs(10), |item| {
      if let Inbound::Failed(f) = item
        && f.key() == k_b
      {
        b_failed_kind = Some(f.fault().kind());
      }
    })
    .expect("handle_deadline at t1+10s");
  assert_eq!(
    b_failed_kind,
    Some(ErrorKind::Timeout(Phase::Write)),
    "B's fresh 10s connection-window deadline must fire at t1+10s"
  );

  engine.release(t1 + Duration::from_secs(10), k_a);
  engine.release(t1 + Duration::from_secs(10), k_b);
}

#[test]
fn released_server_stream_batched_end_stream_and_reset_updates_clocks_and_counts() {
  use crate::engine::Server;
  use fulmar_proto::{ResponseHead, StatusCode};
  use peer::ClientPeer;

  let t0 = Instant::now();
  let opts = Options::server().with_keep_alive(None).with_timeouts(
    Timeouts::server()
      .with_write(Some(Duration::from_secs(10)))
      .with_body(None)
      .with_idle(None)
      .with_request_head(None),
  );
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("server engine");
  let mut client = ClientPeer::with_limits(
    h2_proto::Limits::for_client()
      .with_connection_window_size(65_535)
      .expect("client conn win"),
  );
  client.auto_release = false;
  let mut exposed = 0u64;

  // Handshake.
  let cli_preface = client.take_tx();
  engine
    .receive(t0, &cli_preface, |_| {})
    .expect("srv hs recv");
  loop {
    engine.fill(t0);
    let mut slices = [IoSlice::new(&[]); 64];
    let n = engine.outbound().slices(&mut slices);
    let mut buf = Vec::new();
    for s in &slices[..n] {
      buf.extend_from_slice(s);
    }
    if buf.is_empty() {
      break;
    }
    engine.taken(buf.len()).expect("taken");
    exposed += buf.len() as u64;
    engine.written(t0, exposed, exposed);
    client.feed(&buf).expect("cli feed");
  }
  let cli_ack = client.take_tx();
  if !cli_ack.is_empty() {
    engine.receive(t0, &cli_ack, |_| {}).expect("srv hs ack");
  }

  // Client opens a streaming POST (not ended yet).
  let sid = client
    .send_request_head(
      &[
        (b":method".to_vec(), b"POST".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"a.example".to_vec()),
        (b":path".to_vec(), b"/upload".to_vec()),
      ],
      false,
    )
    .expect("send req");
  let req_wire = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &req_wire, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("srv recv req");
  let key = key.expect("server stream key");

  // Server sends a streaming response exceeding the 65,535-octet connection window, finishes the
  // body, and releases the slot while outbound DATA stays queued waiting on the window.
  let _ = engine
    .respond(
      t0,
      key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    )
    .expect("respond");
  let _ = engine
    .send(t0, key, Bytes::from(vec![b'r'; 65_535 + 4_096]))
    .expect("send");
  engine.finish(t0, key, None).expect("finish");
  loop {
    engine.fill(t0);
    let mut slices = [IoSlice::new(&[]); 64];
    let n = engine.outbound().slices(&mut slices);
    let mut buf = Vec::new();
    for s in &slices[..n] {
      buf.extend_from_slice(s);
    }
    if buf.is_empty() {
      break;
    }
    engine.taken(buf.len()).expect("taken");
    exposed += buf.len() as u64;
    engine.written(t0, exposed, exposed);
    client.feed(&buf).expect("cli feed");
  }
  engine.release(t0, key);
  assert_eq!(engine.core.conn_send_window_available(), 0);
  assert_eq!(engine.streams_with_octets, 1);
  assert!(engine.conn_window_clock.runs());
  assert_eq!(engine.counted_streams, 1);

  // Client sends `DATA(END_STREAM)` followed immediately by `RST_STREAM(CANCEL)` in ONE wire
  // buffer so `on_recv_half_ended` queues `round_looks` and `handle_rst_stream` closes `core` in
  // the same `handle_bytes` call.
  let _ = client
    .send_data_chunk(sid, b"tail", true)
    .expect("data end");
  client.reset(sid, H2Error::Cancel);
  let batch = client.take_tx();

  let t1 = t0 + Duration::from_secs(2);
  engine
    .receive(t1, &batch, |_| {})
    .expect("srv recv batched end_stream + reset");

  assert_eq!(
    engine.streams_with_octets, 0,
    "batched END_STREAM + RST_STREAM must not leak streams_with_octets"
  );
  assert!(
    !engine.conn_window_clock.runs(),
    "conn_window_clock must stop once the sole released sender is reset"
  );
  assert_eq!(
    engine.counted_streams, 0,
    "server concurrency count must drop to 0 when the released slot retires"
  );
  assert_eq!(
    engine.stats().failed(),
    1,
    "batched reset must be accounted before the released slot retires"
  );
  assert!(
    engine.streams.is_empty(),
    "released slot must retire cleanly"
  );
}

#[test]
fn released_tunnel_batched_end_stream_and_reset_or_stream_error_retry_turns() {
  #[derive(Copy, Clone)]
  enum TailEvent {
    Cancel,
    StreamError,
    RefusedStream,
  }

  for tail in [
    TailEvent::Cancel,
    TailEvent::StreamError,
    TailEvent::RefusedStream,
  ] {
    let t0 = Instant::now();
    let opts = Options::client()
      .with_max_concurrent_streams(2)
      .with_keep_alive(None)
      .with_timeouts(
        Timeouts::client()
          .with_write(Some(Duration::from_secs(10)))
          .with_response_head(None)
          .with_body(None)
          .with_idle(None),
      );
    let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
    let mut peer = Peer::with_limits(
      h2_proto::Limits::for_server()
        .with_max_concurrent_streams(2)
        .with_connection_window_size(65_535)
        .expect("conn win"),
    );
    peer.auto_release = false;
    let mut exposed = 0u64;
    handshake(&mut engine, &mut peer, t0, &mut exposed);

    // Stream A is a CONNECT tunnel with window-blocked outbound DATA released after `finish`;
    // stream B stays active so `active_local_streams` never drops to 0.
    let mut connect_builder = HeadBuilder::new(Version::H2);
    connect_builder.method(b"CONNECT");
    connect_builder.scheme(b"https");
    connect_builder.authority(b"a.example:443");
    let connect_head = connect_builder.take_request().expect("connect head");

    let k_a = engine
      .request(
        t0,
        connect_head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k_a");
    let k_b = engine
      .request(
        t0,
        get_head("https://a.example/b"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k_b");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let sid_a = engine.streams.id(k_a).expect("sid_a");

    peer.send_response_head(sid_a, "200", &[]);
    let head_wire = peer.take_tx();
    engine.receive(t0, &head_wire, |_| {}).expect("recv head");

    let _ = engine
      .send(t0, k_a, Bytes::from(vec![b'a'; 65_535 + 4_096]))
      .expect("send a");
    engine.finish(t0, k_a, None).expect("finish a");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    assert_eq!(engine.core.conn_send_window_available(), 0);

    engine.release(t0, k_a);
    assert!(
      engine.streams.id(k_a).is_some(),
      "released tunnel with queued DATA must stay open until drained or reset"
    );

    // Queue two refusal retries behind the full concurrency limit.
    let k_r1 = engine
      .request(
        t0,
        get_head("https://a.example/retry-1"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default().with_after_refusal(true),
      )
      .expect("k_r1");
    let k_r2 = engine
      .request(
        t0,
        get_head("https://a.example/retry-2"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default().with_after_refusal(true),
      )
      .expect("k_r2");
    assert_eq!(engine.waiting_refusals, 2);
    assert!(engine.streams.id(k_r1).is_none());

    // Batch `DATA(END_STREAM)` + terminal event on the released stream A in one wire buffer.
    let _ = peer.send_data_chunk(sid_a, b"fin", true).expect("data end");
    let mut batch = match tail {
      TailEvent::Cancel => {
        peer.reset(sid_a, H2Error::Cancel);
        peer.take_tx()
      }
      TailEvent::RefusedStream => {
        peer.reset(sid_a, H2Error::RefusedStream);
        peer.take_tx()
      }
      TailEvent::StreamError => {
        let mut wire = peer.take_tx();
        let raw_id = sid_a.get().to_be_bytes();
        // Zero-length PRIORITY frame triggers `Event::StreamError(FrameSizeError)` on `sid_a`.
        wire.extend_from_slice(&[0, 0, 0, 0x02, 0, raw_id[0], raw_id[1], raw_id[2], raw_id[3]]);
        wire
      }
    };
    let t1 = t0 + Duration::from_secs(1);
    engine.receive(t1, &batch, |_| {}).expect("recv batch");
    batch.clear();
    flush_to_peer(&mut engine, &mut peer, t1, &mut exposed);

    assert!(
      engine.streams.get(k_a).is_none(),
      "released stream A must retire"
    );
    match tail {
      TailEvent::Cancel | TailEvent::StreamError => {
        assert!(
          engine.streams.id(k_r1).is_some(),
          "non-refused termination of released stream must release one waiting retry"
        );
        assert!(
          engine.streams.id(k_r2).is_none(),
          "at most one waiting retry may open per terminated stream"
        );
        assert_eq!(engine.waiting_refusals, 1);
      }
      TailEvent::RefusedStream => {
        assert!(
          engine.streams.id(k_r1).is_none(),
          "REFUSED_STREAM must not release any waiting retry"
        );
        assert!(engine.streams.id(k_r2).is_none());
        assert_eq!(engine.waiting_refusals, 2);
      }
    }

    engine.release(t1, k_b);
    engine.release(t1, k_r1);
    engine.release(t1, k_r2);
  }
}

#[test]
fn expect_continue_final_response_with_batched_refused_stream_grants_zero_retries() {
  let t0 = Instant::now();
  let opts = Options::client().with_max_concurrent_streams(2);
  let mut engine = Engine::<Client, Bytes>::new(&opts, t0).expect("engine");
  let mut peer = Peer::with_limits(h2_proto::Limits::for_server().with_max_concurrent_streams(2));
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k_a = engine
    .request(
      t0,
      post_head("https://a.example/expect"),
      BodyLength::Exact(16),
      false,
      RequestSettings::default().with_expects_continue(true),
    )
    .expect("k_a");
  let k_b = engine
    .request(
      t0,
      get_head("https://a.example/b"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k_b");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  let sid_a = engine.streams.id(k_a).expect("sid_a");

  let k_retry = engine
    .request(
      t0,
      get_head("https://a.example/retry"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default().with_after_refusal(true),
    )
    .expect("k_retry");
  assert_eq!(engine.waiting_refusals, 1);
  assert!(engine.streams.id(k_retry).is_none());

  // Peer sends a final END_STREAM response followed by RST_STREAM(REFUSED_STREAM) in the same
  // batch while stream B stays open.
  peer.send_response(sid_a, "413", &[], b"", None);
  peer.reset(sid_a, H2Error::RefusedStream);
  let wire = peer.take_tx();

  let t1 = t0 + Duration::from_secs(1);
  engine.receive(t1, &wire, |_| {}).expect("recv batch");
  flush_to_peer(&mut engine, &mut peer, t1, &mut exposed);

  assert!(
    engine.streams.id(k_retry).is_none(),
    "batched final response + REFUSED_STREAM must not grant a retry turn via superseded CANCEL"
  );
  assert_eq!(engine.waiting_refusals, 1);

  engine.release(t1, k_a);
  engine.release(t1, k_b);
  engine.release(t1, k_retry);
}

#[test]
fn trailers_only_request_omits_expect_continue() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  let k = engine
    .request(
      t0,
      post_head("https://a.example/trailers-only"),
      BodyLength::Exact(0),
      false,
      RequestSettings::default().with_expects_continue(true),
    )
    .expect("req");
  let mut tr = Fields::new();
  tr.append("x-digest", "ok").unwrap();
  engine.finish(t0, k, Some(tr)).expect("finish trailers");
  flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  let sid = StreamId::new(1).expect("s1");
  let st = peer.streams.get(&sid).expect("peer received stream 1");
  assert!(st.headers_complete, "request head must arrive");
  assert!(
    !st
      .headers
      .iter()
      .any(|f| f.name.eq_ignore_ascii_case(b"expect")),
    "trailers alone must not send Expect header: {:?}",
    st.headers
  );
  assert!(
    st.trailers_complete && st.end_stream,
    "trailers must go out immediately without waiting for 100 Continue"
  );
  assert!(
    st.trailers
      .iter()
      .any(|f| f.name == b"x-digest" && f.value == b"ok"),
    "trailers must carry x-digest: ok: {:?}",
    st.trailers
  );
  engine.release(t0, k);
}

// RFC 9110 §15.1: a client MUST understand the class of any unrecognized status
// code (1xx interim, 2xx..=5xx final) and treat it as equivalent to the x00
// status code of that class.
#[test]
fn client_handles_unrecognized_status_codes_by_class() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut peer, t0, &mut exposed);

  struct StatusCase<'a> {
    uri: &'a str,
    interim: Option<&'a str>,
    status_str: &'a str,
    expected_status: u16,
    extra: &'a [(&'a str, &'a str)],
    body: &'a [u8],
  }

  let cases = [
    StatusCase {
      uri: "https://a.example/199",
      interim: Some("199"),
      status_str: "200",
      expected_status: 200,
      extra: &[],
      body: b"ok",
    },
    StatusCase {
      uri: "https://a.example/299",
      interim: None,
      status_str: "299",
      expected_status: 299,
      extra: &[],
      body: b"299",
    },
    StatusCase {
      uri: "https://a.example/399",
      interim: None,
      status_str: "399",
      expected_status: 399,
      extra: &[("location", "/next")],
      body: b"399",
    },
    StatusCase {
      uri: "https://a.example/471",
      interim: None,
      status_str: "471",
      expected_status: 471,
      extra: &[],
      body: b"471",
    },
    StatusCase {
      uri: "https://a.example/599",
      interim: None,
      status_str: "599",
      expected_status: 599,
      extra: &[],
      body: b"599",
    },
  ];

  for StatusCase {
    uri,
    interim,
    status_str,
    expected_status,
    extra,
    body,
  } in cases
  {
    let key = engine
      .request(
        t0,
        get_head(uri),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("request");
    flush_to_peer(&mut engine, &mut peer, t0, &mut exposed);
    let sid = engine.streams.id(key).expect("sid");

    if let Some(code) = interim {
      peer.send_interim(sid, code, &[("x-note", "hi")]);
    }
    peer.send_response(sid, status_str, extra, body, None);
    let wire = peer.take_tx();

    let mut interims = Vec::new();
    let mut final_status = None;
    let mut got_location = None;
    let mut recv_body = Vec::new();
    let mut failed = false;

    engine
      .receive(t0, &wire, |item| match item {
        Inbound::Interim(mut resp) => {
          let h = resp.head().expect("interim head");
          interims.push(h.status().code());
        }
        Inbound::Response(mut resp) => {
          let h = resp.head().expect("resp head");
          final_status = Some(h.status().code());
          if let Some(loc) = h.fields().get("location") {
            got_location = Some(loc.to_vec());
          }
        }
        Inbound::Data(d) => {
          recv_body.extend_from_slice(d.payload());
        }
        Inbound::Failed(_) => failed = true,
        _ => {}
      })
      .expect("receive");

    assert!(!failed, "status {status_str} must not fail stream");
    if interim.is_some() {
      assert_eq!(interims, vec![199]);
    } else {
      assert!(interims.is_empty());
    }
    assert_eq!(final_status, Some(expected_status));
    if !extra.is_empty() {
      assert_eq!(got_location.as_deref(), Some(b"/next".as_slice()));
    }
    assert_eq!(recv_body, body);
    assert_eq!(engine.stage(), Stage::Open);
    engine.release(t0, key);
  }
}
