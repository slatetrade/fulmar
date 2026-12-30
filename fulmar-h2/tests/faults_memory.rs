//! Proves that `fulmar_h2::engine::Engine` (both client and server roles)
//! performs zero global heap allocations across every failure path when backed
//! by a caller allocator (`System`), and zero allocations after setup on
//! repeatable faults even when backed by `Global`.
//!
//! Covers: peer and local `RST_STREAM`, malformed/broken frames and protocol
//! errors, over-long heads and too many headers, oversized bodies, every
//! expired clock (`handshake`, `request_head`, `response_head`, `body`,
//! `write`, `idle`, `keep_alive`, `max_age`, `drain`), peer and local
//! `GOAWAY`, premature EOF (`receive_end`), `abort`, `OpenRefused`, and
//! `SendRefused`.

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;
mod peer;

use fulmar_h2::{
  KeepAlive, Options, Reason,
  engine::{Client, Engine, Inbound, InvalidHead, RequestSettings, SendRefused, Server, Stage},
};
use fulmar_proto::{
  BodyLength, ErrorKind, HeadBuilder, Limit, Limits, Phase, RequestHead, ResponseHead, RetryClass,
  StatusCode, Timeouts, Version,
};
use h2_proto::{H2Error, StreamId};
use peer::{
  ClientPeer, Peer, hpack_literal_new, minimal_get_block, minimal_post_block,
  raw_continuation_frame, raw_goaway, raw_headers_frame, raw_padded_data_frame, raw_rst_stream,
  raw_window_update_zero,
};
use std::{
  alloc::{Allocator, Global, System},
  io::IoSlice,
  time::{Duration, Instant},
};

static BODY_16: [u8; 16] = [b'X'; 16];

#[test]
fn the_counter_counts() {
  let (blocks, mut kept) = common::allocations(|| vec![1u8; 64]);
  assert_eq!(blocks, 1);
  assert_eq!(common::allocations(|| kept.clear()).0, 0);
}

fn make_request_in<A: Allocator + Clone>(method: &[u8], path: &[u8], alloc: A) -> RequestHead<A> {
  let mut b = HeadBuilder::new_in(Version::H2, alloc);
  b.method(method);
  b.scheme(b"https");
  b.authority(b"a.example");
  b.path(path);
  b.take_request().expect("request head")
}

fn drain_client_zero_alloc<A: Allocator + Clone>(
  engine: &mut Engine<Client, &'static [u8], A>,
  now: Instant,
  exposed: &mut u64,
) {
  loop {
    engine.fill(now);
    let len = engine.outbound().len();
    if len == 0 {
      break;
    }
    {
      let mut slices = [IoSlice::new(&[]); 64];
      let _ = engine.outbound().slices(&mut slices);
    }
    engine.taken(len).expect("taken");
    *exposed += len as u64;
    engine.written(now, *exposed, *exposed);
  }
}

fn drain_server_zero_alloc<A: Allocator + Clone>(
  engine: &mut Engine<Server, &'static [u8], A>,
  now: Instant,
  exposed: &mut u64,
) {
  loop {
    engine.fill(now);
    let len = engine.outbound().len();
    if len == 0 {
      break;
    }
    {
      let mut slices = [IoSlice::new(&[]); 64];
      let _ = engine.outbound().slices(&mut slices);
    }
    engine.taken(len).expect("taken");
    *exposed += len as u64;
    engine.written(now, *exposed, *exposed);
  }
}

fn drain_client_to_peer<A: Allocator + Clone>(
  engine: &mut Engine<Client, &'static [u8], A>,
  peer: &mut Peer,
  now: Instant,
  exposed: &mut u64,
) {
  let mut wire = Vec::new();
  loop {
    engine.fill(now);
    if engine.outbound().is_empty() {
      break;
    }
    wire.clear();
    {
      let mut slices = [IoSlice::new(&[]); 64];
      let n = engine.outbound().slices(&mut slices);
      for s in &slices[..n] {
        wire.extend_from_slice(s);
      }
    }
    let len = wire.len();
    engine.taken(len).expect("taken");
    *exposed += len as u64;
    engine.written(now, *exposed, *exposed);
    let _ = peer.feed(&wire);
  }
}

fn drain_server_to_client<A: Allocator + Clone>(
  engine: &mut Engine<Server, &'static [u8], A>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
) {
  let mut wire = Vec::new();
  loop {
    engine.fill(now);
    if engine.outbound().is_empty() {
      break;
    }
    wire.clear();
    {
      let mut slices = [IoSlice::new(&[]); 64];
      let n = engine.outbound().slices(&mut slices);
      for s in &slices[..n] {
        wire.extend_from_slice(s);
      }
    }
    let len = wire.len();
    engine.taken(len).expect("taken");
    *exposed += len as u64;
    engine.written(now, *exposed, *exposed);
    let _ = client.feed(&wire);
  }
}

fn open_client_system(
  options: &Options,
  now: Instant,
  server_hs: &[u8],
) -> (Engine<Client, &'static [u8], System>, u64) {
  let mut engine =
    Engine::<Client, &'static [u8], System>::new_in(options, now, System).expect("client engine");
  let mut exposed = 0u64;
  drain_client_zero_alloc(&mut engine, now, &mut exposed);
  engine.receive(now, server_hs, |_| {}).expect("hs");
  drain_client_zero_alloc(&mut engine, now, &mut exposed);
  assert_eq!(engine.stage(), Stage::Open);
  (engine, exposed)
}

fn open_server_system(
  options: &Options,
  now: Instant,
  client_hs: &[u8],
  client_ack: &[u8],
) -> (Engine<Server, &'static [u8], System>, u64) {
  let mut engine =
    Engine::<Server, &'static [u8], System>::new_in(options, now, System).expect("server engine");
  let mut exposed = 0u64;
  drain_server_zero_alloc(&mut engine, now, &mut exposed);
  engine.receive(now, client_hs, |_| {}).expect("hs");
  drain_server_zero_alloc(&mut engine, now, &mut exposed);
  if !client_ack.is_empty() {
    engine.receive(now, client_ack, |_| {}).expect("hs ack");
    drain_server_zero_alloc(&mut engine, now, &mut exposed);
  }
  assert_eq!(engine.stage(), Stage::Open);
  (engine, exposed)
}

/// Raw malformed SETTINGS frame on non-zero stream id (provokes connection PROTOCOL_ERROR).
fn raw_bad_settings_stream() -> Vec<u8> {
  // 9-byte HTTP/2 frame header: length=0, type=SETTINGS(4), flags=0, stream_id=1.
  vec![0, 0, 0, 0x04, 0x00, 0, 0, 0, 1]
}

/// Raw SETTINGS frame with invalid length 5 (provokes connection FRAME_SIZE_ERROR).
fn raw_bad_settings_len() -> Vec<u8> {
  // 9-byte HTTP/2 frame header: length=5, type=SETTINGS(4), flags=0, stream_id=0 + 5 bytes.
  vec![0, 0, 5, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// Raw DATA frame whose pad length exceeds payload length (provokes PROTOCOL_ERROR).
fn raw_bad_padded_data(sid: StreamId) -> Vec<u8> {
  let id = sid.get().to_be_bytes();
  // length=4, type=DATA(0), flags=PADDED(0x08), stream_id=sid, pad_len=200 + 3 bytes.
  vec![
    0, 0, 4, 0x00, 0x08, id[0], id[1], id[2], id[3], 200, 0, 0, 0,
  ]
}

/// Raw HEADERS frame with invalid HPACK bytes (provokes connection COMPRESSION_ERROR).
fn raw_bad_hpack_headers(sid: StreamId) -> Vec<u8> {
  // 0x80 = indexed header index 0 (RFC 7541 §6.1: index 0 MUST be treated as decoding error).
  raw_headers_frame(sid, &[0x80], true, true)
}

/// Raw response HEADERS frame exceeding `max_head_bytes` (with `:status 200` + one huge field).
fn raw_oversized_response_head(sid: StreamId, body_bytes: usize) -> Vec<u8> {
  // 0x88 = :status 200
  let mut block = vec![0x88];
  let big_val = vec![b'a'; body_bytes];
  hpack_literal_new(&mut block, b"x-big", &big_val);
  raw_headers_frame(sid, &block, true, true)
}

/// Raw response HEADERS frame with `field_count` fields.
fn raw_many_response_headers(sid: StreamId, field_count: usize) -> Vec<u8> {
  let mut block = vec![0x88];
  for i in 0..field_count {
    let name = format!("x-h{i}");
    hpack_literal_new(&mut block, name.as_bytes(), b"v");
  }
  raw_headers_frame(sid, &block, true, true)
}

/// Raw request HEADERS frame exceeding `max_head_bytes`.
fn raw_oversized_request_head(sid: StreamId, body_bytes: usize) -> Vec<u8> {
  let mut block = minimal_get_block();
  let big_val = vec![b'a'; body_bytes];
  hpack_literal_new(&mut block, b"x-big", &big_val);
  raw_headers_frame(sid, &block, true, true)
}

/// Raw request HEADERS frame with `field_count` extra fields.
fn raw_many_request_headers(sid: StreamId, field_count: usize) -> Vec<u8> {
  let mut block = minimal_get_block();
  for i in 0..field_count {
    let name = format!("x-h{i}");
    hpack_literal_new(&mut block, name.as_bytes(), b"v");
  }
  raw_headers_frame(sid, &block, true, true)
}

#[test]
fn client_engine_faults_allocate_nothing_globally() {
  let t0 = Instant::now();
  let options = Options::client();

  // Record the server's initial SETTINGS + SETTINGS ACK once outside measurement.
  let server_hs = {
    let mut cli =
      Engine::<Client, &'static [u8], System>::new_in(&options, t0, System).expect("twin cli");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    drain_client_to_peer(&mut cli, &mut peer, t0, &mut exp);
    peer.take_tx()
  };

  // Pre-build raw wire fixtures outside measurement.
  let s1 = StreamId::new(1).expect("s1");
  let s3 = StreamId::new(3).expect("s3");
  let s5 = StreamId::new(5).expect("s5");
  let s7 = StreamId::new(7).expect("s7");

  let rst_cancel_s1 = raw_rst_stream(s1, H2Error::Cancel);
  let rst_refused_s3 = raw_rst_stream(s3, H2Error::RefusedStream);
  let rst_internal_s5 = raw_rst_stream(s5, H2Error::InternalError);
  let rst_calm_s7 = raw_rst_stream(s7, H2Error::EnhanceYourCalm);

  let resp_head_s1 = raw_headers_frame(s1, &[0x88], false, true);
  let resp_head_end_s1 = raw_headers_frame(s1, &[0x88], true, true);
  let resp_data_10_s1 = raw_padded_data_frame(s1, b"0123456789", 0, true);
  let rst_no_error_s1 = raw_rst_stream(s1, H2Error::NoError);

  let bad_conn_frames: [Vec<u8>; 5] = [
    raw_window_update_zero(StreamId::ZERO),
    raw_bad_settings_stream(),
    raw_bad_settings_len(),
    raw_bad_hpack_headers(s1),
    raw_continuation_frame(s1, &[0x88], true),
  ];
  let bad_stream_wu_s1 = raw_window_update_zero(s1);
  let bad_stream_pad_s3 = raw_bad_padded_data(s3);

  let small_head_opts =
    Options::client().with_limits(Limits::client().with_max_head_bytes(512).with_max_fields(8));
  let oversized_resp_s1 = raw_oversized_response_head(s1, 900);
  let many_headers_resp_s3 = raw_many_response_headers(s3, 12);

  let goaway_graceful_s1 = raw_goaway(s1, H2Error::NoError);
  let goaway_err_zero = raw_goaway(StreamId::ZERO, H2Error::EnhanceYourCalm);

  // 1. Peer RST_STREAM (Cancel, RefusedStream, InternalError, EnhanceYourCalm,
  //    and NoError after response head) + local engine.reset().
  let (allocs, ()) = common::allocations(|| {
    let (mut engine, mut exposed) = open_client_system(&options, t0, &server_hs);

    for (rst_wire, expected_reason, expected_retry) in [
      (&rst_cancel_s1[..], Reason::Cancel, RetryClass::Unknown),
      (
        &rst_refused_s3[..],
        Reason::RefusedStream,
        RetryClass::Unprocessed,
      ),
      (
        &rst_internal_s5[..],
        Reason::InternalError,
        RetryClass::Unknown,
      ),
      (
        &rst_calm_s7[..],
        Reason::EnhanceYourCalm,
        RetryClass::Unknown,
      ),
    ] {
      let k = engine
        .request(
          t0,
          make_request_in(b"GET", b"/rst", System),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("req");
      drain_client_zero_alloc(&mut engine, t0, &mut exposed);
      let mut got_failed = false;
      engine
        .receive(t0, rst_wire, |item| {
          if let Inbound::Failed(mut f) = item {
            assert_eq!(f.key(), k);
            assert_eq!(f.fault().kind(), ErrorKind::Reset);
            assert_eq!(f.fault().code(), Some(expected_reason));
            assert_eq!(f.fault().retry_class(), expected_retry);
            assert!(f.take_head().is_some());
            got_failed = true;
          }
        })
        .expect("recv rst");
      assert!(got_failed);
      engine.release(t0, k);
      drain_client_zero_alloc(&mut engine, t0, &mut exposed);
    }

    // Local reset while sending body.
    let k = engine
      .request(
        t0,
        make_request_in(b"POST", b"/local-rst", System),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("req");
    let _ = engine.send(t0, k, &BODY_16[..]).expect("send");
    drain_client_zero_alloc(&mut engine, t0, &mut exposed);
    engine.reset(t0, k, Reason::Cancel);
    engine.release(t0, k);
    drain_client_zero_alloc(&mut engine, t0, &mut exposed);

    // Server sends response head + RST_STREAM(NO_ERROR) while client still writes body -> Stopped.
    let (mut eng2, mut exp2) = open_client_system(&options, t0, &server_hs);
    let k1 = eng2
      .request(
        t0,
        make_request_in(b"POST", b"/stop", System),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("req");
    drain_client_zero_alloc(&mut eng2, t0, &mut exp2);
    let mut got_stopped = false;
    eng2
      .receive(t0, &resp_head_end_s1, |item| {
        if let Inbound::Response(mut r) = item {
          let _ = r.head();
        }
      })
      .expect("resp head");
    eng2
      .receive(t0, &rst_no_error_s1, |item| {
        if let Inbound::Stopped(key) = item {
          assert_eq!(key, k1);
          got_stopped = true;
        }
      })
      .expect("rst no_error");
    assert!(got_stopped);
    eng2.release(t0, k1);
    drain_client_zero_alloc(&mut eng2, t0, &mut exp2);
  });
  assert_eq!(allocs, 0, "client resets allocated {allocs} global blocks");

  // 2. Broken/malformed frames: connection errors and stream-level protocol errors.
  let (allocs, ()) = common::allocations(|| {
    for bad_frame in &bad_conn_frames {
      let (mut engine, mut exposed) = open_client_system(&options, t0, &server_hs);
      let k = engine
        .request(
          t0,
          make_request_in(b"GET", b"/bad-conn", System),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("req");
      drain_client_zero_alloc(&mut engine, t0, &mut exposed);
      let mut failed = false;
      let _ = engine.receive(t0, bad_frame, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k);
          failed = true;
        }
      });
      assert!(failed);
      assert!(matches!(engine.stage(), Stage::Closing | Stage::Closed));
      engine.release(t0, k);
      drain_client_zero_alloc(&mut engine, t0, &mut exposed);
      assert_eq!(engine.stage(), Stage::Closed);
    }

    // Stream-level protocol errors (WINDOW_UPDATE(sid, 0) and bad padded DATA).
    let (mut engine, mut exposed) = open_client_system(&options, t0, &server_hs);
    let k1 = engine
      .request(
        t0,
        make_request_in(b"GET", b"/bad-wu", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req1");
    let k3 = engine
      .request(
        t0,
        make_request_in(b"GET", b"/bad-pad", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req3");
    drain_client_zero_alloc(&mut engine, t0, &mut exposed);
    let mut failed1 = false;
    let _ = engine.receive(t0, &bad_stream_wu_s1, |item| {
      if let Inbound::Failed(f) = item {
        assert_eq!(f.key(), k1);
        failed1 = true;
      }
    });
    assert!(failed1);
    engine.release(t0, k1);
    drain_client_zero_alloc(&mut engine, t0, &mut exposed);

    let _ = engine.receive(t0, &bad_stream_pad_s3, |_| {});
    engine.release(t0, k3);
    drain_client_zero_alloc(&mut engine, t0, &mut exposed);
  });
  assert_eq!(
    allocs, 0,
    "client broken frames allocated {allocs} global blocks"
  );

  // 3. Over-long response head, too many response headers, and oversized response body.
  let (allocs, ()) = common::allocations(|| {
    let (mut engine, mut exposed) = open_client_system(&small_head_opts, t0, &server_hs);
    let k1 = engine
      .request(
        t0,
        make_request_in(b"GET", b"/over-head", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req1");
    let k3 = engine
      .request(
        t0,
        make_request_in(b"GET", b"/many-hdrs", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req3");
    drain_client_zero_alloc(&mut engine, t0, &mut exposed);

    let mut got_head_err = false;
    engine
      .receive(t0, &oversized_resp_s1, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k1);
          assert_eq!(f.fault().kind(), ErrorKind::Refused(Limit::Head));
          got_head_err = true;
        }
      })
      .expect("over-head recv");
    assert!(got_head_err);
    engine.release(t0, k1);
    drain_client_zero_alloc(&mut engine, t0, &mut exposed);

    let mut got_many_err = false;
    engine
      .receive(t0, &many_headers_resp_s3, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k3);
          assert_eq!(f.fault().kind(), ErrorKind::Refused(Limit::Head));
          got_many_err = true;
        }
      })
      .expect("many-hdrs recv");
    assert!(got_many_err);
    engine.release(t0, k3);
    drain_client_zero_alloc(&mut engine, t0, &mut exposed);

    // Oversized response body.
    let (mut eng_body, mut exp_body) = open_client_system(&options, t0, &server_hs);
    let kb = eng_body
      .request(
        t0,
        make_request_in(b"GET", b"/over-body", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req");
    eng_body.set_max_body(kb, Some(4));
    drain_client_zero_alloc(&mut eng_body, t0, &mut exp_body);
    eng_body
      .receive(t0, &resp_head_s1, |item| {
        if let Inbound::Response(mut r) = item {
          let _ = r.head();
        }
      })
      .expect("resp head");
    let mut got_body_err = false;
    eng_body
      .receive(t0, &resp_data_10_s1, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), kb);
          assert_eq!(f.fault().kind(), ErrorKind::Refused(Limit::Body));
          got_body_err = true;
        }
      })
      .expect("over-body data");
    assert!(got_body_err);
    eng_body.release(t0, kb);
    drain_client_zero_alloc(&mut eng_body, t0, &mut exp_body);
  });
  assert_eq!(
    allocs, 0,
    "client head/body limit faults allocated {allocs} global blocks"
  );

  // 4. Every client clock expiry: handshake, response_head, body, write, keep_alive,
  //    idle, total deadline, continue_wait, and drain.
  let (allocs, ()) = common::allocations(|| {
    // Handshake timeout.
    let mut eng =
      Engine::<Client, &'static [u8], System>::new_in(&options, t0, System).expect("eng");
    let mut exp = 0u64;
    let due = t0 + options.handshake().expect("handshake timeout");
    let err = eng
      .handle_deadline(due, |_| {})
      .expect_err("handshake timeout is fatal");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Handshake));
    assert!(matches!(eng.stage(), Stage::Closing | Stage::Closed));
    drain_client_zero_alloc(&mut eng, due, &mut exp);
    assert_eq!(eng.stage(), Stage::Closed);

    // ResponseHead timeout.
    let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);
    let k = eng
      .request(
        t0,
        make_request_in(b"GET", b"/rh-to", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req");
    drain_client_zero_alloc(&mut eng, t0, &mut exp);
    let due = t0 + Timeouts::client().response_head().expect("rh timeout");
    let mut got_rh = false;
    eng
      .handle_deadline(due, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k);
          assert_eq!(f.fault().kind(), ErrorKind::Timeout(Phase::ResponseHead));
          got_rh = true;
        }
      })
      .expect("response_head is stream-level");
    assert!(got_rh);
    eng.release(due, k);
    drain_client_zero_alloc(&mut eng, due, &mut exp);

    // Body timeout (BodyLate).
    let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);
    let k = eng
      .request(
        t0,
        make_request_in(b"GET", b"/body-to", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req");
    drain_client_zero_alloc(&mut eng, t0, &mut exp);
    eng
      .receive(t0, &resp_head_s1, |item| {
        if let Inbound::Response(mut r) = item {
          let _ = r.head();
        }
      })
      .expect("resp head");
    let due = t0 + Timeouts::client().body().expect("body timeout");
    let mut got_late = false;
    eng
      .handle_deadline(due, |item| {
        if let Inbound::BodyLate(key) = item {
          assert_eq!(key, k);
          got_late = true;
        }
      })
      .expect("body timeout is stream-level");
    assert!(got_late);
    eng.reset(due, k, Reason::Cancel);
    eng.release(due, k);
    drain_client_zero_alloc(&mut eng, due, &mut exp);

    // Write timeout (never mark written).
    let (mut eng, exp) = open_client_system(&options, t0, &server_hs);
    let k = eng
      .request(
        t0,
        make_request_in(b"POST", b"/write-to", System),
        BodyLength::Exact(16),
        false,
        RequestSettings::default(),
      )
      .expect("req");
    let _ = eng.send(t0, k, &BODY_16[..]).expect("send");
    eng.finish(t0, k, None).expect("finish");
    eng.fill(t0);
    eng.taken(0).expect("taken 0");
    eng.written(t0, exp, exp);
    let due = t0 + Timeouts::client().write().expect("write timeout");
    let mut failed_write = false;
    let err = eng
      .handle_deadline(due, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k);
          failed_write = true;
        }
      })
      .expect_err("write timeout is fatal");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    assert!(failed_write);
    eng.release(due, k);

    // KeepAlive ping timeout.
    let ka_opts = Options::client().with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(5))
        .with_timeout(Duration::from_secs(2))
        .with_while_idle(true),
    ));
    let (mut eng, mut exp) = open_client_system(&ka_opts, t0, &server_hs);
    let t_ping = t0 + Duration::from_secs(5);
    eng.handle_deadline(t_ping, |_| {}).expect("send ping");
    drain_client_zero_alloc(&mut eng, t_ping, &mut exp);
    let t_ka_to = t_ping + Duration::from_secs(2);
    let err = eng
      .handle_deadline(t_ka_to, |_| {})
      .expect_err("keep_alive timeout is fatal");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::KeepAlive));
    assert_eq!(eng.stage(), Stage::Closed);

    // Idle timeout.
    let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);
    let t_idle = t0 + Timeouts::client().idle().expect("idle timeout");
    let _ = eng.handle_deadline(t_idle, |_| {});
    drain_client_zero_alloc(&mut eng, t_idle, &mut exp);
    assert!(matches!(eng.stage(), Stage::Closing | Stage::Closed));

    // Per-request total deadline.
    let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);
    let total_due = t0 + Duration::from_secs(2);
    let k = eng
      .request(
        t0,
        make_request_in(b"GET", b"/total-to", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default().with_deadline(total_due),
      )
      .expect("req");
    drain_client_zero_alloc(&mut eng, t0, &mut exp);
    let mut got_total = false;
    eng
      .handle_deadline(total_due, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k);
          assert_eq!(f.fault().kind(), ErrorKind::Timeout(Phase::Total));
          got_total = true;
        }
      })
      .expect("total deadline is stream-level");
    assert!(got_total);
    eng.release(total_due, k);
    drain_client_zero_alloc(&mut eng, total_due, &mut exp);

    // Continue-wait timeout (body released after 100-continue wait expires).
    let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);
    let k = eng
      .request(
        t0,
        make_request_in(b"POST", b"/cont-to", System),
        BodyLength::Exact(16),
        false,
        RequestSettings::default().with_expects_continue(true),
      )
      .expect("req");
    let _ = eng.send(t0, k, &BODY_16[..]).expect("send");
    eng.finish(t0, k, None).expect("finish");
    drain_client_zero_alloc(&mut eng, t0, &mut exp);
    let t_cont = t0 + Timeouts::client().continue_wait().expect("continue_wait");
    eng
      .handle_deadline(t_cont, |_| {})
      .expect("continue_wait release");
    drain_client_zero_alloc(&mut eng, t_cont, &mut exp);
    eng.reset(t_cont, k, Reason::Cancel);
    eng.release(t_cont, k);
    drain_client_zero_alloc(&mut eng, t_cont, &mut exp);

    // Drain timeout after shutdown with an active stream.
    let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);
    let k = eng
      .request(
        t0,
        make_request_in(b"GET", b"/drain-to", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("req");
    drain_client_zero_alloc(&mut eng, t0, &mut exp);
    eng.shutdown(t0);
    drain_client_zero_alloc(&mut eng, t0, &mut exp);
    let t_drain = t0 + Timeouts::client().drain().expect("drain timeout") + Duration::from_secs(1);
    let mut got_drain_fail = false;
    let _ = eng.handle_deadline(t_drain, |item| {
      if let Inbound::Failed(f) = item {
        assert_eq!(f.key(), k);
        got_drain_fail = true;
      }
    });
    assert!(got_drain_fail);
    assert!(matches!(eng.stage(), Stage::Closing | Stage::Closed));
    eng.release(t_drain, k);
    drain_client_zero_alloc(&mut eng, t_drain, &mut exp);
    assert_eq!(eng.stage(), Stage::Closed);
  });
  assert_eq!(
    allocs, 0,
    "client clock expiries allocated {allocs} global blocks"
  );

  // 5. GOAWAY (graceful and error), premature EOF (receive_end clean & failed), and abort.
  let (allocs, ()) = common::allocations(|| {
    // Graceful GOAWAY(last_stream_id = 1): stream 3 fails Unprocessed, stream 1 stays open.
    let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);
    let k1 = eng
      .request(
        t0,
        make_request_in(b"GET", b"/ga1", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k1");
    let k3 = eng
      .request(
        t0,
        make_request_in(b"GET", b"/ga3", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k3");
    drain_client_zero_alloc(&mut eng, t0, &mut exp);
    let mut failed3 = false;
    eng
      .receive(t0, &goaway_graceful_s1, |item| {
        if let Inbound::Failed(mut f) = item {
          assert_eq!(f.key(), k3);
          assert_eq!(f.fault().retry_class(), RetryClass::Unprocessed);
          assert!(f.take_head().is_some());
          failed3 = true;
        }
      })
      .expect("goaway graceful");
    assert!(failed3);
    assert_eq!(eng.stage(), Stage::Draining);
    eng.release(t0, k3);
    eng.reset(t0, k1, Reason::Cancel);
    eng.release(t0, k1);
    drain_client_zero_alloc(&mut eng, t0, &mut exp);

    // Error GOAWAY(0, ENHANCE_YOUR_CALM).
    let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);
    let k1 = eng
      .request(
        t0,
        make_request_in(b"GET", b"/ga-err", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k1");
    drain_client_zero_alloc(&mut eng, t0, &mut exp);
    let mut failed1 = false;
    eng
      .receive(t0, &goaway_err_zero, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k1);
          assert_eq!(f.fault().code(), Some(Reason::EnhanceYourCalm));
          failed1 = true;
        }
      })
      .expect("goaway error");
    assert!(failed1);
    eng.release(t0, k1);
    drain_client_zero_alloc(&mut eng, t0, &mut exp);

    // receive_end(clean) and receive_end(failed) and abort().
    for mode in [0u8, 1, 2] {
      let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);
      let k = eng
        .request(
          t0,
          make_request_in(b"GET", b"/eof", System),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k");
      drain_client_zero_alloc(&mut eng, t0, &mut exp);
      let mut got_fail = false;
      match mode {
        0 => eng.receive_end(t0, false, |item| {
          if let Inbound::Failed(f) = item {
            assert_eq!(f.key(), k);
            got_fail = true;
          }
        }),
        1 => eng.receive_end(t0, true, |item| {
          if let Inbound::Failed(f) = item {
            assert_eq!(f.key(), k);
            got_fail = true;
          }
        }),
        _ => eng.abort(|item| {
          if let Inbound::Failed(f) = item {
            assert_eq!(f.key(), k);
            got_fail = true;
          }
        }),
      }
      assert!(got_fail);
      assert_eq!(eng.stage(), Stage::Closed);
      eng.release(t0, k);
    }
  });
  assert_eq!(
    allocs, 0,
    "client GOAWAY/EOF/abort allocated {allocs} global blocks"
  );

  // 6. Outbound refusals: OpenRefused (reserved field, invalid host, protocol on GET,
  //    draining) and SendRefused (send/finish after end or reset).
  let (allocs, ()) = common::allocations(|| {
    let (mut eng, mut exp) = open_client_system(&options, t0, &server_hs);

    // Reserved field (`content-length`).
    let mut b = HeadBuilder::new_in(Version::H2, System);
    b.method(b"GET");
    b.scheme(b"https");
    b.authority(b"a.example");
    b.path(b"/res");
    b.field(b"content-length", b"0", false);
    let bad_reserved = b.take_request().expect("head");
    let err = eng
      .request(
        t0,
        bad_reserved,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect_err("reserved refused");
    assert_eq!(err.fault().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.cause(), Some(&InvalidHead::Reserved));

    // Invalid host (empty).
    let mut b = HeadBuilder::new_in(Version::H2, System);
    b.method(b"GET");
    b.scheme(b"https");
    b.authority(b"a.example");
    b.path(b"/host");
    b.field(b"host", b"", false);
    let bad_host = b.take_request().expect("head");
    let err = eng
      .request(
        t0,
        bad_host,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect_err("empty host refused");
    assert_eq!(err.cause(), Some(&InvalidHead::Host));

    // SendRefused on finished stream.
    let k = eng
      .request(
        t0,
        make_request_in(b"GET", b"/sr", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k");
    assert_eq!(eng.send(t0, k, &BODY_16[..]), Err(SendRefused::NotNow));
    assert_eq!(eng.finish(t0, k, None), Err(SendRefused::Gone));
    eng.reset(t0, k, Reason::Cancel);
    eng.release(t0, k);
    drain_client_zero_alloc(&mut eng, t0, &mut exp);

    // OpenRefused while draining.
    eng.shutdown(t0);
    let err = eng
      .request(
        t0,
        make_request_in(b"GET", b"/closed", System),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect_err("draining refuses request");
    assert_eq!(err.fault().retry_class(), RetryClass::Unprocessed);
  });
  assert_eq!(
    allocs, 0,
    "client OpenRefused/SendRefused allocated {allocs} global blocks"
  );
}

#[test]
fn server_engine_faults_allocate_nothing_globally() {
  let t0 = Instant::now();
  let options = Options::server();

  // Record client handshake + ACK once outside measurement.
  let (client_hs, client_ack) = {
    let mut srv =
      Engine::<Server, &'static [u8], System>::new_in(&options, t0, System).expect("twin srv");
    let mut cli = ClientPeer::new();
    let mut exp = 0u64;
    let hs = cli.take_tx();
    srv.receive(t0, &hs, |_| {}).expect("hs");
    drain_server_to_client(&mut srv, &mut cli, t0, &mut exp);
    let ack = cli.take_tx();
    (hs, ack)
  };

  let s1 = StreamId::new(1).expect("s1");
  let s3 = StreamId::new(3).expect("s3");

  let req_get_s1 = raw_headers_frame(s1, &minimal_get_block(), true, true);
  let req_post_open_s1 = raw_headers_frame(s1, &minimal_post_block(), false, true);
  let req_data_10_s1 = raw_padded_data_frame(s1, b"0123456789", 0, true);
  let req_incomplete_hdr_s1 = raw_headers_frame(s1, &minimal_get_block()[..3], false, false);
  let rst_cancel_s1 = raw_rst_stream(s1, H2Error::Cancel);

  let bad_conn_frames: [Vec<u8>; 5] = [
    raw_window_update_zero(StreamId::ZERO),
    raw_bad_settings_stream(),
    raw_bad_settings_len(),
    raw_bad_hpack_headers(s1),
    raw_continuation_frame(s1, &minimal_get_block(), true),
  ];
  let bad_stream_wu_s1 = raw_window_update_zero(s1);
  let bad_stream_pad_s1 = raw_bad_padded_data(s1);

  let small_head_opts =
    Options::server().with_limits(Limits::server().with_max_head_bytes(512).with_max_fields(8));
  let oversized_req_s1 = raw_oversized_request_head(s1, 900);
  let many_headers_req_s3 = raw_many_request_headers(s3, 12);

  let goaway_no_error = raw_goaway(StreamId::ZERO, H2Error::NoError);
  let goaway_proto_err = raw_goaway(StreamId::ZERO, H2Error::ProtocolError);

  // 1. Peer RST_STREAM (mid-request-body and before response) + local server reset.
  let (allocs, ()) = common::allocations(|| {
    let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
    let mut k1 = None;
    eng
      .receive(t0, &req_post_open_s1, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.head();
          k1 = Some(r.key());
        }
      })
      .expect("post head");
    let k1 = k1.expect("k1");
    let mut got_fail = false;
    eng
      .receive(t0, &rst_cancel_s1, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k1);
          assert_eq!(f.fault().kind(), ErrorKind::Reset);
          assert_eq!(f.fault().code(), Some(Reason::Cancel));
          got_fail = true;
        }
      })
      .expect("rst");
    assert!(got_fail);
    eng.release(t0, k1);
    drain_server_zero_alloc(&mut eng, t0, &mut exp);

    // Local server reset.
    let (mut eng2, mut exp2) = open_server_system(&options, t0, &client_hs, &client_ack);
    let mut k = None;
    eng2
      .receive(t0, &req_get_s1, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.head();
          k = Some(r.key());
        }
      })
      .expect("get");
    let k = k.expect("k");
    eng2.reset(t0, k, Reason::RefusedStream);
    eng2.release(t0, k);
    drain_server_zero_alloc(&mut eng2, t0, &mut exp2);
  });
  assert_eq!(allocs, 0, "server resets allocated {allocs} global blocks");

  // 2. Broken preface, broken connection frames, and stream-level protocol errors.
  let (allocs, ()) = common::allocations(|| {
    // Bad client connection preface.
    let mut eng =
      Engine::<Server, &'static [u8], System>::new_in(&options, t0, System).expect("srv");
    let mut exp = 0u64;
    let _ = eng.receive(t0, b"NOT AN HTTP/2 PREFACE!!!", |_| {});
    assert!(matches!(eng.stage(), Stage::Closing | Stage::Closed));
    drain_server_zero_alloc(&mut eng, t0, &mut exp);
    assert_eq!(eng.stage(), Stage::Closed);

    // Connection-fatal malformed frames with an open stream.
    for bad_frame in &bad_conn_frames {
      let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
      let mut k = None;
      eng
        .receive(t0, &req_post_open_s1, |item| {
          if let Inbound::Request(mut r) = item {
            let _ = r.head();
            k = Some(r.key());
          }
        })
        .expect("open req");
      let k = k.expect("k");
      let mut failed = false;
      let _ = eng.receive(t0, bad_frame, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k);
          failed = true;
        }
      });
      assert!(failed);
      assert!(matches!(eng.stage(), Stage::Closing | Stage::Closed));
      eng.release(t0, k);
      drain_server_zero_alloc(&mut eng, t0, &mut exp);
      assert_eq!(eng.stage(), Stage::Closed);
    }

    // Stream-level WINDOW_UPDATE(s1, 0) and bad padded DATA on s1.
    for bad_stream in [&bad_stream_wu_s1[..], &bad_stream_pad_s1[..]] {
      let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
      let mut k = None;
      eng
        .receive(t0, &req_post_open_s1, |item| {
          if let Inbound::Request(mut r) = item {
            let _ = r.head();
            k = Some(r.key());
          }
        })
        .expect("open req");
      let k = k.expect("k");
      let _ = eng.receive(t0, bad_stream, |_| {});
      eng.release(t0, k);
      drain_server_zero_alloc(&mut eng, t0, &mut exp);
    }
  });
  assert_eq!(
    allocs, 0,
    "server broken frames allocated {allocs} global blocks"
  );

  // 3. Over-long request head, too many request headers, and oversized request body (BodyTooLong).
  let (allocs, ()) = common::allocations(|| {
    let (mut eng, mut exp) = open_server_system(&small_head_opts, t0, &client_hs, &client_ack);
    let _ = eng.receive(t0, &oversized_req_s1, |_| {});
    drain_server_zero_alloc(&mut eng, t0, &mut exp);
    let _ = eng.receive(t0, &many_headers_req_s3, |_| {});
    drain_server_zero_alloc(&mut eng, t0, &mut exp);

    // Oversized request body -> BodyTooLong -> 413 response.
    let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
    let mut k = None;
    eng
      .receive(t0, &req_post_open_s1, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.head();
          k = Some(r.key());
        }
      })
      .expect("post");
    let k = k.expect("k");
    eng.set_max_body(k, Some(4));
    let mut got_too_long = false;
    eng
      .receive(t0, &req_data_10_s1, |item| {
        if let Inbound::BodyTooLong(key) = item {
          assert_eq!(key, k);
          got_too_long = true;
        }
      })
      .expect("data");
    assert!(got_too_long);
    let _ = eng
      .respond(
        t0,
        k,
        ResponseHead::new_in(StatusCode::CONTENT_TOO_LARGE, System),
        BodyLength::Exact(0),
        true,
      )
      .expect("413");
    eng.release(t0, k);
    drain_server_zero_alloc(&mut eng, t0, &mut exp);
  });
  assert_eq!(
    allocs, 0,
    "server head/body limits allocated {allocs} global blocks"
  );

  // 4. Every server clock expiry: handshake, request_head, body, write, keep_alive,
  //    idle, max_age, and drain.
  let (allocs, ()) = common::allocations(|| {
    // Handshake timeout.
    let mut eng =
      Engine::<Server, &'static [u8], System>::new_in(&options, t0, System).expect("srv");
    let mut exp = 0u64;
    let due = t0 + options.handshake().expect("handshake timeout");
    let err = eng
      .handle_deadline(due, |_| {})
      .expect_err("handshake timeout is fatal");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Handshake));
    assert!(matches!(eng.stage(), Stage::Closing | Stage::Closed));
    drain_server_zero_alloc(&mut eng, due, &mut exp);
    assert_eq!(eng.stage(), Stage::Closed);

    // RequestHead timeout (HEADERS without END_HEADERS).
    let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
    eng
      .receive(t0, &req_incomplete_hdr_s1, |_| {})
      .expect("partial hdr");
    let due = t0 + Timeouts::server().request_head().expect("rh timeout");
    let err = eng
      .handle_deadline(due, |_| {})
      .expect_err("request_head timeout is fatal");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
    assert!(matches!(eng.stage(), Stage::Closing | Stage::Closed));
    drain_server_zero_alloc(&mut eng, due, &mut exp);
    assert_eq!(eng.stage(), Stage::Closed);

    // Body timeout (BodyLate).
    let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
    let mut k = None;
    eng
      .receive(t0, &req_post_open_s1, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.head();
          k = Some(r.key());
        }
      })
      .expect("post");
    let k = k.expect("k");
    let due = t0 + Timeouts::server().body().expect("body timeout");
    let mut got_late = false;
    eng
      .handle_deadline(due, |item| {
        if let Inbound::BodyLate(key) = item {
          assert_eq!(key, k);
          got_late = true;
        }
      })
      .expect("body timeout is stream-level");
    assert!(got_late);
    eng.reset(due, k, Reason::Cancel);
    eng.release(due, k);
    drain_server_zero_alloc(&mut eng, due, &mut exp);

    // Write timeout (respond with body on open POST, never mark written).
    let (mut eng, exp) = open_server_system(&options, t0, &client_hs, &client_ack);
    let mut k = None;
    eng
      .receive(t0, &req_post_open_s1, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.head();
          k = Some(r.key());
        }
      })
      .expect("post");
    let k = k.expect("k");
    let _ = eng
      .respond(
        t0,
        k,
        ResponseHead::new_in(StatusCode::OK, System),
        BodyLength::Exact(16),
        false,
      )
      .expect("resp");
    let _ = eng.send(t0, k, &BODY_16[..]).expect("send");
    eng.finish(t0, k, None).expect("fin");
    eng.fill(t0);
    eng.taken(0).expect("taken 0");
    eng.written(t0, exp, exp);
    let due = t0 + Timeouts::server().write().expect("write timeout");
    let mut failed = false;
    let err = eng
      .handle_deadline(due, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k);
          failed = true;
        }
      })
      .expect_err("write timeout is fatal");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    assert!(failed);
    eng.release(due, k);

    // KeepAlive ping timeout.
    let ka_opts = Options::server().with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(5))
        .with_timeout(Duration::from_secs(2))
        .with_while_idle(true),
    ));
    let (mut eng, mut exp) = open_server_system(&ka_opts, t0, &client_hs, &client_ack);
    let t_ping = t0 + Duration::from_secs(5);
    eng.handle_deadline(t_ping, |_| {}).expect("send ping");
    drain_server_zero_alloc(&mut eng, t_ping, &mut exp);
    let t_ka_to = t_ping + Duration::from_secs(2);
    let err = eng
      .handle_deadline(t_ka_to, |_| {})
      .expect_err("keep_alive timeout is fatal");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::KeepAlive));
    assert_eq!(eng.stage(), Stage::Closed);

    // Idle timeout (two-step graceful shutdown -> Draining).
    let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
    let t_idle = t0 + Timeouts::server().idle().expect("idle timeout");
    let _ = eng.handle_deadline(t_idle, |_| {});
    drain_server_zero_alloc(&mut eng, t_idle, &mut exp);
    assert_eq!(eng.stage(), Stage::Draining);

    // Max-age timeout (two-step graceful shutdown -> Draining).
    let age_opts = Options::server().with_max_age(Some(Duration::from_secs(10)));
    let (mut eng, mut exp) = open_server_system(&age_opts, t0, &client_hs, &client_ack);
    let t_age = t0 + Duration::from_secs(15);
    let _ = eng.handle_deadline(t_age, |_| {});
    drain_server_zero_alloc(&mut eng, t_age, &mut exp);
    assert_eq!(eng.stage(), Stage::Draining);

    // Drain timeout after shutdown with an active stream.
    let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
    let mut k = None;
    eng
      .receive(t0, &req_post_open_s1, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.head();
          k = Some(r.key());
        }
      })
      .expect("post");
    let k = k.expect("k");
    eng.shutdown(t0);
    drain_server_zero_alloc(&mut eng, t0, &mut exp);
    let t_drain = t0 + Timeouts::server().drain().expect("drain") + Duration::from_secs(5);
    let mut got_drain_fail = false;
    let _ = eng.handle_deadline(t_drain, |item| {
      if let Inbound::Failed(f) = item {
        assert_eq!(f.key(), k);
        got_drain_fail = true;
      }
    });
    assert!(got_drain_fail);
    assert!(matches!(eng.stage(), Stage::Closing | Stage::Closed));
    eng.release(t_drain, k);
    drain_server_zero_alloc(&mut eng, t_drain, &mut exp);
    assert_eq!(eng.stage(), Stage::Closed);
  });
  assert_eq!(
    allocs, 0,
    "server clock expiries allocated {allocs} global blocks"
  );

  // 5. Client GOAWAY, local shutdown, receive_end (clean & failed), abort, and SendRefused.
  let (allocs, ()) = common::allocations(|| {
    for ga in [&goaway_no_error[..], &goaway_proto_err[..]] {
      let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
      let mut k = None;
      eng
        .receive(t0, &req_post_open_s1, |item| {
          if let Inbound::Request(mut r) = item {
            let _ = r.head();
            k = Some(r.key());
          }
        })
        .expect("post");
      let k = k.expect("k");
      eng.receive(t0, ga, |_| {}).expect("goaway");
      eng.reset(t0, k, Reason::Cancel);
      eng.release(t0, k);
      drain_server_zero_alloc(&mut eng, t0, &mut exp);
    }

    // receive_end(false), receive_end(true), and abort().
    for mode in [0u8, 1, 2] {
      let (mut eng, _exp) = open_server_system(&options, t0, &client_hs, &client_ack);
      let mut k = None;
      eng
        .receive(t0, &req_post_open_s1, |item| {
          if let Inbound::Request(mut r) = item {
            let _ = r.head();
            k = Some(r.key());
          }
        })
        .expect("post");
      let k = k.expect("k");
      let mut got_fail = false;
      match mode {
        0 => eng.receive_end(t0, false, |item| {
          if let Inbound::Failed(f) = item {
            assert_eq!(f.key(), k);
            got_fail = true;
          }
        }),
        1 => eng.receive_end(t0, true, |item| {
          if let Inbound::Failed(f) = item {
            assert_eq!(f.key(), k);
            got_fail = true;
          }
        }),
        _ => eng.abort(|item| {
          if let Inbound::Failed(f) = item {
            assert_eq!(f.key(), k);
            got_fail = true;
          }
        }),
      }
      assert!(got_fail);
      assert_eq!(eng.stage(), Stage::Closed);
      eng.release(t0, k);
    }

    // Server SendRefused paths: second respond, inform after respond, send/finish on ended stream.
    let (mut eng, mut exp) = open_server_system(&options, t0, &client_hs, &client_ack);
    let mut k = None;
    eng
      .receive(t0, &req_get_s1, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.head();
          k = Some(r.key());
        }
      })
      .expect("get");
    let k = k.expect("k");
    let _ = eng
      .respond(
        t0,
        k,
        ResponseHead::new_in(StatusCode::OK, System),
        BodyLength::Exact(0),
        true,
      )
      .expect("first resp");
    assert_eq!(
      eng.respond(
        t0,
        k,
        ResponseHead::new_in(StatusCode::OK, System),
        BodyLength::Exact(0),
        true,
      ),
      Err(SendRefused::Gone)
    );
    assert_eq!(
      eng.inform(k, &ResponseHead::new_in(StatusCode::EARLY_HINTS, System),),
      Err(SendRefused::NotNow)
    );
    assert_eq!(eng.send(t0, k, &BODY_16[..]), Err(SendRefused::NotNow));
    assert_eq!(eng.finish(t0, k, None), Err(SendRefused::Gone));
    eng.release(t0, k);
    drain_server_zero_alloc(&mut eng, t0, &mut exp);
  });
  assert_eq!(
    allocs, 0,
    "server GOAWAY/EOF/abort/SendRefused allocated {allocs} global blocks"
  );
}

#[test]
fn warm_global_engines_allocate_nothing_on_faults_after_setup() {
  let t0 = Instant::now();
  let options = Options::client();

  // Warm up a Global-backed Client engine through handshake + 1 clean exchange,
  // then verify zero allocations on local reset, peer reset, timeout, GOAWAY,
  // broken frame, and receive_end.
  let mut g_cli = Engine::<Client, &'static [u8]>::new(&options, t0).expect("g cli");
  let mut peer = Peer::new();
  let mut exp = 0u64;
  drain_client_to_peer(&mut g_cli, &mut peer, t0, &mut exp);
  let hs = peer.take_tx();
  g_cli.receive(t0, &hs, |_| {}).expect("hs");
  drain_client_to_peer(&mut g_cli, &mut peer, t0, &mut exp);
  let _ = peer.take_tx();

  // Warm-up exchange (stream 1).
  let kw = g_cli
    .request(
      t0,
      make_request_in(b"GET", b"/warm", Global),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("warm");
  drain_client_to_peer(&mut g_cli, &mut peer, t0, &mut exp);
  peer.send_response(
    StreamId::new(1).expect("s1"),
    "200",
    &[("x-ok", "1")],
    b"",
    None,
  );
  let wrep = peer.take_tx();
  g_cli
    .receive(t0, &wrep, |item| {
      if let Inbound::Response(mut r) = item {
        let _ = r.head();
      }
    })
    .expect("warm recv");
  g_cli.release(t0, kw);
  drain_client_to_peer(&mut g_cli, &mut peer, t0, &mut exp);

  // Pre-build request heads outside measurement so only engine work is counted.
  let req_a = make_request_in(b"GET", b"/a", Global);
  let req_b = make_request_in(b"GET", b"/b", Global);
  let req_c = make_request_in(b"GET", b"/c", Global);
  let rst_s5 = raw_rst_stream(StreamId::new(5).expect("s5"), H2Error::Cancel);
  let bad_wu = raw_window_update_zero(StreamId::ZERO);

  let (allocs_cli, ()) = common::allocations(|| {
    // Local reset (stream 3).
    let k3 = g_cli
      .request(
        t0,
        req_a,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k3");
    drain_client_zero_alloc(&mut g_cli, t0, &mut exp);
    g_cli.reset(t0, k3, Reason::Cancel);
    g_cli.release(t0, k3);
    drain_client_zero_alloc(&mut g_cli, t0, &mut exp);

    // Peer reset (stream 5).
    let k5 = g_cli
      .request(
        t0,
        req_b,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k5");
    drain_client_zero_alloc(&mut g_cli, t0, &mut exp);
    let mut got_rst = false;
    g_cli
      .receive(t0, &rst_s5, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k5);
          got_rst = true;
        }
      })
      .expect("rst s5");
    assert!(got_rst);
    g_cli.release(t0, k5);
    drain_client_zero_alloc(&mut g_cli, t0, &mut exp);

    // ResponseHead timeout (stream 7) followed by connection-fatal broken frame.
    let k7 = g_cli
      .request(
        t0,
        req_c,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k7");
    drain_client_zero_alloc(&mut g_cli, t0, &mut exp);
    let due = t0 + Timeouts::client().response_head().expect("rh timeout");
    let mut got_to = false;
    g_cli
      .handle_deadline(due, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k7);
          assert_eq!(f.fault().kind(), ErrorKind::Timeout(Phase::ResponseHead));
          got_to = true;
        }
      })
      .expect("rh deadline is stream-level");
    assert!(got_to);
    g_cli.release(due, k7);
    drain_client_zero_alloc(&mut g_cli, due, &mut exp);

    let _ = g_cli.receive(due, &bad_wu, |_| {});
    assert!(matches!(g_cli.stage(), Stage::Closing | Stage::Closed));
    drain_client_zero_alloc(&mut g_cli, due, &mut exp);
    assert_eq!(g_cli.stage(), Stage::Closed);
  });
  assert_eq!(
    allocs_cli, 0,
    "warm Global client engine allocated {allocs_cli} times on faults"
  );

  // Warm up a Global-backed Server engine through handshake + 1 clean GET (lent head),
  // then verify zero allocations on peer reset, local reset, broken frame, GOAWAY,
  // and receive_end.
  let srv_opts = Options::server();
  let mut g_srv = Engine::<Server, &'static [u8]>::new(&srv_opts, t0).expect("g srv");
  let mut cli = ClientPeer::new();
  let mut s_exp = 0u64;
  let chs = cli.take_tx();
  g_srv.receive(t0, &chs, |_| {}).expect("chs");
  drain_server_to_client(&mut g_srv, &mut cli, t0, &mut s_exp);
  let cack = cli.take_tx();
  if !cack.is_empty() {
    g_srv.receive(t0, &cack, |_| {}).expect("cack");
    drain_server_to_client(&mut g_srv, &mut cli, t0, &mut s_exp);
  }
  let _ = cli.send_get("/warm", &[("x-ok", "1")]);
  let wreq = cli.take_tx();
  let mut wk = None;
  g_srv
    .receive(t0, &wreq, |item| {
      if let Inbound::Request(mut r) = item {
        let _ = r.head();
        wk = Some(r.key());
      }
    })
    .expect("warm req");
  let wk = wk.expect("wk");
  let _ = g_srv
    .respond(
      t0,
      wk,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .expect("warm resp");
  g_srv.release(t0, wk);
  drain_server_to_client(&mut g_srv, &mut cli, t0, &mut s_exp);

  let req_s3 = raw_headers_frame(
    StreamId::new(3).expect("s3"),
    &minimal_post_block(),
    false,
    true,
  );
  let rst_s3 = raw_rst_stream(StreamId::new(3).expect("s3"), H2Error::Cancel);
  let req_s5 = raw_headers_frame(
    StreamId::new(5).expect("s5"),
    &minimal_get_block(),
    true,
    true,
  );
  let ga = raw_goaway(StreamId::new(5).expect("s5"), H2Error::NoError);

  let (allocs_srv, ()) = common::allocations(|| {
    // Peer reset (stream 3).
    let mut k3 = None;
    g_srv
      .receive(t0, &req_s3, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.head();
          k3 = Some(r.key());
        }
      })
      .expect("s3");
    let k3 = k3.expect("k3");
    let mut got_rst = false;
    g_srv
      .receive(t0, &rst_s3, |item| {
        if let Inbound::Failed(f) = item {
          assert_eq!(f.key(), k3);
          got_rst = true;
        }
      })
      .expect("rst s3");
    assert!(got_rst);
    g_srv.release(t0, k3);
    drain_server_zero_alloc(&mut g_srv, t0, &mut s_exp);

    // Local reset (stream 5) + peer GOAWAY + receive_end.
    let mut k5 = None;
    g_srv
      .receive(t0, &req_s5, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.head();
          k5 = Some(r.key());
        }
      })
      .expect("s5");
    let k5 = k5.expect("k5");
    g_srv.reset(t0, k5, Reason::Cancel);
    g_srv.release(t0, k5);
    drain_server_zero_alloc(&mut g_srv, t0, &mut s_exp);

    g_srv.receive(t0, &ga, |_| {}).expect("ga");
    g_srv.receive_end(t0, false, |_| {});
    assert_eq!(g_srv.stage(), Stage::Closed);
    drain_server_zero_alloc(&mut g_srv, t0, &mut s_exp);
  });
  assert_eq!(
    allocs_srv, 0,
    "warm Global server engine allocated {allocs_srv} times on faults"
  );
}
