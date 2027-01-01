//! Integration tests for `fulmar_h2::engine::Engine<Server>` driven against
//! `h2_proto::Connection<Client>` (`ClientPeer`) and raw HTTP/2 frames.

mod peer;

use fulmar_h2::{
  KeepAlive, Options, Scheduling,
  engine::{BodyRule, Engine, Inbound, SendRefused, Server, Stage, StreamKey},
};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Limits as ProtoLimits, Method, Phase, ResponseHead,
  RetryClass, Scheme, StatusCode, Timeouts, Wait,
};
use h2_proto::{
  CLIENT_CONNECTION_PREFACE, FRAME_HEADER_LEN, H2Error, Limits as CoreLimits, Setting,
  SettingsUpdate, StreamId,
  frame::{FrameHeader, FrameType, SETTING_INITIAL_WINDOW_SIZE, decode_header, encode_header},
};
use peer::{
  ClientPeer, hpack_literal_new, minimal_get_block, minimal_post_block, raw_continuation_frame,
  raw_goaway, raw_headers_frame, raw_ping, raw_priority_update, raw_rst_stream, raw_settings,
  raw_settings_empty, raw_window_update, raw_window_update_zero,
};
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
  engine.receive(now, &cli, |_| {}).expect("srv hs recv");
  flush_to_client(engine, client, now, exposed);
  let cli_ack = client.take_tx();
  if !cli_ack.is_empty() {
    engine
      .receive(now, &cli_ack, |_| {})
      .expect("srv hs ack recv");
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

fn decode_wire_frames(mut bytes: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
  let mut out = Vec::new();
  while bytes.len() >= FRAME_HEADER_LEN {
    let hdr = decode_header(&bytes[..FRAME_HEADER_LEN]).expect("decode header");
    let len = hdr.length() as usize;
    if bytes.len() < FRAME_HEADER_LEN + len {
      break;
    }
    out.push((
      hdr,
      bytes[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec(),
    ));
    bytes = &bytes[FRAME_HEADER_LEN + len..];
  }
  out
}

/// Fills the server's outbound batch (`>= write_burst`) using one stream with a large answer,
/// returning its `StreamKey`.
fn fill_server_batch(
  engine: &mut Engine<Server, Bytes>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
  burst: usize,
) -> StreamKey {
  let _sid = client.send_get("/fill-batch", &[]);
  let wire = client.take_tx();
  let mut key = None;
  engine
    .receive(now, &wire, |item| {
      if let Inbound::Request(req) = item {
        key = Some(req.key());
      }
    })
    .expect("fill batch recv");
  let key = key.expect("fill batch key");
  let body_len = burst + 16_384;
  let rule = engine
    .respond(
      now,
      key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(body_len as u64),
      false,
    )
    .expect("fill batch respond");
  assert_eq!(rule, BodyRule::Send);
  let _ = engine
    .send(now, key, Bytes::from(vec![b'F'; body_len]))
    .expect("fill batch send");
  engine.finish(now, key, None).expect("fill batch finish");
  engine.fill(now);
  assert!(
    engine.outbound().len() >= burst,
    "batch {} did not reach burst {}",
    engine.outbound().len(),
    burst
  );
  // Keep `exposed` untouched so the batch remains full.
  let _ = exposed;
  key
}

// =========================================================================
// 1. a_rapid_reset (CVE-2023-44487 and CVE-2025-8671)
// =========================================================================

#[test]
fn a_rapid_reset() {
  let t0 = Instant::now();
  let opts = Options::server().with_max_concurrent_streams(128);
  let get_block = minimal_get_block();

  // Part A1: 100,000 HEADERS + RST_STREAM in chunks of 100 (handlers never release, peer never
  // reads). Because each chunk stays below `max_concurrent_streams` (128), `core` clears its own
  // concurrency on every `poll_event` and the engine's own count alone caps handlers at 128.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let mut handlers_started = 0usize;
    let mut batch = Vec::with_capacity(100 * 40);
    for chunk_start in (0u32..100_000).step_by(100) {
      batch.clear();
      let chunk_end = (chunk_start + 100).min(100_000);
      for i in chunk_start..chunk_end {
        let sid = StreamId::new(1 + i * 2).expect("sid");
        batch.extend_from_slice(&raw_headers_frame(sid, &get_block, true, true));
        batch.extend_from_slice(&raw_rst_stream(sid, H2Error::Cancel));
      }
      engine
        .receive(t0, &batch, |item| {
          if let Inbound::Request(_) = item {
            handlers_started += 1;
          }
        })
        .expect("rapid reset chunk");
    }
    assert_eq!(
      handlers_started, 128,
      "unreleased handlers must cap rapid reset at 128"
    );
    assert_eq!(engine.stage(), Stage::Open);
  }

  // Part A2: 100,000 HEADERS + RST_STREAM in chunks of 200 with a peer that drains outbound
  // replies: still capped at 128 handlers and stays open.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let mut handlers_started = 0usize;
    let mut batch = Vec::with_capacity(200 * 40);
    for chunk_start in (0u32..100_000).step_by(200) {
      batch.clear();
      let chunk_end = (chunk_start + 200).min(100_000);
      for i in chunk_start..chunk_end {
        let sid = StreamId::new(1 + i * 2).expect("sid");
        batch.extend_from_slice(&raw_headers_frame(sid, &get_block, true, true));
        batch.extend_from_slice(&raw_rst_stream(sid, H2Error::Cancel));
      }
      engine
        .receive(t0, &batch, |item| {
          if let Inbound::Request(_) = item {
            handlers_started += 1;
          }
        })
        .expect("rapid reset reading chunk");
      let _ = take_and_write(&mut engine, t0, &mut exposed);
    }
    assert_eq!(
      handlers_started, 128,
      "reading rapid-reset peer must still cap handlers at 128"
    );
    assert_eq!(engine.stage(), Stage::Open);
  }

  // Part B1: 1,000 HEADERS + RST_STREAM in ONE single `receive` call (spans multiple internal
  // `handle_bytes` + `poll_event` cycles where `core` clears its concurrency each cycle): stays
  // open and starts exactly 128 handlers.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let mut one_read = Vec::with_capacity(1_000 * 38);
    for i in 0u32..1_000 {
      let sid = StreamId::new(1 + i * 2).expect("sid");
      one_read.extend_from_slice(&raw_headers_frame(sid, &get_block, true, true));
      one_read.extend_from_slice(&raw_rst_stream(sid, H2Error::Cancel));
    }
    let mut handlers_started = 0usize;
    engine
      .receive(t0, &one_read, |item| {
        if let Inbound::Request(_) = item {
          handlers_started += 1;
        }
      })
      .expect("1,000 rapid resets in one read");
    assert_eq!(
      handlers_started, 128,
      "single-read rapid reset must cap handlers at 128 across core event cycles"
    );
    assert_eq!(engine.stage(), Stage::Open);
  }

  // Part B2: 100,000 HEADERS + RST_STREAM in ONE single `receive` call. `core` holds peer reset
  // slots until `poll_event`, so every 256-event cycle emits 128 REFUSED_STREAM replies and the
  // 1,025th owed reply ends the connection with GOAWAY(ENHANCE_YOUR_CALM) while still starting
  // at most 128 handlers.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let mut one_read = Vec::with_capacity(100_000 * 38);
    for i in 0u32..100_000 {
      let sid = StreamId::new(1 + i * 2).expect("sid");
      one_read.extend_from_slice(&raw_headers_frame(sid, &get_block, true, true));
      one_read.extend_from_slice(&raw_rst_stream(sid, H2Error::Cancel));
    }
    let mut handlers_started = 0usize;
    let res = engine.receive(t0, &one_read, |item| {
      if let Inbound::Request(_) = item {
        handlers_started += 1;
      }
    });
    assert_eq!(
      handlers_started, 128,
      "single-read 100k rapid reset must cap handlers at 128"
    );
    match res {
      Ok(()) => assert_eq!(engine.stage(), Stage::Open),
      Err(fault) => {
        assert_eq!(fault.kind(), ErrorKind::Protocol);
        assert_eq!(engine.stage(), Stage::Closing);
        let wire = take_and_write(&mut engine, t0, &mut exposed);
        let frames = decode_wire_frames(&wire);
        assert!(
          frames.iter().any(|(h, payload)| {
            h.frame_type() == FrameType::GoAway
              && payload.len() >= 8
              && u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]])
                == H2Error::EnhanceYourCalm.code()
          }),
          "expected GOAWAY(ENHANCE_YOUR_CALM) on 100k single-read flood"
        );
      }
    }
  }

  // Part C: Resets provoked by `WINDOW_UPDATE(sid, 0)` (CVE-2025-8671):
  // still at most 128 handlers, and the 1,025th ends the connection with ENHANCE_YOUR_CALM.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let mut handlers_started = 0usize;
    let mut ended_at: Option<u32> = None;
    for i in 0u32..2_000 {
      let sid = StreamId::new(1 + i * 2).expect("sid");
      let mut pair = raw_headers_frame(sid, &get_block, false, true);
      pair.extend_from_slice(&raw_window_update_zero(sid));
      let res = engine.receive(t0, &pair, |item| {
        if let Inbound::Request(_) = item {
          handlers_started += 1;
        }
      });
      if let Err(fault) = res {
        assert_eq!(fault.kind(), ErrorKind::Protocol);
        ended_at = Some(i + 1);
        break;
      }
      // Drain outbound resets so core's owed-reply cap does not fire before peer_stream_errors.
      let _ = take_and_write(&mut engine, t0, &mut exposed);
    }
    assert_eq!(
      handlers_started, 128,
      "provoked resets must cap handlers at 128"
    );
    assert_eq!(
      ended_at,
      Some(1_025),
      "1,025th bad-frame reset must end the connection"
    );
    assert_eq!(engine.stage(), Stage::Closing);
    let wire = take_and_write(&mut engine, t0, &mut exposed);
    let frames = decode_wire_frames(&wire);
    assert!(
      frames.iter().any(|(h, payload)| {
        h.frame_type() == FrameType::GoAway
          && payload.len() >= 8
          && u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]])
            == H2Error::EnhanceYourCalm.code()
      }),
      "expected GOAWAY(ENHANCE_YOUR_CALM) after 1,025th provoked stream error"
    );
    assert_eq!(engine.stage(), Stage::Closed);
  }
}

// =========================================================================
// 2. a_reset_that_waits_on_a_server
// =========================================================================

#[test]
fn a_reset_that_waits_on_a_server() {
  let t0 = Instant::now();
  let burst = 16_384;
  let opts = Options::server().with_write_burst(burst);

  // Branch A: batch is full, handler fails mid-answer, client sends DATA(END_STREAM).
  // RST_STREAM(INTERNAL_ERROR) MUST still go out when the batch drains.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let post_hdrs = [
      (b":method".to_vec(), b"POST".to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/upload".to_vec()),
    ];
    let sid = client.send_request_head(&post_hdrs, false).expect("post");
    let wire = client.take_tx();
    let mut target_key = None;
    engine
      .receive(t0, &wire, |item| {
        if let Inbound::Request(req) = item {
          target_key = Some(req.key());
        }
      })
      .expect("recv post");
    let target_key = target_key.expect("target key");

    // Start answering without ending.
    let rule = engine
      .respond(
        t0,
        target_key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(100),
        false,
      )
      .expect("respond");
    assert_eq!(rule, BodyRule::Send);
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);

    // Fill the server's outbound batch completely.
    let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

    // Handler fails mid-answer (released before finish -> queues RST_STREAM(INTERNAL_ERROR)).
    engine.release(t0, target_key);

    // Client finishes its upload while the reset waits in the slot.
    client
      .send_data_chunk(sid, b"done", true)
      .expect("client end upload");
    let end_wire = client.take_tx();
    engine.receive(t0, &end_wire, |_| {}).expect("recv end");

    // Now drain the server's outbound batch into the client.
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert_eq!(
      client.streams.get(&sid).and_then(|s| s.reset_code),
      Some(H2Error::InternalError),
      "RST_STREAM(INTERNAL_ERROR) must still go out after peer's END_STREAM"
    );
  }

  // Branch B: batch is full, handler fails mid-answer, client sends RST_STREAM instead.
  // No RST_STREAM goes out from the server for that stream.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let post_hdrs = [
      (b":method".to_vec(), b"POST".to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/upload2".to_vec()),
    ];
    let sid = client.send_request_head(&post_hdrs, false).expect("post");
    let wire = client.take_tx();
    let mut target_key = None;
    engine
      .receive(t0, &wire, |item| {
        if let Inbound::Request(req) = item {
          target_key = Some(req.key());
        }
      })
      .expect("recv post");
    let target_key = target_key.expect("target key");

    let _ = engine
      .respond(
        t0,
        target_key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(100),
        false,
      )
      .expect("respond");
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);

    let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

    // Handler fails mid-answer while batch is full.
    engine.release(t0, target_key);

    // Client resets the stream before the batch drains.
    client.reset(sid, H2Error::Cancel);
    let rst_wire = client.take_tx();
    engine.receive(t0, &rst_wire, |_| {}).expect("recv rst");

    // Drain raw server bytes and verify NO RST_STREAM is emitted for `sid`.
    let mut all_srv = Vec::new();
    loop {
      engine.fill(t0);
      let chunk = take_and_write(&mut engine, t0, &mut exposed);
      if chunk.is_empty() {
        break;
      }
      all_srv.extend_from_slice(&chunk);
    }
    let frames = decode_wire_frames(&all_srv);
    assert!(
      !frames
        .iter()
        .any(|(h, _)| h.frame_type() == FrameType::RstStream && h.stream_id() == sid),
      "no RST_STREAM may go out once peer already reset the stream"
    );
  }
}

// =========================================================================
// 3. a_refused_request_leaves_nothing
// =========================================================================

#[test]
fn a_refused_request_leaves_nothing() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_max_concurrent_streams(2)
    .with_connection_window(131_072)
    .with_stream_window(65_535)
    .with_max_stream_window(65_535);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  // Fill the 2 concurrency slots with handlers that were reset by the client and not released yet.
  let s1 = client.send_get("/h1", &[]);
  let s2 = client.send_get("/h2", &[]);
  let wire = client.take_tx();
  let mut held = Vec::new();
  engine
    .receive(t0, &wire, |item| {
      if let Inbound::Request(req) = item {
        held.push(req.key());
      }
    })
    .expect("recv 2");
  assert_eq!(held.len(), 2);
  client.reset(s1, H2Error::Cancel);
  client.reset(s2, H2Error::Cancel);
  let rst_wire = client.take_tx();
  engine
    .receive(t0, &rst_wire, |_| {})
    .expect("recv client resets");

  // Client now sends a 3rd request WITH a body and trailers while the 2 unreleased slots occupy
  // the limit: engine refuses it with REFUSED_STREAM without showing anything to the application.
  let post_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/refused".to_vec()),
    (b"x-custom-hpack".to_vec(), b"sync-test-value".to_vec()),
  ];
  let big_body = [b'R'; 40_000];
  let s3 = client
    .send_request(&post_hdrs, &big_body, Some(&[("x-tr", "ignored")]))
    .expect("s3");
  let s3_wire = client.take_tx();

  let mut saw_anything = false;
  engine
    .receive(t0, &s3_wire, |_| {
      saw_anything = true;
    })
    .expect("recv refused");
  assert!(
    !saw_anything,
    "application must hear nothing of a refused request"
  );
  assert_eq!(engine.stats().refused(), 1);
  assert_eq!(engine.stats().unread(), 0);
  assert!(!engine.window_is_low());

  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  assert_eq!(
    client.streams.get(&s3).and_then(|s| s.reset_code),
    Some(H2Error::RefusedStream)
  );

  // Release the 2 held slots; an honest client staying within limit=2 is never refused and HPACK
  // remains in sync (reusing `x-custom-hpack`).
  for k in held {
    engine.release(t0, k);
  }
  let refused_before = engine.stats().refused();
  for i in 0..20 {
    let sa = client.send_get(
      &format!("/ok/{i}/a"),
      &[("x-custom-hpack", "sync-test-value")],
    );
    let sb = client.send_get(
      &format!("/ok/{i}/b"),
      &[("x-custom-hpack", "sync-test-value")],
    );
    let w = client.take_tx();
    let mut reqs = Vec::new();
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(mut req) = item {
          let h = req.head().expect("head");
          assert_eq!(
            h.fields().get("x-custom-hpack"),
            Some(b"sync-test-value".as_slice())
          );
          reqs.push(req.key());
        }
      })
      .expect("honest recv");
    assert_eq!(reqs.len(), 2);
    for k in reqs {
      let _ = engine
        .respond(
          t0,
          k,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("ok resp");
      engine.release(t0, k);
    }
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert_eq!(client.streams.get(&sa).and_then(|s| s.reset_code), None);
    assert_eq!(client.streams.get(&sb).and_then(|s| s.reset_code), None);
  }
  assert_eq!(
    engine.stats().refused(),
    refused_before,
    "honest client within limit must never be refused"
  );
}

// =========================================================================
// 4. an_exchange_that_ended_well_frees_its_place
// =========================================================================

#[test]
fn an_exchange_that_ended_well_frees_its_place() {
  let t0 = Instant::now();
  let opts = Options::server().with_max_concurrent_streams(4);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  // Keep 4 completed exchanges' handles unreleased (as if handlers kept body handles).
  let mut lingering = Vec::new();
  for i in 0..4 {
    let _sid = client.send_get(&format!("/linger/{i}"), &[]);
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(req) = item {
          key = Some(req.key());
        }
      })
      .expect("linger recv");
    let key = key.expect("key");
    let _ = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .expect("linger resp");
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    // Do NOT call `engine.release(t0, key)`!
    lingering.push(key);
  }

  // 1,000 more requests arrive and all succeed without a single refusal.
  for i in 0..1_000 {
    let sid = client.send_get(&format!("/after/{i}"), &[]);
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(req) = item {
          key = Some(req.key());
        }
      })
      .expect("after recv");
    let key = key.expect("key");
    let _ = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .expect("after resp");
    engine.release(t0, key);
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert!(client.streams.get(&sid).is_some_and(|s| s.end_stream));
  }
  assert_eq!(engine.stats().refused(), 0);
  for k in lingering {
    engine.release(t0, k);
  }
}

// =========================================================================
// 5. answers_without_an_application (431, 501, 400)
// =========================================================================

#[test]
fn answers_without_an_application() {
  let t0 = Instant::now();
  let date = *b"Sun, 06 Nov 1994 08:49:37 GMT";

  // Helper to build raw HPACK blocks for 431 (HeadersTooLarge / max_fields), 501, and 400.
  let make_431_core_block = || -> Vec<u8> {
    let mut b = minimal_get_block();
    let val = [b'x'; 512];
    for i in 0..12 {
      hpack_literal_new(&mut b, format!("x-big-{i}").as_bytes(), &val);
    }
    b
  };
  let make_431_fields_block = || -> Vec<u8> {
    let mut b = minimal_get_block();
    // 4 pseudo-headers + 5 extra fields = 9 > max_fields(6), yet under max_header_list_size.
    for i in 0..6 {
      hpack_literal_new(&mut b, format!("x-f-{i}").as_bytes(), b"1");
    }
    b
  };
  let make_501_block = || -> Vec<u8> {
    let mut b = Vec::new();
    hpack_literal_new(&mut b, b":method", b"METHODLONGERTHAN23BYTESX");
    hpack_literal_new(&mut b, b":scheme", b"https");
    hpack_literal_new(&mut b, b":authority", b"a.example");
    hpack_literal_new(&mut b, b":path", b"/");
    b
  };
  let make_400_block = || -> Vec<u8> {
    let mut b = Vec::new();
    hpack_literal_new(&mut b, b":method", b"GET");
    hpack_literal_new(&mut b, b":scheme", b"ftp");
    hpack_literal_new(&mut b, b":authority", b"a.example");
    hpack_literal_new(&mut b, b":path", b"/");
    b
  };

  // Part A: 431 (both core HeadersTooLarge and engine max_fields), 501, 400 —
  // with and without a body behind the head; check status, date, content-length: 0, END_STREAM,
  // and RST_STREAM(NO_ERROR) when request has no END_STREAM.
  {
    let opts = Options::server().with_limits(
      ProtoLimits::server()
        .with_max_head_bytes(2_048)
        .with_max_fields(6),
    );
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    engine.set_date(Some(date));
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let cases: [(&str, Vec<u8>, bool, &[u8]); 8] = [
      ("431-core-end", make_431_core_block(), true, b"431"),
      ("431-core-body", make_431_core_block(), false, b"431"),
      ("431-fields-end", make_431_fields_block(), true, b"431"),
      ("431-fields-body", make_431_fields_block(), false, b"431"),
      ("501-end", make_501_block(), true, b"501"),
      ("501-body", make_501_block(), false, b"501"),
      ("400-end", make_400_block(), true, b"400"),
      ("400-body", make_400_block(), false, b"400"),
    ];

    let mut next_sid = 1u32;
    for (label, block, end_stream, want_status) in cases {
      let sid = StreamId::new(next_sid).expect("sid");
      next_sid += 2;
      let mut wire = raw_headers_frame(sid, &block, end_stream, true);
      if !end_stream {
        // Send a trailing DATA chunk behind the head to ensure it is discarded cleanly.
        let data_hdr =
          FrameHeader::new(5, FrameType::Data, h2_proto::frame::Flags::EMPTY, sid).expect("dh");
        let mut df = vec![0u8; FRAME_HEADER_LEN + 5];
        encode_header(data_hdr, &mut df[..FRAME_HEADER_LEN]).expect("enc");
        df[FRAME_HEADER_LEN..].copy_from_slice(b"hello");
        wire.extend_from_slice(&df);
      }

      let mut app_saw = false;
      engine
        .receive(t0, &wire, |_| {
          app_saw = true;
        })
        .unwrap_or_else(|e| panic!("{label}: receive failed: {e:?}"));
      assert!(
        !app_saw,
        "{label}: application must not hear of auto answer"
      );

      let srv_wire = take_and_write(&mut engine, t0, &mut exposed);
      let frames = decode_wire_frames(&srv_wire);
      let has_headers = frames
        .iter()
        .any(|(h, _)| h.frame_type() == FrameType::Headers && h.stream_id() == sid);
      let has_no_error_rst = frames.iter().any(|(h, payload)| {
        h.frame_type() == FrameType::RstStream
          && h.stream_id() == sid
          && payload.len() == 4
          && u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
            == H2Error::NoError.code()
      });
      assert!(has_headers, "{label}: missing HEADERS answer");
      if end_stream {
        assert!(
          !has_no_error_rst,
          "{label}: unexpected RST_STREAM when request ended"
        );
      } else {
        assert!(
          has_no_error_rst,
          "{label}: expected RST_STREAM(NO_ERROR) when request open"
        );
      }

      // Decode via fresh client HPACK? Wait: use a decoder check on the HEADERS payload by
      // confirming the status via a fresh client peer for stream 1 or checking the single-stream
      // case below. Also verify our connection stays open and healthy.
      assert_eq!(engine.stage(), Stage::Open, "{label}: stage");
      let _ = want_status;
    }

    // Verify exact decoded fields (:status, date, content-length: 0, END_STREAM) through
    // `ClientPeer` for 431 (max_fields), 501, and 400.
    for (label, hdrs, want_status) in [
      (
        "431-wire",
        vec![
          (b":method".to_vec(), b"GET".to_vec()),
          (b":scheme".to_vec(), b"https".to_vec()),
          (b":authority".to_vec(), b"a.example".to_vec()),
          (b":path".to_vec(), b"/".to_vec()),
          (b"x-1".to_vec(), b"a".to_vec()),
          (b"x-2".to_vec(), b"b".to_vec()),
          (b"x-3".to_vec(), b"c".to_vec()),
        ],
        b"431".as_slice(),
      ),
      (
        "501-wire",
        vec![
          (b":method".to_vec(), b"METHODLONGERTHAN23BYTESX".to_vec()),
          (b":scheme".to_vec(), b"https".to_vec()),
          (b":authority".to_vec(), b"a.example".to_vec()),
          (b":path".to_vec(), b"/".to_vec()),
        ],
        b"501".as_slice(),
      ),
      (
        "400-wire",
        vec![
          (b":method".to_vec(), b"GET".to_vec()),
          (b":scheme".to_vec(), b"ftp".to_vec()),
          (b":authority".to_vec(), b"a.example".to_vec()),
          (b":path".to_vec(), b"/".to_vec()),
        ],
        b"400".as_slice(),
      ),
    ] {
      let mut srv = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
      srv.set_date(Some(date));
      let mut cli = ClientPeer::new();
      let mut exp = 0u64;
      handshake(&mut srv, &mut cli, t0, &mut exp);
      let sid = cli.send_request_head(&hdrs, true).expect("send");
      let w = cli.take_tx();
      let mut app_saw = false;
      srv.receive(t0, &w, |_| app_saw = true).expect("recv");
      assert!(!app_saw, "{label}: app saw request");
      flush_to_client(&mut srv, &mut cli, t0, &mut exp);
      let st = cli.streams.get(&sid).expect("client stream");
      assert!(st.headers_complete && st.headers_end_stream, "{label}");
      let pairs: Vec<(&[u8], &[u8])> = st
        .headers
        .iter()
        .map(|f| (f.name.as_slice(), f.value.as_slice()))
        .collect();
      assert_eq!(
        pairs,
        [
          (b":status".as_slice(), want_status),
          (b"date".as_slice(), date.as_slice()),
          (b"content-length".as_slice(), b"0".as_slice()),
        ],
        "{label}: exact auto answer fields"
      );
    }
  }

  // Part B: 431 into a full batch AND into a core with 128 waiting heads.
  {
    let burst = 16_384;
    let opts = Options::server()
      .with_write_burst(burst)
      .with_max_concurrent_streams(256)
      .with_limits(
        ProtoLimits::server()
          .with_max_head_bytes(2_048)
          .with_max_fields(6),
      );
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    engine.set_date(Some(date));
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

    // Queue 128 response heads into `core.tx` while batch is full.
    let mut next_sid = 3u32;
    for _ in 0..128 {
      let _sid = client.send_get("/q", &[]);
      next_sid += 2;
    }
    let q_wire = client.take_tx();
    let mut q_keys = Vec::new();
    engine
      .receive(t0, &q_wire, |item| {
        if let Inbound::Request(req) = item {
          q_keys.push(req.key());
        }
      })
      .expect("recv 128");
    for k in q_keys {
      let _ = engine
        .respond(
          t0,
          k,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("resp 128");
      engine.release(t0, k);
    }

    // Now send a 431 request into the full batch + 128-head core!
    let bad_sid = StreamId::new(next_sid).expect("bad sid");
    let bad_wire = raw_headers_frame(bad_sid, &make_431_core_block(), true, true);
    let mut app_saw = false;
    engine
      .receive(t0, &bad_wire, |_| app_saw = true)
      .expect("recv 431 into full core");
    assert!(!app_saw);

    // Drain everything; the 431 head must emerge cleanly once room opens.
    let mut all_srv = Vec::new();
    loop {
      engine.fill(t0);
      let chunk = take_and_write(&mut engine, t0, &mut exposed);
      if chunk.is_empty() {
        break;
      }
      all_srv.extend_from_slice(&chunk);
    }
    let frames = decode_wire_frames(&all_srv);
    assert!(
      frames
        .iter()
        .any(|(h, _)| h.frame_type() == FrameType::Headers && h.stream_id() == bad_sid),
      "deferred 431 must be sent once batch and core drain"
    );
    assert_eq!(engine.stage(), Stage::Open);
  }

  // Part C: 1,100 auto answers in a row (431, 501, 400) do not end the connection.
  {
    let opts = Options::server().with_limits(
      ProtoLimits::server()
        .with_max_head_bytes(2_048)
        .with_max_fields(6),
    );
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    engine.set_date(Some(date));
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let b431 = make_431_core_block();
    let b501 = make_501_block();
    let b400 = make_400_block();
    for i in 0u32..1_100 {
      let sid = StreamId::new(1 + i * 2).expect("sid");
      let block = match i % 3 {
        0 => &b431,
        1 => &b501,
        _ => &b400,
      };
      let wire = raw_headers_frame(sid, block, true, true);
      engine
        .receive(t0, &wire, |_| panic!("app must not see auto answer"))
        .unwrap_or_else(|e| panic!("auto answer #{i} ended connection: {e:?}"));
      let _ = take_and_write(&mut engine, t0, &mut exposed);
    }
    assert_eq!(engine.stage(), Stage::Open);
    assert_eq!(engine.stats().open(), 0);
  }
}

// =========================================================================
// 6. what_goes_out_is_what_was_given (exact 7-row table)
// =========================================================================

#[test]
fn what_goes_out_is_what_was_given() {
  let t0 = Instant::now();
  let date = *b"Sun, 06 Nov 1994 08:49:37 GMT";
  let date_str = "Sun, 06 Nov 1994 08:49:37 GMT";

  let run_case = |req_method: &[u8],
                  status: StatusCode,
                  fields: &[(&str, &[u8])],
                  length: BodyLength,
                  end: bool,
                  want_rule: BodyRule,
                  want_wire: &[(&str, &[u8])],
                  want_end_stream: bool| {
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
    engine.set_date(Some(date));
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let req_hdrs = [
      (b":method".to_vec(), req_method.to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/".to_vec()),
    ];
    let sid = client.send_request_head(&req_hdrs, true).expect("req");
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(req) = item {
          key = Some(req.key());
        }
      })
      .expect("recv");
    let key = key.expect("key");

    let mut head = ResponseHead::new(status);
    for (k, v) in fields {
      head.fields_mut().append(k, *v).expect("append");
    }
    let rule = engine.respond(t0, key, head, length, end).expect("respond");
    assert_eq!(rule, want_rule);
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);

    let st = client.streams.get(&sid).expect("client stream");
    assert!(st.headers_complete);
    assert_eq!(st.headers_end_stream, want_end_stream);
    let got: Vec<(&[u8], &[u8])> = st
      .headers
      .iter()
      .map(|f| (f.name.as_slice(), f.value.as_slice()))
      .collect();
    let expected: Vec<(&[u8], &[u8])> = want_wire.iter().map(|(k, v)| (k.as_bytes(), *v)).collect();
    assert_eq!(got, expected);
  };

  // Row 1: 200, X-A: 1, x-b: 2, X-A: (empty), Exact(5)
  run_case(
    b"GET",
    StatusCode::OK,
    &[("X-A", b"1"), ("x-b", b"2"), ("X-A", b"")],
    BodyLength::Exact(5),
    false,
    BodyRule::Send,
    &[
      (":status", b"200"),
      ("date", date_str.as_bytes()),
      ("content-length", b"5"),
      ("x-a", b"1"),
      ("x-b", b"2"),
      ("x-a", b""),
    ],
    false,
  );

  // Row 2: 200, date: x, Exact(0), end
  run_case(
    b"GET",
    StatusCode::OK,
    &[("date", b"x")],
    BodyLength::Exact(0),
    true,
    BodyRule::Send,
    &[
      (":status", b"200"),
      ("content-length", b"0"),
      ("date", b"x"),
    ],
    true,
  );

  // Row 3: 200, Unknown
  run_case(
    b"GET",
    StatusCode::OK,
    &[],
    BodyLength::Unknown,
    false,
    BodyRule::Send,
    &[(":status", b"200"), ("date", date_str.as_bytes())],
    false,
  );

  // Row 4: 200, content-length: 9, Exact(5)
  run_case(
    b"GET",
    StatusCode::OK,
    &[("content-length", b"9")],
    BodyLength::Exact(5),
    false,
    BodyRule::Send,
    &[
      (":status", b"200"),
      ("date", date_str.as_bytes()),
      ("content-length", b"5"),
    ],
    false,
  );

  // Row 5: 304, content-length: 9, Exact(0), end
  run_case(
    b"GET",
    StatusCode::NOT_MODIFIED,
    &[("content-length", b"9")],
    BodyLength::Exact(0),
    true,
    BodyRule::Omit,
    &[
      (":status", b"304"),
      ("date", date_str.as_bytes()),
      ("content-length", b"9"),
    ],
    true,
  );

  // Row 6: 200 to a HEAD, Exact(5), no content-length field
  run_case(
    b"HEAD",
    StatusCode::OK,
    &[],
    BodyLength::Exact(5),
    false,
    BodyRule::Omit,
    &[(":status", b"200"), ("date", date_str.as_bytes())],
    true,
  );

  // Row 7: 200, connection: x-c, x-c: 1, keep-alive: 1, te: trailers, upgrade: h3, x-d: 1, Unknown
  run_case(
    b"GET",
    StatusCode::OK,
    &[
      ("connection", b"x-c"),
      ("x-c", b"1"),
      ("keep-alive", b"1"),
      ("te", b"trailers"),
      ("upgrade", b"h3"),
      ("x-d", b"1"),
    ],
    BodyLength::Unknown,
    false,
    BodyRule::Send,
    &[
      (":status", b"200"),
      ("date", date_str.as_bytes()),
      ("x-d", b"1"),
    ],
    false,
  );
}

// =========================================================================
// 7. what_came_in_is_what_was_sent
// =========================================================================

#[test]
fn what_came_in_is_what_was_sent() {
  let t0 = Instant::now();

  // Part A: `host` without `:authority`, both, neither; CONNECT over http and https.
  {
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    // 1. `host` without `:authority`.
    let mut b1 = Vec::new();
    hpack_literal_new(&mut b1, b":method", b"GET");
    hpack_literal_new(&mut b1, b":scheme", b"https");
    hpack_literal_new(&mut b1, b":path", b"/host-only");
    hpack_literal_new(&mut b1, b"host", b"h1.example");
    let w1 = raw_headers_frame(StreamId::new(1).expect("s1"), &b1, true, true);
    let mut got1 = None;
    engine
      .receive(t0, &w1, |item| {
        if let Inbound::Request(mut r) = item {
          got1 = r.take_head();
        }
      })
      .expect("recv 1");
    let h1 = got1.expect("h1");
    assert_eq!(h1.authority(), "h1.example");
    assert_eq!(h1.fields().get("host"), Some(b"h1.example".as_slice()));

    // 2. Both `:authority` and `host`.
    let mut b2 = Vec::new();
    hpack_literal_new(&mut b2, b":method", b"GET");
    hpack_literal_new(&mut b2, b":scheme", b"https");
    hpack_literal_new(&mut b2, b":authority", b"both.example");
    hpack_literal_new(&mut b2, b":path", b"/both");
    hpack_literal_new(&mut b2, b"host", b"both.example");
    let w2 = raw_headers_frame(StreamId::new(3).expect("s3"), &b2, true, true);
    let mut got2 = None;
    engine
      .receive(t0, &w2, |item| {
        if let Inbound::Request(mut r) = item {
          got2 = r.take_head();
        }
      })
      .expect("recv 2");
    let h2 = got2.expect("h2");
    assert_eq!(h2.authority(), "both.example");
    assert_eq!(h2.fields().get("host"), Some(b"both.example".as_slice()));

    // 3. Neither `:authority` nor `host`.
    let mut b3 = Vec::new();
    hpack_literal_new(&mut b3, b":method", b"GET");
    hpack_literal_new(&mut b3, b":scheme", b"https");
    hpack_literal_new(&mut b3, b":path", b"/neither");
    let w3 = raw_headers_frame(StreamId::new(5).expect("s5"), &b3, true, true);
    let mut got3 = None;
    engine
      .receive(t0, &w3, |item| {
        if let Inbound::Request(mut r) = item {
          got3 = r.take_head();
        }
      })
      .expect("recv 3");
    let h3 = got3.expect("h3");
    assert_eq!(h3.authority(), "");
    assert_eq!(h3.fields().get("host"), None);

    // 4. Plain CONNECT defaults to Scheme::Https, then changes to Scheme::Http with `set_scheme`.
    let mut b4 = Vec::new();
    hpack_literal_new(&mut b4, b":method", b"CONNECT");
    hpack_literal_new(&mut b4, b":authority", b"tunnel.example:443");
    let w4 = raw_headers_frame(StreamId::new(7).expect("s7"), &b4, false, true);
    let mut got4 = None;
    engine
      .receive(t0, &w4, |item| {
        if let Inbound::Request(mut r) = item {
          got4 = r.take_head();
        }
      })
      .expect("recv connect https");
    let h4 = got4.expect("h4");
    assert_eq!(h4.method(), &Method::CONNECT);
    assert_eq!(h4.scheme(), Scheme::Https);
    assert_eq!(h4.authority(), "tunnel.example:443");

    engine.set_scheme(Scheme::Http);
    let w5 = raw_headers_frame(StreamId::new(9).expect("s9"), &b4, false, true);
    let mut got5 = None;
    engine
      .receive(t0, &w5, |item| {
        if let Inbound::Request(mut r) = item {
          got5 = r.take_head();
        }
      })
      .expect("recv connect http");
    let h5 = got5.expect("h5");
    assert_eq!(h5.method(), &Method::CONNECT);
    assert_eq!(h5.scheme(), Scheme::Http);
    assert_eq!(h5.authority(), "tunnel.example:443");
  }

  // Part B: split `cookie` lines, never-indexed line among others of same name, bytes > 0x7F.
  {
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let obs_val = [b'v', 0x80, 0xFE, b'z'];
    let _sid = client
      .send_request_sensitive(
        &[
          (b":method".to_vec(), b"GET".to_vec(), false),
          (b":scheme".to_vec(), b"https".to_vec(), false),
          (b":authority".to_vec(), b"a.example".to_vec(), false),
          (b":path".to_vec(), b"/fields".to_vec(), false),
          (b"cookie".to_vec(), b"a=1".to_vec(), true),
          (b"x-token".to_vec(), b"public-part".to_vec(), false),
          (b"cookie".to_vec(), b"b=2".to_vec(), true),
          (b"x-token".to_vec(), b"secret-part".to_vec(), true),
          (b"x-token".to_vec(), b"after-part".to_vec(), false),
          (b"x-obs".to_vec(), obs_val.to_vec(), false),
        ],
        true,
      )
      .expect("send sensitive");
    let w = client.take_tx();
    let mut got = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(mut r) = item {
          got = r.take_head();
        }
      })
      .expect("recv fields");
    let head = got.expect("head");
    assert_eq!(head.fields().get("cookie"), Some(b"a=1; b=2".as_slice()));
    assert_eq!(head.fields().get("x-obs"), Some(obs_val.as_slice()));
    let tokens: Vec<(&[u8], bool)> = head
      .fields()
      .iter()
      .filter(|f| f.name() == "x-token")
      .map(|f| (f.value(), f.is_sensitive()))
      .collect();
    assert_eq!(
      tokens,
      [
        (b"public-part".as_slice(), false),
        (b"secret-part".as_slice(), true),
        (b"after-part".as_slice(), false),
      ],
      "never-indexed mark is preserved per field line"
    );
  }
}

// =========================================================================
// 8. no_body_where_none_belongs (HEAD, 204, 304)
// =========================================================================

#[test]
fn no_body_where_none_belongs() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  for (method, status) in [
    (b"HEAD".as_slice(), StatusCode::OK),
    (b"GET".as_slice(), StatusCode::NO_CONTENT),
    (b"GET".as_slice(), StatusCode::NOT_MODIFIED),
  ] {
    let hdrs = [
      (b":method".to_vec(), method.to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/nob".to_vec()),
    ];
    let sid = client.send_request_head(&hdrs, true).expect("req");
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv");
    let key = key.expect("key");

    // `send` and `finish` before `respond` must return `NotNow`.
    assert_eq!(
      engine.send(t0, key, Bytes::from(b"early".to_vec())),
      Err(SendRefused::NotNow)
    );
    assert_eq!(engine.finish(t0, key, None), Err(SendRefused::NotNow));

    let rule = engine
      .respond(
        t0,
        key,
        ResponseHead::new(status),
        BodyLength::Exact(10),
        false,
      )
      .expect("respond");
    assert_eq!(rule, BodyRule::Omit);

    // Chunks and trailers given afterwards are accepted and discarded.
    assert_eq!(
      engine.send(t0, key, Bytes::from(b"discarded".to_vec())),
      Ok(true)
    );
    assert_eq!(engine.finish(t0, key, None), Ok(()));
    assert_eq!(engine.finish(t0, key, None), Err(SendRefused::Gone));
    engine.release(t0, key);
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);

    let st = client.streams.get(&sid).expect("stream");
    assert!(st.headers_end_stream);
    assert!(st.data.is_empty());
  }

  // Next normal request on the same connection works cleanly.
  let sid_next = client.send_get("/after-omit", &[]);
  let w = client.take_tx();
  let mut key_next = None;
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        key_next = Some(r.key());
      }
    })
    .expect("recv next");
  let key_next = key_next.expect("key_next");
  assert_eq!(
    engine.respond(
      t0,
      key_next,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(2),
      false,
    ),
    Ok(BodyRule::Send)
  );
  assert_eq!(
    engine.send(t0, key_next, Bytes::from(b"ok".to_vec())),
    Ok(true)
  );
  assert_eq!(engine.finish(t0, key_next, None), Ok(()));
  engine.release(t0, key_next);
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  assert_eq!(client.streams.get(&sid_next).expect("next").data, b"ok");
}

// =========================================================================
// 9. a_head_that_waits_and_is_wrong
// =========================================================================

#[test]
fn a_head_that_waits_and_is_wrong() {
  let t0 = Instant::now();
  let burst = 16_384;

  // Part A: Without the wait, peer's SETTINGS_MAX_HEADER_LIST_SIZE rejects an oversized answer
  // with `SendRefused::Invalid`, leaving the stream intact so a 500 can follow.
  {
    let opts = Options::server();
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    client.update_settings(SettingsUpdate::new().with_max_header_list_size(Some(256)));
    let s_wire = client.take_tx();
    engine.receive(t0, &s_wire, |_| {}).expect("recv settings");

    let sid = client.send_get("/big-answer", &[]);
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv req");
    let key = key.expect("key");

    let mut big = ResponseHead::new(StatusCode::OK);
    big
      .fields_mut()
      .append("x-huge", [b'H'; 512])
      .expect("append");
    assert_eq!(
      engine.respond(t0, key, big, BodyLength::Exact(0), true),
      Err(SendRefused::Invalid)
    );

    // Nothing changed: a 500 can follow on the same stream.
    assert_eq!(
      engine.respond(
        t0,
        key,
        ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR),
        BodyLength::Exact(0),
        true,
      ),
      Ok(BodyRule::Send)
    );
    engine.release(t0, key);
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    let st = client.streams.get(&sid).expect("st");
    assert_eq!(st.headers[0].value, b"500");
  }

  // Part B: 128 heads wait in `core`, 129th head enters slot (`respond` returns `Ok`), peer then
  // sets a smaller `SETTINGS_MAX_HEADER_LIST_SIZE`, and draining produces
  // `RST_STREAM(INTERNAL_ERROR)` + `Inbound::Failed(InvalidMessage)`.
  {
    let opts = Options::server()
      .with_write_burst(burst)
      .with_max_concurrent_streams(256);
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

    // Open 127 streams and answer them so 127 + 1 (or 128) heads wait in `core.tx`.
    // Send 128 GETs whose answers are empty (each leaves `core.streams` immediately after
    // queuing its head in `core.tx`, so `core.tx` reaches 128 queued header blocks).
    for i in 0..128 {
      let _ = client.send_get(&format!("/h/{i}"), &[]);
      let w = client.take_tx();
      let mut key = None;
      engine
        .receive(t0, &w, |item| {
          if let Inbound::Request(r) = item {
            key = Some(r.key());
          }
        })
        .expect("recv");
      let key = key.expect("k");
      let _ = engine
        .respond(
          t0,
          key,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("resp");
      engine.release(t0, key);
    }

    // 129th request: its oversized answer cannot enter `core.tx` yet (`WouldBlock`), so `respond`
    // says `Ok` and stores the head in the slot.
    let sid_bad = client.send_get("/bad-waiting", &[]);
    let w = client.take_tx();
    let mut bad_key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          bad_key = Some(r.key());
        }
      })
      .expect("recv bad");
    let bad_key = bad_key.expect("bad_key");

    let mut big = ResponseHead::new(StatusCode::OK);
    big
      .fields_mut()
      .append("x-huge", [b'H'; 512])
      .expect("append");
    assert_eq!(
      engine.respond(t0, bad_key, big, BodyLength::Exact(0), true),
      Ok(BodyRule::Send),
      "129th head waiting behind 128 queued heads must succeed from respond"
    );

    // Peer lowers `SETTINGS_MAX_HEADER_LIST_SIZE` before reading.
    client.update_settings(SettingsUpdate::new().with_max_header_list_size(Some(256)));
    let s_wire = client.take_tx();
    engine.receive(t0, &s_wire, |_| {}).expect("recv settings");

    // Drain everything to the client.
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert_eq!(
      client.streams.get(&sid_bad).and_then(|s| s.reset_code),
      Some(H2Error::InternalError),
      "waiting head rejected by core must emit RST_STREAM(INTERNAL_ERROR)"
    );

    let mut got_invalid = false;
    engine
      .handle_deadline(t0, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == bad_key
        {
          assert_eq!(f.fault().kind(), ErrorKind::InvalidMessage);
          assert_eq!(f.fault().retry_class(), RetryClass::Unknown);
          assert!(f.cause().is_some());
          got_invalid = true;
        }
      })
      .expect("deadline");
    assert!(got_invalid, "expected deferred InvalidMessage failure");
    engine.release(t0, bad_key);
  }
}

// =========================================================================
// 10. lengths_are_kept
// =========================================================================

#[test]
fn lengths_are_kept() {
  let t0 = Instant::now();

  // `end = true` with non-Exact(0) for a Send response -> Invalid.
  {
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let _sid = client.send_get("/end-len", &[]);
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv");
    let key = key.expect("key");

    assert_eq!(
      engine.respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(5),
        true,
      ),
      Err(SendRefused::Invalid)
    );
    assert_eq!(
      engine.respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        true,
      ),
      Err(SendRefused::Invalid)
    );
    engine.release(t0, key);
  }

  // One octet more (6 for Exact(5)), one octet less (4 for Exact(5)), and none (0 for Exact(5)).
  for (label, payload) in [
    ("one-more", b"123456".as_slice()),
    ("one-less", b"1234".as_slice()),
    ("none", b"".as_slice()),
  ] {
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let sid = client.send_get("/len", &[]);
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv");
    let key = key.expect("key");

    let _ = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(5),
        false,
      )
      .expect("respond");
    if !payload.is_empty() {
      let _ = engine
        .send(t0, key, Bytes::copy_from_slice(payload))
        .expect("send");
    }
    engine.finish(t0, key, None).expect("finish");
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);

    assert_eq!(
      client.streams.get(&sid).and_then(|s| s.reset_code),
      Some(H2Error::InternalError),
      "{label}: expected INTERNAL_ERROR reset"
    );

    let mut saw_body_source = false;
    engine
      .handle_deadline(t0, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == key
        {
          assert_eq!(f.fault().kind(), ErrorKind::BodySource, "{label}");
          assert_eq!(f.fault().retry_class(), RetryClass::Unknown, "{label}");
          saw_body_source = true;
        }
      })
      .expect("deadline");
    assert!(saw_body_source, "{label}: expected BodySource failure");
    engine.release(t0, key);
  }
}

// =========================================================================
// 11. one_100
// =========================================================================

#[test]
fn one_100() {
  let t0 = Instant::now();
  let post_expect = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/expect".to_vec()),
    (b"expect".to_vec(), b"100-continue".to_vec()),
  ];

  // Part A: `expects_continue` flag (true without END_STREAM, false with END_STREAM);
  // `inform(100)` before DATA, after DATA, and `NotNow` after the final answer.
  {
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    // 1. Request with END_STREAM: expects_continue() must be false.
    let _s0 = client.send_request_head(&post_expect, true).expect("s0");
    let w0 = client.take_tx();
    let mut saw_exp0 = None;
    let mut k0 = None;
    engine
      .receive(t0, &w0, |item| {
        if let Inbound::Request(r) = item {
          saw_exp0 = Some(r.expects_continue());
          k0 = Some(r.key());
        }
      })
      .expect("recv 0");
    assert_eq!(saw_exp0, Some(false));
    let k0 = k0.expect("k0");
    let _ = engine
      .respond(
        t0,
        k0,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .expect("r0");
    engine.release(t0, k0);
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);

    // 2. Before DATA: `inform(100)` sends 100 Continue.
    let s1 = client.send_request_head(&post_expect, false).expect("s1");
    let w1 = client.take_tx();
    let mut k1 = None;
    let mut saw_exp1 = None;
    engine
      .receive(t0, &w1, |item| {
        if let Inbound::Request(r) = item {
          saw_exp1 = Some(r.expects_continue());
          k1 = Some(r.key());
        }
      })
      .expect("recv 1");
    assert_eq!(saw_exp1, Some(true));
    let k1 = k1.expect("k1");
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

    // 3. After DATA arrives: `inform(100)` still works before the final answer; after the final
    //    answer it returns `NotNow`.
    client.send_data_chunk(s1, b"payload", true).expect("data");
    let wd = client.take_tx();
    engine.receive(t0, &wd, |_| {}).expect("recv data");
    assert_eq!(
      engine.inform(k1, &ResponseHead::new(StatusCode::CONTINUE)),
      Ok(())
    );
    let _ = engine
      .respond(
        t0,
        k1,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .expect("resp 1");
    assert_eq!(
      engine.inform(k1, &ResponseHead::new(StatusCode::CONTINUE)),
      Err(SendRefused::NotNow)
    );
    engine.release(t0, k1);
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert_eq!(client.streams.get(&s1).expect("s1").interims.len(), 2);
  }

  // Part B: While the core has 128 heads waiting, `inform(103)` is dropped (`interim_dropped` +1),
  // whereas `inform(100)` is remembered and sent as soon as the core drains!
  {
    let burst = 16_384;
    let opts = Options::server()
      .with_write_burst(burst)
      .with_max_concurrent_streams(256);
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

    // Fill `core.tx` with 128 queued response heads.
    for i in 0..128 {
      let _ = client.send_get(&format!("/q100/{i}"), &[]);
      let w = client.take_tx();
      let mut k = None;
      engine
        .receive(t0, &w, |item| {
          if let Inbound::Request(r) = item {
            k = Some(r.key());
          }
        })
        .expect("recv");
      let k = k.expect("k");
      let _ = engine
        .respond(
          t0,
          k,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("resp");
      engine.release(t0, k);
    }

    // Open a stream waiting for 100 Continue.
    let s_wait = client
      .send_request_head(&post_expect, false)
      .expect("s_wait");
    let w = client.take_tx();
    let mut k_wait = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          k_wait = Some(r.key());
        }
      })
      .expect("recv wait");
    let k_wait = k_wait.expect("k_wait");

    // 103 is dropped when core is full; 100 is remembered!
    let dropped_before = engine.stats().interim_dropped();
    assert_eq!(
      engine.inform(k_wait, &ResponseHead::new(StatusCode::EARLY_HINTS)),
      Ok(())
    );
    assert_eq!(engine.stats().interim_dropped(), dropped_before + 1);

    assert_eq!(
      engine.inform(k_wait, &ResponseHead::new(StatusCode::CONTINUE)),
      Ok(())
    );
    assert_eq!(engine.stats().interim_dropped(), dropped_before + 1);

    // Drain: 100 Continue MUST arrive at the client, and 103 MUST NOT!
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    let st = client.streams.get(&s_wait).expect("s_wait");
    assert_eq!(
      st.interims.len(),
      1,
      "remembered 100 must be delivered once core drains"
    );
    assert_eq!(st.interims[0][0].value, b"100");
    engine.release(t0, k_wait);
  }
}

// =========================================================================
// 12. interim_heads
// =========================================================================

#[test]
fn interim_heads() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  let sid = client.send_get("/interims", &[]);
  let w = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("recv");
  let key = key.expect("key");

  // 101 Switching Protocols and final 200 are Invalid for `inform`.
  assert_eq!(
    engine.inform(key, &ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS)),
    Err(SendRefused::Invalid)
  );
  assert_eq!(
    engine.inform(key, &ResponseHead::new(StatusCode::OK)),
    Err(SendRefused::Invalid)
  );

  // 8 interims succeed (`max_interim` default = 8), 9th returns `Invalid`.
  for i in 0..8 {
    let mut h = ResponseHead::new(StatusCode::EARLY_HINTS);
    h.fields_mut()
      .append("link", format!("</r{i}.js>; rel=preload"))
      .expect("link");
    assert_eq!(engine.inform(key, &h), Ok(()), "interim #{i} failed");
  }
  assert_eq!(
    engine.inform(key, &ResponseHead::new(StatusCode::EARLY_HINTS)),
    Err(SendRefused::Invalid),
    "9th interim must be refused as Invalid"
  );

  let _ = engine
    .respond(
      t0,
      key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .expect("final");
  engine.release(t0, key);
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  let st = client.streams.get(&sid).expect("st");
  assert_eq!(st.interims.len(), 8);
  assert!(st.headers_end_stream);
}

// =========================================================================
// 13. the_answer_is_whole_and_the_request_is_not
// =========================================================================

#[test]
fn the_answer_is_whole_and_the_request_is_not() {
  let t0 = Instant::now();
  let post_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/duplex".to_vec()),
  ];

  // Part A: Server answers in full, handler keeps reading -> both halves go on cleanly, no reset.
  {
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let sid = client.send_request_head(&post_hdrs, false).expect("post");
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv");
    let key = key.expect("key");

    let _ = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(4),
        false,
      )
      .expect("resp");
    let _ = engine
      .send(t0, key, Bytes::from(b"done".to_vec()))
      .expect("send");
    engine.finish(t0, key, None).expect("finish");
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    assert_eq!(client.streams.get(&sid).expect("st").data, b"done");
    assert_eq!(client.streams.get(&sid).expect("st").reset_code, None);

    // Client continues uploading and ends cleanly.
    client.send_data_chunk(sid, b"part1", false).expect("p1");
    client.send_data_chunk(sid, b"part2", true).expect("p2");
    let w2 = client.take_tx();
    let mut got_body = Vec::new();
    let mut got_end = false;
    engine
      .receive(t0, &w2, |item| {
        if let Inbound::Data(d) = item {
          got_body.extend_from_slice(d.payload());
          if d.is_end() {
            got_end = true;
          }
        }
      })
      .expect("recv upload");
    assert_eq!(got_body, b"part1part2");
    assert!(got_end);
    engine.consumed(t0, key, 10, true);
    engine.release(t0, key);
  }

  // Part B: Server answers in full and calls `stop_reading` -> RST_STREAM(NO_ERROR) goes out ONCE,
  // and the client keeps the whole answer intact!
  {
    let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let sid = client.send_request_head(&post_hdrs, false).expect("post");
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv");
    let key = key.expect("key");

    let _ = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(5),
        false,
      )
      .expect("resp");
    let _ = engine
      .send(t0, key, Bytes::from(b"whole".to_vec()))
      .expect("send");
    engine.finish(t0, key, None).expect("finish");
    engine.stop_reading(t0, key);
    engine.stop_reading(t0, key); // second call is idempotent

    let mut raw_srv = Vec::new();
    loop {
      engine.fill(t0);
      let chunk = take_and_write(&mut engine, t0, &mut exposed);
      if chunk.is_empty() {
        break;
      }
      raw_srv.extend_from_slice(&chunk);
    }
    let frames = decode_wire_frames(&raw_srv);
    let no_error_count = frames
      .iter()
      .filter(|(h, payload)| {
        h.frame_type() == FrameType::RstStream
          && h.stream_id() == sid
          && payload.len() == 4
          && u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
            == H2Error::NoError.code()
      })
      .count();
    assert_eq!(no_error_count, 1, "RST_STREAM(NO_ERROR) must go out once");

    client.feed(&raw_srv).expect("client feed");
    let st = client.streams.get(&sid).expect("st");
    assert!(st.headers_complete);
    assert_eq!(st.data, b"whole");
    assert_eq!(st.reset_code, Some(H2Error::NoError));
    engine.release(t0, key);
  }
}

// =========================================================================
// 14. too_long_and_too_late
// =========================================================================

#[test]
fn too_long_and_too_late() {
  let t0 = Instant::now();
  let limit = 100u64;

  // Part A: n-1, n, n+1 both announced (content-length) and unannounced.
  for announced in [false, true] {
    for (body_len, expect_too_long) in [(99usize, false), (100, false), (101, true)] {
      let opts =
        Options::server().with_limits(ProtoLimits::server().with_max_body_bytes(Some(limit)));
      let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
      let mut client = ClientPeer::new();
      let mut exposed = 0u64;
      handshake(&mut engine, &mut client, t0, &mut exposed);

      let mut hdrs = vec![
        (b":method".to_vec(), b"POST".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"a.example".to_vec()),
        (b":path".to_vec(), b"/lim".to_vec()),
      ];
      if announced {
        hdrs.push((
          b"content-length".to_vec(),
          body_len.to_string().into_bytes(),
        ));
      }
      let sid = client
        .send_request(&hdrs, &vec![b'a'; body_len], None)
        .expect("req");
      let w = client.take_tx();
      let mut key = None;
      let mut got_too_long = 0usize;
      let mut got_bytes = 0usize;
      engine
        .receive(t0, &w, |item| match item {
          Inbound::Request(r) => key = Some(r.key()),
          Inbound::Data(d) => got_bytes += d.payload().len(),
          Inbound::BodyTooLong(_) => got_too_long += 1,
          _ => {}
        })
        .expect("recv");
      let key = key.expect("key");
      if expect_too_long {
        assert_eq!(got_too_long, 1, "announced={announced} len={body_len}");
        // Application can still answer 413 afterwards!
        let _ = engine
          .respond(
            t0,
            key,
            ResponseHead::new(StatusCode::CONTENT_TOO_LARGE),
            BodyLength::Exact(0),
            true,
          )
          .expect("413");
        engine.release(t0, key);
        flush_to_client(&mut engine, &mut client, t0, &mut exposed);
        assert_eq!(
          client.streams.get(&sid).expect("st").headers[0].value,
          b"413"
        );
      } else {
        assert_eq!(got_too_long, 0, "announced={announced} len={body_len}");
        assert_eq!(got_bytes, body_len, "announced={announced} len={body_len}");
        engine.consumed(t0, key, got_bytes, true);
        let _ = engine
          .respond(
            t0,
            key,
            ResponseHead::new(StatusCode::OK),
            BodyLength::Exact(0),
            true,
          )
          .expect("200");
        engine.release(t0, key);
      }
    }
  }

  // Part B: Announced `content-length` above initial limit, then `set_max_body(None)` behind
  // the head -> body arrives whole!
  {
    let opts = Options::server().with_limits(ProtoLimits::server().with_max_body_bytes(Some(50)));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let hdrs = [
      (b":method".to_vec(), b"POST".to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/raise".to_vec()),
      (b"content-length".to_vec(), b"200".to_vec()),
    ];
    let sid = client.send_request_head(&hdrs, false).expect("head");
    let w1 = client.take_tx();
    let mut key = None;
    let mut too_long = false;
    engine
      .receive(t0, &w1, |item| match item {
        Inbound::Request(r) => key = Some(r.key()),
        Inbound::BodyTooLong(_) => too_long = true,
        _ => {}
      })
      .expect("recv head");
    assert!(
      !too_long,
      "announced length must not trigger BodyTooLong at head"
    );
    let key = key.expect("key");

    engine.set_max_body(key, None);
    client
      .send_data_chunk(sid, &[b'Z'; 200], true)
      .expect("data");
    let w2 = client.take_tx();
    let mut received = 0usize;
    engine
      .receive(t0, &w2, |item| match item {
        Inbound::Data(d) => received += d.payload().len(),
        Inbound::BodyTooLong(_) => too_long = true,
        _ => {}
      })
      .expect("recv data");
    assert!(!too_long);
    assert_eq!(received, 200);
    engine.consumed(t0, key, 200, true);
    engine.release(t0, key);
  }

  // Part C: `set_max_body` lowered after arrival -> `BodyTooLong` from `handle_deadline`, which
  // is due at once; plus `BodyLate` + `wait_longer` + 413 answer afterwards.
  {
    let opts = Options::server()
      .with_limits(ProtoLimits::server().with_max_body_bytes(None))
      .with_timeouts(Timeouts::server().with_body(Some(Duration::from_secs(10))));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let hdrs = [
      (b":method".to_vec(), b"POST".to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/late".to_vec()),
    ];
    let sid = client.send_request_head(&hdrs, false).expect("head");
    let w1 = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w1, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv");
    let key = key.expect("key");

    // 10s pass with no DATA -> `BodyLate`.
    let t1 = t0 + Duration::from_secs(10);
    let mut saw_late = false;
    engine
      .handle_deadline(t1, |item| {
        if let Inbound::BodyLate(k) = item {
          assert_eq!(k, key);
          saw_late = true;
        }
      })
      .expect("body late");
    assert!(saw_late);

    // `wait_longer` restarts body clock for another 10s.
    engine.wait_longer(key, t1);
    let mut saw_late_early = false;
    engine
      .handle_deadline(t1 + Duration::from_secs(5), |item| {
        if let Inbound::BodyLate(_) = item {
          saw_late_early = true;
        }
      })
      .expect("early");
    assert!(!saw_late_early);

    // Client sends 60 bytes; then handler lowers max_body to 40 -> deadline due at once!
    client
      .send_data_chunk(sid, &[b'Q'; 60], false)
      .expect("data");
    let wd = client.take_tx();
    engine
      .receive(t1 + Duration::from_secs(5), &wd, |_| {})
      .expect("recv 60");
    engine.set_max_body(key, Some(40));
    assert!(
      engine
        .deadline()
        .is_some_and(|d| d <= t1 + Duration::from_secs(5)),
      "deadline must be due at once after set_max_body below already-received bytes"
    );
    let mut saw_too_long = false;
    engine
      .handle_deadline(t1 + Duration::from_secs(5), |item| {
        if let Inbound::BodyTooLong(k) = item {
          assert_eq!(k, key);
          saw_too_long = true;
        }
      })
      .expect("too long dl");
    assert!(saw_too_long);
    assert_eq!(engine.stats().unread(), 0);

    // Answer 413 afterwards; client receives 413 + RST_STREAM(NO_ERROR).
    let _ = engine
      .respond(
        t1 + Duration::from_secs(5),
        key,
        ResponseHead::new(StatusCode::CONTENT_TOO_LARGE),
        BodyLength::Exact(0),
        true,
      )
      .expect("413");
    engine.release(t1 + Duration::from_secs(5), key);
    flush_to_client(
      &mut engine,
      &mut client,
      t1 + Duration::from_secs(5),
      &mut exposed,
    );
    let st = client.streams.get(&sid).expect("st");
    assert_eq!(st.headers[0].value, b"413");
    assert_eq!(st.reset_code, Some(H2Error::NoError));
  }
}

// =========================================================================
// 15. priorities_from_everywhere & 16. auto_begins_with_the_first_signal
// =========================================================================

/// Sends two 80 KiB answers over a 16 KiB write burst and records the order of DATA frames
/// emitted after the first-share (`32,000` octets) phase.
fn measure_data_frame_order(
  engine: &mut Engine<Server, Bytes>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
  keys: (StreamKey, StreamKey),
  heads: (ResponseHead, ResponseHead),
) -> Vec<StreamId> {
  let (k1, k2) = keys;
  let (head1, head2) = heads;
  let body_len = 80_000usize;
  let _ = engine
    .respond(now, k1, head1, BodyLength::Unknown, false)
    .expect("r1");
  let _ = engine
    .respond(now, k2, head2, BodyLength::Unknown, false)
    .expect("r2");
  let _ = engine
    .send(now, k1, Bytes::from(vec![b'1'; body_len]))
    .expect("s1");
  let _ = engine
    .send(now, k2, Bytes::from(vec![b'2'; body_len]))
    .expect("s2");
  engine.finish(now, k1, None).expect("f1");
  engine.finish(now, k2, None).expect("f2");

  let mut data_order = Vec::new();
  for _ in 0..40 {
    engine.fill(now);
    let chunk = take_and_write(engine, now, exposed);
    if chunk.is_empty() {
      break;
    }
    for (hdr, _) in decode_wire_frames(&chunk) {
      if hdr.frame_type() == FrameType::Data && hdr.length() > 0 {
        data_order.push(hdr.stream_id());
      }
    }
    client.feed(&chunk).expect("client feed");
    let wu = client.take_tx();
    if !wu.is_empty() {
      engine.receive(now, &wu, |_| {}).expect("srv recv wu");
    }
  }
  data_order
}

#[test]
fn priorities_from_everywhere() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_scheduling(Scheduling::Rfc9218)
    .with_write_burst(16_384)
    .with_extended_connect(true);

  // 1. Two `priority` lines on a request (`u=1`, then `i`) stack without resetting `u` back to 3!
  //    Stream 1 has `u=1` + `i` (from two lines); stream 3 has `u=2` (non-incremental).
  //    After first shares, stream 1 (u=1) MUST go ahead of stream 3 (u=2)!
  //    (If the second line `i` had reset `u` to default 3, stream 3 (u=2) would beat stream 1!)
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::with_limits(
      CoreLimits::for_client()
        .with_initial_window_size(512 * 1024)
        .expect("iw")
        .with_connection_window_size(1024 * 1024)
        .expect("cw"),
    );
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let s1 = client.send_get(
      "/two-lines",
      &[
        ("priority", "u=1"),
        ("priority", "i"),
        ("priority", "@@@bad@@@"),
      ],
    );
    let s3 = client.send_get("/u2", &[("priority", "u=2")]);
    let w = client.take_tx();
    let mut keys = Vec::new();
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          keys.push(r.key());
        }
      })
      .expect("recv");
    let order = measure_data_frame_order(
      &mut engine,
      &mut client,
      t0,
      &mut exposed,
      (keys[0], keys[1]),
      (
        ResponseHead::new(StatusCode::OK),
        ResponseHead::new(StatusCode::OK),
      ),
    );
    // Find when each stream finishes its last DATA frame: s1 (u=1) must finish before s3 (u=2).
    let last_s1 = order.iter().rposition(|&id| id == s1).expect("s1 data");
    let last_s3 = order.iter().rposition(|&id| id == s3).expect("s3 data");
    assert!(
      last_s1 < last_s3,
      "stacked priority lines (u=1 then i) must keep u=1 ahead of u=2: {order:?}"
    );
  }

  // 2. `PRIORITY_UPDATE` before request overrides request `priority` header field,
  //    and `PRIORITY_UPDATE` after request updates an open stream.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::with_limits(
      CoreLimits::for_client()
        .with_initial_window_size(512 * 1024)
        .expect("iw")
        .with_connection_window_size(1024 * 1024)
        .expect("cw"),
    );
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    // Send early PRIORITY_UPDATE(s3, u=0) BEFORE s1 and s3 open!
    let s3_future = StreamId::new(3).expect("s3");
    let early_pu = raw_priority_update(s3_future, b"u=0");
    engine.receive(t0, &early_pu, |_| {}).expect("early pu");

    // s1 asks for u=2 via field; s3 asks for u=6 via field (overridden by early PRIORITY_UPDATE u=0!).
    let s1 = client.send_get("/s1", &[("priority", "u=2")]);
    let s3 = client.send_get("/s3", &[("priority", "u=6")]);
    assert_eq!(s3, s3_future);
    let w = client.take_tx();
    let mut keys = Vec::new();
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          keys.push(r.key());
        }
      })
      .expect("recv");

    let order = measure_data_frame_order(
      &mut engine,
      &mut client,
      t0,
      &mut exposed,
      (keys[0], keys[1]),
      (
        ResponseHead::new(StatusCode::OK),
        ResponseHead::new(StatusCode::OK),
      ),
    );
    let last_s1 = order.iter().rposition(|&id| id == s1).expect("s1 data");
    let last_s3 = order.iter().rposition(|&id| id == s3).expect("s3 data");
    assert!(
      last_s3 < last_s1,
      "early PRIORITY_UPDATE(u=0) must override request field (u=6) and beat s1 (u=2): {order:?}"
    );
    for k in keys {
      engine.release(t0, k);
    }

    // Response `priority` field (`apply_to`) + late `PRIORITY_UPDATE` after request opens.
    let s5 = client.send_get("/s5", &[("priority", "u=5")]);
    let s7 = client.send_get("/s7", &[("priority", "u=2")]);
    let w2 = client.take_tx();
    let mut keys2 = Vec::new();
    engine
      .receive(t0, &w2, |item| {
        if let Inbound::Request(r) = item {
          keys2.push(r.key());
        }
      })
      .expect("recv2");
    // Late PRIORITY_UPDATE raises s5 to u=4; response `priority: u=1` on s5 overrides it to u=1!
    let late_pu = raw_priority_update(s5, b"u=4");
    engine.receive(t0, &late_pu, |_| {}).expect("late pu");

    let mut h5 = ResponseHead::new(StatusCode::OK);
    h5.fields_mut().append("priority", b"u=1").expect("p");
    let order2 = measure_data_frame_order(
      &mut engine,
      &mut client,
      t0,
      &mut exposed,
      (keys2[0], keys2[1]),
      (h5, ResponseHead::new(StatusCode::OK)),
    );
    let last_s5 = order2.iter().rposition(|&id| id == s5).expect("s5");
    let last_s7 = order2.iter().rposition(|&id| id == s7).expect("s7");
    assert!(
      last_s5 < last_s7,
      "response priority field u=1 must beat s7 u=2: {order2:?}"
    );
  }

  // 3. CONNECT with 2xx always shares, even when PRIORITY_UPDATE sets incremental=false!
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::with_limits(
      CoreLimits::for_client()
        .with_initial_window_size(512 * 1024)
        .expect("iw")
        .with_connection_window_size(1024 * 1024)
        .expect("cw"),
    );
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let connect_hdrs = |path: &str| {
      [
        (b":method".to_vec(), b"CONNECT".to_vec()),
        (b":protocol".to_vec(), b"websocket".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"ws.example".to_vec()),
        (b":path".to_vec(), path.as_bytes().to_vec()),
        (b"priority".to_vec(), b"u=3, i=?0".to_vec()),
      ]
    };
    let s1 = client
      .send_request_head(&connect_hdrs("/t1"), false)
      .expect("c1");
    let s3 = client
      .send_request_head(&connect_hdrs("/t2"), false)
      .expect("c2");
    let w = client.take_tx();
    let mut keys = Vec::new();
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          keys.push(r.key());
        }
      })
      .expect("recv connect");
    // Even an explicit non-incremental PRIORITY_UPDATE must not turn off sharing on 2xx CONNECT.
    let pu1 = raw_priority_update(s1, b"u=3, i=?0");
    let pu3 = raw_priority_update(s3, b"u=3, i=?0");
    engine.receive(t0, &pu1, |_| {}).expect("pu1");
    engine.receive(t0, &pu3, |_| {}).expect("pu3");

    let order = measure_data_frame_order(
      &mut engine,
      &mut client,
      t0,
      &mut exposed,
      (keys[0], keys[1]),
      (
        ResponseHead::new(StatusCode::OK),
        ResponseHead::new(StatusCode::OK),
      ),
    );
    // Tail frames after first share must alternate (both tunnels share bandwidth!).
    let tail = &order[order.len().min(4)..];
    let alternations = tail.windows(2).filter(|w| w[0] != w[1]).count();
    assert!(
      alternations >= 2,
      "2xx CONNECT tunnels must share bandwidth: tail={tail:?}"
    );
  }

  // 4. 200 PRIORITY_UPDATE frames for streams that never open (sent before SETTINGS ACK so core's
  //    post-ACK RFC 9218 cap does not reject them; early_priorities stays bounded and discards
  //    skipped lower IDs when a higher stream opens).
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    // Send preface + client SETTINGS (without SETTINGS ACK yet).
    let mut hs = Vec::from(CLIENT_CONNECTION_PREFACE);
    hs.extend_from_slice(&raw_settings_empty(false));
    engine.receive(t0, &hs, |_| {}).expect("pre-ack hs");
    let _ = take_and_write(&mut engine, t0, &mut exposed);

    let mut frames = Vec::new();
    for i in 0u32..200 {
      let sid = StreamId::new(1 + i * 2).expect("sid");
      frames.extend_from_slice(&raw_priority_update(sid, b"u=1, i"));
    }
    engine
      .receive(t0, &frames, |_| {})
      .expect("200 idle priority updates");

    // Now open stream 501 (skipping all 200) and verify connection is completely healthy.
    let sid501 = StreamId::new(501).expect("501");
    let req501 = raw_headers_frame(sid501, &minimal_get_block(), true, true);
    let mut opened = false;
    engine
      .receive(t0, &req501, |item| {
        if let Inbound::Request(_) = item {
          opened = true;
        }
      })
      .expect("open 501");
    assert!(opened);
    assert_eq!(engine.stage(), Stage::Open);
  }
}

#[test]
fn auto_begins_with_the_first_signal() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_scheduling(Scheduling::Auto)
    .with_write_burst(16_384);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::with_limits(
    CoreLimits::for_client()
      .with_initial_window_size(512 * 1024)
      .expect("iw")
      .with_connection_window_size(1024 * 1024)
      .expect("cw"),
  );
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  // Before any priority signal, Scheduling::Auto shares round-robin between two large
  // answers at default urgency.
  let _s1 = client.send_get("/auto1", &[]);
  let _s3 = client.send_get("/auto2", &[]);
  let w1 = client.take_tx();
  let mut keys1 = Vec::new();
  engine
    .receive(t0, &w1, |item| {
      if let Inbound::Request(r) = item {
        keys1.push(r.key());
      }
    })
    .expect("recv phase 1");
  let order_before = measure_data_frame_order(
    &mut engine,
    &mut client,
    t0,
    &mut exposed,
    (keys1[0], keys1[1]),
    (
      ResponseHead::new(StatusCode::OK),
      ResponseHead::new(StatusCode::OK),
    ),
  );
  for k in keys1 {
    engine.release(t0, k);
  }
  let tail_before = &order_before[order_before.len().min(4)..];
  let alts_before = tail_before.windows(2).filter(|w| w[0] != w[1]).count();
  assert!(
    alts_before >= 2,
    "before any priority signal, Auto must share round-robin: {order_before:?}"
  );

  // After a request carries a priority signal (`priority: u=3`), two large answers
  // with default non-incremental priority follow RFC 9218 sequential ordering, so the lower
  // stream ID finishes before the higher stream ID gets its post-first-share frames.
  let s5 = client.send_get("/signal", &[("priority", "u=3")]);
  let s7 = client.send_get("/seq2", &[]);
  let w2 = client.take_tx();
  let mut keys2 = Vec::new();
  engine
    .receive(t0, &w2, |item| {
      if let Inbound::Request(r) = item {
        keys2.push(r.key());
      }
    })
    .expect("recv phase 2");
  let order_after = measure_data_frame_order(
    &mut engine,
    &mut client,
    t0,
    &mut exposed,
    (keys2[0], keys2[1]),
    (
      ResponseHead::new(StatusCode::OK),
      ResponseHead::new(StatusCode::OK),
    ),
  );
  let last_s5 = order_after.iter().rposition(|&id| id == s5).expect("s5");
  let last_s7 = order_after.iter().rposition(|&id| id == s7).expect("s7");
  assert!(
    last_s5 < last_s7,
    "after first priority signal, Auto must order non-incremental streams sequentially: {order_after:?}"
  );
}

// =========================================================================
// 17. two_steps_to_the_end
// =========================================================================

#[test]
fn two_steps_to_the_end() {
  let t0 = Instant::now();

  // Part A: Zero open streams + `shutdown()` stays `Draining` until PING ACK; in-flight request
  // before PING ACK is served; request behind final GOAWAY is not served; second `shutdown()` is
  // idempotent.
  {
    let opts =
      Options::server().with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(30))));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    engine.shutdown(t0);
    assert_eq!(
      engine.stage(),
      Stage::Draining,
      "stage must stay Draining until shutdown PING is answered even with 0 open streams"
    );
    let phase1 = take_and_write(&mut engine, t0, &mut exposed);
    let frames1 = decode_wire_frames(&phase1);
    assert!(frames1.iter().any(|(h, p)| {
      h.frame_type() == FrameType::GoAway
        && p.len() >= 8
        && u32::from_be_bytes([p[0], p[1], p[2], p[3]]) == h2_proto::MAX_STREAM_ID
    }));
    let ping_opaque: [u8; 8] = frames1
      .iter()
      .find_map(|(h, p)| {
        (h.frame_type() == FrameType::Ping
          && !h.flags().contains(h2_proto::frame::Flags::ACK)
          && p.len() == 8)
          .then(|| [p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]])
      })
      .expect("shutdown PING");

    // Calling `shutdown` a second time emits nothing new and does not restart drain.
    engine.shutdown(t0 + Duration::from_secs(5));
    assert!(engine.outbound().is_empty());
    assert_eq!(engine.stage(), Stage::Draining);

    // An in-flight request arriving before the PING ACK IS accepted and served.
    let sid1 = StreamId::new(1).expect("s1");
    let req1 = raw_headers_frame(sid1, &minimal_get_block(), true, true);
    let mut k1 = None;
    engine
      .receive(t0 + Duration::from_secs(1), &req1, |item| {
        if let Inbound::Request(r) = item {
          k1 = Some(r.key());
        }
      })
      .expect("in-flight req");
    let k1 = k1.expect("in-flight request must be delivered during phase 1");

    // Client answers the shutdown PING -> server emits final GOAWAY(last_stream_id = 1).
    let ack = raw_ping(ping_opaque, true);
    engine
      .receive(t0 + Duration::from_secs(2), &ack, |_| {})
      .expect("ping ack");
    let phase2 = take_and_write(&mut engine, t0 + Duration::from_secs(2), &mut exposed);
    let frames2 = decode_wire_frames(&phase2);
    assert!(
      frames2.iter().any(|(h, p)| {
        h.frame_type() == FrameType::GoAway
          && p.len() >= 8
          && u32::from_be_bytes([p[0], p[1], p[2], p[3]]) == 1
      }),
      "expected final GOAWAY(last_stream_id = 1)"
    );
    // Stream 1 is still open -> still Draining.
    assert_eq!(engine.stage(), Stage::Draining);

    // Request 3 behind the final GOAWAY is NOT delivered to the application.
    let sid3 = StreamId::new(3).expect("s3");
    let req3 = raw_headers_frame(sid3, &minimal_get_block(), true, true);
    let mut saw_s3 = false;
    engine
      .receive(t0 + Duration::from_secs(2), &req3, |item| {
        if let Inbound::Request(_) = item {
          saw_s3 = true;
        }
      })
      .expect("post-goaway req");
    assert!(!saw_s3, "request behind final GOAWAY must not be served");

    // Finish stream 1 -> stage moves to Closing, and once flushed -> Closed!
    let _ = engine
      .respond(
        t0 + Duration::from_secs(3),
        k1,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .expect("resp 1");
    engine.release(t0 + Duration::from_secs(3), k1);
    assert_eq!(engine.stage(), Stage::Closing);
    let _ = take_and_write(&mut engine, t0 + Duration::from_secs(3), &mut exposed);
    assert_eq!(engine.stage(), Stage::Closed);
  }

  // Part B: PING never answered -> `drain` expires, final GOAWAY goes out, active stream is reset
  // with CANCEL, and stage moves to Closing -> Closed.
  {
    let opts = Options::server()
      .with_keep_alive(None)
      .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_secs(15))));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let sid1 = StreamId::new(1).expect("s1");
    let req1 = raw_headers_frame(sid1, &minimal_get_block(), true, true);
    let mut k1 = None;
    engine
      .receive(t0, &req1, |item| {
        if let Inbound::Request(r) = item {
          k1 = Some(r.key());
        }
      })
      .expect("req1");
    let k1 = k1.expect("k1");

    engine.shutdown(t0);
    let _ = take_and_write(&mut engine, t0, &mut exposed);
    assert_eq!(engine.stage(), Stage::Draining);

    // Peer never answers the PING; `drain` expires at t0 + 15s.
    let mut failed_drain = false;
    engine
      .handle_deadline(t0 + Duration::from_secs(15), |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k1
        {
          assert_eq!(f.fault().kind(), ErrorKind::Timeout(Phase::Drain));
          failed_drain = true;
        }
      })
      .expect("drain dl");
    assert!(failed_drain);
    assert_eq!(engine.stage(), Stage::Closing);

    let wire = take_and_write(&mut engine, t0 + Duration::from_secs(15), &mut exposed);
    let frames = decode_wire_frames(&wire);
    assert!(frames.iter().any(|(h, p)| {
      h.frame_type() == FrameType::GoAway
        && p.len() >= 8
        && u32::from_be_bytes([p[0], p[1], p[2], p[3]]) == 1
    }));
    assert!(frames.iter().any(|(h, p)| {
      h.frame_type() == FrameType::RstStream
        && h.stream_id() == sid1
        && p.len() == 4
        && u32::from_be_bytes([p[0], p[1], p[2], p[3]]) == H2Error::Cancel.code()
    }));
    engine.release(t0 + Duration::from_secs(15), k1);
    assert_eq!(engine.stage(), Stage::Closed);
  }
}

// =========================================================================
// 18. half_a_head_and_then_nothing
// =========================================================================

#[test]
fn half_a_head_and_then_nothing() {
  let t0 = Instant::now();
  let opts = Options::server().with_keep_alive(None).with_timeouts(
    Timeouts::server()
      .with_request_head(Some(Duration::from_secs(30)))
      .with_idle(None)
      .with_body(None),
  );

  // Case 1: HEADERS without END_HEADERS, trickling 1 octet of CONTINUATION at 20s -> still ends
  // at 30s with Timeout(RequestHead) + GOAWAY(ENHANCE_YOUR_CALM).
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let sid = StreamId::new(1).expect("s1");
    let block = minimal_get_block();
    let part1 = raw_headers_frame(sid, &block[..4], true, false);
    engine.receive(t0, &part1, |_| {}).expect("part1");

    // 20s later: send 1 octet of a CONTINUATION frame; clock must NOT restart!
    let cont = raw_continuation_frame(sid, &block[4..], true);
    engine
      .receive(t0 + Duration::from_secs(20), &cont[..1], |_| {})
      .expect("trickle");
    assert_eq!(engine.stage(), Stage::Open);

    // At 30s total: Timeout(RequestHead) + GOAWAY(ENHANCE_YOUR_CALM).
    let err = engine
      .handle_deadline(t0 + Duration::from_secs(30), |_| {})
      .expect_err("must expire at 30s");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
    assert_eq!(engine.stage(), Stage::Closing);
    let wire = take_and_write(&mut engine, t0 + Duration::from_secs(30), &mut exposed);
    let frames = decode_wire_frames(&wire);
    assert!(frames.iter().any(|(h, p)| {
      h.frame_type() == FrameType::GoAway
        && p.len() >= 8
        && u32::from_be_bytes([p[4], p[5], p[6], p[7]]) == H2Error::EnhanceYourCalm.code()
    }));
  }

  // Case 2: 5 octets of a frame header with NO open stream, plus 1 octet at 20s -> expires at 30s.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let full = raw_headers_frame(
      StreamId::new(1).expect("s1"),
      &minimal_get_block(),
      true,
      true,
    );
    engine.receive(t0, &full[..5], |_| {}).expect("5 octets");
    engine
      .receive(t0 + Duration::from_secs(20), &full[5..6], |_| {})
      .expect("1 octet");

    let err = engine
      .handle_deadline(t0 + Duration::from_secs(30), |_| {})
      .expect_err("must expire at 30s");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
    assert_eq!(engine.stage(), Stage::Closing);
  }

  // Case 3: 5 octets of a frame header WITH an open stream -> `request_head` does NOT run.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let req1 = raw_headers_frame(
      StreamId::new(1).expect("s1"),
      &minimal_get_block(),
      true,
      true,
    );
    let mut k1 = None;
    engine
      .receive(t0, &req1, |item| {
        if let Inbound::Request(r) = item {
          k1 = Some(r.key());
        }
      })
      .expect("req1");
    assert!(k1.is_some());

    let req3 = raw_headers_frame(
      StreamId::new(3).expect("s3"),
      &minimal_get_block(),
      true,
      true,
    );
    engine.receive(t0, &req3[..5], |_| {}).expect("5 octets");

    // 40s later: still open because stream 1 is open (request_head does not run on InFrame while
    // a stream is open).
    engine
      .handle_deadline(t0 + Duration::from_secs(40), |_| {})
      .expect("must not expire");
    assert_eq!(engine.stage(), Stage::Open);
  }
}

// =========================================================================
// 19. clocks (all server rows)
// =========================================================================

#[test]
fn clocks() {
  let t0 = Instant::now();

  // 1. Handshake timeout -> GOAWAY(SETTINGS_TIMEOUT), Closing.
  {
    let opts = Options::server().with_handshake(Some(Duration::from_secs(5)));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    let _ = take_and_write(&mut engine, t0, &mut exposed);

    let err = engine
      .handle_deadline(t0 + Duration::from_secs(5), |_| {})
      .expect_err("handshake timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Handshake));
    assert_eq!(engine.stage(), Stage::Closing);
    let wire = take_and_write(&mut engine, t0 + Duration::from_secs(5), &mut exposed);
    assert!(decode_wire_frames(&wire).iter().any(|(h, p)| {
      h.frame_type() == FrameType::GoAway
        && p.len() >= 8
        && u32::from_be_bytes([p[4], p[5], p[6], p[7]]) == H2Error::SettingsTimeout.code()
    }));
  }

  // 2. Idle timeout -> graceful shutdown (Draining + GOAWAY(MAX) + PING).
  {
    let opts = Options::server()
      .with_keep_alive(None)
      .with_timeouts(Timeouts::server().with_idle(Some(Duration::from_secs(20))));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    engine
      .handle_deadline(t0 + Duration::from_secs(20), |_| {})
      .expect("idle");
    assert_eq!(engine.stage(), Stage::Draining);
    let wire = take_and_write(&mut engine, t0 + Duration::from_secs(20), &mut exposed);
    let frames = decode_wire_frames(&wire);
    assert!(
      frames
        .iter()
        .any(|(h, _)| h.frame_type() == FrameType::GoAway)
    );
    assert!(
      frames
        .iter()
        .any(|(h, _)| h.frame_type() == FrameType::Ping)
    );
  }

  // 3. `max_age` runs from start even while streams are open -> graceful shutdown.
  {
    let opts = Options::server()
      .with_keep_alive(None)
      .with_max_age(Some(Duration::from_secs(40)))
      .with_timeouts(Timeouts::server().with_idle(None));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let req1 = raw_headers_frame(
      StreamId::new(1).expect("s1"),
      &minimal_get_block(),
      true,
      true,
    );
    engine.receive(t0, &req1, |_| {}).expect("req1");

    engine
      .handle_deadline(t0 + Duration::from_secs(40), |_| {})
      .expect("max_age");
    assert_eq!(engine.stage(), Stage::Draining);
  }

  // 4. Keepalive while open, independent of graceful-shutdown PING, and RTT measurement.
  {
    let opts = Options::server()
      .with_keep_alive(Some(
        KeepAlive::new(Duration::from_secs(10)).with_timeout(Duration::from_secs(5)),
      ))
      .with_timeouts(
        Timeouts::server()
          .with_idle(None)
          .with_drain(Some(Duration::from_secs(60))),
      );
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let req1 = raw_headers_frame(
      StreamId::new(1).expect("s1"),
      &minimal_get_block(),
      true,
      true,
    );
    engine.receive(t0, &req1, |_| {}).expect("req1");

    // At t0 + 10s, keepalive PING goes out.
    engine
      .handle_deadline(t0 + Duration::from_secs(10), |_| {})
      .expect("ka ping");
    let ka_wire = take_and_write(&mut engine, t0 + Duration::from_secs(10), &mut exposed);
    let ka_opaque: [u8; 8] = decode_wire_frames(&ka_wire)
      .iter()
      .find_map(|(h, p)| {
        (h.frame_type() == FrameType::Ping && p.len() == 8)
          .then(|| [p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]])
      })
      .expect("ka ping opaque");

    // Simultaneously start graceful shutdown -> shutdown PING has a DIFFERENT opaque!
    engine.shutdown(t0 + Duration::from_secs(11));
    let sd_wire = take_and_write(&mut engine, t0 + Duration::from_secs(11), &mut exposed);
    let sd_opaque: [u8; 8] = decode_wire_frames(&sd_wire)
      .iter()
      .find_map(|(h, p)| {
        (h.frame_type() == FrameType::Ping && p.len() == 8)
          .then(|| [p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]])
      })
      .expect("shutdown ping opaque");
    assert_ne!(
      ka_opaque, sd_opaque,
      "keepalive and shutdown PINGs must be distinct"
    );

    // Answer the keepalive PING -> records RTT, while shutdown PING is still in flight (Draining).
    engine
      .receive(
        t0 + Duration::from_millis(11_250),
        &raw_ping(ka_opaque, true),
        |_| {},
      )
      .expect("ka ack");
    assert_eq!(
      engine.stats().round_trip(),
      Some(Duration::from_millis(1_250))
    );
    assert_eq!(engine.stage(), Stage::Draining);

    // Silence past next keepalive interval + timeout -> Closed silently with Timeout(KeepAlive).
    engine
      .handle_deadline(t0 + Duration::from_secs(22), |_| {})
      .expect("ka2");
    let _ = take_and_write(&mut engine, t0 + Duration::from_secs(22), &mut exposed);
    let err = engine
      .handle_deadline(t0 + Duration::from_secs(27), |_| {})
      .expect_err("ka timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::KeepAlive));
    assert_eq!(engine.stage(), Stage::Closed);
    assert!(engine.outbound().is_empty());
  }

  // 5. Stream `write` clock: peer opens window by 1 octet every 20s -> reset at 30s with CANCEL.
  {
    let opts = Options::server()
      .with_keep_alive(None)
      .with_timeouts(Timeouts::server().with_write(Some(Duration::from_secs(30))));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    // Client lowers initial stream window to 0.
    let zero_win = raw_settings(&[Setting::new(SETTING_INITIAL_WINDOW_SIZE, 0)]);
    engine.receive(t0, &zero_win, |_| {}).expect("zero win");
    let _ = take_and_write(&mut engine, t0, &mut exposed);

    let sid = StreamId::new(1).expect("s1");
    let req = raw_headers_frame(sid, &minimal_get_block(), true, true);
    let mut key = None;
    engine
      .receive(t0, &req, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("req");
    let key = key.expect("key");

    let _ = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(2_000),
        false,
      )
      .expect("resp");
    let _ = engine
      .send(t0, key, Bytes::from(vec![b'W'; 2_000]))
      .expect("send");
    engine.finish(t0, key, None).expect("finish");
    let _ = take_and_write(&mut engine, t0, &mut exposed);

    // At 20s, peer sends WINDOW_UPDATE(+1) -> still < 1 KiB, so write clock does NOT restart!
    engine
      .receive(
        t0 + Duration::from_secs(20),
        &raw_window_update(sid, 1),
        |_| {},
      )
      .expect("wu 1");
    let mut failed_write = false;
    engine
      .handle_deadline(t0 + Duration::from_secs(30), |item| {
        if let Inbound::Failed(f) = item
          && f.key() == key
        {
          assert_eq!(f.fault().kind(), ErrorKind::Timeout(Phase::Write));
          failed_write = true;
        }
      })
      .expect("write dl");
    assert!(failed_write);
    let wire = take_and_write(&mut engine, t0 + Duration::from_secs(30), &mut exposed);
    assert!(decode_wire_frames(&wire).iter().any(|(h, p)| {
      h.frame_type() == FrameType::RstStream
        && h.stream_id() == sid
        && p.len() == 4
        && u32::from_be_bytes([p[0], p[1], p[2], p[3]]) == H2Error::Cancel.code()
    }));
    engine.release(t0 + Duration::from_secs(30), key);
  }

  // 6. Connection `write` clock: trickle of 1 octet every 20s (< 1 KiB) ends silently at 30s.
  {
    let opts = Options::server()
      .with_keep_alive(None)
      .with_timeouts(Timeouts::server().with_write(Some(Duration::from_secs(30))));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let req = raw_headers_frame(
      StreamId::new(1).expect("s1"),
      &minimal_get_block(),
      true,
      true,
    );
    let mut key = None;
    engine
      .receive(t0, &req, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("req");
    let key = key.expect("key");
    let _ = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(4_096),
        false,
      )
      .expect("resp");
    let _ = engine
      .send(t0, key, Bytes::from(vec![b'C'; 4_096]))
      .expect("send");
    engine.finish(t0, key, None).expect("finish");
    engine.fill(t0);

    // Take 1 octet at t0 + 20s (< 1 KiB threshold) -> clock does NOT restart!
    engine.taken(1).expect("take 1");
    exposed += 1;
    engine.written(t0 + Duration::from_secs(20), exposed, exposed);

    let err = engine
      .handle_deadline(t0 + Duration::from_secs(30), |_| {})
      .expect_err("conn write timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(engine.stage(), Stage::Closed);
    assert!(engine.outbound().is_empty());
  }

  // 7. `set_limit_for(Wait::Write, None)` disables stream write timeout.
  {
    let opts = Options::server()
      .with_keep_alive(None)
      .with_timeouts(Timeouts::server().with_write(Some(Duration::from_secs(5))));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    let zero_win = raw_settings(&[Setting::new(SETTING_INITIAL_WINDOW_SIZE, 0)]);
    engine.receive(t0, &zero_win, |_| {}).expect("zero win");
    let _ = take_and_write(&mut engine, t0, &mut exposed);

    let sid = StreamId::new(1).expect("s1");
    let req = raw_headers_frame(sid, &minimal_get_block(), true, true);
    let mut key = None;
    engine
      .receive(t0, &req, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("req");
    let key = key.expect("key");
    engine.set_limit_for(t0, key, Wait::Write, None);
    let _ = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(2_000),
        false,
      )
      .expect("resp");
    let _ = engine
      .send(t0, key, Bytes::from(vec![b'N'; 2_000]))
      .expect("send");
    engine.finish(t0, key, None).expect("finish");
    let _ = take_and_write(&mut engine, t0, &mut exposed);

    let mut failed = false;
    engine
      .handle_deadline(t0 + Duration::from_secs(60), |item| {
        if let Inbound::Failed(_) = item {
          failed = true;
        }
      })
      .expect("no fail");
    assert!(!failed);
    engine.release(t0 + Duration::from_secs(60), key);
  }
}

// =========================================================================
// 20. priority_floods (1,000,000 15-octet PRIORITY_UPDATE frames, 128 streams)
// =========================================================================

#[test]
fn priority_floods() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_max_concurrent_streams(128)
    .with_scheduling(Scheduling::Rfc9218)
    .with_keep_alive(None);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  // Open 128 streams and queue response bytes so every PRIORITY_UPDATE updates the scheduler.
  let get_block = minimal_get_block();
  let mut keys = Vec::with_capacity(128);
  let mut open_wire = Vec::with_capacity(128 * 32);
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
  assert_eq!(keys.len(), 128);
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
      .send(t0, k, Bytes::from(vec![b'P'; 1_024]))
      .expect("send");
  }
  let _ = take_and_write(&mut engine, t0, &mut exposed);

  // Build one chunk of 1,024 15-octet PRIORITY_UPDATE frames (9 hdr + 4 elem_id + 2 value = 15).
  let mut chunk = Vec::with_capacity(1_024 * 15);
  for i in 0u32..1_024 {
    let sid = StreamId::new(1 + (i % 128) * 2).expect("sid");
    let val: &[u8] = if (i & 1) == 0 { b" i" } else { b"  " };
    let frame = raw_priority_update(sid, val);
    assert_eq!(frame.len(), 15);
    chunk.extend_from_slice(&frame);
  }

  let mut sent = 0usize;
  while sent < 1_000_000 {
    let rem = 1_000_000 - sent;
    let frames_now = rem.min(1_024);
    engine
      .receive(t0, &chunk[..frames_now * 15], |_| {})
      .expect("priority flood recv");
    sent += frames_now;
  }
  assert_eq!(sent, 1_000_000);
  assert_eq!(engine.stage(), Stage::Open);
  assert!(engine.outbound().is_empty());

  for k in keys {
    engine.release(t0, k);
  }
}

#[test]
fn released_trailer_stream_does_not_drop_next_ended_stream() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  let s1 = client.send_get("/tr", &[]);
  let s2 = client.send_get("/empty", &[]);
  let w = client.take_tx();
  let mut keys = Vec::new();
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        keys.push(r.key());
      }
    })
    .expect("recv");
  assert_eq!(keys.len(), 2);
  let (k1, k2) = (keys[0], keys[1]);

  // Answer both without END_STREAM so `finish` queues both into `ended`.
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
  assert_eq!(
    engine.respond(
      t0,
      k2,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Unknown,
      false,
    ),
    Ok(BodyRule::Send)
  );

  // Queue the trailer-ending stream ahead of the 0-byte ended stream, releasing both before `fill`.
  let mut trailers = Fields::new();
  trailers.append("x-end", b"1").expect("trailer");
  engine.finish(t0, k1, Some(trailers)).expect("finish k1");
  engine.release(t0, k1);
  engine.finish(t0, k2, None).expect("finish k2");
  engine.release(t0, k2);

  flush_to_client(&mut engine, &mut client, t0, &mut exposed);

  let st1 = client.streams.get(&s1).expect("s1");
  assert!(st1.headers_complete);
  assert!(st1.trailers_complete);
  assert!(st1.end_stream);
  assert_eq!(st1.trailers.len(), 1);
  assert_eq!(st1.trailers[0].name, b"x-end");
  assert_eq!(st1.trailers[0].value, b"1");

  let st2 = client.streams.get(&s2).expect("s2");
  assert!(st2.headers_complete);
  assert!(
    st2.end_stream,
    "second ended stream must receive END_STREAM"
  );
  assert_eq!(engine.stats().open(), 0, "both streams must retire");
}

#[test]
fn deferred_body_too_long_preserves_released_pending_response() {
  let t0 = Instant::now();
  let burst = 16_384;
  let opts = Options::server()
    .with_write_burst(burst)
    .with_max_concurrent_streams(256);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

  // Fill `core.tx` with 128 queued response heads so the next `respond` hits `WouldBlock`.
  for i in 0..128 {
    let _ = client.send_get(&format!("/fill-resp/{i}"), &[]);
    let w = client.take_tx();
    let mut k = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          k = Some(r.key());
        }
      })
      .expect("recv");
    let k = k.expect("k");
    let _ = engine
      .respond(
        t0,
        k,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .expect("resp");
    engine.release(t0, k);
  }

  // Open a POST stream and deliver 100 bytes of request body.
  let post_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/btl-resp".to_vec()),
  ];
  let sid = client.send_request_head(&post_hdrs, false).expect("post");
  client
    .send_data_chunk(sid, &[b'X'; 100], true)
    .expect("data");
  let w = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("recv post");
  let key = key.expect("post key");

  // Lower max_body below already-received bytes (queues pending BodyTooLong), then respond with
  // end=true under core backpressure (head waits in SlotHead::Response), release, and run
  // handle_deadline before draining output.
  engine.set_max_body(key, Some(10));
  assert_eq!(
    engine.respond(
      t0,
      key,
      ResponseHead::new(StatusCode::CONTENT_TOO_LARGE),
      BodyLength::Exact(0),
      true,
    ),
    Ok(BodyRule::Send)
  );
  engine.release(t0, key);
  engine.handle_deadline(t0, |_| {}).expect("deadline");

  flush_to_client(&mut engine, &mut client, t0, &mut exposed);

  let st = client.streams.get(&sid).expect("client stream");
  assert!(
    st.headers_complete,
    "accepted pending response head must still be transmitted"
  );
  assert_eq!(st.headers[0].value, b"413");
  assert!(st.headers_end_stream);
}

#[test]
fn inform_after_idle_gap_does_not_arm_stale_write_clock() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_timeouts(
      Timeouts::server()
        .with_write(Some(Duration::from_secs(5)))
        .with_idle(None),
    )
    .with_keep_alive(None);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  let sid = client.send_get("/early-hints", &[]);
  let w = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("recv");
  let key = key.expect("key");
  assert!(engine.outbound().is_empty());

  // 6 s elapse with empty outbound; inform(103) queues output without taking `now`.
  let t6 = t0 + Duration::from_secs(6);
  let mut hints = ResponseHead::new(StatusCode::EARLY_HINTS);
  hints
    .fields_mut()
    .append("link", b"</app.css>; rel=preload")
    .expect("link");
  assert_eq!(engine.inform(key, &hints), Ok(()));
  assert!(!engine.outbound().is_empty());

  // handle_deadline at t=6 must arm conn_write at t=6+5=11, NOT time out from stale t=0+5=5.
  engine
    .handle_deadline(t6, |_| {})
    .expect("no stale timeout");
  assert_eq!(engine.stage(), Stage::Open);
  assert_eq!(engine.deadline(), Some(t0 + Duration::from_secs(11)));

  // At t=10 (before t=11), connection is still open and 103 drains cleanly.
  let t10 = t0 + Duration::from_secs(10);
  engine.handle_deadline(t10, |_| {}).expect("still open");
  assert_eq!(engine.stage(), Stage::Open);

  flush_to_client(&mut engine, &mut client, t10, &mut exposed);
  let st = client.streams.get(&sid).expect("st");
  assert_eq!(st.interims.len(), 1);
  assert_eq!(st.interims[0][0].value, b"103");
  engine.release(t10, key);

  // Also verify that when output from inform(103) at t=6 stays stalled, write timeout fires at
  // t=11 (not t=5).
  let mut stalled = Engine::<Server, Bytes>::new(&opts, t0).expect("srv2");
  let mut client2 = ClientPeer::new();
  let mut exposed2 = 0u64;
  handshake(&mut stalled, &mut client2, t0, &mut exposed2);
  let _s2 = client2.send_get("/stalled-103", &[]);
  let w2 = client2.take_tx();
  let mut k2 = None;
  stalled
    .receive(t0, &w2, |item| {
      if let Inbound::Request(r) = item {
        k2 = Some(r.key());
      }
    })
    .expect("recv2");
  let k2 = k2.expect("k2");
  assert_eq!(stalled.inform(k2, &hints), Ok(()));
  // At t=6: call handle_deadline(t=6) first (which flushes the pending write clock to t=11 and
  // clears any stale handshake/write clocks via walk), verifying connection stays open with
  // deadline = t=11.
  let err_check = stalled.handle_deadline(t6, |_| {});
  assert!(err_check.is_ok(), "stalled inform must not time out at t=6");
  assert_eq!(stalled.deadline(), Some(t0 + Duration::from_secs(11)));
  let err = stalled
    .handle_deadline(t0 + Duration::from_secs(11), |_| {})
    .expect_err("stalled inform must time out at t=11");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
  assert_eq!(stalled.stage(), Stage::Closed);
}

#[test]
fn stop_reading_after_recv_ended_returns_unread_connection_credit() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_stream_window(65_535)
    .with_max_stream_window(65_535)
    .with_connection_window(128 * 1024);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  let post_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/ended-unread".to_vec()),
  ];
  let payload = vec![b'U'; 50_000];
  let sid = client
    .send_request(&post_hdrs, &payload, None)
    .expect("post");
  let w = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("recv");
  let key = key.expect("key");
  assert_eq!(engine.stats().unread(), payload.len() as u64);

  // Request body already ended (`RecvState::Ended`), handler stops reading while keeping stream
  // open for its response.
  engine.stop_reading(t0, key);
  assert_eq!(engine.stats().unread(), 0, "unread credit must be cleared");

  let wire = take_and_write(&mut engine, t0, &mut exposed);
  let frames = decode_wire_frames(&wire);
  assert!(
    frames
      .iter()
      .any(|(h, _)| h.frame_type() == FrameType::WindowUpdate && h.stream_id() == StreamId::ZERO),
    "connection-level WINDOW_UPDATE must be emitted for discarded unread bytes"
  );
  assert!(
    !frames
      .iter()
      .any(|(h, _)| h.frame_type() == FrameType::RstStream && h.stream_id() == sid),
    "no RST_STREAM should be queued when peer half already ended"
  );

  // Stream stays open to answer normally.
  assert_eq!(
    engine.respond(
      t0,
      key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    ),
    Ok(BodyRule::Send)
  );
  engine.release(t0, key);
}

#[test]
fn fragmented_headers_and_trailers_on_same_stream_get_fresh_request_head_clock() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_timeouts(
      Timeouts::server()
        .with_request_head(Some(Duration::from_secs(5)))
        .with_idle(None)
        .with_body(None),
    )
    .with_keep_alive(None);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  let sid = StreamId::new(1).expect("s1");
  let post_block = minimal_post_block();
  let split = post_block.len() / 2;

  // At t=0: start fragmented request HEADERS without END_HEADERS or END_STREAM.
  let part1 = raw_headers_frame(sid, &post_block[..split], false, false);
  engine.receive(t0, &part1, |_| {}).expect("part1");
  assert_eq!(engine.deadline(), Some(t0 + Duration::from_secs(5)));

  // At t=4: complete the request head AND start fragmented trailers on the SAME stream ID in one
  // `receive` call.
  let t4 = t0 + Duration::from_secs(4);
  let mut trailer_block = Vec::new();
  hpack_literal_new(&mut trailer_block, b"x-tr", b"value");
  let mut combined = raw_continuation_frame(sid, &post_block[split..], true);
  combined.extend_from_slice(&raw_headers_frame(sid, &trailer_block[..4], true, false));

  let mut key = None;
  engine
    .receive(t4, &combined, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("combined recv");
  assert!(key.is_some());

  // At t=5: must NOT time out (trailer block started at t=4, deadline is t=9).
  let t5 = t0 + Duration::from_secs(5);
  engine
    .handle_deadline(t5, |_| {})
    .expect("fresh trailer block must not inherit t=0 request_head clock");
  assert_eq!(engine.stage(), Stage::Open);
  assert_eq!(engine.deadline(), Some(t0 + Duration::from_secs(9)));

  // At t=9: trailer block times out with RequestHead.
  let t9 = t0 + Duration::from_secs(9);
  let err = engine
    .handle_deadline(t9, |_| {})
    .expect_err("trailer block timeout at t=9");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
}

#[test]
fn peer_goaway_does_not_disable_server_max_age_and_drain() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_max_age(Some(Duration::from_secs(10)))
    .with_timeouts(
      Timeouts::server()
        .with_drain(Some(Duration::from_secs(5)))
        .with_idle(None),
    )
    .with_keep_alive(None);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  let _sid = client.send_get("/open", &[]);
  let w = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("recv");
  let key = key.expect("key");

  // Peer sends GOAWAY while response stream is open -> server enters Draining, but max_age stays
  // armed.
  let ga = raw_goaway(StreamId::ZERO, H2Error::NoError);
  engine
    .receive(t0 + Duration::from_secs(2), &ga, |_| {})
    .expect("peer goaway");
  assert_eq!(engine.stage(), Stage::Draining);

  // At t=10: max_age expires -> server initiates local graceful shutdown (GOAWAY + PING) and arms
  // drain for t=15.
  let t10 = t0 + Duration::from_secs(10);
  engine.handle_deadline(t10, |_| {}).expect("max_age fires");
  let wire = take_and_write(&mut engine, t10, &mut exposed);
  let frames = decode_wire_frames(&wire);
  assert!(
    frames
      .iter()
      .any(|(h, _)| h.frame_type() == FrameType::GoAway),
    "server must emit GOAWAY when max_age expires after peer GOAWAY"
  );

  // At t=15: drain expires -> open stream fails with Drain and server enters Closing.
  let t15 = t0 + Duration::from_secs(15);
  let mut failed_drain = false;
  engine
    .handle_deadline(t15, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == key
      {
        assert_eq!(f.fault().kind(), ErrorKind::Timeout(Phase::Drain));
        failed_drain = true;
      }
    })
    .expect("drain fires");
  assert!(failed_drain, "open stream must time out on drain");
  assert_eq!(engine.stage(), Stage::Closing);
  engine.release(t15, key);
}

#[test]
fn connect_2xx_establishes_tunnel_and_suppresses_content_length() {
  let t0 = Instant::now();
  let burst = 16_384;
  let opts = Options::server()
    .with_extended_connect(true)
    .with_write_burst(burst)
    .with_max_concurrent_streams(256);

  // Part A: 204 response to CONNECT with end=false must NOT set END_STREAM and allows tunnel data.
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let connect_hdrs = [
      (b":method".to_vec(), b"CONNECT".to_vec()),
      (b":authority".to_vec(), b"tunnel.example:443".to_vec()),
    ];
    let sid = client
      .send_request_head(&connect_hdrs, false)
      .expect("connect");
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv");
    let key = key.expect("key");

    let rule = engine
      .respond(
        t0,
        key,
        ResponseHead::new(StatusCode::NO_CONTENT),
        BodyLength::Unknown,
        false,
      )
      .expect("204 connect respond");
    assert_eq!(
      rule,
      BodyRule::Send,
      "2xx CONNECT must return BodyRule::Send"
    );
    let _ = engine
      .send(t0, key, Bytes::from(b"tunnel-bytes".to_vec()))
      .expect("tunnel send");
    engine.finish(t0, key, None).expect("tunnel finish");
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);

    let st = client.streams.get(&sid).expect("st");
    assert!(st.headers_complete);
    assert!(
      !st.headers_end_stream,
      "204 CONNECT must not force END_STREAM"
    );
    assert_eq!(st.headers[0].value, b"204");
    assert_eq!(st.data, b"tunnel-bytes");
    engine.release(t0, key);
  }

  // Part B: 200 CONNECT with BodyLength::Exact(10) suppresses content-length both immediately
  // and when deferred behind 128 queued heads (`WouldBlock`).
  {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    // Immediate path.
    let connect_hdrs = [
      (b":method".to_vec(), b"CONNECT".to_vec()),
      (b":authority".to_vec(), b"imm.example:443".to_vec()),
    ];
    let s_imm = client
      .send_request_head(&connect_hdrs, false)
      .expect("connect imm");
    let w = client.take_tx();
    let mut k_imm = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          k_imm = Some(r.key());
        }
      })
      .expect("recv imm");
    let k_imm = k_imm.expect("k_imm");

    assert_eq!(
      engine.respond(
        t0,
        k_imm,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(10),
        false,
      ),
      Ok(BodyRule::Send)
    );
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    let st_imm = client.streams.get(&s_imm).expect("imm st");
    assert!(
      !st_imm.headers.iter().any(|f| f.name == b"content-length"),
      "immediate 200 CONNECT must not emit content-length"
    );
    engine.release(t0, k_imm);
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);

    // Deferred (`WouldBlock`) path behind full batch + 128 queued heads.
    let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);
    for i in 0..128 {
      let _ = client.send_get(&format!("/cfill/{i}"), &[]);
      let wq = client.take_tx();
      let mut kq = None;
      engine
        .receive(t0, &wq, |item| {
          if let Inbound::Request(r) = item {
            kq = Some(r.key());
          }
        })
        .expect("recv q");
      let kq = kq.expect("kq");
      let _ = engine
        .respond(
          t0,
          kq,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("resp q");
      engine.release(t0, kq);
    }

    let s_def = client
      .send_request_head(&connect_hdrs, false)
      .expect("connect def");
    let wd = client.take_tx();
    let mut k_def = None;
    engine
      .receive(t0, &wd, |item| {
        if let Inbound::Request(r) = item {
          k_def = Some(r.key());
        }
      })
      .expect("recv def");
    let k_def = k_def.expect("k_def");

    assert_eq!(
      engine.respond(
        t0,
        k_def,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(10),
        false,
      ),
      Ok(BodyRule::Send)
    );
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    let st_def = client.streams.get(&s_def).expect("def st");
    assert!(st_def.headers_complete);
    assert!(
      !st_def.headers.iter().any(|f| f.name == b"content-length"),
      "deferred 200 CONNECT must not emit content-length"
    );
    engine.release(t0, k_def);
  }
}

#[test]
fn closing_after_request_head_timeout_closes_on_write_timeout() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_timeouts(
      Timeouts::server()
        .with_request_head(Some(Duration::from_secs(5)))
        .with_write(Some(Duration::from_secs(10)))
        .with_idle(None),
    )
    .with_keep_alive(None);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  // Send partial HEADERS without END_HEADERS so request_head expires at t=5.
  let sid = StreamId::new(1).expect("s1");
  let get_block = minimal_get_block();
  let part1 = raw_headers_frame(sid, &get_block[..4], true, false);
  engine.receive(t0, &part1, |_| {}).expect("part1");

  // At t=5: request_head fires -> GOAWAY queued, stage enters Closing, conn_write armed for t=15.
  let t5 = t0 + Duration::from_secs(5);
  let err = engine
    .handle_deadline(t5, |_| {})
    .expect_err("request_head timeout");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
  assert_eq!(engine.stage(), Stage::Closing);
  assert!(!engine.outbound().is_empty());
  assert_eq!(engine.deadline(), Some(t0 + Duration::from_secs(15)));

  // Output stays blocked until t=15 -> handle_deadline transitions Closing -> Closed with no
  // duplicate stream failures and deadline becomes None.
  let t15 = t0 + Duration::from_secs(15);
  let mut extra_items = 0usize;
  engine
    .handle_deadline(t15, |_| extra_items += 1)
    .expect("Closing -> Closed on write timeout");
  assert_eq!(extra_items, 0);
  assert_eq!(engine.stage(), Stage::Closed);
  assert!(engine.outbound().is_empty());
  assert_eq!(engine.deadline(), None);
}

#[test]
fn closing_disarms_keepalive_while_write_progress_extends_conn_write() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(5))
        .with_timeout(Duration::from_secs(3))
        .with_while_idle(true),
    ))
    .with_timeouts(
      Timeouts::server()
        .with_request_head(Some(Duration::from_secs(6)))
        .with_write(Some(Duration::from_secs(4)))
        .with_idle(None)
        .with_body(None),
    );
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  // At t=0: complete GET on stream 1 + partial HEADERS on stream 3 (no END_HEADERS).
  // `request_head` starts at t=0 (deadline t=6) and `last_recv = t0`.
  let s1 = StreamId::new(1).expect("s1");
  let s3 = StreamId::new(3).expect("s3");
  let get_block = minimal_get_block();
  let mut input = raw_headers_frame(s1, &get_block, true, true);
  input.extend_from_slice(&raw_headers_frame(s3, &get_block[..4], true, false));
  let mut k1 = None;
  engine
    .receive(t0, &input, |item| {
      if let Inbound::Request(r) = item {
        k1 = Some(r.key());
      }
    })
    .expect("recv");
  let k1 = k1.expect("k1");

  // At t=3: queue a 4 KiB response so `conn_write` starts at t=3 (deadline t=7).
  let t3 = t0 + Duration::from_secs(3);
  assert_eq!(
    engine.respond(
      t3,
      k1,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(4_096),
      false,
    ),
    Ok(BodyRule::Send)
  );
  let _ = engine
    .send(t3, k1, Bytes::from(vec![b'K'; 4_096]))
    .expect("send");
  engine.finish(t3, k1, None).expect("finish");
  engine.fill(t3);
  assert!(engine.outbound().len() > 4_096);

  // At t=5: keepalive interval (5s) expires -> `Waiting { started: t5 }` (old deadline t=8).
  let t5 = t0 + Duration::from_secs(5);
  engine.handle_deadline(t5, |_| {}).expect("ka waiting");
  assert_eq!(engine.stage(), Stage::Open);

  // At t=6: `request_head` expires -> enters `Closing`, queues GOAWAY behind unsent output.
  let t6 = t0 + Duration::from_secs(6);
  let err = engine
    .handle_deadline(t6, |_| {})
    .expect_err("request_head timeout");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
  assert_eq!(engine.stage(), Stage::Closing);
  assert!(engine.outbound().len() > 4_096);

  // At t=6.5: partial write of 1,024 B extends `conn_write` to t=10.5 (past keepalive t=8).
  let t6_5 = t0 + Duration::from_millis(6_500);
  let mut wire = read_out(&engine)[..1_024].to_vec();
  engine.taken(1_024).expect("taken 1024");
  exposed += 1_024;
  engine.written(t6_5, exposed, exposed);
  assert_eq!(engine.stage(), Stage::Closing);
  assert!(!engine.outbound().is_empty());

  // At t=8: old keepalive deadline must NOT discard unsent output or return a second fault.
  let t8 = t0 + Duration::from_secs(8);
  engine
    .handle_deadline(t8, |_| {})
    .expect("stale keepalive must not fire during Closing");
  assert_eq!(engine.stage(), Stage::Closing);
  assert!(
    !engine.outbound().is_empty(),
    "unsent output must remain intact during Closing"
  );
  assert_eq!(engine.deadline(), Some(t6_5 + Duration::from_secs(4)));

  // Draining remaining bytes finishes cleanly and carries GOAWAY(ENHANCE_YOUR_CALM).
  wire.extend_from_slice(&take_and_write(&mut engine, t8, &mut exposed));
  assert_eq!(engine.stage(), Stage::Closed);
  let frames = decode_wire_frames(&wire);
  assert!(
    frames
      .iter()
      .any(|(h, _)| h.frame_type() == FrameType::GoAway),
    "GOAWAY must still be emitted after surviving stale keepalive deadline"
  );
  engine.release(t8, k1);
}

#[test]
fn partial_frame_after_completed_and_reset_request_restarts_request_head() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_timeouts(
      Timeouts::server()
        .with_request_head(Some(Duration::from_secs(5)))
        .with_idle(None)
        .with_body(None),
    )
    .with_keep_alive(None);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  let s1 = StreamId::new(1).expect("s1");
  let s3 = StreamId::new(3).expect("s3");
  let get_block = minimal_get_block();
  let hdr1 = raw_headers_frame(s1, &get_block, true, true);
  let rst1 = raw_rst_stream(s1, H2Error::Cancel);
  let hdr3 = raw_headers_frame(s3, &get_block, true, true);

  // At t=0: first byte of request 1 starts `request_head` (InFrame, deadline t=5).
  engine.receive(t0, &hdr1[..1], |_| {}).expect("byte 0");
  assert_eq!(engine.deadline(), Some(t0 + Duration::from_secs(5)));

  // At t=4: one `receive` finishes request 1, resets it (0 open streams), and starts request 3
  // with 1 partial byte (`InFrame`).
  let t4 = t0 + Duration::from_secs(4);
  let mut combined = hdr1[1..].to_vec();
  combined.extend_from_slice(&rst1);
  combined.push(hdr3[0]);
  let mut k1 = None;
  engine
    .receive(t4, &combined, |item| {
      if let Inbound::Request(r) = item {
        k1 = Some(r.key());
      }
    })
    .expect("combined recv");
  let k1 = k1.expect("k1");
  assert_eq!(engine.stats().open(), 0);

  // At t=5: must NOT time out; request 3's partial frame restarted `request_head` at t=4 (t=9).
  let t5 = t0 + Duration::from_secs(5);
  engine
    .handle_deadline(t5, |_| {})
    .expect("new partial frame must not inherit prior request_head deadline");
  assert_eq!(engine.stage(), Stage::Open);
  assert_eq!(engine.deadline(), Some(t0 + Duration::from_secs(9)));

  // At t=9: request 3's partial frame times out with RequestHead.
  let t9 = t0 + Duration::from_secs(9);
  let err = engine
    .handle_deadline(t9, |_| {})
    .expect_err("request_head must expire at t=9");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
  engine.release(t9, k1);
}

#[test]
fn written_settling_last_reset_arms_idle_and_request_head_clocks() {
  let t0 = Instant::now();
  let burst = 16_384usize;
  let opts = Options::server()
    .with_write_burst(burst)
    .with_timeouts(
      Timeouts::server()
        .with_idle(Some(Duration::from_secs(10)))
        .with_request_head(Some(Duration::from_secs(5)))
        .with_write(Some(Duration::from_secs(30)))
        .with_body(None),
    )
    .with_keep_alive(None);

  for with_partial_frame in [false, true] {
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut exposed = 0u64;
    raw_handshake(&mut engine, t0, &mut exposed);

    // Open a POST stream whose request body stays open (`end_stream = false`).
    let s1 = StreamId::new(1).expect("s1");
    let post = raw_headers_frame(s1, &minimal_post_block(), false, true);
    let mut key = None;
    engine
      .receive(t0, &post, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv post");
    let key = key.expect("key");

    // Advance past initial idle lower-bound while stream 1 is open so `deadline()` clears to None.
    let t10 = t0 + Duration::from_secs(10);
    engine.handle_deadline(t10, |_| {}).expect("open stream");
    assert_eq!(engine.deadline(), None);

    // At t=11: fill write burst exactly with final response DATA (`END_STREAM`).
    let t11 = t0 + Duration::from_secs(11);
    assert_eq!(
      engine.respond(
        t11,
        key,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      ),
      Ok(BodyRule::Send)
    );
    let head_len = engine.outbound().len();
    let payload_len = burst - head_len - FRAME_HEADER_LEN;
    let _ = engine
      .send(t11, key, Bytes::from(vec![b'D'; payload_len]))
      .expect("send");
    engine.finish(t11, key, None).expect("finish");
    engine.fill(t11);
    assert_eq!(engine.outbound().len(), burst);

    if with_partial_frame {
      let s3 = StreamId::new(3).expect("s3");
      let hdr3 = raw_headers_frame(s3, &minimal_get_block(), true, true);
      engine
        .receive(t11, &hdr3[..1], |_| {})
        .expect("partial frame");
    }

    // Releasing queues `RST_STREAM(NO_ERROR)`, blocked behind full write burst.
    engine.release(t11, key);
    assert_eq!(
      engine.stats().open(),
      1,
      "reset must wait until burst opens"
    );

    // At t=12: take 13 bytes -> `written` settles `RST_STREAM(NO_ERROR)`, closing the last stream
    // and refilling `outbound` back to `burst`.
    let t12 = t0 + Duration::from_secs(12);
    engine.taken(13).expect("taken 13");
    exposed += 13;
    engine.written(t12, exposed, exposed);
    assert_eq!(
      engine.stats().open(),
      0,
      "last stream must close during written settlement"
    );
    assert_eq!(engine.outbound().len(), burst);

    // `fill` returns early at full burst; draining the remaining bytes must leave the clocks armed.
    engine.fill(t12);
    let rem = engine.outbound().len();
    engine.taken(rem).expect("taken rem");
    exposed += rem as u64;
    engine.written(t12, exposed, exposed);
    assert!(engine.outbound().is_empty());

    let t13 = t12 + Duration::from_secs(1);
    assert_eq!(
      engine.deadline(),
      Some(t13),
      "idle shrink timer must arm 1 s after last reset settles in written"
    );
    engine.handle_deadline(t13, |_| {}).expect("idle shrink");
    assert_eq!(engine.stage(), Stage::Open);

    if with_partial_frame {
      let t17 = t12 + Duration::from_secs(5);
      assert_eq!(
        engine.deadline(),
        Some(t17),
        "request_head must be armed after last reset settles in written"
      );
      let err = engine
        .handle_deadline(t17, |_| {})
        .expect_err("request_head must fire at t17");
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
    } else {
      let t22 = t12 + Duration::from_secs(10);
      assert_eq!(
        engine.deadline(),
        Some(t22),
        "idle must be armed after last reset settles in written"
      );
      engine.handle_deadline(t22, |_| {}).expect("idle fires");
      assert_eq!(engine.stage(), Stage::Draining);
    }
  }
}

#[test]
fn deferred_100_continue_preserves_supplied_fields() {
  let t0 = Instant::now();
  let burst = 16_384;
  let opts = Options::server()
    .with_write_burst(burst)
    .with_max_concurrent_streams(256);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

  // Fill `core.tx` with 128 queued response heads so `inform` hits `WouldBlock`.
  for i in 0..128 {
    let _ = client.send_get(&format!("/def100/{i}"), &[]);
    let w = client.take_tx();
    let mut k = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          k = Some(r.key());
        }
      })
      .expect("recv");
    let k = k.expect("k");
    let _ = engine
      .respond(
        t0,
        k,
        ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .expect("resp");
    engine.release(t0, k);
  }

  let post_expect = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/expect-fields".to_vec()),
    (b"expect".to_vec(), b"100-continue".to_vec()),
  ];
  let sid = client.send_request_head(&post_expect, false).expect("sid");
  let w = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("recv wait");
  let key = key.expect("key");

  let mut h100 = ResponseHead::new(StatusCode::CONTINUE);
  h100
    .fields_mut()
    .append("x-request-id", b"req-42")
    .expect("x-request-id");
  h100
    .fields_mut()
    .append("x-secret-trace", b"top-secret")
    .expect("x-secret-trace");
  h100
    .fields_mut()
    .mark_sensitive("x-secret-trace")
    .expect("mark sensitive");
  h100
    .fields_mut()
    .append("connection", b"keep-alive")
    .expect("connection");
  assert_eq!(engine.inform(key, &h100), Ok(()));

  flush_to_client(&mut engine, &mut client, t0, &mut exposed);

  let st = client.streams.get(&sid).expect("client stream");
  assert_eq!(st.interims.len(), 1);
  let interim = &st.interims[0];
  assert_eq!(interim[0].name, b":status");
  assert_eq!(interim[0].value, b"100");
  assert!(
    interim
      .iter()
      .any(|f| f.name == b"x-request-id" && f.value == b"req-42" && !f.never_index),
    "deferred 100 Continue must preserve x-request-id: {interim:?}"
  );
  assert!(
    interim
      .iter()
      .any(|f| f.name == b"x-secret-trace" && f.value == b"top-secret" && f.never_index),
    "deferred 100 Continue must preserve sensitive fields with never_index: {interim:?}"
  );
  assert!(
    !interim.iter().any(|f| f.name == b"connection"),
    "connection-specific fields must remain stripped on deferred 100 Continue: {interim:?}"
  );

  // Follow up with a normal final response to verify slot head state is clean.
  assert_eq!(
    engine.respond(
      t0,
      key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    ),
    Ok(BodyRule::Send)
  );
  engine.release(t0, key);
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  assert!(client.streams.get(&sid).expect("st").headers_complete);
}

#[test]
fn engine_constructors_infer_role_without_ambiguity() {
  use fulmar_h2::engine::{Client, EngineRole, Role};
  use std::alloc::System;

  type ClientEngine = Engine<Client>;
  type ServerEngine = Engine<Server>;

  fn build_generic<Ro: EngineRole>(opts: &Options, now: Instant) -> Engine<Ro> {
    Engine::new(opts, now).expect("generic Engine::new")
  }

  let client_is_client: bool = <Client as Role>::IS_CLIENT;
  let server_is_client: bool = <Server as Role>::IS_CLIENT;
  assert!(client_is_client);
  assert!(!server_is_client);

  let t0 = Instant::now();
  let c: Engine<Client> = Engine::new(&Options::client(), t0).expect("client Engine::new");
  let s: Engine<Server> = Engine::new(&Options::server(), t0).expect("server Engine::new");
  let c_in: Engine<Client, Bytes, System> =
    Engine::new_in(&Options::client(), t0, System).expect("client Engine::new_in");
  let s_in: Engine<Server, Bytes, System> =
    Engine::new_in(&Options::server(), t0, System).expect("server Engine::new_in");
  let c_alias = ClientEngine::new(&Options::client(), t0).expect("ClientEngine::new");
  let s_alias = ServerEngine::new(&Options::server(), t0).expect("ServerEngine::new");
  let c_tf = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client turbofish");
  let s_tf = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server turbofish");
  let c_gen: Engine<Client> = build_generic(&Options::client(), t0);
  let s_gen: Engine<Server> = build_generic(&Options::server(), t0);

  assert_eq!(c.stage(), Stage::Handshake);
  assert_eq!(s.stage(), Stage::Handshake);
  assert_eq!(c_in.stage(), Stage::Handshake);
  assert_eq!(s_in.stage(), Stage::Handshake);
  assert_eq!(c_alias.stage(), Stage::Handshake);
  assert_eq!(s_alias.stage(), Stage::Handshake);
  assert_eq!(c_tf.stage(), Stage::Handshake);
  assert_eq!(s_tf.stage(), Stage::Handshake);
  assert_eq!(c_gen.stage(), Stage::Handshake);
  assert_eq!(s_gen.stage(), Stage::Handshake);
}

#[test]
fn completed_ping_before_partial_headers_restarts_request_head() {
  let t0 = Instant::now();
  let opts = Options::server()
    .with_timeouts(
      Timeouts::server()
        .with_request_head(Some(Duration::from_secs(5)))
        .with_idle(None)
        .with_body(None),
    )
    .with_keep_alive(None);
  let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
  let mut exposed = 0u64;
  raw_handshake(&mut engine, t0, &mut exposed);

  let ping = raw_ping([1, 2, 3, 4, 5, 6, 7, 8], false);
  let s1 = StreamId::new(1).expect("s1");
  let hdr1 = raw_headers_frame(s1, &minimal_get_block(), true, true);

  // At t=0: first byte of PING starts `request_head` (`InFrame`, deadline t=5).
  engine.receive(t0, &ping[..1], |_| {}).expect("ping byte 0");
  assert_eq!(engine.deadline(), Some(t0 + Duration::from_secs(5)));

  // At t=4: one `receive` finishes the PING and delivers byte 0 of a new HEADERS frame.
  let t4 = t0 + Duration::from_secs(4);
  let mut combined = ping[1..].to_vec();
  combined.push(hdr1[0]);
  engine.receive(t4, &combined, |_| {}).expect("combined");
  let _ = take_and_write(&mut engine, t4, &mut exposed);

  // At t=5: must NOT time out; partial HEADERS behind the completed PING restarted at t=4 (t=9).
  let t5 = t0 + Duration::from_secs(5);
  engine
    .handle_deadline(t5, |_| {})
    .expect("partial HEADERS behind completed PING must not inherit old request_head");
  assert_eq!(engine.stage(), Stage::Open);
  assert_eq!(engine.deadline(), Some(t0 + Duration::from_secs(9)));

  // At t=9: partial HEADERS times out with RequestHead.
  let t9 = t0 + Duration::from_secs(9);
  let err = engine
    .handle_deadline(t9, |_| {})
    .expect_err("request_head must expire at t=9");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
}

#[test]
fn graceful_shutdown_closes_immediately_on_final_empty_data_read() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  handshake(&mut engine, &mut client, t0, &mut exposed);

  // Open a POST request whose body remains open while the server sends a complete 200 OK.
  let post_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/graceful-end".to_vec()),
  ];
  let sid = client.send_request_head(&post_hdrs, false).expect("post");
  let w = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &w, |item| {
      if let Inbound::Request(r) = item {
        key = Some(r.key());
      }
    })
    .expect("recv");
  let key = key.expect("key");

  assert_eq!(
    engine.respond(
      t0,
      key,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    ),
    Ok(BodyRule::Send)
  );
  engine.shutdown(t0);

  // Flush 200 OK + phase-1 GOAWAY + PING to client, feed client's PING ACK back, and expose
  // phase-2 final GOAWAY while stream 1's inbound half is still open.
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);
  let ack = client.take_tx();
  assert!(!ack.is_empty(), "client must emit PING ACK");
  engine.receive(t0, &ack, |_| {}).expect("recv ping ack");
  flush_to_client(&mut engine, &mut client, t0, &mut exposed);

  assert_eq!(engine.stage(), Stage::Draining);
  assert!(engine.outbound().is_empty());
  assert_eq!(engine.stats().open(), 1);

  // Peer sends empty DATA(END_STREAM) producing no new outbound bytes -> stage advances directly
  // to Closed without stalling in Closing.
  let t1 = t0 + Duration::from_secs(1);
  client
    .send_data_chunk(sid, b"", true)
    .expect("empty data end");
  let end_wire = client.take_tx();
  engine.receive(t1, &end_wire, |_| {}).expect("recv end");

  assert!(engine.outbound().is_empty());
  assert_eq!(
    engine.stage(),
    Stage::Closed,
    "shutdown must reach Closed immediately when all output is already exposed"
  );
  assert_eq!(engine.deadline(), None);
  engine.release(t1, key);
}

#[test]
fn second_100_while_pending_returns_not_now_without_overwriting() {
  let t0 = Instant::now();
  let burst = 16_384;

  for max_interim in [8u32, 1u32] {
    let opts = Options::server()
      .with_write_burst(burst)
      .with_max_concurrent_streams(256)
      .with_limits(ProtoLimits::server().with_max_interim(max_interim));
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

    // Fill `core.tx` with 128 queued response heads so `inform` hits `WouldBlock`.
    for i in 0..128 {
      let _ = client.send_get(&format!("/dup100/{max_interim}/{i}"), &[]);
      let w = client.take_tx();
      let mut k = None;
      engine
        .receive(t0, &w, |item| {
          if let Inbound::Request(r) = item {
            k = Some(r.key());
          }
        })
        .expect("recv");
      let k = k.expect("k");
      let _ = engine
        .respond(
          t0,
          k,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("resp");
      engine.release(t0, k);
    }

    let post_expect = [
      (b":method".to_vec(), b"POST".to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/dup-100".to_vec()),
      (b"expect".to_vec(), b"100-continue".to_vec()),
    ];
    let sid = client.send_request_head(&post_expect, false).expect("sid");
    let w = client.take_tx();
    let mut key = None;
    engine
      .receive(t0, &w, |item| {
        if let Inbound::Request(r) = item {
          key = Some(r.key());
        }
      })
      .expect("recv wait");
    let key = key.expect("key");

    // First 100 with fields queues under WouldBlock.
    let mut h100 = ResponseHead::new(StatusCode::CONTINUE);
    h100.fields_mut().append("x-a", b"1").expect("x-a");
    assert_eq!(engine.inform(key, &h100), Ok(()));

    // Second 100 while first is still pending must return NotNow (even when `max_interim == 1`)
    // without overwriting or consuming interim quota.
    assert_eq!(
      engine.inform(key, &ResponseHead::new(StatusCode::CONTINUE)),
      Err(SendRefused::NotNow),
      "max_interim={max_interim}: pending 100 must return NotNow"
    );

    // Drain: original 100 with `x-a: 1` must arrive intact.
    flush_to_client(&mut engine, &mut client, t0, &mut exposed);
    let st = client.streams.get(&sid).expect("client stream");
    assert_eq!(st.interims.len(), 1);
    assert_eq!(st.interims[0][0].value, b"100");
    assert!(
      st.interims[0]
        .iter()
        .any(|f| f.name == b"x-a" && f.value == b"1"),
      "original deferred 100 fields must survive rejected duplicate inform: {:?}",
      st.interims[0]
    );

    // Remaining `max_interim - 1` interims must succeed and the next must be Invalid, proving the
    // rejected duplicate 100 incremented `interim_count` only once.
    for i in 0..max_interim.saturating_sub(1) {
      assert_eq!(
        engine.inform(key, &ResponseHead::new(StatusCode::EARLY_HINTS)),
        Ok(()),
        "max_interim={max_interim}: remaining interim #{i} should succeed"
      );
    }
    assert_eq!(
      engine.inform(key, &ResponseHead::new(StatusCode::EARLY_HINTS)),
      Err(SendRefused::Invalid),
      "max_interim={max_interim}: interim beyond limit must be refused"
    );
    engine.release(t0, key);
  }
}

#[test]
fn shutdown_goaway_is_not_starved_by_full_batch_and_header_only_responses() {
  let t0 = Instant::now();
  let burst = 16_384;

  // Test both: (a) batch full with a few frames queued in core, and (b) batch full AND core.tx
  // full with 128 queued heads so `begin_graceful_shutdown` initially hits `WouldBlock`.
  for prefill_heads in [4usize, 128usize] {
    let opts = Options::server()
      .with_write_burst(burst)
      .with_max_concurrent_streams(256)
      .with_timeouts(Timeouts::server().with_drain(None))
      .with_keep_alive(None);
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

    for i in 0..prefill_heads {
      let _ = client.send_get(&format!("/pre/{prefill_heads}/{i}"), &[]);
      let w = client.take_tx();
      let mut k = None;
      engine
        .receive(t0, &w, |item| {
          if let Inbound::Request(r) = item {
            k = Some(r.key());
          }
        })
        .expect("recv pre");
      let k = k.expect("k");
      let _ = engine
        .respond(
          t0,
          k,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("resp pre");
      engine.release(t0, k);
    }

    // Begin graceful shutdown while `outbound` is at `burst` (and in case b, `core.tx` is full).
    engine.shutdown(t0);
    assert_eq!(engine.stage(), Stage::Draining);

    // Repeatedly take small partial writes while opening and answering fresh header-only GETs;
    // the initial graceful GOAWAY must enter core ahead of the new responses and reach the peer
    // once the pre-shutdown bytes finish draining.
    let mut sent_before_goaway = 0usize;
    let mut step = 0usize;
    while client.goaways_received.is_empty() && step < 4_000 {
      step += 1;
      let out = read_out(&engine);
      let take = out.len().min(16);
      assert!(
        take > 0,
        "prefill={prefill_heads}: outbound unexpectedly empty before GOAWAY"
      );
      engine.taken(take).expect("taken");
      exposed += take as u64;
      engine.written(t0, exposed, exposed);
      client.feed(&out[..take]).expect("client feed");
      sent_before_goaway += take;

      if client.goaways_received.is_empty() && client.conn.active_local_streams() < 200 {
        let _ = client.send_get(&format!("/starve/{prefill_heads}/{step}"), &[]);
        let w = client.take_tx();
        let mut k = None;
        engine
          .receive(t0, &w, |item| {
            if let Inbound::Request(r) = item {
              k = Some(r.key());
            }
          })
          .expect("recv starve");
        if let Some(k) = k {
          let mut resp = ResponseHead::new(StatusCode::OK);
          resp
            .fields_mut()
            .append("x-pad", b"0123456789abcdef01234567")
            .expect("x-pad");
          let _ = engine
            .respond(t0, k, resp, BodyLength::Exact(0), true)
            .expect("resp starve");
          engine.release(t0, k);
        }
      }
    }

    assert!(
      !client.goaways_received.is_empty(),
      "prefill={prefill_heads}: graceful GOAWAY was starved after {sent_before_goaway} bytes / {step} steps"
    );
  }
}

#[test]
fn owing_431_is_not_starved_by_full_batch_and_header_only_responses() {
  let t0 = Instant::now();
  let burst = 16_384;

  for prefill_heads in [0usize, 4usize] {
    let opts = Options::server()
      .with_write_burst(burst)
      .with_max_concurrent_streams(256)
      .with_limits(
        ProtoLimits::server()
          .with_max_head_bytes(2_048)
          .with_max_fields(6),
      )
      .with_keep_alive(None);
    let mut engine = Engine::<Server, Bytes>::new(&opts, t0).expect("srv");
    let mut client = ClientPeer::new();
    let mut exposed = 0u64;
    handshake(&mut engine, &mut client, t0, &mut exposed);

    let _filler = fill_server_batch(&mut engine, &mut client, t0, &mut exposed, burst);

    for i in 0..prefill_heads {
      let _ = client.send_get(&format!("/pre431/{prefill_heads}/{i}"), &[]);
      let w = client.take_tx();
      let mut k = None;
      engine
        .receive(t0, &w, |item| {
          if let Inbound::Request(r) = item {
            k = Some(r.key());
          }
        })
        .expect("recv pre");
      let k = k.expect("k");
      let _ = engine
        .respond(
          t0,
          k,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("resp pre");
      engine.release(t0, k);
    }

    // Trigger an automatic 431 (> 6 header fields) while `outbound` is at `burst`, queuing the
    // 431 in `owing`.
    let sid_431 = client
      .send_request_head(
        &[
          (b":method".to_vec(), b"GET".to_vec()),
          (b":scheme".to_vec(), b"https".to_vec()),
          (b":authority".to_vec(), b"a.example".to_vec()),
          (b":path".to_vec(), b"/too-many-fields".to_vec()),
          (b"x-1".to_vec(), b"a".to_vec()),
          (b"x-2".to_vec(), b"b".to_vec()),
          (b"x-3".to_vec(), b"c".to_vec()),
          (b"x-4".to_vec(), b"d".to_vec()),
        ],
        true,
      )
      .expect("431 req");
    let w431 = client.take_tx();
    engine
      .receive(t0, &w431, |_| panic!("431 must not be delivered to app"))
      .expect("recv 431");

    // Repeatedly take small 16-byte partial writes while opening and answering new header-only
    // GETs (> 16 B each): the queued 431 in `owing` must reach the peer without being starved.
    let mut step = 0usize;
    while !client
      .streams
      .get(&sid_431)
      .is_some_and(|st| st.headers_complete)
      && step < 4_000
    {
      step += 1;
      let out = read_out(&engine);
      let take = out.len().min(16);
      assert!(
        take > 0,
        "prefill={prefill_heads}: outbound unexpectedly empty before 431"
      );
      engine.taken(take).expect("taken");
      exposed += take as u64;
      engine.written(t0, exposed, exposed);
      client.feed(&out[..take]).expect("client feed");

      if !client
        .streams
        .get(&sid_431)
        .is_some_and(|st| st.headers_complete)
        && client.conn.active_local_streams() < 200
      {
        let _ = client.send_get(&format!("/starve431/{prefill_heads}/{step}"), &[]);
        let w = client.take_tx();
        let mut k = None;
        engine
          .receive(t0, &w, |item| {
            if let Inbound::Request(r) = item {
              k = Some(r.key());
            }
          })
          .expect("recv starve");
        if let Some(k) = k {
          let mut resp = ResponseHead::new(StatusCode::OK);
          resp
            .fields_mut()
            .append("x-pad", b"0123456789abcdef01234567")
            .expect("x-pad");
          let _ = engine
            .respond(t0, k, resp, BodyLength::Exact(0), true)
            .expect("resp starve");
          engine.release(t0, k);
        }
      }
    }

    let st = client.streams.get(&sid_431).expect("431 stream");
    assert!(
      st.headers_complete,
      "prefill={prefill_heads}: queued 431 in owing was starved after {step} steps"
    );
    assert_eq!(st.headers[0].value, b"431");
  }
}
