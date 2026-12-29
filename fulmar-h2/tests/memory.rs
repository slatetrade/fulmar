//! Heap allocation tests for `fulmar_h2::engine::Engine` using `fulmar-proto`'s counting global
//! allocator (zero `unsafe` in this crate).

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;
mod peer;

use fulmar_h2::{
  Options, Reason,
  engine::{Client, Engine, Inbound, RequestSettings, Server},
};
use fulmar_proto::{
  BodyLength, Fields, HeadBuilder, RequestHead, ResponseHead, StatusCode, Version,
};
use h2_proto::StreamId;
use peer::{ClientPeer, Peer};
use std::{
  alloc::{Allocator, Global, System},
  io::IoSlice,
  time::Instant,
};

static BODY_400: [u8; 400] = [b'B'; 400];

fn make_head_in<A: Allocator + Clone>(method: &[u8], path: &[u8], alloc: A) -> RequestHead<A> {
  let mut b = HeadBuilder::new_in(Version::H2, alloc);
  b.method(method);
  b.scheme(b"https");
  b.authority(b"a.example");
  b.path(path);
  b.take_request().expect("request head")
}

fn make_trailers_in<A: Allocator + Clone>(alloc: A) -> Fields<A> {
  let mut f = Fields::new_in(alloc);
  f.append("x-tr", b"ok").expect("trailer");
  f
}

fn drain_to_peer<A: Allocator + Clone>(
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
    peer.feed(&wire).expect("peer feed");
  }
}

/// Zero-allocation transport drain used inside the counted block.
fn drain_zero_alloc<A: Allocator + Clone>(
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

/// Records the exact server wire replies for a scripted sequence of client exchanges using a twin
/// engine and `Peer`, so the measured run can replay those exact server frames without calling
/// `Peer` inside `common::allocations`.
struct RecordedScript {
  handshake_reply: Vec<u8>,
  warmup_reply: Vec<u8>,
  get_replies: Vec<Vec<u8>>,
  post_replies: Vec<Vec<u8>>,
  trailer_replies: Vec<Vec<u8>>,
  burst_reply: Vec<u8>,
}

fn record_script(options: &Options, now: Instant) -> RecordedScript {
  let mut engine =
    Engine::<Client, &'static [u8], System>::new_in(options, now, System).expect("twin engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;

  // Handshake.
  drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
  let handshake_reply = peer.take_tx();
  engine
    .receive(now, &handshake_reply, |_| {})
    .expect("hs recv");
  drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
  let _ = peer.take_tx();

  let mut next_sid = 1u32;

  // Warm-up exchange (stream 1).
  let k_warm = engine
    .request(
      now,
      make_head_in(b"GET", b"/warm", System),
      BodyLength::Exact(0),
      true,
      Default::default(),
    )
    .expect("warm");
  drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
  let sid = StreamId::new(next_sid).expect("sid");
  next_sid += 2;
  peer.send_response(sid, "200", &[("x-ok", "1")], b"warm", None);
  let warmup_reply = peer.take_tx();
  engine
    .receive(now, &warmup_reply, |item| match item {
      Inbound::Response(mut r) => {
        let _ = r.take_head();
      }
      Inbound::Data(d) => {
        let _ = d.payload().len();
      }
      _ => {}
    })
    .expect("warm recv");
  engine.consumed(now, k_warm, 4, true);
  engine.release(now, k_warm);
  drain_to_peer(&mut engine, &mut peer, now, &mut exposed);

  // 100 GETs.
  let mut get_replies = Vec::with_capacity(100);
  for _ in 0..100 {
    let k = engine
      .request(
        now,
        make_head_in(b"GET", b"/get", System),
        BodyLength::Exact(0),
        true,
        Default::default(),
      )
      .expect("get");
    drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
    let sid = StreamId::new(next_sid).expect("sid");
    next_sid += 2;
    peer.send_response(sid, "200", &[("x-ok", "1")], b"ok", None);
    let reply = peer.take_tx();
    engine
      .receive(now, &reply, |item| {
        if let Inbound::Response(mut r) = item {
          let _ = r.take_head();
        }
      })
      .expect("get recv");
    engine.consumed(now, k, 2, true);
    engine.release(now, k);
    drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
    get_replies.push(reply);
  }

  // 100 POSTs of 400 octets.
  let mut post_replies = Vec::with_capacity(100);
  for _ in 0..100 {
    let k = engine
      .request(
        now,
        make_head_in(b"POST", b"/post", System),
        BodyLength::Exact(400),
        false,
        Default::default(),
      )
      .expect("post");
    let _ = engine.send(now, k, &BODY_400[..]).expect("send");
    engine.finish(now, k, None).expect("finish");
    drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
    let sid = StreamId::new(next_sid).expect("sid");
    next_sid += 2;
    peer.send_response(sid, "200", &[("x-ok", "1")], b"done", None);
    let reply = peer.take_tx();
    engine
      .receive(now, &reply, |item| {
        if let Inbound::Response(mut r) = item {
          let _ = r.take_head();
        }
      })
      .expect("post recv");
    engine.consumed(now, k, 4, true);
    engine.release(now, k);
    drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
    post_replies.push(reply);
  }

  // 100 exchanges with trailers (both ways).
  let mut trailer_replies = Vec::with_capacity(100);
  for _ in 0..100 {
    let k = engine
      .request(
        now,
        make_head_in(b"POST", b"/tr", System),
        BodyLength::Unknown,
        false,
        Default::default(),
      )
      .expect("tr req");
    let _ = engine.send(now, k, &BODY_400[..64]).expect("send");
    engine
      .finish(now, k, Some(make_trailers_in(System)))
      .expect("finish");
    drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
    let sid = StreamId::new(next_sid).expect("sid");
    next_sid += 2;
    peer.send_response(
      sid,
      "200",
      &[("x-ok", "1")],
      b"body",
      Some(&[("x-srv-tr", "yes")]),
    );
    let reply = peer.take_tx();
    engine
      .receive(now, &reply, |item| match item {
        Inbound::Response(mut r) => {
          let _ = r.take_head();
        }
        Inbound::Trailers(mut t) => {
          let _ = t.take_fields();
        }
        _ => {}
      })
      .expect("tr recv");
    engine.consumed(now, k, 4, true);
    engine.release(now, k);
    drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
    trailer_replies.push(reply);
  }

  // 100 resets.
  for _ in 0..100 {
    let k = engine
      .request(
        now,
        make_head_in(b"POST", b"/rst", System),
        BodyLength::Unknown,
        false,
        Default::default(),
      )
      .expect("rst req");
    drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
    let _sid = StreamId::new(next_sid).expect("sid");
    next_sid += 2;
    engine.reset(now, k, Reason::Cancel);
    engine.release(now, k);
    drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
    let _ = peer.take_tx();
  }

  // 100 at once.
  let mut burst_keys = Vec::with_capacity(100);
  let mut burst_sids = Vec::with_capacity(100);
  for _ in 0..100 {
    let k = engine
      .request(
        now,
        make_head_in(b"GET", b"/burst", System),
        BodyLength::Exact(0),
        true,
        Default::default(),
      )
      .expect("burst req");
    burst_keys.push(k);
    burst_sids.push(StreamId::new(next_sid).expect("sid"));
    next_sid += 2;
  }
  drain_to_peer(&mut engine, &mut peer, now, &mut exposed);
  for sid in burst_sids {
    peer.send_response(sid, "200", &[("x-ok", "1")], b"b", None);
  }
  let burst_reply = peer.take_tx();
  engine
    .receive(now, &burst_reply, |item| {
      if let Inbound::Response(mut r) = item {
        let _ = r.take_head();
      }
    })
    .expect("burst recv");
  for k in burst_keys {
    engine.consumed(now, k, 1, true);
    engine.release(now, k);
  }
  drain_to_peer(&mut engine, &mut peer, now, &mut exposed);

  RecordedScript {
    handshake_reply,
    warmup_reply,
    get_replies,
    post_replies,
    trailer_replies,
    burst_reply,
  }
}

#[test]
fn the_engine_asks_the_heap_for_nothing() {
  let t0 = Instant::now();
  let options = Options::client();
  let script = record_script(&options, t0);

  // Build System-backed engine and warm up 1 exchange.
  let mut engine =
    Engine::<Client, &'static [u8], System>::new_in(&options, t0, System).expect("engine");
  let mut exposed = 0u64;
  drain_zero_alloc(&mut engine, t0, &mut exposed);
  engine
    .receive(t0, &script.handshake_reply, |_| {})
    .expect("hs");
  drain_zero_alloc(&mut engine, t0, &mut exposed);

  let k_warm = engine
    .request(
      t0,
      make_head_in(b"GET", b"/warm", System),
      BodyLength::Exact(0),
      true,
      Default::default(),
    )
    .expect("warm");
  drain_zero_alloc(&mut engine, t0, &mut exposed);
  engine
    .receive(t0, &script.warmup_reply, |item| {
      if let Inbound::Response(mut r) = item {
        let _ = r.take_head();
      }
    })
    .expect("warm recv");
  engine.consumed(t0, k_warm, 4, true);
  engine.release(t0, k_warm);
  drain_zero_alloc(&mut engine, t0, &mut exposed);

  // 1. 100 GETs: 0 global heap blocks.
  let (allocs_get, ()) = common::allocations(|| {
    for reply in &script.get_replies {
      let head = make_head_in(b"GET", b"/get", System);
      let k = engine
        .request(t0, head, BodyLength::Exact(0), true, Default::default())
        .expect("get");
      drain_zero_alloc(&mut engine, t0, &mut exposed);
      engine
        .receive(t0, reply, |item| {
          if let Inbound::Response(mut r) = item {
            let _ = r.take_head();
          }
        })
        .expect("get recv");
      engine.consumed(t0, k, 2, true);
      engine.release(t0, k);
      drain_zero_alloc(&mut engine, t0, &mut exposed);
    }
  });
  assert_eq!(
    allocs_get, 0,
    "100 GETs with System must allocate 0 global blocks"
  );

  // 2. 100 POSTs of 400 octets: 0 global heap blocks.
  let (allocs_post, ()) = common::allocations(|| {
    for reply in &script.post_replies {
      let head = make_head_in(b"POST", b"/post", System);
      let k = engine
        .request(t0, head, BodyLength::Exact(400), false, Default::default())
        .expect("post");
      let _ = engine.send(t0, k, &BODY_400[..]).expect("send");
      engine.finish(t0, k, None).expect("finish");
      drain_zero_alloc(&mut engine, t0, &mut exposed);
      engine
        .receive(t0, reply, |item| {
          if let Inbound::Response(mut r) = item {
            let _ = r.take_head();
          }
        })
        .expect("post recv");
      engine.consumed(t0, k, 4, true);
      engine.release(t0, k);
      drain_zero_alloc(&mut engine, t0, &mut exposed);
    }
  });
  assert_eq!(
    allocs_post, 0,
    "100 POSTs of 400 octets with System must allocate 0 global blocks"
  );

  // 3. 100 exchanges with trailers: 0 global heap blocks.
  let (allocs_tr, ()) = common::allocations(|| {
    for reply in &script.trailer_replies {
      let head = make_head_in(b"POST", b"/tr", System);
      let k = engine
        .request(t0, head, BodyLength::Unknown, false, Default::default())
        .expect("tr");
      let _ = engine.send(t0, k, &BODY_400[..64]).expect("send");
      engine
        .finish(t0, k, Some(make_trailers_in(System)))
        .expect("finish");
      drain_zero_alloc(&mut engine, t0, &mut exposed);
      engine
        .receive(t0, reply, |item| match item {
          Inbound::Response(mut r) => {
            let _ = r.take_head();
          }
          Inbound::Trailers(mut t) => {
            let _ = t.take_fields();
          }
          _ => {}
        })
        .expect("tr recv");
      engine.consumed(t0, k, 4, true);
      engine.release(t0, k);
      drain_zero_alloc(&mut engine, t0, &mut exposed);
    }
  });
  assert_eq!(
    allocs_tr, 0,
    "100 trailer exchanges with System must allocate 0 global blocks"
  );

  // 4. 100 resets: 0 global heap blocks.
  let (allocs_rst, ()) = common::allocations(|| {
    for _ in 0..100 {
      let head = make_head_in(b"POST", b"/rst", System);
      let k = engine
        .request(t0, head, BodyLength::Unknown, false, Default::default())
        .expect("rst");
      drain_zero_alloc(&mut engine, t0, &mut exposed);
      engine.reset(t0, k, Reason::Cancel);
      engine.release(t0, k);
      drain_zero_alloc(&mut engine, t0, &mut exposed);
    }
  });
  assert_eq!(
    allocs_rst, 0,
    "100 resets with System must allocate 0 global blocks"
  );

  // 5. 100 concurrent exchanges at once: 0 global heap blocks.
  let mut key_buf: [Option<fulmar_h2::engine::StreamKey>; 100] = [None; 100];
  let (allocs_burst, ()) = common::allocations(|| {
    for slot in &mut key_buf {
      let head = make_head_in(b"GET", b"/burst", System);
      let k = engine
        .request(t0, head, BodyLength::Exact(0), true, Default::default())
        .expect("burst");
      *slot = Some(k);
    }
    drain_zero_alloc(&mut engine, t0, &mut exposed);
    engine
      .receive(t0, &script.burst_reply, |item| {
        if let Inbound::Response(mut r) = item {
          let _ = r.take_head();
        }
      })
      .expect("burst recv");
    for slot in &mut key_buf {
      if let Some(k) = slot.take() {
        engine.consumed(t0, k, 1, true);
        engine.release(t0, k);
      }
    }
    drain_zero_alloc(&mut engine, t0, &mut exposed);
  });
  assert_eq!(
    allocs_burst, 0,
    "100 concurrent exchanges with System must allocate 0 global blocks"
  );

  // 6. With `Engine::new` (Global allocator): without any anchor stream, tables up to 8 slots
  //    stay warm across idle gaps, so 100 sequential GETs calling `take_head()` cost exactly 2
  //    global blocks each (the `Fields` text and index allocations for each `ResponseHead`).
  let mut g_engine = Engine::<Client, &'static [u8]>::new(&options, t0).expect("global engine");
  let mut g_peer = Peer::new();
  let mut g_exposed = 0u64;
  drain_to_peer(&mut g_engine, &mut g_peer, t0, &mut g_exposed);
  let g_hs = g_peer.take_tx();
  g_engine.receive(t0, &g_hs, |_| {}).expect("g hs");
  drain_to_peer(&mut g_engine, &mut g_peer, t0, &mut g_exposed);
  let _ = g_peer.take_tx();

  // Warm-up GET (stream 1), then release back to 0 live streams (no anchor stream).
  let k_w = g_engine
    .request(
      t0,
      make_head_in(b"GET", b"/g", Global),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("warm g");
  drain_to_peer(&mut g_engine, &mut g_peer, t0, &mut g_exposed);
  g_peer.send_response(
    StreamId::new(1).expect("s1"),
    "200",
    &[("x-ok", "1")],
    b"",
    None,
  );
  let w_rep = g_peer.take_tx();
  g_engine
    .receive(t0, &w_rep, |item| {
      if let Inbound::Response(mut r) = item {
        let _ = r.take_head();
      }
    })
    .expect("warm g recv");
  g_engine.release(t0, k_w);
  drain_to_peer(&mut g_engine, &mut g_peer, t0, &mut g_exposed);

  // Measure 100 sequential GETs one after another (streams 3, 5, ..., 201).
  let mut wire = Vec::with_capacity(256);
  for i in 0..100u32 {
    let sid = StreamId::new(3 + i * 2).expect("sid");
    let req = make_head_in(b"GET", b"/g", Global);
    wire.clear();
    let (allocs_req, k) = common::allocations(|| {
      let k = g_engine
        .request(
          t0,
          req,
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("g req");
      loop {
        g_engine.fill(t0);
        if g_engine.outbound().is_empty() {
          break;
        }
        let mut slices = [IoSlice::new(&[]); 64];
        let n = g_engine.outbound().slices(&mut slices);
        let mut chunk_len = 0usize;
        for s in &slices[..n] {
          wire.extend_from_slice(s);
          chunk_len += s.len();
        }
        g_engine.taken(chunk_len).expect("taken");
        g_exposed += chunk_len as u64;
        g_engine.written(t0, g_exposed, g_exposed);
      }
      k
    });
    g_peer.feed(&wire).expect("peer feed");
    g_peer.send_response(sid, "200", &[("x-ok", "1")], b"", None);
    let rep = g_peer.take_tx();

    let (allocs_recv, taken_head) = common::allocations(|| {
      let mut got = None;
      g_engine
        .receive(t0, &rep, |item| {
          if let Inbound::Response(mut r) = item {
            got = r.take_head();
          }
        })
        .expect("g recv");
      g_engine.release(t0, k);
      drain_zero_alloc(&mut g_engine, t0, &mut g_exposed);
      got
    });
    assert!(taken_head.is_some());
    let total_get_blocks = allocs_req + allocs_recv;
    assert_eq!(
      total_get_blocks, 2,
      "Engine::new sequential GET #{i} with take_head() must cost exactly 2 global blocks (got {allocs_req} + {allocs_recv})"
    );
  }

  // =========================================================================
  // Server engine: System allocator (0 global blocks) & Global allocator
  // =========================================================================
  verify_server_allocations(t0);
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
    client.feed(&wire).expect("client feed");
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

struct RecordedServerScript {
  hs_client: Vec<u8>,
  hs_ack: Vec<u8>,
  warm_req: Vec<u8>,
  get_reqs: Vec<Vec<u8>>,
  post_reqs: Vec<Vec<u8>>,
  trailer_reqs: Vec<Vec<u8>>,
  reset_reqs: Vec<Vec<u8>>,
  burst_req: Vec<u8>,
}

fn record_server_script(options: &Options, now: Instant) -> RecordedServerScript {
  let mut engine =
    Engine::<Server, &'static [u8], System>::new_in(options, now, System).expect("twin srv");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;

  let hs_client = client.take_tx();
  engine.receive(now, &hs_client, |_| {}).expect("hs");
  drain_server_to_client(&mut engine, &mut client, now, &mut exposed);
  let hs_ack = client.take_tx();
  if !hs_ack.is_empty() {
    engine.receive(now, &hs_ack, |_| {}).expect("hs ack");
  }
  drain_server_to_client(&mut engine, &mut client, now, &mut exposed);

  // Warm-up GET.
  let _ = client.send_get("/warm", &[("x-ok", "1")]);
  let warm_req = client.take_tx();
  let mut wk = None;
  engine
    .receive(now, &warm_req, |item| {
      if let Inbound::Request(mut r) = item {
        let _ = r.take_head();
        wk = Some(r.key());
      }
    })
    .expect("warm");
  let wk = wk.expect("wk");
  let _ = engine
    .respond(
      now,
      wk,
      ResponseHead::new_in(StatusCode::OK, System),
      BodyLength::Exact(0),
      true,
    )
    .expect("warm resp");
  engine.release(now, wk);
  drain_server_to_client(&mut engine, &mut client, now, &mut exposed);

  // 100 GETs.
  let mut get_reqs = Vec::with_capacity(100);
  for _ in 0..100 {
    let _ = client.send_get("/get", &[("x-ok", "1")]);
    let w = client.take_tx();
    let mut k = None;
    engine
      .receive(now, &w, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.take_head();
          k = Some(r.key());
        }
      })
      .expect("get");
    let k = k.expect("k");
    let _ = engine
      .respond(
        now,
        k,
        ResponseHead::new_in(StatusCode::OK, System),
        BodyLength::Exact(0),
        true,
      )
      .expect("get resp");
    engine.release(now, k);
    drain_server_to_client(&mut engine, &mut client, now, &mut exposed);
    get_reqs.push(w);
  }

  // 100 POSTs of 400 octets.
  let post_hdrs = [
    (b":method".to_vec(), b"POST".to_vec()),
    (b":scheme".to_vec(), b"https".to_vec()),
    (b":authority".to_vec(), b"a.example".to_vec()),
    (b":path".to_vec(), b"/post".to_vec()),
    (b"x-ok".to_vec(), b"1".to_vec()),
  ];
  let mut post_reqs = Vec::with_capacity(100);
  for _ in 0..100 {
    let _ = client
      .send_request(&post_hdrs, &BODY_400[..], None)
      .expect("post");
    let w = client.take_tx();
    let mut k = None;
    engine
      .receive(now, &w, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.take_head();
          k = Some(r.key());
        }
      })
      .expect("post");
    let k = k.expect("k");
    engine.consumed(now, k, 400, true);
    let _ = engine
      .respond(
        now,
        k,
        ResponseHead::new_in(StatusCode::OK, System),
        BodyLength::Exact(400),
        false,
      )
      .expect("post resp");
    let _ = engine.send(now, k, &BODY_400[..]).expect("send");
    engine.finish(now, k, None).expect("finish");
    engine.release(now, k);
    drain_server_to_client(&mut engine, &mut client, now, &mut exposed);
    post_reqs.push(w);
  }

  // 100 trailer exchanges.
  let mut trailer_reqs = Vec::with_capacity(100);
  for _ in 0..100 {
    let _ = client
      .send_request(&post_hdrs, &BODY_400[..64], Some(&[("x-c-tr", "1")]))
      .expect("tr");
    let w = client.take_tx();
    let mut k = None;
    engine
      .receive(now, &w, |item| match item {
        Inbound::Request(mut r) => {
          let _ = r.take_head();
          k = Some(r.key());
        }
        Inbound::Trailers(mut t) => {
          let _ = t.take_fields();
        }
        _ => {}
      })
      .expect("tr");
    let k = k.expect("k");
    engine.consumed(now, k, 64, true);
    let _ = engine
      .respond(
        now,
        k,
        ResponseHead::new_in(StatusCode::OK, System),
        BodyLength::Unknown,
        false,
      )
      .expect("tr resp");
    let _ = engine.send(now, k, &BODY_400[..64]).expect("send");
    engine
      .finish(now, k, Some(make_trailers_in(System)))
      .expect("finish");
    engine.release(now, k);
    drain_server_to_client(&mut engine, &mut client, now, &mut exposed);
    trailer_reqs.push(w);
  }

  // 100 client resets.
  let mut reset_reqs = Vec::with_capacity(100);
  for _ in 0..100 {
    let sid = client.send_request_head(&post_hdrs, false).expect("rst");
    client.reset(sid, h2_proto::H2Error::Cancel);
    let w = client.take_tx();
    let mut k = None;
    engine
      .receive(now, &w, |item| {
        if let Inbound::Request(r) = item {
          k = Some(r.key());
        }
      })
      .expect("rst");
    if let Some(k) = k {
      engine.release(now, k);
    }
    drain_server_to_client(&mut engine, &mut client, now, &mut exposed);
    reset_reqs.push(w);
  }

  // 100 concurrent GETs at once.
  for _ in 0..100 {
    let _ = client.send_get("/burst", &[("x-ok", "1")]);
  }
  let burst_req = client.take_tx();
  let mut bkeys = Vec::with_capacity(100);
  engine
    .receive(now, &burst_req, |item| {
      if let Inbound::Request(mut r) = item {
        let _ = r.take_head();
        bkeys.push(r.key());
      }
    })
    .expect("burst");
  for k in bkeys {
    let _ = engine
      .respond(
        now,
        k,
        ResponseHead::new_in(StatusCode::OK, System),
        BodyLength::Exact(0),
        true,
      )
      .expect("b resp");
    engine.release(now, k);
  }
  drain_server_to_client(&mut engine, &mut client, now, &mut exposed);

  RecordedServerScript {
    hs_client,
    hs_ack,
    warm_req,
    get_reqs,
    post_reqs,
    trailer_reqs,
    reset_reqs,
    burst_req,
  }
}

fn verify_server_allocations(t0: Instant) {
  let options = Options::server();
  let script = record_server_script(&options, t0);

  let mut engine =
    Engine::<Server, &'static [u8], System>::new_in(&options, t0, System).expect("srv");
  let mut exposed = 0u64;
  drain_server_zero_alloc(&mut engine, t0, &mut exposed);
  engine.receive(t0, &script.hs_client, |_| {}).expect("hs");
  drain_server_zero_alloc(&mut engine, t0, &mut exposed);
  if !script.hs_ack.is_empty() {
    engine.receive(t0, &script.hs_ack, |_| {}).expect("ack");
  }
  drain_server_zero_alloc(&mut engine, t0, &mut exposed);

  let mut wk = None;
  engine
    .receive(t0, &script.warm_req, |item| {
      if let Inbound::Request(mut r) = item {
        let _ = r.take_head();
        wk = Some(r.key());
      }
    })
    .expect("warm");
  let wk = wk.expect("wk");
  let _ = engine
    .respond(
      t0,
      wk,
      ResponseHead::new_in(StatusCode::OK, System),
      BodyLength::Exact(0),
      true,
    )
    .expect("warm resp");
  engine.release(t0, wk);
  drain_server_zero_alloc(&mut engine, t0, &mut exposed);

  // 1. 100 GETs: 0 global blocks.
  let (allocs_get, ()) = common::allocations(|| {
    for req in &script.get_reqs {
      let mut k = None;
      engine
        .receive(t0, req, |item| {
          if let Inbound::Request(mut r) = item {
            let _ = r.take_head();
            k = Some(r.key());
          }
        })
        .expect("get");
      let k = k.expect("k");
      let _ = engine
        .respond(
          t0,
          k,
          ResponseHead::new_in(StatusCode::OK, System),
          BodyLength::Exact(0),
          true,
        )
        .expect("resp");
      engine.release(t0, k);
      drain_server_zero_alloc(&mut engine, t0, &mut exposed);
    }
  });
  assert_eq!(
    allocs_get, 0,
    "server 100 GETs with System must allocate 0 global blocks"
  );

  // 2. 100 POSTs of 400 octets: 0 global blocks.
  let (allocs_post, ()) = common::allocations(|| {
    for req in &script.post_reqs {
      let mut k = None;
      engine
        .receive(t0, req, |item| {
          if let Inbound::Request(mut r) = item {
            let _ = r.take_head();
            k = Some(r.key());
          }
        })
        .expect("post");
      let k = k.expect("k");
      engine.consumed(t0, k, 400, true);
      let _ = engine
        .respond(
          t0,
          k,
          ResponseHead::new_in(StatusCode::OK, System),
          BodyLength::Exact(400),
          false,
        )
        .expect("resp");
      let _ = engine.send(t0, k, &BODY_400[..]).expect("send");
      engine.finish(t0, k, None).expect("finish");
      engine.release(t0, k);
      drain_server_zero_alloc(&mut engine, t0, &mut exposed);
    }
  });
  assert_eq!(
    allocs_post, 0,
    "server 100 POSTs with System must allocate 0 global blocks"
  );

  // 3. 100 trailer exchanges: 0 global blocks.
  let (allocs_tr, ()) = common::allocations(|| {
    for req in &script.trailer_reqs {
      let mut k = None;
      engine
        .receive(t0, req, |item| match item {
          Inbound::Request(mut r) => {
            let _ = r.take_head();
            k = Some(r.key());
          }
          Inbound::Trailers(mut t) => {
            let _ = t.take_fields();
          }
          _ => {}
        })
        .expect("tr");
      let k = k.expect("k");
      engine.consumed(t0, k, 64, true);
      let _ = engine
        .respond(
          t0,
          k,
          ResponseHead::new_in(StatusCode::OK, System),
          BodyLength::Unknown,
          false,
        )
        .expect("resp");
      let _ = engine.send(t0, k, &BODY_400[..64]).expect("send");
      engine
        .finish(t0, k, Some(make_trailers_in(System)))
        .expect("finish");
      engine.release(t0, k);
      drain_server_zero_alloc(&mut engine, t0, &mut exposed);
    }
  });
  assert_eq!(
    allocs_tr, 0,
    "server 100 trailer exchanges with System must allocate 0 global blocks"
  );

  // 4. 100 resets: 0 global blocks.
  let (allocs_rst, ()) = common::allocations(|| {
    for req in &script.reset_reqs {
      let mut k = None;
      engine
        .receive(t0, req, |item| {
          if let Inbound::Request(r) = item {
            k = Some(r.key());
          }
        })
        .expect("rst");
      if let Some(k) = k {
        engine.release(t0, k);
      }
      drain_server_zero_alloc(&mut engine, t0, &mut exposed);
    }
  });
  assert_eq!(
    allocs_rst, 0,
    "server 100 resets with System must allocate 0 global blocks"
  );

  // 5. 100 concurrent GETs at once: 0 global blocks.
  let mut key_buf: [Option<fulmar_h2::engine::StreamKey>; 100] = [None; 100];
  let (allocs_burst, ()) = common::allocations(|| {
    let mut n = 0usize;
    engine
      .receive(t0, &script.burst_req, |item| {
        if let Inbound::Request(mut r) = item {
          let _ = r.take_head();
          if n < key_buf.len() {
            key_buf[n] = Some(r.key());
            n += 1;
          }
        }
      })
      .expect("burst");
    for slot in &mut key_buf {
      if let Some(k) = slot.take() {
        let _ = engine
          .respond(
            t0,
            k,
            ResponseHead::new_in(StatusCode::OK, System),
            BodyLength::Exact(0),
            true,
          )
          .expect("resp");
        engine.release(t0, k);
      }
    }
    drain_server_zero_alloc(&mut engine, t0, &mut exposed);
  });
  assert_eq!(
    allocs_burst, 0,
    "server 100 concurrent GETs with System must allocate 0 global blocks"
  );

  // 6. With `Engine::new` (Global allocator): without any anchor stream, tables up to 8 slots
  //    stay warm across idle gaps; 100 sequential GETs + empty answers allocate 0 global blocks
  //    when lent via `head()`, and 3 global blocks each (target + `Fields` text & index) via `take_head()`.
  let mut g_srv = Engine::<Server, &'static [u8]>::new(&options, t0).expect("g srv");
  let mut g_cli = ClientPeer::new();
  let mut g_exp = 0u64;
  let hs = g_cli.take_tx();
  g_srv.receive(t0, &hs, |_| {}).expect("g hs");
  drain_server_to_client(&mut g_srv, &mut g_cli, t0, &mut g_exp);
  let hs_ack = g_cli.take_tx();
  if !hs_ack.is_empty() {
    g_srv.receive(t0, &hs_ack, |_| {}).expect("g ack");
  }
  drain_server_to_client(&mut g_srv, &mut g_cli, t0, &mut g_exp);

  // Warm-up GET (lending head so HeadBuilder and HPACK tables stay warm for Case A, with no anchor).
  let _ = g_cli.send_get("/g", &[("x-ok", "1")]);
  let warm_w = g_cli.take_tx();
  let mut wk = None;
  g_srv
    .receive(t0, &warm_w, |item| {
      if let Inbound::Request(mut r) = item {
        let _ = r.head();
        wk = Some(r.key());
      }
    })
    .expect("warm g");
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
  drain_server_to_client(&mut g_srv, &mut g_cli, t0, &mut g_exp);

  // Measure Case A: 100 sequential GETs with lent `head()` -> 0 global blocks each.
  let mut srv_wire = Vec::with_capacity(256);
  for i in 0..100u32 {
    let _ = g_cli.send_get("/g", &[("x-ok", "1")]);
    let lent_w = g_cli.take_tx();
    srv_wire.clear();
    let (allocs_lent, ()) = common::allocations(|| {
      let mut k = None;
      g_srv
        .receive(t0, &lent_w, |item| {
          if let Inbound::Request(mut r) = item {
            let _ = r.head();
            k = Some(r.key());
          }
        })
        .expect("lent");
      let k = k.expect("k");
      let _ = g_srv
        .respond(
          t0,
          k,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("lent resp");
      g_srv.release(t0, k);
      loop {
        g_srv.fill(t0);
        if g_srv.outbound().is_empty() {
          break;
        }
        let mut slices = [IoSlice::new(&[]); 64];
        let n = g_srv.outbound().slices(&mut slices);
        let mut chunk_len = 0usize;
        for s in &slices[..n] {
          srv_wire.extend_from_slice(s);
          chunk_len += s.len();
        }
        g_srv.taken(chunk_len).expect("taken");
        g_exp += chunk_len as u64;
        g_srv.written(t0, g_exp, g_exp);
      }
    });
    g_cli.feed(&srv_wire).expect("cli feed");
    let _ = g_cli.take_tx();
    assert_eq!(
      allocs_lent, 0,
      "Engine<Server>::new sequential GET #{i} with lent head() must allocate 0 global blocks"
    );
  }

  // Empty HeadBuilder with one take_head() warm-up so Case B measures allocating the request head.
  let _ = g_cli.send_get("/g", &[("x-ok", "1")]);
  let empty_w = g_cli.take_tx();
  let mut ek = None;
  g_srv
    .receive(t0, &empty_w, |item| {
      if let Inbound::Request(mut r) = item {
        let _ = r.take_head();
        ek = Some(r.key());
      }
    })
    .expect("empty");
  let ek = ek.expect("ek");
  let _ = g_srv
    .respond(
      t0,
      ek,
      ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(0),
      true,
    )
    .expect("empty resp");
  g_srv.release(t0, ek);
  drain_server_to_client(&mut g_srv, &mut g_cli, t0, &mut g_exp);

  // Measure Case B: 100 sequential GETs with owned `take_head()` -> 3 global blocks each.
  for i in 0..100u32 {
    let _ = g_cli.send_get("/g", &[("x-ok", "1")]);
    let take_w = g_cli.take_tx();
    srv_wire.clear();
    let (allocs_taken, taken_req) = common::allocations(|| {
      let mut k = None;
      let mut head = None;
      g_srv
        .receive(t0, &take_w, |item| {
          if let Inbound::Request(mut r) = item {
            head = r.take_head();
            k = Some(r.key());
          }
        })
        .expect("take");
      let k = k.expect("k");
      let _ = g_srv
        .respond(
          t0,
          k,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("take resp");
      g_srv.release(t0, k);
      loop {
        g_srv.fill(t0);
        if g_srv.outbound().is_empty() {
          break;
        }
        let mut slices = [IoSlice::new(&[]); 64];
        let n = g_srv.outbound().slices(&mut slices);
        let mut chunk_len = 0usize;
        for s in &slices[..n] {
          srv_wire.extend_from_slice(s);
          chunk_len += s.len();
        }
        g_srv.taken(chunk_len).expect("taken");
        g_exp += chunk_len as u64;
        g_srv.written(t0, g_exp, g_exp);
      }
      head
    });
    g_cli.feed(&srv_wire).expect("cli feed");
    let _ = g_cli.take_tx();
    assert!(taken_req.is_some());
    assert_eq!(
      allocs_taken, 3,
      "Engine<Server>::new sequential GET #{i} with take_head() must cost exactly 3 global blocks"
    );
  }
}

#[test]
fn server_request_capacity_tracks_last_request() {
  let t0 = Instant::now();
  let options = Options::server();
  let mut srv = Engine::<Server, &'static [u8]>::new(&options, t0).expect("srv");
  let mut cli = ClientPeer::new();
  let mut exp = 0u64;

  let hs = cli.take_tx();
  srv.receive(t0, &hs, |_| {}).expect("hs");
  drain_server_to_client(&mut srv, &mut cli, t0, &mut exp);
  let hs_ack = cli.take_tx();
  if !hs_ack.is_empty() {
    srv.receive(t0, &hs_ack, |_| {}).expect("ack");
  }
  drain_server_to_client(&mut srv, &mut cli, t0, &mut exp);

  let mut srv_wire = Vec::with_capacity(256);
  let mut exchange = |headers: &[(&str, &str)]| -> (usize, RequestHead) {
    let _ = cli.send_get("/track", headers);
    let req_wire = cli.take_tx();
    srv_wire.clear();
    let (blocks, head) = common::allocations(|| {
      let mut key = None;
      let mut head = None;
      srv
        .receive(t0, &req_wire, |item| {
          if let Inbound::Request(mut r) = item {
            head = r.take_head();
            key = Some(r.key());
          }
        })
        .expect("recv");
      let key = key.expect("key");
      let _ = srv
        .respond(
          t0,
          key,
          ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .expect("resp");
      srv.release(t0, key);
      loop {
        srv.fill(t0);
        if srv.outbound().is_empty() {
          break;
        }
        let mut slices = [IoSlice::new(&[]); 64];
        let n = srv.outbound().slices(&mut slices);
        let mut chunk_len = 0usize;
        for s in &slices[..n] {
          srv_wire.extend_from_slice(s);
          chunk_len += s.len();
        }
        srv.taken(chunk_len).expect("taken");
        exp += chunk_len as u64;
        srv.written(t0, exp, exp);
      }
      head.expect("head")
    });
    cli.feed(&srv_wire).expect("cli feed");
    let _ = cli.take_tx();
    (blocks, head)
  };

  let two = [("x-one", "alpha"), ("x-two", "beta")];
  let owned_thirty: Vec<(String, String)> = (0..30)
    .map(|i| (format!("x-f{i:02}"), format!("value-number-{i:02}")))
    .collect();
  let thirty: Vec<(&str, &str)> = owned_thirty
    .iter()
    .map(|(k, v)| (k.as_str(), v.as_str()))
    .collect();

  // Warm up with a 2-field request; the next 2-field request fits in 3 blocks (no reallocs).
  let (_, head1) = exchange(&two);
  assert_eq!(head1.fields().len(), 2);
  let (blocks_two, head2) = exchange(&two);
  assert_eq!(head2.fields().len(), 2);
  assert_eq!(
    blocks_two, 3,
    "steady 2-field request must allocate 3 blocks"
  );

  // A 30-field request behind a 2-field request grows past the small initial room and stays intact.
  let (blocks_grow, head30) = exchange(&thirty);
  assert!(
    blocks_grow > 3,
    "30-field request behind 2-field request must grow from small room (got {blocks_grow})"
  );
  assert_eq!(head30.fields().len(), 30);
  for (name, value) in &thirty {
    assert_eq!(head30.fields().get(name), Some(value.as_bytes()));
  }

  // A second 30-field request uses the updated room and needs only 3 blocks (no reallocs).
  let (blocks_thirty_steady, head30_b) = exchange(&thirty);
  assert_eq!(head30_b.fields().len(), 30);
  assert_eq!(
    blocks_thirty_steady, 3,
    "steady 30-field request must fit in 3 blocks once sized from the last request"
  );

  // A 2-field request behind 30 fields scales the connection room back down.
  let (_, head_back_two) = exchange(&two);
  assert_eq!(head_back_two.fields().len(), 2);
  let (blocks_regrow, head30_c) = exchange(&thirty);
  assert!(
    blocks_regrow > 3,
    "30-field request after scaling back down to 2 fields must grow again (got {blocks_regrow})"
  );
  assert_eq!(head30_c.fields().len(), 30);

  // A 0-field request behind 2 fields allocates only the target block (0 blocks for Fields).
  let (_, _) = exchange(&two);
  let (blocks_zero_fields, head0) = exchange(&[]);
  assert!(head0.fields().is_empty());
  assert_eq!(
    blocks_zero_fields, 1,
    "0-field request must allocate only the target block"
  );
}
