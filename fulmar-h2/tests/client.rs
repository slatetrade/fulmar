//! Public-API integration tests for `fulmar_h2::engine::Engine<Client, B, A>`.

mod peer;

use fulmar_h2::{
  KeepAlive, Options, Reason,
  engine::{
    Client, Engine, Fault, Inbound, InvalidHead, RequestSettings, SendRefused, Stage, StreamKey,
  },
};
use fulmar_proto::{
  BodyLength, Bytes, Error, ErrorKind, Fields, HeadBuilder, Limits as ProtoLimits, Method, Phase,
  Request, RequestHead, RetryClass, Timeouts, Version, Wait, pool::Lane,
};
use h2_proto::{
  FRAME_HEADER_LEN, H2Error, Limits, MAX_STREAM_ID, Setting, SettingsUpdate, StreamId,
  frame::{
    Flags, FrameHeader, FrameType, SETTING_INITIAL_WINDOW_SIZE, SETTING_MAX_CONCURRENT_STREAMS,
    decode_header, encode_header,
  },
};
use http_semantics::priority::Priority;
use peer::{
  Peer, oracle_knows_stream, raw_goaway, raw_ping, raw_rst_stream, raw_settings,
  raw_settings_empty, raw_window_update,
};
use proptest::prelude::*;
use std::{
  collections::{BTreeMap, HashMap},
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

fn take_all<B: AsRef<[u8]>>(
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
) -> Vec<u8> {
  let mut all = Vec::new();
  loop {
    engine.fill(now);
    let bytes = take_all(engine, now, exposed);
    if bytes.is_empty() {
      break;
    }
    peer.feed(&bytes).expect("peer feed");
    all.extend_from_slice(&bytes);
  }
  all
}

fn handshake(
  engine: &mut Engine<Client, Bytes>,
  peer: &mut Peer,
  now: Instant,
  exposed: &mut u64,
) -> Vec<u8> {
  let mut wire = flush_to_peer(engine, peer, now, exposed);
  let srv = peer.take_tx();
  engine.receive(now, &srv, |_| {}).expect("hs recv");
  wire.extend_from_slice(&flush_to_peer(engine, peer, now, exposed));
  let srv2 = peer.take_tx();
  if !srv2.is_empty() {
    engine.receive(now, &srv2, |_| {}).expect("hs recv 2");
  }
  wire
}

fn get_head(uri: &str) -> RequestHead {
  Request::get(uri).expect("get").into_parts().0
}

fn post_head(uri: &str) -> RequestHead {
  Request::post(uri).expect("post").into_parts().0
}

fn make_head(
  method: &[u8],
  scheme: &[u8],
  authority: &[u8],
  path: &[u8],
  protocol: Option<&[u8]>,
) -> RequestHead {
  let mut b = HeadBuilder::new(Version::H2);
  b.method(method);
  b.scheme(scheme);
  b.authority(authority);
  if !path.is_empty() {
    b.path(path);
  }
  if let Some(p) = protocol {
    b.protocol(p);
  }
  b.take_request().expect("head")
}

/// Fills the engine's outbound batch up to `write_burst` using a dummy filler stream.
fn fill_batch_full(engine: &mut Engine<Client, Bytes>, now: Instant, burst: usize) -> StreamKey {
  let filler = engine
    .request(
      now,
      post_head("https://a.example/filler"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("filler req");
  let _ = engine
    .send(now, filler, Bytes::from(vec![b'F'; burst + 32_768]))
    .expect("filler send");
  engine.fill(now);
  assert!(
    engine.outbound().len() >= burst - 1024,
    "expected full batch, got {}",
    engine.outbound().len()
  );
  // Top up exact burst with small GETs if any slack remains under burst.
  if engine.outbound().len() < burst {
    let mut extras = Vec::new();
    while engine.outbound().len() < burst {
      let k = engine
        .request(
          now,
          get_head("https://a.example/pad-batch-to-exact-write-burst-size"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("pad");
      extras.push(k);
    }
    for k in extras {
      engine.release(now, k);
    }
  }
  assert!(engine.outbound().len() >= burst);
  filler
}

// =========================================================================
// 1. the_class_of_every_failure
// =========================================================================

#[test]
fn the_class_of_every_failure() {
  let t0 = Instant::now();

  for with_body_and_trailers in [false, true] {
    for is_later_exchange in [false, true] {
      // First record the full wire trace (handshake + optional 1st exchange + target request +
      // target response).
      let mut rec_eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("rec");
      let mut rec_peer = Peer::new();
      let mut rec_exp = 0u64;
      let mut c2s = handshake(&mut rec_eng, &mut rec_peer, t0, &mut rec_exp);
      let mut target_sid_num = 1u32;

      if is_later_exchange {
        let k0 = rec_eng
          .request(
            t0,
            get_head("https://a.example/first"),
            BodyLength::Exact(0),
            true,
            RequestSettings::default(),
          )
          .expect("first");
        c2s.extend_from_slice(&flush_to_peer(
          &mut rec_eng,
          &mut rec_peer,
          t0,
          &mut rec_exp,
        ));
        rec_peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"ok", None);
        let r0 = rec_peer.take_tx();
        rec_eng.receive(t0, &r0, |_| {}).expect("recv first");
        rec_eng.consumed(t0, k0, 2, true);
        rec_eng.release(t0, k0);
        c2s.extend_from_slice(&flush_to_peer(
          &mut rec_eng,
          &mut rec_peer,
          t0,
          &mut rec_exp,
        ));
        target_sid_num = 3;
      }

      let req_start_offset = c2s.len();
      let head = if with_body_and_trailers {
        post_head("https://a.example/target")
      } else {
        get_head("https://a.example/target")
      };
      let k = rec_eng
        .request(
          t0,
          head,
          BodyLength::Unknown,
          !with_body_and_trailers,
          RequestSettings::default(),
        )
        .expect("target");
      if with_body_and_trailers {
        let _ = rec_eng
          .send(t0, k, Bytes::from(b"request-body-payload".to_vec()))
          .expect("send");
        let mut tr = Fields::new();
        tr.append("x-req-tr", b"1").expect("tr");
        rec_eng.finish(t0, k, Some(tr)).expect("finish");
      }
      c2s.extend_from_slice(&flush_to_peer(
        &mut rec_eng,
        &mut rec_peer,
        t0,
        &mut rec_exp,
      ));
      let req_end_offset = c2s.len();

      let target_sid = StreamId::new(target_sid_num).expect("target sid");
      rec_peer.send_response(
        target_sid,
        "200",
        &[("x-resp", "yes")],
        b"response-body",
        Some(&[("x-resp-tr", "done")]),
      );
      let s2c_resp = rec_peer.take_tx();

      // Test every outbound cut across the target request (every single octet).
      for cut in req_start_offset..=req_end_offset {
        let oracle_seen = oracle_knows_stream(&c2s[..cut], target_sid);
        for failed in [false, true] {
          let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
          let mut peer = Peer::new();
          let mut exp = 0u64;
          let _ = handshake(&mut eng, &mut peer, t0, &mut exp);
          if is_later_exchange {
            let k0 = eng
              .request(
                t0,
                get_head("https://a.example/first"),
                BodyLength::Exact(0),
                true,
                RequestSettings::default(),
              )
              .expect("first");
            let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
            peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"ok", None);
            let r0 = peer.take_tx();
            eng.receive(t0, &r0, |_| {}).expect("recv first");
            eng.consumed(t0, k0, 2, true);
            eng.release(t0, k0);
            let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
          }

          let head = if with_body_and_trailers {
            post_head("https://a.example/target")
          } else {
            get_head("https://a.example/target")
          };
          let tk = eng
            .request(
              t0,
              head,
              BodyLength::Unknown,
              !with_body_and_trailers,
              RequestSettings::default(),
            )
            .expect("target");
          if with_body_and_trailers {
            let _ = eng
              .send(t0, tk, Bytes::from(b"request-body-payload".to_vec()))
              .expect("send");
            let mut tr = Fields::new();
            tr.append("x-req-tr", b"1").expect("tr");
            eng.finish(t0, tk, Some(tr)).expect("finish");
          }
          eng.fill(t0);

          let want_extra = cut - req_start_offset;
          let mut sent_extra = 0usize;
          while sent_extra < want_extra {
            eng.fill(t0);
            let avail = eng.outbound().len();
            if avail == 0 {
              break;
            }
            let take = avail.min(want_extra - sent_extra);
            eng.taken(take).expect("taken");
            exp += take as u64;
            eng.written(t0, exp, exp);
            sent_extra += take;
          }
          assert_eq!(exp as usize, cut);

          let mut got_fault = None;
          eng.receive_end(t0, failed, |item| {
            if let Inbound::Failed(f) = item
              && f.key() == tk
            {
              got_fault = Some(f.fault());
            }
          });
          let fault = got_fault.expect("target failed");
          assert_eq!(
            fault.kind(),
            if failed {
              ErrorKind::Io
            } else {
              ErrorKind::Closed
            }
          );
          if oracle_seen {
            assert_ne!(
              fault.retry_class(),
              RetryClass::Unprocessed,
              "body={with_body_and_trailers} later={is_later_exchange} cut={cut}: oracle saw headers yet engine said Unprocessed"
            );
            let expected_class = if is_later_exchange {
              RetryClass::IdleClosed
            } else {
              RetryClass::Unknown
            };
            assert_eq!(
              fault.retry_class(),
              expected_class,
              "body={with_body_and_trailers} later={is_later_exchange} cut={cut}"
            );
          } else {
            assert_eq!(
              fault.retry_class(),
              RetryClass::Unprocessed,
              "body={with_body_and_trailers} later={is_later_exchange} cut={cut}: oracle did NOT see headers yet engine did not say Unprocessed"
            );
          }
        }
      }

      // Test every inbound cut across the response (up to before response completion).
      for rcut in 1..s2c_resp.len() {
        for failed in [false, true] {
          let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
          let mut peer = Peer::new();
          let mut exp = 0u64;
          let _ = handshake(&mut eng, &mut peer, t0, &mut exp);
          if is_later_exchange {
            let k0 = eng
              .request(
                t0,
                get_head("https://a.example/first"),
                BodyLength::Exact(0),
                true,
                RequestSettings::default(),
              )
              .expect("first");
            let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
            peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"ok", None);
            let r0 = peer.take_tx();
            eng.receive(t0, &r0, |_| {}).expect("recv first");
            eng.consumed(t0, k0, 2, true);
            eng.release(t0, k0);
            let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
          }

          let head = if with_body_and_trailers {
            post_head("https://a.example/target")
          } else {
            get_head("https://a.example/target")
          };
          let tk = eng
            .request(
              t0,
              head,
              BodyLength::Unknown,
              !with_body_and_trailers,
              RequestSettings::default(),
            )
            .expect("target");
          if with_body_and_trailers {
            let _ = eng
              .send(t0, tk, Bytes::from(b"request-body-payload".to_vec()))
              .expect("send");
            let mut tr = Fields::new();
            tr.append("x-req-tr", b"1").expect("tr");
            eng.finish(t0, tk, Some(tr)).expect("finish");
          }
          let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

          let mut ended_already = false;
          eng
            .receive(t0, &s2c_resp[..rcut], |item| match item {
              Inbound::Trailers(t) if t.key() == tk => ended_already = true,
              Inbound::Data(d) if d.key() == tk && d.is_end() => ended_already = true,
              Inbound::Response(r) if r.key() == tk && r.is_end() => ended_already = true,
              _ => {}
            })
            .expect("partial resp");

          let mut got_fault = None;
          eng.receive_end(t0, failed, |item| {
            if let Inbound::Failed(f) = item
              && f.key() == tk
            {
              got_fault = Some(f.fault());
            }
          });
          if !ended_already {
            let fault = got_fault.expect("incomplete exchange must fail");
            assert_eq!(fault.retry_class(), RetryClass::Unknown);
          }
        }
      }
    }
  }
}

// =========================================================================
// 2. after_unprocessed_nothing_goes_out
// =========================================================================

#[test]
fn after_unprocessed_nothing_goes_out() {
  let t0 = Instant::now();

  #[derive(Copy, Clone, Debug)]
  enum SilenceWay {
    Eof,
    IoError,
    Abort,
    ConnWriteTimeout,
    KeepAliveTimeout,
  }

  #[derive(Copy, Clone, Debug)]
  enum HeaderPos {
    InCore,
    InBatch,
    HalfTaken,
    TakenNotExposed,
  }

  for way in [
    SilenceWay::Eof,
    SilenceWay::IoError,
    SilenceWay::Abort,
    SilenceWay::ConnWriteTimeout,
    SilenceWay::KeepAliveTimeout,
  ] {
    for pos in [
      HeaderPos::InCore,
      HeaderPos::InBatch,
      HeaderPos::HalfTaken,
      HeaderPos::TakenNotExposed,
    ] {
      let burst = 16_384usize;
      let mut opts = Options::client().with_write_burst(burst).with_timeouts(
        Timeouts::client()
          .with_write(Some(Duration::from_secs(30)))
          .with_idle(None),
      );
      if matches!(way, SilenceWay::KeepAliveTimeout) {
        opts = opts.with_keep_alive(Some(
          KeepAlive::new(Duration::from_secs(10))
            .with_timeout(Duration::from_secs(5))
            .with_while_idle(true),
        ));
        // Keep conn_write longer than keepalive so keepalive fires first.
        opts = opts.with_timeouts(
          Timeouts::client()
            .with_write(Some(Duration::from_secs(120)))
            .with_idle(None),
        );
      }
      let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

      let target_key = match pos {
        HeaderPos::InCore => {
          // Put bytes into `out` leaving only 4 bytes below `burst`, so when `target_key` opens,
          // only the first 4 bytes of its HEADERS enter `out` and its end stays in `core`!
          let filler = eng
            .request(
              t0,
              post_head("https://a.example/fill"),
              BodyLength::Unknown,
              false,
              RequestSettings::default(),
            )
            .expect("filler");
          let _ = take_all(&mut eng, t0, &mut exp);
          // Frame header (9) + payload (burst - 13) = burst - 4 bytes in `out`.
          let _ = eng
            .send(t0, filler, Bytes::from(vec![b'F'; burst - 13]))
            .expect("send");
          eng.fill(t0);
          assert_eq!(eng.outbound().len(), burst - 4);
          eng
            .request(
              t0,
              get_head("https://a.example/in-core-target-request"),
              BodyLength::Exact(0),
              true,
              RequestSettings::default(),
            )
            .expect("target")
        }
        HeaderPos::InBatch => eng
          .request(
            t0,
            get_head("https://a.example/in-batch"),
            BodyLength::Exact(0),
            true,
            RequestSettings::default(),
          )
          .expect("target"),
        HeaderPos::HalfTaken => {
          let k = eng
            .request(
              t0,
              get_head("https://a.example/half-taken-header-block"),
              BodyLength::Exact(0),
              true,
              RequestSettings::default(),
            )
            .expect("target");
          let half = eng.outbound().len() / 2;
          assert!(half > 0);
          eng.taken(half).expect("half taken");
          exp += half as u64;
          eng.written(t0, exp, exp);
          k
        }
        HeaderPos::TakenNotExposed => {
          let k = eng
            .request(
              t0,
              get_head("https://a.example/taken-not-exposed"),
              BodyLength::Exact(0),
              true,
              RequestSettings::default(),
            )
            .expect("target");
          let len = eng.outbound().len();
          assert!(len > 0);
          eng.taken(len).expect("all taken");
          // `exposed` stays at old `exp` (nothing exposed of `k`).
          eng.written(t0, exp, exp);
          k
        }
      };

      let mut got_class = None;
      let mut now = t0;
      match way {
        SilenceWay::Eof => {
          eng.receive_end(now, false, |item| {
            if let Inbound::Failed(f) = item
              && f.key() == target_key
            {
              got_class = Some(f.fault().retry_class());
            }
          });
        }
        SilenceWay::IoError => {
          eng.receive_end(now, true, |item| {
            if let Inbound::Failed(f) = item
              && f.key() == target_key
            {
              got_class = Some(f.fault().retry_class());
            }
          });
        }
        SilenceWay::Abort => {
          eng.abort(|item| {
            if let Inbound::Failed(f) = item
              && f.key() == target_key
            {
              got_class = Some(f.fault().retry_class());
            }
          });
        }
        SilenceWay::ConnWriteTimeout => {
          now += Duration::from_secs(30);
          let err = eng
            .handle_deadline(now, |item| {
              if let Inbound::Failed(f) = item
                && f.key() == target_key
              {
                got_class = Some(f.fault().retry_class());
              }
            })
            .expect_err("conn write timeout");
          assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
        }
        SilenceWay::KeepAliveTimeout => {
          now += Duration::from_secs(10);
          eng.handle_deadline(now, |_| {}).expect("ka quiet->waiting");
          now += Duration::from_secs(5);
          let err = eng
            .handle_deadline(now, |item| {
              if let Inbound::Failed(f) = item
                && f.key() == target_key
              {
                got_class = Some(f.fault().retry_class());
              }
            })
            .expect_err("ka timeout");
          assert_eq!(err.kind(), ErrorKind::Timeout(Phase::KeepAlive));
        }
      }

      assert_eq!(
        got_class,
        Some(RetryClass::Unprocessed),
        "way={way:?} pos={pos:?}"
      );
      assert_eq!(eng.stage(), Stage::Closed, "way={way:?} pos={pos:?}");
      assert!(eng.outbound().is_empty(), "way={way:?} pos={pos:?}");

      // Every mutating call after silence must leave `outbound` completely empty.
      let _ = eng.request(
        now,
        get_head("https://a.example/after"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      );
      assert!(eng.outbound().is_empty());
      let _ = eng.send(now, target_key, Bytes::from(b"nope".to_vec()));
      assert!(eng.outbound().is_empty());
      let _ = eng.finish(now, target_key, None);
      assert!(eng.outbound().is_empty());
      eng.fill(now);
      assert!(eng.outbound().is_empty());
      eng.written(now, exp, exp);
      assert!(eng.outbound().is_empty());
      eng.reset(now, target_key, Reason::Cancel);
      assert!(eng.outbound().is_empty());
      eng.consumed(now, target_key, 10, true);
      assert!(eng.outbound().is_empty());
      eng.stop_reading(now, target_key);
      assert!(eng.outbound().is_empty());
      eng.set_priority(target_key, Priority::new(0, true).expect("prio"));
      assert!(eng.outbound().is_empty());
      eng.shutdown(now);
      assert!(eng.outbound().is_empty());
      let _ = eng.handle_deadline(now + Duration::from_secs(60), |_| {});
      assert!(eng.outbound().is_empty());
      let _ = eng.receive(now, &raw_ping([1; 8], false), |_| {});
      assert!(eng.outbound().is_empty());
      eng.release(now, target_key);
      assert!(eng.outbound().is_empty());
    }
  }
}

// =========================================================================
// 3. octets_that_were_shown_count
// =========================================================================

#[test]
fn octets_that_were_shown_count() {
  let t0 = Instant::now();

  for with_zero_written_in_between in [false, true] {
    // Subcase A: `exposed` exceeds `taken` by 1 octet (crossing `head_end`).
    {
      let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

      let k = eng
        .request(
          t0,
          get_head("https://a.example/plus-one"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k");
      let hlen = eng.outbound().len();
      assert!(hlen >= 2);
      // Take all but the last 1 octet of the header block, then report `exposed` = full block!
      eng.taken(hlen - 1).expect("taken");
      let shown = exp + hlen as u64;
      eng.written(t0, shown, shown);
      if with_zero_written_in_between {
        eng.written(t0, 0, 0);
      }

      let mut got = None;
      eng.receive_end(t0, true, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k
        {
          got = Some(f.fault().retry_class());
        }
      });
      assert_eq!(got, Some(RetryClass::Unknown));
    }

    // Subcase B: `exposed` exceeds `taken` by the whole batch (`taken = 0` for the request).
    {
      let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

      let k = eng
        .request(
          t0,
          get_head("https://a.example/whole-batch"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k");
      let hlen = eng.outbound().len();
      assert!(hlen > 0);
      let shown = exp + hlen as u64;
      eng.written(t0, shown, shown);
      if with_zero_written_in_between {
        eng.written(t0, 0, 0);
      }

      let mut got = None;
      eng.receive_end(t0, true, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k
        {
          got = Some(f.fault().retry_class());
        }
      });
      assert_eq!(got, Some(RetryClass::Unknown));
    }
  }
}

// =========================================================================
// 4. a_burst_on_a_dead_connection
// =========================================================================

#[test]
fn a_burst_on_a_dead_connection() {
  let t0 = Instant::now();

  let run = |do_first_exchange: bool, peer_ping_in_between: bool| -> Vec<RetryClass> {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    if do_first_exchange {
      let k0 = eng
        .request(
          t0,
          get_head("https://a.example/warmup"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k0");
      let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
      peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"ok", None);
      let r0 = peer.take_tx();
      eng.receive(t0, &r0, |_| {}).expect("r0");
      eng.consumed(t0, k0, 2, true);
      eng.release(t0, k0);
      let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    }

    let mut keys = Vec::new();
    for i in 0..10 {
      let k = eng
        .request(
          t0,
          get_head(&format!("https://a.example/burst/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("burst req");
      keys.push(k);
    }
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    if peer_ping_in_between {
      eng
        .receive(t0, &raw_ping(*b"pingping", false), |_| {})
        .expect("peer ping");
    }

    let mut classes = HashMap::new();
    eng.receive_end(t0, false, |item| {
      if let Inbound::Failed(f) = item {
        classes.insert(f.key(), f.fault().retry_class());
      }
    });
    keys.into_iter().map(|k| classes[&k]).collect()
  };

  assert_eq!(run(true, false), vec![RetryClass::IdleClosed; 10]);
  assert_eq!(run(true, true), vec![RetryClass::Unknown; 10]);
  assert_eq!(run(false, false), vec![RetryClass::Unknown; 10]);
}

// =========================================================================
// 5. a_refusal_behind_a_103
// =========================================================================

#[test]
fn a_refusal_behind_a_103() {
  let t0 = Instant::now();

  for send_103 in [true, false] {
    for use_goaway in [false, true] {
      let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

      let k = eng
        .request(
          t0,
          get_head("https://a.example/early"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k");
      let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
      let sid = StreamId::new(1).expect("s1");

      let mut wire = Vec::new();
      if send_103 {
        peer.send_interim(sid, "103", &[("link", "</a.js>; rel=preload")]);
        wire.extend_from_slice(&peer.take_tx());
      }
      if use_goaway {
        wire.extend_from_slice(&raw_goaway(StreamId::ZERO, H2Error::NoError));
      } else {
        wire.extend_from_slice(&raw_rst_stream(sid, H2Error::RefusedStream));
      }

      let mut saw_interim = false;
      let mut got_fault = None;
      eng
        .receive(t0, &wire, |item| match item {
          Inbound::Interim(r) if r.key() == k => saw_interim = true,
          Inbound::Failed(f) if f.key() == k => got_fault = Some(f.fault()),
          _ => {}
        })
        .expect("recv");

      assert_eq!(saw_interim, send_103);
      let fault = got_fault.expect("failed");
      let expected_class = if send_103 {
        RetryClass::Unknown
      } else {
        RetryClass::Unprocessed
      };
      assert_eq!(
        fault.retry_class(),
        expected_class,
        "send_103={send_103} use_goaway={use_goaway}"
      );
    }
  }
}

// =========================================================================
// 6. a_request_after_its_time_is_never_encoded
// =========================================================================

#[test]
fn a_request_after_its_time_is_never_encoded() {
  let t0 = Instant::now();

  // 1. Deadline already in the past -> refused at `request`.
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let err = eng
      .request(
        t0 + Duration::from_secs(5),
        get_head("https://a.example/past"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default().with_deadline(t0 + Duration::from_secs(5)),
      )
      .expect_err("past deadline refused");
    assert_eq!(err.fault().kind(), ErrorKind::Timeout(Phase::Total));
    assert_eq!(err.fault().retry_class(), RetryClass::Unprocessed);
    let (_, head) = err.into_parts();
    assert_eq!(head.path(), "/past");
    assert!(eng.outbound().is_empty());
  }

  for use_pool_wait in [false, true] {
    let expected_phase = if use_pool_wait {
      Phase::PoolWait
    } else {
      Phase::Total
    };

    // 2. Expires while waiting for a stream, freed in `receive`.
    {
      let opts = Options::client()
        .with_max_concurrent_streams(1)
        .with_timeouts(
          Timeouts::client()
            .with_pool_wait(use_pool_wait.then_some(Duration::from_secs(5)))
            .with_idle(None),
        );
      let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

      let k1 = eng
        .request(
          t0,
          get_head("https://a.example/s1"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k1");
      let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

      // k2 expires at t0 + 5s (either total or pool_wait); k3 is queued later at t0 + 2s so
      // k3's pool_wait expires at t0 + 7s (still valid at t0 + 5s!).
      let s2 = if use_pool_wait {
        RequestSettings::default()
      } else {
        RequestSettings::default().with_deadline(t0 + Duration::from_secs(5))
      };
      let k2 = eng
        .request(
          t0,
          get_head("https://a.example/expired"),
          BodyLength::Exact(0),
          true,
          s2,
        )
        .expect("k2 queued");
      let k3 = eng
        .request(
          t0 + Duration::from_secs(2),
          get_head("https://a.example/behind"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k3 queued");
      assert_eq!(eng.queued(), 2);

      // Stream 1 finishes at t0 + 5s: k2 has expired, so k3 opens and goes out; k2 is never encoded.
      let t_exp = t0 + Duration::from_secs(5);
      peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"", None);
      let r1 = peer.take_tx();
      eng.receive(t_exp, &r1, |_| {}).expect("recv s1");
      let out = flush_to_peer(&mut eng, &mut peer, t_exp, &mut exp);
      assert!(!out.is_empty());

      // Only stream 3 (`/behind`) opened; `/expired` never appeared on the wire!
      let s3 = &peer.streams[&StreamId::new(3).expect("s3")];
      assert_eq!(
        s3.headers
          .iter()
          .find(|f| f.name == b":path")
          .expect("path")
          .value,
        b"/behind"
      );
      assert!(!peer.streams.contains_key(&StreamId::new(5).expect("s5")));

      // `handle_deadline` fails k2 as Unprocessed and returns its head.
      assert!(eng.deadline().is_some_and(|d| d <= t_exp));
      let mut got = None;
      eng
        .handle_deadline(t_exp, |item| {
          if let Inbound::Failed(mut f) = item
            && f.key() == k2
          {
            got = Some((f.fault(), f.take_head().map(|h| h.path().to_string())));
          }
        })
        .expect("dl");
      let (fault, path) = got.expect("k2 failed");
      assert_eq!(fault.kind(), ErrorKind::Timeout(expected_phase));
      assert_eq!(fault.retry_class(), RetryClass::Unprocessed);
      assert_eq!(path.as_deref(), Some("/expired"));
      eng.release(t_exp, k1);
      eng.release(t_exp, k2);
      eng.release(t_exp, k3);
    }

    // 3. Expires while batch is full; `taken` + `written` make room.
    {
      let burst = 16_384usize;
      let opts = Options::client().with_write_burst(burst).with_timeouts(
        Timeouts::client()
          .with_pool_wait(use_pool_wait.then_some(Duration::from_secs(5)))
          .with_idle(None),
      );
      let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let _ = handshake(&mut eng, &mut peer, t0, &mut exp);
      let _filler = fill_batch_full(&mut eng, t0, burst);

      let s2 = if use_pool_wait {
        RequestSettings::default()
      } else {
        RequestSettings::default().with_deadline(t0 + Duration::from_secs(5))
      };
      let k2 = eng
        .request(
          t0,
          get_head("https://a.example/expired-batch"),
          BodyLength::Exact(0),
          true,
          s2,
        )
        .expect("k2 queued");
      let k3 = eng
        .request(
          t0 + Duration::from_secs(2),
          get_head("https://a.example/behind-batch"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k3 queued");

      // At t0 + 5s, drain batch via `taken` + `written`: k2 must NOT be encoded; k3 opens!
      let t_exp = t0 + Duration::from_secs(5);
      let before = take_all(&mut eng, t_exp, &mut exp);
      peer.feed(&before).expect("feed before");
      let after = flush_to_peer(&mut eng, &mut peer, t_exp, &mut exp);
      assert!(!after.is_empty());

      let paths: Vec<Vec<u8>> = peer
        .streams
        .values()
        .filter_map(|st| st.headers.iter().find(|f| f.name == b":path"))
        .map(|f| f.value.clone())
        .collect();
      assert!(paths.iter().any(|p| p == b"/behind-batch"));
      assert!(!paths.iter().any(|p| p == b"/expired-batch"));

      let mut got = None;
      eng
        .handle_deadline(t_exp, |item| {
          if let Inbound::Failed(mut f) = item
            && f.key() == k2
          {
            got = Some((f.fault(), f.take_head().map(|h| h.path().to_string())));
          }
        })
        .expect("dl");
      let (fault, path) = got.expect("k2 failed");
      assert_eq!(fault.kind(), ErrorKind::Timeout(expected_phase));
      assert_eq!(fault.retry_class(), RetryClass::Unprocessed);
      assert_eq!(path.as_deref(), Some("/expired-batch"));
      eng.release(t_exp, k2);
      eng.release(t_exp, k3);
    }
  }
}

// =========================================================================
// 7. our_own_end_is_unknown
// =========================================================================

#[test]
fn our_own_end_is_unknown() {
  let t0 = Instant::now();

  // 1. Bad frame from peer with request header block still in `outbound` (unexposed).
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        get_head("https://a.example/bad-frame"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k");
    assert!(!eng.outbound().is_empty()); // header block still in batch, unexposed

    // Malformed DATA frame on stream 0 triggers connection PROTOCOL_ERROR.
    let bad_frame = [0u8, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut got = None;
    let err = eng
      .receive(t0, &bad_frame, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k
        {
          got = Some(f.fault());
        }
      })
      .expect_err("bad frame");
    assert_eq!(err.kind(), ErrorKind::Protocol);
    assert_eq!(got.expect("k failed").retry_class(), RetryClass::Unknown);
    assert_eq!(eng.stage(), Stage::Closing);
    let out = take_all(&mut eng, t0, &mut exp);
    peer.feed(&out).expect("batch + GOAWAY go out");
    assert!(!peer.goaways_received.is_empty());
    assert!(peer.streams[&StreamId::new(1).expect("s1")].headers_complete);
  }

  // 2. Handshake timeout (peer SETTINGS never come) with request header block in batch.
  {
    let opts = Options::client().with_handshake(Some(Duration::from_secs(10)));
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;

    let k = eng
      .request(
        t0,
        get_head("https://a.example/no-settings"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k");
    assert!(!eng.outbound().is_empty());

    let mut got = None;
    let err = eng
      .handle_deadline(t0 + Duration::from_secs(10), |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k
        {
          got = Some(f.fault());
        }
      })
      .expect_err("handshake timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Handshake));
    assert_eq!(got.expect("k failed").retry_class(), RetryClass::Unknown);
    assert_eq!(eng.stage(), Stage::Closing);
    let out = take_all(&mut eng, t0 + Duration::from_secs(10), &mut exp);
    peer.feed(&out).expect("preface + req + GOAWAY go out");
    assert_eq!(peer.goaways_received.len(), 1);
    assert_eq!(peer.goaways_received[0].1, H2Error::SettingsTimeout);
  }

  // 3. Drain timeout with request header block in batch.
  {
    let opts = Options::client().with_timeouts(
      Timeouts::client()
        .with_drain(Some(Duration::from_secs(5)))
        .with_write(Some(Duration::from_secs(60)))
        .with_idle(None),
    );
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        get_head("https://a.example/drain-me"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k");
    // Shutdown before `k`'s header block is even taken from `outbound`!
    eng.shutdown(t0);
    assert_eq!(eng.stage(), Stage::Draining);

    let mut got = None;
    eng
      .handle_deadline(t0 + Duration::from_secs(5), |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k
        {
          got = Some(f.fault());
        }
      })
      .expect("drain timeout not conn error");
    let fault = got.expect("k failed");
    assert_eq!(fault.kind(), ErrorKind::Timeout(Phase::Drain));
    assert_eq!(fault.retry_class(), RetryClass::Unknown);
    assert_eq!(eng.stage(), Stage::Closing);
    let out = take_all(&mut eng, t0 + Duration::from_secs(5), &mut exp);
    peer.feed(&out).expect("batch + GOAWAY + CANCEL go out");
    assert!(!peer.goaways_received.is_empty());
    assert_eq!(
      peer.streams[&StreamId::new(1).expect("s1")].reset_code,
      Some(H2Error::Cancel)
    );
  }
}

// =========================================================================
// 8. whole_records
// =========================================================================

#[test]
fn whole_records() {
  let t0 = Instant::now();

  // Record a full POST exchange (preface + SETTINGS + HEADERS + DATA).
  let mut rec_eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("rec");
  let mut rec_peer = Peer::new();
  let mut rec_exp = 0u64;
  let mut wire = handshake(&mut rec_eng, &mut rec_peer, t0, &mut rec_exp);
  let k = rec_eng
    .request(
      t0,
      post_head("https://a.example/tls-records"),
      BodyLength::Exact(200),
      false,
      RequestSettings::default(),
    )
    .expect("k");
  let _ = rec_eng
    .send(t0, k, Bytes::from(vec![b'R'; 200]))
    .expect("s");
  rec_eng.finish(t0, k, None).expect("f");
  wire.extend_from_slice(&flush_to_peer(
    &mut rec_eng,
    &mut rec_peer,
    t0,
    &mut rec_exp,
  ));
  let sid = StreamId::new(1).expect("s1");

  // Representative record sizes from 1 up to 16,367 (covering small, frame-boundary, and TLS 1.3 max).
  let mut record_sizes: Vec<usize> = (1..=64).collect();
  record_sizes.extend([73, 100, 128, 255, 256, 512, 1_024, 4_096, 8_192, 16_367]);

  for rec_sz in record_sizes {
    let mut step = 0usize;
    loop {
      let cut = step.min(wire.len());
      let oracle_seen = oracle_knows_stream(&wire[..cut], sid);

      let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let hs_wire = handshake(&mut eng, &mut peer, t0, &mut exp);
      let req_k = eng
        .request(
          t0,
          post_head("https://a.example/tls-records"),
          BodyLength::Exact(200),
          false,
          RequestSettings::default(),
        )
        .expect("k");
      let _ = eng
        .send(t0, req_k, Bytes::from(vec![b'R'; 200]))
        .expect("s");
      eng.finish(t0, req_k, None).expect("f");
      eng.fill(t0);

      // Report `exposed` = `cut` (if cut >= hs_wire.len(), otherwise cut is inside handshake so
      // target request has 0 octets exposed).
      if cut > hs_wire.len() {
        let extra = cut - hs_wire.len();
        let avail = eng.outbound().len();
        let take = extra.min(avail);
        if take > 0 {
          eng.taken(take).expect("taken");
        }
        eng.written(t0, cut as u64, cut as u64);
      }

      let mut got = None;
      eng.receive_end(t0, false, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == req_k
        {
          got = Some(f.fault().retry_class());
        }
      });
      let class = got.expect("failed");
      if oracle_seen {
        assert_ne!(
          class,
          RetryClass::Unprocessed,
          "rec_sz={rec_sz} cut={cut}: oracle saw headers"
        );
      } else {
        assert_eq!(
          class,
          RetryClass::Unprocessed,
          "rec_sz={rec_sz} cut={cut}: oracle did NOT see headers"
        );
      }

      if cut == wire.len() {
        break;
      }
      step += rec_sz;
    }
  }
}

// =========================================================================
// 9. every_split_gives_the_same_items
// =========================================================================

type HeaderPairs = Vec<(String, Vec<u8>)>;
type InterimList = Vec<(u16, HeaderPairs)>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct AnswerSnapshot {
  interims: InterimList,
  status: Option<u16>,
  headers: HeaderPairs,
  body: Vec<u8>,
  trailers: Option<HeaderPairs>,
  stopped: bool,
}

#[test]
fn every_split_gives_the_same_items() {
  let t0 = Instant::now();

  let build_case = |with_body: bool, f: &dyn Fn(&mut Peer, StreamId)| -> (bool, Vec<u8>) {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("e");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);
    let head = if with_body {
      post_head("https://a.example/s")
    } else {
      get_head("https://a.example/s")
    };
    let _ = eng
      .request(
        t0,
        head,
        BodyLength::Unknown,
        !with_body,
        RequestSettings::default(),
      )
      .expect("req");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    let _ = peer.take_tx();
    f(&mut peer, StreamId::new(1).expect("s1"));
    (with_body, peer.take_tx())
  };

  let cases = vec![
    build_case(false, &|p, s| p.send_response(s, "204", &[], b"", None)),
    build_case(false, &|p, s| {
      p.send_response(s, "200", &[("x-a", "1")], b"hello", None)
    }),
    build_case(false, &|p, s| {
      let b = vec![b'M'; 36_000];
      p.send_response(s, "200", &[("content-length", "36000")], &b, None);
    }),
    build_case(false, &|p, s| {
      p.send_interim(s, "103", &[("link", "</x>; rel=preload")]);
      p.send_response(s, "200", &[], b"after-103", None);
    }),
    build_case(true, &|p, s| {
      p.send_interim(s, "100", &[]);
      p.send_interim(s, "103", &[("x-i", "2")]);
      p.send_response(s, "200", &[], b"after-100", None);
    }),
    build_case(false, &|p, s| {
      p.send_response(
        s,
        "200",
        &[("x-h", "v")],
        b"with-tr",
        Some(&[("grpc-status", "0")]),
      );
    }),
    build_case(false, &|p, s| {
      p.send_response(s, "200", &[], b"", Some(&[("x-only-tr", "1")]));
    }),
    build_case(false, &|p, s| {
      p.send_response_head(s, "200", &[("x-s", "1")]);
      p.send_data_chunk(s, b"aa", false).expect("d");
      p.send_data_chunk(s, b"bb", false).expect("d");
      p.send_data_chunk(s, b"", true).expect("d");
    }),
    build_case(false, &|p, s| {
      p.send_response(
        s,
        "200",
        &[("set-cookie", "a=1"), ("set-cookie", "b=2")],
        b"c",
        None,
      );
    }),
    build_case(false, &|p, s| {
      p.send_response(s, "404", &[("x-e", "nope")], b"missing", None);
    }),
    build_case(false, &|p, s| {
      p.send_response_head(s, "200", &[]);
      p.send_data_chunk(s, b"left", false).expect("d");
      p.send_ping(*b"abcdefgh");
      p.send_data_chunk(s, b"right", true).expect("d");
    }),
    build_case(true, &|p, s| {
      p.send_response(s, "200", &[], b"stopped-early", None);
      p.reset(s, H2Error::NoError);
    }),
  ];

  let replay = |with_body: bool, chunks: &[&[u8]]| -> AnswerSnapshot {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("e");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);
    let head = if with_body {
      post_head("https://a.example/s")
    } else {
      get_head("https://a.example/s")
    };
    let k = eng
      .request(
        t0,
        head,
        BodyLength::Unknown,
        !with_body,
        RequestSettings::default(),
      )
      .expect("req");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    let mut snap = AnswerSnapshot {
      interims: Vec::new(),
      status: None,
      headers: Vec::new(),
      body: Vec::new(),
      trailers: None,
      stopped: false,
    };
    for &piece in chunks {
      eng
        .receive(t0, piece, |item| match item {
          Inbound::Interim(mut r) => {
            let h = r.head().expect("h");
            snap.interims.push((
              h.status().code(),
              h.fields()
                .iter()
                .map(|f| (f.name().to_string(), f.value().to_vec()))
                .collect(),
            ));
          }
          Inbound::Response(mut r) => {
            let h = r.head().expect("h");
            snap.status = Some(h.status().code());
            snap.headers = h
              .fields()
              .iter()
              .map(|f| (f.name().to_string(), f.value().to_vec()))
              .collect();
          }
          Inbound::Data(d) => {
            assert_eq!(d.key(), k);
            assert_eq!(&piece[d.place()], d.payload());
            snap.body.extend_from_slice(d.payload());
          }
          Inbound::Trailers(mut tr) => {
            snap.trailers = Some(
              tr.fields()
                .expect("f")
                .iter()
                .map(|f| (f.name().to_string(), f.value().to_vec()))
                .collect(),
            );
          }
          Inbound::Stopped(sk) => {
            assert_eq!(sk, k);
            snap.stopped = true;
          }
          other => panic!("unexpected item: {other:?}"),
        })
        .expect("recv");
    }
    snap
  };

  for (idx, (with_body, wire)) in cases.iter().enumerate() {
    let whole = replay(*with_body, &[wire.as_slice()]);

    // Every single split offset (for the 36 KB case, sample around all boundaries + stride).
    if wire.len() <= 512 {
      for split in 1..wire.len() {
        let got = replay(*with_body, &[&wire[..split], &wire[split..]]);
        assert_eq!(got, whole, "case {idx} split {split}");
      }
    } else {
      let mut splits: Vec<usize> = (1..=64).collect();
      for boundary in [
        16_384usize,
        16_393,
        32_768,
        32_786,
        wire.len().saturating_sub(32),
      ] {
        for off in boundary.saturating_sub(16)..=(boundary + 16).min(wire.len() - 1) {
          splits.push(off);
        }
      }
      for split in splits {
        let got = replay(*with_body, &[&wire[..split], &wire[split..]]);
        assert_eq!(got, whole, "case {idx} split {split}");
      }
    }

    // Octet by octet across all 12 answers (chunked to 64 for the 36 KB case to stay fast in debug).
    if wire.len() <= 512 {
      let singles: Vec<&[u8]> = wire.chunks(1).collect();
      assert_eq!(
        replay(*with_body, &singles),
        whole,
        "case {idx} byte-by-byte"
      );
    } else {
      let small_chunks: Vec<&[u8]> = wire.chunks(17).collect();
      assert_eq!(
        replay(*with_body, &small_chunks),
        whole,
        "case {idx} 17-byte chunks"
      );
    }
  }
}

// =========================================================================
// 10. items_come_before_events
// =========================================================================

#[test]
fn items_come_before_events() {
  let t0 = Instant::now();

  // 1. DATA + RST_STREAM(INTERNAL_ERROR) in one input -> Data before Failed.
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        get_head("https://a.example/order1"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    let sid = StreamId::new(1).expect("s1");
    peer.send_response_head(sid, "200", &[]);
    let h_wire = peer.take_tx();
    eng.receive(t0, &h_wire, |_| {}).expect("head");

    peer.send_data_chunk(sid, b"body-chunk", false).expect("d");
    peer.reset(sid, H2Error::InternalError);
    let combined = peer.take_tx();

    let mut order = Vec::new();
    eng
      .receive(t0, &combined, |item| match item {
        Inbound::Data(d) => {
          assert_eq!(d.key(), k);
          assert_eq!(d.payload(), b"body-chunk");
          order.push("Data");
        }
        Inbound::Failed(f) => {
          assert_eq!(f.key(), k);
          assert_eq!(f.fault().kind(), ErrorKind::Reset);
          order.push("Failed");
        }
        other => panic!("unexpected: {other:?}"),
      })
      .expect("recv");
    assert_eq!(order, vec!["Data", "Failed"]);
  }

  // 2. Whole answer + RST_STREAM(NO_ERROR) in one input -> Response, Data, Stopped.
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        post_head("https://a.example/order2"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    let sid = StreamId::new(1).expect("s1");
    peer.send_response(sid, "200", &[], b"done", None);
    peer.reset(sid, H2Error::NoError);
    let combined = peer.take_tx();

    let mut order = Vec::new();
    eng
      .receive(t0, &combined, |item| match item {
        Inbound::Response(r) => {
          assert_eq!(r.key(), k);
          order.push("Response");
        }
        Inbound::Data(d) => {
          assert_eq!(d.key(), k);
          assert_eq!(d.payload(), b"done");
          order.push("Data");
        }
        Inbound::Stopped(sk) => {
          assert_eq!(sk, k);
          order.push("Stopped");
        }
        other => panic!("unexpected: {other:?}"),
      })
      .expect("recv");
    assert_eq!(order, vec!["Response", "Data", "Stopped"]);
  }
}

// =========================================================================
// 11. what_goes_out_is_what_was_given (all 12 table rows)
// =========================================================================

#[test]
fn what_goes_out_is_what_was_given() {
  let t0 = Instant::now();
  let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
  let mut peer = Peer::with_limits(Limits::for_server().with_enable_connect_protocol(true));
  let mut exp = 0u64;
  let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

  let mut next_sid = 1u32;
  let mut send_and_decode = |head: RequestHead,
                             length: BodyLength,
                             end: bool,
                             settings: RequestSettings|
   -> Vec<peer::DecodedField> {
    let k = eng
      .request(t0, head, length, end, settings)
      .expect("request");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    let sid = StreamId::new(next_sid).expect("sid");
    next_sid += 2;
    let fields = peer.streams[&sid].headers.clone();
    eng.reset(t0, k, Reason::Cancel);
    eng.release(t0, k);
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    fields
  };

  let pairs = |fields: &[peer::DecodedField]| -> Vec<(Vec<u8>, Vec<u8>)> {
    fields
      .iter()
      .map(|f| (f.name.clone(), f.value.clone()))
      .collect()
  };

  // Row 1: GET, Accept: x, X-A: 1, accept: y, X-A: (empty), x-b with 0xE9.
  {
    let mut h = get_head("https://a.example/p?q=%2f");
    h.fields_mut().append("Accept", b"x").expect("f");
    h.fields_mut().append("X-A", b"1").expect("f");
    h.fields_mut().append("accept", b"y").expect("f");
    h.fields_mut().append("X-A", b"").expect("f");
    h.fields_mut().append("x-b", [0xE9]).expect("f");
    let got = send_and_decode(h, BodyLength::Exact(0), true, RequestSettings::default());
    assert_eq!(
      pairs(&got),
      vec![
        (b":method".to_vec(), b"GET".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"a.example".to_vec()),
        (b":path".to_vec(), b"/p?q=%2f".to_vec()),
        (b"accept".to_vec(), b"x".to_vec()),
        (b"x-a".to_vec(), b"1".to_vec()),
        (b"accept".to_vec(), b"y".to_vec()),
        (b"x-a".to_vec(), b"".to_vec()),
        (b"x-b".to_vec(), vec![0xE9]),
      ]
    );
  }

  // Row 2: POST, no body -> content-length 0.
  {
    let h = post_head("https://a.example/p?q=%2f");
    let got = send_and_decode(h, BodyLength::Exact(0), true, RequestSettings::default());
    assert_eq!(
      pairs(&got),
      vec![
        (b":method".to_vec(), b"POST".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"a.example".to_vec()),
        (b":path".to_vec(), b"/p?q=%2f".to_vec()),
        (b"content-length".to_vec(), b"0".to_vec()),
      ]
    );
  }

  // Row 3: DELETE, no body -> no content-length.
  {
    let h = Request::delete("https://a.example/p?q=%2f")
      .expect("del")
      .into_parts()
      .0;
    let got = send_and_decode(h, BodyLength::Exact(0), true, RequestSettings::default());
    assert_eq!(
      pairs(&got),
      vec![
        (b":method".to_vec(), b"DELETE".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"a.example".to_vec()),
        (b":path".to_vec(), b"/p?q=%2f".to_vec()),
      ]
    );
  }

  // Row 4: POST, Exact(5), expects 100, priority u=1, i.
  {
    let h = post_head("https://a.example/p?q=%2f");
    let settings = RequestSettings::default()
      .with_expects_continue(true)
      .with_priority(Priority::new(1, true).expect("p"));
    let got = send_and_decode(h, BodyLength::Exact(5), false, settings);
    assert_eq!(
      pairs(&got),
      vec![
        (b":method".to_vec(), b"POST".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"a.example".to_vec()),
        (b":path".to_vec(), b"/p?q=%2f".to_vec()),
        (b"content-length".to_vec(), b"5".to_vec()),
        (b"expect".to_vec(), b"100-continue".to_vec()),
        (b"priority".to_vec(), b"u=1, i".to_vec()),
      ]
    );
  }

  // Row 5: GET, a priority in settings, and a caller line `priority: u=7` -> caller's line wins.
  {
    let mut h = get_head("https://a.example/p?q=%2f");
    h.fields_mut().append("priority", b"u=7").expect("f");
    let settings = RequestSettings::default().with_priority(Priority::new(1, true).expect("p"));
    let got = send_and_decode(h, BodyLength::Exact(0), true, settings);
    assert_eq!(
      pairs(&got),
      vec![
        (b":method".to_vec(), b"GET".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"a.example".to_vec()),
        (b":path".to_vec(), b"/p?q=%2f".to_vec()),
        (b"priority".to_vec(), b"u=7".to_vec()),
      ]
    );
  }

  // Row 6: GET, `Host: b.example:1` -> `:authority b.example:1`, no `host`.
  {
    let mut h = get_head("https://a.example/p?q=%2f");
    h.fields_mut().append("Host", b"b.example:1").expect("f");
    let got = send_and_decode(h, BodyLength::Exact(0), true, RequestSettings::default());
    assert_eq!(
      pairs(&got),
      vec![
        (b":method".to_vec(), b"GET".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"b.example:1".to_vec()),
        (b":path".to_vec(), b"/p?q=%2f".to_vec()),
      ]
    );
  }

  // Row 7: extended CONNECT, `websocket`, `host: b.example`.
  {
    let mut h = make_head(
      b"CONNECT",
      b"https",
      b"a.example",
      b"/p?q=%2f",
      Some(b"websocket"),
    );
    h.fields_mut().append("host", b"b.example").expect("f");
    let got = send_and_decode(h, BodyLength::Unknown, false, RequestSettings::default());
    assert_eq!(
      pairs(&got),
      vec![
        (b":method".to_vec(), b"CONNECT".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"b.example".to_vec()),
        (b":path".to_vec(), b"/p?q=%2f".to_vec()),
        (b":protocol".to_vec(), b"websocket".to_vec()),
      ]
    );
  }

  // Row 8: connection-specific filtering (`connection: x-c`, `x-c: 1`, `keep-alive`, `proxy-connection`, `te: gzip`, `te: trailers`, `x-d: 1`).
  {
    let mut h = get_head("https://a.example/p?q=%2f");
    h.fields_mut().append("connection", b"x-c").expect("f");
    h.fields_mut().append("x-c", b"1").expect("f");
    h.fields_mut().append("keep-alive", b"1").expect("f");
    h.fields_mut().append("proxy-connection", b"1").expect("f");
    h.fields_mut().append("te", b"gzip").expect("f");
    h.fields_mut().append("te", b"trailers").expect("f");
    h.fields_mut().append("x-d", b"1").expect("f");
    let got = send_and_decode(h, BodyLength::Exact(0), true, RequestSettings::default());
    assert_eq!(
      pairs(&got),
      vec![
        (b":method".to_vec(), b"GET".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"a.example".to_vec()),
        (b":path".to_vec(), b"/p?q=%2f".to_vec()),
        (b"te".to_vec(), b"trailers".to_vec()),
        (b"x-d".to_vec(), b"1".to_vec()),
      ]
    );
  }

  // Row 9: sensitive field -> never indexed.
  {
    let mut h = get_head("https://a.example/p?q=%2f");
    h.fields_mut().mark_sensitive("x-key").expect("mark");
    h.fields_mut().append("x-key", b"k").expect("f");
    let got = send_and_decode(h, BodyLength::Exact(0), true, RequestSettings::default());
    assert_eq!(got.len(), 5);
    assert_eq!(got[4].name, b"x-key");
    assert_eq!(got[4].value, b"k");
    assert!(got[4].never_index);
  }

  // Row 10: reserved fields through `fields_mut` -> InvalidMessage, InvalidHead::Reserved, Unprocessed.
  for reserved in ["content-length", "transfer-encoding", "expect", "upgrade"] {
    let mut h = get_head("https://a.example/p?q=%2f");
    h.fields_mut().append(reserved, b"1").expect("f");
    let err = eng
      .request(
        t0,
        h,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect_err("reserved refused");
    assert_eq!(err.fault().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.fault().retry_class(), RetryClass::Unprocessed);
    assert_eq!(err.cause(), Some(&InvalidHead::Reserved));
    let (proto_err, _): (Error, _) = err.into_parts();
    assert_eq!(proto_err.kind(), ErrorKind::InvalidMessage);
  }

  // Row 11: two `host` lines; an empty one; one on plain CONNECT -> InvalidHead::Host.
  {
    let mut dup = get_head("https://a.example/p?q=%2f");
    dup.fields_mut().append("host", b"a.example").expect("f");
    dup.fields_mut().append("host", b"b.example").expect("f");
    let err = eng
      .request(
        t0,
        dup,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect_err("dup host");
    assert_eq!(err.cause(), Some(&InvalidHead::Host));

    let mut empty = get_head("https://a.example/p?q=%2f");
    empty.fields_mut().append("host", b"").expect("f");
    let err = eng
      .request(
        t0,
        empty,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect_err("empty host");
    assert_eq!(err.cause(), Some(&InvalidHead::Host));

    let mut plain_connect = make_head(b"CONNECT", b"https", b"a.example:443", b"", None);
    plain_connect
      .fields_mut()
      .append("host", b"a.example:443")
      .expect("f");
    let err = eng
      .request(
        t0,
        plain_connect,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect_err("plain connect host");
    assert_eq!(err.cause(), Some(&InvalidHead::Host));
  }

  // Row 12: protocol with GET -> InvalidHead::Protocol.
  {
    let proto_get = make_head(b"GET", b"https", b"a.example", b"/p?q=%2f", Some(b"ws"));
    let err = eng
      .request(
        t0,
        proto_get,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect_err("protocol on GET");
    assert_eq!(err.cause(), Some(&InvalidHead::Protocol));
  }
}

// =========================================================================
// 12. windows_are_whole_at_the_end (property)
// =========================================================================

#[derive(Clone, Debug)]
struct WinStreamPlan {
  body_len: usize,
  action: u8, // 0 = read all caught_up, 1 = read slowly, 2 = stop_reading, 3 = reset
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(32))]

  #[test]
  fn windows_are_whole_at_the_end(
    plans in prop::collection::vec(
      (prop_oneof![0usize..2048usize, 2048usize..90_000usize], 0u8..4u8)
        .prop_map(|(body_len, action)| WinStreamPlan { body_len, action }),
      1..=10
    )
  ) {
    let t0 = Instant::now();
    let conn_win = 512 * 1024u32;
    let stream_win = 64 * 1024u32;
    let max_stream_win = 256 * 1024u32;
    let opts = Options::client()
      .with_connection_window(conn_win)
      .with_stream_window(stream_win)
      .with_max_stream_window(max_stream_win);
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let mut keys = Vec::new();
    let mut sids = Vec::new();
    let mut unread: HashMap<StreamKey, usize> = HashMap::new();
    let mut stopped_or_reset: HashMap<StreamKey, bool> = HashMap::new();

    for (i, plan) in plans.iter().enumerate() {
      let k = eng
        .request(
          t0,
          get_head(&format!("https://a.example/w/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("req");
      keys.push(k);
      sids.push(StreamId::new((i as u32) * 2 + 1).expect("sid"));
      unread.insert(k, 0);
      stopped_or_reset.insert(k, false);
      let _ = plan.body_len;
    }
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    for (plan, &sid) in plans.iter().zip(&sids) {
      let body = vec![b'W'; plan.body_len];
      peer.send_response(sid, "200", &[], &body, None);
    }

    for _round in 0..80 {
      let srv = peer.take_tx();
      if !srv.is_empty() {
        eng
          .receive(t0, &srv, |item| {
            if let Inbound::Data(d) = item {
              *unread.entry(d.key()).or_default() += d.payload().len();
            }
          })
          .expect("recv");
      }

      for ((&k, &sid), plan) in keys.iter().zip(&sids).zip(&plans) {
        let u = unread[&k];
        if u > 0 && !stopped_or_reset[&k] {
          match plan.action {
            0 => {
              eng.consumed(t0, k, u, true);
              unread.insert(k, 0);
            }
            1 => {
              let half = (u / 2).max(1);
              eng.consumed(t0, k, half, half == u);
              unread.insert(k, u - half);
            }
            2 => {
              eng.stop_reading(t0, k);
              unread.insert(k, 0);
              stopped_or_reset.insert(k, true);
            }
            _ => {
              eng.reset(t0, k, Reason::Cancel);
              unread.insert(k, 0);
              stopped_or_reset.insert(k, true);
            }
          }
        }
        // Check server-observed stream send window never exceeds max_stream_win <= conn_win / 2.
        if let Some(sv) = peer.conn.stream(sid) {
          prop_assert!(sv.send_window_available() <= max_stream_win);
        }
      }

      let out = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
      if srv.is_empty() && out.is_empty() && unread.values().all(|&u| u == 0) {
        break;
      }
    }

    // Consume/release any remaining unread bytes and release every stream.
    for &k in &keys {
      let u = unread[&k];
      if u > 0 {
        eng.consumed(t0, k, u, true);
      }
      eng.release(t0, k);
    }
    for _ in 0..20 {
      let out = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
      let srv = peer.take_tx();
      if !srv.is_empty() {
        eng.receive(t0, &srv, |_| {}).expect("drain srv");
      }
      if out.is_empty() && srv.is_empty() {
        break;
      }
    }

    // At the end, unread is 0 and server's connection send window + client's pending update equals conn_win.
    prop_assert_eq!(eng.stats().unread(), 0);
    // Note: peer may hold sub-threshold pending credit in client core (< conn_win/4), so server
    // send window must be within (conn_win - conn_win/4)..=conn_win.
    let srv_conn_win = peer.conn.conn_send_window_available();
    prop_assert!(
      srv_conn_win >= conn_win - conn_win / 4 && srv_conn_win <= conn_win,
      "srv_conn_win={srv_conn_win}, expected in [{}..={conn_win}]",
      conn_win - conn_win / 4
    );
  }
}

// =========================================================================
// 13. a_window_grows_by_the_rule
// =========================================================================

#[test]
fn a_window_grows_by_the_rule() {
  let t0 = Instant::now();
  // Default client options: 1 MiB stream window, 8 MiB conn window, 4 MiB max_stream_window.
  let opts = Options::client();
  assert_eq!(opts.stream_window(), 1024 * 1024);
  assert_eq!(opts.connection_window(), 8 * 1024 * 1024);
  assert_eq!(opts.max_stream_window(), 4 * 1024 * 1024);

  let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
  let mut peer = Peer::new();
  let mut exp = 0u64;
  let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

  let k1 = eng
    .request(
      t0,
      get_head("https://a.example/grow"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k1");
  let k2 = eng
    .request(
      t0,
      get_head("https://a.example/lag"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k2");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  let s1 = StreamId::new(1).expect("s1");
  let s2 = StreamId::new(3).expect("s2");
  peer.send_response_head(s1, "200", &[]);
  peer.send_response_head(s2, "200", &[]);
  let hwire = peer.take_tx();
  eng.receive(t0, &hwire, |_| {}).expect("heads");

  let send_n = |peer: &mut Peer, eng: &mut Engine<Client, Bytes>, sid: StreamId, total: usize| {
    let chunk = vec![b'G'; 16_384];
    let mut left = total;
    while left > 0 {
      let n = left.min(chunk.len());
      let sent = peer.send_data_chunk(sid, &chunk[..n], false).expect("d");
      assert_eq!(sent, n);
      left -= n;
      let w = peer.take_tx();
      eng.receive(t0, &w, |_| {}).expect("recv");
    }
  };

  // Stream 1: 524,288 octets read by caught-up reader -> doubles 1 MiB -> 2 MiB!
  send_n(&mut peer, &mut eng, s1, 524_288);
  eng.consumed(t0, k1, 524_288, true);
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  assert_eq!(
    peer.conn.stream(s1).expect("s1").send_window_available(),
    2 * 1024 * 1024
  );

  // 1,048,576 more octets -> doubles 2 MiB -> 4 MiB!
  send_n(&mut peer, &mut eng, s1, 1_048_576);
  eng.consumed(t0, k1, 1_048_576, true);
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  assert_eq!(
    peer.conn.stream(s1).expect("s1").send_window_available(),
    4 * 1024 * 1024
  );

  // 2,097,152 more octets -> stays 4 MiB (at max_stream_window and half of 8 MiB conn window)!
  send_n(&mut peer, &mut eng, s1, 2_097_152);
  eng.consumed(t0, k1, 2_097_152, true);
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  assert_eq!(
    peer.conn.stream(s1).expect("s1").send_window_available(),
    4 * 1024 * 1024
  );

  // Stream 2: reader that lags behind (`caught_up = false`) NEVER grows!
  send_n(&mut peer, &mut eng, s2, 524_288);
  eng.consumed(t0, k2, 524_288, false);
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  assert_eq!(
    peer.conn.stream(s2).expect("s2").send_window_available(),
    1024 * 1024
  );
}

// =========================================================================
// 14. requests_wait_for_a_stream
// =========================================================================

#[test]
fn requests_wait_for_a_stream() {
  let t0 = Instant::now();

  // Part A: 200 requests, server limit 100 -> 10 -> 0 -> 100; verify lane, urgency, age order.
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::with_limits(Limits::for_server().with_max_concurrent_streams(100));
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    // Queue 200 requests: first 100 open immediately; next 100 wait in queue with varied
    // lane/urgency/age.
    let mut keys = Vec::new();
    for i in 0usize..200 {
      let mut settings = RequestSettings::default();
      if i >= 100 {
        if i == 150 {
          settings = settings
            .with_lane(Lane::Urgent)
            .with_priority(Priority::new(5, false).expect("p"));
        } else if i == 140 {
          settings = settings
            .with_lane(Lane::Urgent)
            .with_priority(Priority::new(2, false).expect("p"));
        } else if i == 130 || i == 131 {
          settings = settings.with_priority(Priority::new(0, false).expect("p"));
        }
      }
      let k = eng
        .request(
          t0,
          get_head(&format!("https://a.example/r/{i}")),
          BodyLength::Exact(0),
          true,
          settings,
        )
        .expect("req");
      keys.push(k);
    }
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 100);
    assert_eq!(eng.queued(), 100);

    // Lower server limit to 10; finish 95 streams so 5 remain open -> 5 more open in priority
    // order: 140 (Urgent u=2), 150 (Urgent u=5), 130 (Normal u=0 older), 131 (Normal u=0 younger),
    // 100 (Normal default u=3 oldest)!
    peer.update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(10)));
    for i in 0u32..95 {
      peer.send_response(
        StreamId::new(i * 2 + 1).expect("sid"),
        "200",
        &[],
        b"",
        None,
      );
    }
    let srv = peer.take_tx();
    eng.receive(t0, &srv, |_| {}).expect("recv 95");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 10);
    assert_eq!(eng.queued(), 95);

    let next_five_paths: Vec<String> = (100u32..105)
      .map(|n| {
        let sid = StreamId::new(n * 2 + 1).expect("sid");
        let v = &peer.streams[&sid]
          .headers
          .iter()
          .find(|f| f.name == b":path")
          .expect("p")
          .value;
        String::from_utf8(v.clone()).expect("utf8")
      })
      .collect();
    assert_eq!(
      next_five_paths,
      vec!["/r/140", "/r/150", "/r/130", "/r/131", "/r/100"]
    );

    // Lower server limit to 0; finish remaining 10 -> 0 open, 95 still queued.
    peer.update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(0)));
    for n in 95u32..105 {
      peer.send_response(
        StreamId::new(n * 2 + 1).expect("sid"),
        "200",
        &[],
        b"",
        None,
      );
    }
    let srv0 = peer.take_tx();
    eng.receive(t0, &srv0, |_| {}).expect("recv 0");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 0);
    assert_eq!(eng.queued(), 95);

    // Raise server limit back to 100 -> all 95 remaining open!
    peer.update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(100)));
    let srv100 = peer.take_tx();
    eng.receive(t0, &srv100, |_| {}).expect("recv 100");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 95);
    assert_eq!(eng.queued(), 0);
  }

  // Part B: `Options::max_concurrent_streams(7)` with server allowing 100 -> never more than 7.
  {
    let opts = Options::client().with_max_concurrent_streams(7);
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::with_limits(Limits::for_server().with_max_concurrent_streams(100));
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    for i in 0..20 {
      let _ = eng
        .request(
          t0,
          get_head(&format!("https://a.example/cap/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("req");
    }
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 7);
    assert_eq!(eng.queued(), 13);
    assert_eq!(eng.free_streams(), 0);
  }
}

// =========================================================================
// 15. a_refused_request_goes_when_a_stream_has_ended
// =========================================================================

#[test]
fn a_refused_request_goes_when_a_stream_has_ended() {
  let t0 = Instant::now();

  // Part A: server announces 100, really takes 50 (refuses above 50), 1s work, 300 requests ->
  // all 300 served and none refused twice!
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::with_limits(Limits::for_server().with_max_concurrent_streams(100));
    let mut exp = 0u64;
    let mut now = t0;
    let _ = handshake(&mut eng, &mut peer, now, &mut exp);

    let mut tries: BTreeMap<usize, usize> = BTreeMap::new();
    let mut key_to_id: HashMap<StreamKey, usize> = HashMap::new();
    let mut sid_to_finish: BTreeMap<StreamId, Instant> = BTreeMap::new();
    let mut served = 0usize;
    let mut handled_sids = std::collections::BTreeSet::new();

    for id in 0..300usize {
      let k = eng
        .request(
          now,
          get_head(&format!("https://a.example/job/{id}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("req");
      key_to_id.insert(k, id);
      tries.insert(id, 1);
    }

    for _ in 0..100 {
      let _ = flush_to_peer(&mut eng, &mut peer, now, &mut exp);

      // Process newly arrived requests on server: accept up to 50 running, refuse rest.
      let new_sids: Vec<StreamId> = peer
        .streams
        .iter()
        .filter(|&(sid, st)| st.headers_complete && !handled_sids.contains(sid))
        .map(|(&sid, _)| sid)
        .collect();
      for sid in new_sids {
        handled_sids.insert(sid);
        if sid_to_finish.len() < 50 {
          sid_to_finish.insert(sid, now + Duration::from_secs(1));
        } else {
          peer.reset(sid, H2Error::RefusedStream);
        }
      }

      // Complete any work whose 1 s has elapsed.
      let ready: Vec<StreamId> = sid_to_finish
        .iter()
        .filter(|&(_, end_t)| now >= *end_t)
        .map(|(&sid, _)| sid)
        .collect();
      for sid in ready {
        sid_to_finish.remove(&sid);
        peer.send_response(sid, "200", &[], b"ok", None);
      }

      let srv = peer.take_tx();
      let mut retries = Vec::new();
      let mut done_keys = Vec::new();
      if !srv.is_empty() {
        eng
          .receive(now, &srv, |item| match item {
            Inbound::Response(r) => {
              served += 1;
              done_keys.push(r.key());
            }
            Inbound::Failed(mut f) => {
              assert_eq!(f.fault().kind(), ErrorKind::Reset);
              assert_eq!(f.fault().code(), Some(Reason::RefusedStream));
              assert_eq!(f.fault().retry_class(), RetryClass::Unprocessed);
              let id = key_to_id[&f.key()];
              let t = tries.entry(id).or_default();
              *t += 1;
              assert!(*t <= 2, "request {id} was refused twice!");
              let head = f.take_head().expect("head returned");
              retries.push((id, head));
              done_keys.push(f.key());
            }
            _ => {}
          })
          .expect("recv");
      }
      for k in done_keys {
        eng.release(now, k);
      }
      for (id, head) in retries {
        let nk = eng
          .request(
            now,
            head,
            BodyLength::Exact(0),
            true,
            RequestSettings::default().with_after_refusal(true),
          )
          .expect("retry");
        key_to_id.insert(nk, id);
      }

      if served == 300 {
        break;
      }
      // Advance to next work completion if server has nothing ready yet.
      if peer.tx_buf.is_empty() && eng.outbound().is_empty() && !sid_to_finish.is_empty() {
        now += Duration::from_secs(1);
      }
    }
    assert_eq!(served, 300);
  }

  // Part B: 50 waiting with `after_refusal`:
  // - 1 non-refused end -> 1 goes;
  // - 1 refused end -> 0 go;
  // - 0 open -> all remaining go.
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::with_limits(Limits::for_server().with_max_concurrent_streams(100));
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    // Open 2 initial streams (1 and 3).
    let _a = eng
      .request(
        t0,
        get_head("https://a.example/open1"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("a");
    let _b = eng
      .request(
        t0,
        get_head("https://a.example/open2"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("b");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 2);

    // Queue 50 retries with `after_refusal`. None may open while streams 1 and 3 are open.
    for i in 0..50 {
      let _ = eng
        .request(
          t0,
          get_head(&format!("https://a.example/wait/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default().with_after_refusal(true),
        )
        .expect("retry");
    }
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 2);
    assert_eq!(eng.queued(), 50);

    // End stream 1 cleanly -> EXACTLY 1 waiting retry goes!
    peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"", None);
    let r1 = peer.take_tx();
    eng.receive(t0, &r1, |_| {}).expect("r1");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 2); // stream 3 + 1 newly opened retry (stream 5)
    assert_eq!(eng.queued(), 49);

    // End stream 3 with REFUSED_STREAM -> 0 waiting retries go!
    peer.reset(StreamId::new(3).expect("s3"), H2Error::RefusedStream);
    let r3 = peer.take_tx();
    eng.receive(t0, &r3, |_| {}).expect("r3");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 1); // only stream 5 remains open
    assert_eq!(eng.queued(), 49);

    // End stream 5 cleanly -> 1 waiting retry goes (stream 7), keeping concurrency at 1.
    peer.send_response(StreamId::new(5).expect("s5"), "200", &[], b"", None);
    let r5 = peer.take_tx();
    eng.receive(t0, &r5, |_| {}).expect("r5");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 1);
    assert_eq!(eng.queued(), 48);

    // End stream 7 with REFUSED_STREAM -> 0 streams open and nothing released -> ALL 48 go!
    peer.reset(StreamId::new(7).expect("s7"), H2Error::RefusedStream);
    let r7 = peer.take_tx();
    eng.receive(t0, &r7, |_| {}).expect("r7");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 48);
    assert_eq!(eng.queued(), 0);
  }

  // Part C: idle connection (0 streams open):
  // - submitting one-by-one opens the first immediately; subsequent ones wait behind it;
  // - multiple `after_refusal` requests already queued at 0 open all open together once allowed.
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::with_limits(Limits::for_server().with_max_concurrent_streams(100));
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    for i in 0..10 {
      let _ = eng
        .request(
          t0,
          get_head(&format!("https://a.example/idle-retry/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default().with_after_refusal(true),
        )
        .expect("idle retry");
    }
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 1);
    assert_eq!(eng.queued(), 9);
  }
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::with_limits(Limits::for_server().with_max_concurrent_streams(100));
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    peer.update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(0)));
    let srv0 = peer.take_tx();
    eng.receive(t0, &srv0, |_| {}).expect("recv 0");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    for i in 0..10 {
      let _ = eng
        .request(
          t0,
          get_head(&format!("https://a.example/queued-zero/{i}")),
          BodyLength::Exact(0),
          true,
          RequestSettings::default().with_after_refusal(true),
        )
        .expect("queued zero");
    }
    assert_eq!(eng.stats().open(), 0);
    assert_eq!(eng.queued(), 10);

    peer.update_settings(SettingsUpdate::new().with_max_concurrent_streams(Some(100)));
    let srv100 = peer.take_tx();
    eng.receive(t0, &srv100, |_| {}).expect("recv 100");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().open(), 10);
    assert_eq!(eng.queued(), 0);
  }
}

// =========================================================================
// 16. a_goaway_sorts_the_streams
// =========================================================================

#[test]
fn a_goaway_sorts_the_streams() {
  let t0 = Instant::now();

  for (code, expected_kind) in [
    (H2Error::NoError, ErrorKind::Closed),
    (H2Error::Http11Required, ErrorKind::OtherVersion),
  ] {
    // Middle last_stream_id, second lower GOAWAY, queue, and late request.
    {
      let opts = Options::client().with_max_concurrent_streams(5);
      let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

      let mut keys = Vec::new();
      for i in 0..7 {
        keys.push(
          eng
            .request(
              t0,
              get_head(&format!("https://a.example/g/{i}")),
              BodyLength::Exact(0),
              true,
              RequestSettings::default(),
            )
            .expect("req"),
        );
      }
      let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
      // Streams 1, 3, 5, 7, 9 are open; keys[5], keys[6] are queued.
      assert_eq!(eng.stats().open(), 5);
      assert_eq!(eng.queued(), 2);

      // First GOAWAY with last_stream_id = 5: keys[3] (s7), keys[4] (s9), keys[5], keys[6] fail.
      let mut failed: HashMap<StreamKey, Fault> = HashMap::new();
      eng
        .receive(
          t0,
          &raw_goaway(StreamId::new(5).expect("s5"), code),
          |item| {
            if let Inbound::Failed(f) = item {
              failed.insert(f.key(), f.fault());
            }
          },
        )
        .expect("ga1");
      assert_eq!(eng.stage(), Stage::Draining);
      assert!(!eng.is_open());
      for idx in [3, 4, 5, 6] {
        let f = failed[&keys[idx]];
        assert_eq!(f.kind(), expected_kind);
        assert_eq!(f.retry_class(), RetryClass::Unprocessed);
        assert_eq!(f.code(), Some(code));
      }
      for idx in [0, 1, 2] {
        assert!(!failed.contains_key(&keys[idx]));
      }

      // Late request after GOAWAY fails with same kind, Unprocessed, and peer's code.
      let late_err = eng
        .request(
          t0,
          get_head("https://a.example/late"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect_err("late refused");
      assert_eq!(late_err.fault().kind(), expected_kind);
      assert_eq!(late_err.fault().retry_class(), RetryClass::Unprocessed);
      assert_eq!(late_err.fault().code(), Some(code));

      // Second lower GOAWAY with last_stream_id = 1: keys[1] (s3) and keys[2] (s5) fail.
      eng
        .receive(
          t0,
          &raw_goaway(StreamId::new(1).expect("s1"), code),
          |item| {
            if let Inbound::Failed(f) = item {
              failed.insert(f.key(), f.fault());
            }
          },
        )
        .expect("ga2");
      for idx in [1, 2] {
        let f = failed[&keys[idx]];
        assert_eq!(f.kind(), expected_kind);
        assert_eq!(f.retry_class(), RetryClass::Unprocessed);
        assert_eq!(f.code(), Some(code));
      }
      assert!(!failed.contains_key(&keys[0]));

      // Stream 1 still completes cleanly.
      peer.send_response(StreamId::new(1).expect("s1"), "200", &[], b"survived", None);
      let r1 = peer.take_tx();
      let mut got_resp = false;
      eng
        .receive(t0, &r1, |item| {
          if let Inbound::Response(r) = item
            && r.key() == keys[0]
          {
            got_resp = true;
          }
        })
        .expect("s1 resp");
      assert!(got_resp);
    }

    // last_stream_id = 0 -> every open stream fails Unprocessed.
    {
      let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let _ = handshake(&mut eng, &mut peer, t0, &mut exp);
      let k = eng
        .request(
          t0,
          get_head("https://a.example/zero"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k");
      let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
      let mut got = None;
      eng
        .receive(t0, &raw_goaway(StreamId::ZERO, code), |item| {
          if let Inbound::Failed(f) = item
            && f.key() == k
          {
            got = Some(f.fault());
          }
        })
        .expect("ga0");
      let f = got.expect("k failed");
      assert_eq!(f.kind(), expected_kind);
      assert_eq!(f.retry_class(), RetryClass::Unprocessed);
      assert_eq!(f.code(), Some(code));
    }

    // last_stream_id = 2^31 - 1 -> no open stream fails, only queued + late requests.
    {
      let opts = Options::client().with_max_concurrent_streams(1);
      let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
      let mut peer = Peer::new();
      let mut exp = 0u64;
      let _ = handshake(&mut eng, &mut peer, t0, &mut exp);
      let k1 = eng
        .request(
          t0,
          get_head("https://a.example/max1"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k1");
      let k2 = eng
        .request(
          t0,
          get_head("https://a.example/max2"),
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k2");
      let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
      let mut failed = Vec::new();
      eng
        .receive(
          t0,
          &raw_goaway(StreamId::from_wire(MAX_STREAM_ID), code),
          |item| {
            if let Inbound::Failed(f) = item {
              failed.push((f.key(), f.fault()));
            }
          },
        )
        .expect("ga max");
      assert_eq!(failed.len(), 1);
      assert_eq!(failed[0].0, k2);
      assert_eq!(failed[0].1.kind(), expected_kind);
      assert_eq!(failed[0].1.retry_class(), RetryClass::Unprocessed);
      assert_eq!(failed[0].1.code(), Some(code));
      assert_ne!(failed[0].0, k1);
    }
  }
}

// =========================================================================
// 17. a_bodys_end_and_its_trailers
// =========================================================================

#[test]
fn a_bodys_end_and_its_trailers() {
  let t0 = Instant::now();
  let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
  let mut peer = Peer::new();
  let mut exp = 0u64;
  let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

  // 1. `finish` before sending any chunk: subsequent `send` says Gone, empty DATA(END_STREAM) goes.
  let k1 = eng
    .request(
      t0,
      post_head("https://a.example/before"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k1");
  eng.finish(t0, k1, None).expect("finish");
  assert_eq!(
    eng.send(t0, k1, Bytes::from(b"late".to_vec())),
    Err(SendRefused::Gone)
  );
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  let s1 = &peer.streams[&StreamId::new(1).expect("s1")];
  assert!(s1.end_stream);
  assert!(s1.data.is_empty());

  // 2. `finish` with last chunk -> single DATA frame with END_STREAM.
  let k2 = eng
    .request(
      t0,
      post_head("https://a.example/with"),
      BodyLength::Exact(5),
      false,
      RequestSettings::default(),
    )
    .expect("k2");
  let _ = eng.send(t0, k2, Bytes::from(b"hello".to_vec())).expect("s");
  eng.finish(t0, k2, None).expect("f");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  let s3 = &peer.streams[&StreamId::new(3).expect("s3")];
  assert!(s3.end_stream);
  assert_eq!(s3.data, b"hello");

  // 3. `finish` after last chunk has already been framed -> empty DATA(END_STREAM) behind it.
  let k3 = eng
    .request(
      t0,
      post_head("https://a.example/after"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k3");
  let _ = eng.send(t0, k3, Bytes::from(b"chunk".to_vec())).expect("s");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  assert!(!peer.streams[&StreamId::new(5).expect("s5")].end_stream);
  eng.finish(t0, k3, None).expect("f");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  let s5 = &peer.streams[&StreamId::new(5).expect("s5")];
  assert!(s5.end_stream);
  assert_eq!(s5.data, b"chunk");

  // 4. Empty body with trailers (and connection-specific fields stripped from trailers).
  let k4 = eng
    .request(
      t0,
      post_head("https://a.example/empty-tr"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k4");
  let mut tr = Fields::new();
  tr.append("connection", b"x-drop").expect("f");
  tr.append("x-drop", b"no").expect("f");
  tr.append("te", b"trailers").expect("f");
  tr.append("x-keep", b"yes").expect("f");
  eng.finish(t0, k4, Some(tr)).expect("f");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  let s7 = &peer.streams[&StreamId::new(7).expect("s7")];
  assert!(s7.end_stream);
  assert!(s7.trailers_complete);
  assert!(s7.data.is_empty());
  assert_eq!(s7.trailers.len(), 1);
  assert_eq!(s7.trailers[0].name, b"x-keep");
  assert_eq!(s7.trailers[0].value, b"yes");

  // 5. Trailers that the core refuses (`content-length` in trailers) -> InvalidMessage, Unknown,
  //    CANCEL, InvalidHead::Core.
  let k5 = eng
    .request(
      t0,
      post_head("https://a.example/bad-tr"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k5");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  let mut bad_tr = Fields::new();
  bad_tr.append("content-length", b"0").expect("f");
  eng.finish(t0, k5, Some(bad_tr)).expect("f");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

  assert!(eng.deadline().is_some_and(|d| d <= t0));
  let mut got = None;
  eng
    .handle_deadline(t0, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == k5
      {
        got = Some((f.fault(), f.cause().cloned()));
      }
    })
    .expect("dl");
  let (fault, cause) = got.expect("k5 failed");
  assert_eq!(fault.kind(), ErrorKind::InvalidMessage);
  assert_eq!(fault.retry_class(), RetryClass::Unknown);
  assert!(matches!(cause, Some(InvalidHead::Core(_))));
  assert_eq!(
    peer.streams[&StreamId::new(9).expect("s9")].reset_code,
    Some(H2Error::Cancel)
  );
}

// =========================================================================
// 18. a_body_of_the_wrong_length
// =========================================================================

#[test]
fn a_body_of_the_wrong_length() {
  let t0 = Instant::now();

  for case in 0..4 {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        post_head("https://a.example/cl5"),
        BodyLength::Exact(5),
        false,
        RequestSettings::default(),
      )
      .expect("k");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    match case {
      // 1 octet more (6 instead of 5).
      0 => {
        let _ = eng.send(t0, k, Bytes::from(b"123456".to_vec())).expect("s");
      }
      // 1 octet less (4 instead of 5).
      1 => {
        let _ = eng.send(t0, k, Bytes::from(b"1234".to_vec())).expect("s");
        eng.finish(t0, k, None).expect("f");
      }
      // None at all (0 instead of 5).
      2 => {
        eng.finish(t0, k, None).expect("f");
      }
      // Short with trailers behind it.
      _ => {
        let _ = eng.send(t0, k, Bytes::from(b"1234".to_vec())).expect("s");
        let mut tr = Fields::new();
        tr.append("x-tr", b"1").expect("tr");
        eng.finish(t0, k, Some(tr)).expect("f");
      }
    }

    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert!(
      eng.deadline().is_some_and(|d| d <= t0),
      "case {case}: deadline must have passed at once"
    );

    let mut got = None;
    eng
      .handle_deadline(t0, |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k
        {
          got = Some(f.fault());
        }
      })
      .expect("dl");
    let fault = got.expect("body source failure");
    assert_eq!(fault.kind(), ErrorKind::BodySource, "case {case}");
    assert_eq!(fault.retry_class(), RetryClass::Unknown, "case {case}");
    assert_eq!(
      peer.streams[&StreamId::new(1).expect("s1")].reset_code,
      Some(H2Error::Cancel),
      "case {case}: CANCEL must go out"
    );
  }
}

// =========================================================================
// 19. hungry_streams_are_named_once
// =========================================================================

#[test]
fn hungry_streams_are_named_once() {
  let t0 = Instant::now();
  let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
  let mut peer = Peer::new();
  let mut exp = 0u64;
  let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

  let k = eng
    .request(
      t0,
      post_head("https://a.example/hungry"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

  // Under 32 KiB -> `send` says true, `next_hungry` says None.
  assert!(
    eng
      .send(t0, k, Bytes::from(vec![b'a'; 16_000]))
      .expect("s1")
  );
  assert_eq!(eng.next_hungry(), None);

  // Cross 32 KiB -> `send` says false.
  assert!(
    !eng
      .send(t0, k, Bytes::from(vec![b'b'; 20_000]))
      .expect("s2")
  );
  assert_eq!(eng.next_hungry(), None);

  // Flush below 32 KiB -> `next_hungry` names `k` ONCE.
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  assert_eq!(eng.next_hungry(), Some(k));
  assert_eq!(eng.next_hungry(), None);

  // Push small chunk (stays < 32 KiB) and flush -> still None.
  assert!(
    eng
      .send(t0, k, Bytes::from(vec![b'c'; 10_000]))
      .expect("s3")
  );
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  assert_eq!(eng.next_hungry(), None);

  // Cross 32 KiB again -> `send` says false; flush -> `next_hungry` names `k` a second time, once.
  assert!(
    !eng
      .send(t0, k, Bytes::from(vec![b'd'; 40_000]))
      .expect("s4")
  );
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  assert_eq!(eng.next_hungry(), Some(k));
  assert_eq!(eng.next_hungry(), None);
}

// =========================================================================
// 20. a_head_and_its_body_leave_together
// =========================================================================

#[test]
fn a_head_and_its_body_leave_together() {
  let t0 = Instant::now();

  for count in [1usize, 16] {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    for i in 0..count {
      let k = eng
        .request(
          t0,
          post_head(&format!("https://a.example/together/{i}")),
          BodyLength::Exact(400),
          false,
          RequestSettings::default(),
        )
        .expect("req");
      let _ = eng.send(t0, k, Bytes::from(vec![b'T'; 400])).expect("s");
      eng.finish(t0, k, None).expect("f");
    }
    eng.fill(t0);

    // ONE batch must carry ALL HEADERS and DATA(END_STREAM) frames together!
    let batch = take_all(&mut eng, t0, &mut exp);
    assert!(eng.outbound().is_empty());
    peer.feed(&batch).expect("feed single batch");
    for i in 0..count {
      let sid = StreamId::new((i as u32) * 2 + 1).expect("sid");
      let st = &peer.streams[&sid];
      assert!(st.headers_complete, "stream {i} missing headers");
      assert!(st.end_stream, "stream {i} missing END_STREAM");
      assert_eq!(st.data.len(), 400, "stream {i} body len");
    }
  }
}

// =========================================================================
// 21. never_more_than_one_burst_ahead
// =========================================================================

#[test]
fn never_more_than_one_burst_ahead() {
  let t0 = Instant::now();
  let burst = 64 * 1024usize;
  let mut eng =
    Engine::<Client, Bytes>::new(&Options::client().with_write_burst(burst), t0).expect("eng");
  let mut peer = Peer::with_limits(
    Limits::for_server()
      .with_initial_window_size(1024 * 1024)
      .expect("w")
      .with_connection_window_size(2 * 1024 * 1024)
      .expect("cw"),
  );
  let mut exp = 0u64;
  let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

  let k = eng
    .request(
      t0,
      post_head("https://a.example/burst"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k");
  let _ = eng
    .send(t0, k, Bytes::from(vec![b'B'; 400_000]))
    .expect("s");
  eng.fill(t0);
  let first_batch_len = eng.outbound().len();
  assert!(first_batch_len > 0 && first_batch_len <= burst);

  // 1,000 calls of `fill` with new chunks and requests in between: NO more DATA added!
  for i in 0..1_000 {
    if i % 100 == 0 {
      let _ = eng.send(t0, k, Bytes::from(vec![b'C'; 256]));
    }
    if i == 500 {
      let _ = eng.request(
        t0,
        get_head("https://a.example/extra"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      );
    }
    eng.fill(t0);
    assert!(
      eng.outbound().len() <= burst,
      "step {i}: outbound grew past burst: {}",
      eng.outbound().len()
    );
  }

  // Half of the burst is taken and exposed: the queued `/extra` HEADERS frame may enter, while
  // STILL no new DATA is added because `data_end > out.taken()`.
  let half = first_batch_len / 2;
  let before_half = eng.outbound().len();
  eng.taken(half).expect("half");
  exp += half as u64;
  eng.written(t0, exp, exp);
  eng.fill(t0);
  let after_half = read_out(&eng);
  let added = &after_half[before_half - half..];
  assert!(added.len() >= FRAME_HEADER_LEN);
  let hdr = decode_header(&added[..FRAME_HEADER_LEN]).expect("extra hdr");
  assert_eq!(hdr.frame_type(), FrameType::Headers);
  assert_eq!(hdr.stream_id(), StreamId::new(3).expect("s3"));
  assert_eq!(FRAME_HEADER_LEN + hdr.length() as usize, added.len());

  // Take another slice while `data_end > out.taken()`: 0 bytes added.
  let step = 1_000usize;
  eng.taken(step).expect("step");
  exp += step as u64;
  eng.written(t0, exp, exp);
  eng.fill(t0);
  assert_eq!(eng.outbound().len(), after_half.len() - step);

  // Take the rest, but do NOT expose yet: STILL no new DATA added!
  let rem = eng.outbound().len();
  eng.taken(rem).expect("rem");
  eng.written(t0, exp, exp);
  eng.fill(t0);
  assert!(eng.outbound().is_empty());

  // Now expose all of it: next burst of DATA goes in!
  exp += rem as u64;
  eng.written(t0, exp, exp);
  eng.fill(t0);
  assert!(!eng.outbound().is_empty() && eng.outbound().len() <= burst);
}

// =========================================================================
// 22. frames_end_where_records_end
// =========================================================================

#[test]
fn frames_end_where_records_end() {
  let t0 = Instant::now();
  let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
  let mut peer = Peer::with_limits(
    Limits::for_server()
      .with_initial_window_size(1024 * 1024)
      .expect("sw")
      .with_connection_window_size(2 * 1024 * 1024)
      .expect("cw"),
  );
  let mut exp = 0u64;
  let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

  eng.set_record_size(NonZeroUsize::new(16_367));

  let k = eng
    .request(
      t0,
      post_head("https://a.example/rec"),
      BodyLength::Exact(500_000),
      false,
      RequestSettings::default(),
    )
    .expect("k");
  let h = eng.outbound().len();
  assert!(h > 0 && h < 1_000);

  let _ = eng
    .send(t0, k, Bytes::from(vec![b'Z'; 500_000]))
    .expect("s");
  eng.finish(t0, k, None).expect("f");

  let mut wire = Vec::new();
  loop {
    eng.fill(t0);
    let batch = take_all(&mut eng, t0, &mut exp);
    if batch.is_empty() {
      break;
    }
    wire.extend_from_slice(&batch);
  }

  // Parse all frames from `wire` and extract DATA payload lengths.
  let mut data_lens = Vec::new();
  let mut pos = 0usize;
  let mut last_end_stream = false;
  while pos < wire.len() {
    let hdr = decode_header(&wire[pos..pos + FRAME_HEADER_LEN]).expect("hdr");
    let plen = hdr.length() as usize;
    if hdr.frame_type() == FrameType::Data {
      data_lens.push(plen);
      last_end_stream = hdr.flags().contains(Flags::END_STREAM);
    }
    pos += FRAME_HEADER_LEN + plen;
  }

  assert_eq!(data_lens.len(), 31);
  assert_eq!(data_lens[0], 16_358 - h);
  for &len in &data_lens[1..30] {
    assert_eq!(len, 16_358);
  }
  assert_eq!(data_lens[30], 9_260 + h);
  assert!(last_end_stream);
}

// =========================================================================
// 23. a_reset_that_waits
// =========================================================================

#[test]
fn a_reset_that_waits() {
  let t0 = Instant::now();
  let burst = 16_384usize;

  // Subcase 1: batch full, body request reset, peer answers in full with END_STREAM ->
  // RST_STREAM(CANCEL) STILL goes out, server slot is free again, next request gets it!
  {
    let mut eng =
      Engine::<Client, Bytes>::new(&Options::client().with_write_burst(burst), t0).expect("eng");
    let mut peer = Peer::with_limits(Limits::for_server().with_max_concurrent_streams(2));
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k1 = eng
      .request(
        t0,
        post_head("https://a.example/rst-wait"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k1");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    let sid1 = StreamId::new(1).expect("s1");

    // Fill the batch with a second stream (`filler`) so `k1`'s reset has to wait.
    let filler = eng
      .request(
        t0,
        post_head("https://a.example/fill"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("filler");
    let _ = eng
      .send(t0, filler, Bytes::from(vec![b'F'; burst + 4_096]))
      .expect("send");
    eng.fill(t0);
    // Top up to exact burst by letting `out.len()` reach burst (note `k1` is already open,
    // `filler` is stream 3 so both server slots are occupied!).
    assert!(eng.outbound().len() >= burst - 1_024);

    // Ensure `out.len() == burst` so `reset` cannot flush yet.
    assert_eq!(eng.outbound().len(), burst);
    eng.reset(t0, k1, Reason::Cancel);
    // Peer answers in full with END_STREAM on stream 1 while batch is full.
    peer.send_response(sid1, "200", &[], b"full-answer", None);
    let resp = peer.take_tx();
    let mut saw_any_k1 = false;
    eng
      .receive(t0, &resp, |item| match item {
        Inbound::Response(r) if r.key() == k1 => saw_any_k1 = true,
        Inbound::Data(d) if d.key() == k1 => saw_any_k1 = true,
        Inbound::Failed(f) if f.key() == k1 => saw_any_k1 = true,
        _ => {}
      })
      .expect("recv");
    assert!(!saw_any_k1);
    assert!(peer.streams[&sid1].reset_code.is_none());

    // Now drain the batch -> RST_STREAM(CANCEL) goes out for stream 1!
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(peer.streams[&sid1].reset_code, Some(H2Error::Cancel));
    assert_eq!(peer.conn.active_peer_streams(), 1); // only filler (stream 3) open

    // Next request immediately gets the freed server slot!
    let k_next = eng
      .request(
        t0,
        get_head("https://a.example/next"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("next");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert!(peer.streams[&StreamId::new(5).expect("s5")].headers_complete);
    eng.release(t0, k1);
    eng.release(t0, k_next);
  }

  // Subcase 2: batch truly >= write_burst; request reset; peer resets -> NO RST_STREAM goes out.
  {
    let mut eng =
      Engine::<Client, Bytes>::new(&Options::client().with_write_burst(burst), t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        post_head("https://a.example/peer-rst"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    let _filler = fill_batch_full(&mut eng, t0, burst);

    eng.reset(t0, k, Reason::Cancel);
    peer.reset(StreamId::new(1).expect("s1"), H2Error::InternalError);
    let prst = peer.take_tx();
    eng.receive(t0, &prst, |_| {}).expect("peer rst");

    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    let client_rsts_for_s1 = peer
      .events
      .iter()
      .filter(|e| matches!(e, h2_proto::Event::RstStream(r) if r.stream_id() == StreamId::new(1).expect("s1")))
      .count();
    assert_eq!(client_rsts_for_s1, 0);
  }

  // Subcase 3 & 4: batch full, request reset, peer sends head, DATA, trailers, WINDOW_UPDATE ->
  // nothing delivered, connection window whole at the end.
  {
    let conn_win = 256 * 1024u32;
    let opts = Options::client()
      .with_write_burst(burst)
      .with_connection_window(conn_win)
      .with_stream_window(64 * 1024)
      .with_max_stream_window(128 * 1024);
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        post_head("https://a.example/late-frames"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    let _filler = fill_batch_full(&mut eng, t0, burst);
    eng.reset(t0, k, Reason::Cancel);

    let sid = StreamId::new(1).expect("s1");
    let data_32k = vec![b'D'; 32_768];
    peer.send_response_head(sid, "200", &[("x-a", "1")]);
    peer.send_data_chunk(sid, &data_32k, false).expect("d");
    peer.send_trailers(sid, &[("x-tr", "1")]);
    let mut wire = peer.take_tx();
    wire.extend_from_slice(&raw_window_update(sid, 10_000));

    let mut delivered = 0usize;
    eng
      .receive(t0, &wire, |_| delivered += 1)
      .expect("recv late frames");
    assert_eq!(delivered, 0);

    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert_eq!(eng.stats().unread(), 0);
    // Connection window stays whole (discarded 32 KiB returned to conn window).
    assert!(peer.conn.conn_send_window_available() >= conn_win - conn_win / 4);
  }
}

// =========================================================================
// 24. the_newest_priority_goes
// =========================================================================

#[test]
fn the_newest_priority_goes() {
  let t0 = Instant::now();
  let burst = 16_384usize;
  let mut eng =
    Engine::<Client, Bytes>::new(&Options::client().with_write_burst(burst), t0).expect("eng");
  let mut peer = Peer::new();
  let mut exp = 0u64;
  let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

  // Stream 1: open, fill batch, call set_priority 10 times -> ONE PRIORITY_UPDATE with last value.
  let k1 = eng
    .request(
      t0,
      post_head("https://a.example/p1"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k1");
  let k2 = eng
    .request(
      t0,
      post_head("https://a.example/p2"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .expect("k2");
  let _filler = fill_batch_full(&mut eng, t0, burst);

  for i in 0u8..10 {
    let p = Priority::new(i % 8, i % 2 == 1).expect("p");
    eng.set_priority(k1, p);
    eng.set_priority(k2, p);
  }
  // Reset k2 before draining -> no PRIORITY_UPDATE for k2.
  eng.reset(t0, k2, Reason::Cancel);

  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  let p1 = &peer.streams[&StreamId::new(1).expect("s1")].priorities;
  assert_eq!(p1.len(), 1);
  assert_eq!(p1[0].urgency(), 1); // 9 % 8 == 1
  assert!(p1[0].incremental()); // 9 % 2 == 1

  let p2 = &peer.streams[&StreamId::new(3).expect("s3")].priorities;
  assert!(p2.is_empty());
}

// =========================================================================
// 25. some_credit_does_not_wait
// =========================================================================

#[test]
fn some_credit_does_not_wait() {
  let t0 = Instant::now();
  let burst = 16_384usize;
  let conn_win = 128 * 1024u32;
  let opts = Options::client()
    .with_write_burst(burst)
    .with_connection_window(conn_win)
    .with_stream_window(64 * 1024)
    .with_max_stream_window(64 * 1024);
  let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
  let mut peer = Peer::new();
  let mut exp = 0u64;
  let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

  // Open 3 streams: s1 (ended body), s2 (discarded body), s3 (ongoing body).
  let k1 = eng
    .request(
      t0,
      get_head("https://a.example/ended"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k1");
  let k2 = eng
    .request(
      t0,
      get_head("https://a.example/discarded"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k2");
  let k3 = eng
    .request(
      t0,
      get_head("https://a.example/ongoing"),
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("k3");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

  // Send 32 KiB on each stream (conn update threshold is 32 KiB).
  // s1 ends with END_STREAM; s2 and s3 stay open.
  let body = vec![b'C'; 32_768];
  peer.send_response(StreamId::new(1).expect("s1"), "200", &[], &body, None);
  peer.send_response_head(StreamId::new(3).expect("s2"), "200", &[]);
  peer
    .send_data_chunk(StreamId::new(3).expect("s2"), &body[..16_384], false)
    .expect("d");
  peer
    .send_data_chunk(StreamId::new(3).expect("s2"), &body[16_384..], false)
    .expect("d");
  peer.send_response_head(StreamId::new(5).expect("s3"), "200", &[]);
  peer
    .send_data_chunk(StreamId::new(5).expect("s3"), &body[..16_384], false)
    .expect("d");
  peer
    .send_data_chunk(StreamId::new(5).expect("s3"), &body[16_384..], false)
    .expect("d");
  let srv = peer.take_tx();
  eng.receive(t0, &srv, |_| {}).expect("recv 3 bodies");
  assert_eq!(eng.stats().unread(), 3 * 32_768);

  // Now fill the batch so `settle` cannot run.
  let _filler = fill_batch_full(&mut eng, t0, burst);

  // Consume k1 (ended), stop_reading k2 (discarded), consume k3 (ongoing).
  let conn_win_before = peer.conn.conn_send_window_available();
  eng.consumed(t0, k1, 32_768, true);
  eng.stop_reading(t0, k2);
  eng.consumed(t0, k3, 32_768, true);
  assert_eq!(eng.stats().unread(), 0);

  // Release k1 (ended -> slot gone immediately) and k2.
  eng.release(t0, k1);
  // Drain ONLY what is already in `out` plus what was queued in `core` BEFORE `k3`'s credit settles?
  // When batch drains, verify k1 + k2's connection WINDOW_UPDATEs were already queued in `core`
  // (ahead of `settle_one_owing` for k3!), and k3's stream WINDOW_UPDATE arrives only after batch
  // drains.
  let first_batch = take_all(&mut eng, t0, &mut exp);
  peer.feed(&first_batch).expect("feed first batch");
  // Wait: `taken` ran `settle(None)` which drained `core.tx` (containing k1 + k2's conn WUs)
  // AND then ran `settle_one_owing(k3)`! So let's check both stream and connection windows!
  let second_batch = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  assert!(!second_batch.is_empty());
  assert!(peer.conn.conn_send_window_available() > conn_win_before);
  // Stream 3 (k2, discarded) got NO stream window update (still 32 KiB left of 64 KiB).
  assert_eq!(
    peer
      .conn
      .stream(StreamId::new(3).expect("s2"))
      .expect("s2")
      .send_window_available(),
    32_768
  );
  // Stream 5 (k3, ongoing) got its stream window update after batch drained (back to 64 KiB).
  assert_eq!(
    peer
      .conn
      .stream(StreamId::new(5).expect("s3"))
      .expect("s3")
      .send_window_available(),
    64 * 1024
  );
}

// =========================================================================
// 26. limits_of_an_answer
// =========================================================================

#[test]
fn limits_of_an_answer() {
  let t0 = Instant::now();

  // 1. `max_body` = 100: n-1, n, n+1, announced and unannounced.
  {
    let opts = Options::client().with_limits(ProtoLimits::client().with_max_body_bytes(Some(100)));
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let mut next_sid = 1u32;
    for announced in [true, false] {
      for len in [99usize, 100, 101] {
        let k = eng
          .request(
            t0,
            get_head("https://a.example/body-limit"),
            BodyLength::Exact(0),
            true,
            RequestSettings::default(),
          )
          .expect("k");
        let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
        let sid = StreamId::new(next_sid).expect("sid");
        next_sid += 2;
        let cl_str = len.to_string();
        let hdrs: Vec<(&str, &str)> = if announced {
          vec![("content-length", &cl_str)]
        } else {
          vec![]
        };
        let payload = vec![b'X'; len];
        if len <= 100 {
          peer.send_response(sid, "200", &hdrs, &payload, None);
        } else if announced {
          // Leave the server's stream open so the client's `RST_STREAM(CANCEL)` is sent.
          peer.send_response_head(sid, "200", &hdrs);
        } else {
          peer.send_response_head(sid, "200", &hdrs);
          assert_eq!(
            peer
              .send_data_chunk(sid, &payload, false)
              .expect("over-limit data"),
            len
          );
        }
        let wire = peer.take_tx();
        let mut events = Vec::new();
        let mut recv_len = 0usize;
        eng
          .receive(t0, &wire, |item| match item {
            Inbound::Response(_) => events.push(("Resp", None)),
            Inbound::Data(d) => recv_len += d.payload().len(),
            Inbound::Failed(f) => events.push(("Failed", Some(f.fault().kind()))),
            _ => {}
          })
          .expect("recv");
        if len <= 100 {
          assert_eq!(events, vec![("Resp", None)]);
          assert_eq!(recv_len, len);
        } else {
          assert_eq!(
            events,
            vec![
              ("Resp", None),
              (
                "Failed",
                Some(ErrorKind::Refused(fulmar_proto::Limit::Body))
              )
            ]
          );
          let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
          assert_eq!(peer.streams[&sid].reset_code, Some(H2Error::Cancel));
        }
        eng.release(t0, k);
      }
    }

    // HEAD, 204, 304 with Content-Length: 1 GiB and no body -> all whole!
    for (is_head, status) in [(true, "200"), (false, "204"), (false, "304")] {
      let head = if is_head {
        Request::new(Method::HEAD, "https://a.example/bodiless")
          .expect("head")
          .into_parts()
          .0
      } else {
        get_head("https://a.example/bodiless")
      };
      let k = eng
        .request(
          t0,
          head,
          BodyLength::Exact(0),
          true,
          RequestSettings::default(),
        )
        .expect("k");
      let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
      let sid = StreamId::new(next_sid).expect("sid");
      next_sid += 2;
      let wire = if status == "204" {
        // Encode raw HEADERS(END_HEADERS | END_STREAM) with `:status: 204` (static #9 = 0x89)
        // and literal-without-indexing `content-length: 1073741824` (static #28 = 0x0f 0x0d).
        let hpack: &[u8] = b"\x89\x0f\x0d\x0a1073741824";
        let hdr = FrameHeader::new(
          hpack.len() as u32,
          FrameType::Headers,
          Flags::from_bits(Flags::END_HEADERS | Flags::END_STREAM),
          sid,
        )
        .expect("hdr");
        let mut raw = vec![0u8; FRAME_HEADER_LEN + hpack.len()];
        encode_header(hdr, &mut raw[..FRAME_HEADER_LEN]).expect("enc");
        raw[FRAME_HEADER_LEN..].copy_from_slice(hpack);
        raw
      } else {
        peer.send_response(sid, status, &[("content-length", "1073741824")], b"", None);
        peer.take_tx()
      };
      let mut got_resp = false;
      let mut got_fail = false;
      eng
        .receive(t0, &wire, |item| match item {
          Inbound::Response(_) => got_resp = true,
          Inbound::Failed(_) => got_fail = true,
          _ => {}
        })
        .expect("recv");
      assert!(got_resp && !got_fail, "is_head={is_head} status={status}");
      eng.release(t0, k);
    }
  }

  // 2. `max_fields` + 1 and `max_head_bytes` + 1 -> Refused(Head), and next answer decodes right.
  {
    let opts = Options::client().with_limits(
      ProtoLimits::client()
        .with_max_fields(4)
        .with_max_head_bytes(80),
    );
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    // 5 fields (`:status` + 4 headers) > max_fields(4).
    let k1 = eng
      .request(
        t0,
        get_head("https://a.example/too-many-fields"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k1");
    let k2 = eng
      .request(
        t0,
        get_head("https://a.example/too-many-bytes"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k2");
    let k3 = eng
      .request(
        t0,
        get_head("https://a.example/good-after"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k3");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    peer.send_response(
      StreamId::new(1).expect("s1"),
      "200",
      &[("x-1", "a"), ("x-2", "b"), ("x-3", "c"), ("x-4", "d")],
      b"",
      None,
    );
    peer.send_response(
      StreamId::new(3).expect("s3"),
      "200",
      &[("x-big", &"V".repeat(75))], // `:status` (10) + `x-big` (5) + 75 = 90 > 80
      b"",
      None,
    );
    peer.send_response(
      StreamId::new(5).expect("s5"),
      "200",
      &[("x-ok", "yes")],
      b"clean",
      None,
    );
    let wire = peer.take_tx();
    let mut f1 = None;
    let mut f2 = None;
    let mut r3 = None;
    eng
      .receive(t0, &wire, |item| match item {
        Inbound::Failed(f) if f.key() == k1 => f1 = Some(f.fault().kind()),
        Inbound::Failed(f) if f.key() == k2 => f2 = Some(f.fault().kind()),
        Inbound::Response(mut r) if r.key() == k3 => {
          r3 = Some(r.head().expect("h").status().code());
        }
        _ => {}
      })
      .expect("recv");
    assert_eq!(f1, Some(ErrorKind::Refused(fulmar_proto::Limit::Head)));
    assert_eq!(f2, Some(ErrorKind::Refused(fulmar_proto::Limit::Head)));
    assert_eq!(r3, Some(200));
  }

  // 3. 16 interim heads ok; 17 -> Protocol. Plus 100-continue held release & final-while-held CANCEL.
  {
    let mut eng = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k16 = eng
      .request(
        t0,
        get_head("https://a.example/i16"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k16");
    let k17 = eng
      .request(
        t0,
        get_head("https://a.example/i17"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("k17");
    let k100_final = eng
      .request(
        t0,
        post_head("https://a.example/final-while-held"),
        BodyLength::Exact(10),
        false,
        RequestSettings::default().with_expects_continue(true),
      )
      .expect("k100");
    let _ = eng
      .send(t0, k100_final, Bytes::from(b"0123456789".to_vec()))
      .expect("s");
    eng.finish(t0, k100_final, None).expect("f");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    // Body of k100_final must be held back until 100!
    assert!(peer.streams[&StreamId::new(5).expect("s5")].data.is_empty());

    let s1 = StreamId::new(1).expect("s1");
    for _ in 0..16 {
      peer.send_interim(s1, "103", &[]);
    }
    peer.send_response(s1, "200", &[], b"", None);

    let s3 = StreamId::new(3).expect("s3");
    for _ in 0..17 {
      peer.send_interim(s3, "103", &[]);
    }

    // Final 413 while body is held for 100 -> CANCEL when answer ends, NO Failed, body never sent!
    let s5 = StreamId::new(5).expect("s5");
    peer.send_response(s5, "413", &[], b"too big", None);

    let wire = peer.take_tx();
    let mut interims16 = 0usize;
    let mut got16 = false;
    let mut fail17 = None;
    let mut got_413 = false;
    let mut fail_413 = false;
    eng
      .receive(t0, &wire, |item| match item {
        Inbound::Interim(r) if r.key() == k16 => interims16 += 1,
        Inbound::Response(r) if r.key() == k16 => got16 = true,
        Inbound::Failed(f) if f.key() == k17 => fail17 = Some(f.fault().kind()),
        Inbound::Response(mut r) if r.key() == k100_final => {
          assert_eq!(r.head().expect("h").status().code(), 413);
          got_413 = true;
        }
        Inbound::Failed(f) if f.key() == k100_final => fail_413 = true,
        _ => {}
      })
      .expect("recv");
    assert_eq!(interims16, 16);
    assert!(got16);
    assert_eq!(fail17, Some(ErrorKind::Protocol));
    assert!(got_413 && !fail_413);
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert!(peer.streams[&s5].data.is_empty());
    assert_eq!(peer.streams[&s5].reset_code, Some(H2Error::Cancel));
  }
}

// =========================================================================
// 27. clocks
// =========================================================================

#[test]
fn clocks() {
  let t0 = Instant::now();

  // 1. `handshake`: start, stop (when peer SETTINGS + ACK arrive), None, expiry.
  {
    let opts = Options::client().with_handshake(None);
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("e");
    let mut exp = 0u64;
    let _ = take_all(&mut eng, t0, &mut exp);
    // With handshake = None and idle = 30s, deadline is 30s (not 10s).
    assert_eq!(eng.deadline(), Some(t0 + Duration::from_secs(30)));

    let opts2 = Options::client().with_handshake(Some(Duration::from_secs(10)));
    let mut eng2 = Engine::<Client, Bytes>::new(&opts2, t0).expect("e2");
    let mut exp2 = 0u64;
    let _ = take_all(&mut eng2, t0, &mut exp2);
    assert_eq!(eng2.deadline(), Some(t0 + Duration::from_secs(10)));
    let err = eng2
      .handle_deadline(t0 + Duration::from_secs(10), |_| {})
      .expect_err("hs timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Handshake));
  }

  // 2. Connection `write` clock: socket taking 1 octet every 20 s ends after 30 s.
  {
    let opts = Options::client().with_timeouts(
      Timeouts::client()
        .with_write(Some(Duration::from_secs(30)))
        .with_idle(None),
    );
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("e");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        post_head("https://a.example/trickle"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k");
    let _ = eng.send(t0, k, Bytes::from(vec![b'T'; 5_000])).expect("s");
    eng.fill(t0);
    assert!(eng.outbound().len() > 2_000);

    // At 20 s, socket takes only 1 octet -> must NOT restart the 30 s write clock!
    eng.taken(1).expect("1");
    exp += 1;
    eng.written(t0 + Duration::from_secs(20), exp, exp);
    eng
      .handle_deadline(t0 + Duration::from_secs(29), |_| {})
      .expect("alive at 29s");
    let err = eng
      .handle_deadline(t0 + Duration::from_secs(30), |_| {})
      .expect_err("must end at 30s");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(eng.stage(), Stage::Closed);
  }

  // 3. Stream `write` clock: window opened 1 octet every 20 s ends after 30 s.
  {
    let opts = Options::client().with_timeouts(
      Timeouts::client()
        .with_write(Some(Duration::from_secs(30)))
        .with_idle(None),
    );
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("e");
    let mut peer = Peer::with_limits(
      Limits::for_server()
        .with_initial_window_size(0)
        .expect("win 0"),
    );
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        post_head("https://a.example/win-trickle"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    let _ = eng.send(t0, k, Bytes::from(vec![b'W'; 2_000])).expect("s");
    eng.fill(t0);

    // At 20 s, peer opens stream window by 1 octet -> still below 1,024, clock does NOT restart!
    eng
      .receive(
        t0 + Duration::from_secs(20),
        &raw_window_update(StreamId::new(1).expect("s1"), 1),
        |_| {},
      )
      .expect("wu 1");
    eng.fill(t0 + Duration::from_secs(20));
    let _ = take_all(&mut eng, t0 + Duration::from_secs(20), &mut exp);

    let mut got = None;
    eng
      .handle_deadline(t0 + Duration::from_secs(30), |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k
        {
          got = Some(f.fault().kind());
        }
      })
      .expect("stream timeout not conn fatal");
    assert_eq!(got, Some(ErrorKind::Timeout(Phase::Write)));
  }

  // 4. Connection send-window clock: conn window < 1,024 opened 1 octet at 20 s ends at 30 s.
  {
    let opts = Options::client().with_timeouts(
      Timeouts::client()
        .with_write(Some(Duration::from_secs(30)))
        .with_idle(None),
    );
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("e");
    // Server has default 65,535 connection recv window and 256 KiB stream window.
    let mut peer = Peer::with_limits(
      Limits::for_server()
        .with_connection_window_size(65_535)
        .expect("cw")
        .with_initial_window_size(256 * 1024)
        .expect("sw"),
    );
    peer.auto_release = false; // Server never sends conn WINDOW_UPDATE on its own.
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k = eng
      .request(
        t0,
        post_head("https://a.example/conn-win"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .expect("k");
    let _ = eng.send(t0, k, Bytes::from(vec![b'C'; 80_000])).expect("s");
    // Drain the 65,535 bytes that fit in conn window -> conn send window becomes 0 while stream
    // window still has ~190 KiB!
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    // At 20 s, peer opens conn window by 1 octet -> still < 1,024!
    peer.conn.grant_connection_window(1).expect("grant 1");
    let wu = peer.take_tx();
    eng
      .receive(t0 + Duration::from_secs(20), &wu, |_| {})
      .expect("conn wu 1");
    let _ = flush_to_peer(&mut eng, &mut peer, t0 + Duration::from_secs(20), &mut exp);
    assert_eq!(
      peer.streams[&StreamId::new(1).expect("s1")].data.len(),
      65_536
    );

    let mut got = None;
    eng
      .handle_deadline(t0 + Duration::from_secs(30), |item| {
        if let Inbound::Failed(f) = item
          && f.key() == k
        {
          got = Some(f.fault().kind());
        }
      })
      .expect("conn win timeout");
    assert_eq!(got, Some(ErrorKind::Timeout(Phase::Write)));
  }

  // 5. `idle`, `drain`, `continue_wait`, `response_head`, `body` (`BodyLate` + `wait_longer`),
  //    `set_limit_for` (change & None), and stream waiting for scheduler turn never reset.
  {
    let opts = Options::client().with_timeouts(
      Timeouts::client()
        .with_idle(Some(Duration::from_secs(15)))
        .with_drain(Some(Duration::from_secs(5)))
        .with_continue_wait(Some(Duration::from_secs(1)))
        .with_response_head(Some(Duration::from_secs(60)))
        .with_body(Some(Duration::from_secs(10))),
    );
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("e");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    // `continue_wait`: 1 s releases held body.
    let kc = eng
      .request(
        t0,
        post_head("https://a.example/c100"),
        BodyLength::Exact(4),
        false,
        RequestSettings::default().with_expects_continue(true),
      )
      .expect("kc");
    let _ = eng.send(t0, kc, Bytes::from(b"body".to_vec())).expect("s");
    eng.finish(t0, kc, None).expect("f");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
    assert!(peer.streams[&StreamId::new(1).expect("s1")].data.is_empty());

    eng
      .handle_deadline(t0 + Duration::from_secs(1), |_| {})
      .expect("continue released");
    let _ = flush_to_peer(&mut eng, &mut peer, t0 + Duration::from_secs(1), &mut exp);
    assert_eq!(peer.streams[&StreamId::new(1).expect("s1")].data, b"body");

    // `response_head`: shorten via `set_limit_for` preserving start -> fires at 1 + 4 = 5s!
    let t1 = t0 + Duration::from_secs(1);
    eng.set_limit_for(t1, kc, Wait::ResponseHead, Some(Duration::from_secs(4)));
    let mut got_rh = None;
    eng
      .handle_deadline(t1 + Duration::from_secs(4), |item| {
        if let Inbound::Failed(f) = item
          && f.key() == kc
        {
          got_rh = Some(f.fault().kind());
        }
      })
      .expect("rh");
    assert_eq!(got_rh, Some(ErrorKind::Timeout(Phase::ResponseHead)));
    eng.release(t1 + Duration::from_secs(4), kc);

    // `body`: BodyLate fires once, stands still until `wait_longer`, then fires again; `None` disables.
    let t2 = t1 + Duration::from_secs(5);
    let kb = eng
      .request(
        t2,
        get_head("https://a.example/body-clock"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect("kb");
    let _ = flush_to_peer(&mut eng, &mut peer, t2, &mut exp);
    peer.send_response_head(StreamId::new(3).expect("s3"), "200", &[]);
    let hw = peer.take_tx();
    eng.receive(t2, &hw, |_| {}).expect("head");

    let mut late_count = 0usize;
    eng
      .handle_deadline(t2 + Duration::from_secs(10), |item| {
        if matches!(item, Inbound::BodyLate(k) if k == kb) {
          late_count += 1;
        }
      })
      .expect("late 1");
    assert_eq!(late_count, 1);
    // Stands still until `wait_longer`.
    eng
      .handle_deadline(t2 + Duration::from_secs(25), |item| {
        if matches!(item, Inbound::BodyLate(k) if k == kb) {
          late_count += 1;
        }
      })
      .expect("still");
    assert_eq!(late_count, 1);

    // `wait_longer` restarts body clock from `from`.
    eng.wait_longer(kb, t2 + Duration::from_secs(25));
    eng
      .handle_deadline(t2 + Duration::from_secs(35), |item| {
        if matches!(item, Inbound::BodyLate(k) if k == kb) {
          late_count += 1;
        }
      })
      .expect("late 2");
    assert_eq!(late_count, 2);

    // Disabling with `None` stops it completely.
    eng.wait_longer(kb, t2 + Duration::from_secs(35));
    eng.set_limit_for(t2 + Duration::from_secs(35), kb, Wait::Body, None);
    eng
      .handle_deadline(t2 + Duration::from_secs(100), |item| {
        if matches!(item, Inbound::BodyLate(k) if k == kb) {
          late_count += 1;
        }
      })
      .expect("disabled");
    assert_eq!(late_count, 2);

    peer
      .send_data_chunk(StreamId::new(3).expect("s3"), b"", true)
      .expect("end");
    let endw = peer.take_tx();
    eng
      .receive(t2 + Duration::from_secs(100), &endw, |_| {})
      .expect("end");
    eng.release(t2 + Duration::from_secs(100), kb);
    let _ = flush_to_peer(&mut eng, &mut peer, t2 + Duration::from_secs(100), &mut exp);

    // `idle`: 15 s with no open streams triggers graceful shutdown (`Closed` reason, Draining/Closing).
    let t_idle = t2 + Duration::from_secs(115);
    eng.handle_deadline(t_idle, |_| {}).expect("idle");
    assert!(matches!(eng.stage(), Stage::Draining | Stage::Closing));
    let late_ref = eng
      .request(
        t_idle,
        get_head("https://a.example/after-idle"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .expect_err("idle closed");
    assert_eq!(late_ref.fault().kind(), ErrorKind::Closed);
  }

  // 6. A stream with open windows waiting for its scheduler turn is NEVER reset!
  {
    let opts = Options::client().with_timeouts(
      Timeouts::client()
        .with_write(Some(Duration::from_secs(5)))
        .with_idle(None),
    );
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("e");
    let mut peer = Peer::with_limits(
      Limits::for_server()
        .with_initial_window_size(1024 * 1024)
        .expect("sw")
        .with_connection_window_size(2 * 1024 * 1024)
        .expect("cw"),
    );
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    // High-priority stream and low-priority stream both have open windows; transport drains steadily.
    let k_hi = eng
      .request(
        t0,
        post_head("https://a.example/hi"),
        BodyLength::Unknown,
        false,
        RequestSettings::default().with_priority(Priority::new(0, false).expect("p0")),
      )
      .expect("hi");
    let k_lo = eng
      .request(
        t0,
        post_head("https://a.example/lo"),
        BodyLength::Unknown,
        false,
        RequestSettings::default().with_priority(Priority::new(7, false).expect("p7")),
      )
      .expect("lo");
    let _ = eng
      .send(t0, k_hi, Bytes::from(vec![b'H'; 200_000]))
      .expect("s");
    let _ = eng
      .send(t0, k_lo, Bytes::from(vec![b'L'; 10_000]))
      .expect("s");

    // Advance 10 s (past 5 s write timeout!) while transport keeps moving data (no socket stall).
    let mut now = t0;
    let mut lo_failed = false;
    for _ in 0..10 {
      now += Duration::from_secs(1);
      eng.fill(now);
      let out = take_all(&mut eng, now, &mut exp);
      peer.feed(&out).expect("feed");
      eng
        .handle_deadline(now, |item| {
          if let Inbound::Failed(f) = item
            && f.key() == k_lo
          {
            lo_failed = true;
          }
        })
        .expect("dl");
    }
    assert!(
      !lo_failed,
      "stream waiting for scheduler turn must never be reset"
    );
  }
}

// =========================================================================
// 28. a_server_that_never_reads
// =========================================================================

#[test]
fn a_server_that_never_reads() {
  let t0 = Instant::now();
  let burst = 64 * 1024usize;

  // 1. 10,000 PINGs and SETTINGS from the server while socket takes nothing -> batch never
  //    exceeds `write_burst` + 1 frame, core holds at most 1,024 replies, 1,025th ends connection.
  {
    let mut eng =
      Engine::<Client, Bytes>::new(&Options::client().with_write_burst(burst), t0).expect("eng");
    // Feed initial server SETTINGS (without taking anything from client `outbound`).
    eng
      .receive(
        t0,
        &raw_settings(&[Setting::new(SETTING_MAX_CONCURRENT_STREAMS, 100)]),
        |_| {},
      )
      .expect("init settings");

    let mut ended = None;
    for i in 0u64..10_000 {
      let frame = if i % 2 == 0 {
        raw_ping(i.to_be_bytes(), false)
      } else {
        raw_settings_empty(false)
      };
      match eng.receive(t0, &frame, |_| {}) {
        Ok(()) => {
          assert!(
            eng.outbound().len() <= burst + FRAME_HEADER_LEN + 16_384,
            "outbound {} exceeded write_burst + 1 frame",
            eng.outbound().len()
          );
        }
        Err(fault) => {
          ended = Some((i, fault));
          break;
        }
      }
    }
    let (at_idx, fault) = ended.expect("must end once core reaches 1,025th pending reply");
    assert_eq!(fault.kind(), ErrorKind::Protocol);
    // Outbound holds ~64 KiB of replies (~4,000–5,500 frames) + 1,024 in core before 1,025th fails.
    assert!((1_024..10_000).contains(&at_idx), "ended at {at_idx}");
  }

  // 2. Fewer than 1,025 pending replies, socket takes nothing -> `write` clock ends after 30 s.
  {
    let opts = Options::client().with_write_burst(burst).with_timeouts(
      Timeouts::client()
        .with_write(Some(Duration::from_secs(30)))
        .with_idle(None),
    );
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    eng
      .receive(
        t0,
        &raw_settings(&[Setting::new(SETTING_INITIAL_WINDOW_SIZE, 65_535)]),
        |_| {},
      )
      .expect("init settings");
    for i in 0u64..100 {
      eng
        .receive(t0, &raw_ping(i.to_be_bytes(), false), |_| {})
        .expect("ping");
    }
    let err = eng
      .handle_deadline(t0 + Duration::from_secs(30), |_| {})
      .expect_err("write timeout");
    assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(eng.stage(), Stage::Closed);
    assert!(eng.outbound().is_empty());
  }
}

#[test]
fn peer_rst_before_handle_deadline_preserves_deferred_client_request_head() {
  let t0 = Instant::now();
  let burst = 16_384;
  let opts = Options::client().with_write_burst(burst);
  let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
  let mut peer = Peer::new();
  let mut exp = 0u64;
  let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

  // Open target POST stream with declared Exact(4) body length and flush its request HEADERS to
  // the peer so the peer knows stream ID 1.
  let k_target = eng
    .request(
      t0,
      post_head("https://a.example/preserve-head"),
      BodyLength::Exact(4),
      false,
      RequestSettings::default(),
    )
    .expect("target req");
  let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);
  let target_sid = StreamId::new(1).expect("s1");
  assert!(peer.streams.contains_key(&target_sid));

  // Trigger a deferred outbound failure on target stream (finish with 0 bytes vs Exact(4) ->
  // BodySource), queueing `StreamFailure` in `pending_failures` while the batch is still empty.
  // Before calling `handle_deadline`, the peer sends `RST_STREAM` for stream 1.
  let _ = eng.finish(t0, k_target, None);
  eng.fill(t0);
  // Confirm `finish` + `fill` queued the deferred failure (making `deadline()` due at `t0`).
  assert_eq!(eng.deadline(), Some(t0));

  let rst = raw_rst_stream(target_sid, H2Error::Cancel);
  eng.receive(t0, &rst, |_| {}).expect("recv peer rst");

  // handle_deadline must deliver StreamFailure still carrying the saved RequestHead!
  let mut saved_path: Option<String> = None;
  eng
    .handle_deadline(t0, |item| {
      if let Inbound::Failed(mut f) = item
        && f.key() == k_target
      {
        assert_eq!(f.fault().kind(), ErrorKind::BodySource);
        saved_path = f.take_head().map(|h| h.path().to_string());
      }
    })
    .expect("handle_deadline");
  assert_eq!(
    saved_path.as_deref(),
    Some("/preserve-head"),
    "peer RST_STREAM before handle_deadline must not clear pending StreamFailure's RequestHead"
  );
  eng.release(t0, k_target);
}

/// Octets that the transport took and has not flushed hold back the end, and the connection's
/// `write` clock runs for them.
#[test]
fn unflushed_octets_hold_closing_under_the_write_clock() {
  let t0 = Instant::now();
  let opts = Options::client().with_timeouts(
    Timeouts::client()
      .with_write(Some(Duration::from_secs(30)))
      .with_idle(None),
  );
  for is_flushed in [true, false] {
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    eng.shutdown(t0);
    eng.fill(t0);
    eng.set_unflushed(true);
    assert!(!take_all(&mut eng, t0, &mut exp).is_empty());
    assert!(eng.outbound().is_empty());
    assert_eq!(eng.stage(), Stage::Closing);

    eng.set_unflushed(!is_flushed);
    eng.written(t0 + Duration::from_secs(29), exp, exp);
    let res = eng.handle_deadline(t0 + Duration::from_secs(30), |_| {});
    assert_eq!(eng.stage(), Stage::Closed);
    if is_flushed {
      res.expect("nothing waits any more");
    } else {
      let err = res.expect_err("the write clock must end it");
      assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Write));
    }
  }
}

#[test]
fn request_settings_with_limit_for_overrides_per_wait_timeouts() {
  let t0 = Instant::now();
  let opts = Options::client().with_keep_alive(None).with_timeouts(
    Timeouts::client()
      .with_response_head(Some(Duration::from_secs(30)))
      .with_body(Some(Duration::from_secs(30)))
      .with_write(Some(Duration::from_secs(30)))
      .with_idle(None),
  );

  // 1. Wait::ResponseHead: shortened to 2 s vs disabled (None).
  {
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k_short = eng
      .request(
        t0,
        get_head("https://a.example/rh-short"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default().with_limit_for(Wait::ResponseHead, Some(Duration::from_secs(2))),
      )
      .expect("short");
    let k_none = eng
      .request(
        t0,
        get_head("https://a.example/rh-none"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default().with_limit_for(Wait::ResponseHead, None),
      )
      .expect("none");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    let mut failed: Vec<(StreamKey, ErrorKind)> = Vec::new();
    eng
      .handle_deadline(t0 + Duration::from_secs(1), |item| {
        if let Inbound::Failed(f) = item {
          failed.push((f.key(), f.fault().kind()));
        }
      })
      .expect("1s");
    assert!(failed.is_empty(), "neither request should expire at 1 s");

    eng
      .handle_deadline(t0 + Duration::from_secs(2), |item| {
        if let Inbound::Failed(f) = item {
          failed.push((f.key(), f.fault().kind()));
        }
      })
      .expect("2s");
    assert_eq!(
      failed,
      vec![(k_short, ErrorKind::Timeout(Phase::ResponseHead))]
    );
    eng.release(t0 + Duration::from_secs(2), k_short);
    let _ = flush_to_peer(&mut eng, &mut peer, t0 + Duration::from_secs(2), &mut exp);

    failed.clear();
    eng
      .handle_deadline(t0 + Duration::from_secs(60), |item| {
        if let Inbound::Failed(f) = item {
          failed.push((f.key(), f.fault().kind()));
        }
      })
      .expect("60s");
    assert!(
      failed.is_empty(),
      "Wait::ResponseHead None override must stay alive past connection default"
    );
    eng.release(t0 + Duration::from_secs(60), k_none);
  }

  // 2. Wait::Body: shortened to 3 s vs disabled (None).
  {
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    let k_short = eng
      .request(
        t0,
        get_head("https://a.example/body-short"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default().with_limit_for(Wait::Body, Some(Duration::from_secs(3))),
      )
      .expect("short");
    let k_none = eng
      .request(
        t0,
        get_head("https://a.example/body-none"),
        BodyLength::Exact(0),
        true,
        RequestSettings::default().with_limit_for(Wait::Body, None),
      )
      .expect("none");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    peer.send_response_head(StreamId::new(1).unwrap(), "200", &[]);
    peer.send_response_head(StreamId::new(3).unwrap(), "200", &[]);
    let wire = peer.take_tx();
    eng.receive(t0, &wire, |_| {}).expect("recv heads");

    let mut failed: Vec<(StreamKey, ErrorKind)> = Vec::new();
    eng
      .handle_deadline(t0 + Duration::from_secs(3), |item| {
        if let Inbound::Failed(f) = item {
          failed.push((f.key(), f.fault().kind()));
        }
      })
      .expect("3s");
    assert_eq!(failed, vec![(k_short, ErrorKind::Timeout(Phase::Body))]);
    eng.release(t0 + Duration::from_secs(3), k_short);
    let _ = flush_to_peer(&mut eng, &mut peer, t0 + Duration::from_secs(3), &mut exp);

    failed.clear();
    eng
      .handle_deadline(t0 + Duration::from_secs(60), |item| {
        if let Inbound::Failed(f) = item {
          failed.push((f.key(), f.fault().kind()));
        }
      })
      .expect("60s");
    assert!(
      failed.is_empty(),
      "Wait::Body None override must stay alive past connection default"
    );
    eng.release(t0 + Duration::from_secs(60), k_none);
  }

  // 3. Wait::Write: shortened to 4 s vs disabled (None) while blocked on per-stream window.
  {
    let mut eng = Engine::<Client, Bytes>::new(&opts, t0).expect("eng");
    let mut peer = Peer::new();
    let mut exp = 0u64;
    let _ = handshake(&mut eng, &mut peer, t0, &mut exp);

    // Shrink peer's initial stream window to 16 bytes so each 32-byte upload stalls on its own
    // stream window while the connection window remains wide open.
    let small_win = raw_settings(&[Setting::new(SETTING_INITIAL_WINDOW_SIZE, 16)]);
    eng.receive(t0, &small_win, |_| {}).expect("recv small win");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    let k_short = eng
      .request(
        t0,
        post_head("https://a.example/write-short"),
        BodyLength::Exact(32),
        false,
        RequestSettings::default().with_limit_for(Wait::Write, Some(Duration::from_secs(4))),
      )
      .expect("short");
    let k_none = eng
      .request(
        t0,
        post_head("https://a.example/write-none"),
        BodyLength::Exact(32),
        false,
        RequestSettings::default().with_limit_for(Wait::Write, None),
      )
      .expect("none");
    let _ = eng
      .send(t0, k_short, Bytes::from(vec![b'a'; 32]))
      .expect("send short");
    let _ = eng
      .send(t0, k_none, Bytes::from(vec![b'b'; 32]))
      .expect("send none");
    let _ = flush_to_peer(&mut eng, &mut peer, t0, &mut exp);

    let mut failed: Vec<(StreamKey, ErrorKind)> = Vec::new();
    eng
      .handle_deadline(t0 + Duration::from_secs(4), |item| {
        if let Inbound::Failed(f) = item {
          failed.push((f.key(), f.fault().kind()));
        }
      })
      .expect("4s");
    assert_eq!(failed, vec![(k_short, ErrorKind::Timeout(Phase::Write))]);
    eng.release(t0 + Duration::from_secs(4), k_short);
    let _ = flush_to_peer(&mut eng, &mut peer, t0 + Duration::from_secs(4), &mut exp);

    failed.clear();
    eng
      .handle_deadline(t0 + Duration::from_secs(60), |item| {
        if let Inbound::Failed(f) = item {
          failed.push((f.key(), f.fault().kind()));
        }
      })
      .expect("60s");
    assert!(
      failed.is_empty(),
      "Wait::Write None override must stay alive past connection default"
    );
    eng.release(t0 + Duration::from_secs(60), k_none);
  }
}
