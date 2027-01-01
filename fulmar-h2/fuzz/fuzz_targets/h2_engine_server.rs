//! Fuzz target for `fulmar_h2::engine::Engine<Server>`: arbitrary peer octets, cuts, and
//! application calls, asserting panic-freedom, stream-concurrency bounds, unread bounds, and
//! post-close silence.
#![no_main]

use fulmar_h2::{
  KeepAlive, Options, Reason, Scheduling,
  engine::{BodyRule, Engine, Inbound, Server, Stage, StreamKey},
};
use fulmar_proto::{BodyLength, Bytes, Fields, Limits, ResponseHead, Scheme, StatusCode, Wait};
use http_semantics::priority::Priority;
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};
use std::{
  io::IoSlice,
  num::NonZeroUsize,
  time::{Duration, Instant},
};

const SAMPLE_DATE: [u8; 29] = *b"Sun, 06 Nov 1994 08:49:37 GMT";
const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fuzz_target!(|data: &[u8]| {
  let mut u = Unstructured::new(data);
  let max_conc = u.int_in_range(1u32..=16).unwrap_or(8);
  let burst = match u.int_in_range(0u8..=2).unwrap_or(0) {
    0 => 16_384,
    1 => 32_768,
    _ => 65_536,
  };
  let sched = match u.int_in_range(0u8..=2).unwrap_or(0) {
    0 => Scheduling::Auto,
    1 => Scheduling::Share,
    _ => Scheduling::Rfc9218,
  };
  let max_body = u
    .arbitrary::<bool>()
    .unwrap_or(false)
    .then(|| u.int_in_range(0u64..=4096).unwrap_or(512));
  let limits = Limits::server().with_max_body_bytes(max_body);
  let mut opts = Options::server()
    .with_limits(limits)
    .with_max_concurrent_streams(max_conc)
    .with_write_burst(burst)
    .with_scheduling(sched)
    .with_extended_connect(u.arbitrary::<bool>().unwrap_or(false));
  if u.arbitrary::<bool>().unwrap_or(false) {
    opts = opts.with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(20))
        .with_timeout(Duration::from_secs(10))
        .with_while_idle(u.arbitrary::<bool>().unwrap_or(false)),
    ));
  } else {
    opts = opts.with_keep_alive(None);
  }
  if u.arbitrary::<bool>().unwrap_or(false) {
    opts = opts.with_max_age(Some(Duration::from_secs(
      u.int_in_range(1u64..=60).unwrap_or(30),
    )));
  }

  let mut now = Instant::now();
  let Ok(mut engine) = Engine::<Server, Bytes>::new(&opts, now) else {
    return;
  };
  if u.arbitrary::<bool>().unwrap_or(true) {
    engine.set_date(SAMPLE_DATE);
  }
  if u.arbitrary::<bool>().unwrap_or(false) {
    engine.set_scheme(Scheme::Http);
  }

  let mut keys: Vec<StreamKey> = Vec::new();
  let mut total_taken: u64 = 0;
  let mut exposed: u64 = 0;
  let mut wire: u64 = 0;

  if u.arbitrary::<bool>().unwrap_or(false) {
    let _ = engine.receive(now, CLIENT_PREFACE, |item| {
      if let Inbound::Request(req) = item {
        keys.push(req.key());
      }
    });
  }

  for _ in 0..128 {
    let Ok(op) = u.int_in_range(0u8..=24) else {
      break;
    };
    match op {
      0..=3 => {
        let len = u.int_in_range(0usize..=96).unwrap_or(0);
        if let Ok(chunk) = u.bytes(len) {
          let take_head = u.arbitrary::<bool>().unwrap_or(false);
          let _ = engine.receive(now, chunk, |item| match item {
            Inbound::Request(mut req) => {
              let k = req.key();
              let _ = (req.is_end(), req.expects_continue());
              if take_head {
                let _ = req.take_head();
              } else {
                let _ = req.head();
              }
              keys.push(k);
            }
            Inbound::Data(d) => {
              assert_eq!(&chunk[d.place()], d.payload());
            }
            _ => {}
          });
        }
      }
      4 => {
        engine.fill(now);
      }
      5 | 6 => {
        let len = engine.outbound().len();
        if len > 0 {
          {
            let mut slices = [IoSlice::new(&[]); 16];
            let _ = engine.outbound().slices(&mut slices);
          }
          let take = u.int_in_range(1usize..=len).unwrap_or(len);
          engine.taken(take).expect("taken in range");
          total_taken = total_taken.saturating_add(take as u64);
          wire = wire.saturating_add(take as u64);
          if u.arbitrary::<bool>().unwrap_or(true) {
            exposed = total_taken;
          }
          engine.written(now, exposed, wire);
        } else if exposed < total_taken {
          exposed = total_taken;
          engine.written(now, exposed, wire);
        }
      }
      7 => {
        let secs = u.int_in_range(0u64..=35).unwrap_or(1);
        now += Duration::from_secs(secs);
      }
      8 => {
        let _ = engine.handle_deadline(now, |_| {});
      }
      9 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let status = match u.int_in_range(0u8..=5).unwrap_or(0) {
            0 => StatusCode::OK,
            1 => StatusCode::NO_CONTENT,
            2 => StatusCode::NOT_MODIFIED,
            3 => StatusCode::NOT_FOUND,
            4 => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::CONTINUE,
          };
          let mut head = ResponseHead::new(status);
          if u.arbitrary::<bool>().unwrap_or(false) {
            let _ = head.fields_mut().append("x-fuzz", b"1");
          }
          if u.arbitrary::<bool>().unwrap_or(false) {
            let _ = head.fields_mut().append("priority", b"u=1, i");
          }
          let end = u.arbitrary::<bool>().unwrap_or(true);
          let length = if end {
            BodyLength::Exact(0)
          } else if u.arbitrary::<bool>().unwrap_or(true) {
            BodyLength::Unknown
          } else {
            BodyLength::Exact(u.int_in_range(0u64..=4096).unwrap_or(0))
          };
          if let Ok(rule) = engine.respond(now, keys[idx], head, length, end) {
            let _ = matches!(rule, BodyRule::Send | BodyRule::Omit);
          }
        }
      }
      10 => {
        // Answers of one turn that are in hand, each in one step where the engine can.
        for _ in 0..u.int_in_range(1u8..=4).unwrap_or(1) {
          if keys.is_empty() {
            break;
          }
          let key = keys[u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0)];
          let status = match u.int_in_range(0u8..=3).unwrap_or(0) {
            0 => StatusCode::OK,
            1 => StatusCode::NO_CONTENT,
            2 => StatusCode::NOT_FOUND,
            _ => StatusCode::EARLY_HINTS,
          };
          let head = ResponseHead::new(status);
          let len = u.int_in_range(0usize..=20_000).unwrap_or(0);
          let length = if u.arbitrary::<bool>().unwrap_or(true) {
            BodyLength::Exact(len as u64)
          } else {
            BodyLength::Unknown
          };
          let open = engine.stats().open();
          match engine.respond_whole(now, key, &head, length, Bytes::from(vec![b'w'; len])) {
            Ok(()) => {
              assert!(engine.outbound().len() <= burst);
              assert!(engine.stats().open() < open);
              let again = engine.respond(now, key, head, length, len == 0);
              assert!(again.is_err(), "the stream is gone");
            }
            Err(body) => {
              assert_eq!(body.len(), len);
              assert_eq!(engine.stats().open(), open);
              if engine.respond(now, key, head, length, len == 0) == Ok(BodyRule::Send) && len > 0 {
                let _ = engine.send(now, key, body);
                let _ = engine.finish(now, key, None);
              }
              engine.release(now, key);
            }
          }
        }
      }
      11 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let status = match u.int_in_range(0u8..=3).unwrap_or(0) {
            0 => StatusCode::CONTINUE,
            1 => StatusCode::EARLY_HINTS,
            2 => StatusCode::SWITCHING_PROTOCOLS,
            _ => StatusCode::new(102).expect("102"),
          };
          let mut head = ResponseHead::new(status);
          if status == StatusCode::EARLY_HINTS {
            let _ = head.fields_mut().append("link", b"</a.css>; rel=preload");
          }
          let _ = engine.inform(keys[idx], &head);
        }
      }
      12 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let len = u.int_in_range(0usize..=4096).unwrap_or(0);
          let _ = engine.send(now, keys[idx], Bytes::from(vec![b's'; len]));
        }
      }
      13 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let trailers = if u.arbitrary::<bool>().unwrap_or(false) {
            let mut f = Fields::new();
            let _ = f.append("x-tr", b"1");
            Some(f)
          } else {
            None
          };
          let _ = engine.finish(now, keys[idx], trailers);
        }
      }
      14 => {
        let _ = engine.next_hungry();
      }
      15 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let reason = match u.int_in_range(0u8..=2).unwrap_or(0) {
            0 => Reason::Cancel,
            1 => Reason::InternalError,
            _ => Reason::NoError,
          };
          engine.reset(now, keys[idx], reason);
        }
      }
      16 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let octets = u.int_in_range(0usize..=8192).unwrap_or(0);
          let caught_up = u.arbitrary::<bool>().unwrap_or(true);
          engine.consumed(now, keys[idx], octets, caught_up);
        }
      }
      17 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          engine.stop_reading(now, keys[idx]);
        }
      }
      18 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          engine.wait_longer(keys[idx], now);
        }
      }
      19 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          engine.release(now, keys[idx]);
        }
      }
      20 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let urg = u.int_in_range(0u8..=7).unwrap_or(3);
          let inc = u.arbitrary::<bool>().unwrap_or(false);
          if let Ok(p) = Priority::new(urg, inc) {
            engine.set_priority(keys[idx], p);
          }
        }
      }
      21 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let lim = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| Duration::from_secs(u.int_in_range(1u64..=30).unwrap_or(5)));
          engine.set_limit_for(now, keys[idx], Wait::Body, lim);
        }
      }
      22 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let cap = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(0u64..=4096).unwrap_or(512));
          engine.set_max_body(keys[idx], cap);
        }
      }
      23 => {
        let rec = u
          .arbitrary::<bool>()
          .unwrap_or(false)
          .then(|| NonZeroUsize::new(u.int_in_range(1024usize..=16_367).unwrap_or(16_367)))
          .flatten();
        engine.set_record_size(rec);
        engine.set_vectored(u.arbitrary::<bool>().unwrap_or(true));
        if u.arbitrary::<bool>().unwrap_or(false) {
          engine.set_date(SAMPLE_DATE);
        }
        if u.arbitrary::<bool>().unwrap_or(false) {
          engine.set_scheme(if u.arbitrary::<bool>().unwrap_or(true) {
            Scheme::Https
          } else {
            Scheme::Http
          });
        }
      }
      _ => match u.int_in_range(0u8..=2).unwrap_or(0) {
        0 => engine.shutdown(now),
        1 => engine.receive_end(now, u.arbitrary::<bool>().unwrap_or(false), |_| {}),
        _ => engine.abort(|_| {}),
      },
    }

    engine.fill(now);
    if engine.stage() == Stage::Closed {
      assert!(engine.outbound().is_empty());
    } else {
      assert!(engine.stats().unread() <= u64::from(opts.connection_window()));
      assert!(engine.stats().open() <= opts.max_concurrent_streams() as usize);
    }
  }
});
