//! Fuzz target for `fulmar_h2::engine::Engine<Client>`: arbitrary peer octets, cuts, and
//! driver calls, asserting panic-freedom and the progress / silence / bounds invariants of
//! `random_calls_never_hang`.
#![no_main]

use fulmar_h2::{
  KeepAlive, Options, Reason,
  engine::{Client, Engine, Inbound, RequestSettings, Stage, StreamKey},
};
use fulmar_proto::{BodyLength, Bytes, Fields, HeadBuilder, Version, Wait};
use http_semantics::priority::Priority;
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};
use std::{
  io::IoSlice,
  num::NonZeroUsize,
  time::{Duration, Instant},
};

fuzz_target!(|data: &[u8]| {
  let mut u = Unstructured::new(data);
  let max_conc = u.int_in_range(1u32..=16).unwrap_or(8);
  let max_queued = u.int_in_range(1usize..=32).unwrap_or(16);
  let burst = match u.int_in_range(0u8..=2).unwrap_or(0) {
    0 => 16_384,
    1 => 32_768,
    _ => 65_536,
  };
  let mut opts = Options::client()
    .with_max_concurrent_streams(max_conc)
    .with_max_queued(max_queued)
    .with_write_burst(burst);
  if u.arbitrary::<bool>().unwrap_or(false) {
    opts = opts.with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(20))
        .with_timeout(Duration::from_secs(10))
        .with_while_idle(u.arbitrary::<bool>().unwrap_or(false)),
    ));
  }

  let mut now = Instant::now();
  let Ok(mut engine) = Engine::<Client, Bytes>::new(&opts, now) else {
    return;
  };
  let mut keys: Vec<StreamKey> = Vec::new();
  let mut total_taken: u64 = 0;
  let mut exposed: u64 = 0;
  let mut wire: u64 = 0;

  for _ in 0..128 {
    let Ok(op) = u.int_in_range(0u8..=21) else {
      break;
    };
    match op {
      0 => {
        let end = u.arbitrary::<bool>().unwrap_or(true);
        let with_deadline = u.arbitrary::<bool>().unwrap_or(false);
        let mut b = HeadBuilder::new(Version::H2);
        b.method(if end { b"GET" } else { b"POST" });
        b.scheme(b"https");
        b.authority(b"fuzz.example");
        b.path(b"/f");
        if let Ok(head) = b.take_request() {
          let mut settings = RequestSettings::default();
          if with_deadline {
            let secs = u.int_in_range(0u64..=30).unwrap_or(5);
            settings = settings.with_deadline(now + Duration::from_secs(secs));
          }
          if let Ok(k) = engine.request(now, head, BodyLength::Unknown, end, settings) {
            keys.push(k);
          }
        }
      }
      1 | 2 => {
        let len = u.int_in_range(0usize..=64).unwrap_or(0);
        if let Ok(chunk) = u.bytes(len) {
          let _ = engine.receive(now, chunk, |item| {
            if let Inbound::Data(d) = item {
              assert_eq!(&chunk[d.place()], d.payload());
            }
          });
        }
      }
      3 => {
        engine.fill(now);
      }
      4 | 5 => {
        let len = engine.outbound().len();
        if len > 0 {
          {
            let mut slices = [IoSlice::new(&[]); 64];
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
      6 => {
        let secs = u.int_in_range(0u64..=35).unwrap_or(1);
        now += Duration::from_secs(secs);
      }
      7 => {
        let _ = engine.handle_deadline(now, |_| {});
      }
      8 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let len = u.int_in_range(0usize..=4096).unwrap_or(0);
          let _ = engine.send(now, keys[idx], Bytes::from(vec![b'f'; len]));
        }
      }
      9 => {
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
      10 => {
        let _ = engine.next_hungry();
      }
      11 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          engine.reset(now, keys[idx], Reason::Cancel);
        }
      }
      12 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let octets = u.int_in_range(0usize..=8192).unwrap_or(0);
          let caught_up = u.arbitrary::<bool>().unwrap_or(true);
          engine.consumed(now, keys[idx], octets, caught_up);
        }
      }
      13 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          engine.stop_reading(now, keys[idx]);
        }
      }
      14 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          engine.wait_longer(keys[idx], now);
        }
      }
      15 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          engine.release(now, keys[idx]);
        }
      }
      16 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let urg = u.int_in_range(0u8..=7).unwrap_or(3);
          let inc = u.arbitrary::<bool>().unwrap_or(false);
          if let Ok(p) = Priority::new(urg, inc) {
            engine.set_priority(keys[idx], p);
          }
        }
      }
      17 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let lim = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| Duration::from_secs(u.int_in_range(1u64..=30).unwrap_or(5)));
          engine.set_limit_for(now, keys[idx], Wait::Body, lim);
        }
      }
      18 => {
        if !keys.is_empty() {
          let idx = u.int_in_range(0usize..=keys.len() - 1).unwrap_or(0);
          let cap = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(0u64..=4096).unwrap_or(512));
          engine.set_max_body(keys[idx], cap);
        }
      }
      19 => {
        let rec = u
          .arbitrary::<bool>()
          .unwrap_or(false)
          .then(|| NonZeroUsize::new(u.int_in_range(1024usize..=16_367).unwrap_or(16_367)))
          .flatten();
        engine.set_record_size(rec);
        engine.set_vectored(u.arbitrary::<bool>().unwrap_or(true));
      }
      20 => {
        engine.shutdown(now);
      }
      _ => {
        if u.arbitrary::<bool>().unwrap_or(true) {
          engine.receive_end(now, u.arbitrary::<bool>().unwrap_or(false), |_| {});
        } else {
          engine.abort(|_| {});
        }
      }
    }

    // Progress, silence, and resource invariants after every call + `fill`.
    engine.fill(now);
    if engine.stage() == Stage::Closed {
      assert!(engine.outbound().is_empty());
    } else {
      assert!(engine.stats().unread() <= u64::from(opts.connection_window()));
      if engine.outbound().is_empty()
        && exposed >= total_taken
        && !engine.deadline().is_some_and(|d| d <= now)
        && engine.is_open()
        && engine.free_streams() > 0
      {
        assert_eq!(
          engine.queued(),
          0,
          "engine left openable requests queued with empty outbound"
        );
      }
    }
  }
});
