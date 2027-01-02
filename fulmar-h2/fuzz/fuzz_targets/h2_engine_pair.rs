//! Fuzz target for `Engine<Client>` talking to `Engine<Server>` over a simulated byte pipe.
//!
//! Asserts panic-freedom, protocol/internal fault freedom between honest engines, `place()`
//! slice fidelity, unread and concurrency bounds, post-close silence, `Unprocessed` safety,
//! and byte-for-byte equality of cleanly completed bodies.
#![no_main]

use fulmar_h2::{
  KeepAlive, Options, Reason, Scheduling,
  engine::{BodyRule, Client, Engine, Inbound, RequestSettings, Role, Server, Stage, StreamKey},
};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, HeadBuilder, Limits, ResponseHead, RetryClass, StatusCode,
  Version,
};
use http_semantics::priority::Priority;
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};
use std::{
  collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
  io::IoSlice,
  num::NonZeroUsize,
  time::{Duration, Instant},
};

const SAMPLE_DATE: [u8; 29] = *b"Sun, 06 Nov 1994 08:49:37 GMT";

#[derive(Default)]
struct Pipe {
  bytes: VecDeque<u8>,
  total_taken: u64,
  exposed: u64,
  wire: u64,
}

impl Pipe {
  /// What the other side can have by now.
  ///
  /// An engine relies on it that its peer has read no octet behind `exposed`: the transport still
  /// holds those, for example in a TLS record that is not complete.
  fn readable(&self) -> usize {
    let held = usize::try_from(self.total_taken - self.exposed).expect("the pipe is in memory");
    self.bytes.len() - held
  }

  /// The transport is gone, and with it the octets that it still held.
  fn cut(&mut self) {
    self.bytes.truncate(self.readable());
    self.total_taken = self.exposed;
  }
}

struct ClientTrack {
  req_id: u32,
  req_sent: Vec<u8>,
  req_finished: bool,
  resp_recv: Vec<u8>,
  resp_ended: bool,
  resp_omit: bool,
  failed: bool,
  stopped: bool,
  stopped_reading: bool,
}

struct ServerTrack {
  req_recv: Vec<u8>,
  req_ended: bool,
  responded: bool,
  resp_omit: bool,
  resp_sent: Vec<u8>,
  resp_finished: bool,
  failed: bool,
  stopped_reading: bool,
}

fn take_chunk<Ro: Role>(
  engine: &mut Engine<Ro, Bytes>,
  now: Instant,
  take_limit: usize,
  expose: bool,
  pipe: &mut Pipe,
) {
  engine.fill(now);
  let len = engine.outbound().len();
  if len == 0 {
    if expose && pipe.exposed < pipe.total_taken {
      pipe.exposed = pipe.total_taken;
      engine.written(now, pipe.exposed, pipe.wire);
    }
    return;
  }
  let take = take_limit.clamp(1, len);
  let mut buf = Vec::with_capacity(take);
  {
    let mut slices = [IoSlice::new(&[]); 16];
    let n = engine.outbound().slices(&mut slices);
    for s in &slices[..n] {
      let need = take.saturating_sub(buf.len());
      if need == 0 {
        break;
      }
      let take_here = s.len().min(need);
      buf.extend_from_slice(&s[..take_here]);
    }
  }
  let actually = buf.len();
  if actually == 0 {
    return;
  }
  engine.taken(actually).expect("taken in range");
  pipe.bytes.extend(buf);
  pipe.total_taken = pipe.total_taken.saturating_add(actually as u64);
  pipe.wire = pipe.wire.saturating_add(actually as u64);
  if expose {
    pipe.exposed = pipe.total_taken;
  }
  engine.written(now, pipe.exposed, pipe.wire);
}

fuzz_target!(|data: &[u8]| {
  let mut u = Unstructured::new(data);
  let max_conc = u.int_in_range(1u32..=8).unwrap_or(4);
  let burst = if u.arbitrary::<bool>().unwrap_or(true) {
    16_384
  } else {
    32_768
  };
  let sched = match u.int_in_range(0u8..=2).unwrap_or(0) {
    0 => Scheduling::Auto,
    1 => Scheduling::Share,
    _ => Scheduling::Rfc9218,
  };
  let srv_max_body = u
    .arbitrary::<bool>()
    .unwrap_or(false)
    .then(|| u.int_in_range(0u64..=2048).unwrap_or(512));

  let mut cli_opts = Options::client()
    .with_max_concurrent_streams(max_conc)
    .with_max_queued(16)
    .with_write_burst(burst);
  let mut srv_opts = Options::server()
    .with_limits(Limits::server().with_max_body_bytes(srv_max_body))
    .with_max_concurrent_streams(max_conc)
    .with_write_burst(burst)
    .with_scheduling(sched)
    .with_keep_alive(None);
  if u.arbitrary::<bool>().unwrap_or(false) {
    let ka = KeepAlive::new(Duration::from_secs(20)).with_timeout(Duration::from_secs(10));
    cli_opts = cli_opts.with_keep_alive(Some(ka));
    srv_opts = srv_opts.with_keep_alive(Some(ka));
  }

  let mut now = Instant::now();
  let Ok(mut client) = Engine::<Client, Bytes>::new(&cli_opts, now) else {
    return;
  };
  let Ok(mut server) = Engine::<Server, Bytes>::new(&srv_opts, now) else {
    return;
  };
  server.set_date(SAMPLE_DATE);

  let mut c_to_s = Pipe::default();
  let mut s_to_c = Pipe::default();

  let mut next_req_id: u32 = 1;
  let mut c_keys: Vec<StreamKey> = Vec::new();
  let mut s_keys: Vec<StreamKey> = Vec::new();
  let mut c_tracks: HashMap<StreamKey, ClientTrack> = HashMap::new();
  let mut s_tracks: HashMap<StreamKey, ServerTrack> = HashMap::new();
  let mut seen_by_server: BTreeSet<u32> = BTreeSet::new();
  let mut unprocessed_ids: BTreeSet<u32> = BTreeSet::new();
  let mut s_req_by_id: BTreeMap<u32, StreamKey> = BTreeMap::new();

  for _ in 0..160 {
    let Ok(op) = u.int_in_range(0u8..=21) else {
      break;
    };
    let was_closed = (
      client.stage() == Stage::Closed,
      server.stage() == Stage::Closed,
    );
    match op {
      0 | 1 => {
        let kind = u.int_in_range(0u8..=2).unwrap_or(0);
        let (method, end, len) = match kind {
          0 => (b"GET".as_slice(), true, BodyLength::Exact(0)),
          1 => (b"HEAD".as_slice(), true, BodyLength::Exact(0)),
          _ => (b"POST".as_slice(), false, BodyLength::Unknown),
        };
        let req_id = next_req_id;
        let id_str = req_id.to_string();
        let mut b = HeadBuilder::new(Version::H2);
        b.method(method);
        b.scheme(b"https");
        b.authority(b"pair.example");
        b.path(b"/p");
        let _ = b.field(b"x-req-id", id_str.as_bytes(), false);
        if let Ok(head) = b.take_request()
          && let Ok(k) = client.request(now, head, len, end, RequestSettings::default())
        {
          next_req_id = next_req_id.saturating_add(1);
          c_keys.push(k);
          c_tracks.insert(
            k,
            ClientTrack {
              req_id,
              req_sent: Vec::new(),
              req_finished: end,
              resp_recv: Vec::new(),
              resp_ended: false,
              resp_omit: kind == 1,
              failed: false,
              stopped: false,
              stopped_reading: false,
            },
          );
        }
      }
      2 => {
        if !c_keys.is_empty() {
          let idx = u.int_in_range(0usize..=c_keys.len() - 1).unwrap_or(0);
          let k = c_keys[idx];
          let len = u.int_in_range(1usize..=512).unwrap_or(16);
          let byte = u.arbitrary::<u8>().unwrap_or(b'c');
          let chunk = vec![byte; len];
          if client.send(now, k, Bytes::from(chunk.clone())).is_ok()
            && let Some(tr) = c_tracks.get_mut(&k)
          {
            tr.req_sent.extend_from_slice(&chunk);
          }
        }
      }
      3 => {
        if !c_keys.is_empty() {
          let idx = u.int_in_range(0usize..=c_keys.len() - 1).unwrap_or(0);
          let k = c_keys[idx];
          let trailers = if u.arbitrary::<bool>().unwrap_or(false) {
            let mut f = Fields::new();
            let _ = f.append("x-cli-tr", b"1");
            Some(f)
          } else {
            None
          };
          if client.finish(now, k, trailers).is_ok()
            && let Some(tr) = c_tracks.get_mut(&k)
          {
            tr.req_finished = true;
          }
        }
      }
      4 => {
        if !s_keys.is_empty() {
          let idx = u.int_in_range(0usize..=s_keys.len() - 1).unwrap_or(0);
          let k = s_keys[idx];
          let status = match u.int_in_range(0u8..=3).unwrap_or(0) {
            0 => StatusCode::OK,
            1 => StatusCode::NO_CONTENT,
            2 => StatusCode::NOT_MODIFIED,
            _ => StatusCode::NOT_FOUND,
          };
          let mut head = ResponseHead::new(status);
          let _ = head.fields_mut().append("x-srv", b"ok");
          if u.arbitrary::<bool>().unwrap_or(false) {
            // The whole answer is in hand.
            let body = vec![b'w'; u.int_in_range(0usize..=4096).unwrap_or(16)];
            let length = BodyLength::Exact(body.len() as u64);
            if server
              .respond_whole(now, k, &head, length, Bytes::from(body.clone()))
              .is_ok()
              && let Some(tr) = s_tracks.get_mut(&k)
            {
              tr.responded = true;
              tr.resp_sent = body;
              tr.resp_finished = true;
            }
          } else {
            let end = u.arbitrary::<bool>().unwrap_or(false);
            let length = if end {
              BodyLength::Exact(0)
            } else {
              BodyLength::Unknown
            };
            if let Ok(rule) = server.respond(now, k, head, length, end)
              && let Some(tr) = s_tracks.get_mut(&k)
            {
              tr.responded = true;
              tr.resp_omit = rule == BodyRule::Omit;
              if end || rule == BodyRule::Omit {
                tr.resp_finished = true;
              }
            }
          }
        }
      }
      5 => {
        if !s_keys.is_empty() {
          let idx = u.int_in_range(0usize..=s_keys.len() - 1).unwrap_or(0);
          let k = s_keys[idx];
          let status = if u.arbitrary::<bool>().unwrap_or(true) {
            StatusCode::CONTINUE
          } else {
            StatusCode::EARLY_HINTS
          };
          let head = ResponseHead::new(status);
          let _ = server.inform(k, &head);
        }
      }
      6 => {
        if !s_keys.is_empty() {
          let idx = u.int_in_range(0usize..=s_keys.len() - 1).unwrap_or(0);
          let k = s_keys[idx];
          let len = u.int_in_range(1usize..=512).unwrap_or(16);
          let byte = u.arbitrary::<u8>().unwrap_or(b's');
          let chunk = vec![byte; len];
          if server.send(now, k, Bytes::from(chunk.clone())).is_ok()
            && let Some(tr) = s_tracks.get_mut(&k)
          {
            tr.resp_sent.extend_from_slice(&chunk);
          }
        }
      }
      7 => {
        if !s_keys.is_empty() {
          let idx = u.int_in_range(0usize..=s_keys.len() - 1).unwrap_or(0);
          let k = s_keys[idx];
          let trailers = if u.arbitrary::<bool>().unwrap_or(false) {
            let mut f = Fields::new();
            let _ = f.append("x-srv-tr", b"1");
            Some(f)
          } else {
            None
          };
          if server.finish(now, k, trailers).is_ok()
            && let Some(tr) = s_tracks.get_mut(&k)
          {
            tr.resp_finished = true;
          }
        }
      }
      8 | 9 => {
        let take_limit = u.int_in_range(1usize..=4096).unwrap_or(1024);
        let expose = u.arbitrary::<bool>().unwrap_or(true);
        take_chunk(&mut client, now, take_limit, expose, &mut c_to_s);
      }
      10 | 11 => {
        let readable = c_to_s.readable();
        if readable > 0 && !matches!(server.stage(), Stage::Closing | Stage::Closed) {
          let n = u.int_in_range(1usize..=readable).unwrap_or(readable);
          let chunk: Vec<u8> = c_to_s.bytes.drain(..n).collect();
          let mut consumed_keys: Vec<(StreamKey, usize)> = Vec::new();
          let res = server.receive(now, &chunk, |item| match item {
            Inbound::Request(mut req) => {
              let k = req.key();
              let is_end = req.is_end();
              let req_id = req
                .head()
                .and_then(|h| h.fields().get("x-req-id"))
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|s| s.parse::<u32>().ok());
              if let Some(id) = req_id {
                assert!(
                  !unprocessed_ids.contains(&id),
                  "server saw request {} after client classified it Unprocessed",
                  id
                );
                seen_by_server.insert(id);
                s_req_by_id.insert(id, k);
              }
              s_keys.push(k);
              s_tracks.insert(
                k,
                ServerTrack {
                  req_recv: Vec::new(),
                  req_ended: is_end,
                  responded: false,
                  resp_omit: false,
                  resp_sent: Vec::new(),
                  resp_finished: false,
                  failed: false,
                  stopped_reading: false,
                },
              );
            }
            Inbound::Data(d) => {
              assert_eq!(&chunk[d.place()], d.payload());
              let k = d.key();
              let len = d.payload().len();
              if let Some(tr) = s_tracks.get_mut(&k) {
                tr.req_recv.extend_from_slice(d.payload());
                if d.is_end() {
                  tr.req_ended = true;
                }
              }
              consumed_keys.push((k, len));
            }
            Inbound::Trailers(t) => {
              if let Some(tr) = s_tracks.get_mut(&t.key()) {
                tr.req_ended = true;
              }
            }
            Inbound::Failed(f) => {
              assert!(
                !matches!(f.fault().kind(), ErrorKind::Protocol | ErrorKind::Internal),
                "honest server stream failed with {:?}",
                f.fault()
              );
              if let Some(tr) = s_tracks.get_mut(&f.key()) {
                tr.failed = true;
              }
            }
            Inbound::BodyTooLong(k) => {
              if let Some(tr) = s_tracks.get_mut(&k) {
                tr.stopped_reading = true;
              }
            }
            _ => {}
          });
          if let Err(fault) = res {
            assert!(
              !matches!(fault.kind(), ErrorKind::Protocol | ErrorKind::Internal),
              "honest server connection faulted with {:?}",
              fault
            );
          }
          for (k, len) in consumed_keys {
            server.consumed(now, k, len, true);
          }
        }
      }
      12 | 13 => {
        let take_limit = u.int_in_range(1usize..=4096).unwrap_or(1024);
        let expose = u.arbitrary::<bool>().unwrap_or(true);
        take_chunk(&mut server, now, take_limit, expose, &mut s_to_c);
      }
      14 | 15 => {
        let readable = s_to_c.readable();
        if readable > 0 && !matches!(client.stage(), Stage::Closing | Stage::Closed) {
          let n = u.int_in_range(1usize..=readable).unwrap_or(readable);
          let chunk: Vec<u8> = s_to_c.bytes.drain(..n).collect();
          let mut consumed_keys: Vec<(StreamKey, usize)> = Vec::new();
          let res = client.receive(now, &chunk, |item| match item {
            Inbound::Response(mut resp) => {
              let k = resp.key();
              let is_end = resp.is_end();
              let status = resp.head().map(|h| h.status());
              if let Some(tr) = c_tracks.get_mut(&k) {
                if matches!(
                  status,
                  Some(StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
                ) {
                  tr.resp_omit = true;
                }
                if is_end {
                  tr.resp_ended = true;
                }
              }
            }
            Inbound::Data(d) => {
              assert_eq!(&chunk[d.place()], d.payload());
              let k = d.key();
              let len = d.payload().len();
              if let Some(tr) = c_tracks.get_mut(&k) {
                tr.resp_recv.extend_from_slice(d.payload());
                if d.is_end() {
                  tr.resp_ended = true;
                }
              }
              consumed_keys.push((k, len));
            }
            Inbound::Trailers(t) => {
              if let Some(tr) = c_tracks.get_mut(&t.key()) {
                tr.resp_ended = true;
              }
            }
            Inbound::Stopped(k) => {
              if let Some(tr) = c_tracks.get_mut(&k) {
                tr.stopped = true;
              }
            }
            Inbound::Failed(f) => {
              assert!(
                !matches!(f.fault().kind(), ErrorKind::Protocol | ErrorKind::Internal),
                "honest client stream failed with {:?}",
                f.fault()
              );
              if let Some(tr) = c_tracks.get_mut(&f.key()) {
                tr.failed = true;
                if f.fault().retry_class() == RetryClass::Unprocessed {
                  assert!(
                    !seen_by_server.contains(&tr.req_id),
                    "client classified request {} as Unprocessed after server saw it",
                    tr.req_id
                  );
                  unprocessed_ids.insert(tr.req_id);
                }
              }
            }
            _ => {}
          });
          if let Err(fault) = res {
            assert!(
              !matches!(fault.kind(), ErrorKind::Protocol | ErrorKind::Internal),
              "honest client connection faulted with {:?}",
              fault
            );
          }
          for (k, len) in consumed_keys {
            client.consumed(now, k, len, true);
          }
        }
      }
      16 => {
        if !c_keys.is_empty() {
          let idx = u.int_in_range(0usize..=c_keys.len() - 1).unwrap_or(0);
          let k = c_keys[idx];
          match u.int_in_range(0u8..=3).unwrap_or(0) {
            0 => {
              client.reset(now, k, Reason::Cancel);
              if let Some(tr) = c_tracks.get_mut(&k) {
                tr.failed = true;
              }
            }
            1 => {
              client.stop_reading(now, k);
              if let Some(tr) = c_tracks.get_mut(&k) {
                tr.stopped_reading = true;
              }
            }
            2 => {
              client.release(now, k);
              if let Some(tr) = c_tracks.get_mut(&k) {
                tr.stopped_reading = true;
              }
            }
            _ => {
              let urg = u.int_in_range(0u8..=7).unwrap_or(3);
              let inc = u.arbitrary::<bool>().unwrap_or(false);
              if let Ok(p) = Priority::new(urg, inc) {
                client.set_priority(k, p);
              }
            }
          }
        }
      }
      17 => {
        if !s_keys.is_empty() {
          let idx = u.int_in_range(0usize..=s_keys.len() - 1).unwrap_or(0);
          let k = s_keys[idx];
          match u.int_in_range(0u8..=3).unwrap_or(0) {
            0 => {
              server.reset(now, k, Reason::Cancel);
              if let Some(tr) = s_tracks.get_mut(&k) {
                tr.failed = true;
              }
            }
            1 => {
              server.stop_reading(now, k);
              if let Some(tr) = s_tracks.get_mut(&k) {
                tr.stopped_reading = true;
              }
            }
            2 => {
              server.release(now, k);
              if let Some(tr) = s_tracks.get_mut(&k) {
                tr.stopped_reading = true;
              }
            }
            _ => {
              let urg = u.int_in_range(0u8..=7).unwrap_or(3);
              let inc = u.arbitrary::<bool>().unwrap_or(false);
              if let Ok(p) = Priority::new(urg, inc) {
                server.set_priority(k, p);
              }
            }
          }
        }
      }
      18 => {
        now += Duration::from_secs(u.int_in_range(0u64..=15).unwrap_or(1));
        if let Err(fault) = client.handle_deadline(now, |item| {
          if let Inbound::Failed(f) = item
            && let Some(tr) = c_tracks.get_mut(&f.key())
          {
            tr.failed = true;
            if f.fault().retry_class() == RetryClass::Unprocessed {
              assert!(!seen_by_server.contains(&tr.req_id));
              unprocessed_ids.insert(tr.req_id);
            }
          }
        }) {
          assert!(
            !matches!(fault.kind(), ErrorKind::Protocol | ErrorKind::Internal),
            "honest client deadline faulted with {:?}",
            fault
          );
        }
        if let Err(fault) = server.handle_deadline(now, |item| {
          if let Inbound::Failed(f) = item
            && let Some(tr) = s_tracks.get_mut(&f.key())
          {
            tr.failed = true;
          }
        }) {
          assert!(
            !matches!(fault.kind(), ErrorKind::Protocol | ErrorKind::Internal),
            "honest server deadline faulted with {:?}",
            fault
          );
        }
      }
      19 => {
        let rec = u
          .arbitrary::<bool>()
          .unwrap_or(false)
          .then(|| NonZeroUsize::new(16_367))
          .flatten();
        client.set_record_size(rec);
        server.set_record_size(rec);
        let vec_on = u.arbitrary::<bool>().unwrap_or(true);
        client.set_vectored(vec_on);
        server.set_vectored(vec_on);
      }
      20 => {
        if u.arbitrary::<bool>().unwrap_or(true) {
          server.shutdown(now);
        } else {
          client.shutdown(now);
        }
      }
      _ => {
        let failed_cut = u.arbitrary::<bool>().unwrap_or(false);
        if u.arbitrary::<bool>().unwrap_or(true) {
          client.receive_end(now, failed_cut, |item| {
            if let Inbound::Failed(f) = item
              && let Some(tr) = c_tracks.get_mut(&f.key())
            {
              tr.failed = true;
              if f.fault().retry_class() == RetryClass::Unprocessed {
                assert!(!seen_by_server.contains(&tr.req_id));
                unprocessed_ids.insert(tr.req_id);
              }
            }
          });
        } else {
          server.receive_end(now, failed_cut, |item| {
            if let Inbound::Failed(f) = item
              && let Some(tr) = s_tracks.get_mut(&f.key())
            {
              tr.failed = true;
            }
          });
        }
      }
    }

    // Only a clock or the end of the transport closes an engine in one of the steps above. One that
    // ends in order is closed by `written`, when everything is out.
    if matches!(op, 18 | 21) {
      if !was_closed.0 && client.stage() == Stage::Closed {
        c_to_s.cut();
      }
      if !was_closed.1 && server.stage() == Stage::Closed {
        s_to_c.cut();
      }
    }

    client.fill(now);
    server.fill(now);

    if client.stage() == Stage::Closed {
      assert!(client.outbound().is_empty());
    } else {
      assert!(client.stats().unread() <= u64::from(cli_opts.connection_window()));
    }
    if server.stage() == Stage::Closed {
      assert!(server.outbound().is_empty());
    } else {
      assert!(server.stats().unread() <= u64::from(srv_opts.connection_window()));
      assert!(server.stats().open() <= srv_opts.max_concurrent_streams() as usize);
    }
  }

  // Verify byte-for-byte equality on every exchange that completed cleanly on both sides.
  for &ck in &c_keys {
    let Some(c_tr) = c_tracks.get(&ck) else {
      continue;
    };
    if c_tr.failed {
      continue;
    }
    let Some(&sk) = s_req_by_id.get(&c_tr.req_id) else {
      continue;
    };
    let Some(s_tr) = s_tracks.get(&sk) else {
      continue;
    };
    if s_tr.failed {
      continue;
    }
    if c_tr.req_finished && s_tr.req_ended && !s_tr.stopped_reading && !c_tr.stopped {
      assert_eq!(s_tr.req_recv, c_tr.req_sent);
    }
    if s_tr.responded
      && s_tr.resp_finished
      && c_tr.resp_ended
      && !c_tr.resp_omit
      && !s_tr.resp_omit
      && !c_tr.stopped_reading
    {
      assert_eq!(c_tr.resp_recv, s_tr.resp_sent);
    }
  }
});
