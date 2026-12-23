//! Fuzz target: RFC 9204 QPACK dynamic table over the public `Connection`
//! state machine — both an encoder/decoder loop with random
//! partial writes, out-of-order delivery, blocked streams, acks, and resets,
//! and direct adversarial byte feeds to QPACK encoder/decoder/request streams.
#![no_main]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use h3_proto::{
  Client, Connection, Error, Event, Frame, General, H3Error, HeaderField, Server, StreamId,
  StreamKind, StreamRole,
};
use libfuzzer_sys::fuzz_target;

type ExpectedFields = Vec<(String, Vec<u8>, bool)>;

fn build_request_headers(seed_a: u8, seed_b: u8) -> ExpectedFields {
  let methods: [&str; 2] = ["GET", "POST"];
  let authorities: [&str; 2] = ["a.example", "b.example"];
  let paths: [&str; 4] = ["/", "/items", "/search?q=1", "/assets/app.js"];
  let dyn_names: [&str; 4] = ["x-dyn-a", "x-dyn-b", "x-dyn-c", "x-dyn-d"];
  let long_val: Vec<u8> = vec![b'v'; 64];
  let obs_val: Vec<u8> = vec![b'o', b'b', b's', 0x80, 0xfe, 0xff];

  let mut out: ExpectedFields = Vec::with_capacity(8);
  out.push((
    String::from(":method"),
    methods[usize::from(seed_a & 1)].as_bytes().to_vec(),
    false,
  ));
  out.push((String::from(":scheme"), b"https".to_vec(), false));
  out.push((
    String::from(":authority"),
    authorities[usize::from((seed_a >> 1) & 1)]
      .as_bytes()
      .to_vec(),
    false,
  ));
  out.push((
    String::from(":path"),
    paths[usize::from((seed_a >> 2) & 3)].as_bytes().to_vec(),
    false,
  ));

  let extra_count = usize::from(seed_b & 3) + 1;
  for i in 0..extra_count {
    let tag = seed_a.wrapping_add(seed_b.wrapping_mul(u8::try_from(i + 1).unwrap_or(1)));
    match tag % 7 {
      0 | 1 => {
        let name = dyn_names[usize::from(tag >> 3) & 3];
        let val = format!("val-{}", tag & 7).into_bytes();
        out.push((String::from(name), val, false));
      }
      2 => {
        let name = dyn_names[usize::from(tag >> 2) & 3];
        out.push((String::from(name), long_val.clone(), false));
      }
      3 => {
        out.push((
          String::from("accept"),
          b"application/octet-stream".to_vec(),
          false,
        ));
      }
      4 => {
        out.push((
          String::from("x-secret"),
          format!("tok-{}", tag & 15).into_bytes(),
          true,
        ));
      }
      5 => {
        let (name, val): (&str, &[u8]) = if (tag & 1) == 0 {
          ("authorization", b"Bearer secret-token")
        } else {
          ("cookie", b"sid=42")
        };
        out.push((String::from(name), val.to_vec(), false));
      }
      _ => {
        out.push((String::from("x-obs"), obs_val.clone(), false));
      }
    }
  }
  out
}

fn expected_never_index(name: &str, explicit_ni: bool) -> bool {
  explicit_ni
    || matches!(
      name,
      "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    )
}

fn as_header_fields(fields: &ExpectedFields) -> Vec<HeaderField<'_>> {
  fields
    .iter()
    .map(|(n, v, ni)| HeaderField::with_never_index(n.as_str(), v.as_slice(), *ni))
    .collect()
}

struct FuzzLoop {
  client: Connection<'static, 'static, 'static, 'static, 'static, Client, General>,
  server: Connection<'static, 'static, 'static, 'static, 'static, Server, General>,
  c_ctrl: StreamId,
  c_enc: StreamId,
  c_dec: StreamId,
  s_dec: StreamId,
  net_c_enc: VecDeque<u8>,
  net_s_dec: VecDeque<u8>,
  net_c_req: BTreeMap<u64, VecDeque<u8>>,
  net_c_fin: BTreeSet<u64>,
  client_open_send: BTreeSet<u64>,
  server_live: BTreeSet<u64>,
  server_blocked: BTreeSet<u64>,
  unblocked_queue: VecDeque<u64>,
  dead: BTreeSet<u64>,
  sent_req: BTreeMap<u64, ExpectedFields>,
  sent_trl: BTreeMap<u64, ExpectedFields>,
  decoded_req: BTreeMap<u64, ExpectedFields>,
  decoded_trl: BTreeMap<u64, ExpectedFields>,
  next_sid: u64,
  client_unpolled_resets: usize,
  server_unpolled_resets: usize,
  sc: [u8; 4096],
}

impl FuzzLoop {
  fn new(table_cap: usize, max_blocked: u64, enc_cap: usize) -> Self {
    let mut sc = [0u8; 4096];
    let mut client = Connection::<Client, General>::new();
    let mut server = Connection::<Server, General>::new();
    client
      .configure_qpack(table_cap, max_blocked, enc_cap)
      .expect("client configure_qpack");
    server
      .configure_qpack(table_cap, max_blocked, enc_cap)
      .expect("server configure_qpack");
    client.start().expect("client start");
    server.start().expect("server start");

    let (c_ctrl, c_enc, c_dec) = (StreamId::new(2), StreamId::new(6), StreamId::new(10));
    let (s_ctrl, s_enc, s_dec) = (StreamId::new(3), StreamId::new(7), StreamId::new(11));
    client.provide_stream(StreamRole::ControlOut, c_ctrl);
    client.provide_stream(StreamRole::QpackEncOut, c_enc);
    client.provide_stream(StreamRole::QpackDecOut, c_dec);
    server.provide_stream(StreamRole::ControlOut, s_ctrl);
    server.provide_stream(StreamRole::QpackEncOut, s_enc);
    server.provide_stream(StreamRole::QpackDecOut, s_dec);

    while let Some(tx) = client.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let mut flat = Vec::with_capacity(tx.len());
        for seg in tx.segments() {
          flat.extend_from_slice(seg);
        }
        let mut f = server
          .handle_stream(sid, &flat, &mut sc)
          .expect("client setup stream");
        while f.next().expect("client setup frame").is_some() {}
      }
    }
    while let Some(tx) = server.poll_transmit() {
      if let StreamKind::Existing(sid) = tx.kind() {
        let mut flat = Vec::with_capacity(tx.len());
        for seg in tx.segments() {
          flat.extend_from_slice(seg);
        }
        let mut f = client
          .handle_stream(sid, &flat, &mut sc)
          .expect("server setup stream");
        while f.next().expect("server setup frame").is_some() {}
      }
    }

    Self {
      client,
      server,
      c_ctrl,
      c_enc,
      c_dec,
      s_dec,
      net_c_enc: VecDeque::new(),
      net_s_dec: VecDeque::new(),
      net_c_req: BTreeMap::new(),
      net_c_fin: BTreeSet::new(),
      client_open_send: BTreeSet::new(),
      server_live: BTreeSet::new(),
      server_blocked: BTreeSet::new(),
      unblocked_queue: VecDeque::new(),
      dead: BTreeSet::new(),
      sent_req: BTreeMap::new(),
      sent_trl: BTreeMap::new(),
      decoded_req: BTreeMap::new(),
      decoded_trl: BTreeMap::new(),
      next_sid: 0,
      client_unpolled_resets: 0,
      server_unpolled_resets: 0,
      sc,
    }
  }

  fn drain_server_events(&mut self) {
    while let Some(ev) = self.server.poll_event() {
      match ev {
        Event::ConnError(e) => panic!("unexpected server ConnError: {e:?}"),
        Event::StreamUnblocked(sid) => {
          let id = sid.get();
          self.server_blocked.remove(&id);
          if !self.dead.contains(&id) {
            self.unblocked_queue.push_back(id);
          }
        }
        _ => {}
      }
    }
  }

  fn drain_client_events(&mut self) {
    while let Some(ev) = self.client.poll_event() {
      if let Event::ConnError(e) = ev {
        panic!("unexpected client ConnError: {e:?}");
      }
    }
  }

  fn feed_server_request(&mut self, sid_u64: u64, chunk: &[u8]) -> bool {
    let sid = StreamId::new(sid_u64);
    let consumed = match self.server.handle_stream(sid, chunk, &mut self.sc) {
      Ok(mut frames) => {
        while let Some(frame) = frames.next().expect("server request frame must decode") {
          match frame {
            Frame::Request(mut hs) => {
              let mut got = Vec::new();
              while let Some(p) = hs.next().expect("request header pair") {
                got.push((String::from(p.name()), p.value().to_vec(), p.never_index()));
              }
              self.decoded_req.insert(sid_u64, got);
            }
            Frame::Trailers(mut hs) => {
              let mut got = Vec::new();
              while let Some(p) = hs.next().expect("trailer header pair") {
                got.push((String::from(p.name()), p.value().to_vec(), p.never_index()));
              }
              self.decoded_trl.insert(sid_u64, got);
            }
            Frame::Data(_) => {}
            _ => panic!("unexpected frame variant on server request stream"),
          }
        }
        true
      }
      Err(Error::Blocked) => {
        self.server_blocked.insert(sid_u64);
        false
      }
      Err(e) => panic!("unexpected server handle_stream error on stream {sid_u64}: {e:?}"),
    };
    self.drain_server_events();
    consumed
  }

  fn poll_client(&mut self, partial: Option<u8>) -> bool {
    let Some(tx) = self.client.poll_transmit() else {
      return false;
    };
    let kind = tx.kind();
    let fin = tx.fin();
    let mut flat = Vec::with_capacity(tx.len());
    for seg in tx.segments() {
      flat.extend_from_slice(seg);
    }
    match kind {
      StreamKind::Existing(sid) => {
        let (take, explicit_consume) = match partial {
          Some(sel) if !flat.is_empty() => {
            let mode = usize::from(sel) % (flat.len() + 2);
            if mode == flat.len() + 1 {
              (flat.len(), false)
            } else {
              (mode, true)
            }
          }
          _ => (flat.len(), !flat.is_empty()),
        };
        if sid == self.c_enc {
          self.net_c_enc.extend(&flat[..take]);
        } else if sid != self.c_ctrl && sid != self.c_dec && !self.dead.contains(&sid.get()) {
          self
            .net_c_req
            .entry(sid.get())
            .or_default()
            .extend(&flat[..take]);
          if take == flat.len() && fin {
            self.net_c_fin.insert(sid.get());
          }
        }
        if explicit_consume {
          self.client.consume_transmit(take);
        }
      }
      StreamKind::ResetStream { id, code } => {
        self.client_unpolled_resets = self.client_unpolled_resets.saturating_sub(1);
        let id_u64 = id.get();
        self.dead.insert(id_u64);
        self.net_c_req.remove(&id_u64);
        self.net_c_fin.remove(&id_u64);
        self.server_blocked.remove(&id_u64);
        if self.server_live.remove(&id_u64) {
          self.server.handle_stream_reset(id, code);
          self.drain_server_events();
        }
      }
      StreamKind::StopSending { .. } => {}
      other => panic!("unexpected client transmit kind: {other:?}"),
    }
    self.drain_client_events();
    true
  }

  fn poll_server(&mut self, partial: Option<u8>) -> bool {
    let Some(tx) = self.server.poll_transmit() else {
      return false;
    };
    let kind = tx.kind();
    let mut flat = Vec::with_capacity(tx.len());
    for seg in tx.segments() {
      flat.extend_from_slice(seg);
    }
    match kind {
      StreamKind::Existing(sid) => {
        let (take, explicit_consume) = match partial {
          Some(sel) if !flat.is_empty() => {
            let mode = usize::from(sel) % (flat.len() + 2);
            if mode == flat.len() + 1 {
              (flat.len(), false)
            } else {
              (mode, true)
            }
          }
          _ => (flat.len(), !flat.is_empty()),
        };
        if sid == self.s_dec {
          self.net_s_dec.extend(&flat[..take]);
        }
        if explicit_consume {
          self.server.consume_transmit(take);
        }
      }
      StreamKind::ResetStream { id, code } => {
        self.server_unpolled_resets = self.server_unpolled_resets.saturating_sub(1);
        self.dead.insert(id.get());
        self.client_open_send.remove(&id.get());
        self.client.handle_stream_reset(id, code);
        self.drain_client_events();
      }
      StreamKind::StopSending { .. } => {}
      other => panic!("unexpected server transmit kind: {other:?}"),
    }
    true
  }

  fn step(&mut self, op: u8, a: u8, b: u8) {
    match op % 10 {
      0..=2 => {
        if self.sent_req.len() < 16 {
          let sid_u64 = self.next_sid;
          let sid = StreamId::new(sid_u64);
          let fields = build_request_headers(a, b);
          let hf = as_header_fields(&fields);
          match self.client.open_request(sid, &hf[..]) {
            Ok(()) => {
              self.next_sid += 4;
              self.server.provide_stream(StreamRole::Request, sid);
              self.sent_req.insert(sid_u64, fields);
              self.client_open_send.insert(sid_u64);
              self.server_live.insert(sid_u64);
            }
            Err(Error::WouldBlock) => {}
            Err(e) => panic!("unexpected open_request error: {e:?}"),
          }
        }
      }
      3 => {
        if !self.client_open_send.is_empty() {
          let idx = usize::from(a) % self.client_open_send.len();
          let sid_u64 = *self.client_open_send.iter().nth(idx).unwrap();
          let sid = StreamId::new(sid_u64);
          let trl = vec![(
            String::from("x-trl"),
            format!("t-{}", b & 7).into_bytes(),
            (b & 8) != 0,
          )];
          let hf = as_header_fields(&trl);
          match self.client.send_trailers(sid, &hf[..]) {
            Ok(()) => {
              self.sent_trl.insert(sid_u64, trl);
              self.client_open_send.remove(&sid_u64);
              let _ = self.client.finish(sid);
            }
            Err(Error::WouldBlock) => {}
            Err(e) => panic!("unexpected send_trailers error: {e:?}"),
          }
        }
      }
      4 | 5 => {
        let _ = self.poll_client(Some(a));
      }
      6 => {
        if !self.net_c_enc.is_empty() {
          let k = (usize::from(a) % self.net_c_enc.len()) + 1;
          let bytes: Vec<u8> = self.net_c_enc.drain(..k).collect();
          {
            let mut f = self
              .server
              .handle_stream(self.c_enc, &bytes, &mut self.sc)
              .expect("server QpackEncIn");
            while f.next().expect("server QpackEncIn frame").is_some() {}
          }
          self.drain_server_events();
        }
      }
      7 => {
        if let Some(sid_u64) = self.unblocked_queue.pop_front() {
          if !self.dead.contains(&sid_u64) && self.server_live.contains(&sid_u64) {
            let _ = self.feed_server_request(sid_u64, &[]);
          }
        } else {
          let ready: Vec<u64> = self
            .net_c_req
            .iter()
            .filter(|(id, buf)| {
              !buf.is_empty() && !self.dead.contains(*id) && !self.server_blocked.contains(*id)
            })
            .map(|(&id, _)| id)
            .collect();
          if !ready.is_empty() {
            let sid_u64 = ready[usize::from(a) % ready.len()];
            let len = self.net_c_req.get(&sid_u64).map_or(0, VecDeque::len);
            let k = (usize::from(b) % len) + 1;
            let bytes: Vec<u8> = self
              .net_c_req
              .get(&sid_u64)
              .unwrap()
              .iter()
              .take(k)
              .copied()
              .collect();
            if self.feed_server_request(sid_u64, &bytes)
              && let Some(q) = self.net_c_req.get_mut(&sid_u64)
            {
              q.drain(..k);
            }
          }
        }
      }
      8 => {
        let _ = self.poll_server(Some(a));
        if !self.net_s_dec.is_empty() {
          let k = (usize::from(b) % self.net_s_dec.len()) + 1;
          let bytes: Vec<u8> = self.net_s_dec.drain(..k).collect();
          {
            let mut f = self
              .client
              .handle_stream(self.s_dec, &bytes, &mut self.sc)
              .expect("client QpackDecIn");
            while f.next().expect("client QpackDecIn frame").is_some() {}
          }
          self.drain_client_events();
        }
      }
      _ => {
        if self.client_unpolled_resets + self.server_unpolled_resets < 2 {
          if (b & 1) == 0 && !self.client_open_send.is_empty() {
            let idx = usize::from(a) % self.client_open_send.len();
            let sid_u64 = *self.client_open_send.iter().nth(idx).unwrap();
            self.client_open_send.remove(&sid_u64);
            self.dead.insert(sid_u64);
            self
              .client
              .reset_stream(StreamId::new(sid_u64), H3Error::RequestCancelled.code());
            self.client_unpolled_resets += 1;
            self.drain_client_events();
          } else if !self.server_live.is_empty() {
            let idx = usize::from(a) % self.server_live.len();
            let sid_u64 = *self.server_live.iter().nth(idx).unwrap();
            self.server_live.remove(&sid_u64);
            self.server_blocked.remove(&sid_u64);
            self.client_open_send.remove(&sid_u64);
            self.net_c_req.remove(&sid_u64);
            self.net_c_fin.remove(&sid_u64);
            self.dead.insert(sid_u64);
            self
              .server
              .reset_stream(StreamId::new(sid_u64), H3Error::RequestCancelled.code());
            self.server_unpolled_resets += 1;
            self.drain_server_events();
          }
        }
      }
    }
  }

  fn quiesce_and_verify(&mut self) {
    for _ in 0..4000 {
      let mut progress = false;
      while self.poll_client(None) {
        progress = true;
      }
      while self.poll_server(None) {
        progress = true;
      }
      if !self.net_c_enc.is_empty() {
        let bytes: Vec<u8> = self.net_c_enc.drain(..).collect();
        {
          let mut f = self
            .server
            .handle_stream(self.c_enc, &bytes, &mut self.sc)
            .expect("quiesce QpackEncIn");
          while f.next().expect("quiesce QpackEncIn frame").is_some() {}
        }
        self.drain_server_events();
        progress = true;
      }
      while let Some(sid_u64) = self.unblocked_queue.pop_front() {
        if !self.dead.contains(&sid_u64) && self.server_live.contains(&sid_u64) {
          let _ = self.feed_server_request(sid_u64, &[]);
          progress = true;
        }
      }
      let sids: Vec<u64> = self.net_c_req.keys().copied().collect();
      for sid_u64 in sids {
        if self.dead.contains(&sid_u64) || self.server_blocked.contains(&sid_u64) {
          continue;
        }
        let bytes: Vec<u8> = self
          .net_c_req
          .get(&sid_u64)
          .map(|q| q.iter().copied().collect())
          .unwrap_or_default();
        if bytes.is_empty() {
          continue;
        }
        if self.feed_server_request(sid_u64, &bytes) {
          if let Some(q) = self.net_c_req.get_mut(&sid_u64) {
            q.clear();
          }
          progress = true;
        }
      }
      let fins: Vec<u64> = self.net_c_fin.iter().copied().collect();
      for sid_u64 in fins {
        if !self.dead.contains(&sid_u64)
          && self.server_live.contains(&sid_u64)
          && self.net_c_req.get(&sid_u64).is_none_or(VecDeque::is_empty)
          && self.server.handle_stream_fin(StreamId::new(sid_u64)) != Err(Error::Blocked)
        {
          self.net_c_fin.remove(&sid_u64);
          self.drain_server_events();
          progress = true;
        }
      }
      if !self.net_s_dec.is_empty() {
        let bytes: Vec<u8> = self.net_s_dec.drain(..).collect();
        {
          let mut f = self
            .client
            .handle_stream(self.s_dec, &bytes, &mut self.sc)
            .expect("quiesce QpackDecIn");
          while f.next().expect("quiesce QpackDecIn frame").is_some() {}
        }
        self.drain_client_events();
        progress = true;
      }
      if !progress {
        break;
      }
    }

    self.drain_client_events();
    self.drain_server_events();
    assert_eq!(self.server.qpack_blocked_streams(), 0);
    for (sid, expected) in &self.sent_req {
      if self.dead.contains(sid) {
        continue;
      }
      let got = self
        .decoded_req
        .get(sid)
        .expect("non-reset request must decode");
      assert_eq!(got.len(), expected.len());
      for ((gn, gv, gni), (en, ev, eni)) in got.iter().zip(expected.iter()) {
        assert_eq!(gn, en);
        assert_eq!(gv, ev);
        if expected_never_index(en, *eni) {
          assert!(*gni);
        }
      }
    }
    for (sid, expected) in &self.sent_trl {
      if self.dead.contains(sid) {
        continue;
      }
      let got = self
        .decoded_trl
        .get(sid)
        .expect("non-reset trailers must decode");
      assert_eq!(got.len(), expected.len());
      for ((gn, gv, gni), (en, ev, eni)) in got.iter().zip(expected.iter()) {
        assert_eq!(gn, en);
        assert_eq!(gv, ev);
        if expected_never_index(en, *eni) {
          assert!(*gni);
        }
      }
    }
  }
}

fn fuzz_connection_loop(data: &[u8]) {
  if data.len() < 4 {
    return;
  }
  let table_cap = 128 + usize::from(data[0]) * 2;
  let max_blocked = u64::from(data[1] % 7);
  let enc_cap = match data[2] % 3 {
    0 => 0,
    1 => table_cap / 2,
    _ => table_cap,
  };
  let mut h = FuzzLoop::new(table_cap, max_blocked, enc_cap);
  for chunk in data[3..].chunks_exact(3).take(48) {
    h.step(chunk[0], chunk[1], chunk[2]);
  }
  h.quiesce_and_verify();
}

fn fuzz_raw_wire(data: &[u8]) {
  if data.len() < 4 {
    return;
  }
  let max_cap = usize::from(data[0]).saturating_mul(16);
  let max_blocked = u64::from(data[1] & 0x07);
  let enc_len = usize::from(data[2]).min(data.len().saturating_sub(3));
  let rest = &data[3..];
  let (enc_bytes, tail) = rest.split_at(enc_len);
  let split = tail.len() / 2;
  let (req_bytes, dec_bytes) = tail.split_at(split);

  let mut server = Connection::<Server, General>::new();
  if server
    .configure_qpack(max_cap, max_blocked, max_cap)
    .is_err()
  {
    return;
  }
  let _ = server.start();
  server.provide_stream(StreamRole::ControlOut, StreamId::new(3));
  server.provide_stream(StreamRole::QpackEncOut, StreamId::new(7));
  server.provide_stream(StreamRole::QpackDecOut, StreamId::new(11));
  while server.poll_transmit().is_some() {}

  let mut sc = [0u8; 4096];
  if let Ok(mut f) = server.handle_stream(StreamId::new(2), &[0x00, 0x04, 0x00], &mut sc) {
    while matches!(f.next(), Ok(Some(_))) {}
  }

  let mut enc_wire = Vec::with_capacity(1 + enc_bytes.len());
  enc_wire.push(0x02);
  enc_wire.extend_from_slice(enc_bytes);
  if let Ok(mut f) = server.handle_stream(StreamId::new(6), &enc_wire, &mut sc) {
    while matches!(f.next(), Ok(Some(_))) {}
  }

  let mut dec_wire = Vec::with_capacity(1 + dec_bytes.len());
  dec_wire.push(0x03);
  dec_wire.extend_from_slice(dec_bytes);
  if let Ok(mut f) = server.handle_stream(StreamId::new(10), &dec_wire, &mut sc) {
    while matches!(f.next(), Ok(Some(_))) {}
  }

  server.provide_stream(StreamRole::Request, StreamId::new(0));
  if let Ok(mut f) = server.handle_stream(StreamId::new(0), req_bytes, &mut sc) {
    while matches!(f.next(), Ok(Some(_))) {}
  }
  let _ = server.handle_stream_fin(StreamId::new(0));
  while server.poll_transmit().is_some() {}
  while server.poll_event().is_some() {}
}

fuzz_target!(|data: &[u8]| {
  if data.is_empty() {
    return;
  }
  if (data[0] & 1) == 0 {
    fuzz_connection_loop(&data[1..]);
  } else {
    fuzz_raw_wire(&data[1..]);
  }
});
