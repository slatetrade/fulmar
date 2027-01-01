//! Bare `quinn-proto` peer driven directly by tests to send arbitrary HTTP/3 frames, QPACK
//! instructions, partial chunks, resets, and stops on any QUIC stream.

use super::{
  Ed25519Certs, SERVER_NAME, addr, bits_to_ecn, deliver_arrival, ecn_to_bits, flush_engine,
};
use crate::{
  Limits,
  engine::{Client, Code, ConnId, Engine, Event, Server},
  quic::{
    Connection, ConnectionError, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    EndpointEvent, QuicBuffer, QuicBytes, QuicClientConfig, QuicEvent, QuicServerConfig, ReadError,
    ReadableError, StreamEvent, StreamId, TransportConfig, VarInt, WriteError,
    tls::{ClientTls, ServerTls},
  },
};
use core::time::Duration;
use h3_proto::Role;
use quic_sim::SimNet;
use std::{
  collections::{BTreeMap, VecDeque},
  net::SocketAddr,
  sync::Arc,
  time::Instant,
};

/// Encodes a QUIC variable-length integer (RFC 9000 §16) into `out`.
pub(crate) fn push_varint(out: &mut Vec<u8>, value: u64) {
  let mut tmp = [0u8; 8];
  let n = h3_proto::varint::encode(value, &mut tmp).expect("varint fits 62 bits");
  out.extend_from_slice(&tmp[..n]);
}

/// Encodes one HTTP/3 frame (`type`, `length`, `payload`).
pub(crate) fn encode_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(16 + payload.len());
  push_varint(&mut out, frame_type);
  push_varint(&mut out, payload.len() as u64);
  out.extend_from_slice(payload);
  out
}

/// Encodes an HTTP/3 `DATA` frame (type `0x00`).
pub(crate) fn encode_data(payload: &[u8]) -> Vec<u8> {
  encode_frame(0x00, payload)
}

/// Encodes an HTTP/3 `HEADERS` frame (type `0x01`).
pub(crate) fn encode_headers_frame(qpack_block: &[u8]) -> Vec<u8> {
  encode_frame(0x01, qpack_block)
}

/// Encodes an HTTP/3 `SETTINGS` frame (type `0x04`) from `(id, value)` pairs.
pub(crate) fn encode_settings(settings: &[(u64, u64)]) -> Vec<u8> {
  let mut payload = Vec::new();
  for &(id, val) in settings {
    push_varint(&mut payload, id);
    push_varint(&mut payload, val);
  }
  encode_frame(0x04, &payload)
}

/// Encodes a unidirectional control stream opening (`type = 0x00`) plus a `SETTINGS` frame.
pub(crate) fn encode_control_stream(settings: &[(u64, u64)]) -> Vec<u8> {
  let mut out = Vec::new();
  push_varint(&mut out, 0x00);
  out.extend_from_slice(&encode_settings(settings));
  out
}

/// Encodes a `PRIORITY_UPDATE` frame for a request stream (RFC 9218 §7.2, frame type `0x0F0700`).
pub(in crate::engine) fn encode_priority_update(stream_id: u64, field_value: &[u8]) -> Vec<u8> {
  let mut payload = Vec::with_capacity(8 + field_value.len());
  push_varint(&mut payload, stream_id);
  payload.extend_from_slice(field_value);
  encode_frame(0x0F0700, &payload)
}

/// Encodes an RFC 9204 prefix integer into `out`.
pub(in crate::engine) fn push_prefixed_int(
  out: &mut Vec<u8>,
  prefix_bits: u8,
  high_mask: u8,
  value: u64,
) {
  let max_prefix = (1u64 << prefix_bits) - 1;
  if value < max_prefix {
    out.push(high_mask | (value as u8));
  } else {
    out.push(high_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 128 {
      out.push(((rem as u8) & 0x7f) | 0x80);
      rem >>= 7;
    }
    out.push(rem as u8);
  }
}

/// Encodes a QPACK encoder instruction: Set Dynamic Table Capacity (RFC 9204 §4.3.1, `001xxxxx`).
pub(in crate::engine) fn encode_qpack_set_capacity(capacity: u64) -> Vec<u8> {
  let mut out = Vec::new();
  push_prefixed_int(&mut out, 5, 0x20, capacity);
  out
}

/// Encodes a QPACK encoder instruction: Insert With Literal Name (RFC 9204 §4.3.3, `010xxxxx`,
/// no Huffman).
pub(in crate::engine) fn encode_qpack_insert_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  push_prefixed_int(&mut out, 5, 0x40, name.len() as u64);
  out.extend_from_slice(name);
  push_prefixed_int(&mut out, 7, 0x00, value.len() as u64);
  out.extend_from_slice(value);
  out
}

/// Encodes a literal-only QPACK field section (RFC 9204 §4.5, RIC = 0, DeltaBase = 0).
pub(crate) fn encode_qpack_literal_section(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let mut out = Vec::new();
  out.push(0x00); // Required Insert Count = 0
  out.push(0x00); // Sign = 0, Delta Base = 0
  for &(name, value) in fields {
    // Literal Field Line With Literal Name: `0010` + 3-bit prefix name length (H=0)
    push_prefixed_int(&mut out, 3, 0x20, name.len() as u64);
    out.extend_from_slice(name);
    // Value: H=0 + 7-bit prefix length
    push_prefixed_int(&mut out, 7, 0x00, value.len() as u64);
    out.extend_from_slice(value);
  }
  out
}

/// Encodes a QPACK field section that requires `required_insert_count` dynamic table entries
/// (referencing dynamic entries `0..required_insert_count` by post-base index, Base = 0) after
/// emitting `prefix_literals` as literal lines.
///
/// Requires `max_entries = table_capacity / 32` to match the receiver's announced QPACK table
/// capacity (`RFC 9204 §4.5.1.1`).
pub(in crate::engine) fn encode_qpack_blocked_section(
  table_capacity: usize,
  required_insert_count: u64,
  prefix_literals: &[(&[u8], &[u8])],
  dynamic_indices: &[u64],
) -> Vec<u8> {
  let max_entries = (table_capacity / 32) as u64;
  assert!(max_entries > 0 && required_insert_count > 0);
  let encoded_ric = (required_insert_count % (2 * max_entries)) + 1;
  let mut out = Vec::new();
  // Required Insert Count (8-bit prefix)
  push_prefixed_int(&mut out, 8, 0x00, encoded_ric);
  // Sign = 1 (Base < RIC), Delta Base = RIC - 1 => Base = 0 (RFC 9204 §4.5.1.2)
  push_prefixed_int(&mut out, 7, 0x80, required_insert_count - 1);
  for &(name, value) in prefix_literals {
    push_prefixed_int(&mut out, 3, 0x20, name.len() as u64);
    out.extend_from_slice(name);
    push_prefixed_int(&mut out, 7, 0x00, value.len() as u64);
    out.extend_from_slice(value);
  }
  for &abs_idx in dynamic_indices {
    // Indexed Field Line With Post-Base Index (RFC 9204 §4.5.3): `0001xxxx`, index = abs_idx - Base
    push_prefixed_int(&mut out, 4, 0x10, abs_idx);
  }
  out
}

/// Standard minimal GET request `HEADERS` frame (`:method GET`, `:scheme https`, `:authority
/// localhost`, `:path /`).
pub(in crate::engine) fn encode_get_headers(path: &[u8]) -> Vec<u8> {
  encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", path),
  ]))
}

/// Standard minimal POST request `HEADERS` frame with optional `content-length`.
pub(in crate::engine) fn encode_post_headers(path: &[u8], content_length: Option<u64>) -> Vec<u8> {
  let cl_str = content_length.map(|n| n.to_string());
  let mut fields: Vec<(&[u8], &[u8])> = vec![
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", path),
  ];
  if let Some(ref s) = cl_str {
    fields.push((b"content-length", s.as_bytes()));
  }
  encode_headers_frame(&encode_qpack_literal_section(&fields))
}

/// Standard minimal response `HEADERS` frame (`:status`, optional `content-length`).
pub(crate) fn encode_response_headers(status: &[u8], content_length: Option<u64>) -> Vec<u8> {
  let cl_str = content_length.map(|n| n.to_string());
  let mut fields: Vec<(&[u8], &[u8])> = vec![(b":status", status)];
  if let Some(ref s) = cl_str {
    fields.push((b"content-length", s.as_bytes()));
  }
  encode_headers_frame(&encode_qpack_literal_section(&fields))
}

/// Stream state recorded on [`BarePeer`] for test assertions.
#[derive(Default, Debug)]
pub(crate) struct PeerStream {
  pub(crate) recv: Vec<u8>,
  pub(crate) fin: bool,
  pub(crate) reset_code: Option<u64>,
  pub(crate) stopped_code: Option<u64>,
}

/// Bare `quinn-proto` endpoint + single connection used as a controllable test peer.
pub(crate) struct BarePeer {
  pub(in crate::engine) endpoint: Endpoint,
  pub(in crate::engine) handle: Option<ConnectionHandle>,
  pub(crate) conn: Option<Connection>,
  pub(crate) local: SocketAddr,
  pub(crate) connected: bool,
  pub(in crate::engine) lost: Option<ConnectionError>,
  pub(in crate::engine) drained: bool,
  pub(crate) opened_bi: VecDeque<StreamId>,
  pub(in crate::engine) opened_uni: VecDeque<StreamId>,
  pub(crate) streams: BTreeMap<StreamId, PeerStream>,
  pub(crate) auto_read: bool,
  buf: Vec<u8>,
}

impl BarePeer {
  /// Builds a bare client peer using `certs.client`.
  pub(in crate::engine) fn client(certs: &Ed25519Certs, local: SocketAddr) -> Self {
    let ep_cfg = EndpointConfig::default();
    let endpoint = Endpoint::new(Arc::new(ep_cfg), None, true, None);
    let _ = certs;
    Self {
      endpoint,
      handle: None,
      conn: None,
      local,
      connected: false,
      lost: None,
      drained: false,
      opened_bi: VecDeque::new(),
      opened_uni: VecDeque::new(),
      streams: BTreeMap::new(),
      auto_read: true,
      buf: Vec::new(),
    }
  }

  /// Initiates a client handshake toward `remote`.
  pub(in crate::engine) fn start_connect(
    &mut self,
    now: Instant,
    certs: &Ed25519Certs,
    transport: TransportConfig,
    remote: SocketAddr,
  ) {
    let tls = ClientTls::new(Arc::new(certs.client.clone())).unwrap();
    let mut qcfg = QuicClientConfig::new(tls.attempt());
    qcfg.transport_config(Arc::new(transport));
    let (handle, conn) = self
      .endpoint
      .connect(now, qcfg, remote, SERVER_NAME)
      .expect("bare peer connect");
    self.handle = Some(handle);
    self.conn = Some(conn);
  }

  /// Builds a bare client peer and starts connecting using an explicit rustls `ClientConfig`.
  #[cfg(feature = "tokio")]
  pub(crate) fn client_with_tls(
    now: Instant,
    client_tls: Arc<fulmar_tls::rustls::ClientConfig>,
    local: SocketAddr,
    transport: TransportConfig,
    remote: SocketAddr,
  ) -> Self {
    let ep_cfg = EndpointConfig::default();
    let mut endpoint = Endpoint::new(Arc::new(ep_cfg), None, true, None);
    let tls = ClientTls::new(client_tls).unwrap();
    let mut qcfg = QuicClientConfig::new(tls.attempt());
    qcfg.transport_config(Arc::new(transport));
    let (handle, conn) = endpoint
      .connect(now, qcfg, remote, SERVER_NAME)
      .expect("bare peer connect");
    Self {
      endpoint,
      handle: Some(handle),
      conn: Some(conn),
      local,
      connected: false,
      lost: None,
      drained: false,
      opened_bi: VecDeque::new(),
      opened_uni: VecDeque::new(),
      streams: BTreeMap::new(),
      auto_read: true,
      buf: Vec::new(),
    }
  }

  /// Builds a bare server peer using `certs.server` and custom `transport`.
  pub(in crate::engine) fn server(
    certs: &Ed25519Certs,
    local: SocketAddr,
    transport: TransportConfig,
  ) -> Self {
    Self::server_with_tls(Arc::new(certs.server.clone()), local, transport)
  }

  /// Builds a bare server peer with an explicit connection-ID length.
  pub(in crate::engine) fn server_with_cid_len(
    certs: &Ed25519Certs,
    local: SocketAddr,
    transport: TransportConfig,
    cid_len: usize,
  ) -> Self {
    let tls = ServerTls::new(Arc::new(certs.server.clone())).unwrap();
    let mut scfg = QuicServerConfig::with_crypto(tls);
    scfg.transport_config(Arc::new(transport));
    let mut ep_cfg = EndpointConfig::default();
    ep_cfg.cid_generator(move || Box::new(crate::quic::RandomConnectionIdGenerator::new(cid_len)));
    let endpoint = Endpoint::new(Arc::new(ep_cfg), Some(Arc::new(scfg)), true, None);
    Self {
      endpoint,
      handle: None,
      conn: None,
      local,
      connected: false,
      lost: None,
      drained: false,
      opened_bi: VecDeque::new(),
      opened_uni: VecDeque::new(),
      streams: BTreeMap::new(),
      auto_read: true,
      buf: Vec::new(),
    }
  }

  /// Builds a bare server peer using an explicit rustls `ServerConfig` and custom `transport`.
  pub(crate) fn server_with_tls(
    server_tls: Arc<fulmar_tls::rustls::ServerConfig>,
    local: SocketAddr,
    transport: TransportConfig,
  ) -> Self {
    let tls = ServerTls::new(server_tls).unwrap();
    let mut scfg = QuicServerConfig::with_crypto(tls);
    scfg.transport_config(Arc::new(transport));
    Self::from_server_config(local, scfg)
  }

  /// Builds a bare server peer that advertises `advertised_bidi` in its QUIC
  /// `initial_max_streams_bidi` transport parameter while keeping local transport allocations
  /// bounded by `transport`.
  pub(in crate::engine) fn server_with_advertised_bidi(
    certs: &Ed25519Certs,
    local: SocketAddr,
    transport: TransportConfig,
    advertised_bidi: u64,
  ) -> Self {
    let tls = ServerTls::new(Arc::new(certs.server.clone())).unwrap();
    let wrapped = crate::quic::OverrideMaxBidiStreamsServerTls::new(tls, advertised_bidi);
    let mut scfg = QuicServerConfig::with_crypto(wrapped);
    scfg.transport_config(Arc::new(transport));
    Self::from_server_config(local, scfg)
  }

  fn from_server_config(local: SocketAddr, scfg: QuicServerConfig) -> Self {
    let ep_cfg = EndpointConfig::default();
    let endpoint = Endpoint::new(Arc::new(ep_cfg), Some(Arc::new(scfg)), true, None);
    Self {
      endpoint,
      handle: None,
      conn: None,
      local,
      connected: false,
      lost: None,
      drained: false,
      opened_bi: VecDeque::new(),
      opened_uni: VecDeque::new(),
      streams: BTreeMap::new(),
      auto_read: true,
      buf: Vec::new(),
    }
  }

  pub(crate) fn transport_from_limits(limits: Limits) -> TransportConfig {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(VarInt::from_u32(limits.max_request_streams()))
      .max_concurrent_uni_streams(VarInt::from_u32(limits.max_uni_streams()))
      .stream_receive_window(VarInt::from_u64(limits.stream_window()).unwrap())
      .receive_window(VarInt::from_u64(limits.connection_window()).unwrap())
      .send_window(limits.send_window());
    t
  }

  /// Feeds one arrived datagram into the bare peer and processes events.
  pub(crate) fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
    self.buf.clear();
    let dgram = QuicBuffer::from(data);
    if let Some(ev) = self
      .endpoint
      .handle(now, from, None, None, dgram, &mut self.buf)
    {
      match ev {
        DatagramEvent::NewConnection(incoming) => {
          self.buf.clear();
          if let Ok((handle, conn)) = self.endpoint.accept(incoming, now, &mut self.buf, None) {
            self.handle = Some(handle);
            self.conn = Some(conn);
          }
        }
        DatagramEvent::ConnectionEvent(_, ce) => {
          if let Some(conn) = self.conn.as_mut() {
            conn.handle_event(ce);
          }
        }
        DatagramEvent::Response(_) => {}
      }
    }
    self.poll_all();
  }

  pub(crate) fn handle_timeout(&mut self, now: Instant) {
    if let Some(conn) = self.conn.as_mut() {
      conn.handle_timeout(now);
    }
    self.poll_all();
  }

  pub(crate) fn poll_timeout(&mut self) -> Option<Instant> {
    self.conn.as_mut().and_then(Connection::poll_timeout)
  }

  pub(in crate::engine) fn flush(&mut self, net: &mut SimNet) {
    self.poll_all();
    let now = net.now();
    let mut out = Vec::with_capacity(16_384);
    while let Some(conn) = self.conn.as_mut() {
      out.clear();
      let Some(tx) = conn.poll_transmit(now, 10, &mut out) else {
        break;
      };
      net.send(
        self.local,
        tx.destination,
        ecn_to_bits(tx.ecn.map(crate::engine::Ecn::from_quic)),
        tx.segment_size,
        &out,
      );
      self.poll_all();
    }
  }

  pub(crate) fn poll_all(&mut self) {
    for _ in 0..16 {
      let mut progressed = false;
      while let Some(ev) = self.conn.as_mut().and_then(Connection::poll) {
        progressed = true;
        match ev {
          QuicEvent::Connected => self.connected = true,
          QuicEvent::ConnectionLost { reason } => self.lost = Some(reason),
          QuicEvent::Stream(se) => self.on_stream_event(se),
          _ => {}
        }
      }
      if let (Some(handle), Some(conn)) = (self.handle, self.conn.as_mut()) {
        while let Some(ee) = conn.poll_endpoint_events() {
          progressed = true;
          if ee.is_drained() {
            self.drained = true;
          }
          if let Some(ce) = self.endpoint.handle_event(handle, ee) {
            conn.handle_event(ce);
          }
        }
      }
      if !progressed {
        break;
      }
    }
    if let Some(conn) = self.conn.as_mut() {
      let side = conn.side();
      for (&id, entry) in &mut self.streams {
        if (id.dir() == Dir::Bi || id.initiator() != side)
          && entry.reset_code.is_none()
          && let Ok(Some(code)) = conn.recv_stream(id).received_reset()
        {
          entry.reset_code = Some(code.into_inner());
        }
      }
    }
  }

  fn on_stream_event(&mut self, se: StreamEvent) {
    match se {
      StreamEvent::Opened { dir } => {
        while let Some(id) = self.conn.as_mut().and_then(|c| c.streams().accept(dir)) {
          self.streams.entry(id).or_default();
          match dir {
            Dir::Bi => self.opened_bi.push_back(id),
            Dir::Uni => self.opened_uni.push_back(id),
          }
          if self.auto_read {
            self.drain_stream(id);
          }
        }
      }
      StreamEvent::Readable { id } => {
        if self.auto_read {
          self.drain_stream(id);
        }
      }
      StreamEvent::Stopped { id, error_code } => {
        self.streams.entry(id).or_default().stopped_code = Some(error_code.into_inner());
      }
      _ => {}
    }
  }

  /// Reads all currently available bytes/FIN/Reset on `id` into `self.streams[id]`.
  pub(crate) fn drain_stream(&mut self, id: StreamId) {
    self.drain_stream_at_most(id, usize::MAX);
  }

  /// Reads up to `budget` bytes (or FIN/Reset) from `id` into `self.streams[id]`.
  pub(crate) fn drain_stream_at_most(&mut self, id: StreamId, mut budget: usize) {
    let Some(conn) = self.conn.as_mut() else {
      return;
    };
    let entry = self.streams.entry(id).or_default();
    if let Ok(Some(code)) = conn.recv_stream(id).received_reset() {
      entry.reset_code = Some(code.into_inner());
      return;
    }
    while budget > 0 {
      let step = budget.min(65_536);
      let mut recv = conn.recv_stream(id);
      let mut chunks = match recv.read(true) {
        Ok(c) => c,
        Err(ReadableError::ClosedStream | ReadableError::IllegalOrderedRead) => break,
      };
      let res = chunks.next(step);
      let _ = chunks.finalize();
      match res {
        Ok(Some(c)) => {
          budget = budget.saturating_sub(c.bytes.len());
          entry.recv.extend_from_slice(&c.bytes);
        }
        Ok(None) => {
          entry.fin = true;
          break;
        }
        Err(ReadError::Blocked) => break,
        Err(ReadError::Reset(code)) => {
          entry.reset_code = Some(code.into_inner());
          break;
        }
      }
    }
  }

  pub(crate) fn open_bi(&mut self) -> Option<StreamId> {
    let id = self.conn.as_mut()?.streams().open(Dir::Bi)?;
    self.streams.entry(id).or_default();
    Some(id)
  }

  pub(crate) fn open_uni(&mut self) -> Option<StreamId> {
    let id = self.conn.as_mut()?.streams().open(Dir::Uni)?;
    self.streams.entry(id).or_default();
    Some(id)
  }

  /// Writes as much of `data` as QUIC accepts immediately, returning bytes written.
  pub(crate) fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, WriteError> {
    let conn = self.conn.as_mut().expect("no conn");
    let mut written_total = 0;
    let mut rem = QuicBytes::copy_from_slice(data);
    while !rem.is_empty() {
      let mut slice = [rem.clone()];
      match conn.send_stream(id).write_chunks(&mut slice) {
        Ok(w) => {
          written_total += w.bytes;
          let _ = rem.split_to(w.bytes);
          if w.bytes == 0 {
            break;
          }
        }
        Err(WriteError::Blocked) => break,
        Err(e) => return Err(e),
      }
    }
    Ok(written_total)
  }

  pub(crate) fn finish(&mut self, id: StreamId) {
    if let Some(conn) = self.conn.as_mut() {
      let _ = conn.send_stream(id).finish();
    }
  }

  pub(crate) fn reset(&mut self, id: StreamId, code: u64) {
    if let Some(conn) = self.conn.as_mut() {
      let _ = conn
        .send_stream(id)
        .reset(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
    }
  }

  pub(crate) fn stop(&mut self, id: StreamId, code: u64) {
    if let Some(conn) = self.conn.as_mut() {
      let _ = conn
        .recv_stream(id)
        .stop(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
    }
  }

  pub(crate) fn close_app(&mut self, now: Instant, code: u64) {
    if let Some(conn) = self.conn.as_mut() {
      conn.close(
        now,
        VarInt::from_u64(code).unwrap_or(VarInt::MAX),
        QuicBytes::new(),
      );
    }
  }

  /// Opens the three standard peer critical streams (control + empty SETTINGS, QPACK encoder,
  /// QPACK decoder) and returns `(control_id, enc_id, dec_id)`.
  pub(crate) fn open_h3_critical(
    &mut self,
    settings: &[(u64, u64)],
  ) -> (StreamId, StreamId, StreamId) {
    let ctrl = self.open_uni().expect("open control");
    self.write(ctrl, &encode_control_stream(settings)).unwrap();
    let enc = self.open_uni().expect("open qpack enc");
    self.write(enc, &[0x02]).unwrap();
    let dec = self.open_uni().expect("open qpack dec");
    self.write(dec, &[0x03]).unwrap();
    (ctrl, enc, dec)
  }
}

/// Drives a bare peer against an [`Engine<Ro>`] over `SimNet` until `stop` returns `true` or
/// `deadline` passes.
pub(in crate::engine) fn drive_with_peer<Ro: Role>(
  net: &mut SimNet,
  (engine, eng_addr): (&mut Engine<Ro>, SocketAddr),
  peer: &mut BarePeer,
  deadline: Instant,
  events: &mut Vec<Event>,
  mut stop: impl FnMut(&mut Engine<Ro>, &mut BarePeer, &[Event]) -> bool,
) {
  let mut buf = Vec::with_capacity(16_384);
  loop {
    flush_engine(engine, eng_addr, net, 10, &mut buf);
    peer.flush(net);
    while let Some(ev) = engine.poll_event() {
      events.push(ev);
    }
    if stop(engine, peer, events) {
      return;
    }
    let next_at = [net.next(), engine.poll_timeout(), peer.poll_timeout()]
      .into_iter()
      .flatten()
      .min();
    let Some(at) = next_at else {
      return;
    };
    if at > deadline {
      return;
    }
    let arrivals = net.advance(at);
    for a in &arrivals {
      if a.to() == eng_addr {
        deliver_arrival(engine, at, a);
      } else if a.to() == peer.local {
        peer.handle_datagram(at, a.from(), a.data());
      }
    }
    if engine.poll_timeout().is_some_and(|t| t <= at) {
      engine.handle_timeout(at);
    }
    if peer.poll_timeout().is_some_and(|t| t <= at) {
      peer.handle_timeout(at);
    }
  }
}

/// Connects a [`BarePeer`] client to an [`Engine<Server>`] and returns the server's [`ConnId`].
pub(in crate::engine) fn connect_peer_to_server(
  net: &mut SimNet,
  certs: &Ed25519Certs,
  transport: TransportConfig,
  server: &mut Engine<Server>,
  sa: SocketAddr,
  ca: SocketAddr,
) -> (BarePeer, ConnId) {
  let mut peer = BarePeer::client(certs, ca);
  peer.start_connect(net.now(), certs, transport, sa);
  let mut evs = Vec::new();
  let deadline = net.now() + Duration::from_secs(10);
  drive_with_peer(
    net,
    (server, sa),
    &mut peer,
    deadline,
    &mut evs,
    |_, p, e| p.connected && e.iter().any(|ev| matches!(ev, Event::Connected(_))),
  );
  let sid = evs
    .iter()
    .find_map(|e| match e {
      Event::Connected(id) => Some(*id),
      _ => None,
    })
    .expect("server did not emit Connected");
  (peer, sid)
}

/// Connects an [`Engine<Client>`] to a [`BarePeer`] server and returns the client's [`ConnId`].
pub(in crate::engine) fn connect_client_to_peer(
  net: &mut SimNet,
  certs: &Ed25519Certs,
  transport: TransportConfig,
  client: &mut Engine<Client>,
  ca: SocketAddr,
  sa: SocketAddr,
) -> (BarePeer, ConnId) {
  let mut peer = BarePeer::server(certs, sa, transport);
  let cid = client.connect(net.now(), sa, SERVER_NAME).unwrap();
  let mut evs = Vec::new();
  let deadline = net.now() + Duration::from_secs(10);
  drive_with_peer(
    net,
    (client, ca),
    &mut peer,
    deadline,
    &mut evs,
    |_, p, e| {
      p.connected
        && e
          .iter()
          .any(|ev| matches!(ev, Event::Connected(id) if *id == cid))
    },
  );
  (peer, cid)
}

/// Asserts post-test invariants on `engine`:
/// - `stats().surprises() == 0`
pub(in crate::engine) fn assert_clean_engine<Ro: Role>(engine: &mut Engine<Ro>, conns: &[ConnId]) {
  assert_eq!(engine.stats().surprises(), 0, "engine recorded surprises");
  for &cid in conns {
    if let Some(c) = engine.get(cid)
      && c.streams.is_empty()
    {
      let _ = engine.test_quic_open_streams(cid);
    }
  }
}

/// Suppresses dead-code lint for helpers used only by some test submodules.
#[allow(dead_code)]
pub(in crate::engine) fn _keep_imports() {
  let _ = (addr, bits_to_ecn, Code::NO_ERROR, EndpointEvent::drained);
}
