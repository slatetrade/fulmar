//! Engine-level unit tests for RFC 9297 HTTP/3 datagrams.

use super::{
  Ed25519Certs, SERVER_NAME, addr, deliver_arrival, ecn_to_bits, fast_provider, flush_engine,
  peer::{
    BarePeer, assert_clean_engine, connect_peer_to_server, drive_with_peer, encode_control_stream,
    encode_data, encode_get_headers, encode_headers_frame, encode_qpack_literal_section,
    encode_response_headers, push_varint,
  },
};
use crate::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, Client, ClientConfig, Code, ConnId, DatagramError, Ecn, Engine, Event, RecvMeta,
    RequestSettings, SendRefused, Server, ServerConfig, ShardId, StreamKey,
  },
  quic::{
    QuicBuffer, QuicBytes, QuicClientConfig, TransportConfig, VarInt, crypto, tls::ClientTls,
  },
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{BodyLength, Bytes, ErrorKind, Method, Request, ResponseHead, StatusCode};
use h3_proto::Role;
use quic_sim::{Plan, SimNet};
use std::{collections::VecDeque, net::SocketAddr, sync::Arc, time::Instant};

const CA: &str = "192.0.2.10:40000";
const SA: &str = "192.0.2.20:443";

fn flush<Ro: Role>(engine: &mut Engine<Ro>, local: SocketAddr, net: &mut SimNet) {
  let mut buf = Vec::with_capacity(16_384);
  flush_engine(engine, local, net, 10, &mut buf);
}

fn make_pair(
  client_dg: usize,
  server_dg: usize,
) -> (
  Engine<Client>,
  Engine<Server>,
  SimNet,
  ConnId,
  SocketAddr,
  SocketAddr,
) {
  make_pair_with(
    Limits::client().with_datagram_buffer(client_dg),
    Limits::server().with_datagram_buffer(server_dg),
  )
}

fn make_pair_with(
  client_limits: Limits,
  server_limits: Limits,
) -> (
  Engine<Client>,
  Engine<Server>,
  SimNet,
  ConnId,
  SocketAddr,
  SocketAddr,
) {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(client_limits)
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_extended_connect(true)
      .with_limits(server_limits)
      .isolate_panics(false),
  )
  .unwrap();

  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(12, start);
  let ca = addr(CA);
  let sa = addr(SA);
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let mut c_ok = false;
  let mut s_sid: Option<ConnId> = None;
  for _ in 0..40 {
    flush(&mut client, ca, &mut net);
    flush(&mut server, sa, &mut net);
    while let Some(ev) = client.poll_event() {
      if matches!(ev, Event::Connected(_)) {
        c_ok = true;
      }
    }
    while let Some(ev) = server.poll_event() {
      if let Event::Connected(sid) = ev {
        s_sid = Some(sid);
      }
    }
    if c_ok
      && client
        .get(cid)
        .is_some_and(|c| c.core.peer_settings_received())
      && s_sid.is_some_and(|sid| {
        server
          .get(sid)
          .is_some_and(|s| s.core.peer_settings_received())
      })
    {
      break;
    }
    let Some(at) = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    else {
      break;
    };
    for a in net.advance(at) {
      if a.to() == ca {
        deliver_arrival(&mut client, at, &a);
      } else {
        deliver_arrival(&mut server, at, &a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
  }
  assert!(
    c_ok
      && client
        .get(cid)
        .is_some_and(|c| c.core.peer_settings_received())
      && s_sid.is_some_and(|sid| {
        server
          .get(sid)
          .is_some_and(|s| s.core.peer_settings_received())
      }),
    "handshake and SETTINGS exchange must finish"
  );
  (client, server, net, cid, ca, sa)
}

fn step_both(
  client: &mut Engine<Client>,
  server: &mut Engine<Server>,
  net: &mut SimNet,
  ca: SocketAddr,
  sa: SocketAddr,
  until: Instant,
) -> (Vec<Event>, Vec<Event>) {
  let mut c_evs = Vec::new();
  let mut s_evs = Vec::new();
  loop {
    flush(client, ca, net);
    flush(server, sa, net);
    while let Some(e) = client.poll_event() {
      c_evs.push(e);
    }
    while let Some(e) = server.poll_event() {
      s_evs.push(e);
    }
    let next = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min();
    let Some(at) = next.filter(|&t| t <= until) else {
      break;
    };
    for a in net.advance(at) {
      if a.to() == ca {
        deliver_arrival(client, at, &a);
      } else {
        deliver_arrival(server, at, &a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
  }
  flush(client, ca, net);
  flush(server, sa, net);
  while let Some(e) = client.poll_event() {
    c_evs.push(e);
  }
  while let Some(e) = server.poll_event() {
    s_evs.push(e);
  }
  (c_evs, s_evs)
}

fn connect_head(protocol: &str) -> fulmar_proto::RequestHead {
  let mut b = fulmar_proto::HeadBuilder::new(fulmar_proto::Version::H3);
  b.method(b"CONNECT");
  b.scheme(b"https");
  b.authority(b"localhost");
  b.path(b"/.well-known/masque/udp/127.0.0.1/443/");
  b.protocol(protocol.as_bytes());
  b.field(b"capsule-protocol", b"?1", false);
  b.take_request().unwrap()
}

fn open_tunnel_pair(
  client: &mut Engine<Client>,
  server: &mut Engine<Server>,
  net: &mut SimNet,
  cid: ConnId,
  ca: SocketAddr,
  sa: SocketAddr,
  protocol: &str,
) -> (StreamKey, StreamKey) {
  let now = net.now();
  let ck = client
    .request(
      now,
      cid,
      connect_head(protocol),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let mut sk_opt = None;
  let mut c_got_200 = false;
  for _ in 0..20 {
    let until = net.now() + Duration::from_millis(25);
    let (ce, se) = step_both(client, server, net, ca, sa, until);
    for ev in se {
      if let Event::Head(sk) = ev
        && server.take_request(sk).is_some()
      {
        let mut resp = ResponseHead::new(StatusCode::OK);
        resp.fields_mut().append("capsule-protocol", "?1").unwrap();
        server
          .respond(net.now(), sk, &resp, BodyLength::Unknown, false)
          .unwrap();
        sk_opt = Some(sk);
      }
    }
    for ev in ce {
      if let Event::Head(k) = ev
        && k == ck
        && let Some(r) = client.take_response(k)
        && r.head().status() == StatusCode::OK
      {
        c_got_200 = true;
      }
    }
    if sk_opt.is_some() && c_got_200 {
      break;
    }
  }
  (ck, sk_opt.expect("server must accept tunnel"))
}

fn warm_cwnd_1mb(
  client: &mut Engine<Client>,
  server: &mut Engine<Server>,
  net: &mut SimNet,
  cid: ConnId,
  ca: SocketAddr,
  sa: SocketAddr,
) {
  let payload = Bytes::from(vec![0xabu8; 1024 * 1024]);
  let head = Request::new(Method::POST, "https://localhost/warm")
    .unwrap()
    .into_parts()
    .0;
  let ck = client
    .request(
      net.now(),
      cid,
      head,
      BodyLength::Exact(payload.len() as u64),
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let mut off = 0usize;
  let mut writable = true;
  let mut sk_opt: Option<StreamKey> = None;
  let mut s_rx = 0usize;
  let mut done = false;
  let mut buf = Vec::new();
  let limit = net.now() + Duration::from_secs(10);
  while !done && net.now() < limit {
    while writable && off < payload.len() {
      let end = (off + 32 * 1024).min(payload.len());
      let chunk = Bytes::copy_from_slice(&payload[off..end]);
      writable = client.send(net.now(), ck, chunk).unwrap();
      off = end;
      if off == payload.len() {
        client.finish(net.now(), ck, None).unwrap();
      }
    }
    let until = net.now() + Duration::from_millis(20);
    let (ce, se) = step_both(client, server, net, ca, sa, until);
    for ev in se {
      match ev {
        Event::Head(sk) if server.take_request(sk).is_some() => {
          sk_opt = Some(sk);
          loop {
            buf.clear();
            match server.read_body_into(net.now(), sk, 64 * 1024, &mut buf) {
              Ok(BodyRead::More) => s_rx += buf.len(),
              Ok(BodyRead::Wait) => {
                s_rx += buf.len();
                break;
              }
              Ok(BodyRead::End) => {
                s_rx += buf.len();
                server
                  .respond(
                    net.now(),
                    sk,
                    &ResponseHead::new(StatusCode::OK),
                    BodyLength::Exact(0),
                    true,
                  )
                  .unwrap();
                server.release(net.now(), sk);
                sk_opt = None;
                break;
              }
              Err(e) => panic!("warm server read error: {e}"),
            }
          }
        }
        Event::Readable(sk) if Some(sk) == sk_opt => loop {
          buf.clear();
          match server.read_body_into(net.now(), sk, 64 * 1024, &mut buf) {
            Ok(BodyRead::More) => s_rx += buf.len(),
            Ok(BodyRead::Wait) => {
              s_rx += buf.len();
              break;
            }
            Ok(BodyRead::End) => {
              s_rx += buf.len();
              server
                .respond(
                  net.now(),
                  sk,
                  &ResponseHead::new(StatusCode::OK),
                  BodyLength::Exact(0),
                  true,
                )
                .unwrap();
              server.release(net.now(), sk);
              sk_opt = None;
              break;
            }
            Err(e) => panic!("warm server read error: {e}"),
          }
        },
        _ => {}
      }
    }
    for ev in ce {
      match ev {
        Event::Writable(k) if k == ck => writable = true,
        Event::Head(k) if k == ck => {
          if client.take_response(k).is_some() {
            buf.clear();
            if matches!(
              client.read_body_into(net.now(), k, 64, &mut buf),
              Ok(BodyRead::End)
            ) {
              client.release(net.now(), k);
              done = true;
            }
          }
        }
        Event::Readable(k) if k == ck => {
          buf.clear();
          if matches!(
            client.read_body_into(net.now(), k, 64, &mut buf),
            Ok(BodyRead::End)
          ) {
            client.release(net.now(), k);
            done = true;
          }
        }
        _ => {}
      }
    }
  }
  assert!(done && s_rx == payload.len(), "1 MB warmup must finish");
}

#[test]
fn it_goes_out_when_there_is_room() {
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(256 * 1024, 256 * 1024);
  warm_cwnd_1mb(&mut client, &mut server, &mut net, cid, ca, sa);
  let (ck, sk) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );

  // Settle any pending ACKs before starting the silent-peer burst.
  let settle_until = net.now() + Duration::from_millis(50);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, settle_until);

  let t0 = net.now();
  let deadline = t0 + Duration::from_millis(20);
  let out_before = client.stats().http_datagrams_out();

  // Queue 100 datagrams of 1,000 octets at once. QUIC's 16 KiB send buffer fills immediately;
  // Rule 3 (`touch` behind `poll_transmit`) must drain the rest without any packet from the peer.
  for i in 0..100u32 {
    let mut payload = vec![0x55u8; 1_000];
    payload[..4].copy_from_slice(&i.to_be_bytes());
    client.send_datagram(t0, ck, Bytes::from(payload)).unwrap();
  }

  let mut tx_buf = Vec::with_capacity(16_384);
  let mut cur = t0;
  let mut emitted: Vec<(Instant, Vec<u8>)> = Vec::new();
  loop {
    while let Some(tx) = client.poll_transmit(cur, 1, &mut tx_buf) {
      let _ = tx;
      emitted.push((cur, tx_buf.clone()));
    }
    if client.stats().http_datagrams_out() - out_before == 100 {
      break;
    }
    let Some(next_to) = client.poll_timeout() else {
      break;
    };
    if next_to > deadline {
      break;
    }
    cur = next_to.max(cur);
    client.handle_timeout(cur);
  }

  let sent = client.stats().http_datagrams_out() - out_before;
  assert_eq!(
    sent,
    100,
    "all 100 datagrams must leave within 20 ms by poll_transmit and handle_timeout alone (left={sent}, elapsed={:?})",
    cur.saturating_duration_since(t0)
  );
  assert!(cur <= deadline);
  assert_eq!(client.stats().http_datagrams_dropped_out(), 0);

  // Deliver emitted packets to the server and verify every payload arrived intact.
  let mut got = Vec::new();
  for (at, pkt) in emitted {
    let arrival_at = at + Duration::from_millis(10);
    server.handle_datagrams(arrival_at, &crate::engine::RecvMeta::new(ca), &pkt);
    while server.poll_event().is_some() {}
    while let Some(d) = server.take_datagram(sk) {
      got.push(u32::from_be_bytes(d[..4].try_into().unwrap()));
    }
  }
  assert_eq!(got.len(), 100);
  assert_eq!(got, (0..100u32).collect::<Vec<_>>());
}

#[test]
fn a_head_and_its_datagrams() {
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
  // Drain any post-handshake ACK packets already in flight before sending the CONNECT burst.
  let settle_until = net.now() + Duration::from_millis(50);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, settle_until);

  let now = net.now();
  let ck = client
    .request(
      now,
      cid,
      connect_head("connect-udp"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();

  // Send 10 datagrams right behind the request head, before the server has seen or answered it.
  for i in 0..10u32 {
    let mut payload = vec![0x42u8; 64];
    payload[..4].copy_from_slice(&i.to_be_bytes());
    client.send_datagram(now, ck, Bytes::from(payload)).unwrap();
  }

  // Emit all client packets and deliver every single one to the server before its next turn.
  flush(&mut client, ca, &mut net);
  let arrive_at = net.now() + Duration::from_millis(20);
  let arrivals = net.advance(arrive_at);
  assert!(!arrivals.is_empty());
  for a in &arrivals {
    if a.to() == sa {
      deliver_arrival(&mut server, arrive_at, a);
    } else {
      deliver_arrival(&mut client, arrive_at, a);
    }
  }

  let mut sk_opt = None;
  while let Some(ev) = server.poll_event() {
    if let Event::Head(sk) = ev
      && server.take_request(sk).is_some()
    {
      sk_opt = Some(sk);
    }
  }
  let sk = sk_opt.expect("server must decode request head");

  // Answer 100 ms later; all ten datagrams must still be waiting on the stream.
  let answer_at = arrive_at + Duration::from_millis(100);
  server.handle_timeout(answer_at);
  let mut resp = ResponseHead::new(StatusCode::OK);
  resp.fields_mut().append("capsule-protocol", "?1").unwrap();
  server
    .respond(answer_at, sk, &resp, BodyLength::Unknown, false)
    .unwrap();

  let mut received = Vec::new();
  while let Some(d) = server.take_datagram(sk) {
    received.push(u32::from_be_bytes(d[..4].try_into().unwrap()));
  }
  assert_eq!(
    received,
    (0..10u32).collect::<Vec<_>>(),
    "all ten datagrams that arrived with the request head must be preserved"
  );
  assert_eq!(server.stats().http_datagrams_dropped_in(), 0);
}

/// Test-only crypto session wrapper that injects a fake `max_datagram_frame_size` transport
/// parameter into the peer's parameters so a bare `quinn-proto` client can transmit a QUIC
/// `DATAGRAM` frame even when the server disabled datagrams.
struct InjectPeerDatagramClientTls {
  inner: Arc<dyn crypto::ClientConfig>,
}

struct InjectPeerDatagramSession {
  inner: Box<dyn crypto::Session>,
}

impl crypto::ClientConfig for InjectPeerDatagramClientTls {
  fn start_session(
    self: Arc<Self>,
    version: u32,
    server_name: &str,
    params: &quinn_proto::transport_parameters::TransportParameters,
  ) -> Result<Box<dyn crypto::Session>, quinn_proto::ConnectError> {
    Ok(Box::new(InjectPeerDatagramSession {
      inner: self
        .inner
        .clone()
        .start_session(version, server_name, params)?,
    }))
  }
}

impl crypto::Session for InjectPeerDatagramSession {
  fn initial_keys(
    &self,
    dst_cid: &quinn_proto::ConnectionId,
    side: quinn_proto::Side,
  ) -> crypto::Keys {
    self.inner.initial_keys(dst_cid, side)
  }

  fn handshake_data(&self) -> Option<Box<dyn core::any::Any>> {
    self.inner.handshake_data()
  }

  fn peer_identity(&self) -> Option<Box<dyn core::any::Any>> {
    self.inner.peer_identity()
  }

  fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
    self.inner.early_crypto()
  }

  fn early_data_accepted(&self) -> Option<bool> {
    self.inner.early_data_accepted()
  }

  fn is_handshaking(&self) -> bool {
    self.inner.is_handshaking()
  }

  fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, quinn_proto::TransportError> {
    self.inner.read_handshake(buf)
  }

  fn transport_parameters(
    &self,
  ) -> Result<
    Option<quinn_proto::transport_parameters::TransportParameters>,
    quinn_proto::TransportError,
  > {
    let mut tp = self.inner.transport_parameters()?;
    if let Some(params) = tp.as_mut() {
      let mut raw = Vec::new();
      params.write(&mut raw);
      // Inject RFC 9221 `max_datagram_frame_size` (0x20) = 65_535.
      let mut val = Vec::new();
      push_varint(&mut val, 65_535);
      push_varint(&mut raw, 0x20);
      push_varint(&mut raw, val.len() as u64);
      raw.extend_from_slice(&val);
      let mut slice = raw.as_slice();
      *params = quinn_proto::transport_parameters::TransportParameters::read(
        quinn_proto::Side::Client,
        &mut slice,
      )
      .unwrap();
    }
    Ok(tp)
  }

  fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<crypto::Keys> {
    self.inner.write_handshake(buf)
  }

  fn next_1rtt_keys(&mut self) -> Option<crypto::KeyPair<Box<dyn crypto::PacketKey>>> {
    self.inner.next_1rtt_keys()
  }

  fn is_valid_retry(
    &self,
    orig_dst_cid: &quinn_proto::ConnectionId,
    header: &[u8],
    payload: &[u8],
  ) -> bool {
    self.inner.is_valid_retry(orig_dst_cid, header, payload)
  }

  fn export_keying_material(
    &self,
    output: &mut [u8],
    label: &[u8],
    context: &[u8],
  ) -> Result<(), crypto::ExportKeyingMaterialError> {
    self.inner.export_keying_material(output, label, context)
  }
}

#[test]
fn nobody_has_agreed() {
  // 1. Off on client, off on server, off on both: Unsupported, tunnel stream still works.
  for (c_dg, s_dg) in [(0, 64 * 1024), (64 * 1024, 0), (0, 0)] {
    let (mut client, mut server, mut net, cid, ca, sa) = make_pair(c_dg, s_dg);
    let (ck, sk) = open_tunnel_pair(
      &mut client,
      &mut server,
      &mut net,
      cid,
      ca,
      sa,
      "connect-udp",
    );
    assert_eq!(client.max_datagram(ck), None);
    assert_eq!(server.max_datagram(sk), None);
    assert_eq!(
      client.send_datagram(net.now(), ck, Bytes::from(b"x".to_vec())),
      Err(DatagramError::Unsupported)
    );
    assert_eq!(
      server.send_datagram(net.now(), sk, Bytes::from(b"y".to_vec())),
      Err(DatagramError::Unsupported)
    );
    // Stream bytes still travel cleanly.
    client
      .send(net.now(), ck, Bytes::from(b"stream-ok".to_vec()))
      .unwrap();
    let until = net.now() + Duration::from_millis(50);
    let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    let mut got = Vec::new();
    let _ = server.read_body_into(net.now(), sk, 64, &mut got).unwrap();
    assert_eq!(got, b"stream-ok");
  }

  // 2. Both have datagrams on, but tunnel protocol is `websocket`: Unsupported.
  {
    let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
    let (ck, sk) = open_tunnel_pair(&mut client, &mut server, &mut net, cid, ca, sa, "websocket");
    assert_eq!(client.max_datagram(ck), None);
    assert_eq!(server.max_datagram(sk), None);
    assert_eq!(
      client.send_datagram(net.now(), ck, Bytes::from(b"ws".to_vec())),
      Err(DatagramError::Unsupported)
    );
    assert_eq!(
      server.send_datagram(net.now(), sk, Bytes::from(b"ws".to_vec())),
      Err(DatagramError::Unsupported)
    );
  }

  // 3. A QUIC DATAGRAM frame sent to a server with datagram_buffer == 0 ends the connection.
  {
    let start = epoch();
    let certs = Ed25519Certs::new(fast_provider());
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_extended_connect(true)
        .with_limits(Limits::server().with_datagram_buffer(0))
        .isolate_panics(false),
    )
    .unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(77, start);
    let ca = addr(CA);
    let sa = addr(SA);

    let mut ep = quinn_proto::Endpoint::new(
      Arc::new(quinn_proto::EndpointConfig::default()),
      None,
      true,
      None,
    );
    let inner_tls = ClientTls::new(Arc::new(certs.client)).unwrap().attempt();
    let fake_tls = Arc::new(InjectPeerDatagramClientTls { inner: inner_tls });
    let mut qcfg = QuicClientConfig::new(fake_tls);
    let mut tcfg = TransportConfig::default();
    tcfg.datagram_receive_buffer_size(Some(65_536));
    qcfg.transport_config(Arc::new(tcfg));
    let (handle, mut conn) = ep.connect(start, qcfg, sa, SERVER_NAME).unwrap();

    let mut server_connected = false;
    let mut tx_buf = Vec::new();
    for _ in 0..20 {
      let now = net.now();
      while conn.poll().is_some() {}
      while let Some(ee) = conn.poll_endpoint_events() {
        if let Some(ce) = ep.handle_event(handle, ee) {
          conn.handle_event(ce);
        }
      }
      while let Some(tx) = conn.poll_transmit(now, 4, &mut tx_buf) {
        net.send(ca, tx.destination, 0, tx.segment_size, &tx_buf);
        tx_buf.clear();
      }
      flush(&mut server, sa, &mut net);
      while let Some(ev) = server.poll_event() {
        if matches!(ev, Event::Connected(_)) {
          server_connected = true;
        }
      }
      if server_connected {
        break;
      }
      let at = net.next().unwrap();
      for a in net.advance(at) {
        if a.to() == sa {
          deliver_arrival(&mut server, at, &a);
        } else {
          let mut resp = Vec::new();
          if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) = ep.handle(
            at,
            a.from(),
            None,
            None,
            QuicBuffer::from(a.data()),
            &mut resp,
          ) {
            conn.handle_event(ce);
          }
        }
      }
    }
    assert!(server_connected);

    // Send a QUIC DATAGRAM frame despite server having disabled datagrams.
    conn
      .datagrams()
      .send(QuicBytes::from_static(&[0x00, b'b', b'a', b'd']), false)
      .unwrap();
    let now = net.now();
    tx_buf.clear();
    while let Some(tx) = conn.poll_transmit(now, 4, &mut tx_buf) {
      net.send(ca, tx.destination, 0, tx.segment_size, &tx_buf);
      tx_buf.clear();
    }
    let at = net.next().unwrap();
    let mut closed_err = None;
    for a in net.advance(at) {
      if a.to() == sa {
        deliver_arrival(&mut server, at, &a);
      }
    }
    let drain_limit = at + Duration::from_secs(5);
    loop {
      flush(&mut server, sa, &mut net);
      while let Some(ev) = server.poll_event() {
        if let Event::Closed(_, err) = ev {
          closed_err = Some(err);
        }
      }
      if closed_err.is_some() {
        break;
      }
      let Some(next_at) = server.poll_timeout().filter(|&t| t <= drain_limit) else {
        break;
      };
      server.handle_timeout(next_at);
    }
    let err = closed_err.expect("unsolicited DATAGRAM frame must close the connection");
    assert_eq!(err.kind(), ErrorKind::Protocol);
  }
}

#[test]
fn a_flood_costs_only_itself() {
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
  warm_cwnd_1mb(&mut client, &mut server, &mut net, cid, ca, sa);
  let (ck_flood, sk_flood) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );
  let (ck_steady, sk_steady) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );

  let settle = net.now() + Duration::from_millis(50);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, settle);

  let t_start = net.now();
  let mut tx_buf = Vec::with_capacity(4_096);
  let mut sent_times: Vec<Instant> = Vec::with_capacity(1_000);
  let mut steady_received: Vec<(u32, Duration)> = Vec::with_capacity(1_000);
  let flood_payload = Bytes::from(vec![0xffu8; 1_000]);

  for ms in 0..10_000u64 {
    let now = t_start + Duration::from_millis(ms);

    // Keep the flooding tunnel continuously backlogged.
    for _ in 0..4 {
      let _ = client.send_datagram(now, ck_flood, flood_payload.clone());
    }

    // Send one 1,000-octet datagram on the steady tunnel every 10 ms.
    if ms % 10 == 0 {
      let seq = (ms / 10) as u32;
      let mut p = vec![0x11u8; 1_000];
      p[..4].copy_from_slice(&seq.to_be_bytes());
      client
        .send_datagram(now, ck_steady, Bytes::from(p))
        .unwrap();
      sent_times.push(now);
    }

    // Advance network to `now`, deliver packets both ways.
    for a in net.advance(now) {
      if a.to() == ca {
        deliver_arrival(&mut client, now, &a);
      } else {
        deliver_arrival(&mut server, now, &a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= now) {
      client.handle_timeout(now);
    }
    if server.poll_timeout().is_some_and(|t| t <= now) {
      server.handle_timeout(now);
    }

    // Take AT MOST ONE packet per millisecond from the client.
    if let Some(tx) = client.poll_transmit(now, 1, &mut tx_buf) {
      net.send(
        ca,
        tx.destination(),
        ecn_to_bits(tx.ecn()),
        tx.segment_size(),
        &tx_buf,
      );
    }
    // Server transmits ACKs freely.
    flush(&mut server, sa, &mut net);
    while client.poll_event().is_some() {}
    while server.poll_event().is_some() {}
    while server.take_datagram(sk_flood).is_some() {}
    while let Some(d) = server.take_datagram(sk_steady) {
      let seq = u32::from_be_bytes(d[..4].try_into().unwrap());
      let left_at = now.checked_sub(Duration::from_millis(10)).unwrap();
      let wait = left_at.saturating_duration_since(sent_times[seq as usize]);
      steady_received.push((seq, wait));
    }
  }

  // Drain the last 50 ms for the final steady datagram sent at 9,990 ms.
  for ms in 10_000..10_050u64 {
    let now = t_start + Duration::from_millis(ms);
    for a in net.advance(now) {
      if a.to() == ca {
        deliver_arrival(&mut client, now, &a);
      } else {
        deliver_arrival(&mut server, now, &a);
      }
    }
    if let Some(tx) = client.poll_transmit(now, 1, &mut tx_buf) {
      net.send(
        ca,
        tx.destination(),
        ecn_to_bits(tx.ecn()),
        tx.segment_size(),
        &tx_buf,
      );
    }
    flush(&mut server, sa, &mut net);
    while client.poll_event().is_some() {}
    while server.poll_event().is_some() {}
    while server.take_datagram(sk_flood).is_some() {}
    while let Some(d) = server.take_datagram(sk_steady) {
      let seq = u32::from_be_bytes(d[..4].try_into().unwrap());
      let left_at = now.checked_sub(Duration::from_millis(10)).unwrap();
      let wait = left_at.saturating_duration_since(sent_times[seq as usize]);
      steady_received.push((seq, wait));
    }
  }

  assert_eq!(
    steady_received.len(),
    1_000,
    "all 1,000 steady datagrams must leave without being dropped by the flood"
  );
  let max_wait = steady_received
    .iter()
    .map(|&(_, w)| w)
    .max()
    .unwrap_or_default();
  assert!(
    max_wait <= Duration::from_millis(30),
    "steady datagram waited {max_wait:?} > 30 ms behind flood"
  );
  assert!(
    client.stats().http_datagrams_dropped_out() > 0,
    "flood tunnel must drop its own excess datagrams"
  );
}

#[test]
fn datagrams_for_nobody() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(91, start);
  net.set_plan(Plan::new());
  let ca = addr(CA);
  let sa = addr(SA);

  let mut peer = BarePeer::client(&certs, ca);
  let mut tcfg = BarePeer::transport_from_limits(Limits::client());
  tcfg.datagram_receive_buffer_size(Some(65_536));
  peer.start_connect(start, &certs, tcfg, sa);

  let step_peer = |peer: &mut BarePeer, server: &mut Engine<Server>, net: &mut SimNet| {
    let mut evs = Vec::new();
    for _ in 0..8 {
      peer.flush(net);
      flush(server, sa, net);
      while let Some(e) = server.poll_event() {
        evs.push(e);
      }
      let Some(at) = net.next() else {
        break;
      };
      for a in net.advance(at) {
        if a.to() == sa {
          deliver_arrival(server, at, &a);
        } else {
          peer.handle_datagram(at, a.from(), a.data());
        }
      }
      while let Some(e) = server.poll_event() {
        evs.push(e);
      }
    }
    evs
  };

  let _ = step_peer(&mut peer, &mut server, &mut net);
  assert!(peer.connected);

  // Send control stream with SETTINGS_H3_DATAGRAM = 1 (0x33 = 1).
  let ctrl = peer.open_uni().unwrap();
  let _ = peer.write(ctrl, &encode_control_stream(&[(0x33, 1)]));
  let _ = step_peer(&mut peer, &mut server, &mut net);

  // 1. Unknown stream (stream ID 100 -> qsid 25): dropped, connection stays open.
  let dropped_0 = server.stats().http_datagrams_dropped_in();
  peer
    .conn
    .as_mut()
    .unwrap()
    .datagrams()
    .send(QuicBytes::from_static(&[25, b'u']), false)
    .unwrap();
  let evs = step_peer(&mut peer, &mut server, &mut net);
  assert!(!evs.iter().any(|e| matches!(e, Event::Closed(..))));
  assert_eq!(server.stats().http_datagrams_dropped_in(), dropped_0 + 1);

  // 2. Ended stream (stream 0 GET -> 200 OK + release -> send datagram for qsid 0): dropped.
  let s0 = peer.open_bi().unwrap();
  assert_eq!(u64::from(s0), 0);
  let _ = peer.write(s0, &encode_get_headers(b"/ended"));
  peer.finish(s0);
  let evs = step_peer(&mut peer, &mut server, &mut net);
  for ev in evs {
    if let Event::Head(sk) = ev
      && server.take_request(sk).is_some()
    {
      server
        .respond(
          net.now(),
          sk,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .unwrap();
      server.release(net.now(), sk);
    }
  }
  let _ = step_peer(&mut peer, &mut server, &mut net);
  let dropped_1 = server.stats().http_datagrams_dropped_in();
  peer
    .conn
    .as_mut()
    .unwrap()
    .datagrams()
    .send(QuicBytes::from_static(&[0, b'e']), false)
    .unwrap();
  let evs = step_peer(&mut peer, &mut server, &mut net);
  assert!(!evs.iter().any(|e| matches!(e, Event::Closed(..))));
  assert_eq!(server.stats().http_datagrams_dropped_in(), dropped_1 + 1);

  // 3. Stream with no head yet (stream 4, partial HEADERS frame -> qsid 1): dropped.
  let s4 = peer.open_bi().unwrap();
  assert_eq!(u64::from(s4), 4);
  let _ = peer.write(s4, &[0x01, 0x20]); // HEADERS frame type + length 32, no payload yet
  let _ = step_peer(&mut peer, &mut server, &mut net);
  let dropped_2 = server.stats().http_datagrams_dropped_in();
  peer
    .conn
    .as_mut()
    .unwrap()
    .datagrams()
    .send(QuicBytes::from_static(&[1, b'n']), false)
    .unwrap();
  let evs = step_peer(&mut peer, &mut server, &mut net);
  assert!(!evs.iter().any(|e| matches!(e, Event::Closed(..))));
  assert_eq!(server.stats().http_datagrams_dropped_in(), dropped_2 + 1);
  peer.reset(s4, Code::REQUEST_CANCELLED.get());
  let _ = step_peer(&mut peer, &mut server, &mut net);

  // 4. Open GET stream (stream 8, no FIN -> qsid 2): stream 8 is reset with H3_DATAGRAM_ERROR,
  // connection stays alive.
  let s8 = peer.open_bi().unwrap();
  assert_eq!(u64::from(s8), 8);
  let get_hdr = encode_headers_frame(&encode_qpack_literal_section(&[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/get-dg"),
  ]));
  let _ = peer.write(s8, &get_hdr);
  let evs = step_peer(&mut peer, &mut server, &mut net);
  let mut s8_key = None;
  for ev in evs {
    if let Event::Head(sk) = ev
      && server.take_request(sk).is_some()
    {
      s8_key = Some(sk);
    }
  }
  let s8_key = s8_key.expect("server must see GET head");
  peer
    .conn
    .as_mut()
    .unwrap()
    .datagrams()
    .send(QuicBytes::from_static(&[2, b'g']), false)
    .unwrap();
  let evs = step_peer(&mut peer, &mut server, &mut net);
  assert!(!evs.iter().any(|e| matches!(e, Event::Closed(..))));
  assert!(
    evs
      .iter()
      .any(|e| matches!(e, Event::Failed(k) if *k == s8_key)),
    "GET stream receiving datagram must fail on server"
  );
  let st8 = peer.streams.get(&s8).expect("stream 8 tracked on peer");
  assert_eq!(
    st8.stopped_code,
    Some(h3_proto::H3Error::DatagramError.code()),
    "GET stream receiving datagram must send STOP_SENDING(H3_DATAGRAM_ERROR)"
  );
  // Releasing the held server key flushes the held RESET_STREAM(H3_DATAGRAM_ERROR).
  server.release(net.now(), s8_key);
  let evs = step_peer(&mut peer, &mut server, &mut net);
  assert!(!evs.iter().any(|e| matches!(e, Event::Closed(..))));
  let st8 = peer.streams.get(&s8).expect("stream 8 tracked on peer");
  assert_eq!(
    st8.reset_code,
    Some(h3_proto::H3Error::DatagramError.code()),
    "GET stream receiving datagram must be reset with H3_DATAGRAM_ERROR on release"
  );

  // Verify the connection is still alive with a normal GET on stream 12.
  let s12 = peer.open_bi().unwrap();
  let _ = peer.write(s12, &encode_get_headers(b"/alive"));
  peer.finish(s12);
  let evs = step_peer(&mut peer, &mut server, &mut net);
  let mut alive_ok = false;
  for ev in evs {
    if let Event::Head(sk) = ev
      && server.take_request(sk).is_some()
    {
      server
        .respond(
          net.now(),
          sk,
          &ResponseHead::new(StatusCode::OK),
          BodyLength::Exact(0),
          true,
        )
        .unwrap();
      server.release(net.now(), sk);
      alive_ok = true;
    }
  }
  assert!(alive_ok, "connection must stay open after GET stream reset");
  let _ = step_peer(&mut peer, &mut server, &mut net);

  // 5. Malformed datagram (truncated 2-byte Quarter Stream ID varint 0x40): connection ends with
  // H3_DATAGRAM_ERROR (0x33).
  let dropped_3 = server.stats().http_datagrams_dropped_in();
  peer
    .conn
    .as_mut()
    .unwrap()
    .datagrams()
    .send(QuicBytes::from_static(&[0x40]), false)
    .unwrap();
  let evs = step_peer(&mut peer, &mut server, &mut net);
  let mut closed = evs.into_iter().find_map(|ev| match ev {
    Event::Closed(_, err) => Some(err),
    _ => None,
  });
  let drain_limit = net.now() + Duration::from_secs(5);
  while closed.is_none() {
    flush(&mut server, sa, &mut net);
    while let Some(ev) = server.poll_event() {
      if let Event::Closed(_, err) = ev {
        closed = Some(err);
      }
    }
    if closed.is_some() {
      break;
    }
    let Some(next_at) = server.poll_timeout().filter(|&t| t <= drain_limit) else {
      break;
    };
    server.handle_timeout(next_at);
  }
  let err = closed.expect("malformed datagram must end connection");
  assert_eq!(err.code(), Some(h3_proto::H3Error::DatagramError.code()));
  assert_eq!(server.stats().http_datagrams_dropped_in(), dropped_3 + 1);
}

#[test]
fn datagrams_do_not_starve_a_stream() {
  fn upload_100k(flood: bool) -> (Duration, u64) {
    let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
    net.set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10)));

    let tunnel = if flood {
      Some(open_tunnel_pair(
        &mut client,
        &mut server,
        &mut net,
        cid,
        ca,
        sa,
        "connect-udp",
      ))
    } else {
      None
    };

    let t0 = net.now();
    let total = 100 * 1024usize;
    let payload = vec![0x5au8; total];
    let head = Request::new(Method::POST, "https://localhost/upload-100k")
      .unwrap()
      .into_parts()
      .0;
    let req_ck = client
      .request(
        net.now(),
        cid,
        head,
        BodyLength::Exact(total as u64),
        false,
        RequestSettings::default(),
      )
      .unwrap();

    let mut off = 0usize;
    let mut writable = true;
    let mut req_sk: Option<StreamKey> = None;
    let mut rx_bytes = 0usize;
    let mut dg_rx = 0u64;
    let mut done = false;
    let mut read_buf = Vec::new();
    let mut tx_buf = Vec::with_capacity(2_048);
    let deadline = t0 + Duration::from_secs(30);

    while !done && net.now() < deadline {
      if let Some((tk, _)) = tunnel
        && let Some(max) = client.max_datagram(tk)
      {
        let dg = Bytes::from(vec![0x77u8; max]);
        for _ in 0..8 {
          let _ = client.send_datagram(net.now(), tk, dg.clone());
        }
      }
      while writable && off < total {
        let end = (off + 16 * 1024).min(total);
        writable = client
          .send(
            net.now(),
            req_ck,
            Bytes::copy_from_slice(&payload[off..end]),
          )
          .unwrap();
        off = end;
        if off == total {
          client.finish(net.now(), req_ck, None).unwrap();
        }
      }

      // Single-segment transmits exercise the worst case where QUIC would otherwise refill its
      // datagram queue after every single UDP packet.
      flush_engine(&mut client, ca, &mut net, 1, &mut tx_buf);
      flush_engine(&mut server, sa, &mut net, 1, &mut tx_buf);

      while let Some(ev) = server.poll_event() {
        match ev {
          Event::Head(sk) if server.take_request(sk).is_some() => {
            req_sk = Some(sk);
          }
          Event::Datagram(sk) => {
            if tunnel.is_some_and(|(_, t_sk)| t_sk == sk) {
              while server.take_datagram(sk).is_some() {
                dg_rx = dg_rx.saturating_add(1);
              }
            }
          }
          Event::Readable(_) => {}
          _ => {}
        }
      }
      if let Some(sk) = req_sk {
        loop {
          read_buf.clear();
          match server.read_body_into(net.now(), sk, 64 * 1024, &mut read_buf) {
            Ok(BodyRead::More) => rx_bytes += read_buf.len(),
            Ok(BodyRead::Wait) => {
              rx_bytes += read_buf.len();
              break;
            }
            Ok(BodyRead::End) => {
              rx_bytes += read_buf.len();
              let _ = server.respond(
                net.now(),
                sk,
                &ResponseHead::new(StatusCode::OK),
                BodyLength::Exact(0),
                true,
              );
              server.release(net.now(), sk);
              req_sk = None;
              break;
            }
            Err(e) => panic!("server read error: {e:?}"),
          }
        }
      }
      if let Some((_, t_sk)) = tunnel {
        while server.take_datagram(t_sk).is_some() {
          dg_rx = dg_rx.saturating_add(1);
        }
      }

      while let Some(ev) = client.poll_event() {
        match ev {
          Event::Writable(k) if k == req_ck => writable = true,
          Event::Head(k) if k == req_ck => {
            let r = client.take_response(k).unwrap();
            assert_eq!(r.head().status(), StatusCode::OK);
            done = true;
          }
          Event::Failed(k) if k == req_ck => {
            panic!("upload stream failed: {:?}", client.failure(k))
          }
          _ => {}
        }
      }
      if done {
        break;
      }

      let Some(at) = [net.next(), client.poll_timeout(), server.poll_timeout()]
        .into_iter()
        .flatten()
        .min()
      else {
        break;
      };
      if at > deadline {
        break;
      }
      for a in net.advance(at) {
        if a.to() == ca {
          deliver_arrival(&mut client, at, &a);
        } else {
          deliver_arrival(&mut server, at, &a);
        }
      }
      if client.poll_timeout().is_some_and(|t| t <= at) {
        client.handle_timeout(at);
      }
      if server.poll_timeout().is_some_and(|t| t <= at) {
        server.handle_timeout(at);
      }
    }

    assert!(
      done,
      "100 KiB upload must finish (flood={flood}, rx_bytes={rx_bytes})"
    );
    assert_eq!(rx_bytes, total);
    (net.now().saturating_duration_since(t0), dg_rx)
  }

  let (alone, _) = upload_100k(false);
  let (with_flood, dg_rx) = upload_100k(true);
  assert!(
    dg_rx > 0,
    "flooding tunnel must actually transmit datagrams"
  );
  assert!(
    with_flood <= alone.saturating_mul(4),
    "100 KiB beside a max-size datagram flood took {with_flood:?}, over 4x alone ({alone:?}); dg_rx={dg_rx}"
  );
}

#[test]
fn datagram_finish_timeout_sends_fin_when_queue_never_empties() {
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
  let (ck, sk) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );
  let max = client.max_datagram(ck).expect("tunnel max_datagram");

  // Drop server->client ACKs so CWND fills and QUIC's outgoing datagram queue cannot drain.
  net.set_plan_between(sa, ca, Plan::new().with_down(true));
  let fill = Bytes::from(vec![0x33u8; max]);
  for _ in 0..16 {
    client.send_datagram(net.now(), ck, fill.clone()).unwrap();
  }
  flush(&mut client, ca, &mut net);

  // Queue more datagrams behind full CWND and finish the tunnel send half.
  let t0 = net.now();
  for _ in 0..12 {
    client.send_datagram(t0, ck, fill.clone()).unwrap();
  }
  client.finish(t0, ck, None).unwrap();
  flush(&mut client, ca, &mut net);

  assert!(
    !client.get_mut(cid).unwrap().datagram_queue_empty(),
    "QUIC outgoing datagram queue must remain non-empty"
  );
  assert_eq!(
    client.get(cid).unwrap().streams.get(ck.index).unwrap().tx,
    crate::engine::stream::TxState::Ending,
    "FIN must initially wait behind queued datagrams"
  );
  assert!(
    client
      .poll_timeout()
      .is_some_and(|t| t <= t0 + Duration::from_secs(2)),
    "engine timeout must arm at or before the 2-second finish deadline"
  );

  // Just before 2 seconds, FIN is still held while QUIC's queue has not emptied.
  let _ = step_both(
    &mut client,
    &mut server,
    &mut net,
    ca,
    sa,
    t0 + Duration::from_millis(1_900),
  );
  assert!(
    !client.get_mut(cid).unwrap().datagram_queue_empty(),
    "QUIC outgoing datagram queue must still be non-empty before 2 s"
  );
  assert_eq!(
    client.get(cid).unwrap().streams.get(ck.index).unwrap().tx,
    crate::engine::stream::TxState::Ending,
    "FIN must still wait at 1.9 s"
  );

  // Past 2 seconds, the wait times out and FIN is handed to QUIC even though the queue never emptied.
  let _ = step_both(
    &mut client,
    &mut server,
    &mut net,
    ca,
    sa,
    t0 + Duration::from_millis(2_050),
  );
  assert!(
    !client.get_mut(cid).unwrap().datagram_queue_empty(),
    "QUIC outgoing datagram queue still did not empty"
  );
  assert_eq!(
    client.get(cid).unwrap().streams.get(ck.index).unwrap().tx,
    crate::engine::stream::TxState::Sent,
    "FIN must go out once the 2-second deadline expires"
  );

  // Restoring the return path delivers that FIN to the server.
  net.set_plan(Plan::new());
  let until = net.now() + Duration::from_secs(2);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
  let mut buf = Vec::new();
  let mut saw_end = false;
  loop {
    buf.clear();
    match server.read_body_into(net.now(), sk, 16 * 1024, &mut buf) {
      Ok(BodyRead::More) => {}
      Ok(BodyRead::Wait) => break,
      Ok(BodyRead::End) => {
        saw_end = true;
        break;
      }
      Err(e) => panic!("unexpected server read error: {e:?}"),
    }
  }
  assert!(
    saw_end,
    "server must receive the tunnel FIN once path returns"
  );
}

#[test]
fn queued_connect_hears_datagram_size_and_sends() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(Limits::client().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_extended_connect(true)
      .with_limits(
        Limits::server()
          .with_datagram_buffer(64 * 1024)
          .with_max_request_streams(1),
      )
      .isolate_panics(false),
  )
  .unwrap();

  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(19, start);
  let ca = addr(CA);
  let sa = addr(SA);
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  // Finish handshake and SETTINGS exchange so datagrams are agreed long before CONNECT #2.
  let mut s_sid: Option<ConnId> = None;
  let mut c_ok = false;
  for _ in 0..40 {
    let until = net.now() + Duration::from_millis(25);
    let (ce, se) = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    for ev in ce {
      if matches!(ev, Event::Connected(_)) {
        c_ok = true;
      }
    }
    for ev in se {
      if let Event::Connected(sid) = ev {
        s_sid = Some(sid);
      }
    }
    if c_ok
      && client
        .get(cid)
        .is_some_and(|c| c.core.peer_settings_received())
      && s_sid.is_some_and(|sid| {
        server
          .get(sid)
          .is_some_and(|s| s.core.peer_settings_received())
      })
    {
      break;
    }
  }
  assert!(c_ok && s_sid.is_some());

  // First CONNECT occupies the single stream slot.
  let (ck1, sk1) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );
  assert!(client.max_datagram(ck1).is_some());

  // Second CONNECT must wait in the client's wait_queue with no datagram size yet.
  let ck2 = client
    .request(
      net.now(),
      cid,
      connect_head("connect-udp"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let until = net.now() + Duration::from_millis(100);
  let (ce, _) = step_both(&mut client, &mut server, &mut net, ca, sa, until);
  assert!(
    client.max_datagram(ck2).is_none(),
    "second CONNECT must still be waiting without a stream ID"
  );
  assert!(
    !ce
      .iter()
      .any(|e| matches!(e, Event::Datagram(k) if *k == ck2)),
    "waiting CONNECT must not report EV_DATAGRAM before it has a stream ID"
  );

  // Release the first tunnel so the server grants another bidi stream credit.
  // Also advance past any PMTUD probe first so `ck2`'s `Event::Datagram` comes strictly from
  // gaining its stream ID rather than from a simultaneous MTU change.
  let settle_until = net.now() + Duration::from_secs(1);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, settle_until);
  client.reset(net.now(), ck1, Code::NO_ERROR);
  client.release(net.now(), ck1);
  server.reset(net.now(), sk1, Code::NO_ERROR);
  server.release(net.now(), sk1);

  let mut saw_c_datagram_ev = false;
  let mut saw_s_datagram_ev = false;
  let mut sk2_opt = None;
  let mut c2_got_200 = false;
  for _ in 0..30 {
    let until = net.now() + Duration::from_millis(25);
    let (ce, se) = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    for ev in ce {
      match ev {
        Event::Datagram(k) if k == ck2 => saw_c_datagram_ev = true,
        Event::Head(k) if k == ck2 => {
          if let Some(r) = client.take_response(k)
            && r.head().status() == StatusCode::OK
          {
            c2_got_200 = true;
          }
        }
        _ => {}
      }
    }
    for ev in se {
      match ev {
        Event::Head(sk) if server.take_request(sk).is_some() => {
          let mut resp = ResponseHead::new(StatusCode::OK);
          resp.fields_mut().append("capsule-protocol", "?1").unwrap();
          server
            .respond(net.now(), sk, &resp, BodyLength::Unknown, false)
            .unwrap();
          sk2_opt = Some(sk);
        }
        Event::Datagram(sk) if sk2_opt == Some(sk) => saw_s_datagram_ev = true,
        _ => {}
      }
    }
    if saw_c_datagram_ev && saw_s_datagram_ev && c2_got_200 && sk2_opt.is_some() {
      break;
    }
  }

  let sk2 = sk2_opt.expect("server must accept second CONNECT");
  assert!(
    saw_c_datagram_ev,
    "queued CONNECT must emit Event::Datagram when it receives its stream ID"
  );
  assert!(
    saw_s_datagram_ev,
    "server tunnel must emit Event::Datagram when upgraded on a datagram-agreed connection"
  );
  assert!(
    client.max_datagram(ck2).is_some_and(|n| n >= 1_000),
    "second CONNECT must now know its max datagram size"
  );

  // Send a datagram on the second CONNECT and verify delivery.
  client
    .send_datagram(net.now(), ck2, Bytes::copy_from_slice(b"after-wait"))
    .unwrap();
  let mut delivered = None;
  for _ in 0..20 {
    let until = net.now() + Duration::from_millis(25);
    let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    if let Some(d) = server.take_datagram(sk2) {
      delivered = Some(d);
      break;
    }
  }
  assert_eq!(delivered.as_deref(), Some(b"after-wait".as_slice()));
}

#[test]
fn what_is_left_goes_after_a_stream_turn() {
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
  net.set_plan(Plan::new().with_delay(Duration::from_millis(10)..Duration::from_millis(10)));
  let (ck, sk) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );
  // Settle handshake, SETTINGS, and 200 OK so the server tunnel is idle.
  let settle = net.now() + Duration::from_millis(200);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, settle);

  let max = server.max_datagram(sk).expect("server tunnel max_datagram");
  let expected: Vec<Vec<u8>> = (0u8..3).map(|i| vec![0x41 + i; max]).collect();
  for payload in &expected {
    server
      .send_datagram(net.now(), sk, Bytes::copy_from_slice(payload))
      .unwrap();
  }
  // Short unfinished stream piece on the same idle tunnel; no finish().
  let _ = server
    .send(net.now(), sk, Bytes::copy_from_slice(b"short-piece"))
    .unwrap();

  // Drive with single-segment transmits; the client sends nothing of its own except QUIC ACKs.
  let mut got_dgrams: Vec<Vec<u8>> = Vec::new();
  let mut got_stream: Vec<u8> = Vec::new();
  let mut read_buf = Vec::new();
  let mut tx_buf = Vec::with_capacity(2_048);
  let deadline = net.now() + Duration::from_secs(2);
  while (got_dgrams.len() < 3 || got_stream.len() < b"short-piece".len()) && net.now() < deadline {
    flush_engine(&mut server, sa, &mut net, 1, &mut tx_buf);
    flush_engine(&mut client, ca, &mut net, 1, &mut tx_buf);
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Datagram(k) if k == ck => {
          while let Some(d) = client.take_datagram(ck) {
            got_dgrams.push(d.to_vec());
          }
        }
        Event::Readable(k) if k == ck => loop {
          read_buf.clear();
          match client.read_body_into(net.now(), ck, 16 * 1024, &mut read_buf) {
            Ok(BodyRead::More) => got_stream.extend_from_slice(&read_buf),
            Ok(BodyRead::Wait) => {
              got_stream.extend_from_slice(&read_buf);
              break;
            }
            Ok(BodyRead::End) => {
              got_stream.extend_from_slice(&read_buf);
              break;
            }
            Err(e) => panic!("client read error: {e:?}"),
          }
        },
        _ => {}
      }
    }
    while server.poll_event().is_some() {}
    if got_dgrams.len() >= 3 && got_stream.len() >= b"short-piece".len() {
      break;
    }
    let Some(at) = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    else {
      break;
    };
    if at > deadline {
      break;
    }
    for a in net.advance(at) {
      if a.to() == ca {
        deliver_arrival(&mut client, at, &a);
      } else {
        deliver_arrival(&mut server, at, &a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
  }

  assert_eq!(got_stream, b"short-piece");
  assert_eq!(
    got_dgrams, expected,
    "all three full-length datagrams must arrive behind the short stream piece"
  );
}

/// What the measured packets brought.
#[derive(Default)]
struct Brought {
  body: u64,
  dgrams: u64,
  /// Packets with a datagram, and packets with octets of a body and no datagram.
  with_dgram: u64,
  body_alone: u64,
}

/// Drives one endless body, or sixteen small streams, beside a flood of datagrams, with room for
/// one packet at each wake, and looks at who got the packets.
fn run_one_packet_a_wake(
  seed: u64,
  target_mtu: usize,
  payload_override: Option<usize>,
  peer_dgrams: usize,
  small_stream_count: usize,
) {
  const SMALL_STREAM_BODY: usize = 4 * 1024;

  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(Limits::client().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_extended_connect(true)
      .with_limits(
        Limits::server()
          .with_datagram_buffer(64 * 1024)
          .with_max_request_streams(256)
          .with_common(fulmar_proto::Limits::server().with_max_body_bytes(None)),
      )
      .isolate_panics(false),
  )
  .unwrap();

  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(seed, start);
  net.set_plan(Plan::new().with_mtu(if target_mtu <= 1_200 { 1_200 } else { 1_500 }));
  let ca = addr(CA);
  let sa = addr(SA);
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let mut c_ok = false;
  let mut s_sid = None;
  for _ in 0..40 {
    let until = net.now() + Duration::from_millis(25);
    let (ce, se) = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    for ev in ce {
      if matches!(ev, Event::Connected(_)) {
        c_ok = true;
      }
    }
    for ev in se {
      if let Event::Connected(sid) = ev {
        s_sid = Some(sid);
      }
    }
    if c_ok
      && client
        .get(cid)
        .is_some_and(|c| c.core.peer_settings_received())
      && s_sid.is_some_and(|sid| {
        server
          .get(sid)
          .is_some_and(|s| s.core.peer_settings_received())
      })
    {
      break;
    }
  }
  assert!(c_ok && s_sid.is_some());

  let (tk, s_tk) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );
  if target_mtu > 1_200 {
    let init_max = client.max_datagram(tk).expect("initial max_datagram");
    let warm = Bytes::from(vec![0x55u8; init_max]);
    let _ = client.send_datagram(net.now(), tk, warm);
    for _ in 0..80 {
      let until = net.now() + Duration::from_millis(50);
      let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      for a in net.advance(until) {
        if a.to() == ca {
          deliver_arrival(&mut client, until, &a);
        } else {
          deliver_arrival(&mut server, until, &a);
        }
      }
      while server.take_datagram(s_tk).is_some() {}
      if usize::from(client.get(cid).unwrap().quic.current_mtu()) >= target_mtu {
        break;
      }
    }
  } else {
    let settle = net.now() + Duration::from_millis(100);
    let _ = step_both(&mut client, &mut server, &mut net, ca, sa, settle);
  }
  let actual_mtu = usize::from(client.get(cid).unwrap().quic.current_mtu());
  assert_eq!(
    actual_mtu, target_mtu,
    "target_mtu={target_mtu}: unexpected actual MTU {actual_mtu}"
  );

  let max_dg = client.max_datagram(tk).expect("tunnel max_datagram");
  let dg_len = match payload_override {
    Some(n) => {
      assert!(
        n <= max_dg,
        "target_mtu={target_mtu}: requested payload {n} exceeds max_datagram {max_dg}"
      );
      n
    }
    None => max_dg,
  };
  let dg = Bytes::from(vec![0x99u8; dg_len]);
  let dg_batch = (target_mtu.saturating_mul(2) / dg_len.max(1)).clamp(8, 32);

  struct SmallStream {
    key: StreamKey,
    rem: usize,
    writable: bool,
  }

  let open_small = |client: &mut Engine<Client>, now: Instant| -> SmallStream {
    let head = Request::new(Method::POST, "https://localhost/small")
      .unwrap()
      .into_parts()
      .0;
    let key = client
      .request(
        now,
        cid,
        head,
        BodyLength::Exact(SMALL_STREAM_BODY as u64),
        false,
        RequestSettings::default(),
      )
      .unwrap();
    SmallStream {
      key,
      rem: SMALL_STREAM_BODY,
      writable: true,
    }
  };

  let mut now = net.now();
  let mut single_req: Option<(StreamKey, bool)> = None;
  let mut small_streams: Vec<SmallStream> = Vec::new();
  if small_stream_count == 0 {
    let head = Request::new(Method::POST, "https://localhost/bulk")
      .unwrap()
      .into_parts()
      .0;
    let req_ck = client
      .request(
        now,
        cid,
        head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    single_req = Some((req_ck, true));
  } else {
    for _ in 0..small_stream_count {
      small_streams.push(open_small(&mut client, now));
    }
  }

  let big_chunk = Bytes::from(vec![0x55u8; 16 * 1024]);
  let small_chunk = Bytes::from(vec![0x55u8; 1024]);
  let mut server_reqs: Vec<StreamKey> = Vec::new();
  let mut read_buf = Vec::new();
  let mut tx_buf = Vec::with_capacity(2_048);
  let mut in_flight: VecDeque<(Vec<u8>, bool)> = VecDeque::new();
  let mut brought = Brought::default();

  let top_up = |client: &mut Engine<Client>,
                now: Instant,
                single_req: &mut Option<(StreamKey, bool)>,
                small_streams: &mut Vec<SmallStream>| {
    if let Some((req_ck, writable)) = single_req.as_mut() {
      while *writable {
        *writable = client.send(now, *req_ck, big_chunk.clone()).unwrap();
      }
    } else {
      for s in small_streams.iter_mut() {
        while s.writable && s.rem > 0 {
          let take = s.rem.min(small_chunk.len());
          let piece = small_chunk.slice(..take);
          s.rem -= take;
          s.writable = client.send(now, s.key, piece).unwrap();
          if s.rem == 0 {
            client.finish(now, s.key, None).unwrap();
          }
        }
      }
    }
    for _ in 0..dg_batch {
      let _ = client.send_datagram(now, tk, dg.clone());
    }
  };

  let drain_server = |server: &mut Engine<Server>,
                      now: Instant,
                      server_reqs: &mut Vec<StreamKey>,
                      read_buf: &mut Vec<u8>,
                      counted: bool,
                      brought: &mut Brought| {
    let (body, dgrams) = (brought.body, brought.dgrams);
    while let Some(ev) = server.poll_event() {
      match ev {
        Event::Head(sk) if server.take_request(sk).is_some() => {
          server_reqs.push(sk);
        }
        Event::Datagram(sk) if sk == s_tk => {
          while let Some(d) = server.take_datagram(s_tk) {
            if counted {
              brought.dgrams += d.len() as u64;
            }
          }
        }
        _ => {}
      }
    }
    while let Some(d) = server.take_datagram(s_tk) {
      if counted {
        brought.dgrams += d.len() as u64;
      }
    }
    let mut done_reqs = Vec::new();
    for (idx, &sk) in server_reqs.iter().enumerate() {
      loop {
        read_buf.clear();
        match server.read_body_into(now, sk, 64 * 1024, read_buf) {
          Ok(BodyRead::More) => {
            if counted {
              brought.body += read_buf.len() as u64;
            }
          }
          Ok(BodyRead::Wait) => {
            if counted {
              brought.body += read_buf.len() as u64;
            }
            break;
          }
          Ok(BodyRead::End) => {
            if counted {
              brought.body += read_buf.len() as u64;
            }
            if small_stream_count > 0 {
              let _ = server.respond(
                now,
                sk,
                &ResponseHead::new(StatusCode::OK),
                BodyLength::Exact(0),
                true,
              );
              server.release(now, sk);
              done_reqs.push(idx);
            }
            break;
          }
          Err(_) => break,
        }
      }
    }
    for idx in done_reqs.into_iter().rev() {
      server_reqs.swap_remove(idx);
    }
    if brought.dgrams > dgrams {
      brought.with_dgram += 1;
    } else if brought.body > body {
      brought.body_alone += 1;
    }
  };

  let drain_client_events = |client: &mut Engine<Client>,
                             now: Instant,
                             single_req: &mut Option<(StreamKey, bool)>,
                             small_streams: &mut Vec<SmallStream>| {
    let mut finished_small = Vec::new();
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Writable(k) => {
          if let Some((req_ck, writable)) = single_req.as_mut()
            && *req_ck == k
          {
            *writable = true;
          }
          for s in small_streams.iter_mut() {
            if s.key == k {
              s.writable = true;
            }
          }
        }
        Event::Head(k) if small_stream_count > 0 => {
          if client.take_response(k).is_some()
            && small_streams.iter().any(|s| s.key == k)
            && !finished_small.contains(&k)
          {
            let mut tmp = Vec::new();
            if matches!(
              client.read_body_into(now, k, 64, &mut tmp),
              Ok(BodyRead::End)
            ) {
              finished_small.push(k);
            }
          }
        }
        Event::Readable(k) if small_stream_count > 0 => {
          if small_streams.iter().any(|s| s.key == k) && !finished_small.contains(&k) {
            let mut tmp = Vec::new();
            if matches!(
              client.read_body_into(now, k, 64, &mut tmp),
              Ok(BodyRead::End)
            ) {
              finished_small.push(k);
            }
          }
        }
        Event::Datagram(k) if k == tk => while client.take_datagram(tk).is_some() {},
        Event::Failed(k) => panic!("client stream failed: {:?}", client.failure(k)),
        Event::Closed(_, err) => panic!("client closed: {err}"),
        _ => {}
      }
    }
    while client.take_datagram(tk).is_some() {}
    for k in finished_small {
      client.release(now, k);
      if let Some(pos) = small_streams.iter().position(|s| s.key == k) {
        small_streams[pos] = open_small(client, now);
      }
    }
  };

  // Fill client's initial congestion window.
  top_up(&mut client, now, &mut single_req, &mut small_streams);
  while client.poll_transmit(now, 1, &mut tx_buf).is_some() {
    if tx_buf.len() <= target_mtu {
      in_flight.push_back((tx_buf.clone(), false));
    }
  }
  assert!(
    in_flight.len() >= 5,
    "initial window must hold multiple packets"
  );

  // Drop one packet once so QUIC leaves slow start and enters congestion avoidance where each
  // single-packet acknowledgement frees one packet of window.
  let (first, _) = in_flight.pop_front().unwrap();
  let _dropped = in_flight.pop_front().unwrap();
  server.handle_datagrams(now, &RecvMeta::new(ca), &first);
  for _ in 0..3 {
    if let Some((pkt, _)) = in_flight.pop_front() {
      server.handle_datagrams(now, &RecvMeta::new(ca), &pkt);
    }
  }
  drain_server(
    &mut server,
    now,
    &mut server_reqs,
    &mut read_buf,
    false,
    &mut brought,
  );
  now += Duration::from_millis(30);
  server.handle_timeout(now);
  while server.poll_transmit(now, 1, &mut tx_buf).is_some() {
    if tx_buf.len() <= target_mtu {
      client.handle_datagrams(now, &RecvMeta::new(sa), &tx_buf);
    }
  }
  drain_client_events(&mut client, now, &mut single_req, &mut small_streams);
  top_up(&mut client, now, &mut single_req, &mut small_streams);
  while client.poll_transmit(now, 1, &mut tx_buf).is_some() {
    if tx_buf.len() <= target_mtu {
      in_flight.push_back((tx_buf.clone(), false));
    }
  }

  // Settle fast recovery with a few single-packet acknowledgements before measuring.
  for _ in 0..6 {
    if let Some((pkt, _)) = in_flight.pop_front() {
      server.handle_datagrams(now, &RecvMeta::new(ca), &pkt);
      drain_server(
        &mut server,
        now,
        &mut server_reqs,
        &mut read_buf,
        false,
        &mut brought,
      );
    }
    now += Duration::from_millis(30);
    server.handle_timeout(now);
    while server.poll_transmit(now, 1, &mut tx_buf).is_some() {
      if tx_buf.len() <= target_mtu {
        client.handle_datagrams(now, &RecvMeta::new(sa), &tx_buf);
      }
    }
    drain_client_events(&mut client, now, &mut single_req, &mut small_streams);
    top_up(&mut client, now, &mut single_req, &mut small_streams);
    while client.poll_transmit(now, 1, &mut tx_buf).is_some() {
      if tx_buf.len() <= target_mtu {
        in_flight.push_back((tx_buf.clone(), false));
      }
    }
  }

  // Measure what 200 packets bring, one for each wake (and datagrams of the peer between them).
  let mut measured = 0usize;
  let poll_client_measured = |client: &mut Engine<Client>,
                              now: Instant,
                              tx_buf: &mut Vec<u8>,
                              in_flight: &mut VecDeque<(Vec<u8>, bool)>,
                              measured: &mut usize| {
    while *measured < 200 {
      if client.poll_transmit(now, 1, tx_buf).is_none() {
        break;
      }
      if tx_buf.len() > target_mtu {
        continue;
      }
      *measured += 1;
      in_flight.push_back((tx_buf.clone(), true));
    }
  };

  let mut s_tx_buf = Vec::with_capacity(2_048);
  for _ in 0..2_000 {
    if measured >= 200 {
      break;
    }
    for _ in 0..peer_dgrams {
      let _ = server.send_datagram(now, s_tk, Bytes::copy_from_slice(b"peer"));
      while server.poll_transmit(now, 1, &mut s_tx_buf).is_some() {
        if s_tx_buf.len() <= target_mtu {
          client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx_buf);
        }
        drain_client_events(&mut client, now, &mut single_req, &mut small_streams);
        top_up(&mut client, now, &mut single_req, &mut small_streams);
        poll_client_measured(&mut client, now, &mut tx_buf, &mut in_flight, &mut measured);
      }
    }
    if let Some((pkt, counted)) = in_flight.pop_front() {
      server.handle_datagrams(now, &RecvMeta::new(ca), &pkt);
      drain_server(
        &mut server,
        now,
        &mut server_reqs,
        &mut read_buf,
        counted,
        &mut brought,
      );
      now += Duration::from_millis(30);
      server.handle_timeout(now);
      while server.poll_transmit(now, 1, &mut s_tx_buf).is_some() {
        if s_tx_buf.len() <= target_mtu {
          client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx_buf);
        }
      }
    } else {
      now += Duration::from_millis(10);
      client.handle_timeout(now);
    }
    drain_client_events(&mut client, now, &mut single_req, &mut small_streams);
    top_up(&mut client, now, &mut single_req, &mut small_streams);
    poll_client_measured(&mut client, now, &mut tx_buf, &mut in_flight, &mut measured);
  }

  // Deliver every remaining counted packet in `in_flight` so all 200 measured packets are counted.
  while let Some((pkt, counted)) = in_flight.pop_front() {
    server.handle_datagrams(now, &RecvMeta::new(ca), &pkt);
    drain_server(
      &mut server,
      now,
      &mut server_reqs,
      &mut read_buf,
      counted,
      &mut brought,
    );
  }

  assert_eq!(
    measured, 200,
    "mtu={target_mtu} dg_len={dg_len} peer_dgrams={peer_dgrams} streams={small_stream_count}: must measure 200 packets"
  );
  let case = format!(
    "mtu={target_mtu} dg_len={dg_len} peer_dgrams={peer_dgrams} streams={small_stream_count}"
  );
  let Brought {
    body,
    dgrams,
    with_dgram,
    body_alone,
  } = brought;
  let packets = with_dgram + body_alone;
  assert!(
    packets >= 100,
    "{case}: only {packets} packets brought anything"
  );
  assert!(
    with_dgram * 100 >= packets * 30 && with_dgram * 100 <= packets * 80,
    "{case}: {with_dgram} of {packets} packets brought datagrams, and not 30 to 80 %"
  );
  // The turns are packets and not octets: a datagram of 600 in a packet of 1,200 leaves the other
  // half to the body, which then has the next packet for itself. That is a quarter of the octets.
  let octets = body + dgrams;
  assert!(
    body * 100 >= octets * 30 && dgrams * 100 >= octets * 20,
    "{case}: {body} octets of the body and {dgrams} of the datagrams"
  );
}

#[test]
fn one_packet_a_wake_serves_both() {
  let mut seed = 41u64;
  for target_mtu in [1_200usize, 1_452usize] {
    for payload in [None, Some(1_201usize), Some(600), Some(100)] {
      if target_mtu == 1_200 && payload == Some(1_201) {
        continue;
      }
      run_one_packet_a_wake(seed, target_mtu, payload, 0, 0);
      seed += 1;
    }
    // Also exercise peer datagrams arriving between ACKs at full payload size.
    run_one_packet_a_wake(seed, target_mtu, None, 5, 0);
    seed += 1;
  }
}

#[test]
fn one_packet_a_wake_serves_sixteen_small_streams() {
  let mut seed = 61u64;
  for target_mtu in [1_200usize, 1_452usize] {
    for payload in [None, Some(1_201usize), Some(600), Some(100)] {
      if target_mtu == 1_200 && payload == Some(1_201) {
        continue;
      }
      run_one_packet_a_wake(seed, target_mtu, payload, 0, 16);
      seed += 1;
    }
  }
}

/// Floods a tunnel beside an endless body as soon as the window lets a batch of 64 packets go, and
/// looks at how long the batches are and at who gets the packets. `wake` is how many packets leave
/// at one time during the flood, as a pacer lets them go. Without it, the window decides.
fn run_long_batches(payload: Option<usize>, wake: Option<usize>) {
  const MOST: usize = 64;
  const BUFFER: usize = 64 * 1024;
  const WINDOW: u64 = 16 * 1024 * 1024;
  /// How long a packet of the net's default plan is under way.
  const WAY: Duration = Duration::from_millis(10);

  let (mut client, mut server, mut net, cid, ca, sa) = make_pair_with(
    Limits::client().with_datagram_buffer(BUFFER),
    Limits::server()
      .with_datagram_buffer(BUFFER)
      .with_stream_window(WINDOW)
      .with_connection_window(WINDOW)
      .with_common(fulmar_proto::Limits::server().with_max_body_bytes(None)),
  );
  let (tk, s_tk) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );
  let head = Request::new(Method::POST, "https://localhost/bulk")
    .unwrap()
    .into_parts()
    .0;
  let body = client
    .request(
      net.now(),
      cid,
      head,
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();

  let hear = |client: &mut Engine<Client>, writable: &mut bool| {
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Writable(k) if k == body => *writable = true,
        Event::Failed(k) => panic!("client stream failed: {:?}", client.failure(k)),
        Event::Closed(_, err) => panic!("client closed: {err}"),
        _ => {}
      }
    }
  };

  let chunk = Bytes::from(vec![0x55u8; 16 * 1024]);
  let mut writable = true;
  let mut s_body = None;
  let mut read_buf = Vec::new();
  let mut tx_buf = Vec::new();

  // The flood is what leaves from `began` on and before `ended`.
  let (mut began, mut ended): (Option<Instant>, Option<Instant>) = (None, None);
  let mut dg = Bytes::new();
  let mut flooded = 0usize;
  let (mut longest_before, mut longest_waiting, mut longest_after) = (0usize, 0usize, 0usize);
  let (mut with_dgram, mut body_alone) = (0u64, 0u64);

  let deadline = net.now() + Duration::from_secs(1);
  while net.now() < deadline {
    let now = net.now();
    if began.is_none() && longest_before == MOST {
      began = Some(now);
      let max = client.max_datagram(tk).expect("tunnel max_datagram");
      dg = Bytes::from(vec![0x99u8; payload.unwrap_or(max)]);
    } else if ended.is_none() && flooded >= 400 {
      ended = Some(now);
    }
    if longest_after > 10 && ended.is_some_and(|t| now >= t + WAY) {
      break;
    }

    let mut left = wake
      .filter(|_| began.is_some() && ended.is_none())
      .unwrap_or(usize::MAX);
    while left > 0 {
      // QUIC always holds more of the body than the window lets go.
      while writable {
        writable = client.send(now, body, chunk.clone()).unwrap();
        hear(&mut client, &mut writable);
      }
      if began.is_some() && ended.is_none() {
        for _ in 0..BUFFER / (dg.len() + 64) {
          client.send_datagram(now, tk, dg.clone()).unwrap();
        }
      }
      hear(&mut client, &mut writable);
      let waiting = client
        .get(cid)
        .and_then(|c| c.datagrams.as_deref())
        .is_some_and(|d| !d.ring.is_empty());
      let Some(tx) = client.poll_transmit(now, MOST.min(left), &mut tx_buf) else {
        break;
      };
      let packets = tx
        .segment_size()
        .filter(|&s| s > 0)
        .map_or(1, |s| tx.size().div_ceil(s));
      left = left.saturating_sub(packets);
      if waiting {
        longest_waiting = longest_waiting.max(packets);
      } else if began.is_none() {
        longest_before = longest_before.max(packets);
      } else if ended.is_some() {
        longest_after = longest_after.max(packets);
      }
      if began.is_some() && ended.is_none() {
        flooded += packets;
      }
      net.send(
        ca,
        tx.destination(),
        ecn_to_bits(tx.ecn()),
        tx.segment_size(),
        &tx_buf,
      );
    }

    let Some(at) = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    else {
      break;
    };
    for a in net.advance(at) {
      if a.to() == ca {
        deliver_arrival(&mut client, at, &a);
        continue;
      }
      deliver_arrival(&mut server, at, &a);
      while let Some(ev) = server.poll_event() {
        if let Event::Head(k) = ev
          && server.take_request(k).is_some()
        {
          s_body = Some(k);
        }
      }
      let mut has_dgram = false;
      while server.take_datagram(s_tk).is_some() {
        has_dgram = true;
      }
      read_buf.clear();
      if let Some(k) = s_body {
        while server
          .read_body_into(at, k, 64 * 1024, &mut read_buf)
          .unwrap()
          == BodyRead::More
        {}
      }
      if began.is_some_and(|t| at >= t + WAY) && ended.is_none_or(|t| at < t + WAY) {
        if has_dgram {
          with_dgram += 1;
        } else if !read_buf.is_empty() {
          body_alone += 1;
        }
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
    flush(&mut server, sa, &mut net);
  }

  let case = format!("dg_len={}, wake={wake:?}", dg.len());
  assert!(
    began.is_some() && ended.is_some(),
    "{case}: the window must open, longest batch {longest_before}, {flooded} packets of a flood"
  );
  assert!(
    longest_waiting <= 10,
    "{case}: {longest_waiting} packets in one batch while datagrams waited"
  );
  assert!(
    longest_after > 10,
    "{case}: only {longest_after} packets in a batch when no datagram waited any more"
  );
  let packets = with_dgram + body_alone;
  assert!(
    packets >= 300,
    "{case}: only {packets} packets brought anything"
  );
  assert!(
    with_dgram * 100 >= packets * 40 && with_dgram * 100 <= packets * 80,
    "{case}: {with_dgram} of {packets} packets brought datagrams, and not 40 to 80 %"
  );
}

#[test]
fn long_batches_leave_datagrams_their_share() {
  for payload in [None, Some(600usize), Some(100)] {
    run_long_batches(payload, None);
  }
}

/// A batch of ten and a few packets more at each wake-up: of these few alone the next turn of the
/// datagrams is made.
#[test]
fn eleven_to_fourteen_packets_a_wake_serve_both() {
  for wake in [11usize, 12, 14] {
    for payload in [None, Some(600usize)] {
      run_long_batches(payload, Some(wake));
    }
  }
}

#[test]
fn migration_path_validation_does_not_starve_datagrams_with_pings() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(Limits::client().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();

  let ca1 = addr(CA);
  let ca2 = addr("192.0.2.12:40002");
  let sa = addr(SA);
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let mut now = start;
  let mut c_tx = Vec::with_capacity(2_048);
  let mut s_tx = Vec::with_capacity(2_048);
  let mut sid_opt = None;

  // Handshake on ca1 at 1,200 MTU.
  for _ in 0..40 {
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagrams(now, &RecvMeta::new(ca1), &c_tx);
      }
    }
    while server.poll_transmit(now, 1, &mut s_tx).is_some() {
      if s_tx.len() <= 1_200 {
        client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
      }
    }
    while client.poll_event().is_some() {}
    while let Some(ev) = server.poll_event() {
      if let Event::Connected(id) = ev {
        sid_opt = Some(id);
      }
    }
    if sid_opt.is_some_and(|sid| {
      server
        .get(sid)
        .is_some_and(|s| s.core.peer_settings_received())
    }) && client
      .get(cid)
      .is_some_and(|c| c.core.peer_settings_received())
    {
      break;
    }
    now += Duration::from_millis(15);
    client.handle_timeout(now);
    server.handle_timeout(now);
  }
  let sid = sid_opt.expect("server must accept connection");

  // Open a connect-udp tunnel on ca1.
  let ck = client
    .request(
      now,
      cid,
      connect_head("connect-udp"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let mut sk_opt = None;
  for _ in 0..40 {
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagrams(now, &RecvMeta::new(ca1), &c_tx);
      }
    }
    while let Some(ev) = server.poll_event() {
      if let Event::Head(sk) = ev
        && server.take_request(sk).is_some()
      {
        sk_opt = Some(sk);
        server
          .respond(
            now,
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Unknown,
            false,
          )
          .unwrap();
      }
    }
    while server.poll_transmit(now, 1, &mut s_tx).is_some() {
      if s_tx.len() <= 1_200 {
        client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
      }
    }
    while client.poll_event().is_some() {}
    if sk_opt.is_some_and(|sk| server.max_datagram(sk).is_some())
      && client.max_datagram(ck).is_some()
    {
      break;
    }
    now += Duration::from_millis(15);
    client.handle_timeout(now);
    server.handle_timeout(now);
  }
  let sk = sk_opt.expect("server must accept CONNECT tunnel");

  // Send one tiny stream write from the server and deliver + ACK it so `streams_have` is true
  // while no stream has any remaining bytes to transmit.
  let _ = server.send(now, sk, Bytes::copy_from_slice(b"hi")).unwrap();
  let mut client_read = Vec::new();
  for _ in 0..10 {
    while server.poll_transmit(now, 1, &mut s_tx).is_some() {
      if s_tx.len() <= 1_200 {
        client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
      }
    }
    while client.poll_event().is_some() {}
    let _ = client.read_body_into(now, ck, 1024, &mut client_read);
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagrams(now, &RecvMeta::new(ca1), &c_tx);
      }
    }
    while server.poll_event().is_some() {}
    now += Duration::from_millis(15);
    client.handle_timeout(now);
    server.handle_timeout(now);
  }
  assert_eq!(client_read, b"hi");

  // Client prepares 10 datagrams BEFORE receiving any PATH_CHALLENGE, so none of these packets
  // carries a PATH_RESPONSE. They will arrive at the server from the migrated address `ca2`.
  let mut migrated_pkts = Vec::new();
  for i in 0..10u8 {
    client
      .send_datagram(now, ck, Bytes::from(vec![0xc0 + i; 600]))
      .unwrap();
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        migrated_pkts.push(c_tx.clone());
      }
    }
  }
  assert!(
    migrated_pkts.len() >= 8,
    "must have multiple migrated client datagram packets"
  );

  // Server floods the tunnel with 900-octet datagrams so the first datagram exhausts `room` and
  // enters `Turn::Streams` right as path validation sends padded 1,200-octet PATH_CHALLENGEs.
  let pings_before = server.get(sid).unwrap().quic.stats().frame_tx.ping;
  let peer_dgrams_before = server.get(sid).unwrap().quic.stats().frame_rx.datagram;
  for i in 0..30u8 {
    server
      .send_datagram(now, sk, Bytes::from(vec![0x40 + i; 900]))
      .unwrap();
  }

  let mut client_got_dgrams = 0usize;
  for pkt in &migrated_pkts {
    server.handle_datagrams(now, &RecvMeta::new(ca2), pkt);
    while server.poll_event().is_some() {}
    while server.take_datagram(sk).is_some() {}
    while server.poll_transmit(now, 1, &mut s_tx).is_some() {
      if s_tx.len() <= 1_200 {
        client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
      }
    }
    while client.poll_event().is_some() {}
    while client.take_datagram(ck).is_some() {
      client_got_dgrams += 1;
    }
    now += Duration::from_millis(10);
    server.handle_timeout(now);
  }

  let s_stats = server.get(sid).unwrap().quic.stats();
  assert!(
    s_stats.frame_tx.path_challenge > 0,
    "server must have sent PATH_CHALLENGE on client address migration"
  );
  assert_eq!(
    s_stats.frame_rx.path_response, 0,
    "no PATH_RESPONSE should have reached the server yet"
  );
  assert!(
    client_got_dgrams >= 6,
    "datagrams must arrive before PATH_RESPONSE (got only {client_got_dgrams})"
  );
  let pings_sent = s_stats.frame_tx.ping.saturating_sub(pings_before);
  let peer_dgrams = s_stats.frame_rx.datagram.saturating_sub(peer_dgrams_before);
  assert!(
    peer_dgrams > 0 && pings_sent <= peer_dgrams,
    "server must send at most one PING per peer datagram during migration (pings={pings_sent}, peer_dgrams={peer_dgrams})"
  );
}

#[test]
fn idle_streams_cost_no_turns() {
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
  warm_cwnd_1mb(&mut client, &mut server, &mut net, cid, ca, sa);
  let (ck, sk) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );
  let settle = net.now() + Duration::from_millis(100);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, settle);

  let max = client.max_datagram(ck).expect("tunnel max_datagram");
  let ping_before = client.get(cid).unwrap().quic.stats().frame_tx.ping;
  let payload = Bytes::from(vec![0x3cu8; max]);

  let mut sent = 0usize;
  let mut received = 0usize;
  let mut max_batch_segs = 0usize;
  let mut tx_buf = Vec::with_capacity(16 * 1024);
  let deadline = net.now() + Duration::from_secs(10);

  while received < 200 && net.now() < deadline {
    while sent < 200 {
      client
        .send_datagram(net.now(), ck, payload.clone())
        .unwrap();
      sent += 1;
      if sent % 12 == 0 {
        break;
      }
    }
    while let Some(tx) = client.poll_transmit(net.now(), 10, &mut tx_buf) {
      let segs = tx
        .segment_size()
        .filter(|&s| s > 0)
        .map_or(1, |s| tx.size().div_ceil(s));
      max_batch_segs = max_batch_segs.max(segs);
      net.send(
        ca,
        tx.destination(),
        ecn_to_bits(tx.ecn()),
        tx.segment_size(),
        &tx_buf,
      );
    }
    flush(&mut server, sa, &mut net);
    while server.poll_event().is_some() {}
    while server.take_datagram(sk).is_some() {
      received += 1;
    }
    while client.poll_event().is_some() {}
    if received >= 200 {
      break;
    }
    let Some(at) = [net.next(), client.poll_timeout(), server.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    else {
      break;
    };
    if at > deadline {
      break;
    }
    for a in net.advance(at) {
      if a.to() == ca {
        deliver_arrival(&mut client, at, &a);
      } else {
        deliver_arrival(&mut server, at, &a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
  }

  let ping_after = client.get(cid).unwrap().quic.stats().frame_tx.ping;
  let pings = ping_after.saturating_sub(ping_before);
  assert_eq!(received, 200, "all 200 datagrams must arrive");
  assert!(
    pings <= 1,
    "idle tunnel must send at most 1 PING across 200 datagrams, sent {pings}"
  );
  assert!(
    max_batch_segs > 2,
    "idle tunnel must batch more than 2 datagrams per transmit, got max_batch_segs={max_batch_segs}"
  );
}

#[test]
fn the_longest_connection_id_always_fits() {
  // Flags (1) + longest CID (20) + packet number (4) + AEAD tag (16) + DATAGRAM frame head (9).
  const LONGEST_OVERHEAD: usize = 1 + 20 + 4 + 16 + 9;
  const MAX_CID: usize = 20;

  // Table across (peer_limit, mtu, cid_len): bounded size never exceeds peer_limit and still fits
  // inside `mtu` if the destination connection ID later rotates up to 20 octets.
  for peer_limit in [0usize, 100, 1_140, 1_200, 65_535] {
    for mtu in [1_200usize, 1_280, 1_452] {
      for cid_len in [0usize, 8, MAX_CID] {
        let current_overhead = 1 + cid_len + 4 + 16 + 9;
        let quinn_max = peer_limit.min(mtu.saturating_sub(current_overhead));
        let bounded = quinn_max.min(mtu.saturating_sub(LONGEST_OVERHEAD));
        assert!(
          bounded <= peer_limit,
          "peer_limit={peer_limit} mtu={mtu} cid_len={cid_len}: exceeded peer limit"
        );
        assert!(
          bounded + LONGEST_OVERHEAD <= mtu,
          "peer_limit={peer_limit} mtu={mtu} cid_len={cid_len}: would not fit beside 20-byte CID"
        );
        let expected = peer_limit.min(mtu.saturating_sub(LONGEST_OVERHEAD));
        assert_eq!(
          bounded, expected,
          "peer_limit={peer_limit} mtu={mtu} cid_len={cid_len}"
        );
      }
    }
  }

  // Live engine check: even with an 8-byte connection ID, `max_datagram` reserves room for a
  // 20-byte connection ID so queued datagrams still fit after CID rotation.
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
  let (ck, sk) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );
  let c_mtu = usize::from(client.get(cid).unwrap().quic.current_mtu());
  let c_max = client.max_datagram(ck).expect("client tunnel max_datagram");
  // Stream 0 has a 1-byte Quarter Stream ID varint.
  assert!(
    c_max < c_mtu.saturating_sub(LONGEST_OVERHEAD),
    "client framed max ({}) must fit beside a 20-byte CID at MTU {c_mtu} (limit {})",
    c_max + 1,
    c_mtu.saturating_sub(LONGEST_OVERHEAD)
  );
  let s_mtu = usize::from(server.get(sk.conn()).unwrap().quic.current_mtu());
  let s_max = server.max_datagram(sk).expect("server tunnel max_datagram");
  assert!(
    s_max < s_mtu.saturating_sub(LONGEST_OVERHEAD),
    "server framed max ({}) must fit beside a 20-byte CID at MTU {s_mtu} (limit {})",
    s_max + 1,
    s_mtu.saturating_sub(LONGEST_OVERHEAD)
  );
}

#[test]
fn an_end_past_its_deadline_does_not_spin() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let long_timeouts = fulmar_proto::Timeouts::client()
    .with_write(Some(Duration::from_secs(30)))
    .with_idle(Some(Duration::from_secs(30)));
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(Limits::client().with_datagram_buffer(64 * 1024))
      .with_timeouts(long_timeouts)
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();

  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(23, start);
  let ca = addr(CA);
  let sa = addr(SA);
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let (ck, _sk) = open_tunnel_pair(
    &mut client,
    &mut server,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );

  // Fill the peer's stream receive window without reading on the server so `s.queue` remains
  // non-empty and QUIC blocks further stream writes.
  let chunk = Bytes::from(vec![0x5au8; 16 * 1024]);
  for _ in 0..64 {
    let want_more = client.send(net.now(), ck, chunk.clone()).unwrap();
    let until = net.now() + Duration::from_millis(20);
    let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    if !want_more {
      break;
    }
  }
  // Let all in-flight packets be acknowledged while server still holds back stream credit.
  let settle = net.now() + Duration::from_millis(200);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, settle);
  assert!(
    !client
      .get(cid)
      .unwrap()
      .streams
      .get(ck.index)
      .unwrap()
      .queue
      .is_empty(),
    "stream send queue must hold buffered body past peer stream credit"
  );

  // Queue one datagram and finish without polling transmit so the datagram cannot drain.
  let t0 = net.now();
  client
    .send_datagram(t0, ck, Bytes::copy_from_slice(b"held-datagram"))
    .unwrap();
  client.finish(t0, ck, None).unwrap();
  assert!(
    client
      .poll_timeout()
      .is_some_and(|t| t <= t0 + Duration::from_secs(2)),
    "finish must arm the 2-second datagram drain deadline"
  );

  // Once two seconds pass, a single `handle_timeout` must settle the deadline and leave no
  // expired timer behind.
  let late = t0 + Duration::from_secs(2) + Duration::from_millis(1);
  client.handle_timeout(late);
  let after = client.poll_timeout();
  assert!(
    after.is_none_or(|t| t > late),
    "expired datagram finish deadline must not spin (late={late:?}, next={after:?})"
  );
}

#[test]
fn finish_keeps_what_it_has_taken() {
  // (a) Before the stream ID is assigned (`TxState::Waiting`): an accepted datagram stays across
  // `finish` and is sent once the stream opens.
  {
    let start = epoch();
    let certs = Ed25519Certs::new(fast_provider());
    let c_cfg = ClientConfig::new(
      ClientOptions::new(Arc::new(certs.client))
        .with_limits(Limits::client().with_datagram_buffer(64 * 1024))
        .isolate_panics(false),
    )
    .unwrap();
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server))
        .with_extended_connect(true)
        .with_limits(
          Limits::server()
            .with_datagram_buffer(64 * 1024)
            .with_max_request_streams(1),
        )
        .isolate_panics(false),
    )
    .unwrap();

    let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(29, start);
    let ca = addr(CA);
    let sa = addr(SA);
    let cid = client.connect(start, sa, SERVER_NAME).unwrap();

    let (ck1, sk1) = open_tunnel_pair(
      &mut client,
      &mut server,
      &mut net,
      cid,
      ca,
      sa,
      "connect-udp",
    );

    let ck2 = client
      .request(
        net.now(),
        cid,
        connect_head("connect-udp"),
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    let until = net.now() + Duration::from_millis(50);
    let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    assert!(
      client
        .get(cid)
        .unwrap()
        .streams
        .get(ck2.index)
        .unwrap()
        .id
        .is_none(),
      "second tunnel must still wait for a stream ID"
    );

    client
      .send_datagram(net.now(), ck2, Bytes::copy_from_slice(b"before-id"))
      .unwrap();
    client.finish(net.now(), ck2, None).unwrap();

    client.reset(net.now(), ck1, Code::NO_ERROR);
    client.release(net.now(), ck1);
    server.reset(net.now(), sk1, Code::NO_ERROR);
    server.release(net.now(), sk1);

    let mut sk2_opt = None;
    let mut got_dg = None;
    let mut got_fin = false;
    let mut sink = Vec::new();
    for _ in 0..40 {
      let until = net.now() + Duration::from_millis(25);
      let (_, se) = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      for ev in se {
        if let Event::Head(sk) = ev
          && server.take_request(sk).is_some()
        {
          let mut resp = ResponseHead::new(StatusCode::OK);
          resp.fields_mut().append("capsule-protocol", "?1").unwrap();
          server
            .respond(net.now(), sk, &resp, BodyLength::Unknown, false)
            .unwrap();
          sk2_opt = Some(sk);
        }
      }
      if let Some(sk2) = sk2_opt {
        if got_dg.is_none() {
          got_dg = server.take_datagram(sk2);
        }
        if !got_fin {
          sink.clear();
          if matches!(
            server.read_body_into(net.now(), sk2, 4096, &mut sink),
            Ok(BodyRead::End)
          ) {
            got_fin = true;
          }
        }
      }
      if got_dg.is_some() && got_fin {
        break;
      }
    }
    assert_eq!(
      got_dg.as_deref(),
      Some(b"before-id".as_slice()),
      "datagram accepted before stream ID assignment must arrive after finish"
    );
    assert!(got_fin, "FIN must follow the deferred datagram");
  }

  // (b) With QUIC's datagram buffer full: `finish` keeps every accepted datagram through the drain
  // period and delivers all of them before FIN.
  {
    let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
    let (ck, sk) = open_tunnel_pair(
      &mut client,
      &mut server,
      &mut net,
      cid,
      ca,
      sa,
      "connect-udp",
    );
    let max = client.max_datagram(ck).expect("tunnel max_datagram");
    // Warm up two full-size datagrams so `streams_have` clears and QUIC's 16 KiB buffer fills freely.
    let warm = Bytes::from(vec![0x55u8; max]);
    client.send_datagram(net.now(), ck, warm.clone()).unwrap();
    client.send_datagram(net.now(), ck, warm).unwrap();
    let mut warmed = 0usize;
    for _ in 0..40 {
      let until = net.now() + Duration::from_millis(20);
      let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      let _ = net.advance(until);
      while server.take_datagram(sk).is_some() {
        warmed += 1;
      }
      if warmed >= 2
        && client
          .get(cid)
          .unwrap()
          .datagrams
          .as_deref()
          .is_some_and(|d| !d.streams_have)
      {
        break;
      }
    }

    let dropped_before = client.stats().http_datagrams_dropped_out;
    let total = 20usize;
    for i in 0..total {
      let mut p = vec![0u8; max];
      p[0] = i as u8;
      client.send_datagram(net.now(), ck, Bytes::from(p)).unwrap();
    }
    // Run a turn without transmitting so QUIC's 16 KiB datagram buffer fills and overflows into
    // `sdg.out`.
    let _ = client.poll_timeout();
    assert!(
      client
        .get(cid)
        .unwrap()
        .datagrams
        .as_deref()
        .is_some_and(|d| d.blocked),
      "QUIC datagram buffer must be full"
    );
    assert!(
      client
        .get(cid)
        .unwrap()
        .streams
        .get(ck.index)
        .and_then(|s| s.datagrams.as_deref())
        .is_some_and(|d| !d.out.is_empty()),
      "overflow datagrams must remain queued in the engine"
    );

    client.finish(net.now(), ck, None).unwrap();
    assert_eq!(
      client.stats().http_datagrams_dropped_out,
      dropped_before,
      "finish must not drop accepted datagrams while QUIC's buffer is full"
    );

    let mut received = Vec::new();
    let mut got_fin = false;
    let mut sink = Vec::new();
    for _ in 0..80 {
      let until = net.now() + Duration::from_millis(25);
      let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      while let Some(d) = server.take_datagram(sk) {
        received.push(d[0]);
      }
      if !got_fin {
        sink.clear();
        if matches!(
          server.read_body_into(net.now(), sk, 4096, &mut sink),
          Ok(BodyRead::End)
        ) {
          got_fin = true;
        }
      }
      if received.len() == total && got_fin {
        break;
      }
    }
    assert_eq!(
      received.len(),
      total,
      "all 20 datagrams must arrive across QUIC backpressure"
    );
    assert!(got_fin, "FIN must arrive after all datagrams drain");
    assert_eq!(
      client.stats().http_datagrams_dropped_out,
      dropped_before,
      "no outbound datagram should be dropped"
    );
  }

  // (c) After two seconds without draining, the remaining queued datagrams are dropped and
  // counted, and FIN goes out.
  {
    let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
    let (ck, sk) = open_tunnel_pair(
      &mut client,
      &mut server,
      &mut net,
      cid,
      ca,
      sa,
      "connect-udp",
    );
    let max = client.max_datagram(ck).expect("tunnel max_datagram");
    let warm = Bytes::from(vec![0x55u8; max]);
    client.send_datagram(net.now(), ck, warm.clone()).unwrap();
    client.send_datagram(net.now(), ck, warm).unwrap();
    let mut warmed = 0usize;
    for _ in 0..40 {
      let until = net.now() + Duration::from_millis(20);
      let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      let _ = net.advance(until);
      while server.take_datagram(sk).is_some() {
        warmed += 1;
      }
      if warmed >= 2
        && client
          .get(cid)
          .unwrap()
          .datagrams
          .as_deref()
          .is_some_and(|d| !d.streams_have)
      {
        break;
      }
    }

    let dropped_before = client.stats().http_datagrams_dropped_out;
    for i in 0..20usize {
      let mut p = vec![0u8; max];
      p[0] = i as u8;
      client.send_datagram(net.now(), ck, Bytes::from(p)).unwrap();
    }
    let _ = client.poll_timeout();
    let rem_in_engine = client
      .get(cid)
      .unwrap()
      .streams
      .get(ck.index)
      .and_then(|s| s.datagrams.as_deref())
      .map_or(0, |d| d.out.len());
    assert!(
      rem_in_engine > 0,
      "engine queue must hold overflow datagrams"
    );

    let t0 = net.now();
    client.finish(t0, ck, None).unwrap();
    assert_eq!(
      client.stats().http_datagrams_dropped_out,
      dropped_before,
      "finish must preserve queued datagrams during the 2-second window"
    );

    let late = t0 + Duration::from_secs(2) + Duration::from_millis(1);
    client.handle_timeout(late);
    assert_eq!(
      client.stats().http_datagrams_dropped_out,
      dropped_before + rem_in_engine as u64,
      "remaining engine-queued datagrams must be dropped and counted after 2 seconds"
    );

    let mut got_fin = false;
    let mut sink = Vec::new();
    for _ in 0..60 {
      let until = net.now() + Duration::from_millis(25);
      let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      while server.take_datagram(sk).is_some() {}
      sink.clear();
      if matches!(
        server.read_body_into(net.now(), sk, 4096, &mut sink),
        Ok(BodyRead::End)
      ) {
        got_fin = true;
        break;
      }
    }
    assert!(got_fin, "FIN must be delivered after the 2-second timeout");
  }
}

#[test]
fn an_end_behind_a_lost_connection_is_an_end() {
  for dg_buf in [0usize, 64 * 1024] {
    let (mut client, mut server, mut net, cid, ca, sa) = make_pair(dg_buf, dg_buf);
    let (ck, sk) = open_tunnel_pair(
      &mut client,
      &mut server,
      &mut net,
      cid,
      ca,
      sa,
      "connect-udp",
    );

    // Server sends body octets and FIN; client does not call `read_body_into` yet so DATA and FIN
    // sit unread in QUIC.
    let _ = server
      .send(net.now(), sk, Bytes::copy_from_slice(b"last-octets"))
      .unwrap();
    server.finish(net.now(), sk, None).unwrap();
    let until = net.now() + Duration::from_millis(100);
    let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);

    // Connection is now lost before the client reads the buffered DATA and FIN.
    server.abort(net.now(), sk.conn(), Code::NO_ERROR);
    let until = net.now() + Duration::from_millis(100);
    let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    assert!(
      client.get(cid).is_none_or(|c| c.lost.is_some()),
      "client must observe connection loss before reading"
    );

    let mut got = Vec::new();
    let mut buf = Vec::new();
    let mut saw_end = false;
    for _ in 0..8 {
      buf.clear();
      match client.read_body_into(net.now(), ck, 4096, &mut buf) {
        Ok(BodyRead::More) => got.extend_from_slice(&buf),
        Ok(BodyRead::End) => {
          got.extend_from_slice(&buf);
          saw_end = true;
          break;
        }
        Ok(BodyRead::Wait) => {
          got.extend_from_slice(&buf);
          panic!("dg_buf={dg_buf}: unread FIN behind lost connection returned Wait instead of End");
        }
        Err(e) => {
          panic!("dg_buf={dg_buf}: unread FIN behind lost connection failed with {e:?}");
        }
      }
    }
    assert_eq!(got, b"last-octets", "dg_buf={dg_buf}: octets must be read");
    assert!(
      saw_end,
      "dg_buf={dg_buf}: reader must observe BodyRead::End"
    );
    assert_eq!(
      client.stats().surprises,
      0,
      "dg_buf={dg_buf}: surprises must stay 0"
    );
  }
}

#[test]
fn a_datagram_with_the_request_is_told() {
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);

  // Open CONNECT and immediately queue an optimistic datagram before the server responds.
  let ck = client
    .request(
      net.now(),
      cid,
      connect_head("connect-udp"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  client
    .send_datagram(net.now(), ck, Bytes::copy_from_slice(b"optimistic"))
    .unwrap();

  let mut sk_opt = None;
  let mut early_dg_event = false;
  for _ in 0..40 {
    let until = net.now() + Duration::from_millis(25);
    let (_, se) = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    for ev in se {
      match ev {
        Event::Head(sk) => sk_opt = Some(sk),
        Event::Datagram(sk) if sk_opt == Some(sk) => early_dg_event = true,
        _ => {}
      }
    }
    if let Some(sk) = sk_opt
      && server
        .get(sk.conn())
        .and_then(|c| c.streams.get(sk.index))
        .and_then(|s| s.datagrams.as_deref())
        .is_some_and(|d| !d.in_q.is_empty())
    {
      break;
    }
  }
  let sk = sk_opt.expect("server must emit Event::Head for CONNECT");
  assert!(
    !early_dg_event,
    "server must not emit Event::Datagram before take_request"
  );

  // Take the request without sending any new packets or calling respond: poll_event must now tell
  // the caller about the queued datagram.
  assert!(server.take_request(sk).is_some());
  let mut saw_dg_event = false;
  while let Some(ev) = server.poll_event() {
    if matches!(ev, Event::Datagram(k) if k == sk) {
      saw_dg_event = true;
    }
  }
  assert!(
    saw_dg_event,
    "poll_event after take_request must emit Event::Datagram for queued optimistic datagram"
  );
  assert_eq!(
    server.take_datagram(sk).as_deref(),
    Some(b"optimistic".as_slice())
  );
}

#[test]
fn every_datagram_is_counted_once_in_engine() {
  // (a) With an MTU that falls while oversized datagrams sit in QUIC's outgoing queue.
  {
    let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
    net.set_plan(Plan::new().with_mtu(1_500));
    let (ck, _sk) = open_tunnel_pair(
      &mut client,
      &mut server,
      &mut net,
      cid,
      ca,
      sa,
      "connect-udp",
    );
    // Let PMTUD discover > 1,200 MTU and settle stream turns.
    let init_max = client.max_datagram(ck).expect("initial max_datagram");
    let warm = Bytes::from(vec![0x55u8; init_max]);
    client.send_datagram(net.now(), ck, warm.clone()).unwrap();
    client.send_datagram(net.now(), ck, warm).unwrap();
    for _ in 0..80 {
      let until = net.now() + Duration::from_millis(50);
      let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      for a in net.advance(until) {
        if a.to() == ca {
          deliver_arrival(&mut client, until, &a);
        } else {
          deliver_arrival(&mut server, until, &a);
        }
      }
      while server.take_datagram(_sk).is_some() {}
      if client.get(cid).unwrap().quic.current_mtu() >= 1_300 {
        break;
      }
    }
    let high_mtu = client.get(cid).unwrap().quic.current_mtu();
    assert!(
      high_mtu >= 1_300,
      "PMTUD must discover MTU >= 1,300 (got {high_mtu})"
    );
    let big_max = client.max_datagram(ck).expect("high-MTU max_datagram");
    assert!(big_max > 1_200, "big_max must exceed 1,200 (got {big_max})");

    let out_0 = client.stats().http_datagrams_out;
    let drop_0 = client.stats().http_datagrams_dropped_out;
    let mut taken = 0u64;
    let big = Bytes::from(vec![0x77u8; big_max]);
    let small = Bytes::from(vec![0x11u8; 64]);

    // Drop the path MTU to 1,200 and interleave bursts of oversized datagrams with small ones so
    // QUIC's black-hole detector sees small packets acknowledged while large packets drop, shrinks
    // `current_mtu` back to 1,200, and discards oversized queued datagrams.
    net.set_plan(Plan::new().with_mtu(1_200));
    for _ in 0..200 {
      for _ in 0..16 {
        if client.send_datagram(net.now(), ck, big.clone()).is_ok() {
          taken += 1;
        }
      }
      if client.send_datagram(net.now(), ck, small.clone()).is_ok() {
        taken += 1;
      }
      let until = net.now() + Duration::from_millis(50);
      let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      for a in net.advance(until) {
        if a.to() == ca {
          deliver_arrival(&mut client, until, &a);
        } else {
          deliver_arrival(&mut server, until, &a);
        }
      }
      while server.take_datagram(_sk).is_some() {}
      if client.get(cid).unwrap().quic.current_mtu() <= 1_200 {
        break;
      }
    }
    // Let any remaining queued datagrams drain or be discarded so both queues are empty.
    for _ in 0..40 {
      let until = net.now() + Duration::from_millis(25);
      let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      for a in net.advance(until) {
        if a.to() == ca {
          deliver_arrival(&mut client, until, &a);
        } else {
          deliver_arrival(&mut server, until, &a);
        }
      }
      while server.take_datagram(_sk).is_some() {}
      if client.get_mut(cid).unwrap().datagram_queue_empty()
        && client
          .get(cid)
          .unwrap()
          .streams
          .get(ck.index)
          .and_then(|s| s.datagrams.as_deref())
          .is_none_or(|d| d.out.is_empty())
      {
        break;
      }
    }
    let low_mtu = client.get(cid).unwrap().quic.current_mtu();
    assert!(
      low_mtu <= 1_200,
      "MTU must fall back to <= 1,200 (got {low_mtu})"
    );
    let delta_out = client.stats().http_datagrams_out.saturating_sub(out_0);
    let delta_drop = client
      .stats()
      .http_datagrams_dropped_out
      .saturating_sub(drop_0);
    assert!(
      delta_drop > 0,
      "shrinking MTU must discard and count oversized datagrams"
    );
    assert_eq!(
      taken,
      delta_out + delta_drop,
      "MTU fall must account every datagram once (taken={taken}, out={delta_out}, drop={delta_drop})"
    );
  }

  // (b) With a connection that ends while datagrams sit unsent in QUIC's outgoing queue.
  {
    let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
    let (ck, sk) = open_tunnel_pair(
      &mut client,
      &mut server,
      &mut net,
      cid,
      ca,
      sa,
      "connect-udp",
    );
    client
      .send_datagram(net.now(), ck, Bytes::copy_from_slice(b"warm"))
      .unwrap();
    for _ in 0..20 {
      let until = net.now() + Duration::from_millis(20);
      let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);
      if server.take_datagram(sk).is_some() {
        break;
      }
    }

    let out_0 = client.stats().http_datagrams_out;
    let drop_0 = client.stats().http_datagrams_dropped_out;
    let taken = 10u64;
    for i in 0..taken {
      client
        .send_datagram(net.now(), ck, Bytes::copy_from_slice(&[b'e', i as u8]))
        .unwrap();
    }
    // Move all 10 into QUIC without transmitting them, then abort the connection.
    let _ = client.poll_timeout();
    client.abort(net.now(), cid, Code::NO_ERROR);
    let until = net.now() + Duration::from_millis(100);
    let _ = step_both(&mut client, &mut server, &mut net, ca, sa, until);

    let delta_out = client.stats().http_datagrams_out.saturating_sub(out_0);
    let delta_drop = client
      .stats()
      .http_datagrams_dropped_out
      .saturating_sub(drop_0);
    assert_eq!(
      taken,
      delta_out + delta_drop,
      "connection end must account every queued datagram once (taken={taken}, out={delta_out}, drop={delta_drop})"
    );
  }
}

#[test]
fn ack_ecn_does_not_starve_full_datagrams() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client.clone()))
      .with_limits(Limits::client().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();

  let mut transport = TransportConfig::default();
  transport
    .datagram_receive_buffer_size(Some(65_536))
    .datagram_send_buffer_size(65_536)
    .initial_mtu(1_200)
    .mtu_discovery_config(None)
    .max_concurrent_bidi_streams(VarInt::from_u32(64))
    .max_concurrent_uni_streams(VarInt::from_u32(16))
    .stream_receive_window(VarInt::from_u32(4 * 1024 * 1024))
    .receive_window(VarInt::from_u32(16 * 1024 * 1024));

  let ca = addr(CA);
  let sa = addr(SA);
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = BarePeer::server_with_cid_len(&certs, sa, transport, 20);
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let mut now = start;
  let mut c_tx = Vec::with_capacity(2_048);
  let mut s_tx = Vec::with_capacity(2_048);
  let mut server_h3_opened = false;

  for _ in 0..40 {
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagram(now, ca, &c_tx);
      }
    }
    if server.connected && !server_h3_opened {
      server_h3_opened = true;
      let _ = server.open_h3_critical(&[(0x08, 1), (0x33, 1)]);
    }
    while let Some(conn) = server.conn.as_mut() {
      s_tx.clear();
      if conn.poll_transmit(now, 1, &mut s_tx).is_none() {
        break;
      }
      client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
    }
    server.poll_all();
    while client.poll_event().is_some() {}
    if client
      .get(cid)
      .is_some_and(|c| c.core.peer_settings_received())
    {
      break;
    }
    now += Duration::from_millis(10);
    client.handle_timeout(now);
    server.handle_timeout(now);
  }
  assert!(
    client
      .get(cid)
      .is_some_and(|c| c.core.peer_settings_received()),
    "client must receive server SETTINGS"
  );

  // Open an Extended CONNECT tunnel so full-length HTTP datagrams can be queued.
  let tk = client
    .request(
      now,
      cid,
      connect_head("connect-udp"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let mut tunnel_answered = false;
  for _ in 0..40 {
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagram(now, ca, &c_tx);
      }
    }
    if !tunnel_answered && let Some(bi) = server.opened_bi.pop_front() {
      tunnel_answered = true;
      let _ = server.write(bi, &encode_response_headers(b"200", None));
    }
    while let Some(conn) = server.conn.as_mut() {
      s_tx.clear();
      if conn.poll_transmit(now, 1, &mut s_tx).is_none() {
        break;
      }
      client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
    }
    server.poll_all();
    while client.poll_event().is_some() {}
    if client.max_datagram(tk).is_some() {
      break;
    }
    now += Duration::from_millis(10);
    client.handle_timeout(now);
    server.handle_timeout(now);
  }
  assert!(
    client.max_datagram(tk).is_some(),
    "tunnel must report max_datagram"
  );

  // Advance received packet numbers and CE counts past 64 so every ACK_ECN carries multi-byte
  // varints (>= 12 bytes) alongside the 20-byte server connection ID.
  for _ in 0..70 {
    server.conn.as_mut().unwrap().ping();
    while let Some(conn) = server.conn.as_mut() {
      s_tx.clear();
      if conn.poll_transmit(now, 1, &mut s_tx).is_none() {
        break;
      }
      client.handle_datagrams(now, &RecvMeta::new(sa).with_ecn(Ecn::Ce), &s_tx);
    }
    now += Duration::from_millis(2);
    while client.poll_event().is_some() {}
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagram(now, ca, &c_tx);
      }
    }
    server.poll_all();
  }
  now += Duration::from_millis(30);
  client.handle_timeout(now);
  while client.poll_transmit(now, 1, &mut c_tx).is_some() {
    if c_tx.len() <= 1_200 {
      server.handle_datagram(now, ca, &c_tx);
    }
  }
  server.poll_all();

  let head = Request::new(Method::POST, "https://localhost/bulk-ecn")
    .unwrap()
    .into_parts()
    .0;
  let req_ck = client
    .request(
      now,
      cid,
      head,
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();

  let chunk = Bytes::from(vec![0x55u8; 16 * 1024]);
  let mut writable = true;
  let mut in_flight: VecDeque<Vec<u8>> = VecDeque::new();

  let top_up = |client: &mut Engine<Client>, now: Instant, writable: &mut bool| {
    while *writable {
      *writable = client.send(now, req_ck, chunk.clone()).unwrap();
    }
    if let Some(max) = client.max_datagram(tk) {
      let dg = Bytes::from(vec![0x99u8; max]);
      for _ in 0..8 {
        let _ = client.send_datagram(now, tk, dg.clone());
      }
    }
  };

  let drain_client_events = |client: &mut Engine<Client>, writable: &mut bool| {
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Writable(k) if k == req_ck => *writable = true,
        Event::Datagram(k) if k == tk => while client.take_datagram(tk).is_some() {},
        Event::Failed(k) => panic!("client stream failed: {:?}", client.failure(k)),
        Event::Closed(_, err) => panic!("client closed: {err}"),
        _ => {}
      }
    }
  };

  let drain_server_rx = |server: &mut BarePeer| {
    if let Some(conn) = server.conn.as_mut() {
      while conn.datagrams().recv().is_some() {}
    }
  };

  // Fill client's initial congestion window.
  top_up(&mut client, now, &mut writable);
  while client.poll_transmit(now, 1, &mut c_tx).is_some() {
    if c_tx.len() <= 1_200 {
      in_flight.push_back(c_tx.clone());
    }
  }
  assert!(
    in_flight.len() >= 5,
    "initial window must hold multiple packets"
  );

  // Drop one packet to leave slow start so each single-packet ACK frees one packet of credit.
  let first = in_flight.pop_front().unwrap();
  let _dropped = in_flight.pop_front().unwrap();
  server.handle_datagram(now, ca, &first);
  for _ in 0..3 {
    if let Some(pkt) = in_flight.pop_front() {
      server.handle_datagram(now, ca, &pkt);
    }
  }
  drain_server_rx(&mut server);
  now += Duration::from_millis(30);
  server.handle_timeout(now);
  while let Some(conn) = server.conn.as_mut() {
    s_tx.clear();
    if conn.poll_transmit(now, 1, &mut s_tx).is_none() {
      break;
    }
    client.handle_datagrams(now, &RecvMeta::new(sa).with_ecn(Ecn::Ce), &s_tx);
  }
  server.poll_all();
  now += Duration::from_millis(2);
  drain_client_events(&mut client, &mut writable);
  top_up(&mut client, now, &mut writable);
  while client.poll_transmit(now, 1, &mut c_tx).is_some() {
    if c_tx.len() <= 1_200 {
      in_flight.push_back(c_tx.clone());
    }
  }

  // Settle fast recovery with a few single-packet acknowledgements.
  for _ in 0..6 {
    if let Some(pkt) = in_flight.pop_front() {
      server.handle_datagram(now, ca, &pkt);
      drain_server_rx(&mut server);
    }
    now += Duration::from_millis(30);
    server.handle_timeout(now);
    while let Some(conn) = server.conn.as_mut() {
      s_tx.clear();
      if conn.poll_transmit(now, 1, &mut s_tx).is_none() {
        break;
      }
      client.handle_datagrams(now, &RecvMeta::new(sa).with_ecn(Ecn::Ce), &s_tx);
    }
    server.poll_all();
    now += Duration::from_millis(2);
    drain_client_events(&mut client, &mut writable);
    top_up(&mut client, now, &mut writable);
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        in_flight.push_back(c_tx.clone());
      }
    }
  }

  // Measure 200 packets under one-packet-per-wake credit while every incoming server packet is
  // CE-marked and ack-eliciting (forcing ACK_ECN ahead of DATAGRAM).
  let mut measured = 0usize;
  let mut stream_pkts = 0usize;
  let mut dgram_pkts = 0usize;

  for _ in 0..2_000 {
    if measured >= 200 {
      break;
    }
    if let Some(pkt) = in_flight.pop_front() {
      server.handle_datagram(now, ca, &pkt);
      drain_server_rx(&mut server);
      server.conn.as_mut().unwrap().ping();
      now += Duration::from_millis(30);
      server.handle_timeout(now);
      while let Some(conn) = server.conn.as_mut() {
        s_tx.clear();
        if conn.poll_transmit(now, 1, &mut s_tx).is_none() {
          break;
        }
        client.handle_datagrams(now, &RecvMeta::new(sa).with_ecn(Ecn::Ce), &s_tx);
      }
      server.poll_all();
    } else {
      now += Duration::from_millis(10);
      client.handle_timeout(now);
    }
    now += Duration::from_millis(2);
    drain_client_events(&mut client, &mut writable);
    top_up(&mut client, now, &mut writable);
    while measured < 200 {
      let before = client.get(cid).unwrap().quic.stats().frame_tx;
      if client.poll_transmit(now, 1, &mut c_tx).is_none() {
        break;
      }
      if c_tx.len() > 1_200 {
        continue;
      }
      let after = client.get(cid).unwrap().quic.stats().frame_tx;
      if after.stream > before.stream {
        stream_pkts += 1;
      }
      if after.datagram > before.datagram {
        dgram_pkts += 1;
      }
      measured += 1;
      in_flight.push_back(c_tx.clone());
    }
  }

  assert_eq!(measured, 200, "must measure 200 packets");
  assert!(
    stream_pkts >= 60 && dgram_pkts >= 60,
    "full-length datagrams and bulk stream must both make progress behind ACK_ECN (stream={stream_pkts}, datagram={dgram_pkts})"
  );
}

#[test]
fn stalled_oversized_datagram_is_evicted_after_path_fallback() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(Limits::client().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();

  let ca1 = addr(CA);
  let ca2 = addr("192.0.2.11:40001");
  let sa = addr(SA);
  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  let mut now = start;
  let mut c_tx = Vec::with_capacity(2_048);
  let mut s_tx = Vec::with_capacity(2_048);
  let mut sid_opt = None;

  // Handshake on ca1 with a 1,200-byte MTU cap so ca1 stays at 1,200.
  for _ in 0..40 {
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagrams(now, &RecvMeta::new(ca1), &c_tx);
      }
    }
    while server.poll_transmit(now, 1, &mut s_tx).is_some() {
      if s_tx.len() <= 1_200 {
        client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
      }
    }
    while client.poll_event().is_some() {}
    while let Some(ev) = server.poll_event() {
      if let Event::Connected(id) = ev {
        sid_opt = Some(id);
      }
    }
    if sid_opt.is_some_and(|sid| {
      server
        .get(sid)
        .is_some_and(|s| s.core.peer_settings_received())
    }) && client
      .get(cid)
      .is_some_and(|c| c.core.peer_settings_received())
    {
      break;
    }
    now += Duration::from_millis(15);
    client.handle_timeout(now);
    server.handle_timeout(now);
  }
  let sid = sid_opt.expect("server must accept connection");
  assert_eq!(server.get(sid).unwrap().quic.current_mtu(), 1_200);

  // Open a connect-udp tunnel on ca1.
  let ck = client
    .request(
      now,
      cid,
      connect_head("connect-udp"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let mut sk_opt = None;
  for _ in 0..40 {
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagrams(now, &RecvMeta::new(ca1), &c_tx);
      }
    }
    while let Some(ev) = server.poll_event() {
      if let Event::Head(sk) = ev
        && server.take_request(sk).is_some()
      {
        sk_opt = Some(sk);
        server
          .respond(
            now,
            sk,
            &ResponseHead::new(StatusCode::OK),
            BodyLength::Unknown,
            false,
          )
          .unwrap();
      }
    }
    while server.poll_transmit(now, 1, &mut s_tx).is_some() {
      if s_tx.len() <= 1_200 {
        client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
      }
    }
    while client.poll_event().is_some() {}
    if sk_opt.is_some_and(|sk| server.max_datagram(sk).is_some())
      && client.max_datagram(ck).is_some()
    {
      break;
    }
    now += Duration::from_millis(15);
    client.handle_timeout(now);
    server.handle_timeout(now);
  }
  let sk = sk_opt.expect("server must accept CONNECT tunnel");

  // Warm with two full-size server datagrams on ca1 so stream turns are settled.
  let warm_max = server
    .max_datagram(sk)
    .expect("initial server max_datagram");
  let warm_dg = Bytes::from(vec![0x55u8; warm_max]);
  for _ in 0..2 {
    server.send_datagram(now, sk, warm_dg.clone()).unwrap();
  }
  for _ in 0..20 {
    while server.poll_transmit(now, 1, &mut s_tx).is_some() {
      if s_tx.len() <= 1_200 {
        client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
      }
    }
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagrams(now, &RecvMeta::new(ca1), &c_tx);
      }
    }
    while client.poll_event().is_some() {}
    while client.take_datagram(ck).is_some() {}
    while server.poll_event().is_some() {}
    if server.get_mut(sid).unwrap().datagram_queue_empty() {
      break;
    }
    now += Duration::from_millis(15);
    client.handle_timeout(now);
    server.handle_timeout(now);
  }
  assert_eq!(server.get(sid).unwrap().quic.current_mtu(), 1_200);

  // Migrate the client to a new IP (ca2). Deliver enough bytes on ca2 for anti-amplification
  // credit, drop server packets <= 1,200 (losing PATH_CHALLENGE so PATH_RESPONSE is never sent),
  // and deliver MTU probes > 1,200 so the unvalidated path raises its MTU above 1,300.
  for _ in 0..4 {
    let _ = client.send_datagram(now, ck, Bytes::from(vec![0xaa; 900]));
  }
  while client.poll_transmit(now, 1, &mut c_tx).is_some() {
    server.handle_datagrams(now, &RecvMeta::new(ca2), &c_tx);
  }
  while server.poll_event().is_some() {}
  while server.take_datagram(sk).is_some() {}
  assert_eq!(
    server.get(sid).unwrap().quic.remote_address(),
    ca2,
    "server must migrate to ca2"
  );

  for _ in 0..40 {
    while server.poll_transmit(now, 1, &mut s_tx).is_some() {
      if s_tx.len() > 1_200 {
        client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
      }
    }
    now += Duration::from_millis(25);
    client.handle_timeout(now);
    while client.poll_event().is_some() {}
    let _ = client.send_datagram(now, ck, Bytes::from(vec![0xab; 500]));
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      server.handle_datagrams(now, &RecvMeta::new(ca2), &c_tx);
    }
    while server.poll_event().is_some() {}
    while server.take_datagram(sk).is_some() {}
    if server.get(sid).unwrap().quic.current_mtu() >= 1_300 {
      break;
    }
  }
  assert_eq!(server.get(sid).unwrap().quic.remote_address(), ca2);
  let high_mtu = server.get(sid).unwrap().quic.current_mtu();
  assert!(
    high_mtu >= 1_300,
    "unvalidated ca2 path must probe MTU >= 1,300 (got {high_mtu})"
  );

  // Queue one oversized datagram into QUIC on ca2 without transmitting it.
  let _ = server.poll_timeout();
  let big_max = server.max_datagram(sk).expect("high-MTU max_datagram");
  assert!(big_max > 1_200, "big_max must exceed 1,200 (got {big_max})");
  let out_0 = server.stats().http_datagrams_out;
  let drop_0 = server.stats().http_datagrams_dropped_out;
  let mut taken = 0u64;
  server
    .send_datagram(now, sk, Bytes::from(vec![0xee; big_max]))
    .unwrap();
  taken += 1;
  let _ = server.poll_timeout();
  assert!(
    !server.get_mut(sid).unwrap().datagram_queue_empty(),
    "oversized datagram must sit in QUIC's outgoing queue"
  );

  // Expire path validation without calling poll_transmit so QUIC restores ca1 (MTU 1,200)
  // while leaving the oversized datagram at the front of its outgoing queue.
  let fallback_deadline = now + Duration::from_secs(10);
  while let Some(at) = server.poll_timeout() {
    if at > fallback_deadline {
      break;
    }
    now = at;
    server.handle_timeout(now);
    if server.get(sid).unwrap().quic.remote_address() == ca1 {
      break;
    }
  }
  assert_eq!(
    server.get(sid).unwrap().quic.remote_address(),
    ca1,
    "failed path validation must restore ca1"
  );
  assert!(
    server.get(sid).unwrap().quic.current_mtu() <= 1_200,
    "restored ca1 path must have MTU <= 1,200"
  );
  assert!(
    !server.get_mut(sid).unwrap().datagram_queue_empty(),
    "oversized datagram remains in QUIC after path fallback"
  );

  // Queue smaller datagrams behind the oversized one and drive normal traffic on ca1 (1,200 MTU).
  for i in 0..24u8 {
    let mut payload = vec![0x42u8; 1_000];
    payload[0] = b'O';
    payload[1] = b'K';
    payload[2] = i;
    server.send_datagram(now, sk, Bytes::from(payload)).unwrap();
    taken += 1;
  }

  let mut got_behind = 0usize;
  for _ in 0..160 {
    let _ = client.send_datagram(now, ck, Bytes::copy_from_slice(b"tick"));
    while client.poll_transmit(now, 1, &mut c_tx).is_some() {
      if c_tx.len() <= 1_200 {
        server.handle_datagrams(now, &RecvMeta::new(ca1), &c_tx);
      }
    }
    while server.poll_event().is_some() {}
    while server.take_datagram(sk).is_some() {}
    while server.poll_transmit(now, 1, &mut s_tx).is_some() {
      if s_tx.len() <= 1_200 {
        client.handle_datagrams(now, &RecvMeta::new(sa), &s_tx);
      }
    }
    while client.poll_event().is_some() {}
    while let Some(d) = client.take_datagram(ck) {
      if d.starts_with(b"OK") {
        got_behind += 1;
      }
    }
    let queues_empty = server.get_mut(sid).unwrap().datagram_queue_empty()
      && server
        .get(sid)
        .and_then(|c| c.streams.get(sk.index))
        .and_then(|s| s.datagrams.as_deref())
        .is_none_or(|d| d.out.is_empty());
    if got_behind > 0 && queues_empty {
      break;
    }
    now += Duration::from_millis(25);
    if client.poll_timeout().is_some_and(|t| t <= now) {
      client.handle_timeout(now);
    }
    if server.poll_timeout().is_some_and(|t| t <= now) {
      server.handle_timeout(now);
    }
  }

  assert!(
    got_behind >= 10,
    "datagrams queued behind the stalled oversized head must arrive after eviction (got {got_behind})"
  );
  let delta_out = server.stats().http_datagrams_out.saturating_sub(out_0);
  let delta_drop = server
    .stats()
    .http_datagrams_dropped_out
    .saturating_sub(drop_0);
  assert!(
    delta_drop >= 1,
    "evicted oversized datagram must be counted as dropped"
  );
  assert_eq!(
    taken,
    delta_out + delta_drop,
    "every server datagram must be counted once (taken={taken}, out={delta_out}, drop={delta_drop})"
  );
}

#[test]
fn datagram_and_stateless_reset_in_one_round_are_counted() {
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let secret = [0x6du8; 32];
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(Limits::client().with_datagram_buffer(64 * 1024))
      .isolate_panics(false),
  )
  .unwrap();
  let s1_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server.clone()))
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .with_secret(secret)
      .with_stateless_resets(true)
      .isolate_panics(false),
  )
  .unwrap();
  let s2_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
      .with_secret(secret)
      .with_stateless_resets(true)
      .isolate_panics(false),
  )
  .unwrap();

  let mut client = Engine::<Client>::new(c_cfg, false, start).unwrap();
  let mut server1 = Engine::<Server>::new(s1_cfg, ShardId::new(0), false, start).unwrap();
  let mut net = SimNet::new(77, start);
  let ca = addr(CA);
  let sa = addr(SA);
  let cid = client.connect(start, sa, SERVER_NAME).unwrap();

  for _ in 0..40 {
    let until = net.now() + Duration::from_millis(25);
    let _ = step_both(&mut client, &mut server1, &mut net, ca, sa, until);
    if client
      .get(cid)
      .is_some_and(|c| c.core.peer_settings_received())
    {
      break;
    }
  }
  let (ck, sk) = open_tunnel_pair(
    &mut client,
    &mut server1,
    &mut net,
    cid,
    ca,
    sa,
    "connect-udp",
  );
  let settle = net.now() + Duration::from_millis(100);
  let _ = step_both(&mut client, &mut server1, &mut net, ca, sa, settle);

  // Warm server1 -> client with two full-size datagrams so server1's stream turn is clear.
  let warm_max = server1.max_datagram(sk).expect("server1 max_datagram");
  let warm = Bytes::from(vec![0x55u8; warm_max]);
  server1.send_datagram(net.now(), sk, warm.clone()).unwrap();
  server1.send_datagram(net.now(), sk, warm).unwrap();
  for _ in 0..20 {
    let until = net.now() + Duration::from_millis(20);
    let _ = step_both(&mut client, &mut server1, &mut net, ca, sa, until);
    while client.take_datagram(ck).is_some() {}
    if server1
      .get_mut(sk.conn())
      .is_some_and(|c| c.datagram_queue_empty())
    {
      break;
    }
  }

  let now = net.now();
  let in_0 = client.stats().http_datagrams_in;
  let drop_in_0 = client.stats().http_datagrams_dropped_in;

  // Server emits a single HTTP datagram packet without delivering it yet.
  let s_out_0 = server1.stats().http_datagrams_out;
  server1
    .send_datagram(now, sk, Bytes::copy_from_slice(b"before-stateless-reset"))
    .unwrap();
  let mut dg_pkt = Vec::new();
  for _ in 0..8 {
    dg_pkt.clear();
    assert!(
      server1.poll_transmit(now, 1, &mut dg_pkt).is_some(),
      "server1 must emit the datagram packet"
    );
    if server1.stats().http_datagrams_out > s_out_0 {
      break;
    }
    client.handle_datagrams(now, &RecvMeta::new(sa), &dg_pkt);
  }
  assert_eq!(
    server1.stats().http_datagrams_out.saturating_sub(s_out_0),
    1,
    "captured packet must carry the HTTP datagram"
  );

  // Obtain a matching stateless reset packet from a restarted server with the same secret.
  client
    .send_datagram(
      now,
      ck,
      Bytes::copy_from_slice(b"trigger-stateless-reset-padded-payload-for-min-len"),
    )
    .unwrap();
  let mut c_pkt = Vec::new();
  assert!(
    client.poll_transmit(now, 1, &mut c_pkt).is_some(),
    "client must emit a 1-RTT packet"
  );
  let mut server2 = Engine::<Server>::new(s2_cfg, ShardId::new(0), false, now).unwrap();
  server2.handle_datagrams(now, &RecvMeta::new(ca), &c_pkt);
  let mut reset_pkt = Vec::new();
  assert!(
    server2.poll_transmit(now, 1, &mut reset_pkt).is_some(),
    "restarted server2 must emit a stateless reset"
  );

  // Deliver the datagram and the stateless reset in the same round before polling client events.
  client.handle_datagrams(now, &RecvMeta::new(sa), &dg_pkt);
  client.handle_datagrams(now, &RecvMeta::new(sa), &reset_pkt);

  let mut saw_closed = false;
  let mut saw_failed = false;
  for _ in 0..16 {
    while let Some(ev) = client.poll_event() {
      match ev {
        Event::Failed(k) if k == ck => {
          saw_failed = true;
          client.release(now, k);
        }
        Event::Closed(_, _) => saw_closed = true,
        _ => {}
      }
    }
    if saw_closed {
      break;
    }
    if let Some(at) = client.poll_timeout() {
      client.handle_timeout(at);
    }
  }
  assert!(saw_failed, "tunnel stream must fail on stateless reset");
  assert!(saw_closed, "connection must close on stateless reset");

  let delta_in = client.stats().http_datagrams_in.saturating_sub(in_0);
  let delta_drop_in = client
    .stats()
    .http_datagrams_dropped_in
    .saturating_sub(drop_in_0);
  assert_eq!(
    delta_in, 1,
    "inbound datagram before stateless reset must be counted in http_datagrams_in"
  );
  assert_eq!(
    delta_drop_in, 1,
    "unread inbound datagram discarded by stateless reset must be counted in http_datagrams_dropped_in"
  );
}

#[test]
fn unhanded_connect_datagram_is_counted_when_connection_is_lost() {
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
  let in_0 = server.stats().http_datagrams_in;
  let drop_in_0 = server.stats().http_datagrams_dropped_in;

  // Send CONNECT and an optimistic datagram; never call take_request on the server.
  let ck = client
    .request(
      net.now(),
      cid,
      connect_head("connect-udp"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  client
    .send_datagram(
      net.now(),
      ck,
      Bytes::copy_from_slice(b"unhanded-optimistic"),
    )
    .unwrap();

  let mut sk_opt = None;
  for _ in 0..40 {
    let until = net.now() + Duration::from_millis(25);
    let (_, se) = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    for ev in se {
      if let Event::Head(sk) = ev {
        sk_opt = Some(sk);
      }
    }
    if let Some(sk) = sk_opt
      && server
        .get(sk.conn())
        .and_then(|c| c.streams.get(sk.index))
        .and_then(|s| s.datagrams.as_deref())
        .is_some_and(|d| !d.in_q.is_empty())
    {
      break;
    }
  }
  let sk = sk_opt.expect("server must receive CONNECT head and optimistic datagram");
  assert_eq!(
    server.stats().http_datagrams_in.saturating_sub(in_0),
    1,
    "optimistic datagram must be counted on arrival"
  );
  assert_eq!(
    server
      .stats()
      .http_datagrams_dropped_in
      .saturating_sub(drop_in_0),
    0,
    "optimistic datagram must not yet be dropped while queued"
  );

  // Lose the connection without ever calling take_request on sk.
  client.abort(net.now(), cid, Code::NO_ERROR);
  let mut server_closed = false;
  for _ in 0..40 {
    let until = net.now() + Duration::from_millis(200);
    let (_, se) = step_both(&mut client, &mut server, &mut net, ca, sa, until);
    for a in net.advance(until) {
      if a.to() == ca {
        deliver_arrival(&mut client, until, &a);
      } else {
        deliver_arrival(&mut server, until, &a);
      }
    }
    if se.iter().any(|ev| matches!(ev, Event::Closed(_, _))) {
      server_closed = true;
    }
    if server_closed && server.get(sk.conn()).is_none() {
      break;
    }
  }
  assert!(server_closed, "server connection must close");
  assert_eq!(
    server.stats().http_datagrams_in.saturating_sub(in_0),
    1,
    "inbound count must remain 1"
  );
  assert_eq!(
    server
      .stats()
      .http_datagrams_dropped_in
      .saturating_sub(drop_in_0),
    1,
    "reclaiming an unhanded CONNECT stream must count its unread inbound datagram as dropped"
  );
}

#[test]
fn every_end_is_told_where_no_tunnel_came_of_it() {
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  enum End {
    Fin,
    Reset,
    Loss,
    LossBehindOctets,
  }

  for (seed, end) in [
    (301u64, End::Fin),
    (302, End::Reset),
    (303, End::Loss),
    (304, End::LossBehindOctets),
  ] {
    let start = epoch();
    let certs = Ed25519Certs::new(fast_provider());
    let s_cfg = ServerConfig::new(
      ServerOptions::new(Arc::new(certs.server.clone()))
        .with_extended_connect(true)
        .with_limits(Limits::server().with_datagram_buffer(64 * 1024))
        .isolate_panics(false),
    )
    .unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, start).unwrap();
    let mut net = SimNet::new(seed, start);
    // A new MTU is told with the same event, so no probe gets through here.
    net.set_plan(Plan::new().with_mtu(1_200));
    let (ca, sa) = (addr(CA), addr(SA));
    let mut transport = BarePeer::transport_from_limits(Limits::client());
    transport.datagram_receive_buffer_size(Some(65_536));
    let (mut peer, sid) = connect_peer_to_server(&mut net, &certs, transport, &mut server, sa, ca);
    let _ = peer.open_h3_critical(&[(0x33, 1)]);
    let stream = peer.open_bi().unwrap();
    let request = encode_headers_frame(&encode_qpack_literal_section(&[
      (b":method", b"CONNECT"),
      (b":protocol", b"connect-udp"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/.well-known/masque/udp/127.0.0.1/443/"),
      (b"capsule-protocol", b"?1"),
    ]));
    peer.write(stream, &request).unwrap();

    let mut evs = Vec::new();
    let until = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      until,
      &mut evs,
      |_, _, e| e.iter().any(|ev| matches!(ev, Event::Head(_))),
    );
    let key = evs
      .iter()
      .find_map(|ev| match *ev {
        Event::Head(k) => Some(k),
        _ => None,
      })
      .expect("the request must arrive");
    assert!(server.take_request(key).is_some());

    // The client stops our half before we have answered.
    peer.stop(stream, Code::REQUEST_CANCELLED.get());
    evs.clear();
    let until = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      until,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Failed(k) if *k == key))
      },
    );
    let mut answer = ResponseHead::new(StatusCode::OK);
    answer
      .fields_mut()
      .append("capsule-protocol", "?1")
      .unwrap();
    assert_eq!(
      server.respond(net.now(), key, &answer, BodyLength::Unknown, false),
      Err(SendRefused::Gone),
      "{end:?}"
    );

    if end == End::LossBehindOctets {
      peer.write(stream, &encode_data(b"unread")).unwrap();
    }
    evs.clear();
    let until = net.now() + Duration::from_millis(500);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      until,
      &mut evs,
      |_, _, _| false,
    );
    assert!(
      !evs.iter().any(|ev| matches!(ev, Event::Datagram(_))),
      "{end:?}: nothing has ended yet"
    );

    match end {
      End::Fin => peer.finish(stream),
      End::Reset => peer.reset(stream, Code::REQUEST_CANCELLED.get()),
      End::Loss | End::LossBehindOctets => peer.close_app(net.now(), Code::NO_ERROR.get()),
    }
    evs.clear();
    let until = net.now() + Duration::from_secs(1);
    drive_with_peer(
      &mut net,
      (&mut server, sa),
      &mut peer,
      until,
      &mut evs,
      |_, _, e| {
        e.iter()
          .any(|ev| matches!(ev, Event::Datagram(k) if *k == key))
      },
    );
    assert!(
      evs
        .iter()
        .any(|ev| matches!(ev, Event::Datagram(k) if *k == key)),
      "{end:?}: whoever reads the datagrams must hear of the end"
    );
    server.release(net.now(), key);
    assert_clean_engine(&mut server, &[sid]);
  }
}

#[test]
fn last_datagram_event_names_living_connection_until_taken() {
  let (mut client, mut server, mut net, cid, ca, sa) = make_pair(64 * 1024, 64 * 1024);
  let settle_until = net.now() + Duration::from_millis(50);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, settle_until);

  let ck = client
    .request(
      net.now(),
      cid,
      connect_head("connect-udp"),
      BodyLength::Unknown,
      false,
      RequestSettings::default(),
    )
    .unwrap();
  let mut sk_opt = None;
  let open_until = net.now() + Duration::from_secs(1);
  let (_, se) = step_both(&mut client, &mut server, &mut net, ca, sa, open_until);
  for ev in se {
    if let Event::Head(sk) = ev
      && server.take_request(sk).is_some()
    {
      sk_opt = Some(sk);
    }
  }
  let sk = sk_opt.expect("server must receive connect-udp head");

  // Server answers 200 OK; client takes the response and finishes its send half so `tx` is Done.
  let mut resp = ResponseHead::new(StatusCode::OK);
  resp.fields_mut().append("capsule-protocol", "?1").unwrap();
  server
    .respond(net.now(), sk, &resp, BodyLength::Unknown, false)
    .unwrap();
  client.finish(net.now(), ck, None).unwrap();

  let fin_until = net.now() + Duration::from_millis(200);
  let _ = step_both(&mut client, &mut server, &mut net, ca, sa, fin_until);
  let _ = client.take_response(ck).expect("200 OK head");
  while client.poll_event().is_some() {}

  // Server sends one final HTTP datagram and finishes its stream cleanly while still open.
  server
    .send_datagram(net.now(), sk, Bytes::copy_from_slice(b"last"))
    .unwrap();
  server.finish(net.now(), sk, None).unwrap();

  // Deliver the datagram and FIN to the client WITHOUT popping client events yet, then consume
  // `BodyRead::End` so both halves are over and only the unread datagram + its event remain.
  let deliver_until = net.now() + Duration::from_millis(200);
  loop {
    flush(&mut server, sa, &mut net);
    flush(&mut client, ca, &mut net);
    let Some(at) = [net.next(), server.poll_timeout(), client.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    else {
      break;
    };
    if at > deliver_until {
      break;
    }
    for a in net.advance(at) {
      if a.to() == ca {
        deliver_arrival(&mut client, at, &a);
      } else if a.to() == sa {
        deliver_arrival(&mut server, at, &a);
      }
    }
    if server.poll_timeout().is_some_and(|t| t <= at) {
      server.handle_timeout(at);
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
  }
  let mut body_buf = Vec::new();
  assert_eq!(
    client
      .read_body_into(net.now(), ck, 1024, &mut body_buf)
      .unwrap(),
    BodyRead::End
  );

  // Now server closes the connection; deliver packets and advance QUIC drain timers WITHOUT
  // popping client events until the connection moves into `leaving` holding the unread datagram.
  server.abort(net.now(), sk.conn, Code::NO_ERROR);
  flush(&mut server, sa, &mut net);
  let drain_until = net.now() + Duration::from_secs(5);
  while !client.leaving.contains_key(&cid) {
    flush(&mut client, ca, &mut net);
    let Some(at) = [net.next(), client.poll_timeout()]
      .into_iter()
      .flatten()
      .min()
    else {
      break;
    };
    if at > drain_until {
      break;
    }
    for a in net.advance(at) {
      if a.to() == ca {
        deliver_arrival(&mut client, at, &a);
      }
    }
    if client.poll_timeout().is_some_and(|t| t <= at) {
      client.handle_timeout(at);
    }
  }
  assert!(
    client.leaving.contains_key(&cid),
    "connection holding unread datagram must move into leaving"
  );

  // Pop `Event::Datagram(ck)`: the connection must still be alive when its event is returned so
  // `take_datagram` returns the payload, and retire only after the last datagram is taken.
  let mut saw_datagram = false;
  let mut saw_closed_before_take = false;
  while let Some(ev) = client.poll_event() {
    match ev {
      Event::Datagram(k) if k == ck => {
        saw_datagram = true;
        assert!(
          client.leaving.contains_key(&cid),
          "Event::Datagram must name a connection that is still present"
        );
        assert_eq!(
          client.take_datagram(ck).as_deref(),
          Some(&b"last"[..]),
          "take_datagram must return the last datagram after Event::Datagram"
        );
        break;
      }
      Event::Closed(id, _) if id == cid => {
        saw_closed_before_take = true;
      }
      _ => {}
    }
  }
  assert!(
    saw_datagram,
    "expected Event::Datagram for the last datagram"
  );
  assert!(
    !saw_closed_before_take,
    "Event::Closed must not precede taking the last datagram"
  );

  // Taking the last datagram retires the leaving connection and emits Event::Closed.
  assert!(
    !client.leaving.contains_key(&cid),
    "leaving connection must retire once last datagram is taken"
  );
  let mut saw_closed_after_take = false;
  while let Some(ev) = client.poll_event() {
    if matches!(ev, Event::Closed(id, _) if id == cid) {
      saw_closed_after_take = true;
    }
  }
  assert!(
    saw_closed_after_take,
    "Event::Closed must follow taking the last datagram"
  );
  client.release(net.now(), ck);
  assert_clean_engine(&mut client, &[]);
}
