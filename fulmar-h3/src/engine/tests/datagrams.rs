//! Engine-level unit tests for RFC 9297 HTTP/3 datagrams.

use super::{
  Ed25519Certs, SERVER_NAME, addr, deliver_arrival, ecn_to_bits, fast_provider, flush_engine,
  peer::{
    BarePeer, encode_control_stream, encode_get_headers, encode_headers_frame,
    encode_qpack_literal_section, push_varint,
  },
};
use crate::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, Client, ClientConfig, Code, ConnId, DatagramError, Engine, Event, RequestSettings,
    Server, ServerConfig, ShardId, StreamKey,
  },
  quic::{QuicBuffer, QuicBytes, QuicClientConfig, TransportConfig, crypto, tls::ClientTls},
  testing::epoch,
};
use core::time::Duration;
use fulmar_proto::{BodyLength, Bytes, ErrorKind, Method, Request, ResponseHead, StatusCode};
use h3_proto::Role;
use quic_sim::{Plan, SimNet};
use std::{net::SocketAddr, sync::Arc, time::Instant};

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
  let start = epoch();
  let certs = Ed25519Certs::new(fast_provider());
  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(certs.client))
      .with_limits(Limits::client().with_datagram_buffer(client_dg))
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(certs.server))
      .with_extended_connect(true)
      .with_limits(Limits::server().with_datagram_buffer(server_dg))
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
