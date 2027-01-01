//! Fuzz target: drives a real QUIC connection behind TLS encryption against `Engine<Server>`
//! writing arbitrary octets, FINs, resets, and stops on arbitrary uni/bidi streams while asserting
//! zero panics, zero surprises, and bounded server handlers.
#![no_main]

use bytes::{Bytes as QBytes, BytesMut};
use core::time::Duration;
use fulmar_h3::{
  Limits, ServerOptions,
  engine::{BodyRead, Code, Engine, Event, RecvMeta, Server, ServerConfig, ShardId, StreamKey},
};
use fulmar_proto::{BodyLength, Bytes, ResponseHead, StatusCode};
use fulmar_tls::{
  rustls::{
    ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
    crypto::Identity,
    enums::ApplicationProtocol,
    pki_types::{CertificateDer, PrivateKeyDer},
  },
  rustls_ring::DEFAULT_PROVIDER,
};
use libfuzzer_sys::{
  arbitrary::{Result, Unstructured},
  fuzz_target,
};
use quinn_proto::{
  ClientConfig as QuicClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint,
  EndpointConfig, Event as QEvent, StreamId, TransportConfig, VarInt,
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  net::SocketAddr,
  sync::{Arc, LazyLock},
  time::Instant,
};

const NAME: &str = "localhost";
const MAX_REQ_STREAMS: u32 = 8;

static FIXTURE: LazyLock<(Arc<RustlsClientConfig>, Arc<ServerConfig>)> = LazyLock::new(|| {
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
  let mut roots = RootCertStore::empty();
  roots.add(ca.der().clone()).unwrap();
  let roots = Arc::new(roots);

  let mut leaf_params = CertificateParams::new([NAME.to_owned()]).unwrap();
  leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let leaf_cert: CertificateDer<'static> = leaf_params.signed_by(&leaf_key, &ca).unwrap().into();
  let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

  let provider = Arc::new(DEFAULT_PROVIDER.clone());
  let mut client_tls = RustlsClientConfig::builder(provider.clone())
    .with_root_certificates(roots)
    .with_no_client_auth()
    .unwrap();
  client_tls.alpn_protocols = vec![ApplicationProtocol::Http3];

  let mut server_tls = RustlsServerConfig::builder(provider)
    .with_no_client_auth()
    .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
    .unwrap();
  server_tls.alpn_protocols = vec![ApplicationProtocol::Http3];

  let s_cfg = ServerConfig::new(
    ServerOptions::new(Arc::new(server_tls))
      .with_limits(
        Limits::server()
          .with_max_connections(4)
          .with_max_handshakes(4)
          .with_max_request_streams(MAX_REQ_STREAMS)
          .with_stream_window(64 * 1024)
          .with_connection_window(512 * 1024)
          .with_qpack(4_096, 4)
          .with_datagram_buffer(16 * 1024),
      )
      .with_extended_connect(true)
      .isolate_panics(false),
  )
  .unwrap();

  (Arc::new(client_tls), s_cfg)
});

fuzz_target!(|data: &[u8]| {
  let _ = run(&mut Unstructured::new(data));
});

fn pump_quic(
  now: Instant,
  ep: &mut Endpoint,
  handle: ConnectionHandle,
  conn: &mut Connection,
  server: &mut Engine<Server>,
  ca: SocketAddr,
  sa: SocketAddr,
) {
  let mut buf = Vec::with_capacity(4_096);
  for _ in 0..8 {
    let mut moved = false;
    while conn.poll().is_some() {
      moved = true;
    }
    while let Some(ee) = conn.poll_endpoint_events() {
      moved = true;
      if let Some(ce) = ep.handle_event(handle, ee) {
        conn.handle_event(ce);
      }
    }
    buf.clear();
    while conn.poll_transmit(now, 4, &mut buf).is_some() {
      moved = true;
      server.handle_datagrams(now, &RecvMeta::new(ca), &buf);
      buf.clear();
    }
    buf.clear();
    while server.poll_transmit(now, 4, &mut buf).is_some() {
      moved = true;
      let mut resp = Vec::new();
      if let Some(DatagramEvent::ConnectionEvent(_, ce)) = ep.handle(
        now,
        sa,
        None,
        None,
        BytesMut::from(buf.as_slice()),
        &mut resp,
      ) {
        conn.handle_event(ce);
      }
      buf.clear();
    }
    if !moved {
      break;
    }
  }
}

fn push_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, high_mask: u8, value: u64) {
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

fn encode_extended_connect_headers(udp: bool) -> Vec<u8> {
  let fields: &[(&[u8], &[u8])] = if udp {
    &[
      (b":method", b"CONNECT"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/.well-known/masque/udp/127.0.0.1/443/"),
      (b":protocol", b"connect-udp"),
      (b"capsule-protocol", b"?1"),
    ]
  } else {
    &[
      (b":method", b"CONNECT"),
      (b":scheme", b"https"),
      (b":authority", b"localhost"),
      (b":path", b"/t"),
      (b":protocol", b"chat"),
    ]
  };
  let mut qpack = vec![0x00, 0x00];
  for &(name, value) in fields {
    push_prefixed_int(&mut qpack, 3, 0x20, name.len() as u64);
    qpack.extend_from_slice(name);
    push_prefixed_int(&mut qpack, 7, 0x00, value.len() as u64);
    qpack.extend_from_slice(value);
  }
  let mut frame = vec![0x01];
  let mut tmp = [0u8; 8];
  let n = h3_proto::varint::encode(qpack.len() as u64, &mut tmp).unwrap();
  frame.extend_from_slice(&tmp[..n]);
  frame.extend_from_slice(&qpack);
  frame
}

fn run(u: &mut Unstructured<'_>) -> Result<()> {
  let (client_tls, s_cfg) = &*FIXTURE;
  let mut now = Instant::now();
  let sa: SocketAddr = "192.0.2.2:443".parse().unwrap();
  let ca: SocketAddr = "192.0.2.1:50000".parse().unwrap();

  let mut server = Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), false, now).unwrap();
  let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
  let tls = fulmar_h3::harness::client(client_tls.clone()).unwrap();
  let mut qcfg = QuicClientConfig::new(tls);
  let mut tcfg = TransportConfig::default();
  tcfg.datagram_receive_buffer_size(Some(65_536));
  qcfg.transport_config(Arc::new(tcfg));
  let (handle, mut conn) = ep.connect(now, qcfg, sa, NAME).unwrap();

  // Complete TLS/QUIC handshake first so fuzz bytes reach HTTP/3 streams directly.
  for _ in 0..16 {
    now += Duration::from_millis(10);
    pump_quic(now, &mut ep, handle, &mut conn, &mut server, ca, sa);
    let mut connected = false;
    while let Some(ev) = server.poll_event() {
      if matches!(ev, Event::Connected(_)) {
        connected = true;
      }
    }
    if connected {
      break;
    }
  }

  let mut streams: Vec<StreamId> = Vec::new();
  let mut held: Vec<StreamKey> = Vec::new();
  let mut body_out = Vec::new();
  let mut control_opened = false;
  let mut connect_count: u32 = 0;

  let steps = u.int_in_range(1..=48)?;
  for _ in 0..steps {
    if u.is_empty() {
      break;
    }
    now += Duration::from_millis(u.int_in_range(0..=15)?);
    match u.int_in_range(0..=15)? {
      0 => {
        if let Some(id) = conn.streams().open(Dir::Bi) {
          streams.push(id);
        }
      }
      1 => {
        if let Some(id) = conn.streams().open(Dir::Uni) {
          streams.push(id);
        }
      }
      2 => {
        if !streams.is_empty() {
          let id = streams[u.int_in_range(0..=streams.len() - 1)?];
          let len = u.int_in_range(0..=512)?;
          let bytes = u.bytes(len.min(u.len()))?;
          let mut slice = [QBytes::copy_from_slice(bytes)];
          let _ = conn.send_stream(id).write_chunks(&mut slice);
        }
      }
      3 => {
        if !streams.is_empty() {
          let id = streams[u.int_in_range(0..=streams.len() - 1)?];
          let _ = conn.send_stream(id).finish();
        }
      }
      4 => {
        if !streams.is_empty() {
          let id = streams[u.int_in_range(0..=streams.len() - 1)?];
          let code = VarInt::from_u32(u.arbitrary()?);
          let _ = conn.send_stream(id).reset(code);
        }
      }
      5 => {
        if !streams.is_empty() {
          let id = streams[u.int_in_range(0..=streams.len() - 1)?];
          if id.dir() == Dir::Bi {
            let code = VarInt::from_u32(u.arbitrary()?);
            let _ = conn.recv_stream(id).stop(code);
          }
        }
      }
      6 => {
        if !held.is_empty() {
          let k = held[u.int_in_range(0..=held.len() - 1)?];
          body_out.clear();
          let room = u.int_in_range(0..=4096)?;
          let _ = server.read_body_into(now, k, room, &mut body_out);
        }
      }
      7 => {
        if !held.is_empty() {
          let k = held[u.int_in_range(0..=held.len() - 1)?];
          let status = match u.int_in_range(0..=2)? {
            0 => StatusCode::OK,
            1 => StatusCode::NO_CONTENT,
            _ => StatusCode::FORBIDDEN,
          };
          let end = if status.is_success() {
            false
          } else {
            u.arbitrary()?
          };
          let _ = server.respond(now, k, &ResponseHead::new(status), BodyLength::Unknown, end);
          let _ = server.send(now, k, Bytes::from(b"ok".to_vec()));
          if u.arbitrary()? {
            let _ = server.finish(now, k, None);
          }
        }
      }
      8 => {
        if !held.is_empty() {
          let idx = u.int_in_range(0..=held.len() - 1)?;
          let k = held.swap_remove(idx);
          server.release(now, k);
        }
      }
      9 => {
        if !held.is_empty() {
          let k = held[u.int_in_range(0..=held.len() - 1)?];
          server.stop_reading(now, k);
        }
      }
      10 => {
        if !control_opened && let Some(ctrl) = conn.streams().open(Dir::Uni) {
          control_opened = true;
          // Control stream type 0x00 + SETTINGS frame (type 0x04, len 2: H3_DATAGRAM 0x33 = 1).
          let mut slice = [QBytes::from_static(&[0x00, 0x04, 0x02, 0x33, 0x01])];
          let _ = conn.send_stream(ctrl).write_chunks(&mut slice);
        }
        if let Some(id) = conn.streams().open(Dir::Bi) {
          connect_count = connect_count.wrapping_add(1);
          let hdr = encode_extended_connect_headers(connect_count.is_multiple_of(2));
          let mut slice = [QBytes::from(hdr)];
          let _ = conn.send_stream(id).write_chunks(&mut slice);
          streams.push(id);
        }
      }
      11 => {
        if !held.is_empty() {
          let k = held[u.int_in_range(0..=held.len() - 1)?];
          let len = u.int_in_range(1..=256)?;
          let bytes = u.bytes(len.min(u.len()))?;
          let _ = server.send(now, k, Bytes::copy_from_slice(bytes));
        }
      }
      12 => {
        if !held.is_empty() {
          let k = held[u.int_in_range(0..=held.len() - 1)?];
          let _ = server.finish(now, k, None);
        }
      }
      13 => {
        // Send arbitrary QUIC DATAGRAM frame from the bare peer.
        let len = u.int_in_range(0..=256)?;
        let bytes = u.bytes(len.min(u.len()))?;
        let _ = conn.datagrams().send(QBytes::copy_from_slice(bytes), true);
      }
      14 => {
        // Send an outbound HTTP datagram from the server on a held stream.
        if !held.is_empty() {
          let k = held[u.int_in_range(0..=held.len() - 1)?];
          let len = u.int_in_range(0..=256)?;
          let bytes = u.bytes(len.min(u.len()))?;
          let _ = server.send_datagram(now, k, Bytes::copy_from_slice(bytes));
        }
      }
      _ => {
        server.handle_timeout(now);
      }
    }

    pump_quic(now, &mut ep, handle, &mut conn, &mut server, ca, sa);
    while let Some(ev) = server.poll_event() {
      match ev {
        Event::Head(k) => {
          if server.take_request(k).is_some() {
            held.push(k);
          }
        }
        Event::Readable(k) => {
          body_out.clear();
          if let Ok(BodyRead::End) = server.read_body_into(now, k, 1024, &mut body_out) {
            let _ = server.take_trailers(k);
          }
        }
        Event::Datagram(k) => while server.take_datagram(k).is_some() {},
        Event::Failed(k) => {
          let _ = server.failure(k);
        }
        _ => {}
      }
    }

    assert_eq!(server.stats().surprises(), 0);
    assert!(held.len() <= MAX_REQ_STREAMS as usize);
  }

  for k in held.drain(..) {
    server.release(now, k);
  }
  for _ in 0..8 {
    now += Duration::from_secs(6);
    server.handle_timeout(now);
    conn.handle_timeout(now);
    pump_quic(now, &mut ep, handle, &mut conn, &mut server, ca, sa);
    while let Some(ev) = server.poll_event() {
      if let Event::Head(k) = ev
        && server.take_request(k).is_some()
      {
        server.release(now, k);
      }
    }
    if server.stats().streams() == 0 {
      break;
    }
  }
  assert_eq!(server.stats().surprises(), 0);
  assert_eq!(server.stats().streams(), 0);
  let _ = (QEvent::Connected, Code::NO_ERROR);
  Ok(())
}
