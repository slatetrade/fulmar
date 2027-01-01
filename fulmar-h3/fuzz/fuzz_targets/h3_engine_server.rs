//! Fuzz target: exercises `Engine<Server>` with arbitrary datagrams and HTTP/3 server calls,
//! checking zero panics and zero surprises.
#![no_main]

use core::time::Duration;
use fulmar_h3::{
  Limits, Priority, ServerOptions,
  engine::{Code, ConnId, Engine, Event, RecvMeta, Server, ServerConfig, ShardId, StreamKey},
};
use fulmar_proto::{BodyLength, Bytes, Fields, ResponseHead, StatusCode, Wait};
use fulmar_tls::{
  rustls::{
    ServerConfig as RustlsServerConfig,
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
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  collections::VecDeque,
  net::SocketAddr,
  sync::{Arc, LazyLock},
  time::Instant,
};

static SERVER_CFG: LazyLock<Arc<ServerConfig>> = LazyLock::new(|| {
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

  let mut leaf_params = CertificateParams::new(["localhost".to_owned()]).unwrap();
  leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let leaf_cert: CertificateDer<'static> = leaf_params.signed_by(&leaf_key, &ca).unwrap().into();
  let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

  let provider = Arc::new(DEFAULT_PROVIDER.clone());
  let mut server_tls = RustlsServerConfig::builder(provider)
    .with_no_client_auth()
    .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
    .unwrap();
  server_tls.alpn_protocols = vec![ApplicationProtocol::Http3];

  ServerConfig::new(
    ServerOptions::new(Arc::new(server_tls))
      .with_limits(
        Limits::server()
          .with_max_connections(8)
          .with_max_handshakes(4),
      )
      .with_secret([0x55u8; 32])
      .with_stateless_resets(true)
      .isolate_panics(false),
  )
  .unwrap()
});

fuzz_target!(|data: &[u8]| {
  let _ = run(&mut Unstructured::new(data));
});

fn run(u: &mut Unstructured<'_>) -> Result<()> {
  let mut now = Instant::now();
  let mut server =
    Engine::<Server>::new(SERVER_CFG.clone(), ShardId::new(0), u.arbitrary()?, now).unwrap();
  server.set_date(Some(*b"Sun, 06 Nov 1994 08:49:37 GMT"));

  let ca: SocketAddr = "192.0.2.1:50000".parse().unwrap();
  let mut conns: Vec<ConnId> = Vec::new();
  let mut keys: Vec<StreamKey> = Vec::new();
  let mut tx_buf = Vec::with_capacity(2_048);
  let mut body_q = VecDeque::new();
  let mut body_v = Vec::new();

  let steps = u.int_in_range(1..=64)?;
  for _ in 0..steps {
    if u.is_empty() {
      break;
    }
    now += Duration::from_millis(u.int_in_range(0..=5_000)?);
    match u.int_in_range(0..=16)? {
      0 => {
        let len = u.int_in_range(0..=1_500)?;
        let bytes = u.bytes(len.min(u.len()))?;
        let stride = u.int_in_range(0..=1_500)?;
        server.handle_datagrams(now, &RecvMeta::new(ca).with_stride(stride), bytes);
      }
      1 => {
        let _ = server.poll_transmit(now, u.int_in_range(0..=8)?, &mut tx_buf);
      }
      2 => {
        let _ = server.poll_timeout();
        server.handle_timeout(now);
      }
      3 => {
        if let Some(ev) = server.poll_event() {
          match ev {
            Event::Connected(id) => conns.push(id),
            Event::Head(k) => {
              let _ = server.take_request(k);
              keys.push(k);
            }
            Event::Failed(k) => {
              let _ = server.failure(k);
            }
            _ => {}
          }
        }
      }
      4 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let _ = server.inform(now, k, &ResponseHead::new(StatusCode::EARLY_HINTS));
      }
      5 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let st = if u.arbitrary()? {
          StatusCode::OK
        } else {
          StatusCode::NO_CONTENT
        };
        let _ = server.respond(
          now,
          k,
          &ResponseHead::new(st),
          BodyLength::Unknown,
          u.arbitrary()?,
        );
      }
      6 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let len = u.int_in_range(0..=512)?;
        let bytes = u.bytes(len.min(u.len()))?;
        let _ = server.send(now, k, Bytes::from(bytes.to_vec()));
      }
      7 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let tr = if u.arbitrary()? {
          let mut f = Fields::new();
          let _ = f.append("x-t", "1");
          Some(f)
        } else {
          None
        };
        let _ = server.finish(now, k, tr);
      }
      8 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        body_q.clear();
        let _ = server.read_body(now, k, u.int_in_range(0..=4096)?, &mut body_q);
        body_v.clear();
        let _ = server.read_body_into(now, k, u.int_in_range(0..=4096)?, &mut body_v);
      }
      9 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        server.stop_reading(now, k);
        let p = Priority::new(u.int_in_range(0..=7)?, u.arbitrary()?).unwrap();
        server.set_priority(now, k, p);
      }
      10 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        server.reset(now, k, Code::new(u.arbitrary()?));
      }
      11 if !keys.is_empty() => {
        let idx = u.int_in_range(0..=keys.len() - 1)?;
        let k = keys.swap_remove(idx);
        server.release(now, k);
      }
      12 if !conns.is_empty() => {
        let id = conns[u.int_in_range(0..=conns.len() - 1)?];
        server.abort(now, id, Code::new(u.arbitrary()?));
      }
      13 if !conns.is_empty() => {
        let id = conns[u.int_in_range(0..=conns.len() - 1)?];
        server.shutdown(now, id);
      }
      14 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let back = Duration::from_millis(u.int_in_range(0..=60_000)?);
        server.wait_longer(k, now.checked_sub(back).unwrap_or(now));
      }
      15 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let wait = match u.int_in_range(0..=2)? {
          0 => Wait::ResponseHead,
          1 => Wait::Body,
          _ => Wait::Write,
        };
        let lim = if u.arbitrary()? {
          Some(Duration::from_millis(u.int_in_range(1..=60_000)?))
        } else {
          None
        };
        server.set_limit_for(now, k, wait, lim);
      }
      16 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let bytes = if u.arbitrary()? {
          Some(u.int_in_range(0..=4_096)?)
        } else {
          None
        };
        server.set_max_body(now, k, bytes);
      }
      _ => {
        let _ = server.poll_foreign();
      }
    }
    assert_eq!(server.stats().surprises(), 0);
  }
  Ok(())
}
