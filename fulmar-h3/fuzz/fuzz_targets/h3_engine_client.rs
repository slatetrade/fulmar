//! Fuzz target: exercises `Engine<Client>` with arbitrary datagrams and HTTP/3 client calls,
//! checking zero panics and zero surprises.
#![no_main]

use core::time::Duration;
use fulmar_h3::{
  ClientOptions, Limits, Priority,
  engine::{
    Client, ClientConfig, Code, ConnId, Engine, Event, RecvMeta, RequestSettings, StreamKey,
    Unreachable,
  },
};
use fulmar_proto::{BodyLength, Bytes, Fields, Method, Request, Wait, pool::Lane};
use fulmar_tls::{
  rustls::{ClientConfig as RustlsClientConfig, RootCertStore, enums::ApplicationProtocol},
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

static CLIENT_CFG: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| {
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
  let mut roots = RootCertStore::empty();
  roots.add(ca.der().clone()).unwrap();

  let provider = Arc::new(DEFAULT_PROVIDER.clone());
  let mut client_tls = RustlsClientConfig::builder(provider)
    .with_root_certificates(Arc::new(roots))
    .with_no_client_auth()
    .unwrap();
  client_tls.alpn_protocols = vec![ApplicationProtocol::Http3];

  ClientConfig::new(
    ClientOptions::new(Arc::new(client_tls))
      .with_limits(
        Limits::client()
          .with_max_connections(4)
          .with_max_handshakes(4)
          .with_max_queued(16),
      )
      .isolate_panics(false),
  )
  .unwrap()
});

fuzz_target!(|data: &[u8]| {
  let _ = run(&mut Unstructured::new(data));
});

fn run(u: &mut Unstructured<'_>) -> Result<()> {
  let mut now = Instant::now();
  let mut client = Engine::<Client>::new(CLIENT_CFG.clone(), u.arbitrary()?, now).unwrap();

  let sa: SocketAddr = "192.0.2.2:443".parse().unwrap();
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
    match u.int_in_range(0..=18)? {
      0 => {
        if let Ok(id) = client.connect(now, sa, "localhost") {
          conns.push(id);
        }
      }
      1 => {
        let len = u.int_in_range(0..=1_500)?;
        let bytes = u.bytes(len.min(u.len()))?;
        let stride = u.int_in_range(0..=1_500)?;
        client.handle_datagrams(now, &RecvMeta::new(sa).with_stride(stride), bytes);
      }
      2 => {
        let _ = client.poll_transmit(now, u.int_in_range(0..=8)?, &mut tx_buf);
      }
      3 => {
        let _ = client.poll_timeout();
        client.handle_timeout(now);
      }
      4 => {
        if let Some(ev) = client.poll_event() {
          match ev {
            Event::Head(k) => {
              let _ = client.take_response(k);
            }
            Event::Failed(k) => {
              let _ = client.failure(k);
            }
            _ => {}
          }
        }
      }
      5 if !conns.is_empty() => {
        let id = conns[u.int_in_range(0..=conns.len() - 1)?];
        let method = if u.arbitrary()? {
          Method::GET
        } else {
          Method::POST
        };
        let head = Request::new(method, "https://localhost/fuzz")
          .unwrap()
          .into_parts()
          .0;
        let lane = if u.arbitrary()? {
          Lane::Urgent
        } else {
          Lane::Normal
        };
        let mut st = RequestSettings::default()
          .with_lane(lane)
          .with_expects_continue(u.arbitrary()?)
          .with_after_refusal(u.arbitrary()?);
        if u.arbitrary()? {
          st = st.with_deadline(now + Duration::from_millis(u.int_in_range(0..=2_000)?));
        }
        if u.arbitrary()? {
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
          st = st.with_limit_for(wait, lim);
        }
        if u.arbitrary()? {
          let bytes = if u.arbitrary()? {
            Some(u.int_in_range(0..=4_096)?)
          } else {
            None
          };
          st = st.with_max_body(bytes);
        }
        let end = u.arbitrary()?;
        if let Ok(k) = client.request(now, id, head, BodyLength::Unknown, end, st) {
          keys.push(k);
        }
      }
      6 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let len = u.int_in_range(0..=512)?;
        let bytes = u.bytes(len.min(u.len()))?;
        let _ = client.send(now, k, Bytes::from(bytes.to_vec()));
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
        let _ = client.finish(now, k, tr);
      }
      8 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        body_q.clear();
        let _ = client.read_body(now, k, u.int_in_range(0..=4096)?, &mut body_q);
        body_v.clear();
        let _ = client.read_body_into(now, k, u.int_in_range(0..=4096)?, &mut body_v);
        let _ = client.take_trailers(k);
      }
      9 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        client.stop_reading(now, k);
        let p = Priority::new(u.int_in_range(0..=7)?, u.arbitrary()?).unwrap();
        client.set_priority(now, k, p);
      }
      10 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        client.reset(now, k, Code::new(u.arbitrary()?));
      }
      11 if !keys.is_empty() => {
        let idx = u.int_in_range(0..=keys.len() - 1)?;
        let k = keys.swap_remove(idx);
        client.release(now, k);
      }
      12 if !conns.is_empty() => {
        let id = conns[u.int_in_range(0..=conns.len() - 1)?];
        client.abort(now, id, Code::new(u.arbitrary()?));
      }
      13 => {
        let who = if u.arbitrary()? {
          Unreachable::Local
        } else {
          Unreachable::Icmp
        };
        client.handle_unreachable(now, sa, who);
      }
      14 if !conns.is_empty() => {
        let id = conns[u.int_in_range(0..=conns.len() - 1)?];
        client.shutdown(now, id);
      }
      15 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let back = Duration::from_millis(u.int_in_range(0..=60_000)?);
        client.wait_longer(k, now.checked_sub(back).unwrap_or(now));
      }
      16 if !keys.is_empty() => {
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
        client.set_limit_for(now, k, wait, lim);
      }
      17 if !keys.is_empty() => {
        let k = keys[u.int_in_range(0..=keys.len() - 1)?];
        let bytes = if u.arbitrary()? {
          Some(u.int_in_range(0..=4_096)?)
        } else {
          None
        };
        client.set_max_body(now, k, bytes);
      }
      _ if !conns.is_empty() => {
        let id = conns[u.int_in_range(0..=conns.len() - 1)?];
        let _ = client.free_streams(id);
        let _ = client.queued(id);
      }
      _ => {}
    }
    assert_eq!(client.stats().surprises(), 0);
  }
  Ok(())
}
