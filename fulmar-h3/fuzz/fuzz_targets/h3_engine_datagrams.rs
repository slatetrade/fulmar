//! Fuzz target: drives both `Engine<Client>` and `Engine<Server>` with `isolate_panics(false)`
//! under arbitrary datagrams, time jumps, and API calls.
#![no_main]

use core::time::Duration;
use fulmar_h3::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    Client, ClientConfig, Code, ConnId, Ecn, Engine, Event, RecvMeta, Server, ServerConfig,
    ShardId, Unreachable,
  },
};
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
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  net::SocketAddr,
  sync::{Arc, LazyLock},
  time::Instant,
};

const NAME: &str = "localhost";

static CONFIGS: LazyLock<(Arc<ClientConfig>, Arc<ServerConfig>)> = LazyLock::new(|| {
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

  let c_cfg = ClientConfig::new(
    ClientOptions::new(Arc::new(client_tls))
      .with_limits(
        Limits::client()
          .with_max_connections(8)
          .with_max_handshakes(4),
      )
      .isolate_panics(false),
  )
  .unwrap();
  let s_cfg = ServerConfig::with_shards(
    ServerOptions::new(Arc::new(server_tls))
      .with_limits(
        Limits::server()
          .with_max_connections(8)
          .with_max_handshakes(4),
      )
      .with_secret([0x3au8; 32])
      .with_stateless_resets(true)
      .isolate_panics(false),
    2,
  )
  .unwrap();
  (c_cfg, s_cfg)
});

fuzz_target!(|data: &[u8]| {
  let _ = run(&mut Unstructured::new(data));
});

fn run(u: &mut Unstructured<'_>) -> Result<()> {
  let (c_cfg, s_cfg) = &*CONFIGS;
  let mut now = Instant::now();
  let mut client = Engine::<Client>::new(c_cfg.clone(), u.arbitrary()?, now).unwrap();
  let mut server =
    Engine::<Server>::new(s_cfg.clone(), ShardId::new(0), u.arbitrary()?, now).unwrap();

  let server_addr: SocketAddr = "192.0.2.2:443".parse().unwrap();
  let client_addr: SocketAddr = "192.0.2.1:50000".parse().unwrap();
  let mut client_ids: Vec<ConnId> = Vec::new();
  let mut server_ids: Vec<ConnId> = Vec::new();
  let mut tx_buf = Vec::with_capacity(2_048);

  let steps = u.int_in_range(1..=64)?;
  for _ in 0..steps {
    if u.is_empty() {
      break;
    }
    let dt_ms: u64 = u.int_in_range(0..=5_000)?;
    now += Duration::from_millis(dt_ms);

    match u.int_in_range(0..=12)? {
      0 => {
        if let Ok(id) = client.connect(now, server_addr, NAME) {
          client_ids.push(id);
        }
      }
      1 => {
        let len: usize = u.int_in_range(0..=1_600)?;
        let bytes = u.bytes(len.min(u.len()))?;
        let stride: usize = u.int_in_range(0..=1_500)?;
        let forwarded: bool = u.arbitrary()?;
        let mut meta = RecvMeta::new(client_addr)
          .with_stride(stride)
          .with_forwarded(forwarded);
        match u.int_in_range(0..=3)? {
          1 => meta = meta.with_ecn(Ecn::Ect0),
          2 => meta = meta.with_ecn(Ecn::Ect1),
          3 => meta = meta.with_ecn(Ecn::Ce),
          _ => {}
        }
        server.handle_datagrams(now, &meta, bytes);
      }
      2 => {
        let len: usize = u.int_in_range(0..=1_600)?;
        let bytes = u.bytes(len.min(u.len()))?;
        let stride: usize = u.int_in_range(0..=1_500)?;
        let meta = RecvMeta::new(server_addr).with_stride(stride);
        client.handle_datagrams(now, &meta, bytes);
      }
      3 => {
        let max_seg: usize = u.int_in_range(0..=10)?;
        if client.poll_transmit(now, max_seg, &mut tx_buf).is_some() {
          server.handle_datagrams(now, &RecvMeta::new(client_addr), &tx_buf);
        }
      }
      4 => {
        let max_seg: usize = u.int_in_range(0..=10)?;
        if server.poll_transmit(now, max_seg, &mut tx_buf).is_some() {
          client.handle_datagrams(now, &RecvMeta::new(server_addr), &tx_buf);
        }
      }
      5 => {
        let _ = client.poll_timeout();
        client.handle_timeout(now);
      }
      6 => {
        let _ = server.poll_timeout();
        server.handle_timeout(now);
      }
      7 => {
        if let Some(Event::Connected(id)) = client.poll_event() {
          let _ = client.info(id).and_then(|v| v.tls(true));
        }
        if let Some(Event::Connected(id)) = server.poll_event() {
          server_ids.push(id);
          let _ = server.info(id).and_then(|v| v.tls(true));
        }
      }
      8 => {
        let code = Code::new(u.arbitrary()?);
        if let Some(&id) = client_ids.get(u.int_in_range(0..=client_ids.len())?) {
          client.abort(now, id, code);
        }
        if let Some(&id) = server_ids.get(u.int_in_range(0..=server_ids.len())?) {
          server.abort(now, id, code);
        }
      }
      9 => {
        let who = if u.arbitrary()? {
          Unreachable::Local
        } else {
          Unreachable::Icmp
        };
        client.handle_unreachable(now, server_addr, who);
        server.handle_unreachable(now, client_addr, who);
      }
      10 => {
        while let Some((_shard, meta, data)) = server.poll_foreign() {
          server.handle_datagrams(now, &meta.with_forwarded(true), &data);
        }
      }
      11 => {
        for &id in &client_ids {
          client.socket_is_empty(id);
        }
      }
      _ => {
        if u.ratio(1, 8)? {
          server.stop_accepting();
        }
      }
    }
  }
  Ok(())
}
