//! Clean-room HTTP/3 engine edge-case tests covering trailer section limits
//! (`max_fields` and `max_head_bytes`) and overflow-safe `Duration::MAX` timeouts.
#![cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
#![forbid(unsafe_code)]

use core::time::Duration;
use fulmar_h3::{
  ClientOptions, Limits, ServerOptions,
  engine::{
    BodyRead, Client, ClientConfig, Code, ConnId, Engine, Event, RecvMeta, RequestSettings, Server,
    ServerConfig, ShardId, Stage, StreamKey,
  },
};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Limit, Request, ResponseHead, StatusCode, Timeouts, Wait,
};
use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  net::{Ipv4Addr, SocketAddr},
  sync::Arc,
  time::Instant,
};

fn default_provider() -> Arc<CryptoProvider> {
  #[cfg(feature = "tls-aws-lc-rs")]
  {
    Arc::new(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER.clone())
  }
  #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
  {
    Arc::new(fulmar_tls::rustls_ring::DEFAULT_PROVIDER.clone())
  }
}

fn make_tls(provider: Arc<CryptoProvider>) -> (Arc<RustlsClientConfig>, Arc<RustlsServerConfig>) {
  let mut p = (*provider).clone();
  p.kx_groups
    .to_mut()
    .retain(|g| g.name() == NamedGroup::X25519);
  let provider = Arc::new(p);

  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
  let mut roots = RootCertStore::empty();
  roots.add(ca.der().clone()).unwrap();

  let mut leaf_params = CertificateParams::new(["localhost".to_owned()]).unwrap();
  leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let leaf_cert: CertificateDer<'static> = leaf_params.signed_by(&leaf_key, &ca).unwrap().into();
  let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

  let mut client = RustlsClientConfig::builder(provider.clone())
    .with_root_certificates(Arc::new(roots))
    .with_no_client_auth()
    .unwrap();
  client.alpn_protocols = vec![ApplicationProtocol::Http3];

  let mut server = RustlsServerConfig::builder(provider)
    .with_no_client_auth()
    .with_single_cert(
      identity,
      PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    )
    .unwrap();
  server.alpn_protocols = vec![ApplicationProtocol::Http3];
  (Arc::new(client), Arc::new(server))
}

fn pump_pair(
  client: &mut Engine<Client>,
  ca: SocketAddr,
  server: &mut Engine<Server>,
  sa: SocketAddr,
  now: Instant,
) -> (Vec<Event>, Vec<Event>) {
  let mut c_events = Vec::new();
  let mut s_events = Vec::new();
  let mut buf = Vec::with_capacity(16_384);
  for _ in 0..32 {
    let mut moved = false;
    while let Some(tx) = client.poll_transmit(now, 1, &mut buf) {
      moved = true;
      let meta = RecvMeta::new(ca);
      server.handle_datagrams(now, &meta, &buf[..tx.size()]);
    }
    while let Some(tx) = server.poll_transmit(now, 1, &mut buf) {
      moved = true;
      let meta = RecvMeta::new(sa);
      client.handle_datagrams(now, &meta, &buf[..tx.size()]);
    }
    while let Some(ev) = client.poll_event() {
      c_events.push(ev);
    }
    while let Some(ev) = server.poll_event() {
      s_events.push(ev);
    }
    if !moved {
      break;
    }
  }
  (c_events, s_events)
}

fn handshake_pair(
  client: &mut Engine<Client>,
  ca: SocketAddr,
  server: &mut Engine<Server>,
  sa: SocketAddr,
  now: Instant,
) -> (ConnId, ConnId) {
  let cid = client.connect(now, sa, "localhost").unwrap();
  let (ce, se) = pump_pair(client, ca, server, sa, now);
  assert!(
    ce.iter()
      .any(|e| matches!(e, Event::Connected(id) if *id == cid)),
    "client did not connect"
  );
  let sid = se
    .iter()
    .find_map(|e| match e {
      Event::Connected(id) => Some(*id),
      _ => None,
    })
    .expect("server did not connect");
  (cid, sid)
}

fn exchange_ok_get(
  client: &mut Engine<Client>,
  cid: ConnId,
  ca: SocketAddr,
  server: &mut Engine<Server>,
  sa: SocketAddr,
  now: Instant,
  path: &str,
) {
  let req_head = Request::get(&format!("https://localhost{path}"))
    .unwrap()
    .into_parts()
    .0;
  let ckey = client
    .request(
      now,
      cid,
      req_head,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .unwrap();
  let (_, se) = pump_pair(client, ca, server, sa, now);
  let skey = se
    .iter()
    .find_map(|e| match e {
      Event::Head(k) => Some(*k),
      _ => None,
    })
    .expect("server must receive healthy follow-up request");
  let _ = server.take_request(skey).expect("take_request");
  server
    .respond(
      now,
      skey,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(2),
      false,
    )
    .unwrap();
  assert!(
    server
      .send(now, skey, Bytes::copy_from_slice(b"ok"))
      .unwrap()
  );
  server.finish(now, skey, None).unwrap();

  let (ce, _) = pump_pair(client, ca, server, sa, now);
  assert!(ce.iter().any(|e| matches!(e, Event::Head(k) if *k == ckey)));
  let resp = client.take_response(ckey).expect("take_response");
  assert_eq!(resp.head().status(), StatusCode::OK);
  let mut body = Vec::new();
  assert_eq!(
    client.read_body_into(now, ckey, 64, &mut body).unwrap(),
    BodyRead::End
  );
  assert_eq!(body, b"ok");
  client.release(now, ckey);
  server.release(now, skey);
}

#[test]
fn server_rejects_oversized_request_trailers_by_field_count_and_byte_limit() {
  let (c_tls, s_tls) = make_tls(default_provider());
  let now = Instant::now();
  let sa = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
  let ca = SocketAddr::from((Ipv4Addr::LOCALHOST, 41_001));

  // Server enforces max_fields = 4 and max_head_bytes = 256 while advertising h3-proto's
  // 1,024-byte SETTINGS_MAX_FIELD_SECTION_SIZE floor, so the client can transmit QPACK-encoded
  // trailers that pass wire framing and directly exercise `decode_trailers`.
  let c_cfg =
    ClientConfig::new(ClientOptions::new(c_tls).with_limits(Limits::client().with_qpack(4_096, 1)))
      .unwrap();
  let s_limits = Limits::server()
    .with_common(
      fulmar_proto::Limits::server()
        .with_max_fields(4)
        .with_max_head_bytes(256),
    )
    .with_qpack(4_096, 1);
  let s_cfg = ServerConfig::new(ServerOptions::new(s_tls).with_limits(s_limits)).unwrap();

  let mut client = Engine::<Client>::new(c_cfg, false, now).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, now).unwrap();
  let (cid, sid) = handshake_pair(&mut client, ca, &mut server, sa, now);

  // Control: 4 small trailers (<= max_fields, <= max_head_bytes) succeed cleanly.
  {
    let req_head = Request::post("https://localhost/ok-trailers")
      .unwrap()
      .into_parts()
      .0;
    let ckey = client
      .request(
        now,
        cid,
        req_head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    assert!(
      client
        .send(now, ckey, Bytes::copy_from_slice(b"hi"))
        .unwrap()
    );
    let mut ok_trailers = Fields::new();
    for i in 0..4 {
      ok_trailers.append(&format!("x-t{i}"), "v").unwrap();
    }
    client.finish(now, ckey, Some(ok_trailers)).unwrap();

    let (_, se) = pump_pair(&mut client, ca, &mut server, sa, now);
    let skey = se
      .iter()
      .find_map(|e| match e {
        Event::Head(k) => Some(*k),
        _ => None,
      })
      .expect("server head");
    let _ = server.take_request(skey).expect("take_request");
    let mut got = Vec::new();
    assert_eq!(
      server.read_body_into(now, skey, 1024, &mut got).unwrap(),
      BodyRead::End
    );
    assert_eq!(got, b"hi");
    let tr = server.take_trailers(skey).expect("valid trailers");
    assert_eq!(tr.len(), 4);

    server
      .respond(
        now,
        skey,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(0),
        true,
      )
      .unwrap();
    let _ = pump_pair(&mut client, ca, &mut server, sa, now);
    let resp = client.take_response(ckey).expect("control response");
    assert_eq!(resp.head().status(), StatusCode::OK);
    client.release(now, ckey);
    server.release(now, skey);
  }

  // Case 1: 5 small trailers (25 decoded name+value bytes <= 256, but 5 > max_fields 4).
  // Case 2: 2 large trailers (2 <= max_fields 4, but 306 decoded name+value bytes > 256;
  //         RFC 9114 section size = 370 <= 1,024 so client transmits them over QPACK).
  let mut too_many = Fields::new();
  for i in 0..5 {
    too_many.append(&format!("x-f{i}"), "v").unwrap();
  }
  let mut too_large = Fields::new();
  too_large.append("x-a", "a".repeat(150)).unwrap();
  too_large.append("x-b", "b".repeat(150)).unwrap();

  for (path, bad_trailers) in [
    ("/too-many-trailers", too_many),
    ("/too-large-trailers", too_large),
  ] {
    let req_head = Request::post(&format!("https://localhost{path}"))
      .unwrap()
      .into_parts()
      .0;
    let ckey: StreamKey = client
      .request(
        now,
        cid,
        req_head,
        BodyLength::Unknown,
        false,
        RequestSettings::default(),
      )
      .unwrap();
    assert!(
      client
        .send(now, ckey, Bytes::copy_from_slice(b"hi"))
        .unwrap()
    );
    let (_, se) = pump_pair(&mut client, ca, &mut server, sa, now);
    let skey = se
      .iter()
      .find_map(|e| match e {
        Event::Head(k) => Some(*k),
        _ => None,
      })
      .expect("server must receive request head");
    let _ = server.take_request(skey).expect("take_request");
    let mut got = Vec::new();
    assert_eq!(
      server.read_body_into(now, skey, 1024, &mut got).unwrap(),
      BodyRead::Wait
    );
    assert_eq!(got, b"hi");

    client.finish(now, ckey, Some(bad_trailers)).unwrap();
    let _ = pump_pair(&mut client, ca, &mut server, sa, now);

    let err = server
      .read_body_into(now, skey, 4096, &mut got)
      .expect_err("oversized request trailers must be refused");
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Head), "{path}");
    assert!(server.take_trailers(skey).is_none());

    let (ce, _) = pump_pair(&mut client, ca, &mut server, sa, now);
    assert!(
      ce.iter()
        .any(|e| matches!(e, Event::Failed(k) if *k == ckey)),
      "client must observe stream reset for {path}"
    );
    let failure = client.failure(ckey).expect("client failure");
    assert_eq!(failure.error().kind(), ErrorKind::Reset, "{path}");
    assert_eq!(
      failure.error().code(),
      Some(Code::EXCESSIVE_LOAD.get()),
      "{path}"
    );
    client.release(now, ckey);
    server.release(now, skey);
    assert_eq!(client.stage(cid), Stage::Open);
    assert_eq!(server.stage(sid), Stage::Open);
  }

  // Connection remains open for subsequent normal traffic.
  exchange_ok_get(&mut client, cid, ca, &mut server, sa, now, "/after-server");
}

#[test]
fn client_rejects_oversized_response_trailers_by_field_count_and_byte_limit() {
  let (c_tls, s_tls) = make_tls(default_provider());
  let now = Instant::now();
  let sa = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
  let ca = SocketAddr::from((Ipv4Addr::LOCALHOST, 41_002));

  let c_limits = Limits::client()
    .with_common(
      fulmar_proto::Limits::client()
        .with_max_fields(3)
        .with_max_head_bytes(200),
    )
    .with_qpack(4_096, 1);
  let c_cfg = ClientConfig::new(ClientOptions::new(c_tls).with_limits(c_limits)).unwrap();
  let s_cfg =
    ServerConfig::new(ServerOptions::new(s_tls).with_limits(Limits::server().with_qpack(4_096, 1)))
      .unwrap();

  let mut client = Engine::<Client>::new(c_cfg, false, now).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, now).unwrap();
  let (cid, sid) = handshake_pair(&mut client, ca, &mut server, sa, now);

  let mut too_many = Fields::new();
  for i in 0..4 {
    too_many.append(&format!("x-r{i}"), "v").unwrap();
  }
  let mut too_large = Fields::new();
  too_large.append("x-a", "a".repeat(120)).unwrap();
  too_large.append("x-b", "b".repeat(120)).unwrap();

  for (path, bad_trailers) in [
    ("/resp-too-many-trailers", too_many),
    ("/resp-too-large-trailers", too_large),
  ] {
    let req_head = Request::get(&format!("https://localhost{path}"))
      .unwrap()
      .into_parts()
      .0;
    let ckey = client
      .request(
        now,
        cid,
        req_head,
        BodyLength::Exact(0),
        true,
        RequestSettings::default(),
      )
      .unwrap();
    let (_, se) = pump_pair(&mut client, ca, &mut server, sa, now);
    let skey = se
      .iter()
      .find_map(|e| match e {
        Event::Head(k) => Some(*k),
        _ => None,
      })
      .expect("server head");
    let _ = server.take_request(skey).expect("take_request");

    server
      .respond(
        now,
        skey,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Unknown,
        false,
      )
      .unwrap();
    assert!(
      server
        .send(now, skey, Bytes::copy_from_slice(b"body"))
        .unwrap()
    );
    let (ce, _) = pump_pair(&mut client, ca, &mut server, sa, now);
    assert!(ce.iter().any(|e| matches!(e, Event::Head(k) if *k == ckey)));
    let _ = client.take_response(ckey).expect("take_response");
    let mut got = Vec::new();
    assert_eq!(
      client.read_body_into(now, ckey, 1024, &mut got).unwrap(),
      BodyRead::Wait
    );
    assert_eq!(got, b"body");

    server.finish(now, skey, Some(bad_trailers)).unwrap();
    let _ = pump_pair(&mut client, ca, &mut server, sa, now);

    let err = client
      .read_body_into(now, ckey, 4096, &mut got)
      .expect_err("oversized response trailers must be refused");
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Head), "{path}");
    assert!(client.take_trailers(ckey).is_none());

    let _ = pump_pair(&mut client, ca, &mut server, sa, now);
    client.release(now, ckey);
    server.release(now, skey);
    assert_eq!(client.stage(cid), Stage::Open);
    assert_eq!(server.stage(sid), Stage::Open);
  }

  exchange_ok_get(&mut client, cid, ca, &mut server, sa, now, "/after-client");
}

#[test]
fn extreme_duration_max_timeouts_do_not_panic_across_lifecycle() {
  let (c_tls, s_tls) = make_tls(default_provider());
  let mut now = Instant::now();
  let sa = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
  let ca = SocketAddr::from((Ipv4Addr::LOCALHOST, 41_003));

  // QUIC idle timeout is bounded by a 62-bit millisecond varint; `Duration::MAX` must be rejected
  // cleanly with `OptionsError("idle")` rather than panicking.
  let idle_err = ClientConfig::new(
    ClientOptions::new(c_tls.clone())
      .with_timeouts(Timeouts::client().with_idle(Some(Duration::MAX))),
  )
  .unwrap_err();
  assert_eq!(idle_err.option(), "idle");

  let client_timeouts = Timeouts::client()
    .with_connect(Some(Duration::MAX))
    .with_pool_wait(Some(Duration::MAX))
    .with_continue_wait(Some(Duration::MAX))
    .with_response_head(Some(Duration::MAX))
    .with_body(Some(Duration::MAX))
    .with_write(Some(Duration::MAX))
    .with_drain(Some(Duration::MAX))
    .with_idle(None);
  let server_timeouts = Timeouts::server()
    .with_request_head(Some(Duration::MAX))
    .with_body(Some(Duration::MAX))
    .with_write(Some(Duration::MAX))
    .with_drain(Some(Duration::MAX))
    .with_idle(None);

  let c_cfg = ClientConfig::new(
    ClientOptions::new(c_tls)
      .with_timeouts(client_timeouts)
      .with_keep_alive(Some(Duration::MAX)),
  )
  .unwrap();
  let s_cfg = ServerConfig::new(ServerOptions::new(s_tls).with_timeouts(server_timeouts)).unwrap();

  let mut client = Engine::<Client>::new(c_cfg, false, now).unwrap();
  let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, now).unwrap();
  let (cid, sid) = handshake_pair(&mut client, ca, &mut server, sa, now);

  // Send a POST with `Expect: 100-continue` and per-stream `Duration::MAX` overrides so
  // `request_head`, `continue_wait`, `response_head`, `body`, `write`, and `keep_alive` clocks
  // all run `Instant::checked_add(Duration::MAX)` without panicking.
  let req_head = Request::post("https://localhost/max-timeouts")
    .unwrap()
    .into_parts()
    .0;
  let settings = RequestSettings::new()
    .with_expects_continue(true)
    .with_limit_for(Wait::ResponseHead, Some(Duration::MAX))
    .with_limit_for(Wait::Body, Some(Duration::MAX))
    .with_limit_for(Wait::Write, Some(Duration::MAX));
  let ckey = client
    .request(now, cid, req_head, BodyLength::Exact(5), false, settings)
    .unwrap();
  // Queue body + FIN while held back for `Expect: 100-continue`. With `continue_wait = Duration::MAX`,
  // the body must stay held even after advancing the clock well past the default 1 s limit.
  assert!(
    client
      .send(now, ckey, Bytes::copy_from_slice(b"hello"))
      .unwrap()
  );
  client.finish(now, ckey, None).unwrap();

  let (_, se) = pump_pair(&mut client, ca, &mut server, sa, now);
  let skey = se
    .iter()
    .find_map(|e| match e {
      Event::Head(k) => Some(*k),
      _ => None,
    })
    .expect("server head");
  let in_req = server.take_request(skey).expect("take_request");
  assert!(in_req.expects_continue());

  // Re-arm per-stream limits and poll/advance engine clocks.
  client.set_limit_for(now, ckey, Wait::ResponseHead, Some(Duration::MAX));
  client.set_limit_for(now, ckey, Wait::Body, Some(Duration::MAX));
  client.set_limit_for(now, ckey, Wait::Write, Some(Duration::MAX));
  server.set_limit_for(now, skey, Wait::Body, Some(Duration::MAX));
  server.set_limit_for(now, skey, Wait::Write, Some(Duration::MAX));
  let _ = client.poll_timeout();
  let _ = server.poll_timeout();
  now += Duration::from_secs(10);
  client.handle_timeout(now);
  server.handle_timeout(now);
  let _ = pump_pair(&mut client, ca, &mut server, sa, now);
  assert_eq!(client.stage(cid), Stage::Open);
  assert_eq!(server.stage(sid), Stage::Open);

  // Body is still held back (continue_wait = Duration::MAX did not fire prematurely).
  let mut req_body = Vec::new();
  assert_eq!(
    server.read_body_into(now, skey, 64, &mut req_body).unwrap(),
    BodyRead::Wait
  );
  assert!(req_body.is_empty());

  // Server answers `100 Continue`, releasing the held request body automatically.
  server
    .inform(now, skey, &ResponseHead::new(StatusCode::CONTINUE))
    .unwrap();
  let _ = pump_pair(&mut client, ca, &mut server, sa, now);

  assert_eq!(
    server.read_body_into(now, skey, 64, &mut req_body).unwrap(),
    BodyRead::End
  );
  assert_eq!(req_body, b"hello");

  server
    .respond(
      now,
      skey,
      &ResponseHead::new(StatusCode::OK),
      BodyLength::Exact(4),
      false,
    )
    .unwrap();
  assert!(
    server
      .send(now, skey, Bytes::copy_from_slice(b"done"))
      .unwrap()
  );
  let _ = pump_pair(&mut client, ca, &mut server, sa, now);
  let resp = client.take_response(ckey).expect("final response");
  assert_eq!(resp.head().status(), StatusCode::OK);
  client.wait_longer(ckey, now);

  // Arm `drain = Duration::MAX` on both sides while the stream is still open, then finish cleanly.
  server.stop(now);
  client.shutdown(now, cid);
  let _ = client.poll_timeout();
  let _ = server.poll_timeout();
  now += Duration::from_secs(10);
  client.handle_timeout(now);
  server.handle_timeout(now);
  let _ = pump_pair(&mut client, ca, &mut server, sa, now);

  server.finish(now, skey, None).unwrap();
  let _ = pump_pair(&mut client, ca, &mut server, sa, now);
  let mut resp_body = Vec::new();
  assert_eq!(
    client
      .read_body_into(now, ckey, 64, &mut resp_body)
      .unwrap(),
    BodyRead::End
  );
  assert_eq!(resp_body, b"done");
  client.release(now, ckey);
  server.release(now, skey);
}
