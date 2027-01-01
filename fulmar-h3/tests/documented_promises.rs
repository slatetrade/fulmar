//! Integration tests covering documented public contracts of `fulmar-h3`.
#![cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]

use fulmar_tls::rustls::{
  ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
  crypto::{CryptoProvider, Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer, PrivateKeyDer},
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::sync::Arc;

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

mod engine_promises {
  use super::{default_provider, make_tls};
  use core::time::Duration;
  use fulmar_h3::{
    ClientOptions, Limits, ServerOptions,
    engine::{
      BodyRead, Client, ClientConfig, ConnId, Engine, Event, RecvMeta, RequestSettings, Server,
      ServerConfig, ShardId, Stage, StreamKey,
    },
  };
  use fulmar_proto::{
    BodyLength, Bytes, ErrorKind, Request, ResponseHead, RetryClass, StatusCode, Timeouts,
  };
  use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Instant,
  };

  fn pump_pair(
    client: &mut Engine<Client>,
    ca: SocketAddr,
    server: &mut Engine<Server>,
    sa: SocketAddr,
    now: Instant,
    local_ip_override: Option<IpAddr>,
  ) -> (Vec<Event>, Vec<Event>) {
    let mut c_events = Vec::new();
    let mut s_events = Vec::new();
    let mut buf = Vec::with_capacity(16_384);
    for _ in 0..32 {
      let mut moved = false;
      while let Some(tx) = client.poll_transmit(now, 1, &mut buf) {
        moved = true;
        let mut meta = RecvMeta::new(ca);
        if let Some(ip) = local_ip_override {
          meta = meta.with_local_ip(ip);
        }
        server.handle_datagrams(now, &meta, &buf[..tx.size()]);
      }
      while let Some(tx) = server.poll_transmit(now, 1, &mut buf) {
        moved = true;
        let mut meta = RecvMeta::new(sa);
        if let Some(ip) = local_ip_override {
          meta = meta.with_local_ip(ip);
        }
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
    local_ip_override: Option<IpAddr>,
  ) -> (ConnId, ConnId) {
    let cid = client.connect(now, sa, "localhost").unwrap();
    // Before handshake completes, `ConnView::tls` must return `None`.
    let view_pre = client.info(cid).expect("handshaking ConnView");
    assert_eq!(client.stage(cid), Stage::Handshake);
    assert!(view_pre.tls(false).is_none());
    assert!(view_pre.tls(true).is_none());

    let (ce, se) = pump_pair(client, ca, server, sa, now, local_ip_override);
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

  #[test]
  fn sub_millisecond_idle_timeout_is_refused_for_both_roles() {
    let (c_tls, s_tls) = make_tls(default_provider());
    for bad in [Duration::from_nanos(1), Duration::from_micros(999)] {
      let c_err = ClientConfig::new(
        ClientOptions::new(c_tls.clone()).with_timeouts(Timeouts::client().with_idle(Some(bad))),
      )
      .unwrap_err();
      assert_eq!(c_err.option(), "idle", "client idle {bad:?}");

      let s_err = ServerConfig::new(
        ServerOptions::new(s_tls.clone()).with_timeouts(Timeouts::server().with_idle(Some(bad))),
      )
      .unwrap_err();
      assert_eq!(s_err.option(), "idle", "server idle {bad:?}");
    }

    // 1 ms is the smallest legal non-zero QUIC idle timeout.
    let min_ok = Duration::from_millis(1);
    assert!(
      ClientConfig::new(
        ClientOptions::new(c_tls).with_timeouts(Timeouts::client().with_idle(Some(min_ok))),
      )
      .is_ok()
    );
    assert!(
      ServerConfig::new(
        ServerOptions::new(s_tls).with_timeouts(Timeouts::server().with_idle(Some(min_ok))),
      )
      .is_ok()
    );
  }

  #[test]
  fn client_engine_connect_enforces_capacity_and_validates_inputs() {
    let (c_tls, _) = make_tls(default_provider());
    let now = Instant::now();
    let sa = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));

    // Invalid server name and invalid remote address (port 0) return InvalidMessage / Unprocessed.
    let cfg_default = ClientConfig::new(ClientOptions::new(c_tls.clone())).unwrap();
    let mut eng = Engine::<Client>::new(cfg_default, false, now).unwrap();
    for bad_name in ["", "bad~host"] {
      let err = eng.connect(now, sa, bad_name).unwrap_err();
      assert_eq!(err.kind(), ErrorKind::InvalidMessage, "name {bad_name:?}");
      assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    }
    let bad_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    let err = eng.connect(now, bad_addr, "localhost").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);

    // `max_handshakes = 1` refuses a second simultaneous handshake with Connect / Unprocessed.
    let cfg_hs = ClientConfig::new(
      ClientOptions::new(c_tls.clone()).with_limits(
        Limits::client()
          .with_max_connections(4)
          .with_max_handshakes(1),
      ),
    )
    .unwrap();
    let mut eng_hs = Engine::<Client>::new(cfg_hs, false, now).unwrap();
    let _c1 = eng_hs.connect(now, sa, "localhost").unwrap();
    let err = eng_hs.connect(now, sa, "localhost").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);

    // `max_connections = 1` refuses a second connection even with higher `max_handshakes`.
    let cfg_conn = ClientConfig::new(
      ClientOptions::new(c_tls).with_limits(
        Limits::client()
          .with_max_connections(1)
          .with_max_handshakes(4),
      ),
    )
    .unwrap();
    let mut eng_conn = Engine::<Client>::new(cfg_conn, false, now).unwrap();
    let _c1 = eng_conn.connect(now, sa, "localhost").unwrap();
    let err = eng_conn.connect(now, sa, "localhost").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }

  #[test]
  fn conn_view_local_ip_tls_certs_recv_meta_stats_body_out_stop_accepting_and_stale_read() {
    let (c_tls, s_tls) = make_tls(default_provider());
    let now = Instant::now();
    let sa = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
    let ca1 = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_001));
    let ca2 = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_002));
    let observed_local_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

    let meta_raw = RecvMeta::new(ca1).with_local_ip(observed_local_ip);
    assert_eq!(meta_raw.local_ip(), Some(observed_local_ip));
    assert!(!meta_raw.is_forwarded());
    assert!(meta_raw.with_forwarded(true).is_forwarded());

    let c_cfg = ClientConfig::new(ClientOptions::new(c_tls)).unwrap();
    let s_cfg = ServerConfig::new(ServerOptions::new(s_tls)).unwrap();
    let mut client = Engine::<Client>::new(Arc::clone(&c_cfg), false, now).unwrap();
    let mut server = Engine::<Server>::new(s_cfg, ShardId::new(0), false, now).unwrap();
    assert!(!server.is_stopping());

    let (cid, sid) = handshake_pair(
      &mut client,
      ca1,
      &mut server,
      sa,
      now,
      Some(observed_local_ip),
    );

    // After `Event::Connected`: server `local_ip()` reports the `RecvMeta::with_local_ip` address
    // observed when the connection was accepted (client outbound `local_ip()` is `None`),
    // `tls(false)` omits certificates, and `tls(true)` includes the peer's DER certificate chain.
    let c_view = client.info(cid).expect("client view");
    assert_eq!(c_view.local_ip(), None);
    let tls_no_certs = c_view.tls(false).expect("client tls(false)");
    assert!(tls_no_certs.peer_certificates().is_empty());
    let tls_with_certs = c_view.tls(true).expect("client tls(true)");
    assert_eq!(tls_with_certs.peer_certificates().len(), 1);

    let s_view = server.info(sid).expect("server view");
    assert_eq!(s_view.local_ip(), Some(observed_local_ip));
    assert!(s_view.tls(false).is_some());

    // `stop_accepting()` flips `is_stopping()` to `true`, refuses a new client attempt,
    // and lets the existing connection continue exchanging requests and bodies normally.
    server.stop_accepting();
    assert!(server.is_stopping());

    let mut client2 = Engine::<Client>::new(c_cfg, false, now).unwrap();
    let cid2 = client2.connect(now, sa, "localhost").unwrap();
    let (mut c2_ev, _) = pump_pair(&mut client2, ca2, &mut server, sa, now, None);
    for _ in 0..10 {
      if c2_ev.iter().any(|e| matches!(e, Event::Closed(..))) {
        break;
      }
      if let Some(next) = client2.poll_timeout() {
        client2.handle_timeout(next);
      }
      while let Some(ev) = client2.poll_event() {
        c2_ev.push(ev);
      }
    }
    assert!(
      c2_ev.iter().any(
        |e| matches!(e, Event::Closed(id, err) if *id == cid2 && err.kind() == ErrorKind::Connect)
      ),
      "new attempt behind stop_accepting must be refused"
    );

    // Existing connection sends a POST body and receives a response body; verify `Stats::body_out()`.
    let req_head = Request::post("https://localhost/body")
      .unwrap()
      .into_parts()
      .0;
    let req_body = b"client-payload-17";
    let resp_body = b"server-response-payload-24";
    let ckey: StreamKey = client
      .request(
        now,
        cid,
        req_head,
        BodyLength::Exact(req_body.len() as u64),
        false,
        RequestSettings::default(),
      )
      .unwrap();
    assert!(
      client
        .send(now, ckey, Bytes::copy_from_slice(req_body))
        .unwrap()
    );
    client.finish(now, ckey, None).unwrap();

    let (_, se) = pump_pair(&mut client, ca1, &mut server, sa, now, None);
    assert_eq!(client.stats().body_out(), req_body.len() as u64);
    let skey = se
      .iter()
      .find_map(|e| match e {
        Event::Head(k) => Some(*k),
        _ => None,
      })
      .expect("server must receive request on existing connection while stopping");
    let _in_req = server.take_request(skey).expect("take_request");
    let mut got_req = Vec::new();
    assert_eq!(
      server
        .read_body_into(now, skey, 1024, &mut got_req)
        .unwrap(),
      BodyRead::End
    );
    assert_eq!(got_req, req_body);

    server
      .respond(
        now,
        skey,
        &ResponseHead::new(StatusCode::OK),
        BodyLength::Exact(resp_body.len() as u64),
        false,
      )
      .unwrap();
    assert!(
      server
        .send(now, skey, Bytes::copy_from_slice(resp_body))
        .unwrap()
    );
    server.finish(now, skey, None).unwrap();

    let (ce, _) = pump_pair(&mut client, ca1, &mut server, sa, now, None);
    assert_eq!(server.stats().body_out(), resp_body.len() as u64);
    assert!(ce.iter().any(|e| matches!(e, Event::Head(k) if *k == ckey)));
    let _in_resp = client.take_response(ckey).expect("take_response");
    let mut got_resp = Vec::new();
    assert_eq!(
      client
        .read_body_into(now, ckey, 1024, &mut got_resp)
        .unwrap(),
      BodyRead::End
    );
    assert_eq!(got_resp, resp_body);

    // Releasing keys makes them stale: `read_body` and `read_body_into` must return `ErrorKind::Closed`.
    client.release(now, ckey);
    server.release(now, skey);
    let mut chunks = VecDeque::new();
    let err_chunks = client.read_body(now, ckey, 64, &mut chunks).unwrap_err();
    assert_eq!(err_chunks.kind(), ErrorKind::Closed);
    let mut vec_buf = Vec::new();
    let err_into = client
      .read_body_into(now, ckey, 64, &mut vec_buf)
      .unwrap_err();
    assert_eq!(err_into.kind(), ErrorKind::Closed);
    let err_srv = server
      .read_body_into(now, skey, 64, &mut vec_buf)
      .unwrap_err();
    assert_eq!(err_srv.kind(), ErrorKind::Closed);
  }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
mod driver_promises {
  use super::{default_provider, make_tls};
  use core::{future::Future, pin::Pin, time::Duration};
  use fulmar_h3::{
    ClientConnection, ClientOptions, Connecting, EndpointHandle, ServerEndpoint, ServerOptions,
    Switch, Udp,
    engine::{ClientConfig, Code},
  };
  use fulmar_proto::{ErrorKind, Phase, Request, Response, StatusCode, Wait};
  use futures_util::{AsyncReadExt, AsyncWriteExt};
  use std::{
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::Arc,
  };

  pub(crate) trait TestRuntime: Send + Sync + 'static {
    type Udp: Udp;
    #[cfg(feature = "websocket")]
    type Runtime: agnostic_lite::RuntimeLite;
    type Join<T: Send + 'static>: Future<Output = T> + Send + 'static;

    fn block_on<F: Future>(fut: F) -> F::Output;
    fn spawn<F>(fut: F) -> Self::Join<F::Output>
    where
      F: Future + Send + 'static,
      F::Output: Send + 'static;
    fn spawn_detached<F>(fut: F)
    where
      F: Future<Output = ()> + Send + 'static;
    fn sleep(dur: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>>;
    fn timeout<'a, F>(
      dur: Duration,
      fut: F,
    ) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send + 'a>>
    where
      F: Future + Send + 'a,
      F::Output: Send + 'a;
  }

  #[cfg(feature = "tokio")]
  pub(crate) struct TokioJoin<T>(tokio::task::JoinHandle<T>);

  #[cfg(feature = "tokio")]
  impl<T> Future for TokioJoin<T> {
    type Output = T;

    fn poll(
      mut self: Pin<&mut Self>,
      cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
      Pin::new(&mut self.0).poll(cx).map(Result::unwrap)
    }
  }

  #[cfg(feature = "tokio")]
  pub(crate) enum TokioRt {}

  #[cfg(feature = "tokio")]
  impl TestRuntime for TokioRt {
    type Udp = fulmar_h3::tokio::TokioUdp;
    #[cfg(feature = "websocket")]
    type Runtime = agnostic_lite::tokio::TokioRuntime;
    type Join<T: Send + 'static> = TokioJoin<T>;

    fn block_on<F: Future>(fut: F) -> F::Output {
      tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
    }

    fn spawn<F>(fut: F) -> Self::Join<F::Output>
    where
      F: Future + Send + 'static,
      F::Output: Send + 'static,
    {
      TokioJoin(tokio::spawn(fut))
    }

    fn spawn_detached<F>(fut: F)
    where
      F: Future<Output = ()> + Send + 'static,
    {
      drop(tokio::spawn(fut));
    }

    fn sleep(dur: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
      Box::pin(tokio::time::sleep(dur))
    }

    fn timeout<'a, F>(
      dur: Duration,
      fut: F,
    ) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send + 'a>>
    where
      F: Future + Send + 'a,
      F::Output: Send + 'a,
    {
      Box::pin(async move { tokio::time::timeout(dur, fut).await.ok() })
    }
  }

  #[cfg(feature = "smol")]
  pub(crate) enum SmolRt {}

  #[cfg(feature = "smol")]
  impl TestRuntime for SmolRt {
    type Udp = fulmar_h3::smol::SmolUdp;
    #[cfg(feature = "websocket")]
    type Runtime = agnostic_lite::smol::SmolRuntime;
    type Join<T: Send + 'static> = smol::Task<T>;

    fn block_on<F: Future>(fut: F) -> F::Output {
      smol::block_on(fut)
    }

    fn spawn<F>(fut: F) -> Self::Join<F::Output>
    where
      F: Future + Send + 'static,
      F::Output: Send + 'static,
    {
      smol::spawn(fut)
    }

    fn spawn_detached<F>(fut: F)
    where
      F: Future<Output = ()> + Send + 'static,
    {
      smol::spawn(fut).detach();
    }

    fn sleep(dur: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
      Box::pin(async move {
        smol::Timer::after(dur).await;
      })
    }

    fn timeout<'a, F>(
      dur: Duration,
      fut: F,
    ) -> Pin<Box<dyn Future<Output = Option<F::Output>> + Send + 'a>>
    where
      F: Future + Send + 'a,
      F::Output: Send + 'a,
    {
      Box::pin(async move {
        smol::future::or(async move { Some(fut.await) }, async move {
          smol::Timer::after(dur).await;
          None
        })
        .await
      })
    }
  }

  pub(crate) async fn connect_client<R: TestRuntime>(
    addr: SocketAddr,
    c_tls: Arc<fulmar_tls::rustls::ClientConfig>,
  ) -> (ClientConnection, R::Join<Result<(), fulmar_proto::Error>>) {
    let cfg = ClientConfig::new(ClientOptions::new(c_tls)).unwrap();
    let (conn, drv) = R::timeout(
      Duration::from_secs(10),
      Connecting::<R::Udp>::new(addr, "localhost", cfg),
    )
    .await
    .expect("connect timeout")
    .expect("connect");
    let drv_task = R::spawn(drv);
    (conn, drv_task)
  }

  pub(crate) fn bind_server<R: TestRuntime>(
    s_tls: Arc<fulmar_tls::rustls::ServerConfig>,
    extended_connect: bool,
  ) -> (ServerEndpoint, EndpointHandle, SocketAddr, R::Join<()>) {
    let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let opts = ServerOptions::new(s_tls).with_extended_connect(extended_connect);
    let (ep, mut drivers) = ServerEndpoint::new::<R::Udp>(vec![sock], opts).unwrap();
    let handle = ep.handle();
    let addr = ep.local_addr();
    let drv = drivers.pop().unwrap();
    let drv_task = R::spawn(drv);
    (ep, handle, addr, drv_task)
  }

  async fn run_driver_contracts<R: TestRuntime>() {
    let (c_tls, s_tls) = make_tls(default_provider());
    let (mut ep, handle, addr, drv_task) = bind_server::<R>(s_tls, true);

    let srv_task = R::spawn(async move {
      while let Some(mut conn) = ep.accept().await {
        R::spawn_detached(async move {
          while let Ok(Some(mut ex)) = conn.next_request().await {
            R::spawn_detached(async move {
              // Exercise `Exchange::request_mut` before `into_parts()` and verify
              // `Exchange::set_limit_for(Wait::ResponseHead, ...)` is a no-op on the server.
              let path = ex.request().head().path().to_owned();
              if path == "/mut-and-noop-limit" {
                ex.request_mut()
                  .head_mut()
                  .fields_mut()
                  .append("x-mutated", "yes")
                  .unwrap();
                ex.set_limit_for(Wait::ResponseHead, Some(Duration::from_millis(1)));
                let (req, resp) = ex.into_parts();
                assert_eq!(
                  req.head().fields().get("x-mutated"),
                  Some(b"yes".as_slice())
                );
                R::sleep(Duration::from_millis(40)).await;
                let _ = resp
                  .respond(Response::new(StatusCode::OK).with_body("mut-ok"))
                  .await;
                return;
              }
              let (_req, resp) = ex.into_parts();
              match path.as_str() {
                "/slow" => {
                  R::sleep(Duration::from_millis(180)).await;
                  let _ = resp
                    .respond(Response::new(StatusCode::OK).with_body("slow-ok"))
                    .await;
                }
                "/early-data" => {
                  let _ = resp
                    .respond(Response::new(StatusCode::OK).with_body("early-ok"))
                    .await;
                }
                "/upgrade-cl" => {
                  // Supply `content-length` on a 2xx upgrade response; wire response must omit it.
                  let mut r = Response::new(StatusCode::OK);
                  r.head_mut()
                    .fields_mut()
                    .append("content-length", "42")
                    .unwrap();
                  let mut tun = resp.upgrade(r.map_body(|_| ())).await.unwrap();
                  let mut buf = [0u8; 16];
                  let n = tun.read(&mut buf).await.unwrap();
                  tun.write_all(&buf[..n]).await.unwrap();
                  tun.close().await.unwrap();
                }
                "/reset-buffered" => {
                  let mut tun = resp
                    .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
                    .await
                    .unwrap();
                  // Wait until the client has observed `Switch::Switched` and sent a byte.
                  let mut go = [0u8; 1];
                  tun.read_exact(&mut go).await.unwrap();
                  // Buffer < 16 KiB without flushing, then reset with a custom error code.
                  tun.write_all(b"must-be-discarded").await.unwrap();
                  tun.reset(Code::CONNECT_ERROR);
                }
                _ => {
                  let _ = resp.respond(Response::new(StatusCode::NOT_FOUND)).await;
                }
              }
            });
          }
        });
      }
    });

    let (cli, cli_drv) = connect_client::<R>(addr, c_tls).await;

    // 1. `send_request` honors `Request::with_total_timeout`.
    let req_timeout = Request::get("https://localhost/slow")
      .unwrap()
      .with_total_timeout(Duration::from_millis(40));
    let err = R::timeout(Duration::from_secs(10), cli.send_request(req_timeout))
      .await
      .expect("outer timeout")
      .expect_err("total_timeout must expire");
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));

    // 2. `send_request_until(req, None)` disables the total deadline and ignores `total_timeout`.
    let req_override = Request::get("https://localhost/slow")
      .unwrap()
      .with_total_timeout(Duration::from_millis(40));
    let resp = R::timeout(
      Duration::from_secs(10),
      cli.send_request_until(req_override, None),
    )
    .await
    .expect("outer timeout")
    .expect("send_request_until(_, None) must ignore request total_timeout");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      R::timeout(Duration::from_secs(5), resp.into_body().collect(64))
        .await
        .unwrap()
        .unwrap(),
      b"slow-ok"
    );

    // 3. `Exchange::request_mut` and `Exchange::set_limit_for(Wait::ResponseHead, ...)` no-op.
    let resp = R::timeout(
      Duration::from_secs(10),
      cli.send_request(Request::get("https://localhost/mut-and-noop-limit").unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"mut-ok");

    // 4. `Request::with_early_data(true)` has no effect and completes cleanly.
    let resp = R::timeout(
      Duration::from_secs(10),
      cli.send_request(
        Request::get("https://localhost/early-data")
          .unwrap()
          .with_early_data(true),
      ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"early-ok");

    // 5. `Responder::upgrade` response carries no `content-length` on the wire.
    let Switch::Switched(head, mut tun) = R::timeout(
      Duration::from_secs(10),
      cli.open_tunnel(
        Request::get("https://localhost/upgrade-cl")
          .unwrap()
          .with_upgrade("custom")
          .unwrap(),
      ),
    )
    .await
    .unwrap()
    .unwrap() else {
      panic!("expected Switched");
    };
    assert_eq!(head.status(), StatusCode::OK);
    assert!(
      head.fields().get("content-length").is_none(),
      "2xx CONNECT upgrade response must carry no content-length"
    );
    tun.write_all(b"ping").await.unwrap();
    tun.close().await.unwrap();
    let mut echoed = Vec::new();
    tun.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"ping");
    drop(tun);

    // 6. `Tunnel::reset` discards unflushed (< 16 KiB) buffered bytes.
    let Switch::Switched(_, mut tun_reset) = R::timeout(
      Duration::from_secs(10),
      cli.open_tunnel(
        Request::get("https://localhost/reset-buffered")
          .unwrap()
          .with_upgrade("custom")
          .unwrap(),
      ),
    )
    .await
    .unwrap()
    .unwrap() else {
      panic!("expected Switched");
    };
    tun_reset.write_all(b"g").await.unwrap();
    tun_reset.flush().await.unwrap();
    let mut got_after_reset = Vec::new();
    let read_res = R::timeout(
      Duration::from_secs(5),
      tun_reset.read_to_end(&mut got_after_reset),
    )
    .await
    .expect("tunnel reset read timeout");
    assert!(read_res.is_err(), "peer Tunnel::reset must error reader");
    assert!(
      got_after_reset.is_empty(),
      "unflushed buffered bytes must be discarded on Tunnel::reset, got {got_after_reset:?}"
    );
    drop(tun_reset);

    cli.shutdown();
    drop(cli);
    R::timeout(Duration::from_secs(10), cli_drv)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(
      R::timeout(
        Duration::from_secs(10),
        handle.shutdown(Some(Duration::from_secs(5)))
      )
      .await
      .unwrap(),
      0
    );
    R::timeout(Duration::from_secs(10), srv_task).await.unwrap();
    R::timeout(Duration::from_secs(10), drv_task).await.unwrap();
  }

  async fn run_shutdown_drop_and_zero_timeout<R: TestRuntime>() {
    // Part A: dropping `EndpointHandle::shutdown` after its first poll lets shutdown continue.
    {
      let (c_tls, s_tls) = make_tls(default_provider());
      let (mut ep, handle, addr, drv_task) = bind_server::<R>(s_tls, false);
      let srv_task = R::spawn(async move {
        while let Some(mut conn) = ep.accept().await {
          R::spawn_detached(async move {
            while let Ok(Some(ex)) = conn.next_request().await {
              let (_req, resp) = ex.into_parts();
              R::spawn_detached(async move {
                R::sleep(Duration::from_millis(80)).await;
                let _ = resp
                  .respond(Response::new(StatusCode::OK).with_body("done"))
                  .await;
              });
            }
          });
        }
      });

      let (cli, cli_drv) = connect_client::<R>(addr, c_tls).await;
      let req_task = R::spawn({
        let c = cli.clone();
        async move {
          c.send_request(Request::get("https://localhost/hold").unwrap())
            .await
        }
      });
      R::sleep(Duration::from_millis(20)).await;

      // Begin shutdown with a single poll, then drop the future immediately while request is live.
      {
        use core::task::{Context, Poll, Waker};
        let mut fut = std::pin::pin!(handle.shutdown(Some(Duration::from_secs(5))));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
      }

      let resp = R::timeout(Duration::from_secs(10), req_task)
        .await
        .unwrap()
        .unwrap();
      assert_eq!(resp.status(), StatusCode::OK);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), b"done");

      drop(cli);
      let _ = R::timeout(Duration::from_secs(10), cli_drv).await.unwrap();
      // Server driver must complete on its own even though the shutdown future was dropped.
      R::timeout(Duration::from_secs(10), drv_task)
        .await
        .expect("dropped shutdown must still complete server driver");
      R::timeout(Duration::from_secs(10), srv_task).await.unwrap();
    }

    // Part B: `shutdown(Some(Duration::ZERO))` ends immediately and reports the cut-off count.
    {
      let (c_tls, s_tls) = make_tls(default_provider());
      let (mut ep, handle, addr, drv_task) = bind_server::<R>(s_tls, false);
      let (held_tx, held_rx) = std::sync::mpsc::channel();
      let srv_task = R::spawn(async move {
        while let Some(mut conn) = ep.accept().await {
          let tx = held_tx.clone();
          R::spawn_detached(async move {
            while let Ok(Some(ex)) = conn.next_request().await {
              let _ = tx.send(ex);
            }
          });
        }
      });

      let (cli, cli_drv) = connect_client::<R>(addr, c_tls).await;
      let req_task = R::spawn({
        let c = cli.clone();
        async move {
          c.send_request(Request::get("https://localhost/hold").unwrap())
            .await
        }
      });
      // Wait until the server actually holds the exchange.
      let mut got_ex = false;
      for _ in 0..200 {
        if let Ok(ex) = held_rx.try_recv() {
          got_ex = true;
          let left = R::timeout(
            Duration::from_secs(5),
            handle.shutdown(Some(Duration::ZERO)),
          )
          .await
          .expect("zero-timeout shutdown must resolve promptly");
          assert_eq!(left, 1, "one held connection must be reported cut off");
          drop(ex);
          break;
        }
        R::sleep(Duration::from_millis(5)).await;
      }
      assert!(got_ex, "server never received held exchange");
      let _ = R::timeout(Duration::from_secs(5), req_task).await;
      drop(cli);
      let _ = R::timeout(Duration::from_secs(5), cli_drv).await;
      R::timeout(Duration::from_secs(5), drv_task).await.unwrap();
      R::timeout(Duration::from_secs(5), srv_task).await.unwrap();
    }
  }

  #[test]
  fn driver_contracts_both_runtimes() {
    #[cfg(feature = "tokio")]
    TokioRt::block_on(run_driver_contracts::<TokioRt>());
    #[cfg(feature = "smol")]
    SmolRt::block_on(run_driver_contracts::<SmolRt>());
  }

  #[test]
  fn shutdown_drop_and_zero_timeout_both_runtimes() {
    #[cfg(feature = "tokio")]
    TokioRt::block_on(run_shutdown_drop_and_zero_timeout::<TokioRt>());
    #[cfg(feature = "smol")]
    SmolRt::block_on(run_shutdown_drop_and_zero_timeout::<SmolRt>());
  }
}

#[cfg(all(feature = "websocket", any(feature = "tokio", feature = "smol")))]
mod websocket_promises {
  use super::{
    default_provider,
    driver_promises::{TestRuntime, bind_server, connect_client},
    make_tls,
  };
  use core::time::Duration;
  use fulmar_h3::Switch;
  use fulmar_proto::{ErrorKind, Request, Response, RetryClass, StatusCode};
  use fulmar_reactor::{AcceptOptions, ClientOptions as WsClientOptions};

  async fn run_websocket_error_contracts<R: TestRuntime>() {
    let (c_tls, s_tls) = make_tls(default_provider());
    let (mut ep, handle, addr, drv_task) = bind_server::<R>(s_tls, true);

    let srv_task = R::spawn(async move {
      while let Some(mut conn) = ep.accept().await {
        R::spawn_detached(async move {
          while let Ok(Some(ex)) = conn.next_request().await {
            R::spawn_detached(async move {
              let (req, resp) = ex.into_parts();
              match req.head().path() {
                "/refuse-403" => {
                  let r = Response::new(StatusCode::FORBIDDEN)
                    .with_field("x-ws-why", "forbidden")
                    .unwrap()
                    .with_body("nope");
                  let _ = resp.respond(r).await;
                }
                "/bad-accept-extras" => {
                  let bad_opts = AcceptOptions::new().with_extra_header("connection", "upgrade");
                  let err = resp
                    .into_websocket::<R::Runtime>(bad_opts)
                    .await
                    .expect_err("forbidden AcceptOptions extra header must fail");
                  assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
                  let suggested = err.suggested_response();
                  assert_eq!(suggested.status(), StatusCode::BAD_REQUEST);
                  let back = err
                    .into_responder()
                    .expect("responder must be returned on invalid AcceptOptions");
                  let _ = back.respond(suggested).await;
                }
                "/get-not-connect" | "/missing-version" => {
                  let err = resp
                    .into_websocket::<R::Runtime>(AcceptOptions::new())
                    .await
                    .expect_err("invalid WebSocket offer must fail");
                  assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
                  let suggested = err.suggested_response();
                  let back = err
                    .into_responder()
                    .expect("responder must be returned on invalid offer");
                  let _ = back.respond(suggested).await;
                }
                _ => {
                  // Plain CONNECT has empty path.
                  let err = resp
                    .into_websocket::<R::Runtime>(AcceptOptions::new())
                    .await
                    .expect_err("plain CONNECT without :protocol must fail");
                  assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
                  let suggested = err.suggested_response();
                  assert_eq!(suggested.status(), StatusCode::BAD_REQUEST);
                  let back = err
                    .into_responder()
                    .expect("responder must be returned on plain CONNECT");
                  let _ = back.respond(suggested).await;
                }
              }
            });
          }
        });
      }
    });

    let (cli, cli_drv) = connect_client::<R>(addr, c_tls).await;

    // 1. `connect_websocket` rejects malformed URI and forbidden extra header pre-send.
    let err_uri = cli
      .connect_websocket::<R::Runtime>("not a uri", WsClientOptions::new())
      .await
      .expect_err("malformed URI");
    assert_eq!(err_uri.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err_uri.error().retry_class(), RetryClass::Unprocessed);

    let err_extra = cli
      .connect_websocket::<R::Runtime>(
        "wss://localhost/refuse-403",
        WsClientOptions::new().with_extra_header("connection", "upgrade"),
      )
      .await
      .expect_err("forbidden extra header");
    assert_eq!(err_extra.error().kind(), ErrorKind::InvalidMessage);
    assert_eq!(err_extra.error().retry_class(), RetryClass::Unprocessed);

    // 2. `connect_websocket` against non-2xx server refusal -> Protocol carrying response head.
    let err_403 = R::timeout(
      Duration::from_secs(10),
      cli.connect_websocket::<R::Runtime>("wss://localhost/refuse-403", WsClientOptions::new()),
    )
    .await
    .unwrap()
    .expect_err("403 refusal must fail with Protocol");
    assert_eq!(err_403.error().kind(), ErrorKind::Protocol);
    assert_eq!(err_403.error().retry_class(), RetryClass::Unknown);
    let head = err_403.error().head().expect("must carry refusal head");
    assert_eq!(head.status(), StatusCode::FORBIDDEN);
    assert_eq!(head.fields().get("x-ws-why"), Some(b"forbidden".as_slice()));

    // 3. `into_websocket` on GET -> returns responder -> 400 Bad Request.
    let r_get = R::timeout(
      Duration::from_secs(10),
      cli.send_request(Request::get("https://localhost/get-not-connect").unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(r_get.status(), StatusCode::BAD_REQUEST);

    // 4. `into_websocket` on plain CONNECT -> returns responder -> ProxyRefused(400).
    let err_plain = R::timeout(
      Duration::from_secs(10),
      cli.connect_to("target.example:443", fulmar_proto::Fields::new()),
    )
    .await
    .unwrap()
    .expect_err("plain CONNECT refused with 400");
    assert_eq!(err_plain.kind(), ErrorKind::ProxyRefused);
    assert_eq!(err_plain.head().unwrap().status(), StatusCode::BAD_REQUEST);

    // 5. `into_websocket` with invalid server `AcceptOptions` extra header -> returns responder -> 400.
    let Switch::Refused(r_bad_opt) = R::timeout(
      Duration::from_secs(10),
      cli.open_tunnel(
        Request::get("https://localhost/bad-accept-extras")
          .unwrap()
          .with_upgrade("websocket")
          .unwrap()
          .with_field("sec-websocket-version", "13")
          .unwrap(),
      ),
    )
    .await
    .unwrap()
    .unwrap() else {
      panic!("expected Refused 400");
    };
    assert_eq!(r_bad_opt.status(), StatusCode::BAD_REQUEST);

    // 6. `into_websocket` with missing `sec-websocket-version` -> 400 + `sec-websocket-version: 13`.
    let Switch::Refused(r_missing_ver) = R::timeout(
      Duration::from_secs(10),
      cli.open_tunnel(
        Request::get("https://localhost/missing-version")
          .unwrap()
          .with_upgrade("websocket")
          .unwrap(),
      ),
    )
    .await
    .unwrap()
    .unwrap() else {
      panic!("expected Refused 400");
    };
    assert_eq!(r_missing_ver.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
      r_missing_ver.head().fields().get("sec-websocket-version"),
      Some(b"13".as_slice())
    );

    cli.shutdown();
    drop(cli);
    R::timeout(Duration::from_secs(10), cli_drv)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(
      R::timeout(
        Duration::from_secs(10),
        handle.shutdown(Some(Duration::from_secs(5)))
      )
      .await
      .unwrap(),
      0
    );
    R::timeout(Duration::from_secs(10), srv_task).await.unwrap();
    R::timeout(Duration::from_secs(10), drv_task).await.unwrap();
  }

  #[test]
  fn websocket_error_contracts_both_runtimes() {
    #[cfg(feature = "tokio")]
    super::driver_promises::TokioRt::block_on(run_websocket_error_contracts::<
      super::driver_promises::TokioRt,
    >());
    #[cfg(feature = "smol")]
    super::driver_promises::SmolRt::block_on(run_websocket_error_contracts::<
      super::driver_promises::SmolRt,
    >());
  }
}
