//! Interoperability tests for HTTP/3 tunnels (plain `CONNECT` and RFC 9220 Extended `CONNECT`)
//! between `fulmar-h3` and the independent `h3` + `quinn` stack over real loopback UDP sockets.

use bytes::Buf;
use core::{future::poll_fn, pin::Pin, task::Poll, time::Duration};
use fulmar_h3::{
  ClientOptions, Limits, ServerEndpoint, ServerOptions, Switch, Tunnel,
  engine::ClientConfig,
  tokio::{Connecting, TokioUdp},
};
use fulmar_proto::{Fields, Method, Request, Response, StatusCode, Timeouts};
use fulmar_tls::rustls::{
  ClientConfig as Rustls24ClientConfig, RootCertStore as RootCertStore24,
  ServerConfig as Rustls24ServerConfig,
  crypto::{Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer as CertDer24, PrivateKeyDer as KeyDer24},
};
use futures_util::{AsyncRead, AsyncWrite};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  net::{Ipv4Addr, SocketAddr},
  sync::Arc,
};

const ONE_MB: usize = 1024 * 1024;

fn pattern(seed: u8, len: usize) -> Vec<u8> {
  (0..len)
    .map(|i| seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 7)) as u8))
    .collect()
}

/// Drives a `fulmar_h3::Tunnel` full-duplex: writes all of `tx` and cleanly closes our write half
/// while simultaneously reading until peer EOF and checking against `expected_rx`.
async fn drive_fulmar_tunnel(mut tunnel: Tunnel, tx: Vec<u8>, expected_rx: Vec<u8>) {
  let mut tx_off = 0usize;
  let mut tx_flushed = false;
  let mut tx_closed = false;
  let mut rx_eof = false;
  let mut rx_got = Vec::with_capacity(expected_rx.len());
  let mut buf = vec![0u8; 32 * 1024];

  poll_fn(|cx| {
    loop {
      let mut progressed = false;

      if !rx_eof {
        match Pin::new(&mut tunnel).poll_read(cx, &mut buf) {
          Poll::Ready(Ok(0)) => {
            rx_eof = true;
            progressed = true;
          }
          Poll::Ready(Ok(n)) => {
            rx_got.extend_from_slice(&buf[..n]);
            progressed = true;
          }
          Poll::Ready(Err(err)) => panic!("fulmar tunnel read failed: {err}"),
          Poll::Pending => {}
        }
      }

      if !tx_closed {
        if tx_off < tx.len() {
          let end = (tx_off + 32 * 1024).min(tx.len());
          match Pin::new(&mut tunnel).poll_write(cx, &tx[tx_off..end]) {
            Poll::Ready(Ok(0)) => panic!("fulmar tunnel wrote 0 bytes"),
            Poll::Ready(Ok(n)) => {
              tx_off += n;
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("fulmar tunnel write failed: {err}"),
            Poll::Pending => {}
          }
        } else if !tx_flushed {
          match Pin::new(&mut tunnel).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
              tx_flushed = true;
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("fulmar tunnel flush failed: {err}"),
            Poll::Pending => {}
          }
        } else {
          match Pin::new(&mut tunnel).poll_close(cx) {
            Poll::Ready(Ok(())) => {
              tx_closed = true;
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("fulmar tunnel close failed: {err}"),
            Poll::Pending => {}
          }
        }
      }

      if rx_eof && tx_closed {
        return Poll::Ready(());
      }
      if !progressed {
        return Poll::Pending;
      }
    }
  })
  .await;

  assert_eq!(rx_got.len(), expected_rx.len());
  assert_eq!(rx_got, expected_rx);
}

struct OracleCerts {
  fulmar_client: Arc<Rustls24ClientConfig>,
  fulmar_server: Arc<Rustls24ServerConfig>,
  quinn_server: quinn::ServerConfig,
  quinn_client: quinn::ClientConfig,
}

fn make_certs() -> OracleCerts {
  let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

  let mut leaf_params = CertificateParams::new(["localhost".to_owned()]).unwrap();
  leaf_params.not_after = rcgen::date_time_ymd(4_000, 1, 1);
  let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
  let leaf_cert = leaf_params.signed_by(&leaf_key, &ca).unwrap();

  let mut provider24 = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER.clone();
  provider24
    .kx_groups
    .to_mut()
    .retain(|g| g.name() == NamedGroup::X25519);
  let provider24 = Arc::new(provider24);

  // fulmar client TLS (rustls 0.24).
  let mut roots24 = RootCertStore24::empty();
  roots24
    .add(CertDer24::from(ca.der().as_ref().to_vec()))
    .unwrap();
  let mut fulmar_client = Rustls24ClientConfig::builder(provider24.clone())
    .with_root_certificates(Arc::new(roots24))
    .with_no_client_auth()
    .unwrap();
  fulmar_client.alpn_protocols = vec![ApplicationProtocol::Http3];

  // fulmar server TLS (rustls 0.24).
  let identity24 = Arc::new(
    Identity::from_cert_chain(vec![CertDer24::from(leaf_cert.der().as_ref().to_vec())]).unwrap(),
  );
  let mut fulmar_server = Rustls24ServerConfig::builder(provider24)
    .with_no_client_auth()
    .with_single_cert(identity24, KeyDer24::Pkcs8(leaf_key.serialize_der().into()))
    .unwrap();
  fulmar_server.alpn_protocols = vec![ApplicationProtocol::Http3];

  // quinn server TLS (rustls 0.23).
  let cert_chain = vec![quinn::rustls::pki_types::CertificateDer::from(
    leaf_cert.der().as_ref().to_vec(),
  )];
  let key_der = quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
  let mut quinn_server_tls = quinn::rustls::ServerConfig::builder_with_provider(Arc::new(
    quinn::rustls::crypto::aws_lc_rs::default_provider(),
  ))
  .with_protocol_versions(&[&quinn::rustls::version::TLS13])
  .unwrap()
  .with_no_client_auth()
  .with_single_cert(cert_chain, key_der)
  .unwrap();
  quinn_server_tls.alpn_protocols = vec![b"h3".to_vec()];
  let quic_server_crypto =
    quinn::crypto::rustls::QuicServerConfig::try_from(quinn_server_tls).unwrap();
  let mut quinn_server = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));
  let mut transport = quinn::TransportConfig::default();
  transport.max_concurrent_bidi_streams(100u32.into());
  quinn_server.transport_config(Arc::new(transport));

  // quinn client TLS (rustls 0.23).
  let mut roots23 = quinn::rustls::RootCertStore::empty();
  roots23
    .add(quinn::rustls::pki_types::CertificateDer::from(
      ca.der().as_ref().to_vec(),
    ))
    .unwrap();
  let mut quinn_client_tls = quinn::rustls::ClientConfig::builder_with_provider(Arc::new(
    quinn::rustls::crypto::aws_lc_rs::default_provider(),
  ))
  .with_protocol_versions(&[&quinn::rustls::version::TLS13])
  .unwrap()
  .with_root_certificates(roots23)
  .with_no_client_auth();
  quinn_client_tls.alpn_protocols = vec![b"h3".to_vec()];
  let quic_client_crypto =
    quinn::crypto::rustls::QuicClientConfig::try_from(quinn_client_tls).unwrap();
  let quinn_client = quinn::ClientConfig::new(Arc::new(quic_client_crypto));

  OracleCerts {
    fulmar_client: Arc::new(fulmar_client),
    fulmar_server: Arc::new(fulmar_server),
    quinn_server,
    quinn_client,
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tunnels_through_another_stack() {
  let certs = make_certs();

  // Part A: fulmar-h3 client (`open_tunnel` with `connect-udp` and `connect_to`) against h3 0.0.8
  // server with extended CONNECT enabled.
  {
    let endpoint = quinn::Endpoint::server(
      certs.quinn_server.clone(),
      SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .unwrap();
    let server_addr = endpoint.local_addr().unwrap();

    let server_task = tokio::spawn({
      let ep = endpoint.clone();
      async move {
        let Some(incoming) = ep.accept().await else {
          return;
        };
        let qconn = incoming.await.unwrap();
        let mut h3_conn: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
          h3::server::builder()
            .enable_extended_connect(true)
            .build(h3_quinn::Connection::new(qconn))
            .await
            .unwrap();

        while let Ok(Some(resolver)) = h3_conn.accept().await {
          tokio::spawn(async move {
            let (req, mut stream) = resolver.resolve_request().await.unwrap();
            assert_eq!(req.method(), http::Method::CONNECT);
            let proto = req.extensions().get::<h3::ext::Protocol>().copied();
            let (rx_seed, tx_seed) = match proto {
              Some(h3::ext::Protocol::CONNECT_UDP) => (0x11u8, 0x22u8),
              None => {
                assert_eq!(
                  req.uri().authority().map(|a| a.as_str()),
                  Some("target.example:443")
                );
                (0x33u8, 0x44u8)
              }
              other => panic!("unexpected :protocol {other:?}"),
            };

            let resp = http::Response::builder()
              .status(http::StatusCode::OK)
              .body(())
              .unwrap();
            stream.send_response(resp).await.unwrap();

            let (mut send, mut recv) = stream.split();
            let rx_task = tokio::spawn(async move {
              let mut got = Vec::with_capacity(ONE_MB);
              while let Some(mut chunk) = recv.recv_data().await.unwrap() {
                while chunk.has_remaining() {
                  let s = chunk.chunk();
                  got.extend_from_slice(s);
                  let n = s.len();
                  chunk.advance(n);
                }
              }
              got
            });

            let payload = pattern(tx_seed, ONE_MB);
            for piece in payload.chunks(32 * 1024) {
              send
                .send_data(bytes::Bytes::copy_from_slice(piece))
                .await
                .unwrap();
            }
            send.finish().await.unwrap();

            let got = rx_task.await.unwrap();
            assert_eq!(got, pattern(rx_seed, ONE_MB));
          });
        }
      }
    });

    let c_cfg = ClientConfig::new(
      ClientOptions::new(certs.fulmar_client.clone())
        .with_limits(Limits::client())
        .with_timeouts(Timeouts::client()),
    )
    .unwrap();
    let (conn, driver) = tokio::time::timeout(
      Duration::from_secs(10),
      Connecting::new(server_addr, "localhost", c_cfg),
    )
    .await
    .unwrap()
    .unwrap();
    let drv_task = tokio::spawn(driver);

    // 1. Extended CONNECT (`connect-udp`), 1 MB each way.
    let req = Request::get("https://localhost/.well-known/masque/udp/192.0.2.1/443/")
      .unwrap()
      .with_upgrade("connect-udp")
      .unwrap();
    let Switch::Switched(head, tunnel) =
      tokio::time::timeout(Duration::from_secs(15), conn.open_tunnel(req))
        .await
        .unwrap()
        .unwrap()
    else {
      panic!("expected h3 server to accept connect-udp extended CONNECT");
    };
    assert_eq!(head.status(), StatusCode::OK);
    tokio::time::timeout(
      Duration::from_secs(30),
      drive_fulmar_tunnel(tunnel, pattern(0x11, ONE_MB), pattern(0x22, ONE_MB)),
    )
    .await
    .unwrap();

    // 2. Plain CONNECT (`connect_to`), 1 MB each way.
    let (head2, tunnel2) = tokio::time::timeout(
      Duration::from_secs(15),
      conn.connect_to("target.example:443", Fields::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(head2.status(), StatusCode::OK);
    tokio::time::timeout(
      Duration::from_secs(30),
      drive_fulmar_tunnel(tunnel2, pattern(0x33, ONE_MB), pattern(0x44, ONE_MB)),
    )
    .await
    .unwrap();

    conn.shutdown();
    drop(conn);
    tokio::time::timeout(Duration::from_secs(10), drv_task)
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    endpoint.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
  }

  // Part B: h3 0.0.8 client (`Protocol::CONNECT_UDP`) against fulmar-h3 ServerEndpoint with
  // `with_extended_connect(true)`.
  {
    let std_sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let (mut server_ep, drivers) = ServerEndpoint::new::<TokioUdp>(
      vec![std_sock],
      ServerOptions::new(certs.fulmar_server.clone())
        .with_extended_connect(true)
        .with_limits(Limits::server().with_max_request_streams(100)),
    )
    .unwrap();
    let server_addr = server_ep.local_addr();
    let server_handle = server_ep.handle();
    let drv_tasks: Vec<_> = drivers.into_iter().map(tokio::spawn).collect();

    let (srv_done_tx, srv_done_rx) = tokio::sync::oneshot::channel::<()>();
    let accept_task = tokio::spawn(async move {
      let mut srv_done_tx = Some(srv_done_tx);
      while let Some(mut conn) = server_ep.accept().await {
        let tx_done = srv_done_tx.take();
        tokio::spawn(async move {
          let mut tx_done = tx_done;
          while let Ok(Some(ex)) = conn.next_request().await {
            let (req, responder) = ex.into_parts();
            let tx_slot = if req.head().method() == &Method::CONNECT {
              tx_done.take()
            } else {
              None
            };
            tokio::spawn(async move {
              if req.head().method() == &Method::CONNECT {
                assert_eq!(req.head().protocol(), Some("connect-udp"));
                let tunnel = responder
                  .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
                  .await
                  .unwrap();
                drive_fulmar_tunnel(tunnel, pattern(0x66, ONE_MB), pattern(0x55, ONE_MB)).await;
                if let Some(tx) = tx_slot {
                  let _ = tx.send(());
                }
              } else {
                responder
                  .respond(Response::new(StatusCode::OK).with_body("ready"))
                  .await
                  .unwrap();
              }
            });
          }
        });
      }
    });

    let mut quinn_ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    quinn_ep.set_default_client_config(certs.quinn_client.clone());

    let qconn = tokio::time::timeout(
      Duration::from_secs(10),
      quinn_ep.connect(server_addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (mut h3_drv, mut send_req) = h3::client::builder()
      .enable_extended_connect(true)
      .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(qconn))
      .await
      .unwrap();
    let h3_drv_task = tokio::spawn(async move {
      let _ = poll_fn(|cx| h3_drv.poll_close(cx)).await;
    });

    // Warm-up GET so our server's SETTINGS (with ENABLE_CONNECT_PROTOCOL) are received first.
    let warm = http::Request::builder()
      .uri("https://localhost/warmup")
      .body(())
      .unwrap();
    let mut warm_stream = send_req.send_request(warm).await.unwrap();
    warm_stream.finish().await.unwrap();
    let warm_resp = warm_stream.recv_response().await.unwrap();
    assert_eq!(warm_resp.status(), http::StatusCode::OK);
    while warm_stream.recv_data().await.unwrap().is_some() {}

    // Extended CONNECT with `Protocol::CONNECT_UDP`, 1 MB each way.
    let mut req = http::Request::builder()
      .method(http::Method::CONNECT)
      .uri("https://localhost/.well-known/masque/udp/192.0.2.2/443/")
      .body(())
      .unwrap();
    req.extensions_mut().insert(h3::ext::Protocol::CONNECT_UDP);
    let mut stream = send_req.send_request(req).await.unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(15), stream.recv_response())
      .await
      .unwrap()
      .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);

    let (mut send, mut recv) = stream.split();
    let rx_task = tokio::spawn(async move {
      let mut got = Vec::with_capacity(ONE_MB);
      while let Some(mut chunk) = recv.recv_data().await.unwrap() {
        while chunk.has_remaining() {
          let s = chunk.chunk();
          got.extend_from_slice(s);
          let n = s.len();
          chunk.advance(n);
        }
      }
      got
    });

    let payload = pattern(0x55, ONE_MB);
    for piece in payload.chunks(32 * 1024) {
      send
        .send_data(bytes::Bytes::copy_from_slice(piece))
        .await
        .unwrap();
    }
    send.finish().await.unwrap();

    let got = tokio::time::timeout(Duration::from_secs(30), rx_task)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(got, pattern(0x66, ONE_MB));

    tokio::time::timeout(Duration::from_secs(10), srv_done_rx)
      .await
      .unwrap()
      .unwrap();

    drop(send_req);
    h3_drv_task.abort();
    quinn_ep.close(0u32.into(), b"done");

    let left = tokio::time::timeout(
      Duration::from_secs(10),
      server_handle.shutdown(Some(Duration::from_secs(5))),
    )
    .await
    .unwrap();
    assert_eq!(left, 0);
    accept_task.await.unwrap();
    for t in drv_tasks {
      t.await.unwrap();
    }
  }
}
