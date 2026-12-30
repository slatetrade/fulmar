//! Interoperability oracle for RFC 9297 HTTP/3 datagrams and RFC 9298 `CONNECT-UDP` between
//! `fulmar-h3` and `h3` 0.0.8 + `h3-datagram` 0.0.2 + `h3-quinn` (`datagram`) over loopback UDP.

use core::{future::poll_fn, time::Duration};
use fulmar_h3::{
  ClientOptions, Limits, ServerEndpoint, ServerOptions, UdpTunnel,
  engine::ClientConfig,
  tokio::{Connecting, TokioUdp},
};
use fulmar_proto::{Fields, Method, Response, StatusCode, Timeouts};
use fulmar_tls::rustls::{
  ClientConfig as Rustls24ClientConfig, RootCertStore as RootCertStore24,
  ServerConfig as Rustls24ServerConfig,
  crypto::{Identity, kx::NamedGroup},
  enums::ApplicationProtocol,
  pki_types::{CertificateDer as CertDer24, PrivateKeyDer as KeyDer24},
};
use h3_datagram::datagram_handler::HandleDatagramsExt as _;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use std::{
  net::{Ipv4Addr, SocketAddr},
  sync::Arc,
};

const COUNT: u32 = 100;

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

  let mut roots24 = RootCertStore24::empty();
  roots24
    .add(CertDer24::from(ca.der().as_ref().to_vec()))
    .unwrap();
  let mut fulmar_client = Rustls24ClientConfig::builder(provider24.clone())
    .with_root_certificates(Arc::new(roots24))
    .with_no_client_auth()
    .unwrap();
  fulmar_client.alpn_protocols = vec![ApplicationProtocol::Http3];

  let identity24 = Arc::new(
    Identity::from_cert_chain(vec![CertDer24::from(leaf_cert.der().as_ref().to_vec())]).unwrap(),
  );
  let mut fulmar_server = Rustls24ServerConfig::builder(provider24)
    .with_no_client_auth()
    .with_single_cert(identity24, KeyDer24::Pkcs8(leaf_key.serialize_der().into()))
    .unwrap();
  fulmar_server.alpn_protocols = vec![ApplicationProtocol::Http3];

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
  let mut s_transport = quinn::TransportConfig::default();
  s_transport
    .max_concurrent_bidi_streams(100u32.into())
    .datagram_receive_buffer_size(Some(1_048_576));
  quinn_server.transport_config(Arc::new(s_transport));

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
  let mut quinn_client = quinn::ClientConfig::new(Arc::new(quic_client_crypto));
  let mut c_transport = quinn::TransportConfig::default();
  c_transport.datagram_receive_buffer_size(Some(1_048_576));
  quinn_client.transport_config(Arc::new(c_transport));

  OracleCerts {
    fulmar_client: Arc::new(fulmar_client),
    fulmar_server: Arc::new(fulmar_server),
    quinn_server,
    quinn_client,
  }
}

fn tagged_payload(prefix: u8, seq: u32) -> Vec<u8> {
  let mut out = vec![prefix; 64];
  out[1..5].copy_from_slice(&seq.to_be_bytes());
  out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn datagrams_through_another_stack() {
  let certs = make_certs();

  // Part A: fulmar-h3 client (`connect_udp`) against `h3` 0.0.8 + `h3-datagram` 0.0.2 server.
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
            .enable_datagram(true)
            .build(h3_quinn::Connection::new(qconn))
            .await
            .unwrap();

        let resolver = h3_conn.accept().await.unwrap().unwrap();
        let (req, mut stream) = resolver.resolve_request().await.unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        assert_eq!(
          req.extensions().get::<h3::ext::Protocol>().copied(),
          Some(h3::ext::Protocol::CONNECT_UDP)
        );
        assert_eq!(req.uri().path(), "/.well-known/masque/udp/192.0.2.1/443/");

        let stream_id = stream.id();
        let mut dg_sender = h3_conn.get_datagram_sender(stream_id);
        let mut dg_reader = h3_conn.get_datagram_reader();

        let resp = http::Response::builder()
          .status(http::StatusCode::OK)
          .header("capsule-protocol", "?1")
          .body(())
          .unwrap();
        stream.send_response(resp).await.unwrap();

        // Keep polling `h3_conn` in the background while datagrams flow.
        let conn_pump =
          tokio::spawn(async move { while let Ok(Some(_)) = h3_conn.accept().await {} });

        let tx_task = tokio::spawn(async move {
          for seq in 0..COUNT {
            let mut framed = Vec::with_capacity(65);
            framed.push(0u8); // RFC 9298 Context ID 0
            framed.extend_from_slice(&tagged_payload(0x22, seq));
            dg_sender.send_datagram(bytes::Bytes::from(framed)).unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
          }
        });

        let mut got = Vec::with_capacity(COUNT as usize);
        while got.len() < COUNT as usize {
          let dg = dg_reader.read_datagram().await.unwrap();
          assert_eq!(dg.stream_id(), stream_id);
          let raw = dg.into_payload();
          assert_eq!(raw[0], 0u8, "RFC 9298 Context ID 0 expected");
          let seq = u32::from_be_bytes(raw[2..6].try_into().unwrap());
          assert_eq!(&raw[1..], tagged_payload(0x11, seq).as_slice());
          got.push(seq);
        }
        got.sort_unstable();
        assert_eq!(got, (0..COUNT).collect::<Vec<_>>());
        tx_task.await.unwrap();
        let _ = stream.finish().await;
        conn_pump.abort();
      }
    });

    let c_cfg = ClientConfig::new(
      ClientOptions::new(certs.fulmar_client.clone())
        .with_limits(Limits::client().with_datagram_buffer(256 * 1024))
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

    let mut tunnel = tokio::time::timeout(
      Duration::from_secs(10),
      conn.connect_udp("localhost", "192.0.2.1", 443, Fields::new()),
    )
    .await
    .unwrap()
    .unwrap();

    let mut got = Vec::with_capacity(COUNT as usize);
    let mut sent = 0u32;
    tokio::time::timeout(Duration::from_secs(15), async {
      while got.len() < COUNT as usize || sent < COUNT {
        if sent < COUNT {
          tunnel.send(&tagged_payload(0x11, sent)).unwrap();
          sent += 1;
        }
        if got.len() < COUNT as usize {
          tokio::select! {
            res = tunnel.recv() => {
              let pkt = res.unwrap();
              let seq = u32::from_be_bytes(pkt[1..5].try_into().unwrap());
              assert_eq!(pkt.as_ref(), tagged_payload(0x22, seq).as_slice());
              got.push(seq);
            }
            _ = tokio::time::sleep(Duration::from_millis(1)), if sent < COUNT => {}
          }
        }
      }
    })
    .await
    .unwrap();

    got.sort_unstable();
    assert_eq!(got, (0..COUNT).collect::<Vec<_>>());
    tunnel.close();
    tokio::time::timeout(Duration::from_secs(10), server_task)
      .await
      .unwrap()
      .unwrap();
    conn.shutdown();
    drop(conn);
    tokio::time::timeout(Duration::from_secs(10), drv_task)
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    endpoint.close(0u32.into(), b"done");
  }

  // Part B: `h3` 0.0.8 + `h3-datagram` 0.0.2 client (`Protocol::CONNECT_UDP` on Stream ID 0)
  // against `fulmar-h3` `ServerEndpoint` + `UdpTunnel`.
  {
    let std_sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let (mut server_ep, drivers) = ServerEndpoint::new::<TokioUdp>(
      vec![std_sock],
      ServerOptions::new(certs.fulmar_server.clone())
        .with_extended_connect(true)
        .with_limits(
          Limits::server()
            .with_max_request_streams(100)
            .with_datagram_buffer(256 * 1024),
        ),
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
            assert_eq!(req.head().method(), &Method::CONNECT);
            assert_eq!(
              UdpTunnel::target(req.head()),
              Some(("192.0.2.2".to_owned(), 443))
            );
            let done_slot = tx_done.take();
            tokio::spawn(async move {
              let resp = Response::new(StatusCode::OK)
                .with_field("capsule-protocol", "?1")
                .unwrap()
                .map_body(|_| ());
              let mut tunnel = UdpTunnel::new(responder.upgrade(resp).await.unwrap());
              let mut got = Vec::with_capacity(COUNT as usize);
              let mut sent = 0u32;
              while got.len() < COUNT as usize || sent < COUNT {
                if sent < COUNT {
                  tunnel.send(&tagged_payload(0x44, sent)).unwrap();
                  sent += 1;
                }
                if got.len() < COUNT as usize {
                  tokio::select! {
                    res = tunnel.recv() => {
                      let pkt = res.unwrap();
                      let seq = u32::from_be_bytes(pkt[1..5].try_into().unwrap());
                      assert_eq!(pkt.as_ref(), tagged_payload(0x33, seq).as_slice());
                      got.push(seq);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(1)), if sent < COUNT => {}
                  }
                }
              }
              got.sort_unstable();
              assert_eq!(got, (0..COUNT).collect::<Vec<_>>());
              tunnel.close();
              if let Some(tx) = done_slot {
                let _ = tx.send(());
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
      .enable_datagram(true)
      .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(qconn))
      .await
      .unwrap();

    // Obtain datagram handles before moving `h3_drv` to its background task.
    // Note: open `CONNECT-UDP` as the first request (Stream ID 0) so `h3-datagram` 0.0.2 encodes
    // Quarter Stream ID 0 accurately.
    let stream0 = h3::quic::StreamId::try_from(0u64).unwrap();
    let mut dg_sender = h3_drv.get_datagram_sender(stream0);
    let mut dg_reader = h3_drv.get_datagram_reader();
    let h3_drv_task = tokio::spawn(async move {
      let _ = poll_fn(|cx| h3_drv.poll_close(cx)).await;
    });

    // Allow fulmar server's SETTINGS (ENABLE_CONNECT_PROTOCOL + H3_DATAGRAM) to arrive.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut req = http::Request::builder()
      .method(http::Method::CONNECT)
      .uri("https://localhost/.well-known/masque/udp/192.0.2.2/443/")
      .header("capsule-protocol", "?1")
      .body(())
      .unwrap();
    req.extensions_mut().insert(h3::ext::Protocol::CONNECT_UDP);
    let mut stream = send_req.send_request(req).await.unwrap();
    assert_eq!(stream.id(), stream0);
    let resp = tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
      .await
      .unwrap()
      .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);

    let tx_task = tokio::spawn(async move {
      for seq in 0..COUNT {
        let mut framed = Vec::with_capacity(65);
        framed.push(0u8); // RFC 9298 Context ID 0
        framed.extend_from_slice(&tagged_payload(0x33, seq));
        dg_sender.send_datagram(bytes::Bytes::from(framed)).unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
      }
    });

    let mut got = Vec::with_capacity(COUNT as usize);
    tokio::time::timeout(Duration::from_secs(15), async {
      while got.len() < COUNT as usize {
        let dg = dg_reader.read_datagram().await.unwrap();
        assert_eq!(dg.stream_id(), stream0);
        let raw = dg.into_payload();
        assert_eq!(raw[0], 0u8, "RFC 9298 Context ID 0 expected");
        let seq = u32::from_be_bytes(raw[2..6].try_into().unwrap());
        assert_eq!(&raw[1..], tagged_payload(0x44, seq).as_slice());
        got.push(seq);
      }
    })
    .await
    .unwrap();
    got.sort_unstable();
    assert_eq!(got, (0..COUNT).collect::<Vec<_>>());

    tx_task.await.unwrap();
    let _ = stream.finish().await;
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
