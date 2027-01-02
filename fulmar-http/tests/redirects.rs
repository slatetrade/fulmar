//! Public-API loopback TCP and TLS integration tests for automatic redirects.

#![cfg(any(feature = "tokio", feature = "blocking"))]

#[cfg(feature = "tokio")]
mod tokio_redirects {
  use fulmar_http::{ClientOptions, Fields, Request, StatusCode, tokio::ClientHandle};
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };
  use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
  };

  async fn read_head(sock: &mut tokio::net::TcpStream, buf: &mut Vec<u8>) -> Option<String> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      match sock.read(&mut tmp).await {
        Ok(0) | Err(_) => return None,
        Ok(n) => buf.extend_from_slice(&tmp[..n]),
      }
    };
    let head: Vec<u8> = buf.drain(..head_end).collect();
    Some(String::from_utf8_lossy(&head).into_owned())
  }

  #[tokio::test]
  async fn tcp_redirect_reuse_and_cross_port_secret_drop() {
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();

    let accepts_a = Arc::new(AtomicUsize::new(0));
    let accepts_a_srv = Arc::clone(&accepts_a);
    let url_b_hop3 = format!("http://{addr_b}/hop3");
    let url_a_hop4 = format!("http://{addr_a}/hop4");

    let srv_a = tokio::spawn(async move {
      let mut received = Vec::new();
      let (mut sock, _) = listener_a.accept().await.unwrap();
      accepts_a_srv.fetch_add(1, Ordering::SeqCst);
      let mut buf = Vec::new();
      for _ in 0..3 {
        let head = read_head(&mut sock, &mut buf).await.unwrap();
        let line = head.lines().next().unwrap_or("").to_owned();
        received.push(head);
        let reply = if line.starts_with("GET /hop1 ") {
          let body = vec![b'x'; 200];
          let mut r =
            b"HTTP/1.1 302 Found\r\nlocation: /hop2\r\ncontent-length: 200\r\n\r\n".to_vec();
          r.extend_from_slice(&body);
          r
        } else if line.starts_with("GET /hop2 ") {
          format!("HTTP/1.1 302 Found\r\nlocation: {url_b_hop3}\r\ncontent-length: 0\r\n\r\n")
            .into_bytes()
        } else {
          b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec()
        };
        sock.write_all(&reply).await.unwrap();
        sock.flush().await.unwrap();
      }
      received
    });

    let srv_b = tokio::spawn(async move {
      let (mut sock, _) = listener_b.accept().await.unwrap();
      let mut buf = Vec::new();
      let head = read_head(&mut sock, &mut buf).await.unwrap();
      let reply =
        format!("HTTP/1.1 302 Found\r\nlocation: {url_a_hop4}\r\ncontent-length: 0\r\n\r\n");
      sock.write_all(reply.as_bytes()).await.unwrap();
      sock.flush().await.unwrap();
      head
    });

    let mut defaults = Fields::new();
    defaults.append("x-default-key", "DEF-SECRET").unwrap();
    defaults.mark_sensitive("x-default-key").unwrap();
    let client = ClientHandle::new(
      ClientOptions::new()
        .with_redirects(5)
        .with_default_fields(defaults),
    )
    .unwrap();

    let mut req = Request::get(&format!("http://{addr_a}/hop1"))
      .unwrap()
      .with_field("authorization", "Bearer AUTH-SECRET")
      .unwrap()
      .with_field("x-api-key", "API-SECRET")
      .unwrap();
    req
      .head_mut()
      .fields_mut()
      .mark_sensitive("x-api-key")
      .unwrap();

    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.redirected_to(),
      Some(format!("http://{addr_a}/hop4").as_str())
    );
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    drop(client);

    assert_eq!(
      accepts_a.load(Ordering::SeqCst),
      1,
      "origin A should reuse one TCP connection across the 200-byte 302 and return hop"
    );
    let reqs_a = srv_a.await.unwrap();
    let req_b = srv_b.await.unwrap();
    assert!(
      reqs_a[0].contains("AUTH-SECRET")
        && reqs_a[0].contains("API-SECRET")
        && reqs_a[0].contains("DEF-SECRET")
    );
    assert!(
      reqs_a[1].contains("AUTH-SECRET")
        && reqs_a[1].contains("API-SECRET")
        && reqs_a[1].contains("DEF-SECRET")
    );
    for secret in ["AUTH-SECRET", "API-SECRET", "DEF-SECRET"] {
      assert!(!req_b.contains(secret), "origin B leaked {secret}");
      assert!(!reqs_a[2].contains(secret), "return hop A leaked {secret}");
    }
  }

  // RFC 9110 §15.1 & §15.4: a client MUST understand the class of any
  // unrecognized status code (1xx interim skipped to final, 2xx..=5xx returned
  // as final, and unrecognized 3xx treated like 300 rather than auto-followed).
  #[tokio::test]
  async fn client_handles_unrecognized_status_codes_by_class_and_does_not_follow_399() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let mut seen = Vec::new();
      while let Some(head) = read_head(&mut sock, &mut buf).await {
        let line = head.lines().next().unwrap_or("").to_owned();
        seen.push(line.clone());
        let reply: &[u8] = if line.starts_with("GET /199 ") {
          b"HTTP/1.1 199 Experimental\r\nX-Note: hi\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        } else if line.starts_with("GET /299 ") {
          b"HTTP/1.1 299 Custom\r\nContent-Length: 3\r\n\r\n299"
        } else if line.starts_with("GET /399 ") {
          b"HTTP/1.1 399 Custom\r\nLocation: /should-not-follow\r\nContent-Length: 3\r\n\r\n399"
        } else if line.starts_with("GET /471 ") {
          b"HTTP/1.1 471 Custom\r\nContent-Length: 3\r\n\r\n471"
        } else if line.starts_with("GET /599 ") {
          b"HTTP/1.1 599 Custom\r\nContent-Length: 3\r\n\r\n599"
        } else {
          panic!("unexpected request line: {line}");
        };
        sock.write_all(reply).await.unwrap();
        sock.flush().await.unwrap();
      }
      seen
    });

    let client = ClientHandle::new(ClientOptions::new().with_redirects(5)).unwrap();

    for (path, expected_code, expected_body) in [
      ("/199", 200u16, b"ok".as_slice()),
      ("/299", 299u16, b"299".as_slice()),
      ("/399", 399u16, b"399".as_slice()),
      ("/471", 471u16, b"471".as_slice()),
      ("/599", 599u16, b"599".as_slice()),
    ] {
      let resp = client
        .send_request(Request::get(&format!("http://{addr}{path}")).unwrap())
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::new(expected_code).unwrap());
      assert_eq!(resp.redirected_to(), None);
      assert_eq!(resp.into_body().collect(64).await.unwrap(), expected_body);
    }

    drop(client);
    let seen = srv.await.unwrap();
    assert_eq!(
      seen.len(),
      5,
      "399 with Location must not trigger a redirect: {seen:?}"
    );
  }
}

#[cfg(all(feature = "tokio", feature = "tls-ring"))]
mod tls_redirects {
  use fulmar_http::{
    ClientOptions, ConnectInfo, DialOptions, Fields, Request, StatusCode, TlsClient, Version,
    tokio::ClientHandle,
  };
  use fulmar_net::{NetStream, TlsServer};
  use fulmar_tls::{
    SystemClock,
    rustls::{
      ClientConfig, RootCertStore, ServerConfig,
      crypto::Identity,
      pki_types::{CertificateDer, PrivateKeyDer},
    },
  };
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
  use std::{
    io,
    pin::Pin,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
  };
  use tokio::net::TcpListener;

  struct TokioCompat(tokio::net::TcpStream);

  impl futures_util::AsyncRead for TokioCompat {
    fn poll_read(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
      let mut read_buf = tokio::io::ReadBuf::new(buf);
      match tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, &mut read_buf) {
        Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        Poll::Pending => Poll::Pending,
      }
    }
  }

  impl futures_util::AsyncWrite for TokioCompat {
    fn poll_write(
      mut self: Pin<&mut Self>,
      cx: &mut Context<'_>,
      buf: &[u8],
    ) -> Poll<io::Result<usize>> {
      tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
      tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
  }

  fn build_tls_pair() -> (TlsClient, TlsServer) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "redirect-test-ca");
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let leaf_params =
      CertificateParams::new(["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert: CertificateDer<'static> =
      leaf_params.signed_by(&leaf_key, &issuer).unwrap().into();
    let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();

    let provider = Arc::new(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
    let client_cfg =
      ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
      .unwrap();

    (
      TlsClient::from_config(Arc::new(client_cfg)),
      TlsServer::from_config(server_cfg, &[Version::Http11]).unwrap(),
    )
  }

  #[tokio::test]
  async fn real_tls_refuses_downgrade_and_strips_on_upgrade() {
    let (tls_client, tls_server) = build_tls_pair();

    // Plain listener: handles the http -> https upgrade, and must NOT be contacted by https -> http.
    let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();

    let plain_hits = Arc::new(AtomicUsize::new(0));
    let plain_hits_srv = Arc::clone(&plain_hits);
    let upgrade_target = format!("https://127.0.0.1:{}/upgraded", tls_addr.port());
    let plain_srv = tokio::spawn(async move {
      use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

      let (mut sock, _) = plain_listener.accept().await.unwrap();
      plain_hits_srv.fetch_add(1, Ordering::SeqCst);
      let mut buf = Vec::new();
      let mut tmp = [0u8; 4096];
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF on plain server");
        buf.extend_from_slice(&tmp[..n]);
      }
      let reply = format!(
        "HTTP/1.1 302 Found\r\nconnection: close\r\nlocation: {upgrade_target}\r\ncontent-length: 0\r\n\r\n"
      );
      sock.write_all(reply.as_bytes()).await.unwrap();
      sock.flush().await.unwrap();
    });

    let downgrade_target = format!("http://127.0.0.1:{}/plain", plain_addr.port());
    let tls_srv = tokio::spawn(async move {
      use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};

      let mut seen = Vec::new();
      for _ in 0..2 {
        let (tcp, peer) = tls_listener.accept().await.unwrap();
        let plain = NetStream::<agnostic_net::tokio::TcpStream>::boxed(
          TokioCompat(tcp),
          ConnectInfo::new(Some(peer)),
        );
        let mut tls_stream = tls_server.accept(plain).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let head_end = loop {
          if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
          }
          let n = tls_stream.read(&mut tmp).await.unwrap();
          assert!(n > 0, "unexpected EOF on TLS server");
          buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let first = head.lines().next().unwrap_or("").to_owned();
        seen.push(head);
        let reply = if first.starts_with("GET /downgrade ") {
          format!(
            "HTTP/1.1 302 Found\r\nconnection: close\r\nlocation: {downgrade_target}\r\ncontent-length: 4\r\n\r\nstay"
          )
        } else {
          "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 8\r\n\r\nupgraded".to_owned()
        };
        tls_stream.write_all(reply.as_bytes()).await.unwrap();
        tls_stream.flush().await.unwrap();
        let _ = tls_stream.close().await;
      }
      seen
    });

    let mut defaults = Fields::new();
    defaults.append("x-def-secret", "TLS-DEF-SECRET").unwrap();
    defaults.mark_sensitive("x-def-secret").unwrap();
    let client = ClientHandle::new(
      ClientOptions::new()
        .with_redirects(5)
        .with_default_fields(defaults)
        .with_dial(DialOptions::new().with_tls(tls_client)),
    )
    .unwrap();

    // 1. https -> http downgrade is refused (302 returned, plain server untouched).
    let resp = client
      .send_request(
        Request::get(&format!("https://127.0.0.1:{}/downgrade", tls_addr.port())).unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.redirected_to(), None);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"stay");
    assert_eq!(plain_hits.load(Ordering::SeqCst), 0);

    // 2. http -> https upgrade follows cleanly and strips all secrets.
    let mut req = Request::get(&format!("http://127.0.0.1:{}/start", plain_addr.port()))
      .unwrap()
      .with_field("authorization", "Bearer TLS-AUTH-SECRET")
      .unwrap()
      .with_field("x-api-key", "TLS-API-SECRET")
      .unwrap();
    req
      .head_mut()
      .fields_mut()
      .mark_sensitive("x-api-key")
      .unwrap();

    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.redirected_to(),
      Some(format!("https://127.0.0.1:{}/upgraded", tls_addr.port()).as_str())
    );
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"upgraded");
    drop(client);

    plain_srv.await.unwrap();
    let seen = tls_srv.await.unwrap();
    assert_eq!(seen.len(), 2);
    for secret in ["TLS-AUTH-SECRET", "TLS-API-SECRET", "TLS-DEF-SECRET"] {
      assert!(
        !seen[1].contains(secret),
        "upgraded request leaked {secret}"
      );
    }
  }
}

#[cfg(feature = "blocking")]
mod blocking_redirects {
  use fulmar_http::{ClientOptions, Fields, Request, StatusCode, blocking::Client};
  use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    thread,
  };

  fn read_head(sock: &mut std::net::TcpStream, buf: &mut Vec<u8>) -> Option<String> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      match sock.read(&mut tmp) {
        Ok(0) | Err(_) => return None,
        Ok(n) => buf.extend_from_slice(&tmp[..n]),
      }
    };
    let head: Vec<u8> = buf.drain(..head_end).collect();
    Some(String::from_utf8_lossy(&head).into_owned())
  }

  #[test]
  fn blocking_tcp_redirect_reuse_and_secret_drop() {
    let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_b = listener_b.local_addr().unwrap();

    let accepts_a = Arc::new(AtomicUsize::new(0));
    let accepts_a_srv = Arc::clone(&accepts_a);
    let url_b = format!("http://{addr_b}/b");

    let srv_a = thread::spawn(move || {
      let (mut sock, _) = listener_a.accept().unwrap();
      accepts_a_srv.fetch_add(1, Ordering::SeqCst);
      let mut buf = Vec::new();
      let mut seen = Vec::new();
      for _ in 0..2 {
        let head = read_head(&mut sock, &mut buf).unwrap();
        let first = head.lines().next().unwrap_or("").to_owned();
        seen.push(head);
        let reply = if first.starts_with("GET /1 ") {
          let body = vec![b'z'; 200];
          let mut r = b"HTTP/1.1 302 Found\r\nlocation: /2\r\ncontent-length: 200\r\n\r\n".to_vec();
          r.extend_from_slice(&body);
          r
        } else {
          format!("HTTP/1.1 302 Found\r\nlocation: {url_b}\r\ncontent-length: 0\r\n\r\n")
            .into_bytes()
        };
        sock.write_all(&reply).unwrap();
        sock.flush().unwrap();
      }
      seen
    });

    let srv_b = thread::spawn(move || {
      let (mut sock, _) = listener_b.accept().unwrap();
      let mut buf = Vec::new();
      let head = read_head(&mut sock, &mut buf).unwrap();
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        .unwrap();
      sock.flush().unwrap();
      head
    });

    let mut defaults = Fields::new();
    defaults.append("x-def-key", "BLK-DEF-SECRET").unwrap();
    defaults.mark_sensitive("x-def-key").unwrap();
    let client = Client::new(
      ClientOptions::new()
        .with_redirects(5)
        .with_default_fields(defaults),
    )
    .unwrap();

    let mut req = Request::get(&format!("http://{addr_a}/1"))
      .unwrap()
      .with_field("authorization", "Bearer BLK-AUTH-SECRET")
      .unwrap()
      .with_field("x-api-key", "BLK-API-SECRET")
      .unwrap();
    req
      .head_mut()
      .fields_mut()
      .mark_sensitive("x-api-key")
      .unwrap();

    let resp = client.send_request(req).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.redirected_to(),
      Some(format!("http://{addr_b}/b").as_str())
    );
    assert_eq!(resp.into_body().collect(64).unwrap(), b"ok");
    drop(client);

    assert_eq!(accepts_a.load(Ordering::SeqCst), 1);
    let seen_a = srv_a.join().unwrap();
    let seen_b = srv_b.join().unwrap();
    assert!(
      seen_a[0].contains("BLK-AUTH-SECRET")
        && seen_a[0].contains("BLK-API-SECRET")
        && seen_a[0].contains("BLK-DEF-SECRET")
    );
    assert!(
      seen_a[1].contains("BLK-AUTH-SECRET")
        && seen_a[1].contains("BLK-API-SECRET")
        && seen_a[1].contains("BLK-DEF-SECRET")
    );
    for secret in ["BLK-AUTH-SECRET", "BLK-API-SECRET", "BLK-DEF-SECRET"] {
      assert!(
        !seen_b.contains(secret),
        "blocking origin B leaked {secret}"
      );
    }
  }
}
