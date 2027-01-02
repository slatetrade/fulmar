#![cfg(feature = "blocking")]

//! Public-API contract tests for `fulmar-h1`'s blocking HTTP/1.1 driver:
//! `H1Connection::is_spoiled`, `SendBody` validation, and `BodyReader`
//! (`io::Read` error downcasting, `length`, `trailers`, `collect`, and drop draining).

use fulmar_h1::{
  ClientOptions, ConnectInfo, Error, ErrorKind, Limits, Parking, Request, Timeouts,
  blocking::{H1Connection, SendBody},
};
use fulmar_net::blocking::NetStream;
use fulmar_proto::{Body, BodyLength, BodySource, Bytes, Limit, RetryClass, StatusCode};
use std::{
  io::{self, Read as _, Write as _},
  net::{Shutdown, TcpListener, TcpStream},
  sync::{Arc, Mutex, mpsc},
  task::{Context, Poll},
  thread,
  time::{Duration, Instant},
};

struct RecordingHome {
  parked: Arc<Mutex<Option<H1Connection<Self>>>>,
}

impl Parking<H1Connection<Self>> for RecordingHome {
  fn park(self, connection: H1Connection<Self>, _hint: Option<Duration>) {
    *self.parked.lock().unwrap() = Some(connection);
  }

  fn is_reused(&self) -> bool {
    false
  }
}

fn wait_until_spoiled<H>(conn: &mut H1Connection<H>) -> bool {
  let deadline = Instant::now() + Duration::from_secs(1);
  while Instant::now() < deadline {
    if conn.is_spoiled() {
      return true;
    }
    thread::sleep(Duration::from_millis(5));
  }
  conn.is_spoiled()
}

fn read_request_head(sock: &mut TcpStream) {
  let mut buf = Vec::new();
  let mut tmp = [0u8; 512];
  loop {
    let n = sock.read(&mut tmp).unwrap();
    assert!(n > 0, "unexpected EOF while reading request head");
    buf.extend_from_slice(&tmp[..n]);
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
      return;
    }
  }
}

#[test]
fn blocking_is_spoiled_detects_eof_and_unsolicited_bytes() {
  // 1. Healthy idle connection -> false; peer FIN -> true.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (close_tx, close_rx) = mpsc::channel::<()>();

    let srv = thread::spawn(move || {
      let (sock, _) = listener.accept().unwrap();
      let _ = close_rx.recv();
      let _ = sock.shutdown(Shutdown::Both);
      drop(sock);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let mut conn =
      H1Connection::<RecordingHome>::new(NetStream::plain(tcp, info), &ClientOptions::new());
    assert!(
      !conn.is_spoiled(),
      "fresh idle connection must not be spoiled"
    );

    close_tx.send(()).unwrap();
    assert!(
      wait_until_spoiled(&mut conn),
      "peer FIN must mark idle connection spoiled"
    );
    drop(conn);
    srv.join().unwrap();
  }

  // 2. Peer unsolicited bytes on an idle connection -> true.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (send_tx, send_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<()>();

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      let _ = send_rx.recv();
      sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
      sock.flush().unwrap();
      let _ = done_rx.recv();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let mut conn =
      H1Connection::<RecordingHome>::new(NetStream::plain(tcp, info), &ClientOptions::new());
    assert!(!conn.is_spoiled());

    send_tx.send(()).unwrap();
    assert!(
      wait_until_spoiled(&mut conn),
      "unsolicited bytes must mark idle connection spoiled"
    );
    let _ = done_tx.send(());
    drop(conn);
    srv.join().unwrap();
  }
}

#[test]
fn blocking_send_body_rejects_async_channel_and_source() {
  struct DummySource;
  impl BodySource for DummySource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      Poll::Ready(None)
    }

    fn length(&self) -> BodyLength {
      BodyLength::Unknown
    }
  }

  for kind in ["channel", "source"] {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (_sock, _) = listener.accept().unwrap();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };

    let body = if kind == "channel" {
      let (_tx, ch) = Body::channel(1024);
      SendBody::Known(ch)
    } else {
      SendBody::Known(Body::from_source(Box::new(DummySource)))
    };
    let req = Request::post(&format!("http://{addr}/async-body"))
      .unwrap()
      .map_body(|_| body);

    let (err, _returned) = conn.send_request(home, req, None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidMessage, "{kind}");
    assert_eq!(err.retry_class(), RetryClass::Unprocessed, "{kind}");

    *parked.lock().unwrap() = None;
    srv.join().unwrap();
  }
}

#[test]
fn blocking_body_reader_downcast_length_trailers_collect_and_drop_drain() {
  // 1. Chunked body with trailers: `length()` is Unknown, `trailers()` is None before EOF,
  //    Some(trailers) once after EOF, then None again, and connection parks cleanly.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      sock
        .write_all(
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
            5\r\nhello\r\n0\r\nX-Check: passed\r\n\r\n",
        )
        .unwrap();
      sock.flush().unwrap();
      let mut sink = [0u8; 16];
      let _ = sock.read(&mut sink);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/chunked"))
      .unwrap()
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    let mut reader = resp.into_body();
    assert_eq!(reader.length(), BodyLength::Unknown);
    assert!(reader.trailers().is_none(), "no trailers before EOF");

    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"hello");
    assert_eq!(reader.length(), BodyLength::Exact(0));

    let trailers = reader.trailers().expect("trailers once at EOF");
    assert_eq!(trailers.get("x-check"), Some(b"passed".as_slice()));
    assert!(
      reader.trailers().is_none(),
      "trailers must be taken at most once"
    );
    assert!(parked.lock().unwrap().is_some());

    *parked.lock().unwrap() = None;
    srv.join().unwrap();
  }

  // 2. `std::io::Read::read` wraps our `Error` so `io::Error::get_ref().downcast_ref::<Error>()`
  //    recovers the exact `ErrorKind` and `RetryClass`.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      // Announce 20 bytes, send only 3, then close abruptly.
      sock
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nabc")
        .unwrap();
      sock.flush().unwrap();
      drop(sock);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/truncated"))
      .unwrap()
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    let mut reader = resp.into_body();
    assert_eq!(reader.length(), BodyLength::Exact(20));
    let mut got = Vec::new();
    let io_err = reader
      .read_to_end(&mut got)
      .expect_err("truncated response must fail");
    assert_eq!(got, b"abc");
    let inner = io_err
      .get_ref()
      .and_then(|e| e.downcast_ref::<Error>())
      .expect("io::Error must carry fulmar_h1::Error");
    assert_eq!(inner.kind(), ErrorKind::Closed);
    assert_eq!(inner.retry_class(), RetryClass::Unknown);
    assert!(parked.lock().unwrap().is_none());

    srv.join().unwrap();
  }

  // 3. `BodyReader::collect(limit)` fails with `ErrorKind::Refused(Limit::Collect)` both on
  //    declared `Content-Length > limit` and on streaming chunked overflow.
  for wire in [
    &b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789"[..],
    &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n"[..],
  ] {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      sock.write_all(wire).unwrap();
      sock.flush().unwrap();
      let mut sink = [0u8; 16];
      let _ = sock.read(&mut sink);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/collect-limit"))
      .unwrap()
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    let err = resp
      .into_body()
      .collect(5)
      .expect_err("body over collect limit must be refused");
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Collect));

    *parked.lock().unwrap() = None;
    srv.join().unwrap();
  }

  // 4. Dropping `BodyReader` early drains up to `max_drain_bytes` and parks when the response
  //    completes inside the limit, or closes without parking when the unread body exceeds it.
  for (body_len, expect_parked) in [(16usize, true), (256usize, false)] {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      let mut wire = format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\n\r\n").into_bytes();
      wire.extend(std::iter::repeat_n(b'x', body_len));
      sock.write_all(&wire).unwrap();
      sock.flush().unwrap();
      let mut sink = [0u8; 16];
      let _ = sock.read(&mut sink);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let opts = ClientOptions::new().with_limits(Limits::client().with_max_drain_bytes(64));
    let conn = H1Connection::new(NetStream::plain(tcp, info), &opts);
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/drop-drain"))
      .unwrap()
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    // Give the kernel a moment to receive the full small body before dropping the reader.
    thread::sleep(Duration::from_millis(20));
    drop(resp);
    assert_eq!(
      parked.lock().unwrap().is_some(),
      expect_parked,
      "body_len={body_len}"
    );

    *parked.lock().unwrap() = None;
    srv.join().unwrap();
  }
}

#[test]
fn blocking_http_10_keep_alive_response_is_not_reused() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    read_request_head(&mut sock);
    sock
      .write_all(b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok")
      .unwrap();
    sock.flush().unwrap();
    let mut sink = [0u8; 16];
    let _ = sock.read(&mut sink);
  });

  let tcp = TcpStream::connect(addr).unwrap();
  let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
  let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
  let parked = Arc::new(Mutex::new(None));
  let home = RecordingHome {
    parked: Arc::clone(&parked),
  };
  let req = Request::get(&format!("http://{addr}/http10"))
    .unwrap()
    .map_body(SendBody::Known);

  let resp = conn.send_request(home, req, None).unwrap();
  let mut got = Vec::new();
  resp.into_body().read_to_end(&mut got).unwrap();
  assert_eq!(got, b"ok");
  assert!(
    parked.lock().unwrap().is_none(),
    "HTTP/1.0 keep-alive connection must not be parked for reuse"
  );

  srv.join().unwrap();
}

#[test]
fn blocking_early_http_10_response_keeps_1mib_upload_and_avoids_write_timeout() {
  const UPLOAD_LEN: usize = 1024 * 1024;
  let payload: Vec<u8> = (0..UPLOAD_LEN)
    .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8)
    .collect();

  struct GatedReader {
    data: Vec<u8>,
    pos: usize,
    gate: Option<mpsc::Receiver<()>>,
  }

  impl io::Read for GatedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
      if self.pos >= 64 * 1024
        && let Some(rx) = self.gate.take()
      {
        let _ = rx.recv_timeout(Duration::from_secs(5));
        thread::sleep(Duration::from_millis(10));
      }
      let rem = &self.data[self.pos..];
      if rem.is_empty() {
        return Ok(0);
      }
      let n = rem.len().min(buf.len());
      buf[..n].copy_from_slice(&rem[..n]);
      self.pos += n;
      Ok(n)
    }
  }

  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  let (head_sent_tx, head_sent_rx) = mpsc::channel::<()>();

  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut received = Vec::with_capacity(UPLOAD_LEN + 256);
    let mut tmp = [0u8; 16 * 1024];
    let head_end;
    loop {
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0, "EOF before request head finished");
      received.extend_from_slice(&tmp[..n]);
      if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n") {
        head_end = pos + 4;
        break;
      }
    }

    while received.len() - head_end < 64 * 1024 {
      let n = sock.read(&mut tmp).unwrap();
      if n == 0 {
        return received.split_off(head_end);
      }
      received.extend_from_slice(&tmp[..n]);
    }
    sock
      .write_all(b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\n")
      .unwrap();
    sock.flush().unwrap();
    let _ = head_sent_tx.send(());

    while received.len() - head_end < UPLOAD_LEN {
      match sock.read(&mut tmp) {
        Ok(0) => break,
        Ok(n) => received.extend_from_slice(&tmp[..n]),
        Err(err)
          if matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
          ) =>
        {
          break;
        }
        Err(err) => panic!("server read error: {err}"),
      }
    }

    // Wait longer than the 300 ms write timeout before sending the 1-byte answer body
    // so a stale write clock would fire on the client.
    thread::sleep(Duration::from_millis(450));
    let _ = sock.write_all(b"!");
    let _ = sock.flush();
    received.split_off(head_end)
  });

  let tcp = TcpStream::connect(addr).unwrap();
  let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
  let timeouts = Timeouts::client()
    .with_write(Some(Duration::from_millis(300)))
    .with_body(Some(Duration::from_secs(10)));
  let opts = ClientOptions::new().with_timeouts(timeouts);
  let conn = H1Connection::new(NetStream::plain(tcp, info), &opts);
  let parked = Arc::new(Mutex::new(None));
  let home = RecordingHome {
    parked: Arc::clone(&parked),
  };
  let reader = GatedReader {
    data: payload.clone(),
    pos: 0,
    gate: Some(head_sent_rx),
  };
  let req = Request::post(&format!("http://{addr}/upload-http10"))
    .unwrap()
    .map_body(|_| SendBody::Reader(Box::new(reader), BodyLength::Exact(UPLOAD_LEN as u64)));

  let resp = conn
    .send_request(home, req, None)
    .expect("early HTTP/1.0 200 head");
  assert_eq!(resp.status(), StatusCode::OK);
  let mut got = Vec::new();
  resp
    .into_body()
    .read_to_end(&mut got)
    .expect("answer body must finish without firing write timeout");
  assert_eq!(got, b"!");
  assert!(
    parked.lock().unwrap().is_none(),
    "HTTP/1.0 connection must not be parked for reuse"
  );

  let received = srv.join().unwrap();
  assert_eq!(received.len(), payload.len());
  assert_eq!(received, payload);
}

#[test]
fn blocking_http_10_interim_then_http_11_final_is_not_reused() {
  // 1. HTTP/1.0 103 followed by HTTP/1.1 200 Content-Length: 0 -> never parked.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      sock
        .write_all(
          b"HTTP/1.0 103 Early Hints\r\nConnection: keep-alive\r\nLink: </a.css>\r\n\r\n\
            HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
      sock.flush().unwrap();
      let mut sink = [0u8; 16];
      let _ = sock.read(&mut sink);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/interim-10"))
      .unwrap()
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut got = Vec::new();
    resp.into_body().read_to_end(&mut got).unwrap();
    assert!(got.is_empty());
    assert!(
      parked.lock().unwrap().is_none(),
      "connection that saw HTTP/1.0 103 must not be parked"
    );

    srv.join().unwrap();
  }

  // 2. Control: ordinary HTTP/1.1 200 stays parked.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      sock
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
      sock.flush().unwrap();
      let mut sink = [0u8; 16];
      let _ = sock.read(&mut sink);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/http11-ok"))
      .unwrap()
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut got = Vec::new();
    resp.into_body().read_to_end(&mut got).unwrap();
    assert!(got.is_empty());
    assert!(
      parked.lock().unwrap().is_some(),
      "ordinary HTTP/1.1 response must stay parked"
    );

    *parked.lock().unwrap() = None;
    srv.join().unwrap();
  }
}

#[test]
fn blocking_client_connection_close_invalid_framing_and_trailer_isolation() {
  // 1. RFC 9112 §9.6: sending `Connection: close` closes the socket instead of
  //    parking even when the server responds with keep-alive.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      sock
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .unwrap();
      sock.flush().unwrap();
      let mut sink = [0u8; 16];
      assert_eq!(
        sock.read(&mut sink).unwrap(),
        0,
        "client must close connection after sending Connection: close"
      );
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/close"))
      .unwrap()
      .with_field("connection", "close")
      .unwrap()
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    assert_eq!(resp.into_body().collect(64).unwrap(), b"ok");
    assert!(parked.lock().unwrap().is_none());
    srv.join().unwrap();
  }

  // 2. RFC 9112 §§6.1, 6.3: HTTP/1.0 response with `Transfer-Encoding` (beside
  //    `Content-Length`) and invalid/conflicting `Content-Length` fail with
  //    `Protocol`, discard the response, and never park.
  for wire in [
    b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello".as_slice(),
    b"HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\nhello".as_slice(),
    b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello".as_slice(),
    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello".as_slice(),
    b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\nhello".as_slice(),
  ] {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let wire_owned = wire.to_vec();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      sock.write_all(&wire_owned).unwrap();
      sock.flush().unwrap();
      let mut sink = [0u8; 16];
      let _ = sock.read(&mut sink);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/bad-framing"))
      .unwrap()
      .map_body(SendBody::Known);

    let (err, _) = conn
      .send_request(home, req, None)
      .expect_err("faulty framing must fail");
    assert_eq!(err.kind(), ErrorKind::Protocol);
    assert!(parked.lock().unwrap().is_none());
    srv.join().unwrap();
  }

  // 3. RFC 9112 §6.3: identical comma-list `Content-Length: 5, 5` frames 5 bytes
  //    and parks cleanly.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      sock
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello")
        .unwrap();
      sock.flush().unwrap();
      let mut sink = [0u8; 16];
      let _ = sock.read(&mut sink);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/same-cl"))
      .unwrap()
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    assert_eq!(resp.into_body().collect(64).unwrap(), b"hello");
    assert!(parked.lock().unwrap().is_some());
    *parked.lock().unwrap() = None;
    srv.join().unwrap();
  }

  // 4. RFC 9112 §7.1.2: chunked trailers remain isolated from response head fields.
  {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      read_request_head(&mut sock);
      sock
        .write_all(
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Head: original\r\n\r\n\
            5\r\nhello\r\n0\r\nContent-Length: 99\r\nX-Head: shadowed\r\nX-Check: ok\r\n\r\n",
        )
        .unwrap();
      sock.flush().unwrap();
      let mut sink = [0u8; 16];
      let _ = sock.read(&mut sink);
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let info = ConnectInfo::new(Some(addr)).with_local(tcp.local_addr().ok());
    let conn = H1Connection::new(NetStream::plain(tcp, info), &ClientOptions::new());
    let parked = Arc::new(Mutex::new(None));
    let home = RecordingHome {
      parked: Arc::clone(&parked),
    };
    let req = Request::get(&format!("http://{addr}/trailers"))
      .unwrap()
      .map_body(SendBody::Known);

    let resp = conn.send_request(home, req, None).unwrap();
    let (head, mut reader, _) = resp.into_parts();
    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"hello");

    let trailers = reader.trailers().expect("chunked trailers");
    assert_eq!(trailers.get("content-length"), Some(b"99".as_slice()));
    assert_eq!(trailers.get("x-head"), Some(b"shadowed".as_slice()));
    assert_eq!(trailers.get("x-check"), Some(b"ok".as_slice()));

    assert!(head.fields().get("content-length").is_none());
    assert!(head.fields().get("x-check").is_none());
    assert_eq!(
      head.fields().get_all("x-head").collect::<Vec<_>>(),
      vec![b"original".as_slice()]
    );
    assert!(parked.lock().unwrap().is_some());
    *parked.lock().unwrap() = None;
    srv.join().unwrap();
  }
}
