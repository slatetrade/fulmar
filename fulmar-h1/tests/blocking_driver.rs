#![cfg(feature = "blocking")]

//! Public-API contract tests for `fulmar-h1`'s blocking HTTP/1.1 driver:
//! `H1Connection::is_spoiled`, `SendBody` validation, and `BodyReader`
//! (`io::Read` error downcasting, `length`, `trailers`, `collect`, and drop draining).

use fulmar_h1::{
  ClientOptions, ConnectInfo, Error, ErrorKind, Limits, Parking, Request,
  blocking::{H1Connection, SendBody},
};
use fulmar_net::blocking::NetStream;
use fulmar_proto::{Body, BodyLength, BodySource, Bytes, Limit, RetryClass};
use std::{
  io::{Read as _, Write as _},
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
