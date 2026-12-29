//! Integration tests for `fulmar_http::blocking::Client` over loopback threads.

#![cfg(feature = "blocking")]

use fulmar_http::{
  Body, BodyLength, BodySource, Bytes, ClientOptions, DialOptions, Error, ErrorKind, Limit,
  PoolLimits, ProxyOptions, Request, RetryClass, StatusCode, Timeouts,
  blocking::{Client, SendBody},
};
use std::{
  io::{self, Cursor, Read as _, Write as _},
  net::{Shutdown, SocketAddr, TcpListener, TcpStream},
  panic::{AssertUnwindSafe, catch_unwind},
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc,
  },
  task::{Context, Poll},
  thread,
  time::{Duration, Instant},
};

fn plain_options() -> ClientOptions {
  #[cfg(feature = "decompress")]
  {
    ClientOptions::new().with_decompress(false)
  }
  #[cfg(not(feature = "decompress"))]
  {
    ClientOptions::new()
  }
}

/// Reads one HTTP/1.1 head (through `\r\n\r\n`) from `sock`, draining it from `buf`.
fn read_request_head(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<(Vec<u8>, String)> {
  let mut tmp = [0u8; 8192];
  let head_end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos + 4;
    }
    match sock.read(&mut tmp) {
      Ok(0) | Err(_) => return None,
      Ok(n) => buf.extend_from_slice(&tmp[..n]),
    }
  };
  let head_bytes: Vec<u8> = buf.drain(..head_end).collect();
  let head_str = String::from_utf8_lossy(&head_bytes).into_owned();
  Some((head_bytes, head_str))
}

/// Reads the body described by `head_str` (either chunked or Content-Length) from `sock` / `buf`,
/// returning `(raw_body_bytes, decoded_body_bytes)`.
fn read_request_body(
  sock: &mut TcpStream,
  buf: &mut Vec<u8>,
  head_str: &str,
) -> Option<(Vec<u8>, Vec<u8>)> {
  let mut tmp = [0u8; 8192];
  let is_chunked = head_str.lines().skip(1).any(|line| {
    line
      .split_once(':')
      .is_some_and(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"))
  });

  if is_chunked {
    let mut cursor = 0usize;
    let mut decoded = Vec::new();
    loop {
      let line_end = loop {
        if let Some(pos) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
          break cursor + pos;
        }
        match sock.read(&mut tmp) {
          Ok(0) | Err(_) => return None,
          Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
      };
      let size_str = std::str::from_utf8(&buf[cursor..line_end]).ok()?.trim();
      let size_hex = size_str.split(';').next().unwrap_or("");
      let size = usize::from_str_radix(size_hex, 16).ok()?;
      cursor = line_end + 2;
      if size == 0 {
        // Consume trailers until empty line (`\r\n`).
        loop {
          let tr_end = loop {
            if let Some(pos) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
              break cursor + pos;
            }
            match sock.read(&mut tmp) {
              Ok(0) | Err(_) => return None,
              Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
          };
          if tr_end == cursor {
            cursor += 2;
            break;
          }
          cursor = tr_end + 2;
        }
        break;
      }
      while buf.len() < cursor + size + 2 {
        match sock.read(&mut tmp) {
          Ok(0) | Err(_) => return None,
          Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
      }
      decoded.extend_from_slice(&buf[cursor..cursor + size]);
      cursor += size + 2;
    }
    let raw = buf.drain(..cursor).collect();
    return Some((raw, decoded));
  }

  let content_len: usize = head_str
    .lines()
    .skip(1)
    .find_map(|line| {
      let (k, v) = line.split_once(':')?;
      k.eq_ignore_ascii_case("content-length")
        .then(|| v.trim().parse().ok())
        .flatten()
    })
    .unwrap_or(0);

  while buf.len() < content_len {
    match sock.read(&mut tmp) {
      Ok(0) | Err(_) => return None,
      Ok(n) => buf.extend_from_slice(&tmp[..n]),
    }
  }
  let body: Vec<u8> = buf.drain(..content_len).collect();
  Some((body.clone(), body))
}

/// Reads one complete HTTP/1.1 request (head + Content-Length or chunked body) from `sock`.
fn read_one_request(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<(Vec<u8>, String, Vec<u8>)> {
  let (mut raw, head_str) = read_request_head(sock, buf)?;
  let (body_raw, decoded) = read_request_body(sock, buf, &head_str)?;
  raw.extend_from_slice(&body_raw);
  Some((raw, head_str, decoded))
}

#[cfg(feature = "decompress")]
fn crc32(bytes: &[u8]) -> u32 {
  let mut crc = 0xffff_ffffu32;
  for &b in bytes {
    crc ^= u32::from(b);
    for _ in 0..8 {
      let mask = (crc & 1).wrapping_neg();
      crc = (crc >> 1) ^ (0xedb8_8320 & mask);
    }
  }
  !crc
}

#[cfg(feature = "decompress")]
fn gzip_encode(data: &[u8]) -> Vec<u8> {
  let deflated = miniz_oxide::deflate::compress_to_vec(data, 6);
  let mut out = Vec::with_capacity(10 + deflated.len() + 8);
  out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff]);
  out.extend_from_slice(&deflated);
  out.extend_from_slice(&crc32(data).to_le_bytes());
  out.extend_from_slice(&(data.len() as u32).to_le_bytes());
  out
}

fn chunked_encode(data: &[u8], chunk_size: usize, trailers: &[(&str, &str)]) -> Vec<u8> {
  let mut out = Vec::new();
  for chunk in data.chunks(chunk_size.max(1)) {
    let _ = write!(out, "{:x}\r\n", chunk.len());
    out.extend_from_slice(chunk);
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"0\r\n");
  for (name, value) in trailers {
    let _ = write!(out, "{name}: {value}\r\n");
  }
  out.extend_from_slice(b"\r\n");
  out
}

#[cfg(feature = "tokio")]
#[test]
fn both_clients_say_the_same() {
  use fulmar_http::{Fields, Limits, Method};
  use std::sync::Mutex;

  #[derive(Debug, PartialEq, Eq)]
  struct Answer {
    status: u16,
    fields: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    trailers: Vec<(String, Vec<u8>)>,
  }

  type Outcome = Result<Answer, (ErrorKind, RetryClass)>;
  type RecordedRequests = Arc<Mutex<Vec<Vec<u8>>>>;

  fn normalize_wire(raw: &[u8], addr: SocketAddr) -> Vec<u8> {
    let needle = format!("host: {addr}\r\n");
    let text = String::from_utf8_lossy(raw);
    text.replace(&needle, "host: <addr>\r\n").into_bytes()
  }

  fn spawn_recording_server() -> (
    SocketAddr,
    RecordedRequests,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
  ) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let rec_srv = Arc::clone(&recorded);
    let stop_srv = Arc::clone(&stop);

    let handle = thread::spawn(move || {
      let mut workers = Vec::new();
      while !stop_srv.load(Ordering::Relaxed) {
        match listener.accept() {
          Ok((mut sock, _)) => {
            let _ = sock.set_nonblocking(false);
            let _ = sock.set_nodelay(true);
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let rec = Arc::clone(&rec_srv);
            workers.push(thread::spawn(move || {
              let mut buf = Vec::new();
              while let Some((mut raw, head)) = read_request_head(&mut sock, &mut buf) {
                let req_line = head.lines().next().unwrap_or("");
                let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                let expects_100 = head.to_ascii_lowercase().contains("expect: 100-continue");

                if target == "/expect-417" && expects_100 {
                  rec.lock().unwrap().push(normalize_wire(&raw, addr));
                  let reply = b"HTTP/1.1 417 Expectation Failed\r\ncontent-length: 0\r\n\r\n";
                  if sock.write_all(reply).is_err() || sock.flush().is_err() {
                    break;
                  }
                  continue;
                }

                if target == "/expect-100"
                  && expects_100
                  && (sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err()
                    || sock.flush().is_err())
                {
                  break;
                }

                let Some((body_raw, body)) = read_request_body(&mut sock, &mut buf, &head) else {
                  break;
                };
                raw.extend_from_slice(&body_raw);
                rec.lock().unwrap().push(normalize_wire(&raw, addr));

                let (resp_bytes, close_after): (Vec<u8>, bool) = match target {
                  "/expect-100" | "/expect-417" => {
                    let r = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                    let mut v = r.into_bytes();
                    v.extend_from_slice(&body);
                    (v, false)
                  }
                  "/interim" => {
                    let mut v = b"HTTP/1.1 103 Early Hints\r\nlink: </a.css>\r\n\r\n".to_vec();
                    v.extend_from_slice(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nhint");
                    (v, false)
                  }
                  "/chunked-trailers" => {
                    let mut v = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
                    v.extend_from_slice(&chunked_encode(
                      b"chunked-payload-data",
                      5,
                      &[("x-trailer", "done")],
                    ));
                    (v, false)
                  }
                  "/close-delimited" => (
                    b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nuntil-eof-body".to_vec(),
                    true,
                  ),
                  "/no-content" => (b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(), false),
                  "/last-ms" => {
                    // Answer near the 300 ms response_head deadline so reading ahead of the clock
                    // and restoring blocking mode are exercised on both clients.
                    thread::sleep(Duration::from_millis(180));
                    (
                      b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nlate".to_vec(),
                      false,
                    )
                  }
                  "/malformed" => (b"NOT-HTTP\r\n\r\n".to_vec(), true),
                  "/too-big" => {
                    let mut v = b"HTTP/1.1 200 OK\r\ncontent-length: 5000\r\n\r\n".to_vec();
                    v.extend_from_slice(&[b'B'; 5000]);
                    (v, true)
                  }
                  #[cfg(feature = "decompress")]
                  "/gzip" => {
                    let gz = gzip_encode(b"compressed hello world payload repeated repeated");
                    let mut v = format!(
                      "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
                      gz.len()
                    )
                    .into_bytes();
                    v.extend_from_slice(&gz);
                    (v, false)
                  }
                  _ => {
                    let mut out = format!("{}|{}", req_line, body.len()).into_bytes();
                    if !body.is_empty() && body.len() <= 64 {
                      out.push(b'|');
                      out.extend_from_slice(&body);
                    }
                    let mut v = format!(
                      "HTTP/1.1 200 OK\r\nx-echo: yes\r\ncontent-length: {}\r\n\r\n",
                      out.len()
                    )
                    .into_bytes();
                    v.extend_from_slice(&out);
                    (v, false)
                  }
                };

                if sock.write_all(&resp_bytes).is_err() || sock.flush().is_err() || close_after {
                  break;
                }
              }
            }));
          }
          Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            thread::sleep(Duration::from_millis(5));
          }
          Err(_) => break,
        }
      }
      for w in workers {
        let _ = w.join();
      }
    });

    (addr, recorded, stop, handle)
  }

  fn build_40_requests(addr: SocketAddr) -> Vec<Request> {
    let mut reqs = Vec::with_capacity(40);
    let url = |p: &str| format!("http://{addr}{p}");

    // 1..15: methods, query strings, custom & repeated headers, known bodies of varying sizes.
    reqs.push(Request::get(&url("/r0")).unwrap());
    reqs.push(Request::get(&url("/r1?a=1&b=two%20three")).unwrap());
    reqs.push(
      Request::get(&url("/r2"))
        .unwrap()
        .with_field("x-one", "1")
        .unwrap()
        .with_field("x-two", "2")
        .unwrap(),
    );
    reqs.push(
      Request::get(&url("/r3"))
        .unwrap()
        .with_field("x-multi", "first")
        .unwrap()
        .with_field("x-multi", "second")
        .unwrap(),
    );
    reqs.push(Request::post(&url("/r4")).unwrap());
    reqs.push(Request::post(&url("/r5")).unwrap().with_body("small-post"));
    reqs.push(
      Request::put(&url("/r6"))
        .unwrap()
        .with_idempotent(true)
        .with_body(vec![b'P'; 2048]),
    );
    reqs.push(Request::patch(&url("/r7")).unwrap().with_body("patch-body"));
    reqs.push(Request::delete(&url("/r8")).unwrap());
    reqs.push(
      Request::new(Method::OPTIONS, &url("/r9"))
        .unwrap()
        .with_field("x-opt", "true")
        .unwrap(),
    );
    reqs.push(
      Request::post(&url("/r10"))
        .unwrap()
        .with_body(vec![b'M'; 70_000]),
    );
    reqs.push(
      Request::get(&url("/r11"))
        .unwrap()
        .with_field("user-agent", "caller-agent/1")
        .unwrap(),
    );
    reqs.push(
      Request::get(&url("/r12"))
        .unwrap()
        .with_field("x-default", "caller-override")
        .unwrap(),
    );
    reqs.push(
      Request::get(&url("/r13"))
        .unwrap()
        .with_field("range", "bytes=0-10")
        .unwrap(),
    );
    reqs.push(
      Request::get(&url("/r14"))
        .unwrap()
        .with_field("accept-encoding", "identity")
        .unwrap(),
    );

    // 16..22: special protocol shapes.
    reqs.push(
      Request::post(&url("/expect-100"))
        .unwrap()
        .with_expect_continue(true)
        .with_body("after-100"),
    );
    reqs.push(
      Request::post(&url("/expect-417"))
        .unwrap()
        .with_expect_continue(true)
        .with_body("retry-after-417"),
    );
    reqs.push(Request::get(&url("/interim")).unwrap());
    reqs.push(Request::get(&url("/chunked-trailers")).unwrap());
    reqs.push(Request::get(&url("/close-delimited")).unwrap());
    reqs.push(Request::get(&url("/no-content")).unwrap());
    reqs.push(Request::get(&url("/last-ms")).unwrap().with_limit_for(
      fulmar_http::Wait::ResponseHead,
      Some(Duration::from_millis(450)),
    ));

    // 23..26: error cases and gzip.
    reqs.push(Request::get(&url("/malformed")).unwrap());
    reqs.push(
      Request::get(&url("/too-big"))
        .unwrap()
        .with_max_body(Some(1024)),
    );
    reqs.push(
      Request::get(&url("/upgrade"))
        .unwrap()
        .with_upgrade("websocket")
        .unwrap(),
    );
    #[cfg(feature = "decompress")]
    reqs.push(Request::get(&url("/gzip")).unwrap());
    #[cfg(not(feature = "decompress"))]
    reqs.push(Request::get(&url("/r25")).unwrap());

    // 27..40: additional keep-alive exchanges with bodies and trailers.
    for i in 26..40usize {
      if i % 3 == 0 {
        let mut tr = Fields::new();
        tr.append("x-req-trailer", "yes").unwrap();
        let body = Body::full_with_trailers(format!("body-with-trailer-{i}").into_bytes(), tr);
        reqs.push(
          Request::post(&url(&format!("/r{i}")))
            .unwrap()
            .with_body(body),
        );
      } else if i % 2 == 0 {
        reqs.push(
          Request::post(&url(&format!("/r{i}")))
            .unwrap()
            .with_body(format!("payload-{i}")),
        );
      } else {
        reqs.push(Request::get(&url(&format!("/r{i}"))).unwrap());
      }
    }
    assert_eq!(reqs.len(), 40);
    reqs
  }

  let mut default_fields = Fields::new();
  default_fields.append("x-default", "from-client").unwrap();
  default_fields.append("x-secret", "token-123").unwrap();
  default_fields.mark_sensitive("x-secret").unwrap();

  let make_opts = || {
    let opts = ClientOptions::new()
      .with_default_fields(default_fields.clone())
      .with_user_agent("fulmar-parity/1.0")
      .unwrap()
      .with_limits(Limits::client());
    #[cfg(feature = "decompress")]
    {
      opts.with_decompress(true)
    }
    #[cfg(not(feature = "decompress"))]
    {
      opts
    }
  };

  let (addr_async, rec_async, stop_async, srv_async) = spawn_recording_server();
  let (addr_block, rec_block, stop_block, srv_block) = spawn_recording_server();

  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  let async_client = fulmar_http::tokio::ClientHandle::new(make_opts()).unwrap();
  let block_client = Client::new(make_opts()).unwrap();

  let reqs_async = build_40_requests(addr_async);
  let reqs_block = build_40_requests(addr_block);

  for (idx, (ra, rb)) in reqs_async.into_iter().zip(reqs_block).enumerate() {
    let out_a: Outcome = rt.block_on(async {
      match async_client.send_request(ra).await {
        Ok(resp) => {
          let status = resp.status().code();
          let fields: Vec<_> = resp
            .fields()
            .iter()
            .map(|f| (f.name().to_owned(), f.value().to_vec()))
            .collect();
          let mut body_stream = resp.into_body();
          let mut body = Vec::new();
          let mut buf = [0u8; 257];
          loop {
            match body_stream.read(&mut buf).await {
              Ok(0) => break,
              Ok(n) => body.extend_from_slice(&buf[..n]),
              Err(err) => return Err((err.kind(), err.retry_class())),
            }
          }
          let trailers = body_stream
            .trailers()
            .map(|t| {
              t.iter()
                .map(|f| (f.name().to_owned(), f.value().to_vec()))
                .collect()
            })
            .unwrap_or_default();
          Ok(Answer {
            status,
            fields,
            body,
            trailers,
          })
        }
        Err(send_err) => Err((send_err.error().kind(), send_err.error().retry_class())),
      }
    });

    let out_b: Outcome = match block_client.send_request(rb) {
      Ok(resp) => {
        let status = resp.status().code();
        let fields: Vec<_> = resp
          .fields()
          .iter()
          .map(|f| (f.name().to_owned(), f.value().to_vec()))
          .collect();
        let mut body_reader = resp.into_body();
        let mut body = Vec::new();
        let mut buf = [0u8; 257];
        let mut read_err = None;
        loop {
          match body_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
            Err(io_err) => {
              let err = io_err
                .get_ref()
                .and_then(|e| e.downcast_ref::<Error>())
                .expect("BodyReader io::Error wraps fulmar Error");
              read_err = Some((err.kind(), err.retry_class()));
              break;
            }
          }
        }
        match read_err {
          Some(e) => Err(e),
          None => {
            let trailers = body_reader
              .trailers()
              .map(|t| {
                t.iter()
                  .map(|f| (f.name().to_owned(), f.value().to_vec()))
                  .collect()
              })
              .unwrap_or_default();
            Ok(Answer {
              status,
              fields,
              body,
              trailers,
            })
          }
        }
      }
      Err(err) => Err((err.kind(), err.retry_class())),
    };

    assert_eq!(
      out_a, out_b,
      "request #{idx} diverged between async and blocking"
    );
  }

  drop(async_client);
  drop(block_client);
  stop_async.store(true, Ordering::Relaxed);
  stop_block.store(true, Ordering::Relaxed);
  srv_async.join().unwrap();
  srv_block.join().unwrap();

  let wire_a = rec_async.lock().unwrap().clone();
  let wire_b = rec_block.lock().unwrap().clone();
  assert_eq!(wire_a.len(), wire_b.len());
  for (idx, (wa, wb)) in wire_a.iter().zip(wire_b.iter()).enumerate() {
    assert_eq!(
      wa,
      wb,
      "wire request #{idx} differed:\nasync:    {}\nblocking: {}",
      String::from_utf8_lossy(wa),
      String::from_utf8_lossy(wb)
    );
  }

  // Part B: server closing at byte k across fresh and reused connections produces the exact same
  // table of (Ok / (ErrorKind, RetryClass)) on both clients.
  let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nresult";

  for reused in [false, true] {
    for k in 0..=resp.len() {
      let run_cut_server = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
          let (mut sock, _) = listener.accept().unwrap();
          let _ = sock.set_nodelay(true);
          let mut buf = Vec::new();
          if reused {
            let _ = read_one_request(&mut sock, &mut buf).unwrap();
            sock
              .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
              .unwrap();
            sock.flush().unwrap();
          }
          let _ = read_one_request(&mut sock, &mut buf).unwrap();
          if k > 0 {
            let _ = sock.write_all(&resp[..k]);
            let _ = sock.flush();
          }
          let _ = sock.shutdown(Shutdown::Write);
          drop(sock);
        });
        (addr, handle)
      };

      let (addr_a, h_a) = run_cut_server();
      let async_c = fulmar_http::tokio::ClientHandle::new(plain_options()).unwrap();
      let res_a: Result<Vec<u8>, (ErrorKind, RetryClass)> = rt.block_on(async {
        if reused {
          let w = async_c
            .send_request(Request::get(&format!("http://{addr_a}/w")).unwrap())
            .await
            .unwrap();
          assert_eq!(w.into_body().collect(64).await.unwrap(), b"ok");
        }
        let req = Request::post(&format!("http://{addr_a}/cut"))
          .unwrap()
          .with_retry(false)
          .with_body("payload");
        match async_c.send_request(req).await {
          Ok(r) => r
            .into_body()
            .collect(64)
            .await
            .map_err(|e| (e.kind(), e.retry_class())),
          Err(se) => Err((se.error().kind(), se.error().retry_class())),
        }
      });
      drop(async_c);
      h_a.join().unwrap();

      let (addr_b, h_b) = run_cut_server();
      let block_c = Client::new(plain_options()).unwrap();
      let res_b: Result<Vec<u8>, (ErrorKind, RetryClass)> = {
        if reused {
          let w = block_c
            .send_request(Request::get(&format!("http://{addr_b}/w")).unwrap())
            .unwrap();
          assert_eq!(w.into_body().collect(64).unwrap(), b"ok");
        }
        let req = Request::post(&format!("http://{addr_b}/cut"))
          .unwrap()
          .with_retry(false)
          .with_body("payload");
        match block_c.send_request(req) {
          Ok(r) => r
            .into_body()
            .collect(64)
            .map_err(|e| (e.kind(), e.retry_class())),
          Err(e) => Err((e.kind(), e.retry_class())),
        }
      };
      drop(block_c);
      h_b.join().unwrap();

      assert_eq!(
        res_a, res_b,
        "cut-at-byte mismatch for reused={reused}, k={k}"
      );
    }
  }
}

#[test]
fn an_order_goes_out_once() {
  #[derive(Clone, Copy, Debug)]
  enum Fault {
    CloseBeforeAnswer,
    CloseMidHead,
    CloseMidBody,
    StallBeforeAnswer,
  }

  for reused in [false, true] {
    for fault in [
      Fault::CloseBeforeAnswer,
      Fault::CloseMidHead,
      Fault::CloseMidBody,
      Fault::StallBeforeAnswer,
    ] {
      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      listener.set_nonblocking(true).unwrap();

      let stop = Arc::new(AtomicBool::new(false));
      let stop_srv = Arc::clone(&stop);
      let connections_with_order = Arc::new(AtomicUsize::new(0));
      let parsed_orders = Arc::new(AtomicUsize::new(0));
      let cwo_srv = Arc::clone(&connections_with_order);
      let po_srv = Arc::clone(&parsed_orders);

      let srv = thread::spawn(move || {
        let mut conn_num = 0usize;
        let mut workers = Vec::new();
        while !stop_srv.load(Ordering::Relaxed) {
          match listener.accept() {
            Ok((mut sock, _)) => {
              conn_num += 1;
              let this_conn = conn_num;
              let _ = sock.set_nonblocking(false);
              let _ = sock.set_nodelay(true);
              let cwo = Arc::clone(&cwo_srv);
              let po = Arc::clone(&po_srv);
              workers.push(thread::spawn(move || {
                let mut buf = Vec::new();
                if reused && this_conn == 1 {
                  if read_one_request(&mut sock, &mut buf).is_none() {
                    return;
                  }
                  if sock
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nw")
                    .is_err()
                  {
                    return;
                  }
                  let _ = sock.flush();
                }
                if let Some((_raw, head, body)) = read_one_request(&mut sock, &mut buf) {
                  if head.starts_with("POST /o ") && body == b"order=1" {
                    cwo.fetch_add(1, Ordering::SeqCst);
                    po.fetch_add(1, Ordering::SeqCst);
                  }
                  if this_conn == 1 {
                    match fault {
                      Fault::CloseBeforeAnswer => {
                        let _ = sock.shutdown(Shutdown::Both);
                      }
                      Fault::CloseMidHead => {
                        let _ = sock.write_all(b"HTTP/1.1 200");
                        let _ = sock.flush();
                      }
                      Fault::CloseMidBody => {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nhi");
                        let _ = sock.flush();
                      }
                      Fault::StallBeforeAnswer => {
                        thread::sleep(Duration::from_millis(500));
                      }
                    }
                  } else {
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
                    let _ = sock.flush();
                  }
                }
              }));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
              thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
          }
        }
        for w in workers {
          let _ = w.join();
        }
      });

      let opts = plain_options().with_timeouts(
        Timeouts::client()
          .with_response_head(Some(Duration::from_millis(250)))
          .with_body(Some(Duration::from_millis(250))),
      );
      let client = Client::new(opts).unwrap();

      if reused {
        let w = client
          .send_request(Request::get(&format!("http://{addr}/w")).unwrap())
          .unwrap();
        assert_eq!(w.into_body().collect(64).unwrap(), b"w");
      }

      // Unmarked POST must never be repeated once exposed on the wire.
      let post = Request::post(&format!("http://{addr}/o"))
        .unwrap()
        .with_body("order=1");
      if let Ok(resp) = client.send_request(post) {
        let _ = resp.into_body().collect(64);
      }

      drop(client);
      stop.store(true, Ordering::Relaxed);
      srv.join().unwrap();

      assert_eq!(
        connections_with_order.load(Ordering::SeqCst),
        1,
        "unmarked POST must go to exactly 1 connection (reused={reused}, fault={fault:?})"
      );
      assert_eq!(
        parsed_orders.load(Ordering::SeqCst),
        1,
        "unmarked POST must be observed exactly 1 time (reused={reused}, fault={fault:?})"
      );
    }
  }
}

#[test]
fn both_ways_at_once() {
  const TOTAL: usize = 8 * 1024 * 1024;

  fn byte_at(idx: usize) -> u8 {
    (idx % 251) as u8
  }

  struct PatternReader {
    pos: usize,
    total: usize,
    produced: Arc<AtomicUsize>,
  }

  impl io::Read for PatternReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
      let rem = self.total - self.pos;
      if rem == 0 {
        return Ok(0);
      }
      let n = buf.len().min(rem);
      for (i, slot) in buf[..n].iter_mut().enumerate() {
        *slot = byte_at(self.pos + i);
      }
      self.pos += n;
      self.produced.fetch_add(n, Ordering::Relaxed);
      Ok(n)
    }
  }

  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();

  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    sock.set_nodelay(true).unwrap();
    let mut head_buf = Vec::new();
    let mut tmp = [0u8; 32 * 1024];
    let head_end = loop {
      if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0);
      head_buf.extend_from_slice(&tmp[..n]);
    };

    // Start streaming the 8 MiB response back immediately while still reading the 8 MiB upload.
    sock
      .write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {TOTAL}\r\n\r\n").as_bytes())
      .unwrap();
    let mut echoed = 0usize;
    let initial = &head_buf[head_end..];
    if !initial.is_empty() {
      sock.write_all(initial).unwrap();
      echoed += initial.len();
    }
    while echoed < TOTAL {
      let want = (TOTAL - echoed).min(tmp.len());
      let n = sock.read(&mut tmp[..want]).unwrap();
      assert!(n > 0, "client closed early at {echoed}/{TOTAL}");
      sock.write_all(&tmp[..n]).unwrap();
      echoed += n;
    }
    sock.flush().unwrap();
  });

  let produced = Arc::new(AtomicUsize::new(0));
  let client = Client::new(
    plain_options().with_timeouts(
      Timeouts::client()
        .with_write(Some(Duration::from_secs(5)))
        .with_body(Some(Duration::from_secs(5)))
        .with_total(Some(Duration::from_secs(20))),
    ),
  )
  .unwrap();

  let reader = PatternReader {
    pos: 0,
    total: TOTAL,
    produced: Arc::clone(&produced),
  };
  let req = Request::post(&format!("http://{addr}/duplex"))
    .unwrap()
    .map_body(|_| SendBody::Reader(Box::new(reader), BodyLength::Exact(TOTAL as u64)));

  let t0 = Instant::now();
  let mut resp = client.send_request(req).unwrap();
  assert_eq!(resp.status(), StatusCode::OK);

  let mut received = 0usize;
  let mut buf = [0u8; 16 * 1024];
  loop {
    let n = resp.body_mut().read(&mut buf).unwrap();
    if n == 0 {
      break;
    }
    for (i, &b) in buf[..n].iter().enumerate() {
      assert_eq!(
        b,
        byte_at(received + i),
        "byte mismatch at offset {}",
        received + i
      );
    }
    received += n;
  }

  assert_eq!(received, TOTAL);
  assert_eq!(produced.load(Ordering::Relaxed), TOTAL);
  assert!(
    t0.elapsed() < Duration::from_secs(15),
    "full-duplex transfer stalled: {:?}",
    t0.elapsed()
  );

  srv.join().unwrap();
}

#[test]
fn an_early_answer() {
  const UPLOAD_LEN: usize = 8 * 1024 * 1024;
  const READ_BEFORE_REJECT: usize = 1024 * 1024;
  const REJECT_BODY_LEN: usize = 64 * 1024;

  struct LargeReader {
    rem: usize,
  }
  impl io::Read for LargeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
      let n = buf.len().min(self.rem);
      buf[..n].fill(b'U');
      self.rem -= n;
      Ok(n)
    }
  }

  for shutdown_after_413 in [false, true] {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();

    let srv = thread::spawn(move || {
      let (mut sock, _) = listener.accept().unwrap();
      sock.set_nodelay(true).unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 16 * 1024];
      let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos + 4;
        }
        let n = sock.read(&mut tmp).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
      };

      let mut body_read = buf.len() - head_end;
      while body_read < READ_BEFORE_REJECT {
        let want = (READ_BEFORE_REJECT - body_read).min(tmp.len());
        let n = sock.read(&mut tmp[..want]).unwrap();
        assert!(n > 0);
        body_read += n;
      }

      // Stop reading the remaining 7 MiB and answer 413 with a 64 KiB body.
      let mut reply = format!(
        "HTTP/1.1 413 Content Too Large\r\nconnection: close\r\ncontent-length: {REJECT_BODY_LEN}\r\n\r\n"
      )
      .into_bytes();
      reply.resize(reply.len() + REJECT_BODY_LEN, b'E');
      sock.write_all(&reply).unwrap();
      sock.flush().unwrap();
      if shutdown_after_413 {
        let _ = sock.shutdown(Shutdown::Write);
      }
      let _ = done_rx.recv_timeout(Duration::from_secs(5));
    });

    let client = Client::new(
      plain_options().with_timeouts(
        Timeouts::client()
          .with_write(Some(Duration::from_secs(5)))
          .with_total(Some(Duration::from_secs(15))),
      ),
    )
    .unwrap();

    let req = Request::post(&format!("http://{addr}/upload"))
      .unwrap()
      .map_body(|_| {
        SendBody::Reader(
          Box::new(LargeReader { rem: UPLOAD_LEN }),
          BodyLength::Exact(UPLOAD_LEN as u64),
        )
      });

    let resp = client.send_request(req).unwrap();
    assert_eq!(resp.status(), StatusCode::CONTENT_TOO_LARGE);
    let body = resp.into_body().collect(REJECT_BODY_LEN + 1024).unwrap();
    assert_eq!(body.len(), REJECT_BODY_LEN);
    assert!(body.iter().all(|&b| b == b'E'));

    let _ = done_tx.send(());
    srv.join().unwrap();
  }
}

#[test]
fn threads_share_the_client() {
  const THREADS: usize = 64;
  const REQS_PER_THREAD: usize = 100;
  const PLACES: usize = 4;

  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  listener.set_nonblocking(true).unwrap();

  let current_conns = Arc::new(AtomicUsize::new(0));
  let max_conns = Arc::new(AtomicUsize::new(0));
  let served = Arc::new(AtomicUsize::new(0));
  let stop = Arc::new(AtomicBool::new(false));

  let cur_s = Arc::clone(&current_conns);
  let max_s = Arc::clone(&max_conns);
  let srv_cnt = Arc::clone(&served);
  let stop_s = Arc::clone(&stop);

  let server = thread::spawn(move || {
    let mut workers = Vec::new();
    while !stop_s.load(Ordering::Relaxed) {
      match listener.accept() {
        Ok((mut sock, _)) => {
          let _ = sock.set_nonblocking(false);
          let _ = sock.set_nodelay(true);
          let cur = cur_s.fetch_add(1, Ordering::SeqCst) + 1;
          max_s.fetch_max(cur, Ordering::SeqCst);
          let c = Arc::clone(&cur_s);
          let s = Arc::clone(&srv_cnt);
          workers.push(thread::spawn(move || {
            let mut buf = Vec::new();
            while read_one_request(&mut sock, &mut buf).is_some() {
              s.fetch_add(1, Ordering::Relaxed);
              if sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .is_err()
              {
                break;
              }
            }
            c.fetch_sub(1, Ordering::SeqCst);
          }));
        }
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
          thread::sleep(Duration::from_millis(2));
        }
        Err(_) => break,
      }
    }
    for w in workers {
      let _ = w.join();
    }
  });

  let client = Client::new(
    plain_options()
      .with_pool(
        PoolLimits::default()
          .with_max_connections_per_origin(PLACES)
          .with_max_connections(PLACES),
      )
      .with_timeouts(Timeouts::client().with_pool_wait(Some(Duration::from_secs(30)))),
  )
  .unwrap();

  let url = format!("http://{addr}/work");
  let mut handles = Vec::with_capacity(THREADS);
  for _ in 0..THREADS {
    let c = client.clone();
    let u = url.clone();
    handles.push(thread::spawn(move || {
      for _ in 0..REQS_PER_THREAD {
        let resp = c.send_request(Request::get(&u).unwrap()).unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.into_body().collect(64).unwrap(), b"ok");
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }

  assert_eq!(served.load(Ordering::Relaxed), THREADS * REQS_PER_THREAD);
  assert!(
    max_conns.load(Ordering::SeqCst) <= PLACES,
    "exceeded {PLACES} concurrent connections: {}",
    max_conns.load(Ordering::SeqCst)
  );

  let stats = client.stats();
  assert_eq!(stats.dialing(), 0);
  assert_eq!(stats.busy(), 0);
  assert_eq!(stats.waiting(), 0);
  assert_eq!(stats.shared(), 0);
  assert_eq!(stats.draining(), 0);
  assert!(stats.idle() <= PLACES);

  drop(client);
  let wait_close = Instant::now();
  while current_conns.load(Ordering::SeqCst) > 0 {
    assert!(
      wait_close.elapsed() < Duration::from_secs(5),
      "idle connections stayed open after client drop"
    );
    thread::sleep(Duration::from_millis(5));
  }
  stop.store(true, Ordering::Relaxed);
  server.join().unwrap();
}

#[test]
fn a_stale_connection_costs_nothing() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  let (closed_tx, closed_rx) = mpsc::channel::<()>();

  let srv = thread::spawn(move || {
    // Connection 1: answer request 1, then immediately close while idle.
    let (mut s1, _) = listener.accept().unwrap();
    let mut b1 = Vec::new();
    let _ = read_one_request(&mut s1, &mut b1).unwrap();
    s1.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nwarm")
      .unwrap();
    s1.flush().unwrap();
    let _ = s1.shutdown(Shutdown::Both);
    drop(s1);
    closed_tx.send(()).unwrap();

    // Connection 2: must serve the non-retriable POST cleanly.
    let (mut s2, _) = listener.accept().unwrap();
    let mut b2 = Vec::new();
    let (_raw, head, body) = read_one_request(&mut s2, &mut b2).unwrap();
    assert!(head.starts_with("POST /order "));
    assert_eq!(body, b"pay=1");
    s2.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\npaid")
      .unwrap();
    s2.flush().unwrap();
  });

  let client = Client::new(plain_options()).unwrap();
  let warm = client
    .send_request(Request::get(&format!("http://{addr}/warm")).unwrap())
    .unwrap();
  assert_eq!(warm.into_body().collect(64).unwrap(), b"warm");

  // Wait until the server has closed the idle socket and the FIN reaches loopback.
  closed_rx.recv().unwrap();
  thread::sleep(Duration::from_millis(20));

  // Even with `with_retry(false)`, the checkout's `is_spoiled` check catches the dead socket and
  // dials a fresh connection before sending a byte.
  let order = Request::post(&format!("http://{addr}/order"))
    .unwrap()
    .with_retry(false)
    .with_body("pay=1");
  let resp = client.send_request(order).unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).unwrap(), b"paid");

  drop(client);
  srv.join().unwrap();
}

#[test]
fn the_old_ones_go() {
  let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr_a = listener_a.local_addr().unwrap();
  let a_closed = Arc::new(AtomicBool::new(false));
  let a_closed_srv = Arc::clone(&a_closed);

  let srv_a = thread::spawn(move || {
    let (mut sock, _) = listener_a.accept().unwrap();
    let mut buf = Vec::new();
    let _ = read_one_request(&mut sock, &mut buf).unwrap();
    sock
      .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\na")
      .unwrap();
    sock.flush().unwrap();
    // Wait until the client closes connection A during another origin's checkout.
    let mut tmp = [0u8; 16];
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    if matches!(sock.read(&mut tmp), Ok(0)) {
      a_closed_srv.store(true, Ordering::SeqCst);
    }
  });

  let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr_b = listener_b.local_addr().unwrap();
  let srv_b = thread::spawn(move || {
    let (mut sock, _) = listener_b.accept().unwrap();
    let mut buf = Vec::new();
    let _ = read_one_request(&mut sock, &mut buf).unwrap();
    sock
      .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nb")
      .unwrap();
    sock.flush().unwrap();
  });

  let client = Client::new(
    plain_options().with_timeouts(Timeouts::client().with_idle(Some(Duration::from_millis(200)))),
  )
  .unwrap();

  let ra = client
    .send_request(Request::get(&format!("http://{addr_a}/a")).unwrap())
    .unwrap();
  assert_eq!(ra.into_body().collect(64).unwrap(), b"a");
  assert_eq!(client.stats().idle(), 1);
  assert!(!a_closed.load(Ordering::SeqCst));

  // Wait past origin A's idle expiry, then send a request to origin B: the checkout sweep closes
  // origin A's expired idle connection.
  thread::sleep(Duration::from_millis(280));
  let rb = client
    .send_request(Request::get(&format!("http://{addr_b}/b")).unwrap())
    .unwrap();
  assert_eq!(rb.into_body().collect(64).unwrap(), b"b");

  srv_a.join().unwrap();
  assert!(a_closed.load(Ordering::SeqCst));
  assert_eq!(client.stats().idle(), 1);

  drop(client);
  srv_b.join().unwrap();
}

#[test]
fn drops() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  listener.set_nonblocking(true).unwrap();

  let accepts = Arc::new(AtomicUsize::new(0));
  let stop = Arc::new(AtomicBool::new(false));
  let accepts_s = Arc::clone(&accepts);
  let stop_s = Arc::clone(&stop);

  let srv = thread::spawn(move || {
    let mut workers = Vec::new();
    while !stop_s.load(Ordering::Relaxed) {
      match listener.accept() {
        Ok((mut sock, _)) => {
          let _ = sock.set_nonblocking(false);
          let _ = sock.set_nodelay(true);
          accepts_s.fetch_add(1, Ordering::SeqCst);
          workers.push(thread::spawn(move || {
            let mut buf = Vec::new();
            while let Some((_raw, head, _body)) = read_one_request(&mut sock, &mut buf) {
              let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
              let res = match path {
                "/small" => {
                  let mut v = b"HTTP/1.1 200 OK\r\ncontent-length: 1024\r\n\r\n".to_vec();
                  v.resize(v.len() + 1024, b's');
                  sock.write_all(&v).and_then(|()| sock.flush())
                }
                "/big" => {
                  let mut v = b"HTTP/1.1 200 OK\r\ncontent-length: 262144\r\n\r\n".to_vec();
                  v.resize(v.len() + 4096, b'b');
                  if sock.write_all(&v).is_err() || sock.flush().is_err() {
                    break;
                  }
                  thread::sleep(Duration::from_millis(200));
                  let rest = vec![b'b'; 262144 - 4096];
                  sock.write_all(&rest).and_then(|()| sock.flush())
                }
                "/after-client-drop" => {
                  let mut v = b"HTTP/1.1 200 OK\r\ncontent-length: 12\r\n\r\nstill-".to_vec();
                  if sock.write_all(&v).is_err() || sock.flush().is_err() {
                    break;
                  }
                  thread::sleep(Duration::from_millis(50));
                  v.clear();
                  v.extend_from_slice(b"alive!");
                  sock.write_all(&v).and_then(|()| sock.flush())
                }
                _ => sock
                  .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                  .and_then(|()| sock.flush()),
              };
              if res.is_err() {
                break;
              }
            }
          }));
        }
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
          thread::sleep(Duration::from_millis(5));
        }
        Err(_) => break,
      }
    }
    for w in workers {
      let _ = w.join();
    }
  });

  let client = Client::new(plain_options()).unwrap();

  // 1. Read body to its end, then drop -> connection is parked and reused.
  {
    let mut resp = client
      .send_request(Request::get(&format!("http://{addr}/ok")).unwrap())
      .unwrap();
    let mut out = Vec::new();
    resp.body_mut().read_to_end(&mut out).unwrap();
    assert_eq!(out, b"ok");
  }
  assert_eq!(accepts.load(Ordering::SeqCst), 1);

  // 2. Drop body with small unread rest already buffered -> drained and connection reused.
  {
    let mut resp = client
      .send_request(Request::get(&format!("http://{addr}/small")).unwrap())
      .unwrap();
    let mut head_part = [0u8; 64];
    resp.body_mut().read_exact(&mut head_part).unwrap();
    thread::sleep(Duration::from_millis(20));
    drop(resp);
  }
  let reused_check = client
    .send_request(Request::get(&format!("http://{addr}/ok")).unwrap())
    .unwrap();
  assert_eq!(reused_check.into_body().collect(64).unwrap(), b"ok");
  assert_eq!(
    accepts.load(Ordering::SeqCst),
    1,
    "connection with already-buffered rest should be drained and reused"
  );

  // 3. Drop body in the middle of a large slow response -> connection closes, next request dials.
  {
    let mut resp = client
      .send_request(Request::get(&format!("http://{addr}/big")).unwrap())
      .unwrap();
    let mut chunk = [0u8; 64];
    let n = resp.body_mut().read(&mut chunk).unwrap();
    assert!(n > 0);
    drop(resp);
  }
  let after_mid_drop = client
    .send_request(Request::get(&format!("http://{addr}/ok")).unwrap())
    .unwrap();
  assert_eq!(after_mid_drop.into_body().collect(64).unwrap(), b"ok");
  assert_eq!(
    accepts.load(Ordering::SeqCst),
    2,
    "dropping mid-body must close connection and open a new one"
  );

  // 4. Drop Client while a BodyReader is still being read -> body completes cleanly.
  let resp = client
    .send_request(Request::get(&format!("http://{addr}/after-client-drop")).unwrap())
    .unwrap();
  drop(client);
  let body = resp.into_body().collect(64).unwrap();
  assert_eq!(body, b"still-alive!");

  stop.store(true, Ordering::Relaxed);
  srv.join().unwrap();
}

#[test]
fn readers() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  listener.set_nonblocking(true).unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let stop_s = Arc::clone(&stop);
  let srv = thread::spawn(move || {
    let mut workers = Vec::new();
    while !stop_s.load(Ordering::Relaxed) {
      match listener.accept() {
        Ok((mut sock, _)) => {
          let _ = sock.set_nonblocking(false);
          let _ = sock.set_nodelay(true);
          workers.push(thread::spawn(move || {
            let mut buf = Vec::new();
            while let Some((_raw, _head, body)) = read_one_request(&mut sock, &mut buf) {
              let reply = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
              if sock.write_all(reply.as_bytes()).is_err()
                || sock.write_all(&body).is_err()
                || sock.flush().is_err()
              {
                break;
              }
            }
          }));
        }
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
          thread::sleep(Duration::from_millis(5));
        }
        Err(_) => break,
      }
    }
    for w in workers {
      let _ = w.join();
    }
  });

  // Single pool place so any leaked connection or poisoned lock immediately breaks the next call.
  let client = Client::new(
    plain_options()
      .with_pool(
        PoolLimits::default()
          .with_max_connections_per_origin(1)
          .with_max_connections(1),
      )
      .with_timeouts(Timeouts::client().with_pool_wait(Some(Duration::from_secs(2)))),
  )
  .unwrap();
  let url = format!("http://{addr}/echo");

  let assert_place_free = |c: &Client, label: &str| {
    let stats = c.stats();
    assert_eq!(stats.busy(), 0, "{label}: leaked busy place");
    assert_eq!(stats.dialing(), 0, "{label}: leaked dialing place");
    let check = c
      .send_request(Request::post(&url).unwrap().with_body("probe"))
      .unwrap();
    assert_eq!(check.into_body().collect(64).unwrap(), b"probe");
  };

  // 1. Known length.
  let known_payload = vec![b'K'; 40_000];
  let req = Request::post(&url).unwrap().map_body(|_| {
    SendBody::Reader(
      Box::new(Cursor::new(known_payload.clone())),
      BodyLength::Exact(known_payload.len() as u64),
    )
  });
  let got = client
    .send_request(req)
    .unwrap()
    .into_body()
    .collect(64 * 1024)
    .unwrap();
  assert_eq!(got, known_payload);

  // 2. Unknown length (chunked).
  let unknown_payload = vec![b'U'; 35_000];
  let req = Request::post(&url).unwrap().map_body(|_| {
    SendBody::Reader(
      Box::new(Cursor::new(unknown_payload.clone())),
      BodyLength::Unknown,
    )
  });
  let got = client
    .send_request(req)
    .unwrap()
    .into_body()
    .collect(64 * 1024)
    .unwrap();
  assert_eq!(got, unknown_payload);

  // 3. Too short (declared 1000, reader ends at 400).
  let req = Request::post(&url).unwrap().map_body(|_| {
    SendBody::Reader(
      Box::new(Cursor::new(vec![b's'; 400])),
      BodyLength::Exact(1000),
    )
  });
  let err = client.send_request(req).unwrap_err();
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  assert_place_free(&client, "too short");

  // 4. Longer reader is cut at its declared length (100 of 200; 0 of 10 without reading).
  let req = Request::post(&url).unwrap().map_body(|_| {
    SendBody::Reader(
      Box::new(Cursor::new(vec![b'l'; 200])),
      BodyLength::Exact(100),
    )
  });
  let got = client
    .send_request(req)
    .unwrap()
    .into_body()
    .collect(1024)
    .unwrap();
  assert_eq!(got, vec![b'l'; 100]);
  assert_place_free(&client, "capped at declared length");

  let req = Request::post(&url)
    .unwrap()
    .map_body(|_| SendBody::Reader(Box::new(Cursor::new(vec![b'z'; 10])), BodyLength::Exact(0)));
  let got = client
    .send_request(req)
    .unwrap()
    .into_body()
    .collect(1024)
    .unwrap();
  assert!(got.is_empty());
  assert_place_free(&client, "exact zero capped");

  // 5. Failing reader -> ErrorKind::BodySource.
  struct FailingReader;
  impl io::Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
      Err(io::Error::new(io::ErrorKind::BrokenPipe, "reader failed"))
    }
  }
  let req = Request::post(&url)
    .unwrap()
    .map_body(|_| SendBody::Reader(Box::new(FailingReader), BodyLength::Unknown));
  let err = client.send_request(req).unwrap_err();
  assert_eq!(err.kind(), ErrorKind::BodySource);
  assert_place_free(&client, "failing reader");

  // 6. Panicking reader -> unwinds outside any pool lock, closes connection, frees place.
  struct PanickingReader;
  impl io::Read for PanickingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
      panic!("intentional reader panic");
    }
  }
  let req = Request::post(&url)
    .unwrap()
    .map_body(|_| SendBody::Reader(Box::new(PanickingReader), BodyLength::Unknown));
  let caught = catch_unwind(AssertUnwindSafe(|| client.send_request(req)));
  assert!(caught.is_err(), "panicking reader must unwind");
  assert_place_free(&client, "panicking reader");

  drop(client);
  stop.store(true, Ordering::Relaxed);
  srv.join().unwrap();
}

#[test]
fn send_high_water_zero_still_sends_bodies() {
  use fulmar_http::Limits;

  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();

  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    sock.set_nodelay(true).unwrap();
    let mut buf = Vec::new();
    for _ in 0..2 {
      let (_raw, _head, body) = read_one_request(&mut sock, &mut buf).unwrap();
      let reply = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
      sock.write_all(reply.as_bytes()).unwrap();
      sock.write_all(&body).unwrap();
      sock.flush().unwrap();
    }
  });

  let client = Client::new(
    plain_options()
      .with_limits(Limits::client().with_send_high_water(0))
      .with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(5)))),
  )
  .unwrap();
  let url = format!("http://{addr}/echo");

  let known = b"known body with zero high water".to_vec();
  let resp = client
    .send_request(Request::post(&url).unwrap().with_body(known.clone()))
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(1024).unwrap(), known);

  let streamed = b"streamed reader body with zero high water".to_vec();
  let req = Request::post(&url).unwrap().map_body(|_| {
    SendBody::Reader(
      Box::new(Cursor::new(streamed.clone())),
      BodyLength::Exact(streamed.len() as u64),
    )
  });
  let resp = client.send_request(req).unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(1024).unwrap(), streamed);

  drop(client);
  srv.join().unwrap();
}

#[test]
fn reads_and_decodes() {
  let payload: Vec<u8> = (0..80_000usize)
    .map(|i| ((i.wrapping_mul(17).wrapping_add(i >> 4)) & 0xff) as u8)
    .collect();
  #[cfg(feature = "decompress")]
  let gz_payload = gzip_encode(&payload);

  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  listener.set_nonblocking(true).unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let stop_s = Arc::clone(&stop);
  let payload_s = payload.clone();
  #[cfg(feature = "decompress")]
  let gz_s = gz_payload.clone();

  let srv = thread::spawn(move || {
    let mut workers = Vec::new();
    while !stop_s.load(Ordering::Relaxed) {
      match listener.accept() {
        Ok((mut sock, _)) => {
          let _ = sock.set_nonblocking(false);
          let _ = sock.set_nodelay(true);
          let p = payload_s.clone();
          #[cfg(feature = "decompress")]
          let gz = gz_s.clone();
          workers.push(thread::spawn(move || {
            let mut buf = Vec::new();
            while let Some((_raw, head, _body)) = read_one_request(&mut sock, &mut buf) {
              let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
              let resp: Vec<u8> = match path {
                "/plain" => {
                  let mut v =
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", p.len()).into_bytes();
                  v.extend_from_slice(&p);
                  v
                }
                "/chunked" => {
                  let mut v = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
                  v.extend_from_slice(&chunked_encode(&p, 4096, &[("x-sum", "plain-ok")]));
                  v
                }
                #[cfg(feature = "decompress")]
                "/gzip-chunked" => {
                  let mut v = b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
                  v.extend_from_slice(&chunked_encode(&gz, 2048, &[("x-sum", "gzip-ok")]));
                  v
                }
                "/truncated" => {
                  let _ = sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nhi");
                  let _ = sock.flush();
                  break;
                }
                _ => b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec(),
              };
              if sock.write_all(&resp).is_err() || sock.flush().is_err() {
                break;
              }
            }
          }));
        }
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
          thread::sleep(Duration::from_millis(5));
        }
        Err(_) => break,
      }
    }
    for w in workers {
      let _ = w.join();
    }
  });

  let opts = ClientOptions::new();
  #[cfg(feature = "decompress")]
  let opts = opts.with_decompress(true);
  let client = Client::new(opts).unwrap();

  // `read` with buffers from 1 byte to 70,000 bytes on plain and chunked (+ trailers).
  for &buf_size in &[1usize, 7, 64, 4096, 16_384, 70_000] {
    let mut resp = client
      .send_request(Request::get(&format!("http://{addr}/plain")).unwrap())
      .unwrap();
    assert_eq!(
      resp.body().length(),
      BodyLength::Exact(payload.len() as u64)
    );
    let mut out = Vec::with_capacity(payload.len());
    let mut buf = vec![0u8; buf_size];
    loop {
      let n = resp.body_mut().read(&mut buf).unwrap();
      if n == 0 {
        break;
      }
      out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out, payload, "plain read mismatch with buf_size={buf_size}");

    let mut resp = client
      .send_request(Request::get(&format!("http://{addr}/chunked")).unwrap())
      .unwrap();
    assert_eq!(resp.body().length(), BodyLength::Unknown);
    assert!(resp.body_mut().trailers().is_none());
    let mut out = Vec::with_capacity(payload.len());
    loop {
      let n = resp.body_mut().read(&mut buf).unwrap();
      if n == 0 {
        break;
      }
      out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(
      out, payload,
      "chunked read mismatch with buf_size={buf_size}"
    );
    let tr = resp.body_mut().trailers().expect("expected trailers");
    assert_eq!(tr.get("x-sum"), Some(b"plain-ok".as_slice()));
    assert!(resp.body_mut().trailers().is_none());
  }

  // `collect` succeeds within limit and refuses above limit.
  let collected = client
    .send_request(Request::get(&format!("http://{addr}/plain")).unwrap())
    .unwrap()
    .into_body()
    .collect(payload.len())
    .unwrap();
  assert_eq!(collected, payload);

  let too_large = client
    .send_request(Request::get(&format!("http://{addr}/plain")).unwrap())
    .unwrap()
    .into_body()
    .collect(100)
    .unwrap_err();
  assert_eq!(too_large.kind(), ErrorKind::Refused(Limit::Collect));

  // `read` wraps our `Error` inside `std::io::Error` reachable via `get_ref()`.
  let mut trunc = client
    .send_request(Request::get(&format!("http://{addr}/truncated")).unwrap())
    .unwrap();
  let mut sink = Vec::new();
  let io_err = trunc.body_mut().read_to_end(&mut sink).unwrap_err();
  let inner = io_err
    .get_ref()
    .and_then(|e| e.downcast_ref::<Error>())
    .expect("BodyReader io::Error must wrap fulmar Error");
  assert_eq!(inner.kind(), ErrorKind::Closed);

  // Gzip decoding across buffer sizes (1 to 70,000), `collect`, and trailers.
  #[cfg(feature = "decompress")]
  {
    for &buf_size in &[1usize, 13, 1024, 70_000] {
      let mut resp = client
        .send_request(Request::get(&format!("http://{addr}/gzip-chunked")).unwrap())
        .unwrap();
      assert!(resp.fields().get("content-encoding").is_none());
      assert!(resp.fields().get("content-length").is_none());
      let mut out = Vec::with_capacity(payload.len());
      let mut buf = vec![0u8; buf_size];
      loop {
        let n = resp.body_mut().read(&mut buf).unwrap();
        if n == 0 {
          break;
        }
        out.extend_from_slice(&buf[..n]);
      }
      assert_eq!(out, payload, "gzip read mismatch with buf_size={buf_size}");
      let tr = resp.body_mut().trailers().expect("expected gzip trailers");
      assert_eq!(tr.get("x-sum"), Some(b"gzip-ok".as_slice()));
    }

    let collected = client
      .send_request(Request::get(&format!("http://{addr}/gzip-chunked")).unwrap())
      .unwrap()
      .into_body()
      .collect(payload.len() + 1024)
      .unwrap();
    assert_eq!(collected, payload);
  }

  drop(client);
  stop.store(true, Ordering::Relaxed);
  srv.join().unwrap();
}

#[test]
fn what_a_channel_is_here() {
  fn assert_send_sync_clone<T: Send + Sync + Clone>() {}
  assert_send_sync_clone::<Client>();

  // Custom async resolver is refused by option name in `Client::new`.
  struct UnusedResolver;
  impl fulmar_http::Resolve for UnusedResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      panic!("must never be called");
    }
  }
  let opt_err = Client::new(
    ClientOptions::new().with_dial(DialOptions::new().with_resolver(Arc::new(UnusedResolver))),
  )
  .expect_err("custom async resolver must be refused");
  assert_eq!(opt_err.option(), "resolver");

  let client = Client::new(plain_options()).unwrap();

  // `Body::channel` is refused with `InvalidMessage` before anything is resolved.
  let (_tx, ch_body) = Body::channel(1024);
  let req = Request::post("http://must-not-resolve.invalid/")
    .unwrap()
    .with_body(ch_body);
  let err = client.send_request(req).unwrap_err();
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);

  // `Body::from_source` is refused with `InvalidMessage` before anything is resolved.
  struct DummySource;
  impl BodySource for DummySource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      panic!("blocking client must never poll an async BodySource");
    }
  }
  let req = Request::post("http://must-not-resolve.invalid/")
    .unwrap()
    .with_body(Body::from_source(Box::new(DummySource)));
  let err = client.send_request(req).unwrap_err();
  assert_eq!(err.kind(), ErrorKind::InvalidMessage);
  assert_eq!(err.retry_class(), RetryClass::Unprocessed);
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
mod tls_helpers {
  use fulmar_http::TlsClient;
  use fulmar_tls::{
    RecordIo, RxEvent, SystemClock, VecRx,
    rustls::{
      ClientConfig, RootCertStore, ServerConfig,
      crypto::{CryptoProvider, Identity},
      enums::ApplicationProtocol,
      pki_types::{CertificateDer, PrivateKeyDer},
    },
  };
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
  use std::{
    io::Write as _,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
      Arc,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
  };

  #[allow(clippy::vec_init_then_push)]
  pub(super) fn enabled_providers() -> Vec<CryptoProvider> {
    let mut providers = Vec::new();
    #[cfg(feature = "tls-aws-lc-rs")]
    providers.push(fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER);
    #[cfg(feature = "tls-ring")]
    providers.push(fulmar_tls::rustls_ring::DEFAULT_PROVIDER);
    providers
  }

  pub(super) fn build_tls_pair(provider: CryptoProvider) -> (TlsClient, Arc<ServerConfig>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "blocking-tls-test-ca");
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

    let provider = Arc::new(provider);
    let client_cfg =
      ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    let mut server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
      .unwrap();
    server_cfg.alpn_protocols = vec![ApplicationProtocol::from(b"http/1.1")];

    (
      TlsClient::from_config(Arc::new(client_cfg)),
      Arc::new(server_cfg),
    )
  }

  fn seal_all(io: &mut RecordIo, data: &[u8], out: &mut Vec<u8>) {
    for chunk in data.chunks(16 * 1024) {
      let _ = io.seal(&[chunk], out).unwrap();
    }
  }

  /// Blocking TLS keep-alive echo server over `fulmar_tls::RecordIo` with no async runtime.
  pub(super) fn serve_tls_connection(mut socket: TcpStream, config: &Arc<ServerConfig>) {
    let _ = socket.set_nodelay(true);
    let _ = socket.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = socket.set_write_timeout(Some(Duration::from_secs(10)));
    let mut io = RecordIo::server(config).unwrap();
    let mut rx = VecRx::new();
    let mut out = Vec::new();
    let mut plain = Vec::new();

    loop {
      let event = match io.process(&mut rx, &mut out) {
        Ok(ev) => ev,
        Err(_) => {
          let _ = socket.write_all(&out);
          return;
        }
      };

      if let RxEvent::Plaintext = event {
        let data = io.plaintext_mut(&mut rx);
        plain.extend_from_slice(data);
        let len = data.len();
        io.consume(&mut rx, len).unwrap();

        while let Some(head_end) = plain
          .windows(4)
          .position(|w| w == b"\r\n\r\n")
          .map(|p| p + 4)
        {
          let head_str = String::from_utf8_lossy(&plain[..head_end]).into_owned();
          let cl: usize = head_str
            .lines()
            .skip(1)
            .find_map(|line| {
              let (k, v) = line.split_once(':')?;
              k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
            })
            .unwrap_or(0);
          if plain.len() < head_end + cl {
            break;
          }
          let body = plain[head_end..head_end + cl].to_vec();
          plain.drain(..head_end + cl);

          let resp_body: &[u8] = if body.is_empty() { b"tls-ok" } else { &body };
          let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
            resp_body.len()
          );
          seal_all(&mut io, head.as_bytes(), &mut out);
          seal_all(&mut io, resp_body, &mut out);
        }
      }

      if !out.is_empty() {
        if socket.write_all(&out).is_err() || socket.flush().is_err() {
          return;
        }
        out.clear();
      }

      match event {
        RxEvent::NeedInput(_) if rx.fill_from(&mut socket).is_err() => return,
        RxEvent::PeerClosed => {
          let _ = io.send_close_notify(&mut out);
          let _ = socket.write_all(&out);
          return;
        }
        RxEvent::Eof(_) => return,
        _ => {}
      }
    }
  }

  pub(super) fn spawn_tls_server(
    config: Arc<ServerConfig>,
  ) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
  ) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let acc_s = Arc::clone(&accepts);
    let stop_s = Arc::clone(&stop);

    let handle = thread::spawn(move || {
      let mut workers = Vec::new();
      while !stop_s.load(Ordering::Relaxed) {
        match listener.accept() {
          Ok((sock, _)) => {
            let _ = sock.set_nonblocking(false);
            acc_s.fetch_add(1, Ordering::SeqCst);
            let cfg = Arc::clone(&config);
            workers.push(thread::spawn(move || serve_tls_connection(sock, &cfg)));
          }
          Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
            thread::sleep(Duration::from_millis(5));
          }
          Err(_) => break,
        }
      }
      for w in workers {
        let _ = w.join();
      }
    });

    (addr, accepts, stop, handle)
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[test]
fn https() {
  for provider in tls_helpers::enabled_providers() {
    let (tls_client, server_cfg) = tls_helpers::build_tls_pair(provider);
    let (addr, accepts, stop, srv) = tls_helpers::spawn_tls_server(server_cfg);

    let client =
      Client::new(plain_options().with_dial(DialOptions::new().with_tls(tls_client))).unwrap();
    let url = format!("https://127.0.0.1:{}/echo", addr.port());

    // First GET over TLS.
    let resp = client.send_request(Request::get(&url).unwrap()).unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.info().and_then(|i| i.tls()).is_some());
    assert_eq!(resp.into_body().collect(64).unwrap(), b"tls-ok");

    // Second large POST (256 KiB) reuses the same TLS connection.
    let payload: Vec<u8> = (0..262_144usize).map(|i| (i & 0xff) as u8).collect();
    let resp = client
      .send_request(Request::post(&url).unwrap().with_body(payload.clone()))
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let echoed = resp.into_body().collect(512 * 1024).unwrap();
    assert_eq!(echoed, payload);
    assert_eq!(
      accepts.load(Ordering::SeqCst),
      1,
      "expected TLS connection reuse"
    );

    drop(client);
    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
  }
}

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[test]
fn early_413_over_tls_does_not_wait_for_write_timeout() {
  use fulmar_tls::{RecordIo, RxEvent, VecRx};

  const UPLOAD_LEN: usize = 8 * 1024 * 1024;
  const READ_BEFORE_REJECT: usize = 1024 * 1024;
  const REJECT_BODY_LEN: usize = 64 * 1024;

  struct LargeReader {
    rem: usize,
  }
  impl io::Read for LargeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
      let n = buf.len().min(self.rem);
      buf[..n].fill(b'U');
      self.rem -= n;
      Ok(n)
    }
  }

  let provider = tls_helpers::enabled_providers().into_iter().next().unwrap();
  let (tls_client, server_cfg) = tls_helpers::build_tls_pair(provider);

  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  let (done_tx, done_rx) = mpsc::channel::<()>();

  let srv = thread::spawn(move || {
    let (mut socket, _) = listener.accept().unwrap();
    let _ = socket.set_nodelay(true);
    let _ = socket.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = socket.set_write_timeout(Some(Duration::from_secs(10)));

    let mut io = RecordIo::server(&server_cfg).unwrap();
    let mut rx = VecRx::new();
    let mut out = Vec::new();
    let mut plain = Vec::new();
    let mut head_end: Option<usize> = None;

    loop {
      let event = io.process(&mut rx, &mut out).unwrap();
      if !out.is_empty() {
        socket.write_all(&out).unwrap();
        socket.flush().unwrap();
        out.clear();
      }
      if let RxEvent::Plaintext = event {
        let data = io.plaintext_mut(&mut rx);
        plain.extend_from_slice(data);
        let len = data.len();
        io.consume(&mut rx, len).unwrap();
        if head_end.is_none() {
          head_end = plain
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4);
        }
        if let Some(he) = head_end
          && plain.len() >= he + READ_BEFORE_REJECT
        {
          break;
        }
      }
      if let RxEvent::NeedInput(_) = event {
        let n = rx.fill_from(&mut socket).unwrap();
        assert!(n > 0);
      }
    }

    // Stop reading the remaining 7 MiB and answer 413 with head and body in separate TLS records,
    // then hold the socket open without closing.
    let head = format!(
      "HTTP/1.1 413 Content Too Large\r\nconnection: close\r\ncontent-length: {REJECT_BODY_LEN}\r\n\r\n"
    );
    let _ = io.seal(&[head.as_bytes()], &mut out).unwrap();
    socket.write_all(&out).unwrap();
    socket.flush().unwrap();
    out.clear();

    let reject_body = vec![b'E'; REJECT_BODY_LEN];
    for chunk in reject_body.chunks(16 * 1024) {
      let _ = io.seal(&[chunk], &mut out).unwrap();
    }
    socket.write_all(&out).unwrap();
    socket.flush().unwrap();
    out.clear();

    let _ = done_rx.recv_timeout(Duration::from_secs(10));
  });

  let client = Client::new(
    plain_options()
      .with_dial(DialOptions::new().with_tls(tls_client))
      .with_timeouts(
        Timeouts::client()
          .with_body(Some(Duration::from_secs(10)))
          .with_write(Some(Duration::from_secs(10)))
          .with_total(Some(Duration::from_secs(15))),
      ),
  )
  .unwrap();

  let req = Request::post(&format!("https://127.0.0.1:{}/upload", addr.port()))
    .unwrap()
    .map_body(|_| {
      SendBody::Reader(
        Box::new(LargeReader { rem: UPLOAD_LEN }),
        BodyLength::Exact(UPLOAD_LEN as u64),
      )
    });

  let t0 = Instant::now();
  let resp = client.send_request(req).unwrap();
  assert_eq!(resp.status(), StatusCode::CONTENT_TOO_LARGE);
  let body = resp.into_body().collect(REJECT_BODY_LEN + 1024).unwrap();
  let elapsed = t0.elapsed();

  assert_eq!(body.len(), REJECT_BODY_LEN);
  assert!(body.iter().all(|&b| b == b'E'));
  assert!(
    elapsed < Duration::from_secs(2),
    "early 413 over TLS waited too long: {elapsed:?}"
  );

  let _ = done_tx.send(());
  srv.join().unwrap();
}

#[test]
fn slow_reader_sends_head_first_and_streams_per_piece() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();

  let (head_seen_tx, head_seen_rx) = mpsc::channel::<()>();
  let (first_piece_seen_tx, first_piece_seen_rx) = mpsc::channel::<()>();

  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    sock.set_nodelay(true).unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];

    // The request head must arrive before the reader yields its first piece.
    let head_end = loop {
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0);
      buf.extend_from_slice(&tmp[..n]);
    };
    head_seen_tx.send(()).unwrap();

    // The first piece must arrive before the reader yields its second piece.
    while buf.len() < head_end + 5 {
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0);
      buf.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&buf[head_end..head_end + 5], b"first");
    first_piece_seen_tx.send(()).unwrap();

    while buf.len() < head_end + 11 {
      let n = sock.read(&mut tmp).unwrap();
      assert!(n > 0);
      buf.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&buf[head_end..head_end + 11], b"firstsecond");

    sock
      .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
      .unwrap();
    sock.flush().unwrap();
  });

  struct GatedReader {
    step: usize,
    head_seen: mpsc::Receiver<()>,
    first_piece_seen: mpsc::Receiver<()>,
  }

  impl io::Read for GatedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
      let step = self.step;
      self.step += 1;
      match step {
        0 => {
          self
            .head_seen
            .recv_timeout(Duration::from_secs(2))
            .expect("request head must be flushed before first Reader::read");
          buf[..5].copy_from_slice(b"first");
          Ok(5)
        }
        1 => {
          self
            .first_piece_seen
            .recv_timeout(Duration::from_secs(2))
            .expect("first Reader piece must be flushed before second Reader::read");
          buf[..6].copy_from_slice(b"second");
          Ok(6)
        }
        _ => Ok(0),
      }
    }
  }

  let client = Client::new(
    plain_options().with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(5)))),
  )
  .unwrap();

  let reader = GatedReader {
    step: 0,
    head_seen: head_seen_rx,
    first_piece_seen: first_piece_seen_rx,
  };
  let req = Request::post(&format!("http://{addr}/stream"))
    .unwrap()
    .map_body(|_| SendBody::Reader(Box::new(reader), BodyLength::Exact(11)));
  let resp = client.send_request(req).unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).unwrap(), b"ok");

  drop(client);
  srv.join().unwrap();
}

#[test]
fn buffered_body_stops_at_total_deadline() {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();

  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    sock.set_nodelay(true).unwrap();
    let mut buf = Vec::new();
    let _ = read_one_request(&mut sock, &mut buf).unwrap();
    let mut reply = b"HTTP/1.1 200 OK\r\ncontent-length: 4096\r\n\r\n".to_vec();
    reply.resize(reply.len() + 4096, b'B');
    sock.write_all(&reply).unwrap();
    sock.flush().unwrap();
  });

  let client = Client::new(
    plain_options().with_timeouts(Timeouts::client().with_total(Some(Duration::from_millis(120)))),
  )
  .unwrap();

  let mut resp = client
    .send_request(Request::get(&format!("http://{addr}/buffered")).unwrap())
    .unwrap();
  let mut first = [0u8; 16];
  assert_eq!(resp.body_mut().read(&mut first).unwrap(), 16);

  // Sleep past `total` while the remaining bytes are already buffered in the receive window.
  thread::sleep(Duration::from_millis(180));
  let mut next = [0u8; 16];
  let io_err = resp.body_mut().read(&mut next).unwrap_err();
  let inner = io_err
    .get_ref()
    .and_then(|e| e.downcast_ref::<Error>())
    .expect("BodyReader io::Error wraps fulmar Error");
  assert_eq!(inner.kind(), ErrorKind::Timeout(fulmar_http::Phase::Total));

  drop(resp);
  drop(client);
  srv.join().unwrap();
}

#[test]
fn through_a_proxy() {
  // 1. Plain HTTP origin + forward proxy in absolute-form with Basic Proxy-Authorization.
  let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let origin_addr = origin_listener.local_addr().unwrap();
  let origin_saw_auth = Arc::new(AtomicBool::new(false));
  let origin_saw_auth_s = Arc::clone(&origin_saw_auth);
  let origin_srv = thread::spawn(move || {
    let (mut sock, _) = origin_listener.accept().unwrap();
    let mut buf = Vec::new();
    for _ in 0..2 {
      let (_raw, head, _body) = read_one_request(&mut sock, &mut buf).unwrap();
      if head.to_ascii_lowercase().contains("proxy-authorization") {
        origin_saw_auth_s.store(true, Ordering::SeqCst);
      }
      sock
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nproxied")
        .unwrap();
      sock.flush().unwrap();
    }
  });

  // Base64 of "alice:secret" = "YWxpY2U6c2VjcmV0".
  const EXPECTED_AUTH: &str = "proxy-authorization: Basic YWxpY2U6c2VjcmV0";

  let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let proxy_saw_absolute = Arc::new(AtomicUsize::new(0));
  let psa_s = Arc::clone(&proxy_saw_absolute);
  let proxy_srv = thread::spawn(move || {
    let (mut client_sock, _) = proxy_listener.accept().unwrap();
    let mut origin_sock = TcpStream::connect(origin_addr).unwrap();
    let mut buf = Vec::new();
    let mut obuf = Vec::new();
    for _ in 0..2 {
      let (_raw, head, _body) = read_one_request(&mut client_sock, &mut buf).unwrap();
      let first_line = head.lines().next().unwrap_or("");
      assert!(
        first_line.starts_with(&format!("GET http://{origin_addr}/")),
        "expected absolute-form request, got: {first_line}"
      );
      assert!(
        head.lines().any(|l| l == EXPECTED_AUTH),
        "missing expected proxy-authorization header: {head}"
      );
      psa_s.fetch_add(1, Ordering::SeqCst);

      // Strip proxy-authorization and forward in origin-form.
      origin_sock
        .write_all(format!("GET /fwd HTTP/1.1\r\nhost: {origin_addr}\r\n\r\n").as_bytes())
        .unwrap();
      origin_sock.flush().unwrap();
      let (resp_raw, _, _) = read_one_request(&mut origin_sock, &mut obuf).unwrap();
      client_sock.write_all(&resp_raw).unwrap();
      client_sock.flush().unwrap();
    }
  });

  let proxy = ProxyOptions::new(&format!("http://alice:secret@{proxy_addr}")).unwrap();
  let client =
    Client::new(plain_options().with_dial(DialOptions::new().with_proxy(proxy))).unwrap();
  for i in 0..2 {
    let resp = client
      .send_request(Request::get(&format!("http://{origin_addr}/item/{i}")).unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).unwrap(), b"proxied");
  }
  assert_eq!(proxy_saw_absolute.load(Ordering::SeqCst), 2);
  assert!(!origin_saw_auth.load(Ordering::SeqCst));
  drop(client);
  proxy_srv.join().unwrap();
  origin_srv.join().unwrap();

  // 2. CONNECT tunnel (with HTTPS when TLS is enabled, plus 407 ProxyRefused check).
  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  {
    let provider = tls_helpers::enabled_providers().into_iter().next().unwrap();
    let (tls_client, server_cfg) = tls_helpers::build_tls_pair(provider);
    let (tls_addr, _accepts, tls_stop, tls_srv) = tls_helpers::spawn_tls_server(server_cfg);

    let tunnel_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tunnel_addr = tunnel_listener.local_addr().unwrap();
    let tunnel_srv = thread::spawn(move || {
      // First connection: refuse with 407 Proxy Authentication Required.
      {
        let (mut c, _) = tunnel_listener.accept().unwrap();
        let mut buf = Vec::new();
        let (_raw, head, _) = read_one_request(&mut c, &mut buf).unwrap();
        assert!(head.starts_with(&format!("CONNECT 127.0.0.1:{} HTTP/1.1", tls_addr.port())));
        c.write_all(
          b"HTTP/1.1 407 Proxy Authentication Required\r\nproxy-authenticate: Basic realm=\"p\"\r\ncontent-length: 0\r\n\r\n",
        )
        .unwrap();
        c.flush().unwrap();
      }
      // Second connection: accept with 200 and splice bytes bidirectionally to TLS origin.
      {
        let (mut c, _) = tunnel_listener.accept().unwrap();
        let mut buf = Vec::new();
        let (_raw, head, _) = read_one_request(&mut c, &mut buf).unwrap();
        assert!(head.starts_with(&format!("CONNECT 127.0.0.1:{} HTTP/1.1", tls_addr.port())));
        assert!(head.lines().any(|l| l == EXPECTED_AUTH));
        c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
          .unwrap();
        c.flush().unwrap();

        let mut up = TcpStream::connect(tls_addr).unwrap();
        if !buf.is_empty() {
          let _ = up.write_all(&buf);
        }
        let mut c_read = c.try_clone().unwrap();
        let mut up_write = up.try_clone().unwrap();
        let t1 = thread::spawn(move || {
          let _ = io::copy(&mut c_read, &mut up_write);
          let _ = up_write.shutdown(Shutdown::Write);
        });
        let _ = io::copy(&mut up, &mut c);
        let _ = c.shutdown(Shutdown::Write);
        let _ = t1.join();
      }
    });

    let bad_proxy = ProxyOptions::new(&format!("http://alice:wrong@{tunnel_addr}")).unwrap();
    let bad_client = Client::new(
      plain_options().with_dial(
        DialOptions::new()
          .with_proxy(bad_proxy)
          .with_tls(tls_client.clone()),
      ),
    )
    .unwrap();
    let err = bad_client
      .send_request(Request::get(&format!("https://127.0.0.1:{}/secret", tls_addr.port())).unwrap())
      .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ProxyRefused);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    let head = err.head().expect("407 ProxyRefused head");
    assert_eq!(head.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert!(head.fields().contains("proxy-authenticate"));

    let good_proxy = ProxyOptions::new(&format!("http://alice:secret@{tunnel_addr}")).unwrap();
    let good_client = Client::new(
      plain_options().with_dial(
        DialOptions::new()
          .with_proxy(good_proxy)
          .with_tls(tls_client),
      ),
    )
    .unwrap();
    let resp = good_client
      .send_request(Request::get(&format!("https://127.0.0.1:{}/secret", tls_addr.port())).unwrap())
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.info().and_then(|i| i.tls()).is_some());
    assert_eq!(resp.into_body().collect(64).unwrap(), b"tls-ok");

    drop(good_client);
    drop(bad_client);
    tunnel_srv.join().unwrap();
    tls_stop.store(true, Ordering::Relaxed);
    tls_srv.join().unwrap();
  }
}
