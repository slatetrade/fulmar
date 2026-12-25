//! Shared loopback and `hyper` HTTP/2 server test scenarios run under both `tokio` and `smol`.
#![allow(dead_code)]

use bytes::Bytes as HyperBytes;
use fulmar_h2::{ClientConnection, ClientDriver, Options};
use fulmar_net::NetStream;
use fulmar_proto::{Body, Bytes, ConnectInfo, Fields, Method, Request, StatusCode};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use hyper::{
  HeaderMap, Request as HyperRequest, Response as HyperResponse, StatusCode as HyperStatus,
  body::Incoming,
  header::{HeaderName, HeaderValue},
  server::conn::http2,
  service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
  collections::VecDeque,
  convert::Infallible,
  future::Future,
  net::SocketAddr,
  pin::Pin,
  sync::mpsc,
  task::{Context, Poll},
  thread,
};

/// Deterministic payload generator so every byte of every exchange can be checked without storing copies.
pub fn pattern(seed: usize, len: usize) -> Vec<u8> {
  let mut out = Vec::with_capacity(len);
  let mut x = (seed as u64)
    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
    .wrapping_add(1);
  for _ in 0..len {
    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    out.push((x >> 56) as u8);
  }
  out
}

/// Connects a plain TCP `NetStream` on runtime `N` to `addr`.
pub async fn connect_plain<N: agnostic_net::Net>(addr: SocketAddr) -> NetStream<N::TcpStream> {
  let tcp = <N::TcpStream as agnostic_net::TcpStream>::connect(addr)
    .await
    .expect("loopback connect");
  NetStream::plain(tcp, ConnectInfo::new(Some(addr)))
}

struct FramesBody {
  frames: VecDeque<Frame<HyperBytes>>,
}

impl FramesBody {
  fn from_chunks(chunks: Vec<HyperBytes>, trailers: Option<HeaderMap>) -> Self {
    let mut frames: VecDeque<_> = chunks.into_iter().map(Frame::data).collect();
    if let Some(map) = trailers {
      frames.push_back(Frame::trailers(map));
    }
    Self { frames }
  }
}

impl HttpBody for FramesBody {
  type Data = HyperBytes;
  type Error = Infallible;

  fn poll_frame(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
    Poll::Ready(self.frames.pop_front().map(Ok))
  }
}

async fn handle_hyper_h2(
  req: HyperRequest<Incoming>,
) -> Result<HyperResponse<FramesBody>, Infallible> {
  let method = req.method().clone();
  let path = req.uri().path().to_owned();
  let want_trailers = req.headers().contains_key("x-want-trailers");
  let seed: usize = req
    .headers()
    .get("x-seed")
    .and_then(|v| v.to_str().ok())
    .and_then(|s| s.parse().ok())
    .unwrap_or(0);

  if method == hyper::Method::HEAD {
    let len = path.strip_prefix("/head/").unwrap_or("0");
    return Ok(
      HyperResponse::builder()
        .status(HyperStatus::OK)
        .header("content-length", len)
        .body(FramesBody::from_chunks(Vec::new(), None))
        .unwrap(),
    );
  }

  if method == hyper::Method::GET
    && let Some(len_str) = path.strip_prefix("/get/")
  {
    let len: usize = len_str.parse().unwrap_or(0);
    let data = pattern(seed, len);
    let trailers = want_trailers.then(|| {
      let mut map = HeaderMap::new();
      map.insert(
        HeaderName::from_static("x-resp-tr"),
        HeaderValue::from_str(&format!("get-{seed}-{len}")).unwrap(),
      );
      map
    });
    let chunks = if data.is_empty() {
      Vec::new()
    } else {
      vec![HyperBytes::from(data)]
    };
    return Ok(
      HyperResponse::builder()
        .status(HyperStatus::OK)
        .body(FramesBody::from_chunks(chunks, trailers))
        .unwrap(),
    );
  }

  if method == hyper::Method::POST && path.starts_with("/echo") {
    let collected = req.into_body().collect().await.expect("collect req body");
    let req_tr = collected
      .trailers()
      .and_then(|t| t.get("x-req-tr"))
      .and_then(|v| v.to_str().ok())
      .map(ToOwned::to_owned);
    let bytes = collected.to_bytes();
    let trailers = if want_trailers || req_tr.is_some() {
      let mut map = HeaderMap::new();
      map.insert(
        HeaderName::from_static("x-resp-tr"),
        HeaderValue::from_str(req_tr.as_deref().unwrap_or("echo")).unwrap(),
      );
      Some(map)
    } else {
      None
    };
    let chunks = if bytes.is_empty() {
      Vec::new()
    } else {
      vec![bytes]
    };
    return Ok(
      HyperResponse::builder()
        .status(HyperStatus::OK)
        .body(FramesBody::from_chunks(chunks, trailers))
        .unwrap(),
    );
  }

  Ok(
    HyperResponse::builder()
      .status(HyperStatus::NOT_FOUND)
      .body(FramesBody::from_chunks(Vec::new(), None))
      .unwrap(),
  )
}

/// Runs the 1,000-request workload (GET, HEAD, POST 0..=100 KB, responses 0..=1 MiB,
/// trailers both ways, concurrency 1..=100) against `conn` pointing at `base`.
pub async fn drive_thousand_workload(conn: &ClientConnection, base: &str) {
  let batch_sizes = [
    1usize, 4, 16, 50, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 29,
  ];
  assert_eq!(batch_sizes.iter().sum::<usize>(), 1000);

  let mut idx: usize = 0;
  for &batch in &batch_sizes {
    let mut futs = Vec::with_capacity(batch);
    for _ in 0..batch {
      let id = idx;
      idx += 1;
      let conn = conn.clone();
      let base = base.to_owned();
      futs.push(async move {
        match id % 10 {
          // HEAD request with non-zero announced length and empty response body.
          0 => {
            let req =
              Request::new(Method::HEAD, &format!("{base}/head/{}", (id * 37) % 50_000)).unwrap();
            let resp = conn.send_request(req).await.expect("HEAD");
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect(1024).await.unwrap();
            assert!(body.is_empty());
          }
          // Large GET up to 1 MiB (hit exact 1 MiB on a few indices, medium on others).
          1 if id % 200 == 1 => {
            let len = 1024 * 1024;
            let req = Request::get(&format!("{base}/get/{len}"))
              .unwrap()
              .with_field("x-seed", id.to_string())
              .unwrap()
              .with_field("x-want-trailers", "1")
              .unwrap();
            let resp = conn.send_request(req).await.expect("1MiB GET");
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let mut got = Vec::with_capacity(len);
            while let Some(chunk) = body.data().await {
              got.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(got, pattern(id, len));
            let tr = body.trailers().expect("1MiB GET trailers");
            assert_eq!(
              tr.get("x-resp-tr"),
              Some(format!("get-{id}-{len}").as_bytes())
            );
          }
          // GET with varying sizes (0 to 16 KiB) and optional trailers.
          1..=3 => {
            let len = match id % 4 {
              0 => 0,
              1 => 17,
              2 => 4_096,
              _ => 16_384,
            };
            let want_tr = id.is_multiple_of(2);
            let mut req = Request::get(&format!("{base}/get/{len}"))
              .unwrap()
              .with_field("x-seed", id.to_string())
              .unwrap();
            if want_tr {
              req = req.with_field("x-want-trailers", "1").unwrap();
            }
            let resp = conn.send_request(req).await.expect("GET");
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let mut got = Vec::new();
            while let Some(chunk) = body.data().await {
              got.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(got, pattern(id, len));
            if want_tr {
              let tr = body.trailers().expect("GET trailers");
              assert_eq!(
                tr.get("x-resp-tr"),
                Some(format!("get-{id}-{len}").as_bytes())
              );
            }
          }
          // Large POST (100 KB) with trailers both ways on periodic indices.
          4 if id % 100 == 4 => {
            let payload = pattern(id, 100_000);
            let mut req_tr = Fields::new();
            let tag = format!("tr-{id}");
            req_tr.append("x-req-tr", tag.as_bytes()).unwrap();
            let req =
              Request::post(&format!("{base}/echo"))
                .unwrap()
                .with_body(Body::full_with_trailers(
                  Bytes::from(payload.clone()),
                  req_tr,
                ));
            let resp = conn.send_request(req).await.expect("100KB POST");
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let mut got = Vec::with_capacity(payload.len());
            while let Some(chunk) = body.data().await {
              got.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(got, payload);
            let tr = body.trailers().expect("POST response trailers");
            assert_eq!(tr.get("x-resp-tr"), Some(tag.as_bytes()));
          }
          // Ordinary POST (0 to 8 KB) with or without trailers both ways.
          _ => {
            let len = match id % 5 {
              0 => 0,
              1 => 64,
              2 => 1_024,
              3 => 4_096,
              _ => 8_192,
            };
            let payload = pattern(id, len);
            let with_tr = id.is_multiple_of(3);
            let tag = format!("p-{id}");
            let body = if with_tr {
              let mut tr = Fields::new();
              tr.append("x-req-tr", tag.as_bytes()).unwrap();
              Body::full_with_trailers(Bytes::from(payload.clone()), tr)
            } else {
              Body::full(Bytes::from(payload.clone()))
            };
            let req = Request::post(&format!("{base}/echo"))
              .unwrap()
              .with_body(body);
            let resp = conn.send_request(req).await.expect("POST");
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let mut got = Vec::new();
            while let Some(chunk) = body.data().await {
              got.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(got, payload);
            if with_tr {
              let tr = body.trailers().expect("POST trailers");
              assert_eq!(tr.get("x-resp-tr"), Some(tag.as_bytes()));
            }
          }
        }
      });
    }
    futures_util::future::join_all(futs).await;
  }
}

/// Runs the full 1,000-request workload against a `hyper` HTTP/2 server running on its own
/// tokio runtime thread.
pub async fn run_against_hyper<N, Sp, Fut>(spawn_driver: Sp)
where
  N: agnostic_net::Net,
  Sp: FnOnce(ClientDriver<N>) -> Fut,
  Fut: Future<Output = Result<(), fulmar_proto::Error>>,
{
  let (addr_tx, addr_rx) = mpsc::sync_channel::<SocketAddr>(1);

  let server_thread = thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .expect("hyper tokio runtime");
    rt.block_on(async move {
      let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind hyper h2");
      addr_tx.send(listener.local_addr().unwrap()).unwrap();
      let (stream, _) = listener.accept().await.expect("accept hyper h2");
      let mut builder = http2::Builder::new(TokioExecutor::new());
      builder
        .max_concurrent_streams(200)
        .initial_connection_window_size(8 * 1024 * 1024)
        .initial_stream_window_size(2 * 1024 * 1024);
      let _ = builder
        .serve_connection(TokioIo::new(stream), service_fn(handle_hyper_h2))
        .await;
    });
  });

  let addr = addr_rx.recv().unwrap();
  let stream = connect_plain::<N>(addr).await;
  let (conn, driver) =
    ClientConnection::new::<N>(stream, &Options::client()).expect("ClientConnection::new");
  let driver_handle = spawn_driver(driver);

  let base = format!("http://{addr}");
  drive_thousand_workload(&conn, &base).await;

  conn.shutdown();
  drop(conn);
  let drv_res = driver_handle.await;
  assert!(drv_res.is_ok(), "driver must end Ok: {drv_res:?}");
  server_thread.join().expect("hyper h2 thread");
}

/// Runs the full 1,000-request workload over loopback TCP against a bare `h2-proto` server
/// running on its own thread (for `smol` loopback coverage).
pub async fn run_thousand_over_loopback<N, Sp, Fut>(spawn_driver: Sp)
where
  N: agnostic_net::Net,
  Sp: FnOnce(ClientDriver<N>) -> Fut,
  Fut: Future<Output = Result<(), fulmar_proto::Error>>,
{
  use h2_proto::{Connection, Event, HeaderField, Headers, InboundItem, Limits, Server, StreamId};
  use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
  };

  struct VecHeaders(Vec<(Vec<u8>, Vec<u8>)>);
  impl Headers for VecHeaders {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h2_proto::Error> {
      for (k, v) in &self.0 {
        f(HeaderField::new(k, v));
      }
      Ok(())
    }
  }

  #[derive(Default)]
  struct InStream {
    method: String,
    path: String,
    want_trailers: bool,
    seed: usize,
    data: Vec<u8>,
    req_tr: Option<String>,
  }

  struct OutStream {
    data: Vec<u8>,
    pos: usize,
    trailers: Option<Vec<(Vec<u8>, Vec<u8>)>>,
  }

  let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
  let addr = listener.local_addr().unwrap();

  let server_thread = thread::spawn(move || {
    let (mut tcp, _) = listener.accept().expect("accept loopback");
    tcp.set_nonblocking(true).expect("nonblocking");
    let limits = Limits::for_server()
      .with_max_concurrent_streams(200)
      .with_connection_window_size(8 * 1024 * 1024)
      .unwrap()
      .with_initial_window_size(2 * 1024 * 1024)
      .unwrap();
    let mut conn = Connection::<Server>::new(limits);
    conn.start().unwrap();
    type HeaderList = Vec<(Vec<u8>, Vec<u8>)>;
    let mut tx_buf: VecDeque<u8> = VecDeque::new();
    let mut in_hdrs: BTreeMap<StreamId, HeaderList> = BTreeMap::new();
    let mut streams: BTreeMap<StreamId, InStream> = BTreeMap::new();
    let mut out_bodies: BTreeMap<StreamId, OutStream> = BTreeMap::new();
    let mut read_buf = [0u8; 64 * 1024];
    let mut eof = false;

    let drain_tx = |c: &mut Connection<Server>, out: &mut VecDeque<u8>| {
      while let Some(tx) = c.poll_transmit() {
        let b = tx.bytes();
        let len = b.len();
        out.extend(b.iter().copied());
        let _ = c.consume_transmit(len);
      }
    };

    drain_tx(&mut conn, &mut tx_buf);

    loop {
      let mut progressed = false;

      // Pump outbound response bodies via `start_data`.
      drain_tx(&mut conn, &mut tx_buf);
      if tx_buf.len() < 128 * 1024 {
        let sids: Vec<StreamId> = out_bodies.keys().copied().collect();
        for sid in sids {
          while tx_buf.len() < 128 * 1024 {
            drain_tx(&mut conn, &mut tx_buf);
            let Some(st) = out_bodies.get(&sid) else {
              break;
            };
            let rem = st.data.len().saturating_sub(st.pos);
            if rem == 0 {
              if let Some(tr) = st.trailers.clone() {
                if conn.send_trailers(sid, &VecHeaders(tr)).is_ok() {
                  out_bodies.remove(&sid);
                  drain_tx(&mut conn, &mut tx_buf);
                }
              } else if let Ok(start) = conn.start_data(sid, 0, true) {
                tx_buf.extend(start.header().iter().copied());
                out_bodies.remove(&sid);
              }
              break;
            }
            let chunk = rem.min(16_384);
            let end_here = st.trailers.is_none() && chunk == rem;
            match conn.start_data(sid, chunk, end_here) {
              Ok(start) => {
                let n = start.len();
                tx_buf.extend(start.header().iter().copied());
                if let Some(st) = out_bodies.get_mut(&sid) {
                  tx_buf.extend(st.data[st.pos..st.pos + n].iter().copied());
                  st.pos += n;
                }
                progressed = true;
                if start.end_stream() {
                  out_bodies.remove(&sid);
                  break;
                }
                if n == 0 {
                  break;
                }
              }
              Err(h2_proto::Error::FlowControlBlocked | h2_proto::Error::WouldBlock) => break,
              Err(_) => {
                out_bodies.remove(&sid);
                break;
              }
            }
          }
        }
      }

      // Write tx_buf.
      while !tx_buf.is_empty() {
        let (front, _) = tx_buf.as_slices();
        match tcp.write(front) {
          Ok(0) => {
            eof = true;
            break;
          }
          Ok(n) => {
            tx_buf.drain(..n);
            progressed = true;
          }
          Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
          Err(_) => {
            eof = true;
            break;
          }
        }
      }

      // Read from socket.
      if !eof {
        match tcp.read(&mut read_buf) {
          Ok(0) => {
            eof = true;
            let _ = conn.handle_eof();
          }
          Ok(n) => {
            progressed = true;
            let mut pos = 0usize;
            while pos < n {
              let mut ended = Vec::new();
              let mut to_release = Vec::new();
              let res = conn.handle_bytes(&read_buf[pos..n], |item| match item {
                InboundItem::HeaderField(hf) => {
                  in_hdrs
                    .entry(hf.stream_id())
                    .or_default()
                    .push((hf.field().name().to_vec(), hf.field().value().to_vec()));
                }
                InboundItem::HeadersComplete(hc) => {
                  let sid = hc.stream_id();
                  let fields = in_hdrs.remove(&sid).unwrap_or_default();
                  let st = streams.entry(sid).or_default();
                  if hc.is_trailers() {
                    for (k, v) in fields {
                      if k.eq_ignore_ascii_case(b"x-req-tr") {
                        st.req_tr = String::from_utf8(v).ok();
                      }
                    }
                    ended.push(sid);
                  } else {
                    for (k, v) in fields {
                      if k == b":method" {
                        st.method = String::from_utf8(v).unwrap_or_default();
                      } else if k == b":path" {
                        st.path = String::from_utf8(v).unwrap_or_default();
                      } else if k.eq_ignore_ascii_case(b"x-want-trailers") {
                        st.want_trailers = true;
                      } else if k.eq_ignore_ascii_case(b"x-seed") {
                        st.seed = std::str::from_utf8(&v)
                          .ok()
                          .and_then(|s| s.parse().ok())
                          .unwrap_or(0);
                      }
                    }
                    if hc.end_stream() {
                      ended.push(sid);
                    }
                  }
                }
                InboundItem::Data(d) => {
                  let sid = d.stream_id();
                  let st = streams.entry(sid).or_default();
                  st.data.extend_from_slice(d.payload());
                  if !d.payload().is_empty() {
                    to_release.push((sid, d.payload().len() as u32));
                  }
                  if d.end_stream() {
                    ended.push(sid);
                  }
                }
                _ => {}
              });

              for (sid, len) in to_release {
                if conn.release_data(sid, len) == Err(h2_proto::Error::WouldBlock) {
                  drain_tx(&mut conn, &mut tx_buf);
                  let _ = conn.release_data(sid, len);
                }
              }

              let mut evs = 0usize;
              while let Some(ev) = conn.poll_event() {
                evs += 1;
                if let Event::RstStream(r) = ev {
                  out_bodies.remove(&r.stream_id());
                  streams.remove(&r.stream_id());
                }
              }

              for sid in ended {
                if let Some(st) = streams.remove(&sid) {
                  drain_tx(&mut conn, &mut tx_buf);
                  if st.method == "HEAD" {
                    let len = st.path.strip_prefix("/head/").unwrap_or("0");
                    let hdrs = VecHeaders(vec![
                      (b":status".to_vec(), b"200".to_vec()),
                      (b"content-length".to_vec(), len.as_bytes().to_vec()),
                    ]);
                    let _ = conn.send_response(sid, &hdrs, true);
                  } else if st.method == "GET" {
                    let len: usize = st
                      .path
                      .strip_prefix("/get/")
                      .and_then(|s| s.parse().ok())
                      .unwrap_or(0);
                    let body = pattern(st.seed, len);
                    let trailers = st.want_trailers.then(|| {
                      vec![(
                        b"x-resp-tr".to_vec(),
                        format!("get-{}-{len}", st.seed).into_bytes(),
                      )]
                    });
                    let end_head = body.is_empty() && trailers.is_none();
                    let hdrs = VecHeaders(vec![(b":status".to_vec(), b"200".to_vec())]);
                    let _ = conn.send_response(sid, &hdrs, end_head);
                    if !end_head {
                      out_bodies.insert(
                        sid,
                        OutStream {
                          data: body,
                          pos: 0,
                          trailers,
                        },
                      );
                    }
                  } else {
                    let trailers = if st.want_trailers || st.req_tr.is_some() {
                      Some(vec![(
                        b"x-resp-tr".to_vec(),
                        st.req_tr.unwrap_or_else(|| "echo".to_owned()).into_bytes(),
                      )])
                    } else {
                      None
                    };
                    let end_head = st.data.is_empty() && trailers.is_none();
                    let hdrs = VecHeaders(vec![(b":status".to_vec(), b"200".to_vec())]);
                    let _ = conn.send_response(sid, &hdrs, end_head);
                    if !end_head {
                      out_bodies.insert(
                        sid,
                        OutStream {
                          data: st.data,
                          pos: 0,
                          trailers,
                        },
                      );
                    }
                  }
                  drain_tx(&mut conn, &mut tx_buf);
                }
              }

              match res {
                Ok(taken) => {
                  pos += taken;
                  if taken == 0 && evs == 0 {
                    break;
                  }
                }
                Err(_) => {
                  eof = true;
                  break;
                }
              }
            }
          }
          Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
          Err(_) => {
            eof = true;
          }
        }
      }

      if eof && tx_buf.is_empty() && out_bodies.is_empty() {
        break;
      }
      if !progressed {
        thread::sleep(std::time::Duration::from_millis(1));
      }
    }
  });

  let stream = connect_plain::<N>(addr).await;
  let (conn, driver) =
    ClientConnection::new::<N>(stream, &Options::client()).expect("ClientConnection::new");
  let driver_handle = spawn_driver(driver);

  let base = format!("http://{addr}");
  drive_thousand_workload(&conn, &base).await;

  conn.shutdown();
  drop(conn);
  let drv_res = driver_handle.await;
  assert!(drv_res.is_ok(), "loopback driver must end Ok: {drv_res:?}");
  server_thread.join().expect("loopback h2 server thread");
}
