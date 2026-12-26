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

/// Fast deterministic streaming generator/verifier invariant to chunk boundaries.
pub struct ByteStream {
  state: u64,
  word: [u8; 8],
  pos: usize,
}

impl ByteStream {
  pub fn new(seed: usize) -> Self {
    Self {
      state: (seed as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(1),
      word: [0; 8],
      pos: 8,
    }
  }

  #[inline]
  fn refill(&mut self) {
    self.state = self
      .state
      .wrapping_mul(6_364_136_223_846_793_005)
      .wrapping_add(1);
    self.word = self.state.to_le_bytes();
    self.pos = 0;
  }

  /// Fills `buf` with the next deterministic octets regardless of chunking.
  pub fn fill(&mut self, buf: &mut [u8]) {
    let mut i = 0usize;
    if self.pos < 8 {
      let take = (8 - self.pos).min(buf.len());
      buf[..take].copy_from_slice(&self.word[self.pos..self.pos + take]);
      self.pos += take;
      i += take;
    }
    while i + 8 <= buf.len() {
      self.state = self
        .state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1);
      buf[i..i + 8].copy_from_slice(&self.state.to_le_bytes());
      i += 8;
    }
    if i < buf.len() {
      self.refill();
      let take = buf.len() - i;
      buf[i..].copy_from_slice(&self.word[..take]);
      self.pos = take;
    }
  }

  /// Verifies `data` against the next expected deterministic octets regardless of chunking.
  pub fn verify(&mut self, data: &[u8]) {
    let mut scratch = [0u8; 16 * 1024];
    let mut off = 0usize;
    while off < data.len() {
      let n = (data.len() - off).min(scratch.len());
      self.fill(&mut scratch[..n]);
      assert_eq!(
        &data[off..off + n],
        &scratch[..n],
        "streamed octet mismatch"
      );
      off += n;
    }
  }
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
    1usize, 4, 16, 50, 100, 100, 100, 100, 100, 100, 100, 100, 100, 29,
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
    let mut write_closed = false;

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
      if write_closed {
        tx_buf.clear();
        out_bodies.clear();
      } else if tx_buf.len() < 128 * 1024 {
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
      while !write_closed && !tx_buf.is_empty() {
        let (front, _) = tx_buf.as_slices();
        match tcp.write(front) {
          Ok(0) => {
            write_closed = true;
            tx_buf.clear();
            out_bodies.clear();
            break;
          }
          Ok(n) => {
            tx_buf.drain(..n);
            progressed = true;
          }
          Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
          Err(_) => {
            write_closed = true;
            tx_buf.clear();
            out_bodies.clear();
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

              let tx_before = tx_buf.len();
              drain_tx(&mut conn, &mut tx_buf);
              let drained_any = tx_buf.len() > tx_before;
              if write_closed {
                tx_buf.clear();
              }

              match res {
                Ok(taken) => {
                  pos += taken;
                  if taken == 0 && evs == 0 && !drained_any {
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

      if eof && (write_closed || (tx_buf.is_empty() && out_bodies.is_empty())) {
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

/// Runs `both_ways_at_once` (50 MB up + 50 MB down on one stream and 20 streams beside it)
/// over loopback TCP against a streaming `h2-proto` server thread.
pub async fn run_both_ways_at_once_loopback<N, Sp, Fut>(spawn_driver: Sp)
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

  const FIFTY_MB: usize = 50 * 1024 * 1024;
  const SIDE_STREAMS: usize = 20;
  const SIDE_LEN: usize = 64 * 1024;
  const UP_SEED: usize = 0x0B01;
  const DOWN_SEED: usize = 0xD001;

  struct VecHeaders(Vec<(Vec<u8>, Vec<u8>)>);
  impl Headers for VecHeaders {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h2_proto::Error> {
      for (k, v) in &self.0 {
        f(HeaderField::new(k, v));
      }
      Ok(())
    }
  }

  struct DuplexIn {
    verifier: ByteStream,
    received: usize,
  }

  struct StreamOut {
    stream_gen: ByteStream,
    remaining: usize,
    buf: Vec<u8>,
    pos: usize,
  }

  impl StreamOut {
    fn new(seed: usize, total: usize) -> Self {
      Self {
        stream_gen: ByteStream::new(seed),
        remaining: total,
        buf: Vec::new(),
        pos: 0,
      }
    }

    fn ensure_buf(&mut self) {
      if self.pos >= self.buf.len() && self.remaining > 0 {
        let take = self.remaining.min(16_384);
        self.buf.resize(take, 0);
        self.stream_gen.fill(&mut self.buf);
        self.remaining -= take;
        self.pos = 0;
      }
    }

    fn available(&self) -> usize {
      self.buf.len().saturating_sub(self.pos)
    }

    fn is_last_slice(&self, n: usize) -> bool {
      self.remaining == 0 && self.pos + n >= self.buf.len()
    }
  }

  let listener = TcpListener::bind("127.0.0.1:0").expect("bind duplex loopback");
  let addr = listener.local_addr().unwrap();

  let server_thread = thread::spawn(move || {
    let (mut tcp, _) = listener.accept().expect("accept duplex loopback");
    tcp.set_nonblocking(true).expect("nonblocking");
    let limits = Limits::for_server()
      .with_max_concurrent_streams(64)
      .with_connection_window_size(4 * 1024 * 1024)
      .unwrap()
      .with_initial_window_size(1024 * 1024)
      .unwrap();
    let mut conn = Connection::<Server>::new(limits);
    conn.start().unwrap();

    type HeaderList = Vec<(Vec<u8>, Vec<u8>)>;
    let mut tx_buf: VecDeque<u8> = VecDeque::new();
    let mut in_hdrs: BTreeMap<StreamId, HeaderList> = BTreeMap::new();
    let mut duplex_in: BTreeMap<StreamId, DuplexIn> = BTreeMap::new();
    let mut side_in: BTreeMap<StreamId, (usize, ByteStream, usize)> = BTreeMap::new();
    let mut out_bodies: BTreeMap<StreamId, StreamOut> = BTreeMap::new();
    let mut duplex_done = false;
    let mut sides_done = 0usize;
    let mut sync_sid: Option<StreamId> = None;
    let mut read_buf = [0u8; 64 * 1024];
    let mut eof = false;
    let mut write_closed = false;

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
      drain_tx(&mut conn, &mut tx_buf);

      if write_closed {
        tx_buf.clear();
        out_bodies.clear();
      } else if tx_buf.len() < 128 * 1024 {
        let sids: Vec<StreamId> = out_bodies.keys().copied().collect();
        for sid in sids {
          while tx_buf.len() < 128 * 1024 {
            drain_tx(&mut conn, &mut tx_buf);
            let (want, end_here) = {
              let Some(st) = out_bodies.get_mut(&sid) else {
                break;
              };
              st.ensure_buf();
              let avail = st.available();
              if avail == 0 {
                (0, true)
              } else {
                let n = avail.min(16_384);
                (n, st.is_last_slice(n))
              }
            };
            match conn.start_data(sid, want, end_here) {
              Ok(start) => {
                let n = start.len();
                tx_buf.extend(start.header().iter().copied());
                if let Some(st) = out_bodies.get_mut(&sid) {
                  tx_buf.extend(st.buf[st.pos..st.pos + n].iter().copied());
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

      while !write_closed && !tx_buf.is_empty() {
        let (front, _) = tx_buf.as_slices();
        match tcp.write(front) {
          Ok(0) => {
            write_closed = true;
            tx_buf.clear();
            out_bodies.clear();
            break;
          }
          Ok(n) => {
            tx_buf.drain(..n);
            progressed = true;
          }
          Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
          Err(_) => {
            write_closed = true;
            tx_buf.clear();
            out_bodies.clear();
            break;
          }
        }
      }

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
              let mut to_release = Vec::new();
              let mut start_resp: Vec<(StreamId, usize, usize)> = Vec::new();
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
                  if !hc.is_trailers() {
                    let path = fields
                      .iter()
                      .find(|(k, _)| k == b":path")
                      .and_then(|(_, v)| std::str::from_utf8(v).ok())
                      .unwrap_or("");
                    if path == "/duplex" {
                      duplex_in.insert(
                        sid,
                        DuplexIn {
                          verifier: ByteStream::new(UP_SEED),
                          received: 0,
                        },
                      );
                      // Start streaming 50 MB down immediately while upload is in progress.
                      start_resp.push((sid, DOWN_SEED, FIFTY_MB));
                    } else if let Some(idx_str) = path.strip_prefix("/side/") {
                      let idx: usize = idx_str.parse().unwrap_or(0);
                      side_in.insert(sid, (idx, ByteStream::new(1000 + idx), 0));
                      if hc.end_stream() {
                        sides_done += 1;
                        start_resp.push((sid, 2000 + idx, SIDE_LEN));
                      }
                    } else if path == "/sync" {
                      sync_sid = Some(sid);
                    }
                  }
                }
                InboundItem::Data(d) => {
                  let sid = d.stream_id();
                  let payload = d.payload();
                  if !payload.is_empty() {
                    to_release.push((sid, payload.len() as u32));
                  }
                  if let Some(st) = duplex_in.get_mut(&sid) {
                    st.verifier.verify(payload);
                    st.received += payload.len();
                    if d.end_stream() {
                      assert_eq!(st.received, FIFTY_MB);
                      duplex_done = true;
                      duplex_in.remove(&sid);
                    }
                  } else if let Some((idx, ver, got)) = side_in.get_mut(&sid) {
                    ver.verify(payload);
                    *got += payload.len();
                    if d.end_stream() {
                      assert_eq!(*got, SIDE_LEN);
                      let i = *idx;
                      side_in.remove(&sid);
                      sides_done += 1;
                      start_resp.push((sid, 2000 + i, SIDE_LEN));
                    }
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

              for (sid, seed, total) in start_resp {
                drain_tx(&mut conn, &mut tx_buf);
                let hdrs = VecHeaders(vec![(b":status".to_vec(), b"200".to_vec())]);
                if conn.send_response(sid, &hdrs, false) == Err(h2_proto::Error::WouldBlock) {
                  drain_tx(&mut conn, &mut tx_buf);
                  conn.send_response(sid, &hdrs, false).unwrap();
                }
                out_bodies.insert(sid, StreamOut::new(seed, total));
                drain_tx(&mut conn, &mut tx_buf);
              }

              let mut evs = 0usize;
              while let Some(ev) = conn.poll_event() {
                evs += 1;
                if let Event::RstStream(r) = ev {
                  out_bodies.remove(&r.stream_id());
                }
              }

              let tx_before = tx_buf.len();
              drain_tx(&mut conn, &mut tx_buf);
              let drained_any = tx_buf.len() > tx_before;
              if write_closed {
                tx_buf.clear();
              }

              match res {
                Ok(taken) => {
                  pos += taken;
                  if taken == 0 && evs == 0 && !drained_any {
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

      if !write_closed
        && duplex_done
        && sides_done == SIDE_STREAMS
        && let Some(sid) = sync_sid.take()
      {
        drain_tx(&mut conn, &mut tx_buf);
        let hdrs = VecHeaders(vec![(b":status".to_vec(), b"200".to_vec())]);
        if conn.send_response(sid, &hdrs, true) == Err(h2_proto::Error::WouldBlock) {
          drain_tx(&mut conn, &mut tx_buf);
          conn.send_response(sid, &hdrs, true).unwrap();
        }
        drain_tx(&mut conn, &mut tx_buf);
        progressed = true;
      }

      if eof && (write_closed || (tx_buf.is_empty() && out_bodies.is_empty())) {
        break;
      }
      if !progressed {
        thread::sleep(std::time::Duration::from_millis(1));
      }
    }

    assert!(duplex_done, "server must receive full 50 MB duplex upload");
    assert_eq!(
      sides_done, SIDE_STREAMS,
      "server must receive all 20 side streams"
    );
  });

  let stream = connect_plain::<N>(addr).await;
  let (conn, driver) =
    ClientConnection::new::<N>(stream, &Options::client()).expect("ClientConnection::new");
  let driver_handle = spawn_driver(driver);

  let base = format!("http://{addr}");
  let (mut tx, up_body) = Body::channel(128 * 1024);
  let duplex_req = Request::post(&format!("{base}/duplex"))
    .unwrap()
    .with_body(up_body);

  let conn_duplex = conn.clone();
  let down_fut = async move {
    let resp = conn_duplex
      .send_request(duplex_req)
      .await
      .expect("duplex head");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut verifier = ByteStream::new(DOWN_SEED);
    let mut received = 0usize;
    while let Some(chunk) = body.data().await {
      let chunk = chunk.expect("duplex down chunk");
      verifier.verify(&chunk);
      received += chunk.len();
    }
    assert_eq!(received, FIFTY_MB);
  };

  let up_fut = async move {
    let mut stream_gen = ByteStream::new(UP_SEED);
    let mut sent = 0usize;
    while sent < FIFTY_MB {
      let n = (FIFTY_MB - sent).min(64 * 1024);
      let mut buf = vec![0u8; n];
      stream_gen.fill(&mut buf);
      tx.send(Bytes::from(buf)).await.expect("duplex upload send");
      sent += n;
    }
    tx.finish(None);
  };

  let conn_sides = conn.clone();
  let base_sides = base.clone();
  let sides_fut = async move {
    let mut futs = Vec::with_capacity(SIDE_STREAMS);
    for i in 0..SIDE_STREAMS {
      let c = conn_sides.clone();
      let url = format!("{base_sides}/side/{i}");
      futs.push(async move {
        let mut up = vec![0u8; SIDE_LEN];
        ByteStream::new(1000 + i).fill(&mut up);
        let resp = c
          .send_request(Request::post(&url).unwrap().with_body(up))
          .await
          .expect("side response");
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body();
        let mut ver = ByteStream::new(2000 + i);
        let mut got = 0usize;
        while let Some(chunk) = body.data().await {
          let chunk = chunk.expect("side chunk");
          ver.verify(&chunk);
          got += chunk.len();
        }
        assert_eq!(got, SIDE_LEN);
      });
    }
    futures_util::future::join_all(futs).await;
  };

  futures_util::future::join3(down_fut, up_fut, sides_fut).await;

  // Confirm the server received the entire 50 MB upload + END_STREAM and all 20 side streams
  // before closing the TCP socket (avoiding a loopback close/RST race with trailing WINDOW_UPDATEs).
  let sync_resp = conn
    .send_request(Request::get(&format!("{base}/sync")).unwrap())
    .await
    .expect("duplex sync response");
  assert_eq!(sync_resp.status(), StatusCode::OK);
  assert!(sync_resp.into_body().collect(64).await.unwrap().is_empty());

  conn.shutdown();
  drop(conn);
  let drv_res = driver_handle.await;
  assert!(drv_res.is_ok(), "duplex driver must end Ok: {drv_res:?}");
  server_thread.join().expect("duplex loopback server thread");
}

// =========================================================================
// Shared server-driver loopback, TLS, and `hyper` client test helpers
// =========================================================================

/// Runtime-neutral background task spawner used by shared `tokio` / `smol` server tests.
pub trait TaskSpawner: Clone + Send + 'static {
  fn spawn_bg<F: Future<Output = ()> + Send + 'static>(&self, fut: F);
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
pub fn test_tls_pair() -> (fulmar_net::TlsServer, fulmar_net::TlsClient) {
  use fulmar_proto::Version;
  use fulmar_tls::rustls::{
    ClientConfig, RootCertStore,
    crypto::Identity,
    pki_types::{CertificateDer, PrivateKeyDer},
  };
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
  use std::sync::Arc;

  let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "fulmar-h2 test CA");
  let ca_key = KeyPair::generate().expect("ca key");
  let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca issuer");

  let leaf_params = CertificateParams::new(["localhost".to_owned()]).expect("leaf params");
  let leaf_key = KeyPair::generate().expect("leaf key");
  let leaf_cert: CertificateDer<'static> = leaf_params
    .signed_by(&leaf_key, &issuer)
    .expect("sign localhost")
    .into();
  let identity = Identity::from_cert_chain(vec![leaf_cert]).expect("identity");
  let server_cfg = fulmar_tls::server_config_builder()
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), PrivateKeyDer::from(leaf_key))
    .expect("server tls config");
  let tls_server =
    fulmar_net::TlsServer::from_config(server_cfg, &[Version::H2]).expect("TlsServer::from_config");

  let mut roots = RootCertStore::empty();
  roots.add(issuer.der().clone()).expect("add test CA");
  let client_cfg = ClientConfig::builder_with_details(
    fulmar_tls::default_provider(),
    Arc::new(fulmar_tls::SystemClock),
  )
  .with_root_certificates(roots)
  .with_no_client_auth()
  .expect("client tls config");
  let tls_client = fulmar_net::TlsClient::from_config(Arc::new(client_cfg));

  (tls_server, tls_client)
}

async fn yield_n(n: usize) {
  for _ in 0..n {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
      if yielded {
        Poll::Ready(())
      } else {
        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
      }
    })
    .await;
  }
}

/// Lightweight per-exchange progress tracker used by loopback and `hyper` 1,000-exchange tests
/// to report exact client/server state on error or timeout.
#[derive(Default)]
struct ThousandDiagInner {
  server_stage: String,
  accepted: usize,
  last_server_stats: String,
  handlers: std::collections::BTreeMap<usize, (&'static str, usize)>,
  clients: std::collections::BTreeMap<usize, (&'static str, usize)>,
}

#[derive(Clone, Default)]
struct ThousandDiag(std::sync::Arc<std::sync::Mutex<ThousandDiagInner>>);

impl ThousandDiag {
  fn set_server_stage(&self, stage: impl Into<String>) {
    if let Ok(mut g) = self.0.lock() {
      g.server_stage = stage.into();
    }
  }

  fn note_accepted(&self, stats: fulmar_h2::engine::Stats) {
    if let Ok(mut g) = self.0.lock() {
      g.accepted += 1;
      g.last_server_stats = format!("{stats:?}");
    }
  }

  fn handler(&self, id: usize, stage: &'static str, bytes: usize) {
    if let Ok(mut g) = self.0.lock() {
      g.handlers.insert(id, (stage, bytes));
    }
  }

  fn client(&self, id: usize, stage: &'static str, bytes: usize) {
    if let Ok(mut g) = self.0.lock() {
      g.clients.insert(id, (stage, bytes));
    }
  }

  fn dump(&self) -> String {
    match self.0.lock() {
      Ok(g) => {
        let active_h: Vec<_> = g
          .handlers
          .iter()
          .filter(|(_, (st, _))| *st != "done")
          .take(16)
          .collect();
        let active_c: Vec<_> = g
          .clients
          .iter()
          .filter(|(_, (st, _))| *st != "done")
          .take(16)
          .collect();
        format!(
          "server_stage={:?} accepted={} last_server_stats={} handlers_seen={} active_handlers={active_h:?} clients_seen={} active_clients={active_c:?}",
          g.server_stage,
          g.accepted,
          g.last_server_stats,
          g.handlers.len(),
          g.clients.len(),
        )
      }
      Err(_) => "diag poisoned".to_owned(),
    }
  }
}

/// Runtime-neutral timeout helper built on `fulmar_net::LazyTimer`.
async fn timeout_on<N, F>(limit: std::time::Duration, fut: F) -> Result<F::Output, ()>
where
  N: agnostic_net::Net,
  F: Future,
{
  let mut timer = fulmar_net::LazyTimer::<N::Runtime>::new();
  let deadline = fulmar_net::LazyTimer::<N::Runtime>::now() + limit;
  let mut fut = std::pin::pin!(fut);
  std::future::poll_fn(|cx| {
    if let Poll::Ready(out) = fut.as_mut().poll(cx) {
      return Poll::Ready(Ok(out));
    }
    let now = fulmar_net::LazyTimer::<N::Runtime>::now();
    if timer.poll(cx, now, Some(deadline)).is_ready() {
      return Poll::Ready(Err(()));
    }
    Poll::Pending
  })
  .await
}

/// Shared handler for the 1,000-exchange server workload: handles `HEAD /head/<n>`,
/// `GET /get/<n>`, and `POST /echo` with known, channel, and `BodyWriter` responses,
/// bodies up to 1 MiB both ways, trailers both ways, and mixed completion order.
pub async fn handle_thousand_exchange(exchange: fulmar_h2::Exchange) {
  handle_thousand_exchange_traced(exchange, None).await;
}

async fn handle_thousand_exchange_traced(
  mut exchange: fulmar_h2::Exchange,
  diag: Option<ThousandDiag>,
) {
  use fulmar_proto::{BodyLength, Response};

  exchange.set_max_body(None);
  let method = exchange.request().head().method().clone();
  let path = exchange.request().head().path().to_owned();
  let want_trailers = exchange
    .request()
    .head()
    .fields()
    .contains("x-want-trailers");
  let seed: usize = exchange
    .request()
    .head()
    .fields()
    .get("x-seed")
    .and_then(|v| std::str::from_utf8(v).ok())
    .and_then(|s| s.parse().ok())
    .unwrap_or(0);

  let note = |stage: &'static str, bytes: usize| {
    if let Some(d) = diag.as_ref() {
      d.handler(seed, stage, bytes);
    }
  };
  note("start", 0);

  // Yield a deterministic number of times so concurrent handlers answer out of order.
  yield_n(seed % 4).await;
  note("after_yield", 0);

  let (req, responder) = exchange.into_parts();

  if method == Method::HEAD {
    let len_str = path.strip_prefix("/head/").unwrap_or("0");
    let mode = seed % 3;
    match mode {
      0 => {
        note("head_m0", 0);
        let resp = Response::new(StatusCode::OK)
          .with_field("content-length", len_str)
          .unwrap()
          .with_body(Bytes::from(b"ignored-head-body".to_vec()));
        let _ = responder.respond(resp).await;
      }
      1 => {
        note("head_m1", 0);
        let (mut tx, body) = Body::channel(4096);
        let resp = Response::new(StatusCode::OK)
          .with_field("content-length", len_str)
          .unwrap()
          .with_body(body);
        if responder.respond(resp).await.is_ok() {
          let _ = tx.send(Bytes::from(vec![b'h'; 2048])).await;
          tx.finish(None);
        }
      }
      _ => {
        note("head_m2", 0);
        let head = Response::new(StatusCode::OK)
          .with_field("content-length", len_str)
          .unwrap()
          .map_body(|_| ());
        if let Ok(mut writer) = responder.start(head, BodyLength::Unknown).await {
          let _ = writer.send(Bytes::from(vec![b'h'; 2048])).await;
          let _ = writer.finish(None).await;
        }
      }
    }
    note("done", 0);
    return;
  }

  let (payload, req_tr) = if method == Method::POST && path.starts_with("/echo") {
    note("req_read", 0);
    let mut body = req.into_body();
    let data = if seed.is_multiple_of(2) {
      let mut out = Vec::new();
      while let Some(chunk) = body.data().await {
        match chunk {
          Ok(bytes) => {
            out.extend_from_slice(&bytes);
            note("req_read_data", out.len());
          }
          Err(_) => {
            note("req_read_err", out.len());
            return;
          }
        }
      }
      out
    } else {
      let mut out = Vec::new();
      let mut buf = [0u8; 8 * 1024];
      loop {
        match body.read(&mut buf).await {
          Ok(0) => break,
          Ok(n) => {
            out.extend_from_slice(&buf[..n]);
            note("req_read_buf", out.len());
          }
          Err(_) => {
            note("req_read_err", out.len());
            return;
          }
        }
      }
      out
    };
    let tr = body.trailers().and_then(|fields| {
      fields
        .get("x-req-tr")
        .and_then(|v| std::str::from_utf8(v).ok())
        .map(ToOwned::to_owned)
    });
    (data, tr)
  } else if method == Method::GET
    && let Some(len_str) = path.strip_prefix("/get/")
  {
    let len: usize = len_str.parse().unwrap_or(0);
    (pattern(seed, len), None)
  } else {
    let _ = responder
      .respond(Response::new(StatusCode::NOT_FOUND))
      .await;
    note("done", 0);
    return;
  };

  let trailers = if method == Method::POST {
    if want_trailers || req_tr.is_some() {
      let mut f = Fields::new();
      f.append("x-resp-tr", req_tr.as_deref().unwrap_or("echo"))
        .unwrap();
      Some(f)
    } else {
      None
    }
  } else if want_trailers {
    let mut f = Fields::new();
    f.append("x-resp-tr", format!("get-{seed}-{}", payload.len()))
      .unwrap();
    Some(f)
  } else {
    None
  };

  let payload_len = payload.len();
  let mode = seed % 3;
  match mode {
    0 => {
      note("resp_m0", payload_len);
      let body = match trailers {
        Some(tr) => Body::full_with_trailers(Bytes::from(payload), tr),
        None => Body::full(Bytes::from(payload)),
      };
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body(body))
        .await;
    }
    1 => {
      note("resp_m1_respond", 0);
      let (mut tx, body) = Body::channel(16 * 1024);
      if responder
        .respond(Response::new(StatusCode::OK).with_body(body))
        .await
        .is_ok()
      {
        let mut off = 0usize;
        while off < payload.len() {
          note("resp_m1_send", off);
          let end = (off + 16 * 1024).min(payload.len());
          if tx
            .send(Bytes::from(payload[off..end].to_vec()))
            .await
            .is_err()
          {
            note("resp_m1_err", off);
            return;
          }
          off = end;
        }
        note("resp_m1_finish", off);
        tx.finish(trailers);
      } else {
        note("resp_m1_respond_err", 0);
      }
    }
    _ => {
      note("resp_m2_start", 0);
      let head = Response::new(StatusCode::OK).map_body(|_| ());
      let length = if trailers.is_some() {
        BodyLength::Unknown
      } else {
        BodyLength::Exact(payload.len() as u64)
      };
      if let Ok(mut writer) = responder.start(head, length).await {
        let mut off = 0usize;
        while off < payload.len() {
          note("resp_m2_send", off);
          let end = (off + 16 * 1024).min(payload.len());
          if writer
            .send(Bytes::from(payload[off..end].to_vec()))
            .await
            .is_err()
          {
            note("resp_m2_err", off);
            return;
          }
          off = end;
        }
        note("resp_m2_finish", off);
        let _ = writer.finish(trailers.as_ref()).await;
      } else {
        note("resp_m2_start_err", 0);
      }
    }
  }
  note("done", payload_len);
}

/// Runs the full 1,000-exchange server workload (0 to 1 MiB both ways, HEAD/GET/POST, trailers
/// both ways, concurrency 1..=100) from a `ClientConnection`.
pub async fn drive_server_thousand_client(conn: &ClientConnection, base: &str) {
  drive_server_thousand_client_traced(conn, base, None).await;
}

async fn drive_server_thousand_client_traced(
  conn: &ClientConnection,
  base: &str,
  diag: Option<ThousandDiag>,
) {
  let batch_sizes = [
    1usize, 4, 16, 50, 100, 100, 100, 100, 100, 100, 100, 100, 100, 29,
  ];
  assert_eq!(batch_sizes.iter().sum::<usize>(), 1000);

  let mut idx: usize = 0;
  for (batch_idx, &batch) in batch_sizes.iter().enumerate() {
    let mut futs = Vec::with_capacity(batch);
    for _ in 0..batch {
      let id = idx;
      idx += 1;
      let conn = conn.clone();
      let base = base.to_owned();
      let diag = diag.clone();
      futs.push(async move {
        let note = |stage: &'static str, bytes: usize| {
          if let Some(d) = diag.as_ref() {
            d.client(id, stage, bytes);
          }
        };
        let dump = || {
          diag
            .as_ref()
            .map_or_else(|| "no diag".to_owned(), ThousandDiag::dump)
        };
        note("send", 0);
        match id % 10 {
          0 => {
            let req = Request::new(Method::HEAD, &format!("{base}/head/{}", (id * 37) % 50_000))
              .unwrap()
              .with_field("x-seed", id.to_string())
              .unwrap();
            let resp = conn.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "batch={batch_idx} id={id} HEAD failed: {e:?}; client_stats={:?}; {}",
                conn.stats(),
                dump()
              )
            });
            assert_eq!(resp.status(), StatusCode::OK);
            note("collect", 0);
            let body = resp.into_body().collect(1024).await.unwrap_or_else(|e| {
              panic!(
                "batch={batch_idx} id={id} HEAD body failed: {e:?}; client_stats={:?}; {}",
                conn.stats(),
                dump()
              )
            });
            assert!(body.is_empty());
          }
          1 if id % 200 == 1 => {
            let len = 1024 * 1024;
            let req = Request::get(&format!("{base}/get/{len}"))
              .unwrap()
              .with_field("x-seed", id.to_string())
              .unwrap()
              .with_field("x-want-trailers", "1")
              .unwrap();
            let resp = conn.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "batch={batch_idx} id={id} 1MiB GET failed: {e:?}; client_stats={:?}; {}",
                conn.stats(),
                dump()
              )
            });
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let mut got = Vec::with_capacity(len);
            note("body", 0);
            while let Some(chunk) = body.data().await {
              let bytes = chunk.unwrap_or_else(|e| {
                panic!(
                  "batch={batch_idx} id={id} 1MiB GET body failed at {}/{len}: {e:?}; client_stats={:?}; {}",
                  got.len(),
                  conn.stats(),
                  dump()
                )
              });
              got.extend_from_slice(&bytes);
              note("body", got.len());
            }
            assert_eq!(got, pattern(id, len));
            let tr = body.trailers().expect("1MiB GET trailers");
            assert_eq!(
              tr.get("x-resp-tr"),
              Some(format!("get-{id}-{len}").as_bytes())
            );
          }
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
            let resp = conn.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "batch={batch_idx} id={id} GET({len}) failed: {e:?}; client_stats={:?}; {}",
                conn.stats(),
                dump()
              )
            });
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let mut got = Vec::new();
            note("body", 0);
            while let Some(chunk) = body.data().await {
              let bytes = chunk.unwrap_or_else(|e| {
                panic!(
                  "batch={batch_idx} id={id} GET({len}) body failed at {}/{len}: {e:?}; client_stats={:?}; {}",
                  got.len(),
                  conn.stats(),
                  dump()
                )
              });
              got.extend_from_slice(&bytes);
              note("body", got.len());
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
          4 if id % 200 == 4 => {
            let payload = pattern(id, 1024 * 1024);
            let mut req_tr = Fields::new();
            let tag = format!("tr-{id}");
            req_tr.append("x-req-tr", tag.as_bytes()).unwrap();
            let req = Request::post(&format!("{base}/echo"))
              .unwrap()
              .with_field("x-seed", id.to_string())
              .unwrap()
              .with_body(Body::full_with_trailers(
                Bytes::from(payload.clone()),
                req_tr,
              ));
            let resp = conn.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "batch={batch_idx} id={id} 1MiB POST failed: {e:?}; client_stats={:?}; {}",
                conn.stats(),
                dump()
              )
            });
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let mut got = Vec::with_capacity(payload.len());
            note("body", 0);
            while let Some(chunk) = body.data().await {
              let bytes = chunk.unwrap_or_else(|e| {
                panic!(
                  "batch={batch_idx} id={id} 1MiB POST body failed at {}/{}: {e:?}; client_stats={:?}; {}",
                  got.len(),
                  payload.len(),
                  conn.stats(),
                  dump()
                )
              });
              got.extend_from_slice(&bytes);
              note("body", got.len());
            }
            assert_eq!(got, payload);
            let tr = body.trailers().expect("1MiB POST trailers");
            assert_eq!(tr.get("x-resp-tr"), Some(tag.as_bytes()));
          }
          _ => {
            let len = match id % 5 {
              0 => 0,
              1 => 64,
              2 => 1_024,
              3 => 8_192,
              _ => 32_768,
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
              .with_field("x-seed", id.to_string())
              .unwrap()
              .with_body(body);
            let resp = conn.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "batch={batch_idx} id={id} POST({len}) failed: {e:?}; client_stats={:?}; {}",
                conn.stats(),
                dump()
              )
            });
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let mut got = Vec::new();
            note("body", 0);
            while let Some(chunk) = body.data().await {
              let bytes = chunk.unwrap_or_else(|e| {
                panic!(
                  "batch={batch_idx} id={id} POST({len}) body failed at {}/{len}: {e:?}; client_stats={:?}; {}",
                  got.len(),
                  conn.stats(),
                  dump()
                )
              });
              got.extend_from_slice(&bytes);
              note("body", got.len());
            }
            assert_eq!(got, payload);
            if with_tr {
              let tr = body.trailers().expect("POST trailers");
              assert_eq!(tr.get("x-resp-tr"), Some(tag.as_bytes()));
            }
          }
        }
        note("done", 0);
      });
    }
    futures_util::future::join_all(futs).await;
  }
}

/// Runs `a_thousand_exchanges` over loopback sockets (plain or TLS) with `ServerConnection<N>`
/// and `ClientConnection` on runtime `N`.
pub async fn run_server_thousand_loopback<N, S>(spawner: S, use_tls: bool)
where
  N: agnostic_net::Net,
  S: TaskSpawner,
{
  use agnostic_net::TcpListener as _;
  use fulmar_h2::ServerConnection;
  use fulmar_net::{Acceptor, AcceptorOptions};

  #[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  let tls_pair = use_tls.then(test_tls_pair);

  #[cfg(not(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs")))]
  assert!(!use_tls, "TLS feature is not enabled");

  let listener = <N::TcpListener>::bind("127.0.0.1:0")
    .await
    .expect("bind loopback server");
  let addr = listener.local_addr().expect("local_addr");

  #[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  let (acceptor_opts, tls_client) = match tls_pair {
    Some((tls_server, tls_client)) => (
      AcceptorOptions::new().with_tls(tls_server),
      Some(tls_client),
    ),
    None => (AcceptorOptions::new(), None),
  };
  #[cfg(not(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs")))]
  let acceptor_opts = AcceptorOptions::new();

  let acceptor = Acceptor::<N>::new(acceptor_opts).expect("acceptor");
  let (srv_done_tx, srv_done_rx) =
    tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
  let srv_spawner = spawner.clone();
  let diag = ThousandDiag::default();
  let srv_diag = diag.clone();

  spawner.spawn_bg(async move {
    srv_diag.set_server_stage("listening");
    let (tcp, _) = listener.accept().await.expect("accept");
    srv_diag.set_server_stage("accepting");
    let stream = acceptor.accept(tcp).await.expect("acceptor.accept");
    srv_diag.set_server_stage("serving");
    let opts = Options::server().with_max_concurrent_streams(200);
    let mut server = ServerConnection::<N>::new(stream, &opts).expect("ServerConnection::new");
    let res = loop {
      match server.next_request().await {
        Ok(Some(exchange)) => {
          srv_diag.note_accepted(server.stats());
          srv_spawner.spawn_bg(handle_thousand_exchange_traced(
            exchange,
            Some(srv_diag.clone()),
          ));
        }
        Ok(None) => break Ok(()),
        Err(err) => break Err(err),
      }
    };
    let stats = server.stats();
    srv_diag.set_server_stage(format!("ended:{res:?} stats:{stats:?}"));
    assert_eq!(stats.open(), 0, "server open streams must be 0 at end");
    assert_eq!(stats.unread(), 0, "server unread bytes must be 0 at end");
    let _ = srv_done_tx.send(res);
  });

  let stream = connect_plain::<N>(addr).await;
  #[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  let stream = match tls_client {
    Some(tls_client) => tls_client
      .connect(stream, "localhost", &[fulmar_proto::Version::H2])
      .await
      .expect("TlsClient::connect"),
    None => stream,
  };

  let (conn, driver) =
    ClientConnection::new::<N>(stream, &Options::client()).expect("ClientConnection::new");
  let (drv_done_tx, drv_done_rx) =
    tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
  spawner.spawn_bg(async move {
    let _ = drv_done_tx.send(driver.await);
  });

  let scheme = if use_tls { "https" } else { "http" };
  let base = format!("{scheme}://localhost:{}", addr.port());
  let client_res = timeout_on::<N, _>(
    std::time::Duration::from_secs(35),
    drive_server_thousand_client_traced(&conn, &base, Some(diag.clone())),
  )
  .await;
  if client_res.is_err() {
    panic!(
      "run_server_thousand_loopback(use_tls={use_tls}) timed out at 35s; client_stats={:?}; {}",
      conn.stats(),
      diag.dump()
    );
  }

  conn.shutdown();
  drop(conn);
  let drv_res = timeout_on::<N, _>(std::time::Duration::from_secs(15), drv_done_rx)
    .await
    .unwrap_or_else(|()| {
      panic!(
        "client driver shutdown timed out (use_tls={use_tls}); {}",
        diag.dump()
      )
    })
    .expect("client driver done");
  assert!(drv_res.is_ok(), "client driver must end Ok: {drv_res:?}");
  let srv_res = timeout_on::<N, _>(std::time::Duration::from_secs(15), srv_done_rx)
    .await
    .unwrap_or_else(|()| {
      panic!(
        "server shutdown timed out (use_tls={use_tls}); {}",
        diag.dump()
      )
    })
    .expect("server done");
  assert!(srv_res.is_ok(), "server must end Ok: {srv_res:?}");
}

/// Bridges `tokio::net::TcpStream` into `futures_util::{AsyncRead, AsyncWrite}` so `hyper`'s
/// tokio client thread can run `fulmar_net::TlsClient` over `NetStream::boxed` regardless of
/// whether the server under test runs on `tokio` or `smol`.
#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
struct TokioAsyncIo(tokio::net::TcpStream);

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
impl futures_util::AsyncRead for TokioAsyncIo {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<std::io::Result<usize>> {
    let mut read_buf = tokio::io::ReadBuf::new(buf);
    match tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, &mut read_buf) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
      Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
    }
  }
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
impl futures_util::AsyncWrite for TokioAsyncIo {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
  }

  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
  }
}

/// Adapts a `NetStream<T>` (plain or TLS) to `hyper::rt::{Read, Write}` with safe code only.
#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
struct NetStreamHyperIo<T: agnostic_net::TcpStream> {
  stream: NetStream<T>,
  scratch: Vec<u8>,
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
impl<T: agnostic_net::TcpStream> NetStreamHyperIo<T> {
  fn new(stream: NetStream<T>) -> Self {
    Self {
      stream,
      scratch: vec![0u8; 32 * 1024],
    }
  }
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
impl<T: agnostic_net::TcpStream> hyper::rt::Read for NetStreamHyperIo<T> {
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    mut buf: hyper::rt::ReadBufCursor<'_>,
  ) -> Poll<std::io::Result<()>> {
    let this = self.get_mut();
    let limit = buf.remaining().min(this.scratch.len());
    if limit == 0 {
      return Poll::Ready(Ok(()));
    }
    match this.stream.poll_read(cx, &mut this.scratch[..limit]) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(n)) => {
        buf.put_slice(&this.scratch[..n]);
        Poll::Ready(Ok(()))
      }
      Poll::Ready(Err(err)) => Poll::Ready(Err(std::io::Error::other(err.to_string()))),
    }
  }
}

#[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
impl<T: agnostic_net::TcpStream> hyper::rt::Write for NetStreamHyperIo<T> {
  fn poll_write(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    let this = self.get_mut();
    match this.stream.poll_write(cx, &[std::io::IoSlice::new(buf)]) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
      Poll::Ready(Err(err)) => Poll::Ready(Err(std::io::Error::other(err.to_string()))),
    }
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    let this = self.get_mut();
    match this.stream.poll_flush(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
      Poll::Ready(Err(err)) => Poll::Ready(Err(std::io::Error::other(err.to_string()))),
    }
  }

  fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    let this = self.get_mut();
    match this.stream.poll_shutdown(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
      Poll::Ready(Err(err)) => Poll::Ready(Err(std::io::Error::other(err.to_string()))),
    }
  }
}

async fn drive_hyper_client_thousand(
  sender: hyper::client::conn::http2::SendRequest<FramesBody>,
  base: &str,
  diag: ThousandDiag,
) {
  let batch_sizes = [
    1usize, 4, 16, 50, 100, 100, 100, 100, 100, 100, 100, 100, 100, 29,
  ];
  assert_eq!(batch_sizes.iter().sum::<usize>(), 1000);

  let mut idx: usize = 0;
  for (batch_idx, &batch) in batch_sizes.iter().enumerate() {
    let mut futs = Vec::with_capacity(batch);
    for _ in 0..batch {
      let id = idx;
      idx += 1;
      let mut sender = sender.clone();
      let base = base.to_owned();
      let diag = diag.clone();
      futs.push(async move {
        diag.client(id, "ready", 0);
        sender.ready().await.unwrap_or_else(|e| {
          panic!(
            "hyper batch={batch_idx} id={id} ready failed: {e:?}; {}",
            diag.dump()
          )
        });
        diag.client(id, "send", 0);
        match id % 10 {
          0 => {
            let req = HyperRequest::builder()
              .method(hyper::Method::HEAD)
              .uri(format!("{base}/head/{}", (id * 37) % 50_000))
              .header("x-seed", id.to_string())
              .body(FramesBody::from_chunks(Vec::new(), None))
              .unwrap();
            let resp = sender.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} HEAD failed: {e:?}; {}",
                diag.dump()
              )
            });
            assert_eq!(resp.status(), HyperStatus::OK);
            diag.client(id, "collect", 0);
            let collected = resp.into_body().collect().await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} HEAD body failed: {e:?}; {}",
                diag.dump()
              )
            });
            assert!(collected.to_bytes().is_empty());
          }
          1 if id % 200 == 1 => {
            let len = 1024 * 1024;
            let req = HyperRequest::builder()
              .method(hyper::Method::GET)
              .uri(format!("{base}/get/{len}"))
              .header("x-seed", id.to_string())
              .header("x-want-trailers", "1")
              .body(FramesBody::from_chunks(Vec::new(), None))
              .unwrap();
            let resp = sender.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} 1MiB GET failed: {e:?}; {}",
                diag.dump()
              )
            });
            assert_eq!(resp.status(), HyperStatus::OK);
            diag.client(id, "collect", 0);
            let collected = resp.into_body().collect().await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} 1MiB GET body failed: {e:?}; {}",
                diag.dump()
              )
            });
            let tr = collected
              .trailers()
              .and_then(|t| t.get("x-resp-tr"))
              .and_then(|v| v.to_str().ok())
              .map(ToOwned::to_owned);
            assert_eq!(collected.to_bytes().as_ref(), pattern(id, len).as_slice());
            assert_eq!(tr.as_deref(), Some(format!("get-{id}-{len}").as_str()));
          }
          1..=3 => {
            let len = match id % 4 {
              0 => 0,
              1 => 17,
              2 => 4_096,
              _ => 16_384,
            };
            let want_tr = id.is_multiple_of(2);
            let mut builder = HyperRequest::builder()
              .method(hyper::Method::GET)
              .uri(format!("{base}/get/{len}"))
              .header("x-seed", id.to_string());
            if want_tr {
              builder = builder.header("x-want-trailers", "1");
            }
            let req = builder
              .body(FramesBody::from_chunks(Vec::new(), None))
              .unwrap();
            let resp = sender.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} GET({len}) failed: {e:?}; {}",
                diag.dump()
              )
            });
            assert_eq!(resp.status(), HyperStatus::OK);
            diag.client(id, "collect", 0);
            let collected = resp.into_body().collect().await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} GET({len}) body failed: {e:?}; {}",
                diag.dump()
              )
            });
            let tr = collected
              .trailers()
              .and_then(|t| t.get("x-resp-tr"))
              .and_then(|v| v.to_str().ok())
              .map(ToOwned::to_owned);
            assert_eq!(collected.to_bytes().as_ref(), pattern(id, len).as_slice());
            if want_tr {
              assert_eq!(tr.as_deref(), Some(format!("get-{id}-{len}").as_str()));
            }
          }
          4 if id % 200 == 4 => {
            let payload = pattern(id, 1024 * 1024);
            let tag = format!("tr-{id}");
            let mut tr_map = HeaderMap::new();
            tr_map.insert(
              HeaderName::from_static("x-req-tr"),
              HeaderValue::from_str(&tag).unwrap(),
            );
            let chunks: Vec<HyperBytes> = payload
              .chunks(32 * 1024)
              .map(HyperBytes::copy_from_slice)
              .collect();
            let req = HyperRequest::builder()
              .method(hyper::Method::POST)
              .uri(format!("{base}/echo"))
              .header("x-seed", id.to_string())
              .body(FramesBody::from_chunks(chunks, Some(tr_map)))
              .unwrap();
            let resp = sender.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} 1MiB POST failed: {e:?}; {}",
                diag.dump()
              )
            });
            assert_eq!(resp.status(), HyperStatus::OK);
            diag.client(id, "collect", 0);
            let collected = resp.into_body().collect().await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} 1MiB POST body failed: {e:?}; {}",
                diag.dump()
              )
            });
            let tr = collected
              .trailers()
              .and_then(|t| t.get("x-resp-tr"))
              .and_then(|v| v.to_str().ok())
              .map(ToOwned::to_owned);
            assert_eq!(collected.to_bytes().as_ref(), payload.as_slice());
            assert_eq!(tr.as_deref(), Some(tag.as_str()));
          }
          _ => {
            let len = match id % 5 {
              0 => 0,
              1 => 64,
              2 => 1_024,
              3 => 8_192,
              _ => 32_768,
            };
            let payload = pattern(id, len);
            let with_tr = id.is_multiple_of(3);
            let tag = format!("p-{id}");
            let tr_map = with_tr.then(|| {
              let mut m = HeaderMap::new();
              m.insert(
                HeaderName::from_static("x-req-tr"),
                HeaderValue::from_str(&tag).unwrap(),
              );
              m
            });
            let chunks = if payload.is_empty() {
              Vec::new()
            } else {
              vec![HyperBytes::from(payload.clone())]
            };
            let req = HyperRequest::builder()
              .method(hyper::Method::POST)
              .uri(format!("{base}/echo"))
              .header("x-seed", id.to_string())
              .body(FramesBody::from_chunks(chunks, tr_map))
              .unwrap();
            let resp = sender.send_request(req).await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} POST({len}) failed: {e:?}; {}",
                diag.dump()
              )
            });
            assert_eq!(resp.status(), HyperStatus::OK);
            diag.client(id, "collect", 0);
            let collected = resp.into_body().collect().await.unwrap_or_else(|e| {
              panic!(
                "hyper batch={batch_idx} id={id} POST({len}) body failed: {e:?}; {}",
                diag.dump()
              )
            });
            let tr = collected
              .trailers()
              .and_then(|t| t.get("x-resp-tr"))
              .and_then(|v| v.to_str().ok())
              .map(ToOwned::to_owned);
            assert_eq!(collected.to_bytes().as_ref(), payload.as_slice());
            if with_tr {
              assert_eq!(tr.as_deref(), Some(tag.as_str()));
            }
          }
        }
        diag.client(id, "done", 0);
      });
    }
    futures_util::future::join_all(futs).await;
  }
}

/// Runs all 1,000 exchanges from `hyper`'s HTTP/2 client (on its own tokio runtime thread)
/// against `ServerConnection<N>` over loopback (plain or TLS).
pub async fn run_server_against_hyper_client<N, S>(spawner: S, use_tls: bool)
where
  N: agnostic_net::Net,
  S: TaskSpawner,
{
  use agnostic_net::TcpListener as _;
  use fulmar_h2::ServerConnection;
  use fulmar_net::{Acceptor, AcceptorOptions};

  #[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  let tls_pair = use_tls.then(test_tls_pair);

  #[cfg(not(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs")))]
  assert!(!use_tls, "TLS feature is not enabled");

  let listener = <N::TcpListener>::bind("127.0.0.1:0")
    .await
    .expect("bind loopback server for hyper client");
  let addr = listener.local_addr().expect("local_addr");

  #[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  let (acceptor_opts, tls_client) = match tls_pair {
    Some((tls_server, tls_client)) => (
      AcceptorOptions::new().with_tls(tls_server),
      Some(tls_client),
    ),
    None => (AcceptorOptions::new(), None),
  };
  #[cfg(not(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs")))]
  let acceptor_opts = AcceptorOptions::new();

  let acceptor = Acceptor::<N>::new(acceptor_opts).expect("acceptor");
  let (srv_done_tx, srv_done_rx) =
    tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
  let srv_spawner = spawner.clone();
  let diag = ThousandDiag::default();
  let srv_diag = diag.clone();

  spawner.spawn_bg(async move {
    srv_diag.set_server_stage("listening");
    let (tcp, _) = listener.accept().await.expect("accept hyper client");
    srv_diag.set_server_stage("accepting");
    let stream = acceptor.accept(tcp).await.expect("acceptor.accept");
    srv_diag.set_server_stage("serving");
    let opts = Options::server().with_max_concurrent_streams(200);
    let mut server = ServerConnection::<N>::new(stream, &opts).expect("ServerConnection::new");
    let res = loop {
      match server.next_request().await {
        Ok(Some(exchange)) => {
          srv_diag.note_accepted(server.stats());
          srv_spawner.spawn_bg(handle_thousand_exchange_traced(
            exchange,
            Some(srv_diag.clone()),
          ));
        }
        Ok(None) => break Ok(()),
        Err(err) => break Err(err),
      }
    };
    let stats = server.stats();
    srv_diag.set_server_stage(format!("ended:{res:?} stats:{stats:?}"));
    assert_eq!(stats.open(), 0, "server open streams must be 0 at end");
    assert_eq!(stats.unread(), 0, "server unread bytes must be 0 at end");
    let _ = srv_done_tx.send(res);
  });

  let (client_done_tx, client_done_rx) = tokio::sync::oneshot::channel::<()>();
  let client_diag = diag.clone();
  let client_thread = thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .expect("hyper client tokio runtime");
    rt.block_on(async move {
      let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("hyper client connect");
      let _ = tcp.set_nodelay(true);
      let scheme = if use_tls { "https" } else { "http" };
      let base = format!("{scheme}://localhost:{}", addr.port());
      let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
      builder
        .initial_connection_window_size(8 * 1024 * 1024)
        .initial_stream_window_size(2 * 1024 * 1024);

      #[cfg(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      if let Some(tls_client) = tls_client {
        let raw = NetStream::<N::TcpStream>::boxed(TokioAsyncIo(tcp), ConnectInfo::new(Some(addr)));
        let tls_stream = tokio::time::timeout(
          std::time::Duration::from_secs(15),
          tls_client.connect(raw, "localhost", &[fulmar_proto::Version::H2]),
        )
        .await
        .unwrap_or_else(|_| {
          panic!(
            "hyper TLS connect timed out (use_tls={use_tls}); {}",
            client_diag.dump()
          )
        })
        .expect("hyper client TlsClient::connect");
        let (sender, conn) = tokio::time::timeout(
          std::time::Duration::from_secs(15),
          builder.handshake(NetStreamHyperIo::new(tls_stream)),
        )
        .await
        .unwrap_or_else(|_| {
          panic!(
            "hyper TLS h2 handshake timed out (use_tls={use_tls}); {}",
            client_diag.dump()
          )
        })
        .expect("hyper TLS h2 handshake");
        let conn_task = tokio::spawn(conn);
        tokio::time::timeout(
          std::time::Duration::from_secs(25),
          drive_hyper_client_thousand(sender, &base, client_diag.clone()),
        )
        .await
        .unwrap_or_else(|_| {
          panic!(
            "hyper TLS client timed out at 25s (use_tls={use_tls}); {}",
            client_diag.dump()
          )
        });
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), conn_task).await;
      } else {
        let (sender, conn) = tokio::time::timeout(
          std::time::Duration::from_secs(15),
          builder.handshake(TokioIo::new(tcp)),
        )
        .await
        .unwrap_or_else(|_| {
          panic!(
            "hyper plain h2 handshake timed out (use_tls={use_tls}); {}",
            client_diag.dump()
          )
        })
        .expect("hyper plain h2 handshake");
        let conn_task = tokio::spawn(conn);
        tokio::time::timeout(
          std::time::Duration::from_secs(25),
          drive_hyper_client_thousand(sender, &base, client_diag.clone()),
        )
        .await
        .unwrap_or_else(|_| {
          panic!(
            "hyper plain client timed out at 25s (use_tls={use_tls}); {}",
            client_diag.dump()
          )
        });
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), conn_task).await;
      }

      #[cfg(not(any(feature = "tls", feature = "tls-ring", feature = "tls-aws-lc-rs")))]
      {
        let (sender, conn) = tokio::time::timeout(
          std::time::Duration::from_secs(15),
          builder.handshake(TokioIo::new(tcp)),
        )
        .await
        .unwrap_or_else(|_| {
          panic!(
            "hyper plain h2 handshake timed out (use_tls={use_tls}); {}",
            client_diag.dump()
          )
        })
        .expect("hyper plain h2 handshake");
        let conn_task = tokio::spawn(conn);
        tokio::time::timeout(
          std::time::Duration::from_secs(25),
          drive_hyper_client_thousand(sender, &base, client_diag.clone()),
        )
        .await
        .unwrap_or_else(|_| {
          panic!(
            "hyper plain client timed out at 25s (use_tls={use_tls}); {}",
            client_diag.dump()
          )
        });
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), conn_task).await;
      }
    });
    let _ = client_done_tx.send(());
  });

  let client_wait = timeout_on::<N, _>(std::time::Duration::from_secs(45), client_done_rx).await;
  if client_wait.is_err() {
    panic!(
      "run_server_against_hyper_client(use_tls={use_tls}) timed out waiting for client thread; {}",
      diag.dump()
    );
  }
  if let Err(payload) = client_thread.join() {
    std::panic::resume_unwind(payload);
  }
  let srv_res = timeout_on::<N, _>(std::time::Duration::from_secs(15), srv_done_rx)
    .await
    .unwrap_or_else(|()| {
      panic!(
        "run_server_against_hyper_client(use_tls={use_tls}) server shutdown timed out; {}",
        diag.dump()
      )
    })
    .expect("server finished");
  assert!(srv_res.is_ok(), "server must end Ok: {srv_res:?}");
}

// =========================================================================
// Shared tunnel, WebSocket, and hyper tunnel loopback helpers (tokio + smol)
// =========================================================================

/// Deterministic xorshift64 helper for pseudo-random read/write chunk sizes.
fn next_chunk_size(rng: &mut u64, max: usize) -> usize {
  let mut x = *rng;
  x ^= x << 13;
  x ^= x >> 7;
  x ^= x << 17;
  *rng = x;
  ((x as usize) % max) + 1
}

/// Simultaneously writes `write_len` deterministic bytes (with `write_seed`) to `tunnel` and
/// verifies `read_len` incoming deterministic bytes (with `read_seed`) from `tunnel`, using
/// pseudo-random chunk sizes. When `close_write_first` is `true`, closes our write half as soon as
/// writing finishes (even before reading finishes); when `false`, waits for peer EOF (`0`) before
/// closing our write half.
pub async fn drive_tunnel_duplex(
  mut tunnel: fulmar_h2::Tunnel,
  write_seed: usize,
  write_len: usize,
  read_seed: usize,
  read_len: usize,
  chunk_seed: u64,
  close_write_first: bool,
) {
  use futures_util::{AsyncRead, AsyncWrite};

  let mut write_gen = ByteStream::new(write_seed);
  let mut read_ver = ByteStream::new(read_seed);
  let mut w_rng = chunk_seed ^ 0x517C_C1B7_2722_0A95;
  let mut r_rng = chunk_seed ^ 0x9E37_79B9_7F4A_7C15;

  let mut write_buf = vec![0u8; 32 * 1024];
  let mut write_pos = 0usize;
  let mut write_end = 0usize;
  let mut written_total = 0usize;
  let mut write_closed = false;

  let mut read_buf = vec![0u8; 32 * 1024];
  let mut read_total = 0usize;
  let mut read_eof = false;

  std::future::poll_fn(|cx| {
    loop {
      let mut progressed = false;

      if !read_eof {
        let want = next_chunk_size(&mut r_rng, read_buf.len());
        match Pin::new(&mut tunnel).poll_read(cx, &mut read_buf[..want]) {
          Poll::Ready(Ok(0)) => {
            read_eof = true;
            progressed = true;
          }
          Poll::Ready(Ok(n)) => {
            read_ver.verify(&read_buf[..n]);
            read_total += n;
            progressed = true;
          }
          Poll::Ready(Err(err)) => panic!("tunnel read failed after {read_total} bytes: {err}"),
          Poll::Pending => {}
        }
      }

      if !write_closed {
        if written_total < write_len {
          if write_pos == write_end {
            let rem = write_len - written_total;
            let want = next_chunk_size(&mut w_rng, write_buf.len()).min(rem);
            write_gen.fill(&mut write_buf[..want]);
            write_pos = 0;
            write_end = want;
          }
          match Pin::new(&mut tunnel).poll_write(cx, &write_buf[write_pos..write_end]) {
            Poll::Ready(Ok(0)) => panic!("tunnel write returned 0"),
            Poll::Ready(Ok(n)) => {
              write_pos += n;
              written_total += n;
              progressed = true;
            }
            Poll::Ready(Err(err)) => {
              panic!("tunnel write failed after {written_total} bytes: {err}");
            }
            Poll::Pending => {}
          }
        } else if close_write_first || read_eof {
          match Pin::new(&mut tunnel).poll_close(cx) {
            Poll::Ready(Ok(())) => {
              write_closed = true;
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("tunnel close failed: {err}"),
            Poll::Pending => {}
          }
        }
      }

      if read_eof && write_closed {
        return Poll::Ready(());
      }
      if !progressed {
        return Poll::Pending;
      }
    }
  })
  .await;

  assert_eq!(written_total, write_len);
  assert_eq!(read_total, read_len);

  // Reading behind EOF must continue returning 0.
  let mut tail = [0u8; 8];
  let extra = futures_util::AsyncReadExt::read(&mut tunnel, &mut tail)
    .await
    .expect("read behind EOF");
  assert_eq!(extra, 0);
}

/// Echoes every incoming byte back onto `tunnel` using pseudo-random chunk sizes, then closes
/// cleanly once the peer ends its half.
async fn echo_tunnel_random(mut tunnel: fulmar_h2::Tunnel, seed: u64) {
  use futures_util::{AsyncRead, AsyncWrite};

  let mut rng = seed ^ 0xA5A5_5A5A_1234_5678;
  let mut pending = VecDeque::<u8>::new();
  let mut read_buf = vec![0u8; 32 * 1024];
  let mut read_eof = false;
  let mut write_closed = false;

  std::future::poll_fn(|cx| {
    loop {
      let mut progressed = false;

      if !read_eof && pending.len() < 128 * 1024 {
        let want = next_chunk_size(&mut rng, read_buf.len());
        match Pin::new(&mut tunnel).poll_read(cx, &mut read_buf[..want]) {
          Poll::Ready(Ok(0)) => {
            read_eof = true;
            progressed = true;
          }
          Poll::Ready(Ok(n)) => {
            pending.extend(&read_buf[..n]);
            progressed = true;
          }
          Poll::Ready(Err(err)) => panic!("echo tunnel read failed: {err}"),
          Poll::Pending => {}
        }
      }

      if !write_closed {
        if !pending.is_empty() {
          let (front, _) = pending.as_slices();
          let want = next_chunk_size(&mut rng, front.len());
          match Pin::new(&mut tunnel).poll_write(cx, &front[..want]) {
            Poll::Ready(Ok(0)) => panic!("echo tunnel write returned 0"),
            Poll::Ready(Ok(n)) => {
              pending.drain(..n);
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("echo tunnel write failed: {err}"),
            Poll::Pending => {}
          }
        } else if read_eof {
          match Pin::new(&mut tunnel).poll_close(cx) {
            Poll::Ready(Ok(())) => {
              write_closed = true;
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("echo tunnel close failed: {err}"),
            Poll::Pending => {}
          }
        }
      }

      if read_eof && write_closed {
        return Poll::Ready(());
      }
      if !progressed {
        return Poll::Pending;
      }
    }
  })
  .await;
}

/// Runs the bidirectional 10 MB random-chunk echo + both half-close orders over loopback TCP on
/// runtime `N` (`tokio` or `smol`).
pub async fn run_an_echo_loopback<N, S>(spawner: S)
where
  N: agnostic_net::Net,
  S: TaskSpawner,
{
  use agnostic_net::TcpListener as _;
  use fulmar_h2::{ServerConnection, Switch};
  use fulmar_proto::Response;

  let listener = <N::TcpListener>::bind("127.0.0.1:0")
    .await
    .expect("bind loopback echo");
  let addr = listener.local_addr().expect("local_addr");

  let (srv_done_tx, srv_done_rx) =
    tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
  let srv_spawner = spawner.clone();
  spawner.spawn_bg(async move {
    let (tcp, peer) = listener.accept().await.expect("accept echo");
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(peer)));
    let opts = Options::server().with_extended_connect(true);
    let mut server = ServerConnection::<N>::new(stream, &opts).expect("server new");
    let res = loop {
      match server.next_request().await {
        Ok(Some(exchange)) => {
          srv_spawner.spawn_bg(async move {
            let (req, responder) = exchange.into_parts();
            let path = req.head().path_and_query().to_owned();
            let tunnel = responder
              .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
              .await
              .expect("server upgrade");
            if path == "/echo-10m" {
              echo_tunnel_random(tunnel, 0x1010_2020).await;
            } else if path == "/server-closes-first" {
              // Server writes 1 MiB and closes its write half BEFORE client closes.
              drive_tunnel_duplex(tunnel, 202, 1024 * 1024, 201, 1024 * 1024, 0x3344, true).await;
            } else {
              // Plain CONNECT echo.
              echo_tunnel_random(tunnel, 0x5566_7788).await;
            }
          });
        }
        Ok(None) => break Ok(()),
        Err(err) => break Err(err),
      }
    };
    let _ = srv_done_tx.send(res);
  });

  let stream = connect_plain::<N>(addr).await;
  let (conn, driver) = ClientConnection::new::<N>(stream, &Options::client()).expect("client new");
  let (drv_done_tx, drv_done_rx) =
    tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
  spawner.spawn_bg(async move {
    let _ = drv_done_tx.send(driver.await);
  });

  // 1. 10 MB both ways, client closes first.
  let req = Request::get(&format!("http://localhost:{}/echo-10m", addr.port()))
    .unwrap()
    .with_upgrade("echo")
    .unwrap();
  let Switch::Switched(head, tunnel) = conn.open_tunnel(req).await.expect("open echo-10m") else {
    panic!("expected Switched");
  };
  assert_eq!(head.status(), StatusCode::OK);
  drive_tunnel_duplex(
    tunnel,
    101,
    10 * 1024 * 1024,
    101,
    10 * 1024 * 1024,
    0x1122,
    true,
  )
  .await;

  // 2. Server closes its write half first while client finishes sending 1 MiB, then client closes.
  let req2 = Request::get(&format!(
    "http://localhost:{}/server-closes-first",
    addr.port()
  ))
  .unwrap()
  .with_upgrade("echo")
  .unwrap();
  let Switch::Switched(head2, tunnel2) = conn
    .open_tunnel(req2)
    .await
    .expect("open server-closes-first")
  else {
    panic!("expected Switched");
  };
  assert_eq!(head2.status(), StatusCode::OK);
  drive_tunnel_duplex(tunnel2, 201, 1024 * 1024, 202, 1024 * 1024, 0x7788, false).await;

  // 3. Plain CONNECT echo (256 KiB).
  let (head3, tunnel3) = conn
    .connect_to("backend.internal:9443", Fields::new())
    .await
    .expect("connect_to");
  assert_eq!(head3.status(), StatusCode::OK);
  drive_tunnel_duplex(tunnel3, 303, 256 * 1024, 303, 256 * 1024, 0x99AA, true).await;

  conn.shutdown();
  drop(conn);
  let drv_res = drv_done_rx.await.expect("driver done");
  assert!(drv_res.is_ok(), "client driver must end Ok: {drv_res:?}");
  let srv_res = srv_done_rx.await.expect("server done");
  assert!(srv_res.is_ok(), "server must end Ok: {srv_res:?}");
}

/// Runs `a_host_of_its_own` over loopback on runtime `N` (`tokio` or `smol`).
#[cfg(feature = "websocket")]
pub async fn run_a_host_of_its_own_loopback<N, S>(spawner: S)
where
  N: agnostic_net::Net,
  S: TaskSpawner,
{
  use agnostic_net::TcpListener as _;
  use fulmar_h2::{ServerConnection, Switch};
  use fulmar_proto::Response;
  use fulmar_reactor::{AcceptOptions, ClientOptions, CloseCode, Message};

  for authority in ["api.example", "api.example:8443"] {
    // 1. Over HTTP/1.1: `fulmar_reactor::client(stream, authority, "/ws", ..)`.
    {
      let listener = <N::TcpListener>::bind("127.0.0.1:0")
        .await
        .expect("bind h1 host");
      let addr = listener.local_addr().expect("local_addr");
      let expected = authority.to_owned();
      let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<String>();
      spawner.spawn_bg(async move {
        let (tcp, peer) = listener.accept().await.expect("accept h1 host");
        let stream = NetStream::plain(tcp, ConnectInfo::new(Some(peer)));
        let (mut ws, summary) =
          fulmar_reactor::accept::<N::Runtime, _>(stream, AcceptOptions::new())
            .await
            .expect("h1 accept");
        let _ = seen_tx.send(summary.host().to_owned());
        if let Some(Ok(Message::Text(msg))) = ws.next().await {
          ws.send_text(&format!("h1:{msg}")).await.expect("h1 echo");
        }
        let _ = ws.next().await;
      });

      let stream = connect_plain::<N>(addr).await;
      let (mut ws, _resp) =
        fulmar_reactor::client::<N::Runtime, _>(stream, &expected, "/ws", ClientOptions::new())
          .await
          .expect("h1 client");
      ws.send_text("ping").await.expect("h1 send");
      let Some(Ok(Message::Text(reply))) = ws.next().await else {
        panic!("expected h1 text reply");
      };
      assert_eq!(reply, "h1:ping");
      let _ = ws.close(CloseCode::Normal, "").await;
      let seen = seen_rx.await.expect("h1 seen host");
      assert_eq!(seen, expected);

      // `host` in `extra_headers` is refused over HTTP/1.1.
      let listener_bad = <N::TcpListener>::bind("127.0.0.1:0")
        .await
        .expect("bind h1 bad host");
      let bad_addr = listener_bad.local_addr().expect("local_addr");
      spawner.spawn_bg(async move {
        let _ = listener_bad.accept().await;
      });
      let stream_bad = connect_plain::<N>(bad_addr).await;
      let bad_res = fulmar_reactor::client::<N::Runtime, _>(
        stream_bad,
        &expected,
        "/ws",
        ClientOptions::new().with_extra_header("Host", &expected),
      )
      .await;
      assert!(
        bad_res.is_err(),
        "Host in extra_headers must be refused over HTTP/1.1"
      );
    }

    // 2. Over HTTP/2: `connect_websocket("wss://<authority>/ws", ..)` and `open_tunnel` with
    //    a request for the dialled address carrying `host: <authority>`.
    {
      let listener = <N::TcpListener>::bind("127.0.0.1:0")
        .await
        .expect("bind h2 host");
      let addr = listener.local_addr().expect("local_addr");
      let (srv_done_tx, srv_done_rx) =
        tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
      let seen_auths = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
      let srv_auths = std::sync::Arc::clone(&seen_auths);
      let srv_spawner = spawner.clone();
      spawner.spawn_bg(async move {
        let (tcp, peer) = listener.accept().await.expect("accept h2 host");
        let stream = NetStream::plain(tcp, ConnectInfo::new(Some(peer)));
        let opts = Options::server().with_extended_connect(true);
        let mut server = ServerConnection::<N>::new(stream, &opts).expect("server new");
        let res = loop {
          match server.next_request().await {
            Ok(Some(exchange)) => {
              let srv_auths = std::sync::Arc::clone(&srv_auths);
              srv_spawner.spawn_bg(async move {
                let (req, responder) = exchange.into_parts();
                let seen_auth = req.head().authority().to_owned();
                srv_auths.lock().unwrap().push(seen_auth);
                if req.head().protocol() == Some("websocket") {
                  let mut ws = responder
                    .into_websocket::<N::Runtime>(AcceptOptions::new())
                    .await
                    .expect("h2 into_websocket");
                  if let Some(Ok(Message::Text(msg))) = ws.next().await {
                    ws.send_text(&format!("h2ws:{msg}")).await.expect("ws echo");
                  }
                  let _ = ws.next().await;
                } else {
                  let mut tunnel = responder
                    .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
                    .await
                    .expect("h2 upgrade");
                  let mut buf = [0u8; 64];
                  let n = futures_util::AsyncReadExt::read(&mut tunnel, &mut buf)
                    .await
                    .expect("tunnel read");
                  futures_util::AsyncWriteExt::write_all(&mut tunnel, &buf[..n])
                    .await
                    .expect("tunnel write");
                  futures_util::AsyncWriteExt::close(&mut tunnel)
                    .await
                    .expect("tunnel close");
                }
              });
            }
            Ok(None) => break Ok(()),
            Err(err) => break Err(err),
          }
        };
        let _ = srv_done_tx.send(res);
      });

      let stream = connect_plain::<N>(addr).await;
      let (conn, driver) =
        ClientConnection::new::<N>(stream, &Options::client()).expect("client new");
      let (drv_done_tx, drv_done_rx) =
        tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
      spawner.spawn_bg(async move {
        let _ = drv_done_tx.send(driver.await);
      });

      // 2a. `connect_websocket("wss://<authority>/ws", ..)`.
      let uri = format!("wss://{authority}/ws");
      let (mut ws, _head) = conn
        .connect_websocket::<N::Runtime>(&uri, ClientOptions::new())
        .await
        .expect("connect_websocket");
      ws.send_text("hello").await.expect("ws send");
      let Some(Ok(Message::Text(reply))) = ws.next().await else {
        panic!("expected h2 ws text reply");
      };
      assert_eq!(reply, "h2ws:hello");
      let _ = ws.close(CloseCode::Normal, "").await;
      drop(ws);

      // 2b. `open_tunnel` for the dialled address carrying `host: <authority>`.
      let req = Request::get(&format!("https://127.0.0.1:{}/tun", addr.port()))
        .unwrap()
        .with_upgrade("custom-proto")
        .unwrap()
        .with_field("host", authority)
        .unwrap();
      let Switch::Switched(_head, mut tunnel) = conn.open_tunnel(req).await.expect("open_tunnel")
      else {
        panic!("expected Switched");
      };
      futures_util::AsyncWriteExt::write_all(&mut tunnel, b"hi-host")
        .await
        .expect("write tunnel");
      futures_util::AsyncWriteExt::close(&mut tunnel)
        .await
        .expect("close tunnel");
      let mut got = Vec::new();
      futures_util::AsyncReadExt::read_to_end(&mut tunnel, &mut got)
        .await
        .expect("read tunnel");
      assert_eq!(got, b"hi-host");
      drop(tunnel);

      // 2c. `host` in `extra_headers` is refused over HTTP/2 before sending.
      let err = conn
        .connect_websocket::<N::Runtime>(
          &uri,
          ClientOptions::new().with_extra_header("Host", authority),
        )
        .await
        .expect_err("Host in extra_headers must be refused over HTTP/2");
      assert_eq!(err.error().kind(), fulmar_proto::ErrorKind::InvalidMessage);

      conn.shutdown();
      drop(conn);
      assert!(drv_done_rx.await.expect("driver").is_ok());
      assert!(srv_done_rx.await.expect("server").is_ok());

      let auths = seen_auths.lock().unwrap();
      assert_eq!(auths.len(), 2, "expected two H2 authorities");
      assert_eq!(auths[0], authority);
      assert_eq!(auths[1], authority);
    }
  }
}

/// Runs `websocket_both_roles` over loopback on runtime `N` (`tokio` or `smol`).
#[cfg(feature = "websocket")]
pub async fn run_websocket_both_roles_loopback<N, S>(spawner: S)
where
  N: agnostic_net::Net,
  S: TaskSpawner,
{
  use agnostic_net::TcpListener as _;
  use fulmar_h2::{ServerConnection, Switch};
  use fulmar_reactor::{AcceptOptions, ClientOptions, CloseCode, Message};

  let listener = <N::TcpListener>::bind("127.0.0.1:0")
    .await
    .expect("bind ws both roles");
  let addr = listener.local_addr().expect("local_addr");

  let (srv_done_tx, srv_done_rx) =
    tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
  let srv_spawner = spawner.clone();
  spawner.spawn_bg(async move {
    let (tcp, peer) = listener.accept().await.expect("accept ws both roles");
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(peer)));
    let opts = Options::server().with_extended_connect(true);
    let mut server = ServerConnection::<N>::new(stream, &opts).expect("server new");
    let res = loop {
      match server.next_request().await {
        Ok(Some(exchange)) => {
          srv_spawner.spawn_bg(async move {
            let (req, responder) = exchange.into_parts();
            let path = req.head().path_and_query().to_owned();
            if path == "/good-client-close" || path == "/good-server-close" {
              assert_eq!(
                req.head().fields().get("authorization"),
                Some(b"Bearer tok-42".as_slice())
              );
              assert_eq!(
                req.head().fields().get("x-client-extra"),
                Some(b"yes".as_slice())
              );
            }

            #[cfg_attr(not(feature = "deflate"), allow(unused_mut))]
            let mut accept_opts = AcceptOptions::new()
              .with_supported_subprotocols(["echo", "chat"])
              .with_extra_header("X-Server-Tag", "srv-7")
              .with_max_message_size(4 * 1024 * 1024);
            #[cfg(feature = "deflate")]
            {
              accept_opts =
                accept_opts.with_deflate(websocket_proto::negotiation::ServerDeflateConfig::new());
            }

            match responder.into_websocket::<N::Runtime>(accept_opts).await {
              Ok(mut ws) => {
                if path == "/good-client-close" {
                  // Echo a 1 MB binary message and a text message, then observe client close.
                  while let Some(item) = ws.next().await {
                    match item {
                      Ok(msg) => {
                        ws.send(msg).await.expect("server ws echo");
                      }
                      Err(_) => break,
                    }
                  }
                } else {
                  // Server initiates close after echoing one message.
                  if let Some(Ok(msg)) = ws.next().await {
                    ws.send(msg).await.expect("server ws echo before close");
                  }
                  let closed = ws
                    .close(CloseCode::Normal, "server-bye")
                    .await
                    .expect("server close");
                  assert_eq!(closed.code(), CloseCode::Normal);
                  assert!(closed.clean());
                }
              }
              Err(upgrade_err) => {
                let suggested = upgrade_err.suggested_response();
                assert_eq!(suggested.head().status(), StatusCode::BAD_REQUEST);
                if path == "/bad-version" {
                  assert_eq!(
                    suggested.head().fields().get("sec-websocket-version"),
                    Some(b"13".as_slice())
                  );
                } else {
                  assert!(
                    suggested
                      .head()
                      .fields()
                      .get("sec-websocket-version")
                      .is_none()
                  );
                }
                let responder = upgrade_err
                  .into_responder()
                  .expect("responder must come back on bad offer");
                responder
                  .respond(suggested)
                  .await
                  .expect("respond suggested");
              }
            }
          });
        }
        Ok(None) => break Ok(()),
        Err(err) => break Err(err),
      }
    };
    let _ = srv_done_tx.send(res);
  });

  let stream = connect_plain::<N>(addr).await;
  let (conn, driver) = ClientConnection::new::<N>(stream, &Options::client()).expect("client new");
  let (drv_done_tx, drv_done_rx) =
    tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
  spawner.spawn_bg(async move {
    let _ = drv_done_tx.send(driver.await);
  });

  let make_client_opts = || {
    #[cfg_attr(not(feature = "deflate"), allow(unused_mut))]
    let mut opts = ClientOptions::new()
      .with_subprotocols(["other", "echo"])
      .with_extra_header("Authorization", "Bearer tok-42")
      .with_extra_header("X-Client-Extra", "yes")
      .with_max_message_size(4 * 1024 * 1024);
    #[cfg(feature = "deflate")]
    {
      opts = opts.with_deflate(websocket_proto::negotiation::DeflateOffer::new());
    }
    opts
  };

  // 1. Subprotocol, deflate, mixed-case Authorization extra field, 1 MB binary message, client close.
  {
    let uri = format!("ws://localhost:{}/good-client-close", addr.port());
    let (mut ws, resp_head) = conn
      .connect_websocket::<N::Runtime>(&uri, make_client_opts())
      .await
      .expect("connect_websocket 1");
    assert_eq!(resp_head.status(), StatusCode::OK);
    assert_eq!(
      resp_head.fields().get("sec-websocket-protocol"),
      Some(b"echo".as_slice())
    );
    assert_eq!(
      resp_head.fields().get("x-server-tag"),
      Some(b"srv-7".as_slice())
    );
    #[cfg(feature = "deflate")]
    {
      let ext = resp_head
        .fields()
        .get("sec-websocket-extensions")
        .and_then(|v| std::str::from_utf8(v).ok())
        .unwrap_or("");
      assert!(
        ext.contains("permessage-deflate"),
        "expected deflate extension, got {ext:?}"
      );
    }

    // 1 MB message in pieces (sent as a 1 MB payload + multiple smaller chunks).
    let payload = pattern(77, 1024 * 1024);
    ws.send_binary(&payload).await.expect("send 1MB");
    let Some(Ok(Message::Binary(echoed))) = ws.next().await else {
      panic!("expected 1MB binary echo");
    };
    assert_eq!(echoed.as_ref(), payload.as_slice());

    for piece_idx in 0..8usize {
      let piece = pattern(100 + piece_idx, 128 * 1024);
      ws.send_binary(&piece).await.expect("send 128KB piece");
      let Some(Ok(Message::Binary(got))) = ws.next().await else {
        panic!("expected 128KB piece echo");
      };
      assert_eq!(got.as_ref(), piece.as_slice());
    }

    let closed = ws
      .close(CloseCode::Normal, "client-bye")
      .await
      .expect("client close");
    assert_eq!(closed.code(), CloseCode::Normal);
    assert!(closed.clean());
  }

  // 2. Server-initiated close.
  {
    let uri = format!("ws://localhost:{}/good-server-close", addr.port());
    let (mut ws, _resp_head) = conn
      .connect_websocket::<N::Runtime>(&uri, make_client_opts())
      .await
      .expect("connect_websocket 2");
    ws.send_text("trigger-close").await.expect("send text");
    let Some(Ok(Message::Text(got))) = ws.next().await else {
      panic!("expected echoed text");
    };
    assert_eq!(got, "trigger-close");
    assert!(ws.next().await.is_none(), "expected clean close EOF");
    let closed = ws.closed().expect("closed info");
    assert_eq!(closed.code(), CloseCode::Normal);
    assert!(closed.clean());
  }

  // 3. `suggested_response`: wrong version -> 400 + sec-websocket-version: 13.
  {
    let req = Request::get(&format!("http://localhost:{}/bad-version", addr.port()))
      .unwrap()
      .with_upgrade("websocket")
      .unwrap()
      .with_field("sec-websocket-version", "8")
      .unwrap();
    let Switch::Refused(resp) = conn.open_tunnel(req).await.expect("bad version") else {
      panic!("expected Refused for wrong version");
    };
    assert_eq!(resp.head().status(), StatusCode::BAD_REQUEST);
    assert_eq!(
      resp.head().fields().get("sec-websocket-version"),
      Some(b"13".as_slice())
    );
  }

  // 4. `suggested_response`: two origins -> 400 without sec-websocket-version.
  {
    let req = Request::get(&format!("http://localhost:{}/bad-origins", addr.port()))
      .unwrap()
      .with_upgrade("websocket")
      .unwrap()
      .with_field("sec-websocket-version", "13")
      .unwrap()
      .with_field("origin", "https://a.example")
      .unwrap()
      .with_field("origin", "https://b.example")
      .unwrap();
    let Switch::Refused(resp) = conn.open_tunnel(req).await.expect("bad origins") else {
      panic!("expected Refused for two origins");
    };
    assert_eq!(resp.head().status(), StatusCode::BAD_REQUEST);
    assert!(resp.head().fields().get("sec-websocket-version").is_none());
  }

  // 5. `suggested_response`: malformed subprotocol list -> 400 without sec-websocket-version.
  {
    let req = Request::get(&format!("http://localhost:{}/bad-list", addr.port()))
      .unwrap()
      .with_upgrade("websocket")
      .unwrap()
      .with_field("sec-websocket-version", "13")
      .unwrap()
      .with_field("sec-websocket-protocol", "bad proto, ,")
      .unwrap();
    let Switch::Refused(resp) = conn.open_tunnel(req).await.expect("bad list") else {
      panic!("expected Refused for malformed list");
    };
    assert_eq!(resp.head().status(), StatusCode::BAD_REQUEST);
    assert!(resp.head().fields().get("sec-websocket-version").is_none());
  }

  conn.shutdown();
  drop(conn);
  assert!(drv_done_rx.await.expect("driver").is_ok());
  assert!(srv_done_rx.await.expect("server").is_ok());
}

async fn hyper_read_once(
  io: &mut hyper::upgrade::Upgraded,
  dst: &mut [u8],
) -> std::io::Result<usize> {
  std::future::poll_fn(|cx| {
    let mut rb = hyper::rt::ReadBuf::new(dst);
    match hyper::rt::Read::poll_read(Pin::new(&mut *io), cx, rb.unfilled()) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
      Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
    }
  })
  .await
}

async fn hyper_write_all(io: &mut hyper::upgrade::Upgraded, mut src: &[u8]) -> std::io::Result<()> {
  while !src.is_empty() {
    let n =
      std::future::poll_fn(|cx| hyper::rt::Write::poll_write(Pin::new(&mut *io), cx, src)).await?;
    if n == 0 {
      return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
    }
    src = &src[n..];
  }
  std::future::poll_fn(|cx| hyper::rt::Write::poll_flush(Pin::new(&mut *io), cx)).await
}

async fn hyper_shutdown(io: &mut hyper::upgrade::Upgraded) -> std::io::Result<()> {
  std::future::poll_fn(|cx| hyper::rt::Write::poll_shutdown(Pin::new(&mut *io), cx)).await
}

async fn hyper_echo_upgraded(mut io: hyper::upgrade::Upgraded) {
  let mut buf = vec![0u8; 32 * 1024];
  loop {
    let n = hyper_read_once(&mut io, &mut buf)
      .await
      .expect("hyper upgraded read");
    if n == 0 {
      break;
    }
    hyper_write_all(&mut io, &buf[..n])
      .await
      .expect("hyper upgraded write");
  }
  hyper_shutdown(&mut io)
    .await
    .expect("hyper upgraded shutdown");
}

async fn hyper_drive_client_tunnel(mut io: hyper::upgrade::Upgraded, payload: Vec<u8>) {
  let mut pending_write = payload.as_slice();
  let mut write_closed = false;
  let mut read_buf = vec![0u8; 32 * 1024];
  let mut got = Vec::with_capacity(payload.len());
  let mut read_eof = false;

  std::future::poll_fn(|cx| {
    loop {
      let mut progressed = false;
      if !read_eof {
        let mut rb = hyper::rt::ReadBuf::new(&mut read_buf);
        match hyper::rt::Read::poll_read(Pin::new(&mut io), cx, rb.unfilled()) {
          Poll::Ready(Ok(())) => {
            let n = rb.filled().len();
            if n == 0 {
              read_eof = true;
            } else {
              got.extend_from_slice(&read_buf[..n]);
            }
            progressed = true;
          }
          Poll::Ready(Err(err)) => panic!("hyper client tunnel read failed: {err}"),
          Poll::Pending => {}
        }
      }
      if !write_closed {
        if !pending_write.is_empty() {
          match hyper::rt::Write::poll_write(Pin::new(&mut io), cx, pending_write) {
            Poll::Ready(Ok(0)) => panic!("hyper client tunnel write 0"),
            Poll::Ready(Ok(n)) => {
              pending_write = &pending_write[n..];
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("hyper client tunnel write failed: {err}"),
            Poll::Pending => {}
          }
        } else {
          match hyper::rt::Write::poll_shutdown(Pin::new(&mut io), cx) {
            Poll::Ready(Ok(())) => {
              write_closed = true;
              progressed = true;
            }
            Poll::Ready(Err(err)) => panic!("hyper client tunnel shutdown failed: {err}"),
            Poll::Pending => {}
          }
        }
      }
      if read_eof && write_closed {
        return Poll::Ready(());
      }
      if !progressed {
        return Poll::Pending;
      }
    }
  })
  .await;

  assert_eq!(got, payload);
}

/// Runs `against_hyper_tunnels` (Extended CONNECT and plain CONNECT, with `hyper` as server AND
/// `hyper` as client) over loopback TCP on runtime `N` (`tokio` or `smol`).
pub async fn run_against_hyper_tunnels<N, S>(spawner: S)
where
  N: agnostic_net::Net,
  S: TaskSpawner,
{
  use agnostic_net::TcpListener as _;
  use fulmar_h2::{ServerConnection, Switch};
  use fulmar_proto::Response;

  // Part A: `hyper` as server, our `ClientConnection` as client (Extended CONNECT + plain CONNECT).
  {
    let (addr_tx, addr_rx) = mpsc::channel();
    let server_thread = thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("hyper tunnel server rt");
      rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
          .await
          .expect("bind hyper tunnel server");
        let addr = listener.local_addr().expect("local_addr");
        addr_tx.send(addr).expect("send addr");
        let (stream, _) = listener.accept().await.expect("accept");
        let _ = stream.set_nodelay(true);
        let mut builder = http2::Builder::new(TokioExecutor::new());
        builder
          .enable_connect_protocol()
          .initial_connection_window_size(8 * 1024 * 1024)
          .initial_stream_window_size(2 * 1024 * 1024);
        let _ = builder
          .serve_connection(
            TokioIo::new(stream),
            service_fn(|req: HyperRequest<Incoming>| async move {
              if req.method() == hyper::Method::CONNECT {
                let on_upgrade = hyper::upgrade::on(req);
                tokio::spawn(async move {
                  let upgraded = on_upgrade.await.expect("hyper server upgrade");
                  hyper_echo_upgraded(upgraded).await;
                });
                Ok::<_, Infallible>(
                  HyperResponse::builder()
                    .status(HyperStatus::OK)
                    .body(FramesBody::from_chunks(Vec::new(), None))
                    .unwrap(),
                )
              } else {
                Ok::<_, Infallible>(
                  HyperResponse::builder()
                    .status(HyperStatus::NOT_FOUND)
                    .body(FramesBody::from_chunks(Vec::new(), None))
                    .unwrap(),
                )
              }
            }),
          )
          .await;
      });
    });

    let addr = addr_rx.recv().expect("recv hyper tunnel server addr");
    let stream = connect_plain::<N>(addr).await;
    let (conn, driver) =
      ClientConnection::new::<N>(stream, &Options::client()).expect("client new");
    let (drv_tx, drv_rx) = tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
    spawner.spawn_bg(async move {
      let _ = drv_tx.send(driver.await);
    });

    // Extended CONNECT to hyper server.
    let req = Request::get(&format!("http://localhost:{}/echo", addr.port()))
      .unwrap()
      .with_upgrade("echo")
      .unwrap();
    let Switch::Switched(head, tunnel) = conn
      .open_tunnel(req)
      .await
      .expect("open_tunnel against hyper")
    else {
      panic!("expected Switched from hyper");
    };
    assert_eq!(head.status(), StatusCode::OK);
    drive_tunnel_duplex(tunnel, 501, 256 * 1024, 501, 256 * 1024, 0x1234, true).await;

    // Plain CONNECT to hyper server.
    let (head2, tunnel2) = conn
      .connect_to("target.example:443", Fields::new())
      .await
      .expect("connect_to against hyper");
    assert_eq!(head2.status(), StatusCode::OK);
    drive_tunnel_duplex(tunnel2, 502, 256 * 1024, 502, 256 * 1024, 0x5678, true).await;

    conn.shutdown();
    drop(conn);
    assert!(drv_rx.await.expect("driver").is_ok());
    server_thread.join().expect("hyper server thread");
  }

  // Part B: our `ServerConnection` as server, `hyper` as client (Extended CONNECT + plain CONNECT).
  {
    let listener = <N::TcpListener>::bind("127.0.0.1:0")
      .await
      .expect("bind fulmar server for hyper tunnels");
    let addr = listener.local_addr().expect("local_addr");
    let (srv_done_tx, srv_done_rx) =
      tokio::sync::oneshot::channel::<Result<(), fulmar_proto::Error>>();
    let srv_spawner = spawner.clone();
    spawner.spawn_bg(async move {
      let (tcp, peer) = listener.accept().await.expect("accept hyper tunnel client");
      let stream = NetStream::plain(tcp, ConnectInfo::new(Some(peer)));
      let opts = Options::server().with_extended_connect(true);
      let mut server = ServerConnection::<N>::new(stream, &opts).expect("server new");
      let res = loop {
        match server.next_request().await {
          Ok(Some(exchange)) => {
            srv_spawner.spawn_bg(async move {
              let (req, responder) = exchange.into_parts();
              if req.head().method() == &Method::CONNECT {
                let tunnel = responder
                  .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
                  .await
                  .expect("server upgrade for hyper");
                echo_tunnel_random(tunnel, 0xCAFE).await;
              } else {
                responder
                  .respond(Response::new(StatusCode::OK).with_body("ready"))
                  .await
                  .expect("server ready respond");
              }
            });
          }
          Ok(None) => break Ok(()),
          Err(err) => break Err(err),
        }
      };
      let _ = srv_done_tx.send(res);
    });

    let (cli_done_tx, cli_done_rx) = tokio::sync::oneshot::channel::<()>();
    let client_thread = thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("hyper tunnel client rt");
      rt.block_on(async move {
        let tcp = tokio::net::TcpStream::connect(addr)
          .await
          .expect("connect to fulmar server");
        let _ = tcp.set_nodelay(true);
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder
          .initial_connection_window_size(8 * 1024 * 1024)
          .initial_stream_window_size(2 * 1024 * 1024);
        let (mut sender, conn) = builder
          .handshake(TokioIo::new(tcp))
          .await
          .expect("hyper h2 handshake");
        let conn_task = tokio::spawn(conn);

        // Warm-up GET so peer SETTINGS (with ENABLE_CONNECT_PROTOCOL) have arrived.
        sender.ready().await.expect("ready");
        let ping_req = HyperRequest::builder()
          .method(hyper::Method::GET)
          .uri(format!("http://localhost:{}/ready", addr.port()))
          .body(FramesBody::from_chunks(Vec::new(), None))
          .unwrap();
        let ping_resp = sender.send_request(ping_req).await.expect("warmup GET");
        assert_eq!(ping_resp.status(), HyperStatus::OK);
        let _ = ping_resp.into_body().collect().await.expect("warmup body");

        // 1. Extended CONNECT from hyper client (succeeds only once server advertised
        //    SETTINGS_ENABLE_CONNECT_PROTOCOL).
        sender.ready().await.expect("ready ext");
        let mut ext_req = HyperRequest::builder()
          .method(hyper::Method::CONNECT)
          .uri(format!("http://localhost:{}/ext-echo", addr.port()))
          .body(FramesBody::from_chunks(Vec::new(), None))
          .unwrap();
        ext_req
          .extensions_mut()
          .insert(hyper::ext::Protocol::from_static("echo"));
        let mut ext_resp = sender
          .send_request(ext_req)
          .await
          .expect("hyper ext CONNECT");
        assert_eq!(ext_resp.status(), HyperStatus::OK);
        let ext_up = hyper::upgrade::on(&mut ext_resp)
          .await
          .expect("hyper ext upgrade");
        hyper_drive_client_tunnel(ext_up, pattern(601, 256 * 1024)).await;

        // 2. Plain CONNECT from hyper client.
        sender.ready().await.expect("ready plain");
        let plain_req = HyperRequest::builder()
          .method(hyper::Method::CONNECT)
          .uri("target.example:443")
          .body(FramesBody::from_chunks(Vec::new(), None))
          .unwrap();
        let mut plain_resp = sender
          .send_request(plain_req)
          .await
          .expect("hyper plain CONNECT");
        assert_eq!(plain_resp.status(), HyperStatus::OK);
        let plain_up = hyper::upgrade::on(&mut plain_resp)
          .await
          .expect("hyper plain upgrade");
        hyper_drive_client_tunnel(plain_up, pattern(602, 256 * 1024)).await;

        drop(sender);
        let _ = conn_task.await;
      });
      let _ = cli_done_tx.send(());
    });

    cli_done_rx.await.expect("hyper client done");
    client_thread.join().expect("hyper client thread");
    assert!(srv_done_rx.await.expect("server done").is_ok());
  }
}
