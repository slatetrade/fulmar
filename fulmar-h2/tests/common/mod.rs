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
