//! Paused-clock and simulated-network HTTP/2 server front-door and `serve` tests.

use super::{
  Exchange, ServeOptions, ServerOptions,
  serve::{AcceptSource, Incoming, serve_with},
};
use fulmar_h2::proto::CLIENT_CONNECTION_PREFACE;
use fulmar_net::{AcceptorOptions, NetStream};
use fulmar_proto::{ConnectInfo, Response, StatusCode, Version};
use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use http_sim::{
  End, Plan,
  h2::{H2Client, PeerEvent, ScriptControl},
  link,
};
use std::{
  collections::{HashMap, VecDeque},
  future::{pending, poll_fn},
  io,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker},
  time::Duration,
};
use tokio::sync::oneshot;

type TokioNet = agnostic_net::tokio::Net;
type TokioTcp = <TokioNet as agnostic_net::Net>::TcpStream;

struct MockAcceptInner {
  items: VecDeque<io::Result<(Incoming<TokioNet>, SocketAddr)>>,
  delivered: usize,
  waker: Option<Waker>,
}

#[derive(Clone)]
struct MockAccept {
  inner: Arc<Mutex<MockAcceptInner>>,
}

impl MockAccept {
  fn new() -> Self {
    Self {
      inner: Arc::new(Mutex::new(MockAcceptInner {
        items: VecDeque::new(),
        delivered: 0,
        waker: None,
      })),
    }
  }

  fn push(&self, item: io::Result<(Incoming<TokioNet>, SocketAddr)>) {
    let waker = {
      let mut inner = self.inner.lock().unwrap();
      inner.items.push_back(item);
      inner.waker.take()
    };
    if let Some(waker) = waker {
      waker.wake();
    }
  }

  fn push_sim(&self, addr: SocketAddr, seed: u64) -> End {
    let (client, server) = link(seed, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(server, ConnectInfo::new(Some(addr)));
    self.push(Ok((Incoming::Boxed(stream), addr)));
    client
  }

  fn delivered(&self) -> usize {
    self.inner.lock().unwrap().delivered
  }
}

impl AcceptSource<TokioNet> for MockAccept {
  async fn accept_next(&mut self) -> io::Result<(Incoming<TokioNet>, SocketAddr)> {
    poll_fn(|cx| {
      let mut inner = self.inner.lock().unwrap();
      if let Some(item) = inner.items.pop_front() {
        inner.delivered += 1;
        return Poll::Ready(item);
      }
      inner.waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await
  }
}

async fn settle() {
  for _ in 0..64 {
    tokio::task::yield_now().await;
  }
}

fn try_read_now<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> Poll<io::Result<usize>> {
  let mut cx = Context::from_waker(Waker::noop());
  Pin::new(reader).poll_read(&mut cx, buf)
}

async fn write_all_and_flush<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) {
  writer.write_all(bytes).await.unwrap();
  writer.flush().await.unwrap();
}

async fn read_to_eof_str<R: AsyncRead + Unpin>(reader: &mut R) -> String {
  let mut out = Vec::new();
  let mut buf = [0u8; 4096];
  loop {
    match reader.read(&mut buf).await {
      Ok(0) | Err(_) => break,
      Ok(n) => out.extend_from_slice(&buf[..n]),
    }
  }
  String::from_utf8_lossy(&out).into_owned()
}

/// Builds a single raw HTTP/2 packet containing the 24-byte preface, initial SETTINGS, and one
/// GET request on stream 1 so tests can split or deliver it in exact octet patterns.
fn build_h2_get_bytes(path: &str) -> Vec<u8> {
  use fulmar_h2::proto::{Client, Connection, Error as H2Error, HeaderField, Headers, Limits};
  let mut conn = Connection::<Client>::new(Limits::for_client());
  conn.start().unwrap();
  struct StaticHeaders<'a>(&'a str);
  impl Headers for StaticHeaders<'_> {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), H2Error> {
      f(HeaderField::new(b":method", b"GET"));
      f(HeaderField::new(b":scheme", b"http"));
      f(HeaderField::new(b":authority", b"localhost"));
      f(HeaderField::new(b":path", self.0.as_bytes()));
      Ok(())
    }
  }
  let _sid = conn.send_request(&StaticHeaders(path), true).unwrap();
  let mut out = Vec::new();
  while let Some(tx) = conn.poll_transmit() {
    let bytes = tx.bytes().to_vec();
    out.extend_from_slice(&bytes);
    let _ = conn.consume_transmit(bytes.len());
  }
  out
}

/// Sends one HTTP/2 GET over a plain simulated stream and reads its status and body using `H2Client`.
async fn h2_simple_get(end: End, path: &str) -> (String, Vec<u8>) {
  let mut client = H2Client::new(end);
  let sid = client
    .send_request("GET", "http", "localhost", path, &[], Vec::new(), None)
    .unwrap();
  client
    .run_script(|peer, ev| match ev {
      PeerEvent::StreamEnded(id) if id == sid => ScriptControl::Stop,
      PeerEvent::Reset { stream_id, .. } if stream_id == sid => ScriptControl::Stop,
      PeerEvent::Eof | PeerEvent::ConnError(_) => ScriptControl::Stop,
      _ => {
        let _ = peer;
        ScriptControl::Continue
      }
    })
    .await;
  let st = client.stream(sid).expect("stream response received");
  (st.status().unwrap_or("").to_owned(), st.data.clone())
}

#[tokio::test(start_paused = true)]
async fn the_first_bytes() {
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
  let full_h2_packet = build_h2_get_bytes("/hello");
  assert!(full_h2_packet.starts_with(CLIENT_CONNECTION_PREFACE));

  // 1. Preface cut at every octet k in 1..24 (two writes) -> Version::H2, request answered.
  for cut in 1..CLIENT_CONNECTION_PREFACE.len() {
    let (mut c, s) = link(100 + cut as u64, Plan::new());
    let opts = options.clone();
    let srv = tokio::spawn(async move {
      let mut conn = opts
        .accept_boxed(NetStream::<TokioTcp>::boxed(s, ConnectInfo::new(None)))
        .await
        .unwrap();
      assert_eq!(conn.version(), Version::H2, "cut={cut}");
      let ex = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex.request().head().path(), "/hello");
      let (_req, resp) = ex.into_parts();
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body("h2-ok"))
        .await;
      conn.shutdown();
      while conn.next_request().await.unwrap().is_some() {}
    });

    write_all_and_flush(&mut c, &full_h2_packet[..cut]).await;
    settle().await;
    write_all_and_flush(&mut c, &full_h2_packet[cut..]).await;
    // Read response bytes until server closes after shutdown.
    let mut reply = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
      match c.read(&mut tmp).await {
        Ok(0) | Err(_) => break,
        Ok(n) => {
          reply.extend_from_slice(&tmp[..n]);
          if reply.windows(5).any(|w| w == b"h2-ok") {
            break;
          }
        }
      }
    }
    assert!(
      reply.windows(5).any(|w| w == b"h2-ok"),
      "cut={cut}: missing h2-ok in reply"
    );
    drop(c);
    srv.await.unwrap();
  }

  // 2. Preface delivered octet by octet -> Version::H2, nothing lost.
  {
    let (mut c, s) = link(200, Plan::new());
    let opts = options.clone();
    let srv = tokio::spawn(async move {
      let mut conn = opts
        .accept_boxed(NetStream::<TokioTcp>::boxed(s, ConnectInfo::new(None)))
        .await
        .unwrap();
      assert_eq!(conn.version(), Version::H2);
      let ex = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex.request().head().path(), "/hello");
      let (_req, resp) = ex.into_parts();
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body("bytewise-h2"))
        .await;
      conn.shutdown();
      while conn.next_request().await.unwrap().is_some() {}
    });

    for &b in &full_h2_packet[..CLIENT_CONNECTION_PREFACE.len()] {
      write_all_and_flush(&mut c, &[b]).await;
      settle().await;
    }
    write_all_and_flush(&mut c, &full_h2_packet[CLIENT_CONNECTION_PREFACE.len()..]).await;
    let mut reply = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
      match c.read(&mut tmp).await {
        Ok(0) | Err(_) => break,
        Ok(n) => {
          reply.extend_from_slice(&tmp[..n]);
          if reply.windows(11).any(|w| w == b"bytewise-h2") {
            break;
          }
        }
      }
    }
    assert!(reply.windows(11).any(|w| w == b"bytewise-h2"));
    drop(c);
    srv.await.unwrap();
  }

  // 3. Preface + SETTINGS + request in the SAME packet before `accept` is polled -> nothing lost.
  {
    let (mut c, s) = link(201, Plan::new());
    write_all_and_flush(&mut c, &full_h2_packet).await;

    let opts = options.clone();
    let srv = tokio::spawn(async move {
      let mut conn = opts
        .accept_boxed(NetStream::<TokioTcp>::boxed(s, ConnectInfo::new(None)))
        .await
        .unwrap();
      assert_eq!(conn.version(), Version::H2);
      let ex = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex.request().head().path(), "/hello");
      let (_req, resp) = ex.into_parts();
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body("same-pkt"))
        .await;
      conn.shutdown();
      while conn.next_request().await.unwrap().is_some() {}
    });

    let mut reply = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
      match c.read(&mut tmp).await {
        Ok(0) | Err(_) => break,
        Ok(n) => {
          reply.extend_from_slice(&tmp[..n]);
          if reply.windows(8).any(|w| w == b"same-pkt") {
            break;
          }
        }
      }
    }
    assert!(reply.windows(8).any(|w| w == b"same-pkt"));
    drop(c);
    srv.await.unwrap();
  }

  // 4. Every HTTP method in use + `PROPFIND`, delivered octet by octet -> Version::Http11, exact
  //    method and path intact (proving `P`, `PR`, etc. are never consumed or misclassified).
  let methods = [
    "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "PROPFIND",
  ];
  for (idx, method) in methods.iter().enumerate() {
    let (mut c, s) = link(300 + idx as u64, Plan::new());
    let opts = options.clone();
    let expected_method = (*method).to_owned();
    let srv = tokio::spawn(async move {
      let mut conn = opts
        .accept_boxed(NetStream::<TokioTcp>::boxed(s, ConnectInfo::new(None)))
        .await
        .unwrap();
      assert_eq!(conn.version(), Version::Http11, "method={expected_method}");
      let ex = conn.next_request().await.unwrap().unwrap();
      assert_eq!(ex.request().head().method().as_str(), expected_method);
      assert_eq!(ex.request().head().path(), "/m");
      let (_req, resp) = ex.into_parts();
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body("h1-ok"))
        .await;
      assert!(conn.next_request().await.unwrap().is_none());
    });

    let raw = format!("{method} /m HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    for &b in raw.as_bytes() {
      write_all_and_flush(&mut c, &[b]).await;
      settle().await;
    }
    let resp = read_to_eof_str(&mut c).await;
    assert!(
      resp.starts_with("HTTP/1.1 200 OK\r\n"),
      "method={method}: {resp}"
    );
    srv.await.unwrap();
  }

  // 5. `PRI * HTTP/1.1`: matches preface through byte 13 (`PRI * HTTP/1`), then diverges -> H1.
  {
    let (mut c, s) = link(400, Plan::new());
    let opts = options.clone();
    let srv = tokio::spawn(async move {
      let mut conn = opts
        .accept_boxed(NetStream::<TokioTcp>::boxed(s, ConnectInfo::new(None)))
        .await
        .unwrap();
      assert_eq!(conn.version(), Version::Http11);
      // Depending on asterisk-form rules, H1 either yields the request or answers 400.
      if let Ok(Some(ex)) = conn.next_request().await {
        assert_eq!(ex.request().head().method().as_str(), "PRI");
        let (_req, resp) = ex.into_parts();
        let _ = resp.respond(Response::new(StatusCode::OK)).await;
      }
      while let Ok(Some(_)) = conn.next_request().await {}
    });

    let raw = b"PRI * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    for &b in raw {
      write_all_and_flush(&mut c, &[b]).await;
      settle().await;
    }
    let resp = read_to_eof_str(&mut c).await;
    assert!(
      resp.starts_with("HTTP/1.1 200 ") || resp.starts_with("HTTP/1.1 400 "),
      "unexpected PRI * HTTP/1.1 reply: {resp:?}"
    );
    srv.await.unwrap();
  }

  // 6. EOF after every octet 0..24 of the preface -> handed cleanly to HTTP/1.1 without hang.
  for cut in 0..CLIENT_CONNECTION_PREFACE.len() {
    let (mut c, s) = link(500 + cut as u64, Plan::new());
    let opts = options.clone();
    let srv = tokio::spawn(async move {
      let mut conn = opts
        .accept_boxed(NetStream::<TokioTcp>::boxed(s, ConnectInfo::new(None)))
        .await
        .unwrap();
      assert_eq!(conn.version(), Version::Http11, "eof cut={cut}");
      let _ = conn.next_request().await;
    });

    if cut > 0 {
      write_all_and_flush(&mut c, &CLIENT_CONNECTION_PREFACE[..cut]).await;
    }
    c.close().await.unwrap();
    let _ = read_to_eof_str(&mut c).await;
    srv.await.unwrap();
  }
}

#[tokio::test(start_paused = true)]
async fn a_client_that_says_nothing() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42001);

  // 1. 0 bytes, 1 byte (`P`), and 3 bytes (`PRI`): each closes at exact `request_head` (30,000 ms),
  //    frees its connection place, and lets the next client through.
  for (idx, prefix) in [b"".as_slice(), b"P".as_slice(), b"PRI".as_slice()]
    .into_iter()
    .enumerate()
  {
    let mock = MockAccept::new();
    let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap())
      .with_max_connections(1);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(serve_with(
      mock.clone(),
      options,
      |exchange: Exchange<TokioNet>| async move {
        let (_req, resp) = exchange.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await;
      },
      async move {
        let _ = stop_rx.await;
      },
    ));

    let mut silent = mock.push_sim(addr, 600 + idx as u64);
    let next_client = mock.push_sim(addr, 700 + idx as u64);
    settle().await;
    assert_eq!(mock.delivered(), 1);

    if !prefix.is_empty() {
      write_all_and_flush(&mut silent, prefix).await;
      settle().await;
    }

    let mut buf = [0u8; 64];
    tokio::time::advance(Duration::from_millis(29_999)).await;
    settle().await;
    assert!(
      try_read_now(&mut silent, &mut buf).is_pending(),
      "prefix={prefix:?} must stay open at 29,999 ms"
    );
    assert_eq!(mock.delivered(), 1);

    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    assert!(
      matches!(
        try_read_now(&mut silent, &mut buf),
        Poll::Ready(Ok(0)) | Poll::Ready(Err(_))
      ),
      "prefix={prefix:?} must close at 30,000 ms"
    );
    assert_eq!(mock.delivered(), 2, "place must be free at 30,000 ms");

    let (status, body) = h2_simple_get(next_client, "/after").await;
    assert_eq!(status, "200");
    assert_eq!(body, b"ok");

    let _ = stop_tx.send(());
    assert_eq!(srv.await.unwrap(), 0);
  }

  // 2. While one client sits silent with `PRI`, others are served immediately on another place.
  {
    let mock = MockAccept::new();
    let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap())
      .with_max_connections(2);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(serve_with(
      mock.clone(),
      options,
      |exchange: Exchange<TokioNet>| async move {
        let (_req, resp) = exchange.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("served"))
          .await;
      },
      async move {
        let _ = stop_rx.await;
      },
    ));

    let mut silent = mock.push_sim(addr, 801);
    let h2_other = mock.push_sim(addr, 802);
    settle().await;
    write_all_and_flush(&mut silent, b"PRI").await;
    settle().await;

    let t0 = tokio::time::Instant::now();
    let (status, body) = h2_simple_get(h2_other, "/fast").await;
    assert_eq!(status, "200");
    assert_eq!(body, b"served");
    assert_eq!(
      tokio::time::Instant::now().duration_since(t0),
      Duration::ZERO
    );

    let _ = stop_tx.send(());
    settle().await;
    // Stopping while silent is still mid-preface closes silent immediately and returns 0.
    assert_eq!(srv.await.unwrap(), 0);
  }
}

#[tokio::test(start_paused = true)]
async fn without_prior_knowledge() {
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
    .unwrap()
    .with_h2_prior_knowledge(false);
  assert!(!options.h2_prior_knowledge());

  let (mut c, s) = link(900, Plan::new());
  let srv = tokio::spawn(async move {
    let mut conn = options
      .accept_boxed(NetStream::<TokioTcp>::boxed(s, ConnectInfo::new(None)))
      .await
      .unwrap();
    assert_eq!(conn.version(), Version::Http11);
    let err = conn.next_request().await.unwrap_err();
    assert_eq!(err.kind(), fulmar_proto::ErrorKind::Protocol);
    assert!(conn.next_request().await.unwrap().is_none());
  });

  write_all_and_flush(&mut c, CLIENT_CONNECTION_PREFACE).await;
  let resp = read_to_eof_str(&mut c).await;
  assert!(resp.starts_with("HTTP/1.1 505 "), "got: {resp:?}");
  assert!(resp.to_ascii_lowercase().contains("connection: close"));
  srv.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn serve_runs_handlers_side_by_side() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42002);
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let handler = |exchange: Exchange<TokioNet>| async move {
    let (req, resp) = exchange.into_parts();
    let path = req.head().path().to_owned();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _ = resp
      .respond(Response::new(StatusCode::OK).with_body(path))
      .await;
  };

  let srv = tokio::spawn(serve_with(mock.clone(), options, handler, async move {
    let _ = stop_rx.await;
  }));

  let client_end = mock.push_sim(addr, 1001);
  let mut h2 = H2Client::new(client_end);
  let t0 = tokio::time::Instant::now();
  let mut expected = HashMap::new();
  for i in 0..50usize {
    let path = format!("/item/{i}");
    let sid = h2
      .send_request("GET", "http", "localhost", &path, &[], Vec::new(), None)
      .unwrap();
    expected.insert(sid, path);
  }
  h2.flush().await.unwrap();

  let mut finished = 0usize;
  while finished < 50 {
    let events = h2.next_events().await;
    assert!(
      !events.is_empty(),
      "unexpected EOF after {finished}/50 responses"
    );
    for ev in events {
      if let PeerEvent::StreamEnded(sid) = ev
        && expected.contains_key(&sid)
      {
        finished += 1;
      }
    }
  }
  let elapsed = tokio::time::Instant::now().duration_since(t0);
  assert!(
    elapsed < Duration::from_secs(2),
    "50 concurrent handlers took {elapsed:?} instead of ~1 s"
  );
  assert!(
    elapsed >= Duration::from_secs(1),
    "handlers must have waited 1 s, elapsed={elapsed:?}"
  );

  for (sid, path) in expected {
    let st = h2.stream(sid).unwrap();
    assert_eq!(st.status(), Some("200"));
    assert_eq!(st.data, path.as_bytes());
  }

  drop(h2);
  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn drain_ends_the_handlers_too() {
  struct DropCounter(Arc<AtomicUsize>);
  impl Drop for DropCounter {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42003);
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let entered = Arc::new(AtomicUsize::new(0));
  let dropped = Arc::new(AtomicUsize::new(0));
  let entered_h = Arc::clone(&entered);
  let dropped_h = Arc::clone(&dropped);

  let handler = move |exchange: Exchange<TokioNet>| {
    let entered = Arc::clone(&entered_h);
    let dropped = Arc::clone(&dropped_h);
    async move {
      let _drop_guard = DropCounter(dropped);
      let (_req, _resp) = exchange.into_parts();
      entered.fetch_add(1, Ordering::SeqCst);
      pending::<()>().await;
    }
  };

  let srv = tokio::spawn(serve_with(mock.clone(), options, handler, async move {
    let _ = stop_rx.await;
  }));

  let client_end = mock.push_sim(addr, 1101);
  let mut h2 = H2Client::new(client_end);
  for i in 0..10usize {
    let _ = h2
      .send_request(
        "GET",
        "http",
        "localhost",
        &format!("/hang/{i}"),
        &[],
        Vec::new(),
        None,
      )
      .unwrap();
  }
  h2.flush().await.unwrap();
  settle().await;
  assert_eq!(entered.load(Ordering::SeqCst), 10);

  let _ = stop_tx.send(());
  settle().await;

  tokio::time::advance(Duration::from_millis(29_999)).await;
  settle().await;
  assert!(!srv.is_finished(), "serve must not cut before drain ends");
  assert_eq!(dropped.load(Ordering::SeqCst), 0);

  tokio::time::advance(Duration::from_millis(1)).await;
  settle().await;
  assert_eq!(srv.await.unwrap(), 1);
  assert_eq!(
    dropped.load(Ordering::SeqCst),
    10,
    "all 10 stuck handlers must be dropped when drain ends"
  );
  drop(h2);
}

#[tokio::test(start_paused = true)]
async fn a_panic_ends_one_stream() {
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42004);
  let mock = MockAccept::new();
  let options = ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap());
  let (stop_tx, stop_rx) = oneshot::channel::<()>();

  let handler = |exchange: Exchange<TokioNet>| async move {
    let (req, resp) = exchange.into_parts();
    if req.head().path() == "/item/25" {
      panic!("intentional stream panic");
    }
    let path = req.head().path().to_owned();
    let _ = resp
      .respond(Response::new(StatusCode::OK).with_body(path))
      .await;
  };

  let srv = tokio::spawn(serve_with(mock.clone(), options, handler, async move {
    let _ = stop_rx.await;
  }));

  let client_end = mock.push_sim(addr, 1201);
  let mut h2 = H2Client::new(client_end);
  let mut sids = Vec::with_capacity(50);
  for i in 0..50usize {
    let path = format!("/item/{i}");
    let sid = h2
      .send_request("GET", "http", "localhost", &path, &[], Vec::new(), None)
      .unwrap();
    sids.push((i, sid, path));
  }
  h2.flush().await.unwrap();

  let mut done = 0usize;
  while done < 50 {
    let events = h2.next_events().await;
    assert!(!events.is_empty(), "unexpected EOF after {done}/50 streams");
    for ev in events {
      if matches!(ev, PeerEvent::StreamEnded(_)) {
        done += 1;
      }
    }
  }

  for (i, sid, path) in sids {
    let st = h2.stream(sid).unwrap();
    if i == 25 {
      assert_eq!(st.status(), Some("500"), "panicking stream must answer 500");
    } else {
      assert_eq!(st.status(), Some("200"), "neighbour {i} must answer 200");
      assert_eq!(st.data, path.as_bytes());
    }
  }

  // Connection stays alive after the single-stream panic.
  let sid_after = h2
    .send_request("GET", "http", "localhost", "/after", &[], Vec::new(), None)
    .unwrap();
  h2.flush().await.unwrap();
  loop {
    let events = h2.next_events().await;
    assert!(!events.is_empty(), "unexpected EOF waiting for /after");
    if events
      .into_iter()
      .any(|ev| matches!(ev, PeerEvent::StreamEnded(id) if id == sid_after))
    {
      break;
    }
  }
  assert_eq!(h2.stream(sid_after).unwrap().status(), Some("200"));
  assert_eq!(h2.stream(sid_after).unwrap().data, b"/after");

  drop(h2);
  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn plain_h1_after_preface_sniff_keeps_accept_request_head_deadline() {
  use fulmar_proto::{ErrorKind, Phase, Timeouts};

  let (mut client_end, server_end) = link(1251, Plan::new());
  let opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
    .unwrap()
    .with_timeouts(Timeouts::server().with_request_head(Some(Duration::from_secs(30))));

  let t0 = tokio::time::Instant::now();
  let srv = tokio::spawn(async move {
    let mut conn = opts
      .accept_boxed(NetStream::<TokioTcp>::boxed(
        server_end,
        ConnectInfo::new(None),
      ))
      .await
      .expect("accept falls back to HTTP/1.1");
    assert_eq!(conn.version(), Version::Http11);
    conn.next_request().await
  });

  tokio::task::yield_now().await;
  tokio::time::advance(Duration::from_secs(29)).await;
  client_end.write_all(b"G").await.unwrap();
  client_end.flush().await.unwrap();

  let mut buf = [0u8; 512];
  let n = client_end.read(&mut buf).await.unwrap();
  let reply = String::from_utf8_lossy(&buf[..n]);
  assert!(
    reply.starts_with("HTTP/1.1 408 "),
    "expected 408 Request Timeout at accept + request_head, got {reply:?}"
  );
  assert_eq!(t0.elapsed(), Duration::from_secs(30));
  drop(client_end);

  let err = srv
    .await
    .unwrap()
    .expect_err("incomplete HTTP/1.1 head must time out at accept + request_head");
  assert_eq!(err.kind(), ErrorKind::Timeout(Phase::RequestHead));
  assert_eq!(t0.elapsed(), Duration::from_secs(30));
}

#[tokio::test(start_paused = true)]
async fn with_limits_clamps_extreme_head_and_field_limits_for_h2() {
  use fulmar_proto::Limits;

  let cases = [
    Limits::server().with_max_fields(usize::MAX),
    Limits::server().with_max_head_bytes(usize::MAX),
    Limits::server()
      .with_max_head_bytes(usize::MAX)
      .with_max_fields(usize::MAX),
  ];
  for limits in cases {
    let opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
      .unwrap()
      .with_limits(limits);
    assert!(
      opts.h2().check().is_ok(),
      "ServerOptions::with_limits must keep h2 options valid for {limits:?}"
    );
    let opts = opts.with_h2(fulmar_h2::Options::server()).unwrap();
    assert!(opts.h2().check().is_ok());
  }

  let opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
    .unwrap()
    .with_limits(Limits::server().with_max_fields(usize::MAX));
  let (client_end, server_end) = link(1252, Plan::new());
  let srv = tokio::spawn(async move {
    let mut conn = opts
      .accept_boxed(NetStream::<TokioTcp>::boxed(
        server_end,
        ConnectInfo::new(None),
      ))
      .await
      .expect("accept HTTP/2 with clamped limits");
    assert_eq!(conn.version(), Version::H2);
    let ex = conn.next_request().await.unwrap().unwrap();
    let (_req, resp) = ex.into_parts();
    conn
      .drive_with(resp.respond(Response::new(StatusCode::OK).with_body("ok")))
      .await
      .unwrap();
    conn.shutdown();
    while conn.next_request().await.unwrap().is_some() {}
  });

  let mut h2 = H2Client::new(client_end);
  let sid = h2
    .send_request("GET", "http", "localhost", "/ok", &[], Vec::new(), None)
    .unwrap();
  h2.flush().await.unwrap();
  loop {
    let events = h2.next_events().await;
    assert!(!events.is_empty(), "unexpected EOF waiting for /ok");
    if events
      .into_iter()
      .any(|ev| matches!(ev, PeerEvent::StreamEnded(id) if id == sid))
    {
      break;
    }
  }
  assert_eq!(h2.stream(sid).unwrap().status(), Some("200"));
  assert_eq!(h2.stream(sid).unwrap().data, b"ok");
  drop(h2);
  srv.await.unwrap();
}

#[test]
fn h2_responder_stays_compact() {
  assert!(
    std::mem::size_of::<super::Responder<TokioNet>>() <= 96,
    "Responder<TokioNet> grew unexpectedly: {} bytes",
    std::mem::size_of::<super::Responder<TokioNet>>()
  );
}

#[tokio::test(start_paused = true)]
async fn serve_caps_concurrent_h2_handlers_and_handles_peer_reset() {
  use fulmar_h2::{ClientConnection, Options as H2Options, proto::H2Error};
  use fulmar_proto::Request;

  struct Gate(Mutex<(bool, Vec<Waker>)>);
  impl Gate {
    fn new() -> Arc<Self> {
      Arc::new(Self(Mutex::new((false, Vec::new()))))
    }
    fn open(&self) {
      let wakers = {
        let mut g = self.0.lock().unwrap();
        g.0 = true;
        std::mem::take(&mut g.1)
      };
      for w in wakers {
        w.wake();
      }
    }
    async fn wait(&self) {
      poll_fn(|cx| {
        let mut g = self.0.lock().unwrap();
        if g.0 {
          Poll::Ready(())
        } else {
          g.1.push(cx.waker().clone());
          Poll::Pending
        }
      })
      .await;
    }
  }

  const LIMIT: u32 = 4;
  const TOTAL: usize = (LIMIT as usize) * 10;

  // Part A: handler answers immediately then waits on a gate; 10 * limit requests over one H2
  // connection must never exceed `limit` concurrent handlers and must all be answered once open.
  {
    let accept = MockAccept::new();
    let client_end = accept.push_sim(SocketAddr::from((Ipv4Addr::LOCALHOST, 40_001)), 8_101);
    let opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
      .unwrap()
      .with_h2(H2Options::server().with_max_concurrent_streams(LIMIT))
      .unwrap();

    let running = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let gate = Gate::new();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();

    let running_h = Arc::clone(&running);
    let peak_h = Arc::clone(&peak);
    let gate_h = Arc::clone(&gate);
    let srv = tokio::spawn(async move {
      serve_with(
        accept,
        ServeOptions::new(opts),
        move |exchange: Exchange<TokioNet>| {
          let running = Arc::clone(&running_h);
          let peak = Arc::clone(&peak_h);
          let gate = Arc::clone(&gate_h);
          async move {
            let (req, responder) = exchange.into_parts();
            if req.head().path() == "/warmup" {
              let _ = responder
                .respond(Response::new(StatusCode::OK).with_body("warm"))
                .await;
              return;
            }
            let cur = running.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(cur, Ordering::SeqCst);
            let _ = responder
              .respond(Response::new(StatusCode::OK).with_body("ok"))
              .await;
            gate.wait().await;
            running.fetch_sub(1, Ordering::SeqCst);
          }
        },
        async move {
          let _ = stop_rx.await;
        },
      )
      .await
    });

    let c_stream = NetStream::<TokioTcp>::boxed(client_end, ConnectInfo::new(None));
    let (cli, drv) = ClientConnection::new::<TokioNet>(c_stream, &H2Options::client()).unwrap();
    let drv_task = tokio::spawn(drv);

    // Warm up once so the client receives the server's initial SETTINGS (MAX_CONCURRENT_STREAMS)
    // before sending the burst of `TOTAL` requests.
    let warm = cli
      .send_request(Request::get("http://localhost/warmup").unwrap())
      .await
      .unwrap();
    assert_eq!(warm.status(), StatusCode::OK);
    assert_eq!(warm.into_body().collect(64).await.unwrap(), b"warm");

    let mut req_tasks = Vec::with_capacity(TOTAL);
    for i in 0..TOTAL {
      let cli = cli.clone();
      req_tasks.push(tokio::spawn(async move {
        let resp = cli
          .send_request(Request::get(&format!("http://localhost/req-{i}")).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
      }));
    }

    for _ in 0..200 {
      if running.load(Ordering::SeqCst) >= LIMIT as usize {
        break;
      }
      tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    settle().await;

    let observed_peak = peak.load(Ordering::SeqCst);
    assert_eq!(running.load(Ordering::SeqCst), LIMIT as usize);
    assert!(
      observed_peak <= LIMIT as usize,
      "peak concurrent H2 handlers ({observed_peak}) exceeded stream limit ({LIMIT})"
    );

    gate.open();
    for task in req_tasks {
      task.await.unwrap();
    }
    assert!(
      peak.load(Ordering::SeqCst) <= LIMIT as usize,
      "peak concurrent H2 handlers ({}) exceeded stream limit ({LIMIT})",
      peak.load(Ordering::SeqCst)
    );

    cli.shutdown();
    drop(cli);
    drv_task.await.unwrap().unwrap();
    let _ = stop_tx.send(());
    assert_eq!(srv.await.unwrap(), 0);
  }

  // Part B: peer resets streams while handlers are still running -> handlers stay capped at
  // `limit`, and streams beyond the connection's concurrency cap are refused.
  {
    let accept = MockAccept::new();
    let client_end = accept.push_sim(SocketAddr::from((Ipv4Addr::LOCALHOST, 40_002)), 8_102);
    let opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
      .unwrap()
      .with_h2(H2Options::server().with_max_concurrent_streams(LIMIT))
      .unwrap();

    let running = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let saw_closed = Arc::new(AtomicUsize::new(0));
    let gate = Gate::new();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();

    let running_h = Arc::clone(&running);
    let peak_h = Arc::clone(&peak);
    let saw_closed_h = Arc::clone(&saw_closed);
    let gate_h = Arc::clone(&gate);
    let srv = tokio::spawn(async move {
      serve_with(
        accept,
        ServeOptions::new(opts),
        move |exchange: Exchange<TokioNet>| {
          let running = Arc::clone(&running_h);
          let peak = Arc::clone(&peak_h);
          let saw_closed = Arc::clone(&saw_closed_h);
          let gate = Arc::clone(&gate_h);
          async move {
            let cur = running.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(cur, Ordering::SeqCst);
            let (req, mut responder) = exchange.into_parts();
            if req.head().path().starts_with("/reset-") {
              responder.peer_closed().await;
              drop(responder);
              drop(req);
              saw_closed.fetch_add(1, Ordering::SeqCst);
              gate.wait().await;
            } else {
              let _ = responder
                .respond(Response::new(StatusCode::OK).with_body("ok"))
                .await;
            }
            running.fetch_sub(1, Ordering::SeqCst);
          }
        },
        async move {
          let _ = stop_rx.await;
        },
      )
      .await
    });

    let mut h2 = H2Client::new(client_end);
    let mut reset_sids = Vec::new();
    for i in 0..LIMIT {
      let sid = h2
        .send_request(
          "GET",
          "http",
          "localhost",
          &format!("/reset-{i}"),
          &[],
          Vec::new(),
          None,
        )
        .unwrap();
      reset_sids.push(sid);
    }
    h2.flush().await.unwrap();
    for _ in 0..200 {
      if running.load(Ordering::SeqCst) == LIMIT as usize {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert_eq!(running.load(Ordering::SeqCst), LIMIT as usize);

    // Peer resets all `LIMIT` streams; handlers drop `Responder` and stay blocked on `gate`.
    for &sid in &reset_sids {
      h2.reset_stream(sid, H2Error::Cancel).unwrap();
    }
    h2.flush().await.unwrap();
    for _ in 0..200 {
      if saw_closed.load(Ordering::SeqCst) == LIMIT as usize {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert_eq!(saw_closed.load(Ordering::SeqCst), LIMIT as usize);

    // Now send `LIMIT` queued requests plus 1 extra stream beyond `max_concurrent_streams`.
    let mut queued_sids = Vec::new();
    for i in 0..LIMIT {
      let sid = h2
        .send_request(
          "GET",
          "http",
          "localhost",
          &format!("/ok-{i}"),
          &[],
          Vec::new(),
          None,
        )
        .unwrap();
      queued_sids.push(sid);
    }
    let extra_sid = h2
      .send_request(
        "GET",
        "http",
        "localhost",
        "/ok-extra",
        &[],
        Vec::new(),
        None,
      )
      .unwrap();
    h2.flush().await.unwrap();

    // Pump until the extra stream is refused while the first `LIMIT` handlers remain gated.
    let mut extra_refused = false;
    for _ in 0..20 {
      if let Ok(events) = tokio::time::timeout(Duration::from_millis(20), h2.next_events()).await {
        for ev in events {
          if matches!(
            ev,
            PeerEvent::Reset {
              stream_id,
              code: H2Error::RefusedStream,
            } if stream_id == extra_sid
          ) {
            extra_refused = true;
          }
        }
      }
      if extra_refused {
        break;
      }
    }
    assert!(
      extra_refused,
      "stream beyond max_concurrent_streams must receive REFUSED_STREAM while handlers stay capped"
    );
    assert!(
      peak.load(Ordering::SeqCst) <= LIMIT as usize,
      "peak concurrent H2 handlers ({}) exceeded limit ({LIMIT}) after peer reset",
      peak.load(Ordering::SeqCst)
    );

    gate.open();
    let mut done_ok = 0usize;
    while done_ok < LIMIT as usize {
      let events = h2.next_events().await;
      assert!(!events.is_empty(), "unexpected EOF waiting for queued /ok");
      for ev in events {
        if let PeerEvent::StreamEnded(id) = ev
          && queued_sids.contains(&id)
        {
          assert_eq!(h2.stream(id).unwrap().status(), Some("200"));
          assert_eq!(h2.stream(id).unwrap().data, b"ok");
          done_ok += 1;
        }
      }
    }
    assert!(peak.load(Ordering::SeqCst) <= LIMIT as usize);

    drop(h2);
    let _ = stop_tx.send(());
    assert_eq!(srv.await.unwrap(), 0);
  }
}

#[tokio::test(start_paused = true)]
async fn h2_open_tunnel_held_in_spawned_task_is_counted_and_ended_on_drain() {
  use fulmar_h2::{ClientConnection as H2ClientConnection, Options as H2Options, Switch};
  use fulmar_proto::{Request, Timeouts};
  use futures_util::io::AsyncReadExt as _;

  let accept = MockAccept::new();
  let client_end = accept.push_sim(SocketAddr::from((Ipv4Addr::LOCALHOST, 40_003)), 8_103);
  let opts = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
    .unwrap()
    .with_h2(H2Options::server().with_extended_connect(true))
    .unwrap()
    .with_timeouts(Timeouts::server().with_drain(Some(Duration::from_millis(50))));

  let (opened_tx, opened_rx) = oneshot::channel::<()>();
  let opened_tx = Arc::new(Mutex::new(Some(opened_tx)));
  let (stop_tx, stop_rx) = oneshot::channel::<()>();
  let (tunnel_eof_tx, tunnel_eof_rx) = oneshot::channel::<()>();
  let tunnel_eof_tx = Arc::new(Mutex::new(Some(tunnel_eof_tx)));

  let srv = tokio::spawn(async move {
    serve_with(
      accept,
      ServeOptions::new(opts),
      move |exchange: Exchange<TokioNet>| {
        let opened_tx = Arc::clone(&opened_tx);
        let tunnel_eof_tx = Arc::clone(&tunnel_eof_tx);
        async move {
          let (_req, resp) = exchange.into_parts();
          let mut upgraded = resp
            .upgrade(Response::new(StatusCode::OK).map_body(|_| ()))
            .await
            .unwrap();
          if let Some(tx) = opened_tx.lock().unwrap().take() {
            let _ = tx.send(());
          }
          // Hand the HTTP/2 tunnel to a detached task and return from the handler right away:
          // unlike HTTP/1.1, the HTTP/2 connection stays open and `serve` still governs it.
          tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = upgraded.read(&mut buf).await;
            if let Some(tx) = tunnel_eof_tx.lock().unwrap().take() {
              let _ = tx.send(());
            }
          });
        }
      },
      async move {
        let _ = stop_rx.await;
      },
    )
    .await
  });

  let c_stream = NetStream::<TokioTcp>::boxed(client_end, ConnectInfo::new(None));
  let (cli, drv) = H2ClientConnection::new::<TokioNet>(c_stream, &H2Options::client()).unwrap();
  let drv_task = tokio::spawn(drv);

  let Switch::Switched(_head, mut client_tunnel) = cli
    .open_tunnel(
      Request::get("http://localhost/tun")
        .unwrap()
        .with_upgrade("echo")
        .unwrap(),
    )
    .await
    .unwrap()
  else {
    panic!("expected HTTP/2 tunnel switch");
  };
  opened_rx.await.unwrap();
  settle().await;

  let _ = stop_tx.send(());
  let still_open = srv.await.unwrap();
  assert_eq!(
    still_open, 1,
    "serve must count an open HTTP/2 tunnel when drain expires"
  );

  // Both sides of the tunnel observe closure once `serve` cuts the connection.
  let mut buf = [0u8; 64];
  let client_read = client_tunnel.read(&mut buf).await;
  assert!(
    matches!(client_read, Ok(0) | Err(_)),
    "client tunnel must end once serve cuts it: {client_read:?}"
  );
  tunnel_eof_rx.await.unwrap();

  drop(client_tunnel);
  drop(cli);
  let _ = drv_task.await;
}
