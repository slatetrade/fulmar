#![cfg(feature = "tokio")]

use agnostic_net::TcpListener as _;
use fulmar_http::{
  AcceptorOptions, BodyLength, BodyWriter, Response, ServerConnection, ServerOptions, StatusCode,
};
use std::{
  future::Future,
  net::SocketAddr,
  pin::pin,
  task::{Context, Waker},
  time::Duration,
};
use tokio::{
  io::{AsyncReadExt as _, AsyncWriteExt as _},
  net::TcpStream,
  sync::oneshot,
  task::JoinHandle,
  time::timeout,
};

type TokioNet = agnostic_net::tokio::Net;

#[derive(Clone, Copy)]
enum Version {
  Http11,
  #[cfg(feature = "h2")]
  H2,
}

#[derive(Clone, Copy)]
enum End {
  Disconnect,
  #[cfg(feature = "h2")]
  DropConnection,
  #[cfg(feature = "h2")]
  Reset,
}

#[cfg(feature = "h2")]
fn h2_request(method: &str) -> Vec<u8> {
  use fulmar_h2::proto::{Client, Connection, Limits};

  let mut connection = Connection::<Client>::new(Limits::for_client());
  connection.start().unwrap();
  let headers = [
    (":method", method),
    (":scheme", "http"),
    (":authority", "localhost"),
    (":path", "/"),
  ];
  connection.send_request(&headers, true).unwrap();
  let mut wire = Vec::new();
  while let Some(transmit) = connection.poll_transmit() {
    let len = transmit.bytes().len();
    wire.extend_from_slice(transmit.bytes());
    connection.consume_transmit(len).unwrap();
  }
  wire
}

async fn read_head(client: &mut TcpStream, version: Version, status: StatusCode, omitted: bool) {
  match version {
    Version::Http11 => {
      let _ = omitted;
      let mut head = Vec::new();
      while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        client.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
        assert!(head.len() <= 16 * 1024);
      }
      let expected = format!("HTTP/1.1 {} ", status.code());
      assert!(head.starts_with(expected.as_bytes()));
    }
    #[cfg(feature = "h2")]
    Version::H2 => loop {
      let mut header = [0u8; 9];
      client.read_exact(&mut header).await.unwrap();
      let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
      assert!(len <= 16 * 1024);
      let mut payload = vec![0; len];
      client.read_exact(&mut payload).await.unwrap();
      let stream = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
      if header[3] == 4 && header[4] & 1 == 0 {
        client
          .write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
          .await
          .unwrap();
      }
      if header[3] == 1 && stream == 1 {
        assert_eq!(header[4] & 1 != 0, omitted);
        break;
      }
      assert_ne!(header[3], 7, "unexpected GOAWAY");
    },
  }
}

async fn start(
  version: Version,
  method: &str,
  status: StatusCode,
  length: BodyLength,
) -> (
  TcpStream,
  BodyWriter<TokioNet>,
  oneshot::Sender<()>,
  JoinHandle<()>,
) {
  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
      .await
      .unwrap();
  let mut client = TcpStream::connect(listener.local_addr().unwrap())
    .await
    .unwrap();
  match version {
    Version::Http11 => {
      let request = format!("{method} / HTTP/1.1\r\nHost: localhost\r\n\r\n");
      client.write_all(request.as_bytes()).await.unwrap();
    }
    #[cfg(feature = "h2")]
    Version::H2 => client.write_all(&h2_request(method)).await.unwrap(),
  }
  let (tcp, _) = listener.accept().await.unwrap();
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
  let mut connection = ServerConnection::accept(tcp, &options).await.unwrap();
  let exchange = connection.next_request().await.unwrap().unwrap();
  let (_, responder) = exchange.into_parts();
  let writer = responder
    .start(Response::new(status).map_body(|_| ()), length)
    .await
    .unwrap();
  let (drop_tx, drop_rx) = oneshot::channel();
  let driver = tokio::spawn(async move {
    tokio::select! {
      _ = drop_rx => {},
      result = connection.next_request() => {
        assert!(!matches!(result, Ok(Some(_))), "unexpected request");
      },
    }
  });
  let omitted =
    method == "HEAD" || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED;
  timeout(
    Duration::from_secs(3),
    read_head(&mut client, version, status, omitted),
  )
  .await
  .expect("response head");
  (client, writer, drop_tx, driver)
}

async fn hears(version: Version, method: &str, status: StatusCode, end: End) {
  let (client, mut writer, drop_connection, driver) = timeout(
    Duration::from_secs(3),
    start(version, method, status, BodyLength::Unknown),
  )
  .await
  .expect("connection and response head");
  #[cfg(feature = "h2")]
  let mut client = client;
  #[cfg(feature = "h2")]
  let mut drop_connection = Some(drop_connection);
  #[cfg(not(feature = "h2"))]
  let drop_connection = Some(drop_connection);

  {
    let first = writer.closed();
    tokio::pin!(first);
    assert!(
      timeout(Duration::from_millis(30), first.as_mut())
        .await
        .is_err(),
      "a connected client must not be reported closed"
    );
  }

  {
    let again = writer.closed();
    tokio::pin!(again);
    assert!(
      timeout(Duration::from_millis(30), again.as_mut())
        .await
        .is_err(),
      "a cancelled wait must be safe to start again"
    );
    match end {
      End::Disconnect => drop(client),
      #[cfg(feature = "h2")]
      End::DropConnection => {
        drop_connection.take().unwrap().send(()).unwrap();
      }
      #[cfg(feature = "h2")]
      End::Reset => {
        client
          .write_all(&[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 8])
          .await
          .unwrap();
      }
    }
    timeout(Duration::from_secs(3), again.as_mut())
      .await
      .expect("the closed wait must wake");
  }
  {
    let mut ready = pin!(writer.closed());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
      ready.as_mut().poll(&mut cx).is_ready(),
      "closed must stay ready"
    );
  }
  drop(writer);
  drop(drop_connection);
  timeout(Duration::from_secs(3), driver)
    .await
    .expect("connection driver must end")
    .unwrap();
}

#[tokio::test]
async fn closed_is_heard() {
  hears(Version::Http11, "GET", StatusCode::OK, End::Disconnect).await;
}

#[tokio::test]
async fn http1_writer_outlives_the_connection_handle() {
  for (method, status) in [
    ("GET", StatusCode::OK),
    ("HEAD", StatusCode::OK),
    ("GET", StatusCode::NO_CONTENT),
    ("GET", StatusCode::NOT_MODIFIED),
  ] {
    let (mut client, mut writer, drop_connection, driver) = timeout(
      Duration::from_secs(3),
      start(Version::Http11, method, status, BodyLength::Exact(5)),
    )
    .await
    .expect("connection and response head");
    drop_connection.send(()).unwrap();
    timeout(Duration::from_secs(3), driver)
      .await
      .expect("connection handle must drop")
      .unwrap();

    for _ in 0..2 {
      assert!(
        timeout(Duration::from_millis(30), writer.closed())
          .await
          .is_err(),
        "a live client must not be reported closed when the connection handle is dropped"
      );
    }
    timeout(
      Duration::from_secs(3),
      writer.send(Vec::from(&b"hello"[..])),
    )
    .await
    .expect("writer must remain usable")
    .unwrap();
    timeout(Duration::from_secs(3), writer.finish(None))
      .await
      .expect("response must finish")
      .unwrap();

    let mut body = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut body))
      .await
      .expect("the response must end")
      .unwrap();
    if method == "GET" && status == StatusCode::OK {
      assert_eq!(body, b"hello");
    } else {
      assert!(body.is_empty());
    }
  }
}

#[tokio::test]
async fn http1_client_write_close_is_heard_after_handle_drop() {
  let (mut client, mut writer, drop_connection, driver) = timeout(
    Duration::from_secs(3),
    start(Version::Http11, "GET", StatusCode::OK, BodyLength::Exact(5)),
  )
  .await
  .expect("connection and response head");
  drop_connection.send(()).unwrap();
  timeout(Duration::from_secs(3), driver)
    .await
    .expect("connection handle must drop")
    .unwrap();

  {
    let mut closed = pin!(writer.closed());
    assert!(
      timeout(Duration::from_millis(30), closed.as_mut())
        .await
        .is_err()
    );
    client.shutdown().await.unwrap();
    timeout(Duration::from_secs(3), closed.as_mut())
      .await
      .expect("closing the client sending side must wake the writer");
  }
  let mut closed = pin!(writer.closed());
  let mut cx = Context::from_waker(Waker::noop());
  assert!(closed.as_mut().poll(&mut cx).is_ready());
}

#[tokio::test]
async fn graceful_shutdown_keeps_the_writer_open() {
  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
      .await
      .unwrap();
  let mut client = TcpStream::connect(listener.local_addr().unwrap())
    .await
    .unwrap();
  client
    .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    .await
    .unwrap();
  let (tcp, _) = listener.accept().await.unwrap();
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
  let mut connection = ServerConnection::accept(tcp, &options).await.unwrap();
  let exchange = connection.next_request().await.unwrap().unwrap();
  let (_, responder) = exchange.into_parts();
  let mut writer = responder
    .start(
      Response::new(StatusCode::OK).map_body(|_| ()),
      BodyLength::Unknown,
    )
    .await
    .unwrap();

  {
    let mut closed = pin!(writer.closed());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(closed.as_mut().poll(&mut cx).is_pending());
    connection.shutdown();
    assert!(
      closed.as_mut().poll(&mut cx).is_pending(),
      "graceful shutdown must not report a dropped connection"
    );
  }

  timeout(
    Duration::from_secs(3),
    writer.send(Vec::from(&b"hello"[..])),
  )
  .await
  .expect("writer must remain usable")
  .unwrap();
  timeout(Duration::from_secs(3), writer.finish(None))
    .await
    .expect("response must finish")
    .unwrap();
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn closed_is_heard_http2() {
  hears(Version::H2, "GET", StatusCode::OK, End::Reset).await;
  hears(Version::H2, "GET", StatusCode::OK, End::Disconnect).await;
  for (method, status) in [
    ("HEAD", StatusCode::OK),
    ("GET", StatusCode::NO_CONTENT),
    ("GET", StatusCode::NOT_MODIFIED),
  ] {
    hears(Version::H2, method, status, End::DropConnection).await;
  }
}

async fn omitted_writer_ends(version: Version, method: &str, status: StatusCode, finish: bool) {
  let (mut client, mut writer, drop_connection, driver) = timeout(
    Duration::from_secs(3),
    start(version, method, status, BodyLength::Unknown),
  )
  .await
  .expect("connection and response head");
  for _ in 0..2 {
    timeout(Duration::from_secs(3), writer.send(vec![b'x'; 65_536]))
      .await
      .expect("omitted write must not stall")
      .expect("omitted write must succeed");
  }
  if finish {
    timeout(Duration::from_secs(3), writer.finish(None))
      .await
      .expect("omitted finish must not stall")
      .expect("omitted finish must succeed");
  } else {
    drop(writer);
  }

  match version {
    Version::Http11 => {
      let mut byte = [0];
      assert!(
        timeout(Duration::from_millis(30), client.read(&mut byte))
          .await
          .is_err(),
        "an omitted body must not produce more bytes"
      );
    }
    #[cfg(feature = "h2")]
    Version::H2 => {
      let no_body = async {
        loop {
          let mut header = [0u8; 9];
          client.read_exact(&mut header).await.unwrap();
          let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
          assert!(len <= 16 * 1024);
          let mut payload = vec![0; len];
          client.read_exact(&mut payload).await.unwrap();
          let stream =
            u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
          assert!(
            stream != 1 || !matches!(header[3], 0 | 3),
            "an omitted body must not send DATA or reset"
          );
        }
      };
      assert!(timeout(Duration::from_millis(30), no_body).await.is_err());
    }
  }
  drop(drop_connection);
  timeout(Duration::from_secs(3), driver)
    .await
    .expect("connection driver must end")
    .unwrap();
}

#[tokio::test]
async fn omitted_writers_finish_http1() {
  for (method, status) in [
    ("HEAD", StatusCode::OK),
    ("GET", StatusCode::NO_CONTENT),
    ("GET", StatusCode::NOT_MODIFIED),
  ] {
    for finish in [false, true] {
      omitted_writer_ends(Version::Http11, method, status, finish).await;
    }
  }
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn omitted_writers_finish_http2() {
  for (method, status) in [
    ("HEAD", StatusCode::OK),
    ("GET", StatusCode::NO_CONTENT),
    ("GET", StatusCode::NOT_MODIFIED),
  ] {
    for finish in [false, true] {
      omitted_writer_ends(Version::H2, method, status, finish).await;
    }
  }
}

/// An answer that the server has cut never looks whole. The client gets its head and then an error,
/// or no head at all where the end of the connection overtakes what was sent before it.
async fn assert_is_cut(sent: Result<Response, fulmar_http::SendError>, path: &str) {
  match sent {
    Ok(response) => {
      let body = response.into_body().collect(1024).await;
      assert!(body.is_err(), "{path}: a cut body looks whole");
    }
    Err(error) => {
      let kind = error.error().kind();
      assert_eq!(kind, fulmar_http::ErrorKind::Closed, "{path}");
    }
  }
}

#[tokio::test]
async fn body_writer_exact_length_empty_send_trailers_and_drop_cut_http1() {
  use agnostic_net::TcpStream as _;
  use fulmar_h1::{ClientConnection as H1ClientConnection, ClientOptions as H1ClientOptions};
  use fulmar_http::{Bytes, ConnectInfo, ErrorKind, Fields, Request};
  use fulmar_net::NetStream;

  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
      .await
      .unwrap();
  let addr = listener.local_addr().unwrap();
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();

  let srv = tokio::spawn(async move {
    // 1. Exact(5) overrun + empty send no-op.
    {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      let mut w = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Exact(5),
        )
        .await
        .unwrap();
      w.send(Bytes::new())
        .await
        .expect("empty send must be a no-op");
      w.send(Bytes::from(b"abc".to_vec())).await.unwrap();
      let err = w
        .send(Bytes::from(b"def".to_vec()))
        .await
        .expect_err("writing past Exact(5) must fail");
      assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    }

    // 2. Exact(5) underrun on finish.
    {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      let mut w = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Exact(5),
        )
        .await
        .unwrap();
      w.send(Bytes::from(b"ab".to_vec())).await.unwrap();
      let err = w
        .finish(None)
        .await
        .expect_err("finishing Exact(5) after 2 bytes must fail");
      assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    }

    // 3. Unknown length + empty send + trailers.
    {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      let mut w = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Unknown,
        )
        .await
        .unwrap();
      w.send(Bytes::new()).await.unwrap();
      w.send(Bytes::from(b"hello ".to_vec())).await.unwrap();
      w.send(Bytes::from(b"world".to_vec())).await.unwrap();
      let mut trailers = Fields::new();
      trailers.append("x-checksum", "ok").unwrap();
      w.finish(Some(&trailers)).await.unwrap();
    }

    // 4 & 5. Drop mid-body cuts the response for both Exact(10) and Unknown.
    for length in [BodyLength::Exact(10), BodyLength::Unknown] {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
      let ex = conn.next_request().await.unwrap().unwrap();
      let (_req, resp) = ex.into_parts();
      let mut w = resp
        .start(Response::new(StatusCode::OK).map_body(|_| ()), length)
        .await
        .unwrap();
      w.send(Bytes::from(b"abc".to_vec())).await.unwrap();
      drop(w);
    }
  });

  // Clients 1 & 2 (overrun / underrun): response body must fail rather than look complete.
  for path in ["/overrun", "/underrun"] {
    let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
      .await
      .unwrap();
    let mut conn = H1ClientConnection::<TokioNet>::new(
      NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
      &H1ClientOptions::new(),
    );
    let sent = conn
      .send_request(Request::get(&format!("http://127.0.0.1:{}{path}", addr.port())).unwrap())
      .await;
    assert_is_cut(sent, path).await;
  }

  // Client 3: full body + trailer delivered.
  {
    let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
      .await
      .unwrap();
    let mut conn = H1ClientConnection::<TokioNet>::new(
      NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
      &H1ClientOptions::new(),
    );
    let resp = conn
      .send_request(Request::get(&format!("http://127.0.0.1:{}/trailers", addr.port())).unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
      out.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(out, b"hello world");
    let trailers = body.trailers().expect("trailers must arrive over HTTP/1.1");
    assert_eq!(trailers.get("x-checksum"), Some(b"ok".as_slice()));
  }

  // Clients 4 & 5: dropped BodyWriter cuts response (client must see error).
  for path in ["/drop-exact", "/drop-unknown"] {
    let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
      .await
      .unwrap();
    let mut conn = H1ClientConnection::<TokioNet>::new(
      NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
      &H1ClientOptions::new(),
    );
    let sent = conn
      .send_request(Request::get(&format!("http://127.0.0.1:{}{path}", addr.port())).unwrap())
      .await;
    assert_is_cut(sent, path).await;
  }

  srv.await.unwrap();
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn body_writer_exact_length_empty_send_trailers_and_drop_cut_http2() {
  use agnostic_net::TcpStream as _;
  use fulmar_h2::{ClientConnection as H2ClientConnection, Options as H2Options};
  use fulmar_http::{Bytes, ConnectInfo, ErrorKind, Fields, Request};
  use fulmar_net::NetStream;

  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
      .await
      .unwrap();
  let addr = listener.local_addr().unwrap();
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();

  let srv = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
    let mut handlers = Vec::new();
    while let Some(ex) = conn.next_request().await.unwrap() {
      let path = ex.request().head().path().to_owned();
      handlers.push(tokio::spawn(async move {
        let (_req, resp) = ex.into_parts();
        match path.as_str() {
          "/overrun" => {
            let mut w = resp
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Exact(5),
              )
              .await
              .unwrap();
            w.send(Bytes::new())
              .await
              .expect("empty send must be a no-op");
            w.send(Bytes::from(b"abc".to_vec())).await.unwrap();
            let err = w
              .send(Bytes::from(b"def".to_vec()))
              .await
              .expect_err("overrun past BodyLength::Exact(5) must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidMessage);
            assert!(
              w.finish(None).await.is_err(),
              "finish after overrun must also fail"
            );
          }
          "/underrun" => {
            let mut w = resp
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Exact(5),
              )
              .await
              .unwrap();
            w.send(Bytes::from(b"ab".to_vec())).await.unwrap();
            let err = w
              .finish(None)
              .await
              .expect_err("underrun below BodyLength::Exact(5) must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidMessage);
          }
          "/trailers" => {
            let mut w = resp
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
              .unwrap();
            w.send(Bytes::new())
              .await
              .expect("empty send must be a no-op");
            w.send(Bytes::from(b"hello ".to_vec())).await.unwrap();
            w.send(Bytes::from(b"world".to_vec())).await.unwrap();
            let mut trailers = Fields::new();
            trailers.append("x-checksum", "ok").unwrap();
            w.finish(Some(&trailers)).await.unwrap();
          }
          "/drop-exact" => {
            let mut w = resp
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Exact(10),
              )
              .await
              .unwrap();
            w.send(Bytes::from(b"abc".to_vec())).await.unwrap();
            drop(w);
          }
          "/drop-unknown" => {
            let mut w = resp
              .start(
                Response::new(StatusCode::OK).map_body(|_| ()),
                BodyLength::Unknown,
              )
              .await
              .unwrap();
            w.send(Bytes::from(b"abc".to_vec())).await.unwrap();
            drop(w);
          }
          other => panic!("unexpected path {other}"),
        }
      }));
    }
    for h in handlers {
      h.await.unwrap();
    }
  });

  let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
    .await
    .unwrap();
  let (client, driver) = H2ClientConnection::new::<TokioNet>(
    NetStream::plain(tcp, ConnectInfo::new(Some(addr))),
    &H2Options::client(),
  )
  .unwrap();
  let drv = tokio::spawn(driver);

  // Overrun, underrun, drop-exact, drop-unknown: client must see an error (either reset before
  // send_request finishes, or error while reading the response body).
  for path in ["/overrun", "/underrun", "/drop-exact", "/drop-unknown"] {
    match client
      .send_request(Request::get(&format!("http://127.0.0.1:{}{path}", addr.port())).unwrap())
      .await
    {
      Err(_) => {}
      Ok(resp) => {
        assert!(
          resp.into_body().collect(1024).await.is_err(),
          "{path}: truncated/aborted H2 BodyWriter must fail on client"
        );
      }
    }
  }

  // Trailers + empty send no-op.
  {
    let resp = client
      .send_request(Request::get(&format!("http://127.0.0.1:{}/trailers", addr.port())).unwrap())
      .await
      .unwrap();
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
      out.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(out, b"hello world");
    let trailers = body.trailers().expect("trailers must arrive over HTTP/2");
    assert_eq!(trailers.get("x-checksum"), Some(b"ok".as_slice()));
  }

  client.shutdown();
  drop(client);
  drv.await.unwrap().unwrap();
  srv.await.unwrap();
}
