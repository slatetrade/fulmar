#![cfg(feature = "tokio")]

//! Tests for forward-proxy absolute-form encoding and retry classification behind a CONNECT tunnel.

use agnostic_net::{Net, TcpListener as _};
use fulmar_h1::{
  ClientConnection, ClientOptions, ConnectInfo, ErrorKind, NetStream, Request, Timeouts,
};
use fulmar_net::{DialOptions, Dialer, ProxyOptions};
use fulmar_proto::{Bytes, Origin, Phase, RetryClass, StatusCode};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use http_sim::{Plan, link};
use std::{
  collections::VecDeque,
  future::poll_fn,
  io::{self, IoSlice},
  pin::Pin,
  task::{Context, Poll},
  time::Duration,
};

type TokioNet = agnostic_net::tokio::Net;

#[tokio::test(start_paused = true)]
async fn the_absolute_form() {
  let opts = ClientOptions::new().with_forward_proxy(Some(Bytes::copy_from_slice(b"Basic x")));
  let opts_dbg = format!("{opts:?} {opts:#?}");
  assert!(!opts_dbg.contains("Basic x"));

  // Three exact wire cases from the specification.
  let cases: [(Request, &[u8]); 3] = [
    (
      Request::get("http://h/a%2fb?q")
        .unwrap()
        .with_field("x-a", "1")
        .unwrap(),
      b"GET http://h/a%2fb?q HTTP/1.1\r\nhost: h\r\nx-a: 1\r\nproxy-authorization: Basic x\r\n\r\n",
    ),
    (
      Request::get("http://[::1]:81").unwrap(),
      b"GET http://[::1]:81/ HTTP/1.1\r\nhost: [::1]:81\r\nproxy-authorization: Basic x\r\n\r\n",
    ),
    (
      Request::post("http://h?q")
        .unwrap()
        .with_field("proxy-authorization", "mine")
        .unwrap(),
      b"POST http://h/?q HTTP/1.1\r\nhost: h\r\ncontent-length: 0\r\nproxy-authorization: mine\r\n\r\n",
    ),
  ];

  for (req, expected_wire) in cases {
    let (client_end, mut peer_end) = link(1, Plan::new());
    let mut client = ClientConnection::<TokioNet>::new(
      NetStream::boxed(client_end, ConnectInfo::new(None)),
      &opts,
    );

    let peer = async {
      let mut got = Vec::new();
      let mut tmp = [0u8; 256];
      while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = peer_end.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        got.extend_from_slice(&tmp[..n]);
      }
      peer_end
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
        .await
        .unwrap();
      peer_end.flush().await.unwrap();
      got
    };

    let (wire, resp_res) = futures_util::future::join(peer, client.send_request(req)).await;
    assert_eq!(wire, expected_wire);
    let resp = resp_res.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect(64).await.unwrap();
    assert_eq!(body, b"ok");
  }

  // Forward proxy without authorization emits absolute-form and no proxy-authorization line,
  // and passes a 407 through as an ordinary HTTP response.
  let no_auth_opts = ClientOptions::new().with_forward_proxy(None);
  let (client_end, mut peer_end) = link(2, Plan::new());
  let mut client = ClientConnection::<TokioNet>::new(
    NetStream::boxed(client_end, ConnectInfo::new(None)),
    &no_auth_opts,
  );
  let peer = async {
    let mut got = Vec::new();
    let mut tmp = [0u8; 256];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
      let n = peer_end.read(&mut tmp).await.unwrap();
      assert!(n > 0);
      got.extend_from_slice(&tmp[..n]);
    }
    peer_end
      .write_all(
        b"HTTP/1.1 407 Proxy Authentication Required\r\nproxy-authenticate: Basic realm=\"p\"\r\ncontent-length: 0\r\n\r\n",
      )
      .await
      .unwrap();
    peer_end.flush().await.unwrap();
    got
  };
  let req = Request::get("http://h/p").unwrap();
  let (wire, resp_res) = futures_util::future::join(peer, client.send_request(req)).await;
  assert_eq!(wire, b"GET http://h/p HTTP/1.1\r\nhost: h\r\n\r\n");
  let resp = resp_res.unwrap();
  assert_eq!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
  assert!(resp.fields().contains("proxy-authenticate"));
}

/// Duplex that accepts `allow_writes` bytes (the CONNECT handshake plus optionally 0 or 1 byte of
/// the first HTTP request), supplies canned inbound bytes, and stalls all further writes forever.
struct StallingTunnel {
  allow_writes: usize,
  incoming: VecDeque<u8>,
}

impl AsyncRead for StallingTunnel {
  fn poll_read(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    if this.incoming.is_empty() {
      return Poll::Pending;
    }
    let n = buf.len().min(this.incoming.len());
    for slot in &mut buf[..n] {
      *slot = this.incoming.pop_front().unwrap();
    }
    Poll::Ready(Ok(n))
  }
}

impl AsyncWrite for StallingTunnel {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    let this = self.get_mut();
    if this.allow_writes == 0 {
      return Poll::Pending;
    }
    let take = buf.len().min(this.allow_writes);
    this.allow_writes -= take;
    Poll::Ready(Ok(take))
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

#[test]
fn the_class_behind_a_proxy() {
  // Part A: Verify `Dialer::dial` through a proxy to an http origin writes the CONNECT request
  // through `NetStream`, so `progress().taken()` and `progress().exposed()` reflect those bytes.
  let real_rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  let connect_wire_len = real_rt.block_on(async {
    let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
      .await
      .unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    let proxy = async {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut got = Vec::new();
      let mut tmp = [0u8; 256];
      while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        got.extend_from_slice(&tmp[..n]);
      }
      sock
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .unwrap();
      sock.flush().await.unwrap();
      got.len()
    };

    let dialer = Dialer::<TokioNet>::new(
      DialOptions::new().with_proxy(ProxyOptions::new(&format!("http://{proxy_addr}")).unwrap()),
    )
    .unwrap();
    let origin = Origin::parse("http://order.example:8080").unwrap();
    let (wire_len, stream_res) = futures_util::future::join(proxy, dialer.dial(&origin, &[])).await;
    let stream = stream_res.unwrap();
    assert!(
      wire_len >= 60,
      "expected >= 60 CONNECT bytes, got {wire_len}"
    );
    assert_eq!(stream.progress().taken(), wire_len as u64);
    assert_eq!(stream.progress().exposed(), wire_len as u64);
    wire_len
  });

  // Part B: On a paused clock, stall the link right after the CONNECT handshake (before byte 1 of
  // the request goes out). The `write` timeout must classify the failure as `Unprocessed` even
  // though >= 60 bytes of CONNECT were already counted in `Progress`.
  let paused_rt = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .start_paused(true)
    .build()
    .unwrap();
  paused_rt.block_on(async move {
    let connect_req = b"CONNECT order.example:8080 HTTP/1.1\r\nhost: order.example:8080\r\n\r\n";
    assert_eq!(connect_req.len(), connect_wire_len);
    let connect_reply = b"HTTP/1.1 200 Connection Established\r\n\r\n";

    let run_case = |extra_request_bytes: usize| async move {
      let duplex = StallingTunnel {
        allow_writes: connect_req.len() + extra_request_bytes,
        incoming: connect_reply.iter().copied().collect(),
      };
      let mut stream = NetStream::boxed(duplex, ConnectInfo::new(None));

      // Perform the CONNECT write + 200 read through `stream`, advancing its `Progress`.
      let mut written = 0usize;
      while written < connect_req.len() {
        let n = poll_fn(|cx| stream.poll_write(cx, &[IoSlice::new(&connect_req[written..])]))
          .await
          .unwrap();
        written += n;
      }
      poll_fn(|cx| stream.poll_flush(cx)).await.unwrap();
      let mut filled = 0usize;
      while filled < connect_reply.len() {
        let n = poll_fn(|cx| stream.poll_fill(cx, usize::MAX))
          .await
          .unwrap();
        filled += n;
      }
      stream.consume(connect_reply.len());
      stream.settle();

      assert_eq!(stream.progress().taken(), connect_req.len() as u64);
      assert_eq!(stream.progress().exposed(), connect_req.len() as u64);

      let options = ClientOptions::new()
        .with_timeouts(Timeouts::client().with_write(Some(Duration::from_millis(500))));
      let mut conn = ClientConnection::<TokioNet>::new(stream, &options);
      let req = Request::post("http://order.example:8080/orders")
        .unwrap()
        .with_body("side=buy");
      conn.send_request(req).await.unwrap_err()
    };

    // Zero bytes of the request taken -> `Unprocessed`, request returned for safe retry.
    let err = run_case(0).await;
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
    let (_, returned) = err.into_parts();
    assert!(returned.is_some());

    // Control: once 1 byte of the request is exposed before stalling -> `Unknown`.
    let err = run_case(1).await;
    assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Write));
    assert_eq!(err.error().retry_class(), RetryClass::Unknown);
  });
}
