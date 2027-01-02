//! Interoperability tests for `fulmar-reactor`'s WebSocket client against external servers
//! (`ws` on Node, `coder/websocket` on Go, and `websockets` on Python).
//!
//! Every test is `#[ignore]`d and runs in `.github/workflows/http-interop.yml`.
#![forbid(unsafe_code)]
#![cfg(all(feature = "tokio", feature = "deflate"))]

use fulmar_reactor::{
  ClientOptions, CloseCode, Error, Message, proto::negotiation::DeflateOffer, tokio::connect,
};
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MSG: usize = 4 * 1024 * 1024;
const ONE_MIB: usize = 1024 * 1024;
const LIMIT_CAP: usize = 64 * 1024;
const OVERSIZE: usize = 96 * 1024;

fn pattern_bytes(len: usize) -> Vec<u8> {
  let mut out = Vec::with_capacity(len);
  for i in 0..len {
    out.push(33u8.wrapping_add((i % 93) as u8));
  }
  out
}

fn pattern_text(len: usize) -> String {
  String::from_utf8(pattern_bytes(len)).expect("ASCII pattern is valid UTF-8")
}

async fn run_suite(label: &str, echo_url: &str, no_deflate_url: &str, limit_url: &str) {
  let bin_4k = pattern_bytes(4096);
  let bin_1m = pattern_bytes(ONE_MIB);
  let text_1m = pattern_text(ONE_MIB);

  // 1. Compression ON: text, binary, 1 MiB echo, 1 MiB fragmented binary & text from server,
  //    client ping/pong, server ping/pong, client-initiated close with code 4000.
  //    Omit `client_max_window_bits` so servers keep the 15-bit outbound window that
  //    `send_text_compressed` / `send_binary_compressed` require.
  {
    let opts = ClientOptions::new()
      .with_max_message_size(MAX_MSG)
      .with_deflate(DeflateOffer::new().without_client_max_window_bits());
    let (mut ws, resp) = tokio::time::timeout(IO_TIMEOUT, connect(echo_url, opts))
      .await
      .expect("connect echo timeout")
      .expect("connect echo");
    assert!(
      resp.deflate().is_some(),
      "{label}: expected permessage-deflate negotiation on {echo_url}"
    );

    // Text (compressed)
    let sample_text = "hello fulmar websocket — π ✓";
    tokio::time::timeout(IO_TIMEOUT, ws.send_text_compressed(sample_text))
      .await
      .expect("send text timeout")
      .expect("send text");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv text timeout")
    {
      Some(Ok(Message::Text(got))) => assert_eq!(got.as_str(), sample_text, "{label}: text echo"),
      other => panic!("{label}: expected text echo, got {other:?}"),
    }

    // Binary (compressed)
    tokio::time::timeout(IO_TIMEOUT, ws.send_binary_compressed(&bin_4k))
      .await
      .expect("send bin timeout")
      .expect("send bin");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv bin timeout")
    {
      Some(Ok(Message::Binary(got))) => assert_eq!(&got[..], &bin_4k[..], "{label}: bin echo"),
      other => panic!("{label}: expected bin echo, got {other:?}"),
    }

    // 1 MiB binary echo (compressed)
    tokio::time::timeout(IO_TIMEOUT, ws.send_binary_compressed(&bin_1m))
      .await
      .expect("send 1M timeout")
      .expect("send 1M");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv 1M timeout")
    {
      Some(Ok(Message::Binary(got))) => {
        assert_eq!(got.len(), ONE_MIB, "{label}: 1M compressed echo length");
        assert_eq!(&got[..], &bin_1m[..], "{label}: 1M compressed echo body");
      }
      other => panic!("{label}: expected 1M binary echo, got {other:?}"),
    }

    // 1 MiB received in fragments (binary)
    tokio::time::timeout(IO_TIMEOUT, ws.send_text("cmd:send-frag-1m-bin"))
      .await
      .expect("send frag-bin cmd timeout")
      .expect("send frag-bin cmd");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv frag-bin timeout")
    {
      Some(Ok(Message::Binary(got))) => {
        assert_eq!(got.len(), ONE_MIB, "{label}: 1M frag bin length");
        assert_eq!(&got[..], &bin_1m[..], "{label}: 1M frag bin body");
      }
      other => panic!("{label}: expected 1M frag binary, got {other:?}"),
    }

    // 1 MiB received in fragments (text)
    tokio::time::timeout(IO_TIMEOUT, ws.send_text("cmd:send-frag-1m-text"))
      .await
      .expect("send frag-text cmd timeout")
      .expect("send frag-text cmd");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv frag-text timeout")
    {
      Some(Ok(Message::Text(got))) => {
        assert_eq!(got.len(), ONE_MIB, "{label}: 1M frag text length");
        assert_eq!(got.as_str(), text_1m.as_str(), "{label}: 1M frag text body");
      }
      other => panic!("{label}: expected 1M frag text, got {other:?}"),
    }

    // Client-initiated Ping -> Pong
    let before_pong = ws.last_pong();
    tokio::time::timeout(IO_TIMEOUT, ws.ping(b"cli-ping"))
      .await
      .expect("ping timeout")
      .expect("ping");
    tokio::time::timeout(IO_TIMEOUT, ws.send_text("ping-sync"))
      .await
      .expect("ping-sync send timeout")
      .expect("ping-sync send");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("ping-sync recv timeout")
    {
      Some(Ok(Message::Text(got))) => assert_eq!(got.as_str(), "ping-sync"),
      other => panic!("{label}: expected ping-sync, got {other:?}"),
    }
    assert!(
      ws.last_pong().is_some() && ws.last_pong() != before_pong,
      "{label}: expected Pong after client Ping"
    );

    // Server-initiated Ping -> our automatic Pong -> server confirms "pong-ok"
    tokio::time::timeout(IO_TIMEOUT, ws.send_text("cmd:server-ping"))
      .await
      .expect("server-ping cmd timeout")
      .expect("server-ping cmd");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("pong-ok recv timeout")
    {
      Some(Ok(Message::Text(got))) => assert_eq!(got.as_str(), "pong-ok", "{label}: server ping"),
      other => panic!("{label}: expected pong-ok, got {other:?}"),
    }

    // Client-initiated close with custom code 4000
    let closed = tokio::time::timeout(IO_TIMEOUT, ws.close(CloseCode::Other(4000), "client-bye"))
      .await
      .expect("client close timeout")
      .expect("client close");
    assert_eq!(
      closed.code(),
      CloseCode::Other(4000),
      "{label}: client close code"
    );
    assert!(closed.clean(), "{label}: client close clean");
  }

  // 2. Compression OFF: text, binary, 1 MiB echo, 1 MiB fragmented binary & text, close 1000.
  {
    let opts = ClientOptions::new().with_max_message_size(MAX_MSG);
    let (mut ws, resp) = tokio::time::timeout(IO_TIMEOUT, connect(no_deflate_url, opts))
      .await
      .expect("connect no-deflate timeout")
      .expect("connect no-deflate");
    assert!(
      resp.deflate().is_none(),
      "{label}: expected no deflate on {no_deflate_url}"
    );

    tokio::time::timeout(IO_TIMEOUT, ws.send_text("plain-text"))
      .await
      .expect("send plain text timeout")
      .expect("send plain text");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv plain text timeout")
    {
      Some(Ok(Message::Text(got))) => assert_eq!(got.as_str(), "plain-text"),
      other => panic!("{label}: expected plain text, got {other:?}"),
    }

    tokio::time::timeout(IO_TIMEOUT, ws.send_binary(&bin_4k))
      .await
      .expect("send plain bin timeout")
      .expect("send plain bin");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv plain bin timeout")
    {
      Some(Ok(Message::Binary(got))) => assert_eq!(&got[..], &bin_4k[..]),
      other => panic!("{label}: expected plain bin, got {other:?}"),
    }

    tokio::time::timeout(IO_TIMEOUT, ws.send_binary(&bin_1m))
      .await
      .expect("send plain 1M timeout")
      .expect("send plain 1M");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv plain 1M timeout")
    {
      Some(Ok(Message::Binary(got))) => assert_eq!(&got[..], &bin_1m[..]),
      other => panic!("{label}: expected plain 1M, got {other:?}"),
    }

    tokio::time::timeout(IO_TIMEOUT, ws.send_text("cmd:send-frag-1m-bin"))
      .await
      .expect("send plain frag timeout")
      .expect("send plain frag");
    match tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv plain frag timeout")
    {
      Some(Ok(Message::Binary(got))) => assert_eq!(&got[..], &bin_1m[..]),
      other => panic!("{label}: expected plain 1M frag bin, got {other:?}"),
    }

    let closed = tokio::time::timeout(IO_TIMEOUT, ws.close(CloseCode::Normal, "done"))
      .await
      .expect("normal close timeout")
      .expect("normal close");
    assert_eq!(closed.code(), CloseCode::Normal);
    assert!(closed.clean());
  }

  // 3. Server-initiated close with custom code 4001.
  {
    let opts = ClientOptions::new().with_max_message_size(MAX_MSG);
    let (mut ws, _resp) = tokio::time::timeout(IO_TIMEOUT, connect(echo_url, opts))
      .await
      .expect("connect server-close timeout")
      .expect("connect server-close");
    tokio::time::timeout(IO_TIMEOUT, ws.send_text("cmd:close:4001:server-bye"))
      .await
      .expect("send close cmd timeout")
      .expect("send close cmd");
    let next = tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv server-close timeout");
    assert!(
      next.is_none(),
      "{label}: expected None on server close, got {next:?}"
    );
    let closed = ws.closed().expect("closed outcome recorded");
    assert_eq!(
      closed.code(),
      CloseCode::Other(4001),
      "{label}: server close code"
    );
    assert!(closed.clean(), "{label}: server close clean");
  }

  // 4. Message above server's limit (server enforces 64 KiB cap -> closes with 1009).
  {
    let opts = ClientOptions::new().with_max_message_size(MAX_MSG);
    let (mut ws, _resp) = tokio::time::timeout(IO_TIMEOUT, connect(limit_url, opts))
      .await
      .expect("connect limit timeout")
      .expect("connect limit");
    let oversize = pattern_bytes(OVERSIZE);
    let _ = tokio::time::timeout(IO_TIMEOUT, ws.send_binary(&oversize)).await;
    let outcome = tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv limit close timeout");
    match outcome {
      None => {
        let closed = ws.closed().expect("closed after oversize");
        assert_eq!(
          closed.code(),
          CloseCode::MessageTooBig,
          "{label}: expected 1009 from server limit, got {closed:?}"
        );
      }
      // Some servers close TCP immediately after rejecting an oversize frame header without
      // draining the remaining unread payload bytes, which can trigger TCP RST on loopback.
      Some(Err(Error::Io(ref err)))
        if label == "go-coder-websocket" && err.kind() == std::io::ErrorKind::ConnectionReset => {}
      Some(Err(err)) => {
        panic!("{label}: expected clean 1009 close from server limit, got error {err:?}");
      }
      Some(Ok(msg)) => {
        panic!("{label}: server accepted oversize message: {msg:?}");
      }
    }
  }

  // 5. Message above client's limit (client enforces 64 KiB cap).
  {
    let opts = ClientOptions::new().with_max_message_size(LIMIT_CAP);
    let (mut ws, _resp) = tokio::time::timeout(IO_TIMEOUT, connect(echo_url, opts))
      .await
      .expect("connect client-limit timeout")
      .expect("connect client-limit");
    tokio::time::timeout(IO_TIMEOUT, ws.send_text("cmd:send-oversize"))
      .await
      .expect("send oversize cmd timeout")
      .expect("send oversize cmd");
    let outcome = tokio::time::timeout(IO_TIMEOUT, ws.next())
      .await
      .expect("recv client-limit timeout");
    match outcome {
      Some(Err(Error::Protocol(CloseCode::MessageTooBig))) | Some(Err(Error::Assemble(_))) => {}
      other => panic!("{label}: expected client MessageTooBig/Assemble error, got {other:?}"),
    }
  }

  println!("fulmar-reactor client vs {label}: PASS");
}

#[tokio::test]
#[ignore]
async fn vs_node_ws() {
  let base = std::env::var("FULMAR_WS_NODE_URL").expect("FULMAR_WS_NODE_URL");
  let base = base.trim_end_matches('/');
  run_suite(
    "node-ws",
    &format!("{base}/echo"),
    &format!("{base}/no-deflate"),
    &format!("{base}/limit"),
  )
  .await;
}

#[tokio::test]
#[ignore]
async fn vs_go_coder_websocket() {
  let base = std::env::var("FULMAR_WS_GO_URL").expect("FULMAR_WS_GO_URL");
  let base = base.trim_end_matches('/');
  run_suite(
    "go-coder-websocket",
    &format!("{base}/echo"),
    &format!("{base}/no-deflate"),
    &format!("{base}/limit"),
  )
  .await;

  // Also verify clean 1009 close code from coder/websocket when the oversize frame fits within
  // the server's initial read buffer (2 KiB limit, 3 KiB message).
  let (mut ws, _resp) = tokio::time::timeout(
    IO_TIMEOUT,
    connect(
      &format!("{base}/limit-small"),
      ClientOptions::new().with_max_message_size(MAX_MSG),
    ),
  )
  .await
  .expect("connect limit-small timeout")
  .expect("connect limit-small");
  let _ = tokio::time::timeout(IO_TIMEOUT, ws.send_binary(&pattern_bytes(3072))).await;
  let outcome = tokio::time::timeout(IO_TIMEOUT, ws.next())
    .await
    .expect("recv limit-small timeout");
  assert!(
    outcome.is_none(),
    "go-coder-websocket /limit-small expected clean close, got {outcome:?}"
  );
  assert_eq!(
    ws.closed().expect("closed").code(),
    CloseCode::MessageTooBig
  );
}

#[tokio::test]
#[ignore]
async fn vs_python_websockets() {
  let echo = std::env::var("FULMAR_WS_PY_ECHO_URL").expect("FULMAR_WS_PY_ECHO_URL");
  let no_deflate = std::env::var("FULMAR_WS_PY_NODEFLATE_URL").expect("FULMAR_WS_PY_NODEFLATE_URL");
  let limit = std::env::var("FULMAR_WS_PY_LIMIT_URL").expect("FULMAR_WS_PY_LIMIT_URL");
  run_suite("python-websockets", &echo, &no_deflate, &limit).await;

  // Also verify default DeflateOffer::new() against Python websockets (which picks
  // client_max_window_bits=12): inbound compressed messages inflate cleanly while outbound
  // compressed sends report CompressionUnavailable and plain sends succeed.
  let (mut ws, resp) = tokio::time::timeout(
    IO_TIMEOUT,
    connect(
      &echo,
      ClientOptions::new()
        .with_max_message_size(MAX_MSG)
        .with_deflate(DeflateOffer::new()),
    ),
  )
  .await
  .expect("connect py default-deflate timeout")
  .expect("connect py default-deflate");
  let params = resp.deflate().expect("deflate negotiated");
  assert!(
    params.client_max_window_bits() < 15,
    "expected Python websockets default sub-15 client window, got {}",
    params.client_max_window_bits()
  );
  let err = tokio::time::timeout(IO_TIMEOUT, ws.send_text_compressed("test"))
    .await
    .expect("send_text_compressed timeout")
    .expect_err("sub-15 outbound window returns CompressionUnavailable");
  assert!(
    matches!(
      err,
      Error::Encode(fulmar_reactor::proto::connection::EncodeError::CompressionUnavailable)
    ),
    "unexpected error: {err:?}"
  );
  tokio::time::timeout(IO_TIMEOUT, ws.send_text("cmd:send-frag-1m-bin"))
    .await
    .expect("send plain cmd timeout")
    .expect("send plain cmd");
  match tokio::time::timeout(IO_TIMEOUT, ws.next())
    .await
    .expect("recv compressed 1M frag timeout")
  {
    Some(Ok(Message::Binary(got))) => assert_eq!(&got[..], &pattern_bytes(ONE_MIB)[..]),
    other => panic!("expected 1M compressed frag bin, got {other:?}"),
  }
  let closed = tokio::time::timeout(IO_TIMEOUT, ws.close(CloseCode::Normal, "done"))
    .await
    .expect("close timeout")
    .expect("close");
  assert_eq!(closed.code(), CloseCode::Normal);
  assert!(closed.clean());
}
