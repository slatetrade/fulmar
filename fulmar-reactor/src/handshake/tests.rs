use super::*;
use crate::duplex::{Pipe, duplex};
use agnostic_lite::tokio::TokioRuntime;
use websocket_proto::handshake::h1::Accept;

// The driver layer is covered here, over the in-memory duplex, including the
// `accept_pending` accept and reject round-trips; tests/loopback.rs drives the
// same entry points over real TCP.

/// `Duplex` is a `Send` bound, and a server that authorizes before answering
/// holds the pending accept across an await — usually on a spawned task. What
/// the pending accept now carries — an advanced `ServerHandshake` holding its
/// own validated answer — must not take that away.
const _: fn() = || {
  fn is_send<T: Send>() {}
  is_send::<crate::PendingAccept<TokioRuntime, Pipe>>();
};

#[tokio::test]
async fn client_and_server_handshake_over_duplex() {
  let (client_stream, server_stream) = duplex();
  let opts = ClientOptions::default().with_subprotocols(["chat"]);
  let client = tokio::spawn(async move {
    let (_stream, outcome) = drive_client(client_stream, "example.com", "/chat", &opts)
      .await
      .unwrap();
    outcome
  });
  let acc = AcceptOptions::default().with_supported_subprotocols(["chat"]);
  let mut stream = server_stream;
  let pending = drive_server_request(&mut stream, &acc).await.unwrap();
  assert_eq!(pending.summary.path(), "/chat");
  assert_eq!(pending.summary.host(), "example.com");
  let (_stream, server) = finish_accept(
    stream,
    pending.handshake,
    pending.summary,
    pending.buffered,
    &acc,
  )
  .await
  .unwrap();
  let client = client.await.unwrap();
  assert_eq!(client.negotiated.subprotocol(), Some("chat"));
  assert_eq!(server.negotiated.subprotocol(), Some("chat"));
  assert_eq!(server.summary.path(), "/chat");
  assert!(client.leftover.is_empty());
  assert!(server.leftover.is_empty());
}

/// The other half of what the pending accept carries: RFC 6455 §4.2.2 step 5
/// lets the server answer an otherwise valid request with a non-101, and that
/// answer is written through the SAME connection that classified the request —
/// a tunnel that never read one has nothing to refuse. So the handshake has to
/// travel to the rejection exactly as it travels to the 101.
#[tokio::test]
async fn pending_accept_can_reject_before_the_upgrade() {
  let (client_stream, server_stream) = duplex();
  let client = tokio::spawn(async move {
    crate::client::<TokioRuntime, _>(
      client_stream,
      "intruder.example",
      "/admin",
      ClientOptions::default(),
    )
    .await
    .map(|_| ())
  });
  let pending = crate::accept_pending::<TokioRuntime, _>(server_stream, AcceptOptions::default())
    .await
    .unwrap();
  // The caller inspects the request BEFORE anything is written…
  assert_eq!(pending.request().path(), "/admin");
  assert_eq!(pending.request().host(), "intruder.example");
  // …and turns it away without establishing the connection. `finish_reject`
  // drops the transport when it returns, so a rejection that never reached the
  // wire ends the client's read rather than parking it.
  pending.reject(403, "Forbidden").await.unwrap();
  let err = client.await.unwrap().unwrap_err();
  assert!(
    matches!(err, ConnectError::Rejected { status: 403, .. }),
    "{err:?}"
  );
}

/// A request that broke a WebSocket rule, in the one shape RFC 6455 §4.2.2
/// answers with something other than a 400: "If the server doesn't support the
/// requested version, it MUST respond with a `Sec-WebSocket-Version` header
/// field ... containing the version(s) the server is capable of". A driver that
/// dropped the transport would leave the client unable to tell an unsupported
/// version from a dead server, and with nothing to retry with.
#[tokio::test]
async fn an_unsupported_version_is_answered_with_426_rather_than_a_close() {
  const REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 8\r\n\r\n";

  let (mut client, mut server) = duplex();
  client.write_all(REQUEST).await.unwrap();
  client.flush().await.unwrap();

  let err = drive_server_request(&mut server, &AcceptOptions::default())
    .await
    .unwrap_err();
  // The caller is told why the HANDSHAKE failed. Writing the refusal is
  // best-effort and never becomes the reported fault.
  assert!(
    matches!(
      err,
      AcceptError::Handshake(ServerHandshakeError::UnsupportedVersion)
    ),
    "{err:?}"
  );
  drop(server);

  let mut answer = Vec::new();
  client.read_to_end(&mut answer).await.unwrap();
  let answer = String::from_utf8(answer).unwrap();
  assert!(
    answer.starts_with("HTTP/1.1 426 Upgrade Required\r\n"),
    "{answer}"
  );
  assert!(
    answer.contains("\r\nSec-WebSocket-Version: 13\r\n"),
    "{answer}"
  );
}

/// RFC 6455 §4.2.1: a server that stops processing a handshake "MUST stop
/// processing the client's handshake and return an HTTP response with an
/// appropriate error code (such as 400 Bad Request)" — and the fault here is
/// HTTP's (whitespace before the field colon, RFC 9112 §5.1), read by
/// h1-proto rather than by this layer. The connection is left reject-only
/// precisely so the answer is still writable.
#[tokio::test]
async fn a_malformed_request_is_answered_with_400_rather_than_a_close() {
  let (mut client, mut server) = duplex();
  client
    .write_all(b"GET /chat HTTP/1.1\r\nHost : example.com\r\n\r\n")
    .await
    .unwrap();
  client.flush().await.unwrap();

  let err = drive_server_request(&mut server, &AcceptOptions::default())
    .await
    .unwrap_err();
  assert!(
    matches!(err, AcceptError::Handshake(ServerHandshakeError::Http(_))),
    "{err:?}"
  );
  drop(server);

  let mut answer = Vec::new();
  client.read_to_end(&mut answer).await.unwrap();
  let answer = String::from_utf8(answer).unwrap();
  assert!(
    answer.starts_with("HTTP/1.1 400 Bad Request\r\n"),
    "{answer}"
  );
  assert!(answer.contains("\r\nConnection: close\r\n"), "{answer}");
}

/// The property the pipelined leftover exists for: RFC 6455 §4.1 lets a client
/// send frames the moment its request is out, so the first frame can share a
/// segment with the handshake. Those bytes are read by the handshake driver and
/// have to reach the connection machine, not be dropped with the read buffer.
#[tokio::test]
async fn a_frame_sent_with_the_request_survives_the_accept() {
  const REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n";
  // A masked text frame carrying "abc" (RFC 6455 §5.3: a client MUST mask).
  const FRAME: &[u8] = &[0x81, 0x83, 0x37, 0xfa, 0x21, 0x3d, 0x56, 0x98, 0x42];

  let (mut client, server_stream) = duplex();
  let mut segment = REQUEST.to_vec();
  segment.extend_from_slice(FRAME);
  // ONE write: the request and the frame reach the server together, so the
  // handshake's read buffer necessarily holds both.
  client.write_all(&segment).await.unwrap();
  client.flush().await.unwrap();

  let pending = crate::accept_pending::<TokioRuntime, _>(server_stream, AcceptOptions::default())
    .await
    .unwrap();
  assert_eq!(pending.request().path(), "/chat");
  let (mut ws, _summary) = pending.accept().await.unwrap();
  // The client end goes away once it has been answered. The frame is already
  // in the connection's hands if the leftover survived, so a driver that
  // dropped it reports the close here instead of blocking for a frame that
  // was sent long ago.
  drop(client);
  let msg = ws.next().await.unwrap().unwrap();
  assert_eq!(msg, crate::Message::Text("abc".into()));
}

/// RFC 9110 §15.2 lets any number of 1xx responses precede the final one, and
/// `ClientProgress::Interim` reports how far the buffer advanced past each.
/// Advancing is the whole point: a driver that lost the offset would re-offer
/// the same head and read it forever — a HANG rather than a failed assertion,
/// which is the worst thing to leave uncovered in CI.
///
/// Two interims, of different lengths, glued to the 101 in ONE segment: the
/// offset has to ACCUMULATE (`start += consumed`), and everything after the
/// first is served out of the buffer the driver already holds rather than out
/// of a fresh read.
#[tokio::test]
async fn interim_responses_before_the_switch_are_consumed_not_re_read() {
  let (client_stream, mut server) = duplex();
  let opts = ClientOptions::default();
  let client = tokio::spawn(async move {
    drive_client(client_stream, "example.com", "/", &opts)
      .await
      .map(|(_stream, outcome)| outcome)
  });

  // A real server side, so the 101 carries the accept value for the key this
  // client actually generated.
  let mut hs = ServerHandshake::new();
  let mut acc: Vec<u8> = Vec::new();
  let mut chunk = vec![0u8; 4096];
  loop {
    let got = server.read(&mut chunk).await.unwrap();
    assert!(got > 0, "the request reached the server");
    acc.extend_from_slice(chunk.get(..got).unwrap_or(&[]));
    match hs.handle(&acc).unwrap() {
      ServerProgress::NeedMore => continue,
      ServerProgress::Upgrade(mut pending) => {
        pending.validate_accept(&Accept::new()).unwrap();
        break;
      }
      other => panic!("expected an upgrade request, got {other:?}"),
    }
  }
  let mut response = vec![0u8; 4096];
  let (n, _) = hs
    .encode_response(&ExtraHeaders::new(), &mut response)
    .unwrap();

  let mut segment = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n".to_vec();
  segment.extend_from_slice(response.get(..n).unwrap_or(&[]));
  server.write_all(&segment).await.unwrap();
  server.flush().await.unwrap();

  let outcome = client.await.unwrap().unwrap();
  // Both interims were consumed where they sat: the frame stream starts after
  // the 101, so anything mis-counted would surface as leftover bytes here.
  assert!(outcome.leftover.is_empty(), "{:?}", outcome.leftover);
}

/// Regression: consuming an interim response used to advance a cursor and
/// nothing else, so the bytes behind it stayed in `acc` while later reads kept
/// appending — and RFC 9110 §15.2 puts no limit on how many interim responses
/// may precede the answer, so a hostile server grew the buffer until the client
/// ran out of memory. The cursor was chosen over a drain to avoid a memmove;
/// that trade bought unbounded growth.
///
/// This is the client loop's own buffer arithmetic, run for far more rounds
/// than the interim bound allows: the retained capacity is the assertion, and
/// without the drop it would be the whole 4 MiB this feeds through.
#[test]
fn consumed_interim_bytes_leave_the_accumulator() {
  let mut acc: Vec<u8> = Vec::with_capacity(READ_CHUNK);
  let mut start = 0usize;
  let head = vec![b'x'; READ_CHUNK];
  for _ in 0..1024 {
    acc.extend_from_slice(&head); // one read
    start = start.saturating_add(head.len()); // …classified as one interim
    drop_consumed(&mut acc, &mut start);
  }
  assert_eq!(start, 0);
  assert!(acc.is_empty());
  assert!(
    acc.capacity() <= READ_CHUNK.saturating_mul(2),
    "the accumulator retained {} bytes across 1024 interim responses",
    acc.capacity()
  );

  // A read that carried an interim AND the head behind it keeps the suffix:
  // dropping the consumed prefix must not drop the answer glued to it.
  let mut acc = b"interim-headHTTP/1.1 101 ...".to_vec();
  let mut start = "interim-head".len();
  drop_consumed(&mut acc, &mut start);
  assert_eq!(acc, b"HTTP/1.1 101 ...");
  assert_eq!(start, 0);

  // Panic-free at the edges: nothing consumed, and everything consumed.
  let mut acc = b"abc".to_vec();
  let mut start = 0usize;
  drop_consumed(&mut acc, &mut start);
  assert_eq!(acc, b"abc");
  let mut start = acc.len();
  drop_consumed(&mut acc, &mut start);
  assert!(acc.is_empty());
}

/// Compacting bounds the MEMORY an endless 1xx stream costs, not the WORK: RFC
/// 9110 §15.2 lets a server send interim responses forever, and a client that
/// obeys that literally never returns — a connect that hangs with nothing to
/// report. The driver stops at `MAX_INTERIM_RESPONSES` and says so.
#[tokio::test]
async fn a_server_that_streams_interim_responses_is_refused_rather_than_read_forever() {
  let (client_stream, mut server) = duplex();
  let opts = ClientOptions::default();
  let client = tokio::spawn(async move {
    drive_client(client_stream, "example.com", "/", &opts)
      .await
      .map(|_| ())
  });
  let mut sink = vec![0u8; 4096];
  assert!(
    server.read(&mut sink).await.unwrap() > 0,
    "the request reached the server"
  );

  // One head per write, so they reach the client across separate reads. Past
  // the bound the client is gone and its end of the pipe is closed, which is
  // the refusal arriving rather than a fault of the test.
  for _ in 0..=MAX_INTERIM_RESPONSES {
    if server
      .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n")
      .await
      .is_err()
    {
      break;
    }
    let _ = server.flush().await;
  }

  // Then the transport ends. The bound has already fired by now, so this
  // changes nothing about the outcome — it is here so that losing the bound
  // FAILS this test with an EOF instead of hanging CI forever, which is the
  // shape of the defect being pinned.
  drop(server);

  let err = client.await.unwrap().unwrap_err();
  assert!(
    matches!(
      err,
      ConnectError::TooManyInterimResponses {
        limit: MAX_INTERIM_RESPONSES
      }
    ),
    "{err:?}"
  );
}

/// A refusal is an ANSWER, not a fault. A driver that mistook it for "read
/// more" would loop until the peer closed and report the close instead — so
/// the server here closes right after refusing, and the assertion is that the
/// status survived rather than an `UnexpectedEof` taking its place.
#[tokio::test]
async fn a_refusal_reaches_the_caller_as_rejected_not_as_an_eof() {
  let (client_stream, server_stream) = duplex();
  let opts = ClientOptions::default();
  let client = tokio::spawn(async move {
    drive_client(client_stream, "example.com", "/", &opts)
      .await
      .map(|_| ())
  });
  use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
  let mut server_stream = server_stream;
  let mut sink = vec![0u8; 4096];
  assert!(
    server_stream.read(&mut sink).await.unwrap() > 0,
    "the request reached the server"
  );
  server_stream
    .write_all(
      b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"fulmar\"\r\n\
Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
  server_stream.flush().await.unwrap();
  drop(server_stream);
  let err = client.await.unwrap().unwrap_err();
  let ConnectError::Rejected {
    status: 401, head, ..
  } = err
  else {
    panic!("expected 401 Rejected, got {err:?}");
  };
  assert_eq!(
    head.view().header("www-authenticate"),
    Some(b"Basic realm=\"fulmar\"".as_slice())
  );
}

#[tokio::test]
async fn rejected_status_surfaces_as_rejected() {
  let (client_stream, server_stream) = duplex();
  let opts = ClientOptions::default();
  let client = tokio::spawn(async move {
    drive_client(client_stream, "example.com", "/", &opts)
      .await
      .map(|_| ())
  });
  // Swallow the request (any prefix will do), answer with a 403.
  use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
  let mut server_stream = server_stream;
  let mut sink = vec![0u8; 4096];
  let swallowed = server_stream.read(&mut sink).await.unwrap();
  assert!(swallowed > 0, "the request reached the server");
  server_stream
    .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
    .await
    .unwrap();
  server_stream.flush().await.unwrap();
  let err = client.await.unwrap().unwrap_err();
  assert!(matches!(err, ConnectError::Rejected { status: 403, .. }));
}

#[tokio::test]
async fn rejected_429_carries_retry_after_and_redacts_head_in_debug() {
  use crate::debug_probe::assert_withholds_all;
  use http_semantics::retry_after::{RetryAfter, parse_retry_after};
  use std::time::Duration;

  const RAW_429: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\n\
Retry-After: 5\r\n\
Set-Cookie: secret=abc123\r\n\
X-Request-Id: r-42\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n";

  let (client_stream, mut server_stream) = duplex();
  let client = tokio::spawn(async move {
    crate::client::<TokioRuntime, _>(
      client_stream,
      "example.com",
      "/limited",
      ClientOptions::new(),
    )
    .await
    .map(|_| ())
  });

  let mut sink = vec![0u8; 4096];
  let got = tokio::time::timeout(Duration::from_secs(5), server_stream.read(&mut sink))
    .await
    .unwrap()
    .unwrap();
  assert!(got > 0, "the request reached the server");
  tokio::time::timeout(Duration::from_secs(5), async {
    server_stream.write_all(RAW_429).await.unwrap();
    server_stream.flush().await.unwrap();
  })
  .await
  .unwrap();
  drop(server_stream);

  let err = tokio::time::timeout(Duration::from_secs(5), client)
    .await
    .unwrap()
    .unwrap()
    .unwrap_err();
  assert_eq!(
    err.to_string(),
    "server rejected the upgrade with status 429"
  );
  assert_withholds_all(&err, RAW_429, &["secret=abc123", "abc123", "r-42"]);

  let ConnectError::Rejected {
    status: 429, head, ..
  } = &err
  else {
    panic!("expected 429 Rejected, got {err:?}");
  };
  let view = head.view();
  let retry_after = view.header("retry-after");
  assert_eq!(retry_after, Some(b"5".as_slice()));
  assert_eq!(
    parse_retry_after(retry_after.unwrap()),
    Ok(RetryAfter::Delay(5))
  );
  assert_eq!(
    view.header("set-cookie"),
    Some(b"secret=abc123".as_slice()),
    "control: the head holds the cookie value"
  );
  assert_eq!(
    view.header("x-request-id"),
    Some(b"r-42".as_slice()),
    "control: the head holds the request id"
  );
}

#[tokio::test]
async fn connect_response_carries_101_head_and_redacts_debug() {
  use crate::debug_probe::assert_withholds_all;
  use std::time::Duration;

  let (client_stream, mut server) = duplex();
  let client = tokio::spawn(async move {
    crate::client::<TokioRuntime, _>(
      client_stream,
      "example.com",
      "/chat",
      ClientOptions::new().with_subprotocols(["subproto-marker"]),
    )
    .await
  });

  let raw_101 = tokio::time::timeout(Duration::from_secs(5), async {
    let mut hs = ServerHandshake::new();
    let mut acc = Vec::new();
    let mut chunk = vec![0u8; 4096];
    loop {
      let got = server.read(&mut chunk).await.unwrap();
      assert!(got > 0, "the request reached the server");
      acc.extend_from_slice(&chunk[..got]);
      match hs.handle(&acc).unwrap() {
        ServerProgress::NeedMore => continue,
        ServerProgress::Upgrade(mut pending) => {
          let accept = Accept::new().with_subprotocol(Some("subproto-marker"));
          pending.validate_accept(&accept).unwrap();
          break;
        }
        other => panic!("expected an upgrade request, got {other:?}"),
      }
    }
    let extras = [("Set-Cookie", "session=xyz789"), ("X-Request-Id", "r-42")];
    let mut response = vec![0u8; 4096];
    let (n, _) = hs
      .encode_response(&ExtraHeaders::from(extras.as_slice()), &mut response)
      .unwrap();
    response.truncate(n);
    server.write_all(&response).await.unwrap();
    server.flush().await.unwrap();
    response
  })
  .await
  .unwrap();

  let (_ws, response) = tokio::time::timeout(Duration::from_secs(5), client)
    .await
    .unwrap()
    .unwrap()
    .unwrap();
  assert_eq!(
    response.subprotocol(),
    Some("subproto-marker"),
    "control: the subprotocol was negotiated"
  );
  assert_eq!(
    response.head().view().header("set-cookie"),
    Some(b"session=xyz789".as_slice())
  );
  assert_eq!(
    response.head().view().header("x-request-id"),
    Some(b"r-42".as_slice()),
    "control: the head holds the request id"
  );
  assert_withholds_all(
    &response,
    &raw_101,
    &["subproto-marker", "session=xyz789", "xyz789", "r-42"],
  );
}

#[tokio::test]
async fn client_request_head_grows_up_to_max_head_bytes_and_refuses_above() {
  use std::time::Duration;

  let overhead = match ClientHandshake::new(
    ProtoClientOptions::new("example.com", "/chat").with_extra_headers(&[("X-Filler", "")]),
    &mut rand::rng(),
  )
  .unwrap()
  .encode_request(&mut [])
  {
    Err((_, ClientHandshakeError::BufferTooSmall(d))) => d.needed(),
    other => panic!("empty buffer must report exact needed size, got {other:?}"),
  };

  for target in [READ_CHUNK + 1, MAX_HEAD_BYTES] {
    let filler = "f".repeat(target - overhead);
    let opts = ClientOptions::new().with_extra_header("X-Filler", filler.as_str());
    let (client_stream, mut server) = duplex();
    let client = tokio::spawn(async move {
      crate::client::<TokioRuntime, _>(client_stream, "example.com", "/chat", opts).await
    });

    let raw_request = tokio::time::timeout(Duration::from_secs(5), async {
      let mut hs = ServerHandshake::new();
      let mut acc = Vec::new();
      let mut chunk = vec![0u8; 4096];
      loop {
        let got = server.read(&mut chunk).await.unwrap();
        assert!(got > 0, "the request reached the server");
        acc.extend_from_slice(&chunk[..got]);
        match hs.handle(&acc).unwrap() {
          ServerProgress::NeedMore => continue,
          ServerProgress::Upgrade(mut pending) => {
            pending.validate_accept(&Accept::new()).unwrap();
            break;
          }
          other => panic!("expected an upgrade request, got {other:?}"),
        }
      }
      let mut response = vec![0u8; 4096];
      let (n, _) = hs
        .encode_response(&ExtraHeaders::new(), &mut response)
        .unwrap();
      server.write_all(&response[..n]).await.unwrap();
      server.flush().await.unwrap();
      acc
    })
    .await
    .unwrap();

    let (_ws, _resp) = tokio::time::timeout(Duration::from_secs(5), client)
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    assert_eq!(raw_request.len(), target);
    assert!(
      crate::debug_probe::contains(&raw_request, filler.as_bytes()),
      "the server's raw bytes must hold the whole filler for {target}-byte head"
    );
  }

  let over_filler = "g".repeat((MAX_HEAD_BYTES + 1) - overhead);
  let opts = ClientOptions::new().with_extra_header("X-Filler", over_filler);
  let (client_stream, mut server) = duplex();
  let err = tokio::time::timeout(
    Duration::from_secs(5),
    crate::client::<TokioRuntime, _>(client_stream, "example.com", "/chat", opts),
  )
  .await
  .unwrap()
  .unwrap_err();
  let ConnectError::Handshake(ClientHandshakeError::BufferTooSmall(d)) = err else {
    panic!("expected Handshake(BufferTooSmall), got {err:?}");
  };
  assert_eq!(d.needed(), MAX_HEAD_BYTES + 1);
  assert_eq!(d.have(), MAX_HEAD_BYTES);

  let mut received = Vec::new();
  let n = tokio::time::timeout(Duration::from_secs(5), server.read_to_end(&mut received))
    .await
    .unwrap()
    .unwrap();
  assert_eq!(n, 0);
  assert!(received.is_empty());
}

/// Sixty subprotocol offers survive the driver.
///
/// Regression: websocket-proto emitted one `Sec-WebSocket-Protocol` field LINE
/// per offer, so sixty of them made a sixty-five-line head — one past the
/// `MAX_HEADERS = 64` that h1-proto's scanner, which is what this driver's
/// server side reads with, refuses. The client wrote the request happily and
/// the failure landed on the peer.
#[tokio::test]
async fn sixty_subprotocol_offers_survive_the_driver() {
  let names: Vec<String> = (0..60).map(|i| format!("p{i}")).collect();
  let (client_stream, server_stream) = duplex();
  let opts = ClientOptions::default().with_subprotocols(names.clone());
  let client = tokio::spawn(async move {
    let (_stream, outcome) = drive_client(client_stream, "example.com", "/chat", &opts)
      .await
      .unwrap();
    outcome
  });
  // The LAST offer, so a server that saw only the head's first element would
  // not have it to select.
  let acc = AcceptOptions::default().with_supported_subprotocols(["p59"]);
  let mut stream = server_stream;
  let pending = drive_server_request(&mut stream, &acc).await.unwrap();
  let (_stream, server) = finish_accept(
    stream,
    pending.handshake,
    pending.summary,
    pending.buffered,
    &acc,
  )
  .await
  .unwrap();
  let client = client.await.unwrap();
  assert_eq!(client.negotiated.subprotocol(), Some("p59"));
  assert_eq!(server.negotiated.subprotocol(), Some("p59"));
}

// What no `Debug` of a pending accept or its summary may print: the stream, a
// frame the client pipelined behind its request, the fields and headers of the
// request (including Authorization and Cookie), and what the options carry.
const MARKERS: [&str; 9] = [
  "STREAM-MARKER",
  "FRAME-MARKER",
  "PATH-MARKER",
  "QUERY-MARKER",
  "HOST-MARKER",
  "ORIGIN-MARKER",
  "OFFER-MARKER",
  "COOKIE-MARKER",
  "AUTH-MARKER",
];

/// A caller's stream that prints, as a transport can, what it holds.
struct Leaky;

impl core::fmt::Debug for Leaky {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("STREAM-MARKER")
  }
}

/// A caller's stream with no `Debug` impl at all.
struct Opaque;

fn scanned_request_head(raw: &[u8]) -> OwnedHead {
  let mut hs = ServerHandshake::new();
  match hs.handle(raw).expect("valid fixture request") {
    ServerProgress::Upgrade(pending) => OwnedHead::from(*pending.request().head()),
    other => panic!("expected upgrade request, got {other:?}"),
  }
}

const MARKED_REQUEST_HEAD: &[u8] = b"GET /PATH-MARKER?token=QUERY-MARKER HTTP/1.1\r\n\
Host: HOST-MARKER.example\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\
Origin: https://ORIGIN-MARKER.example\r\n\
Authorization: Bearer AUTH-MARKER\r\n\
Cookie: s=COOKIE-MARKER\r\n\r\n";

const BARE_REQUEST_HEAD: &[u8] = b"GET / HTTP/1.1\r\n\
Host: h\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n";

fn marked_summary() -> crate::RequestSummary {
  crate::RequestSummary {
    path: SmolStr::new("/PATH-MARKER"),
    query: Some(SmolStr::new("token=QUERY-MARKER")),
    host: SmolStr::new("HOST-MARKER.example"),
    origin: Some(SmolStr::new("https://ORIGIN-MARKER.example")),
    head: scanned_request_head(MARKED_REQUEST_HEAD),
  }
}

fn marked_options() -> AcceptOptions {
  AcceptOptions::default()
    .with_supported_subprotocols(["OFFER-MARKER"])
    .with_extra_header("Set-Cookie", "s=COOKIE-MARKER")
}

#[test]
fn request_summary_debug_prints_lengths_and_flags_and_no_value() {
  use crate::debug_probe::assert_withholds_all;

  let summary = marked_summary();
  let input = MARKERS.join(" ");
  assert_withholds_all(&summary, input.as_bytes(), &MARKERS);
  assert_eq!(
    summary.path(),
    "/PATH-MARKER",
    "the control: the summary holds it"
  );
  assert_eq!(
    summary.head().view().header("authorization"),
    Some(b"Bearer AUTH-MARKER".as_slice()),
    "the control: the summary head holds Authorization"
  );
  assert_eq!(
    summary.head().view().header("cookie"),
    Some(b"s=COOKIE-MARKER".as_slice()),
    "the control: the summary head holds Cookie"
  );
  assert_eq!(
    format!("{summary:?}"),
    format!(
      "RequestSummary {{ path_len: {}, has_query: true, host_len: {}, has_origin: true, \
       head: OwnedHead {{ block_len: {}, field_count: 8, .. }}, .. }}",
      summary.path().len(),
      summary.host().len(),
      MARKED_REQUEST_HEAD.len()
    )
  );

  let bare = crate::RequestSummary {
    path: SmolStr::new("/"),
    query: None,
    host: SmolStr::new("h"),
    origin: None,
    head: scanned_request_head(BARE_REQUEST_HEAD),
  };
  assert_eq!(
    format!("{bare:?}"),
    format!(
      "RequestSummary {{ path_len: 1, has_query: false, host_len: 1, has_origin: false, \
       head: OwnedHead {{ block_len: {}, field_count: 5, .. }}, .. }}",
      BARE_REQUEST_HEAD.len()
    )
  );
}

// A pending accept prints its handshake and summary through their own `Debug`
// and the count of bytes the client pipelined, and none of the stream, the
// options or those bytes. It asks nothing of the stream, so a transport with no
// `Debug` prints too, and a transport that prints its buffers is not asked.
#[test]
fn pending_accept_debug_prints_counts_and_no_stream_option_or_peer_byte() {
  use crate::debug_probe::{assert_withholds_all, shows};

  let pending = crate::PendingAccept::<TokioRuntime, Leaky> {
    stream: Leaky,
    handshake: ServerHandshake::new(),
    summary: marked_summary(),
    buffered: b"FRAME-MARKER".to_vec(),
    options: marked_options(),
    _rt: core::marker::PhantomData,
  };
  let input = MARKERS.join(" ");
  assert_withholds_all(&pending, input.as_bytes(), &MARKERS);
  assert!(
    shows(&pending.stream, "STREAM-MARKER"),
    "the control: the stream prints it"
  );
  assert!(
    shows(&pending.buffered, "FRAME-MARKER"),
    "the control: the bytes are held"
  );
  assert!(
    shows(&pending.options.extra_headers, "COOKIE-MARKER"),
    "the control: the options hold the header"
  );

  let debug = format!("{pending:?}");
  assert!(
    debug.starts_with(&format!(
      "PendingAccept {{ buffered_len: {}, handshake: ServerHandshake {{ ",
      pending.buffered.len()
    )),
    "{debug}"
  );
  assert!(
    debug.ends_with(&format!(
      ", summary: RequestSummary {{ path_len: {}, has_query: true, host_len: {}, \
       has_origin: true, head: OwnedHead {{ block_len: {}, field_count: 8, .. }}, .. }}, .. }}",
      pending.summary.path().len(),
      pending.summary.host().len(),
      MARKED_REQUEST_HEAD.len()
    )),
    "{debug}"
  );

  let opaque = crate::PendingAccept::<TokioRuntime, Opaque> {
    stream: Opaque,
    handshake: ServerHandshake::new(),
    summary: marked_summary(),
    buffered: b"FRAME-MARKER".to_vec(),
    options: marked_options(),
    _rt: core::marker::PhantomData,
  };
  assert_eq!(format!("{opaque:?}"), debug);
}

#[tokio::test]
async fn accept_pending_exposes_authorization_and_cookie_for_accept_and_reject() {
  // Case 1: valid Authorization and multiple Cookie headers -> accepted.
  {
    let (client_stream, server_stream) = duplex();
    let opts = ClientOptions::default()
      .with_extra_header("Authorization", "Bearer valid-secret")
      .with_extra_header("Cookie", "sid=abc")
      .with_extra_header("Cookie", "pref=dark");
    let client = tokio::spawn(async move {
      crate::client::<TokioRuntime, _>(client_stream, "api.example", "/ws", opts)
        .await
        .map(|_| ())
    });

    let pending = crate::accept_pending::<TokioRuntime, _>(server_stream, AcceptOptions::default())
      .await
      .unwrap();
    let view = pending.request().head().view();
    let auths: Vec<&[u8]> = view.header_all("authorization").collect();
    assert_eq!(auths, [b"Bearer valid-secret".as_slice()]);
    let cookies: Vec<&[u8]> = view.header_all("cookie").collect();
    assert_eq!(cookies, [b"sid=abc".as_slice(), b"pref=dark".as_slice()]);

    let debug = format!("{:?} {:#?}", pending.request(), pending.request());
    assert!(!debug.contains("valid-secret"), "{debug}");
    assert!(!debug.contains("sid=abc"), "{debug}");

    let (_ws, summary) = pending.accept().await.unwrap();
    assert_eq!(
      summary.head().view().header("authorization"),
      Some(b"Bearer valid-secret".as_slice())
    );
    client.await.unwrap().unwrap();
  }

  // Case 2: unauthorized token -> rejected with 401 before establishing WS.
  {
    let (client_stream, server_stream) = duplex();
    let opts = ClientOptions::default().with_extra_header("Authorization", "Bearer wrong-token");
    let client = tokio::spawn(async move {
      crate::client::<TokioRuntime, _>(client_stream, "api.example", "/ws", opts)
        .await
        .map(|_| ())
    });

    let pending = crate::accept_pending::<TokioRuntime, _>(server_stream, AcceptOptions::default())
      .await
      .unwrap();
    let auths: Vec<&[u8]> = pending
      .request()
      .head()
      .view()
      .header_all("authorization")
      .collect();
    assert_eq!(auths, [b"Bearer wrong-token".as_slice()]);
    pending.reject(401, "Unauthorized").await.unwrap();

    let err = client.await.unwrap().unwrap_err();
    assert!(
      matches!(err, ConnectError::Rejected { status: 401, .. }),
      "{err:?}"
    );
  }

  // Case 3: duplicate Authorization headers -> visible via `header_all` so
  // policy can reject header confusion with 400.
  {
    let (client_stream, server_stream) = duplex();
    let opts = ClientOptions::default()
      .with_extra_header("Authorization", "Bearer valid-secret")
      .with_extra_header("Authorization", "Bearer spoofed");
    let client = tokio::spawn(async move {
      crate::client::<TokioRuntime, _>(client_stream, "api.example", "/ws", opts)
        .await
        .map(|_| ())
    });

    let pending = crate::accept_pending::<TokioRuntime, _>(server_stream, AcceptOptions::default())
      .await
      .unwrap();
    let auths: Vec<&[u8]> = pending
      .request()
      .head()
      .view()
      .header_all("authorization")
      .collect();
    assert_eq!(
      auths,
      [
        b"Bearer valid-secret".as_slice(),
        b"Bearer spoofed".as_slice()
      ]
    );
    pending.reject(400, "Bad Request").await.unwrap();

    let err = client.await.unwrap().unwrap_err();
    assert!(
      matches!(err, ConnectError::Rejected { status: 400, .. }),
      "{err:?}"
    );
  }
}

#[test]
fn answers_are_the_same() {
  use proptest::prelude::*;
  use websocket_proto::handshake::connect::{
    ConnectRequest, Scheme as ConnectScheme, validate_connect_request,
  };

  const POOL: [&str; 6] = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"];

  fn ordered_subset() -> impl Strategy<Value = Vec<&'static str>> {
    Just(POOL.to_vec())
      .prop_shuffle()
      .prop_flat_map(|shuffled| (0..=shuffled.len()).prop_map(move |n| shuffled[..n].to_vec()))
  }

  #[cfg(feature = "deflate")]
  let deflate_strategy = {
    let bits = || {
      prop_oneof![
        Just(None),
        Just(Some(15u8)),
        Just(Some(12u8)),
        Just(Some(8u8))
      ]
    };
    let client = prop::option::of((any::<bool>(), any::<bool>(), bits(), bits()));
    let server = prop::option::of((any::<bool>(), any::<bool>()));
    (client, server)
  };
  #[cfg(not(feature = "deflate"))]
  let deflate_strategy = Just(());

  let strategy = (ordered_subset(), ordered_subset(), deflate_strategy);
  let rt = tokio::runtime::Builder::new_current_thread()
    .build()
    .expect("build current-thread runtime");

  let mut runner = proptest::test_runner::TestRunner::default();
  runner
    .run(&strategy, |(client_subs, server_subs, deflate_cfg)| {
      #[allow(unused_mut)]
      let mut accept_opts =
        AcceptOptions::new().with_supported_subprotocols(server_subs.iter().copied());
      #[allow(unused_mut)]
      let mut h1_client_opts =
        ProtoClientOptions::new("example.com", "/ws").with_subprotocols(&client_subs);
      #[allow(unused_mut)]
      let mut connect_req = ConnectRequest::new(ConnectScheme::Https, "example.com", "/ws")
        .with_subprotocols(&client_subs);

      #[cfg(feature = "deflate")]
      let expected_deflate = {
        use websocket_proto::negotiation::{DeflateOffer, ServerDeflateConfig};

        let (client_deflate, server_deflate) = deflate_cfg;
        if let Some((c_s, c_c, c_sbits, c_cbits)) = client_deflate {
          let offer = DeflateOffer::new()
            .with_server_no_context_takeover(c_s)
            .with_client_no_context_takeover(c_c)
            .with_server_max_window_bits(c_sbits)
            .with_client_max_window_bits(c_cbits);
          h1_client_opts = h1_client_opts.with_deflate(offer);
          connect_req = connect_req.with_deflate(offer);
        }
        if let Some((s_s, s_c)) = server_deflate {
          let cfg = ServerDeflateConfig::new()
            .with_server_no_context_takeover(s_s)
            .with_require_client_no_context_takeover(s_c);
          accept_opts = accept_opts.with_deflate(cfg);
        }
        match (client_deflate, server_deflate) {
          (Some((c_s, c_c, c_sbits, c_cbits)), Some((s_s, s_c)))
            if !c_sbits.is_some_and(|bits| bits < 15) =>
          {
            Some((
              c_s || s_s,
              c_c || s_c,
              c_sbits.unwrap_or(15),
              c_cbits.unwrap_or(15),
            ))
          }
          _ => None,
        }
      };
      #[cfg(not(feature = "deflate"))]
      let _ = deflate_cfg;

      // Reference rule: first client offer that the server supports.
      let expected_sub = client_subs
        .iter()
        .copied()
        .find(|offer| server_subs.contains(offer));

      // Encode one h1 upgrade request for both `answer_to` and `accept`.
      let client_hs = ClientHandshake::new(h1_client_opts, &mut rand::rng()).unwrap();
      let mut req_buf = vec![0u8; 4096];
      let (req_len, mut pending_client) = client_hs.encode_request(&mut req_buf).unwrap();

      // 1. `AcceptOptions::answer_to` on an h1 `RequestView`.
      let mut server_hs = ServerHandshake::new();
      {
        let ServerProgress::Upgrade(mut pending) = server_hs.handle(&req_buf[..req_len]).unwrap()
        else {
          panic!("valid request must classify as Upgrade");
        };
        let h1_accept = accept_opts.answer_to(&pending.request());
        pending.validate_accept(&h1_accept).unwrap();
      }
      let mut resp_buf = vec![0u8; 4096];
      let (_resp_len, neg_h1) = server_hs
        .encode_response(&ExtraHeaders::new(), &mut resp_buf)
        .unwrap();

      // 2. `AcceptOptions::answer_to_connect` on the same offer as an extended CONNECT.
      let connect_headers = connect_req.headers().unwrap();
      let pairs: Vec<(&str, &str)> = connect_headers.iter().collect();
      let connect_view = validate_connect_request(&pairs).unwrap();
      let connect_accept = accept_opts.answer_to_connect(&connect_view);
      let (_connect_resp_headers, neg_connect) = connect_accept.headers_for(&connect_view).unwrap();

      // 3. What `accept` writes onto the wire over a duplex stream.
      let neg_accept = rt.block_on(async {
        let (mut c_pipe, s_pipe) = duplex();
        c_pipe.write_all(&req_buf[..req_len]).await.unwrap();
        c_pipe.flush().await.unwrap();
        let (ws, _summary) = crate::accept::<TokioRuntime, _>(s_pipe, accept_opts)
          .await
          .unwrap();
        drop(ws);
        let mut resp_bytes = Vec::new();
        c_pipe.read_to_end(&mut resp_bytes).await.unwrap();
        match pending_client.handle(&resp_bytes).unwrap() {
          ClientProgress::Complete { complete, .. } => complete.into_negotiated(),
          other => panic!("expected Complete 101, got {other:?}"),
        }
      });

      prop_assert_eq!(neg_h1, neg_connect);
      prop_assert_eq!(neg_h1, neg_accept);
      prop_assert_eq!(neg_h1.subprotocol(), expected_sub);

      #[cfg(feature = "deflate")]
      match expected_deflate {
        None => prop_assert_eq!(neg_h1.deflate(), None),
        Some((exp_s_nct, exp_c_nct, exp_s_bits, exp_c_bits)) => {
          let got = neg_h1.deflate().expect("deflate must be negotiated");
          prop_assert_eq!(got.server_no_context_takeover(), exp_s_nct);
          prop_assert_eq!(got.client_no_context_takeover(), exp_c_nct);
          prop_assert_eq!(got.server_max_window_bits(), exp_s_bits);
          prop_assert_eq!(got.client_max_window_bits(), exp_c_bits);
        }
      }

      Ok(())
    })
    .unwrap();
}
