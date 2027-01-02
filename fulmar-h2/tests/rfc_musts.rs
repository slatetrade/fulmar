//! Integration tests for normative HTTP/2 requirements in `fulmar-h2` (RFC 9113, RFC 8441).

mod peer;

use fulmar_h2::{
  Options,
  engine::{BodyRule, Client, Engine, Inbound, RequestSettings, Server, Stage},
};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, Method, Request, ResponseHead, StatusCode,
};
use h2_proto::{
  CLIENT_CONNECTION_PREFACE, FRAME_HEADER_LEN, H2Error, Role, StreamId,
  frame::{Flags, FrameHeader, FrameType, encode_header},
};
use peer::{ClientPeer, Peer, hpack_literal_new, raw_headers_frame, raw_settings_empty};
use std::{io::IoSlice, time::Instant};

fn read_out<R: Role, B: AsRef<[u8]>>(engine: &Engine<R, B>) -> Vec<u8> {
  let mut buf = Vec::with_capacity(engine.outbound().len());
  let mut slices = [IoSlice::new(&[]); 64];
  let n = engine.outbound().slices(&mut slices);
  for s in &slices[..n] {
    buf.extend_from_slice(s);
  }
  buf
}

fn take_all<R: Role, B: AsRef<[u8]>>(
  engine: &mut Engine<R, B>,
  now: Instant,
  exposed: &mut u64,
) -> Vec<u8> {
  let bytes = read_out(engine);
  if !bytes.is_empty() {
    engine.taken(bytes.len()).expect("taken");
    *exposed += bytes.len() as u64;
    engine.written(now, *exposed, *exposed);
  }
  bytes
}

fn flush_client_to_peer(
  engine: &mut Engine<Client, Bytes>,
  peer: &mut Peer,
  now: Instant,
  exposed: &mut u64,
) {
  loop {
    engine.fill(now);
    let bytes = take_all(engine, now, exposed);
    if bytes.is_empty() {
      break;
    }
    peer.feed(&bytes).expect("peer feed");
  }
}

fn client_handshake(
  engine: &mut Engine<Client, Bytes>,
  peer: &mut Peer,
  now: Instant,
  exposed: &mut u64,
) {
  flush_client_to_peer(engine, peer, now, exposed);
  let srv = peer.take_tx();
  engine.receive(now, &srv, |_| {}).expect("hs recv");
  flush_client_to_peer(engine, peer, now, exposed);
  let srv2 = peer.take_tx();
  if !srv2.is_empty() {
    engine.receive(now, &srv2, |_| {}).expect("hs recv 2");
  }
  assert_eq!(engine.stage(), Stage::Open);
}

fn flush_server_to_client(
  engine: &mut Engine<Server, Bytes>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
) {
  loop {
    engine.fill(now);
    let bytes = take_all(engine, now, exposed);
    if bytes.is_empty() {
      break;
    }
    client.feed(&bytes).expect("client feed");
  }
}

fn server_handshake(
  engine: &mut Engine<Server, Bytes>,
  client: &mut ClientPeer,
  now: Instant,
  exposed: &mut u64,
) {
  let cli = client.take_tx();
  engine.receive(now, &cli, |_| {}).expect("srv hs recv");
  flush_server_to_client(engine, client, now, exposed);
  let cli_ack = client.take_tx();
  if !cli_ack.is_empty() {
    engine
      .receive(now, &cli_ack, |_| {})
      .expect("srv hs ack recv");
  }
  flush_server_to_client(engine, client, now, exposed);
  assert_eq!(engine.stage(), Stage::Open);
}

fn server_raw_handshake(engine: &mut Engine<Server, Bytes>, now: Instant, exposed: &mut u64) {
  let mut hs = Vec::from(CLIENT_CONNECTION_PREFACE);
  hs.extend_from_slice(&raw_settings_empty(false));
  hs.extend_from_slice(&raw_settings_empty(true));
  engine.receive(now, &hs, |_| {}).expect("raw hs");
  let _ = take_all(engine, now, exposed);
  assert_eq!(engine.stage(), Stage::Open);
}

fn raw_data_frame(sid: StreamId, payload: &[u8], end_stream: bool) -> Vec<u8> {
  let flags = if end_stream {
    Flags::EMPTY.with(Flags::END_STREAM)
  } else {
    Flags::EMPTY
  };
  let hdr = FrameHeader::new(payload.len() as u32, FrameType::Data, flags, sid).expect("hdr");
  let mut out = vec![0u8; FRAME_HEADER_LEN + payload.len()];
  encode_header(hdr, &mut out[..FRAME_HEADER_LEN]).expect("encode");
  out[FRAME_HEADER_LEN..].copy_from_slice(payload);
  out
}

// =========================================================================
// RFC 9113 §§8.1-8.3: Client engine rejects malformed responses & CL mismatch
// =========================================================================

#[test]
fn rfc9113_s8_client_engine_rejects_malformed_response_and_cl_mismatch_keeping_siblings_alive() {
  let t0 = Instant::now();
  let mut engine = Engine::<Client, Bytes>::new(&Options::client(), t0).expect("client engine");
  let mut peer = Peer::new();
  let mut exposed = 0u64;
  client_handshake(&mut engine, &mut peer, t0, &mut exposed);

  let get_a = Request::get("https://a.example/bad-head")
    .unwrap()
    .into_parts()
    .0;
  let get_b = Request::get("https://a.example/bad-cl")
    .unwrap()
    .into_parts()
    .0;
  let get_ok = Request::get("https://a.example/sibling")
    .unwrap()
    .into_parts()
    .0;

  let k_bad_head = engine
    .request(
      t0,
      get_a,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("req bad_head");
  let k_bad_cl = engine
    .request(
      t0,
      get_b,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("req bad_cl");
  let k_ok = engine
    .request(
      t0,
      get_ok,
      BodyLength::Exact(0),
      true,
      RequestSettings::default(),
    )
    .expect("req sibling");
  flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);

  // 1. Stream 1 receives malformed response headers (connection-specific header + uppercase name).
  let mut bad_block = Vec::new();
  hpack_literal_new(&mut bad_block, b":status", b"200");
  hpack_literal_new(&mut bad_block, b"connection", b"close");
  let bad_wire = raw_headers_frame(StreamId::new(1).unwrap(), &bad_block, true, true);

  let mut bad_head_delivered = false;
  let mut bad_head_err: Option<ErrorKind> = None;
  engine
    .receive(t0, &bad_wire, |item| match item {
      Inbound::Response(r) if r.key() == k_bad_head => bad_head_delivered = true,
      Inbound::Failed(f) if f.key() == k_bad_head => bad_head_err = Some(f.fault().kind()),
      _ => {}
    })
    .expect("recv bad head");
  assert!(
    !bad_head_delivered,
    "malformed response head must never be delivered to caller"
  );
  assert_eq!(bad_head_err, Some(ErrorKind::Protocol));
  engine.release(t0, k_bad_head);

  // 2. Stream 3 receives valid 200 with Content-Length: 5 followed by 7 bytes of DATA.
  let mut cl_block = Vec::new();
  hpack_literal_new(&mut cl_block, b":status", b"200");
  hpack_literal_new(&mut cl_block, b"content-length", b"5");
  let mut cl_wire = raw_headers_frame(StreamId::new(3).unwrap(), &cl_block, false, true);
  cl_wire.extend_from_slice(&raw_data_frame(StreamId::new(3).unwrap(), b"1234567", true));

  let mut cl_err: Option<ErrorKind> = None;
  engine
    .receive(t0, &cl_wire, |item| {
      if let Inbound::Failed(f) = item
        && f.key() == k_bad_cl
      {
        cl_err = Some(f.fault().kind());
      }
    })
    .expect("recv cl mismatch");
  assert_eq!(cl_err, Some(ErrorKind::Protocol));
  engine.release(t0, k_bad_cl);

  // 3. Flush RST_STREAMs and verify sibling stream 5 still succeeds cleanly.
  flush_client_to_peer(&mut engine, &mut peer, t0, &mut exposed);
  assert_eq!(
    peer
      .streams
      .get(&StreamId::new(1).unwrap())
      .and_then(|s| s.reset_code),
    Some(H2Error::ProtocolError)
  );
  assert_eq!(
    peer
      .streams
      .get(&StreamId::new(3).unwrap())
      .and_then(|s| s.reset_code),
    Some(H2Error::ProtocolError)
  );

  peer.send_response(StreamId::new(5).unwrap(), "200", &[], b"alive", None);
  let ok_wire = peer.take_tx();
  let mut ok_status = None;
  let mut ok_body = Vec::new();
  engine
    .receive(t0, &ok_wire, |item| match item {
      Inbound::Response(mut r) if r.key() == k_ok => {
        ok_status = r.take_head().map(|h| h.status());
      }
      Inbound::Data(d) if d.key() == k_ok => ok_body.extend_from_slice(d.payload()),
      _ => {}
    })
    .expect("recv sibling");
  assert_eq!(ok_status, Some(StatusCode::OK));
  assert_eq!(ok_body, b"alive");
  assert_eq!(engine.stage(), Stage::Open);
}

// =========================================================================
// RFC 9113 §8.3.1: Server :authority precedence over Host and OPTIONS *
// =========================================================================

#[test]
fn rfc9113_s8_3_1_server_keeps_authority_over_host_and_accepts_options_asterisk() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
  let mut exposed = 0u64;
  server_raw_handshake(&mut engine, t0, &mut exposed);

  // 1. :authority ("a.example:443") MUST take precedence over normalized-equivalent Host ("A.EXAMPLE").
  let mut b1 = Vec::new();
  hpack_literal_new(&mut b1, b":method", b"GET");
  hpack_literal_new(&mut b1, b":scheme", b"https");
  hpack_literal_new(&mut b1, b":authority", b"a.example:443");
  hpack_literal_new(&mut b1, b":path", b"/precedence");
  hpack_literal_new(&mut b1, b"host", b"A.EXAMPLE");
  let w1 = raw_headers_frame(StreamId::new(1).unwrap(), &b1, true, true);

  let mut head1 = None;
  engine
    .receive(t0, &w1, |item| {
      if let Inbound::Request(mut req) = item {
        head1 = req.take_head();
      }
    })
    .expect("recv s1");
  let head1 = head1.expect("request 1 head");
  assert_eq!(
    head1.authority(),
    "a.example:443",
    "server must keep :authority verbatim rather than overwriting with Host"
  );

  // 2. OPTIONS * round-trips through Engine<Server> with Method::OPTIONS and path "*".
  let mut b2 = Vec::new();
  hpack_literal_new(&mut b2, b":method", b"OPTIONS");
  hpack_literal_new(&mut b2, b":scheme", b"https");
  hpack_literal_new(&mut b2, b":authority", b"a.example");
  hpack_literal_new(&mut b2, b":path", b"*");
  let w2 = raw_headers_frame(StreamId::new(3).unwrap(), &b2, true, true);

  let mut head2 = None;
  engine
    .receive(t0, &w2, |item| {
      if let Inbound::Request(mut req) = item {
        head2 = req.take_head();
      }
    })
    .expect("recv s3");
  let head2 = head2.expect("request 2 head");
  assert_eq!(head2.method(), &Method::OPTIONS);
  assert_eq!(head2.path_and_query(), "*");
}

// =========================================================================
// RFC 9113 §8.2.2: Server strips connection-specific headers & TE from 103, 200, trailers
// =========================================================================

#[test]
fn rfc9113_s8_2_2_server_strips_connection_specific_headers_from_interim_response_and_trailers() {
  let t0 = Instant::now();
  let mut engine = Engine::<Server, Bytes>::new(&Options::server(), t0).expect("server engine");
  let mut client = ClientPeer::new();
  let mut exposed = 0u64;
  server_handshake(&mut engine, &mut client, t0, &mut exposed);

  let sid = client.send_get("/strip-check", &[]);
  let req_wire = client.take_tx();
  let mut key = None;
  engine
    .receive(t0, &req_wire, |item| {
      if let Inbound::Request(req) = item {
        key = Some(req.key());
      }
    })
    .expect("recv req");
  let key = key.expect("stream key");

  let append_forbidden = |fields: &mut Fields| {
    fields
      .append("connection", "x-nominated, keep-alive")
      .unwrap();
    fields.append("x-nominated", "drop-me").unwrap();
    fields.append("keep-alive", "timeout=5").unwrap();
    fields.append("proxy-connection", "keep-alive").unwrap();
    fields.append("transfer-encoding", "chunked").unwrap();
    fields.append("upgrade", "h2c").unwrap();
    fields.append("te", "trailers").unwrap();
  };

  // 103 Early Hints interim carrying forbidden fields + legitimate Link.
  let mut interim = ResponseHead::new(StatusCode::EARLY_HINTS);
  append_forbidden(interim.fields_mut());
  interim
    .fields_mut()
    .append("link", "</app.css>; rel=preload")
    .unwrap();
  engine.inform(key, &interim).expect("inform 103");

  // 200 OK response carrying forbidden fields + legitimate x-keep.
  let mut resp = ResponseHead::new(StatusCode::OK);
  append_forbidden(resp.fields_mut());
  resp.fields_mut().append("x-keep", "response-ok").unwrap();
  let rule = engine
    .respond(t0, key, resp, BodyLength::Unknown, false)
    .expect("respond 200");
  assert_eq!(rule, BodyRule::Send);
  let _ = engine
    .send(t0, key, Bytes::from(b"body".to_vec()))
    .expect("send body");

  // Response trailers carrying forbidden fields + legitimate x-trailer-keep.
  let mut trailers = Fields::new();
  append_forbidden(&mut trailers);
  trailers.append("x-trailer-keep", "trailer-ok").unwrap();
  engine.finish(t0, key, Some(trailers)).expect("finish");

  flush_server_to_client(&mut engine, &mut client, t0, &mut exposed);

  let st = client.streams.get(&sid).expect("client observed stream");
  assert!(st.headers_complete && st.trailers_complete && st.end_stream);
  assert_eq!(st.data, b"body");

  let forbidden = [
    b"connection".as_slice(),
    b"x-nominated".as_slice(),
    b"keep-alive".as_slice(),
    b"proxy-connection".as_slice(),
    b"transfer-encoding".as_slice(),
    b"upgrade".as_slice(),
    b"te".as_slice(),
  ];

  // Check 103 interim.
  assert_eq!(st.interims.len(), 1);
  for name in forbidden {
    assert!(
      !st.interims[0].iter().any(|f| f.name == name),
      "103 interim leaked forbidden header {:?}",
      String::from_utf8_lossy(name)
    );
  }
  assert!(
    st.interims[0]
      .iter()
      .any(|f| f.name == b"link" && f.value == b"</app.css>; rel=preload")
  );

  // Check 200 response.
  for name in forbidden {
    assert!(
      !st.headers.iter().any(|f| f.name == name),
      "200 response leaked forbidden header {:?}",
      String::from_utf8_lossy(name)
    );
  }
  assert!(
    st.headers
      .iter()
      .any(|f| f.name == b"x-keep" && f.value == b"response-ok")
  );

  // Check response trailers.
  for name in forbidden {
    assert!(
      !st.trailers.iter().any(|f| f.name == name),
      "response trailers leaked forbidden header {:?}",
      String::from_utf8_lossy(name)
    );
  }
  assert!(
    st.trailers
      .iter()
      .any(|f| f.name == b"x-trailer-keep" && f.value == b"trailer-ok")
  );
}

// =========================================================================
// RFC 9113 §5.4.1: Client driver emits GOAWAY(PROTOCOL_ERROR) and closes transport
// =========================================================================

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn rfc9113_s5_4_1_client_driver_sends_goaway_and_closes_transport_on_fatal_error() {
  use fulmar_h2::ClientConnection;
  use fulmar_net::NetStream;
  use fulmar_proto::ConnectInfo;
  use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
  use h2_proto::frame::decode_header;
  use http_sim::{Plan, link};

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = agnostic_net::tokio::TcpStream;

  let (c_end, mut s_end) = link(7101, Plan::new());
  let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
  let (_conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  // Server sends valid initial SETTINGS + SETTINGS ACK, then a fatal PING on stream 1.
  let mut server_flight = raw_settings_empty(false);
  server_flight.extend_from_slice(&raw_settings_empty(true));
  // PING (type 0x06) on non-zero stream 1 -> RFC 9113 §6.7 connection error PROTOCOL_ERROR.
  server_flight.extend_from_slice(&[0, 0, 8, 0x06, 0x00, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8]);
  s_end.write_all(&server_flight).await.unwrap();
  s_end.flush().await.unwrap();

  // Read every byte from client until transport EOF (proves TCP/transport close).
  let mut wire = Vec::new();
  let mut chunk = [0u8; 1024];
  loop {
    let n = s_end.read(&mut chunk).await.unwrap();
    if n == 0 {
      break;
    }
    wire.extend_from_slice(&chunk[..n]);
  }

  let err = drv
    .await
    .unwrap()
    .expect_err("driver must report Protocol error");
  assert_eq!(err.kind(), ErrorKind::Protocol);

  assert!(
    wire.starts_with(CLIENT_CONNECTION_PREFACE),
    "client must have sent preface"
  );
  let mut rest = &wire[CLIENT_CONNECTION_PREFACE.len()..];
  let mut saw_goaway_protocol_error = false;
  while rest.len() >= FRAME_HEADER_LEN {
    let hdr = decode_header(&rest[..FRAME_HEADER_LEN]).expect("decode client frame");
    let len = hdr.length() as usize;
    assert!(rest.len() >= FRAME_HEADER_LEN + len);
    let payload = &rest[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len];
    if hdr.frame_type() == FrameType::GoAway && payload.len() >= 8 {
      let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
      if H2Error::from_code(code) == H2Error::ProtocolError {
        saw_goaway_protocol_error = true;
      }
    }
    rest = &rest[FRAME_HEADER_LEN + len..];
  }
  assert!(
    saw_goaway_protocol_error,
    "client driver must send GOAWAY(PROTOCOL_ERROR) before closing transport"
  );
}

// =========================================================================
// RFC 8441 §5: connect_websocket wire pseudo-headers for ws:// and wss://
// =========================================================================

#[cfg(all(feature = "tokio", feature = "websocket"))]
#[tokio::test(start_paused = true)]
async fn rfc8441_s5_connect_websocket_wire_headers_for_ws_and_wss() {
  use fulmar_h2::ClientConnection;
  use fulmar_net::NetStream;
  use fulmar_proto::ConnectInfo;
  use fulmar_reactor::ClientOptions;
  use h2_proto::Limits as CoreLimits;
  use http_sim::{
    Plan,
    h2::{H2Server, PeerEvent, ScriptControl},
    link,
  };
  use std::sync::{Arc, Mutex};

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = agnostic_net::tokio::TcpStream;
  type TokioRt = agnostic_lite::tokio::TokioRuntime;

  for (uri, expected_scheme, expected_authority, expected_path) in [
    ("ws://ws.example/plain", "http", "ws.example", "/plain"),
    ("wss://ws.example/secure", "https", "ws.example", "/secure"),
  ] {
    let (c_end, s_end) = link(7102, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let captured = Arc::new(Mutex::new(Vec::<(Vec<u8>, Vec<u8>)>::new()));
    let captured_srv = Arc::clone(&captured);
    let mut srv = H2Server::with_limits(
      s_end,
      CoreLimits::for_server().with_enable_connect_protocol(true),
    );
    let srv_task = tokio::spawn(async move {
      srv
        .run_script(|peer, ev| {
          if let PeerEvent::Headers {
            stream_id,
            is_trailers: false,
            ..
          } = ev
          {
            let st = peer.stream(stream_id).expect("stream");
            let mut guard = captured_srv.lock().unwrap();
            *guard = st
              .headers
              .iter()
              .map(|f| (f.name.clone(), f.value.clone()))
              .collect();
            peer
              .send_response_head(stream_id, 200, &[], false)
              .expect("send 200");
          }
          ScriptControl::Continue
        })
        .await;
    });

    let (ws, resp_head) = conn
      .connect_websocket::<TokioRt>(uri, ClientOptions::new())
      .await
      .expect("connect_websocket must succeed");
    assert_eq!(resp_head.status(), StatusCode::OK);
    drop(ws);

    let fields = captured.lock().unwrap().clone();
    let get = |name: &[u8]| -> Option<Vec<u8>> {
      fields
        .iter()
        .find(|(k, _)| k.as_slice() == name)
        .map(|(_, v)| v.clone())
    };
    assert_eq!(
      get(b":method").as_deref(),
      Some(b"CONNECT".as_slice()),
      "{uri}"
    );
    assert_eq!(
      get(b":protocol").as_deref(),
      Some(b"websocket".as_slice()),
      "{uri}"
    );
    assert_eq!(
      get(b":scheme").as_deref(),
      Some(expected_scheme.as_bytes()),
      "{uri}"
    );
    assert_eq!(
      get(b":authority").as_deref(),
      Some(expected_authority.as_bytes()),
      "{uri}"
    );
    assert_eq!(
      get(b":path").as_deref(),
      Some(expected_path.as_bytes()),
      "{uri}"
    );
    assert_eq!(
      get(b"sec-websocket-version").as_deref(),
      Some(b"13".as_slice()),
      "{uri}"
    );
    assert!(get(b"connection").is_none(), "{uri} must omit connection");
    assert!(get(b"upgrade").is_none(), "{uri} must omit upgrade");
    assert!(get(b"host").is_none(), "{uri} must omit host");

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();
  }
}

#[cfg(all(feature = "tokio", feature = "websocket"))]
#[tokio::test(start_paused = true)]
async fn rfc8441_s5_server_rejects_non_utf8_origin_in_extended_connect() {
  use core::{
    future::Future,
    pin::pin,
    task::{Context, Waker},
  };
  use fulmar_h2::ServerConnection;
  use fulmar_net::NetStream;
  use fulmar_proto::ConnectInfo;
  use fulmar_reactor::AcceptOptions;
  use h2_proto::{HeaderField, Headers};
  use http_sim::{
    Plan,
    h2::{H2Client, PeerEvent, ScriptControl},
    link,
  };
  use std::collections::{BTreeMap, BTreeSet};
  use std::sync::{Arc, Mutex};

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = agnostic_net::tokio::TcpStream;
  type TokioRt = agnostic_lite::tokio::TokioRuntime;

  struct RawHeaders<'a>(&'a [(&'a [u8], &'a [u8])]);

  impl Headers for RawHeaders<'_> {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h2_proto::Error> {
      for &(name, value) in self.0 {
        f(HeaderField::new(name, value));
      }
      Ok(())
    }
  }

  fn step_client(cli: &mut H2Client) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(cli.run_script(|_, _| ScriptControl::Continue));
    let _ = fut.as_mut().poll(&mut cx);
  }

  let (c_end, s_end) = link(7103, Plan::new());
  let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
  let mut server =
    ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
      .unwrap();
  let mut cli = H2Client::new(c_end);

  let mut cx = Context::from_waker(Waker::noop());
  for _ in 0..10 {
    step_client(&mut cli);
    let _ = server.poll_next_request(&mut cx);
    step_client(&mut cli);
  }

  type HeaderSlice<'a> = &'a [(&'a [u8], &'a [u8])];

  let cases: &[HeaderSlice<'_>] = &[
    &[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"ws.example"),
      (b":path", b"/non-utf8-origin"),
      (b"sec-websocket-version", b"13"),
      (b"origin", b"https://caf\xe9.example"),
    ],
    &[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"ws.example"),
      (b":path", b"/dup-non-utf8-origin"),
      (b"sec-websocket-version", b"13"),
      (b"origin", b"https://good.example"),
      (b"origin", b"https://bad\xff.example"),
    ],
    &[
      (b":method", b"CONNECT"),
      (b":protocol", b"websocket"),
      (b":scheme", b"https"),
      (b":authority", b"ws.example"),
      (b":path", b"/non-utf8-unrelated"),
      (b"sec-websocket-version", b"13"),
      (b"origin", b"https://good.example"),
      (b"x-custom", b"val\xe9"),
    ],
  ];

  let mut sent_sids = Vec::with_capacity(cases.len());
  for &headers in cases {
    let sid = cli
      .conn_mut()
      .send_request(&RawHeaders(headers), false)
      .expect("send raw extended CONNECT");
    sent_sids.push(sid);
  }
  step_client(&mut cli);

  let outcomes = Arc::new(Mutex::new(BTreeMap::<String, Result<(), StatusCode>>::new()));
  let outcomes_srv = Arc::clone(&outcomes);
  let srv_task = tokio::spawn(async move {
    let mut handlers = Vec::new();
    while let Some(ex) = server.next_request().await.unwrap() {
      let outcomes_h = Arc::clone(&outcomes_srv);
      handlers.push(tokio::spawn(async move {
        let (req, responder) = ex.into_parts();
        let path = req.head().path_and_query().to_owned();
        match responder
          .into_websocket::<TokioRt>(AcceptOptions::new())
          .await
        {
          Ok(ws) => {
            outcomes_h.lock().unwrap().insert(path, Ok(()));
            drop(ws);
          }
          Err(upgrade_err) => {
            let suggested = upgrade_err.suggested_response();
            let status = suggested.head().status();
            assert!(
              suggested
                .head()
                .fields()
                .get("sec-websocket-version")
                .is_none(),
              "non-UTF-8 origin refusal must not carry sec-websocket-version"
            );
            let responder = upgrade_err
              .into_responder()
              .expect("responder must be returned on rejected offer");
            outcomes_h.lock().unwrap().insert(path, Err(status));
            let _ = responder.respond(suggested).await;
          }
        }
      }));
    }
    for h in handlers {
      h.await.unwrap();
    }
  });

  // Wait for the client to receive all three answers and close the accepted
  // extended-CONNECT stream cleanly before shutting down the connection.
  let [sid_single, sid_dup, sid_ok] = [sent_sids[0], sent_sids[1], sent_sids[2]];
  let mut ended = BTreeSet::new();
  let mut closed_ok_send = false;
  cli
    .run_script(|peer, ev| {
      match ev {
        PeerEvent::StreamEnded(sid) | PeerEvent::Reset { stream_id: sid, .. } => {
          ended.insert(sid);
          if sid == sid_ok && !closed_ok_send {
            closed_ok_send = true;
            peer.push_data(sid_ok, Vec::new(), true);
          }
        }
        PeerEvent::Headers { stream_id, .. } if stream_id == sid_ok && !closed_ok_send => {
          closed_ok_send = true;
          peer.push_data(sid_ok, Vec::new(), true);
        }
        _ => {}
      }
      if ended.len() == cases.len() {
        ScriptControl::FlushAndClose
      } else {
        ScriptControl::Continue
      }
    })
    .await;

  srv_task.await.unwrap();

  assert_eq!(
    cli.stream(sid_single).and_then(|s| s.status()),
    Some("400"),
    "client must receive 400 for single non-UTF-8 origin"
  );
  assert_eq!(
    cli.stream(sid_dup).and_then(|s| s.status()),
    Some("400"),
    "client must receive 400 for duplicate origin with non-UTF-8 second line"
  );
  assert_eq!(
    cli.stream(sid_ok).and_then(|s| s.status()),
    Some("200"),
    "client must receive 200 for unrelated non-UTF-8 header"
  );

  let got = outcomes.lock().unwrap();
  assert_eq!(got.len(), 3, "all three streams must be handled");
  assert_eq!(
    got.get("/non-utf8-origin"),
    Some(&Err(StatusCode::BAD_REQUEST)),
    "single non-UTF-8 origin must be rejected with 400"
  );
  assert_eq!(
    got.get("/dup-non-utf8-origin"),
    Some(&Err(StatusCode::BAD_REQUEST)),
    "duplicate origin with non-UTF-8 second line must be rejected with 400"
  );
  assert_eq!(
    got.get("/non-utf8-unrelated"),
    Some(&Ok(())),
    "unrelated non-UTF-8 header must still be accepted"
  );
}

#[cfg(all(feature = "tokio", feature = "websocket"))]
#[tokio::test(start_paused = true)]
async fn rfc8441_s5_extended_connect_websocket_header_rejections_and_fragment_guard() {
  use core::{
    future::Future,
    pin::pin,
    task::{Context, Waker},
  };
  use fulmar_h2::{ClientConnection, ServerConnection};
  use fulmar_net::NetStream;
  use fulmar_proto::{ConnectInfo, RetryClass};
  use fulmar_reactor::{AcceptOptions, ClientOptions};
  use h2_proto::{HeaderField, Headers, Limits as CoreLimits};
  use http_sim::{
    Plan,
    h2::{H2Client, H2Server, PeerEvent, ScriptControl},
    link,
  };
  use std::collections::BTreeMap;
  use std::sync::{Arc, Mutex};

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = agnostic_net::tokio::TcpStream;
  type TokioRt = agnostic_lite::tokio::TokioRuntime;
  type HeaderSlice<'a> = &'a [(&'a [u8], &'a [u8])];

  struct RawHeaders<'a>(HeaderSlice<'a>);

  impl Headers for RawHeaders<'_> {
    fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h2_proto::Error> {
      for &(name, value) in self.0 {
        f(HeaderField::new(name, value));
      }
      Ok(())
    }
  }

  fn step_client(cli: &mut H2Client) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(cli.run_script(|_, _| ScriptControl::Continue));
    let _ = fut.as_mut().poll(&mut cx);
  }

  // Part 1: Server `Responder::into_websocket` rejects invalid RFC 8441 request headers.
  {
    let (c_end, s_end) = link(7104, Plan::new());
    let s_stream = NetStream::<TokioTcp>::boxed(s_end, ConnectInfo::new(None));
    let mut server =
      ServerConnection::<TokioNet>::new(s_stream, &Options::server().with_extended_connect(true))
        .unwrap();
    let mut cli = H2Client::new(c_end);

    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..10 {
      step_client(&mut cli);
      let _ = server.poll_next_request(&mut cx);
      step_client(&mut cli);
    }

    let cases: &[HeaderSlice<'_>] = &[
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example"),
        (b":path", b"/has-key"),
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-key", b"dGhlIHNhbXBsZSBub25jZQ=="),
      ],
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example"),
        (b":path", b"/has-accept"),
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
      ],
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example"),
        (b":path", b"/dup-version"),
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-version", b"13"),
      ],
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example"),
        (b":path", b"/missing-version"),
      ],
      &[
        (b":method", b"CONNECT"),
        (b":protocol", b"websocket"),
        (b":scheme", b"https"),
        (b":authority", b"ws.example"),
        (b":path", b"/malformed-ext"),
        (b"sec-websocket-version", b"13"),
        (b"sec-websocket-extensions", b"permessage-deflate;;x"),
      ],
    ];

    for &headers in cases {
      cli
        .conn_mut()
        .send_request(&RawHeaders(headers), false)
        .expect("send extended CONNECT");
    }
    step_client(&mut cli);

    let outcomes = Arc::new(Mutex::new(BTreeMap::<String, (StatusCode, bool)>::new()));
    let outcomes_srv = Arc::clone(&outcomes);
    let srv_task = tokio::spawn(async move {
      let mut handlers = Vec::new();
      while let Some(ex) = server.next_request().await.unwrap() {
        let outcomes_h = Arc::clone(&outcomes_srv);
        handlers.push(tokio::spawn(async move {
          let (req, responder) = ex.into_parts();
          let path = req.head().path_and_query().to_owned();
          let err = responder
            .into_websocket::<TokioRt>(AcceptOptions::new())
            .await
            .expect_err("invalid extended CONNECT offer must fail");
          let suggested = err.suggested_response();
          let status = suggested.head().status();
          let has_ver_13 =
            suggested.head().fields().get("sec-websocket-version") == Some(b"13".as_slice());
          let responder = err.into_responder().expect("responder returned");
          outcomes_h
            .lock()
            .unwrap()
            .insert(path, (status, has_ver_13));
          let _ = responder.respond(suggested).await;
        }));
      }
      for h in handlers {
        h.await.unwrap();
      }
    });

    for _ in 0..200 {
      step_client(&mut cli);
      tokio::task::yield_now().await;
      if outcomes.lock().unwrap().len() == cases.len() {
        break;
      }
    }

    let _ = cli.close().await;
    srv_task.await.unwrap();

    let got = outcomes.lock().unwrap();
    assert_eq!(got.len(), 5);
    assert_eq!(got.get("/has-key"), Some(&(StatusCode::BAD_REQUEST, false)));
    assert_eq!(
      got.get("/has-accept"),
      Some(&(StatusCode::BAD_REQUEST, false))
    );
    assert_eq!(
      got.get("/dup-version"),
      Some(&(StatusCode::BAD_REQUEST, false))
    );
    assert_eq!(
      got.get("/missing-version"),
      Some(&(StatusCode::BAD_REQUEST, true))
    );
    assert_eq!(
      got.get("/malformed-ext"),
      Some(&(StatusCode::BAD_REQUEST, false))
    );
  }

  // Part 2: Client rejects `#fragment` URIs before opening any stream, and
  // rejects invalid `200` WebSocket response headers with RST_STREAM(CANCEL).
  {
    let bad_responses: &[(&str, &[(&str, &str)])] = &[
      (
        "/resp-accept",
        &[("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")],
      ),
      (
        "/resp-key",
        &[("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")],
      ),
      (
        "/resp-unoffered-ext",
        &[("sec-websocket-extensions", "permessage-deflate")],
      ),
      (
        "/resp-malformed-ext",
        &[("sec-websocket-extensions", "permessage-deflate;;x")],
      ),
    ];

    let (c_end, s_end) = link(7105, Plan::new());
    let stream = NetStream::<TokioTcp>::boxed(c_end, ConnectInfo::new(None));
    let (conn, driver) = ClientConnection::new::<TokioNet>(stream, &Options::client()).unwrap();
    let drv = tokio::spawn(driver);

    let resets = Arc::new(Mutex::new(Vec::<(String, H2Error)>::new()));
    let resets_srv = Arc::clone(&resets);
    let mut srv = H2Server::with_limits(
      s_end,
      CoreLimits::for_server().with_enable_connect_protocol(true),
    );
    let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_paths_srv = Arc::clone(&seen_paths);
    let srv_task = tokio::spawn(async move {
      let mut sid_to_path = BTreeMap::<StreamId, String>::new();
      srv
        .run_script(|peer, ev| {
          match ev {
            PeerEvent::Headers {
              stream_id,
              is_trailers: false,
              ..
            } => {
              let path = peer
                .stream(stream_id)
                .and_then(|s| s.path().map(str::to_owned))
                .unwrap_or_default();
              seen_paths_srv.lock().unwrap().push(path.clone());
              sid_to_path.insert(stream_id, path.clone());
              let extra = bad_responses
                .iter()
                .find(|(p, _)| *p == path)
                .map(|(_, h)| *h)
                .unwrap_or(&[]);
              peer
                .send_response_head(stream_id, 200, extra, false)
                .expect("send 200");
            }
            PeerEvent::Reset { stream_id, code } => {
              if let Some(path) = sid_to_path.get(&stream_id) {
                resets_srv.lock().unwrap().push((path.clone(), code));
              }
            }
            _ => {}
          }
          ScriptControl::Continue
        })
        .await;
    });

    // Reject `#fragment` before opening any stream on the wire.
    for uri in ["ws://ws.example/chat#frag", "wss://ws.example/chat#frag"] {
      let err = conn
        .connect_websocket::<TokioRt>(uri, ClientOptions::new())
        .await
        .expect_err("URI with #fragment must fail");
      assert_eq!(err.error().kind(), ErrorKind::InvalidMessage, "{uri}");
      assert_eq!(err.error().retry_class(), RetryClass::Unprocessed, "{uri}");
    }
    tokio::task::yield_now().await;
    assert!(
      seen_paths.lock().unwrap().is_empty(),
      "rejected #fragment URIs must not send HEADERS"
    );

    for &(path, _) in bad_responses {
      let uri = format!("wss://ws.example{path}");
      let err = conn
        .connect_websocket::<TokioRt>(&uri, ClientOptions::new())
        .await
        .expect_err("invalid 200 WebSocket response must fail");
      assert_eq!(err.error().kind(), ErrorKind::Protocol, "{path}");
      assert_eq!(
        err.error().head().expect("response head").status(),
        StatusCode::OK,
        "{path}"
      );
    }

    conn.shutdown();
    drop(conn);
    drv.await.unwrap().unwrap();
    srv_task.await.unwrap();

    let got_resets = resets.lock().unwrap();
    assert_eq!(
      got_resets.len(),
      bad_responses.len(),
      "every bad 200 must emit RST_STREAM"
    );
    for (path, code) in got_resets.iter() {
      assert_eq!(
        *code,
        H2Error::Cancel,
        "bad 200 on {path} must reset with CANCEL"
      );
    }
  }
}
