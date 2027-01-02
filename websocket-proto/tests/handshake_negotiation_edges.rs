//! Opening handshake and negotiation edge-case tests for `websocket-proto`.

#![cfg(feature = "std")]

use websocket_proto::handshake::{
  ExtraHeaders,
  connect::{ConnectRequestError, validate_connect_request},
  h1::{
    Accept, ClientHandshake, ClientHandshakeError, ClientOptions, ClientProgress,
    PendingClientHandshake, ServerHandshake, ServerHandshakeError, ServerProgress,
  },
};

struct DeterministicRng(u64);

impl rand_core::TryRng for DeterministicRng {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    let mut bytes = [0u8; 4];
    self.try_fill_bytes(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    let mut bytes = [0u8; 8];
    self.try_fill_bytes(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
  }

  fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
    for byte in dest {
      self.0 ^= self.0 << 13;
      self.0 ^= self.0 >> 7;
      self.0 ^= self.0 << 17;
      *byte = (self.0 & 0xFF) as u8;
    }
    Ok(())
  }
}

fn open_client_and_101(options: ClientOptions<'_>) -> (PendingClientHandshake, String) {
  let hs = ClientHandshake::new(options, &mut DeterministicRng(0xCAFE_BABE_1234_5678)).unwrap();
  let mut req_buf = [0u8; 2048];
  let (req_len, pending) = hs.encode_request(&mut req_buf).unwrap();

  let mut server = ServerHandshake::new();
  match server.handle(&req_buf[..req_len]).unwrap() {
    ServerProgress::Upgrade(mut offer) => {
      offer.validate_accept(&Accept::new()).unwrap();
    }
    other => panic!("expected Upgrade offer, got {other:?}"),
  }
  let mut resp_buf = [0u8; 2048];
  let (resp_len, _) = server
    .encode_response(&ExtraHeaders::new(), &mut resp_buf)
    .unwrap();
  let response = String::from_utf8(resp_buf[..resp_len].to_vec()).unwrap();
  (pending, response)
}

#[test]
fn handshake_tokens_use_ascii_case_folding_only() {
  // Unicode fold-alikes (long s U+017F -> 's', Kelvin sign U+212A -> 'k',
  // Latin-1 'é' U+00E9) must not match ASCII "websocket" or "upgrade".
  let bad_protocols = ["web\u{017F}ocket", "websoc\u{212A}et", "w\u{00E9}bsocket"];
  for proto in bad_protocols {
    let bad = format!("Upgrade: {proto}\r\n");

    // HTTP/1.1 client side: 101 response with non-ASCII Upgrade token fails.
    let (mut pending, resp) = open_client_and_101(ClientOptions::new("example.com", "/ws"));
    let mutated = resp.replace("Upgrade: websocket\r\n", &bad);
    assert!(
      matches!(
        pending.handle(mutated.as_bytes()),
        Err(ClientHandshakeError::Http(_) | ClientHandshakeError::NotAnUpgrade)
      ),
      "client 101 must reject non-ASCII Upgrade token {proto:?}"
    );

    // HTTP/1.1 server side: request with non-ASCII Upgrade token fails.
    let req = format!(
      "GET /ws HTTP/1.1\r\nHost: example.com\r\n{bad}\
       Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
       Sec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut srv = ServerHandshake::new();
    assert!(
      matches!(
        srv.handle(req.as_bytes()),
        Err(ServerHandshakeError::Http(_) | ServerHandshakeError::NotAnUpgrade)
      ),
      "server must reject non-ASCII Upgrade token {proto:?}"
    );

    // Extended CONNECT server side: :protocol matching must fold ASCII only.
    let connect_headers = [
      (":method", "CONNECT"),
      (":protocol", proto),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/ws"),
      ("sec-websocket-version", "13"),
    ];
    assert!(
      matches!(
        validate_connect_request(&connect_headers),
        Err(ConnectRequestError::NotWebSocket)
      ),
      "extended CONNECT must reject non-ASCII :protocol {proto:?}"
    );
  }

  // Non-ASCII bytes in Connection must not match ASCII "upgrade".
  let bad_connections = [
    "Connection: \u{00FC}pgrade\r\n",
    "Connection: upgrad\u{00E9}\r\n",
  ];
  for bad in bad_connections {
    let (mut pending, resp) = open_client_and_101(ClientOptions::new("example.com", "/ws"));
    let mutated = resp.replace("Connection: Upgrade\r\n", bad);
    assert!(
      pending.handle(mutated.as_bytes()).is_err(),
      "client 101 must reject non-ASCII Connection token {bad:?}"
    );

    let req = format!(
      "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n{bad}\
       Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
       Sec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut srv = ServerHandshake::new();
    assert!(
      srv.handle(req.as_bytes()).is_err(),
      "server must reject non-ASCII Connection token {bad:?}"
    );
  }

  // Control: pure ASCII case variation succeeds on HTTP/1.1 and extended CONNECT.
  let (mut pending, resp) = open_client_and_101(ClientOptions::new("example.com", "/ws"));
  let ascii_upper = resp
    .replace("Upgrade: websocket\r\n", "Upgrade: WeBsOcKeT\r\n")
    .replace("Connection: Upgrade\r\n", "Connection: UpGrAdE\r\n");
  assert!(matches!(
    pending.handle(ascii_upper.as_bytes()),
    Ok(ClientProgress::Complete { .. })
  ));

  let ascii_req = "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: WeBsOcKeT\r\n\
    Connection: UpGrAdE\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Version: 13\r\n\r\n";
  let mut srv = ServerHandshake::new();
  assert!(matches!(
    srv.handle(ascii_req.as_bytes()),
    Ok(ServerProgress::Upgrade(_))
  ));

  let ascii_connect = [
    (":method", "CONNECT"),
    (":protocol", "WeBsOcKeT"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/ws"),
    ("sec-websocket-version", "13"),
  ];
  assert!(validate_connect_request(&ascii_connect).is_ok());
}

#[test]
fn client_rejects_empty_and_unoffered_subprotocols() {
  // ClientOptions must reject an empty subprotocol offer before encoding.
  let empty_offer = ClientOptions::new("example.com", "/ws").with_subprotocols(&[""]);
  assert!(matches!(
    ClientHandshake::new(empty_offer, &mut DeterministicRng(1)),
    Err(ClientHandshakeError::InvalidOptions(_))
  ));

  let mixed_empty = ClientOptions::new("example.com", "/ws").with_subprotocols(&["chat", ""]);
  assert!(matches!(
    ClientHandshake::new(mixed_empty, &mut DeterministicRng(2)),
    Err(ClientHandshakeError::InvalidOptions(_))
  ));

  // Client offered subprotocols, server answers with an empty Sec-WebSocket-Protocol header.
  let (mut pending, resp) = open_client_and_101(
    ClientOptions::new("example.com", "/ws").with_subprotocols(&["chat", "superchat"]),
  );
  let with_empty = resp.replacen("\r\n\r\n", "\r\nSec-WebSocket-Protocol: \r\n\r\n", 1);
  assert!(matches!(
    pending.handle(with_empty.as_bytes()),
    Err(ClientHandshakeError::SubprotocolNotOffered)
  ));

  // Client offered NO subprotocols, server answers with a non-empty subprotocol.
  let (mut pending, resp) = open_client_and_101(ClientOptions::new("example.com", "/ws"));
  let unoffered = resp.replacen("\r\n\r\n", "\r\nSec-WebSocket-Protocol: chat\r\n\r\n", 1);
  assert!(matches!(
    pending.handle(unoffered.as_bytes()),
    Err(ClientHandshakeError::SubprotocolNotOffered)
  ));

  // Client offered NO subprotocols, server answers with an empty Sec-WebSocket-Protocol header.
  let (mut pending, resp) = open_client_and_101(ClientOptions::new("example.com", "/ws"));
  let empty_when_none = resp.replacen("\r\n\r\n", "\r\nSec-WebSocket-Protocol: \r\n\r\n", 1);
  assert!(matches!(
    pending.handle(empty_when_none.as_bytes()),
    Err(ClientHandshakeError::SubprotocolNotOffered)
  ));
}

#[test]
fn handshake_scanners_handle_many_preceding_tokens_within_head_limit() {
  // Over 1,000 preceding tokens in Connection (total head well under 16 KiB).
  let mut many_conn = String::with_capacity(3000);
  for _ in 0..1200 {
    many_conn.push_str("x,");
  }
  many_conn.push_str("Upgrade");

  // Server request with >1,000 preceding Connection tokens.
  let req = format!(
    "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
     Connection: {many_conn}\r\n\
     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
     Sec-WebSocket-Version: 13\r\n\r\n"
  );
  assert!(req.len() < websocket_proto::h1_proto::MAX_HEAD_BYTES);
  let mut srv = ServerHandshake::new();
  assert!(matches!(
    srv.handle(req.as_bytes()),
    Ok(ServerProgress::Upgrade(_))
  ));

  // Client 101 response with >1,000 preceding Connection tokens.
  let (mut pending, resp) = open_client_and_101(ClientOptions::new("example.com", "/ws"));
  let bloated_resp = resp.replace(
    "Connection: Upgrade\r\n",
    &format!("Connection: {many_conn}\r\n"),
  );
  assert!(bloated_resp.len() < websocket_proto::h1_proto::MAX_HEAD_BYTES);
  assert!(matches!(
    pending.handle(bloated_resp.as_bytes()),
    Ok(ClientProgress::Complete { .. })
  ));

  // Over 1,000 preceding unsupported extension offers ahead of permessage-deflate.
  #[cfg(feature = "deflate")]
  {
    use websocket_proto::negotiation::{ServerDeflateConfig, accept_deflate_offer};

    let mut many_ext = String::with_capacity(3000);
    for _ in 0..1100 {
      many_ext.push_str("x,");
    }
    many_ext.push_str("permessage-deflate; client_no_context_takeover");

    let req = format!(
      "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
       Connection: Upgrade\r\n\
       Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
       Sec-WebSocket-Version: 13\r\n\
       Sec-WebSocket-Extensions: {many_ext}\r\n\r\n"
    );
    assert!(req.len() < websocket_proto::h1_proto::MAX_HEAD_BYTES);

    let mut srv = ServerHandshake::new();
    match srv.handle(req.as_bytes()).unwrap() {
      ServerProgress::Upgrade(offer) => {
        let (params, _) =
          accept_deflate_offer(offer.request().extensions(), &ServerDeflateConfig::new())
            .expect("trailing permessage-deflate offer must be located");
        assert!(params.client_no_context_takeover());
      }
      other => panic!("expected Upgrade, got {other:?}"),
    }
  }
}

#[cfg(feature = "deflate")]
#[test]
fn deflate_client_retains_unechoed_local_takeover_and_window_caps() {
  use core::time::Duration;
  use websocket_proto::{
    Instant, Negotiated,
    connection::{Connection, ConnectionConfig, Event, role},
    negotiation::{DeflateOffer, parse_deflate_response},
  };

  #[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
  struct TestInstant(u64);

  impl Instant for TestInstant {
    fn checked_add_duration(self, dur: Duration) -> Option<Self> {
      let micros: u64 = dur.as_micros().try_into().ok()?;
      self.0.checked_add(micros).map(Self)
    }

    fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
      self.0.checked_sub(earlier.0).map(Duration::from_micros)
    }
  }

  // RFC 7692 §7.1.1.2: client offers client_no_context_takeover; server omits echoing it.
  let offer_nct = DeflateOffer::new().with_client_no_context_takeover(true);
  let direct = parse_deflate_response([b"permessage-deflate".as_slice()], &offer_nct).unwrap();
  assert!(
    direct.client_no_context_takeover(),
    "client must retain offered client_no_context_takeover even when server omits it"
  );

  // End-to-end through PendingClientHandshake and Connection.
  let (mut pending, resp) =
    open_client_and_101(ClientOptions::new("example.com", "/ws").with_deflate(offer_nct));
  let bare_grant = resp.replacen(
    "\r\n\r\n",
    "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
    1,
  );
  let negotiated = match pending.handle(bare_grant.as_bytes()).unwrap() {
    ClientProgress::Complete { complete, .. } => *complete.negotiated(),
    other => panic!("expected Complete, got {other:?}"),
  };
  let params = negotiated.deflate().expect("deflate negotiated");
  assert!(params.client_no_context_takeover());

  // Verify the client encoder actually resets its LZ77 window between messages:
  // message 2 must decode cleanly on a fresh server that never saw message 1.
  let repeated = "alpha beta gamma delta epsilon zeta eta theta ".repeat(6);
  let mut client = Connection::new(
    &negotiated,
    ConnectionConfig::new(),
    role::Client::new(DeterministicRng(0x55AA_1234)),
    TestInstant(0),
  );
  let mut wire1 = vec![0u8; 4096];
  let _ = client
    .encode_text_compressed(&repeated, &mut wire1)
    .unwrap();
  let mut wire2 = vec![0u8; 4096];
  let n2 = client
    .encode_text_compressed(&repeated, &mut wire2)
    .unwrap();
  wire2.truncate(n2);

  let mut fresh_server = Connection::new(
    &Negotiated::none().with_deflate(Some(params)),
    ConnectionConfig::new(),
    role::Server::new(),
    TestInstant(0),
  );
  let mut events = fresh_server.handle(TestInstant(0), &mut wire2).unwrap();
  let mut text = String::new();
  let mut ended = false;
  while let Some(ev) = events.next() {
    match ev {
      Event::TextChunk(chunk) => {
        text.push_str(chunk.prefix());
        text.push_str(chunk.body());
      }
      Event::MessageEnd => ended = true,
      Event::MessageStart(_) => {}
      other => panic!("unexpected event decoding independent msg2: {other:?}"),
    }
  }
  assert!(ended);
  assert_eq!(text, repeated);

  // RFC 7692 §7.1.2.2: client offers client_max_window_bits=10; server omits it.
  let offer_win = DeflateOffer::new().with_client_max_window_bits(Some(10));
  let (mut pending, resp) =
    open_client_and_101(ClientOptions::new("example.com", "/ws").with_deflate(offer_win));
  let bare_grant = resp.replacen(
    "\r\n\r\n",
    "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
    1,
  );
  let negotiated = match pending.handle(bare_grant.as_bytes()).unwrap() {
    ClientProgress::Complete { complete, .. } => *complete.negotiated(),
    other => panic!("expected Complete, got {other:?}"),
  };
  assert_eq!(negotiated.deflate().unwrap().client_max_window_bits(), 10);
}

#[cfg(feature = "deflate")]
#[test]
fn deflate_client_rejects_valued_context_takeover_parameters() {
  use websocket_proto::{
    handshake::connect::{ConnectRequest, ConnectResponseError, Scheme, validate_connect_response},
    negotiation::{DeflateOffer, parse_deflate_response},
  };

  let offer = DeflateOffer::new();
  let bad_responses = [
    "permessage-deflate; server_no_context_takeover=1",
    "permessage-deflate; server_no_context_takeover=\"1\"",
    "permessage-deflate; client_no_context_takeover=1",
    "permessage-deflate; client_no_context_takeover=\"true\"",
  ];

  for ext_val in bad_responses {
    // Direct parser rejects valued context-takeover parameters.
    assert!(
      parse_deflate_response([ext_val.as_bytes()], &offer).is_err(),
      "parse_deflate_response must reject {ext_val}"
    );

    // HTTP/1.1 client handshake rejects them.
    let (mut pending, resp) =
      open_client_and_101(ClientOptions::new("example.com", "/ws").with_deflate(offer));
    let injected = resp.replacen(
      "\r\n\r\n",
      &format!("\r\nSec-WebSocket-Extensions: {ext_val}\r\n\r\n"),
      1,
    );
    assert!(
      matches!(
        pending.handle(injected.as_bytes()),
        Err(ClientHandshakeError::Negotiation(_))
      ),
      "H1 client must reject {ext_val}"
    );

    // Extended CONNECT response validation rejects them.
    let req = ConnectRequest::new(Scheme::Https, "example.com", "/ws").with_deflate(offer);
    assert!(
      matches!(
        validate_connect_response(&[("sec-websocket-extensions", ext_val)], &req),
        Err(ConnectResponseError::Negotiation(_))
      ),
      "CONNECT client must reject {ext_val}"
    );
  }
}
