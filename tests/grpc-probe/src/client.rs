//! gRPC interoperability client over `fulmar_net::ClientPool` and `fulmar_h2::H2`.

use crate::{
  base64,
  framing::{MessageReader, ReadError, encode_message_bytes},
  proto::{
    EchoStatus, Payload, ResponseParameters, SimpleRequest, SimpleResponse,
    StreamingInputCallRequest, StreamingInputCallResponse, StreamingOutputCallRequest,
    StreamingOutputCallResponse,
  },
  server::{ECHO_INITIAL_HEADER, ECHO_TRAILING_HEADER},
  status::{DEADLINE_EXCEEDED, GrpcStatus, OK, UNKNOWN, extract_status},
  timeout::format_timeout,
  tls::load_tls_client,
};
use fulmar_h2::{ClientConnection, H2, KeepAlive, Options, Reason, tcp_options};
use fulmar_net::{ClientPool, DialOptions, Dialer, Lease, TlsClient};
use fulmar_proto::{
  Body, ErrorKind, Origin, Phase, Request, StatusCode, Timeouts, Wait,
  pool::{PoolLimits, Shared, Want},
};
use std::{path::Path, time::Duration};

type TokioNet = agnostic_net::tokio::Net;
type TokioRuntime = <TokioNet as agnostic_net::Net>::Runtime;
type GrpcPool = ClientPool<TokioRuntime, H2<TokioNet>>;

/// Runs one named interoperability case against `uri`, optionally trusting `ca_cert`.
pub async fn run_case(uri: &str, case: &str, ca_cert: Option<&Path>) -> Result<(), String> {
  let origin = Origin::parse(uri).map_err(|err| format!("parse origin {uri}: {err}"))?;
  let base = uri.trim_end_matches('/');
  let tls = match ca_cert {
    Some(path) => Some(load_tls_client(path)?),
    None => None,
  };

  if case == "keepalive_and_its_policy" {
    return case_keepalive_and_its_policy(&origin, base, tls).await;
  }

  let pool = make_pool(tls, Options::client(), &Timeouts::client())?;
  match case {
    "empty_unary" => case_empty_unary(&pool, &origin, base).await,
    "large_unary" => case_large_unary(&pool, &origin, base).await,
    "client_streaming" => case_client_streaming(&pool, &origin, base).await,
    "server_streaming" => case_server_streaming(&pool, &origin, base).await,
    "ping_pong" => case_ping_pong(&pool, &origin, base).await,
    "cancel_after_begin" => case_cancel_after_begin(&pool, &origin, base).await,
    "cancel_after_first_response" => case_cancel_after_first_response(&pool, &origin, base).await,
    "timeout_on_sleeping_server" => case_timeout_on_sleeping_server(&pool, &origin, base).await,
    "status_code_and_message" => case_status_code_and_message(&pool, &origin, base).await,
    "special_status_message" => case_special_status_message(&pool, &origin, base).await,
    "custom_metadata" => case_custom_metadata(&pool, &origin, base).await,
    other => Err(format!("unknown test case: {other}")),
  }
}

fn make_pool(
  tls: Option<TlsClient>,
  h2_options: Options,
  pool_timeouts: &Timeouts,
) -> Result<GrpcPool, String> {
  let mut dial_opts = DialOptions::new().with_tcp(tcp_options());
  if let Some(tls_client) = tls {
    dial_opts = dial_opts.with_tls(tls_client);
  }
  let dialer = Dialer::<TokioNet>::new(dial_opts).map_err(|err| format!("Dialer::new: {err}"))?;
  let h2 = H2::new(dialer, h2_options).map_err(|err| format!("H2::new: {err}"))?;
  Ok(ClientPool::new(h2, PoolLimits::default(), pool_timeouts))
}

async fn checkout(pool: &GrpcPool, origin: &Origin) -> Result<(ClientConnection, bool), String> {
  match pool.checkout(origin, Want::new()).await {
    Ok(Lease::Shared { connection, reused }) => Ok((connection, reused)),
    Ok(Lease::Exclusive { connection, .. }) => match connection {},
    Err(err) => Err(format!("pool checkout: {err}")),
  }
}

fn grpc_request(uri: &str, body: Body) -> Result<Request, String> {
  Ok(
    Request::post(uri)
      .map_err(|err| format!("Request::post({uri}): {err}"))?
      .with_field("content-type", "application/grpc")
      .map_err(|err| format!("content-type: {err}"))?
      .with_field("te", "trailers")
      .map_err(|err| format!("te: {err}"))?
      .with_max_body(None)
      .with_body(body),
  )
}

fn grpc_streaming_request(uri: &str, body: Body) -> Result<Request, String> {
  Ok(
    grpc_request(uri, body)?
      .with_limit_for(Wait::Body, None)
      .with_limit_for(Wait::Write, None),
  )
}

async fn empty_call(conn: &ClientConnection, base: &str) -> Result<(), String> {
  let uri = format!("{base}/grpc.testing.TestService/EmptyCall");
  let req = grpc_request(&uri, Body::full(encode_message_bytes(&[])?))?;
  let resp = conn
    .send_request(req)
    .await
    .map_err(|err| format!("EmptyCall send_request: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!("EmptyCall HTTP status {}", resp.status()));
  }
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);
  let msg = reader
    .next_message()
    .await
    .map_err(|err| format!("EmptyCall read: {err}"))?
    .ok_or_else(|| "EmptyCall returned no message".to_owned())?;
  if !msg.is_empty() {
    return Err(format!("EmptyCall expected 0 bytes, got {}", msg.len()));
  }
  if reader
    .next_message()
    .await
    .map_err(|err| format!("EmptyCall eof: {err}"))?
    .is_some()
  {
    return Err("EmptyCall returned extra message".to_owned());
  }
  let trailers = body.trailers();
  let status = extract_status(head.fields(), trailers.as_ref())?;
  if status.code != OK {
    return Err(format!("EmptyCall status {status:?}"));
  }
  Ok(())
}

async fn case_empty_unary(pool: &GrpcPool, origin: &Origin, base: &str) -> Result<(), String> {
  let (conn, _) = checkout(pool, origin).await?;
  empty_call(&conn, base).await
}

async fn case_large_unary(pool: &GrpcPool, origin: &Origin, base: &str) -> Result<(), String> {
  let (conn, _) = checkout(pool, origin).await?;
  let uri = format!("{base}/grpc.testing.TestService/UnaryCall");
  let req_msg = SimpleRequest {
    response_size: 314_159,
    payload: Some(Payload {
      body: vec![0u8; 271_828],
    }),
    response_status: None,
  };
  let req = grpc_request(&uri, Body::full(encode_message_bytes(&req_msg.encode())?))?;
  let resp = conn
    .send_request(req)
    .await
    .map_err(|err| format!("large_unary send_request: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!("large_unary HTTP status {}", resp.status()));
  }
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);
  let raw = reader
    .next_message()
    .await
    .map_err(|err| format!("large_unary read: {err}"))?
    .ok_or_else(|| "large_unary missing response message".to_owned())?;
  if reader
    .next_message()
    .await
    .map_err(|err| format!("large_unary eof: {err}"))?
    .is_some()
  {
    return Err("large_unary unexpected second message".to_owned());
  }
  let decoded = SimpleResponse::decode(&raw)?;
  let body_len = decoded.payload.map_or(0, |p| p.body.len());
  if body_len != 314_159 {
    return Err(format!("large_unary expected 314159 bytes, got {body_len}"));
  }
  let trailers = body.trailers();
  let status = extract_status(head.fields(), trailers.as_ref())?;
  if status.code != OK {
    return Err(format!("large_unary status {status:?}"));
  }
  Ok(())
}

async fn case_client_streaming(pool: &GrpcPool, origin: &Origin, base: &str) -> Result<(), String> {
  let (conn, _) = checkout(pool, origin).await?;
  let uri = format!("{base}/grpc.testing.TestService/StreamingInputCall");
  let (mut tx, req_body) = Body::channel(64 * 1024);
  let req = grpc_streaming_request(&uri, req_body)?;

  let resp_task = tokio::spawn(async move { conn.send_request(req).await });
  for size in [27_182usize, 8, 1_828, 45_904] {
    let msg = StreamingInputCallRequest {
      payload: Some(Payload {
        body: vec![0u8; size],
      }),
    };
    tx.send(encode_message_bytes(&msg.encode())?)
      .await
      .map_err(|_| "client_streaming sender closed".to_owned())?;
  }
  tx.finish(None);

  let resp = resp_task
    .await
    .map_err(|err| format!("client_streaming join: {err}"))?
    .map_err(|err| format!("client_streaming send_request: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!("client_streaming HTTP status {}", resp.status()));
  }
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);
  let raw = reader
    .next_message()
    .await
    .map_err(|err| format!("client_streaming read: {err}"))?
    .ok_or_else(|| "client_streaming missing response".to_owned())?;
  if reader
    .next_message()
    .await
    .map_err(|err| format!("client_streaming eof: {err}"))?
    .is_some()
  {
    return Err("client_streaming extra message".to_owned());
  }
  let decoded = StreamingInputCallResponse::decode(&raw)?;
  if decoded.aggregated_payload_size != 74_922 {
    return Err(format!(
      "client_streaming expected 74922, got {}",
      decoded.aggregated_payload_size
    ));
  }
  let trailers = body.trailers();
  let status = extract_status(head.fields(), trailers.as_ref())?;
  if status.code != OK {
    return Err(format!("client_streaming status {status:?}"));
  }
  Ok(())
}

async fn case_server_streaming(pool: &GrpcPool, origin: &Origin, base: &str) -> Result<(), String> {
  let (conn, _) = checkout(pool, origin).await?;
  let uri = format!("{base}/grpc.testing.TestService/StreamingOutputCall");
  let sizes = [31_415i32, 9, 2_653, 58_979];
  let req_msg = StreamingOutputCallRequest {
    response_parameters: sizes
      .iter()
      .map(|&size| ResponseParameters {
        size,
        interval_us: 0,
      })
      .collect(),
    payload: None,
    response_status: None,
  };
  let req = grpc_streaming_request(&uri, Body::full(encode_message_bytes(&req_msg.encode())?))?;
  let resp = conn
    .send_request(req)
    .await
    .map_err(|err| format!("server_streaming send_request: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!("server_streaming HTTP status {}", resp.status()));
  }
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);
  for &expected in &sizes {
    let raw = reader
      .next_message()
      .await
      .map_err(|err| format!("server_streaming read: {err}"))?
      .ok_or_else(|| format!("server_streaming ended before message of size {expected}"))?;
    let decoded = StreamingOutputCallResponse::decode(&raw)?;
    let got = decoded.payload.map_or(0, |p| p.body.len());
    if got != expected as usize {
      return Err(format!(
        "server_streaming expected {expected} bytes, got {got}"
      ));
    }
  }
  if reader
    .next_message()
    .await
    .map_err(|err| format!("server_streaming eof: {err}"))?
    .is_some()
  {
    return Err("server_streaming extra message".to_owned());
  }
  let trailers = body.trailers();
  let status = extract_status(head.fields(), trailers.as_ref())?;
  if status.code != OK {
    return Err(format!("server_streaming status {status:?}"));
  }
  Ok(())
}

async fn case_ping_pong(pool: &GrpcPool, origin: &Origin, base: &str) -> Result<(), String> {
  let (conn, _) = checkout(pool, origin).await?;
  let uri = format!("{base}/grpc.testing.TestService/FullDuplexCall");
  let (mut tx, req_body) = Body::channel(64 * 1024);
  let req = grpc_streaming_request(&uri, req_body)?;

  let resp_task = tokio::spawn(async move { conn.send_request(req).await });
  let rounds = [
    (27_182usize, 31_415i32),
    (8, 9),
    (1_828, 2_653),
    (45_904, 58_979),
  ];

  // Send the first message before awaiting the response head so servers that send headers on
  // the first message never deadlock.
  let first = StreamingOutputCallRequest {
    response_parameters: vec![ResponseParameters {
      size: rounds[0].1,
      interval_us: 0,
    }],
    payload: Some(Payload {
      body: vec![0u8; rounds[0].0],
    }),
    response_status: None,
  };
  tx.send(encode_message_bytes(&first.encode())?)
    .await
    .map_err(|_| "ping_pong sender closed on round 0".to_owned())?;

  let resp = resp_task
    .await
    .map_err(|err| format!("ping_pong join: {err}"))?
    .map_err(|err| format!("ping_pong send_request: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!("ping_pong HTTP status {}", resp.status()));
  }
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);

  for (idx, &(req_size, resp_size)) in rounds.iter().enumerate() {
    if idx > 0 {
      let msg = StreamingOutputCallRequest {
        response_parameters: vec![ResponseParameters {
          size: resp_size,
          interval_us: 0,
        }],
        payload: Some(Payload {
          body: vec![0u8; req_size],
        }),
        response_status: None,
      };
      tx.send(encode_message_bytes(&msg.encode())?)
        .await
        .map_err(|_| format!("ping_pong sender closed on round {idx}"))?;
    }
    let raw = reader
      .next_message()
      .await
      .map_err(|err| format!("ping_pong read round {idx}: {err}"))?
      .ok_or_else(|| format!("ping_pong EOF on round {idx}"))?;
    let decoded = StreamingOutputCallResponse::decode(&raw)?;
    let got = decoded.payload.map_or(0, |p| p.body.len());
    if got != resp_size as usize {
      return Err(format!(
        "ping_pong round {idx}: expected {resp_size}, got {got}"
      ));
    }
  }

  tx.finish(None);
  if reader
    .next_message()
    .await
    .map_err(|err| format!("ping_pong eof: {err}"))?
    .is_some()
  {
    return Err("ping_pong extra message".to_owned());
  }
  let trailers = body.trailers();
  let status = extract_status(head.fields(), trailers.as_ref())?;
  if status.code != OK {
    return Err(format!("ping_pong status {status:?}"));
  }
  Ok(())
}

async fn case_cancel_after_begin(
  pool: &GrpcPool,
  origin: &Origin,
  base: &str,
) -> Result<(), String> {
  let (conn, _) = checkout(pool, origin).await?;
  let opened_before = conn.stats().opened();
  let uri = format!("{base}/grpc.testing.TestService/StreamingInputCall");
  let (tx, req_body) = Body::channel(64 * 1024);
  let req = grpc_streaming_request(&uri, req_body)?;

  {
    let mut send_fut = std::pin::pin!(conn.send_request(req));
    tokio::select! {
      res = &mut send_fut => {
        return Err(format!("cancel_after_begin completed before cancel: {res:?}"));
      }
      () = async {
        for _ in 0..400 {
          if conn.stats().opened() > opened_before {
            break;
          }
          tokio::time::sleep(Duration::from_millis(5)).await;
        }
      } => {}
    }
  }
  drop(tx);
  if conn.stats().opened() <= opened_before {
    return Err("cancel_after_begin stream never opened before cancel".to_owned());
  }

  // Confirm the connection stayed healthy after RST_STREAM(CANCEL).
  let (conn2, reused) = checkout(pool, origin).await?;
  if !reused {
    return Err("cancel_after_begin unexpectedly dropped pooled connection".to_owned());
  }
  empty_call(&conn2, base).await
}

async fn case_cancel_after_first_response(
  pool: &GrpcPool,
  origin: &Origin,
  base: &str,
) -> Result<(), String> {
  let (conn, _) = checkout(pool, origin).await?;
  let uri = format!("{base}/grpc.testing.TestService/FullDuplexCall");
  let (mut tx, req_body) = Body::channel(64 * 1024);
  let req = grpc_streaming_request(&uri, req_body)?;

  let resp_task = tokio::spawn(async move { conn.send_request(req).await });
  let msg = StreamingOutputCallRequest {
    response_parameters: vec![ResponseParameters {
      size: 31_415,
      interval_us: 0,
    }],
    payload: Some(Payload {
      body: vec![0u8; 27_182],
    }),
    response_status: None,
  };
  tx.send(encode_message_bytes(&msg.encode())?)
    .await
    .map_err(|_| "cancel_after_first_response sender closed".to_owned())?;

  let resp = resp_task
    .await
    .map_err(|err| format!("cancel_after_first_response join: {err}"))?
    .map_err(|err| format!("cancel_after_first_response send_request: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!(
      "cancel_after_first_response HTTP status {}",
      resp.status()
    ));
  }
  {
    let mut body = resp.into_body();
    let mut reader = MessageReader::new(&mut body);
    let raw = reader
      .next_message()
      .await
      .map_err(|err| format!("cancel_after_first_response read: {err}"))?
      .ok_or_else(|| "cancel_after_first_response missing first message".to_owned())?;
    let decoded = StreamingOutputCallResponse::decode(&raw)?;
    let got = decoded.payload.map_or(0, |p| p.body.len());
    if got != 31_415 {
      return Err(format!(
        "cancel_after_first_response expected 31415, got {got}"
      ));
    }
    // Dropping `body` here resets the stream with CANCEL.
  }
  drop(tx);

  let (conn2, reused) = checkout(pool, origin).await?;
  if !reused {
    return Err("cancel_after_first_response unexpectedly dropped pooled connection".to_owned());
  }
  empty_call(&conn2, base).await
}

async fn case_timeout_on_sleeping_server(
  pool: &GrpcPool,
  origin: &Origin,
  base: &str,
) -> Result<(), String> {
  let (conn, _) = checkout(pool, origin).await?;
  // Warm the connection so the 1 ms deadline applies to the RPC rather than the handshake.
  empty_call(&conn, base).await?;

  let uri = format!("{base}/grpc.testing.TestService/FullDuplexCall");
  let (mut tx, req_body) = Body::channel(64 * 1024);
  let limit = Duration::from_millis(1);
  let req = grpc_streaming_request(&uri, req_body)?
    .with_field("grpc-timeout", format_timeout(limit))
    .map_err(|err| format!("grpc-timeout: {err}"))?
    .with_total_timeout(limit);

  let outcome = tokio::time::timeout(Duration::from_secs(5), async move {
    let resp_task = tokio::spawn(async move { conn.send_request(req).await });
    let msg = StreamingOutputCallRequest {
      response_parameters: Vec::new(),
      payload: Some(Payload {
        body: vec![0u8; 27_182],
      }),
      response_status: None,
    };
    let _ = tx.send(encode_message_bytes(&msg.encode())?).await;

    let cancel_code = u64::from(Reason::Cancel.code());
    let resp = match resp_task
      .await
      .map_err(|err| format!("timeout_on_sleeping_server join: {err}"))?
    {
      Ok(resp) => resp,
      Err(send_err) => {
        let err = send_err.error();
        if err.kind() == ErrorKind::Timeout(Phase::Total)
          || (err.kind() == ErrorKind::Reset && err.code() == Some(cancel_code))
        {
          return Ok(());
        }
        return Err(format!(
          "timeout_on_sleeping_server unexpected send error: {err} (kind={:?}, code={:?})",
          err.kind(),
          err.code()
        ));
      }
    };

    let (head, mut body, _) = resp.into_parts();
    let mut reader = MessageReader::new(&mut body);
    match reader.next_message().await {
      Err(ReadError::Transport(err))
        if err.kind() == ErrorKind::Timeout(Phase::Total)
          || (err.kind() == ErrorKind::Reset && err.code() == Some(cancel_code)) =>
      {
        Ok(())
      }
      Err(ReadError::Transport(err)) => Err(format!(
        "timeout_on_sleeping_server unexpected body error: {err} (kind={:?}, code={:?})",
        err.kind(),
        err.code()
      )),
      Err(ReadError::Frame(msg)) => Err(format!("timeout_on_sleeping_server frame error: {msg}")),
      Ok(Some(_)) => Err("timeout_on_sleeping_server received unexpected message".to_owned()),
      Ok(None) => {
        let trailers = body.trailers();
        let status = extract_status(head.fields(), trailers.as_ref())?;
        if status.code == DEADLINE_EXCEEDED {
          Ok(())
        } else {
          Err(format!(
            "timeout_on_sleeping_server expected DEADLINE_EXCEEDED, got {status:?}"
          ))
        }
      }
    }
  })
  .await;

  match outcome {
    Ok(res) => res,
    Err(_) => Err("timeout_on_sleeping_server hung past 5 s".to_owned()),
  }
}

async fn check_status_echo(
  pool: &GrpcPool,
  origin: &Origin,
  base: &str,
  expected: &GrpcStatus,
) -> Result<(), String> {
  let (conn, _) = checkout(pool, origin).await?;

  // 1. UnaryCall (exercises Trailers-Only or trailers depending on the server).
  let unary_uri = format!("{base}/grpc.testing.TestService/UnaryCall");
  let unary_req = SimpleRequest {
    response_size: 0,
    payload: None,
    response_status: Some(EchoStatus {
      code: expected.code as i32,
      message: expected.message.clone(),
    }),
  };
  let req = grpc_request(
    &unary_uri,
    Body::full(encode_message_bytes(&unary_req.encode())?),
  )?;
  let resp = conn
    .send_request(req)
    .await
    .map_err(|err| format!("UnaryCall status echo send: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!("UnaryCall status echo HTTP {}", resp.status()));
  }
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);
  while reader
    .next_message()
    .await
    .map_err(|err| format!("UnaryCall status echo read: {err}"))?
    .is_some()
  {}
  let trailers = body.trailers();
  let got = extract_status(head.fields(), trailers.as_ref())?;
  if got != *expected {
    return Err(format!(
      "UnaryCall expected status {expected:?}, got {got:?}"
    ));
  }

  // 2. FullDuplexCall (exercises trailing status behind response headers).
  let duplex_uri = format!("{base}/grpc.testing.TestService/FullDuplexCall");
  let (mut tx, req_body) = Body::channel(64 * 1024);
  let req = grpc_streaming_request(&duplex_uri, req_body)?;
  let resp_task = tokio::spawn(async move { conn.send_request(req).await });
  let duplex_req = StreamingOutputCallRequest {
    response_parameters: Vec::new(),
    payload: None,
    response_status: Some(EchoStatus {
      code: expected.code as i32,
      message: expected.message.clone(),
    }),
  };
  tx.send(encode_message_bytes(&duplex_req.encode())?)
    .await
    .map_err(|_| "FullDuplexCall status echo sender closed".to_owned())?;
  tx.finish(None);

  let resp = resp_task
    .await
    .map_err(|err| format!("FullDuplexCall status echo join: {err}"))?
    .map_err(|err| format!("FullDuplexCall status echo send: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!("FullDuplexCall status echo HTTP {}", resp.status()));
  }
  let (head, mut body, _) = resp.into_parts();
  let mut reader = MessageReader::new(&mut body);
  while reader
    .next_message()
    .await
    .map_err(|err| format!("FullDuplexCall status echo read: {err}"))?
    .is_some()
  {}
  let trailers = body.trailers();
  let got = extract_status(head.fields(), trailers.as_ref())?;
  if got != *expected {
    return Err(format!(
      "FullDuplexCall expected status {expected:?}, got {got:?}"
    ));
  }
  Ok(())
}

async fn case_status_code_and_message(
  pool: &GrpcPool,
  origin: &Origin,
  base: &str,
) -> Result<(), String> {
  check_status_echo(
    pool,
    origin,
    base,
    &GrpcStatus::new(UNKNOWN, "test status message"),
  )
  .await
}

async fn case_special_status_message(
  pool: &GrpcPool,
  origin: &Origin,
  base: &str,
) -> Result<(), String> {
  check_status_echo(
    pool,
    origin,
    base,
    &GrpcStatus::new(
      UNKNOWN,
      "\t\ntest with whitespace\r\nand Unicode BMP \u{263A} and non-BMP \u{1F608}\t\n",
    ),
  )
  .await
}

async fn case_custom_metadata(pool: &GrpcPool, origin: &Origin, base: &str) -> Result<(), String> {
  let initial_val = "test_initial_metadata_value";
  let trailing_raw = [0xABu8, 0xAB, 0xAB];
  let trailing_b64 = base64::encode_no_pad(&trailing_raw);

  // 1. UnaryCall.
  let (conn, _) = checkout(pool, origin).await?;
  let unary_uri = format!("{base}/grpc.testing.TestService/UnaryCall");
  let unary_msg = SimpleRequest {
    response_size: 314_159,
    payload: Some(Payload {
      body: vec![0u8; 271_828],
    }),
    response_status: None,
  };
  let req = grpc_request(
    &unary_uri,
    Body::full(encode_message_bytes(&unary_msg.encode())?),
  )?
  .with_field(ECHO_INITIAL_HEADER, initial_val)
  .map_err(|err| format!("echo initial: {err}"))?
  .with_field(ECHO_TRAILING_HEADER, &trailing_b64)
  .map_err(|err| format!("echo trailing: {err}"))?;
  let resp = conn
    .send_request(req)
    .await
    .map_err(|err| format!("custom_metadata unary send: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!("custom_metadata unary HTTP {}", resp.status()));
  }
  let (head, mut body, _) = resp.into_parts();
  if head.fields().get(ECHO_INITIAL_HEADER) != Some(initial_val.as_bytes()) {
    return Err("custom_metadata unary missing echoed initial metadata".to_owned());
  }
  let mut reader = MessageReader::new(&mut body);
  let _ = reader
    .next_message()
    .await
    .map_err(|err| format!("custom_metadata unary read: {err}"))?
    .ok_or_else(|| "custom_metadata unary missing message".to_owned())?;
  let _ = reader
    .next_message()
    .await
    .map_err(|err| format!("custom_metadata unary eof: {err}"))?;
  let trailers = body
    .trailers()
    .ok_or_else(|| "custom_metadata unary missing trailers".to_owned())?;
  let got_trailing = trailers
    .get(ECHO_TRAILING_HEADER)
    .ok_or_else(|| "custom_metadata unary missing echoed trailing metadata".to_owned())?;
  if base64::decode(got_trailing)? != trailing_raw {
    return Err("custom_metadata unary trailing bytes mismatch".to_owned());
  }
  let status = extract_status(head.fields(), Some(&trailers))?;
  if status.code != OK {
    return Err(format!("custom_metadata unary status {status:?}"));
  }

  // 2. FullDuplexCall.
  let duplex_uri = format!("{base}/grpc.testing.TestService/FullDuplexCall");
  let (mut tx, req_body) = Body::channel(64 * 1024);
  let req = grpc_streaming_request(&duplex_uri, req_body)?
    .with_field(ECHO_INITIAL_HEADER, initial_val)
    .map_err(|err| format!("echo initial: {err}"))?
    .with_field(ECHO_TRAILING_HEADER, &trailing_b64)
    .map_err(|err| format!("echo trailing: {err}"))?;
  let resp_task = tokio::spawn(async move { conn.send_request(req).await });
  let duplex_msg = StreamingOutputCallRequest {
    response_parameters: vec![ResponseParameters {
      size: 314_159,
      interval_us: 0,
    }],
    payload: Some(Payload {
      body: vec![0u8; 271_828],
    }),
    response_status: None,
  };
  tx.send(encode_message_bytes(&duplex_msg.encode())?)
    .await
    .map_err(|_| "custom_metadata duplex sender closed".to_owned())?;
  tx.finish(None);

  let resp = resp_task
    .await
    .map_err(|err| format!("custom_metadata duplex join: {err}"))?
    .map_err(|err| format!("custom_metadata duplex send: {err}"))?;
  if resp.status() != StatusCode::OK {
    return Err(format!("custom_metadata duplex HTTP {}", resp.status()));
  }
  let (head, mut body, _) = resp.into_parts();
  if head.fields().get(ECHO_INITIAL_HEADER) != Some(initial_val.as_bytes()) {
    return Err("custom_metadata duplex missing echoed initial metadata".to_owned());
  }
  let mut reader = MessageReader::new(&mut body);
  let _ = reader
    .next_message()
    .await
    .map_err(|err| format!("custom_metadata duplex read: {err}"))?
    .ok_or_else(|| "custom_metadata duplex missing message".to_owned())?;
  let _ = reader
    .next_message()
    .await
    .map_err(|err| format!("custom_metadata duplex eof: {err}"))?;
  let trailers = body
    .trailers()
    .ok_or_else(|| "custom_metadata duplex missing trailers".to_owned())?;
  let got_trailing = trailers
    .get(ECHO_TRAILING_HEADER)
    .ok_or_else(|| "custom_metadata duplex missing echoed trailing metadata".to_owned())?;
  if base64::decode(got_trailing)? != trailing_raw {
    return Err("custom_metadata duplex trailing bytes mismatch".to_owned());
  }
  let status = extract_status(head.fields(), Some(&trailers))?;
  if status.code != OK {
    return Err(format!("custom_metadata duplex status {status:?}"));
  }
  Ok(())
}

async fn case_keepalive_and_its_policy(
  origin: &Origin,
  base: &str,
  tls: Option<TlsClient>,
) -> Result<(), String> {
  // 1. Default client sends no keepalive PINGs and reuses the pooled connection cleanly.
  let default_pool = make_pool(tls.clone(), Options::client(), &Timeouts::client())?;
  let (default_conn, reused) = checkout(&default_pool, origin).await?;
  if reused {
    return Err("expected fresh default connection".to_owned());
  }
  empty_call(&default_conn, base).await?;
  if default_conn.stats().round_trip().is_some() {
    return Err("default client sent an unexpected keepalive PING".to_owned());
  }
  tokio::time::sleep(Duration::from_millis(200)).await;
  let (default_conn2, reused2) = checkout(&default_pool, origin).await?;
  if !reused2 {
    return Err("default client connection was not reused".to_owned());
  }
  empty_call(&default_conn2, base).await?;
  if default_conn2.stats().round_trip().is_some() {
    return Err("default client sent an unexpected keepalive PING while idle".to_owned());
  }

  // 2. With 10 s interval and `while_idle`, grpc-go allows two bad PINGs and answers the third
  //    with GOAWAY(ENHANCE_YOUR_CALM). `Error::code()` must carry it and the pool must redial.
  let no_idle = Timeouts::client().with_idle(None);
  let aggressive = Options::client()
    .with_timeouts(no_idle)
    .with_keep_alive(Some(
      KeepAlive::new(Duration::from_secs(10)).with_while_idle(true),
    ));
  let pool = make_pool(tls, aggressive, &no_idle)?;

  let (conn1, reused) = checkout(&pool, origin).await?;
  if reused {
    return Err("expected fresh aggressive-keepalive connection".to_owned());
  }
  empty_call(&conn1, base).await?;

  let wait_closed = tokio::time::timeout(Duration::from_secs(90), async {
    while conn1.is_open() {
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
  })
  .await;
  if wait_closed.is_err() {
    return Err("server did not send GOAWAY(ENHANCE_YOUR_CALM) within 90 s".to_owned());
  }

  let uri = format!("{base}/grpc.testing.TestService/EmptyCall");
  let req = grpc_request(&uri, Body::full(encode_message_bytes(&[])?))?;
  let send_err = match conn1.send_request(req).await {
    Ok(_) => return Err("request on GOAWAY-closed connection unexpectedly succeeded".to_owned()),
    Err(err) => err,
  };
  let expected_code = u64::from(Reason::EnhanceYourCalm.code());
  if send_err.error().kind() != ErrorKind::Closed || send_err.error().code() != Some(expected_code)
  {
    return Err(format!(
      "expected Closed with ENHANCE_YOUR_CALM ({expected_code}), got {:?} code {:?}",
      send_err.error().kind(),
      send_err.error().code()
    ));
  }

  // The pool must dial a fresh connection after GOAWAY.
  let (conn2, reused_after) = checkout(&pool, origin).await?;
  if reused_after {
    return Err("pool returned closed connection instead of dialling again".to_owned());
  }
  empty_call(&conn2, base).await?;
  Ok(())
}
