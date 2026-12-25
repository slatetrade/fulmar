//! `grpc.testing.TestService` server built strictly over `fulmar_h2::ServerConnection`.

use crate::{
  framing::{MessageReader, ReadError, encode_message_bytes},
  proto::{
    Payload, SimpleRequest, SimpleResponse, StreamingInputCallRequest, StreamingInputCallResponse,
    StreamingOutputCallRequest, StreamingOutputCallResponse,
  },
  status::{
    DEADLINE_EXCEEDED, GrpcStatus, INTERNAL, INVALID_ARGUMENT, OK, UNIMPLEMENTED, append_status,
  },
  timeout::parse_timeout,
  tls::load_tls_server,
};
use agnostic_net::{Net, TcpListener as _};
use fulmar_h2::{BodyWriter, Exchange, Options, Responder, ServerConnection, tcp_options};
use fulmar_net::{Acceptor, AcceptorOptions};
use fulmar_proto::{Body, BodyLength, Fields, Response, StatusCode, Wait};
use std::{future::Future, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::time::Instant as TokioInstant;

type TokioNet = agnostic_net::tokio::Net;

/// Header echoed back in the response initial headers.
pub const ECHO_INITIAL_HEADER: &str = "x-grpc-test-echo-initial";
/// Binary header echoed back in the response trailers.
pub const ECHO_TRAILING_HEADER: &str = "x-grpc-test-echo-trailing-bin";

/// Runs the gRPC interop server on `addr`, optionally with TLS (`cert_path`, `key_path`).
pub async fn run_server(addr: SocketAddr, tls: Option<(PathBuf, PathBuf)>) -> Result<(), String> {
  let mut acceptor_opts = AcceptorOptions::new().with_tcp(tcp_options());
  if let Some((cert_path, key_path)) = tls {
    let tls_server = load_tls_server(&cert_path, &key_path)?;
    acceptor_opts = acceptor_opts.with_tls(tls_server);
  }
  let acceptor =
    Acceptor::<TokioNet>::new(acceptor_opts).map_err(|err| format!("Acceptor::new: {err}"))?;
  let h2_options = Arc::new(Options::server());
  let listener = <TokioNet as Net>::TcpListener::bind(addr)
    .await
    .map_err(|err| format!("bind {addr}: {err}"))?;

  loop {
    let Ok((tcp, _peer)) = listener.accept().await else {
      continue;
    };
    let acceptor = acceptor.clone();
    let h2_options = Arc::clone(&h2_options);
    tokio::spawn(async move {
      let Ok(stream) = acceptor.accept(tcp).await else {
        return;
      };
      let Ok(conn) = ServerConnection::<TokioNet>::new(stream, &h2_options) else {
        return;
      };
      serve_connection(conn).await;
    });
  }
}

/// Serves one accepted [`ServerConnection`], spawning a task for every incoming call.
pub async fn serve_connection<N: Net>(mut conn: ServerConnection<N>) {
  while let Ok(Some(exchange)) = conn.next_request().await {
    tokio::spawn(handle_exchange(exchange));
  }
}

/// Handles one incoming `grpc.testing.TestService` exchange.
pub async fn handle_exchange(mut exchange: Exchange) {
  exchange.set_max_body(None);
  exchange.set_limit_for(Wait::Body, None);
  exchange.set_limit_for(Wait::Write, None);

  let path = exchange.request().head().path().to_owned();
  let deadline = exchange
    .request()
    .head()
    .fields()
    .get("grpc-timeout")
    .and_then(|raw| parse_timeout(raw).ok())
    .map(|dur| TokioInstant::now() + dur);
  let echo_initial: Vec<Vec<u8>> = exchange
    .request()
    .head()
    .fields()
    .get_all(ECHO_INITIAL_HEADER)
    .map(|v| v.to_vec())
    .collect();
  let echo_trailing: Vec<Vec<u8>> = exchange
    .request()
    .head()
    .fields()
    .get_all(ECHO_TRAILING_HEADER)
    .map(|v| v.to_vec())
    .collect();

  let (req, responder) = exchange.into_parts();
  let mut body = req.into_body();
  let mut reader = MessageReader::new(&mut body);

  match path.as_str() {
    "/grpc.testing.TestService/EmptyCall" => {
      handle_empty_call(
        &mut reader,
        responder,
        deadline,
        &echo_initial,
        &echo_trailing,
      )
      .await;
    }
    "/grpc.testing.TestService/UnaryCall" => {
      handle_unary_call(
        &mut reader,
        responder,
        deadline,
        &echo_initial,
        &echo_trailing,
      )
      .await;
    }
    "/grpc.testing.TestService/StreamingInputCall" => {
      handle_streaming_input(
        &mut reader,
        responder,
        deadline,
        &echo_initial,
        &echo_trailing,
      )
      .await;
    }
    "/grpc.testing.TestService/StreamingOutputCall" => {
      handle_streaming_output(
        &mut reader,
        responder,
        deadline,
        &echo_initial,
        &echo_trailing,
      )
      .await;
    }
    "/grpc.testing.TestService/FullDuplexCall" => {
      handle_full_duplex(
        &mut reader,
        responder,
        deadline,
        &echo_initial,
        &echo_trailing,
      )
      .await;
    }
    _ => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(UNIMPLEMENTED, format!("unknown method {path}")),
        &echo_initial,
        &echo_trailing,
      )
      .await;
    }
  }
}

async fn with_deadline<F: Future>(deadline: Option<TokioInstant>, fut: F) -> Result<F::Output, ()> {
  match deadline {
    Some(at) => tokio::time::timeout_at(at, fut).await.map_err(|_| ()),
    None => Ok(fut.await),
  }
}

fn build_response_head(echo_initial: &[Vec<u8>]) -> Result<Response<()>, String> {
  let mut resp = Response::new(StatusCode::OK)
    .with_field("content-type", "application/grpc")
    .map_err(|err| format!("content-type: {err}"))?;
  for value in echo_initial {
    resp = resp
      .with_field(ECHO_INITIAL_HEADER, value.as_slice())
      .map_err(|err| format!("echo initial: {err}"))?;
  }
  Ok(resp.map_body(|_| ()))
}

fn build_trailers(status: &GrpcStatus, echo_trailing: &[Vec<u8>]) -> Result<Fields, String> {
  let mut trailers = Fields::new();
  for value in echo_trailing {
    trailers
      .append(ECHO_TRAILING_HEADER, value.as_slice())
      .map_err(|err| format!("echo trailing: {err}"))?;
  }
  append_status(&mut trailers, status)?;
  Ok(trailers)
}

async fn respond_trailers_only(
  responder: Responder,
  status: &GrpcStatus,
  echo_initial: &[Vec<u8>],
  echo_trailing: &[Vec<u8>],
) {
  let Ok(mut resp) = Response::new(StatusCode::OK).with_field("content-type", "application/grpc")
  else {
    return;
  };
  for value in echo_initial {
    if resp
      .head_mut()
      .fields_mut()
      .append(ECHO_INITIAL_HEADER, value.as_slice())
      .is_err()
    {
      return;
    }
  }
  for value in echo_trailing {
    if resp
      .head_mut()
      .fields_mut()
      .append(ECHO_TRAILING_HEADER, value.as_slice())
      .is_err()
    {
      return;
    }
  }
  if append_status(resp.head_mut().fields_mut(), status).is_err() {
    return;
  }
  let _ = responder.respond(resp).await;
}

async fn respond_unary(
  responder: Responder,
  payload: &[u8],
  status: &GrpcStatus,
  echo_initial: &[Vec<u8>],
  echo_trailing: &[Vec<u8>],
) {
  let Ok(framed) = encode_message_bytes(payload) else {
    return;
  };
  let Ok(trailers) = build_trailers(status, echo_trailing) else {
    return;
  };
  let Ok(mut resp) = Response::new(StatusCode::OK).with_field("content-type", "application/grpc")
  else {
    return;
  };
  for value in echo_initial {
    if resp
      .head_mut()
      .fields_mut()
      .append(ECHO_INITIAL_HEADER, value.as_slice())
      .is_err()
    {
      return;
    }
  }
  let resp = resp.with_body(Body::full_with_trailers(framed, trailers));
  let _ = responder.respond(resp).await;
}

async fn finish_writer(writer: BodyWriter, status: &GrpcStatus, echo_trailing: &[Vec<u8>]) {
  if let Ok(trailers) = build_trailers(status, echo_trailing) {
    let _ = writer.finish(Some(&trailers)).await;
  }
}

async fn handle_empty_call(
  reader: &mut MessageReader<'_>,
  responder: Responder,
  deadline: Option<TokioInstant>,
  echo_initial: &[Vec<u8>],
  echo_trailing: &[Vec<u8>],
) {
  match with_deadline(deadline, reader.next_message()).await {
    Err(()) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
    Ok(Err(ReadError::Transport(_))) => return,
    Ok(Err(ReadError::Frame(msg))) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(INTERNAL, msg),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
    Ok(Ok(_)) => {}
  }
  respond_unary(
    responder,
    &[],
    &GrpcStatus::ok(),
    echo_initial,
    echo_trailing,
  )
  .await;
}

async fn handle_unary_call(
  reader: &mut MessageReader<'_>,
  responder: Responder,
  deadline: Option<TokioInstant>,
  echo_initial: &[Vec<u8>],
  echo_trailing: &[Vec<u8>],
) {
  let raw = match with_deadline(deadline, reader.next_message()).await {
    Err(()) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
    Ok(Err(ReadError::Transport(_))) => return,
    Ok(Err(ReadError::Frame(msg))) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(INTERNAL, msg),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
    Ok(Ok(Some(raw))) => raw,
    Ok(Ok(None)) => Vec::new(),
  };

  let req = match SimpleRequest::decode(&raw) {
    Ok(req) => req,
    Err(msg) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(INVALID_ARGUMENT, msg),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
  };

  if req.response_size < 0 {
    respond_trailers_only(
      responder,
      &GrpcStatus::new(INVALID_ARGUMENT, "negative response_size"),
      echo_initial,
      echo_trailing,
    )
    .await;
    return;
  }

  let status = match req.response_status {
    Some(es) => GrpcStatus::new(es.code.max(0) as u32, es.message),
    None => GrpcStatus::ok(),
  };

  // Non-OK status with no payload uses the Trailers-Only HTTP/2 form.
  if status.code != OK && req.response_size == 0 && echo_initial.is_empty() {
    respond_trailers_only(responder, &status, echo_initial, echo_trailing).await;
    return;
  }

  let size = req.response_size as usize;
  let resp_msg = SimpleResponse {
    payload: Some(Payload {
      body: vec![0u8; size],
    }),
  };
  respond_unary(
    responder,
    &resp_msg.encode(),
    &status,
    echo_initial,
    echo_trailing,
  )
  .await;
}

async fn handle_streaming_input(
  reader: &mut MessageReader<'_>,
  responder: Responder,
  deadline: Option<TokioInstant>,
  echo_initial: &[Vec<u8>],
  echo_trailing: &[Vec<u8>],
) {
  let mut total: i32 = 0;
  loop {
    match with_deadline(deadline, reader.next_message()).await {
      Err(()) => {
        respond_trailers_only(
          responder,
          &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
          echo_initial,
          echo_trailing,
        )
        .await;
        return;
      }
      Ok(Err(ReadError::Transport(_))) => return,
      Ok(Err(ReadError::Frame(msg))) => {
        respond_trailers_only(
          responder,
          &GrpcStatus::new(INTERNAL, msg),
          echo_initial,
          echo_trailing,
        )
        .await;
        return;
      }
      Ok(Ok(None)) => break,
      Ok(Ok(Some(raw))) => {
        let req = match StreamingInputCallRequest::decode(&raw) {
          Ok(req) => req,
          Err(msg) => {
            respond_trailers_only(
              responder,
              &GrpcStatus::new(INVALID_ARGUMENT, msg),
              echo_initial,
              echo_trailing,
            )
            .await;
            return;
          }
        };
        if let Some(payload) = req.payload {
          total = total.saturating_add(i32::try_from(payload.body.len()).unwrap_or(i32::MAX));
        }
      }
    }
  }

  let resp_msg = StreamingInputCallResponse {
    aggregated_payload_size: total,
  };
  respond_unary(
    responder,
    &resp_msg.encode(),
    &GrpcStatus::ok(),
    echo_initial,
    echo_trailing,
  )
  .await;
}

async fn handle_streaming_output(
  reader: &mut MessageReader<'_>,
  responder: Responder,
  deadline: Option<TokioInstant>,
  echo_initial: &[Vec<u8>],
  echo_trailing: &[Vec<u8>],
) {
  let raw = match with_deadline(deadline, reader.next_message()).await {
    Err(()) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
    Ok(Err(ReadError::Transport(_))) => return,
    Ok(Err(ReadError::Frame(msg))) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(INTERNAL, msg),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
    Ok(Ok(Some(raw))) => raw,
    Ok(Ok(None)) => Vec::new(),
  };

  let req = match StreamingOutputCallRequest::decode(&raw) {
    Ok(req) => req,
    Err(msg) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(INVALID_ARGUMENT, msg),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
  };

  let Ok(head) = build_response_head(echo_initial) else {
    return;
  };
  let Ok(mut writer) = responder.start(head, BodyLength::Unknown).await else {
    return;
  };

  for param in &req.response_parameters {
    if param.interval_us > 0 {
      let delay = Duration::from_micros(param.interval_us as u64);
      if with_deadline(deadline, tokio::time::sleep(delay))
        .await
        .is_err()
      {
        finish_writer(
          writer,
          &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
          echo_trailing,
        )
        .await;
        return;
      }
    }
    let size = param.size.max(0) as usize;
    let msg = StreamingOutputCallResponse {
      payload: Some(Payload {
        body: vec![0u8; size],
      }),
    };
    let Ok(framed) = encode_message_bytes(&msg.encode()) else {
      return;
    };
    if writer.send(framed).await.is_err() {
      return;
    }
  }

  let status = match req.response_status {
    Some(es) => GrpcStatus::new(es.code.max(0) as u32, es.message),
    None => GrpcStatus::ok(),
  };
  finish_writer(writer, &status, echo_trailing).await;
}

async fn handle_full_duplex(
  reader: &mut MessageReader<'_>,
  responder: Responder,
  deadline: Option<TokioInstant>,
  echo_initial: &[Vec<u8>],
  echo_trailing: &[Vec<u8>],
) {
  let first_raw = match with_deadline(deadline, reader.next_message()).await {
    Err(()) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
    Ok(Err(ReadError::Transport(_))) => return,
    Ok(Err(ReadError::Frame(msg))) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(INTERNAL, msg),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
    Ok(Ok(None)) => {
      respond_trailers_only(responder, &GrpcStatus::ok(), echo_initial, echo_trailing).await;
      return;
    }
    Ok(Ok(Some(raw))) => raw,
  };

  let mut current = match StreamingOutputCallRequest::decode(&first_raw) {
    Ok(req) => req,
    Err(msg) => {
      respond_trailers_only(
        responder,
        &GrpcStatus::new(INVALID_ARGUMENT, msg),
        echo_initial,
        echo_trailing,
      )
      .await;
      return;
    }
  };

  let Ok(head) = build_response_head(echo_initial) else {
    return;
  };
  let Ok(mut writer) = responder.start(head, BodyLength::Unknown).await else {
    return;
  };

  loop {
    for param in &current.response_parameters {
      if param.interval_us > 0 {
        let delay = Duration::from_micros(param.interval_us as u64);
        if with_deadline(deadline, tokio::time::sleep(delay))
          .await
          .is_err()
        {
          finish_writer(
            writer,
            &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
            echo_trailing,
          )
          .await;
          return;
        }
      }
      let size = param.size.max(0) as usize;
      let msg = StreamingOutputCallResponse {
        payload: Some(Payload {
          body: vec![0u8; size],
        }),
      };
      let Ok(framed) = encode_message_bytes(&msg.encode()) else {
        return;
      };
      if writer.send(framed).await.is_err() {
        return;
      }
    }

    if let Some(es) = current.response_status {
      let status = GrpcStatus::new(es.code.max(0) as u32, es.message);
      finish_writer(writer, &status, echo_trailing).await;
      return;
    }

    match with_deadline(deadline, reader.next_message()).await {
      Err(()) => {
        finish_writer(
          writer,
          &GrpcStatus::new(DEADLINE_EXCEEDED, "deadline exceeded"),
          echo_trailing,
        )
        .await;
        return;
      }
      Ok(Err(ReadError::Transport(_))) => return,
      Ok(Err(ReadError::Frame(msg))) => {
        finish_writer(writer, &GrpcStatus::new(INTERNAL, msg), echo_trailing).await;
        return;
      }
      Ok(Ok(None)) => {
        finish_writer(writer, &GrpcStatus::ok(), echo_trailing).await;
        return;
      }
      Ok(Ok(Some(raw))) => match StreamingOutputCallRequest::decode(&raw) {
        Ok(req) => current = req,
        Err(msg) => {
          finish_writer(
            writer,
            &GrpcStatus::new(INVALID_ARGUMENT, msg),
            echo_trailing,
          )
          .await;
          return;
        }
      },
    }
  }
}
