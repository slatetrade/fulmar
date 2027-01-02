//! HTTP/3 frame, header, server push, datagram, and stream lifecycle RFC
//! conformance tests for `h3_proto`.
#![cfg(feature = "std")]
#![forbid(unsafe_code)]

use h3_proto::{
  Client, Connection, Error, Event, General, H3Error, Limits, Mode, Role, Server, StreamId,
  StreamKind, varint,
};

mod frames;
mod headers;
mod push_datagram_streams;

type FieldSlice<'a> = &'a [(&'a [u8], &'a [u8])];

const CLIENT_CTRL: StreamId = StreamId::new(2);
const CLIENT_QPACK_ENC: StreamId = StreamId::new(6);
const CLIENT_QPACK_DEC: StreamId = StreamId::new(10);

const SERVER_CTRL: StreamId = StreamId::new(3);
const SERVER_QPACK_ENC: StreamId = StreamId::new(7);
const SERVER_QPACK_DEC: StreamId = StreamId::new(11);

fn push_varint(out: &mut Vec<u8>, v: u64) {
  let mut tmp = [0u8; 8];
  let n = varint::encode(v, &mut tmp).expect("varint encode");
  out.extend_from_slice(&tmp[..n]);
}

fn push_frame(out: &mut Vec<u8>, ty: u64, payload: &[u8]) {
  push_varint(out, ty);
  push_varint(out, payload.len() as u64);
  out.extend_from_slice(payload);
}

fn push_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, high_mask: u8, value: u64) {
  let max_prefix = (1u64 << prefix_bits) - 1;
  if value < max_prefix {
    out.push(high_mask | (value as u8));
  } else {
    out.push(high_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 128 {
      out.push(((rem as u8) & 0x7f) | 0x80);
      rem >>= 7;
    }
    out.push(rem as u8);
  }
}

fn push_qpack_literal_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
  push_prefixed_int(out, 3, 0x20, name.len() as u64);
  out.extend_from_slice(name);
  push_prefixed_int(out, 7, 0x00, value.len() as u64);
  out.extend_from_slice(value);
}

fn encode_qpack_literal_section(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let mut out = vec![0x00, 0x00]; // RIC=0, Sign=0, DeltaBase=0
  for &(name, value) in fields {
    push_qpack_literal_field(&mut out, name, value);
  }
  out
}

fn encode_raw_headers_frame(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
  let qpack = encode_qpack_literal_section(fields);
  let mut frame_wire = Vec::new();
  push_frame(&mut frame_wire, 0x01, &qpack);
  frame_wire
}

fn encode_settings_control(settings: &[(u64, u64)]) -> Vec<u8> {
  let mut payload = Vec::new();
  for &(id, val) in settings {
    push_varint(&mut payload, id);
    push_varint(&mut payload, val);
  }
  let mut ctrl = vec![0x00];
  push_frame(&mut ctrl, 0x04, &payload);
  ctrl
}

fn encode_qpack_set_capacity(cap: u64) -> Vec<u8> {
  let mut out = Vec::new();
  push_prefixed_int(&mut out, 5, 0x20, cap);
  out
}

fn encode_qpack_insert_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  push_prefixed_int(&mut out, 5, 0x40, name.len() as u64);
  out.extend_from_slice(name);
  push_prefixed_int(&mut out, 7, 0x00, value.len() as u64);
  out.extend_from_slice(value);
  out
}

fn drain_local_uni<Ro: Role, Mo: Mode>(conn: &mut Connection<Ro, Mo>) {
  let mut next_uni = if Ro::IS_CLIENT { 2u64 } else { 3u64 };
  while let Some(kind) = conn.poll_transmit().map(|tx| tx.kind()) {
    if let StreamKind::OpenUni(role) = kind {
      conn.provide_stream(role, StreamId::new(next_uni));
      next_uni += 4;
    }
  }
}

fn start_client_with_settings(
  limits: Limits,
  peer_settings: &[(u64, u64)],
) -> Connection<Client, General> {
  let mut conn = Connection::<Client, General>::new(limits);
  conn.start().expect("client start");
  drain_local_uni(&mut conn);
  let ctrl = encode_settings_control(peer_settings);
  let mut scratch = [0u8; 512];
  {
    let mut frames = conn
      .handle_stream(SERVER_CTRL, &ctrl, &mut scratch)
      .expect("peer SETTINGS");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(conn.peer_settings().is_some());
  conn
}

fn start_server_with_settings(
  limits: Limits,
  peer_settings: &[(u64, u64)],
) -> Connection<Server, General> {
  let mut conn = Connection::<Server, General>::new(limits);
  conn.start().expect("server start");
  drain_local_uni(&mut conn);
  let ctrl = encode_settings_control(peer_settings);
  let mut scratch = [0u8; 512];
  {
    let mut frames = conn
      .handle_stream(CLIENT_CTRL, &ctrl, &mut scratch)
      .expect("peer SETTINGS");
    assert!(frames.next().expect("no frames").is_none());
  }
  assert!(conn.peer_settings().is_some());
  conn
}

fn open_client_request(
  conn: &mut Connection<Client, General>,
  stream_id: StreamId,
  headers: &[(&str, &str)],
) {
  conn.open_request(stream_id, headers).expect("open_request");
  conn.finish(stream_id).expect("finish request");
  while conn.poll_transmit().is_some() {}
}

fn feed_and_expect_conn_error<Ro: Role>(
  conn: &mut Connection<Ro, General>,
  stream_id: StreamId,
  bytes: &[u8],
  expected: H3Error,
) {
  let mut scratch = [0u8; 2048];
  let got = match conn.handle_stream(stream_id, bytes, &mut scratch) {
    Err(Error::Protocol(e)) => Some(e),
    Err(other) => {
      panic!("unexpected non-protocol error on {stream_id:?}: {other:?}");
    }
    Ok(mut frames) => {
      let mut found = None;
      loop {
        match frames.next() {
          Ok(Some(_)) => {}
          Ok(None) => break,
          Err(e) => {
            found = Some(e);
            break;
          }
        }
      }
      found
    }
  };
  assert_eq!(got, Some(expected), "error mismatch on {stream_id:?}");
  assert!(
    conn.is_failed(),
    "connection must be failed after {expected:?}"
  );

  let mut saw_conn_error = false;
  while let Some(ev) = conn.poll_event() {
    if ev == Event::ConnError(expected) {
      saw_conn_error = true;
    }
  }
  assert!(
    saw_conn_error,
    "expected Event::ConnError({expected:?}) on {stream_id:?}"
  );
}
