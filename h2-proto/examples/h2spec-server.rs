//! Minimal cleartext HTTP/2 (h2c prior knowledge) server driving
//! `h2_proto::Connection<Server>` for live `summerwind/h2spec --strict`
//! RFC 7540 / RFC 9113 conformance verification.
#![forbid(unsafe_code)]

use std::{
  collections::HashMap,
  env,
  io::{ErrorKind, Read, Write},
  net::{Shutdown, TcpListener, TcpStream},
  thread,
  time::Duration,
};

use h2_proto::{Connection, Error, Event, H2Error, InboundItem, Limits, Server, StreamId};

const RESPONSE_BODY: &[u8] = b"hello\n";
const GRACEFUL_DRAIN_CAP: usize = 64 * 1024;

struct PendingBody {
  offset: usize,
}

/// Flushes all currently queued frames to `stream`. Returns `Some(true)` if at
/// least one byte was written, `Some(false)` if nothing was queued, or `None`
/// on socket write error.
fn flush_tx(conn: &mut Connection<Server>, stream: &mut TcpStream) -> Option<bool> {
  let mut wrote_any = false;
  while let Some(tx) = conn.poll_transmit() {
    let mut written = 0usize;
    for seg in tx.segments() {
      if seg.is_empty() {
        continue;
      }
      if stream.write_all(seg).is_err() {
        return None;
      }
      written += seg.len();
    }
    if conn.consume_transmit(written).is_err() {
      return None;
    }
    if written > 0 {
      wrote_any = true;
    }
  }
  Some(wrote_any)
}

/// Half-closes the write side and drains bounded unread socket bytes so Linux
/// sends a clean TCP FIN rather than a TCP RST that could race `GOAWAY`.
fn graceful_close(stream: &mut TcpStream) {
  let _ = stream.shutdown(Shutdown::Write);
  let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
  let mut discard = [0u8; 4096];
  let mut drained = 0usize;
  while drained < GRACEFUL_DRAIN_CAP {
    match stream.read(&mut discard) {
      Ok(0) => break,
      Ok(n) => drained += n,
      Err(err) if err.kind() == ErrorKind::Interrupted => continue,
      Err(_) => break,
    }
  }
}

/// Attempts to enqueue pending response bodies. Returns `true` if at least one
/// stream hit `Error::WouldBlock` (transmit queue full) and should be retried
/// after `flush_tx` frees outbound queue slots.
fn pump_pending_bodies(
  conn: &mut Connection<Server>,
  pending: &mut HashMap<StreamId, PendingBody>,
) -> bool {
  let mut hit_would_block = false;
  let ids: Vec<StreamId> = pending.keys().copied().collect();
  for id in ids {
    let Some(state) = pending.get_mut(&id) else {
      continue;
    };
    let rem = &RESPONSE_BODY[state.offset..];
    match conn.send_data(id, rem, true) {
      Ok(n) => {
        state.offset += n;
        if state.offset >= RESPONSE_BODY.len() {
          pending.remove(&id);
        }
      }
      Err(Error::FlowControlBlocked) => {}
      Err(Error::WouldBlock) => {
        hit_would_block = true;
      }
      Err(_) => {
        pending.remove(&id);
      }
    }
  }
  hit_would_block
}

fn handle_client(mut stream: TcpStream) {
  let _ = stream.set_nodelay(true);
  let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
  let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

  let mut conn = Connection::<Server>::new(Limits::for_server());
  if conn.start().is_err() || flush_tx(&mut conn, &mut stream).is_none() {
    return;
  }

  let mut in_buf = Vec::<u8>::with_capacity(16384);
  let mut tmp = [0u8; 8192];
  let mut stream_is_head = HashMap::<StreamId, bool>::new();
  let mut pending_bodies = HashMap::<StreamId, PendingBody>::new();

  loop {
    let mut ready_to_respond: Vec<(StreamId, bool)> = Vec::new();
    let mut released_data: Vec<(StreamId, u32)> = Vec::new();
    let mut too_large: Vec<(StreamId, bool)> = Vec::new();

    let consumed = match conn.handle_bytes(&in_buf, |item| match item {
      InboundItem::HeaderField(_) => {}
      InboundItem::HeadersComplete(hc) => {
        let sid = hc.stream_id();
        if !hc.is_trailers() {
          let is_head = hc.meta().method_head();
          stream_is_head.insert(sid, is_head);
          if hc.end_stream() {
            ready_to_respond.push((sid, is_head));
          }
        } else if hc.end_stream() {
          let is_head = stream_is_head.remove(&sid).unwrap_or(false);
          ready_to_respond.push((sid, is_head));
        }
      }
      InboundItem::HeadersRejected(ev) => {
        stream_is_head.remove(&ev.stream_id());
        pending_bodies.remove(&ev.stream_id());
      }
      InboundItem::HeadersTooLarge(head) => {
        too_large.push((head.stream_id(), head.end_stream()));
      }
      InboundItem::Data(data) => {
        let sid = data.stream_id();
        let len = data.payload().len() as u32;
        if len > 0 {
          released_data.push((sid, len));
        }
        if data.end_stream() {
          let is_head = stream_is_head.remove(&sid).unwrap_or(false);
          ready_to_respond.push((sid, is_head));
        }
      }
      _ => {}
    }) {
      Ok(n) => n,
      Err(_) => {
        let _ = flush_tx(&mut conn, &mut stream);
        graceful_close(&mut stream);
        return;
      }
    };

    if consumed > 0 {
      in_buf.drain(..consumed);
    }

    if !released_data.is_empty() {
      for (sid, len) in released_data {
        let _ = conn.release_data(sid, len);
      }
      let _ = conn.flush_window_updates();
    }

    let mut conn_failed = false;
    while let Some(ev) = conn.poll_event() {
      match ev {
        Event::RstStream(rst) => {
          stream_is_head.remove(&rst.stream_id());
          pending_bodies.remove(&rst.stream_id());
        }
        Event::StreamError(se) => {
          stream_is_head.remove(&se.stream_id());
          pending_bodies.remove(&se.stream_id());
        }
        Event::ConnError(_) => {
          conn_failed = true;
        }
        _ => {}
      }
    }

    for (sid, ended) in too_large {
      while let Err(Error::WouldBlock) = conn.send_response(sid, &[(":status", "431")], true) {
        match flush_tx(&mut conn, &mut stream) {
          Some(true) => continue,
          Some(false) => break,
          None => return,
        }
      }
      if !ended {
        let _ = conn.reset_stream(sid, H2Error::NoError);
      }
    }

    let hdrs: [(&str, &str); 3] = [
      (":status", "200"),
      ("content-type", "text/plain"),
      ("content-length", "6"),
    ];
    for (sid, is_head) in ready_to_respond {
      stream_is_head.remove(&sid);
      loop {
        match conn.send_response(sid, &hdrs, is_head) {
          Ok(()) => {
            if !is_head {
              pending_bodies.insert(sid, PendingBody { offset: 0 });
            }
            break;
          }
          Err(Error::WouldBlock) => match flush_tx(&mut conn, &mut stream) {
            Some(true) => continue,
            Some(false) => break,
            None => return,
          },
          Err(_) => break,
        }
      }
    }

    loop {
      let hit_would_block = pump_pending_bodies(&mut conn, &mut pending_bodies);
      match flush_tx(&mut conn, &mut stream) {
        Some(true) if hit_would_block => continue,
        Some(_) => break,
        None => return,
      }
    }

    if conn_failed || conn.is_closed() {
      graceful_close(&mut stream);
      return;
    }

    match stream.read(&mut tmp) {
      Ok(0) => return,
      Ok(n) => in_buf.extend_from_slice(&tmp[..n]),
      Err(err) if err.kind() == ErrorKind::Interrupted => continue,
      Err(_) => return,
    }
  }
}

fn main() {
  let port = env::args()
    .nth(1)
    .or_else(|| env::var("PORT").ok())
    .unwrap_or_else(|| "8080".to_owned());
  let addr = format!("127.0.0.1:{port}");
  let listener = TcpListener::bind(&addr).expect("bind h2spec-server listener");
  eprintln!("h2spec-server listening on h2c://{addr}");

  for stream in listener.incoming().flatten() {
    thread::spawn(move || handle_client(stream));
  }
}
